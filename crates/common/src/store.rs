use anyhow::Context;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio_postgres::{Client, Config, NoTls, config::SslMode};

/// Whole-document store: all data in memory, saved in full after every change.
///
/// Live (`DATABASE_URL` set): one JSONB row per store in PostgreSQL's `rustendo_documents`,
/// named by the store's path under `RUSTENDO_DATA_DIR` (`accounts.json`, `acnh/api.json`).
/// Development (no `DATABASE_URL`): a JSON file at that path, rewritten atomically (temp file +
/// rename). With the `sqlite` feature (the public build): a row in SQLite's `rustendo_documents`
/// in `<data>/rustendo.db` instead (or the file `DATABASE_URL=sqlite:<path>` names); a JSON file
/// left at the store's path from before is read in on the first start.
/// shortcut: one document per service, not tables per record; every write sends the whole
/// document. Split into real tables once one document grows past a few MB.
pub struct JsonStore<T> {
    path: PathBuf,
    data: Mutex<T>,
    /// Changes made so far: bumped under `data` by every write.
    changes: AtomicU64,
    /// The `changes` count the last successful save carried. Held for the whole save, so saves
    /// run one at a time while reads and writes to `data` go on.
    saved: Mutex<u64>,
    pg: Option<Pg>,
    sqlite: Option<Sqlite>,
}

#[cfg(feature = "sqlite")]
struct Sqlite {
    conn: Mutex<rusqlite::Connection>,
    name: String,
}

#[cfg(feature = "sqlite")]
impl Sqlite {
    fn save(&self, doc: &str) -> anyhow::Result<()> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner()).execute(
            "INSERT INTO rustendo_documents (name, data, updated_at) VALUES (?1, ?2, unixepoch())
             ON CONFLICT (name) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
            [&self.name, doc],
        )?;
        Ok(())
    }
}

/// Without the `sqlite` feature there is never one.
#[cfg(not(feature = "sqlite"))]
enum Sqlite {}

#[cfg(not(feature = "sqlite"))]
impl Sqlite {
    fn save(&self, _: &str) -> anyhow::Result<()> {
        match *self {}
    }
}

/// The store's name: its path under the data directory, `/`-separated on every OS.
fn doc_name(path: &std::path::Path) -> String {
    path.strip_prefix(crate::util::env("RUSTENDO_DATA_DIR", "data")).unwrap_or(path).to_string_lossy().replace('\\', "/")
}

/// Longest one PostgreSQL step (connect, or one statement) may take. Generous: a whole document
/// of several MB still saves well within it.
const PG_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

struct Pg {
    config: Config,
    name: String,
    client: tokio::sync::Mutex<Option<Client>>,
}

/// Services start together and each makes sure the table exists. Concurrent `CREATE TABLE IF NOT
/// EXISTS` can still fail ("duplicate key ... pg_type_typname_nsp_index"), so a transaction-scoped
/// advisory lock lets one connection at a time run it.
const SCHEMA: &str = "BEGIN;
SELECT pg_advisory_xact_lock(7262797);
CREATE TABLE IF NOT EXISTS rustendo_documents (
    name TEXT PRIMARY KEY,
    data JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMIT;";

impl Pg {
    async fn connect(config: &Config) -> anyhow::Result<Client> {
        let client = if config.get_ssl_mode() == SslMode::Disable {
            let (client, conn) = config.connect(NoTls).await?;
            tokio::spawn(async move { conn.await.inspect_err(|e| tracing::warn!("postgres connection: {e}")) });
            client
        } else {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
            let (client, conn) = config.connect(tokio_postgres_rustls::MakeRustlsConnect::new(tls)).await?;
            tokio::spawn(async move { conn.await.inspect_err(|e| tracing::warn!("postgres connection: {e}")) });
            client
        };
        client.batch_execute(SCHEMA).await.context("creating the rustendo_documents table")?;
        Ok(client)
    }

    /// Runs `f` on the connection, reconnecting once if it was lost. Every step is bounded by
    /// [`PG_TIMEOUT`]: a stalled database or a half-open connection fails the call instead of
    /// holding every later save behind it, and the stalled connection is dropped so the next call
    /// opens a fresh one.
    async fn with<R>(&self, f: impl AsyncFn(&Client) -> Result<R, tokio_postgres::Error>) -> anyhow::Result<R> {
        use tokio::time::timeout;
        let mut slot = self.client.lock().await;
        if let Some(c) = slot.as_ref().filter(|c| !c.is_closed()) {
            match timeout(PG_TIMEOUT, f(c)).await {
                Ok(Ok(r)) => return Ok(r),
                Ok(Err(e)) if !c.is_closed() => return Err(e.into()),
                Ok(Err(e)) => tracing::warn!("postgres: {e}; reconnecting"),
                Err(_) => {
                    *slot = None;
                    anyhow::bail!("postgres: no answer in {} s; the next call reconnects", PG_TIMEOUT.as_secs());
                }
            }
        }
        *slot = None;
        let c = timeout(PG_TIMEOUT, Self::connect(&self.config)).await.context("postgres: connecting timed out")??;
        let r = timeout(PG_TIMEOUT, f(&c)).await.context("postgres: no answer after reconnecting")??;
        *slot = Some(c);
        Ok(r)
    }
}

/// Runs a future to completion from synchronous code on a Tokio worker thread.
fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

/// Runs blocking work off the async workers where the runtime allows (multi-thread), else in place.
fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

impl<T: Serialize + DeserializeOwned + Default> JsonStore<T> {
    pub fn open(path: PathBuf) -> anyhow::Result<Self> {
        match crate::util::env_opt("DATABASE_URL") {
            #[cfg(feature = "sqlite")]
            Some(url) if url.starts_with("sqlite:") => {
                let db = PathBuf::from(url.trim_start_matches("sqlite:").trim_start_matches("//"));
                Self::open_sqlite(path, &db)
            }
            Some(url) => Self::open_pg(path, &url),
            // Stores outside the data directory (tests' temp files) stay JSON files.
            #[cfg(feature = "sqlite")]
            None if path.starts_with(crate::util::env("RUSTENDO_DATA_DIR", "data")) => {
                Self::open_sqlite(path, &crate::util::data_dir().join("rustendo.db"))
            }
            None => Self::open_file(path),
        }
    }

    fn read_file(path: &std::path::Path) -> anyhow::Result<T> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// A JSON file store whatever the build and `DATABASE_URL` say (tests, tools).
    pub fn open_file(path: PathBuf) -> anyhow::Result<Self> {
        let data = Self::read_file(&path)?;
        Ok(Self::new(path, data, None, None))
    }

    fn new(path: PathBuf, data: T, pg: Option<Pg>, sqlite: Option<Sqlite>) -> Self {
        JsonStore { path, data: Mutex::new(data), changes: AtomicU64::new(0), saved: Mutex::new(0), pg, sqlite }
    }

    #[cfg(feature = "sqlite")]
    fn open_sqlite(path: PathBuf, db: &std::path::Path) -> anyhow::Result<Self> {
        if let Some(dir) = db.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let conn = rusqlite::Connection::open(db).with_context(|| format!("opening {}", db.display()))?;
        // Every service opens the same file; WAL lets them read while one writes.
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS rustendo_documents (name TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL)")?;
        let name = doc_name(&path);
        let row = conn.query_row("SELECT data FROM rustendo_documents WHERE name = ?1", [&name], |r| r.get::<_, String>(0));
        let (data, import) = match row {
            Ok(d) => (serde_json::from_str(&d).with_context(|| format!("document {name} in {}", db.display()))?, false),
            // First start on SQLite: carry over a JSON file from before, if there is one.
            Err(rusqlite::Error::QueryReturnedNoRows) => (Self::read_file(&path)?, path.exists()),
            Err(e) => return Err(e.into()),
        };
        let store = Self::new(path, data, None, Some(Sqlite { conn: Mutex::new(conn), name }));
        if import {
            store.write(|_| ())?;
            tracing::info!("sqlite: imported {} into {}", store.path.display(), db.display());
        }
        Ok(store)
    }

    fn open_pg(path: PathBuf, url: &str) -> anyhow::Result<Self> {
        let config: Config = url.parse().map_err(|e| anyhow::anyhow!("DATABASE_URL: {e}"))?;
        let pg = Pg { config, name: doc_name(&path), client: Default::default() };
        let row = block_on(pg.with(async |c| c.query_opt("SELECT data::text FROM rustendo_documents WHERE name = $1", &[&pg.name]).await))?;
        let data = match row {
            Some(row) => serde_json::from_str(row.try_get::<_, &str>(0)?)?,
            None => {
                tracing::info!("postgres: new document {}", pg.name);
                T::default()
            }
        };
        tracing::info!("store {} in PostgreSQL", pg.name);
        Ok(Self::new(path, data, Some(pg), None))
    }

    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        f(&self.data.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Changes the data and saves it before returning. If saving fails the change stays in
    /// memory and goes out with the next successful save (each save is the whole document).
    ///
    /// The data lock is let go before the save, so reads (every signed-in request) never wait on
    /// the database; writes that pile up behind one save all go out together in the next.
    pub fn write<R>(&self, f: impl FnOnce(&mut T) -> R) -> anyhow::Result<R> {
        let (r, mine) = {
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            let r = f(&mut data);
            (r, self.changes.fetch_add(1, Ordering::SeqCst) + 1)
        };
        blocking(|| self.save(mine))?;
        Ok(r)
    }

    /// Saves the whole document unless a save since change `mine` already carried it.
    fn save(&self, mine: u64) -> anyhow::Result<()> {
        let mut saved = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        if *saved >= mine {
            return Ok(());
        }
        let (doc, upto) = {
            let data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            (serde_json::to_string(&*data)?, self.changes.load(Ordering::SeqCst))
        };
        if let Some(db) = &self.sqlite {
            db.save(&doc)?;
        } else if let Some(pg) = &self.pg {
            tokio::runtime::Handle::current().block_on(pg.with(async |c| {
                c.execute(
                    "INSERT INTO rustendo_documents (name, data) VALUES ($1, $2::text::jsonb)
                     ON CONFLICT (name) DO UPDATE SET data = EXCLUDED.data, updated_at = now()",
                    &[&pg.name, &doc],
                )
                .await
            }))?;
        } else {
            let tmp = self.path.with_extension("tmp");
            std::fs::write(&tmp, doc)?;
            std::fs::rename(&tmp, &self.path)?;
        }
        *saved = upto;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Writes racing each other all land, though saves coalesce.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_writes_all_saved() {
        let path = std::env::temp_dir().join(format!("rustendo-store-{}.json", crate::util::random_u64()));
        let store = std::sync::Arc::new(JsonStore::<BTreeMap<String, u64>>::open_file(path.clone()).unwrap());
        let tasks: Vec<_> = (0..64u64)
            .map(|i| {
                let s = store.clone();
                tokio::spawn(async move { s.write(|d| d.insert(i.to_string(), i)).unwrap() })
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
        let again = JsonStore::<BTreeMap<String, u64>>::open_file(path.clone()).unwrap();
        assert_eq!(again.read(|d| d.len()), 64);
        let _ = std::fs::remove_file(path);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_round_trip_and_json_import() {
        let dir = std::env::temp_dir().join(format!("rustendo-sqlite-{}", crate::util::random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let (db, json) = (dir.join("r.db"), dir.join("old.json"));
        std::fs::write(&json, r#"{"old":1}"#).unwrap();
        let s: JsonStore<BTreeMap<String, u64>> = JsonStore::open_sqlite(json.clone(), &db).unwrap();
        assert_eq!(s.read(|d| d.get("old").copied()), Some(1), "JSON file carried over");
        s.write(|d| d.insert("big".into(), u64::MAX)).unwrap();
        drop(s);
        std::fs::remove_file(&json).unwrap();
        let again: JsonStore<BTreeMap<String, u64>> = JsonStore::open_sqlite(json, &db).unwrap();
        assert_eq!(again.read(|d| (d.get("old").copied(), d.get("big").copied())), (Some(1), Some(u64::MAX)), "kept in SQLite");
        drop(again);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Needs a throwaway database (it drops `rustendo_documents`):
    /// `RUSTENDO_TEST_DATABASE_URL=postgres://… cargo test pg_store`. One test, so the drop never
    /// lands in the middle of another test's writes.
    #[tokio::test(flavor = "multi_thread")]
    async fn pg_store() {
        let Some(url) = std::env::var("RUSTENDO_TEST_DATABASE_URL").ok() else { return };

        // First start: every service makes sure the table exists at the same moment.
        let config: Config = url.parse().unwrap();
        Pg::connect(&config).await.unwrap().batch_execute("DROP TABLE rustendo_documents").await.unwrap();
        let starts: Vec<_> = (0..8).map(|_| { let c = config.clone(); tokio::spawn(async move { Pg::connect(&c).await.map(drop) }) }).collect();
        for s in starts {
            s.await.unwrap().expect("every service starts");
        }

        // Round trip, with a value JSON numbers in other languages would round.
        let path = crate::util::data_dir().join(format!("test-{}.json", crate::util::random_u64()));
        let store: JsonStore<BTreeMap<String, u64>> = JsonStore::open_pg(path.clone(), &url).unwrap();
        store.write(|d| d.insert("big".into(), u64::MAX)).unwrap();
        let again: JsonStore<BTreeMap<String, u64>> = JsonStore::open_pg(path, &url).unwrap();
        assert_eq!(again.read(|d| d.get("big").copied()), Some(u64::MAX));
        let pg = again.pg.as_ref().unwrap();
        block_on(pg.with(async |c| c.execute("DELETE FROM rustendo_documents WHERE name = $1", &[&pg.name]).await)).unwrap();
    }
}
