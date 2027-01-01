//! BCAT delivery cache (the files the console's servers deliver to a game: event flags, news,
//! catalogue items), served to clients that emulate `nn::bcat` themselves (ACNHRecomp). This is
//! not Nintendo's BCAT protocol: the client asks for a plain list and the files, unencrypted.
//!
//! The operator supplies the files; none ship with Rustendo. Layout under `BCAT_DIR`
//! (default `<data>/bcat`):
//!
//! ```text
//! <title id, 16 hex>/<YYYY-MM-DD>/directories/<directory>/files/<file>
//! ```
//!
//! which is a JKSV BCAT dump's `directories` folder placed in a dated folder. `directories/` and
//! `files/` may be left out. The newest dated folder that is not after the server's own date
//! (UTC) is the one served, so an event's files reach players on its date and not before,
//! whatever their clock says.
//!
//! Splatoon 3 is not dated: while a Splatfest is coming or on, its pack is served (splatfests.rs).
//!
//! A real console asks in Nintendo's own protocol. Rustendo delivers nothing there; `console_list`
//! only tells it so.

use super::*;
use md5::{Digest, Md5};
use std::path::Path as FsPath;

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/nx/v1/list/{topic}", get(console_list))
        .route("/api/bcat/{title}", get(list))
        .route("/api/bcat/{title}/{directory}/{file}", get(file))
}

/// A console's own list request (`bcat-list-lp1.cdn.nintendo.net`). With `If-None-Match` it holds a list
/// already, and 304 lets its sync succeed from that. Without one it needs a list signed with Nintendo's
/// key, so 404: the console then reports 2122-2404, as it reports any HTTP error (502 is 2122-2502).
async fn console_list(headers: HeaderMap) -> StatusCode {
    if headers.contains_key(header::IF_NONE_MATCH) { StatusCode::NOT_MODIFIED } else { StatusCode::NOT_FOUND }
}

#[cfg(test)]
pub(super) fn bcat_dir() -> PathBuf {
    std::env::temp_dir().join(format!("rustendo_bcat_{}", std::process::id()))
}

#[cfg(not(test))]
pub(super) fn bcat_dir() -> PathBuf {
    crate::util::env_opt("BCAT_DIR").map_or_else(|| crate::util::data_dir().join("bcat"), PathBuf::from)
}

fn today() -> i64 {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    (secs / 86400) as i64
}

/// Days since 1970-01-01 for a `YYYY-MM-DD` folder name (proleptic Gregorian).
fn parse_day(name: &str) -> Option<i64> {
    let mut it = name.splitn(3, '-');
    let (y, m, d): (i64, i64, i64) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    if name.len() != 10 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

/// The dated folder in force on `today`, already stepped into `directories/` when present.
fn active_set(title_dir: &FsPath, today: i64) -> Option<(String, PathBuf)> {
    let (_, name) = std::fs::read_dir(title_dir)
        .ok()?
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            Some((parse_day(&name).filter(|&d| d <= today)?, name))
        })
        .max()?;
    let root = title_dir.join(&name);
    let dirs = root.join("directories");
    Some((name, if dirs.is_dir() { dirs } else { root }))
}

fn files_of(dir: &FsPath) -> PathBuf {
    let f = dir.join("files");
    if f.is_dir() { f } else { dir.to_path_buf() }
}

/// BCAT directory and file names: up to 31 characters (32 with the NUL), no path separators.
fn valid_name(s: &str) -> bool {
    (1..=31).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

fn valid_title(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Serialize)]
struct Entry {
    directory: String,
    name: String,
    size: u64,
    /// 16 bytes, hex: the console's digest from the dump's `files.meta`, else the file's MD5.
    digest: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn md5_hex(bytes: &[u8]) -> String {
    hex(&Md5::digest(bytes))
}

/// Digests by file name from a dump's `files.meta` (next to `files/`): a u32 version, then 128-byte
/// entries of name (32 bytes, NUL padded), u64 id, u64 size, 16-byte digest. The digest is not a
/// hash of the dumped file (checked against JKSV dumps), so it is kept as the console had it.
fn meta_digests(dir: &FsPath) -> HashMap<String, String> {
    let meta = std::fs::read(dir.join("files.meta")).unwrap_or_default();
    meta.get(4..)
        .unwrap_or_default()
        .as_chunks::<128>()
        .0
        .iter()
        .filter_map(|e| {
            let name = std::str::from_utf8(&e[..32]).ok()?.trim_end_matches('\0');
            Some((name.to_string(), hex(&e[0x30..0x40])))
        })
        .collect()
}

fn list_files(title: &str, today: i64) -> Option<(String, Vec<Entry>)> {
    let (set, root) = active_set(&bcat_dir().join(title.to_ascii_lowercase()), today)?;
    let dirs = std::fs::read_dir(&root).ok()?.flatten().filter(|d| d.path().is_dir());
    let dirs = dirs.filter_map(|d| Some((d.file_name().into_string().ok().filter(|n| valid_name(n))?, d.path()))).collect();
    Some((set, entries(dirs, |_| None)?))
}

/// The files of the named folders; `instead` has the bytes of those not served as they are on disk.
fn entries<'a>(dirs: Vec<(String, PathBuf)>, instead: impl Fn(&str) -> Option<&'a [u8]>) -> Option<Vec<Entry>> {
    let mut out = Vec::new();
    for (directory, path) in dirs {
        let digests = meta_digests(&path);
        for f in std::fs::read_dir(files_of(&path)).ok()?.flatten() {
            // files.meta is the dump's index, not a delivered file (it sits here when `files/` is absent).
            let Some(name) =
                f.file_name().into_string().ok().filter(|n| valid_name(n) && n != "files.meta" && f.path().is_file())
            else {
                continue;
            };
            let (bytes, digest) = match instead(&name) {
                Some(b) => (b.to_vec(), None),
                None => (std::fs::read(f.path()).ok()?, digests.get(&name).cloned()),
            };
            let digest = digest.unwrap_or_else(|| md5_hex(&bytes));
            out.push(Entry { directory: directory.clone(), name, size: bytes.len() as u64, digest });
        }
    }
    out.sort_by(|a, b| (&a.directory, &a.name).cmp(&(&b.directory, &b.name)));
    Some(out)
}

/// The Splatfest pack to serve for this title, if any.
async fn splatfest(app: &App, title: &str) -> ApiResult<Option<splatfests::Delivery>> {
    if title.eq_ignore_ascii_case(splatfests::TITLE) { splatfests::delivery(app).await } else { Ok(None) }
}

/// `GET /api/bcat/{title}`: `{"set": "<YYYY-MM-DD, or a Splatfest's id>", "files": [{directory, name, size, digest}]}`,
/// or 404 when nothing is delivered for that title today.
async fn list(State(app): S, Path(title): Path<String>) -> Response {
    if !valid_title(&title) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let fest = match splatfest(&app, &title).await {
        Ok(fest) => fest,
        Err(e) => return e.into_response(),
    };
    let found = tokio::task::spawn_blocking(move || match &fest {
        Some(f) => Some((f.id.clone(), entries(f.directories(), |n| f.instead(n)).filter(|e| !e.is_empty())?)),
        None => list_files(&title, today()),
    });
    match found.await {
        Ok(Some((set, files))) => Json(json!({ "set": set, "files": files })).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `GET /api/bcat/{title}/{directory}/{file}`: the file's bytes from today's set.
async fn file(State(app): S, Path((title, directory, name)): Path<(String, String, String)>) -> Response {
    if !valid_title(&title) || !valid_name(&directory) || !valid_name(&name) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let fest = match splatfest(&app, &title).await {
        Ok(fest) => fest,
        Err(e) => return e.into_response(),
    };
    let dir = match &fest {
        Some(f) => f.directories().into_iter().find(|(d, _)| *d == directory).map(|(_, path)| path),
        None => active_set(&bcat_dir().join(title.to_ascii_lowercase()), today()).map(|(_, root)| root.join(directory)),
    };
    let Some(dir) = dir else { return StatusCode::NOT_FOUND.into_response() };
    let read = match fest.as_ref().and_then(|f| f.instead(&name)) {
        Some(b) => Ok(b.to_vec()),
        None => tokio::fs::read(files_of(&dir).join(name)).await,
    };
    match read {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days() {
        assert_eq!(parse_day("1970-01-01"), Some(0));
        assert_eq!(parse_day("2021-04-01"), Some(18718));
        assert_eq!(parse_day("2000-02-29"), Some(11016));
        assert_eq!(parse_day("2021-4-01"), None);
        assert_eq!(parse_day("2021-13-01"), None);
        assert_eq!(parse_day("latest"), None);
    }

    #[test]
    fn names() {
        assert!(valid_name("EventDeli") && valid_name("Event_01.bin"));
        assert!(!valid_name("..") && !valid_name("a/b") && !valid_name("a\\b") && !valid_name(""));
        assert!(!valid_name(&"a".repeat(32)));
        assert!(valid_title("01006F8002326000") && !valid_title("01006f800232600"));
    }

    #[tokio::test]
    async fn console_list_only_confirms_a_held_list() {
        assert_eq!(console_list(HeaderMap::new()).await, StatusCode::NOT_FOUND);
        let held = HeaderMap::from_iter([(header::IF_NONE_MATCH, "\"etag\"".parse().unwrap())]);
        assert_eq!(console_list(held).await, StatusCode::NOT_MODIFIED);
    }

    #[test]
    fn picks_set_in_force() {
        let t = bcat_dir().join("01006f8002326000");
        let file = |p: &str, b: &[u8]| {
            let p = t.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b).unwrap();
        };
        file("2021-03-19/directories/EventDeli/files/a.bin", b"easter");
        file("2021-04-28/EventDeli/a.bin", b"wedding");
        file("2021-04-28/EventDeli/bad name", b"skipped");
        file("2099-01-01/directories/EventDeli/files/a.bin", b"future");
        std::fs::create_dir_all(t.join("notes")).unwrap();

        assert!(active_set(&t, parse_day("2021-03-18").unwrap()).is_none());
        let (set, dir) = active_set(&t, parse_day("2021-04-01").unwrap()).unwrap();
        assert_eq!(set, "2021-03-19");
        assert_eq!(std::fs::read(files_of(&dir.join("EventDeli")).join("a.bin")).unwrap(), b"easter");
        let (set, dir) = active_set(&t, parse_day("2026-11-14").unwrap()).unwrap();
        assert_eq!(set, "2021-04-28");
        assert_eq!(std::fs::read(files_of(&dir.join("EventDeli")).join("a.bin")).unwrap(), b"wedding");

        let (_, files) = list_files("01006F8002326000", parse_day("2026-11-14").unwrap()).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!((files[0].directory.as_str(), files[0].name.as_str(), files[0].size), ("EventDeli", "a.bin", 7));
        assert_eq!(files[0].digest, md5_hex(b"wedding"));

        // A files.meta digest wins over MD5.
        let mut meta = 1u32.to_le_bytes().to_vec();
        let mut e = [0u8; 128];
        e[..5].copy_from_slice(b"a.bin");
        e[0x30..0x40].copy_from_slice(&[0xab; 16]);
        meta.extend_from_slice(&e);
        std::fs::write(t.join("2021-04-28/EventDeli/files.meta"), meta).unwrap();
        let (_, files) = list_files("01006F8002326000", parse_day("2026-11-14").unwrap()).unwrap();
        assert_eq!(files.len(), 1, "files.meta is not listed");
        assert_eq!(files[0].digest, "ab".repeat(16));
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72"); // RFC 1321 test vector
        std::fs::remove_dir_all(&t).unwrap();
    }
}
