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

use super::*;
use md5::{Digest, Md5};
use std::path::Path as FsPath;

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/bcat/{title}", get(list))
        .route("/api/bcat/{title}/{directory}/{file}", get(file))
}

fn bcat_dir() -> PathBuf {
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
    let mut out = Vec::new();
    for d in std::fs::read_dir(&root).ok()?.flatten() {
        let Some(directory) = d.file_name().into_string().ok().filter(|n| valid_name(n) && d.path().is_dir()) else {
            continue;
        };
        let digests = meta_digests(&d.path());
        for f in std::fs::read_dir(files_of(&d.path())).ok()?.flatten() {
            // files.meta is the dump's index, not a delivered file (it sits here when `files/` is absent).
            let Some(name) =
                f.file_name().into_string().ok().filter(|n| valid_name(n) && n != "files.meta" && f.path().is_file())
            else {
                continue;
            };
            let bytes = std::fs::read(f.path()).ok()?;
            let digest = digests.get(&name).cloned().unwrap_or_else(|| md5_hex(&bytes));
            out.push(Entry { directory: directory.clone(), name, size: bytes.len() as u64, digest });
        }
    }
    out.sort_by(|a, b| (&a.directory, &a.name).cmp(&(&b.directory, &b.name)));
    Some((set, out))
}

/// `GET /api/bcat/{title}`: `{"set": "<YYYY-MM-DD>", "files": [{directory, name, size, digest}]}`,
/// or 404 when nothing is delivered for that title today.
async fn list(Path(title): Path<String>) -> Response {
    if !valid_title(&title) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match tokio::task::spawn_blocking(move || list_files(&title, today())).await {
        Ok(Some((set, files))) => Json(json!({ "set": set, "files": files })).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `GET /api/bcat/{title}/{directory}/{file}`: the file's bytes from today's set.
async fn file(Path((title, directory, name)): Path<(String, String, String)>) -> Response {
    if !valid_title(&title) || !valid_name(&directory) || !valid_name(&name) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some((_, root)) = active_set(&bcat_dir().join(title.to_ascii_lowercase()), today()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match tokio::fs::read(files_of(&root.join(directory)).join(name)).await {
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

    #[test]
    fn picks_set_in_force() {
        let root = std::env::temp_dir().join(format!("rustendo_bcat_{}", std::process::id()));
        let t = root.join("01006f8002326000");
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

        // SAFETY: tests in this module only; no other test reads BCAT_DIR.
        unsafe { std::env::set_var("BCAT_DIR", &root) };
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
        std::fs::remove_dir_all(&root).unwrap();
    }
}
