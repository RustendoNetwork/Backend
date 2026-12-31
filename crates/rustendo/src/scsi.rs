//! Cloud saves. One save archive per account per title, stored as a file on disk.
//!
//! The API here is Rustendo's own (`/v1/saves/{application_id}`, bearer = BaaS access token):
//! the retail cloud-save wire protocol is not documented yet. A client-side shim (emulator)
//! talks to it until the retail endpoints are mapped. The website serves the same store at
//! `/api/saves` for apps signed in there (account.rs), so both APIs see the same saves.

use crate::{
    http::{ApiResult, bearer, err, serve},
    keys::Keys,
    util::{data_dir, env},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};

/// Optional upload header: a short text the client wants back in the list (ACNHRecomp: the
/// backup's time and the game's custom block). Kept beside the save as `{id}.info`.
const INFO_HEADER: &str = "x-save-info";
const MAX_INFO_BYTES: usize = 4096;

struct Scsi {
    keys: Keys,
    dir: PathBuf,
    /// Account service `host:port` and internal key (`NEX_ACCOUNT_URL`, `RUSTENDO_INTERNAL_KEY`),
    /// asked whether the account may use cloud saves (a Discord link, when Discord is set up).
    account: Option<(String, String)>,
}

type S = State<Arc<Scsi>>;

pub fn saves_dir() -> PathBuf {
    data_dir().join("saves")
}

pub fn max_save_bytes() -> anyhow::Result<usize> {
    Ok(env("SCSI_MAX_SAVE_BYTES", "41943040").parse()?) // 40 MiB
}

pub async fn run() -> anyhow::Result<()> {
    let host = env("NEX_ACCOUNT_URL", "http://127.0.0.1:8080").strip_prefix("http://").map(|h| h.trim_end_matches('/').to_owned());
    let account = host.zip(crate::util::env_opt("RUSTENDO_INTERNAL_KEY"));
    if account.is_none() {
        tracing::warn!("scsi: RUSTENDO_INTERNAL_KEY not set or NEX_ACCOUNT_URL not http://: cloud saves skip the Discord link check");
    }
    let state = Arc::new(Scsi { keys: Keys::load()?, dir: saves_dir(), account });
    let app = Router::new()
        .route("/v1/saves", get(list))
        .route("/v1/saves/{application_id}", get(download).put(upload).delete(remove))
        .layer(DefaultBodyLimit::max(max_save_bytes()?))
        .with_state(state);
    serve("scsi", app, env("SCSI_LISTEN", "[::]:8003"), "SCSI").await
}

async fn pid_of(s: &Scsi, headers: &HeaderMap) -> ApiResult<u64> {
    let pid = bearer(headers)
        .and_then(|t| s.keys.verify_baas_access(t, "https://e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com"))
        .and_then(|c| c.pid)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid access token"))?;
    if let Some((host, key)) = &s.account {
        let answer = crate::presence::request(host, key, "GET", &format!("/internal/accounts/{pid}"), "").await.map_err(|e| {
            tracing::warn!("scsi: account {pid}: {e:#}");
            err(StatusCode::SERVICE_UNAVAILABLE, "account service unavailable")
        })?;
        // Missing in answers from account services older than the Discord link: allowed.
        if serde_json::from_str::<Value>(&answer).ok().and_then(|v| v["cloud_saves"].as_bool()) == Some(false) {
            return Err(err(StatusCode::FORBIDDEN, "link your Discord account on the website to use cloud saves"));
        }
    }
    Ok(pid)
}

async fn upload(State(s): S, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> ApiResult<StatusCode> {
    put_save(&s.dir, pid_of(&s, &headers).await?, &id, &headers, body).await
}

async fn download(State(s): S, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<Vec<u8>> {
    get_save(&s.dir, pid_of(&s, &headers).await?, &id).await
}

async fn remove(State(s): S, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<StatusCode> {
    delete_save(&s.dir, pid_of(&s, &headers).await?, &id).await
}

async fn list(State(s): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    list_saves(&s.dir, pid_of(&s, &headers).await?).await
}

// ---------- the store, shared with the website's /api/saves ----------

/// Title ids are 16 hex digits; checking that also rules out path traversal.
fn save_file(root: &std::path::Path, pid: u64, application_id: &str) -> ApiResult<PathBuf> {
    if application_id.len() != 16 || !application_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err(StatusCode::BAD_REQUEST, "application id must be 16 hex digits"));
    }
    Ok(root.join(pid.to_string()).join(format!("{}.bin", application_id.to_ascii_lowercase())))
}

/// Writes `bytes` to `path` through a temp file, so a half-written file never replaces a good one.
async fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, bytes).await?;
    tokio::fs::rename(&tmp, path).await
}

pub async fn put_save(root: &std::path::Path, pid: u64, id: &str, headers: &HeaderMap, body: Bytes) -> ApiResult<StatusCode> {
    let path = save_file(root, pid, id)?;
    let info = match headers.get(INFO_HEADER) {
        None => None,
        Some(v) => match v.to_str() {
            Ok(t) if t.len() <= MAX_INFO_BYTES => Some(t.to_string()),
            _ => return Err(err(StatusCode::BAD_REQUEST, "x-save-info must be visible ASCII, at most 4096 bytes")),
        },
    };
    tokio::fs::create_dir_all(path.parent().unwrap_or(root)).await?;
    write_atomic(&path, &body).await?;
    let info_path = path.with_extension("info");
    match info {
        Some(t) => write_atomic(&info_path, t.as_bytes()).await?,
        None => match tokio::fs::remove_file(&info_path).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        },
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_save(root: &std::path::Path, pid: u64, id: &str) -> ApiResult<Vec<u8>> {
    match tokio::fs::read(save_file(root, pid, id)?).await {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(err(StatusCode::NOT_FOUND, "no save for this title")),
        Err(e) => Err(e.into()),
    }
}

pub async fn delete_save(root: &std::path::Path, pid: u64, id: &str) -> ApiResult<StatusCode> {
    let path = save_file(root, pid, id)?;
    for p in [path.clone(), path.with_extension("info")] {
        if let Err(e) = tokio::fs::remove_file(&p).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_saves(root: &std::path::Path, pid: u64) -> ApiResult<Json<Value>> {
    let dir = root.join(pid.to_string());
    let mut saves = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(&dir).await {
        while let Some(e) = entries.next_entry().await? {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_suffix(".bin") else { continue };
            let meta = e.metadata().await?;
            let modified = meta.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_secs();
            let info = tokio::fs::read_to_string(dir.join(format!("{id}.info"))).await.ok();
            saves.push(json!({ "application_id": id, "size": meta.len(), "modified": modified, "info": info }));
        }
    }
    Ok(Json(json!({ "saves": saves })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn store_round_trip_with_info() {
        let root = std::env::temp_dir().join(format!("rustendo-scsi-{}-{}", std::process::id(), crate::util::random_u64()));
        let id = "01006F8002326000";
        let mut h = HeaderMap::new();
        h.insert(INFO_HEADER, "1700000000:QUJD".parse().unwrap());
        assert_eq!(put_save(&root, 7, id, &h, Bytes::from_static(b"zip")).await.ok().unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(get_save(&root, 7, id).await.ok().unwrap(), b"zip");
        assert!(get_save(&root, 8, id).await.is_err(), "other accounts see nothing");
        let list = list_saves(&root, 7).await.ok().unwrap().0;
        assert_eq!(list["saves"][0]["application_id"], "01006f8002326000");
        assert_eq!(list["saves"][0]["info"], "1700000000:QUJD");

        put_save(&root, 7, id, &HeaderMap::new(), Bytes::from_static(b"zip2")).await.ok().unwrap();
        assert_eq!(list_saves(&root, 7).await.ok().unwrap().0["saves"][0]["info"], Value::Null, "stale info dropped");
        assert!(put_save(&root, 7, "../../etc/passwd", &h, Bytes::new()).await.is_err());

        delete_save(&root, 7, id).await.ok().unwrap();
        assert_eq!(list_saves(&root, 7).await.ok().unwrap().0["saves"], json!([]));
        let _ = std::fs::remove_dir_all(&root);
    }
}
