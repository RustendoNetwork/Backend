//! datastore-api: the games' own HTTP APIs, one submodule per game (`acnh`, `mk8`), and the NEX
//! DataStore file transfers they share. nex-secure hands out the transfer URLs, signed with the
//! internal key (`datastore::sign`); an upload waits as a part file until nex-secure's
//! CompletePostObject / CompleteUpdateObject. ACNH's URLs carry no game; another game's carry
//! its name. Each game's files live in `<data>/<game>` (see `rustendo_common::datastore`).

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
// Shared with the other crates; `crate::util` and friends resolve here, for the game modules too.
use rustendo_common::{datastore, http, internal, keys, store, util};
use crate::{
    http::{ApiResult, err, serve},
    util::{ct_eq, data_dir, env, env_opt},
};
use std::{path::PathBuf, sync::Arc};

pub mod acnh;
mod mk8;

/// What the transfer routes need.
struct Transfers {
    /// `<data>`: a game's files are under `<data>/<game>`.
    data: PathBuf,
    /// `RUSTENDO_INTERNAL_KEY`, which signs the URLs.
    key: Option<String>,
    /// The account service's internal API (`NEX_ACCOUNT_URL`), for upload restrictions.
    account_host: Option<String>,
}

type S = State<Arc<Transfers>>;

pub async fn run() -> anyhow::Result<()> {
    let transfers = Arc::new(Transfers { data: data_dir(), key: env_opt("RUSTENDO_INTERNAL_KEY"), account_host: acnh::account_host() });
    let app = routes(transfers).merge(acnh::api().await?).merge(mk8::routes());
    // The ACNH_API_* names are kept so deployed servers keep their settings.
    // A second, plain-HTTP listener for local clients that cannot trust the TLS one's private CA
    // (Rustendo Companion); its prefix has no cert variables, so it never turns on TLS.
    let plain = env_opt("ACNH_API_PLAIN_LISTEN").map(|addr| serve("datastore-api (plain)", app.clone(), addr, "ACNH_API_PLAIN"));
    let main = serve("datastore-api", app, env("ACNH_API_LISTEN", "[::]:8004"), "ACNH_API");
    match plain {
        Some(plain) => tokio::try_join!(main, plain).map(drop),
        None => main.await,
    }
}

fn routes(transfers: Arc<Transfers>) -> Router {
    let limit = || DefaultBodyLimit::max(datastore::MAX_BYTES as usize);
    Router::new()
        .route("/datastore/{id}/{version}/{sig}", get(acnh_get).put(acnh_put).post(acnh_put).layer(limit()))
        .route("/datastore/{game}/{id}/{version}/{sig}", get(game_get).put(game_put).post(game_put).layer(limit()))
        .with_state(transfers)
}

/// The game's folder, once the signature checks out.
fn signed(t: &Transfers, game: &str, op: &str, id: u64, version: u32, sig: &str) -> ApiResult<PathBuf> {
    let op = format!("{}{op}", datastore::scope(game));
    match &t.key {
        Some(key) if ct_eq(sig, &datastore::sign(key, &op, id, version)) => Ok(t.data.join(game)),
        _ => Err(err(StatusCode::NOT_FOUND, "no such object")),
    }
}

async fn game_put(state: S, Path((game, id, version, sig)): Path<(String, u64, u32, String)>, headers: HeaderMap, body: Bytes) -> ApiResult<StatusCode> {
    put_object(state, game, (id, version, sig), headers, body).await
}

async fn game_get(state: S, Path((game, id, version, sig)): Path<(String, u64, u32, String)>, headers: HeaderMap) -> ApiResult<Response> {
    get_object(state, &game, (id, version, sig), headers)
}

async fn acnh_put(state: S, Path(at): Path<(u64, u32, String)>, headers: HeaderMap, body: Bytes) -> ApiResult<StatusCode> {
    put_object(state, acnh::GAME.into(), at, headers, body).await
}

async fn acnh_get(state: S, Path(at): Path<(u64, u32, String)>, headers: HeaderMap) -> ApiResult<Response> {
    get_object(state, acnh::GAME, at, headers)
}

async fn put_object(State(t): S, game: String, (id, version, sig): (u64, u32, String), headers: HeaderMap, body: Bytes) -> ApiResult<StatusCode> {
    let dir = signed(&t, &game, "put", id, version, &sig)?;
    if game == acnh::GAME {
        acnh::slumber::may_upload(&t, &dir, id).await?;
    }
    // ACNH posts the file as the multipart/form-data part "file"; anything else is stored as sent.
    let kind = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let file = match kind.split_once("boundary=") {
        Some((_, boundary)) => multipart_file(&body, boundary.trim_matches('"')).ok_or_else(|| err(StatusCode::BAD_REQUEST, "no file part"))?,
        None => &body[..],
    };
    tracing::info!("datastore-api: upload {game} {id} v{version}: {} bytes", file.len());
    std::fs::create_dir_all(datastore::files_dir(&dir))?;
    std::fs::write(datastore::part_path(&dir, id, version), file)?;
    Ok(StatusCode::OK)
}

/// The content of the multipart/form-data part named "file".
fn multipart_file<'a>(body: &'a [u8], boundary: &str) -> Option<&'a [u8]> {
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let delim = format!("--{boundary}");
    let end_delim = format!("\r\n{delim}");
    let mut rest = body;
    while let Some(at) = find(rest, delim.as_bytes()) {
        rest = &rest[at + delim.len()..];
        let head_end = find(rest, b"\r\n\r\n")?;
        let content = &rest[head_end + 4..];
        let end = find(content, end_delim.as_bytes())?;
        if find(&rest[..head_end], br#"name="file""#).is_some() {
            return Some(&content[..end]);
        }
        rest = &content[end..];
    }
    None
}

/// ACNH first reads only a Slumber Island's header (`Range: bytes=0-275`), then the rest.
fn get_object(State(t): S, game: &str, (id, version, sig): (u64, u32, String), headers: HeaderMap) -> ApiResult<Response> {
    let dir = signed(&t, game, "get", id, version, &sig)?;
    let data = std::fs::read(datastore::file_path(&dir, id)).map_err(|_| err(StatusCode::NOT_FOUND, "no such object"))?;
    let octets = (header::CONTENT_TYPE, "application/octet-stream".to_string());
    let Some(range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) else {
        return Ok(([octets], data).into_response());
    };
    let Some((start, end)) = byte_range(range, data.len()) else {
        let all = (header::CONTENT_RANGE, format!("bytes */{}", data.len()));
        return Ok((StatusCode::RANGE_NOT_SATISFIABLE, [all]).into_response());
    };
    let part = (header::CONTENT_RANGE, format!("bytes {start}-{end}/{}", data.len()));
    Ok((StatusCode::PARTIAL_CONTENT, [octets, part], data[start..=end].to_vec()).into_response())
}

/// One `bytes=a-b`, `bytes=a-` or `bytes=-n` range over `len` bytes, inclusive; None if unsatisfiable.
fn byte_range(range: &str, len: usize) -> Option<(usize, usize)> {
    let (a, b) = range.strip_prefix("bytes=")?.split_once('-')?;
    let last = len.checked_sub(1)?;
    let (start, end) = match (a.trim(), b.trim()) {
        ("", n) => (len.saturating_sub(n.parse().ok()?), last),
        (a, "") => (a.parse().ok()?, last),
        (a, b) => (a.parse().ok()?, b.parse::<usize>().ok()?.min(last)),
    };
    (start <= end).then_some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    #[test]
    fn byte_ranges() {
        assert_eq!(byte_range("bytes=0-275", 1000), Some((0, 275)));
        assert_eq!(byte_range("bytes=276-", 1000), Some((276, 999)));
        assert_eq!(byte_range("bytes=-10", 1000), Some((990, 999)));
        assert_eq!(byte_range("bytes=900-5000", 1000), Some((900, 999)));
        assert_eq!(byte_range("bytes=1000-", 1000), None);
        assert_eq!(byte_range("bytes=0-0", 0), None);
        assert_eq!(byte_range("lines=0-1", 1000), None);
    }

    #[test]
    fn multipart_file_part() {
        let b = "--------BOUNDARY--------0DE1";
        let body = [
            format!("--{b}\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\nk\r\n").into_bytes(),
            format!("--{b}\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n").into_bytes(),
            b"isle\r\n\xff".to_vec(),
            format!("\r\n--{b}--\r\n").into_bytes(),
        ]
        .concat();
        assert_eq!(multipart_file(&body, b), Some(&b"isle\r\n\xff"[..]));
        assert_eq!(multipart_file(b"no parts", b), None);
    }

    #[tokio::test]
    async fn datastore_files_stay_with_their_game() {
        let root = std::env::temp_dir().join(format!("rustendo-ds-{}", util::random_u64()));
        let acnh = root.join("acnh");
        let app = routes(Arc::new(Transfers { data: root.clone(), key: Some("secret".into()), account_host: None }));
        let send = |method: &str, uri: String| {
            let req = axum::http::Request::builder().method(method).uri(uri).body(Body::from("ghost")).unwrap();
            let app = app.clone();
            async move { app.oneshot(req).await.unwrap().status() }
        };
        let sig = |op: &str| datastore::sign("secret", op, 5, 0);
        assert_eq!(send("PUT", format!("/datastore/mk8dx/5/0/{}", sig("mk8dx/put"))).await, StatusCode::OK);
        assert_eq!(std::fs::read(datastore::part_path(&root.join("mk8dx"), 5, 0)).unwrap(), b"ghost");
        assert!(!datastore::part_path(&acnh, 5, 0).exists(), "not in ACNH's folder");
        // ACNH's signature does not open another game's object, nor the other way round.
        assert_eq!(send("PUT", format!("/datastore/mk8dx/5/0/{}", sig("put"))).await, StatusCode::NOT_FOUND);
        assert_eq!(send("PUT", format!("/datastore/5/0/{}", sig("mk8dx/put"))).await, StatusCode::NOT_FOUND);
        std::fs::rename(datastore::part_path(&root.join("mk8dx"), 5, 0), datastore::file_path(&root.join("mk8dx"), 5)).unwrap();
        assert_eq!(send("GET", format!("/datastore/mk8dx/5/0/{}", sig("mk8dx/get"))).await, StatusCode::OK);
        assert_eq!(send("GET", format!("/datastore/5/0/{}", sig("get"))).await, StatusCode::NOT_FOUND, "ACNH has no object 5");
        // ACNH's own URLs, unchanged: upload, then a ranged read of the file.
        assert_eq!(send("PUT", format!("/datastore/5/0/{}", sig("put"))).await, StatusCode::OK);
        std::fs::rename(datastore::part_path(&acnh, 5, 0), datastore::file_path(&acnh, 5)).unwrap();
        assert_eq!(send("GET", format!("/datastore/5/0/{}", sig("get"))).await, StatusCode::OK);
        let _ = std::fs::remove_dir_all(&root);
    }
}
