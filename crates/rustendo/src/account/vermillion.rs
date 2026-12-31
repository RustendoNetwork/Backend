//! The vermillion gateway (`gw.hac.<env>.vermillion.srv.nintendo.net`): the pre-gRPC REST
//! bootstrap a Switch 2 / NPLN title runs before it opens any gRPC connection, and the gate the
//! console's online bring-up (and the account link behind it) waits on. Stateless.
//!
//! The hard rule, from hardware traces: **no reply here may be a bare
//! 404 or `{}`** on a `gw.` host — either reads as "account setup failed" and the title restarts
//! its whole bootstrap with a fresh penne id, forever. An empty but correctly *shaped* answer is
//! fine; a 200 with the right envelope is what breaks the loop.

use super::*;
use axum::{extract::Path, http::header, response::Response, routing::any};
use base64::{Engine, engine::general_purpose::STANDARD};

/// Borealis routes `*.vermillion.srv.nintendo.net` here; these paths are unique to that host, so
/// gating on `gw.` only guards against another redirected host (accounts.nintendo.com) ever hitting
/// them. Not a `gw.` host → 404 so it is logged as unexpected rather than silently answered.
pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/v1/time", get(network_time))
        .route("/v1/ip", get(global_ip))
        .route("/v1/accounts/config", get(accounts_config))
        .route("/v1/accounts/vphyms", get(vphyms).post(vphyms).put(vphyms))
        // Family lending and nearby consoles: Rustendo has neither, said in the shape the console reads
        // (OpenPak nx-baas `internal/services/eshop_unserved.go`, AGPL-3.0-only; README Credits).
        .route("/v1/accounts/vphym-borrowers/candidates", any(|h: HeaderMap| none(h, json!({ "candidates": [] }))))
        .route("/v1/accounts/in-same-family", any(|h: HeaderMap| none(h, json!({ "inSameFamily": false }))))
        .route("/v1/nearness-checks", any(|h: HeaderMap| none(h, json!({ "nearnessChecks": [] }))))
        .route("/v1/devices/vermillion-device-id", get(vermillion_device_id))
        .route("/v1/devices/initialize", post(device_ack))
        .route("/v1/devices/{id}", get(device_get).put(device_ack).post(device_ack))
        .route("/v1/devices/{id}/penne_id/register", post(device_ack).put(device_ack))
}

async fn none(headers: HeaderMap, body: Value) -> Response {
    if !is_gw(&headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(body).into_response()
}

/// `api.hac.<env>.ctest.srv.nintendo.net/v1/time`, where the console sets its network clock; Splatoon 3 does not sign in
/// without it. Firmware 23 takes only this one key, as a string of milliseconds (OpenPak nx-baas
/// `internal/services/netdiag.go`, AGPL-3.0-only; README Credits).
async fn network_time(headers: HeaderMap) -> Response {
    if !is_ctest(&headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
    ([(header::CACHE_CONTROL, "no-store")], Json(json!({ "unixtime": ms.to_string() }))).into_response()
}

/// `api.hac.<env>.ctest.srv.nintendo.net/v1/ip`: qlaunch expects a JSON object with the single
/// key `global_ip` (IPv4 string <= 15 chars). Extra keys abort parsing.
/// Prefers the client address observed by `App::client_ip`; falls back to `RUSTENDO_PUBLIC_IP`
/// when that address is loopback, private, link-local, unspecified, or IPv6 (e.g. behind `sni-router`).
async fn global_ip(
    State(app): S,
    axum::extract::ConnectInfo(PeerAddr(peer)): axum::extract::ConnectInfo<PeerAddr>,
    headers: HeaderMap,
) -> Response {
    if !is_ctest(&headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let client = app.client_ip(peer.ip(), &headers);
    let ip = resolve_global_ip(client, &crate::util::env("RUSTENDO_PUBLIC_IP", "127.0.0.1"));
    ([(header::CACHE_CONTROL, "no-store")], Json(json!({ "global_ip": ip }))).into_response()
}

fn resolve_global_ip(client: std::net::IpAddr, fallback_env: &str) -> String {
    if let std::net::IpAddr::V4(v4) = client.to_canonical()
        && !v4.is_loopback()
        && !v4.is_private()
        && !v4.is_link_local()
        && !v4.is_unspecified()
        && !v4.is_broadcast()
        && !v4.is_multicast()
    {
        return v4.to_string();
    }
    parse_public_ipv4(fallback_env)
}

fn parse_public_ipv4(raw: &str) -> String {
    match raw.trim().parse::<std::net::Ipv4Addr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => {
            tracing::warn!(target: "nalink", raw, "vermillion: invalid RUSTENDO_PUBLIC_IP, falling back to 127.0.0.1");
            "127.0.0.1".to_string()
        }
    }
}

fn host(h: &HeaderMap) -> String {
    h.get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(':').next().unwrap_or(s))
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn is_ctest(h: &HeaderMap) -> bool {
    host(h).ends_with(".ctest.srv.nintendo.net")
}

fn is_gw(h: &HeaderMap) -> bool {
    host(h).starts_with("gw.")
}

/// `{"payload": "<base64 of the inner object's JSON>"}`, how the vermillion account endpoints wrap
/// their body. The inner object may be empty; the envelope is what the title needs.
fn envelope(inner: Value) -> Json<Value> {
    let b = serde_json::to_vec(&inner).unwrap_or_default();
    Json(json!({ "payload": STANDARD.encode(b) }))
}

/// The online-licence gate. `is_available: false` parks the game at the lobby (2321-4992).
async fn accounts_config(headers: HeaderMap) -> Response {
    if !is_gw(&headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    tracing::info!(target: "nalink", host = %host(&headers), "vermillion accounts/config -> online_license available");
    envelope(json!({ "online_license": { "is_available": true } })).into_response()
}

/// Virtual-card (vphym) family lending. Rustendo has no families; the empty-but-enveloped 200 keeps
/// the bootstrap from restarting. A 404 here loops forever.
async fn vphyms(headers: HeaderMap) -> Response {
    if !is_gw(&headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    tracing::info!(target: "nalink", host = %host(&headers), "vermillion accounts/vphyms -> empty envelope");
    envelope(json!({})).into_response()
}

/// `GET /v1/devices/vermillion-device-id` — the earliest defect in the bootstrap: the client stores
/// the decoded 16 bytes as its device identity and uses the string as a URL path segment, so the
/// key must be camelCase, the value 16 bytes base64, and the encoding must contain no `/`.
async fn vermillion_device_id(headers: HeaderMap) -> Response {
    if !is_gw(&headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let did = device_id_from_ua(headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or(""));
    let id = derive_device_id(&did);
    tracing::info!(target: "nalink", host = %host(&headers), "vermillion device-id -> issued");
    Json(json!({ "vermillionDeviceId": id })).into_response()
}

/// `PUT`/`POST /v1/devices/...` (initialize, penne_id/register, a device record): acknowledged with
/// 204. The console carries its own state; nothing is stored here. Consoles send penne_id/register to
/// the eShop's `beach.` host.
/// shortcut: the 204 is a guess for `beach.`, change it if a console still refuses the reply.
async fn device_ack(headers: HeaderMap) -> Response {
    if !is_gw(&headers) && !host(&headers).starts_with("beach.") {
        return StatusCode::NOT_FOUND.into_response();
    }
    tracing::info!(target: "nalink", host = %host(&headers), "vermillion device write -> 204");
    StatusCode::NO_CONTENT.into_response()
}

/// `GET /v1/devices/<id>`: an existing device reads back as an empty-but-shaped object (not 404).
async fn device_get(headers: HeaderMap, Path(_id): Path<String>) -> Response {
    if !is_gw(&headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(json!({})).into_response()
}

/// The console's own device id out of the SDK User-Agent:
/// `NintendoSDK Firmware/<ver> (platform:NX; did:<hex>; eid:lp1)`.
fn device_id_from_ua(ua: &str) -> String {
    let Some(i) = ua.find("did:") else { return String::new() };
    let rest = &ua[i + 4..];
    rest.split(|c| c == ';' || c == ' ' || c == ')').next().unwrap_or("").to_string()
}

/// 16 bytes, base64, derived (not stored) from the console's own device id so it is stable across
/// reboots with no state. Re-derive with a counter until the base64 has no `/` (the client uses it
/// as a URL path segment; a `/` crashes it).
fn derive_device_id(did: &str) -> String {
    use sha2::{Digest, Sha256};
    for i in 0.. {
        let sum = Sha256::digest(format!("rustendo/vermillion-device-id/{did}/{i}").as_bytes());
        let v = STANDARD.encode(&sum[..16]);
        if !v.contains('/') {
            return v;
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctest_host_and_ipv4_validation() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "API.HAC.LP1.CTEST.SRV.NINTENDO.NET:443".parse().unwrap());
        assert!(is_ctest(&h));
        h.insert(header::HOST, "evil.ctest.example.com".parse().unwrap());
        assert!(!is_ctest(&h));
        assert_eq!(parse_public_ipv4(" 203.0.113.10 "), "203.0.113.10");
        assert_eq!(parse_public_ipv4("not-an-ip"), "127.0.0.1");
        assert_eq!(parse_public_ipv4("::1"), "127.0.0.1");
    }

    #[test]
    fn resolve_global_ip_prefers_public_client_and_falls_back() {
        assert_eq!(resolve_global_ip("198.51.100.7".parse().unwrap(), "203.0.113.10"), "198.51.100.7");
        assert_eq!(resolve_global_ip("::ffff:198.51.100.8".parse().unwrap(), "203.0.113.10"), "198.51.100.8");
        assert_eq!(resolve_global_ip("127.0.0.1".parse().unwrap(), "203.0.113.10"), "203.0.113.10");
        assert_eq!(resolve_global_ip("10.0.0.5".parse().unwrap(), "203.0.113.10"), "203.0.113.10");
        assert_eq!(resolve_global_ip("192.168.1.20".parse().unwrap(), "203.0.113.10"), "203.0.113.10");
        assert_eq!(resolve_global_ip("2001:db8::1".parse().unwrap(), "203.0.113.10"), "203.0.113.10");
        assert_eq!(resolve_global_ip("127.0.0.1".parse().unwrap(), "not-an-ip"), "127.0.0.1");
    }

    #[tokio::test]
    async fn global_ip_endpoint_shape_and_host_check() {
        let dir = std::env::temp_dir().join(format!("rustendo-vermillion-test-{}", random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let app = Arc::new(App {
            db: JsonStore::open_file(dir.join("accounts.json")).unwrap(),
            keys: Keys::from_file(&dir.join("k.pem")).unwrap(),
            presence: Mutex::default(),
            online_play: Mutex::default(),
            online: Mutex::default(),
            lobbies: Mutex::default(),
            internal_key: None,
            login_failures: Mutex::default(),
            attempts: Mutex::default(),
            trusted_proxies: parse_nets("test", "127.0.0.1,::1").unwrap(),
            require_verified_email: false,
            base_url: String::new(),
            consoles: Mutex::default(),
            jku: DEFAULT_JKU.into(),
            secure_cookie: false,
            saves: dir.join("saves"),
        });
        let peer = axum::extract::ConnectInfo(PeerAddr(std::net::SocketAddr::from(([198, 51, 100, 42], 12345))));

        let mut h = HeaderMap::new();
        h.insert(header::HOST, "evil.example.com".parse().unwrap());
        assert_eq!(global_ip(State(app.clone()), peer, h).await.status(), StatusCode::NOT_FOUND);

        let mut h = HeaderMap::new();
        h.insert(header::HOST, "api.hac.lp1.ctest.srv.nintendo.net".parse().unwrap());
        let resp = global_ip(State(app), peer, h).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        let bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        let obj = v.as_object().unwrap();
        assert_eq!(obj.len(), 1);
        assert_eq!(obj["global_ip"], "198.51.100.42");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
