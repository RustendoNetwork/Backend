//! Device and application authentication (dauth / aauth hosts). Rustendo self-signs: any
//! device or title that asks gets a token, because without console keys the request MACs and
//! client certificates cannot be checked. Accounts are what gets protected (see account.rs).

use crate::{
    http::{ApiResult, serve},
    keys::{Claims, Keys},
    util::{env, random_bytes, random_token},
};
use axum::{Form, Json, Router, extract::State, http::HeaderMap, http::StatusCode, routing::{get, post}};
use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc};

const DAY: u64 = 86400;

/// The `x5t#S256` the console's own tokens carry; a real BaaS relays it into the anonymous access
/// token, so the value dauth signs and the one BaaS relays must agree. We only sign it.
const DEVICE_THUMBPRINT: &str = "lkYHqHf2uXjNZ2UeDnW83GT_wa3-dH1KtPLVgxao3Rs";

/// Distinct kids for the aauth and device tokens. One key signs everything, but the console binds a
/// kid to its issuer and rejects a kid it has seen under another issuer, so acert (aauth) and dcert
/// (device) each get their own, both served at dauth's `/keys`.
pub(crate) const ACERT_KID: &str = "rustendo-acert-1";
const DCERT_KID: &str = "rustendo-dcert-1";

/// The console's own device id out of the SDK User-Agent
/// (`NintendoSDK Firmware/<ver> (platform:NX; did:<hex>; eid:lp1)`); falls back to a constant when
/// a console carries no `did:`, so every such console shares one id rather than none.
fn did_from_ua(headers: &HeaderMap) -> String {
    let ua = headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let did = ua.split_once("did:").map(|(_, rest)| rest.split([';', ' ', ')']).next().unwrap_or("")).unwrap_or("");
    if did.is_empty() { "rustendo-device".to_string() } else { did.to_string() }
}

/// A stable per-console serial, shaped like the one the console puts in its own headers (three
/// letters, eleven digits). The real service reads it off the console certificate; with no PRODINFO
/// we derive it from the device id. An empty serial travels into the BaaS access token and the
/// console rejects the result, so it is never empty.
pub(crate) fn console_serial(device_id: &str) -> String {
    let sum = Sha256::digest(format!("serial:{device_id}").as_bytes());
    let n = u64::from_be_bytes(sum[..8].try_into().unwrap()) % 100_000_000_000;
    format!("XKJ{n:011}")
}

/// The device auth token the console reads: `sub` is the device id, `nintendo.sn` the serial, and
/// `aud`/`client_id` the title it was issued to. Carries the fields `Claims::verify` needs (`typ`,
/// `exp`) so `account` can still verify it when the console replays it as `device_authentication_token`.
fn device_token(keys: &Keys, device_id: &str, client_id: &str) -> anyhow::Result<String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    keys.sign_value(
        &json!({
            "iss": "dauth-lp1.ndas.srv.nintendo.net",
            "jti": random_token(16),
            "iat": now - 600,
            "exp": now + DAY as i64,
            "sub": device_id,
            "aud": client_id,
            "typ": "device_auth_token",
            "client_id": client_id,
            "nintendo": {
                "sn": console_serial(device_id), "did": device_id, "pc": "HAC", "dt": "NX Prod 1",
                "ist": false, "esv": STANDARD.encode(random_bytes(33)), "x5t#S256": DEVICE_THUMBPRINT,
            },
        }),
        Some("https://dcert-lp1.ndas.srv.nintendo.net/keys"),
        Some(DCERT_KID),
    )
}

pub async fn run() -> anyhow::Result<()> {
    serve("dauth", router(Arc::new(Keys::load()?)), env("DAUTH_LISTEN", "[::]:8001"), "DAUTH").await
}

fn router(keys: Arc<Keys>) -> Router {
    // `{ver}` accepts every API revision (v3..v8 seen across firmware versions).
    Router::new()
        .route("/{ver}/challenge", post(challenge))
        .route("/{ver}/device_auth_token", post(device_auth_token))
        .route("/{ver}/device_auth_tokens", post(device_auth_tokens))
        .route("/{ver}/edge_token", post(edge_token))
        .route("/{ver}/edge_tokens", post(edge_tokens))
        .route("/{ver}/application_auth_token", post(application_auth_token))
        // acert/dcert key sets: the console fetches these (the aauth token's and device token's jku)
        // to verify those tokens' signatures. Both hosts route here and serve our one JWKS.
        .route("/keys", get(jwks))
        .with_state(keys)
        .merge(crate::znc::routes()) // (Switch Online app room service: same console-facing listener)
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(axum::middleware::from_fn(log_request))
}

/// One line per request with its status: a console shows a refusal here only as a 2124 code.
async fn log_request(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let host = req.headers().get(axum::http::header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("").to_string();
    let (method, path) = (req.method().clone(), req.uri().path().to_string());
    let reply = next.run(req).await;
    tracing::info!(target: "nalink", status = reply.status().as_u16(), %method, host, path, "dauth req");
    reply
}

type Fields = Form<HashMap<String, String>>;

fn parse_key_generation(body: &[u8]) -> String {
    let text = std::str::from_utf8(body).unwrap_or("").trim();
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        if let Some(kg) = v.get("key_generation") {
            return match kg {
                Value::String(s) if !s.is_empty() => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => "0".to_string(),
            };
        }
    }
    for pair in text.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "key_generation" && !v.is_empty() {
                return v.to_string();
            }
        }
    }
    "0".to_string()
}

fn build_challenge(key_generation: &str) -> Value {
    let challenge = random_token(35);
    let digest = Sha256::digest(format!("rustendo-dauth-challenge-data:{key_generation}").as_bytes());
    let data = URL_SAFE_NO_PAD.encode(&digest[..16]);
    json!({ "challenge": challenge, "data": data })
}

async fn challenge(body: axum::body::Bytes) -> Json<Value> {
    Json(build_challenge(&parse_key_generation(&body)))
}

/// The JWK set served at acert/dcert `/keys`, so the console can verify the aauth and device tokens.
async fn jwks(State(keys): State<Arc<Keys>>) -> Json<Value> {
    // acert and dcert share this route (both hosts -> dauth); serve the key under the default kid and
    // under each of acert/dcert's own kids, so every token's kid is found whichever host is fetched.
    let base = keys.jwks["keys"][0].clone();
    let with_kid = |kid: &str| {
        let mut k = base.clone();
        k["kid"] = Value::String(kid.to_string());
        k
    };
    Json(json!({ "keys": [base.clone(), with_kid(ACERT_KID), with_kid(DCERT_KID)] }))
}

fn field<'a>(f: &'a HashMap<String, String>, name: &str) -> &'a str {
    f.get(name).map(String::as_str).unwrap_or("")
}

async fn device_auth_token(State(keys): State<Arc<Keys>>, headers: HeaderMap, Form(f): Fields) -> ApiResult<Json<Value>> {
    let token = device_token(&keys, &did_from_ua(&headers), field(&f, "client_id"))?;
    Ok(Json(json!({ "device_auth_token": token, "expires_in": DAY })))
}

/// v8 (system 20.0.0+): one JSON request for several client ids, answered as a `results` list.
/// shortcut: the request layout is unconfirmed, so every `client_id` string anywhere in the body
/// is taken; fix the field names from a capture.
async fn device_auth_tokens(State(keys): State<Arc<Keys>>, headers: HeaderMap, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    tracing::info!(body = crate::util::json_shape(&body), "dauth v8 request");
    let device_id = did_from_ua(&headers);
    let mut ids = Vec::new();
    collect_client_ids(&body, &mut ids);
    let results = ids
        .iter()
        .map(|id| Ok(json!({ "client_id": id, "device_auth_token": device_token(&keys, &device_id, id)?, "expires_in": DAY })))
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(Json(json!({ "results": results })))
}

fn collect_client_ids(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                match (k.as_str(), v) {
                    ("client_id", Value::String(s)) if !out.contains(s) => out.push(s.clone()),
                    ("client_ids", Value::Array(a)) => a.iter().filter_map(Value::as_str).for_each(|s| if !out.iter().any(|o| o == s) { out.push(s.into()) }),
                    _ => collect_client_ids(v, out),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|v| collect_client_ids(v, out)),
        _ => {}
    }
}

async fn edge_token(State(keys): State<Arc<Keys>>, Form(f): Fields) -> ApiResult<Json<Value>> {
    let claims = Claims::new("edge_token", "device", field(&f, "client_id"), DAY, None);
    Ok(Json(json!({ "dtoken": keys.sign(&claims, None)?, "expires_in": DAY })))
}

/// v8 (system 20.0.0+): several edge (CDN) tokens in one JSON request, in the DAuth-Server wiki's
/// format. Nothing here checks them, so the hmac is random.
async fn edge_tokens(headers: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
    let (did, exp) = (did_from_ua(&headers), crate::util::now() + DAY);
    let sn = console_serial(&did);
    let results: Vec<Value> = body["token_requests"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            let hmac: String = random_bytes(32).iter().map(|b| format!("{b:02x}")).collect();
            let dtoken = format!("exp={exp}~acl=%2F%2A~data=sub={did}.sn={sn}.id={}~hmac={hmac}", random_token(16));
            json!({ "client_id": r["client_id"], "vendor_id": r["vendor_id"], "dtoken": dtoken, "expires_in": DAY })
        })
        .collect();
    Json(json!({ "results": results }))
}

/// Oldest version each title may sign in with (title id in either case, internal `vNNNNNN` number).
/// Titles not listed are not checked.
const MIN_VERSIONS: &[(&str, u32)] = &[
    ("01006f8002326000", 2228224), // Animal Crossing: New Horizons 3.0.3
    ("0100152000022000", 1507328),  // Mario Kart 8 Deluxe 4.0.1
    ("01006A800016E000", 2031616),  // Super Smash Bros. Ultimate 13.0.5
    ("0100C2500FC20000", 2883584), // Splatoon 3 12.0.1
    ("0100965017338000", 524288), // Super Mario Party Jamboree 2.4.0
];

/// `Some((got, min))` when the title is listed and the version is below its minimum.
fn outdated(application_id: &str, application_version: &str) -> Option<(u32, u32)> {
    let &(_, min) = MIN_VERSIONS.iter().find(|(t, _)| t.eq_ignore_ascii_case(application_id))?;
    // shortcut: assumes the console sends 8 hex digits (0x00220000 = 3.0.3); unconfirmed by a capture.
    // An unparsable version is let through so a wrong guess cannot lock every player out.
    let got = (application_version.len() == 8).then(|| u32::from_str_radix(application_version, 16).ok()).flatten();
    let Some(got) = got else {
        tracing::warn!(application_id, application_version, "version gate: unparsable version, allowed");
        return None;
    };
    (got < min).then_some((got, min))
}

async fn application_auth_token(State(keys): State<Arc<Keys>>, Form(f): Fields) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (id, ver) = (field(&f, "application_id"), field(&f, "application_version"));
    tracing::info!(target: "nalink", application_id = id, application_version = ver, "aauth: application_auth_token");
    if let Some((got, min)) = outdated(id, ver) {
        tracing::info!(application_id = id, got, min, "version gate: rejected outdated title");
        // AAuth error contract (AAuth-Server wiki): HTTP 400 with {"errors":[{"code","message"}]}.
        // A plain-text body is unparseable and shows 2124-4798 ("invalid error code") instead of the
        // clean update prompt (0111 -> 2124-4611).
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "errors": [{ "code": "0111", "message": "Application update is required." }] })),
        )
            .into_response();
    }
    let token = match application_token(&keys, id, ver) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(target: "nalink", error = %e, "aauth sign failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let id_lower = id.to_ascii_lowercase();
    let settings = if id_lower.len() == 16 && !id_lower.starts_with("010000000000") {
        json!([{ "nas:client_id": id_lower, "nas:redirect_uri": format!("npf{id_lower}://auth") }])
    } else {
        json!([])
    };
    Json(json!({
        "expires_in": DAY,
        "application_auth_token": token,
        "settings": settings,
        "online_play_policy": "MEMBERSHIP_REQUIRED",
        "policy_handler": "SYSTEM",
    }))
    .into_response()
}

/// The aauth token the console reads before talking to a game/BaaS server. Its `jku` is acert (not
/// dcert); `iss`/`nintendo` match the shape nn::account validates — a bare token fails the link with
/// 2124-4798. We sign everything with one key, so acert and dcert serve the same JWKS.
fn application_token(keys: &Keys, app_id: &str, app_ver: &str) -> anyhow::Result<String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let device = "rustendo-device";
    let serial = console_serial(device);
    let b64 = |n| URL_SAFE_NO_PAD.encode(random_bytes(n));
    keys.sign_value(
        &json!({
            "iss": "aauth-lp1.ndas.srv.nintendo.net", "jti": random_token(16),
            "iat": now - 600, "exp": now + DAY as i64, "sub": app_id, "typ": "application_auth_token",
            "dvc": { "di": device, "sn": serial },
            "nintendo": {
                "ai": app_id, "av": app_ver, "at": now, "edi": b64(60), "tbn": b64(16), "tbh": b64(32),
                "opp": "MEMBERSHIP_REQUIRED", "ph": "SYSTEM",
                "di": device, "sn": serial, "pc": "HAC", "dt": "NX Prod 1", "ist": false, "esv": b64(33),
            },
        }),
        Some("https://acert-lp1.ndas.srv.nintendo.net/keys"),
        Some(ACERT_KID),
    )
}

#[cfg(test)]
mod tests {
    use super::{build_challenge, collect_client_ids, console_serial, device_token, outdated, parse_key_generation};
    use crate::keys::Keys;
    use serde_json::json;

    // The console reads the device token's aud, nintendo.sn and type; account must still verify it
    // when the console replays it as device_authentication_token. An empty serial fails the link.
    #[test]
    fn device_token_verifies_and_carries_serial() {
        let dir = std::env::temp_dir().join(format!("rustendo-dauth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = Keys::from_file(&dir.join("k.pem")).unwrap();
        let t = device_token(&keys, "dev-123", "8f849b5d34778d8e").unwrap();
        let c = keys.verify(&t, "device_auth_token").expect("verifies as a device token");
        assert_eq!(c.aud, "8f849b5d34778d8e");
        let claims: serde_json::Value = {
            let p = t.split('.').nth(1).unwrap();
            serde_json::from_slice(&base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, p).unwrap()).unwrap()
        };
        assert_eq!(claims["nintendo"]["sn"], json!(console_serial("dev-123")));
        assert!(!console_serial("dev-123").is_empty());
        assert_ne!(console_serial("dev-123"), console_serial("dev-456"));
    }

    #[tokio::test]
    async fn v8_edge_tokens() {
        use tower::ServiceExt;
        let dir = std::env::temp_dir().join(format!("rustendo-dauth-edge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let app = super::router(std::sync::Arc::new(Keys::from_file(&dir.join("k.pem")).unwrap()));
        let body = json!({"token_requests": [{"client_id": "67bf9945b45248c6", "vendor_id": "akamai"}]});
        let req = axum::http::Request::post("/v8/edge_tokens").header("content-type", "application/json");
        let reply = app.oneshot(req.body(axum::body::Body::from(body.to_string())).unwrap()).await.unwrap();
        assert_eq!(reply.status(), 200);
        let v: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(reply.into_body(), 4096).await.unwrap()).unwrap();
        let r = &v["results"][0];
        assert_eq!((&r["client_id"], &r["vendor_id"]), (&json!("67bf9945b45248c6"), &json!("akamai")));
        assert!(r["dtoken"].as_str().unwrap().starts_with("exp="));
    }

    #[test]
    fn v8_challenge_format() {
        let is_b64url_nopad = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let c1 = build_challenge("18");
        let c2 = build_challenge("18");
        let c3 = build_challenge("19");
        let ch1 = c1["challenge"].as_str().unwrap();
        let d1 = c1["data"].as_str().unwrap();
        let d2 = c2["data"].as_str().unwrap();
        let d3 = c3["data"].as_str().unwrap();
        assert_eq!(ch1.len(), 47);
        assert_eq!(d1.len(), 22);
        assert!(is_b64url_nopad(ch1));
        assert!(is_b64url_nopad(d1));
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        assert_eq!(parse_key_generation(b"key_generation=18"), "18");
        assert_eq!(parse_key_generation(br#"{"key_generation":19}"#), "19");
        assert_eq!(parse_key_generation(b""), "0");
    }

    #[test]
    fn v8_client_ids() {
        let mut ids = Vec::new();
        collect_client_ids(&json!({"requests": [{"client_id": "8f849b5d34778d8e"}, {"client_id": "75fe236362ff5f8b"}], "client_ids": ["8f849b5d34778d8e", "81333c548b2e876d"]}), &mut ids);
        ids.sort();
        assert_eq!(ids, ["75fe236362ff5f8b", "81333c548b2e876d", "8f849b5d34778d8e"]);
    }

    #[test]
    fn version_gate() {
        assert_eq!(outdated("01006F8002326000", "00210000"), Some((0x210000, 2228224))); // 3.0.2-ish, too old
        assert_eq!(outdated("01006f8002326000", "00220000"), None); // 3.0.3 exactly
        assert_eq!(outdated("01006f8002326000", "00230000"), None);
        // Smash, listed in capitals: either case matches.
        assert_eq!(outdated("01006A800016E000", "001e0000"), Some((0x1e0000, 2031616))); // too old
        assert_eq!(outdated("01006a800016e000", "001e0000"), Some((0x1e0000, 2031616)));
        assert_eq!(outdated("01006a800016e000", "001f0000"), None); // 13.0.5
        assert_eq!(outdated("0100c2500fc20000", "002a0000"), Some((0x2a0000, 2883584))); // Splatoon 3 11.3.0
        assert_eq!(outdated("0100c2500fc20000", "002c0000"), None); // 12.0.1
        assert_eq!(outdated("0100965017338000", "00070000"), Some((0x70000, 524288))); // Jamboree, too old
        assert_eq!(outdated("0100965017338000", "00080000"), None); // 2.4.0
        assert_eq!(outdated("01006f8002326000", "2228224"), None); // unparsable: fail open
        assert_eq!(outdated("0100000000010000", "00000000"), None); // unlisted title
    }
}
