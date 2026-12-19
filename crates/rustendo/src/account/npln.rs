//! The NPLN online bootstrap the console runs after the vermillion device gate (vermillion.rs),
//! before it will offer the Nintendo Account link: the licence service (`dragons.*`), the push/login
//! service (`val.*.penne.srv`) and the eShop device content (`beach.*.eshop`). A 404 on any of these
//! stalls the bootstrap and the console shows 2124-4798, so each is answered with the smallest shape
//! that lets the loop finish. Hosts are routed here by the sni-router and gated per handler.
//!
//! shortcut: `login_tickets` names a `frontline_fqdn` the console opens a persistent push connection
//! to; that frontline (`fro-`) is not stood up, so in-game NPNS push does not work yet. It is *not*
//! needed for the account link (which uses only the REST hosts here plus account/dauth); stand up a
//! frontline service only if in-game push is needed. The elicense/eShop lists are empty ("you own
//! none"): fill them from a real catalog if online entitlements are ever served.

use super::*;
use axum::{body::Bytes, http::header, response::Response};

/// The persistent-connection frontline the console is told to open after login. Not served yet.
const FRONTLINE: &str = "fro-3.hac.lp1.penne.srv.nintendo.net";

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        // dragons: the licence service.
        .route("/v2/contents_authorization_token_for_aauth/issue", post(contents_authorization_token))
        .route("/v2/elicense_archives/publish", post(elicense_archives))
        .route("/v2/rights/publish_device_linked_elicenses", post(elicense_archives))
        .route("/v2/elicense_archives/{id}/report", post(empty_obj).put(empty_obj))
        .route("/v2/penne_id", post(penne_id).put(penne_id))
        .route("/v2/rights/available_elicenses", post(available_elicenses))
        .route("/v2/elicenses/exercise", post(exercise))
        .route("/v2/elicenses/migration_state", get(migration_state).post(migration_state))
        // god: push notification registration during account linking. A 404 fails the link.
        .route("/v1/accounts/{account}/notification_tokens", post(notification_tokens))
        .route("/v1/accounts/{account}/links", post(account_links))
        // val: penne login.
        .route("/v1/login_tickets", post(login_tickets))
        .route("/v1/frontlines", post(frontlines).get(frontlines))
        // beach: eShop device content.
        .route("/v1/devices/digital_bundle/contents", get(digital_bundle))
}

fn host(h: &HeaderMap) -> String {
    h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase()
}

/// Only answer when the request arrived on one of this stage's hosts; otherwise 404 so a stray
/// request from another redirected host is logged rather than silently answered.
fn gate(h: &HeaderMap, prefix: &str) -> bool {
    host(h).starts_with(prefix)
}

fn deny() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// The AAuth `cert` the console fetches from the licence service before an application_auth_token.
/// A 404 here is 2124-4798, shown before the Nintendo Account login (dismissable, but better gone).
/// Shape and signing follow nextendo's dragons issue endpoint: a JWT whose `jku`/`kid` point at the
/// acert key set (dauth's /keys serves ACERT_KID under the one signing key), so the console verifies
/// it against the same key as the aauth token.
async fn contents_authorization_token(State(app): S, headers: HeaderMap) -> Response {
    if !gate(&headers, "dragons.") {
        return deny();
    }
    let app_id = headers
        .get("nintendo-application-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or("0100f8f0000a2000")
        .to_string();
    let device = "rustendo-device";
    let serial = crate::dauth::console_serial(device);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
    let token = app.keys.sign_value(
        &json!({
            "sub": app_id, "iss": "dragons.hac.lp1.dragons.nintendo.net",
            "iat": now - 600, "exp": now + 86400, "jti": random_token(16),
            "typ": "contents_authorization_token",
            "nintendo": { "ai": app_id, "di": device, "sn": serial },
        }),
        Some("https://acert-lp1.ndas.srv.nintendo.net/keys"),
        Some(crate::dauth::ACERT_KID),
    );
    match token {
        Ok(t) => Json(json!({ "contents_authorization_token": t })).into_response(),
        Err(e) => {
            tracing::error!(target: "npln", error = %e, "contents_authorization_token sign failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Nothing to verify: an empty archive list means no licence archive is pending.
async fn elicense_archives(headers: HeaderMap) -> Response {
    if !gate(&headers, "dragons.") {
        return deny();
    }
    Json(json!({ "elicense_archives": [] })).into_response()
}

async fn empty_obj(headers: HeaderMap) -> Response {
    if !gate(&headers, "dragons.") {
        return deny();
    }
    Json(json!({})).into_response()
}

/// Mints a device-scoped penne credential. The console carries its own id across the rest of the
/// bootstrap; the pair is returned in the shape the console reads.
async fn penne_id(headers: HeaderMap) -> Response {
    if !gate(&headers, "dragons.") {
        return deny();
    }
    Json(json!({ "id": format!("nxd{:016x}{:016x}", random_u64(), random_u64()), "password": random_token(24) })).into_response()
}

/// Account notification token the console registers while linking. The console only needs a token
/// back; a 404 here fails the link with the generic "could not be linked" error.
async fn notification_tokens(headers: HeaderMap) -> Response {
    if !gate(&headers, "god.") {
        return deny();
    }
    Json(json!({ "notification_token": random_token(18) })).into_response()
}

/// Bind the console profile to the NSA named in the nsa_id_token (its `sub`). The final link step;
/// a 404 here fails it with the generic "could not be linked" error.
async fn account_links(headers: HeaderMap, body: Bytes) -> Response {
    if !gate(&headers, "god.") {
        return deny();
    }
    let input: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let nsa = input["nsa_id_token"]
        .as_str()
        .and_then(|t| t.split('.').nth(1))
        .and_then(|p| base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, p).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["sub"].as_str().map(String::from))
        .unwrap_or_default();
    Json(json!({ "nsa_id": nsa })).into_response()
}

/// Which of the requested rights have an elicense available: none.
async fn available_elicenses(headers: HeaderMap) -> Response {
    if !gate(&headers, "dragons.") {
        return deny();
    }
    Json(json!({ "elicenses": [] })).into_response()
}

/// Exercising a licence is the online-eligibility gate: the real server answers 200 with an empty
/// body, and a 404 makes the system conclude "no right to play online". 200 is the grant.
async fn exercise(headers: HeaderMap) -> Response {
    if !gate(&headers, "dragons.") {
        return deny();
    }
    StatusCode::OK.into_response()
}

async fn migration_state(headers: HeaderMap) -> Response {
    if !gate(&headers, "dragons.") {
        return deny();
    }
    Json(json!({ "state": "COMPLETED", "migration_state": "NONE" })).into_response()
}

/// Horizon validates every child of this object before accepting a login; the defaults keep the
/// persistent-connection setup from failing even on a successful HTTP reply.
fn conn_params() -> Value {
    json!({
        "awake": { "count": 2, "idle": 60, "interval": 10, "disable": false },
        "sleep": { "count": 1440, "idle": 60, "interval": 10, "disable": true },
        "ignore_rst": true, "retry_count": 2, "wait_sec": 3600,
        "wowl_timeout": 410, "rtt_max": 300,
    })
}

/// penne login: issues a login ticket. The id+password the console presents are adopted as-is (the
/// frontline that would check the ticket is not served yet).
async fn login_tickets(headers: HeaderMap) -> Response {
    if !gate(&headers, "val.") {
        return deny();
    }
    let issued = now() as i64;
    let ttl = 4 * 24 * 3600i64;
    let expires = issued + ttl;
    let ticket = random_token(48);
    let body = Json(json!({
        "expires_at": expires, "issued_at": issued, "frontline_fqdn": FRONTLINE,
        "persistent_connection_params_simple": conn_params(), "ticket": ticket,
    }));
    ([(axum::http::header::HeaderName::from_static("x-loginticket-ttl"), ttl.to_string())], body).into_response()
}

async fn frontlines(headers: HeaderMap) -> Response {
    if !gate(&headers, "val.") {
        return deny();
    }
    Json(json!({
        "current_time": now() as i64, "frontline_fqdn": FRONTLINE,
        "persistent_connection_params_simple": conn_params(),
    })).into_response()
}

/// eShop device content: this network sells nothing, so the device owns no digital bundle contents.
async fn digital_bundle(headers: HeaderMap) -> Response {
    if !gate(&headers, "beach.") {
        return deny();
    }
    Json(json!({ "contents": [] })).into_response()
}

/// The frontline body: emits one `HandoverResult(0)` frame (the single message the console reads on
/// connect, with a 70s deadline — silence or any other message fails the connection), which also
/// flushes the 200 so the console sees it accepted; then holds open with no further content until
/// the console disconnects, when axum drops it and the connection closes. Deliberately silent after
/// the handover: the console parses this stream as length-prefixed push frames, so a newline-byte
/// "keepalive" would be read as a frame length and desync the parser. nginx keeps the idle
/// connection open via a long read timeout.
struct Frontline {
    sent: bool,
}

impl futures_core::Stream for Frontline {
    type Item = Result<axum::body::Bytes, std::convert::Infallible>;
    fn poll_next(mut self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> {
        if self.sent {
            std::task::Poll::Pending
        } else {
            self.sent = true;
            std::task::Poll::Ready(Some(Ok(super::penne_proto::handover_frame().into())))
        }
    }
}

/// The held-open frontline response for `fro-N.hac.lp1.penne.srv`: 200 octet-stream, the
/// HandoverResult(0) frame, then held open until the console disconnects.
///
/// shortcut: only the handover frame is sent; no push frames (room codes) are delivered yet. Push a
/// real length-prefixed frame from here once a capture of one exists; the lifecycle is unchanged.
fn frontline_response() -> Response {
    (
        [(header::CONTENT_TYPE, "application/octet-stream")],
        axum::body::Body::from_stream(Frontline { sent: false }),
    )
        .into_response()
}

/// Intercepts any request on a `fro-` host before route matching and holds it open as the frontline,
/// whatever path or method the console uses (its frontline path is not captured). Every other host
/// falls through to normal routing.
/// The console reports its last frontline attempt back on its Penne-family requests: `X-Fro-Result`
/// is the result code it recorded, `X-Login-Try` how many times it has tried, `X-Npc`/`X-Execution`
/// its own state counters. Logged whenever not the all-zero value, so the console tells us directly
/// why a login or frontline failed.
fn log_fro_result(headers: &HeaderMap) {
    let h = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    let fro = h("x-fro-result");
    if !fro.is_empty() && fro != "000-0000" {
        tracing::info!(target: "nalink", fro_result = %fro, login_try = %h("x-login-try"),
            npc = %h("x-npc"), execution = %h("x-execution"), host = %host(headers),
            "console reports last frontline result");
    }
}

pub(super) async fn frontline_intercept(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    log_fro_result(req.headers());
    let fro = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).is_some_and(|h| h.to_ascii_lowercase().starts_with("fro-"));
    if fro {
        tracing::info!(target: "nalink", host = %host(req.headers()), uri = %req.uri(), "penne frontline held open");
        frontline_response()
    } else {
        next.run(req).await
    }
}
