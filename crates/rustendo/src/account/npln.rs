//! The NPLN online bootstrap the console runs after the vermillion device gate (vermillion.rs),
//! before it will offer the Nintendo Account link: the licence service (`dragons.*`), the push/login
//! service (`val.*.penne.srv`) and the eShop device content (`beach.*.eshop`). A 404 on any of these
//! stalls the bootstrap and the console shows 2124-4798, so each is answered with the smallest shape
//! that lets the loop finish. Hosts are routed here by the sni-router and gated per handler.
//!
//! `login_tickets` names a `frontline_fqdn` the console then opens a persistent push connection to;
//! that frontline is penne.rs.
//!
//! shortcut: the elicense/eShop lists are empty ("you own none"): fill them from a real catalog if
//! online entitlements are ever served.

use super::*;
use axum::{body::Bytes, http::header, response::Response, routing::any};

/// The persistent-connection frontline the console is told to open after login (penne.rs).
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
        // Success is an empty reply too (Dragons-Servers wiki), and there are no licences to revoke.
        .route("/v2/elicenses/revoke", post(exercise))
        .route("/v2/elicenses/revoke_all", post(exercise))
        .route("/v2/elicenses/migration_state", get(migration_state).post(migration_state))
        // god: push notification registration during account linking. A 404 fails the link.
        // `any`: the console also PATCHes `links` shortly after linking, and a console that linked before
        // may ask in ways the wiki does not list. A 405 here is the suspected cause of 2259-6405.
        .route("/v1/penne_ids", any(penne_ids))
        .route("/v1/accounts/{account}/notification_tokens", any(notification_tokens))
        .route("/v1/accounts/{account}/links", any(account_links).delete(unlink))
        .route("/v1/accounts/{account}", axum::routing::delete(delete_account))
        // val: penne login.
        .route("/v1/login_tickets", any(login_tickets))
        .route("/v1/frontlines", any(frontlines))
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
    new_penne_id()
}

/// The console's own Penne registration (`god.`), made before it asks for a login ticket. A 404
/// here leaves the console without a penne id and it fails with 2154-5404. Same shape as above.
async fn penne_ids(headers: HeaderMap, body: Bytes) -> Response {
    if !gate(&headers, "god.") {
        return deny();
    }
    // The request is `Authorization: Bearer <JWT>` with an empty JSON body (2026-12-20 capture).
    // shortcut: logs the bearer's unverified iss/sub so a console that stops after this call (new
    // profiles, 2154-7023) can be matched to its `baas: user created` line. Drop once explained.
    let claims = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(|t| t.split('.').nth(1))
        .and_then(|p| base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, p).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or_default();
    let claim = |k: &str| claims[k].as_str().unwrap_or("").to_string();
    tracing::info!(target: "penne", iss = %claim("iss"), sub = %claim("sub"), len = body.len(), "penne_ids request");
    new_penne_id()
}

/// The console validates these shapes when it stores them in `penne_persistent.bin`: the id is
/// `p` plus 32 lowercase alphanumeric characters, and the password is 32 lowercase alphanumeric
/// characters. A console may reject a malformed pair right after `/v1/penne_ids` with 2154-7023.
fn new_penne_id() -> Response {
    Json(json!({ "id": format!("p{}", penne_random(32)), "password": penne_random(32) })).into_response()
}

fn penne_random(n: usize) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(n);
    // Reject bytes >= 252 so every character is equally likely.
    while out.len() < n {
        for b in random_bytes(64) {
            if b < 252 {
                out.push(ALPHABET[(b % 36) as usize] as char);
                if out.len() == n {
                    break;
                }
            }
        }
    }
    out
}

/// Account notification token the console registers while linking. The console only needs a token
/// back; a 404 here fails the link with the generic "could not be linked" error.
/// The token is 36 hex digits, as the console receives from the real service.
async fn notification_tokens(headers: HeaderMap) -> Response {
    if !gate(&headers, "god.") {
        return deny();
    }
    let token: String = random_bytes(18).iter().map(|b| format!("{b:02x}")).collect();
    Json(json!({ "notification_token": token })).into_response()
}

/// `DELETE /v1/accounts/<id>/links` `{penne_id, password}`: the console unlinks an account. Forgets
/// the link so push stops; answers with the NSA it was linked to.
async fn unlink(State(app): S, Path(account): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    if !gate(&headers, "god.") {
        return deny();
    }
    let nsa = forget_link(&app, &account, body_field(&body, "penne_id")).unwrap_or_default();
    Json(json!({ "nsa_id": nsa })).into_response()
}

/// `DELETE /v1/accounts/<id>` `{penne_id}`: the console removes the account from Penne.
async fn delete_account(State(app): S, Path(account): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    if !gate(&headers, "god.") {
        return deny();
    }
    forget_link(&app, &account, body_field(&body, "penne_id"));
    Json(json!({ "result": "ok" })).into_response()
}

/// Drops one console account's link (under its penne id, or any when the body named none) and
/// returns the NSA it pointed at.
fn forget_link(app: &App, account: &str, penne: Option<String>) -> Option<String> {
    let account = account.to_ascii_lowercase();
    let removed = app.db.write(|d| {
        let mut nsa = None;
        for (p, links) in d.penne_links.iter_mut() {
            if penne.as_ref().is_none_or(|want| want == p) {
                nsa = links.remove(&account).or(nsa);
            }
        }
        d.penne_links.retain(|_, links| !links.is_empty());
        nsa
    });
    removed.unwrap_or_else(|e| {
        tracing::error!(target: "penne", error = %e, "removing penne link failed");
        None
    })
}

/// Bind the console profile to the NSA named in the nsa_id_token (its `sub`). The final link step;
/// a 404 here fails it with the generic "could not be linked" error.
///
/// Also remembers which console account (the path id) on which penne registration is this NSA, so
/// friend events for it reach that console's frontline (penne.rs). Those events and the friends'
/// presence are private, so only a BaaS id_token signed here makes a link.
async fn account_links(State(app): S, Path(account): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    if !gate(&headers, "god.") {
        return deny();
    }
    let token = body_field(&body, "nsa_id_token").unwrap_or_default();
    let penne = body_field(&body, "penne_id");
    let Some(nsa) = app.keys.verify(&token, "id_token").map(|c| c.sub) else {
        // An update without a token (PATCH) is about the link already there.
        let known = app.db.read(|d| d.penne_links.get(penne.as_ref()?)?.get(&account.to_ascii_lowercase()).cloned());
        tracing::warn!(target: "penne", %account, has_token = !token.is_empty(), known = known.is_some(), "account link without a valid nsa token; push will not reach it unless known");
        let claimed = token.split('.').nth(1).and_then(|p| base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, p).ok());
        let claimed = claimed.and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v["sub"].as_str().map(String::from));
        return Json(json!({ "nsa_id": known.or(claimed).unwrap_or_default() })).into_response();
    };
    // shortcut: field name `penne_id` is from public docs, not a capture; a miss is logged, and only
    // costs push for this console.
    match penne {
        Some(penne) if !nsa.is_empty() && account.len() == 32 && account.bytes().all(|b| b.is_ascii_hexdigit()) => {
            let account = account.to_ascii_lowercase();
            if let Err(e) = app.db.write(|d| d.penne_links.entry(penne).or_default().insert(account, nsa.clone())) {
                tracing::error!(target: "penne", error = %e, "saving penne link failed");
            }
        }
        _ => tracing::warn!(target: "penne", %account, "account link without penne id or nsa; push will not reach it"),
    }
    Json(json!({ "nsa_id": nsa })).into_response()
}

/// A string field of a JSON or form-encoded request body.
fn body_field(body: &[u8], name: &str) -> Option<String> {
    let found = match serde_json::from_slice::<Value>(body) {
        Ok(v) => v[name].as_str().map(String::from),
        Err(_) => serde_urlencoded::from_bytes::<HashMap<String, String>>(body).ok().and_then(|m| m.get(name).cloned()),
    };
    found.filter(|s| !s.is_empty())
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

/// penne login: issues a login ticket. The id+password the console presents are adopted as-is. The
/// ticket is remembered against the penne id so the frontline it opens can be found for push; the
/// frontline still accepts any ticket (penne.rs).
async fn login_tickets(State(app): S, headers: HeaderMap, body: Bytes) -> Response {
    if !gate(&headers, "val.") {
        return deny();
    }
    let issued = now() as i64;
    let ttl = 4 * 24 * 3600i64;
    let expires = issued + ttl;
    let ticket = random_token(48);
    match body_field(&body, "id") {
        Some(penne) => {
            let saved = app.db.write(|d| {
                d.penne_tickets.retain(|_, (_, exp)| *exp > issued as u64);
                d.penne_tickets.insert(token_key(&ticket), (penne, expires as u64));
            });
            if let Err(e) = saved {
                tracing::error!(target: "penne", error = %e, "saving penne ticket failed");
            }
        }
        None => tracing::warn!(target: "penne", "login ticket request without penne id; its frontline gets no push"),
    }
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
