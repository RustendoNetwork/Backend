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
        // tagaya (before firmware 23) and pegasus (since): game update and rating lists.
        .route("/tagaya/hac_versionlist", get(tagaya_versions))
        .route("/v1/versionlist", get(pegasus_versions))
        .route("/v1/ratinglist", get(pegasus_ratings))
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
async fn penne_id(State(app): S, headers: HeaderMap) -> Response {
    if !gate(&headers, "dragons.") {
        return deny();
    }
    new_penne_id(&app.keys)
}

/// The console's own Penne registration (`god.`), made before it asks for a login ticket. A 404
/// here leaves the console without a penne id and it fails with 2154-5404. Same shape as above.
async fn penne_ids(State(app): S, headers: HeaderMap, body: Bytes) -> Response {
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
    new_penne_id(&app.keys)
}

/// The console validates these shapes when it stores them in `penne_persistent.bin`: the id is
/// `p` plus 32 lowercase alphanumeric characters, and the password is 32 lowercase alphanumeric
/// characters. A console may reject a malformed pair right after `/v1/penne_ids` with 2154-7023.
///
/// Both are signed by us, so the login checks them without a stored password that someone else could set first: the
/// id's last 8 characters are derived from the rest, and the password from the id.
fn new_penne_id(keys: &Keys) -> Response {
    let start = format!("p{}", penne_random(24));
    let id = format!("{start}{}", penne_tag(keys, &start));
    let password = penne_password(keys, &id);
    Json(json!({ "id": id, "password": password })).into_response()
}

fn penne_derived(keys: &Keys, purpose: &str, value: &str) -> String {
    keys.derive(purpose, value).iter().map(|b| PENNE_ALPHABET[(b % 36) as usize] as char).collect()
}

fn penne_tag(keys: &Keys, start: &str) -> String {
    penne_derived(keys, "penne id", start)[..8].to_owned()
}

fn penne_password(keys: &Keys, id: &str) -> String {
    penne_derived(keys, "penne password", id)
}

/// Whether `new_penne_id` made this id. Ids from before it derived them, or from another network, are not.
fn is_signed_penne_id(keys: &Keys, id: &str) -> bool {
    id.len() == 33 && id.split_at_checked(25).is_some_and(|(start, tag)| ct_eq(tag, &penne_tag(keys, start)))
}

const PENNE_ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

fn penne_random(n: usize) -> String {
    let mut out = String::with_capacity(n);
    // Reject bytes >= 252 so every character is equally likely.
    while out.len() < n {
        for b in random_bytes(64) {
            if b < 252 {
                out.push(PENNE_ALPHABET[(b % 36) as usize] as char);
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
            let body_pw = body_field(&body, "password");
            if let Err(e) = app.db.write(|d| {
                let links = d.penne_links.entry(penne.clone()).or_default();
                let before: Vec<String> = links.values().cloned().collect();
                links.insert(account, nsa.clone());
                if is_signed_penne_id(&app.keys, &penne) {
                    return;
                }
                // The first account linked, or one that was before the password was bound, frees the id from whoever
                // bound another password to it. Not any account: knowing the id would be enough to take it over.
                let bound = d.penne_passwords.get(&penne).map(|p| p.owners.clone());
                let owners = if before.is_empty() { vec![nsa.clone()] } else { bound.unwrap_or(before) };
                if owners.contains(&nsa) {
                    let hash = body_pw.as_deref().map(token_key).unwrap_or_default();
                    d.penne_passwords.insert(penne, PennePassword { hash, seen: now(), owners });
                }
            }) {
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

const MAX_PENNE_TICKETS_PER_ID: usize = 2;
const MAX_PENNE_TICKETS: usize = 10_000;
const MAX_PENNE_PASSWORDS: usize = 10_000;
pub(super) const PENNE_PASSWORD_TTL: u64 = 7 * 86400;

/// Drops the bindings no login used for a week, so none holds an id for good.
pub(super) fn prune_penne_passwords(d: &mut Data, t: u64) {
    d.penne_passwords.retain(|_, e| t.abs_diff(e.seen) <= PENNE_PASSWORD_TTL);
}

/// penne login: issues a login ticket. Its frontline gets push only with the password made with the penne id, so a
/// caller who knows just the id cannot take it over. For an id made before passwords were derived, the first password
/// seen is bound to it instead, until a week without a login or a link by its owner (`account_links`).
async fn login_tickets(State(app): S, ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>, headers: HeaderMap, body: Bytes) -> Response {
    if !gate(&headers, "val.") {
        return deny();
    }
    if !app.allow_console(RateBucket::Console, peer.ip(), &headers, CONSOLE_LIMIT_PER_MIN) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "too many requests" }))).into_response();
    }
    let issued = now() as i64;
    let ttl = 4 * 24 * 3600i64;
    let expires = issued + ttl;
    let ticket = random_token(48);
    let password = body_field(&body, "password");
    match body_field(&body, "id") {
        Some(penne) if penne.len() <= 128 && !penne.chars().any(char::is_control) => {
            let derived = is_signed_penne_id(&app.keys, &penne).then(|| penne_password(&app.keys, &penne));
            let saved = app.db.write(|d| {
                let t = issued as u64;
                d.penne_tickets.retain(|_, (_, exp)| *exp > t);
                prune_penne_passwords(d, t);
                let ok = match d.penne_passwords.get_mut(&penne) {
                    _ if derived.is_some() => derived.as_deref().zip(password.as_deref()).is_some_and(|(want, pw)| ct_eq(want, pw)),
                    Some(stored) if !stored.hash.is_empty() => {
                        let matched = password.as_deref().is_some_and(|pw| ct_eq(&stored.hash, &token_key(pw)));
                        if matched {
                            stored.seen = t;
                        }
                        matched
                    }
                    unbound => {
                        if let Some(pw) = password.as_deref() {
                            let owners = match unbound {
                                Some(p) => p.owners.clone(),
                                None => d.penne_links.get(&penne).into_iter().flat_map(|l| l.values().cloned()).collect(),
                            };
                            if d.penne_passwords.len() >= MAX_PENNE_PASSWORDS {
                                let links = &d.penne_links;
                                if let Some(oldest) = d
                                    .penne_passwords
                                    .iter()
                                    .filter(|(p, _)| !links.contains_key(*p))
                                    .min_by_key(|(_, e)| e.seen)
                                    .map(|(p, _)| p.clone())
                                {
                                    d.penne_passwords.remove(&oldest);
                                }
                            }
                            if d.penne_passwords.len() < MAX_PENNE_PASSWORDS || d.penne_links.contains_key(&penne) {
                                d.penne_passwords.insert(penne.clone(), PennePassword { hash: token_key(pw), seen: t, owners });
                            }
                        }
                        true
                    }
                };
                if !ok {
                    tracing::warn!(target: "penne", has_password = password.is_some(), "login ticket refused push binding: password mismatch");
                    return;
                }
                let mut same: Vec<(String, u64)> = d
                    .penne_tickets
                    .iter()
                    .filter(|(_, (p, _))| p == &penne)
                    .map(|(k, (_, exp))| (k.clone(), *exp))
                    .collect();
                if same.len() >= MAX_PENNE_TICKETS_PER_ID {
                    same.sort_by_key(|(_, exp)| *exp);
                    let drop_n = same.len() + 1 - MAX_PENNE_TICKETS_PER_ID;
                    for (k, _) in same.into_iter().take(drop_n) {
                        d.penne_tickets.remove(&k);
                    }
                }
                if d.penne_tickets.len() >= MAX_PENNE_TICKETS {
                    if let Some(oldest) = d.penne_tickets.iter().min_by_key(|(_, (_, exp))| *exp).map(|(k, _)| k.clone()) {
                        d.penne_tickets.remove(&oldest);
                    }
                }
                d.penne_tickets.insert(token_key(&ticket), (penne, expires as u64));
            });
            if let Err(e) = saved {
                tracing::error!(target: "penne", error = %e, "saving penne ticket failed");
            }
        }
        Some(_) => tracing::warn!(target: "penne", "login ticket request with invalid penne id; its frontline gets no push"),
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

/// The game update list, which the system asks for by itself, also in sleep. This network has no updates to
/// announce, but an error makes the console retry every 1 to 15 minutes (`ns.notification!retry_interval_*`).
/// Shapes: the wiki's Tagaya-Server and Pegasus-Server pages. Not yet checked on a console.
async fn tagaya_versions(headers: HeaderMap) -> Response {
    list(&headers, "tagaya.", json!({ "titles": [], "format_version": 1, "last_modified": 1 }))
}

async fn pegasus_versions(headers: HeaderMap) -> Response {
    list(&headers, "pegasus.", json!({ "cnmts": [], "formatVersion": 2, "lastModified": 1 }))
}

async fn pegasus_ratings(headers: HeaderMap) -> Response {
    list(&headers, "pegasus.", json!({ "apps": [], "fv": 1, "lm": 1 }))
}

fn list(headers: &HeaderMap, prefix: &str, body: Value) -> Response {
    if gate(headers, prefix) { Json(body).into_response() } else { deny() }
}

/// eShop device content: this network sells nothing, so the device owns no digital bundle contents.
async fn digital_bundle(headers: HeaderMap) -> Response {
    if !gate(&headers, "beach.") {
        return deny();
    }
    Json(json!({ "contents": [] })).into_response()
}
