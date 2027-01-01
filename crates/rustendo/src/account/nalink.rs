//! Console account linking: the Switch's own "Link Nintendo Account" flow, answered with Rustendo
//! accounts. Borealis points accounts.nintendo.com, api.accounts.nintendo.com and the BaaS hosts
//! here and adds the Rustendo CA to the browser's trust list.
//!
//! 1. The console makes a BaaS user for the profile (`POST /1.0.0/users`): a device account
//!    (id + password) that belongs to no Rustendo account yet.
//! 2. The Nintendo Account applet opens `accounts.nintendo.com/connect/1.0.0/authorize`: our page
//!    asks for the Rustendo username and password (and 2FA code), then redirects to the console's
//!    `nintendo://` redirect with a one-time code.
//! 3. The console swaps the code at `/connect/1.0.0/api/token` (or `/api/session_token` first, as
//!    the phone apps do) for an access token and an id_token, and reads `/2.0.0/users/me`.
//! 4. It hands the id_token to BaaS (`/1.0.0/federation` or `/1.0.0/users/{id}/link`): the device
//!    account now belongs to that Rustendo account, and `/1.0.0/login` gives game-server
//!    id_tokens with its pid.
//!
//! shortcut: the authorize parameters, the redirect format, the token reply and the users/me
//! fields come from community notes on the phone apps, not a capture of the console; every request
//! here is logged (`nalink` target) so the shapes can be fixed from a real console's attempt.
//!
//! What a console that was linked before also calls (unlink, device accounts, image upload, silent
//! authorize, terms) and what it expects back was read from OpenPak's nx-baas `internal/baas`,
//! `internal/nxaccount` and `internal/token` (AGPL-3.0-only; README Credits) and the wiki.

use super::*;
use super::baas_friends::{Reply, fail, internal};
use base64::Engine as _;
use sha2::Digest as _;
use axum::{
    body::Bytes,
    extract::{Path, Query},
    http::Uri,
    routing::{any, patch},
    http::header,
    response::{Html, Redirect},
};

const CODE_TTL: u64 = 600;
const NA_ACCESS_TTL: u64 = 900;
/// The issuer the console binds the NA id_token's kid to: it rejects a token whose `iss` is not the
/// host it opened the sign-in on (a kid/issuer mismatch is 2124-312x), and fetches the verifying key
/// from `iss`/1.0.0/certificates named in the token's `jku` header.
const NA_ISSUER: &str = "https://accounts.nintendo.com";
/// The BaaS issuer/audience, and the jku host the console actually fetches (m-lp1, not the issuer
/// host) — the shape a console accepts.
const BAAS_ISSUER: &str = "https://e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com";
const BAAS_AUD: &str = "ed9e2f05d286f7b8";
const BAAS_JKU: &str = "https://m-lp1.baas.nintendo.com/1.0.0/certificates";
const BAAS_INTERNAL_JKU: &str = "https://m-lp1.baas.nintendo.com/1.0.0/internal_certificates";
pub(super) const BAAS_ACC_KID: &str = "rustendo-baas-acc-1";
/// The NA id_token's kid: distinct from our BaaS tokens' kid (same key) because the console binds
/// kid<->issuer and rejects (2124-3121) a kid it has already seen under the BaaS issuer.
const NA_KID: &str = "rustendo-na-key-1";
/// The console keeps the session token to sign in again later: a long life, re-checked each use.
const NA_SESSION_TTL: u64 = 365 * 86400;
/// Scopes the Switch asks for (kinnay's NintendoClients wiki, Account Server (Switch)).
const NX_SCOPES: &[&str] = &[
    "openid", "offline", "napps", "urn:oauth:init-sso", "user", "user.birthday", "user.email", "user.links",
    "user.links[].id", "user.loginId", "user.screenName", "user.terms",
];

/// A BaaS device account the console made with `POST /1.0.0/users`.
#[derive(Serialize, Deserialize, Clone)]
pub(super) struct DeviceAccount {
    /// SHA-256 of the password ([`token_key`]): the console holds the only copy.
    password: String,
    /// BaaS user id while unlinked; linked accounts show the account's `baas_id`.
    user_id: String,
    pub(super) pid: Option<u64>,
    created: u64,
}

/// What a player's console set on its BaaS user with `PATCH /1.0.0/users/{id}`.
#[derive(Serialize, Deserialize, Default)]
pub(super) struct Profile {
    /// `friendRequestReception`, `friends`, `presence`, `personalAnalytics`, `personalNotification`.
    #[serde(default)]
    pub(super) permissions: BTreeMap<String, Value>,
    /// The console's own profile blob (`extras.self.nxAccount`), given back as sent.
    #[serde(default)]
    nx_account: String,
}

/// A code from the sign-in page, waiting to be swapped for tokens.
#[derive(Serialize, Deserialize)]
pub(super) struct NaCode {
    pub(super) pid: u64,
    client_id: String,
    /// PKCE challenge (S256), when the client sent one.
    challenge: String,
    exp: u64,
}

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/connect/1.0.0/authorize", get(authorize_page).post(authorize_submit))
        .route("/connect/1.0.0/api/session_token", post(session_token))
        .route("/connect/1.0.0/api/token", post(na_token))
        .route("/1.0.0/certificates", get(certificates))
        .route("/2.0.0/users/me", get(users_me))
        .route("/1.0.0/users", post(create_user).get(super::baas_friends::search))
        .route("/1.0.0/federation", post(federation))
        .route("/1.0.0/users/{id}", get(get_user).patch(patch_user))
        .route("/1.0.0/users/{id}/link", post(link_user))
        .route("/1.0.0/users/{id}/unlink", post(unlink_user))
        .route("/1.0.0/users/{id}/device_accounts/{device}", patch(device_presence).delete(delete_device))
        .route("/1.0.0/users/{id}/device_histories", get(|| async { Json(json!({ "count": 0, "deviceHistories": [] })) }))
        .route("/1.0.0/users/{id}/generate_code", post(generate_code))
        .route("/1.0.0/image_upload", post(image_upload).layer(DefaultBodyLimit::max(4 << 20)))
        .route("/1.0.0/devices/me/delete", post(|| async { Json(json!({})) }))
        // `any`: the wiki does not know the method, and a 405 stops the link.
        .route("/1.0.0/devices/snapshot", any(devices_snapshot))
        .route("/1.0.0/push_channels/{user}/{device}", any(push_channel))
        // Asked around the sign-in page. Rustendo has no terms to agree to.
        .route("/2.0.0/agreements", get(|| async { Json(json!({ "agreements": [] })) }).post(|| async { StatusCode::NO_CONTENT }))
        .route("/connect/1.0.0/term_confirm", any(|| async { Json(json!({ "status": 200 })) }))
        // `capi.lp1.op2.nintendo.net`: every account counts as a Nintendo Switch Online member.
        .route("/v1/users/{id}/membership", get(|| async { Json(json!({ "membership": membership() })) }))
        .route("/v1/users/{id}/memberships", get(memberships))
}

/// Active, for a year from now.
fn membership() -> Value {
    json!({ "active": true, "expires_at": now() + 365 * 86400 })
}

/// `default` is Nintendo Switch Online, `ex` its Expansion Pack.
async fn memberships(Path(id): Path<String>) -> Json<Value> {
    let item = |context: &str| json!({ "context": context, "membership": membership(), "user_id": id });
    Json(json!({ "count": 2, "items": [item("ex"), item("default")], "total": 2 }))
}

/// The console asks which of its users still exist. Never report one deleted: an id we do not know
/// could be a profile linked at real Nintendo, and "deleted" would make the console drop it.
async fn devices_snapshot(body: Bytes) -> Json<Value> {
    let ids = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v["userIds"].as_array().cloned())
        .unwrap_or_default();
    Json(json!({ "deletedUserIds": [], "persistentUserIds": ids }))
}

/// Register a push channel during account linking. An empty reply fails the "associate a Nintendo
/// Account" step with the generic "could not be linked" error; the console wants its channel echoed.
async fn push_channel(Path((user, device)): Path<(String, String)>, body: Bytes) -> Json<Value> {
    let input: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let t = now();
    Json(json!({
        "createdAt": t, "deviceAccountId": device, "deviceAttributes": {},
        "deviceToken": input["deviceToken"].as_str().unwrap_or(""),
        "service": input["service"].as_str().unwrap_or(""),
        "updatedAt": t, "userAttributes": {}, "userId": user,
    }))
}

/// Nintendo Account id: 16 hex digits, stable for the account, derived from its BaaS id.
pub(super) fn na_id(a: &Account) -> String {
    let h = token_key(&format!("na:{}", a.baas_id));
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, h).unwrap_or_default();
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn hex16() -> String {
    format!("{:016x}", random_u64())
}

/// A device-account password: 40 random alphanumeric characters (BAAS-Server wiki). The console
/// validates this format and rejects (2124-3121) a device account whose password is not 40 [A-Za-z0-9].
///
/// Hex digits only: OpenPak found that the account module writes the profile's local record only for
/// a 40-hex-digit password, and only once. A profile linked without that record never publishes
/// presence nor takes notifications until it is unlinked and linked again.
fn device_password() -> String {
    random_bytes(20).iter().map(|b| format!("{b:02x}")).collect()
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// Only the console's own redirects may receive a code, never a web page: `nintendo://…` and the
/// phone apps' `npf<client id>://…`.
fn console_redirect(uri: &str) -> bool {
    let scheme = uri.split_once("://").map_or("", |(s, _)| s);
    uri.len() <= 256
        && (scheme == "nintendo" || scheme.strip_prefix("npf").is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit())))
        && !uri.contains(|c: char| c.is_whitespace() || c.is_control() || c == '#')
}

fn page(query: &str, message: &str) -> Html<String> {
    let note = if message.is_empty() { String::new() } else { format!("<p class=err>{}</p>", esc(message)) };
    Html(format!(
        r#"<!DOCTYPE html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Rustendo sign-in</title><style>
body{{margin:0;font-family:sans-serif;background:#10141c;color:#e8eef5;display:flex;justify-content:center}}
main{{width:min(560px,92vw);padding:48px 0}}h1{{font-size:30px;margin:0 0 8px}}p{{color:#9fb0c3;font-size:20px}}
label{{display:block;font-size:20px;margin:22px 0 8px}}input{{width:100%;box-sizing:border-box;font-size:24px;padding:14px;border-radius:10px;border:2px solid #2a3647;background:#18202c;color:#fff}}
button{{margin-top:30px;width:100%;font-size:24px;padding:16px;border:0;border-radius:12px;background:#3ddc97;color:#08110c;font-weight:bold}}
.err{{color:#ff8a8a}}</style></head><body><main>
<h1>Sign in to Rustendo</h1><p>Link this user to your Rustendo account. Use the username and password of your Rustendo account.</p>{note}
<form method=post action="?{q}">
<label for=u>Username</label><input id=u name=username autocomplete=username required>
<label for=p>Password</label><input id=p name=password type=password autocomplete=current-password required>
<label for=c>Two-factor code (if turned on)</label><input id=c name=code inputmode=numeric autocomplete=one-time-code>
<button type=submit>Sign in</button></form></main></body></html>"#,
        q = esc(query)
    ))
}

/// The account applet probes the host (HEAD /) before opening the sign-in webview; a 404 there
/// makes it treat the server as invalid and abort. Answer 200 so it proceeds. Routed by account.rs,
/// which may serve its own page at `/` instead (the public build does).
#[allow(dead_code)]
pub(super) async fn root_ok() -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], "<!DOCTYPE html><title>Rustendo</title>").into_response()
}

async fn authorize_page(uri: axum::http::Uri) -> Html<String> {
    let q: HashMap<String, String> = uri.query().and_then(|q| serde_urlencoded::from_str(q).ok()).unwrap_or_default();
    tracing::info!(target: "nalink", client = field(&q, "client_id"), response_type = field(&q, "response_type"), redirect = field(&q, "redirect_uri"),
        params = ?crate::util::param_names(uri.query().unwrap_or("")), "authorize page");
    page(uri.query().unwrap_or(""), "")
}

#[derive(Deserialize)]
struct SignIn {
    username: String,
    password: String,
    #[serde(default)]
    code: String,
}

async fn authorize_submit(
    State(app): S,
    ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let query = uri.query().unwrap_or("");
    let form = body_fields(&headers, &body);
    if field(&form, "prompt") == "none" {
        return silent_authorize(&app, &headers, &form);
    }
    let Ok(f) = serde_urlencoded::from_bytes::<SignIn>(&body) else {
        return (StatusCode::BAD_REQUEST, page(query, "Enter your username and password.")).into_response();
    };
    let redirect = field(&q, "redirect_uri");
    if !console_redirect(redirect) {
        tracing::warn!(target: "nalink", redirect, "authorize: refused redirect");
        return (StatusCode::BAD_REQUEST, page(query, "This sign-in link is not valid.")).into_response();
    }
    if !app.allow(peer.ip(), &headers) {
        return (StatusCode::TOO_MANY_REQUESTS, page(query, "Too many attempts. Wait a minute and try again.")).into_response();
    }
    let pid = match check_sign_in(&app, &f).await {
        Ok(pid) => pid,
        Err(msg) => return (StatusCode::UNAUTHORIZED, page(query, msg)).into_response(),
    };
    let Some(code) = new_code(&app, pid, &q) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, page(query, "Something went wrong. Try again.")).into_response();
    };
    // The phone apps get `session_token_code` in the fragment; a plain OAuth `code` goes in the
    // query unless the client asked for response_mode=fragment.
    let state = oauth::percent_encode(field(&q, "state"));
    let response_type = field(&q, "response_type");
    let target = if response_type.contains("session_token_code") {
        format!("{redirect}#session_token_code={code}&state={state}&session_state={}", random_token(16))
    } else {
        let sep = if field(&q, "response_mode") == "fragment" { '#' } else if redirect.contains('?') { '&' } else { '?' };
        format!("{redirect}{sep}code={code}&state={state}")
    };
    tracing::info!(target: "nalink", pid, response_type, redirect, "authorize: signed in");
    Redirect::to(&target).into_response()
}

/// A one-time code for `pid`, tied to the request's client and PKCE challenge.
fn new_code(app: &App, pid: u64, q: &HashMap<String, String>) -> Option<String> {
    let code = random_token(32);
    let challenge = [field(q, "session_token_code_challenge"), field(q, "code_challenge")].concat();
    let saved = app.db.write(|d| {
        let t = now();
        d.na_codes.retain(|_, c| c.exp > t);
        d.na_codes.insert(token_key(&code), NaCode { pid, client_id: field(q, "client_id").into(), challenge, exp: t + CODE_TTL });
    });
    saved.is_ok().then_some(code)
}

/// `POST /connect/1.0.0/authorize` with `prompt=none`: the console signs a linked user in to another
/// client (a game, a system applet) with the access token it holds, showing no page. The answer is
/// in the redirect's fragment.
fn silent_authorize(app: &App, headers: &HeaderMap, f: &HashMap<String, String>) -> Response {
    let account = bearer(headers).and_then(|t| app.keys.verify(t, "na_access")).and_then(|c| usable(app, c.pid?));
    let Some((a, na)) = account else {
        return na_error(StatusCode::UNAUTHORIZED, "login_required", "sign in first");
    };
    let (redirect, client) = (field(f, "redirect_uri"), field(f, "client_id"));
    if !console_redirect(redirect) {
        return na_error(StatusCode::BAD_REQUEST, "invalid_request", "redirect_uri");
    }
    let Some(code) = new_code(app, a.pid, f) else {
        return na_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "saving the code failed");
    };
    let mut target = format!("{redirect}#state={}&session_state={}&code={code}", oauth::percent_encode(field(f, "state")), random_token(16));
    if field(f, "response_type").contains("id_token") {
        match na_id_token(app, &na, client, a.pid, IdTokenFor::Code { code: &code, nonce: field(f, "nonce") }) {
            Ok(t) => target += &format!("&id_token={t}"),
            Err(e) => return ApiError::from(e).into_response(),
        }
    }
    tracing::info!(target: "nalink", pid = a.pid, client, redirect, "authorize: silent sign-in");
    (StatusCode::FOUND, [(header::LOCATION, target)]).into_response()
}

/// The website's sign-in rules: username, password, lock-outs, ban, 2FA, verified email.
async fn check_sign_in(app: &App, f: &SignIn) -> Result<u64, &'static str> {
    const WRONG: &str = "Wrong username or password.";
    let (pid, hash, locked, banned, verified) = app
        .db
        .read(|d| d.by_name(f.username.trim()).map(|a| (a.pid, a.password_hash.clone(), a.locked, a.banned, a.email_verified)))
        .ok_or(WRONG)?;
    if !app.login_open(pid) {
        return Err("Too many wrong passwords for this account. Wait 15 minutes.");
    }
    if !verify_password(f.password.clone(), hash).await {
        app.login_failed(pid);
        return Err(WRONG);
    }
    if locked || banned {
        return Err("This account is suspended.");
    }
    if app.require_verified_email && !verified {
        return Err("Verify your email address on the website first.");
    }
    if app.db.read(|d| d.accounts.get(&pid).is_some_and(|a| a.two_factor.on())) {
        if f.code.trim().is_empty() {
            return Err("Enter your two-factor code.");
        }
        let ok = app.db.write(|d| d.accounts.get_mut(&pid).is_some_and(|a| a.two_factor.redeem(&f.code, now()))).unwrap_or(false);
        if !ok {
            app.login_failed(pid);
            return Err("Wrong two-factor code.");
        }
    }
    Ok(pid)
}

/// Form or JSON body: the phone apps send JSON to `/api/token`, the console sends forms.
fn body_fields(headers: &HeaderMap, body: &Bytes) -> HashMap<String, String> {
    let json = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|t| t.contains("json"));
    if json {
        let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        v.as_object()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().map_or_else(|| v.to_string(), str::to_string))).collect())
            .unwrap_or_default()
    } else {
        serde_urlencoded::from_bytes(body).unwrap_or_default()
    }
}

fn na_error(status: StatusCode, error: &str, detail: &str) -> Response {
    tracing::info!(target: "nalink", %status, error, detail, "token error reply");
    (status, Json(json!({ "error": error, "error_description": detail }))).into_response()
}

/// Consumes a code; checks the PKCE verifier when a challenge was sent.
fn take_code(app: &App, code: &str, verifier: &str) -> Option<(u64, String)> {
    let c = app.db.write(|d| d.na_codes.remove(&token_key(code))).ok()??;
    let pkce_ok = c.challenge.is_empty() || {
        use sha2::{Digest, Sha256};
        ct_eq(&base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, Sha256::digest(verifier.as_bytes())), &c.challenge)
    };
    (c.exp > now() && pkce_ok).then_some((c.pid, c.client_id))
}

/// The account behind `pid`, if it may still sign in: (account, Nintendo Account id).
fn usable(app: &App, pid: u64) -> Option<(Account, String)> {
    app.db.read(|d| d.accounts.get(&pid).filter(|a| !a.banned && !a.locked).map(|a| (a.clone(), na_id(a))))
}

/// Phone-app step: session_token_code -> session token.
async fn session_token(State(app): S, headers: HeaderMap, body: Bytes) -> Response {
    let f = body_fields(&headers, &body);
    tracing::info!(target: "nalink", fields = ?f.keys().collect::<Vec<_>>(), "session_token");
    let Some((pid, client)) = take_code(&app, field(&f, "session_token_code"), field(&f, "session_token_code_verifier")) else {
        return na_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code is invalid or expired");
    };
    let Some((_, na)) = usable(&app, pid) else { return na_error(StatusCode::BAD_REQUEST, "invalid_grant", "user_suspended") };
    match app.keys.sign(&Claims::new("na_session", &na, &client, NA_SESSION_TTL, Some(pid)), None) {
        Ok(t) => Json(json!({ "code": random_token(16), "session_token": t })).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

/// Code, session token or refresh token -> access token + id_token.
async fn na_token(State(app): S, headers: HeaderMap, body: Bytes) -> Response {
    let f = body_fields(&headers, &body);
    let grant = field(&f, "grant_type");
    tracing::info!(target: "nalink", grant, fields = ?f.keys().collect::<Vec<_>>(), "token");
    let device = field(&f, "device_authentication_token");
    if !device.is_empty() && app.keys.verify(device, "device_auth_token").is_none() {
        return na_error(StatusCode::BAD_REQUEST, "invalid_request", "invalid device_authentication_token");
    }
    let (pid, client, new_session) = match grant {
        "authorization_code" => match take_code(&app, field(&f, "code"), field(&f, "code_verifier")) {
            Some((pid, client)) => (pid, client, true),
            None => return na_error(StatusCode::BAD_REQUEST, "invalid_grant", "the code is invalid or expired"),
        },
        "refresh_token" | "urn:ietf:params:oauth:grant-type:jwt-bearer-session-token" => {
            let t = [field(&f, "refresh_token"), field(&f, "session_token")].concat();
            match app.keys.verify(&t, "na_session").and_then(|c| Some((c.pid?, c.aud))) {
                Some((pid, client)) => (pid, client, false),
                None => return na_error(StatusCode::BAD_REQUEST, "invalid_grant", "the token is invalid or expired"),
            }
        }
        _ => return na_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", grant),
    };
    let Some((_, na)) = usable(&app, pid) else { return na_error(StatusCode::BAD_REQUEST, "invalid_grant", "user_suspended") };
    let issue = || -> anyhow::Result<Value> {
        let access = app.keys.sign(&Claims::new("na_access", &na, &client, NA_ACCESS_TTL, Some(pid)), None)?;
        let mut v = json!({
            "token_type": "Bearer",
            "expires_in": NA_ACCESS_TTL,
            "access_token": access.clone(),
            "id_token": na_id_token(&app, &na, &client, pid, IdTokenFor::Access(&access))?,
            "scope": NX_SCOPES,
        });
        if new_session {
            v["refresh_token"] = json!(app.keys.sign(&Claims::new("na_session", &na, &client, NA_SESSION_TTL, Some(pid)), None)?);
        }
        Ok(v)
    };
    match issue() {
        Ok(v) => {
            tracing::info!(target: "nalink", pid, grant, "token issued");
            Json(v).into_response()
        }
        Err(e) => ApiError::from(e).into_response(),
    }
}

/// What an NA id_token is returned with, which decides the hash that ties it to the reply.
enum IdTokenFor<'a> {
    Access(&'a str),
    /// A game rejects the token (2124-0041) without the code's hash and the nonce it sent.
    Code { code: &'a str, nonce: &'a str },
}

/// The OpenID Connect id_token the account applet validates. `iss`/`jku` name the issuer and its
/// key set so the console can verify the signature (a kid/issuer mismatch is 2124-312x), and
/// `at_hash` (or `c_hash`) ties the token to the access token (or code) returned with it. It also carries the `typ`/`pid`
/// that `federation` reads when the console later hands this id_token to BaaS.
fn na_id_token(app: &App, na: &str, client: &str, pid: u64, with: IdTokenFor) -> anyhow::Result<String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let half_hash = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&sha2::Sha256::digest(s.as_bytes())[..16]);
    let mut claims = json!({
        "iss": NA_ISSUER, "aud": client, "sub": na,
        "iat": now, "exp": now + NA_ACCESS_TTL, "jti": random_token(16),
        "typ": "na_id_token", "pid": pid,
    });
    match with {
        IdTokenFor::Access(token) => claims["at_hash"] = json!(half_hash(token)),
        IdTokenFor::Code { code, nonce } => {
            claims["c_hash"] = json!(half_hash(code));
            if !nonce.is_empty() {
                claims["nonce"] = json!(nonce);
            }
        }
    }
    app.keys.sign_value(
        &claims,
        Some(&format!("{NA_ISSUER}/1.0.0/certificates")),
        Some(NA_KID),
    )
}

/// The JWK Set the console fetches (named in the id_token's `jku`) to verify the NA id_token, under
/// the NA kid so it never collides with our BaaS key set.
async fn certificates(State(app): S) -> Json<Value> {
    // Served at both accounts.nintendo.com and the BaaS host (same path, one router): return the key
    // under the NA id_token kid and under our default kid (the BaaS id_token's), so each verifies.
    let mut set = app.keys.jwks.clone();
    if let (Some(arr), Some(na)) = (set["keys"].as_array_mut(), app.keys.jwks_for(NA_KID)["keys"].get(0).cloned()) {
        arr.push(na);
    }
    Json(set)
}

/// The Nintendo Account profile the console shows and copies into the user.
/// shortcut: birthday, country and language are fixed (Rustendo does not ask for them); adult
/// birthday so no parental-consent screens. Read them from the account if it ever stores them.
async fn users_me(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let pid = bearer(&headers).and_then(|t| app.keys.verify(t, "na_access")).and_then(|c| c.pid);
    tracing::info!(target: "nalink", pid = ?pid, has_bearer = bearer(&headers).is_some(), "users/me");
    let pid = pid.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid_token"))?;
    let (a, na) = usable(&app, pid).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid_token"))?;
    let t = a.created as i64;
    // nn.account's rigid parser rejects the whole object (2124-3122) if a field it reads is absent
    // or the wrong type: agreedTerms, analyticsPermissions, summary.nintendo.hasMembership and
    // termsAgreementRequired are all required, and null-valued object fields (a `mii: null`) are not
    // tolerated. The shape of a real users/me reply, with this account's data.
    let nickname = { let mut s = a.username.clone(); while s.len() > 32 { s.pop(); } s };
    let perm = |ok: bool| json!({ "editable": { "admin": false, "self": true }, "permitted": ok, "updatedAt": t, "userConfirmed": true });
    let body = json!({
        "agreedTerms": {
            "EULA": { "agreedAt": t, "country": a.country, "version": 2 },
            "privacyPolicy": { "agreedAt": t, "country": a.country, "version": 2 },
        },
        "analyticsOptedIn": false, "analyticsOptedInUpdatedAt": t,
        "analyticsPermissions": { "dataCollection": perm(false), "internalAnalysis": perm(true), "targetMarketing": perm(false) },
        "summary": { "nintendo": { "hasMembership": true } },
        "birthday": "1990-01-01", "clientFriendsOptedIn": true, "clientFriendsOptedInUpdatedAt": t,
        "country": a.country, "createdAt": t,
        "eachEmailOptedIn": { "deals": { "optedIn": false, "updatedAt": t }, "survey": { "optedIn": false, "updatedAt": t } },
        "email": a.email, "emailOptedIn": false, "emailOptedInUpdatedAt": t, "emailVerified": a.email_verified,
        "gender": "unknown", "iconUri": "", "id": na.to_lowercase(), "isChild": false, "language": "en-US",
        // A non-empty links.nintendoNetwork tells the account module this NA has been used on a Switch
        // before; an empty links object makes it refuse to register a profile ("hasn't been used before
        // on any Nintendo Switch console"). id is the PID as a decimal string.
        "links": { "nintendoNetwork": { "id": pid.to_string(), "createdAt": t, "updatedAt": t } },
        "loginId": null, "nickname": nickname, "phoneNumberEnabled": false, "region": null,
        "screenName": format!("{}@rustendo", a.username), "termsAgreementRequired": false,
        "timezone": { "id": "UTC", "name": "UTC", "utcOffset": "+00:00", "utcOffsetSeconds": 0 },
        "updatedAt": t,
    });
    Ok(Json(body))
}

// ---------- BaaS users ----------

/// BaaS user object (kinnay's wiki, BAAS Server). `device` is shown with its password only on
/// creation.
/// The website's avatar render key (base64url JSON of the layer ids and the nickname): the default
/// render (name gradient + initials) matches the site's Avatar component.
pub(super) fn avatar_token(a: Option<&Account>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        json!({
            "b": a.and_then(|a| a.avatar.background.as_deref()),
            "i": a.and_then(|a| a.avatar.icon.as_deref()),
            "f": a.and_then(|a| a.avatar.frame.as_deref()),
            "n": a.map_or("", |a| a.username.as_str()),
        })
        .to_string(),
    )
}

pub(super) const CDN_IMAGE: &str = "https://cdn-image-e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com";

pub(super) fn user_json(app: &App, pid: Option<u64>, user_id: &str, created: u64, new_device: Option<(&str, &str)>) -> Value {
    let linked = pid.and_then(|pid| app.db.read(|d| d.accounts.get(&pid).map(|a| (a.clone(), na_id(a)))));
    let country = linked.as_ref().map_or("", |(a, _)| a.country.as_str()).to_string();
    // A linked user's createdAt is the account's real age, not now: the console reads this to tell a
    // returning account from a freshly made one. Reporting now() on every login looks brand new.
    let created_at = linked.as_ref().map_or(created, |(a, _)| a.created);
    let (id, nickname, links) = match &linked {
        Some((a, na)) => (
            a.baas_id.clone(),
            a.username.clone(),
            json!({
                "nintendoAccount": { "id": na, "createdAt": a.created, "updatedAt": a.created },
                // Dashed, no SW- (the form the console searches with: filter.links.friendCode.id.$in=1234-5678-9012).
                "friendCode": { "id": format_code(&a.friend_code)[3..].to_string(), "regenerable": false, "regenerableAt": 0, "createdAt": a.created, "updatedAt": a.created },
            }),
        ),
        None => (user_id.to_string(), String::new(), json!({})),
    };
    // The profile thumbnail. kinnay's BaaS wiki: thumbnailUrl (256) + thumbnail2Url (512) +
    // thumbnailUploadedAt. nextendo's note: a thumbnail that does not resolve is 2124-7404 during
    // "add account", so always serve a URL (a default one when the account kept its default avatar).
    // The website composites the avatar layers; the token carries them plus the nickname so the
    // default render (name gradient + initials) matches the site's Avatar component.
    // Served from Nintendo's image CDN host (Core proxies the website's render, baas_friends::avatar):
    // the friends module shows "?" for a friend whose icon is on any other host. The URL stays short,
    // `/1/<user id>-<fingerprint>`: the console keeps only 127 characters of it, which cut the old
    // token-in-the-URL form off mid-token. The fingerprint changes the URL when the avatar changes.
    let digest = sha2::Sha256::digest(avatar_token(linked.as_ref().map(|(a, _)| a)).as_bytes());
    let fp = format!("{:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3]);
    let thumb1 = format!("{CDN_IMAGE}/1/{id}-{fp}");
    let thumb2 = format!("{CDN_IMAGE}/2/{id}-{fp}");
    let mut devices: Vec<Value> = match pid {
        Some(pid) => app.db.read(|d| d.device_accounts.iter().filter(|(_, v)| v.pid == Some(pid)).map(|(k, _)| json!({ "id": k })).collect()),
        None => Vec::new(),
    };
    if let Some((id, password)) = new_device {
        devices.retain(|d| d["id"] != id);
        devices.push(json!({ "id": id, "password": password }));
    }
    // OpenPak nx-baas docs/protocol.md: a foreign nxAccount can make a profile local-only.
    // shortcut: until the console PATCHes its own profile, omit both fields on login and sync.
    let (mut permissions, nx_account, friends_at, blocks_at) = pid
        .and_then(|pid| {
            app.db.read(|d| {
                let p = d.baas_profiles.get(&pid);
                Some((p.map(|p| p.permissions.clone()).unwrap_or_default(), p.map(|p| p.nx_account.clone()).unwrap_or_default(), d.friends_updated.get(&pid).copied(), d.blocks_updated.get(&pid).copied()))
            })
        })
        .unwrap_or_default();
    let mut permission = |name: &str, default: Value| permissions.remove(name).unwrap_or(default);
    let self_extras = if !nx_account.is_empty() {
        json!({ "nxAccount": nx_account, "isMediaUploaded": true })
    } else {
        json!({})
    };
    // Wire shape from the BaaS wiki's POST /1.0.0/users example (BAAS-Server.md), with the thumbnail
    // fields the wiki's user-information table and nextendo both carry: the account sysmodule parses
    // strictly and fails a mismatch with 2124-3121. extras groups are {} and presence is kept.
    json!({
        "id": id, "etag": format!("\"{:016x}\"", created), "nickname": nickname,
        "country": country, "birthday": "0000-00-00",
        "thumbnailUrl": thumb1, "thumbnail2Url": thumb2, "thumbnailUploadedAt": created_at,
        "deviceAccounts": devices, "links": links,
        "permissions": {
            "personalAnalytics": permission("personalAnalytics", json!(true)),
            "personalNotification": permission("personalNotification", json!(true)),
            "friendRequestReception": permission("friendRequestReception", json!(true)),
            "friends": permission("friends", json!("EVERYONE")), "presence": permission("presence", json!("FRIENDS")),
            "presenceUpdatedAt": created, "personalAnalyticsUpdatedAt": created, "personalNotificationUpdatedAt": created,
        },
        "extras": { "self": self_extras, "favoriteFriends": {}, "friends": {}, "foaf": {}, "everyone": {} },
        "presence": {
            "state": "OFFLINE",
            "extras": { "self": {}, "favoriteFriends": {}, "friends": {}, "foaf": {}, "everyone": {} },
            "updatedAt": created, "logoutAt": 0,
        },
        "deleted": false, "blocksUpdatedAt": blocks_at.unwrap_or(created_at), "friendsUpdatedAt": friends_at.unwrap_or(created_at),
        "createdAt": created_at, "updatedAt": created,
    })
}

fn app_client(app: &App, headers: &HeaderMap, uri: &Uri) -> Result<Claims, Response> {
    bearer(headers).and_then(|t| app.keys.verify(t, "baas_app")).ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "invalid_token", "Token is invalid", uri))
}

const UNLINKED_DEVICE_TTL: u64 = 7 * 86400;
const UNLINKED_GRACE: u64 = 3600;
const MAX_UNLINKED_DEVICES: usize = 5_000;

#[cfg(test)]
pub(super) fn test_device_account(pid: Option<u64>, created: u64) -> DeviceAccount {
    DeviceAccount { password: "p".into(), user_id: hex16(), pid, created }
}

/// Keeps unlinked device accounts bounded (never touches linked accounts or recently created ones).
pub(super) fn prune_unlinked_devices(d: &mut Data, t: u64) {
    d.device_accounts.retain(|_, a| a.pid.is_some() || t.abs_diff(a.created) <= UNLINKED_DEVICE_TTL);
    let mut unlinked: Vec<(u64, String)> = d
        .device_accounts
        .iter()
        .filter(|(_, a)| a.pid.is_none() && t.abs_diff(a.created) >= UNLINKED_GRACE)
        .map(|(id, a)| (a.created, id.clone()))
        .collect();
    let total_unlinked = d.device_accounts.values().filter(|a| a.pid.is_none()).count();
    if total_unlinked >= MAX_UNLINKED_DEVICES {
        unlinked.sort_by_key(|(created, _)| *created);
        let drop_n = total_unlinked + 1 - MAX_UNLINKED_DEVICES;
        for (_, id) in unlinked.into_iter().take(drop_n) {
            d.device_accounts.remove(&id);
        }
    }
}

/// New BaaS user for a console profile: one device account, not yet linked.
async fn create_user(State(app): S, ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>, uri: Uri, headers: HeaderMap) -> Reply {
    if !app.allow_console(RateBucket::Console, peer.ip(), &headers, CONSOLE_LIMIT_PER_MIN)
        || !app.allow_console(RateBucket::DeviceCreate, peer.ip(), &headers, DEVICE_CREATE_LIMIT_PER_MIN)
    {
        return Err(fail(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "Too many requests", &uri));
    }
    app_client(&app, &headers, &uri)?;
    let (device, password, user_id, t) = (hex16(), device_password(), hex16(), now());
    app.db
        .write(|d| {
            prune_unlinked_devices(d, t);
            d.device_accounts.insert(device.clone(), DeviceAccount { password: token_key(&password), user_id: user_id.clone(), pid: None, created: t });
        })
        .map_err(internal(&uri))?;
    let body = user_json(&app, None, &user_id, t, Some((&device, &password)));
    tracing::info!(target: "nalink", device, user_id, "baas: user created");
    Ok((StatusCode::CREATED, [(header::LOCATION, format!("/1.0.0/users/{user_id}"))], Json(body)).into_response())
}

/// `/1.0.0/login` for a console's device account: (pid if linked, BaaS user id, created).
///
/// A device account never seen here (a profile that was linked at Nintendo or another network, as
/// on an emuMMC copied from the system) becomes a new unlinked user with the password it came with.
/// Refused, such a profile could neither sign in nor be unlinked to link it to Rustendo.
pub(super) fn device_login(app: &App, id: &str, password: &str, can_create: impl FnOnce() -> bool) -> Option<(Option<u64>, String, u64)> {
    let id = id.to_ascii_lowercase();
    let found = app.db.read(|d| match d.device_accounts.get(&id) {
        Some(a) => Err(ct_eq(&a.password, &token_key(password)).then(|| (a.pid, a.user_id.clone(), a.created))),
        // A website id with a wrong password, or a device account deleted here, stays refused.
        None => Ok(!d.gone_devices.contains(&id) && !d.accounts.values().any(|a| a.baas_id.eq_ignore_ascii_case(&id))),
    });
    match found {
        Err(known) => known,
        Ok(new) if new && id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()) && (20..=128).contains(&password.len()) => {
            if !can_create() {
                return None;
            }
            let (user_id, t) = (hex16(), now());
            tracing::info!(target: "nalink", device = id, user_id, "baas: device account from another network taken in");
            let account = DeviceAccount { password: token_key(password), user_id: user_id.clone(), pid: None, created: t };
            // `or_insert`: a second login racing this one must not replace it.
            app.db
                .write(|d| {
                    prune_unlinked_devices(d, t);
                    d.device_accounts.entry(id).or_insert(account).user_id == user_id
                })
                .ok()?
                .then_some((None, user_id, t))
        }
        Ok(_) => None,
    }
}

fn uuid4() -> String {
    let mut b = random_bytes(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// The BaaS ID token (Switch-Tokens wiki): the console decodes this to confirm the account is a
/// registered network service account. Carries the documented BaaS claims and also keeps our `pid`,
/// so our own game servers still verify it by `typ`+`pid`. jku -> the BaaS certificates URL.
fn baas_id_token(app: &App, sub: &str, device_id: &str, pid: Option<u64>, app_meta: Option<(&str, &str)>) -> anyhow::Result<String> {
    let now = now();
    let (ai, av) = app_meta.unwrap_or(("0100f8f0000a2000", "0033"));
    app.keys.sign_value(
        &json!({
            "sub": sub, "aud": BAAS_AUD, "exp": now + TOKEN_TTL, "iat": now,
            "iss": BAAS_ISSUER, "jti": uuid4(), "typ": "id_token",
            "bs:did": device_id,
            // The production id_token always carries a nintendo (application) block, even with no aauth
            // token; copy ai/av from appAuthNToken when present so game sign-in accepts the id_token.
            "nintendo": {
                "ai": ai, "av": av, "at": now,
                "edi": random_token(60), "tbh": random_token(32), "tbn": random_token(16),
            },
            "pid": pid,
        }),
        Some(BAAS_JKU),
        None,
    )
}

/// Login reply: tokens plus the user. Unlinked users get tokens without a pid, which game servers
/// refuse (they need the pid claim).
pub(super) fn login_reply(app: &App, pid: Option<u64>, user_id: &str, device_id: &str, created: u64, uri: &Uri) -> Result<Json<Value>, Response> {
    login_reply_for_app(app, pid, user_id, device_id, created, uri, None)
}

pub(super) fn login_reply_for_app(app: &App, pid: Option<u64>, user_id: &str, device_id: &str, created: u64, uri: &Uri, app_meta: Option<(&str, &str)>) -> Result<Json<Value>, Response> {
    if let Some(pid) = pid {
        let (banned, verified) = app.db.read(|d| d.accounts.get(&pid).map(|a| (a.banned || a.locked, a.email_verified))).unwrap_or((true, false));
        if banned {
            tracing::warn!(target: "nalink", pid, "baas: refused, the account is banned or locked");
            return Err(fail(StatusCode::FORBIDDEN, "banned_user", "This account is suspended", uri));
        }
        if app.require_verified_email && !verified {
            tracing::warn!(target: "nalink", pid, "baas: refused, the email address is not verified");
            return Err(fail(StatusCode::FORBIDDEN, "forbidden", "Verify your email address on the website first", uri));
        }
    }
    let mut user = user_json(app, pid, user_id, created, None);
    if !device_id.is_empty() {
        user["etag"] = json!(format!("\"{}\"", device_id.to_ascii_lowercase()));
    }
    let sub = user["id"].as_str().unwrap_or(user_id).to_string();
    let sign = || -> anyhow::Result<(String, String)> {
        // The access token names its device account: unlinking is about that one, not the user's others.
        // OpenPak emits BaaS grant-2 user access tokens with typ="token", iss=BAAS_ISSUER, bs:grt=2,
        // bs:sts and jku=.../internal_certificates (verified on Switch 23.6.0 with #7 and a unique pid per profile).
        let t = now();
        let access = json!({
            "sub": sub,
            "aud": BAAS_AUD,
            "exp": t + TOKEN_TTL,
            "iat": t,
            "iss": BAAS_ISSUER,
            "jti": uuid4(),
            "typ": "token",
            "bs:did": device_id.to_ascii_lowercase(),
            "bs:grt": 2,
            "bs:sts": [10415858080830506_i64, 272640, 9, 0, 0, 19316357715722240_i64, 16],
            "pid": pid,
        });
        Ok((baas_id_token(app, &sub, device_id, pid, app_meta)?, app.keys.sign_value(&access, Some(BAAS_INTERNAL_JKU), Some(BAAS_ACC_KID))?))
    };
    let (id_token, access) = sign().map_err(internal(uri))?;
    Ok(Json(json!({ "idToken": id_token, "accessToken": access, "tokenType": "Bearer", "expiresIn": TOKEN_TTL, "user": user })))
}

/// The pid an NA id_token from `/connect/1.0.0/api/token` names.
fn na_pid(app: &App, f: &HashMap<String, String>, uri: &Uri) -> Result<u64, Response> {
    app.keys
        .verify(field(f, "idToken"), "na_id_token")
        .and_then(|c| c.pid)
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_idp_account", "Invalid IdP Account", uri))
}

/// Sign in with the Nintendo Account id_token: the device account (made here or unknown to us)
/// joins that Rustendo account.
async fn federation(State(app): S, uri: Uri, headers: HeaderMap, Form(f): Fields) -> Result<Json<Value>, Response> {
    tracing::info!(target: "nalink", fields = ?f.keys().collect::<Vec<_>>(), "baas: federation");
    let _client = app_client(&app, &headers, &uri)?;
    let pid = na_pid(&app, &f, &uri)?;
    let (id, password) = (field(&f, "id").to_ascii_lowercase(), field(&f, "password"));
    let t = now();
    if !id.is_empty() {
        let joined = app.db.write(|d| match d.device_accounts.get_mut(&id) {
            Some(a) if !ct_eq(&a.password, &token_key(password)) => false,
            Some(a) => {
                a.pid = Some(pid);
                true
            }
            None => {
                d.device_accounts.insert(id.clone(), DeviceAccount { password: token_key(password), user_id: hex16(), pid: Some(pid), created: t });
                d.gone_devices.remove(&id);
                true
            }
        }).map_err(internal(&uri))?;
        if !joined {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_device_account", "Invalid Device Account", &uri));
        }
    }
    let mut reply = login_reply(&app, Some(pid), "", &id, t, &uri)?;
    tracing::info!(target: "nalink", pid, device = id, "baas: federation linked");
    // Keep the existing "Register a profile" import fallback confined to federation.
    // Without a profile here the applet reports that the account has never used a Switch.
    let user = &mut reply["user"];
    if user["extras"]["self"]["nxAccount"].is_null() {
        let id = user["id"].as_str().unwrap_or_default();
        let mut b = [0u8; 168];
        b[..16].copy_from_slice(&sha2::Sha256::digest(format!("nxAccount:{id}").as_bytes())[..16]);
        user["extras"]["self"] = json!({
            "nxAccount": format!("01606150{}", base64::engine::general_purpose::STANDARD.encode(b)),
            "isMediaUploaded": true,
        });
    }
    Ok(reply)
}

/// User token from `/1.0.0/login` -> (pid, BaaS user id it was issued for).
pub(super) fn user_token(app: &App, headers: &HeaderMap) -> ApiResult<(Option<u64>, String)> {
    bearer(headers)
        .and_then(|t| app.keys.verify_baas_access(t, BAAS_ISSUER))
        .map(|c| (c.pid, c.sub))
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid_token"))
}

/// The device account a verified access token was issued to (tokens from before it was named: none).
fn token_device(headers: &HeaderMap) -> Option<String> {
    let payload = bearer(headers)?.split('.').nth(1)?;
    let claims: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    claims["bs:did"].as_str().filter(|d| !d.is_empty()).map(str::to_string)
}

/// The caller as user `id`: (pid, device account). A linked user answers to the account's BaaS id and
/// to the id its profile was created with, which is the one a console keeps when linking stopped
/// halfway on its side.
pub(super) fn own_user(app: &App, headers: &HeaderMap, id: &str, uri: &Uri) -> Result<(Option<u64>, Option<String>), Response> {
    let (pid, sub) = user_token(app, headers).map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid_token", "Token is invalid", uri))?;
    let device = token_device(headers);
    let created_as = || device.as_ref().is_some_and(|dev| app.db.read(|d| d.device_accounts.get(dev).is_some_and(|a| a.user_id.eq_ignore_ascii_case(id))));
    if sub.eq_ignore_ascii_case(id) || created_as() {
        Ok((pid, device))
    } else {
        Err(fail(StatusCode::FORBIDDEN, "insufficient_scope", "Token is insufficient", uri))
    }
}

/// Link the logged-in BaaS user to the Nintendo Account (Rustendo account) in the id_token. Linking
/// again, to the same account or another, moves this device account.
async fn link_user(State(app): S, uri: Uri, headers: HeaderMap, Path(id): Path<String>, Form(f): Fields) -> Result<Json<Value>, Response> {
    tracing::info!(target: "nalink", id, fields = ?f.keys().collect::<Vec<_>>(), "baas: link");
    let (token_pid, device) = own_user(&app, &headers, &id, &uri)?;
    let pid = na_pid(&app, &f, &uri)?;
    let created = app
        .db
        .write(|d| {
            let mut created = None;
            for (dev, a) in d.device_accounts.iter_mut() {
                if device.as_ref().map_or(a.user_id.eq_ignore_ascii_case(&id), |x| x == dev) {
                    a.pid = Some(pid);
                    created = Some(a.created);
                }
            }
            created
        })
        .map_err(internal(&uri))?;
    // No device account: the id and password shown on the website, which belong to that account already.
    let created = created.or_else(|| (token_pid == Some(pid)).then(now)).ok_or_else(|| fail(StatusCode::CONFLICT, "user_link_already_exists", "User link already exists", &uri))?;
    tracing::info!(target: "nalink", pid, id, "baas: linked");
    Ok(Json(user_json(&app, Some(pid), &id, created, None)))
}

/// `POST /1.0.0/users/{id}/unlink`: the console removes the Nintendo Account from the profile. Only
/// the caller's device account leaves; the account's other consoles stay linked. The path's id is
/// not checked, as a profile from another network still names its user there.
async fn unlink_user(State(app): S, uri: Uri, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<Value>, Response> {
    let (pid, sub) = user_token(&app, &headers).map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid_token", "Token is invalid", &uri))?;
    let device = token_device(&headers).unwrap_or_default();
    let user = app
        .db
        .write(|d| {
            d.device_accounts.get_mut(&device).map(|a| {
                a.pid = None;
                (a.user_id.clone(), a.created)
            })
        })
        .map_err(internal(&uri))?;
    tracing::info!(target: "nalink", id, device, found = user.is_some(), "baas: unlinked");
    if let Some(pid) = pid {
        console_presence::withdraw(&app, pid, &device, false);
    }
    let (user_id, created) = user.unwrap_or((sub, now()));
    Ok(Json(user_json(&app, None, &user_id, created, None)))
}

/// `DELETE /1.0.0/users/{id}/device_accounts/{device}`: the console drops the profile's sign-in. Only
/// the caller's own device account.
async fn delete_device(State(app): S, uri: Uri, headers: HeaderMap, Path((_, device)): Path<(String, String)>) -> Reply {
    let (pid, _) = user_token(&app, &headers).map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid_token", "Token is invalid", &uri))?;
    let device = device.to_ascii_lowercase();
    if token_device(&headers).as_ref() != Some(&device) {
        return Err(fail(StatusCode::FORBIDDEN, "insufficient_scope", "Token is insufficient", &uri));
    }
    app.db.write(|d| d.device_accounts.remove(&device)).map_err(internal(&uri))?;
    if let Some(pid) = pid {
        console_presence::withdraw(&app, pid, &device, false);
    }
    tracing::info!(target: "nalink", device, "baas: device account deleted");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `PATCH /1.0.0/users/{id}/device_accounts/{device}`: presence over REST, a JSON patch. Consoles send
/// it up the frontline instead (penne.rs); emulators use this.
async fn device_presence(State(app): S, uri: Uri, headers: HeaderMap, Path((id, device)): Path<(String, String)>, body: Bytes) -> Reply {
    let (pid, _) = own_user(&app, &headers, &id, &uri)?;
    let ops: Vec<Value> = serde_json::from_slice(&body).unwrap_or_default();
    let claim = console_presence::Claim::from_patch(&ops).ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_params", "Invalid Params", &uri))?;
    if let Some(pid) = pid {
        console_presence::publish(&app, pid, &device.chars().take(32).collect::<String>().to_ascii_lowercase(), claim);
    }
    Ok(get_user(State(app), uri, headers, Path(id)).await?.into_response())
}

/// `POST /1.0.0/users/{id}/generate_code`: friend codes do not change on Rustendo (the user object
/// says `regenerable: false`), so the refusal the console knows for "not now".
async fn generate_code(uri: Uri) -> Response {
    fail(StatusCode::UNPROCESSABLE_ENTITY, "friend_code_unregenerable_state", "Friend Code Unregenerable State", &uri)
}

/// `POST /1.0.0/image_upload`: the profile picture, sent while adding an account (a 404 is 2124-5104).
/// The picture is not kept, as the website owns avatars; the console needs `content.url`, which it
/// compares with the user's `thumbnailUrl`, and `content.format` (2124-3121 without them).
async fn image_upload(State(app): S, uri: Uri, headers: HeaderMap, _body: Bytes) -> Result<Json<Value>, Response> {
    let (pid, sub) = user_token(&app, &headers).map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid_token", "Token is invalid", &uri))?;
    let (id, t) = (hex16(), now());
    let url = user_json(&app, pid, &sub, t, None)["thumbnailUrl"].clone();
    Ok(Json(json!({
        "id": id, "ownerId": sub, "owner": { "id": sub }, "state": "STORED",
        "content": { "id": id, "width": 256, "height": 256, "format": "jpg", "url": url, "urlExpiresAt": 2147483647 },
        "createdAt": t, "updatedAt": t,
    })))
}

async fn get_user(State(app): S, uri: Uri, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<Value>, Response> {
    let (pid, device) = own_user(&app, &headers, &id, &uri)?;
    let created = app
        .db
        .read(|d| {
            pid.and_then(|p| d.accounts.get(&p).map(|a| a.created)).or_else(|| {
                device
                    .as_deref()
                    .and_then(|dev| d.device_accounts.get(dev))
                    .filter(|a| a.user_id.eq_ignore_ascii_case(&id))
                    .or_else(|| d.device_accounts.values().find(|a| a.user_id.eq_ignore_ascii_case(&id)))
                    .map(|a| a.created)
            })
        })
        .unwrap_or(0);
    Ok(Json(user_json(&app, pid, &id, created, None)))
}

/// The console syncs its profile here, as a JSON patch, and fails the sync (2124-3121) unless the
/// reply repeats what it sent. Permissions and its profile blob are kept.
///
/// shortcut: name, country, birthday and picture are repeated once and not kept (the website owns
/// them); keep them per profile if players miss their console's own.
async fn patch_user(State(app): S, uri: Uri, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, Response> {
    let (pid, _) = own_user(&app, &headers, &id, &uri)?;
    let ops: Vec<Value> = serde_json::from_slice(&body).unwrap_or_default();
    tracing::info!(target: "nalink", id, paths = ?ops.iter().filter_map(|o| o["path"].as_str()).collect::<Vec<_>>(), "baas: patch user");
    let set = |path: &str| ops.iter().rev().find(|o| o["path"] == path).map(|o| &o["value"]);
    let mut permissions = BTreeMap::new();
    for name in ["personalAnalytics", "personalNotification", "friendRequestReception"] {
        if let Some(v) = set(&format!("/permissions/{name}")).filter(|v| v.is_boolean()) {
            permissions.insert(name.to_string(), v.clone());
        }
    }
    for (name, known) in [("friends", &["EVERYONE", "FRIENDS", "SELF"][..]), ("presence", &["FRIENDS", "FAVORITE_FRIENDS", "SELF"][..])] {
        if let Some(v) = set(&format!("/permissions/{name}")).filter(|v| v.as_str().is_some_and(|s| known.contains(&s))) {
            permissions.insert(name.to_string(), v.clone());
        }
    }
    let nx_account = set("/extras/self/nxAccount").and_then(Value::as_str).filter(|s| s.len() <= 4096);
    if let Some(pid) = pid.filter(|_| !permissions.is_empty() || nx_account.is_some()) {
        app.db
            .write(|d| {
                let p = d.baas_profiles.entry(pid).or_default();
                p.permissions.extend(permissions);
                if let Some(blob) = nx_account {
                    p.nx_account = blob.into();
                }
            })
            .map_err(internal(&uri))?;
    }
    let Json(mut user) = get_user(State(app), uri, headers, Path(id)).await?;
    for name in ["nickname", "country", "birthday", "thumbnailUrl"] {
        if let Some(v) = set(&format!("/{name}")).filter(|v| v.is_string()) {
            user[name] = v.clone();
        }
    }
    if let Some(blob) = nx_account {
        user["extras"]["self"]["nxAccount"] = json!(blob);
    }
    Ok(Json(user))
}

/// Logs requests nothing answers, so a console's link attempt shows what is still missing.
/// Logs every request the account service sees (frontline keepalives excepted), so a stuck link
/// shows which endpoint the console hits after `user created` — the silent ones included.
pub(super) async fn log_request(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("").to_string();
    if !host.to_ascii_lowercase().starts_with("fro-") {
        tracing::info!(target: "req", method = %req.method(), host, path = req.uri().path(), params = ?crate::util::param_names(req.uri().query().unwrap_or("")), "req");
    }
    let (method, path) = (req.method().clone(), req.uri().path().to_string());
    let reply = next.run(req).await;
    // A console shows a refusal only as an error code, so name the call that got it.
    if host.contains(".nintendo.") && (reply.status().is_client_error() || reply.status().is_server_error()) {
        tracing::warn!(target: "nalink", status = reply.status().as_u16(), %method, host, path, "console refused");
    }
    reply
}

pub(super) async fn log_unknown(req: axum::extract::Request) -> Response {
    // Log every unmatched route, /api/ included, with the shape of its body (bounded): a missing endpoint and
    // the fields it is sent are what a stuck link / device-registration attempt needs to reveal. Never the
    // values: they hold passwords, tokens and personal data.
    let (parts, body) = req.into_parts();
    let host = parts.headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("").to_string();
    let kind = parts.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let body = match axum::body::to_bytes(body, 8192).await {
        Ok(b) => crate::util::body_shape(kind, &b),
        Err(_) => "over 8192 bytes, or cut off".into(),
    };
    // The vermillion gateway (gw.) must never see a 404 or it restarts its whole bootstrap forever:
    // an unhandled gw. path gets a shaped 200 {} instead.
    let gw = host.to_ascii_lowercase().starts_with("gw.");
    tracing::info!(target: "nalink", method = %parts.method, host, path = parts.uri.path(), params = ?crate::util::param_names(parts.uri.query().unwrap_or("")), gw,
        body, "no route");
    if gw {
        Json(json!({})).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// A known path asked with a method it does not take. Without this the router answers a silent 405,
/// `gw.` included. Suspected cause of 2259-6405 after sign-in (2154-5404 was a 404 the same way).
pub(super) async fn log_wrong_method(req: axum::extract::Request) -> Response {
    let mut reply = log_unknown(req).await;
    if reply.status() == StatusCode::NOT_FOUND {
        *reply.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::console_redirect;

    #[test]
    fn redirects() {
        assert!(console_redirect("nintendo://account.nx.sys"));
        assert!(console_redirect("npf5c38e31cd085304b://auth"));
        for bad in ["https://evil.example/cb", "nintendo:/x", "npf://auth", "npfzz://auth", "nintendo://a#b", "javascript://x"] {
            assert!(!console_redirect(bad), "{bad}");
        }
    }
}
