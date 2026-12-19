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

use super::*;
use base64::Engine as _;
use sha2::Digest as _;
use axum::{
    body::Bytes,
    extract::{Path, Query},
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
        .route("/1.0.0/users", post(create_user))
        .route("/1.0.0/federation", post(federation))
        .route("/1.0.0/users/{id}", get(get_user).patch(patch_user))
        .route("/1.0.0/users/{id}/link", post(link_user))
        .route("/1.0.0/devices/snapshot", post(devices_snapshot))
        .route("/1.0.0/push_channels/{user}/{device}", put(push_channel))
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
fn device_password() -> String {
    const CS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    random_bytes(40).iter().map(|b| CS[*b as usize % CS.len()] as char).collect()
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
    tracing::info!(target: "nalink", query = uri.query().unwrap_or(""), "authorize page");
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
    Form(f): Form<SignIn>,
) -> Response {
    let query = uri.query().unwrap_or("");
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
    let code = random_token(32);
    let challenge = [field(&q, "session_token_code_challenge"), field(&q, "code_challenge")].concat();
    let saved = app.db.write(|d| {
        let t = now();
        d.na_codes.retain(|_, c| c.exp > t);
        d.na_codes.insert(token_key(&code), NaCode { pid, client_id: field(&q, "client_id").into(), challenge, exp: t + CODE_TTL });
    });
    if saved.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, page(query, "Something went wrong. Try again.")).into_response();
    }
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
            "id_token": na_id_token(&app, &na, &client, pid, &access)?,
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

/// The OpenID Connect id_token the account applet validates. `iss`/`jku` name the issuer and its
/// key set so the console can verify the signature (a kid/issuer mismatch is 2124-312x), and
/// `at_hash` ties the token to the access token returned with it. It also carries the `typ`/`pid`
/// that `federation` reads when the console later hands this id_token to BaaS.
fn na_id_token(app: &App, na: &str, client: &str, pid: u64, access_token: &str) -> anyhow::Result<String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let at_hash = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&sha2::Sha256::digest(access_token.as_bytes())[..16]);
    app.keys.sign_value(
        &json!({
            "iss": NA_ISSUER, "aud": client, "sub": na,
            "iat": now, "exp": now + NA_ACCESS_TTL, "jti": random_token(16),
            "typ": "na_id_token", "pid": pid, "at_hash": at_hash,
        }),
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
    tracing::info!(target: "nalink", body = %body, "users/me body");
    Ok(Json(body))
}

// ---------- BaaS users ----------

/// BaaS user object (kinnay's wiki, BAAS Server). `device` is shown with its password only on
/// creation.
fn user_json(app: &App, pid: Option<u64>, user_id: &str, created: u64, new_device: Option<(&str, &str)>) -> Value {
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
                "friendCode": { "id": a.friend_code, "regenerable": false, "regenerableAt": 0, "createdAt": a.created, "updatedAt": a.created },
            }),
        ),
        None => (user_id.to_string(), String::new(), json!({})),
    };
    // The profile thumbnail. kinnay's BaaS wiki: thumbnailUrl (256) + thumbnail2Url (512) +
    // thumbnailUploadedAt. nextendo's note: a thumbnail that does not resolve is 2124-7404 during
    // "add account", so always serve a URL (a default one when the account kept its default avatar).
    // The website composites the avatar layers; the token carries them plus the nickname so the
    // default render (name gradient + initials) matches the site's Avatar component.
    let thumb = linked.as_ref().map(|(a, _)| &a.avatar);
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        json!({
            "b": thumb.and_then(|x| x.background.as_deref()),
            "i": thumb.and_then(|x| x.icon.as_deref()),
            "f": thumb.and_then(|x| x.frame.as_deref()),
            "n": nickname.as_str(),
        })
        .to_string(),
    );
    let thumb1 = format!("{}/icons/avatar/256/{token}", app.base_url);
    let thumb2 = format!("{}/icons/avatar/512/{token}", app.base_url);
    let mut devices: Vec<Value> = match pid {
        Some(pid) => app.db.read(|d| d.device_accounts.iter().filter(|(_, v)| v.pid == Some(pid)).map(|(k, _)| json!({ "id": k })).collect()),
        None => Vec::new(),
    };
    if let Some((id, password)) = new_device {
        devices.retain(|d| d["id"] != id);
        devices.push(json!({ "id": id, "password": password }));
    }
    // "Register a profile" is an import: the console restores the profile from extras.self.nxAccount.
    // A bare self (no blob) fails and the console reports the account was never used on a Switch. Mint
    // a structurally valid blob (magic 01606150 + base64 of 168 bytes, first 16 a non-zero id).
    let self_extras = if linked.is_some() {
        let mut b = [0u8; 168];
        b[..16].copy_from_slice(&sha2::Sha256::digest(format!("nxAccount:{id}").as_bytes())[..16]);
        json!({ "nxAccount": format!("01606150{}", base64::engine::general_purpose::STANDARD.encode(b)), "isMediaUploaded": true })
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
            "personalAnalytics": true, "personalNotification": true, "friendRequestReception": true,
            "friends": "EVERYONE", "presence": "FRIENDS",
            "presenceUpdatedAt": created, "personalAnalyticsUpdatedAt": created, "personalNotificationUpdatedAt": created,
        },
        "extras": { "self": self_extras, "favoriteFriends": {}, "friends": {}, "foaf": {}, "everyone": {} },
        "presence": {
            "state": "OFFLINE",
            "extras": { "self": {}, "favoriteFriends": {}, "friends": {}, "foaf": {}, "everyone": {} },
            "updatedAt": created, "logoutAt": 0,
        },
        "deleted": false, "blocksUpdatedAt": created_at, "friendsUpdatedAt": created_at,
        "createdAt": created_at, "updatedAt": created,
    })
}

fn app_client(app: &App, headers: &HeaderMap) -> ApiResult<Claims> {
    bearer(headers).and_then(|t| app.keys.verify(t, "baas_app")).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid_token"))
}

/// New BaaS user for a console profile: one device account, not yet linked.
async fn create_user(State(app): S, headers: HeaderMap) -> ApiResult<Response> {
    app_client(&app, &headers)?;
    let (device, password, user_id, t) = (hex16(), device_password(), hex16(), now());
    app.db.write(|d| d.device_accounts.insert(device.clone(), DeviceAccount { password: token_key(&password), user_id: user_id.clone(), pid: None, created: t }))?;
    let body = user_json(&app, None, &user_id, t, Some((&device, &password)));
    tracing::info!(target: "nalink", device, user_id, body = %body, "baas: user created");
    Ok((StatusCode::CREATED, [(header::LOCATION, format!("/1.0.0/users/{user_id}"))], Json(body)).into_response())
}

/// `/1.0.0/login` for a console's device account: (pid if linked, BaaS user id, created).
pub(super) fn device_login(app: &App, id: &str, password: &str) -> Option<(Option<u64>, String, u64)> {
    app.db.read(|d| {
        d.device_accounts.get(&id.to_ascii_lowercase()).filter(|a| ct_eq(&a.password, &token_key(password))).map(|a| (a.pid, a.user_id.clone(), a.created))
    })
}

/// Login reply: tokens plus the user. Unlinked users get tokens without a pid, which game servers
/// refuse (they need the pid claim).
/// The BaaS ID token (Switch-Tokens wiki): the console decodes this to confirm the account is a
/// registered network service account. Carries the documented BaaS claims and also keeps our `pid`,
/// so our own game servers still verify it by `typ`+`pid`. jku -> the BaaS certificates URL.
fn baas_id_token(app: &App, sub: &str, device_id: &str, pid: Option<u64>) -> anyhow::Result<String> {
    let now = now();
    app.keys.sign_value(
        &json!({
            "sub": sub, "aud": BAAS_AUD, "exp": now + TOKEN_TTL, "iat": now,
            "iss": BAAS_ISSUER, "jti": random_token(16), "typ": "id_token",
            "bs:did": device_id, "hm": pid.is_some(),
            // The production id_token always carries a nintendo (application) block, even with no aauth
            // token; without it the console treats the account as never set up.
            "nintendo": {
                "ai": "0100f8f0000a2000", "av": "0033", "at": now,
                "edi": random_token(45), "tbh": random_token(24), "tbn": random_token(12),
            },
            "pid": pid,
        }),
        Some(BAAS_JKU),
        None,
    )
}

pub(super) fn login_reply(app: &App, pid: Option<u64>, user_id: &str, device_id: &str, created: u64, aud: &str) -> ApiResult<Json<Value>> {
    if let Some(pid) = pid {
        let (banned, verified) = app.db.read(|d| d.accounts.get(&pid).map(|a| (a.banned || a.locked, a.email_verified))).unwrap_or((true, false));
        if banned {
            return Err(err(StatusCode::FORBIDDEN, "this account is suspended"));
        }
        if app.require_verified_email && !verified {
            return Err(err(StatusCode::FORBIDDEN, "verify your email address on the website first"));
        }
    }
    let user = user_json(app, pid, user_id, created, None);
    tracing::info!(target: "nalink", body = %user, "login/federation user");
    let sub = user["id"].as_str().unwrap_or(user_id).to_string();
    let id_token = baas_id_token(app, &sub, device_id, pid)?;
    let access = app.keys.sign(&Claims::new("baas_access", &sub, aud, TOKEN_TTL, pid), None)?;
    Ok(Json(json!({ "idToken": id_token, "accessToken": access, "tokenType": "Bearer", "expiresIn": TOKEN_TTL, "user": user })))
}

/// The pid an NA id_token from `/connect/1.0.0/api/token` names.
fn na_pid(app: &App, f: &HashMap<String, String>) -> ApiResult<u64> {
    app.keys
        .verify(field(f, "idToken"), "na_id_token")
        .and_then(|c| c.pid)
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "invalid_idp_account"))
}

/// Sign in with the Nintendo Account id_token: the device account (made here or unknown to us)
/// joins that Rustendo account.
async fn federation(State(app): S, headers: HeaderMap, Form(f): Fields) -> ApiResult<Json<Value>> {
    tracing::info!(target: "nalink", fields = ?f.keys().collect::<Vec<_>>(), "baas: federation");
    let client = app_client(&app, &headers)?;
    let pid = na_pid(&app, &f)?;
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
                true
            }
        })?;
        if !joined {
            return Err(err(StatusCode::BAD_REQUEST, "invalid_device_account"));
        }
    }
    tracing::info!(target: "nalink", pid, device = id, "baas: federation linked");
    login_reply(&app, Some(pid), "", &id, t, &client.aud)
}

/// User token from `/1.0.0/login` -> (pid, BaaS user id it was issued for).
fn user_token(app: &App, headers: &HeaderMap) -> ApiResult<(Option<u64>, String)> {
    bearer(headers)
        .and_then(|t| app.keys.verify(t, "baas_access"))
        .map(|c| (c.pid, c.sub))
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid_token"))
}

/// Link the logged-in BaaS user to the Nintendo Account (Rustendo account) in the id_token.
async fn link_user(State(app): S, headers: HeaderMap, Path(id): Path<String>, Form(f): Fields) -> ApiResult<Json<Value>> {
    tracing::info!(target: "nalink", id, fields = ?f.keys().collect::<Vec<_>>(), "baas: link");
    let (token_pid, sub) = user_token(&app, &headers)?;
    if !sub.eq_ignore_ascii_case(&id) {
        return Err(err(StatusCode::FORBIDDEN, "insufficient_scope"));
    }
    let pid = na_pid(&app, &f)?;
    if token_pid.is_some_and(|p| p != pid) {
        return Err(err(StatusCode::CONFLICT, "user_link_already_exists"));
    }
    let created = app.db.write(|d| {
        let mut created = None;
        for a in d.device_accounts.values_mut().filter(|a| a.user_id.eq_ignore_ascii_case(&id)) {
            a.pid = Some(pid);
            created = Some(a.created);
        }
        created
    })?;
    let created = created.ok_or_else(|| err(StatusCode::NOT_FOUND, "resource_is_not_found"))?;
    tracing::info!(target: "nalink", pid, id, "baas: linked");
    Ok(Json(user_json(&app, Some(pid), &id, created, None)))
}

async fn get_user(State(app): S, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let (pid, sub) = user_token(&app, &headers)?;
    if !sub.eq_ignore_ascii_case(&id) {
        return Err(err(StatusCode::FORBIDDEN, "insufficient_scope"));
    }
    let created = pid.and_then(|p| app.db.read(|d| d.accounts.get(&p).map(|a| a.created))).unwrap_or(0);
    Ok(Json(user_json(&app, pid, &id, created, None)))
}

/// The console syncs its profile here. shortcut: changes are logged and ignored (the website owns
/// the name); keep the nickname or permissions if players miss them.
async fn patch_user(State(app): S, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> ApiResult<Json<Value>> {
    tracing::info!(target: "nalink", id, body = %String::from_utf8_lossy(&body), "baas: patch user (ignored)");
    get_user(State(app), headers, Path(id)).await
}

/// Logs requests nothing answers, so a console's link attempt shows what is still missing.
/// Logs every request the account service sees (frontline keepalives excepted), so a stuck link
/// shows which endpoint the console hits after `user created` — the silent ones included.
pub(super) async fn log_request(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("").to_string();
    if !host.starts_with("fro-") {
        tracing::info!(target: "req", method = %req.method(), host, uri = %req.uri(), "req");
    }
    next.run(req).await
}

pub(super) async fn log_unknown(req: axum::extract::Request) -> Response {
    // Log every unmatched route, /api/ included, with its body (bounded): a missing endpoint and the
    // payload it expects are exactly what a stuck link / device-registration attempt needs to reveal.
    let (parts, body) = req.into_parts();
    let host = parts.headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("").to_string();
    let body = axum::body::to_bytes(body, 8192).await.unwrap_or_default();
    // The vermillion gateway (gw.) must never see a 404 or it restarts its whole bootstrap forever:
    // an unhandled gw. path gets a shaped 200 {} instead.
    let gw = host.to_ascii_lowercase().starts_with("gw.");
    tracing::info!(target: "nalink", method = %parts.method, host, uri = %parts.uri, gw,
        body = %String::from_utf8_lossy(&body), "no route");
    if gw {
        Json(json!({})).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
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
