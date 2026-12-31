//! The console's own friend list: the friends sysmodule (nnFriends) on the BaaS host
//! (`e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com`), plus the friend invitation inbox on
//! `app.lp1.five.nintendo.net`. Without these the console shows 2121-3404 on refresh (no
//! `/2.0.0/users/{id}/friends`) and 2121-3499 when adding a friend code (405 on `GET /1.0.0/users`).
//!
//! | Method | Path | Answer |
//! | --- | --- | --- |
//! | GET | `/1.0.0/users?filter.links.friendCode.id.$in=1234-5678-9012` (or `filter.id.$in=<baas id>`) | `{items: [user]}`, `{items: []}` when nobody matches |
//! | GET | `/2.0.0/users/{id}/friends?count=300` | list of `{friendId, friend: user, isFavorite, createdAt, updatedAt, friendNote, extras}` |
//! | PATCH, DELETE | `/2.0.0/users/{id}/friends/{friendId}` | the relationship (favourite, note and online alert kept); 204 after unfriending |
//! | GET | `/2.0.0/users/{id}/relationships/{targetId}` | `{userId, targetUserId, isFriend, isFavoriteFriend, isBlocking, sentFriendRequestIds}` |
//! | POST | `/2.0.0/friend_requests` `{receiverId}` or `{friendCode}` (JSON or form) | 201 request, `state` `AUTHORIZED` when they had asked first |
//! | GET | `/2.0.0/users/{id}/friend_requests/{inbox,outbox}` | list of requests (`PENDING`) |
//! | PATCH | `/2.0.0/friend_requests/{id}` `[{op, path: "/state", value}]` | `AUTHORIZED` accepts, `REJECTED` declines, `CANCELED` withdraws |
//! | DELETE | `/2.0.0/friend_requests/{id}` | withdraws (`CANCELED`) |
//! | GET, POST | `/1.0.0/users/{id}/blocks` `{targetUserId}` | list of `{targetUserId, targetUser}`; the new one |
//! | DELETE | `/1.0.0/users/{id}/blocks/{targetId}` | 204 |
//! | GET | `/v1/friend_recommendations` (`api-lp1.frs`) | `{items: []}` |
//! | GET | `/1/{userId}-{fingerprint}`, `/2/...` (cdn-image host, `?width=`) | the website's JPEG render of a user icon, 256 / 512 unless asked |
//!
//! A list is `{count, etag, items, itemsPerPage: 100}`. Errors are BaaS errors
//! (`{status, errorCode, title, detail, instance, type}`, kinnay's BAAS-Server wiki). Wire shapes
//! from openpak/nx-baas (AGPL-3.0-only; README Credits: its friend-code query is a hardware capture)
//! and the wiki.
//!
//! Friends and requests are the website's own (`Data::friends`, `Data::requests`), so a friend added
//! on the console, the website or a launcher shows on all three. A request's id is the two pids, so
//! nothing new is stored.
//!
//! shortcut: friendship and request times are not kept, so createdAt is the newer account's age;
//! store them with the pair if players miss "friends since". Invitations are not kept. A friend's
//! presence is console_presence.rs; anyone else's user object says OFFLINE.

use super::*;
use sha2::Digest as _;
use axum::{
    extract::Query,
    http::Uri,
    routing::patch,
};

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/2.0.0/users/{id}/friends", get(friends))
        .route("/2.0.0/users/{id}/friends/{friend}", patch(friend).delete(unfriend))
        .route("/2.0.0/users/{id}/relationships/{target}", get(relationship))
        .route("/2.0.0/users/{id}/friend_requests/{mailbox}", get(requests))
        .route("/2.0.0/friend_requests", post(send_request))
        .route("/2.0.0/friend_requests/{id}", patch(answer_request).delete(cancel_request))
        .route("/1.0.0/users/{id}/blocks", get(blocks).post(block))
        .route("/1.0.0/users/{id}/blocks/{target}", axum::routing::delete(unblock))
        .route("/v1/friend_recommendations", get(|| async { Json(json!({ "items": [] })) }))
        .route("/v2/users/{id}/invitations/inbox", get(invitations))
        .route("/1/{key}", get(|s: State<Arc<App>>, p: Path<String>, q: Query<HashMap<String, String>>| avatar(s, p, q, 256)))
        .route("/2/{key}", get(|s: State<Arc<App>>, p: Path<String>, q: Query<HashMap<String, String>>| avatar(s, p, q, 512)))
}

/// What a player set about one friend on their console.
#[derive(Serialize, Deserialize, Clone, Default)]
pub(super) struct Prefs {
    #[serde(default)]
    pub(super) favorite: bool,
    #[serde(default)]
    note: String,
    /// The "is online" pop-up for this friend, on unless turned off.
    #[serde(default)]
    quiet: bool,
}

/// The icon a user object's thumbnailUrl names, fetched from the website that renders it. The
/// friends module only loads icons from Nintendo's image CDN host, so Core serves them there.
/// shortcut: no cache, one website fetch per icon load; cache by token if load shows up.
async fn avatar(State(app): S, Path(key): Path<String>, Query(q): Query<HashMap<String, String>>, size: u32) -> Response {
    // `<user id>-<fingerprint>`; the fingerprint only makes a changed avatar a new URL.
    let id = key.split('-').next().unwrap_or("");
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    // The console asks the CDN for the size it draws (`?width=128&height=128` in a friend's profile)
    // and expects exactly that, as Nintendo's CDN resizes: ask the website for that size.
    let size = q.get("width").and_then(|w| w.parse::<u32>().ok()).map_or(size, |w| w.clamp(16, 512));
    let default_avatar = |cache_control: &'static str| {
        let bytes = default_avatar_bytes(size);
        ([(header::CONTENT_TYPE, "image/jpeg"), (header::CACHE_CONTROL, cache_control)], with_jfif(bytes.to_vec())).into_response()
    };
    let Some(host) = app.base_url.strip_prefix("https://").map(|h| h.split('/').next().unwrap_or(h)) else {
        tracing::debug!(target: "nalink", base = app.base_url, size, "avatar: no https website, serving default jpeg");
        return default_avatar("public, max-age=86400");
    };
    // An unknown or unlinked user gets the nameless default.
    let token = app.db.read(|d| nalink::avatar_token(d.accounts.values().find(|a| a.baas_id.eq_ignore_ascii_case(id))));
    let request = format!("GET /icons/avatar/{size}/{token} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Rustendo (https://rustendo.network, 1)\r\nAccept: image/jpeg\r\nConnection: close\r\n\r\n");
    match discord::send(host, request.as_bytes()).await.and_then(|raw| discord::split_response(&raw)) {
        Ok((200, jpeg)) => ([(header::CONTENT_TYPE, "image/jpeg"), (header::CACHE_CONTROL, "public, max-age=86400")], with_jfif(jpeg)).into_response(),
        Ok((status, _)) => {
            tracing::warn!(target: "nalink", status, size, "avatar: website refused, serving default jpeg");
            default_avatar("no-store")
        }
        Err(e) => {
            tracing::warn!(target: "nalink", error = %e, "avatar: website unreachable, serving default jpeg");
            default_avatar("no-store")
        }
    }
}

fn default_avatar_bytes(size: u32) -> &'static [u8] {
    if size <= 128 {
        include_bytes!("default_avatar_128.jpg")
    } else if size <= 256 {
        include_bytes!("default_avatar.jpg")
    } else {
        include_bytes!("default_avatar_512.jpg")
    }
}

/// A JPEG with a JFIF APP0 header. The website's renderer writes none (SOI then DQT); Nintendo's
/// icons are expected to carry one. Suspected cause of the friends module showing "?" for a served icon.
fn with_jfif(jpeg: Vec<u8>) -> Vec<u8> {
    if !jpeg.starts_with(&[0xFF, 0xD8]) || jpeg.get(2..4) == Some(&[0xFF, 0xE0]) {
        return jpeg;
    }
    const APP0: [u8; 18] = [0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0];
    [&jpeg[..2], &APP0[..], &jpeg[2..]].concat()
}

pub(super) type Reply = Result<Response, Response>;

/// A BaaS error body.
pub(super) fn fail(status: StatusCode, code: &str, title: &str, uri: &Uri) -> Response {
    let n = status.as_u16();
    let body = json!({
        "status": n, "errorCode": code, "title": title, "detail": title, "instance": uri.path(),
        "type": format!("https://baas.nintendo.com/errors/1.0.0/{n}/{code}"),
    });
    (status, Json(body)).into_response()
}

pub(super) fn internal(uri: &Uri) -> impl Fn(anyhow::Error) -> Response + '_ {
    move |e| {
        tracing::error!("baas friends: {e:#}");
        fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_server_error", "Internal Server Error", uri)
    }
}

/// The caller's pid (None: not linked to a Rustendo account). With `id`, the token must be that user's.
fn caller(app: &App, headers: &HeaderMap, id: Option<&str>, uri: &Uri) -> Result<Option<u64>, Response> {
    if let Some(id) = id {
        return nalink::own_user(app, headers, id, uri).map(|(pid, _)| pid);
    }
    nalink::user_token(app, headers).map(|(pid, _)| pid).map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid_token", "Token is invalid", uri))
}

fn linked(pid: Option<u64>, uri: &Uri) -> Result<u64, Response> {
    pid.ok_or_else(|| fail(StatusCode::FORBIDDEN, "insufficient_scope", "Token is insufficient", uri))
}

fn by_baas(d: &Data, id: &str) -> Option<u64> {
    d.accounts.values().find(|a| a.baas_id.eq_ignore_ascii_case(id)).map(|a| a.pid)
}

fn baas_of(app: &App, pid: u64) -> String {
    app.db.read(|d| d.accounts.get(&pid).map(|a| a.baas_id.clone())).unwrap_or_default()
}

/// The user object of `pid` as `me` sees it: the account's own minus its device accounts and private extras, and
/// with zeros for a friend code `me` must not see (`Data::hides_code`).
/// shortcut: zeros keep the shape consoles parse; not tried on a real one, drop the field if it refuses them.
/// Never call it inside `app.db.read`/`write`: `user_json` reads the store itself.
pub(super) fn public_user(app: &App, me: u64, pid: u64) -> Value {
    let (baas_id, created) = app.db.read(|d| d.accounts.get(&pid).map(|a| (a.baas_id.clone(), a.created))).unwrap_or_default();
    let mut u = nalink::user_json(app, Some(pid), &baas_id, created, None);
    u["deviceAccounts"] = json!([]);
    u["extras"]["self"] = json!({});
    if app.db.read(|d| d.hides_code(me, pid)) {
        u["links"]["friendCode"]["id"] = json!("0000-0000-0000");
    }
    u
}

/// `{count, etag, items, itemsPerPage}`. The etag is `""` for an empty list, else a quoted hash of the items.
fn list(items: Vec<Value>) -> Response {
    let etag = if items.is_empty() {
        "\"\"".to_string()
    } else {
        let h = sha2::Sha256::digest(Value::Array(items.clone()).to_string().as_bytes());
        format!("\"{}\"", h[..8].iter().map(|b| format!("{b:02x}")).collect::<String>())
    };
    Json(json!({ "count": items.len(), "etag": etag, "items": items, "itemsPerPage": 100 })).into_response()
}

/// Newer of the two accounts' creation times (see the shortcut above).
fn since(app: &App, a: u64, b: u64) -> u64 {
    app.db.read(|d| [a, b].iter().filter_map(|p| d.accounts.get(p).map(|x| x.created)).max().unwrap_or(0))
}

fn relationship_json(app: &App, me: u64, other: u64) -> Value {
    let t = since(app, me, other);
    let prefs = app.db.read(|d| d.friend_prefs.get(&format!("{me}:{other}")).cloned()).unwrap_or_default();
    let mut friend = public_user(app, me, other);
    friend["presence"] = console_presence::presence_json(app, other, me);
    json!({
        "friendId": baas_of(app, other), "friend": friend, "isFavorite": prefs.favorite,
        "createdAt": t, "updatedAt": t, "friendNote": prefs.note,
        "extras": { "self": { "isConfirmed": true, "isOnlineNotification": !prefs.quiet } },
    })
}

/// A request made before ids were kept: sender and receiver pids, 8 hex digits each.
fn legacy_request_id(from: u64, to: u64) -> String {
    format!("{from:08x}{to:08x}")
}

fn parse_legacy_request_id(id: &str) -> Option<(u64, u64)> {
    if id.len() != 16 || !id.is_ascii() {
        return None;
    }
    Some((u64::from_str_radix(&id[..8], 16).ok()?, u64::from_str_radix(&id[8..], 16).ok()?))
}

/// A request's (id, sent time): its own when kept, else the legacy pid id and the newer account's age.
fn request_meta(app: &App, from: u64, to: u64) -> (String, u64) {
    match app.db.read(|d| d.request_meta.get(&format!("{from}:{to}")).copied()) {
        Some((id, sent)) => (format!("{id:016x}"), sent),
        None => (legacy_request_id(from, to), since(app, from, to)),
    }
}

/// The (from, to) a request id names.
fn find_request(d: &Data, id: &str) -> Option<(u64, u64)> {
    let kept = d.request_meta.iter().find(|(_, (n, _))| format!("{n:016x}").eq_ignore_ascii_case(id));
    match kept {
        Some((k, _)) => k.split_once(':').and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?))),
        // Only a pair that exists: a spent random id parses as two junk pids.
        None => parse_legacy_request_id(id)
            .filter(|p| !d.request_meta.contains_key(&format!("{}:{}", p.0, p.1)))
            .filter(|&(a, b)| d.requests.contains(&(a, b)) || d.friends.contains(&pair(a, b))),
    }
}

fn request_json(app: &App, me: u64, from: u64, to: u64, state: &str) -> Value {
    let (id, t) = request_meta(app, from, to);
    json!({
        "id": id, "state": state, "channels": ["FRIEND_CODE"],
        "senderId": baas_of(app, from), "sender": public_user(app, me, from),
        "receiverId": baas_of(app, to), "receiver": public_user(app, me, to),
        "createdAt": t, "updatedAt": t,
    })
}

/// `GET /1.0.0/users?filter.links.friendCode.id.$in=1234-5678-9012[,...]` (the add-friend search) or
/// `filter.id.$in=<baas id>[,...]`. Banned and locked accounts are not found.
pub(super) async fn search(State(app): S, headers: HeaderMap, uri: Uri, Query(q): Query<HashMap<String, String>>) -> Reply {
    let me = caller(&app, &headers, None, &uri)?.unwrap_or(0);
    let values = |key: &str| q.get(key).map(|v| v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect::<Vec<_>>()).unwrap_or_default();
    let (codes, ids) = (values("filter.links.friendCode.id.$in"), values("filter.id.$in"));
    if q.keys().any(|k| k.starts_with("filter.links.friendCode")) && codes.iter().any(|c| parse_code(c).is_none()) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_friend_code_format", "Invalid Friend Code Format", &uri));
    }
    let codes: Vec<String> = codes.iter().filter_map(|c| parse_code(c)).collect();
    let pids: Vec<u64> = app.db.read(|d| {
        d.accounts
            .values()
            .filter(|a| !a.banned && !a.locked)
            .filter(|a| codes.contains(&a.friend_code) || ids.iter().any(|i| a.baas_id.eq_ignore_ascii_case(i)))
            .map(|a| a.pid)
            .take(100)
            .collect()
    });
    // A 200 is not logged elsewhere: say whether the console got nobody or got a user it then dropped.
    tracing::info!(target: "nalink", ?codes, ?ids, found = ?pids, "baas: user search");
    let items: Vec<Value> = pids.into_iter().map(|p| {
        let mut u = public_user(&app, me, p);
        // Searched by friend code: that one is known.
        if let Some(code) = app.db.read(|d| d.accounts.get(&p).map(|a| a.friend_code.clone())).filter(|c| codes.contains(c)) {
            u["links"]["friendCode"]["id"] = json!(format_code(&code)[3..]);
        }
        u
    }).collect();
    Ok(Json(json!({ "items": items })).into_response())
}

/// `GET /2.0.0/users/{id}/friends`: an unlinked user has none.
async fn friends(State(app): S, headers: HeaderMap, uri: Uri, Path(id): Path<String>) -> Reply {
    let Some(me) = caller(&app, &headers, Some(&id), &uri)? else { return Ok(list(Vec::new())) };
    let mut theirs = app.db.read(|d| d.friends_of(me));
    theirs.sort_unstable();
    Ok(list(theirs.into_iter().map(|f| relationship_json(&app, me, f)).collect()))
}

fn friend_of(app: &App, me: u64, baas_id: &str) -> Option<u64> {
    app.db.read(|d| by_baas(d, baas_id).filter(|&f| d.friends.contains(&pair(me, f))))
}

/// `PATCH /2.0.0/users/{id}/friends/{friendId}`, a JSON patch of `/isFavorite`, `/friendNote` (at most
/// 20 characters) and `/extras/self/isOnlineNotification`; answers with the relationship. Anything
/// else is left as it is.
async fn friend(State(app): S, headers: HeaderMap, uri: Uri, Path((id, f)): Path<(String, String)>, body: Bytes) -> Reply {
    let me = linked(caller(&app, &headers, Some(&id), &uri)?, &uri)?;
    let other = friend_of(&app, me, &f).ok_or_else(|| fail(StatusCode::NOT_FOUND, "resource_is_not_found", "Specified resource is not found", &uri))?;
    let ops: Vec<Value> = serde_json::from_slice(&body).unwrap_or_default();
    app.db
        .write(|d| {
            let p = d.friend_prefs.entry(format!("{me}:{other}")).or_default();
            for op in &ops {
                match (op["path"].as_str().unwrap_or(""), &op["value"]) {
                    ("/isFavorite" | "/isFavoriteFriend", Value::Bool(v)) => p.favorite = *v,
                    ("/extras/self/isOnlineNotification", Value::Bool(v)) => p.quiet = !v,
                    ("/friendNote", Value::String(v)) if v.chars().count() <= 20 => p.note = v.clone(),
                    _ => {}
                }
            }
        })
        .map_err(internal(&uri))?;
    Ok(Json(relationship_json(&app, me, other)).into_response())
}

async fn unfriend(State(app): S, headers: HeaderMap, uri: Uri, Path((id, f)): Path<(String, String)>) -> Reply {
    let me = linked(caller(&app, &headers, Some(&id), &uri)?, &uri)?;
    let other = friend_of(&app, me, &f).ok_or_else(|| fail(StatusCode::NOT_FOUND, "resource_is_not_found", "Specified resource is not found", &uri))?;
    app.db.write(|d| d.unfriend(me, other)).map_err(internal(&uri))?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn relationship(State(app): S, headers: HeaderMap, uri: Uri, Path((id, target)): Path<(String, String)>) -> Reply {
    let me = caller(&app, &headers, Some(&id), &uri)?;
    let (other, is_friend, sent, favorite, blocking) = app.db.read(|d| {
        let other = by_baas(d, &target);
        let f = me.zip(other).is_some_and(|(m, o)| d.friends.contains(&pair(m, o)));
        let s = me.zip(other).is_some_and(|(m, o)| d.requests.contains(&(m, o)));
        let favorite = me.zip(other).and_then(|(m, o)| d.friend_prefs.get(&format!("{m}:{o}"))).is_some_and(|p| p.favorite);
        (other, f, s, f && favorite, me.zip(other).is_some_and(|b| d.blocks.contains(&b)))
    });
    let mut body = json!({
        "userId": id, "targetUserId": target, "isFriend": is_friend, "isFavoriteFriend": favorite, "isBlocking": blocking,
        "sentFriendRequestIds": if sent { json!([request_meta(&app, me.unwrap_or(0), other.unwrap_or(0)).0]) } else { json!([]) },
    });
    if let Some(o) = other {
        body["targetUser"] = public_user(&app, me.unwrap_or(0), o);
    }
    Ok(Json(body).into_response())
}

/// `GET /2.0.0/users/{id}/friend_requests/inbox` or `/outbox`: pending requests, newest pid first.
async fn requests(State(app): S, headers: HeaderMap, uri: Uri, Path((id, mailbox)): Path<(String, String)>, Query(q): Query<HashMap<String, String>>) -> Reply {
    let Some(me) = caller(&app, &headers, Some(&id), &uri)? else { return Ok(list(Vec::new())) };
    if q.get("filter.state.$eq").is_some_and(|s| s != "PENDING") {
        return Ok(list(Vec::new()));
    }
    let outbox = mailbox == "outbox";
    let mut pairs: Vec<(u64, u64)> = app.db.read(|d| d.requests.iter().filter(|&&(from, to)| if outbox { from == me } else { to == me }).copied().collect());
    pairs.sort_unstable_by(|a, b| b.cmp(a));
    let items = pairs
        .into_iter()
        .take(100)
        .map(|(from, to)| {
            let mut r = request_json(&app, me, from, to, "PENDING");
            if !outbox {
                let read = app.db.read(|d| d.request_meta.get(&format!("{from}:{to}")).is_some_and(|(id, _)| d.read_requests.contains(id)));
                r["extras"] = json!({ "receiver": { "read": read } });
            }
            r
        })
        .collect();
    Ok(list(items))
}

/// A JSON or form body as a flat map of strings.
fn fields(body: &[u8]) -> HashMap<String, String> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => m.into_iter().filter_map(|(k, v)| Some((k, v.as_str()?.to_owned()))).collect(),
        _ => serde_urlencoded::from_bytes(body).unwrap_or_default(),
    }
}

/// `POST /2.0.0/friend_requests`: a request, or friends at once when the other player had asked first.
async fn send_request(State(app): S, headers: HeaderMap, uri: Uri, body: Bytes) -> Reply {
    let me = linked(caller(&app, &headers, None, &uri)?, &uri)?;
    let f = fields(&body);
    tracing::info!(target: "nalink", me, fields = ?f.keys().collect::<Vec<_>>(), "baas: friend request");
    let other = app.db.read(|d| {
        if let Some(code) = f.get("friendCode") {
            return d.by_friend_code(code).map(|a| a.pid);
        }
        f.get("receiverId").or_else(|| f.get("userId")).and_then(|id| by_baas(d, id))
    });
    let other = other.ok_or_else(|| fail(StatusCode::BAD_REQUEST, "invalid_friend_code_format", "Invalid Friend Code Format", &uri))?;
    if other == me {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_params", "Invalid Params", &uri));
    }
    let outcome = app
        .db
        .write(|d| {
            if d.friends.contains(&pair(me, other)) {
                return Err(fail(StatusCode::CONFLICT, "resource_already_exists", "Resource Already Exists", &uri));
            }
            if d.requests.contains(&(other, me)) {
                d.make_friends(me, other).map_err(|_| fail(StatusCode::PRECONDITION_FAILED, "precondition_failed", "Friend list is full", &uri))?;
                return Ok("AUTHORIZED");
            }
            if !d.requests.contains(&(me, other)) {
                d.request_friend(me, other, false).map_err(|_| fail(StatusCode::PRECONDITION_FAILED, "precondition_failed", "Could not send the request", &uri))?;
            }
            Ok("PENDING")
        })
        .map_err(internal(&uri))??;
    // An accepted crossed request is still the other player's request (they sent it first).
    let (from, to) = if outcome == "AUTHORIZED" { (other, me) } else { (me, other) };
    Ok((StatusCode::CREATED, Json(request_json(&app, me, from, to, outcome))).into_response())
}

/// `PATCH /2.0.0/friend_requests/{id}`: a JSON patch setting `/state`, or marking it read.
async fn answer_request(State(app): S, headers: HeaderMap, uri: Uri, Path(id): Path<String>, body: Bytes) -> Reply {
    let me = linked(caller(&app, &headers, None, &uri)?, &uri)?;
    let ops = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default();
    let state = ops.iter().find(|o| o["path"].as_str().is_some_and(|p| p.ends_with("/state"))).and_then(|o| o["value"].as_str()).map(|s| s.replace("CANCELLED", "CANCELED"));
    let state = state.or_else(|| String::from_utf8_lossy(&body).contains("REJECT").then(|| "REJECTED".to_string()));
    tracing::info!(target: "nalink", me, id, state = ?state, "baas: answer friend request");
    resolve(&app, me, &id, state.as_deref(), &uri)
}

async fn cancel_request(State(app): S, headers: HeaderMap, uri: Uri, Path(id): Path<String>) -> Reply {
    let me = linked(caller(&app, &headers, None, &uri)?, &uri)?;
    resolve(&app, me, &id, Some("CANCELED"), &uri)
}

fn resolve(app: &App, me: u64, id: &str, state: Option<&str>, uri: &Uri) -> Reply {
    let missing = || fail(StatusCode::NOT_FOUND, "resource_is_not_found", "Specified resource is not found", uri);
    let (from, to) = app.db.read(|d| find_request(d, id)).ok_or_else(missing)?;
    if me != from && me != to {
        return Err(fail(StatusCode::FORBIDDEN, "insufficient_scope", "Token is insufficient", uri));
    }
    let done = app
        .db
        .write(|d| {
            let pending = d.requests.contains(&(from, to));
            match state {
                // Marking read, or any other change that is not a state. The badge counts unread ones.
                None if pending => {
                    if let Some(&(id, _)) = d.request_meta.get(&format!("{from}:{to}")).filter(|_| me == to) {
                        d.read_requests.insert(id);
                    }
                    Ok("PENDING")
                }
                Some("AUTHORIZED") if d.friends.contains(&pair(from, to)) => Ok("AUTHORIZED"),
                Some("AUTHORIZED") if pending && me == to => {
                    d.make_friends(to, from).map_err(|_| fail(StatusCode::PRECONDITION_FAILED, "precondition_failed", "Friend list is full", uri))?;
                    Ok("AUTHORIZED")
                }
                Some("REJECTED") if pending && me == to => {
                    d.requests.remove(&(from, to));
                    Ok("REJECTED")
                }
                Some("CANCELED") if pending && me == from => {
                    d.requests.remove(&(from, to));
                    Ok("CANCELED")
                }
                Some("AUTHORIZED" | "REJECTED" | "CANCELED") if pending => Err(fail(StatusCode::FORBIDDEN, "insufficient_scope", "Token is insufficient", uri)),
                Some(s) if !matches!(s, "AUTHORIZED" | "REJECTED" | "CANCELED") => Err(fail(StatusCode::BAD_REQUEST, "invalid_params", "Invalid Params", uri)),
                _ => Err(missing()),
            }
        })
        .map_err(internal(uri))??;
    let mut r = request_json(app, me, from, to, done);
    if state.is_none() {
        r["extras"] = json!({ "receiver": { "read": true } });
    }
    Ok(Json(r).into_response())
}

async fn blocks(State(app): S, headers: HeaderMap, uri: Uri, Path(id): Path<String>) -> Reply {
    let me = caller(&app, &headers, Some(&id), &uri)?;
    let blocked = app.db.read(|d| me.map(|p| d.blocked_by(p)).unwrap_or_default());
    Ok(list(blocked.into_iter().map(|p| block_json(&app, me.unwrap_or(0), p)).collect()))
}

fn block_json(app: &App, me: u64, target: u64) -> Value {
    json!({ "targetUserId": baas_of(app, target), "targetUser": public_user(app, me, target) })
}

/// `POST /1.0.0/users/{id}/blocks`: `Data::block`.
async fn block(State(app): S, headers: HeaderMap, uri: Uri, Path(id): Path<String>, body: Bytes) -> Reply {
    let me = linked(caller(&app, &headers, Some(&id), &uri)?, &uri)?;
    let target = fields(&body).remove("targetUserId").unwrap_or_default();
    let other = app.db.read(|d| by_baas(d, &target)).filter(|&o| o != me);
    let other = other.ok_or_else(|| fail(StatusCode::NOT_FOUND, "resource_is_not_found", "Specified resource is not found", &uri))?;
    app.db
        .write(|d| d.block(me, other))
        .map_err(internal(&uri))?
        .map_err(|_| fail(StatusCode::PRECONDITION_FAILED, "precondition_failed", "Block list is full", &uri))?;
    Ok(Json(block_json(&app, me, other)).into_response())
}

async fn unblock(State(app): S, headers: HeaderMap, uri: Uri, Path((id, target)): Path<(String, String)>) -> Reply {
    let me = linked(caller(&app, &headers, Some(&id), &uri)?, &uri)?;
    app.db
        .write(|d| {
            if let Some(other) = by_baas(d, &target) {
                d.unblock(me, other);
            }
        })
        .map_err(internal(&uri))?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `app.lp1.five.nintendo.net` `GET /v2/users/{id}/invitations/inbox`: no invitations are kept, so
/// an empty inbox (`{count, original_count}`, plus `items` unless only the count was asked for).
async fn invitations(Query(q): Query<HashMap<String, String>>) -> Json<Value> {
    if q.get("fields").is_some_and(|f| f.contains("count")) {
        Json(json!({ "count": 0, "original_count": 0 }))
    } else {
        Json(json!({ "count": 0, "original_count": 0, "items": [] }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jfif_header_added_once() {
        let bare = vec![0xFF, 0xD8, 0xFF, 0xDB, 1, 2];
        let fixed = with_jfif(bare);
        assert_eq!(&fixed[..6], &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]);
        assert_eq!(&fixed[20..], &[0xFF, 0xDB, 1, 2]);
        assert_eq!(with_jfif(fixed.clone()), fixed);
        assert_eq!(with_jfif(b"<html>".to_vec()), b"<html>".to_vec(), "not a JPEG: left alone");
    }

    #[test]
    fn request_ids_round_trip() {
        let mut d = Data::default();
        // A request from before ids were kept still resolves by its pid id.
        d.requests.insert((1_000_738, 1_000_647));
        assert_eq!(find_request(&d, &legacy_request_id(1_000_738, 1_000_647)), Some((1_000_738, 1_000_647)));
        assert_eq!(find_request(&d, &legacy_request_id(1_000_738, 1)), None, "no such request");
        d.add_request(1_000_738, 1_000_647);
        let (n, _) = d.request_meta["1000738:1000647"];
        assert_eq!(find_request(&d, &format!("{n:016x}")), Some((1_000_738, 1_000_647)));
        assert_eq!(find_request(&d, &legacy_request_id(1_000_738, 1_000_647)), None, "kept id replaces the pid id");
        assert_eq!(find_request(&d, "not-a-request-id"), None);
        assert_eq!(find_request(&d, "zzzzzzzzzzzzzzzz"), None);
    }

    #[test]
    fn default_avatar_sizes_and_jfif() {
        for size in [128, 256, 512] {
            let bytes = with_jfif(default_avatar_bytes(size).to_vec());
            assert_eq!(&bytes[..4], &[0xFF, 0xD8, 0xFF, 0xE0], "size {size} should have JFIF");
            assert_eq!(&bytes[6..10], b"JFIF");
        }
        assert_ne!(default_avatar_bytes(128).len(), default_avatar_bytes(256).len());
        assert_ne!(default_avatar_bytes(256).len(), default_avatar_bytes(512).len());
    }

    #[test]
    fn json_and_form_bodies() {
        assert_eq!(fields(br#"{"receiverId":"aa"}"#).get("receiverId").map(String::as_str), Some("aa"));
        assert_eq!(fields(b"friendCode=1234-5678-9012").get("friendCode").map(String::as_str), Some("1234-5678-9012"));
    }
}
