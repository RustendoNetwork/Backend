//! Splatoon 3 (docs/splatoon3.md): NPLN's services under its own tenant, plus `nn.npln.toyohr.v1`, the game's own.
//! It checks more than the services lib.rs answers need to (tokens are parsed, a missing document has an error of its own shape), so its calls are routed here whole; lib.rs asks [`ours`] first.
//!
//! Behaviour adapted from OpenPak's npln server (`titles/splatoon-3/npln`: npln.go, auth.go, rawunary.go),
//! Copyright the OpenPak contributors, AGPL-3.0-only.

pub mod people;
pub mod query;
pub mod rating;
pub mod records;
pub mod results;
pub mod boards;
pub mod events;
pub mod fests;
pub mod rooms;
pub mod schedule;
pub mod sharing;
pub mod social;
pub mod store;
pub mod token;

use crate::matchmaking::{random_hex, user_name};
use crate::pb::{self, Out, now, seconds};
use crate::{
    Caller, GrpcBody, INVALID_ARGUMENT, KEEP_ALIVE, KEEP_USER_SESSION, MAX_BODY, UNAUTHENTICATED, UNIMPLEMENTED,
    auth, friends, gamesync, grpc_frame, grpc_messages, grpc_ok, grpc_ok_messages, grpc_status, header, ugc,
};
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderValue, request::Parts},
    response::Response,
};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

pub const TENANT: &str = "t-dce9377b-lp1";
pub const TITLE_ID: &str = "0100c2500fc20000";

/// Why a call has no answer.
#[derive(Debug)]
pub enum Fail {
    /// A gRPC status and its message.
    Status(&'static str, &'static str),
    /// NOT_FOUND for a named resource: what kind, and its name. The game takes this for "there is none yet" only
    /// in the shape [`not_found`] gives it.
    Missing(&'static str, String),
}

pub type Answer = Result<Vec<u8>, Fail>;

fn missing(kind: &'static str, name: &str) -> Answer {
    Err(Fail::Missing(kind, name.to_owned()))
}

fn sha256(b: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, b).as_ref().try_into().expect("32 bytes")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// A resource name's last segment: its id.
fn last(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or_default()
}

/// A random id in the usual 8-4-4-4-12 form.
fn uuid() -> String {
    let h = random_hex(16);
    [&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]].join("-")
}

/// Whether a call is Splatoon 3's: by the session its Gamesync token is for, whatever its headers say, else by its
/// tenant header or host, else by the token it carries.
pub fn ours(parts: &Parts) -> bool {
    let h = &parts.headers;
    let bearer = gamesync::bearer(header(h, "authorization").unwrap_or_default());
    if let Some(ours) = gamesync::of_room(bearer) {
        return ours;
    }
    if let Some(t) = header(h, "npln-tenant-id") {
        return t.trim_start_matches("tenants/") == TENANT;
    }
    let host = parts.uri.authority().map(|a| a.as_str()).or_else(|| header(h, "host")).unwrap_or_default();
    host.starts_with(TENANT) || caller(bearer).is_some() || token::verify(bearer, token::SESSION).is_some()
}

/// The user a bearer token names. The game may send the token message's field 3 as its bearer, which
/// OpenPak's schema calls the refresh token; either is taken, as a refresh token already buys an access token.
fn caller(bearer: &str) -> Option<String> {
    [token::ACCESS, token::REFRESH].iter().find_map(|iss| token::subject(bearer, iss))
}

const SERVER_STREAMS: [&str; 8] = [
    "friends.v1.Friends/SubscribeFriendUsers",
    "friends.v1.PresenceService/SubscribePresences",
    "maintenance.v1.MaintenanceScheduleService/SubscribeMaintenanceSchedules",
    "matchmaking.v1.GameSessionService/TrackGameSessionCreationTicket",
    "matchmaking.v1.Matchmaker/TrackMatchmakingTicket",
    "toyohr.v1.LobbyMessaging/RecvMessage",
    "ugcstore.v1.Ugcstore/BulkGetDocuments",
    "ugcstore.v1.Ugcstore/RunQuery",
];

const BULK_LINKS: &str = "/nn.npln.ugcstore.v1.Ugcstore/BulkIssueAttachmentUri";

pub async fn serve(parts: Parts, body: Body) -> Response {
    let path = parts.uri.path();
    let call = path.strip_prefix("/nn.npln.").unwrap_or_default();
    let kind = match path {
        KEEP_ALIVE | KEEP_USER_SESSION | BULK_LINKS => "BidirectionalStreaming",
        _ if SERVER_STREAMS.contains(&call) => "ServerStreaming",
        _ => "Unary",
    };
    let bearer = gamesync::bearer(header(&parts.headers, "authorization").unwrap_or_default()).to_owned();
    // Who calls is what the token says; the game's `uid` header proves nothing.
    let uid = caller(&bearer);
    if let Some(uid) = &uid {
        friends::signed_in(uid, TENANT); // a token outlives a restart, the list of who is here does not
    }
    let mut response = match (path, uid) {
        (KEEP_USER_SESSION, _) => crate::keep_user_session(Caller { tenant: TENANT.into(), uid: String::new(), bearer }, body),
        (KEEP_ALIVE, Some(uid)) => crate::keep_alive(path, uid, body, true),
        (BULK_LINKS, Some(_)) => bulk_links(body),
        (KEEP_ALIVE | BULK_LINKS, None) => failed(path, no_user()),
        (_, uid) => match axum::body::to_bytes(body, MAX_BODY).await {
            Ok(body) => match may_publish(call, &body, uid.as_deref()).await {
                Ok(()) => {
                    if let Some(uid) = uid.as_ref().filter(|_| people::matter(call)) {
                        people::refresh(uid).await;
                    }
                    whole(path, call, &body, uid, &bearer)
                }
                Err(why) => failed(path, why),
            },
            // a request cut short must not count as an empty one: it could empty a save
            Err(_) => failed(path, Fail::Status(INVALID_ARGUMENT, "request not received whole")),
        },
    };
    response.headers_mut().insert("npln-grpc-type", HeaderValue::from_static(kind));
    response
}

/// Refuses a post, or a change to one, by a player an admin banned from posting.
async fn may_publish(call: &str, body: &[u8], uid: Option<&str>) -> Result<(), Fail> {
    let request = grpc_messages(body).first().copied().unwrap_or_default();
    let Some(uid) = uid.filter(|_| sharing::publishes(call, request)) else { return Ok(()) };
    crate::may_upload(uid, "splatoon3.post").await.map_err(|(code, message)| Fail::Status(code, message))
}

fn no_user() -> Fail {
    Fail::Status(UNAUTHENTICATED, "sign in first")
}

/// BulkIssueAttachmentUri: a link for each name as it comes, an empty one where there is no such attachment. The game
/// may wait for a link before it sends the next name.
fn bulk_links(mut body: Body) -> Response {
    stream(move |tx| async move {
        let mut pending = Vec::new();
        while let Some(Ok(frame)) = std::future::poll_fn(|cx| http_body::Body::poll_frame(std::pin::Pin::new(&mut body), cx)).await {
            pending.extend_from_slice(&frame.into_data().unwrap_or_default());
            let (messages, used) = crate::grpc_messages_used(&pending);
            let sent = messages.iter().all(|m| send(&tx, &store::attachment_uri(m).unwrap_or_default()));
            pending.drain(..used);
            if !sent || pending.len() > MAX_LINK_REQUEST {
                return;
            }
        }
        let _ = tx.send(crate::ok_trailers());
    })
}

/// Answers a call whose request is one message.
fn whole(path: &str, call: &str, body: &[u8], uid: Option<String>, bearer: &str) -> Response {
    let messages = grpc_messages(body);
    let Some(request) = messages.first().copied().filter(|_| body[0] == 0) else {
        return failed(path, Fail::Status(INVALID_ARGUMENT, "not one whole, uncompressed message"));
    };
    if let Some(answer) = before_sign_in(call, request, bearer) {
        return answered(path, answer);
    }
    if call == "maintenance.v1.MaintenanceScheduleService/SubscribeMaintenanceSchedules" {
        return social::maintenance();
    }
    let Some(uid) = uid else { return failed(path, no_user()) };
    match call {
        "friends.v1.Friends/SubscribeFriendUsers" => social::friend_stream(uid),
        "friends.v1.PresenceService/SubscribePresences" => social::presence_stream(request, uid),
        "toyohr.v1.LobbyMessaging/RecvMessage" => social::lobby_stream(request, uid),
        "matchmaking.v1.Matchmaker/TrackMatchmakingTicket" => track_ticket(request, uid),
        "matchmaking.v1.GameSessionService/TrackGameSessionCreationTicket" => match rooms::track_room(request, &uid) {
            Ok([pending, done]) => stream(move |tx| async move {
                if send(&tx, &pending) {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    if send(&tx, &done) {
                        let _ = tx.send(crate::ok_trailers());
                    }
                }
            }),
            Err(why) => failed(path, why),
        },
        "ugcstore.v1.Ugcstore/BulkGetDocuments" => grpc_ok_messages(&store::bulk_get(request)),
        "ugcstore.v1.Ugcstore/RunQuery" => match query::run(request, &uid) {
            Ok(found) => grpc_ok_messages(&found),
            Err(why) => failed(path, why),
        },
        _ => match unary(call, request, &uid) {
            // with the caller: when one of two consoles fails, the log must say which
            Some(answer) => answered(&format!("{path} by {uid}"), answer),
            None => {
                tracing::info!("npln splatoon3 {path} ({} B): not implemented", request.len());
                grpc_status(UNIMPLEMENTED, "not implemented by Rustendo yet")
            }
        },
    }
}

fn answered(path: &str, answer: Answer) -> Response {
    match answer {
        Ok(reply) => {
            tracing::info!("npln splatoon3 {path} -> {} B", reply.len());
            grpc_ok(&reply)
        }
        Err(why) => failed(path, why),
    }
}

fn failed(path: &str, why: Fail) -> Response {
    match why {
        Fail::Status(code, message) => {
            tracing::info!("npln splatoon3 {path} -> status {code}: {message}");
            grpc_status(code, message)
        }
        Fail::Missing(kind, name) => {
            tracing::info!("npln splatoon3 {path} -> no such {kind}");
            not_found(kind, &name)
        }
    }
}

/// NOT_FOUND much as Nintendo's gateway sends it: headers, no data, then trailers with the status and its details.
/// With the status in the headers (gRPC's short form) the game reports an error instead of starting a new save.
/// Nintendo's `content-length: 0` is left out: nginx ends such a reply at its headers and drops the trailers.
fn not_found(kind: &str, name: &str) -> Response {
    let message = format!("NotFound. reason: \"{kind}:\"{name}\" Not Found\"");
    let detail = Out::new().str(1, &random_hex(16)).varint(6, 0).str(19, &random_hex(8));
    let any = Out::new().str(1, "type.googleapis.com/nn.npln.errdetails.NError").msg(2, &detail);
    let status = Out::new().varint(1, 5).str(2, &message).msg(3, &any);
    // a header holds printable ASCII: gRPC percent-encodes the rest
    let shown: String = message
        .bytes()
        .map(|b| if (0x20..0x7f).contains(&b) && b != b'%' { char::from(b).to_string() } else { format!("%{b:02X}") })
        .collect();
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(crate::NOT_FOUND));
    trailers.insert("grpc-message", shown.parse().expect("printable ASCII"));
    trailers.insert("grpc-status-details-bin", ugc::b64_encode(&status.0).trim_end_matches('=').parse().expect("base64"));
    Response::builder()
        .header("content-type", "application/grpc")
        .body(Body::new(GrpcBody { data: None, trailers: Some(trailers), open: false }))
        .expect("valid gRPC response")
}

type Tx = UnboundedSender<http_body::Frame<Bytes>>;

/// Sends a stream's message; false once the game has dropped the stream.
fn send(tx: &Tx, message: &[u8]) -> bool {
    tx.send(http_body::Frame::data(Bytes::from(grpc_frame(message)))).is_ok()
}

/// A server stream, sent by a task of its own.
fn stream<F: Future<Output = ()> + Send + 'static>(run: impl FnOnce(Tx) -> F) -> Response {
    let (tx, rx) = unbounded_channel();
    tokio::spawn(run(tx));
    crate::live_response(rx)
}

/// TrackMatchmakingTicket: the ticket now and at each change, until it is settled.
fn track_ticket(request: &[u8], uid: String) -> Response {
    if !rooms::track_ticket(request, &uid, true) {
        return not_found("MatchmakingTicket", &pb::string(request, 1));
    }
    let request = request.to_vec();
    stream(move |tx| async move {
        let mut sent = None;
        // marked again each time: an older stream of the same ticket may end after this one began
        while !tx.is_closed() && rooms::track_ticket(&request, &uid, true) {
            let Some((message, version, settled)) = rooms::ticket_now(&request, &uid) else { break };
            if sent != Some(version) {
                sent = Some(version);
                send(&tx, &message);
            }
            if settled {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        rooms::track_ticket(&request, &uid, false);
        let _ = tx.send(crate::ok_trailers());
    })
}

/// Calls that carry their own credential, or none.
fn before_sign_in(call: &str, request: &[u8], bearer: &str) -> Option<Answer> {
    if let Some(method) = call.strip_prefix("auth.v1.Auth/") {
        return sign_in(method, request);
    }
    match call.strip_prefix("gamesync.v1.Gamesync/")? {
        "IssueToken" | "RefreshToken" => Some(rooms::issue_token(request).unwrap_or(Err(Fail::Status(UNAUTHENTICATED, "not a session token")))),
        method => rooms::gamesync(method, request, bearer),
    }
}

fn token_message(uid: &str) -> Out {
    Out::new().str(1, &user_name(TENANT, uid)).str(2, &token::access(uid)).str(3, &token::refresh(uid)).msg(4, &seconds(token::TTL))
}

/// nn.npln.auth.v1.Auth. A credential {1 id token} is the account service's.
fn sign_in(method: &str, request: &[u8]) -> Option<Answer> {
    let user = |field| {
        let uid = pb::first(request, field).and_then(auth::account).ok_or(Fail::Status(UNAUTHENTICATED, "not a Rustendo account"))?;
        friends::signed_in(&uid, TENANT);
        Ok(uid)
    };
    let token = |uid: Result<String, Fail>| uid.map(|u| Out::new().msg(1, &token_message(&u)).0);
    Some(match method {
        "IssuePrearrangedUserToken" => user(3).map(|uid| {
            tracing::info!("npln splatoon3: signed in as {uid}");
            let u = Out::new().str(1, &user_name(TENANT, &uid)).varint(5, pb::uint(request, 2).unwrap_or(0));
            Out::new().msg(1, &u).msg(2, &token_message(&uid)).0
        }),
        "CreateUser" => user(3).map(|uid| user_message(&uid).0),
        "IssueToken" | "IssueAnonymousUserToken" => token(user(2)),
        "RefreshToken" | "RefreshAnonymousUserToken" => {
            let uid = token::subject(&pb::string(request, 2), token::REFRESH);
            token(uid.ok_or(Fail::Status(UNAUTHENTICATED, "not a refresh token")))
        }
        "ValidateToken" => Ok(Vec::new()),
        _ => return None,
    })
}

/// The number form of a user id.
fn short_id(uid: &str) -> u64 {
    let h = sha256(format!("npln-short-id:{uid}").as_bytes());
    u64::from_be_bytes(h[..8].try_into().expect("8 bytes")) & i64::MAX as u64
}

fn user_message(uid: &str) -> Out {
    Out::new().str(1, &user_name(TENANT, uid)).varint(5, short_id(uid))
}

/// nn.npln.auth.v1.UserService. A user's external id is their account's id, which the user id is made of.
fn users(method: &str, request: &[u8], uid: &str) -> Option<Answer> {
    let known = || {
        let mut all = friends::known(TENANT);
        all.push(uid.to_owned());
        all
    };
    Some(Ok(match method {
        "GetUser" => {
            let name = pb::string(request, 1);
            user_message(if matches!(last(&name), "" | "current") { uid } else { last(&name) }).0
        }
        "QueryUserExternalIds" => {
            let by_id = pb::first(request, 2).map(|c| pb::all(c, 1)).unwrap_or_default();
            let ids = by_id.into_iter().map(|e| format!("u-{}", pb::string(e, 2).to_lowercase()));
            let by_user = pb::first(request, 3).map(|c| pb::all(c, 1)).unwrap_or_default();
            let names = by_user.into_iter().map(|u| last(&String::from_utf8_lossy(u)).to_owned());
            ids.chain(names).filter(|u| u.starts_with("u-")).fold(Out::new(), |o, u| {
                let external = Out::new().varint(1, 1).str(2, &friends::hex_id(&u));
                o.msg(1, &Out::new().str(2, &user_name(TENANT, &u)).msg(3, &external))
            })
        }
        .0,
        "QueryUserShortIds" => {
            let by_user = pb::first(request, 2).map(|c| pb::all(c, 1)).unwrap_or_default();
            let mut found: Vec<String> = by_user.into_iter().map(|u| last(&String::from_utf8_lossy(u)).to_owned()).collect();
            if let Some(c) = pb::first(request, 3) {
                // a list of numbers comes packed or one by one: look for each known player's in either
                let ids = pb::numbers(c, 1);
                found.extend(known().into_iter().filter(|u| ids.contains(&short_id(u))));
                found.dedup();
            }
            found.iter().fold(Out::new(), |o, u| o.msg(1, &Out::new().str(1, u).varint(2, short_id(u)))).0
        }
        _ => return None,
    }))
}

const MAX_REPORT: usize = 16 << 10;
const MAX_LINK_REQUEST: usize = 64 << 10;

/// Services with one answer per request, by a signed-in player.
fn unary(call: &str, request: &[u8], uid: &str) -> Option<Answer> {
    let (service, method) = call.split_once('/')?;
    let name = || pb::string(request, 1);
    match service {
        "auth.v1.UserService" => users(method, request, uid),
        "friends.v1.Friends" => match method {
            "ActivateUser" => Some(Ok(Vec::new())),
            "ListBlockingUsers" => Some(Ok(social::blocking_users(uid))),
            "ListFriendUsers" => Some(Ok(social::friend_users(uid))),
            _ => None,
        },
        "matchmaking.v1.Matchmaker" | "matchmaking.v1.GameSessionService" => rooms::dispatch(call.strip_prefix("matchmaking.v1.")?, request, uid),
        "globalcounter.v1.GlobalCounterService" if method == "GetSeason" => Some(Ok(boards::counter(request))),
        "leaderboard.v1.LeaderboardService" => match method {
            "BrowseLeaderboard" => Some(Ok(boards::browse(request, uid))),
            "RetrieveQuantileScores" => Some(Ok(boards::quantiles(request))),
            _ => None,
        },
        "ugcstore.v1.Ugcstore" => match method {
            "GetDocument" => Some(store::get_document(request)),
            "CommitDocuments" => Some(store::commit(request, uid)),
            "IssueUploadUri" => Some(Ok(ugc::issue_upload_uri(TENANT, uid))),
            "IssueAttachmentUri" => Some(store::attachment_uri(request)),
            _ => None,
        },
        "ugcstore.v1.Screening" | "toyohr.v1.UserScreening" => match method {
            "GetViolation" => Some(missing("Violation", &name())),
            "SelectSnapshot" => Some(missing("Snapshot", &name())),
            // shortcut: a report is only logged; send them to the account service's `/internal/reports` once a real one was captured
            "CreateReport" => {
                let report = pb::first(request, 2).unwrap_or_default();
                if report.len() > MAX_REPORT {
                    return Some(Err(Fail::Status(INVALID_ARGUMENT, "report too long")));
                }
                let id = uuid();
                tracing::warn!("npln splatoon3: report {id} by {uid} ({} B)", report.len());
                Some(Ok(Out::new().raw(report).str(1, &format!("tenants/{TENANT}/reports/{id}")).msg(5, &seconds(now())).0))
            }
            _ => None,
        },
        "toyohr.v1.CloudSave" => store::cloud_save(method, request, uid),
        "toyohr.v1.GameRecord" => records::dispatch(method, request, uid),
        "toyohr.v1.LobbyMessaging" => social::lobby(method, request, uid),
        "toyohr.v1.Locker" | "toyohr.v1.Canola" => sharing::posts(service, method, request, uid),
        "toyohr.v1.Replay" | "toyohr.v1.CoopScenario" => sharing::codes(service, method, request, uid),
        "toyohr.v1.FestService" => fests::dispatch(method, request, uid),
        _ => schedule::dispatch(call.strip_prefix("toyohr.v1.")?, request),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_keeps_its_trailers_behind_nginx() {
        let r = not_found("SaveRecord", "tenants/x/saveRecords/y");
        assert!(!r.headers().contains_key("content-length") && !r.headers().contains_key("grpc-status"));
        // hyper writes the header itself for a body it knows to be empty
        assert_ne!(http_body::Body::size_hint(r.body()).exact(), Some(0));
    }

    #[test]
    fn a_token_says_who_calls() {
        let ask = |call: &str, request: Out, uid: Option<&str>| {
            whole(call, call, &grpc_frame(&request.0), uid.map(str::to_owned), "").headers().get("grpc-status").map(|s| s.to_str().unwrap().to_owned())
        };
        assert_eq!(ask("toyohr.v1.CloudSave/GetSaveRecord", Out::new(), None).as_deref(), Some(UNAUTHENTICATED));
        assert_eq!(ask("auth.v1.Auth/IssuePrearrangedUserToken", Out::new(), None).as_deref(), Some(UNAUTHENTICATED));
        assert_eq!(ask("toyohr.v1.Schedule/SelectLeagueSchedules", Out::new(), Some("u-1")), None);
        assert_eq!(ask("toyohr.v1.CoopScenario/Unknown", Out::new(), Some("u-1")).as_deref(), Some(UNIMPLEMENTED));
        assert_eq!((caller(&token::refresh("u-1")).as_deref(), caller("x.y.z")), (Some("u-1"), None));
        // a refresh token renews, an access token does not
        let renew = |t: &str| sign_in("RefreshToken", &Out::new().str(2, t).0).unwrap();
        assert!(renew(&token::access("u-1")).is_err());
        let t = renew(&token::refresh("u-1")).unwrap();
        assert_eq!(token::subject(&pb::string(pb::first(&t, 1).unwrap(), 2), token::ACCESS).as_deref(), Some("u-1"));
    }

    #[tokio::test]
    async fn each_name_gets_a_link_and_an_unknown_one_an_empty_link() {
        let name = grpc_frame(&Out::new().str(1, "tenants/current/documents/none").0);
        // the second name comes in two pieces
        let sent = [name.clone(), name[..9].to_vec(), name[9..].to_vec()].concat();
        let reply = axum::body::to_bytes(bulk_links(Body::from(sent)).into_body(), 1024).await.unwrap();
        assert_eq!(grpc_messages(&reply), [b"", b""]);
    }

    #[test]
    fn short_ids_find_their_player() {
        friends::signed_in("u-00000000000000a7", TENANT);
        let numbers = Out::new().varint(1, short_id("u-00000000000000a7"));
        let r = users("QueryUserShortIds", &Out::new().msg(3, &numbers).0, "u-1").unwrap().unwrap();
        assert_eq!(pb::string(pb::first(&r, 1).unwrap(), 1), "u-00000000000000a7");
    }
}
