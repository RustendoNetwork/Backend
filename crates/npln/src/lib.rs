//! NPLN, the online service of Switch 2 games (Mario Kart World first): gRPC over HTTP/2 and TLS at
//! `<tenant>.lp1.t.npln.srv.nintendo.net:443` (MKW's tenant is `t-e96531c6-lp1`). Nothing of its services or messages is
//! public, so this server starts as a capture: every call is logged (path, headers, each gRPC message with its
//! protobuf fields at the top level) and (a player's) its body saved under `NPLN_CAPTURE_DIR`, then answered UNIMPLEMENTED unless
//! implemented (`auth`, `services`). The services get written from those captures, one at a time.
//!
//! Needs TLS: `sni-router` forwards the encrypted stream (`NPLN_CERT_FILE`/`NPLN_KEY_FILE`, a certificate for
//! `*.lp1.t.npln.srv.nintendo.net` from scripts/dev-certs.sh). The game reaches it through the Rustendo-MKW-Plugin
//! (mkw-recomp), which trusts Rustendo's CA.
//!
//! This crate is the service; `rustendo npln` (crates/rustendo/src/npln.rs) runs it: it opens the TLS listener and
//! hands [`serve`] the account service's id token check.

mod auth;
mod friends;
mod gamesync;
mod internal;
mod leaderboard;
mod mapvalue;
mod matchmaking;
mod met;
mod pb;
mod services;
mod splatoon3;
mod turn;
mod ugc;

pub use internal::router as internal_router;

use anyhow::Context;
use axum::{
    Router,
    body::{Body, Bytes},
    extract::Request,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use std::{
    convert::Infallible,
    fmt::Write,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};

/// gRPC status UNIMPLEMENTED.
const UNIMPLEMENTED: &str = "12";
const OK: &str = "0";
const NOT_FOUND: &str = "5";
const INVALID_ARGUMENT: &str = "3";
const FAILED_PRECONDITION: &str = "9";
const PERMISSION_DENIED: &str = "7";
const RESOURCE_EXHAUSTED: &str = "8";
const UNAVAILABLE: &str = "14";
const ALREADY_EXISTS: &str = "6";
const UNAUTHENTICATED: &str = "16";
const MAX_BODY: usize = 16 << 20;

/// Checks a network service account id token the account service signed; Some(account id) when it is one (the
/// account's `baas_id`, 16 hex digits). NPLN sign-in makes the NPLN user `u-<account id>` from it.
pub type VerifyIdToken = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

static VERIFY_ID_TOKEN: std::sync::OnceLock<VerifyIdToken> = std::sync::OnceLock::new();

/// Serves NPLN on `listener` (gRPC over h2, already TLS), with its UDP side (STUN, NAT check, monitoring) and the
/// matcher, until the listener fails.
pub async fn serve<L>(listener: L, verify: VerifyIdToken) -> anyhow::Result<()>
where
    L: axum::serve::Listener,
    L::Addr: std::fmt::Debug,
{
    let _ = VERIFY_ID_TOKEN.set(verify);
    let dir = Arc::new(PathBuf::from(env("NPLN_CAPTURE_DIR", "data/npln/captures")));
    std::fs::create_dir_all(&*dir).with_context(|| format!("creating {}", dir.display()))?;
    let app = Router::new().fallback(move |req: Request| capture(dir.clone(), req));
    // STUN: the latency measurement servers, and the ICE servers AllocateIceServerSet names (Pia).
    for port in services::LATENCY_PORTS.into_iter().chain([matchmaking::STUN_PORT]) {
        let udp = tokio::net::UdpSocket::bind(("0.0.0.0", port)).await.with_context(|| format!("binding UDP {port}"))?;
        tokio::spawn(latency_udp(udp));
    }
    let relay = tokio::net::UdpSocket::bind(("0.0.0.0", matchmaking::RELAY_PORT)).await.context("binding UDP 3479")?;
    tokio::spawn(turn::serve(relay));
    for port in NAT_CHECK_PORTS {
        // nncs (`rustendo all`) holds 10025/10125 on a shared host and answers the same probes: leave those to it.
        match tokio::net::UdpSocket::bind(("0.0.0.0", port)).await {
            Ok(udp) => drop(tokio::spawn(nat_check(udp))),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                tracing::warn!("npln NAT check: UDP {port} already in use (nncs?), not answering it here")
            }
            Err(e) => return Err(e).with_context(|| format!("binding UDP {port}")),
        }
    }
    for port in PIA_REPORT_PORTS {
        let udp = tokio::net::UdpSocket::bind(("0.0.0.0", port)).await.with_context(|| format!("binding UDP {port}"))?;
        tokio::spawn(monitoring(udp));
    }
    tokio::spawn(matchmaking::follow_blocks());
    matchmaking::start_matcher();
    axum::serve(listener, app).await?;
    Ok(())
}

pub(crate) fn env(name: &str, default: &str) -> String {
    env_opt(name).unwrap_or_else(|| default.to_string())
}

pub(crate) fn env_opt(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The latency measurement server (ListLatencyMeasurementServers): the game measures with STUN Binding Requests
/// (RFC 5389) and keeps a reply only when it comes from the address it sent to, so the announced host must be the
/// address this socket answers from (`NPLN_LATENCY_HOST`).
async fn latency_udp(udp: tokio::net::UdpSocket) {
    let mut buf = vec![0u8; 2048];
    let port = udp.local_addr().map(|a| a.port()).unwrap_or(0);
    tracing::info!("npln latency: STUN on UDP {port}, announced as {}", services::latency_host());
    let mut seen = 0u64;
    loop {
        let Ok((n, from)) = udp.recv_from(&mut buf).await else { continue };
        seen += 1;
        match services::stun_binding_response(&buf[..n], from) {
            Some(reply) => {
                if seen <= 3 || seen.is_multiple_of(100) {
                    tracing::info!("npln latency: STUN binding #{seen} from {from}");
                }
                let _ = udp.send_to(&reply, from).await;
            }
            None => {
                let shown: String = buf[..n.min(64)].iter().map(|b| format!("{b:02x}")).collect();
                tracing::info!("npln latency: {port} <- {from} {n} B not a STUN binding request: {shown}");
            }
        }
    }
}

/// Pia's NAT check (nncs1/nncs2-lp1.n.n.srv.nintendo.net, which the plugin resolves to this server); 33334 is its
/// mapping test, tried first (Reservoir's notes).
const NAT_CHECK_PORTS: [u16; 3] = [10025, 10125, 33334];
/// What Pia sends to g<id>.<env>.p.srv.nintendo.net and needs no answer to, only counted here: 34343 gets its
/// encrypted connection-quality reports. 33335 must be open too: a refused packet ends the session on Eden for
/// Windows (2618-0006 in ACNH).
const PIA_REPORT_PORTS: [u16; 2] = [33335, 34343];

async fn monitoring(udp: tokio::net::UdpSocket) {
    let mut buf = [0u8; 4096];
    let port = udp.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut seen = 0u64;
    loop {
        let Ok((n, from)) = udp.recv_from(&mut buf).await else { continue };
        seen += 1;
        if seen <= 3 || seen.is_multiple_of(100) {
            tracing::info!("npln monitoring: {port} report #{seen} from {from} ({n} B)");
        }
    }
}

/// Pia's NAT check: a request is 16 bytes, four big-endian u32 (type 101, 102 or 103, port, IPv4, 0); the reply
/// echoes the type with the sender's address as seen here. Shape from Reservoir's notes (read, not copied).
/// shortcut: no second address for type 102's "other IP" test; a NAT type a single server can't tell stays unknown.
async fn nat_check(udp: tokio::net::UdpSocket) {
    let mut buf = [0u8; 64];
    let port = udp.local_addr().map(|a| a.port()).unwrap_or(0);
    tracing::info!("npln NAT check: UDP {port}");
    let mut seen = 0u64;
    loop {
        let Ok((n, from)) = udp.recv_from(&mut buf).await else { continue };
        let std::net::SocketAddr::V4(v4) = from else { continue };
        let kind = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        seen += 1;
        if seen <= 6 {
            tracing::info!("npln NAT check: {port} <- {from} type {kind} ({n} B)");
        }
        if n != 16 || !(101..=103).contains(&kind) {
            continue;
        }
        let mut reply = [0u8; 16];
        reply[..4].copy_from_slice(&kind.to_be_bytes());
        reply[4..8].copy_from_slice(&u32::from(v4.port()).to_be_bytes());
        reply[8..12].copy_from_slice(&v4.ip().octets());
        let _ = udp.send_to(&reply, from).await;
    }
}

/// Who calls: the NPLN user its token proves (else empty), the tenant that token is for (before sign-in, the one the
/// call names) and the bearer token (Gamesync's, on Gamesync calls).
struct Caller {
    tenant: String,
    uid: String,
    bearer: String,
}

impl Caller {
    fn of(h: &HeaderMap) -> Self {
        let bearer = gamesync::bearer(header(h, "authorization").unwrap_or_default());
        // The game's `uid` and `npln-tenant-id` headers prove nothing.
        let (tenant, uid) = auth::bearer(bearer).unwrap_or_else(|| {
            let named = header(h, "npln-tenant-id").unwrap_or("unknown");
            (named.trim_start_matches("tenants/").to_owned(), String::new())
        });
        Caller { tenant, uid, bearer: bearer.to_owned() }
    }
}

/// Calls that need no signed-in user: signing in, what a game may ask before it, and Gamesync, which has tokens of its own.
fn needs_no_user(path: &str) -> bool {
    let call = path.strip_prefix("/nn.npln.").unwrap_or_default();
    call.starts_with("auth.v1.Auth/")
        || call.starts_with("gamesync.v1.Gamesync/")
        || call == "maintenance.v1.MaintenanceScheduleService/SubscribeMaintenanceSchedules"
        || call == "matchmaking.v1.GameSessionService/ListLatencyMeasurementServers"
}

fn no_user(path: &str) -> Response {
    tracing::info!("npln {path} -> status {UNAUTHENTICATED}: no valid token");
    grpc_status(UNAUTHENTICATED, "sign in first")
}

const KEEP_USER_SESSION: &str = "/nn.npln.gamesync.v1.Gamesync/KeepUserSession";
const TRACK_TICKET: &str = "/nn.npln.matchmaking.v1.Matchmaker/TrackMatchmakingTicket";
const FRIEND_USERS: &str = "/nn.npln.friends.v1.Friends/SubscribeFriendUsers";
const PRESENCES: &str = "/nn.npln.friends.v1.PresenceService/SubscribePresences";

async fn capture(dir: Arc<PathBuf>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    if !parts.uri.path().starts_with(ugc::HTTP_PREFIX) && splatoon3::ours(&parts) {
        return splatoon3::serve(parts, body).await;
    }
    if parts.uri.path() == KEEP_ALIVE {
        let uid = Caller::of(&parts.headers).uid;
        return if uid.is_empty() { no_user(KEEP_ALIVE) } else { keep_alive(KEEP_ALIVE, uid, body, false) };
    }
    if parts.uri.path() == KEEP_USER_SESSION {
        return keep_user_session(Caller::of(&parts.headers), body);
    }
    // Attachment bytes (ghosts): the game's HTTP client, not gRPC.
    if parts.uri.path().starts_with(ugc::HTTP_PREFIX) {
        return ugc::http(parts, body).await;
    }
    // Unary and server-streaming calls: the request is whole before the answer (KeepAlive, two-way, is served above).
    let body = axum::body::to_bytes(body, MAX_BODY).await.unwrap_or_default();
    let path = parts.uri.path().to_owned();
    tracing::info!(
        "npln {} {} host={:?} {} body {} B",
        parts.method,
        path,
        parts.uri.authority().map(|a| a.as_str()).or_else(|| header(&parts.headers, "host")),
        describe_headers(&parts.headers),
        body.len()
    );
    let messages = grpc_messages(&body);
    // Sign-ins hold credentials: neither logged nor kept.
    let sign_in = path.contains(".auth.v1.Auth/") || path.ends_with(".Gamesync/IssueToken") || path.ends_with(".Gamesync/RefreshToken");
    for (i, m) in messages.iter().enumerate() {
        let fields = if sign_in { "not shown".into() } else { protobuf_fields(m) };
        tracing::info!("npln   message {i}: {} B, fields {fields}", m.len());
    }
    let caller = Caller::of(&parts.headers);
    if caller.uid.is_empty() && !needs_no_user(&path) {
        return no_user(&path);
    }
    // Only a player's calls are kept: anyone could fill the disk with others.
    if !sign_in && (!caller.uid.is_empty() || gamesync::session_of(&caller.bearer).is_some()) {
        if let Err(e) = save(&dir, &path, &body) {
            tracing::warn!("npln: capture of {path} not saved: {e:#}");
        }
    }
    // A service that is implemented answers; the rest are still captured and answered UNIMPLEMENTED.
    if path == TRACK_TICKET {
        return track_ticket(messages.first().copied().unwrap_or_default(), caller.uid);
    }
    if path == FRIEND_USERS || path == PRESENCES {
        let uid = caller.uid.clone();
        let presences = path == PRESENCES;
        return follow(move || if presences { friends::presences(&uid) } else { friends::friend_users(&uid) });
    }
    if let Some(restriction) = upload_restriction(&path, messages.first().copied().unwrap_or_default(), &caller.tenant) {
        if let Err((code, message)) = may_upload(&caller.uid, restriction).await {
            tracing::info!("npln   -> status {code}: {message} ({} has {restriction})", caller.uid);
            return grpc_status(code, message);
        }
    }
    match dispatch(&path, &messages, &caller) {
        Some(Reply::Unary(reply)) => {
            tracing::info!("npln   -> OK, {} B reply", reply.len());
            grpc_ok(&reply)
        }
        Some(Reply::Messages(all)) => {
            tracing::info!("npln   -> OK, {} messages", all.len());
            grpc_ok_messages(&all)
        }
        Some(Reply::Stream(first)) => {
            tracing::info!("npln   -> stream held open, first message {} B", first.len());
            grpc_stream(&first)
        }
        Some(Reply::Error(code, message)) => {
            tracing::info!("npln   -> status {code}: {message}");
            grpc_status(code, message)
        }
        // Mapping aid: an empty OK reply makes the game parse the method's response type, which the plugin's call
        // trace names, so one run finds the response classes of every call the game reaches.
        None if std::env::var("NPLN_PROBE_EMPTY_OK").is_ok_and(|v| v == "1") => {
            tracing::info!("npln   -> OK, empty reply (NPLN_PROBE_EMPTY_OK)");
            grpc_ok(&[])
        }
        None => grpc_status(UNIMPLEMENTED, "not implemented by Rustendo yet"),
    }
}

/// The admin upload ban (the account service's `RESTRICTIONS`) that stops this call, if any: new scores and new
/// ghosts. Ghosts are `users/<u>/publicItems/…` documents; the player's other documents stay writable. The games share
/// the leaderboards, so there the category decides and not the tenant: anyone can sign in to Jamboree.
fn upload_restriction(path: &str, request: &[u8], tenant: &str) -> Option<&'static str> {
    match path.strip_prefix("/nn.npln.")? {
        "leaderboard.v1.LeaderboardService/RegisterScore" => (!leaderboard::is_minigame(request)).then_some("mkw.leaderboard"),
        _ if tenant == JAMBOREE => None,
        "ugcstore.v1.Ugcstore/IssueUploadUri" => Some("mkw.ghost"),
        "ugcstore.v1.Ugcstore/CommitDocuments" if request.windows(13).any(|w| w == b"/publicItems/") => Some("mkw.ghost"),
        _ => None,
    }
}

/// Refuses an upload when an admin banned the player's account from it. Asks the account service every time
/// (`NEX_ACCOUNT_URL`, `RUSTENDO_INTERNAL_KEY`), as acnh-api does: a sign-in outlives a ban. No key: allows all.
async fn may_upload(uid: &str, restriction: &str) -> Result<(), (&'static str, &'static str)> {
    let Some(answer) = ask_account(uid, "").await else { return Ok(()) };
    let unavailable = (UNAVAILABLE, "account service unavailable");
    let (status, body) = answer.map_err(|e| {
        tracing::warn!("npln: account status of {uid}: {e:#}");
        unavailable
    })?;
    match status {
        404 => Ok(()),
        200..300 => {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            match v["restrictions"].as_array().is_some_and(|r| r.iter().any(|x| x == restriction)) {
                true => Err((PERMISSION_DENIED, "this account may not upload this")),
                false => Ok(()),
            }
        }
        _ => Err(unavailable),
    }
}

/// GET `/internal/accounts/baas/<baas_id><rest>` of the account service. None: there is no key, or the player is no
/// account's.
async fn ask_account(uid: &str, rest: &str) -> Option<anyhow::Result<(u16, Vec<u8>)>> {
    // Only `u-<baas_id>` is an account (NPLN_OPEN_SIGN_IN users are not); also keeps the request line whole.
    let baas_id = uid.strip_prefix("u-").filter(|b| b.len() == 16 && b.bytes().all(|c| c.is_ascii_hexdigit()))?;
    ask_internal(&format!("/internal/accounts/baas/{baas_id}{rest}")).await
}

/// GET `path` of the account service. None: there is no key.
async fn ask_internal(path: &str) -> Option<anyhow::Result<(u16, Vec<u8>)>> {
    let key = std::env::var("RUSTENDO_INTERNAL_KEY").ok()?;
    let url = env("NEX_ACCOUNT_URL", "http://127.0.0.1:8080");
    let host = url.trim_start_matches("http://").trim_end_matches('/');
    Some(rustendo_common::internal::request_raw(host, &key, "GET", path, "").await)
}

/// What an implemented method answers.
enum Reply {
    /// One message, then `grpc-status: 0`.
    Unary(Vec<u8>),
    /// A finite server stream: these messages, then `grpc-status: 0`.
    Messages(Vec<Vec<u8>>),
    /// A server stream: this message, then the stream stays open until the game drops it. Ending it makes the game
    /// subscribe again at once (SubscribeMaintenanceSchedules: 357 times in one run).
    Stream(Vec<u8>),
    /// A gRPC error status.
    Error(&'static str, &'static str),
}

const NO_SESSION: Reply = Reply::Error(FAILED_PRECONDITION, "no game session for this token");
const NOT_LINKED: Reply = Reply::Error(PERMISSION_DENIED, "not a Rustendo account");

/// Super Mario Party Jamboree's tenant (title 0100965017338000).
pub(crate) const JAMBOREE: &str = "t-adf89f68-lp1";
pub(crate) const MARIO_KART_WORLD: &str = "t-e96531c6-lp1";

/// The reply for an implemented NPLN method, or None to answer UNIMPLEMENTED. `messages` are the request's gRPC
/// messages (one, for a unary or server-streaming call). Schemas: at the top of each service's file.
fn dispatch(path: &str, messages: &[&[u8]], caller: &Caller) -> Option<Reply> {
    let (tenant, uid) = (caller.tenant.as_str(), caller.uid.as_str());
    let request = messages.first().copied().unwrap_or_default();
    let unary = |m: Option<Vec<u8>>| m.map(Reply::Unary);
    match path.strip_prefix("/nn.npln.")? {
        "auth.v1.Auth/IssuePrearrangedUserToken" => unary(auth::issue_prearranged_user_token(request)),
        "auth.v1.Auth/CreateUser" => Some(auth::create_user(request, tenant).map_or(NOT_LINKED, Reply::Unary)),
        "auth.v1.Auth/IssueToken" | "auth.v1.Auth/IssueAnonymousUserToken" => {
            Some(auth::issue_token(request, tenant).map_or(NOT_LINKED, Reply::Unary))
        }
        "auth.v1.Auth/RefreshToken" => Some(auth::refresh_token(request).map_or(NOT_LINKED, Reply::Unary)),
        "auth.v1.UserService/QueryUserExternalIds" => unary(Some(auth::query_user_external_ids(request, tenant))),
        "auth.v1.Auth/ValidateToken" => unary(Some(Vec::new())),
        "matchmaking.v1.GameSessionService/ListLatencyMeasurementServers" => {
            unary(Some(services::list_latency_measurement_servers()))
        }
        // Kept for the leaderboards; the reply stays empty (Reservoir's answer; an echo of the holder is not needed).
        "leaderboard.v1.LeaderboardService/UpdateHolder" => unary(Some(leaderboard::update_holder(request, uid))),
        "leaderboard.v1.LeaderboardService/RegisterScore" => {
            Some(leaderboard::register_score(request, uid).map_or(Reply::Error(INVALID_ARGUMENT, "not a score"), Reply::Unary))
        }
        "leaderboard.v1.LeaderboardService/GetScore" => {
            Some(leaderboard::get_score(request, uid).map_or(Reply::Error(NOT_FOUND, "no score"), Reply::Unary))
        }
        "leaderboard.v1.LeaderboardService/FetchRankScore" => {
            Some(leaderboard::fetch_rank_score(request, uid).map_or(Reply::Error(NOT_FOUND, "no score"), Reply::Unary))
        }
        "leaderboard.v1.LeaderboardService/BrowseLeaderboard" => {
            Some(leaderboard::browse(request, uid).map_or(Reply::Error(INVALID_ARGUMENT, "no category"), Reply::Unary))
        }
        "friends.v1.Friends/ActivateUser" => unary(Some(services::activate_user())),
        // A server stream (type 2 in the game's stub, main+0x15cff10): one reply per document asked for.
        // Stored documents (ugc) answer as documents; with none stored, one empty message and the end, as Reservoir
        // answers it; NPLN_DOCS_MISSING=1 answers each document missing.
        "ugcstore.v1.Ugcstore/BulkGetDocuments" => Some(Reply::Messages(
            if let Some(found) = ugc::bulk_get_documents(request, tenant, uid) {
                found
            } else if tenant == JAMBOREE || std::env::var("NPLN_DOCS_MISSING").is_ok_and(|v| v == "1") {
                services::bulk_get_documents(request)
            } else {
                vec![Vec::new()]
            },
        )),
        "ugcstore.v1.Ugcstore/GetDocument" => {
            Some(ugc::get_document(request, tenant, uid).map_or(Reply::Error(NOT_FOUND, "document not found"), Reply::Unary))
        }
        "ugcstore.v1.Ugcstore/CommitDocuments" => Some(
            ugc::commit_documents(request, tenant, uid).map_or(Reply::Error(PERMISSION_DENIED, "not your document"), Reply::Unary),
        ),
        "ugcstore.v1.Ugcstore/IssueUploadUri" => unary(Some(ugc::issue_upload_uri(tenant, uid))),
        "ugcstore.v1.Ugcstore/IssueAttachmentUri" => {
            Some(ugc::issue_attachment_uri(request, tenant, uid).map_or(Reply::Error(NOT_FOUND, "no such attachment"), Reply::Unary))
        }
        "maintenance.v1.MaintenanceScheduleService/SubscribeMaintenanceSchedules" => {
            Some(Reply::Stream(services::maintenance_schedules()))
        }
        "matchmaking.v1.Matchmaker/CreateMatchmakingTicket" => unary(Some(matchmaking::create_ticket(request, tenant, uid))),
        "matchmaking.v1.Matchmaker/CancelMatchmakingTicket" => unary(Some(matchmaking::cancel_ticket(request, uid))),
        "matchmaking.v1.GameSessionService/JoinGameSession" if tenant == JAMBOREE => {
            Some(matchmaking::join_room(request, uid).map_or_else(|(code, why)| Reply::Error(code, why), Reply::Unary))
        }
        "matchmaking.v1.GameSessionService/QueryGameSessions" => unary(Some(matchmaking::query_game_sessions(request, tenant))),
        "matchmaking.v1.GameSessionService/SyncGameSession" => Some(
            matchmaking::sync_game_session(request, tenant, uid).map_or(Reply::Error(PERMISSION_DENIED, "not this room's host"), Reply::Unary),
        ),
        "matchmaking.v1.GameSessionService/ListUserSessions" => unary(Some(matchmaking::list_user_sessions(request, tenant))),
        "matchmaking.v1.GameSessionService/GetUserSession" => {
            Some(matchmaking::get_user_session(request, tenant).map_or(Reply::Error(NOT_FOUND, "no such user session"), Reply::Unary))
        }
        "matchmaking.v1.GameSessionService/JoinGameSession" => {
            Some(matchmaking::join_game_session(request, tenant, uid).map_or_else(|(code, why)| Reply::Error(code, why), Reply::Unary))
        }
        "matchmaking.v1.GameSessionService/GetGameSession" => unary(Some(matchmaking::get_game_session(request, tenant, uid))),
        "matchmaking.v1.GameSessionService/BatchGetGameSessions" => {
            unary(Some(matchmaking::batch_get_game_sessions(request, tenant)))
        }
        "matchmaking.v1.GameSessionService/CreateGameSessionCreationTicket" => {
            unary(Some(matchmaking::create_session_ticket(request, tenant, uid)))
        }
        // One message, then the stream ends (Reservoir's notes).
        "matchmaking.v1.GameSessionService/TrackGameSessionCreationTicket" => {
            Some(Reply::Messages(vec![matchmaking::track_session_ticket(request, tenant, uid)]))
        }
        "matchmaking.v1.GameSessionService/CancelGameSessionCreationTicket" => unary(Some(Vec::new())),
        "matchmaking.v1.GameSessionService/CreateGameSessionShortAlias" => Some(match matchmaking::create_short_alias(request, tenant, uid) {
            Some(r) => Reply::Unary(r),
            None => Reply::Error(NOT_FOUND, "no game session to name"),
        }),
        "matchmaking.v1.GameSessionService/GetGameSessionShortAlias" => Some(match matchmaking::get_short_alias(request, tenant) {
            Some(r) => Reply::Unary(r),
            None => Reply::Error(NOT_FOUND, "no room with that ID"),
        }),
        "matchmaking.v1.GameSessionService/AllocateIceServerSet" => {
            unary(Some(matchmaking::allocate_ice_server_set(tenant, uid)))
        }
        "gamesync.v1.Gamesync/IssueToken" | "gamesync.v1.Gamesync/RefreshToken" => {
            // Splatoon 3's may arrive with nothing but the credential to tell whose it is
            if let Some(answer) = splatoon3::rooms::issue_token(request) {
                return Some(answer.map_or(Reply::Error(FAILED_PRECONDITION, "no longer in this game session"), Reply::Unary));
            }
            Some(gamesync::issue_token(request, &caller.bearer).map_or(Reply::Error(UNAUTHENTICATED, "not a session credential"), Reply::Unary))
        }
        "gamesync.v1.Gamesync/GetDocument" => Some(match gamesync::get_document(&caller.bearer, request) {
            Some(d) => Reply::Unary(d),
            None => Reply::Error(NOT_FOUND, "document not found"),
        }),
        // shortcut: a transaction is its writes, nothing checks what it read meanwhile; add when a game relies on it
        "gamesync.v1.Gamesync/WriteDocuments" | "gamesync.v1.Gamesync/CommitTransaction" => {
            Some(gamesync::write_documents(&caller.bearer, request).map_or_else(|(code, why)| Reply::Error(code, why), Reply::Unary))
        }
        "gamesync.v1.Gamesync/BeginTransaction" | "gamesync.v1.Gamesync/RollbackTransaction" if gamesync::session_of(&caller.bearer).is_none() => {
            Some(NO_SESSION)
        }
        "gamesync.v1.Gamesync/BeginTransaction" => unary(Some(pb::Out::new().bytes(1, &matchmaking::random_bytes(16)).0)),
        "gamesync.v1.Gamesync/RollbackTransaction" => unary(Some(Vec::new())),
        "gamesync.v1.Gamesync/LazyWriteDocuments" => {
            Some(gamesync::lazy_write_documents(&caller.bearer, request).map_or_else(|(code, why)| Reply::Error(code, why), Reply::Unary))
        }
        "gamesync.v1.Gamesync/ReadDocuments" => {
            Some(gamesync::read_documents(&caller.bearer, request).map_or(NO_SESSION, Reply::Unary))
        }
        "gamesync.v1.Gamesync/ListDocuments" => {
            Some(gamesync::list_documents(&caller.bearer, request).map_or(NO_SESSION, Reply::Unary))
        }
        _ => None,
    }
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// Every header, with credentials reduced to their length.
fn describe_headers(h: &HeaderMap) -> String {
    let mut out = String::new();
    for (k, v) in h {
        let v = v.to_str().unwrap_or("<binary>");
        let shown = if k == "authorization" || k.as_str().contains("token") {
            format!("<{} chars>", v.len())
        } else {
            v.chars().take(120).collect()
        };
        let _ = write!(out, "{k}={shown:?} ");
    }
    out
}

fn save(dir: &std::path::Path, path: &str, body: &Bytes) -> anyhow::Result<()> {
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis();
    let name: String = path.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' { c } else { '_' }).collect();
    std::fs::write(dir.join(format!("{ms}{name}.bin")), body)?;
    Ok(())
}

/// A gRPC Trailers-Only answer: the status in the headers, no body.
fn grpc_status(code: &'static str, message: &'static str) -> Response {
    let mut h = HeaderMap::new();
    h.insert("content-type", HeaderValue::from_static("application/grpc"));
    h.insert("grpc-status", HeaderValue::from_static(code));
    h.insert("grpc-message", HeaderValue::from_static(message));
    (StatusCode::OK, h).into_response()
}

/// A successful unary gRPC answer: 200 + content-type, the length-prefixed message as the data, then `grpc-status: 0`
/// in the trailers, which is where a reply with a body carries its status.
fn grpc_ok(message: &[u8]) -> Response {
    grpc_ok_messages(&[message.to_vec()])
}

/// A finite stream's answer: every message, then `grpc-status: 0` in the trailers.
fn grpc_ok_messages(messages: &[Vec<u8>]) -> Response {
    let frame: Vec<u8> = messages.iter().flat_map(|m| grpc_frame(m)).collect();
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(OK));
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(Body::new(GrpcBody { data: Some(Bytes::from(frame)), trailers: Some(trailers), open: false }))
        .expect("valid gRPC response")
}

const KEEP_ALIVE: &str = "/nn.npln.friends.v1.PresenceService/KeepAlive";
/// How often the server's keep-alive goes out while the game holds the stream (the game's idle deadline is the Duration
/// in it, 30 s; acks this often keep it far away).
const KEEP_ALIVE_BEAT: std::time::Duration = std::time::Duration::from_secs(5);

/// PresenceService/KeepAlive, a two-way stream (RpcMethod type 3 in the game's stub, main+0x134bcd0). The game opens it
/// after "Please wait..." on Online Play and sends its presence on it; it needs the server's keep-alive back, for each
/// presence change and every few seconds, or it cancels the stream and shows "A communication error has occurred".
/// Waiting for the whole request (as for the other calls) never answered it: the "KeepAlive, body 0 B" lines were the
/// game cancelling it. Message shapes from Reservoir's notes (gitlab.com/seighttt/droplet, server branch; read, not
/// copied): a request is a oneof, 1 a presence change, 2 a heartbeat; the reply's case 1 is {1: Duration, 2: Duration}.
/// Heartbeats get no reply (answering them ping-pongs).
/// Splatoon 3 reads another reply, and wants the first at once.
fn keep_alive(path: &str, uid: String, mut body: Body, splatoon: bool) -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<http_body::Frame<Bytes>>(16);
    let path = path.to_owned();
    tokio::spawn(async move {
        tracing::info!("npln {path}: two-way stream open ({uid})");
        friends::stream(&uid, 1);
        // the player is offline again when this task ends, however it ends
        struct Offline(String);
        impl Drop for Offline {
            fn drop(&mut self) {
                friends::stream(&self.0, -1);
            }
        }
        let _offline = Offline(uid.clone());
        let ack = || {
            let reply = if splatoon { splatoon3::social::keep_alive_ack() } else { services::keep_alive_ack() };
            http_body::Frame::data(Bytes::from(grpc_frame(&reply)))
        };
        let mut pending = Vec::new();
        // The first keep-alive after a beat, not at once: Reservoir's first goes out after its beat too.
        let mut beat = tokio::time::interval_at(tokio::time::Instant::now() + if splatoon { std::time::Duration::ZERO } else { KEEP_ALIVE_BEAT }, KEEP_ALIVE_BEAT);
        let (mut changes, mut beats) = (0u64, 0u64);
        loop {
            tokio::select! {
                frame = std::future::poll_fn(|cx| http_body::Body::poll_frame(Pin::new(&mut body), cx)) => match frame {
                    Some(Ok(f)) => {
                        let Ok(data) = f.into_data() else { continue };
                        pending.extend_from_slice(&data);
                        let (messages, used) = grpc_messages_used(&pending);
                        pending.drain(..used);
                        for m in &messages {
                            if !services::is_presence_change(m) {
                                continue;
                            }
                            friends::presence_change(&uid, m, splatoon);
                            changes += 1;
                            if changes <= 3 {
                                tracing::info!("npln   KeepAlive presence change {changes}: {}", protobuf_fields(m));
                            }
                            if tx.send(ack()).await.is_err() {
                                return;
                            }
                        }
                    }
                    Some(Err(e)) => {
                        tracing::info!("npln {path}: the game left ({e}); {changes} presence changes, {beats} beats");
                        return;
                    }
                    None => {
                        // The game half-closed (it goes offline): end the stream with OK.
                        tracing::info!("npln {path}: half-closed by the game; {changes} presence changes, {beats} beats");
                        let mut trailers = HeaderMap::new();
                        trailers.insert("grpc-status", HeaderValue::from_static(OK));
                        let _ = tx.send(http_body::Frame::trailers(trailers)).await;
                        return;
                    }
                },
                _ = beat.tick() => {
                    beats += 1;
                    if tx.send(ack()).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(Body::new(ChannelBody(rx)))
        .expect("valid gRPC response")
}

fn ok_trailers() -> http_body::Frame<Bytes> {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(OK));
    http_body::Frame::trailers(trailers)
}

fn live_response(rx: tokio::sync::mpsc::UnboundedReceiver<http_body::Frame<Bytes>>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(Body::new(LiveBody(rx)))
        .expect("valid gRPC response")
}

/// A server stream that follows a changing view (the friend list, friends' presences): the message now, then again
/// whenever it changes, until the game drops the stream.
fn follow(make: impl Fn() -> Vec<u8> + Send + 'static) -> Response {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut last = None;
        loop {
            let now = make();
            if last.as_ref() != Some(&now) {
                if tx.send(http_body::Frame::data(Bytes::from(grpc_frame(&now)))).is_err() {
                    return;
                }
                last = Some(now);
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if tx.is_closed() {
                return;
            }
        }
    });
    live_response(rx)
}

/// Matchmaker/TrackMatchmakingTicket, a server stream: the ticket now, then each change, until a final state (the
/// matcher moves it), which ends the stream.
fn track_ticket(request: &[u8], uid: String) -> Response {
    let name = pb::string(request, 1);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tracing::info!("npln matchmaking: tracking {name}");
    tokio::spawn(async move {
        let mut last = None;
        loop {
            let Some((message, version, done)) = matchmaking::ticket_now(&name, &uid) else {
                tracing::warn!("npln matchmaking: {name} is not a ticket of {uid}");
                let _ = tx.send(ok_trailers());
                return;
            };
            if last != Some(version) {
                last = Some(version);
                if tx.send(http_body::Frame::data(Bytes::from(grpc_frame(&message)))).is_err() {
                    return;
                }
            }
            if done {
                let _ = tx.send(ok_trailers());
                return;
            }
            if tx.is_closed() {
                matchmaking::abandon_ticket(&name);
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    });
    live_response(rx)
}

/// Gamesync/KeepUserSession, a two-way stream: each request (listen targets) gets its replies, and every change to a
/// watched document is pushed as other members write. The game half-closing ends it; either way the member's
/// deferred writes then run.
fn keep_user_session(caller: Caller, mut body: Body) -> Response {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<http_body::Frame<Bytes>>();
    let (push_tx, mut push_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let Some((sid, watcher)) = gamesync::open(&caller.bearer, push_tx) else {
        tracing::warn!("npln gamesync: a user session with a token of no game session");
        return grpc_status(FAILED_PRECONDITION, "no game session for this token");
    };
    // Gamesync calls carry no uid header: the member is the token's
    let uid = gamesync::session_of(&caller.bearer).map(|(_, u)| u).unwrap_or_default();
    tracing::info!("npln gamesync: {uid} opens its user session in {sid}");
    tokio::spawn(async move {
        let mut pending = Vec::new();
        loop {
            tokio::select! {
                frame = std::future::poll_fn(|cx| http_body::Body::poll_frame(Pin::new(&mut body), cx)) => match frame {
                    Some(Ok(f)) => {
                        let Ok(data) = f.into_data() else { continue };
                        pending.extend_from_slice(&data);
                        let (messages, used) = grpc_messages_used(&pending);
                        pending.drain(..used);
                        for m in &messages {
                            for reply in gamesync::on_request(&sid, watcher, m) {
                                if tx.send(http_body::Frame::data(Bytes::from(grpc_frame(&reply)))).is_err() {
                                    gamesync::close(&sid, watcher);
                                    return;
                                }
                            }
                        }
                    }
                    Some(Err(_)) => break,
                    None => {
                        let _ = tx.send(ok_trailers());
                        break;
                    }
                },
                Some(push) = push_rx.recv() => {
                    if tx.send(http_body::Frame::data(Bytes::from(grpc_frame(&push)))).is_err() {
                        break;
                    }
                }
            }
        }
        tracing::info!("npln gamesync: {uid} closed its user session in {sid}");
        gamesync::close(&sid, watcher);
    });
    live_response(rx)
}

/// A live stream's body: frames as the stream's task sends them, the end when it stops.
struct LiveBody(tokio::sync::mpsc::UnboundedReceiver<http_body::Frame<Bytes>>);

impl http_body::Body for LiveBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|f| f.map(Ok))
    }
}

/// A response body fed by a channel: frames as they are sent, the end when the sender is dropped.
struct ChannelBody(tokio::sync::mpsc::Receiver<http_body::Frame<Bytes>>);

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|f| f.map(Ok))
    }
}

/// The complete gRPC messages at the start of `buf`, and how many bytes they take (a cut last one waits for more).
fn grpc_messages_used(buf: &[u8]) -> (Vec<Vec<u8>>, usize) {
    let (mut out, mut i) = (Vec::new(), 0);
    while i + 5 <= buf.len() {
        let n = u32::from_be_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]) as usize;
        let Some(m) = buf.get(i + 5..i + 5 + n) else { break };
        out.push(m.to_vec());
        i += 5 + n;
    }
    (out, i)
}

/// A server stream's answer: 200 + content-type and one message, then nothing more until the game resets the stream
/// (the body is dropped then). No trailers: they would end the stream.
fn grpc_stream(message: &[u8]) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(Body::new(GrpcBody { data: Some(Bytes::from(grpc_frame(message))), trailers: None, open: true }))
        .expect("valid gRPC response")
}

fn grpc_frame(message: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + message.len());
    frame.push(0); // not compressed
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

/// The first `n`-numbered length-delimited field of a protobuf message: a string, bytes or an embedded message.
pub(crate) fn field_bytes(m: &[u8], n: u64) -> Option<&[u8]> {
    let mut i = 0;
    while i < m.len() {
        let key = varint(m, &mut i)?;
        match key & 7 {
            0 => {
                varint(m, &mut i)?;
            }
            1 => i += 8,
            5 => i += 4,
            2 => {
                let len = varint(m, &mut i)? as usize;
                let b = m.get(i..i.checked_add(len)?)?;
                i += len;
                if key >> 3 == n {
                    return Some(b);
                }
            }
            _ => return None,
        }
    }
    None
}

/// A one-message HTTP body: the data frame, then the trailers frame, or (`open`) no end at all.
struct GrpcBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
    open: bool,
}

impl http_body::Body for GrpcBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        if let Some(data) = self.data.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::data(data))));
        }
        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers))));
        }
        if self.open {
            return Poll::Pending; // never woken: the stream lives until the game resets it
        }
        Poll::Ready(None)
    }
}

/// The messages of a gRPC body: each is a compressed flag (1 byte), a big-endian length (4) and the message.
fn grpc_messages(body: &[u8]) -> Vec<&[u8]> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i + 5 <= body.len() {
        let n = u32::from_be_bytes([body[i + 1], body[i + 2], body[i + 3], body[i + 4]]) as usize;
        let Some(m) = body.get(i + 5..i + 5 + n) else { break };
        out.push(m);
        i += 5 + n;
    }
    out
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// The top-level fields of a protobuf message, as `number:value`: varints in decimal, length-delimited ones as text
/// when printable, else their length. What a capture needs to start naming a message's fields.
pub(crate) fn protobuf_fields(m: &[u8]) -> String {
    let (mut out, mut i) = (String::new(), 0);
    while i < m.len() {
        let Some(key) = varint(m, &mut i) else { break };
        let (field, wire) = (key >> 3, key & 7);
        let shown = match wire {
            0 => varint(m, &mut i).map(|v| v.to_string()),
            1 => m.get(i..i + 8).map(|b| {
                i += 8;
                format!("0x{:016x}", u64::from_le_bytes(b.try_into().unwrap()))
            }),
            5 => m.get(i..i + 4).map(|b| {
                i += 4;
                format!("0x{:08x}", u32::from_le_bytes(b.try_into().unwrap()))
            }),
            2 => varint(m, &mut i).and_then(|n| {
                let b = m.get(i..i + n as usize)?;
                i += n as usize;
                Some(match std::str::from_utf8(b) {
                    Ok(s) if !s.is_empty() && s.chars().all(|c| !c.is_control()) => format!("{:?}", truncate(s, 80)),
                    _ => format!("<{n} B>"),
                })
            }),
            _ => None,
        };
        let Some(shown) = shown else {
            let _ = write!(out, "(not protobuf from byte {i})");
            break;
        };
        let _ = write!(out, "{field}:{shown} ");
    }
    out
}

fn truncate(s: &str, n: usize) -> &str {
    s.char_indices().nth(n).map_or(s, |(i, _)| &s[..i])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gRPC status a call is answered with, in its headers; None for a reply with a body.
    async fn refused(call: &str, headers: &[(&str, &str)]) -> Option<String> {
        let mut req = axum::http::Request::post(format!("/nn.npln.{call}")).header("npln-tenant-id", "t-login");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let dir = std::env::temp_dir().join(format!("rustendo-npln-login-{}", std::process::id()));
        let res = capture(Arc::new(dir), req.body(Body::from(vec![0u8; 5])).unwrap()).await;
        res.headers().get("grpc-status").map(|s| s.to_str().unwrap().to_owned())
    }

    #[tokio::test]
    async fn a_player_is_who_their_token_says() {
        let made = |uid: &str| matchmaking::with(|s| s.sessions.values().any(|gs| gs.members.iter().any(|m| m == uid)));
        let create = "matchmaking.v1.GameSessionService/CreateGameSessionCreationTicket";
        let sign_in = Some(UNAUTHENTICATED.to_owned());
        assert_eq!(refused(create, &[("uid", "u-login-other")]).await, sign_in, "the uid header proves nothing");
        for call in [
            "friends.v1.PresenceService/KeepAlive",
            "friends.v1.Friends/SubscribeFriendUsers",
            "matchmaking.v1.Matchmaker/TrackMatchmakingTicket",
            "ugcstore.v1.Ugcstore/CommitDocuments",
            "leaderboard.v1.LeaderboardService/RegisterScore",
            "gamesync.v1.Gamesync/IssueToken",
        ] {
            assert_eq!(refused(call, &[("uid", "u-login-other")]).await, sign_in, "{call}");
        }
        assert_eq!(refused("matchmaking.v1.GameSessionService/ListLatencyMeasurementServers", &[]).await, None);
        let bearer = format!("Bearer {}", auth::access_token("t-login", "u-login-me"));
        assert_eq!(refused(create, &[("authorization", &bearer), ("uid", "u-login-other")]).await, None);
        assert!(made("u-login-me") && !made("u-login-other"));
        // the token's game counts, not the header's (t-login, here)
        let elsewhere = format!("Bearer {}", auth::access_token("t-login-2", "u-login-me"));
        assert_eq!(refused(create, &[("authorization", &elsewhere)]).await, None);
        assert!(matchmaking::with(|s| s.sessions.values().any(|gs| gs.tenant == "t-login-2")));
        let no_session = Some(FAILED_PRECONDITION.to_owned());
        assert_eq!(refused("gamesync.v1.Gamesync/BeginTransaction", &[("authorization", &bearer)]).await, no_session);
    }

    #[tokio::test]
    async fn a_splatoon_3_session_token_keeps_its_rules_under_any_tenant() {
        matchmaking::with(|s| {
            let mut gs = matchmaking::Session::new(splatoon3::TENANT, "route-1", "x", 4);
            gs.members = vec!["u-route".into()];
            gs.room = Some(Default::default());
            s.sessions.insert("route-1".into(), gs);
            s.gamesync_tokens.insert("route-token".into(), matchmaking::GamesyncToken::new("route-1", "u-route"));
        });
        let verdict = pb::Out::new().msg(1, &pb::Out::new().msg(2, &pb::Out::new().msg(1, &pb::Out::new().str(1, "docs/@@RefereeResult/x")))).0;
        let req = axum::http::Request::post("/nn.npln.gamesync.v1.Gamesync/WriteDocuments")
            .header("npln-tenant-id", "t-login")
            .header("authorization", "Bearer route-token");
        let res = capture(Arc::new(std::env::temp_dir()), req.body(Body::from(grpc_frame(&verdict))).unwrap()).await;
        assert_eq!(res.headers()["grpc-status"], PERMISSION_DENIED);
        matchmaking::with(|s| assert!(s.sessions["route-1"].docs.is_empty()));
    }

    #[test]
    fn upload_bans_stop_scores_and_ghosts_only() {
        let of = |tenant: &str, m: &str, body: &[u8]| upload_restriction(&format!("/nn.npln.{m}"), body, tenant);
        let r = |m: &str, body: &[u8]| of("t-x", m, body);
        assert_eq!(r("leaderboard.v1.LeaderboardService/RegisterScore", b""), Some("mkw.leaderboard"));
        assert_eq!(r("leaderboard.v1.LeaderboardService/BrowseLeaderboard", b""), None);
        assert_eq!(r("ugcstore.v1.Ugcstore/IssueUploadUri", b""), Some("mkw.ghost"));
        assert_eq!(r("ugcstore.v1.Ugcstore/CommitDocuments", b"\x0a\x20users/u-1/publicItems/ghost-1"), Some("mkw.ghost"));
        assert_eq!(r("ugcstore.v1.Ugcstore/CommitDocuments", b"\x0a\x10users/u-1/profile"), None);
        assert_eq!(r("ugcstore.v1.Ugcstore/GetDocument", b"users/u-1/publicItems/ghost-1"), None);
        // signed in to Jamboree: its own files and minigames are free, a time trial is not
        let score = |c: &str| pb::Out::new().msg(1, &pb::Out::new().str(1, &format!("tenants/current/categories/{c}/seasons/current"))).0;
        let register = "leaderboard.v1.LeaderboardService/RegisterScore";
        assert_eq!(of(JAMBOREE, "ugcstore.v1.Ugcstore/IssueUploadUri", b""), None);
        assert_eq!(of(JAMBOREE, register, &score("Minigame_0a10e612")), None);
        assert_eq!(of(JAMBOREE, register, &score("TimeAttack_0a10e612")), Some("mkw.leaderboard"));
    }

    #[test]
    fn splits_grpc_messages() {
        let body = [&[0u8, 0, 0, 0, 2][..], b"\x08\x01", &[0, 0, 0, 0, 1], b"\x10", &[0, 0, 0, 0, 9]].concat();
        assert_eq!(grpc_messages(&body), vec![&b"\x08\x01"[..], &b"\x10"[..]], "a cut last message is dropped");
    }

    #[test]
    fn keeps_a_cut_message_for_later() {
        let buf = [&[0u8, 0, 0, 0, 2][..], &[0x08, 0x01], &[0, 0, 0, 0, 3], &[0x10]].concat();
        let (m, used) = grpc_messages_used(&buf);
        assert_eq!(m, vec![vec![0x08, 0x01]]);
        assert_eq!(used, 7);
    }

    #[test]
    fn finds_a_field() {
        let m = b"\x08\x96\x01\x12\x02hi\x1a\x03\x00\x01\x02";
        assert_eq!(field_bytes(m, 2), Some(&b"hi"[..]));
        assert_eq!(field_bytes(m, 3), Some(&b"\x00\x01\x02"[..]));
        assert_eq!(field_bytes(m, 4), None);
        assert_eq!(field_bytes(b"\x0a\x09ab", 1), None, "a cut field is not read past the end");
    }

    #[test]
    fn lists_protobuf_fields() {
        // 1: varint 150, 2: "hi", 3: 3 bytes of binary
        let m = b"\x08\x96\x01\x12\x02hi\x1a\x03\x00\x01\x02";
        assert_eq!(protobuf_fields(m), "1:150 2:\"hi\" 3:<3 B> ");
        assert!(protobuf_fields(b"\x0a\x05ab").contains("not protobuf"));
    }

    #[test]
    fn hides_credentials() {
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_static("Bearer secret"));
        h.insert("te", HeaderValue::from_static("trailers"));
        let d = describe_headers(&h);
        assert!(d.contains("<13 chars>") && !d.contains("secret") && d.contains("trailers"));
    }
}
