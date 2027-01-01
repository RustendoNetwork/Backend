//! NEX secure server for one title: accepts the ticket from `nex-auth` on CONNECT and serves
//! SecureConnection, NAT traversal and matchmaking. Same transports and settings as `nex-auth`;
//! over WebSocket the game connects here directly (TLS) at the address in `NEX_SECURE_URL`.

use crate::{
    nex_auth::{log_call, payload_encryption_from_env, required, secure_key, serve_websocket, websocket},
    presence,
    util::{env, env_opt},
};
use anyhow::Context;
use rustendo_nex::datastore::{self as ds, Backend};
use rustendo_nex::{secure::SecureServer, transport::serve_with, websocket::Service};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

/// What the secure server's SYN+ACK advertises as supported functions (ACNH capture).
const SECURE_SUPPORTED_FUNCTIONS: u32 = 0;

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// MK8 Deluxe's DataStore, which also reports the Mii name in each ghost a player finishes
/// uploading: the ghost file's Mii is a known layout, the profile block's is not.
struct GhostNames(crate::datastore::Store, presence::Presence);

impl GhostNames {
    fn report(&self, pid: u64, data_id: u64) {
        let name = self.0.admin_file(data_id).as_deref().and_then(rustendo_common::datastore::parse_ghost).map(|g| g.name);
        if let Some(name) = name.filter(|n| !n.trim().is_empty()) {
            self.1.mii_name(pid, name);
        }
    }
}

impl Backend for GhostNames {
    fn prepare_post(&self, pid: u64, p: &ds::PostParam) -> Result<(u64, ds::Transfer), u32> {
        self.0.prepare_post(pid, p)
    }
    fn complete_post(&self, pid: u64, data_id: u64, success: bool) -> Result<(), u32> {
        self.0.complete_post(pid, data_id, success)?;
        if success {
            self.report(pid, data_id);
        }
        Ok(())
    }
    fn prepare_get(&self, pid: u64, data_id: u64) -> Result<(ds::Transfer, u32), u32> {
        self.0.prepare_get(pid, data_id)
    }
    fn search(&self, pid: u64, p: &ds::SearchParam) -> (u32, Vec<ds::MetaInfo>) {
        self.0.search(pid, p)
    }
    fn prepare_update(&self, pid: u64, data_id: u64, size: u32) -> Result<(u32, ds::Transfer), u32> {
        self.0.prepare_update(pid, data_id, size)
    }
    fn complete_update(&self, pid: u64, data_id: u64, version: u32, success: bool) -> Result<(), u32> {
        self.0.complete_update(pid, data_id, version, success)?;
        if success {
            self.report(pid, data_id);
        }
        Ok(())
    }
    fn admin_objects(&self) -> Vec<ds::AdminObject> {
        self.0.admin_objects()
    }
    fn admin_file(&self, data_id: u64) -> Option<Vec<u8>> {
        self.0.admin_file(data_id)
    }
    fn admin_delete(&self, data_id: u64) -> Result<(), u32> {
        self.0.admin_delete(data_id)
    }
}

/// How old the block lists may get: a new block counts in searches after this long at most.
const BLOCKS_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// The account service's block lists, (who blocks, who is blocked) by pid.
async fn blocks(host: &str, key: &str) -> anyhow::Result<Vec<(u64, u64)>> {
    #[derive(serde::Deserialize)]
    struct Answer {
        blocks: Vec<(u64, u64)>,
    }
    let body = presence::request(host, key, "GET", "/internal/blocks", "").await?;
    Ok(serde_json::from_str::<Answer>(&body).context("not the block lists")?.blocks)
}

/// Keeps `secure`'s block lists up to date. While the account service does not answer, the last ones
/// stay and matchmaking goes on.
async fn follow_blocks(secure: Arc<SecureServer>, host: String, key: String) {
    let mut failing = false;
    loop {
        match blocks(&host, &key).await {
            Ok(b) => {
                secure.set_blocks(b);
                failing = false;
            }
            Err(e) => {
                if !failing {
                    tracing::warn!("block lists not known anew, matchmaking uses the last ones: {e:#}");
                }
                failing = true;
            }
        }
        tokio::time::sleep(BLOCKS_EVERY).await;
    }
}

/// How often sessions are looked at for who met: players still together at the next look have.
const MET_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// Session id -> (its players at the last look, those already told to have met).
#[derive(Default)]
struct Told(HashMap<u32, (BTreeSet<u64>, BTreeSet<u64>)>);

impl Told {
    /// The players of each session with someone new who stayed since the last look: a join that fails
    /// (no connection to the host) is over by then.
    fn news(&mut self, together: Vec<(u32, BTreeSet<u64>)>) -> Vec<Vec<u64>> {
        let mut before = std::mem::take(&mut self.0);
        let mut out = Vec::new();
        for (gid, now) in together {
            let (last, told) = before.remove(&gid).unwrap_or_default();
            let stayed: BTreeSet<u64> = now.intersection(&last).copied().collect();
            if stayed.len() > 1 && !stayed.is_subset(&told) {
                out.push(stayed.iter().copied().collect());
            }
            self.0.insert(gid, (now, stayed));
        }
        out
    }
}

/// Reports the players who met in a session, for "players you met".
async fn follow_met(secure: Arc<SecureServer>, presence: presence::Presence) {
    let mut told = Told::default();
    loop {
        for pids in told.news(secure.together()) {
            presence.met(pids);
        }
        tokio::time::sleep(MET_EVERY).await;
    }
}

/// Posts the live matchmaking sessions of this secure server to the account service every 10 s.
async fn sync_lobbies(secure: Arc<SecureServer>, host: String, key: String, game: String, title_id: String) {
    let source = format!("nex:{game}");
    let mut failing = false;
    loop {
        let lobbies: Vec<serde_json::Value> = secure
            .lobby_snapshots()
            .into_iter()
            .map(|l| {
                let mut v = serde_json::json!({
                    "lobby_id": l.gid.to_string(),
                    "title_id": title_id,
                    "host_pid": l.host_pid,
                    "members": l.members,
                    "max_players": l.max_players,
                    "joinable": l.joinable,
                });
                if let Some(code) = l.code {
                    v["code"] = serde_json::Value::String(code);
                }
                v
            })
            .collect();
        let body = serde_json::json!({ "source": source, "lobbies": lobbies }).to_string();
        match presence::request(&host, &key, "POST", "/internal/lobbies/sync", &body).await {
            Ok(_) => failing = false,
            Err(e) => {
                if !failing {
                    tracing::warn!("lobby sync failed, retrying: {e:#}");
                }
                failing = true;
            }
        }
        tokio::time::sleep(BLOCKS_EVERY).await;
    }
}

pub async fn run() -> anyhow::Result<()> {
    let access_key = required("NEX_ACCESS_KEY")?;
    let secure = Arc::new(SecureServer::new(secure_key()?.into_bytes()));
    // DataStore (Slumber Islands, MK8 ghosts, Smash player records), one store per game: its file URLs are signed with
    // the internal key datastore-api checks.
    let game = env("NEX_GAME", "acnh");
    anyhow::ensure!(game.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()), "NEX_GAME {game:?}: lower-case letters and digits only");
    use rustendo_nex::matchmaking::Rules;
    match game.as_str() {
        // Worldwide and regional differ only by game mode; a search may join a race in progress
        // and leaves the player's old rooms first.
        "mk8dx" => secure.set_matchmaking_rules(Rules { by_game_mode: true, join_locked: true, leave_before_search: true, ..Default::default() }),
        "ssbu" => secure.set_matchmaking_rules(Rules { by_game_mode: true, leave_before_search: true, arenas: true, ..Default::default() }),
        _ => {}
    }
    let aliases = Arc::downgrade(&secure);
    let presence = presence::start(move |id, pid| {
        if let Some(s) = aliases.upgrade() {
            tracing::info!("player {pid} is known by console id {id:016x}");
            s.set_alias(id, pid);
        }
    })?;
    if let Some(p) = presence.clone() {
        tokio::spawn(follow_met(secure.clone(), p.clone()));
        // Names players race under (MK8 Deluxe's profile), for the admin tools to find cheaters by.
        secure.set_mii_name_sink(move |pid, block| match rustendo_nex::ranking::mii_name(block) {
            Some(name) => p.mii_name(pid, name),
            // shortcut: logs each unreadable block so its layout can be read; drop once names show.
            None => tracing::info!("no Mii name in pid {pid}'s profile block ({} bytes): {}", block.len(), hex(&block[..block.len().min(512)])),
        });
    }
    match env_opt("RUSTENDO_INTERNAL_KEY") {
        Some(key) => {
            let store = crate::datastore::Store::open(&crate::util::data_dir().join(&game), &game, key, env_opt("DATASTORE_URL"))?;
            match presence.clone().filter(|_| game == "mk8dx") {
                Some(p) => secure.set_datastore(GhostNames(store, p)),
                None => secure.set_datastore(store),
            }
        }
        None => tracing::warn!("RUSTENDO_INTERNAL_KEY not set: DataStore (Slumber Islands, ghosts, Smash player records) is off"),
    }
    if let Some(key) = env_opt("RUSTENDO_INTERNAL_KEY") {
        let listen = env("NEX_SECURE_INTERNAL_LISTEN", "127.0.0.1:60081");
        let tcp = tokio::net::TcpListener::bind(&listen).await.with_context(|| format!("bind {listen}"))?;
        tracing::info!("nex-secure internal API on http://{listen}");
        let app = internal_routes(secure.clone(), key.clone(), game.clone());
        tokio::spawn(async move { axum::serve(tcp, app).await });
        let url = env("NEX_ACCOUNT_URL", "http://127.0.0.1:8080");
        let host = url.strip_prefix("http://").context("NEX_ACCOUNT_URL must start with http://")?.trim_end_matches('/').to_owned();
        if let Some(title) = crate::nex_auth::optional("NEX_TITLE_ID") {
            let title = title.to_ascii_uppercase();
            if title.len() == 16 && title.bytes().all(|b| b.is_ascii_hexdigit()) {
                tokio::spawn(sync_lobbies(secure.clone(), host.clone(), key.clone(), game.clone(), title));
            }
        }
        tokio::spawn(follow_blocks(secure.clone(), host, key));
    }
    let listen = env("NEX_SECURE_LISTEN", "[::]:60001");
    if websocket()? {
        let (handler, events, pushes) = (secure.clone(), secure.clone(), secure.take_pushes());
        let service = Service::new(
            access_key.as_bytes(),
            SECURE_SUPPORTED_FUNCTIONS,
            Some(secure.check()),
            move |addr, pid, msg| log_call("nex-secure", addr, pid, msg, handler.handle_for(addr, pid, msg)),
            move |addr, pid, event| {
                if let (Some((pid, online)), Some(p)) = (events.event_for(addr, pid, event), &presence) {
                    p.set(pid, online);
                }
            },
        );
        drop(pushes); // notifications go through the sink below, ahead of each call's reply
        let sink = Arc::downgrade(&service);
        secure.set_push_sink(move |addr, msg| {
            if let Some(s) = sink.upgrade() {
                s.push(addr, msg);
            }
        });
        return serve_websocket("nex-secure", &listen, service).await;
    }
    payload_encryption_from_env()?;
    let socket = crate::util::bind_udp(&listen)?;
    tracing::info!("nex-secure listening on udp://{}", socket.local_addr()?);
    let (check, events, pushes) = (Some(secure.check()), secure.clone(), secure.take_pushes());
    serve_with(
        socket,
        access_key.as_bytes(),
        check,
        move |addr, conn, msg| secure.handle(addr, conn, msg),
        move |addr, conn, event| {
            if let (Some((pid, online)), Some(p)) = (events.event(addr, conn, event), &presence) {
                p.set(pid, online);
            }
        },
        pushes,
    )
    .await?;
    Ok(())
}

/// `POST /internal/messages/{pid}`: body = DeliverMessage parameters (`messaging`) in base64,
/// pushed to the player's connection. 204 sent, 409 player not online.
/// `POST /internal/udp-seen`: `{"ip": "1.2.3.4", "port": 5}` from the NAT check (nncs), the UDP
/// endpoint a player's Pia probed from; Mario Kart 8 Deluxe joiners are handed that port (other
/// games ignore it). 204, 400 bad body.
/// `GET /internal/mk8/ghosts` and `DELETE /internal/mk8/ghosts/{id}`: Mario Kart 8 Deluxe's
/// DataStore ghosts with the course, time and Mii name read from each file, and removal of
/// one with its file. The account service's admin API calls these; other games answer 404.
/// All need `X-Internal-Key`; 404 otherwise.
fn internal_routes(secure: Arc<SecureServer>, key: String, game: String) -> axum::Router {
    use axum::{extract::Path, http::{HeaderMap, StatusCode}, response::IntoResponse, routing::post};
    #[derive(serde::Deserialize)]
    struct Seen {
        ip: std::net::Ipv4Addr,
        port: u16,
    }
    let (seen_key, seen_secure, seen_game) = (key.clone(), secure.clone(), game.clone());
    let (ghost_list_key, ghost_list_secure, ghost_list_game) = (key.clone(), secure.clone(), game.clone());
    let (ghost_del_key, ghost_del_secure, ghost_del_game) = (key.clone(), secure.clone(), game.clone());
    let denied = || (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({ "error": "not found" }))).into_response();
    axum::Router::new()
        .route(
            "/internal/mk8/ghosts",
            axum::routing::get(move |headers: HeaderMap| {
                let (key, secure, game) = (ghost_list_key.clone(), ghost_list_secure.clone(), ghost_list_game.clone());
                async move {
                    let given = headers.get("x-internal-key").and_then(|v| v.to_str().ok()).unwrap_or("");
                    if game != "mk8dx" || !crate::util::ct_eq(&key, given) {
                        return denied();
                    }
                    let ghosts: Vec<serde_json::Value> = secure
                        .datastore_admin_objects()
                        .into_iter()
                        .filter(|o| o.uploaded)
                        .map(|o| {
                            let info = secure.datastore_admin_file(o.data_id).as_deref().and_then(rustendo_common::datastore::parse_ghost);
                            serde_json::json!({
                                "id": o.data_id, "owner": o.owner, "size": o.size,
                                "created": o.created, "updated": o.updated,
                                "course": info.as_ref().map(|g| g.course), "time_ms": info.as_ref().map(|g| g.time_ms),
                                "name": info.map(|g| g.name),
                            })
                        })
                        .collect();
                    (StatusCode::OK, axum::Json(serde_json::json!({ "ghosts": ghosts }))).into_response()
                }
            }),
        )
        .route(
            "/internal/mk8/ghosts/{id}",
            axum::routing::delete(move |Path(id): Path<u64>, headers: HeaderMap| {
                let (key, secure, game) = (ghost_del_key.clone(), ghost_del_secure.clone(), ghost_del_game.clone());
                async move {
                    let given = headers.get("x-internal-key").and_then(|v| v.to_str().ok()).unwrap_or("");
                    if game != "mk8dx" || !crate::util::ct_eq(&key, given) {
                        return denied();
                    }
                    match secure.datastore_admin_delete(id) {
                        Ok(()) => StatusCode::NO_CONTENT.into_response(),
                        Err(rustendo_nex::datastore::error::NOT_FOUND) => {
                            (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({ "error": "no such ghost" }))).into_response()
                        }
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
            }),
        )
        .route(
            "/internal/udp-seen",
            post(move |headers: HeaderMap, body: axum::body::Bytes| async move {
                let given = headers.get("x-internal-key").and_then(|v| v.to_str().ok()).unwrap_or("");
                if !crate::util::ct_eq(&seen_key, given) {
                    return StatusCode::NOT_FOUND;
                }
                match serde_json::from_slice::<Seen>(&body) {
                    Ok(s) => {
                        // Only MK8 Deluxe needs it: ACNH hosts on a Switch were handed their LAN Pia port
                        // in its place, and visits to them ended in 2618-0502 right after the NAT check.
                        if seen_game == "mk8dx" {
                            seen_secure.note_udp(s.ip, s.port);
                        }
                        StatusCode::NO_CONTENT
                    }
                    Err(_) => StatusCode::BAD_REQUEST,
                }
            }),
        )
        .route(
        "/internal/messages/{pid}",
        post(move |Path(pid): Path<u64>, headers: HeaderMap, body: axum::body::Bytes| async move {
            let given = headers.get("x-internal-key").and_then(|v| v.to_str().ok()).unwrap_or("");
            if !crate::util::ct_eq(&key, given) {
                return StatusCode::NOT_FOUND;
            }
            let Ok(params) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body.trim_ascii()) else {
                return StatusCode::BAD_REQUEST;
            };
            let sent = secure.deliver_message(pid, params);
            tracing::info!("message for {pid}: {}", if sent { "delivered" } else { "not online" });
            if sent { StatusCode::NO_CONTENT } else { StatusCode::CONFLICT }
        }),
    )
}

#[cfg(test)]
mod tests {
    use crate::{
        keys::{Claims, Keys},
        nex_auth::{auth_server, tests::ticket_request},
    };
    use rustendo_nex::{
        auth::code,
        kerberos::Ticket,
        rmc::{Request, Response},
        secure::{self, SecureServer, ticket_payload},
        stream::{Reader, Writer},
        transport::{Client, serve, serve_with},
    };
    use std::time::Duration;
    use tokio::net::UdpSocket;

    const ACCESS_KEY: &[u8] = b"6f599f81";
    const SECURE_KEY: &[u8] = b"0123456789abcdef";

    #[test]
    fn players_met_once_they_stay_together() {
        let mut told = super::Told::default();
        let mut look = |pids: &[u64]| told.news(if pids.len() > 1 { vec![(7, pids.iter().copied().collect())] } else { vec![] });
        assert!(look(&[1, 2]).is_empty(), "2 just joined");
        assert!(look(&[1, 3]).is_empty(), "2 did not get in, 3 just joined");
        assert_eq!(look(&[1, 3]), [[1, 3]]);
        assert!(look(&[1, 3]).is_empty(), "told once");
        assert!(look(&[1, 3, 4]).is_empty());
        assert_eq!(look(&[1, 3, 4]), [[1, 3, 4]]);
        assert!(look(&[]).is_empty());
        assert!(look(&[1, 4]).is_empty(), "a session gone is forgotten");
    }

    async fn client(addr: std::net::SocketAddr) -> UdpSocket {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.connect(addr).await.unwrap();
        s
    }

    fn body(reply: Vec<u8>) -> Vec<u8> {
        match Response::decode(&reply).unwrap() {
            Response::Success { body, .. } => body,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn reads_block_lists() {
        use axum::{http::HeaderMap, routing::get};
        let app = axum::Router::new().route(
            "/internal/blocks",
            get(|h: HeaderMap| async move { if h["x-internal-key"] == "k3y" { r#"{"blocks":[[5,6],[7,5]]}"# } else { "{}" } }),
        );
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = tcp.local_addr().unwrap().to_string();
        let account = tokio::spawn(async move { axum::serve(tcp, app).await });
        assert_eq!(super::blocks(&host, "k3y").await.unwrap(), [(5, 6), (7, 5)]);
        assert!(super::blocks(&host, "nope").await.is_err(), "another answer is an error, not an empty list");
        account.abort();
        let _ = account.await;
        assert!(super::blocks(&host, "k3y").await.is_err(), "no answer");
    }

    #[tokio::test]
    async fn internal_message_route() {
        use tower::ServiceExt;
        let app = super::internal_routes(std::sync::Arc::new(SecureServer::new(SECURE_KEY.to_vec())), "k3y".into(), "acnh".into());
        let post = |key: &str, body: &str| {
            axum::http::Request::post("/internal/messages/5").header("x-internal-key", key).body(axum::body::Body::from(body.to_owned())).unwrap()
        };
        let status = |r: axum::http::Request<axum::body::Body>| {
            let app = app.clone();
            async move { app.oneshot(r).await.unwrap().status().as_u16() }
        };
        assert_eq!(status(post("nope", "AA==")).await, 404, "wrong key");
        assert_eq!(status(post("k3y", "not base64!")).await, 400);
        assert_eq!(status(post("k3y", "AA==")).await, 409, "pid 5 is not online");
    }

    /// Game flow: BaaS id_token -> auth server ticket -> secure server CONNECT -> Register.
    #[tokio::test]
    async fn game_signs_in_and_registers_on_secure_server() {
        let dir = std::env::temp_dir().join(format!("rustendo-nex-secure-{}", crate::util::random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = Keys::from_file(&dir.join("k.pem")).unwrap();

        let secure_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let secure_addr = secure_sock.local_addr().unwrap();
        let server = std::sync::Arc::new(SecureServer::new(SECURE_KEY.to_vec()));
        let (check, events, pushes) = (Some(server.check()), server.clone(), server.take_pushes());
        let (presence_tx, mut presence_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            serve_with(secure_sock, ACCESS_KEY, check, move |a, c, m| server.handle(a, c, m), move |a, c, e| {
                if let Some(change) = events.event(a, c, e) {
                    presence_tx.send(change).unwrap();
                }
            }, pushes)
            .await
        });

        let url = format!("prudps:/address=127.0.0.1;port={};CID=1;PID=2;sid=1;stream=10;type=2", secure_addr.port());
        let auth = auth_server(&keys, SECURE_KEY.to_vec(), url.clone()).unwrap();
        let auth_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth_sock.local_addr().unwrap();
        tokio::spawn(async move { serve(auth_sock, ACCESS_KEY, move |_, _, m| auth.handle(m)).await });

        // 1. Auth server: id_token in, ticket and secure server URL out.
        let pid = 1_000_001u64;
        let id_token = keys.sign(&Claims::new("id_token", "88a55a02da3ab07b", "app", 60, Some(pid)), None).unwrap();
        let mut auth_client = Client::connect(client(auth_addr).await, ACCESS_KEY, Vec::new()).await.unwrap();
        let reply = body(auth_client.request(&ticket_request(1, &id_token)).await.unwrap());
        let (ticket, got_url, key_hex) = Reader::new(&reply)
            .structure(|r, _| {
                r.u64()?;
                let ticket = r.buffer()?.to_vec();
                let url = r.string()?;
                r.u64()?;
                r.string()?;
                Ok((ticket, url, r.string()?))
            })
            .unwrap();
        assert_eq!(got_url, url);
        let key: Vec<u8> = (0..key_hex.len()).step_by(2).map(|i| u8::from_str_radix(&key_hex[i..i + 2], 16).unwrap()).collect();
        let ticket = Ticket::open(&key, &ticket).unwrap();

        // 2. Secure server: CONNECT with the ticket; the answer is our check value + 1.
        let payload = ticket_payload(&ticket.internal, &ticket.session_key, pid, 0, 0xABCD);
        let (mut game, connect_reply) =
            Client::connect_secure(client(secure_addr).await, ACCESS_KEY, payload, ticket.session_key.to_vec()).await.unwrap();
        assert_eq!(connect_reply, [4, 0, 0, 0, 0xCE, 0xAB, 0, 0]);
        assert_eq!(presence_rx.recv().await, Some((pid, true)), "online once connected");

        // 3. Register: the server answers with our public address as it sees it.
        let mut w = Writer::new();
        // Two local URLs, as ACNH sends: the first is the public URL's template, the second Pia's.
        w.list(&["prudp:/address=192.168.1.20;port=1;type=2", "prudp:/address=192.168.1.20;port=50000;type=2"], |w, u| {
            w.string(u);
        });
        let req = Request { protocol: secure::PROTOCOL, call_id: 1, method: secure::method::REGISTER, params: w.0 };
        let reply = body(game.request(&req.encode()).await.unwrap());
        let mut r = Reader::new(&reply);
        let (result, cid, public) = (r.u32().unwrap(), r.u32().unwrap(), r.string().unwrap());
        assert_eq!(result, code::SUCCESS);
        assert!(public.starts_with("prudp:/address=127.0.0.1;port="), "{public}");

        // 4. Other players can look up how to reach us.
        let mut w = Writer::new();
        w.u32(cid).u64(pid);
        let req = Request { protocol: secure::PROTOCOL, call_id: 2, method: secure::method::REQUEST_URLS, params: w.0 };
        let reply = body(game.request(&req.encode()).await.unwrap());
        let mut r = Reader::new(&reply);
        assert!(r.bool().unwrap());
        // Two URLs (Pia refuses any other count): Pia's local one as the server keeps it (PID and
        // RVCID added, in byte order, as captured) and the public one.
        let local = format!("prudp:/address=192.168.1.20;port=50000;PID={pid};RVCID={cid};type=2");
        assert_eq!(r.list(|r| r.string()).unwrap(), vec![local, public]);
        game.close().await.unwrap();
        let offline = tokio::time::timeout(Duration::from_secs(2), presence_rx.recv()).await.unwrap();
        assert_eq!(offline, Some((pid, false)), "offline after DISCONNECT");

        // 5. A forged ticket gets no CONNECT answer.
        let mut forged = ticket.internal.clone();
        *forged.last_mut().unwrap() ^= 1;
        let payload = ticket_payload(&forged, &ticket.session_key, pid, 0, 1);
        let attempt = Client::connect_secure(client(secure_addr).await, ACCESS_KEY, payload, ticket.session_key.to_vec());
        assert!(tokio::time::timeout(Duration::from_secs(2), attempt).await.is_err(), "forged ticket was accepted");
    }
}

/// The Switch path end to end: PRUDP Lite over WebSocket to the auth server, then the secure
/// server, as ACNH does it (shapes from a capture of the game).
#[cfg(test)]
mod websocket_tests {
    use crate::{
        keys::{Claims, Keys},
        nex_auth::{auth_server, tests::ticket_request},
    };
    use rustendo_nex::{
        kerberos::Ticket,
        lite::{Options, Packet, lite_signature},
        matchmaking::{CreateParam, MatchmakeSession, UpdateParam, method as mm, protocol},
        notification::{self, NotificationEvent},
        prudp::{PacketType, flags},
        rmc::{Request, Response},
        secure::{SecureServer, ticket_payload},
        stream::{Reader, Writer},
        websocket::{Frame, Service, frame, read_frame},
    };
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, split};

    const ACNH_KEY: &[u8] = b"v43a10em";
    const SECURE_KEY: &[u8] = b"0123456789abcdef";

    /// A minimal game-side Lite client.
    struct Game {
        rd: ReadHalf<DuplexStream>,
        wr: WriteHalf<DuplexStream>,
        port: u8,
        seq: u16,
        call: u32,
    }

    impl Game {
        async fn open(service: Arc<Service>, port: u8, connect_payload: &[u8]) -> (Game, Vec<u8>) {
            let (client, server) = tokio::io::duplex(1 << 16);
            tokio::spawn(service.serve(server, format!("10.0.0.{port}:5000").parse().unwrap()));
            let (mut rd, mut wr) = split(client);
            let upgrade = "GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: NEX\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: NEX\r\n\r\n";
            wr.write_all(upgrade.as_bytes()).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 1];
                rd.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            let mut g = Game { rd, wr, port, seq: 0, call: 0 };
            g.send(PacketType::Syn, flags::NEED_ACK, Options { supported_functions: Some(6), ..Default::default() }, &[]).await;
            let sig = g.next().await.options.connection_signature.unwrap();
            let opts = Options { supported_functions: Some(5), lite_signature: Some(lite_signature(ACNH_KEY, &sig)), ..Default::default() };
            g.send(PacketType::Connect, flags::RELIABLE | flags::NEED_ACK, opts, connect_payload).await;
            let reply = g.next().await.payload;
            (g, reply)
        }

        async fn send(&mut self, kind: PacketType, f: u16, options: Options, payload: &[u8]) {
            let p = Packet {
                stream_types: 0xAA,
                source: self.port,
                destination: 1,
                fragment_id: 0,
                kind,
                flags: f,
                sequence_id: self.seq,
                options,
                payload: payload.to_vec(),
            };
            self.seq += 1;
            self.wr.write_all(&frame(2, &p.encode())).await.unwrap();
        }

        async fn next(&mut self) -> Packet {
            match read_frame(&mut self.rd).await.unwrap() {
                Frame::Binary(d) => Packet::decode(&d).unwrap().0,
                _ => panic!("expected a binary frame"),
            }
        }

        /// Next RMC message from the server (skips ACKs).
        async fn message(&mut self) -> Vec<u8> {
            loop {
                let p = self.next().await;
                if p.kind == PacketType::Data && p.flags & flags::ACK == 0 {
                    return p.payload;
                }
            }
        }

        /// Sends an RMC request; returns the response body and any notifications before it.
        async fn call(&mut self, protocol: u16, method: u32, params: Vec<u8>) -> (Vec<u8>, Vec<NotificationEvent>) {
            self.call += 1;
            let req = Request { protocol, call_id: self.call, method, params }.encode();
            self.send(PacketType::Data, flags::RELIABLE | flags::NEED_ACK, Options::default(), &req).await;
            let mut notes = Vec::new();
            loop {
                let m = self.message().await;
                if let Ok(r) = Request::decode(&m) {
                    notes.push(NotificationEvent::read(&mut Reader::new(&r.params)).unwrap());
                    continue;
                }
                match Response::decode(&m).unwrap() {
                    Response::Success { body, .. } => return (body, notes),
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    #[tokio::test]
    async fn acnh_opens_and_closes_the_gates_over_websocket() {
        let dir = std::env::temp_dir().join(format!("rustendo-ws-{}", crate::util::random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = Keys::from_file(&dir.join("k.pem")).unwrap();
        let url = "prudps:/address=g2ee2e300-lp1.s.n.srv.nintendo.net;port=60001;CID=1;PID=2;sid=1;stream=10;type=2";
        let auth = auth_server(&keys, SECURE_KEY.to_vec(), url.into()).unwrap();
        let auth_svc = Service::new(ACNH_KEY, 5, None, move |_, _, m| auth.handle(m), |_, _, _| {});

        let secure = Arc::new(SecureServer::new(SECURE_KEY.to_vec()));
        let (h, e) = (secure.clone(), secure.clone());
        let secure_svc = Service::new(ACNH_KEY, 0, Some(secure.check()), move |a, p, m| h.handle_for(a, p, m), move |a, p, ev| {
            e.event_for(a, p, ev);
        });
        let sink = Arc::downgrade(&secure_svc);
        secure.set_push_sink(move |a, m| {
            if let Some(s) = sink.upgrade() {
                s.push(a, m);
            }
        });

        // Auth server: ticket for the BaaS id_token.
        let pid = 1_000_001u64;
        let (mut g, _) = Game::open(auth_svc, 31, &[]).await;
        let token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(pid)), None).unwrap();
        let (body, _) = g.call(10, 6, Request::decode(&ticket_request(7, &token)).unwrap().params).await;
        let (ticket, got_url, key_hex) = Reader::new(&body)
            .structure(|r, _| {
                r.u64()?;
                let t = r.buffer()?.to_vec();
                let u = r.string()?;
                r.u64()?;
                r.string()?;
                Ok((t, u, r.string()?))
            })
            .unwrap();
        assert_eq!((got_url.as_str(), key_hex.len()), (url, 64));
        let key: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&key_hex[i..i + 2], 16).unwrap()).collect();
        let ticket = Ticket::open(&key, &ticket).unwrap();

        // Secure server: the CONNECT answer is the check value + 1.
        let payload = ticket_payload(&ticket.internal, &ticket.session_key, pid, 0, 0x50dc5e98);
        let (mut g, reply) = Game::open(secure_svc, 30, &payload).await;
        assert_eq!(reply, [4, 0, 0, 0, 0x99, 0x5e, 0xdc, 0x50]);

        // Register, then open the gates: create, set the Dodo code and open.
        let mut w = Writer::new();
        w.list(&["prudp:/address=192.168.4.165;port=1;Pl=3;Tpt=2;natf=0;natm=0;pmp=0;sid=30;upnp=0"], |w, u| {
            w.string(u);
        });
        let (body, _) = g.call(11, 1, w.0).await;
        let public = Reader::new(&body[8..]).string().unwrap();
        assert!(public.starts_with("prudp:/address=10.0.0.30;port=5000;Pl=3;"), "{public}");
        assert!(public.contains(&format!(";PID={pid};RVCID=")), "{public}");

        let mut template = MatchmakeSession::default();
        template.gathering.min_participants = 1;
        template.gathering.max_participants = 8;
        let mut w = Writer::new();
        CreateParam { session: template, participation_count: 1, ..Default::default() }.write(&mut w);
        let (body, notes) = g.call(protocol::MATCHMAKE_EXTENSION, mm::CREATE_MATCHMAKE_SESSION_WITH_PARAM, w.0).await;
        let session = MatchmakeSession::read(&mut Reader::new(&body)).unwrap();
        assert_eq!((session.gathering.owner_pid, session.session_key.len()), (pid, 32));
        // As captured: the owner hears of its own join (3001, param3 = 1 player) before the answer.
        let got: Vec<_> = notes.iter().map(|n| (n.source_pid, n.kind, n.param1, n.param2, n.param3)).collect();
        assert_eq!(got, [(pid, notification::kind::PARTICIPANT_JOINED, session.gathering.id as u64, pid, 1)]);

        let mut w = Writer::new();
        let open = UpdateParam { gid: session.gathering.id, modification_flags: 0x4002, open_participation: true, codeword: "86QF1".into(), ..Default::default() };
        open.write(&mut w);
        g.call(protocol::MATCHMAKE_EXTENSION, mm::UPDATE_MATCHMAKE_SESSION_PART, w.0).await;

        // Close the gates: the owner is told the session is gone.
        let mut w = Writer::new();
        w.u32(session.gathering.id);
        let (body, notes) = g.call(protocol::MATCHMAKING, mm::UNREGISTER_GATHERING, w.0).await;
        assert_eq!(body, [1]);
        let got: Vec<_> = notes.iter().map(|n| (n.kind, n.param1)).collect();
        assert_eq!(got, [(notification::kind::GATHERING_UNREGISTERED, session.gathering.id as u64)]);

        // NookLink chat: a DeliverMessage pushed to the player's connection, unasked.
        let msg = rustendo_nex::messaging::BinaryMessage { sender_pid: pid, recipient_pid: pid, body: vec![7; 0x58], ..Default::default() };
        let params = msg.deliver_params();
        assert!(secure.deliver_message(pid, params.clone()));
        let req = Request::decode(&g.message().await).unwrap();
        assert_eq!((req.protocol, req.method, req.params), (27, 1, params));
        assert!(!secure.deliver_message(pid + 1, Vec::new()), "not online");
    }
}
