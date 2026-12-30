//! NEX secure server: checks the auth server's ticket on CONNECT, then serves the
//! SecureConnection protocol (id 11), which tells players how to reach each other.
//!
//! Plug into [`crate::transport::serve_with`] with [`SecureServer::check`] as the connect check,
//! [`SecureServer::handle`] as the handler and [`SecureServer::event`] as the event callback.

use crate::auth::code;
use crate::kerberos::{self, InternalTicket};
use crate::matchmaking::{AutoParam, CreateParam, JoinParam, MatchmakeSession, Matchmaker, SearchCriteria, UpdateParam, protocol};
use crate::notification::{self, NotificationEvent};
use crate::transport::Pushes;
use tokio::sync::mpsc::UnboundedSender;
use crate::rmc::{Request, Response};
use crate::stream::{Reader, Result, Writer};
use crate::transport::{Accept, ConnectCheck, Connection, Event};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// One line to stderr. Unlike `eprintln!`, a failed write (log pipe gone) is ignored, not a panic.
fn log_line(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{line}");
}

pub const PROTOCOL: u16 = 11;

/// NATTraversal (protocol 3): helps two players open a direct path to each other.
/// shortcut: method numbers and parameters from public protocol notes; unchecked.
pub mod nat {
    pub const PROTOCOL: u16 = 3;
    pub const REQUEST_PROBE_INITIATION: u32 = 1;
    /// Sent by the server to a player: "probe this station".
    pub const INITIATE_PROBE: u32 = 2;
    pub const REQUEST_PROBE_INITIATION_EXT: u32 = 3;
    pub const REPORT_NAT_TRAVERSAL_RESULT: u32 = 4;
    pub const REPORT_NAT_PROPERTIES: u32 = 5;
    pub const GET_RELAY_SIGNATURE_KEY: u32 = 6;
    pub const REPORT_NAT_TRAVERSAL_RESULT_DETAIL: u32 = 7;
}

/// Utility (protocol 110). Mario Kart 8 Deluxe asks for its integer settings right after
/// registering and stops with 2306-0103 when refused.
pub mod utility {
    pub const PROTOCOL: u16 = 110;
    /// A title asks once, when an account first goes online, and keeps the id: -> u64 id, and
    /// -> {u64 id, u64 password}.
    pub const ACQUIRE_NEX_UNIQUE_ID: u32 = 1;
    pub const ACQUIRE_NEX_UNIQUE_ID_WITH_PASSWORD: u32 = 2;
    pub const GET_INTEGER_SETTINGS: u32 = 7;
    pub const GET_STRING_SETTINGS: u32 = 8;
    /// Super Smash Bros. Ultimate -> {u32, u32, u32} and {bool, u32}; the docs do not name them.
    pub const STRUCTURE_9: u32 = 9;
    pub const STRUCTURE_10: u32 = 10;
}

/// DataStore::NotFound as SmashNet sends it to Super Smash Bros. Ultimate: facility 0x69, where
/// `datastore::error` uses 0x68.
const ARENA_DATASTORE_NOT_FOUND: u32 = 0x8069_0004;

/// Super Smash Bros. Ultimate's own DataStore calls, answered with nothing in them. The shapes are from
/// OpenPak's switch-nex (Copyright the OpenPak contributors, AGPL-3.0-only). They must be exact: a
/// structure cut short ends Quickplay with "unstable network connection".
/// shortcut: no shared stages, replays or events; needs object storage for this game.
fn smash_datastore_answer(method: u32) -> Vec<u8> {
    let mut w = Writer::new();
    match method {
        // Reports the game sends (match start, language, statistics) and Quickplay's first check.
        82 | 83 | 94 | 97 => {}
        // Only without a store (`Backend`): the player's record is not kept, but its calls get the shape they expect.
        crate::datastore::method::CHANGE_META => {}
        crate::datastore::method::POST_META_BINARY => {
            w.u64(1);
        }
        // Asked at login and before each Quickplay: a list, then {u32, u32, u32, u64}.
        84 => {
            w.u32(0).structure(0, |w| {
                w.u32(0).u32(0).u32(0).u64(0);
            });
        }
        95 => {
            w.structure(0, |w| {
                w.bool(false);
            });
        }
        // Shared Content search: {list}, then {u16 total}.
        66 => {
            w.structure(0, |w| {
                w.u32(0);
            })
            .structure(0, |w| {
                w.u16(0);
            });
        }
        _ => {
            w.u32(0);
        }
    }
    w.0
}

pub mod method {
    pub const REGISTER: u32 = 1;
    pub const REQUEST_CONNECTION_DATA: u32 = 2;
    pub const REQUEST_URLS: u32 = 3;
    pub const REGISTER_EX: u32 = 4;
    pub const TEST_CONNECTIVITY: u32 = 5;
    pub const UPDATE_URLS: u32 = 6;
    pub const REPLACE_URL: u32 = 7;
    pub const SEND_REPORT: u32 = 8;
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// CONNECT payload a client sends: the inner ticket, then (pid, connection id, check value)
/// encrypted with the session key. Used by clients and tests.
///
/// shortcut: layout (buffer, buffer; u64 pid, u32 cid, u32 check) from public notes; unchecked.
pub fn ticket_payload(internal_ticket: &[u8], session_key: &[u8], pid: u64, cid: u32, check: u32) -> Vec<u8> {
    let mut req = Writer::new();
    req.u64(pid).u32(cid).u32(check);
    let mut w = Writer::new();
    w.buffer(internal_ticket).buffer(&kerberos::encrypt(session_key, &req.0));
    w.0
}

/// Validates a CONNECT payload against `secure_key`. The answer proves the server could open
/// the ticket: the client's check value plus one.
pub fn check_ticket(secure_key: &[u8], payload: &[u8], now: u64) -> Option<Accept> {
    let mut r = Reader::new(payload);
    let (ticket, request) = (r.buffer().ok()?, r.buffer().ok()?);
    let t = InternalTicket::open(secure_key, ticket, now).ok()?;
    let plain = kerberos::decrypt(&t.session_key, request).ok()?;
    let mut p = Reader::new(&plain);
    let (pid, _cid, check) = (p.u64().ok()?, p.u32().ok()?, p.u32().ok()?);
    if pid != t.user_pid {
        return None;
    }
    let mut reply = Writer::new();
    reply.buffer(&check.wrapping_add(1).to_le_bytes());
    Some(Accept { reply: reply.0, session_key: t.session_key.to_vec(), user_pid: pid })
}

type PushSink = Box<dyn Fn(SocketAddr, Vec<u8>) + Send + Sync>;
/// Gets (pid, profile block) each time a player uploads their profile (Ranking).
type MiiNameSink = Box<dyn Fn(u64, &[u8]) + Send + Sync>;
/// Gets everyone in a session each time someone joins it.
type MetSink = Box<dyn Fn(&[u64]) + Send + Sync>;

/// Value of `key` in a station URL like `prudp:/address=1.2.3.4;port=5;PID=7`.
fn url_param<'a>(url: &'a str, key: &str) -> Option<&'a str> {
    let params = url.split_once(":/")?.1;
    params.split(';').find_map(|kv| kv.split_once('=').filter(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v))
}

/// The same station: equal address and port. The game's "old" URL in ReplaceURL is the server's
/// copy, with PID and RVCID added and the parameters reordered (ACNH capture), so text differs.
fn same_station(a: &str, b: &str) -> bool {
    ["address", "port"].iter().all(|k| url_param(a, k).is_some() && url_param(a, k) == url_param(b, k))
}

/// A registered local URL as the server keeps and hands it out: `PID` and `RVCID` added, then
/// every parameter after `address` and `port` in byte order (ACNH capture: the "old" URL of the
/// game's ReplaceURL is exactly this).
fn with_station_ids(url: &str, pid: u64, cid: u32) -> String {
    let Some((scheme, params)) = url.split_once(":/") else { return url.to_string() };
    let mut parts: Vec<&str> = params.split(';').filter(|p| !p.is_empty() && !p.starts_with("PID=") && !p.starts_with("RVCID=")).collect();
    let (pid, cid) = (format!("PID={pid}"), format!("RVCID={cid}"));
    parts.push(&pid);
    parts.push(&cid);
    let first = |p: &&str| if p.starts_with("address=") { 0 } else if p.starts_with("port=") { 1 } else { 2 };
    parts.sort_by(|a, b| first(a).cmp(&first(b)).then_with(|| if first(a) == 2 { a.cmp(b) } else { std::cmp::Ordering::Equal }));
    format!("{scheme}:/{}", parts.join(";"))
}

/// `url` with `key` set to `value` (added if missing).
fn set_url_param(url: &str, key: &str, value: &str) -> String {
    let Some((scheme, params)) = url.split_once(":/") else { return url.to_string() };
    let mut found = false;
    let mut parts: Vec<String> = params
        .split(';')
        .filter(|p| !p.is_empty())
        .map(|kv| match kv.split_once('=') {
            Some((k, _)) if k.eq_ignore_ascii_case(key) => {
                found = true;
                format!("{k}={value}")
            }
            _ => kv.to_string(),
        })
        .collect();
    if !found {
        parts.push(format!("{key}={value}"));
    }
    format!("{scheme}:/{}", parts.join(";"))
}

struct Station {
    cid: u32,
    urls: Vec<String>,
}

pub struct SecureServer {
    secure_key: Vec<u8>,
    /// Registered players by pid; removed when their connection closes.
    stations: Mutex<HashMap<u64, Station>>,
    /// Address of each player's current connection. A player who reconnects from a new
    /// address must not be marked offline when the old connection times out later.
    online: Mutex<HashMap<u64, SocketAddr>>,
    next_cid: AtomicU32,
    matchmaker: Mutex<Matchmaker>,
    /// UpdateNotificationData per player, one entry per type.
    notification_data: Mutex<HashMap<u64, Vec<NotificationEvent>>>,
    pushes_tx: UnboundedSender<(SocketAddr, Vec<u8>)>,
    pushes_rx: Mutex<Option<Pushes>>,
    push_sink: std::sync::OnceLock<PushSink>,
    /// Other ids players are known by (ACNH: the console id, baasUserID) -> NEX pid.
    aliases: Mutex<HashMap<u64, u64>>,
    /// (who blocks, who is blocked), as last told by [`SecureServer::set_blocks`].
    blocks: Mutex<Vec<(u64, u64)>>,
    /// DataStore objects; DataStore calls are not implemented without one.
    datastore: std::sync::OnceLock<Box<dyn crate::datastore::Backend>>,
    ranking: crate::ranking::Ranking,
    mii_name_sink: std::sync::OnceLock<MiiNameSink>,
    met_sink: std::sync::OnceLock<MetSink>,
    /// UDP endpoint the NAT check last saw from each address, and when: Pia's real port.
    udp_seen: Mutex<HashMap<std::net::Ipv4Addr, (u16, std::time::Instant)>>,
}

/// How long a NAT check observation stands for a player's UDP port.
const UDP_SEEN_FOR: std::time::Duration = std::time::Duration::from_secs(600);

impl SecureServer {
    pub fn new(secure_key: Vec<u8>) -> Self {
        let (pushes_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        SecureServer {
            secure_key,
            stations: Mutex::default(),
            online: Mutex::default(),
            next_cid: AtomicU32::new(1),
            matchmaker: Mutex::default(),
            notification_data: Mutex::default(),
            pushes_tx,
            pushes_rx: Mutex::new(Some(rx)),
            push_sink: std::sync::OnceLock::new(),
            aliases: Mutex::default(),
            blocks: Mutex::default(),
            datastore: std::sync::OnceLock::new(),
            ranking: Default::default(),
            mii_name_sink: std::sync::OnceLock::new(),
            met_sink: std::sync::OnceLock::new(),
            udp_seen: Mutex::default(),
        }
    }

    fn unique_id_password(&self, pid: u64) -> u64 {
        use hmac::Mac;
        let mut mac = hmac::Hmac::<md5::Md5>::new_from_slice(&self.secure_key).expect("HMAC takes any key length");
        mac.update(b"nex unique id password");
        mac.update(&pid.to_le_bytes());
        u64::from_le_bytes(mac.finalize().into_bytes()[..8].try_into().unwrap())
    }

    /// The NAT check saw a probe from `ip:port`: that is the port the player's Pia uses.
    pub fn note_udp(&self, ip: std::net::Ipv4Addr, port: u16) {
        self.udp_seen.lock().unwrap_or_else(|e| e.into_inner()).insert(ip, (port, std::time::Instant::now()));
    }

    /// A host's station URLs as a joiner needs them. Over WebSocket they carry the host's TCP
    /// port, which no peer can reach over UDP, and Mario Kart 8 Deluxe never corrects it; the
    /// NAT check saw the real one, so every URL gets that port.
    /// shortcut: matched by address only, so two players behind one address (one LAN, or two
    /// games on one machine) share the last one seen; tell them apart once a title needs it.
    fn with_udp_port(&self, urls: Vec<String>) -> Vec<String> {
        let seen = self.udp_seen.lock().unwrap_or_else(|e| e.into_inner());
        let port = urls.iter().find_map(|u| {
            let ip = url_param(u, "address")?.parse().ok()?;
            seen.get(&ip).filter(|(_, at)| at.elapsed() < UDP_SEEN_FOR).map(|(port, _)| *port)
        });
        match port {
            Some(port) => urls.iter().map(|u| set_url_param(u, "port", &port.to_string())).collect(),
            None => urls,
        }
    }

    /// Records that `alias` (a console id) names player `pid`.
    pub fn set_alias(&self, alias: u64, pid: u64) {
        self.aliases.lock().unwrap_or_else(|e| e.into_inner()).insert(alias, pid);
    }

    /// Replaces the players' block lists, (who blocks, who is blocked): automatic matchmaking keeps
    /// each pair apart, whichever of the two searches. Joining a chosen session is not affected.
    pub fn set_blocks(&self, blocks: Vec<(u64, u64)>) {
        *self.blocks.lock().unwrap_or_else(|e| e.into_inner()) = blocks;
    }

    /// Everyone whom one of `pids` blocks or who blocks one of them.
    fn blocked_with(&self, pids: &[u64]) -> HashSet<u64> {
        let blocks = self.blocks.lock().unwrap_or_else(|e| e.into_inner());
        blocks.iter().flat_map(|&(a, b)| [(a, b), (b, a)]).filter(|(me, _)| pids.contains(me)).map(|(_, other)| other).collect()
    }

    /// The NEX pid behind `id`: an alias's player, else `id` itself.
    fn resolve(&self, id: u64) -> u64 {
        self.aliases.lock().unwrap_or_else(|e| e.into_inner()).get(&id).copied().unwrap_or(id)
    }

    /// Notifications to deliver; pass to `serve_with` (available once).
    pub fn take_pushes(&self) -> Option<Pushes> {
        self.pushes_rx.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Delivers notifications straight to the transport instead of the push queue, so they are
    /// queued before the reply of the call that caused them (WebSocket).
    pub fn set_datastore(&self, backend: impl crate::datastore::Backend + 'static) {
        let _ = self.datastore.set(Box::new(backend));
    }

    /// Every DataStore object of this game, for admin tools (empty without a store).
    pub fn datastore_admin_objects(&self) -> Vec<crate::datastore::AdminObject> {
        self.datastore.get().map(|b| b.admin_objects()).unwrap_or_default()
    }

    /// One DataStore object's file bytes.
    pub fn datastore_admin_file(&self, data_id: u64) -> Option<Vec<u8>> {
        self.datastore.get()?.admin_file(data_id)
    }

    /// Deletes any DataStore object and its file.
    pub fn datastore_admin_delete(&self, data_id: u64) -> std::result::Result<(), u32> {
        self.datastore.get().ok_or(crate::datastore::error::NOT_FOUND)?.admin_delete(data_id)
    }

    /// How this game's auto-matchmaking differs from the plain criteria.
    pub fn set_matchmaking_rules(&self, rules: crate::matchmaking::Rules) {
        self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).rules = rules;
    }

    /// Snapshots of all live matchmaking sessions for lobby reporting.
    pub fn lobby_snapshots(&self) -> Vec<crate::matchmaking::LobbySnapshot> {
        self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).lobby_snapshots()
    }

    /// Called with (pid, profile block) after each profile upload; [`crate::ranking::mii_name`]
    /// reads the name from it.
    pub fn set_mii_name_sink(&self, sink: impl Fn(u64, &[u8]) + Send + Sync + 'static) {
        let _ = self.mii_name_sink.set(Box::new(sink));
    }

    /// Called with the players of a session, two or more, each time someone joins it.
    pub fn set_met_sink(&self, sink: impl Fn(&[u64]) + Send + Sync + 'static) {
        let _ = self.met_sink.set(Box::new(sink));
    }

    pub fn set_push_sink(&self, sink: impl Fn(SocketAddr, Vec<u8>) + Send + Sync + 'static) {
        let _ = self.push_sink.set(Box::new(sink));
    }

    fn push(&self, addr: SocketAddr, msg: Vec<u8>) {
        match self.push_sink.get() {
            Some(sink) => sink(addr, msg),
            None => {
                let _ = self.pushes_tx.send((addr, msg));
            }
        }
    }

    /// Sends `event` to each of `pids` that is online.
    fn notify(&self, pids: &[u64], event: &NotificationEvent) {
        let addrs: Vec<SocketAddr> = {
            let online = self.online.lock().unwrap_or_else(|e| e.into_inner());
            pids.iter().filter_map(|p| online.get(p).copied()).collect()
        };
        let msg = event.to_request();
        for addr in addrs {
            self.push(addr, msg.clone());
        }
    }

    /// Removes `pid` from session `gid` and tells the remaining players, including any owner
    /// or host change. Returns whether `pid` was in it.
    fn leave_and_notify(&self, gid: u32, pid: u64, kind: u32, message: &str) -> bool {
        let mut events = Vec::new();
        let left = {
            let mut mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
            let before = mm.get(gid).map(|e| (e.session.gathering.owner_pid, e.session.gathering.host_pid));
            let left = mm.leave(gid, pid);
            if let (true, Some((owner, host)), Some(e)) = (left, before, mm.get(gid)) {
                let g = &e.session.gathering;
                let event = |kind, param2, s: &str| NotificationEvent {
                    source_pid: pid,
                    kind,
                    param1: gid as u64,
                    param2,
                    str_param: s.into(),
                    param3: 0,
                };
                events.push((e.participants.clone(), event(kind, pid, message)));
                if g.owner_pid != owner {
                    events.push((e.participants.clone(), event(notification::kind::OWNERSHIP_CHANGED, g.owner_pid, "")));
                }
                if g.host_pid != host {
                    events.push((e.participants.clone(), event(notification::kind::HOST_CHANGED, 0, "")));
                }
            }
            left
        };
        for (to, e) in events {
            self.notify(&to, &e);
        }
        left
    }

    /// The notices for `pid` joining session `gid`, in sending order: first the joiner learns of
    /// each player already there (Pia counts a session's members from these 3001 events and will
    /// not connect to a host it has not heard of: the ACNH visitor's membership check), then
    /// everyone, the joiner included, learns that `pid` joined.
    fn joined_notice(mm: &Matchmaker, gid: u32, pid: u64, message: &str) -> Vec<(Vec<u64>, NotificationEvent)> {
        let Some(e) = mm.get(gid) else { return Vec::new() };
        let joined = |who: u64, message: &str| NotificationEvent {
            source_pid: who,
            kind: notification::kind::PARTICIPANT_JOINED,
            param1: gid as u64,
            param2: who,
            str_param: message.into(),
            param3: e.participants.len() as u64,
        };
        let mut out: Vec<_> = e.participants.iter().filter(|&&p| p != pid).map(|&p| (vec![pid], joined(p, ""))).collect();
        out.push((e.participants.clone(), joined(pid, message)));
        out
    }

    /// Sends [`Self::joined_notice`]s.
    fn tell_joined(&self, notices: Vec<(Vec<u64>, NotificationEvent)>) {
        for (to, e) in notices {
            self.notify(&to, &e);
            // The one to everyone; those to the joiner alone name one player each.
            if let Some(sink) = self.met_sink.get().filter(|_| to.len() > 1) {
                sink(&to);
            }
        }
    }

    /// Tracks connections; returns `(pid, online)` when the player's presence changed.
    pub fn event(&self, addr: SocketAddr, conn: &Connection, event: Event) -> Option<(u64, bool)> {
        self.event_for(addr, conn.user_pid, event)
    }

    /// [`SecureServer::event`] for transports that track the pid themselves (WebSocket).
    pub fn event_for(&self, addr: SocketAddr, pid: u64, event: Event) -> Option<(u64, bool)> {
        let mut online = self.online.lock().unwrap_or_else(|e| e.into_inner());
        match event {
            Event::Connected => {
                let was_online = online.insert(pid, addr).is_some();
                (!was_online).then_some((pid, true))
            }
            Event::Closed if online.get(&pid) == Some(&addr) => {
                online.remove(&pid);
                drop(online);
                self.stations.lock().unwrap_or_else(|e| e.into_inner()).remove(&pid);
                let gids = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).sessions_of(pid);
                for gid in gids {
                    self.leave_and_notify(gid, pid, notification::kind::PARTICIPANT_DISCONNECTED, "");
                }
                Some((pid, false))
            }
            Event::Closed => None, // an older connection; the player is still on a newer one
        }
    }

    pub fn check(&self) -> ConnectCheck {
        let key = self.secure_key.clone();
        Arc::new(move |payload| check_ticket(&key, payload, now()))
    }

    /// Answers one RMC request from the player on `conn`; `None` when it is not RMC at all.
    pub fn handle(&self, addr: SocketAddr, conn: &Connection, message: &[u8]) -> Option<Vec<u8>> {
        self.handle_for(addr, conn.user_pid, message)
    }

    /// [`SecureServer::handle`] for transports that track the pid themselves (WebSocket).
    pub fn handle_for(&self, addr: SocketAddr, pid: u64, message: &[u8]) -> Option<Vec<u8>> {
        let req = Request::decode(message).ok()?;
        let result = self.dispatch(addr, pid, &req).map_err(|e| e.unwrap_or(code::INVALID_ARGUMENT));
        let (protocol, call_id, method) = (req.protocol, req.call_id, req.method);
        Some(
            match result {
                Ok(body) => Response::Success { protocol, call_id, method, body },
                Err(code) => Response::Error { protocol, call_id, code },
            }
            .encode(),
        )
    }

    fn rules(&self) -> crate::matchmaking::Rules {
        self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).rules
    }

    /// The call's answer; `Err(None)` means the parameters did not parse.
    fn dispatch(&self, addr: SocketAddr, pid: u64, req: &Request) -> std::result::Result<Vec<u8>, Option<u32>> {
        let arenas = self.rules().arenas;
        match req.protocol {
            PROTOCOL => self.call(addr, pid, req.method, &req.params),
            nat::PROTOCOL => self.call_nat(pid, req.method, &req.params),
            crate::datastore::PROTOCOL if arenas => {
                use crate::datastore::{call_record, error, method as d};
                match self.datastore.get() {
                    Some(b) if matches!(req.method, d::GET_META | d::POST_META_BINARY | d::CHANGE_META) => {
                        call_record(b.as_ref(), pid, req.method, &req.params)
                            .map_err(|e| if e == Some(error::NOT_FOUND) { Some(ARENA_DATASTORE_NOT_FOUND) } else { e })
                    }
                    // Super Smash Bros. Ultimate stops with "unstable network connection" when a start-up
                    // call to DataStore or Utility (below) is refused.
                    None if req.method == d::GET_META => Err(Some(ARENA_DATASTORE_NOT_FOUND)),
                    _ => Ok(smash_datastore_answer(req.method)),
                }
            }
            crate::datastore::PROTOCOL => match self.datastore.get() {
                Some(b) => crate::datastore::call(b.as_ref(), pid, req.method, &req.params),
                None => Err(Some(code::NOT_IMPLEMENTED)),
            },
            protocol::MATCHMAKING | protocol::MATCHMAKING_EXT | protocol::MATCHMAKE_EXTENSION => {
                self.call_matchmaking(pid, req.protocol, req.method, &req.params)
            }
            // (settings index) -> Map<u16, value>.
            // shortcut: always an empty map (u32 count 0), so the game keeps its built-in values; fill in once
            // a capture shows which settings it reads.
            crate::ranking::PROTOCOL => {
                let answer = self.ranking.call(pid, req.method, &req.params);
                if answer.is_ok() && req.method == crate::ranking::method::UPLOAD_COMMON_DATA {
                    if let (Some(sink), Some(block)) = (self.mii_name_sink.get(), self.ranking.common_data_of(pid)) {
                        sink(pid, &block);
                    }
                }
                answer
            }
            // The id is the pid, stable across sessions with nothing to store; its password is
            // derived from the server's key so it is the same each time and not guessable.
            utility::PROTOCOL if req.method == utility::ACQUIRE_NEX_UNIQUE_ID => Ok(Writer::new().u64(pid).0.to_vec()),
            utility::PROTOCOL if req.method == utility::ACQUIRE_NEX_UNIQUE_ID_WITH_PASSWORD => {
                let mut w = Writer::new();
                w.structure(0, |w| {
                    w.u64(pid).u64(self.unique_id_password(pid));
                });
                Ok(w.0)
            }
            utility::PROTOCOL if matches!(req.method, utility::GET_INTEGER_SETTINGS | utility::GET_STRING_SETTINGS) => {
                Ok(Writer::new().u32(0).0.to_vec())
            }
            utility::PROTOCOL if arenas => {
                let mut w = Writer::new();
                match req.method {
                    utility::STRUCTURE_9 => w.structure(0, |w| {
                        w.u32(0).u32(0).u32(0);
                    }),
                    utility::STRUCTURE_10 => w.structure(0, |w| {
                        w.bool(false).u32(0);
                    }),
                    _ => w.u32(0),
                };
                Ok(w.0)
            }
            _ => Err(Some(code::NOT_IMPLEMENTED)),
        }
    }

    /// `Err(None)` means the parameters did not parse.
    fn call(&self, addr: SocketAddr, pid: u64, method: u32, params: &[u8]) -> std::result::Result<Vec<u8>, Option<u32>> {
        let mut r = Reader::new(params);
        let parsed = |res: Result<Vec<u8>>| res.map_err(|_| None);
        match method {
            // RegisterEx adds login data after the URLs; nothing in it is needed here.
            method::REGISTER | method::REGISTER_EX => parsed(self.register(addr, pid, &mut r)),
            method::REQUEST_URLS => parsed(self.request_urls(&mut r)),
            method::REQUEST_CONNECTION_DATA => parsed(self.request_connection_data(&mut r)),
            method::UPDATE_URLS => parsed(r.list(|r| r.string()).map(|urls| {
                self.with_station(pid, |s| s.urls = urls);
                Vec::new()
            })),
            method::REPLACE_URL => parsed((|| {
                let (old, new) = (r.string()?, r.string()?);
                self.with_station(pid, |s| {
                    for u in s.urls.iter_mut().filter(|u| same_station(u, &old)) {
                        *u = new.clone();
                    }
                });
                Ok(Vec::new())
            })()),
            method::TEST_CONNECTIVITY | method::SEND_REPORT => Ok(Vec::new()),
            _ => Err(Some(code::NOT_IMPLEMENTED)),
        }
    }

    fn new_session_key() -> Vec<u8> {
        let mut k = vec![0u8; 32];
        getrandom::getrandom(&mut k).expect("OS random source unavailable");
        k
    }

    /// What the server fills in on a session it creates.
    fn stamp(template: &mut MatchmakeSession) {
        template.started_time = crate::kerberos::datetime(now());
        if template.matchmake_param.body == [0; 4] {
            template.matchmake_param.body = crate::matchmaking::created_session_params();
        }
    }

    fn create_session(&self, pid: u64, mut template: MatchmakeSession) -> std::result::Result<MatchmakeSession, u32> {
        Self::stamp(&mut template);
        let s = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).create(pid, template, Self::new_session_key()).cloned()?;
        // Debugging P2P only: the key decrypts every Pia packet of this session, so never in production.
        if std::env::var_os("NEX_LOG_SESSION_KEYS").is_some() {
            let key: String = s.session_key.iter().map(|b| format!("{b:02x}")).collect();
            log_line(&format!("nex: session {} key {key}", s.gathering.id));
        }
        Ok(s)
    }

    /// Joins and, if `pid` was not already in, tells everyone in the session.
    fn join_session(&self, gid: u32, pid: u64, user_pw: &str, system_pw: &str, message: &str) -> std::result::Result<MatchmakeSession, u32> {
        let (s, notice) = {
            let mut mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
            let was_in = mm.get(gid).is_some_and(|e| e.participants.contains(&pid));
            let s = mm.join(gid, pid, user_pw, system_pw)?.clone();
            (s, if was_in { Vec::new() } else { Self::joined_notice(&mm, gid, pid, message) })
        };
        self.tell_joined(notice);
        Ok(s)
    }

    /// Takes `pid` out of every session except `group`, telling those still there.
    fn leave_all_but(&self, group: u32, pid: u64, kind: u32) {
        let old = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).sessions_of(pid);
        for gid in old.into_iter().filter(|&g| g != group) {
            self.leave_and_notify(gid, pid, kind, "");
        }
    }

    /// Joins a matching session (telling its players) or creates one. `group` is the session of
    /// the players brought along (0: none); it is never left before the search. `party` are those
    /// players: their blocks count as the caller's do.
    #[allow(clippy::too_many_arguments)]
    fn auto_session(
        &self,
        pid: u64,
        criteria: &[SearchCriteria],
        targets: &[u32],
        mut template: MatchmakeSession,
        message: &str,
        group: u32,
        party: &[u64],
    ) -> std::result::Result<MatchmakeSession, u32> {
        // Super Smash Bros. Ultimate only, as SmashNet does; other games' searches work without it.
        if self.rules().arenas {
            Self::stamp(&mut template);
        }
        if self.rules().leave_before_search {
            self.leave_all_but(group, pid, notification::kind::PARTICIPANT_DISCONNECTED);
        }
        // Who is online, with the NAT each reported, read before the matchmaker is locked.
        let online: Vec<u64> = self.online.lock().unwrap_or_else(|e| e.into_inner()).keys().copied().collect();
        let seen: HashMap<u64, (u32, u32)> = {
            let stations = self.stations.lock().unwrap_or_else(|e| e.into_inner());
            let nat = |u: &String| Some((url_param(u, "natm")?.parse().ok()?, url_param(u, "natf")?.parse().ok()?));
            online.into_iter().map(|p| (p, stations.get(&p).and_then(|s| s.urls.iter().find_map(nat)).unwrap_or_default())).collect()
        };
        let avoid = self.blocked_with(&[&[pid], party].concat());
        let (s, notice, log) = {
            let mut mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
            let s = mm.auto_matchmake(pid, criteria, targets, template, Self::new_session_key(), &|p| seen.get(&p).copied(), &avoid).cloned();
            // The creator of a new session is told of its own arrival too: Mario Kart 8 Deluxe's
            // Pia waits for it before hosting, and gives up with a communication error without it.
            let notice = s.as_ref().map(|s| Self::joined_notice(&mm, s.gathering.id, pid, message)).unwrap_or_default();
            (s, notice, mm.take_log())
        };
        for line in log {
            log_line(&line);
        }
        let s = s?;
        self.tell_joined(notice);
        Ok(s)
    }

    /// NATTraversal calls. `Err(None)`: bad parameters.
    fn call_nat(&self, pid: u64, method: u32, params: &[u8]) -> std::result::Result<Vec<u8>, Option<u32>> {
        let mut r = Reader::new(params);
        let bad = |_| None;
        let mut w = Writer::new();
        match method {
            // (targets) or (targets, station to probe): ask each target to probe the caller.
            nat::REQUEST_PROBE_INITIATION | nat::REQUEST_PROBE_INITIATION_EXT => {
                let targets = r.list(|r| r.string()).map_err(bad)?;
                let probe = if method == nat::REQUEST_PROBE_INITIATION_EXT {
                    r.string().map_err(bad)?
                } else {
                    self.stations.lock().unwrap_or_else(|e| e.into_inner()).get(&pid).and_then(|s| s.urls.last().cloned()).unwrap_or_default()
                };
                // Passed on as the caller gave it (NintendoClients wiki, Pia overview: NAT traversal).
                let mut req = Writer::new();
                req.string(&probe);
                for target in self.pids_for_urls(&targets) {
                    if target != pid {
                        self.push_request(target, nat::PROTOCOL, nat::INITIATE_PROBE, req.0.clone());
                    }
                }
            }
            // (NAT mapping, NAT filtering, rtt): recorded in the caller's public station URL.
            nat::REPORT_NAT_PROPERTIES => {
                let (mapping, filtering) = (r.u32().map_err(bad)?, r.u32().map_err(bad)?);
                let mut stations = self.stations.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(s) = stations.get_mut(&pid) {
                    for u in s.urls.iter_mut() {
                        *u = set_url_param(&set_url_param(u, "natm", &mapping.to_string()), "natf", &filtering.to_string());
                    }
                }
            }
            nat::REPORT_NAT_TRAVERSAL_RESULT | nat::REPORT_NAT_TRAVERSAL_RESULT_DETAIL => {}
            // -> (relay mode, server time, address, port, address type, game server id):
            // relaying is not offered.
            nat::GET_RELAY_SIGNATURE_KEY => {
                w.i32(0).u64(crate::kerberos::datetime(now())).string("").u16(0).i32(0).u32(0);
            }
            _ => return Err(Some(code::NOT_IMPLEMENTED)),
        }
        Ok(w.0)
    }

    /// Players whose registered station URLs include any of `urls` (or whose PID they name).
    fn pids_for_urls(&self, urls: &[String]) -> Vec<u64> {
        let stations = self.stations.lock().unwrap_or_else(|e| e.into_inner());
        let mut pids: Vec<u64> = stations.iter().filter(|(_, s)| s.urls.iter().any(|u| urls.contains(u))).map(|(p, _)| *p).collect();
        for u in urls {
            if let Some(p) = url_param(u, "PID").and_then(|v| v.parse().ok()) {
                pids.push(p);
            }
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// Sends a server-initiated RMC request to `pid`; false when `pid` is not online.
    fn push_request(&self, pid: u64, protocol: u16, method: u32, params: Vec<u8>) -> bool {
        static CALL_ID: AtomicU32 = AtomicU32::new(1);
        let msg = Request { protocol, call_id: CALL_ID.fetch_add(1, Ordering::Relaxed), method, params }.encode();
        let addr = self.online.lock().unwrap_or_else(|e| e.into_inner()).get(&pid).copied();
        if let Some(addr) = addr {
            self.push(addr, msg);
        }
        addr.is_some()
    }

    /// MessageDelivery `DeliverMessage` to `pid` with `params` (an AnyDataHolder, see
    /// `messaging`); false when `pid` is not online.
    pub fn deliver_message(&self, pid: u64, params: Vec<u8>) -> bool {
        self.push_request(pid, crate::messaging::PROTOCOL, crate::messaging::DELIVER_MESSAGE, params)
    }

    /// Adds the caller's party members to `gid`, tells the session about each, and returns
    /// the session as it is afterwards.
    fn bring_party(&self, gid: u32, leader: u64, party_gid: u32, members: &[u64], message: &str) -> MatchmakeSession {
        let (session, notices) = {
            let mut mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
            let added = if members.is_empty() { Vec::new() } else { mm.add_party(gid, leader, party_gid, members) };
            let notices: Vec<_> = added.iter().flat_map(|&m| Self::joined_notice(&mm, gid, m, message)).collect();
            (mm.get(gid).map(|e| e.session.clone()).unwrap_or_default(), notices)
        };
        self.tell_joined(notices);
        session
    }

    /// MatchMaking, MatchMakingExt and MatchmakeExtension calls. `Err(None)`: bad parameters.
    fn call_matchmaking(&self, pid: u64, protocol: u16, method: u32, params: &[u8]) -> std::result::Result<Vec<u8>, Option<u32>> {
        let mut r = Reader::new(params);
        let mut w = Writer::new();
        let bad = |_| None;
        use crate::matchmaking::method as m;
        let arenas = self.rules().arenas;
        match (protocol, method) {
            (protocol::MATCHMAKE_EXTENSION, m::UPDATE_APPLICATION_BUFFER) => {
                let gid = r.u32().map_err(bad)?;
                let buffer = r.buffer().map_err(bad)?.to_vec();
                if buffer.len() > 0x400 {
                    return Err(None);
                }
                self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).set_application_buffer(gid, pid, buffer).map_err(Some)?;
            }
            (protocol::MATCHMAKE_EXTENSION, m::CLOSE_PARTICIPATION | m::OPEN_PARTICIPATION) => {
                let gid = r.u32().map_err(bad)?;
                self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).set_open(gid, pid, method == m::OPEN_PARTICIPATION).map_err(Some)?;
            }
            // (session, message, participation count) -> (gid, session key)
            (protocol::MATCHMAKE_EXTENSION, m::CREATE_MATCHMAKE_SESSION) => {
                let template = MatchmakeSession::read_holder(&mut r).map_err(bad)?;
                r.string().map_err(bad)?;
                r.u16().map_err(bad)?;
                let s = self.create_session(pid, template).map_err(Some)?;
                w.u32(s.gathering.id).buffer(&s.session_key);
            }
            // (gid, message) -> session key
            (protocol::MATCHMAKE_EXTENSION, m::JOIN_MATCHMAKE_SESSION) => {
                let gid = r.u32().map_err(bad)?;
                let message = r.string().map_err(bad)?;
                w.buffer(&self.join_session(gid, pid, "", "", &message).map_err(Some)?.session_key);
            }
            // (criteria list, session template, message) -> joined or created session
            (protocol::MATCHMAKE_EXTENSION, m::AUTO_MATCHMAKE_WITH_SEARCH_CRITERIA_POSTPONE) => {
                let criteria = r.list(SearchCriteria::read).map_err(bad)?;
                let template = MatchmakeSession::read_holder(&mut r).map_err(bad)?;
                let message = r.string().map_err(bad)?;
                self.auto_session(pid, &criteria, &[], template, &message, 0, &[]).map_err(Some)?.write_holder(&mut w);
            }
            // The NEX 4 variants take one parameter structure and return the session itself.
            // Party members (`additional_participants`) come along with the caller.
            (protocol::MATCHMAKE_EXTENSION, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM) => {
                let p = CreateParam::read(&mut r).map_err(bad)?;
                if arenas {
                    // A player hosts one arena at a time.
                    self.leave_all_but(p.gid_for_participation_check, pid, notification::kind::PARTICIPANT_LEFT);
                }
                let gid = self.create_session(pid, p.session).map_err(Some)?.gathering.id;
                // The creator is told of its own join before the answer (ACNH capture); Pia waits
                // for this and gives up after 10 s without it.
                let notice = Self::joined_notice(&self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()), gid, pid, &p.join_message);
                self.tell_joined(notice);
                self.bring_party(gid, pid, p.gid_for_participation_check, &p.additional_participants, &p.join_message).write(&mut w);
            }
            (protocol::MATCHMAKE_EXTENSION, m::JOIN_MATCHMAKE_SESSION_WITH_PARAM) => {
                let p = JoinParam::read(&mut r).map_err(bad)?;
                // Behavior 1: the caller says it is in the session already.
                if arenas && p.behavior == 1 && !self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).sessions_of(pid).contains(&p.gid) {
                    return Err(Some(crate::matchmaking::code::NOT_PARTICIPATED));
                }
                self.join_session(p.gid, pid, &p.user_password, &p.system_password, &p.join_message).map_err(Some)?;
                self.bring_party(p.gid, pid, p.gid_for_participation_check, &p.additional_participants, &p.join_message).write(&mut w);
            }
            (protocol::MATCHMAKE_EXTENSION, m::AUTO_MATCHMAKE_WITH_PARAM_POSTPONE) => {
                let p = AutoParam::read(&mut r).map_err(bad)?;
                let gid = self.auto_session(pid, &p.criteria, &p.target_gids, p.session, &p.join_message, p.gid_for_participation_check, &p.additional_participants).map_err(Some)?.gathering.id;
                self.bring_party(gid, pid, p.gid_for_participation_check, &p.additional_participants, &p.join_message).write(&mut w);
            }
            // FindMatchmakeSessionByParticipantParam {participants, result option, block list param}
            // -> [{participant as asked, session}] for each session each one is in. ACNH asks by
            // console id and matches the session's owner and host against that id, so a player
            // asked for by console id is named by it there too.
            (protocol::MATCHMAKE_EXTENSION, m::FIND_MATCHMAKE_SESSION_BY_PARTICIPANT) => {
                let ids = r.structure(|r, _| r.list(|r| r.u64())).map_err(bad)?;
                let mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
                let mut found: Vec<(u64, MatchmakeSession)> = Vec::new();
                for &id in ids.iter().take(100) {
                    let pid = self.resolve(id);
                    for g in mm.sessions_of(pid) {
                        if let Some(e) = mm.get(g) {
                            let mut s = e.session.clone();
                            if arenas {
                                if e.from_search {
                                    continue;
                                }
                                s = mm.public_view(g).map_err(Some)?; // arenas can have a password
                            }
                            for who in [&mut s.gathering.owner_pid, &mut s.gathering.host_pid] {
                                if *who == pid {
                                    *who = id;
                                }
                            }
                            found.push((id, s));
                        }
                    }
                }
                w.list(&found, |w, (id, s)| {
                    w.structure(0, |w| {
                        w.u64(*id);
                        s.write(w);
                    });
                });
            }
            // criteria (with its own result range) -> matching sessions, not in holders
            (protocol::MATCHMAKE_EXTENSION, m::BROWSE_MATCHMAKE_SESSION_NO_HOLDER_NO_RESULT_RANGE) => {
                let criteria = SearchCriteria::read(&mut r).map_err(bad)?;
                let (offset, len) = criteria.result_range;
                let mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
                w.list(&mm.browse(pid, &criteria, (offset, if len == 0 { 100 } else { len })), |w, s| s.write(w));
            }
            // (criteria, result range) -> matching sessions
            (protocol::MATCHMAKE_EXTENSION, m::BROWSE_MATCHMAKE_SESSION) => {
                let criteria = SearchCriteria::read(&mut r).map_err(bad)?;
                let range = r.structure(|r, _| Ok((r.u32()?, r.u32()?))).map_err(bad)?;
                let mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
                w.list(&mm.browse(pid, &criteria, range), |w, s| s.write_holder(w));
            }
            // (gid, message) -> left
            (protocol::MATCHMAKING_EXT, m::END_PARTICIPATION) => {
                let gid = r.u32().map_err(bad)?;
                let message = r.string().map_err(bad)?;
                w.bool(self.leave_and_notify(gid, pid, notification::kind::PARTICIPANT_LEFT, &message));
            }
            // gid -> host's station URLs
            // UpdateMatchmakeSessionPart(param): ACNH opens the gates and sets the Dodo code here.
            (protocol::MATCHMAKE_EXTENSION, m::UPDATE_MATCHMAKE_SESSION_PART) => {
                let p = UpdateParam::read(&mut r).map_err(bad)?;
                self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).update_part(pid, &p).map_err(Some)?;
            }
            (protocol::MATCHMAKE_EXTENSION, m::MODIFY_CURRENT_GAME_ATTRIBUTE) => {
                let (gid, index, value) = (r.u32().map_err(bad)?, r.u32().map_err(bad)?, r.u32().map_err(bad)?);
                self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).set_attribute(gid, pid, index, value).map_err(Some)?;
            }
            (protocol::MATCHMAKE_EXTENSION, m::UPDATE_MATCHMAKE_SESSION_ATTRIBUTE) => {
                let (gid, attributes) = (r.u32().map_err(bad)?, r.list(|r| r.u32()).map_err(bad)?);
                self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).set_attributes(gid, pid, attributes).map_err(Some)?;
            }
            (protocol::MATCHMAKE_EXTENSION, m::UPDATE_PROGRESS_SCORE) => {
                let (gid, score) = (r.u32().map_err(bad)?, r.u8().map_err(bad)?);
                self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).set_progress(gid, pid, score).map_err(Some)?;
            }
            (protocol::MATCHMAKE_EXTENSION, m::FIND_MATCHMAKE_SESSION_BY_SINGLE_ID) => {
                let gid = r.u32().map_err(bad)?;
                self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).public_view(gid).map_err(Some)?.write(&mut w);
            }
            (protocol::MATCHMAKE_EXTENSION, m::FIND_MATCHMAKE_SESSION_BY_GATHERING_ID_DETAIL) => {
                let gid = r.u32().map_err(bad)?;
                let mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
                match mm.get(gid) {
                    Some(e) if e.participants.contains(&pid) => e.session.write(&mut w),
                    _ => mm.public_view(gid).map_err(Some)?.write(&mut w),
                }
            }
            // -> [{pid, gid, game mode, first attribute}] for each asked player in a session.
            (protocol::MATCHMAKE_EXTENSION, m::CUSTOM_GET_SIMPLE_PLAYING_SESSION | m::GET_SIMPLE_PLAYING_SESSION) => {
                let pids = r.list(|r| r.u64()).map_err(bad)?;
                let include_self = r.bool().map_err(bad)?;
                let mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
                let mut found = Vec::new();
                for &p in pids.iter().take(100).filter(|&&p| include_self || p != pid) {
                    if let Some(e) = mm.sessions_of(p).into_iter().filter_map(|g| mm.get(g)).next() {
                        let s = &e.session;
                        found.push((p, s.gathering.id, s.game_mode, s.attributes.first().copied().unwrap_or(0)));
                    }
                }
                w.list(&found, |w, &(p, gid, mode, attr)| {
                    w.structure(0, |w| {
                        w.u64(p).u32(gid).u32(mode).u32(attr);
                    });
                });
            }
            (protocol::MATCHMAKE_EXTENSION, m::GET_FAVORITE_COMPETITION) => {
                w.u32(0);
            }
            (protocol::MATCHMAKE_EXTENSION, m::GET_ROOM_CODE) => {
                let gid = r.u32().map_err(bad)?;
                let code = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).room_code(gid, pid).map_err(Some)?;
                w.structure(0, |w| {
                    // shortcut: what the date means is not documented; sent as now.
                    w.string(&code.to_string()).u64(crate::kerberos::datetime(now()));
                });
            }
            (protocol::MATCHMAKE_EXTENSION, m::FIND_ROOM_BY_CODE) => {
                let code = r.structure(|r, _| r.string()).map_err(bad)?;
                let gid = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).room_by_code(&code);
                w.u32(gid.ok_or(Some(crate::matchmaking::code::SESSION_VOID))?);
            }
            // The host asks right after creating; the game shows a blank "ID:" without it.
            (protocol::MATCHMAKE_EXTENSION, m::GET_ARENA_ID) if arenas => {
                let gid = r.u32().map_err(bad)?;
                let id = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).get(gid).map(|e| e.session.codeword.clone());
                let id = id.ok_or(Some(crate::matchmaking::code::SESSION_VOID))?;
                w.structure(0, |w| {
                    // shortcut: the u64's meaning is unknown (a room code has a DateTime there); 0 works.
                    w.string(&id).u64(0);
                });
            }
            (protocol::MATCHMAKE_EXTENSION, m::FIND_BY_ARENA_ID) if arenas => {
                let codeword = r.structure(|r, _| r.string()).map_err(bad)?;
                let found = if codeword.trim().is_empty() {
                    Vec::new() // an empty codeword would match every arena
                } else {
                    self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).browse(pid, &SearchCriteria { codeword, ..Default::default() }, (0, 10))
                };
                w.list(&found, |w, s| s.write(w));
            }
            (protocol::MATCHMAKE_EXTENSION, m::GET_QUEUE_GROUP) if arenas => {
                w.u32(r.u32().ok().filter(|&mode| mode != 0).unwrap_or(2));
            }
            // shortcut: the session URL and the ownership update are acknowledged, not acted on:
            // stations come from Register/ReplaceURL, and owners change through the migration below.
            (protocol::MATCHMAKING, m::UPDATE_SESSION_URL | m::UPDATE_GATHERING_OWNERSHIP) => {
                w.bool(true);
            }
            (protocol::MATCHMAKING, m::MIGRATE_GATHERING_OWNERSHIP) => {
                let gid = r.u32().map_err(bad)?;
                let candidates = r.list(|r| r.u64()).map_err(bad)?;
                let moved = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).migrate_owner(gid, pid, &candidates).map_err(Some)?;
                if let Some((owner, everyone)) = moved {
                    let event = NotificationEvent {
                        source_pid: pid,
                        kind: notification::kind::OWNERSHIP_CHANGED,
                        param1: gid as u64,
                        param2: owner,
                        ..Default::default()
                    };
                    self.notify(&everyone, &event);
                }
            }
            // gid -> true; the owner ends the session (ACNH: closing the gates).
            (protocol::MATCHMAKING, m::UNREGISTER_GATHERING) => {
                let gid = r.u32().map_err(bad)?;
                // Super Smash Bros. Ultimate ends session 0 after a failed create.
                if !(arenas && gid == 0) {
                    self.unregister(gid, pid).map_err(Some)?;
                }
                w.bool(true);
            }
            (protocol::MATCHMAKING, m::UNREGISTER_GATHERINGS) => {
                for gid in r.list(|r| r.u32()).map_err(bad)?.into_iter().take(100) {
                    // One already gone, or not the caller's, does not stop the others.
                    let _ = self.unregister(gid, pid);
                }
                w.bool(true);
            }
            // (type, param1, param2, string): what friends see about this player.
            (protocol::MATCHMAKE_EXTENSION, m::UPDATE_NOTIFICATION_DATA) => {
                let (kind, p1, p2, s) = (r.u32().map_err(bad)?, r.u64().map_err(bad)?, r.u64().map_err(bad)?, r.string().map_err(bad)?);
                let data = NotificationEvent { source_pid: pid, kind, param1: p1, param2: p2, str_param: s, param3: 0 };
                let mut store = self.notification_data.lock().unwrap_or_else(|e| e.into_inner());
                let mine = store.entry(pid).or_default();
                mine.retain(|e| e.kind != kind);
                mine.push(data);
            }
            // list of types -> friends' notification data of those types.
            // shortcut: the friend list lives in the account service, not here, so this answers
            // an empty list (as the live service did in the capture). Fill it from
            // /internal/friends when best-friend status is wanted.
            (protocol::MATCHMAKE_EXTENSION, m::GET_LST_FRIEND_NOTIFICATION_DATA) => {
                r.list(|r| r.u32()).map_err(bad)?;
                w.u32(0);
            }
            (protocol::MATCHMAKING, m::GET_SESSION_URLS) => {
                let gid = r.u32().map_err(bad)?;
                let host = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).get(gid).map(|e| e.session.gathering.host_pid);
                let host = host.ok_or(Some(crate::matchmaking::code::SESSION_VOID))?;
                let urls = self.stations.lock().unwrap_or_else(|e| e.into_inner()).get(&host).map(|s| s.urls.clone()).unwrap_or_default();
                let urls = self.with_udp_port(urls);
                w.list(&urls, |w, u| {
                    w.string(u);
                });
            }
            // (gid, migrate owner too); the older call has the gid only
            (protocol::MATCHMAKING, m::UPDATE_SESSION_HOST | m::UPDATE_SESSION_HOST_V1) => {
                let gid = r.u32().map_err(bad)?;
                let migrate_owner = method == m::UPDATE_SESSION_HOST && r.bool().map_err(bad)?;
                let to = {
                    let mut mm = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner());
                    mm.update_host(gid, pid, migrate_owner).map_err(Some)?;
                    mm.get(gid).map(|e| e.participants.clone()).unwrap_or_default()
                };
                let event = |kind, param2| NotificationEvent { source_pid: pid, kind, param1: gid as u64, param2, ..Default::default() };
                self.notify(&to, &event(notification::kind::HOST_CHANGED, 0));
                if migrate_owner {
                    self.notify(&to, &event(notification::kind::OWNERSHIP_CHANGED, pid));
                }
            }
            _ => return Err(Some(code::NOT_IMPLEMENTED)),
        }
        Ok(w.0)
    }

    /// The owner ends the session; everyone in it is told.
    fn unregister(&self, gid: u32, pid: u64) -> std::result::Result<(), u32> {
        let to = self.matchmaker.lock().unwrap_or_else(|e| e.into_inner()).unregister(gid, pid)?;
        let event = NotificationEvent {
            source_pid: pid,
            kind: notification::kind::GATHERING_UNREGISTERED,
            param1: gid as u64,
            ..Default::default()
        };
        self.notify(&to, &event);
        Ok(())
    }

    fn with_station<R>(&self, pid: u64, f: impl FnOnce(&mut Station) -> R) -> R {
        let mut m = self.stations.lock().unwrap_or_else(|e| e.into_inner());
        f(m.entry(pid).or_insert_with(|| Station { cid: self.next_cid.fetch_add(1, Ordering::Relaxed), urls: Vec::new() }))
    }

    /// Register(local URLs) -> (result, connection id, public URL as the server sees it).
    ///
    /// The public URL is the first local URL with the observed address and port, then `PID`,
    /// `RVCID`, `type=11` and `Pa` (the public address) appended, as in an ACNH capture. That
    /// first URL is only the public one's template: the station keeps the other local URLs (Pia's,
    /// which ReplaceURL later fills in) and the public one. Pia refuses a host whose session URLs
    /// are not 1 or 2 (the ACNH visitor's GetSessionURLs check), so a station has those two.
    /// shortcut: over WebSocket the observed port is the TCP one; Pia corrects it with its own NAT
    /// check and ReplaceURL right after, as the game did in the capture.
    fn register(&self, addr: SocketAddr, pid: u64, r: &mut Reader) -> Result<Vec<u8>> {
        let given = r.list(|r| r.string())?;
        let cid = self.next_cid.fetch_add(1, Ordering::Relaxed);
        let mut public = given.first().cloned().unwrap_or_else(|| "prudp:/".to_string());
        // A dual-stack listener reports IPv4 peers as ::ffff:a.b.c.d; the game only parses a.b.c.d.
        // An IPv6 peer (reaching the server over IPv6, e.g. behind CGNAT) keeps the IPv4 address its
        // game gave: the game cannot read an IPv6 one, and Pia's NAT check and ReplaceURL correct it.
        // shortcut: visitors then get that (often LAN) address; IPv6 visits need a relay or address mapping.
        let ip = match addr.ip().to_canonical() {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(_) => url_param(&public, "address").unwrap_or("0.0.0.0").to_string(),
        };
        // Smash may give a single URL (SmashNet keeps it): without it here ReplaceURL has nothing to fill in.
        let templates = if given.len() == 1 && self.rules().arenas { 0 } else { 1 };
        let mut urls: Vec<String> = given.iter().skip(templates).map(|u| with_station_ids(u, pid, cid)).collect();
        for (k, v) in [("address", ip.clone()), ("port", addr.port().to_string()), ("PID", pid.to_string()), ("RVCID", cid.to_string()), ("type", "11".into()), ("Pa", ip)] {
            public = set_url_param(&public, k, &v);
        }
        urls.push(public.clone());
        self.stations.lock().unwrap_or_else(|e| e.into_inner()).insert(pid, Station { cid, urls });
        let mut w = Writer::new();
        w.u32(code::SUCCESS).u32(cid).string(&public);
        Ok(w.0)
    }

    /// RequestURLs(cid, pid) -> (found, URLs).
    fn request_urls(&self, r: &mut Reader) -> Result<Vec<u8>> {
        let (_cid, pid) = (r.u32()?, r.u64()?);
        let stations = self.stations.lock().unwrap_or_else(|e| e.into_inner());
        let urls = stations.get(&pid).map(|s| s.urls.clone());
        let mut w = Writer::new();
        w.bool(urls.is_some()).list(&urls.unwrap_or_default(), |w, u| {
            w.string(u);
        });
        Ok(w.0)
    }

    /// RequestConnectionData(cid, pid) -> (found, ConnectionData { url, connection id }).
    fn request_connection_data(&self, r: &mut Reader) -> Result<Vec<u8>> {
        let (_cid, pid) = (r.u32()?, r.u64()?);
        let stations = self.stations.lock().unwrap_or_else(|e| e.into_inner());
        let data: Vec<(String, u32)> = stations.get(&pid).map(|s| s.urls.iter().map(|u| (u.clone(), s.cid)).collect()).unwrap_or_default();
        let mut w = Writer::new();
        w.bool(stations.contains_key(&pid)).list(&data, |w, (url, cid)| {
            w.structure(1, |w| {
                w.string(url).u32(*cid);
            });
        });
        Ok(w.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kerberos::SESSION_KEY_LEN;

    const KEY: &[u8] = b"0123456789abcdef";

    fn internal(pid: u64, expires: u64) -> (Vec<u8>, [u8; SESSION_KEY_LEN]) {
        let session_key = [7u8; SESSION_KEY_LEN];
        (InternalTicket { expires, user_pid: pid, session_key }.seal(KEY), session_key)
    }

    fn player(pid: u64) -> Connection {
        let mut c = Connection::server(Arc::new(crate::prudp::Signer::new(b"k")), std::time::Instant::now());
        c.user_pid = pid;
        c
    }

    fn rmc(s: &SecureServer, addr: SocketAddr, conn: &Connection, protocol: u16, method: u32, params: Vec<u8>) -> std::result::Result<Vec<u8>, u32> {
        let req = Request { protocol, call_id: 1, method, params }.encode();
        match Response::decode(&s.handle(addr, conn, &req).unwrap()).unwrap() {
            Response::Success { body, .. } => Ok(body),
            Response::Error { code, .. } => Err(code),
        }
    }

    #[test]
    fn matchmaking_over_rmc() {
        use crate::matchmaking::{code as mm, method as m, tests::session};
        use crate::notification::kind;
        let s = SecureServer::new(KEY.to_vec());
        let mut pushes = s.take_pushes().unwrap();
        assert!(s.take_pushes().is_none());
        // Every queued notification as (to, kind, param1, param2).
        let mut drain = || {
            std::iter::from_fn(|| pushes.try_recv().ok())
                .map(|(to, msg)| {
                    let req = Request::decode(&msg).unwrap();
                    assert_eq!((req.protocol, req.method), (notification::PROTOCOL, notification::PROCESS_NOTIFICATION_EVENT));
                    let e = NotificationEvent::read(&mut Reader::new(&req.params)).unwrap();
                    (to, e.kind, e.param1, e.param2)
                })
                .collect::<Vec<_>>()
        };
        let (a, b): (SocketAddr, SocketAddr) = ("1.1.1.1:1".parse().unwrap(), "2.2.2.2:2".parse().unwrap());
        let (p1, p2) = (player(1), player(2));
        let met = Arc::new(Mutex::new(Vec::new()));
        let seen = met.clone();
        s.set_met_sink(move |pids| seen.lock().unwrap().push(pids.to_vec()));
        s.event(a, &p1, Event::Connected);
        s.event(b, &p2, Event::Connected);
        let mut w = Writer::new();
        w.list(&["prudp:/address=10.0.0.1;port=1", "prudp:/address=10.0.0.1;port=5000"], |w, u| {
            w.string(u);
        });
        rmc(&s, a, &p1, PROTOCOL, method::REGISTER, w.0).unwrap();

        // Player 1 creates a session.
        let mut w = Writer::new();
        session(4, 1, vec![]).write_holder(&mut w);
        w.string("").u16(1);
        let body = rmc(&s, a, &p1, protocol::MATCHMAKE_EXTENSION, m::CREATE_MATCHMAKE_SESSION, w.0).unwrap();
        let mut r = Reader::new(&body);
        let (gid, key) = (r.u32().unwrap(), r.buffer().unwrap().to_vec());
        assert_eq!(key.len(), 32);

        // Player 2 auto-matchmakes into it and gets the same session key.
        let mut w = Writer::new();
        w.list(&[SearchCriteria { game_mode: "1".into(), ..Default::default() }], |w, c| c.write(w));
        session(4, 1, vec![]).write_holder(&mut w);
        w.string("");
        let body = rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::AUTO_MATCHMAKE_WITH_SEARCH_CRITERIA_POSTPONE, w.0).unwrap();
        let joined = MatchmakeSession::read_holder(&mut Reader::new(&body)).unwrap();
        assert_eq!((joined.gathering.id, joined.participation_count, joined.session_key), (gid, 2, key));
        let g = gid as u64;
        assert_eq!(
            drain(),
            [(b, kind::PARTICIPANT_JOINED, g, 1), (a, kind::PARTICIPANT_JOINED, g, 2), (b, kind::PARTICIPANT_JOINED, g, 2)],
            "creating sends nothing; the joiner hears of the player already there, then everyone of the join"
        );
        assert_eq!(*met.lock().unwrap(), [[1, 2]], "told once who is in it");

        // Player 2 asks how to reach the host.
        let mut w = Writer::new();
        w.u32(gid);
        let body = rmc(&s, b, &p2, protocol::MATCHMAKING, m::GET_SESSION_URLS, w.0.clone()).unwrap();
        let urls = Reader::new(&body).list(|r| r.string()).unwrap();
        assert_eq!(urls[0], "prudp:/address=10.0.0.1;port=5000;PID=1;RVCID=1", "the host's local URL, with its ids");
        // Once the NAT check has seen the host's public address, every URL carries the UDP port it saw.
        s.note_udp("1.1.1.1".parse().unwrap(), 61000);
        let body = rmc(&s, b, &p2, protocol::MATCHMAKING, m::GET_SESSION_URLS, w.0.clone()).unwrap();
        let bridged = Reader::new(&body).list(|r| r.string()).unwrap();
        assert_eq!(bridged.len(), urls.len());
        assert!(bridged.iter().all(|u| url_param(u, "port") == Some("61000")), "{bridged:?}");
        assert!(urls.iter().any(|u| url_param(u, "address") == Some("1.1.1.1")), "the public URL is the observed address: {urls:?}");
        assert_eq!(rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::CLOSE_PARTICIPATION, w.0.clone()), Err(mm::PERMISSION_DENIED));

        // Host disconnects: player 2 takes over and can close the session.
        s.event(a, &p1, Event::Closed);
        assert_eq!(drain(), [
            (b, kind::PARTICIPANT_DISCONNECTED, g, 1),
            (b, kind::OWNERSHIP_CHANGED, g, 2),
            (b, kind::HOST_CHANGED, g, 0),
        ]);
        rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::CLOSE_PARTICIPATION, w.0.clone()).unwrap();

        // Last player leaves: the session is gone.
        let mut gid_msg = Writer(w.0.clone());
        gid_msg.string("");
        let body = rmc(&s, b, &p2, protocol::MATCHMAKING_EXT, m::END_PARTICIPATION, gid_msg.0.clone()).unwrap();
        assert!(Reader::new(&body).bool().unwrap());
        assert_eq!(drain(), [], "nobody left to tell");
        let gone = rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::JOIN_MATCHMAKE_SESSION, gid_msg.0);
        assert_eq!(gone, Err(mm::SESSION_VOID));

        assert_eq!(rmc(&s, b, &p2, 999, 1, vec![]), Err(code::NOT_IMPLEMENTED));
        assert_eq!(rmc(&s, b, &p2, utility::PROTOCOL, utility::GET_INTEGER_SETTINGS, vec![1, 0, 0, 0]), Ok(vec![0; 4]));
        assert_eq!(rmc(&s, b, &p2, utility::PROTOCOL, utility::ACQUIRE_NEX_UNIQUE_ID, vec![]), Ok(2u64.to_le_bytes().to_vec()));
        let info = |p: &Connection| rmc(&s, b, p, utility::PROTOCOL, utility::ACQUIRE_NEX_UNIQUE_ID_WITH_PASSWORD, vec![]).unwrap();
        let read = |body: Vec<u8>| Reader::new(&body).structure(|r, _| Ok((r.u64()?, r.u64()?))).unwrap();
        let (id, password) = read(info(&p2));
        assert_eq!((id, read(info(&p2)).1), (2, password), "the same id and password each time");
        assert_ne!(read(info(&p1)).1, password, "another player's password differs");
        assert_eq!(rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::CREATE_MATCHMAKE_SESSION, vec![1, 2]), Err(code::INVALID_ARGUMENT));
    }

    #[test]
    fn met_sink_fires_on_join_methods_only_with_others() {
        use crate::matchmaking::{method as m, tests::session};
        let s = SecureServer::new(KEY.to_vec());
        let met = Arc::new(Mutex::new(Vec::new()));
        let seen = met.clone();
        s.set_met_sink(move |pids| seen.lock().unwrap().push(pids.to_vec()));
        let (a, b, c): (SocketAddr, SocketAddr, SocketAddr) = (
            "1.1.1.1:1".parse().unwrap(),
            "2.2.2.2:2".parse().unwrap(),
            "3.3.3.3:3".parse().unwrap(),
        );
        let (p1, p2, p3) = (player(1), player(2), player(3));
        s.event(a, &p1, Event::Connected);
        s.event(b, &p2, Event::Connected);
        s.event(c, &p3, Event::Connected);

        // Solo creation (CREATE_MATCHMAKE_SESSION) must not trigger met_sink.
        let mut w = Writer::new();
        session(4, 1, vec![]).write_holder(&mut w);
        w.string("").u16(1);
        let body = rmc(&s, a, &p1, protocol::MATCHMAKE_EXTENSION, m::CREATE_MATCHMAKE_SESSION, w.0).unwrap();
        let gid = Reader::new(&body).u32().unwrap();
        assert!(met.lock().unwrap().is_empty());

        // MK8DX friend room join (JOIN_MATCHMAKE_SESSION) triggers met_sink with [1, 2].
        let mut w = Writer::new();
        w.u32(gid).string("");
        rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::JOIN_MATCHMAKE_SESSION, w.0).unwrap();
        assert_eq!(*met.lock().unwrap(), vec![vec![1, 2]]);

        // Solo CREATE_MATCHMAKE_SESSION_WITH_PARAM must not trigger met_sink.
        met.lock().unwrap().clear();
        let mut w = Writer::new();
        CreateParam {
            session: session(4, 1, vec![]),
            additional_participants: vec![],
            gid_for_participation_check: 0,
            option: 0,
            join_message: String::new(),
            participation_count: 1,
        }
        .write(&mut w);
        let body = rmc(&s, a, &p1, protocol::MATCHMAKE_EXTENSION, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM, w.0).unwrap();
        let gid2 = MatchmakeSession::read(&mut Reader::new(&body)).unwrap().gathering.id;
        assert!(met.lock().unwrap().is_empty());

        // ACNH/SSBU join (JOIN_MATCHMAKE_SESSION_WITH_PARAM) triggers met_sink with [1, 3].
        let mut w = Writer::new();
        JoinParam {
            gid: gid2,
            additional_participants: vec![],
            gid_for_participation_check: 0,
            option: 0,
            behavior: 0,
            user_password: String::new(),
            system_password: String::new(),
            join_message: String::new(),
            participation_count: 1,
            extra_participants: 0,
            block_list_flags: 0,
        }
        .write(&mut w);
        rmc(&s, c, &p3, protocol::MATCHMAKE_EXTENSION, m::JOIN_MATCHMAKE_SESSION_WITH_PARAM, w.0).unwrap();
        assert_eq!(*met.lock().unwrap(), vec![vec![1, 3]]);
    }

    #[test]
    fn dodo_code_search_over_rmc() {
        use crate::matchmaking::{method as m, tests::session};
        let s = SecureServer::new(KEY.to_vec());
        let (a, b): (SocketAddr, SocketAddr) = ("1.1.1.1:1".parse().unwrap(), "2.2.2.2:2".parse().unwrap());
        let (p1, p2) = (player(1), player(2));
        s.event(a, &p1, Event::Connected);
        s.event(b, &p2, Event::Connected);

        // 1 opens the gates with Dodo code 86QF1.
        let mut w = Writer::new();
        CreateParam { session: session(8, 2, vec![]), ..Default::default() }.write(&mut w);
        let body = rmc(&s, a, &p1, protocol::MATCHMAKE_EXTENSION, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM, w.0).unwrap();
        let gid = MatchmakeSession::read(&mut Reader::new(&body)).unwrap().gathering.id;
        let mut w = Writer::new();
        UpdateParam { gid, modification_flags: 0x4002, open_participation: true, codeword: "86QF1".into(), ..Default::default() }.write(&mut w);
        rmc(&s, a, &p1, protocol::MATCHMAKE_EXTENSION, m::UPDATE_MATCHMAKE_SESSION_PART, w.0).unwrap();

        // 2 searches the code: a plain list (no holders) with that session; a wrong code finds nothing.
        let search = |code: &str| {
            let mut w = Writer::new();
            SearchCriteria { codeword: code.into(), ..Default::default() }.write(&mut w);
            let body = rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::BROWSE_MATCHMAKE_SESSION_NO_HOLDER_NO_RESULT_RANGE, w.0).unwrap();
            Reader::new(&body).list(MatchmakeSession::read).unwrap().into_iter().map(|x| x.gathering.id).collect::<Vec<_>>()
        };
        assert_eq!(search("86QF1"), [gid]);
        assert!(search("XXXXX").is_empty());

        // The host rewrites the application buffer (ACNH does when a visitor joins); others may not.
        let update = |addr, p: &Connection| {
            let mut w = Writer::new();
            w.u32(gid).buffer(&[7u8; 272]);
            rmc(&s, addr, p, protocol::MATCHMAKE_EXTENSION, m::UPDATE_APPLICATION_BUFFER, w.0)
        };
        assert_eq!(update(b, &p2), Err(crate::matchmaking::code::PERMISSION_DENIED));
        update(a, &p1).unwrap();
        let mut w = Writer::new();
        SearchCriteria { codeword: "86QF1".into(), ..Default::default() }.write(&mut w);
        let body = rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::BROWSE_MATCHMAKE_SESSION_NO_HOLDER_NO_RESULT_RANGE, w.0).unwrap();
        assert_eq!(Reader::new(&body).list(MatchmakeSession::read).unwrap()[0].application_buffer, vec![7u8; 272]);

        // "Search for a friend": the friend named by console id, as ACNH sends it (capture of the
        // parameters: the id list, result option 1, block list param with option 3).
        s.set_alias(0xf71d_55d3_bee3_35ee, 1);
        let find = |id: u64| {
            let mut w = Writer::new();
            w.structure(0, |w| {
                w.list(&[id], |w, i| {
                    w.u64(*i);
                });
                w.u32(1);
                w.structure(0, |w| {
                    w.u32(3);
                });
            });
            let body = rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::FIND_MATCHMAKE_SESSION_BY_PARTICIPANT, w.0).unwrap();
            Reader::new(&body)
                .list(|r| r.structure(|r, _| Ok((r.u64()?, MatchmakeSession::read(r)?))))
                .unwrap()
                .into_iter()
                .map(|(id, s)| (id, s.gathering.id, s.gathering.owner_pid))
                .collect::<Vec<_>>()
        };
        // Asked by console id, the session's owner (player 1) is named by that id too.
        assert_eq!(find(0xf71d_55d3_bee3_35ee), [(0xf71d_55d3_bee3_35ee, gid, 0xf71d_55d3_bee3_35ee)]);
        assert_eq!(find(1), [(1, gid, 1)], "a plain pid works too");
        assert!(find(0x1234).is_empty());
    }

    #[test]
    fn mario_kart_lobby_methods() {
        use crate::matchmaking::{CreateParam, JoinParam, code as mm, method as m, tests::session};
        use crate::notification::kind;
        let s = SecureServer::new(KEY.to_vec());
        let mut pushes = s.take_pushes().unwrap();
        let (a, b): (SocketAddr, SocketAddr) = ("1.1.1.1:1".parse().unwrap(), "2.2.2.2:2".parse().unwrap());
        let (p1, p2) = (player(1), player(2));
        s.event(a, &p1, Event::Connected);
        s.event(b, &p2, Event::Connected);
        let ext = |addr, p: &Connection, method, w: Writer| rmc(&s, addr, p, protocol::MATCHMAKE_EXTENSION, method, w.0);

        let mut room = session(4, 1, vec![]);
        room.user_password_enabled = true;
        room.user_password = "1234".into();
        let mut w = Writer::new();
        CreateParam { session: room, ..Default::default() }.write(&mut w);
        let gid = MatchmakeSession::read(&mut Reader::new(&ext(a, &p1, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM, w).unwrap())).unwrap().gathering.id;
        let mut w = Writer::new();
        JoinParam { gid, user_password: "1234".into(), ..Default::default() }.write(&mut w);
        ext(b, &p2, m::JOIN_MATCHMAKE_SESSION_WITH_PARAM, w).unwrap();

        // The owner sets an attribute; a guest may not.
        let attr = |v: u32| {
            let mut w = Writer::new();
            w.u32(gid).u32(2).u32(v);
            w
        };
        assert_eq!(ext(a, &p1, m::MODIFY_CURRENT_GAME_ATTRIBUTE, attr(7)), Ok(vec![]));
        assert_eq!(ext(b, &p2, m::MODIFY_CURRENT_GAME_ATTRIBUTE, attr(8)), Err(mm::PERMISSION_DENIED));
        let mut w = Writer::new();
        w.u32(gid).u8(50);
        assert_eq!(ext(b, &p2, m::UPDATE_PROGRESS_SCORE, w), Ok(vec![]));

        // Looked up by id, without its key or password.
        let mut w = Writer::new();
        w.u32(gid);
        let found = MatchmakeSession::read(&mut Reader::new(&ext(b, &p2, m::FIND_MATCHMAKE_SESSION_BY_SINGLE_ID, w).unwrap())).unwrap();
        assert_eq!((found.attributes[2], found.progress_score, found.session_key.len(), found.user_password.as_str()), (7, 50, 0, ""));

        // Where players 1, 2 and 9 play, asked by 2 without itself.
        let mut w = Writer::new();
        w.list(&[1u64, 2, 9], |w, p| {
            w.u64(*p);
        });
        w.bool(false);
        let body = ext(b, &p2, m::CUSTOM_GET_SIMPLE_PLAYING_SESSION, w).unwrap();
        let mut r = Reader::new(&body);
        let got = r.list(|r| r.structure(|r, _| Ok((r.u64()?, r.u32()?, r.u32()?, r.u32()?)))).unwrap();
        assert_eq!(got, [(1, gid, found.game_mode, found.attributes[0])]);

        // Ownership moves to the first candidate taking part; everyone is told.
        while pushes.try_recv().is_ok() {}
        let mut w = Writer::new();
        w.u32(gid).list(&[9u64, 2], |w, p| {
            w.u64(*p);
        });
        w.bool(true);
        assert_eq!(rmc(&s, a, &p1, protocol::MATCHMAKING, m::MIGRATE_GATHERING_OWNERSHIP, w.0), Ok(vec![]));
        assert_eq!(s.matchmaker.lock().unwrap().get(gid).unwrap().session.gathering.owner_pid, 2);
        let told: Vec<_> = std::iter::from_fn(|| pushes.try_recv().ok())
            .map(|(to, msg)| (to, NotificationEvent::read(&mut Reader::new(&Request::decode(&msg).unwrap().params)).unwrap().kind))
            .collect();
        assert_eq!(told, [(a, kind::OWNERSHIP_CHANGED), (b, kind::OWNERSHIP_CHANGED)]);

        let mut w = Writer::new();
        w.u32(gid).string("prudp:/address=1.1.1.1;port=5");
        assert_eq!(rmc(&s, a, &p1, protocol::MATCHMAKING, m::UPDATE_SESSION_URL, w.0), Ok(vec![1]));
        assert_eq!(ext(a, &p1, m::GET_FAVORITE_COMPETITION, Writer::new()), Ok(vec![0; 4]));

        // Room ID: a member asks for the code; anyone turns it back into the gid.
        let mut w = Writer::new();
        w.u32(gid);
        let body = ext(b, &p2, m::GET_ROOM_CODE, w).unwrap();
        let code = Reader::new(&body).structure(|r, _| r.string()).unwrap();
        let mut w = Writer::new();
        w.structure(0, |w| {
            w.string(&format!(" {code}")).u64(0);
        });
        assert_eq!(ext(b, &p2, m::FIND_ROOM_BY_CODE, w).unwrap(), gid.to_le_bytes());
        let mut w = Writer::new();
        w.structure(0, |w| {
            w.string("ABCDE").u64(0);
        });
        assert_eq!(ext(b, &p2, m::FIND_ROOM_BY_CODE, w), Err(crate::matchmaking::code::SESSION_VOID));
    }

    #[test]
    fn with_param_methods_over_rmc() {
        use crate::matchmaking::{AutoParam, CreateParam, JoinParam, code as mm, method as m, tests::session};
        use crate::notification::kind;
        let s = SecureServer::new(KEY.to_vec());
        let mut pushes = s.take_pushes().unwrap();
        let (a, b, c): (SocketAddr, SocketAddr, SocketAddr) = ("1.1.1.1:1".parse().unwrap(), "2.2.2.2:2".parse().unwrap(), "3.3.3.3:3".parse().unwrap());
        let (p1, p2, p3) = (player(1), player(2), player(3));
        for (addr, p) in [(a, &p1), (b, &p2), (c, &p3)] {
            s.event(addr, p, Event::Connected);
        }
        let call = |addr, p: &Connection, method, write: &dyn Fn(&mut Writer)| {
            let mut w = Writer::new();
            write(&mut w);
            rmc(&s, addr, p, protocol::MATCHMAKE_EXTENSION, method, w.0).map(|body| MatchmakeSession::read(&mut Reader::new(&body)).unwrap())
        };

        // Player 1 creates a password-protected room.
        let mut room = session(4, 1, vec![]);
        room.user_password_enabled = true;
        room.user_password = "1234".into();
        let created = call(a, &p1, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM, &|w| CreateParam { session: room.clone(), ..Default::default() }.write(w)).unwrap();
        let gid = created.gathering.id;
        assert_eq!((created.gathering.owner_pid, created.participation_count, created.session_key.len()), (1, 1, 32));

        // Player 2 needs the right password.
        let join = |pw: &str| JoinParam { gid, user_password: pw.into(), join_message: "hello".into(), ..Default::default() };
        assert_eq!(call(b, &p2, m::JOIN_MATCHMAKE_SESSION_WITH_PARAM, &|w| join("0000").write(w)), Err(mm::PASSWORD_MISMATCH));
        let joined = call(b, &p2, m::JOIN_MATCHMAKE_SESSION_WITH_PARAM, &|w| join("1234").write(w)).unwrap();
        assert_eq!((joined.gathering.id, joined.participation_count), (gid, 2));
        let told: Vec<_> = std::iter::from_fn(|| pushes.try_recv().ok())
            .map(|(to, msg)| (to, NotificationEvent::read(&mut Reader::new(&Request::decode(&msg).unwrap().params)).unwrap().kind))
            .collect();
        assert_eq!(
            told,
            [(a, kind::PARTICIPANT_JOINED), (b, kind::PARTICIPANT_JOINED), (a, kind::PARTICIPANT_JOINED), (b, kind::PARTICIPANT_JOINED)],
            "the creator told of its own join; the joiner of the creator; both of the join"
        );

        // Player 3 auto-matchmakes targeting that room: passwords block auto-join, so a new room.
        let auto = AutoParam {
            session: session(4, 1, vec![]),
            criteria: vec![SearchCriteria { game_mode: "1".into(), ..Default::default() }],
            target_gids: vec![gid],
            ..Default::default()
        };
        let got = call(c, &p3, m::AUTO_MATCHMAKE_WITH_PARAM_POSTPONE, &|w| auto.write(w)).unwrap();
        assert_ne!(got.gathering.id, gid);
        assert_eq!(got.gathering.owner_pid, 3);
        let (to, msg) = pushes.try_recv().unwrap();
        let e = NotificationEvent::read(&mut Reader::new(&Request::decode(&msg).unwrap().params)).unwrap();
        assert_eq!((to, e.kind, e.param2), (c, kind::PARTICIPANT_JOINED, 3), "the creator is told of its own join");
        assert!(pushes.try_recv().is_err(), "and nobody else");

        // Its owner closes it as the race starts; someone outside it cannot reopen it.
        let gid3 = got.gathering.id.to_le_bytes().to_vec();
        assert_eq!(rmc(&s, c, &p3, protocol::MATCHMAKE_EXTENSION, m::CLOSE_PARTICIPATION, gid3.clone()), Ok(vec![]));
        assert!(!s.matchmaker.lock().unwrap().get(got.gathering.id).unwrap().session.open_participation);
        assert_eq!(rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::OPEN_PARTICIPATION, gid3), Err(mm::PERMISSION_DENIED));
    }

    #[test]
    fn mk8_search_leaves_old_rooms_but_not_the_group() {
        use crate::matchmaking::{AutoParam, CreateParam, Rules, method as m, tests::session};
        let s = SecureServer::new(KEY.to_vec());
        s.set_matchmaking_rules(Rules { leave_before_search: true, ..Default::default() });
        let (a, b): (SocketAddr, SocketAddr) = ("1.1.1.1:1".parse().unwrap(), "2.2.2.2:2".parse().unwrap());
        let (p1, p2) = (player(1), player(2));
        s.event(a, &p1, Event::Connected);
        s.event(b, &p2, Event::Connected);
        let call = |addr, p: &Connection, method, write: &dyn Fn(&mut Writer)| {
            let mut w = Writer::new();
            write(&mut w);
            MatchmakeSession::read(&mut Reader::new(&rmc(&s, addr, p, protocol::MATCHMAKE_EXTENSION, method, w.0).unwrap())).unwrap()
        };
        let group = call(a, &p1, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM, &|w| CreateParam { session: session(4, 9, vec![]), ..Default::default() }.write(w)).gathering.id;
        let auto = |group, mode: u32| AutoParam {
            session: session(12, mode, vec![]),
            criteria: vec![SearchCriteria { game_mode: mode.to_string(), ..Default::default() }],
            gid_for_participation_check: group,
            ..Default::default()
        };
        let old = call(a, &p1, m::AUTO_MATCHMAKE_WITH_PARAM_POSTPONE, &|w| auto(group, 1).write(w)).gathering.id;
        let room = call(b, &p2, m::AUTO_MATCHMAKE_WITH_PARAM_POSTPONE, &|w| auto(0, 1).write(w)).gathering.id;
        assert_eq!(room, old, "player 2 joins player 1's room");
        // Player 1 searches again (another mode) without leaving: out of the old room, still in the group.
        call(a, &p1, m::AUTO_MATCHMAKE_WITH_PARAM_POSTPONE, &|w| auto(group, 2).write(w));
        let mm = s.matchmaker.lock().unwrap();
        assert_eq!(mm.get(old).unwrap().participants, [2], "no ghost of player 1");
        assert!(mm.get(group).unwrap().participants.contains(&1), "the group stays");
    }

    #[test]
    fn party_and_browse_over_rmc() {
        use crate::matchmaking::{CreateParam, JoinParam, method as m, tests::session};
        let s = SecureServer::new(KEY.to_vec());
        let mut pushes = s.take_pushes().unwrap();
        let (a, b): (SocketAddr, SocketAddr) = ("1.1.1.1:1".parse().unwrap(), "2.2.2.2:2".parse().unwrap());
        let (p1, p2) = (player(1), player(2));
        s.event(a, &p1, Event::Connected);
        s.event(b, &p2, Event::Connected);
        let call = |addr, p: &Connection, method, write: &dyn Fn(&mut Writer)| {
            let mut w = Writer::new();
            write(&mut w);
            rmc(&s, addr, p, protocol::MATCHMAKE_EXTENSION, method, w.0).unwrap()
        };
        let read = |body: Vec<u8>| MatchmakeSession::read(&mut Reader::new(&body)).unwrap();

        // 1 and 2 form a party, then 1 creates a race and brings 2 along.
        let party = read(call(a, &p1, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM, &|w| CreateParam { session: session(2, 9, vec![]), ..Default::default() }.write(w))).gathering.id;
        call(b, &p2, m::JOIN_MATCHMAKE_SESSION_WITH_PARAM, &|w| JoinParam { gid: party, ..Default::default() }.write(w));
        while pushes.try_recv().is_ok() {}
        let race = read(call(a, &p1, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM, &|w| {
            CreateParam { session: session(8, 1, vec![]), additional_participants: vec![2], gid_for_participation_check: party, ..Default::default() }.write(w)
        }));
        assert_eq!(race.participation_count, 2, "party member joined with the leader");
        let told: Vec<_> = std::iter::from_fn(|| pushes.try_recv().ok()).map(|(to, _)| to).collect();
        assert_eq!(told, [a, b, a, b], "the leader's own join, 2 told of the leader, then 2's join to both");

        // Browsing finds the race but not the party (other game mode).
        let mut w = Writer::new();
        SearchCriteria { game_mode: "1".into(), ..Default::default() }.write(&mut w);
        w.structure(0, |w| {
            w.u32(0).u32(10);
        });
        let body = rmc(&s, b, &p2, protocol::MATCHMAKE_EXTENSION, m::BROWSE_MATCHMAKE_SESSION, w.0).unwrap();
        let found = Reader::new(&body).list(MatchmakeSession::read_holder).unwrap();
        assert_eq!(found.iter().map(|s| s.gathering.id).collect::<Vec<_>>(), [race.gathering.id]);
    }

    #[test]
    fn station_url_params() {
        // ReplaceURL's old URL as ACNH sends it: the local one with PID and RVCID, reordered.
        let local = "prudp:/address=192.168.4.165;port=2;Pl=3;Tpt=2;natf=0;natm=0;pmp=0;sid=30;upnp=0";
        let old = "prudp:/address=192.168.4.165;port=2;PID=7;Pl=3;RVCID=1671;Tpt=2;natf=0;natm=0;pmp=0;sid=30;upnp=0";
        assert!(same_station(local, old));
        assert_eq!(with_station_ids(local, 7, 1671), old);
        assert!(!same_station(local, "prudp:/address=192.168.4.165;port=1;Pl=3"));
        let u = "prudp:/address=1.2.3.4;port=5;natf=0;natm=0;PID=7";
        assert_eq!(url_param(u, "pid"), Some("7"));
        assert_eq!(url_param(u, "missing"), None);
        assert_eq!(set_url_param(u, "natm", "2"), "prudp:/address=1.2.3.4;port=5;natf=0;natm=2;PID=7");
        assert_eq!(set_url_param("prudp:/address=x", "sid", "15"), "prudp:/address=x;sid=15");
    }

    #[test]
    fn register_keeps_ipv4_for_ipv6_and_unwraps_mapped_peers() {
        let s = SecureServer::new(KEY.to_vec());
        for (peer, want) in [("[::ffff:1.2.3.4]:9", "address=1.2.3.4;"), ("[2001:db8::1]:9", "address=10.0.0.1;")] {
            let addr: SocketAddr = peer.parse().unwrap();
            let p = player(1);
            s.event(addr, &p, Event::Connected);
            let mut w = Writer::new();
            w.list(&["prudp:/address=10.0.0.1;port=1;PID=1", "prudp:/address=10.0.0.1;port=2;PID=1"], |w, u| {
                w.string(u);
            });
            let body = rmc(&s, addr, &p, PROTOCOL, method::REGISTER, w.0).unwrap();
            let mut r = Reader::new(&body);
            r.u32().unwrap();
            r.u32().unwrap();
            let public = r.string().unwrap();
            assert!(public.contains(want) && !public.contains("::"), "{public}");
        }
    }

    #[test]
    fn nat_traversal_over_rmc() {
        let s = SecureServer::new(KEY.to_vec());
        let mut pushes = s.take_pushes().unwrap();
        let (a, b): (SocketAddr, SocketAddr) = ("1.1.1.1:1".parse().unwrap(), "2.2.2.2:2".parse().unwrap());
        let (p1, p2) = (player(1), player(2));
        for (addr, p) in [(a, &p1), (b, &p2)] {
            s.event(addr, p, Event::Connected);
            let mut w = Writer::new();
            let local = |port| format!("prudp:/address=10.0.0.{};port={port};PID={}", p.user_pid, p.user_pid);
            w.list(&[local(1), local(5000)], |w, u| {
                w.string(u);
            });
            rmc(&s, addr, p, PROTOCOL, method::REGISTER, w.0).unwrap();
        }

        // Player 1 reports its NAT type: its public URL now carries it.
        let mut w = Writer::new();
        w.u32(1).u32(2).u32(30);
        rmc(&s, a, &p1, nat::PROTOCOL, nat::REPORT_NAT_PROPERTIES, w.0).unwrap();
        let mut w = Writer::new();
        w.u32(0).u64(1);
        let body = rmc(&s, b, &p2, PROTOCOL, method::REQUEST_URLS, w.0).unwrap();
        let mut r = Reader::new(&body);
        r.bool().unwrap();
        let urls = r.list(|r| r.string()).unwrap();
        assert!(urls[1].contains("natm=1") && urls[1].contains("natf=2"), "{}", urls[1]);
        // Public URL: the local one with the observed address, then PID, RVCID, type and Pa.
        assert!(urls[1].starts_with("prudp:/address=1.1.1.1;port=1;PID=1;RVCID="), "{}", urls[1]);
        assert!(urls[1].contains(";type=11;Pa=1.1.1.1"), "{}", urls[1]);

        // Player 2 asks player 1 (named by its URL) to probe it.
        let mut w = Writer::new();
        w.list(&["prudp:/address=10.0.0.1;port=5000;PID=1"], |w, u| {
            w.string(u);
        });
        w.string("prudp:/address=2.2.2.2;port=2");
        rmc(&s, b, &p2, nat::PROTOCOL, nat::REQUEST_PROBE_INITIATION_EXT, w.0).unwrap();
        let (to, msg) = pushes.try_recv().unwrap();
        let req = Request::decode(&msg).unwrap();
        assert_eq!((to, req.protocol, req.method), (a, nat::PROTOCOL, nat::INITIATE_PROBE));
        assert_eq!(Reader::new(&req.params).string().unwrap(), "prudp:/address=2.2.2.2;port=2", "the station to probe, unchanged");

        let body = rmc(&s, b, &p2, nat::PROTOCOL, nat::GET_RELAY_SIGNATURE_KEY, vec![]).unwrap();
        assert_eq!(Reader::new(&body).i32().unwrap(), 0, "relay not offered");
    }

    #[test]
    fn presence_follows_the_newest_connection() {
        let s = SecureServer::new(KEY.to_vec());
        let mut conn = Connection::server(Arc::new(crate::prudp::Signer::new(b"k")), std::time::Instant::now());
        conn.user_pid = 42;
        let (a, b): (SocketAddr, SocketAddr) = ("1.1.1.1:1".parse().unwrap(), "2.2.2.2:2".parse().unwrap());
        s.stations.lock().unwrap().insert(42, Station { cid: 1, urls: vec![] });

        assert_eq!(s.event(a, &conn, Event::Connected), Some((42, true)));
        assert_eq!(s.event(b, &conn, Event::Connected), None, "reconnect: already online");
        assert_eq!(s.event(a, &conn, Event::Closed), None, "old connection closing must not log out");
        assert!(s.stations.lock().unwrap().contains_key(&42));
        assert_eq!(s.event(b, &conn, Event::Closed), Some((42, false)));
        assert!(!s.stations.lock().unwrap().contains_key(&42), "station removed on logout");
    }

    #[test]
    fn ticket_check() {
        let (ticket, sk) = internal(42, 100);
        let a = check_ticket(KEY, &ticket_payload(&ticket, &sk, 42, 1, 0x1234), 50).unwrap();
        assert_eq!((a.user_pid, a.session_key.as_slice()), (42, &sk[..]));
        assert_eq!(a.reply, [4, 0, 0, 0, 0x35, 0x12, 0, 0]);

        assert!(check_ticket(KEY, &ticket_payload(&ticket, &sk, 43, 1, 0), 50).is_none(), "pid must match ticket");
        assert!(check_ticket(KEY, &ticket_payload(&ticket, &sk, 42, 1, 0), 101).is_none(), "expired");
        assert!(check_ticket(KEY, &ticket_payload(&ticket, &[1; 32], 42, 1, 0), 50).is_none(), "wrong session key");
        assert!(check_ticket(b"another-key-0000", &ticket_payload(&ticket, &sk, 42, 1, 0), 50).is_none());
        assert!(check_ticket(KEY, b"junk", 50).is_none());
    }

    /// Super Smash Bros. Ultimate: Battle Arenas, Quickplay and the calls only it gets answered.
    mod arenas {
        use super::*;
        use crate::datastore;
        use crate::matchmaking::{Rules, code as mm, method as m, tests::session, update_flag};

        const EXT: u16 = protocol::MATCHMAKE_EXTENSION;

        fn addr_of(pid: u64) -> SocketAddr {
            format!("10.0.0.{pid}:1").parse().unwrap()
        }

        /// Players 1 to 4 online.
        fn server(rules: Rules) -> SecureServer {
            let s = SecureServer::new(KEY.to_vec());
            s.set_matchmaking_rules(rules);
            for pid in 1..=4 {
                s.event_for(addr_of(pid), pid, Event::Connected);
            }
            s
        }

        /// Super Smash Bros. Ultimate's.
        fn smash() -> SecureServer {
            server(Rules { by_game_mode: true, leave_before_search: true, arenas: true, ..Default::default() })
        }

        fn call(s: &SecureServer, pid: u64, protocol: u16, method: u32, write: impl FnOnce(&mut Writer)) -> std::result::Result<Vec<u8>, u32> {
            let mut w = Writer::new();
            write(&mut w);
            rmc(s, addr_of(pid), &player(pid), protocol, method, w.0)
        }

        fn one(body: Vec<u8>) -> MatchmakeSession {
            MatchmakeSession::read(&mut Reader::new(&body)).unwrap()
        }

        fn many(body: Vec<u8>) -> Vec<MatchmakeSession> {
            let mut r = Reader::new(&body);
            let found = r.list(MatchmakeSession::read).unwrap();
            assert!(r.remaining().is_empty());
            found
        }

        #[test]
        fn searches_keep_blocked_players_apart() {
            let by_mode = Rules { by_game_mode: true, ..Default::default() };
            for rules in [Rules::default(), by_mode, Rules { arenas: true, leave_before_search: true, ..by_mode }] {
                let search = |s: &SecureServer, pid: u64, gid_for_participation_check: u32, party: &[u64]| {
                    let p = AutoParam {
                        session: session(4, 7, vec![]),
                        criteria: vec![SearchCriteria::default()],
                        additional_participants: party.to_vec(),
                        gid_for_participation_check,
                        ..Default::default()
                    };
                    one(call(s, pid, EXT, m::AUTO_MATCHMAKE_WITH_PARAM_POSTPONE, |w| p.write(w)).unwrap()).gathering.id
                };
                // Whoever of the two blocks the other, the second to search gets a room of their own.
                for pair in [(1, 2), (2, 1)] {
                    let s = server(rules);
                    s.set_blocks(vec![pair]);
                    let room = search(&s, 1, 0, &[]);
                    assert_ne!(search(&s, 2, 0, &[]), room, "{pair:?} {rules:?}");
                    assert_eq!(search(&s, 3, 0, &[]), room, "no block: the oldest room");
                    // A session the player names is theirs to join.
                    call(&s, 2, EXT, m::JOIN_MATCHMAKE_SESSION_WITH_PARAM, |w| JoinParam { gid: room, ..Default::default() }.write(w)).unwrap();
                }
                // Unblocked again.
                let s = server(rules);
                s.set_blocks(vec![(1, 2)]);
                s.set_blocks(vec![]);
                let room = search(&s, 1, 0, &[]);
                assert_eq!(search(&s, 2, 0, &[]), room, "{rules:?}");
                // A player brought along counts as the one who searches.
                let s = server(rules);
                s.set_blocks(vec![(1, 4)]);
                let room = search(&s, 1, 0, &[]);
                let locked = MatchmakeSession { open_participation: false, ..session(4, 9, vec![]) };
                let group = one(call(&s, 3, EXT, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM, |w| CreateParam { session: locked, ..Default::default() }.write(w)).unwrap()).gathering.id;
                s.matchmaker.lock().unwrap().set_open(group, 3, true).unwrap();
                call(&s, 4, EXT, m::JOIN_MATCHMAKE_SESSION, |w| { w.u32(group).string(""); }).unwrap();
                s.matchmaker.lock().unwrap().set_open(group, 3, false).unwrap();
                assert_ne!(search(&s, 3, group, &[4]), room, "{rules:?}");
            }
        }

        fn create(s: &SecureServer, pid: u64, password: &str) -> MatchmakeSession {
            let session = MatchmakeSession { user_password: password.into(), ..session(4, 7, vec![]) };
            one(call(s, pid, EXT, m::CREATE_MATCHMAKE_SESSION_WITH_PARAM, |w| CreateParam { session, ..Default::default() }.write(w)).unwrap())
        }

        fn quickplay(s: &SecureServer, pid: u64, mode: u32) -> MatchmakeSession {
            one(call(s, pid, EXT, m::AUTO_MATCHMAKE_WITH_PARAM_POSTPONE, |w| AutoParam { session: session(4, mode, vec![]), ..Default::default() }.write(w)).unwrap())
        }

        fn by_id(s: &SecureServer, pid: u64, id: &str) -> Vec<MatchmakeSession> {
            many(call(s, pid, EXT, m::FIND_BY_ARENA_ID, |w| {
                w.structure(0, |w| {
                    w.string(id).u64(0);
                });
            })
            .unwrap())
        }

        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        }

        /// "Browse public arenas" criteria as the game sends them (SmashNet's log).
        const BROWSE: &str = "00500000000600000002003000010000020033000100000200310002003100020037000100000100000200310001010100000000010000040000000000000000010000000001000000080000000000000032000000";

        #[test]
        fn arena_ids_browse_and_passwords() {
            let s = smash();
            let open = create(&s, 1, "");
            let locked = create(&s, 2, "1234");
            assert_eq!((open.codeword.len(), locked.user_password_enabled), (5, true), "the password alone locks it");

            let raw = unhex(BROWSE);
            let c = SearchCriteria::read(&mut Reader::new(&raw)).unwrap();
            assert_eq!((c.game_mode.as_str(), c.result_range), ("7", (0, 50)));
            let mut w = Writer::new();
            c.write(&mut w);
            assert_eq!(w.0, raw, "the whole layout is understood");
            let browse = |pid| {
                many(call(&s, pid, EXT, m::BROWSE_MATCHMAKE_SESSION_NO_HOLDER_NO_RESULT_RANGE, |w| {
                    w.bytes(&raw);
                })
                .unwrap())
            };
            let seen = browse(3);
            assert_eq!(seen.iter().map(|a| a.gathering.id).collect::<Vec<_>>(), [open.gathering.id, locked.gathering.id]);
            assert!(seen.iter().all(|a| a.session_key.is_empty() && a.user_password.is_empty()), "no secrets in a search");
            assert_eq!(browse(1).len(), 1, "not the caller's own");

            // The host reads its arena ID; a friend types it in, in any case.
            let body = call(&s, 1, EXT, m::GET_ARENA_ID, |w| {
                w.u32(open.gathering.id);
            })
            .unwrap();
            let got = Reader::new(&body).structure(|r, _| Ok((r.string()?, r.u64()?))).unwrap();
            assert_eq!(got, (open.codeword.clone(), 0));
            assert_eq!(by_id(&s, 3, &open.codeword.to_lowercase())[0].gathering.id, open.gathering.id);
            assert!(by_id(&s, 3, "ZZZZZ").is_empty() && by_id(&s, 3, "").is_empty());

            // Details hide the password from outsiders; joining needs it.
            let detail = |pid| {
                one(call(&s, pid, EXT, m::FIND_MATCHMAKE_SESSION_BY_GATHERING_ID_DETAIL, |w| {
                    w.u32(locked.gathering.id);
                })
                .unwrap())
            };
            assert_eq!((detail(3).user_password.as_str(), detail(3).session_key.len()), ("", 0));
            let join = |behavior, password: &str| {
                let p = JoinParam { gid: locked.gathering.id, behavior, user_password: password.into(), ..Default::default() };
                call(&s, 3, EXT, m::JOIN_MATCHMAKE_SESSION_WITH_PARAM, |w| p.write(w)).map(one)
            };
            assert_eq!(join(0, "").unwrap_err(), mm::PASSWORD_MISMATCH);
            assert_eq!(join(1, "1234").unwrap_err(), mm::NOT_PARTICIPATED);
            assert_eq!(join(0, "1234").unwrap().participation_count, 2);
            assert_eq!(join(1, "").unwrap().participation_count, 2);
            assert_eq!(detail(3).session_key.len(), 32, "a member gets the key");

            // Friends' arenas: same rule.
            let friends = |pid| {
                let body = call(&s, pid, EXT, m::FIND_MATCHMAKE_SESSION_BY_PARTICIPANT, |w| {
                    w.structure(0, |w| {
                        w.list(&[2u64], |w, p| {
                            w.u64(*p);
                        });
                    });
                })
                .unwrap();
                Reader::new(&body).list(|r| r.structure(|r, _| Ok((r.u64()?, MatchmakeSession::read(r)?)))).unwrap()
            };
            let (who, arena) = &friends(4)[0];
            assert_eq!((*who, arena.gathering.id), (2, locked.gathering.id));
            assert!(arena.session_key.is_empty() && arena.user_password.is_empty());

            // Creating again leaves the old arena, which is then gone.
            create(&s, 1, "");
            assert!(by_id(&s, 3, &open.codeword).is_empty());
        }

        #[test]
        fn quickplay_sessions_are_stamped_only_for_smash() {
            let search = |s: &SecureServer, pid| {
                one(call(s, pid, EXT, m::AUTO_MATCHMAKE_WITH_PARAM_POSTPONE, |w| AutoParam { session: session(4, 7, vec![]), ..Default::default() }.write(w)).unwrap())
            };
            let s = smash();
            let (made, joined) = (search(&s, 1), search(&s, 2));
            assert_ne!(made.started_time, session(4, 7, vec![]).started_time);
            assert_eq!(made.matchmake_param.body, crate::matchmaking::created_session_params());
            assert_eq!(
                (joined.gathering.id, joined.started_time, &joined.matchmake_param),
                (made.gathering.id, made.started_time, &made.matchmake_param),
                "the player who joins sees the same"
            );

            let other = search(&server(Rules { by_game_mode: true, ..Default::default() }), 1);
            assert_eq!((other.started_time, other.matchmake_param), (session(4, 7, vec![]).started_time, session(4, 7, vec![]).matchmake_param));
        }

        #[test]
        fn quickplay_stays_apart_from_arenas() {
            let s = smash();
            let arena = create(&s, 1, "");
            let first = quickplay(&s, 2, 7);
            assert_ne!(first.gathering.id, arena.gathering.id, "never into an arena");
            assert_ne!(quickplay(&s, 3, 9).gathering.id, first.gathering.id, "other rules, other room");
            let joined = quickplay(&s, 4, 7);
            assert_eq!((joined.gathering.id, joined.participation_count), (first.gathering.id, 2));
            let listed = many(call(&s, 3, EXT, m::BROWSE_MATCHMAKE_SESSION_NO_HOLDER_NO_RESULT_RANGE, |w| SearchCriteria::default().write(w)).unwrap());
            assert_eq!(listed.iter().map(|a| a.gathering.id).collect::<Vec<_>>(), [arena.gathering.id]);
        }

        #[test]
        fn host_updates_and_closes_the_session() {
            let s = smash();
            let a = create(&s, 1, "");
            let gid = a.gathering.id;
            let update = |pid, p: UpdateParam| call(&s, pid, EXT, m::UPDATE_MATCHMAKE_SESSION_PART, |w| UpdateParam { gid, ..p }.write(w));
            let p = UpdateParam {
                modification_flags: update_flag::ATTRIBUTES | update_flag::MAX_PARTICIPANTS | update_flag::USER_PASSWORD | update_flag::CODEWORD,
                attributes: vec![5, 6],
                max_participants: 8,
                user_password: "99".into(),
                game_mode: 3,
                ..Default::default()
            };
            assert_eq!(update(2, p.clone()), Err(mm::PERMISSION_DENIED));
            update(1, p).unwrap();
            {
                let mm = s.matchmaker.lock().unwrap();
                let now = &mm.get(gid).unwrap().session;
                assert_eq!((now.attributes.as_slice(), now.gathering.max_participants, now.user_password_enabled), (&[5, 6][..], 8, true));
                assert_eq!((now.game_mode, now.open_participation, &now.codeword), (7, true, &a.codeword), "unflagged fields and the ID stay");
            }
            for max in [0, 65] {
                let p = UpdateParam { modification_flags: update_flag::MAX_PARTICIPANTS, max_participants: max, ..Default::default() };
                assert_eq!(update(1, p), Err(mm::INVALID_OPERATION));
            }
            let set = |pid| {
                call(&s, pid, EXT, m::UPDATE_MATCHMAKE_SESSION_ATTRIBUTE, |w| {
                    w.u32(gid).list(&[1u32], |w, a| {
                        w.u32(*a);
                    });
                })
            };
            assert_eq!((set(2), set(1)), (Err(mm::PERMISSION_DENIED), Ok(vec![])));

            let host = |pid| {
                call(&s, pid, protocol::MATCHMAKING, m::UPDATE_SESSION_HOST_V1, |w| {
                    w.u32(gid);
                })
            };
            assert_eq!((host(2), host(1)), (Err(mm::NOT_PARTICIPATED), Ok(vec![])));
            assert_eq!(call(&s, 1, protocol::MATCHMAKING, m::UNREGISTER_GATHERING, |w| { w.u32(0); }), Ok(vec![1]));
            let end = |pid| {
                call(&s, pid, protocol::MATCHMAKING, m::UNREGISTER_GATHERINGS, |w| {
                    w.list(&[9u32, gid], |w, g| {
                        w.u32(*g);
                    });
                })
            };
            assert_eq!(end(2), Ok(vec![1]));
            assert!(s.matchmaker.lock().unwrap().get(gid).is_some(), "not player 2's to end");
            assert_eq!(end(1), Ok(vec![1]));
            assert!(s.matchmaker.lock().unwrap().get(gid).is_none());
        }

        #[test]
        fn start_up_calls_succeed_only_for_smash() {
            let calls = [(utility::PROTOCOL, 11), (EXT, m::GET_QUEUE_GROUP), (EXT, m::GET_ARENA_ID), (EXT, m::FIND_BY_ARENA_ID), (datastore::PROTOCOL, 61)];
            let (s, other) = (smash(), server(Rules::default()));
            for (p, method) in calls {
                assert_eq!(call(&other, 1, p, method, |_| {}), Err(code::NOT_IMPLEMENTED), "{p}/{method}");
            }
            for (p, method) in [calls[0], calls[4]] {
                assert_eq!(call(&s, 1, p, method, |_| {}), Ok(vec![0; 4]), "{p}/{method}");
            }
            assert_eq!(call(&s, 1, datastore::PROTOCOL, datastore::method::GET_META, |_| {}), Err(ARENA_DATASTORE_NOT_FOUND));
            let store = |method| call(&s, 1, datastore::PROTOCOL, method, |_| {}).unwrap();
            // An empty list, then a whole structure: version 0, 20 bytes, all zero.
            assert_eq!(store(84), [vec![0; 5], vec![20], vec![0; 3 + 20]].concat());
            assert_eq!(store(95), [0, 1, 0, 0, 0, 0]);
            assert_eq!(store(66), [0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0]);
            for method in [82, 83, 94, 97, datastore::method::CHANGE_META] {
                assert!(store(method).is_empty(), "{method}");
            }
            assert_eq!(store(datastore::method::POST_META_BINARY).len(), 8, "a u64 data id");
            // The queue asked for, or 2.
            let group = |mode: &[u8]| call(&s, 1, EXT, m::GET_QUEUE_GROUP, |w| w.0.extend_from_slice(mode));
            assert_eq!([group(&[7, 0, 0, 0]), group(&[0; 4]), group(&[])], [7u32, 2, 2].map(|g| Ok(g.to_le_bytes().to_vec())));
            assert_eq!(call(&s, 1, utility::PROTOCOL, utility::STRUCTURE_9, |_| {}).unwrap().len(), 5 + 12);
            assert_eq!(call(&s, 1, utility::PROTOCOL, utility::STRUCTURE_10, |_| {}).unwrap().len(), 5 + 5);
            assert_eq!(call(&s, 1, utility::PROTOCOL, utility::ACQUIRE_NEX_UNIQUE_ID, |_| {}), Ok(1u64.to_le_bytes().to_vec()));
        }

        #[test]
        fn a_single_registered_url_is_kept_for_replace_url() {
            for (s, want) in [(smash(), 2), (server(Rules::default()), 1)] {
                call(&s, 1, PROTOCOL, method::REGISTER, |w| {
                    w.list(&["prudp:/address=192.168.1.2;port=50001;natf=0;natm=0;type=3"], |w, u| {
                        w.string(u);
                    });
                })
                .unwrap();
                assert_eq!(s.stations.lock().unwrap()[&1].urls.len(), want);
            }
        }
    }
}
