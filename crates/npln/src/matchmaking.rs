//! Matchmaking: tickets, the matcher that puts them into game sessions, and the game session calls a match needs.
//! Shapes from Reservoir's notes (gitlab.com/seighttt/droplet, server branch; read, not copied) and the game.
//!
//! ```text
//! Matchmaker/CreateMatchmakingTicket  {1 parent, 2 ticket} -> the ticket, named
//! Matchmaker/TrackMatchmakingTicket   {1 ticket name, 2 user} -> stream of the ticket until a final state
//! Matchmaker/CancelMatchmakingTicket  {1 ticket name} -> empty
//! ticket: 1 name "tenants/<t>/matchmakingTickets/<id>" (the game aborts on another form, main+0x1508030),
//!         2 config (…/matchmakingConfigs/Normal24), 4 the member {1 user, 2 attributes map}, 5 state,
//!         6 member entries and 7 the game session once SUCCEEDED
//! state: 1 searching, 2 placing, 3 succeeded, 4 timed out, 5 failed, 6 cancelled
//! member entry: 1 member {1 user, 2 attributes}, 2 its user session "<session>/userSessions/us-<id>",
//!         3 a credential Gamesync's IssueToken takes
//! game session: 1 name "tenants/<t>/gameSessions/<id>", 2 state (2 active), 8 Gamesync host, 9 its port,
//!         10 created, 11 attributes (the first member's, without npln_user_id)
//! GameSessionService/JoinGameSession  {1 session, 3 joiner} -> {1 member entries, 2 session}
//! GameSessionService/GetGameSession   -> session;  BatchGetGameSessions {2 names} -> {1 sessions}
//! GameSessionService/AllocateIceServerSet -> {1 name, 2 STUN {1 host, 2 port, 3 protocol 1 UDP},
//!         3 relay {… 4 user, 5 credential}, 4 lifetime, 5 expiry}
//! ```
//!
//! The matcher: tickets of one tenant, config and batching_key (the game's version) that have searched MATCH_DELAY
//! become one session, up to the number the config's name ends with; a ticket alone gets a session of its own after
//! SOLO_AFTER (a race against CPUs, as the live service does), Knockout Tour's after KNOCKOUT_SOLO_AFTER since its
//! lobbies take no one later. A session's tickets go PLACING, then SUCCEEDED a second later.

use super::mapvalue::{self, Map, Value};
use super::pb::{self, now, Out};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const SEARCHING: u64 = 1;
pub const PLACING: u64 = 2;
pub const SUCCEEDED: u64 = 3;
pub const CANCELLED: u64 = 6;

const MATCH_DELAY: Duration = Duration::from_secs(5);
const SOLO_AFTER: Duration = Duration::from_secs(15);
const KNOCKOUT_SOLO_AFTER: Duration = Duration::from_secs(60);
const KNOCKOUT_CONFIGS: [&str; 2] = ["Survival24", "ClutchSurvival24"];

pub struct Ticket {
    pub name: String,
    pub uid: String,
    pub tenant: String,
    pub config: String,
    /// The ticket's own fields as the game sent them (2 config, 4 member, …).
    pub body: Vec<u8>,
    /// The member's attributes (a map body).
    pub attributes: Vec<u8>,
    pub created: Instant,
    pub status: u64,
    pub version: u64,
    pub session: Option<String>,
    pub placed: Option<Instant>,
}

/// A user session open on Gamesync: its pushes go out on `tx`.
pub struct Watcher {
    pub id: u64,
    pub uid: String,
    pub tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    /// target -> (document paths, collection)
    pub targets: HashMap<String, (Vec<String>, Option<String>)>,
    /// targets whose "current" waits for every member's participation record
    pub pending: HashMap<String, Option<String>>,
}

pub struct Session {
    pub id: String,
    pub name: String,
    pub tenant: String,
    pub created: u64,
    pub members: Vec<String>,
    pub config: String,
    pub max_players: usize,
    /// The game session's attributes (a map body).
    pub attributes: Vec<u8>,
    /// Each member's ticket attributes (a map body), by uid.
    pub member_attributes: HashMap<String, Vec<u8>>,
    pub docs: BTreeMap<String, Map>,
    pub updated: HashMap<String, u64>,
    pub watchers: Vec<Watcher>,
    pub vars: HashMap<String, i64>,
    /// uid -> deferred writes by name, run when that user session ends
    pub deferments: HashMap<String, HashMap<String, Vec<Vec<u8>>>>,
    pub races: HashMap<String, super::gamesync::Race>,
    /// Writes per document path (for the log).
    pub writes: HashMap<String, u64>,
}

#[derive(Default)]
pub struct State {
    /// Room IDs: 6 digits -> session id
    pub aliases: HashMap<String, String>,
    /// Room creation tickets: id -> (name, session id)
    pub creation_tickets: HashMap<String, (String, String)>,
    next_creation: u64,
    pub tickets: HashMap<String, Ticket>,
    pub sessions: HashMap<String, Session>,
    /// Gamesync token -> (session id, uid)
    pub gamesync_tokens: HashMap<String, (String, String)>,
    next_ticket: u64,
    next_session: u64,
    pub next_watcher: u64,
    matcher: bool,
}

pub static STATE: Mutex<Option<State>> = Mutex::new(None);

/// Runs `f` on the state (made on first use).
pub fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(State::default))
}

pub fn user_name(tenant: &str, uid: &str) -> String {
    format!("tenants/{tenant}/users/{uid}")
}

/// "u-<id>" -> "us-<id>", a member's user session id.
pub fn user_session_id(uid: &str) -> String {
    format!("us-{}", uid.strip_prefix("u-").unwrap_or(uid))
}

/// The Gamesync host each session names (the game connects there with TLS on 443; Rustendo's certificate and
/// sni-router cover gamesync.npln.nintendo.net, and the plugin resolves it to the Rustendo server).
fn gamesync_host() -> String {
    std::env::var("NPLN_GAMESYNC_HOST").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "gamesync.npln.nintendo.net".into())
}

/// Players a config holds: the number its name ends with (Normal24), else 12.
fn config_size(config: &str) -> usize {
    let digits: String = config.chars().rev().take_while(char::is_ascii_digit).collect::<Vec<_>>().into_iter().rev().collect();
    digits.parse::<usize>().ok().map_or(12, |n| n.clamp(2, 99))
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    use rand_core::RngCore;
    let mut out = vec![0u8; n];
    rand_core::OsRng.fill_bytes(&mut out);
    out
}

pub fn random_hex(bytes: usize) -> String {
    random_bytes(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn create_ticket(request: &[u8], tenant: &str, uid: &str) -> Vec<u8> {
    let body = pb::first(request, 2).unwrap_or_default().to_vec();
    let config = pb::string(&body, 2).rsplit('/').next().unwrap_or_default().to_owned();
    let attributes = pb::first(&body, 4).and_then(|m| pb::first(m, 2)).unwrap_or_default().to_vec();
    with(|s| {
        s.next_ticket += 1;
        let id = format!("mt-{:04}", s.next_ticket);
        let name = format!("tenants/{tenant}/matchmakingTickets/{id}");
        tracing::info!("npln matchmaking: {uid} searches {config} ({name})");
        let t = Ticket {
            name,
            uid: uid.to_owned(),
            tenant: tenant.to_owned(),
            config,
            body,
            attributes,
            created: Instant::now(),
            status: SEARCHING,
            version: 0,
            session: None,
            placed: None,
        };
        let msg = ticket_message(s, &t);
        s.tickets.insert(id, t);
        msg
    })
}

fn ticket_id(name: &str) -> String {
    name.rsplit('/').next().unwrap_or_default().to_owned()
}

/// A ticket as the game reads it: name, its fields, state, and once matched the member entries and the session.
fn ticket_message(s: &State, t: &Ticket) -> Vec<u8> {
    let mut m = Out::new().str(1, &t.name).raw(&t.body).varint(5, t.status);
    if t.status == SUCCEEDED {
        if let Some(gs) = t.session.as_ref().and_then(|id| s.sessions.get(id)) {
            for e in member_entries(gs) {
                m = m.msg(6, &e);
            }
            m = m.msg(7, &session_message(gs));
        }
    }
    m.0
}

/// (the ticket's message, its version, whether its state is final), or None for a ticket not known.
pub fn ticket_now(name: &str) -> Option<(Vec<u8>, u64, bool)> {
    with(|s| {
        let t = s.tickets.get(&ticket_id(name))?;
        Some((ticket_message(s, t), t.version, t.status >= SUCCEEDED))
    })
}

pub fn cancel_ticket(request: &[u8]) -> Vec<u8> {
    let name = pb::string(request, 1);
    with(|s| {
        if let Some(t) = s.tickets.get_mut(&ticket_id(&name)) {
            if t.status == SEARCHING {
                t.status = CANCELLED;
                t.version += 1;
            }
        }
    });
    tracing::info!("npln matchmaking: {name} cancelled");
    Vec::new()
}

fn member_message(gs: &Session, uid: &str) -> Out {
    Out::new()
        .str(1, &user_name(&gs.tenant, uid))
        .bytes(2, gs.member_attributes.get(uid).map(Vec::as_slice).unwrap_or_default())
}

/// One entry per member: the member, its user session, and the credential IssueToken takes.
fn member_entries(gs: &Session) -> Vec<Out> {
    gs.members
        .iter()
        .map(|uid| {
            Out::new()
                .msg(1, &member_message(gs, uid))
                .str(2, &format!("{}/userSessions/{}", gs.name, user_session_id(uid)))
                .str(3, &format!("rustendo-gamesync-{uid}"))
        })
        .collect()
}

/// A GameSession (class main+0x34c7020): 1 name, 2 capacity, 3 players in it, 4 joinable, 5 visible, 6 "*" when it
/// has a password, 8/9 the Gamesync host and port, 10 Timestamp, 11 the creator's attributes, 12 members
/// {1 user session, 2 user, 4 Timestamp}. A friend's card shows "<3>/<2>" and refuses a join ("You can't join now")
/// unless 4 is set; field meanings from MKWMP's lobby notes (github.com/anarqz/mkwmp, read, not copied).
/// shortcut: rooms with a password are not kept apart yet (6 is never sent).
fn session_message(gs: &Session) -> Out {
    let mut m = Out::new()
        .str(1, &gs.name)
        .varint(2, gs.max_players as u64)
        .varint(3, gs.members.len() as u64)
        .varint(4, u64::from(gs.members.len() < gs.max_players))
        .varint(5, 1)
        .str(8, &gamesync_host())
        .varint(9, 443)
        .msg(10, &pb::seconds(gs.created))
        .bytes(11, &gs.attributes);
    for uid in &gs.members {
        let member = Out::new()
            .str(1, &format!("{}/userSessions/{}", gs.name, user_session_id(uid)))
            .str(2, &user_name(&gs.tenant, uid))
            .msg(4, &pb::seconds(gs.created));
        m = m.msg(12, &member);
    }
    m
}

/// A new session's documents: each member's user session, the fixed data Pia reads (__gs/f) and the flags the
/// members write (__gs/m) with the server's copy (__gs/s).
fn session_docs(gs: &Session) -> BTreeMap<String, Map> {
    let mut docs = BTreeMap::new();
    let mut f = Map::new();
    f.insert("gsid".into(), Value::Str(gs.id.clone()));
    f.insert("addr".into(), Value::Str(String::new()));
    f.insert("p".into(), Value::Int(0));
    f.insert("mcn".into(), Value::Str(gs.config.clone()));
    f.insert("maxu".into(), Value::Int(gs.max_players as i64));
    f.insert("rs".into(), Value::Bytes(random_bytes(16)));
    docs.insert("__gs/f".into(), f);
    let mut m = Map::new();
    m.insert("cp".into(), Value::Bool(true));
    m.insert("ip".into(), Value::Bool(true));
    m.insert("ebf".into(), Value::Bool(false));
    docs.insert("__gs/s".into(), m.clone());
    docs.insert("__gs/m".into(), m);
    for (i, uid) in gs.members.iter().enumerate() {
        let mut us = Map::new();
        us.insert("uid".into(), Value::Str(uid.clone()));
        us.insert("st".into(), Value::Int(2));
        us.insert("att".into(), Value::Map(Map::new()));
        us.insert("ltc".into(), Value::Str(String::new()));
        us.insert("tn".into(), Value::Str(gs.tenant.clone()));
        us.insert("ussid".into(), Value::Int(i as i64 + 1));
        us.insert("ucsid".into(), Value::Int(i as i64 + 1));
        docs.insert(format!("__us/{}", user_session_id(uid)), us);
    }
    docs
}

/// A room's attributes with the integer `rule` = 3 (a friend room: group play, course vote). The game never writes
/// `rule` itself; without it a joiner reads rule 0, takes the room for a public Race lobby, and the host's start
/// waits for the joiner's racer slot until it gives up (ApplicationErrorId 0x46b96f91). Learned from MKWMP's lobby
/// notes (github.com/anarqz/mkwmp, `with_room_rule`); written here from that description.
fn with_room_rule(attributes: &[u8]) -> Vec<u8> {
    if mapvalue::map(attributes).contains_key("rule") {
        return attributes.to_vec();
    }
    let entry = Out::new().str(1, "rule").msg(2, &mapvalue::encode(&Value::Int(3)));
    let mut out = attributes.to_vec();
    out.extend(Out::new().msg(1, &entry).0);
    out
}

/// The attributes map body without one key.
fn without(attributes: &[u8], key: &str) -> Vec<u8> {
    pb::all(attributes, 1).into_iter().filter(|e| pb::string(e, 1) != key).fold(Out::new(), |o, e| o.bytes(1, e)).0
}

/// One matcher pass. Returns what it did, for the log.
fn match_pass() -> Vec<String> {
    with(|s| {
        let mut log = Vec::new();
        let t_now = Instant::now();
        for t in s.tickets.values_mut() {
            if t.status == PLACING && t.placed.is_some_and(|p| t_now - p >= Duration::from_secs(1)) {
                t.status = SUCCEEDED;
                t.version += 1;
                log.push(format!("{} succeeded", t.name));
            }
        }
        let mut groups: BTreeMap<(String, String, String), Vec<String>> = BTreeMap::new();
        for (id, t) in &s.tickets {
            if t.status == SEARCHING {
                let key = mapvalue::map(&t.attributes).get("batching_key").map(Value::text).unwrap_or_default();
                groups.entry((t.tenant.clone(), t.config.clone(), key)).or_default().push(id.clone());
            }
        }
        for ((tenant, config, _), mut ids) in groups {
            ids.sort_by_key(|id| s.tickets[id].created);
            let ready: Vec<String> = ids.iter().filter(|id| t_now - s.tickets[*id].created >= MATCH_DELAY).cloned().collect();
            let wait = if KNOCKOUT_CONFIGS.contains(&config.as_str()) { KNOCKOUT_SOLO_AFTER } else { SOLO_AFTER };
            let alone = t_now - s.tickets[&ids[0]].created >= wait;
            if ready.len() < 2 && !alone {
                continue;
            }
            let size = config_size(&config);
            let chosen: Vec<String> = if alone { ids } else { ready }.into_iter().take(size).collect();
            s.next_session += 1;
            let id = format!("gs-{:04}", s.next_session);
            let first = &s.tickets[&chosen[0]];
            let mut gs = Session {
                name: format!("tenants/{tenant}/gameSessions/{id}"),
                id: id.clone(),
                tenant: tenant.clone(),
                created: now(),
                members: chosen.iter().map(|t| s.tickets[t].uid.clone()).collect(),
                config: config.clone(),
                max_players: size,
                attributes: without(&first.attributes, "npln_user_id"),
                member_attributes: chosen.iter().map(|t| (s.tickets[t].uid.clone(), s.tickets[t].attributes.clone())).collect(),
                docs: BTreeMap::new(),
                updated: HashMap::new(),
                watchers: Vec::new(),
                vars: HashMap::new(),
                deferments: HashMap::new(),
                races: HashMap::new(),
                writes: HashMap::new(),
            };
            gs.docs = session_docs(&gs);
            log.push(format!("session {} for {:?} ({config}, up to {size})", gs.name, gs.members));
            s.sessions.insert(id.clone(), gs);
            for t in &chosen {
                let t = s.tickets.get_mut(t).expect("chosen from the tickets");
                t.status = PLACING;
                t.placed = Some(t_now);
                t.session = Some(id.clone());
                t.version += 1;
            }
        }
        log
    })
}

/// Starts the matcher (once).
pub fn start_matcher() {
    if with(|s| std::mem::replace(&mut s.matcher, true)) {
        return;
    }
    tokio::spawn(async {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            for line in match_pass() {
                tracing::info!("npln matchmaking: {line}");
            }
        }
    });
}

/// The session a request names (…/gameSessions/<id> anywhere in it), else the caller's latest.
fn session_for(s: &State, request: &[u8], uid: &str) -> Option<String> {
    let text = String::from_utf8_lossy(request);
    s.sessions.keys().find(|id| text.contains(&format!("/gameSessions/{id}"))).cloned().or_else(|| {
        s.sessions
            .values()
            .filter(|gs| gs.members.iter().any(|m| m == uid))
            .max_by_key(|gs| gs.created)
            .map(|gs| gs.id.clone())
    })
}

/// A player joins a session it is not in (a friend's lobby, by the SessionId of their presence): it becomes a
/// member, with a user session document the members already in it are sent. False when the session is full.
fn add_member(gs: &mut Session, uid: &str, attributes: &[u8]) -> bool {
    if gs.members.iter().any(|m| m == uid) {
        return true;
    }
    if gs.members.len() >= gs.max_players {
        return false;
    }
    gs.members.push(uid.to_owned());
    gs.member_attributes.insert(uid.to_owned(), attributes.to_vec());
    let n = gs.docs.keys().filter(|p| p.starts_with("__us/")).count() as i64 + 1;
    let mut us = Map::new();
    us.insert("uid".into(), Value::Str(uid.to_owned()));
    us.insert("st".into(), Value::Int(2));
    us.insert("att".into(), Value::Map(Map::new()));
    us.insert("ltc".into(), Value::Str(String::new()));
    us.insert("tn".into(), Value::Str(gs.tenant.clone()));
    us.insert("ussid".into(), Value::Int(n));
    us.insert("ucsid".into(), Value::Int(n));
    let path = format!("__us/{}", user_session_id(uid));
    gs.docs.insert(path.clone(), us);
    gs.updated.insert(path.clone(), now());
    super::gamesync::push(gs, &path, super::gamesync::DOC_ADDED);
    true
}

pub fn join_game_session(request: &[u8], uid: &str) -> Vec<u8> {
    with(|s| {
        let Some(id) = session_for(s, request, uid) else {
            tracing::warn!("npln matchmaking: {uid} joins no known session");
            return Vec::new();
        };
        let gs = s.sessions.get_mut(&id).expect("found above");
        let attributes = pb::first(request, 3).and_then(|m| pb::first(m, 2)).unwrap_or_default().to_vec();
        if !add_member(gs, uid, &attributes) {
            tracing::warn!("npln matchmaking: {uid} cannot join {}: full", gs.name);
            return Vec::new();
        }
        tracing::info!("npln matchmaking: {uid} joins {} ({} members)", gs.name, gs.members.len());
        member_entries(gs).iter().fold(Out::new(), |o, e| o.msg(1, e)).msg(2, &session_message(gs)).0
    })
}

pub fn get_game_session(request: &[u8], uid: &str) -> Vec<u8> {
    with(|s| session_for(s, request, uid).and_then(|id| s.sessions.get(&id)).map(|gs| session_message(gs).0).unwrap_or_default())
}

pub fn batch_get_game_sessions(request: &[u8]) -> Vec<u8> {
    with(|s| {
        pb::all(request, 2)
            .into_iter()
            .filter_map(|n| s.sessions.get(&ticket_id(&String::from_utf8_lossy(n))))
            .fold(Out::new(), |o, gs| o.msg(1, &session_message(gs)))
            .0
    })
}

/// GameSessionService/CreateGameSessionCreationTicket: a lobby made directly (a room), with its maker as the first
/// member. Request {1 parent, 2 ticket {2 config, 3 the maker as a member, 6 a session template whose 11 holds the
/// lobby's attributes}}; reply {1 name "tenants/<t>/gameSessionCreationTickets/<id>" (an empty reply makes the game
/// panic), 2 config, 4 state 1}. Track…: one message {1 name, 2 config, 4 2 created, 5 member entries, 6 session},
/// then the stream ends. Shapes from Reservoir's notes (read, not copied).
pub fn create_session_ticket(request: &[u8], tenant: &str, uid: &str) -> Vec<u8> {
    let ticket = pb::first(request, 2).unwrap_or_default();
    let config_name = pb::string(ticket, 2);
    let config = config_name.rsplit('/').next().unwrap_or_default().to_owned();
    let attributes = pb::first(ticket, 6).and_then(|t| pb::first(t, 11)).unwrap_or_default().to_vec();
    let member = pb::first(ticket, 3).and_then(|m| pb::first(m, 2)).unwrap_or_default().to_vec();
    with(|s| {
        s.next_session += 1;
        s.next_creation += 1;
        let id = format!("gs-{:04}", s.next_session);
        let tid = format!("gsct-{:04}", s.next_creation);
        let name = format!("tenants/{tenant}/gameSessionCreationTickets/{tid}");
        let size = config_size(&config);
        let mut gs = Session {
            name: format!("tenants/{tenant}/gameSessions/{id}"),
            id: id.clone(),
            tenant: tenant.to_owned(),
            created: now(),
            members: vec![uid.to_owned()],
            config: config.clone(),
            max_players: size,
            attributes: with_room_rule(&attributes),
            member_attributes: HashMap::from([(uid.to_owned(), member)]),
            docs: BTreeMap::new(),
            updated: HashMap::new(),
            watchers: Vec::new(),
            vars: HashMap::new(),
            deferments: HashMap::new(),
            races: HashMap::new(),
            writes: HashMap::new(),
        };
        gs.docs = session_docs(&gs);
        tracing::info!("npln matchmaking: {uid} makes a lobby {} ({config}, up to {size})", gs.name);
        s.sessions.insert(id.clone(), gs);
        s.creation_tickets.insert(tid, (name.clone(), id));
        Out::new().str(1, &name).str(2, &config_name).varint(4, 1).0
    })
}

pub fn track_session_ticket(request: &[u8]) -> Vec<u8> {
    let name = pb::string(request, 1);
    with(|s| {
        let Some((name, sid)) = s.creation_tickets.get(&ticket_id(&name)).cloned() else {
            return Out::new().str(1, &name).varint(4, 5).0; // failed
        };
        let gs = &s.sessions[&sid];
        member_entries(gs)
            .iter()
            .fold(
                Out::new().str(1, &name).str(2, &format!("tenants/{}/matchmakingConfigs/{}", gs.tenant, gs.config)).varint(4, 2),
                |o, e| o.msg(5, e),
            )
            .msg(6, &session_message(gs))
            .0
    })
}

const ALIAS_SECONDS: u64 = 24 * 3600;

fn alias_message(tenant: &str, alias: &str, session: &str) -> Vec<u8> {
    Out::new()
        .str(1, &format!("tenants/{tenant}/GameSessionShortAliases/{alias}"))
        .str(2, session)
        .msg(3, &pb::seconds(now() + ALIAS_SECONDS))
        .0
}

/// GameSessionService/CreateGameSessionShortAlias, a room's ID (View Room Info): request {1 "tenants/current",
/// 2 {2 the session}}; reply {1 "tenants/<t>/GameSessionShortAliases/<alias>" (capital G: the game aborts on another
/// form; an empty reply froze it), 2 the session, 3 expiry}. The game shows the alias as "123 456" and Search by Room
/// ID takes 6 characters, so IDs are 6 digits. Shapes from Reservoir's notes (read, not copied).
pub fn create_short_alias(request: &[u8], uid: &str) -> Option<Vec<u8>> {
    with(|s| {
        let sid = session_for(s, request, uid)?;
        s.aliases.retain(|_, id| s.sessions.contains_key(id));
        let alias = match s.aliases.iter().find(|(_, id)| **id == sid) {
            Some((a, _)) => a.clone(),
            None => loop {
                let n = u32::from_le_bytes(random_bytes(4).try_into().expect("4 bytes")) % 1_000_000;
                let a = format!("{n:06}");
                if !s.aliases.contains_key(&a) {
                    break a;
                }
            },
        };
        s.aliases.insert(alias.clone(), sid.clone());
        let gs = &s.sessions[&sid];
        tracing::info!("npln matchmaking: room ID {alias} for {}", gs.name);
        Some(alias_message(&gs.tenant, &alias, &gs.name))
    })
}

/// GameSessionService/GetGameSessionShortAlias (Search by Room ID): {1 "tenants/current/GameSessionShortAliases/<ID>"}
/// -> the alias, or None (NOT_FOUND).
pub fn get_short_alias(request: &[u8]) -> Option<Vec<u8>> {
    let typed: String = pb::string(request, 1).rsplit('/').next().unwrap_or_default().chars().filter(|c| !c.is_whitespace()).collect();
    with(|s| {
        let gs = s.aliases.get(&typed).and_then(|id| s.sessions.get(id))?;
        tracing::info!("npln matchmaking: room ID {typed} is {}", gs.name);
        Some(alias_message(&gs.tenant, &typed, &gs.name))
    })
}

/// The ICE servers Pia gets: STUN and a relay, at names the plugin resolves to the Rustendo server, answered by
/// lib.rs's UDP listeners.
pub const STUN_PORT: u16 = 3478;
pub const RELAY_PORT: u16 = 3479;

pub fn allocate_ice_server_set(tenant: &str, uid: &str) -> Vec<u8> {
    let stun = Out::new().str(1, "stun.npln.nintendo.net").varint(2, STUN_PORT.into()).varint(3, 1);
    let relay = Out::new().str(1, "relay.npln.nintendo.net").varint(2, RELAY_PORT.into()).varint(3, 1).str(4, uid).str(5, &random_hex(16));
    Out::new()
        .str(1, &format!("tenants/{tenant}/iceServerSets/rustendo"))
        .msg(2, &stun)
        .msg(3, &relay)
        .msg(4, &pb::seconds(600))
        .msg(5, &pb::seconds(now() + 600))
        .0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(config: &str, key: &str) -> Vec<u8> {
        let mut attrs = Map::new();
        attrs.insert("batching_key".into(), Value::Str(key.into()));
        let member = Out::new().str(1, "u").msg(2, &mapvalue::encode_map(&attrs));
        let t = Out::new().str(2, &format!("tenants/t/matchmakingConfigs/{config}")).msg(4, &member);
        Out::new().str(1, "tenants/current").msg(2, &t).0
    }

    #[test]
    fn a_room_gets_an_id_players_can_find() {
        let ticket = Out::new().str(2, "tenants/t/matchmakingConfigs/Private24");
        let made = create_session_ticket(&Out::new().str(1, "tenants/current").msg(2, &ticket).0, "t-room", "u-host");
        assert!(pb::string(&made, 1).starts_with("tenants/t-room/gameSessionCreationTickets/"));
        let tracked = track_session_ticket(&Out::new().str(1, &pb::string(&made, 1)).0);
        let session = pb::string(pb::first(&tracked, 6).unwrap(), 1);
        let alias = create_short_alias(&Out::new().str(1, "tenants/current").msg(2, &Out::new().str(2, &session)).0, "u-host").unwrap();
        let name = pb::string(&alias, 1);
        assert!(name.starts_with("tenants/t-room/GameSessionShortAliases/"));
        let id = name.rsplit('/').next().unwrap();
        assert_eq!(id.len(), 6);
        let typed = format!("tenants/current/GameSessionShortAliases/{} {}", &id[..3], &id[3..]);
        let found = get_short_alias(&Out::new().str(1, &typed).0).unwrap();
        assert_eq!(pb::string(&found, 2), session);
        assert!(get_short_alias(&Out::new().str(1, "tenants/current/GameSessionShortAliases/xxxxxx").0).is_none());
    }

    #[test]
    fn a_room_is_a_rule_3_group_lobby() {
        let mut attrs = Map::new();
        attrs.insert("course_id".into(), Value::Int(7));
        let with = with_room_rule(&mapvalue::encode_map(&attrs).0);
        let m = mapvalue::map(&with);
        assert_eq!((m.get("rule").and_then(Value::int), m.get("course_id").and_then(Value::int)), (Some(3), Some(7)));
        attrs.insert("rule".into(), Value::Int(1));
        assert_eq!(mapvalue::map(&with_room_rule(&mapvalue::encode_map(&attrs).0)).get("rule").and_then(Value::int), Some(1), "the game's own rule stays");
    }

    #[test]
    fn two_tickets_make_one_session() {
        let a = create_ticket(&ticket("Normal24", "cv13"), "t-test", "u-a");
        let b = create_ticket(&ticket("Normal24", "cv13"), "t-test", "u-b");
        let (na, nb) = (pb::string(&a, 1), pb::string(&b, 1));
        assert!(na.starts_with("tenants/t-test/matchmakingTickets/mt-"));
        assert_eq!(pb::uint(&a, 5), Some(SEARCHING));
        with(|s| {
            for t in s.tickets.values_mut() {
                t.created -= MATCH_DELAY;
            }
        });
        match_pass();
        with(|s| {
            for t in s.tickets.values_mut() {
                t.placed = t.placed.map(|p| p - Duration::from_secs(1));
            }
        });
        match_pass();
        let (ma, _, done) = ticket_now(&na).unwrap();
        assert!(done);
        assert_eq!(pb::uint(&ma, 5), Some(SUCCEEDED));
        assert_eq!(pb::all(&ma, 6).len(), 2, "both members");
        let session = pb::first(&ma, 7).unwrap();
        assert!(pb::string(session, 1).starts_with("tenants/t-test/gameSessions/gs-"));
        assert_eq!(pb::string(session, 8), "gamesync.npln.nintendo.net");
        // capacity, players, joinable: what a friend's card shows and checks
        assert_eq!((pb::uint(session, 2), pb::uint(session, 3), pb::uint(session, 4)), (Some(24), Some(2), Some(1)));
        assert_eq!(pb::all(session, 12).len(), 2);
        let (mb, _, _) = ticket_now(&nb).unwrap();
        assert_eq!(pb::first(&mb, 7), Some(session));
        assert_eq!(pb::all(&join_game_session(session, "u-b"), 1).len(), 2);
        assert_eq!(config_size("Normal24"), 24);
    }
}
