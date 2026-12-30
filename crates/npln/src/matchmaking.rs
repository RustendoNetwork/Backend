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
//! Jamboree matches by gameMode instead, and only two players or more: a full room at once, fewer after JAMBOREE_FILL.

use super::mapvalue::{self, Map, Value};
use super::pb::{self, now, Out};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const SEARCHING: u64 = 1;
pub const PLACING: u64 = 2;
pub const SUCCEEDED: u64 = 3;
pub const CANCELLED: u64 = 6;

const MATCH_DELAY: Duration = Duration::from_secs(5);
const SOLO_AFTER: Duration = Duration::from_secs(15);
/// Jamboree plays with people, never alone: two or more start once no one new came for this long, a full room at once.
const JAMBOREE_FILL: Duration = Duration::from_secs(10);
const KNOCKOUT_SOLO_AFTER: Duration = Duration::from_secs(60);
const KNOCKOUT_CONFIGS: [&str; 2] = ["Survival24", "ClutchSurvival24"];

/// How old the block lists may get: a new block counts in searches after this long at most.
const BLOCKS_EVERY: Duration = Duration::from_secs(10);

pub struct Ticket {
    pub name: String,
    pub uid: String,
    /// Everyone it is for: `uid`, and in Splatoon 3 their party.
    pub players: Vec<String>,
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
    /// Splatoon 3: its owner is listening (rooms.rs matches only those).
    pub tracked: bool,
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
    /// The highest station number (ussid) given out: a player who left keeps its own.
    last_ussid: i64,
    pub updated: HashMap<String, u64>,
    pub watchers: Vec<Watcher>,
    pub vars: HashMap<String, i64>,
    /// uid -> deferred writes by name, run when that user session ends
    pub deferments: HashMap<String, HashMap<String, Vec<Vec<u8>>>>,
    pub races: HashMap<String, super::gamesync::Race>,
    /// Writes per document path (for the log).
    pub writes: HashMap<String, u64>,
    /// Jamboree's rooms: listed in searches, open to joins, and the password a join needs.
    pub public: bool,
    pub open: bool,
    pub password: String,
    /// Set for a Splatoon 3 session, which follows other rules (splatoon3/rooms.rs).
    pub room: Option<super::splatoon3::rooms::Room>,
    /// Last time a watcher was open (or when the session was created), for reaping idle generic sessions.
    pub last_active: u64,
    /// Generic sessions: uid -> Unix second when its last KeepUserSession stream closed.
    pub disconnected: HashMap<String, u64>,
}

impl Session {
    pub fn jamboree(&self) -> bool {
        self.tenant == crate::JAMBOREE
    }

    /// An empty session, made now.
    pub fn new(tenant: &str, id: &str, config: &str, max_players: usize) -> Self {
        let created = now();
        Session {
            name: format!("tenants/{tenant}/gameSessions/{id}"),
            id: id.to_owned(),
            tenant: tenant.to_owned(),
            created,
            members: Vec::new(),
            config: config.to_owned(),
            max_players,
            attributes: Vec::new(),
            member_attributes: HashMap::new(),
            docs: BTreeMap::new(),
            last_ussid: 0,
            updated: HashMap::new(),
            watchers: Vec::new(),
            vars: HashMap::new(),
            deferments: HashMap::new(),
            races: HashMap::new(),
            writes: HashMap::new(),
            public: true,
            open: true,
            password: String::new(),
            room: None,
            last_active: created,
            disconnected: HashMap::new(),
        }
    }
}

/// What a Gamesync token stands for: a member of one session, until then.
pub struct GamesyncToken {
    pub session: String,
    pub uid: String,
    pub until: u64,
}

impl GamesyncToken {
    pub fn new(session: &str, uid: &str) -> Self {
        GamesyncToken { session: session.to_owned(), uid: uid.to_owned(), until: now() + super::splatoon3::token::TTL }
    }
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
    pub gamesync_tokens: HashMap<String, GamesyncToken>,
    next_ticket: u64,
    next_session: u64,
    pub next_watcher: u64,
    matcher: bool,
    /// uid -> everyone they block or who blocks them.
    blocks: HashMap<String, HashSet<String>>,
}

impl State {
    /// Keeps these two apart, whichever of them blocks the other.
    pub fn block(&mut self, a: &str, b: &str) {
        self.blocks.entry(a.to_owned()).or_default().insert(b.to_owned());
        self.blocks.entry(b.to_owned()).or_default().insert(a.to_owned());
    }

    /// Replaces the blocks with the account service's `{blocks: [[who blocks, who is blocked]]}`, by `baas_id`.
    fn set_blocks(&mut self, body: &[u8]) -> anyhow::Result<()> {
        let mut v: serde_json::Value = serde_json::from_slice(body)?;
        let pairs: Vec<(String, String)> = serde_json::from_value(v["blocks"].take())?;
        self.blocks.clear();
        pairs.iter().for_each(|(a, b)| self.block(&format!("u-{a}"), &format!("u-{b}")));
        Ok(())
    }

    /// Whether a player of one ticket blocks a player of the other. Blocks within one ticket do not matter.
    pub fn apart(&self, a: &str, b: &str) -> bool {
        let (ours, theirs) = (&self.tickets[a].players, &self.tickets[b].players);
        a != b && ours.iter().filter_map(|p| self.blocks.get(p)).any(|l| theirs.iter().any(|q| l.contains(q)))
    }

    /// The orders in which to try to fill a session from these tickets, the oldest first: as they are, then for each
    /// one with a block among them, it and those it may play with. So a player whom many block holds nobody else up.
    /// shortcut: not every combination is tried, so a full session may be missed among many blocks until more
    /// players come; search for the largest group if that shows.
    pub fn turns<'a>(&'a self, ids: &'a [String]) -> impl Iterator<Item = Vec<String>> + 'a {
        let blocked = ids.iter().filter(|id| ids.iter().any(|o| self.apart(id, o)));
        let from = move |first: &'a String| {
            let others = ids.iter().filter(move |o| *o != first && !self.apart(first, o));
            std::iter::once(first).chain(others).cloned().collect()
        };
        std::iter::once(ids.to_vec()).chain(blocked.map(from))
    }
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
pub fn gamesync_host() -> String {
    std::env::var("NPLN_GAMESYNC_HOST").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "gamesync.npln.nintendo.net".into())
}

/// Players a config holds: the number its name ends with (Normal24), else 12.
fn config_size(config: &str) -> usize {
    let digits: String = config.chars().rev().take_while(char::is_ascii_digit).collect::<Vec<_>>().into_iter().rev().collect();
    digits.parse::<usize>().ok().map_or(12, |n| n.clamp(2, 99))
}

/// Jamboree takes a short session id for a room code and looks it up instead of joining: its ids are long and random.
fn session_id(tenant: &str, n: u64) -> String {
    if tenant != crate::JAMBOREE {
        return format!("gs-{n:04}");
    }
    let h = random_hex(16);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// Jamboree's configs name their size after a P (BqP4MatchmakingConfigs); 4 for one that does not.
fn jamboree_size(config: &str) -> usize {
    let digits = config.split('P').skip(1).find(|r| r.starts_with(|c: char| c.is_ascii_digit())).unwrap_or("4");
    digits.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).map_or(4, |n: usize| n.clamp(2, 99))
}

/// A Jamboree session's attributes with what the service adds: the config's name and the room code ("" until the
/// host asks for one). Behaviour from OpenPak's npln (AGPL-3.0; read, not copied).
fn with_config(attributes: &[u8], config: &str, code: &str) -> Vec<u8> {
    let entry = |k: &str, v: &str| Out::new().str(1, k).msg(2, &mapvalue::encode(&Value::Str(v.into())));
    let rest = without(&without(attributes, CONFIG_NAME), ALIAS_SUFFIX);
    Out(rest).msg(1, &entry(CONFIG_NAME, config)).msg(1, &entry(ALIAS_SUFFIX, code)).0
}

const CONFIG_NAME: &str = "_BaseConfigName";
const ALIAS_SUFFIX: &str = "_AliasSuffix";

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
        // A player who searches again is one player: the search before is over, in whatever tenant it was.
        for old in s.tickets.values_mut().filter(|t| t.tenant != super::splatoon3::TENANT && t.uid == uid && t.status == SEARCHING) {
            old.status = CANCELLED;
            old.version += 1;
        }
        s.next_ticket += 1;
        let id = format!("mt-{:04}", s.next_ticket);
        let name = format!("tenants/{tenant}/matchmakingTickets/{id}");
        tracing::info!("npln matchmaking: {uid} searches {config} ({name})");
        let t = Ticket {
            name,
            uid: uid.to_owned(),
            players: vec![uid.to_owned()],
            tenant: tenant.to_owned(),
            config,
            body,
            attributes,
            created: Instant::now(),
            status: SEARCHING,
            version: 0,
            session: None,
            placed: None,
            tracked: false,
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
            for e in member_entries(gs, &t.uid) {
                m = m.msg(6, &e);
            }
            m = m.msg(7, &session_message(gs));
        }
    }
    m.0
}

/// (the ticket's message, its version, whether its state is final), or None for a ticket that is not `uid`'s.
pub fn ticket_now(name: &str, uid: &str) -> Option<(Vec<u8>, u64, bool)> {
    with(|s| {
        let t = s.tickets.get(&ticket_id(name)).filter(|t| t.uid == uid)?;
        Some((ticket_message(s, t), t.version, t.status >= SUCCEEDED))
    })
}

/// The stream a player follows its search on closed: a Jamboree player who left is not matched any more.
pub fn abandon_ticket(name: &str) {
    with(|s| {
        if let Some(t) = s.tickets.get_mut(&ticket_id(name)).filter(|t| t.tenant == crate::JAMBOREE && t.status == SEARCHING) {
            t.status = CANCELLED;
            t.version += 1;
            tracing::info!("npln matchmaking: {} left the search {name}", t.uid);
        }
    });
}

pub fn cancel_ticket(request: &[u8], uid: &str) -> Vec<u8> {
    let name = pb::string(request, 1);
    with(|s| {
        if let Some(t) = s.tickets.get_mut(&ticket_id(&name)).filter(|t| t.uid == uid) {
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

/// One entry per member: the member, its user session, and the credential IssueToken takes, a real one only in
/// `viewer`'s own.
fn member_entries(gs: &Session, viewer: &str) -> Vec<Out> {
    gs.members.iter().map(|uid| member_entry(gs, uid, viewer)).collect()
}

fn member_entry(gs: &Session, uid: &str, viewer: &str) -> Out {
    let credential = if uid == viewer { super::auth::gamesync_credential(&gs.id, uid) } else { format!("rustendo-gamesync-{uid}") };
    Out::new()
        .msg(1, &member_message(gs, uid))
        .str(2, &format!("{}/userSessions/{}", gs.name, user_session_id(uid)))
        .str(3, &credential)
}

/// A GameSession (class main+0x34c7020): 1 name, 2 capacity, 3 players in it, 4 joinable, 5 visible, 6 "*" when it
/// has a password, 8/9 the Gamesync host and port, 10 Timestamp, 11 the creator's attributes, 12 members
/// {1 user session, 2 user, 4 Timestamp}. A friend's card shows "<3>/<2>" and refuses a join ("You can't join now")
/// unless 4 is set; field meanings from MKWMP's lobby notes (github.com/anarqz/mkwmp, read, not copied).
fn session_message(gs: &Session) -> Out {
    let mut m = Out::new()
        .str(1, &gs.name)
        .varint(2, gs.max_players as u64)
        .varint(3, gs.members.len() as u64)
        .varint(4, u64::from(gs.open && gs.members.len() < gs.max_players))
        .varint(5, u64::from(gs.public));
    if !gs.password.is_empty() {
        m = m.str(6, "*");
    }
    if gs.jamboree() {
        m = m.varint(7, 2); // active
    }
    m = m
        .str(8, &gamesync_host())
        .varint(9, 443)
        .msg(10, &pb::seconds(gs.created))
        .bytes(11, &gs.attributes);
    for uid in &gs.members {
        m = m.msg(12, &user_session_message(gs, uid));
    }
    m
}

fn user_session_message(gs: &Session, uid: &str) -> Out {
    let member = Out::new()
        .str(1, &format!("{}/userSessions/{}", gs.name, user_session_id(uid)))
        .str(2, &user_name(&gs.tenant, uid))
        .msg(4, &pb::seconds(gs.created));
    if !gs.jamboree() {
        return member;
    }
    member.varint(5, 2).bytes(7, gs.member_attributes.get(uid).map(Vec::as_slice).unwrap_or_default())
}

/// A new session's documents: each member's user session, the fixed data Pia reads (__gs/f) and the flags the
/// members write (__gs/m) with the server's copy (__gs/s).
fn session_docs(gs: &mut Session) -> BTreeMap<String, Map> {
    gs.last_ussid = gs.members.len() as i64; // the stations handed out below
    let mut docs = BTreeMap::new();
    let mut f = Map::new();
    f.insert("gsid".into(), Value::Str(gs.id.clone()));
    f.insert("addr".into(), Value::Str(String::new()));
    f.insert("p".into(), Value::Int(0));
    f.insert("mcn".into(), Value::Str(gs.config.clone()));
    f.insert("maxu".into(), Value::Int(gs.max_players as i64));
    f.insert("rs".into(), Value::Bytes(random_bytes(16)));
    if gs.jamboree() {
        f.insert("addr".into(), Value::Str(gamesync_host()));
        f.insert("p".into(), Value::Int(443));
        f.insert("tid".into(), Value::Str(gs.tenant.clone()));
    }
    docs.insert("__gs/f".into(), f);
    let mut m = Map::new();
    m.insert("cp".into(), Value::Bool(true));
    m.insert("ip".into(), Value::Bool(true));
    m.insert("ebf".into(), Value::Bool(false));
    if gs.jamboree() {
        m.insert("ip".into(), Value::Bool(gs.public));
        m.insert("pw".into(), Value::Str(gs.password.clone()));
        m.insert("bfmin".into(), Value::Int(1));
        m.insert("bfmax".into(), Value::Int(gs.max_players.saturating_sub(3).max(1) as i64));
        m.insert("prp".into(), Value::Map(mapvalue::map(&gs.attributes)));
        let map = |e: &[(&str, Value)]| e.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect::<Map>();
        docs.insert("__gs/r".into(), map(&[("ipc", Value::Int(gs.members.len() as i64)), ("dpc", Value::Int(0))]));
        docs.insert("__gs/n".into(), map(&[("etn", Value::Bool(false)), ("ett", Value::Time(gs.created + 24 * 3600))]));
        docs.insert("__gs/ck".into(), map(&[("k", Value::Str(gs.password.clone()))]));
    }
    docs.insert("__gs/s".into(), m.clone());
    docs.insert("__gs/m".into(), m);
    for (i, uid) in gs.members.iter().enumerate() {
        docs.insert(format!("__us/{}", user_session_id(uid)), user_session_doc(gs, uid, i as i64 + 1));
    }
    docs
}

/// A member's `__us` document; `n` is its station id, a number no other member has.
fn user_session_doc(gs: &Session, uid: &str, n: i64) -> Map {
    let mut us = Map::new();
    us.insert("uid".into(), Value::Str(uid.to_owned()));
    us.insert("st".into(), Value::Int(2));
    us.insert("att".into(), Value::Map(Map::new()));
    us.insert("ltc".into(), Value::Str(String::new()));
    us.insert("tn".into(), Value::Str(gs.tenant.clone()));
    us.insert("ussid".into(), Value::Int(n));
    us.insert("ucsid".into(), Value::Int(n));
    if gs.jamboree() {
        us.insert("upcsid".into(), Value::Int(n));
        us.insert("pgn".into(), Value::Str("All".into()));
        us.insert("tn".into(), Value::Str(String::new()));
        us.insert("ltc".into(), Value::Map(Map::new()));
        us.insert("att".into(), Value::Map(gs.member_attributes.get(uid).map(|a| mapvalue::map(a)).unwrap_or_default()));
    }
    us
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
        reap_generic_sessions(s, now());
        let t_now = Instant::now();
        for t in s.tickets.values_mut() {
            if t.status == PLACING && t.placed.is_some_and(|p| t_now - p >= Duration::from_secs(1)) {
                t.status = SUCCEEDED;
                t.version += 1;
                log.push(format!("{} succeeded", t.name));
            }
        }
        log.extend(super::splatoon3::rooms::match_pass(s));
        let mut groups: BTreeMap<(String, String, String), Vec<String>> = BTreeMap::new();
        for (id, t) in &s.tickets {
            if t.status == SEARCHING && t.tenant != super::splatoon3::TENANT {
                // Jamboree's modes share a config; gameMode tells them apart
                let key = if t.tenant == crate::JAMBOREE { "gameMode" } else { "batching_key" };
                let key = mapvalue::map(&t.attributes).get(key).map(Value::text).unwrap_or_default();
                groups.entry((t.tenant.clone(), t.config.clone(), key)).or_default().push(id.clone());
            }
        }
        for ((tenant, config, _), mut ids) in groups {
            ids.sort_by_key(|id| s.tickets[id].created);
            let wait = if KNOCKOUT_CONFIGS.contains(&config.as_str()) { KNOCKOUT_SOLO_AFTER } else { SOLO_AFTER };
            let jamboree = tenant == crate::JAMBOREE;
            let size = if jamboree { jamboree_size(&config) } else { config_size(&config) };
            let waited = |id: &String, d: Duration| t_now - s.tickets[id].created >= d;
            let chosen = s.turns(&ids).find_map(|ids| {
                // Jamboree takes everyone found, up to the room's size
                let alone = jamboree || waited(&ids[0], wait);
                let mut chosen: Vec<String> = Vec::new();
                for id in ids {
                    if chosen.len() < size && (alone || waited(&id, MATCH_DELAY)) && !chosen.iter().any(|c| s.apart(c, &id)) {
                        chosen.push(id);
                    }
                }
                let quiet = || chosen.iter().all(|id| waited(id, JAMBOREE_FILL));
                let start = if jamboree { chosen.len() >= 2 && (chosen.len() == size || quiet()) } else { alone || chosen.len() >= 2 };
                start.then_some(chosen)
            });
            let Some(chosen) = chosen else { continue };
            for t in &chosen {
                let uid = s.tickets[t].uid.clone();
                leave_others(s, &uid, "");
            }
            s.next_session += 1;
            let id = session_id(&tenant, s.next_session);
            let first = &s.tickets[&chosen[0]];
            let mut gs = Session::new(&tenant, &id, &config, size);
            gs.members = chosen.iter().map(|t| s.tickets[t].uid.clone()).collect();
            gs.attributes = without(&first.attributes, "npln_user_id");
            gs.member_attributes = chosen.iter().map(|t| (s.tickets[t].uid.clone(), s.tickets[t].attributes.clone())).collect();
            if gs.jamboree() {
                gs.attributes = with_config(&gs.attributes, &gs.config, "");
            }
            gs.docs = session_docs(&mut gs);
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

/// Keeps the block lists up to date. While the account service does not answer, the last ones stay and matching goes on.
pub async fn follow_blocks() {
    let mut failing = false;
    loop {
        let Some(answer) = super::ask_internal("/internal/blocks/baas").await else {
            tracing::warn!("npln matchmaking: RUSTENDO_INTERNAL_KEY is not set, so blocked players may be matched");
            return;
        };
        let done = answer.and_then(|(status, body)| {
            anyhow::ensure!(status == 200, "status {status}");
            with(|s| s.set_blocks(&body))
        });
        if let Err(e) = &done {
            if !failing {
                tracing::warn!("npln matchmaking: block lists not known anew, the last ones stay: {e:#}");
            }
        }
        failing = done.is_err();
        tokio::time::sleep(BLOCKS_EVERY).await;
    }
}

/// Starts the matcher (once).
pub fn start_matcher() {
    if with(|s| std::mem::replace(&mut s.matcher, true)) {
        return;
    }
    tokio::spawn(async {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        let mut told = super::met::Told::default();
        let mut lobbies = super::met::LobbySync::default();
        loop {
            tick.tick().await;
            for line in match_pass() {
                tracing::info!("npln matchmaking: {line}");
            }
            super::splatoon3::rating::settle();
            super::splatoon3::results::settle();
            told.pass();
            lobbies.pass();
        }
    });
}

/// Whether a session is `tenant`'s. A Splatoon 3 one counts only for Splatoon 3, whose rules are in rooms.rs.
fn of_tenant(gs: &Session, tenant: &str) -> bool {
    gs.tenant == tenant && gs.room.is_some() == (tenant == super::splatoon3::TENANT)
}

/// The session of this tenant with this name.
fn named<'a>(s: &'a State, name: &str, tenant: &str) -> Option<&'a Session> {
    s.sessions.get(&ticket_id(name)).filter(|gs| of_tenant(gs, tenant))
}

/// The session of this tenant a request names (…/gameSessions/<id> anywhere in it), else the caller's latest.
fn session_for(s: &State, request: &[u8], tenant: &str, uid: &str) -> Option<String> {
    let text = String::from_utf8_lossy(request);
    let ours = || s.sessions.values().filter(|gs| of_tenant(gs, tenant));
    ours()
        .find(|gs| text.contains(&format!("/gameSessions/{}", gs.id)))
        .or_else(|| ours().filter(|gs| gs.members.iter().any(|m| m == uid)).max_by_key(|gs| gs.created))
        .map(|gs| gs.id.clone())
}

/// Why a player may not join a session: it is closed, or has another password. A member already in it may.
fn refusal(gs: &Session, uid: &str, password: &str) -> Option<(&'static str, &'static str)> {
    if gs.members.iter().any(|m| m == uid) {
        None
    } else if !gs.open {
        Some((crate::FAILED_PRECONDITION, "the room is closed"))
    } else if !gs.password.is_empty() && gs.password != password {
        Some((crate::PERMISSION_DENIED, "wrong password"))
    } else {
        None
    }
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
    // Never one given out before: its reports and ratings would count as the new member's.
    let used = gs.docs.iter().filter(|(p, _)| p.starts_with("__us/")).filter_map(|(_, d)| d.get("ussid")?.int());
    gs.last_ussid = used.max().unwrap_or(0).max(gs.last_ussid) + 1;
    let us = user_session_doc(gs, uid, gs.last_ussid);
    let path = format!("__us/{}", user_session_id(uid));
    gs.docs.insert(path.clone(), us);
    gs.updated.insert(path.clone(), now());
    super::gamesync::push(gs, &path, super::gamesync::DOC_ADDED);
    true
}

/// JoinGameSession for the other games, or the gRPC status that says why not.
pub fn join_game_session(request: &[u8], tenant: &str, uid: &str) -> Result<Vec<u8>, (&'static str, &'static str)> {
    with(|s| {
        let Some(id) = session_for(s, request, tenant, uid) else {
            tracing::warn!("npln matchmaking: {uid} joins no known session");
            return Ok(Vec::new());
        };
        let gs = s.sessions.get_mut(&id).expect("found above");
        if let Some(why) = refusal(gs, uid, &pb::string(request, 2)) {
            return Err(why);
        }
        let attributes = pb::first(request, 3).and_then(|m| pb::first(m, 2)).unwrap_or_default().to_vec();
        if !add_member(gs, uid, &attributes) {
            tracing::warn!("npln matchmaking: {uid} cannot join {}: full", gs.name);
            return Ok(Vec::new());
        }
        tracing::info!("npln matchmaking: {uid} joins {} ({} members)", gs.name, gs.members.len());
        leave_others(s, uid, &id);
        let gs = &s.sessions[&id];
        Ok(member_entries(gs, uid).iter().fold(Out::new(), |o, e| o.msg(1, e)).msg(2, &session_message(gs)).0)
    })
}

/// JoinGameSession for Jamboree: only the room it names {1 session, 2 password, 3 joiner}, or the gRPC status that
/// says why not; the reply holds the joiner's own entry.
pub fn join_room(request: &[u8], uid: &str) -> Result<Vec<u8>, (&'static str, &'static str)> {
    with(|s| {
        let id = ticket_id(&pb::string(request, 1));
        let gs = s.sessions.get_mut(&id).filter(|gs| gs.jamboree());
        let gs = gs.ok_or((crate::NOT_FOUND, "no such room"))?;
        if let Some(why) = refusal(gs, uid, &pb::string(request, 2)) {
            return Err(why);
        }
        let attributes = pb::first(request, 3).and_then(|m| pb::first(m, 2)).unwrap_or_default().to_vec();
        if !add_member(gs, uid, &attributes) {
            return Err((crate::RESOURCE_EXHAUSTED, "the room is full"));
        }
        tracing::info!("npln matchmaking: {uid} joins {} ({} members)", gs.name, gs.members.len());
        leave_others(s, uid, &id);
        let gs = &s.sessions[&id];
        Ok(Out::new().msg(1, &member_entry(gs, uid, uid)).msg(2, &session_message(gs)).0)
    })
}

/// Removes a member from a session, drops their `__us/` and `__pgn/All/__pus/` documents, and
/// notifies remaining watchers. Returns the member's former index if they were present.
fn remove_member_docs(gs: &mut Session, uid: &str) -> Option<usize> {
    let i = gs.members.iter().position(|m| m == uid)?;
    gs.members.remove(i);
    gs.member_attributes.remove(uid);
    for path in [format!("__us/{}", user_session_id(uid)), format!("__pgn/All/__pus/{}", user_session_id(uid))] {
        if gs.docs.remove(&path).is_some() {
            super::gamesync::push(gs, &path, 0); // no document there any more: sent as removed
        }
    }
    Some(i)
}

/// A player left a session: the room goes with its last member, and in Jamboree once its host
/// (the first) is gone no one else can find or join it.
pub fn leave(s: &mut State, sid: &str, uid: &str) {
    let Some(gs) = s.sessions.get_mut(sid) else { return };
    let Some(i) = remove_member_docs(gs, uid) else { return };
    tracing::info!("npln matchmaking: {uid} left {} ({} members)", gs.name, gs.members.len());
    if i == 0 && gs.jamboree() {
        (gs.open, gs.public) = (false, false);
        s.aliases.retain(|_, id| id != sid);
    }
    if gs.members.is_empty() {
        drop_session(s, sid);
    }
}

/// A player is in one session at a time outside Splatoon 3, whatever the tenant: they leave every one but `keep`.
/// The caller names the tenant, so a limit per tenant would let one player fill the lobby snapshot.
fn leave_others(s: &mut State, uid: &str, keep: &str) {
    let others = s.sessions.values().filter(|gs| gs.room.is_none() && gs.id != keep && gs.members.iter().any(|m| m == uid));
    for id in others.map(|gs| gs.id.clone()).collect::<Vec<_>>() {
        leave(s, &id, uid);
    }
}

/// Removes a session and all references to it (aliases, Gamesync tokens, creation tickets).
pub fn drop_session(s: &mut State, sid: &str) {
    s.sessions.remove(sid);
    s.aliases.retain(|_, id| id != sid);
    s.gamesync_tokens.retain(|_, t| t.session != sid);
    s.creation_tickets.retain(|_, (_, id)| id != sid);
}

/// How long an unwatched generic NPLN session lives before being reaped.
pub const GENERIC_STALE: u64 = 600;
/// Grace period for a disconnected member in a generic NPLN session to reconnect before removal.
pub const GENERIC_RECONNECT_GRACE: u64 = 120;

/// Prunes departed members past the reconnect grace period and drops empty or stale unwatched
/// generic NPLN sessions (sessions outside Jamboree and Splatoon 3).
pub fn reap_generic_sessions(s: &mut State, t_now: u64) {
    let stale_before = t_now.saturating_sub(GENERIC_STALE);
    let gone_before = t_now.saturating_sub(GENERIC_RECONNECT_GRACE);
    let mut to_drop = Vec::new();
    for (sid, gs) in s.sessions.iter_mut() {
        if gs.jamboree() || gs.room.is_some() {
            continue;
        }
        if !gs.watchers.is_empty() {
            gs.last_active = t_now;
        }
        let departed: Vec<String> = {
            let watchers = &gs.watchers;
            gs.disconnected.retain(|uid, _| !watchers.iter().any(|w| &w.uid == uid));
            gs.disconnected
                .iter()
                .filter(|(_, at)| **at <= gone_before)
                .map(|(uid, _)| uid.clone())
                .collect()
        };
        for uid in departed {
            gs.disconnected.remove(&uid);
            remove_member_docs(gs, &uid);
        }
        if gs.members.is_empty() || (gs.watchers.is_empty() && gs.last_active <= stale_before) {
            to_drop.push(sid.clone());
        }
    }
    for sid in to_drop {
        drop_session(s, &sid);
    }
}

/// Whether a room's attributes fit a search's: each one asked for is equal, or in the list asked for; a null or an
/// empty one fits any (Jamboree always sends `searchWord`, "" for no word, and its rooms have none).
fn fits(have: &Map, want: &[u8]) -> bool {
    pb::all(want, 1).into_iter().all(|e| {
        let v = pb::first(e, 2).unwrap_or_default();
        if v.is_empty() || matches!(pb::decode(v).as_deref(), Some([(1, _)])) {
            return true;
        }
        match (have.get(&pb::string(e, 1)), mapvalue::value(v)) {
            (_, Value::Str(w)) if w.is_empty() => true,
            (Some(h), w) if *h == w => true,
            (Some(h), Value::List(any)) => any.contains(h),
            _ => false,
        }
    })
}

/// GameSessionService/QueryGameSessions, the room search: {1 tenant, 3 search config, 4 vacancies needed,
/// 6 attributes, 7 users whose rooms to list, 8 page size} -> {1 rooms}. Without users only public, open rooms.
/// shortcut: any user's rooms are listed, not only friends'; check the friend list once friends are real accounts.
pub fn query_game_sessions(request: &[u8], tenant: &str) -> Vec<u8> {
    let users: Vec<String> = pb::all(request, 7).into_iter().map(|u| ticket_id(&String::from_utf8_lossy(u))).collect();
    let vacancies = pb::uint(request, 4).unwrap_or(0) as usize;
    let want = pb::first(request, 6).unwrap_or_default();
    let page = pb::uint(request, 8).filter(|n| *n > 0).unwrap_or(100) as usize;
    with(|s| {
        let mut found: Vec<&Session> = s
            .sessions
            .values()
            .filter(|gs| of_tenant(gs, tenant) && !gs.members.is_empty())
            .filter(|gs| if users.is_empty() { gs.public && gs.open } else { gs.members.iter().any(|m| users.contains(m)) })
            .filter(|gs| gs.max_players.saturating_sub(gs.members.len()) >= vacancies)
            .filter(|gs| fits(&mapvalue::map(&gs.attributes), want))
            .collect();
        found.sort_by_key(|gs| std::cmp::Reverse(gs.created));
        tracing::info!("npln matchmaking: a search in {} rooms finds {}", s.sessions.len(), found.len());
        found.into_iter().take(page).fold(Out::new(), |o, gs| o.msg(1, &session_message(gs))).0
    })
}

/// GameSessionService/SyncGameSession: the host updates its room {1 session, 2 keep alive only} -> {1 user sessions}.
/// None: not the host of that room.
pub fn sync_game_session(request: &[u8], tenant: &str, uid: &str) -> Option<Vec<u8>> {
    let room = pb::first(request, 1).unwrap_or_default();
    with(|s| {
        let gs = s.sessions.get_mut(&ticket_id(&pb::string(room, 1))).filter(|gs| of_tenant(gs, tenant))?;
        if gs.members.first().is_none_or(|h| h != uid) {
            return None;
        }
        if pb::uint(request, 2).unwrap_or(0) == 0 {
            if let Some(a) = pb::first(room, 11) {
                let code = mapvalue::map(&gs.attributes).get(ALIAS_SUFFIX).map(Value::text).unwrap_or_default();
                gs.attributes = with_config(a, &gs.config, &code);
            }
            if let Some(n) = pb::uint(room, 2).filter(|n| (1..=99).contains(n)) {
                gs.max_players = n as usize;
            }
            gs.open = pb::uint(room, 4).unwrap_or(0) != 0;
            gs.public = pb::uint(room, 5).unwrap_or(0) != 0;
            gs.password = pb::string(room, 6);
        }
        Some(gs.members.iter().fold(Out::new(), |o, m| o.msg(1, &user_session_message(gs, m))).0)
    })
}

/// GameSessionService/ListUserSessions {1 session} -> {1 user sessions}.
pub fn list_user_sessions(request: &[u8], tenant: &str) -> Vec<u8> {
    with(|s| match named(s, &pb::string(request, 1), tenant) {
        Some(gs) => gs.members.iter().fold(Out::new(), |o, m| o.msg(1, &user_session_message(gs, m))).0,
        None => Vec::new(),
    })
}

/// GameSessionService/GetUserSession {1 "<session>/userSessions/us-<id>"} -> the user session.
pub fn get_user_session(request: &[u8], tenant: &str) -> Option<Vec<u8>> {
    let name = pb::string(request, 1);
    let (session, us) = name.split_once("/userSessions/")?;
    with(|s| {
        let gs = named(s, session, tenant)?;
        let uid = gs.members.iter().find(|m| user_session_id(m) == us)?;
        Some(user_session_message(gs, uid).0)
    })
}

/// Jamboree's host writes its room's state to `__gs/m` during play: searches show the same.
pub fn mirror_room(gs: &mut Session) {
    let Some(m) = gs.docs.get("__gs/m").cloned() else { return };
    if let Some(Value::Map(prp)) = m.get("prp") {
        let mut all = mapvalue::map(&gs.attributes);
        all.extend(prp.clone());
        gs.attributes = mapvalue::encode_map(&all).0;
    }
    if let Some(Value::Bool(b)) = m.get("ip") {
        gs.public = *b;
    }
    if let Some(Value::Bool(b)) = m.get("cp") {
        gs.open = *b;
    }
    if let Some(Value::Str(p)) = m.get("pw") {
        gs.password = p.clone();
    }
}

pub fn get_game_session(request: &[u8], tenant: &str, uid: &str) -> Vec<u8> {
    with(|s| session_for(s, request, tenant, uid).and_then(|id| s.sessions.get(&id)).map(|gs| session_message(gs).0).unwrap_or_default())
}

pub fn batch_get_game_sessions(request: &[u8], tenant: &str) -> Vec<u8> {
    with(|s| {
        pb::all(request, 2)
            .into_iter()
            .filter_map(|n| named(s, &String::from_utf8_lossy(n), tenant))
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
    let room = pb::first(ticket, 6).unwrap_or_default();
    let jamboree = tenant == crate::JAMBOREE;
    with(|s| {
        leave_others(s, uid, "");
        s.next_session += 1;
        s.next_creation += 1;
        let id = session_id(tenant, s.next_session);
        let tid = format!("gsct-{:04}", s.next_creation);
        let name = format!("tenants/{tenant}/gameSessionCreationTickets/{tid}");
        let asked = pb::uint(room, 2).filter(|n| jamboree && (1..=99).contains(n));
        let size = asked.map_or_else(|| if jamboree { jamboree_size(&config) } else { config_size(&config) }, |n| n as usize);
        let mut gs = Session::new(tenant, &id, &config, size);
        gs.members = vec![uid.to_owned()];
        gs.attributes = if jamboree { with_config(&attributes, &config, "") } else { with_room_rule(&attributes) };
        gs.member_attributes = HashMap::from([(uid.to_owned(), member)]);
        if jamboree {
            gs.public = !["Friend", "private", "Private"].iter().any(|p| config.starts_with(p));
            gs.password = pb::string(room, 6);
        }
        gs.docs = session_docs(&mut gs);
        tracing::info!("npln matchmaking: {uid} makes a lobby {} ({config}, up to {size})", gs.name);
        s.sessions.insert(id.clone(), gs);
        s.creation_tickets.insert(tid, (name.clone(), id));
        Out::new().str(1, &name).str(2, &config_name).varint(4, 1).0
    })
}

/// Track…: a ticket that is not of a session the caller is in answers as one that failed.
pub fn track_session_ticket(request: &[u8], tenant: &str, uid: &str) -> Vec<u8> {
    let name = pb::string(request, 1);
    with(|s| {
        let Some((made, sid)) = s.creation_tickets.get(&ticket_id(&name)).cloned() else {
            return Out::new().str(1, &name).varint(4, 5).0; // failed
        };
        let member = s.sessions.get(&sid).filter(|gs| of_tenant(gs, tenant) && gs.members.iter().any(|m| m == uid));
        let Some(gs) = member else { return Out::new().str(1, &name).varint(4, 5).0 };
        member_entries(gs, uid)
            .iter()
            .fold(
                Out::new().str(1, &made).str(2, &format!("tenants/{}/matchmakingConfigs/{}", gs.tenant, gs.config)).varint(4, 2),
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
/// ID takes 6 characters, so IDs are 6 digits. Shapes from Reservoir's notes (read, not copied). Any member may ask:
/// both of Jamboree's players do.
pub fn create_short_alias(request: &[u8], tenant: &str, uid: &str) -> Option<Vec<u8>> {
    with(|s| {
        let sid = session_for(s, request, tenant, uid).filter(|id| s.sessions[id].members.iter().any(|m| m == uid))?;
        s.aliases.retain(|_, id| s.sessions.contains_key(id));
        let alias = match s.aliases.iter().find(|(_, id)| **id == sid) {
            Some((a, _)) => a.clone(),
            None => loop {
                let a = if s.sessions[&sid].jamboree() {
                    // Jamboree's code entry takes capital letters, without I, O and Z.
                    random_bytes(6).iter().map(|b| b"ABCDEFGHJKLMNPQRSTUVWXY"[*b as usize % 23] as char).collect()
                } else {
                    let n = u32::from_le_bytes(random_bytes(4).try_into().expect("4 bytes")) % 1_000_000;
                    format!("{n:06}")
                };
                if !s.aliases.contains_key(&a) {
                    break a;
                }
            },
        };
        s.aliases.insert(alias.clone(), sid.clone());
        let gs = s.sessions.get_mut(&sid).expect("found above");
        if gs.jamboree() {
            gs.attributes = with_config(&gs.attributes, &gs.config, &alias);
        }
        tracing::info!("npln matchmaking: room ID {alias} for {}", gs.name);
        Some(alias_message(&gs.tenant, &alias, &gs.name))
    })
}

/// GameSessionService/GetGameSessionShortAlias (Search by Room ID): {1 "tenants/current/GameSessionShortAliases/<ID>"}
/// -> the alias, or None (NOT_FOUND). Each game finds only its own rooms.
pub fn get_short_alias(request: &[u8], tenant: &str) -> Option<Vec<u8>> {
    let typed: String = pb::string(request, 1).rsplit('/').next().unwrap_or_default().chars().filter(|c| !c.is_whitespace()).collect::<String>().to_uppercase();
    with(|s| {
        // Jamboree also asks with the room's own id, for one it found by a search
        let own = ticket_id(&pb::string(request, 1));
        let gs = s.aliases.get(&typed).and_then(|id| s.sessions.get(id)).or_else(|| s.sessions.get(&own).filter(|gs| gs.jamboree())).filter(|gs| of_tenant(gs, tenant))?;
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
    // Jamboree: an empty lifetime, the time now and 90 s in the client's cache.
    let times = if tenant == crate::JAMBOREE {
        Out::new().bytes(4, &[]).msg(5, &pb::seconds(now())).msg(6, &pb::seconds(90))
    } else {
        Out::new().msg(4, &pb::seconds(600)).msg(5, &pb::seconds(now() + 600))
    };
    let relay = Out::new().str(1, "relay.npln.nintendo.net").varint(2, RELAY_PORT.into()).varint(3, 1).str(4, uid).str(5, &random_hex(16));
    Out::new()
        .str(1, &format!("tenants/{tenant}/iceServerSets/rustendo"))
        .msg(2, &stun)
        .msg(3, &relay)
        .raw(&times.0)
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
        let track = |tenant: &str, uid: &str| track_session_ticket(&Out::new().str(1, &pb::string(&made, 1)).0, tenant, uid);
        for (tenant, uid) in [("t-room", "u-stranger"), ("t-other", "u-host")] {
            assert_eq!(pb::uint(&track(tenant, uid), 4), Some(5), "says nothing of the room");
        }
        let id = pb::string(&made, 1).rsplit('/').next().unwrap().to_owned();
        let guess = format!("tenants/t-other/gameSessionCreationTickets/{id}");
        assert_eq!(pb::string(&track_session_ticket(&Out::new().str(1, &guess).0, "t-other", "u-host"), 1), guess, "nor whose it is");
        let tracked = track("t-room", "u-host");
        let session = pb::string(pb::first(&tracked, 6).unwrap(), 1);
        let ask = Out::new().str(1, "tenants/current").msg(2, &Out::new().str(2, &session)).0;
        assert!(create_short_alias(&ask, "t-room", "u-stranger").is_none() && create_short_alias(&ask, "t-other", "u-host").is_none());
        let alias = create_short_alias(&ask, "t-room", "u-host").unwrap();
        let name = pb::string(&alias, 1);
        assert!(name.starts_with("tenants/t-room/GameSessionShortAliases/"));
        let id = name.rsplit('/').next().unwrap();
        assert_eq!(id.len(), 6);
        let typed = format!("tenants/current/GameSessionShortAliases/{} {}", &id[..3], &id[3..]);
        let found = get_short_alias(&Out::new().str(1, &typed).0, "t-room").unwrap();
        assert!(get_short_alias(&Out::new().str(1, &typed).0, "t-other").is_none());
        assert_eq!(pb::string(&found, 2), session);
        assert!(get_short_alias(&Out::new().str(1, "tenants/current/GameSessionShortAliases/xxxxxx").0, "t-room").is_none());
    }

    #[test]
    fn a_closed_locked_or_foreign_session_takes_no_one() {
        let make = |id: &str, tenant: &str, uid: &str| {
            let mut gs = Session::new(tenant, id, "Private24", 24);
            gs.members = vec![uid.into()];
            with(|s| s.sessions.insert(id.to_owned(), gs));
        };
        make("lock-1", "t-lock", "u-in");
        make("lock-2", crate::JAMBOREE, "u-room");
        let change = |f: fn(&mut Session)| with(|s| f(s.sessions.get_mut("lock-1").unwrap()));
        let ask = |id: &str, password: &str| Out::new().str(1, &format!("tenants/current/gameSessions/{id}")).str(2, password).0;
        let join = |id: &str, password: &str, uid: &str| join_game_session(&ask(id, password), "t-lock", uid);
        change(|gs| gs.open = false);
        assert_eq!(join("lock-1", "", "u-new").unwrap_err().0, crate::FAILED_PRECONDITION);
        assert!(!join("lock-1", "", "u-in").unwrap().is_empty(), "a member comes back");
        change(|gs| (gs.open, gs.password) = (true, "pw".into()));
        assert_eq!(join("lock-1", "no", "u-new").unwrap_err().0, crate::PERMISSION_DENIED);
        assert!(!join("lock-1", "pw", "u-new").unwrap().is_empty());
        assert!(join("lock-2", "", "u-else").unwrap().is_empty(), "another game's room");
        assert!(get_game_session(&ask("lock-2", ""), "t-lock", "u-else").is_empty());
        assert!(batch_get_game_sessions(&Out::new().str(2, "tenants/current/gameSessions/lock-2").0, "t-lock").is_empty());
        assert!(list_user_sessions(&ask("lock-2", ""), "t-lock").is_empty());
        assert!(sync_game_session(&Out::new().bytes(1, &ask("lock-2", "")).0, "t-lock", "u-room").is_none());
        with(|s| assert_eq!(s.sessions["lock-2"].members, ["u-room"]));
    }

    #[test]
    fn a_gamesync_token_is_for_the_session_its_credential_names() {
        for (id, members) in [("cred-1", vec!["u-cred", "u-other"]), ("cred-2", vec!["u-cred"])] {
            let mut gs = Session::new("t-cred", id, "Private24", 24);
            gs.members = members.into_iter().map(str::to_owned).collect();
            with(|s| s.sessions.insert(id.to_owned(), gs));
        }
        let issue = |name: &str, credential: &str, bearer: &str| {
            let reply = crate::gamesync::issue_token(&Out::new().str(1, name).str(2, credential).0, bearer)?;
            Some(pb::string(pb::first(&reply, 1).unwrap(), 2))
        };
        let session = |token: &str| crate::gamesync::session_of(token).map(|(sid, _)| sid);
        // Jamboree names only the user session
        let first = issue("userSessions/us-cred", &super::super::auth::gamesync_credential("cred-1", "u-cred"), "").unwrap();
        assert_eq!(session(&first).as_deref(), Some("cred-1"), "not the latest");
        assert_eq!(issue("x", &first, "").and_then(|t| session(&t)).as_deref(), Some("cred-1"), "renewed");
        assert!(issue("x", &super::super::auth::gamesync_credential("cred-2", "u-other"), "").is_none(), "not a member there");
        // signed in, in the session named, of the same game
        let bearer = |tenant: &str| super::super::auth::access_token(tenant, "u-cred");
        let name = "tenants/current/gameSessions/cred-2/userSessions/us-cred";
        assert_eq!(issue(name, "", &bearer("t-cred")).and_then(|t| session(&t)).as_deref(), Some("cred-2"));
        assert!(issue(name, "", &bearer("t-else")).is_none() && issue("userSessions/us-cred", "", &bearer("t-cred")).is_none());
        // a Splatoon 3 room's token buys none here, and is always routed to Splatoon 3
        assert_eq!(crate::gamesync::of_room(&first), Some(false));
        with(|s| s.gamesync_tokens.get_mut(&first).unwrap().until = now());
        assert_eq!(session(&first), None, "expired");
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
    fn a_station_number_is_given_out_once() {
        let mut gs = Session::new("t-station", "gs-station", "Normal8", 8);
        gs.members = vec!["u-host".into()];
        gs.docs = session_docs(&mut gs);
        let station = |gs: &Session, uid: &str| gs.docs[&format!("__us/{}", user_session_id(uid))]["ussid"].int();
        assert!(add_member(&mut gs, "u-a", &[]));
        let first = station(&gs, "u-a");
        gs.docs.remove(&format!("__us/{}", user_session_id("u-a")));
        assert!(add_member(&mut gs, "u-b", &[]));
        assert_eq!((first, station(&gs, "u-b")), (Some(2), Some(3)));
        // nor one of the players the session began with: a sole host's, or the last of a match
        for starters in [vec!["u-1"], vec!["u-1", "u-2"]] {
            let mut gs = Session::new("t-station", "gs-station", "Normal8", 8);
            gs.members = starters.iter().map(|u| (*u).to_owned()).collect();
            gs.docs = session_docs(&mut gs);
            gs.docs.remove(&format!("__us/{}", user_session_id(starters[starters.len() - 1])));
            assert!(add_member(&mut gs, "u-new", &[]));
            assert_eq!(station(&gs, "u-new"), Some(starters.len() as i64 + 1), "{starters:?}");
        }
    }

    #[test]
    fn a_jamboree_room_is_searched_joined_and_left() {
        let make = |uid: &str, key: i64, password: &str| {
            let attrs = Map::from([("mode".to_owned(), Value::Int(key))]);
            let room = Out::new().varint(2, 2).str(6, password).msg(11, &mapvalue::encode_map(&attrs));
            let ticket = Out::new().str(2, "tenants/current/matchmakingConfigs/Party").msg(6, &room);
            let made = create_session_ticket(&Out::new().msg(2, &ticket).0, crate::JAMBOREE, uid);
            let tracked = track_session_ticket(&Out::new().str(1, &pb::string(&made, 1)).0, crate::JAMBOREE, uid);
            pb::string(pb::first(&tracked, 6).unwrap(), 1)
        };
        let search = |want: &Value| {
            let entry = Out::new().str(1, "mode").msg(2, &if *want == Value::Null { Out::new().varint(1, 0) } else { mapvalue::encode(want) });
            let found = query_game_sessions(&Out::new().varint(4, 1).msg(6, &Out::new().msg(1, &entry)).0, crate::JAMBOREE);
            // other tests make rooms meanwhile
            let ours = |room: &String| with(|s| s.sessions.get(&ticket_id(room)).is_some_and(|gs| gs.members.iter().any(|m| m == "u-jhost")));
            pb::all(&found, 1).into_iter().map(|s| pb::string(s, 1)).filter(ours).collect::<Vec<_>>()
        };
        let join = |room: &str, password: &str, uid: &str| join_room(&Out::new().str(1, room).str(2, password).0, uid);
        let first = make("u-jhost", 7, "");
        let room = make("u-jhost", 7, "pw");
        assert_ne!(first, room);
        assert!(join(&first, "", "u-jguest").is_err(), "making a room again closes the one before");
        assert_eq!(search(&Value::Int(7)), vec![room.clone()]);
        assert_eq!(search(&Value::List(vec![Value::Int(1), Value::Int(7)])), vec![room.clone()]);
        assert_eq!(search(&Value::Null), vec![room.clone()]);
        assert!(search(&Value::Int(8)).is_empty());
        let any = Map::from([("searchWord".to_owned(), Value::Str(String::new())), ("mode".to_owned(), Value::Int(7))]);
        let found = query_game_sessions(&Out::new().msg(6, &mapvalue::encode_map(&any)).varint(8, 20).0, crate::JAMBOREE);
        assert_eq!(pb::all(&found, 1).len(), 1, "the game's own search, without a word");

        let named = Out::new().msg(2, &Out::new().str(2, &room));
        let code = pb::string(&create_short_alias(&named.0, crate::JAMBOREE, "u-jhost").unwrap(), 1).rsplit('/').next().unwrap().to_owned();
        assert!(code.len() == 6 && code.bytes().all(|b| b.is_ascii_uppercase()));
        assert_eq!(ticket_id(&room).len(), 36, "not taken for a room code");
        for name in [&code, &ticket_id(&room)] {
            let found = get_short_alias(&Out::new().str(1, &format!("tenants/current/GameSessionShortAliases/{name}")).0, crate::JAMBOREE);
            assert_eq!(pb::string(&found.unwrap(), 2), room);
        }
        let session = get_game_session(&Out::new().str(1, &room).0, crate::JAMBOREE, "u-jhost");
        let attrs = mapvalue::map(pb::first(&session, 11).unwrap());
        assert_eq!((attrs["_BaseConfigName"].text(), attrs["_AliasSuffix"].text(), attrs.contains_key("rule")), ("Party".into(), code, false));

        assert_eq!(join(&room, "no", "u-jguest").unwrap_err().0, crate::PERMISSION_DENIED);
        assert_eq!(pb::all(&join(&room, "pw", "u-jguest").unwrap(), 1).len(), 1, "the joiner's own entry");
        assert_eq!(join(&room, "pw", "u-jthird").unwrap_err().0, crate::RESOURCE_EXHAUSTED);
        assert_eq!(pb::all(&list_user_sessions(&Out::new().str(1, &room).0, crate::JAMBOREE), 1).len(), 2);
        assert!(sync_game_session(&Out::new().msg(1, &Out::new().str(1, &room)).0, crate::JAMBOREE, "u-jguest").is_none(), "the host only");

        let id = ticket_id(&room);
        with(|s| leave(s, &id, "u-jguest"));
        assert_eq!(search(&Value::Int(7)), vec![room.clone()], "a place is free again");
        with(|s| leave(s, &id, "u-jhost"));
        assert!(search(&Value::Null).is_empty());
        assert_eq!(join(&room, "pw", "u-jguest").unwrap_err().0, crate::NOT_FOUND);
    }

    #[test]
    fn jamboree_matches_people_of_one_mode_and_never_one_alone() {
        let search = |uid: &str, mode: i64| {
            let attrs = Map::from([("gameMode".to_owned(), Value::Int(mode))]);
            let t = Out::new().str(2, "matchmakingConfigs/BqP4MatchmakingConfigs").msg(4, &Out::new().msg(2, &mapvalue::encode_map(&attrs)));
            pb::string(&create_ticket(&Out::new().msg(2, &t).0, crate::JAMBOREE, uid), 1)
        };
        let room = |name: &String| with(|s| s.tickets[&ticket_id(name)].session.clone());
        let later = |d: Duration| {
            with(|s| s.tickets.values_mut().filter(|t| t.uid.starts_with("u-jm")).for_each(|t| t.created -= d));
            match_pass();
        };
        let (a, other) = (search("u-jm1", 900), search("u-jm2", 901));
        later(SOLO_AFTER * 10);
        assert_eq!((room(&a), room(&other)), (None, None), "alone in their modes");
        let b = search("u-jm3", 900);
        later(Duration::ZERO);
        assert_eq!(room(&a), None, "others may still come");
        later(JAMBOREE_FILL);
        assert!(room(&a).is_some() && room(&a) == room(&b) && room(&other).is_none());

        // a full room starts at once; one who left or searched again does not count
        let gone = search("u-jm4", 902);
        abandon_ticket(&gone);
        let old = search("u-jm5", 902);
        let four: Vec<String> = ["u-jm5", "u-jm6", "u-jm7"].iter().map(|u| search(u, 902)).collect();
        later(Duration::ZERO);
        assert!(four.iter().all(|t| room(t).is_none()), "three");
        let last = search("u-jm8", 902);
        later(Duration::ZERO);
        assert!(room(&last).is_some() && four.iter().all(|t| room(t) == room(&last)));
        assert_eq!((room(&gone), room(&old)), (None, None));
    }

    #[test]
    fn block_lists_count_both_ways_and_outlive_a_bad_answer() {
        let mut s = State::default();
        s.set_blocks(br#"{"blocks":[["0a","0b"]]}"#).unwrap();
        for bad in [&b"{}"[..], b"no", br#"{"blocks":[["0a"]]}"#] {
            assert!(s.set_blocks(bad).is_err());
        }
        assert!(s.blocks["u-0a"].contains("u-0b") && s.blocks["u-0b"].contains("u-0a"));
        s.set_blocks(br#"{"blocks":[]}"#).unwrap();
        assert!(s.blocks.is_empty());
    }

    #[test]
    fn blocked_players_are_not_matched() {
        let batch = |uid: &str| pb::string(&create_ticket(&ticket("Normal24", "blocks"), "t-blocks", uid), 1);
        let jamboree = |uid: &str| {
            let t = Out::new().str(2, "matchmakingConfigs/BqP4MatchmakingConfigs").msg(4, &Out::new());
            pb::string(&create_ticket(&Out::new().msg(2, &t).0, crate::JAMBOREE, uid), 1)
        };
        let room = |name: &String| with(|s| s.tickets[&ticket_id(name)].session.clone());
        let later = |d: Duration| {
            with(|s| s.tickets.values_mut().filter(|t| t.uid.starts_with("u-block")).for_each(|t| t.created -= d));
            match_pass();
        };
        let searches: [(&dyn Fn(&str) -> String, Duration); 2] = [(&batch, MATCH_DELAY), (&jamboree, JAMBOREE_FILL)];
        for (n, (search, wait)) in searches.into_iter().enumerate() {
            for blocker in [0, 1] {
                let uid = |i: usize| format!("u-block{n}{blocker}{i}");
                with(|s| s.block(&uid(blocker), &uid(1 - blocker)));
                // the oldest two may not meet: the third joins the first, the fourth the second
                let (a, b) = (search(&uid(0)), search(&uid(1)));
                later(wait);
                assert_eq!((room(&a), room(&b)), (None, None));
                let c = search(&uid(2));
                later(wait);
                assert!(room(&a).is_some() && room(&a) == room(&c) && room(&b).is_none());
                let d = search(&uid(3));
                later(wait);
                assert!(room(&b).is_some() && room(&b) == room(&d) && room(&b) != room(&a));
            }
        }
        // the oldest blocks everyone: the others still play
        let all: Vec<String> = (0..3).map(|i| jamboree(&format!("u-blocker{i}"))).collect();
        with(|s| (1..3).for_each(|i| s.block("u-blocker0", &format!("u-blocker{i}"))));
        later(JAMBOREE_FILL);
        assert!(room(&all[0]).is_none() && room(&all[1]).is_some() && room(&all[1]) == room(&all[2]));
    }

    #[test]
    fn two_tickets_make_one_session() {
        let a = create_ticket(&ticket("Normal24", "cv13"), "t-test", "u-a");
        let b = create_ticket(&ticket("Normal24", "cv13"), "t-test", "u-b");
        let (na, nb) = (pb::string(&a, 1), pb::string(&b, 1));
        assert!(na.starts_with("tenants/t-test/matchmakingTickets/mt-"));
        assert_eq!(pb::uint(&a, 5), Some(SEARCHING));
        with(|s| {
            for t in s.tickets.values_mut().filter(|t| t.tenant == "t-test") {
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
        let (ma, _, done) = ticket_now(&na, "u-a").unwrap();
        assert!(ticket_now(&na, "u-b").is_none(), "another player's ticket");
        assert!(done);
        assert_eq!(pb::uint(&ma, 5), Some(SUCCEEDED));
        assert_eq!(pb::all(&ma, 6).len(), 2, "both members");
        // each player gets a Gamesync token with their own entry's credential, and with nothing else
        let token = |entry: &[u8], bearer: &str| {
            let request = Out::new().str(1, &pb::string(entry, 2)).str(2, &pb::string(entry, 3));
            let reply = crate::gamesync::issue_token(&request.0, bearer)?;
            crate::gamesync::session_of(&pb::string(pb::first(&reply, 1).unwrap(), 2)).map(|(_, uid)| uid)
        };
        let of = |uid: &str| pb::all(&ma, 6).into_iter().find(|e| pb::string(e, 2).ends_with(&user_session_id(uid))).unwrap();
        assert_eq!(token(of("u-a"), "").as_deref(), Some("u-a"));
        assert_eq!(token(of("u-b"), ""), None, "u-a cannot be u-b");
        let session = pb::first(&ma, 7).unwrap();
        assert!(pb::string(session, 1).starts_with("tenants/t-test/gameSessions/gs-"));
        assert_eq!(pb::string(session, 8), "gamesync.npln.nintendo.net");
        // capacity, players, joinable: what a friend's card shows and checks
        assert_eq!((pb::uint(session, 2), pb::uint(session, 3), pb::uint(session, 4)), (Some(24), Some(2), Some(1)));
        assert_eq!(pb::all(session, 12).len(), 2);
        let (mb, _, _) = ticket_now(&nb, "u-b").unwrap();
        assert_eq!(pb::first(&mb, 7), Some(session));
        assert_eq!(pb::all(&join_game_session(session, "t-test", "u-b").unwrap(), 1).len(), 2);
        assert_eq!(config_size("Normal24"), 24);
        assert_eq!((jamboree_size("BqP4MatchmakingConfigs"), jamboree_size("BqP20X"), jamboree_size("Party")), (4, 20, 4));
    }

    #[test]
    fn creating_a_generic_session_replaces_the_users_previous_one() {
        let req = Out::new().msg(2, &Out::new().str(2, "tenants/t-gen/matchmakingConfigs/Normal8")).0;
        let first = pb::string(&create_session_ticket(&req, "t-gen", "u-flood"), 1);
        let second = pb::string(&create_session_ticket(&req, "t-gen", "u-flood"), 1);
        assert_ne!(first, second);
        let count = with(|s| {
            s.sessions
                .values()
                .filter(|gs| gs.room.is_none() && gs.members.iter().any(|m| m == "u-flood"))
                .count()
        });
        assert_eq!(count, 1, "one user may only hold one active non-Splatoon-3 session across all tenants");

        // Creating a session under a different tenant also replaces the user's previous session,
        // and does not close the old non-Jamboree lobby while another player remains in it.
        let (old_sid, other_uid) = with(|s| {
            let gs = s.sessions.values_mut().find(|gs| gs.members.iter().any(|m| m == "u-flood")).unwrap();
            gs.open = true;
            gs.members.push("u-friend".into());
            (gs.id.clone(), "u-friend".to_string())
        });
        let req2 = Out::new()
            .str(1, "tenants/t-gen-2")
            .msg(2, &Out::new().str(2, "tenants/t-gen-2/matchmakingConfigs/Normal8"))
            .0;
        let third = pb::string(&create_session_ticket(&req2, "t-gen-2", "u-flood"), 1);
        assert_ne!(second, third);
        with(|s| {
            let count = s.sessions.values().filter(|gs| gs.room.is_none() && gs.members.iter().any(|m| m == "u-flood")).count();
            assert_eq!(count, 1, "one user may only hold one active non-Splatoon-3 session across all tenants");
            let old = s.sessions.get(&old_sid).expect("old lobby stays alive for remaining friend");
            assert!(old.open, "non-Jamboree lobby stays open when the first member leaves");
            assert_eq!(old.members, vec![other_uid]);
        });
    }

    #[test]
    fn a_player_searches_and_plays_in_one_place_across_tenants() {
        let uid = "u-tenants";
        let sessions = |uid: &str| with(|s| s.sessions.values().filter(|gs| gs.members.iter().any(|m| m == uid)).map(|gs| gs.name.clone()).collect::<Vec<_>>());
        let search = |n: usize| pb::string(&create_ticket(&ticket("Normal24", &format!("k{n}")), &format!("t-many-{n}"), uid), 1);
        let alone = || {
            with(|s| s.tickets.values_mut().filter(|t| t.uid == uid).for_each(|t| t.created -= SOLO_AFTER));
            match_pass();
        };
        let searches: Vec<String> = (0..50).map(search).collect();
        let searching = with(|s| s.tickets.values().filter(|t| t.uid == uid && t.status == SEARCHING).map(|t| t.name.clone()).collect::<Vec<_>>());
        assert_eq!(searching, searches[49..], "only the last search goes on");
        alone();
        assert_eq!(sessions(uid).len(), 1);
        assert!(sessions(uid)[0].starts_with("tenants/t-many-49/"));

        // The next match ends the session before.
        search(50);
        alone();
        assert_eq!(sessions(uid).len(), 1);
        assert!(sessions(uid)[0].starts_with("tenants/t-many-50/"));

        // Nor can a second player keep the first one's old sessions alive by joining each of them.
        for n in 0..3 {
            search(60 + n);
            alone();
            let made = Out::new().str(1, &sessions(uid)[0]).0;
            assert_eq!(pb::all(&join_game_session(&made, &format!("t-many-{}", 60 + n), "u-tenants2").unwrap(), 1).len(), 2);
            assert_eq!(pb::all(&join_game_session(&made, &format!("t-many-{}", 60 + n), "u-tenants2").unwrap(), 1).len(), 2, "joining again changes nothing");
            assert_eq!(sessions("u-tenants2"), sessions(uid));
        }
    }

    #[test]
    fn reap_generic_sessions_removes_member_docs_and_notifies_watchers() {
        let mut s = State::default();
        let mut gs = Session::new("t-reap", "gs-reap", "Normal8", 8);
        gs.members = vec!["u-host".into(), "u-gone".into()];
        let gone_us = user_session_id("u-gone");
        gs.docs.insert(format!("__us/{gone_us}"), Map::new());
        gs.docs.insert(format!("__pgn/All/__pus/{gone_us}"), Map::new());
        gs.disconnected.insert("u-gone".into(), 100);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        gs.watchers.push(Watcher {
            id: 1,
            uid: "u-host".into(),
            tx,
            targets: HashMap::from([("t".into(), (vec![], Some("__us".into())))]),
            pending: HashMap::new(),
        });
        s.sessions.insert("gs-reap".into(), gs);

        reap_generic_sessions(&mut s, 100 + GENERIC_RECONNECT_GRACE);
        let gs = s.sessions.get("gs-reap").expect("host keeps session alive");
        assert_eq!(gs.members, vec!["u-host"]);
        assert!(!gs.docs.contains_key(&format!("__us/{gone_us}")));
        assert!(!gs.docs.contains_key(&format!("__pgn/All/__pus/{gone_us}")));
        assert!(rx.try_recv().is_ok(), "remaining watcher should be notified");
    }
}
