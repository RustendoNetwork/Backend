//! Splatoon 3's matchmaking and what its Gamesync sessions need beyond matchmaking.rs and gamesync.rs: rooms with a host, a
//! password and flags, parties, full teams, ids the server gives each player, and the referee's verdict.
//!
//! Sessions live in matchmaking.rs's state and their documents go through gamesync.rs; a session of this game has a
//! [`Room`], which is how those two tell the games apart.
//!
//! Behaviour adapted from OpenPak's npln server (`titles/stardew-valley/npln`: sessions.go, matchmaker.go,
//! gamesync.go, referee.go, delegation.go), Copyright the OpenPak contributors, AGPL-3.0-only.

use super::{Answer, Fail, TENANT, fests, last, missing, people, rating, results, store, token};
use crate::gamesync::{self, DOC_MODIFIED};
use crate::mapvalue::{self, Map, Value};
use crate::matchmaking::{self as mm, CANCELLED, PLACING, SEARCHING, SUCCEEDED, Session, State, Ticket, user_name, user_session_id, with};
use crate::pb::{self, Out, Val, now, seconds};
use crate::{FAILED_PRECONDITION, INVALID_ARGUMENT, PERMISSION_DENIED, RESOURCE_EXHAUSTED, services};
use serde_json::{Value as Json, json};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// A session or ticket nobody uses is dropped after this.
const STALE: u64 = 600;
/// Salmon Run starts short-handed after this long.
const COOP_WAIT: Duration = Duration::from_secs(30);
/// Other public battles do after this long, if `SPLATOON3_MIN_PLAYERS` allows it: the game refuses a battle below its
/// full teams (2321-3072) without Borealis's `splatoon3_short_lobbies` patch.
const BATTLE_WAIT: Duration = Duration::from_secs(60);
const MAX_SESSION_DOCS: usize = 4096;

/// What a Splatoon 3 session has besides a [`Session`].
#[cfg_attr(test, derive(Default))]
pub struct Room {
    /// Set for a session the matcher made: tickets with this key may share it. It has no host.
    pool: Option<String>,
    open: bool,
    public: bool,
    password: String,
    /// The host left: nobody finds or joins it any more, who is in it may finish.
    closed: bool,
    /// Each member's UserDefinition without the user {2 attributes, 3 latency, 4 team}.
    definitions: HashMap<String, Vec<u8>>,
    /// Each member's station id: from 1, never another member's.
    ranks: HashMap<String, i64>,
    /// Matches not yet decided, by their verdict's path.
    matches: HashMap<String, Judged>,
    /// Final verdicts to send again: the path, how often still, and when it was last sent.
    decided: Vec<(String, u8, Instant)>,
}

impl Room {
    /// Whether players can still join this room directly (not matchmade, open, host present, not full).
    pub fn joinable(&self, members: usize, max_players: usize) -> bool {
        self.pool.is_none() && self.open && !self.closed && members < max_players
    }
}

#[cfg(test)]
pub(crate) fn test_room(pool: Option<&str>, open: bool, closed: bool) -> Room {
    Room {
        pool: pool.map(str::to_owned),
        open,
        public: true,
        password: String::new(),
        closed,
        definitions: HashMap::new(),
        ranks: HashMap::new(),
        matches: HashMap::new(),
        decided: Vec::new(),
    }
}

fn denied(why: &'static str) -> Fail {
    Fail::Status(PERMISSION_DENIED, why)
}

fn text(s: impl Into<String>) -> Value {
    Value::Str(s.into())
}

/// Players a config's session holds.
fn capacity(config: &str) -> usize {
    match config {
        c if c.contains("private_match") => 10, // eight players and two watching
        c if c.starts_with("join_room_2_") => 2,
        c if c.starts_with("join_room_8_") => 8,
        "minigame_config" => 2,
        c if c.starts_with("coop_") || c.starts_with("join_room_") => 4,
        _ => 8,
    }
}

/// Whether players who searched for `waited` start without a full session. `min_players` is for battles.
fn starts_short(config: &str, players: usize, waited: Duration, min_players: usize) -> bool {
    let (least, wait) = if config.starts_with("coop_") { (2, COOP_WAIT) } else { (min_players.max(2), BATTLE_WAIT) };
    players >= least && waited >= wait
}

/// The user a name means: `current` and nothing are the caller.
fn user<'a>(name: &'a str, caller: &'a str) -> &'a str {
    Some(last(name)).filter(|u| !u.is_empty() && *u != "current").unwrap_or(caller)
}

fn definition(ud: &[u8]) -> Vec<u8> {
    let keep = pb::decode(ud).unwrap_or_default().into_iter().filter_map(|(n, v)| match v {
        Val::Len(b) if (2..=4).contains(&n) => Some((n, b)),
        _ => None,
    });
    keep.fold(Out::new(), |o, (n, b)| o.bytes(n, b)).0
}

/// The caller's own definition among a request's.
fn own_definition(defs: &[&[u8]], uid: &str) -> Vec<u8> {
    defs.iter().find(|d| user(&pb::string(d, 1), uid) == uid).map(|d| definition(d)).unwrap_or_default()
}

fn attributes(definition: &[u8]) -> Map {
    pb::first(definition, 2).map(mapvalue::exact_map).unwrap_or_default()
}

/// The typed values a session token carries, as JSON text.
fn token_json(definition: &[u8]) -> (String, String) {
    let attributes: serde_json::Map<String, Json> = attributes(definition)
        .into_iter()
        .filter_map(|(k, v)| {
            let v = match v {
                Value::Str(s) => json!({ "type": "string", "value": s }),
                Value::Int(n) => json!({ "type": "integer", "value": n }),
                Value::Fixed64(f) => json!({ "type": "double", "value": f64::from_bits(f) }),
                Value::Bool(b) => json!({ "type": "boolean", "value": b }),
                _ => return None,
            };
            Some((k, v))
        })
        .collect();
    let latencies: serde_json::Map<String, Json> = pb::first(definition, 3)
        .map(|l| pb::all(l, 1))
        .unwrap_or_default()
        .into_iter()
        .map(|e| {
            let d = pb::first(e, 2).unwrap_or_default();
            let ns = pb::uint(d, 1).unwrap_or(0).saturating_mul(1_000_000_000).saturating_add(pb::uint(d, 2).unwrap_or(0));
            (pb::string(e, 1), json!({ "nanos": ns }))
        })
        .collect();
    (Json::Object(attributes).to_string(), json!({ "latencies": latencies }).to_string())
}

fn session_token(gs: &Session, room: &Room, uid: &str) -> String {
    let definition = room.definitions.get(uid).map(Vec::as_slice).unwrap_or_default();
    let (attr, ltcy) = token_json(definition);
    token::session(uid, &gs.id, &user_session_id(uid), &pb::string(definition, 4), &attr, &ltcy)
}

fn user_session_name(gs: &Session, uid: &str) -> String {
    format!("{}/userSessions/{}", gs.name, user_session_id(uid))
}

fn user_definition(uid: &str, definition: &[u8]) -> Out {
    Out::new().str(1, &user_name(TENANT, uid)).raw(definition)
}

/// MatchedUserSession {1 definition, 2 user session, 3 the matchmaking id token, for who may have it}
fn matched(gs: &Session, room: &Room, uid: &str, with_token: bool) -> Out {
    let definition = room.definitions.get(uid).map(Vec::as_slice).unwrap_or_default();
    let m = Out::new().msg(1, &user_definition(uid, definition)).str(2, &user_session_name(gs, uid));
    if with_token { m.str(3, &session_token(gs, room, uid)) } else { m }
}

fn user_session(gs: &Session, room: &Room, uid: &str) -> Out {
    let definition = room.definitions.get(uid).map(Vec::as_slice).unwrap_or_default();
    let mut m = Out::new().str(1, &user_session_name(gs, uid)).str(2, &user_name(TENANT, uid));
    if let Some(l) = pb::first(definition, 3) {
        m = m.bytes(3, l);
    }
    m = m.msg(4, &seconds(gs.created)).varint(5, 2).str(6, &pb::string(definition, 4));
    m.bytes(7, pb::first(definition, 2).unwrap_or_default())
}

/// A GameSession as `viewer` may see it: only a member reads the password.
fn session_message(gs: &Session, room: &Room, viewer: &str) -> Out {
    let mut m = Out::new()
        .str(1, &gs.name)
        .varint(2, gs.max_players as u64)
        .varint(3, gs.members.len() as u64)
        .varint(4, u64::from(room.open && !room.closed))
        .varint(5, u64::from(room.public));
    if !room.password.is_empty() {
        m = m.str(6, if gs.members.iter().any(|u| u == viewer) { &room.password } else { "*" });
    }
    m = m.varint(7, 2).str(8, &mm::gamesync_host()).varint(9, 443).msg(10, &seconds(gs.created)).bytes(11, &gs.attributes);
    gs.members.iter().fold(m, |m, u| m.msg(12, &user_session(gs, room, u)))
}

// ---- a session's documents

/// A member's user session document: what the server says about the player.
fn station(room: &Room, uid: &str) -> Map {
    let definition = room.definitions.get(uid).map(Vec::as_slice).unwrap_or_default();
    let mut m: Map = [
        ("uid", text(uid)),
        ("pgn", text("All")),
        ("st", Value::Int(2)),
        ("tn", text(pb::string(definition, 4))),
        ("att", Value::Map(attributes(definition))),
        ("ltc", Value::Map(Map::new())),
    ]
    .map(|(k, v)| (k.to_owned(), v))
    .into();
    station_ids(&mut m, room, uid);
    m
}

/// Pia builds its stations from these; the ones a console writes itself are placeholders (0), and a peer that reads
/// a 0 never connects (2318-1201).
fn station_ids(m: &mut Map, room: &Room, uid: &str) {
    let rank = room.ranks.get(uid).copied().unwrap_or(1);
    for k in ["ussid", "ucsid", "upcsid"] {
        m.insert(k.into(), Value::Int(rank));
    }
}

fn station_paths(uid: &str) -> [String; 2] {
    let us = user_session_id(uid);
    [format!("__us/{us}"), format!("__pgn/All/__pus/{us}")]
}

/// The room's flags {prp the properties, cp joinable, ip public, pw password, …}.
fn settings(gs: &Session, room: &Room) -> Map {
    [
        ("bfmax", Value::Int(gs.max_players.saturating_sub(3).max(1) as i64)),
        ("bfmin", Value::Int(1)),
        ("cp", Value::Bool(room.open)),
        ("ebf", Value::Bool(false)),
        ("ip", Value::Bool(room.public)),
        ("pw", text(room.password.clone())),
        ("prp", Value::Map(mapvalue::exact_map(&gs.attributes))),
    ]
    .map(|(k, v)| (k.to_owned(), v))
    .into()
}

fn address(gs: &Session) -> Map {
    [
        ("gsid", text(gs.id.clone())),
        ("addr", text(mm::gamesync_host())),
        ("p", Value::Int(443)),
        ("mcn", text(gs.config.clone())),
        ("maxu", Value::Int(gs.max_players as i64)),
    ]
    .map(|(k, v)| (k.to_owned(), v))
    .into()
}

fn count_doc(gs: &Session) -> Map {
    [("ipc".to_owned(), Value::Int(gs.members.len().max(1) as i64)), ("dpc".to_owned(), Value::Int(0))].into()
}

fn first_docs(gs: &mut Session, room: &Room) {
    let mut f = address(gs);
    f.insert("rs".into(), Value::Bytes(mm::random_bytes(32)));
    f.insert("tid".into(), text(TENANT));
    let ends = Value::Raw(Out::new().msg(6, &seconds(now() + 24 * 3600)).0);
    let docs = [
        ("__gs/f", f),
        ("__gs/m", settings(gs, room)),
        ("__gs/s", settings(gs, room)),
        ("__gs/r", count_doc(gs)),
        ("__gs/n", [("etn".to_owned(), Value::Bool(false)), ("ett".to_owned(), ends)].into()),
        ("__gs/ck", [("k".to_owned(), text(room.password.clone()))].into()),
    ];
    gs.docs = docs.map(|(k, v)| (k.to_owned(), v)).into();
}

/// A document as `reader` gets it. One that is not there still reads as something: the game takes a missing one
/// for a failure.
pub fn view(gs: &Session, path: &str, reader: &str) -> Map {
    let Some(room) = &gs.room else { return Map::new() };
    if let Some(d) = gs.docs.get(path) {
        let mut d = d.clone();
        if path == "__gs/s" {
            d.extend(station(room, reader)); // OpenPak serves the reader's own session here, Reservoir the flags
        }
        return d;
    }
    let slashed = format!("/{path}");
    if slashed.contains("/__stu/") {
        let us = last(path);
        let uid = gs.members.iter().find(|m| user_session_id(m) == us).cloned().unwrap_or_default();
        return [("suid", text(uid)), ("susid", text(us)), ("sussid", Value::Int(1)), ("suscid", Value::Int(1)), ("pl", Value::Bytes(Vec::new()))]
            .map(|(k, v)| (k.to_owned(), v))
            .into();
    }
    if slashed.contains("/__stg/") {
        let mut m = address(gs);
        m.insert("rs".into(), Value::Map(settings(gs, room)));
        return m;
    }
    [("id".to_owned(), text(""))].into()
}

/// A write adds to a document of this game, it does not replace it (`prp` one level down too): consoles send only
/// what changed.
pub fn merge(old: &mut Map, new: Map) {
    for (k, v) in new {
        match (old.get_mut(&k), v) {
            (Some(Value::Map(o)), Value::Map(n)) if k == "prp" => o.extend(n),
            (_, v) => drop(old.insert(k, v)),
        }
    }
}

/// Puts the server's own fields back into a member's document after a console wrote it.
pub fn restore(gs: &mut Session, path: &str) {
    let mut seg = path.rsplit('/');
    let (us, kind) = (seg.next().unwrap_or_default(), seg.next().unwrap_or_default());
    let (Some(room), "__us" | "__pus") = (&gs.room, kind) else { return };
    let Some(uid) = gs.members.iter().find(|m| user_session_id(m) == us) else { return };
    let Some(d) = gs.docs.get_mut(path) else { return };
    for (k, v) in station(room, uid) {
        let empty = match d.get(&k) {
            None => true,
            Some(Value::Str(s)) => k == "uid" && s.is_empty(),
            Some(Value::Map(m)) => k == "att" && m.is_empty(),
            _ => false,
        };
        if empty {
            d.insert(k, v);
        }
    }
    station_ids(d, room, uid);
}

fn put(gs: &mut Session, path: &str, doc: Map) {
    if gs.docs.get(path) != Some(&doc) {
        gs.docs.insert(path.to_owned(), doc);
        gs.updated.insert(path.to_owned(), now());
        gamesync::push(gs, path, DOC_MODIFIED);
    }
}

/// What follows from documents just written: the host's flags reach the game session, the referee answers.
pub fn after_writes(gs: &mut Session, changed: &[String], uid: &str) {
    for path in changed {
        if matches!(path.as_str(), "__gs/m" | "__stg/All") && is_host(gs, uid) {
            let doc = gs.docs.get(path).cloned().unwrap_or_default();
            let flags = match doc.get("rs") {
                Some(Value::Map(rs)) => rs.clone(),
                _ => doc,
            };
            if let Some(Value::Map(prp)) = flags.get("prp") {
                let mut all = mapvalue::exact_map(&gs.attributes);
                all.extend(prp.clone());
                gs.attributes = mapvalue::encode_map(&all).0;
            }
            if let Some(room) = &mut gs.room {
                if let Some(Value::Bool(b)) = flags.get("ip") {
                    room.public = *b;
                }
                if let Some(Value::Bool(b)) = flags.get("cp") {
                    room.open = *b;
                }
                if let Some(Value::Str(p)) = flags.get("pw") {
                    room.password.clone_from(p);
                }
            }
        }
        referee(gs, path, uid);
    }
}

fn is_host(gs: &Session, uid: &str) -> bool {
    gs.members.first().is_some_and(|h| h == uid)
}

/// Whether this member may make these writes: the verdict is the server's, a player's own documents are theirs
/// (the host may write a member's station).
fn may_write(gs: &Session, uid: &str, writes: &[&[u8]]) -> Result<(), Fail> {
    if gs.docs.len() + writes.len() > MAX_SESSION_DOCS {
        return Err(Fail::Status(RESOURCE_EXHAUSTED, "too many documents in this session"));
    }
    let us = user_session_id(uid);
    for w in writes {
        let path = gamesync::write_path(w).ok_or(Fail::Status(INVALID_ARGUMENT, "not a write"))?;
        let seg: Vec<&str> = path.split('/').collect();
        if seg.contains(&"@@RefereeResult") {
            return Err(denied("the verdict is the server's"));
        }
        let after = |name: &str| seg.windows(2).find(|w| w[0] == name).map(|w| w[1]);
        if after("__us").or(after("__pus")).is_some_and(|o| o != us) && !is_host(gs, uid) {
            return Err(denied("another member's document"));
        }
        let judged = seg.iter().any(|s| matches!(*s, "@@RefereeReport" | "@@Profile"));
        if judged && after("User").is_some_and(|o| o != us && o != uid) {
            return Err(denied("another member's document"));
        }
    }
    Ok(())
}

/// A player's stream ended, and with it their place in the session.
pub fn left(s: &mut State, sid: &str, uid: &str) {
    let Some(gs) = s.sessions.get_mut(sid) else { return };
    if gs.watchers.iter().any(|w| w.uid == uid) {
        return; // they came back on another stream before this one ended
    }
    let was_host = is_host(gs, uid);
    gs.members.retain(|m| m != uid);
    let [us, pus] = station_paths(uid);
    gs.docs.remove(&format!("__pgn/All/__stu/{}", user_session_id(uid)));
    for path in [us, pus] {
        if gs.docs.remove(&path).is_some() {
            gamesync::push(gs, &path, DOC_MODIFIED);
        }
    }
    let count = count_doc(gs);
    put(gs, "__gs/r", count);
    let Some(room) = &mut gs.room else { return };
    room.definitions.remove(uid);
    room.ranks.remove(uid);
    room.closed |= was_host && room.pool.is_none();
    tracing::info!("npln splatoon3: {uid} left {sid} ({} still in it)", gs.members.len());
    if gs.members.is_empty() {
        s.sessions.remove(sid);
    }
    s.gamesync_tokens.retain(|_, t| !(t.session == sid && t.uid == uid));
}

// ---- referee

/// The fields of a request or report that belong in the verdict.
const VERDICT: &str = " bankara_open_schedule_id boss_id challenge_grade_point color_pattern competition_type coop_mode danger_rate deemed_result \
    est_mmr_team1 est_mmr_team2 est_mmr_team3 event_detail event_parameter event_type event_type_id fest_id fest_match_type \
    fest_region fest_resource_id game_mode game_rule golden_ikura_num ikura_num is_thanks job_id job_type job_type_string \
    kuma_weapons league_part_id main_weapons mm_region mode parent_npln_user_id personal_result player_info scenario \
    scenario_code schedule_stage season_id seed shift_id shift_time smell_num stage tag_id team_result teams tournament_id \
    users version ";

/// What a match's consoles have said of it, each under the player whose console wrote it.
#[derive(Default)]
struct Judged {
    /// Who was in the session at the first request, and when that was.
    players: Vec<String>,
    started: u64,
    /// The teams and the rule, from the requests.
    claims: Vec<(String, (Value, String))>,
    reports: Vec<(String, Map)>,
    /// The first report's time.
    since: Option<Instant>,
}

/// How long the reports still missing are waited for: once most players agree (some fields of a player only their own
/// console reports), once half the players' are in, and before that.
const REPORT_WAIT: [Duration; 3] = [Duration::from_secs(2), Duration::from_secs(5), Duration::from_secs(20)];

/// How often a final verdict is sent again, a second apart. The report that decides a match gets its verdict before its
/// own write is answered; the console that sent it left with a communication error 30 seconds later (one log, not proven).
/// Nextendo's server repeats it three times too.
const REPEATS: u8 = 3;

/// What most players said, once more than half of `all` said the same.
fn majority<T: Clone + PartialEq>(said: &[(String, T)], all: usize) -> Option<T> {
    said.iter().map(|(_, c)| c).find(|c| said.iter().filter(|(_, o)| o == *c).count() * 2 > all).cloned()
}

fn say<T>(said: &mut Vec<(String, T)>, uid: &str, what: T) {
    match said.iter_mut().find(|(u, _)| u == uid) {
        Some(s) => s.1 = what,
        None => said.push((uid.to_owned(), what)),
    }
}

/// The game waits for the server's word at both ends of a match. Every console writes `…/@@RefereeRequest/<id>`; the
/// verdict `…/@@RefereeResult/<id>` says accepted (-1), kick off (0) once a console has written its `@@Profile`,
/// and decided (1) once the `@@RefereeReport/<id>/User/<member>` documents settle it ([`judge`]).
fn referee(gs: &mut Session, path: &str, uid: &str) {
    if path.contains("@@Profile/") {
        let waiting: Vec<(String, Map)> = gs
            .docs
            .iter()
            .filter(|(p, d)| p.contains("@@RefereeResult/") && d.get("status") == Some(&Value::Int(-1)))
            .map(|(p, d)| (p.clone(), d.clone()))
            .collect();
        for (p, mut d) in waiting {
            d.insert("status".into(), Value::Int(0));
            tracing::info!("npln splatoon3: match in {} kicks off", gs.id);
            put(gs, &p, d);
        }
        return;
    }
    let part = |kind: &str| path.split_once(kind).map(|(prefix, rest)| (prefix, rest.split('/').next().unwrap_or_default()));
    let (request, report) = (part("@@RefereeRequest/"), part("@@RefereeReport/"));
    let Some((prefix, id)) = request.or(report).filter(|(_, id)| !id.is_empty()) else { return };
    let Some(written) = gs.docs.get(path).cloned() else { return };
    let result = format!("{prefix}@@RefereeResult/{id}");
    let mut v = gs.docs.get(&result).cloned().unwrap_or_default();
    let status = v.get("status").and_then(Value::int);
    if status == Some(1) {
        return;
    }
    let players = gs.members.clone();
    let claim = (written.get("teams").cloned().unwrap_or_else(|| teams(gs, &written)), written.get("game_rule").map(Value::text).unwrap_or_default());
    let Some(room) = &mut gs.room else { return };
    let judged = room.matches.entry(result.clone()).or_insert_with(|| Judged { players, started: store::now(), ..Judged::default() });
    if report.is_some() {
        judged.since.get_or_insert_with(Instant::now);
        say(&mut judged.reports, uid, written);
        judge(gs, &result);
        return;
    }
    say(&mut judged.claims, uid, claim);
    v.extend(written.into_iter().filter(|(k, _)| VERDICT.contains(&format!(" {k} "))));
    complete(gs, id, &mut v);
    // a second console's request must not take a match that has started back to -1
    v.insert("status".into(), Value::Int(status.unwrap_or(-1)));
    put(gs, &result, v);
}

/// Decides a match when more than half its players report the same result, so that one modified game cannot. Without
/// that it is decided too, by the largest group (the game would wait for ever), but rates nobody.
fn judge(gs: &mut Session, result: &str) {
    let Some(judged) = gs.room.as_ref().and_then(|r| r.matches.get(result)) else { return };
    let Some(since) = judged.since else { return };
    // of `personal_result` only who played for whom, and of a versus result only who won: the consoles need not have
    // counted the rest alike
    let core = |r: &Map| {
        let won = results::winner(r.get("team_result")).map(Value::Int).or_else(|| r.get("team_result").cloned());
        [won, r.get("golden_ikura_num").cloned(), results::sides(r).map(Value::Map)]
    };
    let said: Vec<_> = judged.reports.iter().map(|(u, r)| (u.clone(), core(r))).collect();
    let agreed = majority(&said, judged.players.len());
    let here = gs.members.iter().filter(|m| said.iter().any(|(u, _)| u == *m)).count();
    let wait = REPORT_WAIT[if agreed.is_some() { 0 } else { 1 + usize::from(here * 2 < gs.members.len()) }];
    if here < gs.members.len() && since.elapsed() < wait {
        return;
    }
    let votes = |c| said.iter().filter(|(_, o)| o == c).count();
    // the first of the largest groups
    let Some((_, chosen)) = said.iter().rev().max_by_key(|(_, c)| votes(c)) else { return };
    let others: Vec<&str> = said.iter().filter(|(_, c)| c != chosen).map(|(u, _)| u.as_str()).collect();
    tracing::info!("npln splatoon3: verdict in {}: {} of {} players agree; reported otherwise: {others:?}", gs.id, votes(chosen), judged.players.len());
    let reports: Vec<&Map> = judged.reports.iter().map(|(_, r)| r).filter(|r| core(r) == *chosen).collect();
    let report = reports.first().copied().cloned().unwrap_or_default();
    let mut v = gs.docs.get(result).cloned().unwrap_or_default();
    v.extend(report.into_iter().filter(|(k, _)| VERDICT.contains(&format!(" {k} "))));
    let coop = is_coop(gs, &v);
    v.extend(results::personal(&reports, results::winner(v.get("team_result")), coop).map(|p| ("personal_result".to_owned(), p)));
    complete(gs, last(result), &mut v);
    v.insert("status".into(), Value::Int(1));
    let counts = agreed.is_some() && gs.room.as_ref().is_some_and(|r| r.pool.is_some());
    let event = match gs.config.as_str() {
        _ if !counts => "",
        c if c.starts_with("coop_bigrun") => "BigRun",
        c if c.starts_with("coop_team_contest") => "TeamContest",
        c if c.starts_with("fest_match_tricolor") => "Tricolor",
        c if c.starts_with("fest_match_challenge") => "Challenge",
        c if c.starts_with("fest_match_") => "Regular",
        _ => "",
    };
    let players = judged.players.clone();
    results::add(results::Played { id: last(result).to_owned(), started: judged.started, players, verdict: v.clone(), coop, event });
    if agreed.is_some() {
        match to_rate(gs, judged, &v) {
            Ok(Some(m)) => rating::add(m),
            Ok(None) => {}
            Err(why) => tracing::warn!("npln splatoon3: match in {} not rated: {why}", gs.id),
        }
    }
    put(gs, result, v);
    if let Some(room) = &mut gs.room {
        room.matches.remove(result);
        room.decided.push((result.to_owned(), REPEATS, Instant::now()));
    }
}

fn repeat_verdicts(gs: &mut Session) {
    let Some(room) = &mut gs.room else { return };
    let mut due = Vec::new();
    for (path, left, sent) in room.decided.iter_mut().filter(|d| d.2.elapsed() >= Duration::from_secs(1)) {
        (*left, *sent) = (*left - 1, Instant::now());
        due.push(path.clone());
    }
    room.decided.retain(|d| d.1 > 0);
    due.iter().for_each(|p| gamesync::push(gs, p, DOC_MODIFIED));
}

/// The match as the ratings need it; None for the kinds that are not rated (private, co-op, Splatfest).
fn to_rate(gs: &Session, judged: &Judged, verdict: &Map) -> Result<Option<rating::Match>, &'static str> {
    let made_here = gs.room.as_ref().is_some_and(|r| r.pool.is_some());
    if !made_here || !["regular_match", "bankara_match", "x_match", "league_match"].iter().any(|c| gs.config.contains(c)) {
        return Ok(None);
    }
    let (teams, rule): (Vec<_>, Vec<_>) = judged.claims.iter().map(|(u, (t, r))| ((u.clone(), t.clone()), (u.clone(), r.clone()))).unzip();
    let challenge = gs.config.contains("league_match").then_some(judged.started / 1_000_000_000);
    let rule = if challenge.is_some() {
        "" // a Challenge has one rule, and one rating
    } else {
        let rule = majority(&rule, judged.players.len()).ok_or("the players do not agree on the rule")?;
        rating::rule(&rule).ok_or("unknown game_rule")?
    };
    // who really played for whom, once the results say so
    let teams = match results::sides(verdict) {
        Some(sides) => {
            let mut teams = Map::new();
            for p in &judged.players {
                let Some(slot) = sides.get(&user_session_id(p)).and_then(Value::int) else { continue };
                if let Value::List(l) = teams.entry(format!("team{slot}")).or_insert_with(|| Value::List(Vec::new())) {
                    l.push(text(p.clone()));
                }
            }
            Value::Map(teams)
        }
        None => majority(&teams, judged.players.len()).ok_or("the players do not agree on the teams")?,
    };
    let Value::Map(teams) = teams else { return Err("unknown shape of teams") };
    let list = |t: &Value| if let Value::List(l) = t { l.iter().map(Value::text).collect() } else { Vec::new() };
    let teams: Vec<(String, Vec<String>)> = teams.iter().map(|(n, t)| (n.clone(), list(t))).filter(|(_, t)| !t.is_empty()).collect();
    let [a, b] = <[_; 2]>::try_from(teams).map_err(|_| "not two teams")?;
    let mut all: Vec<&String> = a.1.iter().chain(&b.1).collect();
    all.sort();
    all.dedup();
    if all.len() != a.1.len() + b.1.len() || !all.iter().all(|u| judged.players.contains(u)) {
        return Err("teams of players who are not in this match");
    }
    let winner = verdict.get("team_result").and_then(|r| rating::winner(r, [&a.0, &b.0])).ok_or("no winner in team_result")?;
    Ok(Some(rating::Match { teams: [a.1, b.1], winner, rule, x: gs.config.contains("x_match"), challenge }))
}

/// Whether a request or report is of a Salmon Run shift: only those have these fields.
fn is_coop(gs: &Session, v: &Map) -> bool {
    gs.config.starts_with("coop_") || ["challenge_grade_point", "coop_mode", "job_id", "scenario", "shift_id", "shift_time"].iter().any(|k| v.contains_key(*k))
}

/// Adds what every verdict has.
fn complete(gs: &Session, id: &str, v: &mut Map) {
    v.insert("request_id".into(), text(id));
    v.insert("trace_id".into(), text(gs.id.replace('-', "")));
    if is_coop(gs, v) {
        // Nintendo's has no season, event or teams
        v.entry("users".into()).or_insert_with(|| Value::List(gs.members.iter().map(|m| text(m.clone())).collect()));
        return;
    }
    v.entry("season_id".into()).or_insert(Value::Int(super::schedule::SEASON as i64));
    for k in ["fest_id", "league_part_id", "tournament_id"] {
        v.entry(k.into()).or_insert_with(|| text(""));
    }
    if !v.contains_key("teams") {
        let made = teams(gs, v);
        v.insert("teams".into(), made);
    }
    if !v.contains_key("users") {
        // one entry per player: the game compares the count
        let all = match &v["teams"] {
            Value::Map(t) => t.values().filter_map(|t| if let Value::List(l) = t { Some(l.clone()) } else { None }).flatten().collect(),
            _ => Vec::new(),
        };
        v.insert("users".into(), Value::List(all));
    }
}

/// Teams for a match whose request names none, in the order the players came.
fn teams(gs: &Session, v: &Map) -> Value {
    let named = |k: &str| v.get(k).map(Value::text).unwrap_or_default();
    let coop = is_coop(gs, v);
    let tricolor = gs.config.to_lowercase().contains("tricolor")
        || ["game_mode", "mode", "game_rule", "event_type"].iter().any(|k| named(k).to_lowercase().contains("tricolor"));
    let mut t = [Vec::new(), Vec::new(), Vec::new()];
    // the matcher put a Splatfest's players in their teams
    let given = |uid: &str| {
        let definition = gs.room.as_ref().filter(|_| gs.config.starts_with("fest_match_"))?.definitions.get(uid)?;
        pb::string(definition, 4).strip_prefix("team")?.parse::<usize>().ok().filter(|n| (1..=3).contains(n))
    };
    for (i, uid) in gs.members.iter().enumerate() {
        let team = match i {
            _ if given(uid).is_some() => given(uid).unwrap_or(1) - 1,
            _ if coop => 0,
            0..2 if tricolor => 0,
            2..6 if tricolor => 1,
            _ if tricolor => 2,
            _ => i % 2,
        };
        t[team].push(text(uid.clone()));
    }
    Value::Map((1..).zip(t).map(|(n, t)| (format!("team{n}"), Value::List(t))).collect())
}

// ---- Gamesync calls

/// IssueToken and RefreshToken {2 the matchmaking id token, or the session token}: None when it is not one of this
/// game's.
pub fn issue_token(request: &[u8]) -> Option<Answer> {
    let claims = token::verify(&pb::string(request, 2), token::SESSION)?;
    let (uid, sid) = (claims["sub"].as_str()?.to_owned(), claims["gamesync"]["gsid"].as_str()?.to_owned());
    Some(with(|s| {
        let member = s.sessions.get_mut(&sid).filter(|gs| gs.members.contains(&uid));
        let Some(gs) = member else { return Err(Fail::Status(FAILED_PRECONDITION, "no longer in this game session")) };
        let Some(room) = &gs.room else { return Err(Fail::Status(FAILED_PRECONDITION, "not a session of this game")) };
        let (token, doc) = (session_token(gs, room, &uid), station(room, &uid));
        for path in station_paths(&uid) {
            if !gs.docs.contains_key(&path) {
                put(gs, &path, doc.clone());
            }
        }
        s.gamesync_tokens.insert(token.clone(), mm::GamesyncToken::new(&sid, &uid));
        tracing::info!("npln splatoon3: Gamesync token for {uid}");
        let t = Out::new().str(1, &pb::string(request, 1)).str(2, &token).str(3, &token).msg(4, &seconds(token::TTL));
        Ok(Out::new().msg(1, &t).0)
    }))
}

/// Gamesync's calls by a member of `sid`, on their session token.
pub fn gamesync(method: &str, request: &[u8], bearer: &str) -> Option<Answer> {
    let gone = Fail::Status(FAILED_PRECONDITION, "no game session for this token");
    let Some((sid, uid)) = gamesync::session_of(bearer) else { return Some(Err(gone)) };
    let read = |name: &str| {
        with(|s| {
            let gs = s.sessions.get(&sid)?;
            let path = gamesync::strip_docs(name);
            Some((gs.docs.contains_key(path), gamesync::document(gs, path, &uid)))
        })
    };
    Some(match method {
        "GetDocument" => read(&pb::string(request, 1)).map(|(_, d)| d.0).ok_or(gone),
        "ReadDocuments" => {
            let docs = pb::all(request, 1).into_iter().map(|n| (String::from_utf8_lossy(n).into_owned(), read(&String::from_utf8_lossy(n))));
            let results = docs.fold(Out::new(), |o, (name, d)| match d {
                Some((true, d)) => o.msg(1, &Out::new().msg(1, &d)),
                _ => o.msg(1, &Out::new().str(2, &name)),
            });
            Ok(results.msg(2, &seconds(now())).0)
        }
        "ListDocuments" => {
            let parent = format!("{}/", gamesync::strip_docs(&pb::string(request, 1)).trim_end_matches('/'));
            Ok(with(|s| {
                let Some(gs) = s.sessions.get(&sid) else { return Vec::new() };
                let direct = gs.docs.keys().filter(|p| p.strip_prefix(&parent).is_some_and(|r| !r.contains('/')));
                direct.fold(Out::new(), |o, p| o.msg(1, &gamesync::document(gs, p, &uid))).0
            }))
        }
        "WriteDocuments" | "CommitTransaction" | "LazyWriteDocuments" => {
            let lazy = method == "LazyWriteDocuments";
            // a lazy write is {1 merge | 2 transform}, a write {… 2 merge, 3 transform …}
            let request = if lazy {
                let shifted = pb::all(request, 1).into_iter().filter_map(|w| match pb::decode(w)?.into_iter().next()? {
                    (n @ (1 | 2), Val::Len(b)) => Some(Out::new().bytes(n + 1, b)),
                    _ => None,
                });
                shifted.fold(Out::new(), |o, w| o.msg(1, &w)).0
            } else {
                request.to_vec()
            };
            let mut writes = pb::all(&request, 1);
            for set in pb::all(&request, 2).into_iter().flat_map(|op| pb::all(op, 1)) {
                writes.extend(pb::all(set, 1).into_iter().flat_map(|d| pb::all(d, 2)));
            }
            let allowed = with(|s| s.sessions.get(&sid).map_or(Err(denied("no game session")), |gs| may_write(gs, &uid, &writes)));
            allowed.and_then(|()| gamesync::write_documents(bearer, &request).map_err(|(code, why)| Fail::Status(code, why))).map(|r| match lazy {
                true => Out::new().msg(1, &seconds(now())).0,
                false => r,
            })
        }
        // shortcut: a transaction reads and writes like plain calls; keep read versions if two consoles ever race
        "BeginTransaction" => Ok(Out::new().bytes(1, &mm::random_bytes(16)).0),
        "RollbackTransaction" => Ok(Vec::new()),
        _ => return None,
    })
}

// ---- matchmaking calls

fn new_session(s: &mut State, config: &str, members: Vec<(String, Vec<u8>)>, properties: Map, room: Room) -> String {
    let id = super::uuid();
    let mut gs = Session::new(TENANT, &id, config, capacity(config));
    gs.attributes = mapvalue::encode_map(&properties).0;
    let mut room = room;
    for (uid, definition) in members {
        seat(&mut gs, &mut room, uid, definition);
    }
    first_docs(&mut gs, &room);
    gs.room = Some(room);
    s.sessions.insert(id.clone(), gs);
    id
}

/// Gives a player a place, with a station id above everyone's.
fn seat(gs: &mut Session, room: &mut Room, uid: String, definition: Vec<u8>) {
    if !gs.members.contains(&uid) {
        gs.members.push(uid.clone());
        room.ranks.insert(uid.clone(), room.ranks.values().max().unwrap_or(&0) + 1);
    }
    room.definitions.insert(uid, definition);
}

fn config_properties(config: &str) -> [(String, Value); 2] {
    // both are the backend's own; the game looks for them
    [("_BaseConfigName".to_owned(), text(config)), ("_AliasSuffix".to_owned(), text(""))]
}

fn config_name(config: &str) -> String {
    format!("tenants/{TENANT}/matchmakingConfigs/{config}")
}

/// CreateGameSessionCreationTicket: a room of the caller's.
fn create_room(request: &[u8], uid: &str) -> Answer {
    let ticket = pb::first(request, 2).unwrap_or_default();
    let config = last(&pb::string(ticket, 2)).to_owned();
    let wanted = pb::first(ticket, 6).unwrap_or_default();
    let definition = own_definition(&pb::all(ticket, 3), uid);
    let mut properties = pb::first(wanted, 11).map(mapvalue::exact_map).unwrap_or_default();
    properties.extend(config_properties(&config));
    let name = format!("tenants/{TENANT}/gameSessionCreationTickets/{}", super::uuid());
    with(|s| {
        // one room per host: a console that left without a word makes a new one
        s.sessions.retain(|_, gs| !(gs.room.as_ref().is_some_and(|r| r.pool.is_none()) && is_host(gs, uid)));
        let room = Room {
            pool: None,
            open: true,
            public: !config.starts_with("Friend"),
            password: pb::string(wanted, 6),
            closed: false,
            definitions: HashMap::new(),
            ranks: HashMap::new(),
        matches: HashMap::new(),
        decided: Vec::new(),
        };
        let id = new_session(s, &config, vec![(uid.to_owned(), definition.clone())], properties, room);
        if let (Some(n), Some(gs)) = (pb::uint(wanted, 2), s.sessions.get_mut(&id)) {
            gs.max_players = (n as usize).clamp(1, gs.max_players);
        }
        tracing::info!("npln splatoon3: {uid} makes a room {id} ({config})");
        s.creation_tickets.insert(last(&name).to_owned(), (name.clone(), id));
    });
    let mut reply = Out::new().str(1, &name).str(2, &config_name(&config)).msg(3, &user_definition(uid, &definition)).varint(4, 1);
    if let Some(p) = pb::first(wanted, 11) {
        reply = reply.msg(6, &Out::new().bytes(11, p)); // a pending ticket already shows what was asked
    }
    Ok(reply.0)
}

/// TrackGameSessionCreationTicket, a stream: pending, then the room.
pub fn track_room(request: &[u8], uid: &str) -> Result<[Vec<u8>; 2], Fail> {
    let name = pb::string(request, 1);
    with(|s| {
        let found = s.creation_tickets.get(last(&name)).and_then(|(name, sid)| Some((name, s.sessions.get(sid)?)));
        let Some((name, gs)) = found else { return Err(Fail::Missing("GameSessionCreationTicket", name.clone())) };
        let room = gs.room.as_ref().filter(|_| is_host(gs, uid)).ok_or(denied("not your ticket"))?;
        let base = |state| {
            let definition = room.definitions.get(uid).map(Vec::as_slice).unwrap_or_default();
            Out::new().str(1, name).str(2, &config_name(&gs.config)).msg(3, &user_definition(uid, definition)).varint(4, state)
        };
        let done = gs.members.iter().fold(base(2), |o, m| o.msg(5, &matched(gs, room, m, m == uid)));
        Ok([base(1).0, done.msg(6, &session_message(gs, room, uid)).0])
    })
}

fn cancel_room(request: &[u8], uid: &str) -> Answer {
    let name = pb::string(request, 1);
    with(|s| {
        if let Some((_, sid)) = s.creation_tickets.get(last(&name)).cloned() {
            if s.sessions.get(&sid).is_some_and(|gs| is_host(gs, uid)) {
                s.sessions.remove(&sid);
                s.creation_tickets.remove(last(&name));
            }
        }
    });
    Ok(Vec::new())
}

/// Whether these two are in a session together, which a party's leader may take for the others' consent.
fn together(s: &State, a: &str, b: &str) -> bool {
    s.sessions.values().any(|gs| gs.room.is_some() && gs.members.iter().any(|m| m == a) && gs.members.iter().any(|m| m == b))
}

/// CreateMatchmakingTicket {2 ticket {2 config, 4 repeated definition}, 3 delegation tokens}, for the caller alone
/// or for a party of up to four.
fn create_ticket(request: &[u8], uid: &str) -> Answer {
    let ticket = pb::first(request, 2).unwrap_or_default();
    let config = last(&pb::string(ticket, 2)).to_owned();
    let defs = pb::all(ticket, 4);
    if config.is_empty() || defs.is_empty() || defs.len() > 4.min(capacity(&config)) {
        return Err(Fail::Status(INVALID_ARGUMENT, "a ticket names a config and one to four players"));
    }
    let mut party: Vec<(String, Vec<u8>)> = Vec::new();
    for d in defs {
        let u = user(&pb::string(d, 1), uid).to_owned();
        if party.iter().any(|(p, _)| *p == u) {
            return Err(Fail::Status(INVALID_ARGUMENT, "a player is named twice"));
        }
        party.push((u, definition(d)));
    }
    if !party.iter().any(|(u, _)| u == uid) {
        return Err(denied("a ticket includes its caller"));
    }
    let consent = token::delegators(&pb::all(request, 3), uid);
    with(|s| {
        if party.iter().any(|(u, _)| u != uid && !consent.contains(u) && !together(s, uid, u)) {
            return Err(denied("a party member has not agreed"));
        }
        for t in s.tickets.values_mut().filter(|t| t.tenant == TENANT && t.uid == uid && t.status == SEARCHING) {
            t.status = CANCELLED;
            t.version += 1;
        }
        let id = super::uuid();
        let body = party.iter().fold(Out::new().str(2, &config_name(&config)), |o, (u, d)| o.msg(4, &user_definition(u, d)));
        tracing::info!("npln splatoon3: {uid} searches {config} with {} player(s)", party.len());
        let t = Ticket {
            name: format!("tenants/{TENANT}/matchmakingTickets/{id}"),
            uid: uid.to_owned(),
            players: party.iter().map(|(u, _)| u.clone()).collect(),
            tenant: TENANT.to_owned(),
            config,
            body: body.0,
            attributes: Vec::new(),
            created: Instant::now(),
            status: SEARCHING,
            version: 0,
            session: None,
            placed: None,
            tracked: false,
        };
        let reply = Out::new().str(1, &t.name).raw(&t.body).varint(5, t.status).0;
        s.tickets.insert(id, t);
        Ok(reply)
    })
}

/// A ticket's players and their definitions.
fn party(t: &Ticket) -> Vec<(String, Vec<u8>)> {
    pb::all(&t.body, 4).into_iter().map(|d| (last(&pb::string(d, 1)).to_owned(), definition(d))).collect()
}

/// Tickets that may share a session: the same mode, and the same rotation, region, division, shift or fest.
fn pool_key(t: &Ticket) -> String {
    const KEYS: [&str; 10] =
        ["MatchingKey", "match_hash", "x_rank_region", "fest_id", "tournament_id", "game_mode", "game_rule", "fest_region", "shift_id", "league_part_id"];
    let a = party(t).first().map(|(_, d)| attributes(d)).unwrap_or_default();
    KEYS.iter().fold(t.config.clone(), |k, n| format!("{k}\n{}", a.get(*n).map(Value::text).unwrap_or_default()))
}

/// A ticket in a Splatfest's queue: its id, the Splatfest team of its players and how many they are.
type FestTicket = (String, usize, usize);

/// Who starts a Splatfest battle, with each ticket's slot (1 to 3), out of these tickets, the oldest first. Four of a
/// team play four of another, or of their own when no other has four; in a Tricolor battle four of the `defender` play
/// two of each other team, who are slots 1 and 3. Tickets that are `apart` do not meet, on one side or two.
fn fest_sides(tickets: &[FestTicket], defender: Option<usize>, apart: impl Fn(&str, &str) -> bool) -> Option<Vec<(String, usize)>> {
    let mut chosen: Vec<(String, usize)> = Vec::new();
    let mut side = |slot: usize, team: usize, size: usize| {
        let (mut left, mut picked) = (size, Vec::<(String, usize)>::new());
        for (id, of, n) in tickets {
            if *of == team && *n <= left && !chosen.iter().chain(&picked).any(|(c, _)| c == id || apart(c, id)) {
                left -= n;
                picked.push((id.clone(), slot));
            }
        }
        let full = left == 0;
        if full {
            chosen.extend(picked);
        }
        full
    };
    let mut teams: Vec<usize> = Vec::new();
    tickets.iter().for_each(|(_, t, _)| if !teams.contains(t) { teams.push(*t) });
    let whole = match defender {
        Some(d) => (0..3).filter(|t| *t != d).zip([1, 3]).all(|(t, slot)| side(slot, t, 2)) && side(2, d, 4),
        None => {
            let first = teams.iter().copied().find(|t| side(1, *t, 4));
            first.is_some_and(|f| teams.iter().copied().filter(|t| *t != f).chain([f]).any(|t| side(2, t, 4)))
        }
    };
    whole.then_some(chosen)
}

/// A definition with the slot its player is given.
fn in_slot(definition: &[u8], slot: usize) -> Vec<u8> {
    let rest = pb::decode(definition).unwrap_or_default().into_iter().filter_map(|(n, v)| if let (2 | 3, Val::Len(b)) = (n, v) { Some((n, b)) } else { None });
    rest.fold(Out::new(), |o, (n, b)| o.bytes(n, b)).str(4, &format!("team{slot}")).0
}

/// One matcher pass over this game's tickets, and the end of what nobody uses.
pub fn match_pass(s: &mut State) -> Vec<String> {
    let mut log = Vec::new();
    let min_players = crate::env_opt("SPLATOON3_MIN_PLAYERS").and_then(|n| n.trim().parse().ok()).unwrap_or(8);
    for gs in s.sessions.values_mut() {
        let open: Vec<String> = gs.room.iter().flat_map(|r| r.matches.keys().cloned()).collect();
        open.iter().for_each(|m| judge(gs, m));
        repeat_verdicts(gs);
    }
    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    for (id, t) in s.tickets.iter().filter(|(_, t)| t.tenant == TENANT && t.status == SEARCHING && t.tracked) {
        groups.entry(pool_key(t)).or_default().push(id.clone());
    }
    for (key, mut ids) in groups {
        ids.sort_by_key(|id| s.tickets[id].created);
        let config = s.tickets[&ids[0]].config.clone();
        let size = capacity(&config);
        if config.starts_with("join_room_") {
            // a party gathers here: the first player waits in it for the others
            for id in ids {
                let players = party(&s.tickets[&id]);
                let fits = |gs: &&mut Session| {
                    gs.room.as_ref().is_some_and(|r| r.pool.as_ref() == Some(&key) && r.open)
                        && gs.members.len() + players.iter().filter(|(u, _)| !gs.members.contains(u)).count() <= gs.max_players
                };
                let found = s.sessions.values_mut().find(fits).map(|gs| {
                    let mut room = gs.room.take().expect("checked above");
                    players.iter().for_each(|(u, d)| seat(gs, &mut room, u.clone(), d.clone()));
                    gs.room = Some(room);
                    let count = count_doc(gs);
                    put(gs, "__gs/r", count);
                    gs.id.clone()
                });
                let sid = found.unwrap_or_else(|| new_pool(s, &config, &key, players));
                place(s, &id, &sid);
            }
            continue;
        }
        if config.starts_with("fest_match_") {
            let tricolor = config.starts_with("fest_match_tricolor");
            let defender = if tricolor { fests::defender() } else { None };
            while !tricolor || defender.is_some() {
                let team = |p: &[(String, Vec<u8>)]| fests::team(&p[0].0, &attributes(&p[0].1));
                let sides = s.turns(&ids).find_map(|ids| {
                    let waiting: Vec<FestTicket> = ids.into_iter().map(|id| (party(&s.tickets[&id]), id)).map(|(p, id)| (id, team(&p), p.len())).collect();
                    fest_sides(&waiting, defender, |a, b| s.apart(a, b))
                });
                let Some(sides) = sides else { break };
                let players = sides.iter().flat_map(|(id, slot)| party(&s.tickets[id]).into_iter().map(|(u, d)| (u, in_slot(&d, *slot)))).collect::<Vec<_>>();
                log.push(format!("splatoon3: {} players start {config}", players.len()));
                let sid = new_pool(s, &config, &key, players);
                sides.iter().for_each(|(t, _)| place(s, t, &sid));
                ids.retain(|id| !sides.iter().any(|(c, _)| c == id));
            }
            continue;
        }
        loop {
            let start = s.turns(&ids).find_map(|ids| {
                let (mut chosen, mut players): (Vec<String>, Vec<(String, Vec<u8>)>) = Default::default();
                for id in ids {
                    let p = party(&s.tickets[&id]);
                    let twice = p.iter().any(|(u, _)| players.iter().any(|(q, _)| q == u));
                    if players.len() + p.len() <= size && !twice && !chosen.iter().any(|c| s.apart(c, &id)) {
                        players.extend(p);
                        chosen.push(id);
                    }
                }
                let short = || starts_short(&config, players.len(), s.tickets[&chosen[0]].created.elapsed(), min_players);
                (players.len() >= size || !chosen.is_empty() && short()).then_some((chosen, players))
            });
            let Some((chosen, players)) = start else { break };
            log.push(format!("splatoon3: {} players start {config}", players.len()));
            let sid = new_pool(s, &config, &key, players);
            chosen.iter().for_each(|t| place(s, t, &sid));
            ids.retain(|id| !chosen.contains(id));
            if ids.is_empty() {
                break;
            }
        }
    }
    let old = now().saturating_sub(STALE);
    s.sessions.retain(|_, gs| gs.room.is_none() || !gs.watchers.is_empty() || gs.created > old);
    s.tickets.retain(|_, t| t.tenant != TENANT || t.status == SEARCHING && t.tracked || t.created.elapsed().as_secs() < STALE);
    let sessions = &s.sessions;
    s.creation_tickets.retain(|_, (_, sid)| sessions.contains_key(sid));
    s.gamesync_tokens.retain(|_, t| t.until > now() && sessions.contains_key(&t.session));
    log
}

fn new_pool(s: &mut State, config: &str, key: &str, players: Vec<(String, Vec<u8>)>) -> String {
    let room = Room {
        pool: Some(key.to_owned()),
        open: true,
        public: true,
        password: String::new(),
        closed: false,
        definitions: HashMap::new(),
        ranks: HashMap::new(),
        matches: HashMap::new(),
        decided: Vec::new(),
    };
    new_session(s, config, players, config_properties(config).into(), room)
}

fn place(s: &mut State, ticket: &str, sid: &str) {
    if let Some(t) = s.tickets.get_mut(ticket) {
        t.status = PLACING;
        t.placed = Some(Instant::now());
        t.session = Some(sid.to_owned());
        t.version += 1;
    }
}

/// Marks a ticket watched or not (only watched ones are matched: a player who is gone must not take a place). False
/// when it is not the caller's.
pub fn track_ticket(request: &[u8], uid: &str, on: bool) -> bool {
    let name = pb::string(request, 1);
    with(|s| s.tickets.get_mut(last(&name)).filter(|t| t.uid == uid).map(|t| t.tracked = on)).is_some()
}

/// (the ticket's message for its owner, its version, whether that is the last one)
pub fn ticket_now(request: &[u8], uid: &str) -> Option<(Vec<u8>, u64, bool)> {
    let name = pb::string(request, 1);
    let included: Vec<String> = pb::all(request, 2).into_iter().map(|u| last(&String::from_utf8_lossy(u)).to_owned()).collect();
    with(|s| {
        let t = s.tickets.get(last(&name)).filter(|t| t.uid == uid)?;
        let session = t.session.as_ref().filter(|_| t.status == SUCCEEDED).and_then(|id| s.sessions.get(id));
        let status = if t.status == SUCCEEDED && session.is_none() { 5 } else { t.status };
        let mut m = Out::new().str(1, &t.name).raw(&t.body).varint(5, status);
        if let Some((gs, room)) = session.and_then(|gs| Some((gs, gs.room.as_ref()?))) {
            let mine = party(t);
            for u in &gs.members {
                // the caller's own token, and those of the party members asked for
                let token = u == uid || included.contains(u) && mine.iter().any(|(p, _)| p == u);
                m = m.msg(6, &matched(gs, room, u, token));
            }
            m = m.msg(7, &session_message(gs, room, uid));
        }
        Some((m.0, t.version, status >= SUCCEEDED))
    })
}

pub fn cancel_ticket(request: &[u8], uid: &str) -> Answer {
    let name = pb::string(request, 1);
    with(|s| {
        let t = s.tickets.get_mut(last(&name)).filter(|t| t.uid == uid).ok_or(denied("not your ticket"))?;
        if t.status == SEARCHING {
            t.status = CANCELLED;
            t.version += 1;
        }
        Ok(Vec::new())
    })
}

/// Runs `f` on a session of this game, by any name that ends with its id.
fn on_session<T>(name: &str, f: impl FnOnce(&mut Session, Room) -> (Room, Result<T, Fail>)) -> Result<T, Fail> {
    with(|s| {
        let gs = s.sessions.get_mut(last(name)).filter(|gs| gs.room.is_some());
        let Some(gs) = gs else { return Err(Fail::Missing("GameSession", name.to_owned())) };
        let room = gs.room.take().expect("checked above");
        let (room, done) = f(gs, room);
        gs.room = Some(room);
        done
    })
}

/// JoinGameSession {1 name, 2 password, 3 definitions} -> {1 the caller, 2 the session}
fn join(request: &[u8], uid: &str) -> Answer {
    let definition = own_definition(&pb::all(request, 3), uid);
    on_session(&pb::string(request, 1), |gs, mut room| {
        let refused = if gs.members.iter().any(|m| m == uid) {
            None
        } else if room.closed || !room.open || room.pool.is_some() {
            Some(Fail::Status(FAILED_PRECONDITION, "game session is closed"))
        } else if room.password != pb::string(request, 2) {
            Some(denied("wrong password"))
        } else if gs.members.len() >= gs.max_players {
            Some(Fail::Status(RESOURCE_EXHAUSTED, "game session is full"))
        } else {
            None
        };
        if let Some(why) = refused {
            return (room, Err(why));
        }
        seat(gs, &mut room, uid.to_owned(), definition);
        tracing::info!("npln splatoon3: {uid} joins {} ({} players)", gs.id, gs.members.len());
        let reply = Out::new().msg(1, &matched(gs, &room, uid, true)).msg(2, &session_message(gs, &room, uid)).0;
        let count = count_doc(gs);
        put(gs, "__gs/r", count);
        (room, Ok(reply))
    })
}

/// QueryGameSessions {4 free places, 6 properties, 7 users, 8 page size}: open public rooms, or those these
/// friends are in.
fn query(request: &[u8], uid: &str) -> Answer {
    let users: Vec<String> = pb::all(request, 7).into_iter().map(|u| user(&String::from_utf8_lossy(u), uid).to_owned()).collect();
    if !users.is_empty() {
        let friends = people::friends(uid);
        if users.iter().any(|u| u != uid && !friends.contains(u)) {
            return Err(denied("not a friend"));
        }
    }
    let free = pb::uint(request, 4).unwrap_or(0) as usize;
    let page = pb::uint(request, 8).filter(|n| (1..=100).contains(n)).unwrap_or(100) as usize;
    let mut wanted = pb::first(request, 6).map(mapvalue::exact_map).unwrap_or_default();
    wanted.retain(|_, v| *v != mapvalue::null());
    Ok(with(|s| {
        let fits = |gs: &&Session| {
            let Some(room) = &gs.room else { return false };
            let seen = if users.is_empty() { room.public && room.open } else { gs.members.iter().any(|m| users.contains(m)) };
            let have = mapvalue::exact_map(&gs.attributes);
            let same = wanted.iter().all(|(k, v)| match (have.get(k), v) {
                (Some(h), Value::List(any)) if !matches!(h, Value::List(_)) => any.contains(h),
                (h, v) => h == Some(v),
            });
            room.pool.is_none() && !room.closed && seen && same && gs.max_players.saturating_sub(gs.members.len()) >= free
        };
        let found = s.sessions.values().filter(fits).take(page);
        found.filter_map(|gs| Some(session_message(gs, gs.room.as_ref()?, uid))).fold(Out::new(), |o, m| o.msg(1, &m)).0
    }))
}

/// SyncGameSession {1 session, 2 only a sign of life}: the host's word on its room -> {1 its user sessions}
fn sync(request: &[u8], uid: &str) -> Answer {
    let given = pb::first(request, 1).unwrap_or_default();
    on_session(&pb::string(given, 1), |gs, mut room| {
        if !is_host(gs, uid) {
            return (room, Err(denied("only the host syncs a game session")));
        }
        if pb::uint(request, 2).unwrap_or(0) == 0 {
            if let Some(p) = pb::first(given, 11) {
                let old = mapvalue::exact_map(&gs.attributes);
                let mut new = mapvalue::exact_map(p);
                for k in ["_BaseConfigName", "_AliasSuffix"] {
                    if let (false, Some(v)) = (new.contains_key(k), old.get(k)) {
                        new.insert(k.into(), v.clone());
                    }
                }
                gs.attributes = mapvalue::encode_map(&new).0;
            }
            if let Some(n) = pb::uint(given, 2).filter(|n| *n > 0) {
                gs.max_players = (n as usize).min(capacity(&gs.config));
            }
            let flag = |n| pb::uint(given, n).unwrap_or(0) != 0;
            (room.open, room.public, room.password) = (flag(4), flag(5), pb::string(given, 6));
        }
        let reply = gs.members.iter().fold(Out::new(), |o, u| o.msg(1, &user_session(gs, &room, u))).0;
        (room, Ok(reply))
    })
}

/// IssueUserDelegationToken {2 who gives, 3 who gets, 4 attributes, 5 actions}: the caller lets a party's leader
/// enter matches for them.
fn delegate(request: &[u8], uid: &str) -> Answer {
    let (from, to) = (pb::string(request, 2), pb::string(request, 3));
    if user(&from, uid) != uid {
        return Err(denied("a player gives only their own"));
    }
    if to.is_empty() {
        return Err(Fail::Status(INVALID_ARGUMENT, "no mandatary"));
    }
    let to = user(&to, uid);
    let actions = pb::numbers(request, 5);
    let mut d = Out::new().str(1, &user_name(TENANT, uid)).str(2, &user_name(TENANT, to));
    if let Some(a) = pb::first(request, 4) {
        d = d.bytes(3, a);
    }
    let d = d.bytes(4, &actions.iter().map(|a| *a as u8).collect::<Vec<_>>()).str(5, &token::delegation(uid, to, &actions));
    Ok(Out::new().msg(1, &d.msg(6, &seconds(token::DELEGATION_TTL))).0)
}

/// IssueMatchmakingIdToken {1 session, 2 users, 3 delegation tokens} -> {1 matched, 2 session}: tokens for the
/// caller and who agreed to it.
fn id_tokens(request: &[u8], uid: &str) -> Answer {
    let consent = token::delegators(&pb::all(request, 3), uid);
    let mut users: Vec<String> = pb::all(request, 2).into_iter().map(|u| user(&String::from_utf8_lossy(u), uid).to_owned()).collect();
    if users.is_empty() {
        users.push(uid.to_owned());
    }
    users.sort();
    users.dedup();
    if users.iter().any(|u| u != uid && !consent.contains(u)) {
        return Err(denied("a player has not agreed"));
    }
    on_session(&pb::string(request, 1), |gs, room| {
        if users.iter().any(|u| !gs.members.contains(u)) {
            return (room, Err(Fail::Status(crate::NOT_FOUND, "not in this game session")));
        }
        let all = users.iter().fold(Out::new(), |o, u| o.msg(1, &matched(gs, &room, u, true)));
        let reply = all.msg(2, &session_message(gs, &room, uid)).0;
        (room, Ok(reply))
    })
}

fn create_alias(request: &[u8], uid: &str) -> Answer {
    let session = pb::string(pb::first(request, 2).unwrap_or_default(), 2);
    on_session(&session, |gs, room| {
        let may = if room.pool.is_some() { gs.members.iter().any(|m| m == uid) } else { is_host(gs, uid) };
        (room, if may { Ok(()) } else { Err(denied("only the host names a room")) })
    })?;
    let reply = mm::create_short_alias(request, TENANT, uid).ok_or(Fail::Missing("GameSession", session.clone()))?;
    let code = last(&pb::string(&reply, 1)).to_owned();
    on_session(&session, |gs, room| {
        let mut p = mapvalue::exact_map(&gs.attributes);
        p.insert("_AliasSuffix".into(), text(code));
        gs.attributes = mapvalue::encode_map(&p).0;
        (room, Ok(reply))
    })
}

/// AllocateIceServerSet {1 name, 2 STUN, 3 TURN, 4 an empty lifetime, 5 made, 6 how long to keep it}. Pia drops a set
/// with anything missing, and then never tries to connect.
///
/// `NPLN_TURN_HOST` (host or host:port) and `NPLN_TURN_SECRET` name a TURN server with shared-secret credentials
/// (coturn's `use-auth-secret`).
/// shortcut: without one the relay named here is none, so two players who are both behind a strict NAT cannot meet.
fn ice(uid: &str) -> Answer {
    let host = services::latency_host();
    let (turn_host, turn_port, name, password) = crate::turn::credentials(uid);
    let server = |host: &str, port: u16| Out::new().str(1, host).varint(2, port.into()).varint(3, 1);
    Ok(Out::new()
        .str(1, &format!("tenants/{TENANT}/iceServerSets/rustendo"))
        .msg(2, &server(&host, mm::STUN_PORT))
        .msg(3, &server(&turn_host, turn_port).str(4, &name).str(5, &password))
        .msg(4, &Out::new())
        .msg(5, &seconds(now()))
        .msg(6, &seconds(90))
        .0)
}

/// ListLatencyMeasurementServers: the regions the game knows, all answered by this one server.
fn latency_servers() -> Vec<u8> {
    const REGIONS: [(&str, &str); 7] = [
        ("eu-01-udp", "europe-central2"),
        ("eu-02-udp", "europe-west2"),
        ("us-01-udp", "northamerica-northeast1"),
        ("us-02-udp", "us-west2"),
        ("jp-01-udp", "asia-northeast1"),
        ("sg-01-udp", "asia-southeast1"),
        ("au-01-udp", "australia-southeast1"),
    ];
    let host = services::latency_host();
    let server = |(id, region): (&str, &str)| {
        let name = format!("tenants/{TENANT}/latencyMeasurementServers/{id}");
        Out::new().str(1, &name).str(2, region).str(3, &host).varint(4, services::LATENCY_PORTS[0].into()).varint(5, 1)
    };
    REGIONS.into_iter().fold(Out::new(), |o, r| o.msg(1, &server(r))).0
}

pub fn dispatch(method: &str, request: &[u8], uid: &str) -> Option<Answer> {
    let name = || pb::string(request, 1);
    Some(match method {
        "Matchmaker/CreateMatchmakingTicket" => create_ticket(request, uid),
        "Matchmaker/CancelMatchmakingTicket" => cancel_ticket(request, uid),
        "GameSessionService/CreateGameSessionCreationTicket" => create_room(request, uid),
        "GameSessionService/CancelGameSessionCreationTicket" => cancel_room(request, uid),
        "GameSessionService/JoinGameSession" => join(request, uid),
        "GameSessionService/QueryGameSessions" => query(request, uid),
        "GameSessionService/SyncGameSession" => sync(request, uid),
        "GameSessionService/GetGameSession" => on_session(&name(), |gs, room| {
            let m = session_message(gs, &room, uid).0;
            (room, Ok(m))
        }),
        "GameSessionService/BatchGetGameSessions" => Ok(with(|s| {
            let found = pb::all(request, 2).into_iter().filter_map(|n| s.sessions.get(last(&String::from_utf8_lossy(n))));
            found.filter_map(|gs| Some(session_message(gs, gs.room.as_ref()?, uid))).fold(Out::new(), |o, m| o.msg(1, &m)).0
        })),
        "GameSessionService/ListUserSessions" => on_session(&name(), |gs, room| {
            let all = gs.members.iter().fold(Out::new(), |o, u| o.msg(1, &user_session(gs, &room, u))).0;
            (room, Ok(all))
        }),
        "GameSessionService/GetUserSession" => {
            let name = name();
            let found = name.split_once("/userSessions/").and_then(|(session, us)| {
                on_session(session, |gs, room| {
                    let m = gs.members.iter().find(|m| user_session_id(m) == us).map(|u| user_session(gs, &room, u).0);
                    (room, Ok(m))
                })
                .ok()?
            });
            found.map_or_else(|| missing("UserSession", &name), Ok)
        }
        "GameSessionService/IssueUserDelegationToken" => delegate(request, uid),
        "GameSessionService/IssueMatchmakingIdToken" => id_tokens(request, uid),
        "GameSessionService/CreateGameSessionShortAlias" => create_alias(request, uid),
        "GameSessionService/GetGameSessionShortAlias" => mm::get_short_alias(request, TENANT).map_or_else(|| missing("GameSessionShortAlias", &name()), Ok),
        "GameSessionService/AllocateIceServerSet" => ice(uid),
        "GameSessionService/ListLatencyMeasurementServers" => Ok(latency_servers()),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(m: &str, r: Out, uid: &str) -> Answer {
        dispatch(m, &r.0, uid).unwrap()
    }

    fn make_room(host: &str, password: &str) -> (String, String) {
        let ticket = Out::new().str(2, "x/private_match_config").msg(3, &Out::new().str(1, "users/current").str(4, "blue"));
        let made = call("GameSessionService/CreateGameSessionCreationTicket", Out::new().msg(2, &ticket.msg(6, &Out::new().str(6, password))), host);
        let made = made.ok().unwrap();
        assert_eq!(pb::uint(&made, 4), Some(1));
        let track = Out::new().str(1, &pb::string(&made, 1)).0;
        assert!(track_room(&track, "u-stranger").is_err());
        let [_, done] = track_room(&track, host).ok().unwrap();
        (pb::string(pb::first(&done, 6).unwrap(), 1), pb::string(pb::first(&done, 5).unwrap(), 3))
    }

    fn enter(id_token: &str) -> (String, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>, (String, u64)) {
        let r = issue_token(&Out::new().str(1, "us").str(2, id_token).0).unwrap().ok().unwrap();
        let bearer = pb::string(pb::first(&r, 1).unwrap(), 2);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let open = gamesync::open(&bearer, tx).unwrap();
        (bearer, rx, open)
    }

    fn write(path: &str, fields: &[(&str, Value)]) -> Vec<u8> {
        let fields = mapvalue::encode_map(&fields.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect());
        Out::new().msg(1, &Out::new().msg(2, &Out::new().msg(1, &Out::new().str(1, &format!("docs/{path}")).msg(2, &fields)))).0
    }

    fn doc(sid: &str, path: &str) -> Map {
        with(|s| s.sessions[last(sid)].docs.get(path).cloned().unwrap_or_default())
    }

    #[test]
    fn a_private_battle_from_room_to_result() {
        let (room, host_token) = make_room("u-p1", "1234");
        let join = |uid: &str, pw: &str| call("GameSessionService/JoinGameSession", Out::new().str(1, &room).str(2, pw), uid);
        assert!(matches!(join("u-p2", "0000"), Err(Fail::Status(PERMISSION_DENIED, _))));
        let joined = join("u-p2", "1234").ok().unwrap();
        let guest_token = pb::string(pb::first(&joined, 1).unwrap(), 3);
        // only a member reads the password
        let seen = |uid| pb::string(&call("GameSessionService/GetGameSession", Out::new().str(1, &room), uid).ok().unwrap(), 6);
        assert_eq!((seen("u-p2"), seen("u-p3")), ("1234".into(), "*".into()));

        let (host, _host_rx, host_open) = enter(&host_token);
        let (guest, mut rx, guest_open) = enter(&guest_token);
        let watch = Out::new().msg(3, &Out::new().msg(1, &Out::new().str(1, "targets/7").msg(3, &Out::new().str(1, "docs/m/@@RefereeResult"))));
        gamesync::on_request(&guest_open.0, guest_open.1, &watch.0);
        let echo = gamesync::on_request(&guest_open.0, guest_open.1, &Out::new().str(2, "hi").0);
        assert_eq!(echo, vec![Out::new().str(1, "hi").0]);

        // the ids a console writes for itself are placeholders
        let mine = "__pgn/All/__pus/us-p2";
        let send = |method: &str, r: &[u8], bearer: &str| gamesync(method, r, bearer).unwrap();
        send("WriteDocuments", &write(mine, &[("upcsid", Value::Int(0)), ("x", Value::Int(9))]), &guest).unwrap();
        let d = doc(&room, mine);
        assert_eq!((&d["upcsid"], &d["x"], &d["uid"]), (&Value::Int(2), &Value::Int(9), &text("u-p2")));
        assert_eq!(doc(&room, "__us/us-p1")["tn"], text("blue"));

        // a guest writes neither the host's station nor a verdict
        for path in ["__us/us-p1", "m/@@RefereeResult/1", "m/@@Profile/1/User/us-p1"] {
            assert!(matches!(send("WriteDocuments", &write(path, &[]), &guest), Err(Fail::Status(PERMISSION_DENIED, _))), "{path}");
        }

        // request: accepted (-1); profile: kick off (0); a late request changes nothing; report: decided (1), once
        let status = || doc(&room, "m/@@RefereeResult/1_a").get("status").and_then(Value::int);
        let ask = write("m/@@RefereeRequest/1_a", &[("stage", Value::Int(3)), ("secret", Value::Int(1))]);
        send("WriteDocuments", &ask, &host).unwrap();
        assert_eq!(status(), Some(-1));
        let v = doc(&room, "m/@@RefereeResult/1_a");
        assert!(v["stage"] == Value::Int(3) && !v.contains_key("secret"));
        assert_eq!(v["users"], Value::List(vec![text("u-p1"), text("u-p2")]));
        assert_eq!(v["trace_id"].text().len(), 32);
        send("WriteDocuments", &write("m/@@Profile/1/User/us-p2", &[]), &guest).unwrap();
        assert_eq!(status(), Some(0));
        send("WriteDocuments", &write("m/@@RefereeRequest/1_a", &[("mode", text("late"))]), &guest).unwrap();
        assert_eq!(status(), Some(0));
        send("WriteDocuments", &write("m/@@RefereeReport/1_a/User/us-p1", &[("team_result", text("win"))]), &host).unwrap();
        send("WriteDocuments", &write("m/@@RefereeReport/1_a/User/us-p2", &[("team_result", text("lie"))]), &guest).unwrap();
        // two who disagree: both are heard, the first is taken
        assert_eq!((status(), doc(&room, "m/@@RefereeResult/1_a")["team_result"].text()), (Some(1), "win".into()));
        let pushed = std::iter::from_fn(|| rx.try_recv().ok()).count();
        assert_eq!(pushed, 4, "accepted, kick off, the late request's mode, decided");
        // the verdict comes three times more, then no more
        let again = |wait: u64| {
            with(|s| {
                let gs = s.sessions.get_mut(last(&room)).unwrap();
                gs.room.as_mut().unwrap().decided.iter_mut().for_each(|d| d.2 = Instant::now().checked_sub(Duration::from_secs(wait)).unwrap());
                repeat_verdicts(gs);
            });
            std::iter::from_fn(|| rx.try_recv().ok()).count()
        };
        assert_eq!([0, 1, 1, 1, 1].map(again), [0, 1, 1, 1, 0]);

        // the host leaves: the room takes nobody more; the last one out ends it
        gamesync::close(&host_open.0, host_open.1);
        assert!(matches!(join("u-p3", "1234"), Err(Fail::Status(FAILED_PRECONDITION, _))));
        assert!(gamesync::session_of(&host).is_none(), "a token ends with the stay");
        assert!(doc(&room, "__us/us-p1").is_empty());
        gamesync::close(&guest_open.0, guest_open.1);
        assert!(matches!(join("u-p3", "1234"), Err(Fail::Missing(..))));
    }

    #[test]
    fn one_player_cannot_decide_a_match() {
        let players: Vec<String> = (0..8).map(|i| format!("u-j{i}")).collect();
        let team = |r: std::ops::Range<usize>| Value::List(players[r].iter().map(|p| text(p.clone())).collect());
        let teams = |a, b| Value::Map([("team1".to_owned(), team(a)), ("team2".to_owned(), team(b))].into());
        let new = || {
            let room = Room { decided: Vec::new(), pool: Some("k".into()), open: true, public: true, password: String::new(), closed: false, definitions: HashMap::new(), ranks: HashMap::new(), matches: HashMap::new() };
            let mut gs = Session::new(TENANT, "j", "x_match_config", 8);
            gs.members = players.clone();
            gs.room = Some(room);
            gs
        };
        let says = |gs: &mut Session, uid: &str, kind: &str, fields: Vec<(&str, Value)>| {
            let path = format!("m/@@{kind}/1/User/{uid}");
            gs.docs.insert(path.clone(), fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
            referee(gs, &path, uid);
        };
        let request = |gs: &mut Session, uid: &str, t: Value| says(gs, uid, "RefereeRequest", vec![("teams", t), ("game_rule", Value::Int(1))]);
        let report = |gs: &mut Session, uid: &str, w: &str| says(gs, uid, "RefereeReport", vec![("team_result", text(w)), ("personal_result", text(uid))]);
        let verdict = |gs: &Session| {
            let v = &gs.docs["m/@@RefereeResult/1"];
            (v["status"].int(), v.get("team_result").map(Value::text))
        };

        // the cheater is first with both a false result and false teams
        let mut gs = new();
        request(&mut gs, "u-j7", teams(4..8, 0..4));
        players[..7].iter().for_each(|p| request(&mut gs, p, teams(0..4, 4..8)));
        for _ in 0..9 {
            report(&mut gs, "u-j7", "team2");
        }
        players[..4].iter().for_each(|p| report(&mut gs, p, "team1"));
        assert_eq!(verdict(&gs), (Some(-1), None), "four of eight are not most");
        let judged = &gs.room.as_ref().unwrap().matches["m/@@RefereeResult/1"];
        let m = to_rate(&gs, judged, &[("team_result".to_owned(), text("team1"))].into()).unwrap().unwrap();
        assert_eq!((m.winner, m.rule, m.x, &m.teams[0][..]), (0, "ar", true, &players[..4]));
        report(&mut gs, "u-j4", "team1");
        assert_eq!(verdict(&gs).0, Some(-1), "the other reports get a moment to come");
        gs.room.as_mut().unwrap().matches.values_mut().for_each(|j| j.since = Instant::now().checked_sub(Duration::from_secs(3)));
        judge(&mut gs, "m/@@RefereeResult/1");
        assert_eq!(verdict(&gs), (Some(1), Some("team1".into())));
        report(&mut gs, "u-j5", "team2");
        assert_eq!(verdict(&gs), (Some(1), Some("team1".into())), "decided once");

        // Nintendo's form: counts may differ between consoles, who won and who played for whom may not
        let mut gs = new();
        players.iter().for_each(|p| request(&mut gs, p, teams(0..4, 4..8)));
        for (i, p) in players.iter().enumerate() {
            let won = Value::Map([("winner".to_owned(), Value::Int(2)), ("paint".to_owned(), Value::Int(i as i64))].into());
            // u-j0 to u-j3 played in slot 2
            let entry = |i: usize| Value::Map([("team".to_owned(), Value::Int(if i < 4 { 2 } else { 1 }))].into());
            let all = players.iter().enumerate().map(|(i, p)| (user_session_id(p), entry(i))).collect();
            if i == 7 {
                let judged = &gs.room.as_ref().unwrap().matches["m/@@RefereeResult/1"];
                let v = [("team_result".to_owned(), won.clone()), ("personal_result".to_owned(), Value::Map(Clone::clone(&all)))].into();
                let m = to_rate(&gs, judged, &v).unwrap().unwrap();
                assert_eq!(m.teams[m.winner], players[..4]);
            }
            says(&mut gs, p, "RefereeReport", vec![("team_result", won), ("personal_result", Value::Map(all))]);
        }
        let v = &gs.docs["m/@@RefereeResult/1"];
        let Value::Map(all) = &v["personal_result"] else { panic!() };
        let Value::Map(mine) = &all[&user_session_id("u-j0")] else { panic!() };
        assert_eq!((v["status"].int(), mine["deemed_result"].int(), mine.len()), (Some(1), Some(0), 23));

        // a shift's verdict keeps its own fields and gets none of a battle's
        let mut gs = new();
        gs.config = "coop_regular_config".into();
        says(&mut gs, "u-j0", "RefereeRequest", vec![("shift_id", text("20261226000000")), ("challenge_grade_point", Value::Int(40))]);
        let v = &gs.docs["m/@@RefereeResult/1"];
        assert!(v.contains_key("challenge_grade_point") && !v.contains_key("teams") && !v.contains_key("season_id"));
        assert!(matches!(&v["users"], Value::List(l) if l.len() == 8));

        // reports that never come are not waited for for ever
        let mut gs = new();
        report(&mut gs, "u-j0", "team1");
        let mut waited = |secs| {
            gs.room.as_mut().unwrap().matches.values_mut().for_each(|j| j.since = Instant::now().checked_sub(Duration::from_secs(secs)));
            judge(&mut gs, "m/@@RefereeResult/1");
            gs.docs.contains_key("m/@@RefereeResult/1")
        };
        assert_eq!((waited(6), waited(21)), (false, true));
    }

    #[test]
    fn a_splatfest_battle_is_team_against_team() {
        let t = |all: &[(usize, usize)]| all.iter().enumerate().map(|(i, (team, n))| (i.to_string(), *team, *n)).collect::<Vec<FestTicket>>();
        let slots = |all: &[(usize, usize)], defender| {
            let picked = fest_sides(&t(all), defender, |_, _| false)?;
            Some((1..=3).map(|s| picked.iter().filter(|p| p.1 == s).map(|p| p.0.as_str()).collect::<String>()).collect::<Vec<_>>())
        };
        // six of the first team, four of the third: the sixth player waits
        assert_eq!(slots(&[(0, 2), (2, 1), (0, 1), (2, 3), (0, 1), (0, 2)], None).unwrap(), ["024", "13", ""]);
        assert_eq!(slots(&[(0, 4), (1, 3)], None), None);
        assert_eq!(slots(&[(0, 4), (1, 3), (0, 4)], None).unwrap(), ["0", "2", ""]);
        assert_eq!(slots(&[(0, 2), (1, 4), (2, 1), (2, 1), (0, 1)], Some(1)).unwrap(), ["0", "1", "23"]);
        assert_eq!(slots(&[(0, 4), (1, 4), (2, 2)], Some(1)), None);
        // the first ticket and the third block each other: the third waits, whichever side it would be on
        let apart = |a: &str, b: &str| matches!((a, b), ("0", "2") | ("2", "0"));
        let picked = |all: &[(usize, usize)], defender| Some(fest_sides(&t(all), defender, apart)?.into_iter().map(|(id, _)| id).collect::<String>());
        assert_eq!(picked(&[(0, 2), (1, 4), (0, 2)], None), None);
        assert_eq!(picked(&[(0, 2), (1, 4), (0, 2), (0, 2)], None).unwrap(), "031");
        assert_eq!(picked(&[(0, 4), (1, 1), (1, 1), (1, 3)], None).unwrap(), "013");
        assert_eq!(picked(&[(0, 2), (2, 2), (1, 4)], Some(1)), None);
        assert_eq!(picked(&[(0, 2), (2, 2), (1, 4), (1, 4)], Some(1)).unwrap(), "013");
        let d = in_slot(&Out::new().msg(2, &Out::new()).str(4, "").0, 3);
        assert_eq!((pb::string(&d, 4), pb::all(&d, 4).len(), pb::all(&d, 2).len()), ("team3".into(), 1, 1));
    }

    fn search(config: &str, players: &[&str], consent: &[String], uid: &str) -> Answer {
        let t = players.iter().fold(Out::new().str(2, config), |o, p| o.msg(4, &Out::new().str(1, &format!("tenants/x/users/{p}"))));
        call("Matchmaker/CreateMatchmakingTicket", consent.iter().fold(Out::new().msg(2, &t), |o, c| o.str(3, c)), uid)
    }

    #[test]
    fn a_battle_starts_short_only_when_allowed() {
        let battle = |players, waited, min| starts_short("regular_match_config", players, waited, min);
        assert!(!battle(7, BATTLE_WAIT, 8), "off");
        assert!(battle(2, BATTLE_WAIT, 2) && !battle(2, BATTLE_WAIT - Duration::from_secs(1), 2));
        assert!(!battle(3, BATTLE_WAIT, 4) && !battle(1, BATTLE_WAIT, 0));
        assert!(starts_short("coop_x", 2, COOP_WAIT, 8), "Salmon Run does not need the setting");
    }

    #[test]
    fn a_public_battle_needs_eight_and_keeps_parties() {
        let config = "x/bankara_match_test_config";
        let track = |a: Answer| Out::new().str(1, &pb::string(&a.ok().unwrap(), 1)).0;
        // nobody signs another player up
        assert!(matches!(search(config, &["u-m0", "u-m1"], &[], "u-m0"), Err(Fail::Status(PERMISSION_DENIED, _))));
        assert!(matches!(search(config, &["u-m1"], &[], "u-m0"), Err(Fail::Status(PERMISSION_DENIED, _))));
        let given = call("GameSessionService/IssueUserDelegationToken", Out::new().str(3, "users/u-m0").varint(5, 1), "u-m1").ok().unwrap();
        let consent = pb::string(pb::first(&given, 1).unwrap(), 5);
        let party = track(search(config, &["u-m0", "u-m1"], &[consent], "u-m0"));
        let mut tickets: Vec<(String, Vec<u8>)> = (2..8).map(|i| format!("u-m{i}")).map(|u| (u.clone(), track(search(config, &[&u], &[], &u)))).collect();
        tickets.push(("u-m0".into(), party));
        let last_one = tickets.remove(0);
        for (u, t) in &tickets {
            assert!(track_ticket(t, u, true) && !track_ticket(t, "u-other", true));
        }
        with(match_pass);
        assert_eq!(ticket_now(&tickets[0].1, &tickets[0].0).unwrap().1, 0, "seven players and one who is not there");
        assert!(track_ticket(&last_one.1, &last_one.0, true));
        with(match_pass);
        with(|s| s.tickets.values_mut().filter(|t| t.tenant == TENANT && t.status == PLACING).for_each(|t| t.status = SUCCEEDED));
        let (m, _, done) = ticket_now(&last_one.1, &last_one.0).unwrap();
        assert!(done && pb::all(&m, 6).len() == 8);
        let with_token: Vec<_> = pb::all(&m, 6).into_iter().filter(|m| pb::first(m, 3).is_some()).collect();
        assert_eq!(with_token.len(), 1, "a player gets their own token only");
        assert!(ticket_now(&last_one.1, "u-m3").is_none());
    }

    #[test]
    fn blocked_players_are_not_matched() {
        let track = |config: &str, players: &[&str], consent: &[String]| {
            let t = Out::new().str(1, &pb::string(&search(config, players, consent, players[0]).ok().unwrap(), 1)).0;
            assert!(track_ticket(&t, players[0], true));
            last(&pb::string(&t, 1)).to_owned()
        };
        let room = |id: &String| with(|s| s.tickets[id].session.clone());
        // battles, and Splatfest battles of players who all have the same team
        for (n, config) in ["x/turf_blocks_test", "x/fest_match_blocks_test"].into_iter().enumerate() {
            for blocker in [0, 1] {
                let config = &format!("{config}_{blocker}"); // a queue of its own
                let uid = |i: usize| format!("u-b{n}{blocker}-{i}");
                with(|s| s.block(&uid(blocker), &uid(1 - blocker)));
                let mut all: Vec<String> = (0..8).map(|i| track(config, &[&uid(i)], &[])).collect();
                with(match_pass);
                assert!(all.iter().all(|t| room(t).is_none()), "eight, but two of them may not meet");
                all.push(track(config, &[&uid(8)], &[]));
                with(match_pass);
                assert!(room(&all[0]).is_some() && room(&all[1]).is_none(), "the later one waits");
                assert!(all[2..].iter().all(|t| room(t) == room(&all[0])), "the others play");
            }
            // the oldest blocks two: the eight others start without them
            let uid = |i: usize| format!("u-bo{n}-{i}");
            with(|s| [1, 2].iter().for_each(|i| s.block(&uid(0), &uid(*i))));
            let all: Vec<String> = (0..9).map(|i| track(config, &[&uid(i)], &[])).collect();
            with(match_pass);
            assert!(room(&all[0]).is_none() && room(&all[1]).is_some() && all[2..].iter().all(|t| room(t) == room(&all[1])));
        }
        // a party counts as a whole, and blocks inside it do not matter
        let given = call("GameSessionService/IssueUserDelegationToken", Out::new().str(3, "users/u-bp0").varint(5, 1), "u-bp1").ok().unwrap();
        let consent = pb::string(pb::first(&given, 1).unwrap(), 5);
        with(|s| [("u-bp0", "u-bp1"), ("u-bp2", "u-bp1")].iter().for_each(|(a, b)| s.block(a, b)));
        let config = "x/party_blocks_test";
        let party = track(config, &["u-bp0", "u-bp1"], &[consent]);
        let rest: Vec<String> = (2..9).map(|i| track(config, &[&format!("u-bp{i}")], &[])).collect();
        with(match_pass);
        assert!(room(&party).is_some() && room(&rest[0]).is_none() && rest[1..].iter().all(|t| room(t) == room(&party)));
        // Salmon Run starts short, but not with a blocked player
        with(|s| s.block("u-bc1", "u-bc0"));
        let mut shift: Vec<String> = ["u-bc0", "u-bc1"].iter().map(|u| track("x/coop_blocks_test", &[u], &[])).collect();
        with(|s| shift.iter().for_each(|t| s.tickets.get_mut(t).unwrap().created -= COOP_WAIT));
        with(match_pass);
        assert!(shift.iter().all(|t| room(t).is_none()));
        shift.push(track("x/coop_blocks_test", &["u-bc2"], &[]));
        with(match_pass);
        assert!(room(&shift[0]).is_some() && room(&shift[0]) == room(&shift[2]) && room(&shift[1]).is_none());
    }
}
