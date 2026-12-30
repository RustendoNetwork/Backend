//! nn.npln.gamesync.v1.Gamesync: one document store per game session, which every member joins after a match (at the
//! host the session names). Firestore-like. Shapes from Reservoir's notes (gitlab.com/seighttt/droplet, server branch;
//! read, not copied):
//!
//! ```text
//! IssueToken / RefreshToken  {1 user session "…/userSessions/us-<id>", 2 credential}
//!                            -> {1 {1 user session, 2 token, 3 token, 4 lifetime}}; later calls carry it as bearer
//! KeepUserSession (two-way)  requests: 3 add a listen target {1 {1 name, 2 {1 paths} | 3 {1 collection}}},
//!                            4 remove one {1 name}; replies: 2 a document change {1 target, 2 kind 1 added 2 modified
//!                            3 removed, 3 the document}, 3 a target's status {1 target, 2 1 added 2 current 3 removed}
//! GetDocument                {1 "docs/<path>"} -> document {1 name, 2 fields map, 3 created, 4 updated}
//! WriteDocuments             {1 writes, 2 deferment changes} -> {1 a result per write, 2 commit time}
//! write (oneof)              1 update {1 document, 2 mask {1 field paths}}, 2 set {1 document},
//!                            3 transform {1 name, 2 field transforms}, 4 delete {1 name}
//! field transform            1 field path, then 2 server time, 3 increment, 4 maximum, 5 minimum (MapValues),
//!                            6 load a session counter, 7 store it back (Pia's station ids: upcsid)
//! ```
//!
//! The documents the game reads first: `__us/us-<id>` (each member's user session; a game waits for its own),
//! `__gs/f` (Pia's fixed data), `__gs/m` (flags the members write) and `__gs/s` (the server's copy of `__gs/m`).
//! A listen target on Pia's participants (`__pgn/<group>/__pus`) goes "current" only once every member's record is
//! there: Pia picks its host from the participants it sees then (Reservoir's pair25).
//!
//! Mario Kart World's race referee (`@@RefereeRequest/<ussid>/Request/<id>` in, `@@RefereeResult/<uuid>` out, the
//! players' `@@RefereeReport/<uuid>/User/<ussid>`) closes each race with its order and new ratings.
//!
//! Who writes what, from 35,000 captured Mario Kart World commits (none of Jamboree's were kept; a capture does not name
//! its writer, so that is inferred from the order of the calls): each player their own
//! `__pgn/All/__pus/<us>` (set, `upcsid` transform, delete; also deferred), `<name>/<ussid>` (`PlayerStatic`, `DPIS`,
//! `Companion`, `@@KeepAlive`), `@@RefereeRequest/<ussid>/…` and `@@RefereeReport/…/User/<ussid>`; anyone `__gs/m`,
//! `Global/Session`, `Swarm/<n>`, `__mt/nat_traversal` and another member's `__pgn/All/__stu/<us>`, which is that
//! member's inbox. Nobody writes `__us`, `__gs/f`, `__gs/s` or `@@RefereeResult`.

use super::mapvalue::{self, Map, Value};
use super::matchmaking::{random_hex, user_session_id, with, GamesyncToken, Session, Watcher};
use super::pb::{self, now, Out};
use super::splatoon3::rooms;
use crate::{FAILED_PRECONDITION, PERMISSION_DENIED};
use std::collections::HashMap;

const TARGET_ADDED: u64 = 1;
const TARGET_CURRENT: u64 = 2;
const TARGET_REMOVED: u64 = 3;
pub const DOC_ADDED: u64 = 1;
pub const DOC_MODIFIED: u64 = 2;
const DOC_REMOVED: u64 = 3;

/// The game's Gamesync bearer token, from its authorization header.
pub fn bearer(authorization: &str) -> &str {
    let a = authorization.trim();
    a.get(..7).filter(|p| p.eq_ignore_ascii_case("bearer ")).map_or(a, |_| a[7..].trim())
}

/// A session token for the member and session the credential proves (their member entry's, or the token being renewed),
/// else for the signed-in bearer in the session the request names. None when nothing proves a member of a session.
pub fn issue_token(request: &[u8], bearer: &str) -> Option<Vec<u8>> {
    let user_session = pb::string(request, 1);
    let credential = pb::string(request, 2);
    let signed_in = || {
        let (tenant, uid) = super::auth::bearer(bearer)?;
        let sid = user_session.split_once("/userSessions/")?.0.rsplit('/').next()?.to_owned();
        with(|s| s.sessions.get(&sid).is_some_and(|gs| gs.tenant == tenant)).then_some((sid, uid))
    };
    let (sid, uid) = super::auth::gamesync_credential_member(&credential)
        .or_else(|| [credential.as_str(), bearer].into_iter().find_map(session_of))
        .or_else(signed_in)?;
    let token = format!("gs-{}", random_hex(16));
    let issued = with(|s| {
        let member = s.sessions.get(&sid).is_some_and(|gs| gs.room.is_none() && gs.members.contains(&uid));
        if member {
            s.gamesync_tokens.retain(|_, t| t.until > now());
            s.gamesync_tokens.insert(token.clone(), GamesyncToken::new(&sid, &uid));
        }
        member
    });
    if !issued {
        tracing::warn!("npln gamesync: {uid} asks a token for {user_session}, but is not in {sid}");
        return None;
    }
    tracing::info!("npln gamesync: token for {uid} in {sid}");
    let t = Out::new().str(1, &user_session).str(2, &token).str(3, &token).msg(4, &pb::seconds(3600));
    Some(Out::new().msg(1, &t).0)
}

/// (session id, uid) for a Gamesync token that still lasts and whose player is still in the session.
pub fn session_of(token: &str) -> Option<(String, String)> {
    with(|s| {
        let t = s.gamesync_tokens.get(token).filter(|t| t.until > now())?;
        s.sessions.get(&t.session)?.members.contains(&t.uid).then(|| (t.session.clone(), t.uid.clone()))
    })
}

/// Whether a Gamesync token is of a Splatoon 3 room; None when it is of no session.
pub fn of_room(token: &str) -> Option<bool> {
    let (sid, _) = session_of(token)?;
    with(|s| s.sessions.get(&sid).map(|gs| gs.room.is_some()))
}

/// A document as the member `reader` gets it (only Splatoon 3 has one that differs by reader).
pub fn document(gs: &Session, path: &str, reader: &str) -> Out {
    let doc = Out::new().str(1, &format!("docs/{path}"));
    let doc = match gs.docs.get(path) {
        _ if gs.room.is_some() => doc.msg(2, &mapvalue::encode_map(&rooms::view(gs, path, reader))),
        Some(m) => doc.msg(2, &mapvalue::encode_map(m)),
        None => doc,
    };
    doc.msg(3, &pb::seconds(gs.created)).msg(4, &pb::seconds(*gs.updated.get(path).unwrap_or(&gs.created)))
}

fn change(target: &str, gs: &Session, path: &str, kind: u64, reader: &str) -> Vec<u8> {
    let c = if gs.docs.contains_key(path) || (gs.room.is_some() && kind == DOC_ADDED) {
        Out::new().str(1, target).varint(2, kind).msg(3, &document(gs, path, reader))
    } else {
        Out::new().str(1, target).varint(2, DOC_REMOVED).msg(3, &Out::new().str(1, &format!("docs/{path}")))
    };
    Out::new().msg(2, &c).0
}

fn target_status(target: &str, status: u64) -> Vec<u8> {
    Out::new().msg(3, &Out::new().str(1, target).varint(2, status)).0
}

pub fn strip_docs(p: &str) -> &str {
    p.strip_prefix("docs/").unwrap_or(p)
}

fn covers(path: &str, docs: &[String], collection: &Option<String>) -> bool {
    match collection {
        Some(c) => path.starts_with(&format!("{}/", strip_docs(c).trim_end_matches('/'))),
        None => docs.iter().any(|d| strip_docs(d) == path),
    }
}

/// False while a participants query (`…/__pus`) lacks some member's record.
fn participants_complete(gs: &Session, collection: &Option<String>) -> bool {
    let Some(c) = collection.as_ref().filter(|_| gs.room.is_none()) else { return true };
    let c = strip_docs(c).trim_end_matches('/');
    if !c.ends_with("/__pus") {
        return true;
    }
    gs.members.iter().all(|uid| gs.docs.contains_key(&format!("{c}/{}", user_session_id(uid))))
}

/// A message's paths: a message of strings in field 1, or (one path) the bare string.
fn strings_of(b: &[u8]) -> Vec<String> {
    let inner = pb::all(b, 1);
    if pb::decode(b).is_some() && !inner.is_empty() {
        inner.into_iter().map(|x| String::from_utf8_lossy(x).into_owned()).collect()
    } else {
        vec![String::from_utf8_lossy(b).into_owned()]
    }
}

/// Opens a user session's stream: the watcher pushes go to. None for a token of no session.
pub fn open(token: &str, tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) -> Option<(String, u64)> {
    let (sid, uid) = session_of(token)?;
    with(|s| {
        s.next_watcher += 1;
        let id = s.next_watcher;
        let gs = s.sessions.get_mut(&sid)?;
        gs.last_active = now();
        gs.disconnected.remove(&uid);
        gs.watchers.push(Watcher { id, uid, tx, targets: HashMap::new(), pending: HashMap::new() });
        Some((sid, id))
    })
}

/// One KeepUserSession request: its replies.
pub fn on_request(sid: &str, watcher: u64, request: &[u8]) -> Vec<Vec<u8>> {
    with(|s| {
        let Some(gs) = s.sessions.get_mut(sid) else { return Vec::new() };
        let mut replies = Vec::new();
        if let Some(echo) = pb::first(request, 2).filter(|_| gs.jamboree() || gs.room.is_some()) {
            replies.push(Out::new().bytes(1, echo).0);
        }
        let reader = gs.watchers.iter().find(|w| w.id == watcher).map(|w| w.uid.clone()).unwrap_or_default();
        let mut added = Vec::new();
        for add in pb::all(request, 3) {
            for target in pb::all(add, 1) {
                let name = pb::string(target, 1);
                let docs = pb::first(target, 2).map(strings_of).unwrap_or_default();
                let collection = pb::first(target, 3).map(|c| strings_of(c).into_iter().next().unwrap_or_default());
                added.push((name.rsplit('/').next().unwrap_or_default().to_owned(), docs, collection));
            }
        }
        let removed: Vec<String> = pb::all(request, 4)
            .into_iter()
            .map(|r| pb::string(r, 1).rsplit('/').next().unwrap_or_default().to_owned())
            .collect();
        for (target, docs, collection) in added {
            let paths: Vec<String> = match &collection {
                Some(_) => gs.docs.keys().filter(|p| covers(p, &docs, &collection)).cloned().collect(),
                None => docs.iter().map(|d| strip_docs(d).to_owned()).collect(),
            };
            replies.push(target_status(&target, TARGET_ADDED));
            for p in &paths {
                replies.push(change(&target, gs, p, DOC_ADDED, &reader));
            }
            let complete = participants_complete(gs, &collection);
            if let Some(w) = gs.watchers.iter_mut().find(|w| w.id == watcher) {
                w.targets.insert(target.clone(), (docs, collection.clone()));
                if !complete {
                    w.pending.insert(target.clone(), collection);
                }
            }
            if complete {
                replies.push(target_status(&target, TARGET_CURRENT));
            }
        }
        for target in removed {
            if let Some(w) = gs.watchers.iter_mut().find(|w| w.id == watcher) {
                w.targets.remove(&target);
                w.pending.remove(&target);
            }
            replies.push(target_status(&target, TARGET_REMOVED));
        }
        replies
    })
}

/// A user session's stream ended: its deferred writes run, it stops watching.
pub fn close(sid: &str, watcher: u64) {
    with(|s| {
        let Some(gs) = s.sessions.get_mut(sid) else { return };
        let Some(i) = gs.watchers.iter().position(|w| w.id == watcher) else { return };
        let uid = gs.watchers.remove(i).uid;
        let deferred = gs.deferments.remove(&uid).unwrap_or_default();
        for (name, writes) in deferred {
            tracing::info!("npln gamesync: {uid} left {sid}: deferred {name}");
            // Checked again: since it queued them, the player may have left the session or lost its station.
            let member = gs.members.contains(&uid);
            let writes: Vec<_> = writes.into_iter().filter(|w| gs.room.is_some() || (member && may_write(gs, &uid, w))).collect();
            run_writes(gs, &writes, &uid);
        }
        // Jamboree's player is gone with its stream (unless it has another open);
        // other non-Splatoon-3 games get a reconnect grace period before member/session reaping.
        if gs.jamboree() && !gs.watchers.iter().any(|w| w.uid == uid) {
            super::matchmaking::leave(s, sid, &uid);
        } else if gs.room.is_some() {
            rooms::left(s, sid, &uid);
        } else if !gs.watchers.iter().any(|w| w.uid == uid) {
            let t = now();
            gs.last_active = t;
            gs.disconnected.insert(uid, t);
        }
    });
}

/// ReadDocuments {1 names} -> {1 {1 the document | 2 the name of a missing one}, 2 read time}.
pub fn read_documents(token: &str, request: &[u8]) -> Option<Vec<u8>> {
    let (sid, uid) = session_of(token)?;
    with(|s| {
        let gs = s.sessions.get(&sid)?;
        let all = pb::all(request, 1).into_iter().fold(Out::new(), |o, n| {
            let name = String::from_utf8_lossy(n);
            let path = strip_docs(&name);
            o.msg(1, &if gs.docs.contains_key(path) { Out::new().msg(1, &document(gs, path, &uid)) } else { Out::new().str(2, &name) })
        });
        Some(all.msg(2, &pb::seconds(now())).0)
    })
}

/// ListDocuments {1 collection} -> {1 its documents}.
pub fn list_documents(token: &str, request: &[u8]) -> Option<Vec<u8>> {
    let (sid, uid) = session_of(token)?;
    let collection = Some(pb::string(request, 1));
    with(|s| {
        let gs = s.sessions.get(&sid)?;
        Some(gs.docs.keys().filter(|p| covers(p, &[], &collection)).fold(Out::new(), |o, p| o.msg(1, &document(gs, p, &uid))).0)
    })
}

/// LazyWriteDocuments {1 writes} -> {1 commit time}: a write is 1 set or 2 transform, WriteDocuments' 2 and 3.
pub fn lazy_write_documents(token: &str, request: &[u8]) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let writes = pb::all(request, 1).into_iter().fold(Out::new(), |o, w| {
        let (n, body) = pb::first(w, 1).map(|b| (2, b)).unwrap_or_else(|| (3, pb::first(w, 2).unwrap_or_default()));
        o.msg(1, &Out::new().bytes(n, body))
    });
    write_documents(token, &writes.0)?;
    Ok(Out::new().msg(1, &pb::seconds(now())).0)
}

/// GetDocument: the document, or None (NOT_FOUND).
pub fn get_document(token: &str, request: &[u8]) -> Option<Vec<u8>> {
    let (sid, uid) = session_of(token)?;
    let path = pb::string(request, 1);
    with(|s| {
        let gs = s.sessions.get(&sid)?;
        gs.docs.contains_key(strip_docs(&path)).then(|| document(gs, strip_docs(&path), &uid).0)
    })
}

/// Whether a member may make this write, outside Splatoon 3 (which has its own rules). Only what would let one player
/// speak for the server or for another is refused. Left open, as the captures do not settle who writes them:
/// `@@KeepAlive/<n>` (written up to a minute after its player left), `Companion/<n>` and `@@RefereeRequest/<n>`.
fn may_write(gs: &Session, uid: &str, write: &[u8]) -> bool {
    let Some(path) = write_path(write) else { return true }; // it changes nothing
    let us = user_session_id(uid);
    let own = format!("__us/{us}");
    let seg: Vec<&str> = path.split('/').collect();
    match seg[..] {
        ["@@RefereeResult", ..] | ["__gs", "f" | "s", ..] => false,
        ["__us", ..] => path == own,
        ["@@RefereeReport", _, "User", ussid, ..] | ["PlayerStatic" | "DPIS", ussid, ..] => {
            gs.docs.get(&own).and_then(|d| d.get("ussid")?.int()).is_some_and(|mine| mine.to_string() == ussid)
        }
        // One capture may show the host drop a guest it could not reach, so the host may delete a record.
        _ if seg.windows(2).any(|w| w[0] == "__pus" && w[1] != us) => {
            gs.members.first().is_some_and(|h| h == uid) && pb::decode(write).is_some_and(|w| matches!(w[..], [(4, _)]))
        }
        _ => true,
    }
}

/// WriteDocuments, or the gRPC status that says why not. One refused write, deferred ones too, refuses them all.
pub fn write_documents(token: &str, request: &[u8]) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let gone = (FAILED_PRECONDITION, "no game session for this token");
    let (sid, uid) = session_of(token).ok_or(gone)?;
    with(|s| {
        let gs = s.sessions.get_mut(&sid).ok_or(gone)?;
        let writes: Vec<Vec<u8>> = pb::all(request, 1).into_iter().map(<[u8]>::to_vec).collect();
        let deferred = pb::all(request, 2).into_iter().flat_map(|op| pb::all(op, 1)).flat_map(|set| pb::all(set, 1)).flat_map(|d| pb::all(d, 2));
        if let Some(w) = writes.iter().map(Vec::as_slice).chain(deferred).find(|w| gs.room.is_none() && !may_write(gs, &uid, w)) {
            tracing::warn!("npln gamesync: {uid} may not write {:?} in {sid}", write_path(w).unwrap_or_default());
            return Err((PERMISSION_DENIED, "not your document"));
        }
        let results = run_writes(gs, &writes, &uid);
        let mine = gs.deferments.entry(uid).or_default();
        for op in pb::all(request, 2) {
            for set in pb::all(op, 1) {
                for item in pb::all(set, 1) {
                    mine.insert(pb::string(item, 1), pb::all(item, 2).into_iter().map(<[u8]>::to_vec).collect());
                }
            }
            for delete in pb::all(op, 2) {
                mine.remove(&pb::string(delete, 1));
            }
        }
        Ok(results.iter().fold(Out::new(), |o, r| o.msg(1, r)).msg(2, &pb::seconds(now())).0)
    })
}

/// "`prp`.`user_name`" or "a.b" -> its keys.
pub(crate) fn field_path(p: &str) -> Vec<String> {
    let (mut keys, mut cur, mut quoted) = (Vec::new(), String::new(), false);
    for ch in p.chars() {
        match ch {
            '`' => quoted = !quoted,
            '.' if !quoted => keys.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    keys.push(cur);
    keys
}

/// A transform's operand: a MapValue, or (a counter's name) a bare string.
fn operand(b: &[u8]) -> Value {
    match pb::decode(b).map(|_| mapvalue::value(b)) {
        Some(v @ (Value::Int(_) | Value::Str(_) | Value::Fixed32(_) | Value::Fixed64(_))) => v,
        _ => Value::Str(String::from_utf8_lossy(b).into_owned()),
    }
}

/// The document a write touches.
pub fn write_path(write: &[u8]) -> Option<String> {
    pb::decode(write)?.into_iter().find_map(|(n, v)| match (n, v) {
        (1 | 2, pb::Val::Len(b)) => Some(strip_docs(&pb::string(pb::first(b, 1)?, 1)).to_owned()),
        (3 | 4, pb::Val::Len(b)) => Some(strip_docs(&pb::string(b, 1)).to_owned()),
        _ => None,
    })
}

/// Applies one write; returns (the path it touched, its result).
fn apply_write(gs: &mut Session, write: &[u8], uid: &str) -> (Option<String>, Out) {
    if write_path(write).is_none_or(|p| p.is_empty()) {
        return (None, Out::new()); // it names no document
    }
    for (n, v) in pb::decode(write).unwrap_or_default() {
        let pb::Val::Len(body) = v else { continue };
        match n {
            1 | 2 => {
                let Some(doc) = pb::first(body, 1) else { continue }; // as write_path reads it
                let path = strip_docs(&pb::string(doc, 1)).to_owned();
                let splatoon = gs.room.is_some();
                let read = if splatoon { mapvalue::exact_map } else { mapvalue::map };
                let fields = pb::first(doc, 2).map(read).unwrap_or_default();
                let mask: Vec<String> = if n == 1 {
                    pb::all(body, 2).into_iter().flat_map(|m| pb::all(m, 1)).map(|p| String::from_utf8_lossy(p).into_owned()).collect()
                } else {
                    vec!["*".into()]
                };
                if mask.is_empty() || mask.iter().any(|m| m == "*") || !gs.docs.contains_key(&path) {
                    if splatoon {
                        rooms::merge(gs.docs.entry(path.clone()).or_default(), fields);
                    } else {
                        gs.docs.insert(path.clone(), fields);
                    }
                } else {
                    let target = gs.docs.get_mut(&path).expect("checked above");
                    for p in mask {
                        let keys = field_path(&p);
                        let mut src = Some(Value::Map(fields.clone()));
                        for k in &keys {
                            src = match src {
                                Some(Value::Map(m)) => m.get(k).cloned(),
                                _ => None,
                            };
                        }
                        let mut dst: &mut Map = target;
                        for k in &keys[..keys.len() - 1] {
                            if !matches!(dst.get(k), Some(Value::Map(_))) {
                                dst.insert(k.clone(), Value::Map(Map::new()));
                            }
                            let Some(Value::Map(inner)) = dst.get_mut(k) else { unreachable!() };
                            dst = inner;
                        }
                        let last = keys.last().expect("at least one key").clone();
                        match src {
                            Some(v) => dst.insert(last, v),
                            None => dst.remove(&last),
                        };
                    }
                }
                rooms::restore(gs, &path);
                return (Some(path), Out::new().bytes(1, &[]));
            }
            3 => {
                let path = strip_docs(&pb::string(body, 1)).to_owned();
                let mut keys_in_order = Vec::new();
                let index = gs.members.iter().position(|m| m == uid);
                let doc = gs.docs.entry(path.clone()).or_default();
                for t in pb::all(body, 2) {
                    let key = pb::string(t, 1).trim_matches('`').to_owned();
                    if !keys_in_order.contains(&key) {
                        keys_in_order.push(key.clone());
                    }
                    for (m, v) in pb::decode(t).unwrap_or_default() {
                        let current = doc.get(&key).and_then(Value::int).unwrap_or(0);
                        match (m, v) {
                            (2, _) => {
                                let time = if gs.room.is_some() { Value::Raw(Out::new().msg(6, &pb::seconds(now())).0) } else { Value::Int(now() as i64) };
                                doc.insert(key.clone(), time);
                            }
                            (3..=5, pb::Val::Len(b)) => {
                                let Some(x) = operand(b).int() else { continue };
                                let new = match m {
                                    3 => current.saturating_add(x),
                                    4 => current.max(x),
                                    _ => current.min(x),
                                };
                                doc.insert(key.clone(), Value::Int(new));
                            }
                            (6, pb::Val::Len(b)) => {
                                let var = operand(b).text();
                                doc.insert(key.clone(), Value::Int(*gs.vars.get(&var).unwrap_or(&0)));
                            }
                            (7, pb::Val::Len(b)) => {
                                let var = operand(b).text();
                                // Pia's station ids: the lowest hosts; hand them out in member order (Reservoir).
                                if key == "upcsid" {
                                    if let Some(i) = index {
                                        doc.insert(key.clone(), Value::Int(20001 + i as i64));
                                    }
                                }
                                let v = doc.get(&key).and_then(Value::int).unwrap_or(0);
                                let e = gs.vars.entry(var).or_insert(0);
                                *e = (*e).max(v);
                            }
                            _ => {}
                        }
                    }
                }
                rooms::restore(gs, &path);
                let values = keys_in_order.iter().fold(Out::new(), |o, k| {
                    o.msg(1, &mapvalue::encode(gs.docs[&path].get(k).unwrap_or(&Value::Null)))
                });
                return (Some(path), Out::new().msg(2, &values));
            }
            4 => {
                let path = strip_docs(&pb::string(body, 1)).to_owned();
                gs.docs.remove(&path);
                return (Some(path), Out::new().bytes(if gs.room.is_some() { 3 } else { 1 }, &[]));
            }
            _ => {}
        }
    }
    (None, Out::new())
}

/// Applies writes, then pushes each changed document to the user sessions watching it. A write that leaves its
/// document unchanged is not pushed (Mario Kart World rewrites `__gs/m` when it changes: echoes made a loop), except
/// Pia's signalling (`…/__stu/…`), which it repeats when nobody answered.
fn run_writes(gs: &mut Session, writes: &[Vec<u8>], uid: &str) -> Vec<Out> {
    let mut changed = Vec::new();
    let mut results = Vec::new();
    for w in writes {
        let before = write_path(w).and_then(|p| gs.docs.get(&p).cloned());
        let (path, result) = apply_write(gs, w, uid);
        results.push(result);
        if let Some(p) = path {
            // The server gives these out, and tells by them whose referee report it is.
            if let Some(d) = gs.docs.get_mut(&p).filter(|_| gs.room.is_none() && p.starts_with("__us/")) {
                for k in ["uid", "ussid"] {
                    match before.as_ref().and_then(|b| b.get(k)) {
                        Some(v) => d.insert(k.to_owned(), v.clone()),
                        None => d.remove(k),
                    };
                }
            }
            let same = before.as_ref() == gs.docs.get(&p);
            let repeat = p.contains("/__stu/") && gs.docs.contains_key(&p);
            if !same || repeat {
                gs.updated.insert(p.clone(), now());
                changed.push(p);
            }
            // which documents are written, and how often (a write loop showed as 18,100 calls)
            let n = gs.writes.entry(write_path(w).unwrap_or_default()).or_insert(0);
            *n += 1;
            if *n <= 3 || n.is_power_of_two() {
                tracing::info!(
                    "npln gamesync: {uid} wrote {} ({} times{})",
                    write_path(w).unwrap_or_default(),
                    n,
                    if same && !repeat { ", unchanged" } else { "" }
                );
            }
        }
    }
    if gs.jamboree() && changed.iter().any(|p| p == "__gs/m") && gs.members.first().is_some_and(|h| h == uid) {
        super::matchmaking::mirror_room(gs);
    }
    if changed.iter().any(|p| p == "__gs/m") && gs.docs.get("__gs/m") != gs.docs.get("__gs/s") {
        if let Some(m) = gs.docs.get("__gs/m").cloned() {
            gs.docs.insert("__gs/s".into(), m);
            gs.updated.insert("__gs/s".into(), now());
            changed.push("__gs/s".into());
        }
    }
    let mut seen = Vec::new();
    for p in &changed {
        if !seen.contains(p) {
            seen.push(p.clone());
            push(gs, p, DOC_MODIFIED);
        }
    }
    if gs.room.is_some() {
        rooms::after_writes(gs, &seen, uid);
    } else {
        release_current(gs);
        referee(gs, &seen);
    }
    results
}

pub fn push(gs: &Session, path: &str, kind: u64) {
    for w in &gs.watchers {
        for (target, (docs, collection)) in &w.targets {
            if covers(path, docs, collection) {
                let _ = w.tx.send(change(target, gs, path, kind, &w.uid));
            }
        }
    }
}

fn release_current(gs: &mut Session) {
    let ready: Vec<(usize, String)> = gs
        .watchers
        .iter()
        .enumerate()
        .flat_map(|(i, w)| w.pending.iter().filter(|(_, c)| participants_complete(gs, c)).map(move |(t, _)| (i, t.clone())))
        .collect();
    for (i, target) in ready {
        let w = &mut gs.watchers[i];
        w.pending.remove(&target);
        let _ = w.tx.send(target_status(&target, TARGET_CURRENT));
        tracing::info!("npln gamesync: {} sees every participant ({target})", w.uid);
    }
}

// ---- Mario Kart World's race referee

const RACE_GRACE: u64 = 120; // seconds after the first report before a race closes without everyone
const RATING_K: f64 = 24.0;

#[derive(Default)]
pub struct Race {
    uuid: String,
    /// player index -> ussid
    ussids: std::collections::BTreeMap<i64, i64>,
    tour: Option<String>,
    section: i64,
    dropout: i64,
    order: Vec<i64>,
    ranks: HashMap<i64, i64>,
    retired: Vec<i64>,
    first_report: Option<u64>,
    closed: bool,
    final_order: Vec<i64>,
}

/// "Surv_<a>_<b>_<c>_<section>_<hash>": (tour, section) of a Knockout Tour section's request.
fn knockout(request_id: &str) -> Option<(String, i64)> {
    let p: Vec<&str> = request_id.splitn(6, '_').collect();
    if p.len() == 6 && p[0] == "Surv" && p[1..5].iter().all(|x| x.parse::<i64>().is_ok()) {
        return Some((format!("Surv_{}_{}_{}_{}", p[1], p[2], p[3], p[5]), p[4].parse().ok()?));
    }
    None
}

fn referee(gs: &mut Session, changed: &[String]) {
    for path in changed {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() == 4 && parts[0] == "@@RefereeRequest" && parts[2] == "Request" {
            if gs.races.contains_key(parts[3]) {
                continue;
            }
            let request = gs.docs.get(path.as_str()).cloned().unwrap_or_default();
            let users = match request.get("users") {
                Some(Value::List(u)) => u.len(),
                _ => 0,
            };
            let mut ussids: std::collections::BTreeMap<i64, i64> = match request.get("ussid_map") {
                Some(Value::Map(m)) => m.iter().filter_map(|(k, v)| Some((k.parse().ok()?, v.int()?))).collect(),
                _ => Default::default(),
            };
            if ussids.is_empty() {
                if let Some(Value::List(u)) = request.get("users") {
                    ussids = u.iter().enumerate().filter_map(|(i, v)| Some((i as i64, v.int()?))).collect();
                }
            }
            let option = match request.get("option") {
                Some(Value::Map(m)) => m.clone(),
                _ => Map::new(),
            };
            let h = random_hex(16);
            let (tour, section) = knockout(parts[3]).map_or((None, 0), |(t, s)| (Some(t), s));
            let race = Race {
                uuid: format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]),
                ussids,
                tour,
                section,
                dropout: option.get("dropout_rank").and_then(Value::int).unwrap_or(-1),
                ..Default::default()
            };
            let result_path = format!("@@RefereeResult/{}", race.uuid);
            let mut doc = Map::new();
            doc.insert("request_id".into(), Value::Str(parts[3].to_owned()));
            doc.insert("status".into(), Value::Int(0));
            doc.insert("result".into(), Value::List(Vec::new()));
            doc.insert("user_session_count".into(), Value::Int(users as i64));
            gs.docs.insert(result_path.clone(), doc);
            gs.updated.insert(result_path.clone(), now());
            tracing::info!("npln referee: race {} ({} players) in {}", race.uuid, users, gs.id);
            gs.races.insert(parts[3].to_owned(), race);
            push(gs, &result_path, DOC_MODIFIED);
        } else if parts.len() == 4 && parts[0] == "@@RefereeReport" && parts[2] == "User" {
            let report = gs.docs.get(path.as_str()).cloned().unwrap_or_default();
            let Some(key) = gs.races.iter().find(|(_, r)| r.uuid == parts[1]).map(|(k, _)| k.clone()) else { continue };
            let race = gs.races.get_mut(&key).expect("found above");
            if race.closed {
                continue;
            }
            race.first_report.get_or_insert(now());
            let list = |k: &str| match report.get(k) {
                Some(Value::List(l)) => l.iter().map(|v| v.int()).collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            let (result, ranks) = (list("result"), list("result_order"));
            for (i, player) in result.iter().enumerate() {
                let Some(p) = *player else { continue };
                if !race.order.contains(&p) {
                    race.order.push(p);
                }
                if let Some(Some(r)) = ranks.get(i) {
                    race.ranks.insert(p, *r);
                }
            }
            let retired = matches!(report.get("retired"), Some(Value::Bool(true))) || report.get("retired").and_then(Value::int).unwrap_or(0) != 0;
            if retired {
                if let Ok(ussid) = parts[3].parse::<i64>() {
                    if let Some(i) = race.ussids.iter().find(|(_, u)| **u == ussid).map(|(i, _)| *i) {
                        if !race.retired.contains(&i) {
                            race.retired.push(i);
                        }
                    }
                }
            }
            judge(gs, &key, false);
        }
    }
    let late: Vec<String> = gs
        .races
        .iter()
        .filter(|(_, r)| !r.closed && r.first_report.is_some_and(|t| now() - t > RACE_GRACE))
        .map(|(k, _)| k.clone())
        .collect();
    for k in late {
        judge(gs, &k, true);
    }
}

/// Whether the player with this ussid is still in the session: their user session and their Pia participation
/// record are both there.
fn racing(gs: &Session, ussid: i64) -> bool {
    let uid = gs.docs.iter().find_map(|(p, d)| {
        (p.starts_with("__us/") && d.get("ussid").and_then(Value::int) == Some(ussid)).then(|| d.get("uid").map(Value::text)).flatten()
    });
    let Some(uid) = uid else { return false };
    let mine = format!("/__pus/{}", user_session_id(&uid));
    gs.docs.keys().any(|p| p.starts_with("__pgn/") && p.ends_with(&mine))
}

/// Knockout Tour: players an earlier closed section put out; they never reach this section's line.
fn knocked_out(gs: &Session, race: &Race) -> Vec<i64> {
    let Some(tour) = &race.tour else { return Vec::new() };
    gs.races
        .values()
        .filter(|r| r.tour.as_ref() == Some(tour) && r.section < race.section && r.closed && r.dropout > 0)
        .flat_map(|r| r.final_order.iter().enumerate().filter(|(n, _)| *n as i64 + 1 >= r.dropout).map(|(_, i)| *i))
        .collect()
}

/// (rating, coefficient) from the player's PlayerStatic document (floats as their bits in ints).
fn rating_of(gs: &Session, ussid: i64) -> (f64, f64) {
    let doc = gs.docs.get(&format!("PlayerStatic/{ussid}"));
    let float = |k: &str, d: f64| {
        doc.and_then(|m| m.get(k)).and_then(Value::int).map(|v| f64::from(f32::from_bits(v as u32))).filter(|x| x.is_finite()).unwrap_or(d)
    };
    (float("rating_point_raw_value", 1500.0), float("rating_point_coefficient", 0.0))
}

/// Publishes a race's order so far; closes it (status 1, ratings) once everyone still in it is placed, or forced.
fn judge(gs: &mut Session, key: &str, force: bool) {
    let Some(race) = gs.races.get(key) else { return };
    let result_path = format!("@@RefereeResult/{}", race.uuid);
    let Some(doc) = gs.docs.get(&result_path).cloned() else { return };
    if race.closed {
        return;
    }
    let out = knocked_out(gs, race);
    let present: Vec<i64> = race.ussids.iter().filter(|(i, u)| racing(gs, **u) && !out.contains(i)).map(|(i, _)| *i).collect();
    let mut placed = race.order.clone();
    placed.extend(race.retired.iter().filter(|i| !race.order.contains(i)));
    let mut new = doc.clone();
    new.insert("result".into(), Value::List(race.order.iter().map(|i| Value::Int(*i)).collect()));
    let mut close = false;
    if force || present.iter().all(|i| placed.contains(i)) {
        let mut order = placed.clone();
        order.extend(race.ussids.keys().filter(|i| !placed.contains(i)));
        let rank: HashMap<i64, i64> = order.iter().enumerate().map(|(n, i)| (*i, *race.ranks.get(i).unwrap_or(&(n as i64)))).collect();
        let ratings: Vec<(i64, (f64, f64))> = order.iter().filter_map(|i| Some((*i, rating_of(gs, *race.ussids.get(i)?)))).collect();
        let mut delta: HashMap<i64, f64> = ratings.iter().map(|(i, _)| (*i, 0.0)).collect();
        let n = ratings.len();
        for a in 0..n {
            for b in a + 1..n {
                let ((ia, (ra, _)), (ib, (rb, _))) = (ratings[a], ratings[b]);
                let expected = 1.0 / (1.0 + 10f64.powf((rb - ra) / 400.0));
                let score = match rank[&ia].cmp(&rank[&ib]) {
                    std::cmp::Ordering::Less => 1.0,
                    std::cmp::Ordering::Equal => 0.5,
                    std::cmp::Ordering::Greater => 0.0,
                };
                let step = RATING_K * (score - expected) / (n.max(2) - 1) as f64;
                *delta.get_mut(&ia).expect("rated") += step;
                *delta.get_mut(&ib).expect("rated") -= step;
            }
        }
        let by_ussid = |f: &dyn Fn(i64, (f64, f64)) -> f64| -> Map {
            ratings.iter().map(|(i, r)| (race.ussids[i].to_string(), Value::Fixed64(f(*i, *r).to_bits()))).collect()
        };
        new.insert("status".into(), Value::Int(1));
        new.insert("result".into(), Value::List(order.iter().map(|i| Value::Int(*i)).collect()));
        new.insert("user_session_count".into(), Value::Int(present.len() as i64));
        new.insert("ratings".into(), Value::Map(by_ussid(&|i, r| r.0 + delta[&i])));
        new.insert("coefficients".into(), Value::Map(by_ussid(&|_, r| r.1)));
        close = true;
        let race = gs.races.get_mut(key).expect("found above");
        race.closed = true;
        race.final_order = order;
        tracing::info!("npln referee: race {} closed{}", race.uuid, if force { " (late players dropped)" } else { "" });
    }
    if new != doc || close {
        gs.docs.insert(result_path.clone(), new);
        gs.updated.insert(result_path.clone(), now());
        push(gs, &result_path, DOC_MODIFIED);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_field_paths_and_knockout_ids() {
        assert_eq!(field_path("`prp`.`user_name`"), vec!["prp", "user_name"]);
        assert_eq!(field_path("a.b"), vec!["a", "b"]);
        assert_eq!(knockout("Surv_1_2_3_4_ab12"), Some(("Surv_1_2_3_ab12".into(), 4)));
        assert_eq!(knockout("Race_1"), None);
        assert_eq!(bearer("bearer abc"), "abc");
        assert_eq!(bearer("Bearer abc"), "abc");
    }

    #[test]
    fn generic_session_reaps_gracefully_and_expires_unwatched() {
        use crate::matchmaking::{GENERIC_RECONNECT_GRACE, GENERIC_STALE, reap_generic_sessions};

        let (tx1, _rx1) = tokio::sync::mpsc::unbounded_channel();
        let (tx2, _rx2) = tokio::sync::mpsc::unbounded_channel();
        let sid = "gs-reap-test";
        let unwatched = "gs-unwatched-test";
        let (tok1, tok2) = ("tok-reap-1", "tok-reap-2");
        let t0 = now();
        with(|s| {
            let mut gs = Session::new("other-tenant", sid, "Normal24", 24);
            gs.members = vec!["u-p1".into(), "u-p2".into()];
            gs.last_active = t0;
            s.sessions.insert(sid.into(), gs);
            s.gamesync_tokens.insert(tok1.into(), GamesyncToken::new(sid, "u-p1"));
            s.gamesync_tokens.insert(tok2.into(), GamesyncToken::new(sid, "u-p2"));
            s.aliases.insert("999111".into(), sid.into());
            s.creation_tickets.insert("gsct-9991".into(), ("t".into(), sid.into()));

            let mut idle = Session::new("other-tenant", unwatched, "Normal24", 24);
            idle.members = vec!["u-idle".into()];
            idle.last_active = t0;
            s.sessions.insert(unwatched.into(), idle);
            s.aliases.insert("999222".into(), unwatched.into());
        });

        // Ages this test's session and reaps at the real time: a later time would reap the other tests' sessions too.
        let reap_after = |s: &mut crate::matchmaking::State, sid: &str, idle: u64| {
            let gs = s.sessions.get_mut(sid).unwrap();
            let at = now() - idle;
            gs.last_active = at;
            gs.disconnected.values_mut().for_each(|t| *t = at);
            reap_generic_sessions(s, now());
        };

        let (_, w1) = open(tok1, tx1).expect("open w1");
        let (_, w2) = open(tok2, tx2).expect("open w2");

        // Player 1 disconnects while player 2 stays connected: grace period keeps p1 temporarily.
        close(sid, w1);
        with(|s| {
            reap_after(s, sid, GENERIC_RECONNECT_GRACE - 10);
            assert!(s.sessions[sid].members.contains(&"u-p1".to_owned()), "kept during reconnect grace");
            reap_after(s, sid, GENERIC_RECONNECT_GRACE + 1);
            assert!(!s.sessions[sid].members.contains(&"u-p1".to_owned()), "departed member pruned after grace");
            assert!(s.sessions[sid].members.contains(&"u-p2".to_owned()));
        });

        // Player 2 disconnects: session stays alive during reconnect grace, then drops with all refs.
        close(sid, w2);
        with(|s| {
            reap_after(s, sid, GENERIC_RECONNECT_GRACE - 10);
            assert!(s.sessions.contains_key(sid), "survives brief reconnect window");
            reap_after(s, sid, GENERIC_RECONNECT_GRACE + 1);
            assert!(!s.sessions.contains_key(sid), "dropped once all members leave past grace");
            assert!(!s.gamesync_tokens.contains_key(tok1));
            assert!(!s.gamesync_tokens.contains_key(tok2));
            assert!(!s.aliases.contains_key("999111"));
            assert!(!s.creation_tickets.contains_key("gsct-9991"));
            // Unwatched session also expires after GENERIC_STALE.
            assert!(s.sessions.contains_key(unwatched));
            reap_after(s, unwatched, GENERIC_STALE);
            assert!(!s.sessions.contains_key(unwatched));
            assert!(!s.aliases.contains_key("999222"));
        });
    }

    fn int(fields: &[(&str, i64)]) -> Map {
        fields.iter().map(|(k, v)| ((*k).to_owned(), Value::Int(*v))).collect()
    }

    /// Write `case` (1 update, 2 set, 3 transform, 4 delete) of a document.
    fn write(case: u64, path: &str, fields: &Map) -> Out {
        let named = Out::new().str(1, &format!("docs/{path}"));
        Out::new().msg(case, &match case {
            1 | 2 => Out::new().msg(1, &named.msg(2, &mapvalue::encode_map(fields))),
            3 => named.msg(2, &Out::new().str(1, "upcsid").str(7, "v")),
            _ => named,
        })
    }

    fn commit(writes: &[&Out]) -> Vec<u8> {
        writes.iter().fold(Out::new(), |o, w| o.msg(1, w)).0
    }

    fn defer(w: &Out) -> Vec<u8> {
        Out::new().msg(2, &Out::new().msg(1, &Out::new().msg(1, &Out::new().str(1, "d").msg(2, w)))).0
    }

    /// The gRPC status of a call by the member `uid` of `sid` ("" for a reply).
    fn send(sid: &str, uid: &str, method: &str, request: &[u8]) -> &'static str {
        let bearer = format!("gs-{sid}-{uid}");
        let caller = crate::Caller { tenant: String::new(), uid: String::new(), bearer };
        match crate::dispatch(&format!("/nn.npln.gamesync.v1.Gamesync/{method}"), &[request], &caller) {
            Some(crate::Reply::Unary(_)) => "",
            Some(crate::Reply::Error(code, _)) => code,
            _ => panic!("no answer"),
        }
    }

    /// A session of u-1 (the host), u-2 and u-3, at stations 1 to 3, with a race closed by the server.
    fn session(sid: &str, tenant: &str) {
        let mut gs = Session::new(tenant, sid, "Normal24", 24);
        for n in 1..=3 {
            let mut us = int(&[("ussid", n)]);
            us.insert("uid".into(), Value::Str(format!("u-{n}")));
            gs.members.push(format!("u-{n}"));
            gs.docs.insert(format!("__us/us-{n}"), us);
            gs.docs.insert(format!("__pgn/All/__pus/us-{n}"), int(&[("ussid", n)]));
        }
        for p in ["__gs/f", "__gs/s", "__gs/m", "PlayerStatic/3", "DPIS/3", "@@RefereeResult/r"] {
            gs.docs.insert(p.into(), int(&[("status", 1)]));
        }
        with(|s| {
            for uid in &gs.members {
                s.gamesync_tokens.insert(format!("gs-{sid}-{uid}"), GamesyncToken::new(sid, uid));
            }
            s.sessions.insert(sid.into(), gs);
        });
    }

    fn docs(sid: &str) -> std::collections::BTreeMap<String, Map> {
        with(|s| s.sessions[sid].docs.clone())
    }

    #[test]
    fn a_member_cannot_write_for_the_server_or_another() {
        for (sid, tenant) in [("deny-w", crate::MARIO_KART_WORLD), ("deny-j", crate::JAMBOREE)] {
            session(sid, tenant);
            let before = docs(sid);
            let fields = int(&[("x", 1)]);
            let ours = write(2, "Swarm/1", &fields);
            let refused = |uid: &str, case: u64, path: &str| {
                let w = write(case, path, &fields);
                assert_eq!(send(sid, uid, "WriteDocuments", &commit(&[&ours, &w])), PERMISSION_DENIED, "{uid} {case} {path}");
                assert_eq!(send(sid, uid, "CommitTransaction", &commit(&[&w])), PERMISSION_DENIED, "{uid} {case} {path}");
                assert_eq!(send(sid, uid, "WriteDocuments", &[commit(&[&ours]), defer(&w)].concat()), PERMISSION_DENIED, "deferred {path}");
                if let 2 | 3 = case {
                    let lazy = Out::new().msg(1, &Out::new().bytes(case - 1, pb::first(&w.0, case).unwrap())).0;
                    assert_eq!(send(sid, uid, "LazyWriteDocuments", &lazy), PERMISSION_DENIED, "lazy {path}");
                }
            };
            for case in 1..=4 {
                // the host too
                for uid in ["u-1", "u-2"] {
                    for path in ["@@RefereeResult/r", "@@RefereeResult/new", "__gs/f", "__gs/s", "__gs/f/x", "__gs/s/x", "__us/us-3", "__us/us-9", "@@RefereeReport/r/User/3", "PlayerStatic/3", "DPIS/3"] {
                        refused(uid, case, path);
                    }
                }
                refused("u-2", case, "__us/us-2/x");
                refused("u-2", case, "@@RefereeReport/r/User/us-2");
                refused("u-2", case, "__pgn/All/__pus/us-3");
                refused("u-2", case, "__pgn/All/__pus/us-2/__pus/us-3");
                if case != 4 {
                    refused("u-1", case, "__pgn/All/__pus/us-3");
                }
            }
            assert_eq!(docs(sid), before, "nothing applied");
            assert!(with(|s| s.sessions[sid].deferments.is_empty()), "nothing deferred");
        }
        assert_eq!(send("deny-none", "u-1", "WriteDocuments", &[]), FAILED_PRECONDITION);
    }

    #[test]
    fn members_write_what_the_games_write() {
        for (sid, tenant) in [("allow-w", crate::MARIO_KART_WORLD), ("allow-j", crate::JAMBOREE)] {
            session(sid, tenant);
            let fields = int(&[("x", 1)]);
            let ok = |uid: &str, w: &Out| assert_eq!(send(sid, uid, "WriteDocuments", &commit(&[w])), "", "{uid} {:?}", write_path(&w.0));
            let theirs = ["PlayerStatic/2", "DPIS/2", "Companion/2", "@@KeepAlive/2", "@@RefereeRequest/2/Request/1_1_0_1_a", "@@RefereeReport/r/User/2"];
            let shared = ["Companion/1", "@@KeepAlive/1", "__gs/m", "Global/Session", "Swarm/1", "__mt/nat_traversal", "__pgn/All/__stu/us-1", "__pgn/All/__stu/us-2"];
            for path in theirs.into_iter().chain(shared).chain(["__us/us-2", "__pgn/All/__pus/us-2"]) {
                ok("u-2", &write(1, path, &fields));
                assert_eq!(docs(sid)[path].get("x"), Some(&Value::Int(1)), "{path}");
            }
            assert_eq!(docs(sid)["__gs/s"], docs(sid)["__gs/m"], "the server still copies the flags");
            ok("u-2", &write(3, "__pgn/All/__pus/us-2", &fields));
            assert_eq!(docs(sid)["__pgn/All/__pus/us-2"]["upcsid"], Value::Int(20002));
            // its own record goes with its stream
            assert_eq!(send(sid, "u-2", "WriteDocuments", &defer(&write(4, "__pgn/All/__pus/us-2", &fields))), "");
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            let (_, watcher) = open(&format!("gs-{sid}-u-2"), tx).unwrap();
            close(sid, watcher);
            assert!(!docs(sid).contains_key("__pgn/All/__pus/us-2"));
            // the host drops a guest
            ok("u-1", &write(4, "__pgn/All/__pus/us-3", &fields));
            assert!(!docs(sid).contains_key("__pgn/All/__pus/us-3"));
        }
    }

    #[test]
    fn deferred_writes_are_checked_again_when_they_run() {
        let fields = int(&[("x", 1)]);
        let run = |sid: &str, between: &dyn Fn()| {
            session(sid, crate::MARIO_KART_WORLD);
            assert_eq!(send(sid, "u-3", "WriteDocuments", &defer(&write(2, "PlayerStatic/3", &fields))), "");
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            let (_, watcher) = open(&format!("gs-{sid}-u-3"), tx).unwrap();
            between();
            close(sid, watcher);
            docs(sid)["PlayerStatic/3"].contains_key("x")
        };
        assert!(run("defer-stays", &|| {}));
        assert!(!run("defer-station", &|| assert_eq!(send("defer-station", "u-3", "WriteDocuments", &commit(&[&write(4, "__us/us-3", &fields)])), "")));
        assert!(!run("defer-left", &|| with(|s| crate::matchmaking::leave(s, "defer-left", "u-3"))));
    }

    #[test]
    fn a_write_that_names_no_document_changes_nothing() {
        session("nameless", crate::MARIO_KART_WORLD);
        let before = docs("nameless");
        for w in [Out::new().msg(2, &Out::new()), Out::new().msg(2, &Out::new().msg(1, &Out::new())), Out::new().msg(3, &Out::new()), Out::new().msg(4, &Out::new())] {
            assert_eq!(send("nameless", "u-1", "WriteDocuments", &commit(&[&w])), "");
        }
        assert_eq!(docs("nameless"), before);
        // an update without a document before one that has it: only the named one is written
        let w = [Out::new().msg(1, &Out::new()).0, write(2, "Swarm/1", &int(&[("x", 1)])).0].concat();
        assert_eq!(send("nameless", "u-1", "WriteDocuments", &Out::new().bytes(1, &w).0), "");
        assert!(!docs("nameless").contains_key("") && docs("nameless").contains_key("Swarm/1"));
    }

    #[test]
    fn a_member_cannot_take_another_station() {
        session("station", crate::MARIO_KART_WORLD);
        let as_3 = int(&[("ussid", 3), ("uid", 3), ("st", 3)]);
        let send = |w: &Out| assert_eq!(send("station", "u-2", "WriteDocuments", &commit(&[w])), "");
        let report = |n: i64| with(|s| may_write(&s.sessions["station"], "u-2", &write(2, &format!("@@RefereeReport/r/User/{n}"), &as_3).0));
        send(&write(2, "__us/us-2", &as_3));
        let us = docs("station")["__us/us-2"].clone();
        assert_eq!((us["ussid"].clone(), us["uid"].clone(), us["st"].clone()), (Value::Int(2), Value::Str("u-2".into()), Value::Int(3)));
        assert!(report(2) && !report(3));
        // nor by making the document anew
        send(&write(4, "__us/us-2", &as_3));
        send(&write(2, "__us/us-2", &as_3));
        assert!(!report(2) && !report(3));
    }
}
