//! What Rustendo keeps for a Splatoon 3 player: the cloud save (toyohr CloudSave) and the documents and attachments
//! of Ugcstore. One file per player, `splatoon3/<uid>.json` under `NPLN_UGC_DIR`, replaced whole; a change is only
//! answered once it is on disk.
//!
//! The store in ugc.rs is not shared: Splatoon 3 needs a commit to apply entirely or not at all, field
//! masks and preconditions, and no player may write another's documents.
//!
//! Behaviour adapted from OpenPak's npln server (`titles/splatoon-3/npln`: cloudsave.go, ugcstore.go, drawing.go),
//! Copyright the OpenPak contributors, AGPL-3.0-only.

use super::{Answer, Fail, TENANT, last, missing, sha256};
use crate::mapvalue::{self, Map, Value};
use crate::pb::{self, Out, Val};
use crate::{ALREADY_EXISTS, FAILED_PRECONDITION, INVALID_ARGUMENT, PERMISSION_DENIED, UNAVAILABLE, ugc};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;

const MAX_DOC: usize = 256 << 10;
const MAX_SAVE: usize = 4 << 20;
const MAX_DOCS: usize = 4096;
const MAX_PATH: usize = 1024;
const MAX_WRITES: usize = 100;

pub fn dir() -> PathBuf {
    ugc::dir().join("splatoon3")
}

/// Fields with their times, in nanoseconds since 1970: the game sends a document's update time back to say which
/// version it read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Doc {
    pub fields: Map,
    pub created: u64,
    pub updated: u64,
}

#[derive(Clone, Default)]
struct Player {
    save: Option<Doc>,
    docs: BTreeMap<String, Doc>,
    /// attachment name (a document's path and what follows it) -> its bytes' blob in ugc.rs
    attachments: BTreeMap<String, String>,
    /// documents shown to others, by path (sharing.rs)
    posts: BTreeMap<String, Post>,
    /// `<list>/<code>` -> the document's path
    codes: BTreeMap<String, String>,
    /// gear orders behind the one the game sees
    orders: Vec<Map>,
}

#[derive(Clone)]
struct Post {
    kind: String,
    at: u64,
    /// who gave it a "Fresh!"
    votes: BTreeSet<String>,
}

static PLAYERS: Mutex<Option<HashMap<String, Player>>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut HashMap<String, Player>) -> T) -> T {
    let mut guard = PLAYERS.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.get_or_insert_with(load))
}

fn load() -> HashMap<String, Player> {
    let doc = |j: &Json| Doc {
        fields: mapvalue::exact_map(&ugc::b64_decode(j["fields"].as_str().unwrap_or_default())),
        created: j["created"].as_u64().unwrap_or(0),
        updated: j["updated"].as_u64().unwrap_or(0),
    };
    let files = std::fs::read_dir(dir()).into_iter().flatten().flatten().map(|f| f.path());
    files
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .filter_map(|p| {
            let uid = p.file_stem()?.to_str()?.to_owned();
            // A save that cannot be read must stop the server, not look like a new player and be overwritten.
            let j: Json = std::fs::read(&p).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            let docs = j["docs"].as_object().into_iter().flatten().map(|(k, d)| (k.clone(), doc(d))).collect();
            let attachments = j["attachments"].as_object().into_iter().flatten();
            let attachments = attachments.filter_map(|(k, t)| Some((k.clone(), t.as_str()?.to_owned()))).collect();
            let text = |v: &Json| v.as_str().map(str::to_owned);
            let post = |p: &Json| Post {
                kind: text(&p["kind"]).unwrap_or_default(),
                at: p["at"].as_u64().unwrap_or(0),
                votes: p["votes"].as_array().into_iter().flatten().filter_map(text).collect(),
            };
            let posts = j["posts"].as_object().into_iter().flatten().map(|(k, p)| (k.clone(), post(p))).collect();
            let codes = j["codes"].as_object().into_iter().flatten().filter_map(|(k, p)| Some((k.clone(), text(p)?))).collect();
            let orders = j["orders"].as_array().into_iter().flatten().map(|o| doc(o).fields).collect();
            Some((uid, Player { save: j.get("save").filter(|s| s.is_object()).map(doc), docs, attachments, posts, codes, orders }))
        })
        .collect()
}

fn persist(uid: &str, p: &Player) -> std::io::Result<()> {
    let doc = |d: &Doc| json!({ "fields": ugc::b64_encode(&mapvalue::encode_map(&d.fields).0), "created": d.created, "updated": d.updated });
    let docs: serde_json::Map<String, Json> = p.docs.iter().map(|(k, d)| (k.clone(), doc(d))).collect();
    let post = |p: &Post| json!({ "kind": p.kind, "at": p.at, "votes": p.votes });
    let posts: serde_json::Map<String, Json> = p.posts.iter().map(|(k, p)| (k.clone(), post(p))).collect();
    let orders: Vec<Json> = p.orders.iter().map(|o| json!({ "fields": ugc::b64_encode(&mapvalue::encode_map(o).0) })).collect();
    let j = json!({ "save": p.save.as_ref().map(doc), "docs": docs, "attachments": p.attachments, "posts": posts, "codes": p.codes, "orders": orders });
    let (path, tmp) = (dir().join(format!("{uid}.json")), dir().join(format!("{uid}.tmp")));
    std::fs::create_dir_all(dir())?;
    std::fs::write(&tmp, j.to_string())?;
    std::fs::rename(tmp, path)
}

/// Changes a player's data: kept only when `f` succeeds and the file is written.
fn change<T>(players: &mut HashMap<String, Player>, uid: &str, f: impl FnOnce(&mut Player) -> Result<T, Fail>) -> Result<T, Fail> {
    let mut p = players.get(uid).cloned().unwrap_or_default();
    let done = f(&mut p)?;
    persist(uid, &p).map_err(|e| {
        tracing::error!("npln splatoon3: data of {uid} not saved: {e}");
        Fail::Status(UNAVAILABLE, "storage unavailable")
    })?;
    players.insert(uid.to_owned(), p);
    Ok(done)
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64)
}

/// The next update time: always later than the last, whatever the clock did.
fn after(last: u64) -> u64 {
    now().max(last + 1_000_000)
}

pub fn stamp(ns: u64) -> Out {
    Out::new().varint(1, ns / 1_000_000_000).varint(2, ns % 1_000_000_000)
}

/// A timestamp as a document's field.
pub fn time(ns: u64) -> Value {
    Value::Raw(Out::new().msg(6, &stamp(ns)).0)
}

pub fn nanos(timestamp: &[u8]) -> u64 {
    pb::uint(timestamp, 1).unwrap_or(0).saturating_mul(1_000_000_000).saturating_add(pb::uint(timestamp, 2).unwrap_or(0))
}

// ---- cloud save

/// The number shown after a player's name.
fn name_tag(uid: &str) -> String {
    let h = sha256(format!("splatoon3-name-tag:{uid}").as_bytes());
    format!("{:04}", u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 10_000)
}

/// Stored arrays: an empty one is kept as null, as the game's own reader wants it.
fn stored(v: Value) -> Value {
    match v {
        Value::List(l) if l.is_empty() => mapvalue::null(),
        Value::List(l) => Value::List(l.into_iter().map(stored).collect()),
        Value::Map(m) => Value::Map(m.into_iter().map(|(k, v)| (k, stored(v))).collect()),
        v => v,
    }
}

/// A save write holds only what changed: maps merge at every depth, anything else replaces.
fn merge(old: &mut Map, new: Map) {
    for (k, v) in new {
        match (old.get_mut(&k), v) {
            (Some(Value::Map(o)), Value::Map(n)) => merge(o, n),
            (_, v) => drop(old.insert(k, stored(v))),
        }
    }
}

fn record(uid: &str, d: &Doc) -> Vec<u8> {
    let name = format!("tenants/{TENANT}/saveRecords/{uid}");
    Out::new().str(1, &name).msg(2, &mapvalue::encode_map(&d.fields)).msg(3, &stamp(d.created)).msg(4, &stamp(d.updated)).0
}

/// The game locks private battles until this says a first battle was watched, and that battle needs eight players
/// (OpenPak's finding, `titles/splatoon-3/npln/cloudsave.go`). A small server may never have them: always say so.
fn unlock_private(save: &mut Map) -> bool {
    let lobby = save.entry("LobbyVersus".into()).or_insert(Value::Null);
    if !matches!(lobby, Value::Map(_)) {
        *lobby = Value::Map(Map::new());
    }
    let Value::Map(lobby) = lobby else { return false };
    lobby.insert("IsWatchedAfterFirstBattle".into(), Value::Bool(true)) != Some(Value::Bool(true))
}

/// `PlayerRank` of level 10, the least a save has: the game counts from 0. It opens the shops, Salmon Run and
/// Anarchy Battles by itself at the levels they need.
const START_RANK: i64 = 9;

fn whole(m: &Map, key: &str) -> i64 {
    m.get(key).and_then(Value::int).unwrap_or(0)
}

/// Raises a save below level 10 to it, with the weapon licence each level gives (field meanings from OpenPak's
/// cloudsave.go). A save that is further already stays as it is.
fn start_level(save: &mut Map) {
    let missing = START_RANK - whole(save, "PlayerRank");
    if missing > 0 {
        let licences = whole(save, "WeaponLicense") + missing;
        save.extend([("PlayerRank", START_RANK), ("PlayerRankExp", 0), ("WeaponLicense", licences)].map(|(k, n)| (k.to_owned(), Value::Int(n))));
    }
}

/// A console may still count from level 1 until it reads its new save back: what it writes must not undo the start
/// level. A save still below it is raised when a console reads it, not here: the console does not see what a write
/// changes.
fn keep_start_level(save: &Map, new: &mut Map) {
    if new.contains_key("PlayerRank") && whole(new, "PlayerRank") < START_RANK && whole(save, "PlayerRank") >= START_RANK {
        for k in ["PlayerRank", "PlayerRankExp", "WeaponLicense"] {
            new.remove(k);
        }
    }
}

/// Changes a save and stamps it. Every call works on the caller's own save, whatever name the request gives.
fn edit(p: &mut Player, uid: &str, f: impl FnOnce(&mut Doc)) -> Result<Doc, Fail> {
    let save = p.save.as_mut().ok_or(Fail::Status(crate::NOT_FOUND, "save record not found"))?;
    f(save);
    unlock_private(&mut save.fields);
    save.fields.entry("Identifier".into()).or_insert_with(|| Value::Str(name_tag(uid)));
    save.updated = after(save.updated);
    if mapvalue::encode_map(&save.fields).0.len() > MAX_SAVE {
        return Err(Fail::Status(INVALID_ARGUMENT, "save record too large"));
    }
    Ok(save.clone())
}

fn write_save(uid: &str, f: impl FnOnce(&mut Doc)) -> Result<Doc, Fail> {
    with(|all| change(all, uid, |p| edit(p, uid, f)))
}

pub fn cloud_save(method: &str, request: &[u8], uid: &str) -> Option<Answer> {
    let data = |record: Option<&[u8]>| record.and_then(|r| pb::first(r, 2)).map(mapvalue::exact_map).unwrap_or_default();
    Some(match method {
        "GetSaveRecord" => with(|all| match all.get(uid).and_then(|p| p.save.as_ref()) {
            // a save from before private battles were unlocked, or below the start level
            Some(s) if unlock_private(&mut s.fields.clone()) || whole(&s.fields, "PlayerRank") < START_RANK => {
                change(all, uid, |p| edit(p, uid, |s| start_level(&mut s.fields)))
            }
            Some(s) => Ok(s.clone()),
            None => Err(Fail::Missing("SaveRecord", pb::string(request, 1))),
        })
        .map(|s| {
            // for a player who still sees another level: what the console was given
            tracing::info!("npln splatoon3: {uid} reads a save of level {}", whole(&s.fields, "PlayerRank") + 1);
            record(uid, &s)
        }),
        // A console without a local save creates one even when the account has a record; a refusal ends in 2321-0384.
        // It gets the old record: its empty save must not undo the player's progress.
        "CreateSaveRecord" => with(|all| {
            change(all, uid, |p| {
                if p.save.is_some() {
                    tracing::info!("npln splatoon3: {uid} creates a save it has already; keeping the old one");
                    return edit(p, uid, |s| start_level(&mut s.fields));
                }
                p.save = Some(Doc { created: now(), ..Doc::default() });
                edit(p, uid, |s| {
                    merge(&mut s.fields, data(pb::first(request, 3)));
                    start_level(&mut s.fields);
                })
            })
        })
        .map(|s| record(uid, &s)),
        "ValidateSaveRecord" => Ok(Vec::new()),
        "WriteSaveRecord" => write_save(uid, |s| {
            // Applied even when the game read an older version: refusing would lose the match's result.
            if pb::first(request, 2).is_some_and(|t| nanos(t) != s.updated) {
                tracing::info!("npln splatoon3: {uid} writes over a save newer than the one read");
            }
            let mut new = data(pb::first(request, 5));
            keep_start_level(&s.fields, &mut new);
            merge(&mut s.fields, new);
        })
        .map(|s| Out::new().msg(1, &stamp(s.updated)).0),
        "ChangeUserName" => write_save(uid, |s| drop(s.fields.insert("UserName".into(), Value::Str(pb::string(request, 2))))).map(|s| {
            let tag = s.fields.get("Identifier").map(Value::text).unwrap_or_default();
            Out::new().str(1, &tag).msg(2, &stamp(s.updated)).msg(3, &stamp(s.updated)).0
        }),
        "DeleteSaveRecord" => with(|all| {
            change(all, uid, |p| {
                p.save = None;
                Ok(Vec::new())
            })
        }),
        _ => return None,
    })
}

// ---- documents

/// A document name's part up to `/documents/` (the reply repeats it as asked) and its path.
fn split(name: &str) -> Result<(&str, &str), Fail> {
    name.strip_prefix("tenants/")
        .and_then(|_| name.split_once("/documents/"))
        .filter(|(_, p)| !p.is_empty() && p.len() <= MAX_PATH && !p.contains("//") && !p.contains('\0'))
        .ok_or(Fail::Status(INVALID_ARGUMENT, "not a document name"))
}

fn owner(all: &HashMap<String, Player>, path: &str) -> Option<String> {
    let mut seg = path.split('/');
    while let Some(s) = seg.next() {
        if s == "users" {
            if let Some(u) = seg.clone().next().filter(|u| u.starts_with("u-")) {
                return Some(u.to_owned());
            }
        }
    }
    all.iter().find(|(_, p)| p.docs.contains_key(path) || p.attachments.contains_key(path)).map(|(u, _)| u.clone())
}

/// A path's players must all be the caller, and a path that names none belongs to who wrote it first.
fn may_write(all: &HashMap<String, Player>, uid: &str, path: &str) -> Result<(), Fail> {
    let seg: Vec<&str> = path.split('/').collect();
    let others = seg.windows(2).any(|w| w[0] == "users" && w[1].starts_with("u-") && w[1] != uid);
    if others || owner(all, path).is_some_and(|o| o != uid) {
        return Err(Fail::Status(PERMISSION_DENIED, "not your document"));
    }
    Ok(())
}

fn find<'a>(all: &'a HashMap<String, Player>, path: &str) -> Option<&'a Doc> {
    all.get(&owner(all, path)?)?.docs.get(path)
}

pub fn document(name: &str, d: &Doc) -> Out {
    Out::new().str(1, name).msg(2, &mapvalue::encode_map(&d.fields)).msg(3, &stamp(d.created)).msg(4, &stamp(d.updated))
}

pub fn get_document(request: &[u8]) -> Answer {
    let name = pb::string(request, 1);
    let (_, path) = split(&name)?;
    with(|all| find(all, path).map(|d| document(&name, d).0)).map_or_else(|| missing("Document", &name), Ok)
}

/// BulkGetDocuments, a stream: {1 found | 2 the missing name, 4 read time} for each name.
pub fn bulk_get(request: &[u8]) -> Vec<Vec<u8>> {
    let read = stamp(now());
    with(|all| {
        pb::all(request, 2)
            .into_iter()
            .map(|n| {
                let name = String::from_utf8_lossy(n);
                let found = split(&name).ok().and_then(|(_, path)| find(all, path));
                found.map_or_else(|| Out::new().str(2, &name), |d| Out::new().msg(1, &document(&name, d))).msg(4, &read).0
            })
            .collect()
    })
}

pub fn get_path<'a>(m: &'a Map, keys: &[String]) -> Option<&'a Value> {
    let (first, rest) = keys.split_first()?;
    match (m.get(first)?, rest.is_empty()) {
        (v, true) => Some(v),
        (Value::Map(inner), false) => get_path(inner, rest),
        _ => None,
    }
}

pub fn set_path(m: &mut Map, keys: &[String], v: Option<Value>) {
    let Some((first, rest)) = keys.split_first() else { return };
    if rest.is_empty() {
        match v {
            Some(v) => drop(m.insert(first.clone(), v)),
            None => drop(m.remove(first)),
        }
        return;
    }
    if !matches!(m.get(first), Some(Value::Map(_))) {
        if v.is_none() {
            return;
        }
        m.insert(first.clone(), Value::Map(Map::new()));
    }
    if let Some(Value::Map(inner)) = m.get_mut(first) {
        set_path(inner, rest, v);
    }
}

pub fn number(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Int(x) => Some(*x as f64),
        Value::Fixed32(x) => Some(f32::from_bits(*x).into()),
        Value::Fixed64(x) => Some(f64::from_bits(*x)),
        _ => None,
    }
}

/// One field transform {1 path, 2 server time | 3 add | 4 maximum | 5 minimum | 6 add}: the new value.
fn transform(fields: &mut Map, t: &[u8], time: u64) -> Option<Value> {
    let keys = crate::gamesync::field_path(&pb::string(t, 1));
    let old = get_path(fields, &keys).cloned();
    let new = pb::decode(t)?.into_iter().find_map(|(n, v)| match (n, v) {
        (2, _) => Some(self::time(time)),
        (3 | 6, Val::Len(b)) => Some(match (&old, mapvalue::exact(b)) {
            (Some(Value::Int(a)), Value::Int(b)) => Value::Int(a.saturating_add(b)),
            (None, v) => v,
            (a, b) => Value::Fixed64((number(a.as_ref()).unwrap_or(0.0) + number(Some(&b)).unwrap_or(0.0)).to_bits()),
        }),
        (4 | 5, Val::Len(b)) => {
            let given = mapvalue::exact(b);
            let keep = number(old.as_ref()).zip(number(Some(&given))).is_some_and(|(a, b)| if n == 4 { a >= b } else { a <= b });
            if keep { old.clone() } else { Some(given) }
        }
        _ => None,
    })?;
    set_path(fields, &keys, Some(new.clone()));
    Some(new)
}

/// {1 must exist (or not) | 2 the update time it must have}
fn precondition(p: Option<&[u8]>, current: Option<&Doc>) -> Result<(), Fail> {
    let Some(p) = p else { return Ok(()) };
    if let Some(t) = pb::first(p, 2) {
        return if current.is_some_and(|d| d.updated == nanos(t)) { Ok(()) } else { Err(Fail::Status(FAILED_PRECONDITION, "document changed")) };
    }
    match (pb::uint(p, 1), current.is_some()) {
        (Some(1), false) => Err(Fail::Status(crate::NOT_FOUND, "no such document")),
        (Some(0), true) => Err(Fail::Status(ALREADY_EXISTS, "document already exists")),
        _ => Ok(()),
    }
}

/// A write's case, its message and the document or attachment it names.
fn target(write: &[u8]) -> Option<(u64, &[u8], String)> {
    let Some((case, Val::Len(op))) = pb::decode(write)?.into_iter().next() else { return None };
    Some((case, op, if case == 1 { pb::string(pb::first(op, 1).unwrap_or_default(), 1) } else { pb::string(op, 1) }))
}

/// The paths a commit writes to; what it only deletes is left out.
pub fn written(request: &[u8]) -> Vec<String> {
    let targets = pb::all(request, 2).into_iter().filter_map(target).filter(|(case, ..)| !matches!(case, 2 | 4));
    targets.filter_map(|(_, _, name)| path_of(&name).ok().map(str::to_owned)).collect()
}

/// Whether an attachment, or the document itself, is this document's.
fn belongs(name: &str, document: &str) -> bool {
    name.strip_prefix(document).is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// Removes a document and all that hangs on it; returns its attachments' blobs, to remove once this is on disk.
fn remove(p: &mut Player, path: &str) -> Vec<String> {
    p.docs.remove(path);
    p.posts.remove(path);
    p.codes.retain(|_, of| of != path);
    let mine: Vec<String> = p.attachments.keys().filter(|a| belongs(a, path)).cloned().collect();
    mine.iter().filter_map(|a| p.attachments.remove(a)).collect()
}

/// CommitDocuments: every write or none. {1 a result per write {1 update time, 2 transformed values}, 2 commit time}
pub fn commit(request: &[u8], uid: &str) -> Answer {
    let writes = pb::all(request, 2);
    if writes.len() > MAX_WRITES {
        return Err(Fail::Status(INVALID_ARGUMENT, "too many writes"));
    }
    with(|all| {
        let mut parsed = Vec::new();
        for w in writes {
            let (case, op, name) = target(w).ok_or(Fail::Status(INVALID_ARGUMENT, "not a write"))?;
            let path = split(&name)?.1.to_owned();
            may_write(all, uid, &path)?;
            parsed.push((case, op, path));
        }
        let mut dropped = Vec::new();
        let done = change(all, uid, |p| {
            let mut reply = Out::new();
            let time = after(parsed.iter().filter_map(|(_, _, path)| p.docs.get(path)).map(|d| d.updated).max().unwrap_or(0));
            for (case, op, path) in parsed {
                let mut result = Out::new().msg(1, &stamp(time));
                let current = p.docs.get(&path);
                match case {
                    1 => {
                        precondition(pb::first(op, 3), current)?;
                        let given = pb::first(op, 1).and_then(|d| pb::first(d, 2)).map(mapvalue::exact_map).unwrap_or_default();
                        let mask: Vec<String> = pb::all(op, 2).into_iter().flat_map(|m| pb::all(m, 1)).map(|m| String::from_utf8_lossy(m).into_owned()).collect();
                        let mask: Vec<&str> = mask.iter().map(|m| m.strip_prefix("fields.").unwrap_or(m)).filter(|m| !matches!(*m, "name" | "create_time" | "update_time")).collect();
                        let mut d = current.cloned().unwrap_or(Doc { created: time, ..Doc::default() });
                        if mask.is_empty() || mask.iter().any(|m| matches!(*m, "" | "*" | "fields")) {
                            d.fields = given;
                        } else {
                            for m in mask {
                                let keys = crate::gamesync::field_path(m);
                                set_path(&mut d.fields, &keys, get_path(&given, &keys).cloned());
                            }
                        }
                        super::rating::keep(&path, p.docs.get(&path).map(|d| &d.fields), &mut d.fields);
                        d.updated = time;
                        p.docs.insert(path, d);
                    }
                    2 => {
                        precondition(pb::first(op, 2), current)?;
                        dropped.extend(remove(p, &path));
                    }
                    3 => {
                        if pb::uint(op, 3).is_some_and(|e| (e != 0) != p.attachments.contains_key(&path)) {
                            return Err(Fail::Status(FAILED_PRECONDITION, "attachment existence"));
                        }
                        let body = pb::first(op, 2).filter(|b| (1..=MAX_DOC).contains(&b.len())).ok_or(Fail::Status(INVALID_ARGUMENT, "attachment size"))?;
                        let blob = ugc::store_blob(body).map_err(|_| Fail::Status(UNAVAILABLE, "storage unavailable"))?;
                        dropped.extend(p.attachments.insert(path, blob));
                    }
                    4 => dropped.extend(p.attachments.remove(&path)),
                    5 => {
                        let blob = ugc::uploaded(&pb::string(op, 2), super::TENANT, uid).ok_or(Fail::Status(PERMISSION_DENIED, "invalid upload"))?;
                        dropped.extend(p.attachments.insert(path, blob));
                    }
                    6 => {
                        let mut d = current.cloned().unwrap_or(Doc { created: time, ..Doc::default() });
                        for t in pb::all(op, 2).into_iter().chain(pb::all(op, 3)) {
                            let v = transform(&mut d.fields, t, time).unwrap_or_else(mapvalue::null);
                            result = result.msg(2, &mapvalue::encode(&v));
                        }
                        super::rating::keep(&path, p.docs.get(&path).map(|d| &d.fields), &mut d.fields);
                        d.updated = time;
                        p.docs.insert(path, d);
                    }
                    _ => return Err(Fail::Status(INVALID_ARGUMENT, "unknown write")),
                }
                reply = reply.msg(1, &result);
            }
            next_order(p, uid, time);
            count_votes(p);
            if p.docs.values().any(|d| d.updated == time && mapvalue::encode_map(&d.fields).0.len() > MAX_DOC) {
                return Err(Fail::Status(INVALID_ARGUMENT, "document too large"));
            }
            if p.docs.len() + p.attachments.len() > MAX_DOCS {
                return Err(Fail::Status(FAILED_PRECONDITION, "too many documents"));
            }
            Ok(reply.msg(2, &stamp(time)).0)
        })?;
        ugc::remove_blobs(&dropped);
        Ok(done)
    })
}

/// IssueAttachmentUri {1 the attachment's name}: a download link.
pub fn attachment_uri(request: &[u8]) -> Answer {
    let name = pb::string(request, 1);
    let (_, path) = split(&name)?;
    match with(|all| all.values().find_map(|p| p.attachments.get(path).cloned())) {
        Some(blob) => Ok(Out::new().str(1, &ugc::link_blob(&blob)).0),
        None => missing("Attachment", &name),
    }
}

// ---- documents shown to others (sharing.rs)

pub fn path_of(name: &str) -> Result<&str, Fail> {
    split(name).map(|(_, path)| path)
}

/// The game reads a post's votes from the document itself.
fn count_votes(p: &mut Player) {
    for (path, post) in &p.posts {
        if let Some(d) = p.docs.get_mut(path).filter(|d| !post.votes.is_empty() || d.fields.contains_key("IkasuNum")) {
            d.fields.insert("IkasuNum".into(), Value::Int(post.votes.len() as i64));
        }
    }
}

/// The owner of the document a request names, for a change to how it is shared.
fn shared_by(all: &HashMap<String, Player>, name: &str) -> Result<(String, String), Fail> {
    let path = path_of(name)?;
    let owner = owner(all, path).filter(|o| all.get(o).is_some_and(|p| p.docs.contains_key(path)));
    owner.map(|o| (o, path.to_owned())).ok_or_else(|| Fail::Missing("Document", name.to_owned()))
}

/// Shows a player's own document to everyone.
pub fn post(name: &str, uid: &str, kind: &str) -> Result<(), Fail> {
    with(|all| {
        let (_, path) = shared_by(all, name)?;
        may_write(all, uid, &path)?;
        change(all, uid, |p| {
            let post = p.posts.entry(path).or_insert_with(|| Post { kind: String::new(), at: 0, votes: BTreeSet::new() });
            (post.kind, post.at) = (kind.to_owned(), now());
            count_votes(p);
            Ok(())
        })
    })
}

/// One vote per player for a document that is shown.
pub fn vote(name: &str, uid: &str) -> Result<(), Fail> {
    with(|all| {
        let (owner, path) = shared_by(all, name)?;
        match all[&owner].posts.get(&path) {
            None => return Err(Fail::Missing("Document", name.to_owned())),
            Some(post) if post.votes.contains(uid) => return Ok(()),
            Some(_) => {}
        }
        change(all, &owner, |p| {
            p.posts.get_mut(&path).map(|post| post.votes.insert(uid.to_owned()));
            count_votes(p);
            Ok(())
        })
    })
}

/// The posts of a kind but for those of `blocked`: friends' first, then the latest.
/// shortcut: looks at every post each time; keep an index once there are many thousands.
pub fn posts(kind: &str, limit: usize, friends: &[String], blocked: &[String]) -> Vec<(String, Doc)> {
    with(|all| {
        let of_kind = all.iter().filter(|(u, _)| !blocked.contains(u)).flat_map(|(u, p)| p.posts.iter().filter(|(_, x)| x.kind == kind).map(move |(path, x)| (u, p, path, x)));
        let mut found: Vec<_> = of_kind.filter_map(|(u, p, path, x)| Some((!friends.contains(u), std::cmp::Reverse(x.at), path, p.docs.get(path)?))).collect();
        found.sort_by_key(|(stranger, at, path, _)| (*stranger, *at, *path));
        found.into_iter().take(limit).map(|(_, _, path, d)| (path.clone(), d.clone())).collect()
    })
}

/// Whether this is a document that is shown, or one's attachment.
pub fn is_shown(path: &str) -> bool {
    with(|all| all.values().any(|p| p.posts.keys().any(|post| belongs(path, post))))
}

/// Every post for the admin tools, the latest first.
pub fn admin_posts() -> Json {
    with(|all| {
        let mut posts: Vec<_> = all.iter().flat_map(|(u, p)| p.posts.iter().map(move |(path, x)| (u, p, path, x))).collect();
        posts.sort_by_key(|(_, _, path, x)| (std::cmp::Reverse(x.at), *path));
        let shown = posts.into_iter().filter_map(|(u, p, path, x)| {
            Some(json!({
                "path": path,
                "kind": x.kind,
                "user": u,
                "name": p.save.as_ref().and_then(|s| s.fields.get("UserName")).map(Value::text),
                "at": x.at / 1_000_000_000,
                "votes": x.votes.len(),
                "fields": mapvalue::map_json(&p.docs.get(path)?.fields),
                "attachments": p.attachments.keys().filter(|a| belongs(a, path)).collect::<Vec<_>>(),
            }))
        });
        Json::Array(shown.collect())
    })
}

/// The bytes of a post's attachment, for the admin tools; no other attachment is given out.
pub fn admin_attachment(name: &str) -> Option<Vec<u8>> {
    let blob = with(|all| all.values().find(|p| p.posts.keys().any(|post| belongs(name, post)))?.attachments.get(name).cloned())?;
    ugc::read_blob(&blob)
}

/// Deletes a post for an admin, with its document, votes, codes and attachments. None: there is no such post.
pub fn take_down(path: &str) -> Option<Result<(), Fail>> {
    with(|all| {
        let owner = all.iter().find(|(_, p)| p.posts.contains_key(path)).map(|(u, _)| u.clone())?;
        Some(change(all, &owner, |p| Ok(remove(p, path))).map(|blobs| ugc::remove_blobs(&blobs)))
    })
}

/// Lets a code stand for a document; returns when that document was made.
pub fn set_code(name: &str, uid: &str, code: &str, by_anyone: bool) -> Result<u64, Fail> {
    with(|all| {
        let (owner, path) = shared_by(all, name)?;
        if !by_anyone {
            may_write(all, uid, &path)?;
        }
        let p = &all[&owner];
        let created = p.docs[&path].created;
        if p.codes.get(code) != Some(&path) {
            change(all, &owner, |p| Ok(drop(p.codes.insert(code.to_owned(), path))))?;
        }
        Ok(created)
    })
}

pub fn by_code(code: &str) -> Option<(String, Doc)> {
    with(|all| {
        let (path, p) = all.values().find_map(|p| Some((p.codes.get(code)?, p)))?;
        Some((path.clone(), p.docs.get(path)?.clone()))
    })
}

/// The documents a player may list: their own and the posts of everyone they do not block. Any other takes its exact
/// name.
pub fn listed(uid: &str, wanted: impl Fn(&str) -> bool) -> Vec<(String, Doc)> {
    with(|all| {
        let blocked = super::people::blocked(uid);
        let docs = all.iter().filter(|(u, _)| !blocked.contains(u)).flat_map(|(u, p)| p.docs.iter().filter(move |(path, _)| u == uid || p.posts.contains_key(*path)));
        docs.filter(|(path, _)| wanted(path)).map(|(path, d)| (path.clone(), d.clone())).collect()
    })
}

// ---- gear ordered for a player, which Murch hands over in the game's plaza

const MAX_ORDERS: usize = 20;

fn order_path(uid: &str) -> String {
    format!("users/{uid}/orders/order")
}

/// The game sees one order and deletes its document once the gear is picked up or turned down: then comes the next.
fn next_order(p: &mut Player, uid: &str, time: u64) {
    if !p.orders.is_empty() && !p.docs.contains_key(&order_path(uid)) {
        let fields = p.orders.remove(0);
        p.docs.insert(order_path(uid), Doc { fields, created: time, updated: time });
    }
}

/// Orders gear {kind: head, clothes or shoes, gear_id, main_skill, price}. The limits are those OpenPak read from the
/// game (gesotown.go): with another price or skill it sees no order.
pub fn order(uid: &str, o: &Json) -> Result<(), &'static str> {
    let field = match o["kind"].as_str() {
        Some("head") => "HeadGear",
        Some("clothes") => "ClothesGear",
        Some("shoes") => "ShoesGear",
        _ => return Err("kind must be head, clothes or shoes"),
    };
    let number = |k: &str, ok: fn(i64) -> bool| o[k].as_i64().filter(|n| ok(*n)).map(Value::Int);
    let gear = number("gear_id", |n| (1..=100_000).contains(&n)).ok_or("gear_id must be 1 to 100000")?;
    let skill = number("main_skill", |n| (0..=13).contains(&n) || (100..=111).contains(&n)).ok_or("main_skill must be 0 to 13 or 100 to 111")?;
    let price = number("price", |n| (1..=999_999).contains(&n)).ok_or("price must be 1 to 999999")?;
    let gear = Value::Map([("GearId".to_owned(), gear), ("MainSkill".to_owned(), skill)].into());
    let fields: Map = [(field.to_owned(), gear), ("Price".to_owned(), price)].into();
    with(|all| {
        let p = all.get(uid).filter(|p| p.save.is_some()).ok_or("this player has no Splatoon 3 save")?;
        if p.orders.len() >= MAX_ORDERS {
            return Err("too many orders wait already");
        }
        change(all, uid, |p| {
            p.orders.push(fields);
            next_order(p, uid, after(0));
            Ok(())
        })
        .map_err(|_| "the order could not be saved")
    })
}

/// A player's orders, the one the game sees first.
pub fn orders(uid: &str) -> Json {
    with(|all| {
        let Some(p) = all.get(uid) else { return json!([]) };
        let seen = p.docs.get(&order_path(uid)).map(|d| &d.fields);
        seen.into_iter().chain(&p.orders).map(mapvalue::map_json).collect()
    })
}

/// Takes back all of a player's orders.
pub fn drop_orders(uid: &str) -> Result<(), Fail> {
    with(|all| {
        change(all, uid, |p| {
            p.orders.clear();
            p.docs.remove(&order_path(uid));
            Ok(())
        })
    })
}

// ---- documents the server itself makes (records.rs)

/// The player's document at `path`, made from `defaults` when there is none. With `renew`, one already there gets
/// the defaults it lacks and these keys anew.
pub fn prepare(uid: &str, path: &str, mut defaults: Map, renew: Option<&[String]>) -> Result<Doc, Fail> {
    with(|all| {
        let old = all.get(uid).and_then(|p| p.docs.get(path));
        let mut created = None;
        if let Some(old) = old {
            let Some(keys) = renew else { return Ok(old.clone()) };
            created = Some(old.created);
            defaults.extend(old.fields.iter().filter(|(k, _)| !keys.contains(k)).map(|(k, v)| (k.clone(), v.clone())));
            if defaults == old.fields {
                return Ok(old.clone());
            }
        }
        let time = after(old.map_or(0, |d| d.updated));
        let doc = Doc { fields: defaults, created: created.unwrap_or(time), updated: time };
        change(all, uid, |p| {
            p.docs.insert(path.to_owned(), doc.clone());
            Ok(doc)
        })
    })
}

/// Writes a document into a collection that holds the newest `keep`: their ids begin with their time.
pub fn add_newest(uid: &str, collection: &str, id: &str, fields: Map, keep: usize) -> Result<(), Fail> {
    with(|all| {
        change(all, uid, |p| {
            let (path, time) = (format!("{collection}/{id}"), after(0));
            let created = p.docs.get(&path).map_or(time, |d| d.created);
            p.docs.insert(path, Doc { fields, created, updated: time });
            let there: Vec<String> = p.docs.keys().filter(|k| k.strip_prefix(collection).is_some_and(|r| r.starts_with('/'))).cloned().collect();
            there.iter().take(there.len().saturating_sub(keep)).for_each(|old| drop(p.docs.remove(old)));
            Ok(())
        })
    })
}

/// The name a player gave themselves, from their save.
pub fn player_name(uid: &str) -> String {
    with(|all| all.get(uid)?.save.as_ref()?.fields.get("UserName").map(Value::text)).unwrap_or_default()
}

/// Every player's own record of this name.
pub fn of_everyone(record: &str) -> Vec<(String, Doc)> {
    let mine = |(uid, p): (&String, &Player)| Some((uid.clone(), p.docs.get(&format!("services/GameRecord/users/{uid}/{record}"))?.clone()));
    with(|all| all.iter().filter_map(mine).collect())
}

pub fn read(uid: &str, path: &str) -> Option<Doc> {
    with(|all| all.get(uid)?.docs.get(path).cloned())
}

/// Whether a request's last name segment can be part of a path.
pub fn id_of(name: &str) -> Option<&str> {
    Some(last(name)).filter(|n| !n.is_empty() && n.len() <= 128 && n.bytes().all(|b| b.is_ascii_graphic() && b != b'\\'))
}

#[cfg(test)]
pub fn reload() {
    *PLAYERS.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(v: &[(&str, Value)]) -> Out {
        mapvalue::encode_map(&v.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect())
    }

    fn read(answer: Answer) -> Map {
        mapvalue::exact_map(pb::first(&answer.ok().unwrap(), 2).unwrap())
    }

    #[test]
    fn a_save_merges_and_survives_a_restart() {
        let _g = ugc::test_lock();
        let uid = "u-00000000000005a1";
        let _ = std::fs::remove_file(dir().join(format!("{uid}.json")));
        reload();
        let call = |m: &str, r: Out| cloud_save(m, &r.0, uid).unwrap();
        assert!(matches!(call("GetSaveRecord", Out::new().str(1, "x")), Err(Fail::Missing("SaveRecord", _))));
        assert!(matches!(call("WriteSaveRecord", Out::new()), Err(Fail::Status(crate::NOT_FOUND, _))));
        let inner = |k: &str, v| Value::Map([(k.to_owned(), Value::Int(v))].into());
        let new = Out::new().msg(2, &fields(&[("Money", Value::Int(5)), ("Gear", inner("a", 1)), ("L", Value::List(vec![])), ("N", mapvalue::null())]));
        call("CreateSaveRecord", Out::new().msg(3, &new)).unwrap();
        let empty = Out::new().msg(3, &Out::new().msg(2, &fields(&[("Money", Value::Int(0))])));
        assert_eq!(read(call("CreateSaveRecord", empty))["Money"], Value::Int(5), "a new console keeps the old save");
        let before = pb::first(&call("GetSaveRecord", Out::new()).unwrap(), 4).unwrap().to_vec();
        let write = Out::new().msg(5, &Out::new().msg(2, &fields(&[("Gear", inner("b", 2))])));
        let time = call("WriteSaveRecord", write).unwrap();
        assert!(nanos(pb::first(&time, 1).unwrap()) > nanos(&before));
        reload();
        let s = read(call("GetSaveRecord", Out::new()));
        assert_eq!(s["Money"], Value::Int(5));
        assert_eq!(s["Gear"], Value::Map([("a".to_owned(), Value::Int(1)), ("b".to_owned(), Value::Int(2))].into()));
        assert_eq!((&s["L"], &s["N"]), (&mapvalue::null(), &mapvalue::null()));
        assert_eq!(s["Identifier"].text().len(), 4);
        assert_eq!(s["LobbyVersus"], Value::Map([("IsWatchedAfterFirstBattle".to_owned(), Value::Bool(true))].into()));
    }

    #[test]
    fn every_save_is_at_least_level_10() {
        let _g = ugc::test_lock();
        let uid = "u-00000000000005c1";
        let level = |rank, exp, licences| [("PlayerRank", rank), ("PlayerRankExp", exp), ("WeaponLicense", licences)].map(|(k, n)| (k, Value::Int(n)));
        let call = |m: &str, field, f: &[(&str, Value)]| cloud_save(m, &Out::new().msg(field, &Out::new().msg(2, &fields(f))).0, uid).unwrap().ok().unwrap();
        let seen = || {
            let s = read(cloud_save("GetSaveRecord", &[], uid).unwrap());
            ["PlayerRank", "PlayerRankExp", "WeaponLicense"].map(|k| whole(&s, k))
        };
        let fresh = || {
            let _ = std::fs::remove_file(dir().join(format!("{uid}.json")));
            reload();
        };
        for (sent, want) in [(&level(0, 0, 0)[..], [9, 0, 9]), (&[], [9, 0, 9]), (&level(3, 50, 1), [9, 0, 7]), (&level(9, 70, 2), [9, 70, 2]), (&level(41, 70, 2), [41, 70, 2])] {
            fresh();
            call("CreateSaveRecord", 3, sent);
            assert_eq!(seen(), want);
        }
        // a console still at level 2 does not undo it; later progress counts, and so does a spent licence
        fresh();
        call("CreateSaveRecord", 3, &level(0, 0, 0));
        call("WriteSaveRecord", 5, &level(1, 20, 1));
        assert_eq!(seen(), [9, 0, 9]);
        call("WriteSaveRecord", 5, &level(10, 30, 10));
        assert_eq!(seen(), [10, 30, 10]);
        call("WriteSaveRecord", 5, &[("WeaponLicense", Value::Int(4))]);
        assert_eq!(seen(), [10, 30, 4]);
        // a save from before the start level is raised when it is read, once, with a new time so that the console takes it
        let old = || {
            fresh();
            with(|all| change(all, uid, |p| Ok(p.save = Some(Doc::default())))).ok().unwrap();
            call("WriteSaveRecord", 5, &[&level(2, 10, 2)[..], &[("Money", Value::Int(7))]].concat())
        };
        let time = |r: &[u8], field| nanos(pb::first(r, field).unwrap());
        let written = old();
        let got = cloud_save("GetSaveRecord", &[], uid).unwrap().ok().unwrap();
        assert!(time(&got, 4) > time(&written, 1));
        assert_eq!((seen(), &read(Ok(got.clone()))["Money"]), ([9, 0, 9], &Value::Int(7)), "nothing else changes");
        assert_eq!(cloud_save("GetSaveRecord", &[], uid).unwrap().ok().unwrap(), got);
        // and when a console without a local save creates it again
        old();
        let again = read(Ok(call("CreateSaveRecord", 3, &level(0, 0, 0))));
        assert_eq!((whole(&again, "PlayerRank"), whole(&again, "Money")), (9, 7));
    }

    #[test]
    fn a_commit_is_all_or_nothing_and_only_the_owners() {
        let _g = ugc::test_lock();
        let (a, b) = ("u-00000000000005b1", "u-00000000000005b2");
        for u in [a, b] {
            let _ = std::fs::remove_file(dir().join(format!("{u}.json")));
        }
        reload();
        let name = |p: &str| format!("tenants/current/documents/{p}");
        let set = |p: &str, f: &[(&str, Value)]| Out::new().msg(1, &Out::new().msg(1, &Out::new().str(1, &name(p)).msg(2, &fields(f))));
        let send = |uid: &str, w: &[Out]| commit(&w.iter().fold(Out::new(), |o, w| o.msg(2, w)).0, uid);
        let get = |p: &str| get_document(&Out::new().str(1, &name(p)).0);
        let mine = format!("services/x/users/{a}/d");
        assert!(send(a, &[set(&mine, &[("n", Value::Int(1)), ("k", Value::Int(7))])]).is_ok());
        assert!(matches!(send(b, &[set(&mine, &[])]), Err(Fail::Status(PERMISSION_DENIED, _))));
        // a path naming no player is its first writer's
        assert!(send(a, &[set("posts/1", &[])]).is_ok());
        assert!(matches!(send(b, &[set("posts/1", &[])]), Err(Fail::Status(PERMISSION_DENIED, _))));
        // the second write fails, so the first is not kept
        let gone = Out::new().msg(2, &Out::new().str(1, &name("posts/none")).msg(2, &Out::new().varint(1, 1)));
        assert!(send(a, &[set("posts/2", &[]), gone]).is_err());
        assert!(matches!(get("posts/2"), Err(Fail::Missing("Document", _))));
        // a mask changes only what it names; a transform adds
        let masked = Out::new().msg(1, &Out::new().msg(1, &Out::new().str(1, &name(&mine)).msg(2, &fields(&[("n", Value::Int(3))]))).msg(2, &Out::new().str(1, "n")));
        let add = Out::new().msg(6, &Out::new().str(1, &name(&mine)).msg(2, &Out::new().str(1, "n").msg(3, &mapvalue::encode(&Value::Int(4)))));
        let r = send(a, &[masked, add]).ok().unwrap();
        assert_eq!(mapvalue::value(pb::first(pb::all(&r, 1)[1], 2).unwrap()), Value::Int(7));
        let d = read(get(&mine));
        assert_eq!((&d["n"], &d["k"]), (&Value::Int(7), &Value::Int(7)));
        assert!(matches!(commit(&Out::new().msg(2, &Out::new().msg(1, &Out::new().msg(1, &Out::new().str(1, "x")))).0, a), Err(Fail::Status(INVALID_ARGUMENT, _))));
    }

    #[test]
    fn gear_orders_come_one_after_the_other() {
        let _g = ugc::test_lock();
        let uid = "u-00000000000006f1";
        let _ = std::fs::remove_file(dir().join(format!("{uid}.json")));
        reload();
        let gear = |id: i64, price: i64| json!({ "kind": "shoes", "gear_id": id, "main_skill": 104, "price": price });
        assert!(order(uid, &gear(1, 1)).is_err(), "no save yet");
        with(|all| change(all, uid, |p| Ok(p.save = Some(Doc::default())))).unwrap();
        assert!(order(uid, &gear(1, 0)).is_err() && order(uid, &json!({ "kind": "hat" })).is_err());
        order(uid, &gear(5, 900)).unwrap();
        order(uid, &gear(6, 800)).unwrap();
        reload();
        let name = format!("tenants/{TENANT}/documents/{}", order_path(uid));
        let seen = || get_document(&Out::new().str(1, &name).0).ok().map(|d| (mapvalue::exact_map(pb::first(&d, 2).unwrap()), pb::first(&d, 4).unwrap().to_vec()));
        // the game takes it, naming the version it read
        for (id, price) in [(5, 900), (6, 800)] {
            let (fields, updated) = seen().unwrap();
            assert_eq!((&fields["Price"], &fields["ShoesGear"]), (&Value::Int(price), &Value::Map([("GearId".to_owned(), Value::Int(id)), ("MainSkill".to_owned(), Value::Int(104))].into())));
            let taken = Out::new().msg(2, &Out::new().msg(2, &Out::new().str(1, &name).msg(2, &Out::new().bytes(2, &updated))));
            commit(&taken.0, uid).unwrap();
        }
        assert!(seen().is_none());
        order(uid, &gear(7, 1)).unwrap();
        order(uid, &gear(8, 1)).unwrap();
        assert_eq!(orders(uid).as_array().unwrap().len(), 2);
        drop_orders(uid).unwrap();
        assert!(seen().is_none() && orders(uid) == json!([]));
    }
}
