//! What players show each other: lockers and their photos, plaza drawings and Tableturf decks (toyohr Locker and
//! Canola), and the codes that stand for a replay or a Salmon Run scenario (Replay, CoopScenario). Each is a document
//! of Ugcstore its owner has registered; store.rs keeps the registrations with the owner's documents.
//!
//! Behaviour adapted from OpenPak's npln server (`titles/splatoon-3/npln`: lockers.go, replay.go, coop_scenario.go),
//! Copyright the OpenPak contributors, AGPL-3.0-only.

use super::{Answer, Fail, TENANT, last, missing, people, sha256, store};
use crate::mapvalue;
use crate::pb::{self, Out};
use crate::INVALID_ARGUMENT;

const MAX_SELECT: usize = 32;
const REPLAY: &str = "replayCodes";
const SCENARIO: &str = "coopScenarioCodes";

/// What a post is, by the collection it is in.
fn kind(path: &str) -> Option<&'static str> {
    let (collection, _) = path.strip_prefix("services/toyohr/interfaces/")?.rsplit_once('/')?;
    Some(match collection {
        "locker/lockerPosts" => "locker",
        "locker/photoPosts" => "photo",
        "canola/picturePosts" => "picture",
        "canola/deckPosts" => "deck",
        _ => return None,
    })
}

/// Whether a call makes a new post or changes one: what a player banned from posting may not do. Deleting stays allowed.
pub fn publishes(call: &str, request: &[u8]) -> bool {
    match call {
        "toyohr.v1.Locker/RegisterDocument" | "toyohr.v1.Canola/RegisterDocument" => true,
        "ugcstore.v1.Ugcstore/CommitDocuments" => store::written(request).iter().any(|path| {
            // an attachment's name goes on after its document's
            let mut parents = path.match_indices('/').map(|(i, _)| &path[..i]);
            kind(path).is_some() || parents.any(|p| kind(p).is_some()) || store::is_shown(path)
        }),
        _ => false,
    }
}

/// Locker and Canola: RegisterDocument {1 name} shows a document, IkasuDocument {1 name} gives it a "Fresh!",
/// SelectDocuments {2 type, 3 parameters} -> {1 documents}.
pub fn posts(service: &str, method: &str, request: &[u8], uid: &str) -> Option<Answer> {
    let name = pb::string(request, 1);
    let locker = service == "toyohr.v1.Locker";
    Some(match method {
        "RegisterDocument" => store::path_of(&name).and_then(|path| {
            let kind = kind(path).unwrap_or(if locker { "locker" } else { "picture" });
            store::post(&name, uid, kind).map(|()| Vec::new())
        }),
        "IkasuDocument" => store::vote(&name, uid).map(|()| Vec::new()),
        "SelectDocuments" => {
            let asked = pb::string(request, 2).to_lowercase();
            let kind = match locker {
                true if asked.contains("photo") => "photo",
                true => "locker",
                false if asked.contains("deck") => "deck",
                false => "picture",
            };
            let params = pb::first(request, 3).map(mapvalue::exact_map).unwrap_or_default();
            let limits = ["limit", "count", "max_count"].iter().filter_map(|k| params.get(*k)?.int()).filter(|n| *n > 0);
            let limit = limits.map(|n| n as usize).min().unwrap_or(MAX_SELECT).min(MAX_SELECT);
            let found = store::posts(kind, limit, &people::friends(uid), &people::blocked(uid));
            Ok(found.iter().fold(Out::new(), |o, (path, d)| o.msg(1, &store::document(&document_name(path), d))).0)
        }
        _ => return None,
    })
}

fn document_name(path: &str) -> String {
    format!("tenants/{TENANT}/documents/{path}")
}

/// The code of a document: always the same one, so that registering twice gives it again.
fn code(list: &str, path: &str) -> String {
    const LETTERS: &[u8] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let hash = sha256(format!("splatoon3-{list}:{path}").as_bytes());
    let mut code: String = hash[..16].iter().map(|b| char::from(LETTERS[usize::from(*b) % LETTERS.len()])).collect();
    if list == REPLAY {
        code.replace_range(..1, "R"); // the game tells a replay's code by it
    }
    code
}

fn register(list: &str, request: &[u8], uid: &str) -> Result<Out, Fail> {
    let name = pb::string(request, 1);
    let path = store::path_of(&name)?;
    let code = format!("{list}/{}", code(list, path));
    // a scenario may be passed on by anyone who has it
    let created = store::set_code(&name, uid, &code, list == SCENARIO)?;
    let shown = Out::new().str(1, &format!("tenants/{TENANT}/{code}"));
    Ok(Out::new().msg(1, &if list == REPLAY { shown.str(2, &document_name(path)).msg(3, &store::stamp(created)) } else { shown }))
}

fn resolve(list: &str, kind: &'static str, request: &[u8]) -> Answer {
    let name = pb::string(request, 1);
    let code = last(&name).trim().replace('-', "").to_uppercase();
    if code.is_empty() {
        return Err(Fail::Status(INVALID_ARGUMENT, "no code"));
    }
    match store::by_code(&format!("{list}/{code}")) {
        Some((path, d)) => Ok(Out::new().msg(1, &store::document(&document_name(&path), &d)).0),
        None => missing(kind, &name),
    }
}

/// Replay and CoopScenario: RegisterDocument {1 name} -> {1 code}, Resolve…Code {1 code} -> {1 document}.
pub fn codes(service: &str, method: &str, request: &[u8], uid: &str) -> Option<Answer> {
    Some(match (service, method) {
        ("toyohr.v1.Replay", "RegisterDocument") => register(REPLAY, request, uid).map(|o| o.0),
        ("toyohr.v1.Replay", "ResolveReplayCode") => resolve(REPLAY, "ReplayCode", request),
        // reservations are made in Nintendo's phone app: there are none here
        ("toyohr.v1.Replay", "FulfillReservations") => Ok(Out::new().msg(2, &pb::seconds(pb::now())).0),
        ("toyohr.v1.CoopScenario", "RegisterDocument") => register(SCENARIO, request, uid).map(|o| o.0),
        ("toyohr.v1.CoopScenario", "ResolveCoopScenarioCode") => resolve(SCENARIO, "CoopScenarioCode", request),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PERMISSION_DENIED;
    use crate::mapvalue::{Map, Value};

    const A: &str = "u-00000000000006a1";
    const B: &str = "u-00000000000006a2";

    fn write(path: &str, n: i64, uid: &str) {
        let fields = mapvalue::encode_map(&[("n".to_owned(), Value::Int(n))].into());
        let w = Out::new().msg(1, &Out::new().msg(1, &Out::new().str(1, &document_name(path)).msg(2, &fields)));
        store::commit(&Out::new().msg(2, &w).0, uid).unwrap();
    }

    fn delete(path: &str, uid: &str) {
        store::commit(&Out::new().msg(2, &Out::new().msg(2, &Out::new().str(1, &document_name(path)))).0, uid).unwrap();
    }

    fn fresh() -> std::sync::MutexGuard<'static, ()> {
        let guard = crate::ugc::test_lock();
        for u in [A, B] {
            let _ = std::fs::remove_file(store::dir().join(format!("{u}.json")));
        }
        store::reload();
        guard
    }

    fn name(path: &str) -> Vec<u8> {
        Out::new().str(1, &document_name(path)).0
    }

    /// The fields of a {.. 1 document} answer's documents.
    fn docs(answer: &[u8]) -> Vec<Map> {
        pb::all(answer, 1).into_iter().map(|d| mapvalue::exact_map(pb::first(d, 2).unwrap_or_default())).collect()
    }

    #[test]
    fn a_post_is_shown_voted_once_and_gone_with_its_document() {
        let _g = fresh();
        let (canola, locker) = ("toyohr.v1.Canola", "toyohr.v1.Locker");
        let ask = |s: &str, m: &str, r: &[u8], uid: &str| posts(s, m, r, uid).unwrap();
        let shown = |s: &str, kind: &str| docs(&ask(s, "SelectDocuments", &Out::new().str(2, kind).0, B).unwrap());
        let picture = "services/toyohr/interfaces/canola/picturePosts/p-1";
        let mine = "services/toyohr/interfaces/locker/lockerPosts/l-1";
        write(picture, 1, A);
        write(mine, 2, A);
        assert!(shown(canola, "picturePosts").is_empty(), "not shown until registered");
        assert!(matches!(ask(canola, "IkasuDocument", &name(picture), B), Err(Fail::Missing(..))), "a vote does not publish");
        assert!(matches!(ask(canola, "RegisterDocument", &name(picture), B), Err(Fail::Status(PERMISSION_DENIED, _))));
        ask(canola, "RegisterDocument", &name(picture), A).unwrap();
        ask(locker, "RegisterDocument", &name(mine), A).unwrap();
        for uid in [B, B, A] {
            ask(canola, "IkasuDocument", &name(picture), uid).unwrap();
        }
        store::reload();
        let p = shown(canola, "picturePosts");
        assert_eq!((p.len(), &p[0]["n"], &p[0]["IkasuNum"]), (1, &Value::Int(1), &Value::Int(2)));
        assert_eq!(shown(locker, "lockerPosts")[0]["n"], Value::Int(2));
        assert!(shown(locker, "photoPosts").is_empty() && shown(canola, "deckPosts").is_empty());
        // writing it again keeps the votes
        write(picture, 5, A);
        assert_eq!(shown(canola, "")[0]["IkasuNum"], Value::Int(2));
        // others list a player's posts, not their other documents
        write(&format!("users/{A}/x/1"), 1, A);
        let list = |id: &str, uid| {
            let q = Out::new().msg(2, &Out::new().str(2, id).varint(3, 1));
            super::super::query::run(&Out::new().str(1, &format!("tenants/{TENANT}/documents")).msg(2, &q).0, uid).unwrap().iter().filter(|r| pb::first(r, 1).is_some()).count()
        };
        assert_eq!((list("picturePosts", B), list("x", B), list("x", A)), (1, 0, 1));
        people::set(B, &[], &[A]);
        assert!(shown(canola, "").is_empty() && list("picturePosts", B) == 0, "not from a player they block");
        people::set(B, &[A], &[]);
        assert_eq!((shown(canola, "").len(), list("picturePosts", B)), (1, 1));
        // an admin sees every post and takes one down: it is gone at once and after a restart
        let all = store::admin_posts();
        assert_eq!(all.as_array().unwrap().len(), 2);
        let seen = all.as_array().unwrap().iter().find(|p| p["path"] == picture).unwrap();
        assert_eq!((&seen["user"], &seen["kind"], &seen["votes"]), (&A.into(), &"picture".into(), &2.into()));
        assert!(store::take_down(&format!("users/{A}/x/1")).is_none(), "only posts");
        store::take_down(mine).unwrap().unwrap();
        assert!(shown(locker, "lockerPosts").is_empty() && store::take_down(mine).is_none());
        store::reload();
        assert!(shown(locker, "lockerPosts").is_empty() && store::read(A, mine).is_none());
        delete(picture, A);
        write(picture, 6, A);
        assert!(shown(canola, "").is_empty());
    }

    #[test]
    fn a_posting_ban_covers_every_way_to_change_a_post() {
        let _g = fresh();
        let commit = |case: u64, op: Out| publishes("ugcstore.v1.Ugcstore/CommitDocuments", &Out::new().msg(2, &Out::new().msg(case, &op)).0);
        let named = |path: &str| Out::new().str(1, &document_name(path));
        let picture = "services/toyohr/interfaces/canola/picturePosts/p-2";
        assert!(publishes("toyohr.v1.Locker/RegisterDocument", b"") && publishes("toyohr.v1.Canola/RegisterDocument", b""));
        assert!(commit(1, Out::new().msg(1, &named(picture))) && commit(6, named(picture)));
        assert!(commit(3, named(&format!("{picture}/image"))) && commit(5, named(&format!("{picture}/image"))));
        assert!(!commit(2, named(picture)) && !commit(4, named(picture)), "deleting stays allowed");
        let other = format!("users/{A}/x/2");
        assert!(!commit(1, Out::new().msg(1, &named(&other))) && !publishes("toyohr.v1.Canola/IkasuDocument", b""));
        write(&other, 1, A);
        posts("toyohr.v1.Canola", "RegisterDocument", &name(&other), A).unwrap().unwrap();
        assert!(commit(1, Out::new().msg(1, &named(&other))), "shown from another place");
    }

    #[test]
    fn a_code_finds_its_document() {
        let _g = fresh();
        let ask = |s: &str, m: &str, r: &[u8], uid: &str| codes(&format!("toyohr.v1.{s}"), m, r, uid).unwrap();
        let (replay, scenario) = (format!("users/{A}/replays/1"), format!("users/{A}/scenarios/1"));
        write(&replay, 1, A);
        write(&scenario, 2, A);
        let made = |r: Vec<u8>| pb::string(pb::first(&r, 1).unwrap(), 1);
        assert!(matches!(ask("Replay", "RegisterDocument", &name(&replay), B), Err(Fail::Status(PERMISSION_DENIED, _))));
        assert!(matches!(ask("Replay", "RegisterDocument", &name("users/x/none"), A), Err(Fail::Missing("Document", _))));
        let r = made(ask("Replay", "RegisterDocument", &name(&replay), A).unwrap());
        assert_eq!(r, made(ask("Replay", "RegisterDocument", &name(&replay), A).unwrap()));
        let c = made(ask("CoopScenario", "RegisterDocument", &name(&scenario), B).unwrap());
        assert!(last(&r).len() == 16 && last(&r).starts_with('R') && last(&c).len() == 16);
        store::reload();
        // as a player types it
        let typed = format!("{}-{}", &last(&r)[..4], last(&r)[4..].to_lowercase());
        let find = |s: &str, m: &str, code: &str| ask(s, m, &Out::new().str(1, &format!("tenants/current/{REPLAY}/{code}")).0, B);
        assert_eq!(docs(&find("Replay", "ResolveReplayCode", &typed).unwrap())[0]["n"], Value::Int(1));
        assert_eq!(docs(&find("CoopScenario", "ResolveCoopScenarioCode", last(&c)).unwrap())[0]["n"], Value::Int(2));
        assert!(matches!(find("CoopScenario", "ResolveCoopScenarioCode", last(&r)), Err(Fail::Missing("CoopScenarioCode", _))));
        delete(&replay, A);
        assert!(matches!(find("Replay", "ResolveReplayCode", last(&r)), Err(Fail::Missing("ReplayCode", _))));
    }
}
