//! nn.npln.leaderboard.v1.LeaderboardService: rankings (Mario Kart World: time trials, one category per course,
//! `TimeAttack_<course hash>`). Message shapes are read off the game's own code (MKW 1.8.0).
//!
//! A score is one per user and category: the best one registered (lowest for times). Names follow
//! `tenants/current/categories/<category>/seasons/<season>/scoreHolders/<user>`; the game says `current` for itself.
//!
//! ```text
//! Score (class main+0x34bc4f0)   1 name   2 holder name ("tenants/current/holders/default")   3 int64 value
//!                                4 string (not seen set)   5 MapValue fields (MKW: driver, vehicle, course, ugc_path…)
//!                                6 Timestamp   7 Holder   8 Rank { 1 int32, 2 int32 }
//! Holder (main+0x34bc5f0)        1 name   2 int64   3 display_name   4 MapValue fields   5, 6 string   7, 8 Timestamp
//! ```

use crate::pb::{self, Out};
use serde_json::{Value as Json, json};
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq)]
struct Entry {
    value: i64,
    /// Score field 5 as the game sent it (a MapValue).
    fields: Vec<u8>,
    time: u64,
}

#[derive(Default)]
struct Boards {
    /// category -> user -> best score
    scores: BTreeMap<String, BTreeMap<String, Entry>>,
    /// user -> (display name, Holder field 4 as sent)
    holders: BTreeMap<String, (String, Vec<u8>)>,
}

static BOARDS: Mutex<Option<Boards>> = Mutex::new(None);
const FILE: &str = "leaderboards.json";

fn with<T>(f: impl FnOnce(&mut Boards) -> T) -> T {
    let mut guard = BOARDS.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.get_or_insert_with(|| load(crate::ugc::load_json(FILE))))
}

fn load(j: Option<Json>) -> Boards {
    let mut b = Boards::default();
    let Some(j) = j else { return b };
    let bytes = |v: &Json| crate::ugc::b64_decode(v.as_str().unwrap_or_default());
    for (cat, users) in j["scores"].as_object().into_iter().flatten() {
        for (uid, e) in users.as_object().into_iter().flatten() {
            let entry = Entry { value: e["value"].as_i64().unwrap_or(0), fields: bytes(&e["fields"]), time: e["time"].as_u64().unwrap_or(0) };
            b.scores.entry(cat.clone()).or_default().insert(uid.clone(), entry);
        }
    }
    for (uid, h) in j["holders"].as_object().into_iter().flatten() {
        b.holders.insert(uid.clone(), (h["display_name"].as_str().unwrap_or_default().to_owned(), bytes(&h["fields"])));
    }
    b
}

fn save(b: &Boards) {
    let enc = crate::ugc::b64_encode;
    let scores: serde_json::Map<String, Json> = b
        .scores
        .iter()
        .map(|(cat, users)| {
            let users = users.iter().map(|(u, e)| (u.clone(), json!({ "value": e.value, "fields": enc(&e.fields), "time": e.time })));
            (cat.clone(), Json::Object(users.collect()))
        })
        .collect();
    let holders: serde_json::Map<String, Json> =
        b.holders.iter().map(|(u, (n, f))| (u.clone(), json!({ "display_name": n, "fields": enc(f) }))).collect();
    crate::ugc::save_json(FILE, &json!({ "scores": scores, "holders": holders }));
}

/// Whether RegisterScore's score is one of Jamboree's minigames.
pub fn is_minigame(request: &[u8]) -> bool {
    let name = pb::first(request, 1).map(|score| pb::string(score, 1)).unwrap_or_default();
    category(&name).is_some_and(|c| c.starts_with("Minigame_"))
}

/// The category of a score or leaderboard name (`…/categories/<c>/…`).
fn category(name: &str) -> Option<&str> {
    let rest = name.split_once("categories/")?.1;
    Some(rest.split('/').next().unwrap_or(rest)).filter(|c| !c.is_empty())
}

/// The user a score or holder name is about (`…/scoreHolders/<u>`, `…/holders/<u>`; `current` and `default`, the
/// names the game gives itself, are the caller).
fn holder<'a>(name: &'a str, caller: &'a str) -> &'a str {
    let after = name.rsplit_once("scoreHolders/").or_else(|| name.rsplit_once("holders/"));
    match after.map(|(_, u)| u.split('/').next().unwrap_or(u)) {
        Some("current" | "default" | "") | None => caller,
        Some(u) => u,
    }
}

/// Lower is better for times (Mario Kart World's TimeAttack categories); higher for anything else.
/// shortcut: the order is guessed from the category name; read it from GetCategory once the game is seen to call it.
fn lower_is_better(category: &str) -> bool {
    category.starts_with("TimeAttack")
}

/// The category's scores, best first.
fn ranked(b: &Boards, cat: &str) -> Vec<(String, Entry)> {
    let mut all: Vec<(String, Entry)> = b.scores.get(cat).into_iter().flatten().map(|(u, e)| (u.clone(), e.clone())).collect();
    let low = lower_is_better(cat);
    all.sort_by(|(ua, a), (ub, b)| {
        let by_value = if low { a.value.cmp(&b.value) } else { b.value.cmp(&a.value) };
        by_value.then(a.time.cmp(&b.time)).then(ua.cmp(ub))
    });
    all
}

fn holder_message(b: &Boards, uid: &str) -> Out {
    let (display, fields) = b.holders.get(uid).cloned().unwrap_or_default();
    let mut h = Out::new().str(1, &format!("tenants/current/holders/{uid}"));
    if !display.is_empty() {
        h = h.str(3, &display);
    }
    if !fields.is_empty() {
        h = h.bytes(4, &fields);
    }
    h
}

/// A Score message: rank is 1-based, `total` the number of scores in the category.
fn score_message(b: &Boards, cat: &str, uid: &str, e: &Entry, rank: usize, total: usize) -> Out {
    // Rank: field 1 is the place; field 2's meaning is not known yet (set to the number of entries).
    let rank_msg = Out::new().varint(1, rank as u64).varint(2, total as u64);
    let mut s = Out::new()
        .str(1, &format!("tenants/current/categories/{cat}/seasons/current/scoreHolders/{uid}"))
        .str(2, &format!("tenants/current/holders/{uid}"))
        .varint(3, e.value as u64);
    if !e.fields.is_empty() {
        s = s.bytes(5, &e.fields);
    }
    s.msg(6, &pb::seconds(e.time)).msg(7, &holder_message(b, uid)).msg(8, &rank_msg)
}

/// The user's score in a category with its rank, as a Score message.
fn find(b: &Boards, cat: &str, uid: &str) -> Option<Out> {
    let all = ranked(b, cat);
    let i = all.iter().position(|(u, _)| u == uid)?;
    Some(score_message(b, cat, uid, &all[i].1, i + 1, all.len()))
}

/// UpdateHolder (request class main+0x34bc170: 1 Holder, 2 FieldMask): the name the player ranks under. Kept; the
/// reply stays empty, as the game takes it.
pub fn update_holder(request: &[u8], uid: &str) -> Vec<u8> {
    if let Some(h) = pb::first(request, 1) {
        let display = pb::string(h, 3);
        let fields = pb::first(h, 4).map(<[u8]>::to_vec).unwrap_or_default();
        with(|b| {
            if b.holders.get(uid) != Some(&(display.clone(), fields.clone())) {
                b.holders.insert(uid.to_owned(), (display, fields));
                save(b);
            }
        });
    }
    Vec::new()
}

/// RegisterScore (request main+0x34bc370: 1 Score { 1 name, 2 holder, 3 value, 5 fields }) -> Score. The better of the
/// new and the stored score stays; the reply is the user's score now, with its rank.
pub fn register_score(request: &[u8], uid: &str) -> Option<Vec<u8>> {
    let score = pb::first(request, 1)?;
    let cat = category(&pb::string(score, 1))?.to_owned();
    let value = pb::uint(score, 3).unwrap_or(0) as i64;
    let entry = Entry { value, fields: pb::first(score, 5).map(<[u8]>::to_vec).unwrap_or_default(), time: pb::now() };
    tracing::info!("npln leaderboard: {uid} registers {value} in {cat}");
    with(|b| {
        let low = lower_is_better(&cat);
        let users = b.scores.entry(cat.clone()).or_default();
        let better = users.get(uid).is_none_or(|old| if low { value < old.value } else { value > old.value });
        if better {
            users.insert(uid.to_owned(), entry);
            save(b);
        }
        find(b, &cat, uid).map(|s| s.0)
    })
}

/// GetScore (request: 1 name) -> Score, NOT_FOUND (None) when the user has no score in the category.
pub fn get_score(request: &[u8], caller: &str) -> Option<Vec<u8>> {
    let name = pb::string(request, 1);
    let cat = category(&name)?;
    with(|b| find(b, cat, holder(&name, caller)).map(|s| s.0))
}

/// FetchRankScore (request: 1 name) -> { 1 Score }.
pub fn fetch_rank_score(request: &[u8], caller: &str) -> Option<Vec<u8>> {
    get_score(request, caller).map(|s| Out::new().bytes(1, &s).0)
}

/// How many entries a page holds when the request names no size.
const PAGE: usize = 10;
const MAX_PAGE: usize = 100;

/// BrowseLeaderboard (request main+0x34bc270: 1 parent `…/categories/<c>/seasons/<s>`, then one of
/// 3 { 1 holder name `tenants/current/holders/<u>`, … }: those holders' scores (seen: a friend's, for their ghost),
/// 4 { 1 holder name, 2 int32 count (19 seen) }: the ranks around a holder,
/// 5 { 1 string, 2 int32 page size (10 seen), 3 string page token }: from the top) -> { 1 Leaderboard page }.
///
/// The page (main+0x34bbf70): 1 name, 2 repeated Score, 3 string (the next page token here), 4 string,
/// 5/7/8 Timestamp, 6 int32 (the number of scores here), 9/10 bool, 11/12 int32. Only 1, 2, 3 and 6 are filled.
pub fn browse(request: &[u8], caller: &str) -> Option<Vec<u8>> {
    let parent = pb::string(request, 1);
    let cat = category(&parent)?.to_owned();
    with(|b| {
        let all = ranked(b, &cat);
        let size = |n: Option<u64>| n.map_or(PAGE, |n| (n as usize).clamp(1, MAX_PAGE));
        let holders = |m: &[u8]| -> Vec<String> {
            pb::decode(m)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(_, v)| match v {
                    pb::Val::Len(s) => std::str::from_utf8(s).ok().filter(|s| s.contains("holders/")),
                    _ => None,
                })
                .map(|n| holder(n, caller).to_owned())
                .collect()
        };
        let picked: Vec<usize> = if let Some(some) = pb::first(request, 3) {
            let who = holders(some);
            (0..all.len()).filter(|&i| who.contains(&all[i].0)).collect()
        } else if let Some(around) = pb::first(request, 4) {
            let who = holders(around).into_iter().next().unwrap_or_else(|| caller.to_owned());
            let count = size(pb::uint(around, 2));
            let start = all.iter().position(|(u, _)| *u == who).map_or(0, |at| at.saturating_sub(count / 2));
            (start..start.saturating_add(count).min(all.len())).collect()
        } else {
            let top = pb::first(request, 5).unwrap_or_default();
            let token = [pb::string(top, 3), pb::string(top, 1)].into_iter().find_map(|t| t.parse::<usize>().ok());
            let start = token.unwrap_or(0);
            (start..start.saturating_add(size(pb::uint(top, 2))).min(all.len())).collect()
        };
        let mut page = Out::new().str(1, &parent);
        for &i in &picked {
            let (uid, e) = &all[i];
            page = page.msg(2, &score_message(b, &cat, uid, e, i + 1, all.len()));
        }
        // more from the top: the next page starts after the last rank sent
        if pb::first(request, 3).is_none() && pb::first(request, 4).is_none() {
            if let Some(&last) = picked.last().filter(|&&l| l + 1 < all.len()) {
                page = page.str(3, &(last + 1).to_string());
            }
        }
        page = page.varint(6, all.len() as u64);
        tracing::info!("npln leaderboard: {caller} browses {cat}: {} of {} scores", picked.len(), all.len());
        Some(Out::new().msg(1, &page).0)
    })
}

/// Every category's scores, best first, for the admin tools (internal.rs):
/// `[{category, scores: [{rank, user, name, value, time, fields}]}]`.
pub(crate) fn admin_list() -> Json {
    with(|b| {
        let categories = b.scores.keys().map(|cat| {
            let scores: Vec<Json> = ranked(b, cat)
                .into_iter()
                .enumerate()
                .map(|(i, (uid, e))| {
                    let name = b.holders.get(&uid).map(|h| h.0.clone()).unwrap_or_default();
                    let fields = crate::mapvalue::map_json(&crate::mapvalue::map(&e.fields));
                    json!({ "rank": i + 1, "user": uid, "name": name, "value": e.value, "time": e.time, "fields": fields })
                })
                .collect();
            json!({ "category": cat, "scores": scores })
        });
        Json::Array(categories.collect())
    })
}

/// Takes a user's score off a category (an admin, for a cheated time). Some(the score's ghost document, its
/// `ugc_path`; "" when it names none) when there was a score.
pub(crate) fn admin_remove(cat: &str, uid: &str) -> Option<String> {
    with(|b| {
        let users = b.scores.get_mut(cat)?;
        let e = users.remove(uid)?;
        if users.is_empty() {
            b.scores.remove(cat);
        }
        save(b);
        Some(crate::mapvalue::map(&e.fields).get("ugc_path").map(|v| v.text()).unwrap_or_default())
    })
}

#[cfg(test)]
pub(crate) fn reset() {
    *BOARDS.lock().unwrap_or_else(|e| e.into_inner()) = Some(Boards::default());
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAT: &str = "tenants/current/categories/TimeAttack_0a10e612/seasons/current";

    fn register(uid: &str, ms: u64) -> Vec<u8> {
        let fields = Out::new().msg(1, &Out::new().str(1, "ugc_path").msg(2, &Out::new().str(7, &format!("users/{uid}/publicItems/g"))));
        let score = Out::new().str(1, &format!("{CAT}/scoreHolders/current")).str(2, "tenants/current/holders/default").varint(3, ms).msg(5, &fields);
        register_score(&Out::new().msg(1, &score).0, uid).expect("a score")
    }

    fn rank(score: &[u8]) -> u64 {
        pb::uint(pb::first(score, 8).unwrap(), 1).unwrap()
    }

    #[test]
    fn keeps_the_best_time_and_ranks_it() {
        let _g = crate::ugc::test_lock();
        reset();
        update_holder(&Out::new().msg(1, &Out::new().str(1, "tenants/current/holders/default").str(3, "Player")).0, "u-a");
        assert_eq!(rank(&register("u-a", 90_000)), 1);
        assert_eq!(rank(&register("u-b", 80_000)), 1, "a faster time ranks first");
        let worse = register("u-a", 95_000);
        assert_eq!((pb::uint(&worse, 3), rank(&worse)), (Some(90_000), 2), "a slower time keeps the best one");
        let mine = get_score(&Out::new().str(1, &format!("{CAT}/scoreHolders/u-a")).0, "u-b").unwrap();
        assert_eq!(pb::string(pb::first(&mine, 7).unwrap(), 3), "Player");
        assert!(pb::first(&mine, 5).is_some(), "the fields (ugc_path…) come back");
        assert!(get_score(&Out::new().str(1, &format!("{CAT}/scoreHolders/current")).0, "u-c").is_none(), "no score: NOT_FOUND");
        assert_eq!(rank(pb::first(&fetch_rank_score(&Out::new().str(1, &format!("{CAT}/scoreHolders/current")).0, "u-a").unwrap(), 1).unwrap()), 2);
    }

    #[test]
    fn browses_from_the_top_in_pages() {
        let _g = crate::ugc::test_lock();
        reset();
        for (i, uid) in ["u-1", "u-2", "u-3"].iter().enumerate() {
            register(uid, 70_000 + i as u64);
        }
        // the captured request: 1 parent, 5 { 2: 10 }
        let req = Out::new().str(1, CAT).msg(5, &Out::new().varint(2, 2));
        let page = pb::first(&browse(&req.0, "u-1").unwrap(), 1).unwrap().to_vec();
        let scores = pb::all(&page, 2);
        assert_eq!(scores.len(), 2);
        assert_eq!((rank(scores[0]), pb::uint(scores[0], 3)), (1, Some(70_000)));
        assert_eq!((pb::string(&page, 3), pb::uint(&page, 6)), ("2".into(), Some(3)));
        let next = Out::new().str(1, CAT).msg(5, &Out::new().varint(2, 2).str(3, "2"));
        let page = pb::first(&browse(&next.0, "u-1").unwrap(), 1).unwrap().to_vec();
        assert_eq!(pb::all(&page, 2).iter().map(|s| rank(s)).collect::<Vec<_>>(), vec![3]);
        // around a holder (captured: 4 { 1 holder, 2: 19 })
        let around = Out::new().str(1, CAT).msg(4, &Out::new().str(1, "tenants/current/holders/u-3").varint(2, 19));
        assert_eq!(pb::all(pb::first(&browse(&around.0, "u-1").unwrap(), 1).unwrap(), 2).len(), 3);
        // one holder's score, for their ghost (captured: 3 { 1 holder })
        let one = Out::new().str(1, CAT).msg(3, &Out::new().str(1, "tenants/current/holders/u-2"));
        let page = pb::first(&browse(&one.0, "u-1").unwrap(), 1).unwrap().to_vec();
        let scores = pb::all(&page, 2);
        assert_eq!((scores.len(), rank(scores[0]), pb::string(scores[0], 2)), (1, 2, "tenants/current/holders/u-2".into()));
    }
}
