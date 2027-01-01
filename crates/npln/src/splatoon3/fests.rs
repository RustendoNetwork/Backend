//! nn.npln.toyohr.v1.FestService: the Splatfests of `splatoon3-events.json` (events.rs), who chose which team, and what
//! their battles come to.
//!
//! Message shapes follow OpenPak's npln server (`titles/splatoon-3/npln`: fest.go, fest_tally.go), Copyright the
//! OpenPak contributors, AGPL-3.0-only. What a result holds in each phase, its points and when a key is given are as
//! the Nextendo project measured them in a real Splatfest (facts from its Splatoon 3 server; the code is our own).
//!
//! ```text
//! FestSchedule   1 name  2 fest  3 repeated region  4 target  5 game data  6 its digest  7 {1 open 2 start 3 mid 4 end 5 close}
//!                8 region -> {1 from, 2 until}  9 attributes
//! FestEntry      1 name  2 team  3 region
//! FestResult     1 name  2 sneak peek {1 valid, 2 shares}  3 halftime {1, 2}  4 final {1, 2 votes, 3 open, 4 pro, 5 tricolor}
//!                5 overall {1 valid, 2 points {1 team, 2 points}, 3 the points of each place}  6 teams
//!                a share: {1 team, 2 part of 1 (double)}
//! DecryptionKey  1 name  2 notice  3 start  4 result  5 to 7 the teams'  8 the winner
//! BreakingNews   1 name  2 repeated user  4 team  5 what they won
//! ```
//!
//! shortcut: Rustendo does not count conch shells, so the sneak peek's shares are those of the votes before the start.

use super::events::{self, Event, Fest};
use super::results::{self, Played};
use super::{Answer, Fail, TENANT, last, missing};
use crate::mapvalue::{Map, Value, encode_map};
use crate::matchmaking::{user_name, user_session_id};
use crate::pb::{self, Out, now, seconds};
use crate::{FAILED_PRECONDITION, INVALID_ARGUMENT, ugc};
use serde_json::{Value as Json, json};
use std::sync::Mutex;

const DAY: u64 = 24 * 3600;
const TEAMS: [&str; 3] = ["Alpha", "Bravo", "Charlie"];
/// The game may know of a Splatfest from this long before its teams open, for this long.
const PUBLISHED: (u64, u64) = (7 * 3600, 42 * DAY);
/// What the first and the second team get for each part of the result; the third gets nothing.
const POINTS: [(&str, u64, u64); 5] = [("Yobisai", 90, 45), ("PlayerCount", 70, 35), ("Regular", 120, 60), ("Challenge", 120, 60), ("Tricolor", 180, 90)];
const NEWS: usize = 20;

type Found = (Event, Fest);
type Counts = [u64; 3];

/// `{"<fest>": {"votes": {"<user>": {"team", "region", "at"}}, "wins": {"<kind>": {"<team>": n}}, "news": [{"id",
/// "team", "users", "kind"}]}}`; the kind `early` counts every win before halftime.
static TALLIES: Mutex<Option<Json>> = Mutex::new(None);
const FILE: &str = "splatoon3-fests.json";

fn with<T>(f: impl FnOnce(&mut Json) -> T) -> T {
    let mut guard = TALLIES.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.get_or_insert_with(|| ugc::load_json(FILE).filter(Json::is_object).unwrap_or_else(|| json!({}))))
}

fn at(time: u64) -> Option<Found> {
    events::splatfests().into_iter().find(|(e, _)| (e.start..e.end).contains(&time))
}

/// The Splatfest a resource's name is about: `…/fests/<id>/…`, `…/festResults/<id>`.
fn named(name: &str) -> Option<Found> {
    let mut parts = name.split('/');
    parts.find(|p| matches!(*p, "fests" | "festResults" | "festSchedules"))?;
    let id = parts.next()?;
    events::splatfests().into_iter().find(|(e, _)| e.id == id)
}

/// The team a player chose in a Splatfest.
fn choice(fest: &str, uid: &str) -> Option<usize> {
    with(|t| TEAMS.iter().position(|n| t[fest]["votes"][uid]["team"] == *n))
}

/// A player's team in the Splatfest that is on, as an index of [`TEAMS`]: the one they chose here, else the one their
/// ticket names; 3 when neither says.
pub fn team(uid: &str, ticket: &Map) -> usize {
    let chosen = at(now()).and_then(|(e, _)| choice(&e.id, uid));
    let named = || {
        let says = |k: &str| match ticket.get(k)? {
            Value::Int(n) => usize::try_from(*n).ok().filter(|n| *n < 3),
            v => TEAMS.iter().position(|t| *t == v.text()),
        };
        says("fest_team").or_else(|| says("fest_team_decimal"))
    };
    chosen.or_else(named).unwrap_or(3)
}

/// The team that defends in Tricolor battles: the one that leads, at halftime once that was reached.
pub fn defender() -> Option<usize> {
    let t = now();
    let (e, f) = at(t).filter(|(_, f)| f.teams == 3 && (f.start..f.end).contains(&t))?;
    ranked(&halftime(&e, &f), 3).first().copied()
}

/// How many had chosen each team by a time.
fn votes(fest: &str, by: u64) -> Counts {
    with(|t| {
        let all = t[fest]["votes"].as_object();
        TEAMS.map(|n| all.into_iter().flat_map(|v| v.values()).filter(|v| v["team"] == n && v["at"].as_u64() < Some(by)).count() as u64)
    })
}

fn wins(fest: &str, kind: &str) -> Counts {
    with(|t| TEAMS.map(|n| t[fest]["wins"][kind][n].as_u64().unwrap_or(0)))
}

/// Halftime goes by the battles won so far, or by the votes when there were none.
fn halftime(e: &Event, f: &Fest) -> Counts {
    let early = wins(&e.id, "early");
    if early.iter().sum::<u64>() > 0 { early } else { votes(&e.id, f.mid) }
}

/// The teams, the best first.
fn ranked(counts: &Counts, teams: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..teams).collect();
    order.sort_by_key(|t| std::cmp::Reverse(counts[*t]));
    order
}

/// Each team's part of the whole. Of nothing each has about the same: never quite, as in every result seen.
fn shares(o: Out, field: u64, counts: &Counts, teams: usize, order: &[usize]) -> Out {
    let total: u64 = counts[..teams].iter().sum();
    order.iter().fold(o, |o, t| {
        let part = if total > 0 { counts[*t] as f64 / total as f64 } else { 1.0 / teams as f64 + 0.0001 * (1.0 - *t as f64) };
        o.msg(field, &Out::new().str(1, TEAMS[*t]).fixed64(2, part.to_bits()))
    })
}

/// The numbers each part of the result goes by, in the order of [`POINTS`].
fn parts(e: &Event, f: &Fest) -> [Counts; 5] {
    [votes(&e.id, f.start), votes(&e.id, u64::MAX), wins(&e.id, "Regular"), wins(&e.id, "Challenge"), wins(&e.id, "Tricolor")]
}

/// Every team's points, and the winner. Teams with the same number share the worst of their places.
fn points(parts: &[Counts; 5], teams: usize) -> (Counts, usize) {
    let mut sum = [0; 3];
    for (counts, (_, first, second)) in parts.iter().zip(POINTS) {
        for t in 0..teams {
            let place = (0..teams).filter(|o| *o != t && counts[*o] >= counts[t]).count();
            sum[t] += [first, second, 0][place];
        }
    }
    let most = (0..teams).rev().max_by_key(|t| (sum[*t], parts[1][*t])).unwrap_or(0);
    (sum, most)
}

fn result(name: &str, time: u64) -> Answer {
    let Some((e, f)) = named(name).filter(|(_, f)| f.start <= time) else { return missing("FestResult", name) };
    let n = f.teams;
    let all = parts(&e, &f);
    let canonical: Vec<usize> = (0..n).collect();
    let valid = || Out::new().varint(1, 1);
    let mut r = Out::new().str(1, &format!("tenants/{TENANT}/festResults/{}", e.id)).msg(2, &shares(valid(), 2, &all[0], n, &canonical));
    if time >= f.mid {
        let half = halftime(&e, &f);
        r = r.msg(3, &shares(valid(), 2, &half, n, &ranked(&half, n)));
    }
    let overall = if time >= e.end {
        r = r.msg(4, &all[1..].iter().zip(2..).fold(valid(), |o, (c, field)| shares(o, field, c, n, &ranked(c, n))));
        let sum = points(&all, n).0;
        let teams = ranked(&sum, n).into_iter().fold(valid(), |o, t| o.msg(2, &Out::new().str(1, TEAMS[t]).varint(2, sum[t])));
        let places = POINTS.iter().flat_map(|(k, first, second)| [("Win", *first), ("Second", *second), ("Third", 0)].map(|(place, p)| (format!("{k}{place}Point"), Value::Int(p as i64))));
        teams.msg(3, &encode_map(&places.collect()))
    } else {
        Out::new().msg(3, &Out::new())
    };
    Ok(r.msg(5, &overall).varint(6, n as u64).0)
}

/// The next Splatfest when there is none, a year away: the game takes an empty answer for an error.
fn placeholder(time: u64) -> Found {
    let start = (time / DAY + 372) * DAY;
    let regions = ["JP", "US", "EU", "AP"].map(str::to_owned).into();
    let f = Fest { start, mid: start + DAY, end: start + 2 * DAY, regions, teams: 3, game_data: String::new(), revision: String::new(), keys: Default::default(), tricolor_stages: Vec::new() };
    (Event { id: "JUEA-00000".into(), start: start - 7 * DAY, end: start + 2 * DAY + 7200, kind: events::Kind::Splatfest(f.clone()) }, f)
}

/// When the game may know of a Splatfest.
fn window(e: &Event) -> (u64, u64) {
    let from = e.start - PUBLISHED.0;
    (from, from + PUBLISHED.1)
}

/// The Splatfest the game is told of: the one that is on, else the latest published. For any region when none is named.
fn announced(region: &str, time: u64) -> Option<Found> {
    let published = |(e, f): &Found| (window(e).0..window(e).1).contains(&time) && (region.is_empty() || f.regions.iter().any(|r| r == region));
    // the next may be published before this one closes; of equals, max_by_key takes the last
    events::splatfests().into_iter().filter(published).max_by_key(|(e, _)| (e.start..e.end).contains(&time))
}

/// For the admin panel and BCAT: `{fests: [{id, name, pack, teams, result_teams, regions, game_data,
/// game_data_revision, open, start, mid, end, close, votes}], deliver}`, times in seconds since 1970. `deliver` is the
/// id of the Splatfest whose pack a game needs now: the one it is told of, else the next.
pub fn admin_list() -> Json {
    let time = now();
    let all = events::splatfests();
    let next = || all.iter().find(|(e, _)| e.end > time).map(|(e, _)| e.id.clone());
    let deliver = announced("", time).map(|(e, _)| e.id).or_else(next);
    let one = |(e, f): &Found| {
        let raw = events::raw_splatfest(&e.id);
        json!({
            "id": e.id, "name": raw["name"], "pack": raw["pack"], "teams": raw["team_names"], "result_teams": raw["result_teams"], "regions": f.regions,
            "game_data": f.game_data, "game_data_revision": f.revision, "open": e.start, "start": f.start, "mid": f.mid, "end": f.end, "close": e.end,
            "votes": &votes(&e.id, u64::MAX)[..f.teams],
        })
    };
    json!({ "fests": all.iter().map(one).collect::<Vec<_>>(), "deliver": deliver })
}

/// Schedules a Splatfest under the next free `RSTD-` id: a save remembers those it joined, so none is used twice.
pub fn admin_add(mut fest: Json) -> Result<String, &'static str> {
    let number = |id: &str| id.strip_prefix("RSTD-").and_then(|n| n.parse::<u32>().ok());
    let voted = with(|t| t.as_object().into_iter().flatten().filter_map(|(id, _)| number(id)).max());
    let listed = events::splatfests().iter().filter_map(|(e, _)| number(&e.id)).max();
    let id = format!("RSTD-{:05}", voted.max(listed).unwrap_or(0) + 1);
    fest["id"] = json!(id);
    events::add_splatfest(fest)?;
    Ok(id)
}

/// SelectFestSchedule {2 region, 3 target} -> {1 FestSchedule}
fn schedule(request: &[u8], time: u64) -> Vec<u8> {
    let found = announced(&pb::string(request, 2), time);
    let real = found.is_some();
    let (e, f) = found.unwrap_or_else(|| placeholder(time));
    let asked = pb::string(request, 3);
    let s = Out::new().str(1, &format!("tenants/{TENANT}/festSchedules/{}", e.id)).str(2, &format!("tenants/{TENANT}/fests/{}", e.id));
    let mut s = f.regions.iter().fold(s, |s, r| s.str(3, r)).str(4, if asked.is_empty() { "default" } else { last(&asked) });
    if real {
        s = s.str(5, &f.game_data).str(6, &f.revision);
    }
    let times = [e.start, f.start, f.mid, f.end, e.end];
    s = s.msg(7, &times.iter().zip(1..).fold(Out::new(), |o, (t, n)| o.msg(n, &seconds(*t))));
    let (from, until) = if real { window(&e) } else { (e.start, e.end) };
    s = f.regions.iter().fold(s, |s, r| s.msg(8, &Out::new().str(1, r).msg(2, &Out::new().msg(1, &seconds(from)).msg(2, &seconds(until)))));
    if real && f.teams == 3 {
        let stages = Value::List(f.tricolor_stages.iter().copied().map(Value::Int).collect());
        s = s.msg(9, &encode_map(&[("TricolorStages".to_owned(), stages)].into()));
    }
    Out::new().msg(1, &s).0
}

fn entry(fest: &str, uid: &str) -> Option<Vec<u8>> {
    let v = with(|t| t[fest]["votes"].get(uid).cloned())?;
    let name = format!("tenants/{TENANT}/fests/{fest}/entries/{uid}");
    Some(Out::new().str(1, &name).str(2, v["team"].as_str()?).str(3, v["region"].as_str()?).0)
}

/// CreateFestEntry {1 fest, 2 FestEntry}: a team is chosen once.
fn choose(request: &[u8], uid: &str, time: u64) -> Answer {
    let open = named(&pb::string(request, 1)).filter(|(e, f)| (e.start..f.end).contains(&time));
    let Some((e, f)) = open else { return Err(Fail::Status(FAILED_PRECONDITION, "no such Splatfest is open")) };
    if let Some(old) = entry(&e.id, uid) {
        return Ok(old);
    }
    let given = pb::first(request, 2).unwrap_or_default();
    let (team, region) = (pb::string(given, 2), pb::string(given, 3));
    if !TEAMS[..f.teams].contains(&team.as_str()) || region.len() > 8 {
        return Err(Fail::Status(INVALID_ARGUMENT, "no such team"));
    }
    with(|t| {
        t[&e.id]["votes"][uid] = json!({ "team": team, "region": region, "at": time });
        ugc::save_json(FILE, t);
    });
    tracing::info!("npln splatoon3: {uid} joins team {team} of {}", e.id);
    entry(&e.id, uid).ok_or(Fail::Status(INVALID_ARGUMENT, "no such team"))
}

fn keys(name: &str, time: u64) -> Answer {
    let Some((e, f)) = named(name).filter(|(e, _)| e.start <= time) else { return missing("FestDecryptionKey", name) };
    let mut k = Out::new().str(1, &format!("tenants/{TENANT}/fests/{}/decryptionKey", e.id)).str(2, &f.keys[0]);
    if time >= f.start {
        k = k.str(3, &f.keys[1]);
    }
    if time >= e.end {
        let winner = points(&parts(&e, &f), f.teams).1;
        let teams = &f.keys[3..];
        // The game opens the winner's result file with it. An archived pack has the key of the team that won back
        // then only: another team's file has none, and a wrong key would give the game garbage.
        let result = if teams.iter().all(String::is_empty) { &f.keys[2] } else { &teams[winner] };
        k = std::iter::once(result).chain(teams).zip(4..).filter(|(key, _)| !key.is_empty()).fold(k, |o, (key, field)| o.str(field, key));
        k = k.str(8, TEAMS[winner]);
    }
    Ok(k.0)
}

/// SelectFestBreakingNews {1 fest} -> {1 repeated BreakingNews}, the latest first.
fn news(request: &[u8], time: u64) -> Vec<u8> {
    let Some((e, _)) = named(&pb::string(request, 1)).or_else(|| at(time)) else { return Vec::new() };
    let all = with(|t| t[&e.id]["news"].as_array().cloned()).unwrap_or_default();
    let text = |v: &Json| v.as_str().unwrap_or_default().to_owned();
    let one = |o: Out, n: &Json| {
        let m = Out::new().str(1, &format!("tenants/{TENANT}/fests/{}/breakingNews/{}", e.id, text(&n["id"])));
        let m = n["users"].as_array().into_iter().flatten().fold(m, |m, u| m.str(2, &user_name(TENANT, &text(u))));
        o.msg(1, &m.str(4, &text(&n["team"])).str(5, &text(&n["kind"])))
    };
    all.iter().rev().fold(Out::new(), one).0
}

/// Counts a Splatfest battle for the team that won it; one between players of the same team counts for nobody. A win
/// in a battle for more than the usual points (10x, 100x, 333x) is told to everyone.
pub fn add(p: &Played) {
    let time = p.started / 1_000_000_000;
    let Some((e, f)) = at(time).filter(|(_, f)| (f.start..f.end).contains(&time)) else {
        return tracing::warn!("npln splatoon3: a Splatfest battle while none is on; not counted");
    };
    let (Some(winner), Some(sides)) = (results::winner(p.verdict.get("team_result")), results::sides(&p.verdict)) else {
        return tracing::warn!("npln splatoon3: Splatfest battle {} names no winner; not counted", p.id);
    };
    let of = |uid: &String| Some((sides.get(&user_session_id(uid))?.int()?, choice(&e.id, uid)?));
    let (won, lost): (Vec<_>, Vec<_>) = p.players.iter().filter_map(|u| Some((u, of(u)?))).partition(|(_, (slot, _))| *slot == winner);
    let most = |side: &[(&String, (i64, usize))]| (0..3).rev().max_by_key(|t| side.iter().filter(|(_, (_, team))| team == t).count());
    let Some(team) = most(&won).filter(|t| !won.is_empty() && lost.iter().any(|(_, (_, o))| o != t)) else { return };
    let kind = p.verdict.get("event_type").and_then(|v| if let Value::Str(s) = v { Some(s.as_str()) } else { None });
    let kind = kind.filter(|k| k.ends_with('x') && k.len() <= 8);
    with(|t| {
        let mine = &mut t[&e.id];
        for count in [Some(p.event), (time < f.mid).then_some("early")].into_iter().flatten() {
            let n = &mut mine["wins"][count][TEAMS[team]];
            *n = json!(n.as_u64().unwrap_or(0) + 1);
        }
        if let Some(kind) = kind {
            let users: Vec<&String> = won.iter().map(|(u, _)| *u).collect();
            let mut news = mine["news"].as_array().cloned().unwrap_or_default();
            news.push(json!({ "id": p.id, "team": TEAMS[team], "users": users, "kind": kind }));
            news.drain(..news.len().saturating_sub(NEWS));
            mine["news"] = Json::Array(news);
        }
        ugc::save_json(FILE, t);
    });
}

pub fn dispatch(method: &str, request: &[u8], uid: &str) -> Option<Answer> {
    let (name, time) = (pb::string(request, 1), now());
    Some(match method {
        "SelectFestSchedule" => Ok(schedule(request, time)),
        "SelectFestBreakingNews" => Ok(news(request, time)),
        "CreateFestEntry" => choose(request, uid, time),
        "GetFestEntry" => {
            let who = if matches!(last(&name), "" | "current") { uid } else { last(&name) };
            named(&name).and_then(|(e, _)| entry(&e.id, who)).map_or_else(|| missing("FestEntry", &name), Ok)
        }
        "GetFestResult" => result(&name, time),
        "GetFestDecryptionKey" => keys(&name, time),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(list: &[u8]) -> (String, f64) {
        let part = pb::decode(list).unwrap().into_iter().find_map(|(_, v)| if let pb::Val::I64(b) = v { Some(f64::from_bits(b)) } else { None });
        (pb::string(list, 1), part.unwrap_or(0.0))
    }

    #[test]
    fn a_splatfest_from_the_vote_to_the_result() {
        let _g = ugc::test_lock();
        *TALLIES.lock().unwrap() = Some(json!({}));
        let start = 20_434 * DAY; // 2025-12-12
        let k = |c: &str| c.repeat(32);
        events::test_file(&json!({ "splatfests": [{
            "id": "RSTD-00001", "start": "2025-12-12T00:00Z", "game_data_revision": "0".repeat(40),
            "keys": { "notice": k("a"), "start": k("b"), "result": k("c") },
        }] }));
        let id = |time| pb::string(pb::first(&schedule(&Out::new().str(2, "EU").0, time), 1).unwrap(), 2);
        assert!(id(start - 7 * DAY).ends_with("RSTD-00001") && id(start - 20 * DAY).ends_with("JUEA-00000") && id(start + 60 * DAY).ends_with("JUEA-00000"));

        // a team is chosen once, while the Splatfest is open
        let fest = "tenants/current/fests/RSTD-00001";
        let choose = |uid: &str, team: &str, time| choose(&Out::new().str(1, fest).msg(2, &Out::new().str(2, team).str(3, "EU")).0, uid, time);
        let users: Vec<String> = (0..8).map(|i| format!("u-fest-{i}")).collect();
        assert!(choose(&users[0], "Alpha", start - 20 * DAY).is_err() && choose(&users[0], "Delta", start).is_err());
        for (i, u) in users.iter().enumerate() {
            choose(u, ["Alpha", "Bravo"][i / 4], start - 1).unwrap();
        }
        assert_eq!(pb::string(&choose(&users[0], "Charlie", start).unwrap(), 2), "Alpha");
        choose("u-fest-late", "Charlie", start + DAY).unwrap();
        *TALLIES.lock().unwrap() = None; // as after a restart

        // a key comes with its phase
        let given = |time| keys(&format!("{fest}/decryptionKey"), time).map(|r| (2..=8).filter(|n| pb::first(&r, *n).is_some()).collect::<Vec<_>>());
        assert!(given(start - 20 * DAY).is_err());
        assert_eq!([start - 1, start, start + 2 * DAY].map(|t| given(t).unwrap()), [vec![2], vec![2, 3], vec![2, 3]]);

        // Bravo, in slot 1, wins twice, once for a hundredfold; a battle within a team is worth nothing
        let battle = |players: &[String], winner: i64, id: &str, more: &[(&str, &str)]| {
            let map = |f: Vec<(String, Value)>| Value::Map(f.into_iter().collect());
            let side = |(i, u): (usize, &String)| (user_session_id(u), map(vec![("team".into(), Value::Int(if i < 4 { 2 } else { 1 }))]));
            let mut verdict: Map = [("personal_result".to_owned(), map(players.iter().enumerate().map(side).collect())), ("team_result".to_owned(), map(vec![("winner".into(), Value::Int(winner))]))].into();
            verdict.extend(more.iter().map(|(k, v)| (k.to_string(), Value::Str(v.to_string()))));
            add(&Played { id: id.into(), started: (start + 60) * 1_000_000_000, players: players.to_vec(), verdict, event: "Regular", ..Played::default() });
        };
        battle(&users, 1, "m1", &[]);
        battle(&users, 1, "m2", &[("event_type", "100x")]);
        battle(&[&users[..4], &users[..4]].concat(), 1, "m3", &[]);
        let told = news(&Out::new().str(1, fest).0, start);
        let told = pb::all(&told, 1);
        assert_eq!((told.len(), pb::string(told[0], 4), pb::string(told[0], 5), pb::all(told[0], 2).len()), (1, "Bravo".into(), "100x".into(), 4));

        // the result grows with the phases
        let name = "tenants/current/festResults/RSTD-00001";
        let result = |time| result(name, time).unwrap();
        assert!(super::result(name, start - 1).is_err());
        let r = result(start);
        let votes: Vec<_> = pb::all(pb::first(&r, 2).unwrap(), 2).into_iter().map(share).collect();
        assert_eq!(votes, [("Alpha".into(), 0.5), ("Bravo".into(), 0.5), ("Charlie".into(), 0.0)]);
        assert!(pb::first(&r, 3).is_none() && pb::first(&r, 4).is_none());
        let half = result(start + DAY);
        assert_eq!(share(pb::first(pb::first(&half, 3).unwrap(), 2).unwrap()), ("Bravo".into(), 1.0));
        let r = result(start + 50 * 3600);
        assert_eq!((2..=5).filter(|n| pb::all(pb::first(&r, 4).unwrap(), *n).len() == 3).count(), 4);
        let overall = pb::first(&r, 5).unwrap();
        let sum: Vec<_> = pb::all(overall, 2).into_iter().map(|p| (pb::string(p, 1), pb::uint(p, 2).unwrap_or(0))).collect();
        // Alpha and Bravo share second place twice; only Bravo won battles
        assert_eq!(sum, [("Bravo".to_owned(), 200), ("Alpha".to_owned(), 80), ("Charlie".to_owned(), 0)]);
        assert_eq!(crate::mapvalue::map(pb::first(overall, 3).unwrap()).len(), 15);
        let end = keys(fest, start + 50 * 3600).unwrap();
        assert_eq!((pb::string(&end, 4), pb::string(&end, 8)), (k("c"), "Bravo".into()));

        // Bravo won: with the teams' own keys, its key is the result's, and there is none when only Alpha has one
        for (team, result) in [("bravo", Some(k("d"))), ("alpha", None)] {
            events::test_file(&json!({ "splatfests": [{
                "id": "RSTD-00001", "start": "2025-12-12T00:00Z", "game_data_revision": "0".repeat(40),
                "keys": { "notice": k("a"), "start": k("b"), "result": k("c"), team: k("d") },
            }] }));
            let end = keys(fest, start + 50 * 3600).unwrap();
            assert_eq!(pb::first(&end, 4).map(|v| String::from_utf8(v.to_vec()).unwrap()), result, "{team}");
        }
        events::test_file(&json!({}));
    }

    #[test]
    fn a_splatfest_is_told_of_until_it_closes() {
        let _g = ugc::test_lock();
        let k = "a".repeat(32);
        // the second opens 184 h before its start: the moment the first closes
        let fest = |id: &str, start: &str| json!({ "id": id, "start": start, "game_data_revision": "0".repeat(40), "keys": { "notice": k, "start": k, "result": k } });
        events::test_file(&json!({ "splatfests": [fest("RSTD-00001", "2025-12-12T00:00Z"), fest("RSTD-00002", "2025-12-21T18:00Z")] }));
        let close = 20_434 * DAY + 50 * 3600;
        for region in ["", "EU"] {
            let told = |time| announced(region, time).unwrap().0.id;
            assert_eq!([close - 7 * 3600, close - 1, close].map(told), ["RSTD-00001", "RSTD-00001", "RSTD-00002"]);
        }
        events::test_file(&json!({}));
    }

    #[test]
    fn admins_schedule_splatfests() {
        let _g = ugc::test_lock();
        *TALLIES.lock().unwrap() = Some(json!({ "RSTD-00004": { "votes": {} }, "JUEA-00201": {} }));
        events::test_file(&json!({ "big_runs": ["kept"] }));
        // 2 h steps, far enough ahead: 2100-01-01 and the day after
        let new = |start: &str| json!({ "start": start, "game_data": "juea-ability", "game_data_revision": "0".repeat(40), "name": "A vs. B vs. C", "pack": "JUEA-00201",
            "keys": { "notice": "a".repeat(32), "start": "b".repeat(32), "result": "c".repeat(32) } });
        assert_eq!(admin_add(new("2100-01-01T00:00:00Z")).as_deref(), Ok("RSTD-00005"), "an id a save may know is not used again");
        assert!(admin_add(new("2100-01-02T00:00:00Z")).unwrap_err().contains("overlaps"));
        assert!(admin_add(new("2020-01-02T00:00:00Z")).unwrap_err().contains("over"));
        assert!(admin_add(new("2100-02-02T01:00:00Z")).unwrap_err().contains("even hour"));
        assert_eq!(admin_add(new("2100-02-02T00:00:00Z")).as_deref(), Ok("RSTD-00006"));
        let all = admin_list();
        assert_eq!((all["deliver"].as_str(), all["fests"][0]["pack"].as_str(), all["fests"][0]["start"].as_u64()), (Some("RSTD-00005"), Some("JUEA-00201"), Some(4_102_444_800)));
        events::remove_splatfest("RSTD-00005").unwrap();
        assert!(events::remove_splatfest("RSTD-00005").is_err());
        assert_eq!((admin_list()["fests"].as_array().unwrap().len(), ugc::load_json("splatoon3-events.json").unwrap()["big_runs"][0].as_str()), (1, Some("kept")));
        *TALLIES.lock().unwrap() = None;
        events::test_file(&json!({}));
    }
}
