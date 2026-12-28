//! nn.npln.leaderboard.v1.LeaderboardService and nn.npln.globalcounter.v1.GlobalCounterService: X Power, the best shifts
//! of a Big Run or Eggstra Work and everyone's Golden Eggs in it, and the ratings of a Challenge. All of it comes from verdicts the
//! players agreed on; a game cannot register a score itself.
//!
//! What is ranked follows OpenPak's npln server (`titles/splatoon-3/npln`: leaderboard.go, globalcounter.go), Copyright
//! the OpenPak contributors, AGPL-3.0-only. The messages are those of the game's own descriptors, as the Nextendo
//! project has them:
//!
//! ```text
//! Leaderboard   1 season   2 repeated Score   3 previous page   4 next page   5 rank time   6 count   7 start   8 end
//! Score         1 name   2 holder   3 value   6 time   7 Holder {1 name, 3 display name, 5 user}   8 {1 rank, 2 index}
//! QuantileScore 1 season   2 quantile (double)   3 value   4 rank time
//! Counter's Season   1 name   2 count   3 players   4 start   5 end   8 may be read   9 may be written
//! ```
//!
//! shortcut: which category names the game asks for is not known, so [`board`] goes by the words in them and logs a name it
//! does not know. Settle it with a captured request.

use super::rating::Rating;
use super::{TENANT, events, last, schedule, store};
use crate::mapvalue::Value;
use crate::matchmaking::user_name;
use crate::pb::{self, Out, now, seconds};
use crate::ugc;
use serde_json::{Value as Json, json};
use std::sync::Mutex;

/// `{"<kind>/<event>": {"eggs": n, "players": {"<user>": {"score", "at", "rating": [rate, rd, vol]}}}}`
static BOARDS: Mutex<Option<Json>> = Mutex::new(None);
const FILE: &str = "splatoon3-boards.json";

fn with<T>(f: impl FnOnce(&mut Json) -> T) -> T {
    let mut guard = BOARDS.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.get_or_insert_with(|| ugc::load_json(FILE).filter(Json::is_object).unwrap_or_else(|| json!({}))))
}

/// A Big Run's or Eggstra Work's shift (`kind`) that delivered so many Golden Eggs, by these players.
pub fn add_shift(kind: &str, event: &str, eggs: i64, players: &[String]) {
    with(|b| {
        let board = &mut b[format!("{kind}/{event}")];
        board["eggs"] = json!(board["eggs"].as_i64().unwrap_or(0).saturating_add(eggs));
        for uid in players {
            let mine = &mut board["players"][uid];
            if mine["score"].as_i64().is_none_or(|old| eggs > old) {
                *mine = json!({ "score": eggs, "at": now() });
            }
        }
        ugc::save_json(FILE, b);
    });
}

pub fn rating(event: &str, uid: &str) -> Option<Rating> {
    let key = format!("Challenge/{event}");
    let [rate, rd, vol] = serde_json::from_value(with(|b| b.get(&key)?["players"].get(uid)?.get("rating").cloned())?).ok()?;
    Some(Rating { rate, rd, vol })
}

pub fn set_ratings(event: &str, all: &[(String, Rating)]) {
    with(|b| {
        for (uid, r) in all {
            b[format!("Challenge/{event}")]["players"][uid] = json!({ "score": r.rate.round() as i64, "at": now(), "rating": [r.rate, r.rd, r.vol] });
        }
        ugc::save_json(FILE, b);
    });
}

struct Row {
    uid: String,
    score: i64,
    at: u64,
}

#[derive(Default)]
struct Board {
    /// Best first.
    rows: Vec<Row>,
    eggs: i64,
    start: u64,
    end: u64,
}

/// The part of a resource's name after `collection/`.
fn part<'a>(name: &'a str, collection: &str) -> &'a str {
    name.split_once(collection).and_then(|(_, rest)| rest.split('/').next()).unwrap_or_default()
}

/// The board of `…/categories/<c>/seasons/<s>`, or a counter's of `…/counters/<c>/seasons/<s>`; an empty one when
/// there is none.
fn board(name: &str) -> Board {
    let category = [part(name, "categories/"), part(name, "counters/")].concat().to_lowercase();
    let season = part(name, "seasons/");
    let has = |words: &[&str]| words.iter().any(|w| category.contains(w));
    let mut board = if has(&["bigrun", "big_run"]) {
        event("BigRun", events::big_runs(), season)
    } else if has(&["contest", "eggstra"]) {
        event("TeamContest", events::eggstra_works(), season)
    } else if has(&["league", "challenge"]) {
        event("Challenge", events::challenges(), season)
    } else {
        let rules = [("ar", "area"), ("lf", "lift"), ("gl", "goal"), ("cl", "clam")];
        let rule = rules.iter().find(|(short, long)| category.rsplit('_').next() == Some(short) || category.contains(long));
        match rule.filter(|_| category.starts_with('x')) {
            Some((rule, _)) => x_power(rule),
            None => {
                tracing::warn!("npln splatoon3: no leaderboard is known as {name:?}");
                Board::default()
            }
        }
    };
    board.rows.sort_by(|a, b| b.score.cmp(&a.score).then(a.at.cmp(&b.at)).then(a.uid.cmp(&b.uid)));
    board
}

fn event(kind: &str, all: Vec<events::Event>, season: &str) -> Board {
    let Some(e) = events::named(all, season, now()) else { return Board::default() };
    let kept = with(|b| b.get(format!("{kind}/{}", e.id)).cloned()).unwrap_or_default();
    let row = |(uid, r): (&String, &Json)| Row { uid: uid.clone(), score: r["score"].as_i64().unwrap_or(0), at: r["at"].as_u64().unwrap_or(0) };
    let rows = kept["players"].as_object().into_iter().flatten().map(row).collect();
    Board { rows, eggs: kept["eggs"].as_i64().unwrap_or(0), start: e.start, end: e.end }
}

/// Everyone's X Power in a rule once they have been rated in it: until then its deviation is where it starts.
fn x_power(rule: &str) -> Board {
    let row = |(uid, d): (String, store::Doc)| {
        let of = |k: &str| store::number(d.fields.get(&format!("{k}_{rule}"))).filter(|n| n.is_finite());
        let score = of("x_power").filter(|_| of("x_power_rd").is_some_and(|rd| rd < 350.0))?;
        Some(Row { uid, score: score.round() as i64, at: d.updated / 1_000_000_000 })
    };
    let rows = store::of_everyone("VsUserAttribute/Data").into_iter().filter_map(row).collect();
    let (start, end) = schedule::season_at(now());
    Board { rows, eggs: 0, start, end }
}

const PAGE: u64 = 10;
const MAX_PAGE: u64 = 100;

/// BrowseLeaderboard {1 season, and one of 3 {1 repeated holder}, 4 around {1 holder, 2 size, 3 page} and
/// 5 {1 offset, 2 size, 3 page}} -> {1 Leaderboard}
pub fn browse(request: &[u8], caller: &str) -> Vec<u8> {
    let season = pb::string(request, 1);
    let board = board(&season);
    let count = board.rows.len();
    let user = |name: &[u8]| {
        let name = String::from_utf8_lossy(name).into_owned();
        if matches!(last(&name), "" | "current" | "default") { caller.to_owned() } else { last(&name).to_owned() }
    };
    let (near, range) = (pb::first(request, 4), pb::first(request, 5));
    let how = near.or(range).unwrap_or_default();
    let size = pb::uint(how, 2).filter(|n| *n > 0).unwrap_or(PAGE).min(MAX_PAGE) as usize;
    let picked: Vec<usize> = if let Some(some) = pb::first(request, 3) {
        let who: Vec<String> = pb::all(some, 1).into_iter().map(user).collect();
        (0..count).filter(|i| who.contains(&board.rows[*i].uid)).collect()
    } else {
        let start = pb::string(how, 3).parse().ok().unwrap_or_else(|| match near {
            Some(n) => {
                let who = user(pb::first(n, 1).unwrap_or_default());
                board.rows.iter().position(|r| r.uid == who).unwrap_or(0).saturating_sub(size / 2)
            }
            None => pb::uint(how, 1).unwrap_or(0) as usize,
        });
        (start.min(count)..start.saturating_add(size).min(count)).collect()
    };
    let tenant = season.split("/categories/").next().unwrap_or_default();
    let mut page = Out::new().str(1, &season);
    for &i in &picked {
        let r = &board.rows[i];
        let rank = 1 + board.rows.partition_point(|o| o.score > r.score);
        let name = format!("{tenant}/holders/{}", r.uid);
        let holder = Out::new().str(1, &name).str(3, &store::player_name(&r.uid)).str(5, &user_name(TENANT, &r.uid));
        let score = Out::new().str(1, &format!("{season}/scoreHolders/{}", r.uid)).str(2, &name).varint(3, r.score as u64);
        let place = Out::new().varint(1, rank as u64).varint(2, i as u64 + 1);
        page = page.msg(2, &score.msg(6, &seconds(r.at)).msg(7, &holder).msg(8, &place));
    }
    if pb::first(request, 3).is_none() {
        if let Some(first) = picked.first().filter(|f| **f > 0) {
            page = page.str(3, &first.saturating_sub(size).to_string());
        }
        if let Some(end) = picked.last().map(|l| l + 1).filter(|e| *e < count) {
            page = page.str(4, &end.to_string());
        }
    }
    tracing::info!("npln splatoon3: {caller} browses {season}: {} of {count}", picked.len());
    let page = page.msg(5, &seconds(now())).varint(6, count as u64).msg(7, &seconds(board.start)).msg(8, &seconds(board.end));
    Out::new().msg(1, &page).0
}

/// RetrieveQuantileScores {1 season, 2 repeated QuantileScore} -> {1 repeated QuantileScore}: the score at that part of
/// the board from the top (0.05: the best 5%).
pub fn quantiles(request: &[u8]) -> Vec<u8> {
    let season = pb::string(request, 1);
    let rows = board(&season).rows;
    let asked = pb::all(request, 2).into_iter().take(100).map(|q| {
        let q = pb::decode(q).unwrap_or_default().into_iter().find_map(|(n, v)| if let (2, pb::Val::I64(b)) = (n, v) { Some(f64::from_bits(b)) } else { None });
        q.filter(|q| q.is_finite()).unwrap_or(0.0)
    });
    asked
        .fold(Out::new(), |o, q| {
            let at = (q.clamp(0.0, 1.0) * rows.len().saturating_sub(1) as f64) as usize;
            let score = rows.get(at).map_or(0, |r| r.score);
            o.msg(1, &Out::new().str(1, &season).fixed64(2, q.to_bits()).varint(3, score as u64).msg(4, &seconds(now())))
        })
        .0
}

/// GetSeason of a counter: the Golden Eggs of a Big Run, by everyone together.
pub fn counter(request: &[u8]) -> Vec<u8> {
    let name = pb::string(request, 1);
    let mut b = board(&name);
    if b.end == 0 {
        (b.start, b.end) = (now() - 24 * 3600, now() + 7 * 24 * 3600);
    }
    let m = Out::new().str(1, &name).varint(2, b.eggs as u64).varint(3, b.rows.len() as u64).msg(4, &seconds(b.start));
    m.msg(5, &seconds(b.end)).msg(8, &Out::new().varint(1, 1)).msg(9, &Out::new()).0
}

/// The Golden Eggs a shift's team delivered.
pub fn delivered(verdict: &crate::mapvalue::Map) -> i64 {
    let counted = verdict.get("team_result").map_or(0, |t| super::results::sum(t, "delivered_golden_ikura_num"));
    verdict.get("golden_ikura_num").and_then(Value::int).filter(|n| *n > 0).unwrap_or(counted).max(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::splatoon3::{rating, results};

    #[test]
    fn verdicts_make_the_boards() {
        let _g = ugc::test_lock();
        let t = now();
        // an event that is on now
        let day = |d: u64| {
            let s = schedule::shift_id(t / 86_400 * 86_400 + d * 86_400 - 86_400);
            format!("{}-{}-{}T00:00Z", &s[..4], &s[4..6], &s[6..8])
        };
        let slots = json!([{ "start": day(0), "end": day(1) }]);
        events::test_file(&json!({
            "big_runs": [{ "id": "br", "start": day(0), "end": day(3), "stage": 102 }],
            "challenges": [{ "id": "ch", "start": day(0), "end": day(3), "event_type": "DeepFog", "rule": 1, "stages": [1, 2], "slots": slots }],
        }));
        *BOARDS.lock().unwrap() = Some(json!({}));
        let users = |n: std::ops::Range<u32>| n.map(|i| format!("u-board-{i}")).collect::<Vec<_>>();
        let shift = |eggs, players: Vec<String>, agreed| {
            let verdict = [("golden_ikura_num".to_owned(), Value::Int(eggs))].into();
            results::add(results::Played { started: t * 1_000_000_000, players, verdict, coop: true, event: if agreed { "BigRun" } else { "" }, ..Default::default() });
        };
        shift(100, users(0..4), true);
        shift(150, users(2..6), true);
        shift(90, users(2..4), true);
        shift(999, users(0..1), false);
        results::settle();
        let ask = |name: &str, how: Out| {
            let r = browse(&Out::new().str(1, &format!("tenants/current/categories/{name}")).raw(&how.0).0, "u-board-0");
            let page = pb::first(&r, 1).unwrap().to_vec();
            let row = |s: &[u8]| {
                let place = pb::first(s, 8).unwrap();
                (last(&pb::string(s, 2)).to_owned(), pb::uint(s, 3).unwrap(), pb::uint(place, 1).unwrap(), pb::uint(place, 2).unwrap())
            };
            (pb::all(&page, 2).into_iter().map(row).collect::<Vec<_>>(), page)
        };
        let of = |i: u32, score, rank, index| (format!("u-board-{i}"), score, rank, index);
        let (top, page) = ask("BigRun/seasons/br", Out::new().msg(5, &Out::new().varint(1, 3).varint(2, 2)));
        assert_eq!(top, [of(5, 150, 1, 4), of(0, 100, 5, 5)], "the same score has the same rank");
        assert_eq!((pb::string(&page, 3), pb::string(&page, 4), pb::uint(&page, 6)), ("1".into(), "5".into(), Some(6)));
        let mine = Out::new().str(1, "tenants/current/holders/current");
        assert_eq!(ask("big_run/seasons/current", Out::new().msg(3, &mine)).0, [of(0, 100, 5, 5)]);
        assert_eq!(ask("BigRun/seasons/br", Out::new().msg(4, &mine.varint(2, 2))).0, [of(5, 150, 1, 4), of(0, 100, 5, 5)]);
        assert!(ask("BigRun/seasons/other", Out::new()).0.is_empty() && ask("Unknown/seasons/1", Out::new()).0.is_empty());
        let eggs = counter(&Out::new().str(1, "tenants/current/counters/BigRun/seasons/br").0);
        assert_eq!((pb::uint(&eggs, 2), pb::uint(&eggs, 3)), (Some(340), Some(6)));
        let half = Out::new().str(1, "x/categories/BigRun/seasons/br").msg(2, &Out::new().fixed64(2, 0f64.to_bits())).msg(2, &Out::new().fixed64(2, 1f64.to_bits()));
        let scores: Vec<_> = pb::all(&quantiles(&half.0), 1).into_iter().map(|q| pb::uint(q, 3)).collect();
        assert_eq!(scores, [Some(150), Some(100)]);

        // a Challenge rates its players on its own board
        let teams = [users(0..1), users(1..2)];
        rating::add(rating::Match { teams, winner: 0, rule: "", x: false, challenge: Some(t) });
        rating::settle();
        *BOARDS.lock().unwrap() = None; // as after a restart
        assert_eq!(ask("League/seasons/ch", Out::new()).0, [of(0, 1662, 1, 1), of(1, 1338, 2, 2)]);
        assert!((super::rating("ch", "u-board-0").unwrap().rd - 290.3).abs() < 0.5);
        events::test_file(&json!({}));

        // X Power counts once it was rated: a new player's 2000 does not
        for (uid, power, rd) in [("u-board-x1", 2100.4, 300.0), ("u-board-x2", 2000.0, 350.0)] {
            let _ = std::fs::remove_file(store::dir().join(format!("{uid}.json")));
            store::reload();
            let fields = [("x_power_gl".to_owned(), power), ("x_power_rd_gl".to_owned(), rd)].map(|(k, v): (_, f64)| (k, Value::Fixed64(v.to_bits())));
            store::prepare(uid, &format!("services/GameRecord/users/{uid}/VsUserAttribute/Data"), fields.into(), None).unwrap();
        }
        for name in ["XPowerGoal/seasons/1", "x_match_gl/seasons/current"] {
            assert_eq!(ask(name, Out::new()).0, [("u-board-x1".to_owned(), 2100, 1, 1)]);
        }
    }
}
