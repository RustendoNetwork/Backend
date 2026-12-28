//! What a decided match leaves behind: each player's part of the verdict, their battle history (`VsResults`) and their
//! Salmon Run point cards. The game only reads the last two and never writes them.
//!
//! Field names, starting values and the Grizzco point rule are what the Nextendo project measured against Nintendo's
//! service (its Splatoon 3 server: gamesync.go, vsresults_historique.go, coop_carte_points.go); the code is our own.

use super::store::{self, number};
use super::{boards, events, fests};
use crate::mapvalue::{self, Map, Value};
use crate::matchmaking::user_session_id;
use std::sync::Mutex;

/// Battles the game's history shows, and shifts whose card is kept.
const HISTORY: usize = 50;

/// A decided match.
#[derive(Default)]
pub struct Played {
    pub id: String,
    /// When it began, in nanoseconds.
    pub started: u64,
    pub players: Vec<String>,
    pub verdict: Map,
    pub coop: bool,
    /// For a match the matcher made and most players agreed on, what it counts for: `BigRun`, `TeamContest` (Eggstra
    /// Work), or in a Splatfest `Regular`, `Challenge` or `Tricolor`.
    pub event: &'static str,
}

/// Matches still to write down: a verdict must not wait for the disk.
static PLAYED: Mutex<Vec<Played>> = Mutex::new(Vec::new());

pub fn add(p: Played) {
    PLAYED.lock().unwrap_or_else(|e| e.into_inner()).push(p);
}

fn child<'a>(v: Option<&'a Value>, key: &str) -> Option<&'a Value> {
    if let Some(Value::Map(m)) = v { m.get(key) } else { None }
}

fn count(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Bool(b)) => (*b).into(),
        v => number(v).filter(|n| n.is_finite()).unwrap_or(0.0) as i64,
    }
}

/// The slot (1 to 3) of the team that won, from a versus match's `team_result`.
pub fn winner(result: Option<&Value>) -> Option<i64> {
    child(result, "winner").and_then(Value::int).filter(|n| (1..=3).contains(n))
}

/// Who played in which slot, by their user session: every console reports all players.
pub fn sides(report: &Map) -> Option<Map> {
    let Some(Value::Map(players)) = report.get("personal_result") else { return None };
    let sides: Map = players.iter().filter_map(|(s, p)| Some((s.clone(), Value::Int(child(Some(p), "team")?.int()?)))).collect();
    (!sides.is_empty()).then_some(sides)
}

fn doubles(v: Value) -> Value {
    match v {
        Value::Int(i) => Value::Fixed64((i as f64).to_bits()),
        Value::Map(m) => Value::Map(m.into_iter().map(|(k, v)| (k, doubles(v))).collect()),
        v => v,
    }
}

/// The verdict's `personal_result`: a console reports everyone, but some fields of a player only that player's own
/// does, so the reports fill each other's gaps. A versus entry always has the same 23 fields; what no console says is
/// null or the server's to add. A Salmon Run entry stays as reported.
pub fn personal(reports: &[&Map], winner: Option<i64>, coop: bool) -> Option<Value> {
    let unset = |v: Option<&Value>| v.is_none_or(|v| *v == Value::Null || *v == mapvalue::null());
    let mut all: std::collections::BTreeMap<String, Map> = Default::default();
    for report in reports {
        let Some(Value::Map(players)) = report.get("personal_result") else { continue };
        for (session, entry) in players {
            let Value::Map(entry) = entry else { continue };
            let mine = all.entry(session.clone()).or_default();
            for (k, v) in entry {
                if unset(mine.get(k)) {
                    mine.insert(k.clone(), v.clone());
                }
            }
        }
    }
    for mine in all.values_mut().filter(|_| !coop) {
        if let Some(score) = mine.remove("report_score") {
            mine.insert("report_score".into(), doubles(score));
        }
        let byname = ["unity0_tag", "unity1_tag", "unity2_tag", "property_tag", "group_tag"].map(|k| (k.to_owned(), Value::Str(String::new())));
        let byname = byname.into_iter().chain([("template".to_owned(), Value::Int(0))]).collect();
        let deemed = match mine.get("team").and_then(Value::int) {
            _ if count(mine.get("disconnected")) != 0 => 2,
            team if team.is_some() && team == winner => 0,
            _ => 1,
        };
        let made = [
            ("contribution", Value::Int(0)),
            ("did_get_noroshi1", Value::Bool(false)),
            ("did_get_noroshi2", Value::Bool(false)),
            ("noroshi_try_num", Value::Int(0)),
            ("outfit_bonus", Value::Fixed64(0)),
            ("party_ticket", Value::Int(0)),
            ("team_byname", Value::Map(byname)),
            ("deemed_result", Value::Int(deemed)),
        ];
        let reported = "awards catalog_point death_num disconnected display_order group_leader individual_stats kill_assist_num \
            kill_num npln_user_id paint_point report_score single_ticket special_num team";
        for (k, v) in made.into_iter().chain(reported.split_whitespace().map(|k| (k, mapvalue::null()))) {
            mine.entry(k.to_owned()).or_insert(v);
        }
    }
    (!all.is_empty()).then(|| Value::Map(all.into_iter().map(|(s, m)| (s, Value::Map(m))).collect()))
}

/// Writes down every match decided since the last call.
pub fn settle() {
    for p in std::mem::take(&mut *PLAYED.lock().unwrap_or_else(|e| e.into_inner())) {
        let shifts = match p.event {
            "BigRun" => Some(events::big_runs()),
            "TeamContest" => Some(events::eggstra_works()),
            "" => None,
            _ => {
                fests::add(&p);
                None
            }
        };
        match shifts.map(|all| events::at(all, p.started / 1_000_000_000)) {
            Some(Some(e)) => boards::add_shift(p.event, &e.id, boards::delivered(&p.verdict), &p.players),
            Some(None) => tracing::warn!("npln splatoon3: a {} shift while none is on; not counted", p.event),
            None => {}
        }
        for uid in &p.players {
            let Some(mine) = child(p.verdict.get("personal_result"), &user_session_id(uid)) else { continue };
            let done = if p.coop { cards(uid, &p, mine) } else { history(uid, &p) };
            if let Err(e) = done {
                tracing::warn!("npln splatoon3: result of {} not kept for {uid}: {e:?}", p.id);
            }
        }
    }
}

/// shortcut: only the fields known to be in Nintendo's document and in the reports; powers before and after a battle
/// and its exact length are missing. Add them once a capture shows their names.
fn history(uid: &str, p: &Played) -> Result<(), super::Fail> {
    let mut doc: Map = [
        ("battle_id", Value::Str(p.id.clone())),
        ("npln_user_id", Value::Str(uid.to_owned())),
        // the game sorts by this
        ("started_at", store::time(p.started)),
    ]
    .map(|(k, v)| (k.to_owned(), v))
    .into();
    doc.extend(p.verdict.get("team_result").map(|r| ("team_result".to_owned(), r.clone())));
    for slot in 1..=3 {
        let Some(Value::Map(players)) = p.verdict.get("personal_result") else { break };
        let team = players.values().filter(|e| child(Some(e), "team").and_then(Value::int) == Some(slot)).cloned().collect();
        doc.insert(format!("personal_data_team{slot}"), Value::List(team));
    }
    store::add_newest(uid, &format!("services/GameRecord/users/{uid}/VsResults"), &p.id, doc, HISTORY)
}

/// The sum of every field of this name, at any depth: counters come per wave.
pub fn sum(v: &Value, name: &str) -> i64 {
    match v {
        Value::Map(m) => m.iter().map(|(k, v)| if k == name { count(Some(v)) } else { sum(v, name) }).sum(),
        Value::List(l) => l.iter().map(|v| sum(v, name)).sum(),
        _ => 0,
    }
}

/// The first field of this name that is not 0, at any depth.
fn first(v: &Value, name: &str) -> Option<i64> {
    match v {
        Value::Map(m) => m.get(name).map(|v| count(Some(v))).filter(|n| *n != 0).or_else(|| m.values().find_map(|v| first(v, name))),
        Value::List(l) => l.iter().find_map(|v| first(v, name)),
        _ => None,
    }
}

/// What a shift earns the whole team: 2 points per Golden Egg delivered and 50 for a cleared shift. Nextendo fitted
/// this to 17 of Nintendo's results; it is 6 points off on average.
fn points(delivered: i64, waves: i64) -> i64 {
    2 * delivered + if waves >= 3 { 50 } else { 0 }
}

fn cards(uid: &str, p: &Played, mine: &Value) -> Result<(), super::Fail> {
    let team = p.verdict.get("team_result").unwrap_or(&Value::Null);
    // `final_wave` counts from 0, and is 2 for a shift whose three waves were cleared
    let waves = first(team, "total_clear_wave").unwrap_or_else(|| match first(team, "final_wave") {
        Some(2..) => 3,
        last => last.unwrap_or(0),
    });
    let grade_point = first(team, "total_grade_point").unwrap_or_else(|| count(p.verdict.get("challenge_grade_point")));
    let golden = sum(mine, "golden_ikura_num");
    let earned = [
        ("job_num", 1),
        ("golden_ikura_total", golden),
        ("ikura_total", sum(mine, "ikura_num")),
        ("rescue_total", sum(mine, "rescue_num")),
        ("boss_total", first(team, "did_defeat_boss").unwrap_or(0)),
        ("kuma_point", points(sum(team, "delivered_golden_ikura_num"), waves)),
        ("limited_kuma_point", 0),
    ];
    let update = |card: &str, id: &str, more: &dyn Fn(&Map) -> Vec<(&'static str, Value)>| {
        let cards = format!("services/GameRecord/users/{uid}/{card}");
        let old = store::read(uid, &format!("{cards}/{id}")).map(|d| d.fields).unwrap_or_default();
        let sums = earned.iter().map(|(k, n)| (*k, Value::Int(count(old.get(*k)).saturating_add(*n))));
        let new: Map = sums.chain(more(&old)).chain([("version", Value::Int(131_072))]).map(|(k, v)| (k.to_owned(), v)).collect();
        store::add_newest(uid, &cards, id, new, HISTORY)
    };
    update("PointCardTotal", "Data", &|_| Vec::new())?;
    let text = |k: &str| p.verdict.get(k).map(Value::text).unwrap_or_default();
    // `shift_time` is `<start>-<end>`; a card is named after its shift's start
    let shift = [text("shift_id"), text("shift_time")].iter().map(|s| s.split('-').next().unwrap_or_default().to_owned()).find(|s| !s.is_empty());
    let Some(shift) = shift.filter(|s| s.bytes().all(|b| b.is_ascii_alphanumeric())) else {
        tracing::warn!("npln splatoon3: {} names no shift: only {uid}'s total counts it", p.id);
        return Ok(());
    };
    update("PointCardRegular", &shift, &|old| {
        let best = |k: &str, n: i64| Value::Int(count(old.get(k)).max(n));
        vec![
            ("total_clear_wave", Value::Int(count(old.get("total_clear_wave")).saturating_add(waves))),
            ("total_grade_point", Value::Int(grade_point)),
            ("best_grade_point", best("best_grade_point", grade_point)),
            ("best_golden_ikura_num", best("best_golden_ikura_num", golden)),
            ("grade", Value::Int(first(team, "grade").unwrap_or(0))),
            ("shift_id", Value::Str(shift.clone())),
            ("shift_time", Value::Str(text("shift_time"))),
            ("job_type_string", Value::Str(text("job_type_string"))),
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(fields: Vec<(&str, Value)>) -> Map {
        fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
    }

    fn report(players: Vec<(&str, Vec<(&str, Value)>)>) -> Map {
        let players = players.into_iter().map(|(uid, e)| (user_session_id(uid), Value::Map(map(e)))).collect();
        map(vec![("personal_result", Value::Map(players))])
    }

    #[test]
    fn reports_fill_each_others_gaps_and_make_a_history() {
        let _g = crate::ugc::test_lock();
        let (a, b) = ("u-res-a", "u-res-b");
        let team = |n| ("team", Value::Int(n));
        // each console knows the display order of its own player only
        let one = report(vec![(a, vec![team(1), ("display_order", Value::Int(4)), ("report_score", Value::Int(2))]), (b, vec![team(2), ("display_order", mapvalue::null())])]);
        let two = report(vec![(a, vec![team(1)]), (b, vec![team(2), ("display_order", Value::Int(7))])]);
        let all = personal(&[&one, &two], Some(2), false).unwrap();
        let of = |uid: &str, k: &str| child(child(Some(&all), &user_session_id(uid)), k).cloned().unwrap();
        assert_eq!((of(a, "display_order"), of(b, "display_order")), (Value::Int(4), Value::Int(7)));
        assert_eq!(of(a, "report_score"), Value::Fixed64(2f64.to_bits()));
        assert_eq!((of(a, "deemed_result"), of(b, "deemed_result"), of(b, "awards")), (Value::Int(1), Value::Int(0), mapvalue::null()));
        let Value::Map(entries) = &all else { panic!() };
        assert!(entries.values().all(|e| matches!(e, Value::Map(m) if m.len() == 23)));

        for n in 0..HISTORY + 2 {
            let verdict = map(vec![("personal_result", all.clone()), ("team_result", Value::Map(map(vec![("winner", Value::Int(2))])))]);
            add(Played { id: format!("20261226T0000{n:02}_x"), started: n as u64, players: vec![a.into(), "u-watcher".into()], verdict, ..Default::default() });
        }
        settle();
        let path = |n: usize| format!("services/GameRecord/users/{a}/VsResults/20261226T0000{n:02}_x");
        assert!(store::read(a, &path(1)).is_none() && store::read(a, &path(2)).is_some(), "the oldest make room");
        let doc = store::read(a, &path(HISTORY + 1)).unwrap().fields;
        assert!(doc.contains_key("started_at") && matches!(&doc["personal_data_team2"], Value::List(l) if l.len() == 1));
    }

    #[test]
    fn a_shift_counts_on_both_cards() {
        let _g = crate::ugc::test_lock();
        let uid = "u-res-coop";
        let _ = std::fs::remove_file(store::dir().join(format!("{uid}.json")));
        store::reload();
        let wave = |n| Value::Map(map(vec![("golden_ikura_num", Value::Int(n)), ("rescue_num", Value::Int(1))]));
        let mine = report(vec![(uid, vec![("personal_wave_result", Value::List(vec![wave(5), wave(7)])), ("report_score", Value::Map(map(vec![("survival", Value::Int(1))])))])]);
        let eggs = |n| Value::Map(map(vec![("delivered_golden_ikura_num", Value::Int(n))]));
        let verdict = |last: i64| {
            let team = map(vec![("final_wave", Value::Int(last)), ("wave_detail", Value::List(vec![eggs(20), eggs(10)]))]);
            let personal = personal(&[&mine], None, true).unwrap();
            assert_eq!(personal, mine["personal_result"], "a Salmon Run entry stays as reported");
            map(vec![("team_result", Value::Map(team)), ("personal_result", personal), ("shift_time", Value::Str("20261226000000-20261227160000".into()))])
        };
        for last in [2, 1] {
            add(Played { id: format!("s{last}"), started: 0, players: vec![uid.into()], verdict: verdict(last), coop: true, event: "" });
        }
        settle();
        let card = |c: &str| store::read(uid, &format!("services/GameRecord/users/{uid}/{c}")).unwrap().fields;
        let (total, shift) = (card("PointCardTotal/Data"), card("PointCardRegular/20261226000000"));
        let of = |m: &Map, k: &str| m[k].int().unwrap();
        assert_eq!((of(&total, "job_num"), of(&total, "kuma_point"), of(&total, "golden_ikura_total"), of(&total, "rescue_total")), (2, 170, 24, 4));
        assert_eq!((of(&shift, "total_clear_wave"), of(&shift, "best_golden_ikura_num"), of(&shift, "kuma_point")), (4, 12, 170));
    }
}
