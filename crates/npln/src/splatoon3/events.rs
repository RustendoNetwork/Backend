//! Big Runs, Eggstra Work, Challenges and Splatfests, as the operator lists them in `splatoon3-events.json` in
//! `NPLN_UGC_DIR` (docs/splatoon3.md). The file is read at each use, so a change needs no restart. An event the game would refuse is left out and logged:
//! one bad entry makes the game drop every schedule.
//!
//! The limits are what OpenPak read from the game (`titles/splatoon-3/npln/events.go`, docs/provenance.md), Copyright
//! the OpenPak contributors, AGPL-3.0-only. A Splatfest's times and keys are as the Nextendo project measured them.

use super::schedule::shift_id;
use crate::ugc;
use crate::pb::now;
use serde_json::Value as Json;
use std::sync::Mutex;

const FILE: &str = "splatoon3-events.json";

/// The events the game knows: the rows of its `LeagueTypeInfo` table, the same from version 11.0.0 to 12.0.0 (read from
/// github.com/Leanny/splat3).
const EVENT_TYPES: &str = "\
    CompetitionRehearsalsAU CompetitionRehearsalsEU CompetitionRehearsalsJP CompetitionRehearsalsUS \
    CompetitionsAU CompetitionsEU CompetitionsJP CompetitionsUS CostumeParty DeepFog FastMove Geyser \
    HighJump Modified_Rainmaker Modified_TowerControl MonthlyLeagueMatchReal NewSeasonCup PairCup \
    RainmakerDrop RandomWeapon RandomWeaponAndGearPower RollerBrushSpeedUp SpecialRush_JetPack \
    SpecialRush_Skewer SpecialRush_UltraShot SpecialRush_UltraStamp SpecialRush_ZipCaster SuperBeacon \
    SuperSpecialWeapon_Chariot SuperSubWeapon_CurlingBomb SuperSubWeapon_LineMarker \
    SuperSubWeapon_SplashBomb Usually UsuallyRehearsals WeaponLimited_Blaster WeaponLimited_Charger \
    WeaponLimited_Maneuver WeaponLimited_RollerBrush WeaponLimited_Shelter WeaponLimited_Slosher \
    WeaponLimited_Spinner XMatchPlayOff_EndOfSeason_GroupAtlantic XMatchPlayOff_EndOfSeason_GroupPacific \
    XMatchPlayOff_GroupAtlantic XMatchPlayOff_GroupPacific";

pub enum Kind {
    BigRun { stage: u64, boss: String, weapons: Vec<i64>, grizzco_weapon: i64, gear: (String, u64), borders: [i64; 3] },
    EggstraWork { stage: u64, boss: String, weapons: Vec<i64>, grizzco_weapon: i64, rewards: Vec<i64>, specials: Vec<i64>, randoms: Vec<i64>, waves: Vec<i64> },
    Challenge { event_type: String, rule: u64, stages: Vec<u64>, urls: [String; 2], slots: Vec<(u64, u64)> },
    Splatfest(Fest),
}

/// A Splatfest is an event from the time its teams can be chosen (`open`) until its result is out (`close`).
#[derive(Clone)]
pub struct Fest {
    pub start: u64,
    pub mid: u64,
    pub end: u64,
    pub regions: Vec<String>,
    /// 2 or 3
    pub teams: usize,
    /// The BCAT pack with its art and words, and that pack's digest.
    pub game_data: String,
    pub revision: String,
    /// What the pack's files are encrypted with: notice, start, result, and the three teams' (which may be left out).
    pub keys: [String; 6],
    pub tricolor_stages: Vec<i64>,
}

/// Times are in seconds since 1970.
pub struct Event {
    pub id: String,
    pub start: u64,
    pub end: u64,
    pub kind: Kind,
}

/// `2026-12-27T00:00:00Z` (the seconds may be left out), in seconds since 1970.
fn time(v: &Json) -> Option<u64> {
    let (date, clock) = v.as_str()?.strip_suffix('Z')?.split_once('T')?;
    let numbers = |s: &str, by| s.split(by).map(|n| n.parse::<u64>().ok()).collect::<Option<Vec<_>>>();
    let ([y, m, d], clock) = (<[u64; 3]>::try_from(numbers(date, '-')?).ok()?, numbers(clock, ':')?);
    let (h, min, s) = (*clock.first()?, *clock.get(1)?, clock.get(2).copied().unwrap_or(0));
    if !(1971..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 || s > 59 || clock.len() > 3 {
        return None;
    }
    // days from civil (Howard Hinnant's algorithm)
    let y = if m <= 2 { y - 1 } else { y };
    let (era, yoe, mp) = (y / 400, y % 400, (m + 9) % 12);
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + d - 1 - 719_468;
    Some(((days * 24 + h) * 60 + min) * 60 + s)
}

fn window(v: &Json) -> Result<(u64, u64), &'static str> {
    time(&v["start"]).zip(time(&v["end"])).filter(|(a, b)| a < b).ok_or("needs a start before its end, like 2026-12-27T00:00:00Z")
}

fn check(ok: bool, why: &'static str) -> Result<(), &'static str> {
    if ok { Ok(()) } else { Err(why) }
}

fn text(v: &Json, default: &str) -> String {
    v.as_str().unwrap_or(default).trim().to_owned()
}

fn numbers(v: &Json) -> Option<Vec<i64>> {
    v.as_array()?.iter().map(Json::as_i64).collect()
}

/// What every special shift has: its boss, its weapons and its Grizzco weapon.
fn shift(v: &Json) -> Result<(String, Vec<i64>, i64), &'static str> {
    let boss = text(&v["boss"], "SakelienGiant");
    check(["SakelienGiant", "SakeRope", "SakeJaw", "Triple", "Random"].contains(&boss.as_str()), "unknown boss")?;
    let weapons = if v["weapons"].is_null() { vec![-1; 4] } else { numbers(&v["weapons"]).unwrap_or_default() };
    check(weapons.len() == 4 && weapons.iter().all(|w| *w >= -1), "weapons must be four ids, -1 for a random one")?;
    let grizzco_weapon = v["grizzco_weapon"].as_i64().unwrap_or(-1);
    check((-1..=i64::from(i32::MAX)).contains(&grizzco_weapon), "bad grizzco_weapon")?;
    Ok((boss, weapons, grizzco_weapon))
}

fn eggstra_work(v: &Json) -> Result<Kind, &'static str> {
    let stage = v["stage"].as_u64().unwrap_or(0);
    check([1, 2, 4, 6, 7, 8, 9].contains(&stage), "stage must be 1, 2, 4, 6, 7, 8 or 9")?;
    let (boss, weapons, grizzco_weapon) = shift(v)?;
    let list = |k: &str| numbers(&v[k]).unwrap_or_default();
    let (rewards, specials, randoms, waves) = (list("rewards"), list("specials"), list("randoms"), list("waves"));
    check(rewards.len() <= 4, "at most four rewards")?;
    check(specials.len() == 4 && randoms.len() == 4, "specials and randoms must be four numbers each")?;
    check(waves.len() == 5 && waves.iter().all(|w| (-1..=18).contains(w)), "waves must be five numbers from -1 to 18")?;
    Ok(Kind::EggstraWork { stage, boss, weapons, grizzco_weapon, rewards, specials, randoms, waves })
}

const HOUR: u64 = 3600;

/// A Splatfest with its open and close times; those left out are as far from its start as in Nintendo's.
fn splatfest(v: &Json) -> Result<(u64, u64, Kind), &'static str> {
    const BAD: &str = "open, start, mid, end and close must follow each other, each at an even hour (UTC)";
    let start = time(&v["start"]).ok_or(BAD)?;
    let or = |k: &str, default: u64| if v[k].is_null() { Some(default) } else { time(&v[k]) };
    let (open, mid) = (or("open", start.saturating_sub(184 * HOUR)).ok_or(BAD)?, or("mid", start + 24 * HOUR).ok_or(BAD)?);
    let (end, close) = (or("end", start + 48 * HOUR).ok_or(BAD)?, or("close", start + 50 * HOUR).ok_or(BAD)?);
    let times = [open, start, mid, end, close];
    // the game does not take a Splatfest for open when a time is not that of one of its two-hour windows
    check(times.windows(2).all(|w| w[0] < w[1]) && times.iter().all(|t| t % (2 * HOUR) == 0), BAD)?;
    let id = text(&v["id"], "");
    let shape = id.len() == 10 && id.bytes().enumerate().all(|(i, b)| [b.is_ascii_uppercase(), b == b'-', b.is_ascii_digit()][(i > 3) as usize + (i > 4) as usize]);
    check(shape && id != "JUEA-00000", "id must be like RSTD-00001")?;
    let regions: Vec<String> = match v["regions"].as_array() {
        None => ["JP", "US", "EU", "AP"].map(str::to_owned).into(),
        Some(l) => l.iter().map(|r| text(r, "")).collect(),
    };
    check(!regions.is_empty() && regions.iter().all(|r| ["JP", "US", "EU", "AP"].contains(&r.as_str())), "regions must be of JP, US, EU and AP")?;
    let teams = v["teams"].as_u64().unwrap_or(3) as usize;
    check(teams == 2 || teams == 3, "teams must be 2 or 3")?;
    let game_data = text(&v["game_data"], &id.to_lowercase());
    // the game makes the pack's IV from this name, and expects it so
    check(!game_data.is_empty() && game_data.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_/".contains(&b)), "bad game_data")?;
    let hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let revision = text(&v["game_data_revision"], "").to_lowercase();
    check(hex(&revision, 40), "game_data_revision must be 40 hex digits")?;
    let keys = ["notice", "start", "result", "alpha", "bravo", "charlie"].map(|k| text(&v["keys"][k], "").to_lowercase());
    check(keys.iter().enumerate().all(|(i, k)| hex(k, 32) || i > 2 && k.is_empty()), "keys must have notice, start and result, 32 hex digits each")?;
    let tricolor_stages = if v["tricolor_stages"].is_null() { vec![2, 12] } else { numbers(&v["tricolor_stages"]).unwrap_or_default() };
    check(matches!(tricolor_stages[..], [a, b] if a != b && (1..=26).contains(&a) && (1..=26).contains(&b)), "tricolor_stages must be two different ids from 1 to 26")?;
    Ok((open, close, Kind::Splatfest(Fest { start, mid, end, regions, teams, game_data, revision, keys, tricolor_stages })))
}

fn big_run(v: &Json) -> Result<Kind, &'static str> {
    let stage = v["stage"].as_u64().unwrap_or(0);
    check(stage == 100 || (102..=107).contains(&stage), "stage must be 100 or 102 to 107")?;
    let (boss, weapons, grizzco_weapon) = shift(v)?;
    let gear = (text(&v["reward_type"], "Head"), v["reward_gear_id"].as_u64().unwrap_or(21010));
    let known = match gear.0.as_str() {
        "Head" => 21000..=21023,
        "Clothes" => 21000..=21017,
        "Shoes" => 21001..=21009,
        _ => return Err("reward_type must be Head, Clothes or Shoes"),
    };
    check(known.contains(&gear.1) && ![("Head", 21006), ("Clothes", 21007)].contains(&(gear.0.as_str(), gear.1)), "no such reward gear")?;
    let borders = if v["borders"].is_null() { vec![135, 110, 85] } else { numbers(&v["borders"]).unwrap_or_default() };
    let borders = <[i64; 3]>::try_from(borders).map_err(|_| "borders must be three numbers: gold, silver, bronze")?;
    check(borders[0] >= borders[1] && borders[1] >= borders[2] && borders[2] >= 1, "borders must go down from gold to bronze")?;
    Ok(Kind::BigRun { stage, boss, weapons, grizzco_weapon, gear, borders })
}

fn challenge(v: &Json, start: u64, end: u64) -> Result<Kind, &'static str> {
    let event_type = text(&v["event_type"], "");
    check(EVENT_TYPES.split_whitespace().any(|e| e == event_type), "the game has no such event_type (docs/splatoon3.md lists them)")?;
    let rule = v["rule"].as_u64().unwrap_or(99);
    check(rule <= 5, "rule must be 0 to 5")?;
    let stages: Vec<u64> = numbers(&v["stages"]).unwrap_or_default().into_iter().map(|s| s as u64).collect();
    check(stages.len() == 2 && stages[0] != stages[1] && stages.iter().all(|s| (1..=26).contains(s)), "stages must be two different ids from 1 to 26")?;
    let urls = ["url", "url_for_qr"].map(|k| text(&v[k], ""));
    check(urls.iter().all(|u| u.len() <= 256), "url too long")?;
    let mut slots = v["slots"].as_array().into_iter().flatten().map(window).collect::<Result<Vec<_>, _>>()?;
    slots.sort();
    check((1..=6).contains(&slots.len()), "needs one to six slots")?;
    check(slots.iter().all(|s| s.0 >= start && s.1 <= end) && slots.windows(2).all(|w| w[0].1 <= w[1].0), "slots must lie in the event and not overlap")?;
    Ok(Kind::Challenge { event_type, rule, stages, urls, slots })
}

fn parse(file: &Json, list: &str) -> Vec<Event> {
    let mut all: Vec<Event> = Vec::new();
    for v in file[list].as_array().into_iter().flatten() {
        let id = text(&v["id"], "");
        let read = || {
            let (start, end, kind) = match list {
                "splatfests" => splatfest(v)?,
                _ => {
                    let (start, end) = window(v)?;
                    (start, end, if list == "big_runs" { big_run(v)? } else if list == "eggstra_works" { eggstra_work(v)? } else { challenge(v, start, end)? })
                }
            };
            check(!id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "id must be letters, digits, - and _")?;
            check(all.iter().all(|e| e.id != id && (e.end <= start || end <= e.start)), "has the id or the time of another")?;
            Ok(Event { id: id.clone(), start, end, kind })
        };
        let event: Result<Event, &'static str> = read();
        match event {
            Ok(e) => all.push(e),
            Err(why) => tracing::warn!("npln splatoon3: {FILE}: {list} {id:?} left out: {why}"),
        }
    }
    all.sort_by_key(|e| e.start);
    all
}

fn read(list: &str) -> Vec<Event> {
    let Ok(bytes) = std::fs::read(ugc::dir().join(FILE)) else { return Vec::new() };
    let file = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        tracing::warn!("npln splatoon3: {FILE} is not JSON, so there are no events: {e}");
        Json::Null
    });
    parse(&file, list)
}

pub fn big_runs() -> Vec<Event> {
    read("big_runs")
}

pub fn eggstra_works() -> Vec<Event> {
    read("eggstra_works")
}

pub fn splatfests() -> Vec<(Event, Fest)> {
    read("splatfests").into_iter().filter_map(|e| if let Kind::Splatfest(f) = &e.kind { Some((f.clone(), e)) } else { None }).map(|(f, e)| (e, f)).collect()
}

/// A Splatfest as the file has it: with what the game is not told, like its name and its pack's.
pub fn raw_splatfest(id: &str) -> Json {
    let file = ugc::load_json(FILE).unwrap_or_default();
    file["splatfests"].as_array().into_iter().flatten().find(|v| v["id"] == id).cloned().unwrap_or_default()
}

/// Changes the file's Splatfests; everything else in it stays as the operator wrote it.
fn change(f: impl FnOnce(&mut Vec<Json>) -> Result<(), &'static str>) -> Result<(), &'static str> {
    static WRITING: Mutex<()> = Mutex::new(());
    let _one = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    let mut file = match ugc::load_json(FILE) {
        Some(v) if v.is_object() => v,
        None if !ugc::dir().join(FILE).exists() => serde_json::json!({}),
        _ => return Err("splatoon3-events.json is not a JSON object: correct it by hand first"),
    };
    let mut all = file["splatfests"].as_array().cloned().unwrap_or_default();
    f(&mut all)?;
    file["splatfests"] = Json::Array(all);
    ugc::save_json(FILE, &file);
    check(ugc::load_json(FILE).as_ref() == Some(&file), "splatoon3-events.json could not be saved")
}

/// Adds a Splatfest the game will take, or says why not.
pub fn add_splatfest(v: Json) -> Result<(), &'static str> {
    let (_, close, _) = splatfest(&v)?;
    check(close > now(), "it would already be over")?;
    change(|all| {
        let id = v["id"].clone();
        all.push(v);
        let kept = parse(&serde_json::json!({ "splatfests": all }), "splatfests");
        check(kept.iter().filter(|e| id == e.id.as_str()).count() == 1 && all.iter().filter(|o| o["id"] == id).count() == 1, "it overlaps another Splatfest, from team choice to result")
    })
}

pub fn remove_splatfest(id: &str) -> Result<(), &'static str> {
    change(|all| {
        let before = all.len();
        all.retain(|v| v["id"] != id);
        check(all.len() < before, "no such Splatfest")
    })
}

pub fn challenges() -> Vec<Event> {
    read("challenges")
}

/// The event under way at a time.
pub fn at(all: Vec<Event>, time: u64) -> Option<Event> {
    all.into_iter().find(|e| (e.start..e.end).contains(&time))
}

/// The event a season's name means: its id, its shift's id, or `current` for the latest to have begun.
pub fn named(all: Vec<Event>, season: &str, now: u64) -> Option<Event> {
    match season {
        "" | "current" => all.into_iter().rfind(|e| e.start <= now),
        _ => all.into_iter().find(|e| e.id == season || shift_id(e.start) == season),
    }
}

#[cfg(test)]
pub fn test_file(json: &Json) {
    ugc::save_json(FILE, json);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_events_the_game_takes_are_kept() {
        assert_eq!(time(&json!("2026-02-28T00:00:00Z")), Some(20_512 * 86_400));
        assert_eq!(time(&json!("2024-02-29T01:02Z")), Some(19_782 * 86_400 + 3720));
        assert_eq!([json!("2026-13-01T00:00Z"), json!("2026-12-01"), json!(5), json!("2026-12-01T00Z")].map(|t| time(&t)), [None; 4]);
        let run = |id: &str, day: u32, stage: u32| json!({ "id": id, "start": format!("2026-12-{day}T00:00Z"), "end": format!("2026-12-{}T00:00Z", day + 2), "stage": stage });
        let file = json!({ "big_runs": [run("b", 20, 102), run("a", 10, 100), run("overlaps", 11, 100), run("stage", 25, 101), run("a/b", 25, 100)] });
        assert_eq!(parse(&file, "big_runs").iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        let work = |stage: u32, waves: Json| {
            let w = json!({ "id": "w", "start": "2026-12-10T00:00Z", "end": "2026-12-12T00:00Z", "stage": stage, "specials": [1, 2, 3, 4], "randoms": [0, 0, 0, 0], "waves": waves });
            parse(&json!({ "eggstra_works": [w] }), "eggstra_works").len()
        };
        assert_eq!((work(1, json!([0, 1, 2, 3, 18])), work(100, json!([0, 1, 2, 3, 4])), work(1, json!([0, 1, 2, 3])), work(1, json!([0, 1, 2, 3, 19]))), (1, 0, 0, 0));
        let fest = |change: Json| {
            let k = "0123456789abcdef0123456789ABCDEF";
            let mut f = json!({ "id": "RSTD-00001", "start": "2026-12-12T00:00Z", "game_data_revision": "0".repeat(40), "keys": { "notice": k, "start": k, "result": k } });
            f.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
            parse(&json!({ "splatfests": [f] }), "splatfests").pop()
        };
        let f = fest(json!({})).unwrap();
        assert_eq!(f.end - f.start, 234 * HOUR);
        for bad in [json!({ "id": "x" }), json!({ "id": "JUEA-0000A" }), json!({ "start": "1970-01-02T00:00Z" }), json!({ "start": "2026-12-12T01:00Z" }), json!({ "mid": "2026-12-11T00:00Z" }), json!({ "keys": {} }), json!({ "teams": 4 })] {
            assert!(fest(bad.clone()).is_none(), "{bad}");
        }
        let challenge = |slot_end: &str, event_type: &str| {
            let slots = json!([{ "start": "2026-12-10T02:00Z", "end": slot_end }]);
            let c = json!({ "id": "c", "start": "2026-12-10T00:00Z", "end": "2026-12-11T00:00Z", "event_type": event_type, "rule": 1, "stages": [1, 2], "slots": slots });
            parse(&json!({ "challenges": [c] }), "challenges").len()
        };
        assert_eq!((challenge("2026-12-10T04:00Z", "DeepFog"), challenge("2026-12-12T04:00Z", "DeepFog"), challenge("2026-12-10T04:00Z", "Fog")), (1, 0, 0));
    }
}
