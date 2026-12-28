//! nn.npln.toyohr.v1.GameRecord: the documents a player's ranks and powers live in, made with their starting values
//! the first time the game asks for them. The game updates them itself afterwards through Ugcstore.
//!
//! Document names, fields and starting values adapted from OpenPak's npln server (`titles/splatoon-3/npln/
//! gamerecord.go`), Copyright the OpenPak contributors, AGPL-3.0-only.
//!
//! shortcut: only the ratings and X Power follow the results (rating.rs); the other powers here stay where they start (a
//! Challenge has a board of its own, boards.rs). Rate them too once a capture shows who writes them.

use super::store::{self, Doc};
use super::{Answer, Fail, TENANT, hex, last, missing, schedule::SEASON, sha256};
use crate::mapvalue::{self, Map, Value};
use crate::pb::{self, Out};
use std::collections::HashSet;
use std::sync::Mutex;

fn float(v: f64) -> Value {
    Value::Fixed64(v.to_bits())
}

fn map<const N: usize>(fields: [(&str, Value); N]) -> Map {
    fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

/// Glicko starting values, under the names one record uses for them.
fn rating(prefix: &str, rate: f64) -> Map {
    map([]).into_iter().chain([("rate", rate), ("rd", 350.0), ("vol", 0.06)].map(|(k, v)| (format!("{prefix}{k}"), float(v)))).collect()
}

fn document_name(path: &str) -> String {
    format!("tenants/{TENANT}/documents/{path}")
}

/// {6 first versus {1 season, 2 rate}, 7 to 10 ranked rules, 11 to 14 their X power, 15 first co-op, 16 shift {1 id},
/// 17 grade {1 points}, 18 new season {1 season}} -> {1 the attributes, 2 their document's name}
fn initialize(request: &[u8], uid: &str) -> Answer {
    let has = |n| pb::first(request, n);
    let (path, defaults, renew) = if (15..=17).any(|n| has(n).is_some()) {
        let defaults = map([
            ("shift_id", Value::Str(has(16).map(|s| pb::string(s, 1)).unwrap_or_default())),
            ("limited_shift_id", Value::Str(String::new())),
            ("mm_disable_limit", Value::Int(0)),
            ("total_grade_point", Value::Int(has(17).and_then(|g| pb::uint(g, 1)).unwrap_or(0) as i64)),
            ("smell", Value::Int(0)),
        ]);
        let renew = [(16, "shift_id"), (17, "total_grade_point")].into_iter().filter(|(n, _)| has(*n).is_some()).map(|(_, k)| k.to_owned());
        ("CoopUserAttribute", defaults, renew.collect::<Vec<_>>())
    } else {
        let season = [6, 18].into_iter().filter_map(|n| pb::uint(has(n)?, 1)).find(|s| *s > 0).unwrap_or(SEASON);
        let mut d = map([
            ("season_id", Value::Int(season as i64)),
            ("udemae", Value::Int(0)),
            ("udemae_point", Value::Int(0)),
            ("best_udemae", Value::Int(0)),
            ("is_udemae_reset", Value::Bool(false)),
        ]);
        let mut renew = vec!["season_id".to_owned()];
        for (n, rule) in (6..).zip(["tw", "ar", "lf", "gl", "cl"]) {
            let Some(asked) = has(n) else { continue };
            let rate = match pb::decode(asked).unwrap_or_default().into_iter().find(|(f, _)| *f == 2) {
                Some((_, pb::Val::I64(bits))) if n == 6 => f64::from_bits(bits),
                _ if n == 6 => 0.0,
                _ => 1500.0,
            };
            if !rate.is_finite() || rate.abs() > f64::from(f32::MAX) {
                return Err(Fail::Status(crate::INVALID_ARGUMENT, "invalid initial rate"));
            }
            d.insert(format!("mmr_initialized_{rule}"), Value::Bool(true));
            d.extend(rating("mmr_", rate).into_iter().map(|(k, v)| (format!("{k}_{rule}"), v)));
            renew.push(format!("mmr_initialized_{rule}"));
        }
        for (n, rule) in (11..).zip(["ar", "lf", "gl", "cl"]) {
            if has(n).is_none() {
                continue;
            }
            let mut x = map([
                ("x_power_initialized", Value::Bool(true)),
                ("x_power_is_initial", Value::Bool(true)),
                ("x_power", float(2000.0)),
                ("x_power_rd", float(350.0)),
                ("x_power_vol", float(0.06)),
                ("x_power_status", Value::Int(0)),
                ("pair_decay_rate_history_x", Value::List(Vec::new())),
            ]);
            x.extend(rating("x_mmr_", 2000.0));
            for k in ["battle_count_solo_x", "battle_count_pair_x", "total_count_solo_win_x", "total_count_solo_lose_x", "total_count_pair_win_x", "total_count_pair_lose_x"] {
                x.insert(k.into(), Value::Int(0));
            }
            d.extend(x.into_iter().map(|(k, v)| (format!("{k}_{rule}"), v)));
            renew.push(format!("x_power_initialized_{rule}"));
        }
        ("VsUserAttribute", d, renew)
    };
    let path = format!("services/GameRecord/users/{uid}/{path}/Data");
    let doc = store::prepare(uid, &path, defaults, Some(&renew))?;
    Ok(Out::new().msg(1, &mapvalue::encode_map(&doc.fields)).str(2, &document_name(&path)).0)
}

/// A record {1 name, 2 fields, 3 created, 4 updated, 5 its document's name}: `names` is the resource's collection,
/// `docs` the documents'.
fn record(uid: &str, (names, docs): (&str, &str), id: &str, defaults: Map) -> Result<Out, Fail> {
    let path = format!("services/GameRecord/users/{uid}/{docs}/{id}");
    let Doc { fields, created, updated } = store::prepare(uid, &path, defaults, None)?;
    Ok(Out::new()
        .str(1, &format!("tenants/{TENANT}/users/{uid}/{names}/{id}"))
        .msg(2, &mapvalue::encode_map(&fields))
        .msg(3, &store::stamp(created))
        .msg(4, &store::stamp(updated))
        .str(5, &document_name(&path)))
}

/// A record the game creates, with the name and fields it gives (request field 2).
fn create(request: &[u8], uid: &str, kind: (&str, &str), mut defaults: Map) -> Answer {
    let given = pb::first(request, 2).unwrap_or_default();
    let name = pb::string(given, 1);
    let id = store::id_of(&name).map_or_else(super::uuid, str::to_owned);
    defaults.extend(pb::first(given, 2).map(mapvalue::exact_map).unwrap_or_default());
    record(uid, kind, &id, defaults).map(|r| r.0)
}

fn power(kind: &str, status: bool) -> Map {
    let mut m = rating(&format!("{kind}_power_"), 1500.0);
    m.insert(format!("{kind}_power_battle_num"), Value::Int(0));
    m.insert(format!("{kind}_power_is_initial"), Value::Bool(true));
    if status {
        m.insert(format!("{kind}_power_status"), Value::Int(0));
    }
    m
}

/// Teams (tags): an id made from who is in one, so the same players always get the same.
/// shortcut: forgotten on a restart; the game prepares a tag again before it uses it.
static TAGS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn tag(users: &[&[u8]], uid: &str) -> (String, Vec<String>) {
    let mut ids: Vec<String> = users.iter().take(8).map(|u| String::from_utf8_lossy(u)).map(|u| last(&u).to_owned()).filter(|u| !u.is_empty()).collect();
    ids.iter_mut().filter(|u| *u == "current").for_each(|u| *u = uid.to_owned());
    if ids.is_empty() {
        ids.push(uid.to_owned());
    }
    ids.sort();
    ids.dedup();
    let id = format!("tag-{}", hex(&sha256(ids.join(",").as_bytes())[..8]));
    TAGS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_default().insert(id.clone());
    (id, ids)
}

pub fn dispatch(method: &str, request: &[u8], uid: &str) -> Option<Answer> {
    let wrapped = |r: Result<Out, Fail>| Some(r.map(|m| Out::new().msg(1, &m).0));
    let of = |field| {
        let name = pb::string(request, field);
        store::id_of(&name).map(str::to_owned)
    };
    let rule = || pb::uint(request, 3).unwrap_or(0) as i32;
    match method {
        "InitializeAttributes" => Some(initialize(request, uid)),
        "CreateBankaraChallenge" => {
            let start = map([("win_count", Value::Int(0)), ("lose_count", Value::Int(0)), ("state", Value::Int(1))]);
            Some(create(request, uid, ("bankaraChallenges", "BankaraChallenges"), start))
        }
        "CreateFestPowerMeasurement" => {
            // named after its Splatfest, as in the answer Nextendo captured: the game asks again without end for a
            // document it cannot find by that name
            let mut start = rating("fest_power_", 1500.0);
            start.extend(map([("fest_power_battle_num", Value::Int(0)), ("battle_num", Value::Int(0)), ("is_initial", Value::Bool(true)), ("fest_power_challenge", float(1500.0))]));
            start.insert("created_at".into(), store::time(store::now()));
            let given = pb::first(request, 2).unwrap_or_default();
            start.extend(pb::first(given, 2).map(mapvalue::exact_map).unwrap_or_default());
            start.insert("npln_user_id".into(), Value::Str(uid.to_owned()));
            let fest = start.get("fest_id").map(Value::text).unwrap_or_default();
            let id = [pb::string(given, 1), fest].iter().find_map(|n| store::id_of(n).map(str::to_owned));
            Some(record(uid, ("festPowerMeasurements", "FestPowerMeasurement"), &id.unwrap_or_else(super::uuid), start).map(|r| r.0))
        }
        "PrepareBankaraPowerMeasurement" => {
            let id = format!("{}_{}", of(2).unwrap_or_else(|| uid.into()), rule());
            wrapped(record(uid, ("bankaraPowerMeasurements", "BankaraPowerMeasurements"), &id, power("bankara", true)))
        }
        "PrepareLeaguePowerMeasurement" => {
            let schedule = of(4).map(|s| s + "_").unwrap_or_default();
            let id = format!("{schedule}{}_{}", of(2).unwrap_or_else(|| uid.into()), rule());
            wrapped(record(uid, ("leaguePowerMeasurements", "LeaguePowerMeasurements"), &id, power("league", false)))
        }
        "PrepareWeaponPowerMeasurement" => {
            let weapon = pb::uint(request, 2).unwrap_or(0) as i32;
            let mut start = rating("mmr_", 1500.0);
            start.extend(map([
                ("weapon_id", Value::Int(weapon.into())),
                ("battle_num", Value::Int(0)),
                ("is_initial", Value::Bool(true)),
                ("weapon_power", float(1500.0)),
                ("highest_power", float(1500.0)),
            ]));
            wrapped(record(uid, ("weaponPowerMeasurements", "WeaponPowerMeasurement"), &weapon.to_string(), start))
        }
        "ResetUdemae" => {
            let path = format!("services/GameRecord/users/{uid}/VsUserAttribute/Data");
            let season = pb::uint(request, 2).filter(|s| *s > 0).unwrap_or(SEASON) as i64;
            let reset = |rank: i64| if rank > 3 { 3 } else { (rank - 1).max(0) };
            Some(store::prepare(uid, &path, Map::new(), None).and_then(|old| {
                let rank = reset(old.fields.get("udemae").and_then(Value::int).unwrap_or(0));
                let new = map([
                    ("season_id", Value::Int(season)),
                    ("udemae", Value::Int(rank)),
                    ("udemae_point", Value::Int(0)),
                    ("is_udemae_reset", Value::Bool(true)),
                ]);
                let keys: Vec<String> = new.keys().cloned().collect();
                let doc = store::prepare(uid, &path, new, Some(&keys))?;
                Ok(Out::new().varint(1, rank as u64).msg(2, &mapvalue::encode_map(&doc.fields)).str(3, &document_name(&path)).0)
            }))
        }
        "PrepareTag" => {
            let (id, users) = tag(&pb::all(request, 2), uid);
            let t = Out::new().str(1, &format!("tenants/{TENANT}/tags/{id}"));
            wrapped(Ok(users.iter().fold(t, |t, u| t.str(2, &crate::matchmaking::user_name(TENANT, u)))))
        }
        "InitializeTag" => {
            tag(&pb::all(request, 2), uid);
            Some(Ok(Vec::new()))
        }
        "GetTag" => {
            let name = pb::string(request, 1);
            let known = TAGS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|t| t.contains(last(&name)));
            Some(if known { Ok(Vec::new()) } else { missing("Tag", &name) })
        }
        "SelectTags" => Some(Ok(Vec::new())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rank_starts_once_and_keeps_its_progress() {
        let _g = crate::ugc::test_lock();
        let uid = "u-00000000000005c1";
        let _ = std::fs::remove_file(store::dir().join(format!("{uid}.json")));
        store::reload();
        let call = |m: &str, r: Out| dispatch(m, &r.0, uid).unwrap().ok().unwrap();
        let attributes = |b: &[u8], n| mapvalue::exact_map(pb::first(b, n).unwrap());
        let first = Out::new().msg(6, &Out::new().varint(1, 3).fixed64(2, 1700f64.to_bits())).msg(7, &Out::new()).msg(11, &Out::new());
        let a = attributes(&call("InitializeAttributes", first), 1);
        assert_eq!((&a["season_id"], &a["mmr_rate_tw"], &a["mmr_rate_ar"]), (&Value::Int(3), &float(1700.0), &float(1500.0)));
        assert!(a.contains_key("x_power_ar") && a.contains_key("x_mmr_vol_ar") && !a.contains_key("mmr_rate_lf"));

        // a Splatfest's power is found by the Splatfest's id, and there once
        let asked = Out::new().str(1, "tenants/current/users/current").msg(2, &Out::new().msg(2, &mapvalue::encode_map(&map([("fest_id", Value::Str("RSTD-00001".into()))]))));
        let power = [asked.0.clone(), asked.0].map(|r| pb::string(&call("CreateFestPowerMeasurement", Out(r)), 5));
        assert!(power[0].ends_with(&format!("users/{uid}/FestPowerMeasurement/RSTD-00001")) && power[0] == power[1], "{power:?}");

        // the game raises the rank, then a new season begins: only the season changes
        let path = format!("services/GameRecord/users/{uid}/VsUserAttribute/Data");
        store::prepare(uid, &path, map([("udemae", Value::Int(7))]), Some(&["udemae".to_owned()])).ok().unwrap();
        let a = attributes(&call("InitializeAttributes", Out::new().msg(18, &Out::new().varint(1, 4))), 1);
        assert_eq!((&a["season_id"], &a["udemae"], &a["mmr_rate_tw"]), (&Value::Int(4), &Value::Int(7), &float(1700.0)));
        let r = call("ResetUdemae", Out::new().varint(2, 5));
        assert_eq!(pb::uint(&r, 1), Some(3));
        assert_eq!(attributes(&r, 2)["mmr_rate_tw"], float(1700.0));

        let r = call("PrepareTag", Out::new().str(2, "users/u-b").str(2, "users/current"));
        let name = pb::string(pb::first(&r, 1).unwrap(), 1);
        assert_eq!(name, pb::string(pb::first(&call("PrepareTag", Out::new().str(2, "users/current").str(2, "x/u-b")), 1).unwrap(), 1));
        assert!(call("GetTag", Out::new().str(1, &name)).is_empty());
    }
}
