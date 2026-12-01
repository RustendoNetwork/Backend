//! The island newspaper, one per week (Monday to Sunday), written from the days the game uploads
//! (`user_memory`, `land_memory`: the last day each time, kept here as a history).
//!
//! The web app has the article texts; an article is a label (`mBuyStock`) and attributes
//! (`player`, `value`, `item`, `rand`) it fills them with.
//! shortcut: only what a day states outright is written: turnips bought, Nook Miles earned,
//! items sold, outfit changes and arrival anniversaries. The game's own event list (`mEvent`)
//! needs its event ids mapped to labels, which is not known yet.

use super::*;
use std::collections::BTreeMap;

/// Days kept per player.
const DAYS_KEPT: usize = 62;

fn history_path(app: &App, user: u64, name: &str) -> PathBuf {
    app.dir.join("users").join(user.to_string()).join(format!("{name}_days.json"))
}

/// Day -> that day's events (`mDayEvents` entries, keyed by `mDate`). Before any history, the
/// days in the last upload.
fn days(app: &App, user: u64, name: &str) -> BTreeMap<String, Value> {
    if let Some(days) = std::fs::read(history_path(app, user, name)).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
        return days;
    }
    let mut days = BTreeMap::new();
    add_days(&mut days, &upload::<Value>(app, user, name).unwrap_or_default());
    days
}

fn add_days(days: &mut BTreeMap<String, Value>, memory: &Value) {
    for day in memory["mDayEvents"].as_array().into_iter().flatten() {
        if let Some(date) = day["mDate"].as_str().filter(|d| civil(d).is_some()) {
            days.insert(date.to_owned(), day.clone());
        }
    }
    while days.len() > DAYS_KEPT {
        days.pop_first();
    }
}

/// Keeps the days of a `user_memory` or `land_memory` upload.
pub(crate) fn remember_days(app: &App, user: u64, name: &str, data: &[u8]) {
    if !matches!(name, "user_memory" | "land_memory") {
        return;
    }
    let Ok(memory) = rmp_serde::from_slice::<Value>(data) else {
        tracing::warn!("nooklink: {name} of {user} is not readable; newspaper days not kept");
        return;
    };
    let mut kept = days(app, user, name);
    add_days(&mut kept, &memory);
    if let Err(e) = std::fs::write(history_path(app, user, name), serde_json::to_vec(&kept).unwrap_or_default()) {
        tracing::warn!("nooklink: keep {name} days of {user}: {e}");
    }
}

/// `YYYY-MM-DD` -> days since 1970-01-01 (proleptic Gregorian).
fn civil(date: &str) -> Option<i64> {
    let mut parts = date.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (parts.next()??, parts.next()??, parts.next()??);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Days since 1970-01-01 -> `YYYY-MM-DD`.
fn date(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The Monday of the week holding `day` (1970-01-01 was a Thursday).
fn monday(day: i64) -> i64 {
    day - (day + 3).rem_euclid(7)
}

const EQUIPMENT: [&str; 8] = ["mEquipCap", "mEquipAcceEye", "mEquipAcceMouth", "mEquipTops", "mEquipBottoms", "mEquipSocks", "mEquipShoes", "mEquipShoBag"];
const ANNIVERSARIES: [(i64, &str); 5] = [(3, "3"), (20, "20"), (50, "50"), (100, "100"), (300, "300")];

/// The articles of the week starting `week` (days since epoch), in date order.
fn articles(user_days: &BTreeMap<String, Value>, player: &Value, registered: Option<i64>, week: i64) -> Vec<Value> {
    let mut out = Vec::new();
    let mut previous: Option<&Value> = None;
    for (date, day) in user_days {
        let Some(n) = civil(date) else { continue };
        let changed_outfit = previous.is_some_and(|p| EQUIPMENT.iter().any(|k| p[k] != day[k] && !day[k].is_null()));
        previous = Some(day);
        if !(week..week + 7).contains(&n) {
            continue;
        }
        let rand = json!({ "type": "rand", "value": n });
        let mut add = |label: String, priority: u32, attributes: Vec<Value>| {
            out.push(json!({ "date": date, "label": label, "priority": priority, "attributes": attributes }));
        };
        let amount = |k: &str| day[k].as_u64().filter(|&v| v > 0);
        if let Some(bells) = amount("mBuyStock") {
            add("mBuyStock".into(), 3, vec![player.clone(), json!({ "type": "value", "value": bells })]);
        }
        if let Some(miles) = amount("mGetMilePoint") {
            add("mGetMilePoint".into(), 2, vec![player.clone(), json!({ "type": "value", "value": miles }), rand.clone()]);
        }
        if let Some(bells) = amount("mAmountMarketSell") {
            add("mAmountMarketSell".into(), 2, vec![json!({ "type": "value", "value": bells })]);
        }
        if changed_outfit {
            add(format!("ChangeEquip-{}", n.rem_euclid(3) + 1), 1, vec![player.clone()]);
        }
        if let Some(&(_, days)) = registered.and_then(|r| ANNIVERSARIES.iter().find(|a| r + a.0 == n)) {
            add(format!("Achievement_PlayDays_{days}"), 4, vec![player.clone()]);
        }
    }
    out
}

/// The weeks with any day kept, newest first, as days since epoch of their Mondays.
fn weeks(app: &App, me: u64) -> Vec<i64> {
    let mut weeks: Vec<i64> = days(app, me, "user_memory").keys().filter_map(|d| civil(d)).map(monday).collect();
    weeks.sort_unstable_by(|a, b| b.cmp(a));
    weeks.dedup();
    weeks
}

pub(super) async fn newspapers(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let list: Vec<Value> = weeks(&app, me)
        .into_iter()
        .map(|w| json!({ "type": "normal", "findKey": date(w), "beginDate": date(w), "endDate": date(w + 6) }))
        .collect();
    Ok(Json(json!({ "newspapers": list, "isNewspaperDeleted": false, "isBestNewsGenerated": false })))
}

pub(super) async fn newspaper(State(app): S, headers: HeaderMap, Path(key): Path<String>) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let week = if key == "latest" { weeks(&app, me).first().copied() } else { civil(&key).map(monday) };
    let week = week.ok_or_else(|| err(StatusCode::NOT_FOUND, "no newspaper"))?;

    let (name, land_id, land) = app.db.read(|d| {
        let u = d.users.get(&me);
        (u.map(|u| u.name.clone()).unwrap_or_default(), u.and_then(|u| u.land), land_json(d, u.and_then(|u| u.land)))
    });
    let p: Profile = upload(&app, me, "profile").unwrap_or_default();
    let name = if p.mPNm.is_empty() { name } else { p.mPNm.clone() };
    let gender = if p.mGender == 1 { "F" } else { "M" };
    let image = if p.mJpeg.is_empty() { String::new() } else { format!("/api/sd/v1/users/{me}/image") };
    let player = json!({ "type": "player", "value": name, "grammar": { "Gender": gender }, "image": image });
    let ts = &p.mTimeStamp;
    let registered = civil(&format!("{:04}-{:02}-{:02}", ts.year, ts.month, ts.day));

    let articles = articles(&days(&app, me, "user_memory"), &player, registered, week);
    // The lead article of each day: the highest priority, the first on a tie.
    let mut main: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, a) in articles.iter().enumerate() {
        let d = a["date"].as_str().unwrap_or_default();
        let better = main.get(d).is_none_or(|&j| a["priority"].as_u64() > articles[j]["priority"].as_u64());
        if better {
            main.insert(d, i);
        }
    }
    // Turnip prices: the week's last kept island day holds the week so far (Monday AM to Saturday PM).
    let land_days = land_id.map(|l| days_of_land(&app, l)).unwrap_or_default();
    let prices = land_days
        .range(date(week)..=date(week + 6))
        .next_back()
        .and_then(|(_, d)| d["mStockPrice"].as_array().cloned())
        .unwrap_or_default();
    Ok(Json(json!({
        "user": { "id": me.to_string(), "name": name, "gender": gender, "image": image },
        "land": land,
        "findKey": date(week),
        "body": {
            "landId": land_id.map(|l| l.to_string()).unwrap_or_default(),
            "type": "normal",
            "layout": 1,
            "articles": articles,
            "mainArticleIndexes": main.values().take(7).collect::<Vec<_>>(),
            "nookNews": [],
            "stockLog": { "beginDate": date(week), "values": prices, "version": 1 },
        },
    })))
}

/// The island's days: from whichever of its players uploaded them, newest upload winning.
fn days_of_land(app: &App, land: u64) -> BTreeMap<String, Value> {
    let residents: Vec<u64> = app.db.read(|d| d.users.iter().filter(|(_, u)| u.land == Some(land)).map(|(id, _)| *id).collect());
    let mut all = BTreeMap::new();
    for r in residents {
        all.extend(days(app, r, "land_memory"));
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        for d in ["1970-01-01", "2000-02-29", "2026-11-09", "2026-12-31"] {
            assert_eq!(date(civil(d).unwrap()), d);
        }
        assert_eq!(date(monday(civil("2026-11-09").unwrap())), "2026-11-09", "a Monday");
        assert_eq!(date(monday(civil("2026-11-15").unwrap())), "2026-11-09", "the Sunday after");
        assert!(civil("2026-13-01").is_none() && civil("nope").is_none());
    }

    #[test]
    fn writes_what_days_state() {
        let player = json!({ "type": "player", "value": "Player" });
        let mut days = BTreeMap::new();
        days.insert("2026-11-08".to_owned(), json!({ "mEquipTops": 1 }));
        days.insert("2026-11-09".to_owned(), json!({ "mEquipTops": 2, "mBuyStock": 5000 }));
        days.insert("2026-11-10".to_owned(), json!({ "mEquipTops": 2, "mGetMilePoint": 300, "mAmountMarketSell": 0 }));
        let registered = civil("2026-10-01");
        let a = articles(&days, &player, registered, civil("2026-11-09").unwrap());
        let labels: Vec<_> = a.iter().map(|a| a["label"].as_str().unwrap()).collect();
        // 11-08 is the Sunday before: only there to tell that the outfit changed on 11-09.
        assert_eq!(labels.len(), 3);
        assert!(labels[0] == "mBuyStock" && labels[1].starts_with("ChangeEquip-") && labels[2] == "mGetMilePoint", "{labels:?}");
        assert_eq!(a[0]["attributes"][1]["value"], 5000);
        let a = articles(&days, &player, civil("2026-11-07"), civil("2026-11-09").unwrap());
        assert!(a.iter().any(|a| a["label"] == "Achievement_PlayDays_3" && a["date"] == "2026-11-10"));
    }
}
