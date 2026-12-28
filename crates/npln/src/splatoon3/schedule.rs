//! nn.npln.toyohr.v1.Schedule and FestService: which modes and stages are on, when. The rotation is computed from the
//! clock, so every player and every restart sees the same one and nothing has to be renewed.
//!
//! Message shapes and the values the game accepts are adapted from OpenPak's npln server (`titles/splatoon-3/npln`:
//! schedule.go, fest.go, rotation), Copyright the OpenPak contributors, AGPL-3.0-only.
//!
//! Big Runs, Eggstra Work, Challenges and Splatfests are the operator's (events.rs).

use super::events::{self, Event, Kind};
use super::{Answer, TENANT, last};
use crate::mapvalue::{Map, Value, encode_map};
use crate::pb::{self, Out, now, seconds};

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
/// Every kind of schedule names the same set.
const SET_ID: &str = "rustendo-1";
/// The season the game's table starts at; 0 is not in it.
pub const SEASON: u64 = 1;
const STAGES: u64 = 24;

/// Tower Control, Splat Zones, … (1 to 4) in an order of their own for each window: series, open, X, league.
fn ranked_rules(slot: u64) -> [u64; 4] {
    let (mut left, mut n) = (vec![1, 2, 3, 4], slot % 24);
    [6, 2, 1, 1].map(|below| {
        let rule = left.remove((n / below) as usize);
        n %= below;
        rule
    })
}

/// Ten different stages for a window, two for each mode.
fn stages(slot: u64) -> Vec<u64> {
    let mut all: Vec<u64> = (1..=STAGES).collect();
    let mut x = slot;
    for i in 0..10 {
        // splitmix64: any fixed mixing does, the stages only have to look shuffled
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        all.swap(i, i + ((z ^ (z >> 31)) % (STAGES - i as u64)) as usize);
    }
    all.truncate(10);
    all
}

/// A repeated number, packed as proto3 sends it.
fn packed(o: Out, field: u64, values: &[u64]) -> Out {
    let mut body = Vec::new();
    for v in values {
        crate::auth::put_varint(&mut body, *v);
    }
    o.bytes(field, &body)
}

/// The time a request asks about (a Timestamp), or now.
fn asked(request: &[u8], field: u64) -> u64 {
    // bounded, so an absurd time cannot overflow the sums below
    pb::first(request, field).and_then(|t| pb::uint(t, 1)).filter(|t| (DAY * 365..1 << 40).contains(t)).unwrap_or_else(now)
}

fn target(request: &[u8], field: u64) -> String {
    let t = pb::string(request, field);
    format!("tenants/{TENANT}/targets/{}", Some(last(&t)).filter(|t| !t.is_empty()).unwrap_or("default"))
}

/// {2 repeated schedule, 3 etag}
fn answer(schedules: Vec<Out>) -> Answer {
    let list = schedules.iter().fold(Out::new(), |o, s| o.msg(2, s));
    let etag = super::hex(&super::sha256(&list.0)[..8]);
    Ok(list.str(3, &etag).0)
}

fn vs(request: &[u8]) -> Answer {
    let from = asked(request, 3);
    let span = pb::first(request, 4).and_then(|d| pb::uint(d, 1)).filter(|d| *d > 0).unwrap_or(DAY).min(3 * DAY);
    let name = target(request, 1);
    let first = from / (2 * HOUR) - 1;
    let windows = first..first + (span / (2 * HOUR) + 2).clamp(5, 38);
    answer(
        windows
            .enumerate()
            .map(|(i, slot)| {
                let (r, s) = (ranked_rules(slot), stages(slot));
                let mode = |rule: u64, pair: &[u64]| packed(Out::new().varint(1, rule), 2, pair);
                Out::new()
                    .str(1, &format!("{name}/vsSchedules/{i}"))
                    .msg(2, &seconds(slot * 2 * HOUR))
                    .msg(3, &seconds((slot + 1) * 2 * HOUR))
                    .msg(4, &packed(Out::new(), 1, &s[..2]))
                    .msg(5, &mode(r[0], &s[2..4]))
                    .msg(5, &mode(r[1], &s[4..6]))
                    .msg(6, &mode(r[2], &s[6..8]))
                    .msg(7, &packed(Out::new().varint(2, r[3]), 3, &s[8..]))
                    .str(8, SET_ID)
            })
            .collect(),
    )
}

fn vs_params(request: &[u8]) -> Answer {
    let start = seconds(asked(request, 3) / (2 * HOUR) * 2 * HOUR);
    // without the second the game first posts a drawing to Nintendo's image sharing service, which Rustendo has not
    let on = ["XMatchmakeV12", "IsAbleToSendImageWithoutSns"].iter().fold(Out::new(), |o, k| o.msg(1, &Out::new().str(1, k).msg(2, &Out::new().varint(2, 1))));
    let params = Out::new().str(1, &format!("{}/vsParams/current", target(request, 1))).msg(2, &start).msg(3, &start).msg(4, &on);
    answer(vec![params.str(5, SET_ID)])
}

/// YYYYMMDDhhmmss of a time.
pub fn shift_id(time: u64) -> String {
    let (day, s) = (time / DAY, time % DAY);
    // civil from days (Howard Hinnant's algorithm), for dates after 1970
    let z = day + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}{m:02}{d:02}{:02}{:02}{:02}", yoe + era * 400 + u64::from(m <= 2), s / HOUR, s / 60 % 60, s % 60)
}

/// How long the game shows a Big Run's result after its end.
const RESULTS: u64 = 2 * HOUR;
const RANDOM: u64 = -1i64 as u64; // a random weapon

/// The shifts from `from` on without a gap, at least four not yet over: a day each, with Big Runs in place of what they
/// overlap.
fn shifts(from: u64, big_runs: &[Event]) -> Vec<(u64, u64, Option<&Event>)> {
    let runs = || big_runs.iter().filter(|r| r.end + RESULTS > from);
    let mut day = from / DAY * DAY;
    let mut all: Vec<_> = runs().filter(|r| r.start < day).map(|r| (r.start, r.end, Some(r))).collect();
    while all.iter().filter(|s| s.1 > from).count() < 4 {
        let (mut t, end) = (day, day + DAY);
        for r in runs().filter(|r| r.start < end && r.end > day) {
            if r.start > t {
                all.push((t, r.start, None));
            }
            if r.start >= day {
                all.push((r.start, r.end, Some(r)));
            }
            t = r.end;
        }
        if t < end {
            all.push((t, end, None));
        }
        day = end;
    }
    all.truncate(10); // the most the game keeps
    all
}

/// How long the game shows an Eggstra Work's result after its end, and how early it is told of one.
const CONTEST_RESULTS: u64 = 31 * DAY;

fn coop(request: &[u8], big_runs: &[Event], eggstra_works: &[Event]) -> Answer {
    let name = target(request, 1);
    let from = asked(request, 3);
    let map = |fields: Vec<(&str, Value)>| Value::Map(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
    let shift = |(i, (start, end, event)): (usize, (u64, u64, Option<&Event>))| {
        let s = Out::new().str(1, &format!("{name}/coopSchedules/{i}")).str(3, SET_ID).msg(4, &seconds(start)).msg(5, &seconds(end));
        let s = if let Some(Event { kind: Kind::BigRun { stage, boss, weapons, grizzco_weapon, gear, borders }, .. }) = event {
            let weapons: Vec<u64> = weapons.iter().map(|w| *w as u64).collect();
            let borders = map(["Gold", "Silver", "Bronze"].into_iter().zip(borders.map(Value::Int)).collect());
            let params = map(vec![("RewardBorders", borders), ("IsSpecial", Value::Bool(false))]);
            let run = packed(Out::new().varint(1, 1).varint(2, *stage).str(3, boss), 4, &weapons).varint(5, *grizzco_weapon as u64);
            let attributes: Map = [("BigRunParams".to_owned(), params)].into();
            s.msg(7, &run.str(6, &gear.0).varint(7, gear.1).msg(9, &encode_map(&attributes)))
        } else if let Some(Event { kind: Kind::EggstraWork { stage, boss, weapons, grizzco_weapon, rewards, specials, randoms, waves }, .. }) = event {
            let [weapons, rewards] = [weapons, rewards].map(|l| l.iter().map(|n| *n as u64).collect::<Vec<_>>());
            let list = |l: &[i64]| Value::List(l.iter().copied().map(Value::Int).collect());
            let params = map(vec![("SpecialAry", list(specials)), ("RandomAry", list(randoms)), ("WaveAry", list(waves))]);
            let contest = packed(Out::new().varint(1, 1).varint(2, *stage).str(3, boss), 4, &weapons).varint(5, *grizzco_weapon as u64);
            let contest = if rewards.is_empty() { contest } else { packed(contest, 7, &rewards) };
            let attributes: Map = [("ContestParams".to_owned(), params)].into();
            s.msg(8, &contest.msg(8, &encode_map(&attributes)))
        } else {
            let stage = [1, 2, 4, 6, 7, 8, 9][(start / DAY % 7) as usize];
            let normal = packed(Out::new().varint(1, stage).str(2, "SakelienGiant"), 3, &[RANDOM; 4]);
            s.msg(6, &normal.varint(4, RANDOM).str(5, "Head").varint(6, 21010))
        };
        s.str(9, &shift_id(start)).msg(10, &seconds(start))
    };
    let contests = eggstra_works.iter().filter(|e| e.start < from + CONTEST_RESULTS && e.end + CONTEST_RESULTS > from);
    // the game keeps five
    let contests = contests.rev().take(5).map(|e| (e.start, e.end, Some(e)));
    answer(shifts(from, big_runs).into_iter().chain(contests).enumerate().map(shift).collect())
}

/// {1 repeated Challenge}: the one that is on or next, and the one after it; the game keeps no more.
fn league(request: &[u8], challenges: &[Event]) -> Vec<u8> {
    let from = asked(request, 2);
    let target = target(request, 1);
    let mut all = Out::new();
    for e in challenges.iter().filter(|e| e.end > from).take(2) {
        let Kind::Challenge { event_type, rule, stages, urls, slots } = &e.kind else { continue };
        let name = format!("{target}/leagueSchedules/{}", e.id);
        let given = ["EventTypeId", "Url", "UrlForQr"].into_iter().zip([event_type, &urls[0], &urls[1]]);
        let attributes: Map = given.filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.to_owned(), Value::Str(v.clone()))).collect();
        let mut s = packed(Out::new().str(1, &name).varint(2, *rule), 3, stages).msg(4, &encode_map(&attributes)).str(5, SET_ID).msg(6, &seconds(e.start));
        for (i, (start, end)) in (1..).zip(slots) {
            s = s.msg(7, &Out::new().str(1, &format!("{name}/slots/{i}")).msg(2, &seconds(*start)).msg(3, &seconds(*end)));
        }
        all = all.msg(1, &s.msg(8, &seconds(e.start)).msg(9, &seconds(e.end)));
    }
    all.0
}

pub fn season_at(time: u64) -> (u64, u64) {
    let start = time / (90 * DAY) * 90 * DAY;
    (start, start + 90 * DAY)
}

/// One season, always the current one: its window moves so that a season never ends under a player.
fn season(request: &[u8]) -> Answer {
    let (start, end) = season_at(asked(request, 3));
    answer(vec![
        Out::new()
            .str(1, &format!("tenants/{TENANT}/seasonSchedules/0"))
            .varint(2, SEASON)
            .msg(4, &seconds(start))
            .msg(5, &seconds(end))
            .str(7, SET_ID),
    ])
}

pub fn dispatch(method: &str, request: &[u8]) -> Option<Answer> {
    match method {
        "Schedule/SelectVsSchedules" => Some(vs(request)),
        "Schedule/SelectVsParams" => Some(vs_params(request)),
        "Schedule/SelectCoopSchedules" => Some(coop(request, &events::big_runs(), &events::eggstra_works())),
        "Schedule/SelectSeasonSchedules" => Some(season(request)),
        "Schedule/SelectLeagueSchedules" => Some(Ok(league(request, &events::challenges()))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_has_four_rules_and_ten_stages() {
        let mut orders = std::collections::HashSet::new();
        for slot in 0..48 {
            let mut r = ranked_rules(slot);
            orders.insert(r);
            r.sort();
            assert_eq!(r, [1, 2, 3, 4]);
            let mut s = stages(slot);
            s.sort();
            s.dedup();
            assert!(s.len() == 10 && s.iter().all(|x| (1..=STAGES).contains(x)));
        }
        assert_eq!(orders.len(), 24);
        assert_ne!(stages(5), stages(6));
    }

    #[test]
    fn schedules_cover_the_time_asked() {
        let t = 1_766_534_400 + 100; // 24/12/2025 00:01:40
        let request = Out::new().str(1, "tenants/current/targets/vs").msg(3, &seconds(t)).0;
        let time = |m: &[u8], n| pb::uint(pb::first(m, n).unwrap(), 1).unwrap();
        let r = vs(&request).unwrap();
        let all = pb::all(&r, 2);
        assert!(all.len() >= 12 && time(all[0], 2) < t && time(all[all.len() - 1], 3) >= t + DAY);
        assert!(all.windows(2).all(|w| time(w[0], 3) == time(w[1], 2)), "no gap");
        assert_eq!(pb::string(all[0], 1), format!("tenants/{TENANT}/targets/vs/vsSchedules/0"));
        assert_eq!(pb::string(pb::all(&coop(&request, &[], &[]).unwrap(), 2)[0], 9), "20251224000000");
        assert_eq!(shift_id(20_512 * DAY + 3723), "20260228010203");
        let absurd = Out::new().msg(3, &seconds(u64::MAX)).msg(4, &seconds(u64::MAX)).0;
        assert_eq!(pb::all(&vs(&absurd).unwrap(), 2).len(), 38);
    }
    #[test]
    fn events_take_their_place_in_the_schedules() {
        let day = 20_000 * DAY;
        let kind = || Kind::BigRun { stage: 102, boss: "SakeJaw".into(), weapons: vec![-1; 4], grizzco_weapon: -1, gear: ("Head".into(), 21010), borders: [3, 2, 1] };
        let run = |start, end| Event { id: "r".into(), start, end, kind: kind() };
        let ask = |from: u64, runs: &[Event]| {
            let r = coop(&Out::new().msg(3, &seconds(from)).0, runs, &[]).unwrap();
            let time = |s: &[u8], n| (pb::uint(pb::first(s, n).unwrap(), 1).unwrap() as i64 - day as i64) / HOUR as i64;
            pb::all(&r, 2).into_iter().map(|s| (time(s, 4), time(s, 5), pb::first(s, 7).is_some())).collect::<Vec<_>>()
        };
        // from noon for a day and a half, then the days as always
        let runs = [run(day + 12 * HOUR, day + 48 * HOUR)];
        let after = [(48, 72, false), (72, 96, false)];
        assert_eq!(ask(day, &runs), [&[(0, 12, false), (12, 48, true)][..], &after].concat());
        assert_eq!(ask(day + 30 * HOUR, &runs), [&[(12, 48, true)][..], &after, &[(96, 120, false)]].concat());
        // its result stays for two hours
        assert_eq!(ask(day + 49 * HOUR, &runs)[0], (12, 48, true));
        assert_eq!(ask(day + 51 * HOUR, &runs)[0], (48, 72, false));

        // Eggstra Work comes after the shifts and stays for its result
        let list = |n: i64| vec![n; 4];
        let kind = Kind::EggstraWork { stage: 4, boss: "SakeRope".into(), weapons: list(40), grizzco_weapon: -1, rewards: vec![], specials: list(3), randoms: list(0), waves: vec![1, 2, 3, 4, 5] };
        let work = [Event { id: "e".into(), start: day, end: day + 2 * DAY, kind }];
        let ask = |from: u64| pb::all(&coop(&Out::new().msg(3, &seconds(from)).0, &[], &work).unwrap(), 2).into_iter().map(<[u8]>::to_vec).collect::<Vec<_>>();
        let all = ask(day + 20 * DAY);
        let contest = pb::first(all.last().unwrap(), 8).unwrap();
        assert_eq!((all.iter().filter(|s| pb::first(s, 8).is_some()).count(), pb::uint(contest, 2)), (1, Some(4)));
        let params = &crate::mapvalue::exact_map(pb::first(contest, 8).unwrap())["ContestParams"];
        assert!(matches!(params, Value::Map(m) if matches!(&m["WaveAry"], Value::List(l) if l.len() == 5)));
        assert!(ask(day + 40 * DAY).iter().all(|s| pb::first(s, 8).is_none()));

        let challenge = |id: &str, d: u64| {
            let slots = vec![(day + d * DAY, day + d * DAY + 2 * HOUR)];
            let kind = Kind::Challenge { event_type: "Fog".into(), rule: 1, stages: vec![1, 2], urls: Default::default(), slots };
            Event { id: id.into(), start: day + d * DAY, end: day + (d + 1) * DAY, kind }
        };
        let r = league(&Out::new().msg(2, &seconds(day + 25 * HOUR)).0, &[challenge("a", 0), challenge("b", 1), challenge("c", 2), challenge("d", 3)]);
        let names: Vec<_> = pb::all(&r, 1).into_iter().map(|s| pb::string(s, 1)).collect();
        assert_eq!(names, ["b", "c"].map(|id| format!("tenants/{TENANT}/targets/default/leagueSchedules/{id}")));
        let attributes = crate::mapvalue::map(pb::first(pb::all(&r, 1)[0], 4).unwrap());
        assert_eq!((attributes["EventTypeId"].text(), attributes.len()), ("Fog".into(), 1));
    }
}
