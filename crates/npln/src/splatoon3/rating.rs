//! Skill ratings, worked out here from verdicts the players agreed on (rooms.rs): Glicko-2, whose three values
//! (rate, deviation, volatility) are what the game's own records hold (records.rs). A player counts against the
//! average of the other team.
//!
//! The rank letter and its points stay the game's to write: how Nintendo counts them is not known.
//! shortcut: ratings are kept but not used to match players; do so once enough of them search at a time.

use super::{boards, events, store};
use crate::mapvalue::{Map, Value};
use std::f64::consts::PI;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// A decided match between two teams.
pub struct Match {
    pub teams: [Vec<String>; 2],
    /// Which of them won.
    pub winner: usize,
    /// The rule, by its suffix in the records: tw, ar, lf, gl or cl.
    pub rule: &'static str,
    /// An X Battle, which has ratings of its own.
    pub x: bool,
    /// When a Challenge's match began, in seconds: it counts for that Challenge's board and nothing else.
    pub challenge: Option<u64>,
}

/// Matches still to rate: a verdict must not wait for the disk.
static DECIDED: Mutex<Vec<Match>> = Mutex::new(Vec::new());

pub fn add(m: Match) {
    DECIDED.lock().unwrap_or_else(|e| e.into_inner()).push(m);
}

#[derive(Clone, Copy, Debug)]
pub struct Rating {
    pub rate: f64,
    pub rd: f64,
    pub vol: f64,
}

const START: Rating = Rating { rate: 1500.0, rd: 350.0, vol: 0.06 };
const SCALE: f64 = 173.7178;
/// How much volatility may change (the paper's tau).
const TAU: f64 = 0.5;

/// One game's Glicko-2 step (glicko.net/glicko/glicko2.pdf, steps 2 to 8).
fn step(me: Rating, other: Rating, won: bool) -> Rating {
    let (mu, phi) = (me.rate / SCALE, me.rd / SCALE);
    let (mu2, phi2) = (other.rate / SCALE, other.rd / SCALE);
    let g = 1.0 / (1.0 + 3.0 * phi2 * phi2 / (PI * PI)).sqrt();
    let e = 1.0 / (1.0 + (-g * (mu - mu2)).exp());
    let v = 1.0 / (g * g * e * (1.0 - e));
    let gain = g * (f64::from(u8::from(won)) - e);
    let delta = v * gain;
    let a = (me.vol * me.vol).ln();
    let f = |x: f64| {
        let ex = x.exp();
        let d = phi * phi + v + ex;
        ex * (delta * delta - d) / (2.0 * d * d) - (x - a) / (TAU * TAU)
    };
    let mut low = a;
    let mut high = if delta * delta > phi * phi + v {
        (delta * delta - phi * phi - v).ln()
    } else {
        (1..).map(|k| a - f64::from(k) * TAU).find(|x| f(*x) >= 0.0).unwrap_or(a)
    };
    let (mut fl, mut fh) = (f(low), f(high));
    for _ in 0..100 {
        if (high - low).abs() <= 1e-6 {
            break;
        }
        let c = low + (low - high) * fl / (fh - fl);
        let fc = f(c);
        if fc * fh <= 0.0 {
            (low, fl) = (high, fh);
        } else {
            fl /= 2.0;
        }
        (high, fh) = (c, fc);
    }
    let vol = (low / 2.0).exp();
    let phi = 1.0 / (1.0 / (phi * phi + vol * vol) + 1.0 / v).sqrt();
    Rating { rate: SCALE * (mu + phi * phi * gain), rd: (SCALE * phi).min(START.rd), vol }
}

fn path(uid: &str) -> String {
    format!("services/GameRecord/users/{uid}/VsUserAttribute/Data")
}

fn keys(prefix: &str, rule: &str) -> [String; 3] {
    ["rate", "rd", "vol"].map(|k| format!("{prefix}{k}_{rule}"))
}

fn read(record: &Map, keys: &[String; 3]) -> Option<Rating> {
    let [rate, rd, vol] = [0, 1, 2].map(|i| match record.get(&keys[i]) {
        Some(Value::Fixed64(f)) => Some(f64::from_bits(*f)).filter(|f| f.is_finite()),
        _ => None,
    });
    Some(Rating { rate: rate?, rd: rd?.clamp(30.0, START.rd), vol: vol?.clamp(0.01, 0.2) })
}

/// Rates every match decided since the last call.
pub fn settle() {
    let decided = std::mem::take(&mut *DECIDED.lock().unwrap_or_else(|e| e.into_inner()));
    for m in decided {
        let challenge = m.challenge.map(|began| events::at(events::challenges(), began));
        if let Some(None) = challenge {
            tracing::warn!("npln splatoon3: a Challenge match while none is on; not rated");
            continue;
        }
        let challenge = challenge.flatten().map(|e| e.id);
        let keys = keys(if m.x { "x_mmr_" } else { "mmr_" }, m.rule);
        let start = Rating { rate: if m.x { 2000.0 } else { START.rate }, ..START };
        // None: this player's record has no rating for the rule yet; the game asks for one before it needs it
        let teams = m.teams.each_ref().map(|t| {
            let known = |uid: &str| match &challenge {
                Some(c) => Some(boards::rating(c, uid).unwrap_or(start)),
                None => store::read(uid, &path(uid)).and_then(|d| read(&d.fields, &keys)),
            };
            t.iter().map(|uid| (uid, known(uid))).collect::<Vec<_>>()
        });
        let average = teams.each_ref().map(|t| {
            let n = t.len().max(1) as f64;
            let sum = |f: fn(Rating) -> f64| t.iter().map(|(_, r)| f(r.unwrap_or(start))).sum::<f64>();
            Rating { rate: sum(|r| r.rate) / n, rd: (sum(|r| r.rd * r.rd) / n).sqrt(), vol: START.vol }
        });
        if let Some(c) = challenge {
            let new = |i: usize| teams[i].iter().map(move |(uid, old)| ((*uid).clone(), step(old.unwrap_or(start), average[1 - i], i == m.winner)));
            boards::set_ratings(&c, &new(0).chain(new(1)).collect::<Vec<_>>());
            continue;
        }
        for (i, team) in teams.iter().enumerate() {
            for (uid, old) in team {
                let Some(old) = old else { continue };
                let new = step(*old, average[1 - i], i == m.winner);
                let values = [new.rate, new.rd, new.vol].map(|v| Value::Fixed64(v.to_bits()));
                let mut changed: Map = keys.iter().cloned().zip(values.clone()).collect();
                if m.x {
                    // the number a player sees
                    changed.extend(["x_power_", "x_power_rd_", "x_power_vol_"].iter().map(|k| format!("{k}{}", m.rule)).zip(values));
                }
                let names: Vec<String> = changed.keys().cloned().collect();
                RATES.store(true, Ordering::Relaxed);
                match store::prepare(uid, &path(uid), changed, Some(&names)) {
                    Ok(_) => tracing::info!("npln splatoon3: {uid} {} {:.0} -> {:.0}", keys[0], old.rate, new.rate),
                    Err(e) => tracing::warn!("npln splatoon3: rating of {uid} not saved: {e:?}"),
                }
            }
        }
    }
}

/// The rule a `game_rule` means, by its suffix in the records: a schedule's number, or the game's own name for it.
pub fn rule(game_rule: &str) -> Option<&'static str> {
    let named = game_rule.to_lowercase();
    let named = named.rsplit('_').next().unwrap_or_default().to_owned(); // `Vss_Pnt`
    match named.as_str() {
        "0" | "pnt" => Some("tw"),
        "1" => Some("ar"),
        "2" => Some("lf"),
        "3" => Some("gl"),
        "4" => Some("cl"),
        _ => ["tw", "ar", "lf", "gl", "cl"].into_iter().find(|r| named.len() <= 4 && named.ends_with(r)),
    }
}

/// Which of the two named teams a `team_result` says won.
/// In Nintendo's verdicts it is {winner: 1, 2 or 3} (measured by the Nextendo project). The other forms are those
/// OpenPak's npln server (events_tally.go, AGPL-3.0) reads: a team's name, {winner: name}, or a score or {win, score}
/// for each team.
pub fn winner(result: &Value, names: [&str; 2]) -> Option<usize> {
    fn score(v: &Value) -> Option<f64> {
        match v {
            Value::Fixed64(b) => Some(f64::from_bits(*b)),
            Value::Bool(b) => Some(f64::from(u8::from(*b))),
            Value::Map(m) => score(m.get("win").or(m.get("score"))?),
            v => v.int().map(|i| i as f64),
        }
    }
    match result {
        Value::Str(s) => names.iter().position(|n| n == s),
        Value::Map(m) => match m.get("winner") {
            Some(w) => {
                let name = w.int().map_or_else(|| w.text(), |slot| format!("team{slot}"));
                names.iter().position(|n| *n == name)
            }
            None => match (score(m.get(names[0])?)?, score(m.get(names[1])?)?) {
                (a, b) if a > b => Some(0),
                (a, b) if a < b => Some(1),
                _ => None,
            },
        },
        _ => None,
    }
}

/// Set once a match has been rated. Until then a game's own writes to its rating count: should its reports turn out
/// not to be readable here, ratings must not stand still.
static RATES: AtomicBool = AtomicBool::new(false);

/// Puts back what a game's write changed of the ratings kept here.
pub fn keep(path: &str, old: Option<&Map>, new: &mut Map) {
    if RATES.load(Ordering::Relaxed) && path.ends_with("/VsUserAttribute/Data") {
        new.retain(|k, _| !owns(k));
        new.extend(old.into_iter().flatten().filter(|(k, _)| owns(k)).map(|(k, v)| (k.clone(), v.clone())));
    }
}

fn owns(key: &str) -> bool {
    ["mmr_rate_", "mmr_rd_", "mmr_vol_", "x_mmr_", "x_power_rd_", "x_power_vol_"].iter().any(|p| key.starts_with(p))
        || ["x_power_ar", "x_power_lf", "x_power_gl", "x_power_cl"].contains(&key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winners_are_read_and_unknown_forms_are_not_guessed() {
        let map = |a: Value, b: Value| Value::Map([("team1".to_owned(), a), ("team2".to_owned(), b)].into());
        let won = |r: &Value| winner(r, ["team1", "team2"]);
        assert_eq!(won(&Value::Str("team2".into())), Some(1));
        let named = |w| won(&Value::Map([("winner".to_owned(), w)].into()));
        assert_eq!([Value::Str("team1".into()), Value::Int(2), Value::Int(0)].map(named), [Some(0), Some(1), None]);
        assert_eq!(won(&map(Value::Int(40), Value::Int(100))), Some(1));
        assert_eq!(won(&map(Value::Map([("win".to_owned(), Value::Bool(true))].into()), Value::Map([("win".to_owned(), Value::Bool(false))].into()))), Some(0));
        for unknown in [Value::Str("win".into()), Value::Int(1), map(Value::Int(5), Value::Int(5)), map(Value::Null, Value::Int(5))] {
            assert_eq!(won(&unknown), None);
        }
        assert_eq!(["1", "Vcl", "Vss_Pnt", "9", "", "regular"].map(rule), [Some("ar"), Some("cl"), Some("tw"), None, None, None]);
    }

    #[test]
    fn a_match_is_rated_and_its_ratings_cannot_be_written() {
        let _g = crate::ugc::test_lock();
        let teams = [vec!["u-rate-a".to_owned()], vec!["u-rate-b".to_owned()]];
        for uid in teams.iter().flatten() {
            let start = keys("mmr_", "ar").into_iter().zip([1500.0f64, 350.0, 0.06].map(|v| Value::Fixed64(v.to_bits()))).collect();
            store::prepare(uid, &path(uid), start, None).unwrap();
        }
        let rate = |uid: &str| read(&store::read(uid, &path(uid)).unwrap().fields, &keys("mmr_", "ar")).unwrap().rate;
        add(Match { teams, winner: 1, rule: "ar", x: false, challenge: None });
        settle();
        settle();
        assert!((rate("u-rate-a") - 1337.7).abs() < 0.5 && (rate("u-rate-b") - 1662.3).abs() < 0.5);
        let old = store::read("u-rate-a", &path("u-rate-a")).unwrap().fields;
        let mut new: Map = [("mmr_rate_ar".to_owned(), Value::Int(9999)), ("udemae".to_owned(), Value::Int(3))].into();
        keep(&path("u-rate-a"), Some(&old), &mut new);
        assert_eq!((&new["mmr_rate_ar"], &new["udemae"]), (&old["mmr_rate_ar"], &Value::Int(3)));
    }

    #[test]
    fn a_win_moves_ratings_apart() {
        let (w, l) = (step(START, START, true), step(START, START, false));
        assert!((w.rate - 1662.3).abs() < 0.5 && (l.rate - 1337.7).abs() < 0.5, "{w:?} {l:?}"); // Glicko-2's first game
        assert!(w.rd < 300.0 && (w.vol - 0.06).abs() < 1e-4);
        let sure = Rating { rd: 50.0, ..START };
        assert!(step(sure, sure, true).rate < 1510.0, "a known player moves little");
        let favourite = Rating { rate: 2500.0, rd: 50.0, vol: 0.06 };
        assert!(step(sure, favourite, false).rate > 1499.0, "losing to a far better team costs next to nothing");
    }
}
