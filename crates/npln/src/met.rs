//! Tells the account service who plays with whom ("players you met") via `POST /internal/met`
//! and syncs live game sessions via `POST /internal/lobbies/sync` (`NEX_ACCOUNT_URL`,
//! `RUSTENDO_INTERNAL_KEY`; nothing without a key).

use super::matchmaking::{with, State};
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};
use tokio::sync::watch;

const LOBBY_SYNC_EVERY: Duration = Duration::from_secs(10);
const LOBBY_SYNC_MIN_GAP: Duration = Duration::from_secs(1);
const MAX_LOBBIES: usize = 2000;

fn title_for_tenant(tenant: &str) -> &'static str {
    match tenant {
        crate::JAMBOREE => "0100965017338000",
        super::splatoon3::TENANT => super::splatoon3::TITLE_ID,
        _ => "", // the account service knows what they are playing
    }
}

/// Session id -> its players at the last pass, already told to have met.
#[derive(Default)]
pub struct Told(HashMap<String, BTreeSet<String>>);

impl Told {
    /// The sessions someone new came into: (tenant, its players now). Only those with a stream open to the
    /// session count: the matcher makes members of players who may never connect.
    fn news(&mut self, s: &State) -> Vec<(String, Vec<String>)> {
        self.0.retain(|id, _| s.sessions.contains_key(id));
        let mut out = Vec::new();
        for gs in s.sessions.values() {
            let here: BTreeSet<String> = gs.members.iter().filter(|m| gs.watchers.iter().any(|w| w.uid == **m)).cloned().collect();
            let told = self.0.entry(gs.id.clone()).or_default();
            if here.len() > 1 && !here.is_subset(told) {
                out.push((gs.tenant.clone(), here.iter().cloned().collect()));
            }
            *told = here;
        }
        out
    }

    /// Called every matcher tick.
    pub fn pass(&mut self) {
        let news = with(|s| self.news(s));
        let Some(key) = crate::env_opt("RUSTENDO_INTERNAL_KEY") else { return };
        for (tenant, members) in news {
            let title = title_for_tenant(&tenant);
            let players: Vec<&str> = members.iter().filter_map(|m| m.strip_prefix("u-")).collect();
            let body = serde_json::json!({ "title_id": title, "players": players }).to_string();
            let (url, key) = (crate::env("NEX_ACCOUNT_URL", "http://127.0.0.1:8080"), key.clone());
            tokio::spawn(async move {
                let host = url.strip_prefix("http://").unwrap_or(&url).trim_end_matches('/');
                if let Err(e) = rustendo_common::internal::request(host, &key, "POST", "/internal/met", &body).await {
                    tracing::warn!("npln: players who met not recorded: {e:#}");
                }
            });
        }
    }
}

/// Syncs live NPLN sessions to the account service at `POST /internal/lobbies/sync`,
/// throttled to every 10 s (or when session state changes and at least 1 s elapsed).
/// Sends go through a single background task backed by a `watch` channel so requests stay
/// serialized and a slow send always picks up the newest snapshot.
#[derive(Default)]
pub struct LobbySync {
    last_sent: Option<Instant>,
    last_body: Option<String>,
    tx: Option<watch::Sender<String>>,
}

impl LobbySync {
    fn snapshot(s: &State) -> Vec<serde_json::Value> {
        let mut codes: HashMap<&str, &str> = HashMap::new();
        for (code, sid) in &s.aliases {
            codes
                .entry(sid.as_str())
                .and_modify(|cur| {
                    if code.as_str() < *cur {
                        *cur = code.as_str();
                    }
                })
                .or_insert(code.as_str());
        }
        let mut ids: Vec<&String> = s.sessions.keys().collect();
        ids.sort_by_key(|id| (s.sessions[*id].created, *id));
        let mut lobbies = Vec::new();
        for id in ids {
            let gs = &s.sessions[id];
            let members: Vec<&str> = gs.members.iter().filter_map(|m| m.strip_prefix("u-")).collect();
            if members.is_empty() {
                continue;
            }
            let joinable = match &gs.room {
                Some(room) => room.joinable(members.len(), gs.max_players),
                None => gs.open && members.len() < gs.max_players,
            };
            let mut v = serde_json::json!({
                "lobby_id": gs.id,
                "title_id": title_for_tenant(&gs.tenant),
                "host_baas": members[0],
                "members": members,
                "max_players": gs.max_players,
                "joinable": joinable,
                "created": gs.created,
            });
            if let Some(code) = codes.get(gs.id.as_str()) {
                v["code"] = serde_json::Value::String((*code).to_owned());
            }
            lobbies.push(v);
        }
        if lobbies.len() > MAX_LOBBIES {
            lobbies.drain(..lobbies.len() - MAX_LOBBIES);
        }
        lobbies
    }

    fn should_send(&mut self, body: &str, now: Instant) -> bool {
        let send = match self.last_sent {
            None => true,
            Some(last) if now.duration_since(last) >= LOBBY_SYNC_EVERY => true,
            Some(last) => self.last_body.as_deref() != Some(body) && now.duration_since(last) >= LOBBY_SYNC_MIN_GAP,
        };
        if send {
            self.last_sent = Some(now);
            self.last_body = Some(body.to_owned());
        }
        send
    }

    fn enqueue(&mut self, body: String, key: String) {
        if let Some(tx) = &self.tx
            && tx.send(body.clone()).is_ok()
        {
            return;
        }
        let (tx, mut rx) = watch::channel(body);
        rx.mark_changed();
        let url = crate::env("NEX_ACCOUNT_URL", "http://127.0.0.1:8080");
        tokio::spawn(async move {
            let host = url.strip_prefix("http://").unwrap_or(&url).trim_end_matches('/').to_owned();
            let mut failing = false;
            while rx.changed().await.is_ok() {
                let body = rx.borrow_and_update().clone();
                match rustendo_common::internal::request(&host, &key, "POST", "/internal/lobbies/sync", &body).await {
                    Ok(_) => failing = false,
                    Err(e) => {
                        if !failing {
                            tracing::warn!("npln: lobby sync failed, retrying: {e:#}");
                        }
                        failing = true;
                    }
                }
            }
        });
        self.tx = Some(tx);
    }

    /// Called every matcher tick.
    pub fn pass(&mut self) {
        let Some(key) = crate::env_opt("RUSTENDO_INTERNAL_KEY") else { return };
        let lobbies = with(|s| Self::snapshot(s));
        let body = serde_json::json!({ "source": "npln", "lobbies": lobbies }).to_string();
        if !self.should_send(&body, Instant::now()) {
            return;
        }
        self.enqueue(body, key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matchmaking::{Session, Watcher};

    #[test]
    fn each_newcomer_is_told_once_connected() {
        let (mut s, mut told) = (State::default(), Told::default());
        let mut gs = Session::new("t", "gs-1", "c", 4);
        gs.members = vec!["u-a".into(), "u-b".into(), "u-c".into()];
        s.sessions.insert("gs-1".into(), gs);
        // One pass with these players' streams open.
        let mut pass = |s: &mut State, on: &[&str]| {
            if let Some(gs) = s.sessions.get_mut("gs-1") {
                let tx = tokio::sync::mpsc::unbounded_channel().0;
                let watcher = |u: &&str| Watcher { id: 0, uid: (*u).to_owned(), tx: tx.clone(), targets: HashMap::new(), pending: HashMap::new() };
                gs.watchers = on.iter().map(watcher).collect();
            }
            told.news(s).into_iter().map(|(_, players)| players).collect::<Vec<_>>()
        };
        assert!(pass(&mut s, &["u-a"]).is_empty(), "b and c were matched but never connected");
        assert_eq!(pass(&mut s, &["u-a", "u-b"]), [["u-a", "u-b"]]);
        assert!(pass(&mut s, &["u-a", "u-b"]).is_empty());
        assert_eq!(pass(&mut s, &["u-b", "u-c"]), [["u-b", "u-c"]], "a is gone");
        assert_eq!(pass(&mut s, &["u-a", "u-c"]), [["u-a", "u-c"]], "a came back, and meets c");
        s.sessions.clear();
        pass(&mut s, &[]);
        assert!(told.0.is_empty());
    }

    #[test]
    fn lobby_sync_snapshots_and_throttles() {
        let mut s = State::default();
        let mut gs = Session::new(crate::JAMBOREE, "gs-1", "Party", 4);
        gs.members = vec!["u-host1".into(), "u-guest1".into(), "no-prefix".into()];
        s.sessions.insert("gs-1".into(), gs);
        s.aliases.insert("ZZZZZZ".into(), "gs-1".into());
        s.aliases.insert("AAAAAA".into(), "gs-1".into());
        s.aliases.insert("MMMMMM".into(), "gs-1".into());
        let mut empty = Session::new(super::super::splatoon3::TENANT, "gs-2", "Turf", 8);
        empty.members = vec![];
        s.sessions.insert("gs-2".into(), empty);

        let snap = LobbySync::snapshot(&s);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0]["lobby_id"], "gs-1");
        assert_eq!(snap[0]["title_id"], "0100965017338000");
        assert_eq!(snap[0]["host_baas"], "host1");
        assert_eq!(snap[0]["members"], serde_json::json!(["host1", "guest1"]));
        assert_eq!(snap[0]["max_players"], 4);
        assert_eq!(snap[0]["joinable"], true);
        assert_eq!(snap[0]["code"], "AAAAAA", "picks lexicographically smallest alias");

        let mut sync = LobbySync::default();
        let t0 = Instant::now();
        assert!(sync.should_send("a", t0));
        assert!(!sync.should_send("a", t0 + Duration::from_secs(5)));
        assert!(!sync.should_send("b", t0 + Duration::from_millis(500)));
        assert!(sync.should_send("b", t0 + Duration::from_secs(1)));
        assert!(sync.should_send("b", t0 + Duration::from_secs(11)));
    }

    #[test]
    fn splatoon3_joinable_uses_room_state() {
        let mut s = State::default();
        let mk = |id: &str, created: u64, members: Vec<&str>, max: usize, pool: Option<&str>, open: bool, closed: bool| {
            let mut gs = Session::new(super::super::splatoon3::TENANT, id, "private", max);
            gs.created = created;
            gs.open = true; // never updated for Splatoon 3
            gs.members = members.into_iter().map(str::to_owned).collect();
            gs.room = Some(super::super::splatoon3::rooms::test_room(pool, open, closed));
            gs
        };
        s.sessions.insert("s-open".into(), mk("s-open", 10, vec!["u-1"], 8, None, true, false));
        s.sessions.insert("s-closed".into(), mk("s-closed", 20, vec!["u-2"], 8, None, true, true));
        s.sessions.insert("s-private".into(), mk("s-private", 30, vec!["u-3"], 8, None, false, false));
        s.sessions.insert("s-pool".into(), mk("s-pool", 40, vec!["u-4"], 8, Some("turf"), true, false));
        s.sessions.insert("s-full".into(), mk("s-full", 50, vec!["u-5", "u-6"], 2, None, true, false));

        let snap = LobbySync::snapshot(&s);
        let by_id: HashMap<&str, bool> = snap
            .iter()
            .map(|v| (v["lobby_id"].as_str().unwrap(), v["joinable"].as_bool().unwrap()))
            .collect();
        assert_eq!(by_id["s-open"], true);
        assert_eq!(by_id["s-closed"], false);
        assert_eq!(by_id["s-private"], false);
        assert_eq!(by_id["s-pool"], false);
        assert_eq!(by_id["s-full"], false);
        let order: Vec<&str> = snap.iter().map(|v| v["lobby_id"].as_str().unwrap()).collect();
        assert_eq!(order, vec!["s-open", "s-closed", "s-private", "s-pool", "s-full"]);
    }

    #[test]
    fn lobby_sync_snapshot_caps_at_newest_max_lobbies() {
        let mut s = State::default();
        for i in 0..(MAX_LOBBIES + 50) {
            let id = format!("gs-{i:04}");
            let mut gs = Session::new("t-cap", &id, "room", 4);
            gs.created = i as u64;
            gs.members = vec!["u-host".into()];
            s.sessions.insert(id, gs);
        }
        let snap = LobbySync::snapshot(&s);
        assert_eq!(snap.len(), MAX_LOBBIES);
        assert_eq!(snap[0]["lobby_id"], format!("gs-{:04}", 50));
        assert_eq!(snap[MAX_LOBBIES - 1]["lobby_id"], format!("gs-{:04}", MAX_LOBBIES + 49));
    }
}
