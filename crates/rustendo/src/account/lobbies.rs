//! Live lobby snapshots pushed by game servers (`nex-secure` and `npln`).
//!
//! | Route | Who | Answer |
//! |---|---|---|
//! | `POST /internal/lobbies/sync` `{source, lobbies: [...]}` | game servers | 204; replaces the source's snapshot atomically |
//!
//! Each source expires after [`LOBBY_TTL`] seconds without a refresh so a crashed game server
//! drops out of `/api/my-lobby` and `/api/status/live` automatically.

use super::*;

/// Seconds a source's lobby snapshot stays live without a new sync.
pub(super) const LOBBY_TTL: u64 = 90;
const MAX_SOURCES: usize = 256;
const MAX_SOURCE_LEN: usize = 64;
const MAX_LOBBIES_PER_SOURCE: usize = 2000;
const MAX_LOBBY_ID_LEN: usize = 128;
const MAX_MEMBERS_PER_LOBBY: usize = 128;
const MAX_CODE_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Lobby {
    pub(super) lobby_id: String,
    /// Uppercase 16-hex title id, or "" when unknown.
    pub(super) title_id: String,
    pub(super) host_pid: Option<u64>,
    pub(super) members: Vec<u64>,
    pub(super) max_players: u32,
    pub(super) joinable: bool,
    pub(super) code: Option<String>,
    /// Creation timestamp supplied by the game server, used to break ties in favor of the newest lobby.
    pub(super) created: u64,
}

struct SourceSnapshot {
    updated_at: u64,
    lobbies: Vec<Lobby>,
}

#[derive(Default)]
pub(super) struct Lobbies {
    sources: HashMap<String, SourceSnapshot>,
}

impl Lobbies {
    /// Drops sources whose snapshot is older than [`LOBBY_TTL`].
    pub(super) fn prune(&mut self, now: u64) {
        self.sources.retain(|_, snap| snap.updated_at.saturating_add(LOBBY_TTL) > now);
    }

    /// Replaces `source`'s snapshot atomically. Returns false if adding it would exceed [`MAX_SOURCES`].
    pub(super) fn replace(&mut self, source: String, lobbies: Vec<Lobby>, at: u64) -> bool {
        self.prune(at);
        if !self.sources.contains_key(&source) && self.sources.len() >= MAX_SOURCES {
            return false;
        }
        self.sources.insert(source, SourceSnapshot { updated_at: at, lobbies });
        true
    }

    /// The newest live lobby containing `pid`, if any.
    pub(super) fn for_player(&self, pid: u64, now: u64) -> Option<Lobby> {
        let mut best_key = None;
        let mut best = None;
        for snap in self.sources.values() {
            if snap.updated_at.saturating_add(LOBBY_TTL) <= now {
                continue;
            }
            for (idx, lobby) in snap.lobbies.iter().enumerate() {
                if lobby.members.contains(&pid) {
                    let key = (snap.updated_at, lobby.created, idx, lobby.lobby_id.as_str());
                    if best_key.is_none_or(|prev| key > prev) {
                        best_key = Some(key);
                        best = Some(lobby);
                    }
                }
            }
        }
        best.cloned()
    }

    /// Per-title `(unique player pids, lobby count)` across all live sources with a non-empty title id.
    #[allow(dead_code)] // the public build has no live status page
    pub(super) fn counts_by_title(&self, now: u64) -> HashMap<String, (BTreeSet<u64>, u64)> {
        let mut out: HashMap<String, (BTreeSet<u64>, u64)> = HashMap::new();
        for snap in self.sources.values() {
            if snap.updated_at.saturating_add(LOBBY_TTL) <= now {
                continue;
            }
            for lobby in &snap.lobbies {
                if lobby.title_id.is_empty() {
                    continue;
                }
                let entry = out.entry(lobby.title_id.clone()).or_default();
                entry.0.extend(lobby.members.iter().copied());
                entry.1 += 1;
            }
        }
        out
    }
}

pub(super) fn internal_routes() -> Router<Arc<App>> {
    Router::new().route("/lobbies/sync", post(internal_sync))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MemberRef {
    Pid(u64),
    Baas(String),
}

#[derive(Deserialize)]
struct SyncLobby {
    lobby_id: String,
    #[serde(default)]
    title_id: String,
    #[serde(default)]
    host_pid: Option<u64>,
    #[serde(default)]
    host_baas: Option<String>,
    #[serde(default)]
    members: Vec<MemberRef>,
    #[serde(default)]
    max_players: u32,
    #[serde(default)]
    joinable: bool,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    created: u64,
}

#[derive(Deserialize)]
struct SyncReq {
    source: String,
    #[serde(default)]
    lobbies: Vec<SyncLobby>,
}

fn valid_source(s: &str) -> bool {
    (1..=MAX_SOURCE_LEN).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
}

fn valid_title_id(s: &str) -> bool {
    s.is_empty() || (s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn valid_lobby_id(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= MAX_LOBBY_ID_LEN && !s.chars().any(char::is_control)
}

fn valid_code(s: &str) -> bool {
    s.chars().count() <= MAX_CODE_LEN && !s.chars().any(char::is_control)
}

async fn internal_sync(State(app): S, Json(req): Json<SyncReq>) -> ApiResult<StatusCode> {
    if !valid_source(&req.source) {
        return Err(err(StatusCode::BAD_REQUEST, "bad source"));
    }

    let needs_baas = req.lobbies.iter().any(|l| {
        l.host_baas.is_some() || l.members.iter().any(|m| matches!(m, MemberRef::Baas(_)))
    });

    // Resolve all account references before acquiring `app.lobbies` so locks are never nested.
    let mut resolved: Vec<Lobby> = app.db.read(|d| {
        let by_baas: HashMap<String, u64> = if needs_baas {
            d.accounts.values().map(|a| (a.baas_id.to_ascii_lowercase(), a.pid)).collect()
        } else {
            HashMap::new()
        };
        let mut seen_lobbies = std::collections::HashSet::new();
        req.lobbies
            .into_iter()
            .filter_map(|l| {
                // Drop individual malformed lobbies instead of rejecting the entire game's snapshot.
                if !valid_lobby_id(&l.lobby_id) || !valid_title_id(&l.title_id) {
                    return None;
                }
                if !seen_lobbies.insert(l.lobby_id.clone()) {
                    return None;
                }
                let mut seen = BTreeSet::new();
                let mut members = Vec::with_capacity(l.members.len().min(MAX_MEMBERS_PER_LOBBY));
                for m in l.members {
                    let pid = match m {
                        MemberRef::Pid(p) => d.accounts.contains_key(&p).then_some(p),
                        MemberRef::Baas(id) => by_baas.get(&id.to_ascii_lowercase()).copied(),
                    };
                    if let Some(pid) = pid.filter(|p| seen.insert(*p)) {
                        members.push(pid);
                        if members.len() >= MAX_MEMBERS_PER_LOBBY {
                            break;
                        }
                    }
                }
                if members.is_empty() {
                    return None;
                }
                let host_pid = if l.host_pid.is_none() && l.host_baas.is_none() {
                    members.first().copied()
                } else {
                    l.host_pid
                        .filter(|p| d.accounts.contains_key(p))
                        .or_else(|| l.host_baas.as_deref().and_then(|id| by_baas.get(&id.to_ascii_lowercase()).copied()))
                };
                // Drop an invalid player-chosen codeword while keeping the lobby itself.
                let code = l.code.filter(|c| !c.trim().is_empty() && valid_code(c));
                Some(Lobby {
                    lobby_id: l.lobby_id,
                    title_id: l.title_id.to_ascii_uppercase(),
                    host_pid,
                    members,
                    max_players: l.max_players,
                    joinable: l.joinable,
                    code,
                    created: l.created,
                })
            })
            .collect()
    });

    // Keep the newest lobbies if a source exceeds the cap rather than wiping the whole snapshot.
    if resolved.len() > MAX_LOBBIES_PER_SOURCE {
        let drop = resolved.len() - MAX_LOBBIES_PER_SOURCE;
        resolved.drain(..drop);
    }

    // Fill missing title IDs for generic NPLN games from their members' live presence (no nested locks).
    if resolved.iter().any(|l| l.title_id.is_empty()) {
        let t = now();
        let online: HashMap<u64, String> = app
            .online
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, e)| !e.title.is_empty() && e.until > t)
            .map(|(&pid, e)| (pid, e.title.to_ascii_uppercase()))
            .collect();
        let presence: HashMap<u64, String> = app
            .presence
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, title)| !title.is_empty())
            .map(|(&pid, title)| (pid, title.to_ascii_uppercase()))
            .collect();
        for lobby in &mut resolved {
            if !lobby.title_id.is_empty() {
                continue;
            }
            if let Some(title) = lobby.members.iter().find_map(|&pid| {
                let valid = |t: &String| !t.is_empty() && valid_title_id(t);
                presence
                    .get(&pid)
                    .filter(|t| valid(t))
                    .cloned()
                    .or_else(|| online.get(&pid).filter(|t| valid(t)).cloned())
                    .or_else(|| console_presence::title(&app, pid).filter(valid))
            }) {
                lobby.title_id = title.to_ascii_uppercase();
            }
        }
    }

    let ok = app.lobbies.lock().unwrap_or_else(|e| e.into_inner()).replace(req.source, resolved, now());
    if !ok {
        return Err(err(StatusCode::CONFLICT, "too many lobby sources"));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lobby(id: &str, title: &str, members: Vec<u64>) -> Lobby {
        Lobby {
            lobby_id: id.into(),
            title_id: title.into(),
            host_pid: members.first().copied(),
            members,
            max_players: 8,
            joinable: true,
            code: None,
            created: 0,
        }
    }

    #[test]
    fn for_player_prefers_newest_lobby_on_ties() {
        let mut s = Lobbies::default();
        let mut old = lobby("gs-0001", "0100152000022000", vec![10]);
        old.created = 100;
        let mut newer = lobby("gs-0002", "0100152000022000", vec![10]);
        newer.created = 100;
        assert!(s.replace("npln".into(), vec![old, newer], 200));
        assert_eq!(s.for_player(10, 200).unwrap().lobby_id, "gs-0002");

        let mut high_created = lobby("gs-0001", "0100152000022000", vec![10]);
        high_created.created = 500;
        let mut low_created = lobby("gs-0009", "0100152000022000", vec![10]);
        low_created.created = 200;
        assert!(s.replace("npln".into(), vec![high_created, low_created], 201));
        assert_eq!(s.for_player(10, 201).unwrap().lobby_id, "gs-0001");
    }

    #[test]
    fn ttl_expiry_and_source_replacement() {
        let mut s = Lobbies::default();
        assert!(s.replace("nex:acnh".into(), vec![lobby("1", "01006F8002326000", vec![10, 11])], 100));
        assert_eq!(s.for_player(10, 100).unwrap().lobby_id, "1");
        assert_eq!(s.for_player(10, 100 + LOBBY_TTL - 1).unwrap().lobby_id, "1");
        assert!(s.for_player(10, 100 + LOBBY_TTL).is_none());
        assert!(s.counts_by_title(100 + LOBBY_TTL).is_empty());

        // Refreshing a source with a new list drops ended lobbies and prunes expired sources.
        assert!(s.replace("nex:mk8dx".into(), vec![lobby("2", "0100152000022000", vec![20])], 100 + LOBBY_TTL));
        assert!(s.sources.contains_key("nex:mk8dx"));
        assert!(!s.sources.contains_key("nex:acnh"));
        assert!(s.replace("nex:mk8dx".into(), vec![], 101 + LOBBY_TTL));
        assert!(s.for_player(20, 101 + LOBBY_TTL).is_none());
    }
}
