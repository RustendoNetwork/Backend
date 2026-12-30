//! "Players you met": who was in an online session with whom, told by the game servers.
//!
//! | Route | Who | Answer |
//! |---|---|---|
//! | `POST /internal/met` `{title_id, players: [pid or "baas id"]}` | game servers | 204; each of them met all the others |
//! | `GET /api/recent-players` | website, or an app with friends | `{players: [{pid, baas_id, npln_account_id, username, avatar, badge, title_id, met}]}`, latest first |
//!
//! No friend codes: a player met is asked by pid (`Data::knows`), and such a request shows neither side's code.

use super::*;

/// Players kept per account, the latest.
const MET_KEPT: usize = 100;
/// A pair seen again this soon is not written again.
const MET_REFRESH: u64 = 600;

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Met {
    pub(super) pid: u64,
    /// The game's 16-hex title id, "" when unknown.
    title_id: String,
    at: u64,
}

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new().route("/api/recent-players", get(recent_players))
}

pub(super) fn internal_routes() -> Router<Arc<App>> {
    Router::new().route("/met", post(internal_met))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Player {
    Pid(u64),
    Baas(String),
}

#[derive(Deserialize)]
struct MetReq {
    title_id: String,
    players: Vec<Player>,
}

impl Data {
    pub(super) fn has_met(&self, me: u64, other: u64) -> bool {
        self.met.get(&me).is_some_and(|l| l.iter().any(|m| m.pid == other))
    }

    fn meet(&mut self, pids: &BTreeSet<u64>, title: &str, at: u64) {
        for &me in pids {
            let list = self.met.entry(me).or_default();
            list.retain(|m| !pids.contains(&m.pid));
            list.splice(0..0, pids.iter().filter(|&&p| p != me).map(|&pid| Met { pid, title_id: title.to_owned(), at }));
            list.truncate(MET_KEPT);
        }
    }
}

async fn internal_met(State(app): S, Json(r): Json<MetReq>) -> ApiResult<StatusCode> {
    if !r.title_id.is_empty() && (r.title_id.len() != 16 || !r.title_id.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(err(StatusCode::BAD_REQUEST, "bad title_id"));
    }
    // Those without an account (test players of a game server) are left out.
    let pids: BTreeSet<u64> = app.db.read(|d| {
        let pid = |p: &Player| match p {
            Player::Pid(p) => d.accounts.contains_key(p).then_some(*p),
            Player::Baas(id) => d.accounts.values().find(|a| a.baas_id.eq_ignore_ascii_case(id)).map(|a| a.pid),
        };
        r.players.iter().filter_map(pid).collect()
    });
    let t = now();
    let fresh = |d: &Data, me: u64, other: u64| d.met.get(&me).is_some_and(|l| l.iter().any(|m| m.pid == other && m.at + MET_REFRESH > t));
    if pids.len() < 2 || app.db.read(|d| pids.iter().all(|&a| pids.iter().all(|&b| a == b || fresh(d, a, b)))) {
        return Ok(StatusCode::NO_CONTENT);
    }
    // A server that does not know its game's title: what one of them is playing.
    let title = Some(r.title_id).filter(|t| !t.is_empty()).or_else(|| pids.iter().find_map(|&p| console_presence::title(&app, p))).unwrap_or_default().to_ascii_uppercase();
    app.db.write(|d| d.meet(&pids, &title, t))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Not friends, nor anyone blocked by either side.
async fn recent_players(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = current_for(&app, &headers, "friends")?;
    let players: Vec<Value> = app.db.read(|d| {
        let shown = |p: u64| !d.friends.contains(&pair(me, p)) && !d.blocks.contains(&(me, p)) && !d.blocks.contains(&(p, me));
        d.met
            .get(&me)
            .into_iter()
            .flatten()
            .filter(|m| shown(m.pid))
            .filter_map(|m| Some((m, d.accounts.get(&m.pid)?)))
            .map(|(m, a)| {
                json!({ "pid": a.pid, "baas_id": a.baas_id, "npln_account_id": a.baas_id, "username": a.username, "avatar": a.avatar, "badge": manage::is_admin(&app, a).then_some("admin"), "role": roles::shown(&app, a),
                        "title_id": m.title_id, "met": m.at })
            })
            .collect()
    });
    Ok(Json(json!({ "players": players })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_latest_met_come_first_and_the_oldest_go() {
        let mut d = Data::default();
        for i in 0..MET_KEPT as u64 + 5 {
            d.meet(&[1, 100 + i].into(), "T", i);
        }
        d.meet(&[1, 150].into(), "U", 1000);
        let l = &d.met[&1];
        assert_eq!((l.len(), l[0].pid, l[0].title_id.as_str()), (MET_KEPT, 150, "U"));
        assert!(!d.has_met(1, 100) && d.has_met(1, 104 + 1) && d.has_met(150, 1) && !d.has_met(1, 1));
    }
}
