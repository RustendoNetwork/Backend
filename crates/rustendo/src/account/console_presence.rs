//! What a console's friend list shows about a friend: offline, online, or in which game.
//!
//! A console never says it over REST. It sends a `DAPresence` frame for each signed-in user up its
//! Penne frontline (penne.rs), and learns about its friends from the `presence` object of the friend
//! list (baas_friends.rs) and from `presence_updated` messages on the frontline. Emulators may
//! `PATCH /1.0.0/users/{id}/device_accounts/{device}` instead.
//!
//! Each device holds a claim that lapses unless renewed. [`current`] reduces a player's claims, and
//! what game servers (`App::presence`) and launchers (`App::online`) report, to one [`Claim`];
//! [`refresh`] tells their friends' consoles when it changed.
//!
//! The model (leases, INACTIVE reads as offline, sleep hides, the required event fields and the
//! strictly increasing `createdAt`) follows OpenPak's nx-baas `internal/presence` and nx-penne
//! `penne_presence.go` (Copyright the OpenPak contributors, AGPL-3.0-only); see the README's Credits.
//! Not yet checked against a console on Rustendo.
//!
//! shortcut: all in memory. After a restart consoles report again within a minute, but a friend who
//! left while the service was down stays as it was on a console until its next list refresh.

use super::*;

/// How long a claim lives without a renewal. A live frontline renews every few seconds.
const LEASE: u64 = 120;
/// How long a claim outlives its frontline, so a reconnect does not blink the player offline.
const LINGER: u64 = 60;
pub(super) const SWEEP: std::time::Duration = std::time::Duration::from_secs(15);
/// Devices one player can claim presence from at a time.
const DEVICES: usize = 16;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Debug)]
pub(super) enum State {
    #[default]
    Offline,
    /// Signed in with no game running (HOME Menu). Friends see it as offline.
    Inactive,
    /// In a game.
    Online,
    /// In a game with an online session open, which a friend's game may read as joinable.
    Playing,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Offline => "OFFLINE",
            State::Inactive => "INACTIVE",
            State::Online => "ONLINE",
            State::Playing => "PLAYING",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [State::Offline, State::Inactive, State::Online, State::Playing].into_iter().find(|x| x.name() == s)
    }
}

#[derive(Clone, Default, PartialEq, Debug)]
pub(super) struct Claim {
    pub(super) state: State,
    /// 16 hex digits, or empty for no game.
    app_id: String,
    group_id: String,
    /// The game's own JSON for its friends, as a string; empty for none.
    app_field: String,
    acd_index: Option<i64>,
}

impl Claim {
    fn new(state: State, app_id: &str, group_id: &str, app_field: &str, acd_index: Option<i64>) -> Self {
        // A console at HOME still names the suspended game: that is not playing it.
        if state < State::Online {
            return Claim { state, ..Default::default() };
        }
        // An all-zero id is how the console writes "no game".
        let id = |s: &str| (s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0')).then(|| s.to_ascii_lowercase());
        let app_id = id(app_id).unwrap_or_default();
        Claim {
            state,
            group_id: id(group_id).unwrap_or_else(|| app_id.clone()),
            // An event over 4095 bytes is refused whole, so an oversized field is dropped instead.
            app_field: if app_field == "{}" || app_field.len() > 1024 { String::new() } else { app_field.into() },
            acd_index: acd_index.filter(|_| !app_id.is_empty()),
            app_id,
        }
    }

    /// The claim in a DAPresence frame: its state byte and its extras document,
    /// `{"friends": {"appField", "appInfo:appId", "appInfo:presenceGroupId", "appInfo:acdIndex"}}`.
    pub(super) fn from_frame(state: u8, extras: &str) -> Self {
        let state = match state {
            0 => State::Offline,
            2 => State::Online,
            3 => State::Playing,
            _ => State::Inactive,
        };
        let v: Value = serde_json::from_str(extras).unwrap_or_default();
        let f = &v["friends"];
        let s = |k: &str| f[k].as_str().unwrap_or("");
        Claim::new(state, s("appInfo:appId"), s("appInfo:presenceGroupId"), s("appField"), f["appInfo:acdIndex"].as_i64())
    }

    /// The claim in a JSON patch of a device account; `None` when it sets no known state.
    pub(super) fn from_patch(ops: &[Value]) -> Option<Self> {
        let at = |path: &str| ops.iter().find(|o| o["path"] == path).map_or(&Value::Null, |o| &o["value"]);
        let s = |k: &str| at(&format!("/presence/extras/friends/{k}")).as_str().unwrap_or("");
        let state = State::parse(at("/presence/state").as_str()?)?;
        Some(Claim::new(state, s("appInfo:appId"), s("appInfo:presenceGroupId"), s("appField"), at("/presence/extras/friends/appInfo:acdIndex").as_i64()))
    }

    /// The `friends` extras of a presence event. The console drops the whole event unless every one
    /// of these but the index is there: "no game" is the zero id and `"{}"`, never a missing key.
    fn extras(&self) -> Value {
        let or = |s: &str, none: &str| if s.is_empty() { none.to_string() } else { s.to_string() };
        let mut v = json!({
            "appField": or(&self.app_field, "{}"),
            "appInfo:appId": or(&self.app_id, "0000000000000000"),
            "appInfo:presenceGroupId": or(&self.group_id, "0000000000000000"),
        });
        if let Some(i) = self.acd_index {
            v["appInfo:acdIndex"] = json!(i);
        }
        v
    }
}

/// What friends were last told about a player.
#[derive(Clone, Default)]
struct Shown {
    claim: Claim,
    /// When it changed, strictly increasing per player: a console ignores an event no newer than
    /// what it holds, so two changes in one second need two times.
    updated_at: u64,
    /// When they last left a game; 0 when not seen since the service started.
    logout_at: u64,
}

#[derive(Default)]
pub(super) struct Consoles {
    /// pid -> device account -> (claim, until when it stands).
    claims: HashMap<u64, HashMap<String, (Claim, u64)>>,
    shown: HashMap<u64, Shown>,
}

impl Consoles {
    /// Players a device says are signed in at time `t`, at HOME or in a game.
    fn signed_in(&self, t: u64) -> impl Iterator<Item = u64> + '_ {
        self.claims.iter().filter(move |(_, devices)| devices.values().any(|(claim, until)| claim.state != State::Offline && *until > t)).map(|(p, _)| *p)
    }
}

fn consoles(app: &App) -> std::sync::MutexGuard<'_, Consoles> {
    app.consoles.lock().unwrap_or_else(|e| e.into_inner())
}

/// Records or renews what a device says about a player.
pub(super) fn publish(app: &App, pid: u64, device: &str, claim: Claim) {
    let t = now();
    {
        let mut c = consoles(app);
        let devices = c.claims.entry(pid).or_default();
        devices.retain(|_, (_, until)| *until > t);
        if devices.len() < DEVICES || devices.contains_key(device) {
            devices.insert(device.to_string(), (claim, t + LEASE));
        }
    }
    refresh(app, pid);
}

/// A device stops speaking for a player: at once, or after [`LINGER`] when only its connection ended.
pub(super) fn withdraw(app: &App, pid: u64, device: &str, linger: bool) {
    if let Some(devices) = consoles(app).claims.get_mut(&pid) {
        if !linger {
            devices.remove(device);
        } else if let Some((_, until)) = devices.get_mut(device) {
            *until = (*until).min(now() + LINGER);
        }
    }
    refresh(app, pid);
}

/// The best live claim among a player's devices.
fn claimed(app: &App, pid: u64) -> Claim {
    let t = now();
    let c = consoles(app);
    let live = c.claims.get(&pid).into_iter().flat_map(HashMap::values).filter(|(_, until)| *until > t);
    let mut best = Claim::default();
    for (claim, _) in live {
        if claim.state > best.state {
            best = claim.clone();
        }
    }
    best
}

/// The titles players' own consoles say they are in, for the website's friend list.
pub(super) fn playing(app: &App) -> HashMap<u64, String> {
    let pids: Vec<u64> = consoles(app).claims.keys().copied().collect();
    pids.into_iter().filter_map(|p| title(app, p).map(|t| (p, t))).collect()
}

/// Everyone signed in now, in a game or not: on a console that is awake, in a launcher or game that
/// reports itself, or on a game server.
pub(super) fn signed_in(app: &App) -> std::collections::HashSet<u64> {
    let t = now();
    let mut pids: std::collections::HashSet<u64> = consoles(app).signed_in(t).collect();
    pids.extend(app.online.lock().unwrap().iter().filter(|(_, (_, until))| *until > t).map(|(p, _)| *p));
    pids.extend(app.presence.lock().unwrap().keys());
    pids
}

pub(super) fn title(app: &App, pid: u64) -> Option<String> {
    Some(claimed(app, pid).app_id).filter(|t| !t.is_empty()).map(|t| t.to_ascii_uppercase())
}

/// What a player is doing now: their console in a game, else the game a game server or launcher saw
/// them in, else their console at HOME.
fn current(app: &App, pid: u64) -> Claim {
    let console = claimed(app, pid);
    if console.state >= State::Online {
        return console;
    }
    let t = now();
    let server = app.presence.lock().unwrap().get(&pid).cloned();
    let launcher = app.online.lock().unwrap().get(&pid).filter(|(_, until)| *until > t).map(|(title, _)| title.clone());
    match server.or(launcher) {
        Some(title) => {
            let session = app.online_play.lock().unwrap().get(&pid).is_some_and(|until| *until > t);
            Claim::new(if session { State::Playing } else { State::Online }, &title, "", "", None)
        }
        None => console,
    }
}

/// Tells a player's friends' consoles if what they are doing changed. Call after anything that
/// [`current`] reads changes, and never inside `app.db.read`/`write`. Two calls racing for one
/// player can leave the older answer, until the next [`sweep`].
pub(super) fn refresh(app: &App, pid: u64) {
    let claim = current(app, pid);
    let shown = {
        let mut c = consoles(app);
        let s = c.shown.entry(pid).or_default();
        if s.claim == claim {
            return;
        }
        s.updated_at = now().max(s.updated_at + 1);
        if s.claim.state >= State::Online && claim.state < State::Online {
            s.logout_at = s.updated_at;
        }
        s.claim = claim;
        s.clone()
    };
    app.db.read(|d| {
        let friends: Vec<u64> = d.friends_of(pid).into_iter().filter(|&f| visible(d, pid, f)).collect();
        if let Some(body) = event(d, pid, &shown) {
            penne::deliver(d, &friends, "presence_updated", &body);
        }
    });
}

/// Ends claims and launcher sessions that ran out. Run every [`SWEEP`].
pub(super) fn sweep(app: &App) {
    let t = now();
    let pids: Vec<u64> = {
        let mut c = consoles(app);
        c.claims.retain(|_, devices| {
            devices.retain(|_, (_, until)| *until > t);
            !devices.is_empty()
        });
        c.shown.iter().filter(|(_, s)| s.claim.state != State::Offline).map(|(p, _)| *p).collect()
    };
    for pid in pids {
        refresh(app, pid);
    }
}

fn event(d: &Data, pid: u64, s: &Shown) -> Option<String> {
    let id = &d.accounts.get(&pid)?.baas_id;
    Some(
        json!({
            "type": "presence_updated", "id": format!("{:016x}", random_u64()), "friendId": id, "createdAt": s.updated_at,
            "value": {
                "userId": id, "state": s.claim.state.name(), "updatedAt": s.updated_at, "logoutAt": s.logout_at,
                "extras": { "friends": s.claim.extras() },
            },
        })
        .to_string(),
    )
}

/// `presence_updated` bodies for every friend of `viewer` seen since the service started: what a
/// console that just connected may have missed. The times are the original ones, so a console that
/// has not missed anything ignores them.
pub(super) fn missed(app: &App, viewer: u64) -> Vec<String> {
    let shown = consoles(app).shown.clone();
    app.db.read(|d| {
        d.friends_of(viewer)
            .into_iter()
            .filter(|&f| visible(d, f, viewer))
            .filter_map(|f| event(d, f, shown.get(&f)?))
            .collect()
    })
}

/// Whether `viewer`, a friend, may see `pid`'s presence: the "display online status to" setting on
/// `pid`'s console.
fn visible(d: &Data, pid: u64, viewer: u64) -> bool {
    match d.baas_profiles.get(&pid).and_then(|p| p.permissions.get("presence")).and_then(Value::as_str) {
        Some("FAVORITE_FRIENDS") => d.friend_prefs.get(&format!("{pid}:{viewer}")).is_some_and(|p| p.favorite),
        Some("SELF") => false,
        _ => true,
    }
}

/// The `presence` of a friend-list entry, as `viewer` may see it.
pub(super) fn presence_json(app: &App, pid: u64, viewer: u64) -> Value {
    let s = if app.db.read(|d| visible(d, pid, viewer)) { consoles(app).shown.get(&pid).cloned() } else { None }.unwrap_or_default();
    let friends = if s.claim.app_id.is_empty() { json!({}) } else { s.claim.extras() };
    json!({
        "state": s.claim.state.name(),
        "extras": { "self": {}, "favoriteFriends": {}, "friends": friends, "foaf": {}, "everyone": {} },
        "updatedAt": s.updated_at, "logoutAt": s.logout_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_in_consoles_are_live_and_not_offline() {
        let claim = |state, until| HashMap::from([("dev".to_string(), (Claim { state, ..Default::default() }, until))]);
        let claims = HashMap::from([(1, claim(State::Inactive, 200)), (2, claim(State::Online, 200)), (3, claim(State::Offline, 200)), (4, claim(State::Online, 100))]);
        let mut pids: Vec<u64> = Consoles { claims, ..Default::default() }.signed_in(100).collect();
        pids.sort_unstable();
        assert_eq!(pids, [1, 2], "at HOME counts; offline and lapsed do not");
    }

    #[test]
    fn claims_read_the_console_forms() {
        let doc = r#"{"friends":{"appField":"{\"a\":1}","appInfo:appId":"01006F8002326000","appInfo:presenceGroupId":"01006f8002326000","appInfo:acdIndex":2}}"#;
        let c = Claim::from_frame(3, doc);
        assert_eq!((c.state, c.app_id.as_str(), c.app_field.as_str(), c.acd_index), (State::Playing, "01006f8002326000", r#"{"a":1}"#, Some(2)));
        assert_eq!(Claim::from_frame(1, doc), Claim { state: State::Inactive, ..Default::default() }, "a suspended game is not played");
        let none = Claim::from_frame(2, r#"{"friends":{"appField":"","appInfo:appId":"0000000000000000"}}"#);
        assert_eq!(none.extras(), json!({"appField": "{}", "appInfo:appId": "0000000000000000", "appInfo:presenceGroupId": "0000000000000000"}));
        assert_eq!(Claim::from_frame(2, "not json").state, State::Online);

        let ops = json!([{"op": "replace", "path": "/presence/state", "value": "ONLINE"}, {"op": "add", "path": "/presence/extras/friends/appInfo:appId", "value": "0100152000022000"}]);
        assert_eq!(Claim::from_patch(ops.as_array().unwrap()).unwrap().app_id, "0100152000022000");
        assert_eq!(Claim::from_patch(&[json!({"path": "/presence/state", "value": "AWAY"})]), None);
    }
}
