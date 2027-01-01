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

/// How long a claim lives without a renewal. An awake frontline renews at least once a minute, with its
/// Pong (penne.rs `PING_EVERY`); this forgives two lost ones.
const LEASE: u64 = 200;
/// How long a claim outlives its frontline, so a reconnect does not blink the player offline.
const LINGER: u64 = 60;
pub(super) const SWEEP: std::time::Duration = std::time::Duration::from_secs(15);
/// Devices one player can claim presence from at a time.
const DEVICES: usize = 16;
/// Maximum `extras.friends.appField` byte length kept for console presence events.
const MAX_CONSOLE_APP_FIELD_BYTES: usize = 1024;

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
    /// 16 lowercase hex digits, or empty for no game.
    pub(super) app_id: String,
    group_id: String,
    /// The game's own JSON for its friends (`extras.friends.appField`), as a string; empty for none.
    app_field: String,
    /// Optional sanitized UTF-8 description (max 64 bytes) for REST / Peanuts Native.
    pub(super) description: Option<String>,
    /// Optional raw `app_field` bytes (max 192 bytes) for REST / Peanuts Native.
    pub(super) app_field_bytes: Option<Vec<u8>>,
    acd_index: Option<i64>,
}

/// Unified presence projection for `GET /api/friends`.
#[derive(Clone, Debug)]
pub(super) struct FriendPresence {
    pub(super) status: u32,
    pub(super) playing: Option<String>,
    pub(super) online_play: bool,
    pub(super) app_id: String,
    pub(super) description: Option<String>,
    pub(super) app_field: Option<String>,
    pub(super) updated_at: Option<u64>,
}

pub(super) fn valid_app_id(s: &str) -> Option<String> {
    (s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0')).then(|| s.to_ascii_lowercase())
}

fn sanitize_console_description(raw: &str) -> Option<String> {
    let mut out = String::new();
    for c in raw.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_PRESENCE_DESCRIPTION_BYTES {
            break;
        }
        out.push(c);
    }
    if out.trim().is_empty() { None } else { Some(out) }
}

fn encode_console_app_field(description: Option<&str>, app_field_bytes: Option<&[u8]>) -> String {
    use base64::Engine as _;
    match app_field_bytes {
        Some(bytes) => {
            if let Ok(text) = std::str::from_utf8(bytes)
                && let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(text)
            {
                let orig = Value::Object(map.clone()).to_string();
                if let Some(desc) = description
                    && !map.contains_key("description")
                    && !map.contains_key("sys:description")
                {
                    map.insert("description".into(), Value::String(desc.to_owned()));
                }
                let with_desc = Value::Object(map).to_string();
                if with_desc.len() <= MAX_CONSOLE_APP_FIELD_BYTES {
                    return with_desc;
                }
                return if orig.len() <= MAX_CONSOLE_APP_FIELD_BYTES { orig } else { String::new() };
            }
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            let mut obj = serde_json::Map::new();
            obj.insert("app_field".into(), Value::String(b64));
            if let Some(desc) = description {
                obj.insert("description".into(), Value::String(desc.to_owned()));
            }
            let encoded = Value::Object(obj).to_string();
            if encoded.len() <= MAX_CONSOLE_APP_FIELD_BYTES { encoded } else { String::new() }
        }
        None => match description {
            Some(desc) => {
                let encoded = json!({ "description": desc }).to_string();
                if encoded.len() <= MAX_CONSOLE_APP_FIELD_BYTES { encoded } else { String::new() }
            }
            None => String::new(),
        },
    }
}

impl Claim {
    fn from_console(state: State, app_id: &str, group_id: &str, raw_app_field: &str, raw_description: &str, acd_index: Option<i64>) -> Self {
        use base64::Engine as _;
        // A console at HOME still names the suspended game: that is not playing it.
        if state < State::Online {
            return Claim { state, ..Default::default() };
        }
        // An all-zero id is how the console writes "no game".
        let app_id = valid_app_id(app_id).unwrap_or_default();
        // An event over 4095 bytes is refused whole, so an oversized field is dropped instead.
        let app_field = if raw_app_field == "{}" || raw_app_field.len() > MAX_CONSOLE_APP_FIELD_BYTES {
            String::new()
        } else {
            raw_app_field.to_string()
        };
        let parsed = (!app_field.is_empty()).then(|| serde_json::from_str::<Value>(&app_field).ok()).flatten();
        let description = if !raw_description.is_empty() {
            sanitize_console_description(raw_description)
        } else {
            parsed
                .as_ref()
                .and_then(Value::as_object)
                .and_then(|map| map.get("sys:description").or_else(|| map.get("description")))
                .and_then(Value::as_str)
                .and_then(sanitize_console_description)
        };
        let app_field_bytes = if app_field.is_empty() {
            None
        } else if let Some(map) = parsed.as_ref().and_then(Value::as_object).filter(|m| m.contains_key("app_field") && m.keys().all(|k| k == "app_field" || k == "description")) {
            map.get("app_field")
                .and_then(Value::as_str)
                .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
                .filter(|b| !b.is_empty() && b.len() <= MAX_PRESENCE_APP_FIELD_BYTES)
        } else if app_field.len() <= MAX_PRESENCE_APP_FIELD_BYTES {
            Some(app_field.as_bytes().to_vec())
        } else {
            None
        };
        Claim {
            state,
            group_id: valid_app_id(group_id).unwrap_or_else(|| app_id.clone()),
            app_field,
            description,
            app_field_bytes,
            acd_index: acd_index.filter(|_| !app_id.is_empty()),
            app_id,
        }
    }

    /// The claim in a DAPresence frame: its state byte and its extras document,
    /// `{"friends": {"appField", "appInfo:appId", "appInfo:presenceGroupId", "appInfo:acdIndex", "description"?}}`.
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
        Claim::from_console(state, s("appInfo:appId"), s("appInfo:presenceGroupId"), s("appField"), s("description"), f["appInfo:acdIndex"].as_i64())
    }

    /// The claim in a JSON patch of a device account; `None` when it sets no known state.
    pub(super) fn from_patch(ops: &[Value]) -> Option<Self> {
        let at = |path: &str| ops.iter().find(|o| o["path"] == path).map_or(&Value::Null, |o| &o["value"]);
        let s = |k: &str| at(&format!("/presence/extras/friends/{k}")).as_str().unwrap_or("");
        let state = State::parse(at("/presence/state").as_str()?)?;
        Some(Claim::from_console(state, s("appInfo:appId"), s("appInfo:presenceGroupId"), s("appField"), s("description"), at("/presence/extras/friends/appInfo:acdIndex").as_i64()))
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

/// Seconds until the last claim of a player ends.
#[cfg(test)]
#[allow(dead_code)] // the public build does not have the test
pub(super) fn claim_left(app: &App, pid: u64) -> u64 {
    consoles(app).claims.get(&pid).into_iter().flat_map(HashMap::values).map(|(_, until)| until.saturating_sub(now())).max().unwrap_or(0)
}

/// Removes all device claims for `pid` and refreshes friends' consoles.
#[allow(dead_code)] // the public build has no account deletion
pub(super) fn clear_claims(app: &App, pid: u64) {
    consoles(app).claims.remove(&pid);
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

/// Everyone signed in now, in a game or not: on a console that is awake, in a launcher or game that
/// reports itself, or on a game server.
pub(super) fn signed_in(app: &App) -> std::collections::HashSet<u64> {
    let t = now();
    let mut pids: std::collections::HashSet<u64> = consoles(app).signed_in(t).collect();
    pids.extend(app.online.lock().unwrap().iter().filter(|(_, e)| e.until > t).map(|(p, _)| *p));
    pids.extend(app.presence.lock().unwrap().keys());
    pids
}

pub(super) fn title(app: &App, pid: u64) -> Option<String> {
    Some(claimed(app, pid).app_id).filter(|t| !t.is_empty()).map(|t| t.to_ascii_uppercase())
}

/// What a player is doing now and whether it came from a console claim.
fn current_with_source(app: &App, pid: u64) -> (Claim, bool) {
    let mut console = claimed(app, pid);
    let t = now();
    let launcher = app.online.lock().unwrap().get(&pid).filter(|e| e.until > t).cloned();
    let session = app.online_play.lock().unwrap().get(&pid).is_some_and(|until| *until > t);
    if console.state >= State::Online && !console.app_id.is_empty() {
        // The game itself knows best whether it is in an online session (`POST /api/presence` status 2),
        // unless that post names another game.
        let same = |title: &str| title.eq_ignore_ascii_case(&console.app_id);
        if session && launcher.as_ref().is_none_or(|l| l.title.is_empty() || same(&l.title)) {
            console.state = State::Playing;
        }
        if console.app_field.is_empty()
            && console.description.is_none()
            && let Some(l) = launcher.filter(|l| same(&l.title))
        {
            console.app_field = encode_console_app_field(l.description.as_deref(), l.app_field.as_deref());
            (console.description, console.app_field_bytes) = (l.description, l.app_field);
        }
        return (console, true);
    }
    let server = app.presence.lock().unwrap().get(&pid).cloned();
    let effective_title = server.or_else(|| launcher.as_ref().map(|l| l.title.clone()));
    match effective_title {
        Some(title) => {
            let state = if !title.is_empty() && session { State::Playing } else { State::Online };
            let meta = launcher.filter(|l| l.title.eq_ignore_ascii_case(&title));
            let description = meta.as_ref().and_then(|l| l.description.clone());
            let app_field_bytes = meta.as_ref().and_then(|l| l.app_field.clone());
            let app_field = encode_console_app_field(description.as_deref(), app_field_bytes.as_deref());
            let app_id = valid_app_id(&title).unwrap_or_default();
            let group_id = app_id.clone();
            (Claim { state, app_id, group_id, app_field, description, app_field_bytes, acd_index: None }, false)
        }
        None => (console, false),
    }
}

/// What a player is doing now: their console in a game, else the game a game server or launcher saw
/// them in, else their console in no game. A game's own post adds its online session, and its details
/// when the console gave none.
pub(super) fn current(app: &App, pid: u64) -> Claim {
    current_with_source(app, pid).0
}

/// Everyone in a game now: its title, and whether they are in an online session.
#[allow(dead_code)] // the public build has no live status page
pub(super) fn playing(app: &App) -> HashMap<u64, (String, bool)> {
    // Collected one source at a time, so no two locks are held at once.
    let mut pids: std::collections::HashSet<u64> = consoles(app).claims.keys().copied().collect();
    pids.extend(app.online.lock().unwrap().keys());
    pids.extend(app.presence.lock().unwrap().keys());
    pids.into_iter()
        .map(|pid| (pid, current(app, pid)))
        .filter(|(_, c)| c.state >= State::Online && !c.app_id.is_empty())
        .map(|(pid, c)| (pid, (c.app_id.to_ascii_uppercase(), c.state == State::Playing)))
        .collect()
}

/// Computes the unified presence object returned by `GET /api/friends` for a visible mutual friend.
pub(super) fn effective(app: &App, pid: u64) -> FriendPresence {
    use base64::Engine as _;
    let (claim, from_console) = current_with_source(app, pid);
    if claim.state < State::Online {
        return FriendPresence {
            status: 0,
            playing: None,
            online_play: false,
            app_id: String::new(),
            description: None,
            app_field: None,
            updated_at: None,
        };
    }
    let t = now();
    let shown_ts = consoles(app).shown.get(&pid).map_or(0, |s| s.updated_at);
    let online_ts = if from_console {
        0
    } else {
        app.online.lock().unwrap().get(&pid).filter(|e| e.until > t).map_or(0, |e| e.updated_at)
    };
    let updated_at = if from_console { shown_ts } else { online_ts.max(shown_ts) };
    let playing = (!claim.app_id.is_empty()).then(|| claim.app_id.to_ascii_uppercase());
    let online_play = playing.is_some() && claim.state == State::Playing;
    FriendPresence {
        status: if online_play { 2 } else { 1 },
        playing,
        online_play,
        app_id: claim.app_id,
        description: claim.description,
        app_field: claim.app_field_bytes.map(|b| base64::engine::general_purpose::STANDARD.encode(b)),
        updated_at: Some(if updated_at > 0 { updated_at } else { t }),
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
    app.online.lock().unwrap().retain(|_, e| e.until > t);
    app.online_play.lock().unwrap().retain(|_, until| *until > t);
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
pub(super) fn visible(d: &Data, pid: u64, viewer: u64) -> bool {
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

    #[test]
    fn claims_parse_description_and_app_field_for_rest() {
        use base64::Engine as _;
        let doc = r#"{"friends":{"appField":"{\"description\":\"Hi\\nroom\",\"room\":42}","appInfo:appId":"0100152000022000"}}"#;
        let c = Claim::from_frame(3, doc);
        assert_eq!(c.description.as_deref(), Some("Hiroom"));
        assert_eq!(c.app_field_bytes.as_deref(), Some(&br#"{"description":"Hi\nroom","room":42}"#[..]));

        // sys:description fallback and 64-byte UTF-8 boundary truncation.
        let long_desc = "é".repeat(40); // 80 UTF-8 bytes
        let sys_doc = json!({"friends":{"appField": json!({"sys:description": long_desc}).to_string(), "appInfo:appId": "01006f8002326000"}}).to_string();
        let c = Claim::from_frame(3, &sys_doc);
        assert_eq!(c.description.as_deref().unwrap().len(), 64);

        // Explicit friends.description overrides appField description.
        let explicit = json!({"friends":{"description":"Direct","appField":"{\"description\":\"Inner\"}","appInfo:appId":"01006a800016e000"}}).to_string();
        assert_eq!(Claim::from_frame(3, &explicit).description.as_deref(), Some("Direct"));

        // REST wrapper echoed via PATCH decodes back to raw binary bytes.
        let bin: Vec<u8> = (0u8..192).collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bin);
        let ops = json!([
            {"path": "/presence/state", "value": "PLAYING"},
            {"path": "/presence/extras/friends/appInfo:appId", "value": "0100152000022000"},
            {"path": "/presence/extras/friends/appField", "value": json!({"app_field": b64, "description": "Race"}).to_string()},
        ]);
        let c = Claim::from_patch(ops.as_array().unwrap()).unwrap();
        assert_eq!(c.description.as_deref(), Some("Race"));
        assert_eq!(c.app_field_bytes.as_deref(), Some(bin.as_slice()));

        // Console appField > 192 B and <= 1024 B stays intact for consoles, omitted on REST.
        let big = json!({"pad": "a".repeat(240)}).to_string();
        assert!(big.len() > MAX_PRESENCE_APP_FIELD_BYTES && big.len() <= MAX_CONSOLE_APP_FIELD_BYTES);
        let big_doc = json!({"friends":{"appField": big, "appInfo:appId": "0100152000022000"}}).to_string();
        let c = Claim::from_frame(3, &big_doc);
        assert_eq!(c.app_field, big);
        assert!(c.app_field_bytes.is_none());
    }

    #[test]
    fn encode_console_app_field_handles_json_and_binary() {
        use base64::Engine as _;
        assert_eq!(encode_console_app_field(None, None), "");
        assert_eq!(encode_console_app_field(Some("Lobby"), None), r#"{"description":"Lobby"}"#);

        let obj = encode_console_app_field(Some("Lobby"), Some(br#"{"room":7}"#));
        let parsed: Value = serde_json::from_str(&obj).unwrap();
        assert_eq!((parsed["room"].as_i64(), parsed["description"].as_str()), (Some(7), Some("Lobby")));

        let keep = encode_console_app_field(Some("Outer"), Some(br#"{"description":"Inner"}"#));
        let parsed: Value = serde_json::from_str(&keep).unwrap();
        assert_eq!(parsed["description"].as_str(), Some("Inner"));

        let bin = [0xffu8, 0x00, 0x01, 0xfe];
        let enc = encode_console_app_field(Some("Binary"), Some(&bin));
        let parsed: Value = serde_json::from_str(&enc).unwrap();
        assert_eq!(parsed["description"].as_str(), Some("Binary"));
        assert_eq!(parsed["app_field"].as_str(), Some(base64::engine::general_purpose::STANDARD.encode(bin).as_str()));
    }
}
