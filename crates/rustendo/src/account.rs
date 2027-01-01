//! Account service, public build: accounts, friends, the BaaS endpoints the console account
//! system calls, the JWK Set for id_token checks, `/internal/*` for game servers, and the app API
//! (OAuth sign-in, game tokens, friends, presence, cloud saves, BCAT).
//!
//! The full Rustendo network fronts this service with its own website. This build needs none: it
//! serves a small sign-in page itself (`/`, `/oauth/authorize`) and keeps everything in SQLite
//! (`<data>/rustendo.db`, see `rustendo_common::store`). Website-only API (admin panel, email,
//! Discord, two-factor, developer apps, site content) answers 501 (`not_in_public_build`).
//!
//! Identity flow: sign up on the page to get BaaS credentials (id + password) for a console or
//! emulator. BaaS login with those returns an RS256 id_token carrying the NEX principal id
//! (`pid`), which game servers verify with the published JWK Set. PC games and launchers sign in
//! in the browser instead (OAuth 2.0 authorization code with PKCE S256) and get the same id_token
//! from `/api/game/id-token`.
//!
//! Apps: any `client_id` may sign in, with a loopback redirect only
//! (`http://127.0.0.1:<port>/…` or `http://localhost:<port>/…`), and gets every scope.
//!
//! Consoles on custom firmware can also link a user to a Rustendo account from the console's own
//! "Link Nintendo Account" screen (nalink.rs, with the vermillion/NPLN bootstrap it waits on).

mod baas_friends;
mod bcat;
mod console_presence;
mod lobbies;
mod met;
mod splatfests;
mod nalink;
mod npln;
mod penne;
mod penne_proto;
mod tls_pins;
mod vermillion;

/// nalink.rs calls `oauth::percent_encode` (the full build keeps OAuth in its own module).
mod oauth {
    pub(super) use super::percent_encode;
}

/// baas_friends.rs fetches friends' avatars from the full build's website through this. The public
/// build has no website (`base_url` is empty), so it never gets this far: consoles show the default.
/// Staff roles (met.rs shows them); the public build has none.
mod roles {
    use super::{ApiResult, App, Data, HeaderMap, StatusCode, err};

    pub(super) fn shown(_app: &App, _a: &super::Account) -> Option<&'static str> {
        None
    }

    /// Staff-only routes (splatfests.rs). Nobody is staff here: the operator sends `X-Internal-Key`
    /// (`RUSTENDO_INTERNAL_KEY`), as for `/internal/*`, and acts as pid 0.
    pub(super) fn allow(app: &App, headers: &HeaderMap, _permission: &str) -> ApiResult<u64> {
        let given = headers.get("x-internal-key").and_then(|v| v.to_str().ok()).unwrap_or_default();
        match &app.internal_key {
            Some(key) if !given.is_empty() && super::ct_eq(given, key) => Ok(0),
            _ => Err(err(StatusCode::FORBIDDEN, "send X-Internal-Key: $RUSTENDO_INTERNAL_KEY")),
        }
    }

    pub(super) fn record(_d: &mut Data, _by: u64, _action: &str, _target: &str, _detail: &str) {}
}

/// npln's internal API (`NPLN_INTERNAL_URL`), for Splatfest pack delivery (splatfests.rs).
mod mkw {
    use super::{ApiResult, App, StatusCode, Value, err};

    pub(super) async fn npln_bytes(app: &App, method: &str, path: &str, body: &str) -> ApiResult<Vec<u8>> {
        let (Some(host), Some(key)) = (&app.npln, &app.internal_key) else {
            return Err(err(StatusCode::SERVICE_UNAVAILABLE, "NPLN_INTERNAL_URL / RUSTENDO_INTERNAL_KEY are not set"));
        };
        let (status, bytes) = rustendo_common::internal::request_raw(host, key, method, path, body).await.map_err(|e| {
            tracing::warn!("npln {method} {path}: {e:#}");
            err(StatusCode::BAD_GATEWAY, "npln could not be reached")
        })?;
        if (200..300).contains(&status) {
            return Ok(bytes);
        }
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Err(err(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY), v["error"].as_str().unwrap_or("npln refused it")))
    }
}

/// met.rs badges admins; the public build has none.
mod manage {
    pub(super) fn is_admin(_app: &super::App, _a: &super::Account) -> bool {
        false
    }
}

mod discord {
    pub(super) async fn send(_host: &str, _request: &[u8]) -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("no website in the public build")
    }

    pub(super) fn split_response(_raw: &[u8]) -> anyhow::Result<(u16, Vec<u8>)> {
        anyhow::bail!("no website in the public build")
    }
}

use crate::{
    http::{ApiError, ApiResult, PeerAddr, bearer, err, serve},
    keys::{Claims, Keys},
    net::{Net, client_net, parse_nets},
    store::JsonStore,
    util::{ct_eq, data_dir, env, env_opt, now, random_bytes, random_token, random_u64, token_key},
};
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::SaltString,
};
use axum::{
    Form, Json, Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{any, get, post, put},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

const COOKIE: &str = "rustendo_session";
const SESSION_TTL: u64 = 30 * 86400;
/// Wrong passwords allowed per account per window.
const LOGIN_FAILURES: u32 = 10;
const LOGIN_WINDOW: u64 = 15 * 60;
const TOKEN_TTL: u64 = 3 * 3600;
const CODE_TTL: u64 = 300;
const ACCESS_TTL: u64 = 3600;
const REFRESH_TTL: u64 = 30 * 86400;
const FIRST_PID: u64 = 1_000_000;
const FRIEND_LIMIT: usize = 300; // the console's own friend list limit
const PENDING_LIMIT: usize = 100;
const BLOCK_LIMIT: usize = 300;
const DEFAULT_JKU: &str = "https://e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com/1.0.0/internal_certificates";

#[derive(Serialize, Deserialize, Clone)]
struct Account {
    pid: u64,
    username: String,
    password_hash: String,
    baas_id: String,
    baas_password: String,
    created: u64,
    /// 12 digits, shown as `SW-1234-5678-9012`.
    friend_code: String,
    /// Banned accounts cannot play online; locked ones cannot sign in at all. No admin panel sets
    /// these in the public build: edit the document if you need them.
    #[serde(default)]
    banned: bool,
    #[serde(default)]
    locked: bool,
    /// Game-specific bans (e.g. `acnh.dream`), passed to game servers.
    #[serde(default)]
    restrictions: BTreeSet<String>,
    /// ISO 3166-1 alpha-2 code, upper case (`GB`). Games show it as the player's flag (MK8 Deluxe's race roster).
    #[serde(default = "default_country")]
    country: String,
    /// No email or two-factor in the public build; the console link flow (nalink.rs) reads these.
    #[serde(skip)]
    email: String,
    #[serde(skip, default = "yes")]
    email_verified: bool,
    #[serde(skip)]
    two_factor: NoTwoFactor,
    /// No icon picker in the public build: consoles get the default avatar (nalink.rs reads this).
    #[serde(skip)]
    avatar: Avatar,
}

#[derive(Serialize, Clone, Default)]
struct Avatar {
    icon: Option<String>,
    background: Option<String>,
    frame: Option<String>,
}

fn yes() -> bool {
    true
}

/// Two-factor sign-in is a website feature: never on here.
#[derive(Clone, Default)]
struct NoTwoFactor;

impl NoTwoFactor {
    fn on(&self) -> bool {
        false
    }

    fn redeem(&mut self, _code: &str, _at: u64) -> bool {
        false
    }
}

/// New accounts start in the United Kingdom.
const DEFAULT_COUNTRY: &str = "GB";

fn default_country() -> String {
    DEFAULT_COUNTRY.into()
}

/// The country as stored: two ASCII letters, upper-cased. `None` when it is not that shape.
/// shortcut: checks the shape only, not that ISO assigned the code; check against the ISO list if
/// this ever takes free text from somewhere other than the player themself.
fn country_code(c: &str) -> Option<String> {
    let c = c.trim().to_ascii_uppercase();
    (c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())).then_some(c)
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
enum SessionKind {
    #[default]
    Cookie,
    Access,
    Refresh,
}

/// A page cookie session or an app's OAuth token, in one map so deleting an account ends both.
#[derive(Serialize, Deserialize)]
struct Session {
    pid: u64,
    exp: u64,
    kind: SessionKind,
    /// OAuth client the token was issued to (empty for cookies).
    #[serde(default)]
    client_id: String,
}

/// An OAuth authorization code waiting to be exchanged.
#[derive(Serialize, Deserialize)]
struct Code {
    pid: u64,
    client_id: String,
    redirect_uri: String,
    challenge: String,
    exp: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Data {
    next_pid: u64,
    accounts: BTreeMap<u64, Account>,
    /// Keyed by [`token_key`] (SHA-256 of the token), never the token itself.
    sessions: HashMap<String, Session>,
    /// Friendships as (lower pid, higher pid).
    friends: BTreeSet<(u64, u64)>,
    /// Pending requests as (from, to).
    requests: BTreeSet<(u64, u64)>,
    #[serde(default)]
    oauth_codes: HashMap<String, Code>,
    /// Player reports from game servers, oldest first, as they sent them (no review queue here).
    #[serde(default)]
    reports: Vec<Value>,
    /// Console BaaS device accounts by id (nalink.rs).
    #[serde(default)]
    device_accounts: BTreeMap<String, nalink::DeviceAccount>,
    /// Codes from the console sign-in page waiting to be swapped (nalink.rs), by token_key.
    #[serde(default)]
    na_codes: HashMap<String, nalink::NaCode>,
    /// Each request's own id and send time, by "from:to". A request sent again after a cancel gets a
    /// new id: the console keeps the old one as cancelled and ignores a request that reuses it.
    #[serde(default)]
    request_meta: BTreeMap<String, (u64, u64)>,
    /// Penne login tickets by token_key -> (penne id, expiry), so a frontline knows its console.
    #[serde(default)]
    penne_tickets: HashMap<String, (String, u64)>,
    /// Penne id -> the password bound to it, for ids whose password is not derived (npln.rs).
    #[serde(default)]
    penne_passwords: HashMap<String, PennePassword>,
    /// Penne id -> console account id (32 hex) -> NSA id, from each console account link (penne.rs).
    #[serde(default)]
    penne_links: BTreeMap<String, BTreeMap<String, String>>,
    /// pid -> what the player's console set on its BaaS user (nalink.rs).
    #[serde(default)]
    baas_profiles: BTreeMap<u64, nalink::Profile>,
    /// What a player set about a friend on their console, by "player:friend" (baas_friends.rs).
    #[serde(default)]
    friend_prefs: BTreeMap<String, baas_friends::Prefs>,
    /// (who blocks, who is blocked), from the console or a launcher.
    #[serde(default)]
    blocks: BTreeSet<(u64, u64)>,
    /// pid -> when the list of those they block last changed (the console's `blocksUpdatedAt`).
    #[serde(default)]
    blocks_updated: BTreeMap<u64, u64>,
    /// Requests sent by pid (from the players met), whose sender has not seen the friend code.
    #[serde(default)]
    codeless_requests: BTreeSet<(u64, u64)>,
    /// pid -> players met in online sessions, latest first (met.rs).
    #[serde(default)]
    met: BTreeMap<u64, Vec<met::Met>>,
    /// Friend request ids the receiver's console marked read, so its badge clears.
    #[serde(default)]
    read_requests: BTreeSet<u64>,
    /// pid -> when their friend list last changed: a console asks for the list again when it moves.
    #[serde(default)]
    friends_updated: BTreeMap<u64, u64>,
    /// Device accounts deleted with their account: they stay refused (nalink.rs `device_login`).
    #[serde(default)]
    gone_devices: BTreeSet<String>,
}

fn pair(a: u64, b: u64) -> (u64, u64) {
    (a.min(b), a.max(b))
}

/// `SW-1234-5678-9012` from the stored 12 digits.
fn format_code(digits: &str) -> String {
    format!("SW-{}-{}-{}", &digits[..4], &digits[4..8], &digits[8..])
}

/// Accepts `SW-1234-5678-9012`, `sw 1234 5678 9012`, `123456789012`; returns the 12 digits.
fn parse_code(input: &str) -> Option<String> {
    let s = input.trim();
    let s = s.strip_prefix("SW").or_else(|| s.strip_prefix("sw")).unwrap_or(s);
    let digits: String = s.chars().filter(|c| !matches!(c, '-' | ' ')).collect();
    (digits.len() == 12 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// The avatar field apps read; the public build has no icon picker.
fn no_avatar() -> Value {
    json!({ "icon": null, "background": null, "frame": null })
}

impl Data {
    fn by_name(&self, name: &str) -> Option<&Account> {
        self.accounts.values().find(|a| a.username.eq_ignore_ascii_case(name.trim()))
    }

    fn new_friend_code(&self) -> String {
        loop {
            let code = format!("{:012}", random_u64() % 1_000_000_000_000);
            if !self.accounts.values().any(|a| a.friend_code == code) {
                return code;
            }
        }
    }

    fn friends_of(&self, pid: u64) -> Vec<u64> {
        self.friends
            .iter()
            .filter_map(|&(a, b)| if a == pid { Some(b) } else if b == pid { Some(a) } else { None })
            .collect()
    }

    fn make_friends(&mut self, a: u64, b: u64) -> ApiResult<()> {
        if self.friends_of(a).len() >= FRIEND_LIMIT || self.friends_of(b).len() >= FRIEND_LIMIT {
            return Err(err(StatusCode::CONFLICT, "friend list is full"));
        }
        self.requests.remove(&(a, b));
        self.requests.remove(&(b, a));
        self.friends.insert(pair(a, b));
        self.friends_changed(a, b);
        // `b` is the one who asked; `a` just accepted.
        penne::notify_friend(self, b, "friend_request_authorized", a);
        Ok(())
    }

    fn by_friend_code(&self, input: &str) -> Option<&Account> {
        let code = parse_code(input)?;
        self.accounts.values().find(|a| a.friend_code == code)
    }

    /// A new pending request from `from` to `to`, with a fresh id and send time.
    fn add_request(&mut self, from: u64, to: u64) {
        self.requests.insert((from, to));
        self.codeless_requests.remove(&(from, to));
        self.request_meta.insert(format!("{from}:{to}"), (random_u64(), now()));
    }

    /// Asks `to` to be friends and tells their console. `codeless`: `from` does not know their friend code.
    fn request_friend(&mut self, from: u64, to: u64, codeless: bool) -> ApiResult<()> {
        if self.requests.iter().filter(|r| r.0 == from).count() >= PENDING_LIMIT {
            return Err(err(StatusCode::CONFLICT, "too many pending requests"));
        }
        if self.blocks.contains(&(from, to)) {
            return Err(err(StatusCode::CONFLICT, "you blocked that user; unblock them first"));
        }
        if self.blocks.contains(&(to, from)) || !self.takes_requests(to) {
            return Err(err(StatusCode::CONFLICT, "that user does not take friend requests from you"));
        }
        self.add_request(from, to);
        if codeless {
            self.codeless_requests.insert((from, to));
        }
        penne::notify_friend(self, to, "friend_request_received", from);
        Ok(())
    }

    /// The "receive friend requests" setting on the player's console; on unless they turned it off.
    fn takes_requests(&self, pid: u64) -> bool {
        self.baas_profiles.get(&pid).and_then(|p| p.permissions.get("friendRequestReception")).and_then(Value::as_bool).unwrap_or(true)
    }

    /// Ends a friendship and tells the other side's console.
    fn unfriend(&mut self, me: u64, other: u64) {
        if self.friends.remove(&pair(me, other)) {
            self.friends_changed(me, other);
            penne::notify_friend(self, other, "friend_deleted", me);
        }
    }

    /// Blocks a player: also ends the friendship and any request between the two.
    fn block(&mut self, me: u64, other: u64) -> ApiResult<()> {
        if self.blocks.contains(&(me, other)) {
            return Ok(());
        }
        if self.blocked_by(me).len() >= BLOCK_LIMIT {
            return Err(err(StatusCode::CONFLICT, "block list is full"));
        }
        self.unfriend(me, other);
        self.requests.remove(&(me, other));
        self.requests.remove(&(other, me));
        self.blocks.insert((me, other));
        self.blocks_changed(me);
        Ok(())
    }

    fn unblock(&mut self, me: u64, other: u64) {
        if self.blocks.remove(&(me, other)) {
            self.blocks_changed(me);
        }
    }

    /// Whether `me` knows `other` only from playing together (a request sent by pid counts as that) or blocks
    /// them, so must not be shown their friend code. `me` 0 is a console without an account.
    fn hides_code(&self, me: u64, other: u64) -> bool {
        if self.friends.contains(&pair(me, other)) {
            return false;
        }
        match [(me, other), (other, me)].into_iter().find(|r| self.requests.contains(r)) {
            Some(r) => self.codeless_requests.contains(&r),
            None => me == 0 || self.has_met(me, other) || self.blocks.contains(&(me, other)),
        }
    }

    /// The friend code of `other` as `me` may see it, else "".
    fn code_for(&self, me: u64, other: u64) -> String {
        if self.hides_code(me, other) {
            return String::new();
        }
        self.accounts.get(&other).map(|a| format_code(&a.friend_code)).unwrap_or_default()
    }

    /// Whether `other` is on one of `me`'s lists: friends, requests either way, blocked, met.
    fn knows(&self, me: u64, other: u64) -> bool {
        self.friends.contains(&pair(me, other)) || self.requests.contains(&(me, other)) || self.requests.contains(&(other, me)) || self.blocks.contains(&(me, other)) || self.has_met(me, other)
    }

    /// Those `pid` blocks.
    fn blocked_by(&self, pid: u64) -> Vec<u64> {
        self.blocks.range((pid, 0)..=(pid, u64::MAX)).map(|b| b.1).collect()
    }

    fn blocks_changed(&mut self, pid: u64) {
        let v = self.blocks_updated.entry(pid).or_default();
        *v = now().max(*v + 1);
    }

    /// Strictly increasing, so two changes in one second are two versions of the list.
    fn friends_changed(&mut self, a: u64, b: u64) {
        for p in [a, b] {
            let v = self.friends_updated.entry(p).or_default();
            *v = now().max(*v + 1);
        }
    }

    /// The other account for a friend action: by friend code, or by the pid of a player already on one
    /// of `me`'s lists. pids can be guessed and the lists show friend codes: a stranger is named by code only.
    fn target(&self, me: u64, t: &Target) -> ApiResult<u64> {
        let other = match t.pid {
            Some(pid) => self.knows(me, pid).then_some(pid).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such user"))?,
            None => {
                let code = parse_code(&t.friend_code).ok_or_else(|| err(StatusCode::BAD_REQUEST, "friend codes look like SW-1234-5678-9012"))?;
                self.accounts.values().find(|a| a.friend_code == code).ok_or_else(|| err(StatusCode::NOT_FOUND, "no user has that friend code"))?.pid
            }
        };
        if other == me {
            return Err(err(StatusCode::BAD_REQUEST, "that is you"));
        }
        Ok(other)
    }

    /// A friend request, or friends at once when they had asked first. True when now friends.
    /// `codeless`: asked by pid, so `me` has not seen their friend code.
    fn add_friend(&mut self, me: u64, other: u64, codeless: bool) -> ApiResult<bool> {
        if self.friends.contains(&pair(me, other)) {
            return Ok(true);
        }
        if self.requests.contains(&(other, me)) {
            self.make_friends(me, other)?;
            return Ok(true);
        }
        self.request_friend(me, other, codeless)?;
        Ok(false)
    }

    fn remove_friend(&mut self, me: u64, other: u64) {
        self.unfriend(me, other);
        self.requests.remove(&(me, other));
        self.requests.remove(&(other, me));
    }
}

/// The password bound to a Penne id we cannot check otherwise (npln.rs `login_tickets`).
#[derive(Serialize, Deserialize, Clone, Debug)]
struct PennePassword {
    /// token_key of the password; empty: the next login binds its own.
    hash: String,
    seen: u64,
    /// NSA ids linked when it was bound: only their link may reset it.
    #[serde(default)]
    owners: Vec<String>,
}

const PRESENCE_TTL: u64 = 150;
const MAX_PRESENCE_DESCRIPTION_BYTES: usize = 64;
const MAX_PRESENCE_APP_FIELD_BYTES: usize = 192;
const MAX_RAW_PRESENCE_FIELD_BYTES: usize = 1024;

#[derive(Clone, Debug)]
struct OnlinePresence {
    /// 16-char uppercase hex title ID, or empty when online without a title.
    title: String,
    /// Optional sanitized UTF-8 description (max 64 bytes, control chars stripped).
    description: Option<String>,
    /// Optional opaque app field bytes (max 192 bytes, `nn::friends::UserPresence` app field).
    app_field: Option<Vec<u8>>,
    /// Unix seconds when this presence was set or refreshed.
    updated_at: u64,
    /// Unix seconds when this entry expires (`updated_at + PRESENCE_TTL`).
    until: u64,
}

struct App {
    db: JsonStore<Data>,
    keys: Keys,
    /// pid -> title id a game server saw them playing. In memory: stale after a restart anyway.
    presence: Mutex<HashMap<u64, String>>,
    /// pid -> until when they are in an online play session (`POST /api/presence` status 2).
    online_play: Mutex<HashMap<u64, u64>>,
    /// pid -> live presence reported by the player's own game or launcher (`POST /api/presence`).
    online: Mutex<HashMap<u64, OnlinePresence>>,
    /// Live lobby snapshots reported by game servers (lobbies.rs).
    lobbies: Mutex<lobbies::Lobbies>,
    internal_key: Option<String>,
    /// npln's internal `host:port` (`NPLN_INTERNAL_URL`), for Splatfest packs (splatfests.rs).
    npln: Option<String>,
    /// pid -> (window start, failed logins).
    login_failures: Mutex<HashMap<u64, (u64, u32)>>,
    /// Per `RateBucket`: client -> (window start, attempts).
    attempts: Mutex<[HashMap<IpAddr, (u64, u32)>; 4]>,
    /// Peers whose `X-Forwarded-For` is believed (`ACCOUNT_TRUSTED_PROXIES`; loopback by default).
    trusted_proxies: Vec<Net>,
    /// Always false: the public build keeps no email addresses (nalink.rs reads it).
    require_verified_email: bool,
    /// The website's address, for friend avatars (baas_friends.rs). Empty: the public build has none.
    base_url: String,
    /// What consoles say their users are doing, and what friends were last told (console_presence.rs).
    consoles: Mutex<console_presence::Consoles>,
    jku: String,
    secure_cookie: bool,
    /// Cloud saves, the store scsi serves too.
    saves: PathBuf,
}

impl App {
    /// Whether `pid` may try a password now: fewer than 10 wrong ones in 15 minutes.
    fn login_open(&self, pid: u64) -> bool {
        let t = now();
        let mut m = self.login_failures.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, (start, _)| t.abs_diff(*start) < LOGIN_WINDOW);
        m.get(&pid).is_none_or(|(_, n)| *n < LOGIN_FAILURES)
    }

    fn login_failed(&self, pid: u64) {
        let t = now();
        let mut m = self.login_failures.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, (start, _)| t.abs_diff(*start) < LOGIN_WINDOW);
        if !m.contains_key(&pid) && m.len() >= MAX_ATTEMPT_ENTRIES
            && let Some(oldest) = m.iter().min_by_key(|(_, (start, _))| *start).map(|(k, _)| *k)
        {
            m.remove(&oldest);
        }
        let e = m.entry(pid).or_insert((t, 0));
        e.1 = e.1.saturating_add(1);
    }

    fn trusted(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|n| n.contains(ip))
    }

    /// The client's IP. From a trusted proxy: the rightmost `X-Forwarded-For` entry that is not
    /// itself a trusted proxy (each proxy appends the address it saw). Otherwise the TCP peer.
    fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let peer = peer.to_canonical();
        if !self.trusted(peer) {
            return peer;
        }
        headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .filter_map(|s| s.trim().parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
            .rev()
            .find(|ip| !self.trusted(*ip))
            .unwrap_or(peer)
    }

    /// At most 10 sign-in attempts per client per minute.
    fn allow(&self, peer: IpAddr, headers: &HeaderMap) -> bool {
        self.allow_bucket(RateBucket::Auth, peer, headers, 10)
    }

    /// A console endpoint's limit per client. Skipped when the address is a proxy's that named no client: sni-router
    /// passes TLS on unopened, so everyone behind it would share one limit.
    fn allow_console(&self, bucket: RateBucket, peer: IpAddr, headers: &HeaderMap, limit: u32) -> bool {
        let ip = self.client_ip(peer, headers);
        if ip.is_loopback() || self.trusted(ip) {
            return true;
        }
        self.allow_bucket(bucket, peer, headers, limit)
    }

    /// Per-bucket rate limit for each client (60s window; an IPv6 /64 is one client), isolated per bucket and bounded.
    fn allow_bucket(&self, bucket: RateBucket, peer: IpAddr, headers: &HeaderMap, limit: u32) -> bool {
        let ip = client_net(self.client_ip(peer, headers));
        let t = now();
        let mut all = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        let m = &mut all[bucket as usize];
        m.retain(|_, (start, _)| t.abs_diff(*start) < 60);
        if !m.contains_key(&ip) && m.len() >= MAX_ATTEMPT_ENTRIES
            && let Some(oldest) = m.iter().min_by_key(|(_, (start, _))| *start).map(|(k, _)| *k)
        {
            m.remove(&oldest);
        }
        let e = m.entry(ip).or_insert((t, 0));
        e.1 = e.1.saturating_add(1);
        e.1 <= limit
    }
}

const MAX_ATTEMPT_ENTRIES: usize = 10_000;
/// Generous per-source cap for console endpoints when the real client IP is known.
pub(super) const CONSOLE_LIMIT_PER_MIN: u32 = 300;
/// Limit for creating brand-new unlinked device accounts per real client IP per minute.
pub(super) const DEVICE_CREATE_LIMIT_PER_MIN: u32 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(usize)]
#[allow(dead_code)] // OAuthToken: the public build's token endpoint is not limited separately
enum RateBucket {
    Auth = 0,
    OAuthToken = 1,
    Console = 2,
    DeviceCreate = 3,
}

type S = State<Arc<App>>;
type Fields = Form<HashMap<String, String>>;

fn field<'a>(f: &'a HashMap<String, String>, name: &str) -> &'a str {
    f.get(name).map(String::as_str).unwrap_or("")
}

pub async fn run() -> anyhow::Result<()> {
    let app = Arc::new(App {
        db: JsonStore::open(data_dir().join("accounts.json"))?,
        keys: Keys::load()?,
        presence: Mutex::default(),
        online_play: Mutex::default(),
        online: Mutex::default(),
        lobbies: Mutex::default(),
        internal_key: env_opt("RUSTENDO_INTERNAL_KEY"),
        npln: env_opt("NPLN_INTERNAL_URL").map(|u| u.trim_start_matches("http://").trim_end_matches('/').to_string()),
        login_failures: Mutex::default(),
        attempts: Mutex::default(),
        trusted_proxies: parse_nets("ACCOUNT_TRUSTED_PROXIES", &env("ACCOUNT_TRUSTED_PROXIES", "127.0.0.1,::1"))?,
        require_verified_email: false,
        base_url: String::new(),
        consoles: Mutex::default(),
        jku: env("BAAS_JWKS_URL", DEFAULT_JKU),
        // Off unless asked for: the page is usually opened over plain http://localhost.
        secure_cookie: env("ACCOUNT_SECURE_COOKIE", "false") == "true",
        saves: crate::scsi::saves_dir(),
    });
    if app.internal_key.is_none() {
        tracing::warn!("RUSTENDO_INTERNAL_KEY not set: /internal/* is disabled, so game servers cannot ask about accounts");
    }
    let sweeper = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(console_presence::SWEEP);
        loop {
            tick.tick().await;
            console_presence::sweep(&sweeper);
        }
    });
    let router = router(app)?;
    // The BaaS hosts need TLS with the redirected-hostname certificate (behind sni-router). The
    // sign-in page and app API are plain HTTP on loopback by default; game servers reach
    // `/internal/*` there too.
    let web = env("ACCOUNT_WEB_LISTEN", "127.0.0.1:8080");
    tracing::info!("sign in and create accounts at http://{web}/");
    tokio::try_join!(
        serve("account", router.clone(), env("ACCOUNT_LISTEN", "[::]:8002"), "ACCOUNT"),
        serve("website", router, web, "ACCOUNT_WEB"),
    )?;
    Ok(())
}

fn router(app: Arc<App>) -> anyhow::Result<Router> {
    let internal = Router::new()
        .route("/accounts/{pid}", get(internal_account))
        .route("/accounts/baas/{baas_id}", get(internal_account_by_baas))
        .route("/accounts/baas/{baas_id}/people", get(internal_people))
        .route("/blocks", get(internal_blocks))
        .route("/blocks/baas", get(internal_baas_blocks))
        .merge(met::internal_routes())
        .merge(lobbies::internal_routes())
        // Mii names nex-secure saw: kept by the full build for admin search only, so taken and dropped here.
        .route("/accounts/{pid}/mii-names", post(|| async { StatusCode::NO_CONTENT }))
        .route("/friends/{pid}", get(internal_friends))
        .route("/presence/{pid}", put(internal_presence).get(internal_presence_state))
        .route("/reports", post(internal_report).layer(DefaultBodyLimit::max(8 << 20)))
        .layer(middleware::from_fn_with_state(app.clone(), internal_guard));
    Ok(Router::new()
        // the built-in pages
        .route("/", get(home))
        .route("/login", post(page_login))
        .route("/register", post(page_register))
        .route("/logout", post(page_logout))
        .route("/friends", post(page_friends))
        .route("/country", post(page_country))
        .route("/oauth/authorize", get(authorize_page).post(authorize_answer))
        .route("/api/oauth/authorize", get(|req: Request| async move {
            Redirect::to(&format!("/oauth/authorize?{}", req.uri().query().unwrap_or("")))
        }))
        // OAuth for apps
        .route("/oauth/token", post(token))
        .route("/oauth/revoke", post(revoke))
        .route("/api/oauth/token", post(token))
        .route("/api/oauth/revoke", post(revoke))
        // app API
        .route("/api/me", get(userinfo))
        .route("/api/oauth/userinfo", get(userinfo))
        .route("/api/game/id-token", get(game_id_token))
        .route("/api/nex-token", get(nex_token).post(nex_token))
        .route("/api/developers/network-config", get(network_config))
        .route("/api/online-status", get(online_status))
        .route("/api/presence", post(set_presence))
        .route("/api/friends", get(friends).post(friend_add))
        .route("/api/friends/request", post(friend_add))
        .route("/api/friends/accept", post(friend_accept))
        .route("/api/friends/remove", post(friend_remove))
        .route("/api/friends/decline", post(friend_decline))
        .route("/api/friends/block", post(friend_block))
        .route("/api/friends/unblock", post(friend_unblock))
        .route("/api/friends/blocked", get(friends_blocked))
        .route("/api/friends/settings", post(friend_settings))
        .merge(met::routes())
        .merge(splatfests::routes())
        .route("/api/status/live", get(|| async { Json(json!({ "games": [] })) }))
        // shortcut: nex-secure does not tell the account service who is in which session yet.
        .route("/api/my-lobby", get(my_lobby))
        .route("/api/saves", get(saves_list))
        .route(
            "/api/saves/{application_id}",
            get(save_get).put(save_put).delete(save_delete).layer(DefaultBodyLimit::max(crate::scsi::max_save_bytes()?)),
        )
        .merge(bcat::routes())
        .merge(tls_pins::routes())
        // Everything else under /api/ belongs to the Rustendo website (admin, email, Discord, 2FA,
        // developer apps, site content): not part of this build.
        .route("/api/{*rest}", any(not_in_public_build))
        // console account system
        .route("/1.0.0/application/token", post(baas_application_token))
        .route("/1.0.0/login", post(baas_login))
        .route("/1.0.0/internal_certificates", get(internal_jwks))
        .route("/.well-known/jwks.json", get(jwks))
        // the console's own account link (custom firmware), and the bootstrap it waits on
        .merge(nalink::routes())
        .merge(vermillion::routes())
        .merge(npln::routes())
        .merge(baas_friends::routes())
        .nest("/internal", internal)
        .fallback(nalink::log_unknown)
        .method_not_allowed_fallback(nalink::log_wrong_method)
        .layer(middleware::from_fn(nalink::log_request))
        // Holds the Penne push frontline (fro-) open before route matching, whatever path it uses.
        .layer(middleware::from_fn_with_state(app.clone(), penne::frontline_intercept))
        .with_state(app))
}

async fn not_in_public_build() -> ApiError {
    err(StatusCode::NOT_IMPLEMENTED, "not_in_public_build")
}

// ---------- accounts and sessions ----------

fn valid_username(u: &str) -> bool {
    (3..=16).contains(&u.len()) && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

async fn hash_password(password: String) -> anyhow::Result<String> {
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut rand_core::OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| anyhow::anyhow!("hash password: {e}"))
    })
    .await?
}

async fn verify_password(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
    })
    .await
    .unwrap_or(false)
}

async fn create_account(app: &App, username: &str, password: String) -> ApiResult<u64> {
    let username = username.trim().to_string();
    if !valid_username(&username) {
        return Err(err(StatusCode::BAD_REQUEST, "username must be 3-16 letters, digits, _ or -"));
    }
    if !(8..=128).contains(&password.len()) {
        return Err(err(StatusCode::BAD_REQUEST, "password must be 8-128 characters"));
    }
    let password_hash = hash_password(password).await?;
    app.db.write(|d| {
        if d.by_name(&username).is_some() {
            return Err(err(StatusCode::CONFLICT, "that username is taken"));
        }
        let pid = d.next_pid.max(FIRST_PID);
        d.next_pid = pid + 1;
        let friend_code = d.new_friend_code();
        d.accounts.insert(pid, Account {
            pid,
            username,
            password_hash,
            baas_id: format!("{:016x}", random_u64()),
            baas_password: random_token(30),
            created: now(),
            friend_code,
            banned: false,
            locked: false,
            restrictions: BTreeSet::new(),
            country: default_country(),
            email: String::new(),
            email_verified: true,
            two_factor: NoTwoFactor,
            avatar: Avatar::default(),
        });
        Ok(pid)
    })?
}

async fn check_login(app: &App, username: &str, password: String) -> ApiResult<u64> {
    let found = app.db.read(|d| d.by_name(username).map(|a| (a.pid, a.password_hash.clone(), a.locked)));
    let wrong = || err(StatusCode::UNAUTHORIZED, "wrong username or password");
    let Some((pid, hash, locked)) = found else { return Err(wrong()) };
    if !app.login_open(pid) {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many wrong passwords for this account, wait 15 minutes"));
    }
    if !verify_password(password, hash).await {
        app.login_failed(pid);
        return Err(wrong());
    }
    if locked {
        return Err(err(StatusCode::FORBIDDEN, "this account is locked"));
    }
    Ok(pid)
}

fn cookie_token(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::COOKIE)?.to_str().ok()?.split(';').find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

fn set_cookie(app: &App, token: &str, max_age: u64) -> (header::HeaderName, String) {
    let secure = if app.secure_cookie { "; Secure" } else { "" };
    (header::SET_COOKIE, format!("{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"))
}

fn new_cookie_session(app: &App, pid: u64) -> ApiResult<(header::HeaderName, String)> {
    let token = random_token(32);
    app.db.write(|d| {
        let t = now();
        d.sessions.retain(|_, s| s.exp > t);
        d.sessions.insert(token_key(&token), Session { pid, exp: t + SESSION_TTL, kind: SessionKind::Cookie, client_id: String::new() });
    })?;
    Ok(set_cookie(app, &token, SESSION_TTL))
}

/// The signed-in account: an app's `Authorization: Bearer` access token, else the page cookie.
/// Each token works only as its own kind (a cookie value is no bearer token, and back).
fn signed_in(app: &App, headers: &HeaderMap) -> ApiResult<u64> {
    let (token, kind) = match bearer(headers) {
        Some(t) => (Some(t), SessionKind::Access),
        None => (cookie_token(headers), SessionKind::Cookie),
    };
    token
        .and_then(|t| app.db.read(|d| d.sessions.get(&token_key(t)).filter(|s| s.kind == kind && s.exp > now()).map(|s| s.pid)))
        .filter(|pid| app.db.read(|d| d.accounts.contains_key(pid)))
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "not signed in"))
}

/// met.rs asks for a scope; every app here has every scope.
fn current_for(app: &App, headers: &HeaderMap, _scope: &str) -> ApiResult<u64> {
    signed_in(app, headers)
}

/// Apps only (Bearer access token): a cookie would let any page the player visits use it.
fn app_pid(app: &App, headers: &HeaderMap) -> ApiResult<u64> {
    if bearer(headers).is_none() {
        return Err(err(StatusCode::UNAUTHORIZED, "app access token required"));
    }
    signed_in(app, headers)
}

// ---------- the built-in pages ----------

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} - Rustendo</title><style>
body{{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a;background:#fafafa}}
@media(prefers-color-scheme:dark){{body{{color:#eee;background:#161616}}input{{background:#222;color:#eee;border-color:#555}}}}
form{{margin:.5rem 0}}input{{font:inherit;padding:.3rem .5rem;border:1px solid #aaa;border-radius:4px}}
button{{font:inherit;padding:.3rem .8rem;cursor:pointer}}code{{font-size:1.05em;user-select:all}}
.err{{color:#c62828}}table{{border-collapse:collapse}}td{{padding:.2rem .8rem .2rem 0}}
</style></head><body><h1>{title}</h1>{body}</body></html>"#
    ))
}

/// Sign-in and sign-up forms; `next` is where to go after (an authorize request).
fn login_forms(error: &str, next: &str) -> String {
    let error = if error.is_empty() { String::new() } else { format!(r#"<p class="err">{}</p>"#, esc(error)) };
    let next = esc(next);
    format!(
        r#"{error}<h2>Sign in</h2><form method="post" action="/login"><input type="hidden" name="next" value="{next}">
<input name="username" placeholder="Username" autocomplete="username" required> <input name="password" type="password" placeholder="Password" autocomplete="current-password" required> <button>Sign in</button></form>
<h2>Create an account</h2><form method="post" action="/register"><input type="hidden" name="next" value="{next}">
<input name="username" placeholder="Username (3-16)" autocomplete="username" required> <input name="password" type="password" placeholder="Password (8+)" autocomplete="new-password" required> <button>Create</button></form>"#
    )
}

async fn home(State(app): S, headers: HeaderMap) -> Html<String> {
    home_page(&app, &headers, "")
}

fn home_page(app: &App, headers: &HeaderMap, error: &str) -> Html<String> {
    // Everyone signed in now (console awake, launcher or game server) and every account.
    let counts = format!("<p><small>{} signed in now, {} accounts.</small></p>", console_presence::signed_in(app).len(), app.db.read(|d| d.accounts.len()));
    let Some(pid) = signed_in(app, headers).ok().filter(|_| bearer(headers).is_none()) else {
        return page("Rustendo", &(login_forms(error, "/") + &counts));
    };
    let body = app.db.read(|d| {
        let a = &d.accounts[&pid];
        let name = |p: &u64| match (d.accounts.get(p), d.code_for(pid, *p)) {
            (None, _) => "?".into(),
            (Some(x), code) if code.is_empty() => esc(&x.username),
            (Some(x), code) => format!("{} ({code})", esc(&x.username)),
        };
        let button = |p: u64, action: &str, label: &str| {
            format!(r#"<form method="post" action="/friends" style="display:inline"><input type="hidden" name="pid" value="{p}"><button name="action" value="{action}">{label}</button></form>"#)
        };
        let rows = |items: Vec<(u64, String)>| if items.is_empty() { "<p>None.</p>".to_string() } else {
            format!("<table>{}</table>", items.into_iter().map(|(p, buttons)| format!("<tr><td>{}</td><td>{buttons}</td></tr>", name(&p))).collect::<String>())
        };
        let friends = rows(d.friends_of(pid).into_iter().map(|p| (p, button(p, "remove", "Remove"))).collect());
        let incoming = rows(d.requests.iter().filter(|r| r.1 == pid).map(|r| (r.0, button(r.0, "accept", "Accept") + &button(r.0, "remove", "Decline"))).collect());
        let outgoing = rows(d.requests.iter().filter(|r| r.0 == pid).map(|r| (r.1, button(r.1, "remove", "Cancel"))).collect());
        let error = if error.is_empty() { String::new() } else { format!(r#"<p class="err">{}</p>"#, esc(error)) };
        format!(
            r#"<p>Signed in as <b>{user}</b>. Friend code <code>{code}</code>.</p>
<form method="post" action="/logout"><button>Sign out</button></form>
<h2>Console sign-in</h2><p>Enter these in your console or emulator's Rustendo account settings:</p>
<table><tr><td>BaaS ID</td><td><code>{baas_id}</code></td></tr><tr><td>Password</td><td><code>{baas_password}</code></td></tr></table>
<p>Or link a console user from the console's own Nintendo Account screen with this username and password.</p>
<h2>Country</h2><form method="post" action="/country"><input name="country" value="{country}" maxlength="2" size="3" pattern="[A-Za-z]{{2}}" required> <button>Save</button> <small>Two-letter code (GB, US, FR…), shown as your flag in games.</small></form>
<h2>Friends</h2>{error}<form method="post" action="/friends"><input name="friend_code" placeholder="SW-1234-5678-9012" required> <button name="action" value="add">Add friend</button></form>
{friends}<h3>Requests for you</h3>{incoming}<h3>Sent</h3>{outgoing}"#,
            user = esc(&a.username), code = format_code(&a.friend_code), baas_id = a.baas_id, baas_password = a.baas_password,
            country = esc(&a.country),
        )
    });
    page("Rustendo", &(body + &counts))
}

/// Only local paths: never an open redirect to another site.
fn safe_next(next: &str) -> &str {
    if next.starts_with('/') && !next.starts_with("//") && !next.contains('\\') { next } else { "/" }
}

fn signed_in_redirect(cookie: (header::HeaderName, String), next: &str) -> Response {
    ([cookie], Redirect::to(safe_next(next))).into_response()
}

async fn page_login(State(app): S, Form(f): Fields) -> Response {
    let next = field(&f, "next");
    match check_login(&app, field(&f, "username"), field(&f, "password").to_string()).await.and_then(|pid| new_cookie_session(&app, pid)) {
        Ok(cookie) => signed_in_redirect(cookie, next),
        Err(e) => (e.0, page("Rustendo", &login_forms(&e.1, next))).into_response(),
    }
}

async fn page_register(State(app): S, Form(f): Fields) -> Response {
    let next = field(&f, "next");
    match create_account(&app, field(&f, "username"), field(&f, "password").to_string()).await.and_then(|pid| new_cookie_session(&app, pid)) {
        Ok(cookie) => signed_in_redirect(cookie, next),
        Err(e) => (e.0, page("Rustendo", &login_forms(&e.1, next))).into_response(),
    }
}

async fn page_logout(State(app): S, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(t) = cookie_token(&headers) {
        app.db.write(|d| d.sessions.remove(&token_key(t)))?;
    }
    Ok(([set_cookie(&app, "", 0)], Redirect::to("/")).into_response())
}

/// The home page's friend buttons: `action` add (`friend_code`), accept or remove (`pid`).
async fn page_friends(State(app): S, headers: HeaderMap, Form(f): Fields) -> Response {
    let Ok(me) = signed_in(&app, &headers) else { return Redirect::to("/").into_response() };
    let t = Target { friend_code: field(&f, "friend_code").into(), pid: field(&f, "pid").parse().ok() };
    let action = field(&f, "action").to_string();
    let done = app.db.write(|d| {
        let other = d.target(me, &t)?;
        match action.as_str() {
            "add" => d.add_friend(me, other, t.pid.is_some()).map(drop),
            "accept" if d.requests.contains(&(other, me)) => d.make_friends(me, other),
            "remove" => {
                d.remove_friend(me, other);
                Ok(())
            }
            _ => Err(err(StatusCode::BAD_REQUEST, "nothing to do")),
        }
    });
    match done {
        Ok(Ok(())) => Redirect::to("/").into_response(),
        Ok(Err(e)) => (e.0, home_page(&app, &headers, &e.1)).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

/// The home page's country form: `country`, an ISO 3166-1 alpha-2 code (`us` is taken as `US`).
async fn page_country(State(app): S, headers: HeaderMap, Form(f): Fields) -> Response {
    let Some(pid) = signed_in(&app, &headers).ok().filter(|_| bearer(&headers).is_none()) else { return Redirect::to("/").into_response() };
    let Some(country) = country_code(field(&f, "country")) else {
        return (StatusCode::BAD_REQUEST, home_page(&app, &headers, "Country must be a two-letter code, like GB.")).into_response();
    };
    match app.db.write(|d| d.accounts.get_mut(&pid).map(|a| a.country = country)) {
        Ok(_) => Redirect::to("/").into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

// ---------- OAuth for apps (authorization code + PKCE S256) ----------

/// Only an app on this computer may receive the code: `http://127.0.0.1:<port>/…` or
/// `http://localhost:<port>/…`.
fn loopback_redirect(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("http://127.0.0.1:").or_else(|| uri.strip_prefix("http://localhost:")) else {
        return false;
    };
    let port_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    uri.len() <= 256
        && (1..=5).contains(&port_len)
        && rest[port_len..].starts_with('/')
        && !uri.contains(|c: char| c.is_whitespace() || c.is_control() || matches!(c, '#' | '@' | '\\'))
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// The checked parts of an authorize request; `Err` is the message to show (never redirected to).
fn authorize_request(q: &HashMap<String, String>) -> Result<(), &'static str> {
    if field(q, "client_id").is_empty() || field(q, "client_id").len() > 128 {
        return Err("the app sent no client_id");
    }
    if !loopback_redirect(field(q, "redirect_uri")) {
        return Err("this server only signs in apps on this computer (a http://127.0.0.1 or http://localhost redirect)");
    }
    if field(q, "code_challenge_method") != "S256" || field(q, "code_challenge").len() != 43 {
        return Err("the app must use PKCE with S256");
    }
    Ok(())
}

/// The OAuth parameters carried through the page's forms.
fn hidden_fields(q: &HashMap<String, String>) -> String {
    ["client_id", "redirect_uri", "state", "scope", "code_challenge", "code_challenge_method"]
        .iter()
        .map(|k| format!(r#"<input type="hidden" name="{k}" value="{}">"#, esc(field(q, k))))
        .collect()
}

async fn authorize_page(State(app): S, headers: HeaderMap, req: Request) -> Response {
    let q: HashMap<String, String> = Query::try_from_uri(req.uri()).map(|Query(q)| q).unwrap_or_default();
    if let Err(e) = authorize_request(&q) {
        return (StatusCode::BAD_REQUEST, page("Sign-in request not valid", &format!("<p>{e}</p>"))).into_response();
    }
    let client = esc(field(&q, "client_id"));
    let Some(pid) = signed_in(&app, &headers).ok().filter(|_| bearer(&headers).is_none()) else {
        let here = format!("/oauth/authorize?{}", req.uri().query().unwrap_or(""));
        return page(&format!("Sign in to {client}"), &login_forms("", &here)).into_response();
    };
    let user = app.db.read(|d| esc(&d.accounts[&pid].username));
    let body = format!(
        r#"<p><b>{client}</b> wants to use your Rustendo account <b>{user}</b>: your profile, friends, presence, cloud saves and game sign-in.</p>
<form method="post" action="/oauth/authorize">{fields}<button name="answer" value="allow">Allow</button> <button name="answer" value="deny">Deny</button></form>"#,
        fields = hidden_fields(&q),
    );
    page("Allow this app?", &body).into_response()
}

async fn authorize_answer(State(app): S, headers: HeaderMap, Form(f): Fields) -> Response {
    if let Err(e) = authorize_request(&f) {
        return (StatusCode::BAD_REQUEST, page("Sign-in request not valid", &format!("<p>{e}</p>"))).into_response();
    }
    // Page cookie only (SameSite=Strict, so other sites cannot post this form for the player).
    let Some(pid) = signed_in(&app, &headers).ok().filter(|_| bearer(&headers).is_none()) else {
        return Redirect::to("/").into_response();
    };
    let redirect_uri = field(&f, "redirect_uri");
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let state = percent_encode(field(&f, "state"));
    if field(&f, "answer") != "allow" {
        return Redirect::to(&format!("{redirect_uri}{sep}error=access_denied&state={state}")).into_response();
    }
    let code = random_token(32);
    let saved = app.db.write(|d| {
        let t = now();
        d.oauth_codes.retain(|_, c| c.exp > t);
        let c = Code { pid, client_id: field(&f, "client_id").into(), redirect_uri: redirect_uri.into(), challenge: field(&f, "code_challenge").into(), exp: t + CODE_TTL };
        d.oauth_codes.insert(token_key(&code), c);
    });
    match saved {
        Ok(()) => Redirect::to(&format!("{redirect_uri}{sep}code={code}&state={state}")).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

fn issue(d: &mut Data, pid: u64, client_id: &str) -> Value {
    let (access, refresh, t) = (random_token(32), random_token(32), now());
    d.sessions.retain(|_, s| s.exp > t);
    d.sessions.insert(token_key(&access), Session { pid, exp: t + ACCESS_TTL, kind: SessionKind::Access, client_id: client_id.into() });
    d.sessions.insert(token_key(&refresh), Session { pid, exp: t + REFRESH_TTL, kind: SessionKind::Refresh, client_id: client_id.into() });
    json!({ "access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL, "refresh_token": refresh, "scope": "identity friends presence saves game" })
}

fn grant_error() -> ApiError {
    err(StatusCode::BAD_REQUEST, "invalid_grant")
}

/// `grant_type=authorization_code` (code, code_verifier, redirect_uri, client_id) or
/// `grant_type=refresh_token` (refresh_token, client_id).
async fn token(State(app): S, Form(f): Fields) -> ApiResult<Json<Value>> {
    let client_id = field(&f, "client_id").to_string();
    let suspended = |d: &Data, pid: u64| d.accounts.get(&pid).is_none_or(|a| a.banned || a.locked);
    match field(&f, "grant_type") {
        "authorization_code" => {
            let verifier = field(&f, "code_verifier");
            if !(43..=128).contains(&verifier.len()) {
                return Err(grant_error());
            }
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            app.db.write(|d| {
                // Removed before checking: a code is used once, right or wrong.
                let c = d.oauth_codes.remove(&token_key(field(&f, "code"))).ok_or_else(grant_error)?;
                if c.exp <= now() || c.client_id != client_id || c.redirect_uri != field(&f, "redirect_uri") || !ct_eq(&c.challenge, &challenge) {
                    return Err(grant_error());
                }
                if suspended(d, c.pid) {
                    return Err(err(StatusCode::FORBIDDEN, "this account is suspended"));
                }
                Ok(Json(issue(d, c.pid, &client_id)))
            })?
        }
        "refresh_token" => app.db.write(|d| {
            let old = &token_key(field(&f, "refresh_token"));
            let s = d.sessions.get(old).filter(|s| s.kind == SessionKind::Refresh && s.exp > now() && s.client_id == client_id).ok_or_else(grant_error)?;
            let pid = s.pid;
            d.sessions.remove(old); // rotation: each refresh token works once
            if suspended(d, pid) {
                return Err(err(StatusCode::FORBIDDEN, "this account is suspended"));
            }
            Ok(Json(issue(d, pid, &client_id)))
        })?,
        _ => Err(err(StatusCode::BAD_REQUEST, "unsupported_grant_type")),
    }
}

/// RFC 7009: ends the app sign-in a refresh (or access) token belongs to. Always 200.
async fn revoke(State(app): S, Form(f): Fields) -> ApiResult<StatusCode> {
    let key = token_key(field(&f, "token"));
    app.db.write(|d| {
        if let Some(s) = d.sessions.get(&key).filter(|s| s.kind != SessionKind::Cookie) {
            let (pid, client) = (s.pid, s.client_id.clone());
            d.sessions.retain(|_, x| !(x.pid == pid && x.client_id == client && x.kind != SessionKind::Cookie));
        }
    })?;
    Ok(StatusCode::OK)
}

// ---------- app API ----------

async fn userinfo(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let pid = signed_in(&app, &headers)?;
    app.db.read(|d| {
        let a = d.accounts.get(&pid).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "not signed in"))?;
        Ok(Json(json!({
            "pid": a.pid, "username": a.username, "display_name": a.username, "created": a.created,
            "friend_code": format_code(&a.friend_code), "npln_account_id": a.baas_id, "avatar": no_avatar(),
            // `account.country` is where MK8-online reads it.
            "country": a.country, "account": { "country": a.country },
        })))
    })
}

/// Who an app's token plays as, with a fresh id_token for game servers.
struct GameIdentity {
    pid: u64,
    baas_id: String,
    username: String,
    friend_code: String,
    id_token: String,
}

fn game_identity(app: &App, headers: &HeaderMap) -> ApiResult<GameIdentity> {
    let pid = app_pid(app, headers)?;
    let client_id = app.db.read(|d| bearer(headers).and_then(|t| d.sessions.get(&token_key(t))).map(|s| s.client_id.clone())).unwrap_or_default();
    let (baas_id, username, friend_code, banned) = app
        .db
        .read(|d| d.accounts.get(&pid).map(|a| (a.baas_id.clone(), a.username.clone(), format_code(&a.friend_code), a.banned || a.locked)))
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "not signed in"))?;
    if banned {
        return Err(err(StatusCode::FORBIDDEN, "this account is suspended"));
    }
    let id_token = app.keys.sign(&Claims::new("id_token", &baas_id, &client_id, TOKEN_TTL, Some(pid)), Some(&app.jku))?;
    Ok(GameIdentity { pid, baas_id, username, friend_code, id_token })
}

/// The game's BaaS id_token for the account behind an app's access token (as BaaS login gives a
/// console), plus the nickname for the app to show.
async fn game_id_token(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let g = game_identity(&app, &headers)?;
    Ok(Json(json!({ "id_token": g.id_token, "expires_in": TOKEN_TTL, "nickname": g.username })))
}

async fn nex_token(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let g = game_identity(&app, &headers)?;
    Ok(Json(json!({
        "nex_token": g.id_token, "pid": g.pid, "username": g.username, "friend_code": g.friend_code,
        "expires_in": TOKEN_TTL, "npln_account_id": g.baas_id,
    })))
}

#[derive(Deserialize)]
struct Game {
    game: Option<String>,
}

/// Where the game connects: `NPLN_SERVER_HOST` (sni-router's :443), `NPLN_NAT_HOST` (nncs) and
/// the CA the game trusts there (`NPLN_CA_FILE`, else `<data>/certs/ca.pem`).
/// `?game=mk8dx` (Mario Kart 8 Deluxe, NEX): `MK8DX_SERVER_HOST` (nex-auth behind sni-router) and
/// `MK8DX_NAT_HOST`, each falling back to the NPLN one, since one host usually serves both games.
async fn network_config(State(app): S, headers: HeaderMap, Query(q): Query<Game>) -> ApiResult<Json<Value>> {
    signed_in(&app, &headers)?;
    let prefix = match q.game.as_deref() {
        None | Some("mkw") => "NPLN",
        Some("mk8dx") => "MK8DX",
        Some(_) => return Err(err(StatusCode::NOT_FOUND, "unknown game")),
    };
    let host = |name: &str, default: &str| env_opt(&format!("{prefix}_{name}")).unwrap_or_else(|| env(&format!("NPLN_{name}"), default));
    let ca_file = env_opt("NPLN_CA_FILE").map_or_else(|| data_dir().join("certs").join("ca.pem"), PathBuf::from);
    let ca_pem = std::fs::read_to_string(&ca_file).map_err(|e| {
        tracing::error!("network-config: cannot read {}: {e}", ca_file.display());
        err(StatusCode::SERVICE_UNAVAILABLE, "online play is not set up on this server")
    })?;
    Ok(Json(json!({
        "server_host": host("SERVER_HOST", "127.0.0.1"),
        "nat_host": host("NAT_HOST", "127.0.0.2"),
        "ca_pem": ca_pem,
    })))
}

/// Asked with the game token itself (the id_token): may this account go online now.
async fn online_status(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let claims = bearer(&headers).and_then(|t| app.keys.verify(t, "id_token")).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid game token"))?;
    let reason = app.db.read(|d| match claims.pid.and_then(|p| d.accounts.get(&p)) {
        None => Some("unknown"),
        Some(a) if a.banned || a.locked => Some("suspended"),
        Some(_) => None,
    });
    Ok(Json(match reason {
        None => json!({ "allow": true }),
        Some(r) => json!({ "allow": false, "reason": r }),
    }))
}

#[derive(Deserialize)]
struct PresenceUpdate {
    /// 0 offline, 1 online, 2 in an online play session.
    status: u32,
    /// Title being played (hex).
    #[serde(default)]
    app_id: String,
    /// Optional status description (UTF-8, max 64 bytes after control-char stripping).
    #[serde(default)]
    description: Option<String>,
    /// Optional Base64-encoded opaque app field (decoded max 192 bytes).
    #[serde(default)]
    app_field: Option<String>,
}

fn parse_presence_description(raw: Option<&str>) -> ApiResult<Option<String>> {
    let Some(s) = raw else { return Ok(None) };
    if s.len() > MAX_RAW_PRESENCE_FIELD_BYTES {
        return Err(err(StatusCode::BAD_REQUEST, "description must be at most 64 bytes"));
    }
    let cleaned: String = s.chars().filter(|c| !c.is_control()).collect();
    if cleaned.len() > MAX_PRESENCE_DESCRIPTION_BYTES {
        return Err(err(StatusCode::BAD_REQUEST, "description must be at most 64 bytes"));
    }
    if cleaned.trim().is_empty() { Ok(None) } else { Ok(Some(cleaned)) }
}

fn parse_presence_app_field(raw: Option<&str>) -> ApiResult<Option<Vec<u8>>> {
    let Some(s) = raw.filter(|s| !s.is_empty()) else { return Ok(None) };
    if s.len() > MAX_RAW_PRESENCE_FIELD_BYTES {
        return Err(err(StatusCode::BAD_REQUEST, "app_field must be at most 192 bytes"));
    }
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| err(StatusCode::BAD_REQUEST, "app_field is not valid base64"))?;
    if bytes.len() > MAX_PRESENCE_APP_FIELD_BYTES {
        return Err(err(StatusCode::BAD_REQUEST, "app_field must be at most 192 bytes"));
    }
    if bytes.is_empty() { Ok(None) } else { Ok(Some(bytes)) }
}

/// `{status, app_id, description?, app_field?}` from the player's game: 1 online, 2 while in an
/// online play session. The game posts it every minute, so a session it never closes (a crash) ends
/// 150 s after the last post.
async fn set_presence(State(app): S, headers: HeaderMap, Json(p): Json<PresenceUpdate>) -> ApiResult<StatusCode> {
    let pid = signed_in(&app, &headers)?;
    let description = parse_presence_description(p.description.as_deref())?;
    let app_field = parse_presence_app_field(p.app_field.as_deref())?;
    let title = p.app_id.chars().filter(char::is_ascii_hexdigit).take(16).collect::<String>();
    let title = console_presence::valid_app_id(&title).map(|s| s.to_ascii_uppercase()).unwrap_or_default();
    if p.status >= 1 {
        let t = now();
        let prev_in_play = app.online_play.lock().unwrap().get(&pid).is_some_and(|until| *until > t);
        {
            let mut m = app.online.lock().unwrap();
            // Unchanged presence keeps when it was set, so friends see how long it has lasted.
            let updated_at = m
                .get(&pid)
                .filter(|old| old.until > t && old.title == title && old.description == description && old.app_field == app_field && prev_in_play == (p.status == 2))
                .map_or(t, |old| old.updated_at);
            m.insert(pid, OnlinePresence { title, description, app_field, updated_at, until: t + PRESENCE_TTL });
        }
        let mut play = app.online_play.lock().unwrap();
        if p.status == 2 {
            play.insert(pid, t + PRESENCE_TTL);
        } else {
            play.remove(&pid);
        }
    } else {
        app.online.lock().unwrap().remove(&pid);
        app.online_play.lock().unwrap().remove(&pid);
    }
    console_presence::refresh(&app, pid);
    Ok(StatusCode::NO_CONTENT)
}

async fn friends(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let pid = signed_in(&app, &headers)?;
    let (friend_pids, incoming_pids, outgoing_pids, visible_friends) = app.db.read(|d| {
        let friend_pids = d.friends_of(pid);
        let incoming_pids: Vec<u64> = d.requests.iter().filter(|r| r.1 == pid).map(|r| r.0).collect();
        let outgoing_pids: Vec<u64> = d.requests.iter().filter(|r| r.0 == pid).map(|r| r.1).collect();
        let visible_friends: BTreeSet<u64> = friend_pids
            .iter()
            .copied()
            .filter(|&f| !d.blocks.contains(&(pid, f)) && !d.blocks.contains(&(f, pid)) && console_presence::visible(d, f, pid))
            .collect();
        (friend_pids, incoming_pids, outgoing_pids, visible_friends)
    });
    let presences: HashMap<u64, console_presence::FriendPresence> = visible_friends.into_iter().map(|p| (p, console_presence::effective(&app, p))).collect();
    Ok(Json(app.db.read(|d| {
        let user = |p: u64| {
            let (name, baas_id) = d.accounts.get(&p).map_or_else(|| ("?".into(), String::new()), |a| (a.username.clone(), a.baas_id.clone()));
            let code = d.code_for(pid, p);
            // baas_id: what the friend's console announces in games; ACNH and NPLN games match friends by it.
            // Presence only for friends whose privacy settings and blocks allow it; requests get none.
            let fp = presences.get(&p);
            let presence = match fp {
                Some(x) => json!({
                    "status": x.status, "app_id": x.app_id,
                    "description": x.description, "app_field": x.app_field, "updated_at": x.updated_at,
                }),
                None => json!({ "status": 0, "app_id": "", "description": null, "app_field": null, "updated_at": null }),
            };
            json!({ "pid": p, "username": name, "friend_code": code, "baas_id": baas_id, "npln_account_id": baas_id, "avatar": no_avatar(),
                    "playing": fp.and_then(|x| x.playing.as_deref()), "online_play": fp.is_some_and(|x| x.online_play),
                    "presence": presence })
        };
        let incoming: Vec<_> = incoming_pids.into_iter().map(user).collect();
        let outgoing: Vec<_> = outgoing_pids.into_iter().map(user).collect();
        json!({
            "friends": friend_pids.into_iter().map(user).collect::<Vec<_>>(),
            "requests": incoming, "sent": outgoing,
            "incoming": incoming, "outgoing": outgoing,
            "receive_requests": d.takes_requests(pid),
        })
    })))
}

#[derive(Deserialize)]
struct Target {
    /// `SW-1234-5678-9012`; dashes, spaces and the `SW` prefix are optional.
    #[serde(default)]
    friend_code: String,
    /// Or the account's pid.
    #[serde(default)]
    pid: Option<u64>,
}

/// `{friend_code}` or `{pid}` -> `{status, friend, already}`: a request, or friends at once when
/// they had asked first.
async fn friend_add(State(app): S, headers: HeaderMap, Json(t): Json<Target>) -> ApiResult<Json<Value>> {
    let me = signed_in(&app, &headers)?;
    app.db.write(|d| {
        let other = d.target(me, &t)?;
        let already = d.add_friend(me, other, t.pid.is_some())?;
        let a = &d.accounts[&other];
        let friend = json!({ "pid": a.pid, "username": a.username, "friend_code": d.code_for(me, other), "npln_account_id": a.baas_id });
        Ok(Json(json!({ "status": if already { "friends" } else { "requested" }, "friend": friend, "already": already })))
    })?
}

async fn friend_block(State(app): S, headers: HeaderMap, Json(t): Json<Target>) -> ApiResult<Json<Value>> {
    let me = signed_in(&app, &headers)?;
    app.db.write(|d| {
        let other = d.target(me, &t)?;
        d.block(me, other)
    })??;
    Ok(Json(json!({ "status": "blocked" })))
}

async fn friend_unblock(State(app): S, headers: HeaderMap, Json(t): Json<Target>) -> ApiResult<Json<Value>> {
    let me = signed_in(&app, &headers)?;
    app.db.write(|d| {
        let other = d.target(me, &t)?;
        d.unblock(me, other);
        Ok::<_, ApiError>(())
    })??;
    Ok(Json(json!({ "status": "unblocked" })))
}

/// Those the caller blocks, without presence (the two are not friends) or friend code.
async fn friends_blocked(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = signed_in(&app, &headers)?;
    let blocked: Vec<Value> = app.db.read(|d| {
        d.blocked_by(me)
            .iter()
            .filter_map(|p| d.accounts.get(p))
            .map(|a| json!({ "pid": a.pid, "username": a.username, "npln_account_id": a.baas_id, "avatar": no_avatar(), "badge": null }))
            .collect()
    });
    Ok(Json(json!({ "blocked": blocked })))
}

#[derive(Deserialize)]
struct FriendSettings {
    receive_requests: bool,
}

/// The console's own "receive friend requests" setting. Requests already here stay.
async fn friend_settings(State(app): S, headers: HeaderMap, Json(s): Json<FriendSettings>) -> ApiResult<Json<Value>> {
    let me = signed_in(&app, &headers)?;
    app.db.write(|d| d.baas_profiles.entry(me).or_default().permissions.insert("friendRequestReception".into(), json!(s.receive_requests)))?;
    Ok(Json(json!({ "receive_requests": s.receive_requests })))
}

async fn friend_accept(State(app): S, headers: HeaderMap, Json(t): Json<Target>) -> ApiResult<Json<Value>> {
    let me = signed_in(&app, &headers)?;
    app.db.write(|d| {
        let other = d.target(me, &t)?;
        if !d.requests.contains(&(other, me)) {
            return Err(err(StatusCode::NOT_FOUND, "no request from that user"));
        }
        d.make_friends(me, other)
    })??;
    Ok(Json(json!({ "status": "friends" })))
}

/// Unfriends, declines an incoming request, or cancels an outgoing one.
async fn friend_remove(State(app): S, headers: HeaderMap, Json(t): Json<Target>) -> ApiResult<Json<Value>> {
    let me = signed_in(&app, &headers)?;
    app.db.write(|d| {
        let other = d.target(me, &t)?;
        d.remove_friend(me, other);
        Ok::<_, ApiError>(())
    })??;
    Ok(Json(json!({ "status": "removed" })))
}

async fn friend_decline(State(app): S, headers: HeaderMap, Json(t): Json<Target>) -> ApiResult<StatusCode> {
    let me = signed_in(&app, &headers)?;
    let Some(other) = t.pid else { return Err(err(StatusCode::BAD_REQUEST, "pid required")) };
    if !app.db.write(|d| d.requests.remove(&(other, me)))? {
        return Err(err(StatusCode::BAD_REQUEST, "no request from that user"));
    }
    Ok(StatusCode::OK)
}

// ---------- cloud saves (scsi.rs's store, for apps) ----------

async fn saves_list(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    crate::scsi::list_saves(&app.saves, app_pid(&app, &headers)?).await
}

async fn save_get(State(app): S, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<Vec<u8>> {
    crate::scsi::get_save(&app.saves, app_pid(&app, &headers)?, &id).await
}

async fn save_put(State(app): S, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> ApiResult<StatusCode> {
    crate::scsi::put_save(&app.saves, app_pid(&app, &headers)?, &id, &headers, body).await
}

async fn save_delete(State(app): S, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<StatusCode> {
    crate::scsi::delete_save(&app.saves, app_pid(&app, &headers)?, &id).await
}

// ---------- BaaS (console account system) ----------

/// Device auth token -> application access token.
async fn baas_application_token(State(app): S, Form(f): Fields) -> ApiResult<Json<Value>> {
    let device = app
        .keys
        .verify(field(&f, "assertion"), "device_auth_token")
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid device token"))?;
    let token = app.keys.sign(&Claims::new("baas_app", &device.sub, &device.aud, TOKEN_TTL, None), None)?;
    // BaaS replies in camelCase; snake_case here is a 200 the console cannot parse (2124-3121).
    Ok(Json(json!({ "accessToken": token, "tokenType": "Bearer", "expiresIn": TOKEN_TTL })))
}

/// BaaS user login -> id_token for game servers. Takes the id + password the page shows, or a
/// console device account made by `POST /1.0.0/users` (nalink.rs).
async fn baas_login(State(app): S, ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>, uri: axum::http::Uri, headers: HeaderMap, Form(f): Fields) -> Result<Json<Value>, Response> {
    if !app.allow_console(RateBucket::Console, peer.ip(), &headers, CONSOLE_LIMIT_PER_MIN) {
        return Err(baas_friends::fail(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "Too many requests", &uri));
    }
    let _client = bearer(&headers)
        .and_then(|t| app.keys.verify(t, "baas_app"))
        .ok_or_else(|| baas_friends::fail(StatusCode::UNAUTHORIZED, "invalid_token", "Invalid Token", &uri))?;
    let (id, password) = (field(&f, "id"), field(&f, "password"));
    let page = app.db.read(|d| {
        d.accounts.values().find(|a| a.baas_id.eq_ignore_ascii_case(id) && ct_eq(&a.baas_password, password)).map(|a| (Some(a.pid), a.baas_id.clone(), a.created))
    });
    let mut limited = false;
    let can_create = || {
        limited = !app.allow_console(RateBucket::DeviceCreate, peer.ip(), &headers, DEVICE_CREATE_LIMIT_PER_MIN);
        !limited
    };
    let Some((pid, user_id, created)) = page.or_else(|| nalink::device_login(&app, id, password, can_create)) else {
        return Err(if limited {
            baas_friends::fail(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "Too many requests", &uri)
        } else {
            baas_friends::fail(StatusCode::BAD_REQUEST, "invalid_device_account", "Invalid Device Account", &uri)
        });
    };
    let app_auth = field(&f, "appAuthNToken");
    let verified_app = if app_auth.is_empty() { None } else { app.keys.verify_app_auth_token(app_auth) };
    let app_meta = verified_app.as_ref().map(|(ai, av)| (ai.as_str(), av.as_str()));
    let mut reply = nalink::login_reply_for_app(&app, pid, &user_id, id, created, &uri, app_meta)?;
    // Keep the accepted OpenPak user shape for every linked /login (with or without appAuthNToken).
    if pid.is_some() {
        let user = &mut reply["user"];
        if let Some(fields) = user.as_object_mut() {
            fields.remove("presence");
        }
        user["nicknameUpdatedAt"] = user["updatedAt"].clone();
        for group in ["self", "favoriteFriends", "friends", "foaf", "everyone"] {
            user["extras"][group]["playLog"] = json!("");
        }
        user["extras"]["friends"]["isChatActivated"] = json!(true);
        user["extras"]["friends"]["isChatInvitable"] = json!(true);
        // A game signing in asks here whether the player may go online (BAAS-Server wiki, `summary`).
        if verified_app.is_some() {
            reply["summary"] = json!({ "nintendo": { "hasMembership": true } });
        }
    }
    tracing::info!(target: "nalink", has_app_token = !app_auth.is_empty(), app_auth_valid = verified_app.is_some(),
        pid = ?pid, has_nx_account = reply["user"]["extras"]["self"]["nxAccount"].is_string(),
        "baas: login");
    Ok(reply)
}

async fn jwks(State(app): S) -> Json<Value> {
    Json(app.keys.jwks.clone())
}

async fn internal_jwks(State(app): S) -> Json<Value> {
    // Serve both the default kid (used by game_identity ID tokens) and BAAS_ACC_KID (grant-2 access tokens).
    let mut set = app.keys.jwks.clone();
    if let (Some(arr), Some(acc)) = (set["keys"].as_array_mut(), app.keys.jwks_for(nalink::BAAS_ACC_KID)["keys"].get(0).cloned()) {
        arr.push(acc);
    }
    Json(set)
}

// ---------- internal (game servers) ----------

/// `/internal/*` needs `X-Internal-Key: $RUSTENDO_INTERNAL_KEY`; answers 404 otherwise so the
/// API does not reveal itself. Keep it off the public internet too.
async fn internal_guard(State(app): S, req: Request, next: Next) -> Response {
    let given = req.headers().get("x-internal-key").and_then(|v| v.to_str().ok());
    match (&app.internal_key, given) {
        (Some(key), Some(given)) if ct_eq(key, given) => next.run(req).await,
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn internal_account(State(app): S, Path(pid): Path<u64>) -> ApiResult<Json<Value>> {
    app.db
        .read(|d| d.accounts.get(&pid).map(|a| Json(json!({
            "pid": a.pid, "username": a.username, "baas_id": a.baas_id,
            "banned": a.banned, "locked": a.locked, "restrictions": a.restrictions,
            // No Discord link in the public build: cloud saves are always on.
            "cloud_saves": true,
            "dream_banned": a.restrictions.contains("acnh.dream"),
        }))))
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such account"))
}

/// `internal_account` by `baas_id`: npln knows a player only as its NPLN user, `u-<baas_id>`.
async fn internal_account_by_baas(State(app): S, Path(baas_id): Path<String>) -> ApiResult<Json<Value>> {
    let pid = app.db.read(|d| d.accounts.values().find(|a| a.baas_id.eq_ignore_ascii_case(&baas_id)).map(|a| a.pid));
    internal_account(State(app), Path(pid.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such account"))?)).await
}

/// `{friends, blocked}`: the `baas_id`s of an account's friends and of those it blocks, for npln.
async fn internal_people(State(app): S, Path(baas_id): Path<String>) -> ApiResult<Json<Value>> {
    app.db
        .read(|d| {
            let pid = d.accounts.values().find(|a| a.baas_id.eq_ignore_ascii_case(&baas_id))?.pid;
            let ids = |pids: Vec<u64>| pids.iter().filter_map(|p| Some(d.accounts.get(p)?.baas_id.to_ascii_lowercase())).collect::<Vec<_>>();
            Some(Json(json!({ "friends": ids(d.friends_of(pid)), "blocked": ids(d.blocked_by(pid)) })))
        })
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such account"))
}

/// `{blocks: [[who blocks, who is blocked]]}` by pid, for the game servers' matchmaking.
/// shortcut: every account's, asked every few seconds; ask by player once there are 100 000s of blocks.
async fn internal_blocks(State(app): S) -> Json<Value> {
    Json(json!({ "blocks": app.db.read(|d| d.blocks.clone()) }))
}

/// The same by `baas_id`, for npln's matchmaking.
async fn internal_baas_blocks(State(app): S) -> Json<Value> {
    let blocks = app.db.read(|d| {
        let id = |pid: &u64| Some(d.accounts.get(pid)?.baas_id.to_ascii_lowercase());
        d.blocks.iter().filter_map(|(a, b)| Some((id(a)?, id(b)?))).collect::<Vec<_>>()
    });
    Json(json!({ "blocks": blocks }))
}

async fn internal_friends(State(app): S, Path(pid): Path<u64>) -> Json<Value> {
    Json(json!({ "friends": app.db.read(|d| d.friends_of(pid)) }))
}

#[derive(Deserialize)]
struct PresenceReq {
    /// Title being played; null means offline.
    title_id: Option<String>,
    /// With null: the title the player left. Then they are only cleared if still in it, as the
    /// game they switched to may have reported first. Absent: cleared whatever they play.
    #[serde(default)]
    left: Option<String>,
}

/// `{state}`: 0 offline, 1 playing something, 2 in an online play session (NookLink, acnh-api).
/// `GET /api/my-lobby`: the caller's current lobby from game server syncs, without private fields.
async fn my_lobby(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = signed_in(&app, &headers)?;
    let lobby = app.lobbies.lock().unwrap_or_else(|e| e.into_inner()).for_player(me, now());
    let Some(lobby) = lobby else {
        return Ok(Json(json!({ "in_lobby": false })));
    };
    let members: Vec<Value> = app.db.read(|d| {
        lobby.members.iter().map(|&pid| json!({ "pid": pid, "username": d.accounts.get(&pid).map_or_else(|| "?".into(), |a| a.username.clone()) })).collect()
    });
    let mut out = json!({
        "in_lobby": true, "lobby_id": lobby.lobby_id, "title_id": lobby.title_id, "host_pid": lobby.host_pid,
        "is_host": lobby.host_pid == Some(me), "players": lobby.members.len(), "max_players": lobby.max_players,
        "joinable": lobby.joinable, "members": members,
    });
    if let Some(code) = lobby.code {
        out["code"] = json!(code);
    }
    Ok(Json(out))
}

async fn internal_presence_state(State(app): S, Path(pid): Path<u64>) -> Json<Value> {
    let claim = console_presence::current(&app, pid);
    let session = claim.state == console_presence::State::Playing;
    Json(json!({ "state": if claim.app_id.is_empty() { 0 } else if session { 2 } else { 1 } }))
}

async fn internal_presence(State(app): S, Path(pid): Path<u64>, Json(p): Json<PresenceReq>) -> StatusCode {
    internal_presence_set(&app, pid, p);
    console_presence::refresh(&app, pid);
    StatusCode::NO_CONTENT
}

fn internal_presence_set(app: &App, pid: u64, p: PresenceReq) {
    let mut m = app.presence.lock().unwrap();
    match p.title_id {
        Some(t) => {
            m.insert(pid, t);
        }
        None => {
            if p.left.as_ref().is_none_or(|left| m.get(&pid).is_some_and(|now| now.eq_ignore_ascii_case(left))) {
                m.remove(&pid);
            }
        }
    }
}

/// A player report from a game server -> `{id}`. Kept as sent (screenshot included) in the
/// accounts document; the public build has no review queue.
async fn internal_report(State(app): S, Json(mut r): Json<Value>) -> ApiResult<Json<Value>> {
    let id = random_u64() >> 12;
    r["id"] = json!(id);
    r["created"] = json!(now());
    tracing::info!("report {id}: {} {} about {}", r["game"], r["kind"], r["target_pid"]);
    app.db.write(|d| d.reports.push(r))?;
    Ok(Json(json!({ "id": id })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    fn test_app() -> (Router, Arc<App>) {
        let dir = std::env::temp_dir().join(format!("rustendo-public-account-{}", random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let app = Arc::new(App {
            db: JsonStore::open_file(dir.join("accounts.json")).unwrap(),
            keys: Keys::from_file(&dir.join("k.pem")).unwrap(),
            presence: Mutex::default(),
            online_play: Mutex::default(),
            online: Mutex::default(),
            lobbies: Mutex::default(),
            internal_key: Some("k3y".into()),
            npln: None,
            login_failures: Mutex::default(),
            attempts: Mutex::default(),
            trusted_proxies: parse_nets("test", "127.0.0.1,::1").unwrap(),
            require_verified_email: false,
            base_url: String::new(),
            consoles: Mutex::default(),
            jku: DEFAULT_JKU.into(),
            secure_cookie: false,
            saves: dir.join("saves"),
        });
        let router = router(app.clone()).unwrap().layer(axum::extract::connect_info::MockConnectInfo(PeerAddr(std::net::SocketAddr::from(([127, 0, 0, 1], 1)))));
        (router, app)
    }

    async fn call(r: &Router, req: axum::http::Request<Body>) -> (StatusCode, HeaderMap, String) {
        let res = r.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    fn form(uri: &str, body: &str, cookie: Option<&str>) -> axum::http::Request<Body> {
        let mut b = axum::http::Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b.body(Body::from(body.to_string())).unwrap()
    }

    fn cookie_of(h: &HeaderMap) -> String {
        h[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn browser_sign_in_gives_an_app_the_game_token() {
        let (r, app) = test_app();
        // Sign up on the page, carried through to the authorize request.
        let verifier = "v".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let authorize = format!("/oauth/authorize?client_id=launcher&redirect_uri=http%3A%2F%2F127.0.0.1%3A5000%2Fcb&state=s1&code_challenge={challenge}&code_challenge_method=S256");
        let (status, _, body) = call(&r, axum::http::Request::get(&authorize).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Create an account"), "signed out: the sign-in forms");
        let next = percent_encode(&authorize);
        let (status, h, _) = call(&r, form("/register", &format!("username=alice&password=hunter222&next={next}"), None)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(h[header::LOCATION], authorize.as_str());
        let cookie = cookie_of(&h);

        // Allow -> code at the loopback redirect.
        let fields = format!("client_id=launcher&redirect_uri=http%3A%2F%2F127.0.0.1%3A5000%2Fcb&state=s1&code_challenge={challenge}&code_challenge_method=S256&answer=allow");
        let (status, h, _) = call(&r, form("/oauth/authorize", &fields, Some(&cookie))).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let loc = h[header::LOCATION].to_str().unwrap();
        assert!(loc.starts_with("http://127.0.0.1:5000/cb?code=") && loc.ends_with("&state=s1"), "{loc}");
        let code = loc.split("code=").nth(1).unwrap().split('&').next().unwrap();

        // Code -> tokens; a wrong verifier or a second use fails.
        let swap = |v: &str| format!("grant_type=authorization_code&client_id=launcher&redirect_uri=http%3A%2F%2F127.0.0.1%3A5000%2Fcb&code={code}&code_verifier={v}");
        let (status, _, body) = call(&r, form("/oauth/token", &swap(&verifier), None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tokens: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(call(&r, form("/oauth/token", &swap(&verifier), None)).await.0, StatusCode::BAD_REQUEST, "codes work once");

        // Access token -> id_token the game servers accept.
        let access = tokens["access_token"].as_str().unwrap();
        let get = |uri: &str| axum::http::Request::get(uri).header(header::AUTHORIZATION, format!("Bearer {access}")).body(Body::empty()).unwrap();
        let (status, _, body) = call(&r, get("/api/game/id-token")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id_token = serde_json::from_str::<Value>(&body).unwrap()["id_token"].as_str().unwrap().to_string();
        let claims = app.keys.verify(&id_token, "id_token").unwrap();
        assert_eq!(claims.pid, Some(FIRST_PID));
        assert_eq!(claims.aud, "launcher");

        // A cookie is no app token; website-only API is stubbed.
        let by_cookie = axum::http::Request::get("/api/game/id-token").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        assert_eq!(call(&r, by_cookie).await.0, StatusCode::UNAUTHORIZED);
        let (status, _, body) = call(&r, get("/api/admin/users")).await;
        assert_eq!((status, body.contains("not_in_public_build")), (StatusCode::NOT_IMPLEMENTED, true));

        // Refresh rotates.
        let refresh = tokens["refresh_token"].as_str().unwrap();
        let again = format!("grant_type=refresh_token&client_id=launcher&refresh_token={refresh}");
        assert_eq!(call(&r, form("/oauth/token", &again, None)).await.0, StatusCode::OK);
        assert_eq!(call(&r, form("/oauth/token", &again, None)).await.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn authorize_refuses_remote_redirects_and_plain_pkce() {
        let (r, _) = test_app();
        let c = "c".repeat(43);
        for q in [
            format!("client_id=x&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&code_challenge={c}&code_challenge_method=S256"),
            format!("client_id=x&redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcb&code_challenge={c}&code_challenge_method=plain"),
            format!("redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcb&code_challenge={c}&code_challenge_method=S256"),
        ] {
            let (status, h, _) = call(&r, axum::http::Request::get(format!("/oauth/authorize?{q}")).body(Body::empty()).unwrap()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{q}");
            assert!(h.get(header::LOCATION).is_none(), "never redirected to");
        }
        assert_eq!(safe_next("//evil.example"), "/");
        assert_eq!(safe_next("https://evil.example"), "/");
        assert_eq!(safe_next("/oauth/authorize?x=1"), "/oauth/authorize?x=1");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn console_login_friends_and_internal_api() {
        let (r, app) = test_app();
        let a = create_account(&app, "alice", "hunter222".into()).await.ok().unwrap();
        let b = create_account(&app, "bob", "hunter222".into()).await.ok().unwrap();
        assert!(create_account(&app, "ALICE", "hunter222".into()).await.is_err(), "names are case-blind");
        let (code_b, baas_id, baas_pw) = app.db.read(|d| (d.accounts[&b].friend_code.clone(), d.accounts[&a].baas_id.clone(), d.accounts[&a].baas_password.clone()));

        // Friends through the page's buttons.
        let (_, h, _) = call(&r, form("/login", "username=alice&password=hunter222&next=/", None)).await;
        let ca = cookie_of(&h);
        let (_, h, _) = call(&r, form("/login", "username=bob&password=hunter222&next=/", None)).await;
        let cb = cookie_of(&h);
        assert_eq!(call(&r, form("/friends", &format!("action=add&friend_code={}", format_code(&code_b)), Some(&ca))).await.0, StatusCode::SEE_OTHER);
        assert_eq!(call(&r, form("/friends", &format!("action=accept&pid={a}"), Some(&cb))).await.0, StatusCode::SEE_OTHER);
        let (_, _, page) = call(&r, axum::http::Request::get("/").header(header::COOKIE, &ca).body(Body::empty()).unwrap()).await;
        assert!(page.contains(&baas_id) && page.contains("bob ("), "console details and the friend");

        // Console: device token -> app token -> BaaS login.
        let device = app.keys.sign(&Claims::new("device_auth_token", "dev", "app", 60, None), None).unwrap();
        let (_, _, body) = call(&r, form("/1.0.0/application/token", &format!("assertion={device}"), None)).await;
        let app_token = serde_json::from_str::<Value>(&body).unwrap()["accessToken"].as_str().unwrap().to_string();
        let login = axum::http::Request::post("/1.0.0/login")
            .header(header::AUTHORIZATION, format!("Bearer {app_token}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("id={baas_id}&password={baas_pw}")))
            .unwrap();
        let (status, _, body) = call(&r, login).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id_token = serde_json::from_str::<Value>(&body).unwrap()["idToken"].as_str().unwrap().to_string();
        assert_eq!(app.keys.verify(&id_token, "id_token").unwrap().pid, Some(a));

        // Game servers: key needed, then friends and account.
        let internal = |uri: &str, key: &str| axum::http::Request::get(uri).header("x-internal-key", key).body(Body::empty()).unwrap();
        assert_eq!(call(&r, internal(&format!("/internal/friends/{a}"), "nope")).await.0, StatusCode::NOT_FOUND);
        let (_, _, body) = call(&r, internal(&format!("/internal/friends/{a}"), "k3y")).await;
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["friends"], json!([b]));
        let (_, _, body) = call(&r, internal(&format!("/internal/accounts/{a}"), "k3y")).await;
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["cloud_saves"], json!(true));
        // npln asks by baas_id before ghost and leaderboard uploads.
        let (_, _, body) = call(&r, internal(&format!("/internal/accounts/baas/{}", baas_id.to_ascii_uppercase()), "k3y")).await;
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["pid"], json!(a));
        assert_eq!(call(&r, internal("/internal/accounts/baas/0000000000000000", "k3y")).await.0, StatusCode::NOT_FOUND);
        let report = axum::http::Request::post("/internal/reports")
            .header("x-internal-key", "k3y")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"game":"acnh","kind":"design","target_pid":1}"#))
            .unwrap();
        let (status, _, body) = call(&r, report).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(app.db.read(|d| d.reports.len()), 1);
    }

    /// The console's own link flow: new BaaS user, sign-in page, code -> NA tokens, users/me, link,
    /// then a game-server id_token carrying the account's pid. Also the country setting.
    #[tokio::test(flavor = "multi_thread")]
    async fn console_account_link_and_country() {
        let (r, app) = test_app();
        let (_, h, _) = call(&r, form("/register", "username=alice&password=password1&next=/", None)).await;
        let cookie = cookie_of(&h);
        let pid = app.db.read(|d| d.by_name("alice").unwrap().pid);
        let json_of = |b: &str| serde_json::from_str::<Value>(b).unwrap();
        let bearer_req = |method: &str, uri: &str, token: &str, body: String| {
            axum::http::Request::builder().method(method).uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body)).unwrap()
        };

        let device = app.keys.sign(&Claims::new("device_auth_token", "device", "8f849b5d34778d8e", 60, None), None).unwrap();
        let (_, _, body) = call(&r, form("/1.0.0/application/token", &format!("assertion={device}"), None)).await;
        let anon = json_of(&body)["accessToken"].as_str().unwrap().to_string();
        let (s, _, body) = call(&r, bearer_req("POST", "/1.0.0/users", &anon, String::new())).await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
        let user = json_of(&body);
        let (dev_id, dev_pw) = (user["deviceAccounts"][0]["id"].as_str().unwrap(), user["deviceAccounts"][0]["password"].as_str().unwrap());
        let login = format!("id={dev_id}&password={dev_pw}");
        let (s, _, body) = call(&r, bearer_req("POST", "/1.0.0/login", &anon, login.clone())).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let unlinked = json_of(&body);
        assert_eq!(app.keys.verify(unlinked["idToken"].as_str().unwrap(), "id_token").unwrap().pid, None, "no pid before linking");

        // Unlinked GET keeps createdAt (case-insensitive id), and PATCH keeps createdAt without echoing unstored permissions.
        let unlinked_id = unlinked["user"]["id"].as_str().unwrap();
        let unlinked_tok = unlinked["accessToken"].as_str().unwrap();
        let expected_created = unlinked["user"]["createdAt"].as_u64().unwrap();
        assert!(expected_created > 0);
        let (s, _, body) = call(&r, bearer_req("GET", &format!("/1.0.0/users/{}", unlinked_id.to_ascii_uppercase()), unlinked_tok, String::new())).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert_eq!(json_of(&body)["createdAt"].as_u64(), Some(expected_created));
        let patch = json!([
            {"op": "replace", "path": "/permissions/personalAnalytics", "value": true},
            {"op": "replace", "path": "/permissions/presence", "value": "SELF"}
        ]);
        let mut req = bearer_req("PATCH", &format!("/1.0.0/users/{unlinked_id}"), unlinked_tok, patch.to_string());
        req.headers_mut().insert(header::CONTENT_TYPE, "application/json-patch+json".parse().unwrap());
        let (s, _, body) = call(&r, req).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let patched = json_of(&body);
        assert_eq!(patched["createdAt"].as_u64(), Some(expected_created));
        assert_eq!(patched["permissions"]["presence"], "FRIENDS");

        // Sign-in page: a web redirect is refused, a wrong password shows the page again.
        let q = "client_id=75fe236362ff5f8b&redirect_uri=nintendo%3A%2F%2Faccount.nx.sys&response_type=code&scope=nx&state=xyz";
        let evil = q.replace("nintendo%3A%2F%2Faccount.nx.sys", "https%3A%2F%2Fevil.example");
        assert_eq!(call(&r, form(&format!("/connect/1.0.0/authorize?{evil}"), "username=alice&password=password1", None)).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&r, form(&format!("/connect/1.0.0/authorize?{q}"), "username=alice&password=nope", None)).await.0, StatusCode::UNAUTHORIZED);
        let (_, h, _) = call(&r, form(&format!("/connect/1.0.0/authorize?{q}"), "username=alice&password=password1", None)).await;
        let location = h[header::LOCATION].to_str().unwrap().to_string();
        assert!(location.starts_with("nintendo://account.nx.sys?code=") && location.ends_with("&state=xyz"), "{location}");
        let code = location.split("code=").nth(1).unwrap().split('&').next().unwrap();

        let swap = format!("grant_type=authorization_code&code={code}&client_id=75fe236362ff5f8b&device_authentication_token={device}");
        let (s, _, body) = call(&r, form("/connect/1.0.0/api/token", &swap, None)).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let na = json_of(&body);
        assert_eq!(call(&r, form("/connect/1.0.0/api/token", &swap, None)).await.0, StatusCode::BAD_REQUEST, "code is one use");
        let me = axum::http::Request::get("/2.0.0/users/me").header(header::AUTHORIZATION, format!("Bearer {}", na["access_token"].as_str().unwrap()));
        let (s, _, body) = call(&r, me.body(Body::empty()).unwrap()).await;
        assert_eq!((s, json_of(&body)["nickname"].as_str().map(str::to_string)), (StatusCode::OK, Some("alice".into())));

        // Link with the user token; then login carries the account's pid.
        let link = format!("idp=nintendoAccount&idToken={}", na["id_token"].as_str().unwrap());
        let user_id = unlinked["user"]["id"].as_str().unwrap();
        assert_eq!(call(&r, bearer_req("POST", &format!("/1.0.0/users/{user_id}/link"), &anon, link.clone())).await.0, StatusCode::UNAUTHORIZED, "needs a user token");
        let (s, _, body) = call(&r, bearer_req("POST", &format!("/1.0.0/users/{user_id}/link"), unlinked["accessToken"].as_str().unwrap(), link)).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let (_, _, body) = call(&r, bearer_req("POST", "/1.0.0/login", &anon, login.clone())).await;
        assert_eq!(app.keys.verify(json_of(&body)["idToken"].as_str().unwrap(), "id_token").unwrap().pid, Some(pid));
        let t_now = now() as i64;
        let app_token = app.keys.sign_value(&json!({
            "iss": "aauth-lp1.ndas.srv.nintendo.net",
            "typ": "application_auth_token",
            "iat": t_now,
            "exp": t_now + 3600,
            "nintendo": {"ai": "0100000000001014", "av": "00000000"}
        }), None, None).unwrap();
        let title_login = format!("{login}&appAuthNToken={app_token}");
        let (_, _, body) = call(&r, bearer_req("POST", "/1.0.0/login", &anon, title_login.clone())).await;
        let linked = json_of(&body);
        assert_eq!(app.keys.verify(linked["idToken"].as_str().unwrap(), "id_token").unwrap().pid, Some(pid));
        let id_payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(linked["idToken"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap()).unwrap();
        assert_eq!(id_payload["nintendo"]["ai"], "0100000000001014");
        assert_eq!(id_payload["nintendo"]["av"], "00000000");

        // A tampered appAuthNToken payload must be rejected and fall back to the default ai/av.
        let mut parts = app_token.split('.').collect::<Vec<_>>();
        let forged = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({
            "iss": "aauth-lp1.ndas.srv.nintendo.net",
            "typ": "application_auth_token",
            "iat": t_now,
            "exp": t_now + 3600,
            "nintendo": {"ai": "FORGED", "av": "99999999"}
        })).unwrap());
        parts[1] = &forged;
        let forged_login = format!("{login}&appAuthNToken={}", parts.join("."));
        let (_, _, body) = call(&r, bearer_req("POST", "/1.0.0/login", &anon, forged_login)).await;
        let forged_reply = json_of(&body);
        let forged_id_payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(forged_reply["idToken"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap()).unwrap();
        assert_eq!(forged_id_payload["nintendo"]["ai"], "0100f8f0000a2000");
        assert_eq!(forged_id_payload["nintendo"]["av"], "0033");
        assert!(forged_reply.get("summary").is_none());
        assert!(app.keys.verify_baas_access(linked["accessToken"].as_str().unwrap(), "https://e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com").is_some());
        let (s, _, body) = call(&r, axum::http::Request::get("/1.0.0/internal_certificates").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        let jwks_kids: Vec<String> = json_of(&body)["keys"].as_array().unwrap().iter().filter_map(|k| k["kid"].as_str().map(str::to_string)).collect();
        let default_kid = app.keys.jwks["keys"][0]["kid"].as_str().unwrap().to_string();
        assert!(jwks_kids.contains(&default_kid), "internal_certificates must include default kid");
        assert!(jwks_kids.contains(&nalink::BAAS_ACC_KID.to_string()), "internal_certificates must include BAAS_ACC_KID");
        assert_eq!(linked["summary"]["nintendo"]["hasMembership"], true);
        assert_eq!(linked["user"]["extras"]["self"], json!({"playLog": ""}));
        let path = format!("/1.0.0/users/{}", linked["user"]["id"].as_str().unwrap());
        let patch = json!([{"op":"replace", "path":"/extras/self/nxAccount", "value":"test-profile"}]);
        let mut req = bearer_req("PATCH", &path, linked["accessToken"].as_str().unwrap(), patch.to_string());
        req.headers_mut().insert(header::CONTENT_TYPE, "application/json-patch+json".parse().unwrap());
        assert_eq!(call(&r, req).await.0, StatusCode::OK);
        let (_, _, body) = call(&r, bearer_req("POST", "/1.0.0/login", &anon, title_login)).await;
        let uploaded = json_of(&body);
        assert_eq!(uploaded["user"]["extras"]["self"]["nxAccount"], "test-profile");
        assert_eq!(uploaded["user"]["extras"]["self"]["isMediaUploaded"], true);

        // Country: UK until changed on the home page; bad codes are refused.
        assert_eq!(app.db.read(|d| d.accounts[&pid].country.clone()), "GB");
        assert_eq!(call(&r, form("/country", "country=GBR", Some(&cookie))).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&r, form("/country", "country=fr", Some(&cookie))).await.0, StatusCode::SEE_OTHER);
        assert_eq!(app.db.read(|d| d.accounts[&pid].country.clone()), "FR");
    }

    /// The vermillion gateway shares paths with `god.` (`/v1/accounts/{account}`): a method those
    /// routes do not take must still get the gateway's 200, never a 405.
    #[tokio::test(flavor = "multi_thread")]
    async fn vermillion_gateway_never_answers_an_error() {
        let (r, _) = test_app();
        let ask = |method: &str, host: &str, uri: &str| {
            call(&r, axum::http::Request::builder().method(method).uri(uri).header(header::HOST, host).body(Body::empty()).unwrap())
        };
        let gw = "gw.hac.lp1.vermillion.srv.nintendo.net";
        for (method, uri) in [
            ("POST", "/v1/accounts/notify"),
            ("POST", "/v1/accounts/notify-to-family"),
            ("GET", "/v1/accounts/devices"),
            ("POST", "/v1/accounts/config"),
            ("DELETE", "/v1/devices/abc"),
            ("GET", "/v1/devices"),
        ] {
            let (s, _, body) = ask(method, gw, uri).await;
            assert_eq!((s, serde_json::from_str::<Value>(&body).ok()), (StatusCode::OK, Some(json!({}))), "{method} {uri}");
        }
        for method in ["GET", "POST", "PUT"] {
            assert_eq!(ask(method, "god.hac.lp1.penne.srv.nintendo.net", "/v1/penne_ids").await.0, StatusCode::OK, "{method}");
        }
        assert_eq!(ask("PUT", "e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com", "/1.0.0/login").await.0, StatusCode::METHOD_NOT_ALLOWED);
    }

    /// Players met in a game are asked by pid and never see each other's friend code; strangers by pid
    /// are refused; a block ends it all and reaches the game servers.
    #[tokio::test(flavor = "multi_thread")]
    async fn players_met_blocks_and_hidden_codes() {
        let (r, app) = test_app();
        let mut cookies = Vec::new();
        for name in ["alice", "bob"] {
            let (_, h, _) = call(&r, form("/register", &format!("username={name}&password=password1&next=/"), None)).await;
            cookies.push(cookie_of(&h));
        }
        let pid = |name: &str| app.db.read(|d| d.by_name(name).unwrap().pid);
        let (a, b) = (pid("alice"), pid("bob"));
        let json_req = |method: &str, uri: &str, cookie: &str, body: Value| {
            axum::http::Request::builder().method(method).uri(uri).header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap()
        };
        let internal = |method: &str, uri: &str, body: Value| {
            axum::http::Request::builder().method(method).uri(uri).header("x-internal-key", "k3y")
                .header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap()
        };
        let json_of = |b: &str| serde_json::from_str::<Value>(b).unwrap();

        assert_eq!(call(&r, json_req("POST", "/api/friends", &cookies[0], json!({"pid": b}))).await.0, StatusCode::NOT_FOUND, "a stranger by pid");
        assert_eq!(call(&r, internal("POST", "/internal/met", json!({"title_id": "", "players": [a, b]}))).await.0, StatusCode::NO_CONTENT);
        let (_, _, body) = call(&r, axum::http::Request::get("/api/recent-players").header(header::COOKIE, &cookies[0]).body(Body::empty()).unwrap()).await;
        assert_eq!(json_of(&body)["players"][0]["pid"], json!(b));

        let (s, _, body) = call(&r, json_req("POST", "/api/friends", &cookies[0], json!({"pid": b}))).await;
        assert_eq!((s, json_of(&body)["friend"]["friend_code"].clone()), (StatusCode::OK, json!("")), "{body}");
        let (_, _, body) = call(&r, axum::http::Request::get("/api/friends").header(header::COOKIE, &cookies[1]).body(Body::empty()).unwrap()).await;
        let incoming = &json_of(&body)["incoming"][0];
        assert_eq!((incoming["pid"].clone(), incoming["friend_code"].clone()), (json!(a), json!("")));

        // Blocking ends the request; the blocked side cannot ask again, even by friend code.
        assert_eq!(call(&r, json_req("POST", "/api/friends/block", &cookies[1], json!({"pid": a}))).await.0, StatusCode::OK);
        let code = app.db.read(|d| format_code(&d.accounts[&b].friend_code));
        assert_eq!(call(&r, json_req("POST", "/api/friends", &cookies[0], json!({"friend_code": code}))).await.0, StatusCode::CONFLICT);
        let (_, _, body) = call(&r, internal("GET", "/internal/blocks", Value::Null)).await;
        assert_eq!(json_of(&body), json!({"blocks": [[b, a]]}));
        let (_, _, body) = call(&r, axum::http::Request::get("/api/friends/blocked").header(header::COOKIE, &cookies[1]).body(Body::empty()).unwrap()).await;
        assert_eq!(json_of(&body)["blocked"][0]["pid"], json!(a));
        assert_eq!(call(&r, json_req("POST", "/api/friends/unblock", &cookies[1], json!({"pid": a}))).await.0, StatusCode::OK);
        assert_eq!(app.db.read(|d| d.blocks.len()), 0);

    }

    /// Console limits count each client, not the proxy everyone comes through.
    #[test]
    fn console_limits_count_clients_not_proxies() {
        let (router, mut app) = test_app();
        drop(router);
        Arc::get_mut(&mut app).unwrap().trusted_proxies = parse_nets("", "127.0.0.1,172.18.0.0/16").unwrap();
        let allowed = |peer: &str, forwarded: Option<&str>| {
            let headers: HeaderMap = forwarded.map(|f| (axum::http::HeaderName::from_static("x-forwarded-for"), f.parse().unwrap())).into_iter().collect();
            (0..5).filter(|_| app.allow_console(RateBucket::Console, peer.parse().unwrap(), &headers, 3)).count()
        };
        // sni-router in a container of its own, or here: everyone comes from its address.
        assert_eq!((allowed("172.18.0.1", None), allowed("::ffff:172.18.0.1", None), allowed("127.0.0.1", None)), (5, 5, 5));
        // nginx names the client, and a direct one is its own.
        assert_eq!((allowed("172.18.0.1", Some("203.0.113.1")), allowed("203.0.113.2", None)), (3, 3));
        // A client cannot pass for a proxy, nor get a new limit with another address of its /64.
        assert_eq!(allowed("203.0.113.3", Some("172.18.0.1")), 3);
        assert_eq!((allowed("2001:db8::1", None), allowed("2001:db8::2", None), allowed("2001:db8:0:1::1", None)), (3, 0, 3));
    }

    /// Old unlinked device accounts and Penne password bindings go; linked and recent ones stay.
    #[test]
    fn unlinked_devices_and_penne_bindings_prune() {
        let t = now();
        let mut d = Data::default();
        d.device_accounts.insert("0000000000000001".into(), nalink::test_device_account(None, t - 8 * 86400));
        d.device_accounts.insert("0000000000000002".into(), nalink::test_device_account(Some(100), t - 30 * 86400));
        d.device_accounts.insert("0000000000000003".into(), nalink::test_device_account(None, t - 60));
        nalink::prune_unlinked_devices(&mut d, t);
        assert_eq!(d.device_accounts.keys().map(String::as_str).collect::<Vec<_>>(), ["0000000000000002", "0000000000000003"]);

        d.penne_passwords.insert("old".into(), PennePassword { hash: "h1".into(), seen: t - npln::PENNE_PASSWORD_TTL - 10, owners: vec![] });
        d.penne_passwords.insert("fresh".into(), PennePassword { hash: "h2".into(), seen: t - 10, owners: vec![] });
        npln::prune_penne_passwords(&mut d, t);
        assert!(!d.penne_passwords.contains_key("old") && d.penne_passwords.contains_key("fresh"));
    }

    /// The Splatfest admin routes take the internal key, nothing else.
    #[test]
    fn staff_routes_need_the_internal_key() {
        let (_, app) = test_app();
        let with = |key: Option<&str>| {
            let headers: HeaderMap = key.map(|k| (axum::http::HeaderName::from_static("x-internal-key"), k.parse().unwrap())).into_iter().collect();
            roles::allow(&app, &headers, "splatoon3.festivals").ok()
        };
        assert_eq!((with(None), with(Some("nope")), with(Some("k3y"))), (None, None, Some(0)));
    }
}
