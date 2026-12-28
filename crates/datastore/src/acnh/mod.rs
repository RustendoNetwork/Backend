//! Animal Crossing: New Horizons' own API (`api.hac.lp1.acbaa.srv.nintendo.net`): MessagePack
//! bodies over HTTPS, `Authorization: Bearer <token>`. Shapes follow a capture of the game (see
//! docs/acnh.md). Calls whose bodies were not captured answer the captured empty shape so the
//! game carries on; anything not mapped is logged with its size so a capture can fill it in.

use crate::{
    http::{ApiResult, bearer, err},
    keys::Keys,
    store::JsonStore,
    util::{ct_eq, data_dir, env, now, random_token, random_u64, token_key},
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::Arc,
};

mod acnl;
mod design_import;
mod dream_import;
mod game_data;
mod nooklink;
pub(crate) mod slumber;

/// ACNH's folder under `<data>`, and its name in DataStore URLs (none: see `datastore::scope`).
pub(crate) const GAME: &str = "acnh";

const TOKEN_TTL_MS: u64 = 24 * 3600 * 1000;

#[derive(Serialize, Deserialize)]
struct User {
    password: String,
    /// NEX pid of the Rustendo account the game signed in with.
    pid: u64,
    #[serde(default)]
    notification_token: String,
    /// The island this user lives on (`PUT /users/{id}/land`).
    #[serde(default)]
    land: Option<u64>,
    /// Creator ID and name for the Custom Designs Portal (`POST /design_players`).
    #[serde(default)]
    design_player: Option<(u64, String)>,
    /// Name and birthday (month, day) from `POST /users`, for NookLink.
    #[serde(default)]
    name: String,
    #[serde(default)]
    birthday: (u8, u8),
    /// Last sign-in (`auth_token`, seconds); 0 before this was kept.
    #[serde(default)]
    seen: u64,
    /// Happy Home Network designer (`POST /resort_planners`, `PUT /resort_planners/{id}/profile`).
    #[serde(default)]
    resort_planner: Option<ResortPlanner>,
    /// Taken off the website dashboard by the player; the next sign-in shows it again.
    #[serde(default)]
    hidden: bool,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct ResortPlanner {
    id: u64,
    name: String,
    gender: u8,
    grade: u32,
    promotion_color: u32,
    disclose_recommend: bool,
    registered_at: u64,
}

/// An uploaded design. Its binaries live in `<data>/acnh/designs/<id>/`.
#[derive(Serialize, Deserialize, Clone)]
struct Design {
    id: u64,
    owner: u64,
    created_at: u64,
    updated_at: u64,
    digest: String,
    /// Searchable fields of the meta (`mMtDNm`, `mMtPro`), kept here so a search reads no files.
    #[serde(default)]
    name: String,
    #[serde(default)]
    pro: bool,
    /// The meta's `mMtUse`: 99 for a normal design, 97 + its type for a Pro one (0: not read yet).
    #[serde(default)]
    usage: u8,
    /// An admin took it down: hidden from every list and download, its files deleted. The record
    /// stays so Rustendo's Creator ID parts don't shift and an import doesn't bring it back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    removed: bool,
    /// The dump file an imported design came from (`acnh-import-designs`); none for uploads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    /// The pattern whatever its name (`acnl::fingerprint`): an export matching a live design is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    /// The Rustendo account that exported it from ACPatterns (owned by the ACPatterns player).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exporter_pid: Option<u64>,
}

/// An uploaded dream (Dream Suite). Its id is the dream address (DA-xxxx-xxxx-xxxx); its meta
/// and island body live in `<data>/acnh/dreams/<id>/`.
#[derive(Serialize, Deserialize, Clone)]
struct Resort {
    id: u64,
    owner: u64,
    slot: u32,
    created_at: u64,
    updated_at: u64,
    /// SHA-1 of the body.
    digest: String,
    /// Place in the designer's own list (`PUT /resorts/orders`), first is 0.
    #[serde(default)]
    order: u32,
}

#[derive(Serialize, Deserialize)]
struct Dream {
    id: u64,
    owner: u64,
    /// The uploader's island (0 if none): one dream per island, kept across re-uploads.
    land: u64,
    created_at: u64,
    /// SHA-1 of the body, as captured.
    digest: String,
    size: u64,
    /// The meta's `mMtIsDiscloseRecommend`: listed in the Dream Suite's recommendations.
    recommend: bool,
    /// Secret part of this dream's upload URLs (`POST .../storage`); a new one per upload.
    #[serde(default)]
    upload_token: String,
}

/// An island, created by `POST /lands` when a save first goes online.
#[derive(Serialize, Deserialize)]
struct Land {
    password: String,
    pid: u64,
    name: String,
    display_id: u64,
    in_app_id: u64,
    region: u64,
    hemisphere: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct FriendRequest {
    id: u64,
    from: u64,
    to: u64,
    sent_at: u64,
    #[serde(with = "serde_bytes")]
    meta: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Card {
    id: u64,
    from: u64,
    to: u64,
    created_at: u64,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    meta: Vec<u8>,
    /// When the receiver took it into its mailbox (`message_cards/delete`). Kept, hidden from the
    /// receiver's lists, so a report about it can still show what it said.
    // shortcut: taken cards are never purged; add an expiry if the store grows too big.
    #[serde(default)]
    taken: Option<u64>,
}

#[derive(Default, Serialize, Deserialize)]
struct Data {
    /// ACNH user id -> user. The game picks the id and password; the first `auth_token` with a
    /// valid Rustendo id_token registers them.
    users: BTreeMap<u64, User>,
    #[serde(default)]
    lands: BTreeMap<u64, Land>,
    /// token -> (user id, expiry in ms)
    tokens: HashMap<String, (u64, u64)>,
    friend_requests: Vec<FriendRequest>,
    cards: Vec<Card>,
    /// Best-friend pairs, smaller id first.
    #[serde(default)]
    friends: Vec<(u64, u64)>,
    #[serde(default)]
    designs: Vec<Design>,
    #[serde(default)]
    dreams: Vec<Dream>,
    /// Happy Home Network homes, one per (owner, slot).
    #[serde(default)]
    resorts: Vec<Resort>,
    /// NookLink token -> (user id, expiry in ms). Kept apart from the game's tokens.
    #[serde(default)]
    web_tokens: HashMap<String, (u64, u64)>,
    /// ACNH user id -> Nook Points and the latest daily fortune (NookLink).
    #[serde(default)]
    fortunes: BTreeMap<u64, Fortune>,
    /// ACNH user id -> the design saved from NookLink's QR reader (`POST legacy_designs`).
    #[serde(default)]
    legacy_designs: BTreeMap<u64, LegacyDesign>,
    /// Account pid -> the island it created last, not yet given to a user. A save's first
    /// sign-in posts the island, then its first player, and never `PUT /users/{id}/land`.
    #[serde(default)]
    new_lands: HashMap<u64, u64>,
    /// Rewards waiting for a user's game (`GET /api/v1/rewards`), until it confirms them.
    #[serde(default)]
    rewards: Vec<Reward>,
    /// Token keys are SHA-256 hashes (`token_key`); false in data saved before that, hashed once
    /// at start so games stay signed in.
    #[serde(default)]
    tokens_hashed: bool,
}

/// A design read from QR codes in NookLink: one per user, a new one replaces it.
#[derive(Serialize, Deserialize, Clone)]
struct LegacyDesign {
    id: u64,
    /// The QR codes' data, base64 as NookLink reads them: 1 code, or 4 for a Pro design.
    codes: Vec<String>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct Fortune {
    /// The app's `date` of the latest fortune, as it sent it.
    date: String,
    base: u64,
    /// Picks the fortune's text (`advice_001`..`advice_120`).
    number: u64,
    points: u64,
    /// Every point ever drawn (the exchange history's total).
    got: u64,
}

impl Data {
    /// Who a card for `to` reaches: `to`, unless its island (same in-game id) has since signed in
    /// as a newer registration of the same player. Saves that moved between Rustendo accounts
    /// before `auth_token` kept their ids left such old registrations, and friends' saves still
    /// name them.
    // shortcut: "the same player" is the same name, or any player when either name is unknown;
    // with an unnamed old registration on an island of several players this may pick the wrong one.
    fn current_user(&self, to: u64) -> u64 {
        let Some(old) = self.users.get(&to) else { return to };
        let island = |u: &User| u.land.and_then(|l| self.lands.get(&l)).map(|l| l.in_app_id);
        let Some(isl) = island(old) else { return to };
        self.users
            .iter()
            .filter(|(id, u)| **id != to && u.seen > old.seen && island(u) == Some(isl))
            .filter(|(_, u)| old.name.is_empty() || u.name.is_empty() || u.name == old.name)
            .max_by_key(|(_, u)| u.seen)
            .map_or(to, |(id, _)| *id)
    }
}

fn pair(a: u64, b: u64) -> (u64, u64) {
    (a.min(b), a.max(b))
}

struct App {
    db: JsonStore<Data>,
    keys: Keys,
    dir: PathBuf,
    /// Names and pictures extracted from the operator's game dump (`rustendo acnh-extract`), for NookLink.
    game: Option<game_data::GameData>,
    /// `RUSTENDO_INTERNAL_KEY`: lets the account service's admin tools call `/internal/*`, and
    /// this server call the account service's.
    internal_key: Option<String>,
    /// The account service's internal API, `host:port` (`NEX_ACCOUNT_URL`).
    account_host: Option<String>,
    /// `ACNH_RUSTENDO_PID`: the Rustendo account whose island's first dream gets
    /// `RUSTENDO_DREAM`.
    rustendo_pid: Option<u64>,
}

/// Rustendo's own dream address, DA-1000-0000-0000: never handed out at random.
const RUSTENDO_DREAM: u64 = 100_000_000_000;
/// The Rustendo player's Happy Home Network designer id, 1000-0000-0000: never handed out at random.
const RUSTENDO_PLANNER: u64 = 100_000_000_000;

/// A 12-digit id as the game shows it: `dashed("DA", 100000000000)` is `DA-1000-0000-0000`.
fn dashed(prefix: &str, id: u64) -> String {
    let a = format!("{id:012}");
    format!("{prefix}-{}-{}-{}", &a[0..4], &a[4..8], &a[8..12])
}

type S = State<Arc<App>>;

/// The ACNH API, after bringing its store up to date; datastore-api serves it.
pub async fn api() -> anyhow::Result<Router> {
    let dir = data_dir().join("acnh");
    std::fs::create_dir_all(&dir)?;
    let game = game_data::GameData::from_env(dir.join("game"));
    let app = Arc::new(App { db: JsonStore::open(dir.join("api.json"))?, keys: Keys::load()?, dir, game,
        internal_key: crate::util::env_opt("RUSTENDO_INTERNAL_KEY"),
        account_host: account_host(),
        rustendo_pid: design_import::rustendo_pid(),
    });
    app.db.write(|d| {
        design_import::link_rustendo(d, app.rustendo_pid);
        design_import::link_acpatterns(d, design_import::acpatterns_pid());
    })?;
    backfill_design_meta(&app)?;
    remove_new_leaf_designs(&app)?;
    app.db.write(|d| {
        if !d.tokens_hashed {
            crate::util::hash_token_keys(&mut d.tokens);
            crate::util::hash_token_keys(&mut d.web_tokens);
            d.tokens_hashed = true;
        }
    })?;
    // Sign-ins from before `seen` was kept, from the session tokens still stored.
    app.db.write(|d| {
        for (user, exp) in d.tokens.values().copied().collect::<Vec<_>>() {
            if let Some(u) = d.users.get_mut(&user) {
                u.seen = u.seen.max(exp.saturating_sub(TOKEN_TTL_MS) / 1000);
            }
        }
    })?;
    Ok(router(app))
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/api/v1/auth_token", post(auth_token))
        .route("/api/v1/users", post(new_user))
        .route("/api/v1/lands", post(new_land))
        .route("/api/v1/users/{id}/land", put(set_land))
        .route("/api/v1/emigrations", post(emigrate))
        .route("/api/v1/notification_tokens", post(notification_tokens))
        .route("/api/v1/friend_requests", get(friend_requests).post(send_friend_request))
        .route("/api/v1/friend_requests/{id}", put(answer_friend_request))
        .route("/api/v1/friends", get(friends))
        .route("/api/v1/friends/{id}", axum::routing::delete(remove_friend))
        .route("/api/v1/resort_planner_follows/{id}", get(resort_planner_follows))
        .route("/api/v1/resorts", get(resorts).post(publish_resort).layer(DefaultBodyLimit::max(4 << 20)))
        .route("/api/v1/resorts/orders", put(order_resorts))
        .route("/api/v1/resorts/{id}", axum::routing::delete(delete_resort).put(unmapped))
        .route("/api/v1/resorts/{id}/{part}", get(resort_file))
        .route("/api/v1/resort_planners", post(new_resort_planner))
        .route("/api/v1/resort_planners/{id}/profile", get(resort_planner_profile).put(save_resort_planner_profile))
        .route("/api/v1/message_cards", get(message_cards).post(send_message_card))
        .route("/api/v1/message_cards/delete", post(delete_message_cards))
        .route("/api/v1/message_cards/{id}", get(message_card))
        .route("/api/v1/reports", post(report).layer(DefaultBodyLimit::max(4 << 20)))
        .route("/api/v1/lands/{id}/profile", put(save_land_profile))
        .route("/api/v1/users/{id}/icon", put(save_icon))
        .route("/api/v1/users/{id}/web_service_status", put(web_service_status))
        .route("/api/v1/rewards", get(rewards))
        .route("/api/v1/rewards/delete", post(delete_rewards))
        .route("/api/v1/lands/updated_addresses", post(updated_addresses))
        .route("/api/v1/users/{id}/profile_status", get(profile_status))
        .route("/api/v1/users/{id}/profile", put(save_profile))
        .route("/api/v1/web_service_resources/{name}", put(save_resource))
        .route("/api/v2/designs", get(designs))
        .route("/api/v1/design_players", post(new_design_player))
        .route("/api/v1/designs", post(upload_design))
        .route("/api/v1/designs/{id}", get(design).put(update_design).delete(delete_design))
        .route("/api/v1/designs/{id}/{part}", get(design_file))
        .route("/api/v1/dream_lands", get(dream_lands).post(upload_dream).layer(DefaultBodyLimit::max(MAX_DREAM_BYTES + (64 << 10))))
        .route("/api/v1/dream_lands/{id}", get(dream_land).put(upload_dream_at).post(upload_dream_at).delete(delete_dream).layer(DefaultBodyLimit::max(MAX_DREAM_BYTES + (64 << 10))))
        .route("/api/v1/dream_lands/{id}/meta", get(dream_meta_file))
        .route("/api/v1/dream_lands/{id}/storage", post(dream_storage))
        .route("/api/v1/dream_lands/{id}/feedback", post(dream_noted))
        .route("/api/v1/dream_land_histories/{id}", post(dream_noted))
        .route("/api/v1/dream_lands/{id}/storage/{n}/{token}", put(dream_part).post(dream_part).layer(DefaultBodyLimit::max(MAX_DREAM_BYTES)))
        .route("/api/v1/dream_lands/{id}/contents/{n}", get(dream_body_file))
        .route("/internal/dreams/{id}", axum::routing::delete(admin_delete_dream))
        .route("/internal/accounts/{pid}/revoke", post(revoke_account))
        .route("/internal/accounts/{pid}/summary", get(account_summary))
        .route("/internal/accounts/{pid}/players/{id}/hide", post(hide_player))
        .route("/internal/designs", get(design_catalog))
        .route("/internal/designs/{id}", axum::routing::delete(admin_delete_design))
        .route("/internal/acpatterns/designs", get(acpatterns_list).post(acpatterns_export).layer(DefaultBodyLimit::max(64 << 10)))
        .route("/internal/acpatterns/designs/{id}", axum::routing::delete(acpatterns_delete))
        .route("/internal/designs/{id}/{picture}", get(design_picture))
        .merge(nooklink::routes())
        .fallback(unmapped)
        .layer(axum::middleware::from_fn(log_request))
        .with_state(app)
}

/// One line per call: method, path (no query: it can hold ids) and status.
async fn log_request(req: Request, next: axum::middleware::Next) -> Response {
    let (method, path) = (req.method().clone(), req.uri().path().to_string());
    let res = next.run(req).await;
    tracing::info!("acnh-api {method} {path} -> {}", res.status().as_u16());
    res
}

/// MessagePack response body.
struct Mp<T>(T);

impl<T: Serialize> IntoResponse for Mp<T> {
    fn into_response(self) -> Response {
        match rmp_serde::to_vec_named(&self.0) {
            Ok(b) => ([(header::CONTENT_TYPE, "application/x-msgpack")], b).into_response(),
            Err(e) => {
                tracing::error!("acnh-api: encode: {e}");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }
}

fn mp<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    rmp_serde::from_slice(body).map_err(|_| err(StatusCode::BAD_REQUEST, "body is not the expected MessagePack"))
}

fn now_ms() -> u64 {
    now() * 1000
}

/// The ACNH user behind the request's bearer token.
fn user(app: &App, headers: &HeaderMap) -> ApiResult<u64> {
    let token = bearer(headers).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing token"))?;
    app.db
        .read(|d| d.tokens.get(&token_key(token)).filter(|(_, exp)| *exp > now_ms()).map(|(id, _)| *id))
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid or expired token"))
}

#[derive(Deserialize)]
struct AuthReq {
    id: u64,
    password: String,
}

#[derive(Serialize)]
struct AuthResp {
    token: String,
    expire_at: u64,
}

/// Bearer = the account's BaaS id_token; body = the game's ACNH user id and password.
async fn auth_token(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<AuthResp>> {
    let pid = account(&app, &headers)?;
    may_play(&app, pid).await?;
    let r: AuthReq = mp(&body)?;
    if r.password.len() < 8 {
        return Err(err(StatusCode::BAD_REQUEST, "password too short"));
    }
    let token = random_token(32);
    let expire_at = now_ms() + TOKEN_TTL_MS;
    app.db.write(|d| {
        match d.users.get(&r.id) {
            // An older copy of the save (an Island Backup made before `emigrate` or `new_user` gave new passwords):
            // the id_token already proves the account that owns this user. Any other account needs the password.
            Some(u) if u.pid != pid && !ct_eq(&u.password, &r.password) => return Err(err(StatusCode::UNAUTHORIZED, "wrong id or password")),
            // The save signed in with another Rustendo account: its id and password prove it holds
            // the save, so the player (and island) move to that account and keep their ids. Refusing
            // made the game register a new id, and friends kept sending cards to the old one.
            Some(u) if u.pid != pid => {
                tracing::info!("acnh-api: user {} moves from account {} to {pid}", r.id, u.pid);
                let land = u.land;
                if let Some(l) = land.and_then(|l| d.lands.get_mut(&l)) {
                    l.pid = pid;
                }
                if let Some(u) = d.users.get_mut(&r.id) {
                    u.pid = pid;
                }
            }
            Some(_) => {}
            None => {
                d.users.insert(r.id, User { password: r.password.clone(), pid, notification_token: String::new(), land: None, design_player: None, name: String::new(), birthday: (0, 0), seen: 0, resort_planner: None, hidden: false });
            }
        }
        if let Some(u) = d.users.get_mut(&r.id) {
            u.seen = now();
            u.hidden = false;
        }
        let t = now_ms();
        d.tokens.retain(|_, (_, exp)| *exp > t);
        d.tokens.insert(token_key(&token), (r.id, expire_at));
        Ok(())
    })??;
    Ok(Mp(AuthResp { token, expire_at }))
}

/// The account's status from the account service (`{banned, locked, restrictions, ...}`), or
/// `None` when this server is not set up to ask (no internal key). An unreachable account
/// service refuses, so a ban cannot be skipped by it being down.
/// The account service's internal API, `host:port` (`NEX_ACCOUNT_URL`).
pub(crate) fn account_host() -> Option<String> {
    env("NEX_ACCOUNT_URL", "http://127.0.0.1:8080").strip_prefix("http://").map(|h| h.trim_end_matches('/').to_owned())
}

async fn account_status(app: &App, pid: u64) -> ApiResult<Option<Value>> {
    let (Some(key), Some(host)) = (&app.internal_key, &app.account_host) else { return Ok(None) };
    let body = crate::internal::request(host, key, "GET", &format!("/internal/accounts/{pid}"), "").await.map_err(|e| {
        tracing::warn!("acnh-api: account {pid} status: {e:#}");
        err(StatusCode::SERVICE_UNAVAILABLE, "account service unavailable")
    })?;
    Ok(serde_json::from_str(&body).ok())
}

/// Refuses banned and locked accounts. The id_token alone is not enough: it outlives a ban by
/// up to 3 hours.
async fn may_play(app: &App, pid: u64) -> ApiResult<()> {
    let status = account_status(app, pid).await?;
    if status.is_some_and(|s| s["banned"] == true || s["locked"] == true) {
        return Err(err(StatusCode::FORBIDDEN, "this account is suspended"));
    }
    Ok(())
}

/// Refuses an upload when an admin restricted the account from it (`restriction` as the account
/// service names it: `acnh.dream`, `acnh.hhn`, `acnh.design`, `acnh.slumber`).
async fn may_upload(app: &App, user: u64, restriction: &str) -> ApiResult<()> {
    let Some(pid) = app.db.read(|d| d.users.get(&user).map(|u| u.pid)) else { return Ok(()) };
    may_upload_as(app, pid, restriction).await
}

async fn may_upload_as(app: &App, pid: u64, restriction: &str) -> ApiResult<()> {
    let status = account_status(app, pid).await?;
    let restricted = |s: &Value| s["restrictions"].as_array().is_some_and(|r| r.iter().any(|x| x == restriction));
    if status.is_some_and(|s| restricted(&s)) {
        return Err(err(StatusCode::FORBIDDEN, "this account may not upload this"));
    }
    Ok(())
}

/// The Rustendo account (NEX pid) behind a bearer BaaS id_token.
fn account(app: &App, headers: &HeaderMap) -> ApiResult<u64> {
    bearer(headers)
        .and_then(|t| app.keys.verify(t, "id_token"))
        .and_then(|c| c.pid)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid id_token"))
}

/// Ids fit in 63 bits (the game stores them as signed in places); passwords are 32 hex digits
/// like the ones the game already keeps.
fn new_credentials() -> (u64, String) {
    (random_u64() >> 1, format!("{:016x}{:016x}", random_u64(), random_u64()))
}

#[derive(Serialize)]
struct Credentials {
    id: u64,
    password: String,
}

#[derive(Deserialize)]
struct NewUser {
    name: String,
    #[serde(default)]
    birth_month: u8,
    #[serde(default)]
    birth_date: u8,
}

/// `{name, birth_month, birth_date}` with the id_token -> a new ACNH user's `{id, password}`.
///
/// A save relinked to the same account (its online ids cleared) registers its player again: the
/// account's user with that island, name and birthday is then the one it gets, with a new password,
/// so the player keeps its creator and designer ids and is not listed twice.
async fn new_user(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<Credentials>> {
    let pid = account(&app, &headers)?;
    may_play(&app, pid).await?;
    let r: NewUser = mp(&body)?;
    let (fresh, password) = new_credentials();
    let id = app.db.write(|d| {
        let land = d.new_lands.remove(&pid);
        let birthday = (r.birth_month, r.birth_date);
        let same = |u: &User| u.pid == pid && land.is_some() && u.land == land && u.name == r.name && u.birthday == birthday;
        if let Some((&id, u)) = d.users.iter_mut().find(|(_, u)| same(u)) {
            u.password = password.clone();
            u.hidden = false;
            return Ok(id);
        }
        if d.users.values().filter(|u| u.pid == pid).count() >= 64 {
            return Err(err(StatusCode::CONFLICT, "too many users on this account"));
        }
        let user = User { password: password.clone(), pid, notification_token: String::new(), land, design_player: None, name: r.name.clone(), birthday, seen: 0, resort_planner: None, hidden: false };
        d.users.insert(fresh, user);
        Ok(fresh)
    })??;
    Ok(Mp(Credentials { id, password }))
}

#[derive(Deserialize)]
struct NewLand {
    name: String,
    display_id: u64,
    in_app_id: u64,
    region: u64,
    hemisphere: u64,
}

/// `{name, display_id, in_app_id, region, hemisphere}` with the id_token -> the island's `{id, password}`.
///
/// A save relinked to the same account registers its island again: the account's island with the
/// same in-game id is then the one it gets, with a new password, so it keeps its dream and is not
/// listed twice.
async fn new_land(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<Credentials>> {
    let pid = account(&app, &headers)?;
    let r: NewLand = mp(&body)?;
    let (fresh, password) = new_credentials();
    let id = app.db.write(|d| {
        let land = Land { password: password.clone(), pid, name: r.name.clone(), display_id: r.display_id, in_app_id: r.in_app_id, region: r.region, hemisphere: r.hemisphere };
        // 0: an island known only from a link (adopted_land), never a match.
        let same = d.lands.iter().find(|(_, l)| r.in_app_id != 0 && l.pid == pid && l.in_app_id == r.in_app_id).map(|(&id, _)| id);
        let id = match same {
            Some(id) => id,
            None if d.lands.values().filter(|l| l.pid == pid).count() >= 16 => {
                return Err(err(StatusCode::CONFLICT, "too many islands on this account"));
            }
            None => fresh,
        };
        d.lands.insert(id, land);
        d.new_lands.insert(pid, id);
        Ok(id)
    })??;
    Ok(Mp(Credentials { id, password }))
}

/// `{id, password}` of an island -> the signed-in user now lives there.
async fn set_land(State(app): S, headers: HeaderMap, Path(id): Path<u64>, body: Bytes) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    if id != me {
        return Err(err(StatusCode::FORBIDDEN, "not your user"));
    }
    let r: AuthReq = mp(&body)?;
    app.db.write(|d| {
        let Some(pid) = d.users.get(&me).map(|u| u.pid) else {
            return Err(err(StatusCode::UNAUTHORIZED, "unknown user"));
        };
        match d.lands.get_mut(&r.id) {
            // Also from another account: the island's password proves the save (as in auth_token).
            Some(l) if ct_eq(&l.password, &r.password) => l.pid = pid,
            // Known only from an upload, which carries no password: the first link sets it.
            Some(l) if l.pid == pid && l.password.is_empty() => l.password = r.password.clone(),
            // An older copy of the save, on the account that owns the island (as in auth_token).
            Some(l) if l.pid == pid => {}
            // An island registered on another server: it becomes this account's, as users do.
            None => {
                d.lands.insert(r.id, adopted_land(pid, r.password.clone()));
            }
            _ => return Err(err(StatusCode::UNAUTHORIZED, "wrong island id or password")),
        }
        if let Some(u) = d.users.get_mut(&me) {
            u.land = Some(r.id);
        }
        Ok(())
    })??;
    Ok(Mp(BTreeMap::new()))
}

/// An island Rustendo first hears of from a save that registered it elsewhere (another
/// server, Nintendo): the game sends only its id and password, so the rest stays empty.
fn adopted_land(pid: u64, password: String) -> Land {
    Land { password, pid, name: String::new(), display_id: 0, in_app_id: 0, region: 0, hemisphere: 0 }
}

#[derive(Deserialize)]
struct Emigration {
    land_id: u64,
    my_user_id: u64,
    user_ids: Vec<u64>,
}

#[derive(Serialize)]
struct Emigrated {
    land: Credentials,
    users: Vec<Credentials>,
}

/// `{land_id, my_user_id, user_ids}` -> new passwords for the island and each of its residents
/// (`{land: {id, password}, users: [{id, password}]}`), sent when a player goes online at the airport.
/// Signed in with the id_token, as `POST /lands` (main+0x5a9a90), before any `auth_token`.
/// The game fails unless every id it sent comes back with a password (main+0x5a9ca0). Ids stay the
/// same, as when a save registers again. Ids Rustendo has not seen (registered elsewhere) become
/// this account's, as in `auth_token`; ones held by another account are refused.
async fn emigrate(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<Emigrated>> {
    let pid = account(&app, &headers)?;
    may_play(&app, pid).await?;
    let r: Emigration = mp(&body)?;
    // An island has at most 8 residents.
    if r.user_ids.len() > 8 {
        return Err(err(StatusCode::BAD_REQUEST, "too many users"));
    }
    let resp = app.db.write(|d| {
        let theirs = d.lands.get(&r.land_id).is_some_and(|l| l.pid != pid)
            || r.user_ids.iter().chain([&r.my_user_id]).any(|id| d.users.get(id).is_some_and(|u| u.pid != pid));
        if theirs {
            return Err(err(StatusCode::FORBIDDEN, "island or user of another account"));
        }
        let password = new_credentials().1;
        d.lands.entry(r.land_id).or_insert_with(|| adopted_land(pid, String::new())).password = password.clone();
        let land = Credentials { id: r.land_id, password };
        let mut users = Vec::new();
        for &id in &r.user_ids {
            let password = new_credentials().1;
            let u = d.users.entry(id).or_insert_with(|| User { password: String::new(), pid, notification_token: String::new(), land: None, design_player: None, name: String::new(), birthday: (0, 0), seen: 0, resort_planner: None, hidden: false });
            u.password = password.clone();
            u.land = Some(r.land_id);
            users.push(Credentials { id, password });
        }
        Ok(Emigrated { land, users })
    })??;
    Ok(Mp(resp))
}

#[derive(Deserialize)]
struct NotificationToken {
    token: String,
}

async fn notification_tokens(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    let r: NotificationToken = mp(&body)?;
    app.db.write(|d| {
        if let Some(u) = d.users.get_mut(&me) {
            u.notification_token = r.token;
        }
    })?;
    Ok(Mp(BTreeMap::new()))
}

#[derive(Deserialize)]
struct RequestQuery {
    #[serde(rename = "type")]
    kind: Option<String>,
    target_user_id: Option<u64>,
}

#[derive(Serialize)]
struct FriendRequestOut {
    id: u64,
    user_id: u64,
    sent_at: u64,
    #[serde(with = "serde_bytes")]
    meta: Vec<u8>,
}

#[derive(Serialize)]
struct FriendRequests {
    count: usize,
    friend_requests: Vec<FriendRequestOut>,
}

/// `?type=send|receive`: requests this user sent or received.
async fn friend_requests(State(app): S, headers: HeaderMap, Query(q): Query<RequestQuery>) -> ApiResult<Mp<FriendRequests>> {
    let me = user(&app, &headers)?;
    let sent = q.kind.as_deref() == Some("send");
    let list: Vec<FriendRequestOut> = app.db.read(|d| {
        d.friend_requests
            .iter()
            .filter(|r| if sent { r.from == me } else { r.to == me })
            .map(|r| FriendRequestOut { id: r.id, user_id: if sent { r.to } else { r.from }, sent_at: r.sent_at, meta: r.meta.clone() })
            .collect()
    });
    Ok(Mp(FriendRequests { count: list.len(), friend_requests: list }))
}

#[derive(Deserialize, Default)]
struct NewFriendRequest {
    #[serde(default, with = "serde_bytes")]
    meta: Vec<u8>,
}

#[derive(Serialize)]
struct Id {
    id: u64,
}

#[derive(Serialize)]
struct Sent {
    id: u64,
    approved: bool,
}

/// Answers `{id, approved}` (the keys the game reads). Requests are always left for the other
/// player to answer (`PUT friend_requests/{id}`), even if they asked first: each game learns the
/// other player from the request it receives (its `meta`), and one approved on the spot never
/// reaches the asker's game, which then shows its new best friend offline.
/// shortcut: the request body was not captured; a `meta` blob is kept if one is sent.
async fn send_friend_request(State(app): S, headers: HeaderMap, Query(q): Query<RequestQuery>, body: Bytes) -> ApiResult<Mp<Sent>> {
    let me = user(&app, &headers)?;
    let to = q.target_user_id.ok_or_else(|| err(StatusCode::BAD_REQUEST, "target_user_id is required"))?;
    let meta = if body.is_empty() { NewFriendRequest::default() } else { mp::<NewFriendRequest>(&body).unwrap_or_default() };
    let id = random_u64() >> 1;
    let approved = app.db.write(|d| {
        if !d.users.contains_key(&to) || to == me {
            return Err(err(StatusCode::NOT_FOUND, "no such user"));
        }
        if d.friends.contains(&pair(me, to)) {
            return Ok(true);
        }
        if d.friend_requests.iter().filter(|r| r.from == me).count() >= 100 {
            return Err(err(StatusCode::CONFLICT, "too many pending requests"));
        }
        d.friend_requests.retain(|r| !(r.from == me && r.to == to));
        d.friend_requests.push(FriendRequest { id, from: me, to, sent_at: now(), meta: meta.meta });
        Ok(false)
    })??;
    Ok(Mp(Sent { id, approved }))
}

#[derive(Deserialize)]
struct Answer {
    action: String,
}

/// `PUT friend_requests/{id}` `{action}`: the receiver's `approve` makes them best friends (and
/// drops any request the other way); `reject` (receiver) or `cancel` (sender) drops the request.
/// Only its sender or receiver may answer it; the game reads nothing back.
async fn answer_friend_request(State(app): S, headers: HeaderMap, Path(id): Path<u64>, body: Bytes) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    let a: Answer = mp(&body)?;
    app.db.write(|d| {
        let Some(r) = d.friend_requests.iter().find(|r| r.id == id).cloned() else {
            // Already answered by the other side: withdrawing or declining it again is done.
            return if a.action == "reject" || a.action == "cancel" { Ok(()) } else { Err(err(StatusCode::NOT_FOUND, "no such request")) };
        };
        if r.from != me && r.to != me {
            return Err(err(StatusCode::NOT_FOUND, "no such request"));
        }
        if a.action == "approve" {
            if r.to != me {
                return Err(err(StatusCode::FORBIDDEN, "only the receiver approves"));
            }
            if d.friends.iter().filter(|p| p.0 == me || p.1 == me).count() >= 50 {
                return Err(err(StatusCode::CONFLICT, "too many best friends"));
            }
            if !d.friends.contains(&pair(r.from, r.to)) {
                d.friends.push(pair(r.from, r.to));
            }
            d.friend_requests.retain(|x| !((x.from == r.from && x.to == r.to) || (x.from == r.to && x.to == r.from)));
        } else if a.action == "reject" || a.action == "cancel" {
            d.friend_requests.retain(|x| x.id != id);
        } else {
            return Err(err(StatusCode::BAD_REQUEST, "unknown action"));
        }
        Ok(())
    })??;
    Ok(Mp(BTreeMap::new()))
}

#[derive(Serialize)]
struct Friend {
    user_id: u64,
}

#[derive(Serialize)]
struct Friends {
    count: usize,
    friends: Vec<Friend>,
}

/// `{count, friends: [{user_id}]}`: this user's best friends.
async fn friends(State(app): S, headers: HeaderMap) -> ApiResult<Mp<Friends>> {
    let me = user(&app, &headers)?;
    let list: Vec<Friend> = app.db.read(|d| {
        d.friends
            .iter()
            .filter_map(|&(a, b)| if a == me { Some(b) } else if b == me { Some(a) } else { None })
            .map(|user_id| Friend { user_id })
            .collect()
    });
    Ok(Mp(Friends { count: list.len(), friends: list }))
}

#[derive(Serialize)]
struct ResortPlanners {
    count: usize,
    total: usize,
    resort_planners: Vec<BTreeMap<String, u8>>,
}

/// Happy Home Network: the designers this user follows, `{count, total, resort_planners: [{id, name, gender,
/// registered_at, user_icon}]}`. Opening the Showroom asks for it first; without `count` and `total` the game
/// shows an error (module 219, description 21).
// shortcut: always empty, until follows are stored.
async fn resort_planner_follows(State(app): S, headers: HeaderMap, Path(_id): Path<u64>) -> ApiResult<Mp<ResortPlanners>> {
    user(&app, &headers)?;
    Ok(Mp(ResortPlanners { count: 0, total: 0, resort_planners: Vec::new() }))
}

#[derive(Serialize)]
struct ResortPlannerId {
    id: u64,
}

/// Happy Home Network: the first publish registers the player as a designer (empty body); the game keeps `$.id`
/// and shows it as XXXX-XXXX-XXXX. 12 random digits, the same id on later calls; `RUSTENDO_PLANNER` is the system
/// Rustendo player's (`design_import::ensure_rustendo`).
async fn new_resort_planner(State(app): S, headers: HeaderMap) -> ApiResult<Mp<ResortPlannerId>> {
    let me = user(&app, &headers)?;
    let id = app.db.write(|d| {
        let taken: std::collections::HashSet<u64> = d.users.values().filter_map(|u| u.resort_planner.as_ref().map(|p| p.id)).collect();
        let u = d.users.get_mut(&me).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "no such user"))?;
        if let Some(p) = &u.resort_planner {
            return Ok(p.id);
        }
        let id = std::iter::repeat_with(twelve_digit_id).find(|i| *i != RUSTENDO_PLANNER && !taken.contains(i)).unwrap();
        u.resort_planner = Some(ResortPlanner { id, registered_at: now(), disclose_recommend: true, ..Default::default() });
        Ok::<_, crate::http::ApiError>(id)
    })??;
    Ok(Mp(ResortPlannerId { id }))
}

/// The user behind a designer id. A save registered before ids were kept holds its user id instead, and never
/// registers again.
fn planner_owner(d: &Data, id: u64) -> Option<u64> {
    let holder = d.users.iter().find(|(_, u)| u.resort_planner.as_ref().is_some_and(|p| p.id == id)).map(|(k, _)| *k);
    holder.or_else(|| d.users.contains_key(&id).then_some(id))
}

/// Gives `from`'s designer and homes to `to`. A home whose slot `to` already uses stays with `from`.
fn move_planner(d: &mut Data, from: u64, to: u64) {
    let planner = d.users.get_mut(&from).and_then(|u| u.resort_planner.take());
    if let Some(u) = d.users.get_mut(&to) {
        u.resort_planner = planner;
    }
    let used: Vec<u32> = d.resorts.iter().filter(|r| r.owner == to).map(|r| r.slot).collect();
    for r in d.resorts.iter_mut().filter(|r| r.owner == from && !used.contains(&r.slot)) {
        r.owner = to;
    }
}

#[derive(Serialize)]
struct ResortPlannerProfile {
    name: String,
    gender: u8,
    #[serde(with = "serde_bytes")]
    user_icon: Vec<u8>,
    grade: u32,
    promotion_color: u32,
    total_visit_count: u64,
    follow_count: u64,
}

#[derive(Deserialize)]
struct IconBody {
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

/// A designer's card: the keys the game's parser reads. `user_icon` is the body of the owner's `PUT /users/{id}/icon`.
// shortcut: visit and follow counts are 0 until visits and follows are stored.
async fn resort_planner_profile(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Mp<ResortPlannerProfile>> {
    user(&app, &headers)?;
    let (owner, p) = app
        .db
        .read(|d| planner_owner(d, id).and_then(|o| Some((o, d.users.get(&o)?.resort_planner.clone()?))))
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such designer"))?;
    Ok(Mp(ResortPlannerProfile { name: p.name, gender: p.gender, user_icon: user_icon(&app, owner), grade: p.grade, promotion_color: p.promotion_color, total_visit_count: 0, follow_count: 0 }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlannerProfileBody {
    #[serde(rename = "mPNm")]
    name: String,
    #[serde(rename = "mGender", default)]
    gender: u8,
    #[serde(rename = "mCoordinatorGrade", default)]
    grade: u32,
    #[serde(rename = "mPromotionColor", default)]
    promotion_color: u32,
    #[serde(rename = "mIsDiscloseRecommend", default)]
    disclose_recommend: bool,
}

/// `{mPNm, mGender, mCoordinatorGrade, mPromotionColor, mIsDiscloseRecommend}`: the designer's own card. The game
/// reads nothing back.
///
/// A save keeps its designer id when its online ids are cleared (Horizons' "Fix Save Linked Account"), so it can come
/// back as a new user. On the same account the designer and its homes move to that user. An id of another account is
/// left alone, but still answered 200: the game sends this on every connect, and a refusal ends it with 2219-2403.
async fn save_resort_planner_profile(State(app): S, headers: HeaderMap, Path(id): Path<u64>, body: Bytes) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    let r: PlannerProfileBody = mp(&body)?;
    app.db.write(|d| {
        let owner = planner_owner(d, id);
        let pid = d.users.get(&me).map(|u| u.pid).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "no such user"))?;
        if owner != Some(me) {
            let same_account = owner.and_then(|o| d.users.get(&o)).is_none_or(|u| u.pid == pid);
            if id == RUSTENDO_PLANNER || !same_account {
                tracing::info!("acnh-api: designer {id} is not user {me}'s: profile ignored");
                return Ok::<_, crate::http::ApiError>(());
            }
            // An owner known only by its user id (see `planner_owner`) has no designer under this id to move.
            if let Some(o) = owner.filter(|o| d.users[o].resort_planner.as_ref().is_some_and(|p| p.id == id)) {
                tracing::info!("acnh-api: designer {id} moves from user {o} to {me}, same account");
                move_planner(d, o, me);
            }
        }
        let u = d.users.get_mut(&me).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "no such user"))?;
        // A save holding its user id as designer id (see `planner_owner`) gets its record here, under that id.
        let p = u.resort_planner.get_or_insert_with(|| ResortPlanner { id, registered_at: now(), ..Default::default() });
        // An id Rustendo never gave out: the save registered on another network, and the game sends it on every
        // connect, ending it with 2219-2403 when refused. It becomes this user's, as unknown ids do in `auth_token`.
        if owner != Some(me) {
            p.id = id;
        }
        p.name = r.name.chars().take(32).collect();
        (p.gender, p.grade, p.promotion_color, p.disclose_recommend) = (r.gender, r.grade, r.promotion_color, r.disclose_recommend);
        Ok(())
    })??;
    Ok(Mp(BTreeMap::new()))
}

#[derive(Serialize)]
struct ResortHeaders {
    count: usize,
    total: usize,
    headers: Vec<ResortHeader>,
}

/// One home as the game's list parser reads it. Files are download URLs, as in the design lists.
#[derive(Serialize)]
struct ResortHeader {
    id: u64,
    resort_planner_id: u64,
    resort_planner_name: String,
    resort_planner_gender: u8,
    resort_planner_grade: u32,
    resort_planner_promotion_color: u32,
    design_author_id: u64,
    structure_kind: u32,
    slot: u32,
    visit_count: u64,
    total_visit_count: u64,
    created_at: u64,
    updated_at: u64,
    digest: String,
    meta: String,
    body: String,
    image1: String,
    image2: String,
    link_url: String,
    /// The designer's icon bytes: this key's reader takes only MessagePack binary, not a URL.
    #[serde(with = "serde_bytes")]
    user_icon: Vec<u8>,
}

const RESORT_PARTS: [&str; 4] = ["body", "meta", "image1", "web_image1"];
const MAX_RESORT_SLOTS: u32 = 64;

fn resort_url(id: u64, part: &str) -> String {
    format!("https://api.hac.lp1.acbaa.srv.nintendo.net/api/v1/resorts/{id}/{part}")
}

#[derive(Deserialize)]
struct ResortQuery {
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(rename = "q[search_type]", default)]
    search_type: String,
    #[serde(rename = "q[resort_planner_id]", default)]
    resort_planner_id: Option<u64>,
}

/// Happy Home Network homes, newest first: `q[search_type]=id_search` gives one designer's (`q[resort_planner_id]`),
/// every other search (`pickup`) gives everyone's.
// shortcut: pickup ignores pickup_type and language, and visit counts are 0, until visits are stored.
async fn resorts(State(app): S, headers: HeaderMap, Query(q): Query<ResortQuery>) -> ApiResult<Mp<ResortHeaders>> {
    user(&app, &headers)?;
    let owner_filter = match (q.search_type.as_str(), q.resort_planner_id) {
        ("id_search", Some(id)) => Some(app.db.read(|d| planner_owner(d, id)).unwrap_or(u64::MAX)),
        _ => None,
    };
    let (total, list) = app.db.read(|d| {
        let mut all: Vec<&Resort> = d.resorts.iter().filter(|r| owner_filter.is_none_or(|o| r.owner == o)).collect();
        // A designer's own list keeps their order; the others are newest first.
        if owner_filter.is_some() {
            all.sort_by_key(|r| (r.order, std::cmp::Reverse(r.updated_at)));
        } else {
            all.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        }
        let total = all.len();
        let list: Vec<ResortHeader> = all
            .into_iter()
            .skip(q.offset)
            .take(q.limit.unwrap_or(100).min(300))
            .filter_map(|r| {
                let u = d.users.get(&r.owner)?;
                let p = u.resort_planner.clone()?;
                Some(ResortHeader {
                    id: r.id,
                    resort_planner_id: p.id,
                    resort_planner_name: p.name,
                    resort_planner_gender: p.gender,
                    resort_planner_grade: p.grade,
                    resort_planner_promotion_color: p.promotion_color,
                    design_author_id: u.design_player.as_ref().map_or(0, |x| x.0),
                    structure_kind: 0,
                    slot: r.slot,
                    visit_count: 0,
                    total_visit_count: 0,
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                    digest: r.digest.clone(),
                    meta: resort_url(r.id, "meta"),
                    body: resort_url(r.id, "body"),
                    image1: resort_url(r.id, "image1"),
                    image2: resort_url(r.id, "web_image1"),
                    link_url: resort_url(r.id, "web_image1"),
                    user_icon: user_icon(&app, r.owner),
                })
            })
            .collect();
        (total, list)
    });
    Ok(Mp(ResortHeaders { count: list.len(), total, headers: list }))
}

#[derive(Deserialize)]
struct NewResort {
    slot: u32,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    meta: Vec<u8>,
    #[serde(default, with = "serde_bytes")]
    image1: Vec<u8>,
    #[serde(default, with = "serde_bytes")]
    web_image1: Vec<u8>,
}

#[derive(Serialize)]
struct PublishedResort {
    id: u64,
    link_url: String,
}

/// `{slot, body, meta, image1, web_image1}` -> `{id, link_url}`. Needs a designer; publishing a slot again
/// replaces that home and keeps its id.
async fn publish_resort(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<PublishedResort>> {
    let me = user(&app, &headers)?;
    may_upload(&app, me, "acnh.hhn").await?;
    let r: NewResort = mp(&body)?;
    if r.body.is_empty() || r.slot >= MAX_RESORT_SLOTS || [&r.body, &r.meta, &r.image1, &r.web_image1].iter().any(|p| p.len() > 1 << 20) {
        return Err(err(StatusCode::BAD_REQUEST, "bad home"));
    }
    let digest = sha1_hex(&r.body);
    let id = app.db.write(|d| {
        if d.users.get(&me).and_then(|u| u.resort_planner.as_ref()).is_none() {
            return Err(err(StatusCode::FORBIDDEN, "not a designer"));
        }
        let t = now();
        if let Some(x) = d.resorts.iter_mut().find(|x| x.owner == me && x.slot == r.slot) {
            (x.updated_at, x.digest) = (t, digest.clone());
            return Ok(x.id);
        }
        let id = std::iter::repeat_with(|| random_u64() >> 1).find(|i| d.resorts.iter().all(|x| x.id != *i)).unwrap();
        let order = d.resorts.iter().filter(|x| x.owner == me).map(|x| x.order + 1).max().unwrap_or(0);
        d.resorts.push(Resort { id, owner: me, slot: r.slot, created_at: t, updated_at: t, digest: digest.clone(), order });
        Ok::<_, crate::http::ApiError>(id)
    })??;
    let dir = app.dir.join("resorts").join(id.to_string());
    std::fs::create_dir_all(&dir)?;
    for (part, data) in RESORT_PARTS.iter().zip([&r.body, &r.meta, &r.image1, &r.web_image1]) {
        write_part(&dir, part, data)?;
    }
    Ok(Mp(PublishedResort { id, link_url: resort_url(id, "web_image1") }))
}

/// Removes one of the caller's homes and its files. The game reads nothing back.
async fn delete_resort(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    app.db.write(|d| {
        let at = d.resorts.iter().position(|x| x.id == id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such home"))?;
        if d.resorts[at].owner != me {
            return Err(err(StatusCode::FORBIDDEN, "not your home"));
        }
        d.resorts.remove(at);
        Ok(())
    })??;
    let _ = std::fs::remove_dir_all(app.dir.join("resorts").join(id.to_string()));
    Ok(Mp(BTreeMap::new()))
}

#[derive(Deserialize)]
struct ResortOrders {
    orders: Vec<u64>,
}

/// `{orders: [home id, ...]}` (one per slot, 0 for an empty one): the caller's homes after they swapped them. Ids
/// that are not theirs are skipped. The game reads nothing back.
async fn order_resorts(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    let r: ResortOrders = mp(&body)?;
    app.db.write(|d| {
        for x in d.resorts.iter_mut().filter(|x| x.owner == me) {
            // The game places homes by `slot`: a home's place in this list is its new slot.
            if let Some(i) = r.orders.iter().position(|o| *o == x.id) {
                (x.order, x.slot) = (i as u32, i as u32);
            }
        }
    })?;
    Ok(Mp(BTreeMap::new()))
}

/// A user's icon: the `body` of their `PUT /users/{id}/icon`, empty if none.
fn user_icon(app: &App, owner: u64) -> Vec<u8> {
    let raw = std::fs::read(app.dir.join("users").join(owner.to_string()).join("icon.bin")).unwrap_or_default();
    rmp_serde::from_slice::<IconBody>(&raw).map(|i| i.body).unwrap_or_default()
}

/// A home's file: `body`, `meta`, `image1` or `web_image1`.
async fn resort_file(State(app): S, Path((id, part)): Path<(u64, String)>) -> ApiResult<Response> {
    if !RESORT_PARTS.contains(&part.as_str()) {
        return Err(err(StatusCode::NOT_FOUND, "no such file"));
    }
    let data = std::fs::read(app.dir.join("resorts").join(id.to_string()).join(format!("{part}.bin"))).map_err(|_| err(StatusCode::NOT_FOUND, "no such file"))?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

async fn remove_friend(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    app.db.write(|d| d.friends.retain(|p| *p != pair(me, id)))?;
    Ok(Mp(BTreeMap::new()))
}

#[derive(Serialize)]
struct CardHeader {
    id: u64,
    user_id: u64,
    sent_at: u64,
    digest: String,
    #[serde(with = "serde_bytes")]
    meta: Vec<u8>,
}

#[derive(Serialize)]
struct CardList {
    total: usize,
    count: usize,
    headers: Vec<CardHeader>,
}

#[derive(Deserialize)]
struct Page {
    offset: Option<usize>,
    limit: Option<usize>,
}

fn sha1_hex(data: &[u8]) -> String {
    Sha1::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// `?offset&limit` -> the cards sent to this user, newest first.
async fn message_cards(State(app): S, headers: HeaderMap, Query(p): Query<Page>) -> ApiResult<Mp<CardList>> {
    let me = user(&app, &headers)?;
    let (total, list) = app.db.read(|d| {
        let mine: Vec<&Card> = d.cards.iter().rev().filter(|c| c.to == me && c.taken.is_none()).collect();
        let list: Vec<CardHeader> = mine
            .iter()
            .skip(p.offset.unwrap_or(0))
            .take(p.limit.unwrap_or(30).min(100))
            .map(|c| CardHeader { id: c.id, user_id: c.from, sent_at: c.created_at, digest: sha1_hex(&c.body), meta: c.meta.clone() })
            .collect();
        (mine.len(), list)
    });
    Ok(Mp(CardList { total, count: list.len(), headers: list }))
}

#[derive(Serialize)]
struct CardBody {
    id: u64,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

/// `{id, body}` of a card sent to this user.
async fn message_card(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Mp<CardBody>> {
    let me = user(&app, &headers)?;
    app.db
        .read(|d| d.cards.iter().find(|c| c.id == id && c.to == me && c.taken.is_none()).map(|c| CardBody { id, body: c.body.clone() }))
        .map(Mp)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such card"))
}

#[derive(Deserialize)]
struct NewCard {
    target_id: u64,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    meta: Vec<u8>,
}

async fn send_message_card(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<Id>> {
    let me = user(&app, &headers)?;
    let c: NewCard = mp(&body)?;
    let id = random_u64() >> 1;
    app.db.write(|d| {
        let to = d.current_user(c.target_id);
        if to != c.target_id {
            tracing::info!("acnh-api: card for {} goes to {to}, the island's current registration", c.target_id);
        }
        d.cards.push(Card { id, from: me, to, created_at: now(), body: c.body, meta: c.meta, taken: None })
    })?;
    Ok(Mp(Id { id }))
}

#[derive(Deserialize)]
struct DeleteCards {
    /// The game sends them as signed integers.
    id_list: Vec<i64>,
}

/// `{id_list, reason}`: the receiver took these cards into its mailbox (sent right after reading
/// each body); only the receiver's own cards are marked taken.
async fn delete_message_cards(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    let gone: Vec<u64> = mp::<DeleteCards>(&body)?.id_list.into_iter().map(|id| id as u64).collect();
    let t = now();
    app.db.write(|d| d.cards.iter_mut().filter(|c| c.to == me && gone.contains(&c.id)).for_each(|c| c.taken = Some(t)))?;
    Ok(Mp(BTreeMap::new()))
}

/// `POST /api/v1/reports` as the game sends it (captured): `ugc_data` names what is reported (a
/// card: `{id, digest, created_at}`; a dream: `{id: 1, digest, created_at, players: [{name,
/// comment}]}`), `context` where (`{subject: 5 card / 8 dream, player_name, land_name}`), `image`
/// is the player's screenshot (JPEG).
#[derive(Deserialize)]
struct GameReport {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    language: String,
    #[serde(default)]
    image: Option<serde_bytes::ByteBuf>,
    /// The reported player, for reports about a player rather than a thing (not seen yet).
    #[serde(default)]
    user_id: Option<u64>,
    #[serde(default)]
    ugc_data: Value,
    #[serde(default)]
    context: Value,
}

/// A card's words as the game wrote them: the body is gzip'd MessagePack with
/// `mText {mHeader, mBody, mFooter}` and the sender's names in `mMeta`.
fn card_text(body: &[u8]) -> Value {
    use std::io::Read;
    let mut raw = Vec::new();
    if flate2::read::GzDecoder::new(body).take(1 << 20).read_to_end(&mut raw).is_err() {
        return Value::Null;
    }
    let Ok(v) = rmp_serde::from_slice::<Value>(&raw) else { return Value::Null };
    json!({
        "header": v["mText"]["mHeader"], "body": v["mText"]["mBody"], "footer": v["mText"]["mFooter"],
        "sender_name": v["mMeta"]["mMtPNm"], "sender_island": v["mMeta"]["mMtVNm"],
    })
}

/// What a report is about, from this server's own records: (content, the reported ACNH user).
/// A card (by id) must have been sent to the reporter; a design (by id) and a dream (by digest)
/// are anyone's.
fn reported(d: &Data, me: u64, r: &GameReport) -> (Value, Option<u64>) {
    let id = r.ugc_data["id"].as_u64().or_else(|| r.ugc_data["id"].as_i64().map(|i| i as u64));
    if let Some(c) = id.and_then(|id| d.cards.iter().find(|c| c.id == id && c.to == me)) {
        let content = json!({"kind": "message_card", "card_id": c.id.to_string(), "sender_user_id": c.from.to_string(), "sent_at": c.created_at, "text": card_text(&c.body)});
        return (content, Some(c.from));
    }
    // shortcut: a design report's `ugc_data` is not captured yet; taken to be `{id, digest}` as a card's.
    if let Some(x) = id.and_then(|id| d.designs.iter().find(|x| x.id == id)) {
        let creator = system_parts(d).get(&x.id).copied().or_else(|| d.users.get(&x.owner)?.design_player.as_ref().map(|p| p.0)).unwrap_or(0);
        let content = json!({"kind": "design", "design_id": x.id.to_string(), "code": rustendo_common::util::design_code(x.id), "name": x.name, "pro": x.pro, "use": x.usage,
            "creator": nooklink::dashed("MA", creator), "owner_user_id": x.owner.to_string(), "uploaded_at": x.created_at, "exporter_pid": x.exporter_pid});
        return (content, Some(x.owner));
    }
    // A dream's `id` is the list's `content_id` (1); its `digest` is the body's SHA-1.
    let digest = r.ugc_data["digest"].as_str().filter(|g| !g.is_empty());
    if let Some(x) = digest.and_then(|g| d.dreams.iter().find(|x| x.digest == g)) {
        let a = format!("{:012}", x.id);
        let island = d.lands.get(&x.land).map(|l| l.name.clone());
        let content = json!({"kind": "dream", "dream_address": format!("DA-{}-{}-{}", &a[0..4], &a[4..8], &a[8..12]), "owner_user_id": x.owner.to_string(),
            "island": island, "uploaded_at": x.created_at, "players": r.ugc_data["players"]});
        return (content, Some(x.owner));
    }
    (json!({"kind": "unknown"}), r.user_id)
}

/// A player reports something: stored by the account service (its admin API reviews them) with
/// a snapshot of what was reported, so it stays readable after a card is taken or a dream
/// replaced. -> `{report_id: str}`
async fn report(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<BTreeMap<String, String>>> {
    let me = user(&app, &headers)?;
    let r: GameReport = mp(&body)?;
    let (content, target, reporter_pid, target_pid) = app.db.read(|d| {
        let (content, target) = reported(d, me, &r);
        let pid = |u: Option<u64>| u.and_then(|u| d.users.get(&u)).map(|u| u.pid);
        // An exported design's account is its exporter's, not the ACPatterns player's.
        let target_pid = content["exporter_pid"].as_u64().or(pid(target));
        (content, target, pid(Some(me)), target_pid)
    });
    let (Some(key), Some(host)) = (&app.internal_key, &app.account_host) else {
        tracing::error!("acnh-api: a report came in but RUSTENDO_INTERNAL_KEY / NEX_ACCOUNT_URL are not set");
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "reports are not configured"));
    };
    let forward = json!({
        "game": "acnh",
        "reporter_pid": reporter_pid,
        "target_pid": target_pid,
        "kind": r.kind, "category": r.category, "reason": r.reason, "language": r.language,
        "content": content,
        "game_data": {"reporter_user_id": me.to_string(), "target_user_id": target.map(|t| t.to_string()), "ugc_data": r.ugc_data, "context": r.context},
        "image": r.image.map(|i| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, i)),
    });
    let answer = crate::internal::request(host, key, "POST", "/internal/reports", &forward.to_string()).await.map_err(|e| {
        tracing::error!("acnh-api: report not stored: {e:#}");
        err(StatusCode::SERVICE_UNAVAILABLE, "report not stored")
    })?;
    let id = serde_json::from_str::<Value>(&answer).ok().and_then(|v| v["id"].as_u64()).unwrap_or(0);
    // A string: the game reads `$.report_id` into a 40-byte text buffer and fails the report otherwise.
    Ok(Mp(BTreeMap::from([("report_id".to_string(), id.to_string())])))
}

/// A reward for one user's game: the game reads `body` (up to 0x400 bytes) and confirms it with
/// `rewards/delete`. shortcut: what the body holds is still being worked out (docs/acnh.md).
#[derive(Serialize, Deserialize, Clone)]
struct Reward {
    id: u64,
    to: u64,
    created_at: u64,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

#[derive(Serialize)]
struct RewardEntry {
    id: u64,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

#[derive(Serialize)]
struct Rewards {
    count: usize,
    total: usize,
    rewards: Vec<RewardEntry>,
}

#[derive(Deserialize)]
struct Limit {
    limit: Option<usize>,
}

/// `?limit` -> this user's waiting rewards, oldest first (the game asks for 4).
async fn rewards(State(app): S, headers: HeaderMap, Query(q): Query<Limit>) -> ApiResult<Mp<Rewards>> {
    let me = user(&app, &headers)?;
    Ok(Mp(app.db.read(|d| {
        let mine: Vec<&Reward> = d.rewards.iter().filter(|r| r.to == me).collect();
        let list: Vec<RewardEntry> = mine.iter().take(q.limit.unwrap_or(4).min(100)).map(|r| RewardEntry { id: r.id, body: r.body.clone() }).collect();
        Rewards { count: list.len(), total: mine.len(), rewards: list }
    })))
}

#[derive(Deserialize)]
struct DeleteRewards {
    /// Signed integers, as for message cards.
    id_list: Vec<i64>,
}

/// `{id_list}`: the game took these rewards; only the caller's own are removed.
async fn delete_rewards(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    let ids: Vec<u64> = mp::<DeleteRewards>(&body)?.id_list.into_iter().map(|id| id as u64).collect();
    let n = app.db.write(|d| {
        let before = d.rewards.len();
        d.rewards.retain(|r| !(r.to == me && ids.contains(&r.id)));
        before - d.rewards.len()
    })?;
    tracing::info!("acnh-api: user {me} took rewards {ids:?} ({n} removed)");
    Ok(Mp(BTreeMap::new()))
}

#[derive(Serialize)]
struct Addresses {
    accessed_at: u64,
    addresses: Vec<u8>,
}

/// `{user_ids, since}` -> friends' islands that changed address since then; none are tracked.
async fn updated_addresses(State(app): S, headers: HeaderMap) -> ApiResult<Mp<Addresses>> {
    user(&app, &headers)?;
    Ok(Mp(Addresses { accessed_at: now(), addresses: Vec::new() }))
}

#[derive(Serialize)]
struct ProfileStatus {
    user_profile: &'static str,
    land_profile: &'static str,
}

async fn profile_status(State(app): S, headers: HeaderMap) -> ApiResult<Mp<ProfileStatus>> {
    user(&app, &headers)?;
    Ok(Mp(ProfileStatus { user_profile: "ok", land_profile: "ok" }))
}

/// Stores a blob for the signed-in user under `<data>/acnh/users/<id>/<name>.bin` and returns
/// its SHA-1 (the API's 40-hex digests). Only `[a-z0-9_]` names, so paths cannot escape.
fn store_blob(app: &App, me: u64, name: &str, data: &[u8]) -> ApiResult<String> {
    if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        return Err(err(StatusCode::BAD_REQUEST, "bad resource name"));
    }
    let dir = app.dir.join("users").join(me.to_string());
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{name}.bin"));
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, &path)?;
    Ok(sha1_hex(data))
}

/// shortcut: the request body was not captured; it is kept raw. The answer's keys come from the
/// game's parser. Check against a capture.
async fn save_profile(State(app): S, headers: HeaderMap, Path(id): Path<u64>, body: Bytes) -> ApiResult<Mp<Saved>> {
    let me = user(&app, &headers)?;
    if id != me {
        return Err(err(StatusCode::FORBIDDEN, "not your profile"));
    }
    let digest = store_blob(&app, me, "profile", &body)?;
    // The game reads `$.id`, `$.digest` and `$.created_at` back.
    Ok(Mp(Saved { id: random_u64() >> 1, digest, created_at: now() }))
}

/// `PUT lands/{id}/profile`: an island of this user's account; answers `{id, digest, created_at}`.
/// The game may skip `PUT users/{id}/land`, so a user without an island is linked to this one.
async fn save_land_profile(State(app): S, headers: HeaderMap, Path(id): Path<u64>, body: Bytes) -> ApiResult<Mp<Saved>> {
    let me = user(&app, &headers)?;
    app.db.write(|d| {
        let Some(pid) = d.users.get(&me).map(|u| u.pid) else {
            return Err(err(StatusCode::FORBIDDEN, "not your island"));
        };
        // An island registered on another server becomes this account's (password set on link).
        if d.lands.get(&id).map_or(false, |l| l.pid != pid) {
            return Err(err(StatusCode::FORBIDDEN, "not your island"));
        }
        d.lands.entry(id).or_insert_with(|| adopted_land(pid, String::new()));
        if let Some(u) = d.users.get_mut(&me) {
            u.land.get_or_insert(id);
        }
        Ok(())
    })??;
    let digest = store_blob(&app, me, "land_profile", &body)?;
    Ok(Mp(Saved { id: random_u64() >> 1, digest, created_at: now() }))
}

/// shortcut: the game's parser for this answer was not found; it gets the profile's answer shape.
async fn save_icon(State(app): S, headers: HeaderMap, Path(id): Path<u64>, body: Bytes) -> ApiResult<Mp<Saved>> {
    let me = user(&app, &headers)?;
    if id != me {
        return Err(err(StatusCode::FORBIDDEN, "not your icon"));
    }
    let digest = store_blob(&app, me, "icon", &body)?;
    Ok(Mp(Saved { id: random_u64() >> 1, digest, created_at: now() }))
}

/// The game reads nothing back from this call.
async fn web_service_status(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    if user(&app, &headers)? != id {
        return Err(err(StatusCode::FORBIDDEN, "not your user"));
    }
    Ok(Mp(BTreeMap::new()))
}

#[derive(Deserialize)]
struct Resource {
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
}

#[derive(Serialize)]
struct Saved {
    id: u64,
    digest: String,
    created_at: u64,
}

/// `PUT web_service_resources/{catalog|land_memory|user_memory}` `{data}` (for the NSO app).
async fn save_resource(State(app): S, headers: HeaderMap, Path(name): Path<String>, body: Bytes) -> ApiResult<Mp<Saved>> {
    let me = user(&app, &headers)?;
    let r: Resource = mp(&body)?;
    if r.data.len() > 1 << 20 {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "resource too large"));
    }
    let digest = store_blob(&app, me, &name, &r.data)?;
    nooklink::remember_days(&app, me, &name, &r.data);
    Ok(Mp(Saved { id: random_u64() >> 1, digest, created_at: now() }))
}

const MAX_DESIGNS_PER_USER: usize = 300;
const DESIGN_PARTS: [&str; 4] = ["body", "meta", "net_image", "preview_image"];

/// Creator and design ids are 12 digits. The game shows a Creator ID as it is (MA-XXXX-XXXX-XXXX), a design id in
/// base 30 (`design_code`).
fn twelve_digit_id() -> u64 {
    100_000_000_000 + random_u64() % 900_000_000_000
}

#[derive(Deserialize)]
struct Named {
    name: String,
}

/// `{name}` -> this user's Creator ID `{id}`; the same id on later calls, with the new name.
async fn new_design_player(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<Id>> {
    let me = user(&app, &headers)?;
    let r: Named = mp(&body)?;
    let id = app.db.write(|d| {
        let taken: std::collections::HashSet<u64> = d.users.values().filter_map(|u| u.design_player.as_ref().map(|p| p.0)).collect();
        let u = d.users.get_mut(&me).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "no such user"))?;
        let id = u.design_player.as_ref().map(|p| p.0).unwrap_or_else(|| std::iter::repeat_with(twelve_digit_id).find(|i| !taken.contains(i)).unwrap());
        u.design_player = Some((id, r.name.chars().take(32).collect()));
        Ok::<_, crate::http::ApiError>(id)
    })??;
    Ok(Mp(Id { id }))
}

#[derive(Deserialize)]
struct NewDesign {
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    meta: Vec<u8>,
    #[serde(default, with = "serde_bytes")]
    net_image: Vec<u8>,
    #[serde(default, with = "serde_bytes")]
    preview_image: Vec<u8>,
}

fn design_dir(acnh_dir: &std::path::Path, id: u64) -> PathBuf {
    acnh_dir.join("designs").join(id.to_string())
}

fn write_part(dir: &std::path::Path, part: &str, data: &[u8]) -> std::io::Result<()> {
    let path = dir.join(format!("{part}.bin"));
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, &path)
}

/// `{body, meta, net_image, preview_image}` -> the new design's `{id}`. Needs a Creator ID.
async fn upload_design(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<Id>> {
    let me = user(&app, &headers)?;
    may_upload(&app, me, "acnh.design").await?;
    let r: NewDesign = mp(&body)?;
    if [&r.body, &r.meta, &r.net_image, &r.preview_image].iter().any(|p| p.len() > 256 << 10) || r.body.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "bad design"));
    }
    let id = app.db.write(|d| {
        if d.users.get(&me).and_then(|u| u.design_player.as_ref()).is_none() {
            return Err(err(StatusCode::FORBIDDEN, "no creator id"));
        }
        if d.designs.iter().filter(|x| x.owner == me && !x.removed).count() >= MAX_DESIGNS_PER_USER {
            return Err(err(StatusCode::CONFLICT, "too many designs"));
        }
        let id = std::iter::repeat_with(twelve_digit_id).find(|i| d.designs.iter().all(|x| x.id != *i)).unwrap();
        let t = now();
        let m = design_meta(&r.meta);
        d.designs.push(Design { id, owner: me, created_at: t, updated_at: t, digest: sha1_hex(&r.body), name: m.name, pro: m.pro, usage: m.usage, removed: false, source: None, fingerprint: acnl::fingerprint(&r.body, m.usage), exporter_pid: None });
        Ok(id)
    })??;
    let dir = design_dir(&app.dir, id);
    std::fs::create_dir_all(&dir)?;
    for (part, data) in DESIGN_PARTS.iter().zip([&r.body, &r.meta, &r.net_image, &r.preview_image]) {
        write_part(&dir, part, data)?;
    }
    Ok(Mp(Id { id }))
}

#[derive(Deserialize)]
struct NewMeta {
    #[serde(with = "serde_bytes")]
    meta: Vec<u8>,
}

/// `{meta}`: the owner renames or re-describes a design.
async fn update_design(State(app): S, headers: HeaderMap, Path(id): Path<u64>, body: Bytes) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    may_upload(&app, me, "acnh.design").await?;
    let r: NewMeta = mp(&body)?;
    if r.meta.len() > 256 << 10 {
        return Err(err(StatusCode::BAD_REQUEST, "bad meta"));
    }
    let m = design_meta(&r.meta);
    app.db.write(|d| match d.designs.iter_mut().find(|x| x.id == id && x.owner == me && !x.removed) {
        Some(x) => {
            x.updated_at = now();
            (x.name, x.pro, x.usage) = (m.name, m.pro, m.usage);
            Ok(())
        }
        None => Err(err(StatusCode::NOT_FOUND, "no such design")),
    })??;
    write_part(&design_dir(&app.dir, id), "meta", &r.meta)?;
    Ok(Mp(BTreeMap::new()))
}

async fn delete_design(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    let gone = app.db.write(|d| {
        let before = d.designs.len();
        d.designs.retain(|x| !(x.id == id && x.owner == me));
        before != d.designs.len()
    })?;
    if !gone {
        return Err(err(StatusCode::NOT_FOUND, "no such design"));
    }
    let _ = std::fs::remove_dir_all(design_dir(&app.dir, id));
    Ok(Mp(BTreeMap::new()))
}

fn read_part(app: &App, id: u64, part: &str) -> ApiResult<Vec<u8>> {
    if !app.db.read(|d| d.designs.iter().any(|x| x.id == id && !x.removed)) {
        return Err(err(StatusCode::NOT_FOUND, "no such design"));
    }
    std::fs::read(design_dir(&app.dir, id).join(format!("{part}.bin"))).map_err(|_| err(StatusCode::NOT_FOUND, "no such design"))
}

#[derive(Serialize)]
struct DesignBody {
    id: u64,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

/// `{id, body}` by design id (searching a Design ID).
async fn design(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Mp<DesignBody>> {
    user(&app, &headers)?;
    Ok(Mp(DesignBody { id, body: read_part(&app, id, "body")? }))
}

/// `GET designs/{id}/meta|body`: raw bytes, no auth (as captured; the list hands out these URLs).
async fn design_file(State(app): S, Path((id, part)): Path<(u64, String)>) -> ApiResult<Response> {
    if part != "meta" && part != "body" {
        return Err(err(StatusCode::NOT_FOUND, "no such file"));
    }
    let data = read_part(&app, id, &part)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

#[derive(Serialize)]
struct Address {
    user_id: u64,
    id: u64,
    name: String,
    display_id: u64,
    in_app_id: u64,
}

#[derive(Serialize)]
struct DesignHeader {
    id: u64,
    #[serde(skip_serializing_if = "Option::is_none", flatten)]
    full: Option<DesignFull>,
}

#[derive(Serialize)]
struct DesignFull {
    design_player_id: u64,
    design_player_name: String,
    created_at: u64,
    updated_at: u64,
    address: Address,
    digest: String,
    meta: String,
    body: String,
}

#[derive(Serialize)]
struct List {
    total: usize,
    count: usize,
    headers: Vec<DesignHeader>,
}

/// The portal shows at most 5 pages of 40 per search, so each system player's catalog (Rustendo,
/// ACPatterns) is split into parts: part `k` (from 1) holds its `k`-th 200 normal and `k`-th 200
/// Pro designs, in catalog order, under its Creator ID + `k` (MA-1000-0000-00kk for Rustendo,
/// MA-2000-0000-00kk for ACPatterns). The main ID still finds the newest 200. Removed designs keep
/// their place, so no design changes part.
const PART_SIZE: usize = 200;

/// A system player's design id -> its part's Creator ID.
fn system_parts(d: &Data) -> HashMap<u64, u64> {
    let mut counts: HashMap<(u64, bool), usize> = HashMap::new();
    d.designs
        .iter()
        .filter_map(|x| {
            let creator = design_import::SYSTEM_PLAYERS.iter().find(|(user, _)| *user == x.owner)?.1;
            let n = counts.entry((x.owner, x.pro)).or_default();
            let part = *n / PART_SIZE;
            *n += 1;
            Some((x.id, creator + 1 + part as u64))
        })
        .collect()
}

/// `?offset&limit[&with_binaries=false][&q[design_id]][&q[player_id]][&q[name]][&q[pro]]`, newest first.
/// `with_binaries=false` answers ids only, as captured.
/// A Design ID search sends `q[design_id]` alone (3.0.3 main+0x5e02e4); one that is not a number finds nothing.
/// `q[name]` and `q[pro]` match the design's meta (`mMtDNm`, `mMtPro`).
/// shortcut: a name matches as a case-insensitive substring, Nintendo's rule is not known.
async fn designs(State(app): S, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> ApiResult<Mp<List>> {
    user(&app, &headers)?;
    let num = |k: &str| q.get(k).and_then(|v| v.parse::<u64>().ok());
    let (offset, limit) = (num("offset").unwrap_or(0) as usize, num("limit").unwrap_or(40).min(256) as usize);
    let player = num("q[player_id]");
    let design = q.get("q[design_id]").map(|v| v.parse::<u64>().ok());
    let ids_only = q.get("with_binaries").is_some_and(|v| v == "false");
    let name = q.get("q[name]").map(|n| n.to_lowercase()).filter(|n| !n.is_empty());
    let pro = q.get("q[pro]").map(|v| v == "true");
    let wanted = |x: &Design| design.is_none_or(|id| id == Some(x.id)) && name.as_ref().is_none_or(|n| x.name.to_lowercase().contains(n)) && pro.is_none_or(|p| p == x.pro);
    let (total, list) = app.db.read(|d| {
        let parts = system_parts(d);
        // A Rustendo design answers as its part's Creator ID, except to a search by the main one.
        let creator = |x: &Design| {
            let p = d.users.get(&x.owner)?.design_player.clone()?;
            Some(match parts.get(&x.id) {
                Some(&part) if player != Some(p.0) => (part, p.1),
                _ => p,
            })
        };
        let matching: Vec<&Design> = d.designs.iter().rev().filter(|x| !x.removed).filter(|x| player.is_none() || creator(x).map(|p| p.0) == player).filter(|x| wanted(x)).collect();
        let list = matching
            .iter()
            .skip(offset)
            .take(limit)
            .map(|x| DesignHeader {
                id: x.id,
                full: (!ids_only).then(|| {
                    let (pid, pname) = creator(x).unwrap_or_default();
                    let land_id = d.users.get(&x.owner).and_then(|u| u.land);
                    let land = land_id.and_then(|l| d.lands.get(&l));
                    let url = |part| format!("https://api.hac.lp1.acbaa.srv.nintendo.net/api/v1/designs/{}/{part}", x.id);
                    DesignFull {
                        design_player_id: pid,
                        design_player_name: pname,
                        created_at: x.created_at,
                        updated_at: x.updated_at,
                        address: Address {
                            user_id: x.owner,
                            id: land_id.unwrap_or(0),
                            name: land.map(|l| l.name.clone()).unwrap_or_default(),
                            display_id: land.map_or(0, |l| l.display_id),
                            in_app_id: land.map_or(0, |l| l.in_app_id),
                        },
                        digest: x.digest.clone(),
                        meta: url("meta"),
                        body: url("body"),
                    }
                }),
            })
            .collect::<Vec<_>>();
        (matching.len(), list)
    });
    Ok(Mp(List { total, count: list.len(), headers: list }))
}

/// The searchable fields of a design's meta (MessagePack, sent by the game on upload).
#[derive(Deserialize, Default)]
struct DesignMeta {
    #[serde(rename = "mMtDNm", default)]
    name: String,
    #[serde(rename = "mMtPro", default)]
    pro: bool,
    #[serde(rename = "mMtUse", default)]
    usage: u8,
}

/// A meta that does not parse searches as an unnamed, normal design.
fn design_meta(meta: &[u8]) -> DesignMeta {
    rmp_serde::from_slice(meta).unwrap_or_default()
}

/// `rustendo acnh-import-designs <folder>`: see `design_import`.
pub async fn import_designs() -> anyhow::Result<()> {
    design_import::run().await
}

/// `rustendo acnh-import-dream <folder>`: see `dream_import`.
pub async fn import_dream() -> anyhow::Result<()> {
    dream_import::run().await
}

/// `rustendo acnh-extract <romfs> [out]`: the game data acnh-api uses, from the operator's dump,
/// into `out` (default `ACNH_GAME_DATA`, else `<data>/acnh/game`). Restart acnh-api afterwards.
pub async fn extract_game_data() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(2);
    let romfs = PathBuf::from(args.next().ok_or_else(|| anyhow::anyhow!("usage: rustendo acnh-extract <romfs folder> [output folder]"))?);
    let out = args
        .next()
        .or_else(|| crate::util::env_opt("ACNH_GAME_DATA"))
        .map_or_else(|| data_dir().join("acnh").join("game"), PathBuf::from);
    let shown = out.clone();
    let r = tokio::task::spawn_blocking(move || game_data::extract(&romfs, &out)).await??;
    println!(
        "{}: {} items, {} languages, {} pictures ({} failed). The RomFS is no longer needed by acnh-api; restart it to load this.",
        shown.display(),
        r.items,
        r.regions,
        r.icons,
        r.failed_icons
    );
    Ok(())
}

/// Designs stored before `name`, `pro`, `usage` and `fingerprint` were kept in the store get them
/// from their meta and body files.
fn backfill_design_meta(app: &App) -> anyhow::Result<()> {
    let missing: Vec<u64> = app.db.read(|d| d.designs.iter().filter(|x| !x.removed && (x.name.is_empty() || x.usage == 0 || x.fingerprint.is_none())).map(|x| x.id).collect());
    if missing.is_empty() {
        return Ok(());
    }
    let read = |id: u64, part: &str| std::fs::read(design_dir(&app.dir, id).join(format!("{part}.bin"))).unwrap_or_default();
    let found: HashMap<u64, (DesignMeta, Option<String>)> = missing
        .into_iter()
        .map(|id| {
            let m = design_meta(&read(id, "meta"));
            let print = acnl::fingerprint(&read(id, "body"), m.usage);
            (id, (m, print))
        })
        .collect();
    app.db.write(|d| {
        for x in &mut d.designs {
            if let Some((m, print)) = found.get(&x.id) {
                (x.name, x.pro, x.usage, x.fingerprint) = (m.name.clone(), m.pro, m.usage, print.clone());
            }
        }
    })
}

/// Takes down designs of New Leaf types (`design_import::new_leaf`) that the system players got
/// from the dump or ACPatterns: marked removed (parts keep their place) and their files deleted.
fn remove_new_leaf_designs(app: &App) -> anyhow::Result<()> {
    let ids: Vec<u64> = app.db.write(|d| {
        let system = |owner: u64| design_import::SYSTEM_PLAYERS.iter().any(|p| p.0 == owner);
        d.designs.iter_mut().filter(|x| !x.removed && system(x.owner) && design_import::new_leaf(x.usage)).map(|x| {
            x.removed = true;
            x.id
        }).collect()
    })?;
    for id in &ids {
        let _ = std::fs::remove_dir_all(design_dir(&app.dir, *id));
    }
    if !ids.is_empty() {
        tracing::info!("removed {} system designs of New Leaf types", ids.len());
    }
    Ok(())
}

/// Largest island body taken (captured bodies are about 6 MB).
const MAX_DREAM_BYTES: usize = 16 << 20;

fn dream_dir(acnh_dir: &std::path::Path, id: u64) -> PathBuf {
    acnh_dir.join("dreams").join(id.to_string())
}

#[derive(Serialize)]
struct DreamContent {
    purpose: &'static str,
    number: u8,
    url: String,
    size: u64,
}

#[derive(Serialize)]
struct DreamEntry {
    id: u64,
    meta: String,
    content_id: u8,
    digest: String,
    created_at: u64,
    official_flag: bool,
    contents: Vec<DreamContent>,
}

/// A dream as the Dream Suite list has it (captured): file URLs, body as content 1 "BodyData".
fn dream_entry(x: &Dream) -> DreamEntry {
    let base = format!("https://api.hac.lp1.acbaa.srv.nintendo.net/api/v1/dream_lands/{}", x.id);
    DreamEntry {
        id: x.id,
        meta: format!("{base}/meta"),
        content_id: 1,
        digest: x.digest.clone(),
        created_at: x.created_at,
        official_flag: false,
        contents: vec![DreamContent { purpose: "BodyData", number: 1, url: format!("{base}/contents/1"), size: x.size }],
    }
}

#[derive(Serialize)]
struct Dreams {
    count: usize,
    total: usize,
    dreams: Vec<DreamEntry>,
}

// The direct route can read a body as soon as it is uploaded, even before the metadata arrives.
fn dream_by_id(app: &App, id: u64) -> Option<DreamEntry> {
    app.db.read(|d| d.dreams.iter().find(|x| x.id == id && x.size > 0).map(dream_entry))
}

// List entries need both files. Check them outside the database lock, only for an exact match.
async fn dream_search_hit(app: &App, raw: &str) -> Option<DreamEntry> {
    if raw.len() != 12 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let entry = dream_by_id(app, raw.parse().ok()?)?;
    let dir = dream_dir(&app.dir, entry.id);
    let meta = tokio::fs::metadata(dir.join("meta.bin")).await.ok()?;
    let body = tokio::fs::metadata(dir.join("body.bin")).await.ok()?;
    (meta.is_file() && meta.len() > 0 && body.is_file() && body.len() == entry.contents.first()?.size).then_some(entry)
}

/// An exact `q[id]` lookup still uses the list response. Without an address, list
/// recommendations newest first. Other search types and `q[lang]` await a capture.
async fn dream_lands(State(app): S, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> ApiResult<Mp<Dreams>> {
    user(&app, &headers)?;
    let num = |k: &str| q.get(k).and_then(|v| v.parse::<usize>().ok());
    let (offset, limit) = (num("offset").unwrap_or(0), num("limit").unwrap_or(150).min(256));
    if let Some(raw) = q.get("q[id]") {
        // An explicit address never falls back to unrelated recommendations.
        let hit = dream_search_hit(&app, raw).await;
        let total = hit.iter().len();
        let dreams: Vec<_> = hit.into_iter().skip(offset).take(limit).collect();
        return Ok(Mp(Dreams { count: dreams.len(), total, dreams }));
    }
    let (total, dreams) = app.db.read(|d| {
        let all: Vec<&Dream> = d.dreams.iter().rev().filter(|x| x.recommend).collect();
        (all.len(), all.iter().skip(offset).take(limit).map(|x| dream_entry(x)).collect::<Vec<_>>())
    });
    Ok(Mp(Dreams { count: dreams.len(), total, dreams }))
}

/// `GET dream_lands/{id}`: one dream by its address, as a list entry.
/// shortcut: the answer's shape is the list entry's (the game parses top-level `$.id`,
/// `$.digest`, `$.created_at`); check it against a capture of a dream address search.
async fn dream_land(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Mp<DreamEntry>> {
    user(&app, &headers)?;
    dream_by_id(&app, id).map(Mp).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such dream"))
}

/// A field of an upload: binaries are kept, anything else is skipped.
#[derive(Deserialize)]
#[serde(untagged)]
enum Field {
    Bin(#[serde(with = "serde_bytes")] Vec<u8>),
    #[allow(dead_code)]
    Other(serde::de::IgnoredAny),
}

#[derive(Deserialize, Default)]
struct DreamMeta {
    #[serde(rename = "mMtIsDiscloseRecommend", default)]
    recommend: bool,
}

async fn upload_dream(State(app): S, headers: HeaderMap, body: Bytes) -> ApiResult<Mp<Id>> {
    may_upload(&app, user(&app, &headers)?, "acnh.dream").await?;
    save_dream(&app, &headers, None, &body)
}

async fn upload_dream_at(State(app): S, headers: HeaderMap, Path(id): Path<u64>, body: Bytes) -> ApiResult<Mp<Id>> {
    may_upload(&app, user(&app, &headers)?, "acnh.dream").await?;
    save_dream(&app, &headers, Some(id), &body)
}

/// A save whose island got its dream address elsewhere (another server, Nintendo) uploads to that address without
/// asking for one: it becomes this island's, as islands are adopted (set_land), unless the island already has a
/// dream here.
fn adopt_dream(d: &mut Data, me: u64, land: u64, id: u64) {
    let known = d.dreams.iter().any(|x| x.id == id);
    let has_one = d.dreams.iter().any(|x| x.owner == me || (land != 0 && x.land == land));
    if !known && !has_one && (100_000_000_000..1_000_000_000_000).contains(&id) && id != RUSTENDO_DREAM {
        d.dreams.push(Dream { id, owner: me, land, created_at: now(), digest: String::new(), size: 0, recommend: false, upload_token: String::new() });
    }
}

/// Whether user `me` (on island `land`, 0 if none) may write dream `x`: its uploader, anyone on its
/// island, or another of the same Rustendo account's players (a relinked save is a new player).
fn my_dream(d: &Data, me: u64, land: u64, x: &Dream) -> bool {
    let pid = |user: u64| d.users.get(&user).map(|u| u.pid);
    x.owner == me || (land != 0 && x.land == land) || (pid(me).is_some() && pid(x.owner) == pid(me))
}

/// `POST dream_lands` (or `PUT dream_lands/{id}`): stores the island's dream, replacing the one
/// its island already has (same address), and answers `{id}`, the dream address.
/// shortcut: no upload was ever captured. Guess: a map with a binary `meta` (MessagePack, as
/// `GET .../meta` serves it) and the island body as its largest other binary. Every upload's
/// structure is logged; check it against a capture.
fn save_dream(app: &App, headers: &HeaderMap, at: Option<u64>, body: &[u8]) -> ApiResult<Mp<Id>> {
    let me = user(app, headers)?;
    tracing::info!("acnh-api: dream upload ({} bytes): {}", body.len(), msgpack_shape(body));
    let mut fields: BTreeMap<String, Field> = mp(body)?;
    let meta = match fields.remove("meta") {
        Some(Field::Bin(meta)) => meta,
        // Captured: the game opens an upload with `POST dream_lands {land_id}` alone. It gets the
        // island's address (new, or the one it has); the files come in a later call.
        _ if at.is_none() && fields.contains_key("land_id") => return reserve_dream(app, me),
        _ => return Err(err(StatusCode::BAD_REQUEST, "no meta")),
    };
    let island = fields.into_values().filter_map(|f| if let Field::Bin(b) = f { Some(b) } else { None }).max_by_key(Vec::len).unwrap_or_default();
    if let (Some(id), true) = (at, island.is_empty()) {
        return save_dream_meta(app, me, id, &meta);
    }
    if island.is_empty() || island.len() > MAX_DREAM_BYTES || meta.len() > 64 << 10 {
        return Err(err(StatusCode::BAD_REQUEST, "bad dream"));
    }
    let recommend = rmp_serde::from_slice::<DreamMeta>(&meta).unwrap_or_default().recommend;
    let id = app.db.write(|d| {
        let land = d.users.get(&me).and_then(|u| u.land).unwrap_or(0);
        if let Some(id) = at {
            adopt_dream(d, me, land, id);
        }
        let old = match at {
            Some(id) => match d.dreams.iter().position(|x| x.id == id) {
                Some(i) if my_dream(d, me, land, &d.dreams[i]) => Some(i),
                _ => return Err(err(StatusCode::NOT_FOUND, "no such dream")),
            },
            None => d.dreams.iter().position(|x| x.owner == me || (land != 0 && x.land == land)),
        };
        // Re-uploads move to the end: the list is newest first.
        let id = match old {
            Some(i) => d.dreams.remove(i).id,
            None => std::iter::repeat_with(twelve_digit_id).find(|i| *i != RUSTENDO_DREAM && d.dreams.iter().all(|x| x.id != *i)).unwrap(),
        };
        d.dreams.push(Dream { id, owner: me, land, created_at: now(), digest: sha1_hex(&island), size: island.len() as u64, recommend, upload_token: String::new() });
        Ok(id)
    })??;
    let dir = dream_dir(&app.dir, id);
    std::fs::create_dir_all(&dir)?;
    write_part(&dir, "meta", &meta)?;
    write_part(&dir, "body", &island)?;
    Ok(Mp(Id { id }))
}

/// `PUT dream_lands/{id}` with a meta alone: the meta of a dream whose body came through
/// `storage`.
fn save_dream_meta(app: &App, me: u64, id: u64, meta: &[u8]) -> ApiResult<Mp<Id>> {
    if meta.len() > 64 << 10 {
        return Err(err(StatusCode::BAD_REQUEST, "bad meta"));
    }
    let recommend = rmp_serde::from_slice::<DreamMeta>(meta).unwrap_or_default().recommend;
    app.db.write(|d| {
        let land = d.users.get(&me).and_then(|u| u.land).unwrap_or(0);
        adopt_dream(d, me, land, id);
        match d.dreams.iter().position(|x| x.id == id && my_dream(d, me, land, x)) {
            Some(i) => {
                d.dreams[i].recommend = recommend;
                Ok(())
            }
            None => Err(err(StatusCode::NOT_FOUND, "no such dream")),
        }
    })??;
    let dir = dream_dir(&app.dir, id);
    std::fs::create_dir_all(&dir)?;
    write_part(&dir, "meta", meta)?;
    Ok(Mp(Id { id }))
}

/// The island's dream address, made on first use: `RUSTENDO_DREAM` for the Rustendo account's
/// island (`ACNH_RUSTENDO_PID`) while it is free, else a random one. A dream with no files yet
/// (`size` 0) is not listed and serves no files.
/// shortcut: answers `{id}` only; what else the game reads from this answer is not known yet.
fn reserve_dream(app: &App, me: u64) -> ApiResult<Mp<Id>> {
    let id = app.db.write(|d| {
        let land = d.users.get(&me).and_then(|u| u.land).unwrap_or(0);
        if let Some(x) = d.dreams.iter().find(|x| x.owner == me || (land != 0 && x.land == land)) {
            return x.id;
        }
        let rustendo = app.rustendo_pid.is_some() && d.users.get(&me).map(|u| u.pid) == app.rustendo_pid;
        let id = if rustendo && d.dreams.iter().all(|x| x.id != RUSTENDO_DREAM) {
            RUSTENDO_DREAM
        } else {
            std::iter::repeat_with(twelve_digit_id).find(|i| *i != RUSTENDO_DREAM && d.dreams.iter().all(|x| x.id != *i)).unwrap()
        };
        d.dreams.push(Dream { id, owner: me, land, created_at: now(), digest: String::new(), size: 0, recommend: false, upload_token: String::new() });
        id
    })?;
    Ok(Mp(Id { id }))
}

#[derive(Deserialize)]
struct StorageRequest {
    count: u32,
    endpoint: String,
}

#[derive(Serialize)]
struct Urls {
    urls: Vec<String>,
}

/// `POST dream_lands/{id}/storage {count, endpoint}` (captured: count 1, endpoint "auto") ->
/// `{urls}`: `count` URLs the game sends its dream's contents to, numbered from 1 (1 is the
/// island body, "BodyData").
/// shortcut: guesses the game sends each with PUT or POST, raw, and that only content 1 matters.
async fn dream_storage(State(app): S, headers: HeaderMap, Path(id): Path<u64>, body: Bytes) -> ApiResult<Mp<Urls>> {
    let me = user(&app, &headers)?;
    may_upload(&app, me, "acnh.dream").await?;
    let r: StorageRequest = mp(&body)?;
    tracing::info!("acnh-api: dream storage: count {}, endpoint {:?}", r.count, r.endpoint);
    if !(1..=8).contains(&r.count) {
        return Err(err(StatusCode::BAD_REQUEST, "bad count"));
    }
    let token = app.db.write(|d| {
        let land = d.users.get(&me).and_then(|u| u.land).unwrap_or(0);
        adopt_dream(d, me, land, id);
        let i = d.dreams.iter().position(|x| x.id == id && my_dream(d, me, land, x)).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such dream"))?;
        let x = &mut d.dreams[i];
        (x.owner, x.land) = (me, if land != 0 { land } else { x.land });  // listed under the player uploading it
        if x.upload_token.is_empty() {
            x.upload_token = random_token(24);
        }
        ApiResult::Ok(x.upload_token.clone())
    })??;
    Ok(Mp(Urls { urls: (1..=r.count).map(|n| format!("https://api.hac.lp1.acbaa.srv.nintendo.net/api/v1/dream_lands/{id}/storage/{n}/{token}")).collect() }))
}

/// Content `n` of a dream, sent raw to a URL from `storage` (no token: the URL is the secret).
/// Content 1 is the island body; any other is logged and dropped.
async fn dream_part(State(app): S, Path((id, n, token)): Path<(u64, u32, String)>, body: Bytes) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    tracing::info!("acnh-api: dream content {n}: {} bytes", body.len());
    if body.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "empty content"));
    }
    let part = if n == 1 { "body" } else { "other" };
    app.db.write(|d| match d.dreams.iter_mut().find(|x| x.id == id && !x.upload_token.is_empty() && ct_eq(&x.upload_token, &token)) {
        Some(x) => {
            if n == 1 {
                (x.size, x.digest, x.created_at) = (body.len() as u64, sha1_hex(&body), now());
            }
            Ok(())
        }
        None => Err(err(StatusCode::NOT_FOUND, "no such upload")),
    })??;
    if n == 1 {
        let dir = dream_dir(&app.dir, id);
        std::fs::create_dir_all(&dir)?;
        write_part(&dir, part, &body)?;
    }
    Ok(Mp(BTreeMap::new()))
}

/// After a visit (captured): `POST dream_lands/{id}/feedback {kind}` and
/// `POST dream_land_histories/{user id} {dream_land_id}`.
/// shortcut: answered and dropped; keep them once NookLink's dream history needs the visits.
async fn dream_noted(State(app): S, headers: HeaderMap) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    user(&app, &headers)?;
    Ok(Mp(BTreeMap::new()))
}

async fn delete_dream(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Mp<BTreeMap<String, u8>>> {
    let me = user(&app, &headers)?;
    // An address no dream has any more (moved by `acnh-import-dream`) deletes fine: the game then
    // forgets it, and its next upload asks for the island's address again.
    let gone = app.db.write(|d| {
        let land = d.users.get(&me).and_then(|u| u.land).unwrap_or(0);
        let before = d.dreams.len();
        d.dreams.retain(|x| !(x.id == id && (x.owner == me || (land != 0 && x.land == land))));
        before != d.dreams.len() || d.dreams.iter().all(|x| x.id != id)
    })?;
    if !gone {
        return Err(err(StatusCode::NOT_FOUND, "no such dream"));
    }
    let _ = std::fs::remove_dir_all(dream_dir(&app.dir, id));
    Ok(Mp(BTreeMap::new()))
}

/// `DELETE /internal/dreams/{id}` (`X-Internal-Key`): an admin takes a dream down (the account
/// service's admin API calls this). 404 without the key, like the account service's `/internal`.
async fn admin_delete_dream(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<StatusCode> {
    internal(&app, &headers)?;
    let removed = app.db.write(|d| {
        let before = d.dreams.len();
        d.dreams.retain(|x| x.id != id);
        before != d.dreams.len()
    })?;
    if !removed {
        return Err(err(StatusCode::NOT_FOUND, "no such dream"));
    }
    let _ = std::fs::remove_dir_all(dream_dir(&app.dir, id));
    tracing::info!("acnh-api: dream {id} deleted by an admin");
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /internal/designs/{id}` (`X-Internal-Key`): an admin takes a design down (the account
/// service's admin API calls this). It is marked removed and its files deleted; see `Design::removed`.
async fn admin_delete_design(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<StatusCode> {
    internal(&app, &headers)?;
    let removed = app.db.write(|d| match d.designs.iter_mut().find(|x| x.id == id && !x.removed) {
        Some(x) => {
            x.removed = true;
            true
        }
        None => false,
    })?;
    if !removed {
        return Err(err(StatusCode::NOT_FOUND, "no such design"));
    }
    let _ = std::fs::remove_dir_all(design_dir(&app.dir, id));
    tracing::info!("acnh-api: design {id} deleted by an admin");
    Ok(StatusCode::NO_CONTENT)
}

/// `/internal/*` needs `X-Internal-Key`; 404 otherwise, like the account service's.
fn internal(app: &App, headers: &HeaderMap) -> ApiResult<()> {
    let given = headers.get("x-internal-key").and_then(|v| v.to_str().ok());
    if !matches!((&app.internal_key, given), (Some(k), Some(g)) if ct_eq(k, g)) {
        return Err(err(StatusCode::NOT_FOUND, "not found"));
    }
    Ok(())
}

/// `POST /internal/accounts/{pid}/revoke` (`X-Internal-Key`): the account was banned or locked;
/// its game and NookLink tokens stop working now. -> 204
async fn revoke_account(State(app): S, headers: HeaderMap, Path(pid): Path<u64>) -> ApiResult<StatusCode> {
    internal(&app, &headers)?;
    let n = app.db.write(|d| {
        let users: std::collections::HashSet<u64> = d.users.iter().filter(|(_, u)| u.pid == pid).map(|(id, _)| *id).collect();
        let before = d.tokens.len() + d.web_tokens.len();
        d.tokens.retain(|_, (u, _)| !users.contains(u));
        d.web_tokens.retain(|_, (u, _)| !users.contains(u));
        before - d.tokens.len() - d.web_tokens.len()
    })?;
    tracing::info!("acnh-api: account {pid} revoked ({n} tokens)");
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /internal/designs?offset&limit[&q][&pro][&use][&id][&creator][&all]` (`X-Internal-Key`):
/// Rustendo's design catalog for the website, in catalog order: `{total, designs: [{id, code,
/// name, pro, use, creator}]}`. `q` matches the name as the portal's search does; `use` is the
/// design type (`mMtUse`); `creator` is the part's Creator ID to search in the game. `all=true`
/// (admins) adds players' own uploads, under their Creator ID; `creator` filters by Creator ID
/// (a part's or the main one).
async fn design_catalog(State(app): S, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> ApiResult<axum::Json<Value>> {
    internal(&app, &headers)?;
    let num = |k: &str| q.get(k).and_then(|v| v.parse::<u64>().ok());
    let (offset, limit) = (num("offset").unwrap_or(0) as usize, num("limit").unwrap_or(40).min(100) as usize);
    let name = q.get("q").map(|n| n.to_lowercase()).filter(|n| !n.is_empty());
    let pro = q.get("pro").map(|v| v == "true");
    let usage = num("use");
    let id = num("id");
    let creator = num("creator");
    let all = q.get("all").is_some_and(|v| v == "true");
    Ok(axum::Json(app.db.read(|d| {
        let parts = system_parts(d);
        let main = |x: &Design| d.users.get(&x.owner).and_then(|u| u.design_player.as_ref()).map(|p| p.0);
        let matching: Vec<(&Design, u64)> = d
            .designs
            .iter()
            .filter_map(|x| Some((x, parts.get(&x.id).copied().or_else(|| main(x).filter(|_| all))?)))
            .filter(|(x, c)| creator.is_none_or(|w| w == *c || Some(w) == main(x)))
            .filter(|(x, _)| !x.removed && id.is_none_or(|w| w == x.id) && usage.is_none_or(|w| w == u64::from(x.usage)) && pro.is_none_or(|w| w == x.pro) && name.as_ref().is_none_or(|n| x.name.to_lowercase().contains(n)))
            .collect();
        let designs: Vec<Value> = matching
            .iter()
            .skip(offset)
            .take(limit)
            .map(|(x, p)| {
                let mut v = design_entry(x, *p);
                // For the account service's reports only: the public catalog never asks by id.
                if id.is_some() {
                    v["exporter_pid"] = json!(x.exporter_pid);
                }
                v
            })
            .collect();
        json!({ "total": matching.len(), "designs": designs })
    })))
}

/// A catalog design as the website and ACPatterns see it; `creator` is its part's Creator ID.
fn design_entry(x: &Design, creator: u64) -> Value {
    json!({ "id": x.id.to_string(), "code": rustendo_common::util::design_code(x.id), "name": x.name, "pro": x.pro, "use": x.usage, "creator": nooklink::dashed("MA", creator), "created_at": x.created_at })
}

/// Exports from ACPatterns per Rustendo account: per rolling day, and live at once.
const EXPORTS_PER_DAY: usize = 50;
const EXPORTS_LIVE: usize = MAX_DESIGNS_PER_USER;

#[derive(Deserialize)]
struct AcpatternsExport {
    /// The Rustendo account exporting it (the account service checked the token).
    pid: u64,
    /// The raw ACNL pattern (620 or 2160 bytes), base64.
    data: String,
}

/// `POST /internal/acpatterns/designs` `{pid, data}` (`X-Internal-Key`): publishes an ACNL pattern
/// exported from ACPatterns under the ACPatterns player. Refused: a malformed pattern (400), a
/// hat or standee or an unnamed one (422), a 1:1 copy of a live design (409, naming it), and
/// more than the limits (429). -> the design as `design_entry`.
async fn acpatterns_export(State(app): S, headers: HeaderMap, axum::Json(r): axum::Json<AcpatternsExport>) -> ApiResult<axum::Json<Value>> {
    use base64::Engine;
    internal(&app, &headers)?;
    let raw = base64::engine::general_purpose::STANDARD.decode(r.data.trim()).map_err(|_| err(StatusCode::BAD_REQUEST, "data is not base64"))?;
    let nh = acnl::to_nh(&raw).map_err(|e| match e {
        acnl::AcnlError::Malformed => err(StatusCode::BAD_REQUEST, "not an ACNL pattern (620 or 2160 bytes)"),
        acnl::AcnlError::Unsupported => err(StatusCode::UNPROCESSABLE_ENTITY, "hats and standees can't be exported yet"),
    })?;
    let c = design_import::convert(&nh).ok_or_else(|| err(StatusCode::UNPROCESSABLE_ENTITY, "give the pattern a name first"))?;
    if design_import::new_leaf(c.usage) {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "clothing patterns become New Leaf designs in ACNH, which Rustendo doesn't take; export normal patterns"));
    }
    let print = acnl::fingerprint(&c.body, c.usage).ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "could not read the converted design"))?;
    let t = now();
    let (design, creator) = app.db.write(|d| {
        if let Some(x) = d.designs.iter().find(|x| !x.removed && x.fingerprint.as_deref() == Some(print.as_str())) {
            return Err(err(StatusCode::CONFLICT, format!("this design already exists on Rustendo as {}", rustendo_common::util::design_code(x.id))));
        }
        let mine = d.designs.iter().filter(|x| x.exporter_pid == Some(r.pid));
        if mine.clone().filter(|x| x.created_at + 86400 > t).count() >= EXPORTS_PER_DAY {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, format!("{EXPORTS_PER_DAY} exports a day at most; try again tomorrow")));
        }
        if mine.filter(|x| !x.removed).count() >= EXPORTS_LIVE {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, format!("{EXPORTS_LIVE} exported designs at most; delete some first")));
        }
        design_import::ensure_acpatterns(d);
        let id = std::iter::repeat_with(twelve_digit_id).find(|i| d.designs.iter().all(|x| x.id != *i)).unwrap();
        let x = Design { id, owner: design_import::ACPATTERNS_USER, created_at: t, updated_at: t, digest: sha1_hex(&c.body), name: c.name.clone(), pro: c.pro, usage: c.usage, removed: false, source: None, fingerprint: Some(print.clone()), exporter_pid: Some(r.pid) };
        d.designs.push(x.clone());
        let creator = system_parts(d)[&id];
        Ok((x, creator))
    })??;
    let dir = design_dir(&app.dir, design.id);
    let written = (|| {
        std::fs::create_dir_all(&dir)?;
        write_part(&dir, "meta", &c.meta)?;
        write_part(&dir, "body", &c.body)?;
        if let Some(png) = acnl::preview_png(&nh) {
            std::fs::write(dir.join("preview.png"), png)?;
        }
        if let Some(png) = acnl::qr_png(&raw) {
            std::fs::write(dir.join("qr.png"), png)?;
        }
        std::io::Result::Ok(())
    })();
    if let Err(e) = written {
        // No half-published design: take the record back out.
        app.db.write(|d| d.designs.retain(|x| x.id != design.id))?;
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e.into());
    }
    tracing::info!("acnh-api: design {} exported from ACPatterns by account {}", design.id, r.pid);
    Ok(axum::Json(design_entry(&design, creator)))
}

#[derive(Deserialize)]
struct ExporterQuery {
    pid: u64,
}

/// `GET /internal/acpatterns/designs?pid` (`X-Internal-Key`): that account's live exports, newest first.
async fn acpatterns_list(State(app): S, headers: HeaderMap, Query(q): Query<ExporterQuery>) -> ApiResult<axum::Json<Value>> {
    internal(&app, &headers)?;
    Ok(axum::Json(app.db.read(|d| {
        let parts = system_parts(d);
        let designs: Vec<Value> = d.designs.iter().rev().filter(|x| !x.removed && x.exporter_pid == Some(q.pid)).map(|x| design_entry(x, parts.get(&x.id).copied().unwrap_or(0))).collect();
        json!({ "designs": designs })
    })))
}

/// `DELETE /internal/acpatterns/designs/{id}?pid` (`X-Internal-Key`): the exporter takes their
/// design down, as an admin would (`admin_delete_design`); 404 for anyone else's.
async fn acpatterns_delete(State(app): S, headers: HeaderMap, Path(id): Path<u64>, Query(q): Query<ExporterQuery>) -> ApiResult<StatusCode> {
    internal(&app, &headers)?;
    let removed = app.db.write(|d| match d.designs.iter_mut().find(|x| x.id == id && !x.removed && x.exporter_pid == Some(q.pid)) {
        Some(x) => {
            x.removed = true;
            true
        }
        None => false,
    })?;
    if !removed {
        return Err(err(StatusCode::NOT_FOUND, "no such design"));
    }
    let _ = std::fs::remove_dir_all(design_dir(&app.dir, id));
    tracing::info!("acnh-api: design {id} deleted by its exporter {}", q.pid);
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /internal/designs/{id}/preview|qr` (`X-Internal-Key`): a design's picture from the
/// dump it was imported from (PNG), for the website's catalog.
async fn design_picture(State(app): S, headers: HeaderMap, Path((id, picture)): Path<(u64, String)>) -> ApiResult<Response> {
    internal(&app, &headers)?;
    if picture != "preview" && picture != "qr" {
        return Err(err(StatusCode::NOT_FOUND, "no such picture"));
    }
    let bytes = tokio::fs::read(design_dir(&app.dir, id).join(format!("{picture}.png"))).await.map_err(|_| err(StatusCode::NOT_FOUND, "no picture"))?;
    Ok(([(header::CONTENT_TYPE, "image/png")], bytes).into_response())
}

/// `GET /internal/accounts/{pid}/summary` (`X-Internal-Key`): what this server holds for the
/// account, for the admin tools: its players and islands, dreams, custom designs, Happy Home
/// Network homes and Slumber Islands.
async fn account_summary(State(app): S, headers: HeaderMap, Path(pid): Path<u64>) -> ApiResult<axum::Json<Value>> {
    internal(&app, &headers)?;
    let mut v = app.db.read(|d| {
        let users: Vec<u64> = d.users.iter().filter(|(_, u)| u.pid == pid).map(|(id, _)| *id).collect();
        let land_name = |l: u64| d.lands.get(&l).map(|l| l.name.clone());
        let players: Vec<Value> = users
            .iter()
            .map(|id| {
                let u = &d.users[id];
                // Both ids exist only once the player registers in game (Custom Designs Portal / Happy Home Network).
                let creator = u.design_player.as_ref().map(|p| dashed("MA", p.0));
                let designer = u.resort_planner.as_ref().map(|p| dashed("DS", p.id));
                json!({ "user_id": id.to_string(), "name": u.name, "island": u.land.and_then(land_name), "last_seen": u.seen, "creator_id": creator, "designer_id": designer, "hidden": u.hidden })
            })
            .collect();
        let islands: Vec<Value> = d.lands.iter().filter(|(_, l)| l.pid == pid).map(|(id, l)| json!({ "id": id.to_string(), "name": l.name, "hemisphere": l.hemisphere })).collect();
        let dreams: Vec<Value> = d
            .dreams
            .iter()
            .filter(|x| users.contains(&x.owner))
            .map(|x| {
                json!({ "address": dashed("DA", x.id), "island": land_name(x.land), "uploaded": x.created_at, "size": x.size })
            })
            .collect();
        let designs: Vec<Value> = d.designs.iter().filter(|x| users.contains(&x.owner) && !x.removed).map(|x| json!({ "id": x.id.to_string(), "name": x.name, "pro": x.pro, "updated": x.updated_at })).collect();
        let homes = d.resorts.iter().filter(|r| users.contains(&r.owner)).count();
        let cards = d.cards.iter().filter(|c| users.contains(&c.from)).count();
        json!({ "players": players, "islands": islands, "dreams": dreams, "designs": designs, "hhn_homes": homes, "message_cards_sent": cards })
    });
    v["slumber_islands"] = json!(crate::datastore::objects_of(&app.dir, pid));
    Ok(axum::Json(v))
}

/// `POST /internal/accounts/{pid}/players/{id}/hide` (`X-Internal-Key`): takes one of the
/// account's players off its website dashboard. The player keeps its data and ids; its next
/// sign-in in game (`auth_token`, or `POST /users` of a relinked save) lists it again.
async fn hide_player(State(app): S, headers: HeaderMap, Path((pid, id)): Path<(u64, u64)>) -> ApiResult<StatusCode> {
    internal(&app, &headers)?;
    app.db.write(|d| match d.users.get_mut(&id) {
        Some(u) if u.pid == pid => {
            u.hidden = true;
            Ok(StatusCode::NO_CONTENT)
        }
        _ => Err(err(StatusCode::NOT_FOUND, "no such player on this account")),
    })?
}

fn dream_file(app: &App, id: u64, part: &str) -> ApiResult<Response> {
    if !app.db.read(|d| d.dreams.iter().any(|x| x.id == id)) {
        return Err(err(StatusCode::NOT_FOUND, "no such dream"));
    }
    let data = std::fs::read(dream_dir(&app.dir, id).join(format!("{part}.bin"))).map_err(|_| err(StatusCode::NOT_FOUND, "no such dream"))?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

/// `GET dream_lands/{id}/meta`: raw MessagePack meta, no auth (as captured).
async fn dream_meta_file(State(app): S, Path(id): Path<u64>) -> ApiResult<Response> {
    dream_file(&app, id, "meta")
}

/// `GET dream_lands/{id}/contents/1`: the island body, no auth (as captured).
async fn dream_body_file(State(app): S, Path((id, n)): Path<(u64, u8)>) -> ApiResult<Response> {
    if n != 1 {
        return Err(err(StatusCode::NOT_FOUND, "no such file"));
    }
    dream_file(&app, id, "body")
}

/// Unmapped call: logged (method, path, auth scheme, body structure) so it can be built. String
/// contents and binary are never logged, only their lengths: the body may hold a password.
async fn unmapped(req: Request) -> StatusCode {
    let (method, uri) = (req.method().clone(), req.uri().path().to_string());
    let auth = match bearer(req.headers()) {
        Some(t) if t.matches('.').count() == 2 => "Bearer <jwt>",
        Some(_) => "Bearer <token>",
        None => "none",
    };
    let body = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    tracing::warn!("acnh-api: not implemented: {method} {uri} (auth {auth}, {} bytes): {}", body.len(), msgpack_shape(&body));
    StatusCode::NOT_FOUND
}

/// Structure of a MessagePack value: maps with key names, value types, string and binary lengths
/// and numbers; never string or binary contents.
fn msgpack_shape(b: &[u8]) -> String {
    fn walk(b: &[u8], i: &mut usize, depth: usize) -> Option<String> {
        let t = *b.get(*i)?;
        *i += 1;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = b.get(*i..*i + n)?;
            *i += n;
            Some(s)
        };
        let be = |s: &[u8]| s.iter().fold(0u64, |a, &x| a << 8 | x as u64);
        let (kind, len) = match t {
            0x00..=0x7f => return Some(t.to_string()),
            0xe0..=0xff => return Some((t as i8).to_string()),
            0xc0 => return Some("nil".into()),
            0xc2 | 0xc3 => return Some((t == 0xc3).to_string()),
            0xcc..=0xcf => return Some(be(take(1 << (t - 0xcc))?).to_string()),
            0xd0..=0xd3 => return Some(format!("int({})", be(take(1 << (t - 0xd0))?))),
            0xca | 0xcb => return take(if t == 0xca { 4 } else { 8 }).map(|_| "float".into()),
            0xa0..=0xbf => ("str", (t & 0x1f) as usize),
            0xd9..=0xdb => ("str", be(take(1 << (t - 0xd9))?) as usize),
            0xc4..=0xc6 => ("bin", be(take(1 << (t - 0xc4))?) as usize),
            0x80..=0x8f => ("map", (t & 0x0f) as usize),
            0xde | 0xdf => ("map", be(take(if t == 0xde { 2 } else { 4 })?) as usize),
            0x90..=0x9f => ("array", (t & 0x0f) as usize),
            0xdc | 0xdd => ("array", be(take(if t == 0xdc { 2 } else { 4 })?) as usize),
            _ => return Some(format!("type 0x{t:02x}")),
        };
        match kind {
            "str" | "bin" => take(len).map(|_| format!("{kind}({len})")),
            _ if depth > 6 => Some(format!("{kind}(…)")),
            "map" => {
                let mut parts = Vec::new();
                for _ in 0..len {
                    // Keys are field names: shown in full.
                    let key = match *b.get(*i)? {
                        k @ 0xa0..=0xbf => {
                            let n = (k & 0x1f) as usize;
                            let s = b.get(*i + 1..*i + 1 + n)?;
                            *i += 1 + n;
                            String::from_utf8_lossy(s).into_owned()
                        }
                        _ => walk(b, i, depth + 1)?,
                    };
                    parts.push(format!("{key}: {}", walk(b, i, depth + 1)?));
                }
                Some(format!("{{{}}}", parts.join(", ")))
            }
            _ => {
                let items: Option<Vec<String>> = (0..len).map(|_| walk(b, i, depth + 1)).collect();
                Some(format!("[{}]", items?.join(", ")))
            }
        }
    }
    if b.is_empty() {
        return "empty".into();
    }
    let mut i = 0;
    walk(b, &mut i, 0).unwrap_or_else(|| "not MessagePack".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Claims;

    use axum::body::Body;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    pub(super) fn app() -> (Router, Keys) {
        app_with_account(None)
    }

    /// `account_host`: a stand-in account service to ask about accounts (none: never asks).
    fn app_with_account(account_host: Option<String>) -> (Router, Keys) {
        let dir = std::env::temp_dir().join(format!("rustendo-acnh-{}", random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = Keys::from_file(&dir.join("k.pem")).unwrap();
        let app = Arc::new(App { db: JsonStore::open(dir.join("api.json")).unwrap(), keys: Keys::from_file(&dir.join("k.pem")).unwrap(), dir, game: None, internal_key: Some("secret".into()), account_host, rustendo_pid: Some(1_000_001) });
        (router(app), keys)
    }

    /// An account service whose `/internal/accounts/{pid}` answers `status` (shared, so a test can change it).
    async fn fake_account_service(status: Arc<std::sync::Mutex<Value>>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let svc = Router::new().route("/internal/accounts/{pid}", get(move || async move { axum::Json(status.lock().unwrap().clone()) }));
        tokio::spawn(async move { axum::serve(listener, svc).await });
        host
    }

    #[tokio::test]
    async fn bans_end_game_sessions_and_dream_uploads() {
        let status = Arc::new(std::sync::Mutex::new(json!({"banned": false, "locked": false, "restrictions": []})));
        let (app, keys) = app_with_account(Some(fake_account_service(status.clone()).await));
        let id_token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let (_, u) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "P", "birth_month": 1, "birth_date": 2}))).await;
        let sign_in = || call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(json!({"id": u["id"], "password": u["password"]})));
        let t = sign_in().await.1["token"].as_str().unwrap().to_string();
        let t = Some(t.as_str());

        // Dream upload ban: no upload, the rest of the game still works.
        *status.lock().unwrap() = json!({"banned": false, "locked": false, "restrictions": ["acnh.dream"]});
        assert_eq!(call(&app, "POST", "/api/v1/dream_lands", t, Some(json!({"land_id": 5}))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "POST", "/api/v1/dream_lands/1/storage", t, Some(json!({"count": 1}))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "GET", "/api/v1/friends", t, None).await.0, StatusCode::OK);
        *status.lock().unwrap() = json!({"banned": false, "locked": false, "restrictions": []});
        assert_eq!(call(&app, "POST", "/api/v1/dream_lands", t, Some(json!({"land_id": 5}))).await.0, StatusCode::OK, "lifted");

        // Other game restrictions stop their own uploads only.
        *status.lock().unwrap() = json!({"banned": false, "locked": false, "restrictions": ["acnh.hhn", "acnh.design"]});
        assert_eq!(call(&app, "POST", "/api/v1/resorts", t, Some(json!({}))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "POST", "/api/v1/designs", t, Some(json!({}))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "POST", "/api/v1/dream_lands", t, Some(json!({"land_id": 5}))).await.0, StatusCode::OK);
        *status.lock().unwrap() = json!({"banned": false, "locked": false, "restrictions": []});

        // The admin summary: internal key only; lists the account's players and dreams.
        let summary = |key: &'static str| {
            let app = app.clone();
            async move {
                let res = app.oneshot(axum::http::Request::builder().uri("/internal/accounts/1000001/summary").header("x-internal-key", key).body(Body::empty()).unwrap()).await.unwrap();
                (res.status(), serde_json::from_slice::<Value>(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap_or_default())
            }
        };
        assert_eq!(summary("wrong").await.0, StatusCode::NOT_FOUND);
        let (s, v) = summary("secret").await;
        assert_eq!((s, v["players"][0]["name"].as_str(), v["dreams"].as_array().map(Vec::len)), (StatusCode::OK, Some("P"), Some(1)));
        assert!(v["dreams"][0]["address"].as_str().is_some_and(|a| a.starts_with("DA-") && a.len() == 17));

        // Delink: the player leaves the dashboard (another account's cannot); signing in brings it back.
        let hide = |pid: u64, key: &'static str| {
            let (app, uri) = (app.clone(), format!("/internal/accounts/{pid}/players/{}/hide", u["id"]));
            async move { app.oneshot(axum::http::Request::builder().method("POST").uri(uri).header("x-internal-key", key).body(Body::empty()).unwrap()).await.unwrap().status() }
        };
        assert_eq!(hide(1000002, "secret").await, StatusCode::NOT_FOUND);
        assert_eq!(hide(1000001, "secret").await, StatusCode::NO_CONTENT);
        assert_eq!(summary("secret").await.1["players"][0]["hidden"], true);
        sign_in().await;
        assert_eq!(summary("secret").await.1["players"][0]["hidden"], false);
        assert_eq!(dashed("DS", 1), "DS-0000-0000-0001");

        // Ban: the account service revokes; the token stops at once, and a new one is refused
        // although the id_token is still valid.
        *status.lock().unwrap() = json!({"banned": true, "locked": false, "restrictions": []});
        let revoke = |key: &'static str| {
            let app = app.clone();
            async move { app.oneshot(axum::http::Request::builder().method("POST").uri("/internal/accounts/1000001/revoke").header("x-internal-key", key).body(Body::empty()).unwrap()).await.unwrap().status() }
        };
        assert_eq!(revoke("wrong").await, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, "GET", "/api/v1/friends", t, None).await.0, StatusCode::OK, "not revoked by a wrong key");
        assert_eq!(revoke("secret").await, StatusCode::NO_CONTENT);
        assert_eq!(call(&app, "GET", "/api/v1/friends", t, None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(sign_in().await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "Q"}))).await.0, StatusCode::FORBIDDEN);
        *status.lock().unwrap() = json!({"banned": false, "locked": false, "restrictions": []});
        assert_eq!(sign_in().await.0, StatusCode::OK, "unbanned");
    }

    /// Sends `body` (a JSON value, sent as MessagePack) and decodes the MessagePack answer.
    pub(super) async fn call(app: &Router, method: &str, uri: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        let mut req = axum::http::Request::builder().method(method).uri(uri).header("content-type", "application/x-msgpack");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let bytes = body.map(|b| rmp_serde::to_vec_named(&b).unwrap()).unwrap_or_default();
        let res = app.clone().oneshot(req.body(Body::from(bytes)).unwrap()).await.unwrap();
        let status = res.status();
        let raw = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, rmp_serde::from_slice(&raw).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn dream_address_from_elsewhere_or_another_player_of_the_account() {
        let (app, keys) = app();
        let sign_in = |pid: u64, in_app_id: u64| {
            let (app, id_token) = (app.clone(), keys.sign(&Claims::new("id_token", "x", "app", 60, Some(pid)), None).unwrap());
            async move {
                let land = json!({"name": "Isle", "display_id": 2, "in_app_id": in_app_id, "region": 1, "hemisphere": 0});
                call(&app, "POST", "/api/v1/lands", Some(&id_token), Some(land)).await;
                let (_, u) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "P", "birth_month": 1, "birth_date": 2}))).await;
                let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(json!({"id": u["id"], "password": u["password"]}))).await;
                r["token"].as_str().unwrap().to_string()
            }
        };
        let storage = |t: String, id: u64| {
            let app = app.clone();
            async move { call(&app, "POST", &format!("/api/v1/dream_lands/{id}/storage"), Some(&t), Some(json!({"count": 1, "endpoint": "auto"}))).await.0 }
        };
        let (me, other) = (sign_in(1_000_005, 7).await, sign_in(1_000_006, 9).await);
        // An address the island got elsewhere: adopted on its first upload, not by anyone else after.
        assert_eq!(storage(me.clone(), 123_456_789_012).await, StatusCode::OK);
        assert_eq!(storage(other.clone(), 123_456_789_012).await, StatusCode::NOT_FOUND);
        // Not an address (out of range), or a second one for an island that has a dream: refused.
        assert_eq!(storage(other, 5).await, StatusCode::NOT_FOUND);
        assert_eq!(storage(me, 223_456_789_012).await, StatusCode::NOT_FOUND);
        // The same account's other player (a relinked save) may upload to it.
        let second = sign_in(1_000_005, 8).await;
        assert_eq!(storage(second, 123_456_789_012).await, StatusCode::OK);
        // Its meta (PUT dream_lands/{id}) adopts it the same way when it comes first; not anyone else's.
        let meta = rmp_serde::to_vec_named(&json!({"mMtVNm": "Isle"})).unwrap();
        let third = sign_in(1_000_007, 10).await;
        let body = Some(json!({"meta": meta}));
        assert_eq!(call(&app, "PUT", "/api/v1/dream_lands/323456789012", Some(&third), body.clone()).await.0, StatusCode::OK);
        assert_eq!(call(&app, "PUT", "/api/v1/dream_lands/123456789012", Some(&third), body).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn relinked_save_keeps_its_island_and_player() {
        let (app, keys) = app();
        let token = |pid| keys.sign(&Claims::new("id_token", "x", "app", 60, Some(pid)), None).unwrap();
        let (me, other) = (token(1_000_001), token(1_000_002));
        let land = json!({"name": "Isle", "display_id": 2, "in_app_id": 7, "region": 1, "hemisphere": 0});
        let player = json!({"name": "Player", "birth_month": 1, "birth_date": 2});
        let (_, l1) = call(&app, "POST", "/api/v1/lands", Some(&me), Some(land.clone())).await;
        let (_, u1) = call(&app, "POST", "/api/v1/users", Some(&me), Some(player.clone())).await;

        // The same save registers again (relinked): the same ids, new passwords; an older copy still
        // signs in on this account, but not on another.
        let (_, l2) = call(&app, "POST", "/api/v1/lands", Some(&me), Some(land.clone())).await;
        let (_, u2) = call(&app, "POST", "/api/v1/users", Some(&me), Some(player.clone())).await;
        assert_eq!((l2["id"].clone(), u2["id"].clone()), (l1["id"].clone(), u1["id"].clone()));
        assert_ne!(u2["password"], u1["password"]);
        let auth = |u: &Value| json!({"id": u["id"], "password": u["password"]});
        assert_eq!(call(&app, "POST", "/api/v1/auth_token", Some(&me), Some(auth(&u2))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/auth_token", Some(&me), Some(auth(&u1))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/auth_token", Some(&other), Some(auth(&u1))).await.0, StatusCode::UNAUTHORIZED);

        // Another player on that island, another island, or another account: new ids.
        call(&app, "POST", "/api/v1/lands", Some(&me), Some(land.clone())).await;
        let second = json!({"name": "Second", "birth_month": 3, "birth_date": 4});
        assert_ne!(call(&app, "POST", "/api/v1/users", Some(&me), Some(second)).await.1["id"], u1["id"]);
        let isle2 = json!({"name": "Isle", "display_id": 2, "in_app_id": 8, "region": 1, "hemisphere": 0});
        assert_ne!(call(&app, "POST", "/api/v1/lands", Some(&me), Some(isle2)).await.1["id"], l1["id"]);
        assert_ne!(call(&app, "POST", "/api/v1/lands", Some(&other), Some(land)).await.1["id"], l1["id"]);
    }

    #[tokio::test]
    async fn resort_planner_id_and_profile() {
        let (app, keys) = app();
        let id_token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let land = json!({"name": "Isle", "display_id": 2, "in_app_id": 7, "region": 1, "hemisphere": 0});
        call(&app, "POST", "/api/v1/lands", Some(&id_token), Some(land)).await;
        let (_, u) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "Player", "birth_month": 1, "birth_date": 2}))).await;
        let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(json!({"id": u["id"], "password": u["password"]}))).await;
        let t = r["token"].as_str().unwrap().to_string();
        let t = Some(t.as_str());

        // A random 12-digit id, never Rustendo's 1000-0000-0000, the same on a second call.
        let (s, p) = call(&app, "POST", "/api/v1/resort_planners", t, None).await;
        let id = p["id"].as_u64().unwrap();
        assert_eq!(s, StatusCode::OK);
        assert!((100_000_000_001..1_000_000_000_000).contains(&id));
        assert_eq!(call(&app, "POST", "/api/v1/resort_planners", t, None).await.1["id"], id);

        let card = json!({"mCoordinatorGrade": 2, "mIsDiscloseRecommend": true, "mPNm": "Player", "mGender": 1, "mPromotionColor": 3});
        assert_eq!(call(&app, "PUT", &format!("/api/v1/resort_planners/{id}/profile"), t, Some(card)).await.0, StatusCode::OK);
        // `user_icon` is binary, which `call`'s JSON value cannot hold: decoded here into the keys checked.
        #[derive(Deserialize, Debug, PartialEq)]
        struct Card {
            name: String,
            gender: u8,
            grade: u32,
            promotion_color: u32,
        }
        let req = axum::http::Request::builder().uri(format!("/api/v1/resort_planners/{id}/profile")).header("authorization", format!("Bearer {}", t.unwrap()));
        let res = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let c: Card = rmp_serde::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        assert_eq!(c, Card { name: "Player".into(), gender: 1, grade: 2, promotion_color: 3 });
        assert_eq!(call(&app, "GET", "/api/v1/resort_planners/123456789012/profile", t, None).await.0, StatusCode::NOT_FOUND);

        // Publishing: one home per slot, listed by designer and in the pickup lists, its files served.
        let home = |b: u8| json!({"slot": 0, "body": vec![b; 8], "meta": [2], "image1": [3], "web_image1": [4]});
        let (s, h) = call(&app, "POST", "/api/v1/resorts", t, Some(home(1))).await;
        assert_eq!(s, StatusCode::OK);
        let home_id = h["id"].as_u64().unwrap();
        assert_eq!(call(&app, "POST", "/api/v1/resorts", t, Some(home(9))).await.1["id"], home_id);
        let mine = format!("/api/v1/resorts?offset=0&limit=300&q%5Bsearch_type%5D=id_search&q%5Bresort_planner_id%5D={id}");
        // `user_icon` must be MessagePack binary (the game's reader for it takes nothing else).
        #[derive(Deserialize)]
        struct Homes {
            count: usize,
            headers: Vec<HomeHeader>,
        }
        #[derive(Deserialize)]
        struct HomeHeader {
            id: u64,
            resort_planner_id: u64,
            slot: u32,
            user_icon: serde_bytes::ByteBuf,
        }
        for uri in [mine.as_str(), "/api/v1/resorts?offset=0&limit=300&q%5Bsearch_type%5D=pickup&q%5Bpickup_type%5D=unique"] {
            let req = axum::http::Request::builder().uri(uri).header("authorization", format!("Bearer {}", t.unwrap()));
            let raw = axum::body::to_bytes(app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap().into_body(), 1 << 20).await.unwrap();
            assert!(raw.windows(10).any(|w| w == b"\xa9user_icon"));
            let l: Homes = rmp_serde::from_slice(&raw).unwrap();
            assert_eq!((l.count, l.headers[0].id, l.headers[0].resort_planner_id, l.headers[0].user_icon.len()), (1, home_id, id, 0));
            let at = raw.windows(10).position(|w| w == b"\xa9user_icon").unwrap() + 10;
            assert_eq!(raw[at], 0xc4, "user_icon is bin 8");
        }
        let (_, l) = call(&app, "GET", "/api/v1/resorts?q%5Bsearch_type%5D=id_search&q%5Bresort_planner_id%5D=123456789012", t, None).await;
        assert_eq!(l["count"].as_u64(), Some(0));
        let req = axum::http::Request::builder().uri(format!("/api/v1/resorts/{home_id}/body"));
        let res = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec(), vec![9; 8]);

        // A second home goes after the first; rearranging puts it first; deleting removes it.
        let mut second = home(5);
        second["slot"] = json!(1);
        let second_id = call(&app, "POST", "/api/v1/resorts", t, Some(second)).await.1["id"].as_u64().unwrap();
        let ids = |app: Router| {
            let mine = mine.clone();
            async move {
                let req = axum::http::Request::builder().uri(mine).header("authorization", format!("Bearer {}", t.unwrap()));
                let raw = axum::body::to_bytes(app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap().into_body(), 1 << 20).await.unwrap();
                rmp_serde::from_slice::<Homes>(&raw).unwrap().headers.iter().map(|h| (h.id, h.slot)).collect::<Vec<_>>()
            }
        };
        assert_eq!(ids(app.clone()).await, vec![(home_id, 0), (second_id, 1)]);
        assert_eq!(call(&app, "PUT", "/api/v1/resorts/orders", t, Some(json!({"orders": [second_id, home_id, 0, 0]}))).await.0, StatusCode::OK);
        assert_eq!(ids(app.clone()).await, vec![(second_id, 0), (home_id, 1)]);
        assert_eq!(call(&app, "DELETE", &format!("/api/v1/resorts/{second_id}"), t, None).await.0, StatusCode::OK);
        assert_eq!(ids(app.clone()).await, vec![(home_id, 1)]);
        assert_eq!(call(&app, "DELETE", &format!("/api/v1/resorts/{second_id}"), t, None).await.0, StatusCode::NOT_FOUND);

        // A designer id from another network becomes the saving user's; one held by another account
        // is answered 200 (a refusal ends the game's connection) but stays with its owner.
        let card = |n: &str| json!({"mPNm": n, "mGender": 0, "mCoordinatorGrade": 1, "mPromotionColor": 0});
        let foreign = "/api/v1/resort_planners/555555555555/profile";
        assert_eq!(call(&app, "PUT", foreign, t, Some(card("Player"))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/resort_planners", t, None).await.1["id"], 555_555_555_555u64);
        let other_token = keys.sign(&Claims::new("id_token", "y", "app", 60, Some(1_000_002)), None).unwrap();
        let (_, o) = call(&app, "POST", "/api/v1/users", Some(&other_token), Some(json!({"name": "Other", "birth_month": 3, "birth_date": 4}))).await;
        let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&other_token), Some(json!({"id": o["id"], "password": o["password"]}))).await;
        let other = r["token"].as_str();
        assert_eq!(call(&app, "PUT", foreign, other, Some(card("Other"))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "PUT", "/api/v1/resort_planners/100000000000/profile", other, Some(card("Other"))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/resort_planners", t, None).await.1["id"], 555_555_555_555u64);
        assert_eq!(call(&app, "POST", "/api/v1/resorts", other, Some(home(7))).await.0, StatusCode::FORBIDDEN, "still no designer");

        // The save's online ids cleared, back on the same account as a new user: its designer and homes follow.
        let (_, n) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "Player", "birth_month": 1, "birth_date": 2}))).await;
        assert_ne!(n["id"], u["id"]);
        let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(json!({"id": n["id"], "password": n["password"]}))).await;
        let new = r["token"].as_str();
        assert_eq!(call(&app, "PUT", foreign, new, Some(card("Player"))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/resort_planners", new, None).await.1["id"], 555_555_555_555u64);
        assert_eq!(call(&app, "DELETE", &format!("/api/v1/resorts/{home_id}"), new, None).await.0, StatusCode::OK);
        assert_ne!(call(&app, "POST", "/api/v1/resort_planners", t, None).await.1["id"], 555_555_555_555u64);
    }

    #[tokio::test]
    async fn dream_address_search_filters_before_paging() {
        let (app, keys) = app();
        let publish = |pid: u64, byte: u8| {
            let app = app.clone();
            let account = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(pid)), None).unwrap();
            async move {
                let player = json!({"name": "Player", "birth_month": 1, "birth_date": 2});
                let (_, u) = call(&app, "POST", "/api/v1/users", Some(&account), Some(player)).await;
                let credentials = json!({"id": u["id"], "password": u["password"]});
                let (_, auth) = call(&app, "POST", "/api/v1/auth_token", Some(&account), Some(credentials)).await;
                let token = auth["token"].as_str().unwrap().to_string();
                let meta = rmp_serde::to_vec_named(&json!({"mMtIsDiscloseRecommend": true})).unwrap();
                let upload = json!({"meta": meta, "body": [byte]});
                let (status, dream) = call(&app, "POST", "/api/v1/dream_lands", Some(&token), Some(upload)).await;
                assert_eq!(status, StatusCode::OK);
                (token, dream["id"].as_u64().unwrap())
            }
        };
        let (_, older) = publish(1_000_005, 7).await;
        let (visitor, newer) = publish(1_000_006, 9).await;
        let t = Some(visitor.as_str());
        let list = "/api/v1/dream_lands";
        let browse = call(&app, "GET", &format!("{list}?q%5Bsearch_type%5D=recommend"), t, None).await.1;
        assert_eq!((browse["total"].as_u64(), browse["dreams"][0]["id"].as_u64()), (Some(2), Some(newer)));

        let uri = format!("{list}?offset=0&limit=1&q%5Bid%5D={older}");
        assert_eq!(call(&app, "GET", &uri, None, None).await.0, StatusCode::UNAUTHORIZED);
        let direct = call(&app, "GET", &format!("{list}/{older}"), t, None).await.1;
        assert_eq!(direct["id"], older);
        assert_eq!(call(&app, "GET", &uri, t, None).await, (StatusCode::OK, json!({"total": 1, "count": 1, "dreams": [direct]})));
        let page = format!("{list}?q[id]={older}&offset=1");
        assert_eq!(call(&app, "GET", &page, t, None).await.1, json!({"total": 1, "count": 0, "dreams": []}));

        // The automatic allocator excludes the system address, so it is absent here.
        for raw in ["", "invalid", "12345678901x", "1234567890123", "100000000000"] {
            let miss = format!("{list}?q%5Bid%5D={raw}");
            assert_eq!(call(&app, "GET", &miss, t, None).await, (StatusCode::OK, json!({"total": 0, "count": 0, "dreams": []})));
        }
    }

    #[tokio::test]
    async fn dream_upload_list_visit_reupload_delete() {
        let (app, keys) = app();
        let id_token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let land = json!({"name": "Isle", "display_id": 2, "in_app_id": 7, "region": 1, "hemisphere": 0});
        call(&app, "POST", "/api/v1/lands", Some(&id_token), Some(land)).await;
        let (_, u) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "Player", "birth_month": 1, "birth_date": 2}))).await;
        let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(json!({"id": u["id"], "password": u["password"]}))).await;
        let t = r["token"].as_str().unwrap().to_string();
        let t = Some(t.as_str());

        let meta = rmp_serde::to_vec_named(&json!({"mMtVNm": "Isle", "mMtIsDiscloseRecommend": true})).unwrap();
        assert_eq!(call(&app, "POST", "/api/v1/dream_lands", t, Some(json!({"body": [1, 2, 3]}))).await.0, StatusCode::BAD_REQUEST, "no meta");
        // Opening an upload (as captured) gives the island's address, the same each time; nothing is listed yet.
        let id = call(&app, "POST", "/api/v1/dream_lands", t, Some(json!({"land_id": 8451739736135576366u64}))).await.1["id"].as_u64().unwrap();
        assert_eq!(call(&app, "POST", "/api/v1/dream_lands", t, Some(json!({"land_id": 8451739736135576366u64}))).await.1["id"], id);
        assert_eq!(id, RUSTENDO_DREAM, "the test app's Rustendo account (pid 1000001) gets DA-1000-0000-0000");
        assert_eq!(call(&app, "GET", &format!("/api/v1/dream_lands/{id}"), t, None).await.0, StatusCode::NOT_FOUND);
        let by_id = format!("/api/v1/dream_lands?q%5Bid%5D={id}");
        assert_eq!(call(&app, "GET", &by_id, t, None).await.1["total"], 0, "reserved only");
        // Each part goes to a URL from `storage` (raw, no token); it then lists like an upload.
        let put = |uri: String, data: Vec<u8>| {
            let app = app.clone();
            async move { app.oneshot(axum::http::Request::builder().method("PUT").uri(uri).body(Body::from(data)).unwrap()).await.unwrap().status() }
        };
        let path = |u: &Value| u["urls"][0].as_str().unwrap().trim_start_matches("https://api.hac.lp1.acbaa.srv.nintendo.net").to_string();
        let (s, u) = call(&app, "POST", &format!("/api/v1/dream_lands/{id}/storage"), t, Some(json!({"count": 1, "endpoint": "auto"}))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(put(format!("/api/v1/dream_lands/{id}/storage/1/wrong"), vec![7]).await, StatusCode::NOT_FOUND);
        assert_eq!(put(path(&u), vec![7, 7]).await, StatusCode::OK);
        assert_eq!(call(&app, "GET", &by_id, t, None).await.1["total"], 0, "body without metadata");
        assert_eq!(call(&app, "GET", &format!("/api/v1/dream_lands/{id}"), t, None).await.1["digest"], sha1_hex(&[7, 7]));
        assert_eq!(call(&app, "PUT", &format!("/api/v1/dream_lands/{id}"), t, Some(json!({"meta": meta}))).await.0, StatusCode::OK, "meta alone");
        assert_eq!(call(&app, "GET", &by_id, t, None).await.1["dreams"][0]["id"], id, "both files present");
        assert_eq!(call(&app, "POST", &format!("/api/v1/dream_lands/{id}"), t, Some(json!({"meta": [1]}))).await.1["id"], id, "finish (captured: POST)");
        let (s, d) = call(&app, "POST", "/api/v1/dream_lands", t, Some(json!({"meta": meta, "body": [1, 2, 3], "x": 5}))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(d["id"], id);

        let list = "/api/v1/dream_lands?offset=0&limit=150&q%5Bsearch_type%5D=recommend&q%5Blang%5D=en-US";
        let (_, l) = call(&app, "GET", list, t, None).await;
        let base = format!("https://api.hac.lp1.acbaa.srv.nintendo.net/api/v1/dream_lands/{id}");
        let e = &l["dreams"][0];
        assert_eq!((l["count"].as_u64(), l["total"].as_u64()), (Some(1), Some(1)));
        assert_eq!((e["id"].as_u64(), e["meta"].as_str(), e["digest"].as_str()), (Some(id), Some(format!("{base}/meta").as_str()), Some(sha1_hex(&[1, 2, 3]).as_str())));
        assert_eq!(e["contents"], json!([{"purpose": "BodyData", "number": 1, "url": format!("{base}/contents/1"), "size": 3}]));
        assert_eq!(call(&app, "GET", &format!("/api/v1/dream_lands/{id}"), t, None).await.1["id"], id);

        // Files download without a token.
        let get = |uri: String| {
            let app = app.clone();
            async move {
                let res = app.oneshot(axum::http::Request::builder().uri(uri).body(Body::empty()).unwrap()).await.unwrap();
                (res.status(), axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec())
            }
        };
        assert_eq!(get(format!("/api/v1/dream_lands/{id}/contents/1")).await, (StatusCode::OK, vec![1, 2, 3]));
        assert_eq!(get(format!("/api/v1/dream_lands/{id}/meta")).await, (StatusCode::OK, meta));

        // Re-uploading keeps the address; a meta without recommending leaves the list.
        let meta = rmp_serde::to_vec_named(&json!({"mMtIsDiscloseRecommend": false})).unwrap();
        assert_eq!(call(&app, "POST", "/api/v1/dream_lands", t, Some(json!({"meta": meta, "body": [9]}))).await.1["id"], id);
        assert_eq!(call(&app, "GET", list, t, None).await.1["total"], 0);
        assert_eq!(call(&app, "GET", &by_id, t, None).await.1["dreams"][0]["id"], id, "unlisted but available by address");
        assert_eq!(get(format!("/api/v1/dream_lands/{id}/contents/1")).await.1, vec![9]);

        assert_eq!(call(&app, "POST", &format!("/api/v1/dream_lands/{id}/feedback"), t, Some(json!({"kind": "favorite"}))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", &format!("/api/v1/dream_land_histories/{}", u["id"]), t, Some(json!({"dream_land_id": id}))).await.0, StatusCode::OK);
        // An admin takes it down (internal key only); the owner's own delete then finds it gone.
        let admin_delete = |key: &'static str| {
            let app = app.clone();
            async move { app.oneshot(axum::http::Request::builder().method("DELETE").uri(format!("/internal/dreams/{id}")).header("x-internal-key", key).body(Body::empty()).unwrap()).await.unwrap().status() }
        };
        assert_eq!(admin_delete("wrong").await, StatusCode::NOT_FOUND);
        assert_eq!(admin_delete("secret").await, StatusCode::NO_CONTENT);
        assert_eq!(admin_delete("secret").await, StatusCode::NOT_FOUND, "already gone");
        assert_eq!(call(&app, "GET", &by_id, t, None).await.1["total"], 0, "deleted");
        assert_eq!(get(format!("/api/v1/dream_lands/{id}/meta")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, "DELETE", &format!("/api/v1/dream_lands/{id}"), t, None).await.0, StatusCode::OK, "already gone");
    }

    #[tokio::test]
    async fn acpatterns_exports_publish_refuse_copies_and_delete() {
        use base64::Engine;
        let dir = std::env::temp_dir().join(format!("rustendo-acnh-{}", random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(App { db: JsonStore::open(dir.join("api.json")).unwrap(), keys: Keys::from_file(&dir.join("k.pem")).unwrap(), dir: dir.clone(), game: None, internal_key: Some("secret".into()), account_host: None, rustendo_pid: None });
        let app = router(state.clone());
        let send = |method: &'static str, uri: String, body: Option<Value>| {
            let app = app.clone();
            async move {
                let req = axum::http::Request::builder().method(method).uri(uri).header("x-internal-key", "secret").header("content-type", "application/json");
                let res = app.oneshot(req.body(body.map_or(Body::empty(), |b| Body::from(b.to_string()))).unwrap()).await.unwrap();
                let status = res.status();
                let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
                (status, serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null))
            }
        };
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let export = |pid: u64, acnl: Vec<u8>| send("POST", "/internal/acpatterns/designs".into(), Some(json!({"pid": pid, "data": b64(&acnl)})));

        // Published under the ACPatterns player, part 1, with a preview.
        let (s, x) = export(7, acnl::sample()).await;
        assert_eq!(s, StatusCode::OK, "{x}");
        assert_eq!((x["name"].as_str(), x["pro"].as_bool(), x["use"].as_u64(), x["creator"].as_str()), (Some("Leaf"), Some(false), Some(99), Some("MA-2000-0000-0001")));
        let id: u64 = x["id"].as_str().unwrap().parse().unwrap();
        assert!(["preview.png", "qr.png", "body.bin"].iter().all(|f| design_dir(&dir, id).join(f).exists()));
        assert_eq!(state.db.read(|d| d.users[&design_import::ACPATTERNS_USER].design_player.clone()), Some((design_import::ACPATTERNS_CREATOR, "ACPatterns".into())));

        // The same pattern again, by anyone and under another name: refused, naming the original.
        let mut renamed = acnl::sample();
        renamed[0..2].copy_from_slice(&(b'B' as u16).to_le_bytes());
        let (s, e) = export(8, renamed).await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert!(e["error"].as_str().unwrap().contains(x["code"].as_str().unwrap()), "{e}");
        let mut other = acnl::sample();
        other[0x6D] = 0x55;
        assert_eq!(export(8, other).await.0, StatusCode::OK, "one pixel different");

        // What can't be exported.
        assert_eq!(send("POST", "/internal/acpatterns/designs".into(), Some(json!({"pid": 7, "data": "%%"}))).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(export(7, vec![0; 100]).await.0, StatusCode::BAD_REQUEST);
        let mut unnamed = acnl::sample();
        unnamed[0..8].fill(0);
        unnamed[0x6C] = 0x77;
        assert_eq!(export(7, unnamed).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        let mut standee = vec![0u8; acnl::ACNL_PRO_SIZE];
        standee[0x69] = 8;
        assert_eq!(export(7, standee).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        let mut shirt = vec![0u8; acnl::ACNL_PRO_SIZE];
        shirt[..acnl::ACNL_SIZE].copy_from_slice(&acnl::sample());
        shirt[0x69] = 1;
        let (s, e) = export(7, shirt).await;
        assert_eq!((s, e["error"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("clothing patterns become New Leaf designs in ACNH, which Rustendo doesn't take; export normal patterns")));

        // Each account lists and deletes only its own; a deleted design may be exported again.
        assert_eq!(send("GET", "/internal/acpatterns/designs?pid=7".into(), None).await.1["designs"].as_array().unwrap().len(), 1);
        assert_eq!(send("DELETE", format!("/internal/acpatterns/designs/{id}?pid=8"), None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(send("DELETE", format!("/internal/acpatterns/designs/{id}?pid=7"), None).await.0, StatusCode::NO_CONTENT);
        assert_eq!(send("GET", "/internal/acpatterns/designs?pid=7".into(), None).await.1["designs"], json!([]));
        assert!(!design_dir(&dir, id).exists());
        assert_eq!(export(7, acnl::sample()).await.0, StatusCode::OK);

        // A day's limit counts deleted exports too.
        state
            .db
            .write(|d| {
                let t = now();
                d.designs.extend((0..EXPORTS_PER_DAY as u64).map(|i| Design { id: 300_000_000_000 + i, owner: design_import::ACPATTERNS_USER, created_at: t, updated_at: t, digest: String::new(), name: "x".into(), pro: false, usage: 99, removed: true, source: None, fingerprint: None, exporter_pid: Some(9) }));
            })
            .unwrap();
        let mut fresh = acnl::sample();
        fresh[0x6E] = 0x11;
        assert_eq!(export(9, fresh).await.0, StatusCode::TOO_MANY_REQUESTS);

        // Without the internal key, nothing is there.
        let res = app.clone().oneshot(axum::http::Request::builder().uri("/internal/acpatterns/designs?pid=7").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn rustendo_catalog_splits_into_part_creator_ids() {
        let dir = std::env::temp_dir().join(format!("rustendo-acnh-{}", random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = Keys::from_file(&dir.join("k.pem")).unwrap();
        let state = Arc::new(App { db: JsonStore::open(dir.join("api.json")).unwrap(), keys: Keys::from_file(&dir.join("k.pem")).unwrap(), dir: dir.clone(), game: None, internal_key: Some("secret".into()), account_host: None, rustendo_pid: None });
        state
            .db
            .write(|d| {
                design_import::ensure_rustendo(d);
                let design = |id: u64, pro| Design { id, owner: design_import::RUSTENDO_USER, created_at: 0, updated_at: 0, digest: String::new(), name: format!("D{id}"), pro, usage: if pro { 104 } else { 99 }, removed: false, source: None, fingerprint: None, exporter_pid: None };
                d.designs.extend((0..450).map(|i| design(500_000_000_000 + i, false)));
                d.designs.push(design(600_000_000_000, true));
            })
            .unwrap();
        std::fs::create_dir_all(design_dir(&dir, 500_000_000_000)).unwrap();
        std::fs::write(design_dir(&dir, 500_000_000_000).join("qr.png"), b"qr").unwrap();
        let app = router(state);
        let id_token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let (_, u) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "Player", "birth_month": 1, "birth_date": 2}))).await;
        let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(json!({"id": u["id"], "password": u["password"]}))).await;
        let t = r["token"].as_str().map(str::to_owned);
        let search = |creator: u64, pro: bool| {
            let (app, t) = (app.clone(), t.clone());
            async move { call(&app, "GET", &format!("/api/v2/designs?offset=0&limit=40&q%5Bplayer_id%5D={creator}&q%5Bpro%5D={pro}"), t.as_deref(), None).await.1 }
        };

        // Parts of 200 per kind; the main ID still finds all of them.
        assert_eq!(search(100_000_000_000, false).await["total"], 450);
        assert_eq!(search(100_000_000_001, false).await["total"], 200);
        let last = search(100_000_000_003, false).await;
        assert_eq!(last["total"], 50);
        assert_eq!((last["headers"][0]["id"].as_u64(), last["headers"][0]["design_player_id"].as_u64()), (Some(500_000_000_449), Some(100_000_000_003)));
        assert_eq!(search(100_000_000_004, false).await["total"], 0);
        assert_eq!(search(100_000_000_001, true).await["total"], 1, "Pro designs count apart");
        let main = search(100_000_000_000, true).await;
        assert_eq!(main["headers"][0]["design_player_id"], 100_000_000_000u64, "a search by the main ID answers as it");

        // The website's catalog: part and Creator ID per design; pictures by id.
        let internal = |uri: String| {
            let app = app.clone();
            async move {
                let res = app.oneshot(axum::http::Request::builder().uri(uri).header("x-internal-key", "secret").body(Body::empty()).unwrap()).await.unwrap();
                (res.status(), axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec())
            }
        };
        let (s, body) = internal("/internal/designs?offset=200&limit=2&use=99".into()).await;
        let page: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(s, StatusCode::OK);
        assert_eq!(page["total"], 450);
        assert_eq!(page["designs"][0], json!({"id": "500000000200", "code": "MO-0000-QTV3-XHRB", "name": "D500000000200", "pro": false, "use": 99, "creator": "MA-1000-0000-0002", "created_at": 0}));
        let (_, body) = internal("/internal/designs?use=104".into()).await;
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["designs"][0]["id"], "600000000000", "by type");
        let (_, body) = internal("/internal/designs?id=500000000007".into()).await;
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["designs"][0]["name"], "D500000000007", "by id");
        let (_, body) = internal("/internal/designs?q=d5000000004".into()).await;
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["total"], 50, "names match as substrings");
        let total = |uri: &str| {
            let r = internal(uri.into());
            async move { serde_json::from_slice::<Value>(&r.await.1).unwrap()["total"].clone() }
        };
        assert_eq!(total("/internal/designs?creator=100000000002").await, 200, "by a part's Creator ID");
        assert_eq!(total("/internal/designs?creator=100000000000").await, 451, "by the main Creator ID");

        // Admins (all=true) also see players' uploads, under the player's Creator ID.
        let creator = call(&app, "POST", "/api/v1/design_players", t.as_deref(), Some(json!({"name": "Player"}))).await.1["id"].as_u64().unwrap();
        let meta = rmp_serde::to_vec_named(&json!({"mMtVNm": "Isle", "mMtDNm": "Own", "mMtPro": false})).unwrap();
        assert_eq!(call(&app, "POST", "/api/v1/designs", t.as_deref(), Some(json!({"body": [1], "meta": meta, "net_image": [5], "preview_image": [6]}))).await.0, StatusCode::OK);
        assert_eq!(total(&format!("/internal/designs?creator={creator}")).await, 0, "the public catalog is Rustendo's only");
        assert_eq!(total(&format!("/internal/designs?all=true&creator={creator}")).await, 1);
        assert_eq!(total("/internal/designs?all=true").await, 452);
        assert_eq!(internal("/internal/designs/500000000000/qr".into()).await, (StatusCode::OK, b"qr".to_vec()));
        assert_eq!(internal("/internal/designs/500000000000/preview".into()).await.0, StatusCode::NOT_FOUND);
        assert_eq!(internal("/internal/designs/500000000000/body".into()).await.0, StatusCode::NOT_FOUND);

        // An admin takes a design down: hidden everywhere, files gone, the other parts unchanged.
        let delete = |id: &str| {
            let (app, uri) = (app.clone(), format!("/internal/designs/{id}"));
            async move { app.oneshot(axum::http::Request::builder().method("DELETE").uri(uri).header("x-internal-key", "secret").body(Body::empty()).unwrap()).await.unwrap().status() }
        };
        assert_eq!(delete("500000000000").await, StatusCode::NO_CONTENT);
        assert_eq!(delete("500000000000").await, StatusCode::NOT_FOUND, "already gone");
        assert!(!design_dir(&dir, 500_000_000_000).exists());
        assert_eq!(search(100_000_000_001, false).await["total"], 199);
        assert_eq!(search(100_000_000_003, false).await["total"], 50, "later parts keep their designs");
        assert_eq!(search(100_000_000_000, false).await["total"], 449);
        let (_, body) = internal("/internal/designs?id=500000000000".into()).await;
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["total"], 0);
        assert_eq!(internal("/internal/designs/500000000000/qr".into()).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn creator_id_upload_list_download_delete() {
        let (app, keys) = app();
        let id_token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let land = json!({"name": "Isle", "display_id": 2, "in_app_id": 7, "region": 1, "hemisphere": 0});
        let (_, l) = call(&app, "POST", "/api/v1/lands", Some(&id_token), Some(land)).await;
        let (_, u) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "Player", "birth_month": 1, "birth_date": 2}))).await;
        let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(json!({"id": u["id"], "password": u["password"]}))).await;
        let t = r["token"].as_str().unwrap().to_string();
        let t = Some(t.as_str());

        // Uploading needs a Creator ID; asking twice keeps the same one.
        let meta = rmp_serde::to_vec_named(&json!({"mMtVNm": "Isle", "mMtDNm": "Red Flower", "mMtPro": false})).unwrap();
        let design = json!({"body": [1, 2, 3], "meta": meta, "net_image": [5], "preview_image": [6]});
        assert_eq!(call(&app, "POST", "/api/v1/designs", t, Some(design.clone())).await.0, StatusCode::FORBIDDEN);
        let (s, p) = call(&app, "POST", "/api/v1/design_players", t, Some(json!({"name": "Player"}))).await;
        let creator = p["id"].as_u64().unwrap();
        assert_eq!(s, StatusCode::OK);
        assert!((100_000_000_000..1_000_000_000_000).contains(&creator));
        assert_eq!(call(&app, "POST", "/api/v1/design_players", t, Some(json!({"name": "Player"}))).await.1["id"], creator);
        let (s, d) = call(&app, "POST", "/api/v1/designs", t, Some(design)).await;
        assert_eq!(s, StatusCode::OK);
        let id = d["id"].as_u64().unwrap();

        // The own-designs list (ids only) and a search list (full headers), as captured.
        let (_, list) = call(&app, "GET", &format!("/api/v2/designs?offset=0&limit=256&with_binaries=false&q%5Bplayer_id%5D={creator}"), t, None).await;
        assert_eq!(list, json!({"total": 1, "count": 1, "headers": [{"id": id}]}));
        let search = "/api/v2/designs?offset=0&limit=40&q%5Bname%5D=";
        assert_eq!(call(&app, "GET", &format!("{search}test&q%5Bpro%5D=false"), t, None).await.1["total"], 0, "name does not match");
        assert_eq!(call(&app, "GET", &format!("{search}flower&q%5Bpro%5D=true"), t, None).await.1["total"], 0, "not a pro design");
        let (_, list) = call(&app, "GET", &format!("{search}flower&q%5Bpro%5D=false"), t, None).await;
        let h = &list["headers"][0];
        assert_eq!((h["id"].as_u64(), h["design_player_id"].as_u64(), h["design_player_name"].as_str()), (Some(id), Some(creator), Some("Player")));
        assert_eq!((h["address"]["user_id"].clone(), h["address"]["id"].clone(), h["address"]["name"].as_str()), (u["id"].clone(), l["id"].clone(), Some("Isle")));
        assert_eq!(h["body"], format!("https://api.hac.lp1.acbaa.srv.nintendo.net/api/v1/designs/{id}/body"));
        assert_eq!(h["digest"], sha1_hex(&[1, 2, 3]));

        // A Design ID search: that design alone, not the newest ones.
        let (_, d) = call(&app, "POST", "/api/v1/designs", t, Some(json!({"body": [4], "meta": meta}))).await;
        let newer = d["id"].as_u64().unwrap();
        let by_id = "/api/v2/designs?offset=0&limit=40&q%5Bdesign_id%5D=";
        for one in [id, newer] {
            let (_, list) = call(&app, "GET", &format!("{by_id}{one}"), t, None).await;
            assert_eq!((list["total"].as_u64(), list["count"].as_u64(), list["headers"][0]["id"].as_u64()), (Some(1), Some(1), Some(one)));
        }
        for none in ["1", "x", ""] {
            assert_eq!(call(&app, "GET", &format!("{by_id}{none}"), t, None).await.1, json!({"total": 0, "count": 0, "headers": []}));
        }

        // The binaries download without a token; images are not served.
        let get = |uri: String| {
            let app = app.clone();
            async move {
                let res = app.oneshot(axum::http::Request::builder().uri(uri).body(Body::empty()).unwrap()).await.unwrap();
                (res.status(), axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec())
            }
        };
        assert_eq!(get(format!("/api/v1/designs/{id}/body")).await, (StatusCode::OK, vec![1, 2, 3]));
        assert_eq!(get(format!("/api/v1/designs/{id}/net_image")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, "PUT", &format!("/api/v1/designs/{id}"), t, Some(json!({"meta": [9, 9]}))).await.0, StatusCode::OK);
        assert_eq!(get(format!("/api/v1/designs/{id}/meta")).await, (StatusCode::OK, vec![9, 9]));

        assert_eq!(call(&app, "DELETE", &format!("/api/v1/designs/{id}"), t, None).await.0, StatusCode::OK);
        assert_eq!(get(format!("/api/v1/designs/{id}/body")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, "GET", &format!("{by_id}{id}"), t, None).await.1["total"], 0, "a deleted design is not found");
    }

    #[tokio::test]
    async fn new_save_registers_user_and_island() {
        let (app, keys) = app();
        let id_token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let other = keys.sign(&Claims::new("id_token", "y", "app", 60, Some(1_000_002)), None).unwrap();
        let land = json!({"name": "Island", "display_id": 2, "in_app_id": 12345, "region": 1, "hemisphere": 0});
        assert_eq!(call(&app, "POST", "/api/v1/lands", None, Some(land.clone())).await.0, StatusCode::UNAUTHORIZED);
        let (s, l) = call(&app, "POST", "/api/v1/lands", Some(&id_token), Some(land)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(l["password"].as_str().unwrap().len(), 32);
        let (s, u) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "Player", "birth_month": 1, "birth_date": 2}))).await;
        assert_eq!(s, StatusCode::OK);
        // The new user signs in with what it was given; nobody gets in with another password.
        let login = json!({"id": u["id"], "password": u["password"]});
        assert_eq!(call(&app, "POST", "/api/v1/auth_token", Some(&other), Some(json!({"id": u["id"], "password": "0".repeat(32)}))).await.0, StatusCode::UNAUTHORIZED);
        let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(login)).await;
        let t = r["token"].as_str().unwrap().to_string();
        let path = format!("/api/v1/users/{}/land", u["id"]);
        let older = json!({"id": l["id"], "password": "0".repeat(32)});
        assert_eq!(call(&app, "PUT", &path, Some(&t), Some(older)).await.0, StatusCode::OK);
        let right = json!({"id": l["id"], "password": l["password"]});
        assert_eq!(call(&app, "PUT", &path, Some(&t), Some(right)).await, (StatusCode::OK, json!({})));
        let (s, r) = call(&app, "PUT", &format!("/api/v1/lands/{}/profile", l["id"]), Some(&t), None).await;
        assert_eq!((s, r["digest"].as_str().map(str::len)), (StatusCode::OK, Some(40)));

        // A save that registered its island on another server links it with that island's own
        // id and password: the island becomes this account's. Without its password no other account takes it.
        let foreign = json!({"id": 777_000_111u64, "password": "f".repeat(32)});
        assert_eq!(call(&app, "PUT", &path, Some(&t), Some(foreign.clone())).await, (StatusCode::OK, json!({})));
        // Its profile upload may come first: the island is taken without a password, and the
        // first link sets it.
        let early = format!("/api/v1/lands/{}/profile", 888_000_222u64);
        assert_eq!(call(&app, "PUT", &early, Some(&t), None).await.0, StatusCode::OK);
        let link = json!({"id": 888_000_222u64, "password": "a".repeat(32)});
        assert_eq!(call(&app, "PUT", &path, Some(&t), Some(link)).await, (StatusCode::OK, json!({})));
        let (s, o) = call(&app, "POST", "/api/v1/users", Some(&other), Some(json!({"name": "Other", "birth_month": 1, "birth_date": 2}))).await;
        assert_eq!(s, StatusCode::OK);
        let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&other), Some(json!({"id": o["id"], "password": o["password"]}))).await;
        let theirs = format!("/api/v1/users/{}/land", o["id"]);
        assert_eq!(call(&app, "PUT", &theirs, r["token"].as_str(), Some(json!({"id": 777_000_111u64, "password": "0".repeat(32)}))).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&app, "PUT", &early, r["token"].as_str(), None).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn emigration_gives_new_passwords() {
        let (app, keys) = app();
        let id_token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let other = keys.sign(&Claims::new("id_token", "y", "app", 60, Some(1_000_002)), None).unwrap();
        let sign_in = |token: &str, id: u64| {
            let (token, body) = (token.to_string(), json!({"id": id, "password": "a".repeat(32)}));
            let app = app.clone();
            async move { call(&app, "POST", "/api/v1/auth_token", Some(&token), Some(body)).await.1["token"].as_str().unwrap().to_string() }
        };
        sign_in(&id_token, 11).await;
        sign_in(&other, 33).await;
        let theirs = other.as_str();
        // Sent with the id_token. Resident 22 and island 500 were registered elsewhere: they become this account's.
        let body = json!({"land_id": 500u64, "my_user_id": 11u64, "user_ids": [11u64, 22u64]});
        assert_eq!(call(&app, "POST", "/api/v1/emigrations", Some("bogus"), Some(body.clone())).await.0, StatusCode::UNAUTHORIZED);
        let (s, r) = call(&app, "POST", "/api/v1/emigrations", Some(&id_token), Some(body.clone())).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!((r["land"]["id"].clone(), r["land"]["password"].as_str().unwrap().len()), (json!(500), 32));
        assert_eq!(r["users"].as_array().unwrap().iter().map(|u| u["id"].clone()).collect::<Vec<_>>(), vec![json!(11), json!(22)]);
        // The new passwords sign in; the old one only on the account that owns the user.
        let login = |id: u64, p: &Value| json!({"id": id, "password": p});
        assert_eq!(call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(login(22, &r["users"][1]["password"]))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(login(11, &r["users"][0]["password"]))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/auth_token", Some(theirs), Some(login(11, &json!("a".repeat(32))))).await.0, StatusCode::UNAUTHORIZED);
        // Two devices, one account: the copy restored from before the emigration signs in, links its island and may
        // emigrate again, after which the first device's copy still works.
        let old = json!("a".repeat(32));
        let (s, t) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(login(11, &old))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(call(&app, "PUT", "/api/v1/users/11/land", t["token"].as_str(), Some(login(500, &old))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/emigrations", Some(&id_token), Some(body.clone())).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(login(11, &r["users"][0]["password"]))).await.0, StatusCode::OK);
        // Another account can neither claim this one's island or residents nor act as its user.
        let mine = json!({"land_id": 500u64, "my_user_id": 33u64, "user_ids": [33u64]});
        assert_eq!(call(&app, "POST", "/api/v1/emigrations", Some(theirs), Some(mine)).await.0, StatusCode::FORBIDDEN);
        let resident = json!({"land_id": 600u64, "my_user_id": 33u64, "user_ids": [33u64, 22u64]});
        assert_eq!(call(&app, "POST", "/api/v1/emigrations", Some(theirs), Some(resident)).await.0, StatusCode::FORBIDDEN);
        let as_user = json!({"land_id": 600u64, "my_user_id": 11u64, "user_ids": [33u64]});
        assert_eq!(call(&app, "POST", "/api/v1/emigrations", Some(theirs), Some(as_user)).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "POST", "/api/v1/emigrations", Some(theirs), Some(body)).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn save_moves_to_the_account_it_signs_in_with() {
        let (app, keys) = app();
        let first = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let second = keys.sign(&Claims::new("id_token", "y", "app", 60, Some(1_000_002)), None).unwrap();
        let island = json!({"name": "Dreamland", "display_id": 2, "in_app_id": 42, "region": 1, "hemisphere": 0});
        let sign_in = |token: &str, u: &Value| {
            let (token, login) = (token.to_string(), json!({"id": u["id"], "password": u["password"]}));
            let app = app.clone();
            async move { call(&app, "POST", "/api/v1/auth_token", Some(&token), Some(login)).await.1["token"].as_str().unwrap().to_string() }
        };
        let player = |token: &str, land: &Value| {
            let (token, land) = (token.to_string(), land.clone());
            let app = app.clone();
            async move {
                let (_, u) = call(&app, "POST", "/api/v1/users", Some(&token), Some(json!({"name": "Player", "birth_month": 1, "birth_date": 2}))).await;
                let t = { let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&token), Some(json!({"id": u["id"], "password": u["password"]}))).await; r["token"].as_str().unwrap().to_string() };
                call(&app, "PUT", &format!("/api/v1/users/{}/land", u["id"]), Some(&t), Some(json!({"id": land["id"], "password": land["password"]}))).await;
                (u, t)
            }
        };

        // An island registered twice before ids followed the save (as Dreamland was): the old
        // registration under the first account, the current one under the second.
        let (_, old_land) = call(&app, "POST", "/api/v1/lands", Some(&first), Some(island.clone())).await;
        let (old, _) = player(&first, &old_land).await;
        let (_, new_land) = call(&app, "POST", "/api/v1/lands", Some(&second), Some(island)).await;
        let (new, _) = player(&second, &new_land).await;
        std::thread::sleep(std::time::Duration::from_millis(1100)); // `seen` is in seconds
        sign_in(&second, &new).await;

        // A friend whose save still names the old registration: the card reaches the current one.
        let friend_land = json!({"name": "Cranberry", "display_id": 2, "in_app_id": 7, "region": 1, "hemisphere": 0});
        let (_, fl) = call(&app, "POST", "/api/v1/lands", Some(&first), Some(friend_land)).await;
        let (_, ft) = player(&first, &fl).await;
        let (_, c) = call(&app, "POST", "/api/v1/message_cards", Some(&ft), Some(json!({"target_id": old["id"], "body": [1], "meta": [2]}))).await;
        let t = sign_in(&second, &new).await;
        assert_eq!(call(&app, "GET", &format!("/api/v1/message_cards/{}", c["id"]), Some(&t), None).await.0, StatusCode::OK);

        // The old save signing in with the second account keeps its id: user and island move.
        let t = sign_in(&second, &old).await;
        let (s, _) = call(&app, "PUT", &format!("/api/v1/users/{}/land", old["id"]), Some(&t), Some(json!({"id": old_land["id"], "password": old_land["password"]}))).await;
        assert_eq!(s, StatusCode::OK);
        // Its island is now the second account's: its profile upload is accepted.
        assert_eq!(call(&app, "PUT", &format!("/api/v1/lands/{}/profile", old_land["id"]), Some(&t), None).await.0, StatusCode::OK);
    }

    #[test]
    fn report_snapshots_the_reported_card() {
        use std::io::Write;
        // A card body as the game writes it: gzip'd MessagePack.
        let words = json!({"mMeta": {"mMtPNm": "Apple", "mMtVNm": "Cranberry"}, "mText": {"mHeader": "Dear Player,", "mBody": "rude words", "mFooter": "From Apple"}});
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&rmp_serde::to_vec_named(&words).unwrap()).unwrap();
        let card = Card { id: 5, from: 11, to: 22, created_at: 100, body: gz.finish().unwrap(), meta: vec![], taken: Some(200) };
        let mut d = Data::default();
        d.cards.push(card);
        let report = |id: i64| GameReport { kind: "x".into(), category: String::new(), reason: String::new(), language: String::new(), image: None, user_id: None, ugc_data: json!({"id": id}), context: Value::Null };

        // Taken into the mailbox already, and still reportable by its receiver.
        let (content, target) = reported(&d, 22, &report(5));
        assert_eq!((content["kind"].as_str(), target), (Some("message_card"), Some(11)));
        assert_eq!((content["text"]["body"].as_str(), content["text"]["sender_name"].as_str()), (Some("rude words"), Some("Apple")));
        // Not by anyone else.
        assert_eq!(reported(&d, 33, &report(5)), (json!({"kind": "unknown"}), None));
        assert_eq!(card_text(b"not gzip"), Value::Null);

        // A custom design, by its id; anyone can report it.
        d.designs.push(Design { id: 500_000_000_001, owner: 11, created_at: 7, updated_at: 7, digest: String::new(), name: "Leaf".into(), pro: false, usage: 99, removed: false, source: None, fingerprint: None, exporter_pid: None });
        let (content, target) = reported(&d, 33, &report(500_000_000_001));
        assert_eq!((content["kind"].as_str(), content["code"].as_str(), content["name"].as_str(), target), (Some("design"), Some("MO-0000-QTV3-XHJP"), Some("Leaf"), Some(11)));

        // A dream, found by its body's digest (its `id` is always 1).
        d.lands.insert(9, Land { password: String::new(), pid: 1, name: "Dreamland".into(), display_id: 2, in_app_id: 3, region: 0, hemisphere: 0 });
        d.dreams.push(Dream { id: 123_456_789_012, owner: 44, land: 9, created_at: 7, digest: "ab".repeat(20), size: 1, recommend: true, upload_token: String::new() });
        let dream = GameReport { ugc_data: json!({"id": 1, "digest": "ab".repeat(20), "players": [{"name": "Player", "comment": ""}]}), ..report(1) };
        let (content, target) = reported(&d, 33, &dream);
        assert_eq!((content["dream_address"].as_str(), content["island"].as_str(), target), (Some("DA-1234-5678-9012"), Some("Dreamland"), Some(44)));
    }

    #[test]
    fn shape_hides_values() {
        let body = rmp_serde::to_vec_named(&json!({"name": "secret-island", "id": 7, "tags": [true]})).unwrap();
        let shape = msgpack_shape(&body);
        assert!(shape.contains("name: str(13)") && shape.contains("id: 7") && shape.contains("tags: [true]"), "{shape}");
        assert!(!shape.contains("secret"), "string contents never logged");
        assert_eq!(msgpack_shape(b""), "empty");
    }

    #[tokio::test]
    async fn startup_calls_as_the_game_makes_them() {
        let (app, keys) = app();
        let id_token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let other = keys.sign(&Claims::new("id_token", "y", "app", 60, Some(1_000_002)), None).unwrap();
        let login = json!({"id": 1_234_567_890_123_456_789u64, "password": "00112233445566778899aabbccddeeff"});

        assert_eq!(call(&app, "POST", "/api/v1/auth_token", None, Some(login.clone())).await.0, StatusCode::UNAUTHORIZED);
        let (s, r) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(login.clone())).await;
        assert_eq!(s, StatusCode::OK);
        assert!(r["expire_at"].as_u64().unwrap() > now_ms());
        let token = r["token"].as_str().unwrap().to_string();
        // No other account signs in as it with another password.
        let wrong = json!({"id": login["id"], "password": "not-the-password"});
        assert_eq!(call(&app, "POST", "/api/v1/auth_token", Some(&other), Some(wrong)).await.0, StatusCode::UNAUTHORIZED);

        let t = Some(token.as_str());
        assert_eq!(call(&app, "POST", "/api/v1/notification_tokens", t, Some(json!({"token": ""}))).await, (StatusCode::OK, json!({})));
        assert_eq!(call(&app, "GET", "/api/v1/friends", t, None).await.1, json!({"count": 0, "friends": []}));
        assert_eq!(call(&app, "GET", "/api/v1/rewards?limit=4", t, None).await.1, json!({"count": 0, "total": 0, "rewards": []}));
        assert_eq!(call(&app, "POST", "/api/v1/rewards/delete", t, Some(json!({"id_list": [5, -1]}))).await, (StatusCode::OK, json!({})));
        assert_eq!(call(&app, "GET", "/api/v1/message_cards?offset=0&limit=30", t, None).await.1, json!({"total": 0, "count": 0, "headers": []}));
        let (_, r) = call(&app, "POST", "/api/v1/lands/updated_addresses", t, Some(json!({"user_ids": [1, 2], "since": 0}))).await;
        assert_eq!(r["addresses"], json!([]));
        let (_, r) = call(&app, "GET", "/api/v1/users/1234567890123456789/profile_status", t, None).await;
        assert_eq!(r, json!({"user_profile": "ok", "land_profile": "ok"}));
        let (_, r) = call(&app, "GET", "/api/v2/designs?offset=0&limit=40&q%5Bname%5D=asd&q%5Bpro%5D=false", t, None).await;
        assert_eq!(r, json!({"total": 0, "count": 0, "headers": []}));
        let (_, r) = call(&app, "GET", "/api/v1/dream_lands?offset=0&limit=150&q%5Bsearch_type%5D=recommend&q%5Blang%5D=en-US", t, None).await;
        assert_eq!(r, json!({"count": 0, "total": 0, "dreams": []}));
        assert_eq!(call(&app, "GET", "/api/v1/friends", Some("bogus"), None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&app, "GET", "/api/v1/legacy_designs", t, None).await.0, StatusCode::NOT_FOUND, "unmapped call");
    }

    #[tokio::test]
    async fn resources_cards_and_friend_requests() {
        let (app, keys) = app();
        let mut tokens = Vec::new();
        for (pid, id) in [(1u64, 11u64), (2, 22)] {
            let id_token = keys.sign(&Claims::new("id_token", "x", "app", 60, Some(pid)), None).unwrap();
            let (_, r) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(json!({"id": id, "password": "password-123"}))).await;
            tokens.push(r["token"].as_str().unwrap().to_string());
        }
        let (a, b) = (Some(tokens[0].as_str()), Some(tokens[1].as_str()));

        // Catalog upload: digest is the SHA-1 of the data; names cannot escape the folder.
        let data = serde_bytes::ByteBuf::from(b"catalog".to_vec());
        let body = rmp_serde::to_vec_named(&BTreeMap::from([("data", data)])).unwrap();
        let req = axum::http::Request::builder().method("PUT").uri("/api/v1/web_service_resources/catalog").header("authorization", format!("Bearer {}", tokens[0])).body(Body::from(body.clone())).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let r: Value = rmp_serde::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        assert_eq!(r["digest"], "41dabae7b9269b285d97d343465fadf2fc075403");
        let req = axum::http::Request::builder().method("PUT").uri("/api/v1/web_service_resources/..%2Fx").header("authorization", format!("Bearer {}", tokens[0])).body(Body::from(body)).unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::BAD_REQUEST);

        // Friend request 11 -> 22, seen from both sides.
        assert_eq!(call(&app, "POST", "/api/v1/friend_requests?target_user_id=22", a, None).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/friend_requests?target_user_id=99", a, None).await.0, StatusCode::NOT_FOUND);
        // The entries carry a binary `meta`, which serde_json's Value cannot hold: decode typed.
        #[derive(Deserialize)]
        struct Entry {
            id: u64,
            user_id: u64,
            meta: serde_bytes::ByteBuf,
        }
        #[derive(Deserialize)]
        struct Requests {
            count: usize,
            friend_requests: Vec<Entry>,
        }
        let list = |token: Option<&str>, kind: &str| {
            let req = axum::http::Request::builder().uri(format!("/api/v1/friend_requests?type={kind}")).header("authorization", format!("Bearer {}", token.unwrap())).body(Body::empty()).unwrap();
            let app = app.clone();
            async move {
                let raw = axum::body::to_bytes(app.oneshot(req).await.unwrap().into_body(), 1 << 20).await.unwrap();
                rmp_serde::from_slice::<Requests>(&raw).unwrap()
            }
        };
        let sent = list(a, "send").await;
        assert_eq!((sent.count, sent.friend_requests[0].user_id, sent.friend_requests[0].meta.len()), (1, 22, 0));
        assert_eq!(list(b, "receive").await.friend_requests[0].user_id, 11);

        assert_eq!(call(&app, "PUT", "/api/v1/users/22/profile", a, None).await.0, StatusCode::FORBIDDEN);
        let (s, r) = call(&app, "PUT", "/api/v1/users/11/profile", a, None).await;
        assert_eq!((s, r["digest"].as_str().map(str::len)), (StatusCode::OK, Some(40)));
        assert!(r["id"].is_u64() && r["created_at"].is_u64());

        // 22 asks back: still pending both ways (each game hears of the other through a request).
        let (_, r) = call(&app, "POST", "/api/v1/friend_requests?target_user_id=11", b, None).await;
        assert_eq!(r["approved"], false);
        assert_eq!(list(b, "receive").await.count + list(a, "receive").await.count, 2);
        // 22 approves 11's request (only the receiver may): best friends, and no requests either way.
        let req = list(b, "receive").await.friend_requests[0].id;
        let path = format!("/api/v1/friend_requests/{req}");
        assert_eq!(call(&app, "PUT", &path, a, Some(json!({"action": "approve"}))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "PUT", &path, b, Some(json!({"action": "accept"}))).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&app, "PUT", &path, b, Some(json!({"action": "approve"}))).await, (StatusCode::OK, json!({})));
        assert_eq!(call(&app, "GET", "/api/v1/friends", a, None).await.1, json!({"count": 1, "friends": [{"user_id": 22}]}));
        assert_eq!(call(&app, "GET", "/api/v1/friends", b, None).await.1, json!({"count": 1, "friends": [{"user_id": 11}]}));
        assert_eq!(list(a, "send").await.count + list(b, "receive").await.count, 0);
        assert_eq!(call(&app, "DELETE", "/api/v1/friends/22", a, None).await.0, StatusCode::OK);
        assert_eq!(call(&app, "GET", "/api/v1/friends", b, None).await.1["count"], 0);
        // A declined request just goes.
        call(&app, "POST", "/api/v1/friend_requests?target_user_id=22", a, None).await;
        let req = list(b, "receive").await.friend_requests[0].id;
        assert_eq!(call(&app, "PUT", &format!("/api/v1/friend_requests/{req}"), b, Some(json!({"action": "reject"}))).await.0, StatusCode::OK);
        assert_eq!(list(b, "receive").await.count + call(&app, "GET", "/api/v1/friends", a, None).await.1["count"].as_u64().unwrap() as usize, 0);
        // 11 withdraws it after 22 declined: nothing left to do, not an error.
        assert_eq!(call(&app, "PUT", &format!("/api/v1/friend_requests/{req}"), a, Some(json!({"action": "cancel"}))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "PUT", &format!("/api/v1/friend_requests/{req}"), a, Some(json!({"action": "approve"}))).await.0, StatusCode::NOT_FOUND);

        // A card 11 -> 22: listed for 22 only, its body readable by 22 only.
        let (_, r) = call(&app, "POST", "/api/v1/message_cards", a, Some(json!({"target_id": 22, "body": [1, 2, 3], "meta": [9]}))).await;
        let card = r["id"].as_u64().unwrap();
        #[derive(Deserialize)]
        struct Header {
            id: u64,
            user_id: u64,
            digest: String,
            meta: serde_bytes::ByteBuf,
        }
        #[derive(Deserialize)]
        struct Cards {
            total: usize,
            headers: Vec<Header>,
        }
        let req = axum::http::Request::builder().uri("/api/v1/message_cards?offset=0&limit=30").header("authorization", format!("Bearer {}", tokens[1])).body(Body::empty()).unwrap();
        let raw = axum::body::to_bytes(app.clone().oneshot(req).await.unwrap().into_body(), 1 << 20).await.unwrap();
        let cards: Cards = rmp_serde::from_slice(&raw).unwrap();
        let h = &cards.headers[0];
        assert_eq!((cards.total, h.id, h.user_id, h.digest.len(), h.meta.to_vec()), (1, card, 11, 40, vec![9]));
        assert_eq!(call(&app, "GET", "/api/v1/message_cards?offset=0&limit=30", a, None).await.1["total"], 0);
        assert_eq!(call(&app, "GET", &format!("/api/v1/message_cards/{card}"), a, None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, "GET", &format!("/api/v1/message_cards/{card}"), b, None).await.0, StatusCode::OK);
        // Only the receiver can throw it away.
        assert_eq!(call(&app, "POST", "/api/v1/message_cards/delete", a, Some(json!({"id_list": [card], "reason": "received"}))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "GET", &format!("/api/v1/message_cards/{card}"), b, None).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", "/api/v1/message_cards/delete", b, Some(json!({"id_list": [card], "reason": "received"}))).await.0, StatusCode::OK);
        assert_eq!(call(&app, "GET", &format!("/api/v1/message_cards/{card}"), b, None).await.0, StatusCode::NOT_FOUND);

        // An island Rustendo has not seen (registered on another server) is taken by the uploader
        // (new_save_registers_user_and_island).
        assert_eq!(call(&app, "PUT", "/api/v1/lands/5/profile", a, None).await.0, StatusCode::OK);
        assert_eq!(call(&app, "PUT", "/api/v1/users/11/web_service_status", a, None).await, (StatusCode::OK, json!({})));
    }
}
