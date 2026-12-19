//! NookLink, the NSO app's ACNH web service (`web.sd.lp1.acbaa.srv.nintendo.net/api/sd/v1`):
//! JSON over HTTPS. Rustendo Companion loads the web app and sends its API calls here.
//!
//! Sign-in: the account's Rustendo id_token rides as the `_gtoken` cookie (Nintendo's server
//! takes the NSO app's web service token there). `GET users` lists the account's ACNH users;
//! `POST auth_token` picks one and answers a bearer token for every other call.
//!
//! The data comes from what the game uploads (`PUT users/{id}/profile`, `lands/{id}/profile`,
//! `web_service_resources/*`): MessagePack maps with NookLink's own keys (`mPNm`, `mJpeg`, …).
//! Pictures are served from those uploads at `…/image` paths, through the same cookie.
//!
//! shortcut: answer shapes follow public notes on the web app's API and its own code, not a
//! capture. Texts the server localizes (titles, fruit and villager names) are left empty.
//! docs/acnh.md ("NookLink") lists what is built and what is not.

use super::*;
use axum::Json;
use serde_json::{Value, json};

mod newspaper;
pub(super) use newspaper::remember_days;

const WEB_TOKEN_TTL_MS: u64 = 6 * 3600 * 1000;

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/sd/v1/users", get(users))
        .route("/api/sd/v1/auth_token", post(auth_token))
        .route("/api/sd/v1/users/{id}/profile", get(user_profile))
        .route("/api/sd/v1/users/{id}/image", get(user_image))
        .route("/api/sd/v1/lands/{id}/profile", get(land_profile))
        .route("/api/sd/v1/lands/{id}/villagers/{n}/image", get(villager_image))
        .route("/api/sd/v1/game/icons/{kind}/{name}", get(game_icon))
        .route("/api/sd/v1/catalog_items", get(catalog_items))
        .route("/api/sd/v1/catalog_items/latest", get(catalog_latest))
        .route("/api/sd/v1/catalog_items/favorites", get(|| async { Json(json!({ "items": [] })) }))
        // The web app builds this address itself (not under /api); pictures of catalog items.
        .route("/resources/catalog/icon/{name}", get(catalog_icon))
        .route("/api/sd/v1/flags", get(flags))
        .route("/api/sd/v1/friends", get(friends))
        .route("/api/sd/v1/friends/presences", get(presences))
        .route("/api/sd/v1/emoticons", get(emoticons))
        .route("/api/sd/v1/messages", post(messages))
        .route("/api/sd/v1/newspapers", get(newspaper::newspapers))
        // `latest` or a week's Monday (`YYYY-MM-DD`).
        .route("/api/sd/v1/newspapers/{key}", get(newspaper::newspaper))
        .route("/api/sd/v1/fortunes", get(fortunes).post(draw_fortune))
        .route("/api/sd/v1/fortunes/point", get(fortunes))
        .route("/api/sd/v1/reward_items", get(reward_items))
        .route("/api/sd/v1/rewards/histories", get(reward_histories))
        .route("/api/sd/v1/life_supports", get(life_supports))
        .route("/api/sd/v1/users/{id}/dream_land_history", get(dream_land_history))
        .route("/api/sd/v1/legacy_designs", get(legacy_designs).post(save_legacy_design))
        .route("/api/sd/v1/legacy_designs/{id}", axum::routing::delete(delete_legacy_design))
        .route("/api/sd/v1/resorts/me", get(my_resorts))
        .route("/api/sd/v1/resorts", get(planner_resorts))
        .route("/api/sd/v1/resorts/{id}/image", get(resort_image))
        .route("/api/sd/v1/resort_planner_follows/{id}", get(follows))
        .route("/api/sd/v1/resort_planner_histories/{id}", get(follows).delete(forget_visit))
        .route("/api/sd/v1/{*rest}", axum::routing::any(not_built))
        .layer(axum::middleware::from_fn(error_codes))
}

/// NookLink tells errors apart by the body's `code`, not the status: a body without one is a
/// server error and ends in the app's full-page error. Errors from here get a code the app
/// treats as the player's side (shown on the page itself): 1001 sign in again, 3005 not found.
async fn error_codes(req: Request, next: axum::middleware::Next) -> Response {
    let res = next.run(req).await;
    if res.status().is_success() {
        return res;
    }
    let (parts, body) = res.into_parts();
    let bytes = axum::body::to_bytes(body, 64 << 10).await.unwrap_or_default();
    if serde_json::from_slice::<Value>(&bytes).is_ok_and(|v| v.get("code").is_some()) {
        return Response::from_parts(parts, axum::body::Body::from(bytes));
    }
    let code = match parts.status {
        StatusCode::UNAUTHORIZED => "1001",
        StatusCode::NOT_FOUND => "3005",
        s if s.is_client_error() => "2999",
        _ => "3999",
    };
    (parts.status, Json(json!({ "code": code }))).into_response()
}

/// Parts of NookLink Rustendo does not have yet: logged, answered "not found" (3005) so the page
/// shows its own empty or error state instead of failing as a whole.
async fn not_built(req: Request) -> StatusCode {
    tracing::info!("nooklink: not built: {} {}", req.method(), req.uri().path());
    StatusCode::NOT_FOUND
}

#[derive(Deserialize)]
struct NewMessage {
    r#type: String,
    body: String,
    #[serde(rename = "userId", default)]
    user_id: Option<String>,
}

/// UTF-16 units of text the game's chat message holds, before its terminating zero.
const CHAT_UNITS: usize = 35;

/// The game's chat message (0x58 bytes): sender and receiver ACNH user ids, then the text in
/// UTF-16, zero-padded. Sender = receiver is the player speaking from their own phone.
fn chat_body(from: u64, to: u64, text: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(0x58);
    b.extend(from.to_le_bytes());
    b.extend(to.to_le_bytes());
    let mut units = 0;
    for c in text.chars().filter(|c| !c.is_control()) {
        let mut buf = [0u16; 2];
        let u = c.encode_utf16(&mut buf);
        if units + u.len() > CHAT_UNITS {
            break;
        }
        units += u.len();
        u.iter().for_each(|x| b.extend(x.to_le_bytes()));
    }
    b.resize(0x58, 0);
    b
}

/// Chat from the app: `keyboard` into the player's own game, `friend` (`userId`) and `all_friend`
/// to best friends. The game takes these only as NEX MessageDelivery messages on its NEX
/// connection (docs/acnh.md, "NookLink chat"), so each goes to `nex-secure`'s internal API
/// (`NEX_SECURE_INTERNAL_URL`, `RUSTENDO_INTERNAL_KEY`). Answers 409 when no receiver is online.
/// shortcut: reactions (`emoticon`) are not built: no game path for them was found yet (3005).
async fn messages(State(app): S, headers: HeaderMap, Json(m): Json<NewMessage>) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let (my_pid, to) = app.db.read(|d| {
        let friends: Vec<u64> =
            d.friends.iter().filter_map(|&(a, b)| if a == me { Some(b) } else if b == me { Some(a) } else { None }).collect();
        let pid = |id: u64| d.users.get(&id).map(|u| u.pid);
        let to: Vec<(u64, u64)> = match m.r#type.as_str() {
            "keyboard" => vec![me],
            "all_friend" => friends,
            "friend" => m.user_id.as_deref().and_then(|s| s.parse().ok()).filter(|f| friends.contains(f)).into_iter().collect(),
            _ => Vec::new(),
        }
        .into_iter()
        .filter_map(|id| Some((id, pid(id)?)))
        .collect();
        (pid(me).unwrap_or(0), to)
    });
    if to.is_empty() {
        tracing::info!("nooklink: not built or no receiver: message type {:?}", m.r#type);
        return Err(err(StatusCode::NOT_FOUND, "no receiver"));
    }
    let (Some(key), Some(host)) = (
        crate::util::env_opt("RUSTENDO_INTERNAL_KEY"),
        env("NEX_SECURE_INTERNAL_URL", "http://127.0.0.1:60081").strip_prefix("http://").map(|h| h.trim_end_matches('/').to_owned()),
    ) else {
        return Err(err(StatusCode::NOT_FOUND, "nex-secure internal API not configured"));
    };
    let mut delivered = 0;
    for (user, pid) in to {
        let msg = rustendo_nex::messaging::BinaryMessage {
            id: random_u64() as u32,
            sender_pid: my_pid,
            reception_time: rustendo_nex::kerberos::datetime(now()),
            recipient_pid: pid,
            body: chat_body(me, user, &m.body),
            ..Default::default()
        };
        let params = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, msg.deliver_params());
        match crate::internal::request(&host, &key, "POST", &format!("/internal/messages/{pid}"), &params).await {
            Ok(_) => delivered += 1,
            Err(e) => tracing::info!("nooklink: message for {user} (pid {pid}) not delivered: {e:#}"),
        }
    }
    if delivered == 0 {
        return Err(err(StatusCode::CONFLICT, "not in the game"));
    }
    Ok(Json(json!({})))
}

/// Points a fortune is worth, before `point_factor`.
/// shortcut: Nintendo's amounts are not known; 10 to 50 in steps of 10 is a guess.
const FORTUNE_BASES: [u64; 5] = [10, 20, 30, 40, 50];
const POINT_FACTOR: u64 = 1;

#[derive(Deserialize)]
struct FortuneQuery {
    date: Option<String>,
}

fn fortune_json(f: &Fortune, today: bool) -> Value {
    let mut j = json!({ "point_factor": POINT_FACTOR, "current_point": f.points });
    if today {
        j["today"] = json!({ "base": f.base, "number": f.number });
    }
    j
}

/// Nook Points, with `today` once the fortune of the app's `date` is drawn (`fortunes/point`
/// sends no date: points only).
async fn fortunes(State(app): S, headers: HeaderMap, Query(q): Query<FortuneQuery>) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let f = app.db.read(|d| d.fortunes.get(&me).cloned()).unwrap_or_default();
    Ok(Json(fortune_json(&f, q.date.is_some_and(|date| !date.is_empty() && date == f.date))))
}

/// Draws the fortune of `date`: its points are added once; asking again for the same date
/// answers the same fortune.
/// shortcut: the date is the app's own (the player's local day) and is not checked against the
/// server's clock, so a player can draw again by sending another date.
async fn draw_fortune(State(app): S, headers: HeaderMap, Json(q): Json<FortuneQuery>) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let date = q.date.filter(|d| !d.is_empty() && d.len() <= 32).ok_or_else(|| err(StatusCode::BAD_REQUEST, "no date"))?;
    let r = random_u64();
    let f = app.db.write(|d| {
        let f = d.fortunes.entry(me).or_default();
        if f.date != date {
            let gained = FORTUNE_BASES[(r % FORTUNE_BASES.len() as u64) as usize];
            *f = Fortune { date, base: gained, number: (r >> 8) % 120 + 1, points: f.points + gained * POINT_FACTOR, got: f.got + gained * POINT_FACTOR };
        }
        f.clone()
    })?;
    Ok(Json(fortune_json(&f, true)))
}

/// What Nook Points buy: (item id, points), as NookLink offered them (item list and costs from
/// Nookipedia's NookLink page; ids from the game's item table). Photos are the natural-wood one.
const REWARD_ITEMS: [(u16, u32); 12] = [
    (14298, 60),  // Aloha-edition carrying case
    (14564, 60),  // Nook Inc. cushion
    (14250, 40),  // Nook Inc. doorplate
    (13315, 10),  // Nook Inc. poster
    (14566, 10),  // Nook Inc. toilet paper
    (14567, 80),  // Raccoon wall clock
    (14543, 50),  // Nook Inc. pochette
    (14544, 50),  // Nook Inc. sweater
    (14256, 100), // Isabelle's photo
    (14255, 100), // Timmy and Tommy's photo
    (14254, 100), // Tom Nook's photo
    (14540, 30),  // Nook Inc. balloon
];

/// The Nook Points shop, named in the app's language. Without game data the names are empty.
/// shortcut: listing only; exchanging (`POST rewards`) is not built: how an exchanged item reaches
/// the game (`GET /api/v1/rewards` bodies, 0x400 bytes each) has not been decoded.
async fn reward_items(State(app): S, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    web_user(&app, &headers)?;
    let t = texts(&app, &q);
    let items: Vec<Value> = REWARD_ITEMS
        .iter()
        .map(|&(id, point)| {
            let (label, icon) = app.game.as_ref().map_or_else(Default::default, |g| {
                let icon = g.item(id).map(|it| it.resource.clone()).unwrap_or_default();
                (g.item_name(&t, id).unwrap_or_else(|| icon.clone()), icon)
            });
            json!({ "unique_id": id, "remake_id": 0, "label": label, "icon": icon, "point": point })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

async fn reward_histories(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let got = app.db.read(|d| d.fortunes.get(&me).map_or(0, |f| f.got));
    Ok(Json(json!({ "total_used_point": 0, "total_got_point": got, "item_histories": [] })))
}

/// Tom Nook's and Isabelle's tips: `{tips: [{tipSerialNum, speaker, ...}]}`.
/// shortcut: always empty (the app shows "no tips"): where the game's tips come from is unknown.
async fn life_supports(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    web_user(&app, &headers)?;
    Ok(Json(json!({ "tips": [] })))
}

/// Dream islands the player visited. Rustendo has no dream server, so there are none.
/// (`users/{id}/dream_land` stays "not found" (3005), which the app reads as "no dream address".)
async fn dream_land_history(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    web_user(&app, &headers)?;
    Ok(Json(json!({ "histories": [] })))
}

/// Every number under a `Uid` key: the item ids in the `catalog` upload.
fn uids(v: &Value, out: &mut Vec<u16>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "Uid" { numbers(x, out) } else { uids(x, out) }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| uids(x, out)),
        _ => {}
    }
}

fn numbers(v: &Value, out: &mut Vec<u16>) {
    match v {
        Value::Number(n) => out.extend(n.as_u64().and_then(|n| u16::try_from(n).ok())),
        Value::Array(a) => a.iter().for_each(|x| numbers(x, out)),
        _ => {}
    }
}

/// The player's `catalog` upload, as JSON (it holds no binary fields).
fn catalog_upload(app: &App, me: u64) -> Value {
    upload::<Value>(app, me, "catalog").unwrap_or_default()
}

/// The items the player has owned, with what the game's item table says of them.
/// shortcut: every item is a plain one: remake (`rebody_pattern`) and color (`variations`)
/// variants are not built, nor are HHA and fashion themes or tools.
async fn catalog_items(State(app): S, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> ApiResult<Response> {
    let me = web_user(&app, &headers)?;
    let Some(game) = app.game.as_ref() else {
        return Err(err(StatusCode::NOT_FOUND, "no game data"));
    };
    let catalog = catalog_upload(&app, me);
    let mut ids = Vec::new();
    uids(&catalog["mItemList"], &mut ids);
    ids.sort_unstable();
    ids.dedup();
    let t = texts(&app, &q);
    let items: Vec<Value> = ids
        .into_iter()
        .filter_map(|id| {
            let it = game.item(id)?;
            Some(json!({
                "unique_id": id,
                "label": game.item_name(&t, id).unwrap_or_else(|| it.resource.clone()),
                "kind_id": it.kind, "ui_category": it.ui_category, "small_genre": it.small_genre,
                "is_tool_category": false, "color1": it.color1, "color2": it.color2,
                "price": it.price, "can_sell": u8::from(it.price > 0), "catalog_type": it.catalog_type,
                "from": "", "icon": it.resource,
            }))
        })
        .collect();
    Ok(Json(json!({
        "items": items,
        "is_open_and_enter_remake_shop": catalog["mIsOpenAndEnterRemakeShop"].as_bool().unwrap_or(false),
        "is_unlock_regulation": catalog["mIsUnlockRegulation"].as_bool().unwrap_or(false),
        "is_unlock_fence_remake": catalog["mIsUnlockFenceRemake"].as_bool().unwrap_or(false),
    }))
    .into_response())
}

/// Items the player got most recently (the game's `mNewItem`), newest upload time.
async fn catalog_latest(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let mut ids = Vec::new();
    numbers(&catalog_upload(&app, me)["mNewItem"]["Uid"], &mut ids);
    let updated = std::fs::metadata(blob_path(&app, me, "catalog")).and_then(|m| m.modified()).ok();
    let updated_at = updated.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    Ok(Json(json!({ "items": ids.into_iter().map(|id| json!({ "unique_id": id })).collect::<Vec<_>>(), "updated_at": updated_at })))
}

/// Remakeable furniture only has pictures per variant (`<name>_Remake_<body>_<fabric>`): the first
/// stands in for the item. shortcut: until remake variants are built.
async fn catalog_icon(State(app): S, headers: HeaderMap, Path(name): Path<String>) -> ApiResult<Response> {
    account(&app, &headers)?;
    let game = app.game.as_ref().ok_or_else(|| err(StatusCode::NOT_FOUND, "no picture"))?;
    // Clothing that has no furniture-style picture is only in the clothing icons.
    let png = game
        .icon("Ftr", &name)
        .or_else(|| game.icon("Ftr", &format!("{name}_Remake_0_0")))
        .or_else(|| game.icon("Closet", &name))
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no picture"))?;
    Ok(([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "private, max-age=86400")], png).into_response())
}

/// Designs scanned from QR codes, waiting to be sent to the game. None until uploads are built.
/// The user's saved design: `data` is its QR codes, comma separated, as NookLink parses them.
async fn legacy_designs(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let saved = app.db.read(|d| d.legacy_designs.get(&me).cloned());
    let list: Vec<Value> = saved.into_iter().map(|x| json!({ "id": x.id.to_string(), "data": x.codes.join(",") })).collect();
    Ok(Json(json!({ "legacy_designs": list })))
}

#[derive(Deserialize)]
struct NewLegacyDesign {
    body: Vec<String>,
}

/// `{body: [qrText]}`: 1 code, or a Pro design's 4. Replaces the user's saved design.
// shortcut: stored for NookLink only; the game's own `legacy_designs` download is not built yet.
async fn save_legacy_design(State(app): S, headers: HeaderMap, Json(r): Json<NewLegacyDesign>) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let valid = |c: &String| c.len() <= 1024 && base64::Engine::decode(&base64::engine::general_purpose::STANDARD, c).is_ok_and(|b| b.len() == 627 || b.len() == 563);
    if !(r.body.len() == 1 || r.body.len() == 4) || !r.body.iter().all(valid) {
        return Err(err(StatusCode::BAD_REQUEST, "bad design"));
    }
    let id = random_u64() >> 1;
    app.db.write(|d| d.legacy_designs.insert(me, LegacyDesign { id, codes: r.body }))?;
    Ok(Json(json!({ "id": id.to_string() })))
}

/// 1201: no such design (the app then reloads the list).
async fn delete_legacy_design(State(app): S, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<Response> {
    let me = web_user(&app, &headers)?;
    let removed = app.db.write(|d| {
        let mine = d.legacy_designs.get(&me).is_some_and(|x| x.id.to_string() == id);
        mine && d.legacy_designs.remove(&me).is_some()
    })?;
    Ok(if removed { StatusCode::NO_CONTENT.into_response() } else { (StatusCode::NOT_FOUND, Json(json!({ "code": "1201" }))).into_response() })
}

/// A user's Happy Home Network page: `{userProfile, resortPlannerProfile, resorts, lastResortUpdatedAt}`.
/// NookLink merges the two profiles and calls `resorts` its constructions.
// shortcut: a home's theme, villager and room details live in its binary body, which is not parsed
// yet: each home shows its picture only.
fn resort_page(app: &App, user: u64) -> Value {
    let p: Profile = upload(app, user, "profile").unwrap_or_default();
    app.db.read(|d| {
        let Some(u) = d.users.get(&user) else { return json!({ "userProfile": {}, "resortPlannerProfile": {}, "resorts": [], "lastResortUpdatedAt": 0 }) };
        let name = if p.mPNm.is_empty() { u.name.clone() } else { p.mPNm.clone() };
        let image = if p.mJpeg.is_empty() { String::new() } else { format!("/api/sd/v1/users/{user}/image") };
        let planner = u.resort_planner.as_ref().map_or(json!({}), |r| {
            json!({ "resortPlannerId": r.id.to_string(), "resortPlannerGrade": r.grade, "resortPlannerPromotionColor": r.promotion_color, "resortPlannerPromotionDeco": 0 })
        });
        let mut homes: Vec<&Resort> = d.resorts.iter().filter(|r| r.owner == user).collect();
        homes.sort_by_key(|r| r.order);
        let last = homes.iter().map(|r| r.updated_at).max().unwrap_or(0);
        let homes: Vec<Value> = homes
            .iter()
            .map(|r| {
                json!({
                    "resortId": r.id.to_string(), "createdAt": r.created_at, "structureKind": 0,
                    "resortImages": [format!("/api/sd/v1/resorts/{}/image", r.id)],
                    "freeTheme": 0, "npcs": [], "gardenId": 0, "gardenImage": "", "roomNum": 0, "season": 0, "facilityId": 0,
                })
            })
            .collect();
        json!({ "userProfile": { "name": name, "image": image, "screening": false }, "resortPlannerProfile": planner, "resorts": homes, "lastResortUpdatedAt": last })
    })
}

async fn my_resorts(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    Ok(Json(resort_page(&app, me)))
}

/// Another designer's page, by their designer ID (`?resortPlannerId`).
async fn planner_resorts(State(app): S, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    web_user(&app, &headers)?;
    let id: u64 = q.get("resortPlannerId").and_then(|v| v.parse().ok()).ok_or_else(|| err(StatusCode::BAD_REQUEST, "bad resortPlannerId"))?;
    let owner = app.db.read(|d| planner_owner(d, id)).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such designer"))?;
    Ok(Json(resort_page(&app, owner)))
}

/// A home's picture (`web_image1` from the game's upload), for any signed-in player.
async fn resort_image(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Response> {
    account(&app, &headers)?;
    if !app.db.read(|d| d.resorts.iter().any(|r| r.id == id)) {
        return Err(err(StatusCode::NOT_FOUND, "no such home"));
    }
    jpeg(std::fs::read(app.dir.join("resorts").join(id.to_string()).join("web_image1.bin")).unwrap_or_default())
}

/// Designers the user follows (`resort_planner_follows`), or whose homes they viewed lately
/// (`resort_planner_histories`): both `{resortPlanners}`.
// shortcut: neither following nor visits are stored yet, so both lists are empty and
// follow/unfollow answer 3005.
async fn follows(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    web_user(&app, &headers)?;
    Ok(Json(json!({ "resortPlanners": [] })))
}

/// Removes a designer from the recently viewed list (`?id=`); there is nothing stored to remove.
async fn forget_visit(State(app): S, headers: HeaderMap) -> ApiResult<StatusCode> {
    web_user(&app, &headers)?;
    Ok(StatusCode::NO_CONTENT)
}

// What the game uploads. Keys are the game's; everything defaults so older saves still load.

#[derive(Deserialize, Default)]
#[serde(default)]
struct MonthDay {
    #[serde(rename = "Month")]
    month: u8,
    #[serde(rename = "Day")]
    day: u8,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Date {
    #[serde(rename = "Year")]
    year: u16,
    #[serde(rename = "Month")]
    month: u8,
    #[serde(rename = "Day")]
    day: u8,
}

/// `profile.bin`, from `PUT users/{id}/profile`.
#[derive(Deserialize, Default)]
#[serde(default)]
#[allow(non_snake_case)]
struct Profile {
    mVer: u64,
    mPId: u64,
    mPNm: String,
    /// 0 male, 1 female (as NookLink's `M`/`F`).
    mGender: u8,
    mBirth: MonthDay,
    mIsLandMaster: bool,
    mTimeStamp: Date,
    #[serde(with = "serde_bytes")]
    mJpeg: Vec<u8>,
    mMyDesignAuthorId: u64,
    mIsDiscloseMyDesignAuthorID: bool,
    mResortPlannerId: u64,
    mIsDiscloseResortPlannerId: bool,
    mHandleName: HandleName,
}

/// The passport title: Nook Miles modifier and noun ids.
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct HandleName {
    modify_id: u32,
    modify_lv: u32,
    name_id: u32,
    name_lv: u32,
    name_gender: u32,
}

/// `land_profile.bin`, from `PUT lands/{id}/profile`.
#[derive(Deserialize, Default)]
#[serde(default)]
#[allow(non_snake_case)]
struct LandProfile {
    mVer: u64,
    mVNm: String,
    mVRuby: u32,
    mFruit: u32,
    mNormalNpc: Vec<Npc>,
    mVillager: Vec<Villager>,
    mDreamAddress: u64,
}

/// An animal villager: the game's label (`ant00`) names it.
#[derive(Deserialize, Default)]
#[serde(default)]
#[allow(non_snake_case)]
struct Npc {
    mLabel: String,
}

/// Game names for NookLink's `language`; empty without a game dump.
fn texts(app: &App, q: &HashMap<String, String>) -> Arc<game_data::Texts> {
    app.game.as_ref().map(|g| g.texts(&language(q))).unwrap_or_default()
}

fn icon_url(kind: &str, name: &str) -> String {
    format!("/api/sd/v1/game/icons/{kind}/{name}")
}

/// A picture from the game dump (villagers, reactions, items). Signed-in players only: these are
/// the player's own game files and are not passed to anyone else.
async fn game_icon(State(app): S, headers: HeaderMap, Path((kind, name)): Path<(String, String)>) -> ApiResult<Response> {
    account(&app, &headers)?;
    let png = app.game.as_ref().and_then(|g| g.icon(&kind, &name)).ok_or_else(|| err(StatusCode::NOT_FOUND, "no picture"))?;
    Ok(([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "private, max-age=86400")], png).into_response())
}

#[derive(Deserialize, Default)]
#[serde(default)]
#[allow(non_snake_case)]
struct Villager {
    mPNm: String,
    mPId: u64,
    #[serde(with = "serde_bytes")]
    mJpeg: Vec<u8>,
    mBirthMonth: u8,
    mBirthDay: u8,
    mIsLandMaster: bool,
}

/// `resort_unlock.bin`, from `PUT web_service_resources/resort_unlock`.
#[derive(Deserialize, Default)]
#[serde(default)]
#[allow(non_snake_case)]
struct ResortUnlock {
    mIsUnlockedResortAppNet: bool,
    mHasAoc: bool,
}

fn blob_path(app: &App, user: u64, name: &str) -> PathBuf {
    app.dir.join("users").join(user.to_string()).join(format!("{name}.bin"))
}

/// An upload of `user`, decoded. None when missing or unreadable.
fn upload<T: DeserializeOwned>(app: &App, user: u64, name: &str) -> Option<T> {
    let bytes = std::fs::read(blob_path(app, user, name)).ok()?;
    rmp_serde::from_slice(&bytes).inspect_err(|e| tracing::warn!("nooklink: {name} of {user}: {e}")).ok()
}

/// The newest island profile any player of island `land` uploaded, and who uploaded it.
fn land_upload(app: &App, d: &Data, land: u64) -> Option<(LandProfile, u64)> {
    d.users
        .iter()
        .filter(|(_, u)| u.land == Some(land))
        .filter_map(|(id, _)| Some((std::fs::metadata(blob_path(app, *id, "land_profile")).ok()?.modified().ok()?, *id)))
        .max()
        .and_then(|(_, id)| Some((upload(app, id, "land_profile")?, id)))
}

/// `MA-1234-5678-9012` style ids; empty for 0 (none).
pub(super) fn dashed(prefix: &str, n: u64) -> String {
    if n == 0 { String::new() } else { format!("{prefix}-{:04}-{:04}-{:04}", n / 100_000_000 % 10_000, n / 10_000 % 10_000, n % 10_000) }
}

fn jpeg(bytes: Vec<u8>) -> ApiResult<Response> {
    if bytes.is_empty() {
        return Err(err(StatusCode::NOT_FOUND, "no picture"));
    }
    Ok(([(header::CONTENT_TYPE, "image/jpeg"), (header::CACHE_CONTROL, "private, max-age=300")], bytes).into_response())
}

/// The Rustendo account (pid) behind the `_gtoken` cookie.
fn account(app: &App, headers: &HeaderMap) -> ApiResult<u64> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix("_gtoken="))
        .and_then(|t| app.keys.verify(t, "id_token"))
        .and_then(|c| c.pid)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "sign in to Rustendo again"))
}

/// The ACNH user behind a NookLink bearer token.
fn web_user(app: &App, headers: &HeaderMap) -> ApiResult<u64> {
    let token = bearer(headers).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing token"))?;
    app.db
        .read(|d| d.web_tokens.get(&token_key(token)).filter(|(_, exp)| *exp > now_ms()).map(|(id, _)| *id))
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid or expired token"))
}

fn land_json(d: &Data, land: Option<u64>) -> Value {
    match land.and_then(|id| d.lands.get(&id).map(|l| (id, l))) {
        Some((id, l)) => json!({ "id": id.to_string(), "name": l.name, "displayId": l.display_id }),
        None => json!({ "id": "", "name": "", "displayId": 0 }),
    }
}

async fn users(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let pid = account(&app, &headers)?;
    let mine: Vec<(u64, String, Value)> = app.db.read(|d| {
        d.users.iter().filter(|(_, u)| u.pid == pid).map(|(id, u)| (*id, u.name.clone(), land_json(d, u.land))).collect()
    });
    let users: Vec<Value> = mine
        .into_iter()
        .map(|(id, name, land)| {
            let p: Profile = upload(&app, id, "profile").unwrap_or_default();
            let name = if p.mPNm.is_empty() { name } else { p.mPNm };
            let image = if p.mJpeg.is_empty() { String::new() } else { format!("/api/sd/v1/users/{id}/image") };
            json!({ "id": id.to_string(), "name": name, "image": image, "land": land })
        })
        .collect();
    Ok(Json(json!({ "users": users })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthReq {
    user_id: String,
}

async fn auth_token(State(app): S, headers: HeaderMap, Json(r): Json<AuthReq>) -> ApiResult<Json<Value>> {
    let pid = account(&app, &headers)?;
    may_play(&app, pid).await?;
    let id: u64 = r.user_id.parse().map_err(|_| err(StatusCode::BAD_REQUEST, "bad userId"))?;
    let token = random_token(32);
    let expire_at = now_ms() + WEB_TOKEN_TTL_MS;
    app.db.write(|d| {
        if d.users.get(&id).map(|u| u.pid) != Some(pid) {
            return Err(err(StatusCode::FORBIDDEN, "not your user"));
        }
        let t = now_ms();
        d.web_tokens.retain(|_, (_, exp)| *exp > t);
        d.web_tokens.insert(token_key(&token), (id, expire_at));
        Ok(())
    })??;
    // shortcut: seconds, guessed from the field name; switch to ms if the web app expires early.
    Ok(Json(json!({ "token": token, "expireAt": expire_at / 1000 })))
}

fn language(q: &HashMap<String, String>) -> String {
    q.get("language").cloned().unwrap_or_else(|| "en-US".into())
}

/// The signed-in user's profile, or an islander's: users on the same island only.
async fn user_profile(State(app): S, headers: HeaderMap, Path(id): Path<u64>, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let (name, birthday, land, land_id) = app.db.read(|d| {
        let (mine, user) = (d.users.get(&me), d.users.get(&id));
        let user = user.filter(|u| id == me || (u.land.is_some() && u.land == mine.and_then(|m| m.land)));
        user.map(|u| (u.name.clone(), u.birthday, land_json(d, u.land), u.land)).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such user"))
    })?;
    let path = blob_path(&app, id, "profile");
    let created_at = std::fs::metadata(&path).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    let digest = std::fs::read(&path).map(|b| sha1_hex(&b)).unwrap_or_default();
    let p: Profile = upload(&app, id, "profile").unwrap_or_default();
    let dream = land_id.and_then(|l| app.db.read(|d| land_upload(&app, d, l))).map_or(0, |(l, _)| l.mDreamAddress);
    let h = &p.mHandleName;
    let title = texts(&app, &q).title((h.modify_id, h.modify_lv), (h.name_id, h.name_lv), h.name_gender);
    Ok(Json(json!({
        "mVer": p.mVer,
        "mLanguage": language(&q),
        "mPNm": if p.mPNm.is_empty() { name } else { p.mPNm },
        "mBirth": if p.mBirth.month == 0 { json!({ "month": birthday.0, "day": birthday.1 }) } else { json!({ "month": p.mBirth.month, "day": p.mBirth.day }) },
        "mHandleName": title,
        "mComment": null,
        "mIsLandMaster": p.mIsLandMaster,
        "mTimeStamp": { "year": p.mTimeStamp.year, "month": p.mTimeStamp.month, "day": p.mTimeStamp.day },
        "mMyDesignAuthorId": if p.mIsDiscloseMyDesignAuthorID { dashed("MA", p.mMyDesignAuthorId) } else { String::new() },
        "mDreamAddress": dashed("DA", dream),
        "mResortPlannerId": if p.mIsDiscloseResortPlannerId { dashed("RA", p.mResortPlannerId) } else { String::new() },
        "mJpeg": if p.mJpeg.is_empty() { String::new() } else { format!("/api/sd/v1/users/{id}/image") },
        "contentId": "",
        "digest": digest,
        "createdAt": created_at,
        "landName": land["name"],
    })))
}

/// A user's profile picture. Cookie only (an `<img>` sends no bearer token): the account's own users.
async fn user_image(State(app): S, headers: HeaderMap, Path(id): Path<u64>) -> ApiResult<Response> {
    let pid = account(&app, &headers)?;
    // The account's own users, and their best friends (shown in Best Friends).
    let allowed = app.db.read(|d| {
        let mine = |u: u64| d.users.get(&u).is_some_and(|u| u.pid == pid);
        mine(id) || d.friends.iter().any(|&(a, b)| (a == id && mine(b)) || (b == id && mine(a)))
    });
    if !allowed {
        return Err(err(StatusCode::NOT_FOUND, "no such user"));
    }
    jpeg(upload::<Profile>(&app, id, "profile").unwrap_or_default().mJpeg)
}

/// The signed-in player's best friends (the game's pairs from `friend_requests`).
async fn friends(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let theirs: Vec<(u64, String, Value)> = app.db.read(|d| {
        d.friends
            .iter()
            .filter_map(|&(a, b)| if a == me { Some(b) } else if b == me { Some(a) } else { None })
            .filter_map(|f| d.users.get(&f).map(|u| (f, u.name.clone(), land_json(d, u.land))))
            .collect()
    });
    let friends: Vec<Value> = theirs
        .into_iter()
        .map(|(id, name, land)| {
            let p: Profile = upload(&app, id, "profile").unwrap_or_default();
            let image = if p.mJpeg.is_empty() { String::new() } else { format!("/api/sd/v1/users/{id}/image") };
            let name = if p.mPNm.is_empty() { name } else { p.mPNm };
            json!({ "userId": id.to_string(), "name": name, "image": image, "land": land, "screening": "ok" })
        })
        .collect();
    Ok(Json(json!({ "friends": friends })))
}

/// Best friends' online state (0 offline, 1 online, 2 in an online session), asked of the account
/// service's internal API (`RUSTENDO_INTERNAL_KEY`, `NEX_ACCOUNT_URL`, as for game servers).
/// Without them, or when it does not answer, everyone shows offline.
async fn presences(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let friends: Vec<(u64, u64)> = app.db.read(|d| {
        d.friends
            .iter()
            .filter_map(|&(a, b)| if a == me { Some(b) } else if b == me { Some(a) } else { None })
            .filter_map(|f| d.users.get(&f).map(|u| (f, u.pid)))
            .collect()
    });
    let key = crate::util::env_opt("RUSTENDO_INTERNAL_KEY");
    let url = env("NEX_ACCOUNT_URL", "http://127.0.0.1:8080");
    let host = url.strip_prefix("http://").map(|h| h.trim_end_matches('/').to_owned());
    let mut presences = Vec::new();
    for (user, pid) in friends {
        let state = match (&key, &host) {
            (Some(key), Some(host)) => crate::internal::request(host, key, "GET", &format!("/internal/presence/{pid}"), "")
                .await
                .inspect_err(|e| tracing::warn!("nooklink: presence of {pid}: {e:#}"))
                .ok()
                .and_then(|b| serde_json::from_str::<Value>(&b).ok()?["state"].as_u64())
                .unwrap_or(0),
            _ => 0,
        };
        presences.push(json!({ "userId": user.to_string(), "state": state }));
    }
    Ok(Json(json!({ "presences": presences })))
}

/// An island of the signed-in user's account, from the newest profile its players uploaded.
async fn land_profile(State(app): S, headers: HeaderMap, Path(id): Path<u64>, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let (name, uploaded, residents) = app.db.read(|d| -> ApiResult<_> {
        let pid = d.users.get(&me).map(|u| u.pid);
        let land = d.lands.get(&id).filter(|l| Some(l.pid) == pid).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such island"))?;
        let residents: Vec<u64> = d.users.iter().filter(|(_, u)| u.land == Some(id)).map(|(uid, _)| *uid).collect();
        Ok((land.name.clone(), land_upload(&app, d, id), residents))
    })?;
    let lp = uploaded.map(|(l, _)| l).unwrap_or_default();
    // Players with NookLink here are matched to the island's list by their player id.
    let user_ids: HashMap<u64, u64> = residents
        .into_iter()
        .filter_map(|uid| Some((upload::<Profile>(&app, uid, "profile")?.mPId, uid)))
        .filter(|(pid, _)| *pid != 0)
        .collect();
    let villagers: Vec<Value> = lp
        .mVillager
        .iter()
        .enumerate()
        .map(|(n, v)| {
            let mut j = json!({
                "mPNm": v.mPNm,
                "mJpeg": if v.mJpeg.is_empty() { String::new() } else { format!("/api/sd/v1/lands/{id}/villagers/{n}/image") },
                "mBirthMonth": v.mBirthMonth, "mBirthDay": v.mBirthDay, "mIsLandMaster": v.mIsLandMaster,
            });
            if let Some(uid) = user_ids.get(&v.mPId) {
                j["userId"] = json!(uid.to_string());
            }
            j
        })
        .collect();
    let t = texts(&app, &q);
    Ok(Json(json!({
        "mVer": lp.mVer,
        "mLanguage": language(&q),
        "mVRuby": lp.mVRuby,
        "mVNm": if lp.mVNm.is_empty() { name } else { lp.mVNm },
        "mFruit": { "id": lp.mFruit, "name": t.items.get(&lp.mFruit).cloned().unwrap_or_default() },
        "mNormalNpc": lp.mNormalNpc.iter().map(|n| {
            let (month, day) = app.game.as_ref().and_then(|g| g.npc_birthday(&n.mLabel)).unwrap_or((0, 0));
            json!({
                "name": t.npcs.get(&n.mLabel).cloned().unwrap_or_default(),
                "image": if app.game.is_some() { icon_url("Npc", &n.mLabel) } else { String::new() },
                "birthMonth": month, "birthDay": day,
            })
        }).collect::<Vec<_>>(),
        "mVillager": villagers,
    })))
}

/// A player's picture from the island profile. Cookie only: the account's own islands.
async fn villager_image(State(app): S, headers: HeaderMap, Path((id, n)): Path<(u64, usize)>) -> ApiResult<Response> {
    let pid = account(&app, &headers)?;
    let lp = app.db.read(|d| {
        if d.lands.get(&id).map(|l| l.pid) != Some(pid) {
            return None;
        }
        land_upload(&app, d, id)
    });
    jpeg(lp.and_then(|(mut l, _)| (n < l.mVillager.len()).then(|| l.mVillager.swap_remove(n).mJpeg)).unwrap_or_default())
}

/// What the signed-in player has unlocked, from the game's uploads.
async fn flags(State(app): S, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let me = web_user(&app, &headers)?;
    let resort: ResortUnlock = upload(&app, me, "resort_unlock").unwrap_or_default();
    Ok(Json(json!({
        "hasAoc": resort.mHasAoc,
        "isUnlockedResortAppNet": resort.mIsUnlockedResortAppNet,
        "isDisplayEmoticon": blob_path(&app, me, "emoticon").exists(),
        "isDisplayLifeSupport": blob_path(&app, me, "life_support").exists(),
    })))
}

async fn emoticons(State(app): S, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    web_user(&app, &headers)?;
    // shortcut: every reaction in the game, not only the player's: the game's emoticon upload
    // (`mEmoticonList`) came empty in every save seen so far.
    let emoticons: Vec<Value> = texts(&app, &q)
        .reactions
        .iter()
        .map(|(label, name)| json!({ "label": label, "name": name, "url": icon_url("Manpu", label) }))
        .collect();
    Ok(Json(json!({ "language": language(&q), "emoticons": emoticons })))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{app, call};
    use super::*;
    use crate::keys::Claims;
    use axum::body::Body;
    use tower::ServiceExt;

    async fn web(app: &Router, method: &str, uri: &str, gtoken: &str, bearer: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        let mut req = axum::http::Request::builder().method(method).uri(uri).header("cookie", format!("_gtoken={gtoken}")).header("content-type", "application/json");
        if let Some(t) = bearer {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let res = app.clone().oneshot(req.body(Body::from(body.map(|b| b.to_string()).unwrap_or_default())).unwrap()).await.unwrap();
        let status = res.status();
        let raw = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&raw).unwrap_or(Value::Null))
    }

    #[test]
    fn chat_body_layout() {
        let b = chat_body(7, 9, "Hi
🍑");
        assert_eq!(b.len(), 0x58);
        assert_eq!((&b[..8], &b[8..16]), (&7u64.to_le_bytes()[..], &9u64.to_le_bytes()[..]));
        let units: Vec<u16> = b[16..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(String::from_utf16(&units[..4]).unwrap(), "Hi🍑", "control characters dropped");
        assert!(units[4..].iter().all(|&u| u == 0));
        // Long text stops before the last unit, so the text always ends in a zero; a surrogate
        // pair is never split.
        let b = chat_body(1, 1, &"a".repeat(34).chars().chain("🍑🍑".chars()).collect::<String>());
        let units: Vec<u16> = b[16..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!((units[33], units[34], units[35]), (u16::from(b'a'), 0, 0));
    }

    #[tokio::test]
    async fn designs_from_qr_codes_and_happy_home_page() {
        use base64::Engine;
        let (app, keys) = app();
        let id_token = keys.sign(&Claims::new("id_token", "x", "rustendo-companion", 60, Some(1_000_001)), None).unwrap();
        let (_, u) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "Player", "birth_month": 1, "birth_date": 2}))).await;
        let uid = u["id"].as_u64().unwrap();
        let (_, auth) = web(&app, "POST", "/api/sd/v1/auth_token", &id_token, None, Some(json!({"userId": uid.to_string()}))).await;
        let token = auth["token"].as_str().unwrap();
        let get = |uri: &'static str| web(&app, "GET", uri, &id_token, Some(token), None);

        assert_eq!(get("/api/sd/v1/legacy_designs").await.1, json!({ "legacy_designs": [] }));
        let b64 = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![0x40u8; n]);
        let bad = json!({ "body": [b64(10)] });
        assert_eq!(web(&app, "POST", "/api/sd/v1/legacy_designs", &id_token, Some(token), Some(bad)).await.0, StatusCode::BAD_REQUEST);
        let pro = json!({ "body": [b64(563), b64(563), b64(563), b64(563)] });
        assert_eq!(web(&app, "POST", "/api/sd/v1/legacy_designs", &id_token, Some(token), Some(pro)).await.0, StatusCode::OK);
        let normal = json!({ "body": [b64(627)] });
        let (_, saved) = web(&app, "POST", "/api/sd/v1/legacy_designs", &id_token, Some(token), Some(normal)).await;
        let (_, list) = get("/api/sd/v1/legacy_designs").await;
        assert_eq!(list["legacy_designs"], json!([{ "id": saved["id"], "data": b64(627) }]), "a new design replaces the old");
        let one = format!("/api/sd/v1/legacy_designs/{}", saved["id"].as_str().unwrap());
        assert_eq!(web(&app, "DELETE", &one, &id_token, Some(token), None).await.0, StatusCode::NO_CONTENT);
        assert_eq!(web(&app, "DELETE", &one, &id_token, Some(token), None).await, (StatusCode::NOT_FOUND, json!({ "code": "1201" })));

        let (status, page) = get("/api/sd/v1/resorts/me?language=en-US").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!((page["userProfile"]["name"].as_str(), page["resorts"].clone()), (Some("Player"), json!([])));
        assert_eq!(get("/api/sd/v1/resorts?resortPlannerId=999&language=en-US").await.0, StatusCode::NOT_FOUND);
        let follows = format!("/api/sd/v1/resort_planner_follows/{uid}");
        assert_eq!(web(&app, "GET", &follows, &id_token, Some(token), None).await.1, json!({ "resortPlanners": [] }));
        let viewed = format!("/api/sd/v1/resort_planner_histories/{uid}");
        assert_eq!(web(&app, "GET", &viewed, &id_token, Some(token), None).await.1, json!({ "resortPlanners": [] }));
        assert_eq!(web(&app, "DELETE", &format!("{viewed}?id=5"), &id_token, Some(token), None).await.0, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn sign_in_and_read_profiles() {
        let (app, keys) = app();
        let id_token = keys.sign(&Claims::new("id_token", "x", "rustendo-companion", 60, Some(1_000_001)), None).unwrap();
        let other = keys.sign(&Claims::new("id_token", "y", "rustendo-companion", 60, Some(1_000_002)), None).unwrap();
        let land = json!({"name": "Isle", "display_id": 2, "in_app_id": 7, "region": 1, "hemisphere": 0});
        let (_, l) = call(&app, "POST", "/api/v1/lands", Some(&id_token), Some(land)).await;
        let (_, u) = call(&app, "POST", "/api/v1/users", Some(&id_token), Some(json!({"name": "Player", "birth_month": 1, "birth_date": 2}))).await;
        let (uid, lid) = (u["id"].as_u64().unwrap(), l["id"].as_u64().unwrap());
        let (_, t) = call(&app, "POST", "/api/v1/auth_token", Some(&id_token), Some(json!({"id": uid, "password": u["password"]}))).await;
        let creds = json!({"id": lid, "password": l["password"]});
        call(&app, "PUT", &format!("/api/v1/users/{uid}/land"), t["token"].as_str(), Some(creds)).await;

        assert_eq!(web(&app, "GET", "/api/sd/v1/users", "bad", None, None).await.0, StatusCode::UNAUTHORIZED);
        let (_, list) = web(&app, "GET", "/api/sd/v1/users", &id_token, None, None).await;
        assert_eq!(list["users"][0]["name"], "Player");
        assert_eq!(list["users"][0]["land"]["name"], "Isle");
        assert_eq!(web(&app, "GET", "/api/sd/v1/users", &other, None, None).await.1["users"], json!([]));

        let body = json!({"userId": uid.to_string()});
        assert_eq!(web(&app, "POST", "/api/sd/v1/auth_token", &other, None, Some(body.clone())).await.0, StatusCode::FORBIDDEN);
        let (_, auth) = web(&app, "POST", "/api/sd/v1/auth_token", &id_token, None, Some(body)).await;
        let token = auth["token"].as_str().unwrap();

        let (_, p) = web(&app, "GET", &format!("/api/sd/v1/users/{uid}/profile?language=en-GB"), &id_token, Some(token), None).await;
        assert_eq!((p["mPNm"].as_str(), p["mBirth"]["day"].as_u64(), p["landName"].as_str()), (Some("Player"), Some(2), Some("Isle")));

        // The game uploads its profiles as MessagePack with NookLink's keys and a JPEG.
        let jpeg = b"\xff\xd8\xff\xe0 fake".as_slice();
        let profile = Upload { mPNm: "Player", mPId: 77, mBirth: [("Month", 6), ("Day", 3)].into(), mIsLandMaster: true, mJpeg: jpeg };
        let game = t["token"].as_str().unwrap();
        assert_eq!(put_raw(&app, &format!("/api/v1/users/{uid}/profile"), game, rmp_serde::to_vec_named(&profile).unwrap()).await, StatusCode::OK);
        let land_upload = LandUpload { mVNm: "Isle", mVillager: vec![Resident { mPNm: "Player", mPId: 77, mJpeg: jpeg, mBirthMonth: 6, mBirthDay: 3, mIsLandMaster: true }] };
        assert_eq!(put_raw(&app, &format!("/api/v1/lands/{lid}/profile"), game, rmp_serde::to_vec_named(&land_upload).unwrap()).await, StatusCode::OK);

        let (_, list) = web(&app, "GET", "/api/sd/v1/users", &id_token, None, None).await;
        assert_eq!(list["users"][0]["name"], "Player");
        let image = format!("/api/sd/v1/users/{uid}/image");
        assert_eq!(list["users"][0]["image"], image);
        assert_eq!(web(&app, "GET", &image, &id_token, None, None).await.0, StatusCode::OK);
        // Another account sees neither the picture nor why.
        assert_eq!(web(&app, "GET", &image, &other, None, None).await, (StatusCode::NOT_FOUND, json!({ "code": "3005" })));

        let (_, p) = web(&app, "GET", &format!("/api/sd/v1/users/{uid}/profile"), &id_token, Some(token), None).await;
        assert_eq!((p["mPNm"].as_str(), p["mBirth"]["month"].as_u64(), p["mIsLandMaster"].as_bool()), (Some("Player"), Some(6), Some(true)));
        let (_, isle) = web(&app, "GET", &format!("/api/sd/v1/lands/{lid}/profile"), &id_token, Some(token), None).await;
        assert_eq!(isle["mVillager"][0]["userId"], uid.to_string());
        let villager_image = isle["mVillager"][0]["mJpeg"].as_str().unwrap().to_owned();
        assert_eq!(web(&app, "GET", &villager_image, &id_token, None, None).await.0, StatusCode::OK);
        assert_eq!(web(&app, "GET", "/api/sd/v1/flags", &id_token, Some(token), None).await.1["hasAoc"], false);

        // Reactions have no game path yet; a best friend who is not one gets nothing.
        let react = json!({"type": "emoticon", "body": "Smiling"});
        assert_eq!(web(&app, "POST", "/api/sd/v1/messages", &id_token, Some(token), Some(react)).await, (StatusCode::NOT_FOUND, json!({ "code": "3005" })));
        let stranger = json!({"type": "friend", "body": "hi", "userId": "12345"});
        assert_eq!(web(&app, "POST", "/api/sd/v1/messages", &id_token, Some(token), Some(stranger)).await.1, json!({ "code": "3005" }));

        // Nook Points: one fortune per date, its points added once.
        let (_, f) = web(&app, "GET", "/api/sd/v1/fortunes?date=20261113", &id_token, Some(token), None).await;
        assert_eq!((f["current_point"].as_u64(), f.get("today")), (Some(0), None));
        let day = json!({"date": "20261113"});
        let (s, drawn) = web(&app, "POST", "/api/sd/v1/fortunes", &id_token, Some(token), Some(day.clone())).await;
        let base = drawn["today"]["base"].as_u64().unwrap();
        assert_eq!((s, drawn["current_point"].as_u64()), (StatusCode::OK, Some(base * POINT_FACTOR)));
        assert!((1..=120).contains(&drawn["today"]["number"].as_u64().unwrap()));
        assert_eq!(web(&app, "POST", "/api/sd/v1/fortunes", &id_token, Some(token), Some(day)).await.1, drawn);
        assert_eq!(web(&app, "GET", "/api/sd/v1/fortunes?date=20261113", &id_token, Some(token), None).await.1, drawn);
        assert_eq!(web(&app, "GET", "/api/sd/v1/fortunes/point", &id_token, Some(token), None).await.1["current_point"], drawn["current_point"]);
        assert_eq!(web(&app, "GET", "/api/sd/v1/rewards/histories?language=en-GB", &id_token, Some(token), None).await.1["total_got_point"], drawn["current_point"]);
        // The Nook Points shop: all twelve items with their costs (no game data here: no names).
        let shop = web(&app, "GET", "/api/sd/v1/reward_items?language=en-GB", &id_token, Some(token), None).await.1;
        assert_eq!(shop["items"].as_array().map(Vec::len), Some(12));
        assert_eq!(shop["items"][0], json!({ "unique_id": 14298, "remake_id": 0, "label": "", "icon": "", "point": 60 }));
        assert_eq!(web(&app, "GET", "/api/sd/v1/life_supports?language=en-GB", &id_token, Some(token), None).await.1, json!({ "tips": [] }));
        assert_eq!(web(&app, "GET", "/api/sd/v1/users/1/dream_land_history", &id_token, Some(token), None).await.1, json!({ "histories": [] }));

        // Errors carry a NookLink code: the page shows them itself instead of failing whole.
        assert_eq!(web(&app, "GET", "/api/sd/v1/rewards", &id_token, Some(token), None).await, (StatusCode::NOT_FOUND, json!({ "code": "3005" })));
        // The game's own token does not open NookLink.
        assert_eq!(web(&app, "GET", "/api/sd/v1/emoticons", &id_token, Some(game), None).await, (StatusCode::UNAUTHORIZED, json!({ "code": "1001" })));
    }

    #[derive(Serialize)]
    #[allow(non_snake_case)]
    struct Upload<'a> {
        mPNm: &'a str,
        mPId: u64,
        mBirth: BTreeMap<&'a str, u8>,
        mIsLandMaster: bool,
        #[serde(with = "serde_bytes")]
        mJpeg: &'a [u8],
    }

    #[derive(Serialize)]
    #[allow(non_snake_case)]
    struct LandUpload<'a> {
        mVNm: &'a str,
        mVillager: Vec<Resident<'a>>,
    }

    #[derive(Serialize)]
    #[allow(non_snake_case)]
    struct Resident<'a> {
        mPNm: &'a str,
        mPId: u64,
        #[serde(with = "serde_bytes")]
        mJpeg: &'a [u8],
        mBirthMonth: u8,
        mBirthDay: u8,
        mIsLandMaster: bool,
    }

    /// A raw body, as the game sends its profile uploads.
    async fn put_raw(app: &Router, uri: &str, token: &str, body: Vec<u8>) -> StatusCode {
        let req = axum::http::Request::builder().method("PUT").uri(uri).header("authorization", format!("Bearer {token}")).body(Body::from(body)).unwrap();
        app.clone().oneshot(req).await.unwrap().status()
    }
}
