//! `/internal/*` (`X-Internal-Key`) for the account service's admin tools, on a plain-HTTP listener of its own
//! (`NPLN_INTERNAL_LISTEN`; the gRPC one is TLS only): Splatoon 3's posts, and Mario Kart World's time-trial leaderboards and ghosts, listed
//! and taken down (cheated times). 404 without the key, like the other services' `/internal`.
//!
//! ```text
//! GET    /internal/mkw                              {leaderboards: [{category, scores}], ghosts: [...]}
//! DELETE /internal/mkw/scores/{category}/{user}     the score and the ghost its ugc_path names
//! DELETE /internal/mkw/ghosts/{path}                one ghost document and its bytes (users/<u>/publicItems/…)
//! GET    /internal/splatoon3/posts                  {posts: [{path, kind, user, name, at, votes, fields, attachments}]}
//! POST   /internal/splatoon3/posts/delete           {path}: the post, its document and its attachments
//! POST   /internal/splatoon3/attachment             {name} -> the bytes of a post's attachment
//! GET    /internal/splatoon3/orders/{user}          {orders: [fields]}: gear ordered for the player, the next first
//! POST   /internal/splatoon3/orders/{user}          {kind, gear_id, main_skill, price}: orders one more
//! DELETE /internal/splatoon3/orders/{user}          takes all of them back
//! GET    /internal/splatoon3/fests                  {fests, deliver} (fests::admin_list)
//! POST   /internal/splatoon3/fests                  a Splatfest as in splatoon3-events.json, without its id -> {id}
//! DELETE /internal/splatoon3/fests/{id}             takes it off the schedule
//! ```

use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use crate::splatoon3::{events, fests, store};
use serde_json::{Value, json};

/// The internal API; every route needs `X-Internal-Key: <key>`.
pub fn router(key: String) -> Router {
    Router::new()
        .route("/internal/mkw", get(list))
        .route("/internal/mkw/scores/{category}/{user}", delete(remove_score))
        .route("/internal/mkw/ghosts/{*path}", delete(remove_ghost))
        .route("/internal/splatoon3/posts", get(posts))
        .route("/internal/splatoon3/posts/delete", post(remove_post))
        .route("/internal/splatoon3/attachment", post(attachment))
        .route("/internal/splatoon3/orders/{user}", get(orders).post(order).delete(drop_orders))
        .route("/internal/splatoon3/fests", get(splatfests).post(add_splatfest))
        .route("/internal/splatoon3/fests/{id}", delete(remove_splatfest))
        .layer(middleware::from_fn_with_state(key, guard))
}

async fn guard(State(key): State<String>, req: Request, next: Next) -> Response {
    let given = req.headers().get("x-internal-key").and_then(|v| v.to_str().ok()).unwrap_or_default();
    if !same(&key, given) {
        return not_found("not found");
    }
    next.run(req).await
}

/// Constant-time string comparison (the key).
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

fn not_found(error: &str) -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": error }))).into_response()
}

async fn list() -> Json<Value> {
    Json(json!({ "leaderboards": crate::leaderboard::admin_list(), "ghosts": crate::ugc::admin_ghosts() }))
}

async fn remove_score(Path((category, user)): Path<(String, String)>) -> Response {
    let Some(ghost) = crate::leaderboard::admin_remove(&category, &user) else { return not_found("no such score") };
    let ghost_deleted = crate::ugc::admin_delete(&ghost, Some(&user));
    tracing::info!("npln admin: removed {user}'s score in {category} (ghost {ghost:?} deleted: {ghost_deleted})");
    Json(json!({ "ok": true, "ghost_deleted": ghost_deleted })).into_response()
}

async fn remove_ghost(Path(path): Path<String>) -> Response {
    if !crate::ugc::admin_delete(&path, None) {
        return not_found("no such ghost");
    }
    tracing::info!("npln admin: deleted ghost {path}");
    Json(json!({ "ok": true })).into_response()
}

async fn posts() -> Json<Value> {
    Json(json!({ "posts": store::admin_posts() }))
}

/// A post's path is the game's to choose, so it comes in the body and not in the address.
async fn remove_post(Json(r): Json<Value>) -> Response {
    let path = r["path"].as_str().unwrap_or_default();
    match store::take_down(path) {
        None => not_found("no such post"),
        Some(Err(_)) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "the post could not be deleted" }))).into_response(),
        Some(Ok(())) => {
            tracing::info!("npln admin: deleted Splatoon 3 post {path:?}");
            Json(json!({ "ok": true })).into_response()
        }
    }
}

async fn orders(Path(user): Path<String>) -> Json<Value> {
    Json(json!({ "orders": store::orders(&user) }))
}

async fn order(Path(user): Path<String>, Json(o): Json<Value>) -> Response {
    match store::order(&user, &o) {
        Ok(()) => orders(Path(user)).await.into_response(),
        Err(why) => (StatusCode::BAD_REQUEST, Json(json!({ "error": why }))).into_response(),
    }
}

async fn drop_orders(Path(user): Path<String>) -> Response {
    // no file is made for a player who has none
    if store::orders(&user).as_array().is_some_and(|o| !o.is_empty()) && store::drop_orders(&user).is_err() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "the orders could not be deleted" }))).into_response();
    }
    orders(Path(user)).await.into_response()
}

async fn splatfests() -> Json<Value> {
    Json(fests::admin_list())
}

async fn add_splatfest(Json(fest): Json<Value>) -> Response {
    match fests::admin_add(fest) {
        Ok(id) => Json(json!({ "id": id })).into_response(),
        Err(why) => (StatusCode::BAD_REQUEST, Json(json!({ "error": why }))).into_response(),
    }
}

async fn remove_splatfest(Path(id): Path<String>) -> Response {
    match events::remove_splatfest(&id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(why) => not_found(why),
    }
}

async fn attachment(Json(r): Json<Value>) -> Response {
    store::admin_attachment(r["name"].as_str().unwrap_or_default()).map_or_else(|| not_found("no such attachment"), IntoResponse::into_response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::Out;
    use axum::body::Body;
    use tower::ServiceExt;

    /// A time for `uid` naming its ghost, as the game registers it.
    fn register(uid: &str, ms: u64, ghost: &str) {
        let path = Out::new().str(1, "ugc_path").msg(2, &Out::new().str(7, ghost));
        let score = Out::new()
            .str(1, "tenants/current/categories/TimeAttack_0a10e612/seasons/current/scoreHolders/current")
            .varint(3, ms)
            .msg(5, &Out::new().msg(1, &path));
        crate::leaderboard::register_score(&Out::new().msg(1, &score).0, uid).expect("a score");
    }

    /// A document, as the game writes it (CommitDocuments write 1).
    fn write(name: &str) {
        let set = Out::new().msg(1, &Out::new().str(1, &format!("tenants/current/documents/{name}")));
        let owner = name.split('/').nth(1).unwrap();
        crate::ugc::commit_documents(&Out::new().msg(2, &Out::new().msg(1, &set)).0, crate::MARIO_KART_WORLD, owner).expect("its own document");
    }

    async fn call(method: &str, uri: &str, key: Option<&str>) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(k) = key {
            req = req.header("x-internal-key", k);
        }
        let res = router("secret".into()).oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn lists_and_removes_a_score_with_its_ghost() {
        let _lock = crate::ugc::test_lock();
        crate::leaderboard::reset();
        crate::ugc::reset();
        register("u-a", 90_000, "users/u-a/publicItems/gs_1");
        write("users/u-a/publicItems/gs_1");

        assert_eq!(call("GET", "/internal/mkw", None).await.0, StatusCode::NOT_FOUND, "no key");
        assert_eq!(call("GET", "/internal/mkw", Some("wrong")).await.0, StatusCode::NOT_FOUND, "wrong key");
        let (s, all) = call("GET", "/internal/mkw", Some("secret")).await;
        assert_eq!(s, StatusCode::OK);
        let score = &all["leaderboards"][0]["scores"][0];
        assert_eq!((score["user"].as_str(), score["value"].as_i64()), (Some("u-a"), Some(90_000)));
        assert_eq!(score["fields"]["ugc_path"], "users/u-a/publicItems/gs_1");
        assert_eq!(all["ghosts"][0]["path"], "users/u-a/publicItems/gs_1");

        let cat = all["leaderboards"][0]["category"].as_str().unwrap().to_owned();
        let (s, r) = call("DELETE", &format!("/internal/mkw/scores/{cat}/u-a"), Some("secret")).await;
        assert_eq!((s, r["ghost_deleted"].as_bool()), (StatusCode::OK, Some(true)));
        let (_, all) = call("GET", "/internal/mkw", Some("secret")).await;
        assert_eq!(all, json!({ "leaderboards": [], "ghosts": [] }));
        assert_eq!(call("DELETE", &format!("/internal/mkw/scores/{cat}/u-a"), Some("secret")).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn deletes_only_ghosts() {
        let _lock = crate::ugc::test_lock();
        crate::ugc::reset();
        write("users/u-b/publicItems/gs_2");
        write("users/u-b/profile");
        let (s, _) = call("DELETE", "/internal/mkw/ghosts/users/u-b/profile", Some("secret")).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "not a ghost");
        let (s, _) = call("DELETE", "/internal/mkw/ghosts/users/u-b/publicItems/gs_2", Some("secret")).await;
        assert_eq!(s, StatusCode::OK);
        let (_, all) = call("GET", "/internal/mkw", Some("secret")).await;
        assert!(all["ghosts"].as_array().unwrap().iter().all(|g| g["path"] != "users/u-b/publicItems/gs_2"));
        let profile = Out::new().str(1, "users/u-b/profile").0;
        assert!(crate::ugc::get_document(&profile, crate::MARIO_KART_WORLD, "u-b").is_some(), "the profile stays");
    }
}
