//! `/internal/*` (`X-Internal-Key`) for the account service's admin tools, on a plain-HTTP listener of its own
//! (`NPLN_INTERNAL_LISTEN`; the gRPC one is TLS only): Mario Kart World's time-trial leaderboards and ghosts, listed
//! and taken down (cheated times). 404 without the key, like the other services' `/internal`.
//!
//! ```text
//! GET    /internal/mkw                              {leaderboards: [{category, scores}], ghosts: [...]}
//! DELETE /internal/mkw/scores/{category}/{user}     the score and the ghost its ugc_path names
//! DELETE /internal/mkw/ghosts/{path}                one ghost document and its bytes (users/<u>/publicItems/…)
//! ```

use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get},
};
use serde_json::{Value, json};

/// The internal API; every route needs `X-Internal-Key: <key>`.
pub fn router(key: String) -> Router {
    Router::new()
        .route("/internal/mkw", get(list))
        .route("/internal/mkw/scores/{category}/{user}", delete(remove_score))
        .route("/internal/mkw/ghosts/{*path}", delete(remove_ghost))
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
    let ghost_deleted = !ghost.is_empty() && crate::ugc::admin_delete(&ghost);
    tracing::info!("npln admin: removed {user}'s score in {category} (ghost {ghost:?} deleted: {ghost_deleted})");
    Json(json!({ "ok": true, "ghost_deleted": ghost_deleted })).into_response()
}

async fn remove_ghost(Path(path): Path<String>) -> Response {
    if !path.contains("/publicItems/") || !crate::ugc::admin_delete(&path) {
        return not_found("no such ghost");
    }
    tracing::info!("npln admin: deleted ghost {path}");
    Json(json!({ "ok": true })).into_response()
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
        crate::ugc::commit_documents(&Out::new().msg(2, &Out::new().msg(1, &set)).0, "u-test");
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
        assert!(crate::ugc::admin_delete("users/u-b/profile"), "the profile stays");
    }
}
