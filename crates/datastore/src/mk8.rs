//! Mario Kart 8 Deluxe: its ghosts are NEX DataStore objects in `<data>/mk8dx`, moved through the
//! shared transfer routes (`/datastore/mk8dx/...`). The admin ghost view lives in the game's
//! nex-secure server, which owns the store in memory. These routes put it on datastore-api's
//! plain-HTTP listener (`ACNH_API_INTERNAL_URL`), the server the website's account service
//! already talks to, so no extra internal address is needed there.

use axum::{
    Router,
    extract::Path,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use rustendo_common::internal;
use serde_json::json;

pub(crate) fn routes() -> Router {
    Router::new()
        .route("/internal/mk8/ghosts", get(list))
        .route("/internal/mk8/ghosts/{id}", axum::routing::delete(delete))
}

/// The internal key and MK8 nex-secure's internal address (`MK8_NEX_SECURE_INTERNAL_URL`), or
/// the answer to give instead. A missing or wrong `X-Internal-Key` gets 404, like other
/// internal routes.
fn upstream(headers: &HeaderMap) -> Result<(String, String), Response> {
    let Some(key) = crate::util::env_opt("RUSTENDO_INTERNAL_KEY") else {
        return Err(msg(StatusCode::NOT_FOUND, "not found"));
    };
    let given = headers.get("x-internal-key").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !crate::util::ct_eq(&key, given) {
        return Err(msg(StatusCode::NOT_FOUND, "not found"));
    }
    let Some(host) = crate::util::env_opt("MK8_NEX_SECURE_INTERNAL_URL") else {
        return Err(msg(StatusCode::SERVICE_UNAVAILABLE, "MK8_NEX_SECURE_INTERNAL_URL is not set: MK8 nex-secure's internal address"));
    };
    let host = host.trim().trim_start_matches("http://").trim_end_matches('/').to_string();
    Ok((host, key))
}

fn msg(status: StatusCode, text: &str) -> Response {
    (status, axum::Json(json!({ "error": text }))).into_response()
}

/// Passes one admin call to MK8 nex-secure's internal API and returns its answer as it is.
async fn forward(headers: HeaderMap, method: &str, path: String) -> Response {
    let (host, key) = match upstream(&headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match internal::request_raw(&host, &key, method, &path, "").await {
        Ok((status, body)) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
        }
        Err(e) => {
            tracing::warn!("mk8 admin: {method} {path} at {host}: {e:#}");
            msg(StatusCode::BAD_GATEWAY, "MK8 nex-secure could not be reached")
        }
    }
}

/// `GET /internal/mk8/ghosts` (`X-Internal-Key`): every MK8 Deluxe ghost `{ghosts: [{id, owner,
/// size, created, updated, course, cc, time_ms}]}`, from `<data>/mk8dx`.
async fn list(headers: HeaderMap) -> Response {
    forward(headers, "GET", "/internal/mk8/ghosts".into()).await
}

/// `DELETE /internal/mk8/ghosts/{id}` (`X-Internal-Key`): deletes the ghost and its file; 404 when
/// there is no such ghost.
async fn delete(headers: HeaderMap, Path(id): Path<u64>) -> Response {
    forward(headers, "DELETE", format!("/internal/mk8/ghosts/{id}")).await
}
