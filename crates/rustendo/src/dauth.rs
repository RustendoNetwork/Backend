//! Device and application authentication (dauth / aauth hosts). Rustendo self-signs: any
//! device or title that asks gets a token, because without console keys the request MACs and
//! client certificates cannot be checked. Accounts are what gets protected (see account.rs).

use crate::{
    http::{ApiResult, serve},
    keys::{Claims, Keys},
    util::{env, random_bytes, random_token},
};
use axum::{Form, Json, Router, extract::State, routing::post};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

const DAY: u64 = 86400;

pub async fn run() -> anyhow::Result<()> {
    let keys = Arc::new(Keys::load()?);
    // `{ver}` accepts every API revision (v3..v8 seen across firmware versions).
    let app = Router::new()
        .route("/{ver}/challenge", post(challenge))
        .route("/{ver}/device_auth_token", post(device_auth_token))
        .route("/{ver}/edge_token", post(edge_token))
        .route("/{ver}/application_auth_token", post(application_auth_token))
        .with_state(keys);
    serve("dauth", app, env("DAUTH_LISTEN", "[::]:8001"), "DAUTH").await
}

type Fields = Form<HashMap<String, String>>;

async fn challenge() -> Json<Value> {
    Json(json!({ "challenge": random_token(32), "data": STANDARD.encode(random_bytes(16)) }))
}

fn field<'a>(f: &'a HashMap<String, String>, name: &str) -> &'a str {
    f.get(name).map(String::as_str).unwrap_or("")
}

async fn device_auth_token(State(keys): State<Arc<Keys>>, Form(f): Fields) -> ApiResult<Json<Value>> {
    let claims = Claims::new("device_auth_token", "device", field(&f, "client_id"), DAY, None);
    Ok(Json(json!({ "device_auth_token": keys.sign(&claims, None)?, "expires_in": DAY })))
}

async fn edge_token(State(keys): State<Arc<Keys>>, Form(f): Fields) -> ApiResult<Json<Value>> {
    let claims = Claims::new("edge_token", "device", field(&f, "client_id"), DAY, None);
    Ok(Json(json!({ "dtoken": keys.sign(&claims, None)?, "expires_in": DAY })))
}

async fn application_auth_token(State(keys): State<Arc<Keys>>, Form(f): Fields) -> ApiResult<Json<Value>> {
    let claims = Claims::new("application_auth_token", "application", field(&f, "application_id"), DAY, None);
    Ok(Json(json!({ "application_auth_token": keys.sign(&claims, None)?, "expires_in": DAY })))
}
