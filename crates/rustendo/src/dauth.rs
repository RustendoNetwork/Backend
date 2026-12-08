//! Device and application authentication (dauth / aauth hosts). Rustendo self-signs: any
//! device or title that asks gets a token, because without console keys the request MACs and
//! client certificates cannot be checked. Accounts are what gets protected (see account.rs).

use crate::{
    http::{ApiResult, err, serve},
    keys::{Claims, Keys},
    util::{env, random_bytes, random_token},
};
use axum::{Form, Json, Router, extract::State, http::StatusCode, routing::post};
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

/// Oldest version each title may sign in with (title id lowercase, internal `vNNNNNN` number).
/// Titles not listed are not checked.
const MIN_VERSIONS: &[(&str, u32)] = &[
    ("01006f8002326000", 2228224), // Animal Crossing: New Horizons 3.0.3
    ("0400c3f00006e000", 983040),  // Mario Kart World 1.9.0 - 983040, 1.8.0 - 917504
];

/// `Some((got, min))` when the title is listed and the version is below its minimum.
fn outdated(application_id: &str, application_version: &str) -> Option<(u32, u32)> {
    let id = application_id.to_ascii_lowercase();
    let &(_, min) = MIN_VERSIONS.iter().find(|(t, _)| *t == id)?;
    // shortcut: assumes the console sends 8 hex digits (0x00220000 = 3.0.3); unconfirmed by a capture.
    // An unparsable version is let through so a wrong guess cannot lock every player out.
    let got = (application_version.len() == 8).then(|| u32::from_str_radix(application_version, 16).ok()).flatten();
    let Some(got) = got else {
        tracing::warn!(application_id, application_version, "version gate: unparsable version, allowed");
        return None;
    };
    (got < min).then_some((got, min))
}

async fn application_auth_token(State(keys): State<Arc<Keys>>, Form(f): Fields) -> ApiResult<Json<Value>> {
    let (id, ver) = (field(&f, "application_id"), field(&f, "application_version"));
    if let Some((got, min)) = outdated(id, ver) {
        tracing::info!(application_id = id, got, min, "version gate: rejected outdated title");
        return Err(err(StatusCode::FORBIDDEN, format!("game update required: v{got} is older than the minimum v{min}")));
    }
    let claims = Claims::new("application_auth_token", "application", id, DAY, None);
    Ok(Json(json!({ "application_auth_token": keys.sign(&claims, None)?, "expires_in": DAY })))
}

#[cfg(test)]
mod tests {
    use super::outdated;

    #[test]
    fn version_gate() {
        assert_eq!(outdated("01006F8002326000", "00210000"), Some((0x210000, 2228224))); // 3.0.2-ish, too old
        assert_eq!(outdated("01006f8002326000", "00220000"), None); // 3.0.3 exactly
        assert_eq!(outdated("01006f8002326000", "00230000"), None);
        assert_eq!(outdated("0400C3F00006E000", "000e0000"), Some((0xe0000, 983040))); // MKW 1.8.0, too old
        assert_eq!(outdated("0400c3f00006e000", "000f0000"), None); // MKW 1.9.0
        assert_eq!(outdated("01006f8002326000", "2228224"), None); // unparsable: fail open
        assert_eq!(outdated("0100000000010000", "00000000"), None); // unlisted title
    }
}
