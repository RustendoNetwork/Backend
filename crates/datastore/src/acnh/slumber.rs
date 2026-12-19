//! Slumber Islands: ACNH's NEX DataStore objects. What ACNH adds to the shared transfers.

use crate::{
    Transfers, datastore,
    http::{ApiResult, err},
};
use axum::http::StatusCode;
use serde_json::Value;
use std::path::Path;

/// Refuses an upload when an admin restricted the object's owner from it (`acnh.slumber`).
/// nex-secure saved the object (and its owner) before handing out the upload URL.
pub(crate) async fn may_upload(t: &Transfers, dir: &Path, id: u64) -> ApiResult<()> {
    let (Some(pid), Some(key), Some(host)) = (datastore::owner_of(dir, id), &t.key, &t.account_host) else { return Ok(()) };
    let body = crate::internal::request(host, key, "GET", &format!("/internal/accounts/{pid}"), "").await.map_err(|e| {
        tracing::warn!("datastore-api: account {pid} status: {e:#}");
        err(StatusCode::SERVICE_UNAVAILABLE, "account service unavailable")
    })?;
    let status: Option<Value> = serde_json::from_str(&body).ok();
    if status.is_some_and(|s| s["restrictions"].as_array().is_some_and(|r| r.iter().any(|x| x == "acnh.slumber"))) {
        return Err(err(StatusCode::FORBIDDEN, "this account may not upload this"));
    }
    Ok(())
}
