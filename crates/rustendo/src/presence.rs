//! Reports who is playing what to the account service (`PUT /internal/presence/{pid}`), which
//! the website shows on friend lists. Updates go through one queue, so a quick
//! online-then-offline can never arrive in the wrong order.

use crate::util::{env, env_opt};
pub(crate) use rustendo_common::internal::request;
use anyhow::{Context, bail};
use tokio::sync::mpsc;

enum Update {
    Online(u64, bool),
    MiiName(u64, String),
    Met(Vec<u64>),
}

#[derive(Clone)]
pub struct Presence(mpsc::UnboundedSender<Update>);

impl Presence {
    /// Queues an update; never blocks the game server.
    pub fn set(&self, pid: u64, online: bool) {
        let _ = self.0.send(Update::Online(pid, online));
    }

    /// Queues a Mii name the player was seen with, for the admin tools.
    pub fn mii_name(&self, pid: u64, name: String) {
        let _ = self.0.send(Update::MiiName(pid, name));
    }

    /// Queues the players of one session, for "players you met".
    pub fn met(&self, pids: Vec<u64>) {
        let _ = self.0.send(Update::Met(pids));
    }
}

/// Starts the reporter, or returns `None` (with a warning) when presence is not configured.
/// `on_console_id(id, pid)` gets each player's console id (their baasUserID, the id ACNH knows
/// friends by) when they come online.
pub fn start(on_console_id: impl Fn(u64, u64) + Send + 'static) -> anyhow::Result<Option<Presence>> {
    let (Some(title), Some(key)) = (crate::nex_auth::optional("NEX_TITLE_ID"), env_opt("RUSTENDO_INTERNAL_KEY")) else {
        tracing::warn!("presence off: set NEX_TITLE_ID and RUSTENDO_INTERNAL_KEY to report players to the account service");
        return Ok(None);
    };
    if title.len() != 16 || !title.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("NEX_TITLE_ID must be 16 hex digits, e.g. 0100000000010000");
    }
    let url = env("NEX_ACCOUNT_URL", "http://127.0.0.1:8080");
    // shortcut: plain HTTP only; the internal API should stay on a private network anyway.
    let host = url.strip_prefix("http://").context("NEX_ACCOUNT_URL must start with http://")?.trim_end_matches('/').to_string();
    let (tx, mut rx) = mpsc::unbounded_channel::<Update>();
    tokio::spawn(async move {
        while let Some(update) = rx.recv().await {
            let (pid, online) = match update {
                Update::Online(pid, online) => (pid, online),
                Update::MiiName(pid, name) => {
                    let body = serde_json::json!({ "title_id": title, "name": name }).to_string();
                    if let Err(e) = request(&host, &key, "POST", &format!("/internal/accounts/{pid}/mii-names"), &body).await {
                        tracing::warn!("Mii name of {pid} not recorded: {e:#}");
                    }
                    continue;
                }
                Update::Met(pids) => {
                    let body = serde_json::json!({ "title_id": title, "players": pids }).to_string();
                    if let Err(e) = request(&host, &key, "POST", "/internal/met", &body).await {
                        tracing::warn!("players who met not recorded: {e:#}");
                    }
                    continue;
                }
            };
            if let Err(e) = put(&host, &key, pid, online, &title).await {
                tracing::warn!("presence update for {pid} failed: {e:#}");
            }
            if online {
                match console_id(&host, &key, pid).await {
                    Ok(id) => on_console_id(id, pid),
                    Err(e) => tracing::warn!("console id of {pid} unknown: {e:#}"),
                }
            }
        }
    });
    Ok(Some(Presence(tx)))
}

/// Online: `{title_id}`. Offline: `{title_id: null, left}`, so the account service only clears the
/// player if they are still in this game: one that already joined another game stays in that one.
async fn put(host: &str, key: &str, pid: u64, online: bool, title: &str) -> anyhow::Result<()> {
    let body = if online { serde_json::json!({ "title_id": title }) } else { serde_json::json!({ "title_id": null, "left": title }) }.to_string();
    request(host, key, "PUT", &format!("/internal/presence/{pid}"), &body).await.map(drop)
}

/// The account's baasUserID (16 hex digits) as a number.
async fn console_id(host: &str, key: &str, pid: u64) -> anyhow::Result<u64> {
    let body = request(host, key, "GET", &format!("/internal/accounts/{pid}"), "").await?;
    let v: serde_json::Value = serde_json::from_str(&body).context("account answer is not JSON")?;
    let hex = v["baas_id"].as_str().context("no baas_id")?;
    u64::from_str_radix(hex, 16).context("baas_id is not hex")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn sends_presence_put() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let mut got = Vec::new();
            for status in ["204 No Content", "404 Not Found"] {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap();
                got.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
            }
            got
        });
        put(&host, "k3y", 1_000_001, true, "0100000000010000").await.unwrap();
        assert!(put(&host, "k3y", 1_000_001, false, "0100000000010000").await.is_err(), "non-2xx must be an error");
        let got = server.await.unwrap();
        assert!(got[0].starts_with("PUT /internal/presence/1000001 HTTP/1.1\r\n"), "{}", got[0]);
        assert!(got[0].contains("X-Internal-Key: k3y\r\n"));
        assert!(got[0].ends_with(r#"{"title_id":"0100000000010000"}"#));
        assert!(got[1].ends_with(r#"{"left":"0100000000010000","title_id":null}"#), "{}", got[1]);
    }

    #[tokio::test]
    async fn sends_met_post() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let body = serde_json::json!({ "title_id": "0100152000022000", "players": [1_000_001u64, 1_000_002u64] }).to_string();
        request(&host, "k3y", "POST", "/internal/met", &body).await.unwrap();
        let got = server.await.unwrap();
        assert!(got.starts_with("POST /internal/met HTTP/1.1\r\n"), "{got}");
        assert!(got.contains("X-Internal-Key: k3y\r\n"), "{got}");
        assert!(got.ends_with(&body), "{got}");
    }
}
