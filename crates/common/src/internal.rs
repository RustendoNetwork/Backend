//! Requests to another Rustendo service's `/internal/*` API (behind `X-Internal-Key`), over plain
//! HTTP/1.1 on the internal network.

use anyhow::{Context, bail};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

/// One internal API request; the response body on 2xx.
pub async fn request(host: &str, key: &str, method: &str, path: &str, body: &str) -> anyhow::Result<String> {
    Ok(String::from_utf8_lossy(&request_bytes(host, key, method, path, body).await?).into_owned())
}

/// `request`, with the body as bytes (pictures).
pub async fn request_bytes(host: &str, key: &str, method: &str, path: &str, body: &str) -> anyhow::Result<Vec<u8>> {
    let (status, bytes) = request_raw(host, key, method, path, body).await?;
    if !(200..300).contains(&status) {
        bail!("account service answered \"{status}\"");
    }
    Ok(bytes)
}

/// One internal API request: its status and body, whatever the status.
pub async fn request_raw(host: &str, key: &str, method: &str, path: &str, body: &str) -> anyhow::Result<(u16, Vec<u8>)> {
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nX-Internal-Key: {key}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), async {
        let mut s = TcpStream::connect(host).await?;
        s.write_all(request.as_bytes()).await?;
        s.read_to_end(&mut response).await
    })
    .await
    .context("account service timed out")??;
    let end = response.windows(4).position(|w| w == b"\r\n\r\n");
    let head = String::from_utf8_lossy(&response[..end.unwrap_or(response.len())]);
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).context("no HTTP status")?;
    Ok((status, end.map(|i| response[i + 4..].to_vec()).unwrap_or_default()))
}
