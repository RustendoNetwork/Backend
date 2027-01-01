//! NEX auth server for one title, TicketGranting protocol. A game signs in with the `idToken`
//! from BaaS login and gets a ticket for that title's secure server.
//!
//! Transport (`NEX_TRANSPORT`): `websocket` (default; Switch titles: PRUDP Lite over TLS
//! WebSocket, needs `NEX_CERT_FILE`/`NEX_KEY_FILE`) or `udp` (PRUDP v1).
//! One process per title, since each title has its own access key and secure server.
//! `NEX_GAME=acnh` fills in Animal Crossing: New Horizons' access key and title id, `NEX_GAME=mk8dx`
//! Mario Kart 8 Deluxe's (4.0.1, NEX 4.0.0, game server `g2b309e01-lp1.s.n.srv.nintendo.net`), `NEX_GAME=ssbu`
//! Super Smash Bros. Ultimate's (13.0.5, game server `g23380901-lp1.s.n.srv.nintendo.net`).

use crate::{
    http::tls_acceptor,
    keys::Keys,
    util::{env, env_opt},
};
use anyhow::{Context, bail};
use rustendo_nex::{auth::AuthServer, websocket::Service};
use std::{sync::Arc, time::Duration};

/// What the auth server's SYN+ACK advertises as supported functions (ACNH capture).
const AUTH_SUPPORTED_FUNCTIONS: u32 = 5;

pub async fn run() -> anyhow::Result<()> {
    let access_key = required("NEX_ACCESS_KEY")?;
    let auth = auth_server(&Keys::load()?, secure_key()?.into_bytes(), required("NEX_SECURE_URL")?)?;
    let listen = env("NEX_AUTH_LISTEN", "[::]:60000");
    if websocket()? {
        let service = Service::new(
            access_key.as_bytes(),
            AUTH_SUPPORTED_FUNCTIONS,
            None,
            move |addr, pid, msg| log_call("nex-auth", addr, pid, msg, auth.handle(msg)),
            |_, _, _| {},
        );
        return serve_websocket("nex-auth", &listen, service).await;
    }
    payload_encryption_from_env()?;
    let socket = crate::util::bind_udp(&listen)?;
    tracing::info!("nex-auth listening on udp://{}", socket.local_addr()?);
    rustendo_nex::transport::serve(socket, access_key.as_bytes(), move |_, _, msg| auth.handle(msg)).await?;
    Ok(())
}

/// One line per NEX call (protocol/method and how it ended), then passes the reply through.
pub(crate) fn log_call(name: &str, addr: std::net::SocketAddr, pid: u64, msg: &[u8], reply: Option<Vec<u8>>) -> Option<Vec<u8>> {
    use rustendo_nex::rmc::{Request, Response};
    if let Ok(req) = Request::decode(msg) {
        let outcome = match reply.as_deref().map(Response::decode) {
            Some(Ok(Response::Success { .. })) => "OK".to_string(),
            Some(Ok(Response::Error { code, .. })) => format!("ERROR 0x{code:08X}"),
            _ => "no reply".to_string(),
        };
        tracing::info!("{name} {addr} pid {pid}: {}/{} -> {outcome}", req.protocol, req.method);
        // A refused call's parameters show what to build; never for ticket granting (it holds the id_token).
        // shortcut: the station URLs a visitor is given and how the host reports them, readable, until
        // a live island visit works (the logger masks the addresses).
        if matches!((req.protocol, req.method), (11, 1) | (11, 7) | (21, 41)) {
            let text = |b: &[u8]| b.iter().map(|&c| if (32..127).contains(&c) { c as char } else { '|' }).collect::<String>();
            tracing::info!("{name} {}/{} asked {} answered {}", req.protocol, req.method, text(&req.params), text(reply.as_deref().unwrap_or_default()));
        }
        // shortcut: Dodo searches (109/52) are logged too until a live search is confirmed to match.
        // shortcut: NAT traversal (3/x: probes, results, properties) too, until a live visit works.
        let dodo_search = matches!((req.protocol, req.method), (109, 52) | (109, 51) | (109, 38) | (3, _));
        // shortcut: Super Smash Bros. Ultimate's undocumented Utility and DataStore calls too (no other title
        // has these numbers), until Quickplay is confirmed to work.
        let smash = matches!((req.protocol, req.method), (110, 9..=11) | (115, 47..));
        if (outcome.starts_with("ERROR") || dodo_search || smash) && req.protocol != 10 /* TicketGranting */ {
            // Station URLs in here hold players' addresses, which the logger cannot see in hex: masked first,
            // so the dump can be a few bytes shorter than the size given.
            let hex: String = rustendo_common::privacy::mask_bytes(&req.params).iter().take(1024).map(|b| format!("{b:02x}")).collect();
            let answer = reply.as_ref().map_or(0, Vec::len);
            tracing::info!("{name} {}/{} params ({} bytes, answer {answer} bytes): {hex}", req.protocol, req.method, req.params.len());
        }
    }
    reply
}

pub(crate) fn websocket() -> anyhow::Result<bool> {
    match env("NEX_TRANSPORT", "websocket").as_str() {
        "websocket" => Ok(true),
        "udp" => Ok(false),
        other => bail!("NEX_TRANSPORT must be websocket or udp, not {other:?}"),
    }
}

/// Accepts TLS connections on `listen` and runs each as a NEX WebSocket client.
pub(crate) async fn serve_websocket(name: &str, listen: &str, service: Arc<Service>) -> anyhow::Result<()> {
    let (cert, key) = (env_opt("NEX_CERT_FILE"), env_opt("NEX_KEY_FILE"));
    let (Some(cert), Some(key)) = (cert, key) else {
        bail!("NEX_CERT_FILE and NEX_KEY_FILE must be set: games reach NEX over TLS WebSocket");
    };
    let acceptor = tls_acceptor(&cert, &key)?;
    let listener = crate::util::bind_tcp(listen)?;
    tracing::info!("{name} listening on wss://{} (PRUDP Lite)", listener.local_addr()?);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                // Out of file handles and the like: back off rather than spin on the error.
                tracing::warn!("{name} accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (acceptor, service, name) = (acceptor.clone(), service.clone(), name.to_string());
        tokio::spawn(async move {
            match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => {
                    if let Err(e) = service.serve(tls, peer).await {
                        tracing::debug!("{name} {peer}: {e}");
                    }
                }
                Ok(Err(e)) => tracing::debug!("{name} {peer}: TLS: {e}"),
                Err(_) => tracing::debug!("{name} {peer}: TLS handshake timed out"),
            }
        });
    }
}

/// Built-in values for `NEX_GAME`, used when the variable itself is not set.
fn preset(name: &str) -> Option<&'static str> {
    match (env("NEX_GAME", "").as_str(), name) {
        ("acnh", "NEX_ACCESS_KEY") => Some("v43a10em"),
        ("acnh", "NEX_TITLE_ID") => Some("01006F8002326000"),
        ("mk8dx", "NEX_ACCESS_KEY") => Some("09c1c475"),
        ("mk8dx", "NEX_TITLE_ID") => Some("0100152000022000"),
        ("ssbu", "NEX_ACCESS_KEY") => Some("9587602b"),
        ("ssbu", "NEX_TITLE_ID") => Some("01006A800016E000"),
        _ => None,
    }
}

/// `NEX_PAYLOAD_RC4=on|off` (default on): RC4 on reliable DATA payloads.
pub(crate) fn payload_encryption_from_env() -> anyhow::Result<()> {
    let on = match env("NEX_PAYLOAD_RC4", "on").as_str() {
        "on" => true,
        "off" => false,
        other => bail!("NEX_PAYLOAD_RC4 must be on or off, not {other:?}"),
    };
    rustendo_nex::transport::set_payload_encryption(on);
    Ok(())
}

pub(crate) fn required(name: &str) -> anyhow::Result<String> {
    env_opt(name)
        .or_else(|| preset(name).map(str::to_string))
        .with_context(|| format!("{name} must be set"))
}

/// An optional setting, with the `NEX_GAME` preset as fallback.
pub(crate) fn optional(name: &str) -> Option<String> {
    env_opt(name).or_else(|| preset(name).map(str::to_string))
}

/// `NEX_SECURE_KEY`, shared by the auth and secure servers. It protects every ticket, so a
/// short one could be guessed.
pub(crate) fn secure_key() -> anyhow::Result<String> {
    let key = required("NEX_SECURE_KEY")?;
    if key.len() < 16 {
        bail!("NEX_SECURE_KEY must be at least 16 characters");
    }
    Ok(key)
}

/// Verifies id_tokens with the same key the account service signs them with.
pub(crate) fn auth_server(keys: &Keys, secure_key: Vec<u8>, secure_url: String) -> anyhow::Result<AuthServer> {
    Ok(AuthServer {
        jwks: serde_json::from_value(keys.jwks.clone())?,
        secure_key,
        secure_pid: env("NEX_SECURE_PID", "2").parse().context("NEX_SECURE_PID")?,
        secure_url,
        server_name: env("NEX_SERVER_NAME", "rustendo"),
        ticket_ttl: env("NEX_TICKET_TTL", "3600").parse().context("NEX_TICKET_TTL")?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keys::Claims;
    use rustendo_nex::{
        auth::{PROTOCOL, code, method},
        rmc::{Request, Response},
        stream::{Reader, Writer},
        transport::{Client, serve},
    };

    const ACCESS_KEY: &[u8] = b"6f599f81";

    /// ValidateAndRequestTicketWithParam carrying `token` in an AuthenticationInfo holder.
    pub(crate) fn ticket_request(call_id: u32, token: &str) -> Vec<u8> {
        let mut info = Writer::new();
        info.structure(1, |_| {}).structure(1, |w| {
            w.string(token).u32(0).u8(0).u32(0);
        });
        let mut w = Writer::new();
        w.structure(1, |w| {
            w.u32(1).string("user");
            w.string("AuthenticationInfo").u32(info.0.len() as u32 + 4).buffer(&info.0);
            w.bool(false).u32(0).u32(0);
        });
        Request { protocol: PROTOCOL, call_id, method: method::VALIDATE_AND_REQUEST_TICKET_WITH_PARAM, params: w.0 }.encode()
    }

    #[tokio::test]
    async fn game_gets_ticket_with_baas_id_token() {
        let dir = std::env::temp_dir().join(format!("rustendo-nex-auth-{}", crate::util::random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = Keys::from_file(&dir.join("k.pem")).unwrap();
        let url = "prudps:/address=127.0.0.1;port=60001;CID=1;PID=2;sid=1;stream=10;type=2".to_string();
        let auth = auth_server(&keys, b"0123456789abcdef".to_vec(), url.clone()).unwrap();

        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move { serve(server, ACCESS_KEY, move |_, _, m| auth.handle(m)).await });
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(addr).await.unwrap();
        let mut client = Client::connect(sock, ACCESS_KEY, Vec::new()).await.unwrap();

        // The same kind of token BaaS login hands the console.
        let id_token = keys.sign(&Claims::new("id_token", "88a55a02da3ab07b", "app", 60, Some(1_000_001)), None).unwrap();
        let reply = Response::decode(&client.request(&ticket_request(1, &id_token)).await.unwrap()).unwrap();
        let Response::Success { body, .. } = reply else { panic!("{reply:?}") };
        let (pid, got_url) = Reader::new(&body)
            .structure(|r, _| {
                let pid = r.u64()?;
                r.buffer()?;
                Ok((pid, r.string()?))
            })
            .unwrap();
        assert_eq!((pid, got_url), (1_000_001, url));

        // A BaaS access token is not an id_token.
        let access = keys.sign(&Claims::new("baas_access", "x", "app", 60, Some(1_000_001)), None).unwrap();
        let reply = Response::decode(&client.request(&ticket_request(2, &access)).await.unwrap()).unwrap();
        assert_eq!(reply, Response::Error { protocol: PROTOCOL, call_id: 2, code: code::INVALID_TOKEN });
        client.close().await.unwrap();
    }
}
