//! TLS SNI passthrough router. Reads the first TLS record, takes the server name from the
//! ClientHello, and pipes the still-encrypted stream to the matching backend. Lets several
//! services (NEX auth servers, dauth, BaaS, cloud saves) share one public :443.

use crate::{
    net::{ConnLimits, parse_nets},
    util::{env, env_opt},
};
use anyhow::{Context, bail};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
    time::timeout,
};

/// Default table for `rustendo all`: hostnames the console asks for, mapped to local services.
const DEFAULT_ROUTES: &str = "dauth-lp1.ndas.srv.nintendo.net=127.0.0.1:8001,\
aauth-lp1.ndas.srv.nintendo.net=127.0.0.1:8001,\
aauth.hac.lp1.ndas.srv.nintendo.net=127.0.0.1:8001,\
acert-lp1.ndas.srv.nintendo.net=127.0.0.1:8001,\
dcert-lp1.ndas.srv.nintendo.net=127.0.0.1:8001,\
*.baas.nintendo.com=127.0.0.1:8002,\
accounts.nintendo.com=127.0.0.1:8002,\
api.accounts.nintendo.com=127.0.0.1:8002,\
g2b309e01-lp1.s.n.srv.nintendo.net=127.0.0.1:60010,\
g23380901-lp1.s.n.srv.nintendo.net=127.0.0.1:60020,\
*.s.n.srv.nintendo.net=127.0.0.1:60000,\
api.hac.lp1.acbaa.srv.nintendo.net=127.0.0.1:8004,\
api-lp1.znc.srv.nintendo.net=127.0.0.1:8001,\
web.sd.lp1.acbaa.srv.nintendo.net=127.0.0.1:8004,*.npln.srv.nintendo.net=127.0.0.1:8006,\
gamesync.npln.nintendo.net=127.0.0.1:8006,\
*.vermillion.srv.nintendo.net=127.0.0.1:8002,\
api.hac.lp1.ctest.srv.nintendo.net=127.0.0.1:8002,\
*.penne.srv.nintendo.net=127.0.0.1:8002,\
*.pegasus.srv.nintendo.net=127.0.0.1:8002,\
*.dragons.nintendo.net=127.0.0.1:8002,\
*.eshop.nintendo.net=127.0.0.1:8002,\
api-lp1.frs.srv.nintendo.net=127.0.0.1:8002,\
*.five.nintendo.net=127.0.0.1:8002,\
capi.lp1.op2.nintendo.net=127.0.0.1:8002,\
bvc-hac-lp1.cdn.nintendo.net=127.0.0.1:8002,\
bcat-list-lp1.cdn.nintendo.net=127.0.0.1:8002,\
bcat-topics-lp1.cdn.nintendo.net=127.0.0.1:8002,\
bcat-data-lp1.cdn.nintendo.net=127.0.0.1:8002";

const MAX_CONNECTIONS: usize = 8192;
const MAX_CONNECTIONS_PER_CLIENT: usize = 64;

pub async fn run() -> anyhow::Result<()> {
    let listen = env("SNI_LISTEN", "[::]:443");
    let routes = Arc::new(parse_routes(&env("SNI_ROUTES", DEFAULT_ROUTES)));
    let fallback: Arc<Option<String>> = Arc::new(env_opt("SNI_DEFAULT_BACKEND"));
    let exempt = parse_nets("SNI_EXEMPT_IPS", &env("SNI_EXEMPT_IPS", ""))?;
    let limits = ConnLimits::new("sni-router", MAX_CONNECTIONS, MAX_CONNECTIONS_PER_CLIENT, exempt);
    let listener = crate::util::bind_tcp(&listen)?;
    tracing::info!("sni-router listening on {listen}, {} routes, cap {MAX_CONNECTIONS} ({MAX_CONNECTIONS_PER_CLIENT} per client)", routes.len());
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(c) => c,
            // Out of file handles and the like: back off and keep serving, rather than exit.
            Err(e) => {
                tracing::warn!("sni-router accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = limits.try_acquire(peer.ip()) else { continue };
        let (routes, fallback) = (routes.clone(), fallback.clone());
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle(sock, &routes, fallback.as_deref()).await {
                tracing::debug!("sni-router {peer}: {e:#}");
            }
        });
    }
}

async fn handle(mut client: TcpStream, routes: &[(String, String)], fallback: Option<&str>) -> anyhow::Result<()> {
    // shortcut: assumes the ClientHello fits in the first TLS record, true for every client seen
    // so far; buffer further records if a client ever splits it.
    let mut buf = vec![0u8; 5];
    timeout(Duration::from_secs(10), client.read_exact(&mut buf)).await??;
    if buf[0] != 0x16 {
        bail!("not a TLS handshake");
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    buf.resize(5 + len, 0);
    timeout(Duration::from_secs(10), client.read_exact(&mut buf[5..])).await??;
    let host = parse_sni(&buf[5..]).context("no SNI in ClientHello")?;
    let Some(backend) = lookup(routes, &host).or(fallback) else {
        tracing::info!(target: "sni", %host, "no route, dropping");
        bail!("no route for {host}");
    };
    tracing::info!(target: "sni", %host, %backend, "routed");
    let mut upstream = timeout(Duration::from_secs(10), TcpStream::connect(backend)).await.with_context(|| format!("connecting to {backend} timed out"))??;
    upstream.write_all(&buf).await?;
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// `host=backend` pairs, comma separated. A host of `*.example.com` matches any subdomain.
fn parse_routes(s: &str) -> Vec<(String, String)> {
    s.split(',')
        .filter_map(|r| r.split_once('='))
        .map(|(h, b)| (h.trim().to_ascii_lowercase(), b.trim().to_string()))
        .collect()
}

fn lookup<'a>(routes: &'a [(String, String)], host: &str) -> Option<&'a str> {
    routes
        .iter()
        .find(|(h, _)| h == host || h.strip_prefix('*').is_some_and(|suffix| host.ends_with(suffix)))
        .map(|(_, b)| b.as_str())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
}

/// Server name from a ClientHello handshake message (the TLS record body).
fn parse_sni(handshake: &[u8]) -> Option<String> {
    let mut r = Reader(handshake);
    if r.u8()? != 1 {
        return None; // not a ClientHello
    }
    r.take(3 + 2 + 32)?; // length, legacy version, random
    let n = r.u8()? as usize;
    r.take(n)?; // session id
    let n = r.u16()? as usize;
    r.take(n)?; // cipher suites
    let n = r.u8()? as usize;
    r.take(n)?; // compression methods
    let n = r.u16()? as usize;
    let mut ext = Reader(r.take(n)?);
    while let Some(kind) = ext.u16() {
        let n = ext.u16()? as usize;
        let data = ext.take(n)?;
        if kind == 0 {
            let mut d = Reader(data);
            d.u16()?; // server name list length
            if d.u8()? != 0 {
                return None; // only host_name is defined
            }
            let n = d.u16()? as usize;
            return Some(String::from_utf8(d.take(n)?.to_vec()).ok()?.to_ascii_lowercase());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_client_hello() {
        let hello = client_hello("Dauth-LP1.ndas.srv.nintendo.net");
        assert_eq!(parse_sni(&hello[5..]).as_deref(), Some("dauth-lp1.ndas.srv.nintendo.net"));
        assert_eq!(parse_sni(&hello[5..40]), None);
    }

    fn client_hello(name: &str) -> Vec<u8> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name.to_string().try_into().unwrap()).unwrap();
        let mut hello = Vec::new();
        conn.write_tls(&mut hello).unwrap();
        hello
    }

    #[tokio::test]
    async fn closes_connections_it_cannot_route() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let routes = parse_routes(DEFAULT_ROUTES);
                    let _ = handle(sock, &routes, None).await;
                });
            }
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&client_hello("unknown.example")).await.unwrap();
        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_secs(2), c.read(&mut buf)).await.expect("router kept the connection open");
        assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
    }

    #[test]
    fn routes_match_exact_and_wildcard() {
        let r = parse_routes(DEFAULT_ROUTES);
        assert_eq!(lookup(&r, "aauth-lp1.ndas.srv.nintendo.net"), Some("127.0.0.1:8001"));
        assert_eq!(lookup(&r, "e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com"), Some("127.0.0.1:8002"));
        assert_eq!(lookup(&r, "baas.nintendo.com.evil.net"), None);
        assert_eq!(lookup(&r, "other.example"), None);
        // One nex-auth per title: MK8 Deluxe's server comes before the catch-all (ACNH's).
        assert_eq!(lookup(&r, "g2b309e01-lp1.s.n.srv.nintendo.net"), Some("127.0.0.1:60010"));
        assert_eq!(lookup(&r, "g23380901-lp1.s.n.srv.nintendo.net"), Some("127.0.0.1:60020"));
        assert_eq!(lookup(&r, "g2ee2e300-lp1.s.n.srv.nintendo.net"), Some("127.0.0.1:60000"));
        // The system friends module: account logs its requests (nalink::log_unknown) until it serves them.
        assert_eq!(lookup(&r, "api-lp1.frs.srv.nintendo.net"), Some("127.0.0.1:8002"));
        assert_eq!(lookup(&r, "api.hac.lp1.ctest.srv.nintendo.net"), Some("127.0.0.1:8002"));
        // Online-play invitations (POST /v2/invitation_groups, the inbox and its unread count).
        assert_eq!(lookup(&r, "app.lp1.five.nintendo.net"), Some("127.0.0.1:8002"));
        // NSO membership check: account logs it (nalink::log_unknown) until its reply format is known.
        assert_eq!(lookup(&r, "capi.lp1.op2.nintendo.net"), Some("127.0.0.1:8002"));
        assert_eq!(lookup(&r, "aauth.lp1.op2.nintendo.net"), None);
        // Without a route nginx answers 502, which the console shows as 2122-2502.
        assert_eq!(lookup(&r, "bcat-list-lp1.cdn.nintendo.net"), Some("127.0.0.1:8002"));
    }
}
