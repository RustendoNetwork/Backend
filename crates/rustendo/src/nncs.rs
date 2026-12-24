//! NAT check responder. Peer-to-peer titles probe it to learn their public address and NAT
//! behaviour before hole punching. The game probes `nncs1` and `nncs2` on UDP 10025, which must
//! be two different IP addresses: bind one address each, e.g. `NNCS_LISTEN=1.2.3.4:10025,1.2.3.5:10025`
//! (a wildcard address cannot report its own IP, which the reply carries).
//!
//! The reply only has room for IPv4. An IPv6 peer (an IPv6-only server, e.g. behind CGNAT, which
//! ACNHRecomp reaches through a placeholder IPv4) gets `0.0.0.0` as its address, and so does the
//! server's own field when it listens on IPv6 or a wildcard.
//! shortcut: such a peer has no usable public IPv4 for Pia; visits over IPv6 need a relay.
//!
//! Format, from an ACNH capture: request `00 00 00 TT` + 12 zero bytes; reply `00 00 00 TT | 00 00 |
//! client port | client IPv4 | this server's IPv4` (big endian, 16 bytes).
//!
//! shortcut: test `0x66` (102) should be answered from another port, to show whether the player's NAT
//! lets strangers in; the ACNH capture has no answer to it. It is answered from the same port here, as
//! SmashNet does, because Super Smash Bros. Ultimate may refuse Quickplay ("unstable network
//! connection") without one. Every title then takes the player's NAT for an open one: go back to
//! another port if ACNH or Mario Kart 8 Deluxe players stop reaching each other.

use crate::util::{env, env_opt};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};

type Report = Option<mpsc::UnboundedSender<(Ipv4Addr, u16)>>;

pub async fn run() -> anyhow::Result<()> {
    let report = reporter();
    let mut tasks = JoinSet::new();
    for addr in env("NNCS_LISTEN", "0.0.0.0:10025").split(',') {
        let sock = crate::util::bind_udp(addr)?;
        tracing::info!("nncs listening on udp://{}", sock.local_addr()?);
        tasks.spawn(serve(sock, report.clone()));
    }
    while let Some(r) = tasks.join_next().await {
        r??;
    }
    Ok(())
}

/// Tells each nex-secure (`NEX_SECURE_INTERNAL_URL`, comma-separated, one per title, with
/// `RUSTENDO_INTERNAL_KEY`) which UDP endpoint each address probes from: over WebSocket the game
/// server only knows players' TCP ports, and joiners need the UDP one. An endpoint is sent when it
/// changes, and again each minute while it is seen.
fn reporter() -> Report {
    let (Some(url), Some(key)) = (env_opt("NEX_SECURE_INTERNAL_URL"), env_opt("RUSTENDO_INTERNAL_KEY")) else {
        tracing::info!("nncs: NEX_SECURE_INTERNAL_URL or RUSTENDO_INTERNAL_KEY not set, so joiners get players' TCP ports");
        return None;
    };
    let Some(hosts) = url
        .split(',')
        .map(|u| u.trim().strip_prefix("http://").map(|h| h.trim_end_matches('/').to_string()))
        .collect::<Option<Vec<_>>>()
    else {
        tracing::warn!("nncs: each NEX_SECURE_INTERNAL_URL must start with http://; not reporting");
        return None;
    };
    let (tx, mut rx) = mpsc::unbounded_channel::<(Ipv4Addr, u16)>();
    tokio::spawn(async move {
        let mut sent: HashMap<Ipv4Addr, (u16, Instant)> = HashMap::new();
        while let Some((ip, port)) = rx.recv().await {
            if sent.get(&ip).is_some_and(|&(p, at)| p == port && at.elapsed() < Duration::from_secs(60)) {
                continue;
            }
            sent.insert(ip, (port, Instant::now()));
            let body = serde_json::json!({ "ip": ip, "port": port }).to_string();
            for host in &hosts {
                if let Err(e) = rustendo_common::internal::request(host, &key, "POST", "/internal/udp-seen", &body).await {
                    tracing::warn!("nncs: telling nex-secure at {host} about {ip}:{port} failed: {e:#}");
                }
            }
        }
    });
    Some(tx)
}

async fn serve(sock: UdpSocket, report: Report) -> anyhow::Result<()> {
    let local = sock.local_addr()?;
    let me = local.ip();
    let mut buf = [0u8; 1500];
    let mut seen = 0u32;
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        // The first probes per socket show which tests a title sends where (each title runs its own mix).
        seen += 1;
        if seen <= 12 {
            tracing::info!("nncs {local} <- {peer}: {n} bytes, test {:#04x}", buf.get(3).copied().unwrap_or(0));
        }
        if let Some(out) = reply(&buf[..n], peer, me) {
            if let Err(e) = sock.send_to(&out, peer).await {
                tracing::debug!("nncs reply to {peer}: {e}");
            }
            if let (Some(tx), IpAddr::V4(ip)) = (&report, peer.ip().to_canonical()) {
                let _ = tx.send((ip, peer.port()));
            }
        }
    }
}

fn reply(request: &[u8], peer: SocketAddr, me: IpAddr) -> Option<Vec<u8>> {
    let v4 = |ip: IpAddr| match ip.to_canonical() {
        IpAddr::V4(v) => v,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    let (peer_ip, me) = (v4(peer.ip()), v4(me));
    if request.len() != 16 || request[..3] != [0, 0, 0] {
        return None;
    }
    let mut out = request[..4].to_vec();
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&peer.port().to_be_bytes());
    out.extend_from_slice(&peer_ip.octets());
    out.extend_from_slice(&me.octets());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_matches_captured_layout() {
        let mut req = [0u8; 16];
        req[3] = 0x65;
        let peer: SocketAddr = "198.51.100.7:52625".parse().unwrap();
        let mut out = reply(&req, peer, "203.0.113.9".parse().unwrap()).unwrap();
        // The live service's answer layout from the capture (documentation addresses here).
        assert_eq!(out, [0, 0, 0, 0x65, 0, 0, 0xcd, 0x91, 0xc6, 0x33, 0x64, 0x07, 0xcb, 0x00, 0x71, 0x09]);
        req[3] = 0x66;
        out[3] = 0x66;
        assert_eq!(reply(&req, peer, "203.0.113.9".parse().unwrap()).unwrap(), out, "answered like the others");
        assert!(reply(&[1, 2, 3], peer, "203.0.113.9".parse().unwrap()).is_none());

        // Dual-stack: an IPv4 peer comes as ::ffff:a.b.c.d; an IPv6 one has no IPv4 to report.
        req[3] = 0x65;
        let mapped = reply(&req, "[::ffff:198.51.100.7]:52625".parse().unwrap(), "::".parse().unwrap()).unwrap();
        assert_eq!(&mapped[6..], [0xcd, 0x91, 0xc6, 0x33, 0x64, 0x07, 0, 0, 0, 0]);
        let v6 = reply(&req, "[2001:db8::1]:52625".parse().unwrap(), "203.0.113.9".parse().unwrap()).unwrap();
        assert_eq!(&v6[6..], [0xcd, 0x91, 0, 0, 0, 0, 0xcb, 0x00, 0x71, 0x09]);
    }
}
