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
//! client port | client IPv4 | this server's IPv4` (big endian, 16 bytes). Test `0x66` was not
//! answered by the live service either (it is likely "answer from another port").

use crate::util::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::{net::UdpSocket, task::JoinSet};

const NO_REPLY_TEST: u8 = 0x66;

pub async fn run() -> anyhow::Result<()> {
    let mut tasks = JoinSet::new();
    for addr in env("NNCS_LISTEN", "0.0.0.0:10025").split(',') {
        let sock = crate::util::bind_udp(addr)?;
        tracing::info!("nncs listening on udp://{}", sock.local_addr()?);
        tasks.spawn(serve(sock));
    }
    while let Some(r) = tasks.join_next().await {
        r??;
    }
    Ok(())
}

async fn serve(sock: UdpSocket) -> anyhow::Result<()> {
    let me = sock.local_addr()?.ip();
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        if let Some(out) = reply(&buf[..n], peer, me)
            && let Err(e) = sock.send_to(&out, peer).await
        {
            tracing::debug!("nncs reply to {peer}: {e}");
        }
    }
}

fn reply(request: &[u8], peer: SocketAddr, me: IpAddr) -> Option<Vec<u8>> {
    let v4 = |ip: IpAddr| match ip.to_canonical() {
        IpAddr::V4(v) => v,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    let (peer_ip, me) = (v4(peer.ip()), v4(me));
    if request.len() != 16 || request[..3] != [0, 0, 0] || request[3] == NO_REPLY_TEST {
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
        let out = reply(&req, peer, "203.0.113.9".parse().unwrap()).unwrap();
        // The live service's answer layout from the capture (documentation addresses here).
        assert_eq!(out, [0, 0, 0, 0x65, 0, 0, 0xcd, 0x91, 0xc6, 0x33, 0x64, 0x07, 0xcb, 0x00, 0x71, 0x09]);
        req[3] = 0x66;
        assert!(reply(&req, peer, "203.0.113.9".parse().unwrap()).is_none());
        assert!(reply(&[1, 2, 3], peer, "203.0.113.9".parse().unwrap()).is_none());

        // Dual-stack: an IPv4 peer comes as ::ffff:a.b.c.d; an IPv6 one has no IPv4 to report.
        req[3] = 0x65;
        let mapped = reply(&req, "[::ffff:198.51.100.7]:52625".parse().unwrap(), "::".parse().unwrap()).unwrap();
        assert_eq!(&mapped[6..], [0xcd, 0x91, 0xc6, 0x33, 0x64, 0x07, 0, 0, 0, 0]);
        let v6 = reply(&req, "[2001:db8::1]:52625".parse().unwrap(), "203.0.113.9".parse().unwrap()).unwrap();
        assert_eq!(&v6[6..], [0xcd, 0x91, 0, 0, 0, 0, 0xcb, 0x00, 0x71, 0x09]);
    }
}
