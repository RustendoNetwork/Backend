use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand_core::{OsRng, RngCore};
use std::path::PathBuf;

pub fn env(name: &str, default: &str) -> String {
    env_opt(name).unwrap_or_else(|| default.to_string())
}

pub fn env_opt(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

pub fn data_dir() -> PathBuf {
    let dir = PathBuf::from(env("RUSTENDO_DATA_DIR", "data"));
    std::fs::create_dir_all(&dir).expect("cannot create RUSTENDO_DATA_DIR");
    dir
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn random_token(n: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(n))
}

/// How a bearer or cookie token is stored: its SHA-256, so a leaked data file or backup holds no
/// usable token. Look tokens up by this, never by the raw value.
pub fn token_key(token: &str) -> String {
    use sha2::{Digest, Sha256};
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// Re-keys a token map saved before tokens were stored hashed (see [`token_key`]).
pub fn hash_token_keys<V>(map: &mut std::collections::HashMap<String, V>) {
    *map = std::mem::take(map).into_iter().map(|(k, v)| (token_key(&k), v)).collect();
}

pub fn random_u64() -> u64 {
    OsRng.next_u64()
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Constant-time comparison for secrets.
pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Listen sockets. `[::]:port` takes IPv4 and IPv6 alike on every OS (Windows makes IPv6
/// sockets IPv6-only by default), so IPv6-only players (CGNAT) and IPv4 ones share one port;
/// IPv4 peers then show up as `::ffff:a.b.c.d` (see `SocketAddr::ip().to_canonical()`). On a host
/// without IPv6 it falls back to `0.0.0.0:port`.
fn listen_socket(addr: &str, ty: socket2::Type) -> anyhow::Result<socket2::Socket> {
    use socket2::{Domain, Socket, Type};
    use std::net::SocketAddr;
    let addr: SocketAddr = addr.trim().parse().map_err(|e| anyhow::anyhow!("listen address {addr}: {e}"))?;
    let open = |a: SocketAddr| -> std::io::Result<Socket> {
        let s = Socket::new(Domain::for_address(a), ty, None)?;
        if a.is_ipv6() && a.ip().is_unspecified() {
            s.set_only_v6(false)?;
        }
        #[cfg(unix)] // as tokio does: rebinding right after a restart; on Windows it would allow port theft
        if ty == Type::STREAM {
            s.set_reuse_address(true)?;
        }
        s.set_nonblocking(true)?;
        s.bind(&a.into())?;
        if ty == Type::STREAM {
            s.listen(1024)?;
        }
        Ok(s)
    };
    match open(addr) {
        Err(e)
            if addr.is_ipv6()
                && addr.ip().is_unspecified()
                && !matches!(e.kind(), std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied) =>
        {
            tracing::warn!("cannot listen on {addr} ({e}): IPv4 only");
            Ok(open(SocketAddr::from(([0, 0, 0, 0], addr.port())))?)
        }
        r => Ok(r.map_err(|e| anyhow::anyhow!("bind {addr}: {e}"))?),
    }
}

pub fn bind_tcp(addr: &str) -> anyhow::Result<tokio::net::TcpListener> {
    Ok(tokio::net::TcpListener::from_std(listen_socket(addr, socket2::Type::STREAM)?.into())?)
}

pub fn bind_udp(addr: &str) -> anyhow::Result<tokio::net::UdpSocket> {
    Ok(tokio::net::UdpSocket::from_std(listen_socket(addr, socket2::Type::DGRAM)?.into())?)
}

#[cfg(test)]
mod listen_tests {
    use super::*;

    #[tokio::test]
    async fn wildcard_ipv6_takes_both_families() {
        let l = bind_tcp("[::]:0").unwrap();
        let port = l.local_addr().unwrap().port();
        for target in [format!("127.0.0.1:{port}"), format!("[::1]:{port}")] {
            let Ok(_c) = tokio::net::TcpStream::connect(&target).await else {
                assert!(target.starts_with('['), "IPv4 must always reach a [::] listener");
                continue; // host without IPv6 loopback
            };
            let (_, peer) = l.accept().await.unwrap();
            assert!(peer.ip().to_canonical().is_loopback(), "{peer}");
        }
        let u = bind_udp("[::]:0").unwrap();
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(b"x", ("127.0.0.1", u.local_addr().unwrap().port())).await.unwrap();
        let (_, from) = u.recv_from(&mut [0u8; 4]).await.unwrap();
        assert_eq!(from.ip().to_canonical(), s.local_addr().unwrap().ip(), "IPv4 peer unwraps from ::ffff:");
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    #[test]
    fn old_plain_token_keys_still_find_their_session() {
        let mut map = std::collections::HashMap::from([("plain-token".to_string(), 7)]);
        hash_token_keys(&mut map);
        assert_eq!(map.get(&token_key("plain-token")), Some(&7));
        assert!(!map.contains_key("plain-token"), "no usable token left at rest");
    }
}
