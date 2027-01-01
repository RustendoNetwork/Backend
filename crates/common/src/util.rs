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

/// For logs: the parameter names of a query string or form, never the values (codes, tokens, names).
pub fn param_names(query: &str) -> Vec<&str> {
    query.split('&').filter_map(|p| Some(p.split_once('=')?.0)).collect()
}

/// For logs: the layout of a JSON value without its contents: keys, types and string lengths. The keys are the
/// sender's text, so line breaks and other control characters in them are escaped.
pub fn json_shape(v: &serde_json::Value) -> String {
    use serde_json::Value;
    match v {
        Value::Null => "null".into(),
        Value::Bool(_) => "bool".into(),
        Value::Number(_) => "number".into(),
        Value::String(s) => format!("str({})", s.len()),
        Value::Array(a) => format!("[{}]", a.iter().map(json_shape).collect::<Vec<_>>().join(", ")),
        Value::Object(m) => format!("{{{}}}", m.iter().map(|(k, v)| format!("{}: {}", k.escape_debug(), json_shape(v))).collect::<Vec<_>>().join(", ")),
    }
}

/// For logs: the layout of a request body: [`json_shape`], a form's (`content_type`) field names, or the size of
/// anything else.
pub fn body_shape(content_type: &str, body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice(body) {
        return json_shape(&v);
    }
    match std::str::from_utf8(body) {
        Ok(form) if content_type.starts_with("application/x-www-form-urlencoded") => format!("form {:?}", param_names(form)),
        _ => format!("{} bytes", body.len()),
    }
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

/// The digits of an ACNH Design ID (3.0.3 main+0x3f80b86): base 30, no vowels and no Z.
const DESIGN_DIGITS: &[u8; 30] = b"0123456789BCDFGHJKLMNPQRSTVWXY";

/// An ACNH design id as the game shows and searches it: `MO-0000-XWQ9-YVBJ`. Only designs are base 30;
/// Creator IDs and dream addresses are decimal.
pub fn design_code(mut id: u64) -> String {
    let mut code = [b'0'; 12];
    for c in code.iter_mut().rev() {
        *c = DESIGN_DIGITS[(id % 30) as usize];
        id /= 30;
    }
    let part = |i: usize| String::from_utf8_lossy(&code[i..i + 4]).into_owned();
    format!("MO-{}-{}-{}", part(0), part(4), part(8))
}

/// The design id of a code, with or without `MO` and dashes. Twelve decimal digits not starting with 0 are the id
/// itself, as Rustendo showed it before (old reports hold those): an id below 10^12 always has a code starting with 0.
pub fn parse_design_code(code: &str) -> Option<u64> {
    let code = code.trim().to_ascii_uppercase();
    let digits: Vec<u8> = code.strip_prefix("MO").unwrap_or(&code).bytes().filter(|b| !matches!(b, b'-' | b' ')).collect();
    if digits.len() != 12 {
        return None;
    }
    let base = if digits[0] != b'0' && digits.iter().all(u8::is_ascii_digit) { 10 } else { 30 };
    digits.iter().try_fold(0, |id, b| Some(id * base + DESIGN_DIGITS.iter().position(|d| d == b)? as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn design_codes_as_the_game_shows_them() {
        // Seen in the game, for a design of this id.
        assert_eq!(design_code(632_585_696_716), "MO-0000-XWQ9-YVBJ");
        for id in [1, 100_000_000_000, 629_352_663_270, 999_999_999_999] {
            assert_eq!(parse_design_code(&design_code(id)), Some(id));
        }
        assert_eq!(parse_design_code(" mo 0000 xwq9 yvbj"), Some(632_585_696_716));
        assert_eq!(parse_design_code("MO-6293-5266-3270"), Some(629_352_663_270), "shown before");
        for bad in ["", "MO-6293", "MO-0000-AEIO-0000", "MO-0000-XWQ9-YVBJ0"] {
            assert_eq!(parse_design_code(bad), None, "{bad}");
        }
    }

    #[test]
    fn logged_shapes_hold_no_values() {
        assert_eq!(param_names("client_id=abc&state=s3cret&bare&email="), ["client_id", "state", "email"]);
        assert_eq!(body_shape("", br#"{"email":"a@x.org","n":5,"list":[true,null]}"#), r#"{email: str(7), list: [bool, null], n: number}"#);
        assert_eq!(body_shape("application/x-www-form-urlencoded; charset=utf-8", b"id=1&password=hunter2"), r#"form ["id", "password"]"#);
        assert_eq!(body_shape("text/plain", b"password=hunter2"), "16 bytes");
        assert_eq!(body_shape("", b""), "0 bytes");
        assert_eq!(body_shape("", br#"{"a\n2026 INFO forged\u001b[2m":1}"#), r"{a\n2026 INFO forged\u{1b}[2m: number}", "no line of its own");
    }
}
