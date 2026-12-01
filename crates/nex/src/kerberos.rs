//! Kerberos-style tickets handed out by the auth server and checked by the secure server.
//!
//! A ticket is encrypted twice. The outer [`Ticket`] goes to the client, encrypted with a key
//! the client knows; it holds the session key, the target server's pid and the inner ticket.
//! The inner [`InternalTicket`] is opaque to the client and encrypted with a key only the auth
//! and secure servers share; the client passes it on when it connects to the secure server.
//!
//! Encryption is RC4 with the key, followed by an HMAC-MD5 of the ciphertext under the same key.

use crate::stream::{Error, Reader, Result, Writer};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};

/// shortcut: 32-byte session keys as Switch-era NEX is understood to use; older titles use 16.
pub const SESSION_KEY_LEN: usize = 32;

pub fn rc4(key: &[u8], data: &mut [u8]) {
    Rc4::new(key).apply(data);
}

/// RC4 keystream that continues across calls (PRUDP encrypts each direction as one stream).
#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Self {
        assert!(!key.is_empty(), "RC4 key must not be empty");
        let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Rc4 { s, i: 0, j: 0 }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        let s = &mut self.s;
        for b in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(s[self.i as usize]);
            s.swap(self.i as usize, self.j as usize);
            *b ^= s[s[self.i as usize].wrapping_add(s[self.j as usize]) as usize];
        }
    }
}

fn mac(key: &[u8]) -> Hmac<Md5> {
    Hmac::<Md5>::new_from_slice(key).expect("HMAC takes any key length")
}

pub fn encrypt(key: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut out = plain.to_vec();
    rc4(key, &mut out);
    let mut m = mac(key);
    m.update(&out);
    out.extend_from_slice(&m.finalize().into_bytes());
    out
}

pub fn decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let split = data.len().checked_sub(16).ok_or(Error::Eof)?;
    let (body, tag) = data.split_at(split);
    let mut m = mac(key);
    m.update(body);
    m.verify_slice(tag).map_err(|_| Error::Invalid("Kerberos HMAC mismatch"))?;
    let mut out = body.to_vec();
    rc4(key, &mut out);
    Ok(out)
}

/// What the client decrypts: session key, target pid, and the inner ticket to forward.
///
/// shortcut: field layout (raw session key, u64 pid, u32-length buffer) is from public protocol
/// notes, not yet checked against a Switch client.
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket {
    pub session_key: [u8; SESSION_KEY_LEN],
    pub target_pid: u64,
    pub internal: Vec<u8>,
}

impl Ticket {
    pub fn seal(&self, key: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.session_key).u64(self.target_pid).buffer(&self.internal);
        encrypt(key, &w.0)
    }

    pub fn open(key: &[u8], data: &[u8]) -> Result<Self> {
        let plain = decrypt(key, data)?;
        let mut r = Reader::new(&plain);
        Ok(Ticket {
            session_key: r.bytes(SESSION_KEY_LEN)?.try_into().unwrap(),
            target_pid: r.u64()?,
            internal: r.buffer()?.to_vec(),
        })
    }
}

const NONCE_LEN: usize = 16;

/// Per-ticket key: MD5(server key ‖ nonce). A fixed RC4 key would give every internal ticket
/// the same keystream, so one player's known ticket would decrypt everyone else's.
fn internal_key(server_key: &[u8], nonce: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(server_key);
    h.update(nonce);
    h.finalize().into()
}

/// Server-side half: only Rustendo's own auth and secure servers read it, so the layout is ours:
/// 16-byte random nonce, then the fields encrypted under [`internal_key`].
#[derive(Debug, PartialEq, Eq)]
pub struct InternalTicket {
    /// Unix seconds after which the secure server refuses the ticket.
    pub expires: u64,
    pub user_pid: u64,
    pub session_key: [u8; SESSION_KEY_LEN],
}

impl InternalTicket {
    pub fn seal(&self, server_key: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.expires).u64(self.user_pid).bytes(&self.session_key);
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).expect("OS random source unavailable");
        let mut out = nonce.to_vec();
        out.extend(encrypt(&internal_key(server_key, &nonce), &w.0));
        out
    }

    /// Decrypts and checks expiry against `now` (unix seconds).
    pub fn open(server_key: &[u8], data: &[u8], now: u64) -> Result<Self> {
        if data.len() < NONCE_LEN {
            return Err(Error::Eof);
        }
        let (nonce, body) = data.split_at(NONCE_LEN);
        let plain = decrypt(&internal_key(server_key, nonce), body)?;
        let mut r = Reader::new(&plain);
        let t = InternalTicket {
            expires: r.u64()?,
            user_pid: r.u64()?,
            session_key: r.bytes(SESSION_KEY_LEN)?.try_into().unwrap(),
        };
        if now > t.expires {
            return Err(Error::Invalid("ticket expired"));
        }
        Ok(t)
    }
}

/// NEX DateTime: sec | min << 6 | hour << 12 | day << 17 | month << 22 | year << 26 (UTC).
pub fn datetime(unix: u64) -> u64 {
    let days = (unix / 86400) as i64;
    let secs = unix % 86400;
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u64;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u64;
    let year = (yoe + era * 400 + (month <= 2) as i64) as u64;
    (secs % 60) | (secs / 60 % 60) << 6 | (secs / 3600) << 12 | day << 17 | month << 22 | year << 26
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc4_known_vector() {
        // RFC 6229-style classic vector: key "Key", plaintext "Plaintext".
        let mut d = *b"Plaintext";
        rc4(b"Key", &mut d);
        assert_eq!(d, [0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);
        // The stream form gives the same bytes when fed in pieces.
        let mut d = *b"Plaintext";
        let mut c = Rc4::new(b"Key");
        c.apply(&mut d[..4]);
        c.apply(&mut d[4..]);
        assert_eq!(d, [0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);
    }

    #[test]
    fn ticket_round_trip() {
        let (client_key, server_key) = ([1u8; 16], b"secure-server-key".to_vec());
        let session_key = [9u8; SESSION_KEY_LEN];
        let internal = InternalTicket { expires: 1000, user_pid: 1_800_000_001, session_key }.seal(&server_key);
        let sealed = Ticket { session_key, target_pid: 2, internal }.seal(&client_key);

        let t = Ticket::open(&client_key, &sealed).unwrap();
        assert_eq!((t.session_key, t.target_pid), (session_key, 2));
        let inner = InternalTicket::open(&server_key, &t.internal, 999).unwrap();
        assert_eq!((inner.user_pid, inner.session_key), (1_800_000_001, session_key));

        assert!(InternalTicket::open(&server_key, &t.internal, 1001).is_err());
        assert!(InternalTicket::open(b"wrong", &t.internal, 0).is_err());
        assert!(Ticket::open(&[2u8; 16], &sealed).is_err());
    }

    #[test]
    fn internal_tickets_never_share_a_keystream() {
        let t = InternalTicket { expires: 1000, user_pid: 1, session_key: [0; SESSION_KEY_LEN] };
        let (a, b) = (t.seal(b"k"), t.seal(b"k"));
        assert_ne!(a[NONCE_LEN..], b[NONCE_LEN..]);
        assert_eq!(InternalTicket::open(b"k", &a, 0).unwrap(), t);
        assert_eq!(InternalTicket::open(b"", &t.seal(b""), 0).unwrap(), t); // no panic on empty key
    }

    #[test]
    fn datetime_packing() {
        // 2024-02-29 13:45:30 UTC
        let d = datetime(1_709_214_330);
        assert_eq!((d >> 26, d >> 22 & 15, d >> 17 & 31), (2024, 2, 29));
        assert_eq!((d >> 12 & 31, d >> 6 & 63, d & 63), (13, 45, 30));
    }
}
