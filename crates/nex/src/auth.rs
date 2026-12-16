//! NEX auth server: the TicketGranting protocol (id 10). A client proves who it is with the
//! RS256 `idToken` from Rustendo's account service and gets back a Kerberos ticket for the
//! secure server plus that server's address.
//!
//! Plug it into [`crate::transport::serve`] as `|_, _, msg| auth.handle(msg)`.

use crate::kerberos::{InternalTicket, SESSION_KEY_LEN, Ticket, datetime};
use crate::rmc::{Request, Response};
use crate::stream::{Reader, Result, Writer};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROTOCOL: u16 = 10;

pub mod method {
    pub const LOGIN_EX: u32 = 2;
    /// shortcut: method number from public protocol notes for the Switch variant; unconfirmed.
    pub const VALIDATE_AND_REQUEST_TICKET_WITH_PARAM: u32 = 6;
}

/// NEX result codes (error bit 0x8000_0000 set on failures).
pub mod code {
    pub const SUCCESS: u32 = 0x0001_0001;
    pub const NOT_IMPLEMENTED: u32 = 0x8001_0002;
    pub const INVALID_ARGUMENT: u32 = 0x8001_000A;
    /// shortcut: RendezVous::InvalidUsername; check which code retail sends for a bad token.
    pub const INVALID_TOKEN: u32 = 0x8003_0064;
}

pub struct AuthServer {
    /// JWK Set of the account service (`/.well-known/jwks.json`).
    pub jwks: JwkSet,
    /// Kerberos key shared with the secure server; it decrypts the inner ticket.
    pub secure_key: Vec<u8>,
    /// Principal id of the secure server, the ticket's target.
    pub secure_pid: u64,
    /// StationURL of the secure server, e.g.
    /// `prudps:/address=1.2.3.4;port=60001;CID=1;PID=2;sid=1;stream=10;type=2`.
    pub secure_url: String,
    /// Build name returned to the client.
    pub server_name: String,
    pub ticket_ttl: u64,
}

#[derive(Deserialize)]
struct IdClaims {
    pid: u64,
    typ: String,
}

fn hex(key: &[u8]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Reads the token out of an AnyDataHolder holding AuthenticationInfo.
///
/// shortcut: assumes NEX 4 layout: type name string, u32 length + 4, u32 length, then a
/// `Data` parent structure (header, empty) and the AuthenticationInfo structure whose first
/// field is the token string. Check against a capture.
fn token_from_holder(r: &mut Reader) -> Result<String> {
    let _type_name = r.string()?;
    let _outer_len = r.u32()?;
    let n = r.u32()? as usize;
    let mut inner = Reader::new(r.bytes(n)?);
    inner.structure(|_, _| Ok(()))?;
    inner.structure(|r, _| r.string())
}

impl AuthServer {
    /// Answers one RMC request; `None` when the bytes are not an RMC request at all.
    pub fn handle(&self, message: &[u8]) -> Option<Vec<u8>> {
        let req = Request::decode(message).ok()?;
        let result = if req.protocol != PROTOCOL {
            Err(code::NOT_IMPLEMENTED)
        } else {
            match req.method {
                method::LOGIN_EX => self.login_ex(&req.params),
                method::VALIDATE_AND_REQUEST_TICKET_WITH_PARAM => self.validate_with_param(&req.params),
                _ => Err(code::NOT_IMPLEMENTED),
            }
        };
        let (protocol, call_id, method) = (req.protocol, req.call_id, req.method);
        Some(
            match result {
                Ok(body) => Response::Success { protocol, call_id, method, body },
                Err(code) => Response::Error { protocol, call_id, code },
            }
            .encode(),
        )
    }

    /// Returns the account's pid when `token` is a valid, unexpired id_token from the account
    /// service.
    pub fn verify(&self, token: &str) -> Option<u64> {
        let kid = jsonwebtoken::decode_header(token).ok()?.kid;
        let jwk = match kid {
            Some(kid) => self.jwks.find(&kid)?,
            None => self.jwks.keys.first()?,
        };
        let mut v = Validation::new(Algorithm::RS256);
        v.validate_aud = false;
        let claims = jsonwebtoken::decode::<IdClaims>(token, &DecodingKey::from_jwk(jwk).ok()?, &v).ok()?.claims;
        (claims.typ == "id_token").then_some(claims.pid)
    }

    /// Makes a ticket for `pid`: returns it sealed with a fresh client key, and that key.
    fn issue(&self, pid: u64) -> (Vec<u8>, [u8; 32]) {
        let mut session_key = [0u8; SESSION_KEY_LEN];
        let mut client_key = [0u8; 32]; // the game takes it as 64 hex digits (seen in a capture)
        getrandom::getrandom(&mut session_key).expect("OS random source unavailable");
        getrandom::getrandom(&mut client_key).expect("OS random source unavailable");
        let inner = InternalTicket { expires: now() + self.ticket_ttl, user_pid: pid, session_key };
        let ticket = Ticket { session_key, target_pid: self.secure_pid, internal: inner.seal(&self.secure_key) };
        (ticket.seal(&client_key), client_key)
    }

    /// LoginEx(strUserName, oExtraData) -> (result, pid, pbufResponse, pConnectionData, strReturnMsg).
    fn login_ex(&self, params: &[u8]) -> std::result::Result<Vec<u8>, u32> {
        let mut r = Reader::new(params);
        let token = r.string().and_then(|_| token_from_holder(&mut r)).map_err(|_| code::INVALID_ARGUMENT)?;
        let pid = self.verify(&token).ok_or(code::INVALID_TOKEN)?;
        let (ticket, key) = self.issue(pid);
        let mut w = Writer::new();
        w.u32(code::SUCCESS).u64(pid).buffer(&ticket);
        // shortcut: RVConnectionData (NEX 4): url, special protocols list, special url, time.
        w.structure(1, |w| {
            w.string(&self.secure_url).u32(0).string("").u64(datetime(now()));
        });
        // NEX 4 (Mario Kart 8 Deluxe) reads one more string: the key that opens the ticket, as hex.
        w.string(&self.server_name).string(&hex(&key));
        Ok(w.0)
    }

    /// ValidateAndRequestTicketWithParam(param) -> ValidateAndRequestTicketResult.
    fn validate_with_param(&self, params: &[u8]) -> std::result::Result<Vec<u8>, u32> {
        // shortcut: param layout (platform type, user name, AnyDataHolder, skip version check,
        // versions) from public notes; the token is read from the AnyDataHolder.
        let token = Reader::new(params)
            .structure(|r, _| {
                r.u32()?;
                r.string()?;
                token_from_holder(r)
            })
            .map_err(|_| code::INVALID_ARGUMENT)?;
        let pid = self.verify(&token).ok_or(code::INVALID_TOKEN)?;
        let (ticket, key) = self.issue(pid);
        let mut w = Writer::new();
        // shortcut: result layout pid, ticket, server URL, server time, server name, source key.
        w.structure(1, |w| {
            w.u64(pid).buffer(&ticket).string(&self.secure_url).u64(datetime(now()));
            w.string(&self.server_name).string(&hex(&key));
        });
        Ok(w.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header};

    const PEM: &str = include_str!("testdata/test_key.pem");
    const N: &str = include_str!("testdata/test_key.n");

    fn write_token_holder(w: &mut Writer, token: &str) {
        let mut body = Writer::new();
        body.structure(1, |_| {}).structure(1, |w| {
            w.string(token).u32(0).u8(0).u32(0);
        });
        w.string("AuthenticationInfo").u32(body.0.len() as u32 + 4).buffer(&body.0);
    }

    fn server() -> AuthServer {
        let jwks = serde_json::from_value(serde_json::json!({
            "keys": [{ "kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1", "n": N.trim(), "e": "AQAB" }]
        }))
        .unwrap();
        AuthServer {
            jwks,
            secure_key: b"shared-with-secure".to_vec(),
            secure_pid: 2,
            secure_url: "prudps:/address=127.0.0.1;port=60001;CID=1;PID=2;sid=1;stream=10;type=2".into(),
            server_name: "rustendo".into(),
            ticket_ttl: 3600,
        }
    }

    fn token(typ: &str, exp: u64) -> String {
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some("k1".into());
        let claims = serde_json::json!({ "sub": "x", "exp": exp, "typ": typ, "pid": 1_800_000_007u64 });
        jsonwebtoken::encode(&h, &claims, &EncodingKey::from_rsa_pem(PEM.as_bytes()).unwrap()).unwrap()
    }

    fn param_request(token: &str) -> Vec<u8> {
        let mut w = Writer::new();
        w.structure(1, |w| {
            w.u32(1).string("1800000007");
            write_token_holder(w, token);
            w.bool(false).u32(0).u32(0);
        });
        Request { protocol: PROTOCOL, call_id: 5, method: method::VALIDATE_AND_REQUEST_TICKET_WITH_PARAM, params: w.0 }.encode()
    }

    #[test]
    fn validate_and_request_ticket_issues_usable_ticket() {
        let s = server();
        let resp = Response::decode(&s.handle(&param_request(&token("id_token", now() + 60))).unwrap()).unwrap();
        let Response::Success { call_id: 5, body, .. } = resp else { panic!("{resp:?}") };
        let (pid, ticket, url, key) = Reader::new(&body)
            .structure(|r, _| {
                let pid = r.u64()?;
                let ticket = r.buffer()?.to_vec();
                let url = r.string()?;
                r.u64()?;
                r.string()?;
                Ok((pid, ticket, url, r.string()?))
            })
            .unwrap();
        assert_eq!((pid, url), (1_800_000_007, s.secure_url.clone()));

        assert_eq!(key.len(), 64, "source key is 32 bytes as hex");
        let key: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&key[i..i + 2], 16).unwrap()).collect();
        let t = Ticket::open(&key, &ticket).unwrap();
        assert_eq!(t.target_pid, 2);
        let inner = InternalTicket::open(&s.secure_key, &t.internal, now()).unwrap();
        assert_eq!((inner.user_pid, inner.session_key), (1_800_000_007, t.session_key));
    }

    #[test]
    fn rejects_bad_tokens() {
        let s = server();
        let mut forged = token("id_token", now() + 60);
        forged.insert(forged.len() - 3, 'A');
        for bad in [token("baas_access", now() + 60), token("id_token", now() - 120), forged] {
            let resp = Response::decode(&s.handle(&param_request(&bad)).unwrap()).unwrap();
            assert_eq!(resp, Response::Error { protocol: PROTOCOL, call_id: 5, code: code::INVALID_TOKEN });
        }
    }

    #[test]
    fn login_ex_and_unknown_methods() {
        let s = server();
        let mut w = Writer::new();
        w.string("1800000007");
        write_token_holder(&mut w, &token("id_token", now() + 60));
        let req = Request { protocol: PROTOCOL, call_id: 1, method: method::LOGIN_EX, params: w.0 };
        let Response::Success { body, .. } = Response::decode(&s.handle(&req.encode()).unwrap()).unwrap() else { panic!() };
        let mut r = Reader::new(&body);
        assert_eq!((r.u32().unwrap(), r.u64().unwrap()), (code::SUCCESS, 1_800_000_007));
        let sealed = r.buffer().unwrap().to_vec();
        r.structure(|r, _| {
            r.string()?;
            r.u32()?;
            r.string()?;
            r.u64()
        })
        .unwrap();
        assert_eq!(r.string().unwrap(), "rustendo");
        let hex_key = r.string().unwrap();
        let key: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&hex_key[i..i + 2], 16).unwrap()).collect();
        assert_eq!(Ticket::open(&key, &sealed).unwrap().target_pid, 2);
        assert!(r.remaining().is_empty());

        let req = Request { protocol: PROTOCOL, call_id: 2, method: 99, params: vec![] };
        let resp = Response::decode(&s.handle(&req.encode()).unwrap()).unwrap();
        assert_eq!(resp, Response::Error { protocol: PROTOCOL, call_id: 2, code: code::NOT_IMPLEMENTED });
        assert!(s.handle(b"junk").is_none());
    }
}
