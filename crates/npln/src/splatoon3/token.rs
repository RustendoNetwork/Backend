//! The JWTs Splatoon 3's NPLN library reads (ES256). The game parses the access token and the
//! matchmaking id token, so they cannot be opaque. One key signs them all; it is kept beside the stored documents, so
//! tokens stay valid over a restart.
//!
//! Claims adapted from OpenPak's npln server (`titles/stardew-valley/npln/identity.go`, `delegation.go`), Copyright
//! the OpenPak contributors, AGPL-3.0-only.

use super::{TENANT, TITLE_ID};
use crate::pb::now;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::{ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING as SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey};
use serde_json::{Value as Json, json};
use std::sync::OnceLock;

/// How long access and session tokens last; the game refreshes before that.
pub const TTL: u64 = 8 * 3600;
pub const REFRESH_TTL: u64 = 30 * 24 * 3600;
pub const DELEGATION_TTL: u64 = 600;

/// `iss` keeps one kind of token from standing in for another.
pub const ACCESS: &str = "default iss";
pub const SESSION: &str = "gss";
pub const REFRESH: &str = "rustendo-npln-refresh";
pub const DELEGATION: &str = "npln-delegation";

struct Key {
    pair: EcdsaKeyPair,
    kid: String,
}

fn key() -> &'static Key {
    static KEY: OnceLock<Key> = OnceLock::new();
    KEY.get_or_init(|| {
        let rng = ring::rand::SystemRandom::new();
        let path = super::store::dir().join("signing_key.der");
        let der = std::fs::read(&path).unwrap_or_else(|e| {
            // a key that is there but cannot be read is not replaced: every token it signed would stop working
            assert!(e.kind() == std::io::ErrorKind::NotFound, "{} cannot be read: {e}", path.display());
            let new = EcdsaKeyPair::generate_pkcs8(&SIGNING, &rng).expect("system randomness");
            // Linked into place in full: another process starting now must not read half a key.
            let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
            let kept = std::fs::create_dir_all(super::store::dir())
                .and_then(|_| write_private(&tmp, new.as_ref()))
                .and_then(|_| std::fs::hard_link(&tmp, &path));
            let _ = std::fs::remove_file(&tmp);
            match kept {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::fs::read(&path).unwrap_or_else(|_| new.as_ref().to_vec()),
                Err(e) => {
                    tracing::warn!("npln splatoon3: signing key not saved, players sign in again after a restart: {e}");
                    new.as_ref().to_vec()
                }
                Ok(()) => new.as_ref().to_vec(),
            }
        });
        let pair = EcdsaKeyPair::from_pkcs8(&SIGNING, &der, &rng)
            .unwrap_or_else(|e| panic!("{} is not a P-256 PKCS#8 key ({e}); delete it to make a new one", path.display()));
        let kid = super::hex(&super::sha256(pair.public_key().as_ref())[..8]);
        Key { pair, kid }
    })
}

/// Writes a new file only its owner can read (on Unix).
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    let _ = std::fs::remove_file(path); // one left by a crash may be readable by others
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    std::io::Write::write_all(&mut options.open(path)?, bytes)
}

fn sign(mut header: Json, claims: &Json) -> String {
    header["alg"] = json!("ES256");
    header["kid"] = json!(key().kid);
    let body = format!("{}.{}", B64.encode(header.to_string()), B64.encode(claims.to_string()));
    let sig = key().pair.sign(&ring::rand::SystemRandom::new(), body.as_bytes()).expect("system randomness");
    format!("{body}.{}", B64.encode(sig.as_ref()))
}

/// A plain token for `uid`: the other games' (auth.rs), which read nothing in it. `iss` must be none of the above;
/// `aud` is the one thing it is good for, a tenant or a game session.
pub fn plain(iss: &str, uid: &str, aud: &str, ttl: u64) -> String {
    let t = now();
    sign(json!({}), &json!({ "aud": aud, "exp": t + ttl, "iat": t, "iss": iss, "sub": uid }))
}

/// The claims of a token this server signed as `iss` and that has not expired.
pub fn verify(token: &str, iss: &str) -> Option<Json> {
    let (body, sig) = token.rsplit_once('.')?;
    let sig = B64.decode(sig).ok()?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key().pair.public_key().as_ref()).verify(body.as_bytes(), &sig).ok()?;
    let claims: Json = serde_json::from_slice(&B64.decode(body.split_once('.')?.1).ok()?).ok()?;
    (claims["iss"] == iss && claims["exp"].as_u64()? > now()).then_some(claims)
}

/// `verify`, for the `sub` alone.
pub fn subject(token: &str, iss: &str) -> Option<String> {
    verify(token, iss)?["sub"].as_str().map(str::to_owned)
}

pub fn access(uid: &str) -> String {
    let id = uid.strip_prefix("u-").unwrap_or(uid);
    let t = now();
    let claims = json!({
        "exp": t + TTL, "iat": t, "iss": ACCESS, "sub": uid,
        "npln": {
            "aid": format!("a-a{}", id.get(1..).unwrap_or_default()), "app_id": TITLE_ID,
            "authorization": { "allow": ["**"], "deny": [], "nso_restricted": false },
            "ext_id": id, "ext_id_type": 1, "tid": TENANT,
        },
    });
    sign(json!({ "jku": "jwkSets/nplnAccessToken" }), &claims)
}

pub fn refresh(uid: &str) -> String {
    let t = now();
    sign(json!({}), &json!({ "exp": t + REFRESH_TTL, "iat": t, "iss": REFRESH, "sub": uid }))
}

/// A member's token for one game session: the matchmaking id token, and Gamesync's bearer. `attributes` and
/// `latencies` are JSON texts of the member's typed values.
pub fn session(uid: &str, session: &str, user_session: &str, team: &str, attributes: &str, latencies: &str) -> String {
    let t = now();
    let gamesync = json!({ "attr": attributes, "gsid": session, "ltcy": latencies, "team": team, "tid": TENANT, "typ": 1, "uid": uid,
        "usid": user_session });
    sign(json!({}), &json!({ "exp": t + TTL, "iat": t, "iss": SESSION, "sub": uid, "gamesync": gamesync }))
}

/// `uid` lets `mandatary` act for them in matchmaking.
pub fn delegation(uid: &str, mandatary: &str, actions: &[u64]) -> String {
    let t = now();
    sign(json!({}), &json!({ "exp": t + DELEGATION_TTL, "iat": t, "iss": DELEGATION, "sub": uid, "man": mandatary, "tid": TENANT, "act": actions }))
}

/// The players whose delegation tokens name `mandatary` and allow joining (action 1, or none listed).
pub fn delegators(tokens: &[&[u8]], mandatary: &str) -> Vec<String> {
    tokens
        .iter()
        .filter_map(|t| verify(std::str::from_utf8(t).ok()?, DELEGATION))
        .filter(|c| c["man"] == mandatary && c["act"].as_array().is_none_or(|a| a.is_empty() || a.contains(&json!(1))))
        .filter_map(|c| c["sub"].as_str().map(str::to_owned))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_its_own_tokens_pass() {
        let t = access("u-88a55a02da3ab07b");
        let c = verify(&t, ACCESS).unwrap();
        assert_eq!((c["sub"].as_str(), c["npln"]["aid"].as_str()), (Some("u-88a55a02da3ab07b"), Some("a-a8a55a02da3ab07b")));
        assert!(verify(&t, REFRESH).is_none(), "an access token is no refresh token");
        // another player's claims under this signature
        let (head, sig) = (t.split('.').next().unwrap(), t.rsplit('.').next().unwrap());
        let mut forged = c.clone();
        forged["sub"] = json!("u-0000000000000001");
        assert!(verify(&format!("{head}.{}.{sig}", B64.encode(forged.to_string())), ACCESS).is_none());
        assert!(verify("", ACCESS).is_none() && verify("a.b.c", ACCESS).is_none());
        let old = json!({ "exp": now() - 1, "iss": ACCESS, "sub": "u-1" });
        assert!(verify(&sign(json!({}), &old), ACCESS).is_none(), "expired");
    }

    #[test]
    fn a_delegation_is_for_one_mandatary() {
        let t = delegation("u-b", "u-a", &[1]);
        assert_eq!(delegators(&[t.as_bytes()], "u-a"), vec!["u-b"]);
        assert!(delegators(&[t.as_bytes()], "u-c").is_empty());
        assert!(delegators(&[delegation("u-b", "u-a", &[2]).as_bytes()], "u-a").is_empty(), "not for joining");
    }
}
