//! One RSA key signs every token Rustendo issues (device, application, BaaS, id_token).
//! Services on different hosts share it through `RUSTENDO_SIGNING_KEY`; game servers can
//! verify id_tokens offline with the public half, published as a JWK Set.

use crate::util::{data_dir, env_opt, now, random_token};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding},
    traits::PublicKeyParts,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub struct Keys {
    enc: EncodingKey,
    dec: DecodingKey,
    kid: String,
    pub jwks: serde_json::Value,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
    /// Token kind; checked on verify so one kind of token cannot stand in for another.
    pub typ: String,
    /// NEX principal id, set on tokens that identify an account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u64>,
}

impl Claims {
    pub fn new(typ: &str, sub: &str, aud: &str, ttl: u64, pid: Option<u64>) -> Self {
        let iat = now();
        Claims {
            iss: "rustendo".into(),
            sub: sub.into(),
            aud: aud.into(),
            iat,
            exp: iat + ttl,
            jti: random_token(16),
            typ: typ.into(),
            pid,
        }
    }
}

impl Keys {
    pub fn load() -> anyhow::Result<Self> {
        let path = env_opt("RUSTENDO_SIGNING_KEY")
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir().join("signing_key.pem"));
        Self::from_file(&path)
    }

    /// Loads the PKCS#8 PEM key at `path`, generating it on first run.
    pub fn from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let pem = if path.exists() {
            std::fs::read_to_string(path)?
        } else {
            Self::generate(path)?
        };
        let public = RsaPublicKey::from(&RsaPrivateKey::from_pkcs8_pem(&pem)?);
        let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());
        let kid = n[..16].to_string();
        Ok(Keys {
            enc: EncodingKey::from_rsa_pem(pem.as_bytes())?,
            dec: DecodingKey::from_rsa_components(&n, &e)?,
            jwks: serde_json::json!({
                "keys": [{ "kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, "n": n, "e": e }]
            }),
            kid,
        })
    }

    /// Writes a new key to `path` unless another service got there first; returns the key that
    /// is there now. Services started together (`rustendo all`) all reach this on a fresh data
    /// dir, and each must end up with the same key or their tokens fail on the others.
    fn generate(path: &std::path::Path) -> anyhow::Result<String> {
        tracing::info!("generating RSA signing key at {}", path.display());
        let key = RsaPrivateKey::new(&mut rand_core::OsRng, 2048)?;
        let pem = key.to_pkcs8_pem(LineEnding::LF)?.to_string();
        // Written in full under a unique name first, then linked into place: the link fails if
        // the key already exists, so no service ever reads a half-written file.
        let tmp = path.with_extension(format!("{}.tmp", random_token(8)));
        std::fs::write(&tmp, &pem)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        let linked = std::fs::hard_link(&tmp, path);
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Ok(()) => Ok(pem.to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(std::fs::read_to_string(path)?),
            Err(e) => Err(e.into()),
        }
    }

    /// Signs RS256 with `kid`, and `jku` when given (some titles fetch the JWK Set from it).
    pub fn sign(&self, claims: &Claims, jku: Option<&str>) -> anyhow::Result<String> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        header.jku = jku.map(str::to_string);
        Ok(jsonwebtoken::encode(&header, claims, &self.enc)?)
    }

    /// Returns the claims when the signature and expiry are valid and the token is of kind `typ`.
    pub fn verify(&self, token: &str, typ: &str) -> Option<Claims> {
        let mut v = Validation::new(Algorithm::RS256);
        v.validate_aud = false;
        let c = jsonwebtoken::decode::<Claims>(token, &self.dec, &v).ok()?.claims;
        (c.typ == typ).then_some(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_checks_kind() {
        let dir = std::env::temp_dir().join(format!("rustendo-keys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.pem");
        let keys = Keys::from_file(&path).unwrap();
        let t = keys.sign(&Claims::new("id_token", "abc", "app", 60, Some(7)), None).unwrap();
        assert_eq!(keys.verify(&t, "id_token").unwrap().pid, Some(7));
        assert!(keys.verify(&t, "baas_access").is_none());
        assert!(keys.verify(&format!("{t}x"), "id_token").is_none());
        // Reloading the saved key gives the same public key.
        assert_eq!(Keys::from_file(&path).unwrap().jwks, keys.jwks);
    }

    /// Services starting together on a fresh data dir all end up with one key.
    #[test]
    fn concurrent_first_start_shares_one_key() {
        let dir = std::env::temp_dir().join(format!("rustendo-keys-race-{}", random_token(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.pem");
        let jwks: Vec<_> = (0..4)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || Keys::from_file(&path).unwrap().jwks)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        assert!(jwks.iter().all(|j| *j == jwks[0]));
        // Only the key is left: no temp files behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }
}
