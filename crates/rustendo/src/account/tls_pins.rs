//! `GET /api/tls-pins`: the key the game servers present, for clients that pin it instead of checking a
//! certificate chain (ACNHRecomp). They fetch it over the website's own HTTPS, which a WebPKI certificate
//! vouches for, so a replaced game-server certificate reaches them without a client update.
//!
//! The pin is the base64 SHA-256 of the leaf certificate's SubjectPublicKeyInfo, read from
//! `ACCOUNT_CERT_FILE` (the eggs give every service the one shared certificate) on every request: replacing
//! the file announces the new key at once.

use super::*;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use sha2::{Digest, Sha256};
use x509_cert::der::{Decode, Encode};

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new().route("/api/tls-pins", get(tls_pins))
}

async fn tls_pins() -> Response {
    let Some(path) = env_opt("ACCOUNT_CERT_FILE") else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "this server has no TLS certificate" }))).into_response();
    };
    match leaf_pin(&path) {
        Ok(pin) => Json(json!({ "pins": [pin] })).into_response(),
        Err(e) => {
            tracing::warn!("tls-pins: {path}: {e:#}");
            (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "the certificate could not be read" }))).into_response()
        }
    }
}

fn leaf_pin(path: &str) -> anyhow::Result<String> {
    let leaf = CertificateDer::pem_file_iter(path)?.next().ok_or_else(|| anyhow::anyhow!("no certificate"))??;
    let spki = x509_cert::Certificate::from_der(&leaf)?.tbs_certificate.subject_public_key_info.to_der()?;
    Ok(B64.encode(Sha256::digest(spki)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn pin_is_the_leaf_keys_sha256() {
        // Expected: openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/account/testdata/tls_pin_test.pem");
        assert_eq!(super::leaf_pin(path).unwrap(), "PO975Yp8ndwjxygvbDDZ+t4Aloufljtqr4w+qgH+voo=");
    }
}
