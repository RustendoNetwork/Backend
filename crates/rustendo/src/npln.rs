//! `rustendo npln`: runs the NPLN service (crates/npln, `rustendo-npln`) behind its TLS listener, with the account
//! service's id token check for sign-in.

use crate::util::{env, env_opt};
use std::sync::Arc;

pub async fn run() -> anyhow::Result<()> {
    let listen = env("NPLN_LISTEN", "[::]:8006");
    let (Some(cert), Some(key)) = (env_opt("NPLN_CERT_FILE"), env_opt("NPLN_KEY_FILE")) else {
        anyhow::bail!("npln needs NPLN_CERT_FILE and NPLN_KEY_FILE: gRPC reaches it through sni-router, encrypted");
    };
    let mut tls = crate::http::tls_config(&cert, &key)?;
    // h2 for gRPC; http/1.1 for the game's HTTP client (ghost data)
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // The account service's key (`RUSTENDO_SIGNING_KEY`, else `<data>/signing_key.pem`).
    let keys = crate::keys::Keys::load().inspect_err(|e| tracing::error!("npln auth: no signing key: {e}")).ok();
    let tcp = crate::util::bind_tcp(&listen)?;
    tracing::info!("npln listening on https://{listen} (h2), capturing every call");
    let listener = crate::http::TlsListener::new(tcp, tokio_rustls::TlsAcceptor::from(Arc::new(tls)));
    let npln = rustendo_npln::serve(listener, verifier(keys));
    // The admin tools' `/internal/*` (MKW leaderboards and ghosts): plain HTTP, like the other services' internal API.
    match (env_opt("NPLN_INTERNAL_LISTEN"), env_opt("RUSTENDO_INTERNAL_KEY")) {
        (Some(addr), Some(key)) => {
            let internal = crate::util::bind_tcp(&addr)?;
            tracing::info!("npln internal API on http://{addr}");
            let internal = async { Ok(axum::serve(internal, rustendo_npln::internal_router(key)).await?) };
            tokio::try_join!(npln, internal).map(drop)
        }
        (Some(_), None) => anyhow::bail!("NPLN_INTERNAL_LISTEN needs RUSTENDO_INTERNAL_KEY"),
        _ => npln.await,
    }
}

/// Some(account id, the token's `sub`) for an id token the account service signed.
fn verifier(keys: Option<crate::keys::Keys>) -> rustendo_npln::VerifyIdToken {
    Box::new(move |token| keys.as_ref()?.verify(token, "id_token").map(|c| c.sub))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Claims, Keys};

    #[test]
    fn only_an_id_token_is_an_account() {
        let dir = std::env::temp_dir().join(format!("rustendo-npln-verify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = Keys::from_file(&dir.join("k.pem")).unwrap();
        let id_token = keys.sign(&Claims::new("id_token", "88A55A02DA3AB07B", "app", 60, Some(1_000_001)), None).unwrap();
        let access = keys.sign(&Claims::new("baas_access", "88a55a02da3ab07b", "app", 60, Some(1)), None).unwrap();
        let verify = verifier(Some(keys));
        assert_eq!(verify(&id_token).as_deref(), Some("88A55A02DA3AB07B"));
        assert_eq!(verify(&access), None);
        assert_eq!(verify("a.b.c"), None);
        assert_eq!(verifier(None)(&id_token), None, "no key, no accounts");
        let _ = std::fs::remove_dir_all(dir);
    }
}
