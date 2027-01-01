use crate::{net::ConnLimits, util::env_opt};
use axum::{
    Json, Router,
    extract::connect_info::Connected,
    http::StatusCode,
    response::{IntoResponse, Response},
    serve::IncomingStream,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

/// Serves `app` on `addr`, over TLS when `{prefix}_CERT_FILE` and `{prefix}_KEY_FILE` are set.
/// Services behind the SNI router must use TLS: the router forwards the encrypted stream as is.
pub async fn serve(name: &str, app: Router, addr: String, prefix: &str) -> anyhow::Result<()> {
    let addr: SocketAddr = addr.parse()?;
    let app = app.into_make_service_with_connect_info::<PeerAddr>();
    let cert = env_opt(&format!("{prefix}_CERT_FILE"));
    let key = env_opt(&format!("{prefix}_KEY_FILE"));
    let tcp = crate::util::bind_tcp(&addr.to_string())?;
    match (cert, key) {
        (Some(cert), Some(key)) => {
            tracing::info!("{name} listening on https://{addr}");
            axum::serve(TlsListener::new(tcp, tls_acceptor(&cert, &key)?), app).await?;
        }
        _ => {
            tracing::info!("{name} listening on http://{addr} (no TLS: set {prefix}_CERT_FILE/{prefix}_KEY_FILE)");
            axum::serve(tcp, app).await?;
        }
    }
    Ok(())
}

/// TLS server setup from a PEM certificate chain and key.
pub fn tls_acceptor(cert: &str, key: &str) -> anyhow::Result<TlsAcceptor> {
    Ok(TlsAcceptor::from(Arc::new(tls_config(cert, key)?)))
}

/// The server config behind `tls_acceptor`, for a service that sets more (npln: ALPN h2).
pub fn tls_config(cert: &str, key: &str) -> anyhow::Result<rustls::ServerConfig> {
    let certs = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, PrivateKeyDer::from_pem_file(key)?)?)
}

/// Client address, available to handlers as `ConnectInfo<PeerAddr>` on plain and TLS listeners.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

impl Connected<IncomingStream<'_, TcpListener>> for PeerAddr {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        PeerAddr(*stream.remote_addr())
    }
}

impl Connected<IncomingStream<'_, TlsListener>> for PeerAddr {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Self {
        PeerAddr(*stream.remote_addr())
    }
}

/// Accepts TCP and runs each TLS handshake in its own task, so a slow or stalled client never
/// holds up the others; finished connections are handed to axum through a channel.
pub struct TlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    addr: SocketAddr,
}

/// TLS handshakes under way at once, in all and for one client: an idle connection holds its place for 10 seconds.
const MAX_TLS_HANDSHAKES: usize = 4096;
const MAX_TLS_HANDSHAKES_PER_CLIENT: usize = 64;

impl TlsListener {
    pub fn new(tcp: TcpListener, acceptor: TlsAcceptor) -> Self {
        let addr = tcp.local_addr().expect("bound listener has an address");
        let (tx, rx) = mpsc::channel(64);
        let limit = ConnLimits::new(&format!("TLS handshakes on {addr}"), MAX_TLS_HANDSHAKES, MAX_TLS_HANDSHAKES_PER_CLIENT, Vec::new());
        tokio::spawn(async move {
            loop {
                let (sock, peer) = match tcp.accept().await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!("accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Some(permit) = limit.try_acquire(peer.ip()) else { continue };
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(sock)).await {
                        Ok(Ok(tls)) => drop(tx.send((tls, peer)).await),
                        Ok(Err(e)) => tracing::debug!("TLS handshake from {peer}: {e}"),
                        Err(_) => tracing::debug!("TLS handshake from {peer}: timed out"),
                    }
                });
            }
        });
        TlsListener { rx, addr }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        self.rx.recv().await.expect("TLS accept loop never stops")
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.addr)
    }
}

/// JSON error response: `{"error": "..."}` (with `required_scope` and `WWW-Authenticate` on `insufficient_scope`).
pub struct ApiError(pub StatusCode, pub String, pub Option<String>);

pub type ApiResult<T> = Result<T, ApiError>;

pub fn err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(status, msg.into(), None)
}

/// `scope` is empty on routes no scope opens (website only): nothing to ask for, so none is named.
pub fn insufficient_scope(scope: &str) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "insufficient_scope".into(), (!scope.is_empty()).then(|| scope.to_owned()))
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Some(scope) = self.2 {
            let safe_scope: String = scope.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
            let body = serde_json::json!({ "error": self.1, "required_scope": safe_scope });
            let hdr = format!("Bearer error=\"insufficient_scope\", scope=\"{safe_scope}\"");
            return (self.0, [(axum::http::header::WWW_AUTHENTICATE, hdr)], Json(body)).into_response();
        }
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        tracing::error!("internal error: {:#}", e.into());
        err(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

/// Extracts the token from an `Authorization: Bearer <token>` header.
pub fn bearer(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")
}
