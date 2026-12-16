//! NEX protocol building blocks: the little-endian NEX data stream, RMC call framing, and the
//! PRUDP v1 packet format, the PRUDP connection state machine over UDP, Kerberos tickets and
//! the auth (ticket granting) server. Secure servers and per-game protocols build on these.

pub mod auth;
pub mod datastore;
pub mod kerberos;
pub mod lite;
pub mod matchmaking;
pub mod messaging;
pub mod notification;
pub mod prudp;
pub mod ranking;
pub mod rmc;
pub mod secure;
pub mod stream;
pub mod transport;
pub mod websocket;

pub use stream::{Error, Reader, Result, Writer};
