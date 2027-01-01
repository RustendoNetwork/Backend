//! NEX over WebSocket (Switch): a minimal WebSocket server for PRUDP Lite, and the service that
//! runs one Lite connection per socket.
//!
//! The game upgrades `GET /` with `Sec-WebSocket-Protocol: NEX` (its `Sec-WebSocket-Key` is the
//! literal `NEX`) and then sends one PRUDP Lite packet per binary frame. TLS is the caller's job:
//! [`Service::serve`] takes any byte stream.

use crate::lite::{ServerConn, State};
use crate::transport::{ConnectCheck, Event, Pushes};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HEADER: usize = 8192;
const MAX_FRAME: u64 = 1 << 20;
/// No traffic for this long ends the connection (the game pings about every 9 s).
const IDLE: Duration = Duration::from_secs(60);

pub fn accept_key(key: &str) -> String {
    STANDARD.encode(Sha1::digest(format!("{key}{WS_GUID}")))
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Reads the upgrade request and answers `101`. Returns false (after a 400) if it is not one.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> io::Result<bool> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEADER || s.read(&mut byte).await? == 0 {
            return Err(bad("WebSocket upgrade request too long or cut off"));
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head);
    let header = |name: &str| {
        text.lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()))
    };
    let (Some(key), true) = (header("sec-websocket-key"), text.starts_with("GET ")) else {
        s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
        return Ok(false);
    };
    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
        accept_key(&key)
    );
    if let Some(proto) = header("sec-websocket-protocol")
        && proto.split(',').any(|p| p.trim() == "NEX")
    {
        resp.push_str("Sec-WebSocket-Protocol: NEX\r\n");
    }
    resp.push_str("\r\n");
    s.write_all(resp.as_bytes()).await?;
    Ok(true)
}

pub enum Frame {
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Close,
}

/// Next data/control message; continuation frames are joined.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Frame> {
    let mut message = Vec::new();
    loop {
        let mut h = [0u8; 2];
        r.read_exact(&mut h).await?;
        let (fin, op, masked) = (h[0] & 0x80 != 0, h[0] & 0x0F, h[1] & 0x80 != 0);
        let len = match h[1] & 0x7F {
            126 => {
                let mut b = [0u8; 2];
                r.read_exact(&mut b).await?;
                u16::from_be_bytes(b) as u64
            }
            127 => {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).await?;
                u64::from_be_bytes(b)
            }
            n => n as u64,
        };
        if len > MAX_FRAME || message.len() as u64 + len > MAX_FRAME {
            return Err(bad("WebSocket frame too large"));
        }
        let mut mask = [0u8; 4];
        if masked {
            r.read_exact(&mut mask).await?;
        }
        let mut data = vec![0u8; len as usize];
        r.read_exact(&mut data).await?;
        if masked {
            data.iter_mut().enumerate().for_each(|(i, b)| *b ^= mask[i % 4]);
        }
        match op {
            0x8 => return Ok(Frame::Close),
            0x9 => return Ok(Frame::Ping(data)),
            0xA => continue, // pong
            0x0..=0x2 => {
                message.extend_from_slice(&data);
                if fin {
                    return Ok(Frame::Binary(message));
                }
            }
            _ => return Err(bad("unknown WebSocket opcode")),
        }
    }
}

/// Server frames are never masked.
pub fn frame(opcode: u8, data: &[u8]) -> Vec<u8> {
    let mut f = vec![0x80 | opcode];
    match data.len() {
        n if n < 126 => f.push(n as u8),
        n if n <= u16::MAX as usize => {
            f.push(126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    f.extend_from_slice(data);
    f
}

type Handler = dyn Fn(SocketAddr, u64, &[u8]) -> Option<Vec<u8>> + Send + Sync;
type EventHook = dyn Fn(SocketAddr, u64, Event) + Send + Sync;

/// One NEX server (auth or secure) reached over WebSocket.
pub struct Service {
    access_key: Vec<u8>,
    supported_functions: u32,
    check: Option<ConnectCheck>,
    /// (client address, account pid, message) -> reply.
    handler: Box<Handler>,
    on_event: Box<EventHook>,
    /// Where server-initiated messages for each client go.
    routes: Mutex<HashMap<SocketAddr, mpsc::UnboundedSender<Vec<u8>>>>,
}

impl Service {
    pub fn new(
        access_key: &[u8],
        supported_functions: u32,
        check: Option<ConnectCheck>,
        handler: impl Fn(SocketAddr, u64, &[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
        on_event: impl Fn(SocketAddr, u64, Event) + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Service {
            access_key: access_key.to_vec(),
            supported_functions,
            check,
            handler: Box::new(handler),
            on_event: Box::new(on_event),
            routes: Mutex::default(),
        })
    }

    /// Queues a server-initiated message for the client at `addr`, if connected. Pushed while a
    /// call is being handled, it goes out before that call's reply (as the live service does).
    pub fn push(&self, addr: SocketAddr, message: Vec<u8>) {
        if let Some(tx) = self.routes.lock().unwrap_or_else(|e| e.into_inner()).get(&addr) {
            let _ = tx.send(message);
        }
    }

    /// Delivers `pushes` (client address, message) to the matching open connection.
    pub fn route_pushes(self: &Arc<Self>, mut pushes: Pushes) {
        let me = self.clone();
        tokio::spawn(async move {
            while let Some((addr, msg)) = pushes.recv().await {
                if let Some(tx) = me.routes.lock().unwrap_or_else(|e| e.into_inner()).get(&addr) {
                    let _ = tx.send(msg);
                }
            }
        });
    }

    /// Runs one client: WebSocket upgrade, then PRUDP Lite until either side closes.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send>(self: Arc<Self>, mut stream: S, peer: SocketAddr) -> io::Result<()> {
        if !tokio::time::timeout(Duration::from_secs(10), handshake(&mut stream)).await.map_err(|_| bad("upgrade timed out"))?? {
            return Ok(());
        }
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (tx, mut pushed) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut conn = ServerConn::new(&self.access_key, self.supported_functions, self.check.clone());
        let mut established = false;
        let result = async {
            loop {
                tokio::select! {
                    f = tokio::time::timeout(IDLE, read_frame(&mut rd)) => {
                        let f = f.map_err(|_| bad("idle timeout"))??;
                        match f {
                            Frame::Close => break,
                            Frame::Ping(d) => write_within(&mut wr, &frame(0xA, &d), IDLE).await?,
                            Frame::Binary(data) => {
                                match conn.handle(&data) {
                                    Ok(true) => {
                                        established = true;
                                        self.routes.lock().unwrap_or_else(|e| e.into_inner()).insert(peer, tx.clone());
                                        (self.on_event)(peer, conn.user_pid, Event::Connected);
                                    }
                                    Ok(false) => {}
                                    Err(e) => note_dropped(peer, &format!("{e:?}")),
                                }
                                for msg in conn.take_messages() {
                                    let reply = (self.handler)(peer, conn.user_pid, &msg);
                                    while let Ok(note) = pushed.try_recv() {
                                        let _ = conn.send(&note); // notifications first
                                    }
                                    if let Some(reply) = reply {
                                        let _ = conn.send(&reply);
                                    }
                                }
                            }
                        }
                    }
                    Some(msg) = pushed.recv() => {
                        let _ = conn.send(&msg);
                    }
                }
                for p in conn.take_outgoing() {
                    write_within(&mut wr, &frame(0x2, &p), IDLE).await?;
                }
                if conn.state() == State::Closed {
                    break;
                }
            }
            io::Result::Ok(())
        }
        .await;
        if established {
            self.routes.lock().unwrap_or_else(|e| e.into_inner()).remove(&peer);
            (self.on_event)(peer, conn.user_pid, Event::Closed);
        }
        let _ = write_within(&mut wr, &frame(0x8, &[]), Duration::from_secs(5)).await;
        match result {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(()), // client went away
            other => other,
        }
    }
}

/// Writes `data`, failing after `limit`: a client that stops reading (gone without closing) would
/// otherwise hold this connection open, and the player online in their rooms, until TCP gives up.
async fn write_within<W: AsyncWrite + Unpin>(wr: &mut W, data: &[u8], limit: Duration) -> io::Result<()> {
    tokio::time::timeout(limit, wr.write_all(data)).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))?
}

/// Bad packets are dropped (the game resends); worth a note while protocols are being mapped.
fn note_dropped(peer: SocketAddr, what: &str) {
    use std::io::Write;
    // Straight to stderr, past the logger that masks addresses: the port alone tells connections apart.
    let _ = writeln!(std::io::stderr(), "nex websocket port {}: dropped packet: {what}", peer.port()); // never a panic, unlike eprintln!
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lite::{Options, Packet, lite_signature, tests::client_packet};
    use crate::prudp::{PacketType, flags};

    #[test]
    fn accept_key_matches_acnh_capture() {
        assert_eq!(accept_key("NEX"), "Awnijud3NSY+CBL2ALw8qVY9fNE=");
    }

    /// Masked client frame, as a browser or the game sends it.
    fn client_frame(data: &[u8]) -> Vec<u8> {
        let mask = [1u8, 2, 3, 4];
        let mut f = vec![0x82];
        if data.len() < 126 {
            f.push(0x80 | data.len() as u8);
        } else {
            f.push(0x80 | 126);
            f.extend_from_slice(&(data.len() as u16).to_be_bytes());
        }
        f.extend_from_slice(&mask);
        f.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        f
    }

    async fn next_packet<R: AsyncRead + Unpin>(r: &mut R) -> Packet {
        match read_frame(r).await.unwrap() {
            Frame::Binary(d) => Packet::decode(&d).unwrap().0,
            _ => panic!("expected a binary frame"),
        }
    }

    #[tokio::test]
    async fn upgrade_handshake_and_rmc_over_websocket() {
        let key = b"v43a10em";
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        let svc = Service::new(key, 5, None, |_, _, m| Some(m.iter().rev().copied().collect()), move |_, _, e| ev.lock().unwrap().push(e));
        let (client, server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(svc.serve(server, "1.2.3.4:5".parse().unwrap()));
        let (mut rd, mut wr) = tokio::io::split(client);

        wr.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: NEX\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: NEX\r\n\r\n").await.unwrap();
        let mut head = vec![0u8; 512];
        let n = rd.read(&mut head).await.unwrap();
        let head = String::from_utf8_lossy(&head[..n]).to_string();
        assert!(head.starts_with("HTTP/1.1 101") && head.contains("Sec-WebSocket-Accept: Awnijud3NSY+CBL2ALw8qVY9fNE=") && head.contains("Sec-WebSocket-Protocol: NEX"), "{head}");

        let syn = client_packet(PacketType::Syn, flags::NEED_ACK, 0, Options { supported_functions: Some(6), ..Default::default() }, &[]);
        wr.write_all(&client_frame(&syn)).await.unwrap();
        let sig = next_packet(&mut rd).await.options.connection_signature.unwrap();
        let opts = Options { supported_functions: Some(5), lite_signature: Some(lite_signature(key, &sig)), ..Default::default() };
        wr.write_all(&client_frame(&client_packet(PacketType::Connect, flags::RELIABLE | flags::NEED_ACK, 1, opts, &[]))).await.unwrap();
        assert_eq!(next_packet(&mut rd).await.kind, PacketType::Connect);

        let big: Vec<u8> = (0..300u32).map(|i| i as u8).collect(); // needs the 16-bit frame length
        wr.write_all(&client_frame(&client_packet(PacketType::Data, flags::RELIABLE | flags::NEED_ACK, 2, Options::default(), &big))).await.unwrap();
        assert_eq!(next_packet(&mut rd).await.flags, flags::ACK);
        let reply = next_packet(&mut rd).await;
        assert_eq!(reply.payload, big.iter().rev().copied().collect::<Vec<_>>());

        wr.write_all(&client_frame(&client_packet(PacketType::Disconnect, flags::RELIABLE | flags::NEED_ACK, 3, Options::default(), &[]))).await.unwrap();
        assert_eq!(next_packet(&mut rd).await.kind, PacketType::Disconnect);
        task.await.unwrap().unwrap();
        assert_eq!(*events.lock().unwrap(), [Event::Connected, Event::Closed]);
    }

    #[tokio::test]
    async fn write_to_a_client_that_stops_reading_times_out() {
        let (_client, mut server) = tokio::io::duplex(8); // nobody reads the client end
        let r = write_within(&mut server, &[0u8; 64], Duration::from_millis(50)).await;
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn rejects_non_websocket_request() {
        let svc = Service::new(b"k", 0, None, |_, _, _| None, |_, _, _| {});
        let (client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(svc.serve(server, "1.2.3.4:5".parse().unwrap()));
        let (mut rd, mut wr) = tokio::io::split(client);
        wr.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        let mut b = vec![0u8; 64];
        let n = rd.read(&mut b).await.unwrap();
        assert!(b[..n].starts_with(b"HTTP/1.1 400"));
        task.await.unwrap().unwrap();
    }
}
