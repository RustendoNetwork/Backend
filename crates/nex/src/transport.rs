//! PRUDP v1 connection state machine, plus a small tokio UDP server and client around it.
//!
//! [`Connection`] does no I/O: feed it datagrams with [`Connection::handle`], drive timers with
//! [`Connection::tick`], and send what [`Connection::poll_transmit`] returns. That keeps the
//! protocol logic testable with simulated loss and a fake clock.
//!
//! Handshake: client SYN, server SYN+ACK carrying the server's connection signature, client
//! CONNECT carrying its own signature (and, for secure servers, the ticket), server CONNECT+ACK.
//! Every packet is signed with the connection signature the *peer* handed out, so each side
//! checks incoming packets against its own. SYN packets use an empty signature.
//!
//! After the handshake, messages travel on reliable substream 0: each packet gets the next
//! sequence id, the peer ACKs it, and unacked packets are resent every second. Messages larger
//! than [`MAX_FRAGMENT`] are split; every fragment but the last carries `fragment_id` 1, 2, ...
//! and the last carries 0.
//!
//! Secure servers pass a [`ConnectCheck`]: it validates the ticket in the CONNECT payload and
//! supplies the session key, which from then on is part of every packet signature except
//! SYN/CONNECT and their ACKs (shortcut: that split is from public notes, unchecked).

use crate::kerberos::Rc4;
use crate::prudp::{Options, Packet, PacketType, Signer, flags};
use std::sync::atomic::{AtomicBool, Ordering};
use crate::stream::{Error, Reader, Result, Writer};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Port byte = stream type << 4 | port. Stream type 10 is RVSecure, used by every NEX server.
pub const SERVER_PORT: u8 = 0xA1;
pub const CLIENT_PORT: u8 = 0xAF;
/// shortcut: fixed payload size per packet, not negotiated with the peer. Keeps datagrams under
/// a 1400-byte path MTU; raise it only after checking what retail clients accept.
pub const MAX_FRAGMENT: usize = 1300;
/// Largest reassembled message accepted; a peer sending more is disconnected.
pub const MAX_MESSAGE: usize = 1 << 20;
/// shortcut: fixed retransmit timer, no RTT estimate. Fine on LAN and typical internet paths.
const RETRANSMIT_AFTER: Duration = Duration::from_secs(1);
const MAX_RETRIES: u32 = 10;
const PING_AFTER: Duration = Duration::from_secs(5);
const DEAD_AFTER: Duration = Duration::from_secs(30);
/// Out-of-order packets kept per connection; later ones are dropped and resent by the peer.
const REORDER_WINDOW: u16 = 256;
/// shortcut: value a client advertises when it has none to echo (PRUDP v1 minor version 4).
const SUPPORTED_FUNCTIONS: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Server waiting for SYN / CONNECT.
    Listening,
    /// Client sent SYN.
    SynSent,
    /// Client sent CONNECT.
    Connecting,
    Connected,
    /// DISCONNECT sent, waiting for its ACK.
    Closing,
    Closed,
}

/// What a secure server learned from a valid CONNECT.
pub struct Accept {
    /// CONNECT+ACK payload (the ticket check answer).
    pub reply: Vec<u8>,
    pub session_key: Vec<u8>,
    pub user_pid: u64,
}

/// Checks a CONNECT payload; `None` refuses the connection.
pub type ConnectCheck = Arc<dyn Fn(&[u8]) -> Option<Accept> + Send + Sync>;

struct Pending {
    kind: PacketType,
    seq: u16,
    bytes: Vec<u8>,
    sent: Instant,
    retries: u32,
}

pub struct Connection {
    signer: Arc<Signer>,
    state: State,
    local_port: u8,
    remote_port: u8,
    session_id: u8,
    own_signature: [u8; 16],
    peer_signature: Vec<u8>,
    /// Empty on the auth server; the secure server sets it from the ticket.
    pub session_key: Vec<u8>,
    supported_functions: u32,
    /// Last reliable sequence id used.
    send_seq: u16,
    recv_next: u16,
    ping_seq: u16,
    next_fragment: u8,
    unacked: Vec<Pending>,
    reorder: HashMap<u16, Packet>,
    fragments: Vec<u8>,
    inbox: VecDeque<Vec<u8>>,
    outbox: VecDeque<Vec<u8>>,
    last_recv: Instant,
    next_ping: Instant,
    /// Client: payload sent in CONNECT. Server: payload received in CONNECT.
    pub connect_payload: Vec<u8>,
    /// Payload of the CONNECT+ACK: sent (server) or received (client).
    pub connect_reply: Vec<u8>,
    /// Account the ticket belongs to; 0 on servers without a [`ConnectCheck`].
    pub user_pid: u64,
    check: Option<ConnectCheck>,
    /// RC4 streams for reliable DATA payloads, made on first use (by then the session key, if
    /// any, is known).
    cipher_send: Option<Rc4>,
    cipher_recv: Option<Rc4>,
}

/// Key for payload encryption before a session key exists (the auth server).
const DEFAULT_PAYLOAD_KEY: &[u8] = b"CD&ML";
static PAYLOAD_RC4: AtomicBool = AtomicBool::new(true);

/// Turns RC4 encryption of reliable DATA payloads on or off for every connection.
/// shortcut: on by default as public NEX notes describe; unconfirmed for Switch titles.
pub fn set_payload_encryption(on: bool) {
    PAYLOAD_RC4.store(on, Ordering::Relaxed);
}

/// `a` is at or after `b` in wrapping u16 sequence order.
fn not_before(a: u16, b: u16) -> bool {
    a.wrapping_sub(b) < 0x8000
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS random source unavailable");
    b
}

/// Packet type of an encoded packet, read without checking its signature.
fn peek_kind(buf: &[u8]) -> Option<PacketType> {
    PacketType::try_from(*buf.get(8)? as u16 & 0xF).ok()
}

impl Connection {
    fn new(signer: Arc<Signer>, now: Instant, state: State, local_port: u8, remote_port: u8) -> Self {
        Connection {
            signer,
            state,
            local_port,
            remote_port,
            session_id: random::<1>()[0],
            own_signature: random(),
            peer_signature: Vec::new(),
            session_key: Vec::new(),
            supported_functions: SUPPORTED_FUNCTIONS,
            send_seq: 0,
            recv_next: 1,
            ping_seq: 0,
            next_fragment: 1,
            unacked: Vec::new(),
            reorder: HashMap::new(),
            fragments: Vec::new(),
            inbox: VecDeque::new(),
            outbox: VecDeque::new(),
            last_recv: now,
            next_ping: now + PING_AFTER,
            connect_payload: Vec::new(),
            connect_reply: Vec::new(),
            user_pid: 0,
            check: None,
            cipher_send: None,
            cipher_recv: None,
        }
    }

    /// Encrypts (sending) or decrypts (receiving) a reliable DATA payload in stream order.
    fn crypt(&mut self, sending: bool, data: &mut [u8]) {
        if !PAYLOAD_RC4.load(Ordering::Relaxed) {
            return;
        }
        let key = if self.session_key.is_empty() { DEFAULT_PAYLOAD_KEY.to_vec() } else { self.session_key.clone() };
        let cipher = if sending { &mut self.cipher_send } else { &mut self.cipher_recv };
        cipher.get_or_insert_with(|| Rc4::new(&key)).apply(data);
    }

    pub fn server(signer: Arc<Signer>, now: Instant) -> Self {
        Self::new(signer, now, State::Listening, SERVER_PORT, CLIENT_PORT)
    }

    /// Server that only accepts a CONNECT whose payload `check` approves.
    pub fn secure_server(signer: Arc<Signer>, now: Instant, check: ConnectCheck) -> Self {
        let mut c = Self::server(signer, now);
        c.check = Some(check);
        c
    }

    /// SYN, CONNECT and their ACKs are signed without the session key.
    fn signing_key(&self, kind: PacketType) -> &[u8] {
        if matches!(kind, PacketType::Syn | PacketType::Connect) { &[] } else { &self.session_key }
    }

    /// Starts the handshake; `connect_payload` goes in the CONNECT packet (ticket data for a
    /// secure server, empty for the auth server).
    pub fn client(signer: Arc<Signer>, now: Instant, connect_payload: Vec<u8>) -> Self {
        let mut c = Self::new(signer, now, State::SynSent, CLIENT_PORT, SERVER_PORT);
        c.connect_payload = connect_payload;
        let options = Options {
            supported_functions: Some(SUPPORTED_FUNCTIONS),
            connection_signature: Some([0; 16]),
            max_substream_id: Some(0),
            ..Default::default()
        };
        c.send_reliable(PacketType::Syn, flags::NEED_ACK, 0, options, Vec::new(), now);
        c
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Server side: a CONNECT was accepted at some point (it may have closed since).
    pub fn established(&self) -> bool {
        !self.peer_signature.is_empty()
    }

    /// Next datagram to send to the peer.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.outbox.pop_front()
    }

    /// Next complete message received from the peer.
    pub fn recv(&mut self) -> Option<Vec<u8>> {
        self.inbox.pop_front()
    }

    /// Queues `message` for reliable delivery, split into fragments as needed.
    pub fn send(&mut self, message: &[u8], now: Instant) -> Result<()> {
        if self.state != State::Connected {
            return Err(Error::Invalid("PRUDP connection is not open"));
        }
        let mut chunks: Vec<&[u8]> = message.chunks(MAX_FRAGMENT).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let last = chunks.len() - 1;
        for (i, chunk) in chunks.into_iter().enumerate() {
            let fragment_id = if i == last {
                0
            } else {
                let id = self.next_fragment;
                self.next_fragment = id.checked_add(1).unwrap_or(1);
                id
            };
            self.send_seq = self.send_seq.wrapping_add(1);
            let options = Options { fragment_id: Some(fragment_id), ..Default::default() };
            let f = flags::RELIABLE | flags::NEED_ACK | flags::HAS_SIZE;
            let mut payload = chunk.to_vec();
            self.crypt(true, &mut payload);
            self.send_reliable(PacketType::Data, f, self.send_seq, options, payload, now);
        }
        self.next_fragment = 1;
        Ok(())
    }

    /// Sends DISCONNECT; the state becomes Closed once the peer ACKs it or retries run out.
    pub fn close(&mut self, now: Instant) {
        match self.state {
            State::Connected => {
                self.send_seq = self.send_seq.wrapping_add(1);
                let f = flags::RELIABLE | flags::NEED_ACK;
                self.send_reliable(PacketType::Disconnect, f, self.send_seq, Options::default(), Vec::new(), now);
                self.state = State::Closing;
            }
            State::Closing | State::Closed => {}
            _ => self.state = State::Closed,
        }
    }

    /// Resends unacked packets, pings an idle peer and drops a dead one. Call every ~100 ms.
    pub fn tick(&mut self, now: Instant) {
        if self.state == State::Closed {
            return;
        }
        if now.duration_since(self.last_recv) >= DEAD_AFTER {
            self.state = State::Closed;
            return;
        }
        for p in &mut self.unacked {
            if now.duration_since(p.sent) >= RETRANSMIT_AFTER {
                if p.retries >= MAX_RETRIES {
                    self.state = State::Closed;
                    return;
                }
                p.retries += 1;
                p.sent = now;
                self.outbox.push_back(p.bytes.clone());
            }
        }
        if self.state == State::Connected && now >= self.next_ping {
            self.ping_seq = self.ping_seq.wrapping_add(1);
            let p = self.packet(PacketType::Ping, flags::NEED_ACK, self.ping_seq, Options::default(), Vec::new());
            self.emit(&p);
            self.next_ping = now + PING_AFTER;
        }
    }

    /// Handles one datagram (which may hold several packets).
    pub fn handle(&mut self, datagram: &[u8], now: Instant) -> Result<()> {
        let mut rest = datagram;
        while !rest.is_empty() {
            let own = self.own_signature;
            let kind = peek_kind(rest).unwrap_or(PacketType::Data);
            let signature: &[u8] = if kind == PacketType::Syn { &[] } else { &own };
            let (p, used) = Packet::decode(rest, &self.signer, self.signing_key(kind), signature)?;
            rest = &rest[used..];
            self.last_recv = now;
            self.next_ping = now + PING_AFTER;
            self.on_packet(p, now)?;
        }
        Ok(())
    }

    fn on_packet(&mut self, p: Packet, now: Instant) -> Result<()> {
        if self.state == State::Closed {
            return Ok(());
        }
        if p.flags & flags::MULTI_ACK != 0 {
            let (base, extra) = decode_multi_ack(&p.payload)?;
            self.unacked.retain(|u| {
                !(u.kind == PacketType::Data && (not_before(base, u.seq) || extra.contains(&u.seq)))
            });
            return Ok(());
        }
        if p.flags & flags::ACK != 0 {
            self.on_ack(&p, now);
            return Ok(());
        }
        match p.kind {
            PacketType::Syn if self.state == State::Listening => {
                self.remote_port = p.source;
                self.supported_functions = p.options.supported_functions.unwrap_or(SUPPORTED_FUNCTIONS);
                let options = Options {
                    supported_functions: Some(self.supported_functions),
                    connection_signature: Some(self.own_signature),
                    max_substream_id: Some(0),
                    ..Default::default()
                };
                self.ack_with(&p, options, Vec::new());
            }
            PacketType::Connect if matches!(self.state, State::Listening | State::Connected) => {
                let mut accepted = None;
                if self.state == State::Listening {
                    let Some(sig) = p.options.connection_signature else {
                        return Err(Error::Invalid("CONNECT without connection signature"));
                    };
                    if let Some(check) = &self.check {
                        // No reply to a refused CONNECT: the client times out.
                        accepted = Some(check(&p.payload).ok_or(Error::Invalid("CONNECT ticket refused"))?);
                    }
                    self.peer_signature = sig.to_vec();
                    // shortcut: echoes the client's session id; check against a capture.
                    self.session_id = p.session_id;
                    self.recv_next = p.sequence_id.wrapping_add(1);
                    self.connect_payload = p.payload.clone();
                    self.state = State::Connected;
                }
                if let Some(a) = &accepted {
                    self.connect_reply = a.reply.clone();
                }
                // shortcut: CONNECT+ACK options not yet checked against a capture.
                let options = Options {
                    supported_functions: Some(self.supported_functions),
                    connection_signature: Some([0; 16]),
                    max_substream_id: Some(0),
                    ..Default::default()
                };
                let reply = self.connect_reply.clone();
                self.ack_with(&p, options, reply); // resent as-is for a retransmitted CONNECT
                if let Some(a) = accepted {
                    self.session_key = a.session_key;
                    self.user_pid = a.user_pid;
                }
            }
            PacketType::Ping if p.flags & flags::NEED_ACK != 0 => self.ack_with(&p, Options::default(), Vec::new()),
            PacketType::Disconnect if self.state != State::Listening => {
                // shortcut: one ACK; retail servers are said to send it several times.
                self.ack_with(&p, Options::default(), Vec::new());
                self.state = State::Closed;
            }
            PacketType::Data if self.state == State::Connected => self.on_data(p)?,
            _ => {} // out-of-state packet: ignore
        }
        Ok(())
    }

    fn on_ack(&mut self, p: &Packet, now: Instant) {
        self.unacked.retain(|u| !(u.kind == p.kind && u.seq == p.sequence_id));
        match (p.kind, self.state) {
            (PacketType::Syn, State::SynSent) => {
                let Some(sig) = p.options.connection_signature else { return };
                self.peer_signature = sig.to_vec();
                self.remote_port = p.source;
                self.supported_functions = p.options.supported_functions.unwrap_or(SUPPORTED_FUNCTIONS);
                self.state = State::Connecting;
                self.send_seq = 1;
                let options = Options {
                    supported_functions: Some(self.supported_functions),
                    connection_signature: Some(self.own_signature),
                    max_substream_id: Some(0),
                    ..Default::default()
                };
                let f = flags::RELIABLE | flags::NEED_ACK;
                let payload = self.connect_payload.clone();
                self.send_reliable(PacketType::Connect, f, 1, options, payload, now);
            }
            (PacketType::Connect, State::Connecting) => {
                self.connect_reply = p.payload.clone();
                self.state = State::Connected;
            }
            (PacketType::Disconnect, State::Closing) => self.state = State::Closed,
            _ => {}
        }
    }

    fn on_data(&mut self, p: Packet) -> Result<()> {
        if p.flags & flags::RELIABLE == 0 {
            // shortcut: unreliable data is delivered as-is, without its own sequence check.
            self.inbox.push_back(p.payload);
            return Ok(());
        }
        let ahead = p.sequence_id.wrapping_sub(self.recv_next);
        if ahead >= REORDER_WINDOW && not_before(p.sequence_id, self.recv_next) {
            return Ok(()); // too far ahead: no ACK, the peer resends later
        }
        if p.flags & flags::NEED_ACK != 0 {
            self.ack_with(&p, Options::default(), Vec::new());
        }
        if !not_before(p.sequence_id, self.recv_next) {
            return Ok(()); // duplicate of a delivered packet; the ACK above was all it needed
        }
        self.reorder.insert(p.sequence_id, p);
        while let Some(mut p) = self.reorder.remove(&self.recv_next) {
            self.recv_next = self.recv_next.wrapping_add(1);
            self.crypt(false, &mut p.payload); // in sequence order, matching the sender's stream
            self.fragments.extend_from_slice(&p.payload);
            if self.fragments.len() > MAX_MESSAGE {
                self.state = State::Closed;
                return Err(Error::Invalid("PRUDP message too large"));
            }
            if p.options.fragment_id.unwrap_or(0) == 0 {
                self.inbox.push_back(std::mem::take(&mut self.fragments));
            }
        }
        Ok(())
    }

    fn packet(&self, kind: PacketType, flags: u16, seq: u16, options: Options, payload: Vec<u8>) -> Packet {
        Packet {
            source: self.local_port,
            destination: self.remote_port,
            kind,
            flags,
            session_id: self.session_id,
            substream_id: 0,
            sequence_id: seq,
            options,
            payload,
        }
    }

    fn emit(&mut self, p: &Packet) -> Vec<u8> {
        let signature: &[u8] = if p.kind == PacketType::Syn { &[] } else { &self.peer_signature };
        let bytes = p.encode(&self.signer, self.signing_key(p.kind), signature);
        self.outbox.push_back(bytes.clone());
        bytes
    }

    fn ack_with(&mut self, to: &Packet, options: Options, payload: Vec<u8>) {
        let p = self.packet(to.kind, flags::ACK, to.sequence_id, options, payload);
        self.emit(&p);
    }

    fn send_reliable(&mut self, kind: PacketType, flags: u16, seq: u16, options: Options, payload: Vec<u8>, now: Instant) {
        let p = self.packet(kind, flags, seq, options, payload);
        let bytes = self.emit(&p);
        self.unacked.push(Pending { kind, seq, bytes, sent: now, retries: 0 });
    }
}

/// shortcut: MULTI_ACK payload as u8 substream id, u8 extra count, u16 base sequence id (every
/// id up to and including it is acked), then the extra u16 ids. Unchecked against a capture.
pub fn encode_multi_ack(base: u16, extra: &[u16]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(0).u8(extra.len() as u8).u16(base);
    for &id in extra {
        w.u16(id);
    }
    w.0
}

fn decode_multi_ack(payload: &[u8]) -> Result<(u16, Vec<u16>)> {
    let mut r = Reader::new(payload);
    let _substream = r.u8()?;
    let n = r.u8()?;
    let base = r.u16()?;
    let extra = (0..n).map(|_| r.u16()).collect::<Result<_>>()?;
    Ok((base, extra))
}

async fn flush(socket: &UdpSocket, addr: SocketAddr, conn: &mut Connection) {
    while let Some(d) = conn.poll_transmit() {
        // UDP send errors are transient (buffer full, ICMP unreachable); retransmit covers them.
        let _ = socket.send_to(&d, addr).await;
    }
}

/// Serves PRUDP on `socket`. Each complete message goes to `handler` with the client's address
/// and its connection (for `connect_payload`, `session_key`); the reply, if any, is sent back
/// on the same connection.
///
/// A SYN from an address that already has an open connection (client restarted) starts a
/// separate pending connection. It replaces the old one only once its CONNECT checks out, which
/// proves the sender received our SYN+ACK: SYNs are unsigned and easy to spoof, so a forged SYN
/// alone must not be able to tear down a live connection.
///
/// shortcut: one connection is created per SYN source address and kept until it times out
/// (30 s), so SYN floods cost memory. Upgrade to stateless SYN cookies (derive the connection
/// signature from the address with a secret) if that becomes a problem.
pub async fn serve(
    socket: UdpSocket,
    access_key: &[u8],
    handler: impl Fn(SocketAddr, &Connection, &[u8]) -> Option<Vec<u8>>,
) -> std::io::Result<()> {
    serve_with(socket, access_key, None, handler, |_, _, _| {}, None).await
}

/// Messages the server sends on its own (not as a reply): (client address, message). Each is
/// delivered reliably on that client's connection; one for an unknown address is dropped.
pub type Pushes = tokio::sync::mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>;

/// Waits for the next push; never resolves without a queue.
async fn next_push(pushes: &mut Option<Pushes>) -> Option<(SocketAddr, Vec<u8>)> {
    match pushes {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// A connection opened (handshake done) or went away (DISCONNECT, timeout, or replaced by a
/// reconnect from the same address).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Connected,
    Closed,
}

/// [`serve`], with every connection's CONNECT checked by `check` (secure servers), and
/// `on_event` told when connections open and close. Closed is reported only for connections
/// that reached Connected, and exactly once. Messages from `pushes` go out after any reply the
/// handler is sending.
pub async fn serve_with(
    socket: UdpSocket,
    access_key: &[u8],
    check: Option<ConnectCheck>,
    handler: impl Fn(SocketAddr, &Connection, &[u8]) -> Option<Vec<u8>>,
    on_event: impl Fn(SocketAddr, &Connection, Event),
    mut pushes: Option<Pushes>,
) -> std::io::Result<()> {
    let closed = |addr, c: &Connection| {
        if c.established() {
            on_event(addr, c, Event::Closed);
        }
    };
    let signer = Arc::new(Signer::new(access_key));
    let new_conn = |now| match &check {
        Some(c) => Connection::secure_server(signer.clone(), now, c.clone()),
        None => Connection::server(signer.clone(), now),
    };
    let mut conns: HashMap<SocketAddr, Connection> = HashMap::new();
    let mut pending: HashMap<SocketAddr, Connection> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut buf = vec![0u8; 65536];
    loop {
        tokio::select! {
            r = socket.recv_from(&mut buf) => {
                let (n, addr) = match r {
                    Ok(v) => v,
                    // Windows reports an earlier ICMP port-unreachable as ConnectionReset here.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e),
                };
                let (data, now, kind) = (&buf[..n], Instant::now(), peek_kind(&buf[..n]));
                let live = conns.get(&addr).is_some_and(|c| c.state() != State::Listening);
                if live && kind == Some(PacketType::Syn) {
                    let p = pending.entry(addr).or_insert_with(|| new_conn(now));
                    let _ = p.handle(data, now);
                    flush(&socket, addr, p).await;
                    continue;
                }
                // A CONNECT signed for the old connection fails here and falls through to it.
                if kind == Some(PacketType::Connect)
                    && let Some(p) = pending.get_mut(&addr)
                    && p.handle(data, now).is_ok()
                {
                    flush(&socket, addr, p).await;
                    if p.state() == State::Connected {
                        if let Some(old) = conns.insert(addr, pending.remove(&addr).unwrap()) {
                            closed(addr, &old);
                        }
                        on_event(addr, &conns[&addr], Event::Connected);
                    }
                    continue;
                }
                let conn = match conns.entry(addr) {
                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        if kind != Some(PacketType::Syn) {
                            continue;
                        }
                        e.insert(new_conn(now))
                    }
                };
                let was_connected = conn.state() == State::Connected;
                // Even on an error, packets before the bad one were applied: check state below.
                let _ = conn.handle(data, now);
                if !was_connected && conn.state() == State::Connected {
                    on_event(addr, conn, Event::Connected);
                }
                while let Some(msg) = conn.recv() {
                    if let Some(reply) = handler(addr, conn, &msg) {
                        let _ = conn.send(&reply, now);
                    }
                }
                flush(&socket, addr, conn).await;
                if conn.state() == State::Closed {
                    closed(addr, &conns.remove(&addr).unwrap());
                }
            }
            Some((addr, msg)) = next_push(&mut pushes) => {
                if let Some(conn) = conns.get_mut(&addr) {
                    let _ = conn.send(&msg, Instant::now()); // fails only if not connected
                    flush(&socket, addr, conn).await;
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                for (addr, conn) in conns.iter_mut().chain(pending.iter_mut()) {
                    conn.tick(now);
                    flush(&socket, *addr, conn).await;
                }
                let gone: Vec<SocketAddr> = conns.iter().filter(|(_, c)| c.state() == State::Closed).map(|(a, _)| *a).collect();
                for addr in gone {
                    closed(addr, &conns.remove(&addr).unwrap());
                }
                pending.retain(|_, c| c.state() != State::Closed);
            }
        }
    }
}

/// Minimal PRUDP client: one connection on a socket already `connect`ed to the server.
pub struct Client {
    socket: UdpSocket,
    conn: Connection,
    buf: Vec<u8>,
}

impl Client {
    pub async fn connect(socket: UdpSocket, access_key: &[u8], connect_payload: Vec<u8>) -> std::io::Result<Self> {
        let conn = Connection::client(Arc::new(Signer::new(access_key)), Instant::now(), connect_payload);
        let mut c = Client { socket, conn, buf: vec![0u8; 65536] };
        c.pump_until(|c| c.state() == State::Connected).await?;
        Ok(c)
    }

    /// Connects to a secure server: `ticket_payload` goes in CONNECT, and `session_key` (from
    /// the ticket) signs everything after it. Returns the server's CONNECT+ACK payload too.
    pub async fn connect_secure(socket: UdpSocket, access_key: &[u8], ticket_payload: Vec<u8>, session_key: Vec<u8>) -> std::io::Result<(Self, Vec<u8>)> {
        let conn = Connection::client(Arc::new(Signer::new(access_key)), Instant::now(), ticket_payload);
        let mut c = Client { socket, conn, buf: vec![0u8; 65536] };
        c.pump_until(|c| {
            let up = c.state() == State::Connected;
            if up {
                c.session_key = session_key.clone();
            }
            up
        })
        .await?;
        let reply = c.conn.connect_reply.clone();
        Ok((c, reply))
    }

    /// Sends `message` and waits for the next message from the server.
    pub async fn request(&mut self, message: &[u8]) -> std::io::Result<Vec<u8>> {
        self.conn.send(message, Instant::now()).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        let mut reply = None;
        self.pump_until(|c| {
            reply = c.recv();
            reply.is_some()
        })
        .await?;
        Ok(reply.unwrap())
    }

    /// Waits for the next message from the server, such as a notification.
    pub async fn next_message(&mut self) -> std::io::Result<Vec<u8>> {
        let mut msg = None;
        self.pump_until(|c| {
            msg = c.recv();
            msg.is_some()
        })
        .await?;
        Ok(msg.unwrap())
    }

    pub async fn close(mut self) -> std::io::Result<()> {
        self.conn.close(Instant::now());
        self.pump_until(|c| c.state() == State::Closed).await
    }

    async fn pump_until(&mut self, mut done: impl FnMut(&mut Connection) -> bool) -> std::io::Result<()> {
        loop {
            while let Some(d) = self.conn.poll_transmit() {
                let _ = self.socket.send(&d).await;
            }
            if done(&mut self.conn) {
                return Ok(());
            }
            if self.conn.state() == State::Closed {
                return Err(std::io::ErrorKind::ConnectionAborted.into());
            }
            let r = tokio::time::timeout(Duration::from_millis(100), self.socket.recv(&mut self.buf)).await;
            let now = Instant::now();
            if let Ok(Ok(n)) = r {
                let _ = self.conn.handle(&self.buf[..n], now);
            }
            self.conn.tick(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"6f599f81";

    /// Moves every queued datagram from `from` to `to`, dropping those `drop` picks.
    fn deliver(from: &mut Connection, to: &mut Connection, now: Instant, drop: &mut impl FnMut() -> bool) {
        while let Some(d) = from.poll_transmit() {
            if !drop() {
                to.handle(&d, now).unwrap();
            }
        }
    }

    /// Runs both sides with a fake clock until `done` or 60 simulated seconds pass.
    fn run(c: &mut Connection, s: &mut Connection, mut drop: impl FnMut() -> bool, mut done: impl FnMut(&mut Connection, &mut Connection) -> bool) {
        let start = Instant::now();
        for step in 0..600 {
            let now = start + Duration::from_millis(100 * step);
            c.tick(now);
            s.tick(now);
            deliver(c, s, now, &mut drop);
            deliver(s, c, now, &mut drop);
            if done(c, s) {
                return;
            }
        }
        panic!("did not finish: client {:?}, server {:?}", c.state(), s.state());
    }

    fn pair(drop: impl FnMut() -> bool) -> (Connection, Connection) {
        let signer = Arc::new(Signer::new(KEY));
        let now = Instant::now();
        let mut c = Connection::client(signer.clone(), now, b"ticket".to_vec());
        let mut s = Connection::server(signer, now);
        run(&mut c, &mut s, drop, |c, s| c.state() == State::Connected && s.state() == State::Connected);
        assert_eq!(s.connect_payload, b"ticket");
        (c, s)
    }

    /// Drops every `n`th datagram.
    fn lossy(n: u32) -> impl FnMut() -> bool {
        let mut i = 0;
        move || {
            i += 1;
            i % n == 0
        }
    }

    #[test]
    fn reliable_delivery_in_order_with_drops() {
        let (mut c, mut s) = pair(lossy(3));
        let now = Instant::now();
        for i in 0..20u8 {
            c.send(&[i; 10], now).unwrap();
        }
        let mut got = Vec::new();
        run(&mut c, &mut s, lossy(3), |c, s| {
            got.extend(std::iter::from_fn(|| s.inbox.pop_front()));
            got.len() == 20 && c.unacked.is_empty()
        });
        assert_eq!(got, (0..20u8).map(|i| vec![i; 10]).collect::<Vec<_>>());
    }

    #[test]
    fn fragmented_message_reassembly() {
        let (mut c, mut s) = pair(|| false);
        let big: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        s.send(&big, Instant::now()).unwrap();
        assert_eq!(s.outbox.len(), 4); // 1300 * 3 + 1100
        run(&mut c, &mut s, lossy(4), |c, _| !c.inbox.is_empty());
        assert_eq!(c.recv().unwrap(), big);
        assert!(c.recv().is_none());
    }

    #[test]
    fn payloads_are_encrypted_on_the_wire() {
        let (mut c, mut s) = pair(|| false);
        let now = Instant::now();
        c.send(b"secret-hello", now).unwrap();
        c.send(b"secret-hello", now).unwrap();
        let wire: Vec<Vec<u8>> = std::iter::from_fn(|| c.poll_transmit()).collect();
        let tail = |d: &Vec<u8>| d[d.len() - 12..].to_vec();
        assert!(wire.iter().all(|d| !d.windows(12).any(|w| w == b"secret-hello")), "plaintext on the wire");
        assert_ne!(tail(&wire[0]), tail(&wire[1]), "one continuing stream, not the same bytes twice");
        for d in &wire {
            s.handle(d, now).unwrap();
        }
        assert_eq!((s.recv().unwrap(), s.recv().unwrap()), (b"secret-hello".to_vec(), b"secret-hello".to_vec()));
    }

    #[test]
    fn multi_ack_clears_pending() {
        let (mut c, s) = pair(|| false);
        let now = Instant::now();
        for _ in 0..3 {
            c.send(b"x", now).unwrap();
        }
        c.outbox.clear(); // lost on the way
        let seqs: Vec<u16> = c.unacked.iter().map(|p| p.seq).collect();
        let mut ack = s.packet(PacketType::Data, flags::ACK | flags::MULTI_ACK, 0, Options::default(), encode_multi_ack(seqs[1], &[seqs[2]]));
        ack.substream_id = 1;
        let bytes = ack.encode(&s.signer, &[], &s.peer_signature);
        c.handle(&bytes, now).unwrap();
        assert!(c.unacked.is_empty());
    }

    #[test]
    fn ping_keepalive_and_dead_peer() {
        let (mut c, mut s) = pair(|| false);
        let start = Instant::now();
        // Idle but answering: pings keep both sides open well past the dead timeout.
        run(&mut c, &mut s, || false, |c, _| c.ping_seq >= 10);
        assert_eq!((c.state(), s.state()), (State::Connected, State::Connected));
        // Peer gone: the client gives up.
        c.tick(start + Duration::from_secs(200));
        assert_eq!(c.state(), State::Closed);
    }

    #[test]
    fn disconnect() {
        let (mut c, mut s) = pair(|| false);
        c.close(Instant::now());
        assert_eq!(c.state(), State::Closing);
        run(&mut c, &mut s, lossy(2), |c, s| c.state() == State::Closed && s.state() == State::Closed);
        assert!(c.send(b"late", Instant::now()).is_err());
    }

    #[test]
    fn rejects_forged_packets() {
        let (c, mut s) = pair(|| false);
        // Signed with the wrong connection signature (an attacker who missed the handshake).
        let p = c.packet(PacketType::Data, flags::RELIABLE, 2, Options::default(), b"evil".to_vec());
        assert!(s.handle(&p.encode(&c.signer, &[], &[0; 16]), Instant::now()).is_err());
        assert!(s.recv().is_none());
    }

    #[tokio::test]
    async fn udp_loopback_round_trip() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move { serve(server, KEY, |_, _, m| Some(m.iter().rev().copied().collect())).await });
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(addr).await.unwrap();
        let mut client = Client::connect(sock, KEY, Vec::new()).await.unwrap();
        assert_eq!(client.request(b"abc").await.unwrap(), b"cba");
        let big = vec![7u8; 4000];
        assert_eq!(client.request(&big).await.unwrap(), big);
        client.close().await.unwrap();
    }

    /// A client that restarts on the same address reconnects at once, and the handler sees
    /// each connection's own CONNECT payload.
    #[tokio::test]
    async fn restarted_client_reconnects_from_same_address() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let (tx, mut events) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let on_event = move |_, c: &Connection, e| tx.send((c.connect_payload.clone(), e)).unwrap();
            serve_with(server, KEY, None, |_, conn, _| Some(conn.connect_payload.clone()), on_event, None).await
        });
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = sock.local_addr().unwrap();
        sock.connect(addr).await.unwrap();
        let mut first = Client::connect(sock, KEY, b"one".to_vec()).await.unwrap();
        assert_eq!(first.request(b"?").await.unwrap(), b"one");
        drop(first); // crash: no DISCONNECT

        let sock = UdpSocket::bind(local).await.unwrap();
        sock.connect(addr).await.unwrap();
        let connect = Client::connect(sock, KEY, b"two".to_vec());
        let mut second = tokio::time::timeout(Duration::from_secs(5), connect).await.expect("reconnect stalled").unwrap();
        assert_eq!(second.request(b"?").await.unwrap(), b"two");

        let got: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        assert_eq!(got, [
            (b"one".to_vec(), Event::Connected),
            (b"one".to_vec(), Event::Closed),
            (b"two".to_vec(), Event::Connected),
        ]);
    }

    /// The server can send to a client without being asked; unknown addresses are ignored.
    #[tokio::test]
    async fn server_pushes_message() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move { serve_with(server, KEY, None, |_, _, _| None, |_, _, _| {}, Some(rx)).await });
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let me = sock.local_addr().unwrap();
        sock.connect(addr).await.unwrap();
        let mut client = Client::connect(sock, KEY, Vec::new()).await.unwrap();
        tx.send(("127.0.0.1:9".parse().unwrap(), b"nobody".to_vec())).unwrap();
        tx.send((me, vec![5u8; 3000])).unwrap(); // fragmented, still arrives whole
        let got = tokio::time::timeout(Duration::from_secs(5), client.next_message()).await.unwrap().unwrap();
        assert_eq!(got, vec![5u8; 3000]);
    }

    /// A spoofed SYN (unsigned, so anyone can send one) must not break a live connection.
    #[tokio::test]
    async fn spoofed_syn_does_not_drop_live_connection() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move { serve(server, KEY, |_, _, m| Some(m.to_vec())).await });
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(addr).await.unwrap();
        let mut client = Client::connect(sock, KEY, Vec::new()).await.unwrap();
        let mut forger = Connection::client(Arc::new(Signer::new(KEY)), Instant::now(), Vec::new());
        client.socket.send(&forger.poll_transmit().unwrap()).await.unwrap();
        assert_eq!(client.request(b"still here").await.unwrap(), b"still here");
    }
}
