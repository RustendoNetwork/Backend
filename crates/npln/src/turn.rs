//! A TURN relay (RFC 8656, UDP over IPv4) on the relay port, for players whose NATs let neither reach the other: both
//! send to this server, which passes the packets on. Written from the RFC.
//!
//! Only holders of credentials from [`credentials`] may use it, and it never sends to private addresses or to this
//! server's own ports, so it is no way into the network it runs in. Two players who both relay here are joined inside
//! the process: that works even when the ports of `NPLN_TURN_PORTS` are not reachable from outside.

use crate::matchmaking::{RELAY_PORT, random_bytes};
use crate::{pb, services, ugc};
use md5::{Digest, Md5};
use ring::hmac;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const REALM: &str = "rustendo";
const COOKIE: u32 = 0x2112_a442;
/// How long a player may start relaying with the credentials they got.
const CREDENTIAL_TTL: u64 = 3600;
const PERMISSION: Duration = Duration::from_secs(300);
const CHANNEL: Duration = Duration::from_secs(600);
const LIFETIME: u32 = 600;
const MAX_LIFETIME: u32 = 3600;
/// Relays one player may hold: a new game starts before the old one's has run out.
const PER_USER: usize = 4;

const USERNAME: u16 = 0x0006;
const INTEGRITY: u16 = 0x0008;
const ERROR: u16 = 0x0009;
const CHANNEL_NUMBER: u16 = 0x000c;
const LIFETIME_ATTR: u16 = 0x000d;
const PEER: u16 = 0x0012;
const DATA: u16 = 0x0013;
const REALM_ATTR: u16 = 0x0014;
const NONCE: u16 = 0x0015;
const RELAYED: u16 = 0x0016;
const TRANSPORT: u16 = 0x0019;
const MAPPED: u16 = 0x0020;

const ALLOCATE: u16 = 3;
const REFRESH: u16 = 4;
const SEND: u16 = 0x16;
const DATA_INDICATION: u16 = 0x17;
const CREATE_PERMISSION: u16 = 8;
const CHANNEL_BIND: u16 = 9;

fn hmac_sha1(key: &[u8], data: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key), data)
}

/// This run's secret: credentials end with the process, and so do the relays.
fn own_secret() -> &'static [u8] {
    static SECRET: OnceLock<Vec<u8>> = OnceLock::new();
    SECRET.get_or_init(|| random_bytes(32))
}

fn password(secret: &[u8], username: &str) -> String {
    ugc::b64_encode(hmac_sha1(secret, username.as_bytes()).as_ref())
}

/// (host, port, username, password) of the relay a player is sent to: this one, or the TURN server
/// `NPLN_TURN_HOST` (host or host:port) with the shared secret `NPLN_TURN_SECRET` (coturn's `use-auth-secret`).
pub fn credentials(uid: &str) -> (String, u16, String, String) {
    let username = format!("{}:{uid}", pb::now() + CREDENTIAL_TTL);
    let Some(other) = crate::env_opt("NPLN_TURN_HOST") else {
        let password = password(own_secret(), &username);
        return (services::latency_host(), RELAY_PORT, username, password);
    };
    let (host, port) = match other.rsplit_once(':').and_then(|(h, p)| Some((h.to_owned(), p.parse().ok()?))) {
        Some(split) => split,
        None => (other, crate::matchmaking::STUN_PORT),
    };
    let password = password(crate::env("NPLN_TURN_SECRET", "").as_bytes(), &username);
    (host, port, username, password)
}

// ---- messages

struct Message<'a> {
    raw: &'a [u8],
    kind: u16,
    attributes: Vec<(u16, &'a [u8], usize)>,
}

impl<'a> Message<'a> {
    fn parse(b: &'a [u8]) -> Option<Self> {
        let word = |i: usize| Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?));
        let kind = word(0)?;
        if kind & 0xc000 != 0 || b.get(4..8)? != COOKIE.to_be_bytes() || b.len() != 20 + usize::from(word(2)?) {
            return None;
        }
        let (mut attributes, mut i) = (Vec::new(), 20);
        while i < b.len() {
            let n = usize::from(word(i + 2)?);
            attributes.push((word(i)?, b.get(i + 4..i + 4 + n)?, i));
            i += 4 + n.next_multiple_of(4);
        }
        Some(Message { raw: b, kind, attributes })
    }

    fn get(&self, kind: u16) -> Option<&'a [u8]> {
        self.attributes.iter().find(|a| a.0 == kind).map(|a| a.1)
    }

    fn text(&self, kind: u16) -> &'a str {
        self.get(kind).and_then(|b| std::str::from_utf8(b).ok()).unwrap_or_default()
    }

    fn peers(&self) -> Vec<SocketAddrV4> {
        self.attributes.iter().filter(|a| a.0 == PEER).filter_map(|a| address(a.1)).collect()
    }

    fn lifetime(&self) -> u32 {
        let asked = self.get(LIFETIME_ATTR).and_then(|b| b.try_into().ok()).map(u32::from_be_bytes);
        asked.unwrap_or(LIFETIME).min(MAX_LIFETIME)
    }

    /// Whether MESSAGE-INTEGRITY is `key`'s, over everything before it.
    fn signed_by(&self, key: &[u8]) -> bool {
        let Some((_, mac, at)) = self.attributes.iter().find(|a| a.0 == INTEGRITY) else { return false };
        let mut covered = self.raw[..*at].to_vec();
        covered[2..4].copy_from_slice(&((*at + 24 - 20) as u16).to_be_bytes());
        hmac::verify(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key), &covered, mac).is_ok()
    }
}

fn address(b: &[u8]) -> Option<SocketAddrV4> {
    let b: &[u8; 8] = b.try_into().ok()?;
    let ip = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) ^ COOKIE;
    (b[1] == 1).then(|| SocketAddrV4::new(ip.into(), u16::from_be_bytes([b[2], b[3]]) ^ (COOKIE >> 16) as u16))
}

struct Reply(Vec<u8>);

impl Reply {
    fn new(kind: u16, transaction: &[u8]) -> Self {
        Reply([&kind.to_be_bytes()[..], &[0, 0], &COOKIE.to_be_bytes(), transaction].concat())
    }
    fn add(mut self, kind: u16, value: &[u8]) -> Self {
        self.0.extend_from_slice(&kind.to_be_bytes());
        self.0.extend_from_slice(&(value.len() as u16).to_be_bytes());
        self.0.extend_from_slice(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        let n = (self.0.len() - 20) as u16;
        self.0[2..4].copy_from_slice(&n.to_be_bytes());
        self
    }
    fn address(self, kind: u16, a: SocketAddrV4) -> Self {
        let port = (a.port() ^ (COOKIE >> 16) as u16).to_be_bytes();
        let ip = (u32::from(*a.ip()) ^ COOKIE).to_be_bytes();
        self.add(kind, &[&[0, 1][..], &port, &ip].concat())
    }
    fn signed(mut self, key: &[u8]) -> Vec<u8> {
        let n = (self.0.len() - 20 + 24) as u16;
        self.0[2..4].copy_from_slice(&n.to_be_bytes());
        let mac = hmac_sha1(key, &self.0);
        self.add(INTEGRITY, mac.as_ref()).0
    }
}

// ---- the relay

/// One player's relay: what is sent to `port` reaches `client`, from peers the player has named.
struct Allocation {
    client: SocketAddrV4,
    user: String,
    port: u16,
    socket: Arc<UdpSocket>,
    until: Instant,
    permissions: HashMap<Ipv4Addr, Instant>,
    channels: HashMap<u16, (SocketAddrV4, Instant)>,
    reader: tokio::task::AbortHandle,
}

impl Drop for Allocation {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl Allocation {
    /// A peer's packet as the player gets it: on the channel bound to that peer, else as a Data indication.
    fn wrap(&self, peer: SocketAddrV4, data: &[u8]) -> Option<Vec<u8>> {
        let now = Instant::now();
        self.permissions.get(peer.ip()).filter(|until| **until > now)?;
        let channel = self.channels.iter().find(|(_, (p, until))| *p == peer && *until > now);
        Some(match channel {
            Some((n, _)) => [&n.to_be_bytes()[..], &(data.len() as u16).to_be_bytes(), data].concat(),
            None => Reply::new(DATA_INDICATION, &random_bytes(12)).address(PEER, peer).add(DATA, data).0,
        })
    }
}

struct Relay {
    socket: UdpSocket,
    ip: Ipv4Addr,
    ports: std::ops::RangeInclusive<u16>,
    all: Mutex<HashMap<SocketAddrV4, Allocation>>,
}

fn public(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let shared = a == 100 && (64..128).contains(&b);
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_documentation() || shared || a == 0 || a >= 224)
}

impl Relay {
    fn lock(&self) -> MutexGuard<'_, HashMap<SocketAddrV4, Allocation>> {
        self.all.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Only public addresses, unless this server is itself on a private network (a LAN set-up).
    fn may_reach(&self, ip: Ipv4Addr) -> bool {
        ip != self.ip && (public(ip) || !public(self.ip) && ip.is_private() || cfg!(test))
    }

    /// Passes a player's packet on to a peer they have named.
    async fn forward(&self, client: SocketAddrV4, peer: SocketAddrV4, data: &[u8]) {
        let inside = {
            let all = self.lock();
            let Some(a) = all.get(&client).filter(|a| a.permissions.get(peer.ip()).is_some_and(|u| *u > Instant::now())) else { return };
            match all.values().find(|b| peer == SocketAddrV4::new(self.ip, b.port)) {
                Some(b) => b.wrap(SocketAddrV4::new(self.ip, a.port), data).map(|packet| (None, packet, b.client)),
                None if self.may_reach(*peer.ip()) => Some((Some(a.socket.clone()), data.to_vec(), peer)),
                None => None,
            }
        };
        if let Some((socket, packet, to)) = inside {
            let _ = socket.as_deref().unwrap_or(&self.socket).send_to(&packet, to).await;
        }
    }

    async fn allocate(self: &Arc<Self>, client: SocketAddrV4, user: &str, lifetime: u32) -> Result<u16, u16> {
        {
            let mut all = self.lock();
            if let Some(a) = all.get_mut(&client) {
                // asked again because the answer was lost
                return if a.user == user { Ok(a.port) } else { Err(437) };
            }
            if all.values().filter(|a| a.user == user).count() >= PER_USER {
                return Err(486);
            }
        }
        let size = self.ports.clone().count();
        let start = usize::from(u16::from_be_bytes(random_bytes(2).try_into().expect("2 bytes")));
        for i in 0..size {
            let port = self.ports.start() + ((start + i) % size) as u16;
            let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).await else { continue };
            let socket = Arc::new(socket);
            let (relay, reading) = (self.clone(), socket.clone());
            let reader = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let Ok((n, SocketAddr::V4(peer))) = reading.recv_from(&mut buf).await else { continue };
                    let packet = relay.lock().get(&client).and_then(|a| a.wrap(peer, &buf[..n]));
                    if let Some(packet) = packet {
                        let _ = relay.socket.send_to(&packet, client).await;
                    }
                }
            });
            let until = Instant::now() + Duration::from_secs(lifetime.into());
            let (permissions, channels, reader) = (HashMap::new(), HashMap::new(), reader.abort_handle());
            self.lock().insert(client, Allocation { client, user: user.to_owned(), port, socket, until, permissions, channels, reader });
            tracing::info!("npln TURN: relay {port} for {user}");
            return Ok(port);
        }
        tracing::warn!("npln TURN: every port of NPLN_TURN_PORTS is taken");
        Err(508)
    }

    /// Answers one request; None for what gets no answer.
    async fn request(self: &Arc<Self>, m: &Message<'_>, client: SocketAddrV4) -> Option<Vec<u8>> {
        let id = &m.raw[8..20];
        if !matches!(m.kind, ALLOCATE | REFRESH | CREATE_PERMISSION | CHANNEL_BIND) {
            return None;
        }
        let refuse = |code: u16| Reply::new(m.kind | 0x110, id).add(ERROR, &[0, 0, (code / 100) as u8, (code % 100) as u8]);
        // The nonce is the client's address, signed: it needs no memory and is of no use from elsewhere.
        let nonce: String = hmac_sha1(own_secret(), format!("nonce {client}").as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let challenge = |code| Some(refuse(code).add(REALM_ATTR, REALM.as_bytes()).add(NONCE, nonce.as_bytes()).0);
        if m.get(INTEGRITY).is_none() {
            return challenge(401);
        }
        if m.text(NONCE) != nonce {
            return challenge(438);
        }
        let username = m.text(USERNAME);
        let key = Md5::digest(format!("{username}:{REALM}:{}", password(own_secret(), username)));
        if !m.signed_by(&key) {
            return challenge(401);
        }
        let (expires, user) = username.split_once(':')?;
        let ok = Reply::new(m.kind | 0x100, id);
        let done = match m.kind {
            // Checked here alone: a match that outlasts its credentials goes on.
            ALLOCATE if expires.parse::<u64>().unwrap_or(0) < pb::now() => return challenge(401),
            ALLOCATE if m.get(TRANSPORT).and_then(|t| t.first()) != Some(&17) => Err(442),
            ALLOCATE => {
                let lifetime = m.lifetime().max(LIFETIME);
                self.allocate(client, user, lifetime).await.map(|port| {
                    ok.address(RELAYED, SocketAddrV4::new(self.ip, port)).add(LIFETIME_ATTR, &lifetime.to_be_bytes()).address(MAPPED, client)
                })
            }
            _ => self.change(m, client, user).map(|lifetime| match lifetime {
                Some(l) => ok.add(LIFETIME_ATTR, &l.to_be_bytes()),
                None => ok,
            }),
        };
        Some(done.unwrap_or_else(refuse).signed(&key))
    }

    /// Refresh, CreatePermission and ChannelBind, on an allocation of `user`'s.
    fn change(&self, m: &Message, client: SocketAddrV4, user: &str) -> Result<Option<u32>, u16> {
        let now = Instant::now();
        let mut all = self.lock();
        let a = all.get_mut(&client).filter(|a| a.user == user).ok_or(437u16)?;
        let peers = m.peers();
        match m.kind {
            REFRESH => {
                let lifetime = m.lifetime();
                a.until = now + Duration::from_secs(lifetime.into());
                if lifetime == 0 {
                    all.remove(&client);
                }
                return Ok(Some(lifetime));
            }
            CREATE_PERMISSION if peers.is_empty() => return Err(400),
            CHANNEL_BIND => {
                let n = m.get(CHANNEL_NUMBER).and_then(|b| Some(u16::from_be_bytes(b.get(..2)?.try_into().ok()?)));
                let (Some(n @ 0x4000..=0x4fff), [peer]) = (n, &peers[..]) else { return Err(400) };
                let taken = a.channels.iter().any(|(k, (p, until))| *until > now && (*k == n) != (p == peer));
                if taken {
                    return Err(400);
                }
                a.channels.insert(n, (*peer, now + CHANNEL));
            }
            _ => {}
        }
        // An address it will not send to is accepted here and gets nothing: refusing would fail the whole request, and
        // players name each other's private addresses along with the useful ones.
        a.permissions.retain(|_, until| *until > now);
        a.permissions.extend(peers.iter().take(32).map(|p| (*p.ip(), now + PERMISSION)));
        Ok(None)
    }

    async fn packet(self: &Arc<Self>, b: &[u8], client: SocketAddrV4) {
        if b.first().is_some_and(|b| (0x40..0x50).contains(b)) {
            let Some(n) = b.get(2..4).map(|n| usize::from(u16::from_be_bytes([n[0], n[1]]))) else { return };
            let channel = u16::from_be_bytes([b[0], b[1]]);
            let peer = self.lock().get(&client).and_then(|a| a.channels.get(&channel).filter(|c| c.1 > Instant::now()).map(|c| c.0));
            if let (Some(peer), Some(data)) = (peer, b.get(4..4 + n)) {
                self.forward(client, peer, data).await;
            }
            return;
        }
        if let Some(reply) = services::stun_binding_response(b, client.into()) {
            let _ = self.socket.send_to(&reply, client).await;
            return;
        }
        let Some(m) = Message::parse(b) else { return };
        if m.kind == SEND {
            if let (Some(peer), Some(data)) = (m.peers().first(), m.get(DATA)) {
                self.forward(client, *peer, data).await;
            }
        } else if let Some(reply) = self.request(&m, client).await {
            let _ = self.socket.send_to(&reply, client).await;
        }
    }
}

/// The ports relays use: `NPLN_TURN_PORTS`, `first-last`.
fn ports() -> std::ops::RangeInclusive<u16> {
    let set = crate::env("NPLN_TURN_PORTS", "49160-49359");
    let range = set.split_once('-').and_then(|(a, b)| Some(a.trim().parse::<u16>().ok()?..=b.trim().parse().ok()?));
    range.filter(|r| !r.is_empty() && *r.start() >= 1024).unwrap_or_else(|| {
        tracing::warn!("npln TURN: NPLN_TURN_PORTS={set} is not a range like 49160-49359; using that");
        49160..=49359
    })
}

/// Serves STUN and TURN on `socket` until the process ends.
pub async fn serve(socket: UdpSocket) {
    let host = services::latency_host();
    let ip = tokio::net::lookup_host((host.as_str(), 0)).await.ok().and_then(|mut a| {
        a.find_map(|a| if let SocketAddr::V4(a) = a { Some(*a.ip()) } else { None })
    });
    let Some(ip) = ip else {
        tracing::error!("npln TURN: NPLN_LATENCY_HOST={host} has no IPv4 address; no relay");
        return;
    };
    run(socket, ip, ports()).await;
}

async fn run(socket: UdpSocket, ip: Ipv4Addr, ports: std::ops::RangeInclusive<u16>) {
    tracing::info!("npln TURN: relaying as {ip}, ports {ports:?}");
    let relay = Arc::new(Relay { socket, ip, ports, all: Mutex::default() });
    let mut sweep = tokio::time::interval(Duration::from_secs(10));
    let mut buf = [0u8; 2048];
    loop {
        tokio::select! {
            got = relay.socket.recv_from(&mut buf) => {
                if let Ok((n, SocketAddr::V4(client))) = got {
                    relay.packet(&buf[..n], client).await;
                }
            }
            _ = sweep.tick() => relay.lock().retain(|_, a| a.until > Instant::now()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Client {
        socket: UdpSocket,
        username: String,
        password: String,
        nonce: String,
    }

    impl Client {
        async fn new(server: SocketAddr, uid: &str) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(server).await.unwrap();
            let (_, _, username, password) = credentials(uid);
            Client { socket, username, password, nonce: String::new() }
        }
        async fn read(&self) -> Option<Vec<u8>> {
            let mut b = [0u8; 2048];
            let n = tokio::time::timeout(Duration::from_millis(400), self.socket.recv(&mut b)).await.ok()?.unwrap();
            Some(b[..n].to_vec())
        }
        /// Sends a signed request; the answer's kind and body.
        async fn ask(&self, kind: u16, add: impl Fn(Reply) -> Reply) -> (u16, Vec<u8>) {
            let key = Md5::digest(format!("{}:{REALM}:{}", self.username, self.password));
            // the game writes what it asks for after the signature; the RFC wants it before
            let as_game = matches!(kind, CHANNEL_BIND | REFRESH);
            let m = Reply::new(kind, &random_bytes(12));
            let m = if as_game { m } else { add(m) }.add(USERNAME, self.username.as_bytes());
            let m = m.add(REALM_ATTR, REALM.as_bytes()).add(NONCE, self.nonce.as_bytes()).signed(&key);
            let m = if as_game { add(Reply(m)).0 } else { m };
            self.socket.send(&m).await.unwrap();
            let r = self.read().await.unwrap();
            let kind = Message::parse(&r).unwrap().kind;
            if kind & 0x110 == 0x100 {
                assert!(Message::parse(&r).unwrap().signed_by(&key));
            }
            (kind, r)
        }
        async fn allocate(&mut self) -> Option<SocketAddrV4> {
            let udp = |m: Reply| m.add(TRANSPORT, &[17, 0, 0, 0]);
            self.socket.send(&udp(Reply::new(ALLOCATE, &[1; 12])).0).await.unwrap();
            let r = self.read().await.unwrap();
            let m = Message::parse(&r).unwrap();
            assert_eq!((m.kind, m.get(ERROR).unwrap()), (0x113, &[0, 0, 4, 1][..]));
            self.nonce = m.text(NONCE).to_owned();
            let (_, r) = self.ask(ALLOCATE, udp).await;
            address(Message::parse(&r).unwrap().get(RELAYED)?)
        }
    }

    async fn server(ports: std::ops::RangeInclusive<u16>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = socket.local_addr().unwrap();
        // announced under an address nothing answers at: relay to relay must not need the network
        tokio::spawn(run(socket, Ipv4Addr::new(203, 0, 113, 9), ports));
        at
    }

    #[tokio::test]
    async fn two_relayed_players_meet_inside() {
        let server = server(41160..=41169).await;
        let (mut a, mut b) = (Client::new(server, "u-a").await, Client::new(server, "u-b").await);
        let (ra, rb) = (a.allocate().await.unwrap(), b.allocate().await.unwrap());
        let send = |to| Reply::new(SEND, &[2; 12]).address(PEER, to).add(DATA, b"hello").0;
        a.socket.send(&send(rb)).await.unwrap();
        assert!(b.read().await.is_none(), "neither has named the other");
        assert_eq!(a.ask(CREATE_PERMISSION, |m| m.address(PEER, rb)).await.0, 0x108);
        a.socket.send(&send(rb)).await.unwrap();
        assert!(b.read().await.is_none(), "b has not named a");
        let bind = |m: Reply| m.add(CHANNEL_NUMBER, &[0x40, 1, 0, 0]).address(PEER, ra);
        assert_eq!(b.ask(CHANNEL_BIND, bind).await.0, 0x109);
        a.socket.send(&send(rb)).await.unwrap();
        assert_eq!(b.read().await.unwrap(), b"\x40\x01\x00\x05hello");
        b.socket.send(b"\x40\x01\x00\x03yes").await.unwrap();
        let r = a.read().await.unwrap();
        let m = Message::parse(&r).unwrap();
        assert_eq!((m.kind, m.get(DATA), m.peers()), (DATA_INDICATION, Some(&b"yes"[..]), vec![rb]));
        // giving it back ends it
        assert_eq!(a.ask(REFRESH, |m| m.add(LIFETIME_ATTR, &[0; 4])).await.0, 0x104);
        assert_eq!(a.ask(REFRESH, |m| m).await.0, 0x114);
    }

    #[tokio::test]
    async fn a_peer_outside_is_reached_and_heard() {
        let mut a = Client::new(server(41170..=41179).await, "u-a").await;
        let relayed = a.allocate().await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(at) = peer.local_addr().unwrap() else { unreachable!() };
        a.ask(CREATE_PERMISSION, |m| m.address(PEER, at)).await;
        a.socket.send(&Reply::new(SEND, &[2; 12]).address(PEER, at).add(DATA, b"out").0).await.unwrap();
        let mut b = [0u8; 64];
        let (n, from) = peer.recv_from(&mut b).await.unwrap();
        assert_eq!((&b[..n], from.port()), (&b"out"[..], relayed.port()));
        peer.send_to(b"back", from).await.unwrap();
        let r = a.read().await.unwrap();
        assert_eq!(Message::parse(&r).unwrap().get(DATA), Some(&b"back"[..]));
    }

    #[tokio::test]
    async fn only_our_credentials_and_only_so_many_relays() {
        let at = server(41180..=41189).await;
        let mut forged = Client::new(at, "u-x").await;
        forged.password = "guess".into();
        assert!(forged.allocate().await.is_none());
        let mut old = Client::new(at, "u-x").await;
        old.username = format!("{}:u-x", pb::now() - 1);
        old.password = password(own_secret(), &old.username);
        assert!(old.allocate().await.is_none());
        let mut held = Vec::new();
        for i in 0..=PER_USER {
            let mut c = Client::new(at, "u-y").await;
            assert_eq!(c.allocate().await.is_some(), i < PER_USER);
            held.push(c);
        }
    }

    #[test]
    fn private_addresses_are_out_of_reach() {
        for ip in ["10.0.0.1", "127.0.0.1", "192.168.1.1", "172.18.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1"] {
            assert!(!public(ip.parse().unwrap()), "{ip}");
        }
        assert!(public("8.8.8.8".parse().unwrap()));
    }
}
