//! PRUDP Lite: the packet format Switch NEX uses inside a WebSocket (one packet per binary
//! frame), and the server side of a Lite connection.
//!
//! ```text
//! 0x80 | options len | u16 payload len | stream types | src port | dst port | fragment id
//!      | u16 type|flags<<4 | u16 sequence id | options | payload        (little endian)
//! ```
//! Options are (id, size, value): 0 supported functions (u32), 1 connection signature (16 bytes,
//! server's SYN+ACK), 0x80 Lite signature (16 bytes, client's CONNECT). There are no per-packet
//! signatures and no RC4: the TLS under the WebSocket protects the stream. The CONNECT check and
//! the exchange pattern below match an ACNH capture byte for byte.
//!
//! The WebSocket runs over TCP, so packets arrive once and in order: the server ACKs what needs
//! it and never retransmits.

use crate::prudp::{PacketType, flags};
use crate::stream::{Error, Reader, Result, Writer};
use crate::transport::{Accept, ConnectCheck};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};

pub const MAGIC: u8 = 0x80;
/// Stream type 10 (RVSecure) on both ends, as `0xXY`.
pub const STREAM_TYPES: u8 = 0xAA;
/// The server's port on both the auth and secure WebSocket.
pub const SERVER_PORT: u8 = 1;
/// Biggest message accepted after fragment reassembly.
pub const MAX_MESSAGE: usize = 1 << 20;

const OPT_SUPPORTED: u8 = 0;
const OPT_CONNECTION_SIGNATURE: u8 = 1;
const OPT_LITE_SIGNATURE: u8 = 0x80;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub supported_functions: Option<u32>,
    pub connection_signature: Option<[u8; 16]>,
    pub lite_signature: Option<[u8; 16]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub stream_types: u8,
    pub source: u8,
    pub destination: u8,
    pub fragment_id: u8,
    pub kind: PacketType,
    pub flags: u16,
    pub sequence_id: u16,
    pub options: Options,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Writer::new();
        if let Some(v) = self.options.supported_functions {
            o.u8(OPT_SUPPORTED).u8(4).u32(v);
        }
        if let Some(v) = &self.options.connection_signature {
            o.u8(OPT_CONNECTION_SIGNATURE).u8(16).bytes(v);
        }
        if let Some(v) = &self.options.lite_signature {
            o.u8(OPT_LITE_SIGNATURE).u8(16).bytes(v);
        }
        let mut w = Writer::new();
        w.u8(MAGIC).u8(o.0.len() as u8).u16(self.payload.len() as u16);
        w.u8(self.stream_types).u8(self.source).u8(self.destination).u8(self.fragment_id);
        w.u16(self.kind as u16 | self.flags << 4).u16(self.sequence_id);
        w.bytes(&o.0).bytes(&self.payload);
        w.0
    }

    /// One packet from the front of `buf`; returns it and the bytes used.
    pub fn decode(buf: &[u8]) -> Result<(Packet, usize)> {
        let mut r = Reader::new(buf);
        if r.u8()? != MAGIC {
            return Err(Error::Invalid("not a PRUDP Lite packet"));
        }
        let (optlen, size) = (r.u8()? as usize, r.u16()? as usize);
        let (stream_types, source, destination, fragment_id) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
        let (type_flags, sequence_id) = (r.u16()?, r.u16()?);
        let mut o = Reader::new(r.bytes(optlen)?);
        let mut options = Options::default();
        while !o.remaining().is_empty() {
            let (id, n) = (o.u8()?, o.u8()? as usize);
            let mut v = Reader::new(o.bytes(n)?);
            match (id, n) {
                (OPT_SUPPORTED, 4) => options.supported_functions = Some(v.u32()?),
                (OPT_CONNECTION_SIGNATURE, 16) => options.connection_signature = Some(v.bytes(16)?.try_into().unwrap()),
                (OPT_LITE_SIGNATURE, 16) => options.lite_signature = Some(v.bytes(16)?.try_into().unwrap()),
                _ => {} // unknown option: its size said how far to skip
            }
        }
        let payload = r.bytes(size)?.to_vec();
        let packet = Packet {
            stream_types,
            source,
            destination,
            fragment_id,
            kind: PacketType::try_from(type_flags & 0xF)?,
            flags: type_flags >> 4,
            sequence_id,
            options,
            payload,
        };
        Ok((packet, 12 + optlen + size))
    }
}

/// The CONNECT check value: HMAC-MD5 keyed with MD5(access key) over MD5(access key) followed
/// by the connection signature the server handed out.
pub fn lite_signature(access_key: &[u8], connection_signature: &[u8; 16]) -> [u8; 16] {
    let key: [u8; 16] = Md5::digest(access_key).into();
    let mut mac = Hmac::<Md5>::new_from_slice(&key).unwrap();
    mac.update(&key);
    mac.update(connection_signature);
    mac.finalize().into_bytes().into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Listening,
    Connected,
    Closed,
}

/// Server side of one Lite connection. No I/O: feed client packets to [`ServerConn::handle`],
/// send what [`ServerConn::take_outgoing`] returns, read complete messages with
/// [`ServerConn::take_messages`].
pub struct ServerConn {
    access_key: Vec<u8>,
    own_signature: [u8; 16],
    /// Value of option 0 in the SYN+ACK (ACNH capture: 5 from the auth server, 0 from secure).
    supported_functions: u32,
    check: Option<ConnectCheck>,
    state: State,
    client_port: u8,
    /// Last reliable sequence id the server used for its own DATA (the first DATA is 1).
    send_seq: u16,
    /// Next reliable sequence id expected from the client.
    recv_next: u16,
    fragments: Vec<u8>,
    connect_reply: Vec<u8>,
    outgoing: Vec<Vec<u8>>,
    messages: Vec<Vec<u8>>,
    pub user_pid: u64,
    pub session_key: Vec<u8>,
}

impl ServerConn {
    pub fn new(access_key: &[u8], supported_functions: u32, check: Option<ConnectCheck>) -> Self {
        let mut own_signature = [0u8; 16];
        getrandom::getrandom(&mut own_signature).expect("OS random source unavailable");
        ServerConn {
            access_key: access_key.to_vec(),
            own_signature,
            supported_functions,
            check,
            state: State::Listening,
            client_port: 0,
            send_seq: 0,
            recv_next: 0,
            fragments: Vec::new(),
            connect_reply: Vec::new(),
            outgoing: Vec::new(),
            messages: Vec::new(),
            user_pid: 0,
            session_key: Vec::new(),
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn take_outgoing(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outgoing)
    }

    pub fn take_messages(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.messages)
    }

    fn reply(&mut self, to: &Packet, flags: u16, options: Options, payload: Vec<u8>) {
        let p = Packet {
            stream_types: STREAM_TYPES,
            source: SERVER_PORT,
            destination: self.client_port,
            fragment_id: 0,
            kind: to.kind,
            flags,
            sequence_id: to.sequence_id,
            options,
            payload,
        };
        self.outgoing.push(p.encode());
    }

    /// Queues a message to the client as reliable DATA.
    /// shortcut: sent as one packet (payload up to 64 KiB); fragment once a bigger message
    /// shows up in practice.
    pub fn send(&mut self, message: &[u8]) -> Result<()> {
        if self.state != State::Connected {
            return Err(Error::Invalid("PRUDP Lite connection is not open"));
        }
        if message.len() > u16::MAX as usize {
            return Err(Error::Invalid("message too big for one PRUDP Lite packet"));
        }
        self.send_seq = self.send_seq.wrapping_add(1);
        let p = Packet {
            stream_types: STREAM_TYPES,
            source: SERVER_PORT,
            destination: self.client_port,
            fragment_id: 0,
            kind: PacketType::Data,
            flags: flags::RELIABLE | flags::NEED_ACK,
            sequence_id: self.send_seq,
            options: Options::default(),
            payload: message.to_vec(),
        };
        self.outgoing.push(p.encode());
        Ok(())
    }

    /// Handles one WebSocket frame (one or more packets). Returns true when this frame
    /// completed the handshake.
    pub fn handle(&mut self, mut frame: &[u8]) -> Result<bool> {
        let mut opened = false;
        while !frame.is_empty() {
            let (p, used) = Packet::decode(frame)?;
            frame = &frame[used..];
            opened |= self.on_packet(p)?;
        }
        Ok(opened)
    }

    fn on_packet(&mut self, p: Packet) -> Result<bool> {
        if self.state == State::Closed {
            return Ok(false);
        }
        if p.flags & (flags::ACK | flags::MULTI_ACK) != 0 {
            return Ok(false); // acknowledgements of our packets: TCP already delivered them
        }
        match p.kind {
            PacketType::Syn => {
                self.client_port = p.source;
                let options = Options {
                    supported_functions: Some(self.supported_functions),
                    connection_signature: Some(self.own_signature),
                    lite_signature: None,
                };
                self.reply(&p, flags::ACK | flags::HAS_SIZE, options, Vec::new());
                Ok(false)
            }
            PacketType::Connect => {
                let mut opened = false;
                if self.state == State::Listening {
                    let expected = lite_signature(&self.access_key, &self.own_signature);
                    if p.options.lite_signature != Some(expected) {
                        return Err(Error::Invalid("bad PRUDP Lite signature"));
                    }
                    let accepted: Option<Accept> = match &self.check {
                        Some(check) => Some(check(&p.payload).ok_or(Error::Invalid("CONNECT ticket refused"))?),
                        None => None,
                    };
                    if let Some(a) = accepted {
                        self.connect_reply = a.reply;
                        self.session_key = a.session_key;
                        self.user_pid = a.user_pid;
                    }
                    self.recv_next = p.sequence_id.wrapping_add(1);
                    self.state = State::Connected;
                    opened = true;
                }
                let options = Options { supported_functions: Some(self.supported_functions), ..Default::default() };
                let reply = self.connect_reply.clone(); // same answer for a resent CONNECT
                self.reply(&p, flags::ACK | flags::HAS_SIZE, options, reply);
                Ok(opened)
            }
            PacketType::Data if self.state == State::Connected => {
                if p.flags & flags::NEED_ACK != 0 {
                    self.reply(&p, flags::ACK, Options::default(), Vec::new());
                }
                if p.flags & flags::RELIABLE != 0 {
                    // A resend of something already delivered: the ACK above is all it needs.
                    if p.sequence_id.wrapping_sub(self.recv_next) >= 0x8000 {
                        return Ok(false);
                    }
                    self.recv_next = p.sequence_id.wrapping_add(1);
                }
                self.fragments.extend_from_slice(&p.payload);
                if self.fragments.len() > MAX_MESSAGE {
                    self.state = State::Closed;
                    return Err(Error::Invalid("PRUDP Lite message too large"));
                }
                if p.fragment_id == 0 {
                    self.messages.push(std::mem::take(&mut self.fragments));
                }
                Ok(false)
            }
            PacketType::Ping | PacketType::Heartbeat => {
                if p.flags & flags::NEED_ACK != 0 {
                    self.reply(&p, flags::ACK, Options::default(), Vec::new());
                }
                Ok(false)
            }
            PacketType::Disconnect => {
                self.reply(&p, flags::ACK, Options::default(), Vec::new());
                self.state = State::Closed;
                Ok(false)
            }
            _ => Ok(false),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const ACNH_KEY: &[u8] = b"v43a10em";

    /// Client-side packet builder for tests.
    pub(crate) fn client_packet(kind: PacketType, flags: u16, seq: u16, options: Options, payload: &[u8]) -> Vec<u8> {
        Packet {
            stream_types: STREAM_TYPES,
            source: 31,
            destination: SERVER_PORT,
            fragment_id: 0,
            kind,
            flags,
            sequence_id: seq,
            options,
            payload: payload.to_vec(),
        }
        .encode()
    }

    #[test]
    fn lite_signature_matches_acnh_capture() {
        let conn: [u8; 16] = hex("124068ad1ea102125e0c0453ea7aa8f7");
        assert_eq!(lite_signature(ACNH_KEY, &conn), hex::<16>("50f5e182fcd2a004773c22ca702111ed"));
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
    }

    #[test]
    fn decodes_captured_syn_and_round_trips() {
        // Game's SYN to the ACNH auth server, as captured.
        let syn = [0x80, 0x06, 0x00, 0x00, 0xaa, 0x1f, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x04, 0x06, 0x00, 0x00, 0x00];
        let (p, used) = Packet::decode(&syn).unwrap();
        assert_eq!(used, syn.len());
        assert_eq!((p.kind, p.flags, p.source, p.destination, p.sequence_id), (PacketType::Syn, flags::NEED_ACK, 31, 1, 0));
        assert_eq!(p.options.supported_functions, Some(6));
        assert_eq!(p.encode(), syn);
    }

    /// Runs the captured auth-server exchange shape against `ServerConn`.
    #[test]
    fn handshake_data_ping_disconnect() {
        let mut s = ServerConn::new(ACNH_KEY, 5, None);
        s.handle(&client_packet(PacketType::Syn, flags::NEED_ACK, 0, Options { supported_functions: Some(6), ..Default::default() }, &[])).unwrap();
        let synack = Packet::decode(&s.take_outgoing()[0]).unwrap().0;
        assert_eq!((synack.kind, synack.flags, synack.destination), (PacketType::Syn, flags::ACK | flags::HAS_SIZE, 31));
        assert_eq!(synack.options.supported_functions, Some(5));
        let sig = synack.options.connection_signature.unwrap();

        // Wrong Lite signature: refused.
        let bad = Options { supported_functions: Some(5), lite_signature: Some([0; 16]), ..Default::default() };
        assert!(s.handle(&client_packet(PacketType::Connect, flags::RELIABLE | flags::NEED_ACK, 1, bad, &[])).is_err());
        assert_eq!(s.state(), State::Listening);

        let good = Options { supported_functions: Some(5), lite_signature: Some(lite_signature(ACNH_KEY, &sig)), ..Default::default() };
        assert!(s.handle(&client_packet(PacketType::Connect, flags::RELIABLE | flags::NEED_ACK, 1, good, &[])).unwrap());
        assert_eq!(s.state(), State::Connected);
        let ack = Packet::decode(&s.take_outgoing()[0]).unwrap().0;
        assert_eq!((ack.kind, ack.flags, ack.sequence_id), (PacketType::Connect, flags::ACK | flags::HAS_SIZE, 1));

        // DATA: acknowledged, delivered once even if resent; replies count from 1.
        let data = client_packet(PacketType::Data, flags::RELIABLE | flags::NEED_ACK, 2, Options::default(), b"hello");
        s.handle(&data).unwrap();
        s.handle(&data).unwrap();
        assert_eq!(s.take_messages(), vec![b"hello".to_vec()]);
        assert_eq!(s.take_outgoing().len(), 2, "both copies acknowledged");
        s.send(b"reply").unwrap();
        let out = Packet::decode(&s.take_outgoing()[0]).unwrap().0;
        assert_eq!((out.kind, out.flags, out.sequence_id, out.payload.as_slice()), (PacketType::Data, flags::RELIABLE | flags::NEED_ACK, 1, &b"reply"[..]));

        // The game's MULTI_ACK needs nothing back; PING gets an ACK.
        s.handle(&client_packet(PacketType::Data, flags::MULTI_ACK, 0, Options::default(), &[1, 0, 0, 0])).unwrap();
        assert!(s.take_outgoing().is_empty());
        s.handle(&client_packet(PacketType::Ping, flags::NEED_ACK, 1, Options::default(), &[])).unwrap();
        assert_eq!(Packet::decode(&s.take_outgoing()[0]).unwrap().0.flags, flags::ACK);
        // So does Smash's type 8, when it asks for one.
        s.handle(&client_packet(PacketType::Heartbeat, 0, 7, Options::default(), &[])).unwrap();
        assert!(s.take_outgoing().is_empty());
        s.handle(&client_packet(PacketType::Heartbeat, flags::NEED_ACK, 8, Options::default(), &[])).unwrap();
        let ack = Packet::decode(&s.take_outgoing()[0]).unwrap().0;
        assert_eq!((ack.kind, ack.flags, ack.sequence_id), (PacketType::Heartbeat, flags::ACK, 8));

        // Fragments: joined into one message.
        s.handle(&Packet { fragment_id: 1, ..Packet::decode(&client_packet(PacketType::Data, flags::RELIABLE | flags::NEED_ACK, 3, Options::default(), b"ab")).unwrap().0 }.encode()).unwrap();
        s.handle(&client_packet(PacketType::Data, flags::RELIABLE | flags::NEED_ACK, 4, Options::default(), b"cd")).unwrap();
        assert_eq!(s.take_messages(), vec![b"abcd".to_vec()]);

        s.handle(&client_packet(PacketType::Disconnect, flags::RELIABLE | flags::NEED_ACK, 5, Options::default(), &[])).unwrap();
        assert_eq!(s.state(), State::Closed);
        assert!(s.send(b"late").is_err());
    }
}
