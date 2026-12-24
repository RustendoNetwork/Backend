//! PRUDP v1 packet format (the UDP transport Switch titles use).
//!
//! ```text
//! EA D0 | version=1 | options len | u16 payload len | src port | dst port | u16 type|flags<<4
//!       | session id | substream id | u16 sequence id | 16-byte signature | options | payload
//! ```
//! All integers little-endian. The signature is HMAC-MD5 keyed with MD5(access key) over the
//! 12 header bytes after the magic, the session key, the access-key byte sum (u32 LE), the
//! connection signature, the options and the payload.
//!
//! Wire compatibility is checked by unit tests only so far, not yet against a real client.

use crate::stream::{Error, Reader, Result, Writer};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};

pub const MAGIC: [u8; 2] = [0xEA, 0xD0];
const VERSION: u8 = 1;
const HEADER_LEN: usize = 2 + 12 + 16;

pub mod flags {
    pub const ACK: u16 = 0x001;
    pub const RELIABLE: u16 = 0x002;
    pub const NEED_ACK: u16 = 0x004;
    pub const HAS_SIZE: u16 = 0x008;
    pub const MULTI_ACK: u16 = 0x200;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    Syn = 0,
    Connect = 1,
    Data = 2,
    Disconnect = 3,
    Ping = 4,
    /// Not publicly documented; Super Smash Bros. Ultimate sends one about every 3 s on its secure
    /// connection (seen by SmashNet). Treated as a second kind of ping.
    Heartbeat = 8,
}

impl TryFrom<u16> for PacketType {
    type Error = Error;
    fn try_from(v: u16) -> Result<Self> {
        Ok(match v {
            0 => PacketType::Syn,
            1 => PacketType::Connect,
            2 => PacketType::Data,
            3 => PacketType::Disconnect,
            4 => PacketType::Ping,
            8 => PacketType::Heartbeat,
            _ => return Err(Error::Invalid("unknown PRUDP packet type")),
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub supported_functions: Option<u32>,
    pub connection_signature: Option<[u8; 16]>,
    pub fragment_id: Option<u8>,
    pub initial_unreliable_sequence_id: Option<u16>,
    pub max_substream_id: Option<u8>,
}

impl Options {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        if let Some(v) = self.supported_functions {
            w.u8(0).u8(4).u32(v);
        }
        if let Some(v) = &self.connection_signature {
            w.u8(1).u8(16).bytes(v);
        }
        if let Some(v) = self.fragment_id {
            w.u8(2).u8(1).u8(v);
        }
        if let Some(v) = self.initial_unreliable_sequence_id {
            w.u8(3).u8(2).u16(v);
        }
        if let Some(v) = self.max_substream_id {
            w.u8(4).u8(1).u8(v);
        }
        w.0
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut o = Options::default();
        let mut r = Reader::new(bytes);
        while !r.remaining().is_empty() {
            let id = r.u8()?;
            let n = r.u8()? as usize;
            let mut v = Reader::new(r.bytes(n)?);
            match (id, n) {
                (0, 4) => o.supported_functions = Some(v.u32()?),
                (1, 16) => o.connection_signature = Some(v.bytes(16)?.try_into().unwrap()),
                (2, 1) => o.fragment_id = Some(v.u8()?),
                (3, 2) => o.initial_unreliable_sequence_id = Some(v.u16()?),
                (4, 1) => o.max_substream_id = Some(v.u8()?),
                _ => {} // unknown option: skip, its size told us how far
            }
        }
        Ok(o)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub source: u8,
    pub destination: u8,
    pub kind: PacketType,
    pub flags: u16,
    pub session_id: u8,
    pub substream_id: u8,
    pub sequence_id: u16,
    pub options: Options,
    pub payload: Vec<u8>,
}

/// Per-title signing context, built from the title's access key.
pub struct Signer {
    key: [u8; 16],
    key_sum: u32,
}

impl Signer {
    pub fn new(access_key: &[u8]) -> Self {
        Signer {
            key: Md5::digest(access_key).into(),
            key_sum: access_key.iter().map(|&b| b as u32).sum(),
        }
    }

    fn sign(&self, header: &[u8], session_key: &[u8], connection_signature: &[u8], options: &[u8], payload: &[u8]) -> [u8; 16] {
        let mut mac = Hmac::<Md5>::new_from_slice(&self.key).unwrap();
        for part in [header, session_key, &self.key_sum.to_le_bytes(), connection_signature, options, payload] {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }
}

impl Packet {
    /// Serializes and signs. `connection_signature` is the one the peer sent during the
    /// handshake; `session_key` is empty until the secure connection is set up.
    pub fn encode(&self, signer: &Signer, session_key: &[u8], connection_signature: &[u8]) -> Vec<u8> {
        let options = self.options.encode();
        let mut h = Writer::new();
        h.u8(VERSION)
            .u8(options.len() as u8)
            .u16(self.payload.len() as u16)
            .u8(self.source)
            .u8(self.destination)
            .u16(self.kind as u16 | self.flags << 4)
            .u8(self.session_id)
            .u8(self.substream_id)
            .u16(self.sequence_id);
        let signature = signer.sign(&h.0, session_key, connection_signature, &options, &self.payload);
        let mut out = Writer::new();
        out.bytes(&MAGIC).bytes(&h.0).bytes(&signature).bytes(&options).bytes(&self.payload);
        out.0
    }

    /// Parses one packet from the front of `buf` (a datagram may hold several) and checks its
    /// signature. Returns the packet and the number of bytes it used.
    pub fn decode(buf: &[u8], signer: &Signer, session_key: &[u8], connection_signature: &[u8]) -> Result<(Packet, usize)> {
        let mut r = Reader::new(buf);
        if r.bytes(2)? != MAGIC {
            return Err(Error::Invalid("bad PRUDP magic"));
        }
        let header = &buf[2..14.min(buf.len())];
        if r.u8()? != VERSION {
            return Err(Error::Invalid("unsupported PRUDP version"));
        }
        let options_len = r.u8()? as usize;
        let payload_len = r.u16()? as usize;
        let (source, destination) = (r.u8()?, r.u8()?);
        let type_flags = r.u16()?;
        let (session_id, substream_id, sequence_id) = (r.u8()?, r.u8()?, r.u16()?);
        let signature = r.bytes(16)?;
        let options = r.bytes(options_len)?;
        let payload = r.bytes(payload_len)?;
        if signer.sign(header, session_key, connection_signature, options, payload) != signature {
            return Err(Error::Invalid("bad PRUDP signature"));
        }
        let packet = Packet {
            source,
            destination,
            kind: PacketType::try_from(type_flags & 0xF)?,
            flags: type_flags >> 4,
            session_id,
            substream_id,
            sequence_id,
            options: Options::decode(options)?,
            payload: payload.to_vec(),
        };
        Ok((packet, HEADER_LEN + options_len + payload_len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Packet {
        Packet {
            source: 0xAF,
            destination: 0xA1,
            kind: PacketType::Data,
            flags: flags::RELIABLE | flags::NEED_ACK | flags::HAS_SIZE,
            session_id: 7,
            substream_id: 0,
            sequence_id: 42,
            options: Options { fragment_id: Some(0), ..Default::default() },
            payload: b"hello".to_vec(),
        }
    }

    #[test]
    fn round_trip_two_packets_in_one_datagram() {
        let signer = Signer::new(b"6f599f81");
        let (key, sig) = (&[1u8; 32][..], &[2u8; 16][..]);
        let mut syn = sample();
        syn.kind = PacketType::Syn;
        syn.options = Options { supported_functions: Some(4), connection_signature: Some([3; 16]), max_substream_id: Some(0), ..Default::default() };
        let mut datagram = sample().encode(&signer, key, sig);
        assert_eq!(&datagram[..4], &[0xEA, 0xD0, 1, 3]);
        datagram.extend(syn.encode(&signer, key, sig));

        let (a, used) = Packet::decode(&datagram, &signer, key, sig).unwrap();
        assert_eq!(a, sample());
        let (b, used2) = Packet::decode(&datagram[used..], &signer, key, sig).unwrap();
        assert_eq!(b, syn);
        assert_eq!(used + used2, datagram.len());
    }

    #[test]
    fn rejects_tampering_and_wrong_keys() {
        let signer = Signer::new(b"6f599f81");
        let mut bytes = sample().encode(&signer, &[], &[]);
        assert!(Packet::decode(&bytes, &Signer::new(b"other"), &[], &[]).is_err());
        assert!(Packet::decode(&bytes, &signer, &[1], &[]).is_err());
        *bytes.last_mut().unwrap() ^= 1;
        assert!(Packet::decode(&bytes, &signer, &[], &[]).is_err());
        assert!(Packet::decode(&bytes[..20], &signer, &[], &[]).is_err());
    }
}
