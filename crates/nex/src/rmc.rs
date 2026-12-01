//! RMC (remote method call) framing carried inside PRUDP DATA packets.
//!
//! Request:  u32 size | u8 protocol|0x80 [u16 protocol if 0x7F] | u32 call id | u32 method | params
//! Success:  u32 size | u8 protocol [u16] | u8 1 | u32 call id | u32 method|0x8000 | body
//! Error:    u32 size | u8 protocol [u16] | u8 0 | u32 error code | u32 call id

use crate::stream::{Error, Reader, Result, Writer};

const REQUEST_FLAG: u8 = 0x80;
const EXTENDED_PROTOCOL: u8 = 0x7F;
const METHOD_RESPONSE_FLAG: u32 = 0x8000;

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub protocol: u16,
    pub call_id: u32,
    pub method: u32,
    pub params: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Response {
    Success { protocol: u16, call_id: u32, method: u32, body: Vec<u8> },
    Error { protocol: u16, call_id: u32, code: u32 },
}

fn write_protocol(w: &mut Writer, protocol: u16, flag: u8) {
    if protocol < EXTENDED_PROTOCOL as u16 {
        w.u8(protocol as u8 | flag);
    } else {
        w.u8(EXTENDED_PROTOCOL | flag).u16(protocol);
    }
}

/// Returns (protocol, is_request).
fn read_protocol(r: &mut Reader) -> Result<(u16, bool)> {
    let b = r.u8()?;
    let id = b & !REQUEST_FLAG;
    let protocol = if id == EXTENDED_PROTOCOL { r.u16()? } else { id as u16 };
    Ok((protocol, b & REQUEST_FLAG != 0))
}

fn framed(body: Writer) -> Vec<u8> {
    let mut w = Writer::new();
    w.buffer(&body.0);
    w.0
}

/// Strips the u32 size prefix, checking it matches the input.
fn unframe(bytes: &[u8]) -> Result<Reader<'_>> {
    let mut r = Reader::new(bytes);
    let n = r.u32()? as usize;
    if n != r.remaining().len() {
        return Err(Error::Invalid("RMC size does not match message"));
    }
    Ok(r)
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        write_protocol(&mut w, self.protocol, REQUEST_FLAG);
        w.u32(self.call_id).u32(self.method).bytes(&self.params);
        framed(w)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = unframe(bytes)?;
        let (protocol, is_request) = read_protocol(&mut r)?;
        if !is_request {
            return Err(Error::Invalid("not an RMC request"));
        }
        Ok(Request { protocol, call_id: r.u32()?, method: r.u32()?, params: r.remaining().to_vec() })
    }
}

impl Response {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Response::Success { protocol, call_id, method, body } => {
                write_protocol(&mut w, *protocol, 0);
                w.u8(1).u32(*call_id).u32(method | METHOD_RESPONSE_FLAG).bytes(body);
            }
            Response::Error { protocol, call_id, code } => {
                write_protocol(&mut w, *protocol, 0);
                w.u8(0).u32(*code).u32(*call_id);
            }
        }
        framed(w)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = unframe(bytes)?;
        let (protocol, is_request) = read_protocol(&mut r)?;
        if is_request {
            return Err(Error::Invalid("not an RMC response"));
        }
        Ok(if r.bool()? {
            let call_id = r.u32()?;
            let method = r.u32()? & !METHOD_RESPONSE_FLAG;
            Response::Success { protocol, call_id, method, body: r.remaining().to_vec() }
        } else {
            let code = r.u32()?;
            Response::Error { protocol, call_id: r.u32()?, code }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip_and_layout() {
        let req = Request { protocol: 10, call_id: 1, method: 2, params: vec![9] };
        let bytes = req.encode();
        assert_eq!(bytes, [10, 0, 0, 0, 0x8A, 1, 0, 0, 0, 2, 0, 0, 0, 9]);
        assert_eq!(Request::decode(&bytes).unwrap(), req);
        assert!(Response::decode(&bytes).is_err());
    }

    #[test]
    fn extended_protocol_and_responses() {
        let req = Request { protocol: 0x1234, call_id: 3, method: 4, params: vec![] };
        assert_eq!(Request::decode(&req.encode()).unwrap(), req);
        for resp in [
            Response::Success { protocol: 0x1234, call_id: 3, method: 4, body: vec![1, 2] },
            Response::Error { protocol: 11, call_id: 3, code: 0x8068_000B },
        ] {
            assert_eq!(Response::decode(&resp.encode()).unwrap(), resp);
        }
    }

    #[test]
    fn rejects_bad_size() {
        let mut bytes = Request { protocol: 1, call_id: 0, method: 0, params: vec![] }.encode();
        bytes.push(0);
        assert!(Request::decode(&bytes).is_err());
    }
}
