//! Protobuf without schemas: NPLN's messages are known by field number only, so they are read as lists of
//! fields and written field by field.

/// One field's value as it is on the wire.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Val<'a> {
    Varint(u64),
    I64(u64),
    I32(u32),
    Len(&'a [u8]),
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Every field of a message, in order; None when it is not a well-formed message.
pub fn decode(m: &[u8]) -> Option<Vec<(u64, Val<'_>)>> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < m.len() {
        let key = varint(m, &mut i)?;
        let v = match key & 7 {
            0 => Val::Varint(varint(m, &mut i)?),
            1 => {
                let b = m.get(i..i + 8)?;
                i += 8;
                Val::I64(u64::from_le_bytes(b.try_into().ok()?))
            }
            5 => {
                let b = m.get(i..i + 4)?;
                i += 4;
                Val::I32(u32::from_le_bytes(b.try_into().ok()?))
            }
            2 => {
                let n = varint(m, &mut i)? as usize;
                let b = m.get(i..i.checked_add(n)?)?;
                i += n;
                Val::Len(b)
            }
            _ => return None,
        };
        out.push((key >> 3, v));
    }
    Some(out)
}

/// Every length-delimited value of field `n` (strings, bytes, submessages).
pub fn all(m: &[u8], n: u64) -> Vec<&[u8]> {
    decode(m)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(f, v)| match v {
            Val::Len(b) if f == n => Some(b),
            _ => None,
        })
        .collect()
}

pub fn first(m: &[u8], n: u64) -> Option<&[u8]> {
    all(m, n).into_iter().next()
}

pub fn string(m: &[u8], n: u64) -> String {
    first(m, n).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default()
}

pub fn uint(m: &[u8], n: u64) -> Option<u64> {
    decode(m)?.into_iter().find_map(|(f, v)| match v {
        Val::Varint(x) if f == n => Some(x),
        _ => None,
    })
}

/// A repeated number field, packed or not.
pub fn numbers(m: &[u8], n: u64) -> Vec<u64> {
    let mut out = Vec::new();
    for (f, v) in decode(m).unwrap_or_default() {
        match v {
            Val::Varint(x) if f == n => out.push(x),
            Val::Len(b) if f == n => {
                let mut i = 0;
                while let Some(x) = varint(b, &mut i) {
                    out.push(x);
                }
            }
            _ => {}
        }
    }
    out
}

/// A message being written.
#[derive(Default, Clone)]
pub struct Out(pub Vec<u8>);

impl Out {
    pub fn new() -> Self {
        Self::default()
    }
    fn key(&mut self, n: u64, wire: u64) {
        self.raw_varint((n << 3) | wire);
    }
    fn raw_varint(&mut self, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.0.push(byte);
                return;
            }
            self.0.push(byte | 0x80);
        }
    }
    pub fn varint(mut self, n: u64, v: u64) -> Self {
        self.key(n, 0);
        self.raw_varint(v);
        self
    }
    pub fn bytes(mut self, n: u64, b: &[u8]) -> Self {
        self.key(n, 2);
        self.raw_varint(b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }
    pub fn str(self, n: u64, s: &str) -> Self {
        self.bytes(n, s.as_bytes())
    }
    pub fn msg(self, n: u64, m: &Out) -> Self {
        self.bytes(n, &m.0)
    }
    pub fn fixed64(mut self, n: u64, v: u64) -> Self {
        self.key(n, 1);
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn fixed32(mut self, n: u64, v: u32) -> Self {
        self.key(n, 5);
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn raw(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }
}

/// google.protobuf.Timestamp (or Duration): 1 seconds.
pub fn seconds(s: u64) -> Out {
    Out::new().varint(1, s)
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let m = Out::new().str(1, "a").varint(2, 300).fixed64(3, 7).bytes(1, b"b");
        let f = decode(&m.0).unwrap();
        assert_eq!(f[1], (2, Val::Varint(300)));
        assert_eq!(f[2], (3, Val::I64(7)));
        assert_eq!(all(&m.0, 1), vec![&b"a"[..], &b"b"[..]]);
        assert_eq!(string(&m.0, 1), "a");
        assert_eq!(uint(&m.0, 2), Some(300));
        assert!(decode(&[0x0a, 5, 1]).is_none());
        assert_eq!(numbers(&Out::new().varint(4, 7).bytes(4, &[1, 0xac, 2]).0, 4), vec![7, 1, 300]);
    }
}
