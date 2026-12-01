//! NEX data stream: little-endian primitives plus the NEX container encodings.

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Input ended before the value did.
    Eof,
    Invalid(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

pub struct Reader<'a> {
    buf: &'a [u8],
}

macro_rules! read_le {
    ($($name:ident: $t:ty),*) => {$(
        pub fn $name(&mut self) -> Result<$t> {
            Ok(<$t>::from_le_bytes(self.bytes(size_of::<$t>())?.try_into().unwrap()))
        }
    )*};
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    pub fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(Error::Eof);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }

    read_le!(u8: u8, u16: u16, u32: u32, u64: u64, i32: i32, i64: i64);

    pub fn bool(&mut self) -> Result<bool> {
        Ok(self.u8()? != 0)
    }

    /// u16 length (including the NUL terminator), then the bytes.
    pub fn string(&mut self) -> Result<String> {
        let n = self.u16()? as usize;
        let b = self.bytes(n)?;
        let b = b.strip_suffix(&[0]).unwrap_or(b);
        String::from_utf8(b.to_vec()).map_err(|_| Error::Invalid("string is not UTF-8"))
    }

    /// u32 length, then the bytes.
    pub fn buffer(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.bytes(n)
    }

    /// u16 length, then the bytes.
    pub fn qbuffer(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.bytes(n)
    }

    /// u32 count, then the items.
    pub fn list<T>(&mut self, mut item: impl FnMut(&mut Self) -> Result<T>) -> Result<Vec<T>> {
        let n = self.u32()? as usize;
        // Cap the preallocation by the input size so a forged count cannot exhaust memory.
        let mut out = Vec::with_capacity(n.min(self.buf.len()));
        for _ in 0..n {
            out.push(item(self)?);
        }
        Ok(out)
    }

    /// Structure header (u8 version, u32 content length), then the content, read in isolation
    /// so a reader that stops early still leaves the outer stream aligned.
    pub fn structure<T>(&mut self, body: impl FnOnce(&mut Reader<'a>, u8) -> Result<T>) -> Result<T> {
        let version = self.u8()?;
        let n = self.u32()? as usize;
        body(&mut Reader::new(self.bytes(n)?), version)
    }
}

#[derive(Default)]
pub struct Writer(pub Vec<u8>);

macro_rules! write_le {
    ($($name:ident: $t:ty),*) => {$(
        pub fn $name(&mut self, v: $t) -> &mut Self {
            self.0.extend_from_slice(&v.to_le_bytes());
            self
        }
    )*};
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    write_le!(u8: u8, u16: u16, u32: u32, u64: u64, i32: i32, i64: i64);

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(v as u8)
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }

    pub fn string(&mut self, s: &str) -> &mut Self {
        self.u16((s.len() + 1) as u16).bytes(s.as_bytes()).u8(0)
    }

    pub fn buffer(&mut self, b: &[u8]) -> &mut Self {
        self.u32(b.len() as u32).bytes(b)
    }

    pub fn qbuffer(&mut self, b: &[u8]) -> &mut Self {
        self.u16(b.len() as u16).bytes(b)
    }

    pub fn list<T>(&mut self, items: &[T], mut item: impl FnMut(&mut Self, &T)) -> &mut Self {
        self.u32(items.len() as u32);
        for i in items {
            item(self, i);
        }
        self
    }

    pub fn structure(&mut self, version: u8, body: impl FnOnce(&mut Writer)) -> &mut Self {
        let mut inner = Writer::new();
        body(&mut inner);
        self.u8(version).buffer(&inner.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut w = Writer::new();
        w.u32(0xDEADBEEF).string("Rustendo").buffer(&[1, 2, 3]).qbuffer(&[4]).bool(true);
        w.list(&[7u64, 8], |w, v| {
            w.u64(*v);
        });
        w.structure(1, |w| {
            w.u16(5).u16(6);
        });
        w.i64(-2);

        let mut r = Reader::new(&w.0);
        assert_eq!(r.u32().unwrap(), 0xDEADBEEF);
        assert_eq!(r.string().unwrap(), "Rustendo");
        assert_eq!(r.buffer().unwrap(), &[1, 2, 3]);
        assert_eq!(r.qbuffer().unwrap(), &[4]);
        assert!(r.bool().unwrap());
        assert_eq!(r.list(|r| r.u64()).unwrap(), vec![7, 8]);
        // Reads only the first field: the rest of the structure is skipped cleanly.
        assert_eq!(r.structure(|r, v| Ok((v, r.u16()?))).unwrap(), (1, 5));
        assert_eq!(r.i64().unwrap(), -2);
        assert!(r.remaining().is_empty());
    }

    #[test]
    fn rejects_truncated_and_forged_lengths() {
        assert_eq!(Reader::new(&[5, 0, b'a']).string(), Err(Error::Eof));
        assert_eq!(Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF]).list(|r| r.u8()), Err(Error::Eof));
    }
}
