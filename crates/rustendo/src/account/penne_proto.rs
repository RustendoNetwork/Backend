//! The one Penne frame the push frontline must send on connect: a `HandoverResult(0)`.
//!
//! When the console opens the `fro-` frontline it reads exactly one message (70s deadline) and
//! accepts only a HandoverResult or a Reset; anything else, or silence, fails the connection and it
//! retries. Result 0 means "continue to normal operation". The frame body is a FlatBuffers-style
//! envelope `{ type: u8, payload: table }`; this is a faithful port of the builder that produces it,
//! so the bytes match what a working server sends. A length-prefixed frame is `u32-LE length` then
//! the payload.

/// FlatBuffers-style builder, back-to-front, matching the reference encoder byte for byte.
struct Builder {
    buf: Vec<u8>,
    head: usize,
    minalign: usize,
    vtable: Vec<usize>,
    field_low: isize,
}

impl Builder {
    fn new(size: usize) -> Self {
        let size = size.max(16);
        Builder { buf: vec![0u8; size], head: size, minalign: 1, vtable: Vec::new(), field_low: -1 }
    }

    fn offset(&self) -> usize {
        self.buf.len() - self.head
    }

    fn grow(&mut self, need: usize) {
        if self.head >= need {
            return;
        }
        let mut size = self.buf.len() * 2;
        while size - self.head < need {
            size *= 2;
        }
        let base = size - (self.buf.len() - self.head);
        let mut nbuf = vec![0u8; size];
        nbuf[base..].copy_from_slice(&self.buf[self.head..]);
        self.buf = nbuf;
        self.head = base;
    }

    fn place(&mut self, v: u8) {
        self.grow(1);
        self.head -= 1;
        self.buf[self.head] = v;
    }

    /// Align the head so a `size`-byte field lands `size`-aligned after `additional` further bytes.
    fn prep(&mut self, size: usize, additional: usize) {
        if size > self.minalign {
            self.minalign = size;
        }
        let cur = (self.offset() + additional) as isize;
        let align = ((-cur) & (size as isize - 1)) as usize;
        for _ in 0..align {
            self.place(0);
        }
    }

    fn place_u16(&mut self, v: u16) {
        self.grow(2);
        self.head -= 2;
        self.buf[self.head..self.head + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn place_u32(&mut self, v: u32) {
        self.grow(4);
        self.head -= 4;
        self.buf[self.head..self.head + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn start_table(&mut self, fields: usize) {
        self.vtable = vec![0; fields];
        self.field_low = -1;
    }

    fn add_slot(&mut self, slot: usize, size: usize) {
        self.vtable[slot] = self.offset();
        let low = self.offset() as isize - size as isize;
        if self.field_low < 0 || low < self.field_low {
            self.field_low = low;
        }
    }

    fn prepend_u8_slot(&mut self, slot: usize, v: u8) {
        self.prep(1, 0);
        self.place(v);
        self.add_slot(slot, 1);
    }

    fn prepend_uoffset_slot(&mut self, slot: usize, off: usize) {
        self.prep(4, 0);
        self.place_u32((self.offset() + 4 - off) as u32);
        self.add_slot(slot, 4);
    }

    fn end_table(&mut self) -> usize {
        let mut used = self.vtable.len();
        while used > 0 && self.vtable[used - 1] == 0 {
            used -= 1;
        }
        self.prep(4, 0);
        self.place_u32(0);
        let s = self.offset();
        for i in (0..used).rev() {
            self.prep(2, 0);
            let off = if self.vtable[i] != 0 { (s - self.vtable[i]) as u16 } else { 0 };
            self.place_u16(off);
        }
        self.prep(2, 0);
        let tsize = if self.field_low >= 0 { s - self.field_low as usize } else { 4 };
        self.place_u16(tsize as u16);
        self.prep(2, 0);
        self.place_u16((4 + 2 * used) as u16);
        let v_off = self.offset();
        let pos = self.buf.len() - s;
        let soffset = (v_off as i32 - s as i32) as u32;
        self.buf[pos..pos + 4].copy_from_slice(&soffset.to_le_bytes());
        self.vtable.clear();
        self.field_low = -1;
        s
    }

    fn finish_envelope(&mut self, slot: u8, payload: usize) -> Vec<u8> {
        self.start_table(2);
        self.prepend_uoffset_slot(1, payload);
        self.prepend_u8_slot(0, slot);
        let root = self.end_table();
        let ma = self.minalign;
        self.prep(ma, 4);
        self.place_u32((self.offset() + 4 - root) as u32);
        self.buf[self.head..].to_vec()
    }
}

/// `HandoverResult` is union type 0x0c; its payload is a one-field table carrying the result byte.
fn build_handover_result(result: u8) -> Vec<u8> {
    let mut b = Builder::new(32);
    b.start_table(1);
    b.prepend_u8_slot(0, result);
    let payload = b.end_table();
    b.finish_envelope(0x0c, payload)
}

/// The length-prefixed HandoverResult(0) frame to send first on the frontline: `u32-LE len` + body.
pub(super) fn handover_frame() -> Vec<u8> {
    let body = build_handover_result(0);
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(&body);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cross-check: the builder's HandoverResult(0) envelope, derived independently byte for byte.
    // Root envelope (type 0x0c + payload uoffset), then the one-field payload table.
    #[test]
    fn handover_result_bytes() {
        #[rustfmt::skip]
        let want: [u8; 40] = [
            0x0c, 0x00, 0x00, 0x00, // root uoffset -> root table at 12
            0x08, 0x00,             // root vtable size (4 + 2 fields)
            0x0c, 0x00,             // root table size
            0x07, 0x00,             // field 0 (type u8) offset
            0x08, 0x00,             // field 1 (payload uoffset) offset
            0x08, 0x00, 0x00, 0x00, // root soffset
            0x00, 0x00, 0x00,       // pad
            0x0c,                   // type = HandoverResult (0x0c)
            0x0c, 0x00, 0x00, 0x00, // payload uoffset
            0x00, 0x00,             // pad
            0x06, 0x00,             // payload vtable size (4 + 1 field)
            0x08, 0x00,             // payload table size
            0x07, 0x00,             // payload field 0 offset
            0x06, 0x00, 0x00, 0x00, // payload soffset
            0x00, 0x00, 0x00,       // pad
            0x00,                   // result byte = 0
        ];
        assert_eq!(build_handover_result(0), want, "builder output must match the hand derivation");
    }

    #[test]
    fn frame_is_length_prefixed() {
        let f = handover_frame();
        let len = u32::from_le_bytes([f[0], f[1], f[2], f[3]]) as usize;
        assert_eq!(len, f.len() - 4);
        assert_eq!(len, 40);
    }
}
