//! The Penne frontline wire format: length-prefixed FlatBuffers envelopes, the builder for the
//! frames we send, a bounds-checked reader for the frames the console sends, and a stream decoder.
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

    fn place_u64(&mut self, v: u64) {
        self.grow(8);
        self.head -= 8;
        self.buf[self.head..self.head + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// A NUL-terminated string: `u32 len`, bytes, 0. Returns its offset.
    fn create_string(&mut self, s: &str) -> usize {
        self.prep(4, s.len() + 1);
        self.place(0);
        for &c in s.as_bytes().iter().rev() {
            self.place(c);
        }
        self.place_u32(s.len() as u32);
        self.offset()
    }

    /// A vector of uoffsets (tables or strings), in the given order. Returns its offset.
    fn create_offset_vector(&mut self, offs: &[usize]) -> usize {
        self.prep(4, 4 * offs.len());
        for &off in offs.iter().rev() {
            self.prep(4, 0);
            self.place_u32((self.offset() + 4 - off) as u32);
        }
        self.place_u32(offs.len() as u32);
        self.offset()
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

    fn prepend_u16_slot(&mut self, slot: usize, v: u16) {
        self.prep(2, 0);
        self.place_u16(v);
        self.add_slot(slot, 2);
    }

    fn prepend_u64_slot(&mut self, slot: usize, v: u64) {
        self.prep(8, 0);
        self.place_u64(v);
        self.add_slot(slot, 8);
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
        self.finish(root)
    }

    /// The steady-state envelope, as the console writes its own frames:
    /// `{0: type, 1: payload, 2: string "NX", 3: u64 issued, 4: u64 expires}`.
    fn finish_message(&mut self, slot: u8, payload: usize, now: u64) -> Vec<u8> {
        let nx = self.create_string("NX");
        self.start_table(5);
        self.prepend_u64_slot(4, now + MESSAGE_TTL);
        self.prepend_u64_slot(3, now);
        self.prepend_uoffset_slot(2, nx);
        self.prepend_uoffset_slot(1, payload);
        self.prepend_u8_slot(0, slot);
        let root = self.end_table();
        self.finish(root)
    }

    /// Writes the root uoffset in front of everything and returns the finished buffer.
    fn finish(&mut self, root: usize) -> Vec<u8> {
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
    frame(&build_handover_result(0))
}

/// `u32-LE len` + body: the framing in both directions.
pub(super) fn frame(body: &[u8]) -> Vec<u8> {
    let mut f = (body.len() as u32).to_le_bytes().to_vec();
    f.extend_from_slice(body);
    f
}

/// Envelope union slots the frontline reads or writes.
pub(super) mod kind {
    pub const PUT_RECORD: u8 = 0x04;
    pub const DELETE_RECORD: u8 = 0x05;
    pub const ROOT_HASH: u8 = 0x06;
    pub const LEAF_HASH: u8 = 0x07;
    pub const SYNC_COMPLETE: u8 = 0x08;
    pub const ACK: u8 = 0x09;
    pub const POWER_STATE: u8 = 0x0e;
    pub const PING: u8 = 0x10;
    pub const PONG: u8 = 0x11;
    pub const SUBSCRIBE_TOPIC: u8 = 0x17;
    pub const DA_PRESENCE: u8 = 0x1b;
    pub const RELOAD_LINK: u8 = 0x1e;
}

/// The validity window the console puts on its own frames (issued + 3600, seen live); ours mirror it.
const MESSAGE_TTL: u64 = 3600;

/// `Ack { 0: string }`. The console sends most requests and then waits for an Ack carrying the
/// exact string it expects (a record name, a power state, ...); a missing Ack times the request out.
pub(super) fn build_ack(name: &str, now: u64) -> Vec<u8> {
    let mut b = Builder::new(64 + name.len());
    let s = b.create_string(name);
    b.start_table(1);
    b.prepend_uoffset_slot(0, s);
    let payload = b.end_table();
    b.finish_message(kind::ACK, payload, now)
}

/// `Pong { 0: u64 }`, carrying the Ping's first field back.
pub(super) fn build_pong(echo: u64, now: u64) -> Vec<u8> {
    let mut b = Builder::new(64);
    b.start_table(1);
    b.prepend_u64_slot(0, echo);
    let payload = b.end_table();
    b.finish_message(kind::PONG, payload, now)
}

/// `Ping { 0: u64, 1: u64, 2: u64 }`, the console's own shape; it answers with a Pong.
pub(super) fn build_ping(f0: u64, now: u64) -> Vec<u8> {
    let mut b = Builder::new(64);
    b.start_table(3);
    b.prepend_u64_slot(2, 0);
    b.prepend_u64_slot(1, 0);
    b.prepend_u64_slot(0, f0);
    let payload = b.end_table();
    b.finish_message(kind::PING, payload, now)
}

/// The sync answer: a RootHash whose entry vector is empty ("this server holds no records"). The
/// console answers SyncComplete and enters its steady state; a RootHash that lists namespaces
/// invites a LeafHash drill-down instead.
pub(super) fn build_empty_root_hash(now: u64) -> Vec<u8> {
    let mut b = Builder::new(64);
    let entries = b.create_offset_vector(&[]);
    b.start_table(1);
    b.prepend_uoffset_slot(0, entries);
    let payload = b.end_table();
    b.finish_message(kind::ROOT_HASH, payload, now)
}

/// The npns routing token the system friends module listens on (its own program id). npns hands a
/// message whose receivers include it to the friends event watcher.
pub(super) const FRIENDS_RECEIVER: &str = "0x010000000000000e";

/// A notification for a module on the console: a kind-1 message inside a `PutRecord`. The console
/// queues it and hands `body` to whichever module listens on one of `receivers`, as an event for
/// the console account `account` (32 hex chars, the id in its `/v1/accounts/<id>/...` calls).
///
/// ```text
/// Envelope  {0: 0x04, 1: →PutRecord, 2: "NX", 3: u64 issued, 4: u64 expires}
/// PutRecord {0: [Entry] (one), 1: u8 1}
/// Entry     {0: u8 1 (message), 1: →Message}
/// Message   {0: name, 1: u16 1, 2: →Meta, 4: body}
/// Meta      {1: receivers, 2: account, 4: "" (must be present)}
/// ```
/// `None` when the name (47) or body (4095) is longer than the console's parser accepts.
pub(super) fn build_message(name: &str, receivers: &str, account: &str, body: &str, now: u64) -> Option<Vec<u8>> {
    if name.len() > 47 || body.len() > 4095 {
        return None;
    }
    let mut b = Builder::new(256 + body.len());
    let tag = b.create_string("");
    let acct = b.create_string(account);
    let recv = b.create_string(receivers);
    b.start_table(5);
    b.prepend_uoffset_slot(4, tag);
    b.prepend_uoffset_slot(2, acct);
    b.prepend_uoffset_slot(1, recv);
    let meta = b.end_table();

    let body = b.create_string(body);
    let name = b.create_string(name);
    b.start_table(5);
    b.prepend_uoffset_slot(4, body);
    b.prepend_uoffset_slot(2, meta);
    b.prepend_u16_slot(1, 1);
    b.prepend_uoffset_slot(0, name);
    let msg = b.end_table();

    b.start_table(2);
    b.prepend_uoffset_slot(1, msg);
    b.prepend_u8_slot(0, 1);
    let entry = b.end_table();
    let entries = b.create_offset_vector(&[entry]);
    b.start_table(2);
    b.prepend_u8_slot(1, 1);
    b.prepend_uoffset_slot(0, entries);
    let payload = b.end_table();
    Some(b.finish_message(kind::PUT_RECORD, payload, now))
}

/// Test fixture for console requests: `{0: ty, 1: →{i: strings[i]}}`.
#[cfg(test)]
pub(super) fn build_strings(ty: u8, strings: &[&str]) -> Vec<u8> {
    let mut b = Builder::new(64);
    let offs: Vec<usize> = strings.iter().map(|s| b.create_string(s)).collect();
    b.start_table(offs.len());
    for (i, &off) in offs.iter().enumerate().rev() {
        b.prepend_uoffset_slot(i, off);
    }
    let payload = b.end_table();
    b.finish_envelope(ty, payload)
}

/// Test fixture for `PowerState {0: u16}`; `None` leaves the field out, as FlatBuffers does for 0.
#[cfg(test)]
pub(super) fn build_power_state(code: Option<u16>) -> Vec<u8> {
    let mut b = Builder::new(64);
    b.start_table(1);
    if let Some(c) = code {
        b.prepend_u16_slot(0, c);
    }
    let payload = b.end_table();
    b.finish_envelope(kind::POWER_STATE, payload)
}

/// Test fixture for `DAPresence {0: device account, 1: nsa id, 2: {0: u8 state, 1: extras}}`.
#[cfg(test)]
#[allow(dead_code)] // used by account.rs tests; the public build has none
pub(super) fn build_da_presence(device: &str, nsa: &str, state: u8, extras: &str) -> Vec<u8> {
    let mut b = Builder::new(64);
    let (device, nsa, extras) = (b.create_string(device), b.create_string(nsa), b.create_string(extras));
    b.start_table(2);
    b.prepend_uoffset_slot(1, extras);
    b.prepend_u8_slot(0, state);
    let presence = b.end_table();
    b.start_table(3);
    b.prepend_uoffset_slot(2, presence);
    b.prepend_uoffset_slot(1, nsa);
    b.prepend_uoffset_slot(0, device);
    let payload = b.end_table();
    b.finish_envelope(kind::DA_PRESENCE, payload)
}

/// Test fixture for the console's own record upload: `PutRecord {0: [Entry {0: 2, 1: →Record
/// {0: name}}]}`.
#[cfg(test)]
pub(super) fn build_put_record(name: &str) -> Vec<u8> {
    let mut b = Builder::new(64);
    let s = b.create_string(name);
    b.start_table(1);
    b.prepend_uoffset_slot(0, s);
    let record = b.end_table();
    b.start_table(2);
    b.prepend_uoffset_slot(1, record);
    b.prepend_u8_slot(0, 2);
    let entry = b.end_table();
    let entries = b.create_offset_vector(&[entry]);
    b.start_table(1);
    b.prepend_uoffset_slot(0, entries);
    let payload = b.end_table();
    b.finish_envelope(kind::PUT_RECORD, payload)
}

/// A table inside a received buffer. Every read is bounds-checked: malformed input reads as an
/// absent field, never a panic.
#[derive(Clone, Copy)]
pub(super) struct Table<'a> {
    buf: &'a [u8],
    pos: usize,
    vtable: usize,
}

fn get<const N: usize>(buf: &[u8], at: usize) -> Option<[u8; N]> {
    buf.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    get(buf, at).map(u16::from_le_bytes)
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    get(buf, at).map(u32::from_le_bytes)
}

impl<'a> Table<'a> {
    /// The root table of a frame body.
    pub(super) fn root(buf: &'a [u8]) -> Option<Self> {
        Self::at(buf, u32_at(buf, 0)? as usize)
    }

    fn at(buf: &'a [u8], pos: usize) -> Option<Self> {
        let soffset = i32::from_le_bytes(get(buf, pos)?);
        let vtable = usize::try_from(pos as i64 - soffset as i64).ok()?;
        u16_at(buf, vtable)?;
        Some(Table { buf, pos, vtable })
    }

    /// Where field `id`'s data starts, if present.
    fn field(&self, id: usize) -> Option<usize> {
        let entry = 4 + 2 * id;
        if entry + 2 > u16_at(self.buf, self.vtable)? as usize {
            return None;
        }
        match u16_at(self.buf, self.vtable + entry)? {
            0 => None,
            off => Some(self.pos + off as usize),
        }
    }

    fn indirect(&self, id: usize) -> Option<usize> {
        let at = self.field(id)?;
        at.checked_add(u32_at(self.buf, at)? as usize)
    }

    pub(super) fn u8(&self, id: usize) -> Option<u8> {
        self.buf.get(self.field(id)?).copied()
    }

    pub(super) fn u16(&self, id: usize) -> Option<u16> {
        u16_at(self.buf, self.field(id)?)
    }

    pub(super) fn u64(&self, id: usize) -> Option<u64> {
        get(self.buf, self.field(id)?).map(u64::from_le_bytes)
    }

    pub(super) fn str(&self, id: usize) -> Option<&'a str> {
        let at = self.indirect(id)?;
        let len = u32_at(self.buf, at)? as usize;
        std::str::from_utf8(self.buf.get(at + 4..(at + 4).checked_add(len)?)?).ok()
    }

    pub(super) fn table(&self, id: usize) -> Option<Table<'a>> {
        Self::at(self.buf, self.indirect(id)?)
    }

    /// Element `i` of the vector of tables at field `id`.
    pub(super) fn vec_table(&self, id: usize, i: usize) -> Option<Table<'a>> {
        let at = self.indirect(id)?;
        if i >= u32_at(self.buf, at)? as usize {
            return None;
        }
        let elem = at + 4 + 4 * i;
        Self::at(self.buf, elem.checked_add(u32_at(self.buf, elem)? as usize)?)
    }
}

/// Largest frame the console may send us; its own messages are a few hundred bytes.
const MAX_FRAME: usize = 64 * 1024;

/// Splits the console's uplink byte stream into frame bodies, however the HTTP chunks fall.
#[derive(Default)]
pub(super) struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    pub(super) fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The next whole frame body, `Ok(None)` while one is still arriving. A zero or oversized length
    /// is a broken stream (the console's own decoder rejects both too).
    pub(super) fn next(&mut self) -> Result<Option<Vec<u8>>, String> {
        let Some(len) = u32_at(&self.buf, 0) else { return Ok(None) };
        let len = len as usize;
        if len == 0 || len > MAX_FRAME {
            return Err(format!("bad frame length {len}"));
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let body = self.buf[4..4 + len].to_vec();
        self.buf.drain(..4 + len);
        Ok(Some(body))
    }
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

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// The envelope every steady-state frame carries, ours and the console's alike.
    fn assert_console_envelope(frame: &[u8], ty: u8, now: u64) {
        let root = Table::root(frame).unwrap();
        assert_eq!((root.u8(0), root.str(2), root.u64(3), root.u64(4)), (Some(ty), Some("NX"), Some(now), Some(now + MESSAGE_TTL)));
    }

    #[test]
    fn console_frames_use_the_nx_envelope() {
        // A SyncComplete a live console sent (2026-12-20): the layout our replies copy.
        let sync = unhex("180000000000000000000e002000070008000c00100018000e0000000000000824000000140000002518286b000000003526286b00000000020000004e5800000400040004000000");
        assert_console_envelope(&sync, kind::SYNC_COMPLETE, 0x6b281825);
    }

    #[test]
    fn reader_reads_what_builder_writes() {
        let ack = build_ack("c-friends.inv.subsTypes", 1000);
        assert_console_envelope(&ack, kind::ACK, 1000);
        assert_eq!(Table::root(&ack).unwrap().table(1).unwrap().str(0), Some("c-friends.inv.subsTypes"));

        let pong = build_pong(0x1122334455667788, 1000);
        assert_console_envelope(&pong, kind::PONG, 1000);
        assert_eq!(Table::root(&pong).unwrap().table(1).unwrap().u64(0), Some(0x1122334455667788));

        let rh = build_empty_root_hash(1000);
        assert_console_envelope(&rh, kind::ROOT_HASH, 1000);
        let payload = Table::root(&rh).unwrap().table(1).unwrap();
        assert!(payload.vec_table(0, 0).is_none(), "entry vector must be empty");
        assert_eq!(u32_at(&rh, payload.indirect(0).unwrap()), Some(0));
    }

    #[test]
    fn message_nests_as_the_console_reads_it() {
        let m = build_message("friend_deleted", FRIENDS_RECEIVER, &"ab".repeat(16), "{}", 5).unwrap();
        assert_console_envelope(&m, kind::PUT_RECORD, 5);
        let root = Table::root(&m).unwrap();
        let put = root.table(1).unwrap();
        assert_eq!(put.u8(1), Some(1));
        assert!(put.vec_table(0, 1).is_none(), "exactly one entry");
        let entry = put.vec_table(0, 0).unwrap();
        assert_eq!(entry.u8(0), Some(1));
        let msg = entry.table(1).unwrap();
        assert_eq!((msg.str(0), msg.str(4)), (Some("friend_deleted"), Some("{}")));
        assert_eq!(get::<2>(msg.buf, msg.field(1).unwrap()), Some([1, 0]));
        let meta = msg.table(2).unwrap();
        assert_eq!((meta.str(1), meta.str(4)), (Some(FRIENDS_RECEIVER), Some("")));
        assert_eq!(meta.str(2).map(str::len), Some(32));
        assert!(build_message(&"n".repeat(48), "", "", "", 0).is_none());
    }

    #[test]
    fn reader_survives_garbage() {
        for junk in [&[][..], &[0xff; 3], &[0xff; 64], &[4, 0, 0, 0, 0x80, 0, 0, 0]] {
            if let Some(t) = Table::root(junk) {
                let _ = (t.u8(0), t.str(1), t.table(1), t.vec_table(0, 0), t.u64(3));
            }
        }
    }

    #[test]
    fn frames_split_across_chunks() {
        let a = frame(&build_pong(1, 0));
        let b = frame(&build_ack("x", 0));
        let stream = [a.clone(), b.clone()].concat();
        let mut r = FrameReader::default();
        r.push(&stream[..3]);
        assert_eq!(r.next(), Ok(None));
        r.push(&stream[3..a.len() + 5]);
        assert_eq!(r.next(), Ok(Some(a[4..].to_vec())));
        assert_eq!(r.next(), Ok(None));
        r.push(&stream[a.len() + 5..]);
        assert_eq!(r.next(), Ok(Some(b[4..].to_vec())));
        r.push(&[0, 0, 0, 0]);
        assert!(r.next().is_err());
    }
}
