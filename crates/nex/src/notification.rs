//! NotificationEvents (protocol 14): messages the server sends players unasked, as an RMC
//! request `ProcessNotificationEvent(NotificationEvent)`. The client's response is ignored.
//!
//! The structure layout, 3001 (joined; param3 = player count) and 109000 match an ACNH capture.
//! shortcut: the other type numbers and their params are from public notes, not yet seen.

use crate::rmc::Request;
use crate::stream::{Reader, Result, Writer};
use std::sync::atomic::{AtomicU32, Ordering};

pub const PROTOCOL: u16 = 14;
pub const PROCESS_NOTIFICATION_EVENT: u32 = 1;

/// Event types: main type * 1000 + subtype.
pub mod kind {
    /// param1 = gathering id, param2 = joining pid, str = join message, param3 = player count.
    pub const PARTICIPANT_JOINED: u32 = 3001;
    /// param1 = gathering id, param2 = pid that dropped.
    pub const PARTICIPANT_DISCONNECTED: u32 = 3007;
    /// param1 = gathering id, param2 = pid that left, str = leave message.
    pub const PARTICIPANT_LEFT: u32 = 3008;
    /// param1 = gathering id, param2 = new owner.
    pub const OWNERSHIP_CHANGED: u32 = 4000;
    /// param1 = gathering id.
    pub const HOST_CHANGED: u32 = 110_000;
    /// param1 = gathering id; sent when the owner closes the session (ACNH: gates closed).
    pub const GATHERING_UNREGISTERED: u32 = 109_000;
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationEvent {
    pub source_pid: u64,
    pub kind: u32,
    pub param1: u64,
    pub param2: u64,
    pub str_param: String,
    pub param3: u64,
}

impl NotificationEvent {
    pub fn write(&self, w: &mut Writer) {
        w.structure(0, |w| {
            w.u64(self.source_pid).u32(self.kind).u64(self.param1).u64(self.param2);
            w.string(&self.str_param).u64(self.param3);
        });
    }

    pub fn read(r: &mut Reader) -> Result<Self> {
        r.structure(|r, _| {
            Ok(NotificationEvent {
                source_pid: r.u64()?,
                kind: r.u32()?,
                param1: r.u64()?,
                param2: r.u64()?,
                str_param: r.string()?,
                param3: r.u64()?,
            })
        })
    }

    /// The RMC request that delivers this event; each gets its own call id.
    pub fn to_request(&self) -> Vec<u8> {
        static CALL_ID: AtomicU32 = AtomicU32::new(1);
        let mut w = Writer::new();
        self.write(&mut w);
        let call_id = CALL_ID.fetch_add(1, Ordering::Relaxed);
        Request { protocol: PROTOCOL, call_id, method: PROCESS_NOTIFICATION_EVENT, params: w.0 }.encode()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip() {
        let e = NotificationEvent { source_pid: 7, kind: kind::PARTICIPANT_JOINED, param1: 3, param2: 7, str_param: "hi".into(), param3: 2 };
        let (a, b) = (Request::decode(&e.to_request()).unwrap(), Request::decode(&e.to_request()).unwrap());
        assert_eq!((a.protocol, a.method), (PROTOCOL, PROCESS_NOTIFICATION_EVENT));
        assert_ne!(a.call_id, b.call_id);
        assert_eq!(NotificationEvent::read(&mut Reader::new(&a.params)).unwrap(), e);
    }
}
