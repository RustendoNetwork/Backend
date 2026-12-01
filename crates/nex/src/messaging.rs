//! MessageDelivery (protocol 27): the server hands a player a message unasked, as an RMC request
//! `DeliverMessage(AnyDataHolder<UserMessage>)`. ACNH takes messages from the NookLink app this way.
//!
//! Layout read from ACNH's own NEX code (3.0.3): DeliverMessage is method 1; a UserMessage is
//! Data, then id, parent id, sender pid, reception DateTime, lifetime, flags, subject, sender
//! name, MessageRecipient {utility, pid, gathering id}; a BinaryMessage adds its body as a
//! qBuffer. Every structure carries a version byte and a length, as elsewhere in NEX.

use crate::stream::Writer;

pub const PROTOCOL: u16 = 27;
pub const DELIVER_MESSAGE: u32 = 1;

const HOLDER_NAME: &str = "BinaryMessage";

/// A message with a binary body, for one player.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BinaryMessage {
    pub id: u32,
    pub sender_pid: u64,
    /// NEX DateTime (`kerberos::datetime`).
    pub reception_time: u64,
    pub subject: String,
    pub sender: String,
    pub recipient_pid: u64,
    pub body: Vec<u8>,
}

impl BinaryMessage {
    /// The DeliverMessage parameters: the message as an AnyDataHolder.
    pub fn deliver_params(&self) -> Vec<u8> {
        let mut inner = Writer::new();
        inner.structure(0, |_| {}); // Data: no fields
        inner.structure(0, |w| {
            w.u32(self.id).u32(0).u64(self.sender_pid).u64(self.reception_time).u32(0).u32(0);
            w.string(&self.subject).string(&self.sender);
            w.structure(0, |w| {
                w.u32(1).u64(self.recipient_pid).u32(0); // recipient type 1: a player
            });
        });
        inner.structure(0, |w| {
            w.qbuffer(&self.body);
        });
        let mut w = Writer::new();
        w.string(HOLDER_NAME).u32(inner.0.len() as u32 + 4).buffer(&inner.0);
        w.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::Reader;

    #[test]
    fn deliver_params_layout() {
        let m = BinaryMessage { id: 5, sender_pid: 7, reception_time: 9, subject: "s".into(), sender: "n".into(), recipient_pid: 11, body: vec![1, 2, 3] };
        let params = m.deliver_params();
        let mut r = Reader::new(&params);
        assert_eq!(r.string().unwrap(), "BinaryMessage");
        let len = r.u32().unwrap();
        let inner = r.buffer().unwrap();
        assert_eq!(len as usize, inner.len() + 4);
        let mut r = Reader::new(inner);
        r.structure(|_, _| Ok(())).unwrap();
        let (id, sender, recipient) = r
            .structure(|r, _| {
                let id = r.u32()?;
                r.u32()?;
                let sender = r.u64()?;
                assert_eq!((r.u64()?, r.u32()?, r.u32()?), (9, 0, 0));
                assert_eq!((r.string()?, r.string()?), ("s".to_string(), "n".to_string()));
                let recipient = r.structure(|r, _| Ok((r.u32()?, r.u64()?, r.u32()?)))?;
                Ok((id, sender, recipient))
            })
            .unwrap();
        assert_eq!((id, sender, recipient), (5, 7, (1, 11, 0)));
        assert_eq!(r.structure(|r, _| Ok(r.qbuffer()?.to_vec())).unwrap(), [1, 2, 3]);
    }
}
