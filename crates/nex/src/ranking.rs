//! Ranking (protocol 112). In Mario Kart 8 Deluxe it carries each player's profile as well as
//! scores: a player uploads its own profile block (Mii, names, country) after signing in and
//! asks for the blocks of the players it meets by pid. Others' names and flags come from here.
//!
//! Wire shapes as seen from Nintendo's own server (public notes from a capture):
//! - 4 UploadCommonData(buffer, u64 unique id) -> nothing.
//! - 22 (MK8) blocks by pid: u32 count + count × u64 pid -> a structure (version 0) holding
//!   u32 count + one qBuffer per pid, in the order asked, empty for a pid with no block.
//! - 16 one competition's ranking and 18 the competition list: an empty list is a valid answer.
//! - 17 race result and 19 time-trial result uploads -> nothing.
//!
//! shortcut: profile blocks live in memory only and scores are accepted and dropped; keep them
//! in the database once tournaments and leaderboards are wanted.
use crate::auth::code;
use crate::stream::{Reader, Writer};
use std::collections::HashMap;
use std::sync::Mutex;

pub const PROTOCOL: u16 = 112;

pub mod method {
    pub const UPLOAD_COMMON_DATA: u32 = 4;
    pub const COMPETITION_RANKING: u32 = 16;
    pub const UPLOAD_RACE_RESULT: u32 = 17;
    pub const COMPETITION_INFO: u32 = 18;
    pub const UPLOAD_TIME_TRIAL: u32 = 19;
    pub const COMMON_DATA_BY_PIDS: u32 = 22;
}

/// The captured block is 132 bytes; anything far larger is not a profile.
const MAX_BLOCK: usize = 4096;
/// A lobby holds 12; more than this in one request is not a real one.
const MAX_PIDS: u32 = 256;

#[derive(Default)]
pub struct Ranking {
    common_data: Mutex<HashMap<u64, Vec<u8>>>,
}

impl Ranking {
    /// Answers one Ranking call from `pid`. `Err(None)`: bad parameters.
    pub fn call(&self, pid: u64, method: u32, params: &[u8]) -> Result<Vec<u8>, Option<u32>> {
        let mut r = Reader::new(params);
        let bad = |_| None;
        let mut w = Writer::new();
        match method {
            method::UPLOAD_COMMON_DATA => {
                let block = r.buffer().map_err(bad)?;
                if block.len() > MAX_BLOCK {
                    return Err(None);
                }
                self.common_data.lock().unwrap().insert(pid, block.to_vec());
            }
            method::COMMON_DATA_BY_PIDS => {
                let n = r.u32().map_err(bad)?;
                if n > MAX_PIDS {
                    return Err(None);
                }
                let pids = (0..n).map(|_| r.u64()).collect::<crate::stream::Result<Vec<_>>>().map_err(bad)?;
                let data = self.common_data.lock().unwrap();
                w.structure(0, |w| {
                    w.u32(n);
                    for p in &pids {
                        w.qbuffer(data.get(p).map_or(&[][..], Vec::as_slice));
                    }
                });
            }
            method::COMPETITION_RANKING | method::COMPETITION_INFO => {
                w.u32(0);
            }
            method::UPLOAD_RACE_RESULT | method::UPLOAD_TIME_TRIAL => {}
            _ => return Err(Some(code::NOT_IMPLEMENTED)),
        }
        Ok(w.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_come_back_in_the_order_asked() {
        let rk = Ranking::default();
        let mut up = Writer::new();
        up.buffer(&[0x52, 0x46, 0, 0, 7]).u64(0);
        assert_eq!(rk.call(5, method::UPLOAD_COMMON_DATA, &up.0), Ok(vec![]));

        let mut ask = Writer::new();
        ask.u32(2).u64(9).u64(5);
        let body = rk.call(1, method::COMMON_DATA_BY_PIDS, &ask.0).unwrap();
        let mut r = Reader::new(&body);
        let (first, second) = r
            .structure(|r, v| {
                assert_eq!((v, r.u32()?), (0, 2));
                Ok((r.qbuffer()?.to_vec(), r.qbuffer()?.to_vec()))
            })
            .unwrap();
        assert_eq!((first, second), (vec![], vec![0x52, 0x46, 0, 0, 7]), "unknown pid empty, known one as uploaded");

        assert_eq!(rk.call(1, method::COMPETITION_INFO, &[]), Ok(vec![0; 4]));
        assert_eq!(rk.call(1, method::UPLOAD_RACE_RESULT, &[1, 2, 3]), Ok(vec![]));
        assert_eq!(rk.call(1, 1, &[]), Err(Some(code::NOT_IMPLEMENTED)));
        assert_eq!(rk.call(1, method::COMMON_DATA_BY_PIDS, &[0xff; 4]), Err(None));
    }
}
