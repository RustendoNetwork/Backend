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

/// Size of a Switch Mii (`nn::mii::CharInfo`): 16-byte create id, then the nickname as 11
/// UTF-16LE units (10 and a terminator), then one byte per face field.
const CHAR_INFO: usize = 0x58;

/// The Mii name in a profile block: the nickname of a Switch CharInfo in it, the layout MK8
/// Deluxe ghost files hold their Mii in. `None` when no CharInfo is found.
/// shortcut: the block's own layout is unknown (a fixed offset matched no real upload), so this
/// scans for a CharInfo whose name and first face fields are in range; read it at a fixed
/// offset once a logged block shows where it sits.
pub fn mii_name(block: &[u8]) -> Option<String> {
    // Reading a few bytes too early also passes, with create id bytes in front of the name: the
    // shortest name is the real one.
    (0..=block.len().checked_sub(CHAR_INFO)?)
        .filter_map(|at| char_info_name(&block[at..at + CHAR_INFO]))
        .min_by_key(|n| n.encode_utf16().count())
}

/// The nickname of `c` if it reads as a CharInfo.
fn char_info_name(c: &[u8]) -> Option<String> {
    let units: Vec<u16> = c[0x10..0x26].chunks_exact(2).map(|u| u16::from_le_bytes([u[0], u[1]])).collect();
    let len = units.iter().position(|&u| u == 0)?;
    // font region, favorite color, gender, height, build, type, region move: each below its limit.
    let fields_ok = c[0x26..0x2d].iter().zip([4, 12, 2, 128, 128, 2, 4]).all(|(&v, max)| v < max);
    if len == 0 || len > 10 || units[len..].iter().any(|&u| u != 0) || !fields_ok {
        return None;
    }
    let name = String::from_utf16(&units[..len]).ok()?;
    (!name.trim().is_empty() && !name.chars().any(char::is_control)).then_some(name)
}

#[derive(Default)]
pub struct Ranking {
    common_data: Mutex<HashMap<u64, Vec<u8>>>,
}

impl Ranking {
    /// The profile block `pid` last uploaded.
    pub fn common_data_of(&self, pid: u64) -> Option<Vec<u8>> {
        self.common_data.lock().unwrap_or_else(|e| e.into_inner()).get(&pid).cloned()
    }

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
                self.common_data.lock().unwrap_or_else(|e| e.into_inner()).insert(pid, block.to_vec());
            }
            method::COMMON_DATA_BY_PIDS => {
                let n = r.u32().map_err(bad)?;
                if n > MAX_PIDS {
                    return Err(None);
                }
                let pids = (0..n).map(|_| r.u64()).collect::<crate::stream::Result<Vec<_>>>().map_err(bad)?;
                let data = self.common_data.lock().unwrap_or_else(|e| e.into_inner());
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

    /// A CharInfo named `name`: font region 0, favorite color 5, male, height and build 64.
    fn char_info(name: &str) -> Vec<u8> {
        let mut c = vec![0xAA; 16];
        let mut nick = [0u8; 22];
        for (i, u) in name.encode_utf16().enumerate() {
            nick[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        c.extend(nick);
        c.extend([0, 5, 0, 64, 64, 0, 0]);
        c.resize(CHAR_INFO, 3);
        c
    }

    #[test]
    fn mii_name_is_found_wherever_the_char_info_sits() {
        for offset in [0, 4, 33] {
            let mut block = vec![0x52; offset];
            block.extend(char_info("Mario\u{e9}"));
            block.extend([0x41; 40]);
            assert_eq!(mii_name(&block).as_deref(), Some("Mario\u{e9}"), "at {offset}");
        }

        let rk = Ranking::default();
        let mut up = Writer::new();
        let block = char_info("player");
        up.buffer(&block).u64(0);
        rk.call(7, method::UPLOAD_COMMON_DATA, &up.0).unwrap();
        assert_eq!(rk.common_data_of(7).as_deref().and_then(mii_name).as_deref(), Some("player"));
        assert_eq!(rk.common_data_of(8), None);

        assert_eq!(mii_name(&block[..CHAR_INFO - 1]), None, "too short");
        assert_eq!(mii_name(&char_info("")), None, "empty name");
        let mut bad = char_info("player");
        bad[0x28] = 2; // gender
        assert_eq!(mii_name(&bad), None, "face field out of range");
        let mut bad = char_info("player");
        bad[0x22] = 1; // a unit after the terminator
        assert_eq!(mii_name(&bad), None, "not zero-padded");
        assert_eq!(mii_name(&[0x41; 132]), None, "no terminator");
    }
}
