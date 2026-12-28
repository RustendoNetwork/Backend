//! DataStore (protocol 115): objects (a file plus metadata) a player posts and others fetch. ACNH
//! 3.0.3 keeps Slumber Islands here. Seen from the game (captured):
//!
//! - SearchObject (12): searchTarget 9, dataTypes [1], one tag: the player's ACNH user id in
//!   lower-case hex; at most 20 results.
//! - PreparePostObject (24): name "Slot0", dataType 1, about 1.3 MB, owner-only permissions (3),
//!   tags [user id, island id] (both lower-case hex), no persistence slot (0xffff), extraData
//!   ["Unknown", "", "", "", "", ""].
//!
//! The other methods follow the NEX DataStore layouts and are not yet checked against the game.
//! Storage and upload URLs are the server's business ([`Backend`]); this module only reads and
//! writes the wire format. Every structure carries a version byte and a length.

use crate::auth::code;
use crate::stream::{Reader, Result, Writer};

pub const PROTOCOL: u16 = 115;

pub mod method {
    /// Super Smash Bros. Ultimate's player record ([`call_record`](super::call_record)).
    pub const GET_META: u32 = 8;
    pub const POST_META_BINARY: u32 = 21;
    pub const CHANGE_META: u32 = 38;
    pub const PREPARE_UPDATE_OBJECT: u32 = 10;
    pub const COMPLETE_UPDATE_OBJECT: u32 = 11;
    pub const SEARCH_OBJECT: u32 = 12;
    pub const PREPARE_POST_OBJECT: u32 = 24;
    pub const PREPARE_GET_OBJECT: u32 = 25;
    pub const COMPLETE_POST_OBJECT: u32 = 26;
    pub const GET_OBJECT_INFOS: u32 = 45;
}

/// DataStore result codes (`0x8068_xxxx`).
pub mod error {
    pub const PERMISSION_DENIED: u32 = 0x8068_0003;
    pub const NOT_FOUND: u32 = 0x8068_0004;
    pub const SYSTEM_FILE_ERROR: u32 = 0x8068_0009;
    pub const OVER_CAPACITY: u32 = 0x8068_000A;
}

/// What the game sends with PreparePostObject.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PostParam {
    pub size: u32,
    pub name: String,
    pub data_type: u16,
    pub meta_binary: Vec<u8>,
    pub permission: u8,
    pub del_permission: u8,
    pub flag: u32,
    pub period: u16,
    pub tags: Vec<String>,
}

/// ChangeMeta's `modifiesFlag` bits: which fields to replace. 0x40 (updated time), 0x100 (referred
/// count) and 0x200 (status) are not kept.
pub mod modifies {
    pub const NAME: u32 = 0x01;
    pub const PERMISSION: u32 = 0x02;
    pub const DEL_PERMISSION: u32 = 0x04;
    pub const PERIOD: u32 = 0x08;
    pub const META_BINARY: u32 = 0x10;
    pub const TAGS: u32 = 0x20;
    pub const DATA_TYPE: u32 = 0x80;
}

/// Which record a call means: `data_id`, or when that is 0 the one in `owner`'s persistence `slot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordKey {
    pub data_id: u64,
    pub owner: u64,
    pub slot: u16,
}

/// SearchObject's filters that the server applies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchParam {
    pub tags: Vec<String>,
    pub data_types: Vec<u16>,
    pub offset: u32,
    pub size: u32,
}

/// One stored object, as SearchObject reports it (DataStoreMetaInfo).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetaInfo {
    pub data_id: u64,
    pub owner: u64,
    pub size: u32,
    pub name: String,
    pub data_type: u16,
    pub meta_binary: Vec<u8>,
    pub permission: u8,
    pub del_permission: u8,
    /// NEX DateTime (`kerberos::datetime`).
    pub created: u64,
    pub updated: u64,
    pub period: u16,
    pub flag: u32,
    pub tags: Vec<String>,
}

/// Where a file goes or comes from: a URL with no extra headers or form fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub url: String,
}

/// One stored object as admin tools see it: Unix seconds, not wire-packed NEX dates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminObject {
    pub data_id: u64,
    pub owner: u64,
    pub size: u32,
    pub name: String,
    pub created: u64,
    pub updated: u64,
    pub tags: Vec<String>,
    /// False while its first upload is not complete (its file is not there yet).
    pub uploaded: bool,
}

/// The server's object store. `pid` is the caller; errors are NEX result codes.
pub trait Backend: Send + Sync {
    /// A new object, not visible until [`Backend::complete_post`]: its data id and upload URL.
    fn prepare_post(&self, pid: u64, p: &PostParam) -> std::result::Result<(u64, Transfer), u32>;
    fn complete_post(&self, pid: u64, data_id: u64, success: bool) -> std::result::Result<(), u32>;
    /// The download URL and size.
    fn prepare_get(&self, pid: u64, data_id: u64) -> std::result::Result<(Transfer, u32), u32>;
    /// Total matches, then the page asked for.
    fn search(&self, pid: u64, p: &SearchParam) -> (u32, Vec<MetaInfo>);
    /// The new version and its upload URL.
    fn prepare_update(&self, pid: u64, data_id: u64, size: u32) -> std::result::Result<(u32, Transfer), u32>;
    fn complete_update(&self, pid: u64, data_id: u64, version: u32, success: bool) -> std::result::Result<(), u32>;
    /// Stores a record that is all metadata (no file), replacing `pid`'s last one in `slot`: its data id.
    fn post_record(&self, _pid: u64, _slot: u16, _p: &PostParam) -> std::result::Result<u64, u32> {
        Err(code::NOT_IMPLEMENTED)
    }
    fn record(&self, _pid: u64, _key: RecordKey) -> std::result::Result<MetaInfo, u32> {
        Err(code::NOT_IMPLEMENTED)
    }
    /// Replaces the fields of `pid`'s record that `flags` ([`modifies`]) names.
    fn change_record(&self, _pid: u64, _key: RecordKey, _flags: u32, _p: &PostParam) -> std::result::Result<(), u32> {
        Err(code::NOT_IMPLEMENTED)
    }
    /// Every object of the store, for admin tools (default: none).
    fn admin_objects(&self) -> Vec<AdminObject> {
        Vec::new()
    }
    /// One object's file bytes, for admin tools that read its contents.
    fn admin_file(&self, _data_id: u64) -> Option<Vec<u8>> {
        None
    }
    /// Deletes any object and its file, whoever owns it (default: not supported).
    fn admin_delete(&self, _data_id: u64) -> std::result::Result<(), u32> {
        Err(error::NOT_FOUND)
    }
}

/// Answers one DataStore call. `Err(None)` means the parameters did not parse.
pub fn call(backend: &dyn Backend, pid: u64, method: u32, params: &[u8]) -> std::result::Result<Vec<u8>, Option<u32>> {
    let mut r = Reader::new(params);
    let mut w = Writer::new();
    match method {
        method::SEARCH_OBJECT => {
            let p = r.structure(|r, _| read_search_param(r)).map_err(|_| None)?;
            let (total, found) = backend.search(pid, &p);
            w.structure(0, |w| {
                w.u32(total).list(&found, write_meta_info).u8(0); // total count type 0: exact
            });
        }
        method::PREPARE_POST_OBJECT => {
            let p = r.structure(|r, _| read_post_param(r)).map_err(|_| None)?;
            let (data_id, t) = backend.prepare_post(pid, &p)?;
            w.structure(0, |w| {
                w.u64(data_id);
                write_transfer(w, &t);
            });
        }
        method::COMPLETE_POST_OBJECT => {
            let (data_id, success) = r.structure(|r, _| Ok((r.u64()?, r.bool()?))).map_err(|_| None)?;
            backend.complete_post(pid, data_id, success)?;
        }
        method::PREPARE_GET_OBJECT => {
            // dataId, lockId, persistence target, access password, extraData: only the id is used.
            let data_id = r.structure(|r, _| r.u64()).map_err(|_| None)?;
            let (t, size) = backend.prepare_get(pid, data_id)?;
            write_get_info(&mut w, &t, size, data_id);
        }
        method::GET_OBJECT_INFOS => {
            // ACNH asks with the ids SearchObject found before loading a Slumber Island.
            let ids = r.list(|r| r.u64()).map_err(|_| None)?;
            let got: Vec<_> = ids.iter().map(|&id| (id, backend.prepare_get(pid, id))).collect();
            w.list(&got, |w, (id, g)| match g {
                Ok((t, size)) => write_get_info(w, t, *size, *id),
                Err(_) => write_get_info(w, &Transfer { url: String::new() }, 0, *id),
            });
            w.list(&got, |w, (_, g)| {
                w.u32(*g.as_ref().err().unwrap_or(&code::SUCCESS));
            });
        }
        method::PREPARE_UPDATE_OBJECT => {
            let (data_id, size) = r.structure(|r, _| Ok((r.u64()?, r.u32()?))).map_err(|_| None)?;
            let (version, t) = backend.prepare_update(pid, data_id, size)?;
            w.structure(0, |w| {
                w.u32(version);
                write_transfer(w, &t);
            });
        }
        method::COMPLETE_UPDATE_OBJECT => {
            let (data_id, version, success) = r.structure(|r, _| Ok((r.u64()?, r.u32()?, r.bool()?))).map_err(|_| None)?;
            backend.complete_update(pid, data_id, version, success)?;
        }
        _ => return Err(Some(code::NOT_IMPLEMENTED)),
    }
    Ok(w.0)
}

/// Answers GetMeta, PostMetaBinary and ChangeMeta. Super Smash Bros. Ultimate keeps one record per
/// player with them (persistence slot 0, about 900 bytes): read at login, posted when a match
/// starts if there was none, changed after the results. Its game judges disconnects by it.
/// `Err(None)` means the parameters did not parse.
pub fn call_record(backend: &dyn Backend, pid: u64, method: u32, params: &[u8]) -> std::result::Result<Vec<u8>, Option<u32>> {
    let mut r = Reader::new(params);
    let mut w = Writer::new();
    match method {
        method::GET_META => {
            let key = r
                .structure(|r, _| {
                    let data_id = r.u64()?;
                    let (owner, slot) = read_persistence_target(r)?;
                    Ok(RecordKey { data_id, owner, slot })
                })
                .map_err(|_| None)?;
            write_meta_info(&mut w, &backend.record(pid, key)?);
        }
        method::POST_META_BINARY => {
            let (p, slot) = r
                .structure(|r, _| {
                    let p = read_post_param(r)?;
                    r.list(|r| r.structure(|_, _| Ok(())))?; // ratingInitParams
                    Ok((p, r.structure(|r, _| r.u16())?))
                })
                .map_err(|_| None)?;
            w.u64(backend.post_record(pid, slot, &p)?);
        }
        method::CHANGE_META => {
            let (key, flags, p) = r.structure(|r, _| read_change_param(r)).map_err(|_| None)?;
            backend.change_record(pid, key, flags, &p)?;
        }
        _ => return Err(Some(code::NOT_IMPLEMENTED)),
    }
    Ok(w.0)
}

/// owner, slot
fn read_persistence_target(r: &mut Reader) -> Result<(u64, u16)> {
    r.structure(|r, _| Ok((r.u64()?, r.u16()?)))
}

fn read_change_param(r: &mut Reader) -> Result<(RecordKey, u32, PostParam)> {
    let (data_id, flags) = (r.u64()?, r.u32()?);
    let name = r.string()?;
    let permission = read_permission(r)?;
    let del_permission = read_permission(r)?;
    let period = r.u16()?;
    let meta_binary = r.qbuffer()?.to_vec();
    let tags = r.list(|r| r.string())?;
    r.u64()?; // updatePassword
    r.u32()?; // referredCnt
    let data_type = r.u16()?;
    r.u8()?; // status
    // shortcut: compareParam is not checked (Smash sends comparison flag 0, nothing to compare);
    // check it once a game sets one.
    r.structure(|_, _| Ok(()))?;
    let (owner, slot) = read_persistence_target(r)?;
    let p = PostParam { name, data_type, meta_binary, permission, del_permission, period, tags, ..Default::default() };
    Ok((RecordKey { data_id, owner, slot }, flags, p))
}

fn read_search_param(r: &mut Reader) -> Result<SearchParam> {
    r.u8()?; // searchTarget
    r.list(|r| r.u64())?; // ownerIds
    r.u8()?; // ownerType
    r.list(|r| r.u64())?; // destinationIds
    r.u16()?; // dataType
    for _ in 0..4 {
        r.u64()?; // created after/before, updated after/before
    }
    r.u32()?; // referDataId
    let tags = r.list(|r| r.string())?;
    r.u8()?; // resultOrderColumn
    r.u8()?; // resultOrder
    let (offset, size) = r.structure(|r, _| Ok((r.u32()?, r.u32()?)))?;
    r.u8()?; // resultOption
    r.u32()?; // minimalRatingFrequency
    r.bool()?; // useCache
    r.bool()?; // totalCountEnabled
    let data_types = r.list(|r| r.u16())?;
    Ok(SearchParam { tags, data_types, offset, size })
}

fn read_permission(r: &mut Reader) -> Result<u8> {
    r.structure(|r, _| {
        let p = r.u8()?;
        r.list(|r| r.u64())?; // recipients
        Ok(p)
    })
}

fn read_post_param(r: &mut Reader) -> Result<PostParam> {
    let size = r.u32()?;
    let name = r.string()?;
    let data_type = r.u16()?;
    let meta_binary = r.qbuffer()?.to_vec();
    let permission = read_permission(r)?;
    let del_permission = read_permission(r)?;
    let flag = r.u32()?;
    let period = r.u16()?;
    r.u32()?; // referDataId
    let tags = r.list(|r| r.string())?;
    // ratingInitParams, persistenceInitParam and extraData follow; only `call_record` reads on.
    Ok(PostParam { size, name, data_type, meta_binary, permission, del_permission, flag, period, tags })
}

fn write_transfer(w: &mut Writer, t: &Transfer) {
    w.string(&t.url).u32(0).u32(0).buffer(&[]); // url, no request headers, no form fields, no CA cert
}

/// DataStoreReqGetInfo: url, no request headers, size, no CA cert, data id.
fn write_get_info(w: &mut Writer, t: &Transfer, size: u32, data_id: u64) {
    w.structure(0, |w| {
        w.string(&t.url).u32(0).u32(size).buffer(&[]).u64(data_id);
    });
}

fn write_permission(w: &mut Writer, p: u8) {
    w.structure(0, |w| {
        w.u8(p).u32(0); // no recipients
    });
}

fn write_meta_info(w: &mut Writer, m: &MetaInfo) {
    w.structure(0, |w| {
        w.u64(m.data_id).u64(m.owner).u32(m.size).string(&m.name).u16(m.data_type).qbuffer(&m.meta_binary);
        write_permission(w, m.permission);
        write_permission(w, m.del_permission);
        w.u64(m.created).u64(m.updated).u16(m.period).u8(0).u32(0).u32(0).u32(m.flag); // status, referredCnt, referDataId
        w.u64(m.updated).u64(0); // referredTime, expireTime
        w.list(&m.tags, |w, t| {
            w.string(t);
        });
        w.u32(0); // no ratings
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// ACNH's own calls (3.0.3), from nex-secure's log.
    const SEARCH: &str = "006300000009000000000000000000fffffb7e3f3f9c000000fb7e3f3f9c000000fb7e3f3f9c000000fb7e3f3f9c00000000000000010000001100363465623365376137313931313133310006010008000000000000001400000001000000000000010000000100";
    const POST: &str = "007900000031d114000600536c6f7430000100000000050000000300000000000500000003000000000000000032fb0000000002000000110036346562336537613731393131313331000900356330386437343900000000000003000000ffff01060000000800556e6b6e6f776e00010000010000010000010000010000";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[derive(Default)]
    struct Mem(Mutex<Vec<(MetaInfo, bool)>>);

    impl Backend for Mem {
        fn prepare_post(&self, pid: u64, p: &PostParam) -> std::result::Result<(u64, Transfer), u32> {
            let mut v = self.0.lock().unwrap();
            let m = MetaInfo { data_id: v.len() as u64 + 1, owner: pid, size: p.size, name: p.name.clone(), tags: p.tags.clone(), data_type: p.data_type, ..Default::default() };
            v.push((m, false));
            Ok((v.len() as u64, Transfer { url: format!("https://x/{}", v.len()) }))
        }
        fn complete_post(&self, _: u64, id: u64, ok: bool) -> std::result::Result<(), u32> {
            self.0.lock().unwrap().iter_mut().find(|(m, _)| m.data_id == id).ok_or(error::NOT_FOUND)?.1 = ok;
            Ok(())
        }
        fn prepare_get(&self, _: u64, id: u64) -> std::result::Result<(Transfer, u32), u32> {
            let v = self.0.lock().unwrap();
            let (m, _) = v.iter().find(|(m, done)| m.data_id == id && *done).ok_or(error::NOT_FOUND)?;
            Ok((Transfer { url: format!("https://x/{id}") }, m.size))
        }
        fn search(&self, _: u64, p: &SearchParam) -> (u32, Vec<MetaInfo>) {
            let found: Vec<_> = self.0.lock().unwrap().iter().filter(|(m, done)| *done && p.tags.iter().all(|t| m.tags.contains(t))).map(|(m, _)| m.clone()).collect();
            (found.len() as u32, found)
        }
        fn prepare_update(&self, _: u64, _: u64, _: u32) -> std::result::Result<(u32, Transfer), u32> {
            Err(error::NOT_FOUND)
        }
        fn complete_update(&self, _: u64, _: u64, _: u32, _: bool) -> std::result::Result<(), u32> {
            Err(error::NOT_FOUND)
        }
    }

    fn search(b: &Mem) -> (u32, Vec<(u64, u32, String, Vec<String>)>) {
        let body = call(b, 7, method::SEARCH_OBJECT, &hex(SEARCH)).unwrap();
        let mut r = Reader::new(&body);
        r.structure(|r, _| {
            let total = r.u32()?;
            let found = r.list(|r| {
                r.structure(|r, _| {
                    let (id, _owner, size, name) = (r.u64()?, r.u64()?, r.u32()?, r.string()?);
                    r.u16()?;
                    r.qbuffer()?;
                    read_permission(r)?;
                    read_permission(r)?;
                    for _ in 0..2 { r.u64()?; }
                    (r.u16()?, r.u8()?, r.u32()?, r.u32()?, r.u32()?, r.u64()?, r.u64()?);
                    let tags = r.list(|r| r.string())?;
                    assert_eq!(r.u32()?, 0);
                    Ok((id, size, name, tags))
                })
            })?;
            assert_eq!(r.u8()?, 0);
            Ok((total, found))
        })
        .unwrap()
    }

    #[test]
    fn reads_the_games_params() {
        let search = hex(SEARCH);
        let mut r = Reader::new(&search);
        let s = r.structure(|r, _| read_search_param(r)).unwrap();
        assert_eq!(s, SearchParam { tags: vec!["64eb3e7a71911131".into()], data_types: vec![1], offset: 0, size: 20 });
        let post = hex(POST);
        let mut r = Reader::new(&post);
        let p = r.structure(|r, _| read_post_param(r)).unwrap();
        assert_eq!((p.size, p.name.as_str(), p.data_type, p.permission, p.del_permission), (1364273, "Slot0", 1, 3, 3));
        assert_eq!(p.tags, ["64eb3e7a71911131", "5c08d749"]);
    }

    #[test]
    fn post_complete_search_get() {
        let b = Mem::default();
        assert_eq!(search(&b), (0, vec![]));

        let body = call(&b, 7, method::PREPARE_POST_OBJECT, &hex(POST)).unwrap();
        let (id, url) = Reader::new(&body)
            .structure(|r, _| Ok((r.u64()?, r.string()?, r.u32()?, r.u32()?, r.buffer()?.len())))
            .map(|(id, url, h, f, ca)| {
                assert_eq!((h, f, ca), (0, 0, 0));
                (id, url)
            })
            .unwrap();
        assert_eq!((id, url.as_str()), (1, "https://x/1"));
        assert_eq!(search(&b).0, 0, "not visible before CompletePostObject");

        let mut w = Writer::new();
        w.structure(0, |w| {
            w.u64(id).bool(true);
        });
        assert_eq!(call(&b, 7, method::COMPLETE_POST_OBJECT, &w.0).unwrap(), Vec::<u8>::new());
        assert_eq!(search(&b), (1, vec![(1, 1364273, "Slot0".into(), vec!["64eb3e7a71911131".into(), "5c08d749".into()])]));

        let mut w = Writer::new();
        w.structure(0, |w| {
            w.u64(id).u32(0).structure(0, |w| {
                w.u64(0).u16(0xffff);
            }).u64(0).u32(0);
        });
        let body = call(&b, 7, method::PREPARE_GET_OBJECT, &w.0).unwrap();
        let got = Reader::new(&body).structure(|r, _| Ok((r.string()?, r.u32()?, r.u32()?, r.buffer()?.len(), r.u64()?))).unwrap();
        assert_eq!(got, ("https://x/1".into(), 0, 1364273, 0, 1));

        // GetObjectInfos as ACNH sends it (ids [1]), then with an id that does not exist.
        assert_eq!(&call(&b, 7, method::GET_OBJECT_INFOS, &hex("010000000100000000000000")).unwrap()[..4], [1, 0, 0, 0]);
        let mut w = Writer::new();
        w.list(&[1u64, 9], |w, id| {
            w.u64(*id);
        });
        let body = call(&b, 7, method::GET_OBJECT_INFOS, &w.0).unwrap();
        let mut r = Reader::new(&body);
        let infos = r.list(|r| r.structure(|r, _| Ok((r.string()?, r.u32()?, r.u32()?, r.buffer()?.len(), r.u64()?)))).unwrap();
        assert_eq!(infos, [("https://x/1".into(), 0, 1364273, 0, 1), (String::new(), 0, 0, 0, 9)]);
        assert_eq!(r.list(|r| r.u32()).unwrap(), [code::SUCCESS, error::NOT_FOUND]);
        assert_eq!(call(&b, 7, 1, &[]), Err(Some(code::NOT_IMPLEMENTED)));
    }
}
