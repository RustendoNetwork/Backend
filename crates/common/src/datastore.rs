//! Rustendo's NEX DataStore (protocol 115, see `rustendo_nex::datastore`): ACNH's Slumber Islands,
//! Mario Kart 8 Deluxe's ghosts, Super Smash Bros. Ultimate's player records (metadata only, no file). Each game has its own store: nex-secure keeps the metadata in
//! `<data>/<game>/datastore.json`; files live in `<data>/<game>/datastore/`. The game uploads and downloads them through datastore-api (crates/datastore) at URLs
//! signed with `RUSTENDO_INTERNAL_KEY`, so datastore-api checks a URL without reading this store.
//!
//! An upload goes to `<id>.<version>.part`; CompletePostObject / CompleteUpdateObject turn it into
//! `<id>.bin`. A post is version 0, each update the next version.

use crate::{store::JsonStore, util::now};
use hmac::{Hmac, Mac};
use rustendo_nex::{
    datastore::{AdminObject, Backend, MetaInfo, PostParam, RecordKey, SearchParam, Transfer, error, modifies},
    kerberos::datetime,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::{Path, PathBuf};

/// Largest file accepted (Slumber Islands are about 1.3 MB).
pub const MAX_BYTES: u32 = 16 << 20;
/// Largest metadata binary of a record (NEX's own limit; Smash sends about 900 bytes).
const MAX_META: usize = 1024;
/// NEX gives each player this many persistence slots; `NO_SLOT` means none.
const SLOTS: u16 = 16;
const NO_SLOT: u16 = 0xffff;
/// Default upload / download base: a Nintendo name, so the runtime sends it to Rustendo and
/// sni-router hands it to datastore-api.
const DEFAULT_URL: &str = "https://api.hac.lp1.acbaa.srv.nintendo.net/datastore";
/// NEX permission 0: anyone may read.
const PUBLIC: u8 = 0;
/// A post never completed after this long (seconds) is abandoned: it is dropped, with any partial
/// upload, at the next post. No game takes a day to send a file.
const ABANDONED_AFTER: u64 = 24 * 60 * 60;

#[derive(Default, Serialize, Deserialize)]
struct Data {
    next_id: u64,
    objects: Vec<Object>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Object {
    id: u64,
    owner: u64,
    size: u32,
    name: String,
    data_type: u16,
    meta_binary: Vec<u8>,
    permission: u8,
    del_permission: u8,
    flag: u32,
    period: u16,
    tags: Vec<String>,
    /// Unix seconds.
    created: u64,
    updated: u64,
    /// The version in `<id>.bin`; posted objects start at 0.
    version: u32,
    /// Visible to searches and downloads (its first upload completed).
    done: bool,
    /// The persistence slot of a record (metadata only); None for objects with a file.
    #[serde(default)]
    slot: Option<u16>,
}

impl Object {
    fn is(&self, key: RecordKey) -> bool {
        self.slot.is_some() && if key.data_id != 0 { self.id == key.data_id } else { self.owner == key.owner && self.slot == Some(key.slot) }
    }

    fn readable_by(&self, pid: u64) -> bool {
        // shortcut: only the owner reads anything not public; widen once a second player's
        // PrepareGetObject on a shared Slumber Island is captured (it fails with PERMISSION_DENIED).
        self.owner == pid || self.permission == PUBLIC
    }

    fn meta(&self) -> MetaInfo {
        MetaInfo {
            data_id: self.id,
            owner: self.owner,
            size: self.size,
            name: self.name.clone(),
            data_type: self.data_type,
            meta_binary: self.meta_binary.clone(),
            permission: self.permission,
            del_permission: self.del_permission,
            created: datetime(self.created),
            updated: datetime(self.updated),
            period: self.period,
            flag: self.flag,
            tags: self.tags.clone(),
        }
    }
}

/// The store as nex-secure last saved it, for datastore-api (another process): empty when unreadable.
fn saved(acnh: &Path) -> Data {
    std::fs::read(acnh.join("datastore.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Who owns object `id` (its NEX pid), as last saved.
pub fn owner_of(acnh: &Path, id: u64) -> Option<u64> {
    saved(acnh).objects.into_iter().find(|o| o.id == id).map(|o| o.owner)
}

/// `pid`'s objects (Slumber Islands), as last saved, for the admin tools.
pub fn objects_of(acnh: &Path, pid: u64) -> Vec<serde_json::Value> {
    saved(acnh)
        .objects
        .into_iter()
        .filter(|o| o.owner == pid)
        .map(|o| serde_json::json!({ "id": o.id, "name": o.name, "size": o.size, "created": o.created, "updated": o.updated, "version": o.version, "public": o.permission == PUBLIC, "uploaded": o.done }))
        .collect()
}

/// What a game's URLs carry after the base and before the id, and put before `op` when signed:
/// `<game>/`, or nothing for ACNH (so its URLs stay as they were).
pub fn scope(game: &str) -> String {
    if game == "acnh" { String::new() } else { format!("{game}/") }
}

/// Upload and download URL signature: hex HMAC-SHA256 of `{op}/{id}/{version}`, op "put" or "get"
/// after the game's [`scope`].
pub fn sign(key: &str, op: &str, id: u64, version: u32) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("any key length");
    mac.update(format!("{op}/{id}/{version}").as_bytes());
    mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// `acnh` is the game's folder, `<data>/<game>`.
pub fn files_dir(acnh: &Path) -> PathBuf {
    acnh.join("datastore")
}

pub fn part_path(acnh: &Path, id: u64, version: u32) -> PathBuf {
    files_dir(acnh).join(format!("{id}.{version}.part"))
}

pub fn file_path(acnh: &Path, id: u64) -> PathBuf {
    files_dir(acnh).join(format!("{id}.bin"))
}

pub struct Store {
    db: JsonStore<Data>,
    acnh: PathBuf,
    key: String,
    url: String,
    scope: String,
}

impl Store {
    /// `acnh` is the game's folder, `<data>/<game>`; `key` signs the URLs (`RUSTENDO_INTERNAL_KEY`,
    /// which datastore-api has too); `url` is the base they start with.
    pub fn open(acnh: &Path, game: &str, key: String, url: Option<String>) -> anyhow::Result<Self> {
        std::fs::create_dir_all(files_dir(acnh))?;
        let db = JsonStore::open(acnh.join("datastore.json"))?;
        let url = url.unwrap_or_else(|| DEFAULT_URL.into());
        Ok(Store { db, acnh: acnh.to_path_buf(), key, url, scope: scope(game) })
    }

    fn url(&self, op: &str, id: u64, version: u32) -> Transfer {
        let sig = sign(&self.key, &format!("{}{op}", self.scope), id, version);
        Transfer { url: format!("{}/{}{id}/{version}/{sig}", self.url, self.scope) }
    }

    /// Makes the upload of `version` the object's file; its size, or None when nothing was uploaded.
    fn take_part(&self, id: u64, version: u32) -> Option<u32> {
        let part = part_path(&self.acnh, id, version);
        let size = std::fs::metadata(&part).ok()?.len() as u32;
        std::fs::rename(&part, file_path(&self.acnh, id)).ok()?;
        Some(size)
    }

    fn save<R>(&self, f: impl FnOnce(&mut Data) -> Result<R, u32>) -> Result<R, u32> {
        self.db.write(f).unwrap_or_else(|e| {
            tracing::error!("datastore: cannot save: {e:#}");
            Err(error::SYSTEM_FILE_ERROR)
        })
    }
}

fn find(d: &mut Data, id: u64) -> Result<&mut Object, u32> {
    d.objects.iter_mut().find(|o| o.id == id).ok_or(error::NOT_FOUND)
}

impl Backend for Store {
    fn prepare_post(&self, pid: u64, p: &PostParam) -> Result<(u64, Transfer), u32> {
        if p.size > MAX_BYTES {
            return Err(error::OVER_CAPACITY);
        }
        let id = self.save(|d| {
            let t = now();
            let abandoned: Vec<u64> = d.objects.iter().filter(|o| !o.done && t.saturating_sub(o.created) > ABANDONED_AFTER).map(|o| o.id).collect();
            if !abandoned.is_empty() {
                d.objects.retain(|o| !abandoned.contains(&o.id));
                for &old in &abandoned {
                    let _ = std::fs::remove_file(part_path(&self.acnh, old, 0));
                }
                tracing::info!("datastore: dropped {} posts never completed", abandoned.len());
            }
            d.next_id = d.next_id.max(1);
            let id = d.next_id;
            d.next_id += 1;
            d.objects.push(Object {
                id,
                owner: pid,
                size: p.size,
                name: p.name.clone(),
                data_type: p.data_type,
                meta_binary: p.meta_binary.clone(),
                permission: p.permission,
                del_permission: p.del_permission,
                flag: p.flag,
                period: p.period,
                tags: p.tags.clone(),
                created: t,
                updated: t,
                version: 0,
                done: false,
                slot: None,
            });
            Ok(id)
        })?;
        tracing::info!("datastore: pid {pid} posts {id} {:?} ({} bytes, tags {:?})", p.name, p.size, p.tags);
        Ok((id, self.url("put", id, 0)))
    }

    fn complete_post(&self, pid: u64, id: u64, success: bool) -> Result<(), u32> {
        self.save(|d| {
            let o = find(d, id)?;
            if o.owner != pid || o.done {
                return Err(error::PERMISSION_DENIED);
            }
            match success.then(|| self.take_part(id, 0)).flatten() {
                Some(size) => {
                    (o.size, o.done) = (size, true);
                    Ok(())
                }
                None => {
                    d.objects.retain(|o| o.id != id);
                    let _ = std::fs::remove_file(part_path(&self.acnh, id, 0));
                    if success { Err(error::NOT_FOUND) } else { Ok(()) }
                }
            }
        })
    }

    fn prepare_get(&self, pid: u64, id: u64) -> Result<(Transfer, u32), u32> {
        let o = self.db.read(|d| d.objects.iter().find(|o| o.id == id && o.done).cloned()).ok_or(error::NOT_FOUND)?;
        if !o.readable_by(pid) {
            tracing::info!("datastore: pid {pid} may not read {id} (owner {}, permission {})", o.owner, o.permission);
            return Err(error::PERMISSION_DENIED);
        }
        Ok((self.url("get", id, o.version), o.size))
    }

    fn search(&self, pid: u64, p: &SearchParam) -> (u32, Vec<MetaInfo>) {
        self.db.read(|d| {
            let found: Vec<&Object> = d
                .objects
                .iter()
                .filter(|o| o.done && o.readable_by(pid))
                .filter(|o| p.tags.iter().all(|t| o.tags.contains(t)))
                .filter(|o| p.data_types.is_empty() || p.data_types.contains(&o.data_type))
                .collect();
            let page = found.iter().skip(p.offset as usize).take(p.size.clamp(1, 100) as usize).map(|o| o.meta()).collect();
            (found.len() as u32, page)
        })
    }

    fn prepare_update(&self, pid: u64, id: u64, size: u32) -> Result<(u32, Transfer), u32> {
        let o = self.db.read(|d| d.objects.iter().find(|o| o.id == id && o.done).cloned()).ok_or(error::NOT_FOUND)?;
        if o.owner != pid {
            return Err(error::PERMISSION_DENIED);
        }
        if size > MAX_BYTES {
            return Err(error::OVER_CAPACITY);
        }
        let version = o.version + 1;
        Ok((version, self.url("put", id, version)))
    }

    fn complete_update(&self, pid: u64, id: u64, version: u32, success: bool) -> Result<(), u32> {
        self.save(|d| {
            let o = find(d, id)?;
            if o.owner != pid || version != o.version + 1 {
                return Err(error::PERMISSION_DENIED);
            }
            if !success {
                let _ = std::fs::remove_file(part_path(&self.acnh, id, version));
                return Ok(());
            }
            let size = self.take_part(id, version).ok_or(error::NOT_FOUND)?;
            (o.size, o.version, o.updated) = (size, version, now());
            Ok(())
        })
    }

    fn post_record(&self, pid: u64, slot: u16, p: &PostParam) -> Result<u64, u32> {
        if p.meta_binary.len() > MAX_META || (slot >= SLOTS && slot != NO_SLOT) {
            return Err(error::OVER_CAPACITY);
        }
        self.save(|d| {
            // shortcut: a player also keeps only their last record posted without a slot, so posts
            // cannot fill the store; keep more once a game needs them.
            d.objects.retain(|o| o.owner != pid || o.slot != Some(slot));
            d.next_id = d.next_id.max(1);
            let (id, t) = (d.next_id, now());
            d.next_id += 1;
            d.objects.push(Object {
                id,
                owner: pid,
                size: 0,
                name: p.name.clone(),
                data_type: p.data_type,
                meta_binary: p.meta_binary.clone(),
                permission: p.permission,
                del_permission: p.del_permission,
                flag: p.flag,
                period: p.period,
                tags: p.tags.clone(),
                created: t,
                updated: t,
                version: 0,
                done: true,
                slot: Some(slot),
            });
            Ok(id)
        })
    }

    fn record(&self, pid: u64, key: RecordKey) -> Result<MetaInfo, u32> {
        self.db.read(|d| {
            let o = d.objects.iter().find(|o| o.is(key)).ok_or(error::NOT_FOUND)?;
            if o.readable_by(pid) { Ok(o.meta()) } else { Err(error::PERMISSION_DENIED) }
        })
    }

    fn change_record(&self, pid: u64, key: RecordKey, flags: u32, p: &PostParam) -> Result<(), u32> {
        let has = |bit| flags & bit != 0;
        if has(modifies::META_BINARY) && p.meta_binary.len() > MAX_META {
            return Err(error::OVER_CAPACITY);
        }
        self.save(|d| {
            let o = d.objects.iter_mut().find(|o| o.is(key)).ok_or(error::NOT_FOUND)?;
            if o.owner != pid {
                return Err(error::PERMISSION_DENIED);
            }
            if has(modifies::NAME) {
                o.name = p.name.clone();
            }
            if has(modifies::PERMISSION) {
                o.permission = p.permission;
            }
            if has(modifies::DEL_PERMISSION) {
                o.del_permission = p.del_permission;
            }
            if has(modifies::PERIOD) {
                o.period = p.period;
            }
            if has(modifies::META_BINARY) {
                o.meta_binary = p.meta_binary.clone();
            }
            if has(modifies::TAGS) {
                o.tags = p.tags.clone();
            }
            if has(modifies::DATA_TYPE) {
                o.data_type = p.data_type;
            }
            o.updated = now();
            Ok(())
        })
    }

    fn admin_objects(&self) -> Vec<AdminObject> {
        self.db.read(|d| {
            d.objects
                .iter()
                .map(|o| AdminObject {
                    data_id: o.id,
                    owner: o.owner,
                    size: o.size,
                    name: o.name.clone(),
                    created: o.created,
                    updated: o.updated,
                    tags: o.tags.clone(),
                    uploaded: o.done,
                })
                .collect()
        })
    }

    fn admin_file(&self, data_id: u64) -> Option<Vec<u8>> {
        let done = self.db.read(|d| d.objects.iter().any(|o| o.id == data_id && o.done));
        done.then(|| std::fs::read(file_path(&self.acnh, data_id)).ok()).flatten()
    }

    fn admin_delete(&self, data_id: u64) -> Result<(), u32> {
        self.save(|d| {
            let at = d.objects.iter().position(|o| o.id == data_id).ok_or(error::NOT_FOUND)?;
            d.objects.remove(at);
            Ok(())
        })?;
        let _ = std::fs::remove_file(file_path(&self.acnh, data_id));
        if let Ok(entries) = std::fs::read_dir(files_dir(&self.acnh)) {
            let prefix = format!("{data_id}.");
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(&prefix) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        tracing::info!("datastore: object {data_id} deleted by an admin");
        Ok(())
    }
}

/// What a Mario Kart 8 Deluxe ghost file says about its run.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct GhostInfo {
    /// Deluxe course id, the 150cc ranking category (`COURSE_TABLE` on the website names them).
    pub course: u32,
    /// Finishing time in milliseconds.
    pub time_ms: u32,
    /// The racer's Mii nickname.
    pub name: String,
}

/// Reads the course, finishing time and Mii nickname from a Mario Kart 8 Deluxe ghost file
/// (little endian). The course is stored with Mario Kart 8's (Wii U) id, Deluxe's plus 16.
/// The time is minutes (u8), seconds (u8), milliseconds (u16); the Mii (Switch CharInfo)
/// sits at 0x244 with its UTF-16 nickname at 0x254. None when the bytes are too short or
/// the fields are not a real run.
pub fn parse_ghost(bytes: &[u8]) -> Option<GhostInfo> {
    if bytes.len() < 0x388 {
        return None;
    }
    let u16_at = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    // shortcut: only base-game and DLC tracks (MK8 ids 16..=63) checked against a real file;
    // check a Booster Course Pass ghost once one is uploaded.
    let course = u32::from_le_bytes(bytes[0x1cc..0x1d0].try_into().ok()?).checked_sub(16)?;
    if course > 1023 {
        return None;
    }
    let (minutes, seconds, millis) = (bytes[0x384], bytes[0x385], u16_at(0x386));
    if minutes > 99 || seconds >= 60 || millis >= 1000 {
        return None;
    }
    let time_ms = u32::from(minutes) * 60_000 + u32::from(seconds) * 1000 + u32::from(millis);
    let units: Vec<u16> = (0..10).map(|i| u16_at(0x254 + 2 * i)).take_while(|&c| c != 0).collect();
    Some(GhostInfo { course, time_ms, name: String::from_utf16_lossy(&units) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(tags: &[&str]) -> PostParam {
        PostParam { size: 5, name: "Slot0".into(), data_type: 1, permission: 3, del_permission: 3, tags: tags.iter().map(|t| t.to_string()).collect(), ..Default::default() }
    }

    fn search(s: &Store, pid: u64, tag: &str) -> Vec<u64> {
        s.search(pid, &SearchParam { tags: vec![tag.into()], data_types: vec![1], offset: 0, size: 20 }).1.iter().map(|m| m.data_id).collect()
    }

    #[test]
    fn post_upload_complete_get_update() {
        let dir = std::env::temp_dir().join(format!("rustendo-datastore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = Store::open(&dir, "acnh", "k".into(), Some("https://h/datastore".into())).unwrap();

        let (id, t) = s.prepare_post(7, &post(&["aa", "bb"])).unwrap();
        assert_eq!(t.url, format!("https://h/datastore/{id}/0/{}", sign("k", "put", id, 0)));
        assert_eq!(s.complete_post(7, id, true), Err(error::NOT_FOUND), "nothing uploaded");

        let (id, _) = s.prepare_post(7, &post(&["aa", "bb"])).unwrap();
        assert_eq!(s.complete_post(8, id, true), Err(error::PERMISSION_DENIED), "not the owner");
        assert!(search(&s, 7, "aa").is_empty(), "hidden until complete");
        std::fs::write(part_path(&dir, id, 0), b"isle!").unwrap();
        s.complete_post(7, id, true).unwrap();
        assert_eq!(std::fs::read(file_path(&dir, id)).unwrap(), b"isle!");
        assert_eq!((search(&s, 7, "aa"), search(&s, 7, "bb"), search(&s, 7, "cc")), (vec![id], vec![id], vec![]));
        assert!(search(&s, 8, "aa").is_empty(), "private to its owner");

        let (get, size) = s.prepare_get(7, id).unwrap();
        assert_eq!((get.url, size), (format!("https://h/datastore/{id}/0/{}", sign("k", "get", id, 0)), 5));
        assert_eq!(s.prepare_get(8, id).unwrap_err(), error::PERMISSION_DENIED);

        let (v, _) = s.prepare_update(7, id, 3).unwrap();
        std::fs::write(part_path(&dir, id, v), b"new").unwrap();
        s.complete_update(7, id, v, true).unwrap();
        assert_eq!(s.prepare_get(7, id).unwrap().1, 3);
        assert_eq!(std::fs::read(file_path(&dir, id)).unwrap(), b"new");

        drop(s);
        let s = Store::open(&dir, "acnh", "k".into(), None).unwrap();
        assert_eq!(search(&s, 7, "bb"), vec![id], "kept across restarts");
        // Admin tools list it, read its file, and delete it with its file.
        let objs = s.admin_objects();
        assert_eq!(objs.len(), 1);
        assert_eq!((objs[0].data_id, objs[0].owner, objs[0].uploaded), (id, 7, true));
        assert_eq!(s.admin_file(id).as_deref(), Some(&b"new"[..]));
        assert_eq!(s.admin_delete(999), Err(error::NOT_FOUND));
        s.admin_delete(id).unwrap();
        assert!(s.admin_objects().is_empty());
        assert!(!file_path(&dir, id).exists(), "its file is gone too");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Super Smash Bros. Ultimate's player record, through the wire calls the game makes.
    #[test]
    fn player_record_is_posted_read_changed_and_kept() {
        use rustendo_nex::{datastore::{call_record, method as m}, stream::{Reader, Writer}};
        let dir = std::env::temp_dir().join(format!("rustendo-datastore-ssbu-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let open = || Store::open(&dir, "ssbu", "k".into(), None).unwrap();
        let s = open();

        fn permission(w: &mut Writer, p: u8) {
            w.structure(0, |w| {
                w.u8(p).u32(0);
            });
        }
        fn target(w: &mut Writer, owner: u64, slot: u16) {
            w.structure(0, |w| {
                w.u64(owner).u16(slot);
            });
        }
        let get = |s: &Store, pid: u64, id: u64, owner: u64| {
            let mut w = Writer::new();
            w.structure(0, |w| {
                w.u64(id);
                target(w, owner, 0);
                w.u8(4).u64(0);
            });
            // data id, owner, data type, meta binary
            call_record(s, pid, m::GET_META, &w.0).map(|b| {
                Reader::new(&b)
                    .structure(|r, _| {
                        let (id, owner, _size, _name) = (r.u64()?, r.u64()?, r.u32()?, r.string()?);
                        Ok((id, owner, r.u16()?, r.qbuffer()?.to_vec()))
                    })
                    .unwrap()
            })
        };
        let post = |s: &Store, pid: u64, slot: u16, meta: &[u8]| {
            let mut w = Writer::new();
            w.structure(0, |w| {
                w.u32(0).string("rec").u16(16).qbuffer(meta);
                permission(w, 0);
                permission(w, 3);
                w.u32(0).u16(90).u32(0).u32(0); // flag, period, referDataId, no tags
                w.u32(1).structure(0, |w| {
                    w.u8(0).structure(0, |w| {
                        w.bytes(&[0; 22]);
                    });
                });
                w.structure(0, |w| {
                    w.u16(slot).bool(true);
                });
                w.u32(0); // no extraData
            });
            call_record(s, pid, m::POST_META_BINARY, &w.0).map(|b| u64::from_le_bytes(b.try_into().expect("a u64 and nothing else")))
        };
        // As the game sends it after a match: flags 0x58, no persistence target.
        let change = |s: &Store, pid: u64, id: u64, meta: &[u8]| {
            let mut w = Writer::new();
            w.structure(1, |w| {
                w.u64(id).u32(0x58).string("ignored");
                permission(w, 3);
                permission(w, 3);
                w.u16(90).qbuffer(meta).u32(0).u64(0).u32(0).u16(99).u8(0);
                w.structure(0, |w| {
                    w.u32(0);
                });
                target(w, 0, 0xffff);
            });
            call_record(s, pid, m::CHANGE_META, &w.0)
        };

        assert_eq!(get(&s, 7, 0, 7), Err(Some(error::NOT_FOUND)), "none at first login");
        let old = post(&s, 7, 0, b"one").unwrap();
        let other = post(&s, 8, 0, b"eight").unwrap();
        let id = post(&s, 7, 0, b"two").unwrap();
        assert_eq!(get(&s, 7, 0, 7), Ok((id, 7, 16, b"two".to_vec())), "the slot holds the last one");
        assert_eq!(get(&s, 7, old, 7), Err(Some(error::NOT_FOUND)));

        assert_eq!(change(&s, 7, id, b"after the match"), Ok(vec![]), "an empty answer");
        assert_eq!(change(&s, 7, other, b"x"), Err(Some(error::PERMISSION_DENIED)), "another player's");
        assert_eq!(change(&s, 7, id, &[0; MAX_META + 1]), Err(Some(error::OVER_CAPACITY)));
        assert_eq!(post(&s, 7, SLOTS, b"x"), Err(Some(error::OVER_CAPACITY)));
        assert_eq!(call_record(&s, 7, m::CHANGE_META, &[1, 2]), Err(None));

        drop(s);
        let s = open();
        // By id; the data type was not among the flags, so it stays.
        assert_eq!(get(&s, 8, id, 0), Ok((id, 7, 16, b"after the match".to_vec())), "kept across restarts, public");
        assert_eq!(get(&s, 8, 0, 8), Ok((other, 8, 16, b"eight".to_vec())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_mk8_deluxe_ghost_files() {
        // Laid out like a real Animal Crossing ghost (2:01.579, Mii "player").
        let mut g = vec![0u8; 0x400];
        g[0x1cc..0x1d0].copy_from_slice(&52u32.to_le_bytes());
        for (i, c) in "player".encode_utf16().enumerate() {
            g[0x254 + 2 * i..0x256 + 2 * i].copy_from_slice(&c.to_le_bytes());
        }
        g[0x384] = 2;
        g[0x385] = 1;
        g[0x386..0x388].copy_from_slice(&579u16.to_le_bytes());
        let info = GhostInfo { course: 36, time_ms: 121_579, name: "player".into() };
        assert_eq!(parse_ghost(&g), Some(info));
        g[0x385] = 60;
        assert_eq!(parse_ghost(&g), None, "seconds out of range");
        assert_eq!(parse_ghost(&g[..0x300]), None, "too short");
    }

    #[test]
    fn abandoned_posts_are_dropped_and_finished_ones_kept() {
        let dir = std::env::temp_dir().join(format!("rustendo-datastore-abandoned-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = Store::open(&dir, "acnh", "k".into(), None).unwrap();
        let (done, _) = s.prepare_post(7, &post(&["aa"])).unwrap();
        std::fs::write(part_path(&dir, done, 0), b"isle!").unwrap();
        s.complete_post(7, done, true).unwrap();
        let (stale, _) = s.prepare_post(7, &post(&["aa"])).unwrap();
        std::fs::write(part_path(&dir, stale, 0), b"half").unwrap();
        let (fresh, _) = s.prepare_post(7, &post(&["aa"])).unwrap();
        let long_ago = now() - ABANDONED_AFTER - 1;
        s.db.write(|d| d.objects.iter_mut().filter(|o| o.id == stale || o.id == done).for_each(|o| o.created = long_ago)).unwrap();

        s.prepare_post(7, &post(&["aa"])).unwrap();
        let ids: Vec<u64> = s.db.read(|d| d.objects.iter().map(|o| o.id).collect());
        assert!(ids.contains(&done) && ids.contains(&fresh), "finished and recent posts stay: {ids:?}");
        assert!(!ids.contains(&stale), "abandoned post dropped: {ids:?}");
        assert!(!part_path(&dir, stale, 0).exists(), "its partial upload too");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn other_games_sign_and_address_their_own_objects() {
        let dir = std::env::temp_dir().join(format!("rustendo-datastore-mk8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = Store::open(&dir, "mk8dx", "k".into(), Some("https://h/datastore".into())).unwrap();
        let (id, t) = s.prepare_post(7, &post(&["aa"])).unwrap();
        assert_eq!(t.url, format!("https://h/datastore/mk8dx/{id}/0/{}", sign("k", "mk8dx/put", id, 0)));
        assert_ne!(sign("k", "mk8dx/put", id, 0), sign("k", "put", id, 0), "not valid for ACNH's objects");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
