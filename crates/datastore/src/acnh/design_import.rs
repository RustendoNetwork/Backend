//! `rustendo acnh-import-designs <folder>`: publishes design files from a pattern dump (NHSE
//! `.nhd` and `.nhpd` files, as in the ACNH Pattern Dump Index) on the Custom Designs Portal, under a
//! system player "Rustendo" with its own island. Run it with acnh-api stopped: both write
//! `api.json`. Files already imported (by file name) are skipped, so it can run again.
//!
//! A `.nhd` (0x2A8 bytes) is the save's design: name (UTF-16, 20 chars) at 0x10, island id
//! and name at 0x38/0x3C, player id and name at 0x54/0x58, type at 0x71, 15 RGB colours at
//! 0x78, 32x32 4-bit pixels at 0xA5. The portal's `body` is MessagePack `{mMeta, mData}` with
//! the same data (colours as 0xRRGGBBAA); `meta` is `mMeta` alone.
//!
//! A Pro `.nhpd` (0x8A8 bytes) has the same header, its type at 0x77 and 64x64 pixels (0x800
//! bytes) at 0xA5. Its body differs as a Pro upload from the game does: `mMtPro` true, `mFlg`
//! 1, `mMtUse` = type + 97 (a hoodie, type 7, is 104; normal designs are 99), and the pixels
//! as four 512-byte blocks "0".."3".

use super::{Data, Design, Land, RUSTENDO_PLANNER, ResortPlanner, User, design_dir, sha1_hex, write_part};
use crate::{store::JsonStore, util::{data_dir, now, random_u64}};
use std::path::Path;

/// The system player's ACNH user id, island id and Creator ID (MA-1000-0000-0000): player
/// "Rustendo" of the island "Network".
pub(super) const RUSTENDO_USER: u64 = 1;
pub(super) const RUSTENDO_LAND: u64 = 1;
pub(super) const RUSTENDO_CREATOR: u64 = 100_000_000_000;

/// The ACPatterns player's user id, island id and Creator ID (MA-2000-0000-0000): player
/// "ACPatterns" of the island "ACPatterns", owner of every design exported from ACPatterns.
pub(super) const ACPATTERNS_USER: u64 = 2;
pub(super) const ACPATTERNS_LAND: u64 = 2;
pub(super) const ACPATTERNS_CREATOR: u64 = 200_000_000_000;

/// The system players and their Creator IDs, whose catalogs are split into parts (`system_parts`).
pub(super) const SYSTEM_PLAYERS: [(u64, u64); 2] = [(RUSTENDO_USER, RUSTENDO_CREATOR), (ACPATTERNS_USER, ACPATTERNS_CREATOR)];

const NHD_SIZE: usize = 0x2A8;
const NHPD_SIZE: usize = 0x8A8;

/// MessagePack written the way the game writes it: map keys are strings (also the palette's
/// "0".."14"), and integers take the smallest *signed* form (238 is int16, 0xE52D2DFF int64).
/// The game shows designs encoded otherwise as blank squares.
pub(super) struct Mp(pub(super) Vec<u8>);

impl Mp {
    pub(super) fn map(&mut self, n: u8) -> &mut Self {
        if n < 16 {
            self.0.push(0x80 | n);
        } else {
            self.0.extend([0xDE, 0, n]);
        }
        self
    }
    pub(super) fn str(&mut self, s: &str) -> &mut Self {
        let n = s.len();
        if n < 32 {
            self.0.push(0xA0 | n as u8);
        } else {
            self.0.extend([0xD9, n.min(255) as u8]);
        }
        self.0.extend(&s.as_bytes()[..n.min(255)]);
        self
    }
    pub(super) fn int(&mut self, v: i64) -> &mut Self {
        match v {
            0..=127 => self.0.push(v as u8),
            _ if i8::try_from(v).is_ok() => self.0.extend([0xD0, v as u8]),
            _ if i16::try_from(v).is_ok() => self.0.extend([0xD1].into_iter().chain((v as i16).to_be_bytes())),
            _ if i32::try_from(v).is_ok() => self.0.extend([0xD2].into_iter().chain((v as i32).to_be_bytes())),
            _ => self.0.extend([0xD3].into_iter().chain(v.to_be_bytes())),
        }
        self
    }
    fn bin(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend([0xC5].into_iter().chain((b.len() as u16).to_be_bytes()));
        self.0.extend(b);
        self
    }
    pub(super) fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend(b);
        self
    }
}

/// A design ready for the portal: its searchable name and its `meta` and `body` files.
pub(super) struct Converted {
    pub name: String,
    pub pro: bool,
    pub usage: u8,
    pub meta: Vec<u8>,
    pub body: Vec<u8>,
}

fn utf16(b: &[u8], chars: usize) -> String {
    let units: Vec<u16> = b.chunks_exact(2).take(chars).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// A design's `.nhd` or Pro `.nhpd` -> portal files; `None` if it is neither.
/// shortcut: values the dump does not hold are the ones seen in uploads from the game:
/// version 2306/34, no tags, uploader NSA id 0, language en-US.
/// A Pro design of one of ACNH's New Leaf types (type byte 0x12-0x19 or 0x1E: the clothing, hats
/// and standee NookLink brings over from New Leaf). Rustendo takes ACNH's own designs only, so
/// these are neither imported nor exported, and the ones taken before are removed at startup.
pub(super) fn new_leaf(usage: u8) -> bool {
    matches!(usage, 115..=122 | 127)
}

pub(super) fn convert(nhd: &[u8]) -> Option<Converted> {
    let pro = match nhd.len() {
        NHD_SIZE => false,
        NHPD_SIZE => true,
        _ => return None,
    };
    let usage = if pro { 97 + nhd[0x77] } else { 99 };
    let name = utf16(&nhd[0x10..0x38], 20);
    if name.is_empty() {
        return None;
    }
    let mut meta = Mp(Vec::new());
    meta.map(12)
        .str("mMtVer").int(2306)
        .str("mAppReleaseVersion").int(34)
        .str("mMtVNm").str(&utf16(&nhd[0x3C..0x54], 10))
        .str("mMtVRuby").int(2)
        .str("mMtDNm").str(&name)
        .str("mMtUse").int(usage.into())
        .str("mMtTag").raw(&[0x93, 0, 0, 0])
        .str("mMtPro").raw(&[if pro { 0xC3 } else { 0xC2 }])
        .str("mMtNsaId").int(0)
        .str("mMtLang").str("en-US")
        .str("mPHash").int(0)
        .str("mShareUrl").str("");
    let mut body = Mp(Vec::new());
    body.map(2).str("mMeta").raw(&meta.0).str("mData").map(5).str("mPalette").map(15);
    for i in 0..15 {
        let c = &nhd[0x78 + 3 * i..][..3];
        body.str(&i.to_string()).int(u32::from_be_bytes([c[0], c[1], c[2], 0xFF]).into());
    }
    let blocks = if pro { 4 } else { 1 };
    body.str("mData").map(blocks as u8);
    for i in 0..blocks {
        body.str(&i.to_string()).bin(&nhd[0xA5 + 0x200 * i..][..0x200]);
    }
    body
        .str("mAuthor").map(3).str("mVId").int(u32_at(nhd, 0x38).into()).str("mPId").int(u32_at(nhd, 0x54).into()).str("mGender").int(0)
        .str("mFlg").int(pro.into())
        .str("mClSet").int(nhd[0x71].into());
    Some(Converted { name, pro, usage, meta: meta.0, body: body.0 })
}

fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_dir() { files(&p, out)? } else { out.push(p) }
    }
    Ok(())
}

/// Gives the system player and its island to the real Rustendo account, so the designs and dream
/// they own belong to a real player. `None` (no `ACNH_RUSTENDO_PID`) leaves them on pid 0.
pub(super) fn link_rustendo(d: &mut Data, pid: Option<u64>) {
    link(d, RUSTENDO_USER, RUSTENDO_LAND, pid);
}

/// The same for the ACPatterns player (`ACNH_ACPATTERNS_PID`).
pub(super) fn link_acpatterns(d: &mut Data, pid: Option<u64>) {
    link(d, ACPATTERNS_USER, ACPATTERNS_LAND, pid);
}

fn link(d: &mut Data, user: u64, land: u64, pid: Option<u64>) {
    let Some(pid) = pid else { return };
    if let Some(u) = d.users.get_mut(&user) {
        u.pid = pid;
    }
    if let Some(l) = d.lands.get_mut(&land) {
        l.pid = pid;
    }
}

/// `ACNH_ACPATTERNS_PID`, the Rustendo account behind the ACPatterns player.
pub(super) fn acpatterns_pid() -> Option<u64> {
    crate::util::env_opt("ACNH_ACPATTERNS_PID").and_then(|p| p.parse().ok())
}

/// Gives the ACPatterns player and island to `d` if it lacks them, linked to `ACNH_ACPATTERNS_PID`.
pub(super) fn ensure_acpatterns(d: &mut Data) {
    let password = || format!("{:016x}{:016x}", random_u64(), random_u64());
    d.lands.entry(ACPATTERNS_LAND).or_insert_with(|| Land { password: password(), pid: 0, name: "ACPatterns".into(), display_id: 2, in_app_id: 1, region: 0, hemisphere: 0 });
    d.users.entry(ACPATTERNS_USER).or_insert_with(|| User {
        password: password(),
        pid: 0,
        notification_token: String::new(),
        land: Some(ACPATTERNS_LAND),
        design_player: Some((ACPATTERNS_CREATOR, "ACPatterns".into())),
        name: "ACPatterns".into(),
        birthday: (1, 1),
        seen: 0,
        resort_planner: None,
        hidden: false,
    });
    link_acpatterns(d, acpatterns_pid());
}

/// `ACNH_RUSTENDO_PID`, the Rustendo account behind the system player.
pub(super) fn rustendo_pid() -> Option<u64> {
    crate::util::env_opt("ACNH_RUSTENDO_PID").and_then(|p| p.parse().ok())
}

/// Gives the system player and island to `d` if it lacks them, linked to `ACNH_RUSTENDO_PID`.
pub(super) fn ensure_rustendo(d: &mut Data) {
    let password = || format!("{:016x}{:016x}", random_u64(), random_u64());
    let land = d.lands.entry(RUSTENDO_LAND).or_insert_with(|| Land { password: password(), pid: 0, name: String::new(), display_id: 2, in_app_id: 1, region: 0, hemisphere: 0 });
    land.name = "Network".into();
    d.users.entry(RUSTENDO_USER).or_insert_with(|| User {
        password: password(),
        pid: 0,
        notification_token: String::new(),
        land: Some(RUSTENDO_LAND),
        design_player: Some((RUSTENDO_CREATOR, "Rustendo".into())),
        name: "Rustendo".into(),
        birthday: (1, 1),
        seen: 0,
        resort_planner: None,
        hidden: false,
    });
    let u = d.users.get_mut(&RUSTENDO_USER).expect("just inserted");
    if u.resort_planner.is_none() {
        u.resort_planner = Some(ResortPlanner { id: RUSTENDO_PLANNER, name: "Rustendo".into(), registered_at: now(), disclose_recommend: true, ..Default::default() });
    }
    link_rustendo(d, rustendo_pid());
}

/// The dump's pictures of a design (`<stem>.png`, `<stem>.QR.png`) as `preview.png` and `qr.png`
/// in its folder, for the website's catalog; ones already there or missing in the dump are left.
fn copy_pictures(design: &Path, dir: &Path) -> std::io::Result<usize> {
    let Some(stem) = design.file_stem().and_then(|s| s.to_str()) else { return Ok(0) };
    let mut copied = 0;
    for (from, to) in [(format!("{stem}.png"), "preview.png"), (format!("{stem}.QR.png"), "qr.png")] {
        let (from, to) = (design.with_file_name(from), dir.join(to));
        if from.is_file() && !to.exists() {
            std::fs::copy(from, to)?;
            copied += 1;
        }
    }
    Ok(copied)
}

/// Imports every `.nhd` and `.nhpd` under `root` into the store at `acnh_dir`, with their
/// pictures; returns (imported, skipped, pictures copied). Designs imported before get pictures too.
pub(super) fn import(acnh_dir: &Path, root: &Path) -> anyhow::Result<(usize, usize, usize, usize)> {
    let db: JsonStore<Data> = JsonStore::open(acnh_dir.join("api.json"))?;
    let known: std::collections::HashMap<String, u64> = db.read(|d| d.designs.iter().filter_map(|x| Some((x.source.clone()?, x.id))).collect());
    let ids: std::collections::HashSet<u64> = db.read(|d| d.designs.iter().map(|x| x.id).collect());
    let mut paths = Vec::new();
    files(root, &mut paths)?;
    paths.sort();
    let (mut new, mut skipped, mut new_leaf_types, mut pictures, t) = (Vec::new(), 0, 0, 0, now());
    for p in paths {
        let Some(file) = p.file_name().and_then(|f| f.to_str()).map(str::to_owned) else { continue };
        if !(file.ends_with(".nhd") || file.ends_with(".nhpd")) {
            continue;
        }
        if let Some(&id) = known.get(&file) {
            let dir = design_dir(acnh_dir, id);
            if dir.is_dir() {
                pictures += copy_pictures(&p, &dir)?;
            }
            continue;
        }
        let Some(c) = std::fs::read(&p).ok().and_then(|b| convert(&b)) else {
            skipped += 1;
            continue;
        };
        if new_leaf(c.usage) {
            new_leaf_types += 1;
            continue;
        }
        let id = std::iter::repeat_with(super::twelve_digit_id).find(|i| !ids.contains(i) && new.iter().all(|x: &Design| x.id != *i)).unwrap();
        let dir = design_dir(acnh_dir, id);
        std::fs::create_dir_all(&dir)?;
        write_part(&dir, "meta", &c.meta)?;
        write_part(&dir, "body", &c.body)?;
        pictures += copy_pictures(&p, &dir)?;
        new.push(Design { id, owner: RUSTENDO_USER, created_at: t, updated_at: t, digest: sha1_hex(&c.body), name: c.name, pro: c.pro, usage: c.usage, removed: false, source: Some(file), fingerprint: super::acnl::fingerprint(&c.body, c.usage), exporter_pid: None });
    }
    let imported = new.len();
    db.write(|d| {
        ensure_rustendo(d);
        d.designs.extend(new);
    })?;
    Ok((imported, skipped, new_leaf_types, pictures))
}

pub async fn run() -> anyhow::Result<()> {
    let root = std::env::args().nth(2).ok_or_else(|| anyhow::anyhow!("usage: rustendo acnh-import-designs <folder with .nhd/.nhpd files>"))?;
    let dir = data_dir().join("acnh");
    std::fs::create_dir_all(&dir)?;
    let (imported, skipped, new_leaf_types, pictures) = import(&dir, Path::new(&root))?;
    println!("imported {imported} designs as Rustendo (MA-1000-0000-0000); skipped {skipped} unreadable and {new_leaf_types} of New Leaf types; copied {pictures} pictures");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A made-up `.nhd`: name "Leaf", island "Isle", colour 0 red, first pixels 0x21.
    fn nhd() -> Vec<u8> {
        let mut b = vec![0u8; NHD_SIZE];
        let put = |b: &mut Vec<u8>, at: usize, s: &str| {
            for (i, u) in s.encode_utf16().enumerate() {
                b[at + 2 * i..at + 2 * i + 2].copy_from_slice(&u.to_le_bytes());
            }
        };
        put(&mut b, 0x10, "Leaf");
        put(&mut b, 0x3C, "Isle");
        put(&mut b, 0x58, "Ann");
        b[0x38..0x3C].copy_from_slice(&7u32.to_le_bytes());
        b[0x71] = 0xEE;
        b[0x78..0x7B].copy_from_slice(&[0xE5, 0x2D, 0x2D]);
        b[0xA5] = 0x21;
        b
    }

    #[test]
    fn converts_nhd() {
        let c = convert(&nhd()).unwrap();
        assert_eq!(c.name, "Leaf");
        let meta: serde_json::Value = rmp_serde::from_slice(&c.meta).unwrap();
        assert_eq!((meta["mMtDNm"].as_str(), meta["mMtVNm"].as_str(), meta["mMtPro"].as_bool()), (Some("Leaf"), Some("Isle"), Some(false)));
        // The palette and pixels are maps with integer keys, as the game sends them.
        #[derive(serde::Deserialize)]
        struct Check {
            #[serde(rename = "mMeta")]
            meta: serde_json::Value,
            #[serde(rename = "mData")]
            data: Data,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Data {
            m_palette: BTreeMap<String, u64>,
            m_data: BTreeMap<String, serde_bytes::ByteBuf>,
            m_author: serde_json::Value,
            m_cl_set: u8,
        }
        let body: Check = rmp_serde::from_slice(&c.body).unwrap();
        assert_eq!(body.meta, meta);
        let d = body.data;
        assert_eq!((d.m_palette.len(), d.m_palette["0"], d.m_palette["1"]), (15, 0xE52D2DFF, 0x000000FF));
        assert_eq!((d.m_data["0"].len(), d.m_data["0"][0]), (0x200, 0x21));
        // Integers in the game's signed forms: 0xEE as int16, the colour as int64.
        assert!(c.body.windows(3).any(|w| w == [0xD1, 0x00, 0xEE]));
        assert!(c.body.windows(5).any(|w| w == [0xD3, 0, 0, 0, 0]));
        assert_eq!((d.m_cl_set, d.m_author["mVId"].as_u64()), (0xEE, Some(7)));
        assert!(convert(&[0; 10]).is_none());
    }

    /// A made-up hoodie `.nhpd`: the `.nhd` header, type 7, block 3 starting 0x43.
    fn pro() -> Vec<u8> {
        let mut b = nhd();
        b.resize(NHPD_SIZE, 0);
        b[0x77] = 7;
        b[0xA5 + 0x600] = 0x43;
        b
    }

    #[test]
    fn converts_nhpd() {
        let c = convert(&pro()).unwrap();
        assert!(c.pro);
        let meta: serde_json::Value = rmp_serde::from_slice(&c.meta).unwrap();
        assert_eq!((meta["mMtPro"].as_bool(), meta["mMtUse"].as_u64()), (Some(true), Some(104)));
        #[derive(serde::Deserialize)]
        struct Check {
            #[serde(rename = "mData")]
            data: Data,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Data {
            m_data: BTreeMap<String, serde_bytes::ByteBuf>,
            m_flg: u8,
        }
        let d = rmp_serde::from_slice::<Check>(&c.body).unwrap().data;
        assert_eq!((d.m_data.len(), d.m_data["3"].len(), d.m_data["3"][0], d.m_flg), (4, 0x200, 0x43, 1));
    }

    #[test]
    fn system_player_links_to_the_rustendo_account() {
        let mut d = super::super::Data::default();
        link_rustendo(&mut d, Some(1_000_042));
        assert!(d.users.is_empty(), "no system player is made by linking alone");
        let password = String::new();
        d.users.insert(RUSTENDO_USER, User { password: password.clone(), pid: 0, notification_token: String::new(), land: Some(RUSTENDO_LAND), design_player: None, name: String::new(), birthday: (1, 1), seen: 0, resort_planner: None, hidden: false });
        d.lands.insert(RUSTENDO_LAND, Land { password, pid: 0, name: String::new(), display_id: 2, in_app_id: 1, region: 0, hemisphere: 0 });
        link_rustendo(&mut d, None);
        assert_eq!(d.users[&RUSTENDO_USER].pid, 0, "unset: left alone");
        link_rustendo(&mut d, Some(1_000_042));
        assert_eq!((d.users[&RUSTENDO_USER].pid, d.lands[&RUSTENDO_LAND].pid), (1_000_042, 1_000_042));
    }

    #[test]
    fn import_is_idempotent() {
        let tmp = std::env::temp_dir().join(format!("rustendo-import-{}", random_u64()));
        let (acnh, dump) = (tmp.join("acnh"), tmp.join("dump"));
        std::fs::create_dir_all(dump.join("simple")).unwrap();
        std::fs::write(dump.join("simple/P001_00_Leaf.nhd"), nhd()).unwrap();
        std::fs::write(dump.join("simple/P001_00_Leaf.txt"), "SimplePattern\nLeaf\n").unwrap();
        std::fs::write(dump.join("P001_00_Pro.nhpd"), pro()).unwrap();
        std::fs::write(dump.join("P001_01_Empty.nhpd"), [0u8; NHPD_SIZE]).unwrap();
        let mut new_leaf_shirt = pro();
        new_leaf_shirt[0x77] = 0x16;
        std::fs::write(dump.join("P001_02_Shirt.nhpd"), new_leaf_shirt).unwrap();
        std::fs::write(dump.join("simple/P001_00_Leaf.png"), b"png").unwrap();
        assert_eq!(import(&acnh, &dump).unwrap(), (2, 1, 1, 1), "a design with no name and a New Leaf type are skipped");
        std::fs::write(dump.join("simple/P001_00_Leaf.QR.png"), b"qr").unwrap();
        assert_eq!(import(&acnh, &dump).unwrap(), (0, 1, 1, 1), "already imported; its new QR picture is copied");
        let db: JsonStore<Data> = JsonStore::open(acnh.join("api.json")).unwrap();
        let leaf = db.read(|d| d.designs.iter().find(|x| x.source.as_deref() == Some("P001_00_Leaf.nhd")).unwrap().id);
        assert_eq!(std::fs::read(design_dir(&acnh, leaf).join("preview.png")).unwrap(), b"png");
        assert_eq!(std::fs::read(design_dir(&acnh, leaf).join("qr.png")).unwrap(), b"qr");
        let (id, owner) = db.read(|d| (d.designs[0].id, d.designs[0].owner));
        assert_eq!(owner, RUSTENDO_USER);
        assert!(design_dir(&acnh, id).join("body.bin").exists());
        assert_eq!(db.read(|d| d.users[&RUSTENDO_USER].design_player.clone()), Some((RUSTENDO_CREATOR, "Rustendo".into())));
        assert_eq!(db.read(|d| d.lands[&RUSTENDO_LAND].name.clone()), "Network");
    }
}
