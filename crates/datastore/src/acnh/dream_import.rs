//! `rustendo acnh-import-dream <folder | dream address>`: puts a dream at DA-1000-0000-0000,
//! recommended in the Dream Suite. Run it with acnh-api stopped: both write
//! `api.json`. Running it again replaces that dream.
//!
//! - A folder holds a dump: `dream_land.dat` (the island body) and `dream_land_meta.json`. Its
//!   meta is renamed (island "Network", first resident "Rustendo"); the body is kept as it is,
//!   since the game refuses a body whose names were edited (it checks it in a way not found yet).
//!   So the island itself keeps its names.
//! - A dream address (`123456789012` or `DA-1234-5678-9012`) moves a dream uploaded from the game,
//!   as it is, keeping its island: rename the island in a save, upload it, move it here, then
//!   upload once more so the game stores the new address in the save.

use super::{
    Data, Dream,
    design_import::{Mp, RUSTENDO_LAND, RUSTENDO_USER, ensure_rustendo},
    RUSTENDO_DREAM, dream_dir, sha1_hex, write_part,
};
use crate::{store::JsonStore, util::{data_dir, now}};
use serde_json::Value;
use std::path::Path;

const ISLAND: &str = "Network";
const RESIDENT: &str = "Rustendo";

/// Meta keys in the order the game writes them; others follow in name order.
const ORDER: &[&str] = &[
    "mMtVer", "mAppReleaseVersion", "mMtVNm", "mMtVRuby", "mMtPlayerVillagersNum", "mMtNpcVillagersNum", "mMtPlayerVillagers", "mMtNpcVillagers",
    "mMtFirstUploadTime", "mMtCurUploadTime", "mMtTimeFrame", "mMtWeatherArea", "mMtIsDiscloseMyDesign", "mMtNsaId", "mMtGameRegion", "mMtSysRegion",
    "mMtLang", "mShareUrl", "mMtLandReputation", "mMtIsDiscloseRecommend", "mName", "mIsOnlinePlayer", "mYear", "mMonth", "mDay", "mHour", "mMin",
];

/// A JSON value as MessagePack the way the game writes it (see `design_import::Mp`).
fn write(mp: &mut Mp, v: &Value) -> anyhow::Result<()> {
    match v {
        Value::Null => mp.raw(&[0xC0]),
        Value::Bool(b) => mp.raw(&[if *b { 0xC3 } else { 0xC2 }]),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => mp.int(i),
            (None, Some(u)) => mp.raw(&[0xCF]).raw(&u.to_be_bytes()),
            _ => anyhow::bail!("meta has a fraction: {n}"),
        },
        Value::String(s) => mp.str(s),
        Value::Array(a) => {
            anyhow::ensure!(a.len() < 16, "meta list too long");
            mp.raw(&[0x90 | a.len() as u8]);
            for x in a {
                write(mp, x)?;
            }
            mp
        }
        Value::Object(m) => {
            let rank = |k: &str| ORDER.iter().position(|o| *o == k).unwrap_or(ORDER.len());
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by_key(|k| rank(k));
            mp.map(u8::try_from(keys.len())?);
            for k in keys {
                mp.str(k);
                write(mp, &m[k])?;
            }
            mp
        }
    };
    Ok(())
}

/// The dump in `dir` -> (meta, body), the meta renamed and marked recommendable, so the Dream
/// Suite lists it.
pub(super) fn convert(dir: &Path) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let mut meta: Value = serde_json::from_slice(&std::fs::read(dir.join("dream_land_meta.json"))?)?;
    let body = std::fs::read(dir.join("dream_land.dat"))?;
    meta["mMtVNm"] = ISLAND.into();
    meta["mMtPlayerVillagers"][0]["mName"] = RESIDENT.into();
    meta["mMtIsDiscloseRecommend"] = true.into();
    let mut mp = Mp(Vec::new());
    write(&mut mp, &meta)?;
    Ok((mp.0, body))
}

/// `123456789012` or `DA-1234-5678-9012` -> the dream address; anything else is a folder.
fn address(s: &str) -> Option<u64> {
    let digits: String = s.strip_prefix("DA-").unwrap_or(s).chars().filter(|c| *c != '-').collect();
    (digits.len() == 12).then(|| digits.parse().ok()).flatten()
}

pub async fn run() -> anyhow::Result<()> {
    let src = std::env::args().nth(2).ok_or_else(|| anyhow::anyhow!("usage: rustendo acnh-import-dream <folder with dream_land.dat and dream_land_meta.json | dream address>"))?;
    let acnh_dir = data_dir().join("acnh");
    std::fs::create_dir_all(&acnh_dir)?;
    let db: JsonStore<Data> = JsonStore::open(acnh_dir.join("api.json"))?;
    // (meta, body, owner, island): an uploaded dream stays its island's, so the game's next upload
    // from that island keeps DA-1000-0000-0000 (and writes it into the save).
    let (meta, body, owner, land) = match address(&src) {
        Some(from) => {
            let (owner, land) = db.read(|d| d.dreams.iter().find(|x| x.id == from && x.size > 0).map(|x| (x.owner, x.land))).ok_or_else(|| anyhow::anyhow!("no uploaded dream at {src}"))?;
            let dir = dream_dir(&acnh_dir, from);
            (std::fs::read(dir.join("meta.bin"))?, std::fs::read(dir.join("body.bin"))?, owner, land)
        }
        None => {
            let (meta, body) = convert(Path::new(&src))?;
            (meta, body, RUSTENDO_USER, RUSTENDO_LAND)
        }
    };
    let id = RUSTENDO_DREAM;
    // DA-1000-0000-0000 is Rustendo's: whatever held it, and this island's other dreams, give way.
    let old = db.write(|d| {
        ensure_rustendo(d);
        let gone = |x: &Dream| x.id == id || x.owner == RUSTENDO_USER || x.owner == owner || (land != 0 && x.land == land);
        let old: Vec<u64> = d.dreams.iter().filter(|x| gone(x)).map(|x| x.id).collect();
        d.dreams.retain(|x| !gone(x));
        d.dreams.push(Dream { id, owner, land, created_at: now(), digest: sha1_hex(&body), size: body.len() as u64, recommend: true, upload_token: String::new() });
        old
    })?;
    for x in old.into_iter().filter(|x| *x != id) {
        let _ = std::fs::remove_dir_all(dream_dir(&acnh_dir, x));
    }
    let dir = dream_dir(&acnh_dir, id);
    std::fs::create_dir_all(&dir)?;
    write_part(&dir, "meta", &meta)?;
    write_part(&dir, "body", &body)?;
    let s = id.to_string();
    println!("published as DA-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_dream_addresses() {
        assert_eq!(address("DA-1234-5678-9012"), Some(123456789012));
        assert_eq!(address("123456789012"), Some(123456789012));
        assert_eq!(address("C:/dreams/2022.03.26@13-13"), None);
    }

    #[test]
    fn meta_keeps_the_games_order_and_int_forms() {
        let v = serde_json::json!({"mMtVNm": "N", "mMtVer": 2026, "mMtNsaId": 15247722409413101468u64, "mMtPlayerVillagers": [{"mName": "R", "mIsOnlinePlayer": true}]});
        let mut mp = Mp(Vec::new());
        write(&mut mp, &v).unwrap();
        // mMtVer first, 2026 as int16 (0xD1) as the game writes it; the NSA id above i64 as uint64.
        assert_eq!(&mp.0[..10], &[0x84, 0xA6, b'm', b'M', b't', b'V', b'e', b'r', 0xD1, 0x07]);
        let back: Value = rmp_serde::from_slice(&mp.0).unwrap();
        assert_eq!(back, v);
    }
}
