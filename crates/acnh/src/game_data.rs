//! Names and pictures from the operator's own copy of the game.
//!
//! `rustendo acnh-extract <romfs>` reads a RomFS dump once and writes only what acnh-api uses to
//! `<data>/acnh/game` (`ACNH_GAME_DATA`): `tables.json` (items, villager birthdays),
//! `texts/<region>.json` (names) and `icons/<kind>/<label>.png`. acnh-api reads that folder only,
//! never the RomFS, so the dump need not be kept on the server. Nothing from the game is stored in
//! this repository. Without the folder, names stay empty and pictures are not found.
//!
//! Formats, from public format documentation: zstd-compressed SARC archives holding MSBT text
//! (`Message/`) and BFRES models with an embedded BNTX texture (`Model/Layout_*Icon_*`).

use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Text the NookLink API needs, in one game language.
#[derive(Default, Serialize, Deserialize)]
pub struct Texts {
    /// Item id -> name (fruit, catalog). From the `<Kind>_<id>` labels of `STR_ItemName_*`.
    pub items: HashMap<u32, String>,
    /// Villager label (`ant00`) -> name.
    pub npcs: HashMap<String, String>,
    /// Reaction label (`Smiling`) -> name, in the game's order.
    pub reactions: Vec<(String, String)>,
    /// Clothing group id -> name (`STR_OutfitGroupName_*`): clothes are named by group.
    cloth_groups: HashMap<u32, String>,
    modifiers: HashMap<String, String>,
    nouns: HashMap<String, String>,
}

impl Texts {
    /// A passport title: Nook Miles modifier and noun. Empty unless both are found.
    /// shortcut: ids are taken as direct keys (`010_04` + `077_05_0`), which fits some saves and
    /// not others; the game's own mapping table is not read yet.
    pub fn title(&self, modify: (u32, u32), name: (u32, u32), gender: u32) -> String {
        let m = self.modifiers.get(&format!("{:03}_{:02}", modify.0, modify.1));
        let noun = |g: u32| self.nouns.get(&format!("{:03}_{:02}_{g}", name.0, name.1)).filter(|t| !t.is_empty());
        match (m, noun(gender).or_else(|| noun(0))) {
            (Some(m), Some(n)) if !m.is_empty() => format!("{m} {n}"),
            _ => String::new(),
        }
    }
}

pub struct GameData {
    dir: PathBuf,
    texts: Mutex<HashMap<&'static str, Arc<Texts>>>,
    tables: Tables,
}

/// `tables.json`: the game tables acnh-api uses.
#[derive(Default, Serialize, Deserialize)]
struct Tables {
    /// [`FORMAT`] of the extract.
    version: u32,
    items: HashMap<u16, Item>,
    /// Villager label (`ant00`) -> birthday (month, day), from `NmlNpcParam`.
    birthdays: HashMap<String, (u8, u8)>,
}

/// Bumped when the extract's layout changes: an older extract is refused (run acnh-extract again).
/// 2 also had card designs (`cards`, now ignored).
const FORMAT: u32 = 2;

/// `NmlNpcParam` columns: villager label (string), birthday day and month (u8).
/// shortcut: found by matching four villagers' known birthdays in the 3.0 game data.
const NPC_LABEL: u32 = 0x2F1B_930D;
const NPC_BIRTH_DAY: u32 = 0x919E_A52A;
const NPC_BIRTH_MONTH: u32 = 0x9456_B6A3;

/// One row of `Bcsv/ItemParam.bcsv`: what NookLink's catalog shows of an item.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Item {
    pub kind: String,
    pub ui_category: String,
    pub small_genre: String,
    pub color1: String,
    pub color2: String,
    /// `Sale`, `NotForSale` or `NotSee`.
    pub catalog_type: String,
    /// Buy price; NookLink shows a quarter of it as the sell value.
    pub price: u32,
    /// Model name: the picture is `Ftr/<resource>`.
    pub resource: String,
    /// Clothing group id (clothes only): clothes are named by group.
    pub cloth_group: Option<u32>,
    /// CRC32 of the clothing group's model name, as ItemParam stores it; resolved at extract.
    #[serde(skip)]
    cloth_crc: u32,
}

/// ItemParam columns, by the hash in the BCSV's field table.
/// shortcut: hashes found by matching column contents in the 2.0 game data (the names behind them
/// are not known); other versions may differ, which makes acnh-extract stop with an error.
mod col {
    pub const UNIQUE_ID: u32 = 0x5470_6054;
    pub const KIND: u32 = 0x5270_EB75;
    pub const UI_CATEGORY: u32 = 0x2829_7660;
    pub const SMALL_GENRE: u32 = 0xA812_E496;
    pub const COLOR1: u32 = 0xA6B1_A7FD;
    pub const COLOR2: u32 = 0xB7CC_CD84;
    pub const CATALOG_TYPE: u32 = 0xDAF0_238C;
    pub const PRICE: u32 = 0x718B_024D;
    pub const RESOURCE: u32 = 0x3FEB_C642;
    pub const CLOTH_GROUP: u32 = 0x690E_3379;
}

/// `ItemClothGroup` column holding a group's model name. shortcut: found like the ItemParam ones.
const CLOTH_GROUP_MODEL: u32 = 0x13AB_5198;

/// Enum values are stored as the CRC32 of their text. These are the ones NookLink's catalog
/// sorts by (kinds, UI categories, genres, colors, catalog types).
const VOCABULARY: &[&str] = &[
    "Accessory", "AirConditioning", "Bag", "Bathroom", "Bed", "Bottoms", "Cap", "Ceiling", "CeilingEtc", "CeilingLamp",
    "Chair", "Counter", "Desert", "DishDrink", "DishFood", "Dishes", "DoorDeco", "Drink", "EntertainmentAppliances",
    "EventGoods", "FacilityGoods", "Fence", "FishToy", "Floor", "FloorIndoor", "FloorOutdoor", "Food", "Fossil", "Ftr",
    "FtrWall", "GardeningGoods", "Gyroid", "HandBag", "Helmet", "HobbyGoods", "InsectToy", "Kitchen", "Lamp", "MarineSuit",
    "Music", "MusicalInstrument", "NationalGoods", "OnePiece", "OutdoorGoods", "Picture", "PictureFake", "Pillar",
    "PlantItem", "Poster", "RoomFloor", "RoomWall", "Rug", "RugQuadrilateral", "RugRound", "RugSpecial", "ScreenArch",
    "Sculpture", "SculptureFake", "Shelf", "Shoes", "Socks", "Table", "Tops", "Umbrella", "Upper", "Wall", "WallNormal",
    "WallSpecial", "WorkBench", "White", "Gray", "Black", "Red", "Pink", "Orange", "Yellow", "Green", "LightBlue", "Blue",
    "Purple", "Brown", "Beige", "Sale", "NotForSale", "NotSee", "Fish", "Insect", "DiveFish", "Fruit",
];

fn vocabulary(hash: u32) -> &'static str {
    VOCABULARY.iter().find(|v| crc32fast::hash(v.as_bytes()) == hash).copied().unwrap_or("")
}

/// Column hash -> (offset, width).
type Columns = HashMap<u32, (usize, usize)>;

/// BCSV: rows of fixed size; columns addressed by hash. Returns the columns and the rows.
fn bcsv(b: &[u8]) -> Option<(Columns, Vec<&[u8]>)> {
    let (rows, size, cols) = (u32le(b, 0)? as usize, u32le(b, 4)? as usize, u16le(b, 8)? as usize);
    let mut fields: Vec<(u32, usize)> = (0..cols).map(|i| Some((u32le(b, 0x1C + i * 8)?, u32le(b, 0x20 + i * 8)? as usize))).collect::<Option<_>>()?;
    fields.sort_by_key(|f| f.1);
    let columns = fields.iter().enumerate().map(|(i, &(h, off))| (h, (off, fields.get(i + 1).map_or(size, |f| f.1) - off))).collect();
    let data = 0x1C + cols * 8;
    let rows = (0..rows).map(|r| b.get(data + r * size..data + (r + 1) * size)).collect::<Option<_>>()?;
    Some((columns, rows))
}

/// Picture kinds served: villagers, reactions, furniture, clothing.
pub const ICON_KINDS: [&str; 4] = ["Npc", "Manpu", "Ftr", "Closet"];

/// Every message region the game ships; a dump may hold fewer.
const REGIONS: [&str; 14] = ["USen", "EUen", "EUde", "EUes", "USes", "EUfr", "USfr", "EUit", "EUnl", "EUru", "JPja", "KRko", "CNzh", "TWzh"];

fn valid_label(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl GameData {
    /// From `ACNH_GAME_DATA`, else `default_dir`: the folder `rustendo acnh-extract` writes.
    pub fn from_env(default_dir: PathBuf) -> Option<Self> {
        if std::env::var_os("ACNH_ROMFS").is_some() {
            tracing::warn!("ACNH_ROMFS is no longer read by acnh-api: run `rustendo acnh-extract <romfs>` once instead");
        }
        Self::open(std::env::var_os("ACNH_GAME_DATA").map_or(default_dir, PathBuf::from))
    }

    pub fn open(dir: PathBuf) -> Option<Self> {
        let tables: Tables = match std::fs::read(dir.join("tables.json")) {
            Ok(b) => serde_json::from_slice(&b).inspect_err(|e| tracing::warn!("{}: {e}", dir.join("tables.json").display())).ok()?,
            Err(_) => {
                tracing::info!("no game data in {}: names and pictures are off (run `rustendo acnh-extract <romfs>`)", dir.display());
                return None;
            }
        };
        if tables.version != FORMAT {
            tracing::warn!("game data in {} is format {}, this build reads {FORMAT}: run `rustendo acnh-extract` again", dir.display(), tables.version);
            return None;
        }
        tracing::info!("game data from {} ({} items)", dir.display(), tables.items.len());
        Some(Self { dir, texts: Mutex::default(), tables })
    }

    /// A villager's birthday (month, day) by label (`ant00`).
    pub fn npc_birthday(&self, label: &str) -> Option<(u8, u8)> {
        self.tables.birthdays.get(label).copied()
    }

    /// An item's name: its own (`STR_ItemName_*`), else its clothing group's.
    pub fn item_name(&self, texts: &Texts, id: u16) -> Option<String> {
        if let Some(name) = texts.items.get(&u32::from(id)) {
            return Some(name.clone());
        }
        texts.cloth_groups.get(&self.item(id)?.cloth_group?).cloned()
    }

    /// An item of the game's item table by id.
    pub fn item(&self, id: u16) -> Option<&Item> {
        self.tables.items.get(&id)
    }

    /// The texts of NookLink's `language` (`en-GB`, …), loaded once.
    pub fn texts(&self, language: &str) -> Arc<Texts> {
        let region = region(language);
        if let Some(t) = self.texts.lock().unwrap().get(region) {
            return t.clone();
        }
        let path = self.dir.join("texts").join(format!("{region}.json"));
        let texts = std::fs::read(&path).map_err(anyhow::Error::from).and_then(|b| Ok(serde_json::from_slice(&b)?));
        let texts = Arc::new(texts.unwrap_or_else(|e| {
            tracing::warn!("game text {}: {e}", path.display());
            Texts::default()
        }));
        self.texts.lock().unwrap().insert(region, texts.clone());
        texts
    }

    /// A picture as PNG: `kind` from [`ICON_KINDS`], `name` the game's label (`ant00`).
    pub fn icon(&self, kind: &str, name: &str) -> Option<Vec<u8>> {
        if !ICON_KINDS.contains(&kind) || !valid_label(name) {
            return None;
        }
        std::fs::read(self.dir.join("icons").join(kind).join(format!("{name}.png"))).ok()
    }
}

/// What [`extract`] wrote.
pub struct Extracted {
    pub items: usize,
    pub regions: usize,
    pub icons: usize,
    pub failed_icons: usize,
}

/// Reads what acnh-api uses from a RomFS dump into `out`. Writes a sibling folder first and swaps
/// it in at the end, so a failed run leaves the old extract as it was.
pub fn extract(romfs: &Path, out: &Path) -> anyhow::Result<Extracted> {
    anyhow::ensure!(
        romfs.join("Message").is_dir() && romfs.join("Bcsv").is_dir() && romfs.join("Model").is_dir(),
        "{} is not an ACNH RomFS folder (needs Message/, Bcsv/ and Model/)",
        romfs.display()
    );
    let tmp = out.with_extension("extracting");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("texts"))?;
    let table = |name: &str| std::fs::read(romfs.join("Bcsv").join(name)).with_context(|| format!("read Bcsv/{name}"));

    let mut items = read_items(&table("ItemParam.bcsv")?).context("ItemParam.bcsv is not the expected layout (another game version?)")?;
    let groups = read_cloth_groups(&table("ItemClothGroup.bcsv")?).context("ItemClothGroup.bcsv is not the expected layout")?;
    for it in items.values_mut() {
        it.cloth_group = groups.get(&it.cloth_crc).copied();
    }
    let birthdays = read_birthdays(&table("NmlNpcParam.bcsv")?).context("NmlNpcParam.bcsv is not the expected layout")?;

    let mut regions = 0;
    for region in REGIONS {
        match load_texts(romfs, region) {
            Ok(t) => {
                std::fs::write(tmp.join("texts").join(format!("{region}.json")), serde_json::to_vec(&t)?)?;
                regions += 1;
            }
            Err(e) => tracing::warn!("no {region} text in this dump: {e}"),
        }
    }
    anyhow::ensure!(regions > 0, "no game text found under {}", romfs.join("Message").display());

    // Pictures, decoded in parallel: every `Model/Layout_<kind>Icon_<label>` of the served kinds.
    let mut jobs: Vec<(PathBuf, String, String)> = Vec::new();
    for entry in std::fs::read_dir(romfs.join("Model"))? {
        let name = entry?.file_name().into_string().unwrap_or_default();
        let Some(stem) = name.strip_suffix(".Nin_NX_NVN.zs") else { continue };
        for kind in ICON_KINDS {
            if let Some(label) = stem.strip_prefix(&format!("Layout_{kind}Icon_")).filter(|l| valid_label(l)) {
                jobs.push((PathBuf::from("icons").join(kind), label.to_string(), name.clone()));
            }
        }
    }
    for kind in ICON_KINDS {
        std::fs::create_dir_all(tmp.join("icons").join(kind))?;
    }
    let (done, failed, next) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some((dir, label, file)) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let src = romfs.join("Model").join(file);
                    let png = zstd(&src).and_then(|archive| {
                        let files = sarc(&archive)?;
                        let (_, bfres) = files.into_iter().find(|(n, _)| n.ends_with(".bfres")).ok_or_else(|| bad("no BFRES"))?;
                        bntx_png(bfres)
                    });
                    match png.and_then(|p| std::fs::write(tmp.join(dir).join(format!("{label}.png")), p)) {
                        Ok(()) => {
                            let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                            if n % 2000 == 0 {
                                tracing::info!("{n} of {} pictures", jobs.len());
                            }
                        }
                        Err(e) => {
                            failed.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("picture {}/{label}: {e}", dir.display());
                        }
                    }
                }
            });
        }
    });

    let tables = Tables { version: FORMAT, items, birthdays };
    std::fs::write(tmp.join("tables.json"), serde_json::to_vec(&tables)?)?;
    if out.exists() {
        std::fs::remove_dir_all(out).with_context(|| format!("remove the old {}", out.display()))?;
    }
    std::fs::rename(&tmp, out)?;
    Ok(Extracted { items: tables.items.len(), regions, icons: done.into_inner(), failed_icons: failed.into_inner() })
}

/// `ItemClothGroup`: CRC32 of a group's model name (`TopsTexTopYshirtsHMadras`) -> group id.
fn read_cloth_groups(b: &[u8]) -> Option<HashMap<u32, u32>> {
    let (columns, rows) = bcsv(b)?;
    let (id, _) = *columns.get(&col::UNIQUE_ID)?;
    let (name, width) = *columns.get(&CLOTH_GROUP_MODEL)?;
    rows.iter()
        .map(|row| {
            let raw = row.get(name..name + width)?;
            let model = &raw[..raw.iter().position(|&c| c == 0).unwrap_or(raw.len())];
            Some((crc32fast::hash(model), u32::from(u16le(row, id)?)))
        })
        .collect()
}

/// `NmlNpcParam`: villager label -> birthday (month, day).
fn read_birthdays(b: &[u8]) -> Option<HashMap<String, (u8, u8)>> {
    let (columns, rows) = bcsv(b)?;
    let (name, width) = *columns.get(&NPC_LABEL)?;
    let (day, month) = (columns.get(&NPC_BIRTH_DAY)?.0, columns.get(&NPC_BIRTH_MONTH)?.0);
    rows.iter()
        .map(|row| {
            let raw = row.get(name..name + width)?;
            let label = &raw[..raw.iter().position(|&c| c == 0).unwrap_or(raw.len())];
            Some((String::from_utf8_lossy(label).into_owned(), (*row.get(month)?, *row.get(day)?)))
        })
        .collect()
}

fn load_texts(romfs: &Path, region: &str) -> std::io::Result<Texts> {
    let mut t = Texts::default();
    let strings = zstd(&romfs.join(format!("Message/String_{region}.sarc.zs")))?;
    for (name, data) in sarc(&strings)? {
        if name.starts_with("Item/STR_ItemName_") {
            t.items.extend(msbt(data).into_iter().filter_map(|(label, text)| Some((label.rsplit('_').next()?.parse().ok()?, text))));
        } else if name.starts_with("Outfit/GroupName/STR_OutfitGroupName_") {
            t.cloth_groups.extend(msbt(data).into_iter().filter_map(|(label, text)| Some((label.parse().ok()?, text))));
        } else if name == "Npc/STR_NNpcName.msbt" {
            t.npcs = msbt(data).into_iter().collect();
        } else if name == "Sp/STR_Emoticon.msbt" {
            t.reactions = msbt(data);
        }
    }
    let system = zstd(&romfs.join(format!("Message/System_{region}.sarc.zs")))?;
    for (name, data) in sarc(&system)? {
        match name {
            "NookMilage/NookMilage_Keyword_Modifier.msbt" => t.modifiers = msbt(data).into_iter().collect(),
            "NookMilage/NookMilage_Keyword_Noun.msbt" => t.nouns = msbt(data).into_iter().collect(),
            _ => {}
        }
    }
    Ok(t)
}

fn read_items(b: &[u8]) -> Option<HashMap<u16, Item>> {
    let (columns, rows) = bcsv(b)?;
    let at = |hash: u32, width: usize| columns.get(&hash).filter(|c| c.1 >= width).map(|c| c.0);
    let (id, price) = (at(col::UNIQUE_ID, 2)?, at(col::PRICE, 4)?);
    let (resource, resource_width) = *columns.get(&col::RESOURCE)?;
    let cloth_group = at(col::CLOTH_GROUP, 4)?;
    let enums = [col::KIND, col::UI_CATEGORY, col::SMALL_GENRE, col::COLOR1, col::COLOR2, col::CATALOG_TYPE].map(|h| at(h, 4));
    let [kind, ui, genre, c1, c2, catalog] = enums.map(Option::unwrap_or_default);
    if enums.iter().any(Option::is_none) {
        return None;
    }
    let word = |row: &[u8], off: usize| vocabulary(u32le(row, off).unwrap_or_default()).to_string();
    Some(
        rows.iter()
            .filter_map(|row| {
                let name = row.get(resource..resource + resource_width)?;
                let name = String::from_utf8_lossy(&name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())]).into_owned();
                let item = Item {
                    kind: word(row, kind),
                    ui_category: word(row, ui),
                    small_genre: word(row, genre),
                    color1: word(row, c1),
                    color2: word(row, c2),
                    catalog_type: word(row, catalog),
                    price: u32le(row, price)?,
                    resource: name,
                    cloth_group: None,
                    cloth_crc: u32le(row, cloth_group)?,
                };
                Some((u16le(row, id)?, item))
            })
            .collect(),
    )
}

/// NookLink language -> the game's message file region.
fn region(language: &str) -> &'static str {
    match language {
        "en-GB" => "EUen",
        "de-DE" => "EUde",
        "es-ES" => "EUes",
        "es-US" => "USes",
        "fr-FR" => "EUfr",
        "fr-CA" => "USfr",
        "it-IT" => "EUit",
        "nl-NL" => "EUnl",
        "ru-RU" => "EUru",
        "ja-JP" => "JPja",
        "ko-KR" => "KRko",
        "zh-CN" => "CNzh",
        "zh-TW" => "TWzh",
        _ => "USen",
    }
}

fn zstd(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = std::io::BufReader::new(std::fs::File::open(path)?);
    let mut out = Vec::new();
    ruzstd::decoding::StreamingDecoder::new(file).map_err(std::io::Error::other)?.read_to_end(&mut out)?;
    Ok(out)
}

fn bad(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string())
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// SARC (little-endian): file name -> contents.
fn sarc(b: &[u8]) -> std::io::Result<Vec<(&str, &[u8])>> {
    (|| {
        if b.get(..4)? != b"SARC" || u16le(b, 6)? != 0xFEFF {
            return None;
        }
        let data = u32le(b, 0x0C)? as usize;
        let sfat = u16le(b, 4)? as usize;
        let count = u16le(b, sfat + 6)? as usize;
        let nodes = sfat + 12;
        let names = nodes + count * 16 + 8;
        (0..count)
            .map(|i| {
                let n = nodes + i * 16;
                let at = names + (u32le(b, n + 4)? & 0xFF_FFFF) as usize * 4;
                let len = b.get(at..)?.iter().position(|&c| c == 0)?;
                let name = std::str::from_utf8(b.get(at..at + len)?).ok()?;
                let (start, end) = (data + u32le(b, n + 8)? as usize, data + u32le(b, n + 12)? as usize);
                Some((name, b.get(start..end)?))
            })
            .collect()
    })()
    .ok_or_else(|| bad("malformed SARC"))
}

/// MSBT (UTF-16LE): (label, text) in message order, with control tags left out.
fn msbt(b: &[u8]) -> Vec<(String, String)> {
    (|| {
        if b.get(..8)? != b"MsgStdBn" {
            return None;
        }
        let mut sections = HashMap::new();
        let mut o = 0x20;
        for _ in 0..u16le(b, 0x0E)? {
            let size = u32le(b, o + 4)? as usize;
            sections.insert(b.get(o..o + 4)?, (o + 0x10, size));
            o = (o + 0x10 + size + 15) & !15;
        }
        let &(lbl, _) = sections.get(&b"LBL1"[..])?;
        let mut labels = Vec::new();
        for i in 0..u32le(b, lbl)? as usize {
            let (count, mut at) = (u32le(b, lbl + 4 + i * 8)?, lbl + u32le(b, lbl + 8 + i * 8)? as usize);
            for _ in 0..count {
                let len = *b.get(at)? as usize;
                let label = String::from_utf8_lossy(b.get(at + 1..at + 1 + len)?).into_owned();
                labels.push((u32le(b, at + 1 + len)? as usize, label));
                at += 5 + len;
            }
        }
        let &(txt, size) = sections.get(&b"TXT2"[..])?;
        let count = u32le(b, txt)? as usize;
        let text = |i: usize| -> Option<String> {
            let start = txt + u32le(b, txt + 4 + i * 4)? as usize;
            let end = if i + 1 < count { txt + u32le(b, txt + 8 + i * 4)? as usize } else { txt + size };
            let mut units = Vec::new();
            let mut p = start;
            while p + 1 < end {
                match u16le(b, p)? {
                    0 => break,
                    // Tag: group, type, parameter size, parameters.
                    0x0E => p += 8 + u16le(b, p + 6)? as usize,
                    // Closing tag: group, type.
                    0x0F => p += 6,
                    c => {
                        units.push(c);
                        p += 2;
                    }
                }
            }
            Some(String::from_utf16_lossy(&units))
        };
        labels.sort();
        labels.into_iter().map(|(i, label)| Some((label, text(i)?))).collect()
    })()
    .unwrap_or_default()
}

/// The first texture of a BFRES's embedded BNTX, mip 0, as PNG. ASTC 4x4 only (all the icons).
fn bntx_png(bfres: &[u8]) -> std::io::Result<Vec<u8>> {
    let at = bfres.windows(4).position(|w| w == b"BNTX").ok_or_else(|| bad("no BNTX"))?;
    let bntx = &bfres[at..];
    let brti = bntx.windows(4).position(|w| w == b"BRTI").ok_or_else(|| bad("no BRTI"))?;
    let field = |o: usize| u32le(bntx, brti + o).ok_or_else(|| bad("short BRTI"));
    let (format, width, height, block_height) = (field(0x1C)?, field(0x24)?, field(0x28)?, 1 << field(0x34)?);
    if format >> 8 != 0x2D || width == 0 || height == 0 || width > 1024 || height > 1024 {
        return Err(bad(&format!("unsupported texture {format:#x} {width}x{height}")));
    }
    let mips = u64le(bntx, brti + 0x70).ok_or_else(|| bad("short BRTI"))? as usize;
    let mip0 = u64le(bntx, mips).ok_or_else(|| bad("no mip table"))? as usize;
    let swizzled = bntx.get(mip0..).ok_or_else(|| bad("mip 0 outside BNTX"))?;
    let block_height = tegra_swizzle::BlockHeight::new(block_height).ok_or_else(|| bad("block height"))?;
    let blocks = tegra_swizzle::swizzle::deswizzle_block_linear(width.div_ceil(4), height.div_ceil(4), 1, swizzled, block_height, 16)
        .map_err(|e| bad(&format!("{e:?}")))?;
    let mut rgba = vec![0u8; (width * height * 4) as usize];
    astc_decode::astc_decode(&blocks[..], width, height, astc_decode::Footprint::ASTC_4X4, |x, y, px| {
        let i = ((y * width + x) * 4) as usize;
        rgba[i..i + 4].copy_from_slice(&px);
    })
    .map_err(|e| bad(&format!("ASTC: {e:?}")))?;
    let mut png = Vec::new();
    let mut encoder = png::Encoder::new(&mut png, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header().and_then(|mut w| w.write_image_data(&rgba)).map_err(std::io::Error::other)?;
    Ok(png)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small MSBT built by hand: two labels, one text with a tag to skip.
    #[test]
    fn reads_msbt() {
        let utf16 = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        // TXT2: count, offsets, then "pear" with a {50:0} tag before it, and "Cyrano".
        let mut t1 = utf16("");
        t1.extend([0x0E, 0, 50, 0, 0, 0, 0, 0]);
        t1.extend(utf16("pear\0"));
        let t2 = utf16("Cyrano\0");
        let mut txt = 2u32.to_le_bytes().to_vec();
        txt.extend(12u32.to_le_bytes());
        txt.extend((12 + t1.len() as u32).to_le_bytes());
        txt.extend(&t1);
        txt.extend(&t2);
        // LBL1: one hash slot holding both labels.
        let mut lbl = 1u32.to_le_bytes().to_vec();
        lbl.extend(2u32.to_le_bytes());
        lbl.extend(12u32.to_le_bytes());
        for (name, idx) in [("Fruit_02285", 0u32), ("ant00", 1)] {
            lbl.push(name.len() as u8);
            lbl.extend(name.as_bytes());
            lbl.extend(idx.to_le_bytes());
        }
        let mut file = b"MsgStdBn".to_vec();
        file.extend([0xFF, 0xFE, 0, 0, 0, 3, 2, 0]);
        file.resize(0x20, 0);
        for (magic, body) in [(b"LBL1", &lbl), (b"TXT2", &txt)] {
            file.extend(magic);
            file.extend((body.len() as u32).to_le_bytes());
            file.resize(file.len() + 8, 0);
            file.extend(body);
            file.resize((file.len() + 15) & !15, 0xAB);
        }
        assert_eq!(msbt(&file), [("Fruit_02285".into(), "pear".into()), ("ant00".into(), "Cyrano".into())]);
        assert!(msbt(b"not an msbt").is_empty());
    }

    #[test]
    fn titles_need_both_parts() {
        let mut t = Texts::default();
        t.modifiers.insert("010_04".into(), "Shadowy".into());
        t.nouns.insert("077_02_0".into(), "Manager".into());
        t.nouns.insert("077_02_1".into(), String::new());
        assert_eq!(t.title((10, 4), (77, 2), 1), "Shadowy Manager");
        assert_eq!(t.title((10, 4), (77, 5), 0), "");
    }

    /// Needs a real dump: `ACNH_ROMFS=<romfs> cargo test -p rustendo real_dump -- --ignored`.
    /// Extracts it, then reads everything back through the extract alone.
    #[test]
    #[ignore]
    fn real_dump() {
        let romfs = PathBuf::from(std::env::var_os("ACNH_ROMFS").expect("ACNH_ROMFS"));
        let out = std::env::temp_dir().join("rustendo-game-extract-test");
        let r = extract(&romfs, &out).unwrap();
        assert!(r.items > 10_000 && r.regions > 0 && r.icons > 1_000, "{} items, {} regions, {} icons", r.items, r.regions, r.icons);
        let g = GameData::open(out.clone()).expect("extract opens");
        let t = g.texts("en-GB");
        assert_eq!(t.items.get(&2285).map(String::as_str), Some("pear"));
        assert_eq!(t.npcs.get("ant00").map(String::as_str), Some("Cyrano"));
        assert_eq!(t.reactions.len(), 88);
        // A crucian carp: sells for 160, so its price is 640; no shop sells it.
        let carp = g.item(328).expect("item 328");
        assert_eq!((carp.kind.as_str(), carp.price, carp.catalog_type.as_str()), ("Fish", 640, "NotSee"));
        let lamp = g.item(1323).expect("item 1323");
        assert_eq!((lamp.kind.as_str(), lamp.ui_category.as_str(), lamp.resource.as_str()), ("Ftr", "Floor", "FtrLampLeaf"));
        // Clothes are named by their group.
        assert_eq!(g.item_name(&t, 4615).as_deref(), Some("madras plaid shirt"));
        let unnamed = [2609u16, 10167, 9806].map(|id| g.item_name(&t, id).is_none());
        assert_eq!(unnamed, [false; 3], "clothes whose group model is not a prefix of theirs");
        assert_eq!((g.npc_birthday("ant00"), g.npc_birthday("dog00")), (Some((3, 9)), Some((12, 27))));
        for (kind, name) in [("Npc", "ant00"), ("Manpu", "Smiling"), ("Ftr", "FtrLampLeaf")] {
            let png = g.icon(kind, name).expect("icon");
            assert_eq!(&png[1..4], b"PNG");
        }
        eprintln!("extract in {} ({} pictures, {} failed)", out.display(), r.icons, r.failed_icons);
    }

    #[test]
    fn rejects_bad_icon_names() {
        let g = GameData { dir: std::env::temp_dir(), texts: Mutex::default(), tables: Tables::default() };
        assert!(g.icon("Npc", "../secret").is_none());
        assert!(g.icon("Model", "ant00").is_none());
    }

    #[test]
    fn missing_or_old_extract_is_off() {
        let dir = std::env::temp_dir().join(format!("rustendo-game-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(GameData::open(dir.clone()).is_none(), "no folder");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tables.json"), r#"{"version":0,"items":{},"birthdays":{}}"#).unwrap();
        assert!(GameData::open(dir.clone()).is_none(), "older format");
        std::fs::write(dir.join("tables.json"), format!(r#"{{"version":{FORMAT},"items":{{}},"birthdays":{{"ant00":[3,9]}}}}"#)).unwrap();
        let g = GameData::open(dir.clone()).expect("current format");
        assert_eq!(g.npc_birthday("ant00"), Some((3, 9)));
        assert!(g.texts("en-GB").items.is_empty(), "missing text file: empty names");
        std::fs::remove_dir_all(dir).unwrap();
    }
}


