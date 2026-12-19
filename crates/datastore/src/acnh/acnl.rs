//! ACNL (Animal Crossing: New Leaf) patterns, as ACPatterns exports them, to ACNH design files,
//! and the fingerprint that finds the same pattern twice.
//!
//! An ACNL pattern is 0x26C bytes (normal) or 0x870 (clothing): title (21 UTF-16 chars) at 0x00,
//! author id and name at 0x2A/0x2C, town id and name at 0x40/0x42, 15 palette indices at 0x58,
//! type at 0x69, pixels (0x200 or 0x800 bytes) at 0x6C. The conversion is lossless: ACNH keeps
//! colours as plain RGB, so each index becomes its exact RGB, and ACNH has the ACNL clothing types
//! itself (0x12-0x17), whose pixels use the ACNL nibble layout, so pixel bytes are copied as they
//! are. Same rules as `tools/acpatterns_to_nhd.py`.

use sha1::{Digest, Sha1};
use std::collections::BTreeMap;

pub(super) const ACNL_SIZE: usize = 0x26C;
pub(super) const ACNL_PRO_SIZE: usize = 0x870;
const NHD_SIZE: usize = 0x2A8;
const NHPD_SIZE: usize = 0x8A8;

/// ACNL palette index -> RGB, from Thulinma's ACNLPatternTool (ACNLFormat.paletteColors, WTFPL).
/// Rows 0x0-0xE: 9 shades at 0x?0-0x?8 and a grey at 0x?F; row 0xF: 9 greens.
const ROWS: &str = "
FFEEFF FF99AA EE5599 FF66AA FF0066 BB4477 CC0055 990033 552233 FFFFFF
FFBBCC FF7777 DD3210 FF5544 FF0000 CC6666 BB4444 BB0000 882222 EEEEEE
DDCDBB FFCD66 DD6622 FFAA22 FF6600 BB8855 DD4400 BB4400 663210 DDDDDD
FFEEDD FFDDCC FFCDAA FFBB88 FFAA88 DD8866 BB6644 995533 884422 CCCDCC
FFCDFF EE88FF CC66DD BB88CC CC00FF 996699 8800AA 550077 330044 BBBBBB
FFBBFF FF99FF DD22BB FF55EE FF00CC 885577 BB0099 880066 550044 AAAAAA
DDBB99 CCAA77 774433 AA7744 993200 773222 552200 331000 221000 999999
FFFFCC FFFF77 DDDD22 FFFF00 FFDD00 CCAA00 999900 887700 555500 888888
DDBBFF BB99EE 6632CC 9955FF 6600FF 554488 440099 220066 221033 777777
BBBBFF 8899FF 3332AA 3355EE 0000FF 333288 0000AA 101066 000022 666666
99EEBB 66CD77 226610 44AA33 008833 557755 225500 103222 002210 555555
DDFFBB CCFF88 88AA55 AADD88 88FF00 AABB99 66BB00 559900 336600 444444
BBDDFF 77CDFF 335599 6699FF 1077FF 4477AA 224477 002277 001044 333233
AAFFFF 55FFFF 0088BB 55BBCC 00CDFF 4499AA 006688 004455 002233 222222
CCFFEE AAEEDD 33CDAA 55EEBB 00FFCC 77AAAA 00AA99 008877 004433 000000
AAFFAA 77FF77 66DD44 00FF00 22DD22 55BB55 00BB00 008800 224422";

/// An index's RGB; undefined ones (0xFF: "white in-game") are white.
fn rgb(index: u8) -> [u8; 3] {
    let (row, col) = (usize::from(index >> 4), usize::from(index & 15));
    let col = match col {
        0..=8 => col,
        15 => 9,
        _ => return [0xFF; 3],
    };
    ROWS.split_whitespace().nth(row * 10 + col).and_then(|h| u32::from_str_radix(h, 16).ok()).map_or([0xFF; 3], |v| [(v >> 16) as u8, (v >> 8) as u8, v as u8])
}

#[derive(Debug, PartialEq)]
pub(super) enum AcnlError {
    /// Not 620 or 2160 bytes, or a size that doesn't fit its type.
    Malformed,
    /// Hats (6, 7) and standees (8): ACNH has no matching portal slot yet.
    Unsupported,
}

/// ACNL type -> ACNH type (normal 0x00, ACNH's own ACNL-clothing types 0x12-0x17).
fn acnh_type(t: u8) -> Option<u8> {
    Some(match t {
        9 => 0x00,
        1 => 0x12,
        0 => 0x13,
        2 => 0x14,
        4 => 0x15,
        3 => 0x16,
        5 => 0x17,
        _ => return None,
    })
}

fn utf16(b: &[u8]) -> Vec<u16> {
    b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect()
}

fn put_utf16(out: &mut [u8], at: usize, units: &[u16], chars: usize) {
    for (i, u) in units.iter().take(chars).enumerate() {
        out[at + 2 * i..at + 2 * i + 2].copy_from_slice(&u.to_le_bytes());
    }
}

/// ACNL bytes -> `.nhd` / `.nhpd` bytes, for `design_import::convert`.
pub(super) fn to_nh(acnl: &[u8]) -> Result<Vec<u8>, AcnlError> {
    if acnl.len() != ACNL_SIZE && acnl.len() != ACNL_PRO_SIZE {
        return Err(AcnlError::Malformed);
    }
    let t = acnh_type(acnl[0x69]).ok_or(if acnl[0x69] <= 9 { AcnlError::Unsupported } else { AcnlError::Malformed })?;
    let pro = t != 0;
    if pro != (acnl.len() == ACNL_PRO_SIZE) {
        return Err(AcnlError::Malformed);
    }
    let mut out = vec![0u8; if pro { NHPD_SIZE } else { NHD_SIZE }];
    put_utf16(&mut out, 0x10, &utf16(&acnl[0x00..0x2A]), 20);
    out[0x38..0x3C].copy_from_slice(&u32::from(u16::from_le_bytes([acnl[0x40], acnl[0x41]])).to_le_bytes());
    put_utf16(&mut out, 0x3C, &utf16(&acnl[0x42..0x54]), 10);
    out[0x54..0x58].copy_from_slice(&u32::from(u16::from_le_bytes([acnl[0x2A], acnl[0x2B]])).to_le_bytes());
    put_utf16(&mut out, 0x58, &utf16(&acnl[0x2C..0x3E]), 10);
    out[0x71] = 0xEE; // mClSet, as in the game's own designs
    if pro {
        out[0x77] = t;
    }
    for (i, &index) in acnl[0x58..0x67].iter().enumerate() {
        out[0x78 + 3 * i..0x7B + 3 * i].copy_from_slice(&rgb(index));
    }
    let n = if pro { 0x800 } else { 0x200 };
    out[0xA5..0xA5 + n].copy_from_slice(&acnl[0x6C..0x6C + n]);
    Ok(out)
}

/// A 128x128 preview (each pixel 4x4, colour 15 transparent) of a normal `.nhd`, as the dump's
/// pictures are. shortcut: clothing gets none (its four 32x32 parts need the garment's layout).
pub(super) fn preview_png(nhd: &[u8]) -> Option<Vec<u8>> {
    if nhd.len() != NHD_SIZE {
        return None;
    }
    const SCALE: usize = 4;
    let w = 32 * SCALE;
    let mut rgba = Vec::with_capacity(w * w * 4);
    for y in 0..w {
        for x in 0..w {
            let i = (y / SCALE) * 32 + x / SCALE;
            let b = nhd[0xA5 + i / 2];
            let p = usize::from(if i % 2 == 0 { b & 15 } else { b >> 4 });
            if p == 15 {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                rgba.extend_from_slice(&nhd[0x78 + 3 * p..0x7B + 3 * p]);
                rgba.push(0xFF);
            }
        }
    }
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w as u32, w as u32);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().ok()?.write_image_data(&rgba).ok()?;
    Some(out)
}

/// The pattern's QR code as Animal Crossing: New Leaf shows it (what the NookLink app scans): a
/// normal pattern is one code holding the 620 bytes; a clothing pattern is four codes (2x2,
/// 540 bytes each) joined by QR structured append, its parity the XOR of all 2160 bytes.
/// Black on white, 8-bit grey PNG.
pub(super) fn qr_png(acnl: &[u8]) -> Option<Vec<u8>> {
    use qrcode::{Color, EcLevel, Version, bits::Bits, canvas::Canvas, ec::construct_codewords};
    let chunks: Vec<&[u8]> = match acnl.len() {
        ACNL_SIZE => vec![acnl],
        ACNL_PRO_SIZE => acnl.chunks(ACNL_PRO_SIZE / 4).collect(),
        _ => return None,
    };
    let parity = acnl.iter().fold(0u8, |p, b| p ^ b);
    let ec = EcLevel::M;
    let symbol = |i: usize, chunk: &[u8]| -> Option<(usize, Vec<Color>)> {
        (1..=40).find_map(|v| {
            let version = Version::Normal(v);
            let capacity = Bits::new(version).max_len(ec).ok()?; // in bits
            let mut w = BitWriter::default();
            if chunks.len() > 1 {
                w.push(4, 0b0011);
                w.push(4, i as u32);
                w.push(4, chunks.len() as u32 - 1);
                w.push(8, parity.into());
            }
            w.push(4, 0b0100);
            w.push(if v < 10 { 8 } else { 16 }, chunk.len() as u32);
            chunk.iter().for_each(|&b| w.push(8, b.into()));
            if w.len > capacity {
                return None;
            }
            w.push((capacity - w.len).min(4), 0);
            let mut data = w.bytes;
            data.extend([0xEC, 0x11].iter().cycle().take(capacity / 8 - data.len()));
            let (code, ecc) = construct_codewords(&data, version, ec).ok()?;
            let mut canvas = Canvas::new(version, ec);
            canvas.draw_all_functional_patterns();
            canvas.draw_data(&code, &ecc);
            Some((version.width() as usize, canvas.apply_best_mask().into_colors()))
        })
    };
    let symbols = chunks.iter().enumerate().map(|(i, c)| symbol(i, c)).collect::<Option<Vec<_>>>()?;
    // One code fills a 700px image; four share an 800px one, 400px each, like the dump's.
    let (cell, per_row) = if symbols.len() == 1 { (700, 1) } else { (400, 2) };
    let side = cell * per_row;
    let mut grey = vec![0xFFu8; side * side];
    for (n, (width, colors)) in symbols.iter().enumerate() {
        let scale = cell / (width + 8);
        let pad = (cell - width * scale) / 2;
        let (ox, oy) = ((n % per_row) * cell + pad, (n / per_row) * cell + pad);
        for (i, c) in colors.iter().enumerate() {
            if *c == Color::Dark {
                let (mx, my) = (ox + (i % width) * scale, oy + (i / width) * scale);
                for y in my..my + scale {
                    grey[y * side + mx..y * side + mx + scale].fill(0);
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, side as u32, side as u32);
    enc.set_color(png::ColorType::Grayscale);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().ok()?.write_image_data(&grey).ok()?;
    Some(out)
}

/// MSB-first bits for a QR data stream.
#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    len: usize,
}

impl BitWriter {
    fn push(&mut self, n: usize, value: u32) {
        for i in (0..n).rev() {
            if self.len % 8 == 0 {
                self.bytes.push(0);
            }
            if value >> i & 1 == 1 {
                *self.bytes.last_mut().unwrap() |= 0x80 >> (self.len % 8);
            }
            self.len += 1;
        }
    }
}

#[derive(serde::Deserialize)]
struct Body {
    #[serde(rename = "mData")]
    data: BodyData,
}

#[derive(serde::Deserialize)]
struct BodyData {
    #[serde(rename = "mPalette")]
    palette: BTreeMap<String, i64>,
    #[serde(rename = "mData")]
    blocks: BTreeMap<String, serde_bytes::ByteBuf>,
}

/// The same pattern whatever its name, island or author: SHA-1 of the 15 RGB colours, the pixel
/// blocks in order and the design type (`mMtUse`), read from the portal `body`. `None` if the
/// body doesn't parse.
pub(super) fn fingerprint(body: &[u8], usage: u8) -> Option<String> {
    let b: Body = rmp_serde::from_slice(body).ok()?;
    // Keys are "0".."14": in number order, not text order.
    fn ordered<V>(m: &BTreeMap<String, V>) -> Option<Vec<&V>> {
        let mut kv: Vec<(usize, &V)> = m.iter().map(|(k, v)| Some((k.parse().ok()?, v))).collect::<Option<_>>()?;
        kv.sort_unstable_by_key(|(k, _)| *k);
        Some(kv.into_iter().map(|(_, v)| v).collect())
    }
    let mut h = Sha1::new();
    for &c in ordered(&b.data.palette)? {
        h.update(&(c as u32 >> 8).to_be_bytes()[1..]);
    }
    for block in ordered(&b.data.blocks)? {
        h.update(block);
    }
    h.update([usage]);
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// A made-up normal ACNL: title "Leaf", colour 0 = index 0x14 (red), first pixels 0x21.
#[cfg(test)]
pub(super) fn sample() -> Vec<u8> {
    let mut a = vec![0u8; ACNL_SIZE];
    for (i, u) in "Leaf".encode_utf16().enumerate() {
        a[2 * i..2 * i + 2].copy_from_slice(&u.to_le_bytes());
    }
    a[0x58] = 0x14;
    a[0x69] = 9;
    a[0x6C] = 0x21;
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_matches_the_tool() {
        assert_eq!((rgb(0x00), rgb(0x0F), rgb(0xEF), rgb(0xF8), rgb(0xFF), rgb(0x0A)), ([0xFF, 0xEE, 0xFF], [0xFF; 3], [0; 3], [0x22, 0x44, 0x22], [0xFF; 3], [0xFF; 3]));
        assert_eq!(ROWS.split_whitespace().count(), 159);
    }

    #[test]
    fn converts_normal_and_clothing() {
        let nhd = to_nh(&sample()).unwrap();
        assert_eq!((nhd.len(), &nhd[0x78..0x7B], nhd[0xA5], &nhd[0x10..0x18]), (NHD_SIZE, &[0xFF, 0, 0][..], 0x21, &b"L\0e\0a\0f\0"[..]));
        let mut a = vec![0u8; ACNL_PRO_SIZE];
        a[0x69] = 4;
        a[0x6C + 0x7FF] = 0x43;
        let nhpd = to_nh(&a).unwrap();
        assert_eq!((nhpd.len(), nhpd[0x77], nhpd[0xA5 + 0x7FF]), (NHPD_SIZE, 0x15, 0x43));
        a[0x69] = 8;
        assert_eq!(to_nh(&a), Err(AcnlError::Unsupported), "standee");
        a[0x69] = 9;
        assert_eq!(to_nh(&a), Err(AcnlError::Malformed), "a normal pattern in a clothing-sized file");
        assert_eq!(to_nh(&[0; 10]), Err(AcnlError::Malformed));
        let png = preview_png(&nhd).unwrap();
        assert_eq!(&png[..4], b"\x89PNG");
        assert!(preview_png(&nhpd).is_none());
        let (one, four) = (qr_png(&sample()).unwrap(), qr_png(&a).unwrap());
        let size = |p: &[u8]| (u32::from_be_bytes(p[16..20].try_into().unwrap()), u32::from_be_bytes(p[20..24].try_into().unwrap()));
        assert_eq!((size(&one), size(&four)), ((700, 700), (800, 800)));
        assert!(qr_png(&[0; 10]).is_none());
    }
}
