use crate::bom::BomReader;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

/// Flexible input trait allowing [`inspect_car`] to accept either in-memory bytes
/// (`&[u8]`, `Vec<u8>`) or filesystem paths (`&Path`, `PathBuf`, `&str`, `String`).
pub trait AsCarSource {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>>;
}

impl AsCarSource for [u8] {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        Ok(Cow::Borrowed(self))
    }
}

impl AsCarSource for &[u8] {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        Ok(Cow::Borrowed(self))
    }
}

impl AsCarSource for Vec<u8> {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        Ok(Cow::Borrowed(self.as_slice()))
    }
}

impl AsCarSource for &Vec<u8> {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        Ok(Cow::Borrowed(self.as_slice()))
    }
}

impl<const N: usize> AsCarSource for &[u8; N] {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        Ok(Cow::Borrowed(self.as_slice()))
    }
}

impl AsCarSource for Path {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        let bytes = fs::read(self).with_context(|| format!("reading {}", self.display()))?;
        Ok(Cow::Owned(bytes))
    }
}

impl AsCarSource for &Path {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        (*self).load_car_bytes()
    }
}

impl AsCarSource for PathBuf {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        self.as_path().load_car_bytes()
    }
}

impl AsCarSource for &PathBuf {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        self.as_path().load_car_bytes()
    }
}

impl AsCarSource for str {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        if self.as_bytes().starts_with(b"BOMStore") {
            Ok(Cow::Borrowed(self.as_bytes()))
        } else {
            Path::new(self).load_car_bytes()
        }
    }
}

impl AsCarSource for &str {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        (*self).load_car_bytes()
    }
}

impl AsCarSource for String {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        self.as_str().load_car_bytes()
    }
}

impl AsCarSource for &String {
    fn load_car_bytes(&self) -> Result<Cow<'_, [u8]>> {
        self.as_str().load_car_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AssetKind {
    #[default]
    Asset,
    Image,
    PackedImage,
    IconImage,
    MultiSizedImage,
    Color,
    Data,
    Vector,
    VectorGlyph,
}

impl AssetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Asset => "Asset",
            Self::Image => "Image",
            Self::PackedImage => "PackedImage",
            Self::IconImage => "Icon Image",
            Self::MultiSizedImage => "MultiSized Image",
            Self::Color => "Color",
            Self::Data => "Data",
            Self::Vector => "Vector",
            Self::VectorGlyph => "Vector Glyph",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CarHeaderMetadata {
    pub coreui_version: u32,
    pub storage_version: u32,
    pub storage_timestamp: u32,
    pub declared_rendition_count: u32,
    pub main_version: String,
    pub tool_version: String,
    pub uuid: String,
    pub schema_version: u32,
    pub platform: String,
    pub platform_version: String,
    pub authoring_tool: String,
    pub key_format: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarRenditionEntry {
    pub name: String,
    pub rendition_name: String,
    pub identifier: u16,
    #[serde(default)]
    pub kind: AssetKind,
    pub asset_type: String,
    pub width: u32,
    pub height: u32,
    pub scale: u32,
    pub idiom: String,
    pub appearance: String,
    pub compression: String,
    pub pixel_format: String,
    pub color_space: String,
    pub is_opaque: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_components: Option<[f64; 4]>,
    pub size_on_disk: u64,
    pub payload_bytes: u64,
    pub payload_sha256: String,
    /// Every rendition key attribute except idiom and scale, as `attr=value` pairs. Renditions
    /// that share this key are idiom/scale variants of one slot, which App Thinning reduces to
    /// the single variant a device uses.
    #[serde(default, skip_serializing)]
    pub thinning_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarDuplicateGroup {
    pub payload_sha256: String,
    pub each_size_on_disk: u64,
    pub each_payload_bytes: u64,
    pub count: usize,
    pub wasted_bytes: u64,
    pub facet_names: Vec<String>,
    pub renditions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CarRenditionSizeClasses {
    pub name: String,
    pub rendition_name: String,
    pub idiom: String,
    pub scale: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub horizontal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vertical: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CarInspectionReport {
    pub total_bytes: u64,
    pub header: CarHeaderMetadata,
    pub facet_names: Vec<String>,
    pub appearances: BTreeMap<String, u16>,
    pub renditions: Vec<CarRenditionEntry>,
    /// Per-rendition size-class traits (`width-class` = attr `20`, `height-class` = attr `21`),
    /// aligned 1:1 by index with `renditions`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rendition_size_classes: Vec<CarRenditionSizeClasses>,
    pub uncompressed_bitmap_bytes: u64,
    pub duplicate_groups: Vec<CarDuplicateGroup>,
    pub total_duplicate_wasted_bytes: u64,
}

fn read_le_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_le_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_le_f64(b: &[u8], off: usize) -> Option<f64> {
    Some(f64::from_le_bytes(
        b.get(off..off.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn read_cstr(slice: &[u8]) -> String {
    let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..nul_pos])
        .trim()
        .to_string()
}

fn keyformat_attr_name(attr_id: u32) -> &'static str {
    match attr_id {
        1 => "kCRThemeElementName",
        2 => "kCRThemePartName",
        3 => "kCRThemeSizeName",
        4 => "kCRThemeDirectionName",
        6 => "kCRThemeValueName",
        7 => "kCRThemeAppearanceName",
        8 => "kCRThemeDimension1Name",
        9 => "kCRThemeDimension2Name",
        10 => "kCRThemeStateName",
        11 => "kCRThemeLayerName",
        12 => "kCRThemeScaleName",
        13 => "kCRThemeLocalizationName",
        14 => "kCRThemePresentationStateName",
        15 => "kCRThemeIdiomName",
        16 => "kCRThemeSubtypeName",
        17 => "kCRThemeIdentifierName",
        18 => "kCRThemePreviousValueName",
        19 => "kCRThemePreviousStateName",
        20 => "kCRThemeSizeClassHorizontalName",
        21 => "kCRThemeSizeClassVerticalName",
        22 => "kCRThemeMemoryLevelClassName",
        23 => "kCRThemeGraphicsFeatureSetClassName",
        24 => "kCRThemeDisplayGamutName",
        25 => "kCRThemeDeploymentTargetName",
        26 => "kCRThemeGlyphWeightName",
        27 => "kCRThemeGlyphSizeName",
        _ => "kCRThemeUnknownAttribute",
    }
}

fn idiom_name(idiom_id: u16) -> &'static str {
    match idiom_id {
        0 => "universal",
        1 => "phone",
        2 => "pad",
        3 => "tv",
        4 => "tv",
        5 => "watch",
        6 => "mac",
        7 => "car",
        8 => "vision",
        _ => "universal",
    }
}

fn size_class_name(size_class_id: u16) -> Option<&'static str> {
    match size_class_id {
        1 => Some("compact"),
        2 => Some("regular"),
        _ => None,
    }
}

fn color_space_name(cs_id: u32) -> &'static str {
    match cs_id {
        1 => "srgb",
        2 => "gray-gamma-22",
        3 => "p3",
        4 => "extended-srgb",
        5 => "extended-linear-srgb",
        6 => "extended-gray",
        _ => "generic",
    }
}

const MAX_DWAR_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
/// Bounded total LZFSE `DWAR` decompression budget across an entire `.car` inspection pass (64 MiB),
/// paired with per-BOM-block `(offset, len)` SHA-256 memoization to defeat shared-block amplification DoS.
pub const MAX_TOTAL_INSPECT_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

struct BoundedVecWriter {
    buf: Vec<u8>,
    max_len: usize,
    exceeded_budget: bool,
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_len {
            self.exceeded_budget = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "DWAR LZFSE stream exceeds safety limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum DwarDecodeOutcome {
    Ok(Vec<u8>),
    BudgetExceeded,
    InvalidStream,
}

fn decode_lzfse_bounded(compressed: &[u8], max_bytes: usize) -> DwarDecodeOutcome {
    let mut reader = std::io::Cursor::new(compressed);
    let mut writer = BoundedVecWriter {
        buf: Vec::with_capacity(
            compressed
                .len()
                .saturating_mul(2)
                .min(65_536)
                .min(max_bytes),
        ),
        max_len: max_bytes,
        exceeded_budget: false,
    };
    match lzfse_rust::LzfseRingDecoder::default().decode(&mut reader, &mut writer) {
        Ok(_) => DwarDecodeOutcome::Ok(writer.buf),
        Err(_) if writer.exceeded_budget => DwarDecodeOutcome::BudgetExceeded,
        Err(_) => DwarDecodeOutcome::InvalidStream,
    }
}

/// Decode an `ISTC` rendition's `MLEC` bitmap payload (uncompressed, zlib, or chunked/unchunked
/// LZFSE) into tightly packed rows (`width * bpp * height` bytes, row padding stripped).
///
/// Returns `None` for non-`MLEC` payloads, unsupported proprietary codecs (such as `deepmap2`),
/// corrupt streams, or outputs exceeding `max_bytes`.
pub fn decode_mlec_bitmap_pixels(
    istc: &[u8],
    width: u32,
    height: u32,
    pixel_format: &str,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    if istc.len() < 184 || &istc[0..4] != b"ISTC" || width == 0 || height == 0 {
        return None;
    }
    let bpp: usize = match pixel_format {
        "BGRA" | "ARGB" => 4,
        "GA8" => 2,
        _ => return None,
    };
    let w = width as usize;
    let h = height as usize;
    let tight_row = w.checked_mul(bpp)?;
    let tight_total = tight_row.checked_mul(h)?;
    if tight_total > max_bytes {
        return None;
    }

    let tlv_len = read_le_u32(istc, 168)? as usize;
    let pay_len = read_le_u32(istc, 180)? as usize;
    let tlvs_end = 184usize.checked_add(tlv_len)?.min(istc.len());
    let pay_end = tlvs_end.checked_add(pay_len)?.min(istc.len());
    let tlvs = &istc[184..tlvs_end];
    let payload = &istc[tlvs_end..pay_end];
    if payload.len() < 16 || &payload[0..4] != b"MLEC" {
        return None;
    }

    // Parse optional BytesPerRow TLV (0x03ef) so padded scanlines normalize to tight `w * bpp`.
    let mut bpr_tlv: Option<usize> = None;
    let mut tpos = 0usize;
    while tpos + 8 <= tlvs.len() {
        let tag = read_le_u32(tlvs, tpos)?;
        let len = read_le_u32(tlvs, tpos + 4)? as usize;
        let val_start = tpos + 8;
        let val_end = val_start.checked_add(len)?;
        if val_end > tlvs.len() {
            break;
        }
        if tag == 0x03ef && len >= 4 {
            bpr_tlv = read_le_u32(tlvs, val_start).map(|v| v as usize);
        }
        tpos = val_end;
    }

    let comp_id = read_le_u32(payload, 8)?;
    let body = &payload[16..];

    let raw_padded: Vec<u8> = match comp_id {
        0 => {
            if body.len() > max_bytes {
                return None;
            }
            body.to_vec()
        }
        2 | 3 => {
            use std::io::Read as _;
            let mut dec =
                flate2::read::ZlibDecoder::new(body).take(max_bytes.saturating_add(1) as u64);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            if out.len() > max_bytes {
                return None;
            }
            out
        }
        4 => {
            // CoreUI LZFSE MLEC payload: either chunked `KCBC` strips or a single LZFSE stream.
            if body.len() >= 20 && &body[0..4] == b"KCBC" {
                let chunk_count = read_le_u32(payload, 12)? as usize;
                let mut out = Vec::with_capacity(tight_total.min(65_536).min(max_bytes));
                let mut pos = 0usize;
                for _ in 0..chunk_count {
                    if pos + 20 > body.len() || &body[pos..pos + 4] != b"KCBC" {
                        return None;
                    }
                    let comp_len = read_le_u32(body, pos + 16)? as usize;
                    let chunk_start = pos + 20;
                    let chunk_end = chunk_start.checked_add(comp_len)?;
                    if chunk_end > body.len() {
                        return None;
                    }
                    let remaining = max_bytes.saturating_sub(out.len());
                    match decode_lzfse_bounded(&body[chunk_start..chunk_end], remaining) {
                        DwarDecodeOutcome::Ok(chunk_bytes) => out.extend_from_slice(&chunk_bytes),
                        _ => return None,
                    }
                    pos = chunk_end;
                }
                out
            } else {
                match decode_lzfse_bounded(body, max_bytes) {
                    DwarDecodeOutcome::Ok(bytes) => bytes,
                    _ => return None,
                }
            }
        }
        _ => return None,
    };

    let bpr = bpr_tlv
        .filter(|&v| v >= tight_row && v.saturating_mul(h) <= raw_padded.len())
        .or_else(|| {
            if raw_padded.len().is_multiple_of(h) {
                let inferred = raw_padded.len() / h;
                (inferred >= tight_row).then_some(inferred)
            } else {
                None
            }
        })?;

    if bpr == tight_row && raw_padded.len() == tight_total {
        return Some(raw_padded);
    }
    let mut tight = Vec::with_capacity(tight_total);
    for y in 0..h {
        let row_start = y.checked_mul(bpr)?;
        let row_end = row_start.checked_add(tight_row)?;
        tight.extend_from_slice(raw_padded.get(row_start..row_end)?);
    }
    Some(tight)
}

fn subslice_key_in_car(car_data: &[u8], sub: &[u8]) -> Option<(usize, usize)> {
    let base = car_data.as_ptr() as usize;
    let end = base.checked_add(car_data.len())?;
    let sub_start = sub.as_ptr() as usize;
    let sub_end = sub_start.checked_add(sub.len())?;
    if sub_start >= base && sub_end <= end {
        Some((sub_start - base, sub.len()))
    } else {
        None
    }
}

/// Inspect any Apple `Assets.car` archive (from a path or raw bytes) in pure Rust.
pub fn inspect_car<S: AsCarSource>(source: S) -> Result<CarInspectionReport> {
    let cow = source.load_car_bytes()?;
    inspect_car_bytes(&cow)
}

/// Inspect an Apple `Assets.car` file on disk in pure Rust.
pub fn inspect_car_path(path: impl AsRef<Path>) -> Result<CarInspectionReport> {
    let bytes =
        fs::read(path.as_ref()).with_context(|| format!("reading {}", path.as_ref().display()))?;
    inspect_car_bytes(&bytes)
}

/// Inspect raw `Assets.car` (`BOMStore`) bytes in pure Rust without `assetutil`.
pub fn inspect_car_bytes(data: &[u8]) -> Result<CarInspectionReport> {
    inspect_car_bytes_with_budget(data, MAX_TOTAL_INSPECT_DECOMPRESSED_BYTES)
}

/// Inspect raw `Assets.car` (`BOMStore`) bytes with an explicit total LZFSE `DWAR` decompression budget.
pub fn inspect_car_bytes_with_budget(
    data: &[u8],
    max_total_decompressed_bytes: usize,
) -> Result<CarInspectionReport> {
    let bom = BomReader::parse(data)?;
    let mut header = CarHeaderMetadata::default();

    // 1. CARHEADER (`RATC`)
    if let Some(ch) = bom.var_bytes("CARHEADER")
        && ch.len() >= 20
        && &ch[0..4] == b"RATC"
    {
        header.coreui_version = read_le_u32(ch, 4).unwrap_or(0);
        header.storage_version = read_le_u32(ch, 8).unwrap_or(0);
        header.storage_timestamp = read_le_u32(ch, 12).unwrap_or(0);
        header.declared_rendition_count = read_le_u32(ch, 16).unwrap_or(0);
        if ch.len() >= 148 {
            header.main_version = read_cstr(&ch[20..148]);
        }
        if ch.len() >= 404 {
            header.tool_version = read_cstr(&ch[148..404]);
        }
        if ch.len() >= 420 {
            header.uuid = hex::encode(&ch[404..420]);
        }
        if ch.len() >= 428 {
            header.schema_version = read_le_u32(ch, 424).unwrap_or(0);
        }
    }

    // 2. EXTENDED_METADATA (`META`)
    if let Some(meta) = bom.var_bytes("EXTENDED_METADATA")
        && meta.len() >= 1028
        && &meta[0..4] == b"META"
    {
        header.platform_version = read_cstr(&meta[260..516]);
        header.platform = read_cstr(&meta[516..772]);
        header.authoring_tool = read_cstr(&meta[772..1028]);
    }

    // 3. KEYFORMAT (`tmfk`)
    let mut attr_slots: Vec<u32> = Vec::new();
    if let Some(kf) = bom.var_bytes("KEYFORMAT")
        && kf.len() >= 12
        && &kf[0..4] == b"tmfk"
    {
        let n = (read_le_u32(kf, 8).unwrap_or(0) as usize).min(64);
        for i in 0..n {
            if let Some(attr_id) = read_le_u32(kf, 12 + i * 4) {
                attr_slots.push(attr_id);
                header
                    .key_format
                    .push(keyformat_attr_name(attr_id).to_string());
            }
        }
    }
    let find_slot =
        |target_attr: u32| -> Option<usize> { attr_slots.iter().position(|&a| a == target_attr) };
    let slot_appearance = find_slot(7);
    let slot_scale = find_slot(12);
    let slot_idiom = find_slot(15);
    let slot_ident = find_slot(17);
    let slot_part = find_slot(2);
    let slot_size_class_h = find_slot(20);
    let slot_size_class_v = find_slot(21);

    // 4. APPEARANCEKEYS
    let mut appearances = BTreeMap::new();
    let mut appearance_by_id: HashMap<u16, String> = HashMap::new();
    if let Ok(ap_rows) = bom.read_tree("APPEARANCEKEYS") {
        for (k, v) in ap_rows {
            let name = String::from_utf8_lossy(&k)
                .trim_end_matches('\0')
                .to_string();
            let id = read_le_u16(v, 0).unwrap_or(0);
            appearances.insert(name.clone(), id);
            appearance_by_id.insert(id, name);
        }
    }

    // 5. FACETKEYS
    let mut facet_by_id: HashMap<u16, String> = HashMap::new();
    let mut facet_set = BTreeSet::new();
    if let Ok(fk_rows) = bom.read_tree("FACETKEYS") {
        for (k, v) in fk_rows {
            let name = String::from_utf8_lossy(&k)
                .trim_end_matches('\0')
                .to_string();
            if !name.is_empty() {
                facet_set.insert(name.clone());
            }
            if v.len() >= 6 {
                let tok_count = (read_le_u16(v, 4).unwrap_or(0) as usize).min(64);
                for j in 0..tok_count {
                    let off = 6 + j * 4;
                    let (Some(atype), Some(aval)) = (read_le_u16(v, off), read_le_u16(v, off + 2))
                    else {
                        break;
                    };
                    if atype == 17 {
                        facet_by_id.insert(aval, name.clone());
                    }
                }
            }
        }
    }

    // 6. RENDITIONS
    let mut renditions = Vec::new();
    let mut rendition_size_classes = Vec::new();
    let mut uncompressed_bitmap_bytes = 0u64;
    let mut remaining_decompressed_budget = max_total_decompressed_bytes;
    let mut dwar_sha256_memo: HashMap<(usize, usize), (String, u64)> = HashMap::new();
    if let Ok(r_rows) = bom.read_tree("RENDITIONS") {
        for (k, v) in r_rows {
            if v.len() < 184 || &v[0..4] != b"ISTC" {
                continue;
            }
            let rflags = read_le_u32(v, 8).unwrap_or(0);
            let mut width = read_le_u32(v, 12).unwrap_or(0);
            let mut height = read_le_u32(v, 16).unwrap_or(0);
            let scale_raw = read_le_u32(v, 20).unwrap_or(0);
            let pix_raw = &v[24..28];
            let cspace_raw = read_le_u32(v, 28).unwrap_or(0);
            let layout = read_le_u16(v, 36).unwrap_or(0);
            let rendition_name = read_cstr(&v[40..168]);
            let tlv_len = read_le_u32(v, 168).unwrap_or(0) as usize;
            let pay_len = read_le_u32(v, 180).unwrap_or(0) as usize;

            let tlvs_end = 184usize.saturating_add(tlv_len).min(v.len());
            let tlvs = &v[184..tlvs_end];
            let pay_end = tlvs_end.saturating_add(pay_len).min(v.len());
            let payload = &v[tlvs_end..pay_end];

            // Extract TLV metadata (UTI 0x03ed, fallback Slices/Metrics dimensions for JPEG/PDF).
            let mut uti: Option<String> = None;
            let mut tp = 0usize;
            while tp + 8 <= tlvs.len() {
                let tag = read_le_u32(tlvs, tp).unwrap_or(0);
                let len = read_le_u32(tlvs, tp + 4).unwrap_or(0) as usize;
                tp += 8;
                let Some(tval) = tlvs.get(tp..tp + len) else {
                    break;
                };
                tp += len;
                match tag {
                    0x03e9 if (width == 0 || height == 0) && tval.len() >= 20 => {
                        let sw = read_le_u32(tval, 12).unwrap_or(0);
                        let sh = read_le_u32(tval, 16).unwrap_or(0);
                        if sw > 0 && sh > 0 {
                            width = sw;
                            height = sh;
                        }
                    }
                    0x03eb if (width == 0 || height == 0) && tval.len() >= 28 => {
                        let mw = read_le_u32(tval, 20).unwrap_or(0);
                        let mh = read_le_u32(tval, 24).unwrap_or(0);
                        if mw > 0 && mh > 0 {
                            width = mw;
                            height = mh;
                        }
                    }
                    0x03ed if tval.len() > 8 => {
                        let s = read_cstr(&tval[8..]);
                        if !s.is_empty() {
                            uti = Some(s);
                        }
                    }
                    0x03fa if (width == 0 || height == 0) && tval.len() >= 36 => {
                        let right = f32::from_le_bytes(tval[28..32].try_into().unwrap_or([0; 4]));
                        let capline = f32::from_le_bytes(tval[12..16].try_into().unwrap_or([0; 4]));
                        if right.is_finite() && right > 0.0 && capline.is_finite() && capline > 0.0
                        {
                            width = right.round().max(1.0) as u32;
                            height = capline.round().max(1.0) as u32;
                        }
                    }
                    _ => {}
                }
            }

            let key_u16 = |slot_opt: Option<usize>| -> Option<u16> {
                let s = slot_opt?;
                read_le_u16(&k, s * 2)
            };

            let thinning_key = attr_slots
                .iter()
                .enumerate()
                .filter(|&(slot, _)| Some(slot) != slot_idiom && Some(slot) != slot_scale)
                .map(|(slot, attr)| format!("{attr}={}", key_u16(Some(slot)).unwrap_or(0)))
                .collect::<Vec<_>>()
                .join(";");
            let identifier = key_u16(slot_ident).unwrap_or(0);
            let part_id = key_u16(slot_part).unwrap_or(0);
            let idiom_id = key_u16(slot_idiom).unwrap_or(0);
            let ap_id = key_u16(slot_appearance).unwrap_or(0);
            let key_scale = key_u16(slot_scale).unwrap_or(0) as u32;
            let horiz_size_class = key_u16(slot_size_class_h)
                .and_then(size_class_name)
                .map(str::to_string);
            let vert_size_class = key_u16(slot_size_class_v)
                .and_then(size_class_name)
                .map(str::to_string);

            let scale = if scale_raw >= 100 {
                scale_raw / 100
            } else if scale_raw > 0 {
                scale_raw
            } else if key_scale > 0 {
                key_scale
            } else {
                1
            };

            let appearance = appearance_by_id.get(&ap_id).cloned().unwrap_or_else(|| {
                if header.platform == "macosx" {
                    match ap_id {
                        0 => "NSAppearanceNameSystem".to_string(),
                        1 => "NSAppearanceNameDarkAqua".to_string(),
                        3 => "NSAppearanceNameAccessibilitySystem".to_string(),
                        6 => "NSAppearanceNameAccessibilityDarkAqua".to_string(),
                        8 => "NSAppearanceNameAqua".to_string(),
                        9 => "NSAppearanceNameAccessibilityAqua".to_string(),
                        _ => format!("Appearance({ap_id})"),
                    }
                } else {
                    match ap_id {
                        0 => "UIAppearanceAny".to_string(),
                        1 => "UIAppearanceDark".to_string(),
                        2 => "UIAppearanceHighContrastAny".to_string(),
                        3 => "UIAppearanceHighContrastDark".to_string(),
                        4 => "UIAppearanceLight".to_string(),
                        10 => "ISAppearanceTintable".to_string(),
                        _ => format!("Appearance({ap_id})"),
                    }
                }
            });

            let name = facet_by_id
                .get(&identifier)
                .cloned()
                .or_else(|| {
                    if !rendition_name.is_empty() {
                        Some(rendition_name.clone())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| format!("Asset#{identifier}"));

            let pix_ascii: String = pix_raw
                .iter()
                .rev()
                .copied()
                .filter(|b| b.is_ascii_graphic())
                .map(char::from)
                .collect();

            let kind = if rendition_name.starts_with("ZZZZPackedAsset") {
                AssetKind::PackedImage
            } else if part_id == 220 || layout == 14 {
                AssetKind::IconImage
            } else if part_id == 218 || layout == 1010 || payload.starts_with(b"SISM") {
                AssetKind::MultiSizedImage
            } else if part_id == 217 || layout == 1009 || payload.starts_with(b"RLOC") {
                AssetKind::Color
            } else if layout == 1000 || pix_ascii == "DATA" {
                AssetKind::Data
            } else if layout == 1017 || part_id == 59 {
                AssetKind::VectorGlyph
            } else if layout == 9 || pix_ascii == "PDF" {
                AssetKind::Vector
            } else if pix_raw == b" GVS" || pix_ascii == "SVG" {
                AssetKind::VectorGlyph
            } else if (10..=15).contains(&layout)
                || (20..=34).contains(&layout)
                || layout == 1003
                || !pix_ascii.is_empty()
            {
                AssetKind::Image
            } else {
                AssetKind::Asset
            };
            let asset_type = kind.as_str().to_string();

            let pixel_format = if pix_raw == b"BGRA" {
                "BGRA".to_string()
            } else if !pix_ascii.is_empty() {
                pix_ascii
            } else if kind == AssetKind::Color {
                "COLOR".to_string()
            } else {
                "META".to_string()
            };

            // Parse payload compression, color components, opaqueness, and true payload bytes for hashing.
            let mut is_opaque = (rflags & 0x02) != 0;
            let mut color_components: Option<[f64; 4]> = None;
            let mut effective_cs = cspace_raw;
            let mut hash_slice: &[u8] = payload;
            let mut memoized_sha256_and_len: Option<(String, u64)> = None;

            let compression = if payload.len() >= 16 && &payload[0..4] == b"MLEC" {
                let mlec_ver = read_le_u32(payload, 4).unwrap_or(0);
                let comp_id = read_le_u32(payload, 8).unwrap_or(0);
                if (mlec_ver & 0x02) != 0 {
                    is_opaque = true;
                }
                hash_slice = &payload[16..];
                match comp_id {
                    0 => {
                        if matches!(pixel_format.as_str(), "BGRA" | "ARGB") {
                            uncompressed_bitmap_bytes += v.len() as u64;
                        }
                        "uncompressed"
                    }
                    1 => "rle",
                    2 | 3 => "zlib",
                    4 => "lzfse",
                    5 => "jpeg-lzfse",
                    6 => "blurred",
                    7 => "astc",
                    8 => "palette-img",
                    9 => "hevc",
                    10 => "deepmap-lzfse",
                    11 => "deepmap2",
                    12 => "DXTC",
                    _ => "compressed",
                }
            } else if payload.len() >= 12 && &payload[0..4] == b"DWAR" {
                let dwar_flags = read_le_u32(payload, 4).unwrap_or(0);
                let raw_len = read_le_u32(payload, 8).unwrap_or(0) as usize;
                let dwar_end = 12usize.saturating_add(raw_len).min(payload.len());
                let dwar_body = payload.get(12..dwar_end).unwrap_or(&payload[12..]);
                let dwar_key = subslice_key_in_car(data, dwar_body);
                if (dwar_flags & 1) != 0 || dwar_body.starts_with(b"bvx") {
                    if let Some(cached) = dwar_key.and_then(|k| dwar_sha256_memo.get(&k)).cloned() {
                        memoized_sha256_and_len = Some(cached);
                    } else {
                        let step_cap =
                            remaining_decompressed_budget.min(MAX_DWAR_DECOMPRESSED_BYTES);
                        match decode_lzfse_bounded(dwar_body, step_cap) {
                            DwarDecodeOutcome::Ok(uncomp) => {
                                remaining_decompressed_budget =
                                    remaining_decompressed_budget.saturating_sub(uncomp.len());
                                let pb_len = uncomp.len() as u64;
                                let src = if uncomp.is_empty() {
                                    v
                                } else {
                                    uncomp.as_slice()
                                };
                                let pair = (hex::encode(Sha256::digest(src)), pb_len);
                                if let Some(k) = dwar_key {
                                    dwar_sha256_memo.insert(k, pair.clone());
                                }
                                memoized_sha256_and_len = Some(pair);
                            }
                            DwarDecodeOutcome::BudgetExceeded => {
                                anyhow::bail!(
                                    "Assets.car DWAR LZFSE decompression exceeded safety budget ({max_total_decompressed_bytes} bytes)"
                                );
                            }
                            DwarDecodeOutcome::InvalidStream => {
                                let pb_len = dwar_body.len() as u64;
                                let src = if dwar_body.is_empty() { v } else { dwar_body };
                                let pair = (hex::encode(Sha256::digest(src)), pb_len);
                                if let Some(k) = dwar_key {
                                    dwar_sha256_memo.insert(k, pair.clone());
                                }
                                memoized_sha256_and_len = Some(pair);
                            }
                        }
                    }
                    "lzfse"
                } else {
                    if let Some(cached) = dwar_key.and_then(|k| dwar_sha256_memo.get(&k)).cloned() {
                        memoized_sha256_and_len = Some(cached);
                    } else {
                        let pb_len = dwar_body.len() as u64;
                        let src = if dwar_body.is_empty() { v } else { dwar_body };
                        let pair = (hex::encode(Sha256::digest(src)), pb_len);
                        if let Some(k) = dwar_key {
                            dwar_sha256_memo.insert(k, pair.clone());
                        }
                        memoized_sha256_and_len = Some(pair);
                    }
                    if pixel_format == "JPEG" {
                        is_opaque = true;
                        "jpeg"
                    } else {
                        "uncompressed"
                    }
                }
            } else if payload.len() >= 32 && &payload[0..4] == b"RLOC" {
                effective_cs = read_le_u32(payload, 8).unwrap_or(cspace_raw) & 0xff;
                let ncomp = read_le_u32(payload, 12).unwrap_or(0);
                if ncomp == 4 && payload.len() >= 48 {
                    if let (Some(r), Some(g), Some(b), Some(a)) = (
                        read_le_f64(payload, 16),
                        read_le_f64(payload, 24),
                        read_le_f64(payload, 32),
                        read_le_f64(payload, 40),
                    ) {
                        color_components = Some([r, g, b, a]);
                        is_opaque = (a - 1.0).abs() < f64::EPSILON;
                    }
                } else if ncomp == 2 && payload.len() >= 32
                    && let (Some(w), Some(a)) = (read_le_f64(payload, 16), read_le_f64(payload, 24))
                    {
                        color_components = Some([w, w, w, a]);
                        is_opaque = (a - 1.0).abs() < f64::EPSILON;
                    }
                "color"
            } else if payload.starts_with(b"SISM") {
                "multisize"
            } else if payload.is_empty() {
                "atlas-packed"
            } else {
                "raw"
            }
            .to_string();

            let (payload_sha256, effective_payload_bytes) = match memoized_sha256_and_len {
                Some(pair) => pair,
                None => {
                    let sha_source = if !hash_slice.is_empty() {
                        hash_slice
                    } else {
                        v
                    };
                    (
                        hex::encode(Sha256::digest(sha_source)),
                        hash_slice.len() as u64,
                    )
                }
            };

            let idiom_str = idiom_name(idiom_id).to_string();
            rendition_size_classes.push(CarRenditionSizeClasses {
                name: name.clone(),
                rendition_name: rendition_name.clone(),
                idiom: idiom_str.clone(),
                scale,
                horizontal: horiz_size_class,
                vertical: vert_size_class,
            });
            renditions.push(CarRenditionEntry {
                name,
                rendition_name,
                identifier,
                kind,
                asset_type,
                width,
                height,
                scale,
                idiom: idiom_str,
                appearance,
                compression,
                pixel_format,
                color_space: color_space_name(effective_cs).to_string(),
                is_opaque,
                uti,
                color_components,
                size_on_disk: v.len() as u64,
                payload_bytes: effective_payload_bytes,
                payload_sha256,
                thinning_key,
            });
        }
    }

    // 7. Compute duplicate SHA-256 groups across distinct `(facet_name, scale)` slots!
    let mut by_hash: BTreeMap<String, Vec<&CarRenditionEntry>> = BTreeMap::new();
    for r in &renditions {
        if r.payload_bytes == 0 || r.asset_type == "MultiSized Image" {
            continue;
        }
        by_hash.entry(r.payload_sha256.clone()).or_default().push(r);
    }

    let mut duplicate_groups = Vec::new();
    for (sha, group) in by_hash {
        if group.len() < 2 {
            continue;
        }
        let distinct_name_scales: BTreeSet<(&str, u32)> =
            group.iter().map(|r| (r.name.as_str(), r.scale)).collect();
        if distinct_name_scales.len() < 2 {
            continue;
        }
        let each_disk = group[0].size_on_disk;
        let each_payload = group[0].payload_bytes;
        let total_disk: u64 = group.iter().map(|r| r.size_on_disk).sum();
        let wasted_bytes = total_disk.saturating_sub(each_disk);
        let facet_names: Vec<String> = group
            .iter()
            .map(|r| r.name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let rendition_labels: Vec<String> = group
            .iter()
            .map(|r| format!("{} (@{}x, {}, {})", r.name, r.scale, r.idiom, r.appearance))
            .collect();

        duplicate_groups.push(CarDuplicateGroup {
            payload_sha256: sha,
            each_size_on_disk: each_disk,
            each_payload_bytes: each_payload,
            count: group.len(),
            wasted_bytes,
            facet_names,
            renditions: rendition_labels,
        });
    }
    duplicate_groups.sort_by(|a, b| {
        b.wasted_bytes
            .cmp(&a.wasted_bytes)
            .then(a.payload_sha256.cmp(&b.payload_sha256))
    });
    let total_duplicate_wasted_bytes = duplicate_groups.iter().map(|d| d.wasted_bytes).sum();

    Ok(CarInspectionReport {
        total_bytes: data.len() as u64,
        header,
        facet_names: facet_set.into_iter().collect(),
        appearances,
        renditions,
        rendition_size_classes,
        uncompressed_bitmap_bytes,
        duplicate_groups,
        total_duplicate_wasted_bytes,
    })
}

#[cfg(test)]
mod mlec_decode_tests {
    use super::decode_mlec_bitmap_pixels;

    fn build_csi_with_mlec(tlvs: &[u8], comp_id: u32, chunk_count: u32, body: &[u8]) -> Vec<u8> {
        let mut csi = vec![0u8; 184];
        csi[0..4].copy_from_slice(b"ISTC");
        csi[168..172].copy_from_slice(&(tlvs.len() as u32).to_le_bytes());
        csi[180..184].copy_from_slice(&((16 + body.len()) as u32).to_le_bytes());
        csi.extend_from_slice(tlvs);
        csi.extend_from_slice(b"MLEC");
        csi.extend_from_slice(&0u32.to_le_bytes());
        csi.extend_from_slice(&comp_id.to_le_bytes());
        csi.extend_from_slice(&chunk_count.to_le_bytes());
        csi.extend_from_slice(body);
        csi
    }

    fn bpr_tlv(bpr: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x03efu32.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&bpr.to_le_bytes());
        out
    }

    #[test]
    fn decodes_raw_zlib_lzfse_kcbc_padded_and_ga8_and_rejects_bombs_overflow_and_truncation() {
        // 1. Raw BGRA (2x2 = 16 bytes)
        let tight_bgra: Vec<u8> = (0u8..16).collect();
        let raw_csi = build_csi_with_mlec(&[], 0, 0, &tight_bgra);
        assert_eq!(
            decode_mlec_bitmap_pixels(&raw_csi, 2, 2, "BGRA", 1024),
            Some(tight_bgra.clone())
        );

        // 2. Zlib (comp_id 2 and 3)
        let mut zenc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut zenc, &tight_bgra).unwrap();
        let zbytes = zenc.finish().unwrap();
        for comp_id in [2u32, 3u32] {
            let z_csi = build_csi_with_mlec(&[], comp_id, 0, &zbytes);
            assert_eq!(
                decode_mlec_bitmap_pixels(&z_csi, 2, 2, "BGRA", 1024),
                Some(tight_bgra.clone())
            );
        }

        // 3. Unchunked LZFSE (comp_id 4)
        let mut lzfse_buf = Vec::new();
        lzfse_rust::LzfseEncoder::default()
            .encode_bytes(&tight_bgra, &mut lzfse_buf)
            .unwrap();
        let lzfse_csi = build_csi_with_mlec(&[], 4, 0, &lzfse_buf);
        assert_eq!(
            decode_mlec_bitmap_pixels(&lzfse_csi, 2, 2, "BGRA", 1024),
            Some(tight_bgra.clone())
        );

        // 4. Chunked KCBC LZFSE (2 strips of 1 row each)
        let mut kcbc_body = Vec::new();
        for row in [&tight_bgra[0..8], &tight_bgra[8..16]] {
            let mut c = Vec::new();
            lzfse_rust::LzfseEncoder::default()
                .encode_bytes(row, &mut c)
                .unwrap();
            kcbc_body.extend_from_slice(b"KCBC");
            kcbc_body.extend_from_slice(&[0u8; 12]);
            kcbc_body.extend_from_slice(&(c.len() as u32).to_le_bytes());
            kcbc_body.extend_from_slice(&c);
        }
        let kcbc_csi = build_csi_with_mlec(&[], 4, 2, &kcbc_body);
        assert_eq!(
            decode_mlec_bitmap_pixels(&kcbc_csi, 2, 2, "BGRA", 1024),
            Some(tight_bgra.clone())
        );

        // 5. 0x03ef BytesPerRow TLV padded scanlines normalized to tight rows (row=8, bpr=16)
        let mut padded = Vec::new();
        padded.extend_from_slice(&tight_bgra[0..8]);
        padded.extend_from_slice(&[0xAA; 8]);
        padded.extend_from_slice(&tight_bgra[8..16]);
        padded.extend_from_slice(&[0xBB; 8]);
        let padded_csi = build_csi_with_mlec(&bpr_tlv(16), 0, 0, &padded);
        assert_eq!(
            decode_mlec_bitmap_pixels(&padded_csi, 2, 2, "BGRA", 1024),
            Some(tight_bgra.clone())
        );

        // 6. GA8 (2 bytes/pixel, 3x2 = 12 bytes)
        let ga8: Vec<u8> = (10u8..22).collect();
        let ga8_csi = build_csi_with_mlec(&[], 0, 0, &ga8);
        assert_eq!(
            decode_mlec_bitmap_pixels(&ga8_csi, 3, 2, "GA8", 1024),
            Some(ga8)
        );

        // 7. Decompression bomb rejection: declared dims fit max_bytes (16 <= 256), but compressed
        //    stream inflates to 4096 bytes (> 256) and must be rejected mid-decompression.
        let bomb_raw = vec![0x42u8; 4096];
        let mut zb = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut zb, &bomb_raw).unwrap();
        let zb_bytes = zb.finish().unwrap();
        let zb_csi = build_csi_with_mlec(&[], 2, 0, &zb_bytes);
        assert_eq!(decode_mlec_bitmap_pixels(&zb_csi, 2, 2, "BGRA", 256), None);

        let mut lb = Vec::new();
        lzfse_rust::LzfseEncoder::default()
            .encode_bytes(&bomb_raw, &mut lb)
            .unwrap();
        let lb_csi = build_csi_with_mlec(&[], 4, 0, &lb);
        assert_eq!(decode_mlec_bitmap_pixels(&lb_csi, 2, 2, "BGRA", 256), None);

        // 8. width * height * bpp overflow / zero dimensions
        assert_eq!(
            decode_mlec_bitmap_pixels(&raw_csi, u32::MAX, u32::MAX, "BGRA", 1024),
            None
        );
        assert_eq!(
            decode_mlec_bitmap_pixels(&raw_csi, 0, 2, "BGRA", 1024),
            None
        );

        // 9. Truncated CSI / MLEC / KCBC headers
        assert_eq!(decode_mlec_bitmap_pixels(b"ISTC", 2, 2, "BGRA", 1024), None);
        assert_eq!(
            decode_mlec_bitmap_pixels(&raw_csi[..190], 2, 2, "BGRA", 1024),
            None
        );
        assert_eq!(
            decode_mlec_bitmap_pixels(&kcbc_csi[..kcbc_csi.len() - 4], 2, 2, "BGRA", 1024),
            None
        );
    }
}
