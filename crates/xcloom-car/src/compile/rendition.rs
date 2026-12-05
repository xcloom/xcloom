use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// `KEYFORMAT` attribute IDs matching Apple's `CoreUI` (`CUIStructuredThemeStore`):
/// `[Appearance(7), Localization(13), Scale(12), Idiom(15), Subtype(16), Dimension2/IconIndex(9), Identifier(17), Element(1), Part(2)]`.
///
/// The compiler emits these attributes in `actool`'s order, but like `actool` only includes the
/// optional ones (`GlyphWeight`, `GlyphSize`, `Dimension2`, `DeploymentTarget`, `DisplayGamut`,
/// `SizeClassHorizontal`, `SizeClassVertical`) when a rendition uses them; see [`KEYFORMAT_ORDER`].
pub const KEYFORMAT_ATTRS: [u32; 9] = [7, 13, 12, 15, 16, 9, 17, 1, 2];

/// Every key attribute this compiler can emit on iOS/watchOS/tvOS/visionOS, in the order `actool` writes them.
pub const KEYFORMAT_ORDER: [u32; 15] = [7, 13, 12, 15, 16, 26, 27, 9, 25, 24, 20, 21, 17, 1, 2];

/// Attributes `actool` always lists in `KEYFORMAT` on iOS/watchOS/tvOS/visionOS, used or not.
const KEYFORMAT_ALWAYS: [u32; 8] = [7, 13, 12, 15, 16, 17, 1, 2];

/// Base `KEYFORMAT` attribute IDs `actool --platform macosx` always emits:
/// `[Appearance(7), Localization(13), Element(1), Part(2), Size(3), Identifier(17), Layer(11), Scale(12)]`.
/// macOS catalogs have no `Idiom(15)` or `Subtype(16)` dimensions.
pub const KEYFORMAT_MACOS_ATTRS: [u32; 8] = [7, 13, 1, 2, 3, 17, 11, 12];

/// Every key attribute this compiler can emit on macOS, in the order `actool --platform macosx` writes them.
pub const KEYFORMAT_MACOS_ORDER: [u32; 13] = [7, 13, 1, 2, 3, 17, 9, 11, 12, 24, 25, 26, 27];

/// `KEYFORMAT` attribute IDs when `width-class` / `height-class` (`kCRThemeSizeClassHorizontal` = `20`,
/// `kCRThemeSizeClassVertical` = `21`) renditions are present (e.g. `iPhone Duo` `.compact` cover vs `.regular` inner display).
pub const KEYFORMAT_SIZE_CLASS_ATTRS: [u32; 11] = [7, 13, 12, 15, 16, 9, 20, 21, 17, 1, 2];

/// Extended `KEYFORMAT` attribute IDs emitted when Vector Glyph (`.symbolset` / SVG) renditions are present:
/// `[Appearance(7), Localization(13), Scale(12), Idiom(15), Subtype(16), GlyphWeight(26), GlyphSize(27), Dimension2(9), Identifier(17), Element(1), Part(2)]`.
pub const KEYFORMAT_VECTOR_GLYPH_ATTRS: [u32; 11] = [7, 13, 12, 15, 16, 26, 27, 9, 17, 1, 2];

/// Extended `KEYFORMAT` attribute IDs emitted when both Vector Glyphs (`26`, `27`) and Size Classes (`20`, `21`) are present.
pub const KEYFORMAT_VECTOR_GLYPH_SIZE_CLASS_ATTRS: [u32; 13] =
    [7, 13, 12, 15, 16, 26, 27, 9, 20, 21, 17, 1, 2];

pub(super) const ELEMENT_DEFAULT: u16 = 85; // 0x0055
pub(super) const PART_REGULAR: u16 = 181; // 0x00b5 (Image / Data / Symbol Facet)
pub(super) const PART_VECTOR_PDF: u16 = 42; // 0x002a (preserved vector representation of a PDF / SVG image)
pub(super) const PART_VECTOR_GLYPH: u16 = 59; // 0x003b (Vector Glyph / Custom SF Symbol)
pub(super) const PART_COLOR: u16 = 217; // 0x00d9 (Named Color)
pub(super) const PART_MULTISIZE_DESCRIPTOR: u16 = 218; // 0x00da (AppIcon MultiSized Image SISM)
pub(super) const PART_ICON_IMAGE: u16 = 220; // 0x00dc (AppIcon Icon Image)

/// `kCRThemeDeploymentTargetName` value `actool` stamps on SF Symbol glyphs (assetutil: "2019").
pub(super) const DEPLOYMENT_TARGET_GLYPHS: u16 = 5;

/// CoreUI appearance identifiers and the names `actool` writes into `APPEARANCEKEYS` on iOS/watchOS/tvOS/visionOS.
pub(super) const APPEARANCE_NAMES: [(u16, &str); 7] = [
    (0, "UIAppearanceAny"),
    (1, "UIAppearanceDark"),
    (2, "UIAppearanceHighContrastAny"),
    (3, "UIAppearanceHighContrastDark"),
    (4, "UIAppearanceLight"),
    (5, "UIAppearanceHighContrastLight"),
    (10, "ISAppearanceTintable"),
];

/// CoreUI appearance identifiers and the names `actool --platform macosx` writes into `APPEARANCEKEYS`.
pub(super) const MACOS_APPEARANCE_NAMES: [(u16, &str); 6] = [
    (0, "NSAppearanceNameSystem"),
    (1, "NSAppearanceNameDarkAqua"),
    (3, "NSAppearanceNameAccessibilitySystem"),
    (6, "NSAppearanceNameAccessibilityDarkAqua"),
    (8, "NSAppearanceNameAqua"),
    (9, "NSAppearanceNameAccessibilityAqua"),
];

/// `csiheader.renditionFlags` bits observed in `actool` output.
pub(super) const RFLAG_VECTOR_BASED: u32 = 0x04;
pub(super) const RFLAG_PRESERVED_VECTOR: u32 = 0x100;

/// One rendition key (every attribute CoreUI keys on that this compiler emits).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct RenditionKey {
    pub(super) appearance: u16,
    pub(super) localization: u16,
    pub(super) scale: u16,
    pub(super) idiom: u16,
    pub(super) subtype: u16,
    pub(super) glyph_weight: u16,
    pub(super) glyph_size: u16,
    /// `kCRThemeDimension2Name`: app icon index / glyph cache index.
    pub(super) dim2: u16,
    pub(super) deployment_target: u16,
    pub(super) display_gamut: u16,
    /// `kCRThemeSizeClassHorizontal` (`20`): `0` = any, `1` = compact, `2` = regular.
    pub(super) size_class_h: u16,
    /// `kCRThemeSizeClassVertical` (`21`): `0` = any, `1` = compact, `2` = regular.
    pub(super) size_class_v: u16,
    pub(super) identifier: u16,
    pub(super) element: u16,
    pub(super) part: u16,
}

impl RenditionKey {
    pub(super) fn new(identifier: u16, part: u16, scale: u16) -> Self {
        Self {
            identifier,
            part,
            scale,
            element: ELEMENT_DEFAULT,
            ..Default::default()
        }
    }

    fn attr(&self, attr: u32) -> u16 {
        match attr {
            7 => self.appearance,
            13 => self.localization,
            12 => self.scale,
            15 => self.idiom,
            16 => self.subtype,
            26 => self.glyph_weight,
            27 => self.glyph_size,
            9 => self.dim2,
            25 => self.deployment_target,
            24 => self.display_gamut,
            20 => self.size_class_h,
            21 => self.size_class_v,
            17 => self.identifier,
            1 => self.element,
            2 => self.part,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct BuiltRendition {
    pub(super) key: RenditionKey,
    pub(super) istc_bytes: Vec<u8>,
    /// True for bitmaps pre-rendered from a single-scale PDF/SVG vector; explicit-scale bitmaps
    /// always take priority over vector pre-renders for the same rendition key (matching `actool`).
    pub(super) is_vector_prerender: bool,
}

impl BuiltRendition {
    pub(super) fn new(key: RenditionKey, istc_bytes: Vec<u8>) -> Self {
        Self {
            key,
            istc_bytes,
            is_vector_prerender: false,
        }
    }

    pub(super) fn vector_prerender(key: RenditionKey, istc_bytes: Vec<u8>) -> Self {
        Self {
            key,
            istc_bytes,
            is_vector_prerender: true,
        }
    }

    pub(super) fn encoded_slots(&self, attrs: &[u32]) -> Vec<u16> {
        attrs.iter().map(|&a| self.key.attr(a)).collect()
    }

    pub(super) fn encoded_key_bytes(&self, attrs: &[u32]) -> Vec<u8> {
        let mut b = Vec::with_capacity(attrs.len() * 2);
        for slot in self.encoded_slots(attrs) {
            b.extend_from_slice(&slot.to_le_bytes());
        }
        b
    }
}

/// `KEYFORMAT` for a set of renditions: `actool`'s attribute order for the target platform,
/// optional attributes only when some rendition uses them.
pub(super) fn active_key_attrs(
    renditions: &[BuiltRendition],
    canonical_platform: &str,
) -> Vec<u32> {
    if canonical_platform == "macosx" {
        KEYFORMAT_MACOS_ORDER
            .iter()
            .copied()
            .filter(|a| {
                KEYFORMAT_MACOS_ATTRS.contains(a) || renditions.iter().any(|r| r.key.attr(*a) != 0)
            })
            .collect()
    } else {
        KEYFORMAT_ORDER
            .iter()
            .copied()
            .filter(|a| {
                KEYFORMAT_ALWAYS.contains(a) || renditions.iter().any(|r| r.key.attr(*a) != 0)
            })
            .collect()
    }
}

/// Logical facet registered in `FACETKEYS`.
#[derive(Debug, Clone, Copy)]
pub(super) struct Facet {
    pub(super) part: u16,
    pub(super) identifier: u16,
    /// Extra `kCRThemeDeploymentTargetName` token (`actool` adds it to SF Symbol facets).
    pub(super) deployment_target: Option<u16>,
}

/// Deterministic CoreUI identifier for a localization name.
pub(super) fn localization_identifier(locale: &str, table: &mut BTreeMap<String, u16>) -> u16 {
    if let Some(&id) = table.get(locale) {
        return id;
    }
    let used: HashSet<u16> = table.values().copied().collect();
    let digest = Sha256::digest(format!("locale:{locale}").as_bytes());
    let mut id = (u16::from_le_bytes([digest[0], digest[1]]) % 65_534).saturating_add(1);
    while used.contains(&id) {
        id = if id >= 65_534 { 1 } else { id + 1 };
    }
    table.insert(locale.to_string(), id);
    id
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct AppearanceSpec {
    #[serde(default)]
    appearance: String,
    #[serde(default)]
    value: String,
}

/// CoreUI appearance id for an entry's `appearances` matching `actool` per platform:
/// - iOS/other: any = 0 (`UIAppearanceAny`), dark = 1 (`UIAppearanceDark`), high contrast = 2,
///   dark + high contrast = 3, light = 4 (`UIAppearanceLight`), tinted = 10 (`ISAppearanceTintable`).
/// - macOS: any = 0 (`NSAppearanceNameSystem`), dark = 1 (`NSAppearanceNameDarkAqua`),
///   high contrast = 3 (`NSAppearanceNameAccessibilitySystem`),
///   dark + high contrast = 6 (`NSAppearanceNameAccessibilityDarkAqua`),
///   light = 8 (`NSAppearanceNameAqua`), light + high contrast = 9 (`NSAppearanceNameAccessibilityAqua`).
pub(super) fn parse_appearance_id(
    appearances: &[AppearanceSpec],
    canonical_platform: &str,
) -> Option<u16> {
    let mut luminosity: Option<&str> = None;
    let mut high_contrast = false;
    for ap in appearances {
        match (ap.appearance.as_str(), ap.value.as_str()) {
            ("luminosity", v @ ("dark" | "light" | "tinted" | "any")) => {
                if luminosity.is_some() {
                    return None;
                }
                luminosity = Some(v);
            }
            ("contrast", "high") => high_contrast = true,
            ("contrast", "normal" | "any") => {}
            _ => return None,
        }
    }
    if canonical_platform == "macosx" {
        Some(match (luminosity.unwrap_or("any"), high_contrast) {
            ("any", false) => 0,
            ("dark", false) => 1,
            ("any", true) => 3,
            ("dark", true) => 6,
            ("light", false) => 8,
            ("light", true) => 9,
            _ => return None,
        })
    } else {
        Some(match (luminosity.unwrap_or("any"), high_contrast) {
            ("any", false) => 0,
            ("dark", false) => 1,
            ("any", true) => 2,
            ("dark", true) => 3,
            ("light", false) => 4,
            ("light", true) => 5,
            ("tinted", false) => 10,
            _ => return None,
        })
    }
}

/// Whether an optional `"platform"` tag on an asset catalog entry (`"ios"`, `"macos"`, `"osx"`,
/// `"watchos"`, `"tvos"`, `"xros"`, `"visionos"`, `"universal"`) applies to `canonical_platform`.
pub(super) fn entry_platform_matches(platform: Option<&str>, canonical_platform: &str) -> bool {
    let Some(plat) = platform.map(|p| p.trim().to_ascii_lowercase()) else {
        return true;
    };
    if plat.is_empty() || plat == "universal" {
        return true;
    }
    match canonical_platform {
        "macosx" => plat == "macos" || plat == "osx" || plat == "macosx",
        "watchos" => plat == "watchos",
        "tvos" => plat == "tvos",
        "xros" => plat == "xros" || plat == "visionos",
        _ => plat == "ios" || plat == "iphoneos",
    }
}

/// Outcome of matching an asset entry's `idiom` against the target platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PlatformIdiom {
    /// Entry applies to `canonical_platform` with this CoreUI idiom ID (`0` on macOS).
    Include(u16),
    /// Entry targets an Apple device idiom irrelevant to `canonical_platform`; skip silently.
    Skip,
    /// Idiom is unknown or unsupported on `canonical_platform`; report via `unsupported`.
    Unsupported,
}

/// Filter and map an entry's `idiom` for `canonical_platform` BEFORE inspecting formats or
/// variants, matching `actool` (e.g. `actool --platform macosx` ignores `iphone`/`ipad`/`vision`,
/// and `actool --platform iphoneos` ignores `mac`/`vision`/`watch`/`tv`/`car`).
pub(super) fn resolve_entry_idiom(idiom: Option<&str>, canonical_platform: &str) -> PlatformIdiom {
    let norm = idiom.unwrap_or("universal").trim().to_ascii_lowercase();
    let known_id = match norm.as_str() {
        "" | "universal" => Some(0u16),
        "iphone" | "phone" | "ios-marketing" => Some(1),
        "ipad" | "pad" => Some(2),
        "tv" | "appletv" | "tv-marketing" => Some(4),
        "watch" | "applewatch" | "watch-marketing" => Some(5),
        "mac" | "mac-catalyst" => Some(6),
        "car" => Some(7),
        "vision" | "xros" | "vision-marketing" => Some(8),
        _ => None,
    };
    let Some(id) = known_id else {
        return PlatformIdiom::Unsupported;
    };
    match canonical_platform {
        "macosx" => match norm.as_str() {
            "" | "universal" | "mac" => PlatformIdiom::Include(0),
            _ => PlatformIdiom::Skip,
        },
        "ios" => match id {
            0..=2 => PlatformIdiom::Include(id),
            _ => PlatformIdiom::Skip,
        },
        "tvos" => match id {
            0 | 4 => PlatformIdiom::Include(id),
            _ => PlatformIdiom::Skip,
        },
        "watchos" => match id {
            0 | 5 => PlatformIdiom::Include(id),
            _ => PlatformIdiom::Skip,
        },
        "xros" => match id {
            0 | 8 => PlatformIdiom::Include(id),
            _ => PlatformIdiom::Skip,
        },
        _ => PlatformIdiom::Include(id),
    }
}

/// Entry ordering priority on macOS: `universal` (`0`) before `mac` (`1`) so a `mac`-specific
/// entry overrides a `universal` entry of the same kind during deduplication (matching `actool`).
pub(super) fn macos_idiom_priority(idiom: Option<&str>, canonical_platform: &str) -> u8 {
    if canonical_platform == "macosx" && parse_idiom_id(idiom) == Some(6) {
        1
    } else {
        0
    }
}

fn parse_idiom_id(idiom: Option<&str>) -> Option<u16> {
    Some(
        match idiom
            .unwrap_or("universal")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "universal" => 0,
            "iphone" | "phone" | "ios-marketing" => 1,
            "ipad" | "pad" => 2,
            "tv" | "appletv" | "tv-marketing" => 4,
            "watch" | "applewatch" | "watch-marketing" => 5,
            "mac" | "macos" => 6,
            "car" | "carplay" => 7,
            "vision" | "xros" | "reality" => 8,
            _ => return None,
        },
    )
}

pub(super) fn describe_appearances(appearances: &[AppearanceSpec]) -> String {
    appearances
        .iter()
        .map(|a| format!("{}={}", a.appearance, a.value))
        .collect::<Vec<_>>()
        .join(",")
}

/// Parse CoreUI size-class token (`width-class` / `height-class`):
/// `0` = any (`None`, `""`, `"*"`, `"any"`), `1` = `"compact"`, `2` = `"regular"`.
pub(super) fn parse_size_class_id(raw: Option<&str>) -> Option<u16> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("*") | Some("any") => Some(0),
        Some("compact") => Some(1),
        Some("regular") => Some(2),
        _ => None,
    }
}

pub(super) fn parse_scale(scale: Option<&str>, filename: Option<&str>) -> u16 {
    if let Some(s) = scale {
        let trimmed = s.trim().trim_end_matches('x');
        if let Ok(n) = trimmed.parse::<u16>()
            && (1..=3).contains(&n)
        {
            return n;
        }
    }
    if let Some(fname) = filename {
        let stem = Path::new(fname)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(fname);
        if stem.ends_with("@3x") || stem.contains("@3x~") {
            return 3;
        }
        if stem.ends_with("@2x") || stem.contains("@2x~") {
            return 2;
        }
    }
    1
}

pub(super) fn write_tlv(out: &mut Vec<u8>, tag: u32, payload: &[u8]) {
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_istc_block(
    rendition_flags: u32,
    width: u32,
    height: u32,
    scale_factor: u32,
    pixel_format: [u8; 4],
    color_space_id: u32,
    layout: u16,
    name: &str,
    tlvs: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(184 + tlvs.len() + payload.len());
    out.extend_from_slice(b"ISTC");
    out.extend_from_slice(&1u32.to_le_bytes()); // csiver = 1
    out.extend_from_slice(&rendition_flags.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&scale_factor.to_le_bytes());
    out.extend_from_slice(&pixel_format);
    out.extend_from_slice(&color_space_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // bmod = 0
    out.extend_from_slice(&layout.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved = 0

    let mut name_buf = [0u8; 128];
    let name_bytes = name.as_bytes();
    let copy_len = name_bytes.len().min(127);
    name_buf[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
    out.extend_from_slice(&name_buf);

    // Offset 168..184: `tlv_length`, `bitmap_flags`, `reserved2`, `payload_length`
    out.extend_from_slice(&(tlvs.len() as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // bitmap_flags = 1
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved2 = 0
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    debug_assert_eq!(out.len(), 184);

    out.extend_from_slice(tlvs);
    out.extend_from_slice(payload);
    out
}

pub(super) fn build_image_tlvs(width: u32, height: u32, bytes_per_row: Option<u32>) -> Vec<u8> {
    build_image_tlvs_ext(
        &[[0, 0, width, height]],
        [0, 0, 0, 0, width, height],
        bytes_per_row,
    )
}

/// Image TLVs with explicit slices (`x, y, w, h` in y-up pixels, `actool` order: top row first)
/// and metrics (`left, top, right, bottom` alignment insets + content size).
pub(super) fn build_image_tlvs_ext(
    slice_rects: &[[u32; 4]],
    metrics_vals: [u32; 6],
    bytes_per_row: Option<u32>,
) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(104 + slice_rects.len() * 16);

    // 0x03e9 Slices: count, then (x, y, w, h) per slice
    let mut slices = Vec::with_capacity(4 + slice_rects.len() * 16);
    slices.extend_from_slice(&(slice_rects.len() as u32).to_le_bytes());
    for r in slice_rects {
        for v in r {
            slices.extend_from_slice(&v.to_le_bytes());
        }
    }
    write_tlv(&mut tlvs, 0x03e9, &slices);

    // 0x03eb Metrics (28B): 1u32, left, top, right, bottom, content w, content h
    let mut metrics = Vec::with_capacity(28);
    metrics.extend_from_slice(&1u32.to_le_bytes());
    for v in metrics_vals {
        metrics.extend_from_slice(&v.to_le_bytes());
    }
    write_tlv(&mut tlvs, 0x03eb, &metrics);

    // 0x03ec Blend/Opacity (8B): 0u32, 1.0f32
    let mut blend = Vec::with_capacity(8);
    blend.extend_from_slice(&0u32.to_le_bytes());
    blend.extend_from_slice(&1.0f32.to_le_bytes());
    write_tlv(&mut tlvs, 0x03ec, &blend);

    // 0x03ee ExifOrientation (4B): 1u32
    write_tlv(&mut tlvs, 0x03ee, &1u32.to_le_bytes());

    // 0x03ef BytesPerRow (4B, BGRA bitmaps only)
    if let Some(bpr) = bytes_per_row {
        write_tlv(&mut tlvs, 0x03ef, &bpr.to_le_bytes());
    }

    tlvs
}

pub(super) fn encode_dwar_payload(raw_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + raw_bytes.len());
    out.extend_from_slice(b"DWAR");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(raw_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(raw_bytes);
    out
}

/// Encode `DWAR` payload compressed with LZFSE (`flags = 1`) when strictly smaller than `raw_bytes`,
/// falling back to uncompressed `DWAR` (`flags = 0`) otherwise.
pub(super) fn encode_dwar_lzfse_or_raw(raw_bytes: &[u8]) -> Vec<u8> {
    if raw_bytes.len() >= 64 {
        let mut comp = Vec::new();
        if lzfse_rust::LzfseEncoder::default()
            .encode_bytes(raw_bytes, &mut comp)
            .is_ok()
            && !comp.is_empty()
            && comp.len() < raw_bytes.len()
        {
            let mut out = Vec::with_capacity(12 + comp.len());
            out.extend_from_slice(b"DWAR");
            out.extend_from_slice(&1u32.to_le_bytes()); // flags = 1 (LZFSE stream)
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&comp);
            return out;
        }
    }
    encode_dwar_payload(raw_bytes)
}

/// Point scales `actool` pre-renders vector images and glyph caches at (verified for iOS and macOS).
pub(super) fn raster_scales(canonical_platform: &str) -> Option<&'static [u16]> {
    match canonical_platform {
        "ios" => Some(&[1, 2, 3]),
        "macosx" => Some(&[1, 2]),
        _ => None,
    }
}
