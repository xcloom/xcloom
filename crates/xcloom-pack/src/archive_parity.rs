//! Release archive parity comparators extending `diff_oracle`:
//!
//! 1. [`ArchiveSelfDiffBaseline`] — two-run consecutive native `xcodebuild` self-diff baseline
//!    that bounds timestamp, relocation, and nondeterministic content normalization strictly to
//!    differences Xcode itself emits across identical runs.
//! 2. [`compare_assets_car`] — `Assets.car` rendition metadata and decoded pixel / key-pixel
//!    equivalence check (pure-Rust BOM/rendition decoding via `xcloom-car`, plus `assetutil --info`
//!    cross-check on macOS when raw bytes differ).
//! 3. [`compare_post_strip_symbolication`] — post-strip symbolication parity (`dwarfdump --uuid`
//!    across main app + embedded frameworks/appexes, `strip -x` UUID preservation, `atos -i`
//!    `file:line` + inline call-stack parity, and `.dSYM` cross-worktree path-leak scan).

#[cfg(target_os = "macos")]
use crate::archive::{bundle_executable, discover_executable_bundles};
use crate::diff_oracle::{
    diff_ipas, diff_xcarchives, ArchiveDiffMismatch, ArchiveDiffOptions, NormalizedDifference,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use xcloom_car::{
    decode_mlec_bitmap_pixels, inspect_car_bytes, BomReader, CarInspectionReport, CarRenditionEntry,
};
use xcloom_core::fs_safe::read_bounded_regular_bytes;
#[cfg(target_os = "macos")]
use xcloom_core::process_guard::output_within;

/// Bounded per-tool timeout for Apple inspection subprocesses (`assetutil`, `dwarfdump`, `nm`, `atos`, `strip`).
#[cfg(target_os = "macos")]
const PARITY_TOOL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Maximum `Assets.car` size accepted by [`compare_assets_car`] (512 MiB).
pub const MAX_ASSETS_CAR_COMPARE_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum decoded pixel bytes per bitmap rendition during key-pixel verification (64 MiB).
const MAX_DECODED_RENDITION_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// 1. Two-Run Native `xcodebuild` Self-Diff Nondeterminism Baseline
// ---------------------------------------------------------------------------

/// Relative paths and plist keys proven nondeterministic by diffing two consecutive identical
/// native `xcodebuild` runs (`run1` vs `run2`).
///
/// Structural differences (`file_tree`, `file_type`, `file_mode`, `symlink_target`, `macho_arch`,
/// `macho_build_version`, `dsym_uuid`, `codesign_verify`, `codesign_entitlements`,
/// `provisioning_profile`) are NEVER recorded in this baseline and ALWAYS remain hard failures.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSelfDiffBaseline {
    /// `(rel_path, category)` pairs whose content differed between two identical native
    /// `xcodebuild` runs (strictly `"content"` and `"macho_content"`; never `"assets_car"` or
    /// `"plist_resource"`).
    #[serde(default)]
    pub nondeterministic_content_paths: BTreeSet<(String, String)>,
    /// `(rel_path, category, plist_key)` tuples for `"info_plist"` and `"plist_resource"` keys
    /// whose values differed between two identical native runs.
    #[serde(default)]
    pub nondeterministic_plist_keys: BTreeSet<(String, String, String)>,
    /// Subset of nondeterministic paths classified as archive/relocation timestamp outputs
    /// (for example `dSYMs/.../Relocations/aarch64/*.yml`).
    #[serde(default)]
    pub archive_timestamp_paths: BTreeSet<String>,
}

/// Extract `<key>` from a `diff_oracle` `info_plist` or `plist_resource` mismatch detail
/// (`plist key '<key>' ...`).
pub(crate) fn extract_plist_key_from_detail(detail: &str) -> Option<String> {
    let rest = detail.strip_prefix("plist key '")?;
    let end = rest.find('\'')?;
    let key = rest[..end].trim();
    (!key.is_empty()).then(|| key.to_string())
}

fn is_archive_timestamp_rel_path(rel: &str) -> bool {
    rel == "Info.plist"
        || (rel.contains(".dSYM/") && rel.contains("/Relocations/") && rel.ends_with(".yml"))
}

/// Pure zero-I/O derivation of an [`ArchiveSelfDiffBaseline`] from the mismatches observed when
/// comparing two consecutive identical native `xcodebuild` outputs (`run1` vs `run2`).
pub fn baseline_from_self_diff_mismatches(
    mismatches: &[ArchiveDiffMismatch],
) -> ArchiveSelfDiffBaseline {
    let mut baseline = ArchiveSelfDiffBaseline::default();
    for m in mismatches {
        match m.category.as_str() {
            "content" | "macho_content" => {
                baseline
                    .nondeterministic_content_paths
                    .insert((m.path.clone(), m.category.clone()));
                if is_archive_timestamp_rel_path(&m.path) {
                    baseline.archive_timestamp_paths.insert(m.path.clone());
                }
            }
            "info_plist" | "plist_resource" => {
                if let Some(key) = extract_plist_key_from_detail(&m.detail) {
                    baseline.nondeterministic_plist_keys.insert((
                        m.path.clone(),
                        m.category.clone(),
                        key,
                    ));
                }
            }
            // Structural, permissions, symlinks, Assets.car, Mach-O arch/build_version, dSYM UUID,
            // codesign, and provisioning profile mismatches are NEVER admitted to the baseline.
            _ => {}
        }
    }
    baseline
}

/// Run `diff_oracle` on two consecutive identical native `xcodebuild` outputs (`run1` vs `run2`)
/// and return the bounded [`ArchiveSelfDiffBaseline`].
pub fn compute_archive_self_diff_baseline(
    run1: &Path,
    run2: &Path,
    is_xcarchive: bool,
    opts: &ArchiveDiffOptions,
) -> Result<ArchiveSelfDiffBaseline> {
    let mut probe_opts = opts.clone();
    probe_opts.self_diff_baseline = None;
    let rep = if is_xcarchive {
        diff_xcarchives(run1, run2, &probe_opts)?
    } else {
        diff_ipas(run1, run2, &probe_opts)?
    };
    Ok(baseline_from_self_diff_mismatches(&rep.mismatches))
}

/// Pure filter applying `baseline` to candidate `mismatches`: only content or plist-key
/// differences explicitly observed with the same `(path, category)` in the two-run `xcodebuild`
/// self-diff baseline are promoted to `normalized`.
pub(crate) fn apply_self_diff_baseline(
    baseline: &ArchiveSelfDiffBaseline,
    mismatches: &mut Vec<ArchiveDiffMismatch>,
    normalized: &mut Vec<NormalizedDifference>,
) {
    let mut kept = Vec::with_capacity(mismatches.len());
    for m in mismatches.drain(..) {
        let matched_content = matches!(m.category.as_str(), "content" | "macho_content")
            && baseline
                .nondeterministic_content_paths
                .contains(&(m.path.clone(), m.category.clone()));
        let matched_plist = matches!(m.category.as_str(), "info_plist" | "plist_resource")
            && extract_plist_key_from_detail(&m.detail).is_some_and(|k| {
                baseline.nondeterministic_plist_keys.contains(&(
                    m.path.clone(),
                    m.category.clone(),
                    k,
                ))
            });
        if matched_content || matched_plist {
            let kind = if baseline.archive_timestamp_paths.contains(&m.path) {
                "archive_timestamp_nondeterminism"
            } else {
                "xcodebuild_self_diff_nondeterminism"
            };
            normalized.push(NormalizedDifference {
                kind: kind.to_string(),
                path: m.path,
                detail: format!(
                    "within two-run xcodebuild self-diff baseline ({}): {}",
                    m.category, m.detail
                ),
            });
        } else {
            kept.push(m);
        }
    }
    *mismatches = kept;
}

// ---------------------------------------------------------------------------
// 2. `Assets.car` Rendition + Key Pixel Equivalence
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetsCarParityReport {
    pub equivalent: bool,
    pub byte_identical: bool,
    pub renditions_compared: usize,
    pub pixel_renditions_verified: usize,
    pub assetutil_checked: bool,
    /// Renditions whose compressed payload uses an opaque Apple codec (`deepmap2`, `atlas-packed`,
    /// `hevc`, `astc`, etc.) or container (`MultiSized Image`) that pure-Rust comparison cannot
    /// pixel-decode; any non-empty list keeps `equivalent = false` so unverified pixels are never
    /// promoted to equivalent.
    #[serde(default)]
    pub unverified_opaque_renditions: Vec<String>,
    pub mismatches: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedBitmapSummary {
    decoded_sha256: String,
    key_pixels_hex: String,
    decoded_len: usize,
}

fn sample_key_pixels_hex(pixels: &[u8], width: u32, height: u32, bpp: usize) -> String {
    if pixels.is_empty() || width == 0 || height == 0 || bpp == 0 {
        return String::new();
    }
    let w = width as usize;
    let h = height as usize;
    let row_bytes = w.saturating_mul(bpp);
    let coords = [
        (0usize, 0usize),
        (w.saturating_sub(1), 0),
        (w / 2, h / 2),
        (0, h.saturating_sub(1)),
        (w.saturating_sub(1), h.saturating_sub(1)),
    ];
    let mut parts = Vec::with_capacity(coords.len());
    for (x, y) in coords {
        let off = y
            .saturating_mul(row_bytes)
            .saturating_add(x.saturating_mul(bpp));
        if let Some(px) = pixels.get(off..off.saturating_add(bpp)) {
            parts.push(hex::encode(px));
        }
    }
    parts.join(",")
}

/// Extract decoded bitmap pixel summaries keyed by rendition identity for uncompressed, zlib, and
/// LZFSE `MLEC` renditions directly from `BOMStore` bytes.
fn extract_mlec_bitmap_summaries(
    car_bytes: &[u8],
    report: &CarInspectionReport,
) -> BTreeMap<String, DecodedBitmapSummary> {
    let mut out = BTreeMap::new();
    let Ok(bom) = BomReader::parse(car_bytes) else {
        return out;
    };
    let Ok(r_rows) = bom.read_tree("RENDITIONS") else {
        return out;
    };
    let mut idx = 0usize;
    for (_, v) in r_rows {
        if v.len() < 184 || &v[0..4] != b"ISTC" {
            continue;
        }
        let Some(entry) = report.renditions.get(idx) else {
            break;
        };
        idx += 1;
        if entry.rendition_name.starts_with("ZZZZPackedAsset") {
            continue;
        }
        let bpp = match entry.pixel_format.as_str() {
            "BGRA" | "ARGB" => 4usize,
            "GA8" => 2usize,
            _ => continue,
        };
        if let Some(pixels) = decode_mlec_bitmap_pixels(
            v,
            entry.width,
            entry.height,
            &entry.pixel_format,
            MAX_DECODED_RENDITION_BYTES,
        ) {
            let key = rendition_identity_key(entry, report.rendition_size_classes.get(idx - 1));
            let decoded_sha256 = hex::encode(Sha256::digest(&pixels));
            let key_pixels_hex = sample_key_pixels_hex(&pixels, entry.width, entry.height, bpp);
            out.insert(
                key,
                DecodedBitmapSummary {
                    decoded_sha256,
                    key_pixels_hex,
                    decoded_len: pixels.len(),
                },
            );
        }
    }
    out
}

fn is_opaque_apple_bitmap_codec(comp: &str) -> bool {
    matches!(
        comp,
        "deepmap2"
            | "deepmap-lzfse"
            | "palette-img"
            | "hevc"
            | "astc"
            | "jpeg-lzfse"
            | "atlas-packed"
    )
}

fn canonical_semantic_traits(thinning_key: &str) -> String {
    if thinning_key.is_empty() {
        return "-".to_string();
    }
    let mut pairs: Vec<(u32, u16)> = Vec::new();
    for seg in thinning_key.split(';') {
        let Some((k_str, v_str)) = seg.split_once('=') else {
            continue;
        };
        let (Ok(attr_id), Ok(val)) = (k_str.parse::<u32>(), v_str.parse::<u16>()) else {
            continue;
        };
        // Exclude `17` (`kCRThemeIdentifierName`, compiler-internal facet hash ID already carried
        // semantically by `r.name`), traits already encoded explicitly in the identity key
        // (`7` appearance, `12` scale, `15` idiom, `20`/`21` size classes), and unset `0` defaults.
        // Preserve all remaining variation traits (localization `13`, gamut `24`, memory `22`,
        // graphics `23`, direction `4`, glyph weight/size `26`/`27`, subtype `16`, dims `8`/`9`,
        // element/part `1`/`2`).
        if val == 0 || matches!(attr_id, 7 | 12 | 15 | 17 | 20 | 21) {
            continue;
        }
        pairs.push((attr_id, val));
    }
    pairs.sort_unstable();
    if pairs.is_empty() {
        "-".to_string()
    } else {
        pairs
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(";")
    }
}

fn rendition_identity_key(
    r: &CarRenditionEntry,
    sc: Option<&xcloom_car::CarRenditionSizeClasses>,
) -> String {
    let h = sc.and_then(|s| s.horizontal.as_deref()).unwrap_or("-");
    let v = sc.and_then(|s| s.vertical.as_deref()).unwrap_or("-");
    let traits = canonical_semantic_traits(&r.thinning_key);
    format!(
        "{}|{}|{}|{}x|{}|{}x{}|h={}|v={}|traits={}",
        r.asset_type, r.name, r.idiom, r.scale, r.appearance, r.width, r.height, h, v, traits
    )
}

fn color_components_close(a: Option<[f64; 4]>, b: Option<[f64; 4]>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(la), Some(rb)) => la.iter().zip(rb.iter()).all(|(x, y)| (x - y).abs() <= 1e-4),
        _ => false,
    }
}

/// Pure-Rust `Assets.car` rendition + decoded pixel comparison.
pub fn compare_assets_car_bytes(
    lhs_bytes: &[u8],
    rhs_bytes: &[u8],
) -> Result<AssetsCarParityReport> {
    let lhs_rep = inspect_car_bytes(lhs_bytes).context("inspecting lhs Assets.car")?;
    if lhs_bytes == rhs_bytes {
        let non_packed = lhs_rep
            .renditions
            .iter()
            .filter(|r| !r.rendition_name.starts_with("ZZZZPackedAsset"))
            .count();
        let pixel_count = lhs_rep
            .renditions
            .iter()
            .filter(|r| {
                !r.rendition_name.starts_with("ZZZZPackedAsset") && r.width > 0 && r.height > 0
            })
            .count();
        return Ok(AssetsCarParityReport {
            equivalent: true,
            byte_identical: true,
            renditions_compared: non_packed,
            pixel_renditions_verified: pixel_count,
            assetutil_checked: false,
            unverified_opaque_renditions: Vec::new(),
            mismatches: Vec::new(),
        });
    }

    let rhs_rep = inspect_car_bytes(rhs_bytes).context("inspecting rhs Assets.car")?;
    let lhs_bitmaps = extract_mlec_bitmap_summaries(lhs_bytes, &lhs_rep);
    let rhs_bitmaps = extract_mlec_bitmap_summaries(rhs_bytes, &rhs_rep);

    fn index_renditions<'a>(
        rep: &'a CarInspectionReport,
    ) -> BTreeMap<String, Vec<&'a CarRenditionEntry>> {
        let mut map: BTreeMap<String, Vec<&'a CarRenditionEntry>> = BTreeMap::new();
        for (i, r) in rep.renditions.iter().enumerate() {
            if r.rendition_name.starts_with("ZZZZPackedAsset") {
                continue;
            }
            let key = rendition_identity_key(r, rep.rendition_size_classes.get(i));
            map.entry(key).or_default().push(r);
        }
        map
    }

    let lhs_map = index_renditions(&lhs_rep);
    let rhs_map = index_renditions(&rhs_rep);
    let all_keys: BTreeSet<&String> = lhs_map.keys().chain(rhs_map.keys()).collect();

    let mut mismatches = Vec::new();
    let mut unverified_opaque_renditions = Vec::new();
    let mut pixel_renditions_verified = 0usize;

    for key in &all_keys {
        let (Some(lr_list), Some(rr_list)) = (lhs_map.get(*key), rhs_map.get(*key)) else {
            let side = if lhs_map.contains_key(*key) {
                "missing in rhs"
            } else {
                "extra in rhs"
            };
            mismatches.push(format!("rendition {key}: {side}"));
            continue;
        };
        if lr_list.len() != rr_list.len() {
            mismatches.push(format!(
                "rendition {key}: count mismatch lhs={} vs rhs={}",
                lr_list.len(),
                rr_list.len()
            ));
            continue;
        }
        for (lr, rr) in lr_list.iter().zip(rr_list.iter()) {
            if lr.color_space != rr.color_space {
                mismatches.push(format!(
                    "rendition {key}: color_space lhs='{}' vs rhs='{}'",
                    lr.color_space, rr.color_space
                ));
            }
            if lr.is_opaque != rr.is_opaque {
                mismatches.push(format!(
                    "rendition {key}: is_opaque lhs={} vs rhs={}",
                    lr.is_opaque, rr.is_opaque
                ));
            }
            if lr.uti != rr.uti {
                mismatches.push(format!(
                    "rendition {key}: uti lhs={:?} vs rhs={:?}",
                    lr.uti, rr.uti
                ));
            }
            if !color_components_close(lr.color_components, rr.color_components) {
                mismatches.push(format!(
                    "rendition {key}: color_components lhs={:?} vs rhs={:?}",
                    lr.color_components, rr.color_components
                ));
            }
            if lr.payload_sha256 == rr.payload_sha256 {
                if lr.width > 0 && lr.height > 0 {
                    pixel_renditions_verified += 1;
                }
            } else if let (Some(lb), Some(rb)) = (lhs_bitmaps.get(*key), rhs_bitmaps.get(*key)) {
                if lb.decoded_sha256 == rb.decoded_sha256 && lb.key_pixels_hex == rb.key_pixels_hex
                {
                    pixel_renditions_verified += 1;
                } else {
                    mismatches.push(format!(
                        "rendition {key}: decoded pixel mismatch (lhs len={} key_px=[{}] vs rhs len={} key_px=[{}])",
                        lb.decoded_len, lb.key_pixels_hex, rb.decoded_len, rb.key_pixels_hex
                    ));
                }
            } else if lr.asset_type == "Color"
                && lr.color_components.is_some()
                && rr.color_components.is_some()
            {
                // Color components and colorspace were already verified above.
            } else if lr.asset_type == "MultiSized Image"
                || (lr.width > 0
                    && lr.width == rr.width
                    && lr.height == rr.height
                    && lr.pixel_format == rr.pixel_format
                    && (is_opaque_apple_bitmap_codec(&lr.compression)
                        || is_opaque_apple_bitmap_codec(&rr.compression)))
            {
                // Unverified opaque codec or container (`deepmap2`, `atlas-packed`, `hevc`,
                // `astc`, `MultiSized Image`): metadata matched, but pixels cannot be decoded in
                // pure Rust. NEVER promote unverified pixels to `equivalent = true`; record them
                // explicitly so callers require CoreUI pixel verification or fail closed.
                unverified_opaque_renditions.push((*key).clone());
                mismatches.push(format!(
                    "rendition {key}: unverified opaque payload differs (lhs compression={} sha256={} vs rhs compression={} sha256={}); pixel equivalence requires CoreUI verification",
                    lr.compression,
                    &lr.payload_sha256[..lr.payload_sha256.len().min(12)],
                    rr.compression,
                    &rr.payload_sha256[..rr.payload_sha256.len().min(12)]
                ));
            } else {
                mismatches.push(format!(
                    "rendition {key}: payload/pixel digest differs (lhs compression={} sha256={} vs rhs compression={} sha256={})",
                    lr.compression,
                    &lr.payload_sha256[..lr.payload_sha256.len().min(12)],
                    rr.compression,
                    &rr.payload_sha256[..rr.payload_sha256.len().min(12)]
                ));
            }
        }
    }

    Ok(AssetsCarParityReport {
        equivalent: mismatches.is_empty() && unverified_opaque_renditions.is_empty(),
        byte_identical: false,
        renditions_compared: all_keys.len(),
        pixel_renditions_verified,
        assetutil_checked: false,
        unverified_opaque_renditions,
        mismatches,
    })
}

#[cfg(target_os = "macos")]
const ASSETUTIL_KEY_FIELDS: &[&str] = &[
    "AssetType",
    "Name",
    "Idiom",
    "Scale",
    "Appearance",
    "Localization",
    "PixelWidth",
    "PixelHeight",
    "Glyph Size",
    "Glyph Weight",
    "Sizes",
];

#[cfg(target_os = "macos")]
const ASSETUTIL_VALUE_FIELDS: &[&str] = &[
    "Encoding",
    "Colorspace",
    "ColorModel",
    "Opaque",
    "EdgeInsets",
    "Template Mode",
    "Color components",
    "Data Length",
    "UTI",
    "Preserved Vector Representation",
    "BitsPerComponent",
    "Icon Index",
];

#[cfg(target_os = "macos")]
fn run_assetutil_info(car: &Path) -> Result<Vec<Value>> {
    let mut cmd = std::process::Command::new("/usr/bin/xcrun");
    cmd.args(["assetutil", "--info"]).arg(car);
    let out = output_within(cmd, PARITY_TOOL_TIMEOUT, true, "xcrun assetutil --info")
        .with_context(|| format!("running xcrun assetutil --info {}", car.display()))?;
    if !out.status.success() {
        bail!(
            "xcrun assetutil --info failed on {}: {}",
            car.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    match serde_json::from_slice::<Value>(&out.stdout)? {
        Value::Array(arr) => Ok(arr),
        other => bail!("unexpected assetutil --info JSON root: {other}"),
    }
}

#[cfg(target_os = "macos")]
fn diff_assetutil_info(lhs_info: &[Value], rhs_info: &[Value]) -> Vec<String> {
    fn index<'a>(info: &'a [Value]) -> BTreeMap<String, Vec<&'a Value>> {
        let mut map: BTreeMap<String, Vec<&'a Value>> = BTreeMap::new();
        for item in info.iter().skip(1) {
            let name = item.get("Name").and_then(Value::as_str).unwrap_or("");
            if name.starts_with("ZZZZPackedAsset") {
                continue;
            }
            let key = ASSETUTIL_KEY_FIELDS
                .iter()
                .filter_map(|f| {
                    item.get(*f).map(|v| {
                        format!(
                            "{f}={}",
                            v.as_str()
                                .map(str::to_string)
                                .unwrap_or_else(|| v.to_string())
                        )
                    })
                })
                .collect::<Vec<_>>()
                .join("|");
            map.entry(key).or_default().push(item);
        }
        map
    }

    let norm_val = |field: &str, v: Option<&Value>| -> String {
        match v {
            None => "null".to_string(),
            Some(Value::Array(a)) if field == "Color components" => format!(
                "{:?}",
                a.iter()
                    .map(|x| (x.as_f64().unwrap_or(f64::NAN) * 1e4).round() / 1e4)
                    .collect::<Vec<_>>()
            ),
            Some(Value::Number(n)) if n.is_f64() => format!("{:.4}", n.as_f64().unwrap_or(0.0)),
            Some(other) => other.to_string(),
        }
    };

    let lmap = index(lhs_info);
    let rmap = index(rhs_info);
    let mut diffs = Vec::new();
    for key in lmap.keys().chain(rmap.keys()).collect::<BTreeSet<_>>() {
        match (lmap.get(key), rmap.get(key)) {
            (Some(_), None) => diffs.push(format!("assetutil rendition {key}: missing in rhs")),
            (None, Some(_)) => diffs.push(format!("assetutil rendition {key}: extra in rhs")),
            (Some(la), Some(ra)) => {
                if la.len() != ra.len() {
                    diffs.push(format!(
                        "assetutil rendition {key}: count lhs={} vs rhs={}",
                        la.len(),
                        ra.len()
                    ));
                }
                let canonical_sig = |item: &&Value| -> Vec<(String, String)> {
                    let mut pairs: Vec<(String, String)> = ASSETUTIL_VALUE_FIELDS
                        .iter()
                        .map(|f| ((*f).to_string(), norm_val(f, item.get(*f))))
                        .collect();
                    if item.get("AssetType").and_then(Value::as_str) == Some("Data") {
                        pairs.push((
                            "SHA1Digest".to_string(),
                            item.get("SHA1Digest")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                        ));
                    }
                    pairs
                };
                let mut l_sigs: Vec<Vec<(String, String)>> = la.iter().map(canonical_sig).collect();
                let mut r_sigs: Vec<Vec<(String, String)>> = ra.iter().map(canonical_sig).collect();
                l_sigs.sort();
                r_sigs.sort();
                for (entry_idx, (ls, rs)) in l_sigs.iter().zip(r_sigs.iter()).enumerate() {
                    let idx_suffix = if l_sigs.len() > 1 {
                        format!("[{entry_idx}]")
                    } else {
                        String::new()
                    };
                    for ((field, lv), (_, rv)) in ls.iter().zip(rs.iter()) {
                        if lv != rv {
                            diffs.push(format!(
                                "assetutil rendition {key}{idx_suffix}: {field} lhs={lv} vs rhs={rv}"
                            ));
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }
    diffs
}

/// Compare two `Assets.car` files on disk for rendition and key-pixel equivalence.
///
/// Uses bounded non-symlink regular-file reads + pure-Rust `xcloom-car` decoding, and on macOS
/// additionally cross-checks `xcrun assetutil --info` whenever raw bytes differ.
pub fn compare_assets_car(lhs: &Path, rhs: &Path) -> Result<AssetsCarParityReport> {
    let lhs_bytes =
        read_bounded_regular_bytes(lhs, MAX_ASSETS_CAR_COMPARE_BYTES, None).map_err(|e| {
            anyhow::anyhow!(
                "reading lhs Assets.car {}: {}",
                lhs.display(),
                e.short_reason()
            )
        })?;
    let rhs_bytes =
        read_bounded_regular_bytes(rhs, MAX_ASSETS_CAR_COMPARE_BYTES, None).map_err(|e| {
            anyhow::anyhow!(
                "reading rhs Assets.car {}: {}",
                rhs.display(),
                e.short_reason()
            )
        })?;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut rep = compare_assets_car_bytes(&lhs_bytes, &rhs_bytes)?;

    #[cfg(target_os = "macos")]
    if !rep.byte_identical {
        match (run_assetutil_info(lhs), run_assetutil_info(rhs)) {
            (Ok(li), Ok(ri)) => {
                rep.assetutil_checked = true;
                let au_diffs = diff_assetutil_info(&li, &ri);
                if !au_diffs.is_empty() {
                    rep.mismatches.extend(au_diffs);
                    rep.equivalent = false;
                }
            }
            (Err(e), _) | (_, Err(e)) => {
                rep.assetutil_checked = false;
                rep.mismatches
                    .push(format!("assetutil --info failed (fail-closed): {e:#}"));
                rep.equivalent = false;
            }
        }
    }

    Ok(rep)
}

// ---------------------------------------------------------------------------
// 3. Post-Strip Symbolication Parity (`dwarfdump --uuid`, `strip`, `atos -i`, `.dSYM` path leak)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SymbolicationFrame {
    pub symbol: String,
    /// Normalized `<filename>:<line>` (file basename only so build root differences normalize cleanly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_line: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolProbeResult {
    pub symbol_query: String,
    pub arch: String,
    pub lhs_entry_frames: Vec<SymbolicationFrame>,
    pub rhs_entry_frames: Vec<SymbolicationFrame>,
    pub lhs_inline_stacks: Vec<Vec<SymbolicationFrame>>,
    pub rhs_inline_stacks: Vec<Vec<SymbolicationFrame>>,
    pub matched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySymbolicationCheck {
    pub bundle_rel_path: String,
    pub binary_name: String,
    pub lhs_uuids: BTreeSet<String>,
    pub lhs_dsym_uuids: BTreeSet<String>,
    pub rhs_uuids: BTreeSet<String>,
    pub rhs_dsym_uuids: BTreeSet<String>,
    pub uuid_parity_ok: bool,
    pub stripped_uuid_preserved: bool,
    pub probes: Vec<SymbolProbeResult>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolicationParityOptions {
    /// Optional symbol name substrings to probe via `atos -i`. When empty, selects shared
    /// non-runtime user symbols automatically from both `.dSYM`s.
    #[serde(default)]
    pub probe_symbols: Vec<String>,
    /// Substrings that must not appear anywhere inside `rhs` `.dSYM` DWARF debug-info/debug-line
    /// paths (e.g. a foreign worktree directory).
    #[serde(default)]
    pub forbidden_dsym_path_substrings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolicationParityReport {
    pub passed: bool,
    pub binaries_checked: Vec<BinarySymbolicationCheck>,
    pub dsym_path_leaks: Vec<String>,
    pub mismatches: Vec<String>,
}

/// Pure parser turning `atos -i` stdout lines into normalized [`SymbolicationFrame`]s.
///
/// Example `atos -i` line:
/// `inlineHelper(_:) (in ProbeApp) (App.swift:5)` ->
/// `SymbolicationFrame { symbol: "inlineHelper(_:)", file_line: Some("App.swift:5") }`.
pub fn parse_atos_inline_output(stdout: &str) -> Vec<SymbolicationFrame> {
    let mut frames = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("0x") {
            continue;
        }
        let (before_in, after_in) = match line.find(" (in ") {
            Some(idx) => (&line[..idx], &line[idx + 5..]),
            None => {
                frames.push(SymbolicationFrame {
                    symbol: line.to_string(),
                    file_line: None,
                });
                continue;
            }
        };
        let symbol = before_in.trim().to_string();
        let file_line = after_in.rfind(" (").and_then(|lp| {
            let tail = &after_in[lp + 2..];
            let end = tail.rfind(')')?;
            let inner = tail[..end].trim();
            if inner.contains(':') && !inner.starts_with('+') {
                let (file_part, line_part) = inner.rsplit_once(':')?;
                let base = Path::new(file_part)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(file_part);
                let line_num = line_part.trim();
                if !base.is_empty() && line_num.chars().all(|c| c.is_ascii_digit()) {
                    return Some(format!("{base}:{line_num}"));
                }
            }
            None
        });
        frames.push(SymbolicationFrame { symbol, file_line });
    }
    frames
}

/// Pure comparison of entry frames and inline call-stack sets between `lhs` (`xcodebuild`) and
/// `rhs` (Direct Engine) for one symbol.
pub fn symbol_frames_match(
    lhs_entry: &[SymbolicationFrame],
    rhs_entry: &[SymbolicationFrame],
    lhs_inlines: &[Vec<SymbolicationFrame>],
    rhs_inlines: &[Vec<SymbolicationFrame>],
) -> bool {
    if lhs_entry.is_empty() || lhs_entry != rhs_entry {
        return false;
    }
    if lhs_inlines.is_empty() {
        return true;
    }
    let rhs_set: BTreeSet<&[SymbolicationFrame]> = rhs_inlines.iter().map(Vec::as_slice).collect();
    lhs_inlines
        .iter()
        .all(|stack| rhs_set.contains(stack.as_slice()))
}

#[cfg(target_os = "macos")]
fn run_dwarfdump_uuids(path: &Path) -> Result<BTreeSet<String>> {
    let mut cmd = std::process::Command::new("/usr/bin/dwarfdump");
    cmd.args(["--uuid"]).arg(path);
    let out = output_within(cmd, PARITY_TOOL_TIMEOUT, true, "dwarfdump --uuid")
        .with_context(|| format!("running /usr/bin/dwarfdump --uuid {}", path.display()))?;
    if !out.status.success() {
        bail!(
            "dwarfdump --uuid failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut uuids = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(rest) = line.strip_prefix("UUID: ")
            && let Some(tok) = rest.split_whitespace().next()
        {
            uuids.insert(tok.to_ascii_uppercase());
        }
    }
    Ok(uuids)
}

#[cfg(target_os = "macos")]
fn read_text_vmaddr_hex(dwarf_bin: &Path) -> String {
    let mut cmd = std::process::Command::new("/usr/bin/otool");
    cmd.args(["-l"]).arg(dwarf_bin);
    let Ok(out) = output_within(cmd, PARITY_TOOL_TIMEOUT, true, "otool -l") else {
        return "0x100000000".to_string();
    };
    let txt = String::from_utf8_lossy(&out.stdout);
    let mut in_text_seg = false;
    for line in txt.lines() {
        let t = line.trim();
        if t.starts_with("segname ") {
            in_text_seg = t == "segname __TEXT";
        } else if in_text_seg && let Some(rest) = t.strip_prefix("vmaddr ") {
            let v = rest.trim();
            if v.starts_with("0x") {
                return v.to_string();
            }
        }
    }
    "0x100000000".to_string()
}

#[cfg(target_os = "macos")]
fn read_dsym_text_symbols(dwarf_bin: &Path) -> Result<Vec<(u64, String)>> {
    let mut cmd = std::process::Command::new("/usr/bin/nm");
    cmd.args(["-n"]).arg(dwarf_bin);
    let out = output_within(cmd, PARITY_TOOL_TIMEOUT, true, "nm -n")
        .with_context(|| format!("running /usr/bin/nm -n {}", dwarf_bin.display()))?;
    if !out.status.success() {
        bail!(
            "nm -n failed on {}: {}",
            dwarf_bin.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut syms = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(addr_s), Some(kind), Some(name)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !matches!(kind, "T" | "t") {
            continue;
        }
        if let Ok(addr) = u64::from_str_radix(addr_s, 16) {
            syms.push((addr, name.to_string()));
        }
    }
    Ok(syms)
}

#[cfg(target_os = "macos")]
fn demangle_swift_text_symbols(syms: &[(u64, String)]) -> Vec<String> {
    let mut demangled: Vec<String> = syms.iter().map(|(_, n)| n.clone()).collect();
    let swift_indices: Vec<usize> = syms
        .iter()
        .enumerate()
        .filter_map(|(i, (_, n))| {
            (n.starts_with("_$s") || n.starts_with("$s") || n.starts_with("_$S")).then_some(i)
        })
        .collect();
    for chunk in swift_indices.chunks(128) {
        let mut cmd = std::process::Command::new("/usr/bin/xcrun");
        cmd.args(["swift-demangle", "--compact"]);
        for &idx in chunk {
            cmd.arg(&syms[idx].1);
        }
        if let Ok(out) = output_within(cmd, PARITY_TOOL_TIMEOUT, true, "swift-demangle")
            && out.status.success()
        {
            let lines: Vec<&str> = std::str::from_utf8(&out.stdout)
                .unwrap_or("")
                .lines()
                .collect();
            if lines.len() == chunk.len() {
                for (&idx, line) in chunk.iter().zip(lines.iter()) {
                    demangled[idx] = (*line).to_string();
                }
            }
        }
    }
    demangled
}

#[cfg(target_os = "macos")]
fn find_symbol_span(
    syms: &[(u64, String)],
    demangled: Option<&[String]>,
    query: &str,
) -> Option<(u64, u64)> {
    let idx = syms.iter().enumerate().position(|(i, (_, name))| {
        name == query
            || name.contains(query)
            || demangled
                .and_then(|d| d.get(i))
                .is_some_and(|dn| dn == query || dn.contains(query))
    })?;
    let start = syms[idx].0;
    let next = syms
        .iter()
        .skip(idx + 1)
        .find(|(a, _)| *a > start)
        .map(|(a, _)| *a)
        .unwrap_or(start + 32);
    let len = (next.saturating_sub(start)).clamp(4, 64);
    Some((start, len))
}

#[cfg(target_os = "macos")]
fn run_atos_inline(
    dwarf_bin: &Path,
    arch: &str,
    vmaddr: &str,
    addr: u64,
) -> Result<Vec<SymbolicationFrame>> {
    let addr_hex = format!("0x{addr:x}");
    let mut cmd = std::process::Command::new("/usr/bin/atos");
    cmd.args(["-arch", arch, "-o"])
        .arg(dwarf_bin)
        .args(["-l", vmaddr, "-i", &addr_hex]);
    let out = output_within(cmd, PARITY_TOOL_TIMEOUT, true, "atos -i")
        .with_context(|| format!("running /usr/bin/atos on {}", dwarf_bin.display()))?;
    if !out.status.success() {
        bail!(
            "atos failed on {} at {addr_hex}: {}",
            dwarf_bin.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(parse_atos_inline_output(&String::from_utf8_lossy(
        &out.stdout,
    )))
}

#[cfg(target_os = "macos")]
fn probe_symbol_in_dsym(
    dwarf_bin: &Path,
    arch: &str,
    vmaddr: &str,
    start: u64,
    span_len: u64,
) -> Result<(Vec<SymbolicationFrame>, Vec<Vec<SymbolicationFrame>>)> {
    let entry = run_atos_inline(dwarf_bin, arch, vmaddr, start)?;
    let mut inline_stacks: BTreeSet<Vec<SymbolicationFrame>> = BTreeSet::new();
    let mut off = 0u64;
    while off < span_len {
        let frames = run_atos_inline(dwarf_bin, arch, vmaddr, start + off)?;
        if frames.len() >= 2 {
            inline_stacks.insert(frames);
        }
        off += 4;
    }
    Ok((entry, inline_stacks.into_iter().collect()))
}

#[cfg(target_os = "macos")]
fn locate_dsym_for_bundle(root: &Path, bundle: &Path, bin_name: &str) -> Option<PathBuf> {
    let bundle_name = bundle.file_name()?.to_str()?;
    let candidates = [
        root.join("dSYMs").join(format!("{bundle_name}.dSYM")),
        root.join("dSYMs").join(format!("{bin_name}.dSYM")),
        bundle.with_extension(format!(
            "{}.dSYM",
            bundle.extension().and_then(|s| s.to_str()).unwrap_or("")
        )),
        bundle
            .parent()
            .unwrap_or(root)
            .join(format!("{bundle_name}.dSYM")),
    ];
    for cand in candidates {
        let dwarf = cand.join("Contents/Resources/DWARF").join(bin_name);
        if dwarf.is_file() {
            return Some(cand);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn scan_dsym_for_path_leaks(dsym_dwarf: &Path, forbidden: &[String]) -> Result<Vec<String>> {
    if forbidden.is_empty() {
        return Ok(Vec::new());
    }
    let mut leaks = BTreeSet::new();
    for flag in ["--debug-info", "--debug-line"] {
        let mut cmd = std::process::Command::new("/usr/bin/dwarfdump");
        cmd.arg(flag).arg(dsym_dwarf);
        let out = output_within(cmd, PARITY_TOOL_TIMEOUT, true, "dwarfdump debug scan")
            .with_context(|| {
                format!("running /usr/bin/dwarfdump {flag} {}", dsym_dwarf.display())
            })?;
        if !out.status.success() {
            bail!(
                "dwarfdump {flag} failed on {}: {}",
                dsym_dwarf.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            for needle in forbidden {
                if !needle.is_empty() && line.contains(needle.as_str()) {
                    leaks.insert(format!(
                        "{}: leaked '{}' in {}",
                        dsym_dwarf
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("dSYM"),
                        needle,
                        line.trim()
                    ));
                    if leaks.len() >= 20 {
                        return Ok(leaks.into_iter().collect());
                    }
                }
            }
        }
    }
    Ok(leaks.into_iter().collect())
}

#[cfg(target_os = "macos")]
fn verify_strip_preserves_uuid(bin_path: &Path, expected_uuids: &BTreeSet<String>) -> Result<bool> {
    let raw = read_bounded_regular_bytes(bin_path, 512 * 1024 * 1024, None).map_err(|e| {
        anyhow::anyhow!(
            "reading binary {}: {}",
            bin_path.display(),
            e.short_reason()
        )
    })?;
    let td = tempfile::tempdir().context("creating tempdir for post-strip verification")?;
    let copy = td.path().join(
        bin_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("bin"),
    );
    std::fs::write(&copy, raw)?;
    let mut strip_cmd = std::process::Command::new("/usr/bin/strip");
    strip_cmd.args(["-x"]).arg(&copy);
    let st = output_within(strip_cmd, PARITY_TOOL_TIMEOUT, true, "strip -x")
        .context("running /usr/bin/strip -x")?;
    if !st.status.success() {
        return Ok(false);
    }
    let stripped_uuids = run_dwarfdump_uuids(&copy)?;
    Ok(&stripped_uuids == expected_uuids)
}

/// Compare post-strip symbolication, `.dSYM` UUID pairing, `atos -i` `file:line` + inline frame
/// stacks, and `.dSYM` worktree path-leak hygiene between `lhs_root` (`xcodebuild` archive or
/// products dir) and `rhs_root` (Direct Engine archive or products dir).
#[cfg(target_os = "macos")]
pub fn compare_post_strip_symbolication(
    lhs_root: &Path,
    rhs_root: &Path,
    opts: &SymbolicationParityOptions,
) -> Result<SymbolicationParityReport> {
    let lhs_apps_root = if lhs_root.join("Products/Applications").is_dir() {
        lhs_root.join("Products/Applications")
    } else {
        lhs_root.to_path_buf()
    };
    let rhs_apps_root = if rhs_root.join("Products/Applications").is_dir() {
        rhs_root.join("Products/Applications")
    } else {
        rhs_root.to_path_buf()
    };

    let lhs_bundles = discover_executable_bundles(&lhs_apps_root);
    let rhs_bundles = discover_executable_bundles(&rhs_apps_root);

    let to_rel_map = |root: &Path, bundles: Vec<PathBuf>| -> BTreeMap<String, PathBuf> {
        let mut map = BTreeMap::new();
        for b in bundles {
            let rel = b
                .strip_prefix(root)
                .unwrap_or(&b)
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            map.insert(rel, b);
        }
        map
    };

    let lhs_map = to_rel_map(&lhs_apps_root, lhs_bundles);
    let rhs_map = to_rel_map(&rhs_apps_root, rhs_bundles);
    let all_rels: BTreeSet<String> = lhs_map.keys().chain(rhs_map.keys()).cloned().collect();

    let mut binaries_checked = Vec::new();
    let mut dsym_path_leaks = Vec::new();
    let mut mismatches = Vec::new();

    if all_rels.is_empty() {
        mismatches
            .push("no executable bundles discovered for symbolication comparison".to_string());
    }

    let mut matched_requested_probes: BTreeSet<String> = BTreeSet::new();

    for rel in all_rels {
        let (Some(lb), Some(rb)) = (lhs_map.get(&rel), rhs_map.get(&rel)) else {
            mismatches.push(format!(
                "executable bundle '{rel}' present on only one side (lhs={}, rhs={})",
                lhs_map.contains_key(&rel),
                rhs_map.contains_key(&rel)
            ));
            continue;
        };
        let (l_exec, r_exec) = match (bundle_executable(lb), bundle_executable(rb)) {
            (Some(le), Some(re)) => (le, re),
            (None, None) => continue,
            (l, r) => {
                mismatches.push(format!(
                    "executable binary inside '{rel}' present on only one side (lhs={}, rhs={})",
                    l.is_some(),
                    r.is_some()
                ));
                continue;
            }
        };
        let bin_name = r_exec
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();

        let lhs_uuids = run_dwarfdump_uuids(&l_exec)?;
        let rhs_uuids = run_dwarfdump_uuids(&r_exec)?;

        let lhs_dsym = locate_dsym_for_bundle(lhs_root, lb, &bin_name);
        let rhs_dsym = locate_dsym_for_bundle(rhs_root, rb, &bin_name);

        let lhs_dsym_uuids = match &lhs_dsym {
            Some(p) => run_dwarfdump_uuids(p)?,
            None => BTreeSet::new(),
        };
        let rhs_dsym_uuids = match &rhs_dsym {
            Some(p) => run_dwarfdump_uuids(p)?,
            None => BTreeSet::new(),
        };

        let uuid_parity_ok = !lhs_uuids.is_empty()
            && !rhs_uuids.is_empty()
            && lhs_uuids == lhs_dsym_uuids
            && rhs_uuids == rhs_dsym_uuids;
        if !uuid_parity_ok {
            mismatches.push(format!(
                "{rel}: dSYM UUID mismatch (lhs bin={lhs_uuids:?} dsym={lhs_dsym_uuids:?}; rhs bin={rhs_uuids:?} dsym={rhs_dsym_uuids:?})"
            ));
        }

        let stripped_uuid_preserved = verify_strip_preserves_uuid(&r_exec, &rhs_uuids)?;
        if !stripped_uuid_preserved {
            mismatches.push(format!(
                "{rel}: strip -x altered or broke binary UUIDs ({rhs_uuids:?})"
            ));
        }

        let mut probes = Vec::new();
        if let (Some(ld), Some(rd)) = (&lhs_dsym, &rhs_dsym) {
            let l_dwarf = ld.join("Contents/Resources/DWARF").join(&bin_name);
            let r_dwarf = rd.join("Contents/Resources/DWARF").join(&bin_name);

            dsym_path_leaks.extend(scan_dsym_for_path_leaks(
                &r_dwarf,
                &opts.forbidden_dsym_path_substrings,
            )?);

            let arch = xcloom_core::macho::macho_file_archs(&r_exec)
                .ok()
                .and_then(|v| v.into_iter().next())
                .unwrap_or_else(|| "arm64".to_string());
            let l_vmaddr = read_text_vmaddr_hex(&l_dwarf);
            let r_vmaddr = read_text_vmaddr_hex(&r_dwarf);
            let l_syms = read_dsym_text_symbols(&l_dwarf)?;
            let r_syms = read_dsym_text_symbols(&r_dwarf)?;
            let needs_demangle = !opts.probe_symbols.is_empty()
                && opts.probe_symbols.iter().any(|q| {
                    find_symbol_span(&l_syms, None, q).is_none()
                        && find_symbol_span(&r_syms, None, q).is_none()
                });
            let l_demangled = needs_demangle.then(|| demangle_swift_text_symbols(&l_syms));
            let r_demangled = needs_demangle.then(|| demangle_swift_text_symbols(&r_syms));

            let queries: Vec<String> = if !opts.probe_symbols.is_empty() {
                opts.probe_symbols
                    .iter()
                    .filter(|q| {
                        find_symbol_span(&l_syms, l_demangled.as_deref(), q).is_some()
                            || find_symbol_span(&r_syms, r_demangled.as_deref(), q).is_some()
                    })
                    .cloned()
                    .collect()
            } else {
                let r_names: BTreeSet<&str> = r_syms.iter().map(|(_, n)| n.as_str()).collect();
                l_syms
                    .iter()
                    .map(|(_, n)| n.as_str())
                    .filter(|n| {
                        r_names.contains(*n)
                            && !n.starts_with("__mh_")
                            && !n.starts_with("___")
                            && !n.starts_with("_objc_")
                            && !n.contains("outlined")
                            && !n.contains("witness")
                    })
                    .take(3)
                    .map(str::to_string)
                    .collect()
            };

            for query in queries {
                let (Some((la, llen)), Some((ra, rlen))) = (
                    find_symbol_span(&l_syms, l_demangled.as_deref(), &query),
                    find_symbol_span(&r_syms, r_demangled.as_deref(), &query),
                ) else {
                    mismatches.push(format!(
                        "{rel}: probe symbol '{query}' missing from one dSYM"
                    ));
                    continue;
                };
                let (lhs_entry_frames, lhs_inline_stacks) =
                    probe_symbol_in_dsym(&l_dwarf, &arch, &l_vmaddr, la, llen)?;
                let (rhs_entry_frames, rhs_inline_stacks) =
                    probe_symbol_in_dsym(&r_dwarf, &arch, &r_vmaddr, ra, rlen)?;
                let matched = symbol_frames_match(
                    &lhs_entry_frames,
                    &rhs_entry_frames,
                    &lhs_inline_stacks,
                    &rhs_inline_stacks,
                );
                if matched {
                    matched_requested_probes.insert(query.clone());
                } else {
                    mismatches.push(format!(
                        "{rel}: atos symbolication mismatch for '{query}': lhs entry={lhs_entry_frames:?} inlines={lhs_inline_stacks:?} vs rhs entry={rhs_entry_frames:?} inlines={rhs_inline_stacks:?}"
                    ));
                }
                probes.push(SymbolProbeResult {
                    symbol_query: query,
                    arch: arch.clone(),
                    lhs_entry_frames,
                    rhs_entry_frames,
                    lhs_inline_stacks,
                    rhs_inline_stacks,
                    matched,
                });
            }
        }

        binaries_checked.push(BinarySymbolicationCheck {
            bundle_rel_path: rel,
            binary_name: bin_name,
            lhs_uuids,
            lhs_dsym_uuids,
            rhs_uuids,
            rhs_dsym_uuids,
            uuid_parity_ok,
            stripped_uuid_preserved,
            probes,
        });
    }

    for requested in &opts.probe_symbols {
        if !matched_requested_probes.contains(requested) {
            mismatches.push(format!(
                "requested probe symbol '{requested}' did not match in any checked binary dSYM"
            ));
        }
    }

    if !dsym_path_leaks.is_empty() {
        mismatches.push(format!(
            "detected {} forbidden path leak(s) in Direct .dSYM debug info",
            dsym_path_leaks.len()
        ));
    }

    Ok(SymbolicationParityReport {
        passed: mismatches.is_empty() && !binaries_checked.is_empty(),
        binaries_checked,
        dsym_path_leaks,
        mismatches,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn compare_post_strip_symbolication(
    _lhs_root: &Path,
    _rhs_root: &Path,
    _opts: &SymbolicationParityOptions,
) -> Result<SymbolicationParityReport> {
    bail!("post-strip symbolication parity requires macOS dwarfdump, strip, nm, otool, and atos")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_solid_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
        // Minimal valid PNG built with zlib for pure unit tests.
        let mut row = Vec::with_capacity((w * 4 + 1) as usize);
        row.push(0u8);
        for _ in 0..w {
            row.extend_from_slice(&rgba);
        }
        let mut raw = Vec::with_capacity(row.len() * h as usize);
        for _ in 0..h {
            raw.extend_from_slice(&row);
        }
        let mut zenc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut zenc, &raw).unwrap();
        let idat = zenc.finish().unwrap();

        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let push_chunk = |out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]| {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(data);
            let mut crc_buf = Vec::with_capacity(4 + data.len());
            crc_buf.extend_from_slice(tag);
            crc_buf.extend_from_slice(data);
            out.extend_from_slice(&crc32fast::hash(&crc_buf).to_be_bytes());
        };
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(&mut png, b"IDAT", &idat);
        push_chunk(&mut png, b"IEND", &[]);
        png
    }

    #[test]
    fn self_diff_baseline_normalizes_only_observed_content_and_never_structural_diffs() {
        let self_diff = vec![
            ArchiveDiffMismatch {
                category: "content".into(),
                path: "dSYMs/App.app.dSYM/Contents/Resources/Relocations/aarch64/App.yml".into(),
                detail: "file content differs".into(),
            },
            ArchiveDiffMismatch {
                category: "info_plist".into(),
                path: "Products/Applications/App.app/Info.plist".into(),
                detail: "plist key 'BuildMachineOSBuild' differs: lhs=A vs rhs=B".into(),
            },
            ArchiveDiffMismatch {
                category: "plist_resource".into(),
                path: "Products/Applications/App.app/Settings.plist".into(),
                detail: "plist key 'BuildDate' differs: lhs=1 vs rhs=2".into(),
            },
            // Assets.car and structural diffs must NEVER enter the baseline.
            ArchiveDiffMismatch {
                category: "assets_car".into(),
                path: "Products/Applications/App.app/Assets.car".into(),
                detail: "rendition mismatch".into(),
            },
            ArchiveDiffMismatch {
                category: "file_tree".into(),
                path: "Products/Applications/App.app/Missing.txt".into(),
                detail: "present only in lhs".into(),
            },
        ];
        let baseline = baseline_from_self_diff_mismatches(&self_diff);
        assert!(baseline
            .archive_timestamp_paths
            .contains("dSYMs/App.app.dSYM/Contents/Resources/Relocations/aarch64/App.yml"));
        assert!(baseline.nondeterministic_plist_keys.contains(&(
            "Products/Applications/App.app/Info.plist".into(),
            "info_plist".into(),
            "BuildMachineOSBuild".into(),
        )));
        assert!(baseline.nondeterministic_plist_keys.contains(&(
            "Products/Applications/App.app/Settings.plist".into(),
            "plist_resource".into(),
            "BuildDate".into(),
        )));
        assert!(!baseline.nondeterministic_content_paths.contains(&(
            "Products/Applications/App.app/Assets.car".into(),
            "assets_car".into(),
        )));
        assert!(!baseline.nondeterministic_content_paths.contains(&(
            "Products/Applications/App.app/Missing.txt".into(),
            "file_tree".into(),
        )));

        let mut candidate = vec![
            ArchiveDiffMismatch {
                category: "content".into(),
                path: "dSYMs/App.app.dSYM/Contents/Resources/Relocations/aarch64/App.yml".into(),
                detail: "file content differs".into(),
            },
            // Different category on the same path must not be swallowed by baseline.
            ArchiveDiffMismatch {
                category: "macho_content".into(),
                path: "dSYMs/App.app.dSYM/Contents/Resources/Relocations/aarch64/App.yml".into(),
                detail: "wrong category".into(),
            },
            // Different key in same plist_resource must not be swallowed.
            ArchiveDiffMismatch {
                category: "plist_resource".into(),
                path: "Products/Applications/App.app/Settings.plist".into(),
                detail: "plist key 'EndpointURL' differs: lhs=A vs rhs=B".into(),
            },
            ArchiveDiffMismatch {
                category: "plist_resource".into(),
                path: "Products/Applications/App.app/Settings.plist".into(),
                detail: "plist key 'BuildDate' differs: lhs=1 vs rhs=3".into(),
            },
            ArchiveDiffMismatch {
                category: "content".into(),
                path: "Products/Applications/App.app/config.json".into(),
                detail: "real content diff not in baseline".into(),
            },
            ArchiveDiffMismatch {
                category: "file_tree".into(),
                path: "Products/Applications/App.app/Missing.txt".into(),
                detail: "present only in lhs".into(),
            },
        ];
        let mut normalized = Vec::new();
        apply_self_diff_baseline(&baseline, &mut candidate, &mut normalized);
        assert_eq!(normalized.len(), 2, "{normalized:?}");
        assert_eq!(normalized[0].kind, "archive_timestamp_nondeterminism");
        // Wrong-category, unbaselined plist key, non-baseline content, and file_tree must remain.
        assert_eq!(candidate.len(), 4, "{candidate:?}");
        assert!(candidate.iter().any(|m| m.category == "macho_content"));
        assert!(candidate.iter().any(|m| m.detail.contains("EndpointURL")));
        assert!(candidate.iter().any(|m| m.path.ends_with("config.json")));
        assert!(candidate.iter().any(|m| m.category == "file_tree"));
    }

    #[test]
    fn parse_atos_inline_output_normalizes_paths_and_matches_inline_stacks() {
        let lhs_raw = "inlineHelper(_:) (in ProbeApp) (/tmp/worktree-a/App/App.swift:5)\nprobeCompute(_:) (in ProbeApp) (/tmp/worktree-a/App/App.swift:10)\n";
        let rhs_raw = "inlineHelper(_:) (in ProbeApp) (/tmp/worktree-b/App/App.swift:5)\nprobeCompute(_:) (in ProbeApp) (/tmp/worktree-b/App/App.swift:10)\n";
        let bad_line = "inlineHelper(_:) (in ProbeApp) (/tmp/worktree-b/App/App.swift:99)\nprobeCompute(_:) (in ProbeApp) (/tmp/worktree-b/App/App.swift:10)\n";

        let lf = parse_atos_inline_output(lhs_raw);
        let rf = parse_atos_inline_output(rhs_raw);
        let bf = parse_atos_inline_output(bad_line);
        assert_eq!(lf.len(), 2);
        assert_eq!(lf[0].symbol, "inlineHelper(_:)");
        assert_eq!(lf[0].file_line.as_deref(), Some("App.swift:5"));
        assert_eq!(lf[1].file_line.as_deref(), Some("App.swift:10"));
        assert_eq!(lf, rf);
        assert_ne!(lf, bf);

        let entry = vec![SymbolicationFrame {
            symbol: "probeCompute(_:)".into(),
            file_line: Some("App.swift:9".into()),
        }];
        assert!(symbol_frames_match(
            &entry,
            &entry,
            std::slice::from_ref(&lf),
            &[rf]
        ));
        assert!(!symbol_frames_match(&entry, &entry, &[lf], &[bf]));
    }

    #[test]
    fn compare_assets_car_verifies_identical_and_catches_pixel_change() {
        let td = tempfile::tempdir().unwrap();
        let build_car = |name: &str, rgba: [u8; 4]| -> Vec<u8> {
            let xc = td.path().join(format!("{name}.xcassets"));
            let img = xc.join("Badge.imageset");
            std::fs::create_dir_all(&img).unwrap();
            std::fs::write(
                xc.join("Contents.json"),
                r#"{"info":{"author":"xcode","version":1}}"#,
            )
            .unwrap();
            std::fs::write(
                img.join("Contents.json"),
                r#"{"images":[{"filename":"badge.png","idiom":"universal","scale":"1x"}],"info":{"author":"xcode","version":1}}"#,
            )
            .unwrap();
            std::fs::write(img.join("badge.png"), make_solid_png(8, 8, rgba)).unwrap();
            let out = td.path().join(format!("{name}_out"));
            std::fs::create_dir_all(&out).unwrap();
            let opts = xcloom_car::CompileXcassetsOptions::default();
            let compiled = xcloom_car::compile_xcassets(&xc, &out, &opts).unwrap();
            std::fs::read(&compiled.car_path).unwrap()
        };

        let car_a = build_car("a", [255, 16, 32, 255]);
        let car_a2 = build_car("a2", [255, 16, 32, 255]);
        let car_b = build_car("b", [16, 255, 32, 255]);

        let eq = compare_assets_car_bytes(&car_a, &car_a2).unwrap();
        assert!(eq.equivalent, "{:?}", eq.mismatches);
        assert!(eq.renditions_compared >= 1);
        assert!(eq.pixel_renditions_verified >= 1);

        let diff = compare_assets_car_bytes(&car_a, &car_b).unwrap();
        assert!(
            !diff.equivalent,
            "changed pixels must fail Assets.car parity"
        );
        assert!(!diff.mismatches.is_empty());

        // Negative fixture: opaque codec (e.g. `deepmap2` comp_id=7) with identical dimensions
        // and metadata but different payload bytes must NEVER be promoted to `equivalent = true`.
        let mut car_opaque = car_b.clone();
        let mlec_pos = car_opaque
            .windows(4)
            .position(|w| w == b"MLEC")
            .expect("locate MLEC payload in compiled car");
        car_opaque[mlec_pos + 8..mlec_pos + 12].copy_from_slice(&7u32.to_le_bytes());
        let opaque_rep = compare_assets_car_bytes(&car_a, &car_opaque).unwrap();
        assert!(
            !opaque_rep.equivalent,
            "unverified opaque codec payload diff must never report equivalent=true: {opaque_rep:#?}"
        );
        assert!(
            !opaque_rep.unverified_opaque_renditions.is_empty(),
            "opaque codec rendition must be surfaced in unverified_opaque_renditions: {opaque_rep:#?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn diff_assetutil_info_checks_all_entries_in_multi_item_groups() {
        let hdr = serde_json::json!({"AssetType": "Header"});
        let lhs = vec![
            hdr.clone(),
            serde_json::json!({"AssetType": "Image", "Name": "Badge", "Encoding": "ARGB", "Opaque": true}),
            serde_json::json!({"AssetType": "Image", "Name": "Badge", "Encoding": "ARGB", "Opaque": false}),
        ];
        let rhs = vec![
            hdr,
            serde_json::json!({"AssetType": "Image", "Name": "Badge", "Encoding": "ARGB", "Opaque": true}),
            serde_json::json!({"AssetType": "Image", "Name": "Badge", "Encoding": "ARGB", "Opaque": true}),
        ];
        let diffs = diff_assetutil_info(&lhs, &rhs);
        assert!(
            diffs.iter().any(|d| d.contains("Opaque")),
            "second entry diff in multi-item group must be caught: {diffs:?}"
        );
    }
}
