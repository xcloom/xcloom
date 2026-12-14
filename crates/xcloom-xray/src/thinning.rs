//! Per-device App Thinning estimate for an iPhone download.
//!
//! The App Store sends each device one Mach-O slice per binary and, from every `Assets.car`,
//! only the renditions for that device's idiom and scale. This module removes the rest from the
//! bundle's compressed size: other-idiom and other-scale renditions (see
//! [`crate::car::estimate_iphone_thinning`]), extra fat slices, and `.dSYM` files inside the
//! bundle. When an input does not allow that (a macOS app, a bare Mach-O, an `Assets.car` that
//! does not parse), it reports why instead of a number.

use crate::car::CarSummary;
use crate::macho_deep::MachoBinaryAudit;
use crate::FileSizeEntry;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// The device the estimate models.
pub const THINNING_DEVICE: &str = "iPhone, arm64, @3x";

/// Compressed bytes App Thinning leaves out of one iPhone's download, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinningEstimate {
    pub device: String,
    /// `Assets.car` renditions for `pad`, `tv`, `watch`, `mac` or `vision`.
    pub other_idiom_asset_bytes: u64,
    /// `Assets.car` renditions at a scale (or idiom fallback) the device does not load.
    pub other_scale_asset_bytes: u64,
    /// Fat Mach-O slices other than the one the device runs.
    pub other_arch_slice_bytes: u64,
    /// `.dSYM` files inside the bundle.
    pub dsym_bytes: u64,
}

impl ThinningEstimate {
    pub fn total_removed(&self) -> u64 {
        self.other_idiom_asset_bytes
            + self.other_scale_asset_bytes
            + self.other_arch_slice_bytes
            + self.dsym_bytes
    }
}

/// Inputs the estimate needs beyond the file list.
pub(crate) struct ThinningInputs<'a> {
    pub files: &'a [FileSizeEntry],
    pub binaries: &'a [MachoBinaryAudit],
    pub cars: &'a BTreeMap<String, CarSummary>,
    /// `Assets.car` files that failed to parse.
    pub unparsed_cars: &'a [String],
    /// The target was an `.app`, `.ipa` or `.xcarchive` (not a bare Mach-O file).
    pub is_bundle: bool,
}

/// Scale `part` of an uncompressed file down to its share of the file's compressed size.
fn compressed_share(part: u64, uncompressed: u64, compressed: u64) -> u64 {
    if uncompressed == 0 {
        return 0;
    }
    ((part.min(uncompressed) as u128 * compressed as u128) / uncompressed as u128) as u64
}

/// The slice an iPhone runs: `arm64` runs on every supported iPhone, then `arm64e`.
fn kept_slice_bytes(b: &MachoBinaryAudit) -> u64 {
    ["arm64", "arm64e"]
        .iter()
        .find_map(|want| b.fat_slices.iter().find(|s| s.arch == *want))
        .or_else(|| b.fat_slices.iter().max_by_key(|s| s.bytes))
        .map(|s| s.bytes)
        .unwrap_or(b.total_file_bytes)
}

fn is_macos_only(binaries: &[MachoBinaryAudit]) -> bool {
    let mut platforms = binaries
        .iter()
        .filter(|b| !b.relative_path.contains(".dSYM/"))
        .flat_map(|b| b.build_versions.iter().map(|v| v.platform.as_str()))
        .peekable();
    platforms.peek().is_some() && platforms.all(|p| p == "macos")
}

/// Estimate the thinned iPhone download, or say why it cannot be estimated.
pub(crate) fn estimate_iphone_thinning(
    inp: &ThinningInputs<'_>,
) -> Result<ThinningEstimate, String> {
    if !inp.is_bundle {
        return Err(
            "needs an .app, .ipa or .xcarchive; a bare Mach-O file has no assets to thin".into(),
        );
    }
    if is_macos_only(inp.binaries) {
        return Err("App Thinning does not apply to macOS apps".into());
    }
    if !inp.unparsed_cars.is_empty() {
        return Err(format!(
            "{} could not be parsed, so its idiom and scale variants are unknown",
            inp.unparsed_cars.join(", ")
        ));
    }

    let sizes: HashMap<&str, (u64, u64)> = inp
        .files
        .iter()
        .map(|f| (f.path.as_str(), (f.uncompressed_bytes, f.compressed_bytes)))
        .collect();
    let mut est = ThinningEstimate {
        device: THINNING_DEVICE.to_string(),
        ..Default::default()
    };

    for f in inp.files {
        if f.path.contains(".dSYM/") {
            est.dsym_bytes += f.compressed_bytes;
        }
    }

    for b in inp.binaries {
        if b.relative_path.contains(".dSYM/") || b.fat_slices.len() < 2 {
            continue;
        }
        let Some(&(uncomp, comp)) = sizes.get(b.relative_path.as_str()) else {
            continue;
        };
        let removable = b.total_file_bytes.saturating_sub(kept_slice_bytes(b));
        est.other_arch_slice_bytes += compressed_share(removable, uncomp, comp);
    }

    for (path, car) in inp.cars {
        let Some(&(uncomp, comp)) = sizes.get(path.as_str()) else {
            continue;
        };
        est.other_idiom_asset_bytes +=
            compressed_share(car.iphone_thinning.other_idiom_bytes, uncomp, comp);
        est.other_scale_asset_bytes +=
            compressed_share(car.iphone_thinning.other_scale_bytes, uncomp, comp);
    }

    Ok(est)
}

#[cfg(test)]
#[path = "thinning_tests.rs"]
mod tests;
