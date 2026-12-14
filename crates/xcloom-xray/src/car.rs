use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub use xcloom_car::AssetKind;
use xcloom_car::{inspect_car, CarRenditionEntry};

fn resolve_rendition_asset_kind(r: &CarRenditionEntry) -> AssetKind {
    if r.kind != AssetKind::Asset {
        return r.kind;
    }
    let at = r.asset_type.trim().to_ascii_lowercase();
    let pf = r.pixel_format.trim().to_ascii_uppercase();
    if at.contains("vector glyph")
        || at.contains("vectorglyph")
        || at.contains("symbol")
        || pf == "GVS"
        || pf == "SVG"
    {
        AssetKind::VectorGlyph
    } else if at == "color" {
        AssetKind::Color
    } else if at == "data" {
        AssetKind::Data
    } else if at == "vector" || pf == "PDF" {
        AssetKind::Vector
    } else if at == "icon image" {
        AssetKind::IconImage
    } else if at == "multisized image" {
        AssetKind::MultiSizedImage
    } else if at == "packedimage" {
        AssetKind::PackedImage
    } else if at == "image" {
        AssetKind::Image
    } else {
        AssetKind::Asset
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarAssetRendition {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub asset_kind: AssetKind,
    pub width: u32,
    pub height: u32,
    pub scale: f32,
    #[serde(default)]
    pub idiom: String,
    #[serde(default)]
    pub appearance: String,
    pub pixel_format: String,
    #[serde(default)]
    pub compression: String,
    pub bytes: u64,
    #[serde(default)]
    pub payload_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarFacetBreakdown {
    pub facet_name: String,
    pub asset_type: String,
    #[serde(default)]
    pub asset_kind: AssetKind,
    pub rendition_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarDuplicateGroup {
    pub sha256: String,
    pub each_bytes: u64,
    pub count: usize,
    pub wasted_bytes: u64,
    pub facet_names: Vec<String>,
    pub rendition_names: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CarSummary {
    pub total_bytes: u64,
    pub rendition_count: usize,
    pub facet_count: usize,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub platform_version: String,
    pub uncompressed_bitmap_bytes: u64,
    pub duplicate_rendition_wasted_bytes: u64,
    #[serde(default)]
    pub duplicate_renditions: Vec<CarDuplicateGroup>,
    #[serde(default)]
    pub asset_breakdown: Vec<CarFacetBreakdown>,
    pub top_renditions: Vec<CarAssetRendition>,
    /// Rendition bytes App Thinning would leave out of an iPhone (`@3x`) download.
    #[serde(default)]
    pub iphone_thinning: CarThinning,
}

/// Rendition bytes (`size_on_disk`) an iPhone variant of the catalog would not contain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarThinning {
    /// Renditions for an idiom an iPhone never loads (`pad`, `tv`, `watch`, `mac`, `vision`).
    pub other_idiom_bytes: u64,
    /// Lower- or higher-scale (or `universal`) variants of a slot that also has a closer
    /// `phone`/`universal` variant for a `@3x` iPhone.
    pub other_scale_bytes: u64,
}

impl CarThinning {
    pub fn total(&self) -> u64 {
        self.other_idiom_bytes + self.other_scale_bytes
    }
}

/// Idioms whose renditions are never delivered to an iPhone. `car` (CarPlay) renditions are
/// drawn by the phone, so they stay.
fn idiom_not_on_iphone(idiom: &str) -> bool {
    matches!(idiom, "pad" | "tv" | "watch" | "mac" | "vision")
}

/// Rank of a rendition for a `@3x` iPhone: `phone` beats `universal`, then the scale closest to
/// 3 wins (an exact `@3x`, else the largest below 3, else the smallest above).
fn iphone_variant_rank(r: &CarRenditionEntry) -> (u8, u32) {
    let idiom_rank = if r.idiom == "phone" { 0 } else { 1 };
    let scale = r.scale.max(1);
    let scale_rank = if scale <= 3 { 3 - scale } else { scale };
    (idiom_rank, scale_rank)
}

/// Model App Thinning for one iPhone: drop renditions of other idioms, then within every slot
/// (same key attributes and point size, differing only in idiom and scale) keep the one variant
/// the device would load. Appearance, gamut, memory and size-class variants stay, because the
/// key keeps those attributes apart.
pub(crate) fn estimate_iphone_thinning(renditions: &[CarRenditionEntry]) -> CarThinning {
    let mut out = CarThinning::default();
    let mut slots: BTreeMap<(String, String, u32, u32), Vec<&CarRenditionEntry>> = BTreeMap::new();
    for r in renditions {
        if idiom_not_on_iphone(&r.idiom) {
            out.other_idiom_bytes += r.size_on_disk;
            continue;
        }
        if r.idiom == "car" {
            continue;
        }
        let scale = r.scale.max(1);
        let slot = (
            r.name.clone(),
            r.thinning_key.clone(),
            r.width / scale,
            r.height / scale,
        );
        slots.entry(slot).or_default().push(r);
    }
    for variants in slots.values() {
        if variants.len() < 2 {
            continue;
        }
        let keep = variants
            .iter()
            .enumerate()
            .min_by_key(|(_, r)| iphone_variant_rank(r))
            .map(|(i, _)| i)
            .unwrap_or(0);
        for (i, r) in variants.iter().enumerate() {
            if i != keep {
                out.other_scale_bytes += r.size_on_disk;
            }
        }
    }
    out
}

/// Pure-Rust cross-platform Apple `Assets.car` (`BOMStore` + `CoreUI`) deep dissector powered by `xcloom-car`!
pub fn parse_assets_car(data: &[u8], top_limit: usize) -> Result<CarSummary> {
    let inspected = inspect_car(data)?;
    let iphone_thinning = estimate_iphone_thinning(&inspected.renditions);

    let mut per_facet: BTreeMap<String, (String, AssetKind, usize, u64)> = BTreeMap::new();
    for fname in &inspected.facet_names {
        per_facet
            .entry(fname.clone())
            .or_insert_with(|| ("Asset".to_string(), AssetKind::Asset, 0, 0));
    }

    let mut renditions = Vec::with_capacity(inspected.renditions.len());
    for r in &inspected.renditions {
        let resolved_kind = resolve_rendition_asset_kind(r);
        let facet_key = if !r.name.is_empty() {
            r.name.clone()
        } else if !r.rendition_name.is_empty() {
            r.rendition_name.clone()
        } else {
            "UnnamedRendition".to_string()
        };

        let entry = per_facet
            .entry(facet_key.clone())
            .or_insert_with(|| (r.asset_type.clone(), resolved_kind, 0, 0));
        if entry.0 == "Asset" && !r.asset_type.is_empty() {
            entry.0 = r.asset_type.clone();
        }
        if entry.1 == AssetKind::Asset && resolved_kind != AssetKind::Asset {
            entry.1 = resolved_kind;
        } else if resolved_kind == AssetKind::VectorGlyph {
            entry.1 = AssetKind::VectorGlyph;
        }
        entry.2 += 1;
        entry.3 += r.size_on_disk;

        let display_name = if r.rendition_name.is_empty()
            || r.rendition_name == "image.png"
            || r.rendition_name == facet_key
        {
            facet_key
        } else {
            format!("{facet_key} ({})", r.rendition_name)
        };

        renditions.push(CarAssetRendition {
            name: display_name,
            kind: r.asset_type.clone(),
            asset_kind: resolved_kind,
            width: r.width,
            height: r.height,
            scale: (r.scale.max(1)) as f32,
            idiom: r.idiom.clone(),
            appearance: r.appearance.clone(),
            pixel_format: r.pixel_format.clone(),
            compression: r.compression.clone(),
            bytes: r.size_on_disk,
            payload_sha256: r.payload_sha256.clone(),
        });
    }

    let mut asset_breakdown: Vec<CarFacetBreakdown> = per_facet
        .into_iter()
        .map(
            |(facet_name, (asset_type, asset_kind, rendition_count, total_bytes))| {
                CarFacetBreakdown {
                    facet_name,
                    asset_type,
                    asset_kind,
                    rendition_count,
                    total_bytes,
                }
            },
        )
        .collect();
    asset_breakdown.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.facet_name.cmp(&b.facet_name))
    });

    let duplicate_renditions: Vec<CarDuplicateGroup> = inspected
        .duplicate_groups
        .into_iter()
        .map(|dg| CarDuplicateGroup {
            sha256: dg.payload_sha256,
            each_bytes: dg.each_size_on_disk,
            count: dg.count,
            wasted_bytes: dg.wasted_bytes,
            facet_names: dg.facet_names,
            rendition_names: dg.renditions,
        })
        .collect();

    let rendition_count = renditions.len();
    let facet_count = asset_breakdown.len();
    renditions.sort_by_key(|a| std::cmp::Reverse(a.bytes));
    renditions.truncate(top_limit);

    Ok(CarSummary {
        total_bytes: inspected.total_bytes,
        rendition_count,
        facet_count,
        platform: inspected.header.platform,
        platform_version: inspected.header.platform_version,
        uncompressed_bitmap_bytes: inspected.uncompressed_bitmap_bytes,
        duplicate_rendition_wasted_bytes: inspected.total_duplicate_wasted_bytes,
        duplicate_renditions,
        asset_breakdown,
        top_renditions: renditions,
        iphone_thinning,
    })
}

#[cfg(test)]
#[path = "car_tests.rs"]
mod tests;
