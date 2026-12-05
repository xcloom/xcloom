use crate::svg::{
    parse_symbol_template, SymbolGlyph, Unsupported, GLYPH_CACHE_POINT_SIZES,
    GLYPH_MACOS_CACHE_POINT_SIZES, GLYPH_MACOS_REFERENCE_POINT_SIZE, GLYPH_REFERENCE_POINT_SIZE,
};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::Path;

use super::bitmap::{plain_bitmap_istc, Bitmap};
use super::rendition::{
    build_istc_block, describe_appearances, encode_dwar_lzfse_or_raw, entry_platform_matches,
    macos_idiom_priority, parse_appearance_id, parse_size_class_id, raster_scales,
    resolve_entry_idiom, write_tlv, AppearanceSpec, BuiltRendition, PlatformIdiom, RenditionKey,
    DEPLOYMENT_TARGET_GLYPHS, PART_REGULAR, PART_VECTOR_GLYPH, RFLAG_VECTOR_BASED,
};
use super::{read_contents_json_if_regular, resolve_confined_asset_file};

/// `(reference_point_size, cache_point_sizes)` matching `actool` per platform.
fn glyph_metrics_profile(canonical_platform: &str) -> (u32, &'static [(u16, u32)]) {
    if canonical_platform == "macosx" {
        (
            GLYPH_MACOS_REFERENCE_POINT_SIZE,
            &GLYPH_MACOS_CACHE_POINT_SIZES,
        )
    } else {
        (GLYPH_REFERENCE_POINT_SIZE, &GLYPH_CACHE_POINT_SIZES)
    }
}

/// `0x03fa` Vector Glyph metrics (`actool` layout: 40 bytes + 8 per cached size).
fn glyph_metrics_tlv(g: &SymbolGlyph, cache_sizes: &[(u16, u32)], carries_cache: bool) -> Vec<u8> {
    let mut m = Vec::with_capacity(64);
    let flags: u32 = if g.interpolatable { 7 } else { 3 };
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&g.reference_point_size.to_le_bytes());
    for f in [
        g.baseline,
        g.capline,
        g.template_version,
        g.left_margin,
        g.vertical_inset,
        g.right_margin,
        g.vertical_inset,
    ] {
        m.extend_from_slice(&f.to_le_bytes());
    }
    let sizes: &[(u16, u32)] = if carries_cache { cache_sizes } else { &[] };
    m.extend_from_slice(&(sizes.len() as u32).to_le_bytes());
    for &(idx, pt) in sizes {
        m.extend_from_slice(&(idx as u32).to_le_bytes());
        m.extend_from_slice(&pt.to_le_bytes());
    }
    debug_assert_eq!(m.len(), 40 + 8 * sizes.len());
    m
}

fn build_vector_glyph_istc(
    filename: &str,
    extra_rflags: u32,
    glyph: &SymbolGlyph,
    cache_sizes: &[(u16, u32)],
    carries_cache: bool,
) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(120);
    let mut blend = Vec::with_capacity(8);
    blend.extend_from_slice(&0u32.to_le_bytes());
    blend.extend_from_slice(&1.0f32.to_le_bytes());
    write_tlv(&mut tlvs, 0x03ec, &blend);
    write_tlv(&mut tlvs, 0x03ee, &1u32.to_le_bytes());
    write_tlv(
        &mut tlvs,
        0x03fa,
        &glyph_metrics_tlv(glyph, cache_sizes, carries_cache),
    );
    // 0x03fb rendering mode (12B): 1u32, 0u32, 0u32
    let mut vg_flags = Vec::with_capacity(12);
    vg_flags.extend_from_slice(&1u32.to_le_bytes());
    vg_flags.extend_from_slice(&0u32.to_le_bytes());
    vg_flags.extend_from_slice(&0u32.to_le_bytes());
    write_tlv(&mut tlvs, 0x03fb, &vg_flags);
    let payload = encode_dwar_lzfse_or_raw(&glyph.svg);
    build_istc_block(
        RFLAG_VECTOR_BASED | extra_rflags,
        0,
        0,
        100,
        *b" GVS",
        0,
        1017,
        filename,
        &tlvs,
        &payload,
    )
}

#[derive(Debug, Default, Deserialize)]
struct SymbolSetContents {
    #[serde(default)]
    symbols: Vec<SymbolEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct SymbolEntry {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    idiom: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default, rename = "width-class")]
    width_class: Option<String>,
    #[serde(default, rename = "height-class")]
    height_class: Option<String>,
    #[serde(default)]
    appearances: Vec<AppearanceSpec>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compile_symbolset(
    set_dir: &Path,
    logical_name: &str,
    name_id: u16,
    canonical_platform: &str,
    unsupported: &mut Vec<String>,
) -> Result<Vec<BuiltRendition>> {
    let Some((contents_path, contents_bytes)) = read_contents_json_if_regular(set_dir)? else {
        return Ok(Vec::new());
    };
    let contents: SymbolSetContents = serde_json::from_slice(&contents_bytes)
        .with_context(|| format!("parsing {}", contents_path.display()))?;

    let (ref_pt_size, cache_point_sizes) = glyph_metrics_profile(canonical_platform);
    let mut entries: Vec<&SymbolEntry> = contents.symbols.iter().collect();
    if canonical_platform == "macosx" {
        entries.sort_by_key(|e| macos_idiom_priority(e.idiom.as_deref(), canonical_platform));
    }

    let mut out = Vec::new();
    for entry in entries {
        let Some(ref filename) = entry.filename else {
            continue;
        };
        if !entry_platform_matches(entry.platform.as_deref(), canonical_platform) {
            continue;
        }
        let idiom = match resolve_entry_idiom(entry.idiom.as_deref(), canonical_platform) {
            PlatformIdiom::Include(id) => id,
            PlatformIdiom::Skip => continue,
            PlatformIdiom::Unsupported => {
                unsupported.push(format!(
                    "{logical_name}: idiom '{}' is not supported; left out",
                    entry.idiom.as_deref().unwrap_or("")
                ));
                continue;
            }
        };
        let Some(appearance) = parse_appearance_id(&entry.appearances, canonical_platform) else {
            unsupported.push(format!(
                "{logical_name}: appearance variant [{}] is not supported; left out",
                describe_appearances(&entry.appearances)
            ));
            continue;
        };
        let (Some(size_class_h), Some(size_class_v)) = (
            parse_size_class_id(entry.width_class.as_deref()),
            parse_size_class_id(entry.height_class.as_deref()),
        ) else {
            unsupported.push(format!(
                "{logical_name}: size class ({:?}, {:?}) is not supported; left out",
                entry.width_class, entry.height_class
            ));
            continue;
        };
        if canonical_platform == "macosx" && (size_class_h != 0 || size_class_v != 0) {
            continue;
        }
        let file_path = resolve_confined_asset_file(set_dir, filename, &contents_path)?;
        let raw_svg =
            fs::read(&file_path).with_context(|| format!("reading {}", file_path.display()))?;
        let glyphs = match parse_symbol_template(&raw_svg, ref_pt_size) {
            Ok(g) => g,
            Err(e) if e.downcast_ref::<Unsupported>().is_some() => {
                unsupported.push(format!("{logical_name}: {filename}: {e}; left out"));
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "parsing SVG symbol {} in '{logical_name}'",
                        file_path.display()
                    )
                })
            }
        };
        let base = RenditionKey {
            appearance,
            idiom,
            size_class_h,
            size_class_v,
            deployment_target: DEPLOYMENT_TARGET_GLYPHS,
            ..RenditionKey::new(name_id, PART_VECTOR_GLYPH, 1)
        };
        let has_regular_medium = glyphs.iter().any(SymbolGlyph::is_regular_medium);
        let ultralight_small = glyphs.iter().find(|g| g.weight_id == 1 && g.size_id == 1);
        for g in &glyphs {
            let carries_cache = if has_regular_medium {
                g.is_regular_medium()
            } else {
                g.is_regular_small() && g.interpolatable
            };
            let key = RenditionKey {
                glyph_weight: g.weight_id,
                glyph_size: g.size_id,
                ..base
            };
            out.push(BuiltRendition::new(
                key,
                build_vector_glyph_istc(filename, 0, g, cache_point_sizes, carries_cache),
            ));
            // Pre-rendered glyph caches (`Glyph Cached Index` 0/1/2 = 15/17/20 pt on iOS, 11/13/17 pt on macOS):
            // - Standard templates: cached from Regular-Medium directly.
            // - Small-scale Variable Templates (v3.0+ without Regular-M): when interpolatable,
            //   actool caches Regular-Medium (and Regular-Large on macOS) synthesized from Small anchors.
            if !carries_cache {
                continue;
            }
            let cache_scales = raster_scales(canonical_platform).unwrap_or(&[]);
            if has_regular_medium {
                for &scale in cache_scales {
                    for &(idx, pt) in cache_point_sizes {
                        let (w, h, mask) = g.render_cache(pt, scale as f64);
                        let bitmap = Bitmap::from_alpha_mask(w, h, &mask);
                        let istc = plain_bitmap_istc(&bitmap, RFLAG_VECTOR_BASED, scale, filename);
                        let cache_key = RenditionKey {
                            scale,
                            dim2: idx,
                            part: PART_REGULAR,
                            ..key
                        };
                        out.push(BuiltRendition::new(cache_key, istc));
                    }
                }
            } else if let Some(ultra_s) = ultralight_small {
                let target_sizes: &[u16] = if canonical_platform == "macosx" {
                    &[2, 3]
                } else {
                    &[2]
                };
                for &target_size_id in target_sizes {
                    if let Some(synth) = g.synthesized_for_size(ultra_s, target_size_id) {
                        for &scale in cache_scales {
                            for &(idx, pt) in cache_point_sizes {
                                let (w, h, mask) =
                                    synth.render_cache_with_clip(pt, scale as f64, false);
                                let bitmap = Bitmap::from_alpha_mask(w, h, &mask);
                                let istc =
                                    plain_bitmap_istc(&bitmap, RFLAG_VECTOR_BASED, scale, filename);
                                let cache_key = RenditionKey {
                                    glyph_size: target_size_id,
                                    scale,
                                    dim2: idx,
                                    part: PART_REGULAR,
                                    ..key
                                };
                                out.push(BuiltRendition::new(cache_key, istc));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}
