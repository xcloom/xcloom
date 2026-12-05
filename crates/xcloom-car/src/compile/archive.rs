use crate::bom::BomBuilder;
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use xcloom_core::toolchain::SemanticVersion;

use super::rendition::{
    active_key_attrs, BuiltRendition, Facet, APPEARANCE_NAMES, ELEMENT_DEFAULT,
    MACOS_APPEARANCE_NAMES,
};

/// Resolve the adaptive `CARHEADER` `storage_version` from platform + minimum deployment target:
/// - `17` for macOS (all supported deployment targets, matching `actool --platform macosx`),
///   visionOS (`xros`), iOS `>= 17.0`, tvOS `>= 17.0`, watchOS `>= 10.0`
/// - `15` for iOS `< 17.0`, tvOS `< 17.0`, watchOS `< 10.0`
pub fn resolve_car_storage_version(canonical_platform: &str, min_deployment_target: &str) -> u32 {
    let plat = canonical_platform.trim().to_ascii_lowercase();
    if plat == "xros" || plat.contains("vision") || plat.contains("mac") {
        return 17;
    }
    let parsed = SemanticVersion::parse(min_deployment_target);
    if plat.contains("watch") {
        let ver = parsed.unwrap_or_else(|_| SemanticVersion::new(10, 0, 0));
        if ver >= SemanticVersion::new(10, 0, 0) {
            17
        } else {
            15
        }
    } else {
        let ver = parsed.unwrap_or_else(|_| SemanticVersion::new(17, 0, 0));
        if ver >= SemanticVersion::new(17, 0, 0) {
            17
        } else {
            15
        }
    }
}

/// What-string naming the compiler, in the `@(#)PROGRAM:  PROJECT:` form actool writes.
fn authoring_tool() -> String {
    format!(
        "@(#)PROGRAM:xcloom-car  PROJECT:xcloom-car-{}",
        env!("CARGO_PKG_VERSION")
    )
}

pub(super) fn assemble_car_archive(
    facets: &BTreeMap<String, Facet>,
    renditions: &[BuiltRendition],
    locales: &BTreeMap<String, u16>,
    canonical_platform: &str,
    min_deployment_target: &str,
) -> Result<Vec<u8>> {
    let mut bom = BomBuilder::new();
    let attrs = active_key_attrs(renditions, canonical_platform);
    let storage_version = resolve_car_storage_version(canonical_platform, min_deployment_target);
    let key_semantics: u32 = if canonical_platform == "macosx" { 1 } else { 2 };

    // 1. CARHEADER (436B LE). `actool` leaves the UUID zeroed.
    let mut car_header = Vec::with_capacity(436);
    car_header.extend_from_slice(b"RATC");
    car_header.extend_from_slice(&1010u32.to_le_bytes()); // coreui_version
    car_header.extend_from_slice(&storage_version.to_le_bytes()); // adaptive storage_version (15 vs 17)
    car_header.extend_from_slice(&0u32.to_le_bytes()); // storage_timestamp (deterministic)
    car_header.extend_from_slice(&(renditions.len() as u32).to_le_bytes());

    // The three identification strings (`MainVersion`, `AssetStorageVersion`, and the META
    // `Authoring Tool` in `assetutil --info`) name xcloom-car. CoreUI reads the format from the
    // numeric fields (`coreui_version`, `storage_version`, `schema_version`), not from these
    // strings: the CoreUI read-back oracle in `tests/differential_actool.rs` loads the catalog.
    let mut main_ver = [0u8; 128];
    let mv_str = authoring_tool();
    main_ver[..mv_str.len()].copy_from_slice(mv_str.as_bytes());
    car_header.extend_from_slice(&main_ver);

    let mut tool_ver = [0u8; 256];
    let tv_str = format!("xcloom-car {}", env!("CARGO_PKG_VERSION"));
    tool_ver[..tv_str.len()].copy_from_slice(tv_str.as_bytes());
    car_header.extend_from_slice(&tool_ver);

    car_header.extend_from_slice(&[0u8; 16]); // uuid
    car_header.extend_from_slice(&0u32.to_le_bytes()); // associated_checksum
    car_header.extend_from_slice(&2u32.to_le_bytes()); // schema_version = 2
    car_header.extend_from_slice(&1u32.to_le_bytes()); // color_space_id = 1 (sRGB)
    car_header.extend_from_slice(&key_semantics.to_le_bytes()); // key_semantics (1 macOS, 2 iOS)
    debug_assert_eq!(car_header.len(), 436);
    let carheader_idx = bom.add_block(car_header);
    bom.add_var("CARHEADER", carheader_idx);

    // 2. RENDITIONS B+Tree
    let rendition_entries: Vec<(Vec<u8>, Vec<u8>)> = renditions
        .iter()
        .map(|r| (r.encoded_key_bytes(&attrs), r.istc_bytes.clone()))
        .collect();
    let renditions_idx = bom.add_tree(rendition_entries, 4096);
    bom.add_var("RENDITIONS", renditions_idx);

    // 3. FACETKEYS B+Tree
    let mut facet_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(facets.len());
    for (name, f) in facets {
        let mut tokens = vec![
            (1u16, ELEMENT_DEFAULT),
            (2u16, f.part),
            (17u16, f.identifier),
        ];
        if let Some(dt) = f.deployment_target {
            tokens.push((25, dt));
        }
        let mut val = Vec::with_capacity(6 + tokens.len() * 4);
        val.extend_from_slice(&0u16.to_le_bytes()); // hotspot_x
        val.extend_from_slice(&0u16.to_le_bytes()); // hotspot_y
        val.extend_from_slice(&(tokens.len() as u16).to_le_bytes());
        for (attr_id, attr_val) in tokens {
            val.extend_from_slice(&attr_id.to_le_bytes());
            val.extend_from_slice(&attr_val.to_le_bytes());
        }
        facet_entries.push((name.as_bytes().to_vec(), val));
    }
    let facetkeys_idx = bom.add_tree(facet_entries, 4096);
    bom.add_var("FACETKEYS", facetkeys_idx);

    // 4. APPEARANCEKEYS B+Tree:
    // - iOS/other: UIAppearanceAny plus every appearance in use (always emitted).
    // - macOS: NSAppearanceNameSystem plus every appearance in use, emitted only when a non-zero appearance is present (matching `actool`).
    let used_appearances: BTreeSet<u16> = renditions.iter().map(|r| r.key.appearance).collect();
    let appearance_table: &[(u16, &str)] = if canonical_platform == "macosx" {
        &MACOS_APPEARANCE_NAMES
    } else {
        &APPEARANCE_NAMES
    };
    if let Some(unknown) = used_appearances
        .iter()
        .find(|a| !appearance_table.iter().any(|(id, _)| id == *a))
    {
        bail!("internal error: rendition uses unnamed appearance id {unknown}");
    }
    let emit_appearances =
        canonical_platform != "macosx" || used_appearances.iter().any(|&id| id != 0);
    if emit_appearances {
        let mut appearance_entries = Vec::new();
        for &(id, name) in appearance_table {
            if id == 0 || used_appearances.contains(&id) {
                appearance_entries.push((name.as_bytes().to_vec(), id.to_le_bytes().to_vec()));
            }
        }
        let appearance_idx = bom.add_tree(appearance_entries, 4096);
        bom.add_var("APPEARANCEKEYS", appearance_idx);
    }

    // 5. LOCALIZATIONKEYS B+Tree (only when localized renditions exist).
    if !locales.is_empty() {
        let entries: Vec<(Vec<u8>, Vec<u8>)> = locales
            .iter()
            .map(|(name, id)| (name.as_bytes().to_vec(), id.to_le_bytes().to_vec()))
            .collect();
        let idx = bom.add_tree(entries, 4096);
        bom.add_var("LOCALIZATIONKEYS", idx);
    }

    // 6. KEYFORMAT (`tmfk`)
    let mut keyformat = Vec::with_capacity(12 + attrs.len() * 4);
    keyformat.extend_from_slice(b"tmfk");
    keyformat.extend_from_slice(&0u32.to_le_bytes());
    keyformat.extend_from_slice(&(attrs.len() as u32).to_le_bytes());
    for &attr in &attrs {
        keyformat.extend_from_slice(&attr.to_le_bytes());
    }
    let keyformat_idx = bom.add_block(keyformat);
    bom.add_var("KEYFORMAT", keyformat_idx);

    // 7. EXTENDED_METADATA (`META`, 1028B)
    let mut meta = Vec::with_capacity(1028);
    meta.extend_from_slice(b"META");
    let write_meta_str = |dst: &mut Vec<u8>, s: &str| {
        let mut buf = [0u8; 256];
        let b = s.as_bytes();
        let n = b.len().min(255);
        buf[..n].copy_from_slice(&b[..n]);
        dst.extend_from_slice(&buf);
    };
    write_meta_str(&mut meta, "");
    write_meta_str(&mut meta, min_deployment_target);
    write_meta_str(&mut meta, canonical_platform);
    write_meta_str(&mut meta, &authoring_tool());
    debug_assert_eq!(meta.len(), 1028);
    let meta_idx = bom.add_block(meta);
    bom.add_var("EXTENDED_METADATA", meta_idx);

    // 8. BITMAPKEYS (`CUIRenditionKeyAttributeIndex` per-identifier bitmasks). Like `actool`,
    // Appearance(7) / Element(1) / Part(2) / Identifier(17) are "any" (all bits); localizations set bit 1.
    let attr_len = attrs.len();
    let default_mask = || -> Vec<u32> {
        attrs
            .iter()
            .map(|&a| {
                if matches!(a, 7 | 1 | 2 | 17) {
                    0xffff_ffff
                } else {
                    0
                }
            })
            .collect()
    };
    let mut masks_by_ident: BTreeMap<u16, Vec<u32>> = BTreeMap::new();
    for f in facets.values() {
        masks_by_ident.insert(f.identifier, default_mask());
    }
    for r in renditions {
        let ident = r.key.identifier;
        let slots = r.encoded_slots(&attrs);
        let mask = masks_by_ident.entry(ident).or_insert_with(default_mask);
        for (i, &attr) in attrs.iter().enumerate() {
            if matches!(attr, 7 | 1 | 2 | 17) {
                continue;
            }
            let v = slots[i];
            mask[i] |= if attr == 13 {
                1u32 << (v != 0) as u32
            } else if v < 32 {
                1u32 << v
            } else {
                0xffff_ffff
            };
        }
    }
    let payload_len_u32 = ((1 + attr_len) * 4) as u32;
    let mut bitmapkey_entries: Vec<(u32, Vec<u8>)> = Vec::with_capacity(masks_by_ident.len());
    for (ident, mask) in masks_by_ident {
        let mut val = Vec::with_capacity(16 + attr_len * 4);
        val.extend_from_slice(&1u32.to_le_bytes()); // version = 1
        val.extend_from_slice(&0u32.to_le_bytes()); // flags = 0
        val.extend_from_slice(&payload_len_u32.to_le_bytes());
        val.extend_from_slice(&(attr_len as u32).to_le_bytes());
        for &m in &mask {
            val.extend_from_slice(&m.to_le_bytes());
        }
        bitmapkey_entries.push((ident as u32, val));
    }
    let bitmapkeys_idx = bom.add_inline_u32_tree(bitmapkey_entries, 1024);
    bom.add_var("BITMAPKEYS", bitmapkeys_idx);

    bom.finish()
}
