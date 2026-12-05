use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::Path;

use super::rendition::{
    build_istc_block, describe_appearances, encode_dwar_payload, entry_platform_matches,
    macos_idiom_priority, parse_appearance_id, parse_size_class_id, resolve_entry_idiom, write_tlv,
    AppearanceSpec, BuiltRendition, PlatformIdiom, RenditionKey, PART_REGULAR,
};
use super::{read_contents_json_if_regular, resolve_confined_asset_file};

#[derive(Debug, Default, Deserialize)]
struct DataSetContents {
    #[serde(default)]
    data: Vec<DataEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct DataEntry {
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
    #[serde(default, rename = "universal-type-identifier")]
    uti: Option<String>,
    #[serde(default)]
    appearances: Vec<AppearanceSpec>,
}

fn infer_uti_for_filename(filename: &str) -> &'static str {
    match Path::new(filename)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "json" => "public.json",
        "plist" => "com.apple.property-list",
        "xml" => "public.xml",
        "txt" | "md" => "public.plain-text",
        _ => "public.data",
    }
}

pub(super) fn compile_dataset(
    set_dir: &Path,
    logical_name: &str,
    name_id: u16,
    canonical_platform: &str,
    unsupported: &mut Vec<String>,
) -> Result<Vec<BuiltRendition>> {
    let Some((contents_path, contents_bytes)) = read_contents_json_if_regular(set_dir)? else {
        return Ok(Vec::new());
    };
    let contents: DataSetContents = serde_json::from_slice(&contents_bytes)
        .with_context(|| format!("parsing {}", contents_path.display()))?;

    let mut entries: Vec<&DataEntry> = contents.data.iter().collect();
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
        let raw_bytes =
            fs::read(&file_path).with_context(|| format!("reading {}", file_path.display()))?;
        let uti = entry
            .uti
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| infer_uti_for_filename(filename));

        let mut tlvs = Vec::with_capacity(64);
        let mut blend = Vec::with_capacity(8);
        blend.extend_from_slice(&0u32.to_le_bytes());
        blend.extend_from_slice(&1.0f32.to_le_bytes());
        write_tlv(&mut tlvs, 0x03ec, &blend);

        // 0x03ed UTI: padded_cstr_len: u32, 0u32, cstr_nul_padded_to_4
        let cstr_with_nul_len = uti.len() + 1;
        let padded_cstr_len = (cstr_with_nul_len + 3) & !3;
        let mut uti_tlv = Vec::with_capacity(8 + padded_cstr_len);
        uti_tlv.extend_from_slice(&(padded_cstr_len as u32).to_le_bytes());
        uti_tlv.extend_from_slice(&0u32.to_le_bytes());
        uti_tlv.extend_from_slice(uti.as_bytes());
        uti_tlv.resize(8 + padded_cstr_len, 0);
        write_tlv(&mut tlvs, 0x03ed, &uti_tlv);

        write_tlv(&mut tlvs, 0x03ee, &1u32.to_le_bytes());

        let payload = encode_dwar_payload(&raw_bytes);
        let istc = build_istc_block(
            0,
            0,
            0,
            100,
            *b"ATAD",
            0,
            1000,
            "CoreStructuredImage",
            &tlvs,
            &payload,
        );
        let key = RenditionKey {
            appearance,
            idiom,
            size_class_h,
            size_class_v,
            ..RenditionKey::new(name_id, PART_REGULAR, 1)
        };
        out.push(BuiltRendition::new(key, istc));
    }
    Ok(out)
}
