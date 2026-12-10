use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::Path;

use super::read_contents_json_if_regular;
use super::rendition::{
    build_istc_block, describe_appearances, macos_idiom_priority, parse_appearance_id,
    parse_size_class_id, resolve_entry_idiom, write_tlv, AppearanceSpec, BuiltRendition,
    PlatformIdiom, RenditionKey, PART_COLOR,
};

#[derive(Debug, Default, Deserialize)]
struct ColorSetContents {
    #[serde(default)]
    colors: Vec<ColorEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct ColorEntry {
    #[serde(default)]
    idiom: Option<String>,
    #[serde(default, rename = "width-class")]
    width_class: Option<String>,
    #[serde(default, rename = "height-class")]
    height_class: Option<String>,
    #[serde(default)]
    appearances: Vec<AppearanceSpec>,
    #[serde(default)]
    color: Option<ColorSpec>,
}

#[derive(Debug, Default, Deserialize)]
struct ColorSpec {
    #[serde(default, rename = "color-space")]
    color_space: Option<String>,
    #[serde(default)]
    components: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    reference: Option<String>,
}

fn parse_color_component(
    val: &serde_json::Value,
    is_alpha: bool,
    allow_extended: bool,
) -> Result<f64> {
    match val {
        serde_json::Value::Number(n) => {
            let v = n
                .as_f64()
                .ok_or_else(|| anyhow::anyhow!("invalid numeric color component"))?;
            if !is_alpha && n.is_i64() && v > 1.0 {
                Ok(v / 255.0)
            } else {
                Ok(v)
            }
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex_str) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                let byte = u32::from_str_radix(hex_str, 16)
                    .with_context(|| format!("invalid hex color component '{trimmed}'"))?;
                return Ok(byte as f64 / 255.0);
            }
            let v: f64 = trimmed
                .parse()
                .with_context(|| format!("invalid color component '{trimmed}'"))?;
            // `actool` reads a component string without a decimal point as an 8-bit integer
            // ("1" = 1/255), for alpha as well.
            let integer = !trimmed.contains(['.', 'e', 'E']);
            if integer || (!is_alpha && !allow_extended && v > 1.0) {
                Ok(v / 255.0)
            } else {
                Ok(v)
            }
        }
        _ => bail!("unsupported JSON value for color component"),
    }
}

fn parse_hex_rgb_string(hex_str: &str) -> Result<(f64, f64, f64, f64)> {
    let h = hex_str.trim().trim_start_matches('#');
    match h.len() {
        6 => {
            let r = u8::from_str_radix(&h[0..2], 16)? as f64 / 255.0;
            let g = u8::from_str_radix(&h[2..4], 16)? as f64 / 255.0;
            let b = u8::from_str_radix(&h[4..6], 16)? as f64 / 255.0;
            Ok((r, g, b, 1.0))
        }
        8 => {
            let r = u8::from_str_radix(&h[0..2], 16)? as f64 / 255.0;
            let g = u8::from_str_radix(&h[2..4], 16)? as f64 / 255.0;
            let b = u8::from_str_radix(&h[4..6], 16)? as f64 / 255.0;
            let a = u8::from_str_radix(&h[6..8], 16)? as f64 / 255.0;
            Ok((r, g, b, a))
        }
        _ => bail!("invalid hex color string '{hex_str}'"),
    }
}

pub(super) fn compile_colorset(
    set_dir: &Path,
    logical_name: &str,
    name_id: u16,
    canonical_platform: &str,
    unsupported: &mut Vec<String>,
) -> Result<Vec<BuiltRendition>> {
    let Some((contents_path, contents_bytes)) = read_contents_json_if_regular(set_dir)? else {
        return Ok(Vec::new());
    };
    let contents: ColorSetContents = serde_json::from_slice(&contents_bytes)
        .with_context(|| format!("parsing {}", contents_path.display()))?;

    let mut entries: Vec<&ColorEntry> = contents.colors.iter().collect();
    if canonical_platform == "macosx" {
        entries.sort_by_key(|e| macos_idiom_priority(e.idiom.as_deref(), canonical_platform));
    }

    let mut out = Vec::new();
    for entry in entries {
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
        let Some(ref spec) = entry.color else {
            continue;
        };
        // Note: Xcode's `actool` filters colorset entries by `entry.idiom` (above), NOT by
        // `color.platform`: `"idiom": "universal"` with `"color": {"platform": "osx", "reference":
        // "systemBlueColor"}` is compiled into iOS `Assets.car` using the target platform's system
        // color table, while genuinely unsupported cross-platform references (e.g. macOS-only
        // `windowBackgroundColor` on iOS) return `None` from `resolve_system_color` below and fail
        // closed via `unsupported` rather than being silently dropped.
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

        let payload = if let Some(ref comps) = spec.components {
            let cs_str = spec
                .color_space
                .as_deref()
                .unwrap_or("srgb")
                .trim()
                .to_ascii_lowercase();
            let (color_space_id, allow_extended) = match cs_str.as_str() {
                "display-p3" | "p3" => (3u32, false),
                "extended-srgb" => (4u32, true),
                "extended-linear-srgb" => (5u32, true),
                _ => (1u32, false),
            };

            let (r, g, b, a) = if let Some(serde_json::Value::String(hex_all)) = comps.get("hex") {
                parse_hex_rgb_string(hex_all)?
            } else if let Some(white_val) = comps.get("white") {
                let w = parse_color_component(white_val, false, allow_extended)?;
                let a = comps
                    .get("alpha")
                    .map(|v| parse_color_component(v, true, true))
                    .transpose()?
                    .unwrap_or(1.0);
                (w, w, w, a)
            } else {
                let parse_chan = |key: &str| -> Result<f64> {
                    match comps.get(key) {
                        Some(val) => parse_color_component(val, false, allow_extended),
                        None => Ok(0.0),
                    }
                };
                let r = parse_chan("red")?;
                let g = parse_chan("green")?;
                let b = parse_chan("blue")?;
                let a = comps
                    .get("alpha")
                    .map(|v| parse_color_component(v, true, true))
                    .transpose()?
                    .unwrap_or(1.0);
                (r, g, b, a)
            };

            // RLOC payload (48B LE): *b"RLOC", 1u32, color_space_id: u32, 4u32, r: f64, g: f64, b: f64, a: f64
            let mut payload = Vec::with_capacity(48);
            payload.extend_from_slice(b"RLOC");
            payload.extend_from_slice(&1u32.to_le_bytes());
            payload.extend_from_slice(&color_space_id.to_le_bytes());
            payload.extend_from_slice(&4u32.to_le_bytes());
            for c in [r, g, b, a] {
                payload.extend_from_slice(&c.to_le_bytes());
            }
            payload
        } else if let Some(ref reference) = spec.reference {
            let Some(resolved) = crate::system_colors::resolve_system_color(
                canonical_platform,
                reference,
                appearance,
            ) else {
                unsupported.push(format!(
                    "{logical_name}: system color reference '{reference}' is not supported; left out"
                ));
                continue;
            };
            // System color RLOC payload:
            //   *b"RLOC", 1u32, (color_space_id | 0x100): u32, component_count: u32, components[..],
            //   *b"RLOC", 1u32, name.len() as u32, name.as_bytes()
            let name_bytes = reference.as_bytes();
            let mut payload =
                Vec::with_capacity(16 + resolved.component_count * 8 + 12 + name_bytes.len());
            payload.extend_from_slice(b"RLOC");
            payload.extend_from_slice(&1u32.to_le_bytes());
            payload.extend_from_slice(&(resolved.color_space_id | 0x100u32).to_le_bytes());
            payload.extend_from_slice(&(resolved.component_count as u32).to_le_bytes());
            for &c in &resolved.components[..resolved.component_count] {
                payload.extend_from_slice(&c.to_le_bytes());
            }
            payload.extend_from_slice(b"RLOC");
            payload.extend_from_slice(&1u32.to_le_bytes());
            payload.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
            payload.extend_from_slice(name_bytes);
            payload
        } else {
            unsupported.push(format!(
                "{logical_name}: color entry without components is not supported; left out"
            ));
            continue;
        };

        let mut tlvs = Vec::with_capacity(28);
        let mut blend = Vec::with_capacity(8);
        blend.extend_from_slice(&0u32.to_le_bytes());
        blend.extend_from_slice(&0.0f32.to_le_bytes());
        write_tlv(&mut tlvs, 0x03ec, &blend);
        write_tlv(&mut tlvs, 0x03ee, &1u32.to_le_bytes());

        let istc = build_istc_block(0, 0, 0, 0, [0u8; 4], 0, 1009, logical_name, &tlvs, &payload);
        let key = RenditionKey {
            appearance,
            idiom,
            size_class_h,
            size_class_v,
            ..RenditionKey::new(name_id, PART_COLOR, 1)
        };
        out.push(BuiltRendition::new(key, istc));
    }
    Ok(out)
}

#[cfg(test)]
mod colorspace_tests {
    use crate::{compile_xcassets, inspect_car_bytes, CompileXcassetsOptions};
    use std::fs;

    #[test]
    fn extended_linear_srgb_encodes_color_space_id_5() {
        let td = tempfile::tempdir().unwrap();
        let catalog = td.path().join("Assets.xcassets");
        fs::create_dir_all(&catalog).unwrap();
        fs::write(
            catalog.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();

        for (name, space) in [
            ("ExtSRGB", "extended-srgb"),
            ("ExtLinearSRGB", "extended-linear-srgb"),
        ] {
            let cs = catalog.join(format!("{name}.colorset"));
            fs::create_dir_all(&cs).unwrap();
            fs::write(
                cs.join("Contents.json"),
                format!(
                    r#"{{"colors":[{{"idiom":"universal","color":{{"color-space":"{space}","components":{{"red":"1.250","green":"0.500","blue":"-0.100","alpha":"1.000"}}}}}}],"info":{{"author":"xcode","version":1}}}}"#
                ),
            )
            .unwrap();
        }

        let out = td.path().join("out");
        let compiled =
            compile_xcassets(&catalog, &out, &CompileXcassetsOptions::ios("17.0")).unwrap();
        let report = inspect_car_bytes(&compiled.car_bytes).unwrap();

        let ext = report
            .renditions
            .iter()
            .find(|r| r.name == "ExtSRGB")
            .expect("ExtSRGB rendition");
        assert_eq!(ext.color_space, "extended-srgb");

        let ext_lin = report
            .renditions
            .iter()
            .find(|r| r.name == "ExtLinearSRGB")
            .expect("ExtLinearSRGB rendition");
        assert_eq!(ext_lin.color_space, "extended-linear-srgb");
    }
}
