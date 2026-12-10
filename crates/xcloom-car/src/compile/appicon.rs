use anyhow::{Context, Result};
use plist::{Dictionary, Value as PlistValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::bitmap::{
    bitmap_istc, decode_png_rgba8, downsample_rgba_bilinear, encode_png_rgba8_file,
    sniff_image_format, Bitmap, DecodedRgbaImage, SniffedImageFormat,
};
use super::imageset::ImageSetContents;
use super::rendition::{
    build_istc_block, describe_appearances, entry_platform_matches, parse_appearance_id,
    parse_scale, resolve_entry_idiom, write_tlv, BuiltRendition, PlatformIdiom, RenditionKey,
    PART_ICON_IMAGE, PART_MULTISIZE_DESCRIPTOR,
};
use super::{read_contents_json_if_regular, resolve_confined_asset_file};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AppIconRole {
    Primary,
    Alternate,
    RenditionsOnly,
}

pub(super) struct AppIconCompileOutput {
    pub(super) renditions: Vec<BuiltRendition>,
    pub(super) loose_files: Vec<PathBuf>,
    pub(super) partial_plist: Dictionary,
}

fn parse_point_size(size_str: Option<&str>) -> Option<(u32, u32)> {
    let s = size_str?;
    let (w_s, h_s) = s.split_once('x')?;
    let w = w_s.trim().parse::<f64>().ok()?.round() as u32;
    let h = h_s.trim().parse::<f64>().ok()?.round() as u32;
    if w > 0 && h > 0 {
        Some((w, h))
    } else {
        None
    }
}

fn build_sism_rendition(
    logical_name: &str,
    name_id: u16,
    idiom: u16,
    sizes: &[(u32, u32, u16)], // (point_w, point_h, icon_index)
) -> BuiltRendition {
    let mut payload = Vec::with_capacity(8 + sizes.len() * 12);
    payload.extend_from_slice(b"SISM");
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&(sizes.len() as u32).to_le_bytes());
    for &(pw, ph, idx) in sizes {
        payload.extend_from_slice(&pw.to_le_bytes());
        payload.extend_from_slice(&ph.to_le_bytes());
        payload.extend_from_slice(&(idx as u32).to_le_bytes());
    }

    let mut tlvs = Vec::with_capacity(28);
    let mut blend = Vec::with_capacity(8);
    blend.extend_from_slice(&0u32.to_le_bytes());
    blend.extend_from_slice(&0.0f32.to_le_bytes());
    write_tlv(&mut tlvs, 0x03ec, &blend);
    write_tlv(&mut tlvs, 0x03ee, &1u32.to_le_bytes());

    let istc = build_istc_block(0, 0, 0, 0, [0u8; 4], 0, 1010, logical_name, &tlvs, &payload);
    BuiltRendition::new(
        RenditionKey {
            idiom,
            ..RenditionKey::new(name_id, PART_MULTISIZE_DESCRIPTOR, 1)
        },
        istc,
    )
}

#[allow(clippy::too_many_arguments)]
fn icon_rendition(
    bitmap: &Bitmap,
    name_id: u16,
    appearance: u16,
    idiom: u16,
    scale: u16,
    icon_index: u16,
    layout: u16,
    name: &str,
) -> BuiltRendition {
    let (w, h) = (bitmap.width, bitmap.height);
    let istc = bitmap_istc(
        bitmap,
        0,
        scale,
        layout,
        name,
        &[[0, 0, w, h]],
        [0, 0, 0, 0, w, h],
    );
    let key = RenditionKey {
        appearance,
        idiom,
        dim2: icon_index,
        ..RenditionKey::new(name_id, PART_ICON_IMAGE, scale)
    };
    BuiltRendition::new(key, istc)
}

fn ios_icon_partial_plist(logical_name: &str, leaf_icon_name: &str) -> Dictionary {
    let mut partial_plist = Dictionary::new();
    let mut phone_primary = Dictionary::new();
    phone_primary.insert(
        "CFBundleIconFiles".to_string(),
        PlistValue::Array(vec![PlistValue::String(format!("{leaf_icon_name}60x60"))]),
    );
    phone_primary.insert(
        "CFBundleIconName".to_string(),
        PlistValue::String(logical_name.to_string()),
    );
    let mut phone_icons = Dictionary::new();
    phone_icons.insert(
        "CFBundlePrimaryIcon".to_string(),
        PlistValue::Dictionary(phone_primary),
    );
    partial_plist.insert(
        "CFBundleIcons".to_string(),
        PlistValue::Dictionary(phone_icons),
    );

    let mut pad_primary = Dictionary::new();
    pad_primary.insert(
        "CFBundleIconFiles".to_string(),
        PlistValue::Array(vec![
            PlistValue::String(format!("{leaf_icon_name}60x60")),
            PlistValue::String(format!("{leaf_icon_name}76x76")),
        ]),
    );
    pad_primary.insert(
        "CFBundleIconName".to_string(),
        PlistValue::String(logical_name.to_string()),
    );
    let mut pad_icons = Dictionary::new();
    pad_icons.insert(
        "CFBundlePrimaryIcon".to_string(),
        PlistValue::Dictionary(pad_primary),
    );
    partial_plist.insert(
        "CFBundleIcons~ipad".to_string(),
        PlistValue::Dictionary(pad_icons),
    );
    partial_plist
}

fn ios_alternate_icon_partial_plist(logical_name: &str) -> Dictionary {
    let mut partial_plist = Dictionary::new();
    let make_icons_dict = || {
        let mut entry = Dictionary::new();
        entry.insert(
            "CFBundleIconName".to_string(),
            PlistValue::String(logical_name.to_string()),
        );
        let mut alternates = Dictionary::new();
        alternates.insert(logical_name.to_string(), PlistValue::Dictionary(entry));
        let mut icons = Dictionary::new();
        icons.insert(
            "CFBundleAlternateIcons".to_string(),
            PlistValue::Dictionary(alternates),
        );
        PlistValue::Dictionary(icons)
    };
    partial_plist.insert("CFBundleIcons".to_string(), make_icons_dict());
    partial_plist.insert("CFBundleIcons~ipad".to_string(), make_icons_dict());
    partial_plist
}

pub(super) fn compile_appiconset(
    set_dir: &Path,
    logical_name: &str,
    name_id: u16,
    canonical_platform: &str,
    role: AppIconRole,
    out_dir: &Path,
    unsupported: &mut Vec<String>,
) -> Result<AppIconCompileOutput> {
    let Some((contents_path, contents_bytes)) = read_contents_json_if_regular(set_dir)? else {
        return Ok(AppIconCompileOutput {
            renditions: Vec::new(),
            loose_files: Vec::new(),
            partial_plist: Dictionary::new(),
        });
    };
    let contents: ImageSetContents = serde_json::from_slice(&contents_bytes)
        .with_context(|| format!("parsing {}", contents_path.display()))?;

    struct SourceIcon {
        filename: String,
        idiom: u16,
        scale: u16,
        pt_size: (u32, u32),
        img: DecodedRgbaImage,
        appearance: u16,
    }

    let mut sources = Vec::new();
    for entry in &contents.images {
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
        let Some(appearance) = parse_appearance_id(&entry.appearances, canonical_platform)
            .filter(|a| matches!(a, 0 | 1 | 10))
        else {
            unsupported.push(format!(
                "{logical_name}: {filename}: app icon appearance [{}] is not encoded; left out",
                describe_appearances(&entry.appearances)
            ));
            continue;
        };
        let file_path = resolve_confined_asset_file(set_dir, filename, &contents_path)?;
        let raw_bytes =
            fs::read(&file_path).with_context(|| format!("reading {}", file_path.display()))?;
        let ext = file_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let sniffed = sniff_image_format(&raw_bytes, &ext);
        match sniffed {
            SniffedImageFormat::Webp => {
                unsupported.push(format!(
                    "{logical_name}: {filename}: WebP app icon payload (RIFF/WEBP) is not supported without a WebP decoder dependency; left out"
                ));
                continue;
            }
            SniffedImageFormat::Heif => {
                unsupported.push(format!(
                    "{logical_name}: {filename}: HEIC/HEIF app icon payload is not supported without a HEIF decoder dependency; left out"
                ));
                continue;
            }
            SniffedImageFormat::Jpeg => {
                unsupported.push(format!(
                    "{logical_name}: {filename}: JPEG app icon payload cannot be raster-decoded to match Apple ImageIO; convert app icon to PNG; left out"
                ));
                continue;
            }
            _ => {}
        }
        if ext == "jpg" || ext == "jpeg" {
            unsupported.push(format!(
                "{logical_name}: {filename}: JPEG-extension app icon encoding (GEPJ) is not encoded by the ARGB app icon pipeline; left out"
            ));
            continue;
        }
        let img = decode_png_rgba8(&raw_bytes, entry.display_gamut.as_deref())
            .with_context(|| format!("decoding app icon PNG {}", file_path.display()))?;
        let scale = parse_scale(entry.scale.as_deref(), Some(filename));
        let pt_size = parse_point_size(entry.size.as_deref()).unwrap_or((
            (img.width / (scale as u32)).max(1),
            (img.height / (scale as u32)).max(1),
        ));
        sources.push(SourceIcon {
            filename: filename.clone(),
            idiom,
            scale,
            pt_size,
            img,
            appearance,
        });
    }

    if sources.is_empty() {
        return Ok(AppIconCompileOutput {
            renditions: Vec::new(),
            loose_files: Vec::new(),
            partial_plist: Dictionary::new(),
        });
    }

    // Pick largest light/any source (typically 1024x1024) as master for synthesizing missing standard slots.
    let master_idx = sources
        .iter()
        .enumerate()
        .filter(|(_, s)| s.appearance == 0)
        .max_by_key(|(_, s)| (s.img.width as u64) * (s.img.height as u64))
        .map(|(i, _)| i)
        .unwrap_or(0);

    let mut renditions = Vec::new();
    let mut loose_files = Vec::new();
    let mut partial_plist = Dictionary::new();
    let leaf_icon_name = logical_name
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(logical_name)
        .to_string();

    // Write the two loose home-screen PNGs `actool` emits for iOS deployment targets >= 11.
    let write_loose = |master: &DecodedRgbaImage, loose_files: &mut Vec<PathBuf>| -> Result<()> {
        for (fname, px) in [
            (format!("{leaf_icon_name}60x60@2x.png"), 120u32),
            (format!("{leaf_icon_name}76x76@2x~ipad.png"), 152u32),
        ] {
            let path = out_dir.join(fname);
            let rgba = downsample_rgba_bilinear(&master.rgba, master.width, master.height, px, px);
            encode_png_rgba8_file(&path, px, px, &rgba)?;
            loose_files.push(path);
        }
        Ok(())
    };

    let single_size_ios = canonical_platform == "ios"
        && sources
            .iter()
            .all(|s| s.pt_size == (1024, 1024) && s.idiom == 0 && s.scale == 1);

    if matches!(canonical_platform, "watchos" | "macosx") {
        // watchOS (idiom 5) and macOS (idiom 0, accepting source idiom 6) compile all app icons
        // directly into `Assets.car` without emitting loose iOS `AppIcon60x60@2x.png` files.
        let (accept_idiom, out_idiom) = if canonical_platform == "watchos" {
            (5u16, 5u16)
        } else {
            (6u16, 0u16)
        };
        let mut sism_sizes = Vec::new();
        let mut seen_pt = BTreeMap::new();
        for src in &sources {
            if src.idiom != 0 && src.idiom != accept_idiom {
                continue;
            }
            let idx = *seen_pt.entry(src.pt_size).or_insert_with(|| {
                let next = (sism_sizes.len() + 1) as u16;
                sism_sizes.push((src.pt_size.0, src.pt_size.1, next));
                next
            });
            let bitmap = Bitmap::from_straight(&src.img);
            renditions.push(icon_rendition(
                &bitmap,
                name_id,
                src.appearance,
                out_idiom,
                src.scale,
                idx,
                12,
                &src.filename,
            ));
        }
        if !sism_sizes.is_empty() {
            renditions.push(build_sism_rendition(
                logical_name,
                name_id,
                out_idiom,
                &sism_sizes,
            ));
        }
        if role == AppIconRole::Primary {
            if canonical_platform == "watchos" {
                let mut primary = Dictionary::new();
                primary.insert(
                    "CFBundleIconName".to_string(),
                    PlistValue::String(logical_name.to_string()),
                );
                let mut icons = Dictionary::new();
                icons.insert(
                    "CFBundlePrimaryIcon".to_string(),
                    PlistValue::Dictionary(primary),
                );
                partial_plist.insert("CFBundleIcons".to_string(), PlistValue::Dictionary(icons));
            } else {
                partial_plist.insert(
                    "CFBundleIconName".to_string(),
                    PlistValue::String(logical_name.to_string()),
                );
            }
        }
    } else if single_size_ios {
        // Xcode 15+ single-size icon: one 1024 pt master per appearance (any / dark / tinted),
        // listed once per device idiom; CoreUI scales it down at runtime.
        if !sources.iter().any(|s| s.appearance == 0) {
            unsupported.push(format!(
                "{logical_name}: single-size app icon has no default (any appearance) image; left out"
            ));
            return Ok(AppIconCompileOutput {
                renditions,
                loose_files,
                partial_plist,
            });
        }
        for idiom in [1u16, 2] {
            renditions.push(build_sism_rendition(
                logical_name,
                name_id,
                idiom,
                &[(1024, 1024, 1)],
            ));
            for src in &sources {
                let bitmap = Bitmap::from_straight(&src.img);
                renditions.push(icon_rendition(
                    &bitmap,
                    name_id,
                    src.appearance,
                    idiom,
                    1,
                    1,
                    12,
                    &src.filename,
                ));
            }
        }
        if role == AppIconRole::Primary {
            write_loose(&sources[master_idx].img, &mut loose_files)?;
            partial_plist = ios_icon_partial_plist(logical_name, &leaf_icon_name);
        } else if role == AppIconRole::Alternate {
            partial_plist = ios_alternate_icon_partial_plist(logical_name);
        }
    } else {
        // Per-size (pre-Xcode 15) iOS icon sets.
        for src in sources.iter().filter(|s| s.appearance != 0) {
            unsupported.push(format!(
                "{logical_name}: {}: dark / tinted variants are only encoded for single-size (1024 pt) app icons; left out",
                src.filename
            ));
        }
        let resolve_icon = |target_px: u32, preferred_idiom: u16| -> DecodedRgbaImage {
            if let Some(exact) = sources.iter().find(|s| {
                s.appearance == 0
                    && s.img.width == target_px
                    && s.img.height == target_px
                    && (s.idiom == preferred_idiom || s.idiom == 0)
            }) {
                return DecodedRgbaImage {
                    width: exact.img.width,
                    height: exact.img.height,
                    rgba: exact.img.rgba.clone(),
                    is_opaque: exact.img.is_opaque,
                    color_space_id: exact.img.color_space_id,
                };
            }
            let master = &sources[master_idx].img;
            let resized = downsample_rgba_bilinear(
                &master.rgba,
                master.width,
                master.height,
                target_px,
                target_px,
            );
            let is_opaque = resized.as_chunks::<4>().0.iter().all(|px| px[3] == 255);
            DecodedRgbaImage {
                width: target_px,
                height: target_px,
                rgba: resized,
                is_opaque,
                color_space_id: master.color_space_id,
            }
        };
        let img_120 = Bitmap::from_straight(&resolve_icon(120, 1));
        let img_180 = Bitmap::from_straight(&resolve_icon(180, 1));
        let img_152 = Bitmap::from_straight(&resolve_icon(152, 2));
        let img_1024 = Bitmap::from_straight(&resolve_icon(1024, 1));
        if role == AppIconRole::Primary {
            write_loose(&sources[master_idx].img, &mut loose_files)?;
        }
        let master_name = sources[master_idx].filename.clone();

        // Phone (idiom = 1): index 1 = 60x60 (@2x, @3x), index 2 = 1024x1024 (@1x)
        renditions.push(build_sism_rendition(
            logical_name,
            name_id,
            1,
            &[(60, 60, 1), (1024, 1024, 2)],
        ));
        renditions.push(icon_rendition(
            &img_120,
            name_id,
            0,
            1,
            2,
            1,
            12,
            &format!("{leaf_icon_name}60x60@2x.png"),
        ));
        renditions.push(icon_rendition(
            &img_180,
            name_id,
            0,
            1,
            3,
            1,
            12,
            &format!("{leaf_icon_name}60x60@3x.png"),
        ));
        renditions.push(icon_rendition(
            &img_1024,
            name_id,
            0,
            1,
            1,
            2,
            12,
            &master_name,
        ));
        // Pad (idiom = 2): index 1 = 76x76 (@2x), index 2 = 1024x1024 (@1x)
        renditions.push(build_sism_rendition(
            logical_name,
            name_id,
            2,
            &[(76, 76, 1), (1024, 1024, 2)],
        ));
        renditions.push(icon_rendition(
            &img_152,
            name_id,
            0,
            2,
            2,
            1,
            12,
            &format!("{leaf_icon_name}76x76@2x~ipad.png"),
        ));
        renditions.push(icon_rendition(
            &img_1024,
            name_id,
            0,
            2,
            1,
            2,
            12,
            &master_name,
        ));

        if role == AppIconRole::Primary {
            partial_plist = ios_icon_partial_plist(logical_name, &leaf_icon_name);
        } else if role == AppIconRole::Alternate {
            partial_plist = ios_alternate_icon_partial_plist(logical_name);
        }
    }

    Ok(AppIconCompileOutput {
        renditions,
        loose_files,
        partial_plist,
    })
}

#[cfg(test)]
mod alternate_icon_tests {
    use crate::{
        compile_xcassets_multi_with_alternate_icons, inspect_car_bytes, merge_partial_info_plist,
        CompileXcassetsOptions,
    };
    use plist::{Dictionary, Value as PlistValue};
    use std::fs;
    use std::path::Path;

    fn write_solid_png(path: &Path, size: u32, rgba: [u8; 4]) {
        let mut buf = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut buf, size, size);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            let pixels = rgba.repeat((size * size) as usize);
            w.write_image_data(&pixels).unwrap();
        }
        fs::write(path, buf).unwrap();
    }

    fn write_single_size_appiconset(catalog: &Path, name: &str, rgba: [u8; 4]) {
        let dir = catalog.join(format!("{name}.appiconset"));
        fs::create_dir_all(&dir).unwrap();
        write_solid_png(&dir.join("icon.png"), 64, rgba);
        fs::write(
            dir.join("Contents.json"),
            r#"{"images":[{"filename":"icon.png","idiom":"universal","platform":"ios","size":"1024x1024"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
    }

    #[test]
    fn compiles_alternate_app_icons_and_merges_cfbundle_alternate_icons_plist() {
        let td = tempfile::tempdir().unwrap();
        let catalog = td.path().join("Assets.xcassets");
        fs::create_dir_all(&catalog).unwrap();
        fs::write(
            catalog.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        write_single_size_appiconset(&catalog, "AppIcon", [10, 20, 220, 255]);
        write_single_size_appiconset(&catalog, "AltDark", [20, 20, 20, 255]);
        write_single_size_appiconset(&catalog, "AltGold", [230, 180, 30, 255]);

        let opts = CompileXcassetsOptions::ios("17.0");

        // 1. include_all_app_icons = true includes both AltDark and AltGold.
        let out_all = td.path().join("out-all");
        let compiled_all = compile_xcassets_multi_with_alternate_icons(
            std::slice::from_ref(&catalog),
            &out_all,
            &opts,
            false,
            true,
            &[],
        )
        .unwrap();
        // Only primary icon emits loose home-screen PNGs.
        assert_eq!(compiled_all.generated_files.len(), 2);
        assert!(out_all.join("AppIcon60x60@2x.png").is_file());
        assert!(!out_all.join("AltDark60x60@2x.png").exists());

        for key in ["CFBundleIcons", "CFBundleIcons~ipad"] {
            let icons = compiled_all
                .partial_info_plist
                .get(key)
                .and_then(PlistValue::as_dictionary)
                .unwrap_or_else(|| panic!("missing {key}"));
            assert!(icons.contains_key("CFBundlePrimaryIcon"));
            let alts = icons
                .get("CFBundleAlternateIcons")
                .and_then(PlistValue::as_dictionary)
                .expect("missing CFBundleAlternateIcons");
            for alt_name in ["AltDark", "AltGold"] {
                let entry = alts
                    .get(alt_name)
                    .and_then(PlistValue::as_dictionary)
                    .unwrap_or_else(|| panic!("missing {alt_name} in {key}"));
                assert_eq!(
                    entry
                        .get("CFBundleIconName")
                        .and_then(PlistValue::as_string),
                    Some(alt_name)
                );
            }
        }

        // Assets.car contains renditions for primary and both alternates.
        let report = inspect_car_bytes(&compiled_all.car_bytes).unwrap();
        for name in ["AppIcon", "AltDark", "AltGold"] {
            assert!(
                report.renditions.iter().any(|r| r.name == name),
                "Assets.car should contain rendition for {name}"
            );
        }

        // 2. Explicit alternate_app_icon_names only emits the requested alternate in Info.plist.
        let out_one = td.path().join("out-one");
        let compiled_one = compile_xcassets_multi_with_alternate_icons(
            std::slice::from_ref(&catalog),
            &out_one,
            &opts,
            false,
            false,
            &["AltDark".to_string()],
        )
        .unwrap();
        let alts_one = compiled_one
            .partial_info_plist
            .get("CFBundleIcons")
            .and_then(PlistValue::as_dictionary)
            .and_then(|d| d.get("CFBundleAlternateIcons"))
            .and_then(PlistValue::as_dictionary)
            .expect("missing CFBundleAlternateIcons for explicit list");
        assert!(alts_one.contains_key("AltDark"));
        assert!(!alts_one.contains_key("AltGold"));

        // 3. Merging into an existing Info.plist preserves pre-existing sibling keys under CFBundleIcons.
        let mut info = Dictionary::new();
        let mut existing_icons = Dictionary::new();
        existing_icons.insert(
            "CustomKey".to_string(),
            PlistValue::String("kept".to_string()),
        );
        info.insert(
            "CFBundleIcons".to_string(),
            PlistValue::Dictionary(existing_icons),
        );
        merge_partial_info_plist(&mut info, &compiled_one.partial_info_plist);
        let merged_icons = info
            .get("CFBundleIcons")
            .and_then(PlistValue::as_dictionary)
            .unwrap();
        assert_eq!(
            merged_icons
                .get("CustomKey")
                .and_then(PlistValue::as_string),
            Some("kept")
        );
        assert!(merged_icons.contains_key("CFBundlePrimaryIcon"));
        assert!(merged_icons.contains_key("CFBundleAlternateIcons"));

        // 4. Unknown explicit alternate icon fails clearly like `actool --alternate-app-icon`.
        let out_err = td.path().join("out-err");
        assert!(compile_xcassets_multi_with_alternate_icons(
            std::slice::from_ref(&catalog),
            &out_err,
            &opts,
            false,
            false,
            &["DoesNotExist".to_string()],
        )
        .is_err());
    }

    #[test]
    fn watchos_appiconset_emits_no_loose_ios_pngs_and_uses_watch_idiom() {
        let td = tempfile::tempdir().unwrap();
        let catalog = td.path().join("Assets.xcassets");
        let icon_dir = catalog.join("AppIcon.appiconset");
        fs::create_dir_all(&icon_dir).unwrap();
        fs::write(
            catalog.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        let rgba = [40u8, 140, 200, 255].repeat(1024 * 1024);
        crate::compile::bitmap::encode_png_rgba8_file(
            &icon_dir.join("watch1024.png"),
            1024,
            1024,
            &rgba,
        )
        .unwrap();
        fs::write(
            icon_dir.join("Contents.json"),
            r#"{"images":[{"filename":"watch1024.png","idiom":"universal","platform":"watchos","size":"1024x1024"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();

        let mut opts = CompileXcassetsOptions::ios("10.0");
        opts.platform = "watchsimulator".to_string();
        let out = td.path().join("out");
        let compiled = crate::compile_xcassets(&catalog, &out, &opts).unwrap();
        assert!(
            !out.join("AppIcon60x60@2x.png").exists()
                && !out.join("AppIcon76x76@2x~ipad.png").exists(),
            "watchOS appiconset must not emit loose iOS AppIcon*.png files"
        );
        assert!(
            compiled.generated_files.is_empty(),
            "watchOS appiconset must emit zero loose files: {:?}",
            compiled.generated_files
        );
        let icons = compiled
            .partial_info_plist
            .get("CFBundleIcons")
            .and_then(PlistValue::as_dictionary)
            .and_then(|d| d.get("CFBundlePrimaryIcon"))
            .and_then(PlistValue::as_dictionary)
            .expect("watchOS partial Info.plist must contain CFBundleIcons.CFBundlePrimaryIcon");
        assert_eq!(
            icons
                .get("CFBundleIconName")
                .and_then(PlistValue::as_string),
            Some("AppIcon")
        );
        assert!(
            !compiled
                .partial_info_plist
                .contains_key("CFBundleIcons~ipad"),
            "watchOS partial Info.plist must not contain CFBundleIcons~ipad"
        );
    }
}
