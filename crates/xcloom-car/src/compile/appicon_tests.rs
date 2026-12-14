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

    // 3b. Merging array values (e.g. `UIAppFonts` from ibtool partial Info.plists) appends
    //     deduplicated entries instead of overwriting existing source Info.plist items.
    let mut fonts_dst = Dictionary::new();
    fonts_dst.insert(
        "UIAppFonts".to_string(),
        PlistValue::Array(vec![
            PlistValue::String("logo-font.ttf".to_string()),
            PlistValue::String("shared.ttf".to_string()),
        ]),
    );
    let mut fonts_partial = Dictionary::new();
    fonts_partial.insert(
        "UIAppFonts".to_string(),
        PlistValue::Array(vec![
            PlistValue::String("shared.ttf".to_string()),
            PlistValue::String("Georgia.ttf".to_string()),
        ]),
    );
    merge_partial_info_plist(&mut fonts_dst, &fonts_partial);
    let merged_fonts: Vec<&str> = fonts_dst
        .get("UIAppFonts")
        .and_then(PlistValue::as_array)
        .unwrap()
        .iter()
        .filter_map(PlistValue::as_string)
        .collect();
    assert_eq!(
        merged_fonts,
        vec!["logo-font.ttf", "shared.ttf", "Georgia.ttf"]
    );

    // 3b. `CFBundleIcons` / `CFBundleIcons~ipad` replace leaf arrays such as
    // `CFBundlePrimaryIcon.CFBundleIconFiles` while preserving sibling keys
    // (mirroring Xcode's `InfoPlistProcessorTaskAction.mergeCFBundleIcons`).
    let mut icon_dst = Dictionary::new();
    let mut primary_dst = Dictionary::new();
    primary_dst.insert(
        "CFBundleIconFiles".to_string(),
        PlistValue::Array(vec![PlistValue::String("AppIcon".to_string())]),
    );
    primary_dst.insert("UIPrerenderedIcon".to_string(), PlistValue::Boolean(false));
    let mut icons_dst = Dictionary::new();
    icons_dst.insert(
        "CFBundlePrimaryIcon".to_string(),
        PlistValue::Dictionary(primary_dst),
    );
    icon_dst.insert(
        "CFBundleIcons".to_string(),
        PlistValue::Dictionary(icons_dst),
    );
    let mut primary_partial = Dictionary::new();
    primary_partial.insert(
        "CFBundleIconFiles".to_string(),
        PlistValue::Array(vec![PlistValue::String("AppIcon60x60".to_string())]),
    );
    primary_partial.insert(
        "CFBundleIconName".to_string(),
        PlistValue::String("AppIcon".to_string()),
    );
    let mut icons_partial = Dictionary::new();
    icons_partial.insert(
        "CFBundlePrimaryIcon".to_string(),
        PlistValue::Dictionary(primary_partial),
    );
    let mut icon_partial_root = Dictionary::new();
    icon_partial_root.insert(
        "CFBundleIcons".to_string(),
        PlistValue::Dictionary(icons_partial),
    );
    merge_partial_info_plist(&mut icon_dst, &icon_partial_root);
    let merged_primary = icon_dst
        .get("CFBundleIcons")
        .and_then(PlistValue::as_dictionary)
        .and_then(|d| d.get("CFBundlePrimaryIcon"))
        .and_then(PlistValue::as_dictionary)
        .unwrap();
    let merged_icon_files: Vec<&str> = merged_primary
        .get("CFBundleIconFiles")
        .and_then(PlistValue::as_array)
        .unwrap()
        .iter()
        .filter_map(PlistValue::as_string)
        .collect();
    assert_eq!(merged_icon_files, vec!["AppIcon60x60"]);
    assert_eq!(
        merged_primary
            .get("UIPrerenderedIcon")
            .and_then(PlistValue::as_boolean),
        Some(false)
    );
    assert_eq!(
        merged_primary
            .get("CFBundleIconName")
            .and_then(PlistValue::as_string),
        Some("AppIcon")
    );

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
        !out.join("AppIcon60x60@2x.png").exists() && !out.join("AppIcon76x76@2x~ipad.png").exists(),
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
