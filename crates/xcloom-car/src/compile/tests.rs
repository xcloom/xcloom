use super::*;

#[test]
fn parallel_xcassets_compilation_is_byte_deterministic_across_runs() {
    let td = tempfile::tempdir().unwrap();
    let catalog = td.path().join("Assets.xcassets");
    fs::create_dir_all(&catalog).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    for idx in 0..24u8 {
        let cs = catalog.join(format!("Color{idx:02}.colorset"));
        fs::create_dir_all(&cs).unwrap();
        let r = format!("{:.3}", (idx as f32) / 25.0);
        let b = format!("{:.3}", 1.0 - (idx as f32) / 25.0);
        let locale = if idx % 3 == 0 {
            r#","locale":"ja""#
        } else if idx % 3 == 1 {
            r#","locale":"fr""#
        } else {
            ""
        };
        fs::write(
            cs.join("Contents.json"),
            format!(
                r#"{{"colors":[{{"idiom":"universal","color":{{"color-space":"srgb","components":{{"red":"{r}","green":"0.500","blue":"{b}","alpha":"1.000"}}}}{locale}}}],"info":{{"author":"xcode","version":1}}}}"#
            ),
        )
        .unwrap();
    }
    let opts = CompileXcassetsOptions::ios("17.0");
    let out_a = td.path().join("a");
    let out_b = td.path().join("b");
    let rep_a = compile_xcassets(&catalog, &out_a, &opts).unwrap();
    let rep_b = compile_xcassets(&catalog, &out_b, &opts).unwrap();
    assert_eq!(rep_a.rendition_count, rep_b.rendition_count);
    assert!(rep_a.rendition_count >= 24);
    assert_eq!(
        rep_a.car_bytes, rep_b.car_bytes,
        "rayon-parallel Assets.car output must be strictly byte-deterministic"
    );
}

#[test]
fn app_icon_policy_disabled_auto_detect_omits_icon_pngs_when_app_icon_name_is_none() {
    let td = tempfile::tempdir().unwrap();
    let catalog = td.path().join("Assets.xcassets");
    let icon_dir = catalog.join("AppIcon.appiconset");
    fs::create_dir_all(&icon_dir).unwrap();
    fs::write(
        catalog.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    let rgba = [20u8, 100, 220, 255].repeat(120 * 120);
    bitmap::encode_png_rgba8_file(&icon_dir.join("icon120.png"), 120, 120, &rgba).unwrap();
    fs::write(
        icon_dir.join("Contents.json"),
        r#"{"images":[{"filename":"icon120.png","idiom":"iphone","scale":"2x","size":"60x60"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let opts_none = CompileXcassetsOptions::ios("17.0");
    let out_no_icon = td.path().join("out_no_icon");
    let rep_no = compile_xcassets_multi_with_icon_policy(
        std::slice::from_ref(&catalog),
        &out_no_icon,
        &opts_none,
        false,
        AppIconCompilePolicy {
            alternate_app_icon_names: &[],
            include_all_app_icons: false,
            auto_detect_primary_icon: false,
        },
    )
    .unwrap();
    assert!(
        !out_no_icon.join("AppIcon60x60@2x.png").exists(),
        "auto_detect_primary_icon=false with app_icon_name=None must not emit AppIcon*.png"
    );
    assert!(
        !rep_no.partial_info_plist.contains_key("CFBundleIcons"),
        "partial Info.plist must not emit CFBundleIcons when no app icon was requested"
    );

    let mut opts_explicit = CompileXcassetsOptions::ios("17.0");
    opts_explicit.app_icon_name = Some("AppIcon".to_string());
    let out_with_icon = td.path().join("out_with_icon");
    let rep_yes = compile_xcassets_multi_with_icon_policy(
        std::slice::from_ref(&catalog),
        &out_with_icon,
        &opts_explicit,
        false,
        AppIconCompilePolicy {
            alternate_app_icon_names: &[],
            include_all_app_icons: false,
            auto_detect_primary_icon: false,
        },
    )
    .unwrap();
    assert!(
        out_with_icon.join("AppIcon60x60@2x.png").is_file(),
        "explicit app_icon_name=Some(\"AppIcon\") must emit AppIcon60x60@2x.png"
    );
    assert!(rep_yes.partial_info_plist.contains_key("CFBundleIcons"));
}
