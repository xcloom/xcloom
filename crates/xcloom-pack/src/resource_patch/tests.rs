use super::*;
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const GOLDEN_FIXTURE_REL: &str = "tests/fixtures/resource_patch_golden.json";

fn make_rgba_png(rgba: [u8; 4]) -> Vec<u8> {
    let mut raw = Vec::with_capacity((1 + 4 * 4) * 4);
    let mut row_bytes = Vec::with_capacity(1 + 4 * 4);
    row_bytes.push(0);
    for _ in 0..4 {
        row_bytes.extend_from_slice(&rgba);
    }
    for _ in 0..4 {
        raw.extend_from_slice(&row_bytes);
    }
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &raw).unwrap();
    let compressed = encoder.finish().unwrap();

    fn chunk(tag: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(tag);
        hasher.update(data);
        out.extend_from_slice(&hasher.finalize().to_be_bytes());
        out
    }

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&4u32.to_be_bytes());
    ihdr.extend_from_slice(&4u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&chunk(b"IDAT", &compressed));
    png.extend_from_slice(&chunk(b"IEND", &[]));
    png
}

fn base_input(rel_path: &str) -> ResourceChangeInput {
    ResourceChangeInput {
        rel_path: rel_path.to_string(),
        source_bundle_id: "dev.xcloom.app".to_string(),
        compiled_name_override: None,
        is_app_extension_target: false,
        global_accent_color_name: None,
        widget_background_color_name: None,
        app_icon_name: None,
        launch_storyboard_name: None,
        launch_image_name: None,
        launch_color_name: None,
        companion_strings_tables: Vec::new(),
        baseline_locales: None,
        xcstrings_locales: None,
        string_catalog_generate_symbols: false,
        touches_source_language: None,
        is_deletion: false,
    }
}

#[test]
fn allowlist_blocks_all_mandatory_exclusions_and_specialized_containers() {
    let mut custom_accent = base_input("Assets.xcassets/Brand/ThemeAccent.colorset/Contents.json");
    custom_accent.compiled_name_override = Some("Brand/ThemeAccent".to_string());
    custom_accent.global_accent_color_name = Some("ThemeAccent".to_string());

    let mut custom_widget_bg = base_input("Assets.xcassets/CardBg.colorset/Contents.json");
    custom_widget_bg.widget_background_color_name = Some("Colors/CardBg".to_string());

    let mut custom_launch_sb = base_input("Base.lproj/BootSplash.storyboard");
    custom_launch_sb.launch_storyboard_name = Some("BootSplash".to_string());

    let mut custom_launch_strings = base_input("en.lproj/BootSplash.strings");
    custom_launch_strings.launch_storyboard_name = Some("BootSplash".to_string());

    let mut launch_ui_image = base_input("Assets.xcassets/SplashLogo.imageset/logo.png");
    launch_ui_image.launch_image_name = Some("SplashLogo".to_string());

    let mut launch_ui_color = base_input("Assets.xcassets/SplashBg.colorset/Contents.json");
    launch_ui_color.launch_color_name = Some("SplashBg".to_string());

    let mut companion_intent = base_input("en.lproj/SiriIntents.strings");
    companion_intent.companion_strings_tables = vec!["SiriIntents".to_string()];

    let mut appex_target = base_input("Assets.xcassets/HeroIcon.imageset/hero.png");
    appex_target.is_app_extension_target = true;

    let mut xcstrings_sym_true = base_input("Localizable.xcstrings");
    xcstrings_sym_true.string_catalog_generate_symbols = true;
    xcstrings_sym_true.touches_source_language = Some(true);

    let mut xcstrings_sym_unknown = base_input("Localizable.xcstrings");
    xcstrings_sym_unknown.string_catalog_generate_symbols = true;
    xcstrings_sym_unknown.touches_source_language = None;

    let mut xcstrings_sym_delete = base_input("Localizable.xcstrings");
    xcstrings_sym_delete.string_catalog_generate_symbols = true;
    xcstrings_sym_delete.touches_source_language = Some(false);
    xcstrings_sym_delete.is_deletion = true;

    let cases: Vec<(&str, ResourceChangeInput, NonHotReloadableReason)> = vec![
        (
            "1a default AccentColor",
            base_input("Assets.xcassets/AccentColor.colorset/Contents.json"),
            NonHotReloadableReason::AccentColor,
        ),
        (
            "1b namespaced custom GlobalAccentColorName",
            custom_accent,
            NonHotReloadableReason::AccentColor,
        ),
        (
            "2a AppIcon.appiconset",
            base_input("Assets.xcassets/AppIcon.appiconset/icon.png"),
            NonHotReloadableReason::AppIcon,
        ),
        (
            "2b Xcode layered .icon",
            base_input("AppIcon.icon/icon.json"),
            NonHotReloadableReason::AppIcon,
        ),
        (
            "3a default WidgetBackground",
            base_input("Assets.xcassets/WidgetBackground.colorset/Contents.json"),
            NonHotReloadableReason::WidgetBackgroundColor,
        ),
        (
            "3b custom WidgetBackgroundColorName leaf match",
            custom_widget_bg,
            NonHotReloadableReason::WidgetBackgroundColor,
        ),
        (
            "4a LaunchScreen.storyboard",
            base_input("Base.lproj/LaunchScreen.storyboard"),
            NonHotReloadableReason::LaunchScreen,
        ),
        (
            "4b custom launch storyboard",
            custom_launch_sb,
            NonHotReloadableReason::LaunchScreen,
        ),
        (
            "4c .launchimage",
            base_input("Assets.xcassets/LaunchImage.launchimage/Contents.json"),
            NonHotReloadableReason::LaunchScreen,
        ),
        (
            "4d LaunchScreen.strings",
            base_input("en.lproj/LaunchScreen.strings"),
            NonHotReloadableReason::LaunchScreen,
        ),
        (
            "4e custom launch storyboard .strings",
            custom_launch_strings,
            NonHotReloadableReason::LaunchScreen,
        ),
        (
            "4f UILaunchScreen UIImageName",
            launch_ui_image,
            NonHotReloadableReason::LaunchScreen,
        ),
        (
            "4g UILaunchScreen UIColorName",
            launch_ui_color,
            NonHotReloadableReason::LaunchScreen,
        ),
        (
            "5a .xib",
            base_input("Views/Detail.xib"),
            NonHotReloadableReason::InterfaceBuilder,
        ),
        (
            "5b non-launch .storyboard",
            base_input("Base.lproj/Main.storyboard"),
            NonHotReloadableReason::InterfaceBuilder,
        ),
        (
            "5c Main.strings companion",
            base_input("en.lproj/Main.strings"),
            NonHotReloadableReason::InterfaceBuilder,
        ),
        (
            "5d configured intentdefinition companion .strings",
            companion_intent,
            NonHotReloadableReason::InterfaceBuilder,
        ),
        (
            "6a .appex target flag",
            appex_target,
            NonHotReloadableReason::AppExtensionResource,
        ),
        (
            "6b path inside .appex",
            base_input("PlugIns/Widget.appex/Assets.xcassets/Icon.imageset/a.png"),
            NonHotReloadableReason::AppExtensionResource,
        ),
        (
            "7 NSDataAsset .dataset",
            base_input("Assets.xcassets/Model.dataset/blob.bin"),
            NonHotReloadableReason::DataAsset,
        ),
        (
            "8a InfoPlist.strings",
            base_input("en.lproj/InfoPlist.strings"),
            NonHotReloadableReason::InfoPlistStrings,
        ),
        (
            "8b InfoPlist.xcstrings",
            base_input("InfoPlist.xcstrings"),
            NonHotReloadableReason::InfoPlistStrings,
        ),
        (
            "8c AppShortcuts.xcstrings",
            base_input("AppShortcuts.xcstrings"),
            NonHotReloadableReason::InfoPlistStrings,
        ),
        (
            "8d AppShortcuts.strings",
            base_input("en.lproj/AppShortcuts.strings"),
            NonHotReloadableReason::InfoPlistStrings,
        ),
        (
            "9 Settings.bundle",
            base_input("Settings.bundle/en.lproj/Root.strings"),
            NonHotReloadableReason::SettingsBundle,
        ),
        (
            "10a xcstrings source-language edit with generate symbols",
            xcstrings_sym_true,
            NonHotReloadableReason::StringCatalogSourceLanguageSymbols,
        ),
        (
            "10b xcstrings unknown diff fails closed with generate symbols",
            xcstrings_sym_unknown,
            NonHotReloadableReason::StringCatalogSourceLanguageSymbols,
        ),
        (
            "10c xcstrings deletion fails closed with generate symbols",
            xcstrings_sym_delete,
            NonHotReloadableReason::StringCatalogSourceLanguageSymbols,
        ),
        (
            "specialized .imagestack / .imagestacklayer ancestor fails closed",
            base_input(
                "Assets.xcassets/Hero.imagestack/Layer.imagestacklayer/Content.imageset/a.png",
            ),
            NonHotReloadableReason::UnsupportedResourceKind,
        ),
        (
            "specialized .spriteatlas ancestor fails closed",
            base_input("Assets.xcassets/Sprites.spriteatlas/Coin.imageset/coin.png"),
            NonHotReloadableReason::UnsupportedResourceKind,
        ),
        (
            "specialized .complicationset ancestor fails closed",
            base_input("Assets.xcassets/Watch.complicationset/Ring.imageset/ring.png"),
            NonHotReloadableReason::UnsupportedResourceKind,
        ),
        (
            "unlisted catalog root Contents.json fails closed",
            base_input("Assets.xcassets/Contents.json"),
            NonHotReloadableReason::UnsupportedResourceKind,
        ),
        (
            "path traversal fails closed",
            base_input("../Assets.xcassets/HeroIcon.imageset/a.png"),
            NonHotReloadableReason::UnsupportedResourceKind,
        ),
    ];

    for (label, inp, expected_reason) in cases {
        let decision = classify_resource_change(&inp);
        match decision {
            ResourceHotDecision::RequiresFullRebuild { reason, .. } => {
                assert_eq!(reason, expected_reason, "case '{label}'");
            }
            other => panic!(
                "case '{label}' expected RequiresFullRebuild({expected_reason:?}), got {other:?}"
            ),
        }
    }
}

#[test]
fn allowlist_permits_imageset_colorset_lproj_and_non_source_xcstrings_without_fake_locale() {
    let baseline = Some(vec!["en".to_string(), "zh-Hans".to_string()]);
    let mut en_lproj = base_input("en.lproj/Localizable.strings");
    en_lproj.baseline_locales = baseline.clone();
    let mut zh_dict = base_input("zh-Hans.lproj/Localizable.stringsdict");
    zh_dict.baseline_locales = baseline.clone();
    let mut non_source_xcs = base_input("Localizable.xcstrings");
    non_source_xcs.string_catalog_generate_symbols = true;
    non_source_xcs.touches_source_language = Some(false);
    non_source_xcs.baseline_locales = baseline.clone();
    non_source_xcs.xcstrings_locales = baseline;

    let batch = vec![
        base_input("Assets.xcassets/HeroIcon.imageset/hero.png"),
        base_input("Assets.xcassets/BrandBg.colorset/Contents.json"),
        en_lproj,
        zh_dict,
        non_source_xcs,
    ];
    match classify_resource_changes(&batch) {
        ResourceBatchDecision::HotReloadable { items } => {
            assert_eq!(items.len(), 5);
            assert!(matches!(
                &items[4],
                ResourceHotDecision::HotReloadable {
                    target: HotResourceTarget::StringCatalog { table },
                    ..
                } if table == "Localizable"
            ));
        }
        other => panic!("expected HotReloadable batch, got {other:?}"),
    }

    let mut mixed = batch;
    mixed.push(base_input(
        "Assets.xcassets/AccentColor.colorset/Contents.json",
    ));
    match classify_resource_changes(&mixed) {
        ResourceBatchDecision::RequiresFullRebuild { blocking } => {
            assert_eq!(blocking.len(), 1);
            assert_eq!(blocking[0].reason, NonHotReloadableReason::AccentColor);
        }
        other => panic!("expected RequiresFullRebuild on mixed batch, got {other:?}"),
    }
}

#[test]
fn xcstrings_source_language_diff_fails_closed_on_metadata_case_and_missing_source_lang() {
    let baseline = r#"{
      "sourceLanguage": "en",
      "version": "1.0",
      "strings": {
        "welcome_title": {
          "extractionState": "manual",
          "localizations": {
            "EN": { "stringUnit": { "state": "translated", "value": "Hello" } },
            "zh-Hans": { "stringUnit": { "state": "translated", "value": "你好" } }
          }
        }
      }
    }"#;

    let translation_only = r#"{
      "sourceLanguage": "EN",
      "version": "1.0",
      "strings": {
        "welcome_title": {
          "extractionState": "manual",
          "localizations": {
            "en": { "stringUnit": { "state": "translated", "value": "Hello" } },
            "zh-Hans": { "stringUnit": { "state": "translated", "value": "热更新你好" } }
          }
        }
      }
    }"#;

    let source_edited = r#"{
      "sourceLanguage": "en",
      "version": "1.0",
      "strings": {
        "welcome_title": {
          "extractionState": "manual",
          "localizations": {
            "en": { "stringUnit": { "state": "translated", "value": "Hello v2" } },
            "zh-Hans": { "stringUnit": { "state": "translated", "value": "你好" } }
          }
        }
      }
    }"#;

    let extraction_state_changed = r#"{
      "sourceLanguage": "en",
      "version": "1.0",
      "strings": {
        "welcome_title": {
          "extractionState": "stale",
          "localizations": {
            "EN": { "stringUnit": { "state": "translated", "value": "Hello" } },
            "zh-Hans": { "stringUnit": { "state": "translated", "value": "你好" } }
          }
        }
      }
    }"#;

    let missing_source_lang = r#"{
      "version": "1.0",
      "strings": {}
    }"#;

    let top_level_changed = r#"{
      "sourceLanguage": "en",
      "version": "2.0",
      "strings": {
        "welcome_title": {
          "extractionState": "manual",
          "localizations": {
            "EN": { "stringUnit": { "state": "translated", "value": "Hello" } },
            "zh-Hans": { "stringUnit": { "state": "translated", "value": "你好" } }
          }
        }
      }
    }"#;

    let missing_strings_both = r#"{
      "sourceLanguage": "en",
      "version": "1.0"
    }"#;

    assert!(!xcstrings_edit_touches_source_language(baseline, translation_only).unwrap());
    assert!(xcstrings_edit_touches_source_language(baseline, source_edited).unwrap());
    assert!(xcstrings_edit_touches_source_language(baseline, extraction_state_changed).unwrap());
    assert!(xcstrings_edit_touches_source_language(baseline, missing_source_lang).unwrap());
    assert!(xcstrings_edit_touches_source_language(baseline, top_level_changed).unwrap());
    assert!(
        xcstrings_edit_touches_source_language(missing_strings_both, missing_strings_both).unwrap(),
        "missing `strings` object on both sides must fail closed"
    );

    // Baseline locale guard (fail-closed when omitted OR when a new locale is introduced):
    let mut existing_loc = base_input("en.lproj/Localizable.strings");
    existing_loc.baseline_locales = Some(vec!["en".to_string(), "zh-Hans".to_string()]);
    assert!(matches!(
        classify_resource_change(&existing_loc),
        ResourceHotDecision::HotReloadable { .. }
    ));

    let missing_baseline = base_input("en.lproj/Localizable.strings");
    assert!(matches!(
        classify_resource_change(&missing_baseline),
        ResourceHotDecision::RequiresFullRebuild {
            reason: NonHotReloadableReason::NewLocaleNotInBaseline,
            ..
        }
    ));

    let mut brand_new_loc = base_input("fr.lproj/Localizable.strings");
    brand_new_loc.baseline_locales = Some(vec!["en".to_string(), "zh-Hans".to_string()]);
    assert!(matches!(
        classify_resource_change(&brand_new_loc),
        ResourceHotDecision::RequiresFullRebuild {
            reason: NonHotReloadableReason::NewLocaleNotInBaseline,
            ..
        }
    ));

    // `.xcstrings` locale extraction + new-locale guard:
    let extracted = xcstrings_extract_locales(baseline).expect("extract baseline locales");
    assert_eq!(
        extracted,
        vec!["EN".to_string(), "en".to_string(), "zh-Hans".to_string()]
    );
    let added_fr_xcs = r#"{
      "sourceLanguage": "en",
      "version": "1.0",
      "strings": {
        "welcome_title": {
          "localizations": {
            "en": { "stringUnit": { "state": "translated", "value": "Hello" } },
            "fr": { "stringUnit": { "state": "translated", "value": "Bonjour" } }
          }
        }
      }
    }"#;
    let fr_locales = xcstrings_extract_locales(added_fr_xcs).expect("extract fr locales");
    let mut xcs_with_fr = base_input("Localizable.xcstrings");
    xcs_with_fr.baseline_locales = Some(vec!["en".to_string(), "zh-Hans".to_string()]);
    xcs_with_fr.xcstrings_locales = Some(fr_locales);
    assert!(matches!(
        classify_resource_change(&xcs_with_fr),
        ResourceHotDecision::RequiresFullRebuild {
            reason: NonHotReloadableReason::NewLocaleNotInBaseline,
            ..
        }
    ));
    let mut xcs_missing_locales = base_input("Localizable.xcstrings");
    xcs_missing_locales.baseline_locales = Some(vec!["en".to_string()]);
    assert!(matches!(
        classify_resource_change(&xcs_missing_locales),
        ResourceHotDecision::RequiresFullRebuild {
            reason: NonHotReloadableReason::NewLocaleNotInBaseline,
            ..
        }
    ));
    let mut xcs_empty_locales = base_input("Localizable.xcstrings");
    xcs_empty_locales.baseline_locales = Some(vec!["en".to_string()]);
    xcs_empty_locales.xcstrings_locales = Some(Vec::new());
    assert!(matches!(
        classify_resource_change(&xcs_empty_locales),
        ResourceHotDecision::RequiresFullRebuild {
            reason: NonHotReloadableReason::NewLocaleNotInBaseline,
            ..
        }
    ));
    let blank_locale_xcs = r#"{
      "sourceLanguage": "en",
      "version": "1.0",
      "strings": {
        "welcome_title": {
          "localizations": {
            "   ": { "stringUnit": { "state": "translated", "value": "Oops" } }
          }
        }
      }
    }"#;
    assert!(xcstrings_extract_locales(blank_locale_xcs).is_err());
    assert!(xcstrings_extract_locales(missing_strings_both).is_err());
}

#[test]
fn localized_key_validator_allows_real_strings_and_rejects_nul() {
    for valid in [
        "Hello\nWorld",
        "https://xcloom.dev/docs?a=1&b=2",
        "/",
        ".",
        "..",
        "items_count %lld",
        "中文 键名",
    ] {
        assert!(
            validate_localized_key(valid).is_ok(),
            "localized key '{valid}' must be accepted"
        );
    }
    assert!(validate_localized_key("").is_err());
    assert!(validate_localized_key("bad\0key").is_err());
    assert!(validate_localized_key(&"x".repeat(MAX_LOCALIZED_KEY_BYTES + 1)).is_err());
}

#[test]
fn golden_suite_matches_committed_fixture_and_validates_all_positive_and_negative_cases() {
    let generated_json = resource_patch_golden_suite_json();
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(GOLDEN_FIXTURE_REL);
    if std::env::var_os("XCLOOM_UPDATE_RESOURCE_PATCH_GOLDEN").is_some() {
        fs::create_dir_all(fixture_path.parent().unwrap()).unwrap();
        fs::write(&fixture_path, format!("{generated_json}\n")).unwrap();
    }
    let committed = fs::read_to_string(&fixture_path).unwrap_or_else(|e| {
        panic!(
            "missing committed golden fixture '{}': {e}",
            fixture_path.display()
        )
    });
    assert_eq!(
        committed.trim_end(),
        generated_json.trim_end(),
        "committed {} drifted from Rust producer `resource_patch_golden_suite_json()` (XCL-REL-046)",
        fixture_path.display()
    );

    let suite: ResourcePatchGoldenSuite =
        serde_json::from_str(&committed).expect("decode committed golden fixture");
    assert!(suite.manifests.len() >= 18);
    assert!(suite.allowlist.len() >= 20);

    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;
    for case in &suite.manifests {
        let res = ResourcePatchManifest::parse_and_validate_json(case.raw_json.as_bytes());
        if case.expect_valid {
            assert!(
                res.is_ok(),
                "golden manifest case '{}' expected valid, got {res:?}",
                case.name
            );
            assert!(
                case.expected_error.is_none(),
                "valid golden manifest case '{}' must not set expected_error",
                case.name
            );
            valid_count += 1;
        } else {
            let err = res.expect_err(&format!(
                "golden manifest case '{}' expected invalid, got Ok",
                case.name
            ));
            let expected = case.expected_error.unwrap_or_else(|| {
                panic!(
                    "negative golden manifest case '{}' must declare expected_error",
                    case.name
                )
            });
            assert_eq!(
                err.kind(),
                expected,
                "golden manifest case '{}' failed with wrong error variant: {err}",
                case.name
            );
            invalid_count += 1;
        }
    }
    assert!(valid_count >= 2 && invalid_count >= 16);

    for case in &suite.allowlist {
        let actual = classify_resource_change(&case.input);
        match (&actual, &case.expected) {
            (
                ResourceHotDecision::RequiresFullRebuild { reason: ar, .. },
                ResourceHotDecision::RequiresFullRebuild { reason: er, .. },
            ) => {
                assert_eq!(ar, er, "golden allowlist case '{}'", case.name);
            }
            _ => {
                assert_eq!(
                    actual, case.expected,
                    "golden allowlist case '{}'",
                    case.name
                );
            }
        }
    }
}

fn write_minimal_catalog(root: &Path) {
    fs::create_dir_all(root.join("HeroIcon.imageset")).unwrap();
    fs::create_dir_all(root.join("UntouchedIcon.imageset")).unwrap();
    fs::create_dir_all(root.join("Nested/SubColor.colorset")).unwrap();

    fs::write(
        root.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        root.join("Nested/Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#,
    )
    .unwrap();
    fs::write(
        root.join("HeroIcon.imageset/hero.png"),
        make_rgba_png([0, 255, 0, 255]),
    )
    .unwrap();
    fs::write(
        root.join("HeroIcon.imageset/Contents.json"),
        r#"{"images":[{"filename":"hero.png","idiom":"universal","scale":"1x"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        root.join("UntouchedIcon.imageset/untouched.png"),
        make_rgba_png([0, 0, 255, 255]),
    )
    .unwrap();
    fs::write(
        root.join("UntouchedIcon.imageset/Contents.json"),
        r#"{"images":[{"filename":"untouched.png","idiom":"universal","scale":"1x"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        root.join("Nested/SubColor.colorset/Contents.json"),
        r#"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"red":"0.0","green":"1.0","blue":"0.0","alpha":"1.0"}}}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
}

#[test]
fn incremental_packager_is_atomic_preserves_stringsdict_and_verifies_all_files() {
    let td = TempDir::new().unwrap();
    let host_cat = td.path().join("HostAssets.xcassets");
    let spm_cat = td.path().join("SpmAssets.xcassets");
    write_minimal_catalog(&host_cat);
    write_minimal_catalog(&spm_cat);

    let lproj_src = td.path().join("src_lproj/en.lproj");
    fs::create_dir_all(&lproj_src).unwrap();
    let en_strings = lproj_src.join("Localizable.strings");
    let en_stringsdict = lproj_src.join("Localizable.stringsdict");
    fs::write(&en_strings, "\"welcome_title\" = \"Patched\";\n").unwrap();
    fs::write(&en_stringsdict, "<plist version=\"1.0\"><dict/></plist>\n").unwrap();

    // Seed stale garbage in `out_dir` to prove atomic directory replacement discards it cleanly.
    let out_dir = td.path().join("patch-gen-1");
    fs::create_dir_all(&out_dir).unwrap();
    fs::write(out_dir.join("stale_leftover.tmp"), b"stale").unwrap();

    let car_opts = xcloom_car::CompileXcassetsOptions {
        platform: "iphonesimulator".to_string(),
        minimum_deployment_target: "17.0".to_string(),
        app_icon_name: None,
    };

    let req = ResourcePatchBuildRequest {
        generation: 1,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID.to_string(),
        primary_bundle_id: "dev.xcloom.host".to_string(),
        development_region: "zh-Hans".to_string(),
        asset_changes: vec![
            ResourcePatchAssetChange {
                source_bundle_id: "dev.xcloom.host".to_string(),
                catalog_root: host_cat.clone(),
                asset_set_dir: host_cat.join("HeroIcon.imageset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: "dev.xcloom.host".to_string(),
                catalog_root: host_cat.clone(),
                asset_set_dir: host_cat.join("Nested/SubColor.colorset"),
            },
            ResourcePatchAssetChange {
                source_bundle_id: "mykit.MyKit.resources".to_string(),
                catalog_root: spm_cat.clone(),
                asset_set_dir: spm_cat.join("HeroIcon.imageset"),
            },
        ],
        lproj_changes: vec![
            ResourcePatchLprojChange {
                source_bundle_id: "dev.xcloom.host".to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: en_strings,
                updated_keys: Vec::new(), // Table-scoped Strings
            },
            ResourcePatchLprojChange {
                source_bundle_id: "dev.xcloom.host".to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: en_stringsdict,
                updated_keys: Vec::new(), // Table-scoped Stringsdict MUST NOT be deduped away!
            },
        ],
        xcstrings_changes: Vec::new(),
        deleted: vec![ResourceTombstone {
            source_bundle_id: "dev.xcloom.host".to_string(),
            compiled_name: "removable_tip".to_string(),
            kind: ResourceEntryKind::LocalizedStrings {
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                format: LocalizedTableFormat::Strings,
                scope: LocalizedPatchScope::Key,
            },
        }],
    };

    let built = build_resource_patch_dir(
        &req,
        &out_dir,
        |cats, dst| compile_subset_with_xcloom_car(&car_opts, cats, dst),
        |_, _| Ok(()),
    )
    .expect("build incremental resource patch");

    assert!(
        !out_dir.join("stale_leftover.tmp").exists(),
        "atomic directory replacement must discard stale files from prior attempts"
    );
    assert_eq!(built.manifest.generation, 1);
    assert_eq!(built.manifest.baseline_code_uuid, GOLDEN_BASELINE_CODE_UUID);
    assert_eq!(
        built.manifest.patch_car_rel_path.as_deref(),
        Some("Assets.car")
    );
    assert_eq!(built.manifest.bundle_patch_car_rel_paths.len(), 1);
    assert_eq!(built.manifest.bundle_info_plist_rel_paths.len(), 2);

    // Development region must be stamped into generated Info.plist (not hardcoded "en").
    let info_plist_text = fs::read_to_string(out_dir.join("Info.plist")).unwrap();
    assert!(info_plist_text.contains("<string>zh-Hans</string>"));

    // Both table-scoped `.strings` AND `.stringsdict` entries must survive deduplication.
    let loc_entries: Vec<&ResourcePatchEntry> = built
        .manifest
        .updated
        .iter()
        .filter(|e| matches!(e.kind, ResourceEntryKind::LocalizedStrings { .. }))
        .collect();
    assert_eq!(loc_entries.len(), 2, "entries: {loc_entries:?}");

    // Verify ONLY changed assets (HeroIcon + Nested/SubColor) are compiled into host Assets.car.
    let host_car_report = xcloom_car::inspect_car(out_dir.join("Assets.car")).unwrap();
    let names: Vec<&str> = host_car_report
        .renditions
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert!(
        names.contains(&"HeroIcon"),
        "host car renditions: {names:?}"
    );
    assert!(
        names.contains(&"Nested/SubColor"),
        "host car renditions: {names:?}"
    );
    assert!(
        !names.contains(&"UntouchedIcon"),
        "host car renditions: {names:?}"
    );

    let verified = read_and_verify_resource_patch_dir(&out_dir).expect("verify intact patch");
    assert_eq!(verified, built.manifest);

    fs::write(out_dir.join("en.lproj/Localizable.strings"), b"tampered").unwrap();
    assert!(read_and_verify_resource_patch_dir(&out_dir).is_err());
}

#[test]
fn resource_patch_wire_bundle_roundtrip_and_negative_rejection() {
    let td = TempDir::new().unwrap();
    let en_strings = td.path().join("Localizable.strings");
    fs::write(&en_strings, "\"hello\" = \"Hello Gen 1\";\n").unwrap();

    let patch_dir = td.path().join("patch-gen1");
    let built = build_resource_patch_dir(
        &ResourcePatchBuildRequest {
            generation: 1,
            baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID.to_string(),
            primary_bundle_id: "com.example.App".to_string(),
            development_region: "en".to_string(),
            asset_changes: Vec::new(),
            lproj_changes: vec![ResourcePatchLprojChange {
                source_bundle_id: "com.example.App".to_string(),
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                file_path: en_strings,
                updated_keys: vec!["hello".to_string()],
            }],
            xcstrings_changes: Vec::new(),
            deleted: Vec::new(),
        },
        &patch_dir,
        |_, _| Ok(()),
        |_, _| Ok(()),
    )
    .expect("build patch dir");

    let wire = encode_resource_patch_bundle(&patch_dir).expect("encode XCLRP1 bundle");
    assert!(looks_like_resource_patch_bundle(&wire));

    let unpacked = td.path().join("unpacked");
    let decoded = decode_and_verify_resource_patch_bundle(&wire, &unpacked).expect("decode intact");
    assert_eq!(decoded, built.manifest);
    assert_eq!(
        read_and_verify_resource_patch_dir(&unpacked).unwrap(),
        built.manifest
    );

    // Negative 1: bad magic.
    let mut bad_magic = wire.clone();
    bad_magic[0] = b'Z';
    assert!(!looks_like_resource_patch_bundle(&bad_magic));
    assert!(decode_and_verify_resource_patch_bundle(&bad_magic, &td.path().join("neg1")).is_err());

    // Negative 2: trailing garbage byte.
    let mut trailing = wire.clone();
    trailing.push(0x42);
    assert!(decode_and_verify_resource_patch_bundle(&trailing, &td.path().join("neg2")).is_err());

    // Negative 3: tampered payload byte breaks SHA-256 verification.
    let mut tampered = wire.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xff;
    assert!(decode_and_verify_resource_patch_bundle(&tampered, &td.path().join("neg3")).is_err());

    // Negative 4: truncated header.
    assert!(decode_and_verify_resource_patch_bundle(&wire[..10], &td.path().join("neg4")).is_err());
}

#[test]
fn extract_bundle_baseline_locales_collects_lproj_and_info_plist() {
    let td = TempDir::new().unwrap();
    let app = td.path().join("Demo.app");
    fs::create_dir_all(app.join("en.lproj")).unwrap();
    fs::create_dir_all(app.join("zh-Hans.lproj")).unwrap();
    fs::create_dir_all(app.join("Base.lproj")).unwrap();
    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleLocalizations</key><array><string>ja</string><string>en</string></array>
</dict></plist>"#;
    fs::write(app.join("Info.plist"), plist_xml).unwrap();

    let locales = extract_bundle_baseline_locales(&app).expect("extract locales");
    assert_eq!(locales, vec!["en", "ja", "zh-Hans"]);
    assert!(extract_bundle_baseline_locales(&td.path().join("Missing.app")).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_rel_path_rejects_traversal_and_absolute_paths(
        seg in "[a-zA-Z0-9._-]{1,16}"
    ) {
        for bad in [
            format!("/{seg}"),
            format!("../{seg}"),
            format!("{seg}/../x"),
            format!("{seg}\\x"),
            format!("{seg}\0x"),
        ] {
            prop_assert!(validate_safe_rel_path(&bad).is_err());
        }
    }

    #[test]
    fn prop_manifest_roundtrip_preserves_valid_tombstone_only_manifest(
        generation in 1u64..10_000,
        bundle in "[a-z][a-z0-9.]{2,20}",
        name in "[A-Za-z][A-Za-z0-9_]{1,20}",
    ) {
        prop_assume!(!bundle.contains(".."));
        let manifest = ResourcePatchManifest {
            schema_version: RESOURCE_PATCH_SCHEMA_VERSION,
            generation,
            baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID.to_string(),
            updated: Vec::new(),
            deleted: vec![ResourceTombstone {
                source_bundle_id: bundle,
                compiled_name: name,
                kind: ResourceEntryKind::ImageAsset,
            }],
            patch_car_rel_path: None,
            bundle_patch_car_rel_paths: BTreeMap::new(),
            lproj_rel_paths: Vec::new(),
            bundle_info_plist_rel_paths: Vec::new(),
            file_sha256: BTreeMap::new(),
            file_sizes: BTreeMap::new(),
        };
        let bytes = manifest.to_canonical_json_bytes().expect("valid manifest");
        let parsed = ResourcePatchManifest::parse_and_validate_json(&bytes).expect("parse back");
        prop_assert_eq!(parsed, manifest);
    }
}

#[test]
fn xcstrings_deletion_always_requires_full_rebuild_and_deleted_asset_resolves_namespace() {
    let mut del_xs = base_input("Localizable.xcstrings");
    del_xs.is_deletion = true;
    del_xs.baseline_locales = Some(vec!["en".to_string()]);
    assert!(matches!(
        classify_resource_change(&del_xs),
        ResourceHotDecision::RequiresFullRebuild {
            reason: NonHotReloadableReason::UnsupportedResourceKind,
            ..
        }
    ));

    let td = TempDir::new().unwrap();
    let cat = td.path().join("Assets.xcassets");
    let ns_folder = cat.join("Brand");
    let plain_folder = cat.join("Group");
    fs::create_dir_all(&ns_folder).unwrap();
    fs::create_dir_all(&plain_folder).unwrap();
    fs::write(
        cat.join("Contents.json"),
        r#"{"info":{"version":1,"author":"xcode"}}"#,
    )
    .unwrap();
    fs::write(
        ns_folder.join("Contents.json"),
        r#"{"info":{"version":1,"author":"xcode"},"properties":{"provides-namespace":true}}"#,
    )
    .unwrap();
    fs::write(
        plain_folder.join("Contents.json"),
        r#"{"info":{"version":1,"author":"xcode"}}"#,
    )
    .unwrap();

    // Deleted namespaced imageset preserves `Brand/` prefix from surviving ancestor folder.
    let deleted_ns = ns_folder.join("Logo.imageset");
    assert_eq!(
        resolve_deleted_asset_compiled_name(&cat, &deleted_ns).unwrap(),
        Some("Brand/Logo".to_string())
    );
    // Deleted non-namespaced imageset resolves bare leaf stem.
    let deleted_plain = plain_folder.join("Badge.colorset");
    assert_eq!(
        resolve_deleted_asset_compiled_name(&cat, &deleted_plain).unwrap(),
        Some("Badge".to_string())
    );
    // Deleted ancestor folder fails closed (`Ok(None)` -> caller triggers `RequiresFullRebuild`).
    let deleted_missing_parent = cat.join("GoneFolder/Icon.imageset");
    assert_eq!(
        resolve_deleted_asset_compiled_name(&cat, &deleted_missing_parent).unwrap(),
        None
    );

    // Empty patch (zero updated and zero deleted) must fail closed in `build_resource_patch_dir`.
    let empty_req = ResourcePatchBuildRequest {
        generation: 1,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID.to_string(),
        primary_bundle_id: "dev.xcloom.host".to_string(),
        development_region: "en".to_string(),
        asset_changes: Vec::new(),
        lproj_changes: Vec::new(),
        xcstrings_changes: Vec::new(),
        deleted: Vec::new(),
    };
    let err = build_resource_patch_dir(
        &empty_req,
        &td.path().join("out"),
        |_, _| Ok(()),
        |_, _| Ok(()),
    )
    .expect_err("empty patch must fail closed");
    assert!(
        err.to_string().contains("zero updated"),
        "unexpected error: {err:#}"
    );
}
