use super::*;
use crate::direct_macos::eligibility::tests::target;

#[test]
fn standalone_icon_behavior_resolves_explicit_and_product_type_defaults() {
    let mut app = target(&[]);
    app.product_type = "com.apple.product-type.application".into();
    assert_eq!(
        standalone_icon_behavior(&app, ApplePlatform::IosSimulator),
        Ok(None)
    );

    let mut clip = target(&[]);
    clip.product_type = "com.apple.product-type.application.on-demand-install-capable".into();
    assert_eq!(
        standalone_icon_behavior(&clip, ApplePlatform::IosSimulator),
        Ok(Some("none"))
    );

    let mut appex = target(&[]);
    appex.product_type = "com.apple.product-type.app-extension".into();
    assert_eq!(
        standalone_icon_behavior(&appex, ApplePlatform::IosSimulator),
        Ok(Some("all"))
    );

    let mut msg_ext = target(&[]);
    msg_ext.product_type = "com.apple.product-type.app-extension.messages".into();
    assert_eq!(
        standalone_icon_behavior(&msg_ext, ApplePlatform::IosSimulator),
        Ok(None)
    );

    // Explicit setting overrides product-type default.
    let mut clip_override = target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "all")]);
    clip_override.product_type =
        "com.apple.product-type.application.on-demand-install-capable".into();
    assert_eq!(
        standalone_icon_behavior(&clip_override, ApplePlatform::IosSimulator),
        Ok(Some("all"))
    );

    // Explicit `default` overrides app-extension `all`.
    let mut appex_default =
        target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "default")]);
    appex_default.product_type = "com.apple.product-type.app-extension".into();
    assert_eq!(
        standalone_icon_behavior(&appex_default, ApplePlatform::IosSimulator),
        Ok(None)
    );

    // Evaluated empty string `""` (ambiguous between explicit `""` and evaluated
    // `$(inherited)`) stays `Ok(None)` on an Application (whose product-type default is
    // already `default`), and FAILS CLOSED (`Err`) on product types with a non-default
    // product-type default (App Clip `none`, App Extension `all`).
    let mut app_empty = target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "")]);
    app_empty.product_type = "com.apple.product-type.application".into();
    assert_eq!(
        standalone_icon_behavior(&app_empty, ApplePlatform::IosSimulator),
        Ok(None)
    );
    let mut clip_empty = target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "")]);
    clip_empty.product_type = "com.apple.product-type.application.on-demand-install-capable".into();
    assert!(
        standalone_icon_behavior(&clip_empty, ApplePlatform::IosSimulator).is_err(),
        "empty/inherited standalone icon behavior on App Clip must fail closed"
    );
    assert!(issues(&clip_empty, ApplePlatform::IosSimulator)
        .iter()
        .any(|(k, _)| k == "ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR"));
    let mut appex_empty = target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", "  ")]);
    appex_empty.product_type = "com.apple.product-type.app-extension".into();
    assert!(
        standalone_icon_behavior(&appex_empty, ApplePlatform::IosSimulator).is_err(),
        "empty/inherited standalone icon behavior on App Extension must fail closed"
    );
    let mut clip_inherited = target(&[(
        "ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR",
        "$(inherited)",
    )]);
    clip_inherited.product_type =
        "com.apple.product-type.application.on-demand-install-capable".into();
    assert_eq!(
        standalone_icon_behavior(&clip_inherited, ApplePlatform::IosSimulator),
        Ok(Some("none"))
    );

    // Invalid or unresolved values fail closed.
    for bad in ["bogus", "ALL", "$(CUSTOM_ICON_BEHAVIOR)"] {
        let t = target(&[("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", bad)]);
        assert_eq!(
            standalone_icon_behavior(&t, ApplePlatform::IosSimulator),
            Err(bad.to_string())
        );
        assert_eq!(
            issues(&t, ApplePlatform::IosSimulator),
            vec![(
                "ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR".to_string(),
                bad.to_string()
            )]
        );
    }
}

#[test]
fn odr_guard_respects_product_type_defaults_and_catalog_tags() {
    let td = tempfile::tempdir().unwrap();
    let cat = td.path().join("Assets.xcassets");
    let img = cat.join("Level1.imageset");
    fs::create_dir_all(&img).unwrap();
    fs::write(
        cat.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        img.join("Contents.json"),
        r#"{"images":[],"info":{"author":"xcode","version":1},"properties":{"on-demand-resource-tags":["level1"]}}"#,
    )
    .unwrap();

    // iOS Application inherits ENABLE_ON_DEMAND_RESOURCES = $(__IS_NOT_MACOS) -> YES.
    let mut ios_app = target(&[]);
    ios_app.product_type = "com.apple.product-type.application".into();
    assert_eq!(
        enable_on_demand_resources_product_default(&ios_app, ApplePlatform::IosSimulator),
        Ok(true)
    );
    assert_eq!(
        enable_on_demand_resources_product_default(&ios_app, ApplePlatform::MacOs),
        Ok(false)
    );
    // Without ODR tags in catalogs, iOS app is eligible.
    assert!(issues(&ios_app, ApplePlatform::IosSimulator).is_empty());

    // With ODR tags in catalog, iOS app fails closed via product-type default; macOS app and
    // App Clip (both defaulting ENABLE_ON_DEMAND_RESOURCES = NO) stay eligible.
    ios_app
        .resources
        .push(PbxResourceItem::XcAssets(cat.clone()));
    assert_eq!(
        issues(&ios_app, ApplePlatform::IosSimulator),
        vec![(
            "ENABLE_ON_DEMAND_RESOURCES".to_string(),
            "YES (product-type default with on-demand-resource-tags)".to_string()
        )]
    );
    assert!(issues(&ios_app, ApplePlatform::MacOs).is_empty());

    let mut clip = target(&[]);
    clip.product_type = "com.apple.product-type.application.on-demand-install-capable".into();
    clip.resources.push(PbxResourceItem::XcAssets(cat.clone()));
    assert_eq!(
        enable_on_demand_resources_product_default(&clip, ApplePlatform::IosSimulator),
        Ok(false)
    );
    assert!(issues(&clip, ApplePlatform::IosSimulator).is_empty());

    // Explicitly setting ENABLE_ON_DEMAND_RESOURCES = NO silences the product-type default
    // and suppresses ODR install/prefetch tag lists.
    let mut ios_app_disabled = target(&[
        ("ENABLE_ON_DEMAND_RESOURCES", "NO"),
        ("ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS", "level1"),
        ("ON_DEMAND_RESOURCES_PREFETCH_ORDER", "level1"),
    ]);
    ios_app_disabled.product_type = "com.apple.product-type.application".into();
    ios_app_disabled
        .resources
        .push(PbxResourceItem::XcAssets(cat.clone()));
    assert!(issues(&ios_app_disabled, ApplePlatform::IosSimulator).is_empty());

    // `ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES = NO` silences ONLY the catalog-level
    // tag scan on the product-type default; explicit `ENABLE_ON_DEMAND_RESOURCES = YES` (or
    // invalid) and ODR initial-install/prefetch tag lists are still evaluated and reported.
    let mut actool_odr_off_default_app =
        target(&[("ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES", "NO")]);
    actool_odr_off_default_app.product_type = "com.apple.product-type.application".into();
    actool_odr_off_default_app
        .resources
        .push(PbxResourceItem::XcAssets(cat.clone()));
    assert!(issues(&actool_odr_off_default_app, ApplePlatform::IosSimulator).is_empty());

    let mut actool_off_but_odr_on = target(&[
        ("ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES", "NO"),
        ("ENABLE_ON_DEMAND_RESOURCES", "YES"),
        ("ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS", "level1"),
        ("ON_DEMAND_RESOURCES_PREFETCH_ORDER", "level1"),
    ]);
    actool_off_but_odr_on.product_type = "com.apple.product-type.application".into();
    let combined_issues = issues(&actool_off_but_odr_on, ApplePlatform::IosSimulator);
    assert!(
        combined_issues
            .iter()
            .any(|(k, _)| k == "ENABLE_ON_DEMAND_RESOURCES"),
        "ENABLE_ON_DEMAND_RESOURCES=YES must still fail closed when ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES=NO: {combined_issues:?}"
    );
    assert!(
        combined_issues
            .iter()
            .any(|(k, _)| k == "ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS")
            && combined_issues
                .iter()
                .any(|(k, _)| k == "ON_DEMAND_RESOURCES_PREFETCH_ORDER"),
        "ODR tag lists must still fail closed unless ENABLE_ON_DEMAND_RESOURCES=NO: {combined_issues:?}"
    );

    let actool_off_bad_odr = target(&[
        ("ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES", "NO"),
        ("ENABLE_ON_DEMAND_RESOURCES", "bogus"),
    ]);
    assert!(issues(&actool_off_bad_odr, ApplePlatform::IosSimulator)
        .iter()
        .any(|(k, v)| k == "ENABLE_ON_DEMAND_RESOURCES" && v == "bogus"));

    // Tagged `.spriteatlas` (via `target.sprite_atlases`) and lowercase `contents.json` are
    // both scanned and fail closed under the iOS Application product-type default.
    let atlas = td.path().join("Sprites.spriteatlas");
    fs::create_dir_all(&atlas).unwrap();
    fs::write(
        atlas.join("contents.json"),
        r#"{"info":{"author":"xcode","version":1},"properties":{"on-demand-resource-tags":["sprites"]}}"#,
    )
    .unwrap();
    let mut atlas_app = target(&[]);
    atlas_app.product_type = "com.apple.product-type.application".into();
    atlas_app.sprite_atlases.push(atlas);
    assert_eq!(
        issues(&atlas_app, ApplePlatform::IosSimulator),
        vec![(
            "ENABLE_ON_DEMAND_RESOURCES".to_string(),
            "YES (product-type default with on-demand-resource-tags)".to_string()
        )]
    );
    let _ = cat;
}

#[test]
fn odr_tag_scanner_fails_closed_on_fifo_oversized_symlink_depth_and_unicode_escapes() {
    use std::time::Duration;

    // 1. JSON Unicode escape (`on\u002ddemand-resource-tags`) is detected.
    let td = tempfile::tempdir().unwrap();
    let unicode_cat = td.path().join("Unicode.xcassets");
    let ds = unicode_cat.join("Pack.dataset");
    fs::create_dir_all(&ds).unwrap();
    fs::write(
        unicode_cat.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        ds.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"properties":{"on\u002ddemand-resource-tags":["pack-a"]}}"#,
    )
    .unwrap();
    let mut t_unicode = target(&[]);
    t_unicode
        .resources
        .push(PbxResourceItem::XcAssets(unicode_cat));
    assert!(target_xcassets_have_odr_tags(&t_unicode));

    // 2. Oversized Contents.json (> MAX_CONTENTS_JSON_BYTES) fails closed.
    let big_cat = td.path().join("Big.xcassets");
    fs::create_dir_all(&big_cat).unwrap();
    let big_bytes = vec![b' '; (MAX_CONTENTS_JSON_BYTES as usize) + 16];
    fs::write(big_cat.join("Contents.json"), big_bytes).unwrap();
    let mut t_big = target(&[]);
    t_big.resources.push(PbxResourceItem::XcAssets(big_cat));
    assert!(target_xcassets_have_odr_tags(&t_big));

    // 3. Excessive nesting (> MAX_XCASSETS_WALK_DEPTH) fails closed.
    let deep_cat = td.path().join("Deep.xcassets");
    let mut cur = deep_cat.clone();
    for i in 0..=(MAX_XCASSETS_WALK_DEPTH + 1) {
        cur = cur.join(format!("d{i}"));
    }
    fs::create_dir_all(&cur).unwrap();
    let mut t_deep = target(&[]);
    t_deep.resources.push(PbxResourceItem::XcAssets(deep_cat));
    assert!(target_xcassets_have_odr_tags(&t_deep));

    // 4. FIFO and symlinked entries fail closed without hanging.
    #[cfg(unix)]
    {
        let fifo_cat = td.path().join("Fifo.xcassets");
        let fifo_ds = fifo_cat.join("Pipe.dataset");
        fs::create_dir_all(&fifo_ds).unwrap();
        xcloom_test_support::mkfifo(&fifo_ds.join("Contents.json"));
        let mut t_fifo = target(&[]);
        t_fifo.resources.push(PbxResourceItem::XcAssets(fifo_cat));
        let res = xcloom_test_support::hang_guard(
            Duration::from_secs(30),
            "target_xcassets_have_odr_tags on FIFO Contents.json",
            move || target_xcassets_have_odr_tags(&t_fifo),
        );
        assert!(res, "FIFO Contents.json must fail closed without hanging");

        let sym_cat = td.path().join("Sym.xcassets");
        fs::create_dir_all(&sym_cat).unwrap();
        let real_dir = td.path().join("OutsideDir");
        fs::create_dir_all(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, sym_cat.join("LinkedGroup")).unwrap();
        let mut t_sym = target(&[]);
        t_sym.resources.push(PbxResourceItem::XcAssets(sym_cat));
        assert!(
            target_xcassets_have_odr_tags(&t_sym),
            "symlinked subdir inside .xcassets must fail closed"
        );

        // Symlinked `Contents.json` fails closed.
        let sym_json_cat = td.path().join("SymJson.xcassets");
        fs::create_dir_all(&sym_json_cat).unwrap();
        let outside_json = td.path().join("outside.json");
        fs::write(&outside_json, r#"{"info":{"author":"xcode","version":1}}"#).unwrap();
        std::os::unix::fs::symlink(&outside_json, sym_json_cat.join("Contents.json")).unwrap();
        let mut t_sym_json = target(&[]);
        t_sym_json
            .resources
            .push(PbxResourceItem::XcAssets(sym_json_cat));
        assert!(
            target_xcassets_have_odr_tags(&t_sym_json),
            "symlinked Contents.json must fail closed"
        );

        // Ordinary symlinked asset file (e.g. `.png` inside an `.imageset`) is allowed.
        let sym_png_cat = td.path().join("SymPng.xcassets");
        let img_set = sym_png_cat.join("Logo.imageset");
        fs::create_dir_all(&img_set).unwrap();
        fs::write(
            sym_png_cat.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(
            img_set.join("Contents.json"),
            r#"{"images":[{"filename":"logo.png","idiom":"universal"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        let shared_png = td.path().join("shared-logo.png");
        fs::write(&shared_png, b"fake-png-bytes").unwrap();
        std::os::unix::fs::symlink(&shared_png, img_set.join("logo.png")).unwrap();
        let mut t_sym_png = target(&[]);
        t_sym_png
            .resources
            .push(PbxResourceItem::XcAssets(sym_png_cat));
        assert!(
            !target_xcassets_have_odr_tags(&t_sym_png),
            "ordinary symlinked .png inside .imageset must not fail closed"
        );
    }
}

#[test]
fn assetcatalog_other_flags_admits_safe_flags_and_denies_engine_owned_flags() {
    assert_eq!(LAYER_A_SETTINGS, rule_eval::ACTOOL_LAYER_A_CANONICAL_ORDER);
    // Verify ENGINE_OWNED_ACTOOL_FLAGS stays strictly sorted and deduplicated.
    for pair in ENGINE_OWNED_ACTOOL_FLAGS.windows(2) {
        assert!(
            pair[0] < pair[1],
            "ENGINE_OWNED_ACTOOL_FLAGS must be strictly sorted/unique: {} vs {}",
            pair[0],
            pair[1]
        );
    }

    // Home Assistant's exact `ASSETCATALOG_OTHER_FLAGS` passes cleanly.
    let ha = target(&[(
        "ASSETCATALOG_OTHER_FLAGS",
        "$(inherited) --enable-icon-stack-fallback-generation=disabled",
    )]);
    assert_eq!(
        extra_actool_flags(&ha),
        Ok(vec![
            "--enable-icon-stack-fallback-generation=disabled".to_string()
        ])
    );
    assert!(issues(&ha, ApplePlatform::IosSimulator).is_empty());

    // Two-token form for a known value-taking flag + non-path value is admitted, and a
    // standalone no-value flag is admitted.
    let two_tok = target(&[(
        "ASSETCATALOG_OTHER_FLAGS",
        "--enable-icon-stack-fallback-generation disabled --some-bool-toggle",
    )]);
    assert_eq!(
        extra_actool_flags(&two_tok),
        Ok(vec![
            "--enable-icon-stack-fallback-generation".to_string(),
            "disabled".to_string(),
            "--some-bool-toggle".to_string(),
        ])
    );

    // Every engine-owned/printing/daemon-IPC flag, malformed flag (`-`, `--`, uppercase),
    // positional arg after a non-value flag, dangling value flag, response file, unresolved
    // macro, or case-insensitive external path/extension fails closed.
    for bad in [
        "--compile /tmp/x",
        "--compile=/tmp/x",
        "--car-filename Custom.car",
        "--dump-assets",
        "--print-asset-tag-combinations",
        "--print-diagnostic-categories",
        "--quit",
        "--quit-all-idle-servers",
        "--clear-shared-memory",
        "--show-shared-memory",
        "--bundle Foo",
        "--environment KEY=VAL",
        "--persona default",
        "--sending-client-environment",
        "--include-language en",
        "--export-build-intermediary /tmp/x",
        "--output-partial-info-plist /tmp/p.plist",
        "--output-format xml1",
        "--errors",
        "--warnings",
        "--notices",
        "--app-icon OtherIcon",
        "--accent-color Red",
        "--widget-background-color Blue",
        "--platform iphoneos",
        "--minimum-deployment-target 16.0",
        "--target-device ipad",
        "--enable-on-demand-resources YES",
        "--asset-pack-output-specifications /tmp/odr.plist",
        "--output-info-plist /tmp/info.plist",
        "--generate-swift-asset-symbols /tmp/Symbols.swift",
        "--generate-objc-asset-symbols /tmp/Symbols",
        "--export-dependency-info /tmp/dep.txt",
        "-",
        "--",
        "-- ExtraCatalog",
        "---weird",
        "-x",
        "--COMPILE=/tmp/x",
        "--custom-flag=",
        "--unknown-bool-flag PositionalCatalog",
        "--enable-icon-stack-fallback-generation",
        "--enable-icon-stack-fallback-generation --another-flag",
        "@extra.rsp",
        "$(UNRESOLVED_ACTOOL_FLAG)",
        "/tmp/Extra.xcassets",
        "--custom-flag=/tmp/secret.plist",
        "--custom-flag=../outside.json",
        "--custom-flag=ASSETS.XCASSETS",
        "--custom-flag=Info.PLIST",
        "--custom-flag=data.JSON",
        "--custom-flag=App.ICON",
        "--custom-flag=Sprites.SPRITEATLAS",
        "--custom-flag=Pack.XCSTICKERS",
        "--custom-flag=Assets.CAR",
        "--custom-flag=Symbols.SWIFT",
        "--custom-flag=Header.H",
        "--custom-flag=Impl.M",
        "--custom-flag=Localizable.STRINGS",
        "--custom-flag=notes.TXT",
        "--custom-flag=deps.D",
        "--custom-flag=.",
        "--custom-flag=~",
    ] {
        let t = target(&[("ASSETCATALOG_OTHER_FLAGS", bad)]);
        assert!(
            extra_actool_flags(&t).is_err(),
            "ASSETCATALOG_OTHER_FLAGS={bad:?} must fail closed"
        );
        let iss = issues(&t, ApplePlatform::IosSimulator);
        assert!(
            iss.iter().any(|(k, _)| k == "ASSETCATALOG_OTHER_FLAGS"),
            "ASSETCATALOG_OTHER_FLAGS={bad:?} must report an issue: {iss:?}"
        );
    }

    // Invalid values and explicit `""` on default-YES / non-empty-default Layer A AssetCatalog
    // options fail closed too.
    for (k, bad) in [
        ("ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE", "turbo"),
        ("ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE", ""),
        ("ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT", "MAYBE"),
        (
            "ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS",
            "$(UNRESOLVED)",
        ),
        ("ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS", ""),
    ] {
        let t = target(&[(k, bad)]);
        assert!(
            issues(&t, ApplePlatform::IosSimulator)
                .iter()
                .any(|(ik, _)| ik == k),
            "{k}={bad:?} must fail closed"
        );
    }

    // Collecting issues across multiple Layer A AssetCatalog options MUST NOT short-circuit
    // on the first failure (both invalid mode AND denied `ASSETCATALOG_OTHER_FLAGS` reported).
    let multi = target(&[
        ("ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE", "turbo"),
        ("ASSETCATALOG_OTHER_FLAGS", "--compile /tmp/x"),
    ]);
    let multi_issues = issues(&multi, ApplePlatform::IosSimulator);
    assert!(
        multi_issues
            .iter()
            .any(|(k, _)| k == "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE")
            && multi_issues
                .iter()
                .any(|(k, _)| k == "ASSETCATALOG_OTHER_FLAGS"),
        "expected both issues without short-circuit: {multi_issues:?}"
    );
}

#[test]
fn compress_pngs_resolves_platform_defaults_overrides_and_fails_closed_on_bad_values() {
    let empty = target(&[]);
    assert_eq!(
        compress_pngs_for_developer_dir(&empty, ApplePlatform::IosSimulator, None),
        Ok(true)
    );
    assert_eq!(
        compress_pngs_for_developer_dir(&empty, ApplePlatform::MacOs, None),
        Ok(false)
    );
    // `--compress-pngs` stays separated from `extra_actool_flags` so default builds stay on the
    // pure-Rust `xcloom-car` fast path.
    assert_eq!(extra_actool_flags(&empty), Ok(Vec::new()));

    // `COMPRESS_PNG_FILES = NO` disables PNG compression on iOS; `YES` enables it on macOS.
    let png_no = target(&[("COMPRESS_PNG_FILES", "NO")]);
    assert_eq!(
        compress_pngs_for_developer_dir(&png_no, ApplePlatform::IosSimulator, None),
        Ok(false)
    );
    assert!(issues(&png_no, ApplePlatform::IosSimulator).is_empty());

    let png_yes = target(&[("COMPRESS_PNG_FILES", "YES")]);
    assert_eq!(
        compress_pngs_for_developer_dir(&png_yes, ApplePlatform::MacOs, None),
        Ok(true)
    );
    assert!(issues(&png_yes, ApplePlatform::MacOs).is_empty());

    // Explicit `ASSETCATALOG_COMPILER_COMPRESS_PNGS` overrides `COMPRESS_PNG_FILES`.
    let override_yes = target(&[
        ("COMPRESS_PNG_FILES", "NO"),
        ("ASSETCATALOG_COMPILER_COMPRESS_PNGS", "YES"),
    ]);
    assert_eq!(
        compress_pngs_for_developer_dir(&override_yes, ApplePlatform::IosSimulator, None),
        Ok(true)
    );
    let override_no = target(&[
        ("COMPRESS_PNG_FILES", "YES"),
        ("ASSETCATALOG_COMPILER_COMPRESS_PNGS", "NO"),
    ]);
    assert_eq!(
        compress_pngs_for_developer_dir(&override_no, ApplePlatform::IosSimulator, None),
        Ok(false)
    );

    // Invalid, unresolved, and default-YES empty values fail closed without short-circuiting.
    for (k, bad) in [
        ("COMPRESS_PNG_FILES", "BOGUS"),
        ("COMPRESS_PNG_FILES", "$(CUSTOM_PNG)"),
        ("COMPRESS_PNG_FILES", ""),
        ("ASSETCATALOG_COMPILER_COMPRESS_PNGS", "MAYBE"),
        (
            "ASSETCATALOG_COMPILER_COMPRESS_PNGS",
            "$(CUSTOM_ACTOOL_PNG)",
        ),
        ("ASSETCATALOG_COMPILER_COMPRESS_PNGS", ""),
    ] {
        let t = target(&[(k, bad)]);
        assert!(
            compress_pngs_for_developer_dir(&t, ApplePlatform::IosSimulator, None).is_err(),
            "{k}={bad:?} on iOS must fail closed"
        );
        assert!(
            !issues(&t, ApplePlatform::IosSimulator).is_empty(),
            "{k}={bad:?} on iOS must report an issue"
        );
    }

    // Explicit `ASSETCATALOG_COMPILER_COMPRESS_PNGS = YES` must NOT mask an invalid
    // `COMPRESS_PNG_FILES` that also governs loose PNG copying (`CopyPNGFile.xcspec`).
    let masked = target(&[
        ("ASSETCATALOG_COMPILER_COMPRESS_PNGS", "YES"),
        ("COMPRESS_PNG_FILES", "BOGUS"),
    ]);
    assert!(
        issues(&masked, ApplePlatform::IosSimulator)
            .iter()
            .any(|(k, v)| k == "COMPRESS_PNG_FILES" && v == "BOGUS"),
        "invalid COMPRESS_PNG_FILES must fail closed even when ASSETCATALOG_COMPILER_COMPRESS_PNGS is set"
    );

    // Explicit `""` on macOS (where platform default is already `NO`) stays `Ok(false)`.
    let mac_empty = target(&[("COMPRESS_PNG_FILES", "")]);
    assert_eq!(
        compress_pngs_for_developer_dir(&mac_empty, ApplePlatform::MacOs, None),
        Ok(false)
    );
}

#[test]
fn sticker_actool_flags_inherit_darwin_product_types_and_validate_explicit_overrides() {
    let mut sticker_pack = target(&[]);
    sticker_pack.product_type =
        "com.apple.product-type.app-extension.messages-sticker-pack".to_string();
    sticker_pack.bundle_id = "org.example.app.Stickers".to_string();
    assert_eq!(
        extra_actool_flags_for_platform(&sticker_pack, ApplePlatform::IosSimulator),
        Ok(vec![
            "--include-sticker-content".to_string(),
            "--stickers-icon-role".to_string(),
            "extension".to_string(),
            "--sticker-pack-identifier-prefix".to_string(),
            "org.example.app.Stickers.sticker-pack.".to_string(),
        ])
    );

    let mut messages_ext = target(&[]);
    messages_ext.product_type = "com.apple.product-type.app-extension.messages".to_string();
    assert_eq!(
        extra_actool_flags_for_platform(&messages_ext, ApplePlatform::IosSimulator),
        Ok(vec![
            "--include-sticker-content".to_string(),
            "--stickers-icon-role".to_string(),
            "extension".to_string(),
        ])
    );

    let mut messages_app = target(&[]);
    messages_app.product_type = "com.apple.product-type.application.messages".to_string();
    assert_eq!(
        extra_actool_flags_for_platform(&messages_app, ApplePlatform::IosSimulator),
        Ok(vec![
            "--stickers-icon-role".to_string(),
            "host-app".to_string(),
        ])
    );

    // Invalid / unresolved sticker settings fail closed through Layer A evaluation.
    let bad_role = target(&[("ASSETCATALOG_COMPILER_TARGET_STICKERS_ICON_ROLE", "bogus")]);
    assert!(extra_actool_flags_for_platform(&bad_role, ApplePlatform::IosSimulator).is_err());
    assert!(issues(&bad_role, ApplePlatform::IosSimulator)
        .iter()
        .any(|(k, v)| k == "ASSETCATALOG_COMPILER_TARGET_STICKERS_ICON_ROLE" && v == "bogus"));
    let bad_prefix = target(&[(
        "ASSETCATALOG_COMPILER_STICKER_PACK_IDENTIFIER_PREFIX",
        "$(UNKNOWN_PREFIX).",
    )]);
    assert!(extra_actool_flags_for_platform(&bad_prefix, ApplePlatform::IosSimulator).is_err());
}
