use super::xcspec::{read_product_records, render_snapshot, spec_root};
use super::*;
use std::path::{Path, PathBuf};

fn installed_developer_dir() -> Option<PathBuf> {
    let dd = std::env::var("DEVELOPER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/Applications/Xcode.app/Contents/Developer"));
    spec_root(&dd).is_dir().then_some(dd)
}

fn xcode_build(dd: &Path) -> String {
    let plist = dd.parent().unwrap().join("version.plist");
    plist::Value::from_file(plist)
        .ok()
        .and_then(|v| {
            v.as_dictionary()?
                .get("ProductBuildVersion")?
                .as_string()
                .map(str::to_string)
        })
        .unwrap_or_default()
}

fn strict_xcode_snapshot_check() -> bool {
    std::env::var_os("XCLOOM_STRICT_XCODE_SNAPSHOT").is_some()
}

fn resolve_parsed_depth(
    records: &[super::xcspec::ParsedRecord],
    identifier: &str,
    chain: &[&str],
    depth: usize,
) -> Option<ResolvedSpec> {
    if depth > 16 {
        return None;
    }
    let rec = chain.iter().find_map(|d| {
        records
            .iter()
            .find(|r| r.identifier == identifier && r.domain == *d)
    })?;
    let mut out = rec
        .based_on
        .as_deref()
        .and_then(|parent| match parent.split_once(':') {
            Some((domain, id)) if !domain.contains('.') => {
                resolve_parsed_depth(records, id, &chain_from(domain, chain), depth + 1)
            }
            _ => resolve_parsed_depth(records, parent, chain, depth + 1),
        })
        .unwrap_or_default();
    for (k, v) in &rec.props {
        let value = match out.props.get(k.as_str()) {
            Some(parent) => v.replace("$(inherited)", parent),
            None => v.replace("$(inherited)", ""),
        };
        out.props.insert(k.clone(), value.trim().to_string());
    }
    Some(out)
}

fn verify_product_records_cross_version(records: &[super::xcspec::ParsedRecord]) {
    use std::collections::BTreeSet;
    assert!(
        records.len() >= 20,
        "only {} product types read",
        records.len()
    );
    let live_ids: BTreeSet<&str> = records.iter().map(|r| r.identifier.as_str()).collect();
    let snap_ids: BTreeSet<&str> = snapshot::RECORDS.iter().map(|r| r.identifier).collect();
    let shared = live_ids.intersection(&snap_ids).count();
    let min_shared = (live_ids.len() * 85) / 100;
    assert!(
        shared >= min_shared,
        "live Xcode product-type overlap too low: {shared}/{} identifiers match snapshot ({})",
        live_ids.len(),
        snapshot::SNAPSHOT_XCODE_BUILD
    );

    // Core product types parsed from the installed Xcode must agree with the snapshot on
    // WRAPPER_EXTENSION, MACH_O_TYPE, and LD_ENTRY_POINT.
    for (id, platform) in [
        ("com.apple.product-type.application", ApplePlatform::Ios),
        ("com.apple.product-type.app-extension", ApplePlatform::Ios),
        (
            "com.apple.product-type.extensionkit-extension",
            ApplePlatform::Ios,
        ),
        ("com.apple.product-type.framework", ApplePlatform::Ios),
        ("com.apple.product-type.library.static", ApplePlatform::Ios),
        ("com.apple.product-type.library.dynamic", ApplePlatform::Ios),
        ("com.apple.product-type.bundle", ApplePlatform::MacOs),
    ] {
        let live = resolve_parsed_depth(records, id, domain_chain(platform), 0)
            .unwrap_or_else(|| panic!("live Xcode specs missing core product type {id}"));
        let snap = resolve(id, platform)
            .unwrap_or_else(|| panic!("snapshot missing core product type {id}"));
        for key in ["WRAPPER_EXTENSION", "MACH_O_TYPE", "LD_ENTRY_POINT"] {
            assert_eq!(
                live.get(key),
                snap.get(key),
                "core property {key} for {id} ({platform:?}) drifted between installed Xcode and snapshot"
            );
        }
    }
}

fn verify_tool_options_cross_version(
    specs: &super::xcspec::ParsedToolSpecs,
    allow_optional_older: bool,
) {
    use std::collections::BTreeSet;
    let opts = &specs.options;
    let blocks = &specs.blocks;
    assert!(opts.len() > 400, "only {} tool options read", opts.len());
    assert!(
        blocks.len() >= 10,
        "only {} tool spec blocks read",
        blocks.len()
    );
    let tools: BTreeSet<&str> = opts.iter().map(|o| o.tool.as_str()).collect();
    for required_tool in [
        "Clang",
        "Swift",
        "Ld",
        "Libtool",
        "AssetCatalogCompiler",
        "MetalCompiler",
        "MetalLinker",
    ] {
        assert!(
            tools.contains(required_tool),
            "installed Xcode tool options missing tool '{required_tool}'"
        );
    }
    for o in opts {
        assert_eq!(
            o.rule_hash.len(),
            super::xcspec::RULE_HASH_HEX_LEN,
            "unexpected rule_hash length for {}: {:?}",
            o.name,
            o.rule_hash
        );
        assert!(
            o.rule_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "non-hex rule_hash for {}: {:?}",
            o.name,
            o.rule_hash
        );
    }
    for b in blocks {
        assert_eq!(
            b.header_hash.len(),
            super::xcspec::RULE_HASH_HEX_LEN,
            "unexpected header_hash length for {} ({}): {:?}",
            b.tool,
            b.identifier,
            b.header_hash
        );
        assert!(
            b.header_hash
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "non-hex header_hash for {} ({}): {:?}",
            b.tool,
            b.identifier,
            b.header_hash
        );
    }
    let live_blocks: BTreeSet<(&str, &str, &str)> = blocks
        .iter()
        .map(|b| (b.tool.as_str(), b.identifier.as_str(), b.domain.as_str()))
        .collect();
    for required_block in [
        ("Swift", "com.apple.xcode.tools.swift.compiler", ""),
        ("Clang", "com.apple.compilers.llvm.clang.1_0", ""),
        ("Ld", "com.apple.pbx.linkers.ld", ""),
        ("Ld", "com.apple.pbx.linkers.ld", "embedded-simulator"),
        ("Libtool", "com.apple.pbx.linkers.libtool", ""),
        (
            "AssetCatalogCompiler",
            "com.apple.compilers.assetcatalog",
            "darwin",
        ),
        (
            "AssetCatalogCompiler",
            "com.apple.compilers.assetcatalog",
            "watchos-shared",
        ),
        (
            "AssetCatalogCompiler",
            "com.apple.compilers.assetcatalog",
            "appletvos-shared",
        ),
        (
            "AssetCatalogCompiler",
            "com.apple.compilers.assetcatalog",
            "xros-shared",
        ),
        ("MetalCompiler", "com.apple.compilers.metal", "darwin"),
        ("MetalLinker", "com.apple.compilers.metal-linker", "darwin"),
    ] {
        assert!(
            live_blocks.contains(&required_block),
            "installed Xcode spec blocks missing core/domain block {required_block:?}"
        );
    }
    if !allow_optional_older {
        let darwin_libtool = ("Libtool", "com.apple.pbx.linkers.libtool", "darwin");
        assert!(
            live_blocks.contains(&darwin_libtool),
            "installed Xcode 27+ spec blocks missing core/domain block {darwin_libtool:?}"
        );
    }
    let live_keys: BTreeSet<(&str, &str)> = opts
        .iter()
        .map(|o| (o.name.as_str(), o.tool.as_str()))
        .collect();
    for required in [
        ("ALL_OTHER_LDFLAGS", "Ld"),
        ("ALL_OTHER_LIBTOOLFLAGS", "Libtool"),
        ("LIBTOOL_DEPLOYMENT_TARGET", "Libtool"),
        ("LD_ENTITLEMENTS_SECTION", "Ld"),
        ("LD_ENTITLEMENTS_SECTION_DER", "Ld"),
        ("OTHER_SWIFT_FLAGS", "Swift"),
        ("SWIFT_ACTIVE_COMPILATION_CONDITIONS", "Swift"),
        ("CLANG_ENABLE_MODULES", "Clang"),
        ("GCC_OPTIMIZATION_LEVEL", "Clang"),
        ("LD_RUNPATH_SEARCH_PATHS", "Ld"),
        ("ASSETCATALOG_COMPILER_APPICON_NAME", "AssetCatalogCompiler"),
        (
            "ASSETCATALOG_COMPILER_COMPLICATION_NAME",
            "AssetCatalogCompiler",
        ),
        (
            "ASSETCATALOG_COMPILER_LEADERBOARD_IDENTIFIER_PREFIX",
            "AssetCatalogCompiler",
        ),
        (
            "ASSETCATALOG_COMPILER_FLATTENED_APP_ICON_PATH",
            "AssetCatalogCompiler",
        ),
        (
            "ASSETCATALOG_COMPILER_WIDGET_BACKGROUND_COLOR_NAME",
            "AssetCatalogCompiler",
        ),
        (
            "ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE",
            "AssetCatalogCompiler",
        ),
        ("MTL_MATH_MODE", "MetalCompiler"),
        ("MTL_ENABLE_DEBUG_INFO", "MetalCompiler"),
        ("MTLLINKER_FLAGS", "MetalLinker"),
        ("MTLLINKER_INCLUDE_SOURCE", "MetalLinker"),
    ] {
        assert!(
            live_keys.contains(&required),
            "installed Xcode tool options missing core option {required:?}"
        );
    }
    if !allow_optional_older {
        let darwin_libtool_opt = ("LIBTOOL_NO_WARNING_FOR_NO_SYMBOLS", "Libtool");
        assert!(
            live_keys.contains(&darwin_libtool_opt),
            "installed Xcode 27+ tool options missing core option {darwin_libtool_opt:?}"
        );
    }
    let snap_keys: BTreeSet<(&str, &str)> = tool_options::TOOL_OPTIONS
        .iter()
        .map(|(n, _, t, _, _)| (*n, *t))
        .collect();
    let shared = live_keys.intersection(&snap_keys).count();
    let min_shared = (live_keys.len() * 85) / 100;
    assert!(
        shared >= min_shared,
        "live Xcode tool-option overlap too low: {shared}/{} options match tool_options.rs ({})",
        live_keys.len(),
        tool_options::TOOL_OPTIONS_XCODE_BUILD
    );
}

/// The checked-in snapshot must equal what the installed Xcode's specifications say when the
/// installed Xcode matches the snapshot build (or when `XCLOOM_STRICT_XCODE_SNAPSHOT=1` is set).
/// On a different installed Xcode build (for example, CI runners on Xcode 26 vs a snapshot
/// generated from Xcode 27), live `.xcspec` parsing and core semantic invariants are still
/// verified end-to-end. On a Mac without Xcode this fails; on Linux there is no Xcode.
#[test]
fn snapshot_matches_installed_xcode_specs() {
    let Some(dd) = installed_developer_dir() else {
        if cfg!(target_os = "macos") {
            panic!("Xcode specifications not found; set DEVELOPER_DIR");
        }
        return;
    };
    check_tool_options_snapshot(&dd);
    let records = read_product_records(&spec_root(&dd)).unwrap();
    verify_product_records_cross_version(&records);
    let build = xcode_build(&dd);
    let rendered = render_snapshot(&records, &build);
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/product_spec/snapshot.rs");
    if std::env::var_os("XCLOOM_REGEN_PRODUCT_SPEC").is_some() {
        std::fs::write(&path, &rendered).unwrap();
        return;
    }
    if snapshot::SNAPSHOT_XCODE_BUILD != build && !strict_xcode_snapshot_check() {
        return;
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        rendered,
        "snapshot.rs is stale for Xcode {build} (snapshot {}); regenerate with XCLOOM_REGEN_PRODUCT_SPEC=1",
        snapshot::SNAPSHOT_XCODE_BUILD
    );
}

#[test]
fn every_kind_resolves_and_extension_entry_points_follow_the_specs() {
    for kind in ProductKind::all() {
        assert_eq!(ProductKind::from_identifier(kind.identifier()), Some(kind));
    }
    assert_eq!(ProductKind::from_identifier("com.example.unknown"), None);
    let ep = |id: &str, p| resolve(id, p).and_then(|r| r.entry_point().map(str::to_string));
    use ApplePlatform::*;
    for p in [Ios, IosSimulator, MacOs, VisionOs] {
        assert_eq!(
            ep("com.apple.product-type.app-extension", p).as_deref(),
            Some("_NSExtensionMain")
        );
        // ExtensionKit inherits it (BasedOn app-extension).
        assert_eq!(
            ep("com.apple.product-type.extensionkit-extension", p).as_deref(),
            Some("_NSExtensionMain")
        );
    }
    assert_eq!(
        ep("com.apple.product-type.watchkit2-extension", WatchOs).as_deref(),
        Some("_WKExtensionMain")
    );
    assert_eq!(
        ep("com.apple.product-type.tv-app-extension", TvOs).as_deref(),
        Some("_TVExtensionMain")
    );
    assert_eq!(
        ep("com.apple.product-type.tv-broadcast-extension", TvOs).as_deref(),
        Some("_NSExtensionMain")
    );
    assert_eq!(ep("com.apple.product-type.application", Ios), None);

    let clip = resolve(
        "com.apple.product-type.application.on-demand-install-capable",
        Ios,
    )
    .unwrap();
    assert!(clip.product_ldflags().iter().any(|w| w == "AppClip"));
    assert!(clip
        .entitlements
        .iter()
        .any(|e| e == "com.apple.developer.on-demand-install-capable"));

    let sticker = resolve(
        "com.apple.product-type.app-extension.messages-sticker-pack",
        IosSimulator,
    )
    .unwrap();
    assert_eq!(
        sticker.stub_binary_source(),
        Some("$(PLATFORM_DIR)/Library/Application Support/MessagesApplicationExtensionStub/MessagesApplicationExtensionStub")
    );
}

#[test]
fn inheritance_prefers_specific_domains_and_expands_inherited() {
    let recs = [
        SpecRecord {
            identifier: "p.parent",
            domain: "darwin",
            based_on: None,
            props: &[("PRODUCT_SPECIFIC_LDFLAGS", "-framework A")],
            entitlements: &[],
            info_plist_additions: &[],
        },
        SpecRecord {
            identifier: "p.child",
            domain: "darwin",
            based_on: Some("p.parent"),
            props: &[("PRODUCT_SPECIFIC_LDFLAGS", "$(inherited) -framework B")],
            entitlements: &["e1"],
            info_plist_additions: &[],
        },
        SpecRecord {
            identifier: "p.child",
            domain: "watchos",
            based_on: Some("p.parent"),
            props: &[("LD_ENTRY_POINT", "_W")],
            entitlements: &[],
            info_plist_additions: &[],
        },
    ];
    let ios = resolve_in(&recs, "p.child", ApplePlatform::Ios).unwrap();
    assert_eq!(
        ios.get("PRODUCT_SPECIFIC_LDFLAGS"),
        Some("-framework A -framework B")
    );
    assert_eq!(ios.entitlements, vec!["e1".to_string()]);
    let watch = resolve_in(&recs, "p.child", ApplePlatform::WatchOs).unwrap();
    assert_eq!(watch.entry_point(), Some("_W"));
    assert_eq!(watch.get("PRODUCT_SPECIFIC_LDFLAGS"), Some("-framework A"));
    assert!(resolve_in(&recs, "p.missing", ApplePlatform::Ios).is_none());
}

#[test]
fn a_domain_prefixed_parent_is_resolved_from_that_domain() {
    // The snapshot's watchOS application is `BasedOn = embedded:com.apple.product-type.application`.
    let watch = resolve("com.apple.product-type.application", ApplePlatform::WatchOs).unwrap();
    assert_eq!(watch.get("MACH_O_TYPE"), Some("mh_execute"));
    assert_eq!(watch.get("WRAPPER_EXTENSION"), Some("app"));

    let recs = [
        SpecRecord {
            identifier: "p.lib",
            domain: "",
            based_on: None,
            props: &[("A", "default")],
            entitlements: &[],
            info_plist_additions: &[],
        },
        SpecRecord {
            identifier: "p.lib",
            domain: "iphoneos",
            based_on: Some("default:p.lib"),
            props: &[("B", "ios")],
            entitlements: &[],
            info_plist_additions: &[],
        },
    ];
    let ios = resolve_in(&recs, "p.lib", ApplePlatform::Ios).unwrap();
    assert_eq!((ios.get("A"), ios.get("B")), (Some("default"), Some("ios")));
}

/// The stub paths in the specs exist in the installed Xcode (the old hand-written sticker pack
/// path, `Developer/Library/ApplicationSupport/...`, did not).
#[test]
fn stub_binary_paths_exist_in_the_installed_xcode() {
    let Some(dd) = installed_developer_dir() else {
        return;
    };
    let platform_dir = dd.join("Platforms/iPhoneSimulator.platform");
    for id in [
        "com.apple.product-type.app-extension.messages-sticker-pack",
        "com.apple.product-type.application.messages",
    ] {
        let raw = resolve(id, ApplePlatform::IosSimulator)
            .and_then(|s| s.stub_binary_source().map(str::to_string))
            .unwrap_or_else(|| panic!("{id} has no stub"));
        let path = raw.replace("$(PLATFORM_DIR)", &platform_dir.display().to_string());
        assert!(Path::new(&path).is_file(), "{path}");
    }
}

fn check_tool_options_snapshot(dd: &Path) {
    use super::xcspec::test_snapshot::{extract_rule_store_slice, render_rule_store_snapshot_json};
    use super::xcspec::{read_tool_specs_with_optional, render_tool_options};
    let build = xcode_build(dd);
    let regen = std::env::var_os("XCLOOM_REGEN_PRODUCT_SPEC").is_some();
    let allow_optional_older =
        !regen && super::live::xcode_build_allows_optional_older_specs(&build);
    let specs = read_tool_specs_with_optional(&spec_root(dd), allow_optional_older).unwrap();
    verify_tool_options_cross_version(&specs, allow_optional_older);
    let rendered = render_tool_options(&specs, &build);
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/product_spec/tool_options.rs");
    let mut layer_a_seeds: Vec<&str> = super::rule_eval::CERTIFIED_LAYER_A_ORDER_GROUPS
        .iter()
        .flat_map(|g| g.iter().copied())
        .collect();
    layer_a_seeds.extend([
        "MTL_PREPROCESSOR_DEFINITIONS",
        "MTL_LANGUAGE_REVISION_optgen",
        "MTL_MATH_MODE",
        "MTL_MATH_FP32_FUNCTIONS",
        "MTL_ENABLE_MODULES",
        "MTL_ENABLE_DEBUG_INFO",
        "MTL_OPTIMIZATION_LEVEL",
        "MTL_COMPILER_FLAGS",
    ]);
    let layer_a_slice = extract_rule_store_slice(&specs.rule_store, &layer_a_seeds);
    let rendered_layer_a = render_rule_store_snapshot_json(&layer_a_slice);
    let layer_a_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/product_spec/layer_a_test_snapshot.json");
    if std::env::var_os("XCLOOM_REGEN_PRODUCT_SPEC").is_some() {
        std::fs::write(&path, &rendered).unwrap();
        std::fs::write(&layer_a_path, &rendered_layer_a).unwrap();
        return;
    }
    if tool_options::TOOL_OPTIONS_XCODE_BUILD != build && !strict_xcode_snapshot_check() {
        return;
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        rendered,
        "Xcode {build} tool specifications differ from tool_options.rs ({}); review and regenerate with XCLOOM_REGEN_PRODUCT_SPEC=1",
        tool_options::TOOL_OPTIONS_XCODE_BUILD
    );
    assert_eq!(
        std::fs::read_to_string(&layer_a_path).unwrap(),
        rendered_layer_a,
        "Xcode {build} Layer A rule snapshot differs from layer_a_test_snapshot.json ({}); regenerate with XCLOOM_REGEN_PRODUCT_SPEC=1",
        tool_options::TOOL_OPTIONS_XCODE_BUILD
    );
}

#[test]
fn spec_root_prefers_swiftbuild_ideplugin_then_xcbuild_then_swiftbuild_root() {
    let td = tempfile::tempdir().unwrap();
    let contents = td.path().join("Xcode.app/Contents");
    let dd = contents.join("Developer");
    let shared = contents.join("SharedFrameworks");
    let swb_root = shared.join("SwiftBuild.framework");
    let swb_ide = swb_root.join(
        "Versions/A/PlugIns/SWBBuildService.bundle/Contents/PlugIns/XCBSpecifications.ideplugin",
    );
    let xcb_root = shared.join("XCBuild.framework");

    // SwiftBuild-only (no ideplugin, no XCBuild): resolves to SwiftBuild.framework.
    std::fs::create_dir_all(&swb_root).unwrap();
    assert_eq!(spec_root(&dd), swb_root);

    // XCBuild present without SwiftBuild ideplugin: prefers XCBuild.framework.
    std::fs::create_dir_all(&xcb_root).unwrap();
    assert_eq!(spec_root(&dd), xcb_root);

    // SwiftBuild ideplugin present: prefers SwiftBuild's canonical ideplugin.
    std::fs::create_dir_all(&swb_ide).unwrap();
    assert_eq!(spec_root(&dd), swb_ide);
}

#[test]
fn capability_table_replaces_the_two_hand_written_lists() {
    use super::capability::{capability_for_platform, supports_identifier, Capability, Engine};
    use super::ProductKind;
    use xcloom_core::config::ApplePlatform;
    for id in [
        "com.apple.product-type.application",
        "com.apple.product-type.app-extension",
        "com.apple.product-type.app-extension.messages-sticker-pack",
        "com.apple.product-type.extensionkit-extension",
        "com.apple.product-type.framework",
        "com.apple.product-type.library.static",
        "com.apple.product-type.library.dynamic",
    ] {
        assert!(supports_identifier(id, Engine::Linux), "{id}");
        assert!(supports_identifier(id, Engine::Direct), "{id}");
    }
    for id in [
        "com.apple.product-type.bundle",
        "com.apple.product-type.application.watchapp2",
        "com.apple.product-type.application.on-demand-install-capable",
        "com.apple.product-type.application.messages",
        "com.apple.product-type.app-extension.messages",
        "com.apple.product-type.app-extension.intents-service",
        "com.apple.product-type.framework.static",
        "com.apple.product-type.bundle.unit-test",
        "com.apple.product-type.bundle.ui-testing",
        "com.apple.product-type.tool",
    ] {
        assert!(supports_identifier(id, Engine::Direct), "{id}");
        assert!(!supports_identifier(id, Engine::Linux), "{id}");
    }
    // Unproved product types stay unsupported on Direct across all platforms.
    for id in [
        "com.apple.product-type.watchkit2-extension",
        "com.apple.product-type.xpc-service",
        "com.apple.product-type.system-extension",
        "com.example.custom",
    ] {
        assert!(!supports_identifier(id, Engine::Direct), "{id}");
    }
    // Platform-specific cells match eligibility.
    assert_eq!(
        capability_for_platform(ProductKind::Tool, ApplePlatform::MacOs, Engine::Direct),
        Capability::Supported
    );
    assert_eq!(
        capability_for_platform(
            ProductKind::Tool,
            ApplePlatform::IosSimulator,
            Engine::Direct
        ),
        Capability::Unsupported
    );
    assert_eq!(
        capability_for_platform(ProductKind::Framework, ApplePlatform::MacOs, Engine::Direct),
        Capability::Unsupported
    );
    assert_eq!(
        capability_for_platform(
            ProductKind::AppClip,
            ApplePlatform::IosSimulator,
            Engine::Direct
        ),
        Capability::Supported
    );
    assert_eq!(
        capability_for_platform(ProductKind::AppClip, ApplePlatform::Ios, Engine::Direct),
        Capability::Unsupported
    );
}

#[test]
fn every_tool_option_condition_in_snapshot_parses_cleanly() {
    let mut conditional_count = 0usize;
    let mut condition_total = 0usize;
    for &(name, _default, _tool, _hash, conditions) in tool_options::TOOL_OPTIONS {
        if !conditions.is_empty() {
            conditional_count += 1;
        }
        for cond in conditions {
            condition_total += 1;
            assert!(
                condition::parses_cleanly(cond),
                "snapshot condition on {name} failed to parse cleanly: {cond:?}"
            );
        }
    }
    assert!(
        conditional_count >= 100,
        "expected >= 100 conditional tool options in snapshot, got {conditional_count}"
    );
    assert!(
        condition_total >= conditional_count,
        "expected condition_total ({condition_total}) >= conditional_count ({conditional_count})"
    );

    let find = |key: &str| {
        tool_options::TOOL_OPTIONS
            .iter()
            .find(|(n, ..)| *n == key)
            .unwrap_or_else(|| panic!("missing {key} in TOOL_OPTIONS"))
    };
    assert_eq!(
        find("CLANG_ADDRESS_SANITIZER_CONTAINER_OVERFLOW").4,
        &["$(CLANG_ADDRESS_SANITIZER)"]
    );
    assert_eq!(
        find("CLANG_MODULES_AUTOLINK").4,
        &["$(CLANG_ENABLE_MODULES)"]
    );
    // Multi-definition options where at least one command-line definition is unconditional, AND
    // conditional options referenced outside `Condition` by another option (such as
    // `CLANG_COVERAGE_MAPPING` referenced by `CLANG_COVERAGE_MAPPING_LINKER_ARGS`, or `SYSROOT`
    // referenced by `CLANG_SYSROOT_LINKER_INPUT`), must record empty conditions so they stay active.
    for uncond in [
        "CLANG_INDEX_STORE_ENABLE",
        "LIBRARY_SEARCH_PATHS",
        "SDKROOT",
        "CLANG_COVERAGE_MAPPING",
        "SYSROOT",
        "__INPUT_FILE_LIST_PATH__",
    ] {
        assert!(
            find(uncond).4.is_empty(),
            "{uncond} must stay unconditional: {:?}",
            find(uncond).4
        );
    }
}

#[test]
fn parse_tool_specs_merges_multi_definition_conditions_fail_closed() {
    let swift = r#"(
        {
            Identifier = "com.example.swift";
            Options = (
                { Name = ONLY_COND; DefaultValue = NO; Condition = "$(GATE_A)"; CommandLineArgs = { YES = ("-a"); NO = (); }; },
                { Name = MULTI_COND; DefaultValue = NO; Condition = "$(GATE_B)"; CommandLineArgs = { YES = ("-b"); NO = (); }; },
                { Name = MIXED_COND; DefaultValue = NO; Condition = "$(GATE_C)"; CommandLineArgs = { YES = ("-c"); NO = (); }; },
                { Name = HELPER_PLUS_COND; DefaultValue = NO; },
                { Name = CROSS_REF_COND; DefaultValue = NO; Condition = "$(GATE_E)"; CommandLineArgs = { YES = ("-e"); NO = (); }; },
            );
        }
    )"#;
    let clang = r#"(
        {
            Identifier = "com.example.clang";
            Options = (
                { Name = MULTI_COND; DefaultValue = NO; Condition = "$(GATE_A)"; CommandLineArgs = { YES = ("-a"); NO = (); }; },
                { Name = MIXED_COND; DefaultValue = NO; CommandLineArgs = { YES = ("-c2"); NO = (); }; },
                { Name = HELPER_PLUS_COND; DefaultValue = NO; Condition = "$(GATE_D)"; CommandLineArgs = { YES = ("-d"); NO = (); }; },
                { Name = CONSUMER_OPT; DefaultValue = "$(CROSS_REF_COND)"; CommandLineArgs = { YES = ("-f"); NO = (); }; },
            );
        }
    )"#;
    let empty = "()";
    let p = Path::new("test.xcspec");
    let mut inputs: Vec<(&Path, &str)> = vec![(p, empty); xcspec::TOOL_SPEC_FILES.len()];
    inputs[0] = (p, swift);
    inputs[1] = (p, clang);
    let specs = xcspec::parse_tool_specs(inputs).unwrap();
    let get = |name: &str| {
        specs
            .options
            .iter()
            .find(|o| o.name == name)
            .unwrap_or_else(|| panic!("missing {name}"))
            .conditions
            .clone()
    };
    assert_eq!(get("ONLY_COND"), vec!["$(GATE_A)"]);
    // Sorted and deduplicated across blocks/tools.
    assert_eq!(get("MULTI_COND"), vec!["$(GATE_A)", "$(GATE_B)"]);
    // Mixed conditional + unconditional command-line definitions must fail closed (empty).
    assert!(get("MIXED_COND").is_empty());
    // Non-CLI helper definition without Condition does NOT erase the CLI definition's Condition.
    assert_eq!(get("HELPER_PLUS_COND"), vec!["$(GATE_D)"]);
    // A conditional option referenced outside `Condition` by another option must stay unconditional.
    assert!(get("CROSS_REF_COND").is_empty());
}

#[test]
fn product_type_defaults_cover_standalone_icon_behavior_and_odr() {
    use ApplePlatform::*;

    let clip_ios = resolve(
        "com.apple.product-type.application.on-demand-install-capable",
        Ios,
    )
    .unwrap();
    assert_eq!(
        clip_ios.effective_prop("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", Ios),
        Some("none")
    );
    assert_eq!(
        clip_ios.effective_prop("ENABLE_ON_DEMAND_RESOURCES", Ios),
        Some("NO")
    );

    let app_ios = resolve("com.apple.product-type.application", Ios).unwrap();
    assert_eq!(
        app_ios.get("ENABLE_ON_DEMAND_RESOURCES"),
        Some("$(__IS_NOT_MACOS)")
    );
    assert_eq!(
        app_ios.effective_prop("ENABLE_ON_DEMAND_RESOURCES", Ios),
        Some("YES")
    );
    assert_eq!(
        app_ios.effective_prop("ENABLE_ON_DEMAND_RESOURCES", IosSimulator),
        Some("YES")
    );
    let app_mac = resolve("com.apple.product-type.application", MacOs).unwrap();
    assert_eq!(
        app_mac.effective_prop("ENABLE_ON_DEMAND_RESOURCES", MacOs),
        Some("NO")
    );

    let ext_ios = resolve("com.apple.product-type.app-extension", Ios).unwrap();
    assert_eq!(
        ext_ios.effective_prop("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", Ios),
        Some("all")
    );
    // App Extension inherits from bundle (not application), so it leaves
    // ENABLE_ON_DEMAND_RESOURCES to AssetCatalogCompiler.xcspec's default `NO`.
    assert_eq!(
        ext_ios.effective_prop("ENABLE_ON_DEMAND_RESOURCES", Ios),
        None
    );

    let msg_ext = resolve("com.apple.product-type.app-extension.messages", Ios).unwrap();
    assert_eq!(
        msg_ext.effective_prop("ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR", Ios),
        Some("default")
    );
}

#[test]
fn parse_tool_specs_classifies_blocks_by_identifier_before_filename() {
    let empty_block = "()";
    let watch_with_ld = r#"(
        {
            Type = Linker;
            Identifier = com.apple.pbx.linkers.ld;
            _Domain = watchos-shared;
            Options = (
                {
                    Name = WATCH_LD_CUSTOM_FLAG;
                    Type = String;
                    CommandLineFlag = "-watch_ld_custom";
                }
            );
        }
    )"#;
    let inputs: Vec<(&Path, &str)> = xcspec::TOOL_SPEC_FILES
        .iter()
        .map(|name| {
            let text = if *name == "watchOSShared.xcspec" {
                watch_with_ld
            } else {
                empty_block
            };
            (Path::new(*name), text)
        })
        .collect();
    let parsed = xcspec::parse_tool_specs(inputs).unwrap();
    let opt = parsed
        .options
        .iter()
        .find(|o| o.name == "WATCH_LD_CUSTOM_FLAG")
        .expect("option from watchOSShared.xcspec Ld block must be parsed");
    assert_eq!(
        opt.tool, "Ld",
        "block with Identifier com.apple.pbx.linkers.ld inside watchOSShared.xcspec must classify as Ld, not AssetCatalogCompiler"
    );
}
