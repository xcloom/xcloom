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

fn verify_tool_options_cross_version(opts: &[super::xcspec::ParsedToolOption]) {
    use std::collections::BTreeSet;
    assert!(opts.len() > 300, "only {} tool options read", opts.len());
    let tools: BTreeSet<&str> = opts.iter().map(|o| o.tool.as_str()).collect();
    for required_tool in ["Clang", "Swift", "Ld", "Libtool"] {
        assert!(
            tools.contains(required_tool),
            "installed Xcode tool options missing tool '{required_tool}'"
        );
    }
    let live_keys: BTreeSet<(&str, &str)> = opts
        .iter()
        .map(|o| (o.name.as_str(), o.tool.as_str()))
        .collect();
    for required in [
        ("ALL_OTHER_LDFLAGS", "Ld"),
        ("ALL_OTHER_LIBTOOLFLAGS", "Libtool"),
        ("OTHER_SWIFT_FLAGS", "Swift"),
        ("SWIFT_ACTIVE_COMPILATION_CONDITIONS", "Swift"),
        ("CLANG_ENABLE_MODULES", "Clang"),
        ("GCC_OPTIMIZATION_LEVEL", "Clang"),
        ("LD_RUNPATH_SEARCH_PATHS", "Ld"),
    ] {
        assert!(
            live_keys.contains(&required),
            "installed Xcode tool options missing core option {required:?}"
        );
    }
    let snap_keys: BTreeSet<(&str, &str)> = tool_options::TOOL_OPTIONS
        .iter()
        .map(|(n, _, t)| (*n, *t))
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
    use super::xcspec::{read_tool_options, render_tool_options};
    let opts = read_tool_options(&spec_root(dd)).unwrap();
    verify_tool_options_cross_version(&opts);
    let build = xcode_build(dd);
    let rendered = render_tool_options(&opts, &build);
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/product_spec/tool_options.rs");
    if std::env::var_os("XCLOOM_REGEN_PRODUCT_SPEC").is_some() {
        std::fs::write(&path, &rendered).unwrap();
        return;
    }
    if tool_options::TOOL_OPTIONS_XCODE_BUILD != build && !strict_xcode_snapshot_check() {
        return;
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        rendered,
        "Xcode {build} compiler/linker options differ from tool_options.rs ({}); review and regenerate with XCLOOM_REGEN_PRODUCT_SPEC=1",
        tool_options::TOOL_OPTIONS_XCODE_BUILD
    );
}

#[test]
fn capability_table_replaces_the_two_hand_written_lists() {
    use super::capability::{supports_identifier, Engine};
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
        "com.apple.product-type.watchkit2-extension",
        "com.apple.product-type.application.on-demand-install-capable",
        "com.apple.product-type.application.messages",
        "com.apple.product-type.xpc-service",
        "com.apple.product-type.bundle.ui-testing",
    ] {
        assert!(supports_identifier(id, Engine::Direct), "{id}");
        assert!(!supports_identifier(id, Engine::Linux), "{id}");
    }
    // Delegated or unknown on both.
    assert!(!supports_identifier(
        "com.apple.product-type.app-extension.messages",
        Engine::Direct
    ));
    assert!(!supports_identifier("com.example.custom", Engine::Direct));
}
