use super::*;

fn mk_spm_target(key: &str, tt: SpmTargetType, deps: &[&str]) -> ResolvedSpmTarget {
    let (pkg, name) = key.split_once("::").unwrap();
    ResolvedSpmTarget {
        key: key.into(),
        package_name: pkg.into(),
        package_identity: pkg.into(),
        package_root: PathBuf::from(format!("/tmp/{pkg}")),
        name: name.into(),
        module_name: name.into(),
        target_type: tt,
        target_dir: PathBuf::from(format!("/tmp/{pkg}/Sources/{name}")),
        public_headers_dir: None,
        sources: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: deps.iter().map(|s| (*s).to_string()).collect(),
        has_unrepresented_host_deps: false,
        plugin_usages: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: None,
        package_access: false,
        swift_flags: Vec::new(),
        c_flags: Vec::new(),
        cxx_flags: Vec::new(),
        c_language_standard: None,
        cxx_language_standard: None,
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        binary_xcframework_path: None,
        system_modulemap_path: None,
        header_search_dirs: Vec::new(),
    }
}

#[test]
fn plan_host_macros_direct_deduplicates_shared_swift_syntax_and_falls_back_on_plugins() {
    let mut graph = FullSpmGraph::default();
    graph.targets.insert(
        "swift-syntax::SwiftSyntax".into(),
        mk_spm_target("swift-syntax::SwiftSyntax", SpmTargetType::Regular, &[]),
    );
    graph.targets.insert(
        "swift-syntax::SwiftSyntaxMacros".into(),
        mk_spm_target(
            "swift-syntax::SwiftSyntaxMacros",
            SpmTargetType::Regular,
            &["swift-syntax::SwiftSyntax"],
        ),
    );
    graph.targets.insert(
        "case-paths::CasePathsMacros".into(),
        mk_spm_target(
            "case-paths::CasePathsMacros",
            SpmTargetType::Macro,
            &["swift-syntax::SwiftSyntaxMacros"],
        ),
    );
    graph.targets.insert(
        "case-paths::CasePaths".into(),
        mk_spm_target(
            "case-paths::CasePaths",
            SpmTargetType::Regular,
            &["case-paths::CasePathsMacros"],
        ),
    );
    graph.targets.insert(
        "stateful::StatefulMacros".into(),
        mk_spm_target(
            "stateful::StatefulMacros",
            SpmTargetType::Macro,
            &["swift-syntax::SwiftSyntaxMacros", "case-paths::CasePaths"],
        ),
    );
    let mut plugin_macro = mk_spm_target(
        "custom::PluginMacro",
        SpmTargetType::Macro,
        &["swift-syntax::SwiftSyntaxMacros"],
    );
    plugin_macro
        .plugin_usages
        .push(("CodeGenPlugin".into(), None));
    graph
        .targets
        .insert("custom::PluginMacro".into(), plugin_macro);

    let plan = plan_host_macros_direct(
        &graph,
        &[
            "case-paths::CasePathsMacros".into(),
            "stateful::StatefulMacros".into(),
            "custom::PluginMacro".into(),
        ],
    );
    assert_eq!(
        plan.direct_macro_keys,
        vec!["case-paths::CasePathsMacros", "stateful::StatefulMacros"]
    );
    assert_eq!(
        plan.fallback_macro_keys,
        vec![(
            "custom::PluginMacro".to_string(),
            "the macro uses a build tool plugin".to_string()
        )]
    );
    assert!(plan.nested_macro_keys.is_empty());
    assert_eq!(plan.shared_host_dep_keys.len(), 3);
    assert!(plan
        .shared_host_dep_keys
        .contains("swift-syntax::SwiftSyntax"));
    assert!(plan
        .shared_host_dep_keys
        .contains("swift-syntax::SwiftSyntaxMacros"));
    assert!(plan.shared_host_dep_keys.contains("case-paths::CasePaths"));

    // When only the outer macro is uncached, the inner macro is tracked in `nested_macro_keys`.
    let nested_plan = plan_host_macros_direct(&graph, &["stateful::StatefulMacros".into()]);
    assert_eq!(
        nested_plan.direct_macro_keys,
        vec!["stateful::StatefulMacros"]
    );
    assert!(nested_plan
        .nested_macro_keys
        .contains("case-paths::CasePathsMacros"));
}

#[test]
fn macro_pin_closure_follows_transitive_target_dependencies_only() {
    let mut graph = FullSpmGraph::default();
    for (key, tt, deps) in [
        ("swift-syntax::SwiftSyntax", SpmTargetType::Regular, &[][..]),
        (
            "swift-syntax::SwiftSyntaxMacros",
            SpmTargetType::Regular,
            &["swift-syntax::SwiftSyntax"][..],
        ),
        ("shim::Shim", SpmTargetType::Regular, &[][..]),
        (
            "Helpers::MacroHelpers",
            SpmTargetType::Regular,
            &["swift-syntax::SwiftSyntaxMacros", "shim::Shim"][..],
        ),
        (
            "app-macros::AppMacros",
            SpmTargetType::Macro,
            &["Helpers::MacroHelpers"][..],
        ),
        ("alamofire::Alamofire", SpmTargetType::Regular, &[][..]),
        (
            "broken::BrokenMacros",
            SpmTargetType::Macro,
            &["missing::Gone"][..],
        ),
    ] {
        graph
            .targets
            .insert(key.into(), mk_spm_target(key, tt, deps));
    }
    // swift-syntax and alamofire are checkouts named by identity; `shim` is checked out under
    // another directory name, so only its root places it in a checkout. `app-macros` and
    // `Helpers` are local path packages without pins.
    for (id, root) in [
        ("swift-syntax", "/tmp/swift-syntax"),
        ("alamofire", "/tmp/alamofire"),
        ("swift-shim", "/tmp/shim"),
    ] {
        graph
            .checkouts_by_identity
            .insert(id.into(), PathBuf::from(root));
    }
    let closure = macro_pin_closure(&graph, "app-macros::AppMacros").unwrap();
    assert_eq!(
        closure.into_iter().collect::<Vec<_>>(),
        ["shim", "swift-syntax"]
    );
    // A dependency the graph does not know leaves the closure unknown (full-file hashing).
    assert_eq!(macro_pin_closure(&graph, "broken::BrokenMacros"), None);
    assert_eq!(macro_pin_closure(&graph, "nope::Nope"), None);

    // A build tool plugin anywhere in the closure brings in a package that is not a
    // dependency edge, so the closure is unknown.
    let mut with_plugin = graph.clone();
    with_plugin
        .targets
        .get_mut("swift-syntax::SwiftSyntax")
        .unwrap()
        .plugin_usages
        .push(("Gen".into(), Some("gen-plugin".into())));
    assert_eq!(
        macro_pin_closure(&with_plugin, "app-macros::AppMacros"),
        None
    );

    // So does a dependency the graph dropped that the host macOS debug build keeps.
    let mut host_only = graph.clone();
    host_only
        .targets
        .get_mut("Helpers::MacroHelpers")
        .unwrap()
        .has_unrepresented_host_deps = true;
    assert_eq!(macro_pin_closure(&host_only, "app-macros::AppMacros"), None);
    assert!(macro_pin_closure(&host_only, "swift-syntax::SwiftSyntaxMacros").is_some());
}

/// A checked-out package `host-macros` under `root` whose macros reach helpers through
/// `.when(platforms: [.macOS])` and `.when(configuration: .debug)` edges, directly or via
/// `Bridge`, loaded as a SwiftPM graph for `platform` and configuration.
fn load_host_conditional_macro_graph(
    root: &Path,
    platform: ApplePlatform,
    is_debug: bool,
) -> FullSpmGraph {
    let pkg = root.join("SourcePackages/checkouts/host-macros");
    let names = [
        "MacHelper",
        "DebugHelper",
        "IOSHelper",
        "Bridge",
        "OnMac",
        "OnDebug",
        "OnIOS",
        "ViaBridge",
        "Plain",
    ];
    for name in names {
        let dir = pkg.join("Sources").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("{name}.swift")), "public let v = 1\n").unwrap();
    }
    fs::write(
            pkg.join("Package.swift"),
            r#"// swift-tools-version: 5.9
import PackageDescription
import CompilerPluginSupport

let package = Package(
    name: "HostMacros",
    targets: [
        .target(name: "MacHelper"),
        .target(name: "DebugHelper"),
        .target(name: "IOSHelper"),
        .target(name: "Bridge", dependencies: [.target(name: "MacHelper", condition: .when(platforms: [.macOS]))]),
        .macro(name: "OnMac", dependencies: [.target(name: "MacHelper", condition: .when(platforms: [.macOS]))]),
        .macro(name: "OnDebug", dependencies: [.target(name: "DebugHelper", condition: .when(configuration: .debug))]),
        .macro(name: "OnIOS", dependencies: [.target(name: "IOSHelper", condition: .when(platforms: [.iOS]))]),
        .macro(name: "ViaBridge", dependencies: ["Bridge"]),
        .macro(name: "Plain", dependencies: ["MacHelper"]),
    ]
)
"#,
        )
        .unwrap();
    crate::spm_graph::load_full_spm_graph(
        Path::new("/usr/bin/swift"),
        Path::new("/Applications/Xcode.app/Contents/Developer"),
        "6.4",
        &root.join("cas"),
        None,
        root,
        &[],
        &["host-macros".to_string()],
        &[],
        &[],
        platform,
        is_debug,
        false,
    )
    .unwrap()
}

/// A-2: a macro whose dependency holds only on macOS or in Debug is planned from an iOS
/// Release graph that leaves it out, and one whose dependency holds only on iOS from a graph
/// that keeps it, so its key hashes every pin; the macOS Debug graph resolves each edge as
/// the host does and narrows the key.
#[test]
fn macro_pin_closure_falls_back_for_host_only_conditional_dependencies() {
    let td = tempfile::tempdir().unwrap();
    let pinned = Some(BTreeSet::from(["host-macros".to_string()]));

    let ios_release = load_host_conditional_macro_graph(td.path(), ApplePlatform::Ios, false);
    for mtk in [
        "host-macros::OnMac",
        "host-macros::OnDebug",
        "host-macros::OnIOS",
        "host-macros::ViaBridge",
    ] {
        assert_eq!(macro_pin_closure(&ios_release, mtk), None, "{mtk}");
    }
    assert_eq!(
        macro_pin_closure(&ios_release, "host-macros::Plain"),
        pinned
    );

    let macos_debug = load_host_conditional_macro_graph(td.path(), ApplePlatform::MacOs, true);
    for mtk in [
        "host-macros::OnMac",
        "host-macros::OnDebug",
        "host-macros::OnIOS",
        "host-macros::ViaBridge",
        "host-macros::Plain",
    ] {
        assert_eq!(macro_pin_closure(&macos_debug, mtk), pinned, "{mtk}");
    }
}

/// A-2: the direct host compiler links the closure this platform's graph resolved, so a
/// macro that reaches a macOS-only or Debug-only edge in an iOS Release graph, or an iOS-only
/// edge the host build leaves out, is built with `swift build` and says why; on the macOS
/// Debug graph the same macros compile directly.
#[test]
fn plan_host_macros_direct_falls_back_for_host_only_conditional_dependencies() {
    let td = tempfile::tempdir().unwrap();
    let keys: Vec<String> = ["OnMac", "OnDebug", "OnIOS", "ViaBridge", "Plain"]
        .into_iter()
        .map(|n| format!("host-macros::{n}"))
        .collect();
    let why = "has a dependency edge that the macOS host build and this platform's graph resolve differently";

    let ios_release = load_host_conditional_macro_graph(td.path(), ApplePlatform::Ios, false);
    let plan = plan_host_macros_direct(&ios_release, &keys);
    assert_eq!(plan.direct_macro_keys, ["host-macros::Plain"]);
    assert_eq!(
        plan.fallback_macro_keys,
        [
            ("host-macros::OnMac".to_string(), format!("the macro {why}")),
            (
                "host-macros::OnDebug".to_string(),
                format!("the macro {why}")
            ),
            ("host-macros::OnIOS".to_string(), format!("the macro {why}")),
            (
                "host-macros::ViaBridge".to_string(),
                format!("dependency 'host-macros::Bridge' {why}")
            ),
        ]
    );

    let macos_debug = load_host_conditional_macro_graph(td.path(), ApplePlatform::MacOs, true);
    let plan = plan_host_macros_direct(&macos_debug, &keys);
    assert_eq!(plan.direct_macro_keys, keys);
    assert!(plan.fallback_macro_keys.is_empty());
    assert_eq!(
        plan.shared_host_dep_keys,
        BTreeSet::from(["Bridge", "DebugHelper", "MacHelper"].map(|n| format!("host-macros::{n}")))
    );
}

#[test]
fn resolve_host_macro_min_os_caps_host_version_by_sdk_version() {
    // macOS 14 host running Xcode 16 (MacOSX15.2 SDK) MUST target 14.0, not 15.0!
    assert_eq!(resolve_host_macro_min_os(Some("14.6.1"), "15.2"), "14.0");
    assert_eq!(resolve_host_macro_min_os(Some("15.3"), "15.2"), "15.0");
    assert_eq!(resolve_host_macro_min_os(Some("26.0"), "26.1"), "26.0");
    assert_eq!(resolve_host_macro_min_os(Some("26.0"), "15.2"), "15.0");
    assert_eq!(resolve_host_macro_min_os(Some("14.5"), "14.5"), "14.0");
    assert_eq!(resolve_host_macro_min_os(None, "15.2"), "14.0");
}

#[test]
fn host_macro_pkg_hash_incorporates_workspace_package_resolved_and_host_sdk_build() {
    let td = tempfile::tempdir().unwrap();
    let pkg_dir = td.path().join("Packages/MyMacroPkg");
    fs::create_dir_all(pkg_dir.join("Sources/MyMacros")).unwrap();
    fs::write(
        pkg_dir.join("Package.swift"),
        "// swift-tools-version: 5.9\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/MyMacros/Plugin.swift"),
        "public struct P {}\n",
    )
    .unwrap();
    let local_pr = pkg_dir.join("Package.resolved");
    fs::write(&local_pr, r#"{"version":2,"pins":[]}"#).unwrap();

    let ws_pr = td.path().join("Package.resolved");
    fs::write(
        &ws_pr,
        r#"{"version":2,"pins":[{"identity":"swift-syntax","state":{"revision":"aaa"}}]}"#,
    )
    .unwrap();

    let spec = SpmMacroTargetSpec {
        package_dir: pkg_dir.clone(),
        package_name: "MyMacroPkg".into(),
        target_name: "MyMacros".into(),
        module_name: "MyMacros".into(),
        custom_path: None,
        dependencies: Vec::new(),
        pin_closure: None,
    };

    let ctx_v1 = HostMacroHashContext {
        workspace_package_resolved: Some(&ws_pr),
        host_macos_sdk_build_version: Some("24A335"),
    };
    let h1 = compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_v1);

    // Changing host macOS SDK build version MUST invalidate the macro hash.
    let ctx_sdk2 = HostMacroHashContext {
        workspace_package_resolved: Some(&ws_pr),
        host_macos_sdk_build_version: Some("24B800"),
    };
    let h_sdk2 = compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_sdk2);
    assert_ne!(
        h1, h_sdk2,
        "host macOS SDK build change must invalidate hash"
    );

    // Changing root workspace Package.resolved MUST invalidate the macro hash.
    fs::write(
        &ws_pr,
        r#"{"version":2,"pins":[{"identity":"swift-syntax","state":{"revision":"bbb"}}]}"#,
    )
    .unwrap();
    let h_ws2 = compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_v1);
    assert_ne!(
        h1, h_ws2,
        "root workspace Package.resolved edit must invalidate macro hash"
    );

    // Passing the same file as package-local Package.resolved must match no-ws-override hash.
    let ctx_same = HostMacroHashContext {
        workspace_package_resolved: Some(&local_pr),
        host_macos_sdk_build_version: Some("24A335"),
    };
    let ctx_none = HostMacroHashContext {
        workspace_package_resolved: None,
        host_macos_sdk_build_version: Some("24A335"),
    };
    assert_eq!(
        compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_same),
        compute_host_macro_pkg_hash_with_context(&spec, Some("Swift 6.1"), &ctx_none)
    );
}
