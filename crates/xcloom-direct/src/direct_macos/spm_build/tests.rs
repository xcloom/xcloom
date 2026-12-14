use super::plan::extract_required_swift_imports_for_platform;
use super::*;
use crate::direct_macos::action_plan::{
    build_link_flags_and_key_flags_pure, LinkFlagsSpec, ToolchainFacts,
};
use crate::direct_macos::keys::CasCounters;
#[cfg(feature = "oracle-tests")]
use crate::direct_macos::toolchain::probe_macos_direct_toolchain;
use crate::direct_macos::toolchain::LlvmLtoMode;
use crate::pbxproj_build::PbxSwiftPackageProductDep;

fn bare_pbx_target(id: &str, product_type: &str) -> ResolvedPbxTarget {
    ResolvedPbxTarget {
        id: id.into(),
        name: id.into(),
        product_name: id.into(),
        module_name: id.into(),
        bundle_id: format!("io.xcloom.{id}"),
        product_type: product_type.into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        prefix_header: None,
        modulemap_file: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        build_settings: BTreeMap::new(),
        sources: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        header_search_dirs: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        xcframeworks: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        shell_script_phases: Vec::new(),
        settings_diagnostics: Vec::new(),
    }
}

#[test]
fn overlapped_precompile_defers_layer1_delegated_legacy_project_headers_and_transitive_spm_deps() {
    let plain = bare_pbx_target("PLAIN", "com.apple.product-type.framework");
    let mut with_intents = bare_pbx_target("INTENTS", "com.apple.product-type.framework");
    with_intents
        .intent_definitions
        .push(PathBuf::from("App.intentdefinition"));
    let mut with_ml = bare_pbx_target("ML", "com.apple.product-type.framework");
    with_ml.ml_models.push(PathBuf::from("Model.mlmodel"));
    let mut with_proj_hdr = bare_pbx_target("PROJHDR", "com.apple.product-type.framework");
    with_proj_hdr
        .project_headers
        .push(PathBuf::from("Internal.h"));
    let legacy = bare_pbx_target("LEGACY", crate::pbxproj_build::PRODUCT_TYPE_LEGACY);
    let delegated = bare_pbx_target("DELEGATED", "com.apple.product-type.framework");
    let mut spm_owner = bare_pbx_target("SPM_OWNER", "com.apple.product-type.framework");
    spm_owner
        .swift_package_products
        .push(PbxSwiftPackageProductDep {
            product_name: "Kit".into(),
            package_identity: Some("kit".into()),
            package_dir: None,
            remote_url: None,
        });
    let mut spm_consumer = bare_pbx_target("SPM_CONSUMER", "com.apple.product-type.application");
    spm_consumer.dependency_target_ids.push("SPM_OWNER".into());
    let mut downstream_of_delegated =
        bare_pbx_target("DOWNSTREAM", "com.apple.product-type.application");
    downstream_of_delegated
        .dependency_target_ids
        .push("DELEGATED".into());

    let mut safe_script_app =
        bare_pbx_target("SAFE_SCRIPT_APP", "com.apple.product-type.application");
    safe_script_app
        .shell_script_phases
        .push(crate::pbxproj_build::PbxShellScriptPhase {
            name: "Generate Strings".into(),
            shell_path: "/bin/sh".into(),
            shell_script: "echo gen".into(),
            input_paths: Vec::new(),
            output_paths: Vec::new(),
            input_file_list_paths: Vec::new(),
            output_file_list_paths: Vec::new(),
            stage: crate::pbxproj_build::PbxScriptStage::PreCompile,
            based_on_dependency_analysis: false,
            run_only_for_deployment_postprocessing: false,
        });
    let mut prod_script_app =
        bare_pbx_target("PROD_SCRIPT_APP", "com.apple.product-type.application");
    prod_script_app
        .dependency_target_ids
        .push("SPM_OWNER".into());
    prod_script_app
        .shell_script_phases
        .push(crate::pbxproj_build::PbxShellScriptPhase {
            name: "Inspect Dep Product".into(),
            shell_path: "/bin/sh".into(),
            shell_script: "ls \"$BUILT_PRODUCTS_DIR\"".into(),
            input_paths: Vec::new(),
            output_paths: Vec::new(),
            input_file_list_paths: Vec::new(),
            output_file_list_paths: Vec::new(),
            stage: crate::pbxproj_build::PbxScriptStage::PreCompile,
            based_on_dependency_analysis: false,
            run_only_for_deployment_postprocessing: false,
        });

    let all = vec![
        &plain,
        &with_intents,
        &with_ml,
        &with_proj_hdr,
        &legacy,
        &delegated,
        &spm_owner,
        &spm_consumer,
        &downstream_of_delegated,
        &safe_script_app,
        &prod_script_app,
    ];
    let mut delegated_ids = BTreeSet::new();
    delegated_ids.insert("DELEGATED".to_string());

    let deferred = compute_deferred_overlapped_pbx_ids(&all, &delegated_ids, true);
    assert!(!deferred.contains("PLAIN"));
    assert!(!deferred.contains("PROJHDR"));
    assert!(!deferred.contains("SPM_OWNER"));
    assert!(!deferred.contains("SPM_CONSUMER"));
    assert!(!deferred.contains("SAFE_SCRIPT_APP"));
    for expected in [
        "INTENTS",
        "ML",
        "LEGACY",
        "DELEGATED",
        "DOWNSTREAM",
        "PROD_SCRIPT_APP",
    ] {
        assert!(
            deferred.contains(expected),
            "expected {expected} to be deferred from overlapped precompile; got {deferred:?}"
        );
    }
}

#[test]
fn collect_needed_spm_targets_skips_host_only_macro_dependencies_unless_regular_target_uses_them() {
    let mk_target = |key: &str, ty: SpmTargetType, deps: &[&str]| ResolvedSpmTarget {
        key: key.into(),
        package_identity: "pkg".into(),
        package_name: "Pkg".into(),
        package_root: PathBuf::from("/tmp/pkg"),
        name: key.into(),
        module_name: key.into(),
        target_type: ty,
        target_dir: PathBuf::from("/tmp/pkg/Sources"),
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
    };

    let mut graph = FullSpmGraph::default();
    graph.targets.insert(
        "pkg::AppLib".into(),
        mk_target(
            "pkg::AppLib",
            SpmTargetType::Regular,
            &["pkg::MyMacro", "pkg::SharedUtil"],
        ),
    );
    graph.targets.insert(
        "pkg::MyMacro".into(),
        mk_target(
            "pkg::MyMacro",
            SpmTargetType::Macro,
            &["swift-syntax::SwiftSyntax", "pkg::SharedUtil"],
        ),
    );
    graph.targets.insert(
        "swift-syntax::SwiftSyntax".into(),
        mk_target("swift-syntax::SwiftSyntax", SpmTargetType::Regular, &[]),
    );
    graph.targets.insert(
        "pkg::SharedUtil".into(),
        mk_target("pkg::SharedUtil", SpmTargetType::Regular, &[]),
    );

    let needed = collect_needed_spm_targets(&graph, vec!["pkg::AppLib".into()]);
    assert!(needed.contains("pkg::AppLib"));
    assert!(needed.contains("pkg::MyMacro"));
    assert!(needed.contains("pkg::SharedUtil"));
    assert!(
        !needed.contains("swift-syntax::SwiftSyntax"),
        "host-only macro dependency SwiftSyntax must not be compiled for the target platform"
    );
}

#[test]
fn build_spm_trace_spans_emits_measured_subphases_and_cached_entries() {
    let recs = vec![
        SpmTargetProfile {
            name: "CoreKit".into(),
            start_ms: 0,
            wait_iface_ms: 100,
            plugin_ms: 0,
            res_ms: 50,
            c_ms: 0,
            emit_wait_ms: 20,
            emit_ms: 400,
            codegen_wait_ms: 30,
            codegen_ms: 900,
            ar_ms: 40,
            cas_ms: 10,
            end_ms: 1550,
            swift_files: 12,
            c_files: 0,
            is_leaf: false,
            mode: "pipe",
            slots: 4,
        },
        SpmTargetProfile {
            name: "CachedLeaf".into(),
            start_ms: 0,
            wait_iface_ms: 520,
            plugin_ms: 0,
            res_ms: 0,
            c_ms: 0,
            emit_wait_ms: 0,
            emit_ms: 0,
            codegen_wait_ms: 0,
            codegen_ms: 0,
            ar_ms: 0,
            cas_ms: 0,
            end_ms: 525,
            swift_files: 4,
            c_files: 0,
            is_leaf: true,
            mode: "hit",
            slots: 0,
        },
    ];
    let spans = build_spm_trace_spans(&recs, Vec::new());
    let emit = spans
        .iter()
        .find(|s| s.name == "Emit module CoreKit")
        .expect("emit span");
    assert_eq!(emit.start_ms, 170.0);
    assert_eq!(emit.duration_ms, 400.0);
    assert!(!emit.cached);

    let cg = spans
        .iter()
        .find(|s| s.name == "Compile Swift CoreKit")
        .expect("codegen span");
    assert_eq!(cg.start_ms, 600.0);
    assert_eq!(cg.duration_ms, 900.0);

    let cached = spans
        .iter()
        .find(|s| s.target == "CachedLeaf")
        .expect("cached span");
    assert!(cached.cached);
    assert_eq!(cached.start_ms, 520.0);
    assert_eq!(cached.duration_ms, 5.0);
}

#[test]
fn extract_required_swift_imports_handles_can_import_os_branches_comments_and_strings() {
    let src = r#"
// import CommentedMod
/* import BlockCommentMod */
let fake = "import StringMod"
import Foundation
@preconcurrency import PromiseKit
import struct SubTypeMod.Item
internal import Swift6InternalMod
package import Swift6PackageMod
private import Swift6PrivateMod
fileprivate import Swift6FileprivateMod
@_exported import ExportedMod

#if canImport(OptionalMod)
import OptionalMod
#endif

#if canImport(VersionedMod, _version: 1.0) // inline comment
import VersionedMod
#endif

#if foo_canImport(FakeGuardMod)
import FakeGuardMod
#endif

#if !(canImport(NegatedGuardMod))
import NegatedGuardMod
#endif

#if !canImport(ElseGuardMod)
import MissingFallbackMod
#else /* block comment */
import ElseGuardMod
#endif

#if canImport(OrGuardMod) || os(iOS)
import OrGuardMod
#endif

#if canImport(AndGuardMod) && os(iOS)
import AndGuardMod
#endif

#if os(macOS) || os(Linux)
import MacOrLinuxMod
#endif

#if os(iOS) || os(tvOS)
import IosOrTvMod
#else
import DeadCompoundElseMod
#endif

#if os(macOS) && canImport(AppKit)
import MacAppKitMod
#endif

#if targetEnvironment(simulator)
import SimOnlyMod
#else
import DeviceOnlyMod
#endif

#if targetEnvironment(macCatalyst)
import CatalystOnlyMod
#endif

#if(os(macOS))
import NoSpaceMacMod
#endif

#if!os(iOS)
import NoSpaceNotIosMod
#endif

#if os(macOS)
import MacOnlyMod
#else
import NonMacElseMod
#endif

#if os(iOS)
import IosActiveMod
#else
import DeadElseMod
#endif

#if false
import FalseBranchMod
#endif

// Note: tree-sitter-swift 0.7.4 parses `#if canImport(..., _version: ...)` as a single-line
// `ERROR` node, so capping `ERROR` directive recovery at `line_end` is defensive while verifying
// that malformed `#if` lines and multi-line valid `#if` directives both behave correctly.
#if canImport(ErrSpanMod, _version: 1.0)
let broken = (
import ErrSpanMod
#endif

#if os(macOS)
    && DEBUG
import MultiLineMacMod
#endif
"#;
    let ios_sim_imps =
        extract_required_swift_imports_for_platform(src, ApplePlatform::IosSimulator);
    assert_eq!(
        ios_sim_imps,
        vec![
            "Foundation",
            "PromiseKit",
            "SubTypeMod",
            "Swift6InternalMod",
            "Swift6PackageMod",
            "Swift6PrivateMod",
            "Swift6FileprivateMod",
            "ExportedMod",
            "FakeGuardMod",
            "NegatedGuardMod",
            "MissingFallbackMod",
            "OrGuardMod",
            "IosOrTvMod",
            "SimOnlyMod",
            "NonMacElseMod",
            "IosActiveMod",
        ]
    );

    let ios_dev_imps = extract_required_swift_imports_for_platform(src, ApplePlatform::Ios);
    assert!(
        ios_dev_imps.contains(&"DeviceOnlyMod".to_string())
            && !ios_dev_imps.contains(&"SimOnlyMod".to_string()),
        "targetEnvironment(simulator) must evaluate false on physical iOS; got {ios_dev_imps:?}"
    );

    let mac_imps = extract_required_swift_imports_for_platform(src, ApplePlatform::MacOs);
    assert_eq!(
        mac_imps,
        vec![
            "Foundation",
            "PromiseKit",
            "SubTypeMod",
            "Swift6InternalMod",
            "Swift6PackageMod",
            "Swift6PrivateMod",
            "Swift6FileprivateMod",
            "ExportedMod",
            "FakeGuardMod",
            "NegatedGuardMod",
            "MissingFallbackMod",
            "MacOrLinuxMod",
            "DeadCompoundElseMod",
            "MacAppKitMod",
            "DeviceOnlyMod",
            "NoSpaceMacMod",
            "NoSpaceNotIosMod",
            "MacOnlyMod",
            "DeadElseMod",
            "MultiLineMacMod",
        ]
    );
}

#[test]
fn augment_implicit_sibling_spm_import_deps_resolves_hanetworking_promisekit_and_guards_edges() {
    let td = tempfile::tempdir().unwrap();
    let mk_target = |key: &str,
                     pkg_root: PathBuf,
                     mod_name: &str,
                     ty: SpmTargetType,
                     deps: &[&str],
                     files: &[PathBuf]| ResolvedSpmTarget {
        key: key.into(),
        package_identity: pkg_root
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_ascii_lowercase(),
        package_name: mod_name.into(),
        package_root: pkg_root.clone(),
        name: mod_name.into(),
        module_name: mod_name.into(),
        target_type: ty,
        target_dir: pkg_root.join("Sources"),
        public_headers_dir: None,
        sources: files
            .iter()
            .map(|p| crate::pbxproj_build::PbxSourceFile {
                path: p.clone(),
                language: crate::pbxproj_build::SourceLanguage::Swift,
                compiler_flags: Vec::new(),
            })
            .collect(),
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
    };

    // Exact structural shape of `home-assistant-ios`:
    // `HANetworking` declares only `HAKit` in Package.swift, yet imports `PromiseKit` which
    // enters `needed` through sibling wrapper `PromiseKitDynamic`.
    let ha_root = td.path().join("HANetworking");
    let pk_root = td.path().join("PromiseKit");
    let pkd_root = td.path().join("PromiseKitDynamic");
    let hak_root = td.path().join("HAKit");
    let link_mod_root = td.path().join("InternalLinkMod");
    let dup_a_root = td.path().join("DupA");
    let dup_b_root = td.path().join("DupB");
    let cyc_root = td.path().join("CycleUpstream");
    let mac_root = td.path().join("MacSibling");
    let opt_root = td.path().join("OptSibling");
    let outside_dir = td.path().join("OutsideSecret");
    let leak_root = td.path().join("EscapeTarget");
    for d in [
        &ha_root,
        &pk_root,
        &pkd_root,
        &hak_root,
        &link_mod_root,
        &dup_a_root,
        &dup_b_root,
        &cyc_root,
        &mac_root,
        &opt_root,
        &outside_dir,
        &leak_root,
    ] {
        fs::create_dir_all(d.join("Sources")).unwrap();
    }

    let ha_auth = ha_root.join("Sources/Auth.swift");
    fs::write(
        &ha_auth,
        r#"@preconcurrency import PromiseKit
import HAKit
import AmbiguousMod
import CycleUpstream
#if canImport(OptSibling)
import OptSibling
#endif
#if os(macOS)
import MacSibling
#endif
// import MacroOnly
"#,
    )
    .unwrap();
    // Confined internal symlink inside package root (like KeychainAccess/Sources/Keychain.swift)
    // imports a UNIQUE sibling module not imported by `Auth.swift`, making the check non-vacuous.
    let ha_real = ha_root.join("RealLink.swift");
    fs::write(&ha_real, "import InternalLinkMod\n").unwrap();
    let ha_link = ha_root.join("Sources/Link.swift");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&ha_real, &ha_link).unwrap();

    // Escaping symlink pointing outside package_root MUST be refused (no edge added).
    let outside_swift = outside_dir.join("Escaped.swift");
    fs::write(&outside_swift, "import EscapeTarget\n").unwrap();
    let escaped_link = ha_root.join("Sources/Escaped.swift");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_swift, &escaped_link).unwrap();

    // Cycle guard: `CycleUpstream` already depends on `HANetworking`, so `HANetworking`
    // importing `CycleUpstream` must NOT introduce a cycle.
    let cyc_src = cyc_root.join("Sources/Cyc.swift");
    fs::write(&cyc_src, "import HANetworking\n").unwrap();

    let mut graph = FullSpmGraph::default();
    let mut ha_files = vec![ha_auth];
    #[cfg(unix)]
    {
        ha_files.push(ha_link);
        ha_files.push(escaped_link);
    }
    graph.targets.insert(
        "hanetworking::HANetworking".into(),
        mk_target(
            "hanetworking::HANetworking",
            ha_root,
            "HANetworking",
            SpmTargetType::Regular,
            &["hakit::HAKit"],
            &ha_files,
        ),
    );
    graph.targets.insert(
        "hakit::HAKit".into(),
        mk_target(
            "hakit::HAKit",
            hak_root,
            "HAKit",
            SpmTargetType::Regular,
            &[],
            &[],
        ),
    );
    graph.targets.insert(
        "promisekitdynamic::PromiseKitDynamic".into(),
        mk_target(
            "promisekitdynamic::PromiseKitDynamic",
            pkd_root,
            "PromiseKitDynamic",
            SpmTargetType::Regular,
            &["promisekit::PromiseKit"],
            &[],
        ),
    );
    graph.targets.insert(
        "promisekit::PromiseKit".into(),
        mk_target(
            "promisekit::PromiseKit",
            pk_root,
            "PromiseKit",
            SpmTargetType::Regular,
            &[],
            &[],
        ),
    );
    graph.targets.insert(
        "internallinkmod::InternalLinkMod".into(),
        mk_target(
            "internallinkmod::InternalLinkMod",
            link_mod_root,
            "InternalLinkMod",
            SpmTargetType::Regular,
            &[],
            &[],
        ),
    );
    graph.targets.insert(
        "dupa::AmbiguousMod".into(),
        mk_target(
            "dupa::AmbiguousMod",
            dup_a_root,
            "AmbiguousMod",
            SpmTargetType::Regular,
            &[],
            &[],
        ),
    );
    graph.targets.insert(
        "dupb::AmbiguousMod".into(),
        mk_target(
            "dupb::AmbiguousMod",
            dup_b_root,
            "AmbiguousMod",
            SpmTargetType::Regular,
            &[],
            &[],
        ),
    );
    graph.targets.insert(
        "cycleupstream::CycleUpstream".into(),
        mk_target(
            "cycleupstream::CycleUpstream",
            cyc_root,
            "CycleUpstream",
            SpmTargetType::Regular,
            &["hanetworking::HANetworking"],
            &[cyc_src],
        ),
    );
    graph.targets.insert(
        "macsibling::MacSibling".into(),
        mk_target(
            "macsibling::MacSibling",
            mac_root,
            "MacSibling",
            SpmTargetType::Regular,
            &[],
            &[],
        ),
    );
    graph.targets.insert(
        "optsibling::OptSibling".into(),
        mk_target(
            "optsibling::OptSibling",
            opt_root,
            "OptSibling",
            SpmTargetType::Regular,
            &[],
            &[],
        ),
    );
    graph.targets.insert(
        "escapetarget::EscapeTarget".into(),
        mk_target(
            "escapetarget::EscapeTarget",
            leak_root,
            "EscapeTarget",
            SpmTargetType::Regular,
            &[],
            &[],
        ),
    );
    graph.targets.insert(
        "macroonly::MacroOnly".into(),
        mk_target(
            "macroonly::MacroOnly",
            td.path().join("MacroOnly"),
            "MacroOnly",
            SpmTargetType::Macro,
            &[],
            &[],
        ),
    );

    let needed: BTreeSet<String> = graph.targets.keys().cloned().collect();
    let added =
        augment_implicit_sibling_spm_import_deps(&mut graph, &needed, ApplePlatform::IosSimulator);

    #[cfg(unix)]
    let expected_added = vec![
        "internallinkmod::InternalLinkMod".to_string(),
        "promisekit::PromiseKit".to_string(),
    ];
    #[cfg(not(unix))]
    let expected_added = vec!["promisekit::PromiseKit".to_string()];

    assert_eq!(
        added.get("hanetworking::HANetworking"),
        Some(&expected_added),
        "only unambiguous active non-cyclic sibling imports must be added; got {added:?}"
    );
    assert_eq!(added.len(), 1, "no unexpected target edges: {added:?}");
    // Declared `dependency_keys` MUST remain strictly unmutated!
    assert_eq!(
        graph.targets["hanetworking::HANetworking"].dependency_keys,
        vec!["hakit::HAKit".to_string()],
        "implicit sibling edges must never mutate declared dependency_keys"
    );
    let implicit = graph.implicit_compile_dep_keys("hanetworking::HANetworking");
    assert_eq!(implicit, expected_added.as_slice());
    assert!(!implicit.contains(&"cycleupstream::CycleUpstream".to_string()));
    assert!(!implicit.contains(&"optsibling::OptSibling".to_string()));
    assert!(!implicit.contains(&"macsibling::MacSibling".to_string()));
    assert!(!implicit.contains(&"escapetarget::EscapeTarget".to_string()));
}

#[test]
fn implicit_sibling_edges_stay_compile_only_for_linking_force_load_and_artifact_propagation() {
    // Topology matching `home-assistant-ios`:
    //   App      --depends--> Shared.framework, directly links HANetworking
    //   Widget   --depends--> Shared.framework
    //   Shared   --links----> PromiseKitDynamic -> PromiseKit (static archive + resource bundle)
    //   HANetworking implicitly imports PromiseKit (compile-only edge in `implicit_compile_deps`)
    //
    // Invariants:
    // 1. `resolve_direct_spm_artifacts(App)` must NOT contain `promisekit::PromiseKit` (no duplicate
    //    static linking or resource bundle duplication).
    // 2. `resolve_direct_spm_compile_only_artifacts(App)` DOES expose `promisekit::PromiseKit` for
    //    compile-time `-I` lookup.
    // 3. `collect_dylib_force_load_spm_keys(Shared)` STILL includes `promisekit::PromiseKit` so
    //    `Shared.framework` exports `PromiseKit` symbols to `App` and `Widget`.
    // 4. `collect_transitive_spm_interfaces(HANetworking)` keeps `PromiseKit` in `.compile` while
    //    excluding it from `.declared`, so `BuiltDirectSpmTarget` never propagates link flags /
    //    XCFrameworks / `has_cxx` from implicit-only deps.
    let mk_spec = |key: &str, mod_name: &str, deps: &[&str]| ResolvedSpmTarget {
        key: key.into(),
        package_identity: mod_name.to_ascii_lowercase(),
        package_name: mod_name.into(),
        package_root: PathBuf::from(format!("/tmp/{mod_name}")),
        name: mod_name.into(),
        module_name: mod_name.into(),
        target_type: SpmTargetType::Regular,
        target_dir: PathBuf::from(format!("/tmp/{mod_name}/Sources")),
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
    };
    let mk_built = |key: &str, mod_name: &str, has_cxx: bool| BuiltDirectSpmTarget {
        key: key.into(),
        module_name: mod_name.into(),
        archive_path: Some(PathBuf::from(format!("/tmp/lib{mod_name}.a"))),
        archive_digest: None,
        swiftmodule_dir: Some(PathBuf::from(format!("/tmp/{mod_name}/swiftmod"))),
        swiftmodule_digest: None,
        abi_pruned: false,
        recompiled_this_build: false,
        public_headers_dir: None,
        modulemap_path: None,
        resource_bundle: Some(PathBuf::from(format!("/tmp/{mod_name}.bundle"))),
        resource_bundle_digest: String::new(),
        macro_plugins: Vec::new(),
        xcframeworks: Vec::new(),
        linker_frameworks: if has_cxx {
            vec!["Accelerate".into()]
        } else {
            Vec::new()
        },
        linker_libraries: if has_cxx {
            vec!["z".into()]
        } else {
            Vec::new()
        },
        has_cxx,
        has_objc: false,
        hot_entry: None,
        dynamic_framework_bundle: None,
        dynamic_framework_product_name: None,
        dynamic_framework_digest: None,
        dynamic_framework_transitive_only: false,
        dynamic_framework_is_promoted: false,
        compile_framework_dir: None,
    };

    let mut graph = FullSpmGraph::default();
    graph.targets.insert(
        "hanetworking::HANetworking".into(),
        mk_spec(
            "hanetworking::HANetworking",
            "HANetworking",
            &["hakit::HAKit"],
        ),
    );
    graph
        .targets
        .insert("hakit::HAKit".into(), mk_spec("hakit::HAKit", "HAKit", &[]));
    graph.targets.insert(
        "promisekitdynamic::PromiseKitDynamic".into(),
        mk_spec(
            "promisekitdynamic::PromiseKitDynamic",
            "PromiseKitDynamic",
            &["promisekit::PromiseKit"],
        ),
    );
    graph.targets.insert(
        "promisekit::PromiseKit".into(),
        mk_spec("promisekit::PromiseKit", "PromiseKit", &[]),
    );
    graph.products_by_name.insert(
        "HANetworking".into(),
        vec!["hanetworking::HANetworking".into()],
    );
    graph.products_by_name.insert(
        "PromiseKitDynamic".into(),
        vec!["promisekitdynamic::PromiseKitDynamic".into()],
    );
    graph.implicit_compile_deps.insert(
        "hanetworking::HANetworking".into(),
        vec!["promisekit::PromiseKit".into()],
    );

    let mut built_targets = BTreeMap::new();
    built_targets.insert(
        "hanetworking::HANetworking".into(),
        mk_built("hanetworking::HANetworking", "HANetworking", false),
    );
    built_targets.insert(
        "hakit::HAKit".into(),
        mk_built("hakit::HAKit", "HAKit", false),
    );
    built_targets.insert(
        "promisekitdynamic::PromiseKitDynamic".into(),
        mk_built(
            "promisekitdynamic::PromiseKitDynamic",
            "PromiseKitDynamic",
            false,
        ),
    );
    built_targets.insert(
        "promisekit::PromiseKit".into(),
        mk_built("promisekit::PromiseKit", "PromiseKit", true),
    );

    let compiled = CompiledSpmGraphOut {
        graph,
        built_targets,
        dynamic_frameworks: BTreeMap::new(),
        precompiled_pbx: BTreeMap::new(),
        trace_spans: Vec::new(),
        phase2_intervals: Vec::new(),
    };

    let mut shared_fw = bare_pbx_target("SHARED", "com.apple.product-type.framework");
    shared_fw
        .swift_package_products
        .push(PbxSwiftPackageProductDep {
            product_name: "PromiseKitDynamic".into(),
            package_identity: Some("promisekitdynamic".into()),
            package_dir: None,
            remote_url: None,
        });
    let mut app = bare_pbx_target("APP", "com.apple.product-type.application");
    app.dependency_target_ids.push("SHARED".into());
    app.swift_package_products.push(PbxSwiftPackageProductDep {
        product_name: "HANetworking".into(),
        package_identity: Some("hanetworking".into()),
        package_dir: None,
        remote_url: None,
    });
    let mut widget = bare_pbx_target("WIDGET", "com.apple.product-type.app-extension");
    widget.dependency_target_ids.push("SHARED".into());

    let proj = crate::pbxproj_build::PbxProject {
        source_root: PathBuf::from("/tmp/repo"),
        pbxproj_path: PathBuf::from("/tmp/repo/Demo.xcodeproj/project.pbxproj"),
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        targets: vec![shared_fw.clone(), app.clone(), widget],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: vec!["Debug".into()],
        test_target_ids: BTreeMap::new(),
    };

    // 1. App link closure must NOT include implicit-only PromiseKit.
    let app_link_arts =
        resolve_direct_spm_artifacts(&app.swift_package_products, &compiled).unwrap();
    let app_link_keys: Vec<&str> = app_link_arts.iter().map(|a| a.key.as_str()).collect();
    assert_eq!(
        app_link_keys,
        vec!["hakit::HAKit", "hanetworking::HANetworking"]
    );
    assert!(!app_link_keys.contains(&"promisekit::PromiseKit"));

    // 2. App compile-only artifacts DO expose implicit PromiseKit for `-I` visibility.
    let app_compile_only =
        resolve_direct_spm_compile_only_artifacts(&app.swift_package_products, &compiled);
    let app_compile_only_keys: Vec<&str> =
        app_compile_only.iter().map(|a| a.key.as_str()).collect();
    assert_eq!(app_compile_only_keys, vec!["promisekit::PromiseKit"]);

    // 3. Shared.framework MUST still force-load PromiseKit for App & WidgetExt!
    let shared_spm_deps =
        resolve_direct_spm_artifacts(&shared_fw.swift_package_products, &compiled).unwrap();
    let force_load = super::super::link::collect_dylib_force_load_spm_keys(
        &shared_fw,
        &proj,
        &shared_spm_deps,
        &compiled,
    );
    assert!(
        force_load.contains("promisekit::PromiseKit"),
        "Shared.framework must still force-load PromiseKit when App only reaches it via HANetworking's implicit compile edge; got {force_load:?}"
    );

    // 4. `collect_transitive_spm_interfaces` splits compile vs declared so link flags/`has_cxx`
    //    never leak from PromiseKit onto HANetworking's published artifact.
    let mut ifaces = BTreeMap::new();
    for (k, b) in &compiled.built_targets {
        ifaces.insert(
            k.clone(),
            SpmInterfaceInfo {
                module_name: b.module_name.clone(),
                swiftmodule_dir: b.swiftmodule_dir.clone(),
                swiftmodule_digest: None,
                abi_pruned: false,
                recompiled_this_build: false,
                public_headers_dir: None,
                modulemap_path: None,
                macro_plugins: Vec::new(),
                xcframeworks: Vec::new(),
                linker_frameworks: b.linker_frameworks.clone(),
                linker_libraries: b.linker_libraries.clone(),
                has_cxx: b.has_cxx,
                compile_framework_dir: None,
            },
        );
    }
    let ha_spec = &compiled.graph.targets["hanetworking::HANetworking"];
    let dep_ifaces = collect_transitive_spm_interfaces(ha_spec, &compiled.graph, &ifaces);
    let comp_mods: Vec<&str> = dep_ifaces
        .compile
        .iter()
        .map(|i| i.module_name.as_str())
        .collect();
    let decl_mods: Vec<&str> = dep_ifaces
        .declared
        .iter()
        .map(|i| i.module_name.as_str())
        .collect();
    assert!(comp_mods.contains(&"PromiseKit"));
    assert!(!decl_mods.contains(&"PromiseKit"));
    assert!(!dep_ifaces.declared.iter().any(|i| i.has_cxx));
}

/// T1 oracle: compiles a real `path: "."` SwiftPM package (root `Package.swift` +
/// `Package@swift-5.9.swift` + nested `Sub/Package.swift` + `Assets.xcassets`) together with an
/// Xcode-mode sibling SwiftPM package importing an undeclared sibling module via host Xcode
/// `swiftc` and `actool`. Covered by `scripts/test-tier.sh T1 --oracle-only`.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn spm_path_dot_assets_and_implicit_sibling_import_real_swiftc_oracle() {
    let tc = probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("oracle run needs a real Xcode iOS Simulator toolchain");

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let cache = td.path().join("cache");
    let mod_cache = td.path().join("mod-cache");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();

    // 1. Local package with `path: "."`, root manifests, nested `Sub/Package.swift`, and
    //    `Assets.xcassets` referenced via generated `ColorResource`.
    let dot_pkg = repo.join("Packages/DotData");
    fs::create_dir_all(dot_pkg.join("Sub")).unwrap();
    fs::create_dir_all(dot_pkg.join("Assets.xcassets/SkyTint.colorset")).unwrap();
    fs::write(
        dot_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "DotData",
    platforms: [.iOS(.v17)],
    products: [.library(name: "DotData", targets: ["DotData"])],
    targets: [
        .target(name: "DotData", path: ".")
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        dot_pkg.join("Package@swift-5.9.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "DotData",
    platforms: [.iOS(.v17)],
    products: [.library(name: "DotData", targets: ["DotData"])],
    targets: [
        .target(name: "DotData", path: ".")
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        dot_pkg.join("Assets.xcassets/Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        dot_pkg.join("Assets.xcassets/SkyTint.colorset/Contents.json"),
        r#"{"colors":[{"color":{"color-space":"srgb","components":{"alpha":"1.000","blue":"0.900","green":"0.500","red":"0.100"}},"idiom":"universal"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        dot_pkg.join("Model.swift"),
        "import SwiftUI\npublic func dotSummary() -> String { \"\\(nestedValue):\\(ColorResource.skyTint)\" }\n",
    )
    .unwrap();
    fs::write(
        dot_pkg.join("Sub/Package.swift"),
        "public let nestedValue = 42\n",
    )
    .unwrap();

    // 2. Sibling module linked by the Xcode host app, NOT declared in `ConsumerPkg/Package.swift`.
    let sibling_pkg = repo.join("Packages/SiblingCore");
    fs::create_dir_all(sibling_pkg.join("Sources/SiblingCore")).unwrap();
    fs::write(
        sibling_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SiblingCore",
    platforms: [.iOS(.v17)],
    products: [.library(name: "SiblingCore", targets: ["SiblingCore"])],
    targets: [.target(name: "SiblingCore")]
)
"#,
    )
    .unwrap();
    fs::write(
        sibling_pkg.join("Sources/SiblingCore/Token.swift"),
        "public struct SiblingToken { public let raw: String; public init(_ raw: String) { self.raw = raw } }\n",
    )
    .unwrap();

    // 3. Consumer package importing `DotData` (declared) AND `@preconcurrency import SiblingCore`
    //    (undeclared sibling provided by the Xcode build graph).
    let consumer_pkg = repo.join("Packages/ConsumerNet");
    fs::create_dir_all(consumer_pkg.join("Sources/ConsumerNet")).unwrap();
    fs::write(
        consumer_pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ConsumerNet",
    platforms: [.iOS(.v17)],
    products: [.library(name: "ConsumerNet", targets: ["ConsumerNet"])],
    dependencies: [.package(path: "../DotData")],
    targets: [
        .target(
            name: "ConsumerNet",
            dependencies: [.product(name: "DotData", package: "DotData")]
        )
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        consumer_pkg.join("Sources/ConsumerNet/Client.swift"),
        "@preconcurrency import SiblingCore\nimport DotData\npublic func makeGreeting() -> SiblingToken { SiblingToken(dotSummary()) }\n",
    )
    .unwrap();

    let spm_graph = load_full_spm_graph(
        &tc.swift_bin,
        &tc.developer_dir,
        &tc.swift_version,
        &cache,
        None,
        &repo,
        &[dot_pkg.clone(), sibling_pkg.clone(), consumer_pkg.clone()],
        &[],
        &[
            (Some("consumernet".into()), "ConsumerNet".into()),
            (Some("siblingcore".into()), "SiblingCore".into()),
        ],
        &[],
        ApplePlatform::IosSimulator,
        true,
        true,
    )
    .expect("load_full_spm_graph must succeed");

    let mut host_app = bare_pbx_target("HOST_APP", "com.apple.product-type.application");
    host_app.swift_package_products = vec![
        PbxSwiftPackageProductDep {
            product_name: "ConsumerNet".into(),
            package_identity: Some("consumernet".into()),
            package_dir: Some(consumer_pkg),
            remote_url: None,
        },
        PbxSwiftPackageProductDep {
            product_name: "SiblingCore".into(),
            package_identity: Some("siblingcore".into()),
            package_dir: Some(sibling_pkg),
            remote_url: None,
        },
    ];
    let pbx_refs = vec![&host_app];
    let delegated = BTreeSet::new();
    let script_env = BTreeMap::new();
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let stat_cache = crate::spm_graph::StatHashCache::load(&cache);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let compiled = compile_full_spm_graph_direct(
        spm_graph,
        &SpmGraphCompileSpec {
            pbx_targets: &pbx_refs,
            delegated_target_ids: &delegated,
            extra_spm_roots: &[],
            app_target_id: "HOST_APP",
            project_path: None,
            source_root: &repo,
            work_root: &work,
            min_os: "17.0",
            repo_min_dt: Some("17.0"),
            is_debug: true,
            tuning: &tuning,
            allow_untrusted_plugins: true,
            trusted_scripts: false,
            configuration: "Debug",
            generate_dsyms: false,
            script_env: &script_env,
            host_plugin_flags: &[],
            phase2_origin: None,
        },
        &ctx,
    )
    .expect(
        "real swiftc compilation of path:\".\" + assets + implicit sibling import must succeed",
    );

    for key in [
        "dotdata::DotData",
        "siblingcore::SiblingCore",
        "consumernet::ConsumerNet",
    ] {
        let art = compiled
            .built_targets
            .get(key)
            .unwrap_or_else(|| panic!("expected compiled artifact for {key}"));
        assert!(
            art.archive_path.as_ref().is_some_and(|p| p.is_file()),
            "expected static archive for {key}"
        );
        assert!(
            art.swiftmodule_dir
                .as_ref()
                .is_some_and(|d| d.join(format!("{}.swiftmodule", art.module_name)).exists()),
            "expected .swiftmodule for {key}"
        );
    }
}

#[test]
fn discover_shared_spm_import_keys_exposes_xcframework_from_sibling_target_imports() {
    use super::plan::discover_shared_spm_import_keys_for_xcode_target;
    use crate::pbxproj_build::{PbxSourceFile, SourceLanguage};
    use crate::spm_graph::{FullSpmGraph, ResolvedSpmTarget, SpmTargetType};

    let td = tempfile::tempdir().unwrap();
    let repo = td.path();
    let ext_swift = repo.join("ShareExt/Main.swift");
    fs::create_dir_all(ext_swift.parent().unwrap()).unwrap();
    fs::write(
        &ext_swift,
        r#"import Foundation
import Sentry
#if os(macOS)
import MacOnlyKit
#endif
public func run() {}
"#,
    )
    .unwrap();

    let make_spm = |key: &str, pkg: &str, name: &str, tt: SpmTargetType, xcf: Option<PathBuf>| {
        ResolvedSpmTarget {
            key: key.into(),
            package_identity: pkg.into(),
            package_name: pkg.into(),
            package_root: repo.join(name),
            name: name.into(),
            module_name: name.into(),
            target_type: tt,
            target_dir: repo.join(name),
            public_headers_dir: None,
            sources: Vec::new(),
            resources: Vec::new(),
            copy_resources: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            dependency_keys: Vec::new(),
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
            binary_xcframework_path: xcf,
            system_modulemap_path: None,
            header_search_dirs: Vec::new(),
        }
    };

    let mut graph = FullSpmGraph::default();
    graph.targets.insert(
        "sentry::Sentry".into(),
        make_spm(
            "sentry::Sentry",
            "sentry",
            "Sentry",
            SpmTargetType::Binary,
            Some(repo.join("Sentry.xcframework")),
        ),
    );
    graph.targets.insert(
        "maconly::MacOnlyKit".into(),
        make_spm(
            "maconly::MacOnlyKit",
            "maconly",
            "MacOnlyKit",
            SpmTargetType::Regular,
            None,
        ),
    );

    let sources = vec![PbxSourceFile {
        path: ext_swift,
        language: SourceLanguage::Swift,
        compiler_flags: Vec::new(),
    }];
    let needed: BTreeSet<String> = ["sentry::Sentry", "maconly::MacOnlyKit"]
        .into_iter()
        .map(String::from)
        .collect();
    let already = BTreeSet::new();

    let discovered = discover_shared_spm_import_keys_for_xcode_target(
        &sources,
        repo,
        &graph,
        &needed,
        &already,
        ApplePlatform::IosSimulator,
    );
    assert_eq!(
        discovered,
        vec!["sentry::Sentry".to_string()],
        "must discover imported Sentry xcframework target and ignore #if os(macOS) import"
    );

    // Already-present key must not be re-emitted.
    let already_has_sentry: BTreeSet<String> = ["sentry::Sentry".to_string()].into_iter().collect();
    assert!(discover_shared_spm_import_keys_for_xcode_target(
        &sources,
        repo,
        &graph,
        &needed,
        &already_has_sentry,
        ApplePlatform::IosSimulator,
    )
    .is_empty());
}

#[test]
fn swift_spm_objc_modulemap_includes_export_star_matching_xcode() {
    let td = tempfile::tempdir().unwrap();
    let objc_dir = td.path().join("objc");
    fs::create_dir_all(&objc_dir).unwrap();
    let swift_h = objc_dir.join("WordPressData-Swift.h");
    fs::write(&swift_h, "@import UIKit;\n").unwrap();

    // Seed a legacy modulemap missing `export *` to confirm in-place upgrade too.
    let mm_path = objc_dir.join("module.modulemap");
    fs::write(
        &mm_path,
        "module WordPressData {\n  header \"WordPressData-Swift.h\"\n  requires objc\n}\n",
    )
    .unwrap();

    let written = super::super::spm_target::write_swift_spm_objc_modulemap(
        "WordPressData",
        &objc_dir,
        &swift_h,
    )
    .unwrap()
    .expect("modulemap must be written when -Swift.h exists");
    assert_eq!(written, mm_path);
    let body = fs::read_to_string(&mm_path).unwrap();
    assert!(
        body.contains("export *"),
        "generated SwiftPM -Swift.h modulemap must re-export imported modules via `export *`, got:\n{body}"
    );
}

#[test]
fn resolve_direct_spm_artifacts_diamond_both_orders_consumer_twins_and_static_xcf_boundary() {
    use super::artifacts::BuiltDynamicSpmFramework;
    use crate::spm_graph::{SpmProductKind, SpmScopedProduct};
    use crate::xcframework::{ResolvedXcFrameworkSlice, XcFrameworkLinkage, XcFrameworkSliceInfo};

    let mk_target = |key: &str, name: &str, deps: &[&str]| ResolvedSpmTarget {
        key: key.into(),
        package_identity: key.split_once("::").unwrap().0.into(),
        package_name: key.split_once("::").unwrap().0.into(),
        package_root: PathBuf::from("/tmp/pkg"),
        name: name.into(),
        module_name: name.into(),
        target_type: SpmTargetType::Regular,
        target_dir: PathBuf::from("/tmp/pkg/Sources"),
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
    };
    let mk_xcf = |name: &str, linkage: XcFrameworkLinkage| ResolvedXcFrameworkSlice {
        xcframework_name: name.into(),
        xcframework_dir: PathBuf::from(format!("/tmp/{name}.xcframework")),
        info: XcFrameworkSliceInfo {
            library_identifier: "ios-arm64-simulator".into(),
            library_path: format!("{name}.framework"),
            binary_path: Some(format!("{name}.framework/{name}")),
            headers_path: None,
            bitcode_symbol_maps_path: None,
            debug_symbols_path: None,
            supported_platform: "ios".into(),
            supported_platform_variant: Some("simulator".into()),
            supported_architectures: vec!["arm64".into()],
        },
        slice_dir: PathBuf::from(format!("/tmp/{name}.xcframework/ios-arm64-simulator")),
        library_path: PathBuf::from(format!(
            "/tmp/{name}.xcframework/ios-arm64-simulator/{name}.framework"
        )),
        binary_path: PathBuf::from(format!(
            "/tmp/{name}.xcframework/ios-arm64-simulator/{name}.framework/{name}"
        )),
        binary_rel_in_framework: Some(PathBuf::from(name)),
        headers_dir: None,
        modulemap_path: None,
        swiftmodule_search_dir: None,
        linkage,
        framework_name: Some(name.into()),
        companion_bundles: Vec::new(),
    };
    let mk_built =
        |key: &str, mod_name: &str, xcfs: Vec<ResolvedXcFrameworkSlice>| BuiltDirectSpmTarget {
            key: key.into(),
            module_name: mod_name.into(),
            archive_path: Some(PathBuf::from(format!("/tmp/lib{mod_name}.a"))),
            archive_digest: Some([0x11; 32]),
            swiftmodule_dir: Some(PathBuf::from(format!("/tmp/{mod_name}.swiftmodule"))),
            resource_bundle: Some(PathBuf::from(format!("/tmp/{mod_name}.bundle"))),
            xcframeworks: xcfs,
            ..Default::default()
        };

    // Diamond graph:
    //   App -> DynFw(D) -> B -> C
    //   App -> DynFw(D) -> OnlyBehindDyn (carries static XCF + dynamic XCF + resource bundle)
    //   App -> A -> B -> C
    // Plus static/dynamic product twins pointing to the SAME target `pkg::Twin`:
    //   TwinStatic (Automatic/Static) vs TwinDynamic (Dynamic).
    let mut graph = FullSpmGraph::default();
    for (k, n, deps) in [
        ("pkg::D", "D", &["pkg::B", "pkg::OnlyBehindDyn"][..]),
        ("pkg::A", "A", &["pkg::B"][..]),
        ("pkg::B", "B", &["pkg::C"][..]),
        ("pkg::C", "C", &[][..]),
        ("pkg::OnlyBehindDyn", "OnlyBehindDyn", &[][..]),
        ("pkg::Twin", "Twin", &[][..]),
    ] {
        graph.targets.insert(k.into(), mk_target(k, n, deps));
    }
    let reg_prod = |g: &mut FullSpmGraph, name: &str, kind: SpmProductKind, tkeys: &[&str]| {
        let tk: Vec<String> = tkeys.iter().map(|s| (*s).to_string()).collect();
        g.products_by_name.insert(name.into(), tk.clone());
        g.scoped_products.insert(
            ("pkg".into(), name.into()),
            SpmScopedProduct {
                package_identity: "pkg".into(),
                name: name.into(),
                kind,
                target_keys: tk,
            },
        );
    };
    reg_prod(&mut graph, "DynFw", SpmProductKind::Dynamic, &["pkg::D"]);
    reg_prod(&mut graph, "A", SpmProductKind::Automatic, &["pkg::A"]);
    reg_prod(
        &mut graph,
        "TwinStatic",
        SpmProductKind::Static,
        &["pkg::Twin"],
    );
    reg_prod(
        &mut graph,
        "TwinDynamic",
        SpmProductKind::Dynamic,
        &["pkg::Twin"],
    );

    let mut built_targets = BTreeMap::new();
    built_targets.insert("pkg::D".into(), mk_built("pkg::D", "D", vec![]));
    built_targets.insert("pkg::A".into(), mk_built("pkg::A", "A", vec![]));
    built_targets.insert(
        "pkg::B".into(),
        mk_built(
            "pkg::B",
            "B",
            vec![mk_xcf("StaticOnB", XcFrameworkLinkage::StaticFramework)],
        ),
    );
    built_targets.insert("pkg::C".into(), mk_built("pkg::C", "C", vec![]));
    built_targets.insert(
        "pkg::OnlyBehindDyn".into(),
        mk_built(
            "pkg::OnlyBehindDyn",
            "OnlyBehindDyn",
            vec![
                mk_xcf("StaticInsideDyn", XcFrameworkLinkage::StaticFramework),
                mk_xcf("DynamicInsideDyn", XcFrameworkLinkage::DynamicFramework),
            ],
        ),
    );
    built_targets.insert("pkg::Twin".into(), mk_built("pkg::Twin", "Twin", vec![]));

    let mut dynamic_frameworks = BTreeMap::new();
    dynamic_frameworks.insert(
        crate::spm_graph::DynamicSpmUnitKey::Product("pkg".into(), "DynFw".into()),
        BuiltDynamicSpmFramework {
            product_name: "DynFw".into(),
            framework_name: "DynFw".into(),
            is_promoted: false,
            bundle_dir: PathBuf::from("/tmp/PackageFrameworks/DynFw.framework"),
            digest: [0x22; 32],
            member_keys: vec!["pkg::D".into()],
            included_static_keys: vec![
                "pkg::B".into(),
                "pkg::C".into(),
                "pkg::OnlyBehindDyn".into(),
            ],
            dep_dynamic_units: Vec::new(),
        },
    );
    dynamic_frameworks.insert(
        crate::spm_graph::DynamicSpmUnitKey::Product("pkg".into(), "TwinDynamic".into()),
        BuiltDynamicSpmFramework {
            product_name: "TwinDynamic".into(),
            framework_name: "TwinDynamic".into(),
            is_promoted: false,
            bundle_dir: PathBuf::from("/tmp/PackageFrameworks/TwinDynamic.framework"),
            digest: [0x33; 32],
            member_keys: vec!["pkg::Twin".into()],
            included_static_keys: Vec::new(),
            dep_dynamic_units: Vec::new(),
        },
    );

    let compiled = CompiledSpmGraphOut {
        graph,
        built_targets,
        dynamic_frameworks,
        precompiled_pbx: BTreeMap::new(),
        trace_spans: Vec::new(),
        phase2_intervals: Vec::new(),
    };

    let req = |name: &str| PbxSwiftPackageProductDep {
        product_name: name.into(),
        package_identity: Some("pkg".into()),
        package_dir: None,
        remote_url: None,
    };

    // 1. Test BOTH diamond orderings (`[DynFw, A]` AND `[A, DynFw]`): B and C must ALWAYS retain
    //    their static archives & static XCFrameworks, while OnlyBehindDyn loses static archive &
    //    static XCF (keeping its dynamic XCF and resource bundle).
    for (label, order) in [
        ("DynFw-first", vec![req("DynFw"), req("A")]),
        ("A-first", vec![req("A"), req("DynFw")]),
    ] {
        let arts = resolve_direct_spm_artifacts(&order, &compiled).unwrap();
        let by_key: BTreeMap<&str, &BuiltDirectSpmTarget> =
            arts.iter().map(|a| (a.key.as_str(), a)).collect();

        assert!(
            by_key["pkg::D"].dynamic_framework_bundle.is_some(),
            "{label}: D must attach DynFw.framework"
        );
        assert!(
            by_key["pkg::D"].archive_path.is_none(),
            "{label}: D must clear archive_path"
        );
        for static_key in ["pkg::A", "pkg::B", "pkg::C"] {
            assert!(
                by_key[static_key].archive_path.is_some(),
                "{label}: {static_key} is reachable outside DynFw and MUST keep archive_path"
            );
            assert!(
                by_key[static_key].dynamic_framework_bundle.is_none(),
                "{label}: {static_key} must not attach a dynamic framework"
            );
        }
        assert_eq!(
            by_key["pkg::B"].xcframeworks.len(),
            1,
            "{label}: B reached outside dynamic boundary must keep its static XCFramework"
        );

        let behind = by_key["pkg::OnlyBehindDyn"];
        assert!(
            behind.archive_path.is_none(),
            "{label}: OnlyBehindDyn must not be re-linked statically into host app"
        );
        assert!(
            behind.resource_bundle.is_some(),
            "{label}: OnlyBehindDyn must still propagate its resource bundle"
        );
        let xcf_names: Vec<&str> = behind
            .xcframeworks
            .iter()
            .map(|x| x.xcframework_name.as_str())
            .collect();
        assert_eq!(
            xcf_names,
            vec!["DynamicInsideDyn"],
            "{label}: static XCFramework behind dynamic boundary must be stripped while dynamic XCFramework stays"
        );
    }

    // 2. Consumer-edge isolation: TwinStatic stays statically linked on the exact same
    //    CompiledSpmGraphOut where TwinDynamic attaches TwinDynamic.framework!
    let static_consumer = resolve_direct_spm_artifacts(&[req("TwinStatic")], &compiled).unwrap();
    assert_eq!(static_consumer.len(), 1);
    assert!(static_consumer[0].archive_path.is_some());
    assert!(static_consumer[0].dynamic_framework_bundle.is_none());

    let dyn_consumer = resolve_direct_spm_artifacts(&[req("TwinDynamic")], &compiled).unwrap();
    assert_eq!(dyn_consumer.len(), 1);
    assert!(dyn_consumer[0].archive_path.is_none());
    assert_eq!(
        dyn_consumer[0].dynamic_framework_product_name.as_deref(),
        Some("TwinDynamic")
    );

    // 3. Matching real Xcode 27.2: a SINGLE consumer requesting BOTH static (`TwinStatic`) and
    //    dynamic (`TwinDynamic`) products owning the same target `pkg::Twin` must fail closed with
    //    typed `DirectUnsupportedError` regardless of product ordering.
    for (label, order) in [
        ("static-first", vec![req("TwinStatic"), req("TwinDynamic")]),
        ("dynamic-first", vec![req("TwinDynamic"), req("TwinStatic")]),
    ] {
        let err = resolve_direct_spm_artifacts(&order, &compiled)
            .expect_err("static + dynamic twin in the same consumer must fail closed");
        assert!(
            crate::unsupported::DirectUnsupportedError::find(&err).is_some(),
            "{label}: expected typed DirectUnsupportedError, got: {err:#}"
        );
    }

    // 4. Matching real Xcode 27.2 on same-package target deps (`Feature` -> same-pkg `"Core"`):
    //    - `Feature.framework` statically includes `Core` (no `LC_LOAD_DYLIB` to `Core.framework`).
    //    - A consumer requesting ONLY `Feature` gets ONLY `Feature.framework` (and `Core`'s static
    //      archive is cleared because it is folded into `Feature.framework`).
    //    - A separate consumer requesting ONLY `Core` gets ONLY `Core.framework`.
    //    - A SINGLE consumer requesting BOTH `Feature` and `Core` (or automatic `AutoWrap -> Core`
    //      and `Core`) fails closed with typed `DirectUnsupportedError` in either order.
    //    - By contrast, a product-level dynamic dependency (`CrossFeature` -> `.product("CrossCore")`)
    //      DOES pull both `CrossFeature.framework` and `CrossCore.framework`.
    let mut sp_graph = FullSpmGraph::default();
    sp_graph.targets.insert(
        "same::Feature".into(),
        mk_target("same::Feature", "Feature", &["same::Core"]),
    );
    sp_graph.targets.insert(
        "same::AutoWrap".into(),
        mk_target("same::AutoWrap", "AutoWrap", &["same::Core"]),
    );
    sp_graph
        .targets
        .insert("same::Core".into(), mk_target("same::Core", "Core", &[]));
    sp_graph.targets.insert(
        "cross::CrossFeature".into(),
        mk_target("cross::CrossFeature", "CrossFeature", &["other::CrossCore"]),
    );
    sp_graph.targets.insert(
        "other::CrossCore".into(),
        mk_target("other::CrossCore", "CrossCore", &[]),
    );
    sp_graph.target_dynamic_product_deps.insert(
        "cross::CrossFeature".into(),
        vec![("other".into(), "CrossCore".into())],
    );
    for (pkg, pname, kind, tk) in [
        ("same", "Feature", SpmProductKind::Dynamic, "same::Feature"),
        ("same", "Core", SpmProductKind::Dynamic, "same::Core"),
        (
            "same",
            "AutoWrap",
            SpmProductKind::Automatic,
            "same::AutoWrap",
        ),
        (
            "cross",
            "CrossFeature",
            SpmProductKind::Dynamic,
            "cross::CrossFeature",
        ),
        (
            "other",
            "CrossCore",
            SpmProductKind::Dynamic,
            "other::CrossCore",
        ),
    ] {
        sp_graph
            .products_by_name
            .insert(pname.into(), vec![tk.into()]);
        sp_graph.scoped_products.insert(
            (pkg.into(), pname.into()),
            SpmScopedProduct {
                package_identity: pkg.into(),
                name: pname.into(),
                kind,
                target_keys: vec![tk.into()],
            },
        );
    }
    let mut sp_built = BTreeMap::new();
    for (tk, m) in [
        ("same::Feature", "Feature"),
        ("same::AutoWrap", "AutoWrap"),
        ("same::Core", "Core"),
        ("cross::CrossFeature", "CrossFeature"),
        ("other::CrossCore", "CrossCore"),
    ] {
        sp_built.insert(tk.into(), mk_built(tk, m, vec![]));
    }
    let mut sp_dyn = BTreeMap::new();
    sp_dyn.insert(
        crate::spm_graph::DynamicSpmUnitKey::Product("same".into(), "Core".into()),
        BuiltDynamicSpmFramework {
            product_name: "Core".into(),
            framework_name: "Core".into(),
            is_promoted: false,
            bundle_dir: PathBuf::from("/tmp/PackageFrameworks/Core.framework"),
            digest: [0x44; 32],
            member_keys: vec!["same::Core".into()],
            included_static_keys: Vec::new(),
            dep_dynamic_units: Vec::new(),
        },
    );
    sp_dyn.insert(
        crate::spm_graph::DynamicSpmUnitKey::Product("same".into(), "Feature".into()),
        BuiltDynamicSpmFramework {
            product_name: "Feature".into(),
            framework_name: "Feature".into(),
            is_promoted: false,
            bundle_dir: PathBuf::from("/tmp/PackageFrameworks/Feature.framework"),
            digest: [0x55; 32],
            member_keys: vec!["same::Feature".into()],
            included_static_keys: vec!["same::Core".into()],
            dep_dynamic_units: Vec::new(),
        },
    );
    sp_dyn.insert(
        crate::spm_graph::DynamicSpmUnitKey::Product("other".into(), "CrossCore".into()),
        BuiltDynamicSpmFramework {
            product_name: "CrossCore".into(),
            framework_name: "CrossCore".into(),
            is_promoted: false,
            bundle_dir: PathBuf::from("/tmp/PackageFrameworks/CrossCore.framework"),
            digest: [0x66; 32],
            member_keys: vec!["other::CrossCore".into()],
            included_static_keys: Vec::new(),
            dep_dynamic_units: Vec::new(),
        },
    );
    sp_dyn.insert(
        crate::spm_graph::DynamicSpmUnitKey::Product("cross".into(), "CrossFeature".into()),
        BuiltDynamicSpmFramework {
            product_name: "CrossFeature".into(),
            framework_name: "CrossFeature".into(),
            is_promoted: false,
            bundle_dir: PathBuf::from("/tmp/PackageFrameworks/CrossFeature.framework"),
            digest: [0x77; 32],
            member_keys: vec!["cross::CrossFeature".into()],
            included_static_keys: Vec::new(),
            dep_dynamic_units: vec![crate::spm_graph::DynamicSpmUnitKey::Product(
                "other".into(),
                "CrossCore".into(),
            )],
        },
    );
    let sp_compiled = CompiledSpmGraphOut {
        graph: sp_graph,
        built_targets: sp_built,
        dynamic_frameworks: sp_dyn,
        precompiled_pbx: BTreeMap::new(),
        trace_spans: Vec::new(),
        phase2_intervals: Vec::new(),
    };
    let mk_req = |pkg: &str, name: &str| PbxSwiftPackageProductDep {
        product_name: name.into(),
        package_identity: Some(pkg.into()),
        package_dir: None,
        remote_url: None,
    };

    // 4a. App links ONLY `Feature` -> embeds ONLY `Feature.framework`; `Core` is statically folded
    //     into `Feature.framework` (no `Core.framework`, no static archive leak).
    let feat_arts =
        resolve_direct_spm_artifacts(&[mk_req("same", "Feature")], &sp_compiled).unwrap();
    let fws: BTreeSet<&str> = feat_arts
        .iter()
        .filter_map(|a| a.dynamic_framework_product_name.as_deref())
        .collect();
    assert_eq!(
        fws,
        BTreeSet::from(["Feature"]),
        "requesting only same-package Feature must embed ONLY Feature.framework (Core is folded inside)"
    );
    assert!(
        feat_arts.iter().all(|a| a.archive_path.is_none()),
        "neither Feature nor statically-folded Core may be re-linked into host consumer"
    );

    // 4b. Hosted test links ONLY `Core` -> embeds ONLY `Core.framework`.
    let core_arts = resolve_direct_spm_artifacts(&[mk_req("same", "Core")], &sp_compiled).unwrap();
    let core_fws: BTreeSet<&str> = core_arts
        .iter()
        .filter_map(|a| a.dynamic_framework_product_name.as_deref())
        .collect();
    assert_eq!(core_fws, BTreeSet::from(["Core"]));

    // 4c. Single consumer linking BOTH `Feature` + `Core` (either order) OR `AutoWrap` + `Core`
    //     must fail closed with typed DirectUnsupportedError matching real xcodebuild 27.2.
    for (label, reqs) in [
        (
            "Feature+Core",
            vec![mk_req("same", "Feature"), mk_req("same", "Core")],
        ),
        (
            "Core+Feature",
            vec![mk_req("same", "Core"), mk_req("same", "Feature")],
        ),
        (
            "AutoWrap+Core",
            vec![mk_req("same", "AutoWrap"), mk_req("same", "Core")],
        ),
    ] {
        let err = resolve_direct_spm_artifacts(&reqs, &sp_compiled)
            .expect_err("conflicting static + dynamic inclusion of Core must fail closed");
        assert!(
            crate::unsupported::DirectUnsupportedError::find(&err).is_some(),
            "{label}: expected typed DirectUnsupportedError, got: {err:#}"
        );
    }

    // 4d. Product-level dynamic dependency (`CrossFeature -> .product(name: "CrossCore")`) DOES
    //     pull both `CrossFeature.framework` and `CrossCore.framework`.
    let cross_arts =
        resolve_direct_spm_artifacts(&[mk_req("cross", "CrossFeature")], &sp_compiled).unwrap();
    let cross_fws: BTreeSet<&str> = cross_arts
        .iter()
        .filter_map(|a| a.dynamic_framework_product_name.as_deref())
        .collect();
    assert_eq!(
        cross_fws,
        BTreeSet::from(["CrossCore", "CrossFeature"]),
        "product-level dynamic dep must pull both CrossFeature.framework and CrossCore.framework"
    );
}

#[test]
fn dynamic_fw_topo_sort_cycle_path_traversal_hot_ready_and_macos_fail_closed() {
    use super::dynamic_fw::{
        dynamic_spm_link_target, link_active_dynamic_spm_products, topo_sort_closures,
        DynamicProductClosure, DynamicSpmLinkTargetSpec,
    };
    use crate::spm_graph::{DynamicSpmUnitKey, SpmProductKind, SpmScopedProduct};
    use crate::unsupported::DirectUnsupportedError;

    let empty_closure = |deps: Vec<DynamicSpmUnitKey>| DynamicProductClosure {
        static_archives: Vec::new(),
        target_keys: Vec::new(),
        dep_dynamic_units: deps,
        xcframeworks: Vec::new(),
        linker_frameworks: BTreeSet::new(),
        linker_libraries: BTreeSet::new(),
        resource_bundles: Vec::new(),
    };

    // 1. Topo-sort DAG: A depends on B -> B must precede A.
    let pid_a = DynamicSpmUnitKey::Product("pkg".into(), "A".into());
    let pid_b = DynamicSpmUnitKey::Product("pkg".into(), "B".into());
    let dag = BTreeMap::from([
        (pid_a.clone(), empty_closure(vec![pid_b.clone()])),
        (pid_b.clone(), empty_closure(vec![])),
    ]);
    assert_eq!(
        topo_sort_closures(&dag).unwrap(),
        vec![pid_b.clone(), pid_a.clone()]
    );

    // 2. Cycle fail-closed: A <-> B returns Err.
    let cyclic = BTreeMap::from([
        (pid_a.clone(), empty_closure(vec![pid_b.clone()])),
        (pid_b.clone(), empty_closure(vec![pid_a.clone()])),
    ]);
    let cyc_err = topo_sort_closures(&cyclic).expect_err("cyclic dynamic deps must fail closed");
    assert!(
        cyc_err.to_string().contains("cyclic"),
        "expected cyclic error, got: {cyc_err}"
    );

    // 3. hot_ready & DEAD_CODE_STRIPPING on dynamic_spm_link_target via shared pure linker.
    let td = tempfile::tempdir().unwrap();
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let facts = ToolchainFacts::from_toolchain(&tc, [0x42; 32], None);
    let mk_flags = |dead_strip: bool, hot_ready: bool| {
        let empty_set = BTreeSet::new();
        let t = dynamic_spm_link_target(&DynamicSpmLinkTargetSpec {
            package_identity: "pkg",
            framework_name: "MyDyn",
            bundle_id: "pkg.MyDyn",
            min_os: "16.0",
            linker_frameworks: &empty_set,
            linker_libraries: &empty_set,
            dead_code_stripping: dead_strip,
            hot_ready,
            has_swift: true,
            emit_loader_path_rpath: true,
        });
        build_link_flags_and_key_flags_pure(
            &LinkFlagsSpec {
                target: &t,
                is_dylib: true,
                is_appex: false,
                is_unit_test: false,
                export_dynamic: false,
                bundle_loader: None,
                is_debug: true,
                install_name: Some("@rpath/MyDyn.framework/MyDyn"),
                triple: "arm64-apple-ios16.0-simulator",
                filtered_other_ldflags: &[],
                ld_setting_flags: &[],
                product_entry_point: None,
                product_libs: &[],
                linked_deps: &[],
                spm_deps: &[],
                all_linked_xcfs: &[],
                has_simulator_entitlements: false,
                llvm_lto: LlvmLtoMode::Off,
            },
            &facts,
        )
    };
    let (plain_lf, _, plain_kf) = mk_flags(true, false);
    let (hot_lf, _, hot_kf) = mk_flags(true, true);
    let (nostrip_lf, _, _) = mk_flags(false, false);
    assert!(
        !plain_lf.iter().any(|f| f == "-interposable"),
        "plain dynamic SPM framework must not pass -interposable"
    );
    assert!(
        hot_lf
            .windows(2)
            .any(|w| w[0] == "-Xlinker" && w[1] == "-interposable"),
        "hot_ready=true must pass -Xlinker -interposable: {hot_lf:?}"
    );
    assert_ne!(
        plain_kf, hot_kf,
        "hot_ready must isolate dynamic SPM framework link CAS key_flags"
    );
    assert!(
        plain_lf.iter().any(|f| f == "-dead_strip")
            && !nostrip_lf.iter().any(|f| f == "-dead_strip"),
        "DEAD_CODE_STRIPPING must propagate cleanly to dynamic SPM link flags"
    );

    // 4. Path-traversal product name AND ApplePlatform::MacOs both fail closed in
    //    `link_active_dynamic_spm_products`.
    let cache_dir = td.path().join("cache");
    let work_dir = td.path().join("work");
    let mod_cache = td.path().join("modcache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();
    let fake_ar = td.path().join("libDemo.a");
    fs::write(&fake_ar, b"!<arch>\n").unwrap();

    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");

    let run_with = |prod_name: &str, platform: ApplePlatform| {
        let mut graph = FullSpmGraph::default();
        graph
            .products_by_name
            .insert(prod_name.into(), vec!["pkg::Demo".into()]);
        graph.scoped_products.insert(
            ("pkg".into(), prod_name.into()),
            SpmScopedProduct {
                package_identity: "pkg".into(),
                name: prod_name.into(),
                kind: SpmProductKind::Dynamic,
                target_keys: vec!["pkg::Demo".into()],
            },
        );
        let mut built_targets = BTreeMap::new();
        built_targets.insert(
            "pkg::Demo".into(),
            BuiltDirectSpmTarget {
                key: "pkg::Demo".into(),
                module_name: "Demo".into(),
                archive_path: Some(fake_ar.clone()),
                ..Default::default()
            },
        );
        let mut app = bare_pbx_target("APP", "com.apple.product-type.application");
        app.swift_package_products.push(PbxSwiftPackageProductDep {
            product_name: prod_name.into(),
            package_identity: Some("pkg".into()),
            package_dir: None,
            remote_url: None,
        });
        let pbx_targets = vec![&app];
        let mut tc_p = tc.clone();
        tc_p.platform = platform;
        let empty_script_env = BTreeMap::new();
        let ctx = DirectBuildCtx {
            tc: &tc_p,
            tc_domain: None,
            cache_dir: &cache_dir,
            global_cache_dir: None,
            shared_module_cache: &mod_cache,
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        let spec = SpmGraphCompileSpec {
            pbx_targets: &pbx_targets,
            delegated_target_ids: &BTreeSet::new(),
            extra_spm_roots: &[],
            app_target_id: "APP",
            project_path: None,
            source_root: td.path(),
            work_root: &work_dir,
            min_os: "16.0",
            repo_min_dt: None,
            is_debug: true,
            tuning: &tuning,
            allow_untrusted_plugins: false,
            trusted_scripts: false,
            configuration: "Debug",
            generate_dsyms: false,
            script_env: &empty_script_env,
            host_plugin_flags: &[],
            phase2_origin: Some(Instant::now()),
        };
        link_active_dynamic_spm_products(
            &graph,
            &spec,
            &ctx,
            &BTreeMap::new(),
            &built_targets,
            &BTreeMap::new(),
        )
    };

    let trav_err = run_with("../evil", ApplePlatform::IosSimulator)
        .expect_err("path-traversal product name must fail closed");
    assert!(
        trav_err
            .to_string()
            .contains("single normal path component"),
        "expected path traversal error, got: {trav_err}"
    );

    let mac_err = run_with("DemoDyn", ApplePlatform::MacOs)
        .expect_err("macOS dynamic SwiftPM product must fail closed with DirectUnsupportedError");
    assert!(
        mac_err.downcast_ref::<DirectUnsupportedError>().is_some(),
        "macOS dynamic SPM error must be typed DirectUnsupportedError, got: {mac_err}"
    );
    assert!(
        !work_dir
            .join("PackageFrameworks/DemoDyn.framework")
            .exists(),
        "macOS fail-closed path must never emit a flat iOS framework"
    );

    // 5. Duplicate product names across distinct packages, shared target members, and empty
    //    static_archives must all fail closed with typed DirectUnsupportedError.
    let run_custom = |graph: FullSpmGraph,
                      app_reqs: Vec<(&str, &str)>,
                      built_targets: BTreeMap<String, BuiltDirectSpmTarget>| {
        let mut app = bare_pbx_target("APP", "com.apple.product-type.application");
        for (pkg_id, pname) in app_reqs {
            app.swift_package_products.push(PbxSwiftPackageProductDep {
                product_name: pname.into(),
                package_identity: Some(pkg_id.into()),
                package_dir: None,
                remote_url: None,
            });
        }
        let pbx_targets = vec![&app];
        let empty_script_env = BTreeMap::new();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: None,
            cache_dir: &cache_dir,
            global_cache_dir: None,
            shared_module_cache: &mod_cache,
            session_file: None,
            sandbox: None,
            flag_policy: None,
            stat_cache: &stat_cache,
            hdr_dir_cache: &hdr_cache,
            budget: None,
            pcm_gate: None,
            counters: &counters,
            cocoapods_state_digest: None,
            source_packages_dirs: &[],
            index_store_path: None,
            mat_dir: None,
        };
        let spec = SpmGraphCompileSpec {
            pbx_targets: &pbx_targets,
            delegated_target_ids: &BTreeSet::new(),
            extra_spm_roots: &[],
            app_target_id: "APP",
            project_path: None,
            source_root: td.path(),
            work_root: &work_dir,
            min_os: "16.0",
            repo_min_dt: None,
            is_debug: true,
            tuning: &tuning,
            allow_untrusted_plugins: false,
            trusted_scripts: false,
            configuration: "Debug",
            generate_dsyms: false,
            script_env: &empty_script_env,
            host_plugin_flags: &[],
            phase2_origin: Some(Instant::now()),
        };
        link_active_dynamic_spm_products(
            &graph,
            &spec,
            &ctx,
            &BTreeMap::new(),
            &built_targets,
            &BTreeMap::new(),
        )
    };

    // 5a. Duplicate dynamic product name `DupKit` across `pkg_a` and `pkg_b`.
    let mut dup_graph = FullSpmGraph::default();
    for (pkg_id, tk) in [("pkg_a", "pkg_a::T"), ("pkg_b", "pkg_b::T")] {
        dup_graph.scoped_products.insert(
            (pkg_id.into(), "DupKit".into()),
            SpmScopedProduct {
                package_identity: pkg_id.into(),
                name: "DupKit".into(),
                kind: SpmProductKind::Dynamic,
                target_keys: vec![tk.into()],
            },
        );
    }
    let dup_built = BTreeMap::from([
        (
            "pkg_a::T".into(),
            BuiltDirectSpmTarget {
                key: "pkg_a::T".into(),
                archive_path: Some(fake_ar.clone()),
                ..Default::default()
            },
        ),
        (
            "pkg_b::T".into(),
            BuiltDirectSpmTarget {
                key: "pkg_b::T".into(),
                archive_path: Some(fake_ar.clone()),
                ..Default::default()
            },
        ),
    ]);
    let dup_err = run_custom(
        dup_graph,
        vec![("pkg_a", "DupKit"), ("pkg_b", "DupKit")],
        dup_built,
    )
    .expect_err("duplicate dynamic product name across packages must fail closed");
    assert!(DirectUnsupportedError::find(&dup_err).is_some());

    // 5b. Two active dynamic products sharing member target `pkg::Shared`.
    let mut shared_graph = FullSpmGraph::default();
    for pname in ["DynOne", "DynTwo"] {
        shared_graph.scoped_products.insert(
            ("pkg".into(), pname.into()),
            SpmScopedProduct {
                package_identity: "pkg".into(),
                name: pname.into(),
                kind: SpmProductKind::Dynamic,
                target_keys: vec!["pkg::Shared".into()],
            },
        );
    }
    let shared_built = BTreeMap::from([(
        "pkg::Shared".into(),
        BuiltDirectSpmTarget {
            key: "pkg::Shared".into(),
            archive_path: Some(fake_ar.clone()),
            ..Default::default()
        },
    )]);
    let shared_err = run_custom(
        shared_graph,
        vec![("pkg", "DynOne"), ("pkg", "DynTwo")],
        shared_built,
    )
    .expect_err("shared target member across active dynamic products must fail closed");
    assert!(DirectUnsupportedError::find(&shared_err).is_some());

    // 5c. Active dynamic product with empty static_archives (no archive_path).
    let mut empty_graph = FullSpmGraph::default();
    empty_graph.scoped_products.insert(
        ("pkg".into(), "EmptyDyn".into()),
        SpmScopedProduct {
            package_identity: "pkg".into(),
            name: "EmptyDyn".into(),
            kind: SpmProductKind::Dynamic,
            target_keys: vec!["pkg::Empty".into()],
        },
    );
    let empty_built = BTreeMap::from([(
        "pkg::Empty".into(),
        BuiltDirectSpmTarget {
            key: "pkg::Empty".into(),
            archive_path: None,
            ..Default::default()
        },
    )]);
    let empty_err = run_custom(empty_graph, vec![("pkg", "EmptyDyn")], empty_built)
        .expect_err("dynamic product with no compiled object archives must fail closed");
    assert!(DirectUnsupportedError::find(&empty_err).is_some());
}

/// Real iOS Simulator T1 end-to-end parity oracle (`XCL-REL-047`) comparing real `xcodebuild`
/// (`ENABLE_DEBUG_DYLIB=NO`) against Direct Engine on a fixture with:
/// - `.library(name: "SharedDyn", type: .dynamic)` + `.library(name: "TestOnlyDyn", type: .dynamic)`
/// - `.library(name: "Feature", type: .dynamic)` (depends on same-package target `"Core"`) +
///   `.library(name: "Core", type: .dynamic)`
/// - Host iOS app (`HostApp.app`) depending on `SharedDyn` + `Feature`
/// - Embedded `.appex` (`HostWidget.appex`) depending on `SharedDyn`
/// - Hosted unit test bundle (`HostAppTests.xctest`) depending on `SharedDyn` + `TestOnlyDyn` + `Core`
///
/// Verifies recursive `Frameworks/` parity, `otool -L` / `otool -l` (`LC_RPATH` & install names)
/// on app, `.appex`, `.xctest`, and `Feature.framework` (confirming `Feature` statically folds
/// `Core` with no `LC_LOAD_DYLIB` to `Core.framework`), and `SharedDyn.framework/Info.plist` keys.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn ios_simulator_dynamic_spm_app_appex_and_xctest_parity_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("DynParityRepo");
    let pkg_dir = repo.join("Packages/DynKit");
    fs::create_dir_all(pkg_dir.join("Sources/SharedDyn")).unwrap();
    fs::create_dir_all(pkg_dir.join("Sources/TestOnlyDyn")).unwrap();
    fs::create_dir_all(pkg_dir.join("Sources/Core")).unwrap();
    fs::create_dir_all(pkg_dir.join("Sources/Feature")).unwrap();
    fs::create_dir_all(repo.join("HostApp")).unwrap();
    fs::create_dir_all(repo.join("HostWidget")).unwrap();
    fs::create_dir_all(repo.join("HostAppTests")).unwrap();
    let proj_dir = repo.join("DynParity.xcodeproj");
    fs::create_dir_all(proj_dir.join("xcshareddata/xcschemes")).unwrap();

    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "DynKit",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "SharedDyn", type: .dynamic, targets: ["SharedDyn"]),
        .library(name: "TestOnlyDyn", type: .dynamic, targets: ["TestOnlyDyn"]),
        .library(name: "Core", type: .dynamic, targets: ["Core"]),
        .library(name: "Feature", type: .dynamic, targets: ["Feature"]),
    ],
    targets: [
        .target(name: "SharedDyn"),
        .target(name: "TestOnlyDyn"),
        .target(name: "Core"),
        .target(name: "Feature", dependencies: ["Core"]),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/SharedDyn/SharedDyn.swift"),
        "public func sharedDynValue() -> Int { 42 }\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/TestOnlyDyn/TestOnlyDyn.swift"),
        "public func testOnlyDynValue() -> Int { 99 }\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/Core/Core.swift"),
        "public func coreValue() -> Int { 7 }\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("Sources/Feature/Feature.swift"),
        "import Core\npublic func featureValue() -> Int { coreValue() * 3 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("HostApp/AppMain.swift"),
        r#"import UIKit
import SharedDyn
import Feature
@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ app: UIApplication, didFinishLaunchingWithOptions opts: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        return sharedDynValue() == 42 && featureValue() == 21
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("HostWidget/WidgetMain.swift"),
        r#"import Foundation
import SharedDyn
public final class WidgetEntry: NSObject {
    public func check() -> Int { sharedDynValue() }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("HostWidget/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDevelopmentRegion</key><string>$(DEVELOPMENT_LANGUAGE)</string>
  <key>CFBundleDisplayName</key><string>HostWidget</string>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.widgetkit-extension</string>
    <key>NSExtensionPrincipalClass</key><string>$(PRODUCT_MODULE_NAME).WidgetEntry</string>
  </dict>
</dict></plist>"#,
    )
    .unwrap();
    fs::write(
        repo.join("HostAppTests/HostAppTests.swift"),
        r#"import XCTest
import SharedDyn
import TestOnlyDyn
import Core
final class HostAppTests: XCTestCase {
    func testValues() {
        XCTAssertEqual(sharedDynValue(), 42)
        XCTAssertEqual(testOnlyDynValue(), 99)
        XCTAssertEqual(coreValue(), 7)
    }
}
"#,
    )
    .unwrap();

    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		PRJ = {
			isa = PBXProject;
			attributes = {
				TargetAttributes = {
					T_TESTS = { TestTargetID = T_APP; };
				};
			};
			buildConfigurationList = CL_PRJ;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			mainGroup = G_MAIN;
			packageReferences = ( PKG_LOCAL );
			productRefGroup = G_PROD;
			projectDirPath = "";
			projectRoot = "";
			targets = ( T_APP, T_WIDGET, T_TESTS );
		};
		PKG_LOCAL = {
			isa = XCLocalSwiftPackageReference;
			relativePath = Packages/DynKit;
		};
		G_MAIN = {
			isa = PBXGroup;
			children = ( F_APP, F_WIDGET, F_WPLIST, F_TESTS, G_PROD );
			sourceTree = "<group>";
		};
		G_PROD = {
			isa = PBXGroup;
			children = ( P_APP, P_WIDGET, P_TESTS );
			name = Products;
			sourceTree = "<group>";
		};
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = HostApp/AppMain.swift; sourceTree = "<group>"; };
		F_WIDGET = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = HostWidget/WidgetMain.swift; sourceTree = "<group>"; };
		F_WPLIST = { isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = HostWidget/Info.plist; sourceTree = "<group>"; };
		F_TESTS = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = HostAppTests/HostAppTests.swift; sourceTree = "<group>"; };
		P_APP = { isa = PBXFileReference; explicitFileType = wrapper.application; path = HostApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		P_WIDGET = { isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; path = HostWidget.appex; sourceTree = BUILT_PRODUCTS_DIR; };
		P_TESTS = { isa = PBXFileReference; explicitFileType = wrapper.cfbundle; path = HostAppTests.xctest; sourceTree = BUILT_PRODUCTS_DIR; };

		PD_APP_SHARED = { isa = XCSwiftPackageProductDependency; package = PKG_LOCAL; productName = SharedDyn; };
		PD_APP_FEAT = { isa = XCSwiftPackageProductDependency; package = PKG_LOCAL; productName = Feature; };
		PD_WIG_SHARED = { isa = XCSwiftPackageProductDependency; package = PKG_LOCAL; productName = SharedDyn; };
		PD_TST_SHARED = { isa = XCSwiftPackageProductDependency; package = PKG_LOCAL; productName = SharedDyn; };
		PD_TST_ONLY = { isa = XCSwiftPackageProductDependency; package = PKG_LOCAL; productName = TestOnlyDyn; };
		PD_TST_CORE = { isa = XCSwiftPackageProductDependency; package = PKG_LOCAL; productName = Core; };

		BF_APP_SRC = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_APP_SHARED = { isa = PBXBuildFile; productRef = PD_APP_SHARED; };
		BF_APP_FEAT = { isa = PBXBuildFile; productRef = PD_APP_FEAT; };
		BF_APP_EMBED_SHARED = { isa = PBXBuildFile; productRef = PD_APP_SHARED; settings = { ATTRIBUTES = ( CodeSignOnCopy ); }; };
		BF_APP_EMBED_FEAT = { isa = PBXBuildFile; productRef = PD_APP_FEAT; settings = { ATTRIBUTES = ( CodeSignOnCopy ); }; };
		BF_APP_EMBED_W = { isa = PBXBuildFile; fileRef = P_WIDGET; settings = { ATTRIBUTES = ( RemoveHeadersOnCopy ); }; };

		BF_WIG_SRC = { isa = PBXBuildFile; fileRef = F_WIDGET; };
		BF_WIG_SHARED = { isa = PBXBuildFile; productRef = PD_WIG_SHARED; };

		BF_TST_SRC = { isa = PBXBuildFile; fileRef = F_TESTS; };
		BF_TST_SHARED = { isa = PBXBuildFile; productRef = PD_TST_SHARED; };
		BF_TST_ONLY = { isa = PBXBuildFile; productRef = PD_TST_ONLY; };
		BF_TST_CORE = { isa = PBXBuildFile; productRef = PD_TST_CORE; };
		BF_TST_EMBED_ONLY = { isa = PBXBuildFile; productRef = PD_TST_ONLY; settings = { ATTRIBUTES = ( CodeSignOnCopy ); }; };
		BF_TST_EMBED_CORE = { isa = PBXBuildFile; productRef = PD_TST_CORE; settings = { ATTRIBUTES = ( CodeSignOnCopy ); }; };

		DEP_PROXY_W = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_WIDGET; remoteInfo = HostWidget; };
		DEP_W = { isa = PBXTargetDependency; target = T_WIDGET; targetProxy = DEP_PROXY_W; };
		DEP_PROXY_A = { isa = PBXContainerItemProxy; containerPortal = PRJ; proxyType = 1; remoteGlobalIDString = T_APP; remoteInfo = HostApp; };
		DEP_A = { isa = PBXTargetDependency; target = T_APP; targetProxy = DEP_PROXY_A; };

		PH_APP_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP_SRC ); };
		PH_APP_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_APP_SHARED, BF_APP_FEAT ); };
		PH_APP_EMBED_FW = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_APP_EMBED_SHARED, BF_APP_EMBED_FEAT ); name = "Embed Frameworks"; };
		PH_APP_EMBED = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 13; files = ( BF_APP_EMBED_W ); name = "Embed App Extensions"; };

		PH_WIG_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_WIG_SRC ); };
		PH_WIG_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_WIG_SHARED ); };

		PH_TST_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_TST_SRC ); };
		PH_TST_FW = { isa = PBXFrameworksBuildPhase; files = ( BF_TST_SHARED, BF_TST_ONLY, BF_TST_CORE ); };
		PH_TST_EMBED_FW = { isa = PBXCopyFilesBuildPhase; dstPath = ""; dstSubfolderSpec = 10; files = ( BF_TST_EMBED_ONLY, BF_TST_EMBED_CORE ); name = "Embed Frameworks"; };

		CL_PRJ = { isa = XCConfigurationList; buildConfigurations = ( CFG_PRJ_D ); defaultConfigurationName = Debug; };
		CFG_PRJ_D = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				CODE_SIGNING_ALLOWED = NO;
				ENABLE_DEBUG_DYLIB = NO;
			};
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP_D ); defaultConfigurationName = Debug; };
		CFG_APP_D = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.dynparity.app;
				PRODUCT_NAME = HostApp;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks" );
			};
		};
		CL_WIG = { isa = XCConfigurationList; buildConfigurations = ( CFG_WIG_D ); defaultConfigurationName = Debug; };
		CFG_WIG_D = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				INFOPLIST_FILE = HostWidget/Info.plist;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.dynparity.app.widget;
				PRODUCT_NAME = HostWidget;
				SKIP_INSTALL = YES;
				APPLICATION_EXTENSION_API_ONLY = YES;
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@executable_path/../../Frameworks" );
			};
		};
		CL_TST = { isa = XCConfigurationList; buildConfigurations = ( CFG_TST_D ); defaultConfigurationName = Debug; };
		CFG_TST_D = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.dynparity.tests;
				PRODUCT_NAME = HostAppTests;
				BUNDLE_LOADER = "$(TEST_HOST)";
				TEST_HOST = "$(BUILT_PRODUCTS_DIR)/HostApp.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/HostApp";
				LD_RUNPATH_SEARCH_PATHS = ( "$(inherited)", "@executable_path/Frameworks", "@loader_path/Frameworks" );
			};
		};

		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_APP_SRC, PH_APP_FW, PH_APP_EMBED_FW, PH_APP_EMBED );
			dependencies = ( DEP_W );
			name = HostApp;
			packageProductDependencies = ( PD_APP_SHARED, PD_APP_FEAT );
			productName = HostApp;
			productReference = P_APP;
			productType = "com.apple.product-type.application";
		};
		T_WIDGET = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_WIG;
			buildPhases = ( PH_WIG_SRC, PH_WIG_FW );
			dependencies = ();
			name = HostWidget;
			packageProductDependencies = ( PD_WIG_SHARED );
			productName = HostWidget;
			productReference = P_WIDGET;
			productType = "com.apple.product-type.app-extension";
		};
		T_TESTS = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_TST;
			buildPhases = ( PH_TST_SRC, PH_TST_FW, PH_TST_EMBED_FW );
			dependencies = ( DEP_A );
			name = HostAppTests;
			packageProductDependencies = ( PD_TST_SHARED, PD_TST_ONLY, PD_TST_CORE );
			productName = HostAppTests;
			productReference = P_TESTS;
			productType = "com.apple.product-type.bundle.unit-test";
		};
	};
	rootObject = PRJ;
}
"#;
    fs::write(proj_dir.join("project.pbxproj"), pbxproj).unwrap();

    let scheme = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
  <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
    <BuildActionEntries>
      <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
        <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "T_APP" BuildableName = "HostApp.app" BlueprintName = "HostApp" ReferencedContainer = "container:DynParity.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
  <TestAction buildConfiguration = "Debug" selectedDebuggerIdentifier = "" selectedLauncherIdentifier = "" shouldUseLaunchSchemeArgsEnv = "YES">
    <Testables>
      <TestableReference skipped = "NO">
        <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "T_TESTS" BuildableName = "HostAppTests.xctest" BlueprintName = "HostAppTests" ReferencedContainer = "container:DynParity.xcodeproj"/>
      </TestableReference>
    </Testables>
  </TestAction>
</Scheme>
"#;
    fs::write(
        proj_dir.join("xcshareddata/xcschemes/HostApp.xcscheme"),
        scheme,
    )
    .unwrap();

    // 1. Build with real `xcodebuild build-for-testing` (iOS Simulator, ENABLE_DEBUG_DYLIB=NO).
    let xb_dd = td.path().join("xb-dd");
    let mut xb_cmd = std::process::Command::new("/usr/bin/xcodebuild");
    xb_cmd.args([
        "build-for-testing",
        "-project",
        &proj_dir.display().to_string(),
        "-scheme",
        "HostApp",
        "-configuration",
        "Debug",
        "-destination",
        "generic/platform=iOS Simulator",
        "-derivedDataPath",
        &xb_dd.display().to_string(),
        "ENABLE_DEBUG_DYLIB=NO",
        "CODE_SIGNING_ALLOWED=NO",
        "ONLY_ACTIVE_ARCH=YES",
        "ARCHS=arm64",
    ]);
    let xb_out = xcloom_core::process_guard::output_within(
        xb_cmd,
        std::time::Duration::from_secs(240),
        true,
        "xcodebuild build-for-testing",
    )
    .unwrap();
    assert!(
        xb_out.status.success(),
        "xcodebuild build-for-testing failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&xb_out.stdout),
        String::from_utf8_lossy(&xb_out.stderr)
    );
    let xb_products = xb_dd.join("Build/Products/Debug-iphonesimulator");
    let xb_app = xb_products.join("HostApp.app");
    let xb_widget = xb_app.join("PlugIns/HostWidget.appex");
    let xb_xctest = xb_app.join("PlugIns/HostAppTests.xctest");
    assert!(xb_app.is_dir(), "xcodebuild HostApp.app missing");
    assert!(xb_widget.is_dir(), "xcodebuild HostWidget.appex missing");
    assert!(xb_xctest.is_dir(), "xcodebuild HostAppTests.xctest missing");

    // 2. Build with Direct Engine (host app + embedded appex + unit tests).
    let direct_work = td.path().join("direct-work");
    let direct_cache = td.path().join("direct-cache");
    let mut test_opts = crate::direct_macos::MacosDirectTestBuildOptions::new(
        &proj_dir,
        &direct_work,
        &direct_cache,
    );
    test_opts.scheme_or_target = Some("HostApp".to_string());
    test_opts.platform = ApplePlatform::IosSimulator;
    test_opts
        .extra_build_settings
        .insert("ENABLE_DEBUG_DYLIB".into(), "NO".into());
    test_opts
        .extra_build_settings
        .insert("ARCHS".into(), "arm64".into());
    let direct_res = crate::direct_macos::build_macos_direct_tests(&test_opts)
        .expect("Direct Engine build_macos_direct_tests must succeed");
    assert_eq!(direct_res.bundles.len(), 1);
    let direct_xctest = &direct_res.bundles[0].xctest_bundle_path;
    let direct_app = direct_res.bundles[0]
        .test_host_app_path
        .as_ref()
        .expect("hosted unit test must produce HostApp.app");
    let direct_widget = direct_app.join("PlugIns/HostWidget.appex");
    assert!(direct_app.is_dir());
    assert!(direct_widget.is_dir());
    assert!(direct_xctest.is_dir());

    // Helper: collect recursive relative file paths under `<dir>` ignoring `_CodeSignature`.
    let list_rel_files = |dir: &Path| -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if !dir.is_dir() {
            return out;
        }
        fn walk(root: &Path, cur: &Path, out: &mut BTreeSet<String>) {
            for ent in fs::read_dir(cur).unwrap().flatten() {
                let p = ent.path();
                let name = ent.file_name();
                if name == "_CodeSignature" {
                    continue;
                }
                if p.is_dir() {
                    walk(root, &p, out);
                } else {
                    out.insert(
                        p.strip_prefix(root)
                            .unwrap()
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }
        walk(dir, dir, &mut out);
        out
    };

    // 3. Compare Frameworks/ recursive file lists for HostApp, HostWidget.appex, and HostAppTests.xctest!
    assert_eq!(
        list_rel_files(&direct_app.join("Frameworks")),
        list_rel_files(&xb_app.join("Frameworks")),
        "HostApp.app/Frameworks recursive file list must match xcodebuild"
    );
    assert!(direct_app
        .join("Frameworks/SharedDyn.framework/SharedDyn")
        .is_file());
    assert!(direct_app
        .join("Frameworks/Feature.framework/Feature")
        .is_file());
    assert!(
        !direct_app.join("Frameworks/Core.framework").exists(),
        "HostApp.app must NOT embed Core.framework (Feature statically includes Core)"
    );
    assert_eq!(
        list_rel_files(&direct_widget.join("Frameworks")),
        list_rel_files(&xb_widget.join("Frameworks")),
        "HostWidget.appex/Frameworks must match xcodebuild"
    );
    assert_eq!(
        list_rel_files(&direct_xctest.join("Frameworks")),
        list_rel_files(&xb_xctest.join("Frameworks")),
        "HostAppTests.xctest/Frameworks must match xcodebuild"
    );
    assert!(
        direct_xctest
            .join("Frameworks/TestOnlyDyn.framework/TestOnlyDyn")
            .is_file(),
        "HostAppTests.xctest must embed TestOnlyDyn.framework"
    );
    assert!(
        direct_xctest
            .join("Frameworks/Core.framework/Core")
            .is_file(),
        "HostAppTests.xctest must embed Core.framework"
    );
    assert!(
        !direct_xctest
            .join("Frameworks/SharedDyn.framework")
            .exists(),
        "hosted xctest must not duplicate SharedDyn.framework already in HostApp.app/Frameworks"
    );
    assert!(
        !direct_xctest.join("Frameworks/Feature.framework").exists(),
        "hosted xctest must not duplicate Feature.framework already in HostApp.app/Frameworks"
    );

    // 4. Verify otool -L (@rpath/<Fw>.framework/<Fw>) and otool -l (LC_RPATH) across all binaries + Feature.framework!
    let run_otool = |args: &[&str]| -> String {
        let mut cmd = std::process::Command::new("/usr/bin/otool");
        cmd.args(args);
        let out = xcloom_core::process_guard::output_within(
            cmd,
            std::time::Duration::from_secs(15),
            true,
            "otool",
        )
        .unwrap();
        assert!(out.status.success(), "otool {args:?} failed");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let extract_rpaths = |bin: &Path| -> BTreeSet<String> {
        let txt = run_otool(&["-l", &bin.display().to_string()]);
        let lines: Vec<&str> = txt.lines().collect();
        let mut rpaths = BTreeSet::new();
        for (i, line) in lines.iter().enumerate() {
            if line.contains("cmd LC_RPATH") {
                for next in lines.iter().skip(i + 1).take(4) {
                    if let Some(rest) = next.trim().strip_prefix("path ")
                        && let Some((p, _)) = rest.split_once(" (offset")
                    {
                        rpaths.insert(p.trim().to_string());
                    }
                }
            }
        }
        rpaths
    };
    let extract_rpath_loads = |bin: &Path| -> BTreeSet<String> {
        let txt = run_otool(&["-L", &bin.display().to_string()]);
        txt.lines()
            .skip(1)
            .filter_map(|l| l.split_whitespace().next())
            .filter(|p| {
                p.starts_with("@rpath/")
                    && !p.contains("libswift")
                    && *p != "@rpath/Testing.framework/Testing"
            })
            .map(str::to_string)
            .collect()
    };

    for (label, d_bin, x_bin, req_rpath) in [
        (
            "HostApp",
            direct_app.join("HostApp"),
            xb_app.join("HostApp"),
            "@executable_path/Frameworks",
        ),
        (
            "HostWidget",
            direct_widget.join("HostWidget"),
            xb_widget.join("HostWidget"),
            "@executable_path/../../Frameworks",
        ),
        (
            "HostAppTests",
            direct_xctest.join("HostAppTests"),
            xb_xctest.join("HostAppTests"),
            "@loader_path/Frameworks",
        ),
    ] {
        assert_eq!(
            extract_rpath_loads(&d_bin),
            extract_rpath_loads(&x_bin),
            "{label}: @rpath framework loads must match xcodebuild"
        );
        let d_rpaths = extract_rpaths(&d_bin);
        assert!(
            d_rpaths.contains(req_rpath),
            "{label}: Direct Engine binary missing required LC_RPATH {req_rpath}; got {d_rpaths:?}"
        );
    }

    // Verify Feature.framework statically folds Core (NO LC_LOAD_DYLIB to Core.framework),
    // matching real xcodebuild 27.2 1:1.
    let d_feat_loads =
        extract_rpath_loads(&direct_app.join("Frameworks/Feature.framework/Feature"));
    let x_feat_loads = extract_rpath_loads(&xb_app.join("Frameworks/Feature.framework/Feature"));
    assert_eq!(
        d_feat_loads, x_feat_loads,
        "Feature.framework @rpath loads must match xcodebuild"
    );
    assert!(
        !d_feat_loads.contains("@rpath/Core.framework/Core"),
        "Feature.framework must statically include Core rather than LC_LOAD_DYLIB Core.framework: {d_feat_loads:?}"
    );

    let d_fw_id = run_otool(&[
        "-D",
        &direct_app
            .join("Frameworks/SharedDyn.framework/SharedDyn")
            .display()
            .to_string(),
    ]);
    assert!(
        d_fw_id
            .lines()
            .any(|l| l.trim() == "@rpath/SharedDyn.framework/SharedDyn"),
        "SharedDyn install name mismatch:\n{d_fw_id}"
    );

    // 5. Verify SharedDyn.framework/Info.plist keys match xcodebuild.
    let (d_plist, _) = xcloom_core::plist_ext::read_plist_preserving_format(
        &direct_app.join("Frameworks/SharedDyn.framework/Info.plist"),
    )
    .unwrap();
    let (x_plist, _) = xcloom_core::plist_ext::read_plist_preserving_format(
        &xb_app.join("Frameworks/SharedDyn.framework/Info.plist"),
    )
    .unwrap();
    for key in [
        "CFBundleExecutable",
        "CFBundlePackageType",
        "CFBundleSupportedPlatforms",
        "MinimumOSVersion",
        "DTPlatformName",
        "UIDeviceFamily",
    ] {
        assert_eq!(
            d_plist.get(key),
            x_plist.get(key),
            "SharedDyn.framework/Info.plist key '{key}' mismatch vs xcodebuild"
        );
    }
}

#[test]
fn spm_target_cache_key_includes_package_identity_and_transitive_static_closure_catches_duplicates()
{
    use crate::direct_macos::spm_target::{compute_spm_target_cache_key, SpmTargetKeyInputs};
    use crate::pbxproj_build::{PbxSwiftPackageProductDep, ResolvedPbxTarget};
    use crate::spm_graph::{
        plan_spm_dynamic_promotions, DynamicSpmUnitKey, FullSpmGraph, ResolvedSpmTarget,
        SpmProductKind, SpmPromotionPlan, SpmScopedProduct, SpmTargetType, StatHashCache,
    };

    // 1. `compute_spm_target_cache_key` must change when `package_identity` changes (even with
    //    identical `package_name` / `package_c99` / `name` / `module_name`), since resource bundle
    //    `CFBundleIdentifier` derives from `package_identity`.
    let td = tempfile::tempdir().unwrap();
    let stat_cache = StatHashCache::load(td.path());
    let hdr_cache = Mutex::new(BTreeMap::new());
    let tc_domain = [0x11u8; 32];
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let mk_spec = |ident: &str| ResolvedSpmTarget {
        key: format!("{ident}::Core"),
        package_identity: ident.into(),
        package_name: "Lottie".into(),
        package_root: td.path().to_path_buf(),
        name: "Core".into(),
        module_name: "Core".into(),
        target_type: SpmTargetType::Regular,
        target_dir: td.path().to_path_buf(),
        public_headers_dir: None,
        sources: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        plugin_usages: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: Some("17.0".into()),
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
    };
    let spec_a = mk_spec("lottie-ios");
    let spec_b = mk_spec("lottie-spm");
    let compute_key = |spec: &ResolvedSpmTarget| {
        compute_spm_target_cache_key(
            &SpmTargetKeyInputs {
                tc_domain: &tc_domain,
                xcode_product_build: "27B52",
                spec,
                repo_root: Some(td.path()),
                package_c99: "Lottie",
                is_debug: true,
                enable_spm_testing: false,
                enable_spm_hot_ready: false,
                uses_testing_frameworks: false,
                use_single_fe_wmo: false,
                tuning: &tuning,
                swift_xcc_flags: &[],
                target_macros: &[],
                target_xcframeworks: &[],
                dep_arts: &[],
                hdr_dirs: &[],
                sorted_sources: &[],
                plugin_generated_swift: &[],
                has_declared_resources: true,
            },
            None,
            &stat_cache,
            &hdr_cache,
        )
        .unwrap()
    };
    let (key_a, _) = compute_key(&spec_a);
    let (key_b, _) = compute_key(&spec_b);
    assert_ne!(
        key_a, key_b,
        "different package_identity must yield distinct spm-mod cache keys"
    );

    // 2. Execution-side `collect_static_target_closure_from_graph` catches transitive duplicate
    //    static SwiftPM targets across different product names (`App -> Extra -> Core` +
    //    `Kit.framework -> Core`) while allowing explicit `type: .dynamic` `Core`.
    let mut g = FullSpmGraph::default();
    let mut core_t = mk_spec("sharedpkg");
    core_t.key = "sharedpkg::Core".into();
    core_t.name = "Core".into();
    let mut extra_t = mk_spec("sharedpkg");
    extra_t.key = "sharedpkg::Extra".into();
    extra_t.name = "Extra".into();
    extra_t.dependency_keys = vec!["sharedpkg::Core".into()];
    g.targets.insert(core_t.key.clone(), core_t);
    g.targets.insert(extra_t.key.clone(), extra_t);
    g.scoped_products.insert(
        ("sharedpkg".into(), "Core".into()),
        SpmScopedProduct {
            package_identity: "sharedpkg".into(),
            name: "Core".into(),
            kind: SpmProductKind::Automatic,
            target_keys: vec!["sharedpkg::Core".into()],
        },
    );
    g.scoped_products.insert(
        ("sharedpkg".into(), "Extra".into()),
        SpmScopedProduct {
            package_identity: "sharedpkg".into(),
            name: "Extra".into(),
            kind: SpmProductKind::Automatic,
            target_keys: vec!["sharedpkg::Extra".into()],
        },
    );
    let kit_pbx = ResolvedPbxTarget {
        id: "KIT".into(),
        name: "Kit".into(),
        product_name: "Kit".into(),
        product_type: "com.apple.product-type.framework".into(),
        swift_package_products: vec![PbxSwiftPackageProductDep {
            product_name: "Core".into(),
            package_identity: Some("sharedpkg".into()),
            package_dir: None,
            remote_url: None,
        }],
        ..Default::default()
    };
    let app_pbx = ResolvedPbxTarget {
        id: "APP".into(),
        name: "DemoApp".into(),
        product_name: "DemoApp".into(),
        product_type: "com.apple.product-type.application".into(),
        dependency_target_ids: vec!["KIT".into()],
        swift_package_products: vec![PbxSwiftPackageProductDep {
            product_name: "Extra".into(),
            package_identity: Some("sharedpkg".into()),
            package_dir: None,
            remote_url: None,
        }],
        ..Default::default()
    };
    // 2a. Automatic diamond (`App -> Extra -> Core` + `Kit -> Core`) promotes internal module
    //     `sharedpkg::Core` cleanly (`Core.framework`), matching Xcode 27.2 Probe 11.
    let SpmPromotionPlan::Planned { promoted } =
        plan_spm_dynamic_promotions(&g, &[&kit_pbx, &app_pbx], Some(ApplePlatform::IosSimulator))
    else {
        panic!("automatic App->Extra->Core + Kit->Core must promote sharedpkg::Core");
    };
    assert_eq!(promoted.len(), 1);
    assert_eq!(
        promoted[&DynamicSpmUnitKey::Module("sharedpkg::Core".into())].framework_name,
        "Core"
    );

    // 2b. Turning `Extra` into explicit `.dynamic` while `Core` stays `.automatic` STILL promotes
    //     `sharedpkg::Core` cleanly so `Extra.framework` and `Kit` share one `Core.framework`.
    g.scoped_products
        .get_mut(&("sharedpkg".into(), "Extra".into()))
        .unwrap()
        .kind = SpmProductKind::Dynamic;
    let SpmPromotionPlan::Planned { promoted: dyn_prom } =
        plan_spm_dynamic_promotions(&g, &[&kit_pbx, &app_pbx], Some(ApplePlatform::IosSimulator))
    else {
        panic!("dynamic Extra + automatic Kit->Core must promote sharedpkg::Core");
    };
    assert!(dyn_prom.contains_key(&DynamicSpmUnitKey::Module("sharedpkg::Core".into())));

    // 2c. Turning `Core` into explicit `type: .static` MUST fail closed (matching Xcode rc=65).
    g.scoped_products
        .get_mut(&("sharedpkg".into(), "Core".into()))
        .unwrap()
        .kind = SpmProductKind::Static;
    match plan_spm_dynamic_promotions(&g, &[&kit_pbx, &app_pbx], Some(ApplePlatform::IosSimulator))
    {
        SpmPromotionPlan::Unsupported(msg) => {
            assert!(
                msg.contains("sharedpkg::Core")
                    && msg.contains("Extra.framework")
                    && msg.contains("Kit"),
                "unexpected explicit static duplicate message: {msg}"
            );
        }
        other => panic!("explicit .static Core diamond must fail closed, got {other:?}"),
    }

    // 2d. Turning `Core` into explicit `.dynamic` stops static propagation across that boundary
    //     with zero extra promotions needed.
    g.scoped_products
        .get_mut(&("sharedpkg".into(), "Core".into()))
        .unwrap()
        .kind = SpmProductKind::Dynamic;
    g.target_dynamic_product_deps.insert(
        "sharedpkg::Extra".into(),
        vec![("sharedpkg".into(), "Core".into())],
    );
    assert_eq!(
        plan_spm_dynamic_promotions(&g, &[&kit_pbx, &app_pbx], Some(ApplePlatform::IosSimulator)),
        SpmPromotionPlan::Planned {
            promoted: BTreeMap::new(),
        },
        "explicit dynamic Core boundary must not trigger promotions or fallback"
    );
}

#[test]
fn resolve_direct_spm_artifacts_marks_transitive_only_dynamic_frameworks() {
    use super::artifacts::BuiltDynamicSpmFramework;
    use crate::spm_graph::{SpmProductKind, SpmScopedProduct};

    let mut graph = FullSpmGraph::default();
    let mk_target = |key: &str, name: &str, deps: &[&str]| ResolvedSpmTarget {
        key: key.into(),
        package_identity: "pkg".into(),
        package_name: "pkg".into(),
        package_root: PathBuf::from("/tmp/pkg"),
        name: name.into(),
        module_name: name.into(),
        target_type: SpmTargetType::Regular,
        target_dir: PathBuf::from("/tmp/pkg/Sources"),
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
    };

    // Graph:
    //   DynA (dynamic) -> DynB (dynamic)
    //   StaticS (automatic/static) -> DynC (dynamic)
    for (k, n, deps) in [
        ("pkg::DynA", "DynA", &["pkg::DynB"][..]),
        ("pkg::DynB", "DynB", &[][..]),
        ("pkg::StaticS", "StaticS", &["pkg::DynC"][..]),
        ("pkg::DynC", "DynC", &[][..]),
    ] {
        graph.targets.insert(k.into(), mk_target(k, n, deps));
    }
    for (pname, kind, tk) in [
        ("DynA", SpmProductKind::Dynamic, "pkg::DynA"),
        ("DynB", SpmProductKind::Dynamic, "pkg::DynB"),
        ("StaticS", SpmProductKind::Automatic, "pkg::StaticS"),
        ("DynC", SpmProductKind::Dynamic, "pkg::DynC"),
    ] {
        graph.products_by_name.insert(pname.into(), vec![tk.into()]);
        graph.scoped_products.insert(
            ("pkg".into(), pname.into()),
            SpmScopedProduct {
                package_identity: "pkg".into(),
                name: pname.into(),
                kind,
                target_keys: vec![tk.into()],
            },
        );
    }
    graph
        .target_dynamic_product_deps
        .insert("pkg::DynA".into(), vec![("pkg".into(), "DynB".into())]);
    graph
        .target_dynamic_product_deps
        .insert("pkg::StaticS".into(), vec![("pkg".into(), "DynC".into())]);

    let mut compiled = CompiledSpmGraphOut {
        graph,
        ..Default::default()
    };
    for (k, m) in [
        ("pkg::DynA", "DynA"),
        ("pkg::DynB", "DynB"),
        ("pkg::StaticS", "StaticS"),
        ("pkg::DynC", "DynC"),
    ] {
        compiled.built_targets.insert(
            k.into(),
            BuiltDirectSpmTarget {
                key: k.into(),
                module_name: m.into(),
                archive_path: Some(PathBuf::from(format!("/tmp/lib{m}.a"))),
                ..Default::default()
            },
        );
    }
    for (pname, mk, dep_dyns) in [
        (
            "DynA",
            "pkg::DynA",
            vec![crate::spm_graph::DynamicSpmUnitKey::Product(
                "pkg".into(),
                "DynB".into(),
            )],
        ),
        ("DynB", "pkg::DynB", vec![]),
        ("DynC", "pkg::DynC", vec![]),
    ] {
        compiled.dynamic_frameworks.insert(
            crate::spm_graph::DynamicSpmUnitKey::Product("pkg".into(), pname.into()),
            BuiltDynamicSpmFramework {
                product_name: pname.into(),
                framework_name: pname.into(),
                is_promoted: false,
                bundle_dir: PathBuf::from(format!("/tmp/PackageFrameworks/{pname}.framework")),
                digest: [0x22; 32],
                member_keys: vec![mk.into()],
                included_static_keys: Vec::new(),
                dep_dynamic_units: dep_dyns,
            },
        );
    }

    let req = |name: &str| PbxSwiftPackageProductDep {
        product_name: name.into(),
        package_identity: Some("pkg".into()),
        package_dir: None,
        remote_url: None,
    };

    // Consumer declares only DynA and StaticS:
    // - DynA is directly linked (`dynamic_framework_transitive_only == false`)
    // - DynB is transitive-only behind DynA (`dynamic_framework_transitive_only == true`,
    //   still has `dynamic_framework_bundle = Some(...)` so it embeds in `Frameworks/`)
    // - DynC is directly depended on by static target StaticS reached outside any dynamic
    //   framework, so DynC MUST stay directly linked (`dynamic_framework_transitive_only == false`).
    let arts = resolve_direct_spm_artifacts(&[req("DynA"), req("StaticS")], &compiled).unwrap();
    let by_key: BTreeMap<&str, &BuiltDirectSpmTarget> =
        arts.iter().map(|a| (a.key.as_str(), a)).collect();
    assert!(!by_key["pkg::DynA"].dynamic_framework_transitive_only);
    assert!(by_key["pkg::DynB"].dynamic_framework_bundle.is_some());
    assert!(
        by_key["pkg::DynB"].dynamic_framework_transitive_only,
        "DynB reached only behind DynA must be marked transitive-only (embedded, not passed as -framework)"
    );
    assert!(
        !by_key["pkg::DynC"].dynamic_framework_transitive_only,
        "DynC directly required by static target StaticS must stay directly linked"
    );

    // When the consumer explicitly adds DynB as a direct dependency, DynB flips back to direct.
    let arts_direct = resolve_direct_spm_artifacts(&[req("DynA"), req("DynB")], &compiled).unwrap();
    let dyn_b = arts_direct.iter().find(|a| a.key == "pkg::DynB").unwrap();
    assert!(
        !dyn_b.dynamic_framework_transitive_only,
        "directly declared DynB must not be marked transitive-only"
    );
}

#[test]
fn parse_modulemap_link_directives_and_ambient_xcf_augmentation() {
    use super::dynamic_fw::{
        augment_closure_xcframeworks_for_auto_links, parse_modulemap_link_directives,
        DynamicProductClosure,
    };
    use crate::xcframework::{ResolvedXcFrameworkSlice, XcFrameworkLinkage, XcFrameworkSliceInfo};

    let mm = r#"
        // link "ignored_line_comment"
        /* link "ignored_block_comment"
           link framework "IgnoredFw" */
        module SignalFfi {
            header "signal_ffi.h"
            link "signal_ffi"
            link framework "CryptoStatic"
            explicit module Sub {
                link "extra_c"
            }
            export *
        }
    "#;
    let (libs, fws) = parse_modulemap_link_directives(mm);
    assert_eq!(
        libs,
        BTreeSet::from(["signal_ffi".to_string(), "extra_c".to_string()])
    );
    assert_eq!(fws, BTreeSet::from(["CryptoStatic".to_string()]));

    let td = tempfile::tempdir().unwrap();
    let mm_path = td.path().join("module.modulemap");
    fs::write(&mm_path, mm).unwrap();

    let mk_slice = |dir_name: &str,
                    bin_name: &str,
                    fw_name: Option<&str>,
                    linkage: XcFrameworkLinkage| ResolvedXcFrameworkSlice {
        xcframework_dir: td.path().join(dir_name),
        xcframework_name: dir_name.trim_end_matches(".xcframework").into(),
        info: XcFrameworkSliceInfo {
            library_identifier: "ios-arm64-simulator".into(),
            library_path: bin_name.into(),
            binary_path: None,
            headers_path: None,
            bitcode_symbol_maps_path: None,
            debug_symbols_path: None,
            supported_platform: "ios".into(),
            supported_platform_variant: Some("simulator".into()),
            supported_architectures: vec!["arm64".into()],
        },
        slice_dir: td.path().join(dir_name).join("ios-arm64-simulator"),
        library_path: td
            .path()
            .join(dir_name)
            .join("ios-arm64-simulator")
            .join(bin_name),
        binary_path: td
            .path()
            .join(dir_name)
            .join("ios-arm64-simulator")
            .join(bin_name),
        binary_rel_in_framework: None,
        framework_name: fw_name.map(str::to_string),
        headers_dir: None,
        modulemap_path: None,
        swiftmodule_search_dir: None,
        companion_bundles: Vec::new(),
        linkage,
    };

    let matched_lib = mk_slice(
        "LibSignalFfi.xcframework",
        "libsignal_ffi.a",
        None,
        XcFrameworkLinkage::StaticLibrary,
    );
    let matched_fw = mk_slice(
        "CryptoStatic.xcframework",
        "CryptoStatic.framework/CryptoStatic",
        Some("CryptoStatic"),
        XcFrameworkLinkage::StaticFramework,
    );
    let unrelated = mk_slice(
        "Unrelated.xcframework",
        "libunrelated.a",
        None,
        XcFrameworkLinkage::StaticLibrary,
    );

    let mut graph = FullSpmGraph::default();
    let mut built_targets = BTreeMap::new();
    built_targets.insert(
        "libsignal::SignalFfi".into(),
        BuiltDirectSpmTarget {
            key: "libsignal::SignalFfi".into(),
            module_name: "SignalFfi".into(),
            modulemap_path: Some(mm_path),
            ..Default::default()
        },
    );
    let mk_target = |pkg: &str, name: &str| ResolvedSpmTarget {
        key: format!("{pkg}::{name}"),
        package_identity: pkg.into(),
        package_name: pkg.into(),
        package_root: td.path().join(pkg),
        name: name.into(),
        module_name: name.into(),
        target_type: SpmTargetType::System,
        target_dir: td.path().join(pkg).join("Sources").join(name),
        public_headers_dir: None,
        sources: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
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
    };
    graph.targets.insert(
        "libsignal::SignalFfi".into(),
        mk_target("libsignal", "SignalFfi"),
    );

    let closure = DynamicProductClosure {
        static_archives: Vec::new(),
        target_keys: vec!["libsignal::SignalFfi".into()],
        dep_dynamic_units: Vec::new(),
        xcframeworks: Vec::new(),
        linker_frameworks: BTreeSet::new(),
        linker_libraries: BTreeSet::new(),
        resource_bundles: Vec::new(),
    };
    let augmented = augment_closure_xcframeworks_for_auto_links(
        &closure,
        &graph,
        &built_targets,
        &[matched_lib.clone(), matched_fw.clone(), unrelated],
    );
    let names: Vec<&str> = augmented
        .iter()
        .map(|x| x.xcframework_name.as_str())
        .collect();
    assert_eq!(names, vec!["CryptoStatic", "LibSignalFfi"]);
}

#[test]
fn explicit_dynamic_framework_omits_resource_bundle_while_promoted_stages_it() {
    use super::dynamic_fw::link_active_dynamic_spm_products;
    use crate::spm_graph::{
        DynamicSpmUnitKey, PromotedDynamicSpmUnit, SpmProductKind, SpmScopedProduct,
    };
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let fake_clang = td.path().join("fake-clang.sh");
    fs::write(
        &fake_clang,
        "#!/bin/sh\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n  prev=\"$a\"\ndone\nmkdir -p \"$(dirname \"$out\")\"\nprintf 'FAKE_DYLIB' > \"$out\"\n",
    )
    .unwrap();
    fs::set_permissions(&fake_clang, fs::Permissions::from_mode(0o755)).unwrap();

    let mut tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    tc.clang_bin = fake_clang;
    tc.platform = ApplePlatform::IosSimulator;

    let cache_dir = td.path().join("cache");
    let work_dir = td.path().join("work");
    let mod_cache = td.path().join("modcache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();

    let fake_ar_dyn = td.path().join("libActivityLog.a");
    let fake_ar_auto = td.path().join("libCoreRes.a");
    fs::write(&fake_ar_dyn, b"!<arch>\n").unwrap();
    fs::write(&fake_ar_auto, b"!<arch>\n").unwrap();

    let dyn_bundle = td.path().join("ActivityLog_ActivityLog.bundle");
    let auto_bundle = td.path().join("CorePkg_CoreRes.bundle");
    fs::create_dir_all(&dyn_bundle).unwrap();
    fs::create_dir_all(&auto_bundle).unwrap();
    fs::write(dyn_bundle.join("data.txt"), b"dyn\n").unwrap();
    fs::write(auto_bundle.join("data.txt"), b"auto\n").unwrap();

    let mut graph = FullSpmGraph::default();
    graph.scoped_products.insert(
        ("activitylog".into(), "ActivityLog".into()),
        SpmScopedProduct {
            package_identity: "activitylog".into(),
            name: "ActivityLog".into(),
            kind: SpmProductKind::Dynamic,
            target_keys: vec!["activitylog::ActivityLog".into()],
        },
    );
    graph.scoped_products.insert(
        ("corepkg".into(), "CoreRes".into()),
        SpmScopedProduct {
            package_identity: "corepkg".into(),
            name: "CoreRes".into(),
            kind: SpmProductKind::Automatic,
            target_keys: vec!["corepkg::CoreRes".into()],
        },
    );
    graph.products_by_name.insert(
        "ActivityLog".into(),
        vec!["activitylog::ActivityLog".into()],
    );
    graph
        .products_by_name
        .insert("CoreRes".into(), vec!["corepkg::CoreRes".into()]);
    let mk_target = |pkg: &str, name: &str| ResolvedSpmTarget {
        key: format!("{pkg}::{name}"),
        package_identity: pkg.into(),
        package_name: pkg.into(),
        package_root: td.path().join(pkg),
        name: name.into(),
        module_name: name.into(),
        target_type: SpmTargetType::Regular,
        target_dir: td.path().join(pkg).join("Sources").join(name),
        public_headers_dir: None,
        sources: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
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
    };
    graph.targets.insert(
        "activitylog::ActivityLog".into(),
        mk_target("activitylog", "ActivityLog"),
    );
    graph
        .targets
        .insert("corepkg::CoreRes".into(), mk_target("corepkg", "CoreRes"));

    let mut built_targets = BTreeMap::new();
    built_targets.insert(
        "activitylog::ActivityLog".into(),
        BuiltDirectSpmTarget {
            key: "activitylog::ActivityLog".into(),
            module_name: "ActivityLog".into(),
            archive_path: Some(fake_ar_dyn),
            resource_bundle: Some(dyn_bundle),
            resource_bundle_digest: "dyn-dig".into(),
            ..Default::default()
        },
    );
    built_targets.insert(
        "corepkg::CoreRes".into(),
        BuiltDirectSpmTarget {
            key: "corepkg::CoreRes".into(),
            module_name: "CoreRes".into(),
            archive_path: Some(fake_ar_auto),
            resource_bundle: Some(auto_bundle),
            resource_bundle_digest: "auto-dig".into(),
            ..Default::default()
        },
    );

    let mut app = bare_pbx_target("APP", "com.apple.product-type.application");
    app.swift_package_products.push(PbxSwiftPackageProductDep {
        product_name: "ActivityLog".into(),
        package_identity: Some("activitylog".into()),
        package_dir: None,
        remote_url: None,
    });
    let pbx_targets = vec![&app];
    let auto_key = DynamicSpmUnitKey::Product("corepkg".into(), "CoreRes".into());
    let auto_fw_name = crate::spm_graph::compute_package_product_framework_name("CoreRes");
    let mut promoted = BTreeMap::new();
    promoted.insert(
        auto_key.clone(),
        PromotedDynamicSpmUnit {
            key: auto_key.clone(),
            package_identity: "corepkg".into(),
            logical_name: "CoreRes".into(),
            framework_name: auto_fw_name.clone(),
            member_target_keys: vec!["corepkg::CoreRes".into()],
        },
    );

    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let empty_script_env = BTreeMap::new();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let spec = SpmGraphCompileSpec {
        pbx_targets: &pbx_targets,
        delegated_target_ids: &BTreeSet::new(),
        extra_spm_roots: &[],
        app_target_id: "APP",
        project_path: None,
        source_root: td.path(),
        work_root: &work_dir,
        min_os: "16.0",
        repo_min_dt: None,
        is_debug: true,
        tuning: &tuning,
        allow_untrusted_plugins: false,
        trusted_scripts: false,
        configuration: "Debug",
        generate_dsyms: false,
        script_env: &empty_script_env,
        host_plugin_flags: &[],
        phase2_origin: Some(Instant::now()),
    };

    let fws = link_active_dynamic_spm_products(
        &graph,
        &spec,
        &ctx,
        &BTreeMap::new(),
        &built_targets,
        &promoted,
    )
    .unwrap();
    let dyn_fw = &fws[&DynamicSpmUnitKey::Product("activitylog".into(), "ActivityLog".into())];
    let auto_fw = &fws[&auto_key];
    assert!(
        !dyn_fw
            .bundle_dir
            .join("ActivityLog_ActivityLog.bundle")
            .exists(),
        "explicit type: .dynamic framework must NOT embed SPM resource .bundle inside .framework/"
    );
    assert!(
        auto_fw.bundle_dir.join("CorePkg_CoreRes.bundle").is_dir(),
        "promoted automatic product framework MUST embed SPM resource .bundle inside .framework/"
    );

    // Promoted internal module framework (`DynamicSpmUnitKey::Module`) must NOT embed its
    // resource `.bundle` inside `<Module>.framework/` (matching Xcode 27.2 empirical probe)
    // AND must invalidate both `fw_digest` and staged `Modules/<M>.swiftmodule/*` when ONLY
    // `.swiftdoc`, `.abi.json`, or `.swiftsourceinfo` changes while binary + `.swiftmodule` stay
    // byte-identical (S1).
    let mod_ar = td.path().join("libSharedMod.a");
    fs::write(&mod_ar, b"!<arch>\n").unwrap();
    let mod_bundle = td.path().join("CorePkg_SharedMod.bundle");
    fs::create_dir_all(&mod_bundle).unwrap();
    fs::write(mod_bundle.join("sm.txt"), b"sm\n").unwrap();
    let smd = td.path().join("SharedMod.smod");
    fs::create_dir_all(&smd).unwrap();
    fs::write(smd.join("SharedMod.swiftmodule"), b"SMOD_V1").unwrap();
    fs::write(smd.join("SharedMod.swiftdoc"), b"DOC_V1").unwrap();
    fs::write(smd.join("SharedMod.abi.json"), b"{\"v\":1}").unwrap();
    fs::write(smd.join("SharedMod.swiftsourceinfo"), b"SRC_V1").unwrap();

    graph.targets.insert(
        "corepkg::SharedMod".into(),
        mk_target("corepkg", "SharedMod"),
    );
    built_targets.insert(
        "corepkg::SharedMod".into(),
        BuiltDirectSpmTarget {
            key: "corepkg::SharedMod".into(),
            module_name: "SharedMod".into(),
            archive_path: Some(mod_ar),
            swiftmodule_dir: Some(smd.clone()),
            resource_bundle: Some(mod_bundle),
            resource_bundle_digest: "mod-res-dig".into(),
            ..Default::default()
        },
    );
    let mod_key = DynamicSpmUnitKey::Module("corepkg::SharedMod".into());
    promoted.insert(
        mod_key.clone(),
        PromotedDynamicSpmUnit {
            key: mod_key.clone(),
            package_identity: "corepkg".into(),
            logical_name: "SharedMod".into(),
            framework_name: "SharedMod".into(),
            member_target_keys: vec!["corepkg::SharedMod".into()],
        },
    );

    let fws_v1 = link_active_dynamic_spm_products(
        &graph,
        &spec,
        &ctx,
        &BTreeMap::new(),
        &built_targets,
        &promoted,
    )
    .unwrap();
    let mod_fw_v1 = &fws_v1[&mod_key];
    assert!(
        !mod_fw_v1
            .bundle_dir
            .join("CorePkg_SharedMod.bundle")
            .exists(),
        "promoted internal module framework must NOT embed SPM resource .bundle inside <Module>.framework/"
    );
    let staged_doc = mod_fw_v1
        .bundle_dir
        .join("Modules/SharedMod.swiftmodule/arm64-apple-ios-simulator.swiftdoc");
    let staged_abi = mod_fw_v1
        .bundle_dir
        .join("Modules/SharedMod.swiftmodule/arm64-apple-ios-simulator.abi.json");
    let staged_srcinfo = mod_fw_v1
        .bundle_dir
        .join("Modules/SharedMod.swiftmodule/Project/arm64-apple-ios-simulator.swiftsourceinfo");
    assert_eq!(fs::read(&staged_doc).unwrap(), b"DOC_V1");
    assert_eq!(fs::read(&staged_abi).unwrap(), b"{\"v\":1}");
    assert_eq!(fs::read(&staged_srcinfo).unwrap(), b"SRC_V1");

    // Doc-only edit: binary, Info.plist, and .swiftmodule are unchanged, ONLY .swiftdoc mutates!
    fs::write(smd.join("SharedMod.swiftdoc"), b"DOC_V2_UPDATED").unwrap();
    let fws_v2 = link_active_dynamic_spm_products(
        &graph,
        &spec,
        &ctx,
        &BTreeMap::new(),
        &built_targets,
        &promoted,
    )
    .unwrap();
    let mod_fw_v2 = &fws_v2[&mod_key];
    assert_ne!(
        mod_fw_v2.digest, mod_fw_v1.digest,
        "swiftdoc-only edit must invalidate promoted module fw_digest"
    );
    assert_eq!(
        fs::read(&staged_doc).unwrap(),
        b"DOC_V2_UPDATED",
        "swiftdoc-only edit must refresh staged Modules/<M>.swiftmodule/*.swiftdoc instead of hitting stale already_current"
    );

    // ABI-only edit: ONLY .abi.json mutates!
    fs::write(smd.join("SharedMod.abi.json"), b"{\"v\":2,\"alias\":true}").unwrap();
    let fws_v3 = link_active_dynamic_spm_products(
        &graph,
        &spec,
        &ctx,
        &BTreeMap::new(),
        &built_targets,
        &promoted,
    )
    .unwrap();
    assert_ne!(
        fws_v3[&mod_key].digest, mod_fw_v2.digest,
        "abi.json-only edit must invalidate promoted module fw_digest"
    );
    assert_eq!(
        fs::read(&staged_abi).unwrap(),
        b"{\"v\":2,\"alias\":true}",
        "abi.json-only edit must refresh staged Modules/<M>.swiftmodule/*.abi.json"
    );
}

#[test]
fn dynamic_or_promoted_spm_framework_with_appintents_fails_closed() {
    use super::dynamic_fw::link_active_dynamic_spm_products;
    use crate::pbxproj_build::{PbxSourceFile, PbxSwiftPackageProductDep};
    use crate::spm_graph::{
        DynamicSpmUnitKey, FullSpmGraph, PromotedDynamicSpmUnit, ResolvedSpmTarget, SpmProductKind,
        SpmScopedProduct, SpmTargetType, StatHashCache,
    };
    use crate::unsupported::DirectUnsupportedError;

    let td = tempfile::tempdir().unwrap();
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let cache_dir = td.path().join("cache");
    let work_dir = td.path().join("work");
    let mod_cache = td.path().join("modcache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();

    let intent_swift = td
        .path()
        .join("IntentPkg/Sources/IntentHelper/MyIntent.swift");
    fs::create_dir_all(intent_swift.parent().unwrap()).unwrap();
    fs::write(
        &intent_swift,
        "import AppIntents\npublic struct DemoIntent: AppIntent {\n    public static var title: LocalizedStringResource = \"Demo\"\n    public func perform() async throws -> some IntentResult { .result() }\n}\n",
    )
    .unwrap();
    let ar_root = td.path().join("libIntentWrapper.a");
    let ar_helper = td.path().join("libIntentHelper.a");
    fs::write(&ar_root, b"!<arch>\n").unwrap();
    fs::write(&ar_helper, b"!<arch>\n").unwrap();

    let mut graph = FullSpmGraph::default();
    let mk_target = |name: &str, deps: Vec<String>, srcs: Vec<PbxSourceFile>| ResolvedSpmTarget {
        key: format!("intentpkg::{name}"),
        package_identity: "intentpkg".into(),
        package_name: "IntentPkg".into(),
        package_root: td.path().join("IntentPkg"),
        name: name.into(),
        module_name: name.into(),
        target_type: SpmTargetType::Regular,
        target_dir: td.path().join("IntentPkg/Sources").join(name),
        public_headers_dir: None,
        sources: srcs,
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: deps,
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
    };
    // Wrapper target has NO AppIntents itself, but transitively folds `IntentHelper` which imports AppIntents.
    graph.targets.insert(
        "intentpkg::IntentWrapper".into(),
        mk_target(
            "IntentWrapper",
            vec!["intentpkg::IntentHelper".into()],
            Vec::new(),
        ),
    );
    graph.targets.insert(
        "intentpkg::IntentHelper".into(),
        mk_target(
            "IntentHelper",
            Vec::new(),
            vec![PbxSourceFile {
                path: intent_swift,
                language: SourceLanguage::Swift,
                compiler_flags: Vec::new(),
            }],
        ),
    );
    graph.scoped_products.insert(
        ("intentpkg".into(), "IntentWrapper".into()),
        SpmScopedProduct {
            package_identity: "intentpkg".into(),
            name: "IntentWrapper".into(),
            kind: SpmProductKind::Automatic,
            target_keys: vec!["intentpkg::IntentWrapper".into()],
        },
    );

    let mut built_targets = BTreeMap::new();
    built_targets.insert(
        "intentpkg::IntentWrapper".into(),
        BuiltDirectSpmTarget {
            key: "intentpkg::IntentWrapper".into(),
            module_name: "IntentWrapper".into(),
            archive_path: Some(ar_root),
            ..Default::default()
        },
    );
    built_targets.insert(
        "intentpkg::IntentHelper".into(),
        BuiltDirectSpmTarget {
            key: "intentpkg::IntentHelper".into(),
            module_name: "IntentHelper".into(),
            archive_path: Some(ar_helper),
            ..Default::default()
        },
    );

    let mut app = bare_pbx_target("APP", "com.apple.product-type.application");
    app.swift_package_products.push(PbxSwiftPackageProductDep {
        product_name: "IntentWrapper".into(),
        package_identity: Some("intentpkg".into()),
        package_dir: None,
        remote_url: None,
    });
    let pbx_targets = vec![&app];
    let unit_key = DynamicSpmUnitKey::Product("intentpkg".into(), "IntentWrapper".into());
    let mut promoted = BTreeMap::new();
    promoted.insert(
        unit_key.clone(),
        PromotedDynamicSpmUnit {
            key: unit_key,
            package_identity: "intentpkg".into(),
            logical_name: "IntentWrapper".into(),
            framework_name: crate::spm_graph::compute_package_product_framework_name(
                "IntentWrapper",
            ),
            member_target_keys: vec!["intentpkg::IntentWrapper".into()],
        },
    );

    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let empty_script_env = BTreeMap::new();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let spec = SpmGraphCompileSpec {
        pbx_targets: &pbx_targets,
        delegated_target_ids: &BTreeSet::new(),
        extra_spm_roots: &[],
        app_target_id: "APP",
        project_path: None,
        source_root: td.path(),
        work_root: &work_dir,
        min_os: "16.0",
        repo_min_dt: None,
        is_debug: true,
        tuning: &tuning,
        allow_untrusted_plugins: false,
        trusted_scripts: false,
        configuration: "Debug",
        generate_dsyms: false,
        script_env: &empty_script_env,
        host_plugin_flags: &[],
        phase2_origin: Some(Instant::now()),
    };

    let err = link_active_dynamic_spm_products(
        &graph,
        &spec,
        &ctx,
        &BTreeMap::new(),
        &built_targets,
        &promoted,
    )
    .expect_err("promoted SwiftPM framework containing AppIntents must fail closed");
    assert!(
        err.downcast_ref::<DirectUnsupportedError>().is_some(),
        "expected DirectUnsupportedError for AppIntents in dynamic/promoted SPM framework, got: {err:#}"
    );
    let msg = format!("{err:#}");
    assert!(
        msg.contains("IntentWrapper")
            && msg.contains("intentpkg::IntentHelper")
            && msg.contains("AppIntents"),
        "unexpected fail-closed message: {msg}"
    );
}
