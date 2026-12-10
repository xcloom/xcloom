use super::keys::compute_actool_cache_key_with_symbols;
use super::resource_hot::{
    apply_target_resource_hot_routing, effective_subset_actool_source_root,
    materialize_routed_generated_asset_symbols, module_resource_shim_supported_for_target,
    postprocess_generated_asset_symbols_source, prepare_module_resource_routing_shim,
    render_module_resource_routing_shim, resource_hot_routing_gate, ResourceHotGateInputs,
    ResourceHotRoutingConfig, ResourceShimOutcome, ResourceShimSkippedReason,
    TargetResourceHotRoutingArgs, RESOURCE_ROUTER_KIND_COLOR, RESOURCE_ROUTER_KIND_IMAGE,
    RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL, RESOURCE_ROUTER_RESOLVE_LOCALIZED_BUNDLE_SYMBOL,
};
#[cfg(target_os = "macos")]
use super::resource_hot::{
    plan_and_build_direct_resource_patch, DirectResourceChangeFile, DirectResourceHotOutcome,
    DirectResourceHotRequest,
};
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;
use xcloom_core::config::ApplePlatform;
use xcloom_core::swift_syntax::SwiftUiResourceInitTarget;

/// Recorded verbatim from Xcode 27.2 (`27B52`), `actool` bundle-version `25408` (`27.2`),
/// invoked with `--platform iphonesimulator --minimum-deployment-target 17.0
/// --generate-swift-asset-symbol-extensions NO` (XCL-REL-045).
const RECORDED_ACTOOL_27_2_OUTPUT: &str = r#"import Foundation
#if canImport(UIKit)
import UIKit
#endif
#if canImport(SwiftUI)
import SwiftUI
#endif
#if canImport(DeveloperToolsSupport)
import DeveloperToolsSupport
#endif

#if SWIFT_PACKAGE
private let resourceBundle = Foundation.Bundle.module
#else
private class ResourceBundleClass {}
private let resourceBundle = Foundation.Bundle(for: ResourceBundleClass.self)
#endif

// MARK: - Color Symbols -

@available(iOS 17.0, macOS 14.0, tvOS 17.0, watchOS 10.0, *)
extension DeveloperToolsSupport.ColorResource {

    /// The "BrandBg" asset catalog color resource.
    static let brandBg = DeveloperToolsSupport.ColorResource(name: "BrandBg", bundle: resourceBundle)

    /// The "iPadOnly" asset catalog color resource.
    @available(watchOS, unavailable)
    static let iPadOnly = DeveloperToolsSupport.ColorResource(thinnableName: "iPadOnly", bundle: resourceBundle)

}

// MARK: - Image Symbols -

@available(iOS 17.0, macOS 14.0, tvOS 17.0, watchOS 10.0, *)
extension DeveloperToolsSupport.ImageResource {

    /// The "HeroIcon" asset catalog image resource.
    static let heroIcon = DeveloperToolsSupport.ImageResource(name: "HeroIcon", bundle: resourceBundle)

    /// The "default" asset catalog image resource.
    static let `default` = DeveloperToolsSupport.ImageResource(name: "default", bundle: resourceBundle)

    /// The "Nested" asset catalog resource namespace.
    enum Nested {

        /// The "Nested/SubIcon" asset catalog image resource.
        public static let subIcon = DeveloperToolsSupport.ImageResource(name: "Nested/SubIcon", bundle: resourceBundle)

    }

}
"#;

#[test]
fn postprocess_rewrites_static_let_to_static_var_preserving_callee_type_namespaces_and_bundle_id() {
    let out = postprocess_generated_asset_symbols_source(
        RECORDED_ACTOOL_27_2_OUTPUT,
        "dev.xcloom.hostapp",
        false,
    )
    .expect("postprocess GeneratedAssetSymbols.swift");

    assert!(!out.already_routed);
    assert_eq!(out.rewritten_bindings, 5);
    assert_eq!(out.resource_extension_count, 2);
    assert!(out.source.contains(RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL));
    assert!(out.source.contains("OSAllocatedUnfairLock"));
    assert!(out
        .source
        .contains(r#"nonisolated static let sourceBundleID: Swift.String = "dev.xcloom.hostapp""#));
    assert!(
        !out.source
            .contains("__XCLoomGeneratedAssetRouter\n    #if SWIFT_PACKAGE"),
        "non-SPM target must not emit Bundle.module in router enum"
    );
    assert!(out.source.contains(&format!(
        r#"static nonisolated var brandBg: DeveloperToolsSupport.ColorResource {{ DeveloperToolsSupport.ColorResource(name: "BrandBg", bundle: __XCLoomGeneratedAssetRouter.resolveBundle(name: "BrandBg", kind: {RESOURCE_ROUTER_KIND_COLOR})) }}"#
    )));
    assert!(out.source.contains(&format!(
        r#"static nonisolated var iPadOnly: DeveloperToolsSupport.ColorResource? {{ DeveloperToolsSupport.ColorResource(thinnableName: "iPadOnly", bundle: __XCLoomGeneratedAssetRouter.resolveBundle(name: "iPadOnly", kind: {RESOURCE_ROUTER_KIND_COLOR})) }}"#
    )));
    assert!(out.source.contains(&format!(
        r#"static nonisolated var heroIcon: DeveloperToolsSupport.ImageResource {{ DeveloperToolsSupport.ImageResource(name: "HeroIcon", bundle: __XCLoomGeneratedAssetRouter.resolveBundle(name: "HeroIcon", kind: {RESOURCE_ROUTER_KIND_IMAGE})) }}"#
    )));
    assert!(out
        .source
        .contains(r#"static nonisolated var `default`: DeveloperToolsSupport.ImageResource"#));
    assert!(out.source.contains(
        r#"public static nonisolated var subIcon: DeveloperToolsSupport.ImageResource { DeveloperToolsSupport.ImageResource(name: "Nested/SubIcon", bundle: __XCLoomGeneratedAssetRouter.resolveBundle(name: "Nested/SubIcon", kind: 1)) }"#
    ));
    assert!(!out.source.contains("static let brandBg"));
    assert!(!out.source.contains("static let heroIcon"));
    assert!(!out.source.contains("static let subIcon"));

    // Idempotency.
    let again =
        postprocess_generated_asset_symbols_source(&out.source, "dev.xcloom.hostapp", false)
            .expect("idempotent second pass");
    assert!(again.already_routed);
    assert_eq!(again.source, out.source);
}

#[test]
fn postprocess_preserves_unqualified_backdeploy_callee_type_and_fails_closed_on_zero_match_extensions(
) {
    let backdeploy = r#"import Foundation
private class ResourceBundleClass {}
private let resourceBundle = Foundation.Bundle(for: ResourceBundleClass.self)
struct ImageResource: Hashable { let name: String; let bundle: Bundle }
extension ImageResource {
    static let legacyHero = ImageResource(name: "LegacyHero", bundle: resourceBundle)
}
"#;
    let out = postprocess_generated_asset_symbols_source(backdeploy, "dev.xcloom.legacy", false)
        .expect("rewrite backdeploy unqualified ImageResource");
    assert_eq!(out.rewritten_bindings, 1);
    assert!(
        out.source
            .contains(r#"static nonisolated var legacyHero: ImageResource { ImageResource(name: "LegacyHero", bundle: __XCLoomGeneratedAssetRouter.resolveBundle(name: "LegacyHero", kind: 1)) }"#),
        "must preserve unqualified callee_type verbatim:\n{}",
        out.source
    );

    // XCL-REL-052: extension block with partial unrecognized static let OR static var fails closed.
    let partial_unrecognized = r#"import Foundation
extension DeveloperToolsSupport.ImageResource {
    static let okHero = DeveloperToolsSupport.ImageResource(name: "OkHero", bundle: resourceBundle)
    static let weird = DeveloperToolsSupport.ImageResource(futureArg: "X")
}
"#;
    assert!(
        postprocess_generated_asset_symbols_source(partial_unrecognized, "dev.xcloom.app", false)
            .is_err(),
        "partial unrecognized actool extension must fail closed rather than leaving symbols unrouted"
    );

    let mixed_static_var = r#"import Foundation
extension DeveloperToolsSupport.ImageResource {
    static let okHero = DeveloperToolsSupport.ImageResource(name: "OkHero", bundle: resourceBundle)
}
extension DeveloperToolsSupport.ColorResource {
    static var brandBg: DeveloperToolsSupport.ColorResource {
        DeveloperToolsSupport.ColorResource(name: "BrandBg", bundle: resourceBundle)
    }
}
"#;
    assert!(
        postprocess_generated_asset_symbols_source(mixed_static_var, "dev.xcloom.app", false)
            .is_err(),
        "extension with static var alongside valid ImageResource extension must fail closed"
    );

    let zero_match = r#"import Foundation
extension DeveloperToolsSupport.ImageResource {
    func instanceHelper() -> Int { 0 }
}
"#;
    let zero_err = postprocess_generated_asset_symbols_source(zero_match, "dev.xcloom.app", false)
        .expect_err("resource extension with 0 matched bindings must fail closed");
    assert!(
        zero_err
            .to_string()
            .contains("0 recognized static let bindings"),
        "expected zero-binding error branch, got: {zero_err}"
    );

    // Real Xcode actool output when Assets.xcassets contains only AppIcon + AccentColor:
    // 4 ImageResource/ColorResource extensions (2 empty + 2 private init?(thinnableName:bundle:))
    // with 0 static let bindings must succeed as a clean no-op rather than failing with XCL-REL-052.
    let empty_appicon_catalog = r#"import Foundation
import DeveloperToolsSupport
extension DeveloperToolsSupport.ColorResource {}
extension DeveloperToolsSupport.ImageResource {}
extension DeveloperToolsSupport.ColorResource {
    private init?(thinnableName: Swift.String, bundle: Foundation.Bundle) { return nil }
}
extension DeveloperToolsSupport.ImageResource {
    private init?(thinnableName: Swift.String, bundle: Foundation.Bundle) { return nil }
}
"#;
    let empty_ok =
        postprocess_generated_asset_symbols_source(empty_appicon_catalog, "dev.xcloom.app", false)
            .expect("empty AppIcon/AccentColor-only actool catalog must succeed as a no-op");
    assert_eq!(empty_ok.rewritten_bindings, 0);
    assert_eq!(empty_ok.resource_extension_count, 4);
    assert_eq!(empty_ok.source, empty_appicon_catalog);

    // Combining AppIcon boilerplate with an unexpected non-thinnable init?(name:bundle:) or
    // instance property must still fail closed with XCL-REL-052.
    let appicon_plus_unexpected = r#"import Foundation
import DeveloperToolsSupport
extension DeveloperToolsSupport.ColorResource {
    private init?(thinnableName: Swift.String, bundle: Foundation.Bundle) { return nil }
    init?(name: Swift.String, bundle: Foundation.Bundle) { return nil }
}
extension DeveloperToolsSupport.ImageResource {
    private init?(thinnableName: Swift.String, bundle: Foundation.Bundle) { return nil }
    var customName: Swift.String { "" }
}
"#;
    let unexpected_err = postprocess_generated_asset_symbols_source(
        appicon_plus_unexpected,
        "dev.xcloom.app",
        false,
    )
    .expect_err("boilerplate + unexpected init/var must fail closed with XCL-REL-052");
    assert!(
        unexpected_err.to_string().contains("XCL-REL-052"),
        "expected XCL-REL-052 error, got: {unexpected_err}"
    );
}

#[test]
fn actool_cas_key_is_untouched_and_subset_source_root_is_deterministic_across_tempdirs() {
    let td = TempDir::new().unwrap();
    let cat = td.path().join("Assets.xcassets");
    fs::create_dir_all(cat.join("BrandBg.colorset")).unwrap();
    fs::write(
        cat.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        cat.join("BrandBg.colorset/Contents.json"),
        r#"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"red":"1.0","green":"0.0","blue":"0.0","alpha":"1.0"}}}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let key_before = compute_actool_cache_key_with_symbols(
        std::slice::from_ref(&cat),
        td.path(),
        None,
        None,
        None,
        ApplePlatform::IosSimulator,
        "17.0",
        "27B52",
        &["iphone".to_string()],
        "en",
        true,
        false,
        None,
    )
    .unwrap();

    let raw_sym = td
        .path()
        .join("actool-cas-entry/GeneratedAssetSymbols.swift");
    fs::create_dir_all(raw_sym.parent().unwrap()).unwrap();
    fs::write(&raw_sym, RECORDED_ACTOOL_27_2_OUTPUT).unwrap();
    let cache_dir = td.path().join("cas");

    let routed_host =
        materialize_routed_generated_asset_symbols(&raw_sym, &cache_dir, "dev.xcloom.host", false)
            .unwrap();
    let routed_spm = materialize_routed_generated_asset_symbols(
        &raw_sym,
        &cache_dir,
        "mykit.MyKit.resources",
        true,
    )
    .unwrap();

    assert_ne!(routed_host, routed_spm);
    assert_eq!(
        fs::read_to_string(&raw_sym).unwrap(),
        RECORDED_ACTOOL_27_2_OUTPUT
    );

    let key_after = compute_actool_cache_key_with_symbols(
        std::slice::from_ref(&cat),
        td.path(),
        None,
        None,
        None,
        ApplePlatform::IosSimulator,
        "17.0",
        "27B52",
        &["iphone".to_string()],
        "en",
        true,
        false,
        None,
    )
    .unwrap();
    assert_eq!(key_before, key_after);

    // Two distinct TempDirs staging the identical subset catalog MUST compute the EXACT same
    // actool CAS key when `effective_subset_actool_source_root` is used (100% CAS hit rate).
    let stage_a = TempDir::new().unwrap();
    let stage_b = TempDir::new().unwrap();
    let sub_a = stage_a.path().join("b0-c0.xcassets");
    let sub_b = stage_b.path().join("b0-c0.xcassets");
    xcloom_pack::resource_patch::stage_minimal_xcassets_subset(
        &cat,
        &[cat.join("BrandBg.colorset")],
        &sub_a,
    )
    .unwrap();
    xcloom_pack::resource_patch::stage_minimal_xcassets_subset(
        &cat,
        &[cat.join("BrandBg.colorset")],
        &sub_b,
    )
    .unwrap();

    let key_a = compute_actool_cache_key_with_symbols(
        std::slice::from_ref(&sub_a),
        effective_subset_actool_source_root(std::slice::from_ref(&sub_a), td.path()),
        None,
        None,
        None,
        ApplePlatform::IosSimulator,
        "17.0",
        "27B52",
        &["iphone".to_string()],
        "en",
        false,
        false,
        None,
    )
    .unwrap();
    let key_b = compute_actool_cache_key_with_symbols(
        std::slice::from_ref(&sub_b),
        effective_subset_actool_source_root(std::slice::from_ref(&sub_b), td.path()),
        None,
        None,
        None,
        ApplePlatform::IosSimulator,
        "17.0",
        "27B52",
        &["iphone".to_string()],
        "en",
        false,
        false,
        None,
    )
    .unwrap();
    assert_eq!(
        key_a, key_b,
        "subset actool CAS key must be independent of random TempDir path"
    );
}

#[test]
fn module_shim_enforces_platform_min_os_inlinable_redecl_and_swiftui_autolink_guards() {
    // Platform & deployment-target gate checks.
    assert!(module_resource_shim_supported_for_target(
        ApplePlatform::IosSimulator,
        "17.0"
    ));
    assert!(module_resource_shim_supported_for_target(
        ApplePlatform::Ios,
        "18.2"
    ));
    assert!(module_resource_shim_supported_for_target(
        ApplePlatform::MacOs,
        "14.0"
    ));
    assert!(module_resource_shim_supported_for_target(
        ApplePlatform::TvOs,
        "17.0"
    ));
    assert!(module_resource_shim_supported_for_target(
        ApplePlatform::VisionOs,
        "1.0"
    ));
    assert!(!module_resource_shim_supported_for_target(
        ApplePlatform::IosSimulator,
        "15.0"
    ));
    assert!(!module_resource_shim_supported_for_target(
        ApplePlatform::Ios,
        "16.4"
    ));
    assert!(!module_resource_shim_supported_for_target(
        ApplePlatform::MacOs,
        "13.5"
    ));
    assert!(!module_resource_shim_supported_for_target(
        ApplePlatform::TvOs,
        "16.0"
    ));
    assert!(!module_resource_shim_supported_for_target(
        ApplePlatform::WatchOs,
        "11.0"
    ));
    assert!(!module_resource_shim_supported_for_target(
        ApplePlatform::IosSimulator,
        ""
    ));

    let td = TempDir::new().unwrap();
    let cache = td.path().join("cas");
    let clean_swift = td.path().join("ContentView.swift");
    fs::write(
        &clean_swift,
        "import SwiftUI\nstruct ContentView: View { var body: some View { Image(\"HeroIcon\") } }\n",
    )
    .unwrap();

    // 1. Default-off skips cleanly.
    let disabled_cfg = ResourceHotRoutingConfig::default();
    assert_eq!(
        prepare_module_resource_routing_shim(
            std::slice::from_ref(&clean_swift),
            &cache,
            &disabled_cfg
        )
        .unwrap(),
        ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::Disabled
        }
    );

    // 2. watchOS and iOS 15 skip cleanly with UnsupportedPlatformOrMinOs.
    for (plat, min_os) in [
        (ApplePlatform::WatchOs, "11.0"),
        (ApplePlatform::IosSimulator, "15.0"),
    ] {
        let cfg = ResourceHotRoutingConfig {
            enabled: true,
            platform: plat,
            min_os: min_os.to_string(),
            emit_shim_without_swiftui_import: false,
        };
        assert!(matches!(
            prepare_module_resource_routing_shim(std::slice::from_ref(&clean_swift), &cache, &cfg)
                .unwrap(),
            ResourceShimOutcome::Skipped {
                reason: ResourceShimSkippedReason::UnsupportedPlatformOrMinOs { .. }
            }
        ));
    }

    // 3. Pure Foundation target emits Foundation-only shim WITHOUT `import SwiftUI` when opted in,
    //    and skips with `NoSwiftUiImport` when opt-in is false.
    let foundation_only = td.path().join("Model.swift");
    fs::write(
        &foundation_only,
        "import Foundation\nstruct Model { let id: Int }\n",
    )
    .unwrap();
    let enabled_cfg = ResourceHotRoutingConfig {
        enabled: true,
        platform: ApplePlatform::IosSimulator,
        min_os: "17.0".to_string(),
        emit_shim_without_swiftui_import: false,
    };
    assert_eq!(
        prepare_module_resource_routing_shim(
            std::slice::from_ref(&foundation_only),
            &cache,
            &enabled_cfg
        )
        .unwrap(),
        ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::NoSwiftUiImport
        }
    );
    let mut foundation_opt_in = enabled_cfg.clone();
    foundation_opt_in.emit_shim_without_swiftui_import = true;
    match prepare_module_resource_routing_shim(&[foundation_only], &cache, &foundation_opt_in)
        .unwrap()
    {
        ResourceShimOutcome::Emitted {
            source,
            includes_swiftui_extensions,
            ..
        } => {
            assert!(!includes_swiftui_extensions);
            assert!(!source.contains("import SwiftUI"));
            assert!(!source.contains("Bundle.module"));
            assert!(source.contains(RESOURCE_ROUTER_RESOLVE_LOCALIZED_BUNDLE_SYMBOL));
        }
        other => panic!("expected Foundation-only Emitted shim, got {other:?}"),
    }

    // 4. Clean SwiftUI target emits shim with ZERO `Bundle.module` and exact `Bundle.main` default.
    match prepare_module_resource_routing_shim(
        std::slice::from_ref(&clean_swift),
        &cache,
        &enabled_cfg,
    )
    .unwrap()
    {
        ResourceShimOutcome::Emitted {
            swift_path,
            source,
            includes_swiftui_extensions,
        } => {
            assert!(swift_path.is_file());
            assert!(includes_swiftui_extensions);
            assert!(!source.contains("Bundle.module"));
            assert!(!source.contains("SWIFT_PACKAGE"));
            assert!(source.contains("extension SwiftUI.Image"));
            assert!(source.contains("extension SwiftUI.Color"));
            assert!(source.contains("Swift.String.LocalizationOptions()"));
            assert!(source.contains("patchBundleHasTranslation"));
        }
        other => panic!("expected SwiftUI Emitted shim, got {other:?}"),
    }

    // 5. `@inlinable` and public default-argument callers emit cleanly (supported via `@usableFromInline`).
    let fragile_file = td.path().join("FragileView.swift");
    fs::write(
        &fragile_file,
        "import SwiftUI\npublic struct S {\n    public init(icon: Image = Image(\"HeroIcon\")) { _ = icon }\n    @inlinable public func v() -> Image { Image(\"HeroIcon\") }\n}\n",
    )
    .unwrap();
    match prepare_module_resource_routing_shim(
        &[clean_swift.clone(), fragile_file],
        &cache,
        &enabled_cfg,
    )
    .unwrap()
    {
        ResourceShimOutcome::Emitted { source, .. } => {
            assert!(source.contains("@usableFromInline"));
        }
        other => panic!("expected Emitted with @usableFromInline shim, got {other:?}"),
    }

    // 6. Conflicting user `extension Image` skips with `UserRedeclarationConflict`.
    let conflicting = td.path().join("UserImageExt.swift");
    fs::write(
        &conflicting,
        "import SwiftUI\nextension Image { init(_ name: String, bundle: Bundle? = nil) { self.init(systemName: name) } }\n",
    )
    .unwrap();
    match prepare_module_resource_routing_shim(
        &[clean_swift.clone(), conflicting],
        &cache,
        &enabled_cfg,
    )
    .unwrap()
    {
        ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::UserRedeclarationConflict { file_conflicts },
        } => {
            assert_eq!(file_conflicts.len(), 1);
            assert_eq!(
                file_conflicts[0].conflicts[0].target,
                SwiftUiResourceInitTarget::Image
            );
        }
        other => panic!("expected UserRedeclarationConflict, got {other:?}"),
    }

    // 7. Syntax error fails closed with SwiftSourceParseError.
    let broken = td.path().join("Broken.swift");
    fs::write(
        &broken,
        "import SwiftUI\nextension Color { init(_ name: String) {",
    )
    .unwrap();
    assert!(matches!(
        prepare_module_resource_routing_shim(&[clean_swift, broken], &cache, &enabled_cfg).unwrap(),
        ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::SwiftSourceParseError { .. }
        }
    ));
}

#[test]
fn render_module_shim_toggles_swiftui_imports_cleanly() {
    let with_ui = render_module_resource_routing_shim(true);
    assert!(with_ui.contains("public import Foundation"));
    assert!(with_ui.contains("public import SwiftUI"));
    assert!(with_ui.contains("extension SwiftUI.Image"));
    assert!(with_ui.contains("@unsafe"));
    assert!(!with_ui.contains("Bundle.module"));

    let no_ui = render_module_resource_routing_shim(false);
    assert!(no_ui.contains("public import Foundation"));
    assert!(!no_ui.contains("SwiftUI"));
    assert!(!no_ui.contains("extension SwiftUI.Image"));
    assert!(no_ui.contains("extension Swift.String"));
}

#[test]
fn resource_hot_disabled_by_env_parses_truthy_and_falsy_values() {
    use super::resource_hot::resource_hot_disabled_by_env;
    for truthy in ["1", "true", "TRUE", " yes ", "On", "ON"] {
        assert!(
            resource_hot_disabled_by_env(Some(truthy)),
            "expected XCLOOM_NO_RESOURCE_HOT={truthy:?} to disable resource hot routing"
        );
    }
    for falsy in [
        None,
        Some(""),
        Some("0"),
        Some("false"),
        Some("no"),
        Some("off"),
        Some("2"),
    ] {
        assert!(
            !resource_hot_disabled_by_env(falsy),
            "expected XCLOOM_NO_RESOURCE_HOT={falsy:?} to keep resource hot routing enabled"
        );
    }
}

#[test]
fn swift_version_at_least_parses_banners_and_fails_closed_on_older_or_malformed() {
    use super::resource_hot::swift_version_at_least;

    for ok in [
        "6.2",
        "6.2.0",
        "6.4.2",
        "7.0",
        "Apple Swift version 6.2 (swiftlang-6.2.0.10.2 clang-1700.3.10.2)",
        "swift-driver version: 1.168.6 Apple Swift version 6.4.2 (swiftlang-6.4.2.1.9 clang-2100.4.1.1)",
        "Swift version 6.2-dev (LLVM 12345)",
    ] {
        assert!(
            swift_version_at_least(ok, 6, 2),
            "expected Swift version {ok:?} to satisfy >= 6.2"
        );
    }

    for bad in [
        "",
        "   ",
        "swiftc",
        "6",
        "6.",
        "6.0",
        "6.1",
        "6.1.9",
        "5.10.1",
        "6.x",
        "6.2foo",
        "6.2.foo",
        "Apple Swift version 6.1.2 (swiftlang-6.1.2.1.2)",
        "swift-driver version: 1.168.6",
        "foo 6.4.2",
    ] {
        assert!(
            !swift_version_at_least(bad, 6, 2),
            "expected Swift version {bad:?} to fail closed for >= 6.2"
        );
    }
}

#[test]
fn resource_hot_routing_gate_truth_table_and_other_swift_flags_isolation() {
    use super::spm_pkg_build::resolve_standalone_spm_tuning;
    use super::toolchain::SpmBuildTuning;

    let base_ok = ResourceHotGateInputs {
        is_debug: true,
        explicit_hot_ready: true,
        generate_dsyms: false,
        is_appex: false,
        is_test_bundle: false,
        is_external_pkg: false,
        disabled_by_env: false,
        swift_at_least_6_2: true,
        platform: ApplePlatform::IosSimulator,
    };
    assert!(resource_hot_routing_gate(&base_ok));
    assert!(resource_hot_routing_gate(&ResourceHotGateInputs {
        platform: ApplePlatform::Ios,
        ..base_ok
    }));
    assert!(resource_hot_routing_gate(&ResourceHotGateInputs {
        platform: ApplePlatform::MacOs,
        ..base_ok
    }));

    // Every single disallowed flag or unsupported platform must return false.
    let negatives = [
        (
            "release",
            ResourceHotGateInputs {
                is_debug: false,
                ..base_ok
            },
        ),
        (
            "non_hot",
            ResourceHotGateInputs {
                explicit_hot_ready: false,
                ..base_ok
            },
        ),
        (
            "dsym",
            ResourceHotGateInputs {
                generate_dsyms: true,
                ..base_ok
            },
        ),
        (
            "appex",
            ResourceHotGateInputs {
                is_appex: true,
                ..base_ok
            },
        ),
        (
            "test_bundle",
            ResourceHotGateInputs {
                is_test_bundle: true,
                ..base_ok
            },
        ),
        (
            "external_pkg",
            ResourceHotGateInputs {
                is_external_pkg: true,
                ..base_ok
            },
        ),
        (
            "disabled_by_env",
            ResourceHotGateInputs {
                disabled_by_env: true,
                ..base_ok
            },
        ),
        (
            "swift_below_6_2",
            ResourceHotGateInputs {
                swift_at_least_6_2: false,
                ..base_ok
            },
        ),
        (
            "watchos",
            ResourceHotGateInputs {
                platform: ApplePlatform::WatchOs,
                ..base_ok
            },
        ),
        (
            "tvos",
            ResourceHotGateInputs {
                platform: ApplePlatform::TvOs,
                ..base_ok
            },
        ),
        (
            "visionos",
            ResourceHotGateInputs {
                platform: ApplePlatform::VisionOs,
                ..base_ok
            },
        ),
    ];
    for (label, inp) in negatives {
        assert!(
            !resource_hot_routing_gate(&inp),
            "resource_hot_routing_gate must return false for {label}"
        );
    }

    // `OTHER_SWIFT_FLAGS = -enable-implicit-dynamic` must NEVER set `explicit_hot_ready`.
    let mut settings = BTreeMap::new();
    settings.insert(
        "OTHER_SWIFT_FLAGS".to_string(),
        "$(inherited) -Xfrontend -enable-implicit-dynamic".to_string(),
    );
    let from_flags = SpmBuildTuning::from_build_settings(&settings, true, "arm64");
    assert!(from_flags.hot_ready);
    assert!(
        !from_flags.explicit_hot_ready,
        "OTHER_SWIFT_FLAGS alone must never enable resource hot routing"
    );
    let standalone_off = resolve_standalone_spm_tuning(&settings, true, "arm64", false);
    assert!(standalone_off.hot_ready);
    assert!(!standalone_off.explicit_hot_ready);
    let standalone_on = resolve_standalone_spm_tuning(&BTreeMap::new(), true, "arm64", true);
    assert!(standalone_on.explicit_hot_ready);
}

#[test]
fn apply_target_resource_hot_routing_is_zero_contamination_when_disabled_and_routed_when_enabled() {
    let td = TempDir::new().unwrap();
    let cache = td.path().join("cas");
    let raw_sym = td.path().join("GeneratedAssetSymbols.swift");
    let raw_src = r#"import Foundation
import DeveloperToolsSupport

private class BundleToken {}
private let resourceBundle = Foundation.Bundle(for: BundleToken.self)

extension DeveloperToolsSupport.ImageResource {
    static let heroIcon = DeveloperToolsSupport.ImageResource(name: "HeroIcon", bundle: resourceBundle)
}
"#;
    fs::write(&raw_sym, raw_src).unwrap();
    let view_swift = td.path().join("ContentView.swift");
    fs::write(
        &view_swift,
        "import SwiftUI\nstruct ContentView: View { var body: some View { Image(\"HeroIcon\") } }\n",
    )
    .unwrap();

    // Release / non-hot / parity / watchOS / low-min-os builds: ZERO rewrite, ZERO shim.
    let mut non_hot_gen = vec![raw_sym.clone()];
    let off = apply_target_resource_hot_routing(
        &TargetResourceHotRoutingArgs {
            gate: ResourceHotGateInputs {
                is_debug: true,
                explicit_hot_ready: false,
                generate_dsyms: false,
                is_appex: false,
                is_test_bundle: false,
                is_external_pkg: false,
                disabled_by_env: false,
                swift_at_least_6_2: true,
                platform: ApplePlatform::IosSimulator,
            },
            min_os: "17.0",
            source_bundle_id: "dev.xcloom.demo",
            is_swift_package: false,
            cache_dir: &cache,
            target_swift_files: std::slice::from_ref(&view_swift),
        },
        &mut non_hot_gen,
    )
    .unwrap();
    assert_eq!(
        off,
        ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::Disabled
        }
    );
    assert_eq!(non_hot_gen, vec![raw_sym.clone()]);
    assert_eq!(fs::read_to_string(&raw_sym).unwrap(), raw_src);
    assert!(!cache.join("resource-hot-symbols").exists());
    assert!(!cache.join("resource-hot-shims").exists());

    // Escape hatch (`XCLOOM_NO_RESOURCE_HOT=1` -> `disabled_by_env: true`): ZERO rewrite, ZERO shim.
    let mut env_off_gen = vec![raw_sym.clone()];
    let env_off = apply_target_resource_hot_routing(
        &TargetResourceHotRoutingArgs {
            gate: ResourceHotGateInputs {
                is_debug: true,
                explicit_hot_ready: true,
                generate_dsyms: false,
                is_appex: false,
                is_test_bundle: false,
                is_external_pkg: false,
                disabled_by_env: true,
                swift_at_least_6_2: true,
                platform: ApplePlatform::IosSimulator,
            },
            min_os: "17.0",
            source_bundle_id: "dev.xcloom.demo",
            is_swift_package: false,
            cache_dir: &cache,
            target_swift_files: std::slice::from_ref(&view_swift),
        },
        &mut env_off_gen,
    )
    .unwrap();
    assert_eq!(
        env_off,
        ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::Disabled
        }
    );
    assert_eq!(env_off_gen, vec![raw_sym.clone()]);
    assert!(!cache.join("resource-hot-symbols").exists());
    assert!(!cache.join("resource-hot-shims").exists());

    // Unsupported min_os (< iOS 17) must also skip BEFORE rewriting GeneratedAssetSymbols.swift.
    let mut old_ios_gen = vec![raw_sym.clone()];
    let old_ios = apply_target_resource_hot_routing(
        &TargetResourceHotRoutingArgs {
            gate: ResourceHotGateInputs {
                is_debug: true,
                explicit_hot_ready: true,
                generate_dsyms: false,
                is_appex: false,
                is_test_bundle: false,
                is_external_pkg: false,
                disabled_by_env: false,
                swift_at_least_6_2: true,
                platform: ApplePlatform::IosSimulator,
            },
            min_os: "15.0",
            source_bundle_id: "dev.xcloom.demo",
            is_swift_package: false,
            cache_dir: &cache,
            target_swift_files: std::slice::from_ref(&view_swift),
        },
        &mut old_ios_gen,
    )
    .unwrap();
    assert!(matches!(
        old_ios,
        ResourceShimOutcome::Skipped {
            reason: ResourceShimSkippedReason::UnsupportedPlatformOrMinOs { .. }
        }
    ));
    assert_eq!(old_ios_gen, vec![raw_sym.clone()]);
    assert!(!cache.join("resource-hot-symbols").exists());

    // Hot-ready Debug build: rewrites GeneratedAssetSymbols.swift outside the original actool path
    // AND appends XCLoomResourceRoutingShim.swift.
    let mut hot_gen = vec![raw_sym.clone()];
    let on = apply_target_resource_hot_routing(
        &TargetResourceHotRoutingArgs {
            gate: ResourceHotGateInputs {
                is_debug: true,
                explicit_hot_ready: true,
                generate_dsyms: false,
                is_appex: false,
                is_test_bundle: false,
                is_external_pkg: false,
                disabled_by_env: false,
                swift_at_least_6_2: true,
                platform: ApplePlatform::IosSimulator,
            },
            min_os: "17.0",
            source_bundle_id: "dev.xcloom.demo",
            is_swift_package: false,
            cache_dir: &cache,
            target_swift_files: std::slice::from_ref(&view_swift),
        },
        &mut hot_gen,
    )
    .unwrap();
    assert!(matches!(on, ResourceShimOutcome::Emitted { .. }));
    assert_eq!(hot_gen.len(), 2);
    assert_ne!(hot_gen[0], raw_sym);
    assert_eq!(
        hot_gen[0].file_name().and_then(|n| n.to_str()),
        Some("GeneratedAssetSymbols.swift")
    );
    assert_eq!(
        hot_gen[1].file_name().and_then(|n| n.to_str()),
        Some("XCLoomResourceRoutingShim.swift")
    );
    // Original actool CAS output stays byte-for-byte untouched.
    assert_eq!(fs::read_to_string(&raw_sym).unwrap(), raw_src);
    let routed_src = fs::read_to_string(&hot_gen[0]).unwrap();
    assert!(routed_src.contains("static nonisolated var heroIcon"));
    assert!(routed_src.contains(RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL));
}

#[cfg(target_os = "macos")]
#[test]
fn plan_and_build_direct_resource_patch_blocks_disallowed_and_builds_valid_wire_bundle() {
    use crate::direct_macos::{
        probe_macos_direct_toolchain, DirectHotIndex, DirectHotResourceTargetMeta,
        DirectHotTargetEntry, HotTargetKind,
    };
    use xcloom_pack::resource_patch::{
        decode_and_verify_resource_patch_bundle, looks_like_resource_patch_bundle,
        NonHotReloadableReason, GOLDEN_BASELINE_CODE_UUID,
    };

    let tc = probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("macOS iOS Simulator toolchain must be available");

    let td = TempDir::new().unwrap();
    let src_root = td.path().join("src");
    let app_bundle = td.path().join("Demo.app");
    fs::create_dir_all(app_bundle.join("en.lproj")).unwrap();
    fs::create_dir_all(src_root.join("Assets.xcassets/AccentColor.colorset")).unwrap();
    let accent_json = src_root.join("Assets.xcassets/AccentColor.colorset/Contents.json");
    fs::write(&accent_json, "{}").unwrap();
    fs::create_dir_all(src_root.join("fr.lproj")).unwrap();
    let fr_strings = src_root.join("fr.lproj/Localizable.strings");
    fs::write(&fr_strings, "\"hello\" = \"Bonjour\";\n").unwrap();
    fs::create_dir_all(src_root.join("en.lproj")).unwrap();
    let en_strings = src_root.join("en.lproj/Localizable.strings");
    fs::write(&en_strings, "\"hello\" = \"Hello Gen 1\";\n").unwrap();

    let index = DirectHotIndex {
        version: 4,
        source_root: src_root.clone(),
        default_platform: "iphonesimulator".to_string(),
        targets: vec![DirectHotTargetEntry {
            target_name: "Demo".to_string(),
            module_name: "Demo".to_string(),
            platform: "iphonesimulator".to_string(),
            min_os: "17.0".to_string(),
            target_kind: Some(HotTargetKind::Application),
            hot_ready: true,
            app_bundle_path: app_bundle.clone(),
            resource_meta: Some(DirectHotResourceTargetMeta {
                source_bundle_id: "dev.xcloom.demo".to_string(),
                asset_catalogs: vec![src_root.join("Assets.xcassets")],
                baseline_locales: vec!["en".to_string()],
                development_region: "en".to_string(),
                ..DirectHotResourceTargetMeta::default()
            }),
            ..DirectHotTargetEntry::default()
        }],
        ..DirectHotIndex::default()
    };

    // 1. AccentColor must block with AccentColor reason.
    let res_accent = plan_and_build_direct_resource_patch(&DirectResourceHotRequest {
        hot_index: &index,
        toolchain: &tc,
        cache_dir: &td.path().join("cas"),
        generation: 1,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID,
        changes: &[DirectResourceChangeFile {
            path: accent_json,
            is_deletion: false,
            previous_xcstrings_json: None,
        }],
        out_dir: &td.path().join("out1"),
    })
    .unwrap();
    match res_accent {
        DirectResourceHotOutcome::RequiresFullRebuild { blocking } => {
            assert_eq!(blocking.len(), 1);
            assert_eq!(blocking[0].reason, NonHotReloadableReason::AccentColor);
        }
        other => panic!("expected RequiresFullRebuild(AccentColor), got {other:?}"),
    }

    // 2. New locale `fr.lproj` absent from baseline `.app` (`["en"]`) must block with NewLocaleNotInBaseline.
    let res_locale = plan_and_build_direct_resource_patch(&DirectResourceHotRequest {
        hot_index: &index,
        toolchain: &tc,
        cache_dir: &td.path().join("cas"),
        generation: 1,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID,
        changes: &[DirectResourceChangeFile {
            path: fr_strings,
            is_deletion: false,
            previous_xcstrings_json: None,
        }],
        out_dir: &td.path().join("out2"),
    })
    .unwrap();
    match res_locale {
        DirectResourceHotOutcome::RequiresFullRebuild { blocking } => {
            assert_eq!(blocking.len(), 1);
            assert_eq!(
                blocking[0].reason,
                NonHotReloadableReason::NewLocaleNotInBaseline
            );
        }
        other => panic!("expected RequiresFullRebuild(NewLocaleNotInBaseline), got {other:?}"),
    }

    // 3. Hot-reloadable `en.lproj/Localizable.strings` builds & encodes a verified XCLRP1 bundle.
    let res_ok = plan_and_build_direct_resource_patch(&DirectResourceHotRequest {
        hot_index: &index,
        toolchain: &tc,
        cache_dir: &td.path().join("cas"),
        generation: 1,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID,
        changes: &[DirectResourceChangeFile {
            path: en_strings,
            is_deletion: false,
            previous_xcstrings_json: None,
        }],
        out_dir: &td.path().join("out3"),
    })
    .unwrap();
    match res_ok {
        DirectResourceHotOutcome::PatchReady {
            output,
            wire_bundle_bytes,
            updated_count,
            deleted_count,
        } => {
            assert_eq!(updated_count, 1);
            assert_eq!(deleted_count, 0);
            assert!(looks_like_resource_patch_bundle(&wire_bundle_bytes));
            let decoded = decode_and_verify_resource_patch_bundle(
                &wire_bundle_bytes,
                &td.path().join("unpacked3"),
            )
            .expect("decode verified bundle");
            assert_eq!(decoded, output.manifest);
        }
        other => panic!("expected PatchReady, got {other:?}"),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn plan_and_build_direct_resource_patch_set_level_deletion_and_dedup() {
    use crate::direct_macos::{
        probe_macos_direct_toolchain, DirectHotIndex, DirectHotResourceTargetMeta,
        DirectHotTargetEntry, HotTargetKind,
    };
    use xcloom_pack::resource_patch::{ResourceEntryKind, GOLDEN_BASELINE_CODE_UUID};

    let tc = probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("macOS iOS Simulator toolchain must be available");
    let td = TempDir::new().unwrap();
    let src_root = td.path().join("src");
    let set_dir = src_root.join("Assets.xcassets/Brand.colorset");
    fs::create_dir_all(&set_dir).unwrap();
    fs::write(
        src_root.join("Assets.xcassets/Contents.json"),
        r#"{"info":{"version":1,"author":"xcode"}}"#,
    )
    .unwrap();
    let contents_json = set_dir.join("Contents.json");
    fs::write(
        &contents_json,
        r#"{"colors":[{"color":{"color-space":"srgb","components":{"alpha":"1.000","blue":"0.000","green":"1.000","red":"0.000"}},"idiom":"universal"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    let deleted_aux = set_dir.join("stale_note.txt");

    let index = DirectHotIndex {
        version: 4,
        source_root: src_root.clone(),
        default_platform: "iphonesimulator".to_string(),
        targets: vec![DirectHotTargetEntry {
            target_name: "Demo".to_string(),
            module_name: "Demo".to_string(),
            platform: "iphonesimulator".to_string(),
            min_os: "17.0".to_string(),
            target_kind: Some(HotTargetKind::Application),
            hot_ready: true,
            resource_meta: Some(DirectHotResourceTargetMeta {
                source_bundle_id: "dev.xcloom.demo".to_string(),
                asset_catalogs: vec![src_root.join("Assets.xcassets")],
                baseline_locales: vec!["en".to_string()],
                development_region: "en".to_string(),
                ..DirectHotResourceTargetMeta::default()
            }),
            ..DirectHotTargetEntry::default()
        }],
        ..DirectHotIndex::default()
    };

    // 1. Deleting one file inside an existing `.colorset` directory must recompile the set as an
    //    update, NOT emit a tombstone.
    let res_update = plan_and_build_direct_resource_patch(&DirectResourceHotRequest {
        hot_index: &index,
        toolchain: &tc,
        cache_dir: &td.path().join("cas"),
        generation: 1,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID,
        changes: &[DirectResourceChangeFile {
            path: deleted_aux.clone(),
            is_deletion: true,
            previous_xcstrings_json: None,
        }],
        out_dir: &td.path().join("out_upd"),
    })
    .unwrap();
    match res_update {
        DirectResourceHotOutcome::PatchReady {
            updated_count,
            deleted_count,
            ..
        } => {
            assert_eq!(updated_count, 1, "existing set must recompile as update");
            assert_eq!(deleted_count, 0, "existing set must not emit tombstone");
        }
        other => panic!("expected PatchReady update, got {other:?}"),
    }

    // 2. Removing the entire `.colorset` directory with multiple deleted file entries must emit
    //    ONE deduplicated ColorAsset tombstone without triggering DuplicateKey.
    fs::remove_dir_all(&set_dir).unwrap();
    let res_del = plan_and_build_direct_resource_patch(&DirectResourceHotRequest {
        hot_index: &index,
        toolchain: &tc,
        cache_dir: &td.path().join("cas"),
        generation: 2,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID,
        changes: &[
            DirectResourceChangeFile {
                path: contents_json,
                is_deletion: true,
                previous_xcstrings_json: None,
            },
            DirectResourceChangeFile {
                path: deleted_aux,
                is_deletion: true,
                previous_xcstrings_json: None,
            },
        ],
        out_dir: &td.path().join("out_del"),
    })
    .unwrap();
    match res_del {
        DirectResourceHotOutcome::PatchReady {
            output,
            updated_count,
            deleted_count,
            ..
        } => {
            assert_eq!(updated_count, 0);
            assert_eq!(deleted_count, 1);
            assert_eq!(output.manifest.deleted[0].compiled_name, "Brand");
            assert_eq!(
                output.manifest.deleted[0].kind,
                ResourceEntryKind::ColorAsset
            );
        }
        other => panic!("expected PatchReady tombstone, got {other:?}"),
    }
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn build_macos_direct_zero_resource_shim_pollution_under_other_swift_flags_and_dsym() {
    use super::app_build::build_macos_direct;
    use super::keys::MacosDirectBuildOptions;

    let td = TempDir::new().unwrap();
    let pkg = td.path().join("ResGatePkg");
    fs::create_dir_all(pkg.join("Sources/ResApp/Assets.xcassets/Brand.colorset")).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ResGatePkg",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(
            name: "ResApp",
            resources: [.process("Assets.xcassets")]
        )
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/ResApp/Assets.xcassets/Contents.json"),
        r#"{"info":{"version":1,"author":"xcode"}}"#,
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/ResApp/Assets.xcassets/Brand.colorset/Contents.json"),
        r#"{"colors":[{"color":{"color-space":"srgb","components":{"alpha":"1.000","blue":"0.000","green":"0.000","red":"1.000"}},"idiom":"universal"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/ResApp/main.swift"),
        "import Foundation\nimport SwiftUI\nlet _ = Color(\"Brand\", bundle: .module)\nprint(\"ok\")\n",
    )
    .unwrap();

    // Case A: Non-hot build with `OTHER_SWIFT_FLAGS = -enable-implicit-dynamic` -> ZERO shim/symbol rewrite.
    let cache_a = td.path().join("cas_a");
    let work_a = td.path().join("work_a");
    crate::test_fixtures::share_sdk_module_cache(&work_a);
    let mut opts_a = MacosDirectBuildOptions::new(&pkg, &work_a, &cache_a);
    opts_a.platform = ApplePlatform::MacOs;
    opts_a.scheme_or_target = Some("ResApp".to_string());
    opts_a.hot_ready = false;
    opts_a.extra_build_settings.insert(
        "OTHER_SWIFT_FLAGS".to_string(),
        "$(inherited) -Xfrontend -enable-implicit-dynamic".to_string(),
    );
    build_macos_direct(&opts_a).expect("Case A non-hot build with OTHER_SWIFT_FLAGS must pass");
    assert!(
        !cache_a.join("resource-hot-shims").exists(),
        "OTHER_SWIFT_FLAGS alone must never emit XCLoomResourceRoutingShim.swift"
    );
    assert!(
        !cache_a.join("resource-hot-symbols").exists(),
        "OTHER_SWIFT_FLAGS alone must never rewrite GeneratedAssetSymbols.swift"
    );

    // Case B: `hot_ready = true` + `generate_dsyms = true` -> ZERO shim/symbol rewrite.
    let cache_b = td.path().join("cas_b");
    let work_b = td.path().join("work_b");
    crate::test_fixtures::share_sdk_module_cache(&work_b);
    let mut opts_b = MacosDirectBuildOptions::new(&pkg, &work_b, &cache_b);
    opts_b.platform = ApplePlatform::MacOs;
    opts_b.scheme_or_target = Some("ResApp".to_string());
    opts_b.hot_ready = true;
    opts_b.generate_dsyms = true;
    build_macos_direct(&opts_b).expect("Case B dSYM build must pass");
    assert!(
        !cache_b.join("resource-hot-shims").exists(),
        "generate_dsyms=true must never emit resource routing shim"
    );
    assert!(
        !cache_b.join("resource-hot-symbols").exists(),
        "generate_dsyms=true must never rewrite GeneratedAssetSymbols.swift"
    );

    // Case C: Explicit `hot_ready = true` Debug (no dSYM) -> emits BOTH shim and routed symbols.
    let cache_c = td.path().join("cas_c");
    let work_c = td.path().join("work_c");
    crate::test_fixtures::share_sdk_module_cache(&work_c);
    let mut opts_c = MacosDirectBuildOptions::new(&pkg, &work_c, &cache_c);
    opts_c.platform = ApplePlatform::MacOs;
    opts_c.scheme_or_target = Some("ResApp".to_string());
    opts_c.hot_ready = true;
    opts_c.generate_dsyms = false;
    build_macos_direct(&opts_c).expect("Case C explicit hot_ready Debug build must pass");
    assert!(
        cache_c.join("resource-hot-shims").is_dir(),
        "explicit hot_ready Debug build must emit XCLoomResourceRoutingShim.swift"
    );
    assert!(
        cache_c.join("resource-hot-symbols").is_dir(),
        "explicit hot_ready Debug build must rewrite GeneratedAssetSymbols.swift"
    );
}
