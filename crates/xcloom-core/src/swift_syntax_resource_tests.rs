use super::{
    detect_swiftui_resource_init_conflicts, extract_generated_asset_symbol_bindings,
    scan_generated_asset_symbols, GeneratedAssetSymbolKind, SwiftUiResourceInitTarget,
};

#[test]
fn detects_conflicting_swiftui_image_and_color_inits() {
    let src = r#"
import SwiftUI

extension Image {
    init(_ name: String, bundle: Bundle? = nil) {
        self.init(systemName: name)
    }
}

extension SwiftUI.Color {
    public init(_ name: Swift.String, bundle: Foundation.Bundle?) {
        self.init(.red)
    }
}

extension Image {
    fileprivate init(_ name: String) {
        self.init(systemName: name)
    }
}

extension Color {
    init(_ name: String, extra: Int = 0) {
        self.init(.blue)
    }
}

extension String {
    init(localized key: String.LocalizationValue, table: String? = nil, bundle: Bundle? = nil) {
        self = ""
    }
}
"#;
    let conflicts = detect_swiftui_resource_init_conflicts(src).expect("valid Swift CST");
    assert_eq!(conflicts.len(), 5, "conflicts: {conflicts:?}");
    assert_eq!(conflicts[0].target, SwiftUiResourceInitTarget::Image);
    assert_eq!(conflicts[0].line, 5);
    assert_eq!(conflicts[1].target, SwiftUiResourceInitTarget::Color);
    assert_eq!(conflicts[1].line, 11);
    assert_eq!(conflicts[2].target, SwiftUiResourceInitTarget::Image);
    assert_eq!(conflicts[2].line, 17);
    assert_eq!(conflicts[3].target, SwiftUiResourceInitTarget::Color);
    assert_eq!(conflicts[3].line, 23);
    assert_eq!(
        conflicts[4].target,
        SwiftUiResourceInitTarget::StringLocalized
    );
    assert_eq!(conflicts[4].line, 29);
}

#[test]
fn ignores_non_conflicting_extensions_comments_and_strings() {
    let src = r#"
import SwiftUI

// extension Image { init(_ name: String, bundle: Bundle? = nil) {} }
/*
extension Color {
    init(_ name: String, bundle: Bundle? = nil) {}
}
*/

let note = """
extension Image {
    init(_ name: String, bundle: Bundle? = nil) {}
}
"""

extension Image {
    init(customKey: String) {
        self.init(systemName: customKey)
    }
    init(_ name: String, bundle: Bundle?, requiredTag: Int) {
        self.init(systemName: name)
    }
    init(_ asset: CustomAsset) {
        self.init(systemName: "star")
    }
}

extension Color {
    init(hex: UInt32) {
        self.init(.red)
    }
}

extension MyOtherType {
    init(_ name: String, bundle: Bundle? = nil) {}
}
"#;
    let conflicts = detect_swiftui_resource_init_conflicts(src).expect("valid Swift CST");
    assert!(
        conflicts.is_empty(),
        "non-conflicting extensions/comments/strings must not trigger conflict: {conflicts:?}"
    );
}

#[test]
fn fails_closed_on_syntax_errors() {
    let broken = "extension Image { init(_ name: String, bundle: Bundle? = nil) {";
    assert!(
        detect_swiftui_resource_init_conflicts(broken).is_err(),
        "syntax error inside target extension must fail closed"
    );
    assert!(
        extract_generated_asset_symbol_bindings(broken).is_err(),
        "syntax error in GeneratedAssetSymbols must fail closed"
    );

    // Non-vacuous unrelated Swift 6.x syntax CST error outside Image/Color/String extensions
    // must NOT falsely block shim emission. Assert `root_node().has_error()` explicitly first so
    // the test cannot pass vacuously if tree-sitter-swift later learns the syntax.
    let unrelated_swift6_cst_quirk = r#"
import Foundation
extension String {
    var trimmed: String { trimmingCharacters(in: .whitespaces) }
}
struct FutureSyntaxBox {
    #if compiler(>=99)
    @_lifetime(borrow a)
    func z(_ a: Int) -> [3 of Int] { [1, 2, 3] }
    #endif
}
"#;
    assert!(
        crate::swift_syntax::parse_swift_cst(unrelated_swift6_cst_quirk)
            .expect("tree-sitter parse")
            .root_node()
            .has_error(),
        "fixture must genuinely trigger root_node().has_error() in tree-sitter-swift"
    );
    let conflicts = detect_swiftui_resource_init_conflicts(unrelated_swift6_cst_quirk)
        .expect("unrelated non-target CST quirk must not fail closed");
    assert!(conflicts.is_empty());

    // Fail-closed regression: an error inside a preceding non-target extension that swallows a
    // trailing `extension Color { init(...) }` MUST NOT be skipped by `continue`.
    let swallowed_target_ext = r#"
import SwiftUI
extension Int {
    #if compiler(>=99)
    func z() -> [3 of Int] borrow wat ~~> {
    #endif
}
extension Color {
    init(_ name: String, bundle: Bundle? = nil) {
        self.init(.red)
    }
}
"#;
    assert!(
        crate::swift_syntax::parse_swift_cst(swallowed_target_ext)
            .expect("tree-sitter parse")
            .root_node()
            .has_error(),
        "swallowed target-extension fixture must trigger root_node().has_error()"
    );
    let swallowed_res = detect_swiftui_resource_init_conflicts(swallowed_target_ext);
    assert!(
        swallowed_res.is_err() || !swallowed_res.as_ref().unwrap().is_empty(),
        "error inside non-target extension swallowing extension Color must fail closed or detect conflict, got: {swallowed_res:?}"
    );

    // Fail-closed regression: CST error inside a target extension (even without an `init` token
    // or with split ERROR nodes) must fail closed.
    let split_error_target_ext = r#"
import SwiftUI
extension Image {
    func broken() -> [3 of Int] borrow wat ~~>
    init(_ name: String, bundle: Bundle? = nil) {
        self.init(systemName: name)
    }
}
"#;
    assert!(
        crate::swift_syntax::parse_swift_cst(split_error_target_ext)
            .expect("tree-sitter parse")
            .root_node()
            .has_error(),
        "split-error target-extension fixture must trigger root_node().has_error()"
    );
    assert!(
        detect_swiftui_resource_init_conflicts(split_error_target_ext).is_err(),
        "CST error inside target extension Image must fail closed"
    );
}

#[test]
fn extracts_generated_asset_symbols_including_namespaces_backticks_and_thinnable() {
    let src = r#"
import Foundation
#if canImport(DeveloperToolsSupport)
import DeveloperToolsSupport
#endif

#if SWIFT_PACKAGE
private let resourceBundle = Foundation.Bundle.module
#else
private class ResourceBundleClass {}
private let resourceBundle = Foundation.Bundle(for: ResourceBundleClass.self)
#endif

@available(iOS 17.0, macOS 14.0, tvOS 17.0, watchOS 10.0, *)
extension DeveloperToolsSupport.ColorResource {

    /// The "BrandBg" asset catalog color resource.
    static let brandBg = DeveloperToolsSupport.ColorResource(name: "BrandBg", bundle: resourceBundle)

    /// The "iPadOnly" asset catalog color resource.
    @available(watchOS, unavailable)
    static let iPadOnly = DeveloperToolsSupport.ColorResource(thinnableName: "iPadOnly", bundle: resourceBundle)

}

@available(iOS 17.0, macOS 14.0, tvOS 17.0, watchOS 10.0, *)
extension DeveloperToolsSupport.ImageResource {

    /// The "default" asset catalog image resource.
    static let `default` = DeveloperToolsSupport.ImageResource(name: "default", bundle: resourceBundle)

    /// The "Nested" asset catalog resource namespace.
    enum Nested {

        /// The "Nested/SubIcon" asset catalog image resource.
        public static let subIcon = DeveloperToolsSupport.ImageResource(name: "Nested/SubIcon", bundle: resourceBundle)

    }

}
"#;
    let bindings = extract_generated_asset_symbol_bindings(src).expect("parse actool output");
    assert_eq!(bindings.len(), 4, "bindings: {bindings:?}");

    assert_eq!(bindings[0].kind, GeneratedAssetSymbolKind::ColorResource);
    assert_eq!(bindings[0].swift_identifier, "brandBg");
    assert_eq!(bindings[0].compiled_name, "BrandBg");
    assert!(!bindings[0].is_thinnable);

    assert_eq!(bindings[1].kind, GeneratedAssetSymbolKind::ColorResource);
    assert_eq!(bindings[1].swift_identifier, "iPadOnly");
    assert_eq!(bindings[1].compiled_name, "iPadOnly");
    assert!(bindings[1].is_thinnable);

    assert_eq!(bindings[2].kind, GeneratedAssetSymbolKind::ImageResource);
    assert_eq!(bindings[2].swift_identifier, "`default`");
    assert_eq!(bindings[2].compiled_name, "default");
    assert!(!bindings[2].is_thinnable);

    assert_eq!(bindings[3].kind, GeneratedAssetSymbolKind::ImageResource);
    assert_eq!(
        bindings[3].callee_type,
        "DeveloperToolsSupport.ImageResource"
    );
    assert_eq!(bindings[3].swift_identifier, "subIcon");
    assert_eq!(bindings[3].compiled_name, "Nested/SubIcon");
    assert!(!bindings[3].is_thinnable);
}

#[test]
fn preserves_unqualified_backdeploy_callee_type_and_counts_resource_extensions() {
    let backdeploy = r#"
import Foundation
private class ResourceBundleClass {}
private let resourceBundle = Foundation.Bundle(for: ResourceBundleClass.self)
struct ImageResource: Hashable { let name: String; let bundle: Bundle }
extension ImageResource {
    static let legacyHero = ImageResource(name: "LegacyHero", bundle: resourceBundle)
}
"#;
    let scan = scan_generated_asset_symbols(backdeploy).expect("scan backdeploy symbols");
    assert_eq!(scan.resource_extension_count, 1);
    assert_eq!(scan.bindings.len(), 1);
    assert_eq!(scan.bindings[0].callee_type, "ImageResource");
    assert_eq!(scan.bindings[0].compiled_name, "LegacyHero");

    // Unrecognized static let, static var, OR static func in any resource extension reports unrecognized_static_members.
    let mixed = r#"
import Foundation
extension DeveloperToolsSupport.ImageResource {
    static let okHero = DeveloperToolsSupport.ImageResource(name: "OkHero", bundle: resourceBundle)
    static let weird = DeveloperToolsSupport.ImageResource(unknownArg: "X")
    static func makeDynamic() -> DeveloperToolsSupport.ImageResource {
        DeveloperToolsSupport.ImageResource(name: "Dyn", bundle: resourceBundle)
    }
}
extension DeveloperToolsSupport.ColorResource {
    static var brandBg: DeveloperToolsSupport.ColorResource {
        DeveloperToolsSupport.ColorResource(name: "BrandBg", bundle: resourceBundle)
    }
}
"#;
    let partial_scan = scan_generated_asset_symbols(mixed).expect("scan mixed");
    assert_eq!(partial_scan.resource_extension_count, 2);
    assert_eq!(partial_scan.bindings.len(), 1);
    assert_eq!(partial_scan.unrecognized_static_members.len(), 3);
    assert!(partial_scan.unrecognized_static_members[0].contains("weird"));
    assert!(partial_scan.unrecognized_static_members[1].contains("static func makeDynamic"));
    assert!(partial_scan.unrecognized_static_members[2].contains("static var brandBg"));

    // Empty ColorResource extension alongside valid ImageResource (real actool image-only output)
    // and back-deploy `private init?(thinnableName:bundle:)` must NOT produce unrecognized members.
    let img_only_with_init = r#"
import Foundation
extension DeveloperToolsSupport.ColorResource {
}
extension DeveloperToolsSupport.ImageResource {
    static let hero = DeveloperToolsSupport.ImageResource(name: "Hero", bundle: resourceBundle)
    private init?(thinnableName: Swift.String, bundle: Foundation.Bundle) { return nil }
}
"#;
    let clean_scan = scan_generated_asset_symbols(img_only_with_init).expect("scan img-only");
    assert_eq!(clean_scan.resource_extension_count, 2);
    assert_eq!(clean_scan.bindings.len(), 1);
    assert!(clean_scan.unrecognized_static_members.is_empty());
    assert_eq!(clean_scan.non_thinnable_extension_members, 0);

    // Combining AppIcon boilerplate with a non-thinnable `init?(name:bundle:)` or instance `var`
    // must increment `non_thinnable_extension_members` so post-processing fails closed (XCL-REL-052).
    let boilerplate_plus_unexpected = r#"
import Foundation
extension DeveloperToolsSupport.ColorResource {
    private init?(thinnableName: Swift.String, bundle: Foundation.Bundle) { return nil }
    init?(name: Swift.String, bundle: Foundation.Bundle) { return nil }
}
extension DeveloperToolsSupport.ImageResource {
    private init?(thinnableName: Swift.String, bundle: Foundation.Bundle) { return nil }
    var customName: Swift.String { "" }
}
"#;
    let bad_scan =
        scan_generated_asset_symbols(boilerplate_plus_unexpected).expect("scan bad boilerplate");
    assert_eq!(bad_scan.resource_extension_count, 2);
    assert_eq!(bad_scan.bindings.len(), 0);
    assert_eq!(bad_scan.non_thinnable_extension_members, 2);
}
