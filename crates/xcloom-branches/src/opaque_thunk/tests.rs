use super::*;
use proptest::prelude::*;
use std::fs;

fn changed_types_of(gear: &SwitchGear) -> Vec<String> {
    match gear {
        SwitchGear::IncrementalOta { changed_types, .. } => changed_types.clone(),
        SwitchGear::InProcessDylib => panic!("expected the cold gear, got in_process_dylib"),
    }
}

#[test]
fn rewrites_basic_and_qualified_swiftui_body_and_is_idempotent() {
    let src = r#"import SwiftUI

struct CardView: View {
var body: some View {
    Text("Hello")
}
}

public struct QualifiedView: SwiftUI.View {
public var body: some SwiftUI.View {
    VStack {
        Text("A")
        Button("Tap") { print("ok") }
    }
}
}
"#;
    let res = rewrite_swiftui_opaque_bodies(src).unwrap();
    assert_eq!(res.rewritten_count, 2);
    assert!(res
        .rewritten_source
        .contains("var body: AnyView { AnyView(Group {"));
    assert!(res
        .rewritten_source
        .contains("public var body: AnyView { AnyView(Group {"));
    assert!(!res.rewritten_source.contains("some View"));
    assert!(!res.rewritten_source.contains("some SwiftUI.View"));

    // Second pass must be a no-op.
    let res2 = rewrite_swiftui_opaque_bodies(&res.rewritten_source).unwrap();
    assert_eq!(res2.rewritten_count, 0);
    assert_eq!(res2.rewritten_source, res.rewritten_source);
}

#[test]
fn skips_comments_strings_raw_strings_multiline_and_protocol_requirements() {
    let src = r###"import SwiftUI

protocol CustomView: View {
    var body: some View { get }
}

// var body: some View { Text("line comment") }
/* outer /* var body: some View { Text("nested comment") } */ var body: some View { EmptyView() } */
struct Demo: View {
    let s1 = "var body: some View { Text(\"escaped\") }"
    let s2 = #"var body: some View { Text("raw") }"#
    let s3 = """
    var body: some View { Text("multiline") }
    """
    var body: some View {
        let interpolated = "count: \( { let x = 1; return x }() )"
        Text(interpolated)
    }
}
"###;
    let res = rewrite_swiftui_opaque_bodies(src).unwrap();
    assert_eq!(res.rewritten_count, 1);
    assert!(res
        .rewritten_source
        .contains("protocol CustomView: View {\n    var body: some View { get }\n}"));
    assert!(res
        .rewritten_source
        .contains(r#"// var body: some View { Text("line comment") }"#));
    assert!(res
        .rewritten_source
        .contains(r#"let s1 = "var body: some View { Text(\"escaped\") }""#));
    assert!(res
        .rewritten_source
        .contains(r##"let s2 = #"var body: some View { Text("raw") }"#"##));
    assert!(res
        .rewritten_source
        .contains("var body: AnyView { AnyView(Group {"));
}

#[test]
fn rewrites_explicit_getter_and_nested_local_view() {
    let src = r#"import SwiftUI
struct Outer: View {
struct Inner: View {
    var body: some View {
        Text("inner")
    }
}
var body: some View {
    get {
        Inner()
    }
}
}
"#;
    let res = rewrite_swiftui_opaque_bodies(src).unwrap();
    assert_eq!(res.rewritten_count, 2);
    assert!(!res.rewritten_source.contains("some View"));
    assert!(res.rewritten_source.contains("get { AnyView(Group {"));
}

#[test]
fn rejects_unbalanced_braces_and_in_place_staging() {
    let bad = "struct Broken: View { var body: some View { Text(\"oops\") }";
    assert!(rewrite_swiftui_opaque_bodies(bad).is_err());

    let td = tempfile::tempdir().unwrap();
    let file = td.path().join("User.swift");
    fs::write(
        &file,
        "struct A: View { var body: some View { Text(\"a\") } }",
    )
    .unwrap();
    assert!(stage_swift_with_opaque_body_erasure(&file, &file).is_err());

    let staged = td.path().join("staged").join("User.swift");
    let rw = stage_swift_with_opaque_body_erasure(&file, &staged).unwrap();
    assert_eq!(rw.rewritten_count, 1);
    // Original file untouched!
    assert!(fs::read_to_string(&file).unwrap().contains("some View"));
    assert!(fs::read_to_string(&staged)
        .unwrap()
        .contains("AnyView(Group {"));
}

#[test]
fn classifies_plain_function_and_closure_body_edits_as_in_process_dylib() {
    let base = r#"import SwiftUI
struct HomeView: View {
let title: String
@State var count: Int = 0
let formatter: (Int) -> String = { n in "\(n)" }
var body: some View { Text(title) }
func subtitle() -> String { "v1" }
}
"#;
    let branch = r#"import SwiftUI
struct HomeView: View {
let title: String
@State var count: Int = 0
let formatter: (Int) -> String = { n in "count=\(n)" }
var body: some View { Text(title) }
func subtitle() -> String {
    let label = "v2"
    return label
}
}
"#;
    let gear = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/HomeView.swift".into(),
        base_contents: Some(base.into()),
        branch_contents: Some(branch.into()),
        target_extension: None,
    }]);
    assert_eq!(gear, SwitchGear::InProcessDylib);
}

#[test]
fn classifies_parameter_some_body_edit_hot_and_inlinable_indirect_regex_appex_cold() {
    // Parameter-position `some` is NOT an opaque return type: body edits stay in-process.
    let param_base = "import SwiftUI\nfunc row(_ content: some View) -> Int { return 1 }\n";
    let param_branch = "import SwiftUI\nfunc row(_ content: some View) -> Int { return 2 }\n";
    assert_eq!(
        classify_branch_switch_gear(&[BranchFileDiff {
            path: "Sources/Row.swift".into(),
            base_contents: Some(param_base.into()),
            branch_contents: Some(param_branch.into()),
            target_extension: None,
        }]),
        SwitchGear::InProcessDylib
    );

    // `@inlinable` body edit, `indirect enum`, `isolated deinit`, and opaque closure initializer
    // all require the cold OTA gear.
    for (label, base, branch) in [
        (
            "inlinable",
            "@inlinable public func f() -> Int { 1 }\n",
            "@inlinable public func f() -> Int { 2 }\n",
        ),
        (
            "indirect-enum",
            "enum E { case a(Int) }\n",
            "indirect enum E { case a(Int) }\n",
        ),
        (
            "isolated-deinit",
            "actor A { deinit {} }\n",
            "actor A { isolated deinit {} }\n",
        ),
        (
            "opaque-closure-init",
            "struct S { static let v: some Equatable = { 1 }() }\n",
            "struct S { static let v: some Equatable = { \"x\" }() }\n",
        ),
    ] {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: "Sources/Guard.swift".into(),
            base_contents: Some(base.into()),
            branch_contents: Some(branch.into()),
            target_extension: None,
        }]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "{label} must classify as IncrementalOta, got {gear:?}"
        );
    }

    // Bare-slash regex before `WidgetBundle` still routes to appex OTA (fail-closed via CST).
    let appex_gear = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/W.swift".into(),
        base_contents: Some("let r = /foo bar/\nstruct W: WidgetBundle { var body: some Widget { EmptyWidget() } }\n".into()),
        branch_contents: Some("let r = /foo baz/\nstruct W: WidgetBundle { var body: some Widget { EmptyWidget() } }\n".into()),
        target_extension: None,
    }]);
    assert!(
        matches!(appex_gear, SwitchGear::IncrementalOta { .. }),
        "appex WidgetBundle after regex must route to OTA: {appex_gear:?}"
    );
}

#[test]
fn regression_b10_opaque_some_body_edit_is_cold() {
    let base = "import SwiftUI\nstruct HomeView: View {\nlet title: String\nvar body: some View { Text(title) }\nfunc badge() -> some View { Text(\"1\") }\n}\n";
    let body_edit = "import SwiftUI\nstruct HomeView: View {\nlet title: String\nvar body: some View {\n    VStack { Text(title) }\n}\nfunc badge() -> some View { Text(\"1\") }\n}\n";
    let func_edit = "import SwiftUI\nstruct HomeView: View {\nlet title: String\nvar body: some View { Text(title) }\nfunc badge() -> some View { Image(systemName: \"star\") }\n}\n";
    for branch in [body_edit, func_edit] {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: "Sources/HomeView.swift".into(),
            base_contents: Some(base.into()),
            branch_contents: Some(branch.into()),
            target_extension: None,
        }]);
        let SwitchGear::IncrementalOta { reasons, .. } = &gear else {
            panic!("an edit inside a `some` declaration must be cold, got {gear:?}");
        };
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("opaque `some` declaration")),
            "{reasons:?}"
        );
    }
}

#[test]
fn regression_p2_local_type_inside_function_body_is_cold() {
    let base =
        "func load() -> Int {\n    struct Row { var id: Int }\n    return Row(id: 1).id\n}\n";
    let branch = "func load() -> Int {\n    struct Row { var id: Int; var name: String = \"\" }\n    return Row(id: 1).id\n}\n";
    let gear = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/Loader.swift".into(),
        base_contents: Some(base.into()),
        branch_contents: Some(branch.into()),
        target_extension: None,
    }]);
    assert!(
        matches!(gear, SwitchGear::IncrementalOta { .. }),
        "a stored-property change in a body-local type must be cold, got: {gear:?}"
    );
}

#[test]
fn regression_p2_assets_car_change_is_cold() {
    for contents in [("old-hash", "new-hash"), ("\0car-v1", "\0car-v2")] {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: "Resources/Assets.car".into(),
            base_contents: Some(contents.0.into()),
            branch_contents: Some(contents.1.into()),
            target_extension: None,
        }]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "Assets.car change must be cold, got {gear:?}"
        );
    }
}

#[test]
fn regression_b11_two_gears_on_the_wire() {
    let cold = SwitchGear::IncrementalOta {
        reasons: vec!["r".into()],
        changed_types: vec!["T".into()],
    };
    let wire = serde_json::to_value(&cold).unwrap();
    assert_eq!(wire["gear"], "incremental_ota");
    assert_eq!(cold.wire_name(), "incremental_ota");
    assert_eq!(SwitchGear::InProcessDylib.wire_name(), "in_process_dylib");
    // Manifests written with the removed gear still parse, as the cold gear.
    let legacy: SwitchGear = serde_json::from_value(
        serde_json::json!({"gear": "module_shadow", "changed_types": ["A"]}),
    )
    .unwrap();
    assert_eq!(
        legacy,
        SwitchGear::IncrementalOta {
            reasons: vec![],
            changed_types: vec!["A".into()],
        }
    );
}

#[test]
fn classifies_modified_stored_properties_and_enum_payloads_as_cold_gear() {
    let base = r#"import SwiftUI
struct HomeView: View {
let title: String
var body: some View { Text(title) }
}
enum LoadState {
case idle
case loaded(String)
}
"#;
    let branch = r#"import SwiftUI
struct HomeView: View {
let title: String
@State var showPromo = false
var body: some View { Text(title) }
}
enum LoadState {
case idle
case loaded(String, Int)
}
"#;
    let gear = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/HomeView.swift".into(),
        base_contents: Some(base.into()),
        branch_contents: Some(branch.into()),
        target_extension: None,
    }]);
    assert_eq!(
        changed_types_of(&gear),
        vec!["HomeView".to_string(), "LoadState".to_string()]
    );
}

#[test]
fn classifies_entitlements_appex_and_capability_plist_as_incremental_ota() {
    let gear_ent = classify_branch_switch_gear(&[BranchFileDiff {
        path: "App/Demo.entitlements".into(),
        base_contents: Some("<plist><dict/></plist>".into()),
        branch_contents: Some(
            "<plist><dict><key>aps-environment</key><string>development</string></dict></plist>"
                .into(),
        ),
        target_extension: None,
    }]);
    assert!(matches!(gear_ent, SwitchGear::IncrementalOta { .. }));

    let gear_appex = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Widgets/LiveOrder.appex/WidgetView.swift".into(),
        base_contents: Some("struct W {}".into()),
        branch_contents: Some("struct W { func f() {} }".into()),
        target_extension: None,
    }]);
    assert!(matches!(gear_appex, SwitchGear::IncrementalOta { .. }));

    let base_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleShortVersionString</key><string>1.0</string>
</dict></plist>"#;
    let branch_plist_version_only = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleShortVersionString</key><string>1.1</string>
</dict></plist>"#;
    let branch_plist_cap = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>NSSupportsLiveActivities</key><true/>
</dict></plist>"#;

    assert!(matches!(
        classify_branch_switch_gear(&[BranchFileDiff {
            path: "App/Info.plist".into(),
            base_contents: Some(base_plist.into()),
            branch_contents: Some(branch_plist_version_only.into()),
            target_extension: None,
        }]),
        SwitchGear::IncrementalOta { .. }
    ));
    assert!(matches!(
        classify_branch_switch_gear(&[BranchFileDiff {
            path: "App/Info.plist".into(),
            base_contents: Some(base_plist.into()),
            branch_contents: Some(branch_plist_cap.into()),
            target_extension: None,
        }]),
        SwitchGear::IncrementalOta { .. }
    ));
}

#[test]
fn distinguishes_property_observers_comma_bindings_and_ignores_widget_comments() {
    let base = r#"import SwiftUI
// Mentioning WidgetBundle in a comment must not trigger OTA
struct ProfileCard: View {
let x: Int, y: Int
var counter: Int = 0 {
    didSet { print(counter) }
}
var body: some View { Text("\(x)") }
}
"#;
    let branch_body_only = r#"import SwiftUI
// Mentioning WidgetBundle in a comment must not trigger OTA
struct ProfileCard: View {
let x: Int, y: Int
var counter: Int = 0 {
    didSet { print("changed") }
}
var body: some View { Text("\(x)") }
}
"#;
    assert_eq!(
        classify_branch_switch_gear(&[BranchFileDiff {
            path: "Sources/ProfileCard.swift".into(),
            base_contents: Some(base.into()),
            branch_contents: Some(branch_body_only.into()),
            target_extension: None,
        }]),
        SwitchGear::InProcessDylib
    );

    let branch_comma_type_change = r#"import SwiftUI
struct ProfileCard: View {
let x: Int, y: String
var counter: Int = 0 {
    didSet { print(counter) }
}
var body: some View { Text("\(x)") }
}
"#;
    assert_eq!(
        changed_types_of(&classify_branch_switch_gear(&[BranchFileDiff {
            path: "Sources/ProfileCard.swift".into(),
            base_contents: Some(base.into()),
            branch_contents: Some(branch_comma_type_change.into()),
            target_extension: None,
        }])),
        vec!["ProfileCard".to_string()]
    );
}

#[test]
fn regression_05_9_unknown_and_project_config_files_fail_closed_to_ota() {
    let cases: &[(&str, &str, &str)] = &[
        ("Notes/custom.foo", "v1\n", "v2\n"),
        (
            "Package.swift",
            "// swift-tools-version: 5.9\nlet name = \"A\"\n",
            "// swift-tools-version: 5.9\nlet name = \"B\"\n",
        ),
        (
            "Packages/Core/Package.swift",
            "// swift-tools-version: 5.9\nlet name = \"A\"\n",
            "// swift-tools-version: 5.9\nlet name = \"B\"\n",
        ),
        ("Package.resolved", "{\"version\":2}\n", "{\"version\":3}\n"),
        ("Podfile", "pod 'Alamofire', '5.8'\n", "pod 'Alamofire', '5.9'\n"),
        (
            "App.xcodeproj/project.pbxproj",
            "SWIFT_VERSION = 5.9;\n",
            "SWIFT_VERSION = 6.0;\n",
        ),
        (
            "App/Info.plist",
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleShortVersionString</key><string>1.0</string></dict></plist>",
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleShortVersionString</key><string>1.1</string></dict></plist>",
        ),
        ("main.jsbundle", "var x = 1;\n", "var x = 2;\n"),
        ("App/Localizable.strings", "\"ok\" = \"OK\";\n", "\"ok\" = \"Done\";\n"),
        ("App/config.json", "{\"env\":\"dev\"}\n", "{\"env\":\"prod\"}\n"),
        ("Shaders/blur.metal", "kernel void k() {}\n", "kernel void k() { return; }\n"),
        ("App/Custom.plist", "<plist><dict/></plist>", "<plist><dict><key>A</key><true/></dict></plist>"),
    ];
    for (path, base, branch) in cases {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: (*path).into(),
            base_contents: Some((*base).into()),
            branch_contents: Some((*branch).into()),
            target_extension: None,
        }]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "unrecognized/config file `{path}` must fail closed to IncrementalOta, got: {gear:?}"
        );
    }
}

#[test]
fn regression_05_9_binary_png_asset_alone_requires_ota() {
    let png_base = [0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01];
    let png_branch = [0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x02];
    for path in ["App/Assets.xcassets/Logo.imageset/logo.png", "logo.png"] {
        let gear = classify_branch_switch_gear(&[BranchFileDiff::from_bytes(
            path.into(),
            Some(&png_base),
            Some(&png_branch),
            None,
        )]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "binary PNG `{path}` alone must require IncrementalOta, got: {gear:?}"
        );
    }
}

#[test]
fn regression_05_9_binary_content_in_swift_path_requires_ota() {
    // Independently guards the binary-content rule even when the file extension is `.swift`.
    let bin_base = [0x89u8, b'P', b'N', b'G', 0x00, 0x01, 0xFF];
    let bin_branch = [0x89u8, b'P', b'N', b'G', 0x00, 0x02, 0xFE];
    let gear = classify_branch_switch_gear(&[BranchFileDiff::from_bytes(
        "Sources/BinaryBlob.swift".into(),
        Some(&bin_base),
        Some(&bin_branch),
        None,
    )]);
    assert!(
        matches!(gear, SwitchGear::IncrementalOta { .. }),
        "binary bytes in a .swift path must require IncrementalOta, got: {gear:?}"
    );
}

#[test]
fn regression_05_9_objc_ivar_and_c_struct_change_requires_cold_gear() {
    let objc_h_base = "@interface LegacyBadge : NSObject {\nNSInteger _count;\n}\n@end\n";
    let objc_h_branch =
        "@interface LegacyBadge : NSObject {\nNSInteger _count;\nBOOL _highlighted;\n}\n@end\n";
    let c_base = "typedef struct Point { int x; int y; } Point;\n";
    let c_branch = "typedef struct Point { int x; int y; int z; } Point;\n";
    for (path, base, branch) in [
        ("Sources/LegacyBadge.h", objc_h_base, objc_h_branch),
        ("Sources/Geometry.c", c_base, c_branch),
    ] {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: path.into(),
            base_contents: Some(base.into()),
            branch_contents: Some(branch.into()),
            target_extension: None,
        }]);
        let SwitchGear::IncrementalOta { reasons, .. } = &gear else {
            panic!("C-family layout change in {path} must be cold, got {gear:?}");
        };
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("C/C++/Objective-C source changed") && r.contains(path)),
            "reasons must name {path}: {reasons:?}"
        );
    }
}

#[test]
fn regression_05_9_broken_swift_parse_fails_safe_to_ota() {
    let broken_swift =
        "struct BrokenView: View {\n    var body: some View {\n        Text(\"unterminated\n";
    let gear_parse_err = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/Broken.swift".into(),
        base_contents: Some("struct BrokenView {}".into()),
        branch_contents: Some(broken_swift.into()),
        target_extension: None,
    }]);
    let SwitchGear::IncrementalOta { reasons, .. } = &gear_parse_err else {
        panic!("Swift parse failure must fail safe to IncrementalOta, got: {gear_parse_err:?}");
    };
    assert!(
        reasons.iter().any(|r| r.contains("Swift parse failed"))
            && !reasons.iter().any(|r| r.contains(".appex")),
        "parse error must report Swift parse failure (not .appex): {reasons:?}"
    );

    let unbalanced_swift = "struct Unbalanced { var x: Int\n";
    let gear_unbalanced = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/Unbalanced.swift".into(),
        base_contents: Some("struct Unbalanced { var x: Int }".into()),
        branch_contents: Some(unbalanced_swift.into()),
        target_extension: None,
    }]);
    let SwitchGear::IncrementalOta {
        reasons: u_reasons, ..
    } = &gear_unbalanced
    else {
        panic!(
            "unbalanced Swift braces must fail safe to IncrementalOta, got: {gear_unbalanced:?}"
        );
    };
    assert!(
        u_reasons.iter().any(|r| r.contains("Swift parse failed"))
            && !u_reasons.iter().any(|r| r.contains(".appex")),
        "unbalanced Swift braces must report Swift parse failure (not .appex): {u_reasons:?}"
    );
}

#[test]
fn regression_05_9_same_named_swift_types_keyed_by_file_path() {
    let gear_same_name = classify_branch_switch_gear(&[
        BranchFileDiff {
            path: "Sources/FeatureA.swift".into(),
            base_contents: Some("private struct State { var count: Int }".into()),
            branch_contents: Some(
                "private struct State { var count: Int; var label: String }".into(),
            ),
            target_extension: None,
        },
        BranchFileDiff {
            path: "Sources/FeatureB.swift".into(),
            base_contents: Some(
                "private struct State { var active: Bool\n func f() { _ = 1 } }".into(),
            ),
            branch_contents: Some(
                "private struct State { var active: Bool\n func f() { _ = 2 } }".into(),
            ),
            target_extension: None,
        },
    ]);
    assert_eq!(
        changed_types_of(&gear_same_name),
        vec!["Sources/FeatureA.swift::State".to_string()]
    );
}

#[test]
fn regression_gear_tuist_project_and_workspace_swift_require_ota() {
    for path in [
        "Project.swift",
        "App/Project.swift",
        "Workspace.swift",
        "Tuist/Config.swift",
        "Tuist/ProjectDescriptionHelpers/Project+Templates.swift",
    ] {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: path.into(),
            base_contents: Some(
                "import ProjectDescription\nfunc make() -> Int { return 1 }\n".into(),
            ),
            branch_contents: Some(
                "import ProjectDescription\nfunc make() -> Int { return 2 }\n".into(),
            ),
            target_extension: None,
        }]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "Tuist manifest `{path}` must classify as IncrementalOta, got: {gear:?}"
        );
    }
}

#[test]
fn regression_gear_swift_function_signature_change_requires_cold_gear() {
    let base = "func f() -> Int { return 1 }\n";
    let branch = "func f(x: Int) -> String { return \"\\(x)\" }\n";
    let gear = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/Math.swift".into(),
        base_contents: Some(base.into()),
        branch_contents: Some(branch.into()),
        target_extension: None,
    }]);
    assert!(
        matches!(gear, SwitchGear::IncrementalOta { .. }),
        "Swift function signature change must classify as the cold gear, got: {gear:?}"
    );

    let async_base = "struct Loader { func load() -> Int { return 1 } }\n";
    let async_branch = "struct Loader { func load() async throws -> Int { return 1 } }\n";
    let gear_async = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/Loader.swift".into(),
        base_contents: Some(async_base.into()),
        branch_contents: Some(async_branch.into()),
        target_extension: None,
    }]);
    assert!(
        matches!(gear_async, SwitchGear::IncrementalOta { .. }),
        "Swift async/throws signature change must classify as the cold gear, got: {gear_async:?}"
    );
}

#[test]
fn regression_gear_swift_protocol_requirement_addition_requires_cold_gear() {
    let base = r#"protocol Fetchable {
func fetch(id: String) -> String
var count: Int { get }
}
"#;
    let branch_add_req = r#"protocol Fetchable {
func fetch(id: String) -> String
var count: Int { get }
func invalidate()
}
"#;
    let gear = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/Fetchable.swift".into(),
        base_contents: Some(base.into()),
        branch_contents: Some(branch_add_req.into()),
        target_extension: None,
    }]);
    assert!(
        matches!(gear, SwitchGear::IncrementalOta { .. }),
        "adding a protocol requirement must classify as the cold gear, got: {gear:?}"
    );

    let branch_get_set = r#"protocol Fetchable {
func fetch(id: String) -> String
var count: Int { get set }
}
"#;
    let gear_set = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/Fetchable.swift".into(),
        base_contents: Some(base.into()),
        branch_contents: Some(branch_get_set.into()),
        target_extension: None,
    }]);
    assert!(
        matches!(gear_set, SwitchGear::IncrementalOta { .. }),
        "changing protocol property accessor requirement must classify as the cold gear, got: {gear_set:?}"
    );
}

#[test]
fn regression_gear_swift_extension_static_var_requires_cold_gear() {
    let base = r#"extension String {
func trimmed() -> String { self }
}
"#;
    let branch = r#"extension String {
static var defaultGreeting: String { "hello" }
func trimmed() -> String { self }
}
"#;
    let gear = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/StringExt.swift".into(),
        base_contents: Some(base.into()),
        branch_contents: Some(branch.into()),
        target_extension: None,
    }]);
    assert!(
        matches!(gear, SwitchGear::IncrementalOta { .. }),
        "adding static var in Swift extension must classify as the cold gear, got: {gear:?}"
    );
}

#[test]
fn regression_gear_swift_tests_directory_and_test_targets_require_ota() {
    let base = "func helper() -> Int { return 1 }\n";
    let branch = "func helper() -> Int { return 2 }\n";
    for path in [
        "Tests/AppTests/FooTests.swift",
        "Packages/Core/Tests/CoreTests/Helper.swift",
        "MyAppTests/UnitHelper.swift",
        "MyAppUITests/LaunchFlow.swift",
        "Sources/FooTests.swift",
    ] {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: path.into(),
            base_contents: Some(base.into()),
            branch_contents: Some(branch.into()),
            target_extension: None,
        }]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "test file `{path}` must classify as IncrementalOta, got: {gear:?}"
        );
    }
}

#[test]
fn regression_gear_objc_header_define_change_requires_cold_gear() {
    for path in [
        "Sources/AppConstants.h",
        "Sources/Bridge.hpp",
        "Sources/Prefix.pch",
    ] {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: path.into(),
            base_contents: Some("#define MAX_RETRY_COUNT 3\n".into()),
            branch_contents: Some("#define MAX_RETRY_COUNT 5\n".into()),
            target_extension: None,
        }]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "ObjC/C header `{path}` #define change must classify as the cold gear, got: {gear:?}"
        );
    }
}

#[test]
fn regression_gear_swift_access_level_wrapper_generic_and_added_decl_require_cold_gear() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "access_level",
            "struct S { func run() { _ = 1 } }",
            "struct S { public func run() { _ = 1 } }",
        ),
        (
            "property_wrapper",
            "struct V { @State var flag: Bool = false\n var body: Int { 1 } }",
            "struct V { @Published var flag: Bool = false\n var body: Int { 1 } }",
        ),
        (
            "generic_where_constraint",
            "func sort<T>(_ items: [T]) where T: Equatable { _ = items }",
            "func sort<T>(_ items: [T]) where T: Hashable { _ = items }",
        ),
        (
            "added_declaration",
            "struct A { func f() { _ = 1 } }",
            "struct A { func f() { _ = 1 }\n func g() { _ = 2 } }",
        ),
        (
            "added_new_type",
            "struct A { func f() { _ = 1 } }",
            "struct A { func f() { _ = 1 } }\nstruct B { var x: Int }",
        ),
    ];
    for (label, base, branch) in cases {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: "Sources/SkeletonCheck.swift".into(),
            base_contents: Some((*base).into()),
            branch_contents: Some((*branch).into()),
            target_extension: None,
        }]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "Swift skeleton change `{label}` must classify as the cold gear, got: {gear:?}"
        );
    }
}

#[test]
fn regression_b9_c_family_function_body_edits_are_cold() {
    // The branch runtime never rebinds C functions or methods of plain ObjC classes, so even
    // a pure body edit in C, C++ or Objective-C must not be offered as an in-process switch.
    let cases = [
        (
            "Sources/Calc.c",
            "int add(int a, int b) { return a + b; }\n",
            "int add(int a, int b) { int s = a + b; return s * 2; }\n",
        ),
        (
            "Sources/Calc.cpp",
            "int add(int a, int b) { return a + b; }\n",
            "int add(int a, int b) { return a + b + 1; }\n",
        ),
        (
            "Sources/LegacyBadge.m",
            "@implementation LegacyBadge\n- (NSString *)label { return @\"v1\"; }\n@end\n",
            "@implementation LegacyBadge\n- (NSString *)label { return @\"v2\"; }\n@end\n",
        ),
    ];
    for (path, base, branch) in cases {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: path.into(),
            base_contents: Some(base.into()),
            branch_contents: Some(branch.into()),
            target_extension: None,
        }]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "body edit in {path} must classify as the cold gear, got: {gear:?}"
        );
    }
}

#[test]
fn regression_gear_cpp_class_field_change_in_mm_and_cpp_requires_cold_gear() {
    let base_mm = r#"
class Cache {
public:
int hits;
};
"#;
    let branch_mm = r#"
class Cache {
public:
int hits;
int misses;
};
"#;
    for path in ["App/Cache.mm", "Sources/Cache.cpp"] {
        let gear = classify_branch_switch_gear(&[BranchFileDiff {
            path: path.into(),
            base_contents: Some(base_mm.into()),
            branch_contents: Some(branch_mm.into()),
            target_extension: None,
        }]);
        assert!(
            matches!(gear, SwitchGear::IncrementalOta { .. }),
            "C++ class field addition in `{path}` must classify as the cold gear, got: {gear:?}"
        );
    }
}

#[test]
fn regression_gear_objc_header_static_inline_body_edit_requires_cold_gear() {
    let base_h = "static inline int bump(int x) { return x + 1; }\n";
    let branch_h = "static inline int bump(int x) { return x + 2; }\n";
    let gear = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/MathInline.h".into(),
        base_contents: Some(base_h.into()),
        branch_contents: Some(branch_h.into()),
        target_extension: None,
    }]);
    assert!(
        matches!(gear, SwitchGear::IncrementalOta { .. }),
        "editing a static inline function body in `.h` must classify as the cold gear, got: {gear:?}"
    );
}

#[test]
fn regression_gear_objc_header_comment_only_edit_requires_cold_gear() {
    let base_h = "// revision 1\nint helper(void);\n";
    let branch_h = "// revision 2\nint helper(void);\n";
    let gear = classify_branch_switch_gear(&[BranchFileDiff {
        path: "Sources/Helper.h".into(),
        base_contents: Some(base_h.into()),
        branch_contents: Some(branch_h.into()),
        target_extension: None,
    }]);
    assert!(
        matches!(gear, SwitchGear::IncrementalOta { .. }),
        "comment-only edit in `.h` must classify as the cold gear, got: {gear:?}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_rewrites_only_real_bodies_preserving_strings_comments_and_nested_braces(
        nest_depth in 1usize..5,
        line_comment_noise in "[a-zA-Z0-9 _:-]{0,30}",
        block_comment_noise in "[a-zA-Z0-9 _:-]{0,30}",
        string_payload in "[a-zA-Z0-9 _:-]{0,24}",
        view_count in 1usize..4,
    ) {
        let mut src = String::from("import SwiftUI\n");
        src.push_str(&format!("// var body: some View {{ {line_comment_noise} }}\n"));
        src.push_str(&format!("/* outer /* var body: some View {{ {block_comment_noise} }} */ var body: some View {{}} */\n"));
        src.push_str(&format!("let decoy = \"var body: some View {{ Text(\\\"{string_payload}\\\") }}\"\n"));
        src.push_str(&format!("let rawDecoy = #\"var body: some View {{ {string_payload} }}\"#\n"));

        for idx in 0..view_count {
            src.push_str(&format!("struct GenView{idx}: View {{\n"));
            src.push_str("    var body: some View {\n");
            for _ in 0..nest_depth {
                src.push_str("        VStack {\n");
            }
            src.push_str(&format!("            Text(\"{string_payload} var body: some View {{}}\")\n"));
            for _ in 0..nest_depth {
                src.push_str("        }\n");
            }
            src.push_str("    }\n}\n");
        }

        let rw = rewrite_swiftui_opaque_bodies(&src).unwrap();
        prop_assert_eq!(rw.rewritten_count, view_count);

        // Decoy comment and string literals must remain completely untouched.
        let expected_line_comment = format!("// var body: some View {{ {line_comment_noise} }}");
        let expected_decoy = format!("let decoy = \"var body: some View {{ Text(\\\"{string_payload}\\\") }}\"");
        let expected_raw_decoy = format!("let rawDecoy = #\"var body: some View {{ {string_payload} }}\"#");
        prop_assert!(rw.rewritten_source.contains(&expected_line_comment));
        prop_assert!(rw.rewritten_source.contains(&expected_decoy));
        prop_assert!(rw.rewritten_source.contains(&expected_raw_decoy));

        // Re-running must be strictly idempotent.
        let rw2 = rewrite_swiftui_opaque_bodies(&rw.rewritten_source).unwrap();
        prop_assert_eq!(rw2.rewritten_count, 0);
        prop_assert_eq!(rw2.rewritten_source, rw.rewritten_source);
    }
}

#[test]
fn evaluate_branch_switch_safety_marks_layout_and_entitlement_changes_needs_full_ota() {
    // 1. Body-only Swift edit -> in-process safe, no cold relaunch / OTA fallback.
    let body_edit = evaluate_branch_switch_safety(&[BranchFileDiff {
        path: "Sources/HomeView.swift".into(),
        base_contents: Some(
            "struct HomeView { let title: String\n func label() -> String { \"v1\" } }\n".into(),
        ),
        branch_contents: Some(
            "struct HomeView { let title: String\n func label() -> String { \"v2\" } }\n".into(),
        ),
        target_extension: None,
    }]);
    assert!(body_edit.in_process_safe);
    assert!(!body_edit.needs_cold_relaunch);
    assert!(!body_edit.needs_full_ota);
    assert!(body_edit.fallback_reasons.is_empty());

    // 2. Stored-property layout change -> cold gear + needs_cold_relaunch + needs_full_ota.
    let layout_edit = evaluate_branch_switch_safety(&[BranchFileDiff {
        path: "Sources/HomeView.swift".into(),
        base_contents: Some("struct HomeView { let title: String }\n".into()),
        branch_contents: Some(
            "struct HomeView { let title: String\n var subtitle: String = \"\" }\n".into(),
        ),
        target_extension: None,
    }]);
    assert!(!layout_edit.in_process_safe);
    assert!(layout_edit.needs_cold_relaunch);
    assert!(layout_edit.needs_full_ota);
    assert!(matches!(
        layout_edit.switch_gear,
        SwitchGear::IncrementalOta { .. }
    ));
    assert!(!layout_edit.changed_layout_types.is_empty());
    assert!(!layout_edit.fallback_reasons.is_empty());

    // 3. `.entitlements` change -> IncrementalOta + needs_cold_relaunch + needs_full_ota.
    let ent_edit = evaluate_branch_switch_safety(&[BranchFileDiff {
        path: "App/Demo.entitlements".into(),
        base_contents: Some("<plist><dict/></plist>".into()),
        branch_contents: Some(
            "<plist><dict><key>aps-environment</key><string>development</string></dict></plist>"
                .into(),
        ),
        target_extension: None,
    }]);
    assert!(!ent_edit.in_process_safe);
    assert!(ent_edit.needs_cold_relaunch);
    assert!(ent_edit.needs_full_ota);
    assert!(matches!(
        ent_edit.switch_gear,
        SwitchGear::IncrementalOta { .. }
    ));
    assert!(!ent_edit.ota_reasons.is_empty());
    assert!(!ent_edit.fallback_reasons.is_empty());
}

#[test]
fn rewrites_swiftui_bodies_with_source_tags_is_idempotent_and_parses_tag_roundtrip() {
    let src = r#"import SwiftUI

public struct CheckoutCard: View {
    struct NestedBadge: View {
        var body: some View {
            Text("PRO")
        }
    }

    public var body: some View {
        VStack {
            NestedBadge()
            Button("Pay") {}
        }
    }
}
"#;
    let tagged = rewrite_swiftui_source_tags_line_preserving(
        src,
        Some("Features/Checkout/CheckoutCard.swift"),
    )
    .unwrap();
    assert_eq!(tagged.rewritten_count, 2);
    assert_eq!(tagged.tagged_sites.len(), 2);
    assert_eq!(tagged.tagged_sites[0].view_type, "CheckoutCard.NestedBadge");
    assert_eq!(tagged.tagged_sites[0].line, 5);
    assert_eq!(tagged.tagged_sites[1].view_type, "CheckoutCard");
    assert_eq!(tagged.tagged_sites[1].line, 10);
    assert!(tagged.rewritten_source.contains("SwiftUI.Group {"));
    assert!(tagged
        .rewritten_source
        .contains(".background(_xcloomSourceTagOverlay("));
    assert!(tagged
        .rewritten_source
        .contains("_XCLoomSourceTagRepresentable(tag: tag)"));
    assert!(tagged
        .rewritten_source
        .contains("xcloom.src:Features/Checkout/CheckoutCard.swift:5:CheckoutCard.NestedBadge"));
    assert!(tagged
        .rewritten_source
        .contains("xcloom.src:Features/Checkout/CheckoutCard.swift:10:CheckoutCard"));
    assert!(!tagged.rewritten_source.contains("var body: AnyView"));

    // Second pass is strictly idempotent.
    let second = rewrite_swiftui_source_tags_line_preserving(
        &tagged.rewritten_source,
        Some("Features/Checkout/CheckoutCard.swift"),
    )
    .unwrap();
    assert_eq!(second.rewritten_count, 0);
    assert_eq!(second.rewritten_source, tagged.rewritten_source);

    // Default #fileID mode emits literal #fileID interpolation for Swift compiler expansion.
    let file_id_mode = rewrite_swiftui_source_tags_line_preserving(src, None).unwrap();
    assert!(file_id_mode
        .rewritten_source
        .contains("xcloom.src:\\(#fileID):"));

    // Wire tag roundtrip.
    let wire = format_xcloom_source_tag("App/Views/Hero.swift", 42, "HeroView");
    assert_eq!(wire, "xcloom.src:App/Views/Hero.swift:42:HeroView");
    let parsed = parse_xcloom_source_tag(&wire).unwrap();
    assert_eq!(
        parsed,
        (
            "App/Views/Hero.swift".to_string(),
            42,
            "HeroView".to_string()
        )
    );
    assert!(parse_xcloom_source_tag("other.identifier").is_none());

    // File staging refuses in-place overwrite and writes staged file cleanly.
    let td = tempfile::tempdir().unwrap();
    let orig_path = td.path().join("CheckoutCard.swift");
    let staged_path = td.path().join("staged").join("CheckoutCard.swift");
    std::fs::write(&orig_path, src).unwrap();
    assert!(stage_swift_with_dev_source_tags(&orig_path, &orig_path, None).is_err());
    let staged_res =
        stage_swift_with_dev_source_tags(&orig_path, &staged_path, Some("CheckoutCard.swift"))
            .unwrap();
    assert_eq!(staged_res.rewritten_count, 2);
    assert!(std::fs::read_to_string(&staged_path)
        .unwrap()
        .contains("_xcloomSourceTagOverlay"));
}

/// Source tags skip what they could break: a file without a top-level `import SwiftUI`, and a
/// body with a `return`; the helpers they add compile only where SwiftUI exists.
#[test]
fn source_tags_skip_files_without_swiftui_and_bodies_with_return() {
    let with_return = r#"import SwiftUI

struct Gate: View {
    let ok: Bool
    var body: some View {
        if ok { return AnyView(Text("ok")) }
        return AnyView(EmptyView())
    }
}

struct Plain: View {
    var body: some View {
        Text("plain")
    }
}
"#;
    let r = rewrite_swiftui_source_tags_line_preserving(with_return, Some("Gate.swift")).unwrap();
    assert_eq!(r.rewritten_count, 1, "{}", r.rewritten_source);
    assert_eq!(r.tagged_sites[0].view_type, "Plain");
    assert!(r
        .rewritten_source
        .contains("var body: some View {\n        if ok { return AnyView(Text(\"ok\")) }"));
    let footer_start = r
        .rewritten_source
        .find("#if canImport(SwiftUI)")
        .expect("guarded footer");
    assert!(r.rewritten_source[footer_start..]
        .trim_end()
        .ends_with("#endif"));
    assert!(
        r.rewritten_source[footer_start..].starts_with("#if canImport(SwiftUI)\n// ")
            && !r.rewritten_source[footer_start..].contains("\nimport SwiftUI\n")
            && !r.rewritten_source[footer_start..].contains("\nimport UIKit\n"),
        "the footer omits bare imports so Swift 6 internal/private imports stay valid"
    );
    assert!(
        r.rewritten_source
            .find("fileprivate func _xcloomSourceTagOverlay")
            .unwrap()
            > footer_start
    );

    // `return` inside a nested closure of the body also leaves the body alone.
    let closure_return = "import SwiftUI\nstruct L: View {\n    var body: some View {\n        List(items, id: \\.self) { i in\n            return Text(i)\n        }\n    }\n}\n";
    let r = rewrite_swiftui_source_tags_line_preserving(closure_return, None).unwrap();
    assert_eq!(
        (r.rewritten_count, r.rewritten_source.as_str()),
        (0, closure_return)
    );

    // A member or label named `return` is not a return statement: the body is tagged.
    for src in [
        "import SwiftUI\nstruct F: View {\n    var body: some View {\n        TextField(\"a\", text: .constant(\"\")).submitLabel(.return)\n    }\n}\n",
        "import SwiftUI\nstruct F: View {\n    var body: some View {\n        Key(return: true)\n    }\n}\n",
    ] {
        let r = rewrite_swiftui_source_tags_line_preserving(src, None).unwrap();
        assert_eq!(r.rewritten_count, 1, "{src}");
    }

    // No top-level SwiftUI import: untouched, even with a `var body: some View` or Swift 5.7+ bare-slash regexes.
    for src in [
        "import Foundation\nstruct V: View { var body: some View { Text(\"x\") } }\n",
        "struct V: View { var body: some View { Text(\"x\") } }\n",
        "import Foundation\nstruct T { func f() { import_SwiftUI() } }\nstruct V: View { var body: some View { Text(\"x\") } }\n",
        "import Foundation\nlet re = /\\\"([^\\\"]*)\\\"/\n",
    ] {
        let r = rewrite_swiftui_source_tags_line_preserving(src, None).unwrap();
        assert_eq!((r.rewritten_count, r.rewritten_source.as_str()), (0, src), "{src}");
    }
    for src in [
        "@_exported import SwiftUI\nstruct V: View { var body: some View { Text(\"x\") } }\n",
        "@preconcurrency import SwiftUI\nstruct V: View { var body: some View { Text(\"x\") } }\n",
        "internal import SwiftUI\nstruct V: View { var body: some View { Text(\"x\") } }\n",
        "private import SwiftUI\nprivate struct V: View { var body: some View { Text(\"x\") } }\n",
    ] {
        let r = rewrite_swiftui_source_tags_line_preserving(src, None).unwrap();
        assert_eq!(r.rewritten_count, 1, "{src}");
        let fs = r.rewritten_source.find("#if canImport(SwiftUI)").unwrap();
        assert!(!r.rewritten_source[fs..].contains("\nimport SwiftUI\n"));
        assert!(!r.rewritten_source[fs..].contains("\nimport UIKit\n"));
    }
}
