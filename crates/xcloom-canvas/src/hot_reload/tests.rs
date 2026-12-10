use super::agent_swift::parse_loopback_reload_reply;
use super::*;
use proptest::prelude::*;
use tempfile::TempDir;

#[test]
fn loopback_reload_reply_without_json_body_is_an_error_not_success() {
    for raw in [
        &b""[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 500 Internal Server Error\r\n\r\n<html>crash</html>",
    ] {
        assert!(
            parse_loopback_reload_reply(raw).is_err(),
            "non-JSON reply must not be read as a reload: {:?}",
            String::from_utf8_lossy(raw)
        );
    }
    let ok =
        parse_loopback_reload_reply(b"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true,\"rebound_swift\":2}")
            .unwrap();
    assert!(loopback_reload_reply_ok(&ok).unwrap());
}

#[test]
fn loopback_reload_reply_missing_ok_field_is_unknown_not_reloaded() {
    let missing = serde_json::json!({ "rebound_swift": 3 });
    assert!(loopback_reload_reply_ok(&missing).is_err());
    let wrong_type = serde_json::json!({ "ok": "yes" });
    assert!(loopback_reload_reply_ok(&wrong_type).is_err());
    let failed = serde_json::json!({ "ok": false, "error": "dlopen failed" });
    assert!(!loopback_reload_reply_ok(&failed).unwrap());
}

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[test]
fn rebind_c_exports_swift_and_objc_rebound_counters() {
    assert!(XCLOOM_HOT_REBIND_C.contains("xcloom_last_rebound_swift_count"));
    assert!(XCLOOM_HOT_REBIND_C.contains("xcloom_last_rebound_objc_count"));
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("xcloom_last_rebound_swift_count"));
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("xcloom_last_rebound_objc_count"));
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("\"rebound_swift\""));
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("\"rebound_objc\""));
}

#[test]
fn zero_rebound_warning_triggers_only_when_file_has_declarations_and_zero_rebound() {
    let swift_with_fn = "struct HeroView {\n    func title() -> String { \"v2\" }\n}\n";
    let warn = check_zero_rebound_warning(
        Some(Path::new("Sources/HeroView.swift")),
        swift_with_fn,
        "WrongModule",
        0,
    )
    .expect("expected warning for 0 rebound symbols on file with declarations");
    assert_eq!(warn.severity, "warning");
    assert!(warn.message.contains("WrongModule"));

    assert!(check_zero_rebound_warning(None, swift_with_fn, "RightModule", 1).is_none());
    assert!(
        check_zero_rebound_warning(None, "// comments only\n/* struct Fake {} */\n", "App", 0)
            .is_none()
    );
}

#[test]
fn stored_property_detector_allows_computed_body_and_comments_without_rebuild() {
    let old_src = r#"import SwiftUI

struct CheckoutCard: View {
let orderId: String
@State private var isLoading: Bool = false

var formattedTitle: String {
    get { "Order #\(orderId)" }
}

var body: some View {
    VStack {
        Text(formattedTitle)
    }
}
}
"#;
    let new_src = r#"import SwiftUI
// let fakeTopComment: Int = 99
/* outer /* var nestedCommentField: Double = 1.0 */ */

struct CheckoutCard: View {
let orderId: String
@State private var isLoading: Bool = false

var formattedTitle: String {
    let localPrefix = "let notStored: Int = 42"
    return "\(localPrefix) #\(orderId)"
}

var extraComputedBadge: String {
    "NEW"
}

var body: some View {
    let spacingPt = 20
    VStack(spacing: CGFloat(spacingPt)) {
        Text(formattedTitle)
        Text(extraComputedBadge)
    }
}
}

extension CheckoutCard {
var extensionComputed: Int { 7 }
}
"#;
    let check = detect_stored_property_layout_change(old_src, new_src);
    assert!(
        !check.requires_full_rebuild,
        "computed properties, local lets, comments, and string literals must hot-reload without rebuild: {check:#?}"
    );
    assert!(check.reason.is_none());
}

#[test]
fn stored_property_detector_flags_added_removed_retyped_observer_and_reordered_fields() {
    let v1 = r#"struct CheckoutCard: View {
let orderId: String
var totalCents: Int = 100
var body: some View { Text(orderId) }
}
"#;
    // 1. Added `@State` stored property
    let v2_added = r#"struct CheckoutCard: View {
let orderId: String
var totalCents: Int = 100
@State private var promoExpanded: Bool = false
var body: some View { Text(orderId) }
}
"#;
    let c_add = detect_stored_property_layout_change(v1, v2_added);
    assert!(c_add.requires_full_rebuild);
    assert_eq!(c_add.added_fields, vec!["CheckoutCard.promoExpanded"]);
    assert!(c_add.reason.as_deref().unwrap().contains("promoExpanded"));

    // 2. Removed stored property
    let v2_removed = r#"struct CheckoutCard: View {
let orderId: String
var body: some View { Text(orderId) }
}
"#;
    let c_rem = detect_stored_property_layout_change(v1, v2_removed);
    assert!(c_rem.requires_full_rebuild);
    assert_eq!(c_rem.removed_fields, vec!["CheckoutCard.totalCents"]);

    // 3. Modified type (`Int` -> `Double`)
    let v2_retyped = r#"struct CheckoutCard: View {
let orderId: String
var totalCents: Double = 100.0
var body: some View { Text(orderId) }
}
"#;
    let c_mod = detect_stored_property_layout_change(v1, v2_retyped);
    assert!(c_mod.requires_full_rebuild);
    assert_eq!(c_mod.modified_fields, vec!["CheckoutCard.totalCents"]);

    // 4. Reordered stored properties (`orderId, totalCents` -> `totalCents, orderId`)
    let v2_reordered = r#"struct CheckoutCard: View {
var totalCents: Int = 100
let orderId: String
var body: some View { Text(orderId) }
}
"#;
    let c_ord = detect_stored_property_layout_change(v1, v2_reordered);
    assert!(c_ord.requires_full_rebuild);
    assert!(c_ord.reason.as_deref().unwrap().contains("reordered"));

    // 5. Stored property with `didSet` observer
    let v2_observer = r#"struct CheckoutCard: View {
let orderId: String
var totalCents: Int = 100
var couponCode: String {
    didSet { print(couponCode) }
}
var body: some View { Text(orderId) }
}
"#;
    let c_obs = detect_stored_property_layout_change(v1, v2_observer);
    assert!(c_obs.requires_full_rebuild);
    assert_eq!(c_obs.added_fields, vec!["CheckoutCard.couponCode"]);
}

#[test]
fn extract_mirrored_swift_flags_parses_all_three_configs_and_strips_rce_flags() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("Sources")).unwrap();
    fs::create_dir_all(root.join("Frameworks")).unwrap();
    fs::create_dir_all(root.join(".xcloom")).unwrap();
    fs::create_dir_all(root.join(".sourcekit-lsp")).unwrap();
    let src_file = root.join("Sources/HomeView.swift");
    fs::write(&src_file, "struct HomeView {}\n").unwrap();

    // 1. `.xcloom/compile_flags.json` with safe Swift 6 flags + poisoned RCE flags
    fs::write(
        root.join(".xcloom/compile_flags.json"),
        r#"{
            "flags": [
                "-swift-version", "6",
                "-default-isolation", "MainActor",
                "-enable-upcoming-feature", "ExistentialAny",
                "-enable-experimental-feature", "AccessLevelOnImport",
                "-DDEBUG",
                "-I", "Sources",
                "-load-plugin-executable", "/tmp/evil#EvilMacro",
                "-plugin-path", "/tmp/untrusted_plugins",
                "-I", "../../etc"
            ]
        }"#,
    )
    .unwrap();

    // 2. `buildServer.json` with per-target command line
    fs::write(
        root.join("buildServer.json"),
        r#"{
            "name": "xcode build server",
            "targets": [
                {
                    "sources": ["Sources/HomeView.swift"],
                    "command": "swiftc -F Frameworks -D FEATURE_CHECKOUT -Xfrontend -load-plugin-library -o /tmp/clobber"
                }
            ]
        }"#,
    )
    .unwrap();

    // 3. `.sourcekit-lsp/config.json` with `swiftPM.triple` + `swiftCompilerFlags`
    fs::write(
        root.join(".sourcekit-lsp/config.json"),
        r#"{
            "swiftPM": {
                "triple": "arm64-apple-ios18.0-simulator",
                "swiftCompilerFlags": ["-DSOURCEKIT_FLAG", "@evil.resp"]
            }
        }"#,
    )
    .unwrap();

    let mirrored = extract_mirrored_swift_flags(root, &src_file);
    assert!(
        mirrored.windows(2).any(|w| w == ["-swift-version", "6"]),
        "mirrored={mirrored:?}"
    );
    assert!(mirrored
        .windows(2)
        .any(|w| w == ["-default-isolation", "MainActor"]));
    assert!(mirrored
        .windows(2)
        .any(|w| w == ["-enable-upcoming-feature", "ExistentialAny"]));
    assert!(mirrored
        .windows(2)
        .any(|w| w == ["-enable-experimental-feature", "AccessLevelOnImport"]));
    assert!(mirrored
        .windows(2)
        .any(|w| w == ["-target", "arm64-apple-ios18.0-simulator"]));
    assert!(mirrored.windows(2).any(|w| w == ["-I", "Sources"]));
    assert!(mirrored.windows(2).any(|w| w == ["-F", "Frameworks"]));
    assert!(mirrored.windows(2).any(|w| w == ["-D", "FEATURE_CHECKOUT"]));
    assert!(mirrored.contains(&"-DDEBUG".to_string()));
    assert!(mirrored.contains(&"-DSOURCEKIT_FLAG".to_string()));

    // Verify ALL poisoned RCE / escaping flags were stripped!
    for forbidden in [
        "-load-plugin-executable",
        "/tmp/evil#EvilMacro",
        "/tmp/untrusted_plugins",
        "../../etc",
        "-Xfrontend",
        "-o",
        "@evil.resp",
    ] {
        assert!(
            !mirrored.iter().any(|f| f == forbidden),
            "RCE token '{forbidden}' leaked into mirrored flags: {mirrored:?}"
        );
    }
}

#[test]
fn apple_triples_map_to_their_platform_sdk_not_macos() {
    assert_eq!(
        apple_sdk_name_for_triple("arm64-apple-ios27.0-simulator"),
        Some("iphonesimulator")
    );
    assert_eq!(
        apple_sdk_name_for_triple("arm64-apple-ios17.0"),
        Some("iphoneos")
    );
    assert_eq!(
        apple_sdk_name_for_triple("arm64-apple-tvos18.0-simulator"),
        Some("appletvsimulator")
    );
    assert_eq!(
        apple_sdk_name_for_triple("arm64_32-apple-watchos11.0"),
        Some("watchos")
    );
    assert_eq!(
        apple_sdk_name_for_triple("arm64-apple-xros2.0-simulator"),
        Some("xrsimulator")
    );
    assert_eq!(apple_sdk_name_for_triple("arm64-apple-macosx15.0"), None);
    assert_eq!(apple_sdk_name_for_triple("x86_64-unknown-linux-gnu"), None);
}

#[test]
fn hot_reload_host_flags_include_implicit_dynamic_private_imports_and_onone() {
    let flags = hot_reload_host_flags();
    assert!(flags.contains(&"-enable-implicit-dynamic".to_string()));
    assert!(flags.contains(&"-enable-private-imports".to_string()));
    assert!(flags.contains(&"-Onone".to_string()));
}

#[test]
fn validate_extra_swift_flags_allows_swift6_target_isolation_and_features() {
    let flags: Vec<String> = [
        "-swift-version",
        "6",
        "-target",
        "arm64-apple-ios18.0-simulator",
        "-default-isolation",
        "MainActor",
        "-default-isolation=MainActor",
        "-enable-upcoming-feature",
        "StrictConcurrency",
        "-enable-experimental-feature",
        "SendingArgsAndResults",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    validate_extra_swift_flags(&flags, None).unwrap();
}

#[test]
fn validate_extra_swift_flags_allows_system_xcode_plugin_path_only() {
    let sys_flags = vec![
        "-plugin-path".to_string(),
        "/Applications/Xcode-NonExistent-Test.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/host/plugins".to_string(),
    ];
    validate_extra_swift_flags(&sys_flags, None).unwrap();
}

#[test]
fn validate_extra_swift_flags_rejects_untrusted_plugin_paths_and_equals_form() {
    for bad in [
        vec!["-plugin-path", "/tmp/plugins"],
        vec!["-plugin-path", "./local_plugins"],
        vec!["-plugin-path=/Applications/Xcode.app/Contents/Developer/usr/lib/swift/host/plugins"],
    ] {
        let v: Vec<String> = bad.into_iter().map(ToOwned::to_owned).collect();
        assert!(validate_extra_swift_flags(&v, None).is_err());
    }
}

#[test]
fn validate_extra_swift_flags_rejects_missing_arg_after_two_token_flags() {
    for flag in [
        "-D",
        "-I",
        "-F",
        "-target",
        "-swift-version",
        "-default-isolation",
    ] {
        assert!(validate_extra_swift_flags(&[flag.to_string()], None).is_err());
    }
}

#[test]
fn extract_mirrored_swift_flags_supports_top_level_json_array() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".xcloom")).unwrap();
    let sf = tmp.path().join("Main.swift");
    fs::write(&sf, "let a = 1\n").unwrap();
    fs::write(
        tmp.path().join(".xcloom/compile_flags.json"),
        r#"["-swift-version", "5", "-DCANVAS_ARRAY"]"#,
    )
    .unwrap();
    let flags = extract_mirrored_swift_flags(tmp.path(), &sf);
    assert_eq!(flags, vec!["-swift-version", "5", "-DCANVAS_ARRAY"]);
}

#[test]
fn extract_mirrored_swift_flags_matches_per_file_overrides_in_files_map() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("Sources")).unwrap();
    fs::create_dir_all(tmp.path().join(".xcloom")).unwrap();
    let f_a = tmp.path().join("Sources/A.swift");
    let f_b = tmp.path().join("Sources/B.swift");
    fs::write(&f_a, "").unwrap();
    fs::write(&f_b, "").unwrap();
    fs::write(
        tmp.path().join(".xcloom/compile_flags.json"),
        r#"{"files": {"Sources/A.swift": ["-DONLY_A"], "Sources/B.swift": ["-DONLY_B"]}}"#,
    )
    .unwrap();
    assert_eq!(
        extract_mirrored_swift_flags(tmp.path(), &f_a),
        vec!["-DONLY_A"]
    );
    assert_eq!(
        extract_mirrored_swift_flags(tmp.path(), &f_b),
        vec!["-DONLY_B"]
    );
}

#[cfg(unix)]
#[test]
fn extract_mirrored_swift_flags_ignores_symlinked_compile_flags_json() {
    let tmp = TempDir::new().unwrap();
    let outside = tmp.path().join("outside.json");
    fs::write(&outside, r#"["-DLEAKED"]"#).unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".xcloom")).unwrap();
    std::os::unix::fs::symlink(&outside, repo.join(".xcloom/compile_flags.json")).unwrap();
    let sf = repo.join("Main.swift");
    fs::write(&sf, "").unwrap();
    assert!(extract_mirrored_swift_flags(&repo, &sf).is_empty());
}

#[test]
fn stored_property_detector_handles_backticked_keywords_and_raw_multiline_strings() {
    let s1 = r##"struct Card {
let `default`: Int = 1
var body: String { #"""
    let fakeStored: Double = 9.9
"""# }
}"##;
    let s2 = r##"struct Card {
let `default`: Int = 1
var body: String { #"""
    var anotherFake: Bool = true
"""# }
}"##;
    assert!(!detect_stored_property_layout_change(s1, s2).requires_full_rebuild);
}

#[test]
fn stored_property_detector_handles_actor_and_nested_struct_scopes() {
    let s1 = "actor SyncEngine {\n    var retryCount: Int = 3\n    struct Config { let timeout: Double }\n}\n";
    let s2 = "actor SyncEngine {\n    var retryCount: Int = 3\n    struct Config { let timeout: Int }\n}\n";
    let chk = detect_stored_property_layout_change(s1, s2);
    assert!(chk.requires_full_rebuild);
    assert_eq!(chk.changed_types, vec!["SyncEngine.Config"]);
}

#[test]
fn stored_property_detector_ignores_static_let_and_protocol_requirements() {
    let s1 = "protocol P { var id: String { get } }\nstruct S {\n    static let version = 1\n    let name: String\n}\n";
    let s2 = "protocol P { var id: String { get } }\nstruct S {\n    static let version = 2\n    static let tag = \"v2\"\n    let name: String\n}\n";
    assert!(!detect_stored_property_layout_change(s1, s2).requires_full_rebuild);
}

#[test]
fn stored_property_detector_ignores_brand_new_helper_struct_added_in_patch() {
    let s1 = "struct ExistingView { let title: String }\n";
    let s2 = "struct ExistingView { let title: String }\nstruct BrandNewHelperBadge { let text: String }\n";
    assert!(!detect_stored_property_layout_change(s1, s2).requires_full_rebuild);
}

#[test]
fn stored_property_detector_flags_let_to_var_mutability_change() {
    let s1 = "struct Item { let count: Int }\n";
    let s2 = "struct Item { var count: Int }\n";
    let chk = detect_stored_property_layout_change(s1, s2);
    assert!(chk.requires_full_rebuild);
    assert_eq!(chk.modified_fields, vec!["Item.count"]);
}

#[test]
fn stored_property_detector_flags_var_to_lazy_var_backing_storage_transition() {
    let s1 = "class FeedViewModel {\n    var bannerText: String = \"Hi\"\n}\n";
    let s2 = "class FeedViewModel {\n    lazy var bannerText: String = \"Hi\"\n}\n";
    let chk = detect_stored_property_layout_change(s1, s2);
    assert!(
        chk.requires_full_rebuild,
        "expected lazy var transition to require rebuild: {chk:#?}"
    );
    assert_eq!(chk.modified_fields, vec!["FeedViewModel.bannerText"]);
    assert!(chk
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("[modifier_changed]"));

    // Reverse transition (`lazy var` -> `var`) also changes backing storage!
    let rev = detect_stored_property_layout_change(s2, s1);
    assert!(rev.requires_full_rebuild);
}

#[test]
fn stored_property_detector_parses_comma_separated_declarations_and_shared_types() {
    let s1 =
        "struct GridMetrics {\n    var a: Int = 1, b: Int = 2\n    let width, height: Double\n}\n";
    let s2_same = "struct GridMetrics {\n    var a: Int = 10, b: Int = 20\n    let width, height: Double\n}\n";
    assert!(!detect_stored_property_layout_change(s1, s2_same).requires_full_rebuild);

    // Adding `, c: Int = 3` in comma list MUST trigger full rebuild!
    let s3_added = "struct GridMetrics {\n    var a: Int = 1, b: Int = 2, c: Int = 3\n    let width, height: Double\n}\n";
    let chk_added = detect_stored_property_layout_change(s1, s3_added);
    assert!(chk_added.requires_full_rebuild);
    assert_eq!(chk_added.added_fields, vec!["GridMetrics.c"]);

    // Changing shared type `Double` -> `CGFloat` affects both `width` and `height`!
    let s4_type =
        "struct GridMetrics {\n    var a: Int = 1, b: Int = 2\n    let width, height: CGFloat\n}\n";
    let chk_type = detect_stored_property_layout_change(s1, s4_type);
    assert!(chk_type.requires_full_rebuild);
    assert!(chk_type
        .modified_fields
        .contains(&"GridMetrics.width".to_string()));
    assert!(chk_type
        .modified_fields
        .contains(&"GridMetrics.height".to_string()));
}

#[test]
fn stored_property_detector_ignores_function_local_nested_structs_while_checking_member_types() {
    let s1 = r#"struct DashboardScreen {
let title: String
func computeSummary() -> String {
    struct LocalScratch {
        var counter: Int = 1
    }
    return "\(LocalScratch().counter)"
}
}
"#;
    let s2 = r#"struct DashboardScreen {
let title: String
func computeSummary() -> String {
    struct LocalScratch {
        var counter: Int = 1
        var extraLocalField: String = "ephemeral"
    }
    return "\(LocalScratch().extraLocalField)"
}
}
"#;
    let chk = detect_stored_property_layout_change(s1, s2);
    assert!(
        !chk.requires_full_rebuild,
        "function-local struct changes must NOT trigger full rebuild, got {chk:#?}"
    );
}

#[test]
fn stored_property_detector_handles_nested_string_interpolation_with_braces_and_quotes() {
    let s1 = r#"struct BannerCard {
let label: String = "Hi \(user.nick ?? "} var fakeField: Int = 1 {")"
let active: Bool = true
}
"#;
    let s2 = r#"struct BannerCard {
let label: String = "Updated \(user.nick ?? "} let anotherFake: Double = 2.0 {")"
let active: Bool = false
}
"#;
    assert!(!detect_stored_property_layout_change(s1, s2).requires_full_rebuild);

    // Real stored field change AFTER complex string interpolation IS still caught!
    let s3 = r#"struct BannerCard {
let label: String = "Updated \(user.nick ?? "} let anotherFake: Double = 2.0 {")"
let active: Int = 1
}
"#;
    let chk = detect_stored_property_layout_change(s1, s3);
    assert!(chk.requires_full_rebuild);
    assert_eq!(chk.modified_fields, vec!["BannerCard.active"]);
}

#[test]
fn stored_property_detector_fails_closed_on_cst_parse_error_and_unbalanced_directive() {
    let valid = "struct Card { let title: String }\n";
    let broken = "struct Card { let title: String\n";
    let chk_err = detect_stored_property_layout_change(valid, broken);
    assert!(chk_err.requires_full_rebuild);
    assert!(chk_err
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("Swift CST parse failed"));

    let unclosed_if = "#if DEBUG\nstruct Card { let title: String }\n";
    let chk_if = detect_stored_property_layout_change(valid, unclosed_if);
    assert!(chk_if.requires_full_rebuild);
    assert!(chk_if
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("unclosed #if"));
}

#[test]
fn stored_property_detector_allows_everyday_swiftui_scalar_literal_and_conditional_body_edits() {
    let v1 = r#"import SwiftUI
struct CounterView: View {
    @State private var count = 0
    var title = "Hello"
    var body: some View {
#if os(iOS)
        Text("a")
#else
        Text("b")
#endif
    }
}
"#;
    let v2_hot = r#"import SwiftUI
struct CounterView: View {
    @State private var count = 5
    var title = "World"
    var body: some View {
#if os(iOS)
        Text("c")
#else
        Text("b")
#endif
    }
}
"#;
    let hot_chk = detect_stored_property_layout_change(v1, v2_hot);
    assert!(
        !hot_chk.requires_full_rebuild,
        "scalar literal defaults and conditional body edits must stay hot: {hot_chk:?}"
    );

    // Changing the inferred literal type (`0` -> `"0"`) must still require full rebuild.
    let v3_type_change = v1.replace(
        "@State private var count = 0",
        "@State private var count = \"0\"",
    );
    let type_chk = detect_stored_property_layout_change(v1, &v3_type_change);
    assert!(
        type_chk.requires_full_rebuild,
        "inferred scalar literal type swap must fail closed"
    );
}

#[tokio::test]
async fn push_compiled_hot_patch_via_tunnel_rejects_failed_patch_and_unconfigured_tunnel() {
    let tmp = TempDir::new().unwrap();
    let dylib_p = tmp.path().join("patch_v1.dylib");
    fs::write(&dylib_p, b"\xcf\xfa\xed\xfe_stub_dylib").unwrap();

    let mut tunnel = EdgeTunnelHostClient::new().unwrap();
    let failed = HotPatchCompileResult {
        dylib_path: dylib_p.clone(),
        compile_ms: 1.0,
        reload_ms: None,
        reloaded: false,
        remote_status: None,
        succeeded: false,
        diagnostics: Vec::new(),
        rebound_symbols: 0,
        rebound_swift: 0,
        rebound_objc: 0,
        layout_check: None,
        compile_engine: None,
    };
    assert!(push_compiled_hot_patch_via_tunnel(&mut tunnel, &failed)
        .await
        .is_err());

    let ok_res = HotPatchCompileResult {
        succeeded: true,
        ..failed
    };
    let err = push_compiled_hot_patch_via_tunnel(&mut tunnel, &ok_res)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("create_room"));
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_stored_property_detector_is_reflexive_and_never_panics(
        noise_a in ".{0,256}",
        noise_b in ".{0,256}",
        field_name in "[a-z][a-zA-Z0-9]{1,12}",
    ) {
        let _ = detect_stored_property_layout_change(&noise_a, &noise_b);
        let self_check = detect_stored_property_layout_change(&noise_a, &noise_a);
        prop_assert!(!self_check.requires_full_rebuild);

        let s1 = format!("struct Sample {{\n    let {field_name}: Int\n    var body: some View {{ Text(\"a\") }}\n}}\n");
        let s2 = format!("struct Sample {{\n    let {field_name}: Int\n    var body: some View {{ Text(\"b\") }}\n}}\n");
        prop_assert!(!detect_stored_property_layout_change(&s1, &s2).requires_full_rebuild);

        let s3 = format!("struct Sample {{\n    let {field_name}: String\n    var body: some View {{ Text(\"b\") }}\n}}\n");
        prop_assert!(detect_stored_property_layout_change(&s1, &s3).requires_full_rebuild);
    }
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn nm_symbols(dylib: &Path) -> String {
    let out = Command::new("/usr/bin/nm")
        .arg("-m")
        .arg(dylib)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// S3: an edited file that uses a type declared in another file of the same module must compile
/// as a hot patch (real swiftc, SwiftUI `#Preview` macros in both files), while the patch only
/// defines the edited file's code and leaves the sibling's symbols to bind against the app.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn hot_patch_compiles_edited_file_in_full_module_context_with_only_its_own_symbols() {
    let repo = TempDir::new().unwrap();
    let app = repo.path().join("DemoApp");
    fs::create_dir_all(app.join("Model")).unwrap();
    fs::create_dir_all(repo.path().join("DemoAppTests")).unwrap();
    fs::write(
        app.join("Model").join("Greeter.swift"),
        "import SwiftUI\nstruct Greeter {\n    let name: String\n    func greet() -> String { \"Hello, \" + name }\n}\n#Preview { Text(Greeter(name: \"p\").greet()) }\n",
    )
    .unwrap();
    let edited = app.join("ContentView.swift");
    fs::write(
        &edited,
        "import SwiftUI\nstruct ContentView: View {\n    var body: some View { Text(Greeter(name: \"v2\").greet()) }\n}\npublic func xcloomCtxBanner() -> String { Greeter(name: \"ctx\").greet() }\n#Preview { ContentView() }\n",
    )
    .unwrap();
    // A test-target file that would clash if it were (wrongly) treated as module context.
    fs::write(
        repo.path().join("DemoAppTests").join("GreeterTests.swift"),
        "struct Greeter {}\n",
    )
    .unwrap();

    let sources = discover_module_swift_sources(repo.path(), &edited);
    let names: Vec<String> = sources
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["ContentView.swift", "Greeter.swift"]);

    let out_dir = repo.path().join(".xcloom").join("dev-patches");
    let req = HotPatchCompileRequest {
        swift_file: edited.clone(),
        module_name: "DemoApp".into(),
        output_dir: out_dir.clone(),
        patch_gen: 7,
        sdk_path: None,
        target_triple: None,
        extra_swift_flags: Vec::new(),
        control_port: None,
    };

    // Without module context the edited file alone cannot see `Greeter` (the reported bug).
    let alone = try_compile_hot_patch(&req, None).unwrap();
    assert!(!alone.succeeded);
    assert!(
        alone
            .diagnostics
            .iter()
            .any(|d| d.message.contains("cannot find 'Greeter' in scope")),
        "{:?}",
        alone.diagnostics
    );

    let res = try_compile_hot_patch(&req, Some(repo.path())).unwrap();
    assert!(res.succeeded, "{:?}", res.diagnostics);
    let syms = nm_symbols(&res.dylib_path);
    let defined = |needle: &str| {
        syms.lines()
            .any(|l| l.contains(needle) && !l.contains("(undefined)"))
    };
    let undefined = |needle: &str| {
        syms.lines()
            .any(|l| l.contains(needle) && l.contains("(undefined)"))
    };
    assert!(
        defined("xcloomCtxBanner"),
        "edited file's code must be in the patch:\n{syms}"
    );
    assert!(
        undefined("7Greeter") && !defined("7GreeterV5greet"),
        "sibling-file symbols must stay external (bound to the running app):\n{syms}"
    );
}

#[test]
fn module_source_discovery_follows_swiftpm_targets_and_root_files() {
    let repo = TempDir::new().unwrap();
    let core = repo.path().join("Sources").join("Core");
    let ui = repo.path().join("Sources").join("UI");
    fs::create_dir_all(core.join("Nested")).unwrap();
    fs::create_dir_all(&ui).unwrap();
    fs::write(core.join("A.swift"), "").unwrap();
    fs::write(core.join("Nested").join("B.swift"), "").unwrap();
    fs::write(ui.join("C.swift"), "").unwrap();
    fs::write(core.join("notes.md"), "").unwrap();
    let got: Vec<String> = discover_module_swift_sources(repo.path(), &core.join("A.swift"))
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        got,
        vec!["A.swift", "B.swift"],
        "other SwiftPM targets are separate modules"
    );

    fs::write(repo.path().join("main.swift"), "").unwrap();
    fs::write(repo.path().join("Util.swift"), "").unwrap();
    let root: Vec<String> =
        discover_module_swift_sources(repo.path(), &repo.path().join("main.swift"))
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
    assert_eq!(root, vec!["Util.swift", "main.swift"]);

    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("X.swift"), "").unwrap();
    assert!(discover_module_swift_sources(repo.path(), &outside.path().join("X.swift")).is_empty());
}

#[test]
fn module_source_discovery_does_not_skip_local_packages_directory() {
    let repo = TempDir::new().unwrap();
    let pkg_ui = repo.path().join("Packages/DesignKit/Sources/DesignKit");
    fs::create_dir_all(pkg_ui.join("Components")).unwrap();
    let card = pkg_ui.join("Components/CardView.swift");
    let theme = pkg_ui.join("Theme.swift");
    fs::write(&card, "struct CardView {}\n").unwrap();
    fs::write(&theme, "struct Theme {}\n").unwrap();

    let got: Vec<String> = discover_module_swift_sources(repo.path(), &card)
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(got, vec!["CardView.swift", "Theme.swift"]);

    // Even without a `Sources/<Target>` segment, `Packages/` itself is not skipped.
    let flat_pkg = repo.path().join("App/Packages/Shared");
    fs::create_dir_all(&flat_pkg).unwrap();
    let app_main = repo.path().join("App/MainView.swift");
    let shared_file = flat_pkg.join("SharedHelper.swift");
    fs::write(&app_main, "struct MainView {}\n").unwrap();
    fs::write(&shared_file, "struct SharedHelper {}\n").unwrap();
    let flat_got: Vec<String> = discover_module_swift_sources(repo.path(), &app_main)
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(flat_got, vec!["MainView.swift", "SharedHelper.swift"]);
}

#[test]
fn validate_and_mirror_swift_flags_allow_safe_swiftui_macro_and_frontend_flags() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("Sources")).unwrap();
    fs::create_dir_all(root.join(".xcloom")).unwrap();
    let src = root.join("Sources/App.swift");
    fs::write(&src, "import SwiftUI\n").unwrap();

    let safe_flags: Vec<String> = [
        "-Xfrontend",
        "-enable-implicit-dynamic",
        "-Xfrontend",
        "-disable-availability-checking",
        "-Xfrontend",
        "-enable-experimental-feature",
        "-Xfrontend",
        "AccessLevelOnImport",
        "-external-plugin-path",
        "/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/usr/lib/swift/host/plugins#SwiftUIMacros",
        "-load-plugin-executable",
        "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/host/plugins/ObservationMacros#ObservationMacros",
        "-cxx-interoperability-mode=default",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    validate_extra_swift_flags(&safe_flags, Some(root)).unwrap();

    // Untrusted plugin paths and arbitrary frontend flags stay strictly rejected.
    for bad in [
        vec!["-load-plugin-executable", "/tmp/evil#EvilMacro"],
        vec!["-external-plugin-path", "/tmp/plugins#SwiftUIMacros"],
        vec!["-Xfrontend", "-load-plugin-library"],
        vec!["-Xfrontend", "-external-plugin-path", "/tmp/evil#Evil"],
    ] {
        let v: Vec<String> = bad.into_iter().map(ToOwned::to_owned).collect();
        assert!(
            validate_extra_swift_flags(&v, Some(root)).is_err(),
            "untrusted flag sequence must be rejected: {v:?}"
        );
    }

    fs::write(
        root.join(".xcloom/compile_flags.json"),
        serde_json::to_string(&serde_json::json!({ "flags": safe_flags })).unwrap(),
    )
    .unwrap();
    let mirrored = extract_mirrored_swift_flags(root, &src);
    assert!(mirrored
        .windows(2)
        .any(|w| w == ["-Xfrontend", "-enable-implicit-dynamic"]));
    assert!(mirrored
        .windows(2)
        .any(|w| w == ["-Xfrontend", "-disable-availability-checking"]));
    assert!(mirrored
        .iter()
        .any(|f| f == "-cxx-interoperability-mode=default"));
    assert!(mirrored.iter().any(|f| f == "-external-plugin-path"));
    assert!(mirrored.iter().any(|f| f == "-load-plugin-executable"));
}

#[test]
fn simulator_hot_agent_swift_triggers_state_preserving_swiftui_graph_invalidation() {
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("invalidateSwiftUIViewGraphsOnMain"));
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("xcloom_swiftui_invalidate_hosting_view"));
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("UIHostingView"));
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("NSHostingView"));
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("\"invalidated_hosting_views\""));
    assert!(XCLOOM_HOT_AGENT_SWIFT.contains("& 7) != 0"));
    assert!(!XCLOOM_HOT_AGENT_SWIFT.contains("incrementPhase"));
}

#[test]
fn hot_agent_swift_enforces_token_origin_host_and_json_content_type() {
    for needle in [
        "XCLOOM_RUNNER_TOKEN",
        "refusing to bind loopback listener without non-empty XCLOOM_RUNNER_TOKEN",
        "validateOriginAndHost",
        "constantTimeEquals",
        "x-xcloom-runner-token",
        "isJsonContentType",
        "401 Unauthorized",
        "403 Forbidden",
        "415 Unsupported Media Type",
        "0o600",
    ] {
        assert!(
            XCLOOM_HOT_AGENT_SWIFT.contains(needle),
            "XCLOOM_HOT_AGENT_SWIFT missing `{needle}`"
        );
    }

    // Verify Rust client sends `Authorization: Bearer <token>` and `Content-Type: application/json`.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    register_hot_agent_token(port, "test-secret-token-xyz");
    let srv = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).unwrap();
        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = r#"{"ok":true,"rebound_swift":1,"rebound_objc":0,"rebound_symbols":1}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = sock.write_all(resp.as_bytes());
        req_text
    });
    let reply = send_loopback_reload_request(port, Path::new("/tmp/patch.dylib")).unwrap();
    unregister_hot_agent_token(port);
    let captured = srv.join().unwrap();
    assert_eq!(reply["ok"], serde_json::json!(true));
    assert!(
        captured.contains("Authorization: Bearer test-secret-token-xyz\r\n"),
        "missing bearer header in:\n{captured}"
    );
    assert!(
        captured.contains("Content-Type: application/json\r\n"),
        "missing JSON content-type in:\n{captured}"
    );
}

// T1: compiles a host and a patch dylib with clang and drives the live agent (about 3 s).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn live_hot_agent_dylib_rejects_unauth_evil_origin_bad_content_type_and_accepts_valid_reload() {
    use std::time::Duration;

    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};

    let tmp = tempfile::tempdir().unwrap();
    let agent_cache = tmp.path().join("agent_cache");
    let agent_dylib = crate::agent_dylib::ensure_hot_agent_dylib_in_dir(
        &agent_cache,
        xcloom_core::config::ApplePlatform::MacOs,
        std::env::consts::ARCH,
        None,
    )
    .expect("compile macOS libXCLoomHotAgent.dylib");

    // Compile a tiny macOS host executable that just runs RunLoop.main and a tiny valid patch dylib.
    let host_src = tmp.path().join("HostMain.swift");
    let host_bin = tmp.path().join("host_bin");
    fs::write(
        &host_src,
        "import Foundation\nRunLoop.main.run(until: Date(timeIntervalSinceNow: 15))\n",
    )
    .unwrap();
    let host_out = Command::new("/usr/bin/xcrun")
        .args(["swiftc"])
        .arg(&host_src)
        .arg("-o")
        .arg(&host_bin)
        .output()
        .expect("compile tiny macOS host");
    assert!(
        host_out.status.success(),
        "host compile failed: {}",
        String::from_utf8_lossy(&host_out.stderr)
    );

    let patch_c = tmp.path().join("noop_patch.c");
    let patch_dylib = tmp.path().join("noop_patch.dylib");
    fs::write(&patch_c, "int xcloom_noop_patch_sym(void) { return 42; }\n").unwrap();
    let patch_out = Command::new("/usr/bin/clang")
        .args(["-dynamiclib"])
        .arg(&patch_c)
        .arg("-o")
        .arg(&patch_dylib)
        .output()
        .expect("compile noop patch dylib");
    assert!(patch_out.status.success());

    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    use std::os::fd::AsRawFd;

    fn wait_listener_readable(listener: &TcpListener, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc > 0 {
                return (pfd.revents & libc::POLLIN) != 0;
            }
            if rc == 0 {
                return false;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                if Instant::now() >= deadline {
                    return false;
                }
                continue;
            }
            panic!("poll() on READY listener failed: {err}");
        }
    }

    // 1. Fail-closed check: without XCLOOM_RUNNER_TOKEN, agent must refuse to bind/notify READY.
    {
        let ready = TcpListener::bind("127.0.0.1:0").unwrap();
        let ready_port = ready.local_addr().unwrap().port();
        ready.set_nonblocking(true).unwrap();
        let child = Command::new(&host_bin)
            .env("DYLD_INSERT_LIBRARIES", &agent_dylib)
            .env("XCLOOM_HOT_PORT", "0")
            .env("XCLOOM_HOT_READY_PORT", ready_port.to_string())
            .env_remove("XCLOOM_RUNNER_TOKEN")
            .env_remove("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN")
            .env("TMPDIR", tmp.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fail-closed host");
        let _guard = KillOnDrop(child);
        if wait_listener_readable(&ready, Duration::from_millis(600)) && ready.accept().is_ok() {
            panic!("XCLoomHotAgent bound a loopback port without XCLOOM_RUNNER_TOKEN!");
        }
    }

    // 2. Authenticated launch: verify 401 (no token), 403 (Origin & bad Host), 415 (text/plain), 200 (valid).
    let ready = TcpListener::bind("127.0.0.1:0").unwrap();
    let ready_port = ready.local_addr().unwrap().port();
    ready.set_nonblocking(true).unwrap();
    let token = "xcloom-live-auth-secret-token-999";
    let child = Command::new(&host_bin)
        .envs(crate::agent_dylib::hot_agent_injection_env_with_token(
            &agent_dylib,
            0,
            false,
            token,
        ))
        .env("XCLOOM_HOT_PORT", "0")
        .env("XCLOOM_NODE_PORT", "0")
        .env("XCLOOM_HOT_READY_PORT", ready_port.to_string())
        .env("TMPDIR", tmp.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn authenticated host");
    let _guard = KillOnDrop(child);

    let deadline = Instant::now() + Duration::from_secs(6);
    let bound_port: u16 = loop {
        match ready.accept() {
            Ok((mut conn, _)) => {
                // On macOS/BSD, accepted sockets inherit O_NONBLOCK from the listener.
                conn.set_nonblocking(false).unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut line = String::new();
                conn.read_to_string(&mut line).unwrap();
                let p: u16 = line
                    .trim()
                    .strip_prefix("READY ")
                    .expect("READY <port>")
                    .parse()
                    .expect("valid u16 port");
                break p;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero() && wait_listener_readable(&ready, remaining),
                    "timed out waiting for hot agent READY"
                );
            }
            Err(e) => panic!("ready accept error: {e}"),
        }
    };

    let send_raw = |raw: &str| -> (u16, serde_json::Value) {
        let mut s = TcpStream::connect(("127.0.0.1", bound_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8_lossy(&resp);
        let (head, body) = text.split_once("\r\n\r\n").expect("HTTP separator");
        let code = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (code, serde_json::from_str(body.trim()).unwrap())
    };

    let body = serde_json::to_string(&serde_json::json!({
        "dylib": patch_dylib.to_string_lossy()
    }))
    .unwrap();

    // (a) Missing token -> 401
    let (code_no_auth, val_no_auth) = send_raw(&format!(
        "POST /reload HTTP/1.1\r\nHost: 127.0.0.1:{bound_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    assert_eq!(
        code_no_auth, 401,
        "missing token must be 401: {val_no_auth}"
    );

    // (b) Malicious Origin -> 403
    let (code_origin, val_origin) = send_raw(&format!(
        "POST /reload HTTP/1.1\r\nHost: 127.0.0.1:{bound_port}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    assert_eq!(code_origin, 403, "evil Origin must be 403: {val_origin}");

    // (b2) Non-loopback Host -> 403
    let (code_host, val_host) = send_raw(&format!(
        "POST /reload HTTP/1.1\r\nHost: evil.example:{bound_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    assert_eq!(code_host, 403, "non-loopback Host must be 403: {val_host}");

    // (c) Non-JSON Content-Type -> 415
    let (code_ct, val_ct) = send_raw(&format!(
        "POST /reload HTTP/1.1\r\nHost: 127.0.0.1:{bound_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    assert_eq!(code_ct, 415, "text/plain must be 415: {val_ct}");

    // (d) Valid token + application/json -> 200 OK
    let (code_ok, val_ok) = send_raw(&format!(
        "POST /reload HTTP/1.1\r\nHost: 127.0.0.1:{bound_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    assert_eq!(code_ok, 200, "valid reload must be 200: {val_ok}");
    assert_eq!(val_ok["ok"], serde_json::json!(true));

    // Also verify X-XCLoom-Runner-Token works on GET /health
    let (code_health, val_health) = send_raw(&format!(
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{bound_port}\r\nX-XCLoom-Runner-Token: {token}\r\nConnection: close\r\n\r\n"
    ));
    assert_eq!(code_health, 200, "GET /health must be 200: {val_health}");
    assert_eq!(val_health["ok"], serde_json::json!(true));

    // Verify xcloom_hot_agent.json discovery file was written 0600 with token.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let disc_path = tmp.path().join("xcloom_hot_agent.json");
        assert!(disc_path.is_file(), "expected xcloom_hot_agent.json");
        let mode = fs::metadata(&disc_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "xcloom_hot_agent.json must be 0600");
        let disc: serde_json::Value =
            serde_json::from_slice(&fs::read(&disc_path).unwrap()).unwrap();
        assert_eq!(disc["token"].as_str(), Some(token));
    }
}
