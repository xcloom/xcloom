//! T1 oracle: hot patches that change the underlying type of a cross-file opaque result type.
//!
//! File A (`Card.swift`) declares `some View` and `some Equatable` helpers; File B (`Use.swift`)
//! calls them. Only File A is edited between patches. A patch replaces a function through its
//! dynamic-replacement `TX` slot, but File B gets the metadata of the opaque result through the
//! baseline's opaque type descriptor accessor (`QOMg` reading `QOMk`), which the hot rebinder
//! never touches. So when a patch changes the underlying type of `some P`, File B keeps sizing
//! and copying the returned value with the old type's metadata while the patched function
//! writes the new, larger type.
//!
//! File A also has a `fileprivate` helper. A baseline built without `-enable-private-imports`
//! (the Direct Engine's) gives it a non-external `TX` slot, which the rebinder rebinds, and no
//! `QOMk`. A closure File A created before the patch (`secretProbe`, a global initialized on
//! first use) keeps running its baseline body, which sizes the helper's result with the
//! baseline descriptor.
//!
//! - `cross_file_opaque_hot_patches_through_the_direct_pipeline` builds a hot-ready macOS 14.0 app
//!   with the Direct Engine, then patches File A three times with `build_direct_hot_dylib` and
//!   runs the app binary with each patch `dlopen`ed (the patch's constructor rebinds the slots):
//!   a changed `some View` (SwiftUI's `View` erases to `AnyView` on deployment targets `< 26.0`
//!   under `-enable-implicit-dynamic`) and a body-only `some Equatable` edit must apply in process
//!   (the baseline closure reaches the patched `fileprivate` helper); a changed `some Equatable`
//!   underlying type, public or `fileprivate`, must be rejected (`requires_full_rebuild`,
//!   `XCLOOM-HOT-ABI-CHANGED`).
//! - `dual_deployment_target_view_erasure_referee` verifies against real `swiftc -emit-sil
//!   -enable-implicit-dynamic` across both `< 26.0` (`ios18.0-simulator`, `macosx15.0` ->
//!   `AnyView`) and `>= 26.0` (`ios26.0-simulator`, `macosx26.0` -> `DebugReplaceableView`) that
//!   two different `some View` bodies erase to the identical underlying type without any source
//!   rewriting.
//! - `cross_file_opaque_hot_patches_macos26_debug_replaceable_view` verifies the same Direct Engine
//!   in-process `some View` hot-patch on `deploymentTarget: "26.0"` (`DebugReplaceableView`).
//! - `swift_opaque_type_erasure_binary_drift_guard_across_ios17_and_ios26` compiles real
//!   Mach-O `.o` objects across both `< 26.0` (`ios17.0-simulator` -> `AnyView`) and `>= 26.0`
//!   (`ios26.0-simulator` -> `DebugReplaceableView`) in three distinct non-vacuous modes:
//!   (1) control with no erasure flags (asserting `some View` does NOT erase),
//!   (2) ONLY `-enable-experimental-feature OpaqueTypeErasure` (proving Xcode's
//!   `SWIFT_ENABLE_OPAQUE_TYPE_ERASURE=YES` alone erases `some View`), and
//!   (3) ONLY `-Xfrontend -enable-implicit-dynamic` (proving `some View` erases while
//!   non-`@_typeEraser` `some Equatable` retains `QOMk`/`TX`/`QOMQ` metadata caught by
//!   `hot_layout_opaque.rs`).
//! - `multi_patch_abi_overlay_blocks_mutating_type_introduced_in_patch_1` verifies end-to-end
//!   through `build_macos_direct` + `build_direct_hot_dylib` that a brand-new class and opaque
//!   declaration introduced in Patch 1 are recorded in the target's accepted patch ABI overlay
//!   (honoring `defer_index_additions` + `commit_hot_index_additions`) so Patch 2 cannot mutate
//!   their stored layout or opaque underlying type.
//! - `unguarded_opaque_type_change_overflows_the_caller` and
//!   `unguarded_fileprivate_opaque_type_change_overflows_the_closure` apply the rejected edits
//!   anyway, built with AddressSanitizer and linked with the same rebinder, and assert ASan
//!   reports the overflow in the patched function, so each rejection guards a real
//!   memory-safety bug.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use object::{Object, ObjectSymbol};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_safe::read_bounded_regular_bytes;
use xcloom_core::process_guard::output_within;
use xcloom_direct::direct_macos::hot_layout_binary::{
    diff_swift_binary_abi, extract_swift_binary_abi, resolve_app_bundle_executable,
    BinaryLayoutChange, OpaqueSubstitutions,
};
use xcloom_direct::{
    build_direct_hot_dylib, build_macos_direct, commit_hot_index_additions, DirectHotIndex,
    DirectHotPatchOptions, HotRunControl, LinuxProjectKind, MacosDirectBuildOptions,
};
use xcloom_sign::SigningMaterial;

const PATCH_ENV: &str = "XCLOOM_ORACLE_PATCH";

const TRIPLE: &str = if cfg!(target_arch = "x86_64") {
    "x86_64-apple-macos14.0"
} else {
    "arm64-apple-macos14.0"
};

/// The helper bodies of File A.
#[derive(Clone, Copy)]
struct Card<'a> {
    card: &'a str,
    made: &'a str,
    token: &'a str,
    secret: &'a str,
    marker: u32,
}

const BASE: Card<'static> = Card {
    card: "padding(4)",
    made: "Text(\"card\")",
    token: "Payload(a: 7)",
    secret: "Payload(a: 5)",
    marker: 1,
};

/// File A with the given helper bodies.
fn card_swift(c: Card<'_>) -> String {
    let Card {
        card,
        made,
        token,
        secret,
        marker,
    } = c;
    format!(
        r#"import SwiftUI

public extension View {{
    func cardStyle() -> some View {{
        {card}
    }}
}}

public func makeCard() -> some View {{
    {made}
}}

public struct Payload: Equatable {{
    public var a: Int
    public init(a: Int) {{ self.a = a }}
}}

public struct BigPayload: Equatable {{
    public var words: (Int, Int, Int, Int, Int, Int, Int, Int) = (1, 2, 3, 4, 5, 6, 7, 8)
    public init() {{}}
    public static func == (l: BigPayload, r: BigPayload) -> Bool {{ l.words.0 == r.words.0 }}
}}

public func makeToken() -> some Equatable {{
    {token}
}}

fileprivate func secretToken() -> some Equatable {{
    {secret}
}}

public let secretProbe: () -> String = {{ "\(secretToken())" }}

public func patchMarker() -> Int {{ {marker} }}
"#
    )
}

const USE_SWIFT: &str = r#"import SwiftUI

func oracleReport() -> String {
    let card = Text("x").cardStyle()
    let made = makeCard()
    let token = makeToken()
    return "card=\(type(of: card)) made=\(type(of: made)) token=\(type(of: token)) value=\(token) secret=\(secretProbe()) marker=\(patchMarker())"
}
"#;

const MAIN_SWIFT: &str = r#"import Foundation

@main
struct OpaqueHotMain {
    static func main() {
        print("before \(oracleReport())")
        fflush(stdout)
        guard let path = ProcessInfo.processInfo.environment["XCLOOM_ORACLE_PATCH"] else { return }
        guard dlopen(path, RTLD_NOW) != nil else {
            print("dlopen failed: \(String(cString: dlerror()))")
            exit(2)
        }
        print("after \(oracleReport())")
    }
}
"#;

fn write_sources(dir: &Path, card: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("Card.swift"), card).unwrap();
    fs::write(dir.join("Use.swift"), USE_SWIFT).unwrap();
    fs::write(dir.join("Main.swift"), MAIN_SWIFT).unwrap();
}

fn run_with_patch(exe: &Path, patch: Option<&Path>, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(exe);
    if let Some(p) = patch {
        cmd.env(PATCH_ENV, p);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output()
        .unwrap_or_else(|e| panic!("running {}: {e}", exe.display()))
}

fn stdout_lines(out: &Output) -> (String, String) {
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "app exited with {:?}\nstdout:\n{text}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let line = |prefix: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no '{prefix}' line in:\n{text}"))
            .to_string()
    };
    (line("before "), line("after "))
}

fn hot_patch(work_dir: &Path) -> xcloom_direct::DirectHotPatchResult {
    build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.to_path_buf(),
        file_path: PathBuf::new(),
        scheme_or_target: None,
        platform: None,
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("hot patch returns a structured result")
}

const BASELINE_REPORT: &str =
    "card=AnyView made=AnyView token=Payload value=Payload(a: 7) secret=Payload(a: 5) marker=1";

#[test]
fn cross_file_opaque_hot_patches_through_the_direct_pipeline() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("OpaqueHot");
    let work_dir = td.path().join("work");
    write_sources(&repo.join("Sources"), &card_swift(BASE));
    fs::write(
        repo.join("project.yml"),
        r#"name: OpaqueHot
targets:
  OpaqueHot:
    type: application
    platform: macOS
    deploymentTarget: "14.0"
    sources:
      - Sources
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.opaquehot
"#,
    )
    .unwrap();

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    // What `xcloom hot` and `preview --live` request: `-enable-implicit-dynamic` and an
    // interposable link.
    opts.hot_ready = true;
    let built = build_macos_direct(&opts).expect("direct macOS Debug build");
    assert_eq!(built.engine, "direct");
    let exe = resolve_app_bundle_executable(&built.app_path)
        .unwrap_or_else(|| panic!("no executable in {}", built.app_path.display()));

    // Without `-enable-implicit-dynamic` there are no `TX` slots and every case below would
    // pass vacuously.
    let index: DirectHotIndex =
        serde_json::from_str(&fs::read_to_string(work_dir.join("hot-index.json")).unwrap())
            .unwrap();
    let entry = index
        .targets
        .iter()
        .find(|t| t.target_name == "OpaqueHot")
        .expect("OpaqueHot in hot-index.json");
    assert!(entry.hot_ready, "baseline must be hot-ready: {entry:?}");

    let base = run_with_patch(&exe, None, &[]);
    let base_text = String::from_utf8_lossy(&base.stdout).to_string();
    assert!(
        base_text.contains(&format!("before {BASELINE_REPORT}")),
        "baseline run:\n{base_text}"
    );

    let card_path = repo.join("Sources/Card.swift");

    // 1. Change the concrete type behind both cross-file `some View` helpers.
    fs::write(
        &card_path,
        card_swift(Card {
            card: "VStack { self; Image(systemName: \"star\"); Text(\"card\") }",
            made: "HStack { Text(\"card\"); Image(systemName: \"star\") }",
            marker: 2,
            ..BASE
        }),
    )
    .unwrap();
    let view_patch = hot_patch(&work_dir);
    assert!(
        !view_patch.requires_full_rebuild,
        "a changed `some View` is erased to AnyView on both sides and must hot-patch: {:?}",
        view_patch.rebuild_reason
    );
    let (before, after) = stdout_lines(&run_with_patch(&exe, Some(&view_patch.dylib_path), &[]));
    assert_eq!(before, BASELINE_REPORT);
    assert_eq!(
        after,
        "card=AnyView made=AnyView token=Payload value=Payload(a: 7) secret=Payload(a: 5) marker=2",
        "the patch must apply in process (marker 2) with the opaque types unchanged"
    );

    // 2. Body-only edits of the non-View opaque helpers: same underlying types, new values. The
    //    baseline `secretProbe` closure reaching `Payload(a: 6)` shows the `fileprivate` helper's
    //    non-external `TX` slot is rebound.
    fs::write(
        &card_path,
        card_swift(Card {
            token: "Payload(a: 99)",
            secret: "Payload(a: 6)",
            marker: 3,
            ..BASE
        }),
    )
    .unwrap();
    let body_patch = hot_patch(&work_dir);
    assert!(
        !body_patch.requires_full_rebuild,
        "a body-only edit keeps the underlying type and must hot-patch: {:?}",
        body_patch.rebuild_reason
    );
    let (_, after) = stdout_lines(&run_with_patch(&exe, Some(&body_patch.dylib_path), &[]));
    assert_eq!(
        after,
        "card=AnyView made=AnyView token=Payload value=Payload(a: 99) secret=Payload(a: 6) marker=3"
    );

    // 3. The underlying type of `some Equatable` changes (8 -> 64 bytes): File B was compiled
    //    against `Payload` and would keep using its metadata.
    fs::write(
        &card_path,
        card_swift(Card {
            token: "BigPayload()",
            marker: 4,
            ..BASE
        }),
    )
    .unwrap();
    let type_patch = hot_patch(&work_dir);
    let reason = type_patch.rebuild_reason.clone().unwrap_or_default();
    eprintln!("opaque type change rejected: {reason}");
    assert!(
        type_patch.requires_full_rebuild,
        "changing the underlying type of a cross-file opaque result must not hot-patch: {type_patch:?}"
    );
    assert!(
        reason.contains("XCLOOM-HOT-ABI-CHANGED")
            && reason.contains("_$s9OpaqueHot9makeTokenQryF")
            && reason.contains("opaque result type"),
        "rebuild reason must name the opaque declaration: {reason}"
    );
    assert!(
        type_patch.dylib_path.as_os_str().is_empty(),
        "no dylib may be published for a rejected patch: {type_patch:?}"
    );

    // 4. The same change behind the `fileprivate` helper, which has a `TX` slot and no `QOMk`
    //    in this baseline: the baseline closure would keep using `Payload`'s metadata.
    fs::write(
        &card_path,
        card_swift(Card {
            secret: "BigPayload()",
            marker: 5,
            ..BASE
        }),
    )
    .unwrap();
    let private_patch = hot_patch(&work_dir);
    let reason = private_patch.rebuild_reason.clone().unwrap_or_default();
    eprintln!("fileprivate opaque type change rejected: {reason}");
    assert!(
        private_patch.requires_full_rebuild,
        "changing the underlying type of a fileprivate opaque result must not hot-patch: {private_patch:?}"
    );
    assert!(
        reason.contains("XCLOOM-HOT-ABI-CHANGED")
            && reason.contains("_$s9OpaqueHot11secretToken33_")
            && reason.contains("LLQryF: underlying type of the opaque result type changed"),
        "rebuild reason must name the fileprivate declaration: {reason}"
    );
    assert!(
        private_patch.dylib_path.as_os_str().is_empty(),
        "no dylib may be published for a rejected patch: {private_patch:?}"
    );
}

/// `xcrun <tool> args...`, panicking with stderr on failure.
fn xcrun(args: &[&str]) {
    let out = Command::new("/usr/bin/xcrun").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "xcrun {}:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn xcrun_stdout(args: &[&str]) -> String {
    let out = Command::new("/usr/bin/xcrun").args(args).output().unwrap();
    assert!(out.status.success(), "xcrun {}", args.join(" "));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn unguarded_opaque_type_change_overflows_the_caller() {
    assert_unguarded_patch_overflows(
        Card {
            token: "BigPayload()",
            marker: 4,
            ..BASE
        },
        "makeToken",
    );
}

#[test]
fn unguarded_fileprivate_opaque_type_change_overflows_the_closure() {
    assert_unguarded_patch_overflows(
        Card {
            secret: "BigPayload()",
            marker: 5,
            ..BASE
        },
        "secretToken",
    );
}

/// Applies `edit` (a rejected opaque type change) to an AddressSanitizer build of the baseline,
/// compiled and linked the way `build_direct_hot_dylib` does, and asserts ASan reports the
/// buffer overflow inside the patched `function`.
fn assert_unguarded_patch_overflows(edit: Card<'_>, function: &str) {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path();
    let sdk = xcrun_stdout(&["--sdk", "macosx", "--show-sdk-path"]);
    let toolchain_swift = PathBuf::from(xcrun_stdout(&["--find", "swiftc"]))
        .parent()
        .and_then(Path::parent)
        .map(|usr| usr.join("lib/swift/macosx"))
        .unwrap();

    // Baseline: hot-ready flags (implicit dynamic, interposable) plus AddressSanitizer.
    let base = dir.join("base");
    write_sources(&base, &card_swift(BASE));
    let exe = base.join("OpaqueHot");
    let p = |name: &str| base.join(name).display().to_string();
    xcrun(&[
        "swiftc",
        "-parse-as-library",
        "-Onone",
        "-g",
        "-module-name",
        "OpaqueHot",
        "-target",
        TRIPLE,
        "-sdk",
        &sdk,
        "-enable-testing",
        "-Xfrontend",
        "-enable-implicit-dynamic",
        "-Xlinker",
        "-interposable",
        "-sanitize=address",
        &p("Card.swift"),
        &p("Use.swift"),
        &p("Main.swift"),
        "-o",
        &exe.display().to_string(),
    ]);

    // Patch object for the edited File A only, compiled the way `build_direct_hot_dylib` does.
    let patch = dir.join("patch");
    write_sources(&patch, &card_swift(edit));
    let obj = patch.join("Card.o");
    xcrun(&[
        "swift-frontend",
        "-frontend",
        "-c",
        "-primary-file",
        &patch.join("Card.swift").display().to_string(),
        &p("Use.swift"),
        &p("Main.swift"),
        "-parse-as-library",
        "-module-name",
        "OpaqueHot",
        "-target",
        TRIPLE,
        "-sdk",
        &sdk,
        "-Onone",
        "-g",
        "-enable-testing",
        "-enable-private-imports",
        "-enable-implicit-dynamic",
        "-sanitize=address",
        "-o",
        &obj.display().to_string(),
    ]);
    let rebind_c = patch.join("hot_rebind.c");
    fs::write(&rebind_c, xcloom_core::macho::XCLOOM_HOT_REBIND_C).unwrap();
    let rebind_o = patch.join("hot_rebind.o");
    xcrun(&[
        "clang",
        "-O2",
        "-c",
        "-target",
        TRIPLE,
        "-isysroot",
        &sdk,
        &rebind_c.display().to_string(),
        "-o",
        &rebind_o.display().to_string(),
    ]);
    let dylib = patch.join("patch.dylib");
    xcrun(&[
        "clang",
        "-target",
        TRIPLE,
        "-isysroot",
        &sdk,
        "-dynamiclib",
        "-install_name",
        "@rpath/patch.dylib",
        "-Xlinker",
        "-undefined",
        "-Xlinker",
        "dynamic_lookup",
        "-Xlinker",
        "-no_deduplicate",
        "-L",
        &format!("{sdk}/usr/lib/swift"),
        "-L",
        &toolchain_swift.display().to_string(),
        "-Xlinker",
        "-rpath",
        "-Xlinker",
        "/usr/lib/swift",
        "-fsanitize=address",
        &rebind_o.display().to_string(),
        &obj.display().to_string(),
        "-lobjc",
        "-o",
        &dylib.display().to_string(),
    ]);

    // `abort_on_error=0` makes ASan exit with status 1 instead of aborting, so no crash report.
    let out = run_with_patch(
        &exe,
        Some(&dylib),
        &[(
            "ASAN_OPTIONS",
            "abort_on_error=0:halt_on_error=1:detect_leaks=0",
        )],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains(&format!("before {BASELINE_REPORT}")),
        "baseline half must run cleanly:\n{stdout}\n{stderr}"
    );
    assert!(
        !out.status.success()
            && stderr.contains("stack-buffer-overflow")
            && stderr.contains(function),
        "applying the rejected patch must overflow the caller's buffer in {function}():\nstatus {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
}

fn emit_implicit_dynamic_sil(sdk: &str, triple: &str, src_path: &Path) -> String {
    let out = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-parse-as-library",
            "-Onone",
            "-target",
            triple,
            "-sdk",
            sdk,
            "-module-name",
            "ErasureProbe",
            "-Xfrontend",
            "-enable-implicit-dynamic",
            "-emit-sil",
        ])
        .arg(src_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "swiftc -emit-sil failed for {triple}:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Extract erased return-buffer cast types (`unchecked_addr_cast %0 to $*<Type>`) from SIL
/// function bodies returning `@_opaqueReturnTypeOf(...)` (`makeCard` and `MyView.body`).
fn extract_opaque_erased_types(sil: &str) -> Vec<String> {
    let mut erased = Vec::new();
    let mut in_opaque_fn = false;
    for line in sil.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("sil ") && trimmed.contains("@_opaqueReturnTypeOf(") {
            in_opaque_fn = true;
            continue;
        }
        if in_opaque_fn && trimmed == "}" {
            in_opaque_fn = false;
            continue;
        }
        if in_opaque_fn
            && let Some((_, rhs)) = trimmed.split_once("unchecked_addr_cast %0 to $*")
            && let Some(ty) = rhs.split_whitespace().next()
        {
            erased.push(ty.to_string());
        }
    }
    erased
}

#[test]
fn dual_deployment_target_view_erasure_referee() {
    let td = tempfile::tempdir().unwrap();
    let body_a = td.path().join("BodyA.swift");
    let body_b = td.path().join("BodyB.swift");
    fs::write(
        &body_a,
        "import SwiftUI\npublic func makeCard() -> some View { Text(\"a\") }\npublic struct MyView: View { public var body: some View { Text(\"v1\") } }\n",
    )
    .unwrap();
    fs::write(
        &body_b,
        "import SwiftUI\npublic func makeCard() -> some View { HStack { Image(systemName: \"star\"); Text(\"b\") } }\npublic struct MyView: View { public var body: some View { VStack { Image(systemName: \"star\"); Text(\"v2\") } } }\n",
    )
    .unwrap();

    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "arm64"
    };
    let ios_sdk = xcrun_stdout(&["--sdk", "iphonesimulator", "--show-sdk-path"]);
    let mac_sdk = xcrun_stdout(&["--sdk", "macosx", "--show-sdk-path"]);

    let cases = [
        (
            ios_sdk.as_str(),
            format!("{arch}-apple-ios18.0-simulator"),
            "AnyView",
            "DebugReplaceableView",
            "@$s7SwiftUI7AnyViewV7erasingACx_tcAA0D0RzlufC",
        ),
        (
            ios_sdk.as_str(),
            format!("{arch}-apple-ios26.0-simulator"),
            "DebugReplaceableView",
            "AnyView",
            "@$s7SwiftUI20DebugReplaceableViewV7erasingACx_tcAA0E0RzlufC",
        ),
        (
            mac_sdk.as_str(),
            format!("{arch}-apple-macosx15.0"),
            "AnyView",
            "DebugReplaceableView",
            "@$s7SwiftUI7AnyViewV7erasingACx_tcAA0D0RzlufC",
        ),
        (
            mac_sdk.as_str(),
            format!("{arch}-apple-macosx26.0"),
            "DebugReplaceableView",
            "AnyView",
            "@$s7SwiftUI20DebugReplaceableViewV7erasingACx_tcAA0E0RzlufC",
        ),
    ];

    for (sdk, triple, expected_eraser, forbidden_eraser, expected_init_sym) in cases {
        let sil_a = emit_implicit_dynamic_sil(sdk, &triple, &body_a);
        let sil_b = emit_implicit_dynamic_sil(sdk, &triple, &body_b);
        let erased_a = extract_opaque_erased_types(&sil_a);
        let erased_b = extract_opaque_erased_types(&sil_b);
        assert_eq!(
            erased_a,
            vec![expected_eraser.to_string(), expected_eraser.to_string()],
            "{triple} BodyA must erase both makeCard and MyView.body to {expected_eraser}, got {erased_a:?}"
        );
        assert_eq!(
            erased_b, erased_a,
            "{triple} BodyB must erase to the exact same underlying type as BodyA ({erased_a:?}), got {erased_b:?}"
        );
        assert!(
            sil_a.contains(expected_init_sym) && sil_b.contains(expected_init_sym),
            "{triple} SIL must invoke {expected_init_sym}"
        );
        assert!(
            !sil_a.contains(forbidden_eraser) && !sil_b.contains(forbidden_eraser),
            "{triple} SIL must not reference {forbidden_eraser}"
        );
    }
}

#[test]
fn cross_file_opaque_hot_patches_macos26_debug_replaceable_view() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("OpaqueHot26");
    let work_dir = td.path().join("work");
    write_sources(&repo.join("Sources"), &card_swift(BASE));
    fs::write(
        repo.join("project.yml"),
        r#"name: OpaqueHot26
targets:
  OpaqueHot26:
    type: application
    platform: macOS
    deploymentTarget: "26.0"
    sources:
      - Sources
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.opaquehot26
"#,
    )
    .unwrap();

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.hot_ready = true;
    let built = build_macos_direct(&opts).expect("direct macOS 26.0 Debug build");
    let exe = resolve_app_bundle_executable(&built.app_path)
        .unwrap_or_else(|| panic!("no executable in {}", built.app_path.display()));

    let baseline_26 =
        "card=DebugReplaceableView made=DebugReplaceableView token=Payload value=Payload(a: 7) secret=Payload(a: 5) marker=1";
    let base = run_with_patch(&exe, None, &[]);
    let base_text = String::from_utf8_lossy(&base.stdout).to_string();
    assert!(
        base_text.contains(&format!("before {baseline_26}")),
        "macOS 26.0 baseline run must erase some View to DebugReplaceableView:\n{base_text}"
    );

    fs::write(
        repo.join("Sources/Card.swift"),
        card_swift(Card {
            card: "VStack { self; Image(systemName: \"star\"); Text(\"card\") }",
            made: "HStack { Text(\"card\"); Image(systemName: \"star\") }",
            marker: 2,
            ..BASE
        }),
    )
    .unwrap();
    let patch = hot_patch(&work_dir);
    assert!(
        !patch.requires_full_rebuild,
        "changing `some View` under macOS 26.0 DebugReplaceableView erasure must hot-patch: {:?}",
        patch.rebuild_reason
    );
    let (before, after) = stdout_lines(&run_with_patch(&exe, Some(&patch.dylib_path), &[]));
    assert_eq!(before, baseline_26);
    assert_eq!(
        after,
        "card=DebugReplaceableView made=DebugReplaceableView token=Payload value=Payload(a: 7) secret=Payload(a: 5) marker=2"
    );
}

fn compile_opaque_drift_obj(
    sdk: &str,
    triple: &str,
    extra_flags: &[&str],
    src_path: &Path,
    obj_path: &Path,
) -> Vec<u8> {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args([
        "swiftc",
        "-c",
        "-parse-as-library",
        "-Onone",
        "-target",
        triple,
        "-sdk",
        sdk,
        "-module-name",
        "OpaqueDriftGuard",
    ]);
    cmd.args(extra_flags);
    cmd.arg(src_path).arg("-o").arg(obj_path);
    let out = output_within(
        cmd,
        Duration::from_secs(60),
        false,
        "swiftc opaque erasure drift guard",
    )
    .expect("running swiftc for opaque drift guard");
    assert!(
        out.status.success(),
        "swiftc -c failed for {triple} ({extra_flags:?}):\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    read_bounded_regular_bytes(obj_path, 32 * 1024 * 1024, None)
        .unwrap_or_else(|e| panic!("reading {}: {e:?}", obj_path.display()))
}

fn defined_macho_symbol_names(obj_bytes: &[u8]) -> BTreeSet<String> {
    let parsed = object::File::parse(obj_bytes).expect("valid Mach-O object");
    parsed
        .symbols()
        .filter(|s| s.section_index().is_some())
        .filter_map(|s| s.name().ok().map(ToString::to_string))
        .collect()
}

fn drift_guard_swift(
    view_body: &str,
    card_body: &str,
    token_body: &str,
    secret_body: &str,
) -> String {
    format!(
        r#"import SwiftUI

public struct Payload: Equatable {{
    public var a: Int = 1
    public init() {{}}
}}

public struct BigPayload: Equatable {{
    public var words: (Int, Int, Int, Int, Int, Int, Int, Int) = (1, 2, 3, 4, 5, 6, 7, 8)
    public init() {{}}
    public static func == (l: BigPayload, r: BigPayload) -> Bool {{ l.words.0 == r.words.0 }}
}}

public struct MyView: View {{
    public var body: some View {{
        {view_body}
    }}
}}

public func makeCard() -> some View {{
    {card_body}
}}

public func makeToken() -> some Equatable {{
    {token_body}
}}

fileprivate func secretToken() -> some Equatable {{
    {secret_body}
}}

public func probeSecret() -> String {{
    "\(secretToken())"
}}
"#
    )
}

#[test]
fn swift_opaque_type_erasure_binary_drift_guard_across_ios17_and_ios26() {
    let swift_ver = xcrun_stdout(&["swiftc", "--version"]);
    assert!(!swift_ver.is_empty(), "xcrun swiftc --version must succeed");
    eprintln!("opaque erasure T1 drift guard running on: {swift_ver}");

    let td = tempfile::tempdir().unwrap();
    // Use the exact same filename (`Drift.swift`) across baseline and patch compiles so Swift's
    // `fileprivate` discriminator (`33_<md5>LL`) matches just as it does during real hot-patching.
    let src_path = td.path().join("Drift.swift");
    let src_a = drift_guard_swift("Text(\"a\")", "Text(\"card-a\")", "Payload()", "Payload()");
    let src_view_b = drift_guard_swift(
        "VStack { Image(systemName: \"star\"); Text(\"b\") }",
        "HStack { Image(systemName: \"star\"); Text(\"card-b\") }",
        "Payload()",
        "Payload()",
    );
    let src_opaque_mut = drift_guard_swift(
        "Text(\"a\")",
        "Text(\"card-a\")",
        "BigPayload()",
        "BigPayload()",
    );

    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "arm64"
    };
    let ios_sdk = xcrun_stdout(&["--sdk", "iphonesimulator", "--show-sdk-path"]);

    let regimes = [
        (
            format!("{arch}-apple-ios17.0-simulator"),
            "AnyView",
            "DebugReplaceableView",
        ),
        (
            format!("{arch}-apple-ios26.0-simulator"),
            "DebugReplaceableView",
            "AnyView",
        ),
    ];

    let view_decls = [
        "_$s16OpaqueDriftGuard6MyViewV4bodyQrvp",
        "_$s16OpaqueDriftGuard8makeCardQryF",
    ];

    for (triple, expected_eraser, forbidden_eraser) in &regimes {
        // Mode 1: Control (NO flags) — proves `some View` is NOT erased without flags!
        {
            let tag = format!("{triple}_control-no-flags");
            fs::write(&src_path, &src_a).unwrap();
            let bytes_a = compile_opaque_drift_obj(
                &ios_sdk,
                triple,
                &[],
                &src_path,
                &td.path().join(format!("{tag}_a.o")),
            );
            fs::write(&src_path, &src_view_b).unwrap();
            let bytes_b = compile_opaque_drift_obj(
                &ios_sdk,
                triple,
                &[],
                &src_path,
                &td.path().join(format!("{tag}_b.o")),
            );
            let mut abi_a = extract_swift_binary_abi(&bytes_a).expect("extract control abi_a");
            let abi_b = extract_swift_binary_abi(&bytes_b).expect("extract control abi_b");
            for view_decl in view_decls {
                let oa = abi_a
                    .opaque_types
                    .get_mut(view_decl)
                    .unwrap_or_else(|| panic!("{tag}: missing QOMQ for {view_decl}"));
                let ob = abi_b
                    .opaque_types
                    .get(view_decl)
                    .unwrap_or_else(|| panic!("{tag}: missing QOMQ for {view_decl}"));
                let (OpaqueSubstitutions::Read(sa), OpaqueSubstitutions::Read(sb)) =
                    (&oa.substitutions, &ob.substitutions)
                else {
                    panic!("{tag}: unreadable QOMQ for {view_decl}");
                };
                assert_ne!(
                    sa, sb,
                    "{tag} ({swift_ver}): control build without erasure flags must NOT erase `some View` for {view_decl}: {sa:?}"
                );
                assert!(
                    !sa.iter()
                        .any(|s| s.contains("AnyView") || s.contains("DebugReplaceableView")),
                    "{tag}: control build unexpectedly erased {view_decl}: {sa:?}"
                );
                // Mark replaceable synthetically to confirm `diff_swift_binary_abi` reports non-empty diff.
                oa.replaceable = true;
            }
            let ctrl_diff = diff_swift_binary_abi(&abi_a, &[abi_b]);
            assert!(
                ctrl_diff
                    .iter()
                    .any(|c| matches!(c, BinaryLayoutChange::OpaqueUnderlyingTypeChanged { .. })),
                "{tag}: control diff must be non-empty, got {ctrl_diff:?}"
            );
        }

        // Mode 2: ONLY `-enable-experimental-feature OpaqueTypeErasure` (NO `-enable-implicit-dynamic`) —
        // proves Xcode's `SWIFT_ENABLE_OPAQUE_TYPE_ERASURE=YES` alone erases `some View`!
        {
            let tag = format!("{triple}_opaque-type-erasure-only");
            let flags = &["-enable-experimental-feature", "OpaqueTypeErasure"];
            fs::write(&src_path, &src_a).unwrap();
            let bytes_a = compile_opaque_drift_obj(
                &ios_sdk,
                triple,
                flags,
                &src_path,
                &td.path().join(format!("{tag}_a.o")),
            );
            fs::write(&src_path, &src_view_b).unwrap();
            let bytes_b = compile_opaque_drift_obj(
                &ios_sdk,
                triple,
                flags,
                &src_path,
                &td.path().join(format!("{tag}_b.o")),
            );
            let syms_a = defined_macho_symbol_names(&bytes_a);
            let mut abi_a = extract_swift_binary_abi(&bytes_a).expect("extract mode2 abi_a");
            let abi_b = extract_swift_binary_abi(&bytes_b).expect("extract mode2 abi_b");
            for view_decl in view_decls {
                assert!(
                    syms_a.contains(&format!("{view_decl}QOMQ")),
                    "{tag}: expected QOMQ descriptor for {view_decl}"
                );
                let oa = abi_a
                    .opaque_types
                    .get_mut(view_decl)
                    .unwrap_or_else(|| panic!("{tag}: missing QOMQ for {view_decl}"));
                let ob = abi_b
                    .opaque_types
                    .get(view_decl)
                    .unwrap_or_else(|| panic!("{tag}: missing QOMQ for {view_decl}"));
                let OpaqueSubstitutions::Read(subs_a) = &oa.substitutions else {
                    panic!(
                        "{tag}: unreadable QOMQ for {view_decl}: {:?}",
                        oa.substitutions
                    );
                };
                assert_eq!(
                    oa.substitutions, ob.substitutions,
                    "{tag} ({swift_ver}): OpaqueTypeErasure alone must erase `{view_decl}` identically"
                );
                assert!(
                    subs_a.iter().any(|s| s.contains(expected_eraser)),
                    "{tag}: {view_decl} expected `{expected_eraser}`, got {subs_a:?}"
                );
                assert!(
                    !subs_a.iter().any(|s| s.contains(forbidden_eraser)),
                    "{tag}: {view_decl} unexpectedly referenced `{forbidden_eraser}`: {subs_a:?}"
                );
                // Mark replaceable so `diff_swift_binary_abi` genuinely runs `opaque::diff`.
                oa.replaceable = true;
            }
            let view_diff = diff_swift_binary_abi(&abi_a, &[abi_b]);
            assert!(
                view_diff.is_empty(),
                "{tag}: OpaqueTypeErasure alone must produce 0 binary ABI changes on `some View` edits, got {view_diff:?}"
            );
        }

        // Mode 3: ONLY `-Xfrontend -enable-implicit-dynamic` —
        // proves `some View` erases AND non-`@_typeEraser` `some Equatable` (`QOMk`/`TX`/`QOMQ`) IS caught!
        {
            let tag = format!("{triple}_implicit-dynamic-only");
            let flags = &["-Xfrontend", "-enable-implicit-dynamic"];
            fs::write(&src_path, &src_a).unwrap();
            let bytes_a = compile_opaque_drift_obj(
                &ios_sdk,
                triple,
                flags,
                &src_path,
                &td.path().join(format!("{tag}_a.o")),
            );
            fs::write(&src_path, &src_view_b).unwrap();
            let bytes_view_b = compile_opaque_drift_obj(
                &ios_sdk,
                triple,
                flags,
                &src_path,
                &td.path().join(format!("{tag}_view_b.o")),
            );
            fs::write(&src_path, &src_opaque_mut).unwrap();
            let bytes_mut = compile_opaque_drift_obj(
                &ios_sdk,
                triple,
                flags,
                &src_path,
                &td.path().join(format!("{tag}_mut.o")),
            );

            let abi_a = extract_swift_binary_abi(&bytes_a).expect("extract mode3 abi_a");
            let abi_view_b =
                extract_swift_binary_abi(&bytes_view_b).expect("extract mode3 abi_view_b");
            let abi_mut = extract_swift_binary_abi(&bytes_mut).expect("extract mode3 abi_mut");

            for view_decl in view_decls {
                let oa = abi_a
                    .opaque_types
                    .get(view_decl)
                    .unwrap_or_else(|| panic!("{tag}: missing QOMQ for {view_decl}"));
                let ob = abi_view_b
                    .opaque_types
                    .get(view_decl)
                    .unwrap_or_else(|| panic!("{tag}: missing QOMQ for {view_decl}"));
                assert!(
                    oa.replaceable && ob.replaceable,
                    "{tag}: {view_decl} must be replaceable"
                );
                let OpaqueSubstitutions::Read(subs_a) = &oa.substitutions else {
                    panic!(
                        "{tag}: unreadable QOMQ for {view_decl}: {:?}",
                        oa.substitutions
                    );
                };
                assert_eq!(
                    oa.substitutions, ob.substitutions,
                    "{tag} ({swift_ver}): different `some View` bodies for {view_decl} must produce the same erased ABI type"
                );
                assert!(
                    subs_a.iter().any(|s| s.contains(expected_eraser)),
                    "{tag}: {view_decl} expected `{expected_eraser}`, got {subs_a:?}"
                );
                assert!(
                    !subs_a.iter().any(|s| s.contains(forbidden_eraser)),
                    "{tag}: {view_decl} unexpectedly referenced `{forbidden_eraser}`: {subs_a:?}"
                );
            }
            let view_diff = diff_swift_binary_abi(&abi_a, &[abi_view_b]);
            assert!(
                view_diff.is_empty(),
                "{tag}: changing `some View` body alone must report 0 binary ABI changes, got {view_diff:?}"
            );

            let syms_a = defined_macho_symbol_names(&bytes_a);
            assert!(
                syms_a.contains("_$s16OpaqueDriftGuard9makeTokenQryFQOMQ"),
                "{tag}: public `some Equatable` must emit QOMQ descriptor"
            );
            assert!(
                syms_a.contains("_$s16OpaqueDriftGuard9makeTokenQryFQOMk"),
                "{tag}: public `some Equatable` must emit QOMk symbol"
            );
            assert!(
                syms_a.contains("_$s16OpaqueDriftGuard9makeTokenQryFTX"),
                "{tag}: public `some Equatable` must emit TX replacement slot"
            );
            assert!(
                syms_a
                    .iter()
                    .any(|s| s.contains("secretToken") && s.ends_with("QryFQOMQ")),
                "{tag}: fileprivate `some Equatable` must emit QOMQ descriptor"
            );
            assert!(
                syms_a
                    .iter()
                    .any(|s| s.contains("secretToken") && s.ends_with("QryFTX")),
                "{tag}: fileprivate `some Equatable` must emit TX replacement slot"
            );

            let mut_diff = diff_swift_binary_abi(&abi_a, &[abi_mut]);
            let mut caught_public = false;
            let mut caught_fileprivate = false;
            for change in &mut_diff {
                if let BinaryLayoutChange::OpaqueUnderlyingTypeChanged { mangled_base, .. } = change
                {
                    if mangled_base == "_$s16OpaqueDriftGuard9makeTokenQryF" {
                        caught_public = true;
                    } else if mangled_base.contains("secretToken") {
                        caught_fileprivate = true;
                    }
                }
            }
            assert!(
                caught_public && caught_fileprivate,
                "{tag}: binary opaque guard must catch both public and fileprivate `some Equatable` mutations, got: {mut_diff:?}"
            );
        }
    }
}

#[test]
fn multi_patch_abi_overlay_blocks_mutating_type_introduced_in_patch_1() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("OverlayHot");
    let work_dir = td.path().join("work");
    write_sources(&repo.join("Sources"), &card_swift(BASE));
    fs::write(
        repo.join("project.yml"),
        r#"name: OverlayHot
targets:
  OverlayHot:
    type: application
    platform: macOS
    deploymentTarget: "14.0"
    sources:
      - Sources
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.overlayhot
"#,
    )
    .unwrap();

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, td.path().join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.hot_ready = true;
    let built = build_macos_direct(&opts).expect("direct macOS Debug build");
    assert_eq!(built.engine, "direct");

    let card_path = repo.join("Sources/Card.swift");
    let patch_with_defer = |defer: bool| {
        build_direct_hot_dylib(&DirectHotPatchOptions {
            run: HotRunControl {
                defer_index_additions: defer,
                ..Default::default()
            },
            work_dir: work_dir.clone(),
            file_path: PathBuf::new(),
            scheme_or_target: None,
            platform: None,
            out_dylib: None,
            developer_dir: None,
            team_id: String::new(),
            signing_material: SigningMaterial::AdHoc,
        })
        .expect("hot patch returns structured result")
    };

    // Patch 1 introduces a brand-new class `Counter` with 1 field, a brand-new `some Equatable`
    // helper in `Card.swift`, AND a brand-new file `NewHelper.swift`.
    // Under `defer_index_additions: true`:
    //   - `accepted_abi_overlay` is persisted immediately (closing the deferred-commit window so
    //     Patch N+1 built before Patch N's `on_applied` ack cannot mutate Patch N's new types!),
    //   - `NewHelper.swift` stays deferred in `pending_index_additions` (absent from
    //     `swift_files_rel`) until `commit_hot_index_additions` runs!
    let index_path = work_dir.join("hot-index.json");
    let new_helper_path = repo.join("Sources/NewHelper.swift");
    fs::write(
        &new_helper_path,
        "public func newHelperLabel() -> String { \"v1\" }\n",
    )
    .unwrap();
    let patch1_src = format!(
        "{}\npublic final class Counter {{\n    public var n: Int = 0\n    public init() {{}}\n    public func bump() -> Int {{ n + 1 }}\n}}\npublic func makeNewOpaque() -> some Equatable {{ Payload(a: 1) }}\n",
        card_swift(Card { marker: 2, ..BASE })
    );
    fs::write(&card_path, &patch1_src).unwrap();
    let p1 = patch_with_defer(true);
    assert!(
        !p1.requires_full_rebuild,
        "Patch 1 introducing new class + opaque helper + new file must pass: {:?}",
        p1.rebuild_reason
    );
    assert!(
        p1.pending_index_additions
            .iter()
            .any(|a| a.rel.ends_with("NewHelper.swift") && a.abi_overlay.is_none()),
        "Patch 1 under defer_index_additions must defer NewHelper.swift registration: {:?}",
        p1.pending_index_additions
    );
    let idx_before_commit =
        xcloom_direct::read_hot_index_json(&index_path).expect("read hot-index.json");
    assert!(
        !idx_before_commit.targets[0]
            .swift_files_rel
            .iter()
            .any(|r| r.ends_with("NewHelper.swift")),
        "NewHelper.swift must stay out of hot-index.json until commit_hot_index_additions"
    );
    assert!(
        !idx_before_commit.targets[0].accepted_abi_overlay.is_empty(),
        "accepted_abi_overlay must be persisted immediately even when defer_index_additions=true"
    );

    // WITHOUT calling `commit_hot_index_additions`, Patch 2a (body-only on `Counter.bump()`) passes,
    // while Patch 2b (mutating `Counter`) and Patch 2c (mutating `makeNewOpaque`) MUST immediately
    // fail closed (closing the WaitForForeground / deferred-ack ABI window)!
    let patch2a_src = patch1_src.replace("n + 1", "n + 2");
    fs::write(&card_path, &patch2a_src).unwrap();
    let p2a = patch_with_defer(true);
    assert!(
        !p2a.requires_full_rebuild,
        "Patch 2a body-only edit on Patch 1's class must pass: {:?}",
        p2a.rebuild_reason
    );

    let patch2b_src = patch1_src.replace(
        "public var n: Int = 0",
        "public var n: Int = 0\n    public var extra: Int = 1",
    );
    fs::write(&card_path, &patch2b_src).unwrap();
    let p2b = patch_with_defer(true);
    assert!(
        p2b.requires_full_rebuild,
        "Patch 2b adding field to Counter introduced in uncommitted Patch 1 MUST require full rebuild"
    );
    let reason_2b = p2b.rebuild_reason.unwrap_or_default();
    assert!(
        reason_2b.contains("XCLOOM-HOT-ABI-CHANGED") && reason_2b.contains("Counter"),
        "expected XCLOOM-HOT-ABI-CHANGED naming Counter, got: {reason_2b}"
    );

    let patch2c_src = patch1_src.replace("Payload(a: 1)", "BigPayload()");
    fs::write(&card_path, &patch2c_src).unwrap();
    let p2c = patch_with_defer(true);
    assert!(
        p2c.requires_full_rebuild,
        "Patch 2c changing opaque underlying type introduced in uncommitted Patch 1 MUST require full rebuild"
    );
    let reason_2c = p2c.rebuild_reason.unwrap_or_default();
    assert!(
        reason_2c.contains("XCLOOM-HOT-ABI-CHANGED") && reason_2c.contains("makeNewOpaque"),
        "expected XCLOOM-HOT-ABI-CHANGED naming makeNewOpaque, got: {reason_2c}"
    );

    // Committing Patch 1's deferred file additions registers `NewHelper.swift` in hot-index.json.
    commit_hot_index_additions(&work_dir, &p1.pending_index_additions).unwrap();
    let idx_after_commit =
        xcloom_direct::read_hot_index_json(&index_path).expect("read committed hot-index.json");
    assert!(
        idx_after_commit.targets[0]
            .swift_files_rel
            .iter()
            .any(|r| r.ends_with("NewHelper.swift")),
        "commit_hot_index_additions must register deferred NewHelper.swift"
    );
}
