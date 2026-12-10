//! T1 oracle: `-vfsoverlay` (`use-external-names: false`) zero-mirror Swift source transform
//! pipeline verified against the real host Xcode toolchain (`swiftc`, `swift-frontend`, `dwarfdump`)
//! and `build_macos_direct`.
//!
//! Verifies:
//! 1. Zero shadow-path leaks in compiler diagnostics, runtime `#filePath`, DWARF `DIFile`, `.d`
//!    depfiles, `.abi.json`, and `.swiftmodule` binaries.
//! 2. Exact Clang implicit PCM cache bucket identity between plain and `-vfsoverlay` builds (`0`
//!    extra buckets created).
//! 3. End-to-end Direct Engine builds across plain and `--source-tags` variants:
//!    - Only modified SwiftUI files are materialized under `<cache>/transformed-src/<sha256>/`;
//!      zero whole-repo mirror directories exist.
//!    - Unmodified sibling files (`Model.swift`) share the exact same per-file `.o` CAS key across
//!      plain and `--source-tags` variants.
//!    - `hot-index.json` `base_flags` never contain `-vfsoverlay` (BSP / `sourcekit-lsp` isolation).
//!    - Editing a transformed file updates the stable per-`(scope, variant)` overlay and recompiles
//!      cleanly without stale cache hits.
//! 4. End-to-end `hot_ready + source_tags` Direct Engine hot-patch (`build_direct_hot_dylib` +
//!    in-process `dlopen`): edited SwiftUI views execute the new body in process and embed the same
//!    canonical repo-relative `xcloom.src:` tag with zero shadow-path leaks.
//! 5. Real `xcodebuild` `--source-tags` T1 fixture: `prepare_repo_source_tags_vfsoverlay_for_variant`
//!    and `merge_vfsoverlay_into_xcodebuild_args` compile with `OTHER_SWIFT_FLAGS` `-vfsoverlay`,
//!    embed `xcloom.src:` without shadow-path leaks, keep the overlay path stable across edits,
//!    and preserve incremental per-file builds for untouched Swift files.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::hot_layout_binary::resolve_app_bundle_executable;
use xcloom_direct::{
    build_direct_hot_dylib, build_macos_direct, contains_vfsoverlay_arg, direct_build_work_dir,
    emit_content_addressed_vfsoverlay, materialize_transformed_swift_file,
    merge_vfsoverlay_into_xcodebuild_args, prepare_repo_source_tags_vfsoverlay,
    prepare_repo_source_tags_vfsoverlay_for_variant, BuildVariant, DirectHotIndex,
    DirectHotPatchOptions, LinuxProjectKind, MacosDirectBuildOptions, VfsOverlayMapping,
};
use xcloom_sign::SigningMaterial;

const TRIPLE: &str = if cfg!(target_arch = "x86_64") {
    "x86_64-apple-macos14.0"
} else {
    "arm64-apple-macos14.0"
};

fn xcrun_stdout(args: &[&str]) -> String {
    let out = Command::new("/usr/bin/xcrun").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "xcrun {} failed:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn collect_relative_files(root: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(rel) = p.strip_prefix(root) {
                out.insert(rel.to_string_lossy().into_owned());
            }
        }
    }
    out
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn vfsoverlay_hides_shadow_paths_across_diagnostics_filepath_dwarf_depfile_abi_and_swiftmodule() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let cache_dir = td.path().join("cache");
    let out_dir = td.path().join("out");
    fs::create_dir_all(root.join("Sources")).unwrap();
    fs::create_dir_all(&out_dir).unwrap();
    let sdk = xcrun_stdout(&["--sdk", "macosx", "--show-sdk-path"]);

    // 1. Diagnostics: map a valid original file to an invalid shadow file and verify swiftc
    //    reports the original path & exact line number with zero shadow-path leaks.
    let broken_orig = root.join("Sources/Broken.swift");
    fs::write(&broken_orig, "let ok = 1\n").unwrap();
    let broken_shadow_src = "let a = 1\nlet b = 2\nlet c = 3\nlet bad: Int = \"not-an-int\"\n";
    let (broken_shadow, _) =
        materialize_transformed_swift_file(&cache_dir, &broken_orig, broken_shadow_src.as_bytes())
            .unwrap();
    let diag_overlay = emit_content_addressed_vfsoverlay(
        &cache_dir,
        &[VfsOverlayMapping {
            virtual_path: broken_orig.clone(),
            external_path: broken_shadow.clone(),
        }],
    )
    .unwrap()
    .expect("diag overlay YAML emitted");
    let diag_out = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-typecheck",
            "-target",
            TRIPLE,
            "-sdk",
            &sdk,
            "-vfsoverlay",
        ])
        .arg(&diag_overlay)
        .arg(&broken_orig)
        .output()
        .unwrap();
    assert!(
        !diag_out.status.success(),
        "expected typecheck failure for shadow-injected type error"
    );
    let diag_stderr = String::from_utf8_lossy(&diag_out.stderr);
    assert!(
        diag_stderr.contains("Broken.swift:4:"),
        "diagnostic must reference original Broken.swift line 4:\n{diag_stderr}"
    );
    assert!(
        !diag_stderr.contains("transformed-src")
            && !diag_stderr.contains(&broken_shadow.to_string_lossy().into_owned()),
        "diagnostic leaked shadow path:\n{diag_stderr}"
    );

    // 2. Full compile with real TransformPipeline (`--source-tags`): inspect runtime #filePath,
    //    embedded source tag, DWARF DIFile, .d depfile, .abi.json, and .swiftmodule.
    let card_orig = root.join("Sources/CardView.swift");
    let main_orig = root.join("Sources/Main.swift");
    fs::write(
        &card_orig,
        "import SwiftUI\n\npublic func cardFilePath() -> String { #filePath }\n\npublic struct CardView: View {\n    public init() {}\n    public var body: some View {\n        Text(\"vfs-card\")\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        &main_orig,
        "import Foundation\n\n@main\nstruct VfsOracleMain {\n    static func main() {\n        let _ = CardView().body\n        print(\"filepath=\\(cardFilePath())\")\n    }\n}\n",
    )
    .unwrap();

    let repo_overlay = prepare_repo_source_tags_vfsoverlay(&root, &cache_dir).unwrap();
    assert_eq!(repo_overlay.swift_files_transformed, 1);
    assert_eq!(repo_overlay.tagged_sites, 1);
    let overlay_yaml = repo_overlay
        .overlay_path
        .as_ref()
        .expect("overlay YAML emitted for CardView.swift");
    let card_shadows = collect_relative_files(&cache_dir.join("transformed-src"));
    assert_eq!(
        card_shadows.len(),
        2,
        "expected only Broken.swift (diag test) + CardView.swift materialized, not Main.swift: {card_shadows:?}"
    );
    let card_shadow = cache_dir.join("transformed-src").join(
        card_shadows
            .iter()
            .find(|p| p.ends_with("/CardView.swift"))
            .expect("CardView.swift materialized"),
    );

    let obj_card = out_dir.join("CardView.o");
    let dep_card = out_dir.join("CardView.d");
    let swiftmod = out_dir.join("VfsApp.swiftmodule");
    let abi_json = out_dir.join("VfsApp.abi.json");
    let exe_path = out_dir.join("VfsApp");

    // Emit CardView.o + .d via swift-frontend with -vfsoverlay.
    let fe_out = Command::new("/usr/bin/xcrun")
        .args([
            "swift-frontend",
            "-frontend",
            "-c",
            "-parse-as-library",
            "-Onone",
            "-g",
            "-module-name",
            "VfsApp",
            "-target",
            TRIPLE,
            "-sdk",
            &sdk,
            "-vfsoverlay",
        ])
        .arg(overlay_yaml)
        .arg("-primary-file")
        .arg(&card_orig)
        .arg(&main_orig)
        .arg("-emit-dependencies-path")
        .arg(&dep_card)
        .arg("-o")
        .arg(&obj_card)
        .output()
        .unwrap();
    assert!(
        fe_out.status.success(),
        "swift-frontend -c failed:\n{}",
        String::from_utf8_lossy(&fe_out.stderr)
    );

    // Emit .swiftmodule + .abi.json via swift-frontend -emit-module with -vfsoverlay.
    let mod_out = Command::new("/usr/bin/xcrun")
        .args([
            "swift-frontend",
            "-frontend",
            "-emit-module",
            "-parse-as-library",
            "-Onone",
            "-g",
            "-module-name",
            "VfsApp",
            "-target",
            TRIPLE,
            "-sdk",
            &sdk,
            "-vfsoverlay",
        ])
        .arg(overlay_yaml)
        .arg(&card_orig)
        .arg(&main_orig)
        .arg("-emit-abi-descriptor-path")
        .arg(&abi_json)
        .arg("-o")
        .arg(&swiftmod)
        .output()
        .unwrap();
    assert!(
        mod_out.status.success(),
        "swift-frontend -emit-module failed:\n{}",
        String::from_utf8_lossy(&mod_out.stderr)
    );

    // Link executable via swiftc with -vfsoverlay.
    let link_out = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-parse-as-library",
            "-Onone",
            "-g",
            "-module-name",
            "VfsApp",
            "-target",
            TRIPLE,
            "-sdk",
            &sdk,
            "-vfsoverlay",
        ])
        .arg(overlay_yaml)
        .arg(&card_orig)
        .arg(&main_orig)
        .arg("-o")
        .arg(&exe_path)
        .output()
        .unwrap();
    assert!(
        link_out.status.success(),
        "swiftc link failed:\n{}",
        String::from_utf8_lossy(&link_out.stderr)
    );

    // Verify runtime #filePath and embedded source tag.
    let run_out = Command::new(&exe_path).output().unwrap();
    assert!(
        run_out.status.success(),
        "VfsApp failed:\n{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    let expected_fp = format!("filepath={}", card_orig.display());
    assert!(
        run_stdout.contains(&expected_fp),
        "runtime #filePath must be real CardView.swift path ({expected_fp}), got:\n{run_stdout}"
    );
    assert!(
        !run_stdout.contains("transformed-src"),
        "runtime #filePath leaked shadow path:\n{run_stdout}"
    );

    let exe_bytes = fs::read(&exe_path).unwrap();
    assert!(
        bytes_contain(&exe_bytes, b"xcloom.src:Sources/CardView.swift:"),
        "compiled executable must embed transformed xcloom.src tag"
    );
    assert!(
        !bytes_contain(&exe_bytes, b"transformed-src"),
        "compiled executable leaked shadow directory path"
    );

    let shadow_str = card_shadow.to_string_lossy().into_owned();

    // Verify DWARF DIFile via real dwarfdump.
    let dwarf_out = Command::new("/usr/bin/xcrun")
        .args(["dwarfdump", "--debug-info"])
        .arg(&obj_card)
        .output()
        .unwrap();
    assert!(dwarf_out.status.success());
    let dwarf_text = String::from_utf8_lossy(&dwarf_out.stdout);
    assert!(
        dwarf_text.contains("CardView.swift"),
        "DWARF debug-info must record CardView.swift:\n{dwarf_text}"
    );
    assert!(
        !dwarf_text.contains("transformed-src") && !dwarf_text.contains(&shadow_str),
        "DWARF debug-info leaked shadow path:\n{dwarf_text}"
    );

    // Verify .d depfile.
    let dep_text = fs::read_to_string(&dep_card).unwrap();
    assert!(
        dep_text.contains("CardView.swift"),
        ".d depfile must mention real CardView.swift:\n{dep_text}"
    );
    assert!(
        !dep_text.contains("transformed-src") && !dep_text.contains(&shadow_str),
        ".d depfile leaked shadow path:\n{dep_text}"
    );

    // Verify .abi.json.
    let abi_text = fs::read_to_string(&abi_json).unwrap();
    assert!(
        !abi_text.contains("transformed-src") && !abi_text.contains(&shadow_str),
        ".abi.json leaked shadow path"
    );

    // Verify .swiftmodule raw bytes.
    let swiftmod_bytes = fs::read(&swiftmod).unwrap();
    assert!(
        !bytes_contain(&swiftmod_bytes, b"transformed-src")
            && !bytes_contain(&swiftmod_bytes, shadow_str.as_bytes()),
        ".swiftmodule leaked shadow path"
    );

    // 3. Real iOS Simulator Swift 6 typecheck covering BOTH the `#if canImport(UIKit)` EOF anchor
    //    branch AND Swift 6 `internal import SwiftUI` + `internal import UIKit` + user `struct Group {}`.
    let ios_sdk = xcrun_stdout(&["--sdk", "iphonesimulator", "--show-sdk-path"]);
    let ios_triple = if cfg!(target_arch = "x86_64") {
        "x86_64-apple-ios18.0-simulator"
    } else {
        "arm64-apple-ios18.0-simulator"
    };
    let ios_repo = td.path().join("ios-swift6-repo");
    fs::create_dir_all(ios_repo.join("Sources")).unwrap();
    let ios_card = ios_repo.join("Sources/Swift6Card.swift");
    fs::write(
        &ios_card,
        "internal import SwiftUI\ninternal import UIKit\n\nstruct Group {}\n\nstruct Swift6Card: View {\n    var body: some View {\n        Text(\"ios-s6\").accessibilityIdentifier(\"child_id\")\n    }\n}\n",
    )
    .unwrap();
    let ios_overlay = prepare_repo_source_tags_vfsoverlay(&ios_repo, &cache_dir).unwrap();
    assert_eq!(ios_overlay.swift_files_transformed, 1);
    let ios_overlay_yaml = ios_overlay
        .overlay_path
        .as_ref()
        .expect("ios overlay YAML emitted");
    let ios_tc = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-typecheck",
            "-parse-as-library",
            "-swift-version",
            "6",
            "-enable-upcoming-feature",
            "MemberImportVisibility",
            "-target",
            ios_triple,
            "-sdk",
            &ios_sdk,
            "-vfsoverlay",
        ])
        .arg(ios_overlay_yaml)
        .arg(&ios_card)
        .output()
        .unwrap();
    assert!(
        ios_tc.status.success(),
        "iOS Simulator Swift 6 -typecheck failed on UIKit source-tag footer with `internal import SwiftUI`:\n{}",
        String::from_utf8_lossy(&ios_tc.stderr)
    );
    assert!(
        String::from_utf8_lossy(&ios_tc.stderr).trim().is_empty(),
        "iOS Simulator Swift 6 -typecheck emitted unexpected warnings:\n{}",
        String::from_utf8_lossy(&ios_tc.stderr)
    );
}

#[test]
fn vfsoverlay_shares_clang_implicit_pcm_buckets_and_cross_variant_perfile_cas() {
    let td = tempfile::tempdir().unwrap();
    let sdk = xcrun_stdout(&["--sdk", "macosx", "--show-sdk-path"]);

    // 1. Clang implicit PCM cache bucket identity: plain vs -vfsoverlay must produce 0 extra
    //    Clang PCM buckets under the same -module-cache-path.
    let pcm_repo = td.path().join("pcm-repo");
    let pcm_cache = td.path().join("clang-pcm-cache");
    let pcm_out = td.path().join("pcm-out");
    let vfs_cache = td.path().join("vfs-cache");
    fs::create_dir_all(pcm_repo.join("Sources")).unwrap();
    fs::create_dir_all(&pcm_cache).unwrap();
    fs::create_dir_all(&pcm_out).unwrap();
    let card_src = pcm_repo.join("Sources/CardView.swift");
    fs::write(
        &card_src,
        "import SwiftUI\n\npublic struct PcmCard: View {\n    public var body: some View {\n        Text(\"pcm\")\n    }\n}\n",
    )
    .unwrap();

    let plain_o = pcm_out.join("plain.o");
    let plain_status = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-parse-as-library",
            "-Onone",
            "-c",
            "-module-name",
            "PcmProbe",
            "-target",
            TRIPLE,
            "-sdk",
            &sdk,
            "-module-cache-path",
        ])
        .arg(&pcm_cache)
        .arg(&card_src)
        .arg("-o")
        .arg(&plain_o)
        .output()
        .unwrap();
    assert!(
        plain_status.status.success(),
        "plain swiftc failed:\n{}",
        String::from_utf8_lossy(&plain_status.stderr)
    );
    let pcm_files_plain: BTreeSet<String> = collect_relative_files(&pcm_cache)
        .into_iter()
        .filter(|p| p.ends_with(".pcm"))
        .collect();
    assert!(
        !pcm_files_plain.is_empty(),
        "plain swiftc must populate at least one implicit Clang .pcm bucket"
    );

    let pcm_overlay = prepare_repo_source_tags_vfsoverlay(&pcm_repo, &vfs_cache).unwrap();
    let overlay_yaml = pcm_overlay
        .overlay_path
        .as_ref()
        .expect("overlay YAML emitted");

    let vfs_o = pcm_out.join("vfs.o");
    let vfs_status = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-parse-as-library",
            "-Onone",
            "-c",
            "-module-name",
            "PcmProbe",
            "-target",
            TRIPLE,
            "-sdk",
            &sdk,
            "-module-cache-path",
        ])
        .arg(&pcm_cache)
        .arg("-vfsoverlay")
        .arg(overlay_yaml)
        .arg(&card_src)
        .arg("-o")
        .arg(&vfs_o)
        .output()
        .unwrap();
    assert!(
        vfs_status.status.success(),
        "-vfsoverlay swiftc failed:\n{}",
        String::from_utf8_lossy(&vfs_status.stderr)
    );
    let pcm_files_after: BTreeSet<String> = collect_relative_files(&pcm_cache)
        .into_iter()
        .filter(|p| p.ends_with(".pcm"))
        .collect();
    assert_eq!(
        pcm_files_after,
        pcm_files_plain,
        "-vfsoverlay created extra Clang implicit PCM buckets: extra={:?}",
        pcm_files_after
            .difference(&pcm_files_plain)
            .collect::<Vec<_>>()
    );

    // 2. Direct Engine end-to-end across plain and --source-tags variants with shared CAS.
    let app_repo = td.path().join("VfsDirectApp");
    let dd_dir = td.path().join("DerivedData");
    let direct_cache = td.path().join("direct-cas");
    fs::create_dir_all(app_repo.join("Sources")).unwrap();
    fs::write(
        app_repo.join("project.yml"),
        r#"name: VfsDirectApp
targets:
  VfsDirectApp:
    type: application
    platform: macOS
    deploymentTarget: "14.0"
    sources:
      - Sources
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.vfsdirectapp
"#,
    )
    .unwrap();
    fs::write(
        app_repo.join("Sources/Model.swift"),
        "public struct AppModel {\n    public static let label = \"model-stable\"\n}\n",
    )
    .unwrap();
    let app_card = app_repo.join("Sources/CardView.swift");
    fs::write(
        &app_card,
        "import SwiftUI\n\npublic struct CardView: View {\n    public init() {}\n    public var body: some View {\n        Text(\"card-v1\")\n    }\n}\n",
    )
    .unwrap();
    let app_main = app_repo.join("Sources/Main.swift");
    fs::write(
        &app_main,
        "import Foundation\n\n@main\nstruct VfsDirectMain {\n    static func main() {\n        let _ = CardView().body\n        print(\"main=\\(#filePath) model=\\(AppModel.label)\")\n    }\n}\n",
    )
    .unwrap();

    // Build 1: plain variant.
    let plain_variant = BuildVariant::plain();
    let plain_work = direct_build_work_dir(&dd_dir, &plain_variant);
    let mut plain_opts = MacosDirectBuildOptions::new(&app_repo, &plain_work, &direct_cache);
    plain_opts.project_kind = LinuxProjectKind::XcodeGen;
    plain_opts.platform = ApplePlatform::MacOs;
    plain_opts.configuration = "Debug".into();
    let built_plain = build_macos_direct(&plain_opts).expect("plain direct macOS build");
    assert_eq!(built_plain.engine, "direct");
    assert_eq!(
        built_plain.variant_id.as_deref(),
        Some(plain_variant.id().as_str())
    );
    assert_eq!(built_plain.transformed_swift_files, 0);
    let plain_exe = resolve_app_bundle_executable(&built_plain.app_path).unwrap();
    let plain_exe_bytes = fs::read(&plain_exe).unwrap();
    assert!(
        !bytes_contain(&plain_exe_bytes, b"xcloom.src:"),
        "plain variant must not contain source tags"
    );

    // Build 2: --source-tags variant sharing the exact same CAS directory.
    let tagged_variant = BuildVariant {
        source_tags: true,
        ..BuildVariant::plain()
    };
    let tagged_work = direct_build_work_dir(&dd_dir, &tagged_variant);
    assert_ne!(plain_work, tagged_work);
    let mut tagged_opts = MacosDirectBuildOptions::new(&app_repo, &tagged_work, &direct_cache);
    tagged_opts.project_kind = LinuxProjectKind::XcodeGen;
    tagged_opts.platform = ApplePlatform::MacOs;
    tagged_opts.configuration = "Debug".into();
    tagged_opts.source_tags = true;
    let built_tagged = build_macos_direct(&tagged_opts).expect("source-tags direct macOS build");
    assert_eq!(built_tagged.engine, "direct");
    assert_eq!(
        built_tagged.variant_id.as_deref(),
        Some(tagged_variant.id().as_str())
    );
    assert_eq!(built_tagged.transformed_swift_files, 1);
    assert_eq!(built_tagged.source_tagged_sites, 1);
    assert!(
        built_tagged.perfile_o_hits >= 1,
        "unmodified sibling files (Model.swift/Main.swift) must share per-file .o CAS hits across plain and --source-tags variants (got perfile_o_hits={}, perfile_o_misses={})",
        built_tagged.perfile_o_hits,
        built_tagged.perfile_o_misses
    );

    // Verify transformed binary contains tag, zero shadow paths, and real #filePath at runtime.
    let tagged_exe = resolve_app_bundle_executable(&built_tagged.app_path).unwrap();
    let tagged_exe_bytes = fs::read(&tagged_exe).unwrap();
    assert!(
        bytes_contain(&tagged_exe_bytes, b"xcloom.src:Sources/CardView.swift:"),
        "--source-tags build must embed xcloom.src tag into app binary"
    );
    assert!(
        !bytes_contain(&tagged_exe_bytes, b"transformed-src"),
        "--source-tags app binary leaked shadow directory path"
    );
    let run_tagged = Command::new(&tagged_exe).output().unwrap();
    assert!(run_tagged.status.success());
    let run_tagged_stdout = String::from_utf8_lossy(&run_tagged.stdout);
    assert!(
        run_tagged_stdout.contains("Sources/Main.swift")
            && run_tagged_stdout.contains("model=model-stable")
            && !run_tagged_stdout.contains("transformed-src"),
        "unexpected tagged runtime output:\n{run_tagged_stdout}"
    );

    // Verify BSP isolation: hot-index.json base_flags NEVER contain -vfsoverlay.
    let hot_idx: DirectHotIndex =
        serde_json::from_str(&fs::read_to_string(tagged_work.join("hot-index.json")).unwrap())
            .unwrap();
    assert!(hot_idx.variant.source_tags);
    assert!(!hot_idx.targets.is_empty());
    for target in &hot_idx.targets {
        assert!(
            !contains_vfsoverlay_arg(&target.base_flags),
            "hot-index.json base_flags leaked -vfsoverlay for {}: {:?}",
            target.target_name,
            target.base_flags
        );
    }

    // Verify zero whole-repo mirror staging and selective shadow materialization.
    assert!(!direct_cache.join("source-tags").exists());
    assert!(!direct_cache.join("hot-opaque-stage").exists());
    let materialized = collect_relative_files(&direct_cache.join("transformed-src"));
    assert_eq!(
        materialized.len(),
        1,
        "only the single transformed SwiftUI file may be materialized: {materialized:?}"
    );
    assert!(
        materialized.iter().all(|p| p.ends_with("/CardView.swift")),
        "expected only CardView.swift shadow, got {materialized:?}"
    );

    // Build 3: modify CardView.swift -> new content-addressed overlay -> must recompile without
    // stale cache hits while Model.swift still hits per-file .o CAS.
    fs::write(
        &app_card,
        "import SwiftUI\n\npublic struct CardView: View {\n    public init() {}\n    public var body: some View {\n        VStack { Text(\"card-v2\"); BadgeV2() }\n    }\n}\n\npublic struct BadgeV2: View {\n    public init() {}\n    public var body: some View {\n        Text(\"badge-v2\")\n    }\n}\n",
    )
    .unwrap();
    let built_v2 = build_macos_direct(&tagged_opts).expect("second source-tags build after edit");
    assert_eq!(built_v2.transformed_swift_files, 1);
    assert_eq!(built_v2.source_tagged_sites, 2);
    let v2_exe = resolve_app_bundle_executable(&built_v2.app_path).unwrap();
    let v2_exe_bytes = fs::read(&v2_exe).unwrap();
    assert!(
        bytes_contain(&v2_exe_bytes, b"card-v2")
            && bytes_contain(&v2_exe_bytes, b":BadgeV2")
            && !bytes_contain(&v2_exe_bytes, b"transformed-src"),
        "edited --source-tags build must recompile new shadow content cleanly"
    );
}

#[test]
fn vfsoverlay_hot_patch_preserves_canonical_source_tags_in_process() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("VfsHotTagApp");
    let dd_dir = td.path().join("DerivedData");
    let cache_dir = td.path().join("cas");
    fs::create_dir_all(repo.join("Sources")).unwrap();

    fs::write(
        repo.join("project.yml"),
        r#"name: VfsHotTagApp
targets:
  VfsHotTagApp:
    type: application
    platform: macOS
    deploymentTarget: "14.0"
    sources:
      - Sources
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.vfshottagapp
"#,
    )
    .unwrap();

    let card_path = repo.join("Sources/CardView.swift");
    fs::write(
        &card_path,
        r#"import SwiftUI

public struct CardView: View {
    public init() {}
    public var body: some View {
        Text("card-hot-v1")
    }
}

public func cardHotMarker() -> String { "hot-v1" }

public func renderCardSummary() -> String {
    let body = CardView().body
    return "body=\(type(of: body)) marker=\(cardHotMarker())"
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("Sources/Main.swift"),
        r#"import Foundation

@main
struct VfsHotTagMain {
    static func main() {
        print("before \(renderCardSummary())")
        fflush(stdout)
        guard let patch = ProcessInfo.processInfo.environment["XCLOOM_VFS_HOT_PATCH"] else { return }
        guard dlopen(patch, RTLD_NOW) != nil else {
            print("dlopen failed: \(String(cString: dlerror()))")
            exit(2)
        }
        print("after \(renderCardSummary())")
    }
}
"#,
    )
    .unwrap();

    let variant = BuildVariant::preview(true, true);
    let work_dir = direct_build_work_dir(&dd_dir, &variant);
    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.hot_ready = true;
    opts.source_tags = true;
    let built = build_macos_direct(&opts).expect("hot_ready + source_tags direct build");
    assert_eq!(built.engine, "direct");
    assert_eq!(built.transformed_swift_files, 1);
    assert_eq!(built.source_tagged_sites, 1);

    let exe = resolve_app_bundle_executable(&built.app_path).expect("app executable");
    let base_bytes = fs::read(&exe).unwrap();
    let expected_tag = b"xcloom.src:Sources/CardView.swift:5:CardView";
    assert!(
        bytes_contain(&base_bytes, expected_tag),
        "baseline hot_ready + source_tags binary must embed canonical repo-relative tag"
    );
    assert!(
        !bytes_contain(&base_bytes, b"transformed-src"),
        "baseline hot_ready + source_tags binary leaked shadow path"
    );

    // Edit CardView.swift while keeping `var body` on line 5 so the tag matches identically.
    fs::write(
        &card_path,
        r#"import SwiftUI

public struct CardView: View {
    public init() {}
    public var body: some View {
        VStack { Text("card-hot-v2"); Text("patched") }
    }
}

public func cardHotMarker() -> String { "hot-v2" }

public func renderCardSummary() -> String {
    let body = CardView().body
    return "body=\(type(of: body)) marker=\(cardHotMarker())"
}
"#,
    )
    .unwrap();

    let patch = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: PathBuf::new(),
        scheme_or_target: None,
        platform: None,
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("hot patch dylib for source-tags variant");
    assert!(
        !patch.requires_full_rebuild,
        "body edit under hot_ready + source_tags must hot-patch in process: {:?}",
        patch.rebuild_reason
    );

    let patch_bytes = fs::read(&patch.dylib_path).unwrap();
    assert!(
        bytes_contain(&patch_bytes, expected_tag),
        "hot-patched dylib must embed identical canonical repo-relative xcloom.src tag"
    );
    assert!(
        bytes_contain(&patch_bytes, b"card-hot-v2"),
        "hot-patched dylib must contain updated view body"
    );
    assert!(
        !bytes_contain(&patch_bytes, b"transformed-src"),
        "hot-patched dylib leaked shadow directory path"
    );

    let run = Command::new(&exe)
        .env("XCLOOM_VFS_HOT_PATCH", &patch.dylib_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "in-process hot-patched app failed:\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains("before body=AnyView marker=hot-v1")
            && stdout.contains("after body=AnyView marker=hot-v2"),
        "in-process dlopen must switch CardView from hot-v1 to hot-v2:\n{stdout}"
    );
}

fn find_file_by_name(root: &Path, filename: &str) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().and_then(|n| n.to_str()) == Some(filename) {
                return Some(p);
            }
        }
    }
    None
}

#[test]
fn vfsoverlay_xcodebuild_source_tags_works_and_stays_incremental() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("VfsXcodebuildApp");
    // Include spaces and parentheses in the cache path to exercise OTHER_SWIFT_FLAGS quoting
    // end-to-end against real xcodebuild.
    let cache_dir = td.path().join("vfs cache (test)");
    let dd_dir = td.path().join("DerivedData");
    fs::create_dir_all(repo.join("Sources")).unwrap();

    fs::write(
        repo.join("project.yml"),
        r#"name: VfsXcodebuildApp
targets:
  VfsXcodebuildApp:
    type: application
    platform: macOS
    deploymentTarget: "14.0"
    sources:
      - Sources
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.vfsxcodebuildapp
      CODE_SIGNING_ALLOWED: "NO"
      ENABLE_DEBUG_DYLIB: "NO"
      GENERATE_INFOPLIST_FILE: "YES"
      SWIFT_COMPILATION_MODE: singlefile
"#,
    )
    .unwrap();

    let card_path = repo.join("Sources/CardView.swift");
    let helper_path = repo.join("Sources/Helper.swift");
    fs::write(
        &card_path,
        r#"import SwiftUI

public struct CardView: View {
    public init() {}
    public var body: some View {
        Text("xb-card-v1")
    }
}
"#,
    )
    .unwrap();
    fs::write(
        &helper_path,
        r#"import Foundation

public struct StableHelper {
    public static func greeting() -> String { "helper-stable" }
}

@main
struct VfsXcodebuildMain {
    static func main() {
        let _ = CardView().body
        print("greeting=\(StableHelper.greeting())")
    }
}
"#,
    )
    .unwrap();

    let generated = Command::new("xcodegen")
        .arg("generate")
        .current_dir(&repo)
        .output()
        .expect("xcodegen must be installed for xcodebuild VFS oracle");
    assert!(
        generated.status.success(),
        "xcodegen generate failed:\n{}",
        String::from_utf8_lossy(&generated.stderr)
    );

    let variant = BuildVariant::preview(true, true);
    let ov1 = prepare_repo_source_tags_vfsoverlay_for_variant(&repo, &variant, &cache_dir).unwrap();
    assert_eq!(ov1.swift_files_transformed, 1);
    assert_eq!(ov1.tagged_sites, 1);
    let ov1_path = ov1
        .overlay_path
        .expect("stable overlay emitted for build 1");

    let run_xcodebuild = |overlay: &Path| {
        let mut extra = vec!["OTHER_SWIFT_FLAGS=$(inherited) -DXCLOOM_XB_PROBE".to_string()];
        merge_vfsoverlay_into_xcodebuild_args(&mut extra, overlay);
        let out = Command::new("/usr/bin/xcodebuild")
            .current_dir(&repo)
            .args([
                "-project",
                "VfsXcodebuildApp.xcodeproj",
                "-scheme",
                "VfsXcodebuildApp",
                "-configuration",
                "Debug",
                "-destination",
                "platform=macOS",
                "-derivedDataPath",
            ])
            .arg(&dd_dir)
            .args(&extra)
            .arg("build")
            .output()
            .expect("xcodebuild invocation");
        assert!(
            out.status.success(),
            "xcodebuild failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    // Build 1: full compile with -vfsoverlay via OTHER_SWIFT_FLAGS.
    run_xcodebuild(&ov1_path);
    let app_path = dd_dir.join("Build/Products/Debug/VfsXcodebuildApp.app");
    let exe_path = resolve_app_bundle_executable(&app_path).expect("xcodebuild app executable");
    let exe_v1 = fs::read(&exe_path).unwrap();
    assert!(
        bytes_contain(&exe_v1, b"xcloom.src:Sources/CardView.swift:5:CardView"),
        "xcodebuild build 1 must embed canonical repo-relative xcloom.src tag"
    );
    assert!(
        bytes_contain(&exe_v1, b"xb-card-v1"),
        "xcodebuild build 1 must contain v1 view body"
    );
    assert!(
        !bytes_contain(&exe_v1, b"transformed-src"),
        "xcodebuild build 1 leaked shadow directory path"
    );

    let helper_o = find_file_by_name(&dd_dir.join("Build/Intermediates.noindex"), "Helper.o")
        .expect("Helper.o produced by build 1");
    let helper_o_mtime_1 = fs::metadata(&helper_o).unwrap().modified().unwrap();

    // Edit ONLY CardView.swift and advance its mtime deterministically (no sleep) so swift-driver
    // sees CardView.swift as newer while Helper.swift remains untouched.
    fs::write(
        &card_path,
        r#"import SwiftUI

public struct CardView: View {
    public init() {}
    public var body: some View {
        VStack { Text("xb-card-v2"); BadgeV2() }
    }
}

public struct BadgeV2: View {
    public init() {}
    public var body: some View {
        Text("xb-badge-v2")
    }
}
"#,
    )
    .unwrap();
    let future_mtime = SystemTime::now() + Duration::from_secs(5);
    fs::OpenOptions::new()
        .write(true)
        .open(&card_path)
        .unwrap()
        .set_modified(future_mtime)
        .unwrap();

    // Build 2: overlay path MUST stay identical per (repo, variant) so swift-driver stays
    // incremental and skips recompiling untouched Helper.swift.
    let ov2 = prepare_repo_source_tags_vfsoverlay_for_variant(&repo, &variant, &cache_dir).unwrap();
    assert_eq!(ov2.swift_files_transformed, 1);
    assert_eq!(ov2.tagged_sites, 2);
    let ov2_path = ov2
        .overlay_path
        .expect("stable overlay emitted for build 2");
    assert_eq!(
        ov2_path, ov1_path,
        "stable per-(repo, variant) overlay path must not change across source edits"
    );

    run_xcodebuild(&ov2_path);
    let helper_o_mtime_2 = fs::metadata(&helper_o).unwrap().modified().unwrap();
    assert_eq!(
        helper_o_mtime_2, helper_o_mtime_1,
        "untouched Helper.o must NOT be recompiled when editing CardView.swift with a stable -vfsoverlay path"
    );

    let exe_v2 = fs::read(&exe_path).unwrap();
    assert!(
        bytes_contain(&exe_v2, b"xb-card-v2")
            && bytes_contain(&exe_v2, b":BadgeV2")
            && !bytes_contain(&exe_v2, b"transformed-src"),
        "xcodebuild build 2 must link updated CardView shadow content without leaking shadow paths"
    );
}
