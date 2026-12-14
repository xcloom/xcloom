//! T1 Real-Build Oracle for Direct Build Receipt Soundness Under Mid-Build Input Mutation.
//!
//! Verifies with real `swiftc`, `ld`, `xcloom-sign`, and a real macOS `.xcodeproj` app:
//! 1. When a trusted `PBXShellScriptBuildPhase` mutates a tracked source file mid-build
//!    (`mtime >= build_start`), build #1 succeeds with the pre-mutation binary, skips writing
//!    the fast-path receipt with structured `ReceiptSkipReason::InputMtimeAfterBuildStart` and
//!    `receipt_skip_path == Some("Sources/Marker.swift")`, and build #2 does NOT serve a stale
//!    no-op receipt — it recompiles and produces a binary reflecting the mutated source. Once
//!    the script stops mutating on build #2, build #2 writes the receipt and build #3 hits the
//!    fast-path receipt.
//! 2. Positive control: a clean build without mid-build mutation persists the receipt on build #1
//!    (`receipt_skip_reason == None`) and takes the fast no-op receipt path on build #2.
//! 3. Non-memoizable always-run script phase: build #1 reports the script phase in
//!    `always_run_scripts` and skips receipt persistence with `ScriptsNotMemoizable`.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, MacosDirectBuildOptions, MacosDirectBuildResult, ReceiptSkipReason,
};
use xcloom_direct::{LinuxProjectKind, PbxScriptStage};

fn set_mtime_seconds_ago(path: &Path, seconds_ago: u64) {
    let target_time = SystemTime::now()
        .checked_sub(Duration::from_secs(seconds_ago))
        .expect("system clock after target offset");
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("opening {} for set_modified: {e}", path.display()))
        .set_modified(target_time)
        .unwrap_or_else(|e| panic!("set_modified failed for {}: {e}", path.display()));
}

fn backdate_tree_files(dir: &Path, seconds_ago: u64) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.file_name().and_then(|s| s.to_str()) == Some(".git") {
            continue;
        }
        if p.is_dir() {
            backdate_tree_files(&p, seconds_ago);
        } else if p.is_file() {
            set_mtime_seconds_ago(&p, seconds_ago);
        }
    }
}

fn init_git_repo(repo: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "oracle@xcloom.local"][..],
        &["config", "user.name", "XCLoom Oracle"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "initial"][..],
    ] {
        let out = Command::new("/usr/bin/git")
            .args(args)
            .current_dir(repo)
            .output()
            .expect("running /usr/bin/git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn write_demo_macos_project(repo: &Path, post_link_script: Option<(&str, &str)>) {
    fs::create_dir_all(repo.join("Sources")).expect("create Sources");
    fs::create_dir_all(repo.join("ReceiptDemo.xcodeproj")).expect("create xcodeproj");

    fs::write(
        repo.join("Sources/main.swift"),
        "import Foundation\nprint(APP_MARKER)\n",
    )
    .expect("write main.swift");
    fs::write(
        repo.join("Sources/Marker.swift"),
        "let APP_MARKER = \"v1\"\n",
    )
    .expect("write Marker.swift");
    fs::write(
        repo.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>ReceiptDemo</string>
    <key>CFBundleIdentifier</key>
    <string>org.xcloom.receiptdemo</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>ReceiptDemo</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
</dict>
</plist>
"#,
    )
    .expect("write Info.plist");

    let (script_phase_def, script_phase_ref) = match post_link_script {
        Some((name, body)) => {
            let escaped = body
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n");
            let def = format!(
                "\t\tFF0000000000000000000004 = {{\n\t\t\tisa = PBXShellScriptBuildPhase;\n\t\t\talwaysOutOfDate = 1;\n\t\t\tbuildActionMask = 2147483647;\n\t\t\tfiles = ();\n\t\t\tinputPaths = ();\n\t\t\tname = \"{name}\";\n\t\t\toutputPaths = ();\n\t\t\trunOnlyForDeploymentPostprocessing = 0;\n\t\t\tshellPath = /bin/sh;\n\t\t\tshellScript = \"{escaped}\";\n\t\t}};\n"
            );
            (def, "\t\t\t\tFF0000000000000000000004,\n".to_string())
        }
        None => (String::new(), String::new()),
    };

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		BB0000000000000000000001 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000001; }};
		BB0000000000000000000002 = {{ isa = PBXBuildFile; fileRef = AA0000000000000000000002; }};
		AA0000000000000000000001 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/main.swift"; sourceTree = "<group>"; }};
		AA0000000000000000000002 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/Marker.swift"; sourceTree = "<group>"; }};
		AA0000000000000000000003 = {{ isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = "Info.plist"; sourceTree = "<group>"; }};
		AA0000000000000000000004 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = ReceiptDemo.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		EE0000000000000000000001 = {{
			isa = PBXGroup;
			children = (
				AA0000000000000000000001,
				AA0000000000000000000002,
				AA0000000000000000000003,
				AA0000000000000000000004,
			);
			sourceTree = "<group>";
		}};
		FF0000000000000000000001 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				BB0000000000000000000001,
				BB0000000000000000000002,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		FF0000000000000000000002 = {{
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = ();
			runOnlyForDeploymentPostprocessing = 0;
		}};
		FF0000000000000000000003 = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = ();
			runOnlyForDeploymentPostprocessing = 0;
		}};
{script_phase_def}		110000000000000000000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = (
				FF0000000000000000000001,
				FF0000000000000000000002,
				FF0000000000000000000003,
{script_phase_ref}			);
			buildRules = ();
			dependencies = ();
			name = ReceiptDemo;
			productName = ReceiptDemo;
			productReference = AA0000000000000000000004;
			productType = "com.apple.product-type.application";
		}};
		220000000000000000000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 330000000000000000000001 );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		220000000000000000000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 330000000000000000000002 );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		330000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				MACOSX_DEPLOYMENT_TARGET = 13.0;
				SDKROOT = macosx;
				SWIFT_VERSION = 5.0;
			}};
			name = Debug;
		}};
		330000000000000000000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				INFOPLIST_FILE = Info.plist;
				MACOSX_DEPLOYMENT_TARGET = 13.0;
				PRODUCT_BUNDLE_IDENTIFIER = org.xcloom.receiptdemo;
				PRODUCT_NAME = ReceiptDemo;
				SDKROOT = macosx;
				SWIFT_VERSION = 5.0;
			}};
			name = Debug;
		}};
		440000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 110000000000000000000001 );
		}};
	}};
	rootObject = 440000000000000000000001;
}}
"#
    );
    fs::write(repo.join("ReceiptDemo.xcodeproj/project.pbxproj"), pbx)
        .expect("write project.pbxproj");
    init_git_repo(repo);
    backdate_tree_files(repo, 10);
}

fn run_macos_direct_build(
    repo: &Path,
    work_dir: &Path,
    cache_dir: &Path,
) -> MacosDirectBuildResult {
    let mut opts = MacosDirectBuildOptions::new(
        repo.join("ReceiptDemo.xcodeproj"),
        work_dir.to_path_buf(),
        cache_dir.to_path_buf(),
    );
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.scheme_or_target = Some("ReceiptDemo".to_string());
    opts.configuration = "Debug".to_string();
    opts.platform = ApplePlatform::MacOs;
    opts.allow_untrusted_plugins = true;
    opts.allow_run_scripts = true;
    opts.code_sign = true;
    build_macos_direct(&opts).expect("build_macos_direct must succeed")
}

fn run_built_macos_app(app_path: &Path) -> String {
    let bin = app_path.join("Contents/MacOS/ReceiptDemo");
    let out = Command::new(&bin)
        .output()
        .unwrap_or_else(|e| panic!("executing {}: {e}", bin.display()));
    assert!(
        out.status.success(),
        "built app {} failed: {}",
        bin.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn assert_additive_timings(res: &MacosDirectBuildResult, label: &str) {
    let total_ms = (res.total_seconds * 1000.0).ceil() as u64;
    let attributed = res.phase_timings_ms.attributed_ms();
    assert!(
        attributed <= total_ms,
        "{label}: additive phase sum {attributed}ms exceeded total wall {total_ms}ms: {:?}",
        res.phase_timings_ms
    );
}

#[test]
fn mid_build_input_mutation_skips_receipt_and_rebuilds_mutated_output() {
    let td = tempfile::tempdir().expect("tempdir");
    let repo: PathBuf = td.path().join("repo");
    let work = td.path().join("work");
    let cache = td.path().join("cache");
    fs::create_dir_all(&repo).expect("mkdir repo");

    // PostLink always-run script mutates a tracked source file (`Sources/Marker.swift`) mid-build
    // on build #1 so `mtime >= build_start_time`, then becomes a no-op once `"v2"` is in place.
    let mutating_script = r#"if grep -q '"v1"' "$SRCROOT/Sources/Marker.swift"; then
  printf 'let APP_MARKER = "v2"\n' > "$SRCROOT/Sources/Marker.swift"
fi
"#;
    write_demo_macos_project(&repo, Some(("Mutate Marker Mid-Build", mutating_script)));

    // Build #1: compiles "v1", PostLink script mutates Sources/Marker.swift to "v2".
    let res1 = run_macos_direct_build(&repo, &work, &cache);
    assert_eq!(run_built_macos_app(&res1.app_path), "v1");
    assert_eq!(
        res1.receipt_skip_reason,
        Some(ReceiptSkipReason::InputMtimeAfterBuildStart),
        "mid-build source mutation must skip saving the receipt with input_mtime_after_build_start"
    );
    assert_eq!(
        res1.receipt_skip_path.as_deref(),
        Some("Sources/Marker.swift"),
        "structured receipt skip path must identify the mutated file"
    );
    assert!(
        res1.always_run_scripts
            .iter()
            .any(|p| p.name == "Mutate Marker Mid-Build" && p.stage == PbxScriptStage::PostLink),
        "always_run_scripts must report the executed always-run script phase: {:?}",
        res1.always_run_scripts
    );
    assert_additive_timings(&res1, "build1");

    // Build #2: MUST NOT hit a stale no-op receipt; must compile the mutated "v2" marker
    // and now save a clean receipt because the script no longer modifies Marker.swift.
    let res2 = run_macos_direct_build(&repo, &work, &cache);
    assert_eq!(
        run_built_macos_app(&res2.app_path),
        "v2",
        "build #2 must pick up the mid-build mutation instead of serving a stale receipt"
    );
    assert_eq!(
        res2.receipt_skip_reason, None,
        "build #2 had no mid-build mutation and must persist a valid receipt"
    );
    assert_eq!(res2.receipt_skip_path, None);
    assert!(
        res2.compiled_swift_targets >= 1,
        "build #2 must actually recompile Swift after Marker.swift changed"
    );
    assert_additive_timings(&res2, "build2");

    // Build #3: unchanged inputs after build #2 saved the receipt must hit the fast receipt path.
    let res3 = run_macos_direct_build(&repo, &work, &cache);
    assert_eq!(run_built_macos_app(&res3.app_path), "v2");
    assert!(!res1.receipt_hit && !res2.receipt_hit);
    assert!(res3.receipt_hit);
    assert_eq!((res3.cas_hits, res3.cas_misses), (0, 0));
    assert_eq!(res3.receipt_skip_reason, None);
    assert_eq!(res3.compiled_swift_targets, 0);
    assert_eq!(res3.linked_targets, 0);
    assert!(
        res3.always_run_scripts.is_empty(),
        "fast receipt hit must not re-run always-run script phases"
    );
    assert!(
        res3.trace_spans
            .first()
            .is_some_and(|s| s.name.starts_with("Cached receipt ")),
        "build #3 must be served from the persisted receipt: {:?}",
        res3.trace_spans
    );
    assert_additive_timings(&res3, "build3");
}

#[test]
fn clean_build_persists_receipt_and_hits_fast_path_on_noop_rebuild() {
    let td = tempfile::tempdir().expect("tempdir");
    let repo: PathBuf = td.path().join("repo");
    let work = td.path().join("work");
    let cache = td.path().join("cache");
    fs::create_dir_all(&repo).expect("mkdir repo");

    write_demo_macos_project(&repo, None);

    let res1 = run_macos_direct_build(&repo, &work, &cache);
    assert_eq!(run_built_macos_app(&res1.app_path), "v1");
    assert_eq!(res1.receipt_skip_reason, None);
    assert_eq!(res1.receipt_skip_path, None);
    assert!(res1.always_run_scripts.is_empty());
    assert_additive_timings(&res1, "clean_build1");

    let res2 = run_macos_direct_build(&repo, &work, &cache);
    assert_eq!(run_built_macos_app(&res2.app_path), "v1");
    assert_eq!(res2.receipt_skip_reason, None);
    assert_eq!(res2.compiled_swift_targets, 0);
    assert_eq!(res2.linked_targets, 0);
    assert!(
        res2.trace_spans
            .first()
            .is_some_and(|s| s.name.starts_with("Cached receipt ")),
        "clean rebuild must hit the fast no-op receipt path: {:?}",
        res2.trace_spans
    );
    assert_additive_timings(&res2, "clean_build2");
}

#[test]
fn non_memoizable_always_run_script_surfaces_structured_skip_reason() {
    let td = tempfile::tempdir().expect("tempdir");
    let repo: PathBuf = td.path().join("repo");
    let work = td.path().join("work");
    let cache = td.path().join("cache");
    fs::create_dir_all(&repo).expect("mkdir repo");

    // Calling `date` makes the script non-memoizable under `script_text_is_memoizable`.
    write_demo_macos_project(
        &repo,
        Some((
            "Stamp Build Date",
            "date +%s > \"$DERIVED_FILE_DIR/stamp.txt\"\n",
        )),
    );

    let res = run_macos_direct_build(&repo, &work, &cache);
    assert_eq!(run_built_macos_app(&res.app_path), "v1");
    assert_eq!(
        res.receipt_skip_reason,
        Some(ReceiptSkipReason::ScriptsNotMemoizable)
    );
    assert_eq!(res.receipt_skip_path, None);
    assert_eq!(res.always_run_scripts.len(), 1);
    assert_eq!(res.always_run_scripts[0].name, "Stamp Build Date");
    assert_eq!(res.always_run_scripts[0].stage, PbxScriptStage::PostLink);
    assert!(!res.always_run_scripts[0].memo_hit);
    assert_additive_timings(&res, "non_memoizable_build");
}
