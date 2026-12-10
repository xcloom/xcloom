//! T1 Real-Toolchain Dual-Worktree Relocation Invariance Oracle (`swiftc` / `swift-frontend` /
//! `clang` / `ld`).
//!
//! Compiles a real mixed Swift + C + ObjC + Link macOS application at two distinct worktree
//! directories (`wt-reloc-a-*` vs `wt-reloc-b-*`) and asserts:
//! 1. Cold-vs-cold (separate CAS dirs, no DWARF): byte-for-byte identical Clang `.o` files and
//!    CAS keys, identical Swift & Clang `ActionKeyBreakdown` digests and `normalized_argv`,
//!    identical Link `normalized_argv` / `tool_ver` / `upstream_abi`, ZERO worktree path leaks in
//!    any `ActionKeyBreakdown`, and ZERO embedded worktree paths in Clang `.o`, Swift `.o`, or the
//!    linked Mach-O executable.
//! 2. Shared-CAS cross-worktree relocation (`wt-reloc-a` -> `wt-reloc-b`, Debug): 100% CAS hit
//!    across Swift, Clang, and Link (`compiled_swift_targets == 0`, `compiled_clang_units == 0`,
//!    `linked_targets == 0`), byte-for-byte identical `ActionKeyBreakdown` digests with
//!    `outcome == Hit`, and byte-for-byte identical executable Mach-O output that runs cleanly.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, ActionCacheOutcome, ActionKeyBreakdown, ActionKind,
    MacosDirectBuildOptions, MacosDirectBuildResult,
};
use xcloom_direct::LinuxProjectKind;

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

/// Write a real Swift + C + ObjC macOS application `.xcodeproj` into `repo`.
fn write_mixed_reloc_app_fixture(repo: &Path) {
    write_file(
        &repo.join("Sources/MathHelper.h"),
        "int c_add(int a, int b);\n",
    );
    write_file(
        &repo.join("Sources/MathHelper.c"),
        "#include \"MathHelper.h\"\nint c_add(int a, int b) { return a + b; }\n",
    );
    write_file(
        &repo.join("Sources/ObjcBridge.h"),
        "#import <Foundation/Foundation.h>\n\nNS_ASSUME_NONNULL_BEGIN\n@interface ObjcBridge : NSObject\n+ (NSString *)tag;\n@end\nNS_ASSUME_NONNULL_END\n",
    );
    write_file(
        &repo.join("Sources/ObjcBridge.m"),
        "@import Foundation;\n#import \"ObjcBridge.h\"\n\n@implementation ObjcBridge\n+ (NSString *)tag {\n    return @\"objc-bridge\";\n}\n@end\n",
    );
    write_file(
        &repo.join("Sources/RelocApp-Bridging-Header.h"),
        "#import \"MathHelper.h\"\n#import \"ObjcBridge.h\"\n",
    );
    write_file(
        &repo.join("Sources/Greeter.swift"),
        "import Foundation\n\nfunc renderGreeting() -> String {\n    let sum = c_add(20, 22)\n    let tag = ObjcBridge.tag()\n    return \"reloc-ok:\\(sum):\\(tag)\"\n}\n",
    );
    write_file(
        &repo.join("Sources/main.swift"),
        "import Foundation\nprint(renderGreeting())\n",
    );

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F10000000000000000000001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = "Sources/MathHelper.c"; sourceTree = "<group>"; };
		F10000000000000000000002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = "Sources/ObjcBridge.m"; sourceTree = "<group>"; };
		F10000000000000000000003 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/Greeter.swift"; sourceTree = "<group>"; };
		F10000000000000000000004 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "Sources/main.swift"; sourceTree = "<group>"; };
		F10000000000000000000005 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = RelocApp.app; sourceTree = BUILT_PRODUCTS_DIR; };

		B10000000000000000000001 = { isa = PBXBuildFile; fileRef = F10000000000000000000001; };
		B10000000000000000000002 = { isa = PBXBuildFile; fileRef = F10000000000000000000002; };
		B10000000000000000000003 = { isa = PBXBuildFile; fileRef = F10000000000000000000003; };
		B10000000000000000000004 = { isa = PBXBuildFile; fileRef = F10000000000000000000004; };

		G10000000000000000000001 = {
			isa = PBXGroup;
			children = (
				F10000000000000000000001,
				F10000000000000000000002,
				F10000000000000000000003,
				F10000000000000000000004,
				F10000000000000000000005,
			);
			sourceTree = "<group>";
		};

		S10000000000000000000001 = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				B10000000000000000000001,
				B10000000000000000000002,
				B10000000000000000000003,
				B10000000000000000000004,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};

		T10000000000000000000001 = {
			isa = PBXNativeTarget;
			buildConfigurationList = C10000000000000000000002;
			buildPhases = ( S10000000000000000000001, );
			buildRules = ();
			dependencies = ();
			name = RelocApp;
			productName = RelocApp;
			productReference = F10000000000000000000005;
			productType = "com.apple.product-type.application";
		};

		P10000000000000000000001 = {
			isa = PBXProject;
			buildConfigurationList = C10000000000000000000001;
			compatibilityVersion = "Xcode 15.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = ( en, Base, );
			mainGroup = G10000000000000000000001;
			targets = ( T10000000000000000000001, );
		};

		C10000000000000000000001 = {
			isa = XCConfigurationList;
			buildConfigurations = ( K10000000000000000000001, K10000000000000000000002, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		C10000000000000000000002 = {
			isa = XCConfigurationList;
			buildConfigurations = ( K10000000000000000000003, K10000000000000000000004, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};

		K10000000000000000000001 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				SDKROOT = macosx;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		K10000000000000000000002 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				SDKROOT = macosx;
				SWIFT_VERSION = 5.0;
			};
			name = Release;
		};
		K10000000000000000000003 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CLANG_ENABLE_MODULES = YES;
				CLANG_MODULES_AUTOLINK = YES;
				GENERATE_INFOPLIST_FILE = YES;
				HEADER_SEARCH_PATHS = "$(SRCROOT)/Sources";
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.RelocApp";
				PRODUCT_NAME = RelocApp;
				SDKROOT = macosx;
				SWIFT_OBJC_BRIDGING_HEADER = "Sources/RelocApp-Bridging-Header.h";
				SWIFT_OPTIMIZATION_LEVEL = "-Onone";
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		K10000000000000000000004 = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CLANG_ENABLE_MODULES = YES;
				CLANG_MODULES_AUTOLINK = YES;
				DEBUG_INFORMATION_FORMAT = none;
				GCC_GENERATE_DEBUGGING_SYMBOLS = NO;
				GENERATE_INFOPLIST_FILE = YES;
				HEADER_SEARCH_PATHS = "$(SRCROOT)/Sources";
				MACOSX_DEPLOYMENT_TARGET = 14.0;
				PRODUCT_BUNDLE_IDENTIFIER = "com.example.RelocApp";
				PRODUCT_NAME = RelocApp;
				SDKROOT = macosx;
				SWIFT_OBJC_BRIDGING_HEADER = "Sources/RelocApp-Bridging-Header.h";
				SWIFT_OPTIMIZATION_LEVEL = "-O";
				SWIFT_VERSION = 5.0;
			};
			name = Release;
		};
	};
	rootObject = P10000000000000000000001;
}
"#;
    write_file(&repo.join("RelocApp.xcodeproj/project.pbxproj"), pbx);
}

fn run_direct_build(
    repo: &Path,
    work_dir: &Path,
    cache_dir: &Path,
    configuration: &str,
) -> MacosDirectBuildResult {
    let mut opts = MacosDirectBuildOptions::new(repo, work_dir, cache_dir);
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::MacOs;
    opts.scheme_or_target = Some("RelocApp".to_string());
    opts.configuration = configuration.to_string();
    opts.global_cache_dir = None;
    opts.code_sign = false;
    build_macos_direct(&opts).unwrap_or_else(|e| {
        panic!(
            "direct macOS {configuration} build at {} failed: {e:#}",
            repo.display()
        )
    })
}

fn exec_app_stdout(app_path: &Path) -> String {
    let bin = app_path.join("Contents/MacOS/RelocApp");
    assert!(bin.is_file(), "expected Mach-O binary at {}", bin.display());
    let out = Command::new(&bin)
        .output()
        .unwrap_or_else(|e| panic!("executing {}: {e}", bin.display()));
    assert!(
        out.status.success(),
        "binary {} failed: stdout={} stderr={}",
        bin.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn bytes_contain_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn collect_files_with_ext(root: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_files_with_ext(&p, ext, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(p);
        }
    }
}

fn breakdown_map(res: &MacosDirectBuildResult) -> BTreeMap<String, &ActionKeyBreakdown> {
    res.action_key_breakdowns
        .iter()
        .map(|b| (b.action_id.clone(), b))
        .collect()
}

#[test]
fn t1_dual_worktree_relocation_invariance_real_swift_clang_link() {
    let wt_a_dir = tempfile::Builder::new()
        .prefix("wt-reloc-a-")
        .tempdir()
        .unwrap();
    let wt_b_dir = tempfile::Builder::new()
        .prefix("wt-reloc-b-longer-dir-")
        .tempdir()
        .unwrap();
    // Explicitly wrap both worktrees behind symlinked parent directories (`sym-* -> real-*`) so
    // Clang's `-fdebug-compilation-dir=/^src` relocation fix is exercised unconditionally even on
    // hosts whose `TMPDIR` contains no symlink.
    let real_a = wt_a_dir.path().join("real-a");
    let real_b = wt_b_dir.path().join("real-b");
    let sym_a = wt_a_dir.path().join("sym-a");
    let sym_b = wt_b_dir.path().join("sym-b");
    fs::create_dir_all(&real_a).unwrap();
    fs::create_dir_all(&real_b).unwrap();
    std::os::unix::fs::symlink(&real_a, &sym_a).unwrap();
    std::os::unix::fs::symlink(&real_b, &sym_b).unwrap();
    let repo_a = sym_a.join("project");
    let repo_b = sym_b.join("project");
    write_mixed_reloc_app_fixture(&repo_a);
    write_mixed_reloc_app_fixture(&repo_b);

    let wt_a_markers = [
        wt_a_dir.path().display().to_string(),
        fs::canonicalize(wt_a_dir.path())
            .unwrap()
            .display()
            .to_string(),
        sym_a.display().to_string(),
        real_a.display().to_string(),
    ];
    let wt_b_markers = [
        wt_b_dir.path().display().to_string(),
        fs::canonicalize(wt_b_dir.path())
            .unwrap()
            .display()
            .to_string(),
        sym_b.display().to_string(),
        real_b.display().to_string(),
    ];

    // -----------------------------------------------------------------------
    // Phase 1: Cold-vs-Cold (separate CAS dirs, Release no-DWARF)
    // -----------------------------------------------------------------------
    let work_a_rel = wt_a_dir.path().join("work-release");
    let cas_a_rel = wt_a_dir.path().join("cas-release");
    let work_b_rel = wt_b_dir.path().join("work-release");
    let cas_b_rel = wt_b_dir.path().join("cas-release");

    let res_a = run_direct_build(&repo_a, &work_a_rel, &cas_a_rel, "Release");
    let res_b = run_direct_build(&repo_b, &work_b_rel, &cas_b_rel, "Release");
    assert_eq!(exec_app_stdout(&res_a.app_path), "reloc-ok:42:objc-bridge");
    assert_eq!(exec_app_stdout(&res_b.app_path), "reloc-ok:42:objc-bridge");

    let map_a = breakdown_map(&res_a);
    let map_b = breakdown_map(&res_b);
    let keys_a: Vec<&String> = map_a.keys().collect();
    let keys_b: Vec<&String> = map_b.keys().collect();
    assert_eq!(keys_a, keys_b, "identical action IDs across worktrees");

    let clang_count = map_a
        .values()
        .filter(|b| b.kind == ActionKind::ClangCompile)
        .count();
    let swift_count = map_a
        .values()
        .filter(|b| {
            matches!(
                b.kind,
                ActionKind::SwiftCompileDriver | ActionKind::SwiftFrontendEmitModule
            )
        })
        .count();
    let link_count = map_a
        .values()
        .filter(|b| b.kind == ActionKind::Link)
        .count();
    assert_eq!(
        clang_count, 2,
        "expected 2 Clang units (.c + .m): {keys_a:?}"
    );
    assert_eq!(swift_count, 1, "expected 1 Swift target: {keys_a:?}");
    assert_eq!(link_count, 1, "expected 1 Link action: {keys_a:?}");

    for (aid, ba) in &map_a {
        let bb = map_b[aid];
        let json_a = serde_json::to_string(ba).unwrap();
        let json_b = serde_json::to_string(bb).unwrap();
        for m in wt_a_markers.iter().chain(&wt_b_markers) {
            assert!(
                !json_a.contains(m),
                "worktree path {m:?} leaked into breakdown A for {aid}: {json_a}"
            );
            assert!(
                !json_b.contains(m),
                "worktree path {m:?} leaked into breakdown B for {aid}: {json_b}"
            );
        }
        assert_eq!(ba.tool_ver, bb.tool_ver, "tool_ver mismatch for {aid}");
        assert_eq!(
            ba.normalized_argv, bb.normalized_argv,
            "normalized_argv mismatch for {aid}"
        );
        assert_eq!(
            ba.upstream_abi, bb.upstream_abi,
            "upstream_abi mismatch for {aid}"
        );
        if ba.kind != ActionKind::Link {
            assert_eq!(
                ba.source_inputs, bb.source_inputs,
                "source_inputs mismatch for {aid}"
            );
            assert_eq!(
                ba.digest, bb.digest,
                "action cache key digest mismatch for {aid}"
            );
        }
    }

    // Clang `.o` files must be byte-for-byte identical with identical CAS keys and zero path leaks.
    let mut clang_objs_a = Vec::new();
    let mut clang_objs_b = Vec::new();
    collect_files_with_ext(&cas_a_rel.join("clang"), "o", &mut clang_objs_a);
    collect_files_with_ext(&cas_b_rel.join("clang"), "o", &mut clang_objs_b);
    clang_objs_a.sort();
    clang_objs_b.sort();
    assert_eq!(clang_objs_a.len(), 2);
    assert_eq!(clang_objs_a.len(), clang_objs_b.len());
    for (oa, ob) in clang_objs_a.iter().zip(&clang_objs_b) {
        assert_eq!(
            oa.file_name(),
            ob.file_name(),
            "Clang CAS .o key filename must be worktree-independent"
        );
        let ba = fs::read(oa).unwrap();
        let bb = fs::read(ob).unwrap();
        assert_eq!(
            ba,
            bb,
            "Clang .o {} must be byte-for-byte identical across worktrees",
            oa.display()
        );
        for m in wt_a_markers.iter().chain(&wt_b_markers) {
            assert!(
                !bytes_contain_subslice(&ba, m.as_bytes()),
                "worktree path {m:?} leaked into Clang .o {}",
                oa.display()
            );
        }
    }

    // Release no-DWARF Swift `.o` files and linked executables must contain zero embedded
    // worktree paths.
    let mut swift_objs_a = Vec::new();
    collect_files_with_ext(&work_a_rel, "o", &mut swift_objs_a);
    assert!(
        !swift_objs_a.is_empty(),
        "expected compiled Swift .o files under {}",
        work_a_rel.display()
    );
    for so in &swift_objs_a {
        let bytes = fs::read(so).unwrap();
        for m in &wt_a_markers {
            assert!(
                !bytes_contain_subslice(&bytes, m.as_bytes()),
                "worktree path {m:?} leaked into Swift .o {}",
                so.display()
            );
        }
    }
    let bin_a_bytes = fs::read(res_a.app_path.join("Contents/MacOS/RelocApp")).unwrap();
    let bin_b_bytes = fs::read(res_b.app_path.join("Contents/MacOS/RelocApp")).unwrap();
    for m in &wt_a_markers {
        assert!(
            !bytes_contain_subslice(&bin_a_bytes, m.as_bytes()),
            "worktree path {m:?} leaked into linked Mach-O A"
        );
    }
    for m in &wt_b_markers {
        assert!(
            !bytes_contain_subslice(&bin_b_bytes, m.as_bytes()),
            "worktree path {m:?} leaked into linked Mach-O B"
        );
    }

    // -----------------------------------------------------------------------
    // Phase 2: Shared-CAS Cross-Worktree Relocation (Debug, `wt-reloc-a` -> `wt-reloc-b`)
    // -----------------------------------------------------------------------
    let shared_cas = wt_a_dir.path().join("shared-cas-debug");
    let work_a_dbg = wt_a_dir.path().join("work-debug");
    let work_b_dbg = wt_b_dir.path().join("work-debug");

    let dbg_a = run_direct_build(&repo_a, &work_a_dbg, &shared_cas, "Debug");
    assert_eq!(exec_app_stdout(&dbg_a.app_path), "reloc-ok:42:objc-bridge");
    assert!(dbg_a.compiled_swift_targets >= 1);
    assert!(dbg_a.compiled_clang_units >= 2);
    assert!(dbg_a.linked_targets >= 1);

    let dbg_b = run_direct_build(&repo_b, &work_b_dbg, &shared_cas, "Debug");
    assert_eq!(exec_app_stdout(&dbg_b.app_path), "reloc-ok:42:objc-bridge");
    assert_eq!(
        dbg_b.compiled_swift_targets, 0,
        "wt-reloc-b must hit Swift CAS from wt-reloc-a"
    );
    assert_eq!(
        dbg_b.compiled_clang_units, 0,
        "wt-reloc-b must hit Clang CAS from wt-reloc-a"
    );
    assert_eq!(
        dbg_b.linked_targets, 0,
        "wt-reloc-b must hit Link CAS from wt-reloc-a"
    );
    assert!(
        dbg_b.cas_hits >= 4,
        "expected >= 4 cross-worktree CAS hits (2 Clang + 1 Swift + 1 Link), got {}",
        dbg_b.cas_hits
    );

    let dbg_map_a = breakdown_map(&dbg_a);
    let dbg_map_b = breakdown_map(&dbg_b);
    assert_eq!(
        dbg_map_a.keys().collect::<Vec<_>>(),
        dbg_map_b.keys().collect::<Vec<_>>()
    );
    for (aid, ba) in &dbg_map_a {
        let bb = dbg_map_b[aid];
        assert_eq!(
            bb.outcome,
            ActionCacheOutcome::Hit,
            "expected Hit outcome for {aid} on relocated worktree"
        );
        assert_eq!(
            ba.digest, bb.digest,
            "shared-CAS relocated digest mismatch for {aid}"
        );
        assert_eq!(
            ba.normalized_argv, bb.normalized_argv,
            "shared-CAS relocated normalized_argv mismatch for {aid}"
        );
    }

    let dbg_bin_a = fs::read(dbg_a.app_path.join("Contents/MacOS/RelocApp")).unwrap();
    let dbg_bin_b = fs::read(dbg_b.app_path.join("Contents/MacOS/RelocApp")).unwrap();
    assert_eq!(
        dbg_bin_a, dbg_bin_b,
        "shared-CAS cross-worktree build must produce byte-for-byte identical Mach-O binary"
    );

    // Even with Debug `-g` enabled, Clang `.o` files must contain ZERO worktree path leaks
    // (`-fdebug-prefix-map` + `-fdebug-compilation-dir=/^src`).
    let mut dbg_clang_objs = Vec::new();
    collect_files_with_ext(&shared_cas.join("clang"), "o", &mut dbg_clang_objs);
    assert_eq!(dbg_clang_objs.len(), 2);
    for co in &dbg_clang_objs {
        let bytes = fs::read(co).unwrap();
        for m in wt_a_markers.iter().chain(&wt_b_markers) {
            assert!(
                !bytes_contain_subslice(&bytes, m.as_bytes()),
                "worktree path {m:?} leaked into Debug Clang .o {}",
                co.display()
            );
        }
    }
}
