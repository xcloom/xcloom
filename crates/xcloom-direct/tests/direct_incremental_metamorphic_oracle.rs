//! T1 Metamorphic Incremental Soundness Oracle for the macOS Direct Build Engine.
//!
//! Property tested: `Dirty Incremental == Clean Cold` across 7 real source, bridging-header,
//! `.xcconfig`, project-graph (add / rename / delete `.swift`), `.xcassets` color JSON, and
//! same-`mtime` content mutations on a real multi-file iOS Simulator `.xcodeproj`.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::{c_char, c_int, c_long, CString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, MacosDirectBuildOptions, MacosDirectBuildResult,
};
use xcloom_direct::LinuxProjectKind;
use xcloom_pack::diff_oracle::{diff_xcarchives, ArchiveDiffOptions};
use xcloom_sign::verify_signature_pure;

#[repr(C)]
struct TimeVal {
    tv_sec: c_long,
    tv_usec: c_int,
}

unsafe extern "C" {
    fn utimes(path: *const c_char, times: *const TimeVal) -> c_int;
}

fn restore_atime_mtime_via_utimes(
    path: &Path,
    atime_sec: i64,
    atime_usec: i32,
    mtime_sec: i64,
    mtime_usec: i32,
) {
    let cpath = CString::new(path.as_os_str().as_bytes()).expect("valid C path");
    let tv = [
        TimeVal {
            tv_sec: atime_sec as c_long,
            tv_usec: atime_usec as c_int,
        },
        TimeVal {
            tv_sec: mtime_sec as c_long,
            tv_usec: mtime_usec as c_int,
        },
    ];
    let rc = unsafe { utimes(cpath.as_ptr(), tv.as_ptr()) };
    assert_eq!(rc, 0, "utimes failed for {}", path.display());
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    hex::encode(Sha256::digest(&bytes))
}

fn binary_contains_ascii(path: &Path, needle: &str) -> bool {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    bytes.windows(n.len()).any(|w| w == n)
}

fn exported_c_symbols_nm(binary: &Path) -> BTreeSet<String> {
    let out = Command::new("/usr/bin/nm")
        .args(["-gU", "-j"])
        .arg(binary)
        .output()
        .expect("running /usr/bin/nm");
    assert!(
        out.status.success(),
        "nm failed on {}: {}",
        binary.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn assetutil_info_json(car_path: &Path) -> serde_json::Value {
    let out = Command::new("/usr/bin/assetutil")
        .args(["--info"])
        .arg(car_path)
        .output()
        .expect("running /usr/bin/assetutil --info");
    assert!(
        out.status.success(),
        "assetutil --info failed on {}: {}",
        car_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let mut val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse assetutil JSON");
    // `assetutil --info` reports the catalog file's build/mtime `Timestamp` in the header object;
    // strip only that volatile timestamp while comparing every rendition, color, and SHA1Digest.
    if let Some(arr) = val.as_array_mut() {
        for item in arr {
            if let Some(obj) = item.as_object_mut() {
                obj.remove("Timestamp");
            }
        }
    }
    val
}

/// Write a real multi-file iOS Simulator `.xcodeproj` referencing:
/// - `Configs/App.xcconfig` via `baseConfigurationReference`
/// - `App/Bridge.h` via `SWIFT_OBJC_BRIDGING_HEADER`
/// - `App/Assets.xcassets` via `PBXResourcesBuildPhase`
/// - an arbitrary list of Swift source paths under `source_root`
fn write_pbxproj(repo: &Path, swift_rel_paths: &[&str]) {
    let mut file_refs = String::new();
    let mut build_files = String::new();
    let mut group_children = String::new();
    let mut source_phase_files = String::new();

    for (idx, rel) in swift_rel_paths.iter().enumerate() {
        let fref_id = format!("AA{:022X}", idx + 1);
        let bfile_id = format!("BB{:022X}", idx + 1);
        file_refs.push_str(&format!(
            "\t\t{fref_id} = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = \"{rel}\"; sourceTree = \"<group>\"; }};\n"
        ));
        build_files.push_str(&format!(
            "\t\t{bfile_id} = {{ isa = PBXBuildFile; fileRef = {fref_id}; }};\n"
        ));
        group_children.push_str(&format!("\t\t\t\t{fref_id},\n"));
        source_phase_files.push_str(&format!("\t\t\t\t{bfile_id},\n"));
    }

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
{build_files}		CC0000000000000000000001 = {{ isa = PBXBuildFile; fileRef = DD0000000000000000000003; }};
{file_refs}		DD0000000000000000000001 = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; path = "App/Bridge.h"; sourceTree = "<group>"; }};
		DD0000000000000000000002 = {{ isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = "Configs/App.xcconfig"; sourceTree = "<group>"; }};
		DD0000000000000000000003 = {{ isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = "App/Assets.xcassets"; sourceTree = "<group>"; }};
		DD0000000000000000000004 = {{ isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = MetaDemo.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		EE0000000000000000000001 = {{
			isa = PBXGroup;
			children = (
{group_children}				DD0000000000000000000001,
				DD0000000000000000000002,
				DD0000000000000000000003,
				DD0000000000000000000004,
			);
			sourceTree = "<group>";
		}};
		FF0000000000000000000001 = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
{source_phase_files}			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		FF0000000000000000000002 = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				CC0000000000000000000001,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		110000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				MARKETING_VERSION = 1.0;
				CURRENT_PROJECT_VERSION = 1;
				SWIFT_VERSION = 5.0;
				TARGETED_DEVICE_FAMILY = 1;
			}};
			name = Debug;
		}};
		110000000000000000000002 = {{
			isa = XCBuildConfiguration;
			baseConfigurationReference = DD0000000000000000000002;
			buildSettings = {{
				PRODUCT_NAME = MetaDemo;
				PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.metademo";
				GENERATE_INFOPLIST_FILE = YES;
				SWIFT_OBJC_BRIDGING_HEADER = "App/Bridge.h";
				ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME = BrandAccent;
			}};
			name = Debug;
		}};
		220000000000000000000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000001, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		220000000000000000000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = ( 110000000000000000000002, );
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		330000000000000000000001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 220000000000000000000002;
			buildPhases = (
				FF0000000000000000000001,
				FF0000000000000000000002,
			);
			dependencies = ();
			name = MetaDemo;
			productName = MetaDemo;
			productReference = DD0000000000000000000004;
			productType = "com.apple.product-type.application";
		}};
		440000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 220000000000000000000001;
			compatibilityVersion = "Xcode 14.0";
			mainGroup = EE0000000000000000000001;
			targets = ( 330000000000000000000001, );
		}};
	}};
	rootObject = 440000000000000000000001;
}}
"#
    );

    let proj_dir = repo.join("MetaDemo.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();
}

fn write_brand_color(repo: &Path, r: &str, g: &str, b: &str) {
    let colorset = repo.join("App/Assets.xcassets/BrandAccent.colorset");
    fs::create_dir_all(&colorset).unwrap();
    fs::write(
        repo.join("App/Assets.xcassets/Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        colorset.join("Contents.json"),
        format!(
            r#"{{
  "colors": [
    {{
      "color": {{
        "color-space": "srgb",
        "components": {{
          "alpha": "1.000",
          "blue": "{b}",
          "green": "{g}",
          "red": "{r}"
        }}
      }},
      "idiom": "universal"
    }}
  ],
  "info": {{
    "author": "xcode",
    "version": 1
  }}
}}
"#
        ),
    )
    .unwrap();
}

fn run_direct_sim_build(repo: &Path, work_dir: &Path, cache_dir: &Path) -> MacosDirectBuildResult {
    let mut opts = MacosDirectBuildOptions::new(repo, work_dir, cache_dir);
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some("MetaDemo".into());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    let res = build_macos_direct(&opts).expect("direct macOS simulator build must succeed");
    assert_eq!(res.platform, "ios-simulator");
    assert!(
        res.app_path.is_dir(),
        "expected .app bundle at {}",
        res.app_path.display()
    );
    res
}

fn assert_dirty_equals_cold(
    step_label: &str,
    dirty_app: &Path,
    cold_app: &Path,
    must_contain_markers: &[&str],
    must_not_contain_markers: &[&str],
    must_have_symbols: &[&str],
    must_not_have_symbols: &[&str],
) {
    // 1. Both bundles must pass pure-Rust code signature verification.
    let dirty_sig = verify_signature_pure(dirty_app).expect("verify dirty app signature");
    let cold_sig = verify_signature_pure(cold_app).expect("verify cold app signature");
    assert!(
        dirty_sig.valid,
        "[{step_label}] dirty app signature invalid: {dirty_sig:?}"
    );
    assert!(
        cold_sig.valid,
        "[{step_label}] cold app signature invalid: {cold_sig:?}"
    );

    // 2. Compare full `.app` bundles via `xcloom_pack::diff_oracle::diff_xcarchives`.
    //    Structural equivalence MUST hold unconditionally (exact file tree, POSIX +x bits,
    //    Info.plist dictionaries, Mach-O archs & LC_BUILD_VERSION).
    //    Non-Mach-O resources (Assets.car, plists, etc.) must match byte-for-byte.
    let diff = diff_xcarchives(dirty_app, cold_app, &ArchiveDiffOptions::default())
        .expect("diff_xcarchives(dirty_app, cold_app)");
    assert!(
        diff.structurally_equivalent,
        "[{step_label}] Dirty Incremental vs Clean Cold structural mismatch: {:?}",
        diff.mismatches
    );
    let non_macho_mismatches: Vec<_> = diff
        .mismatches
        .iter()
        .filter(|m| m.category != "macho_content")
        .collect();
    assert!(
        non_macho_mismatches.is_empty(),
        "[{step_label}] Dirty Incremental vs Clean Cold non-Mach-O mismatch: {non_macho_mismatches:?}"
    );

    // 3. Assets.car must match byte-for-byte AND parse cleanly with Apple `/usr/bin/assetutil --info`.
    let dirty_car = dirty_app.join("Assets.car");
    let cold_car = cold_app.join("Assets.car");
    assert!(
        dirty_car.is_file(),
        "[{step_label}] dirty app missing Assets.car"
    );
    assert!(
        cold_car.is_file(),
        "[{step_label}] cold app missing Assets.car"
    );
    assert_eq!(
        sha256_file(&dirty_car),
        sha256_file(&cold_car),
        "[{step_label}] Assets.car SHA-256 diverged between Dirty Incremental and Clean Cold"
    );
    assert_eq!(
        assetutil_info_json(&dirty_car),
        assetutil_info_json(&cold_car),
        "[{step_label}] assetutil --info diverged between Dirty Incremental and Clean Cold"
    );

    // 4. Mach-O executable marker & symbol equivalence via `/usr/bin/nm -gU -j`.
    let dirty_bin = dirty_app.join("MetaDemo");
    let cold_bin = cold_app.join("MetaDemo");
    for marker in must_contain_markers {
        assert!(
            binary_contains_ascii(&cold_bin, marker),
            "[{step_label}] Clean Cold binary missing expected marker '{marker}'"
        );
        assert!(
            binary_contains_ascii(&dirty_bin, marker),
            "[{step_label}] INCREMENTAL SOUNDNESS BUG: Dirty Incremental binary missing marker '{marker}' present in Clean Cold"
        );
    }
    for stale in must_not_contain_markers {
        assert!(
            !binary_contains_ascii(&cold_bin, stale),
            "[{step_label}] Clean Cold binary unexpectedly contains stale marker '{stale}'"
        );
        assert!(
            !binary_contains_ascii(&dirty_bin, stale),
            "[{step_label}] INCREMENTAL SOUNDNESS BUG: Dirty Incremental binary retained stale marker '{stale}'"
        );
    }

    let dirty_syms = exported_c_symbols_nm(&dirty_bin);
    let cold_syms = exported_c_symbols_nm(&cold_bin);
    assert_eq!(
        dirty_syms, cold_syms,
        "[{step_label}] INCREMENTAL SOUNDNESS BUG: exported Mach-O symbols diverged (dirty - cold = {:?}, cold - dirty = {:?})",
        dirty_syms.difference(&cold_syms).collect::<Vec<_>>(),
        cold_syms.difference(&dirty_syms).collect::<Vec<_>>()
    );
    for sym in must_have_symbols {
        assert!(
            dirty_syms.contains(*sym),
            "[{step_label}] missing expected exported symbol '{sym}'"
        );
    }
    for sym in must_not_have_symbols {
        assert!(
            !dirty_syms.contains(*sym),
            "[{step_label}] stale exported symbol '{sym}' still linked in binary"
        );
    }
}

#[test]
fn direct_macos_incremental_metamorphic_seven_mutations_match_clean_cold() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MetaDemoRepo");
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("Configs")).unwrap();

    // Persistent dirty work & cache dirs reused across the baseline and all 7 mutations.
    let dirty_work = td.path().join("dirty_work");
    let dirty_cache = td.path().join("dirty_cache");

    // Step 0: Seed initial multi-file `.xcodeproj` fixture.
    fs::write(
        repo.join("App/Bridge.h"),
        "#ifndef META_BRIDGE_H\n#define META_BRIDGE_H\n#define BRIDGE_CONST_STR \"BRIDGE_CONST_V1\"\n#define BRIDGE_CONST_NUM 111\n#endif\n",
    )
    .unwrap();
    fs::write(
        repo.join("Configs/App.xcconfig"),
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS = $(inherited) XCCONFIG_MODE_ONE\n",
    )
    .unwrap();
    fs::write(
        repo.join("App/App.swift"),
        r#"import Foundation

@_cdecl("meta_app_entry")
public func metaAppEntry() -> Int32 {
    let a = metaMarkerValue()
    let b = metaBridgeValue()
    let c = metaConfigFlagValue()
    let d = metaHelperValue()
    return Int32(a.utf8.count + b.utf8.count + c.utf8.count + d.utf8.count)
}

@main
struct MetaDemoMain {
    static func main() {
        _ = metaAppEntry()
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/Marker.swift"),
        r#"import Foundation

public func metaMarkerValue() -> String {
    "SWIFT_MARKER_V1_0001"
}

public func metaBridgeValue() -> String {
    "\(BRIDGE_CONST_STR)_\(BRIDGE_CONST_NUM)"
}

public func metaConfigFlagValue() -> String {
    #if XCCONFIG_MODE_TWO
    return "XCCONFIG_FLAG_MODE_TWO"
    #else
    return "XCCONFIG_FLAG_MODE_ONE"
    #endif
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/Helper.swift"),
        r#"import Foundation

@_cdecl("meta_helper_sym")
public func metaHelperValue() -> String {
    "HELPER_ORIG_V1"
}
"#,
    )
    .unwrap();
    write_brand_color(&repo, "0.100", "0.200", "0.300");
    write_pbxproj(
        &repo,
        &["App/App.swift", "App/Marker.swift", "App/Helper.swift"],
    );

    // Baseline build (primes dirty_work + dirty_cache) vs fresh cold reference.
    let baseline_dirty = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let baseline_cold = run_direct_sim_build(
        &repo,
        &td.path().join("cold_w0"),
        &td.path().join("cold_c0"),
    );
    let initial_car_sha = sha256_file(&baseline_dirty.app_path.join("Assets.car"));
    assert_dirty_equals_cold(
        "step0_baseline",
        &baseline_dirty.app_path,
        &baseline_cold.app_path,
        &[
            "SWIFT_MARKER_V1_0001",
            "BRIDGE_CONST_V1",
            "XCCONFIG_FLAG_MODE_ONE",
            "HELPER_ORIG_V1",
        ],
        &[
            "SWIFT_MARKER_V2_0002",
            "BRIDGE_CONST_V2",
            "XCCONFIG_FLAG_MODE_TWO",
        ],
        &["_meta_app_entry", "_meta_helper_sym"],
        &[],
    );

    // Mutation 1: Edit a Swift function body / string marker.
    let marker_path = repo.join("App/Marker.swift");
    let marker_v2 = fs::read_to_string(&marker_path)
        .unwrap()
        .replace("SWIFT_MARKER_V1_0001", "SWIFT_MARKER_V2_0002");
    fs::write(&marker_path, &marker_v2).unwrap();

    let d1 = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let c1 = run_direct_sim_build(
        &repo,
        &td.path().join("cold_w1"),
        &td.path().join("cold_c1"),
    );
    assert_eq!(
        d1.compiled_actool_catalogs, 0,
        "[mut1_swift_body] Swift-only edit must reuse cached actool catalog"
    );
    assert_eq!(d1.cached_actool_catalogs, 1);
    assert_eq!(d1.compiled_swift_targets, 1);
    assert_dirty_equals_cold(
        "mut1_swift_body",
        &d1.app_path,
        &c1.app_path,
        &[
            "SWIFT_MARKER_V2_0002",
            "BRIDGE_CONST_V1",
            "XCCONFIG_FLAG_MODE_ONE",
            "HELPER_ORIG_V1",
        ],
        &["SWIFT_MARKER_V1_0001"],
        &["_meta_app_entry", "_meta_helper_sym"],
        &[],
    );

    // Mutation 2: Edit a `#define` / C constant in the ObjC bridging header consumed by Swift.
    fs::write(
        repo.join("App/Bridge.h"),
        "#ifndef META_BRIDGE_H\n#define META_BRIDGE_H\n#define BRIDGE_CONST_STR \"BRIDGE_CONST_V2\"\n#define BRIDGE_CONST_NUM 222\n#endif\n",
    )
    .unwrap();

    let d2 = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let c2 = run_direct_sim_build(
        &repo,
        &td.path().join("cold_w2"),
        &td.path().join("cold_c2"),
    );
    assert_eq!(d2.compiled_swift_targets, 1);
    assert_dirty_equals_cold(
        "mut2_bridging_header",
        &d2.app_path,
        &c2.app_path,
        &[
            "SWIFT_MARKER_V2_0002",
            "BRIDGE_CONST_V2",
            "XCCONFIG_FLAG_MODE_ONE",
            "HELPER_ORIG_V1",
        ],
        &["BRIDGE_CONST_V1"],
        &["_meta_app_entry", "_meta_helper_sym"],
        &[],
    );

    // Mutation 3: Change `.xcconfig` `SWIFT_ACTIVE_COMPILATION_CONDITIONS` flag.
    fs::write(
        repo.join("Configs/App.xcconfig"),
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS = $(inherited) XCCONFIG_MODE_TWO\n",
    )
    .unwrap();

    let d3 = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let c3 = run_direct_sim_build(
        &repo,
        &td.path().join("cold_w3"),
        &td.path().join("cold_c3"),
    );
    assert_eq!(d3.compiled_swift_targets, 1);
    assert_dirty_equals_cold(
        "mut3_xcconfig_flag",
        &d3.app_path,
        &c3.app_path,
        &[
            "SWIFT_MARKER_V2_0002",
            "BRIDGE_CONST_V2",
            "XCCONFIG_FLAG_MODE_TWO",
            "HELPER_ORIG_V1",
        ],
        &["XCCONFIG_FLAG_MODE_ONE"],
        &["_meta_app_entry", "_meta_helper_sym"],
        &[],
    );

    // Mutation 4: Add a new `.swift` file registered in `project.pbxproj` called from `App`.
    fs::write(
        repo.join("App/ExtraFeature.swift"),
        r#"import Foundation

@_cdecl("meta_extra_feature_sym")
public func metaExtraFeatureValue() -> String {
    "EXTRA_FILE_ADDED_V1"
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/App.swift"),
        r#"import Foundation

@_cdecl("meta_app_entry")
public func metaAppEntry() -> Int32 {
    let a = metaMarkerValue()
    let b = metaBridgeValue()
    let c = metaConfigFlagValue()
    let d = metaHelperValue()
    let e = metaExtraFeatureValue()
    return Int32(a.utf8.count + b.utf8.count + c.utf8.count + d.utf8.count + e.utf8.count)
}

@main
struct MetaDemoMain {
    static func main() {
        _ = metaAppEntry()
    }
}
"#,
    )
    .unwrap();
    write_pbxproj(
        &repo,
        &[
            "App/App.swift",
            "App/Marker.swift",
            "App/Helper.swift",
            "App/ExtraFeature.swift",
        ],
    );

    let d4 = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let c4 = run_direct_sim_build(
        &repo,
        &td.path().join("cold_w4"),
        &td.path().join("cold_c4"),
    );
    assert_eq!(d4.compiled_swift_targets, 1);
    assert_dirty_equals_cold(
        "mut4_add_swift_file",
        &d4.app_path,
        &c4.app_path,
        &[
            "SWIFT_MARKER_V2_0002",
            "BRIDGE_CONST_V2",
            "XCCONFIG_FLAG_MODE_TWO",
            "HELPER_ORIG_V1",
            "EXTRA_FILE_ADDED_V1",
        ],
        &[],
        &[
            "_meta_app_entry",
            "_meta_helper_sym",
            "_meta_extra_feature_sym",
        ],
        &[],
    );

    // Mutation 5: Rename / delete a `.swift` file (`Helper.swift` -> `HelperRenamed.swift`)
    // and update `project.pbxproj` + `App.swift`.
    fs::remove_file(repo.join("App/Helper.swift")).unwrap();
    fs::write(
        repo.join("App/HelperRenamed.swift"),
        r#"import Foundation

@_cdecl("meta_helper_renamed_sym")
public func metaHelperRenamedValue() -> String {
    "HELPER_RENAMED_V2"
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/App.swift"),
        r#"import Foundation

@_cdecl("meta_app_entry")
public func metaAppEntry() -> Int32 {
    let a = metaMarkerValue()
    let b = metaBridgeValue()
    let c = metaConfigFlagValue()
    let d = metaHelperRenamedValue()
    let e = metaExtraFeatureValue()
    return Int32(a.utf8.count + b.utf8.count + c.utf8.count + d.utf8.count + e.utf8.count)
}

@main
struct MetaDemoMain {
    static func main() {
        _ = metaAppEntry()
    }
}
"#,
    )
    .unwrap();
    write_pbxproj(
        &repo,
        &[
            "App/App.swift",
            "App/Marker.swift",
            "App/HelperRenamed.swift",
            "App/ExtraFeature.swift",
        ],
    );

    let d5 = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let c5 = run_direct_sim_build(
        &repo,
        &td.path().join("cold_w5"),
        &td.path().join("cold_c5"),
    );
    assert_eq!(d5.compiled_swift_targets, 1);
    assert_dirty_equals_cold(
        "mut5_rename_delete_swift_file",
        &d5.app_path,
        &c5.app_path,
        &[
            "SWIFT_MARKER_V2_0002",
            "BRIDGE_CONST_V2",
            "XCCONFIG_FLAG_MODE_TWO",
            "HELPER_RENAMED_V2",
            "EXTRA_FILE_ADDED_V1",
        ],
        &["HELPER_ORIG_V1"],
        &[
            "_meta_app_entry",
            "_meta_helper_renamed_sym",
            "_meta_extra_feature_sym",
        ],
        &["_meta_helper_sym"],
    );

    // Mutation 6: Mutate `.xcassets` color JSON value (`BrandAccent.colorset`).
    write_brand_color(&repo, "0.850", "0.450", "0.150");

    let d6 = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let c6 = run_direct_sim_build(
        &repo,
        &td.path().join("cold_w6"),
        &td.path().join("cold_c6"),
    );
    assert_eq!(
        d6.compiled_actool_catalogs, 1,
        "[mut6_xcassets_color] color JSON edit must trigger actool recompile"
    );
    assert_eq!(
        d6.compiled_swift_targets, 0,
        "[mut6_xcassets_color] color-value-only edit must reuse cached Swift target"
    );
    assert_eq!(d6.cached_swift_targets, 1);
    let mutated_car_sha = sha256_file(&d6.app_path.join("Assets.car"));
    assert_ne!(
        mutated_car_sha, initial_car_sha,
        "[mut6_xcassets_color] Assets.car SHA-256 did not change after mutating BrandAccent.colorset"
    );
    assert_dirty_equals_cold(
        "mut6_xcassets_color",
        &d6.app_path,
        &c6.app_path,
        &[
            "SWIFT_MARKER_V2_0002",
            "BRIDGE_CONST_V2",
            "XCCONFIG_FLAG_MODE_TWO",
            "HELPER_RENAMED_V2",
            "EXTRA_FILE_ADDED_V1",
        ],
        &["HELPER_ORIG_V1"],
        &[
            "_meta_app_entry",
            "_meta_helper_renamed_sym",
            "_meta_extra_feature_sym",
        ],
        &["_meta_helper_sym"],
    );

    // Mutation 7: Same-`mtime` content edit — overwrite Swift marker and restore exact original
    // `atime`/`mtime` via `utimes` (even though `orig_mtime` is older than `master.priors`),
    // verifying content-hash invalidation + shadow-source mtime bumping never trusts stale `mtime`.
    let before_meta = fs::metadata(&marker_path).unwrap();
    let orig_atime_sec = before_meta.atime();
    let orig_atime_usec = (before_meta.atime_nsec() / 1000) as i32;
    let orig_mtime_sec = before_meta.mtime();
    let orig_mtime_usec = (before_meta.mtime_nsec() / 1000) as i32;

    let marker_v7 = marker_v2.replace("SWIFT_MARKER_V2_0002", "SWIFT_MARKER_V7_SAME_MTIME_EDIT");
    fs::write(&marker_path, &marker_v7).unwrap();
    restore_atime_mtime_via_utimes(
        &marker_path,
        orig_atime_sec,
        orig_atime_usec,
        orig_mtime_sec,
        orig_mtime_usec,
    );
    let after_meta = fs::metadata(&marker_path).unwrap();
    assert_eq!(
        after_meta.mtime(),
        orig_mtime_sec,
        "utimes must restore original mtime second"
    );
    assert_eq!(
        (after_meta.mtime_nsec() / 1000) as i32,
        orig_mtime_usec,
        "utimes must restore original mtime microsecond"
    );

    let d7 = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let c7 = run_direct_sim_build(
        &repo,
        &td.path().join("cold_w7"),
        &td.path().join("cold_c7"),
    );
    assert_eq!(d7.compiled_swift_targets, 1);
    assert_dirty_equals_cold(
        "mut7_same_mtime_edit",
        &d7.app_path,
        &c7.app_path,
        &[
            "SWIFT_MARKER_V7_SAME_MTIME_EDIT",
            "BRIDGE_CONST_V2",
            "XCCONFIG_FLAG_MODE_TWO",
            "HELPER_RENAMED_V2",
            "EXTRA_FILE_ADDED_V1",
        ],
        &["SWIFT_MARKER_V2_0002", "HELPER_ORIG_V1"],
        &[
            "_meta_app_entry",
            "_meta_helper_renamed_sym",
            "_meta_extra_feature_sym",
        ],
        &["_meta_helper_sym"],
    );

    // Prime an aged input. The prior edit changes length and truncates nanoseconds, so
    // a cache comparing just size, inode and mtime would already reject that edit.
    let file = fs::File::options().write(true).open(&marker_path).unwrap();
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    file.set_modified(old).unwrap();
    run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let before = file.metadata().unwrap();
    let marker_v8 = marker_v7.replace("SWIFT_MARKER_V7_", "SWIFT_MARKER_V8_");
    fs::write(&marker_path, marker_v8).unwrap();
    file.set_modified(old).unwrap();
    let after = file.metadata().unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());

    let edited = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    let clean = run_direct_sim_build(
        &repo,
        &td.path().join("cold_w8"),
        &td.path().join("cold_c8"),
    );
    assert!(!edited.receipt_hit);
    assert_eq!(edited.compiled_swift_targets, 1);
    let executable = edited.app_path.join("MetaDemo");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o644)).unwrap();
    let repaired = run_direct_sim_build(&repo, &dirty_work, &dirty_cache);
    assert!(!repaired.receipt_hit);
    assert_eq!(fs::metadata(&executable).unwrap().mode() & 0o111, 0o111);
    assert_dirty_equals_cold(
        "restored_mtime_and_repaired_executable",
        &repaired.app_path,
        &clean.app_path,
        &[
            "SWIFT_MARKER_V8_SAME_MTIME_EDIT",
            "BRIDGE_CONST_V2",
            "HELPER_RENAMED_V2",
        ],
        &["SWIFT_MARKER_V7_SAME_MTIME_EDIT", "HELPER_ORIG_V1"],
        &[
            "_meta_app_entry",
            "_meta_helper_renamed_sym",
            "_meta_extra_feature_sym",
        ],
        &["_meta_helper_sym"],
    );
}

#[test]
fn direct_macos_edit_then_revert_reports_consistent_cache_misses_and_examples() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("Configs")).unwrap();

    fs::write(
        repo.join("Configs/App.xcconfig"),
        "OTHER_SWIFT_FLAGS = $(inherited) -DFLAG_MODE_ONE\n",
    )
    .unwrap();
    fs::write(
        repo.join("App/Bridge.h"),
        "#define BRIDGE_CONST 101\nstatic inline int bridge_const_value(void) { return BRIDGE_CONST; }\n",
    )
    .unwrap();
    write_brand_color(&repo, "0.200", "0.400", "0.800");

    let main_swift = r#"import Foundation
@main
struct MetaRevertApp {
    static func main() {
        _ = meta_app_entry()
    }
}
@_cdecl("meta_app_entry")
public func meta_app_entry() -> Int32 {
    return Int32(bridge_const_value()) + meta_marker_code()
}
"#;
    let marker_orig = r#"import Foundation
public func meta_marker_code() -> Int32 {
    let tag = "REVERT_TEST_ORIG_V1"
    return Int32(tag.utf8.count)
}
"#;
    let marker_edited = marker_orig.replace("REVERT_TEST_ORIG_V1", "REVERT_TEST_EDITED_V2");

    fs::write(repo.join("App/Main.swift"), main_swift).unwrap();
    let marker_path = repo.join("App/Marker.swift");
    fs::write(&marker_path, marker_orig).unwrap();
    write_pbxproj(&repo, &["App/Main.swift", "App/Marker.swift"]);

    let work = td.path().join("work");
    let cache = td.path().join("cache");

    // 1. Cold build: compiles Swift target + actool + links + signs.
    let cold = run_direct_sim_build(&repo, &work, &cache);
    assert!(cold.cas_misses > 0, "cold build must record misses");
    assert_eq!(cold.compiled_swift_targets, 1);
    assert!(
        !cold.cas_miss_examples.is_empty(),
        "cold build must populate cas_miss_examples"
    );

    // 2. 1-line Swift edit: recompiles Swift target and updates binary.
    fs::write(&marker_path, &marker_edited).unwrap();
    let edited = run_direct_sim_build(&repo, &work, &cache);
    assert_eq!(edited.compiled_swift_targets, 1);
    assert!(edited.cas_misses > 0);
    assert!(binary_contains_ascii(
        &edited.app_path.join("MetaDemo"),
        "REVERT_TEST_EDITED_V2"
    ));

    // 3. Revert to exact original bytes with a fresh mtime (simulating `git checkout -- Marker.swift`).
    fs::write(&marker_path, marker_orig).unwrap();
    let reverted = run_direct_sim_build(&repo, &work, &cache);
    eprintln!(
        "[revert-observation] hits={} misses={} compiled_swift={} cached_swift={} compiled_spm={} compiled_actool={} compiled_clang={} compiled_resources={} compiled_delegated={} linked={} signed={} examples={:?}",
        reverted.cas_hits,
        reverted.cas_misses,
        reverted.compiled_swift_targets,
        reverted.cached_swift_targets,
        reverted.compiled_spm_targets,
        reverted.compiled_actool_catalogs,
        reverted.compiled_clang_units,
        reverted.compiled_resources,
        reverted.compiled_delegated_targets,
        reverted.linked_targets,
        reverted.signed_bundles,
        reverted.cas_miss_examples
    );
    assert!(
        binary_contains_ascii(&reverted.app_path.join("MetaDemo"), "REVERT_TEST_ORIG_V1"),
        "reverted build must restore original binary content"
    );
    assert!(
        !binary_contains_ascii(&reverted.app_path.join("MetaDemo"), "REVERT_TEST_EDITED_V2"),
        "reverted build must not retain edited marker"
    );
    let accounted_misses = reverted.compiled_swift_targets
        + reverted.compiled_spm_targets
        + reverted.compiled_actool_catalogs
        + reverted.compiled_clang_units
        + reverted.compiled_resources
        + reverted.compiled_delegated_targets
        + reverted.linked_targets
        + reverted.signed_bundles;
    if reverted.cas_misses == 0 {
        assert_eq!(accounted_misses, 0);
        assert!(reverted.cas_miss_examples.is_empty());
    } else {
        assert!(
            !reverted.cas_miss_examples.is_empty(),
            "every CAS miss on revert must record concrete cas_miss_examples: hits={} misses={} accounted={accounted_misses}",
            reverted.cas_hits,
            reverted.cas_misses
        );
        assert_eq!(
            reverted.cas_misses, accounted_misses,
            "every CAS miss on revert must be accounted for in typed counters (no unexplained misses): examples={:?}",
            reverted.cas_miss_examples
        );
    }
    // Verify cas_miss_examples is deterministically sorted.
    let mut sorted = reverted.cas_miss_examples.clone();
    sorted.sort();
    assert_eq!(reverted.cas_miss_examples, sorted);
}
