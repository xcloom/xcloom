//! Real-Xcode differential parity oracles for:
//! 1. AppIntents NLU (`appintentsnltrainingprocessor`) determinism via `SWIFT_DETERMINISTIC_HASHING=1`
//!    and `diff_oracle` verification of `*.lproj/nlu.appintents/<32-hex>.version`.
//! 2. Array-form `PBXShellScriptBuildPhase.shellScript = ( ... );` ordered after
//!    `PBXResourcesBuildPhase` before `PBXFrameworksBuildPhase`.
//! 3. `COMPRESS_PNG_FILES` + `STRIP_PNG_TEXT` across preflight, `actool`, and loose PNG
//!    (`CopyPNGFile.xcspec` / `copypng` / `pngcrush`) copying.
//! 4. `PBXFileSystemSynchronizedRootGroup` nested local SwiftPM package directories copied as
//!    opaque folder resources with `builtin-copy` VCS exclusions (`.git`) and `.docc` pruning.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{
    build_macos_direct, preflight_direct_macos_eligibility, DirectAutoPreflight,
    MacosDirectBuildOptions,
};
use xcloom_direct::LinuxProjectKind;
use xcloom_pack::{diff_ipas, ArchiveDiffOptions};

fn xcodebuild_sim_output(
    repo: &Path,
    project_name: &str,
    target: &str,
    work: &Path,
) -> std::process::Output {
    let dd = work.join("xb-dd");
    let sym = work.join("xb-sym");
    let obj = work.join("xb-obj");
    Command::new("/usr/bin/xcodebuild")
        .current_dir(repo)
        .args([
            "-project",
            project_name,
            "-target",
            target,
            "-configuration",
            "Debug",
            "-sdk",
            "iphonesimulator",
            "ARCHS=arm64",
            "ONLY_ACTIVE_ARCH=YES",
        ])
        .arg(format!("SYMROOT={}", sym.display()))
        .arg(format!("OBJROOT={}", obj.display()))
        .arg(format!("CONFIGURATION_BUILD_DIR={}", dd.display()))
        .arg("build")
        .output()
        .expect("spawn xcodebuild")
}

fn run_xcodebuild_sim_app(repo: &Path, project_name: &str, target: &str, work: &Path) -> PathBuf {
    let out = xcodebuild_sim_output(repo, project_name, target, work);
    assert!(
        out.status.success(),
        "xcodebuild failed for {project_name}/{target}:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let app = work.join("xb-dd").join(format!("{target}.app"));
    assert!(app.is_dir(), "xcodebuild did not produce {}", app.display());
    app
}

fn run_xcodebuild_scheme_sim_app(
    repo: &Path,
    project_name: &str,
    scheme: &str,
    product_name: &str,
    work: &Path,
) -> PathBuf {
    let dd = work.join("xb-dd");
    let out = Command::new("/usr/bin/xcodebuild")
        .current_dir(repo)
        .args([
            "-project",
            project_name,
            "-scheme",
            scheme,
            "-configuration",
            "Debug",
            "-destination",
            "generic/platform=iOS Simulator",
            "-derivedDataPath",
        ])
        .arg(&dd)
        .args(["ARCHS=arm64", "ONLY_ACTIVE_ARCH=YES", "build"])
        .output()
        .expect("spawn xcodebuild");
    assert!(
        out.status.success(),
        "xcodebuild scheme failed for {project_name}/{scheme}:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let app = dd
        .join("Build/Products/Debug-iphonesimulator")
        .join(format!("{product_name}.app"));
    assert!(app.is_dir(), "xcodebuild did not produce {}", app.display());
    app
}

fn direct_sim_options(
    repo: &Path,
    target: &str,
    work: &Path,
    allow_scripts: bool,
) -> MacosDirectBuildOptions {
    let mut opts = MacosDirectBuildOptions::new(repo, work.join("work"), work.join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeProj;
    opts.platform = ApplePlatform::IosSimulator;
    opts.scheme_or_target = Some(target.to_string());
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    opts.allow_run_scripts = allow_scripts;
    opts.allow_untrusted_plugins = true;
    opts
}

fn build_direct_sim_app(repo: &Path, target: &str, work: &Path, allow_scripts: bool) -> PathBuf {
    build_macos_direct(&direct_sim_options(repo, target, work, allow_scripts))
        .unwrap_or_else(|e| panic!("direct build failed for {target}: {e:#}"))
        .app_path
}

fn collect_nlu_version_files(app: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(cur) else { return };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else if p.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                if rel.contains(".lproj/nlu.appintents/") && rel.ends_with(".version") {
                    out.insert(rel, fs::read(&p).unwrap());
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(app, app, &mut out);
    out
}

/// Build a valid 1x1 RGBA PNG with an explicit `tEXt` metadata chunk so `copypng` / `pngcrush`
/// transformations (`CgBI` + `-rem text` vs verbatim `IHDR` + `tEXt`) are directly observable.
fn make_valid_png_with_text_chunk() -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        let mut crc_in = Vec::with_capacity(4 + data.len());
        crc_in.extend_from_slice(tag);
        crc_in.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
    }

    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    // IHDR: 1x1, 8-bit RGBA (color type 6), deflate/filter/interlace 0.
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"tEXt", b"Author\0XCLoomOracle");
    // Uncompressed zlib stream (stored block) for 1 filter byte (0) + 4 RGBA bytes (red pixel).
    let raw_scanline = [0u8, 0xFF, 0x00, 0x00, 0xFF];
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in &raw_scanline {
        s1 = (s1 + u32::from(b)) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    let adler = (s2 << 16) | s1;
    let mut zlib = vec![0x78, 0x01, 0x01, 0x05, 0x00, 0xFA, 0xFF];
    zlib.extend_from_slice(&raw_scanline);
    zlib.extend_from_slice(&adler.to_be_bytes());
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn oracle_appintents_nlu_deterministic_and_diff_oracle_parity() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("NluApp.xcodeproj")).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    for (lang, hello) in [("en", "Hello"), ("de", "Hallo"), ("fr", "Bonjour")] {
        let dir = repo.join(format!("Resources/{lang}.lproj"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Localizable.strings"),
            format!("\"greeting\" = \"{hello}\";\n"),
        )
        .unwrap();
    }

    fs::write(
        repo.join("Sources/NluApp.swift"),
        r#"import AppIntents
import Foundation
import SwiftUI

enum BeverageKind: String, AppEnum {
    case espresso
    case matcha
    case oolong

    static var typeDisplayRepresentation: TypeDisplayRepresentation { "Beverage" }
    static var caseDisplayRepresentations: [BeverageKind: DisplayRepresentation] {
        [
            .espresso: "Espresso",
            .matcha: "Matcha",
            .oolong: "Oolong",
        ]
    }
}

struct OrderBeverageIntent: AppIntent {
    static var title: LocalizedStringResource = "Order Beverage"
    static var description = IntentDescription("Order a warm drink.")

    @Parameter(title: "Beverage")
    var beverage: BeverageKind

    func perform() async throws -> some IntentResult {
        .result()
    }
}

struct NluAppShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: OrderBeverageIntent(),
            phrases: [
                "Order \(\.$beverage) in \(.applicationName)",
                "Brew \(\.$beverage) with \(.applicationName)",
            ],
            shortTitle: "Order Beverage",
            systemImageName: "cup.and.saucer"
        )
    }
}

@main
struct NluDemoApp: App {
    var body: some Scene {
        WindowGroup {
            Text("NLU")
        }
    }
}
"#,
    )
    .unwrap();

    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {
		A00000010000000000000001 /* NluApp.swift in Sources */ = {isa = PBXBuildFile; fileRef = F00000010000000000000001; };
		A00000020000000000000002 /* Localizable.strings in Resources */ = {isa = PBXBuildFile; fileRef = V00000010000000000000001; };
		F00000010000000000000001 /* NluApp.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = NluApp.swift; sourceTree = "<group>"; };
		F00000020000000000000002 /* NluApp.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = NluApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		F00000030000000000000003 /* en */ = {isa = PBXFileReference; lastKnownFileType = text.plist.strings; name = en; path = Resources/en.lproj/Localizable.strings; sourceTree = "<group>"; };
		F00000040000000000000004 /* de */ = {isa = PBXFileReference; lastKnownFileType = text.plist.strings; name = de; path = Resources/de.lproj/Localizable.strings; sourceTree = "<group>"; };
		F00000050000000000000005 /* fr */ = {isa = PBXFileReference; lastKnownFileType = text.plist.strings; name = fr; path = Resources/fr.lproj/Localizable.strings; sourceTree = "<group>"; };
		V00000010000000000000001 /* Localizable.strings */ = {
			isa = PBXVariantGroup;
			children = (
				F00000030000000000000003 /* en */,
				F00000040000000000000004 /* de */,
				F00000050000000000000005 /* fr */,
			);
			name = Localizable.strings;
			sourceTree = "<group>";
		};
		G00000010000000000000001 = {
			isa = PBXGroup;
			children = (
				G00000020000000000000002 /* Sources */,
				V00000010000000000000001 /* Localizable.strings */,
				G00000030000000000000003 /* Products */,
			);
			sourceTree = "<group>";
		};
		G00000020000000000000002 /* Sources */ = {
			isa = PBXGroup;
			children = (
				F00000010000000000000001 /* NluApp.swift */,
			);
			path = Sources;
			sourceTree = "<group>";
		};
		G00000030000000000000003 /* Products */ = {
			isa = PBXGroup;
			children = (
				F00000020000000000000002 /* NluApp.app */,
			);
			name = Products;
			sourceTree = "<group>";
		};
		P00000010000000000000001 /* Sources */ = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A00000010000000000000001 /* NluApp.swift in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		P00000020000000000000002 /* Resources */ = {
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A00000020000000000000002 /* Localizable.strings in Resources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		P00000030000000000000003 /* Frameworks */ = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		T00000010000000000000001 /* NluApp */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = L00000020000000000000002;
			buildPhases = (
				P00000010000000000000001 /* Sources */,
				P00000020000000000000002 /* Resources */,
				P00000030000000000000003 /* Frameworks */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = NluApp;
			productName = NluApp;
			productReference = F00000020000000000000002;
			productType = "com.apple.product-type.application";
		};
		R00000010000000000000001 /* Project object */ = {
			isa = PBXProject;
			buildConfigurationList = L00000010000000000000001;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
				de,
				fr,
				Base,
			);
			mainGroup = G00000010000000000000001;
			productRefGroup = G00000030000000000000003;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				T00000010000000000000001 /* NluApp */,
			);
		};
		C00000010000000000000001 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		C00000020000000000000002 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = FAKETEAMID;
				GENERATE_INFOPLIST_FILE = YES;
				INFOPLIST_KEY_CFBundleDisplayName = NluApp;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
				MARKETING_VERSION = 1.0;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.oracle.nlu;
				PRODUCT_NAME = "$(TARGET_NAME)";
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Debug;
		};
		L00000010000000000000001 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				C00000010000000000000001 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		L00000020000000000000002 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				C00000020000000000000002 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
	};
	rootObject = R00000010000000000000001;
}
"#;
    fs::write(repo.join("NluApp.xcodeproj/project.pbxproj"), pbxproj).unwrap();

    // Two fresh Direct builds (disjoint cache dirs so `appintentsnltrainingprocessor` runs twice)
    // must produce 100% identical `<32-hex>.version` filenames and payloads.
    let direct_app_1 = build_direct_sim_app(&repo, "NluApp", &td.path().join("direct-1"), false);
    let direct_app_2 = build_direct_sim_app(&repo, "NluApp", &td.path().join("direct-2"), false);
    let xb_app = run_xcodebuild_sim_app(&repo, "NluApp.xcodeproj", "NluApp", &td.path().join("xb"));

    let v_d1 = collect_nlu_version_files(&direct_app_1);
    let v_d2 = collect_nlu_version_files(&direct_app_2);
    let v_xb = collect_nlu_version_files(&xb_app);

    assert!(
        v_xb.len() >= 3,
        "expected >= 3 locale NLU .version files from xcodebuild, got {v_xb:?}"
    );
    assert_eq!(
        v_d1.len(),
        v_xb.len(),
        "Direct and xcodebuild must emit the same NLU locale count: direct={v_d1:?} vs xb={v_xb:?}"
    );
    assert_eq!(
        v_d1, v_d2,
        "SWIFT_DETERMINISTIC_HASHING=1 must produce identical NLU .version filenames across independent Direct builds"
    );

    let rep = diff_ipas(&xb_app, &direct_app_1, &ArchiveDiffOptions::default()).unwrap();
    let version_mismatches: Vec<_> = rep
        .mismatches
        .iter()
        .filter(|m| m.path.ends_with(".version"))
        .collect();
    assert!(
        version_mismatches.is_empty(),
        "expected zero *.version mismatches between xcodebuild and Direct NLU bundles, got: {version_mismatches:?}"
    );
    let file_tree_mismatches: Vec<_> = rep
        .mismatches
        .iter()
        .filter(|m| m.category == "file_tree" || m.category == "file_mode")
        .collect();
    assert!(
        file_tree_mismatches.is_empty(),
        "expected zero file_tree/file_mode mismatches between xcodebuild and Direct NLU bundles, got: {file_tree_mismatches:?}"
    );
    assert!(
        rep.structurally_equivalent,
        "expected structurally equivalent NLU bundles, got mismatches: {:?}",
        rep.mismatches
    );
}

#[test]
fn oracle_array_shell_script_phase_after_resources_parity() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("ScriptApp.xcodeproj")).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Resources")).unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        "import UIKit\n@main class AppDelegate: UIResponder, UIApplicationDelegate {}\n",
    )
    .unwrap();
    fs::write(
        repo.join("Resources/Seed.txt"),
        "seed-from-resources-phase\n",
    )
    .unwrap();

    // Matches real Xcode projects where `PBXShellScriptBuildPhase.shellScript`
    // is encoded as an OpenStep plist array and placed after a non-empty `Resources` phase before
    // `Frameworks`. The script verifies and reads `Seed.txt` copied by `PBXResourcesBuildPhase`,
    // proving non-vacuously that `Resources` ran before the script on both Xcode and Direct.
    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {
		A00000010000000000000001 /* Main.swift in Sources */ = {isa = PBXBuildFile; fileRef = F00000010000000000000001; };
		A00000020000000000000002 /* Seed.txt in Resources */ = {isa = PBXBuildFile; fileRef = F00000030000000000000003; };
		F00000010000000000000001 /* Main.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Main.swift; sourceTree = "<group>"; };
		F00000030000000000000003 /* Seed.txt */ = {isa = PBXFileReference; lastKnownFileType = text; path = Seed.txt; sourceTree = "<group>"; };
		F00000020000000000000002 /* ScriptApp.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = ScriptApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		G00000010000000000000001 = {
			isa = PBXGroup;
			children = (
				G00000020000000000000002 /* Sources */,
				G00000040000000000000004 /* Resources */,
				G00000030000000000000003 /* Products */,
			);
			sourceTree = "<group>";
		};
		G00000020000000000000002 /* Sources */ = {
			isa = PBXGroup;
			children = (
				F00000010000000000000001 /* Main.swift */,
			);
			path = Sources;
			sourceTree = "<group>";
		};
		G00000040000000000000004 /* Resources */ = {
			isa = PBXGroup;
			children = (
				F00000030000000000000003 /* Seed.txt */,
			);
			path = Resources;
			sourceTree = "<group>";
		};
		G00000030000000000000003 /* Products */ = {
			isa = PBXGroup;
			children = (
				F00000020000000000000002 /* ScriptApp.app */,
			);
			name = Products;
			sourceTree = "<group>";
		};
		P00000010000000000000001 /* Sources */ = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A00000010000000000000001 /* Main.swift in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		P00000020000000000000002 /* Resources */ = {
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A00000020000000000000002 /* Seed.txt in Resources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		P00000040000000000000004 /* Pack Localizations */ = {
			isa = PBXShellScriptBuildPhase;
			alwaysOutOfDate = 1;
			buildActionMask = 2147483647;
			files = (
			);
			inputFileListPaths = (
			);
			inputPaths = (
			);
			name = "Pack Localizations";
			outputFileListPaths = (
			);
			outputPaths = (
			);
			runOnlyForDeploymentPostprocessing = 0;
			shellPath = /bin/sh;
			shellScript = (
				"set -eu",
				"RES=\"${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}\"",
				"test -f \"$RES/Seed.txt\"",
				"cat \"$RES/Seed.txt\" > \"$RES/Localizations.zlib\"",
				"printf 'xcloom-array-script-ok\\n' >> \"$RES/Localizations.zlib\"",
				"",
			);
		};
		P00000030000000000000003 /* Frameworks */ = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		T00000010000000000000001 /* ScriptApp */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = L00000020000000000000002;
			buildPhases = (
				P00000010000000000000001 /* Sources */,
				P00000020000000000000002 /* Resources */,
				P00000040000000000000004 /* Pack Localizations */,
				P00000030000000000000003 /* Frameworks */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = ScriptApp;
			productName = ScriptApp;
			productReference = F00000020000000000000002;
			productType = "com.apple.product-type.application";
		};
		R00000010000000000000001 /* Project object */ = {
			isa = PBXProject;
			buildConfigurationList = L00000010000000000000001;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
				Base,
			);
			mainGroup = G00000010000000000000001;
			productRefGroup = G00000030000000000000003;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				T00000010000000000000001 /* ScriptApp */,
			);
		};
		C00000010000000000000001 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ENABLE_USER_SCRIPT_SANDBOXING = NO;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		C00000020000000000000002 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = FAKETEAMID;
				GENERATE_INFOPLIST_FILE = YES;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
				MARKETING_VERSION = 1.0;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.oracle.script;
				PRODUCT_NAME = "$(TARGET_NAME)";
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Debug;
		};
		L00000010000000000000001 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				C00000010000000000000001 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		L00000020000000000000002 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				C00000020000000000000002 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
	};
	rootObject = R00000010000000000000001;
}
"#;
    fs::write(repo.join("ScriptApp.xcodeproj/project.pbxproj"), pbxproj).unwrap();

    let xb_app = run_xcodebuild_sim_app(
        &repo,
        "ScriptApp.xcodeproj",
        "ScriptApp",
        &td.path().join("xb"),
    );
    let direct_app = build_direct_sim_app(&repo, "ScriptApp", &td.path().join("direct"), true);

    let xb_out =
        fs::read(xb_app.join("Localizations.zlib")).expect("xcodebuild Localizations.zlib");
    let direct_out =
        fs::read(direct_app.join("Localizations.zlib")).expect("direct Localizations.zlib");
    assert_eq!(
        xb_out,
        b"seed-from-resources-phase\nxcloom-array-script-ok\n"
    );
    assert_eq!(direct_out, xb_out);
    assert_eq!(
        fs::read(direct_app.join("Seed.txt")).expect("direct Seed.txt"),
        b"seed-from-resources-phase\n"
    );

    let rep = diff_ipas(&xb_app, &direct_app, &ArchiveDiffOptions::default()).unwrap();
    assert!(
        rep.structurally_equivalent,
        "expected structurally equivalent bundles with array shellScript output: {:?}",
        rep.mismatches
    );
    assert!(
        !rep.mismatches
            .iter()
            .any(|m| m.path.ends_with("Localizations.zlib") || m.path.ends_with("Seed.txt")),
        "unexpected script/resource content mismatch: {:?}",
        rep.mismatches
    );

    // Removing a declared input must invalidate both the app and the script's
    // derived output even though both files are still in the build directory.
    let seed = repo.join("Resources/Seed.txt");
    fs::remove_file(&seed).unwrap();
    let xb = xcodebuild_sim_output(
        &repo,
        "ScriptApp.xcodeproj",
        "ScriptApp",
        &td.path().join("xb"),
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&xb.stdout),
        String::from_utf8_lossy(&xb.stderr)
    );
    assert!(!xb.status.success() && log.contains("Seed.txt"), "{log}");
    let opts = direct_sim_options(&repo, "ScriptApp", &td.path().join("direct"), true);
    let err = build_macos_direct(&opts).expect_err("missing Seed.txt must fail");
    assert!(format!("{err:#}").contains("Seed.txt"), "{err:#}");
    fs::write(&seed, b"restored\n").unwrap();
    let recovered = build_macos_direct(&opts).expect("restored resource");
    assert_eq!(
        fs::read(recovered.app_path.join("Localizations.zlib")).unwrap(),
        b"restored\nxcloom-array-script-ok\n"
    );

    // Use a scheme and DerivedData for this comparison. With the custom
    // SYMROOT above, Xcode can leave an old copy in the output directory.
    let scheme_build = || {
        run_xcodebuild_scheme_sim_app(
            &repo,
            "ScriptApp.xcodeproj",
            "ScriptApp",
            "ScriptApp",
            &td.path().join("scheme"),
        )
    };
    assert_eq!(
        fs::read(scheme_build().join("Seed.txt")).unwrap(),
        b"restored\n"
    );
    // Keep the source on disk but remove its membership and its consumer.
    let updated = pbxproj
        .lines()
        .filter(|line| {
            !line.contains("Seed.txt in Resources") && !line.contains("/* Pack Localizations */,")
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(repo.join("ScriptApp.xcodeproj/project.pbxproj"), updated).unwrap();
    let xb = scheme_build();
    let updated = build_macos_direct(&opts).expect("remove resource from target");
    assert!(seed.is_file());
    assert!(!xb.join("Seed.txt").exists());
    assert!(!updated.app_path.join("Seed.txt").exists());
}

#[test]
fn oracle_compress_png_files_no_and_yes_parity() {
    let original_png = make_valid_png_with_text_chunk();
    assert!(contains_subslice(&original_png, b"IHDR"));
    assert!(contains_subslice(&original_png, b"tEXt"));
    assert!(!contains_subslice(&original_png, b"CgBI"));

    for (label, extra_settings, expect_crushed, expect_exact_actool_car) in [
        (
            "compress_no_strip_no",
            "COMPRESS_PNG_FILES = NO;\n\t\t\t\tSTRIP_PNG_TEXT = NO;",
            false,
            true,
        ),
        (
            "compress_no_strip_yes",
            "COMPRESS_PNG_FILES = NO;\n\t\t\t\tSTRIP_PNG_TEXT = YES;",
            true,
            true,
        ),
        ("default_ios_compress_yes", "", true, false),
    ] {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        fs::create_dir_all(repo.join("PngApp.xcodeproj")).unwrap();
        fs::create_dir_all(repo.join("Sources")).unwrap();
        fs::create_dir_all(repo.join("Assets.xcassets/Swatch.imageset")).unwrap();
        fs::write(
            repo.join("Sources/Main.swift"),
            "import UIKit\n@main class AppDelegate: UIResponder, UIApplicationDelegate {}\n",
        )
        .unwrap();
        fs::write(repo.join("Loose.png"), &original_png).unwrap();
        fs::write(
            repo.join("Assets.xcassets/Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(
            repo.join("Assets.xcassets/Swatch.imageset/swatch.png"),
            &original_png,
        )
        .unwrap();
        fs::write(
            repo.join("Assets.xcassets/Swatch.imageset/Contents.json"),
            r#"{"images":[{"filename":"swatch.png","idiom":"universal","scale":"1x"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();

        let pbxproj = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 56;
	objects = {{
		A00000010000000000000001 /* Main.swift in Sources */ = {{isa = PBXBuildFile; fileRef = F00000010000000000000001; }};
		A00000020000000000000002 /* Assets.xcassets in Resources */ = {{isa = PBXBuildFile; fileRef = F00000030000000000000003; }};
		A00000030000000000000003 /* Loose.png in Resources */ = {{isa = PBXBuildFile; fileRef = F00000040000000000000004; }};
		F00000010000000000000001 /* Main.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Main.swift; sourceTree = "<group>"; }};
		F00000020000000000000002 /* PngApp.app */ = {{isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = PngApp.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		F00000030000000000000003 /* Assets.xcassets */ = {{isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = Assets.xcassets; sourceTree = "<group>"; }};
		F00000040000000000000004 /* Loose.png */ = {{isa = PBXFileReference; lastKnownFileType = image.png; path = Loose.png; sourceTree = "<group>"; }};
		G00000010000000000000001 = {{
			isa = PBXGroup;
			children = (
				G00000020000000000000002 /* Sources */,
				F00000030000000000000003 /* Assets.xcassets */,
				F00000040000000000000004 /* Loose.png */,
				G00000030000000000000003 /* Products */,
			);
			sourceTree = "<group>";
		}};
		G00000020000000000000002 /* Sources */ = {{
			isa = PBXGroup;
			children = (
				F00000010000000000000001 /* Main.swift */,
			);
			path = Sources;
			sourceTree = "<group>";
		}};
		G00000030000000000000003 /* Products */ = {{
			isa = PBXGroup;
			children = (
				F00000020000000000000002 /* PngApp.app */,
			);
			name = Products;
			sourceTree = "<group>";
		}};
		P00000010000000000000001 /* Sources */ = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A00000010000000000000001 /* Main.swift in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		P00000020000000000000002 /* Resources */ = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A00000020000000000000002 /* Assets.xcassets in Resources */,
				A00000030000000000000003 /* Loose.png in Resources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		P00000030000000000000003 /* Frameworks */ = {{
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		T00000010000000000000001 /* PngApp */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = L00000020000000000000002;
			buildPhases = (
				P00000010000000000000001 /* Sources */,
				P00000020000000000000002 /* Resources */,
				P00000030000000000000003 /* Frameworks */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = PngApp;
			productName = PngApp;
			productReference = F00000020000000000000002;
			productType = "com.apple.product-type.application";
		}};
		R00000010000000000000001 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = L00000010000000000000001;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
				Base,
			);
			mainGroup = G00000010000000000000001;
			productRefGroup = G00000030000000000000003;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				T00000010000000000000001 /* PngApp */,
			);
		}};
		C00000010000000000000001 /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				{extra_settings}
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			}};
			name = Debug;
		}};
		C00000020000000000000002 /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = FAKETEAMID;
				GENERATE_INFOPLIST_FILE = YES;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
				MARKETING_VERSION = 1.0;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.oracle.png;
				PRODUCT_NAME = "$(TARGET_NAME)";
				TARGETED_DEVICE_FAMILY = "1,2";
			}};
			name = Debug;
		}};
		L00000010000000000000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				C00000010000000000000001 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		L00000020000000000000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				C00000020000000000000002 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
	}};
	rootObject = R00000010000000000000001;
}}
"#
        );
        fs::write(repo.join("PngApp.xcodeproj/project.pbxproj"), pbxproj).unwrap();

        // Preflight MUST accept `COMPRESS_PNG_FILES = NO` without falling back to `xcodebuild`.
        let elig = preflight_direct_macos_eligibility(
            &repo,
            None,
            "PngApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        );
        assert!(
            matches!(elig, DirectAutoPreflight::Eligible { .. }),
            "[{label}] expected Eligible preflight, got: {elig:?}"
        );

        let xb_app =
            run_xcodebuild_sim_app(&repo, "PngApp.xcodeproj", "PngApp", &td.path().join("xb"));
        let direct_app = build_direct_sim_app(&repo, "PngApp", &td.path().join("direct"), false);

        let xb_png = fs::read(xb_app.join("Loose.png")).expect("xcodebuild Loose.png");
        let direct_png = fs::read(direct_app.join("Loose.png")).expect("direct Loose.png");
        assert_eq!(
            direct_png, xb_png,
            "[{label}] Loose.png bytes must match xcodebuild verbatim"
        );
        if expect_crushed {
            assert!(
                contains_subslice(&direct_png, b"CgBI") && !contains_subslice(&direct_png, b"tEXt"),
                "[{label}] expected crushed CgBI PNG without tEXt chunk"
            );
            assert_ne!(direct_png, original_png);
        } else {
            assert_eq!(
                direct_png, original_png,
                "[{label}] expected verbatim original PNG when COMPRESS_PNG_FILES=NO STRIP_PNG_TEXT=NO"
            );
        }

        let rep = diff_ipas(&xb_app, &direct_app, &ArchiveDiffOptions::default()).unwrap();
        assert!(
            rep.structurally_equivalent,
            "[{label}] expected structurally equivalent bundles: {:?}",
            rep.mismatches
        );
        assert!(
            !rep.mismatches.iter().any(|m| m.path.ends_with("Loose.png")),
            "[{label}] unexpected Loose.png mismatch: {:?}",
            rep.mismatches
        );
        if expect_exact_actool_car {
            assert!(
                !rep.mismatches.iter().any(|m| m.category == "assets_car"),
                "[{label}] COMPRESS_PNG_FILES=NO must delegate Assets.car to Apple actool matching xcodebuild: {:?}",
                rep.mismatches
            );
        }
    }
}

#[test]
fn oracle_sync_root_group_nested_swiftpm_package_folder_parity() {
    let write_fixture = |repo: &Path| {
        fs::create_dir_all(repo.join("SyncPkgApp.xcodeproj/xcshareddata/xcschemes")).unwrap();
        fs::create_dir_all(repo.join("App/Packages/MiniKit/Sources/MiniKit/Sub")).unwrap();
        fs::create_dir_all(repo.join("App/Packages/Guide.docc")).unwrap();

        fs::write(
            repo.join("App/Main.swift"),
            "import UIKit\nimport MiniKit\n@main class AppDelegate: UIResponder, UIApplicationDelegate {\n    let tag = MiniKit.greeting()\n}\n",
        )
        .unwrap();
        fs::write(
            repo.join("App/Packages/MiniKit/Package.swift"),
            r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MiniKit",
    platforms: [.iOS(.v17)],
    products: [.library(name: "MiniKit", targets: ["MiniKit"])],
    targets: [.target(name: "MiniKit")]
)
"#,
        )
        .unwrap();
        fs::write(
            repo.join("App/Packages/MiniKit/Sources/MiniKit/MiniKit.swift"),
            "public enum MiniKit { public static func greeting() -> String { \"hello\" } }\n",
        )
        .unwrap();
        fs::write(
            repo.join("App/Packages/MiniKit/Sources/MiniKit/Sub/Extra.swift"),
            "public let extraMarker = 1\n",
        )
        .unwrap();
        // Submodule `.git` pointer inside the local package (excluded by Xcode's
        // `builtin-copy -exclude .git`).
        fs::write(
            repo.join("App/Packages/MiniKit/Sources/MiniKit/Sub/.git"),
            "gitdir: ../../../../../.git/modules/Sub\n",
        )
        .unwrap();
        fs::write(
            repo.join("App/Packages/Guide.docc/Index.md"),
            "# Documentation\n",
        )
        .unwrap();

        let scheme = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion="2700" version="1.7">
   <BuildAction parallelizeBuildables="YES" buildImplicitDependencies="YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting="YES" buildForRunning="YES" buildForProfiling="YES" buildForArchiving="YES" buildForAnalyzing="YES">
            <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="T00000010000000000000001" BuildableName="SyncPkgApp.app" BlueprintName="SyncPkgApp" ReferencedContainer="container:SyncPkgApp.xcodeproj"/>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>
"#;
        fs::write(
            repo.join("SyncPkgApp.xcodeproj/xcshareddata/xcschemes/SyncPkgApp.xcscheme"),
            scheme,
        )
        .unwrap();

        let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 77;
	objects = {
		A00000010000000000000001 /* MiniKit in Frameworks */ = {isa = PBXBuildFile; productRef = D00000010000000000000001 /* MiniKit */; };
		F00000020000000000000002 /* SyncPkgApp.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SyncPkgApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		S00000010000000000000001 /* App */ = {
			isa = PBXFileSystemSynchronizedRootGroup;
			path = App;
			sourceTree = "<group>";
		};
		G00000010000000000000001 = {
			isa = PBXGroup;
			children = (
				S00000010000000000000001 /* App */,
				G00000030000000000000003 /* Products */,
			);
			sourceTree = "<group>";
		};
		G00000030000000000000003 /* Products */ = {
			isa = PBXGroup;
			children = (
				F00000020000000000000002 /* SyncPkgApp.app */,
			);
			name = Products;
			sourceTree = "<group>";
		};
		P00000010000000000000001 /* Sources */ = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		P00000020000000000000002 /* Resources */ = {
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		P00000030000000000000003 /* Frameworks */ = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A00000010000000000000001 /* MiniKit in Frameworks */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		K00000010000000000000001 /* XCLocalSwiftPackageReference "App/Packages/MiniKit" */ = {
			isa = XCLocalSwiftPackageReference;
			relativePath = App/Packages/MiniKit;
		};
		D00000010000000000000001 /* MiniKit */ = {
			isa = XCSwiftPackageProductDependency;
			productName = MiniKit;
		};
		T00000010000000000000001 /* SyncPkgApp */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = L00000020000000000000002;
			buildPhases = (
				P00000010000000000000001 /* Sources */,
				P00000020000000000000002 /* Resources */,
				P00000030000000000000003 /* Frameworks */,
			);
			buildRules = (
			);
			dependencies = (
			);
			fileSystemSynchronizedGroups = (
				S00000010000000000000001 /* App */,
			);
			name = SyncPkgApp;
			packageProductDependencies = (
				D00000010000000000000001 /* MiniKit */,
			);
			productName = SyncPkgApp;
			productReference = F00000020000000000000002;
			productType = "com.apple.product-type.application";
		};
		R00000010000000000000001 /* Project object */ = {
			isa = PBXProject;
			buildConfigurationList = L00000010000000000000001;
			compatibilityVersion = "Xcode 16.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
				Base,
			);
			mainGroup = G00000010000000000000001;
			packageReferences = (
				K00000010000000000000001 /* XCLocalSwiftPackageReference "App/Packages/MiniKit" */,
			);
			productRefGroup = G00000030000000000000003;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				T00000010000000000000001 /* SyncPkgApp */,
			);
		};
		C00000010000000000000001 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		C00000020000000000000002 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CURRENT_PROJECT_VERSION = 1;
				DEVELOPMENT_TEAM = FAKETEAMID;
				GENERATE_INFOPLIST_FILE = YES;
				LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
				MARKETING_VERSION = 1.0;
				PRODUCT_BUNDLE_IDENTIFIER = dev.xcloom.oracle.syncpkg;
				PRODUCT_NAME = "$(TARGET_NAME)";
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Debug;
		};
		L00000010000000000000001 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				C00000010000000000000001 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		L00000020000000000000002 = {
			isa = XCConfigurationList;
			buildConfigurations = (
				C00000020000000000000002 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
	};
	rootObject = R00000010000000000000001;
}
"#;
        fs::write(repo.join("SyncPkgApp.xcodeproj/project.pbxproj"), pbxproj).unwrap();
    };

    // Separate source trees so xcodebuild's `.swiftpm/xcode` workspace side-effect never leaks
    // into Direct's checkout, proving both resource-copying parity and diff_oracle normalization.
    let td = tempfile::tempdir().unwrap();
    let repo_xb = td.path().join("repo-xb");
    let repo_direct = td.path().join("repo-direct");
    write_fixture(&repo_xb);
    write_fixture(&repo_direct);

    let xb_app = run_xcodebuild_scheme_sim_app(
        &repo_xb,
        "SyncPkgApp.xcodeproj",
        "SyncPkgApp",
        "SyncPkgApp",
        &td.path().join("xb"),
    );
    let direct_app =
        build_direct_sim_app(&repo_direct, "SyncPkgApp", &td.path().join("direct"), false);

    for (side, app) in [("xcodebuild", &xb_app), ("direct", &direct_app)] {
        assert!(
            app.join("MiniKit/Package.swift").is_file(),
            "{side} must copy nested Package.swift folder into app bundle"
        );
        assert!(
            app.join("MiniKit/Sources/MiniKit/MiniKit.swift").is_file(),
            "{side} must copy MiniKit sources inside folder resource"
        );
        assert!(
            app.join("MiniKit/Sources/MiniKit/Sub/Extra.swift")
                .is_file(),
            "{side} must copy nested package subdirs"
        );
        assert!(
            !app.join("MiniKit/Sources/MiniKit/Sub/.git").exists(),
            "{side} must exclude submodule .git matching Xcode builtin-copy"
        );
        assert!(
            !app.join("Guide.docc").exists(),
            "{side} must omit .docc catalog from copied resources"
        );
    }

    let rep = diff_ipas(&xb_app, &direct_app, &ArchiveDiffOptions::default()).unwrap();
    let resource_and_tree_mismatches: Vec<_> = rep
        .mismatches
        .iter()
        .filter(|m| {
            matches!(
                m.category.as_str(),
                "file_tree"
                    | "file_mode"
                    | "file_type"
                    | "symlink_target"
                    | "info_plist"
                    | "content"
            )
        })
        .collect();
    assert!(
        resource_and_tree_mismatches.is_empty(),
        "expected zero file_tree/mode/plist/content mismatches for synced nested SwiftPM package folder: {resource_and_tree_mismatches:?}"
    );
    assert!(
        rep.normalized
            .iter()
            .any(|n| n.kind == "xcode_swiftpm_workspace_dir")
            || !xb_app.join("MiniKit/.swiftpm").exists(),
        "if xcodebuild materialized MiniKit/.swiftpm, diff_oracle must normalize it cleanly: {:?}",
        rep.normalized
    );
}
