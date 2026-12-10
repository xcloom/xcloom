//! T1 real-toolchain oracle verifying Xcode `ENABLE_DEBUG_DYLIB=YES` stub/dylib UUID behavior:
//! across a Swift body edit and rebuild, the launch stub's `LC_UUID` and SHA-256 remain
//! unchanged while `<Exec>.debug.dylib`'s `LC_UUID` changes, and `resolve_app_code_uuid`
//! tracks the changed `.debug.dylib` identity.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use sha2::{Digest, Sha256};
use xcloom_core::macho::{
    parse_macho_uuids, resolve_app_code_uuid, select_primary_macho_uuid, ObservedAppLayout,
};
use xcloom_core::process_guard::output_within;

const MINIMAL_PBXPROJ: &str = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {
		111111111111111111111101 /* main.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = main.swift; sourceTree = "<group>"; };
		111111111111111111111102 /* DebugDylibProbe.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = DebugDylibProbe.app; sourceTree = BUILT_PRODUCTS_DIR; };
		111111111111111111111103 /* main.swift in Sources */ = {isa = PBXBuildFile; fileRef = 111111111111111111111101 /* main.swift */; };
		111111111111111111111104 /* Sources */ = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				111111111111111111111103 /* main.swift in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
		111111111111111111111105 /* Products */ = {
			isa = PBXGroup;
			children = (
				111111111111111111111102 /* DebugDylibProbe.app */,
			);
			name = Products;
			sourceTree = "<group>";
		};
		111111111111111111111106 = {
			isa = PBXGroup;
			children = (
				111111111111111111111101 /* main.swift */,
				111111111111111111111105 /* Products */,
			);
			sourceTree = "<group>";
		};
		111111111111111111111107 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ALWAYS_SEARCH_USER_PATHS = NO;
				CODE_SIGNING_ALLOWED = NO;
				ENABLE_DEBUG_DYLIB = YES;
				ENABLE_PREVIEWS = YES;
				GCC_OPTIMIZATION_LEVEL = 0;
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				ONLY_ACTIVE_ARCH = YES;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.DebugDylibProbe;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SDKROOT = iphoneos;
				SWIFT_ACTIVE_COMPILATION_CONDITIONS = DEBUG;
				SWIFT_OPTIMIZATION_LEVEL = "-Onone";
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		111111111111111111111108 /* Target Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGNING_ALLOWED = NO;
				ENABLE_DEBUG_DYLIB = YES;
				ENABLE_PREVIEWS = YES;
				GCC_OPTIMIZATION_LEVEL = 0;
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.DebugDylibProbe;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SWIFT_OPTIMIZATION_LEVEL = "-Onone";
				SWIFT_VERSION = 5.0;
			};
			name = Debug;
		};
		111111111111111111111109 /* Project Configs */ = {
			isa = XCConfigurationList;
			buildConfigurations = (
				111111111111111111111107 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		11111111111111111111110A /* Target Configs */ = {
			isa = XCConfigurationList;
			buildConfigurations = (
				111111111111111111111108 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		};
		11111111111111111111110B /* DebugDylibProbe */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = 11111111111111111111110A /* Target Configs */;
			buildPhases = (
				111111111111111111111104 /* Sources */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = DebugDylibProbe;
			productName = DebugDylibProbe;
			productReference = 111111111111111111111102 /* DebugDylibProbe.app */;
			productType = "com.apple.product-type.application";
		};
		11111111111111111111110C /* Project object */ = {
			isa = PBXProject;
			buildConfigurationList = 111111111111111111111109 /* Project Configs */;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
			);
			mainGroup = 111111111111111111111106;
			productRefGroup = 111111111111111111111105 /* Products */;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				11111111111111111111110B /* DebugDylibProbe */,
			);
		};
	};
	rootObject = 11111111111111111111110C /* Project object */;
}
"#;

const MINIMAL_SCHEME: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "11111111111111111111110B" BuildableName = "DebugDylibProbe.app" BlueprintName = "DebugDylibProbe" ReferencedContainer = "container:DebugDylibProbe.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>
"#;

fn run_xcodebuild_debug(proj: &Path, derived_data: &Path) {
    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.args([
        "-project",
        &proj.display().to_string(),
        "-scheme",
        "DebugDylibProbe",
        "-configuration",
        "Debug",
        "-sdk",
        "iphoneos",
        "-destination",
        "generic/platform=iOS",
        "-derivedDataPath",
        &derived_data.display().to_string(),
        "CODE_SIGNING_ALLOWED=NO",
        "ENABLE_DEBUG_DYLIB=YES",
        "ONLY_ACTIVE_ARCH=YES",
        "build",
    ]);
    let out = output_within(
        cmd,
        Duration::from_secs(120),
        true,
        "xcodebuild debug-dylib",
    )
    .expect("run xcodebuild");
    assert!(
        out.status.success(),
        "xcodebuild failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn real_xcode_debug_dylib_two_build_diff_tracks_changed_companion_uuid() {
    assert!(
        Path::new("/usr/bin/xcodebuild").is_file(),
        "/usr/bin/xcodebuild is required for real-toolchain oracle"
    );
    let td = tempfile::tempdir().unwrap();
    let proj_dir = td.path().join("DebugDylibProbe.xcodeproj");
    let schemes_dir = proj_dir.join("xcshareddata/xcschemes");
    fs::create_dir_all(&schemes_dir).unwrap();
    fs::write(proj_dir.join("project.pbxproj"), MINIMAL_PBXPROJ).unwrap();
    fs::write(schemes_dir.join("DebugDylibProbe.xcscheme"), MINIMAL_SCHEME).unwrap();

    let main_swift = td.path().join("main.swift");
    fs::write(
        &main_swift,
        "import Foundation\nfunc greeting() -> String { \"build-one\" }\nprint(greeting())\n",
    )
    .unwrap();

    let dd = td.path().join("DerivedData");
    run_xcodebuild_debug(&proj_dir, &dd);

    let app = dd.join("Build/Products/Debug-iphoneos/DebugDylibProbe.app");
    assert!(app.is_dir(), "expected built app at {}", app.display());

    let id1 = resolve_app_code_uuid(&app).expect("resolve build 1 code identity");
    assert_eq!(
        id1.layout,
        ObservedAppLayout::XcodeDebugDylib {
            companion_rel_path: "DebugDylibProbe.debug.dylib".to_string(),
        }
    );
    let stub1_bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &id1.launch_executable_path,
        64 * 1024 * 1024,
        None,
    )
    .unwrap();
    let stub1_sha = hex::encode(Sha256::digest(&stub1_bytes));
    let code1_bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &id1.code_image_path,
        64 * 1024 * 1024,
        None,
    )
    .unwrap();
    let code1_sha = hex::encode(Sha256::digest(&code1_bytes));
    let stub1_uuids = parse_macho_uuids(&id1.launch_executable_path).unwrap();
    let stub1_uuid = select_primary_macho_uuid(&stub1_uuids)
        .unwrap()
        .uuid
        .clone();
    assert_ne!(
        id1.code_uuid, stub1_uuid,
        "build 1 code_uuid must be the .debug.dylib UUID, not the stub UUID"
    );

    // Edit Swift function body and rebuild cleanly into the same DerivedData.
    fs::write(
        &main_swift,
        "import Foundation\nfunc greeting() -> String { \"build-two-changed\" }\nprint(greeting())\n",
    )
    .unwrap();
    run_xcodebuild_debug(&proj_dir, &dd);

    let id2 = resolve_app_code_uuid(&app).expect("resolve build 2 code identity");
    assert_eq!(id2.layout, id1.layout);
    let stub2_bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &id2.launch_executable_path,
        64 * 1024 * 1024,
        None,
    )
    .unwrap();
    let stub2_sha = hex::encode(Sha256::digest(&stub2_bytes));
    let code2_bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &id2.code_image_path,
        64 * 1024 * 1024,
        None,
    )
    .unwrap();
    let code2_sha = hex::encode(Sha256::digest(&code2_bytes));
    let stub2_uuids = parse_macho_uuids(&id2.launch_executable_path).unwrap();
    let stub2_uuid = select_primary_macho_uuid(&stub2_uuids)
        .unwrap()
        .uuid
        .clone();

    // Confirm real Xcode `ENABLE_DEBUG_DYLIB=YES` behavior: launch stub stays byte-identical
    // while `.debug.dylib` and `resolve_app_code_uuid` report the new `LC_UUID`.
    assert_eq!(
        stub1_uuid, stub2_uuid,
        "expected Xcode stub LC_UUID to remain unchanged across Swift body edit"
    );
    assert_eq!(
        stub1_sha, stub2_sha,
        "expected Xcode stub SHA-256 to remain unchanged across Swift body edit"
    );
    assert_ne!(
        id1.code_uuid, id2.code_uuid,
        "resolve_app_code_uuid MUST report the changed .debug.dylib LC_UUID"
    );
    assert_ne!(
        code1_sha, code2_sha,
        "expected .debug.dylib SHA-256 to change across Swift body edit"
    );
}
