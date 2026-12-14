//! Unit tests and Real-Xcode macOS T1 Oracle for pre-generated CocoaPods
//! (`Pods/Pods.xcodeproj` + `Pods/Manifest.lock`) support in Direct Engine.

use super::clang_compile::compute_c_file_cache_key_with_pods;
use super::cocoapods::{
    check_cocoapods_preflight_readiness, check_cocoapods_resources_scripts_for_uncompiled,
    compute_cocoapods_state_digest, execute_native_cocoapods_script_phase,
    expand_cocoapods_shell_vars, filter_redundant_pod_linker_flags,
    parse_cocoapods_resources_script_entries,
};
use super::keys::{
    compute_link_cache_key_with_precomputed, compute_swift_target_cache_key_fast, LinkKeyInputs,
    SwiftKeyInputs,
};
use super::link::BuiltDirectTarget;
use super::preflight::load_or_parse_xcworkspace_cached;
use super::toolchain::LlvmLtoMode;
use super::*;
use crate::pbxproj_build::{
    parse_xcworkspace_project_for_platform, LinuxProjectKind, PRODUCT_TYPE_RESOURCE_BUNDLE,
};
use crate::spm_graph::StatHashCache;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use std::path::PathBuf;
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use std::process::Command;
use std::sync::Mutex;
use xcloom_core::config::ApplePlatform;

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

/// Build a realistic pre-generated CocoaPods `.xcworkspace` fixture on disk containing:
/// - `Podfile` + `Podfile.lock` + matching `Pods/Manifest.lock`
/// - `PodsApp.xcworkspace/contents.xcworkspacedata` referencing `PodsApp.xcodeproj` + `Pods/Pods.xcodeproj`
/// - `Pods/Pods.xcodeproj` with:
///   - `SwiftPod` (`com.apple.product-type.framework`, dynamic Swift framework)
///   - `ObjCPod` (`com.apple.product-type.library.static`, modular ObjC static Pod with umbrella header + modulemap)
///   - `ObjCPod-ObjCPodResources` (`com.apple.product-type.bundle`, resource bundle with `greeting.txt`)
///   - `Pods-PodsApp` (`com.apple.product-type.library.static` umbrella target linking all Pods)
/// - `Pods/Target Support Files/Pods-PodsApp/Pods-PodsApp.debug.xcconfig`
/// - Optional vendored `Pods/VendorSDK/VendorSDK.xcframework`
/// - `PodsApp.xcodeproj` using `Pods-PodsApp.debug.xcconfig`, Swift + ObjC sources importing both
///   Pods, and all standard CocoaPods `[CP]` Run Script phases.
fn create_realistic_cocoapods_workspace(
    repo: &Path,
    include_vendored_xcframework: bool,
    add_unsupported_pod_build_rule: bool,
) {
    let lock_body = "PODS:\n  - ObjCPod (1.0.0)\n  - SwiftPod (1.0.0)\nCOCOAPODS: 1.15.2\n";
    write_file(
        &repo.join("Podfile"),
        "platform :ios, '17.0'\ntarget 'PodsApp' do\n  pod 'SwiftPod'\n  pod 'ObjCPod'\nend\n",
    );
    write_file(&repo.join("Podfile.lock"), lock_body);
    write_file(&repo.join("Pods/Manifest.lock"), lock_body);

    write_file(
        &repo.join("PodsApp.xcworkspace/contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:PodsApp.xcodeproj"></FileRef>
   <FileRef location = "group:Pods/Pods.xcodeproj"></FileRef>
</Workspace>
"#,
    );

    // SwiftPod (dynamic framework Pod)
    write_file(
        &repo.join("Pods/SwiftPod/Sources/SwiftPodGreeter.swift"),
        r#"import Foundation

@objc public class SwiftPodGreeter: NSObject {
    @objc public class func greeting() -> String {
        return "Hello from SwiftPod"
    }
}

public func swiftPodMultiplier() -> Int {
    return 7
}
"#,
    );
    write_file(
        &repo.join("Pods/Target Support Files/SwiftPod/SwiftPod-umbrella.h"),
        "#import <Foundation/Foundation.h>\n",
    );
    write_file(
        &repo.join("Pods/Target Support Files/SwiftPod/SwiftPod.modulemap"),
        "framework module SwiftPod {\n  umbrella header \"SwiftPod-umbrella.h\"\n  export *\n  module * { export * }\n}\n",
    );

    // ObjCPod (modular static library Pod + umbrella header + modulemap + resource bundle)
    write_file(
        &repo.join("Pods/ObjCPod/Classes/ObjCHelper.h"),
        r#"#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
@interface ObjCHelper : NSObject
+ (NSInteger)magicNumber;
@end
NS_ASSUME_NONNULL_END
"#,
    );
    write_file(
        &repo.join("Pods/ObjCPod/Classes/ObjCHelper.m"),
        r#"@import Foundation;
#import "ObjCHelper.h"

@implementation ObjCHelper
+ (NSInteger)magicNumber {
    return 6;
}
@end
"#,
    );
    write_file(
        &repo.join("Pods/Target Support Files/ObjCPod/ObjCPod-umbrella.h"),
        "#import <Foundation/Foundation.h>\n#import \"ObjCHelper.h\"\n",
    );
    write_file(
        &repo.join("Pods/Target Support Files/ObjCPod/ObjCPod.modulemap"),
        "module ObjCPod {\n  umbrella header \"ObjCPod-umbrella.h\"\n  export *\n  module * { export * }\n}\n",
    );
    write_file(
        &repo.join("Pods/ObjCPod/Resources/greeting.txt"),
        "hello-from-pod-resource-bundle\n",
    );
    write_file(
        &repo.join(
            "Pods/Target Support Files/ObjCPod/ResourceBundle-ObjCPodResources-ObjCPod-Info.plist",
        ),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>org.cocoapods.ObjCPodResources</string>
	<key>CFBundleName</key>
	<string>ObjCPodResources</string>
	<key>CFBundlePackageType</key>
	<string>BNDL</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
</dict>
</plist>
"#,
    );

    // Pods-PodsApp dummy source + xcconfig
    write_file(
        &repo.join("Pods/Target Support Files/Pods-PodsApp/Pods-PodsApp-dummy.m"),
        "@import Foundation;\n@interface PodsDummy_Pods_PodsApp : NSObject\n@end\n@implementation PodsDummy_Pods_PodsApp\n@end\n",
    );

    let (extra_fw_search, extra_ldflags) = if include_vendored_xcframework {
        write_file(
            &repo.join("Pods/VendorSDK/VendorSDK.xcframework/Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AvailableLibraries</key>
	<array>
		<dict>
			<key>LibraryIdentifier</key>
			<string>ios-arm64_x86_64-simulator</string>
			<key>LibraryPath</key>
			<string>VendorSDK.framework</string>
			<key>SupportedArchitectures</key>
			<array><string>arm64</string><string>x86_64</string></array>
			<key>SupportedPlatform</key>
			<string>ios</string>
			<key>SupportedPlatformVariant</key>
			<string>simulator</string>
		</dict>
	</array>
	<key>CFBundlePackageType</key>
	<string>XFWK</string>
	<key>XCFrameworkFormatVersion</key>
	<string>1.0</string>
</dict>
</plist>
"#,
        );
        fs::create_dir_all(repo.join(
            "Pods/VendorSDK/VendorSDK.xcframework/ios-arm64_x86_64-simulator/VendorSDK.framework",
        ))
        .unwrap();
        (
            " \"${PODS_XCFRAMEWORKS_BUILD_DIR}/VendorSDK\"",
            " -framework \"VendorSDK\"",
        )
    } else {
        ("", "")
    };

    write_file(
        &repo.join("Pods/Target Support Files/Pods-PodsApp/Pods-PodsApp.debug.xcconfig"),
        &format!(
            r#"FRAMEWORK_SEARCH_PATHS = $(inherited) "${{PODS_CONFIGURATION_BUILD_DIR}}/SwiftPod"{extra_fw_search}
GCC_PREPROCESSOR_DEFINITIONS = $(inherited) COCOAPODS=1
HEADER_SEARCH_PATHS = $(inherited) "${{PODS_ROOT}}/ObjCPod/Classes" "${{PODS_ROOT}}/Target Support Files/ObjCPod"
OTHER_LDFLAGS = $(inherited) -ObjC -l"ObjCPod" -framework "SwiftPod" -framework "Foundation"{extra_ldflags}
OTHER_SWIFT_FLAGS = $(inherited) -D COCOAPODS -Xcc -fmodule-map-file="${{PODS_ROOT}}/Target Support Files/ObjCPod/ObjCPod.modulemap"
PODS_BUILD_DIR = ${{BUILD_DIR}}
PODS_CONFIGURATION_BUILD_DIR = ${{PODS_BUILD_DIR}}/$(CONFIGURATION)$(EFFECTIVE_PLATFORM_NAME)
PODS_PODFILE_DIR_PATH = ${{SRCROOT}}/.
PODS_ROOT = ${{SRCROOT}}/Pods
PODS_XCFRAMEWORKS_BUILD_DIR = $(PODS_CONFIGURATION_BUILD_DIR)/XCFrameworkIntermediates
"#
        ),
    );

    let pod_build_rules_block = if add_unsupported_pod_build_rule {
        "RULE_UNSUP = {isa = PBXBuildRule; compilerSpec = com.apple.compilers.proxy.script; filePatterns = \"*.proto\"; script = \"echo hi\"; };\n"
    } else {
        ""
    };
    let pod_target_rules = if add_unsupported_pod_build_rule {
        "buildRules = (RULE_UNSUP);"
    } else {
        ""
    };

    // Pods/Pods.xcodeproj/project.pbxproj
    let pods_pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		{pod_build_rules_block}
		F_SP_SW = {{isa = PBXFileReference; path = SwiftPod/Sources/SwiftPodGreeter.swift; sourceTree = "<group>"; }};
		F_SP_UMB = {{isa = PBXFileReference; path = "Target Support Files/SwiftPod/SwiftPod-umbrella.h"; sourceTree = "<group>"; }};
		F_SP_PROD = {{isa = PBXFileReference; explicitFileType = wrapper.framework; path = SwiftPod.framework; sourceTree = BUILT_PRODUCTS_DIR; }};

		F_OP_H = {{isa = PBXFileReference; path = ObjCPod/Classes/ObjCHelper.h; sourceTree = "<group>"; }};
		F_OP_M = {{isa = PBXFileReference; path = ObjCPod/Classes/ObjCHelper.m; sourceTree = "<group>"; }};
		F_OP_UMB = {{isa = PBXFileReference; path = "Target Support Files/ObjCPod/ObjCPod-umbrella.h"; sourceTree = "<group>"; }};
		F_OP_PROD = {{isa = PBXFileReference; explicitFileType = archive.ar; path = libObjCPod.a; sourceTree = BUILT_PRODUCTS_DIR; }};

		F_RB_TXT = {{isa = PBXFileReference; path = ObjCPod/Resources/greeting.txt; sourceTree = "<group>"; }};
		F_RB_PROD = {{isa = PBXFileReference; explicitFileType = wrapper.cfbundle; path = ObjCPodResources.bundle; sourceTree = BUILT_PRODUCTS_DIR; }};

		F_UM_M = {{isa = PBXFileReference; path = "Target Support Files/Pods-PodsApp/Pods-PodsApp-dummy.m"; sourceTree = "<group>"; }};
		F_UM_PROD = {{isa = PBXFileReference; explicitFileType = archive.ar; path = "libPods-PodsApp.a"; sourceTree = BUILT_PRODUCTS_DIR; }};

		BF_SP_SW = {{isa = PBXBuildFile; fileRef = F_SP_SW; }};
		BF_SP_UMB = {{isa = PBXBuildFile; fileRef = F_SP_UMB; settings = {{ ATTRIBUTES = (Public, ); }}; }};
		BF_OP_H = {{isa = PBXBuildFile; fileRef = F_OP_H; settings = {{ ATTRIBUTES = (Public, ); }}; }};
		BF_OP_UMB = {{isa = PBXBuildFile; fileRef = F_OP_UMB; settings = {{ ATTRIBUTES = (Public, ); }}; }};
		BF_OP_M = {{isa = PBXBuildFile; fileRef = F_OP_M; }};
		BF_RB_TXT = {{isa = PBXBuildFile; fileRef = F_RB_TXT; }};
		BF_UM_M = {{isa = PBXBuildFile; fileRef = F_UM_M; }};

		GRP = {{
			isa = PBXGroup;
			children = (F_SP_SW, F_SP_UMB, F_OP_H, F_OP_M, F_OP_UMB, F_RB_TXT, F_UM_M);
			sourceTree = "<group>";
		}};

		SP_HDRS = {{isa = PBXHeadersBuildPhase; files = (BF_SP_UMB); }};
		SP_SRCS = {{isa = PBXSourcesBuildPhase; files = (BF_SP_SW); }};
		OP_HDRS = {{isa = PBXHeadersBuildPhase; files = (BF_OP_H, BF_OP_UMB); }};
		OP_SRCS = {{isa = PBXSourcesBuildPhase; files = (BF_OP_M); }};
		RB_RES = {{isa = PBXResourcesBuildPhase; files = (BF_RB_TXT); }};
		UM_SRCS = {{isa = PBXSourcesBuildPhase; files = (BF_UM_M); }};

		PROJ_CFG = {{
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {{
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
				CLANG_ENABLE_MODULES = YES;
			}};
		}};
		PROJ_CL = {{isa = XCConfigurationList; buildConfigurations = (PROJ_CFG); defaultConfigurationName = Debug; }};

		SP_CFG = {{
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {{
				PRODUCT_NAME = SwiftPod;
				PRODUCT_BUNDLE_IDENTIFIER = org.cocoapods.SwiftPod;
				DEFINES_MODULE = YES;
				MODULEMAP_FILE = "Target Support Files/SwiftPod/SwiftPod.modulemap";
				GENERATE_INFOPLIST_FILE = YES;
			}};
		}};
		SP_CL = {{isa = XCConfigurationList; buildConfigurations = (SP_CFG); defaultConfigurationName = Debug; }};

		OP_CFG = {{
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {{
				PRODUCT_NAME = ObjCPod;
				DEFINES_MODULE = YES;
				MODULEMAP_FILE = "Target Support Files/ObjCPod/ObjCPod.modulemap";
				HEADER_SEARCH_PATHS = "$(PODS_TARGET_SRCROOT)/Classes";
			}};
		}};
		OP_CL = {{isa = XCConfigurationList; buildConfigurations = (OP_CFG); defaultConfigurationName = Debug; }};

		RB_CFG = {{
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {{
				PRODUCT_NAME = ObjCPodResources;
				INFOPLIST_FILE = "Target Support Files/ObjCPod/ResourceBundle-ObjCPodResources-ObjCPod-Info.plist";
				WRAPPER_EXTENSION = bundle;
			}};
		}};
		RB_CL = {{isa = XCConfigurationList; buildConfigurations = (RB_CFG); defaultConfigurationName = Debug; }};

		UM_CFG = {{
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {{
				PRODUCT_NAME = "Pods-PodsApp";
			}};
		}};
		UM_CL = {{isa = XCConfigurationList; buildConfigurations = (UM_CFG); defaultConfigurationName = Debug; }};

		DEP_RB = {{isa = PBXTargetDependency; target = TGT_RB; }};
		DEP_SP = {{isa = PBXTargetDependency; target = TGT_SP; }};
		DEP_OP = {{isa = PBXTargetDependency; target = TGT_OP; }};

		TGT_RB = {{
			isa = PBXNativeTarget;
			name = "ObjCPod-ObjCPodResources";
			productName = ObjCPodResources;
			productReference = F_RB_PROD;
			productType = "{PRODUCT_TYPE_RESOURCE_BUNDLE}";
			buildConfigurationList = RB_CL;
			buildPhases = (RB_RES);
		}};
		TGT_SP = {{
			isa = PBXNativeTarget;
			name = SwiftPod;
			productName = SwiftPod;
			productReference = F_SP_PROD;
			productType = "com.apple.product-type.framework";
			buildConfigurationList = SP_CL;
			buildPhases = (SP_HDRS, SP_SRCS);
			{pod_target_rules}
		}};
		TGT_OP = {{
			isa = PBXNativeTarget;
			name = ObjCPod;
			productName = ObjCPod;
			productReference = F_OP_PROD;
			productType = "com.apple.product-type.library.static";
			buildConfigurationList = OP_CL;
			buildPhases = (OP_HDRS, OP_SRCS);
			dependencies = (DEP_RB);
		}};
		TGT_UM = {{
			isa = PBXNativeTarget;
			name = "Pods-PodsApp";
			productName = "Pods-PodsApp";
			productReference = F_UM_PROD;
			productType = "com.apple.product-type.library.static";
			buildConfigurationList = UM_CL;
			buildPhases = (UM_SRCS);
			dependencies = (DEP_SP, DEP_OP);
		}};
		PROJ = {{
			isa = PBXProject;
			buildConfigurationList = PROJ_CL;
			mainGroup = GRP;
			targets = (TGT_RB, TGT_SP, TGT_OP, TGT_UM);
		}};
	}};
	rootObject = PROJ;
}}
"#
    );
    write_file(&repo.join("Pods/Pods.xcodeproj/project.pbxproj"), &pods_pbx);

    // App sources importing both SwiftPod and ObjCPod (from both Swift and ObjC!)
    write_file(
        &repo.join("PodsApp/AppObjCBridge.h"),
        "#import <Foundation/Foundation.h>\nNSInteger app_objc_sum(void);\n",
    );
    write_file(
        &repo.join("PodsApp/AppObjC.m"),
        r#"@import Foundation;
@import ObjCPod;
@import SwiftPod;
#import "AppObjCBridge.h"

NSInteger app_objc_sum(void) {
    NSString *g = [SwiftPodGreeter greeting];
    return [ObjCHelper magicNumber] + (NSInteger)[g length];
}
"#,
    );
    write_file(
        &repo.join("PodsApp/Main.swift"),
        r#"import Foundation
import SwiftPod
import ObjCPod

@main
struct PodsAppMain {
    static func main() {
        let answer = swiftPodMultiplier() * ObjCHelper.magicNumber()
        let objcTotal = app_objc_sum()
        precondition(answer == 42 && objcTotal > 0)
    }
}
"#,
    );

    // App.xcodeproj referencing `Pods-PodsApp.debug.xcconfig`, linking `libPods-PodsApp.a`,
    // and declaring standard CocoaPods `[CP]` Run Script phases.
    let app_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_XC = {isa = PBXFileReference; path = "Pods/Target Support Files/Pods-PodsApp/Pods-PodsApp.debug.xcconfig"; sourceTree = "<group>"; };
		F_PODS_LIB = {isa = PBXFileReference; explicitFileType = archive.ar; path = "libPods-PodsApp.a"; sourceTree = BUILT_PRODUCTS_DIR; };
		F_MAIN = {isa = PBXFileReference; path = PodsApp/Main.swift; sourceTree = "<group>"; };
		F_OBJC = {isa = PBXFileReference; path = PodsApp/AppObjC.m; sourceTree = "<group>"; };
		F_BR = {isa = PBXFileReference; path = PodsApp/AppObjCBridge.h; sourceTree = "<group>"; };
		F_APP = {isa = PBXFileReference; explicitFileType = wrapper.application; path = PodsApp.app; sourceTree = BUILT_PRODUCTS_DIR; };

		BF_MAIN = {isa = PBXBuildFile; fileRef = F_MAIN; };
		BF_OBJC = {isa = PBXBuildFile; fileRef = F_OBJC; };
		BF_PODS = {isa = PBXBuildFile; fileRef = F_PODS_LIB; };

		GRP = {
			isa = PBXGroup;
			children = (F_XC, F_PODS_LIB, F_MAIN, F_OBJC, F_BR);
			sourceTree = "<group>";
		};

		CP_CHECK = {
			isa = PBXShellScriptBuildPhase;
			name = "[CP] Check Pods Manifest.lock";
			inputPaths = ("${PODS_PODFILE_DIR_PATH}/Podfile.lock", "${PODS_ROOT}/Manifest.lock");
			outputPaths = ("$(DERIVED_FILE_DIR)/Pods-PodsApp-checkManifestLockResult.txt");
			shellPath = /bin/sh;
			shellScript = "diff \"${PODS_PODFILE_DIR_PATH}/Podfile.lock\" \"${PODS_ROOT}/Manifest.lock\" > /dev/null\n";
		};
		APP_SRCS = {isa = PBXSourcesBuildPhase; files = (BF_MAIN, BF_OBJC); };
		APP_FWS = {isa = PBXFrameworksBuildPhase; files = (BF_PODS); };
		CP_EMBED = {
			isa = PBXShellScriptBuildPhase;
			name = "[CP] Embed Pods Frameworks";
			shellPath = /bin/sh;
			shellScript = "\"${PODS_ROOT}/Target Support Files/Pods-PodsApp/Pods-PodsApp-frameworks.sh\"\n";
		};
		CP_RES = {
			isa = PBXShellScriptBuildPhase;
			name = "[CP] Copy Pods Resources";
			shellPath = /bin/sh;
			shellScript = "\"${PODS_ROOT}/Target Support Files/Pods-PodsApp/Pods-PodsApp-resources.sh\"\n";
		};

		PROJ_CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
				CLANG_ENABLE_MODULES = YES;
			};
		};
		PROJ_CL = {isa = XCConfigurationList; buildConfigurations = (PROJ_CFG); defaultConfigurationName = Debug; };

		APP_CFG = {
			isa = XCBuildConfiguration;
			baseConfigurationReference = F_XC;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = PodsApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.podsapp;
				SWIFT_OBJC_BRIDGING_HEADER = PodsApp/AppObjCBridge.h;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		APP_CL = {isa = XCConfigurationList; buildConfigurations = (APP_CFG); defaultConfigurationName = Debug; };

		TGT_APP = {
			isa = PBXNativeTarget;
			name = PodsApp;
			productName = PodsApp;
			productReference = F_APP;
			productType = "com.apple.product-type.application";
			buildConfigurationList = APP_CL;
			buildPhases = (CP_CHECK, APP_SRCS, APP_FWS, CP_EMBED, CP_RES);
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = PROJ_CL;
			mainGroup = GRP;
			targets = (TGT_APP);
		};
	};
	rootObject = PROJ;
}
"#;
    write_file(&repo.join("PodsApp.xcodeproj/project.pbxproj"), app_pbx);
}

#[test]
fn cocoapods_preflight_missing_pods_xcodeproj_or_manifest_lock_falls_back_honestly() {
    let expected = "CocoaPods project requires pod install (Pods/Pods.xcodeproj missing)";

    // Case A: Podfile + App.xcodeproj without `.xcworkspace` or `Pods/`.
    let td_a = tempfile::tempdir().unwrap();
    let repo_a = td_a.path().join("NoPodInstall");
    write_file(&repo_a.join("Podfile"), "platform :ios, '17.0'\n");
    write_file(
        &repo_a.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{ archiveVersion = 1; classes = {}; objectVersion = 56; objects = {}; rootObject = P; }\n",
    );
    let pre_a = preflight_direct_macos_eligibility(
        &repo_a,
        None,
        "App",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pre_a,
        DirectAutoPreflight::Fallback {
            reason: expected.to_string()
        }
    );

    // Case B: `.xcworkspace` references `Pods/Pods.xcodeproj`, but `Pods/Pods.xcodeproj` is absent.
    let td_b = tempfile::tempdir().unwrap();
    let repo_b = td_b.path().join("MissingPodsProj");
    create_realistic_cocoapods_workspace(&repo_b, false, false);
    fs::remove_dir_all(repo_b.join("Pods/Pods.xcodeproj")).unwrap();
    let pre_b = preflight_direct_macos_eligibility(
        &repo_b,
        None,
        "PodsApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pre_b,
        DirectAutoPreflight::Fallback {
            reason: expected.to_string()
        }
    );

    // Case C: `Pods/Pods.xcodeproj` exists, but `Pods/Manifest.lock` is missing.
    let td_c = tempfile::tempdir().unwrap();
    let repo_c = td_c.path().join("MissingManifestLock");
    create_realistic_cocoapods_workspace(&repo_c, false, false);
    fs::remove_file(repo_c.join("Pods/Manifest.lock")).unwrap();
    let pre_c = preflight_direct_macos_eligibility(
        &repo_c,
        None,
        "PodsApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pre_c,
        DirectAutoPreflight::Fallback {
            reason: expected.to_string()
        }
    );
}

#[test]
fn pure_spm_xcodeproj_next_to_sibling_podfile_is_allowed_while_cocoapods_xcodeproj_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("FlexExample");
    write_file(
        &repo.join("Podfile"),
        "platform :ios, '13.0'\ntarget 'FLEXample' do\n  project 'FLEXample-Cocoapods'\n  pod 'FLEX', :path => '../'\nend\n",
    );

    // Pure-SPM `.xcodeproj` (even with an unused orphan PBXFileReference for libPods-FLEXample.a,
    // matching real FLEXample-SPM.xcodeproj) next to sibling Podfile -> allowed!
    let spm_xp = repo.join("FLEXample-SPM.xcodeproj");
    write_file(
        &spm_xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		BBD699DD = {isa = PBXFileReference; explicitFileType = archive.ar; path = "libPods-FLEXample.a"; sourceTree = BUILT_PRODUCTS_DIR; };
		GRP = {isa = PBXGroup; children = (BBD699DD); sourceTree = "<group>"; };
		ROOT = {isa = PBXProject; mainGroup = GRP; targets = (); };
	};
	rootObject = ROOT;
}
"#,
    );
    assert_eq!(
        check_cocoapods_preflight_readiness(&repo, &spm_xp),
        Ok(()),
        "explicit pure-SPM .xcodeproj next to sibling Podfile must not fail CocoaPods readiness"
    );

    // CocoaPods `.xcodeproj` actively referencing Pods-*.xcconfig / [CP] with missing Pods/ -> fails closed!
    let pods_xp = repo.join("FLEXample-Cocoapods.xcodeproj");
    write_file(
        &pods_xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		F_PODS_XC = {isa = PBXFileReference; name = "Pods-FLEXample.debug.xcconfig"; path = "Pods/Target Support Files/Pods-FLEXample/Pods-FLEXample.debug.xcconfig"; sourceTree = "<group>"; };
		CFG = {isa = XCBuildConfiguration; baseConfigurationReference = F_PODS_XC; name = Debug; };
		CP_PHASE = {isa = PBXShellScriptBuildPhase; name = "[CP] Check Pods Manifest.lock"; shellScript = "echo ok"; };
		ROOT = {isa = PBXProject; targets = (); };
	};
	rootObject = ROOT;
}
"#,
    );
    let err = check_cocoapods_preflight_readiness(&repo, &pods_xp)
        .expect_err("CocoaPods .xcodeproj referencing Pods/ with missing Pods/ must fail closed");
    assert!(
        err.contains("Pods/Pods.xcodeproj missing"),
        "expected missing pods error, got: {err}"
    );
}

#[test]
fn cocoapods_workspace_preflight_expands_pods_vars_checks_untrusted_and_invalidates_caches() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("PodsWorkspace");
    create_realistic_cocoapods_workspace(&repo, true, false);

    // 1. Trusted workspace with generated `Pods/Pods.xcodeproj` + `Pods/Manifest.lock` passes preflight.
    let pre_trusted = preflight_direct_macos_eligibility(
        &repo,
        None,
        "PodsApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pre_trusted,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcWorkspace
        }
    );

    // 2. Untrusted PR (`allow_run_scripts = false`) falls back honestly because `[CP]` scripts exist.
    let pre_untrusted = preflight_direct_macos_eligibility(
        &repo,
        None,
        "PodsApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        true,
        false,
        false,
        &[],
    );
    match pre_untrusted {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("untrusted-pr") || reason.contains("[CP]"),
                "expected untrusted script fallback reason, got: {reason}"
            );
        }
        other => panic!("expected Fallback under untrusted_pr, got {other:?}"),
    }

    // 3. A Pod with a script-backed `PBXBuildRule` is Eligible natively on trusted builds
    //    (Layer 1 custom PBXBuildRule execution) and falls back under `--untrusted-pr`.
    let td_bad = tempfile::tempdir().unwrap();
    let repo_bad = td_bad.path().join("PodScriptRule");
    create_realistic_cocoapods_workspace(&repo_bad, false, true);
    let pre_trusted_rule = preflight_direct_macos_eligibility(
        &repo_bad,
        None,
        "PodsApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pre_trusted_rule,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcWorkspace,
        }
    );
    let pre_untrusted_rule = preflight_direct_macos_eligibility(
        &repo_bad,
        None,
        "PodsApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        true,
        false,
        false,
        &[],
    );
    match pre_untrusted_rule {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("untrusted-pr") || reason.contains("build-rule"),
                "expected untrusted build-rule fallback reason, got: {reason}"
            );
        }
        other => panic!("expected Fallback for untrusted Pod PBXBuildRule, got {other:?}"),
    }

    // 4. Workspace graph expands `PODS_ROOT`, `PODS_CONFIGURATION_BUILD_DIR`,
    //    `PODS_XCFRAMEWORKS_BUILD_DIR`, `PODS_TARGET_SRCROOT`, wires Pod targets, and discovers
    //    vendored `VendorSDK.xcframework`.
    let ws = parse_xcworkspace_project_for_platform(
        &repo.join("PodsApp.xcworkspace"),
        Some(&repo),
        Some("PodsApp"),
        "Debug",
        ApplePlatform::IosSimulator,
        Some("26.0"),
    )
    .expect("workspace parse must succeed");
    assert!(ws.merged_project.cocoapods_pods_root.is_some());

    let app = ws
        .merged_project
        .select_application_target(Some("PodsApp"))
        .expect("app target selected");
    let pods_root_val = app
        .build_settings
        .get("PODS_ROOT")
        .expect("PODS_ROOT must be expanded");
    assert!(
        pods_root_val.ends_with("/Pods") || pods_root_val.ends_with("/./Pods"),
        "unexpected PODS_ROOT: {pods_root_val}"
    );
    let pods_cfg_dir = app
        .build_settings
        .get("PODS_CONFIGURATION_BUILD_DIR")
        .expect("PODS_CONFIGURATION_BUILD_DIR must be expanded");
    assert!(
        pods_cfg_dir.contains("Debug-iphonesimulator") && !pods_cfg_dir.contains("$("),
        "unexpected PODS_CONFIGURATION_BUILD_DIR: {pods_cfg_dir}"
    );
    let pods_xcf_dir = app
        .build_settings
        .get("PODS_XCFRAMEWORKS_BUILD_DIR")
        .expect("PODS_XCFRAMEWORKS_BUILD_DIR must be expanded");
    assert!(
        pods_xcf_dir.ends_with("/XCFrameworkIntermediates") && !pods_xcf_dir.contains("$("),
        "unexpected PODS_XCFRAMEWORKS_BUILD_DIR: {pods_xcf_dir}"
    );
    assert!(
        app.xcframeworks
            .iter()
            .any(|p| p.file_name().and_then(|s| s.to_str()) == Some("VendorSDK.xcframework")),
        "vendored VendorSDK.xcframework must be discovered from Pods-*.xcconfig, got {:?}",
        app.xcframeworks
    );

    let objc_pod = ws
        .merged_project
        .targets
        .iter()
        .find(|t| t.name == "ObjCPod")
        .expect("ObjCPod target must be parsed from Pods/Pods.xcodeproj");
    let target_srcroot = objc_pod
        .build_settings
        .get("PODS_TARGET_SRCROOT")
        .expect("PODS_TARGET_SRCROOT must be expanded in Pods.xcodeproj");
    assert!(
        target_srcroot.ends_with("/Pods/ObjCPod") && !target_srcroot.contains("$("),
        "unexpected PODS_TARGET_SRCROOT: {target_srcroot}"
    );

    let order = ws
        .merged_project
        .topological_build_order(&app.id)
        .expect("topo order must succeed");
    let names: Vec<&str> = order.iter().map(|t| t.name.as_str()).collect();
    assert!(
        names.contains(&"SwiftPod"),
        "topo order missing SwiftPod: {names:?}"
    );
    assert!(
        names.contains(&"ObjCPod"),
        "topo order missing ObjCPod: {names:?}"
    );
    assert!(
        names.contains(&"ObjCPod-ObjCPodResources"),
        "topo order missing ObjCPod-ObjCPodResources: {names:?}"
    );

    // 5. Editing `Pods/Manifest.lock` or `Pods-PodsApp.debug.xcconfig` invalidates
    //    `pbx-plan-v5`, Swift compile, Clang compile, and link cache keys!
    let cache_dir = td.path().join("cas");
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let tc_domain = [0x33u8; 32];
    let dummy_tc = super::tests::synthetic_test_toolchain(td.path(), None);

    let plan_dir = cache_dir.join("pbx-plan-v5");
    let _ = load_or_parse_xcworkspace_cached(
        &repo.join("PodsApp.xcworkspace"),
        Some("PodsApp"),
        "Debug",
        ApplePlatform::IosSimulator,
        "26.0",
        &BTreeMap::new(),
        &cache_dir,
        &stat_cache,
    )
    .unwrap();
    let plan_count_1 = fs::read_dir(&plan_dir).unwrap().count();

    let pods_root = ws.merged_project.cocoapods_pods_root.as_deref();
    let d1 = compute_cocoapods_state_digest(pods_root, &stat_cache);
    assert!(d1.is_some());

    let make_ctx = |cp_dig: Option<[u8; 32]>| DirectBuildCtx {
        tc: &dummy_tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: td.path(),
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: cp_dig,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let main_swift = repo.join("PodsApp/Main.swift");
    let app_objc = repo.join("PodsApp/AppObjC.m");
    let sw_key_1 = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"cp-test\0",
            source_root: &repo,
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: &[],
            swift_files: std::slice::from_ref(&main_swift),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &make_ctx(d1),
    )
    .unwrap();
    let c_key_1 = compute_c_file_cache_key_with_pods(
        &app_objc,
        &repo,
        &[],
        &tc_domain,
        &[0u8; 32],
        Some(&stat_cache),
        d1,
    )
    .unwrap();
    let link_key_1 = compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain: &tc_domain,
        triple: "arm64-apple-ios17.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: true,
        install_name: None,
        source_root: &repo,
        normalized_link_flags: &[],
        ordered_inputs: &[],
        cocoapods_state_digest: d1,
    })
    .unwrap();

    // Mutate `Pods/Manifest.lock` -> all 4 cache layers MUST invalidate!
    write_file(
        &repo.join("Pods/Manifest.lock"),
        "PODS:\n  - ObjCPod (1.0.1)\n  - SwiftPod (1.0.0)\nCOCOAPODS: 1.15.2\n",
    );
    let _ = load_or_parse_xcworkspace_cached(
        &repo.join("PodsApp.xcworkspace"),
        Some("PodsApp"),
        "Debug",
        ApplePlatform::IosSimulator,
        "26.0",
        &BTreeMap::new(),
        &cache_dir,
        &stat_cache,
    )
    .unwrap();
    let plan_count_2 = fs::read_dir(&plan_dir).unwrap().count();
    assert!(
        plan_count_2 > plan_count_1,
        "mutating Pods/Manifest.lock must produce a fresh pbx-plan-v5 entry ({plan_count_1} -> {plan_count_2})"
    );

    let d2 = compute_cocoapods_state_digest(pods_root, &stat_cache);
    assert_ne!(d1, d2);
    let sw_key_2 = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"cp-test\0",
            source_root: &repo,
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: &[],
            swift_files: std::slice::from_ref(&main_swift),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &make_ctx(d2),
    )
    .unwrap();
    let c_key_2 = compute_c_file_cache_key_with_pods(
        &app_objc,
        &repo,
        &[],
        &tc_domain,
        &[0u8; 32],
        Some(&stat_cache),
        d2,
    )
    .unwrap();
    let link_key_2 = compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain: &tc_domain,
        triple: "arm64-apple-ios17.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: true,
        install_name: None,
        source_root: &repo,
        normalized_link_flags: &[],
        ordered_inputs: &[],
        cocoapods_state_digest: d2,
    })
    .unwrap();
    assert_ne!(sw_key_1, sw_key_2);
    assert_ne!(c_key_1, c_key_2);
    assert_ne!(link_key_1, link_key_2);
}

#[test]
fn cocoapods_resources_script_respects_configuration_guards_syncs_dirs_and_compiles_uncompiled() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("CpResRepo");
    let pods_dir = repo.join("Pods");
    let script_path = pods_dir.join("Target Support Files/Pods-App/Pods-App-resources.sh");
    let target_work_dir = td.path().join("work/App");
    fs::create_dir_all(&target_work_dir).unwrap();
    let tc = super::tests::synthetic_test_toolchain(td.path(), None);
    let dummy_target = crate::pbxproj_build::ResolvedPbxTarget {
        id: "APP".into(),
        name: "App".into(),
        product_name: "App".into(),
        module_name: "App".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "io.xcloom.app".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources: Vec::new(),
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        shell_script_phases: Vec::new(),
        xcframeworks: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };

    write_file(&pods_dir.join("DebugPod/debug.json"), "{\"env\":\"debug\"}");
    write_file(
        &pods_dir.join("ReleasePod/release.json"),
        "{\"env\":\"release\"}",
    );
    write_file(&pods_dir.join("SharedPod/FolderRes/a.txt"), "v1");
    write_file(&pods_dir.join("SharedPod/FolderRes/sub/b.txt"), "sub-v1");

    let script_body = r#"#!/bin/sh
install_resource() {
  if [[ "$1" == *.xib ]]; then
    echo "function body ignored"
  fi
}

if [[ "$CONFIGURATION" == "Debug" ]]; then
  install_resource "${PODS_ROOT}/DebugPod/debug.json"
  install_resource "${PODS_ROOT}/SharedPod/FolderRes"
elif [[ "$CONFIGURATION" == "Release" ]]; then
  install_resource "${PODS_ROOT}/ReleasePod/release.json"
fi
"#;
    write_file(&script_path, script_body);

    let phase = crate::pbxproj_build::PbxShellScriptPhase {
        name: "[CP] Copy Pods Resources".into(),
        shell_path: "/bin/sh".into(),
        shell_script: "\"${PODS_ROOT}/Target Support Files/Pods-App/Pods-App-resources.sh\"\n"
            .into(),
        input_paths: Vec::new(),
        output_paths: Vec::new(),
        input_file_list_paths: Vec::new(),
        output_file_list_paths: Vec::new(),
        stage: crate::pbxproj_build::PbxScriptStage::PostLink,
        based_on_dependency_analysis: false,
        run_only_for_deployment_postprocessing: false,
    };

    let cas_dir = target_work_dir.join("cp-res-cas");
    let mc_dir = target_work_dir.join("cp-res-mc");
    fs::create_dir_all(&cas_dir).unwrap();
    fs::create_dir_all(&mc_dir).unwrap();
    let stat_cache = StatHashCache::load(&cas_dir);
    let hdr_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let cp_ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cas_dir,
        global_cache_dir: None,
        shared_module_cache: &mc_dir,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    // 1. Debug build copies DebugPod + FolderRes and NEVER copies ReleasePod.
    let debug_bundle = td.path().join("DebugApp.app");
    fs::create_dir_all(&debug_bundle).unwrap();
    let mut debug_vars = BTreeMap::new();
    debug_vars.insert("CONFIGURATION".into(), "Debug".into());
    debug_vars.insert("PODS_ROOT".into(), pods_dir.display().to_string());

    let m1 = execute_native_cocoapods_script_phase(
        &phase,
        &dummy_target,
        &debug_vars,
        &[],
        &repo,
        &debug_bundle,
        false,
        &cp_ctx,
    )
    .unwrap();
    assert!(m1, "initial copy must report mutated = true");
    assert!(debug_bundle.join("debug.json").is_file());
    assert!(!debug_bundle.join("release.json").exists());
    assert_eq!(
        fs::read_to_string(debug_bundle.join("FolderRes/a.txt")).unwrap(),
        "v1"
    );

    // 2. Unchanged re-run reports mutated = false.
    let m2 = execute_native_cocoapods_script_phase(
        &phase,
        &dummy_target,
        &debug_vars,
        &[],
        &repo,
        &debug_bundle,
        false,
        &cp_ctx,
    )
    .unwrap();
    assert!(!m2, "unchanged directory resource must not report mutation");

    // 3. Modifying a file inside FolderRes replaces the bundle dir and reports mutated = true!
    write_file(&pods_dir.join("SharedPod/FolderRes/a.txt"), "v2-updated");
    let m3 = execute_native_cocoapods_script_phase(
        &phase,
        &dummy_target,
        &debug_vars,
        &[],
        &repo,
        &debug_bundle,
        false,
        &cp_ctx,
    )
    .unwrap();
    assert!(
        m3,
        "mutated directory resource must re-sync and report mutated = true for re-signing"
    );
    assert_eq!(
        fs::read_to_string(debug_bundle.join("FolderRes/a.txt")).unwrap(),
        "v2-updated"
    );

    // 4. Release build copies ReleasePod ONLY and NEVER copies DebugPod.
    let release_bundle = td.path().join("ReleaseApp.app");
    fs::create_dir_all(&release_bundle).unwrap();
    let mut release_vars = BTreeMap::new();
    release_vars.insert("CONFIGURATION".into(), "Release".into());
    release_vars.insert("PODS_ROOT".into(), pods_dir.display().to_string());
    let mr = execute_native_cocoapods_script_phase(
        &phase,
        &dummy_target,
        &release_vars,
        &[],
        &repo,
        &release_bundle,
        false,
        &cp_ctx,
    )
    .unwrap();
    assert!(mr);
    assert!(release_bundle.join("release.json").is_file());
    assert!(!release_bundle.join("debug.json").exists());
    assert!(!release_bundle.join("FolderRes").exists());

    // 5. Uncompiled `.xib` / `.xcassets` in active configuration route through native compilers
    //    (fail cleanly when synthetic toolchain lacks ibtool/actool, and never copy raw .xib/.xcassets).
    write_file(
        &pods_dir.join("UiPod/Card.xib"),
        "<?xml version=\"1.0\"?><document/>",
    );
    write_file(
        &pods_dir.join("UiPod/Media.xcassets/Contents.json"),
        "{\"info\":{\"version\":1}}",
    );
    write_file(
        &script_path,
        r#"#!/bin/sh
if [[ "$CONFIGURATION" == "Debug" ]]; then
  install_resource "${PODS_ROOT}/UiPod/Card.xib"
fi
if [[ "$CONFIGURATION" == "Release" ]]; then
  install_resource "${PODS_ROOT}/UiPod/Media.xcassets"
fi
"#,
    );
    let err_xib = execute_native_cocoapods_script_phase(
        &phase,
        &dummy_target,
        &debug_vars,
        &[],
        &repo,
        &debug_bundle,
        false,
        &cp_ctx,
    )
    .unwrap_err();
    assert!(
        err_xib.to_string().to_ascii_lowercase().contains("ibtool"),
        "expected missing ibtool error when compiling Pod .xib with synthetic toolchain, got: {err_xib:#}"
    );
    assert!(!debug_bundle.join("Card.xib").exists());

    // Pure-Rust `xcloom-car` handles valid catalogs natively without invoking `actool` (and never
    // copies raw `.xcassets`), while catalogs with unsupported entries fall back cleanly to `actool`.
    let compiled_native_xcassets = execute_native_cocoapods_script_phase(
        &phase,
        &dummy_target,
        &release_vars,
        &[],
        &repo,
        &release_bundle,
        false,
        &cp_ctx,
    )
    .expect("pure-Rust xcloom-car should compile valid Pod .xcassets natively");
    assert!(compiled_native_xcassets);
    assert!(!release_bundle.join("Media.xcassets").exists());

    write_file(
        &pods_dir.join("UiPod/Media.xcassets/Unsupported.solidimagestack/Contents.json"),
        "{\"info\":{\"version\":1}}",
    );
    let err_xcassets = execute_native_cocoapods_script_phase(
        &phase,
        &dummy_target,
        &release_vars,
        &[],
        &repo,
        &release_bundle,
        false,
        &cp_ctx,
    )
    .unwrap_err();
    assert!(
        err_xcassets
            .to_string()
            .to_ascii_lowercase()
            .contains("actool"),
        "expected actool fallback error when Pod .xcassets contains unsupported entries under synthetic toolchain, got: {err_xcassets:#}"
    );
    assert!(!release_bundle.join("Media.xcassets").exists());

    // Preflight: Pod `.xib` is Eligible when Xcode `ibtool` is present, and falls back naming
    // `View.xib` when the configured DEVELOPER_DIR lacks `ibtool`.
    let ws_repo = td.path().join("WsWithXibPod");
    create_realistic_cocoapods_workspace(&ws_repo, false, false);
    write_file(&ws_repo.join("Pods/ObjCPod/View.xib"), "<document/>");
    write_file(
        &ws_repo.join("Pods/Target Support Files/Pods-PodsApp/Pods-PodsApp-resources.sh"),
        "#!/bin/sh\nif [[ \"$CONFIGURATION\" == \"Debug\" ]]; then\n  install_resource \"${PODS_ROOT}/ObjCPod/View.xib\"\nfi\n",
    );
    let pre_default = preflight_direct_macos_eligibility(
        &ws_repo,
        None,
        "PodsApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    if super::toolchain::developer_dir_has_ibtool(None) {
        assert_eq!(
            pre_default,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcWorkspace,
            }
        );
    } else {
        assert!(
            matches!(
                pre_default,
                DirectAutoPreflight::Fallback { ref reason } if reason.contains("View.xib")
            ),
            "expected Fallback naming View.xib when ibtool missing, got: {pre_default:?}"
        );
    }
    let empty_dev = td.path().join("EmptyDeveloperDir");
    fs::create_dir_all(&empty_dev).unwrap();
    let pre_no_ibtool = preflight_direct_macos_eligibility_with_developer_dir(
        &ws_repo,
        None,
        "PodsApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
        Some(&empty_dev),
        None,
    );
    match pre_no_ibtool {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("View.xib") && reason.contains("ibtool"),
                "expected preflight fallback naming View.xib and ibtool, got: {reason}"
            );
        }
        other => panic!("expected Fallback when DEVELOPER_DIR lacks ibtool, got: {other:?}"),
    }
}

#[test]
fn cocoapods_find_pod_target_prefers_platform_matching_variant_over_first_match() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MultiPlatformPods");

    write_file(
        &repo.join("Multi.xcworkspace/contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:App.xcodeproj"></FileRef>
   <FileRef location = "group:Pods/Pods.xcodeproj"></FileRef>
</Workspace>
"#,
    );
    write_file(&repo.join("Podfile"), "platform :ios, '17.0'\n");
    write_file(
        &repo.join("Pods/Manifest.lock"),
        "PODS:\n  - Alamofire (5.9.0)\n",
    );
    write_file(
        &repo.join("Pods/Alamofire/AF.swift"),
        "public struct AF {}\n",
    );
    write_file(&repo.join("App/Main.swift"), "import Alamofire\n");

    // Pods/Pods.xcodeproj lists `Alamofire-macOS` FIRST, then `Alamofire-watchOS`, then `Alamofire-iOS`.
    // All three share PRODUCT_NAME = Alamofire and PRODUCT_MODULE_NAME = Alamofire!
    let pods_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_AF = {isa = PBXFileReference; path = "Alamofire/AF.swift"; sourceTree = "<group>"; };
		B_MAC = {isa = PBXBuildFile; fileRef = F_AF; };
		B_WATCH = {isa = PBXBuildFile; fileRef = F_AF; };
		B_IOS = {isa = PBXBuildFile; fileRef = F_AF; };
		PH_MAC = {isa = PBXSourcesBuildPhase; files = (B_MAC); };
		PH_WATCH = {isa = PBXSourcesBuildPhase; files = (B_WATCH); };
		PH_IOS = {isa = PBXSourcesBuildPhase; files = (B_IOS); };
		C_P = {isa = XCBuildConfiguration; name = Debug; buildSettings = { SWIFT_VERSION = 5.0; }; };
		CL_P = {isa = XCConfigurationList; buildConfigurations = (C_P); defaultConfigurationName = Debug; };
		C_MAC = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Alamofire; PRODUCT_MODULE_NAME = Alamofire; SDKROOT = macosx; SUPPORTED_PLATFORMS = macosx; }; };
		CL_MAC = {isa = XCConfigurationList; buildConfigurations = (C_MAC); defaultConfigurationName = Debug; };
		C_WATCH = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Alamofire; PRODUCT_MODULE_NAME = Alamofire; SDKROOT = watchos; SUPPORTED_PLATFORMS = "watchos watchsimulator"; }; };
		CL_WATCH = {isa = XCConfigurationList; buildConfigurations = (C_WATCH); defaultConfigurationName = Debug; };
		C_IOS = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Alamofire; PRODUCT_MODULE_NAME = Alamofire; SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; }; };
		CL_IOS = {isa = XCConfigurationList; buildConfigurations = (C_IOS); defaultConfigurationName = Debug; };
		T_MAC = {isa = PBXNativeTarget; name = "Alamofire-macOS"; productName = Alamofire; productType = "com.apple.product-type.framework"; buildConfigurationList = CL_MAC; buildPhases = (PH_MAC); dependencies = (); };
		T_WATCH = {isa = PBXNativeTarget; name = "Alamofire-watchOS"; productName = Alamofire; productType = "com.apple.product-type.framework"; buildConfigurationList = CL_WATCH; buildPhases = (PH_WATCH); dependencies = (); };
		T_IOS = {isa = PBXNativeTarget; name = "Alamofire-iOS"; productName = Alamofire; productType = "com.apple.product-type.framework"; buildConfigurationList = CL_IOS; buildPhases = (PH_IOS); dependencies = (); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL_P; targets = (T_MAC, T_WATCH, T_IOS); };
	};
	rootObject = PROJ;
}
"#;
    write_file(&repo.join("Pods/Pods.xcodeproj/project.pbxproj"), pods_pbx);

    let app_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_M = {isa = PBXFileReference; path = "App/Main.swift"; sourceTree = "<group>"; };
		B_M = {isa = PBXBuildFile; fileRef = F_M; };
		PH_S = {isa = PBXSourcesBuildPhase; files = (B_M); };
		C_P = {isa = XCBuildConfiguration; name = Debug; buildSettings = { SWIFT_VERSION = 5.0; }; };
		CL_P = {isa = XCConfigurationList; buildConfigurations = (C_P); defaultConfigurationName = Debug; };
		C_IOS = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = IosApp; SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; OTHER_LDFLAGS = "-framework Alamofire"; }; };
		CL_IOS = {isa = XCConfigurationList; buildConfigurations = (C_IOS); defaultConfigurationName = Debug; };
		C_MAC = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = MacApp; SDKROOT = macosx; SUPPORTED_PLATFORMS = macosx; OTHER_LDFLAGS = "-framework Alamofire"; }; };
		CL_MAC = {isa = XCConfigurationList; buildConfigurations = (C_MAC); defaultConfigurationName = Debug; };
		T_IOS_APP = {isa = PBXNativeTarget; name = IosApp; productName = IosApp; productType = "com.apple.product-type.application"; buildConfigurationList = CL_IOS; buildPhases = (PH_S); dependencies = (); };
		T_MAC_APP = {isa = PBXNativeTarget; name = MacApp; productName = MacApp; productType = "com.apple.product-type.application"; buildConfigurationList = CL_MAC; buildPhases = (PH_S); dependencies = (); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL_P; targets = (T_IOS_APP, T_MAC_APP); };
	};
	rootObject = PROJ;
}
"#;
    write_file(&repo.join("App.xcodeproj/project.pbxproj"), app_pbx);

    let ws = parse_xcworkspace_project_for_platform(
        &repo.join("Multi.xcworkspace"),
        Some(&repo),
        Some("IosApp"),
        "Debug",
        ApplePlatform::IosSimulator,
        Some("26.0"),
    )
    .expect("workspace parse must succeed");

    let by_id: BTreeMap<&str, &str> = ws
        .merged_project
        .targets
        .iter()
        .map(|t| (t.id.as_str(), t.name.as_str()))
        .collect();
    let ios_app = ws
        .merged_project
        .targets
        .iter()
        .find(|t| t.name == "IosApp")
        .unwrap();
    let mac_app = ws
        .merged_project
        .targets
        .iter()
        .find(|t| t.name == "MacApp")
        .unwrap();

    let ios_deps: Vec<&str> = ios_app
        .dependency_target_ids
        .iter()
        .filter_map(|id| by_id.get(id.as_str()).copied())
        .collect();
    let mac_deps: Vec<&str> = mac_app
        .dependency_target_ids
        .iter()
        .filter_map(|id| by_id.get(id.as_str()).copied())
        .collect();

    assert_eq!(
        ios_deps,
        vec!["Alamofire-iOS"],
        "iOS app must wire Alamofire-iOS instead of first-listed Alamofire-macOS"
    );
    assert_eq!(
        mac_deps,
        vec!["Alamofire-macOS"],
        "macOS app must wire Alamofire-macOS"
    );
}

#[test]
fn cocoapods_resources_script_preflight_requires_momc_for_xcdatamodeld() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("Repo");
    let empty_dev = td.path().join("EmptyDev");
    fs::create_dir_all(&empty_dev).unwrap();
    let script = repo.join("Pods/Target Support Files/Pods-App/Pods-App-resources.sh");
    write_file(
        &script,
        "#!/bin/sh\nif [[ \"$CONFIGURATION\" == \"Debug\" ]]; then\n  install_resource \"${PODS_ROOT}/DataPod/Model.xcdatamodeld\"\nfi\n",
    );
    let mut target = crate::pbxproj_build::ResolvedPbxTarget {
        id: "APP".into(),
        name: "App".into(),
        product_name: "App".into(),
        module_name: "App".into(),
        bundle_id: "io.xcloom.app".into(),
        product_type: "com.apple.product-type.application".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        prefix_header: None,
        modulemap_file: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        build_settings: BTreeMap::from([(
            "PODS_ROOT".to_string(),
            repo.join("Pods").display().to_string(),
        )]),
        sources: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        header_search_dirs: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        xcframeworks: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        shell_script_phases: vec![crate::pbxproj_build::PbxShellScriptPhase {
            name: "[CP] Copy Pods Resources".into(),
            shell_path: "/bin/sh".into(),
            shell_script: "\"${PODS_ROOT}/Target Support Files/Pods-App/Pods-App-resources.sh\"\n"
                .into(),
            input_paths: Vec::new(),
            output_paths: Vec::new(),
            input_file_list_paths: Vec::new(),
            output_file_list_paths: Vec::new(),
            based_on_dependency_analysis: true,
            run_only_for_deployment_postprocessing: false,
            stage: crate::pbxproj_build::PbxScriptStage::PostCompile,
        }],
        settings_diagnostics: Vec::new(),
    };
    let proj = crate::pbxproj_build::PbxProject {
        source_root: repo.clone(),
        pbxproj_path: repo.join("App.xcodeproj/project.pbxproj"),
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        targets: vec![target.clone()],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: Some(repo.join("Pods")),
        available_configurations: Vec::new(),
        test_target_ids: BTreeMap::new(),
    };
    let reason = check_cocoapods_resources_scripts_for_uncompiled(
        &proj,
        &[&target],
        "Debug",
        Some(&empty_dev),
    );
    assert!(
        reason
            .as_deref()
            .is_some_and(|r| r.contains("momc") && r.contains("Model.xcdatamodeld")),
        "expected momc preflight fallback for CocoaPods xcdatamodeld when DEVELOPER_DIR lacks momc, got: {reason:?}"
    );
    target.shell_script_phases.clear();
    assert!(check_cocoapods_resources_scripts_for_uncompiled(
        &proj,
        &[&target],
        "Debug",
        Some(&empty_dev),
    )
    .is_none());
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_cocoapods_workspace_e2e_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("CocoaPodsOracle");
    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    create_realistic_cocoapods_workspace(&repo, false, false);

    // 1. Preflight marks this pre-generated CocoaPods workspace Eligible.
    let pre = preflight_direct_macos_eligibility(
        &repo,
        None,
        "PodsApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pre,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcWorkspace
        }
    );

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;
    opts.allow_run_scripts = true;

    let verify_codesign = |app_path: &Path| {
        let out = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(app_path)
            .output()
            .expect("codesign must execute on macOS");
        assert!(
            out.status.success(),
            "codesign --verify --deep --strict failed for {}:\n{}",
            app_path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // 2. Cold build compiles SwiftPod (framework), ObjCPod (modular static lib),
    //    ObjCPodResources.bundle, Pods-PodsApp, and PodsApp (Swift + ObjC) end-to-end.
    let res1 = build_macos_direct(&opts).expect("cold CocoaPods workspace direct build must pass");
    assert_eq!(res1.engine, "direct");
    assert_eq!(res1.project_kind, LinuxProjectKind::XcWorkspace);
    assert!(res1.app_path.join("PodsApp").is_file());
    assert!(
        res1.app_path
            .join("Frameworks/SwiftPod.framework/SwiftPod")
            .is_file(),
        "dynamic SwiftPod.framework must be embedded in App.app/Frameworks/"
    );
    assert!(
        res1.app_path
            .join("ObjCPodResources.bundle/greeting.txt")
            .is_file(),
        "Pod resource bundle ObjCPodResources.bundle must be copied into App.app/"
    );
    assert!(res1
        .app_path
        .join("ObjCPodResources.bundle/Info.plist")
        .is_file());
    let check_stamp: PathBuf = work_dir
        .join("targets")
        .join(opts.platform.products_dir_name(&opts.configuration))
        .join("PodsApp/derived/Pods-PodsApp-checkManifestLockResult.txt");
    assert!(
        check_stamp.is_file(),
        "[CP] Check Pods Manifest.lock output stamp must be written at {}",
        check_stamp.display()
    );
    verify_codesign(&res1.app_path);

    // 3. Warm no-change rebuild hits 100% CAS (0 misses, 0 Swift recompiles).
    let res2 = build_macos_direct(&opts).expect("warm CocoaPods rebuild must pass");
    assert_eq!(
        res2.compiled_swift_targets, 0,
        "warm CocoaPods rebuild must not recompile Swift targets"
    );
    assert_eq!(
        res2.cas_misses, 0,
        "warm CocoaPods rebuild must have zero CAS misses"
    );
    verify_codesign(&res2.app_path);

    // 4. 1-line edit in App Swift source recompiles only PodsApp (SwiftPod stays cached!).
    write_file(
        &repo.join("PodsApp/Main.swift"),
        r#"import Foundation
import SwiftPod
import ObjCPod

@main
struct PodsAppMain {
    static func main() {
        let answer = swiftPodMultiplier() * ObjCHelper.magicNumber() + 1
        let objcTotal = app_objc_sum()
        precondition(answer == 43 && objcTotal > 0)
    }
}
"#,
    );
    let res3 = build_macos_direct(&opts).expect("1-line edit CocoaPods rebuild must pass");
    assert_eq!(
        res3.compiled_swift_targets, 1,
        "1-line app edit should recompile only the app Swift target, keeping SwiftPod cached"
    );
    assert!(res3.cached_swift_targets >= 1);
    verify_codesign(&res3.app_path);

    // 5. Simulating `pod install` (`Pods/Manifest.lock` + `Podfile.lock` updated) invalidates
    //    cached targets cleanly and re-verifies codesign.
    let updated_lock = "PODS:\n  - ObjCPod (1.0.1)\n  - SwiftPod (1.0.1)\nCOCOAPODS: 1.15.2\n";
    write_file(&repo.join("Podfile.lock"), updated_lock);
    write_file(&repo.join("Pods/Manifest.lock"), updated_lock);
    let res4 = build_macos_direct(&opts)
        .expect("rebuild after Manifest.lock update must succeed with fresh cache keys");
    assert!(
        res4.cas_misses > 0,
        "updating Pods/Manifest.lock must invalidate CAS keys rather than reusing stale artifacts"
    );
    verify_codesign(&res4.app_path);
}

#[test]
fn podfile_lock_parser_and_resources_script_edge_cases() {
    use crate::pbxproj_build::parse_podfile_lock_str;

    let lock = concat!(
        "\u{FEFF}",
        r#"PODS:
  - AFNetworking (4.0.1):
    - AFNetworking/NSURLSession (= 4.0.1)
  - RevenueCat (4.33.0-SNAPSHOT)
  - JitsiMeetSDKLite (12.0.0-lite):
    - JitsiWebRTC (~> 124.0)

DEPENDENCIES:
  - AFNetworking (~> 4.0.0)
  - RevenueCat (from `../../../`)

EXTERNAL SOURCES:
  RevenueCat:
    :path: "../../../"

SPEC CHECKSUMS:
  AFNetworking: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  RevenueCat: 88896ba961dc66fe896fcf9515f44fe2140fe998

PODFILE CHECKSUM: 76cac2eb76585f1ffbbe07c1f9ae489dc20b78cc

COCOAPODS: 1.16.2
"#
    );
    let parsed = parse_podfile_lock_str(lock).expect("Podfile.lock must parse");
    assert_eq!(parsed.pods.len(), 3);
    assert_eq!(parsed.pods[0].name, "AFNetworking");
    assert_eq!(parsed.pods[0].version, "4.0.1");
    assert_eq!(
        parsed.pods[0].dependencies,
        vec!["AFNetworking/NSURLSession (= 4.0.1)"]
    );
    assert_eq!(parsed.pods[1].version, "4.33.0-SNAPSHOT");
    assert_eq!(parsed.pods[2].version, "12.0.0-lite");
    assert_eq!(parsed.external_sources["RevenueCat"][":path"], "../../../");
    assert_eq!(parsed.cocoapods_version.as_deref(), Some("1.16.2"));
    assert_eq!(
        parsed.podfile_checksum.as_deref(),
        Some("76cac2eb76585f1ffbbe07c1f9ae489dc20b78cc")
    );

    // Pods-*-resources.sh edge cases: nested `{ }` in function definition, bash glob `[[ ... ]]`,
    // POSIX `[ ... -o ... ]`, `case "$CONFIGURATION" in`, escaped quotes, line continuations,
    // and bare `$PODS_ROOT` shell variables.
    let script = r#"#!/bin/sh
install_resource() {
  if [[ "$1" == *.xib ]]; then
    { echo "nested brace inside function must not terminate function early"; }
  fi
  install_resource "NEVER_EMIT_FROM_FUNCTION_BODY"
}

if [[ "$CONFIGURATION" == Debug* ]]; then
  install_resource "$PODS_ROOT/GlobPod/debug_glob.json"
fi

if [ "$CONFIGURATION" = "Release" -o "$CONFIGURATION" = "Beta" ]; then
  install_resource \
    "${PODS_ROOT}/PosixPod/release_or_beta.json"
fi

case "$CONFIGURATION" in
  Debug-Staging|Debug)
    install_resource "${PODS_ROOT}/CasePod/It\"s Quoted.txt"
    ;;
  Release)
    install_resource "$PODS_ROOT/CasePod/release_case.txt"
    ;;
esac
"#;

    let dbg_entries = parse_cocoapods_resources_script_entries(script, "Debug-Staging");
    assert_eq!(
        dbg_entries,
        vec![
            "$PODS_ROOT/GlobPod/debug_glob.json",
            "${PODS_ROOT}/CasePod/It\"s Quoted.txt",
        ]
    );
    let rel_entries = parse_cocoapods_resources_script_entries(script, "Release");
    assert_eq!(
        rel_entries,
        vec![
            "${PODS_ROOT}/PosixPod/release_or_beta.json",
            "$PODS_ROOT/CasePod/release_case.txt",
        ]
    );

    // Bare `$PODS_ROOT` expansion matches `${PODS_ROOT}` and `$(PODS_ROOT)`.
    let mut vars = BTreeMap::new();
    vars.insert("PODS_ROOT".into(), "/repo/Pods".into());
    assert_eq!(
        expand_cocoapods_shell_vars("$PODS_ROOT/GlobPod/debug_glob.json", &vars),
        "/repo/Pods/GlobPod/debug_glob.json"
    );
    assert_eq!(
        expand_cocoapods_shell_vars("${PODS_ROOT}/CasePod/a.txt", &vars),
        "/repo/Pods/CasePod/a.txt"
    );
}

#[test]
fn pbx_plan_cache_invalidates_when_podfile_changes() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache = td.path().join("cache");
    fs::create_dir_all(&cache).unwrap();
    let xp = repo.join("FLEXample-SPM.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    write_file(&repo.join("App.swift"), "struct App {}\n");
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP ); };
		GRP = { isa = PBXGroup; children = ( F_APP ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		PH_SRC = { isa = PBXSourcesBuildPhase; files = ( BF_APP ); };
		T_APP = { isa = PBXNativeTarget; buildConfigurationList = CL_APP; buildPhases = ( PH_SRC ); dependencies = (); name = FLEXample; productName = FLEXample; productType = "com.apple.product-type.application"; };
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; PRODUCT_BUNDLE_IDENTIFIER = "com.example.flex"; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_APP = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = FLEXample; }; name = Debug; };
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    write_file(&xp.join("project.pbxproj"), pbx);
    write_file(
        &repo.join("Podfile"),
        "platform :ios, '13.0'\ntarget 'FLEXample' do\n  project 'FLEXample-Cocoapods'\nend\n",
    );

    let extra = BTreeMap::new();
    let stat_cache1 = StatHashCache::in_memory();
    let proj1 = super::preflight::load_or_parse_xcodeproj_cached(
        &xp,
        "Debug",
        ApplePlatform::IosSimulator,
        "27.2",
        &extra,
        &cache,
        &stat_cache1,
    )
    .unwrap();
    assert!(
        !proj1
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "cocoapods"),
        "sibling Podfile targeting FLEXample-Cocoapods must exempt FLEXample-SPM: {:?}",
        proj1.unsupported_inputs
    );

    // Editing Podfile to target FLEXample-SPM must invalidate the cached PBX plan even though
    // project.pbxproj did not change.
    write_file(
        &repo.join("Podfile"),
        "platform :ios, '13.0'\ntarget 'FLEXample' do\n  project 'FLEXample-SPM'\nend\n",
    );
    let stat_cache2 = StatHashCache::in_memory();
    let proj2 = super::preflight::load_or_parse_xcodeproj_cached(
        &xp,
        "Debug",
        ApplePlatform::IosSimulator,
        "27.2",
        &extra,
        &cache,
        &stat_cache2,
    )
    .unwrap();
    assert!(
        proj2
            .unsupported_inputs
            .iter()
            .any(|u| u.category == "cocoapods"),
        "editing Podfile to target FLEXample-SPM must invalidate cached PBX plan: {:?}",
        proj2.unsupported_inputs
    );
}

#[test]
fn filter_redundant_pod_linker_flags_drops_xlinker_wrapped_forms_without_dangling_xlinker() {
    let make_dep = |name: &str,
                    product_type: &str,
                    link_path: &str,
                    framework_bundle: Option<&str>| BuiltDirectTarget {
        module_name: name.into(),
        product_name: name.into(),
        bundle_id: String::new(),
        short_version: String::new(),
        product_type: product_type.into(),
        link_path: Some(std::path::PathBuf::from(link_path)),
        unstripped_macho_path: None,
        swiftmodule_dir: None,
        swiftmodule_abi_digest: None,
        swiftmodule_abi_pruned: false,
        swift_recompiled_this_build: false,
        dynamic_export_digest: None,
        is_mergeable: false,
        public_header_dirs: Vec::new(),
        compile_framework_dir: None,
        modulemap_path: None,
        framework_bundle: framework_bundle.map(std::path::PathBuf::from),
        appex_bundle: None,
        resource_bundle: None,
        bundle_digest: String::new(),
        explicit_entitlements: None,
        resolved_xcframeworks: Vec::new(),
        has_cxx: false,
        pre_signed: false,
        embedded_profile_bundle_id: None,
        embedded_dynamic_spm_frameworks: Vec::new(),
        hot_entry: None,
    };
    let static_pod = make_dep(
        "ObjCPod",
        "com.apple.product-type.library.static",
        "/tmp/libObjCPod.a",
        None,
    );
    let fw_pod = make_dep(
        "SwiftPod",
        "com.apple.product-type.framework",
        "/tmp/SwiftPod.framework/SwiftPod",
        Some("/tmp/SwiftPod.framework"),
    );
    let linked = vec![&static_pod, &fw_pod];

    let flags: Vec<String> = vec![
        "-ObjC",
        "-Xlinker",
        "-lObjCPod",
        "-Xlinker",
        "-l",
        "-Xlinker",
        "ObjCPod",
        "-Xlinker",
        "-framework",
        "-Xlinker",
        "SwiftPod",
        "-Xlinker",
        "-weak_framework",
        "-Xlinker",
        "SwiftPod",
        "-lObjCPod",
        "-framework",
        "SwiftPod",
        "-Xlinker",
        "-dead_strip",
        "-framework",
        "UIKit",
        "-Xlinker",
        "-lUnrelated",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    let filtered = filter_redundant_pod_linker_flags(&flags, &linked, &[]);
    assert_eq!(
        filtered,
        vec![
            "-ObjC",
            "-Xlinker",
            "-dead_strip",
            "-framework",
            "UIKit",
            "-Xlinker",
            "-lUnrelated",
        ]
    );
}
