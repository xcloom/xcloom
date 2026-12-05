//! Embedded XCTest UI runner template and `.pbxproj` renderer.

pub const XCLOOM_XCTEST_RUNNER_SWIFT: &str = include_str!("../../runtime/xctest_runner.swift");

/// `project.pbxproj` of the exported runner: a host app and the UI-test bundle, each with Debug
/// (the default, `DEBUG` set so the host starts `XCLoomHotAgent`) and Release configurations.
pub fn render_runner_pbxproj(
    host_bundle_id: &str,
    runner_bundle_id: &str,
    team_id: &str,
) -> String {
    let team_setting = if team_id.is_empty() {
        String::new()
    } else {
        format!("DEVELOPMENT_TEAM = {team_id};")
    };
    let host_settings = format!(
        "CODE_SIGN_STYLE = Automatic;\n\t\t\t\tINFOPLIST_FILE = XCLoomDeviceRunnerHost/Info.plist;\n\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = \"{host_bundle_id}\";\n\t\t\t\tPRODUCT_NAME = \"$(TARGET_NAME)\";\n\t\t\t\t{team_setting}"
    );
    let runner_settings = format!(
        "CODE_SIGN_STYLE = Automatic;\n\t\t\t\tINFOPLIST_FILE = XCLoomDeviceRunnerUITests/Info.plist;\n\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = \"{runner_bundle_id}\";\n\t\t\t\tPRODUCT_NAME = \"$(TARGET_NAME)\";\n\t\t\t\tTEST_TARGET_NAME = XCLoomDeviceRunnerHost;\n\t\t\t\t{team_setting}"
    );
    format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		A10000010000000000000001 /* HostApp.swift in Sources */ = {{isa = PBXBuildFile; fileRef = A20000010000000000000001; }};
		A10000030000000000000003 /* XCLoomDeviceAppHotAgent.swift in Sources */ = {{isa = PBXBuildFile; fileRef = A20000030000000000000003; }};
		A10000020000000000000002 /* XCLoomDeviceRunnerTests.swift in Sources */ = {{isa = PBXBuildFile; fileRef = A20000020000000000000002; }};
		A20000010000000000000001 /* HostApp.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = XCLoomDeviceRunnerHost/HostApp.swift; sourceTree = "<group>"; }};
		A20000030000000000000003 /* XCLoomDeviceAppHotAgent.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = XCLoomDeviceRunnerHost/XCLoomDeviceAppHotAgent.swift; sourceTree = "<group>"; }};
		A20000020000000000000002 /* XCLoomDeviceRunnerTests.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = XCLoomDeviceRunnerUITests/XCLoomDeviceRunnerTests.swift; sourceTree = "<group>"; }};
		A30000010000000000000001 /* XCLoomDeviceRunnerHost.app */ = {{isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = XCLoomDeviceRunnerHost.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		A30000020000000000000002 /* XCLoomDeviceRunnerUITests.xctest */ = {{isa = PBXFileReference; explicitFileType = wrapper.cfbundle; includeInIndex = 0; path = XCLoomDeviceRunnerUITests.xctest; sourceTree = BUILT_PRODUCTS_DIR; }};
		A40000010000000000000001 = {{
			isa = PBXGroup;
			children = (
				A20000010000000000000001,
				A20000030000000000000003,
				A20000020000000000000002,
				A30000010000000000000001,
				A30000020000000000000002,
			);
			sourceTree = "<group>";
		}};
		A50000010000000000000001 /* Sources */ = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				A10000010000000000000001,
				A10000030000000000000003,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		A50000020000000000000002 /* Sources */ = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (A10000020000000000000002);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		A60000010000000000000001 /* XCLoomDeviceRunnerHost */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = A70000010000000000000001;
			buildPhases = (A50000010000000000000001);
			buildRules = ();
			dependencies = ();
			name = XCLoomDeviceRunnerHost;
			productName = XCLoomDeviceRunnerHost;
			productReference = A30000010000000000000001;
			productType = "com.apple.product-type.application";
		}};
		A60000020000000000000002 /* XCLoomDeviceRunnerUITests */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = A70000020000000000000002;
			buildPhases = (A50000020000000000000002);
			buildRules = ();
			dependencies = ();
			name = XCLoomDeviceRunnerUITests;
			productName = XCLoomDeviceRunnerUITests;
			productReference = A30000020000000000000002;
			productType = "com.apple.product-type.bundle.ui-testing";
		}};
		A70000000000000000000000 /* Project */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (A81000000000000000000000, A80000000000000000000000);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		A70000010000000000000001 /* Host */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (A81000010000000000000001, A80000010000000000000001);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		A70000020000000000000002 /* Runner */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (A81000020000000000000002, A80000020000000000000002);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		A81000000000000000000000 /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ALWAYS_SEARCH_USER_PATHS = NO;
				DEBUG_INFORMATION_FORMAT = dwarf;
				ENABLE_TESTABILITY = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				ONLY_ACTIVE_ARCH = YES;
				SDKROOT = iphoneos;
				SWIFT_ACTIVE_COMPILATION_CONDITIONS = DEBUG;
				SWIFT_OPTIMIZATION_LEVEL = "-Onone";
				SWIFT_VERSION = 5.0;
				{team_setting}
			}};
			name = Debug;
		}};
		A80000000000000000000000 /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ALWAYS_SEARCH_USER_PATHS = NO;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SWIFT_VERSION = 5.0;
				{team_setting}
			}};
			name = Release;
		}};
		A81000010000000000000001 /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				{host_settings}
			}};
			name = Debug;
		}};
		A80000010000000000000001 /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				{host_settings}
			}};
			name = Release;
		}};
		A81000020000000000000002 /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				{runner_settings}
			}};
			name = Debug;
		}};
		A80000020000000000000002 /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				{runner_settings}
			}};
			name = Release;
		}};
		A90000010000000000000001 /* Project object */ = {{
			isa = PBXProject;
			buildConfigurationList = A70000000000000000000000;
			compatibilityVersion = "Xcode 15.0";
			mainGroup = A40000010000000000000001;
			targets = (A60000010000000000000001, A60000020000000000000002);
		}};
	}};
	rootObject = A90000010000000000000001;
}}
"#
    )
}

/// Shared scheme that builds the host app and the runner bundle and tests the runner in Debug,
/// so `xcodebuild build-for-testing -scheme XCLoomDeviceRunnerUITests` does not depend on Xcode
/// creating schemes on its own.
pub fn render_runner_scheme() -> String {
    let host_ref = r#"<BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "A60000010000000000000001" BuildableName = "XCLoomDeviceRunnerHost.app" BlueprintName = "XCLoomDeviceRunnerHost" ReferencedContainer = "container:XCLoomDeviceRunner.xcodeproj"></BuildableReference>"#;
    let runner_ref = r#"<BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "A60000020000000000000002" BuildableName = "XCLoomDeviceRunnerUITests.xctest" BlueprintName = "XCLoomDeviceRunnerUITests" ReferencedContainer = "container:XCLoomDeviceRunner.xcodeproj"></BuildableReference>"#;
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1500" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "NO" buildForArchiving = "NO" buildForAnalyzing = "NO">
            {host_ref}
         </BuildActionEntry>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "NO" buildForProfiling = "NO" buildForArchiving = "NO" buildForAnalyzing = "NO">
            {runner_ref}
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <TestAction buildConfiguration = "Debug" selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB" selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB" shouldUseLaunchSchemeArgsEnv = "YES">
      <Testables>
         <TestableReference skipped = "NO">
            {runner_ref}
         </TestableReference>
      </Testables>
   </TestAction>
   <LaunchAction buildConfiguration = "Debug" launchStyle = "0" debugDocumentVersioning = "YES">
      <BuildableProductRunnable runnableDebuggingMode = "0">
         {host_ref}
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>
"#
    )
}
