//! T1 real-`xcodebuild` parity oracle verifying native `.xctestplan`, `<SkippedTests>`,
//! `<SelectedTests useTestSelectionWhitelist="YES">`, configuration-level REPLACE semantics,
//! `--filter`/`-only-testing` vs `<SkippedTests>`, exact Swift Testing regex anchoring, and
//! `TestAction` / `LaunchAction` environment variables & CLI arguments (including safe target
//! build-setting macro expansion).
//!
//! Compares Direct Engine (`preflight_direct_macos_test_eligibility_with_filters` +
//! `run_direct_test_suite`) directly against real `xcodebuild test` across four schemes:
//! 1. `PlanScheme`: `.xctestplan` with TWO test targets (`PlanDemoTests` XCTest using array
//!    `skippedTests` and `PlanSwiftDemoTests` Swift Testing using Xcode's `{"suites": [...]}`
//!    `skippedTests` form with prefix-sharing `login()`/`loginWithSSO()` and
//!    `ColorTests`/`BackgroundColorTests`), plus `environmentVariableEntries` (enabled, disabled,
//!    and `$(SOURCE_ROOT)/$(PROJECT_NAME)` expansion via `targetForVariableExpansion`) and
//!    `commandLineArgumentEntries` (enabled and disabled).
//! 2. `ConfigOverrideScheme`: `.xctestplan` where `configurations[0].options` REPLACES
//!    `defaultOptions` env/args (including empty quoted arg `-EmptyArg ""`).
//! 3. `InlineSelectScheme`: `.xcscheme` inline `<SelectedTests>` (`useTestSelectionWhitelist="YES"`)
//!    + `TestAction` (`shouldUseLaunchSchemeArgsEnv="NO"`) env/args + `<MacroExpansion>`.
//! 4. `InheritedEnvScheme`: `.xcscheme` inline `<SkippedTests>` + `TestAction`
//!    (`shouldUseLaunchSchemeArgsEnv="YES"`) inheriting `<LaunchAction>` env/args, plus
//!    verifying `--filter` / `-only-testing` targeting a skipped test executes 0 tests.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use xcloom_core::config::ApplePlatform;
use xcloom_core::process_guard::output_within;
use xcloom_direct::{
    preflight_direct_macos_test_eligibility_with_filters, run_direct_test_suite,
    DirectAutoPreflight, DirectTestRunOptions, LinuxProjectKind, MacosDirectTestBuildOptions,
};

const XCODEBUILD_TIMEOUT: Duration = Duration::from_secs(240);

fn utf8_tail(s: &str, max_chars: usize) -> &str {
    match s.char_indices().rev().nth(max_chars.saturating_sub(1)) {
        Some((idx, _)) => &s[idx..],
        None => s,
    }
}

fn norm_private_prefix(s: &str) -> String {
    s.strip_prefix("/private").unwrap_or(s).to_string()
}

#[derive(Debug, Default, PartialEq, Eq)]
struct MarkerObservation {
    env: BTreeMap<String, String>,
    args: Vec<String>,
}

fn parse_markers(output: &str) -> BTreeMap<String, MarkerObservation> {
    let mut out = BTreeMap::new();
    for line in output.lines() {
        let Some(pos) = line.find("PLAN_ORACLE_MARKER ") else {
            continue;
        };
        let rest = &line[pos + "PLAN_ORACLE_MARKER ".len()..];
        let Some(env_idx) = rest.find(" env=[") else {
            continue;
        };
        let label = rest[..env_idx]
            .trim()
            .strip_prefix("label=")
            .unwrap_or("")
            .trim();
        let after_env = &rest[env_idx + " env=[".len()..];
        let Some(args_idx) = after_env.find("] args=[") else {
            continue;
        };
        let env_str = &after_env[..args_idx];
        let after_args = &after_env[args_idx + "] args=[".len()..];
        let args_str = after_args.strip_suffix(']').unwrap_or(after_args);

        let mut env = BTreeMap::new();
        for pair in env_str.split(',').filter(|s| !s.is_empty()) {
            if let Some((k, v)) = pair.split_once('=') {
                env.insert(k.to_string(), v.to_string());
            }
        }
        // Preserve empty tokens encoded as `<EMPTY>` so empty quoted CLI args (`-EmptyArg ""`)
        // are asserted explicitly rather than dropped.
        let args = args_str
            .split('|')
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s == "<EMPTY>" {
                    String::new()
                } else {
                    s.to_string()
                }
            })
            .collect();
        out.insert(label.to_string(), MarkerObservation { env, args });
    }
    out
}

fn run_xcodebuild_macos_test(repo: &Path, dd: &Path, scheme: &str, extra_args: &[&str]) -> String {
    let mut cmd = Command::new("xcodebuild");
    cmd.args([
        "test",
        "-project",
        "PlanDemo.xcodeproj",
        "-scheme",
        scheme,
        "-configuration",
        "Debug",
        "-destination",
        "platform=macOS,arch=arm64",
        "-derivedDataPath",
    ])
    .arg(dd)
    .args(extra_args)
    .args([
        "CODE_SIGNING_ALLOWED=YES",
        "CODE_SIGN_IDENTITY=-",
        "ARCHS=arm64",
        "ONLY_ACTIVE_ARCH=YES",
    ])
    .current_dir(repo);
    let out = output_within(cmd, XCODEBUILD_TIMEOUT, true, "xcodebuild test")
        .unwrap_or_else(|e| panic!("xcodebuild test ({scheme}) failed/timed out: {e:#}"));
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "xcodebuild test ({scheme}) exited {:?}:\n{}",
        out.status.code(),
        utf8_tail(&combined, 4000)
    );
    combined
}

fn write_fixture_project(repo: &Path) {
    fs::create_dir_all(repo.join("Sources/PlanDemoLib")).unwrap();
    fs::create_dir_all(repo.join("Tests/PlanDemoTests")).unwrap();
    fs::create_dir_all(repo.join("Tests/PlanSwiftDemoTests")).unwrap();

    fs::write(
        repo.join("Sources/PlanDemoLib/PlanDemoLib.swift"),
        "public enum PlanDemoLib {\n    public static func tag() -> String { \"plan-demo\" }\n}\n",
    )
    .unwrap();

    fs::write(
        repo.join("Tests/PlanDemoTests/PlanDemoTests.swift"),
        r#"import Foundation
import PlanDemoLib
import XCTest

private func emitMarker(_ label: String) {
    let env = ProcessInfo.processInfo.environment
    let keys = [
        "PLAN_DEMO_ENV",
        "PLAN_DEMO_CFG_ENV",
        "PLAN_DEMO_EXPANDED_PATH",
        "PLAN_DEMO_DISABLED_ENV",
        "PLAN_DEMO_LAUNCH_ENV",
    ]
    let envPart = keys.map { "\($0)=\(env[$0] ?? "<UNSET>")" }.joined(separator: ",")
    let argsPart = CommandLine.arguments.dropFirst()
        .map { $0.isEmpty ? "<EMPTY>" : $0 }
        .joined(separator: "|")
    print("PLAN_ORACLE_MARKER label=\(label) env=[\(envPart)] args=[\(argsPart)]")
    fflush(stdout)
}

final class AlphaTests: XCTestCase {
    func testKept() {
        emitMarker("AlphaTests.testKept")
        XCTAssertEqual(PlanDemoLib.tag(), "plan-demo")
    }

    func testSkippedMethod() {
        emitMarker("AlphaTests.testSkippedMethod")
        XCTFail("AlphaTests.testSkippedMethod must be skipped by scheme/testplan")
    }

    func testEnvAndArgs() {
        emitMarker("AlphaTests.testEnvAndArgs")
        let env = ProcessInfo.processInfo.environment
        XCTAssertNil(env["PLAN_DEMO_DISABLED_ENV"], "disabled env entry must not be injected")
        XCTAssertFalse(
            CommandLine.arguments.contains("-DisabledFlag"),
            "disabled CLI argument entry must not be injected"
        )
    }
}

final class SkippedClassTests: XCTestCase {
    func testShouldNeverRun() {
        emitMarker("SkippedClassTests.testShouldNeverRun")
        XCTFail("SkippedClassTests must be skipped by scheme/testplan")
    }
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("Tests/PlanSwiftDemoTests/PlanSwiftDemoTests.swift"),
        r#"import Foundation
import PlanDemoLib
import Testing

private func emitSwiftMarker(_ label: String) {
    let env = ProcessInfo.processInfo.environment
    let keys = [
        "PLAN_DEMO_ENV",
        "PLAN_DEMO_CFG_ENV",
        "PLAN_DEMO_EXPANDED_PATH",
        "PLAN_DEMO_DISABLED_ENV",
        "PLAN_DEMO_LAUNCH_ENV",
    ]
    let envPart = keys.map { "\($0)=\(env[$0] ?? "<UNSET>")" }.joined(separator: ",")
    let argsPart = CommandLine.arguments.dropFirst()
        .map { $0.isEmpty ? "<EMPTY>" : $0 }
        .joined(separator: "|")
    print("PLAN_ORACLE_MARKER label=\(label) env=[\(envPart)] args=[\(argsPart)]")
    fflush(stdout)
}

@Suite struct PlanSwiftTests {
    @Test func keptSwift() {
        emitSwiftMarker("PlanSwiftTests.keptSwift")
        let env = ProcessInfo.processInfo.environment
        #expect(PlanDemoLib.tag() == "plan-demo")
        #expect(env["PLAN_DEMO_DISABLED_ENV"] == nil)
        #expect(!CommandLine.arguments.contains("-DisabledFlag"))
    }

    @Test func login() {
        emitSwiftMarker("PlanSwiftTests.login")
        #expect(Bool(false), "PlanSwiftTests.login must be skipped by testplan")
    }

    @Test func loginWithSSO() {
        emitSwiftMarker("PlanSwiftTests.loginWithSSO")
        #expect(PlanDemoLib.tag() == "plan-demo")
    }

    @Test func skippedSwift() {
        emitSwiftMarker("PlanSwiftTests.skippedSwift")
        #expect(Bool(false), "PlanSwiftTests.skippedSwift must be skipped by testplan")
    }
}

@Suite struct ColorTests {
    @Test func red() {
        emitSwiftMarker("ColorTests.red")
        #expect(Bool(false), "ColorTests suite must be skipped by testplan")
    }
}

@Suite struct BackgroundColorTests {
    @Test func bgRed() {
        emitSwiftMarker("BackgroundColorTests.bgRed")
        #expect(PlanDemoLib.tag() == "plan-demo")
    }
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("project.yml"),
        r#"name: PlanDemo
options:
  bundleIdPrefix: dev.xcloom.fixture
  deploymentTarget:
    macOS: "14.0"
settings:
  base:
    SWIFT_VERSION: "6.0"
    CODE_SIGNING_ALLOWED: "YES"
    CODE_SIGNING_REQUIRED: "NO"
    CODE_SIGN_IDENTITY: "-"
    CODE_SIGN_STYLE: Manual
    ARCHS: arm64
    ONLY_ACTIVE_ARCH: "YES"
targets:
  PlanDemoLib:
    type: library.static
    platform: macOS
    sources:
      - path: Sources/PlanDemoLib
    settings:
      base:
        PRODUCT_NAME: PlanDemoLib
        SWIFT_INSTALL_OBJC_HEADER: "NO"
  PlanDemoTests:
    type: bundle.unit-test
    platform: macOS
    sources:
      - path: Tests/PlanDemoTests
    dependencies:
      - target: PlanDemoLib
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: dev.xcloom.fixture.PlanDemoTests
        GENERATE_INFOPLIST_FILE: "YES"
  PlanSwiftDemoTests:
    type: bundle.unit-test
    platform: macOS
    sources:
      - path: Tests/PlanSwiftDemoTests
    dependencies:
      - target: PlanDemoLib
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: dev.xcloom.fixture.PlanSwiftDemoTests
        GENERATE_INFOPLIST_FILE: "YES"
"#,
    )
    .unwrap();

    let generated = Command::new("xcodegen")
        .args(["generate", "--quiet"])
        .current_dir(repo)
        .output()
        .expect("xcodegen must be installed");
    assert!(
        generated.status.success(),
        "xcodegen generate failed:\n{}",
        String::from_utf8_lossy(&generated.stderr)
    );

    let pbx_text = fs::read_to_string(repo.join("PlanDemo.xcodeproj/project.pbxproj")).unwrap();
    let find_target_id = |name: &str| -> String {
        let marker = format!("/* {name} */ = {{");
        let lines: Vec<&str> = pbx_text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if line.contains(&marker)
                && (line.contains("PBXNativeTarget")
                    || lines
                        .get(i + 1)
                        .is_some_and(|next| next.contains("PBXNativeTarget")))
            {
                return line.split_whitespace().next().unwrap().to_string();
            }
        }
        panic!("could not find PBXNativeTarget UUID for {name}");
    };
    let lib_id = find_target_id("PlanDemoLib");
    let tests_id = find_target_id("PlanDemoTests");
    let swift_tests_id = find_target_id("PlanSwiftDemoTests");

    // 1. Native `.xctestplan` file referenced by `PlanScheme.xcscheme`.
    fs::write(
        repo.join("Demo.xctestplan"),
        format!(
            r#"{{
  "configurations" : [
    {{
      "id" : "11111111-2222-3333-4444-555555555555",
      "name" : "Default",
      "options" : {{}}
    }}
  ],
  "defaultOptions" : {{
    "codeCoverage" : false,
    "commandLineArgumentEntries" : [
      {{
        "argument" : "-PlanFlag plan-arg-ok"
      }},
      {{
        "argument" : "-DisabledFlag disabled-val",
        "enabled" : false
      }}
    ],
    "environmentVariableEntries" : [
      {{
        "key" : "PLAN_DEMO_ENV",
        "value" : "plan-ok"
      }},
      {{
        "key" : "PLAN_DEMO_EXPANDED_PATH",
        "value" : "$(SOURCE_ROOT)/$(PROJECT_NAME)_marker"
      }},
      {{
        "enabled" : false,
        "key" : "PLAN_DEMO_DISABLED_ENV",
        "value" : "should-never-appear"
      }}
    ],
    "targetForVariableExpansion" : {{
      "containerPath" : "container:PlanDemo.xcodeproj",
      "identifier" : "{lib_id}",
      "name" : "PlanDemoLib"
    }}
  }},
  "testTargets" : [
    {{
      "parallelizable" : false,
      "skippedTests" : [
        "SkippedClassTests",
        "AlphaTests/testSkippedMethod()"
      ],
      "target" : {{
        "containerPath" : "container:PlanDemo.xcodeproj",
        "identifier" : "{tests_id}",
        "name" : "PlanDemoTests"
      }}
    }},
    {{
      "parallelizable" : false,
      "skippedTests" : {{
        "suites" : [
          {{
            "name" : "PlanSwiftTests",
            "testFunctions" : [
              "login()",
              "skippedSwift()"
            ]
          }},
          {{
            "name" : "ColorTests"
          }}
        ]
      }},
      "target" : {{
        "containerPath" : "container:PlanDemo.xcodeproj",
        "identifier" : "{swift_tests_id}",
        "name" : "PlanSwiftDemoTests"
      }}
    }}
  ],
  "version" : 1
}}
"#
        ),
    )
    .unwrap();

    // 2. `.xctestplan` exercising configuration-level REPLACE semantics + empty quoted arg.
    fs::write(
        repo.join("ConfigOverride.xctestplan"),
        format!(
            r#"{{
  "configurations" : [
    {{
      "id" : "22222222-3333-4444-5555-666666666666",
      "name" : "Override",
      "options" : {{
        "commandLineArgumentEntries" : [
          {{
            "argument" : "-CfgFlag \"\""
          }}
        ],
        "environmentVariableEntries" : [
          {{
            "key" : "PLAN_DEMO_CFG_ENV",
            "value" : "cfg-only"
          }}
        ]
      }}
    }}
  ],
  "defaultOptions" : {{
    "codeCoverage" : false,
    "commandLineArgumentEntries" : [
      {{
        "argument" : "-DefaultOnlyFlag should-be-replaced"
      }}
    ],
    "environmentVariableEntries" : [
      {{
        "key" : "PLAN_DEMO_ENV",
        "value" : "default-should-be-replaced"
      }}
    ],
    "targetForVariableExpansion" : {{
      "containerPath" : "container:PlanDemo.xcodeproj",
      "identifier" : "{lib_id}",
      "name" : "PlanDemoLib"
    }}
  }},
  "testTargets" : [
    {{
      "skippedTests" : [
        "SkippedClassTests",
        "AlphaTests/testSkippedMethod()"
      ],
      "target" : {{
        "containerPath" : "container:PlanDemo.xcodeproj",
        "identifier" : "{tests_id}",
        "name" : "PlanDemoTests"
      }}
    }}
  ],
  "version" : 1
}}
"#
        ),
    )
    .unwrap();

    let sdir = repo.join("PlanDemo.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();

    let build_action = format!(
        r#"   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{lib_id}" BuildableName = "libPlanDemoLib.a" BlueprintName = "PlanDemoLib" ReferencedContainer = "container:PlanDemo.xcodeproj"/>
         </BuildActionEntry>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "NO" buildForProfiling = "NO" buildForArchiving = "NO" buildForAnalyzing = "NO">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{tests_id}" BuildableName = "PlanDemoTests.xctest" BlueprintName = "PlanDemoTests" ReferencedContainer = "container:PlanDemo.xcodeproj"/>
         </BuildActionEntry>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "NO" buildForProfiling = "NO" buildForArchiving = "NO" buildForAnalyzing = "NO">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{swift_tests_id}" BuildableName = "PlanSwiftDemoTests.xctest" BlueprintName = "PlanSwiftDemoTests" ReferencedContainer = "container:PlanDemo.xcodeproj"/>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>"#
    );

    // Scheme 1: `.xctestplan`
    fs::write(
        sdir.join("PlanScheme.xcscheme"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "2720" version = "1.7">
{build_action}
   <TestAction buildConfiguration = "Debug" shouldUseLaunchSchemeArgsEnv = "YES">
      <TestPlans>
         <TestPlanReference reference = "container:Demo.xctestplan" default = "YES"/>
      </TestPlans>
   </TestAction>
   <LaunchAction buildConfiguration = "Debug"/>
</Scheme>
"#
        ),
    )
    .unwrap();

    // Scheme 2: `.xctestplan` configuration-level REPLACE override
    fs::write(
        sdir.join("ConfigOverrideScheme.xcscheme"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "2720" version = "1.7">
{build_action}
   <TestAction buildConfiguration = "Debug" shouldUseLaunchSchemeArgsEnv = "YES">
      <TestPlans>
         <TestPlanReference reference = "container:ConfigOverride.xctestplan" default = "YES"/>
      </TestPlans>
   </TestAction>
   <LaunchAction buildConfiguration = "Debug"/>
</Scheme>
"#
        ),
    )
    .unwrap();

    // Scheme 3: Inline `<SelectedTests>` (`useTestSelectionWhitelist="YES"`) + TestAction own env/args
    fs::write(
        sdir.join("InlineSelectScheme.xcscheme"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "2720" version = "1.7">
{build_action}
   <TestAction buildConfiguration = "Debug" shouldUseLaunchSchemeArgsEnv = "NO">
      <MacroExpansion>
         <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{lib_id}" BuildableName = "libPlanDemoLib.a" BlueprintName = "PlanDemoLib" ReferencedContainer = "container:PlanDemo.xcodeproj"/>
      </MacroExpansion>
      <CommandLineArguments>
         <CommandLineArgument argument = "-InlineFlag inline-arg-ok" isEnabled = "YES"/>
         <CommandLineArgument argument = "-DisabledFlag nope" isEnabled = "NO"/>
      </CommandLineArguments>
      <EnvironmentVariables>
         <EnvironmentVariable key = "PLAN_DEMO_ENV" value = "inline-ok" isEnabled = "YES"/>
         <EnvironmentVariable key = "PLAN_DEMO_EXPANDED_PATH" value = "$(SOURCE_ROOT)/$(PROJECT_NAME)_inline" isEnabled = "YES"/>
         <EnvironmentVariable key = "PLAN_DEMO_DISABLED_ENV" value = "disabled" isEnabled = "NO"/>
      </EnvironmentVariables>
      <Testables>
         <TestableReference skipped = "NO" useTestSelectionWhitelist = "YES">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{tests_id}" BuildableName = "PlanDemoTests.xctest" BlueprintName = "PlanDemoTests" ReferencedContainer = "container:PlanDemo.xcodeproj"/>
            <SelectedTests>
               <Test Identifier = "AlphaTests/testKept"/>
               <Test Identifier = "AlphaTests/testEnvAndArgs"/>
            </SelectedTests>
         </TestableReference>
      </Testables>
   </TestAction>
   <LaunchAction buildConfiguration = "Debug"/>
</Scheme>
"#
        ),
    )
    .unwrap();

    // Scheme 4: Inline `<SkippedTests>` + `shouldUseLaunchSchemeArgsEnv="YES"` inheriting `<LaunchAction>`
    fs::write(
        sdir.join("InheritedEnvScheme.xcscheme"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "2720" version = "1.7">
{build_action}
   <TestAction buildConfiguration = "Debug" shouldUseLaunchSchemeArgsEnv = "YES">
      <Testables>
         <TestableReference skipped = "NO">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{tests_id}" BuildableName = "PlanDemoTests.xctest" BlueprintName = "PlanDemoTests" ReferencedContainer = "container:PlanDemo.xcodeproj"/>
            <SkippedTests>
               <Test Identifier = "SkippedClassTests"/>
               <Test Identifier = "AlphaTests/testSkippedMethod()"/>
            </SkippedTests>
         </TestableReference>
      </Testables>
   </TestAction>
   <LaunchAction buildConfiguration = "Debug">
      <MacroExpansion>
         <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{lib_id}" BuildableName = "libPlanDemoLib.a" BlueprintName = "PlanDemoLib" ReferencedContainer = "container:PlanDemo.xcodeproj"/>
      </MacroExpansion>
      <CommandLineArguments>
         <CommandLineArgument argument = "-LaunchFlag launch-arg-ok" isEnabled = "YES"/>
      </CommandLineArguments>
      <EnvironmentVariables>
         <EnvironmentVariable key = "PLAN_DEMO_LAUNCH_ENV" value = "inherited-ok" isEnabled = "YES"/>
         <EnvironmentVariable key = "PLAN_DEMO_EXPANDED_PATH" value = "$(SOURCE_ROOT)/$(PROJECT_NAME)_launch" isEnabled = "YES"/>
      </EnvironmentVariables>
   </LaunchAction>
</Scheme>
"#
        ),
    )
    .unwrap();
}

#[test]
fn direct_xctestplan_skipped_selected_and_test_action_env_args_match_xcodebuild_oracle() {
    let td = tempfile::tempdir().expect("tempdir");
    let repo = td.path().join("PlanDemo");
    write_fixture_project(&repo);

    let direct_work = td.path().join("direct-work");
    let direct_cache = td.path().join("direct-cache");

    // 1. `.xctestplan` scheme (`PlanScheme`) with prefix-sharing Swift Testing cases.
    assert_eq!(
        preflight_direct_macos_test_eligibility_with_filters(
            &repo,
            None,
            "PlanScheme",
            ApplePlatform::MacOs,
            &[],
            true,
            None,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "PlanScheme (.xctestplan) must be Eligible in Direct preflight"
    );

    let mut plan_opts = MacosDirectTestBuildOptions::new(&repo, &direct_work, &direct_cache);
    plan_opts.project_kind = LinuxProjectKind::XcodeProj;
    plan_opts.platform = ApplePlatform::MacOs;
    plan_opts.scheme_or_target = Some("PlanScheme".to_string());
    plan_opts.allow_run_scripts = true;

    let direct_plan = run_direct_test_suite(&plan_opts, &DirectTestRunOptions::default())
        .expect("Direct PlanScheme must execute");
    assert!(
        direct_plan.ok && direct_plan.failed == 0 && direct_plan.passed == 5,
        "Direct PlanScheme failed (passed={}, failed={}):\n{}",
        direct_plan.passed,
        direct_plan.failed,
        direct_plan.output
    );
    let xb_plan_out =
        run_xcodebuild_macos_test(&repo, &td.path().join("xb-plan"), "PlanScheme", &[]);

    let direct_plan_m = parse_markers(&direct_plan.output);
    let xb_plan_m = parse_markers(&xb_plan_out);
    let expected_plan_keys: Vec<&str> = vec![
        "AlphaTests.testEnvAndArgs",
        "AlphaTests.testKept",
        "BackgroundColorTests.bgRed",
        "PlanSwiftTests.keptSwift",
        "PlanSwiftTests.loginWithSSO",
    ];
    assert_eq!(
        direct_plan_m.keys().map(String::as_str).collect::<Vec<_>>(),
        expected_plan_keys,
        "Direct PlanScheme executed set mismatch (exact Swift Testing anchoring):\n{}",
        direct_plan.output
    );
    assert_eq!(
        xb_plan_m.keys().map(String::as_str).collect::<Vec<_>>(),
        expected_plan_keys,
        "xcodebuild PlanScheme executed set mismatch:\n{}",
        utf8_tail(&xb_plan_out, 4000)
    );
    for key in ["AlphaTests.testEnvAndArgs", "PlanSwiftTests.keptSwift"] {
        let d_obs = &direct_plan_m[key];
        let x_obs = &xb_plan_m[key];
        assert_eq!(
            d_obs.env.get("PLAN_DEMO_ENV").map(String::as_str),
            Some("plan-ok")
        );
        assert_eq!(
            d_obs.env.get("PLAN_DEMO_ENV"),
            x_obs.env.get("PLAN_DEMO_ENV")
        );
        assert_eq!(
            d_obs.env.get("PLAN_DEMO_DISABLED_ENV").map(String::as_str),
            Some("<UNSET>")
        );
        let d_expanded = d_obs
            .env
            .get("PLAN_DEMO_EXPANDED_PATH")
            .expect("Direct PlanScheme PLAN_DEMO_EXPANDED_PATH missing");
        assert!(
            !d_expanded.contains("<UNSET>") && !d_expanded.is_empty(),
            "Direct PlanScheme ({key}) PLAN_DEMO_EXPANDED_PATH must be expanded, got {d_expanded:?}"
        );
        assert_eq!(
            Some(norm_private_prefix(d_expanded)),
            x_obs
                .env
                .get("PLAN_DEMO_EXPANDED_PATH")
                .map(|p| norm_private_prefix(p)),
            "Direct PlanScheme ({key}) macro expansion must match xcodebuild: direct={d_obs:?} xb={x_obs:?}"
        );
        assert!(
            d_obs
                .args
                .windows(2)
                .any(|w| w == ["-PlanFlag", "plan-arg-ok"]),
            "Direct PlanScheme ({key}) missing -PlanFlag plan-arg-ok in {:?}",
            d_obs.args
        );
        assert!(
            x_obs
                .args
                .windows(2)
                .any(|w| w == ["-PlanFlag", "plan-arg-ok"]),
            "xcodebuild PlanScheme ({key}) missing -PlanFlag plan-arg-ok in {:?}",
            x_obs.args
        );
    }

    // 2. Configuration-level REPLACE semantics (`ConfigOverrideScheme`) including `-CfgFlag ""`.
    let mut cfg_opts = MacosDirectTestBuildOptions::new(&repo, &direct_work, &direct_cache);
    cfg_opts.project_kind = LinuxProjectKind::XcodeProj;
    cfg_opts.platform = ApplePlatform::MacOs;
    cfg_opts.scheme_or_target = Some("ConfigOverrideScheme".to_string());
    cfg_opts.allow_run_scripts = true;

    let direct_cfg = run_direct_test_suite(&cfg_opts, &DirectTestRunOptions::default())
        .expect("Direct ConfigOverrideScheme must execute");
    assert!(
        direct_cfg.ok && direct_cfg.failed == 0 && direct_cfg.passed == 2,
        "Direct ConfigOverrideScheme failed:\n{}",
        direct_cfg.output
    );
    let xb_cfg_out = run_xcodebuild_macos_test(
        &repo,
        &td.path().join("xb-cfg"),
        "ConfigOverrideScheme",
        &[],
    );
    let d_cfg_obs = &parse_markers(&direct_cfg.output)["AlphaTests.testEnvAndArgs"];
    let x_cfg_obs = &parse_markers(&xb_cfg_out)["AlphaTests.testEnvAndArgs"];
    assert_eq!(
        d_cfg_obs.env.get("PLAN_DEMO_ENV").map(String::as_str),
        Some("<UNSET>"),
        "configuration options must REPLACE defaultOptions env: {d_cfg_obs:?}"
    );
    assert_eq!(
        d_cfg_obs.env.get("PLAN_DEMO_ENV"),
        x_cfg_obs.env.get("PLAN_DEMO_ENV")
    );
    assert_eq!(
        d_cfg_obs.env.get("PLAN_DEMO_CFG_ENV").map(String::as_str),
        Some("cfg-only")
    );
    assert_eq!(
        d_cfg_obs.env.get("PLAN_DEMO_CFG_ENV"),
        x_cfg_obs.env.get("PLAN_DEMO_CFG_ENV")
    );
    assert!(
        !d_cfg_obs.args.iter().any(|a| a == "-DefaultOnlyFlag"),
        "configuration options must REPLACE defaultOptions args: {:?}",
        d_cfg_obs.args
    );
    assert!(
        d_cfg_obs.args.windows(2).any(|w| w == ["-CfgFlag", ""]),
        "Direct ConfigOverrideScheme must preserve empty quoted arg `-CfgFlag \"\"`: {:?}",
        d_cfg_obs.args
    );
    assert!(
        x_cfg_obs.args.windows(2).any(|w| w == ["-CfgFlag", ""]),
        "xcodebuild ConfigOverrideScheme expected `-CfgFlag \"\"`: {:?}",
        x_cfg_obs.args
    );

    // 3. Inline `<SelectedTests useTestSelectionWhitelist="YES">` + TestAction own env/args
    assert_eq!(
        preflight_direct_macos_test_eligibility_with_filters(
            &repo,
            None,
            "InlineSelectScheme",
            ApplePlatform::MacOs,
            &[],
            true,
            None,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "InlineSelectScheme must be Eligible in Direct preflight"
    );

    let mut sel_opts = MacosDirectTestBuildOptions::new(&repo, &direct_work, &direct_cache);
    sel_opts.project_kind = LinuxProjectKind::XcodeProj;
    sel_opts.platform = ApplePlatform::MacOs;
    sel_opts.scheme_or_target = Some("InlineSelectScheme".to_string());
    sel_opts.allow_run_scripts = true;

    let direct_sel = run_direct_test_suite(&sel_opts, &DirectTestRunOptions::default())
        .expect("Direct InlineSelectScheme must execute");
    assert!(
        direct_sel.ok && direct_sel.failed == 0 && direct_sel.passed == 2,
        "Direct InlineSelectScheme failed:\n{}",
        direct_sel.output
    );
    let xb_sel_out =
        run_xcodebuild_macos_test(&repo, &td.path().join("xb-sel"), "InlineSelectScheme", &[]);

    let direct_sel_m = parse_markers(&direct_sel.output);
    let xb_sel_m = parse_markers(&xb_sel_out);
    let expected_sel_keys = vec!["AlphaTests.testEnvAndArgs", "AlphaTests.testKept"];
    assert_eq!(
        direct_sel_m.keys().map(String::as_str).collect::<Vec<_>>(),
        expected_sel_keys,
        "Direct InlineSelectScheme executed set mismatch:\n{}",
        direct_sel.output
    );
    assert_eq!(
        xb_sel_m.keys().map(String::as_str).collect::<Vec<_>>(),
        expected_sel_keys,
        "xcodebuild InlineSelectScheme executed set mismatch:\n{}",
        utf8_tail(&xb_sel_out, 4000)
    );
    let direct_sel_obs = &direct_sel_m["AlphaTests.testEnvAndArgs"];
    let xb_sel_obs = &xb_sel_m["AlphaTests.testEnvAndArgs"];
    assert_eq!(
        direct_sel_obs.env.get("PLAN_DEMO_ENV").map(String::as_str),
        Some("inline-ok")
    );
    assert_eq!(
        direct_sel_obs.env.get("PLAN_DEMO_ENV"),
        xb_sel_obs.env.get("PLAN_DEMO_ENV")
    );
    let d_sel_expanded = direct_sel_obs
        .env
        .get("PLAN_DEMO_EXPANDED_PATH")
        .expect("Direct InlineSelectScheme PLAN_DEMO_EXPANDED_PATH missing");
    assert!(
        !d_sel_expanded.contains("<UNSET>") && !d_sel_expanded.is_empty(),
        "Direct InlineSelectScheme PLAN_DEMO_EXPANDED_PATH must be expanded, got {d_sel_expanded:?}"
    );
    assert_eq!(
        Some(norm_private_prefix(d_sel_expanded)),
        xb_sel_obs
            .env
            .get("PLAN_DEMO_EXPANDED_PATH")
            .map(|p| norm_private_prefix(p)),
        "Direct InlineSelectScheme macro expansion must match xcodebuild: direct={direct_sel_obs:?} xb={xb_sel_obs:?}"
    );
    assert!(
        direct_sel_obs
            .args
            .windows(2)
            .any(|w| w == ["-InlineFlag", "inline-arg-ok"]),
        "Direct InlineSelectScheme missing -InlineFlag inline-arg-ok in {:?}",
        direct_sel_obs.args
    );
    assert!(
        xb_sel_obs
            .args
            .windows(2)
            .any(|w| w == ["-InlineFlag", "inline-arg-ok"]),
        "xcodebuild InlineSelectScheme missing -InlineFlag inline-arg-ok in {:?}",
        xb_sel_obs.args
    );

    // 4. Inline `<SkippedTests>` + `shouldUseLaunchSchemeArgsEnv="YES"` LaunchAction inheritance
    assert_eq!(
        preflight_direct_macos_test_eligibility_with_filters(
            &repo,
            None,
            "InheritedEnvScheme",
            ApplePlatform::MacOs,
            &[],
            true,
            None,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "InheritedEnvScheme must be Eligible in Direct preflight"
    );

    let mut inh_opts = MacosDirectTestBuildOptions::new(&repo, &direct_work, &direct_cache);
    inh_opts.project_kind = LinuxProjectKind::XcodeProj;
    inh_opts.platform = ApplePlatform::MacOs;
    inh_opts.scheme_or_target = Some("InheritedEnvScheme".to_string());
    inh_opts.allow_run_scripts = true;

    let direct_inh = run_direct_test_suite(&inh_opts, &DirectTestRunOptions::default())
        .expect("Direct InheritedEnvScheme must execute");
    assert!(
        direct_inh.ok && direct_inh.failed == 0 && direct_inh.passed == 2,
        "Direct InheritedEnvScheme failed:\n{}",
        direct_inh.output
    );
    let xb_inh_out =
        run_xcodebuild_macos_test(&repo, &td.path().join("xb-inh"), "InheritedEnvScheme", &[]);

    let direct_inh_m = parse_markers(&direct_inh.output);
    let xb_inh_m = parse_markers(&xb_inh_out);
    assert_eq!(
        direct_inh_m.keys().map(String::as_str).collect::<Vec<_>>(),
        expected_sel_keys,
        "Direct InheritedEnvScheme executed set mismatch:\n{}",
        direct_inh.output
    );
    assert_eq!(
        xb_inh_m.keys().map(String::as_str).collect::<Vec<_>>(),
        expected_sel_keys,
        "xcodebuild InheritedEnvScheme executed set mismatch:\n{}",
        utf8_tail(&xb_inh_out, 4000)
    );
    let direct_inh_obs = &direct_inh_m["AlphaTests.testEnvAndArgs"];
    let xb_inh_obs = &xb_inh_m["AlphaTests.testEnvAndArgs"];
    assert_eq!(
        direct_inh_obs
            .env
            .get("PLAN_DEMO_LAUNCH_ENV")
            .map(String::as_str),
        Some("inherited-ok")
    );
    assert_eq!(
        direct_inh_obs.env.get("PLAN_DEMO_LAUNCH_ENV"),
        xb_inh_obs.env.get("PLAN_DEMO_LAUNCH_ENV")
    );
    let d_inh_expanded = direct_inh_obs
        .env
        .get("PLAN_DEMO_EXPANDED_PATH")
        .expect("Direct InheritedEnvScheme PLAN_DEMO_EXPANDED_PATH missing");
    assert!(
        !d_inh_expanded.contains("<UNSET>") && !d_inh_expanded.is_empty(),
        "Direct InheritedEnvScheme PLAN_DEMO_EXPANDED_PATH must be expanded, got {d_inh_expanded:?}"
    );
    assert_eq!(
        Some(norm_private_prefix(d_inh_expanded)),
        xb_inh_obs
            .env
            .get("PLAN_DEMO_EXPANDED_PATH")
            .map(|p| norm_private_prefix(p)),
        "Direct InheritedEnvScheme macro expansion must match xcodebuild: direct={direct_inh_obs:?} xb={xb_inh_obs:?}"
    );
    assert!(
        direct_inh_obs
            .args
            .windows(2)
            .any(|w| w == ["-LaunchFlag", "launch-arg-ok"]),
        "Direct InheritedEnvScheme missing -LaunchFlag launch-arg-ok in {:?}",
        direct_inh_obs.args
    );
    assert!(
        xb_inh_obs
            .args
            .windows(2)
            .any(|w| w == ["-LaunchFlag", "launch-arg-ok"]),
        "xcodebuild InheritedEnvScheme missing -LaunchFlag launch-arg-ok in {:?}",
        xb_inh_obs.args
    );

    // 5. Filtering to a skipped test (`--filter` / `-only-testing`) must execute 0 tests,
    //    matching real Xcode 27.2 (`<SkippedTests>` is NOT subtracted by CLI filters).
    let direct_skip_filter = run_direct_test_suite(
        &inh_opts,
        &DirectTestRunOptions::default()
            .with_filter_csv("PlanDemoTests/AlphaTests/testSkippedMethod"),
    )
    .expect("Direct skipped-test filter run must execute");
    assert!(
        !direct_skip_filter.ok
            && direct_skip_filter.passed == 0
            && direct_skip_filter.failed == 0
            && parse_markers(&direct_skip_filter.output).is_empty(),
        "Direct filter targeting a skipped test must execute 0 tests and fail zero-match:\n{}",
        direct_skip_filter.output
    );
    let xb_skip_filter_out = run_xcodebuild_macos_test(
        &repo,
        &td.path().join("xb-skip-filter"),
        "InheritedEnvScheme",
        &["-only-testing:PlanDemoTests/AlphaTests/testSkippedMethod"],
    );
    assert!(
        parse_markers(&xb_skip_filter_out).is_empty()
            && xb_skip_filter_out.contains("Executed 0 tests"),
        "xcodebuild -only-testing on a skipped test must execute 0 tests:\n{}",
        utf8_tail(&xb_skip_filter_out, 4000)
    );

    // 6. Filtering to a skipped Swift Testing case (`--filter` / `-only-testing`) in `.xctestplan`
    //    must likewise execute 0 tests, matching real Xcode 27.2.
    let direct_st_skip_filter = run_direct_test_suite(
        &plan_opts,
        &DirectTestRunOptions::default()
            .with_filter_csv("PlanSwiftDemoTests/PlanSwiftTests/skippedSwift"),
    )
    .expect("Direct skipped Swift Testing filter run must execute");
    assert!(
        !direct_st_skip_filter.ok
            && direct_st_skip_filter.passed == 0
            && direct_st_skip_filter.failed == 0
            && parse_markers(&direct_st_skip_filter.output).is_empty(),
        "Direct filter targeting a skipped Swift Testing case must execute 0 tests and fail zero-match:\n{}",
        direct_st_skip_filter.output
    );
    let xb_st_skip_filter_out = run_xcodebuild_macos_test(
        &repo,
        &td.path().join("xb-st-skip-filter"),
        "PlanScheme",
        &["-only-testing:PlanSwiftDemoTests/PlanSwiftTests/skippedSwift()"],
    );
    assert!(
        parse_markers(&xb_st_skip_filter_out).is_empty()
            && (xb_st_skip_filter_out.contains("Test run with 0 tests")
                || xb_st_skip_filter_out.contains("Executed 0 tests")),
        "xcodebuild -only-testing on a skipped Swift Testing case must execute 0 tests:\n{}",
        utf8_tail(&xb_st_skip_filter_out, 4000)
    );
}
