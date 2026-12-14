//! T1 end-to-end CLI oracle running the real `xcloom test --engine direct --json` binary on macOS
//! against real `xcodebuild test` for a scheme backed by `.xctestplan` (with `skippedTests`,
//! `environmentVariableEntries` + safe macro expansion, and `commandLineArgumentEntries`), plus
//! verifying `--only-testing` on a skipped test matches Xcode 27.2's 0-test execution semantics.
//! Also exercise target selection when XcodeGen moves a source between test bundles.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use xcloom_core::process_guard::output_within;

const CMD_TIMEOUT: Duration = Duration::from_secs(240);

fn xcloom_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xcloom")
}

fn write_cli_plan_fixture(repo: &Path) {
    fs::create_dir_all(repo.join("Tests/CliPlanTests")).unwrap();
    fs::write(
        repo.join("Tests/CliPlanTests/CliPlanTests.swift"),
        r#"import Foundation
import Testing
import XCTest

final class CliAlphaTests: XCTestCase {
    func testPassesWithEnvAndArgs() {
        let env = ProcessInfo.processInfo.environment
        XCTAssertEqual(env["CLI_PLAN_ENV"], "cli-plan-ok")
        XCTAssertTrue(
            (env["CLI_PLAN_SRC"] ?? "").hasSuffix("/CliPlanDemo_marker"),
            "unexpected CLI_PLAN_SRC: \(env["CLI_PLAN_SRC"] ?? "<nil>")"
        )
        XCTAssertTrue(CommandLine.arguments.contains("-CliPlanFlag"))
        XCTAssertTrue(CommandLine.arguments.contains("cli-arg-val"))
    }

    func testSkippedByPlan() {
        XCTFail("testSkippedByPlan must be skipped by CliDemo.xctestplan")
    }
}

@Suite struct CliSwiftSuite {
    @Test func keptCase() {
        #expect(ProcessInfo.processInfo.environment["CLI_PLAN_ENV"] == "cli-plan-ok")
    }
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("project.yml"),
        r#"name: CliPlanDemo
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
  CliPlanTests:
    type: bundle.unit-test
    platform: macOS
    sources:
      - path: Tests/CliPlanTests
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: dev.xcloom.fixture.CliPlanTests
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

    let pbx_text = fs::read_to_string(repo.join("CliPlanDemo.xcodeproj/project.pbxproj")).unwrap();
    let lines: Vec<&str> = pbx_text.lines().collect();
    let tid = lines
        .iter()
        .enumerate()
        .find_map(|(i, line)| {
            if line.contains("/* CliPlanTests */ = {")
                && (line.contains("PBXNativeTarget")
                    || lines
                        .get(i + 1)
                        .is_some_and(|next| next.contains("PBXNativeTarget")))
            {
                Some(line.split_whitespace().next().unwrap().to_string())
            } else {
                None
            }
        })
        .expect("CliPlanTests PBXNativeTarget UUID");

    fs::write(
        repo.join("CliDemo.xctestplan"),
        format!(
            r#"{{
  "configurations" : [
    {{
      "id" : "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "name" : "Default",
      "options" : {{}}
    }}
  ],
  "defaultOptions" : {{
    "codeCoverage" : false,
    "commandLineArgumentEntries" : [
      {{
        "argument" : "-CliPlanFlag cli-arg-val"
      }}
    ],
    "environmentVariableEntries" : [
      {{
        "key" : "CLI_PLAN_ENV",
        "value" : "cli-plan-ok"
      }},
      {{
        "key" : "CLI_PLAN_SRC",
        "value" : "$(SOURCE_ROOT)/$(PROJECT_NAME)_marker"
      }}
    ],
    "targetForVariableExpansion" : {{
      "containerPath" : "container:CliPlanDemo.xcodeproj",
      "identifier" : "{tid}",
      "name" : "CliPlanTests"
    }}
  }},
  "testTargets" : [
    {{
      "skippedTests" : [
        "CliAlphaTests/testSkippedByPlan()"
      ],
      "target" : {{
        "containerPath" : "container:CliPlanDemo.xcodeproj",
        "identifier" : "{tid}",
        "name" : "CliPlanTests"
      }}
    }}
  ],
  "version" : 1
}}
"#
        ),
    )
    .unwrap();

    let sdir = repo.join("CliPlanDemo.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    fs::write(
        sdir.join("CliPlanDemo.xcscheme"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "2720" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "NO" buildForProfiling = "NO" buildForArchiving = "NO" buildForAnalyzing = "NO">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{tid}" BuildableName = "CliPlanTests.xctest" BlueprintName = "CliPlanTests" ReferencedContainer = "container:CliPlanDemo.xcodeproj"/>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <TestAction buildConfiguration = "Debug" shouldUseLaunchSchemeArgsEnv = "YES">
      <TestPlans>
         <TestPlanReference reference = "container:CliDemo.xctestplan" default = "YES"/>
      </TestPlans>
   </TestAction>
   <LaunchAction buildConfiguration = "Debug"/>
</Scheme>
"#
        ),
    )
    .unwrap();
}

#[test]
fn cli_direct_xctestplan_test_json_matches_xcodebuild_oracle() {
    let td = tempfile::tempdir().expect("tempdir");
    let repo = td.path().join("CliPlanDemo");
    write_cli_plan_fixture(&repo);

    let cache_dir = td.path().join("xcloom-cache");
    let work_dir = td.path().join("xcloom-work");

    // 1. Real `xcloom test --engine direct --json` through `direct_run.rs`.
    let mut cli_cmd = Command::new(xcloom_bin());
    cli_cmd
        .args(["test", "--repo"])
        .arg(&repo)
        .args([
            "--scheme",
            "CliPlanDemo",
            "--platform",
            "macos",
            "--engine",
            "direct",
            "--cache-dir",
        ])
        .arg(&cache_dir)
        .arg("--work-dir")
        .arg(&work_dir)
        .arg("--json");
    let cli_out = output_within(cli_cmd, CMD_TIMEOUT, true, "xcloom test --engine direct")
        .expect("xcloom test execution");
    let cli_stdout = String::from_utf8_lossy(&cli_out.stdout);
    let cli_stderr = String::from_utf8_lossy(&cli_out.stderr);
    assert!(
        cli_out.status.success(),
        "xcloom test --engine direct failed (rc={:?}):\nstdout:\n{cli_stdout}\nstderr:\n{cli_stderr}",
        cli_out.status.code()
    );
    let report: Value = serde_json::from_str(&cli_stdout)
        .unwrap_or_else(|e| panic!("invalid xcloom test JSON ({e}):\n{cli_stdout}"));
    assert_eq!(report.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(report.get("engine").and_then(Value::as_str), Some("direct"));
    // macOS unhosted run must omit `host_launch`.
    assert!(
        report.get("host_launch").is_none(),
        "macOS unhosted run must not emit host_launch: {report}"
    );
    assert_eq!(
        report.get("passed").and_then(Value::as_u64),
        Some(2),
        "expected 2 passing tests (1 XCTest + 1 Swift Testing; skipped test omitted): {report}"
    );
    assert_eq!(report.get("failed").and_then(Value::as_u64), Some(0));

    // 2. Real `xcodebuild test` on the exact same project & `.xctestplan` passes too.
    let xb_dd = td.path().join("xb-dd");
    let mut xb_cmd = Command::new("xcodebuild");
    xb_cmd
        .args([
            "test",
            "-project",
            "CliPlanDemo.xcodeproj",
            "-scheme",
            "CliPlanDemo",
            "-configuration",
            "Debug",
            "-destination",
            "platform=macOS,arch=arm64",
            "-derivedDataPath",
        ])
        .arg(&xb_dd)
        .args([
            "CODE_SIGNING_ALLOWED=YES",
            "CODE_SIGN_IDENTITY=-",
            "ARCHS=arm64",
            "ONLY_ACTIVE_ARCH=YES",
        ])
        .current_dir(&repo);
    let xb_out =
        output_within(xb_cmd, CMD_TIMEOUT, true, "xcodebuild test").expect("xcodebuild test");
    assert!(
        xb_out.status.success(),
        "xcodebuild test failed:\n{}\n{}",
        String::from_utf8_lossy(&xb_out.stdout),
        String::from_utf8_lossy(&xb_out.stderr)
    );

    // 3. CLI `--only-testing` targeting the `.xctestplan`-skipped test must run 0 tests and fail
    //    via the shared zero-test selection guard (matching Xcode 27.2).
    let mut skip_cmd = Command::new(xcloom_bin());
    skip_cmd
        .args(["test", "--repo"])
        .arg(&repo)
        .args([
            "--scheme",
            "CliPlanDemo",
            "--platform",
            "macos",
            "--engine",
            "direct",
            "--only-testing",
            "CliPlanTests/CliAlphaTests/testSkippedByPlan",
            "--cache-dir",
        ])
        .arg(&cache_dir)
        .arg("--work-dir")
        .arg(&work_dir)
        .arg("--json");
    let skip_out = output_within(skip_cmd, CMD_TIMEOUT, true, "xcloom test skipped filter")
        .expect("xcloom test skipped filter");
    let skip_stdout = String::from_utf8_lossy(&skip_out.stdout);
    let skip_rep: Value = serde_json::from_str(&skip_stdout)
        .unwrap_or_else(|e| panic!("invalid JSON on skipped filter ({e}):\n{skip_stdout}"));
    assert_eq!(
        skip_rep.get("ok").and_then(Value::as_bool),
        Some(false),
        "filtering to a skipped test must fail zero-match (never subtract skippedTests): {skip_rep}"
    );
    assert_eq!(skip_rep.get("passed").and_then(Value::as_u64), Some(0));
    assert_eq!(skip_rep.get("executed").and_then(Value::as_u64), Some(0));
}

#[test]
fn affected_worktree_follows_regenerated_test_membership() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("Ledger");
    for name in ["Credit", "Invoice", "Shared"] {
        let dir = repo.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(format!("{name}.swift")),
            format!("import XCTest\nfinal class {name}Checks: XCTestCase {{ func test{name}() {{ XCTAssertEqual(6 * 7, 42) }} }}\n"),
        )
        .unwrap();
    }
    let run = |program: &str, args: &[&str]| {
        let mut cmd = Command::new(program);
        cmd.current_dir(&repo).args(args);
        let out = output_within(cmd, CMD_TIMEOUT, true, program).unwrap();
        assert!(out.status.success(), "{program} {args:?}: {out:?}");
    };
    let spec = repo.join("AppSpec.json");
    let write_spec = |shared: &str| {
        let target = |name: &str| {
            let mut sources = vec![name];
            if name == shared {
                sources.push("Shared");
            }
            serde_json::json!({"type":"bundle.unit-test","platform":"macOS","sources":sources})
        };
        let project = serde_json::json!({
            "name":"Ledger",
            "options":{"bundleIdPrefix":"dev.xcloom.fixture","deploymentTarget":{"macOS":"14.0"}},
            "settings":{"GENERATE_INFOPLIST_FILE":"YES","CODE_SIGN_IDENTITY":"-","CODE_SIGN_STYLE":"Manual"},
            "targets":{"CreditTests":target("Credit"),"InvoiceTests":target("Invoice")},
            "schemes":{"Ledger":{
                "build":{"targets":{"CreditTests":"all","InvoiceTests":"all"}},
                "test":{"targets":["CreditTests","InvoiceTests"]}
            }}
        });
        fs::write(&spec, project.to_string()).unwrap();
    };
    write_spec("Invoice");
    run("xcodegen", &["generate", "--spec", "AppSpec.json"]);
    write_spec("Credit");
    fs::write(
        repo.join(".gitignore"),
        "Ledger.xcodeproj/\n.xcloom-gen-stamp\n",
    )
    .unwrap();
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"project":"Ledger.xcodeproj","project_generator":"xcodegen generate --spec AppSpec.json"}"#,
    )
    .unwrap();
    run("git", &["init", "-q"]);
    run("git", &["add", "."]);
    run(
        "git",
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "-qm",
            "Move Shared to CreditTests",
        ],
    );
    let test_changed = |explicit_scheme: bool, extra: &[&str]| {
        let mut cmd = Command::new(xcloom_bin());
        cmd.current_dir(&repo)
            .env("XCLOOM_LOCAL_CACHE_DIR", tmp.path().join("cache"))
            .env("XCLOOM_LOCAL_DERIVED_DATA_DIR", tmp.path().join("dd"))
            .env("XCLOOM_NO_GLOBAL_CAS", "1")
            .args([
                "test",
                "--local",
                "--json",
                "--repo",
                ".",
                "--platform",
                "macos",
                "--affected-worktree",
                "--work-dir",
            ])
            .arg(tmp.path().join("work"));
        if explicit_scheme {
            cmd.args(["--scheme", "Ledger"]);
        }
        cmd.args(extra);
        let out = output_within(cmd, CMD_TIMEOUT, true, "affected test").unwrap();
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.success(), report)
    };
    let file = repo.join("Shared/Shared.swift");
    let valid = fs::read_to_string(&file).unwrap();
    // The test action fails for both a compiler error and a failed assertion.
    // Only the former has a failed build in Xcode's result bundle.
    fs::write(&file, valid.replace(", 42", ", missingPrice")).unwrap();
    let (success, build) = test_changed(true, &["--engine", "xcodebuild"]);
    assert!(!success, "{build}");
    assert_eq!(build["executed"], 0);
    assert_eq!(build["failed"], 0);
    assert_eq!(build["error"]["code"], "test_failed");
    assert_eq!(build["error"]["stage"], "build");
    assert!(build["error"]["message"]
        .as_str()
        .unwrap()
        .contains("missingPrice"));
    assert!(!build["error"]["next_command"]
        .as_str()
        .unwrap()
        .contains("--only-failed"));
    fs::write(&file, valid.replace(", 42", ", 41")).unwrap();
    let (success, assertion) = test_changed(true, &["--engine", "xcodebuild"]);
    assert!(!success, "{assertion}");
    assert_eq!(assertion["executed"], 2);
    assert_eq!(assertion["failed"], 1);
    assert_eq!(assertion["error"]["code"], "test_failed");
    assert!(assertion["error"].get("stage").is_none());

    for (text, failures) in [(valid.replace(", 42", ", 41"), 1), (valid + "\n", 0)] {
        fs::write(&file, text).unwrap();
        let (success, report) = test_changed(true, &[]);
        assert_eq!(success, failures == 0, "{report}");
        let plan = &report["affected_tests"];
        assert_eq!(plan["changed_files_analyzed"], 1);
        assert_eq!(plan["affected_targets"], serde_json::json!(["CreditTests"]));
        assert_eq!(report["executed"], 2);
        assert_eq!(report["failed"], failures);
        if failures == 1 {
            assert_eq!(
                report["failures"][0]["test_case"],
                "CreditTests/SharedChecks/testShared"
            );
        }
    }

    // Both bundles still exist. The new scheme no longer schedules either one.
    let mut project: Value = serde_json::from_slice(&fs::read(&spec).unwrap()).unwrap();
    project["schemes"]["Ledger"]["test"]["targets"] = serde_json::json!([]);
    fs::write(&spec, project.to_string()).unwrap();
    let (success, report) = test_changed(false, &[]);
    assert!(!success, "{report}");
    assert_eq!(report["engine"], "xcodebuild", "{report}");
    assert_eq!(report["executed"], 0);
    assert_eq!(report["ok"], false);
}
