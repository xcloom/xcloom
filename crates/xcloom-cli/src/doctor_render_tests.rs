use super::*;
use crate::doctor_cli::evaluate_doctor_health;
use serde_json::json;

/// Probe internals that belong in `--verbose` only.
const INTERNAL_TERMS: &[&str] = &[
    "CASDBService",
    "Direct-CAS",
    "gRPC",
    "phys_footprint",
    "boot_gate",
    "foreign=",
    "orphan=",
    "sim_bridge=",
    "1m_load",
    "[ok]",
    "[!!]",
    "[--]",
    "[FAIL]",
];

fn tool(name: &str, path: Option<&str>) -> Value {
    json!({"name": name, "available": path.is_some(), "path": path, "required_for": "builds"})
}

/// A macOS report shaped like `collect_doctor_report` on a configured Mac (values from a real
/// `doctor --json` run, paths made neutral).
fn healthy_report() -> Value {
    json!({
        "xcloom_version": "0.10.2",
        "os": "macos",
        "arch": "aarch64",
        "host_tools": [
            tool("git", Some("/usr/bin/git")),
            tool("xcrun", Some("/usr/bin/xcrun")),
            tool("xcodebuild", Some("/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild")),
            tool("codesign", Some("/usr/bin/codesign")),
        ],
        "toolchain_compilers": [
            tool("swiftc", Some("/x/swiftc")), tool("clang", Some("/x/clang")),
            tool("actool", Some("/x/actool")), tool("simctl", Some("/x/simctl")),
        ],
        "developer_dir": "/Applications/Xcode.app/Contents/Developer",
        "developer_dir_error": null,
        "xcode_select_warning": null,
        "xcode_version": "27.2",
        "xcode_build": "27B52",
        "resolved_release_xcode": {"version": "27.2", "build_version": "27B52", "channel": "Release", "is_clt_only": false},
        "swift_sdk_compatibility": {"compatible": true, "host_swift_version": "6.4.2", "sdk_version": "27.2"},
        "metal_toolchain_installed": true,
        "metal_toolchain_path": "/var/run/metal/usr/bin/metal",
        "embedded_cas_ready": true,
        "embedded_cas_l1_dir": "/Users/dev/.cache/xcloom/cas-l1",
        "embedded_cas_detail": null,
        "cas_plugin_supported": true,
        "local_apple_development_key": true,
        "local_apple_development_identity": "31ABE1EB45BD8F7BA137FD57615FFB0DEA3E08CC",
        "local_apple_distribution_key": false,
        "cached_provisioning_profiles": 29,
        "signing_store_summary": {"xcloom_cached_certs": 1, "xcloom_cached_profiles": 2, "xcloom_cached_teams": ["TEAM000001"], "keychain_valid_identities": 2, "keychain_unimported_teams": [], "legacy_store_migration_needed": false, "corrupt_team_manifests": []},
        "asc_api_key_ready": true,
        "sim_bridge_ready": true,
        "sim_axe_path": "/opt/homebrew/bin/axe",
        "macos_ax_trusted": false,
        "macos_ax_hint": "macOS Accessibility permission is not granted. Open System Settings > Privacy & Security > Accessibility and turn it on for the process running xcloom.",
        "bridge_notes": ["host `sim-boot` boot queue found on PATH and used for boots"],
        "ios_simulator_runtimes_count": 4,
        "simulator_fleet": {"summary": "0/12 slots (512 GB, boot_gate=2, 2 booted / 115 available, phys_footprint=3.11 GiB, leased=0, orphan=0, foreign=2, 1m_load=58.95)", "booted_count": 2, "available_pool_count": 115, "orphan_xcloom_count": 0},
        "native_macos_bridge_ready": true,
        "devicectl_ready": true,
        "linux_cross_ready": false,
        "remote_cluster_configured": true,
        "remote_cluster_source": "~/.config/xcloom/config.json",
    })
}

/// `DEVELOPER_DIR=/Library/Developer/CommandLineTools`: the report the real binary collects.
fn clt_report() -> Value {
    let mut r = healthy_report();
    r["developer_dir"] = json!("/Library/Developer/CommandLineTools");
    r["developer_dir_error"] = json!("DEVELOPER_DIR '/Library/Developer/CommandLineTools' selects only the Command Line Tools; xcodebuild, simctl, and the iOS SDKs need a full Xcode (fix: run `unset DEVELOPER_DIR` or `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer`)");
    r["xcode_version"] = json!("");
    r["xcode_build"] = json!("");
    r["resolved_release_xcode"] =
        json!({"version": "0.0", "build_version": "", "is_clt_only": true});
    r["host_tools"][2] = json!({"name": "xcodebuild", "available": false, "path": null, "required_for": "fallback builds", "remediation": "install full Xcode (not only CommandLineTools) and run `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer`"});
    r["toolchain_compilers"][2] =
        json!({"name": "actool", "available": false, "path": null, "remediation": "install Xcode"});
    r["toolchain_compilers"][3] =
        json!({"name": "simctl", "available": false, "path": null, "remediation": "install Xcode"});
    r["ios_simulator_runtimes_count"] = Value::Null;
    r["sim_bridge_ready"] = json!(false);
    r["simulator_fleet"] = json!({"summary": "0/12 slots (512 GB, boot_gate=2, 0 booted / 0 available, phys_footprint=0 MiB, leased=0, orphan=0, foreign=0, 1m_load=57.67)", "booted_count": 0, "available_pool_count": 0, "orphan_xcloom_count": 0});
    r
}

fn render(report: &Value, verbose: bool, next_step: NextStep) -> String {
    let health = evaluate_doctor_health(report, false);
    render_doctor_human(
        report,
        &health,
        &RenderOptions {
            verbose,
            color: false,
            next_step,
        },
    )
}

fn assert_plain_and_narrow(out: &str) {
    for line in out.lines() {
        assert!(
            line.chars().count() <= DOCTOR_LINE_WIDTH,
            "line over {DOCTOR_LINE_WIDTH} chars: {line}"
        );
    }
    for term in INTERNAL_TERMS {
        assert!(!out.contains(term), "default output shows `{term}`:\n{out}");
    }
}

#[test]
fn healthy_mac_report_is_plain_narrow_and_ends_with_the_next_step() {
    let report = healthy_report();
    let out = render(&report, false, NextStep::Build);
    assert_plain_and_narrow(&out);
    assert_eq!(
        out.lines().last(),
        Some("ready. next: xcloom build"),
        "{out}"
    );
    assert!(
        out.contains("✓ Xcode             27.2 (27B52), Swift 6.4.2, SDK 27.2"),
        "{out}"
    );
    assert!(
        out.contains("✓ Simulators        4 iOS runtimes, 2 running"),
        "{out}"
    );
    assert!(
        out.contains("- Accessibility     not granted (only `xcloom macos-ui` needs it"),
        "accessibility is optional, not a warning: {out}"
    );
    assert!(!out.contains("problem"), "{out}");

    // The same facts stay available under --verbose.
    let verbose = render(&report, true, NextStep::Build);
    for term in [
        "CASDBService",
        "boot_gate=2",
        "sim_bridge=true",
        "/Users/dev/.cache/xcloom/cas-l1",
    ] {
        assert!(
            verbose.contains(term),
            "--verbose lacks `{term}`:\n{verbose}"
        );
    }
}

#[test]
fn command_line_tools_selection_is_one_problem_with_one_fix() {
    let report = clt_report();
    let health = evaluate_doctor_health(&report, false);
    assert!(
        health.failures.len() >= 3,
        "the health model still lists every failed check: {:?}",
        health.failures
    );
    let causes = root_causes(&health);
    assert_eq!(causes.len(), 1, "{causes:?}");
    assert_eq!(causes[0].fix.as_deref(), Some("unset DEVELOPER_DIR"));
    assert!(causes[0].checks.contains(&"compiler:simctl".to_string()));
    assert!(causes[0]
        .checks
        .contains(&"host_tool:xcodebuild".to_string()));

    let out = render(&report, false, NextStep::Build);
    assert_plain_and_narrow(&out);
    assert!(out.contains("\n1 problem:\n"), "{out}");
    assert_eq!(out.matches("fix: ").count(), 1, "{out}");
    assert!(out.contains("    fix: unset DEVELOPER_DIR\n"), "{out}");
    assert!(
        !out.contains("xcode-select -s"),
        "only one form of the fix: {out}"
    );
    assert!(
        out.contains("✗ Xcode             Command Line Tools selected, not Xcode"),
        "{out}"
    );
    for dependent in ["Simulators", "Build tools", "Simulator input"] {
        let line = out
            .lines()
            .find(|l| l.contains(dependent))
            .unwrap_or_else(|| panic!("no {dependent} line:\n{out}"));
        assert!(line.contains("skipped (needs Xcode)"), "{line}");
        assert!(line.starts_with("  - "), "{line}");
    }
    assert!(!out.contains("0 available"), "{out}");
    assert_eq!(
        out.lines().last(),
        Some("not ready: fix the problems above, then run `xcloom doctor` again")
    );
    // The stderr error line adds no second, different fix through an `explain` footer.
    assert_eq!(
        crate::explain_cli::format_error_footer(&failure_message(1)),
        None
    );
}

#[test]
fn xcode_select_on_the_command_line_tools_gets_the_xcode_select_fix() {
    let mut report = healthy_report();
    report["xcode_select_warning"] = json!(
        "xcode-select '/Library/Developer/CommandLineTools' selects only the Command Line Tools"
    );
    report["toolchain_compilers"][3] =
        json!({"name": "simctl", "available": false, "path": null, "remediation": "install Xcode"});
    let causes = root_causes(&evaluate_doctor_health(&report, false));
    assert_eq!(causes.len(), 1, "{causes:?}");
    assert_eq!(
        causes[0].severity, "fail",
        "a missing simctl makes it blocking"
    );
    assert_eq!(
        causes[0].fix.as_deref(),
        Some("sudo xcode-select -s /Applications/Xcode.app/Contents/Developer")
    );
    let out = render(&report, false, NextStep::Build);
    assert_plain_and_narrow(&out);
    assert_eq!(out.matches("fix: ").count(), 1, "{out}");
}

#[test]
fn swiftpm_repo_reads_as_a_package_and_unrelated_problems_keep_their_own_fix() {
    let mut report = healthy_report();
    report["project"] = json!({
        "root": "/work/HelloPkg",
        "container": null,
        "swift_package": true,
        "scheme": "HelloPkg",
        "scheme_source": "swiftpm_executable_product",
        "scheme_note": null,
        "config_path": null,
        "config": {},
    });
    report["metal_toolchain_installed"] = json!(false);
    report["metal_toolchain_remediation"] = json!("xcodebuild -downloadComponent MetalToolchain");
    let out = render(&report, false, NextStep::Init);
    assert_plain_and_narrow(&out);
    assert!(
        out.contains("✓ Project           Package.swift, product HelloPkg"),
        "{out}"
    );
    assert!(out.contains("- Config            no .xcloom.json"), "{out}");
    assert!(out.contains("\n1 warning:\n"), "{out}");
    assert!(
        out.contains("    fix: xcodebuild -downloadComponent MetalToolchain"),
        "{out}"
    );
    assert_eq!(
        out.lines().last(),
        Some("ready (1 warning). next: xcloom init")
    );
}

#[test]
fn long_text_wraps_at_word_boundaries_under_the_summary_column() {
    let lines = wrap(
        &"word ".repeat(40),
        "  ✓ Name              ",
        &" ".repeat(22),
        60,
    );
    assert!(lines.len() > 1);
    assert!(lines.iter().all(|l| l.chars().count() <= 60), "{lines:?}");
    assert!(lines[1..].iter().all(|l| l.starts_with(&" ".repeat(22))));
}
