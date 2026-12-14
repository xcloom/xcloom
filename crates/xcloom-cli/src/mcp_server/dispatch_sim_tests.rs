use serde_json::{json, Value};
use std::path::PathBuf;
use xcloom_sim::{SimInstallReport, SimWaitReport};

#[test]
fn mcp_sim_install_and_wait_for_return_structured_json_reports() {
    let full_src = include_str!("dispatch_sim.rs");
    let prod_src = full_src
        .split("#[cfg(test)]")
        .next()
        .expect("dispatch_sim.rs production section");

    assert_eq!(
        prod_src.matches("\"install\" =>").count(),
        1,
        "expected exactly one install arm in dispatch_sim.rs"
    );
    let install_arm = prod_src
        .split("\"install\" =>")
        .nth(1)
        .and_then(|s| s.split("\"launch\" =>").next())
        .expect("install match arm in handle_sim_launch_and_env");
    assert!(
        install_arm.contains("serde_json::to_string_pretty")
            && install_arm.contains("sim_install_app_report("),
        "xcloom_sim(install) must serialize sim_install_app_report as JSON: {install_arm}"
    );
    assert!(
        !install_arm.contains("sim_install_app("),
        "xcloom_sim(install) must not call plain-string sim_install_app: {install_arm}"
    );

    assert_eq!(
        prod_src.matches("\"wait_for\" =>").count(),
        1,
        "expected exactly one wait_for arm in dispatch_sim.rs"
    );
    let wait_for_arm = prod_src
        .split("\"wait_for\" =>")
        .nth(1)
        .and_then(|s| s.split("\"screenshot\" =>").next())
        .expect("wait_for match arm in handle_sim_interact");
    assert!(
        wait_for_arm.contains("serde_json::to_string_pretty")
            && wait_for_arm.contains("sim_wait_for_selector_report("),
        "xcloom_sim(wait_for) must serialize sim_wait_for_selector_report as JSON: {wait_for_arm}"
    );
    assert!(
        !wait_for_arm.contains("sim_wait_for_selector_on_display("),
        "xcloom_sim(wait_for) must not call plain-string sim_wait_for_selector_on_display: {wait_for_arm}"
    );

    // Verify the structured JSON report schemas emitted for CLI/MCP parity.
    let install_json: Value = serde_json::from_str(
        &serde_json::to_string_pretty(&SimInstallReport {
            ok: true,
            udid: "SIM-UDID-1".to_string(),
            app_path: PathBuf::from("/tmp/Demo.app"),
        })
        .expect("serialize SimInstallReport"),
    )
    .expect("parse SimInstallReport JSON");
    assert_eq!(
        install_json,
        json!({
            "ok": true,
            "udid": "SIM-UDID-1",
            "app_path": "/tmp/Demo.app",
        })
    );

    let wait_json: Value = serde_json::from_str(
        &serde_json::to_string_pretty(&SimWaitReport {
            ok: true,
            udid: "SIM-UDID-1".to_string(),
            ref_id: "e3".to_string(),
            role: "Button".to_string(),
            x: 120.5,
            y: 340.0,
            elapsed_ms: 42,
        })
        .expect("serialize SimWaitReport"),
    )
    .expect("parse SimWaitReport JSON");
    assert_eq!(
        wait_json,
        json!({
            "ok": true,
            "udid": "SIM-UDID-1",
            "ref_id": "e3",
            "role": "Button",
            "x": 120.5,
            "y": 340.0,
            "elapsed_ms": 42,
        })
    );
}
