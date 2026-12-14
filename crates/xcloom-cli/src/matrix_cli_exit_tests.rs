use super::types::MatrixSimulatorInfo;
use super::*;
use std::path::PathBuf;
use xcloom_canvas::matrix_act::MatrixCellReport;
use xcloom_sim::{MatrixLayoutFinding, MatrixRect};

fn finding(code: &str, severity: &str) -> MatrixLayoutFinding {
    MatrixLayoutFinding {
        code: code.to_string(),
        severity: severity.to_string(),
        element_id: "@e1".to_string(),
        role: "UIView".to_string(),
        label: String::new(),
        frame: MatrixRect {
            x: 0.0,
            y: 0.0,
            w: 10.0,
            h: 10.0,
        },
        message: String::new(),
        suggestion: String::new(),
    }
}

fn report(findings: Vec<MatrixLayoutFinding>) -> MatrixCommandReport {
    let cell = MatrixCellReport {
        id: "dark_ax_xxxl".into(),
        label: "Dark + AX-XXXL".into(),
        status: "changed".into(),
        sha256: String::new(),
        width_pt: 420,
        height_pt: 912,
        style: "dark".into(),
        dynamic_type: "ax_xxxl".into(),
        direction: "ltr".into(),
        counts: xcloom_sim::MatrixElementCounts {
            elements_count: 1,
            ..Default::default()
        },
        findings,
        capture: MatrixCellCapture::Screen,
        settled: Some(true),
        quadrant_bounds_px: [0, 0, 420, 946],
        cell_png_path: PathBuf::from("cell-dark_ax_xxxl.png"),
    };
    let cells = vec![cell];
    MatrixCommandReport {
        ok: xcloom_canvas::matrix_act::matrix_cells_pass(&cells),
        composite_png: PathBuf::from("composite.png"),
        manifest_json: PathBuf::from("manifest.json"),
        composite_width_px: 444,
        composite_height_px: 970,
        elapsed_ms: 1,
        findings_count: cells[0].findings.len(),
        action_performed: false,
        action_summary: None,
        bundle_id: "dev.xcloom.sample".into(),
        app_path: PathBuf::from("Demo.app"),
        engine: "prebuilt".into(),
        engine_fallback_reason: None,
        simulator: MatrixSimulatorInfo {
            udid: "550E8400-E29B-41D4-A716-446655440000".into(),
            device_name: None,
            boot_backend: "xcrun_simctl_boot".into(),
            slim_plan: None,
            created_temporary: false,
            ..Default::default()
        },
        compact_simulator: None,
        parallel_plan: None,
        parallel_telemetry: None,
        device_facets: Vec::new(),
        devices_index_json: None,
        cloud_audit: None,
        content_size_sync_timed_out: false,
        cells,
    }
}

#[test]
fn warnings_exit_zero_and_print_ok() {
    let rep = report(vec![finding("CONTROL_OVERLAPS_TEXT", "warning")]);
    assert!(rep.ok);
    assert!(matrix_exit_status(&rep).is_ok());
    assert!(format_matrix_human_summary(&rep).contains("| ok |"));
}

#[test]
fn error_findings_fail_with_a_typed_code_after_the_report() {
    let rep = report(vec![
        finding("VIEWPORT_OVERFLOW", "error"),
        finding("HIG_TAP_TARGET_TOO_SMALL", "warning"),
    ]);
    assert!(!rep.ok);
    assert!(format_matrix_human_summary(&rep).contains("FAILED (error findings)"));
    let err = matrix_exit_status(&rep).expect_err("error finding must fail the command");
    assert_eq!(crate::output::error_code(&err), "matrix_layout_errors");
    assert!(
        format!("{err:#}").contains("1 error-severity layout finding(s)"),
        "only error findings are counted: {err:#}"
    );
}

#[derive(clap::Parser)]
struct MatrixCli {
    #[command(flatten)]
    args: MatrixArgs,
}

/// A misspelled state is a usage error (exit 2) that names the closest state.
#[test]
fn unknown_state_is_a_usage_error_with_the_closest_name() {
    let err = validate_matrix_states(Some("light,lite")).unwrap_err();
    assert_eq!(crate::output::error_code(&err), "usage_error");
    assert_eq!(
        crate::output::error_exit_code(&err),
        crate::output::EXIT_USAGE
    );
    let text = err.to_string();
    assert!(text.contains("'lite' (did you mean 'light'?)"), "{text}");
    assert!(
        text.contains("valid states: light, dark, compact"),
        "{text}"
    );
    let err = validate_matrix_states(Some("duo-unfolded-drak")).unwrap_err();
    assert!(
        err.to_string().contains("did you mean 'duo-unfolded-dark'"),
        "{err}"
    );
    let err = validate_matrix_states(Some("light,dark,compact,rtl,dark-rtl")).unwrap_err();
    assert_eq!(crate::output::error_code(&err), "usage_error");
    validate_matrix_states(Some("light,dark")).unwrap();
    validate_matrix_states(None).unwrap();
}

/// `--states` is checked before the project is even looked up: in a directory with no project,
/// a bad state still reports the state, not `project_not_found` after a build attempt.
#[tokio::test]
async fn bad_states_fail_before_any_build() {
    use clap::Parser;
    let empty = tempfile::tempdir().unwrap();
    let repo = empty.path().to_str().unwrap();
    for argv in [
        vec!["matrix", "--states", "lite", "--repo", repo],
        vec![
            "matrix",
            "--states",
            "lite",
            "--repo",
            repo,
            "--app",
            "/nonexistent/Demo.app",
        ],
    ] {
        let args = MatrixCli::try_parse_from(&argv).unwrap().args;
        let err = run_matrix_cmd(args, Output::new(false)).await.unwrap_err();
        assert_eq!(
            crate::output::error_code(&err),
            "usage_error",
            "{argv:?}: {err:#}"
        );
        assert!(err.to_string().contains("did you mean 'light'"), "{err:#}");
    }
}

/// An empty `--states` / `--devices` value or an empty entry (an unset shell variable, a stray
/// comma) is a usage error before any build, never the default sweep. `--app` points nowhere so
/// a regression fails on the app path instead of building or leasing a simulator.
#[tokio::test]
async fn empty_states_or_devices_fail_before_any_build() {
    use clap::Parser;
    let empty = tempfile::tempdir().unwrap();
    let repo = empty.path().to_str().unwrap();
    for (flag, value, want) in [
        ("--states", "", "--states requires at least one value"),
        ("--states", "  ", "--states requires at least one value"),
        (
            "--states",
            "light,,dark",
            "--states 'light,,dark' has an empty entry",
        ),
        ("--states", "light,", "has an empty entry"),
        ("--devices", "", "--devices requires at least one value"),
        ("--devices", "iphone-se,,ipad", "has an empty entry"),
    ] {
        let argv = [
            "matrix",
            flag,
            value,
            "--repo",
            repo,
            "--app",
            "/nonexistent/Demo.app",
        ];
        let args = MatrixCli::try_parse_from(argv).unwrap().args;
        let err = run_matrix_cmd(args, Output::new(false)).await.unwrap_err();
        assert_eq!(
            crate::output::error_code(&err),
            "usage_error",
            "{argv:?}: {err:#}"
        );
        assert_eq!(
            crate::output::error_exit_code(&err),
            crate::output::EXIT_USAGE
        );
        assert!(err.to_string().contains(want), "{argv:?}: {err:#}");
    }
    // Leaving the flags out still means the default four states and no device list.
    assert_eq!(parse_matrix_states(None).unwrap().len(), 4);
    assert!(parse_matrix_devices(None).unwrap().is_empty());
}

/// The MCP tool rejects the same empty values before any work.
#[test]
fn mcp_matrix_rejects_empty_states_and_device_entries() {
    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path().to_str().unwrap();
    for args in [
        serde_json::json!({"repo_dir": dir, "states": ""}),
        serde_json::json!({"repo_dir": dir, "states": "light,,dark"}),
        serde_json::json!({"repo_dir": dir, "devices": ""}),
        serde_json::json!({"repo_dir": dir, "devices": ["iphone-se", " "]}),
    ] {
        let err = parse_mcp_matrix_options(&args).unwrap_err();
        assert_eq!(
            crate::output::error_code(&err),
            "usage_error",
            "{args}: {err:#}"
        );
    }
    parse_mcp_matrix_options(&serde_json::json!({"repo_dir": dir, "states": "light,dark"}))
        .unwrap();
}
