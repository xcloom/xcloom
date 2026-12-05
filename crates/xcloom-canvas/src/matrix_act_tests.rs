use super::*;
use tempfile::TempDir;
use xcloom_sim::MatrixRect;

fn finding(code: &str, severity: &str) -> MatrixLayoutFinding {
    MatrixLayoutFinding {
        code: code.to_string(),
        severity: severity.to_string(),
        element_id: "@e1".to_string(),
        role: "UIView".to_string(),
        label: String::new(),
        frame: MatrixRect {
            x: 1.0,
            y: 1.0,
            w: 4.0,
            h: 4.0,
        },
        message: String::new(),
        suggestion: String::new(),
    }
}

fn raw_cell(id: &str, findings: Vec<MatrixLayoutFinding>) -> MatrixRawCellCapture {
    let img = RgbaImage {
        width: 8,
        height: 8,
        pixels: [10u8, 20, 30, 255].repeat(64),
    };
    MatrixRawCellCapture {
        id: id.to_string(),
        label: id.to_string(),
        width_pt: 8,
        height_pt: 8,
        style: "light".to_string(),
        dynamic_type: "large".to_string(),
        direction: "ltr".to_string(),
        png_bytes: encode_png_rgba(&img).expect("encode test PNG"),
        counts: xcloom_sim::MatrixElementCounts {
            elements_count: 1,
            ..Default::default()
        },
        findings,
        capture: MatrixCellCapture::Offscreen,
        settled: None,
    }
}

fn finalize_in(dir: &Path, cells: &[MatrixRawCellCapture]) -> MatrixActResponse {
    finalize_and_persist_matrix_capture(
        "node",
        dir,
        cells,
        &BTreeMap::new(),
        false,
        None,
        SettleMode::None,
        0,
    )
    .expect("finalize matrix capture")
    .0
}

#[test]
fn warnings_alone_keep_the_matrix_ok() {
    let dir = TempDir::new().expect("tempdir");
    let resp = finalize_in(
        dir.path(),
        &[
            raw_cell(
                "light",
                vec![finding("HIG_TAP_TARGET_TOO_SMALL", "warning")],
            ),
            raw_cell("dark", vec![finding("CONTROL_OVERLAPS_TEXT", "warning")]),
        ],
    );
    assert!(resp.ok);
    assert_eq!(resp.total_findings_count, 2);
}

#[test]
fn one_error_finding_fails_the_matrix_and_the_manifest() {
    let dir = TempDir::new().expect("tempdir");
    let resp = finalize_in(
        dir.path(),
        &[
            raw_cell("light", Vec::new()),
            raw_cell("dark_ax_xxxl", vec![finding("VIEWPORT_OVERFLOW", "error")]),
        ],
    );
    assert!(!resp.ok);
    let manifest: MatrixActResponse = serde_json::from_slice(
        &fs::read(dir.path().join("matrix").join("manifest.json")).expect("read manifest"),
    )
    .expect("parse manifest");
    assert!(
        !manifest.ok,
        "the persisted manifest carries the same verdict"
    );
}

#[test]
fn pass_rule_ignores_info_and_warning_severities() {
    let dir = TempDir::new().expect("tempdir");
    let mut resp = finalize_in(dir.path(), &[raw_cell("light", Vec::new())]);
    assert!(matrix_cells_pass(&resp.cells));
    resp.cells[0].findings = vec![finding("X", "info"), finding("Y", "warning")];
    assert!(matrix_cells_pass(&resp.cells));
    resp.cells[0]
        .findings
        .push(finding("Z", MATRIX_FAILING_SEVERITY));
    assert!(!matrix_cells_pass(&resp.cells));
}
