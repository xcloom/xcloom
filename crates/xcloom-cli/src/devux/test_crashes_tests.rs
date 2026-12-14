use super::*;

fn mk_crash(path: PathBuf) -> SymbolicatedCrashSummary {
    SymbolicatedCrashSummary {
        ips_path: path,
        app_name: "DemoApp".into(),
        exception_summary: "EXC_BAD_ACCESS".into(),
        faulting_thread: Some(0),
        symbolicated_with_dsym: false,
        top_frames: vec!["0x1000 main".into()],
        full_report: None,
    }
}

#[test]
fn crash_baseline_excludes_preexisting_reports_and_keeps_new_reports() {
    let td = tempfile::tempdir().unwrap();
    let old_ips = td.path().join("DemoApp-2026-11-27-100000.ips");
    fs::write(&old_ips, b"{}").unwrap();

    let baseline = TestCrashBaseline::capture_in(td.path());

    let new_ips = td.path().join("DemoApp-2026-11-27-100005.ips");
    fs::write(&new_ips, b"{}").unwrap();

    let filtered =
        baseline.filter_new_crashes(vec![mk_crash(old_ips.clone()), mk_crash(new_ips.clone())]);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].ips_path, new_ips);
}
