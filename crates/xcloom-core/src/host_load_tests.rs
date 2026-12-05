use super::*;

#[test]
fn proc_loadavg_parses_three_fields_and_rejects_bad_values() {
    assert_eq!(
        parse_proc_loadavg("1.42 0.98 0.75 2/412 12345\n"),
        Some([1.42, 0.98, 0.75])
    );
    assert_eq!(
        parse_proc_loadavg("0.00 0.00 0.00 1/50 1"),
        Some([0.0, 0.0, 0.0])
    );
    for bad in ["", "1.0 2.0", "NaN 0.1 0.1", "-1.0 0.1 0.1", "x 1 1"] {
        assert_eq!(parse_proc_loadavg(bad), None, "{bad:?}");
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn host_reports_finite_non_negative_load() {
    let avg = load_averages().expect("macOS and Linux report load averages");
    assert!(avg.iter().all(|v| v.is_finite() && *v >= 0.0));
    assert!(load_average_1m().is_some_and(|v| v.is_finite() && v >= 0.0));
}
