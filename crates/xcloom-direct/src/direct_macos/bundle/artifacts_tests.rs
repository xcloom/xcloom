use super::*;

fn dsym_job(bundle_name: &str, exec_name: &str, macho_path: &str) -> DsymJob {
    DsymJob {
        bundle_name: bundle_name.to_string(),
        exec_name: exec_name.to_string(),
        bundle_id: format!("com.example.{exec_name}"),
        short_version: "1.0".to_string(),
        macho_path: PathBuf::from(macho_path),
    }
}

#[test]
fn watch_dsym_jobs_disambiguate_colliding_framework_names_without_dropping_uuid() {
    let mut jobs = vec![
        dsym_job("DemoApp.app", "DemoApp", "/work/ios/DemoApp"),
        dsym_job("Shared.framework", "Shared", "/work/ios/Shared"),
        dsym_job("libCore.dylib", "libCore.dylib", "/work/ios/libCore.dylib"),
    ];
    let watch = vec![
        dsym_job("WatchApp.app", "WatchApp", "/work/watch/WatchApp"),
        dsym_job("Shared.framework", "Shared", "/work/watch/Shared"),
        dsym_job(
            "libCore.dylib",
            "libCore.dylib",
            "/work/watch/libCore.dylib",
        ),
        // Same Mach-O path is deduplicated instead of duplicated.
        dsym_job("Shared.framework", "Shared", "/work/ios/Shared"),
    ];
    merge_watch_companion_dsym_jobs(&mut jobs, &watch);

    let names: Vec<(&str, &str)> = jobs
        .iter()
        .map(|j| (j.bundle_name.as_str(), j.exec_name.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("DemoApp.app", "DemoApp"),
            ("Shared.framework", "Shared"),
            ("libCore.dylib", "libCore.dylib"),
            ("WatchApp.app", "WatchApp"),
            ("Shared-watchos.framework", "Shared"),
            ("libCore-watchos.dylib", "libCore.dylib"),
        ]
    );
}
