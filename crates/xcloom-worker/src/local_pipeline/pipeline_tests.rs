use super::failed_direct_build_scheme;
use anyhow::anyhow;
use xcloom_direct::DirectBuildTarget;

#[test]
fn failed_spm_build_reports_the_target_it_was_building() {
    // The shape a standalone SwiftPM compile failure reaches the pipeline in: the compiler error,
    // the engine's target context, and outer contexts added on the way up.
    let err = anyhow!("swiftc (spm Hello) failed (exit 1):\nmain.swift:1:14: error: ...")
        .context(DirectBuildTarget {
            name: "Hello".into(),
        })
        .context("direct build");
    assert_eq!(failed_direct_build_scheme("", &err), "Hello");
    assert_eq!(failed_direct_build_scheme("  ", &err), "Hello");
    assert!(format!("{err:#}").contains("building Hello: swiftc (spm Hello) failed"));

    // A scheme the build was given wins; an error without a target leaves the scheme empty.
    assert_eq!(failed_direct_build_scheme("App", &err), "App");
    assert_eq!(failed_direct_build_scheme("", &anyhow!("link failed")), "");
}
