//! Command-line argument builders for `xcodebuild test`, `build-for-testing`, and
//! `test-without-building`.

use std::path::Path;

/// Build the argv passed to `/usr/bin/xcodebuild` for a test-related action
/// (`"test"`, `"build-for-testing"`, or `"test-without-building"`).
///
/// Always passes `-parallel-testing-enabled NO` when targeting a single iOS Simulator UDID so
/// `xcodebuild` does not clone extra simulators for unit or `bundle.ui-testing` suites.
/// Appends `xcloom_worker::xcodebuild_plugin_validation_args(allow_untrusted_plugins)` matching
/// `local_pipeline/xcodebuild.rs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_xcodebuild_action_args(
    action: &str,
    container_args: &[String],
    scheme: &str,
    configuration: Option<&str>,
    dest: &str,
    dd_dir: &Path,
    single_sim_udid: bool,
    unsigned_overrides: &[&str],
    only_testing_args: &[String],
    no_cache: bool,
    cas_env: &[(String, String)],
    allow_untrusted_plugins: bool,
) -> Vec<String> {
    let mut argv = vec![action.to_string()];
    argv.extend(container_args.iter().cloned());
    argv.extend(["-scheme".to_string(), scheme.to_string()]);
    if let Some(cfg) = configuration.map(str::trim).filter(|s| !s.is_empty()) {
        argv.push("-configuration".to_string());
        argv.push(cfg.to_string());
    }
    argv.extend([
        "-destination".to_string(),
        dest.to_string(),
        "-derivedDataPath".to_string(),
        dd_dir.to_string_lossy().into_owned(),
    ]);
    if single_sim_udid {
        argv.push("-parallel-testing-enabled".to_string());
        argv.push("NO".to_string());
    }
    argv.extend(unsigned_overrides.iter().map(|s| (*s).to_string()));
    for arg in only_testing_args {
        argv.push(format!("-only-testing:{arg}"));
    }
    if action != "test-without-building" {
        if no_cache {
            argv.push("COMPILATION_CACHE_ENABLE_CACHING=NO".to_string());
        } else {
            for (k, v) in cas_env {
                argv.push(format!("{k}={v}"));
            }
        }
    }
    if !allow_untrusted_plugins {
        let active_arch = if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "x86_64"
        };
        argv.push("-disableAutomaticPackageResolution".to_string());
        argv.push("-onlyUsePackageVersionsFromResolvedFile".to_string());
        argv.push("-skipPackageUpdates".to_string());
        argv.push("ONLY_ACTIVE_ARCH=YES".to_string());
        argv.push(format!("ARCHS={active_arch}"));
    }
    argv.extend(xcloom_worker::xcodebuild_plugin_validation_args(
        allow_untrusted_plugins,
    ));
    argv
}

/// Build the argv passed to `/usr/bin/xcodebuild test` for `xcloom test`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_xcodebuild_test_args(
    container_args: &[String],
    scheme: &str,
    configuration: Option<&str>,
    dest: &str,
    dd_dir: &Path,
    single_sim_udid: bool,
    unsigned_overrides: &[&str],
    only_testing_args: &[String],
    no_cache: bool,
    cas_env: &[(String, String)],
    allow_untrusted_plugins: bool,
) -> Vec<String> {
    build_xcodebuild_action_args(
        "test",
        container_args,
        scheme,
        configuration,
        dest,
        dd_dir,
        single_sim_udid,
        unsigned_overrides,
        only_testing_args,
        no_cache,
        cas_env,
        allow_untrusted_plugins,
    )
}

/// Build the argv passed to `/usr/bin/xcodebuild build-for-testing` when pre-installing a
/// `bundle.ui-testing` host `.app` before running tests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_xcodebuild_build_for_testing_args(
    container_args: &[String],
    scheme: &str,
    configuration: Option<&str>,
    dest: &str,
    dd_dir: &Path,
    single_sim_udid: bool,
    unsigned_overrides: &[&str],
    only_testing_args: &[String],
    no_cache: bool,
    cas_env: &[(String, String)],
    allow_untrusted_plugins: bool,
) -> Vec<String> {
    build_xcodebuild_action_args(
        "build-for-testing",
        container_args,
        scheme,
        configuration,
        dest,
        dd_dir,
        single_sim_udid,
        unsigned_overrides,
        only_testing_args,
        no_cache,
        cas_env,
        allow_untrusted_plugins,
    )
}

/// Build the argv passed to `/usr/bin/xcodebuild test-without-building` after installing a
/// `bundle.ui-testing` host `.app` onto the target simulator.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_xcodebuild_test_without_building_args(
    container_args: &[String],
    scheme: &str,
    configuration: Option<&str>,
    dest: &str,
    dd_dir: &Path,
    single_sim_udid: bool,
    unsigned_overrides: &[&str],
    only_testing_args: &[String],
    allow_untrusted_plugins: bool,
) -> Vec<String> {
    build_xcodebuild_action_args(
        "test-without-building",
        container_args,
        scheme,
        configuration,
        dest,
        dd_dir,
        single_sim_udid,
        unsigned_overrides,
        only_testing_args,
        false,
        &[],
        allow_untrusted_plugins,
    )
}
