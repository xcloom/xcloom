use super::*;
use crate::pbxproj_build::LinuxProjectKind;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
use xcloom_core::simctl_runner::SimctlCommand;
use xcloom_sim::boot::{
    boot_device_with, list_simulators_with, BootOptions, CommandRunner, SimPlatformFamily,
    SimulatorDevice,
};
use xcloom_sim::lease::{sim_lease_lock_dir, SimLeaseGuard};

/// Structured execution result of [`run_direct_macos_xctest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectXctestRunResult {
    pub ok: bool,
    pub engine: String,
    pub project_kind: LinuxProjectKind,
    pub platform: String,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub build_seconds: f64,
    pub run_seconds: f64,
    pub total_seconds: f64,
    pub cas_hits: usize,
    pub cas_misses: usize,
    pub bundles: Vec<BuiltDirectTestBundle>,
    pub output: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
}

pub(super) struct DirectSimShutdownGuard {
    pub(super) udid: String,
    pub(super) booted_by_us: bool,
    lease: Option<SimLeaseGuard>,
}

impl DirectSimShutdownGuard {
    #[cfg(test)]
    pub(super) fn disarm(&mut self) {
        self.booted_by_us = false;
    }
}

impl Drop for DirectSimShutdownGuard {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take() {
            let _ = lease.release();
            return;
        }
        if self.booted_by_us && !self.udid.is_empty() {
            let _ = xcloom_sim::boot::shutdown_simulator(&self.udid);
        }
    }
}

fn is_already_booted_race_error(err: &anyhow::Error) -> bool {
    let low = format!("{err:#}").to_ascii_lowercase();
    low.contains("already booted")
        || low.contains("current state: booted")
        || low.contains("current state: booting")
        || low.contains("refusing to adopt or shut it down")
}

/// Select a `Shutdown` available iPhone Simulator UDID from `xcrun simctl list devices available -j`.
///
/// Never selects an already-`Booted` simulator so callers without an explicit `simulator_udid`
/// cannot steal another project's or user's running simulator.
#[cfg(test)]
pub(super) fn select_shutdown_iphone_udid_from_simctl_json(json_bytes: &[u8]) -> Result<String> {
    let devices = xcloom_sim::boot::parse_simctl_devices_json(json_bytes, false)
        .context("parsing `xcrun simctl list devices available -j` output")?;
    for d in devices {
        if d.is_available
            && d.platform_family == SimPlatformFamily::Ios
            && !d.udid.is_empty()
            && d.name.contains("iPhone")
            && d.state.eq_ignore_ascii_case("Shutdown")
        {
            return Ok(d.udid);
        }
    }
    bail!(
        "no Shutdown available iPhone Simulator found for direct xctest \
         (foreign already-booted simulators are never reused; pass an explicit simulator_udid)"
    )
}

/// Acquire an iOS Simulator via the unified `xcloom_sim::boot::boot_device_with` path using an
/// injectable [`CommandRunner`] (used by hermetic unit tests without booting real simulators).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn acquire_sim_for_direct_xctest_with(
    runner: &mut dyn CommandRunner,
    requested_udid: Option<&str>,
    boot_opts: &BootOptions,
) -> Result<DirectSimShutdownGuard> {
    if let Some(u) = requested_udid.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(DirectSimShutdownGuard {
            udid: u.to_string(),
            booted_by_us: false,
            lease: None,
        });
    }
    let mut opts = boot_opts.clone();
    opts.reject_already_booted = true;

    let devs = list_simulators_with(runner, false)
        .context("listing available iOS simulators via `xcrun simctl list`")?;
    let candidates: Vec<&SimulatorDevice> = devs
        .iter()
        .filter(|d| {
            d.is_available
                && d.platform_family == SimPlatformFamily::Ios
                && d.name.contains("iPhone")
                && d.state.eq_ignore_ascii_case("Shutdown")
        })
        .collect();
    if candidates.is_empty() {
        bail!(
            "no Shutdown available iPhone Simulator found for direct xctest \
             (foreign already-booted simulators are never reused; pass an explicit simulator_udid)"
        );
    }

    let mut last_race_err: Option<anyhow::Error> = None;
    for dev in candidates {
        match boot_device_with(runner, dev, &opts) {
            Ok(report) => {
                return Ok(DirectSimShutdownGuard {
                    udid: dev.udid.clone(),
                    booted_by_us: !report.already_booted,
                    lease: None,
                });
            }
            Err(err) if is_already_booted_race_error(&err) => {
                last_race_err = Some(err);
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_race_err.unwrap_or_else(|| {
        anyhow::anyhow!(
            "no Shutdown available iPhone Simulator found for direct xctest \
             (foreign already-booted simulators are never reused; pass an explicit simulator_udid)"
        )
    }))
}

pub(super) fn acquire_sim_for_direct_xctest(
    requested_udid: Option<&str>,
) -> Result<DirectSimShutdownGuard> {
    if let Some(u) = requested_udid.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(DirectSimShutdownGuard {
            udid: u.to_string(),
            booted_by_us: false,
            lease: None,
        });
    }
    let mut opts = BootOptions::from_env(true, false)?;
    opts.reject_already_booted = true;
    let lease = SimLeaseGuard::acquire_with_options(None, &opts, &sim_lease_lock_dir())?;
    Ok(DirectSimShutdownGuard {
        udid: lease.udid().to_string(),
        booted_by_us: lease.we_booted(),
        lease: Some(lease),
    })
}

/// Compile and execute unit tests (`.xcodeproj`, `project.yml`, OR standalone `Package.swift`
/// `testTarget`s) directly via Xcode's `xctest` agent (`XCTestCase` + Swift 6 `@Test`) with zero
/// `xcodebuild` invocations.
pub fn run_direct_macos_xctest(
    opts: &MacosDirectTestBuildOptions,
    filter: Option<&str>,
    sim_udid: Option<&str>,
) -> Result<DirectXctestRunResult> {
    let t0 = Instant::now();
    let built = build_macos_direct_tests(opts)?;
    let t_run = Instant::now();

    let sim_guard = if opts.platform == ApplePlatform::IosSimulator {
        Some(acquire_sim_for_direct_xctest(sim_udid)?)
    } else {
        None
    };

    let mut fw_paths = vec![built.platform_frameworks_dir.display().to_string()];
    if built.platform_private_frameworks_dir.is_dir() {
        fw_paths.push(built.platform_private_frameworks_dir.display().to_string());
    }
    fw_paths.push(built.products_dir.display().to_string());
    let fw_path_val = fw_paths.join(":");
    let lib_path_val = format!(
        "{}:{}",
        built.platform_usr_lib_dir.display(),
        built.products_dir.display()
    );

    let filter_trimmed = filter.map(str::trim).unwrap_or("");
    let mut combined_output = String::new();
    let mut all_ok = true;

    for bundle in &built.bundles {
        let is_hosted = bundle.test_host_app_path.is_some();
        let can_run_st_filter = !filter_trimmed.is_empty()
            && bundle.uses_swift_testing
            && if is_hosted {
                built.swift_testing_inject_dylib.is_some()
            } else {
                built.swift_testing_runner_bin.is_some()
            };
        if !filter_trimmed.is_empty()
            && bundle.uses_swift_testing
            && !bundle.uses_xctest
            && !can_run_st_filter
        {
            bail!(
                "Direct Engine cannot filter Swift Testing bundle '{}' because Testing.framework runner support is unavailable; pass --engine xcodebuild instead of running unfiltered tests",
                bundle.xctest_bundle_path.display()
            );
        }
        let filter_looks_st_only = filter_trimmed.ends_with("()") || filter_trimmed.contains("()/");
        let run_xctest_pass = filter_trimmed.is_empty()
            || (bundle.uses_xctest && !(can_run_st_filter && filter_looks_st_only));

        let mut xctest_outcome: Option<DirectTestPassOutcome> = None;
        let mut swift_testing_outcome: Option<DirectTestPassOutcome> = None;
        let mut installed_host_exec: Option<PathBuf> = None;

        if run_xctest_pass {
            let out = if let Some(ref sim) = sim_guard {
                if let (Some(host_app), Some(host_bid), Some(host_exec)) = (
                    &bundle.test_host_app_path,
                    &bundle.test_host_bundle_id,
                    &bundle.test_host_executable_path,
                ) {
                    let inst = SimctlCommand::install(&sim.udid, host_app)
                        .output()
                        .context("installing TEST_HOST app onto iOS Simulator")?;
                    if !inst.status.success() {
                        bail!(
                            "xcrun simctl install failed for TEST_HOST {}: {}",
                            host_app.display(),
                            String::from_utf8_lossy(&inst.stderr).trim()
                        );
                    }
                    let cont_out =
                        SimctlCommand::get_app_container(&sim.udid, host_bid, "app").output()?;
                    let installed_exec = if cont_out.status.success() {
                        let cont = PathBuf::from(String::from_utf8_lossy(&cont_out.stdout).trim());
                        cont.join(host_exec.file_name().unwrap())
                    } else {
                        host_exec.clone()
                    };
                    if let Some(ref sk_path) = bundle.storekit_configuration_path {
                        let _ = xcloom_sim::storekit::stage_storekit_configuration_for_simulator(
                            &sim.udid, host_bid, sk_path,
                        );
                    }
                    installed_host_exec = Some(installed_exec.clone());
                    let inject_lib = built
                        .platform_usr_lib_dir
                        .join("libXCTestBundleInject.dylib");
                    let mut cmd = SimctlCommand::spawn(&sim.udid, &installed_exec);
                    cmd.env("SIMCTL_CHILD_DYLD_FRAMEWORK_PATH", &fw_path_val)
                        .env("SIMCTL_CHILD_DYLD_LIBRARY_PATH", &lib_path_val)
                        .env("SIMCTL_CHILD_DYLD_FALLBACK_FRAMEWORK_PATH", &fw_path_val)
                        .env("SIMCTL_CHILD_DYLD_FALLBACK_LIBRARY_PATH", &lib_path_val)
                        .env("SIMCTL_CHILD_DYLD_INSERT_LIBRARIES", &inject_lib)
                        .env("SIMCTL_CHILD_XCInjectBundleInto", &installed_exec)
                        .env("SIMCTL_CHILD_XCTestBundlePath", &bundle.xctest_bundle_path);
                    if !filter_trimmed.is_empty() {
                        cmd.args(["-XCTest", filter_trimmed]);
                    }
                    cmd.output()
                        .context("running hosted .xctest via simctl spawn")?
                } else {
                    let mut cmd = SimctlCommand::spawn(&sim.udid, &built.xctest_agent_bin);
                    cmd.env("SIMCTL_CHILD_DYLD_FRAMEWORK_PATH", &fw_path_val)
                        .env("SIMCTL_CHILD_DYLD_LIBRARY_PATH", &lib_path_val)
                        .env("SIMCTL_CHILD_DYLD_FALLBACK_FRAMEWORK_PATH", &fw_path_val)
                        .env("SIMCTL_CHILD_DYLD_FALLBACK_LIBRARY_PATH", &lib_path_val);
                    if !filter_trimmed.is_empty() {
                        cmd.args(["-XCTest", filter_trimmed]);
                    }
                    cmd.arg(&bundle.xctest_bundle_path);
                    cmd.output()
                        .context("running .xctest via simctl spawn xctest")?
                }
            } else {
                let mut bundle_fw_paths = vec![fw_path_val.clone()];
                let mut bundle_lib_paths = vec![lib_path_val.clone()];
                let xctest_fws = bundle.xctest_bundle_path.join("Contents/Frameworks");
                if xctest_fws.is_dir() {
                    let s = xctest_fws.display().to_string();
                    bundle_fw_paths.push(s.clone());
                    bundle_lib_paths.push(s);
                }
                if let (Some(host_app), Some(host_exec)) = (
                    &bundle.test_host_app_path,
                    &bundle.test_host_executable_path,
                ) {
                    for host_fws in [
                        host_app.join("Contents/Frameworks"),
                        host_app.join("Frameworks"),
                    ] {
                        if host_fws.is_dir() {
                            let s = host_fws.display().to_string();
                            bundle_fw_paths.push(s.clone());
                            bundle_lib_paths.push(s);
                        }
                    }
                    let inject_lib = built
                        .platform_usr_lib_dir
                        .join("libXCTestBundleInject.dylib");
                    let eff_fw = bundle_fw_paths.join(":");
                    let eff_lib = bundle_lib_paths.join(":");
                    let mut cmd = Command::new(host_exec);
                    cmd.env("DYLD_FRAMEWORK_PATH", &eff_fw)
                        .env("DYLD_LIBRARY_PATH", &eff_lib)
                        .env("DYLD_FALLBACK_FRAMEWORK_PATH", &eff_fw)
                        .env("DYLD_FALLBACK_LIBRARY_PATH", &eff_lib)
                        .env("DYLD_INSERT_LIBRARIES", &inject_lib)
                        .env("XCInjectBundleInto", host_exec)
                        .env("XCTestBundlePath", &bundle.xctest_bundle_path);
                    if !filter_trimmed.is_empty() {
                        cmd.args(["-XCTest", filter_trimmed]);
                    }
                    cmd.output()
                        .context("running hosted .xctest via macOS TEST_HOST")?
                } else {
                    let eff_fw = bundle_fw_paths.join(":");
                    let eff_lib = bundle_lib_paths.join(":");
                    let mut cmd = Command::new(&built.xctest_agent_bin);
                    cmd.env("DYLD_FRAMEWORK_PATH", &eff_fw)
                        .env("DYLD_LIBRARY_PATH", &eff_lib);
                    if !filter_trimmed.is_empty() {
                        cmd.args(["-XCTest", filter_trimmed]);
                    }
                    cmd.arg(&bundle.xctest_bundle_path);
                    cmd.output().context("running .xctest via macOS xctest")?
                }
            };
            let mut pass_txt = format!(
                "{}\n{}\n",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let (p, f, s) = count_direct_test_output_lines(&pass_txt);
            let crashed_or_fatal =
                out.status.code().is_none() || output_indicates_crash_or_launch_failure(&pass_txt);
            xctest_outcome = Some(DirectTestPassOutcome {
                ran: true,
                succeeded: out.status.success(),
                exit_code: out.status.code(),
                passed: p,
                failed: f,
                skipped: s,
                crashed_or_fatal,
            });
            if !out.status.success() {
                append_security_policy_signing_hint(&mut pass_txt, false);
            }
            combined_output.push_str(&pass_txt);
        }

        if can_run_st_filter {
            let filter_tokens: Vec<String> = filter_trimmed
                .split(',')
                .map(format_swift_testing_filter_regex)
                .filter(|s| !s.is_empty())
                .collect();
            if !filter_tokens.is_empty() {
                let st_out = if is_hosted {
                    let inject_dylib = built
                        .swift_testing_inject_dylib
                        .as_ref()
                        .expect("can_run_st_filter requires inject dylib for hosted bundles");
                    let filters_json = serde_json::to_string(&filter_tokens)?;
                    if let Some(ref sim) = sim_guard {
                        let installed_exec = if let Some(existing) = installed_host_exec {
                            existing
                        } else if let (Some(host_app), Some(host_bid), Some(host_exec)) = (
                            &bundle.test_host_app_path,
                            &bundle.test_host_bundle_id,
                            &bundle.test_host_executable_path,
                        ) {
                            let inst = SimctlCommand::install(&sim.udid, host_app)
                                .output()
                                .context("installing TEST_HOST app onto iOS Simulator")?;
                            if !inst.status.success() {
                                bail!(
                                    "xcrun simctl install failed for TEST_HOST {}: {}",
                                    host_app.display(),
                                    String::from_utf8_lossy(&inst.stderr).trim()
                                );
                            }
                            let cont_out =
                                SimctlCommand::get_app_container(&sim.udid, host_bid, "app")
                                    .output()?;
                            let installed = if cont_out.status.success() {
                                let cont =
                                    PathBuf::from(String::from_utf8_lossy(&cont_out.stdout).trim());
                                cont.join(host_exec.file_name().unwrap())
                            } else {
                                host_exec.clone()
                            };
                            if let Some(ref sk_path) = bundle.storekit_configuration_path {
                                let _ =
                                    xcloom_sim::storekit::stage_storekit_configuration_for_simulator(
                                        &sim.udid,
                                        host_bid,
                                        sk_path,
                                    );
                            }
                            installed
                        } else {
                            bail!("hosted test bundle missing TEST_HOST executable metadata");
                        };
                        let mut cmd = SimctlCommand::spawn(&sim.udid, &installed_exec);
                        cmd.env("SIMCTL_CHILD_DYLD_FRAMEWORK_PATH", &fw_path_val)
                            .env("SIMCTL_CHILD_DYLD_LIBRARY_PATH", &lib_path_val)
                            .env("SIMCTL_CHILD_DYLD_FALLBACK_FRAMEWORK_PATH", &fw_path_val)
                            .env("SIMCTL_CHILD_DYLD_FALLBACK_LIBRARY_PATH", &lib_path_val)
                            .env("SIMCTL_CHILD_DYLD_INSERT_LIBRARIES", inject_dylib)
                            .env(
                                format!("SIMCTL_CHILD_{XCLOOM_TEST_BUNDLE_PATH_ENV}"),
                                &bundle.xctest_executable_path,
                            )
                            .env(
                                format!("SIMCTL_CHILD_{XCLOOM_ST_FILTERS_ENV}"),
                                &filters_json,
                            );
                        Some(
                            cmd.output().context(
                                "running filtered hosted Swift Testing via simctl spawn",
                            )?,
                        )
                    } else if let (Some(host_app), Some(host_exec)) = (
                        &bundle.test_host_app_path,
                        &bundle.test_host_executable_path,
                    ) {
                        let mut bundle_fw_paths = vec![fw_path_val.clone()];
                        let mut bundle_lib_paths = vec![lib_path_val.clone()];
                        for fws in [
                            bundle.xctest_bundle_path.join("Contents/Frameworks"),
                            host_app.join("Contents/Frameworks"),
                            host_app.join("Frameworks"),
                        ] {
                            if fws.is_dir() {
                                let s = fws.display().to_string();
                                bundle_fw_paths.push(s.clone());
                                bundle_lib_paths.push(s);
                            }
                        }
                        let eff_fw = bundle_fw_paths.join(":");
                        let eff_lib = bundle_lib_paths.join(":");
                        let mut cmd = Command::new(host_exec);
                        cmd.env("DYLD_FRAMEWORK_PATH", &eff_fw)
                            .env("DYLD_LIBRARY_PATH", &eff_lib)
                            .env("DYLD_FALLBACK_FRAMEWORK_PATH", &eff_fw)
                            .env("DYLD_FALLBACK_LIBRARY_PATH", &eff_lib)
                            .env("DYLD_INSERT_LIBRARIES", inject_dylib)
                            .env(XCLOOM_TEST_BUNDLE_PATH_ENV, &bundle.xctest_executable_path)
                            .env(XCLOOM_ST_FILTERS_ENV, &filters_json);
                        Some(
                            cmd.output().context(
                                "running filtered hosted Swift Testing via macOS TEST_HOST",
                            )?,
                        )
                    } else {
                        None
                    }
                } else if let Some(ref st_runner) = built.swift_testing_runner_bin {
                    let out = if let Some(ref sim) = sim_guard {
                        let mut cmd = SimctlCommand::spawn(&sim.udid, st_runner);
                        cmd.env("SIMCTL_CHILD_DYLD_FRAMEWORK_PATH", &fw_path_val)
                            .env("SIMCTL_CHILD_DYLD_LIBRARY_PATH", &lib_path_val)
                            .env("SIMCTL_CHILD_DYLD_FALLBACK_FRAMEWORK_PATH", &fw_path_val)
                            .env("SIMCTL_CHILD_DYLD_FALLBACK_LIBRARY_PATH", &lib_path_val)
                            .env(
                                format!("SIMCTL_CHILD_{XCLOOM_TEST_BUNDLE_PATH_ENV}"),
                                &bundle.xctest_executable_path,
                            )
                            .arg("--verbose");
                        for pat in &filter_tokens {
                            cmd.args(["--filter", pat]);
                        }
                        cmd.output()
                            .context("running filtered Swift Testing via simctl spawn")?
                    } else {
                        let mut cmd = Command::new(st_runner);
                        cmd.env("DYLD_FRAMEWORK_PATH", &fw_path_val)
                            .env("DYLD_LIBRARY_PATH", &lib_path_val)
                            .env(XCLOOM_TEST_BUNDLE_PATH_ENV, &bundle.xctest_executable_path)
                            .arg("--verbose");
                        for pat in &filter_tokens {
                            cmd.args(["--filter", pat]);
                        }
                        cmd.output()
                            .context("running filtered Swift Testing via macOS runner")?
                    };
                    Some(out)
                } else {
                    None
                };
                if let Some(out) = st_out {
                    let mut pass_txt = format!(
                        "{}\n{}\n",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    let (p, f, s) = count_direct_test_output_lines(&pass_txt);
                    let crashed_or_fatal = out.status.code().is_none()
                        || output_indicates_crash_or_launch_failure(&pass_txt);
                    let is_no_match = out.status.code() == Some(SWIFT_TESTING_NO_MATCH_EXIT_CODE);
                    swift_testing_outcome = Some(DirectTestPassOutcome {
                        ran: true,
                        succeeded: out.status.success(),
                        exit_code: out.status.code(),
                        passed: p,
                        failed: f,
                        skipped: s,
                        crashed_or_fatal,
                    });
                    if !out.status.success() && !is_no_match {
                        append_security_policy_signing_hint(&mut pass_txt, false);
                    }
                    combined_output.push_str(&pass_txt);
                }
            }
        }

        if !evaluate_mixed_bundle_passed(
            !filter_trimmed.is_empty(),
            xctest_outcome,
            swift_testing_outcome,
        ) {
            all_ok = false;
        }
    }

    let (passed, failed, skipped) = count_direct_test_output_lines(&combined_output);

    Ok(DirectXctestRunResult {
        ok: all_ok && failed == 0,
        engine: "direct".to_string(),
        project_kind: built.project_kind,
        platform: built.platform,
        passed,
        failed,
        skipped,
        build_seconds: built.build_seconds,
        run_seconds: t_run.elapsed().as_secs_f64(),
        total_seconds: t0.elapsed().as_secs_f64(),
        cas_hits: built.cas_hits,
        cas_misses: built.cas_misses,
        bundles: built.bundles,
        output: combined_output,
        diagnostics: built.diagnostics,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirectTestPassOutcome {
    ran: bool,
    succeeded: bool,
    exit_code: Option<i32>,
    passed: usize,
    failed: usize,
    skipped: usize,
    crashed_or_fatal: bool,
}

impl DirectTestPassOutcome {
    fn matched_any(&self) -> bool {
        self.passed + self.failed + self.skipped > 0
    }
}

fn output_indicates_crash_or_launch_failure(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("fatal error:")
        || lower.contains("security policy issue")
        || lower.contains("broken signature")
        || lower.contains("code signature invalid")
        || lower.contains("dyld:")
        || lower.contains("library not loaded:")
        || lower.contains("dlopen(")
        || lower.contains("segmentation fault")
        || lower.contains("abort trap")
        || lower.contains("terminated due to signal")
        || lower.contains("exc_bad_access")
        || lower.contains("sigabrt")
        || lower.contains("sigsegv")
        || lower.contains("sigtrap")
        || lower.contains("sigill")
        || lower.contains("sigbus")
}

/// Evaluate whether a single test bundle succeeded across its XCTest and Swift Testing passes.
///
/// Under `--filter`, a mixed bundle frequently matches only Swift Testing `@Test` cases (leaving
/// `xctest -XCTest <filter>` with zero executed tests and a non-zero exit code) or only XCTest
/// methods (leaving Swift Testing with `SWIFT_TESTING_NO_MATCH_EXIT_CODE = 69`). Do not fail the
/// bundle when one pass had zero matches without crashing while the other matched and passed.
fn evaluate_mixed_bundle_passed(
    has_filter: bool,
    xctest: Option<DirectTestPassOutcome>,
    swift_testing: Option<DirectTestPassOutcome>,
) -> bool {
    let any_failed_case =
        xctest.is_some_and(|x| x.failed > 0) || swift_testing.is_some_and(|s| s.failed > 0);
    if any_failed_case {
        return false;
    }

    let xct_ok = match xctest {
        None => true,
        Some(x) if !x.ran || x.succeeded => true,
        Some(x) => {
            has_filter
                && !x.matched_any()
                && !x.crashed_or_fatal
                && swift_testing.is_some_and(|s| s.ran && s.succeeded && s.matched_any())
        }
    };
    let st_ok = match swift_testing {
        None => true,
        Some(s) if !s.ran || s.succeeded => true,
        Some(s) => {
            let is_no_match = s.exit_code == Some(SWIFT_TESTING_NO_MATCH_EXIT_CODE);
            has_filter
                && is_no_match
                && !s.matched_any()
                && !s.crashed_or_fatal
                && xctest.is_some_and(|x| x.ran && x.succeeded && x.matched_any())
        }
    };
    xct_ok && st_ok
}

fn append_security_policy_signing_hint(output: &mut String, succeeded: bool) {
    if succeeded {
        return;
    }
    let lower = output.to_ascii_lowercase();
    if lower.contains("security policy issue")
        || lower.contains("broken signature")
        || lower.contains("code signature invalid")
    {
        output.push_str(
            "xcloom: code-signing error: iOS Simulator AMFI rejected the launched test host or \
             test bundle signature (check `codesign -dv` for `flags=0x2(adhoc)` with \
             `TeamIdentifier=not set` and rebuild with `--clean`).\n",
        );
    }
}

/// `(passed, failed, skipped)` in a test pass's console output; tests that passed with known
/// issues count as passed.
pub(super) fn count_direct_test_output_lines(raw: &str) -> (usize, usize, usize) {
    let c = xcloom_core::test_results::console::scrape(raw).counts();
    (c.passed + c.expected_failures, c.failed, c.skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_udid_returns_unowned_guard_without_booting() {
        let guard = acquire_sim_for_direct_xctest(Some("  11111111-2222-3333-4444-555555555555  "))
            .expect("explicit UDID must succeed without invoking simctl");
        assert_eq!(guard.udid, "11111111-2222-3333-4444-555555555555");
        assert!(!guard.booted_by_us);
    }

    #[test]
    fn select_shutdown_iphone_never_steals_foreign_booted_simulator() {
        let only_booted = br#"{
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
                    {
                        "udid": "BOOTED-UDID",
                        "name": "iPhone 16 Pro",
                        "state": "Booted",
                        "isAvailable": true
                    }
                ]
            }
        }"#;
        let err = select_shutdown_iphone_udid_from_simctl_json(only_booted)
            .expect_err("must refuse to steal a foreign already-booted simulator");
        assert!(
            err.to_string()
                .contains("no Shutdown available iPhone Simulator"),
            "unexpected error: {err}"
        );

        let mixed = br#"{
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.watchOS-11-0": [
                    {
                        "udid": "WATCH-UDID",
                        "name": "Apple Watch Series 10",
                        "state": "Shutdown",
                        "isAvailable": true
                    }
                ],
                "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
                    {
                        "udid": "BOOTED-FOREIGN",
                        "name": "iPhone 16 Pro",
                        "state": "Booted",
                        "isAvailable": true
                    },
                    {
                        "udid": "UNAVAIL-IPHONE",
                        "name": "iPhone 15",
                        "state": "Shutdown",
                        "isAvailable": false
                    },
                    {
                        "udid": "IPAD-SHUTDOWN",
                        "name": "iPad Pro",
                        "state": "Shutdown",
                        "isAvailable": true
                    },
                    {
                        "udid": "SAFE-SHUTDOWN-IPHONE",
                        "name": "iPhone 16",
                        "state": "Shutdown",
                        "isAvailable": true
                    }
                ]
            }
        }"#;
        let picked = select_shutdown_iphone_udid_from_simctl_json(mixed).unwrap();
        assert_eq!(picked, "SAFE-SHUTDOWN-IPHONE");
    }

    type MockResponder = Box<dyn FnMut(&str, &[String]) -> xcloom_sim::boot::CmdOutput>;

    struct MockSimRunner {
        calls: Vec<Vec<String>>,
        respond: MockResponder,
    }

    impl MockSimRunner {
        fn new(
            respond: impl FnMut(&str, &[String]) -> xcloom_sim::boot::CmdOutput + 'static,
        ) -> Self {
            Self {
                calls: Vec::new(),
                respond: Box::new(respond),
            }
        }
    }

    impl CommandRunner for MockSimRunner {
        fn run(&mut self, program: &str, args: &[String]) -> Result<xcloom_sim::boot::CmdOutput> {
            let mut call = vec![program.to_string()];
            call.extend(args.iter().cloned());
            self.calls.push(call);
            Ok((self.respond)(program, args))
        }

        fn pause(&mut self, _d: std::time::Duration) {}
    }

    fn cmd_ok(stdout: &str) -> xcloom_sim::boot::CmdOutput {
        xcloom_sim::boot::CmdOutput {
            success: true,
            code: Some(0),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    fn cmd_fail(code: i32, stderr: &str) -> xcloom_sim::boot::CmdOutput {
        xcloom_sim::boot::CmdOutput {
            success: false,
            code: Some(code),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn acquire_sim_for_direct_xctest_uses_unified_boot_device_with_and_skips_raced_candidates() {
        let list_json = r#"{
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
                    {"udid":"FOREIGN-BOOTED","name":"iPhone 16 Pro","state":"Booted","isAvailable":true},
                    {"udid":"RACED-SIM","name":"iPhone 16","state":"Shutdown","isAvailable":true},
                    {"udid":"FREE-SIM","name":"iPhone 16 Plus","state":"Shutdown","isAvailable":true}
                ]
            }
        }"#;
        let mut runner = MockSimRunner::new(move |prog, args| {
            if args.get(1).map(String::as_str) == Some("list") {
                return cmd_ok(list_json);
            }
            if prog == "/fake/custom-boot" {
                if args.iter().any(|a| a == "RACED-SIM") {
                    return cmd_fail(149, "Unable to boot device in current state: Booted");
                }
                return cmd_ok("");
            }
            if args.get(1).map(String::as_str) == Some("bootstatus") {
                return cmd_ok("");
            }
            cmd_ok("")
        });

        // After custom boot succeeds on FREE-SIM, wait_until_booted_with polls list; flip FREE-SIM to Booted.
        let mut booted_free = false;
        let mut runner_hook = MockSimRunner::new(move |prog, args| {
            if args.get(1).map(String::as_str) == Some("list") {
                let free_state = if booted_free { "Booted" } else { "Shutdown" };
                let body = format!(
                    r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-18-2":[
                        {{"udid":"FOREIGN-BOOTED","name":"iPhone 16 Pro","state":"Booted","isAvailable":true}},
                        {{"udid":"RACED-SIM","name":"iPhone 16","state":"Shutdown","isAvailable":true}},
                        {{"udid":"FREE-SIM","name":"iPhone 16 Plus","state":"{free_state}","isAvailable":true}}
                    ]}}}}"#
                );
                return cmd_ok(&body);
            }
            if prog == "/fake/custom-boot" {
                if args.iter().any(|a| a == "RACED-SIM") {
                    return cmd_fail(149, "Unable to boot device in current state: Booted");
                }
                booted_free = true;
                return cmd_ok("");
            }
            cmd_ok("")
        });
        let opts = BootOptions {
            slim: true,
            boot_cmd: Some(vec!["/fake/custom-boot".into(), "{udid}".into()]),
            lock_dir: None,
            devices_root: None,
            launchd_tmp_root: None,
            reject_already_booted: true,
            ..BootOptions::default()
        };

        let mut guard = acquire_sim_for_direct_xctest_with(&mut runner_hook, None, &opts)
            .expect("must skip raced candidate and boot next Shutdown simulator via custom hook");
        assert_eq!(guard.udid, "FREE-SIM");
        assert!(guard.booted_by_us);
        guard.disarm();
        assert!(
            runner_hook
                .calls
                .iter()
                .any(|c| c == &vec!["/fake/custom-boot", "FREE-SIM"]),
            "expected XCLOOM_SIM_BOOT_CMD hook invocation, got: {:?}",
            runner_hook.calls
        );
        assert!(
            !runner_hook
                .calls
                .iter()
                .any(|c| c.iter().any(|a| a == "FOREIGN-BOOTED")),
            "must never touch FOREIGN-BOOTED: {:?}",
            runner_hook.calls
        );

        // Explicit UDID still skips all runner calls.
        let unowned = acquire_sim_for_direct_xctest_with(&mut runner, Some("EXPLICIT-1"), &opts)
            .expect("explicit udid must succeed without invoking runner");
        assert_eq!(unowned.udid, "EXPLICIT-1");
        assert!(!unowned.booted_by_us);
        assert!(runner.calls.is_empty());
    }

    #[test]
    fn counts_xctest_and_swift_testing_pass_fail_and_arrow_skipped() {
        let log = "\
Test Case '-[DemoTests.LegacyTests testOne]' passed (0.001 seconds).
Test Case '-[DemoTests.LegacyTests testTwo]' failed (0.002 seconds).
Test Case '-[DemoTests.LegacyTests testThree]' skipped (0.000 seconds).
✔ Test addsCorrectly() passed after 0.001 seconds.
✘ Test willFail() recorded an issue at Tests.swift:10:5: Expectation failed
✘ Test willFail() failed after 0.001 seconds with 1 issue.
➜ Test skippedCheck() skipped: \"demo skip\"
◇ Test legacySkipped() skipped: \"older swift-testing\"
✔ Test run with 4 tests in 1 suite passed after 0.002 seconds.
";
        assert_eq!(count_direct_test_output_lines(log), (2, 2, 3));
    }

    #[test]
    fn security_policy_issue_output_gets_signing_hint() {
        let mut failed =
            "The operation couldn't be completed. Security policy issue.\n".to_string();
        append_security_policy_signing_hint(&mut failed, false);
        assert!(
            failed.contains("code-signing error"),
            "expected signing hint, got: {failed}"
        );
        assert!(failed.contains("TeamIdentifier=not set"));

        let mut passed = "Test passed: Security policy issue check\n".to_string();
        let before = passed.clone();
        append_security_policy_signing_hint(&mut passed, true);
        assert_eq!(passed, before);

        let mut unrelated = "XCTAssertEqual failed: (1) is not equal to (2)\n".to_string();
        let before_unrelated = unrelated.clone();
        append_security_policy_signing_hint(&mut unrelated, false);
        assert_eq!(unrelated, before_unrelated);
    }

    #[test]
    fn mixed_bundle_with_filter_passes_when_swift_testing_matches_and_xctest_has_zero_matches() {
        let xct_no_match = DirectTestPassOutcome {
            ran: true,
            succeeded: false,
            exit_code: Some(1),
            passed: 0,
            failed: 0,
            skipped: 0,
            crashed_or_fatal: false,
        };
        let st_passed = DirectTestPassOutcome {
            ran: true,
            succeeded: true,
            exit_code: Some(0),
            passed: 2,
            failed: 0,
            skipped: 0,
            crashed_or_fatal: false,
        };
        // Filtered run: XCTest matched 0 cleanly, Swift Testing matched and passed -> PASS.
        assert!(evaluate_mixed_bundle_passed(
            true,
            Some(xct_no_match),
            Some(st_passed)
        ));

        // Unfiltered run: XCTest failing with 0 tests must still FAIL.
        assert!(!evaluate_mixed_bundle_passed(
            false,
            Some(xct_no_match),
            Some(st_passed)
        ));

        // If XCTest crashed / hit a dyld/signing error, bundle must FAIL even if Swift Testing passed.
        let xct_crashed = DirectTestPassOutcome {
            crashed_or_fatal: true,
            exit_code: None,
            ..xct_no_match
        };
        assert!(!evaluate_mixed_bundle_passed(
            true,
            Some(xct_crashed),
            Some(st_passed)
        ));

        // Reverse case: XCTest matched and passed while Swift Testing exited 69 (no match) -> PASS.
        let xct_passed = DirectTestPassOutcome {
            ran: true,
            succeeded: true,
            exit_code: Some(0),
            passed: 1,
            failed: 0,
            skipped: 0,
            crashed_or_fatal: false,
        };
        let st_no_match = DirectTestPassOutcome {
            ran: true,
            succeeded: false,
            exit_code: Some(SWIFT_TESTING_NO_MATCH_EXIT_CODE),
            passed: 0,
            failed: 0,
            skipped: 0,
            crashed_or_fatal: false,
        };
        assert!(evaluate_mixed_bundle_passed(
            true,
            Some(xct_passed),
            Some(st_no_match)
        ));

        // Both matched 0 -> FAIL.
        assert!(!evaluate_mixed_bundle_passed(
            true,
            Some(xct_no_match),
            Some(st_no_match)
        ));
    }
}
