//! Single canonical Direct Engine test-pass execution helper used by
//! `xcloom-direct::direct_test_run`.
//!
//! Owns child environment assembly (`SIMCTL_CHILD_*` + scheme `test_env` + `DYLD_*`), simulator
//! `TEST_HOST` installation + caller-injected StoreKit staging, `.xctestconfiguration` writing,
//! hosted `xcrun simctl launch --console --terminate-running-process` vs unhosted `simctl spawn` /
//! macOS `xctest` / `XCLoomSwiftTestingRunner` invocation, and structured `HostedTestStatus`
//! outcome classification.

use super::{
    classify_hosted_launch_outcome, console_indicates_crash_or_launch_failure,
    read_hosted_test_status, write_xctest_configuration_file, HOSTED_LAUNCH_KIND,
    XCLOOM_HOSTED_TEST_STATUS_PATH_ENV, XCLOOM_ST_SKIPS_ENV,
};
use crate::direct_macos::{
    swift_testing_event_stream_args, BuiltDirectTestBundle, MacosDirectTestBuildResult,
    SWIFT_TESTING_IN_XCTEST_ENV, SWIFT_TESTING_NO_MATCH_EXIT_CODE, XCLOOM_ST_EVENT_STREAM_ENV,
    XCLOOM_ST_FILTERS_ENV, XCLOOM_TEST_BUNDLE_PATH_ENV,
};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use xcloom_core::simctl_runner::SimctlCommand;

const MINIMAL_CLEAN_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Callback that stages a `.storekit` configuration file for `bundle_id` on simulator `udid`,
/// returning the staged path or an error. Callers that link `xcloom-sim` supply
/// `xcloom_sim::storekit::stage_storekit_configuration_required`.
pub type StoreKitStageFn = fn(&str, &str, &Path) -> Result<PathBuf>;

/// Execution context for running one or more passes of a `MacosDirectTestBuildResult`.
pub struct DirectTestPassContext<'a> {
    pub built: &'a MacosDirectTestBuildResult,
    pub sim_udid: Option<&'a str>,
    pub fw_path: &'a str,
    pub lib_path: &'a str,
    pub untrusted_env: Option<&'a HashMap<String, String>>,
    /// Required when any hosted iOS bundle declares `storekit_configuration_path`; fails closed
    /// with an explicit error when omitted so `xcloom-direct` never depends on `xcloom-sim`.
    pub stage_storekit: Option<StoreKitStageFn>,
}

/// Request parameters for a single XCTest pass.
pub struct DirectXctestPassRequest<'a> {
    pub bundle: &'a BuiltDirectTestBundle,
    pub stem: &'a str,
    pub tests_to_run: Option<&'a [String]>,
    pub tests_to_skip: Option<&'a [String]>,
    pub swift_testing_elsewhere: bool,
}

/// Request parameters for a single Swift Testing pass.
pub struct DirectSwiftTestingPassRequest<'a> {
    pub bundle: &'a BuiltDirectTestBundle,
    pub stem: &'a str,
    pub filters: &'a [String],
    pub skips: &'a [String],
    pub event_stream_path: Option<&'a Path>,
}

/// Result of executing a single XCTest or Swift Testing pass via [`DirectTestPassContext`].
pub struct DirectExecutedPass {
    pub output: Output,
    pub combined: String,
    pub succeeded: bool,
    pub exit_code: Option<i32>,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub crashed_or_fatal: bool,
    pub is_swift_testing_no_match: bool,
    pub extra_log: String,
    pub via: &'static str,
}

struct ChildEnv {
    sim: bool,
    vars: Vec<(String, OsString)>,
}

impl ChildEnv {
    fn set(&mut self, name: &str, value: impl Into<OsString>) -> &mut Self {
        let name = if self.sim {
            format!("SIMCTL_CHILD_{name}")
        } else {
            name.to_string()
        };
        self.vars.push((name, value.into()));
        self
    }

    fn apply_scheme_env(&mut self, test_env: &BTreeMap<String, String>) -> &mut Self {
        for (k, v) in test_env {
            self.set(k, v);
        }
        self
    }

    fn dyld(&mut self, fw: &str, lib: &str, fallback: bool) -> &mut Self {
        self.set("DYLD_FRAMEWORK_PATH", fw)
            .set("DYLD_LIBRARY_PATH", lib);
        if fallback {
            self.set("DYLD_FALLBACK_FRAMEWORK_PATH", fw)
                .set("DYLD_FALLBACK_LIBRARY_PATH", lib);
        }
        self
    }

    fn apply_swift_testing_env(&mut self, req: &DirectSwiftTestingPassRequest<'_>) -> Result<()> {
        if !req.filters.is_empty() {
            self.set(XCLOOM_ST_FILTERS_ENV, serde_json::to_string(req.filters)?);
        }
        if !req.skips.is_empty() {
            self.set(XCLOOM_ST_SKIPS_ENV, serde_json::to_string(req.skips)?);
        }
        if let Some(stream) = req.event_stream_path {
            self.set(XCLOOM_ST_EVENT_STREAM_ENV, stream);
        }
        Ok(())
    }
}

pub(crate) fn validate_storekit_stager_available(
    stem: &str,
    sk_path: Option<&Path>,
    stage_storekit: Option<StoreKitStageFn>,
) -> Result<()> {
    let Some(sk_path) = sk_path else {
        return Ok(());
    };
    if stage_storekit.is_none() {
        bail!(
            "hosted test bundle '{stem}' requires StoreKit configuration '{}', \
             but no StoreKit staging callback was supplied by the caller",
            sk_path.display()
        );
    }
    Ok(())
}

pub(crate) fn stage_bundle_storekit_if_needed(
    udid: &str,
    host_bid: &str,
    stem: &str,
    sk_path: Option<&Path>,
    stage_storekit: Option<StoreKitStageFn>,
) -> Result<()> {
    validate_storekit_stager_available(stem, sk_path, stage_storekit)?;
    if let (Some(sk_path), Some(stage_fn)) = (sk_path, stage_storekit) {
        stage_fn(udid, host_bid, sk_path)?;
    }
    Ok(())
}

pub(crate) fn finalize_direct_pass(
    out: Output,
    hosted_status_path: Option<&Path>,
    runner_label: &str,
    via: &'static str,
) -> DirectExecutedPass {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let c = xcloom_core::test_results::console::scrape(&combined).counts();
    let passed = c.passed + c.expected_failures;
    let failed = c.failed;
    let skipped = c.skipped;
    let console_crash = console_indicates_crash_or_launch_failure(&combined);
    let mut extra_log = String::new();

    let (succeeded, exit_code, crashed_or_fatal, is_swift_testing_no_match) = if let Some(st_path) =
        hosted_status_path
    {
        let status = read_hosted_test_status(st_path);
        let classified = classify_hosted_launch_outcome(
            out.status.success(),
            status.as_ref(),
            failed,
            console_crash,
        );
        if let Some(ref err_msg) = status.as_ref().and_then(|s| s.load_error.as_ref()) {
            extra_log.push_str(&format!(
                "xcloom: hosted {runner_label} load error: {err_msg}\n"
            ));
        } else if out.status.success() && !status.as_ref().is_some_and(|s| s.completed) {
            extra_log.push_str(&format!(
                    "xcloom: hosted {runner_label} process exited early before reporting completion status (host crash or early exit)\n"
                ));
        }
        (
            classified.succeeded,
            classified.exit_code,
            classified.crashed_or_fatal,
            classified.is_swift_testing_no_match,
        )
    } else {
        let code = out.status.code();
        let is_no_match = runner_label == "Swift Testing"
            && code == Some(SWIFT_TESTING_NO_MATCH_EXIT_CODE)
            && passed == 0
            && failed == 0
            && skipped == 0;
        let succeeded = out.status.success() && failed == 0;
        let crashed_or_fatal =
            !out.status.success() && (code.is_none() || (console_crash && !is_no_match));
        (succeeded, code, crashed_or_fatal, is_no_match)
    };

    DirectExecutedPass {
        output: out,
        combined,
        succeeded,
        exit_code,
        passed,
        failed,
        skipped,
        crashed_or_fatal,
        is_swift_testing_no_match,
        extra_log,
        via,
    }
}

impl DirectTestPassContext<'_> {
    fn child_env(&self) -> ChildEnv {
        let mut env = ChildEnv {
            sim: self.sim_udid.is_some(),
            vars: Vec::new(),
        };
        env.apply_scheme_env(&self.built.test_env);
        env
    }

    fn apply_env(&self, cmd: &mut Command, env: &ChildEnv) {
        if let Some(env_map) = self.untrusted_env {
            cmd.env_clear();
            if !env_map.contains_key("PATH") {
                cmd.env("PATH", MINIMAL_CLEAN_PATH);
            }
            cmd.envs(env_map);
        }
        for (k, v) in &env.vars {
            cmd.env(k, v);
        }
    }

    fn spawn_command(&self, program: &Path, env: &ChildEnv) -> Command {
        let mut cmd = match self.sim_udid {
            Some(udid) => SimctlCommand::spawn(udid, program).to_command(),
            None => Command::new(program),
        };
        self.apply_env(&mut cmd, env);
        cmd
    }

    fn launch_sim_command(&self, bundle_id: &str, env: &ChildEnv) -> Result<Command> {
        let udid = self.sim_udid.ok_or_else(|| anyhow!("no simulator"))?;
        let mut cmd = SimctlCommand::launch_console_terminating(udid, bundle_id).to_command();
        self.apply_env(&mut cmd, env);
        Ok(cmd)
    }

    fn mac_paths(&self, bundle: &BuiltDirectTestBundle, with_host: bool) -> (String, String) {
        let mut fw = vec![self.fw_path.to_string()];
        let mut lib = vec![self.lib_path.to_string()];
        let mut dirs = vec![bundle.xctest_bundle_path.join("Contents/Frameworks")];
        if let (true, Some(host_app)) = (with_host, &bundle.test_host_app_path) {
            dirs.push(host_app.join("Contents/Frameworks"));
            dirs.push(host_app.join("Frameworks"));
        }
        for d in dirs.into_iter().filter(|d| d.is_dir()) {
            fw.push(d.display().to_string());
            lib.push(d.display().to_string());
        }
        (fw.join(":"), lib.join(":"))
    }

    /// Install a hosted bundle's `TEST_HOST` app onto the simulator once, stage any StoreKit
    /// configuration, and return the host app's bundle identifier.
    pub fn ensure_sim_host_installed(
        &self,
        bundle: &BuiltDirectTestBundle,
        stem: &str,
        installed_bid: &mut Option<String>,
    ) -> Result<String> {
        if let Some(existing) = installed_bid {
            return Ok(existing.clone());
        }
        let udid = self.sim_udid.ok_or_else(|| anyhow!("no simulator"))?;
        let (Some(host_app), Some(host_bid)) =
            (&bundle.test_host_app_path, &bundle.test_host_bundle_id)
        else {
            bail!("hosted test bundle '{stem}' missing TEST_HOST metadata");
        };
        validate_storekit_stager_available(
            stem,
            bundle.storekit_configuration_path.as_deref(),
            self.stage_storekit,
        )?;
        let mut inst_cmd = SimctlCommand::install(udid, host_app);
        if let Some(env_map) = self.untrusted_env {
            inst_cmd.clean_env(env_map);
        }
        let inst = inst_cmd
            .output()
            .context("installing TEST_HOST app onto iOS Simulator")?;
        if !inst.status.success() {
            bail!(
                "xcrun simctl install failed for TEST_HOST {}: {}",
                host_app.display(),
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
        stage_bundle_storekit_if_needed(
            udid,
            host_bid,
            stem,
            bundle.storekit_configuration_path.as_deref(),
            self.stage_storekit,
        )?;
        *installed_bid = Some(host_bid.clone());
        Ok(host_bid.clone())
    }

    /// Whether this bundle's Swift Testing cases can run through XCLoom's dedicated runner or
    /// host inject dylib.
    pub fn runs_swift_testing_separately(&self, bundle: &BuiltDirectTestBundle) -> bool {
        bundle.uses_swift_testing
            && if bundle.test_host_app_path.is_some() {
                self.built.swift_testing_inject_dylib.is_some()
            } else {
                self.built.swift_testing_runner_bin.is_some()
            }
    }

    /// Execute one XCTest pass using caller-provided process executor `exec_fn`.
    pub fn run_xctest_pass<F>(
        &self,
        req: &DirectXctestPassRequest<'_>,
        installed_bid: &mut Option<String>,
        host_launch: &mut Option<String>,
        exec_fn: F,
    ) -> Result<DirectExecutedPass>
    where
        F: FnOnce(Command, &str) -> Result<Output>,
    {
        let bundle = req.bundle;
        let stem = req.stem;
        let pass_td = tempfile::tempdir().context("creating temp dir for XCTest pass")?;
        let hosted =
            bundle.test_host_app_path.is_some() && bundle.test_host_executable_path.is_some();
        let hosted_sim = self.sim_udid.is_some() && hosted;
        let use_xctest_cfg = req.tests_to_run.is_some()
            || req.tests_to_skip.is_some()
            || !self.built.test_args.is_empty()
            || hosted_sim;
        let cfg_path = pass_td.path().join("run.xctestconfiguration");
        if use_xctest_cfg {
            write_xctest_configuration_file(
                &cfg_path,
                &bundle.xctest_bundle_path,
                req.tests_to_run,
                req.tests_to_skip,
            )?;
        }

        let mut env = self.child_env();
        if req.swift_testing_elsewhere {
            env.set(SWIFT_TESTING_IN_XCTEST_ENV, "0");
        }
        let mut status_path: Option<PathBuf> = None;
        let (cmd, via) = match (self.sim_udid.is_some(), hosted) {
            (true, true) => {
                let host_bid = self.ensure_sim_host_installed(bundle, stem, installed_bid)?;
                let xct_inject = self.built.xctest_host_inject_dylib.as_ref().ok_or_else(|| {
                    anyhow!(
                        "Direct Engine hosted iOS XCTest inject dylib is unavailable for '{stem}'; pass --engine xcodebuild"
                    )
                })?;
                let sp = pass_td.path().join("hosted-xctest-status.json");
                status_path = Some(sp.clone());
                *host_launch = Some(HOSTED_LAUNCH_KIND.to_string());
                env.dyld(self.fw_path, self.lib_path, true)
                    .set("DYLD_INSERT_LIBRARIES", xct_inject)
                    .set("XCTestConfigurationFilePath", &cfg_path)
                    .set("XCTestBundlePath", &bundle.xctest_bundle_path)
                    .set(XCLOOM_HOSTED_TEST_STATUS_PATH_ENV, &sp);
                let mut c = self.launch_sim_command(&host_bid, &env)?;
                c.args(&self.built.test_args);
                (c, "simctl launch")
            }
            (true, false) => {
                env.dyld(self.fw_path, self.lib_path, true);
                if use_xctest_cfg {
                    env.set("XCTestConfigurationFilePath", &cfg_path);
                }
                let mut c = self.spawn_command(&self.built.xctest_agent_bin, &env);
                if use_xctest_cfg {
                    c.args(&self.built.test_args);
                } else {
                    c.arg(&bundle.xctest_bundle_path);
                }
                (c, "simctl spawn")
            }
            (false, true) => {
                let host_exec = bundle.test_host_executable_path.clone().unwrap_or_default();
                let (fw, lib) = self.mac_paths(bundle, true);
                let inject_lib = self
                    .built
                    .platform_usr_lib_dir
                    .join("libXCTestBundleInject.dylib");
                env.dyld(&fw, &lib, true)
                    .set("DYLD_INSERT_LIBRARIES", &inject_lib)
                    .set("XCInjectBundleInto", &host_exec);
                if use_xctest_cfg {
                    env.set("XCTestConfigurationFilePath", &cfg_path);
                } else {
                    env.set("XCTestBundlePath", &bundle.xctest_bundle_path);
                }
                let mut c = self.spawn_command(&host_exec, &env);
                c.args(&self.built.test_args);
                (c, "macOS TEST_HOST")
            }
            (false, false) => {
                let (fw, lib) = self.mac_paths(bundle, false);
                env.dyld(&fw, &lib, false);
                if use_xctest_cfg {
                    env.set("XCTestConfigurationFilePath", &cfg_path);
                }
                let mut c = self.spawn_command(&self.built.xctest_agent_bin, &env);
                if use_xctest_cfg {
                    c.args(&self.built.test_args);
                } else {
                    c.arg(&bundle.xctest_bundle_path);
                }
                (c, "macOS xctest")
            }
        };

        let out = exec_fn(cmd, &format!("{stem}.xctest via {via}"))?;
        Ok(finalize_direct_pass(
            out,
            status_path.as_deref(),
            "XCTest",
            via,
        ))
    }

    /// Execute one Swift Testing pass using caller-provided process executor `exec_fn`. Returns
    /// `Ok(None)` when the bundle's platform has no dedicated Swift Testing runner/inject dylib.
    pub fn run_swift_testing_pass<F>(
        &self,
        req: &DirectSwiftTestingPassRequest<'_>,
        installed_bid: &mut Option<String>,
        host_launch: &mut Option<String>,
        exec_fn: F,
    ) -> Result<Option<DirectExecutedPass>>
    where
        F: FnOnce(Command, &str) -> Result<Output>,
    {
        let bundle = req.bundle;
        let stem = req.stem;
        let filters = req.filters;
        let skips = req.skips;
        let pass_td = tempfile::tempdir().context("creating temp dir for Swift Testing pass")?;
        let mut env = self.child_env();
        env.set(XCLOOM_TEST_BUNDLE_PATH_ENV, &bundle.xctest_executable_path);
        let mut status_path: Option<PathBuf> = None;

        let (cmd, via) = if bundle.test_host_app_path.is_some() {
            let Some(inject) = self.built.swift_testing_inject_dylib.as_ref() else {
                return Ok(None);
            };
            env.apply_swift_testing_env(req)?;
            if self.sim_udid.is_some() {
                let host_bid = self.ensure_sim_host_installed(bundle, stem, installed_bid)?;
                let sp = pass_td.path().join("hosted-st-status.json");
                status_path = Some(sp.clone());
                *host_launch = Some(HOSTED_LAUNCH_KIND.to_string());
                env.dyld(self.fw_path, self.lib_path, true)
                    .set("DYLD_INSERT_LIBRARIES", inject)
                    .set(XCLOOM_HOSTED_TEST_STATUS_PATH_ENV, &sp);
                let mut c = self.launch_sim_command(&host_bid, &env)?;
                c.args(&self.built.test_args);
                (c, "simctl launch")
            } else if let Some(host_exec) = &bundle.test_host_executable_path {
                let (fw, lib) = self.mac_paths(bundle, true);
                env.dyld(&fw, &lib, true)
                    .set("DYLD_INSERT_LIBRARIES", inject);
                let mut c = self.spawn_command(host_exec, &env);
                c.args(&self.built.test_args);
                (c, "macOS TEST_HOST")
            } else {
                return Ok(None);
            }
        } else {
            let Some(runner) = &self.built.swift_testing_runner_bin else {
                return Ok(None);
            };
            if self.sim_udid.is_some() {
                env.dyld(self.fw_path, self.lib_path, true);
            } else {
                let (fw, lib) = self.mac_paths(bundle, false);
                env.dyld(&fw, &lib, true);
            }
            let use_env_mode = !self.built.test_args.is_empty() || !skips.is_empty();
            let c = if use_env_mode {
                env.set("XCLOOM_ST_USE_ENV_ARGS", "1");
                env.apply_swift_testing_env(req)?;
                let mut c = self.spawn_command(runner, &env);
                c.args(&self.built.test_args);
                c
            } else {
                let mut c = self.spawn_command(runner, &env);
                c.arg("--verbose");
                for pat in filters {
                    c.args(["--filter", pat]);
                }
                if let Some(stream) = req.event_stream_path {
                    c.args(swift_testing_event_stream_args(stream));
                }
                c
            };
            let via = if self.sim_udid.is_some() {
                "simctl spawn"
            } else {
                "macOS swift-testing"
            };
            (c, via)
        };

        let out = exec_fn(cmd, &format!("Swift Testing for {stem}.xctest"))?;
        Ok(Some(finalize_direct_pass(
            out,
            status_path.as_deref(),
            "Swift Testing",
            via,
        )))
    }
}
