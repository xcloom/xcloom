//! Run a Direct Engine test build's `.xctest` bundles: XCTest through Xcode's `xctest` agent
//! or the `TEST_HOST` app, Swift Testing through XCLoom's runner or inject dylib, which write a
//! Swift Testing event stream.

use super::{
    effective_direct_filter_specs, effective_runner_filters, plan_direct_bundle_filters,
    test_level_diagnostic, validate_direct_bundle_filter_targets, DirectBundleFilterPlan,
    DirectBundleMeta,
};
use crate::devux::TestArgs;
use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_core::test_results::TestRunDir;
use xcloom_direct::{BuiltDirectTestBundle, MacosDirectTestBuildResult};

/// What running a direct test build produced.
pub(crate) struct DirectSuiteRun {
    pub(crate) all_ok: bool,
    pub(crate) console: String,
    pub(crate) diagnostics: Vec<CompilerDiagnostic>,
    /// Swift Testing event streams with the test target each belongs to.
    pub(crate) event_streams: Vec<(PathBuf, String)>,
    /// Some bundle's Swift Testing tests ran inside XCTest (no XCLoom runner for its
    /// platform), which writes no event stream.
    pub(crate) swift_testing_without_stream: bool,
}

/// Where and how a bundle's test processes run.
struct DirectRunEnv<'a> {
    built: &'a MacosDirectTestBuildResult,
    sim_udid: Option<&'a str>,
    fw_path: &'a str,
    lib_path: &'a str,
    untrusted_env: Option<&'a HashMap<String, String>>,
    json: bool,
}

/// Environment for a test process; on a simulator each name gets `SIMCTL_CHILD_` so
/// `simctl spawn` passes it on.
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

    fn dyld(&mut self, fw: &str, lib: &str, fallback: bool) -> &mut Self {
        self.set("DYLD_FRAMEWORK_PATH", fw)
            .set("DYLD_LIBRARY_PATH", lib);
        if fallback {
            self.set("DYLD_FALLBACK_FRAMEWORK_PATH", fw)
                .set("DYLD_FALLBACK_LIBRARY_PATH", lib);
        }
        self
    }
}

impl DirectRunEnv<'_> {
    fn child_env(&self) -> ChildEnv {
        ChildEnv {
            sim: self.sim_udid.is_some(),
            vars: Vec::new(),
        }
    }

    /// A command for `program`, through `xcrun simctl spawn <udid>` on a simulator.
    fn command(&self, program: &Path, env: &ChildEnv) -> Command {
        let mut cmd = match self.sim_udid {
            Some(udid) => {
                xcloom_core::simctl_runner::SimctlCommand::spawn(udid, program).to_command()
            }
            None => Command::new(program),
        };
        if let Some(env_map) = self.untrusted_env {
            xcloom_worker::apply_clean_build_env(&mut cmd, env_map);
        }
        for (k, v) in &env.vars {
            cmd.env(k, v);
        }
        cmd
    }

    fn apply_untrusted_simctl_env(&self, cmd: &mut xcloom_core::simctl_runner::SimctlCommand) {
        if let Some(env_map) = self.untrusted_env {
            cmd.clean_env(env_map);
        }
    }

    /// Framework and library search paths for a macOS process: the platform paths plus the
    /// bundle's and its host app's `Frameworks` directories.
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

    /// Install a hosted bundle's `TEST_HOST` app on the simulator once and return the
    /// installed executable.
    fn installed_host(
        &self,
        bundle: &BuiltDirectTestBundle,
        stem: &str,
        installed: &mut Option<PathBuf>,
    ) -> Result<PathBuf> {
        if let Some(existing) = installed {
            return Ok(existing.clone());
        }
        let udid = self.sim_udid.ok_or_else(|| anyhow!("no simulator"))?;
        let (Some(host_app), Some(host_bid), Some(host_exec)) = (
            &bundle.test_host_app_path,
            &bundle.test_host_bundle_id,
            &bundle.test_host_executable_path,
        ) else {
            bail!("hosted test bundle '{stem}' missing TEST_HOST executable metadata");
        };
        let mut inst_cmd = xcloom_core::simctl_runner::SimctlCommand::install(udid, host_app);
        self.apply_untrusted_simctl_env(&mut inst_cmd);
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
        let mut cont_cmd =
            xcloom_core::simctl_runner::SimctlCommand::get_app_container(udid, host_bid, "app");
        self.apply_untrusted_simctl_env(&mut cont_cmd);
        let cont_out = cont_cmd
            .output()
            .context("resolving installed TEST_HOST app container")?;
        let exec = if cont_out.status.success() {
            let cont = PathBuf::from(String::from_utf8_lossy(&cont_out.stdout).trim());
            cont.join(host_exec.file_name().unwrap_or_default())
        } else {
            host_exec.clone()
        };
        if let Some(ref sk_path) = bundle.storekit_configuration_path
            && let Err(err) = xcloom_sim::storekit::stage_storekit_configuration_for_simulator(
                udid, host_bid, sk_path,
            )
            && !self.json
        {
            eprintln!(
                "xcloom test: warning: could not pre-stage StoreKit config '{}': {err:#}",
                sk_path.display()
            );
        }
        *installed = Some(exec.clone());
        Ok(exec)
    }

    /// The XCTest pass of one bundle. `swift_testing_elsewhere` keeps XCTest from also
    /// running the bundle's Swift Testing tests.
    fn xctest_pass(
        &self,
        bundle: &BuiltDirectTestBundle,
        stem: &str,
        filter: Option<&str>,
        swift_testing_elsewhere: bool,
        installed: &mut Option<PathBuf>,
    ) -> Result<Output> {
        let mut env = self.child_env();
        if swift_testing_elsewhere {
            env.set(xcloom_direct::SWIFT_TESTING_IN_XCTEST_ENV, "0");
        }
        let inject_lib = self
            .built
            .platform_usr_lib_dir
            .join("libXCTestBundleInject.dylib");
        let hosted =
            bundle.test_host_executable_path.is_some() && bundle.test_host_app_path.is_some();
        let mut cmd = match (self.sim_udid.is_some(), hosted) {
            (true, true) => {
                let exec = self.installed_host(bundle, stem, installed)?;
                env.dyld(self.fw_path, self.lib_path, true)
                    .set("DYLD_INSERT_LIBRARIES", &inject_lib)
                    .set("XCInjectBundleInto", &exec)
                    .set("XCTestBundlePath", &bundle.xctest_bundle_path);
                self.command(&exec, &env)
            }
            (true, false) => {
                env.dyld(self.fw_path, self.lib_path, true);
                self.command(&self.built.xctest_agent_bin, &env)
            }
            (false, true) => {
                let host_exec = bundle.test_host_executable_path.clone().unwrap_or_default();
                let (fw, lib) = self.mac_paths(bundle, true);
                env.dyld(&fw, &lib, true)
                    .set("DYLD_INSERT_LIBRARIES", &inject_lib)
                    .set("XCInjectBundleInto", &host_exec)
                    .set("XCTestBundlePath", &bundle.xctest_bundle_path);
                self.command(&host_exec, &env)
            }
            (false, false) => {
                let (fw, lib) = self.mac_paths(bundle, false);
                env.dyld(&fw, &lib, false);
                self.command(&self.built.xctest_agent_bin, &env)
            }
        };
        if let Some(flt) = filter {
            cmd.args(["-XCTest", flt]);
        }
        if !hosted {
            cmd.arg(&bundle.xctest_bundle_path);
        }
        let via = if self.sim_udid.is_some() {
            "simctl spawn"
        } else {
            "macOS xctest"
        };
        crate::devux::test_reporting::run_test_process(cmd, &format!("{stem}.xctest via {via}"))
    }

    /// The Swift Testing pass of one bundle (all its tests when `filters` is empty), writing
    /// an event stream to `stream`. `None` when the bundle's platform has no runner.
    fn swift_testing_pass(
        &self,
        bundle: &BuiltDirectTestBundle,
        stem: &str,
        filters: &[String],
        stream: &Path,
        installed: &mut Option<PathBuf>,
    ) -> Result<Option<Output>> {
        let mut env = self.child_env();
        env.set(
            xcloom_direct::XCLOOM_TEST_BUNDLE_PATH_ENV,
            &bundle.xctest_executable_path,
        );
        let cmd = if bundle.test_host_app_path.is_some() {
            let inject = self.built.swift_testing_inject_dylib.as_ref().ok_or_else(|| {
                anyhow!(
                    "Direct Engine cannot run hosted Swift Testing bundle '{stem}' because Testing.framework inject dylib is unavailable; pass --engine xcodebuild"
                )
            })?;
            if !filters.is_empty() {
                env.set(
                    xcloom_direct::XCLOOM_ST_FILTERS_ENV,
                    serde_json::to_string(filters)?,
                );
            }
            env.set(xcloom_direct::XCLOOM_ST_EVENT_STREAM_ENV, stream);
            if self.sim_udid.is_some() {
                let exec = self.installed_host(bundle, stem, installed)?;
                env.dyld(self.fw_path, self.lib_path, true)
                    .set("DYLD_INSERT_LIBRARIES", inject);
                self.command(&exec, &env)
            } else if let Some(host_exec) = &bundle.test_host_executable_path {
                let (fw, lib) = self.mac_paths(bundle, true);
                env.dyld(&fw, &lib, true)
                    .set("DYLD_INSERT_LIBRARIES", inject);
                self.command(host_exec, &env)
            } else {
                return Ok(None);
            }
        } else {
            let Some(runner) = &self.built.swift_testing_runner_bin else {
                return Ok(None);
            };
            env.dyld(self.fw_path, self.lib_path, self.sim_udid.is_some());
            let mut cmd = self.command(runner, &env);
            cmd.arg("--verbose");
            for pat in filters {
                cmd.args(["--filter", pat]);
            }
            cmd.args(xcloom_direct::swift_testing_event_stream_args(stream));
            cmd
        };
        crate::devux::test_reporting::run_test_process(
            cmd,
            &format!("Swift Testing for {stem}.xctest"),
        )
        .map(Some)
    }

    /// The bundle's Swift Testing tests can run through XCLoom's runner or inject dylib.
    fn runs_swift_testing_separately(&self, bundle: &BuiltDirectTestBundle) -> bool {
        bundle.uses_swift_testing
            && if bundle.test_host_app_path.is_some() {
                self.built.swift_testing_inject_dylib.is_some()
            } else {
                self.built.swift_testing_runner_bin.is_some()
            }
    }
}

/// A test process's output inside `Test Suite '<stem>.xctest'` lines, so the parsers know
/// which target the tests belong to.
fn bundle_scoped_output(stem: &str, out: &Output) -> String {
    format!(
        "Test Suite '{stem}.xctest' started at direct.\n{}\n{}\nTest Suite '{stem}.xctest' {} at direct.\n",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        if out.status.success() { "passed" } else { "failed" }
    )
}

/// Execute all planned Direct Engine `.xctest` and Swift Testing (`@Test`) slices for a test
/// run. A bundle that uses Swift Testing runs it in its own pass with an event stream under
/// `run_dir` whenever XCLoom's runner supports the platform, with XCTest told not to run it
/// again.
pub(crate) fn run_direct_bundles_for_test_suite(
    built: &MacosDirectTestBuildResult,
    args: &TestArgs,
    sim_udid: Option<&str>,
    fw_path_val: &str,
    lib_path_val: &str,
    untrusted_env: Option<&HashMap<String, String>>,
    run_dir: &mut TestRunDir,
) -> Result<DirectSuiteRun> {
    let env = DirectRunEnv {
        built,
        sim_udid,
        fw_path: fw_path_val,
        lib_path: lib_path_val,
        untrusted_env,
        json: args.json,
    };
    let bundle_metas: Vec<DirectBundleMeta> = built
        .bundles
        .iter()
        .map(|b| DirectBundleMeta {
            stem: b
                .xctest_bundle_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string(),
            target_name: b.target_name.clone(),
            module_name: b.module_name.clone(),
            uses_xctest: b.uses_xctest,
            uses_swift_testing: b.uses_swift_testing,
            has_test_host: b.test_host_app_path.is_some(),
        })
        .collect();
    let effective_filters = effective_runner_filters(args);
    let effective_specs = effective_direct_filter_specs(args);
    validate_direct_bundle_filter_targets(
        &bundle_metas,
        &effective_specs,
        &args.swift_testing_filter_ids,
    )?;
    let bundle_plans = plan_direct_bundle_filters(
        &bundle_metas,
        &effective_filters,
        &args.swift_testing_filter_ids,
        built.swift_testing_runner_bin.is_some(),
        built.swift_testing_inject_dylib.is_some(),
    );
    let mut run = DirectSuiteRun {
        all_ok: true,
        console: String::new(),
        diagnostics: Vec::new(),
        event_streams: Vec::new(),
        swift_testing_without_stream: false,
    };
    let note = |run: &mut DirectSuiteRun, msg: Option<String>| {
        if let Some(msg) = msg {
            if !args.json {
                eprintln!("xcloom test: note: {msg}");
            }
            run.diagnostics.push(test_level_diagnostic("warning", msg));
        }
    };

    for ((bundle, meta), plan) in built.bundles.iter().zip(&bundle_metas).zip(bundle_plans) {
        // `None`: no Swift Testing pass; `Some(filters)`: a pass, all tests when empty.
        let (run_xctest, xctest_filter, st_filters) = match plan {
            DirectBundleFilterPlan::Skip => continue,
            DirectBundleFilterPlan::Unsupported { reason } => bail!("{reason}"),
            DirectBundleFilterPlan::RunAll { diagnostic } => {
                note(&mut run, diagnostic);
                let separate = env.runs_swift_testing_separately(bundle);
                if bundle.uses_swift_testing && !separate {
                    run.swift_testing_without_stream = true;
                }
                (true, None, separate.then(Vec::new))
            }
            DirectBundleFilterPlan::Filtered {
                xctest_spec,
                swift_testing_filters,
                diagnostic,
            } => {
                note(&mut run, diagnostic);
                let st = (!swift_testing_filters.is_empty()).then_some(swift_testing_filters);
                (xctest_spec.is_some(), xctest_spec, st)
            }
        };
        let mut installed_host: Option<PathBuf> = None;

        if run_xctest {
            let out = env.xctest_pass(
                bundle,
                &meta.stem,
                xctest_filter.as_deref(),
                st_filters.is_some(),
                &mut installed_host,
            )?;
            if !out.status.success() {
                run.all_ok = false;
            }
            run.console
                .push_str(&bundle_scoped_output(&meta.stem, &out));
        }

        if let Some(filters) = st_filters {
            let stream = run_dir.event_stream_path(&meta.stem);
            let Some(out) =
                env.swift_testing_pass(bundle, &meta.stem, &filters, &stream, &mut installed_host)?
            else {
                run.swift_testing_without_stream = true;
                continue;
            };
            // A filter that matched nothing in this bundle is not a failure here: the shared
            // zero-test check in `execute_test_with_extras` fails a selection that ran nothing.
            let no_match = out.status.code()
                == Some(xcloom_direct::SWIFT_TESTING_NO_MATCH_EXIT_CODE)
                && !filters.is_empty();
            if !no_match {
                if !out.status.success() {
                    run.all_ok = false;
                }
                run.console
                    .push_str(&bundle_scoped_output(&meta.stem, &out));
                run.event_streams.push((stream, meta.target_name.clone()));
            }
        }
    }
    Ok(run)
}
