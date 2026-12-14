//! Run a Direct Engine test build's `.xctest` bundles: XCTest through Xcode's `xctest` agent
//! (unhosted), `simctl launch --console` + XCLoom's inject dylib (hosted iOS Simulator), or
//! macOS `TEST_HOST`, and Swift Testing through XCLoom's runner or inject dylib (optionally
//! writing a Swift Testing event stream into a caller-provided [`TestRunDir`]).
//!
//! All process setup, `SIMCTL_CHILD_*` environment plumbing, `.xctestconfiguration` writing,
//! hosted launch status classification, and crash detection live in [`DirectTestPassContext`].

use super::filters::{
    plan_direct_bundle_filters, split_filter_csv, validate_direct_bundle_filter_targets,
    DirectBundleFilterPlan, DirectBundleMeta,
};
use crate::direct_macos::{
    build_macos_direct_tests, BuiltDirectTestBundle, DirectTestFilterSpec,
    MacosDirectTestBuildOptions, MacosDirectTestBuildResult,
};
use crate::pbxproj_build::LinuxProjectKind;
use crate::xctestplan::{
    partition_selection_ids_for_bundle, validate_storekit_stager_available, DirectExecutedPass,
    DirectSwiftTestingPassRequest, DirectTestPassContext, DirectXctestPassRequest, StoreKitStageFn,
};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_core::test_results::TestRunDir;

/// Plain-data options for executing a Direct Engine test suite via
/// [`run_direct_bundles_for_test_suite`] or [`run_direct_test_suite`].
#[derive(Clone, Default)]
pub struct DirectTestRunOptions<'a> {
    /// Canonical test filter tokens (`--filter` / `--only-testing` / retry filters).
    pub filters: Vec<String>,
    /// Typed filter specs preserving strict `--only-testing` vs permissive `--filter`.
    pub filter_specs: Vec<DirectTestFilterSpec>,
    /// Known Swift Testing (`@Test`) identifiers for disambiguating filter routing.
    pub swift_testing_filter_ids: BTreeSet<String>,
    /// Caller-supplied iOS Simulator UDID (`None` for macOS; required for `ios-simulator`
    /// runs — `xcloom-direct` never leases or boots simulators).
    pub sim_udid: Option<&'a str>,
    /// Optional sanitized environment for `--untrusted-pr` runs.
    pub untrusted_env: Option<&'a HashMap<String, String>>,
    /// Optional StoreKit configuration staging callback (required when a hosted iOS bundle
    /// declares `storekit_configuration_path`; fails closed when omitted).
    pub stage_storekit: Option<StoreKitStageFn>,
    /// When true, mirror planning warning notes to stderr as each bundle is planned.
    pub emit_notes_to_stderr: bool,
}

impl<'a> DirectTestRunOptions<'a> {
    /// Populate permissive filters from a comma-separated `--filter` string.
    pub fn with_filter_csv(mut self, raw_filter: &str) -> Self {
        let tokens = split_filter_csv(raw_filter);
        for tok in tokens {
            if !self.filters.contains(&tok) {
                self.filters.push(tok.clone());
            }
            if !self.filter_specs.iter().any(|s| s.raw == tok) {
                self.filter_specs.push(DirectTestFilterSpec::filter(tok));
            }
        }
        self
    }

    /// Set the caller-supplied iOS Simulator UDID.
    pub fn with_sim_udid(mut self, sim_udid: Option<&'a str>) -> Self {
        self.sim_udid = sim_udid;
        self
    }

    /// Set the StoreKit staging callback used for hosted iOS Simulator runs.
    pub fn with_storekit_stager(mut self, stager: StoreKitStageFn) -> Self {
        self.stage_storekit = Some(stager);
        self
    }
}

/// What running a built Direct Engine test suite produced.
#[derive(Debug, Clone)]
pub struct DirectSuiteRun {
    pub all_ok: bool,
    pub console: String,
    pub diagnostics: Vec<CompilerDiagnostic>,
    /// Swift Testing event streams with the test target each belongs to.
    pub event_streams: Vec<(PathBuf, String)>,
    /// Some bundle's Swift Testing tests ran inside XCTest (no XCLoom runner for its
    /// platform), which writes no event stream.
    pub swift_testing_without_stream: bool,
    /// Hosted iOS Simulator launch path (`"launch"` when any hosted iOS bundle executed).
    pub host_launch: Option<String>,
}

/// Structured build + execution result of [`run_direct_test_suite`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectTestRunResult {
    pub ok: bool,
    pub engine: String,
    pub project_kind: LinuxProjectKind,
    pub platform: String,
    /// Hosted iOS Simulator launch mechanism (`"launch"` via `simctl launch --console`) when any
    /// hosted iOS Simulator test bundle executed; `None` for unhosted or macOS runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_launch: Option<String>,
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
    pub diagnostics: Vec<CompilerDiagnostic>,
}

/// Compute `(DYLD_FRAMEWORK_PATH, DYLD_LIBRARY_PATH)` for a built Direct test suite.
pub fn direct_test_dyld_paths(built: &MacosDirectTestBuildResult) -> (String, String) {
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
    (fw_path_val, lib_path_val)
}

fn test_level_diagnostic(severity: &str, message: String) -> CompilerDiagnostic {
    CompilerDiagnostic {
        severity: severity.to_string(),
        file: None,
        line: None,
        column: None,
        message,
        snippet: None,
    }
}

pub(super) fn append_security_policy_signing_hint(output: &mut String, succeeded: bool) {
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

/// A test process's output inside `Test Suite '<stem>.xctest'` lines, so the parsers know
/// which target the tests belong to.
fn bundle_scoped_output(stem: &str, pass: &DirectExecutedPass) -> String {
    let mut out = format!(
        "Test Suite '{stem}.xctest' started at direct.\n{}\n{}\n{}Test Suite '{stem}.xctest' {} at direct.\n",
        String::from_utf8_lossy(&pass.output.stdout),
        String::from_utf8_lossy(&pass.output.stderr),
        pass.extra_log,
        if pass.succeeded { "passed" } else { "failed" }
    );
    if !pass.is_swift_testing_no_match {
        append_security_policy_signing_hint(&mut out, pass.succeeded);
    }
    out
}

/// `(passed, failed, skipped)` in a test pass's console output; tests that passed with known
/// issues count as passed.
pub(super) fn count_direct_test_output_lines(raw: &str) -> (usize, usize, usize) {
    let c = xcloom_core::test_results::console::scrape(raw).counts();
    (c.passed + c.expected_failures, c.failed, c.skipped)
}

/// Pure summary of one XCTest or Swift Testing pass fed into [`evaluate_mixed_bundle_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DirectTestPassOutcome {
    pub ran: bool,
    pub succeeded: bool,
    pub exit_code: Option<i32>,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub crashed_or_fatal: bool,
    /// Positive evidence from XCTest output that 0 tests were executed cleanly
    /// (`"Executed 0 tests"` with no non-zero failure count and no `"Test Case '...' started."`).
    pub xctest_clean_zero_match: bool,
    /// Positive evidence that Swift Testing exited cleanly with `SWIFT_TESTING_NO_MATCH_EXIT_CODE`
    /// and zero executed tests.
    pub swift_testing_no_match: bool,
}

impl DirectTestPassOutcome {
    pub(super) fn from_executed_pass(pass: &DirectExecutedPass) -> Self {
        Self {
            ran: true,
            succeeded: pass.succeeded,
            exit_code: pass.exit_code,
            passed: pass.passed,
            failed: pass.failed,
            skipped: pass.skipped,
            crashed_or_fatal: pass.crashed_or_fatal,
            xctest_clean_zero_match: xctest_output_shows_clean_zero_match(&pass.combined),
            swift_testing_no_match: pass.is_swift_testing_no_match,
        }
    }

    pub(super) fn matched_any(&self) -> bool {
        self.passed + self.failed + self.skipped > 0
    }
}

/// Classification of an XCTest pass outcome for mixed-bundle evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum XctestFailureKind {
    /// Pass succeeded (or did not run).
    Passed,
    /// Filtered XCTest pass exited non-zero with positive clean zero-match evidence; may only be
    /// exempted when the same bundle's Swift Testing pass ran, succeeded, and matched `> 0` tests.
    CleanFilteredZeroMatch,
    /// Hard XCTest failure (unfiltered `RunAll`, mid-test `exit(1)`, bundle load failure without
    /// `"Executed 0 tests"`, crash/fatal, or failed test case). Never maskable by Swift Testing.
    Failed,
}

/// Return `true` only when XCTest output provides positive evidence of a clean zero-match:
/// an `"Executed 0 tests"` summary line (without a non-zero failure count) AND zero
/// `"Test Case '...' started."` lines.
pub(super) fn xctest_output_shows_clean_zero_match(combined: &str) -> bool {
    let has_executed_zero = combined.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.contains("Executed 0 tests")
            && (!trimmed.contains("failure") || trimmed.contains("with 0 failures"))
    });
    if !has_executed_zero {
        return false;
    }
    let any_test_case_started = combined.lines().any(|line| {
        line.find("Test Case '")
            .is_some_and(|idx| line[idx..].contains("' started."))
    });
    !any_test_case_started
}

/// Pure classifier for an XCTest pass outcome.
///
/// `xctest_plan_filtered` MUST be `true` ONLY when the bundle's plan is
/// `DirectBundleFilterPlan::Filtered { xctest_spec: Some(_), .. }` — NEVER on `RunAll` (such as
/// `xcloom test --affected` or `--only-testing <Target>` target-level filters).
pub(super) fn classify_xctest_pass_failure(
    xctest_plan_filtered: bool,
    xctest: DirectTestPassOutcome,
) -> XctestFailureKind {
    if !xctest.ran || (xctest.succeeded && xctest.failed == 0) {
        return XctestFailureKind::Passed;
    }
    if xctest_plan_filtered
        && !xctest.matched_any()
        && !xctest.crashed_or_fatal
        && xctest.xctest_clean_zero_match
    {
        XctestFailureKind::CleanFilteredZeroMatch
    } else {
        XctestFailureKind::Failed
    }
}

/// Pure reducer determining whether a single test bundle succeeded across its XCTest and
/// Swift Testing passes.
///
/// An XCTest failure can NEVER be masked by Swift Testing passing unless ALL of the following hold:
/// 1. The bundle's plan was `DirectBundleFilterPlan::Filtered { xctest_spec: Some(_), .. }`
///    (`xctest_plan_filtered == true`, never `RunAll`).
/// 2. XCTest exited without crashing, matched 0 tests, and emitted positive clean zero-match
///    evidence (`"Executed 0 tests"` with 0 failures and zero `"Test Case '...' started."` lines).
/// 3. The same bundle's Swift Testing pass ran, succeeded, and matched `> 0` tests.
pub(super) fn evaluate_mixed_bundle_outcome(
    xctest_plan_filtered: bool,
    swift_testing_may_no_match: bool,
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
        Some(x) => match classify_xctest_pass_failure(xctest_plan_filtered, x) {
            XctestFailureKind::Passed => true,
            XctestFailureKind::CleanFilteredZeroMatch => {
                swift_testing.is_some_and(|s| s.ran && s.succeeded && s.matched_any())
            }
            XctestFailureKind::Failed => false,
        },
    };

    let st_ok = match swift_testing {
        None => true,
        Some(s) if !s.ran || s.succeeded => true,
        Some(s) => {
            let clean_no_match = swift_testing_may_no_match
                && s.swift_testing_no_match
                && !s.matched_any()
                && !s.crashed_or_fatal;
            if !clean_no_match {
                false
            } else {
                match xctest {
                    None => true,
                    Some(x) => x.ran && x.succeeded,
                }
            }
        }
    };

    xct_ok && st_ok
}

/// Execute all planned Direct Engine `.xctest` and Swift Testing (`@Test`) slices for a built
/// test suite. When `run_dir` is provided, each bundle that runs Swift Testing separately writes
/// its structured event stream under `run_dir`.
///
/// iOS Simulator runs require a caller-supplied `opts.sim_udid`; this function fails closed if
/// `built.platform` is `ios-simulator` and no UDID is supplied.
pub fn run_direct_bundles_for_test_suite<F>(
    built: &MacosDirectTestBuildResult,
    opts: &DirectTestRunOptions<'_>,
    mut run_dir: Option<&mut TestRunDir>,
    mut exec_fn: F,
) -> Result<DirectSuiteRun>
where
    F: FnMut(Command, &str) -> Result<Output>,
{
    let sim_udid = opts.sim_udid.map(str::trim).filter(|s| !s.is_empty());
    if built.platform == ApplePlatform::IosSimulator.as_str() && sim_udid.is_none() {
        bail!(
            "iOS Simulator direct test execution requires a caller-supplied simulator UDID \
             (lease/boot a simulator in the caller and pass `sim_udid`)"
        );
    }

    let (fw_path_val, lib_path_val) = direct_test_dyld_paths(built);
    let pass_ctx = DirectTestPassContext {
        built,
        sim_udid,
        fw_path: &fw_path_val,
        lib_path: &lib_path_val,
        untrusted_env: opts.untrusted_env,
        stage_storekit: opts.stage_storekit,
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
    validate_direct_bundle_filter_targets(
        &bundle_metas,
        &opts.filter_specs,
        &opts.swift_testing_filter_ids,
    )?;
    let bundle_plans = plan_direct_bundle_filters(
        &bundle_metas,
        &opts.filters,
        &opts.swift_testing_filter_ids,
        built.swift_testing_runner_bin.is_some(),
        built.swift_testing_inject_dylib.is_some(),
    );

    // Fail closed before touching the simulator (`simctl install`) if any scheduled hosted iOS
    // bundle declares a StoreKit configuration without a caller-supplied staging callback.
    if sim_udid.is_some() {
        for ((bundle, meta), plan) in built.bundles.iter().zip(&bundle_metas).zip(&bundle_plans) {
            if !matches!(plan, DirectBundleFilterPlan::Skip) && bundle.test_host_app_path.is_some()
            {
                validate_storekit_stager_available(
                    &meta.stem,
                    bundle.storekit_configuration_path.as_deref(),
                    opts.stage_storekit,
                )?;
            }
        }
    }

    let mut run = DirectSuiteRun {
        all_ok: true,
        console: String::new(),
        diagnostics: Vec::new(),
        event_streams: Vec::new(),
        swift_testing_without_stream: false,
        host_launch: None,
    };
    let note = |run: &mut DirectSuiteRun, msg: Option<String>| {
        if let Some(msg) = msg {
            if opts.emit_notes_to_stderr {
                eprintln!("xcloom test: note: {msg}");
            }
            run.diagnostics.push(test_level_diagnostic("warning", msg));
        }
    };

    for ((bundle, meta), plan) in built.bundles.iter().zip(&bundle_metas).zip(bundle_plans) {
        let aliases = (
            meta.stem.as_str(),
            meta.target_name.as_str(),
            meta.module_name.as_str(),
        );
        let (bundle_xct_skips, bundle_st_skips) = partition_selection_ids_for_bundle(
            &bundle.skipped_tests,
            aliases,
            bundle.uses_xctest,
            bundle.uses_swift_testing,
        );
        let (bundle_xct_selected, bundle_st_selected) = if bundle.selection_is_allowlist {
            partition_selection_ids_for_bundle(
                &bundle.selected_tests,
                aliases,
                bundle.uses_xctest,
                bundle.uses_swift_testing,
            )
        } else {
            (Vec::new(), Vec::new())
        };

        // `st_filters == None`: no Swift Testing pass; `Some(filters)`: a pass, all tests when empty.
        let (run_xctest, xctest_plan_filtered, xctest_run_ids, xctest_skip_ids, st_filters) =
            match plan {
                DirectBundleFilterPlan::Skip => continue,
                DirectBundleFilterPlan::Unsupported { reason } => bail!("{reason}"),
                DirectBundleFilterPlan::RunAll { diagnostic } => {
                    note(&mut run, diagnostic);
                    let separate = pass_ctx.runs_swift_testing_separately(bundle);
                    let needs_st_enforcement = bundle.uses_swift_testing
                        && (bundle.selection_is_allowlist || !bundle_st_skips.is_empty());
                    if needs_st_enforcement && !separate {
                        bail!(
                            "Direct Engine cannot enforce scheme/test-plan Swift Testing selection/skip rules on '{}' because Testing.framework runner support is unavailable; pass --engine xcodebuild",
                            meta.stem
                        );
                    }
                    if bundle.uses_swift_testing && !separate {
                        run.swift_testing_without_stream = true;
                    }
                    let xct_run = bundle
                        .selection_is_allowlist
                        .then(|| bundle_xct_selected.clone());
                    let run_xct = if bundle.selection_is_allowlist {
                        !bundle_xct_selected.is_empty()
                    } else {
                        bundle.uses_xctest || !separate
                    };
                    let st_run = if !separate {
                        None
                    } else if bundle.selection_is_allowlist {
                        (!bundle_st_selected.is_empty()).then_some(bundle_st_selected)
                    } else {
                        Some(Vec::new())
                    };
                    let xct_skip = (!bundle_xct_skips.is_empty()).then_some(bundle_xct_skips);
                    (run_xct, false, xct_run, xct_skip, st_run)
                }
                DirectBundleFilterPlan::Filtered {
                    xctest_spec,
                    swift_testing_filters,
                    diagnostic,
                } => {
                    note(&mut run, diagnostic);
                    let xct_tokens: Option<Vec<String>> = xctest_spec
                        .map(|s| {
                            s.split(',')
                                .map(str::trim)
                                .filter(|t| !t.is_empty())
                                .map(str::to_string)
                                .collect::<Vec<_>>()
                        })
                        .filter(|v| !v.is_empty());
                    // Match real Xcode 27.2: CLI `--filter` / `--only-testing` overrides
                    // `<SelectedTests>` allowlists, while scheme/plan `<SkippedTests>` remain active.
                    let xct_skip = (!bundle_xct_skips.is_empty()).then_some(bundle_xct_skips);
                    let st = (!swift_testing_filters.is_empty()).then_some(swift_testing_filters);
                    let has_xct_filter = xct_tokens.is_some();
                    (has_xct_filter, has_xct_filter, xct_tokens, xct_skip, st)
                }
            };

        let mut installed_bid: Option<String> = None;
        let mut bundle_matched_any = false;
        let mut xctest_outcome: Option<DirectTestPassOutcome> = None;
        let mut st_outcome: Option<DirectTestPassOutcome> = None;
        let mut st_may_no_match = false;

        if run_xctest {
            let pass = pass_ctx.run_xctest_pass(
                &DirectXctestPassRequest {
                    bundle,
                    stem: &meta.stem,
                    tests_to_run: xctest_run_ids.as_deref(),
                    tests_to_skip: xctest_skip_ids.as_deref(),
                    swift_testing_elsewhere: st_filters.is_some()
                        || (bundle.uses_swift_testing && bundle.selection_is_allowlist),
                },
                &mut installed_bid,
                &mut run.host_launch,
                &mut exec_fn,
            )?;
            let outcome = DirectTestPassOutcome::from_executed_pass(&pass);
            if outcome.matched_any() {
                bundle_matched_any = true;
            }
            xctest_outcome = Some(outcome);
            run.console
                .push_str(&bundle_scoped_output(&meta.stem, &pass));
        }

        if let Some(filters) = st_filters {
            st_may_no_match = !filters.is_empty() || !bundle_st_skips.is_empty();
            let stream_path = run_dir
                .as_deref_mut()
                .map(|dir| dir.event_stream_path(&meta.stem));
            if let Some(pass) = pass_ctx.run_swift_testing_pass(
                &DirectSwiftTestingPassRequest {
                    bundle,
                    stem: &meta.stem,
                    filters: &filters,
                    skips: &bundle_st_skips,
                    event_stream_path: stream_path.as_deref(),
                },
                &mut installed_bid,
                &mut run.host_launch,
                &mut exec_fn,
            )? {
                let outcome = DirectTestPassOutcome::from_executed_pass(&pass);
                st_outcome = Some(outcome);
                // A clean filter zero-match is handled by the caller's zero-test check; never
                // suppress crashes or fatal launch failures.
                let no_match =
                    st_may_no_match && !pass.crashed_or_fatal && pass.is_swift_testing_no_match;
                if !no_match {
                    if outcome.matched_any() {
                        bundle_matched_any = true;
                    }
                    run.console
                        .push_str(&bundle_scoped_output(&meta.stem, &pass));
                    if let Some(stream) = stream_path {
                        run.event_streams.push((stream, meta.target_name.clone()));
                    }
                }
            } else {
                run.swift_testing_without_stream = true;
            }
        }

        if !evaluate_mixed_bundle_outcome(
            xctest_plan_filtered,
            st_may_no_match,
            xctest_outcome,
            st_outcome,
        ) {
            run.all_ok = false;
        }

        if bundle.selection_is_allowlist
            && opts.filters.is_empty()
            && opts.swift_testing_filter_ids.is_empty()
            && !bundle_matched_any
        {
            run.all_ok = false;
            let msg = format!(
                "scheme/test-plan selectedTests allowlist for '{}' matched 0 tests",
                meta.stem
            );
            run.diagnostics.push(test_level_diagnostic("error", msg));
        }
    }
    Ok(run)
}

/// Compile and execute unit tests (`.xcodeproj`, `project.yml`, or standalone `Package.swift`
/// `testTarget`s) through the canonical [`run_direct_bundles_for_test_suite`] runner with zero
/// `xcodebuild` invocations.
///
/// iOS Simulator runs require a caller-supplied `run_opts.sim_udid` (and `stage_storekit` when
/// any hosted bundle declares a `.storekit` configuration).
pub fn run_direct_test_suite(
    build_opts: &MacosDirectTestBuildOptions,
    run_opts: &DirectTestRunOptions<'_>,
) -> Result<DirectTestRunResult> {
    let sim_udid = run_opts.sim_udid.map(str::trim).filter(|s| !s.is_empty());
    if build_opts.platform == ApplePlatform::IosSimulator && sim_udid.is_none() {
        bail!(
            "iOS Simulator direct test execution requires a caller-supplied simulator UDID \
             (lease/boot a simulator in the caller and pass `sim_udid`)"
        );
    }

    let t0 = Instant::now();
    let built = build_macos_direct_tests(build_opts)?;
    let t_run = Instant::now();

    let mut suite = run_direct_bundles_for_test_suite(&built, run_opts, None, |cmd, label| {
        xcloom_core::process_guard::output_within(
            cmd,
            xcloom_core::simctl_runner::DEFAULT_SPAWN_TIMEOUT,
            true,
            label,
        )
    })?;

    let (passed, failed, skipped) = count_direct_test_output_lines(&suite.console);
    let mut ok = suite.all_ok && failed == 0;
    let filter_zero_match = !run_opts.filters.is_empty() && passed + failed + skipped == 0;
    if filter_zero_match {
        ok = false;
        suite.console.push_str(&format!(
            "xcloom: filter '{}' matched 0 tests.\n",
            run_opts.filters.join(", ")
        ));
    }

    let mut diagnostics = built.diagnostics;
    diagnostics.extend(suite.diagnostics);

    Ok(DirectTestRunResult {
        ok,
        engine: "direct".to_string(),
        project_kind: built.project_kind,
        platform: built.platform,
        host_launch: suite.host_launch,
        passed,
        failed,
        skipped,
        build_seconds: built.build_seconds,
        run_seconds: t_run.elapsed().as_secs_f64(),
        total_seconds: t0.elapsed().as_secs_f64(),
        cas_hits: built.cas_hits,
        cas_misses: built.cas_misses,
        bundles: built.bundles,
        output: suite.console,
        diagnostics,
    })
}
