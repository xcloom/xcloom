//! Run a Direct Engine test build's `.xctest` bundles: XCTest through Xcode's `xctest` agent
//! (unhosted), `simctl launch --console` + XCLoom's inject dylib (hosted iOS Simulator), or
//! macOS `TEST_HOST`, and Swift Testing through XCLoom's runner or inject dylib, which write a
//! Swift Testing event stream.
//!
//! All process setup, `SIMCTL_CHILD_*` environment plumbing, `.xctestconfiguration` writing,
//! hosted launch status classification, and crash detection live in the single canonical
//! `xcloom_direct::DirectTestPassContext`.

use super::{
    effective_direct_filter_specs, effective_runner_filters, plan_direct_bundle_filters,
    test_level_diagnostic, validate_direct_bundle_filter_targets, DirectBundleFilterPlan,
    DirectBundleMeta,
};
use crate::devux::TestArgs;
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::path::PathBuf;
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_core::test_results::TestRunDir;
use xcloom_direct::{
    partition_selection_ids_for_bundle, DirectExecutedPass, DirectSwiftTestingPassRequest,
    DirectTestPassContext, DirectXctestPassRequest, MacosDirectTestBuildResult,
};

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
    /// Hosted iOS Simulator launch path (`"launch"` when any hosted iOS bundle executed).
    pub(crate) host_launch: Option<String>,
}

/// A test process's output inside `Test Suite '<stem>.xctest'` lines, so the parsers know
/// which target the tests belong to.
fn bundle_scoped_output(stem: &str, pass: &DirectExecutedPass) -> String {
    format!(
        "Test Suite '{stem}.xctest' started at direct.\n{}\n{}\n{}Test Suite '{stem}.xctest' {} at direct.\n",
        String::from_utf8_lossy(&pass.output.stdout),
        String::from_utf8_lossy(&pass.output.stderr),
        pass.extra_log,
        if pass.succeeded { "passed" } else { "failed" }
    )
}

/// Execute all planned Direct Engine `.xctest` and Swift Testing (`@Test`) slices for a test
/// run. A bundle that uses Swift Testing runs it in its own pass with an event stream under
/// `run_dir` whenever XCLoom has a runner for its platform, so the result parser reads
/// structured events instead of scraping text.
pub(crate) fn run_direct_bundles_for_test_suite(
    built: &MacosDirectTestBuildResult,
    args: &TestArgs,
    sim_udid: Option<&str>,
    fw_path_val: &str,
    lib_path_val: &str,
    untrusted_env: Option<&HashMap<String, String>>,
    run_dir: &mut TestRunDir,
) -> Result<DirectSuiteRun> {
    let pass_ctx = DirectTestPassContext {
        built,
        sim_udid,
        fw_path: fw_path_val,
        lib_path: lib_path_val,
        untrusted_env,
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
        host_launch: None,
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
        let (run_xctest, xctest_run_ids, xctest_skip_ids, st_filters) = match plan {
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
                (run_xct, xct_run, xct_skip, st_run)
            }
            DirectBundleFilterPlan::Filtered {
                xctest_spec,
                swift_testing_filters,
                diagnostic,
            } => {
                note(&mut run, diagnostic);
                let xct_tokens: Option<Vec<String>> = xctest_spec.map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(str::to_string)
                        .collect()
                });
                // Match real Xcode 27.2: CLI `--filter` / `--only-testing` overrides
                // `<SelectedTests>` allowlists, while scheme/plan `<SkippedTests>` remain active.
                let xct_skip = (!bundle_xct_skips.is_empty()).then_some(bundle_xct_skips);
                let st = (!swift_testing_filters.is_empty()).then_some(swift_testing_filters);
                (xct_tokens.is_some(), xct_tokens, xct_skip, st)
            }
        };
        let mut installed_bid: Option<String> = None;
        let mut bundle_matched_any = false;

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
                crate::devux::test_reporting::run_test_process,
            )?;
            if pass.passed + pass.failed + pass.skipped > 0 {
                bundle_matched_any = true;
            }
            if !pass.succeeded {
                run.all_ok = false;
            }
            run.console
                .push_str(&bundle_scoped_output(&meta.stem, &pass));
        }

        if let Some(filters) = st_filters {
            let stream = run_dir.event_stream_path(&meta.stem);
            let Some(pass) = pass_ctx.run_swift_testing_pass(
                &DirectSwiftTestingPassRequest {
                    bundle,
                    stem: &meta.stem,
                    filters: &filters,
                    skips: &bundle_st_skips,
                    event_stream_path: Some(&stream),
                },
                &mut installed_bid,
                &mut run.host_launch,
                crate::devux::test_reporting::run_test_process,
            )?
            else {
                run.swift_testing_without_stream = true;
                continue;
            };
            // A clean filter zero-match is handled by the shared zero-test check in
            // `execute_test_with_extras`; never suppress crashes or fatal launch failures.
            let no_match = !pass.crashed_or_fatal
                && pass.is_swift_testing_no_match
                && (!filters.is_empty() || !bundle_st_skips.is_empty());
            if !no_match {
                if pass.passed + pass.failed + pass.skipped > 0 {
                    bundle_matched_any = true;
                }
                if !pass.succeeded {
                    run.all_ok = false;
                }
                run.console
                    .push_str(&bundle_scoped_output(&meta.stem, &pass));
                run.event_streams.push((stream, meta.target_name.clone()));
            }
        }

        if bundle.selection_is_allowlist
            && effective_filters.is_empty()
            && args.swift_testing_filter_ids.is_empty()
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
