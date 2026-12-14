//! Multi-pass test execution orchestration: `--affected`, `--only-failed`, `--retry-flakes`,
//! slim-suspect stock reruns, and durable test history persistence.

use super::filters::{
    combined_user_filter_raws, format_user_filter_display, has_user_filters,
    intersect_affected_and_user_filters_slice, intersect_only_failed_and_user_filters_slice,
    recorded_test_ids, resolve_user_filters, split_user_filter_slice, zero_tests_selected_message,
};
use super::git_affected::compute_affected_for_args;
use super::report::apply_slim_suspect_report;
use super::{resolve_test_cache_base, test_dry_run, test_level_diagnostic, validate_retry_flakes};
use crate::devux::{StructuredTestReport, TestArgs, TestFailureEntry};
use crate::output::CliError;
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_core::test_results::{ReportCompleteness, TestRunArtifacts, TestRunDir};
use xcloom_direct::{normalize_test_identifier, AffectedTestsMode};
use xcloom_worker::test_flakes::{
    check_configuration_retries, missing_requested_test_ids, run_with_flake_retries,
    select_failed_with_configurations, FlakeRetryOptions, FlakeRunReport, TestPassResult,
};

/// xcodebuild's own error for an `-only-testing:` target that is not in the scheme or test plan.
pub(super) fn runner_reported_unknown_test_target(rep: &StructuredTestReport) -> bool {
    rep.diagnostics
        .iter()
        .any(|d| d.severity == "error" && d.message.contains("a member of the specified test plan"))
}

/// Record per-test failure entries across retry passes without letting a bare crash/retry pass
/// erase an earlier pass's `file:line` assertion diagnostic.
pub(crate) fn record_pass_failures(
    accumulated: &mut BTreeMap<String, TestFailureEntry>,
    failures: &[TestFailureEntry],
) {
    for entry in failures {
        let key = normalize_test_identifier(&entry.test_case);
        if key.is_empty() {
            continue;
        }
        let mut normalized_entry = entry.clone();
        normalized_entry.test_case = key.clone();
        match accumulated.get_mut(&key) {
            Some(existing) => {
                let prefer_new = (normalized_entry.file.is_some() && existing.file.is_none())
                    || (normalized_entry.file.is_some() == existing.file.is_some()
                        && !normalized_entry.message.trim().is_empty());
                if prefer_new {
                    *existing = normalized_entry;
                }
            }
            None => {
                accumulated.insert(key, normalized_entry);
            }
        }
    }
}

/// Reconcile accumulated per-test `TestFailureEntry` diagnostics with the final `FlakeRunReport`
/// so flakes that passed on retry are cleared while persistently failing tests retain earlier
/// `file:line` diagnostics even if the final retry attempt crashed before printing an assertion.
pub(crate) fn merge_retry_failures(
    accumulated: &BTreeMap<String, TestFailureEntry>,
    flake_report: &FlakeRunReport,
    latest_failures: &[TestFailureEntry],
) -> Vec<TestFailureEntry> {
    if flake_report.failed_tests.is_empty() {
        return if flake_report.overall_ok {
            Vec::new()
        } else {
            latest_failures.to_vec()
        };
    }

    let mut out = Vec::with_capacity(flake_report.failed_tests.len());
    for failed_id in &flake_report.failed_tests {
        let norm_failed = normalize_test_identifier(failed_id);
        let matched = accumulated
            .get(&norm_failed)
            .or_else(|| accumulated.get(failed_id))
            .or_else(|| {
                accumulated
                    .iter()
                    .find(|(k, _)| {
                        norm_failed.ends_with(&format!("/{k}"))
                            || k.ends_with(&format!("/{norm_failed}"))
                    })
                    .map(|(_, v)| v)
            });
        if let Some(entry) = matched {
            let mut preserved = entry.clone();
            preserved.test_case = failed_id.clone();
            out.push(preserved);
        } else {
            let fallback_msg = flake_report
                .outcomes
                .iter()
                .find(|o| o.test_id == *failed_id)
                .and_then(|o| o.last_failure_message.clone())
                .unwrap_or_else(|| format!("test '{failed_id}' failed"));
            out.push(TestFailureEntry {
                test_case: failed_id.clone(),
                file: None,
                line: None,
                message: fallback_msg,
                label: None,
            });
        }
    }
    out
}

/// What an earlier `--retry-flakes` pass reported that a later, passing retry must not erase.
/// A retry reruns only the tests that failed, so tests an earlier pass never reported stay
/// unreported, and an app crash in an earlier pass stays in the report.
#[derive(Default)]
pub(crate) struct EarlierPassProblems {
    // Only the first pass covers the whole selection. Known issues count as passes.
    initial: Option<ReportCompleteness>,
    artifacts: BTreeMap<u32, TestRunArtifacts>,
    retained_runs: Vec<TestRunDir>,
    incomplete: Option<ReportCompleteness>,
    crashes: Vec<xcloom_sim::telemetry::SymbolicatedCrashSummary>,
}

impl EarlierPassProblems {
    /// Record a pass that is not the last one.
    pub(crate) fn record(&mut self, attempt: u32, pass: StructuredTestReport) {
        let mut c = pass.completeness;
        if let Some(files) = c.artifacts.take() {
            self.artifacts.insert(attempt, files);
        }
        self.retained_runs.extend(pass.retained_runs);
        if self.incomplete.is_none() && c.is_incomplete() {
            self.incomplete = Some(c.clone());
        }
        self.initial.get_or_insert(c);
        self.crashes.extend(pass.crashes);
    }

    /// Fold the recorded problems into the report built from the last pass.
    pub(crate) fn carry_into(mut self, last: &mut StructuredTestReport) {
        last.previous_attempt_artifacts = self.artifacts;
        self.retained_runs.append(&mut last.retained_runs);
        last.retained_runs = self.retained_runs;
        if let Some(initial) = self.initial {
            last.completeness.expected = initial.expected;
            last.completeness.expected_failures = initial.expected_failures;
            last.completeness.configuration_results = initial.configuration_results;
        }
        if let Some(earlier) = self.incomplete {
            for id in earlier.missing_tests {
                if !last.completeness.missing_tests.contains(&id) {
                    last.completeness.missing_tests.push(id);
                }
            }
            if !last.completeness.is_incomplete() {
                let reason = format!(
                    "an earlier pass was incomplete and retries rerun only failed tests: {}",
                    earlier.report_incomplete.unwrap_or_default()
                );
                let artifacts = last.completeness.artifacts.take();
                crate::devux::test_reporting::mark_unverifiable(last, reason, artifacts);
            }
        }
        let mut crashes = self.crashes;
        crashes.append(&mut last.crashes);
        last.crashes = crashes;
    }
}

/// Outcome of `execute_test_with_extras` supporting dry-run plans, affected target filtering,
/// `--only-failed` history loading, honest `--retry-flakes`, and history persistence.
pub(crate) async fn execute_test_with_extras(args: &TestArgs) -> Result<StructuredTestReport> {
    validate_retry_flakes(args.retry_flakes)?;
    let affected = args.affected.is_some() || args.affected_worktree;
    if affected && args.only_failed {
        return Err(CliError::err(
            "usage_error",
            "Choose affected tests or --only-failed. Run them separately to verify both.",
        ));
    }

    let mut effective = args.clone();
    effective.untrusted_pr |= xcloom_core::config::is_untrusted_pr_env();
    let args = &effective;
    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(
        crate::project_detect::resolve_repo_dir(&args.repo)?,
    );
    let config = XCLoomRepoConfig::with_workspace_root_override(
        XCLoomRepoConfig::load_optional_with_policy(&repo_real, args.untrusted_pr)?,
        args.workspace_root.as_deref(),
    )?;
    let vcfg = config.as_ref();
    crate::project_detect::require_local_project(&repo_real, vcfg, "test")?;
    let mut layout = crate::devux::test_direct_helpers::detect_local_test_project_layout(
        &repo_real, vcfg, args,
    )?;
    let affected_report = if affected {
        Some(compute_affected_for_args(
            &repo_real,
            args,
            vcfg,
            &mut layout,
        )?)
    } else {
        // A generator may replace a standalone package with an Xcode project, changing
        // the default platform and therefore the history key.
        if !args.dry_run && !args.only_failed {
            layout.prepare(&repo_real, args, vcfg)?;
        }
        None
    };
    let platform = layout.platform;
    // Bind the scheme once, after generation. Preflight, retries and the test
    // history must all see the selection made for this platform.
    if !layout.standalone_spm && args.scheme.trim().is_empty() {
        effective.scheme = args
            .requested_scheme(vcfg)
            .map(str::to_owned)
            .or_else(|| affected_report.as_ref()?.scheme.clone())
            .or_else(|| {
                xcloom_worker::scheme_discovery::shared_test_scheme(
                    &repo_real,
                    layout.project_rel.as_deref()?,
                    platform,
                )
            })
            .unwrap_or_default();
    }
    let args = &effective;
    let history_id = xcloom_worker::test_flakes::test_history_id(
        &repo_real,
        platform,
        vcfg,
        args.requested_scheme(vcfg),
        args.requested_configuration(vcfg).as_deref(),
        args.work_dir.as_deref(),
    )?;
    let cache_base = resolve_test_cache_base();

    let (only_failed_ids, mut pending) = if args.only_failed {
        let (ids, failed) = select_failed_with_configurations(&cache_base, &history_id)
            .map_err(|e| CliError::err("no_prior_failures", format!("{e:#}")))?;
        (Some(ids), failed)
    } else {
        (None, Default::default())
    };

    // Determine initial target/test filters from `--only-failed`, `--affected`, `--filter`, and
    // `--only-testing`. When both `--affected` and `--filter`/`--only-testing` (or `--only-failed`
    // and user filters) are provided, intersect them instead of silently dropping user filters.
    let user_filter_raws = combined_user_filter_raws(args);
    let strict_only_testing_set: BTreeSet<String> = split_user_filter_slice(&args.only_testing)
        .into_iter()
        .collect();
    let user_has_filters = has_user_filters(&user_filter_raws);
    let selected = affected_report
        .as_ref()
        .filter(|sel| sel.report.mode == AffectedTestsMode::Selected);
    let affected_is_selected = selected.is_some();
    let mut initial_filters = if let Some(ref failed_ids) = only_failed_ids {
        let intersected =
            intersect_only_failed_and_user_filters_slice(failed_ids, &user_filter_raws);
        if intersected.is_empty() && user_has_filters {
            return Err(CliError::err(
                "no_prior_failures",
                format!(
                    "none of the prior failed tests ({}) matched `--filter {}`",
                    failed_ids.join(", "),
                    format_user_filter_display(&user_filter_raws)
                ),
            ));
        }
        pending
            .required
            .retain(|id, _| intersected.contains(&normalize_test_identifier(id)));
        intersected
    } else if let Some(sel) = selected {
        intersect_affected_and_user_filters_slice(
            &sel.report.affected_targets,
            &sel.report.all_test_targets,
            &user_filter_raws,
        )
    } else {
        split_user_filter_slice(&user_filter_raws)
    };

    // Plain `--filter` tokens that match exactly one recorded test (a bare method name, an id
    // without its target, a truncated name) run that test.
    let recorded_ids = std::cell::LazyCell::new(|| recorded_test_ids(&cache_base, &history_id));
    let mut filter_notes: Vec<String> = Vec::new();
    if only_failed_ids.is_none() && user_has_filters && !affected_is_selected {
        let (resolved, notes) = resolve_user_filters(&initial_filters, &recorded_ids);
        initial_filters = resolved;
        filter_notes = notes;
        if !args.json {
            for note in &filter_notes {
                eprintln!("xcloom test: note: {note}");
            }
        }
    }

    // An empty target intersection must never expand to an unfiltered dry-run plan.
    if initial_filters.is_empty()
        && let Some(sel) = selected
    {
        let reason = if sel.nothing_runnable() {
            "No affected test target belongs to this run. Check affected_tests.not_in_scheme."
        } else if sel.report.changed_files_analyzed == 0 {
            "No changed files were analyzed. Check the Git range and working tree."
        } else if sel.report.all_test_targets.is_empty() {
            "No test targets were found for this run. Check the selected scheme or package."
        } else if sel.report.affected_targets.is_empty() {
            "No affected tests selected. Pass --allow-empty to exit 0 on non-code changes, or remove affected selection to run the full suite."
        } else {
            "No affected test matched the requested filters. Check the filters or run without affected selection."
        };
        let empty_allowable = !sel.nothing_runnable()
            && (sel.report.changed_files_analyzed == 0
                || (!sel.report.all_test_targets.is_empty()
                    && sel.report.affected_targets.is_empty()));
        let allow_ok = args.dry_run || (args.allow_empty && empty_allowable);
        let mut diagnostics = vec![test_level_diagnostic(
            if allow_ok { "warning" } else { "error" },
            reason.to_string(),
        )];
        diagnostics.extend(
            sel.warnings()
                .into_iter()
                .map(|w| test_level_diagnostic("warning", w)),
        );
        return Ok(StructuredTestReport {
            ok: allow_ok,
            runner: "affected-skip".to_string(),
            platform: Some(platform.as_str().to_string()),
            engine: Some("affected".to_string()),
            dry_run: args.dry_run,
            affected_tests: affected_report,
            diagnostics,
            ..Default::default()
        });
    }

    // Dry runs and the first execution must use the same target boundaries.
    let filter_specs = |filters: &[String], initial: bool| {
        filters
            .iter()
            .map(|id| {
                let raw = normalize_test_identifier(id);
                let strict_target_prefix = initial
                    && (strict_only_testing_set.contains(&raw)
                        || (affected_is_selected && only_failed_ids.is_none()));
                xcloom_direct::DirectTestFilterSpec {
                    raw,
                    strict_target_prefix,
                }
            })
            .collect::<Vec<_>>()
    };
    if args.dry_run {
        let initial_filter_specs = filter_specs(&initial_filters, true);
        return test_dry_run::plan_local_test_dry_run(
            args,
            &repo_real,
            vcfg,
            layout,
            initial_filters,
            &initial_filter_specs,
            affected_report,
        );
    }

    // Validate the failure selection before running any generator. A changed platform
    // invalidates that selection; never apply another platform's history.
    if args.only_failed && layout.prepare(&repo_real, args, vcfg)? && layout.platform != platform {
        return Err(CliError::err(
            "no_prior_failures",
            "Generation changed the test platform. Repeat with the intended --platform.",
        ));
    }
    let retry_opts = FlakeRetryOptions {
        max_retries: args.retry_flakes,
        initial_tests: initial_filters.clone(),
    };

    let mut latest_raw_report: Option<StructuredTestReport> = None;
    let mut earlier_problems = EarlierPassProblems::default();
    let mut accumulated_failures: BTreeMap<String, TestFailureEntry> = BTreeMap::new();
    let mut known_swift_testing_ids: BTreeSet<String> = BTreeSet::new();
    let mut attempt_idx: u32 = 0;

    let mut execute_pass = |pass: &TestArgs| {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(
                crate::devux::execute_test_suite_single_pass(pass, &repo_real, vcfg, &mut layout),
            )
        })
    };
    let mut pass1_missing_only_failed: Vec<String> = Vec::new();
    let mut run_one_pass = |pass_filters: &[String]| -> Result<TestPassResult> {
        attempt_idx += 1;
        let mut pass_args = args.clone();
        pass_args.extra_filters = pass_filters.to_vec();
        pass_args.extra_filter_specs = filter_specs(pass_filters, attempt_idx == 1);
        pass_args.swift_testing_filter_ids = known_swift_testing_ids.clone();
        if !pass_filters.is_empty() {
            pass_args.filter = pass_filters.to_vec();
            pass_args.only_testing.clear();
        }
        let pass_rep = execute_pass(&pass_args)?;
        record_pass_failures(&mut accumulated_failures, &pass_rep.failures);
        known_swift_testing_ids.extend(pass_rep.swift_testing_ids.iter().cloned());
        let mut pass_result = pass_rep.pass_result.clone().unwrap_or_else(|| {
            TestPassResult::from_failures(
                pass_rep.ok,
                pass_rep.duration_secs * 1000.0,
                pass_rep
                    .failures
                    .iter()
                    .map(|f| (normalize_test_identifier(&f.test_case), f.message.clone())),
            )
        });
        let _ = check_configuration_retries(
            &mut pending,
            &mut pass_result,
            &pass_rep.completeness,
            attempt_idx,
            pass_filters,
        );
        if attempt_idx == 1
            && only_failed_ids.is_some()
            && !pass_result.ok
            && (!pass_result.passed_tests.is_empty()
                || !pass_result.failed_tests.is_empty()
                || !pass_result.skipped_tests.is_empty())
        {
            pass1_missing_only_failed = missing_requested_test_ids(pass_filters, &pass_result)
                .into_iter()
                .filter(|id| !pending.required.contains_key(id))
                .collect();
        }
        if let Some(previous) = latest_raw_report.replace(pass_rep) {
            earlier_problems.record(attempt_idx - 1, previous);
        }
        Ok(pass_result)
    };

    let mut flake_report = run_with_flake_retries(&retry_opts, &mut run_one_pass)?;

    let mut final_rep = latest_raw_report.context("test runner returned no pass report")?;
    let mut unresolved_reasons = Vec::new();
    if let Some(reason) = pending.unresolved_reason() {
        unresolved_reasons.push(reason);
    }
    if !pass1_missing_only_failed.is_empty() {
        unresolved_reasons.push(format!(
            "{} requested by --only-failed reported no outcome before the run stopped",
            pass1_missing_only_failed.join(", ")
        ));
    }
    let unresolved = (!unresolved_reasons.is_empty()).then(|| unresolved_reasons.join("\n"));
    pending.finish(&mut flake_report);
    if let Some(reason) = unresolved {
        flake_report.overall_ok = false;
        flake_report.clean_pass = false;
        if flake_report.failed_tests.is_empty() {
            flake_report.unattributed_failure_reason = Some(reason.clone());
        }
        let artifacts = final_rep.completeness.artifacts.take();
        crate::devux::test_reporting::mark_unverifiable(&mut final_rep, reason, artifacts);
    }
    final_rep.platform = Some(platform.as_str().to_string());
    earlier_problems.carry_into(&mut final_rep);
    final_rep.ok = flake_report.overall_ok
        && final_rep.crashes.is_empty()
        && final_rep.simulator_ok(args.shutdown_after)
        && !final_rep.completeness.is_incomplete();
    final_rep.flaky = flake_report.flaky_count;
    if attempt_idx > 1 {
        final_rep.passed = flake_report.passed_count;
        final_rep.failed = flake_report.failed_count;
        final_rep.skipped = flake_report.skipped_count;
        final_rep.executed = flake_report.outcomes.len();
        final_rep.duration_secs = flake_report.total_duration_ms / 1000.0;
        final_rep.duration_seconds = final_rep.duration_secs;
        final_rep.failures =
            merge_retry_failures(&accumulated_failures, &flake_report, &final_rep.failures);
    }

    // An explicit selection (`--filter`, `--only-failed`) that ran no test fails the run with
    // the same message for every engine, unless the run failed for another reason (a build
    // error) first. Such a run is not recorded, so it cannot erase the last real run's results.
    let explicit_selection = user_has_filters || only_failed_ids.is_some() || affected;
    let ran_nothing = flake_report.outcomes.is_empty();
    let selection_matched_nothing = explicit_selection
        && ran_nothing
        && (final_rep.ok || runner_reported_unknown_test_target(&final_rep));
    if selection_matched_nothing {
        let selection = if affected && !user_has_filters {
            "affected test selection".to_string()
        } else if !user_has_filters {
            format!("`--only-failed` ({})", initial_filters.join(", "))
        } else {
            format!(
                "`--filter {}`",
                format_user_filter_display(&user_filter_raws)
            )
        };
        let msg = match &final_rep.suggested_test_id {
            Some(id) => format!("The selection matched 0 tests. Xcode lists {id}. Keep the backticks when copying the ID."),
            None => zero_tests_selected_message(&selection, &initial_filters, &recorded_ids),
        };
        final_rep.ok = false;
        flake_report.overall_ok = false;
        flake_report.clean_pass = false;
        flake_report.unattributed_failure_reason = Some(msg.clone());
        final_rep
            .diagnostics
            .insert(0, test_level_diagnostic("error", msg));
    } else if !ran_nothing
        && let Some(warning) = flake_report.persist_history(
            &cache_base,
            &history_id,
            initial_filters.is_empty() && args.extra_filters.is_empty(),
        )
    {
        if !args.json {
            eprintln!("xcloom test: warning: {}", warning.message());
        }
        filter_notes.push(warning.message().into());
    }
    if let Some(ref sel) = affected_report {
        filter_notes.extend(sel.warnings());
    }
    final_rep.diagnostics.extend(
        filter_notes
            .into_iter()
            .map(|note| test_level_diagnostic("warning", note)),
    );
    final_rep.selected_filters = initial_filters;
    final_rep.affected_tests = affected_report;

    let rerun_failed_stock =
        args.rerun_failed_stock || xcloom_sim::rerun_failed_stock_env_enabled();
    let ran_in_slim_mode = report_ran_in_slim_mode(&final_rep);
    let pass1_sim = final_rep.simulator.clone();
    let mut stock_sim_identity: Option<String> = None;
    if let Some(mut suspect) = xcloom_sim::run_with_slim_suspect_stock_rerun(
        rerun_failed_stock,
        ran_in_slim_mode,
        &flake_report.failed_tests,
        |failed_ids| {
            let stock_args = build_stock_rerun_args(
                args,
                pass1_sim.as_ref(),
                failed_ids,
                &known_swift_testing_ids,
            );
            let stock_rep = execute_pass(&stock_args)?;
            stock_sim_identity = stock_rep.simulator.as_ref().map(format_simulator_identity);
            let (passed, failed) = if let Some(ref pr) = stock_rep.pass_result {
                (pr.passed_tests.clone(), pr.failed_tests.clone())
            } else {
                let failed: Vec<String> = stock_rep
                    .failures
                    .iter()
                    .map(|f| normalize_test_identifier(&f.test_case))
                    .collect();
                (Vec::new(), failed)
            };
            Ok((passed, failed, stock_rep.ok))
        },
    ) {
        suspect.stock_simulator = stock_sim_identity;
        apply_slim_suspect_report(&mut final_rep, suspect);
    }

    final_rep.flake_report = Some(flake_report);
    if args.upload && !args.dry_run {
        let uploaded = crate::cloud_cli::upload_build_test_summary(
            args.url.as_deref(),
            args.build_id.as_deref(),
            &final_rep,
        )
        .await?;
        final_rep.cloud_upload = Some(uploaded);
    }
    Ok(final_rep)
}

/// Returns `true` only when the completed simulator test pass actually ran with daemons disabled
/// (rather than `--stock`, `XCLOOM_SIM_NO_SLIM=1`, a truncated all-categories plan, or a host
/// `sim-boot --stock` escalation).
pub(super) fn report_ran_in_slim_mode(rep: &StructuredTestReport) -> bool {
    if rep.simulator.is_none() {
        return false;
    }
    if let Some(ref plan) = rep.slim_plan {
        return plan.disabled_daemon_count > 0;
    }
    rep.simulator.as_ref().is_some_and(|s| s.slim)
}

pub(super) fn format_simulator_identity(sim: &crate::devux::TestSimulatorReport) -> String {
    let name = sim
        .device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let runtime = sim
        .runtime
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (name, runtime) {
        (Some(n), Some(rt)) => format!("{n} ({rt}, {})", sim.udid),
        (Some(n), None) => format!("{n} ({})", sim.udid),
        (None, Some(rt)) => format!("{} ({rt})", sim.udid),
        (None, None) => sim.udid.clone(),
    }
}

fn family_query_for_device_name(name: &str) -> String {
    let low = name.trim().to_ascii_lowercase();
    if low.contains("duo") {
        "iphone-duo".to_string()
    } else if low.contains("ipad") {
        "ipad".to_string()
    } else if low.contains("iphone se") {
        "iphone-se".to_string()
    } else if low.contains("iphone") && low.contains("pro") {
        "iphone-pro".to_string()
    } else if low.contains("iphone") {
        "iphone".to_string()
    } else {
        name.trim().to_string()
    }
}

/// Build the pass-2 stock rerun `TestArgs`: clears any caller-supplied slim `--udid` /
/// `--lease-token`, skips pre-existing warm caller leases, preserves the pass-1 simulator's
/// device model/family and OS runtime, and forces `stock = true`, `keep_sim = false`, and
/// `shutdown_after = true` so pass 2 leases a clean Shutdown simulator, runs stock, and shuts it
/// down without colliding with or shutting down any simulator the caller already held.
pub(super) fn build_stock_rerun_args(
    args: &TestArgs,
    pass1_sim: Option<&crate::devux::TestSimulatorReport>,
    failed_ids: &[String],
    known_swift_testing_ids: &BTreeSet<String>,
) -> TestArgs {
    let mut stock_args = args.clone();
    stock_args.stock = true;
    stock_args.rerun_failed_stock = false;
    stock_args.retry_flakes = 0;
    stock_args.udid.clear();
    stock_args.lease_token = None;
    stock_args.keep_sim = false;
    stock_args.shutdown_after = true;
    stock_args.skip_warm_caller_lease = true;
    if let Some(sim) = pass1_sim {
        if stock_args
            .device_type
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
            && let Some(name) = sim
                .device_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            // When pass 1 shut down its simulator, match its exact model; when pass 1 left its
            // simulator booted (--keep-sim or caller-owned --udid), match the same device family
            // so pass 2 does not collide with the still-booted slim instance or drift to another
            // device family (e.g. iPad/Duo -> iPhone).
            stock_args.device_type = Some(if sim.shut_down {
                name.to_string()
            } else {
                family_query_for_device_name(name)
            });
        }
        if stock_args
            .runtime
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
            && let Some(rt) = sim
                .runtime
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            stock_args.runtime = Some(rt.to_string());
        }
    }
    stock_args.extra_filters = failed_ids.to_vec();
    stock_args.extra_filter_specs = failed_ids
        .iter()
        .map(|raw| xcloom_direct::DirectTestFilterSpec::filter(normalize_test_identifier(raw)))
        .collect();
    stock_args.swift_testing_filter_ids = known_swift_testing_ids.clone();
    stock_args.filter = failed_ids.to_vec();
    stock_args.only_testing.clear();
    stock_args
}
