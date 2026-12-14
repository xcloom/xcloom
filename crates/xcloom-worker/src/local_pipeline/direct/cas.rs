//! Stage snapshot hydration, remote Direct-CAS prefetch/push, host outbox staging,
//! build trace persistence, and cache-explain enrichment for `run_local_direct_branch`.

use super::{post_build_cas_copies, PreparedDirectInputs};
use crate::local_pipeline::cas_push_overlap::{PendingCasPush, CAS_PUSH_MODE_SYNC};
use crate::local_pipeline::options::compute_direct_build_scope_plan;
use crate::local_pipeline::remote_cas_fallback;
use crate::local_pipeline::report::{
    build_direct_cache_explain, build_direct_cache_setup_and_report,
};
use crate::local_pipeline::spm_resolve::publish_direct_source_packages_if_present;
use crate::local_pipeline::stage_hooks::{CasOutboxRequest, LocalStageHooks};
use crate::local_pipeline::trace_store;
use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use xcloom_cas::{
    DirectCasManifestEntry, DirectCasPushRequest, DirectCasScopePlan, DirectCasSyncStats,
    DirectRemoteCasClient, SpmAttributionContext,
};
use xcloom_direct::MacosDirectBuildOptions;

/// Measured pre-staged snapshot hydration stats passed into Direct Engine (see `stage_hooks`).
#[derive(Debug, Clone, Default)]
pub struct DirectStageHydrationSummary {
    pub stage_hydrate_ms: u64,
    pub stage_cas_hits: usize,
    pub stage_spm_hit: bool,
    pub cas_complete: bool,
    pub hydrated_cas_keys: BTreeSet<(String, String)>,
    pub missing_cas_keys: Vec<(String, String)>,
}

/// Attach the build's `perf_audit` record: the engine's `pcm` and `swift` sections plus, when a
/// remote CAS or host outbox was in use, this run's measured `cas` timings from `out`.
pub(in crate::local_pipeline) fn attach_direct_perf_audit(
    out: &mut Value,
    res: &xcloom_direct::MacosDirectBuildResult,
    cas_synced: bool,
) {
    let mut audit = res.perf_audit.clone();
    if cas_synced {
        audit.cas = Some(xcloom_direct::perf_audit::PerfAuditCas {
            pull_ms: out["remote_cas_pull_ms"].as_u64(),
            push_mode: out["cas_push_mode"].as_str().map(String::from),
            push_ms: out["remote_cas_push_ms"].as_u64(),
        });
    }
    audit.finalize();
    out["perf_audit"] = serde_json::to_value(&audit).unwrap_or(Value::Null);
}

pub(in crate::local_pipeline) fn attach_host_stage_and_outbox_fields(
    out: &mut Value,
    stage_summary: Option<&DirectStageHydrationSummary>,
    cas_push_mode: Option<&str>,
    host_outbox_staged: Option<usize>,
    host_outbox_ms: Option<u64>,
) {
    if let Some(ss) = stage_summary {
        out["stage_hydrate_ms"] = json!(ss.stage_hydrate_ms);
        out["stage_cas_hits"] = json!(ss.stage_cas_hits);
        out["stage_spm_hit"] = json!(ss.stage_spm_hit);
    }
    if let Some(mode) = cas_push_mode {
        out["cas_push_mode"] = json!(mode);
    }
    if let Some(staged) = host_outbox_staged {
        out["host_outbox_staged"] = json!(staged);
    }
    if let Some(ms) = host_outbox_ms {
        out["host_outbox_ms"] = json!(ms);
    }
}

/// `remote_cas_fallback` (the one-line note) and the same line in `warnings`, when the build
/// went on without the remote cache.
pub(super) fn attach_remote_cas_fallback(out: &mut Value, note: Option<&str>) {
    let Some(note) = note else {
        return;
    };
    out["remote_cas_fallback"] = json!(note);
    match out["warnings"].as_array_mut() {
        Some(w) => w.push(json!(note)),
        None => out["warnings"] = json!([note]),
    }
}

/// Wait for the post-build remote CAS push; a failed push becomes a build warning.
/// Returns `(stats, wait_ms)` where `wait_ms` is the non-overlapped caller wait duration.
pub(super) async fn wait_for_cas_push(
    push: PendingCasPush,
    warnings: &mut Vec<String>,
) -> (DirectCasSyncStats, u64) {
    let settled = push.settle().await;
    if let Some(warn_msg) = settled.warning {
        eprintln!("{warn_msg}");
        warnings.push(warn_msg);
    }
    (settled.stats, settled.wait_ms)
}

/// Whether a build with `security` is allowed to read/write shared `<cache_base>/cache-explain/`
/// ledgers.
pub(crate) fn should_persist_cache_explain_ledger(
    security: crate::JobSecurityCapabilities,
) -> bool {
    !security.untrusted_source()
}

struct DirectExplainBlockingInput<'a> {
    cache_base: &'a Path,
    worktree: &'a Path,
    breakdowns: &'a [xcloom_direct::direct_macos::ActionKeyBreakdown],
    total_misses: u64,
    truncated_count: u64,
    ledger_access: crate::cache_explain::DirectLedgerAccess,
}

/// Offload blocking Direct action ledger locking, reads, and synced writes onto Tokio's blocking
/// pool so async runtime worker threads never block on filesystem I/O.
async fn enrich_direct_cache_explain_blocking(
    inp: DirectExplainBlockingInput<'_>,
    mut cache_report: Value,
    mut cache_explain: Option<Value>,
) -> (Value, Option<Value>) {
    if inp.breakdowns.is_empty() && inp.truncated_count == 0 {
        return (cache_report, cache_explain);
    }
    let cache_base = inp.cache_base.to_path_buf();
    let worktree = inp.worktree.to_path_buf();
    let breakdowns = inp.breakdowns.to_vec();
    let total_misses = inp.total_misses;
    let truncated_count = inp.truncated_count;
    let ledger_access = inp.ledger_access;
    let fallback_report = cache_report.clone();
    let fallback_explain = cache_explain.clone();
    tokio::task::spawn_blocking(move || {
        crate::cache_explain::enrich_direct_cache_report_and_explain_with_input(
            &crate::cache_explain::DirectCacheExplainInput {
                cache_base: &cache_base,
                worktree: &worktree,
                breakdowns: &breakdowns,
                total_misses,
                truncated_count,
                ledger_access,
            },
            &mut cache_report,
            cache_explain.as_mut(),
        );
        (cache_report, cache_explain)
    })
    .await
    .unwrap_or((fallback_report, fallback_explain))
}

pub(super) struct DirectCasHydrationState {
    pub(super) remote_cas_client: Option<DirectRemoteCasClient>,
    pub(super) remote_cas_flush_timeout: Option<Duration>,
    pub(super) remote_cas_fallback: Option<String>,
    pub(super) remote_cas_used: bool,
    pub(super) stage_hooks: Option<Arc<dyn LocalStageHooks>>,
    pub(super) has_cas_outbox: bool,
    pub(super) stage_summary: Option<DirectStageHydrationSummary>,
    pub(super) hydrated_in_branch: bool,
    pub(super) pull_stats: DirectCasSyncStats,
    pub(super) pulled_in_branch: bool,
    pub(super) prior_remote_entries: BTreeMap<(String, String), DirectCasManifestEntry>,
    pub(super) remote_scope_plan: Option<DirectCasScopePlan>,
}

pub(super) async fn hydrate_stage_and_prefetch_remote_cas(
    prep: &mut PreparedDirectInputs<'_>,
    direct_opts: &mut MacosDirectBuildOptions,
) -> Result<DirectCasHydrationState> {
    let opts = prep.ctx.opts;
    let remote_cas_flush_timeout = prep
        .remote_cas_cfg
        .as_ref()
        .and_then(|c| c.background_push_flush_ms)
        .map(Duration::from_millis);
    let mut remote_cas_client = match prep.remote_cas_cfg {
        Some(ref cfg) => Some(DirectRemoteCasClient::new(cfg.clone())?),
        None => None,
    };
    let mut remote_cas_fallback: Option<String> = None;
    let remote_cas_used = remote_cas_client.is_some();
    let stage_hooks = opts.stage_hooks.clone();
    let has_cas_outbox = stage_hooks.as_ref().is_some_and(|h| h.has_cas_outbox());

    // If a pre-staged snapshot is configured and was not already hydrated by the remote worker
    // overlap phase, hydrate pre-staged SPM + Direct-CAS blobs locally via APFS `clonefile(2)`
    // BEFORE consulting network `cas_prefetch`.
    let mut stage_summary = prep.ctx.stage_hydration_summary.take();
    let mut hydrated_in_branch = false;
    if stage_summary.is_none()
        && let Some(ref hooks) = stage_hooks
    {
        match hooks.open_staged_snapshot() {
            Ok(Some(snapshot)) => {
                let t_sh = Instant::now();
                let spm_res = snapshot.hydrate_source_packages(
                    prep.ctx.dd_dir,
                    prep.ctx.resolved_package_path.as_deref(),
                    Some(&prep.ctx.xcode_build),
                );
                let spm_hit = match spm_res {
                    Ok(hit) => {
                        if hit {
                            let dd_sp = prep.ctx.dd_dir.join("SourcePackages");
                            if dd_sp.is_dir()
                                && !direct_opts.cloned_source_packages_dirs.contains(&dd_sp)
                            {
                                direct_opts.cloned_source_packages_dirs.push(dd_sp);
                            }
                        }
                        hit
                    }
                    Err(err) => {
                        eprintln!(
                            "xcloom: warning: host stage SPM hydration failed (falling back): {err:#}"
                        );
                        false
                    }
                };
                match snapshot.hydrate_cas(&direct_opts.cache_dir) {
                    Ok(cas_res) => {
                        let hydrated_cas_keys = cas_res.hydrated_keys.into_iter().collect();
                        hydrated_in_branch = true;
                        stage_summary = Some(DirectStageHydrationSummary {
                            stage_hydrate_ms: t_sh.elapsed().as_millis() as u64,
                            stage_cas_hits: cas_res.stage_cas_hits,
                            stage_spm_hit: spm_hit,
                            cas_complete: cas_res.cas_complete,
                            hydrated_cas_keys,
                            missing_cas_keys: cas_res.missing_keys,
                        });
                    }
                    Err(err) => {
                        eprintln!(
                            "xcloom: warning: host stage CAS hydration failed (falling back): {err:#}"
                        );
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!(
                    "xcloom: warning: host stage manifest verification failed (falling back to network): {err:#}"
                );
            }
        }
    }

    let mut pull_stats = DirectCasSyncStats::default();
    let mut pulled_in_branch = false;
    let mut prior_remote_entries: BTreeMap<(String, String), DirectCasManifestEntry> =
        BTreeMap::new();
    let mut remote_scope_plan: Option<DirectCasScopePlan> = None;

    let stage_cas_complete = stage_summary
        .as_ref()
        .is_some_and(|s| s.cas_complete && s.missing_cas_keys.is_empty());

    if let Some(prewarmed) = prep.ctx.prewarmed_cas_prefetch.take() {
        pull_stats = prewarmed.pull_stats;
        prior_remote_entries = prewarmed.prior_remote_entries;
        remote_scope_plan = Some(prewarmed.plan);
    } else if remote_cas_client.is_some() || has_cas_outbox {
        fs::create_dir_all(&direct_opts.cache_dir)?;
        let repo_bg = prep.ctx.repo_real.to_path_buf();
        let scheme_bg = prep.scheme_opt.clone();
        let cfg_bg = prep.cfg_early.clone();
        let platform_bg = prep.ctx.platform_early;
        let dev_bg = direct_opts.developer_dir.clone();
        let cas_bg = direct_opts.cache_dir.clone();
        let extra_bg = direct_opts.extra_build_settings.clone();
        let plan_res = tokio::task::spawn_blocking(move || {
            compute_direct_build_scope_plan(
                &repo_bg,
                scheme_bg.as_deref(),
                platform_bg,
                &cfg_bg,
                "project",
                dev_bg.as_deref(),
                &cas_bg,
                &extra_bg,
            )
        })
        .await
        .context("joining direct remote-cas scope probe task")?;

        if let Some(ref client) = remote_cas_client {
            let plan = plan_res?;
            if !stage_cas_complete {
                let fetch_scopes = plan.all_prefetch_scope_keys();
                let fetched = client
                    .prefetch_scopes(
                        &fetch_scopes,
                        &direct_opts.cache_dir,
                        direct_opts.global_cache_dir.as_deref(),
                    )
                    .await;
                match fetched {
                    Ok((ps, entries)) => {
                        pulled_in_branch = true;
                        pull_stats = ps;
                        prior_remote_entries = entries;
                    }
                    Err(err) => {
                        // A cluster worker's control-plane cache counts as required.
                        let required =
                            opts.remote_cas_required || opts.remote_cas_config_override.is_some();
                        remote_cas_fallback = Some(remote_cas_fallback::after_read_error(
                            required,
                            client.base_url(),
                            err,
                        )?);
                    }
                }
            }
            remote_scope_plan = Some(plan);
        } else if let Ok(plan) = plan_res {
            remote_scope_plan = Some(plan);
        }
    }

    if remote_cas_fallback.is_some() {
        // Nothing answered the reads; the push would fail the same way.
        remote_cas_client = None;
    }

    Ok(DirectCasHydrationState {
        remote_cas_client,
        remote_cas_flush_timeout,
        remote_cas_fallback,
        remote_cas_used,
        stage_hooks,
        has_cas_outbox,
        stage_summary,
        hydrated_in_branch,
        pull_stats,
        pulled_in_branch,
        prior_remote_entries,
        remote_scope_plan,
    })
}

pub(super) struct PostBuildCasInputs {
    pub(super) build_start_sys: SystemTime,
    pub(super) cas_dir_for_push: PathBuf,
    pub(super) global_cas_for_push: Option<PathBuf>,
    pub(super) sp_dirs_for_push: Vec<PathBuf>,
}

pub(super) struct PostBuildPublishState {
    pub(super) remote_push: Option<PendingCasPush>,
    pub(super) cas_push_mode: Option<&'static str>,
    pub(super) host_outbox_staged: Option<usize>,
    pub(super) host_outbox_ms: Option<u64>,
}

pub(super) async fn start_post_build_cas_and_spm_publish(
    prep: &PreparedDirectInputs<'_>,
    hydration: &mut DirectCasHydrationState,
    res: &mut xcloom_direct::MacosDirectBuildResult,
    mut cas_inputs: PostBuildCasInputs,
) -> Result<PostBuildPublishState> {
    let opts = prep.ctx.opts;
    // A staging outbox from the stage hooks is an extra local copy of the new Direct-CAS
    // objects, never a replacement for the remote push: the network push starts first and the
    // outbox copy overlaps it. `cas_push_mode` names the network push whenever one ran.
    let mut remote_push: Option<PendingCasPush> = None;
    let mut cas_push_mode: Option<&'static str> = None;
    let mut host_outbox_staged: Option<usize> = None;
    let mut host_outbox_ms: Option<u64> = None;

    let copies = post_build_cas_copies(
        opts,
        hydration
            .remote_cas_client
            .as_ref()
            .map(|c| c.is_read_only()),
        hydration.remote_scope_plan.is_some(),
        hydration.has_cas_outbox,
    );

    if copies.network_push
        && let (Some(client), Some(plan)) =
            (&hydration.remote_cas_client, &hydration.remote_scope_plan)
    {
        let dd_sp = prep.ctx.dd_dir.join("SourcePackages");
        if dd_sp.is_dir() && !cas_inputs.sp_dirs_for_push.contains(&dd_sp) {
            cas_inputs.sp_dirs_for_push.push(dd_sp);
        }
        let spm_attribution = (!plan.spm_pin_scopes.is_empty()).then(|| SpmAttributionContext {
            repo_root: prep.ctx.repo_real.to_path_buf(),
            cloned_source_packages_dirs: cas_inputs.sp_dirs_for_push,
            spm_pin_scopes: plan.spm_pin_scopes.clone(),
        });
        let push_req = DirectCasPushRequest {
            cas_dir: cas_inputs.cas_dir_for_push.clone(),
            global_cas_dir: cas_inputs.global_cas_for_push.clone(),
            global_modified_since: Some(cas_inputs.build_start_sys),
            project_scope_key: Some(plan.project_scope_key.clone()),
            package_resolved_scope_key: plan.package_resolved_scope_key.clone(),
            prior_manifest_entries: std::mem::take(&mut hydration.prior_remote_entries),
            used_global_entries: res.used_global_cas_entries.clone(),
            spm_attribution,
        };
        cas_push_mode = Some(CAS_PUSH_MODE_SYNC);
        remote_push = Some(PendingCasPush::new(
            client.base_url(),
            client.start_background_push(push_req),
            hydration.remote_cas_flush_timeout,
        ));
    }

    if let Some(hooks) = hydration.stage_hooks.take().filter(|_| copies.outbox) {
        let mut outbox_req = CasOutboxRequest::new(cas_inputs.cas_dir_for_push);
        outbox_req.global_cas_dir = cas_inputs.global_cas_for_push;
        outbox_req.global_modified_since = Some(cas_inputs.build_start_sys);
        outbox_req.used_global_entries = res.used_global_cas_entries.clone();
        if let Some(ref ss) = hydration.stage_summary {
            outbox_req.already_staged_keys = ss.hydrated_cas_keys.clone();
        }
        if let Some(ref cfg) = prep.remote_cas_cfg {
            outbox_req.build_id = cfg.build_id.clone();
            outbox_req.zstd_level = cfg.zstd_level;
        }
        if let Some(ref plan) = hydration.remote_scope_plan {
            outbox_req.project_scope_key = Some(plan.project_scope_key.clone());
            outbox_req.package_resolved_scope_key = plan.package_resolved_scope_key.clone();
            outbox_req.scope_keys = plan.all_prefetch_scope_keys();
        }
        match tokio::task::spawn_blocking(move || hooks.stage_cas_outbox(outbox_req))
            .await
            .context("joining host outbox staging task")?
        {
            Ok(staged) => {
                // Staged entries are only copied into the outbox; they are reported as
                // `host_outbox_staged`, while `remote_cas_pushed` counts the network push alone.
                cas_push_mode = Some(cas_push_mode.unwrap_or(staged.push_mode));
                host_outbox_staged = Some(staged.staged_entries);
                host_outbox_ms = Some(staged.elapsed_ms);
            }
            Err(err) => {
                let warn_msg = format!(
                    "XCLOOM-HOST-OUTBOX-WARN: staging direct-CAS to host outbox failed (build succeeded): {err:#}"
                );
                eprintln!("{warn_msg}");
                res.warnings.push(warn_msg);
            }
        }
    }

    // Publish ONLY verified/freshly-resolved `SourcePackages/checkouts` under the shared worktree
    // store so subsequent worktrees reuse them on Build #1 (never publish stale checkouts, under
    // `--untrusted-pr`, inside disposable ephemeral VMs, or a second time if preflight published).
    if crate::local_pipeline::may_publish_shared_source_packages(opts)
        && !prep.ctx.spm_published_early
        && prep.ctx.spm_verified_for_publish
        && prep
            .ctx
            .dd_dir
            .join("SourcePackages")
            .join("checkouts")
            .is_dir()
    {
        publish_direct_source_packages_if_present(
            prep.ctx.cache_base,
            prep.ctx.dd_dir,
            prep.ctx.resolved_package_path.as_deref(),
            &prep.ctx.xcode_build,
        );
    }

    Ok(PostBuildPublishState {
        remote_push,
        cas_push_mode,
        host_outbox_staged,
        host_outbox_ms,
    })
}

pub(super) struct DirectTraceAndCacheWhyInput<'a> {
    pub(super) prep: &'a PreparedDirectInputs<'a>,
    pub(super) res: &'a xcloom_direct::MacosDirectBuildResult,
    pub(super) pull_stats: &'a DirectCasSyncStats,
    pub(super) push_stats: &'a DirectCasSyncStats,
    pub(super) total_seconds: f64,
    pub(super) export_ms: Option<f64>,
    pub(super) cw_scheme: &'a str,
    pub(super) trace_label: &'static str,
}

pub(super) async fn persist_direct_trace_and_cache_why(
    inp: DirectTraceAndCacheWhyInput<'_>,
) -> (Value, Value, Option<Value>) {
    let opts = inp.prep.ctx.opts;
    let trace_report = trace_store::build_trace_report_from_direct_result_with_scheme(
        inp.res,
        Some(inp.prep.ctx.repo_real),
        inp.prep.scheme_opt.as_deref(),
        inp.total_seconds * 1000.0,
        inp.pull_stats.remote_cas_pull_ms as f64,
        inp.push_stats.remote_cas_push_ms as f64,
        inp.export_ms,
    );
    if let Err(err) = trace_store::persist_build_trace_report_scoped(
        inp.prep.ctx.cache_base,
        opts.security().untrusted_source(),
        Some(inp.prep.ctx.repo_id),
        &trace_report,
    ) && !opts.quiet
    {
        eprintln!(
            "xcloom (local): warning: persisting direct {} trace failed: {err:#}",
            inp.trace_label
        );
    }
    let (cache_setup, cache_report) = build_direct_cache_setup_and_report(
        inp.res,
        &inp.prep.direct_cas_dir,
        inp.pull_stats,
        inp.push_stats,
    );
    let cache_explain = build_direct_cache_explain(inp.res);
    let (cache_report, cache_explain) = enrich_direct_cache_explain_blocking(
        DirectExplainBlockingInput {
            cache_base: inp.prep.ctx.cache_base,
            worktree: inp.prep.ctx.repo_real,
            breakdowns: &inp.res.action_key_breakdowns,
            total_misses: inp.res.cas_misses as u64,
            truncated_count: inp.res.action_breakdowns_truncated as u64,
            ledger_access: if should_persist_cache_explain_ledger(opts.security()) {
                crate::cache_explain::DirectLedgerAccess::ReadWrite
            } else {
                crate::cache_explain::DirectLedgerAccess::Isolated
            },
        },
        cache_report,
        cache_explain,
    )
    .await;
    let cw_record = json!({
        "status": "ok",
        "engine": "direct",
        "scheme": inp.cw_scheme,
        "worktree": inp.prep.ctx.repo_real,
        "derived_data": inp.prep.ctx.dd_dir,
        "cache_base": inp.prep.ctx.cache_base,
        "cas_path": inp.prep.direct_cas_dir,
        "recorded_at_unix": Utc::now().timestamp(),
        "cache_setup": cache_setup,
        "cache_report": cache_report,
    });
    let _ = crate::cache_explain::write_cache_why_record(inp.prep.ctx.work_dir, &cw_record);
    (cache_setup, cache_report, cache_explain)
}
