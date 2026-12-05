//! `repro replay-sim` orchestration.

use super::*;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{bail, Result};
#[cfg(target_os = "macos")]
use serde_json::json;
use serde_json::Value;
#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::fs;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
#[cfg(not(target_os = "macos"))]
use xcloom_repro::{compile_repro_shim_dylib_for_platform, ReplayServer};
#[cfg(target_os = "macos")]
use xcloom_repro::{
    derive_api_rewrite_hosts, locale_launch_args_for_clock, merge_api_rewrite_hosts, unseal_capsule,
};
use xcloom_sim::{build_simctl_launch_env, SimInstrumentedLaunchSpec};
#[cfg(not(target_os = "macos"))]
use xcloom_sim::{detect_dyld_load_error, list_sim_devices, verify_ios_simulator_dylib_file};

/// Keep the local HTTP replay server alive until the launched simulator app process exits,
/// `deadline` elapses, or `cancel` / `SIGINT` / `SIGTERM` fires.
///
/// Returns `Ok(true)` if the process exited cleanly on its own before `deadline`,
/// `Ok(false)` if the bounded `--timeout-secs` observation window completed while the app stayed alive,
/// and `Err(...)` on cancellation.
#[cfg(target_os = "macos")]
pub(super) fn wait_for_app_exit_or_window(
    launched_pid: u32,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<bool> {
    let gate = Mutex::new(false);
    let cvar = Condvar::new();
    let raw_pid = launched_pid as libc::pid_t;

    loop {
        if is_replay_cancelled(cancel) {
            bail!("repro replay-sim canceled while app (pid={launched_pid}) was running");
        }
        if raw_pid > 0 {
            let alive_rc = unsafe { libc::kill(raw_pid, 0) };
            if alive_rc == -1 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    return Ok(true);
                }
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(50));
        let guard = gate
            .lock()
            .map_err(|_| anyhow::anyhow!("app wait mutex poisoned"))?;
        let (_g, _) = cvar
            .wait_timeout(guard, step)
            .map_err(|_| anyhow::anyhow!("app wait condvar poisoned"))?;
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn execute_replay_sim(opts: &ReplaySimOptions, cancel: &AtomicBool) -> Result<Value> {
    execute_replay_sim_with_ops(opts, cancel, &LiveReplaySimOps)
}

#[cfg(target_os = "macos")]
pub(super) fn execute_replay_sim_with_ops<O: ReplaySimRuntimeOps + ?Sized>(
    opts: &ReplaySimOptions,
    cancel: &AtomicBool,
    ops: &O,
) -> Result<Value> {
    let timeout = validate_timeout_secs(opts.timeout_secs)?;
    let udid = validate_explicit_sim_udid(&opts.udid)?;
    let bundle_id = validate_bundle_id(&opts.bundle_id)?;

    // 1. Fail closed on key file and capsule integrity before touching any simulator.
    let key = read_key_file_32(&opts.key_file)?;
    let cap_meta = fs::symlink_metadata(&opts.capsule)
        .with_context(|| format!("stat capsule {}", opts.capsule.display()))?;
    if cap_meta.file_type().is_symlink() {
        bail!(
            "refusing to read capsule from symlink {}",
            opts.capsule.display()
        );
    }
    if !cap_meta.is_file() {
        bail!(
            "capsule path is not a regular file: {}",
            opts.capsule.display()
        );
    }
    let raw_capsule = fs::read(&opts.capsule)
        .with_context(|| format!("reading capsule {}", opts.capsule.display()))?;
    let payload = unseal_capsule(&raw_capsule, &key)
        .with_context(|| format!("unsealing capsule {}", opts.capsule.display()))?;

    // 2. If caller passed an explicit --shim-dylib, fail closed unless verified IOSSIMULATOR (7)
    //    + host arch + valid code signature BEFORE touching the simulator.
    if let Some(ref user_shim) = opts.shim_dylib {
        ops.verify_user_shim(user_shim)?;
    }

    // 3-4. Fail closed if target simulator is missing/not Booted or bundle is not installed.
    let container_path = ops.resolve_booted_container(&udid, &bundle_id)?;

    // 5. Terminate existing instance before snapshotting / hydrating preferences so the running
    //    app is not mutating SQLite or holding stale UserDefaults.
    if opts.terminate_existing || opts.hydrate_container {
        ops.terminate_app_best_effort(&udid, &bundle_id);
    }

    // 6. Snapshot the entire pre-hydration Data container (Documents/, Library/, tmp/) via APFS
    //    clonefile(2) and capture all live cfprefsd binary-plist baselines BEFORE any mutation so
    //    any failure, panic unwind, or --restore rolls back cleanly.
    let backup = ContainerSnapshotBackup::capture(&container_path)?;
    let mut rollback =
        ContainerRollbackGuard::new(ops, backup, &udid, &bundle_id, container_path.clone())?;
    let cfprefsd_baseline_status = rollback.cfprefsd_baseline_status();

    let run_result: Result<Value> = (|| {
        // 7. Compile (if omitted) and stage verified IOSSIMULATOR libXCLoomReproShim.dylib into
        //    the app's verified non-symlink sandbox tmp/ using O_NOFOLLOW|O_CREAT|O_EXCL (never fs::write).
        let scratch = tempfile::tempdir().context("creating scratch dir for replay-sim")?;
        let source_shim_path =
            ops.prepare_shim_source(opts.shim_dylib.as_deref(), scratch.path())?;
        let shim_bytes = fs::read(&source_shim_path)
            .with_context(|| format!("reading verified shim {}", source_shim_path.display()))?;

        let app_tmp_dir = ensure_confined_non_symlink_subdir(&container_path, "tmp")?;
        let staged_shim_dylib = stage_file_into_confined_dir_nofollow(
            &app_tmp_dir,
            "libXCLoomReproShim.dylib",
            &shim_bytes,
            0o755,
        )?;
        let (staged_platform, staged_platform_id) = ops.verify_staged_shim(&staged_shim_dylib)?;

        // 8. Hydrate container via confined APFS clonefile + sync UserDefaults through simulator
        //    cfprefsd (`defaults import` + verified binary readback) when --hydrate-container is enabled.
        let mut hydrated_file_count: usize = 0;
        let mut hydration_json = json!({
            "enabled": opts.hydrate_container,
            "files_hydrated": 0,
            "cfprefsd_synced": false,
            "cfprefsd_baseline": cfprefsd_baseline_status,
        });
        let mut check_defaults_path: Option<PathBuf> = None;
        let mut check_sqlite_path: Option<PathBuf> = None;
        let mut keychain_tsv_path: Option<PathBuf> = None;

        if opts.hydrate_container {
            let seed_dir = scratch.path().join("seed");
            let prepared = prepare_hydration_seed_dir(&seed_dir, &bundle_id, &payload)?;
            remove_stale_sqlite_sidecars_confined(&container_path, &prepared.sqlite_rels)?;
            let report = ops.hydrate_container(&udid, &bundle_id, &container_path, &seed_dir)?;
            hydrated_file_count = report.files_hydrated;

            let prefs_abs = container_path.join(&prepared.prefs_rel);
            let seed_prefs = seed_dir.join(&prepared.prefs_rel);
            ops.sync_cfprefsd_import(&udid, &bundle_id, &container_path, &seed_prefs)?;

            let keychain_abs = container_path.join(&prepared.keychain_tsv_rel);
            let sqlite_abs: Vec<PathBuf> = prepared
                .sqlite_rels
                .iter()
                .map(|r| container_path.join(r))
                .collect();

            check_defaults_path = Some(prefs_abs.clone());
            keychain_tsv_path = Some(keychain_abs.clone());
            check_sqlite_path = sqlite_abs.first().cloned();

            hydration_json = json!({
                "enabled": true,
                "hydrated_roots": report.hydrated_roots,
                "files_hydrated": report.files_hydrated,
                "clonefile_count": report.clonefile_count,
                "copy_fallback_count": report.copy_fallback_count,
                "preferences_plist": prefs_abs,
                "cfprefsd_synced": true,
                "cfprefsd_baseline": cfprefsd_baseline_status,
                "keychain_shadow_tsv": keychain_abs,
                "sqlite_files": sqlite_abs,
            });
        }

        // 9. Start local loopback HTTP replay server when --serve-http-mocks is enabled.
        let probe_path: Option<String> = payload
            .network_exchanges
            .iter()
            .find(|ex| ex.method.eq_ignore_ascii_case("GET") && ex.path_and_query.starts_with('/'))
            .map(|ex| ex.path_and_query.clone());
        let bg_server = if opts.serve_http_mocks {
            Some(BackgroundReplayServer::start(
                payload.network_exchanges.clone(),
            )?)
        } else {
            None
        };

        // 10. Create evidence log strictly with O_NOFOLLOW|O_CREAT|O_EXCL in verified non-symlink tmp/.
        let seq = REPRO_EVIDENCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let evidence_file_name =
            format!("xcloom-repro-evidence-{}-{seq}.jsonl", std::process::id());
        let container_evidence_path =
            create_empty_file_nofollow_excl(&app_tmp_dir, &evidence_file_name, 0o600)?;

        let mut extra_env = BTreeMap::new();
        extra_env.insert(
            "XCLOOM_REPRO_EPOCH_MS".to_string(),
            payload.virtual_clock.anchor_unix_ms.to_string(),
        );
        extra_env.insert("XCLOOM_REPRO_CLOCK_FROZEN".to_string(), "1".to_string());
        extra_env.insert(
            "XCLOOM_REPRO_LOG".to_string(),
            container_evidence_path.display().to_string(),
        );
        if !payload.virtual_clock.timezone_iana.is_empty() {
            extra_env.insert(
                "TZ".to_string(),
                payload.virtual_clock.timezone_iana.clone(),
            );
        }
        if !payload.virtual_clock.locale_id.is_empty() {
            extra_env.insert("LANG".to_string(), payload.virtual_clock.locale_id.clone());
        }
        let derived_rewrite_hosts = derive_api_rewrite_hosts(&payload.network_exchanges);
        let effective_rewrite_hosts =
            merge_api_rewrite_hosts(&opts.api_rewrite_hosts, &derived_rewrite_hosts);
        if let Some(ref srv) = bg_server {
            extra_env.insert("XCLOOM_REPRO_MOCK_URL".to_string(), srv.base_url());
            if !effective_rewrite_hosts.is_empty() {
                extra_env.insert(
                    "XCLOOM_API_REWRITE_HOSTS".to_string(),
                    effective_rewrite_hosts.join(","),
                );
            }
            if let Some(ref p) = probe_path {
                extra_env.insert("XCLOOM_REPRO_PROBE_PATH".to_string(), p.clone());
            }
        }
        if let Some(ref p) = check_defaults_path {
            extra_env.insert(
                "XCLOOM_REPRO_CHECK_DEFAULTS".to_string(),
                p.display().to_string(),
            );
        }
        if let Some(ref p) = check_sqlite_path {
            extra_env.insert(
                "XCLOOM_REPRO_CHECK_SQLITE".to_string(),
                p.display().to_string(),
            );
        }
        if let Some(ref p) = keychain_tsv_path {
            extra_env.insert(
                "XCLOOM_KEYCHAIN_SHADOW_PATH".to_string(),
                p.display().to_string(),
            );
        }

        let launch_args = locale_launch_args_for_clock(&payload.virtual_clock);
        let launch_spec = SimInstrumentedLaunchSpec {
            dylib_paths: vec![staged_shim_dylib.clone()],
            virtual_epoch_ms: Some(payload.virtual_clock.anchor_unix_ms),
            virtual_clock_frozen: true,
            replay_url: bg_server.as_ref().map(BackgroundReplayServer::base_url),
            extra_env,
            ..Default::default()
        };
        let simctl_env = build_simctl_launch_env(&launch_spec)?;

        // 11. Launch app with Foundation locale launch args (-AppleLocale/-AppleLanguages) and
        //     await real runtime JSONL evidence within bounded timeout.
        let deadline = Instant::now() + timeout;
        let launched_pid = ops.launch_app(
            &udid,
            &bundle_id,
            &simctl_env,
            &launch_args,
            deadline,
            cancel,
        )?;

        let evidence =
            wait_for_repro_evidence_log(&container_evidence_path, launched_pid, deadline, cancel)?;

        // 12. Verify runtime evidence confirms virtual clock alignment and shim probe reachability.
        let observed_epoch = evidence.get("epoch_ms").and_then(Value::as_i64);
        if observed_epoch != Some(payload.virtual_clock.anchor_unix_ms) {
            bail!(
                "runtime virtual clock mismatch in {}: expected epoch_ms={}, observed={:?}",
                container_evidence_path.display(),
                payload.virtual_clock.anchor_unix_ms,
                observed_epoch
            );
        }
        if opts.serve_http_mocks && probe_path.is_some() {
            let probe_ok = evidence["http_replay_probe"]["ok"]
                .as_bool()
                .unwrap_or(false);
            if !probe_ok {
                bail!(
                    "injected shim HTTP replay probe failed inside simulator process (pid={launched_pid}): {}",
                    evidence["http_replay_probe"]
                );
            }
        }

        // 12b. Optionally replay recorded UI breadcrumbs against the running simulator app.
        let breadcrumbs_replay_json = if opts.replay_breadcrumbs {
            ops.replay_breadcrumbs(&udid, &bundle_id, &payload.ui_breadcrumbs, deadline, cancel)?
        } else {
            json!({
                "enabled": false,
                "total": payload.ui_breadcrumbs.len(),
                "replayed": 0,
                "skipped": 0,
                "failed": 0,
                "steps": [],
            })
        };

        // 13. Keep the local HTTP replay server alive for the app's entire lifetime (until the
        //     process exits, --timeout-secs elapses, or SIGINT/SIGTERM/MCP cancel triggers rollback).
        let app_exited = ops.wait_for_app_exit(launched_pid, deadline, cancel)?;

        // 14. Preserve a copy of the raw JSONL evidence to caller-requested --evidence-log BEFORE
        //     cleaning up our injected files from the simulator container's tmp/.
        let reported_evidence_path = if let Some(ref dest_log) = opts.evidence_log {
            if let Some(parent) = dest_log.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).with_context(|| {
                    format!("creating evidence log directory {}", parent.display())
                })?;
            }
            let raw_ev = fs::read(&container_evidence_path).with_context(|| {
                format!(
                    "reading raw evidence log {}",
                    container_evidence_path.display()
                )
            })?;
            fs::write(dest_log, &raw_ev).with_context(|| {
                format!("writing preserved evidence log {}", dest_log.display())
            })?;
            Some(dest_log.clone())
        } else {
            None
        };

        // 15. Clean up our injected tmp/ artifacts (shim dylib + evidence log) so the app container
        //     tmp/ never retains leftover dev-only dylibs or logs.
        let shim_cleaned = remove_regular_file_nofollow_best_effort(&staged_shim_dylib);
        let evidence_cleaned = remove_regular_file_nofollow_best_effort(&container_evidence_path);
        let tmp_artifacts_cleaned = shim_cleaned && evidence_cleaned;

        // 16. Gracefully shut down the local loopback HTTP replay server and report real app hits
        //     separately from shim self-probe checks.
        let (http_server_json, app_http_misses) = if let Some(srv) = bg_server {
            let url = srv.base_url();
            let summary = srv.shutdown()?;
            let misses = summary.app_misses;
            (
                json!({
                    "enabled": true,
                    "url": url,
                    "port": summary.port,
                    "exchanges_loaded": payload.network_exchanges.len(),
                    "app_hits": summary.app_hits,
                    "app_misses": summary.app_misses,
                    "hit_count": summary.app_hits,
                    "miss_count": summary.app_misses,
                    "requests_served": summary.requests_served,
                    "shim_probe_hits": summary.shim_probe_hits,
                    "shim_probe_misses": summary.shim_probe_misses,
                    "observed_requests": summary.observed,
                }),
                misses,
            )
        } else {
            (
                json!({
                    "enabled": false,
                    "exchanges_loaded": payload.network_exchanges.len(),
                    "app_hits": 0,
                    "app_misses": 0,
                    "hit_count": 0,
                    "miss_count": 0,
                    "requests_served": 0,
                    "shim_probe_hits": 0,
                    "shim_probe_misses": 0,
                }),
                0,
            )
        };

        // Non-crash iOS UI apps remain running until the --timeout-secs observation window
        // elapses, so `!app_exited` is recorded explicitly via `observation_window_elapsed`
        // rather than failing the replay. Unmatched HTTP replay requests and failed tmp/
        // artifact cleanup are genuine replay failures that fail closed and auto-restore.
        let mut failure_reasons = Vec::new();
        if app_http_misses > 0 {
            failure_reasons.push(format!(
                "replay HTTP server recorded {app_http_misses} unmatched app request(s)"
            ));
        }
        if !tmp_artifacts_cleaned {
            failure_reasons.push(
                "failed to clean temporary shim or evidence artifacts from container tmp/"
                    .to_string(),
            );
        }
        let replay_ok = failure_reasons.is_empty();

        Ok(json!({
            "ok": replay_ok,
            "failure_reasons": failure_reasons,
            "udid": udid,
            "bundle_id": bundle_id,
            "capsule": opts.capsule,
            "container_path": container_path,
            "tmp_artifacts_cleaned": tmp_artifacts_cleaned,
            "shim_platform": staged_platform,
            "shim_platform_id": staged_platform_id,
            "launched_pid": launched_pid,
            "launch_args": launch_args,
            "api_rewrite_hosts": effective_rewrite_hosts,
            "breadcrumbs_replay": breadcrumbs_replay_json,
            "app_exited": app_exited,
            "observation_window_elapsed": !app_exited,
            "virtual_epoch_ms": payload.virtual_clock.anchor_unix_ms,
            "hydrated": opts.hydrate_container,
            "hydrated_file_count": hydrated_file_count,
            "hydration": hydration_json,
            "http_mock_server": http_server_json,
            "evidence_log_path": reported_evidence_path,
            "runtime_evidence": evidence,
        }))
    })();

    // 17. On failure (runtime Err OR ok=false post-run failure), explicitly roll back (and surface
    //     any restore error + preserved backup path into BOTH stderr and the returned error/JSON);
    //     on success, either restore (--restore) or disarm and report explicit container_state.
    match run_result {
        Ok(mut report) => {
            let replay_ok = report["ok"].as_bool().unwrap_or(false);
            let (container_restored, container_state) = if opts.restore || !replay_ok {
                rollback.restore_now()?;
                (true, "restored_from_snapshot")
            } else {
                rollback.disarm();
                if opts.hydrate_container {
                    (false, "hydrated_replaced")
                } else {
                    (false, "unchanged")
                }
            };
            if let Some(obj) = report.as_object_mut() {
                obj.insert("container_restored".to_string(), json!(container_restored));
                obj.insert("container_state".to_string(), json!(container_state));
            }
            Ok(report)
        }
        Err(run_err) => {
            if let Err(restore_err) = rollback.restore_now() {
                eprintln!(
                    "ERROR: xcloom repro replay-sim rollback failed after replay error: {restore_err:#}"
                );
                bail!(
                    "{run_err:#}; container rollback ALSO failed (original backup preserved): {restore_err:#}"
                );
            }
            Err(run_err)
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn execute_replay_sim(opts: &ReplaySimOptions, _cancel: &AtomicBool) -> Result<Value> {
    let _timeout = validate_timeout_secs(opts.timeout_secs)?;
    let _udid = validate_explicit_sim_udid(&opts.udid)?;
    let _bundle_id = validate_bundle_id(&opts.bundle_id)?;
    let _key = read_key_file_32(&opts.key_file)?;
    let _unused = (
        compile_repro_shim_dylib_for_platform,
        detect_dyld_load_error,
        list_sim_devices,
        verify_ios_simulator_dylib_file,
        build_simctl_launch_env,
        ReplayServer::start,
        prepare_hydration_seed_dir,
        SimInstrumentedLaunchSpec::default,
        ensure_confined_non_symlink_subdir,
        stage_file_into_confined_dir_nofollow,
        ContainerSnapshotBackup::capture,
        ContainerSnapshotBackup::set_recovery_sim_context,
        REPRO_EVIDENCE_SEQ.load(Ordering::Relaxed),
        &REPRO_SIGNAL_CANCELLED,
        Duration::from_secs,
        Instant::now,
        Condvar::new,
        Mutex::<()>::new,
    );
    bail!("`xcloom repro replay-sim` requires macOS with Xcode iOS Simulator (`xcrun simctl`)")
}
