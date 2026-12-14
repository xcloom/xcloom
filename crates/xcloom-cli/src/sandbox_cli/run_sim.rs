//! Instrumented iOS Simulator sandbox execution (`xcloom sandbox run-sim`) with real
//! `simctl location`, in-process `NSURLProtocol` chaos injection, APNs delivery, and JSONL evidence.

use super::fs_safety::{
    read_regular_file_no_follow, verify_output_destination_no_follow,
    verify_regular_file_no_follow, StageCleanupGuard,
};
use super::peripherals::{ChaosScenarioConfig, SimLocationInput, SimVpConfigInput};
use super::{MAX_APNS_JSON_BYTES, MAX_CONFIG_JSON_BYTES, NOT_INJECTED_NETWORK_STACKS};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use xcloom_core::process_guard::CancelOnDrop;
use xcloom_sandbox::{
    decode_wav_pcm16, virtual_peripherals_ios_simulator_objc_source, VirtualNetworkChaosConfig,
    VirtualPeripheralConfig, MAX_WAV_BYTES,
};
use xcloom_sim::{
    cleanup_stale_probe_temp_files, clear_stale_sim_location_if_dirty,
    compile_ios_simulator_objc_dylib, detect_dyld_load_error, get_simulator_app_data_container,
    is_launch_signal_cancelled, parse_simctl_launched_pid,
    simctl_privacy_grant_location_cancellable, simctl_push_apns_cancellable,
    validate_explicit_sim_udid, verify_ios_simulator_dylib_file, verify_sim_app_installed,
    SimInstrumentedLaunchSpec, SimLiveLaunch, SimLocationGuard,
};

static SANDBOX_RUN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub(crate) struct RunSimOptions {
    pub udid: String,
    pub bundle_id: String,
    pub vp_dylib: Option<PathBuf>,
    pub vp_config: Option<PathBuf>,
    pub chaos_scenario: Option<PathBuf>,
    pub apns_payload: Option<PathBuf>,
    pub vp_log: Option<PathBuf>,
    pub timeout_secs: u64,
    pub hold_secs: u64,
    pub grant_location_privacy: bool,
    pub terminate_existing: bool,
}

pub(super) struct ExpectedVpFeeds {
    pub(super) expect_config: bool,
    pub(super) expect_session_swizzle: bool,
}

#[derive(Debug, Default)]
pub(super) struct VpNetSummary {
    pub(super) intercepted_requests: u64,
    pub(super) faulted_requests: u64,
    pub(super) events: Vec<Value>,
}

fn check_pre_launch_cancelled(cancel: &AtomicBool, phase: &str) -> Result<()> {
    if cancel.load(Ordering::Acquire) {
        bail!("sandbox run-sim canceled during {phase} (request canceled)");
    }
    Ok(())
}

fn check_active_cancelled(cancel: &AtomicBool, phase: &str) -> Result<()> {
    if cancel.load(Ordering::Acquire) {
        bail!("sandbox run-sim canceled during {phase} (request canceled)");
    }
    if let Some(sig) = is_launch_signal_cancelled() {
        bail!("sandbox run-sim canceled during {phase} (signal {sig})");
    }
    Ok(())
}

pub(super) fn parse_verified_vp_init(
    log_path: &Path,
    expected_pid: Option<u32>,
    expected: &ExpectedVpFeeds,
) -> Result<Option<(u32, Value)>> {
    if !log_path.is_file() {
        return Ok(None);
    }
    let raw = match fs::read_to_string(log_path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("reading live vp_init log {}", log_path.display()));
        }
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val["event"].as_str() != Some("vp_init") {
            continue;
        }
        let logged_pid = val["pid"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "vp_init record at {} did not contain a valid positive pid: {:?}",
                    log_path.display(),
                    val["pid"]
                )
            })?;
        if let Some(exp_pid) = expected_pid
            && logged_pid != exp_pid
        {
            bail!(
                "vp_init record at {} reported pid {logged_pid}, expected launched simulator app pid {exp_pid}",
                log_path.display()
            );
        }
        if val["platform"].as_str() != Some("ios-simulator") {
            bail!(
                "vp_init record at {} reported platform {:?}, expected \"ios-simulator\"",
                log_path.display(),
                val["platform"]
            );
        }
        if expected.expect_config && val["config_parsed"].as_bool() != Some(true) {
            bail!(
                "vp_init record at {} reported config_parsed={:?} despite configured --vp-config / --chaos-scenario",
                log_path.display(),
                val["config_parsed"]
            );
        }
        if expected.expect_session_swizzle
            && val["session_swizzle_installed"].as_bool() != Some(true)
        {
            bail!(
                "vp_init record at {} reported session_swizzle_installed={:?}; NSURLSession protocolClasses swizzle failed to install",
                log_path.display(),
                val["session_swizzle_installed"]
            );
        }
        return Ok(Some((logged_pid, val)));
    }

    Ok(None)
}

pub(super) fn parse_vp_net_events(log_path: &Path, expected_pid: u32) -> VpNetSummary {
    let mut summary = VpNetSummary::default();
    let Ok(raw) = fs::read_to_string(log_path) else {
        return summary;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val["event"].as_str() != Some("vp_net") {
            continue;
        }
        let pid_matches = val["pid"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .is_some_and(|p| p == expected_pid);
        if !pid_matches {
            continue;
        }
        summary.intercepted_requests = summary.intercepted_requests.saturating_add(1);
        match val["action"].as_str().unwrap_or("") {
            "http_fault" | "blackhole" | "blackhole_started" | "connection_drop"
            | "deterministic_drop" => {
                summary.faulted_requests = summary.faulted_requests.saturating_add(1);
            }
            _ => {}
        }
        summary.events.push(val);
    }
    summary
}

struct LoadedRunSimInputs {
    configured_location: Option<SimLocationInput>,
    chaos_min_app_requests: u64,
    active_chaos_cfg: Option<VirtualNetworkChaosConfig>,
    has_vp_config_file: bool,
    validated_apns_bytes: Option<Vec<u8>>,
}

fn load_and_validate_run_sim_inputs(opts: &RunSimOptions) -> Result<LoadedRunSimInputs> {
    let mut configured_location: Option<SimLocationInput> = None;
    let mut vp_config_network_chaos: Option<(u64, Option<VirtualNetworkChaosConfig>)> = None;
    let mut has_vp_config_file = false;
    if let Some(ref cfg_path) = opts.vp_config {
        let raw_bytes = read_regular_file_no_follow(cfg_path, MAX_CONFIG_JSON_BYTES, "vp-config")?;
        let cfg: SimVpConfigInput = serde_json::from_slice(&raw_bytes).map_err(|err| {
            anyhow::anyhow!(
                "XCLOOM-SANDBOX-CONFIG-INVALID: invalid --vp-config JSON {}: {err}",
                cfg_path.display()
            )
        })?;
        if let Some(ref loc) = cfg.location {
            loc.validate()?;
            configured_location = Some(loc.clone());
        }
        if let Some(ref wav_path) = cfg.audio_wav_path {
            let resolved_wav = if wav_path.is_absolute() {
                wav_path.clone()
            } else {
                cfg_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(wav_path)
            };
            let wav_bytes =
                read_regular_file_no_follow(&resolved_wav, MAX_WAV_BYTES, "audio_wav_path")?;
            let _decoded = decode_wav_pcm16(&wav_bytes).with_context(|| {
                format!(
                    "validating RIFF/WAVE 16-bit PCM header for {}",
                    resolved_wav.display()
                )
            })?;
        }
        if let Some(ref chaos) = cfg.network_chaos {
            let net_cfg = chaos.to_virtual_network_chaos_config()?;
            vp_config_network_chaos = Some((chaos.min_app_requests, net_cfg));
        }
        has_vp_config_file = true;
    }

    let mut parsed_chaos: Option<(u64, Option<VirtualNetworkChaosConfig>)> = None;
    if let Some(ref chaos_path) = opts.chaos_scenario {
        let raw_bytes =
            read_regular_file_no_follow(chaos_path, MAX_CONFIG_JSON_BYTES, "chaos-scenario")?;
        let scenario: ChaosScenarioConfig = serde_json::from_slice(&raw_bytes).map_err(|err| {
            anyhow::anyhow!(
                "XCLOOM-SANDBOX-CONFIG-INVALID: invalid --chaos-scenario JSON {}: {err}",
                chaos_path.display()
            )
        })?;
        let net_cfg = scenario.to_virtual_network_chaos_config()?;
        parsed_chaos = Some((scenario.min_app_requests, net_cfg));
    }

    let mut validated_apns_bytes: Option<Vec<u8>> = None;
    if let Some(ref apns_path) = opts.apns_payload {
        let raw_bytes =
            read_regular_file_no_follow(apns_path, MAX_APNS_JSON_BYTES, "apns-payload")?;
        let payload_val: Value = serde_json::from_slice(&raw_bytes)
            .with_context(|| format!("parsing --apns-payload JSON {}", apns_path.display()))?;
        let obj = payload_val.as_object().ok_or_else(|| {
            anyhow::anyhow!(
                "--apns-payload {} must be a JSON object (e.g. {{\"aps\":{{...}}}})",
                apns_path.display()
            )
        })?;
        if !obj.contains_key("aps") {
            bail!(
                "--apns-payload {} must contain an \"aps\" dictionary per APNs specification",
                apns_path.display()
            );
        }
        validated_apns_bytes = Some(raw_bytes);
    }

    if let Some(ref log_out) = opts.vp_log {
        verify_output_destination_no_follow(log_out, "vp-log")?;
    }

    let (chaos_min_app_requests, active_chaos_cfg) = parsed_chaos
        .or(vp_config_network_chaos)
        .unwrap_or((0, None));

    Ok(LoadedRunSimInputs {
        configured_location,
        chaos_min_app_requests,
        active_chaos_cfg,
        has_vp_config_file,
        validated_apns_bytes,
    })
}

fn resolve_or_compile_vp_dylib(
    vp_dylib: Option<&Path>,
) -> Result<(PathBuf, Option<tempfile::TempDir>)> {
    if let Some(raw_dylib) = vp_dylib {
        verify_regular_file_no_follow(raw_dylib, "vp-dylib")?;
        let canonical = fs::canonicalize(raw_dylib)
            .with_context(|| format!("canonicalizing --vp-dylib {}", raw_dylib.display()))?;
        let is_dylib = canonical
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with(".dylib"));
        if !is_dylib {
            bail!("--vp-dylib '{}' must end with .dylib", canonical.display());
        }
        let _ver = verify_ios_simulator_dylib_file(&canonical)?;
        Ok((canonical, None))
    } else {
        if !cfg!(target_os = "macos") {
            bail!(
                "auto-compiling iphonesimulator libXCLoomVirtualPeripherals.dylib requires macOS"
            );
        }
        let scratch = tempfile::tempdir()
            .context("creating scratch directory for auto-compiled virtual peripherals dylib")?;
        let staged = scratch.path().join("libXCLoomVirtualPeripherals.dylib");
        let objc_src = virtual_peripherals_ios_simulator_objc_source();
        let compiled = compile_ios_simulator_objc_dylib(&objc_src, &staged, &["Foundation"])?;
        let canonical = fs::canonicalize(&compiled.path)?;
        Ok((canonical, Some(scratch)))
    }
}

struct StagedRunSimContainer {
    stage_cleanup: StageCleanupGuard,
    live_vp_log: PathBuf,
    expected_feeds: ExpectedVpFeeds,
    launch_spec: SimInstrumentedLaunchSpec,
}

fn stage_run_sim_container_files(
    data_container: &Path,
    canonical_dylib: &Path,
    inputs: &LoadedRunSimInputs,
) -> Result<StagedRunSimContainer> {
    let seq = SANDBOX_RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let container_tmp = data_container.join("tmp");
    fs::create_dir_all(&container_tmp)
        .with_context(|| format!("creating simulator app tmp dir {}", container_tmp.display()))?;
    let stage_dir = container_tmp.join(format!("xcloom-vp-run-{}-{seq}", std::process::id()));
    fs::create_dir_all(&stage_dir)
        .with_context(|| format!("creating staged vp dir {}", stage_dir.display()))?;
    let mut stage_cleanup = StageCleanupGuard::new();
    stage_cleanup.track(stage_dir.clone());

    let staged_cfg = VirtualPeripheralConfig {
        network_chaos: inputs.active_chaos_cfg.clone(),
        ..Default::default()
    };
    let staged_cfg_path = stage_dir.join("vp_config.json");
    let has_any_config = inputs.has_vp_config_file || inputs.active_chaos_cfg.is_some();
    if has_any_config {
        let cfg_bytes = serde_json::to_vec_pretty(&staged_cfg)
            .context("serializing staged virtual peripheral config")?;
        fs::write(&staged_cfg_path, cfg_bytes)
            .with_context(|| format!("writing staged vp config {}", staged_cfg_path.display()))?;
    }

    let live_vp_log =
        container_tmp.join(format!("xcloom-vp-log-{}-{seq}.jsonl", std::process::id()));
    if let Ok(meta) = fs::symlink_metadata(&live_vp_log)
        && meta.file_type().is_file()
    {
        let _rm = fs::remove_file(&live_vp_log);
    }
    cleanup_stale_probe_temp_files(&live_vp_log);

    let expected_feeds = ExpectedVpFeeds {
        expect_config: has_any_config,
        expect_session_swizzle: inputs.active_chaos_cfg.is_some(),
    };

    let mut extra_env = BTreeMap::new();
    extra_env.insert(
        "XCLOOM_VP_LOG".to_string(),
        live_vp_log.to_string_lossy().into_owned(),
    );
    if has_any_config {
        extra_env.insert(
            "XCLOOM_VP_CONFIG".to_string(),
            staged_cfg_path.to_string_lossy().into_owned(),
        );
    }

    let launch_spec = SimInstrumentedLaunchSpec {
        dylib_paths: vec![canonical_dylib.to_path_buf()],
        vp_config_path: has_any_config.then_some(staged_cfg_path),
        extra_env,
        ..Default::default()
    };

    Ok(StagedRunSimContainer {
        stage_cleanup,
        live_vp_log,
        expected_feeds,
        launch_spec,
    })
}

fn preserve_vp_log(live_vp_log: PathBuf, dest: Option<&Path>) -> Result<PathBuf> {
    if let Some(dest) = dest {
        verify_output_destination_no_follow(dest, "vp-log")?;
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("creating parent dir for --vp-log {}", parent.display())
            })?;
        }
        let log_bytes =
            read_regular_file_no_follow(&live_vp_log, MAX_CONFIG_JSON_BYTES, "live vp_log")?;
        fs::write(dest, &log_bytes)
            .with_context(|| format!("preserving vp_init log to {}", dest.display()))?;
        let _rm = fs::remove_file(&live_vp_log);
        Ok(dest.to_path_buf())
    } else {
        Ok(live_vp_log)
    }
}

async fn join_blocking<T: Send + 'static>(
    label: &str,
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| anyhow::anyhow!("{label} worker join failed: {e}"))?
}

pub(crate) async fn execute_run_sim(opts: RunSimOptions) -> Result<Value> {
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
    execute_run_sim_cancellable(opts, cancel).await
}

pub(crate) async fn execute_run_sim_cancellable(
    opts: RunSimOptions,
    cancel: Arc<AtomicBool>,
) -> Result<Value> {
    check_pre_launch_cancelled(&cancel, "preflight")?;

    // 1. Mandatory explicit simulator UUID (refuses empty / "booted" / fuzzy names).
    let explicit_udid = validate_explicit_sim_udid(&opts.udid)?.to_string();
    let bundle_id = opts.bundle_id.trim().to_string();
    if bundle_id.is_empty() {
        bail!("run-sim requires a non-empty --bundle-id");
    }
    if opts.timeout_secs == 0 {
        bail!("run-sim --timeout-secs must be greater than zero");
    }

    // 2. Zero-symlink & zero-FIFO confinement on all user inputs before touching any simulator.
    let inputs = load_and_validate_run_sim_inputs(&opts)?;
    check_pre_launch_cancelled(&cancel, "dylib_verification")?;

    // 3. Verify provided dylib or compile iphonesimulator ObjC dylib on demand.
    let (canonical_dylib, auto_dylib_scratch) =
        resolve_or_compile_vp_dylib(opts.vp_dylib.as_deref())?;
    check_pre_launch_cancelled(&cancel, "simulator_lookup")?;

    // 4. Verify target simulator is Booted (refuses Shutdown) and app is installed.
    let resolved_udid = xcloom_sim::boot::resolve_target_udid(&explicit_udid, true)?;
    let _app_bundle = verify_sim_app_installed(&resolved_udid, &bundle_id)?;
    let data_container = get_simulator_app_data_container(&resolved_udid, &bundle_id)?;

    // 4b. Recover any stale simulated location left behind by a prior SIGKILLed run on this UDID.
    check_pre_launch_cancelled(&cancel, "stale_location_recovery")?;
    let stale_udid = resolved_udid.clone();
    let location_cleared_stale = join_blocking("stale simctl location recovery", move || {
        clear_stale_sim_location_if_dirty(&stale_udid)
    })
    .await?;

    // 5. Explicitly grant location privacy ONLY when the caller passes `--grant-location-privacy`.
    let mut location_privacy_mutated = false;
    if opts.grant_location_privacy {
        check_pre_launch_cancelled(&cancel, "location_privacy_grant")?;
        let (priv_udid, priv_bundle, priv_cancel) = (
            resolved_udid.clone(),
            bundle_id.clone(),
            Arc::clone(&cancel),
        );
        let priv_timeout = Duration::from_secs(opts.timeout_secs.clamp(5, 15));
        join_blocking("simctl privacy grant location", move || {
            simctl_privacy_grant_location_cancellable(
                &priv_udid,
                &priv_bundle,
                priv_timeout,
                Some(priv_cancel),
            )
        })
        .await?;
        location_privacy_mutated = true;
    }

    // 6. Activate real simulator CoreLocation GPS via `xcrun simctl location clear && set`.
    let mut location_guard: Option<SimLocationGuard> = None;
    if let Some(ref loc) = inputs.configured_location {
        check_pre_launch_cancelled(&cancel, "location_set")?;
        let (loc_udid, loc_lat, loc_lon, loc_cancel) =
            (resolved_udid.clone(), loc.lat, loc.lon, Arc::clone(&cancel));
        let loc_timeout = Duration::from_secs(opts.timeout_secs.clamp(5, 15));
        location_guard = Some(
            join_blocking("simctl location set", move || {
                SimLocationGuard::set(&loc_udid, loc_lat, loc_lon, loc_timeout, Some(loc_cancel))
            })
            .await?,
        );
    }

    // 7. Stage validated config + live vp_log inside app's confined data container tmp/.
    let staged = stage_run_sim_container_files(&data_container, &canonical_dylib, &inputs)?;
    check_pre_launch_cancelled(&cancel, "spawn")?;

    // 8. Spawn live simulator session and wait for live `vp_init` confirmation.
    let (spawn_udid, spawn_bundle, spawn_cancel) = (
        resolved_udid.clone(),
        bundle_id.clone(),
        Arc::clone(&cancel),
    );
    let wait_log = staged.live_vp_log.clone();
    let timeout = Duration::from_secs(opts.timeout_secs);
    let terminate_existing = opts.terminate_existing;
    let launch_spec = staged.launch_spec;
    let expected_feeds = staged.expected_feeds;

    let (session, ready, vp_init_record) = join_blocking("sandbox run-sim launch", move || {
        let session = SimLiveLaunch::spawn(
            &spawn_udid,
            &spawn_bundle,
            &launch_spec,
            &[],
            terminate_existing,
            Some(spawn_cancel),
        )?;
        let mut confirmed_record: Option<Value> = None;
        let ready = session.wait_until_ready(timeout, |stdout_pid| {
            if let Some((pid, rec)) =
                parse_verified_vp_init(&wait_log, stdout_pid, &expected_feeds)?
            {
                confirmed_record = Some(rec);
                Ok(Some(pid))
            } else {
                Ok(None)
            }
        })?;
        let record = confirmed_record.ok_or_else(|| {
            anyhow::anyhow!(
                "vp_init record missing from {} after simulator app launch",
                wait_log.display()
            )
        })?;
        Ok((session, ready, record))
    })
    .await?;

    // 9. Deliver optional APNs push via `xcrun simctl push`.
    let mut apns_simctl_exit_zero = false;
    if let Some(apns_bytes) = inputs.validated_apns_bytes {
        check_active_cancelled(&cancel, "apns_push_pre")?;
        if let Some(reason) = session.cancellation_reason() {
            bail!("sandbox run-sim canceled before APNs push ({reason})");
        }
        let apns_scratch =
            tempfile::tempdir().context("creating scratch dir for staged APNs payload")?;
        let staged_apns = apns_scratch.path().join("payload.apns");
        fs::write(&staged_apns, &apns_bytes)
            .with_context(|| format!("staging APNs payload {}", staged_apns.display()))?;
        let (push_udid, push_bundle, push_cancel) = (
            resolved_udid.clone(),
            bundle_id.clone(),
            Arc::clone(&cancel),
        );
        let push_timeout = Duration::from_secs(opts.timeout_secs.clamp(5, 15));
        join_blocking("APNs push", move || {
            simctl_push_apns_cancellable(
                &push_udid,
                &push_bundle,
                &staged_apns,
                push_timeout,
                Some(push_cancel),
            )
        })
        .await?;
        apns_simctl_exit_zero = true;
    }

    // 10. Hold window / wait for real iOS app network events through XCLoomChaosURLProtocol.
    let session = if opts.hold_secs > 0 || inputs.chaos_min_app_requests > 0 {
        check_active_cancelled(&cancel, "app_hold_pre")?;
        let wait_budget = if opts.hold_secs > 0 {
            Duration::from_secs(opts.hold_secs.min(opts.timeout_secs))
        } else {
            Duration::from_secs(opts.timeout_secs)
        };
        let (hold_only, min_reqs) = (opts.hold_secs > 0, inputs.chaos_min_app_requests);
        let poll_log = staged.live_vp_log.clone();
        let launched_pid = ready.launched_pid;
        join_blocking("sandbox run-sim hold", move || {
            let _done = session.wait_while_running(wait_budget, || {
                !hold_only
                    && parse_vp_net_events(&poll_log, launched_pid).intercepted_requests >= min_reqs
            })?;
            Ok(session)
        })
        .await?
    } else {
        session
    };

    let pre_stop_cancel_reason = session.cancellation_reason();

    // 11. Cleanly terminate simulator app + simctl process group and clear simulated GPS.
    let launch_res = join_blocking("sandbox run-sim stop", move || session.stop()).await?;
    cleanup_stale_probe_temp_files(&staged.live_vp_log);

    let mut location_cleared_on_exit = false;
    if let Some(guard) = location_guard.take() {
        join_blocking("simctl location clear", move || guard.clear()).await?;
        location_cleared_on_exit = true;
    }

    if let Some(reason) = pre_stop_cancel_reason {
        bail!("sandbox run-sim canceled ({reason}); cleaned up simulator app and GPS");
    }
    check_active_cancelled(&cancel, "finalize")?;

    if let Some(dyld_err) = detect_dyld_load_error(&launch_res.stdout, &launch_res.stderr) {
        bail!(
            "injected libXCLoomVirtualPeripherals.dylib reported dyld error in '{bundle_id}' on {resolved_udid}: {dyld_err}"
        );
    }
    if let Some(simctl_pid) = parse_simctl_launched_pid(&launch_res.stdout, &bundle_id)
        && simctl_pid != ready.launched_pid
    {
        bail!(
            "simctl launch reported pid {simctl_pid} for '{bundle_id}', but vp_init reported pid {}",
            ready.launched_pid
        );
    }

    let net_summary = parse_vp_net_events(&staged.live_vp_log, ready.launched_pid);
    let preserved_log_path = preserve_vp_log(staged.live_vp_log, opts.vp_log.as_deref())?;

    drop(staged.stage_cleanup);
    drop(auto_dylib_scratch);
    check_active_cancelled(&cancel, "return")?;

    let location_report = if let Some(ref loc) = inputs.configured_location {
        json!({
            "status": "injected_simctl",
            "mechanism": "simctl_location_set",
            "lat": loc.lat,
            "lon": loc.lon,
            "location_cleared_stale": location_cleared_stale,
            "cleared_on_exit": location_cleared_on_exit,
            "location_privacy_mutated": location_privacy_mutated,
            "location_app_receipt_confirmed": false,
        })
    } else {
        json!({
            "status": "not_configured",
            "location_cleared_stale": location_cleared_stale,
            "location_privacy_mutated": location_privacy_mutated,
        })
    };

    let (sandbox_ok, failure_reason, network_chaos_report) = finalize_run_sim_chaos_status(
        inputs.active_chaos_cfg.as_ref(),
        &net_summary,
        inputs.chaos_min_app_requests,
        opts.hold_secs,
    );
    Ok(json!({
        "ok": sandbox_ok,
        "failure_reason": failure_reason,
        "udid": resolved_udid,
        "bundle_id": bundle_id,
        "pid": ready.launched_pid,
        "vp_dylib": canonical_dylib,
        "vp_init_verified": true,
        "vp_init": vp_init_record,
        "vp_log_path": preserved_log_path,
        "apns_simctl_exit_zero": apns_simctl_exit_zero,
        "apns_app_receipt_confirmed": false,
        "location_cleared_stale": location_cleared_stale,
        "location_privacy_mutated": location_privacy_mutated,
        "intercepted_requests": net_summary.intercepted_requests,
        "faulted_requests": net_summary.faulted_requests,
        "network_events": net_summary.events,
        "not_injected_stacks": NOT_INJECTED_NETWORK_STACKS,
        "peripherals": {
            "location": location_report,
            "network_chaos": network_chaos_report,
            "audio": { "status": "not_injected" },
            "storekit": { "status": "not_injected" },
        },
        "injected_env_keys": launch_res.injected_env_keys,
        "elapsed_ms": launch_res.elapsed_ms,
    }))
}

pub(super) fn finalize_run_sim_chaos_status(
    active_chaos_cfg: Option<&VirtualNetworkChaosConfig>,
    net_summary: &VpNetSummary,
    chaos_min_app_requests: u64,
    hold_secs: u64,
) -> (bool, Option<String>, Value) {
    if let Some(cfg) = active_chaos_cfg {
        let required = chaos_min_app_requests.max(1);
        let below_required = net_summary.intercepted_requests < required;
        let status = if net_summary.intercepted_requests == 0 {
            "injected_no_requests_intercepted"
        } else if below_required {
            "injected_below_min_requests"
        } else {
            "injected_url_protocol"
        };
        let failure_reason = if below_required {
            let base = if chaos_min_app_requests > 0 {
                format!(
                    "chaos scenario required at least {chaos_min_app_requests} real iOS app fault-matching request(s), but XCLoomChaosURLProtocol intercepted {}",
                    net_summary.intercepted_requests
                )
            } else {
                "network chaos was configured, but XCLoomChaosURLProtocol intercepted 0 matching app requests".to_string()
            };
            if hold_secs == 0 && chaos_min_app_requests == 0 {
                Some(format!(
                    "{base}; pass --hold-secs or set chaos_scenario.min_app_requests to wait for the app to issue network requests"
                ))
            } else {
                Some(base)
            }
        } else {
            None
        };
        (
            !below_required,
            failure_reason,
            json!({
                "status": status,
                "mechanism": "NSURLSession_protocolClasses_swizzle",
                "mode": cfg.mode,
                "match_hosts": cfg.match_hosts,
                "path_prefix": cfg.path_prefix,
                "status_code": cfg.status_code,
                "latency_ms": cfg.latency_ms,
                "min_app_requests": chaos_min_app_requests,
                "intercepted_requests": net_summary.intercepted_requests,
                "faulted_requests": net_summary.faulted_requests,
                "not_injected_stacks": NOT_INJECTED_NETWORK_STACKS,
            }),
        )
    } else {
        (
            true,
            None,
            json!({
                "status": "not_configured",
                "not_injected_stacks": NOT_INJECTED_NETWORK_STACKS,
            }),
        )
    }
}
