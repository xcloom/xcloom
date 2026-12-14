//! Live macOS `xcloom ux session` entrypoints: simulator leasing, APFS CoW store relocation, and rollback guards.

use super::super::live_backend::LiveSimExploreBackend;
use super::super::report::{prepare_confined_out_dir, reject_symlink_components};
use super::lifecycle::{
    ux_session_backtrack_locked, ux_session_checkpoint_locked, ux_session_start_locked,
    ux_session_status, ux_session_stop_locked,
};
use super::step::ux_session_step_locked;
use super::storage::{
    cleanup_relocated_session_snapshot_store, ensure_confined_subdir, load_session_record,
    release_owned_lease_for_record_with, resolve_existing_session_dir, resolve_session_owner_pid,
    resolve_session_snapshot_store, validate_optional_input_path,
    validate_session_dir_ready_for_start, validate_ux_checkpoint_name, validate_ux_session_dir,
    verify_and_renew_owned_lease_in_dir, SessionFileLock,
};
use super::types::{
    UxSessionBacktrackResult, UxSessionCheckpointResult, UxSessionRecord, UxSessionStartOptions,
    UxSessionState, UxSessionStatusResult, UxSessionStepAction, UxSessionStepResult,
    UxSessionStopResult, UX_SESSION_ROOT_SNAPSHOT,
};
use crate::boot::resolve_target_device;
use crate::capture::resolve_app_bundle_id;
use crate::lease::{
    lease_dir, lease_simulator_request, now_epoch_secs, release_lease_report, renew_lease, Caller,
    LeaseRequest,
};
use crate::runtime_launch::launch_env::validate_bundle_id;
use crate::snapshot::{
    default_ux_cow_snapshots_root, resolve_cow_snapshot_store_dir, sim_volume_anchor_for_app,
};
use crate::udid::validate_strict_sim_udid;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// Live RAII rollback guard for `run_ux_session_start`: releases and shuts down a newly leased
/// simulator (using identity-verified release) if session initialization fails before
/// `session.json` is persisted.
struct StartLeaseRollbackGuard {
    udid: String,
    caller: Caller,
    armed: bool,
}

impl StartLeaseRollbackGuard {
    fn new(udid: String, caller: Caller) -> Self {
        Self {
            udid,
            caller,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StartLeaseRollbackGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Err(err) = release_lease_report(&self.udid, true, &self.caller) {
                eprintln!(
                    "xcloom: warning: failed to release/shut down simulator {} after failed ux session start: {err:#}",
                    self.udid
                );
            }
            self.armed = false;
        }
    }
}

/// Live macOS entrypoint for `xcloom ux session start`.
pub fn run_ux_session_start(opts: &UxSessionStartOptions) -> Result<UxSessionState> {
    if !cfg!(target_os = "macos") {
        bail!("xcloom ux session start requires macOS with CoreSimulator");
    }
    validate_ux_session_dir(&opts.session_dir)?;
    validate_optional_input_path(opts.app.as_deref(), "app")?;
    validate_optional_input_path(opts.dsym.as_deref(), "dsym")?;
    let normalized_display = opts.display;
    let resolved_bundle = match (opts.bundle_id.as_deref(), opts.app.as_deref()) {
        (Some(bid), _) if !bid.trim().is_empty() => validate_bundle_id(bid.trim())?.to_string(),
        (_, Some(app)) => resolve_app_bundle_id(app, None)?,
        _ => bail!("xcloom ux session start requires --bundle-id <BUNDLE_ID> or --app <PATH.app>"),
    };

    // Acquire exclusive session lock and validate any existing `session.json` BEFORE leasing or
    // booting any simulator or installing `--app`.
    let canon_dir = prepare_confined_out_dir(&opts.session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_dir, "assets")?;
    let preferred_snapshot_root = ensure_confined_subdir(&canon_dir, "snapshots")?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    validate_session_dir_ready_for_start(&canon_dir)?;

    let mut slim_source = None;
    let (udid, device_name, iphone_duo, owned_record, mut rollback_guard) = match opts
        .udid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => {
            let strict_udid = validate_strict_sim_udid(explicit).with_context(|| {
                format!("invalid --udid '{explicit}' (canonical UUID required)")
            })?;
            let dev = resolve_target_device(strict_udid.as_str(), true)?;
            let duo = dev.is_iphone_duo();
            (dev.udid, dev.name, duo, None, None)
        }
        None => {
            let owner_pid = resolve_session_owner_pid(opts.owner_pid)?;
            let dt = opts.device_type.as_deref().unwrap_or("iPhone");
            let mut req = LeaseRequest::new(dt, Some(owner_pid), opts.ttl_secs.max(120));
            req.runtime_filter = opts.runtime.clone();
            req.min_os = opts.min_os.clone();
            req.slim = !opts.stock;
            let resolved =
                super::super::live_backend::explore_slim_plan(opts.app.as_deref(), opts.stock);
            req.slim_plan = resolved.plan;
            slim_source = Some(resolved.source);
            req.wait_secs = opts.wait_secs;
            let lease = lease_simulator_request(&req)?;
            let guard = StartLeaseRollbackGuard::new(
                lease.udid.clone(),
                Caller::Token(lease.token.clone()),
            );
            let dev = resolve_target_device(&lease.udid, true)?;
            let duo = dev.is_iphone_duo();
            (
                lease.udid.clone(),
                lease.device_name.clone(),
                duo,
                Some(lease),
                Some(guard),
            )
        }
    };

    if let Some(app_path) = opts.app.as_deref() {
        crate::sim_install_app(&udid, app_path)?;
    }

    let volume_anchor = sim_volume_anchor_for_app(&udid, &resolved_bundle);
    let cow_fallback_root = default_ux_cow_snapshots_root();
    let cow_ns = format!("session:{}", canon_dir.display());
    let snap_resolution = resolve_cow_snapshot_store_dir(
        &preferred_snapshot_root,
        volume_anchor.as_deref(),
        cow_fallback_root.as_deref(),
        &cow_ns,
    );
    let (snapshot_root, persisted_snap_dir, cow_fallback_note) = if snap_resolution
        .relocated_for_cow
    {
        let prep_relocated = (|| -> Result<PathBuf> {
            reject_symlink_components(
                &snap_resolution.store_dir,
                "relocated session snapshot store",
            )?;
            fs::create_dir_all(&snap_resolution.store_dir).with_context(|| {
                format!(
                    "creating relocated CoW snapshot store {}",
                    snap_resolution.store_dir.display()
                )
            })?;
            fs::canonicalize(&snap_resolution.store_dir).with_context(|| {
                format!(
                    "canonicalizing relocated CoW snapshot store {}",
                    snap_resolution.store_dir.display()
                )
            })
        })();
        match prep_relocated {
                Ok(canon_reloc) => (canon_reloc.clone(), Some(canon_reloc), None),
                Err(err) => (
                    preferred_snapshot_root.clone(),
                    None,
                    Some(format!(
                        "relocated CoW snapshot store '{}' was rejected/unavailable ({err:#}); falling back to '{}' (cross-volume EXDEV copy fallback may occur)",
                        snap_resolution.store_dir.display(),
                        preferred_snapshot_root.display()
                    )),
                ),
            }
    } else {
        let note = (!snap_resolution.same_volume_as_anchor)
            .then_some(snap_resolution.note)
            .flatten();
        (preferred_snapshot_root, None, note)
    };

    struct RelocatedSnapshotRollbackGuard {
        canon_session_dir: PathBuf,
        path: Option<PathBuf>,
    }
    impl Drop for RelocatedSnapshotRollbackGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.path {
                cleanup_relocated_session_snapshot_store(&self.canon_session_dir, p);
            }
        }
    }
    let mut snap_rollback_guard = RelocatedSnapshotRollbackGuard {
        canon_session_dir: canon_dir.clone(),
        path: persisted_snap_dir.clone(),
    };

    let mut backend = LiveSimExploreBackend::new_for_session(
        udid,
        device_name,
        iphone_duo,
        normalized_display,
        snapshot_root,
    );
    let owned_lease = rollback_guard.is_some();
    let mut state = ux_session_start_locked(
        opts,
        &resolved_bundle,
        &mut backend,
        owned_lease,
        owned_record,
        &canon_dir,
        persisted_snap_dir,
        cow_fallback_note,
    )?;
    snap_rollback_guard.path = None;
    if let Some(ref mut g) = rollback_guard {
        g.disarm();
    }
    state.slim_source = slim_source;
    Ok(state)
}

fn build_live_backend_from_record(
    canon_session_dir: &Path,
    record: &UxSessionRecord,
) -> Result<LiveSimExploreBackend> {
    if !cfg!(target_os = "macos") {
        bail!("xcloom ux session requires macOS with CoreSimulator");
    }
    let dev = resolve_target_device(&record.udid, true)?;
    let duo = dev.is_iphone_duo();
    let snapshot_root = resolve_session_snapshot_store(canon_session_dir, record)?;
    Ok(LiveSimExploreBackend::new_for_session(
        record.udid.clone(),
        record.device_name.clone(),
        duo,
        record.display,
        snapshot_root,
    ))
}

fn verify_and_renew_live_owned_lease(record: &UxSessionRecord) -> Result<()> {
    if !record.owned_lease {
        return Ok(());
    }
    let caller = record.lease_caller()?;
    let _ = renew_lease(&record.udid, Some(record.lease_ttl_secs), &caller)
        .with_context(|| {
            format!(
                "refusing to drive simulator {} for UX session '{}': owned lease expired or was taken over",
                record.udid, record.session_id
            )
        })?;
    Ok(())
}

/// Live macOS entrypoint for `xcloom ux session step`.
pub fn run_ux_session_step(
    session_dir: &Path,
    action: &UxSessionStepAction,
) -> Result<UxSessionStepResult> {
    action.validate()?;
    let canon_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    let record = load_session_record(&canon_dir)?;
    verify_and_renew_live_owned_lease(&record)?;
    let mut backend = build_live_backend_from_record(&canon_dir, &record)?;
    ux_session_step_locked(&canon_dir, action, &mut backend)
}

/// Live macOS entrypoint for `xcloom ux session checkpoint`.
pub fn run_ux_session_checkpoint(
    session_dir: &Path,
    name: &str,
) -> Result<UxSessionCheckpointResult> {
    validate_ux_checkpoint_name(name)?;
    if name == UX_SESSION_ROOT_SNAPSHOT {
        bail!(
            "checkpoint name '{}' is reserved for the baseline session snapshot and cannot be overwritten",
            UX_SESSION_ROOT_SNAPSHOT
        );
    }
    let canon_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    let record = load_session_record(&canon_dir)?;
    verify_and_renew_live_owned_lease(&record)?;
    let snaps_dir = resolve_session_snapshot_store(&canon_dir, &record)?;
    let mut backend = build_live_backend_from_record(&canon_dir, &record)?;
    ux_session_checkpoint_locked(&canon_dir, &snaps_dir, name, &mut backend)
}

/// Live macOS entrypoint for `xcloom ux session backtrack`.
pub fn run_ux_session_backtrack(
    session_dir: &Path,
    snapshot_name: Option<&str>,
) -> Result<UxSessionBacktrackResult> {
    let target_name = snapshot_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(UX_SESSION_ROOT_SNAPSHOT);
    validate_ux_checkpoint_name(target_name)?;
    let canon_dir = resolve_existing_session_dir(session_dir)?;
    let _assets_dir = ensure_confined_subdir(&canon_dir, "assets")?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    let record = load_session_record(&canon_dir)?;
    verify_and_renew_live_owned_lease(&record)?;
    let mut backend = build_live_backend_from_record(&canon_dir, &record)?;
    ux_session_backtrack_locked(&canon_dir, target_name, &mut backend)
}

/// Pure read-only entrypoint for `xcloom ux session status`.
pub fn run_ux_session_status(session_dir: &Path) -> Result<UxSessionStatusResult> {
    ux_session_status(session_dir)
}

/// Live macOS entrypoint for `xcloom ux session stop`. Holds ONE exclusive `SessionFileLock` across
/// load, best-effort restore/terminate, identity-verified owned-lease release, and atomic persistence.
pub fn run_ux_session_stop(session_dir: &Path, restore_root: bool) -> Result<UxSessionStopResult> {
    let canon_dir = resolve_existing_session_dir(session_dir)?;
    let _lock = SessionFileLock::acquire(&canon_dir)?;
    let record = load_session_record(&canon_dir)?;

    let mut backend_opt = if record.active {
        // Verify owned lease identity BEFORE interacting with the simulator (never restore/terminate
        // on a simulator another agent now owns!).
        let lease_ok = !record.owned_lease
            || verify_and_renew_owned_lease_in_dir(&lease_dir(), &record, now_epoch_secs()).is_ok();
        if lease_ok {
            build_live_backend_from_record(&canon_dir, &record).ok()
        } else {
            None
        }
    } else {
        None
    };

    // RAII fallback guard so even if `load_session_graph` or `persist_session_and_graph` fails
    // before the normal teardown step runs, our identity-verified owned lease is still released.
    let mut stop_lease_guard = if record.owned_lease && !record.released_and_shut_down {
        record
            .lease_caller()
            .ok()
            .map(|c| StartLeaseRollbackGuard::new(record.udid.clone(), c))
    } else {
        None
    };

    let mut releaser = |rec: &UxSessionRecord| -> (bool, Option<String>) {
        if let Some(ref mut g) = stop_lease_guard {
            g.disarm();
        }
        release_owned_lease_for_record_with(&mut crate::lease::SystemSimHost, &lease_dir(), rec)
    };

    ux_session_stop_locked(
        &canon_dir,
        backend_opt.as_mut(),
        restore_root,
        &mut releaser,
    )
}
