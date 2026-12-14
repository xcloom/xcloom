//! iOS Simulator multi-branch APFS container switching, rollback, and crash-recovery
//! orchestration (`xcloom branch switch-sim`).

use super::runtime_build::{validate_backend_url, validate_sim_bundle_id};
#[cfg(not(target_os = "macos"))]
use super::runtime_build::{validate_ios_sim_dylib_file, verify_patch_dylib_branch_identity};
#[cfg(target_os = "macos")]
use super::sim_launch::RealSimSwitchOps;
use super::sim_launch::SimSwitchOps;
use super::sim_store::{
    clear_directory_children, collect_known_store_pref_domains, next_local_nonce, now_unix_ms,
    read_branch_store_state, replace_container_from_snapshot, snapshot_container_atomic,
    stage_file_cow, validate_snapshot_marker, validate_store_root_marker, write_branch_store_state,
    write_snapshot_marker, write_store_root_marker, BranchSimProcessLock, BranchStoreState,
    ContainerReplaceCounts,
};
use super::{BRANCH_STAGE_TMP_SUBDIR, SNAPSHOT_MARKER_FILENAME, STORE_MARKER_FILENAME};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};
use xcloom_branches::BranchSandboxManager;
#[cfg(target_os = "macos")]
use xcloom_core::process_guard::TerminationSignalGuard;
use xcloom_sim::runtime_launch::AppGroupsInspection;
use xcloom_sim::validate_explicit_sim_udid;

/// Options for `xcloom branch switch-sim` and MCP `xcloom_branch` `action: switch_sim`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct SwitchSimRequest {
    pub udid: String,
    pub bundle_id: String,
    /// Target branch; may be empty only with `recover`.
    #[serde(default, alias = "branch_id")]
    pub branch: String,
    #[serde(default)]
    pub store: Option<PathBuf>,
    #[serde(default)]
    pub runtime_dylib: Option<PathBuf>,
    #[serde(default)]
    pub patch_dylib: Option<PathBuf>,
    #[serde(default)]
    pub backend_url: Option<String>,
    #[serde(default)]
    pub api_rewrite_hosts: Vec<String>,
    #[serde(default = "default_true")]
    pub preserve_state: bool,
    #[serde(default = "default_switch_sim_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub recover: bool,
}

fn default_true() -> bool {
    true
}

fn default_switch_sim_timeout_secs() -> u64 {
    15
}

fn non_empty_path(p: &Option<PathBuf>) -> Option<PathBuf> {
    p.clone().filter(|v| !v.as_os_str().is_empty())
}

impl SwitchSimRequest {
    /// Treat empty optional strings and paths (common in MCP calls) as absent.
    pub fn normalized(&self) -> Self {
        Self {
            udid: self.udid.trim().to_string(),
            bundle_id: self.bundle_id.trim().to_string(),
            branch: self.branch.trim().to_string(),
            store: non_empty_path(&self.store),
            runtime_dylib: non_empty_path(&self.runtime_dylib),
            patch_dylib: non_empty_path(&self.patch_dylib),
            backend_url: self.backend_url.clone().filter(|s| !s.trim().is_empty()),
            api_rewrite_hosts: self
                .api_rewrite_hosts
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            ..self.clone()
        }
    }
}

pub(super) struct BranchStorePaths {
    pub(super) root: PathBuf,
    pub(super) seed_dir: PathBuf,
    pub(super) branches_root: PathBuf,
    pub(super) state_file: PathBuf,
}

impl BranchStorePaths {
    pub(super) fn resolve(explicit: Option<&Path>, udid: &str, bundle_id: &str) -> Self {
        let root = match explicit {
            Some(p) => p.to_path_buf(),
            None => xcloom_core::cache_root::home_state_dir()
                .join("branch-sim-stores")
                .join(udid)
                .join(bundle_id),
        };
        Self {
            seed_dir: root.join("seed"),
            branches_root: root.join("branches"),
            state_file: root.join("active_branch.json"),
            root,
        }
    }
}

/// Restore the simulator app Data container, all live `cfprefsd` UserDefaults domains, and
/// `active_branch.json` back to `from_branch` (or `seed_dir` if there was no prior active branch).
///
/// Fails explicitly if `from_branch`'s preserved snapshot is missing or unreadable, or if container
/// replacement / UserDefaults sync / state write fails.
pub(super) fn restore_container_rollback_inner(
    ops: &dyn SimSwitchOps,
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    store: &BranchStorePaths,
    from_branch: Option<&str>,
    lenient_readback: bool,
) -> Result<Vec<String>> {
    let existing_domains = collect_known_store_pref_domains(
        bundle_id,
        container_path,
        &store.seed_dir,
        &store.branches_root,
    );
    let mut warnings = Vec::new();
    let mut sync_prefs = |prefs_dir: &Path| -> Result<()> {
        if lenient_readback {
            let (_s, warns) = ops.sync_all_user_defaults_from_snapshot_lenient(
                udid,
                bundle_id,
                container_path,
                prefs_dir,
                &existing_domains,
            )?;
            warnings.extend(warns);
        } else {
            let _s = ops.sync_all_user_defaults_from_snapshot(
                udid,
                bundle_id,
                container_path,
                prefs_dir,
                &existing_domains,
            )?;
        }
        Ok(())
    };
    if let Some(prev) = from_branch {
        let prev_slug = BranchSandboxManager::encode_branch_dir_slug(prev)?;
        let prev_dir = store.branches_root.join(prev_slug);
        if !prev_dir.is_dir() {
            bail!(
                "preserved snapshot for previous branch '{}' is missing at {}",
                prev,
                prev_dir.display()
            );
        }
        let _counts = replace_container_from_snapshot(&prev_dir, container_path)?;
        sync_prefs(&prev_dir.join("Library/Preferences"))?;
        write_branch_store_state(
            &store.state_file,
            &BranchStoreState::Active {
                branch_id: prev.to_string(),
                pid: 0,
                updated_at_ms: now_unix_ms(),
                udid: Some(udid.to_string()),
                bundle_id: Some(bundle_id.to_string()),
            },
        )?;
        return Ok(warnings);
    }
    if store.seed_dir.is_dir() {
        let _counts = replace_container_from_snapshot(&store.seed_dir, container_path)?;
    }
    sync_prefs(&store.seed_dir.join("Library/Preferences"))?;
    if store.state_file.exists() {
        fs::remove_file(&store.state_file)
            .with_context(|| format!("clearing {}", store.state_file.display()))?;
    }
    Ok(warnings)
}

pub(super) fn restore_container_rollback(
    ops: &dyn SimSwitchOps,
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    store: &BranchStorePaths,
    from_branch: Option<&str>,
) -> Result<()> {
    let _warns = restore_container_rollback_inner(
        ops,
        udid,
        bundle_id,
        container_path,
        store,
        from_branch,
        false,
    )?;
    Ok(())
}

pub(super) fn format_compound_rollback_error(
    switch_err: anyhow::Error,
    rollback_err: anyhow::Error,
    udid: &str,
    bundle_id: &str,
    target_branch: &str,
    from_branch: Option<&str>,
    store: &BranchStorePaths,
) -> anyhow::Error {
    let (preserved_label, preserved_path, recovery_branch) = match from_branch {
        Some(prev) => (
            format!("branch '{prev}' snapshot"),
            store.branches_root.join(prev.replace('/', "~")),
            prev.to_string(),
        ),
        None => (
            "initial seed snapshot".to_string(),
            store.seed_dir.clone(),
            target_branch.to_string(),
        ),
    };
    let recovery_cmd = format!(
        "xcloom branches switch-sim --udid {udid} --bundle-id {bundle_id} --branch {recovery_branch} --store {} (or force-recover without strict preference readback via: xcloom branches switch-sim --udid {udid} --bundle-id {bundle_id} --store {} --recover)",
        store.root.display(),
        store.root.display()
    );
    anyhow::anyhow!(
        "switch to branch '{target_branch}' failed AND automatic rollback failed!\n\
         - original switch error: {switch_err:#}\n\
         - rollback error: {rollback_err:#}\n\
         - container state: may currently contain partial/uncommitted state for branch '{target_branch}' (active_branch.json remains in 'switching' state)\n\
         - preserved source snapshot ({preserved_label}): {}\n\
         - recovery command: {recovery_cmd}",
        preserved_path.display()
    )
}

fn execute_recover_sim_store(
    req: &SwitchSimRequest,
    udid: &str,
    bundle_id: &str,
    ops: &dyn SimSwitchOps,
) -> Result<Value> {
    if !req.branch.trim().is_empty() {
        BranchSandboxManager::validate_branch_id(&req.branch)?;
    }
    let _process_lock = BranchSimProcessLock::try_acquire(&ops.lock_dir(), udid, bundle_id)?;
    let container_path = ops.validate_booted_and_container(udid, bundle_id)?;
    let store = BranchStorePaths::resolve(req.store.as_deref(), udid, bundle_id);
    let existing = validate_store_root_marker(&store.root).with_context(|| {
        format!(
            "refusing --recover on {}: missing or invalid {}",
            store.root.display(),
            STORE_MARKER_FILENAME
        )
    })?;
    if !existing.udid.eq_ignore_ascii_case(udid) || existing.bundle_id != bundle_id {
        bail!(
            "store {} belongs to simulator '{}' / bundle '{}' (refusing --recover for '{}' / '{}')",
            store.root.display(),
            existing.udid,
            existing.bundle_id,
            udid,
            bundle_id
        );
    }

    match read_branch_store_state(&store.state_file) {
        Some(BranchStoreState::Switching {
            from_branch,
            to_branch,
            udid: state_udid,
            bundle_id: state_bundle,
            ..
        }) => {
            if let Some(ref su) = state_udid
                && !su.eq_ignore_ascii_case(udid)
            {
                bail!(
                    "active_branch.json in {} belongs to simulator '{}' (refusing --recover for '{}')",
                    store.root.display(),
                    su,
                    udid
                );
            }
            if let Some(ref sb) = state_bundle
                && sb != bundle_id
            {
                bail!(
                    "active_branch.json in {} belongs to bundle '{}' (refusing --recover for '{}')",
                    store.root.display(),
                    sb,
                    bundle_id
                );
            }
            if let Some(ref prev) = from_branch {
                let prev_dir = store
                    .branches_root
                    .join(BranchSandboxManager::encode_branch_dir_slug(prev)?);
                validate_snapshot_marker(&prev_dir, "branch", Some(prev), udid, bundle_id)
                    .with_context(|| {
                        format!(
                            "refusing --recover from branch snapshot {} with missing/mismatched {}",
                            prev_dir.display(),
                            SNAPSHOT_MARKER_FILENAME
                        )
                    })?;
            } else if store.seed_dir.is_dir() {
                validate_snapshot_marker(&store.seed_dir, "seed", None, udid, bundle_id)
                    .with_context(|| {
                        format!(
                            "refusing --recover from seed snapshot {} with missing/mismatched {}",
                            store.seed_dir.display(),
                            SNAPSHOT_MARKER_FILENAME
                        )
                    })?;
            }
            ops.terminate_app(udid, bundle_id);
            let warnings = restore_container_rollback_inner(
                ops,
                udid,
                bundle_id,
                &container_path,
                &store,
                from_branch.as_deref(),
                true,
            )?;
            Ok(json!({
                "ok": true, "switch_mode": "recover", "recovered": true,
                "udid": udid, "bundle_id": bundle_id, "branch_id": from_branch,
                "aborted_target_branch_id": to_branch, "store": store.root,
                "container_path": container_path, "pid": 0, "warnings": warnings,
            }))
        }
        Some(BranchStoreState::Active { branch_id, .. }) => bail!(
            "store {} is not in switching state; no recovery needed (current state: active, branch '{}')",
            store.root.display(),
            branch_id
        ),
        None => bail!(
            "store {} is not in switching state; no recovery needed (no active_branch.json switching state found)",
            store.root.display()
        ),
    }
}

struct HydratedBranchStage {
    hydration: ContainerReplaceCounts,
    runtime_dylib_src: PathBuf,
    staged_runtime: PathBuf,
    staged_patch: Option<PathBuf>,
    evidence_log: PathBuf,
}

fn hydrate_and_stage_incoming_branch(
    ops: &dyn SimSwitchOps,
    udid: &str,
    bundle_id: &str,
    branch: &str,
    container_path: &Path,
    store: &BranchStorePaths,
    dylibs: (Option<PathBuf>, Option<&Path>),
) -> Result<HydratedBranchStage> {
    let (validated_runtime, validated_patch) = dylibs;
    let mgr = BranchSandboxManager::new(&store.seed_dir, &store.branches_root)?;
    let prov = mgr.ensure_branch(branch)?;
    write_snapshot_marker(&prov.path, "branch", Some(branch), udid, bundle_id)?;
    let existing_domains = collect_known_store_pref_domains(
        bundle_id,
        container_path,
        &store.seed_dir,
        &store.branches_root,
    );
    let hydration = replace_container_from_snapshot(&prov.path, container_path)?;
    let _ = ops.sync_all_user_defaults_from_snapshot(
        udid,
        bundle_id,
        container_path,
        &prov.path.join("Library/Preferences"),
        &existing_domains,
    )?;
    let runtime_dylib_src =
        ops.ensure_runtime_dylib(&store.root, udid, bundle_id, validated_runtime)?;
    let stage_dir = container_path.join("tmp").join(BRANCH_STAGE_TMP_SUBDIR);
    if stage_dir.exists() {
        clear_directory_children(&stage_dir)?;
    } else {
        fs::create_dir_all(&stage_dir)
            .with_context(|| format!("creating simulator stage dir {}", stage_dir.display()))?;
    }
    let staged_runtime = stage_dir.join("libXCLoomBranchRuntime.dylib");
    stage_file_cow(&runtime_dylib_src, &staged_runtime)?;
    let branch_slug = BranchSandboxManager::encode_branch_dir_slug(branch)?;
    let staged_patch = if let Some(patch_src) = validated_patch {
        let patch_name = patch_src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("branch_patch.dylib");
        let dst = stage_dir.join(format!("{branch_slug}-{patch_name}"));
        stage_file_cow(patch_src, &dst)?;
        Some(dst)
    } else {
        None
    };
    let evidence_log = stage_dir.join(format!(
        "switch-{branch_slug}-{}-{}.jsonl",
        std::process::id(),
        next_local_nonce()
    ));
    if evidence_log.exists() {
        fs::remove_file(&evidence_log)
            .with_context(|| format!("removing stale log {}", evidence_log.display()))?;
    }
    Ok(HydratedBranchStage {
        hydration,
        runtime_dylib_src,
        staged_runtime,
        staged_patch,
        evidence_log,
    })
}

fn snapshot_seed_and_outgoing_branch(
    ops: &dyn SimSwitchOps,
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    store: &BranchStorePaths,
    save_outgoing_branch: Option<&str>,
) -> Result<Vec<String>> {
    let known_domains = collect_known_store_pref_domains(
        bundle_id,
        container_path,
        &store.seed_dir,
        &store.branches_root,
    );
    let mut skipped_symlink_set = BTreeSet::new();
    if !store.seed_dir.is_dir() {
        skipped_symlink_set.extend(snapshot_container_atomic(container_path, &store.seed_dir)?);
        let _ = ops.export_all_user_defaults(
            udid,
            bundle_id,
            container_path,
            &store.seed_dir.join("Library/Preferences"),
            &known_domains,
        )?;
        write_snapshot_marker(&store.seed_dir, "seed", None, udid, bundle_id)?;
    } else if !store.seed_dir.join(SNAPSHOT_MARKER_FILENAME).exists() {
        let legacy_seed_ok = fs::read_dir(&store.seed_dir).ok().is_some_and(|entries| {
            entries.filter_map(Result::ok).all(|e| {
                matches!(
                    e.file_name().to_str(),
                    Some("Documents" | "Library" | "tmp")
                )
            })
        });
        if legacy_seed_ok {
            write_snapshot_marker(&store.seed_dir, "seed", None, udid, bundle_id)?;
        }
    }
    if let Some(prev_id) = save_outgoing_branch {
        let prev_dir = store
            .branches_root
            .join(BranchSandboxManager::encode_branch_dir_slug(prev_id)?);
        skipped_symlink_set.extend(snapshot_container_atomic(container_path, &prev_dir)?);
        let _ = ops.export_all_user_defaults(
            udid,
            bundle_id,
            container_path,
            &prev_dir.join("Library/Preferences"),
            &known_domains,
        )?;
        write_snapshot_marker(&prev_dir, "branch", Some(prev_id), udid, bundle_id)?;
    }
    Ok(skipped_symlink_set
        .into_iter()
        .map(|rel| format!("skipped symlink '{rel}' while snapshotting simulator container (symlinks are not materialized into branch snapshots)"))
        .collect())
}

pub(super) fn execute_switch_sim_with_ops(
    req: &SwitchSimRequest,
    cancel: Option<&Arc<AtomicBool>>,
    ops: &dyn SimSwitchOps,
) -> Result<Value> {
    let t0 = Instant::now();

    // 1. Fail-closed pure input validation before touching CoreSimulator or disk.
    let udid = validate_explicit_sim_udid(&req.udid)?;
    let bundle_id = validate_sim_bundle_id(&req.bundle_id)?;
    if req.timeout_secs == 0 {
        bail!("--timeout-secs must be greater than zero");
    }
    if req.recover {
        return execute_recover_sim_store(req, udid, bundle_id, ops);
    }

    if req.branch.trim().is_empty() {
        bail!("invalid branch_id '': --branch is required unless --recover is passed");
    }
    BranchSandboxManager::validate_branch_id(&req.branch)?;
    let backend_url = req
        .backend_url
        .as_deref()
        .map(validate_backend_url)
        .transpose()?;
    let api_rewrite_hosts = xcloom_branches::normalize_api_rewrite_hosts(&req.api_rewrite_hosts)?;
    if !api_rewrite_hosts.is_empty() && backend_url.is_none() {
        bail!("--api-rewrite-hosts requires --backend-url");
    }
    let (validated_runtime, validated_patch, patch_identity_source) = ops.validate_input_dylibs(
        req.runtime_dylib.as_deref(),
        req.patch_dylib.as_deref(),
        &req.branch,
    )?;
    let _process_lock = BranchSimProcessLock::try_acquire(&ops.lock_dir(), udid, bundle_id)?;
    let container_path = ops.validate_booted_and_container(udid, bundle_id)?;
    let app_groups_inspection = ops.read_app_groups(udid, bundle_id);

    let store = BranchStorePaths::resolve(req.store.as_deref(), udid, bundle_id);
    fs::create_dir_all(&store.root)
        .with_context(|| format!("creating sandbox store {}", store.root.display()))?;
    write_store_root_marker(&store.root, udid, bundle_id)?;

    ops.terminate_app(udid, bundle_id);
    let mut recovered_from_interrupted_switch = false;
    let previous_branch_id = match read_branch_store_state(&store.state_file) {
        Some(BranchStoreState::Switching { from_branch, .. }) => {
            restore_container_rollback(
                ops,
                udid,
                bundle_id,
                &container_path,
                &store,
                from_branch.as_deref(),
            )
            .with_context(|| {
                format!(
                    "failed recovering store {} from interrupted 'switching' state; run `xcloom branches switch-sim --udid {udid} --bundle-id {bundle_id} --store {} --recover` to force-recover and report readback mismatches as warnings",
                    store.root.display(),
                    store.root.display()
                )
            })?;
            recovered_from_interrupted_switch = true;
            from_branch
        }
        Some(BranchStoreState::Active { branch_id, .. }) => Some(branch_id),
        None => None,
    };
    let t1 = Instant::now();

    let save_outgoing = (req.preserve_state && !recovered_from_interrupted_switch)
        .then_some(previous_branch_id.as_deref())
        .flatten();
    let mut warnings = snapshot_seed_and_outgoing_branch(
        ops,
        udid,
        bundle_id,
        &container_path,
        &store,
        save_outgoing,
    )?;
    let shared_not_isolated = match &app_groups_inspection {
        AppGroupsInspection::Known(groups) => {
            if !groups.is_empty() {
                warnings.push(format!(
                    "app declares shared App Group(s) {} which live outside the per-app Data container and are NOT isolated between branches (reported in shared_not_isolated.app_groups)",
                    groups.join(", ")
                ));
            }
            json!({ "app_groups_status": "known", "app_groups": groups })
        }
        AppGroupsInspection::Unknown { reason } => {
            warnings.push(format!(
                "could not determine app App Group entitlements (shared_not_isolated.app_groups_status='unknown'): {reason}"
            ));
            json!({ "app_groups_status": "unknown", "app_groups": Value::Null, "app_groups_reason": reason })
        }
    };

    write_branch_store_state(
        &store.state_file,
        &BranchStoreState::Switching {
            from_branch: previous_branch_id.clone(),
            to_branch: req.branch.clone(),
            started_at_ms: now_unix_ms(),
            udid: Some(udid.to_string()),
            bundle_id: Some(bundle_id.to_string()),
        },
    )?;
    let t2 = Instant::now();

    let rollback_or_compound = |switch_err: anyhow::Error| -> anyhow::Error {
        ops.terminate_app(udid, bundle_id);
        match restore_container_rollback(
            ops,
            udid,
            bundle_id,
            &container_path,
            &store,
            previous_branch_id.as_deref(),
        ) {
            Ok(()) => anyhow::anyhow!(
                "{switch_err:#} (rolled back to {}; app stopped (pid: 0))",
                previous_branch_id.as_deref().unwrap_or("seed baseline")
            ),
            Err(rb_err) => format_compound_rollback_error(
                switch_err,
                rb_err,
                udid,
                bundle_id,
                &req.branch,
                previous_branch_id.as_deref(),
                &store,
            ),
        }
    };

    let stage = match hydrate_and_stage_incoming_branch(
        ops,
        udid,
        bundle_id,
        &req.branch,
        &container_path,
        &store,
        (validated_runtime, validated_patch.as_deref()),
    ) {
        Ok(v) => v,
        Err(err) => return Err(rollback_or_compound(err)),
    };
    let t3 = Instant::now();

    let timeout = Duration::from_secs(req.timeout_secs);
    let outcome = match ops.launch_and_wait_ready(
        udid,
        bundle_id,
        &req.branch,
        &container_path,
        &stage.staged_runtime,
        stage.staged_patch.as_deref(),
        backend_url,
        &api_rewrite_hosts,
        &stage.evidence_log,
        timeout,
        cancel,
    ) {
        Ok(v) => v,
        Err(err) => return Err(rollback_or_compound(err)),
    };
    let (launched_pid, runtime_evidence, ready_evidence) = (
        outcome.pid,
        outcome.runtime_evidence,
        outcome.ready_evidence,
    );
    let t4 = Instant::now();

    let verify_step = (|| -> Result<()> {
        if validated_patch.is_some() {
            if runtime_evidence["dlopen_status"].as_str() != Some("ok") {
                bail!(
                    "expected dlopen_status='ok' for patch dylib inside pid={launched_pid}, got: {} ({})",
                    runtime_evidence["dlopen_status"],
                    runtime_evidence["dlopen_error"]
                );
            }
            let applied = runtime_evidence["applied_swift"].as_u64().unwrap_or(0)
                + runtime_evidence["applied_objc"].as_u64().unwrap_or(0);
            if applied == 0 {
                bail!(
                    "patch dylib loaded in pid={launched_pid} but rebound 0 Swift and 0 Objective-C symbols, so none of the branch code runs"
                );
            }
        }
        if let Some(patch_bid) = runtime_evidence["patch_branch_id"].as_str()
            && patch_bid != req.branch
        {
            bail!(
                "live patch_branch_id '{patch_bid}' does not match requested branch '{}'",
                req.branch
            );
        }
        write_branch_store_state(
            &store.state_file,
            &BranchStoreState::Active {
                branch_id: req.branch.clone(),
                pid: launched_pid,
                updated_at_ms: now_unix_ms(),
                udid: Some(udid.to_string()),
                bundle_id: Some(bundle_id.to_string()),
            },
        )
    })();
    if let Err(err) = verify_step {
        return Err(rollback_or_compound(err));
    }
    let t5 = Instant::now();
    let (m1, m2, m3, m4, m5) = (
        t1.duration_since(t0).as_millis(),
        t2.duration_since(t0).as_millis(),
        t3.duration_since(t0).as_millis(),
        t4.duration_since(t0).as_millis(),
        t5.duration_since(t0).as_millis(),
    );

    Ok(json!({
        "ok": true, "switch_mode": "simulator_cold_relaunch",
        // Without --patch-dylib only the data container (and backend URL) changes: the code
        // running is the installed baseline binary.
        "code_source": if validated_patch.is_some() { "patch_dylib" } else { "baseline" },
        "timing_model": "cold_relaunch_to_first_active_runloop",
        "readiness_event": ready_evidence["ready_source"],
        "udid": udid, "bundle_id": bundle_id, "branch_id": req.branch,
        "previous_branch_id": previous_branch_id,
        "recovered_from_interrupted_switch": recovered_from_interrupted_switch,
        "store": store.root, "container_path": container_path, "pid": launched_pid,
        "prepare_sim_ms": m1, "save_outgoing_ms": m2.saturating_sub(m1),
        "hydrate_incoming_ms": m3.saturating_sub(m2),
        "launch_to_first_runloop_ms": m4.saturating_sub(m3),
        "verify_ms": m5.saturating_sub(m4), "total_switch_ms": m5,
        "clonefile_files": stage.hydration.clonefile_count,
        "files_hydrated": stage.hydration.files_hydrated,
        "copy_fallback_files": stage.hydration.copy_fallback_count,
        "preserve_state": req.preserve_state,
        "runtime_dylib": stage.runtime_dylib_src, "patch_dylib": validated_patch,
        "patch_identity_verified_via": patch_identity_source,
        "backend_url": backend_url,
        "api_rewrite_hosts": api_rewrite_hosts,
        "evidence_log": stage.evidence_log,
        "runtime_evidence": runtime_evidence, "ready_evidence": ready_evidence,
        "shared_not_isolated": shared_not_isolated, "warnings": warnings,
    }))
}

pub fn execute_switch_sim(req: &SwitchSimRequest) -> Result<Value> {
    execute_switch_sim_cancellable(req, None)
}

pub fn execute_switch_sim_cancellable(
    req: &SwitchSimRequest,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<Value> {
    #[cfg(target_os = "macos")]
    {
        let ops = RealSimSwitchOps {
            sig_guard: cancel.is_none().then(TerminationSignalGuard::install),
        };
        execute_switch_sim_with_ops(req, cancel, &ops)
    }

    #[cfg(not(target_os = "macos"))]
    {
        // Still run pure input validation on non-macOS before returning the platform error.
        if !req.recover || !req.branch.trim().is_empty() {
            BranchSandboxManager::validate_branch_id(&req.branch)?;
        }
        if req.timeout_secs == 0 {
            bail!("--timeout-secs must be greater than zero");
        }
        let _udid = validate_explicit_sim_udid(&req.udid)?;
        let _bundle_id = validate_sim_bundle_id(&req.bundle_id)?;
        if !req.recover {
            if let Some(raw) = req.backend_url.as_deref() {
                let _url = validate_backend_url(raw)?;
            }
            if let Some(p) = req.runtime_dylib.as_deref() {
                let _rt = validate_ios_sim_dylib_file("runtime-dylib", p)?;
            }
            if let Some(p) = req.patch_dylib.as_deref() {
                let (canon, _) = validate_ios_sim_dylib_file("patch-dylib", p)?;
                let _id = verify_patch_dylib_branch_identity(&canon, &req.branch)?;
            }
        }
        let _unused = (cancel, execute_switch_sim_with_ops);
        bail!("xcloom branch switch-sim requires macOS with CoreSimulator and xcrun simctl");
    }
}
