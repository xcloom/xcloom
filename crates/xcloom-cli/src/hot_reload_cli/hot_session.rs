//! `.xcloom/hot-session.json`: the hot-reload session `xcloom run`, `xcloom dev` and `xcloom hot
//! --reload` share (target app, simulator and its kept lease, agent port, tunnel room, loopback
//! token), written owner-only.

use super::DEFAULT_HOT_AGENT_PORT;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const HOT_SESSION_REL_PATH: &str = ".xcloom/hot-session.json";
const HOT_SESSION_LOCK_REL_PATH: &str = ".xcloom/hot-session.json.lock";
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Active hot-reload session metadata written by `xcloom dev` and `xcloom hot --reload`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct HotSessionState {
    #[serde(default)]
    pub(crate) scheme: String,
    #[serde(default)]
    pub(crate) platform: String,
    #[serde(default)]
    pub(crate) bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) app_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) udid: Option<String>,
    #[serde(default = "default_hot_port")]
    pub(crate) hot_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) room_id: Option<String>,
    #[serde(default)]
    pub(crate) updated_unix: u64,
    /// Token of the simulator lease `xcloom run` kept for `udid`; each reload renews it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sim_lease_token: Option<String>,
    /// Exact Direct Engine build variant that produced the running app for this session, used to
    /// prevent cross-variant `hot-index.json` shadowing when multiple variants exist on disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) build_variant: Option<xcloom_direct::BuildVariant>,
    /// Monotonic C-1 incremental resource-patch generation counter for this session.
    #[serde(default)]
    pub(crate) resource_patch_gen: u64,
    /// Resource paths modified during this session (`path -> is_deletion`) so host recovery on
    /// `resource_stack_full` can reset and push one cumulative patch.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) session_modified_resources: BTreeMap<PathBuf, bool>,
    /// Set whenever a device resource overlay reset was attempted (including timeouts) and the
    /// cumulative replacement push or full rebuild has not yet succeeded; forces subsequent
    /// resource reloads to push the full cumulative session union (never a single isolated file).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) needs_cumulative_repush: bool,
}

fn default_hot_port() -> u16 {
    DEFAULT_HOT_AGENT_PORT
}

pub(crate) fn hot_session_path(repo_real: &Path) -> PathBuf {
    repo_real.join(HOT_SESSION_REL_PATH)
}

pub(crate) fn load_hot_session_state(repo_real: &Path) -> Option<HotSessionState> {
    let raw = fs::read_to_string(hot_session_path(repo_real)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub(crate) fn load_hot_session_token(repo_real: &Path) -> Option<String> {
    let raw = fs::read_to_string(hot_session_path(repo_real)).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("runner_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn lock_hot_session_file(repo_real: &Path) -> std::io::Result<xcloom_core::fs_safe::LockedFile> {
    let lock_path = repo_real.join(HOT_SESSION_LOCK_REL_PATH);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    xcloom_core::fs_safe::LockedFile::lock_exclusive(file)
}

fn write_private_file_0600(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, bytes)?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Save (or update) `.xcloom/hot-session.json` with a tunnel room ID created by
/// `xcloom dev --device tunnel` so `xcloom hot --reload --platform ios` finds the room even when
/// `--skip-initial-build` skips the build/install step.
pub(crate) fn save_dev_tunnel_hot_session_room(
    repo_real: &Path,
    scheme: &str,
    hot_port: u16,
    room_id: &str,
) {
    let trimmed_room = room_id.trim();
    if trimmed_room.is_empty() {
        return;
    }
    let trimmed_scheme = scheme.trim();
    let Ok(_guard) = lock_hot_session_file(repo_real) else {
        eprintln!(
            "warning: failed to acquire exclusive lock on {}; refusing unlocked session update",
            repo_real.join(HOT_SESSION_LOCK_REL_PATH).display()
        );
        return;
    };
    let state = match load_hot_session_state(repo_real) {
        Some(mut prev) => {
            if !trimmed_scheme.is_empty() {
                prev.scheme = trimmed_scheme.to_string();
            }
            prev.platform = "ios".to_string();
            prev.hot_port = hot_port;
            prev.room_id = Some(trimmed_room.to_string());
            prev
        }
        None => HotSessionState {
            scheme: trimmed_scheme.to_string(),
            platform: "ios".to_string(),
            bundle_id: String::new(),
            app_path: None,
            udid: None,
            hot_port,
            room_id: Some(trimmed_room.to_string()),
            updated_unix: 0,
            sim_lease_token: None,
            build_variant: None,
            ..Default::default()
        },
    };
    save_hot_session_state_locked(repo_real, &state);
}

pub(crate) struct FallbackHotSessionMeta<'a> {
    pub(crate) scheme: &'a str,
    pub(crate) build_plat: &'a str,
    pub(crate) bundle_id: String,
    pub(crate) app_path: Option<PathBuf>,
    pub(crate) udid: Option<String>,
    pub(crate) hot_port: u16,
}

pub(crate) fn build_fallback_hot_session_state(
    prior_state: Option<&HotSessionState>,
    reset_confirmed: bool,
    meta: FallbackHotSessionMeta<'_>,
) -> HotSessionState {
    let existing_room_id = prior_state
        .and_then(|s| s.room_id.clone())
        .filter(|r| !r.trim().is_empty());
    let existing_variant = prior_state.and_then(|s| s.build_variant);
    // Keep the kept-simulator lease token while the reload still targets that simulator.
    let sim_lease_token = prior_state
        .filter(|s| s.udid.is_some() && s.udid == meta.udid)
        .and_then(|s| s.sim_lease_token.clone());
    let (resource_patch_gen, session_modified_resources, needs_cumulative_repush) =
        if reset_confirmed {
            (0, BTreeMap::new(), false)
        } else {
            (
                prior_state.map(|s| s.resource_patch_gen).unwrap_or(0),
                prior_state
                    .map(|s| s.session_modified_resources.clone())
                    .unwrap_or_default(),
                true,
            )
        };
    HotSessionState {
        scheme: meta.scheme.to_string(),
        platform: meta.build_plat.to_string(),
        bundle_id: meta.bundle_id,
        app_path: meta.app_path,
        udid: meta.udid,
        hot_port: meta.hot_port,
        room_id: existing_room_id,
        updated_unix: 0,
        sim_lease_token,
        build_variant: existing_variant,
        resource_patch_gen,
        session_modified_resources,
        needs_cumulative_repush,
    }
}

/// Records the simulator `xcloom run` kept, so `xcloom hot --reload` installs into it (not into
/// whichever simulator happens to be booted) and renews its lease.
pub(crate) fn save_run_hot_session(
    repo_real: &Path,
    scheme: &str,
    bundle_id: &str,
    app_path: &Path,
    kept: &xcloom_sim::lease::KeptLease,
    build_variant: xcloom_direct::BuildVariant,
) {
    let prior = load_hot_session_state(repo_real);
    let mut state = build_fallback_hot_session_state(
        prior.as_ref(),
        true,
        FallbackHotSessionMeta {
            scheme,
            build_plat: "ios-simulator",
            bundle_id: bundle_id.to_string(),
            app_path: Some(app_path.to_path_buf()),
            udid: Some(kept.udid.clone()),
            hot_port: DEFAULT_HOT_AGENT_PORT,
        },
    );
    state.sim_lease_token = Some(kept.token.to_string());
    state.build_variant = Some(build_variant);
    save_hot_session_state(repo_real, &state);
}

/// Renews the lease of the simulator `xcloom run` kept for this session, so it shuts down only
/// after that long without a reload. Best effort: an expired or released lease is left alone.
pub(super) fn renew_kept_run_simulator(session: &HotSessionState) {
    let (Some(udid), Some(token)) = (session.udid.as_deref(), session.sim_lease_token.as_deref())
    else {
        return;
    };
    if let Ok(token) = xcloom_sim::lease::LeaseToken::parse(token) {
        let _ =
            xcloom_sim::lease::renew_lease(udid, None, &xcloom_sim::lease::Caller::Token(token));
    }
}

fn save_hot_session_state_locked(repo_real: &Path, state: &HotSessionState) {
    let path = hot_session_path(repo_real);
    let mut updated = state.clone();
    updated.updated_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let existing_token = load_hot_session_state(repo_real)
        .filter(|prev| prev.hot_port == updated.hot_port)
        .and_then(|_| load_hot_session_token(repo_real));
    let runner_token = xcloom_canvas::lookup_hot_agent_token(updated.hot_port)
        .or_else(|| {
            std::env::var("XCLOOM_RUNNER_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or(existing_token);
    if let Ok(mut val) = serde_json::to_value(&updated) {
        if let (Some(obj), Some(tok)) = (val.as_object_mut(), runner_token) {
            obj.insert("runner_token".to_string(), Value::String(tok));
        }
        if let Ok(body) = serde_json::to_string_pretty(&val) {
            let _ = write_private_file_0600(&path, format!("{body}\n").as_bytes());
        }
    }
}

pub(crate) fn save_hot_session_state(repo_real: &Path, state: &HotSessionState) {
    let Ok(_guard) = lock_hot_session_file(repo_real) else {
        eprintln!(
            "warning: failed to acquire exclusive lock on {}; refusing unlocked write",
            repo_real.join(HOT_SESSION_LOCK_REL_PATH).display()
        );
        return;
    };
    save_hot_session_state_locked(repo_real, state);
}

/// Atomically read, mutate, and persist `.xcloom/hot-session.json` under an exclusive
/// `LockedFile` advisory lock so concurrent `xcloom hot --hook` invocations never clobber updates.
pub(crate) fn update_hot_session_state_locked(
    repo_real: &Path,
    mutate: impl FnOnce(&mut HotSessionState),
) {
    let Ok(_guard) = lock_hot_session_file(repo_real) else {
        eprintln!(
            "warning: failed to acquire exclusive lock on {}; refusing unlocked update",
            repo_real.join(HOT_SESSION_LOCK_REL_PATH).display()
        );
        return;
    };
    if let Some(mut existing) = load_hot_session_state(repo_real) {
        mutate(&mut existing);
        save_hot_session_state_locked(repo_real, &existing);
    }
}
