//! Persistent async Unix Domain Socket server hoisting [`SimSessionManager`] +
//! [`NativeHidPool`] + warm `@eN` unified snapshot cache + auto-expiring idle reaper.

use super::hid::NativeHidPool;
use super::protocol::{
    DaemonActionResult, DaemonAfterSnapshot, DaemonLaunchResult, DaemonRequest, DaemonResponse,
    DaemonScreenshotResult, DaemonSettleResult, DaemonSnapshotResult, DaemonStatus,
};
use super::{should_fallback_to_axe, BootTokenQuery};
use crate::boot::{resolve_target_udid, BootOptions, SimPlatformFamily};
use crate::display::SimDisplayTarget;
use crate::lease::{sim_lease_lock_dir, SimLeaseGuard};
use crate::session::{
    BootedSimInfo, LumaHash16x16, SessionInvalidationReason, SettleMode, SimGestureReceipt,
    SimSession, SimSessionBackend, SimSessionFrame, SimSessionGesture, SimSessionManager,
    SystemSimSessionBackend,
};
use crate::telemetry::{
    capture_telemetry_pre_state, diff_ui_trees, finalize_action_outcome, SimActionKind,
};
use crate::tree::{
    format_agent_snapshot, invalidate_tree_cache, is_ref_selector,
    load_tree_cache_for_display_with_age, normalize_sim_button, resolve_hid_keycode,
    save_tree_cache_for_display_with_boot_token, ParsedAxTree, UiElementNode, UiTreeFilterOptions,
    UiTreeSnapshot, DEFAULT_TREE_CACHE_TTL,
};
use crate::udid::SimUdid;
use crate::view_inspector::{
    clear_active_inspector_state, discover_hot_agent_endpoint, discover_view_inspector_endpoint,
    inspector_hierarchy_to_parsed_ax_tree, launch_app_with_view_inspector, ViewInspectorClient,
};
use crate::{
    capture_native_ax_tree_only, sim_open_url, sim_press_button_axe_fallback,
    sim_press_key_axe_fallback,
};
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Mutex};

mod handler;
mod listener;
mod session_backend;

pub use listener::*;
pub use session_backend::*;

/// What a selector action resolves its target against.
#[derive(Clone, Copy)]
struct TargetQuery<'a> {
    udid: &'a SimUdid,
    display: Option<SimDisplayTarget>,
    include_private_views: bool,
    inspect_bundle_id: Option<&'a str>,
    expected_boot_token: Option<&'a str>,
    opts: crate::selector::SelectOptions,
}

/// The point a selector action sends, the element it resolved to, and the tree it came from.
#[derive(Debug)]
struct TargetCoords {
    x: f64,
    y: f64,
    desc: String,
    node: Option<UiElementNode>,
    snapshot: Option<UiTreeSnapshot>,
}

#[derive(Clone)]
struct CachedSnapshot {
    snapshot: UiTreeSnapshot,
    expires_at: Instant,
}

/// Shared state of the resident `xcloom sim daemon`.
pub struct SimDaemonState {
    socket_path: PathBuf,
    /// Tokio's clock, so a test with a paused runtime can run the idle exit without waiting.
    started_at: tokio::time::Instant,
    last_activity_ms: AtomicU64,
    in_flight: AtomicUsize,
    idle_timeout: Duration,
    sessions: Arc<SimSessionManager>,
    native_hid: Arc<NativeHidPool>,
    snapshots: Mutex<HashMap<(SimUdid, String), CachedSnapshot>>,
    active_inspect_bundle: Mutex<HashMap<SimUdid, String>>,
    owned_leases: Mutex<HashMap<SimUdid, SimLeaseGuard>>,
    shutdown_requested: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
    /// Replaces [`request_deadline`] for every request (tests).
    deadline_override: std::sync::Mutex<Option<Duration>>,
    /// Test-only: skip live CoreSimulator AX / `simctl` probes during cached-ref occlusion checks
    /// when a unit test exercises daemon cache/reboot semantics against a mock UDID.
    #[cfg(test)]
    skip_live_ax_check: AtomicBool,
}

/// Error code of a request the daemon gave up on at its deadline.
pub const DAEMON_REQUEST_TIMEOUT: &str = "daemon_request_timeout";

/// Longest the daemon works on one request before it answers with
/// [`DAEMON_REQUEST_TIMEOUT`]. Without it, a request stuck in CoreSimulator kept `in_flight`
/// above zero, so the idle exit never ran and the daemon stayed wedged for hours.
pub fn request_deadline(req: &DaemonRequest) -> Duration {
    const BASE: Duration = Duration::from_secs(120);
    match req {
        DaemonRequest::CaptureScreenshot { req } => {
            crate::capture::screenshot_deadline(req) + Duration::from_secs(30)
        }
        DaemonRequest::Act { options, .. } => {
            BASE + Duration::from_millis(
                options
                    .settle_timeout_ms
                    .saturating_add(options.wait_change_ms.unwrap_or(0)),
            )
        }
        // Waiting for a pool slot and booting a simulator take minutes.
        DaemonRequest::EnsureLease { .. } => Duration::from_secs(900),
        _ => BASE,
    }
}

/// The request's `op` tag, for messages.
fn request_op_name(req: &DaemonRequest) -> String {
    serde_json::to_value(req)
        .ok()
        .and_then(|v| v.get("op").and_then(|o| o.as_str()).map(str::to_string))
        .unwrap_or_else(|| "request".to_string())
}

/// Decrements `in_flight` however the request ends, including when its future is dropped at
/// the deadline.
struct InFlight<'a>(&'a AtomicUsize);

impl<'a> InFlight<'a> {
    fn enter(n: &'a AtomicUsize) -> Self {
        n.fetch_add(1, Ordering::SeqCst);
        Self(n)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl SimDaemonState {
    pub fn new(
        socket_path: PathBuf,
        idle_timeout: Duration,
        sessions: Arc<SimSessionManager>,
        native_hid: Arc<NativeHidPool>,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            socket_path,
            started_at: tokio::time::Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            in_flight: AtomicUsize::new(0),
            idle_timeout,
            sessions,
            native_hid,
            snapshots: Mutex::new(HashMap::new()),
            active_inspect_bundle: Mutex::new(HashMap::new()),
            owned_leases: Mutex::new(HashMap::new()),
            shutdown_requested: AtomicBool::new(false),
            deadline_override: std::sync::Mutex::new(None),
            #[cfg(test)]
            skip_live_ax_check: AtomicBool::new(false),
            shutdown_tx,
        }
    }

    #[cfg(test)]
    fn disable_live_ax_check_for_test(&self) {
        self.skip_live_ax_check.store(true, Ordering::SeqCst);
    }

    fn snapshot_cache_key(udid: &SimUdid, display: Option<SimDisplayTarget>) -> (SimUdid, String) {
        (udid.clone(), crate::display::cache_suffix(display))
    }

    async fn invalidate_udid_snapshots(&self, udid: &SimUdid) {
        self.snapshots.lock().await.retain(|(u, _), _| u != udid);
    }

    /// Evict all cached UI snapshots, disk tree cache, active inspector bundle + disk state,
    /// warm native HID handles, and native framebuffer capture handles for `udid`.
    /// Offloads blocking locks/filesystem cleanup to `spawn_blocking` so async workers stay free.
    async fn evict_udid_caches(&self, udid: &SimUdid) {
        self.invalidate_udid_snapshots(udid).await;
        self.active_inspect_bundle.lock().await.remove(udid);
        let u_clone = udid.clone();
        let native_hid = Arc::clone(&self.native_hid);
        let _ = tokio::task::spawn_blocking(move || {
            clear_active_inspector_state(u_clone.as_str());
            invalidate_tree_cache(u_clone.as_str());
            native_hid.invalidate(&u_clone);
            crate::capture::invalidate_native_capture(u_clone.as_str());
        })
        .await;
    }

    /// Return a live [`SimSession`] verified against the simulator's current boot generation.
    /// Evicts stale pre-reboot snapshots, inspector state, HID handles, and capture handles
    /// whenever the simulator rebooted or transitioned out of `Booted`.
    async fn ensure_live_session(&self, udid: &SimUdid) -> Result<Arc<SimSession>> {
        match self.sessions.get_or_connect_checked(udid.as_str()).await {
            Ok((session, reconnected)) => {
                if reconnected {
                    self.evict_udid_caches(udid).await;
                }
                Ok(session)
            }
            Err(err) => {
                self.evict_udid_caches(udid).await;
                Err(err)
            }
        }
    }

    async fn get_fresh_cached_snapshot(
        &self,
        udid: &SimUdid,
        display: Option<SimDisplayTarget>,
    ) -> Option<UiTreeSnapshot> {
        let key = Self::snapshot_cache_key(udid, display);
        let mut guard = self.snapshots.lock().await;
        match guard.get(&key) {
            Some(c) if Instant::now() <= c.expires_at => Some(c.snapshot.clone()),
            Some(_) => {
                guard.remove(&key);
                None
            }
            None => None,
        }
    }

    fn touch(&self) {
        let ms = self
            .started_at
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        self.last_activity_ms.store(ms, Ordering::Relaxed);
    }

    fn idle_duration(&self) -> Duration {
        let now = self
            .started_at
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        Duration::from_millis(now.saturating_sub(last))
    }

    async fn resolve_udid_fast(&self, raw: &str) -> Result<SimUdid> {
        let trimmed = raw.trim();
        if let Ok(parsed) = SimUdid::parse(trimmed) {
            return Ok(parsed);
        }
        // An implicit target (empty or `booted`) is resolved against the live device set every
        // time, never from a cached session: with more than one simulator booted it is refused
        // (see `boot::AmbiguousBootedSimulator`), since the others may be another project's.
        // Fast in-process CoreSimulator lookup before falling back to `simctl list`.
        let native_hid = Arc::clone(&self.native_hid);
        let q = trimmed.to_string();
        tokio::task::spawn_blocking(move || {
            if let Ok(info) = native_hid.resolve_booted_device(&q) {
                return Ok(info.udid);
            }
            let u = resolve_target_udid(&q, true)?;
            SimUdid::parse(&u)
        })
        .await
        .map_err(|e| anyhow::anyhow!("resolve_udid task panicked: {e}"))?
    }

    async fn capture_unified_snapshot(
        &self,
        udid: &SimUdid,
        display: Option<SimDisplayTarget>,
        include_private_views: bool,
        inspect_bundle_id: Option<&str>,
        inspect_port: Option<u16>,
        boot_token: Option<&str>,
    ) -> Result<DaemonSnapshotResult> {
        self.capture_unified_parsed(
            udid,
            display,
            include_private_views,
            inspect_bundle_id,
            inspect_port,
            boot_token,
        )
        .await
        .map(|(result, _)| result)
    }

    /// [`Self::capture_unified_snapshot`], also returning the parsed tree (raw hierarchy and one
    /// path per snapshot element) that occlusion checks need.
    async fn capture_unified_parsed(
        &self,
        udid: &SimUdid,
        display: Option<SimDisplayTarget>,
        include_private_views: bool,
        inspect_bundle_id: Option<&str>,
        inspect_port: Option<u16>,
        boot_token: Option<&str>,
    ) -> Result<(DaemonSnapshotResult, ParsedAxTree)> {
        let t0 = Instant::now();
        let opts = UiTreeFilterOptions {
            include_private_views,
        };
        let u_str = udid.as_str().to_string();
        let disp = display;

        // 1. Primary Accessibility tree via native CoreSimulator AX (zero `axe`).
        let ax_res =
            tokio::task::spawn_blocking(move || capture_native_ax_tree_only(&u_str, disp, opts))
                .await
                .map_err(|e| anyhow::anyhow!("capture_native_ax_tree_only task panicked: {e}"))?;

        // 2. Optional in-app debug View Inspector (`--inspect`) or active `libXCLoomHotAgent.dylib`
        //    endpoint (auto-discovered even without explicit `--inspect-bundle-id`).
        let in_app_pair = if let Some(port) = inspect_port {
            ViewInspectorClient::from_tcp_port(port, None)
                .fetch_tree()
                .await
                .ok()
                .map(|h| (h, "inspector"))
        } else {
            let active_bundle = self.active_inspect_bundle.lock().await.get(udid).cloned();
            let effective_bundle = inspect_bundle_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or(active_bundle);
            let u_disc = udid.as_str().to_string();
            let found = tokio::task::spawn_blocking(move || {
                if let Ok((ep, tok)) =
                    discover_view_inspector_endpoint(&u_disc, effective_bundle.as_deref())
                {
                    return Some((ep, tok, "inspector"));
                }
                if let Ok((ep, tok)) =
                    discover_hot_agent_endpoint(&u_disc, effective_bundle.as_deref())
                {
                    return Some((ep, tok, "hot_agent"));
                }
                None
            })
            .await
            .ok()
            .flatten();
            match found {
                Some((ep, tok, src)) => ViewInspectorClient::new(ep, tok)
                    .fetch_tree()
                    .await
                    .ok()
                    .map(|h| (h, src)),
                None => None,
            }
        };

        let mut sources = Vec::new();
        let parsed = match (ax_res, in_app_pair) {
            (Ok(mut parsed), in_app) => {
                sources.push("ax".to_string());
                if let Some((hier, src)) = in_app {
                    sources.push(src.to_string());
                    parsed.merge_inspector(&hier, opts);
                }
                parsed
            }
            (Err(_), Some((hier, src))) => {
                sources.push(src.to_string());
                inspector_hierarchy_to_parsed_ax_tree(udid.as_str(), &hier, opts)
            }
            (Err(err), None) => return Err(err),
        };
        let under_later_layer =
            crate::occlusion::under_later_layer_indices(&parsed).unwrap_or_default();
        let merged = parsed.snapshot.clone();
        let compact_text = format_agent_snapshot(&merged, &sources);
        let _ = save_tree_cache_for_display_with_boot_token(&merged, display, boot_token);
        self.snapshots.lock().await.insert(
            Self::snapshot_cache_key(udid, display),
            CachedSnapshot {
                snapshot: merged.clone(),
                expires_at: Instant::now() + DEFAULT_TREE_CACHE_TTL,
            },
        );

        Ok((
            DaemonSnapshotResult {
                udid: udid.to_string(),
                snapshot: merged,
                compact_text,
                sources,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                under_later_layer,
            },
            parsed,
        ))
    }

    async fn resolve_target_coords(
        &self,
        q: &TargetQuery<'_>,
        target: &str,
    ) -> Result<TargetCoords> {
        let TargetQuery {
            udid,
            display,
            include_private_views,
            inspect_bundle_id,
            expected_boot_token,
            opts,
        } = *q;
        let trimmed = target.trim();
        if let Some((x, y)) = crate::tree::parse_coordinate_selector(trimmed) {
            let prev = self.get_fresh_cached_snapshot(udid, display).await;
            return Ok(TargetCoords {
                x,
                y,
                desc: format!("({x:.0},{y:.0})"),
                node: None,
                snapshot: prev,
            });
        }

        let (resolved, snap) = if is_ref_selector(trimmed) {
            let snap = {
                match self.get_fresh_cached_snapshot(udid, display).await {
                    Some(s) => s,
                    None => match load_tree_cache_for_display_with_age(udid.as_str(), display) {
                        Ok(loaded) => {
                            if let Some(expected) = expected_boot_token
                                && loaded.boot_token.as_deref() != Some(expected)
                            {
                                let u_str = udid.as_str().to_string();
                                let _ = tokio::task::spawn_blocking(move || {
                                    invalidate_tree_cache(&u_str);
                                })
                                .await;
                                let disp_norm = crate::display::cache_suffix(display);
                                let disp_note = if disp_norm == "primary" {
                                    String::new()
                                } else {
                                    format!(" (display={disp_norm})")
                                };
                                bail!(
                                        "ref '{trimmed}' invalidated by simulator reboot (cached UI tree boot token mismatch for {udid}{disp_note}); rerun `xcloom sim snapshot` or `xcloom sim tree`"
                                    );
                            }
                            let remaining = DEFAULT_TREE_CACHE_TTL.saturating_sub(loaded.age);
                            self.snapshots.lock().await.insert(
                                Self::snapshot_cache_key(udid, display),
                                CachedSnapshot {
                                    snapshot: loaded.snapshot.clone(),
                                    expires_at: Instant::now() + remaining,
                                },
                            );
                            loaded.snapshot
                        }
                        Err(err) => {
                            let disp_norm = crate::display::cache_suffix(display);
                            let disp_note = if disp_norm == "primary" {
                                String::new()
                            } else {
                                format!(" (display={disp_norm})")
                            };
                            bail!(
                                "ref '{trimmed}' expired (>{}s) or missing for {udid}{disp_note}; rerun `xcloom sim snapshot` or `xcloom sim tree` ({err:#})",
                                DEFAULT_TREE_CACHE_TTL.as_secs()
                            );
                        }
                    },
                }
            };
            self.resolve_cached_ref(q, trimmed, snap).await?
        } else {
            let (_, parsed) = self
                .capture_unified_parsed(
                    udid,
                    display,
                    include_private_views,
                    inspect_bundle_id,
                    None,
                    expected_boot_token,
                )
                .await?;
            let (u, sel) = (udid.as_str().to_string(), trimmed.to_string());
            tokio::task::spawn_blocking(move || {
                let tester = crate::hit_test::HitTester::for_display(&u, display, None);
                let tree = crate::selector::ActionTree::Live(parsed);
                let r = crate::selector::resolve_action_target(
                    &sel,
                    &tree,
                    opts,
                    |x, y| tester.hit(x, y),
                    || bail!("unused"),
                )?;
                Ok::<_, anyhow::Error>((r, tree.into_snapshot()))
            })
            .await
            .map_err(|e| anyhow::anyhow!("selector resolution panicked: {e}"))??
        };

        // Refuse before anything is sent when this display's transform is not calibrated.
        let u = udid.as_str().to_string();
        tokio::task::spawn_blocking(move || {
            crate::display::live::require_trusted_for_selector(&u, display).map(|_| ())
        })
        .await
        .map_err(|e| anyhow::anyhow!("transform check panicked: {e}"))??;
        let (x, y) = resolved.point;
        Ok(TargetCoords {
            x,
            y,
            desc: resolved.describe(),
            node: resolved.node,
            snapshot: Some(snap),
        })
    }

    /// Resolve the `@eN` ref `selector` in the cached tree `snap` and check that the element is
    /// still the one at its point (see [`crate::occlusion::check_cached_element`]). The tree is
    /// read again only when the hit test does not find the element there.
    async fn resolve_cached_ref(
        &self,
        q: &TargetQuery<'_>,
        selector: &str,
        snap: UiTreeSnapshot,
    ) -> Result<(crate::selector::Resolved, UiTreeSnapshot)> {
        let TargetQuery {
            udid,
            display,
            opts,
            ..
        } = *q;
        let mut resolved = crate::selector::resolve(selector, Some(&snap), None, opts)?;
        let Some(node) = resolved.node.clone() else {
            return Ok((resolved, snap));
        };
        #[cfg(test)]
        if self.skip_live_ax_check.load(Ordering::SeqCst) {
            return Ok((resolved, snap));
        }
        let (u, (x, y)) = (udid.as_str().to_string(), resolved.point);
        let hit = tokio::task::spawn_blocking(move || {
            crate::hit_test::HitTester::for_display(&u, display, None).hit(x, y)
        })
        .await
        .map_err(|e| anyhow::anyhow!("hit test panicked: {e}"))?;
        if crate::occlusion::hit_shows_element(&node, &hit) {
            return Ok((resolved, snap));
        }
        let fresh = self
            .capture_unified_parsed(
                udid,
                display,
                q.include_private_views,
                q.inspect_bundle_id,
                None,
                q.expected_boot_token,
            )
            .await
            .map(|(_, parsed)| parsed);
        match crate::occlusion::check_cached_element(&node, &hit, fresh.as_ref()) {
            crate::occlusion::CachedCheck::Clear => {}
            crate::occlusion::CachedCheck::Covered(by) => {
                return Err(crate::selector::ref_occluded(&node, &by))
            }
            crate::occlusion::CachedCheck::Unchecked(why) => resolved.unchecked = Some(why),
        }
        Ok((resolved, snap))
    }

    pub async fn handle_request(&self, req: DaemonRequest) -> DaemonResponse {
        self.touch();
        let deadline = self
            .deadline_override
            .lock()
            .ok()
            .and_then(|o| *o)
            .unwrap_or_else(|| request_deadline(&req));
        let op = request_op_name(&req);
        let resp = {
            let _in_flight = InFlight::enter(&self.in_flight);
            match tokio::time::timeout(deadline, self.handle_request_inner(req)).await {
                Ok(resp) => resp,
                Err(_) => DaemonResponse::from_error(&crate::error::SimError::err(
                    DAEMON_REQUEST_TIMEOUT,
                    format!(
                        "the simulator daemon gave up on `{op}` after {}s; the simulator did not respond (a stuck CoreSimulator call keeps running in the background; `xcloom sim daemon stop` restarts the daemon)",
                        deadline.as_secs()
                    ),
                )),
            }
        };
        self.touch();
        resp
    }

    /// Replace every request's deadline (tests).
    pub fn set_request_deadline_override(&self, deadline: Option<Duration>) {
        if let Ok(mut o) = self.deadline_override.lock() {
            *o = deadline;
        }
    }

    /// Requests being handled now.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }
}

fn compute_directional_swipe(
    direction: &str,
    distance: f64,
    vw: f64,
    vh: f64,
) -> Result<(f64, f64, f64, f64)> {
    let (cx, cy) = (vw * 0.5, vh * 0.5);
    let max_v = (vh * 0.38).max(60.0);
    let max_h = (vw * 0.38).max(60.0);
    let half_v = (distance * 0.5).min(max_v);
    let half_h = (distance * 0.5).min(max_h);
    match direction.trim().to_ascii_lowercase().as_str() {
        "up" => Ok((cx, cy + half_v, cx, (cy - half_v).max(20.0))),
        "down" => Ok((
            cx,
            (cy - half_v).max(32.0),
            cx,
            (cy + half_v).min(vh - 20.0),
        )),
        "left" => Ok((cx + half_h, cy, (cx - half_h).max(16.0), cy)),
        "right" => Ok((
            (cx - half_h).max(16.0),
            cy,
            (cx + half_h).min(vw - 16.0),
            cy,
        )),
        other => bail!("unsupported swipe direction '{other}' (expected up, down, left, right)"),
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "server_deadline_tests.rs"]
mod deadline_tests;
