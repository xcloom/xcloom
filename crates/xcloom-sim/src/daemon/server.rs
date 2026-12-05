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
mod tests {
    use super::*;
    use crate::daemon::HidGestureError;

    #[test]
    fn native_hid_partial_delivery_error_never_falls_back_to_axe() {
        let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let invalidated = AtomicUsize::new(0);
        let fallback_calls = AtomicUsize::new(0);

        let err = dispatch_native_or_fallback(
            &udid,
            Some(Err(HidGestureError::partial_delivery(
                "touch_up",
                "native HID XPC delivery barrier timed out after 500ms",
            )
            .into())),
            || {
                invalidated.fetch_add(1, Ordering::SeqCst);
            },
            || {
                fallback_calls.fetch_add(1, Ordering::SeqCst);
                Ok(SimGestureReceipt {
                    udid: udid.clone(),
                    driver: "simulator_session_axe".into(),
                    command_summary: "axe tap".into(),
                })
            },
        )
        .expect_err("partial delivery after touch_down must propagate error without axe fallback");

        assert_eq!(invalidated.load(Ordering::SeqCst), 1);
        assert_eq!(
            fallback_calls.load(Ordering::SeqCst),
            0,
            "must NOT replay tap via axe after touch_down succeeded"
        );
        assert!(format!("{err:#}").contains("partial delivery"));
    }

    #[test]
    fn a_busy_simulator_is_reported_not_retried_through_axe() {
        let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let fallback_calls = AtomicUsize::new(0);
        let err = dispatch_native_or_fallback(
            &udid,
            Some(Err(crate::error::SimError::err("device_busy", "stuck"))),
            || {},
            || {
                fallback_calls.fetch_add(1, Ordering::SeqCst);
                bail!("axe must not run")
            },
        )
        .unwrap_err();
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            crate::error::SimError::find(&err).map(|e| e.code.as_str()),
            Some("device_busy")
        );
    }

    #[test]
    fn a_delivered_gesture_drops_the_cached_orientation() {
        let udid = SimUdid::parse("6F1B2C3D-0000-4000-8000-0000000000A1").unwrap();
        crate::display::live::seed_live_cache_for_test(udid.as_str());
        dispatch_native_or_fallback(&udid, Some(Ok("tap".into())), || {}, || bail!("no axe"))
            .unwrap();
        assert!(!crate::display::live::live_cache_holds_for_test(
            udid.as_str()
        ));
    }

    #[test]
    fn native_hid_pre_delivery_error_falls_back_cleanly_to_axe() {
        let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let invalidated = AtomicUsize::new(0);
        let fallback_calls = AtomicUsize::new(0);

        let receipt = dispatch_native_or_fallback(
            &udid,
            Some(Err(HidGestureError::pre_delivery(
                "framework_load",
                "SimulatorKit unavailable",
            )
            .into())),
            || {
                invalidated.fetch_add(1, Ordering::SeqCst);
            },
            || {
                fallback_calls.fetch_add(1, Ordering::SeqCst);
                Ok(SimGestureReceipt {
                    udid: udid.clone(),
                    driver: "simulator_session_axe".into(),
                    command_summary: "axe tap".into(),
                })
            },
        )
        .expect("pre-delivery error should fall back to axe");

        assert_eq!(invalidated.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
        assert_eq!(receipt.driver, "simulator_session_axe");
    }

    #[test]
    fn duo_swipe_viewport_uses_inner_display_dimensions() {
        let duo = BootedSimInfo {
            udid: SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            device_name: "iPhone Duo".into(),
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo".into(),
            viewport_width_pt: 466,
            viewport_height_pt: 678,
            is_iphone_duo: true,
        };
        assert_eq!(viewport_for_display(&duo, None, None), (466.0, 678.0));
        assert_eq!(
            viewport_for_display(&duo, Some(SimDisplayTarget::Primary1), None),
            (951.0, 669.0)
        );
        // A live transform wins: the inner display rotated to portrait reports 669x951.
        let caps = crate::display::DeviceDisplaySpecs {
            device_type_id: duo.device_type_id.clone(),
            displays: vec![crate::display::DisplaySpec {
                device_name: "primary-1".into(),
                screen_id: 3,
                native_px: (2007, 2853),
                scale: 3.0,
                native_rotation: crate::display::QuarterTurn::R270,
                has_digitizer: true,
            }],
        };
        let facts = crate::display::live::DeviceFacts {
            device_type_id: duo.device_type_id.clone(),
            runtime: "iOS.27.3".into(),
            runtime_build: None,
        };
        let enumerated = crate::display::parse_enumerate(
            "    (3) LCD-1:\n        Screen ID: 3\n        Device Name: primary-1\n        UI Orientation: Portrait\n",
        );
        let live = crate::display::live::build_live_transform(
            &caps,
            &facts,
            &enumerated,
            Some(SimDisplayTarget::Primary1),
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(
            viewport_for_display(&duo, Some(SimDisplayTarget::Primary1), Some(&live)),
            (669.0, 951.0)
        );
    }

    #[test]
    fn axe_fallback_backend_refuses_non_primary_display_instead_of_dropping_it() {
        let backend = SystemSimSessionBackend::default();
        let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let tap = SimSessionGesture::Tap {
            x_pt: 800.0,
            y_pt: 300.0,
        };
        for disp in [
            "inner",
            "unfolded",
            "primary-1",
            "unfolded_portrait",
            "unfolded-portrait",
            "tent",
        ] {
            let err = backend
                .execute_gesture_on_display(&udid, &tap, Some(disp.parse().unwrap()))
                .expect_err("display-unaware axe backend must reject non-primary display");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("non-primary display") && msg.contains("primary-1"),
                "display={disp}: {msg}"
            );
        }
    }

    #[tokio::test]
    async fn daemon_ref_resolution_rejects_expired_and_cross_display_refs() {
        let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440099").unwrap();
        crate::display::live::seed_unknown_device_facts_for_test(udid.as_str());
        invalidate_tree_cache(udid.as_str());
        let (tx, _rx) = watch::channel(false);
        let native_hid = Arc::new(NativeHidPool::new());
        let sessions = Arc::new(SimSessionManager::new(Duration::from_secs(30)));
        let state = SimDaemonState::new(
            PathBuf::from("/tmp/unused-ref-test.sock"),
            Duration::from_secs(30),
            sessions,
            native_hid,
            tx,
        );
        state.disable_live_ax_check_for_test();

        let cover_snap = crate::tree::parse_ax_json_to_snapshot(
            udid.as_str(),
            r#"[{"type":"Button","AXLabel":"CoverBtn","frame":{"x":20,"y":40,"width":80,"height":40}}]"#,
        )
        .unwrap();

        // Insert an already-expired cover snapshot -> `@e1` MUST error instead of recapturing.
        state.snapshots.lock().await.insert(
            SimDaemonState::snapshot_cache_key(&udid, Some(SimDisplayTarget::Primary)),
            CachedSnapshot {
                snapshot: cover_snap.clone(),
                expires_at: Instant::now() - Duration::from_secs(1),
            },
        );
        let expired_err = state
            .resolve_target_coords(
                &TargetQuery {
                    udid: &udid,
                    display: Some(SimDisplayTarget::Primary),
                    include_private_views: false,
                    inspect_bundle_id: None,
                    expected_boot_token: None,
                    opts: crate::selector::SelectOptions::default(),
                },
                "@e1",
            )
            .await
            .expect_err("expired @e1 ref must fail closed");
        assert!(format!("{expired_err:#}").contains("ref '@e1' expired (>30s) or missing"));

        // Insert a fresh cover snapshot -> cover `@e1` resolves, but inner `@e1` MUST fail closed.
        state.snapshots.lock().await.insert(
            SimDaemonState::snapshot_cache_key(&udid, Some(SimDisplayTarget::Primary)),
            CachedSnapshot {
                snapshot: cover_snap,
                expires_at: Instant::now() + DEFAULT_TREE_CACHE_TTL,
            },
        );
        let TargetCoords { x: cx, y: cy, .. } = state
            .resolve_target_coords(
                &TargetQuery {
                    udid: &udid,
                    display: Some(SimDisplayTarget::Primary),
                    include_private_views: false,
                    inspect_bundle_id: None,
                    expected_boot_token: None,
                    opts: crate::selector::SelectOptions::default(),
                },
                "@e1",
            )
            .await
            .expect("fresh cover @e1 should resolve");
        assert_eq!((cx, cy), (60.0, 60.0));

        let cross_disp_err = state
            .resolve_target_coords(
                &TargetQuery {
                    udid: &udid,
                    display: Some(SimDisplayTarget::Primary1),
                    include_private_views: false,
                    inspect_bundle_id: None,
                    expected_boot_token: None,
                    opts: crate::selector::SelectOptions::default(),
                },
                "@e1",
            )
            .await
            .expect_err("outer cover @e1 cache must NOT satisfy inner display @e1");
        assert!(
            format!("{cross_disp_err:#}").contains("display=primary-1"),
            "{cross_disp_err:#}"
        );
    }

    #[tokio::test]
    async fn daemon_evicts_stale_snapshots_and_reconnects_session_on_simulator_reboot() {
        struct MockRebootDaemonBackend {
            booted: AtomicBool,
            boot_gen: AtomicU64,
            verify_calls: AtomicUsize,
            stale_invalidations: AtomicUsize,
            normal_teardowns: AtomicUsize,
            taps_by_gen: std::sync::Mutex<Vec<(u64, f64, f64)>>,
        }

        impl SimSessionBackend for MockRebootDaemonBackend {
            fn boot_generation(&self, udid: &SimUdid) -> Result<Option<String>> {
                if !self.booted.load(Ordering::SeqCst) {
                    bail!("simulator {udid} is Shutdown (not Booted)");
                }
                Ok(Some(format!(
                    "lb=179547000000000{}",
                    self.boot_gen.load(Ordering::SeqCst)
                )))
            }

            fn on_session_invalidated(&self, _udid: &SimUdid, reason: SessionInvalidationReason) {
                match reason {
                    SessionInvalidationReason::StaleOrRebooted => {
                        self.stale_invalidations.fetch_add(1, Ordering::SeqCst);
                    }
                    SessionInvalidationReason::NormalTeardown => {
                        self.normal_teardowns.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }

            fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
                if !self.booted.load(Ordering::SeqCst) {
                    bail!("simulator {udid} is Shutdown (not Booted)");
                }
                self.verify_calls.fetch_add(1, Ordering::SeqCst);
                Ok(BootedSimInfo {
                    udid: udid.clone(),
                    device_name: "Mock iPhone".into(),
                    device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
                    viewport_width_pt: 402,
                    viewport_height_pt: 874,
                    is_iphone_duo: false,
                })
            }

            fn execute_gesture(
                &self,
                udid: &SimUdid,
                gesture: &SimSessionGesture,
            ) -> Result<SimGestureReceipt> {
                let boot_gen = self.boot_gen.load(Ordering::SeqCst);
                if let SimSessionGesture::Tap { x_pt, y_pt } = gesture {
                    self.taps_by_gen
                        .lock()
                        .unwrap()
                        .push((boot_gen, *x_pt, *y_pt));
                }
                Ok(SimGestureReceipt {
                    udid: udid.clone(),
                    driver: format!("mock_gen_{boot_gen}"),
                    command_summary: format!("gen={boot_gen}"),
                })
            }

            fn capture_png_frame(
                &self,
                _udid: &SimUdid,
                _seq: u64,
                _display: Option<SimDisplayTarget>,
            ) -> Result<SimSessionFrame> {
                bail!("unused in tap test")
            }
        }

        let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440088").unwrap();
        crate::display::live::seed_unknown_device_facts_for_test(udid.as_str());
        invalidate_tree_cache(udid.as_str());
        let backend = Arc::new(MockRebootDaemonBackend {
            booted: AtomicBool::new(true),
            boot_gen: AtomicU64::new(1),
            verify_calls: AtomicUsize::new(0),
            stale_invalidations: AtomicUsize::new(0),
            normal_teardowns: AtomicUsize::new(0),
            taps_by_gen: std::sync::Mutex::new(Vec::new()),
        });
        let sessions = Arc::new(SimSessionManager::with_backend(
            backend.clone(),
            Duration::from_secs(60),
        ));
        let native_hid = Arc::new(NativeHidPool::new());
        let (tx, _rx) = watch::channel(false);
        let state = SimDaemonState::new(
            PathBuf::from("/tmp/unused-reboot-test.sock"),
            Duration::from_secs(60),
            sessions,
            native_hid,
            tx,
        );
        state.disable_live_ax_check_for_test();

        // Boot 1: coordinate tap succeeds and warms session on gen 1.
        let r1 = state
            .handle_request(DaemonRequest::Tap {
                udid: udid.to_string(),
                target: "100,200".into(),
                settle: SettleMode::None,
                after_snapshot: false,
                display: None,
                include_private_views: false,
                inspect_bundle_id: None,
                first: false,
            })
            .await;
        assert!(r1.ok, "boot 1 tap failed: {:?}", r1.error);
        assert_eq!(r1.action.unwrap().driver, "mock_gen_1");
        assert_eq!(backend.verify_calls.load(Ordering::SeqCst), 1);

        // Cache a fresh Boot 1 snapshot `@e1` tagged with Boot 1's `lb=...` token + inspector bundle.
        let boot1_snap = crate::tree::parse_ax_json_to_snapshot(
            udid.as_str(),
            r#"[{"type":"Button","AXLabel":"General","frame":{"x":10,"y":20,"width":80,"height":40}}]"#,
        )
        .unwrap();
        save_tree_cache_for_display_with_boot_token(&boot1_snap, None, Some("lb=1795470000000001"))
            .unwrap();
        state.snapshots.lock().await.insert(
            SimDaemonState::snapshot_cache_key(&udid, None),
            CachedSnapshot {
                snapshot: boot1_snap.clone(),
                expires_at: Instant::now() + DEFAULT_TREE_CACHE_TTL,
            },
        );
        state
            .active_inspect_bundle
            .lock()
            .await
            .insert(udid.clone(), "com.example.Boot1".into());

        // Simulate simulator shutdown + reboot to Boot 2 without stopping the daemon.
        backend.boot_gen.store(2, Ordering::SeqCst);

        // Tapping Boot 1's `@e1` after reboot MUST evict the stale snapshot & fail closed
        // (never silently tap Boot 1 coordinates on Boot 2's screen!).
        let stale_ref_resp = state
            .handle_request(DaemonRequest::Tap {
                udid: udid.to_string(),
                target: "@e1".into(),
                settle: SettleMode::None,
                after_snapshot: false,
                display: None,
                include_private_views: false,
                inspect_bundle_id: None,
                first: false,
            })
            .await;
        assert!(
            !stale_ref_resp.ok,
            "Boot 1 @e1 ref must be evicted and rejected after simulator reboot"
        );
        assert!(stale_ref_resp
            .error
            .as_deref()
            .unwrap_or("")
            .contains("expired"));
        assert!(state.snapshots.lock().await.is_empty());
        assert!(state.active_inspect_bundle.lock().await.is_empty());

        // Cold daemon restart within 30s of Boot 1's disk cache MUST ALSO reject a Boot 1 disk
        // `@e1` cache when the simulator is now running Boot 2!
        save_tree_cache_for_display_with_boot_token(&boot1_snap, None, Some("lb=1795470000000001"))
            .unwrap();
        let cold_sessions = Arc::new(SimSessionManager::with_backend(
            backend.clone(),
            Duration::from_secs(60),
        ));
        let (tx2, _rx2) = watch::channel(false);
        let cold_state = SimDaemonState::new(
            PathBuf::from("/tmp/unused-cold-reboot-test.sock"),
            Duration::from_secs(60),
            cold_sessions,
            Arc::new(NativeHidPool::new()),
            tx2,
        );
        cold_state.disable_live_ax_check_for_test();
        let cold_stale_resp = cold_state
            .handle_request(DaemonRequest::Tap {
                udid: udid.to_string(),
                target: "@e1".into(),
                settle: SettleMode::None,
                after_snapshot: false,
                display: None,
                include_private_views: false,
                inspect_bundle_id: None,
                first: false,
            })
            .await;
        assert!(
            !cold_stale_resp.ok,
            "cold daemon must reject pre-reboot disk @e1 cache with mismatched boot token"
        );
        assert!(cold_stale_resp
            .error
            .as_deref()
            .unwrap_or("")
            .contains("invalidated by simulator reboot"));

        // Matching Boot 2 disk cache resolves cleanly on a cold daemon.
        save_tree_cache_for_display_with_boot_token(&boot1_snap, None, Some("lb=1795470000000002"))
            .unwrap();
        let cold_match_resp = cold_state
            .handle_request(DaemonRequest::Tap {
                udid: udid.to_string(),
                target: "@e1".into(),
                settle: SettleMode::None,
                after_snapshot: false,
                display: None,
                include_private_views: false,
                inspect_bundle_id: None,
                first: false,
            })
            .await;
        assert!(
            cold_match_resp.ok,
            "matching Boot 2 disk @e1 cache should succeed: {:?}",
            cold_match_resp.error
        );

        // Subsequent coordinate tap on original daemon routes cleanly through Boot 2 session!
        let r2 = state
            .handle_request(DaemonRequest::Tap {
                udid: udid.to_string(),
                target: "120,240".into(),
                settle: SettleMode::None,
                after_snapshot: false,
                display: None,
                include_private_views: false,
                inspect_bundle_id: None,
                first: false,
            })
            .await;
        assert!(r2.ok, "boot 2 tap failed: {:?}", r2.error);
        assert_eq!(r2.action.unwrap().driver, "mock_gen_2");
        assert!(backend.stale_invalidations.load(Ordering::SeqCst) >= 1);
        assert_eq!(backend.normal_teardowns.load(Ordering::SeqCst), 0);

        // Status reflects the session reconnect count.
        let st = state
            .handle_request(DaemonRequest::Status)
            .await
            .status
            .unwrap();
        assert_eq!(st.session_reconnects, 1);

        // Normal explicit ReleaseLease / disconnect uses `NormalTeardown` (not StaleOrRebooted).
        let rel = state
            .handle_request(DaemonRequest::ReleaseLease {
                udid: udid.to_string(),
            })
            .await;
        assert!(rel.ok);
        assert_eq!(backend.normal_teardowns.load(Ordering::SeqCst), 1);

        // Simulator shuts down and stays down -> tap MUST return ok: false (never false success).
        backend.booted.store(false, Ordering::SeqCst);
        let shut_resp = state
            .handle_request(DaemonRequest::Tap {
                udid: udid.to_string(),
                target: "120,240".into(),
                settle: SettleMode::None,
                after_snapshot: false,
                display: None,
                include_private_views: false,
                inspect_bundle_id: None,
                first: false,
            })
            .await;
        assert!(!shut_resp.ok, "tap on Shutdown simulator must fail");
        assert!(shut_resp
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Shutdown"));
        assert_eq!(state.sessions.active_session_count().await, 0);

        invalidate_tree_cache(udid.as_str());
        let taps = backend.taps_by_gen.lock().unwrap();
        assert_eq!(
            *taps,
            vec![(1, 100.0, 200.0), (2, 50.0, 40.0), (2, 120.0, 240.0)]
        );
    }

    #[test]
    fn daemon_button_dispatch_prefers_native_hid_and_guards_partial_delivery() {
        let udid = SimUdid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let invalidated = AtomicUsize::new(0);
        let fallback_calls = AtomicUsize::new(0);

        // 1. Native HID success routes with `simulator_daemon_native_hid` and skips `axe`.
        let (driver, detail) = dispatch_button_native_or_fallback(
            &udid,
            Ok("native_hid(dtuhid_xpc) button 'home' (page=0x0c, usage=0x40)".into()),
            || {
                invalidated.fetch_add(1, Ordering::SeqCst);
            },
            || {
                fallback_calls.fetch_add(1, Ordering::SeqCst);
                Ok("axe home".into())
            },
        )
        .expect("native button should succeed");
        assert_eq!(driver, "simulator_daemon_native_hid");
        assert!(detail.contains("dtuhid_xpc"));
        assert_eq!(invalidated.load(Ordering::SeqCst), 0);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);

        // 2. Pre-delivery failure invalidates handle and falls back cleanly to `axe`.
        let (fb_driver, fb_detail) = dispatch_button_native_or_fallback(
            &udid,
            Err(HidGestureError::pre_delivery("dtuhid_button", "service unavailable").into()),
            || {
                invalidated.fetch_add(1, Ordering::SeqCst);
            },
            || {
                fallback_calls.fetch_add(1, Ordering::SeqCst);
                Ok("pressed hardware button 'home'".into())
            },
        )
        .expect("pre-delivery error should fall back to axe");
        assert_eq!(fb_driver, "simulator_daemon_axe");
        assert!(fb_detail.contains("home"));
        assert_eq!(invalidated.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);

        // 3. Partial delivery (after button_down) MUST NEVER replay via `axe`.
        let err = dispatch_button_native_or_fallback(
            &udid,
            Err(HidGestureError::partial_delivery("button_up", "XPC barrier timed out").into()),
            || {
                invalidated.fetch_add(1, Ordering::SeqCst);
            },
            || {
                fallback_calls.fetch_add(1, Ordering::SeqCst);
                Ok("axe duplicate".into())
            },
        )
        .expect_err("partial delivery after button_down must NOT fall back to axe");
        assert!(format!("{err:#}").contains("partial delivery"));
        assert_eq!(invalidated.load(Ordering::SeqCst), 2);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
#[path = "server_deadline_tests.rs"]
mod deadline_tests;
