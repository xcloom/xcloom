pub mod act;
#[cfg(test)]
mod act_tests;
pub mod assert;
#[cfg(target_os = "macos")]
#[path = "ax_macos.rs"]
pub mod ax;
#[cfg(not(target_os = "macos"))]
#[path = "ax_stub.rs"]
pub mod ax;
pub mod boot;
pub mod capture;
pub mod daemon;
pub mod device_agent_sources;
pub mod device_state;
pub mod display;
pub mod e2e;
pub mod error;
pub mod hit_test;
pub mod lease;
#[cfg(test)]
mod lease_tests;
pub mod logs;
pub mod matrix_probe;
pub mod native_bridge;
pub mod occlusion;
pub mod parallel_matrix;
pub mod physical_device;
pub mod png_diff;
pub mod posture;
pub mod record;
pub mod runtime_launch;
pub mod screenshot_flow;
pub mod selector;
pub mod session;
pub mod snapshot;
pub mod storekit;
pub mod telemetry;
pub mod text_ocr;
pub mod tree;
pub mod tunnel_client;
pub mod tunnel_room;
pub mod type_verify;
pub mod udid;
pub mod ui_settings;
pub mod ux_explore;
pub mod ux_primitives;
pub mod view_inspector;
pub mod yaml;

use anyhow::{bail, Context, Result};
use boot::{
    boot_simulator, list_simulators, resolve_target_device, resolve_target_udid, shutdown_simulator,
};
use native_bridge::{simctl_button_fallback, simctl_pasteboard_fallback};
use png_diff::{compare_png_bytes, VisualDiffSummary};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use tree::{discover_axe_binary, invalidate_tree_cache, load_tree_cache_for_display};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SimFlowStep {
    Boot {
        #[serde(default = "default_true")]
        slim: bool,
    },
    Install {
        app_path: PathBuf,
    },
    Launch {
        bundle_id: String,
        #[serde(default)]
        args: Vec<String>,
    },
    OpenUrl {
        url: String,
    },
    Tap {
        target: String,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        settle: Option<SettleMode>,
    },
    Type {
        #[serde(default)]
        target: Option<String>,
        text: String,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
    },
    Swipe {
        direction: String,
        #[serde(default = "default_swipe_distance")]
        distance: f64,
        #[serde(default)]
        duration_ms: Option<u64>,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        settle: Option<SettleMode>,
    },
    Drag {
        from: (f64, f64),
        to: (f64, f64),
        #[serde(default)]
        via: Vec<(f64, f64)>,
        #[serde(default = "default_drag_duration_ms")]
        duration_ms: u64,
        #[serde(default)]
        steps: Option<usize>,
        #[serde(default)]
        display: Option<SimDisplayTarget>,
        #[serde(default)]
        settle: Option<SettleMode>,
    },
    Sleep {
        ms: u64,
    },
    PressButton {
        button: String,
    },
    PressKey {
        key: String,
    },
    Unfold {
        #[serde(default = "default_hinge_settle_ms")]
        settle_ms: u64,
    },
    Fold {
        #[serde(default = "default_hinge_settle_ms")]
        settle_ms: u64,
    },
    Hinge {
        angle: f64,
        #[serde(default = "default_hinge_settle_ms")]
        settle_ms: u64,
    },
    Rotate {
        orientation: String,
    },
    WaitFor {
        target: String,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    Settle {
        #[serde(default = "default_settle_ms")]
        timeout_ms: u64,
    },
    Screenshot {
        path: PathBuf,
    },
    AssertDiff {
        baseline: PathBuf,
        #[serde(default)]
        diff_out: Option<PathBuf>,
        #[serde(default = "default_max_mismatch")]
        max_mismatch_pct: f64,
    },
    Shutdown,
}

fn default_true() -> bool {
    true
}
fn default_swipe_distance() -> f64 {
    280.0
}
fn default_drag_duration_ms() -> u64 {
    400
}
fn default_timeout_ms() -> u64 {
    5000
}
fn default_settle_ms() -> u64 {
    2500
}
fn default_max_mismatch() -> f64 {
    0.25
}
fn default_hinge_settle_ms() -> u64 {
    posture::DEFAULT_HINGE_SETTLE_MS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimStepReceipt {
    pub step_index: usize,
    pub op: String,
    pub ok: bool,
    pub elapsed_ms: u128,
    pub detail: String,
}

pub fn capture_ui_tree(udid_or_name: &str) -> Result<UiTreeSnapshot> {
    capture_ui_tree_for_display(udid_or_name, None)
}

pub fn capture_ui_tree_for_display(
    udid_or_name: &str,
    display: Option<SimDisplayTarget>,
) -> Result<UiTreeSnapshot> {
    capture_ui_tree_with_options(udid_or_name, display, UiTreeFilterOptions::default())
}

pub fn capture_ui_tree_with_options(
    udid_or_name: &str,
    display: Option<SimDisplayTarget>,
    filter_opts: UiTreeFilterOptions,
) -> Result<UiTreeSnapshot> {
    Ok(capture_parsed_ui_tree(udid_or_name, display, filter_opts)?
        .0
        .snapshot)
}

/// On a display other than the primary one the tree's root frame has the panel's native,
/// unrotated size: the iPhone Duo inner display reports `669x951` pt while its interface is
/// `951x669` pt landscape (its `PopoverDismissRegion` is `-951,-669 2853x2007`, the screen
/// tripled). The viewport, which decides what counts as on screen, comes from the display's
/// transform there.
fn apply_display_viewport(
    udid: &str,
    display: Option<SimDisplayTarget>,
    snap: &mut UiTreeSnapshot,
) {
    if !display::is_non_primary(display) {
        return;
    }
    if let Ok(live) = display::live_transform(udid, display) {
        let (w, h) = live.ui_size_pt();
        if w > 1.0 && h > 1.0 {
            snap.viewport_width = w;
            snap.viewport_height = h;
        }
    }
}

/// Capture the simulator accessibility tree strictly from native CoreSimulator AX (falling back
/// to `axe` only when explicitly present on PATH), without fetching in-app inspector endpoints.
/// Used by `SimDaemonState::capture_unified_snapshot` so it can merge AX + in-app inspector/hot-agent
/// trees with accurate source attribution and zero double-fetching.
pub(crate) fn capture_native_ax_tree_only(
    udid_or_name: &str,
    display: Option<SimDisplayTarget>,
    filter_opts: UiTreeFilterOptions,
) -> Result<tree::ParsedAxTree> {
    let dev = resolve_target_device(udid_or_name, true)?;
    let udid = dev.udid;
    let mut parsed = match ax::describe_ui_json(&udid, display, 5_000)
        .and_then(|raw| tree::parse_ax_tree(&udid, &raw, filter_opts))
    {
        Ok(p) => p,
        Err(native_err) => {
            if let Some(axe) = discover_axe_binary() {
                let out = Command::new(&axe)
                    .args(["describe-ui", "--udid", &udid])
                    .output()
                    .with_context(|| format!("running {}", axe.display()))?;
                if !out.status.success() {
                    bail!(
                        "axe describe-ui failed on {udid}: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
                tree::parse_ax_tree(&udid, &String::from_utf8_lossy(&out.stdout), filter_opts)?
            } else {
                bail!("failed to inspect simulator UI tree on {udid}: {native_err:#}");
            }
        }
    };
    let snap = &mut parsed.snapshot;
    if snap.viewport_width == 393.0 && snap.viewport_height == 852.0 {
        let (def_w, def_h) = dev
            .platform_family
            .default_viewport_for_display(&dev.device_type_id, display);
        if def_w != 393.0 || def_h != 852.0 {
            snap.viewport_width = def_w;
            snap.viewport_height = def_h;
        }
    }
    apply_display_viewport(&udid, display, snap);
    Ok(parsed)
}

fn capture_parsed_ui_tree(
    udid_or_name: &str,
    display: Option<SimDisplayTarget>,
    filter_opts: UiTreeFilterOptions,
) -> Result<(tree::ParsedAxTree, Option<PathBuf>)> {
    let dev = resolve_target_device(udid_or_name, true)?;
    let udid = dev.udid;

    // 1. Primary path: native macOS CoreSimulator + AccessibilityPlatformTranslation (zero `axe`).
    let mut native_err: Option<anyhow::Error> = None;
    let mut parsed_opt: Option<tree::ParsedAxTree> = None;
    let mut used_axe: Option<PathBuf> = None;

    match ax::describe_ui_json(&udid, display, 5_000) {
        Ok(raw_json) => match tree::parse_ax_tree(&udid, &raw_json, filter_opts) {
            Ok(parsed) => parsed_opt = Some(parsed),
            Err(err) => native_err = Some(err),
        },
        Err(err) => native_err = Some(err),
    }

    // 2. Augment (or supply) from any active in-app `libxcloom_view_inspector.dylib` or
    //    `libXCLoomHotAgent.dylib` running inside the foreground app.
    let in_app = view_inspector::fetch_active_in_app_hierarchy_blocking(&udid, None);
    if let Some((ref hier, _source)) = in_app {
        if let Some(ref mut parsed) = parsed_opt {
            parsed.merge_inspector(hier, filter_opts);
        } else {
            parsed_opt = Some(view_inspector::inspector_hierarchy_to_parsed_ax_tree(
                &udid,
                hier,
                filter_opts,
            ));
        }
    }

    // 3. Optional external `axe` fallback ONLY if native AX + in-app agent both failed AND `axe`
    //    is explicitly present on PATH / XCLOOM_AXE_BIN.
    let mut parsed = match parsed_opt {
        Some(p) => p,
        None => {
            if let Some(axe) = discover_axe_binary() {
                let out = Command::new(&axe)
                    .args(["describe-ui", "--udid", &udid])
                    .output()
                    .with_context(|| format!("running {}", axe.display()))?;
                if !out.status.success() {
                    bail!(
                        "axe describe-ui failed on {udid}: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
                used_axe = Some(axe);
                tree::parse_ax_tree(&udid, &String::from_utf8_lossy(&out.stdout), filter_opts)?
            } else {
                let reason = native_err
                    .map(|e| format!("{e:#}"))
                    .unwrap_or_else(|| "native simulator accessibility unavailable".to_string());
                bail!("failed to inspect simulator UI tree on {udid}: {reason}");
            }
        }
    };

    let snap = &mut parsed.snapshot;
    if snap.viewport_width == 393.0 && snap.viewport_height == 852.0 {
        let (def_w, def_h) = dev
            .platform_family
            .default_viewport_for_display(&dev.device_type_id, display);
        if def_w != 393.0 || def_h != 852.0 {
            snap.viewport_width = def_w;
            snap.viewport_height = def_h;
        }
    }
    apply_display_viewport(&udid, display, snap);
    let _ = save_tree_cache_for_display(snap, display);
    Ok((parsed, used_axe))
}

/// Capture the UI tree and find the elements something covers (see [`occlusion`]), on any
/// display whose hit tests can run (see [`hit_test`]).
pub fn capture_ui_tree_with_occlusion(
    udid_or_name: &str,
    display: Option<SimDisplayTarget>,
    filter_opts: UiTreeFilterOptions,
) -> Result<(UiTreeSnapshot, occlusion::OcclusionScan)> {
    capture_ui_tree_with_occlusion_probing(udid_or_name, display, filter_opts, &[])
}

/// [`capture_ui_tree_with_occlusion`], also hit-testing every on-screen element the selectors
/// in `probe` match (what `sim tap` checks before it chooses an element).
fn capture_ui_tree_with_occlusion_probing(
    udid_or_name: &str,
    display: Option<SimDisplayTarget>,
    filter_opts: UiTreeFilterOptions,
    probe: &[String],
) -> Result<(UiTreeSnapshot, occlusion::OcclusionScan)> {
    let (parsed, used_axe) = capture_parsed_ui_tree(udid_or_name, display, filter_opts)?;
    let tester =
        hit_test::HitTester::for_display(&parsed.snapshot.udid, display, used_axe.as_deref());
    let hit = |x: f64, y: f64| tester.hit(x, y);
    let mut scan = occlusion::scan_occlusion(&parsed, hit);
    let mut extra: Vec<usize> = probe
        .iter()
        .filter(|s| !tree::is_ref_selector(s))
        .flat_map(|s| selector::on_screen_match_indices(s, &parsed.snapshot))
        .collect();
    extra.sort_unstable();
    extra.dedup();
    if !extra.is_empty() {
        scan.absorb(occlusion::scan_elements(&parsed, &extra, hit));
    }
    if let (Some(why), "unavailable") = (tester.unavailable_reason(), scan.status.as_str()) {
        scan.reason = Some(why.to_string());
    }
    Ok((parsed.snapshot, scan))
}

/// Run a single-command declarative simulator assertion bundle (`xcloom sim assert`).
pub fn run_sim_assert(req: &assert::SimAssertRequest) -> Result<assert::SimAssertReport> {
    if !req.spec.has_any_check() {
        bail!(
            "specify at least one assertion (--exists, --not-exists, --text-contains, --no-truncation, --no-crashes, or --no-error-logs)"
        );
    }
    let resolved_udid = resolve_target_udid(&req.udid, true)?;
    let view = capture_sim_assert_view(&resolved_udid, req.display, &req.spec)?;
    let crashes = if req.spec.no_crashes {
        sim_recent_crashes(
            req.app.as_deref(),
            req.dsym.as_deref(),
            req.last_secs.max(1),
        )?
    } else {
        Vec::new()
    };
    let error_logs = if req.spec.no_error_logs {
        sim_recent_logs(
            &resolved_udid,
            req.process.as_deref().or(req.app.as_deref()),
            req.last_secs.max(1),
        )?
    } else {
        Vec::new()
    };
    Ok(assert::evaluate_sim_assertions_with(
        &resolved_udid,
        &req.spec,
        &assert::SimAssertEvidence {
            tree: view.tree.as_ref(),
            occlusion: view.occlusion.as_ref(),
            ocr: view.ocr.as_ref(),
            crashes: &crashes,
            error_logs: &error_logs,
        },
    ))
}

/// What a [`assert::SimAssertSpec`] looks at on screen, captured once: the UI tree, which of
/// its elements a later layer covers, and the text OCR reads on one screenshot. Each part is
/// `None` when no check of the spec needs it.
#[derive(Debug, Clone, Default)]
pub struct SimAssertView {
    pub tree: Option<UiTreeSnapshot>,
    pub occlusion: Option<occlusion::OcclusionScan>,
    pub ocr: Option<text_ocr::ScreenOcr>,
}

/// Capture the [`SimAssertView`] `spec` needs on `udid` (`xcloom sim assert` and E2E `assert`
/// steps).
pub fn capture_sim_assert_view(
    udid: &str,
    display: Option<SimDisplayTarget>,
    spec: &assert::SimAssertSpec,
) -> Result<SimAssertView> {
    let needs_tree = !spec.exists.is_empty()
        || !spec.not_exists.is_empty()
        || !spec.text_contains.is_empty()
        || spec.no_truncation;
    if !needs_tree {
        return Ok(SimAssertView::default());
    }
    let (snap, scan) = capture_ui_tree_with_occlusion_probing(
        udid,
        display,
        spec.tree_filter_options(),
        &spec.exists,
    )?;
    // One OCR pass over one screenshot serves both checks that compare drawn text with labels.
    let ocr = (spec.no_truncation || !spec.text_contains.is_empty()).then(|| {
        match capture_screenshot_png_bytes_for_display(udid, display) {
            Ok(png) => text_ocr::ScreenOcr::read_screenshot(
                &png,
                snap.viewport_width,
                snap.viewport_height,
            ),
            Err(err) => text_ocr::ScreenOcr::Unavailable(format!("screenshot failed: {err:#}")),
        }
    });
    Ok(SimAssertView {
        tree: Some(snap),
        occlusion: Some(scan),
        ocr,
    })
}

/// Resolve the target of a tap or type: `@eN` refs from the cached tree (`load_cached`), other
/// selectors from a live tree (`capture_live`), each checked for cover with `hit` (see
/// [`selector::resolve_action_target`]).
fn resolve_point_with_cache_policy<FLoad, FCapture, H>(
    selector_str: &str,
    opts: selector::SelectOptions,
    load_cached: FLoad,
    capture_live: FCapture,
    hit: H,
) -> Result<selector::Resolved>
where
    FLoad: FnOnce() -> Result<UiTreeSnapshot>,
    FCapture: FnOnce() -> Result<tree::ParsedAxTree>,
    H: Fn(f64, f64) -> Result<serde_json::Value> + Sync,
{
    let trimmed = selector_str.trim();
    if let Some((x, y)) = tree::parse_coordinate_selector(trimmed) {
        return Ok(selector::Resolved {
            point: (x, y),
            node: None,
            unchecked: None,
        });
    }
    if is_ref_selector(trimmed) {
        let snap = load_cached().with_context(|| {
            format!(
                "ref '{trimmed}' expired (>{}s) or missing; rerun `xcloom sim tree` or `xcloom sim snapshot`",
                DEFAULT_TREE_CACHE_TTL.as_secs()
            )
        })?;
        selector::resolve_action_target(
            trimmed,
            &selector::ActionTree::Cached(snap),
            opts,
            hit,
            capture_live,
        )
    } else {
        let parsed = capture_live()?;
        selector::resolve_action_target(
            trimmed,
            &selector::ActionTree::Live(parsed),
            opts,
            hit,
            || bail!("unused"),
        )
    }
}

fn resolve_live_or_cached_point_on_display(
    udid: &str,
    selector_str: &str,
    display: Option<SimDisplayTarget>,
    opts: selector::SelectOptions,
) -> Result<selector::Resolved> {
    let tester = hit_test::HitTester::for_display(udid, display, None);
    let resolved = resolve_point_with_cache_policy(
        selector_str,
        opts,
        || load_tree_cache_for_display(udid, display),
        || {
            capture_parsed_ui_tree(udid, display, UiTreeFilterOptions::default())
                .map(|(parsed, _)| parsed)
        },
        |x, y| tester.hit(x, y),
    )?;
    // Refuse before anything is sent when this display's transform is not calibrated.
    if tree::parse_coordinate_selector(selector_str).is_none() {
        display::live::require_trusted_for_selector(udid, display)?;
    }
    Ok(resolved)
}

/// Time between touch-down and touch-up for `sim tap`, close to a finger tap. A zero-length
/// press can be dropped by controls that react on touch-down highlight (Liquid Glass buttons).
pub const TAP_PRESS_DWELL_SECS: f64 = 0.08;

pub(crate) fn sim_tap_no_settle(udid: &str, target: &str) -> Result<String> {
    sim_tap_no_settle_on_display(udid, target, None)
}

pub(crate) fn sim_tap_no_settle_on_display(
    udid: &str,
    target: &str,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    sim_tap_resolved(udid, target, display, selector::SelectOptions::default()).map(|(m, _)| m)
}

/// Tap `target` and return the message and the element it resolved to.
pub(crate) fn sim_tap_resolved(
    udid: &str,
    target: &str,
    display: Option<SimDisplayTarget>,
    opts: selector::SelectOptions,
) -> Result<(String, Option<tree::UiElementNode>)> {
    let resolved = resolve_live_or_cached_point_on_display(udid, target, display, opts)?;
    let msg = sim_tap_point(udid, &resolved, display)?;
    Ok((msg, resolved.node))
}

fn sim_tap_point(
    udid: &str,
    resolved: &selector::Resolved,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    let (x, y) = resolved.point;
    let desc = resolved.describe();
    let dwell_ms = (TAP_PRESS_DWELL_SECS * 1000.0).round() as u64;
    match daemon::native_tap_on_display(udid, x, y, dwell_ms, display) {
        Ok(_) => {
            invalidate_tree_cache(udid);
            Ok(format!("tapped {desc} on {udid}"))
        }
        Err(err) => {
            daemon::invalidate_shared_native_hid(udid);
            if !daemon::should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid);
                return Err(err);
            }
            let Some(axe) = discover_axe_binary() else {
                return Err(err);
            };
            let out = Command::new(&axe)
                .args([
                    "touch",
                    "-x",
                    &format!("{x:.1}"),
                    "-y",
                    &format!("{y:.1}"),
                    "--down",
                    "--up",
                    "--delay",
                    &format!("{TAP_PRESS_DWELL_SECS:.2}"),
                    "--udid",
                    udid,
                ])
                .output()?;
            if !out.status.success() {
                bail!(
                    "axe tap failed on {udid}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            invalidate_tree_cache(udid);
            Ok(format!("tapped {desc} on {udid}"))
        }
    }
}

pub fn sim_tap(udid_or_name: &str, target: &str, settle_after: bool) -> Result<String> {
    sim_tap_with(
        udid_or_name,
        target,
        None,
        selector::SelectOptions::default(),
        settle_after,
    )
}

/// [`sim_tap`] on `display`, choosing among several matches as `opts` says.
pub fn sim_tap_with(
    udid_or_name: &str,
    target: &str,
    display: Option<SimDisplayTarget>,
    opts: selector::SelectOptions,
    settle_after: bool,
) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let (msg, _) = sim_tap_resolved(&udid, target, display, opts)?;
    if settle_after {
        let _ = wait_until_screen_settles(&udid, 1500);
    }
    Ok(msg)
}

fn sim_type_text_with_axe(udid: &str, axe: Option<&Path>, text: &str) -> Result<String> {
    let Some(axe) = axe else {
        return simctl_pasteboard_fallback(udid, text);
    };
    let out = Command::new(axe)
        .args(["type", text, "--udid", udid])
        .output()
        .with_context(|| format!("running {}", axe.display()))?;
    if !out.status.success() {
        bail!(
            "axe type failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    invalidate_tree_cache(udid);
    Ok(format!("typed {} chars into {udid}", text.chars().count()))
}

/// Tap `target` (unless it is empty or `focused`), type `text`, and read the field back (see
/// [`type_text_verified`]).
pub fn sim_type_text(udid_or_name: &str, target: Option<&str>, text: &str) -> Result<String> {
    sim_type_text_on_display(udid_or_name, target, text, None)
}

pub(crate) fn sim_type_text_on_display(
    udid_or_name: &str,
    target: Option<&str>,
    text: &str,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    sim_type_text_with(
        udid_or_name,
        target,
        text,
        display,
        selector::SelectOptions::default(),
    )
}

/// Tap `target` (unless it is empty or `focused`), choosing among several matches as `opts`
/// says, type `text`, and read the field back (see [`type_text_verified`]).
pub fn sim_type_text_with(
    udid_or_name: &str,
    target: Option<&str>,
    text: &str,
    display: Option<SimDisplayTarget>,
    opts: selector::SelectOptions,
) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let field = target.filter(|s| !s.is_empty() && *s != "focused");
    let target = match field {
        Some(sel) => {
            // The element the tap resolved to identifies the field to read back.
            let (_, node) = sim_tap_resolved(&udid, sel, display, opts)?;
            let _ = wait_until_screen_settles(&udid, 1500);
            Some(type_verify::TypeTarget::from_tapped(sel, node))
        }
        None => None,
    };
    type_text_verified(&udid, display, target.as_ref(), text)
}

/// The keyboard the simulator types through, read from its preferences without changing them:
/// the recorded input mode (`zh_Hans-Pinyin@sw=Pinyin-Simplified;...`), else, on a simulator
/// that has not used a keyboard yet, its first preferred language.
fn simulator_keyboard_input_mode(udid: &str) -> Option<type_verify::KeyboardMode> {
    use type_verify::KeyboardMode;
    let read = |domain: &str, key: &str| -> Option<String> {
        let out = Command::new("xcrun")
            .args(["simctl", "spawn", udid, "defaults", "read", domain, key])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        type_verify::first_defaults_array_item(&String::from_utf8_lossy(&out.stdout))
    };
    read("com.apple.keyboard.preferences", "KeyboardsCurrentAndNext")
        .or_else(|| read(".GlobalPreferences", "AppleKeyboards"))
        .map(KeyboardMode::Recorded)
        .or_else(|| read(".GlobalPreferences", "AppleLanguages").map(KeyboardMode::LanguageDefault))
}

/// Type `text` into whatever holds keyboard focus on `udid` using a custom typing closure and
/// confirm via the UI tree that it landed.
pub(crate) fn type_text_verified_with<F>(
    udid: &str,
    display: Option<SimDisplayTarget>,
    target: Option<&type_verify::TypeTarget>,
    text: &str,
    type_fn: F,
) -> Result<(String, String)>
where
    F: FnOnce(&str, &str) -> Result<(String, String)>,
{
    let mode = simulator_keyboard_input_mode(udid);
    if let Some(msg) = type_verify::composing_input_mode_refusal(mode.as_ref(), text) {
        bail!("{msg}");
    }
    let pre = capture_ui_tree_for_display(udid, display).ok();
    let (driver, typed) = type_fn(udid, text)?;
    // Accessibility values can trail the key events by a frame or two.
    let mut last_err = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(250));
        }
        let post = capture_ui_tree_for_display(udid, display)?;
        match type_verify::verify_typed_text(pre.as_ref(), &post, target, text, mode.as_ref()) {
            Ok(detail) => return Ok((driver, format!("{typed}; {detail}"))),
            Err(e) => last_err = e,
        }
    }
    bail!("{last_err}")
}

/// Type `text` into whatever holds keyboard focus on `udid` and confirm it landed: text fields are
/// read before and after, and the command fails unless a field (the one `target` names, when
/// given) now holds the text. Latin text is refused up front when the keyboard input mode is an
/// input method that would compose it.
pub(crate) fn type_text_verified(
    udid: &str,
    display: Option<SimDisplayTarget>,
    target: Option<&type_verify::TypeTarget>,
    text: &str,
) -> Result<String> {
    let (_, detail) =
        type_text_verified_with(
            udid,
            display,
            target,
            text,
            |u, txt| match daemon::native_type_text(u, txt) {
                Ok(detail) => {
                    invalidate_tree_cache(u);
                    Ok(("native_hid".to_string(), detail))
                }
                Err(err) => {
                    daemon::invalidate_shared_native_hid(u);
                    if !daemon::should_fallback_to_axe(&err) {
                        invalidate_tree_cache(u);
                        return Err(err);
                    }
                    let Some(axe) = discover_axe_binary() else {
                        return Err(err);
                    };
                    let detail = sim_type_text_with_axe(u, Some(axe.as_path()), txt)?;
                    Ok(("axe".to_string(), detail))
                }
            },
        )?;
    Ok(detail)
}

pub(crate) fn sim_swipe_no_settle(udid: &str, direction: &str, distance: f64) -> Result<String> {
    sim_swipe_no_settle_on_display(udid, direction, distance, None)
}

pub(crate) fn sim_swipe_no_settle_on_display(
    udid: &str,
    direction: &str,
    distance: f64,
    display: Option<SimDisplayTarget>,
) -> Result<String> {
    let default_vp = resolve_target_device(udid, false)
        .map(|d| {
            d.platform_family
                .default_viewport_for_display(&d.device_type_id, display)
        })
        .unwrap_or((393.0, 852.0));
    let (vw, vh) = load_tree_cache_for_display(udid, display)
        .or_else(|_| capture_ui_tree_for_display(udid, display))
        .map(|s| (s.viewport_width, s.viewport_height))
        .unwrap_or(default_vp);
    let (cx, cy) = (vw * 0.5, vh * 0.5);
    let max_v = (vh * 0.38).max(60.0);
    let max_h = (vw * 0.38).max(60.0);
    let half_v = (distance * 0.5).min(max_v);
    let half_h = (distance * 0.5).min(max_h);
    let (sx, sy, ex, ey) = match direction.trim().to_ascii_lowercase().as_str() {
        "up" => (cx, cy + half_v, cx, (cy - half_v).max(20.0)),
        "down" => (
            cx,
            (cy - half_v).max(32.0),
            cx,
            (cy + half_v).min(vh - 20.0),
        ),
        "left" => (cx + half_h, cy, (cx - half_h).max(16.0), cy),
        "right" => (
            (cx - half_h).max(16.0),
            cy,
            (cx + half_h).min(vw - 16.0),
            cy,
        ),
        other => bail!("unsupported swipe direction '{other}' (expected up, down, left, right)"),
    };
    match daemon::native_drag_on_display(udid, &[(sx, sy), (ex, ey)], 450, display) {
        Ok(_) => {
            invalidate_tree_cache(udid);
            Ok(format!(
                "swiped {direction} ({sx:.0},{sy:.0} -> {ex:.0},{ey:.0}) on {udid}"
            ))
        }
        Err(err) => {
            daemon::invalidate_shared_native_hid(udid);
            if !daemon::should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid);
                return Err(err);
            }
            let Some(axe) = discover_axe_binary() else {
                return Err(err);
            };
            let out = Command::new(&axe)
                .args([
                    "swipe",
                    "--start-x",
                    &format!("{sx:.0}"),
                    "--start-y",
                    &format!("{sy:.0}"),
                    "--end-x",
                    &format!("{ex:.0}"),
                    "--end-y",
                    &format!("{ey:.0}"),
                    "--duration",
                    "0.45",
                    "--udid",
                    udid,
                ])
                .output()?;
            if !out.status.success() {
                bail!(
                    "axe swipe failed on {udid}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            invalidate_tree_cache(udid);
            Ok(format!(
                "swiped {direction} ({sx:.0},{sy:.0} -> {ex:.0},{ey:.0}) on {udid}"
            ))
        }
    }
}

pub fn sim_swipe(udid_or_name: &str, direction: &str, distance: f64) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let msg = sim_swipe_no_settle(&udid, direction, distance)?;
    let _ = settle_after_action(&udid, None, true, SWIPE_SETTLE_MAX_WAIT_MS);
    Ok(msg)
}

fn sim_press_button_with_axe(udid: &str, axe: Option<&Path>, button: &str) -> Result<String> {
    let normalized = normalize_sim_button(button)?;
    let Some(axe) = axe else {
        return simctl_button_fallback(udid, normalized);
    };
    let out = Command::new(axe)
        .args(["button", normalized, "--udid", udid])
        .output()
        .context("running axe button")?;
    if !out.status.success() {
        bail!(
            "axe button '{normalized}' failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    invalidate_tree_cache(udid);
    Ok(format!("pressed hardware button '{normalized}' on {udid}"))
}

pub(crate) fn sim_press_button_axe_fallback(udid: &str, button: &str) -> Result<String> {
    let axe = discover_axe_binary();
    sim_press_button_with_axe(udid, axe.as_deref(), button)
}

pub(crate) fn sim_press_button_no_settle(udid: &str, button: &str) -> Result<String> {
    if button.trim().eq_ignore_ascii_case("menu") {
        return sim_press_key_no_settle(udid, "menu");
    }
    let normalized = normalize_sim_button(button)?;
    match crate::daemon::native_press_button(udid, normalized) {
        Ok(detail) => {
            invalidate_tree_cache(udid);
            Ok(detail)
        }
        Err(err) => {
            if !crate::daemon::should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid);
                return Err(err);
            }
            sim_press_button_axe_fallback(udid, normalized)
        }
    }
}

/// Press a simulator hardware button (`home`, `lock`, `side-button`, `siri`, `apple-pay`)
/// across iPhone, iPad, Apple Watch, Apple TV, and Apple Vision Pro!
pub fn sim_press_button(udid_or_name: &str, button: &str) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let msg = sim_press_button_no_settle(&udid, button)?;
    let _ = wait_until_screen_settles(&udid, 1200);
    Ok(msg)
}

pub(crate) fn sim_press_key_axe_fallback(udid: &str, key_name: &str) -> Result<String> {
    let keycode = resolve_hid_keycode(key_name)?;
    let axe = discover_axe_binary().ok_or_else(|| {
        anyhow::anyhow!(
            "Simulator HID key injection (`{key_name}` -> HID {keycode}) requires `axe` (`brew install cameroncooke/axe/axe`)"
        )
    })?;
    let out = Command::new(&axe)
        .args(["key", &keycode.to_string(), "--udid", udid])
        .output()
        .context("running axe key")?;
    if !out.status.success() {
        bail!(
            "axe key {keycode} ('{key_name}') failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    invalidate_tree_cache(udid);
    Ok(format!(
        "pressed key '{}' (HID {}) on {udid}",
        key_name.trim(),
        keycode
    ))
}

pub(crate) fn sim_press_key_no_settle(udid: &str, key_name: &str) -> Result<String> {
    let keycode = resolve_hid_keycode(key_name)?;
    match crate::daemon::native_press_key(udid, keycode) {
        Ok(detail) => {
            invalidate_tree_cache(udid);
            Ok(detail)
        }
        Err(err) => {
            if !crate::daemon::should_fallback_to_axe(&err) {
                invalidate_tree_cache(udid);
                return Err(err);
            }
            sim_press_key_axe_fallback(udid, key_name)
        }
    }
}

/// Press a symbolic key (`up`, `down`, `left`, `right`, `select`, `menu`, `enter`, `escape`,
/// `tab`, `backspace`, `space`, `a`..`z`, `0`..`9`, or raw HID keycode) — essential for
/// **tvOS Siri Remote / Focus Engine**, **watchOS**, and **iPadOS** hardware keyboard navigation!
pub fn sim_press_key(udid_or_name: &str, key_name: &str) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let msg = sim_press_key_no_settle(&udid, key_name)?;
    let _ = wait_until_screen_settles(&udid, 1000);
    Ok(msg)
}

pub fn sim_open_url(udid_or_name: &str, url: &str) -> Result<String> {
    if !cfg!(target_os = "macos") {
        bail!("xcrun simctl openurl requires macOS");
    }
    let udid = resolve_target_udid(udid_or_name, true)?;
    let out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "openurl", &udid, url])
        .output()?;
    if !out.status.success() {
        bail!(
            "simctl openurl failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    invalidate_tree_cache(&udid);
    Ok(format!("opened {url} on {udid}"))
}

pub fn sim_install_app(udid_or_name: &str, app_path: &Path) -> Result<String> {
    if !cfg!(target_os = "macos") {
        bail!("xcrun simctl install requires macOS");
    }
    let udid = resolve_target_udid(udid_or_name, true)?;
    let out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "install", &udid])
        .arg(app_path)
        .output()?;
    if !out.status.success() {
        bail!(
            "simctl install failed on {udid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!("installed {} onto {udid}", app_path.display()))
}

/// Terminates an app a command installed and ran on a simulator, on [`SimAppRunGuard::finish`]
/// or drop, and leaves the app installed.
///
/// `simctl uninstall` followed at once by `simctl shutdown` deletes the app bundle but keeps its
/// registration: after the next boot `simctl listapps` still lists the app and `simctl launch`
/// fails with "No such process" until it is installed again. Commands that shut the simulator
/// down right after their run (`xcloom matrix`, `xcloom run --smoke`) therefore keep the app
/// installed, which leaves a launchable app behind.
pub struct SimAppRunGuard {
    udid: String,
    bundle_id: String,
    active: bool,
}

impl SimAppRunGuard {
    pub fn new(udid: String, bundle_id: String) -> Self {
        Self {
            udid,
            bundle_id,
            active: true,
        }
    }

    /// Terminate the app now (once).
    pub fn finish(&mut self) {
        if !std::mem::replace(&mut self.active, false) {
            return;
        }
        if let Err(err) = Command::new("/usr/bin/xcrun")
            .args(["simctl", "terminate", &self.udid, &self.bundle_id])
            .output()
        {
            eprintln!(
                "xcloom: warning: simctl terminate {} failed: {err}",
                self.bundle_id
            );
        }
    }
}

impl Drop for SimAppRunGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

pub(crate) const TRANSIENT_LAUNCH_ESRCH_BACKOFF_MS: &[u64] = &[200, 400, 800];
/// Pause after terminating a running app so RunningBoard/FrontBoard finish tearing it down
/// before the next `simctl launch` or container mutation.
pub(crate) const TERMINATE_SETTLE_MS: u64 = 150;

/// Returns `true` when `xcrun simctl launch` failed with a transient `NSPOSIXErrorDomain code=3`
/// (`ESRCH` / `No such process`) race immediately after process termination, install, or CoW
/// restore. Never matches invalid/missing bundle IDs, uninstalled apps, or other hard errors.
pub(crate) fn is_transient_simctl_launch_esrch(stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    if low.contains("no such file")
        || low.contains("not installed")
        || low.contains("invalid argument")
        || low.contains("not found")
    {
        return false;
    }
    let has_posix_code_3 =
        low.contains("nsposixerrordomain") && (low.contains("code=3") || low.contains("code = 3"));
    let has_esrch = low.contains("esrch") || low.contains("no such process");
    has_posix_code_3 || has_esrch
}

/// Execute `attempt_fn` with bounded retries ONLY on transient `NSPOSIXErrorDomain code=3`
/// (`ESRCH`) launch errors. Any non-ESRCH error returns immediately on the first attempt.
pub(crate) fn retry_transient_simctl_launch<T, F, S>(
    backoff_ms: &[u64],
    mut attempt_fn: F,
    mut sleep_fn: S,
) -> Result<T>
where
    F: FnMut(usize) -> std::result::Result<T, String>,
    S: FnMut(Duration),
{
    let total_attempts = backoff_ms.len() + 1;
    for attempt in 0..total_attempts {
        match attempt_fn(attempt) {
            Ok(v) => return Ok(v),
            Err(stderr) => {
                if attempt < backoff_ms.len() && is_transient_simctl_launch_esrch(&stderr) {
                    sleep_fn(Duration::from_millis(backoff_ms[attempt]));
                    continue;
                }
                bail!("{stderr}");
            }
        }
    }
    unreachable!("retry loop always returns on final attempt")
}

/// Returns `true` when `simctl terminate` stderr only says the app was not running.
fn is_simctl_terminate_not_running(stderr: &str) -> bool {
    let low = stderr.to_ascii_lowercase();
    low.contains("no matching processes")
        || low.contains("found nothing to terminate")
        || low.contains("not running")
        || (low.contains("nsposixerrordomain")
            && (low.contains("code=3") || low.contains("code = 3")))
}

/// Terminate `bundle_id` if running, returning `true` when a running process was actually
/// terminated (so callers can let RunningBoard/FrontBoard settle briefly before relaunch) and
/// `false` when it was not running. Any other `simctl terminate` failure is an error.
pub(crate) fn terminate_sim_app_if_running(udid: &str, bundle_id: &str) -> Result<bool> {
    if !cfg!(target_os = "macos") {
        bail!("xcrun simctl terminate requires macOS");
    }
    let out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "terminate", udid, bundle_id])
        .output()
        .with_context(|| format!("running xcrun simctl terminate {udid} {bundle_id}"))?;
    if out.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if is_simctl_terminate_not_running(&stderr) {
        return Ok(false);
    }
    bail!(
        "simctl terminate {bundle_id} failed on {udid} ({}): {}",
        out.status,
        stderr.trim()
    )
}

/// `xcrun simctl launch`; `env` pairs are set on `simctl` itself, so `SIMCTL_CHILD_<NAME>` reaches
/// the app as `<NAME>` (how `libXCLoomHotAgent.dylib` is inserted). Optionally terminates any
/// running instance first and retries transient `NSPOSIXErrorDomain code=3` (ESRCH) launch errors.
pub fn sim_launch_app_with_terminate(
    udid: &str,
    bundle_id: &str,
    args: &[String],
    env: &[(String, String)],
    terminate_existing: bool,
) -> Result<String> {
    if !cfg!(target_os = "macos") {
        bail!("xcrun simctl launch requires macOS");
    }
    if terminate_existing && terminate_sim_app_if_running(udid, bundle_id).unwrap_or(false) {
        thread::sleep(Duration::from_millis(TERMINATE_SETTLE_MS));
    }
    let stdout = retry_transient_simctl_launch(
        TRANSIENT_LAUNCH_ESRCH_BACKOFF_MS,
        |_attempt| {
            let mut cmd = Command::new("/usr/bin/xcrun");
            cmd.args(["simctl", "launch", udid, bundle_id])
                .args(args)
                .envs(env.iter().map(|(k, v)| (k, v)));
            let out = cmd
                .output()
                .map_err(|e| format!("running xcrun simctl launch {bundle_id} on {udid}: {e}"))?;
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
            } else {
                Err(format!(
                    "simctl launch {bundle_id} failed on {udid}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        },
        thread::sleep,
    )?;
    invalidate_tree_cache(udid);
    Ok(stdout)
}

pub(crate) fn sim_launch_app_no_settle(
    udid: &str,
    bundle_id: &str,
    args: &[String],
) -> Result<String> {
    sim_launch_app_with_terminate(udid, bundle_id, args, &[], true)
}

pub fn sim_launch_app(udid_or_name: &str, bundle_id: &str, args: &[String]) -> Result<String> {
    sim_launch_app_with_env(udid_or_name, bundle_id, args, &[])
}

/// [`sim_launch_app`] with `simctl` environment pairs (`SIMCTL_CHILD_*` reach the app).
pub fn sim_launch_app_with_env(
    udid_or_name: &str,
    bundle_id: &str,
    args: &[String],
    env: &[(String, String)],
) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let res = sim_launch_app_with_terminate(&udid, bundle_id, args, env, true)?;
    let _ = wait_until_screen_settles(&udid, 2000);
    Ok(res)
}

pub fn sim_wait_for_selector_on_display(
    udid_or_name: &str,
    display: Option<SimDisplayTarget>,
    selector: &str,
    timeout_ms: u64,
) -> Result<String> {
    let udid = resolve_target_udid(udid_or_name, true)?;
    let t0 = Instant::now();
    let deadline = Duration::from_millis(timeout_ms.max(200));
    loop {
        if let Ok(snap) = capture_ui_tree_for_display(&udid, display)
            && let Some(node) = selector::first_match(selector, &snap)
        {
            let (x, y) = node.center_point();
            return Ok(format!(
                "found [{}] {} at ({x:.0},{y:.0}) after {} ms",
                node.ref_id,
                node.role,
                t0.elapsed().as_millis()
            ));
        }
        if t0.elapsed() >= deadline {
            bail!("timed out after {timeout_ms} ms waiting for selector '{selector}' on {udid}");
        }
        thread::sleep(Duration::from_millis(200));
    }
}

pub fn sim_wait_for_selector(
    udid_or_name: &str,
    selector: &str,
    timeout_ms: u64,
) -> Result<String> {
    sim_wait_for_selector_on_display(udid_or_name, None, selector, timeout_ms)
}

/// Parse an `"X,Y"` screen coordinate in points (must be finite and `>= 0`).
pub fn parse_xy_point(raw: &str) -> Result<(f64, f64)> {
    let trimmed = raw.trim();
    let Some((xs, ys)) = trimmed.split_once(',') else {
        bail!("invalid coordinate '{raw}': expected 'X,Y' in points (e.g. 200,720)");
    };
    if ys.contains(',') {
        bail!("invalid coordinate '{raw}': expected 'X,Y' with a single comma");
    }
    let x: f64 = xs
        .trim()
        .parse()
        .with_context(|| format!("invalid x coordinate in '{raw}'"))?;
    let y: f64 = ys
        .trim()
        .parse()
        .with_context(|| format!("invalid y coordinate in '{raw}'"))?;
    if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
        bail!("invalid coordinate '{raw}': x and y must be finite numbers >= 0");
    }
    Ok((x, y))
}

/// Options controlling [`run_sim_flow_with_options`].
#[derive(Debug, Clone, Default)]
pub struct SimFlowOptions {
    /// Optional video recording attached to the entire flow. When set, gestures default to
    /// `SettleMode::None` and dispatch via the resident native HID daemon to avoid `simctl io
    /// screenshot` polling starving VideoToolbox H.264 encoding.
    pub record: Option<record::SimVideoRecordOptions>,
    /// Optional default CoreSimulator display (`primary`/`cover` or `primary-1`/`inner`) for steps
    /// that do not specify their own display.
    pub display: Option<SimDisplayTarget>,
    /// Dispatch gestures through the resident `xcloom sim daemon` (auto-enabled when `record` is
    /// set or when a flow contains a `drag` step).
    pub use_daemon: bool,
}

/// Structured output returned by [`run_sim_flow_with_options`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimFlowReport {
    pub ok: bool,
    pub udid: String,
    pub steps: Vec<SimStepReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<record::SimVideoRecordReport>,
}

pub fn run_sim_flow(udid_or_name: &str, steps: &[SimFlowStep]) -> Result<Vec<SimStepReceipt>> {
    let has_drag = steps.iter().any(|s| matches!(s, SimFlowStep::Drag { .. }));
    let report = run_sim_flow_with_options(
        udid_or_name,
        steps,
        &SimFlowOptions {
            record: None,
            display: None,
            use_daemon: has_drag,
        },
    )?;
    Ok(report.steps)
}

pub fn run_sim_flow_with_options(
    udid_or_name: &str,
    steps: &[SimFlowStep],
    opts: &SimFlowOptions,
) -> Result<SimFlowReport> {
    let mut active_udid = udid_or_name.to_string();
    let is_recording = opts.record.is_some();
    let use_daemon = opts.use_daemon
        || is_recording
        || steps.iter().any(|s| matches!(s, SimFlowStep::Drag { .. }));

    // Resolve and pre-warm the resident HID daemon BEFORE starting `recordVideo` so daemon startup
    // latency never pads the start of the video.
    if use_daemon {
        SimDaemonClient::default().ensure_running()?;
    }

    let recorder = if let Some(ref rec_opts) = opts.record {
        // Resolve the target UDID once so `recordVideo` and all subsequent flow steps target the
        // exact same simulator.
        let resolved = resolve_target_udid(&active_udid, true)?;
        active_udid = resolved.clone();
        Some(record::SimVideoRecorder::start(
            &resolved,
            rec_opts.clone(),
        )?)
    } else {
        None
    };

    let mut receipts = Vec::with_capacity(steps.len());

    for (idx, step) in steps.iter().enumerate() {
        let st = Instant::now();
        let (op_name, detail) = match step {
            SimFlowStep::Boot { slim } => {
                let (u, ms, m) = boot_simulator(&active_udid, *slim, true)?;
                active_udid = u.clone();
                ("boot", format!("booted {u} via {m} ({ms} ms)"))
            }
            SimFlowStep::Install { app_path } => {
                ("install", sim_install_app(&active_udid, app_path)?)
            }
            SimFlowStep::Launch { bundle_id, args } => {
                ("launch", sim_launch_app(&active_udid, bundle_id, args)?)
            }
            SimFlowStep::OpenUrl { url } => ("open_url", sim_open_url(&active_udid, url)?),
            SimFlowStep::Tap {
                target,
                display,
                settle,
            } => {
                let disp = (*display).or(opts.display);
                if use_daemon {
                    let effective_settle = settle.unwrap_or(if is_recording {
                        SettleMode::None
                    } else {
                        SettleMode::Stable {
                            quiet_ms: 250,
                            max_wait_ms: 1500,
                        }
                    });
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Tap {
                        udid: active_udid.clone(),
                        target: target.clone(),
                        settle: effective_settle,
                        after_snapshot: false,
                        display: disp,
                        include_private_views: false,
                        inspect_bundle_id: None,
                        first: false,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon tap failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| format!("{} ({})", a.detail, a.driver))
                        .unwrap_or_else(|| format!("tapped {target}"));
                    ("tap", d)
                } else {
                    let wait_settle = !matches!(settle, Some(SettleMode::None));
                    ("tap", sim_tap(&active_udid, target, wait_settle)?)
                }
            }
            SimFlowStep::Type {
                target,
                text,
                display,
            } => {
                if use_daemon {
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Type {
                        udid: active_udid.clone(),
                        target: target.clone(),
                        text: text.clone(),
                        settle: SettleMode::None,
                        after_snapshot: false,
                        display: (*display).or(opts.display),
                        include_private_views: false,
                        first: false,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon type failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| a.detail)
                        .unwrap_or_else(|| format!("typed {} chars", text.chars().count()));
                    ("type", d)
                } else {
                    (
                        "type",
                        sim_type_text(&active_udid, target.as_deref(), text)?,
                    )
                }
            }
            SimFlowStep::Swipe {
                direction,
                distance,
                duration_ms,
                display,
                settle,
            } => {
                if use_daemon {
                    let effective_settle = settle.unwrap_or(if is_recording {
                        SettleMode::None
                    } else {
                        SettleMode::Stable {
                            quiet_ms: 450,
                            max_wait_ms: 5000,
                        }
                    });
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Swipe {
                        udid: active_udid.clone(),
                        direction: Some(direction.clone()),
                        distance: *distance,
                        start: None,
                        end: None,
                        duration_ms: duration_ms.unwrap_or(350),
                        settle: effective_settle,
                        after_snapshot: false,
                        display: (*display).or(opts.display),
                        include_private_views: false,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon swipe failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| format!("{} ({})", a.detail, a.driver))
                        .unwrap_or_else(|| format!("swiped {direction}"));
                    ("swipe", d)
                } else {
                    ("swipe", sim_swipe(&active_udid, direction, *distance)?)
                }
            }
            SimFlowStep::Drag {
                from,
                to,
                via,
                duration_ms,
                steps: drag_steps,
                display,
                settle,
            } => {
                let mut waypoints = Vec::with_capacity(via.len() + 2);
                waypoints.push(*from);
                waypoints.extend(via.iter().copied());
                waypoints.push(*to);
                let effective_settle = settle.unwrap_or(SettleMode::None);
                let resp = SimDaemonClient::default().call(&DaemonRequest::Drag {
                    udid: active_udid.clone(),
                    waypoints,
                    duration_ms: *duration_ms,
                    steps: *drag_steps,
                    settle: effective_settle,
                    after_snapshot: false,
                    display: (*display).or(opts.display),
                    include_private_views: false,
                })?;
                if !resp.ok {
                    bail!(
                        "{}",
                        resp.error
                            .unwrap_or_else(|| "simulator daemon drag failed".to_string())
                    );
                }
                let d = resp
                    .action
                    .map(|a| format!("{} ({})", a.detail, a.driver))
                    .unwrap_or_else(|| {
                        format!(
                            "dragged ({:.0},{:.0} -> {:.0},{:.0})",
                            from.0, from.1, to.0, to.1
                        )
                    });
                ("drag", d)
            }
            SimFlowStep::Sleep { ms } => {
                let bounded = (*ms).min(60_000);
                thread::sleep(Duration::from_millis(bounded));
                ("sleep", format!("slept {bounded} ms"))
            }
            SimFlowStep::PressButton { button } => {
                if use_daemon {
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Button {
                        udid: active_udid.clone(),
                        button: button.clone(),
                        settle: SettleMode::None,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon button failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| a.detail)
                        .unwrap_or_else(|| format!("pressed {button}"));
                    ("press_button", d)
                } else {
                    ("press_button", sim_press_button(&active_udid, button)?)
                }
            }
            SimFlowStep::PressKey { key } => {
                if use_daemon {
                    let resp = SimDaemonClient::default().call(&DaemonRequest::Key {
                        udid: active_udid.clone(),
                        key: key.clone(),
                        settle: SettleMode::None,
                    })?;
                    if !resp.ok {
                        bail!(
                            "{}",
                            resp.error
                                .unwrap_or_else(|| "simulator daemon key failed".to_string())
                        );
                    }
                    let d = resp
                        .action
                        .map(|a| a.detail)
                        .unwrap_or_else(|| format!("pressed key {key}"));
                    ("press_key", d)
                } else {
                    ("press_key", sim_press_key(&active_udid, key)?)
                }
            }
            SimFlowStep::WaitFor { target, timeout_ms } => (
                "wait_for",
                sim_wait_for_selector(&active_udid, target, *timeout_ms)?,
            ),
            SimFlowStep::Settle { timeout_ms } => {
                let u = resolve_target_udid(&active_udid, true)?;
                let (_, ms) = wait_until_screen_settles(&u, *timeout_ms)?;
                ("settle", format!("screen settled in {ms} ms"))
            }
            SimFlowStep::Screenshot { path } => {
                let u = resolve_target_udid(&active_udid, true)?;
                let (png, _) = wait_until_screen_settles(&u, 1500)?;
                if let Some(p) = path.parent()
                    && !p.as_os_str().is_empty()
                {
                    fs::create_dir_all(p)?;
                }
                fs::write(path, &png)?;
                (
                    "screenshot",
                    format!("wrote {} ({} KB)", path.display(), png.len() / 1024),
                )
            }
            SimFlowStep::AssertDiff {
                baseline,
                diff_out,
                max_mismatch_pct,
            } => {
                let u = resolve_target_udid(&active_udid, true)?;
                let (cand_png, _) = wait_until_screen_settles(&u, 1500)?;
                let base_png = fs::read(baseline)?;
                let (sum, diff_img) = compare_png_bytes(
                    &base_png,
                    &cand_png,
                    4,
                    *max_mismatch_pct,
                    diff_out.is_some(),
                )?;
                if let (Some(dp), Some(bytes)) = (diff_out, diff_img) {
                    if let Some(p) = dp.parent()
                        && !p.as_os_str().is_empty()
                    {
                        fs::create_dir_all(p)?;
                    }
                    fs::write(dp, bytes)?;
                }
                if !sum.passed {
                    bail!(
                        "visual regression failed: {:.3}% mismatch > {:.3}% threshold (bbox={})",
                        sum.mismatch_pct,
                        max_mismatch_pct,
                        sum.changed_bbox_text()
                    );
                }
                (
                    "assert_diff",
                    format!("passed ({:.4}% mismatch)", sum.mismatch_pct),
                )
            }
            SimFlowStep::Shutdown => {
                let u = shutdown_simulator(&active_udid)?;
                ("shutdown", format!("shut down {u}"))
            }
            SimFlowStep::Unfold { settle_ms } => {
                let rep = posture::sim_unfold(&active_udid, *settle_ms)?;
                (
                    "unfold",
                    format!(
                        "unfolded {} to {:.0} deg ({} ms)",
                        rep.device_name, rep.angle_deg, rep.elapsed_ms
                    ),
                )
            }
            SimFlowStep::Fold { settle_ms } => {
                let rep = posture::sim_fold(&active_udid, *settle_ms)?;
                (
                    "fold",
                    format!(
                        "folded {} to {:.0} deg ({} ms)",
                        rep.device_name, rep.angle_deg, rep.elapsed_ms
                    ),
                )
            }
            SimFlowStep::Hinge { angle, settle_ms } => {
                let rep = posture::sim_set_hinge_angle(&active_udid, *angle, *settle_ms)?;
                (
                    "hinge",
                    format!(
                        "set {} hinge to {:.1} deg ({}, {} ms)",
                        rep.device_name, rep.angle_deg, rep.posture, rep.elapsed_ms
                    ),
                )
            }
            SimFlowStep::Rotate { orientation } => {
                let orient = posture::SimOrientation::parse(orientation)?;
                let rep = posture::sim_rotate_orientation(&active_udid, orient)?;
                (
                    "rotate",
                    match rep.status.as_str() {
                        "ok" => format!(
                            "rotated {} to {} ({} ms)",
                            rep.device_name, rep.orientation, rep.elapsed_ms
                        ),
                        other => format!(
                            "rotate {} to {}: {other}{} ({} ms)",
                            rep.device_name,
                            rep.orientation,
                            rep.reason
                                .as_deref()
                                .map(|r| format!(" ({r})"))
                                .unwrap_or_default(),
                            rep.elapsed_ms
                        ),
                    },
                )
            }
        };

        receipts.push(SimStepReceipt {
            step_index: idx,
            op: op_name.to_string(),
            ok: true,
            elapsed_ms: st.elapsed().as_millis(),
            detail,
        });
    }

    let recording = match recorder {
        Some(rec) => Some(rec.finish()?),
        None => None,
    };

    Ok(SimFlowReport {
        ok: true,
        udid: active_udid,
        steps: receipts,
        recording,
    })
}

pub fn diff_png_files(
    baseline: &Path,
    candidate: &Path,
    diff_out: Option<&Path>,
    tolerance: u8,
    max_mismatch_pct: f64,
) -> Result<VisualDiffSummary> {
    let b1 =
        fs::read(baseline).with_context(|| format!("reading baseline {}", baseline.display()))?;
    let b2 = fs::read(candidate)
        .with_context(|| format!("reading candidate {}", candidate.display()))?;
    let (sum, img) = compare_png_bytes(&b1, &b2, tolerance, max_mismatch_pct, diff_out.is_some())?;
    if let (Some(out_p), Some(bytes)) = (diff_out, img) {
        if let Some(parent) = out_p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_p, bytes)?;
    }
    Ok(sum)
}

pub use assert::{
    evaluate_sim_assertions, render_sim_assert_human, SimAssertCheck, SimAssertReport,
    SimAssertRequest, SimAssertSpec,
};
pub use boot::{
    analyze_app_slim_requirements, analyze_app_slim_requirements_for_paths,
    apply_builtin_runtime_slim_with_daemons, apply_preboot_slim_plist_at,
    apply_preboot_slim_plist_with_daemons_at, boot_simulator_report,
    boot_simulator_report_with_plan, build_slim_profiles_catalog, classify_slim_vs_stock_rerun,
    clear_status_bar, default_sim_devices_root, default_sim_launchd_tmp_root, find_slim_category,
    is_always_protected_daemon, is_iphone_duo_device_type, is_native_devicetype_iphone,
    list_sim_devicetypes_map, override_status_bar_941, parse_lstart_to_unix_sec,
    parse_sim_boot_instance_token_from_ps, parse_sim_boot_instance_token_line,
    parse_sim_devicetypes_map, query_sim_boot_instance_token, query_sim_device_state,
    render_slim_suspect_summary_human, rerun_failed_stock_env_enabled, resolve_boot_backend,
    resolve_boot_backend_from_inputs, resolve_default_slim_plan, resolve_requested_slim_plan,
    resolve_slim_plan, restore_default_preboot_slim_plist, restore_preboot_slim_plist_at,
    run_with_slim_suspect_stock_rerun, select_shutdown_native_iphone_candidates,
    shutdown_simulator_with, sim_disabled_plist_path, sim_no_slim_env_enabled, slim_plan_source,
    split_csv_items, valid_slim_category_ids_display, AppSlimPlan, BootBackend, BootReport,
    KeptCategory, ResolvedSlimPlan, SimDeviceTypeInfo, SimDisplayTarget, SimPlatformFamily,
    SimulatorDevice, SlimCategory, SlimCategoryCatalogEntry, SlimPlanInputs, SlimPlanSource,
    SlimPlanSummary, SlimPolicy, SlimProfileFile, SlimProfilesCatalog, SlimReport,
    SlimSuspectReport, ALWAYS_PROTECTED_DAEMONS, DEFAULT_POLICY_KEEP_REASON, SIM_BOOT_BIN_ENV,
    SIM_BOOT_CMD_ENV, SIM_NO_SLIM_ENV, SLIM_CATEGORIES, SLIM_DISABLED_DAEMONS, SLIM_SIGNAL_DAEMONS,
    SLIM_SUSPECT_LABEL,
};
pub use capture::{
    build_simctl_enumerate_args, build_simctl_screenshot_args, capture_duo_dual_screenshots,
    capture_launch_baseline, capture_screenshot_png_bytes,
    capture_screenshot_png_bytes_for_display, capture_screenshot_rgba_for_display,
    capture_sim_screenshot, capture_sim_screenshot_for_device, capture_simctl_image_bytes,
    classify_frame_content, derive_duo_inner_screenshot_path, enumerate_sim_displays,
    is_app_ui_ready_tree, is_near_uniform_frame, is_removable_volume_path, is_springboard_ax_root,
    is_transient_screenshot_surface_timeout, require_booted_screenshot_target,
    resolve_app_bundle_id, resolve_simctl_binary, screenshot_deadline, settle_after_action,
    sim_capture_staging_dir, wait_for_launched_app, wait_for_screen_change, wait_for_screen_settle,
    wait_for_screen_settle_with_policy, wait_until_screen_settles, write_capture_file,
    AxLayoutSignature, FrameContentVerdict, LaunchBaseline, LaunchWait, LaunchedApp, ScreenSettle,
    ScreenSettleMode, SettleGate, SettlePolicy, SimScreenshotError, SimScreenshotReport,
    SimScreenshotRequest, ACTION_SETTLE_QUIET_MS, ENV_SCREENSHOT_TIMEOUT_MS,
    LAUNCH_SCREENSHOT_SETTLE_MS, LAUNCH_SETTLE_QUIET_MS, SCREENSHOT_SETTLE_MS, SCREENSHOT_TIMEOUT,
    SIMULATOR_NOT_BOOTED, SWIPE_SETTLE_MAX_WAIT_MS, SWIPE_SETTLE_QUIET_MS,
};
pub use daemon::{
    default_daemon_idle_secs, default_daemon_socket_path, serve_sim_daemon, should_fallback_to_axe,
    should_retry_daemon_call, BootTokenQuery, DaemonActionResult, DaemonAfterSnapshot,
    DaemonLaunchResult, DaemonRequest, DaemonResponse, DaemonRpcError, DaemonScreenshotResult,
    DaemonSendStage, DaemonSettleResult, DaemonSimSessionBackend, DaemonSnapshotResult,
    DaemonStatus, HidGestureError, NativeHidPool, SimDaemonClient, SimDaemonState,
    DEFAULT_DAEMON_IDLE_SECS, ENV_SIM_DAEMON_IDLE_SECS, ENV_SIM_DAEMON_SOCK,
};
pub use e2e::{
    convert_maestro_yaml_str, discover_e2e_flow_files, import_maestro_path, load_e2e_flow_file,
    parse_e2e_flow_yaml, render_e2e_report_human, render_maestro_migration_human, run_e2e_path,
    run_e2e_path_with_driver, ConvertedMaestroFlow, DaemonE2eDriver, E2eAssertStep, E2eAwaitStep,
    E2eDiffUiStep, E2eDriver, E2eFlowReport, E2eFlowSpec, E2eLaunchStep, E2eRunOptions,
    E2eRunReport, E2eScreenshotStep, E2eScrollStep, E2eStep, E2eStepReport, E2eSwipeStep,
    E2eTapStep, E2eTypeStep, MaestroMigrationReport, ManualMigrationItem, MigratedFlowSummary,
};
pub use lease::{
    count_active_xcloom_booted_sims, default_lease_owner_pid, generate_lease_id,
    hardware_adaptive_slim_cap_for_ram_gb, lease_simulator, lease_simulator_request,
    lease_simulator_with, lease_simulator_with_budget, lease_simulator_with_budget_and_clock,
    lease_simulator_with_cap, list_active_boot_slots_in_dir, list_active_leases, list_lease_views,
    max_concurrent_sims_from_env, may_use, query_host_memory_bytes, reap_dead_boot_slots_in_dir,
    reap_expired_leases_once, release_external_sim_lease, release_lease_report,
    release_lease_report_forced, remove_guard_record_if_matching, renew_lease,
    resolve_sim_pool_budget, resolve_sim_pool_budget_from_inputs, run_reap_daemon,
    run_sim_lease_cleanup, run_sim_lease_helper_argv, select_shutdown_candidates_for_query,
    sim_boot_weight, sim_lease_cleanup_argv, sim_lease_lock_dir, sim_slot_weight_thirds,
    try_acquire_boot_slot_in_dir, validate_lease_udid, weighted_active_xcloom_slots_thirds,
    ActiveBootSlot, BootSlotGuard, Caller, Decision, ExternalSimLease, GuardedLease, HeldLease,
    LeaseRequest, LeaseState, LeaseToken, LeaseWaitClock, ReleaseOutcome, SimLease,
    SimLeaseCleanupArgs, SimLeaseFileLock, SimLeaseGuard, SimLeaseLockAttempt, SimLeaseStatePhase,
    SimLeaseTarget, SimLeaseView, SimPoolBudget, SimPoolBudgetSource, SystemLeaseClock,
    DEFAULT_MAX_CONCURRENT_BOOTS, DEFAULT_MAX_CONCURRENT_SIMS, ENV_MAX_CONCURRENT_BOOTS,
    ENV_MAX_CONCURRENT_SIMS, SLIM_BOOT_WEIGHT, SLIM_SLOT_WEIGHT_THIRDS, STOCK_BOOT_WEIGHT,
    STOCK_SLOT_WEIGHT_THIRDS,
};
pub use logs::{
    build_sim_log_args, build_sim_log_predicate, build_sim_log_stream_args,
    escape_predicate_string, fetch_sim_logs_snapshot, is_apple_framework_noise,
    parse_and_filter_unified_logs, parse_unified_log_ndjson_line, render_logs_human,
    validate_since_spec, CollapsedLogEntry, FilteredLogsResult, LogFilterOptions, LogLevel,
    StructuredLogEntry, APPLE_NOISE_SUBSYSTEMS, DEFAULT_LOG_MAX_LINES, DEFAULT_LOG_SINCE_SPEC,
};
pub use matrix_probe::{
    apply_ocr_truncation_findings, check_device_queries, choose_compact_runtime,
    choose_runtime_for_device_query, default_duo_four_cell_matrix, default_four_cell_matrix,
    discover_sim_matrix_probe_endpoint, duo_matrix_cell, ensure_matrix_probe_dylib,
    ensure_matrix_probe_dylib_in_dir, format_device_type_short_name,
    group_matrix_cells_by_content_size, is_compact_device_type,
    matrix_dynamic_type_to_simctl_content_size, matrix_dynamic_type_to_uikit_category,
    parse_ios_runtimes_json, plan_cell_captures, retain_app_findings, run_matrix_sweep,
    runtime_device_type, simctl_content_size_to_uikit_category, simulator_display_name,
    unknown_device_query, CompactSimulator, CompactSimulatorInfo, MatrixAccessibilityActReceipt,
    MatrixApplyReceipt, MatrixCapturePolicy, MatrixCellCapture, MatrixCellSpec,
    MatrixElementCounts, MatrixHitElement, MatrixLayoutFinding, MatrixProbeClient,
    MatrixProbeDiscovery, MatrixProbeEndpoint, MatrixRawCellCapture, MatrixRect, MatrixScreenInfo,
    MatrixSweep, MatrixSweepOptions, MatrixWindowGeometry, SimContentSizeGuard, SimRuntimeInfo,
    COMPACT_DEVICE_CLASS, COMPACT_DEVICE_TYPES, COMPACT_SIMULATOR_NAME, DEFAULT_MATRIX_SETTLE_MS,
    DUO_MATRIX_CELL_IDS, MATRIX_PROBE_DISCOVERY_FILENAME, MATRIX_SETTLE_QUIET_MS,
    XCLOOM_MATRIX_PROBE_OBJC,
};
pub use native_bridge::{
    ensure_apple_bridge_binary, iphone_duo_display_geometry, macos_capture_ui_tree,
    macos_screenshot_window, macos_tap, macos_type_text, probe_bridge_doctor, run_sim_hid_batch,
    shutdown_apple_bridge_daemon, BridgeDoctorStatus, DuoDisplayGeometry, MacOsTarget,
    SimBatchStep,
};
pub use parallel_matrix::{
    execute_parallel_matrix_shards, execute_parallel_matrix_shards_with_cancel,
    plan_parallel_matrix, MatrixShardRunner, MatrixStateExecution, MatrixStateShard,
    ParallelMatrixOutcome, ParallelMatrixPlan, ParallelMatrixPlanInput, ParallelMatrixTelemetry,
    DEFAULT_MAX_EFFECTIVE_WEIGHT, DEFAULT_MAX_HOST_LOAD, DEFAULT_MAX_PARALLEL_WORKERS,
    SLIM_EFFECTIVE_WEIGHT, STOCK_EFFECTIVE_WEIGHT,
};
pub use physical_device::{
    build_devicectl_launch_command, compile_and_sign_device_hot_patch,
    compile_ios_dev_overlay_dylib, compile_ios_hot_kernel_dylib, compile_ios_hot_runtime_dylibs,
    compile_swift_primary_object_in_module, device_hot_reload_host_flags, device_install_app,
    device_launch_app, device_launch_app_with_env, device_pull_crashes, device_terminate_app,
    export_device_hot_agent, export_xctest_runner_project, hot_reload_device_patch,
    list_physical_devices, list_physical_devices_within, module_context_secondaries,
    render_wireframe_png, resolve_physical_device_id, select_physical_device_id_from_list,
    split_swift_compile_and_link_flags, validate_device_hot_patch_swiftc_flags,
    write_device_app_hot_agent_swift, CompiledDeviceHotAgentDylib, DeviceActRequest,
    DeviceActResponse, DeviceHotPatchOptions, DeviceHotReloadReceipt, DeviceInstallReceipt,
    DeviceLaunchReceipt, DeviceReloadDylibResponse, DeviceRunnerClient, DeviceScreenshot,
    ExportedHotAgent, ExportedRunnerProject, PhysicalDevice, RunnerStatus, SignedDeviceHotPatch,
    SwiftPrimaryObjectCompile, XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT,
    XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C, XCLOOM_DEVICE_HOT_REBIND_C,
    XCLOOM_DEV_OVERLAY_BOOTSTRAP_C, XCLOOM_DEV_OVERLAY_DYLIB_NAME, XCLOOM_DEV_OVERLAY_SWIFT,
    XCLOOM_HOT_KERNEL_DYLIB_NAME, XCLOOM_HOT_KERNEL_SWIFT,
};
pub use posture::{
    build_devicectl_orientation_args, capture_duo_dual_screenshots_with_unfold,
    classify_hinge_posture, displays_output_indicates_foldable, sim_fold, sim_rotate_orientation,
    sim_set_hinge_angle, sim_unfold, validate_hinge_angle, SimHingeReport, SimOrientation,
    SimRotateReport, DEFAULT_HINGE_SETTLE_MS,
};
pub use record::{
    build_ffmpeg_cfr_args, build_simctl_record_video_args, discover_ffmpeg_binary,
    validate_record_options, SimVideoRecordOptions, SimVideoRecordReport, SimVideoRecorder,
};
pub use runtime_launch::{
    build_location_watchdog_spec, build_simctl_launch_env, cleanup_stale_probe_temp_files,
    clear_stale_sim_location_if_dirty, compile_ios_simulator_dylib,
    compile_ios_simulator_dylib_with_libraries, compile_ios_simulator_objc_dylib,
    detect_dyld_load_error, ensure_cached_ios_simulator_objc_dylib,
    get_simulator_app_data_container, has_dirty_sim_location_marker, host_simulator_arch,
    hydrate_container_dir, hydrate_simulator_app_container, is_launch_signal_cancelled,
    is_native_xcode_iphone_name, launch_instrumented_sim_app,
    launch_instrumented_sim_app_cancellable, launch_instrumented_sim_app_with_terminate,
    mark_sim_location_dirty, mark_sim_location_dirty_with_pid, parse_lipo_archs_contains_host,
    parse_otool_build_version, parse_simctl_launched_pid, pick_shutdown_iphone_simulator,
    read_dirty_sim_location_marker, remove_dirty_sim_location_marker,
    select_shutdown_iphone_simulator, select_shutdown_iphone_simulators,
    sim_dirty_location_marker_path, simctl_location_clear, simctl_location_set_cancellable,
    simctl_privacy_cancellable, simctl_privacy_grant_location_cancellable,
    simctl_push_apns_cancellable, validate_explicit_sim_udid,
    validate_simulator_data_container_path, verify_ios_simulator_dylib_file,
    verify_otool_ios_simulator_platform, verify_sim_app_installed, CompiledSimDylib,
    DirtySimLocationMarker, HydrationCounts, HydrationReport, MachOBuildPlatform,
    MachOBuildVersion, SimBootGuard, SimInstrumentedLaunchSpec, SimLaunchResult, SimLiveLaunch,
    SimLiveReadyState, SimLocationGuard,
};
pub use session::{
    BootedSimInfo, LumaHash16x16, SessionInvalidationReason, SettleMode, SettleReceipt,
    SimGestureReceipt, SimSession, SimSessionBackend, SimSessionFrame, SimSessionGesture,
    SimSessionManager, SystemSimSessionBackend, DEFAULT_SESSION_IDLE_TIMEOUT,
};
pub use snapshot::{
    apply_seed_snapshot, cow_namespace_leaf, default_ux_cow_snapshots_root, delete_app_snapshot,
    list_app_snapshots, render_snapshot_list_table, resolve_cow_snapshot_store_dir,
    restore_container_snapshot, restore_sim_app_snapshot, save_container_snapshot,
    save_sim_app_snapshot, sim_keychain_dir_from_container, sim_volume_anchor_for_app,
    sweep_dead_ux_explore_cow_dirs, validate_snapshot_name, write_cow_owner_pid,
    CowSnapshotStoreResolution, RestoreContainerSnapshotOptions, RestoreSimSnapshotOptions,
    RestoreSnapshotReport, SaveContainerSnapshotOptions, SaveSimSnapshotOptions,
    SimSnapshotListReport, SimSnapshotMeta, SimSnapshotStore, COW_OWNER_PID_FILENAME,
    ENV_SIM_SNAPSHOT_DIR, KEYCHAIN_DB_FILES, MAX_SNAPSHOT_NAME_LEN, SNAPSHOT_MANIFEST_FILENAME,
};
pub use telemetry::{
    diff_ui_trees, ips_matches_udid, scan_and_parse_ips_crashes_in_dir_for_udid,
    sim_act_with_telemetry, sim_recent_crashes, sim_recent_crashes_for_udid, sim_recent_logs,
    ActionOutcome, ActionTelemetry, SimActOptions, SimActionKind, SymbolicatedCrashSummary,
    TreeDiffSummary, UI_HITCH_THRESHOLD_MS,
};
pub use tree::{
    format_agent_snapshot, format_compact_tree as render_compact_ui_tree,
    is_private_uikit_chrome_name, is_ref_selector, is_sane_ax_frame, load_tree_cache_at,
    load_tree_cache_for_display_with_age, load_tree_cache_with_age_at, normalize_sim_button,
    parse_ax_json_to_snapshot_with_options, resolve_hid_keycode, save_tree_cache_at,
    save_tree_cache_for_display, save_tree_cache_for_display_with_boot_token,
    save_tree_cache_with_boot_token_at, tree_cache_key_for_display, try_load_tree_cache_with_ttl,
    LoadedTreeCache, UiElementNode, UiNode, UiTreeFilterOptions, UiTreeSnapshot,
    DEFAULT_TREE_CACHE_TTL,
};
pub use tunnel_client::{
    tunnel_hot_reload_dylib, EdgeTunnelHostClient, EdgeTunnelPairPayload, TunnelDeviceAck,
    TunnelHotReloadReceipt, TunnelPayloadKind, TunnelPushMetrics,
};
pub use udid::{validate_sim_udid, validate_strict_sim_udid, SimUdid};
pub use ui_settings::{
    parse_appearance, parse_content_size, sim_set_ui, SimUiReport, SimUiSettings, CONTENT_SIZES,
};
pub use ux_explore::{
    audit_ux_tree, audit_ux_tree_with_occlusion, ax_application_name, classify_action_safety,
    compute_state_fingerprint, compute_state_fingerprint_with_occlusion, escape_html,
    extract_actionable_candidates, extract_actionable_candidates_with_occlusion,
    generate_ux_report, is_system_scroll_bar, normalize_dynamic_text, run_ux_explore,
    run_ux_explore_with_backend, run_ux_explore_with_backend_and_cancel,
    run_ux_explore_with_cancel, run_ux_session_backtrack, run_ux_session_checkpoint,
    run_ux_session_start, run_ux_session_status, run_ux_session_step, run_ux_session_stop,
    screen_has_system_permission_prompt, scrub_foreign_host_paths, serialize_json_for_html_script,
    ux_pattern_matches, ux_session_backtrack, ux_session_checkpoint, ux_session_start,
    ux_session_status, ux_session_step, ux_session_stop, validate_explore_budgets,
    validate_ux_checkpoint_name, validate_ux_report_output_path, validate_ux_repro_pack_path,
    validate_ux_session_dir, verify_ux_repro_pack, verify_ux_repro_pack_result, ActionSafety,
    LiveSimExploreBackend, UxActionCandidate, UxBackendTapReceipt, UxBudgetStatus, UxCowStats,
    UxExploreBackend, UxExploreEdge, UxExploreGraph, UxExploreOptions, UxExploreStrategy,
    UxExploreSummary, UxFeelProbeStatus, UxFinding, UxForegroundStatus, UxReplayStep,
    UxReportOptions, UxReportResult, UxReproPackEntry, UxReproPackManifest,
    UxSessionBacktrackEvent, UxSessionBacktrackResult, UxSessionCheckpointMeta,
    UxSessionCheckpointResult, UxSessionElementBrief, UxSessionRecord, UxSessionStartOptions,
    UxSessionState, UxSessionStatusResult, UxSessionStepAction, UxSessionStepResult,
    UxSessionStopResult, UxSessionTreeSummary, UxSharedStateIsolation, UxSkippedAction,
    UxSnapshotSaveReceipt, UxStateNode, UxVariantCheck, UxVariantKind, UxVerifyPackResult,
    DEFAULT_DESTRUCTIVE_PATTERNS, MAX_REPRO_PACK_COMPRESSED_BYTES,
    MAX_REPRO_PACK_UNCOMPRESSED_BYTES, UX_DEAD_TAP_MAX_MISMATCH_PCT, UX_DUO_CREASE_WIDTH_PT,
    UX_MAX_VARIANT_NODES, UX_MIN_HIG_TAP_TARGET_PT, UX_REPORT_SCHEMA_VERSION, UX_REPRO_PACK_FORMAT,
    UX_SESSION_ROOT_SNAPSHOT, UX_SESSION_SCHEMA_VERSION,
};
pub use ux_primitives::{
    filter_and_enrich_sim_list, haversine_meters, interpolate_route_steps,
    list_sim_devices_filtered, normalize_locale_and_region, parse_capture_manifest_file,
    parse_lat_lon, parse_route_file, parse_route_str, resolve_capture_shot_path, run_sim_capture,
    sim_location_clear, sim_location_route, sim_location_set, sim_open_url_report, sim_privacy,
    sim_push_apns, sim_set_locale, validate_apns_payload_file, validate_privacy_action,
    validate_privacy_service, LocationWaypoint, SimCaptureManifest, SimCaptureOptions,
    SimCaptureReport, SimCaptureShotResult, SimCaptureShotSpec, SimListEntry, SimListFilter,
    SimListReport, SimLocaleReport, SimLocationReport, SimOpenUrlReport, SimPrivacyReport,
    SimPushReport, MAX_APNS_PAYLOAD_BYTES, MAX_ROUTE_STEPS, SIM_PRIVACY_SERVICES,
};
pub use view_inspector::{
    discover_view_inspector_endpoint, ensure_view_inspector_dylib,
    ensure_view_inspector_dylib_in_dir, launch_app_with_view_inspector,
    merge_ax_and_inspector_snapshot, InspectorHierarchy, InspectorTapReceipt, InspectorViewNode,
    ViewInspectorClient, ViewInspectorDiscovery, ViewInspectorEndpoint, ViewInspectorLaunchReceipt,
    VIEW_INSPECTOR_DISCOVERY_FILENAME, XCLOOM_VIEW_INSPECTOR_OBJC,
};
pub use xcloom_core::edge_tunnel::{PersistedChunkBinding, TunnelSessionStateSnapshot};

pub fn list_sim_devices(only_booted: bool) -> Result<Vec<SimulatorDevice>> {
    list_simulators(only_booted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn transient_screenshot_surface_timeout_matches_posix_code_60() {
        assert!(is_transient_screenshot_surface_timeout(
            "An error was encountered processing the command (domain=NSPOSIXErrorDomain, code=60):\nTimeout waiting for screen surfaces"
        ));
        assert!(is_transient_screenshot_surface_timeout(
            "domain=NSPOSIXErrorDomain, code=60"
        ));
        assert!(!is_transient_screenshot_surface_timeout(
            "Unable to lookup in current state: Shutdown"
        ));
    }

    #[test]
    fn ips_udid_filter_matches_escaped_coresimulator_proc_path_and_excludes_other_sims() {
        let sample_ips = r#"{"app_name":"Sample","bug_type":"309"}
{"procName":"Sample","procPath":"\/Users\/USER\/Library\/Developer\/CoreSimulator\/Devices\/00000000-0000-4000-8000-0000000000A1\/data\/Containers\/Bundle\/Application\/00000000-0000-4000-8000-0000000000F6\/Sample.app\/Sample"}"#;
        assert!(ips_matches_udid(
            sample_ips,
            "00000000-0000-4000-8000-0000000000A1"
        ));
        assert!(ips_matches_udid(
            sample_ips,
            "00000000-0000-4000-8000-0000000000a1"
        ));
        assert!(!ips_matches_udid(
            sample_ips,
            "00000000-1111-2222-3333-444444444444"
        ));
    }

    #[test]
    fn builds_simctl_screenshot_and_enumerate_args_for_iphone_duo_without_booting() {
        let out = Path::new("/tmp/duo_frame.png");
        let udid = "D0000000-1111-2222-3333-444444444444";

        // Default (no display override) omits `--display`
        let default_args = build_simctl_screenshot_args(udid, None, out);
        assert_eq!(
            default_args,
            vec![
                OsString::from("simctl"),
                OsString::from("io"),
                OsString::from(udid),
                OsString::from("screenshot"),
                OsString::from("--type=png"),
                OsString::from("/tmp/duo_frame.png"),
            ]
        );

        // Cover / Outer / Folded / Primary aliases place `--display=primary` BEFORE `--type=png`
        for cover_alias in ["cover", "outer", "folded", "primary", "  COVER "] {
            let args = build_simctl_screenshot_args(udid, Some(cover_alias.parse().unwrap()), out);
            assert_eq!(
                args,
                vec![
                    OsString::from("simctl"),
                    OsString::from("io"),
                    OsString::from(udid),
                    OsString::from("screenshot"),
                    OsString::from("--display=primary"),
                    OsString::from("--type=png"),
                    OsString::from("/tmp/duo_frame.png"),
                ],
                "failed for cover alias '{cover_alias}'"
            );
        }

        // Inner / Unfolded / Main / Primary-1 aliases place `--display=primary-1` BEFORE `--type=png`
        for inner_alias in ["inner", "unfolded", "main", "primary-1", "Unfolded"] {
            let args = build_simctl_screenshot_args(udid, Some(inner_alias.parse().unwrap()), out);
            assert_eq!(
                args,
                vec![
                    OsString::from("simctl"),
                    OsString::from("io"),
                    OsString::from(udid),
                    OsString::from("screenshot"),
                    OsString::from("--display=primary-1"),
                    OsString::from("--type=png"),
                    OsString::from("/tmp/duo_frame.png"),
                ],
                "failed for inner alias '{inner_alias}'"
            );
        }

        let enum_args = build_simctl_enumerate_args(udid);
        assert_eq!(
            enum_args,
            vec![
                OsString::from("simctl"),
                OsString::from("io"),
                OsString::from(udid),
                OsString::from("enumerate"),
            ]
        );
    }

    #[test]
    fn typing_and_hardware_buttons_without_axe_return_explicit_unavailable_errors() {
        let udid = "550e8400-e29b-41d4-a716-446655440000";

        let type_err = sim_type_text_with_axe(udid, None, "hello")
            .expect_err("typing without axe must NOT return false success via pasteboard");
        let type_msg = format!("{type_err:#}");
        assert!(type_msg.contains("axe"), "{type_msg}");
        assert!(type_msg.contains("pasteboard"), "{type_msg}");

        for btn in ["home", "lock", "side-button", "siri", "apple-pay"] {
            let btn_err = sim_press_button_with_axe(udid, None, btn)
                .expect_err("pressing hardware button without axe must NOT claim false success");
            let btn_msg = format!("{btn_err:#}");
            assert!(btn_msg.contains("axe"), "button={btn}: {btn_msg}");
            assert!(
                !btn_msg.contains("pressed hardware button"),
                "button={btn}: {btn_msg}"
            );
        }
    }

    #[test]
    fn expired_or_missing_ref_selector_fails_instead_of_recapturing_renumbered_tree() {
        let mut capture_calls = 0usize;
        let err = resolve_point_with_cache_policy(
            "@e1",
            selector::SelectOptions::default(),
            || bail!("cache expired"),
            || {
                capture_calls += 1;
                tree::parse_ax_tree(
                    "SIM-1",
                    r#"[{"type":"Button","AXLabel":"Wrong","frame":{"x":0,"y":0,"width":50,"height":50}}]"#,
                    UiTreeFilterOptions::default(),
                )
            },
            |_x, _y| bail!("no hit test"),
        )
        .expect_err("expired @e1 ref must NOT silently recapture and click renumbered @e1");
        assert_eq!(capture_calls, 0);
        let msg = format!("{err:#}");
        assert!(msg.contains("ref '@e1' expired (>30s) or missing"), "{msg}");

        // Semantic selectors still auto-capture live trees when needed.
        let mut live_calls = 0usize;
        let resolved = resolve_point_with_cache_policy(
            "label:Submit",
            selector::SelectOptions::default(),
            || bail!("unused"),
            || {
                live_calls += 1;
                tree::parse_ax_tree(
                    "SIM-1",
                    r#"[{"type":"Button","AXLabel":"Submit","frame":{"x":10,"y":20,"width":100,"height":40}}]"#,
                    UiTreeFilterOptions::default(),
                )
            },
            |_x, _y| {
                Ok(serde_json::json!({"type": "Button", "AXLabel": "Submit",
                    "frame": {"x": 10, "y": 20, "width": 100, "height": 40}}))
            },
        )
        .unwrap();
        assert_eq!(live_calls, 1);
        let (x, y) = resolved.point;
        assert_eq!((x, y), (60.0, 40.0));
    }

    #[test]
    fn simctl_terminate_not_running_is_distinguished_from_hard_failures() {
        assert!(is_simctl_terminate_not_running(
            "An error was encountered processing the command (domain=NSPOSIXErrorDomain, code=3):\nfound nothing to terminate"
        ));
        assert!(is_simctl_terminate_not_running("No matching processes"));
        assert!(!is_simctl_terminate_not_running(
            "Invalid device: 11111111-2222-4333-8444-555555555555"
        ));
        assert!(!is_simctl_terminate_not_running(""));
    }

    #[test]
    fn transient_simctl_launch_esrch_retries_bounded_and_never_retries_hard_errors() {
        assert!(is_transient_simctl_launch_esrch(
            "An error was encountered processing the command (domain=NSPOSIXErrorDomain, code=3):\nThe request to open \"com.example.App\" failed.\nNo such process"
        ));
        assert!(is_transient_simctl_launch_esrch(
            "domain=NSPOSIXErrorDomain, code = 3 (ESRCH)"
        ));
        assert!(!is_transient_simctl_launch_esrch(
            "The request to open \"com.example.Missing\" failed: Application not installed"
        ));
        assert!(!is_transient_simctl_launch_esrch(
            "domain=NSPOSIXErrorDomain, code=22: Invalid argument"
        ));
        assert!(!is_transient_simctl_launch_esrch(
            "domain=NSPOSIXErrorDomain, code=2: No such file or directory"
        ));

        // 1. Transient ESRCH twice, then succeeds on 3rd attempt with exact backoff schedule.
        let mut attempts = 0usize;
        let mut sleeps = Vec::new();
        let ok_res = retry_transient_simctl_launch(
            &[200, 400, 800],
            |idx| {
                attempts += 1;
                if idx < 2 {
                    Err(
                        "simctl launch failed: domain=NSPOSIXErrorDomain, code=3: No such process"
                            .to_string(),
                    )
                } else {
                    Ok("com.example.App: 4242".to_string())
                }
            },
            |d| sleeps.push(d.as_millis() as u64),
        )
        .expect("should recover on 3rd attempt");
        assert_eq!(ok_res, "com.example.App: 4242");
        assert_eq!(attempts, 3);
        assert_eq!(sleeps, vec![200, 400]);

        // 2. Persistent ESRCH exhausts bounded retries and fails closed with the error.
        let mut exhausted_attempts = 0usize;
        let mut exhausted_sleeps = Vec::new();
        let err = retry_transient_simctl_launch::<String, _, _>(
            &[200, 400, 800],
            |_| {
                exhausted_attempts += 1;
                Err("domain=NSPOSIXErrorDomain, code=3: No such process".to_string())
            },
            |d| exhausted_sleeps.push(d.as_millis() as u64),
        )
        .expect_err("persistent ESRCH must fail closed after bounded retries");
        assert_eq!(exhausted_attempts, 4);
        assert_eq!(exhausted_sleeps, vec![200, 400, 800]);
        assert!(format!("{err:#}").contains("code=3"));

        // 3. Hard non-ESRCH launch failure MUST fail immediately on attempt 1 with zero retries.
        let mut hard_attempts = 0usize;
        let mut hard_sleeps = Vec::new();
        let hard_err = retry_transient_simctl_launch::<String, _, _>(
            &[200, 400, 800],
            |_| {
                hard_attempts += 1;
                Err(
                    "simctl launch failed: Application com.example.Missing is not installed"
                        .to_string(),
                )
            },
            |d| hard_sleeps.push(d.as_millis() as u64),
        )
        .expect_err("non-ESRCH error must fail immediately");
        assert_eq!(hard_attempts, 1);
        assert!(hard_sleeps.is_empty());
        assert!(format!("{hard_err:#}").contains("not installed"));
    }

    #[test]
    fn parse_xy_point_accepts_valid_and_rejects_malformed() {
        assert_eq!(parse_xy_point("200,720").unwrap(), (200.0, 720.0));
        assert_eq!(parse_xy_point(" 12.5 , 340.25 ").unwrap(), (12.5, 340.25));
        assert!(parse_xy_point("200").is_err());
        assert!(parse_xy_point("200,300,400").is_err());
        assert!(parse_xy_point("-5,100").is_err());
        assert!(parse_xy_point("NaN,100").is_err());
    }

    #[test]
    fn sim_flow_step_deserializes_drag_sleep_and_legacy_tap() {
        let json = r#"[
            {"op": "tap", "target": "200,400"},
            {"op": "drag", "from": [180.0, 720.0], "to": [180.0, 260.0], "duration_ms": 600, "steps": 50, "settle": "none"},
            {"op": "sleep", "ms": 350},
            {"op": "swipe", "direction": "up", "distance": 300.0, "settle": "none"}
        ]"#;
        let steps: Vec<SimFlowStep> = serde_json::from_str(json).unwrap();
        assert_eq!(steps.len(), 4);
        assert!(matches!(
            &steps[1],
            SimFlowStep::Drag {
                from: (180.0, 720.0),
                to: (180.0, 260.0),
                duration_ms: 600,
                steps: Some(50),
                settle: Some(SettleMode::None),
                ..
            }
        ));
        assert!(matches!(&steps[2], SimFlowStep::Sleep { ms: 350 }));
    }
}
