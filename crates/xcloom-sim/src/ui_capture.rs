//! Simulator accessibility tree capture, occlusion probing, and assertion views.

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::Command;

use crate::boot::{resolve_target_device, resolve_target_udid};
use crate::tree::discover_axe_binary;
use crate::{
    assert, ax, capture_screenshot_png_bytes_for_display, display, hit_test, occlusion,
    save_tree_cache_for_display, selector, sim_recent_crashes, sim_recent_logs, text_ocr, tree,
    view_inspector, SimDisplayTarget, UiTreeFilterOptions, UiTreeSnapshot,
};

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

pub(crate) fn capture_parsed_ui_tree(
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
