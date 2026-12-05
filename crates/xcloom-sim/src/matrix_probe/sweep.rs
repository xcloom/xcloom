//! Matrix sweep orchestration: picks a capture method per cell and runs the screen path
//! (`/matrix_apply` -> wait for the screen to settle -> `simctl io screenshot` -> `/matrix_audit`).

use super::{
    MatrixCellCapture, MatrixCellSpec, MatrixProbeClient, MatrixRawCellCapture, MatrixScreenInfo,
};
use crate::display::SimDisplayTarget;
use crate::png_diff::{decode_png_rgba, encode_png_rgba};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// `xcloom matrix --capture` policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatrixCapturePolicy {
    /// Screen capture for every cell that fits on the simulator's display, offscreen otherwise.
    #[default]
    Auto,
    /// Screen capture only; fail when a cell does not fit on the display.
    Screen,
    /// In-process offscreen rendering only (no Liquid Glass or WKWebView content).
    Offscreen,
}

impl FromStr for MatrixCapturePolicy {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "screen" => Ok(Self::Screen),
            "offscreen" => Ok(Self::Offscreen),
            other => bail!("unsupported --capture '{other}' (expected auto, screen, or offscreen)"),
        }
    }
}

/// Default time the screen must stay unchanged before a cell is captured.
pub const MATRIX_SETTLE_QUIET_MS: u64 = 300;
/// Default upper bound on waiting for the screen to settle (`xcloom matrix --settle-ms`).
pub const DEFAULT_MATRIX_SETTLE_MS: u64 = 3000;

/// Settle and capture options for [`run_matrix_sweep`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatrixSweepOptions {
    pub policy: MatrixCapturePolicy,
    /// Upper bound on each settle wait (`0` captures immediately without waiting).
    pub settle_max_ms: u64,
}

/// Captured cells plus the settle time spent across the sweep.
#[derive(Debug, Clone)]
pub struct MatrixSweep {
    pub cells: Vec<MatrixRawCellCapture>,
    pub settle_waited_ms: u64,
}

/// Window and display geometry reported by the probe's `/health`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MatrixWindowGeometry {
    pub window_w_pt: f64,
    pub window_h_pt: f64,
    pub screen: MatrixScreenInfo,
}

impl MatrixWindowGeometry {
    pub fn from_health(health: &serde_json::Value) -> Result<Self> {
        let num = |v: &serde_json::Value, k: &str| v.get(k).and_then(serde_json::Value::as_f64);
        let vp = &health["viewport"];
        let scr = &health["screen"];
        let (Some(window_w_pt), Some(window_h_pt)) = (num(vp, "width"), num(vp, "height")) else {
            bail!("matrix probe /health did not report the window viewport: {health}");
        };
        let screen = MatrixScreenInfo {
            width: num(scr, "width").unwrap_or(window_w_pt),
            height: num(scr, "height").unwrap_or(window_h_pt),
            scale: num(scr, "scale").unwrap_or(0.0),
        };
        Ok(Self {
            window_w_pt,
            window_h_pt,
            screen,
        })
    }

    /// `simctl io --display` for the screen the app window is on: the iPhone Duo inner display
    /// when the window's screen has the inner display's geometry, otherwise the default display.
    pub fn simctl_display(&self) -> Option<SimDisplayTarget> {
        let inner =
            crate::native_bridge::iphone_duo_display_geometry(Some(SimDisplayTarget::Primary1));
        let same = |a: f64, b: f64| (a - b).abs() < 0.5;
        let is_inner = (same(self.screen.width, inner.width_pt)
            && same(self.screen.height, inner.height_pt))
            || (same(self.screen.width, inner.height_pt)
                && same(self.screen.height, inner.width_pt));
        is_inner.then_some(SimDisplayTarget::Primary1)
    }
}

/// Resolve native-size cells against the app window and choose how each cell is captured.
pub fn plan_cell_captures(
    cells: &mut [MatrixCellSpec],
    geometry: &MatrixWindowGeometry,
    policy: MatrixCapturePolicy,
) -> Result<Vec<MatrixCellCapture>> {
    let mut plan = Vec::with_capacity(cells.len());
    for cell in cells.iter_mut() {
        cell.resolve_native_viewport(geometry.window_w_pt, geometry.window_h_pt);
        let fits = geometry.screen.scale > 0.0
            && cell.fits_screen(geometry.screen.width, geometry.screen.height);
        let capture = match policy {
            MatrixCapturePolicy::Offscreen => MatrixCellCapture::Offscreen,
            MatrixCapturePolicy::Auto if fits => MatrixCellCapture::Screen,
            MatrixCapturePolicy::Auto => MatrixCellCapture::Offscreen,
            MatrixCapturePolicy::Screen if fits => MatrixCellCapture::Screen,
            MatrixCapturePolicy::Screen => bail!(
                "matrix cell '{}' ({}x{}pt) does not fit the simulator display ({:.0}x{:.0}pt); \
                 use a simulator with a larger display, or --capture auto/offscreen",
                cell.id,
                cell.width_pt,
                cell.height_pt,
                geometry.screen.width,
                geometry.screen.height
            ),
        };
        plan.push(capture);
    }
    Ok(plan)
}

/// Quiet window before the first cell: a third of `--settle-ms`, so a loading page or a
/// placeholder that holds still briefly is not mistaken for the finished screen.
pub fn initial_settle_quiet_ms(settle_max_ms: u64) -> u64 {
    (settle_max_ms / 3).max(MATRIX_SETTLE_QUIET_MS)
}

async fn settle(
    udid: &str,
    display: Option<SimDisplayTarget>,
    quiet_ms: u64,
    settle_max_ms: u64,
) -> Result<crate::ScreenSettle> {
    let udid = udid.to_string();
    tokio::task::spawn_blocking(move || {
        if settle_max_ms == 0 {
            let png = crate::capture_screenshot_png_bytes_for_display(&udid, display)?;
            return Ok(crate::ScreenSettle {
                png,
                waited_ms: 0,
                settled: false,
                content_drawn: true,
                settle_mode: crate::ScreenSettleMode::TimedOut,
            });
        }
        crate::wait_for_screen_settle(
            &udid,
            display,
            quiet_ms,
            settle_max_ms,
            crate::SettleGate::AnyFrame,
        )
    })
    .await
    .context("joining simulator settle worker")?
}

async fn capture_screen_cell(
    client: &MatrixProbeClient,
    udid: &str,
    cell: &MatrixCellSpec,
    display: Option<SimDisplayTarget>,
    settle_max_ms: u64,
) -> Result<(MatrixRawCellCapture, u64)> {
    let applied = client.apply_cell(cell).await?;
    let shot = settle(udid, display, MATRIX_SETTLE_QUIET_MS, settle_max_ms).await?;
    let frame = decode_png_rgba(&shot.png).context("decoding simulator screenshot")?;
    let scale = applied.screen.scale;
    let expected_w = (applied.screen.width * scale).round() as u32;
    let expected_h = (applied.screen.height * scale).round() as u32;
    if (frame.width, frame.height) != (expected_w, expected_h) {
        bail!(
            "simulator screenshot is {}x{} px but the app's screen is {:.0}x{:.0}pt @{scale}x \
             ({expected_w}x{expected_h} px); the display may be rotated. Use --capture offscreen",
            frame.width,
            frame.height,
            applied.screen.width,
            applied.screen.height
        );
    }
    let w = &applied.window_frame;
    let cropped = frame.crop_points_to_1x(w.x, w.y, cell.width_pt, cell.height_pt, scale)?;
    let png = encode_png_rgba(&cropped)?;
    let (mut record, ocr_texts) = client
        .audit_cell_with_ocr_texts(cell, png, shot.settled)
        .await?;
    if !ocr_texts.is_empty() {
        let shot_png = shot.png;
        let ocr = tokio::task::spawn_blocking(move || {
            crate::text_ocr::ScreenOcr::read_png(&shot_png, scale)
        })
        .await
        .unwrap_or_else(|e| {
            crate::text_ocr::ScreenOcr::Unavailable(format!("OCR task failed: {e}"))
        });
        super::apply_ocr_truncation_findings(&mut record, &ocr_texts, &ocr, (w.x, w.y));
    }
    Ok((record, shot.waited_ms))
}

/// SwiftUI builds its accessibility elements inside the app only after an assistive client asks
/// for them, so without this the probe's `CONTROL_OVERLAPS_TEXT` check sees no SwiftUI text. One
/// read of the tree `xcloom sim tree` prints turns them on for the rest of the app's life. After a
/// failed read the check sees only UIKit labels and controls, which this says on stderr.
async fn wake_app_accessibility_tree(udid: &str, display: Option<SimDisplayTarget>) {
    let udid = udid.to_string();
    let read =
        tokio::task::spawn_blocking(move || crate::capture_ui_tree_for_display(&udid, display))
            .await;
    if let Some(err) = match read {
        Ok(Ok(_)) => None,
        Ok(Err(err)) => Some(format!("{err:#}")),
        Err(err) => Some(err.to_string()),
    } {
        eprintln!(
            "xcloom: warning: could not read the app's accessibility tree ({err}); CONTROL_OVERLAPS_TEXT sees only UIKit labels and controls, not SwiftUI text"
        );
    }
}

/// Run a matrix sweep on a launched app whose probe answers at `client`.
///
/// Waits for the screen to settle once before the first cell (launch animations, async image
/// loads), captures `Screen` cells one by one from the composited simulator display, captures
/// `Offscreen` cells in one in-process pass, and restores the window afterwards. Screen cells
/// are taken under the fixed `9:41` status bar, so the simulator must be one the caller leased.
pub async fn run_matrix_sweep(
    client: &MatrixProbeClient,
    udid: &str,
    cells: &[MatrixCellSpec],
    plan: &[MatrixCellCapture],
    geometry: &MatrixWindowGeometry,
    opts: MatrixSweepOptions,
) -> Result<MatrixSweep> {
    if cells.len() != plan.len() {
        bail!(
            "matrix capture plan has {} entries for {} cells",
            plan.len(),
            cells.len()
        );
    }
    let display = geometry.simctl_display();
    if plan.contains(&MatrixCellCapture::Screen) {
        let udid = udid.to_string();
        tokio::task::spawn_blocking(move || crate::boot::override_status_bar_941(&udid))
            .await
            .context("joining status bar override worker")??;
    }
    let mut waited = 0u64;
    if opts.settle_max_ms > 0 {
        let quiet = initial_settle_quiet_ms(opts.settle_max_ms);
        waited += settle(udid, display, quiet, opts.settle_max_ms)
            .await?
            .waited_ms;
    }
    wake_app_accessibility_tree(udid, display).await;

    let mut screen_records = Vec::new();
    let screen_result: Result<()> = async {
        for (cell, capture) in cells.iter().zip(plan) {
            if *capture == MatrixCellCapture::Screen {
                let (record, ms) =
                    capture_screen_cell(client, udid, cell, display, opts.settle_max_ms).await?;
                waited += ms;
                screen_records.push(record);
            }
        }
        Ok(())
    }
    .await;
    let restore_result = if screen_records.is_empty() && screen_result.is_ok() {
        Ok(())
    } else {
        client.restore_window().await
    };
    screen_result?;
    restore_result.context("restoring the app window after the screen sweep")?;

    let offscreen_cells: Vec<MatrixCellSpec> = cells
        .iter()
        .zip(plan)
        .filter(|(_, c)| **c == MatrixCellCapture::Offscreen)
        .map(|(cell, _)| cell.clone())
        .collect();
    let mut offscreen_records = if offscreen_cells.is_empty() {
        Vec::new()
    } else {
        client.capture_matrix(&offscreen_cells).await?
    }
    .into_iter();
    let mut screen_records = screen_records.into_iter();

    let mut out = Vec::with_capacity(cells.len());
    for capture in plan {
        let next = match capture {
            MatrixCellCapture::Screen => screen_records.next(),
            MatrixCellCapture::Offscreen => offscreen_records.next(),
        };
        out.push(next.context("matrix probe returned fewer cells than requested")?);
    }
    Ok(MatrixSweep {
        cells: out,
        settle_waited_ms: waited,
    })
}
