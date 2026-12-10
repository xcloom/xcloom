//! In-process single-RunLoop UIKit trait/viewport matrix probe (`xcloom_matrix_probe.m`)
//! compilation cache, discovery, and control client.

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;
#[cfg(not(target_os = "macos"))]
#[path = "stub.rs"]
mod imp;

pub mod compact_device;
mod sweep;
#[cfg(test)]
mod tests;

pub use compact_device::{
    check_device_queries, choose_compact_runtime, choose_runtime_for_device_query,
    format_device_type_short_name, is_compact_device_type, parse_ios_runtimes_json,
    runtime_device_type, simulator_display_name, unknown_device_query, CompactSimulator,
    CompactSimulatorInfo, SimRuntimeInfo, COMPACT_DEVICE_TYPES, COMPACT_SIMULATOR_NAME,
};
pub use sweep::{
    group_matrix_cells_by_content_size, matrix_dynamic_type_to_simctl_content_size,
    matrix_dynamic_type_to_uikit_category, plan_cell_captures, run_matrix_sweep,
    simctl_content_size_to_uikit_category, MatrixCapturePolicy, MatrixSweep, MatrixSweepOptions,
    MatrixWindowGeometry, SimContentSizeGuard, DEFAULT_MATRIX_SETTLE_MS, MATRIX_SETTLE_QUIET_MS,
};

use crate::runtime_launch::CompiledSimDylib;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Standalone Objective-C runtime source for `libxcloom_matrix_probe.dylib`.
pub const XCLOOM_MATRIX_PROBE_OBJC: &str = include_str!("../../runtime/xcloom_matrix_probe.m");

/// Discovery file written inside the app sandbox `tmp/` directory on startup.
pub const MATRIX_PROBE_DISCOVERY_FILENAME: &str = "xcloom_matrix_probe.json";

/// Requested trait & viewport override cell in a single-RunLoop matrix sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixCellSpec {
    pub id: String,
    pub label: String,
    /// `"light"` or `"dark"`
    #[serde(default = "default_cell_style")]
    pub style: String,
    /// `"large"` (UIKit standard) or `"ax_xxxl"` (`UIContentSizeCategoryAccessibilityExtraExtraExtraLarge`)
    #[serde(default = "default_cell_dynamic_type")]
    pub dynamic_type: String,
    /// `"ltr"` or `"rtl"`
    #[serde(default = "default_cell_direction")]
    pub direction: String,
    /// Viewport in points; `0` means the app window's native size on the running simulator
    /// (see [`MatrixCellSpec::resolve_native_viewport`]).
    pub width_pt: u32,
    pub height_pt: u32,
    /// Device class the cell needs: `"compact"` runs on an iPhone SE-class (375x667pt)
    /// simulator (see [`compact_device`]); `None` runs on the main simulator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_class: Option<String>,
}

/// [`MatrixCellSpec::device_class`] of cells that run on a real small screen.
pub const COMPACT_DEVICE_CLASS: &str = "compact";

impl MatrixCellSpec {
    /// True when the cell follows the simulator's native window size instead of a fixed viewport.
    pub fn uses_native_viewport(&self) -> bool {
        self.width_pt == 0 || self.height_pt == 0
    }

    /// Replace a native (`0`) viewport with the app window's real size and append it to the label.
    pub fn resolve_native_viewport(&mut self, native_w_pt: f64, native_h_pt: f64) {
        if !self.uses_native_viewport() {
            return;
        }
        self.width_pt = native_w_pt.round().max(1.0) as u32;
        self.height_pt = native_h_pt.round().max(1.0) as u32;
        self.label = format!("{} {}x{}", self.label, self.width_pt, self.height_pt);
    }

    /// True when this viewport fits inside a `screen_w x screen_h` pt display, so a real screen
    /// capture can show it.
    pub fn fits_screen(&self, screen_w_pt: f64, screen_h_pt: f64) -> bool {
        f64::from(self.width_pt) <= screen_w_pt + 0.5
            && f64::from(self.height_pt) <= screen_h_pt + 0.5
    }
}

fn default_cell_style() -> String {
    "light".to_string()
}

fn default_cell_dynamic_type() -> String {
    "large".to_string()
}

fn default_cell_direction() -> String {
    "ltr".to_string()
}

/// Default 4-cell matrix for a Canvas node's simulator, all drawn on that one simulator:
/// 1. `Light 393x852`
/// 2. `Window 375x667 (resized)`: the window shrunk to 375x667pt; it keeps the large phone's
///    status bar and safe areas, so it is not an iPhone SE screen (`xcloom matrix` runs its
///    `compact` cell on a real SE-class simulator instead)
/// 3. `Dark + AX-XXXL` (`393x852`)
/// 4. `RTL` (`393x852`)
pub fn default_four_cell_matrix() -> Vec<MatrixCellSpec> {
    [
        (
            "light_standard",
            "Light 393x852",
            "light",
            "large",
            "ltr",
            (393, 852),
        ),
        (
            "compact_se",
            "Window 375x667 (resized)",
            "light",
            "large",
            "ltr",
            (375, 667),
        ),
        (
            "dark_ax_xxxl",
            "Dark + AX-XXXL",
            "dark",
            "ax_xxxl",
            "ltr",
            (393, 852),
        ),
        ("rtl", "RTL", "light", "large", "rtl", (393, 852)),
    ]
    .into_iter()
    .map(
        |(id, label, style, dynamic_type, direction, (w, h))| MatrixCellSpec {
            id: id.to_string(),
            label: label.to_string(),
            style: style.to_string(),
            dynamic_type: dynamic_type.to_string(),
            direction: direction.to_string(),
            width_pt: w,
            height_pt: h,
            device_class: None,
        },
    )
    .collect()
}

/// `iPhone Duo` cell ids accepted by [`duo_matrix_cell`], in display order.
pub const DUO_MATRIX_CELL_IDS: &[&str] = &[
    "duo_cover_light",
    "duo_cover_dark",
    "duo_unfolded_light",
    "duo_unfolded_dark",
    "duo_unfolded_dark_ax_xxxl",
    "duo_unfolded_rtl",
];

/// One `iPhone Duo` cell (`466x678pt` Cover or `951x669pt` Inner Unfolded) by id; `-` and `_`
/// are interchangeable.
pub fn duo_matrix_cell(raw_id: &str) -> Option<MatrixCellSpec> {
    let id = raw_id.trim().to_ascii_lowercase().replace('-', "_");
    let (label, style, dynamic_type, direction, (width_pt, height_pt)) = match id.as_str() {
        "duo_cover_light" => ("Duo Cover 466x678", "light", "large", "ltr", (466, 678)),
        "duo_cover_dark" => ("Duo Cover Dark", "dark", "large", "ltr", (466, 678)),
        "duo_unfolded_light" => ("Duo Unfolded 951x669", "light", "large", "ltr", (951, 669)),
        "duo_unfolded_dark" => ("Duo Unfolded Dark", "dark", "large", "ltr", (951, 669)),
        "duo_unfolded_dark_ax_xxxl" => ("Duo Dark + AX-XXXL", "dark", "ax_xxxl", "ltr", (951, 669)),
        "duo_unfolded_rtl" => ("Duo Unfolded RTL", "light", "large", "rtl", (951, 669)),
        _ => return None,
    };
    Some(MatrixCellSpec {
        id,
        label: label.to_string(),
        style: style.to_string(),
        dynamic_type: dynamic_type.to_string(),
        direction: direction.to_string(),
        width_pt,
        height_pt,
        device_class: None,
    })
}

/// Default 4-cell `iPhone Duo` matrix: Cover light, then Inner Unfolded light, dark, and
/// dark + AX-XXXL.
pub fn default_duo_four_cell_matrix() -> Vec<MatrixCellSpec> {
    [
        "duo_cover_light",
        "duo_unfolded_light",
        "duo_unfolded_dark",
        "duo_unfolded_dark_ax_xxxl",
    ]
    .iter()
    .filter_map(|id| duo_matrix_cell(id))
    .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct MatrixRect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

/// Real UIView hierarchy finding captured during a cell's layout pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixLayoutFinding {
    pub code: String,
    pub severity: String,
    pub element_id: String,
    /// UIKit class name of the offending view (used to drop private system chrome).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(default)]
    pub label: String,
    pub frame: MatrixRect,
    pub message: String,
    pub suggestion: String,
}

/// Drop findings raised on private UIKit / WebKit chrome (`_UITouchPassthroughView`,
/// `_UIBarBackground`, ...) with the same filter `xcloom sim tree` applies to accessibility nodes.
pub fn retain_app_findings(findings: &mut Vec<MatrixLayoutFinding>, include_private_views: bool) {
    if !include_private_views {
        findings.retain(|f| !crate::tree::is_private_uikit_chrome_name(&f.role));
    }
}

/// What the layout checks of one matrix cell looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MatrixElementCounts {
    /// Accessibility elements read by `CONTROL_OVERLAPS_TEXT` (the source `xcloom sim tree`
    /// lists), plus UIKit labels and controls that are not accessibility elements.
    #[serde(default)]
    pub elements_count: usize,
    /// Of those, text elements with a visible part after scroll-view clipping.
    #[serde(default)]
    pub text_elements_count: usize,
    /// UIKit views walked by the truncation, overflow and tap-target checks. SwiftUI draws most
    /// text without a view of its own, so this is usually lower than `elements_count`.
    #[serde(default)]
    pub uikit_views_count: usize,
    /// Elements showing text (text or a labelled control) that `TEXT_TRUNCATION` could not
    /// measure: it measures `UILabel`s (including a `UIButton`'s title), and SwiftUI `Text`,
    /// alone or merged into a button, has no label view. `None` when the probe did not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncation_unchecked_text_count: Option<usize>,
}

impl MatrixElementCounts {
    fn from_probe_json(item: &Value) -> Self {
        let get = |key: &str| item.get(key).and_then(Value::as_u64).map(|n| n as usize);
        let count = |key: &str| get(key).unwrap_or(0);
        Self {
            elements_count: count("elements_count"),
            text_elements_count: count("text_elements_count"),
            uikit_views_count: count("uikit_views_count"),
            truncation_unchecked_text_count: get("truncation_unchecked_text_count"),
        }
    }

    /// Why `TEXT_TRUNCATION` did not cover every text element of the cell, or `None` when it did.
    pub fn truncation_coverage_note(&self) -> Option<String> {
        match self.truncation_unchecked_text_count {
            Some(0) => None,
            Some(n) => Some(format!(
                "TEXT_TRUNCATION not checked for {n} element(s) showing text: they are not \
                 UILabels (SwiftUI Text, alone or inside a button), whose drawn text the probe \
                 cannot measure; look at the cell image"
            )),
            None if self.elements_count == 0 => None,
            None => Some(
                "TEXT_TRUNCATION coverage unknown: the probe did not report which text it \
                 measured; only UILabels are measured"
                    .to_string(),
            ),
        }
    }
}

/// How a matrix cell image was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MatrixCellCapture {
    /// Composited simulator frame from `simctl io screenshot`: Liquid Glass, WKWebView and
    /// video layers render as on device.
    Screen,
    /// In-process `CALayer renderInContext:`; it cannot draw WKWebView content or Liquid Glass
    /// backdrops, so those regions may come out blank or white.
    #[default]
    Offscreen,
}

impl MatrixCellCapture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Screen => "screen",
            Self::Offscreen => "offscreen",
        }
    }
}

/// Raw 1x cell capture returned by `POST /matrix_capture` or a screen sweep.
#[derive(Debug, Clone)]
pub struct MatrixRawCellCapture {
    pub id: String,
    pub label: String,
    pub width_pt: u32,
    pub height_pt: u32,
    pub style: String,
    pub dynamic_type: String,
    pub direction: String,
    pub png_bytes: Vec<u8>,
    pub counts: MatrixElementCounts,
    pub findings: Vec<MatrixLayoutFinding>,
    pub capture: MatrixCellCapture,
    /// Whether the screen stopped changing before a `Screen` capture (`None` for offscreen cells).
    pub settled: Option<bool>,
}

/// Display geometry reported by the probe for the app window's screen.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct MatrixScreenInfo {
    pub width: f64,
    pub height: f64,
    pub scale: f64,
}

/// Result of `POST /matrix_apply`: the window now shows the cell and Core Animation can commit it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixApplyReceipt {
    pub width_pt: f64,
    pub height_pt: f64,
    pub window_frame: MatrixRect,
    pub screen: MatrixScreenInfo,
}

/// Element hit-tested or activated by `POST /accessibility_act`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixHitElement {
    pub id: String,
    pub role: String,
    pub label: String,
    pub frame: MatrixRect,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixAccessibilityActReceipt {
    pub performed: bool,
    pub resolved_by: String,
    pub hit_element: MatrixHitElement,
}

/// Discovery record written by `xcloom_matrix_probe.m` on startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixProbeDiscovery {
    pub pid: u32,
    pub port: u16,
    #[serde(default)]
    pub socket_path: String,
    #[serde(default)]
    pub bundle_id: String,
}

/// Control endpoint of a live `xcloom_matrix_probe` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatrixProbeEndpoint {
    TcpLoopback(u16),
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

impl MatrixProbeDiscovery {
    pub fn from_json_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path)
            .with_context(|| format!("reading matrix probe discovery {}", path.display()))?;
        serde_json::from_slice(&raw)
            .with_context(|| format!("parsing matrix probe discovery {}", path.display()))
    }

    pub fn to_endpoint(&self) -> Result<MatrixProbeEndpoint> {
        #[cfg(unix)]
        if !self.socket_path.trim().is_empty() {
            let p = PathBuf::from(self.socket_path.trim());
            if p.exists() {
                return Ok(MatrixProbeEndpoint::UnixSocket(p));
            }
        }
        if self.port > 0 {
            return Ok(MatrixProbeEndpoint::TcpLoopback(self.port));
        }
        bail!("matrix probe discovery record has neither a live socket_path nor a bound port")
    }
}

/// Compile (once per process + content-addressed `~/.cache/xcloom/sim-probes/` disk cache) and
/// return the `iphonesimulator` `libxcloom_matrix_probe.dylib`.
pub fn ensure_matrix_probe_dylib() -> Result<CompiledSimDylib> {
    imp::ensure_matrix_probe_dylib()
}

/// Compile `libxcloom_matrix_probe.dylib` into an explicit cache directory.
pub fn ensure_matrix_probe_dylib_in_dir(cache_dir: &Path) -> Result<CompiledSimDylib> {
    imp::ensure_matrix_probe_dylib_in_dir(cache_dir)
}

/// Discover a running `xcloom_matrix_probe` endpoint inside `bundle_id`'s simulator data container
/// (or across installed containers on `udid` when `bundle_id` is `None`).
pub fn discover_sim_matrix_probe_endpoint(
    udid: &str,
    bundle_id: Option<&str>,
) -> Result<MatrixProbeEndpoint> {
    imp::discover_sim_matrix_probe_endpoint(udid, bundle_id)
}

fn sanitize_matrix_probe_token(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Async HTTP/1.1 JSON client speaking to a `MatrixProbeEndpoint` over loopback TCP or `AF_UNIX`.
#[derive(Debug, Clone)]
pub struct MatrixProbeClient {
    endpoint: MatrixProbeEndpoint,
    auth_token: Option<String>,
    include_private_views: bool,
}

/// Check SwiftUI / non-`UILabel` text elements emitted by the probe (`ocr_texts`) against
/// Vision OCR results read from the cell screenshot, appending `TEXT_TRUNCATION` findings and
/// updating `truncation_unchecked_text_count` for every element OCR resolved.
///
/// `window_origin` converts window-relative `ocr_texts` frames to `ocr`'s coordinate space
/// (pass `(0.0, 0.0)` when `ocr` was read from a window-cropped image, or `(w.x, w.y)` when
/// read from a full-screen simulator screenshot). Emitted findings always keep the original
/// window-relative coordinates so red boxes align with the cell PNG.
pub fn apply_ocr_truncation_findings(
    record: &mut MatrixRawCellCapture,
    ocr_texts: &[crate::text_ocr::ScreenText],
    ocr: &crate::text_ocr::ScreenOcr,
    window_origin: (f64, f64),
) {
    if ocr_texts.is_empty() {
        return;
    }
    let crate::text_ocr::ScreenOcr::Read(page) = ocr else {
        return;
    };
    let mut unchecked_remaining = 0usize;
    for st in ocr_texts {
        let mut shifted = st.clone();
        shifted.x += window_origin.0;
        shifted.y += window_origin.1;
        match crate::text_ocr::read_drawn_text(page, &shifted) {
            crate::text_ocr::DrawnText::Truncated { read } => {
                let role = if st.is_control {
                    "SwiftUI.Control"
                } else {
                    "SwiftUI.Text"
                };
                record.findings.push(MatrixLayoutFinding {
                    code: "TEXT_TRUNCATION".to_string(),
                    severity: "warning".to_string(),
                    element_id: st.id.clone(),
                    role: role.to_string(),
                    label: st.label.clone(),
                    frame: MatrixRect {
                        x: st.x,
                        y: st.y,
                        w: st.w,
                        h: st.h,
                    },
                    message: format!(
                        "{role} '{}' is drawn as \"{read}\" (cut with an ellipsis)",
                        st.label
                    ),
                    suggestion: "Allow multiline wrapping or wider layout constraints so the text fits without an ellipsis".to_string(),
                });
            }
            crate::text_ocr::DrawnText::Fits { .. } => {}
            crate::text_ocr::DrawnText::Unread { .. } if !st.is_control => {
                unchecked_remaining += 1;
            }
            crate::text_ocr::DrawnText::Unread { .. } => {}
        }
    }
    record.counts.truncation_unchecked_text_count = Some(unchecked_remaining);
}

impl MatrixProbeClient {
    pub fn new(endpoint: MatrixProbeEndpoint) -> Self {
        let auth_token = std::env::var("XCLOOM_RUNNER_TOKEN")
            .ok()
            .and_then(|s| sanitize_matrix_probe_token(&s));
        Self {
            endpoint,
            auth_token,
            include_private_views: false,
        }
    }

    /// Keep findings raised on private UIKit / WebKit chrome (filtered by default).
    pub fn with_private_views(mut self, include: bool) -> Self {
        self.include_private_views = include;
        self
    }

    pub fn from_tcp_port(port: u16) -> Self {
        Self::new(MatrixProbeEndpoint::TcpLoopback(port))
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        let raw = token.into();
        self.auth_token = sanitize_matrix_probe_token(&raw);
        self
    }

    pub fn endpoint(&self) -> &MatrixProbeEndpoint {
        &self.endpoint
    }

    pub async fn health(&self) -> Result<Value> {
        let (status, val) = self.send_json("GET", "/health", None).await?;
        if status != 200 || val.get("ok").and_then(Value::as_bool) != Some(true) {
            bail!("matrix probe /health returned HTTP {status}: {val}");
        }
        Ok(val)
    }

    pub async fn fetch_tree(&self) -> Result<Value> {
        let (status, val) = self.send_json("GET", "/tree", None).await?;
        if status != 200 || val.get("ok").and_then(Value::as_bool) != Some(true) {
            bail!("matrix probe /tree returned HTTP {status}: {val}");
        }
        Ok(val)
    }

    pub async fn accessibility_act(
        &self,
        req_body: &Value,
    ) -> Result<MatrixAccessibilityActReceipt> {
        let (status, mut val) = self
            .send_json("POST", "/accessibility_act", Some(req_body))
            .await?;
        if status != 200 || val.get("ok").and_then(Value::as_bool) != Some(true) {
            let msg = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("accessibility_act failed");
            bail!("matrix probe /accessibility_act failed (HTTP {status}): {msg}");
        }
        let performed = val
            .get("performed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let resolved_by = val
            .get("resolved_by")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let hit_element: MatrixHitElement = serde_json::from_value(val["hit_element"].take())
            .context("decoding hit_element from /accessibility_act")?;
        Ok(MatrixAccessibilityActReceipt {
            performed,
            resolved_by,
            hit_element,
        })
    }

    fn cell_payload_json(cell: &MatrixCellSpec) -> Value {
        let mut v = serde_json::to_value(cell).unwrap_or_else(|_| json!({}));
        if let Some(obj) = v.as_object_mut() {
            obj.insert(
                "content_size_category".into(),
                json!(matrix_dynamic_type_to_uikit_category(&cell.dynamic_type)),
            );
        }
        v
    }

    /// Offscreen sweep: every cell rendered in-process inside one run-loop turn.
    pub async fn capture_matrix(
        &self,
        cells: &[MatrixCellSpec],
    ) -> Result<Vec<MatrixRawCellCapture>> {
        let wire_cells: Vec<Value> = cells.iter().map(Self::cell_payload_json).collect();
        let payload = json!({ "cells": wire_cells });
        let val = self
            .post_ok("/matrix_capture", &payload, "matrix_capture")
            .await?;
        let arr = val
            .get("cells")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("matrix probe response missing 'cells' array"))?;

        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let b64 = item.get("png_base64").and_then(Value::as_str).unwrap_or("");
            let id = item.get("id").and_then(Value::as_str).unwrap_or("cell");
            if b64.is_empty() {
                bail!("matrix probe returned empty PNG for cell '{id}'");
            }
            let png_bytes = BASE64_STANDARD
                .decode(b64)
                .with_context(|| format!("decoding base64 PNG for matrix cell '{id}'"))?;
            out.push(self.decode_cell_record(item, png_bytes, MatrixCellCapture::Offscreen, None));
        }

        if out.is_empty() {
            bail!("matrix probe returned 0 captured cells");
        }
        Ok(out)
    }

    /// Apply one cell to the live window and let Core Animation commit it (screen sweep step 1).
    pub async fn apply_cell(&self, cell: &MatrixCellSpec) -> Result<MatrixApplyReceipt> {
        let val = self
            .post_ok(
                "/matrix_apply",
                &json!({ "cell": Self::cell_payload_json(cell) }),
                "matrix_apply",
            )
            .await?;
        serde_json::from_value(val).context("decoding /matrix_apply receipt")
    }

    /// Walk the live window for layout findings after a screen capture (screen sweep step 2).
    pub async fn audit_cell(
        &self,
        cell: &MatrixCellSpec,
        png_bytes: Vec<u8>,
        settled: bool,
    ) -> Result<MatrixRawCellCapture> {
        let (record, _) = self
            .audit_cell_with_ocr_texts(cell, png_bytes, settled)
            .await?;
        Ok(record)
    }

    /// Walk the live window and also return non-`UILabel` text elements (`ocr_texts`) for
    /// host-side Vision OCR truncation checks.
    pub(crate) async fn audit_cell_with_ocr_texts(
        &self,
        cell: &MatrixCellSpec,
        png_bytes: Vec<u8>,
        settled: bool,
    ) -> Result<(MatrixRawCellCapture, Vec<crate::text_ocr::ScreenText>)> {
        let val = self
            .post_ok(
                "/matrix_audit",
                &json!({ "cell": Self::cell_payload_json(cell) }),
                "matrix_audit",
            )
            .await?;
        let ocr_texts: Vec<crate::text_ocr::ScreenText> = val
            .get("ocr_texts")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let record =
            self.decode_cell_record(&val, png_bytes, MatrixCellCapture::Screen, Some(settled));
        Ok((record, ocr_texts))
    }

    /// Put back the window geometry and trait overrides saved by the first `apply_cell`.
    pub async fn restore_window(&self) -> Result<()> {
        self.post_ok("/matrix_restore", &json!({}), "matrix_restore")
            .await
            .map(|_| ())
    }

    fn decode_cell_record(
        &self,
        item: &Value,
        png_bytes: Vec<u8>,
        capture: MatrixCellCapture,
        settled: Option<bool>,
    ) -> MatrixRawCellCapture {
        let text = |key: &str, default: &str| -> String {
            item.get(key)
                .and_then(Value::as_str)
                .unwrap_or(default)
                .to_string()
        };
        let id = text("id", "cell");
        let mut findings: Vec<MatrixLayoutFinding> = item
            .get("findings")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        retain_app_findings(&mut findings, self.include_private_views);
        MatrixRawCellCapture {
            label: text("label", &id),
            width_pt: item.get("width_pt").and_then(Value::as_u64).unwrap_or(0) as u32,
            height_pt: item.get("height_pt").and_then(Value::as_u64).unwrap_or(0) as u32,
            style: text("style", "light"),
            dynamic_type: text("dynamic_type", "large"),
            direction: text("direction", "ltr"),
            png_bytes,
            counts: MatrixElementCounts::from_probe_json(item),
            findings,
            capture,
            settled,
            id,
        }
    }

    async fn post_ok(&self, path: &str, body: &Value, what: &str) -> Result<Value> {
        let (status, val) = self.send_json("POST", path, Some(body)).await?;
        if status != 200 || val.get("ok").and_then(Value::as_bool) != Some(true) {
            let msg = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("request failed");
            bail!("matrix probe /{what} failed (HTTP {status}): {msg}");
        }
        Ok(val)
    }

    async fn send_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let host_hdr = match &self.endpoint {
            MatrixProbeEndpoint::TcpLoopback(port) => format!("127.0.0.1:{port}"),
            #[cfg(unix)]
            MatrixProbeEndpoint::UnixSocket(_) => "127.0.0.1".to_string(),
        };
        let mut req_head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body_bytes.len()
        );
        if let Some(ref tok) = self.auth_token {
            req_head.push_str(&format!(
                "Authorization: Bearer {tok}\r\nX-XCLoom-Token: {tok}\r\n"
            ));
        }
        req_head.push_str("\r\n");
        let mut wire = Vec::with_capacity(req_head.len() + body_bytes.len());
        wire.extend_from_slice(req_head.as_bytes());
        wire.extend_from_slice(&body_bytes);

        let raw_resp = match &self.endpoint {
            MatrixProbeEndpoint::TcpLoopback(port) => {
                let mut stream = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    tokio::net::TcpStream::connect(("127.0.0.1", *port)),
                )
                .await
                .context("connecting to matrix probe TCP port timed out")?
                .with_context(|| format!("connecting to matrix probe 127.0.0.1:{port}"))?;
                stream.write_all(&wire).await?;
                let mut resp = Vec::with_capacity(64 * 1024);
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    stream.read_to_end(&mut resp),
                )
                .await
                .context("reading matrix probe TCP response timed out")??;
                resp
            }
            #[cfg(unix)]
            MatrixProbeEndpoint::UnixSocket(sock_path) => {
                let mut stream = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    tokio::net::UnixStream::connect(sock_path),
                )
                .await
                .context("connecting to matrix probe Unix socket timed out")?
                .with_context(|| format!("connecting to matrix probe {}", sock_path.display()))?;
                stream.write_all(&wire).await?;
                let mut resp = Vec::with_capacity(64 * 1024);
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    stream.read_to_end(&mut resp),
                )
                .await
                .context("reading matrix probe Unix socket response timed out")??;
                resp
            }
        };

        parse_http_json_response(&raw_resp)
    }
}

fn parse_http_json_response(raw: &[u8]) -> Result<(u16, Value)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from matrix probe"))?;
    let head_str = std::str::from_utf8(&raw[..split]).context("HTTP response header UTF-8")?;
    let status_line = head_str.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid HTTP status line '{status_line}'"))?;
    let body = &raw[split + 4..];
    let val: Value = serde_json::from_slice(body)
        .with_context(|| format!("parsing JSON body from matrix probe (HTTP {status})"))?;
    Ok((status, val))
}
