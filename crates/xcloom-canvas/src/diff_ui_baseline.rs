//! Project-level visual diff baseline configuration and ignore-region mask engine for
//! `xcloom diff-ui`.
//!
//! Loads `.xcloom-ui-baseline.json` (or an explicit `--baseline-config` path) with symlink
//! rejection and bounded reads, expands built-in iOS chrome presets (`ios-status-bar`,
//! `ios-home-indicator`), resolves normalized and pixel ignore rectangles per UI state, and
//! converts baseline tolerances into [`DiffUiBudgets`] and [`PixelDiffOptions`].

use crate::diff_ui::{
    DiffUiBudgets, PixelDiffOptions, DEFAULT_DIFF_UI_MAX_CHANGED_PCT, DEFAULT_PIXEL_THRESHOLD,
};
use crate::motion_video::read_regular_file_nofollow_bounded;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Default repository-root filename discovered by `xcloom diff-ui`.
pub const DIFF_UI_BASELINE_FILENAME: &str = ".xcloom-ui-baseline.json";
/// Current supported `.xcloom-ui-baseline.json` schema version.
pub const DIFF_UI_BASELINE_SCHEMA_VERSION: u32 = 1;
/// Hard size cap (512 KiB) when reading baseline configuration JSON from disk.
pub const MAX_BASELINE_CONFIG_BYTES: u64 = 512 * 1024;

/// Built-in preset masking the top 5.5% iOS status bar strip (clock, cellular/Wi-Fi, battery).
pub const PRESET_IOS_STATUS_BAR: &str = "ios-status-bar";
/// Built-in preset masking the bottom 2.5% iOS home indicator bar strip.
pub const PRESET_IOS_HOME_INDICATOR: &str = "ios-home-indicator";
/// All built-in baseline mask presets accepted in `DiffUiBaselineConfig::presets`.
pub const KNOWN_BASELINE_PRESETS: &[&str] = &[PRESET_IOS_STATUS_BAR, PRESET_IOS_HOME_INDICATOR];

const MAX_PIXEL_COORD: f64 = 65_536.0;
const NORM_EPSILON: f64 = 1e-6;

fn default_schema_version() -> u32 {
    DIFF_UI_BASELINE_SCHEMA_VERSION
}

/// Canonicalize a state identifier or label (e.g. `"Dark + AX-XXXL"` and `"dark_ax_xxxl"`)
/// into a lowercase underscore-separated comparison key.
pub(crate) fn canonical_state_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Rectangular region ignored during pixel-level comparison and rendered as a hatched overlay on
/// the center `Diff` panel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IgnoreRegionRect {
    /// Left edge (`0.0..=1.0` when `normalized == true`, otherwise image pixels).
    pub x: f64,
    /// Top edge (`0.0..=1.0` when `normalized == true`, otherwise image pixels).
    pub y: f64,
    /// Rectangle width (`(0.0..=1.0]` when `normalized == true`, otherwise image pixels).
    pub width: f64,
    /// Rectangle height (`(0.0..=1.0]` when `normalized == true`, otherwise image pixels).
    pub height: f64,
    /// When `true`, `x`, `y`, `width`, `height` are fractions of frame width/height (`[0.0..=1.0]`)
    /// so one rule spans Compact, Standard, and Retina resolutions.
    #[serde(default)]
    pub normalized: bool,
    /// Optional state identifier or label restricting this mask to a single UI trait state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Human-readable explanation displayed in reports and PR cards (e.g. `"ios-status-bar"`).
    #[serde(default)]
    pub reason: String,
}

/// Concrete pixel-space mask rectangle clamped to a compared frame's dimensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedIgnoreRegion {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub label: String,
}

impl IgnoreRegionRect {
    /// Construct a normalized `[0.0..=1.0]` ignore rectangle applying to all states.
    pub fn normalized(x: f64, y: f64, width: f64, height: f64, reason: impl Into<String>) -> Self {
        Self {
            x,
            y,
            width,
            height,
            normalized: true,
            state: None,
            reason: reason.into(),
        }
    }

    /// Construct a pixel-space ignore rectangle applying to all states.
    pub fn pixels(x: f64, y: f64, width: f64, height: f64, reason: impl Into<String>) -> Self {
        Self {
            x,
            y,
            width,
            height,
            normalized: false,
            state: None,
            reason: reason.into(),
        }
    }

    /// Scope this ignore rectangle to a specific state identifier or label.
    pub fn for_state(mut self, state: impl Into<String>) -> Self {
        self.state = Some(state.into());
        self
    }

    /// Validate coordinates, bounds, and optional state scoping.
    pub fn validate(&self) -> Result<()> {
        if !self.x.is_finite()
            || !self.y.is_finite()
            || !self.width.is_finite()
            || !self.height.is_finite()
        {
            bail!(
                "ignore region '{}' contains non-finite coordinates",
                self.display_label()
            );
        }
        if self.x < 0.0 || self.y < 0.0 {
            bail!(
                "ignore region '{}' coordinates ({}, {}) must be non-negative",
                self.display_label(),
                self.x,
                self.y
            );
        }
        if self.width <= 0.0 || self.height <= 0.0 {
            bail!(
                "ignore region '{}' dimensions ({}x{}) must be > 0",
                self.display_label(),
                self.width,
                self.height
            );
        }
        if self.normalized {
            if self.x > 1.0 || self.y > 1.0 || self.width > 1.0 || self.height > 1.0 {
                bail!(
                    "normalized ignore region '{}' coordinates must be within 0.0..=1.0",
                    self.display_label()
                );
            }
            if self.x + self.width > 1.0 + NORM_EPSILON || self.y + self.height > 1.0 + NORM_EPSILON
            {
                bail!(
                    "normalized ignore region '{}' extends past 1.0 (x+w={:.4}, y+h={:.4})",
                    self.display_label(),
                    self.x + self.width,
                    self.y + self.height
                );
            }
        } else if self.x > MAX_PIXEL_COORD
            || self.y > MAX_PIXEL_COORD
            || self.width > MAX_PIXEL_COORD
            || self.height > MAX_PIXEL_COORD
        {
            bail!(
                "pixel ignore region '{}' exceeds maximum coordinate bound ({MAX_PIXEL_COORD})",
                self.display_label()
            );
        }
        if let Some(ref st) = self.state
            && st.trim().is_empty()
        {
            bail!(
                "ignore region '{}' has an empty state selector",
                self.display_label()
            );
        }
        Ok(())
    }

    /// Return `true` when this region applies to the given state identifier/label.
    pub fn applies_to_state(&self, state: Option<&str>) -> bool {
        let Some(ref target) = self.state else {
            return true;
        };
        let target_trimmed = target.trim();
        if target_trimmed == "*" {
            return true;
        }
        let Some(actual) = state else {
            return false;
        };
        let target_key = canonical_state_key(target_trimmed);
        let actual_key = canonical_state_key(actual);
        !target_key.is_empty() && target_key == actual_key
    }

    /// Concise human-readable label recorded in `StateVisualDiff::active_ignore_regions`.
    pub fn display_label(&self) -> String {
        let trimmed = self.reason.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
        if self.normalized {
            format!(
                "norm({:.1}%,{:.1}% {:.1}%x{:.1}%)",
                self.x * 100.0,
                self.y * 100.0,
                self.width * 100.0,
                self.height * 100.0
            )
        } else {
            format!(
                "px({:.0},{:.0} {:.0}x{:.0})",
                self.x, self.y, self.width, self.height
            )
        }
    }

    /// Project this rectangle onto concrete pixel coordinates inside an `img_w x img_h` frame.
    ///
    /// Returns `None` if the frame is empty or the rectangle lies completely outside the frame.
    pub fn resolve_to_pixel_rect(&self, img_w: u32, img_h: u32) -> Option<ResolvedIgnoreRegion> {
        if img_w == 0 || img_h == 0 {
            return None;
        }
        if !self.x.is_finite()
            || !self.y.is_finite()
            || !self.width.is_finite()
            || !self.height.is_finite()
            || self.width <= 0.0
            || self.height <= 0.0
        {
            return None;
        }

        let (raw_x0, raw_y0, raw_x1, raw_y1) = if self.normalized {
            let wf = f64::from(img_w);
            let hf = f64::from(img_h);
            (
                (self.x * wf).floor(),
                (self.y * hf).floor(),
                ((self.x + self.width) * wf).ceil(),
                ((self.y + self.height) * hf).ceil(),
            )
        } else {
            (
                self.x.floor(),
                self.y.floor(),
                (self.x + self.width).ceil(),
                (self.y + self.height).ceil(),
            )
        };

        let x0 = raw_x0.clamp(0.0, f64::from(img_w)) as u32;
        let y0 = raw_y0.clamp(0.0, f64::from(img_h)) as u32;
        let x1 = raw_x1.clamp(0.0, f64::from(img_w)) as u32;
        let y1 = raw_y1.clamp(0.0, f64::from(img_h)) as u32;

        if x1 <= x0 || y1 <= y0 {
            return None;
        }

        Some(ResolvedIgnoreRegion {
            x: x0,
            y: y0,
            width: x1 - x0,
            height: y1 - y0,
            label: self.display_label(),
        })
    }
}

/// Per-state tolerance and mask override entry inside [`DiffUiBaselineConfig::states`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StateBaselineOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pixel_threshold: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_changed_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_regions: Vec<IgnoreRegionRect>,
}

/// Project-level `.xcloom-ui-baseline.json` schema (`schema_version == 1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffUiBaselineConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub presets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_regions: Vec<IgnoreRegionRect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_pixel_threshold: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_max_changed_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_binary_delta_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on_new_layout_issues: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on_feel_regression: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub states: BTreeMap<String, StateBaselineOverride>,
}

impl Default for DiffUiBaselineConfig {
    fn default() -> Self {
        Self {
            schema_version: DIFF_UI_BASELINE_SCHEMA_VERSION,
            presets: Vec::new(),
            ignore_regions: Vec::new(),
            default_pixel_threshold: None,
            default_max_changed_percent: None,
            max_binary_delta_bytes: None,
            fail_on_new_layout_issues: None,
            fail_on_feel_regression: None,
            states: BTreeMap::new(),
        }
    }
}

/// Effective pixel threshold, visual budget, and expanded ignore masks for one UI trait state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedStateBaseline {
    pub state_id: String,
    pub pixel_threshold: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_changed_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_regions: Vec<IgnoreRegionRect>,
}

impl ResolvedStateBaseline {
    /// Convert this resolved state baseline into [`PixelDiffOptions`] ready for
    /// [`crate::diff_ui::compare_png_frames_with_masks`].
    pub fn to_pixel_diff_options(&self) -> PixelDiffOptions {
        PixelDiffOptions {
            pixel_threshold: self.pixel_threshold,
            state_label: Some(self.state_id.clone()),
            ..PixelDiffOptions::default()
        }
    }

    /// Compare two PNG frames directly using this state's resolved threshold and ignore masks.
    pub fn compare_png_frames(
        &self,
        base_png: &[u8],
        head_png: &[u8],
    ) -> Result<crate::diff_ui::StateVisualDiff> {
        crate::diff_ui::compare_png_frames_with_masks(
            base_png,
            head_png,
            &self.to_pixel_diff_options(),
            &self.ignore_regions,
        )
    }
}

/// Expand a built-in preset name into normalized [`IgnoreRegionRect`] entries.
pub fn expand_baseline_preset(preset: &str) -> Result<Vec<IgnoreRegionRect>> {
    match preset {
        PRESET_IOS_STATUS_BAR => Ok(vec![IgnoreRegionRect::normalized(
            0.0,
            0.0,
            1.0,
            0.055,
            PRESET_IOS_STATUS_BAR,
        )]),
        PRESET_IOS_HOME_INDICATOR => Ok(vec![IgnoreRegionRect::normalized(
            0.0,
            0.975,
            1.0,
            0.025,
            PRESET_IOS_HOME_INDICATOR,
        )]),
        other => bail!(
            "unknown diff-ui baseline preset '{other}'; supported presets: {}",
            KNOWN_BASELINE_PRESETS.join(", ")
        ),
    }
}

fn validate_percent(field: &str, value: f64) -> Result<()> {
    if !value.is_finite() || !(0.0..=100.0).contains(&value) {
        bail!("{field} must be a finite percentage in 0.0..=100.0 (got {value})");
    }
    Ok(())
}

impl DiffUiBaselineConfig {
    /// Validate schema version, preset names, percentages, ignore regions, and state overrides.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != DIFF_UI_BASELINE_SCHEMA_VERSION {
            bail!(
                "unsupported diff-ui baseline schema_version {} (expected {})",
                self.schema_version,
                DIFF_UI_BASELINE_SCHEMA_VERSION
            );
        }
        for preset in &self.presets {
            let _expanded = expand_baseline_preset(preset)?;
        }
        for rect in &self.ignore_regions {
            rect.validate()?;
        }
        if let Some(pct) = self.default_max_changed_percent {
            validate_percent("default_max_changed_percent", pct)?;
        }

        let mut seen_canonical_states = BTreeSet::new();
        for (state_key, ov) in &self.states {
            if state_key.trim().is_empty() {
                bail!("baseline config 'states' contains an empty state key");
            }
            let canon = canonical_state_key(state_key);
            if canon.is_empty() {
                bail!(
                    "baseline config state key '{state_key}' contains no alphanumeric characters"
                );
            }
            if !seen_canonical_states.insert(canon) {
                bail!(
                    "baseline config 'states' contains ambiguous duplicate state key '{state_key}'"
                );
            }
            if let Some(pct) = ov.max_changed_percent {
                validate_percent(&format!("states.{state_key}.max_changed_percent"), pct)?;
            }
            for rect in &ov.ignore_regions {
                rect.validate().with_context(|| {
                    format!("validating ignore region under states.{state_key}")
                })?;
            }
        }
        Ok(())
    }

    fn find_state_override(&self, state_id: &str) -> Option<&StateBaselineOverride> {
        if let Some(exact) = self.states.get(state_id) {
            return Some(exact);
        }
        let target = canonical_state_key(state_id);
        if target.is_empty() {
            return None;
        }
        self.states
            .iter()
            .find(|(k, _)| canonical_state_key(k) == target)
            .map(|(_, v)| v)
    }

    /// Expand all presets, matching top-level `ignore_regions`, and per-state `ignore_regions`
    /// for `state_id`.
    ///
    /// Returned rectangles have `state` cleared (`None`) because they are already filtered for
    /// `state_id`, ensuring downstream [`PixelDiffOptions`] callers apply them unconditionally.
    pub fn resolve_ignore_regions_for_state(
        &self,
        state_id: &str,
    ) -> Result<Vec<IgnoreRegionRect>> {
        self.validate()?;
        let mut out = Vec::new();
        let mut seen_presets = BTreeSet::new();

        for preset in &self.presets {
            if seen_presets.insert(preset.as_str()) {
                out.extend(expand_baseline_preset(preset)?);
            }
        }

        for rect in &self.ignore_regions {
            if rect.applies_to_state(Some(state_id)) {
                let mut scoped = rect.clone();
                scoped.state = None;
                out.push(scoped);
            }
        }

        if let Some(ov) = self.find_state_override(state_id) {
            for rect in &ov.ignore_regions {
                if rect.applies_to_state(Some(state_id)) {
                    let mut scoped = rect.clone();
                    scoped.state = None;
                    out.push(scoped);
                }
            }
        }

        Ok(out)
    }

    /// Resolve effective pixel threshold, max changed percent budget, and ignore masks for one
    /// state. Explicit CLI overrides win over per-state overrides, which win over config defaults.
    pub fn resolve_for_state(
        &self,
        state_id: &str,
        cli_threshold_override: Option<u8>,
        cli_max_changed_override: Option<f64>,
    ) -> Result<ResolvedStateBaseline> {
        self.validate()?;
        if let Some(pct) = cli_max_changed_override {
            validate_percent("cli_max_changed_override", pct)?;
        }
        let ov = self.find_state_override(state_id);
        let pixel_threshold = cli_threshold_override
            .or_else(|| ov.and_then(|o| o.pixel_threshold))
            .or(self.default_pixel_threshold)
            .unwrap_or(DEFAULT_PIXEL_THRESHOLD);
        let max_changed_percent = cli_max_changed_override
            .or_else(|| ov.and_then(|o| o.max_changed_percent))
            .or(self.default_max_changed_percent);
        let ignore_regions = self.resolve_ignore_regions_for_state(state_id)?;

        Ok(ResolvedStateBaseline {
            state_id: state_id.to_string(),
            pixel_threshold,
            max_changed_percent,
            ignore_regions,
        })
    }

    /// Convert this baseline config into [`DiffUiBudgets`] ready for
    /// [`crate::diff_ui::assemble_diff_ui_report`].
    pub fn to_diff_ui_budgets(&self, cli_max_changed_override: Option<f64>) -> DiffUiBudgets {
        let mut per_state_max_changed_percent = BTreeMap::new();
        if cli_max_changed_override.is_none() {
            for (state_key, ov) in &self.states {
                if let Some(pct) = ov.max_changed_percent {
                    per_state_max_changed_percent.insert(state_key.clone(), pct);
                }
            }
        }
        DiffUiBudgets {
            max_changed_percent: cli_max_changed_override.or(self.default_max_changed_percent),
            per_state_max_changed_percent,
            max_bundle_growth_bytes: self.max_binary_delta_bytes,
            fail_on_new_layout_issues: self.fail_on_new_layout_issues.unwrap_or(true),
            fail_on_feel_regression: self.fail_on_feel_regression.unwrap_or(true),
            ..DiffUiBudgets::default()
        }
    }
}

/// Load and validate a [`DiffUiBaselineConfig`] from `path` with symlink rejection and a strict
/// [`MAX_BASELINE_CONFIG_BYTES`] read cap.
pub fn load_baseline_config(path: &Path) -> Result<DiffUiBaselineConfig> {
    let raw = read_regular_file_nofollow_bounded(path, MAX_BASELINE_CONFIG_BYTES).map_err(|e| {
        anyhow::anyhow!("reading diff-ui baseline config '{}': {e}", path.display())
    })?;
    let cfg: DiffUiBaselineConfig = serde_json::from_slice(&raw)
        .with_context(|| format!("parsing diff-ui baseline config '{}'", path.display()))?;
    cfg.validate()
        .with_context(|| format!("validating diff-ui baseline config '{}'", path.display()))?;
    Ok(cfg)
}

/// Discover and load a project baseline config.
///
/// - When `explicit_path` is `Some(path)`, the file MUST exist, must not be a symlink, and must
///   parse and validate cleanly.
/// - When `explicit_path` is `None`, checks `<repo_root>/.xcloom-ui-baseline.json`. Returns
///   `Ok(None)` only when that path does not exist at all; dangling symlinks, unreadable files,
///   oversized files, and invalid configs all return explicit errors.
pub fn discover_baseline_config(
    repo_root: &Path,
    explicit_path: Option<&Path>,
) -> Result<Option<(PathBuf, DiffUiBaselineConfig)>> {
    if let Some(path) = explicit_path {
        let cfg = load_baseline_config(path)?;
        return Ok(Some((path.to_path_buf(), cfg)));
    }

    let default_path = repo_root.join(DIFF_UI_BASELINE_FILENAME);
    match fs::symlink_metadata(&default_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => bail!(
            "inspecting default diff-ui baseline config '{}': {e}",
            default_path.display()
        ),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked diff-ui baseline config '{}'",
                    default_path.display()
                );
            }
            let cfg = load_baseline_config(&default_path)?;
            Ok(Some((default_path, cfg)))
        }
    }
}

/// Render a clean starter `.xcloom-ui-baseline.json` file that parses and validates out of the box.
pub fn render_default_baseline_template() -> String {
    let mut states = BTreeMap::new();
    states.insert(
        "dark_ax_xxxl".to_string(),
        StateBaselineOverride {
            pixel_threshold: Some(8),
            max_changed_percent: Some(1.0),
            ignore_regions: Vec::new(),
        },
    );

    let cfg = DiffUiBaselineConfig {
        schema_version: DIFF_UI_BASELINE_SCHEMA_VERSION,
        presets: vec![
            PRESET_IOS_STATUS_BAR.to_string(),
            PRESET_IOS_HOME_INDICATOR.to_string(),
        ],
        ignore_regions: Vec::new(),
        default_pixel_threshold: Some(DEFAULT_PIXEL_THRESHOLD),
        default_max_changed_percent: Some(DEFAULT_DIFF_UI_MAX_CHANGED_PCT),
        max_binary_delta_bytes: Some(512 * 1024),
        fail_on_new_layout_issues: Some(true),
        fail_on_feel_regression: Some(true),
        states,
    };

    match serde_json::to_string_pretty(&cfg) {
        Ok(mut s) => {
            s.push('\n');
            s
        }
        Err(_) => "{\n  \"schema_version\": 1\n}\n".to_string(),
    }
}

#[cfg(test)]
#[path = "diff_ui_baseline_tests.rs"]
mod tests;
