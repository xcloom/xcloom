use crate::display::SimDisplayTarget;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UiElementNode {
    pub ref_id: String, // e.g. "e1", "e2"
    pub role: String,
    pub identifier: String,
    pub label: String,
    pub value: String,
    pub enabled: bool,
    #[serde(default)]
    pub focused: bool,
    #[serde(default)]
    pub selected: bool,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub depth: usize,
}

pub type UiNode = UiElementNode;

impl UiElementNode {
    pub fn center_point(&self) -> (f64, f64) {
        (self.x + self.width * 0.5, self.y + self.height * 0.5)
    }

    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn is_interactive_control(&self) -> bool {
        matches!(
            self.role.as_str(),
            "Button"
                | "TextField"
                | "SecureTextField"
                | "TextArea"
                | "SearchField"
                | "Switch"
                | "CheckBox"
                | "RadioButton"
                | "Slider"
                | "Link"
                | "Tab"
                | "MenuItem"
                | "MenuButton"
                | "Cell"
                | "Row"
                | "OutlineRow"
                | "PopUpButton"
                | "ComboBox"
                | "DisclosureTriangle"
                | "Incrementor"
                | "SegmentedControl"
                | "Card"
                | "Icon"
        )
    }

    pub fn concise_tag(&self) -> String {
        let mut s = format!("[{}] {}", self.ref_id, self.role);
        if !self.identifier.is_empty() {
            s.push_str(&format!(" id={:?}", self.identifier));
        }
        if !self.label.is_empty() {
            s.push_str(&format!(" label={:?}", self.label));
        } else if !self.value.is_empty() {
            s.push_str(&format!(" value={:?}", self.value));
        }
        if self.focused {
            s.push_str(" [focused]");
        }
        if self.selected {
            s.push_str(" [selected]");
        }
        if !self.enabled {
            s.push_str(" [disabled]");
        }
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiTreeSnapshot {
    pub udid: String,
    pub viewport_width: f64,
    pub viewport_height: f64,
    pub element_count: usize,
    pub elements: Vec<UiElementNode>,
}

/// Default TTL for cached `@eN` UI tree snapshots so stale coordinates are never silently clicked.
pub const DEFAULT_TREE_CACHE_TTL: Duration = Duration::from_secs(30);

const FUTURE_CLOCK_SKEW_TOLERANCE_MS: u64 = 5_000;
static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TreeCacheEnvelope {
    saved_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_token: Option<String>,
    snapshot: UiTreeSnapshot,
}

/// Fresh UI tree cache entry loaded from disk together with its elapsed age and optional
/// simulator boot token so callers (such as the resident daemon) preserve remaining TTL and
/// reject pre-reboot cached refs even across cold daemon starts.
#[derive(Debug, Clone)]
pub struct LoadedTreeCache {
    pub snapshot: UiTreeSnapshot,
    pub age: Duration,
    pub boot_token: Option<String>,
}

fn system_time_to_unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn sanitize_cache_key(target_key: &str) -> String {
    let cleaned: String = target_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stripped = cleaned.trim_matches('.');
    if stripped.is_empty() {
        "default".to_string()
    } else {
        stripped.to_string()
    }
}

/// Build the disk cache key for `(udid, display)`. Primary/default displays keep `udid` directly;
/// non-primary displays (e.g. iPhone Duo `"inner"` / `"primary-1"`) get a distinct key.
pub fn tree_cache_key_for_display(udid: &str, display: Option<SimDisplayTarget>) -> String {
    let norm = crate::display::cache_suffix(display);
    if norm == "primary" {
        udid.to_string()
    } else {
        format!("{udid}__display_{norm}")
    }
}

fn ref_cache_path(udid: &str) -> PathBuf {
    xcloom_core::cache_root::home_state_dir()
        .join("sim-refs")
        .join(format!("{}.json", sanitize_cache_key(udid)))
}

fn ref_cache_path_for_display(udid: &str, display: Option<SimDisplayTarget>) -> PathBuf {
    ref_cache_path(&tree_cache_key_for_display(udid, display))
}

pub fn invalidate_tree_cache(udid: &str) {
    let primary = ref_cache_path(udid);
    let _ = fs::remove_file(&primary);
    let prefix = format!("{}__display_", sanitize_cache_key(udid));
    if let Some(dir) = primary.parent()
        && let Ok(entries) = fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s.starts_with(&prefix) && name_s.ends_with(".json") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Atomically persist a UI tree snapshot with an embedded timestamp at `path` by writing a unique
/// sibling temp file in the same directory and renaming it into place.
pub fn save_tree_cache_at(path: &Path, snap: &UiTreeSnapshot, now: SystemTime) -> Result<()> {
    save_tree_cache_with_boot_token_at(path, snap, now, None)
}

/// Atomically persist a UI tree snapshot with an embedded timestamp and optional simulator boot
/// token at `path`.
pub fn save_tree_cache_with_boot_token_at(
    path: &Path,
    snap: &UiTreeSnapshot,
    now: SystemTime,
    boot_token: Option<&str>,
) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let envelope = TreeCacheEnvelope {
        saved_at_unix_ms: system_time_to_unix_ms(now),
        boot_token: boot_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from),
        snapshot: snap.clone(),
    };
    let payload = serde_json::to_vec(&envelope)?;

    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("tree-cache.json");
    let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{fname}.tmp.{}.{seq}", std::process::id());
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    if let Err(err) = fs::write(&tmp_path, &payload) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("writing temp UI tree cache {}", tmp_path.display()));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "atomically replacing UI tree cache {} from {}",
                path.display(),
                tmp_path.display()
            )
        });
    }
    Ok(())
}

pub fn save_tree_cache(snap: &UiTreeSnapshot) -> Result<()> {
    save_tree_cache_for_display(snap, None)
}

pub fn save_tree_cache_for_display(
    snap: &UiTreeSnapshot,
    display: Option<SimDisplayTarget>,
) -> Result<()> {
    let boot_token = crate::udid::SimUdid::parse(&snap.udid).ok().and_then(|u| {
        match crate::daemon::NativeHidPool::new().query_boot_token(&u) {
            crate::daemon::BootTokenQuery::Booted(tok) => Some(tok),
            _ => None,
        }
    });
    save_tree_cache_for_display_with_boot_token(snap, display, boot_token.as_deref())
}

pub fn save_tree_cache_for_display_with_boot_token(
    snap: &UiTreeSnapshot,
    display: Option<SimDisplayTarget>,
    boot_token: Option<&str>,
) -> Result<()> {
    save_tree_cache_with_boot_token_at(
        &ref_cache_path_for_display(&snap.udid, display),
        snap,
        SystemTime::now(),
        boot_token,
    )
}

/// Load a cached UI tree snapshot together with its age from `path` only if it exists and is no
/// older than `max_age` relative to `now`. Returns `Ok(None)` when missing or expired.
pub fn load_tree_cache_with_age_at(
    path: &Path,
    max_age: Duration,
    now: SystemTime,
) -> Result<Option<LoadedTreeCache>> {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("reading UI tree cache {}", path.display()))
        }
    };

    if let Ok(env) = serde_json::from_slice::<TreeCacheEnvelope>(&raw) {
        let now_ms = system_time_to_unix_ms(now);
        let max_age_ms = max_age.as_millis().min(u128::from(u64::MAX)) as u64;
        let age_ms = if now_ms < env.saved_at_unix_ms {
            if env.saved_at_unix_ms - now_ms > FUTURE_CLOCK_SKEW_TOLERANCE_MS {
                return Ok(None);
            }
            0
        } else {
            let delta = now_ms - env.saved_at_unix_ms;
            if delta > max_age_ms {
                return Ok(None);
            }
            delta
        };
        return Ok(Some(LoadedTreeCache {
            snapshot: env.snapshot,
            age: Duration::from_millis(age_ms),
            boot_token: env.boot_token,
        }));
    }

    // Legacy cache written as a bare `UiTreeSnapshot`: validate freshness using file mtime.
    let legacy: UiTreeSnapshot = serde_json::from_slice(&raw)
        .with_context(|| format!("parsing UI tree cache {}", path.display()))?;
    let age = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|mtime| now.duration_since(mtime).ok());
    match age {
        Some(a) if a <= max_age => Ok(Some(LoadedTreeCache {
            snapshot: legacy,
            age: a,
            boot_token: None,
        })),
        _ => Ok(None),
    }
}

/// Load a cached UI tree snapshot from `path` only if it exists and is no older than `max_age`
/// relative to `now`. Returns `Ok(None)` when missing or expired so stale refs are never clicked.
pub fn load_tree_cache_at(
    path: &Path,
    max_age: Duration,
    now: SystemTime,
) -> Result<Option<UiTreeSnapshot>> {
    Ok(load_tree_cache_with_age_at(path, max_age, now)?.map(|c| c.snapshot))
}

/// Load a cached UI tree for `udid` with an explicit TTL and clock; returns `None` when missing,
/// unreadable, or expired.
pub fn try_load_tree_cache_with_ttl(
    udid: &str,
    max_age: Duration,
    now: SystemTime,
) -> Option<UiTreeSnapshot> {
    load_tree_cache_at(&ref_cache_path(udid), max_age, now)
        .ok()
        .flatten()
}

pub fn load_tree_cache_for_display_with_age(
    udid: &str,
    display: Option<SimDisplayTarget>,
) -> Result<LoadedTreeCache> {
    let disp_norm = crate::display::cache_suffix(display);
    match load_tree_cache_with_age_at(
        &ref_cache_path_for_display(udid, display),
        DEFAULT_TREE_CACHE_TTL,
        SystemTime::now(),
    )? {
        Some(entry) => Ok(entry),
        None => {
            let disp_note = if disp_norm == "primary" {
                String::new()
            } else {
                format!(" (display={disp_norm})")
            };
            bail!(
                "no fresh cached UI tree for {udid}{disp_note} (TTL {}s; run `xcloom sim tree` or `xcloom sim snapshot` first)",
                DEFAULT_TREE_CACHE_TTL.as_secs()
            )
        }
    }
}

pub fn load_tree_cache_for_display(
    udid: &str,
    display: Option<SimDisplayTarget>,
) -> Result<UiTreeSnapshot> {
    Ok(load_tree_cache_for_display_with_age(udid, display)?.snapshot)
}

pub fn load_tree_cache(udid: &str) -> Result<UiTreeSnapshot> {
    load_tree_cache_for_display(udid, None)
}

pub fn clean_role(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("AX")
        .trim_start_matches("XCUIElementType")
        .to_string()
}

fn val_as_f64(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_i64().map(|n| n as f64))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
}

fn val_as_bool(v: &Value) -> Option<bool> {
    v.as_bool()
        .or_else(|| v.as_i64().map(|n| n != 0))
        .or_else(|| match v.as_str()?.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        })
}

fn parse_frame_xywh(v: &Value) -> Option<(f64, f64, f64, f64)> {
    let f = v.get("frame").or_else(|| v.get("rect"))?;
    if let (Some(x), Some(y), Some(w), Some(h)) = (
        f.get("x").and_then(val_as_f64),
        f.get("y").and_then(val_as_f64),
        f.get("width").and_then(val_as_f64),
        f.get("height").and_then(val_as_f64),
    ) {
        return Some((x, y, w, h));
    }
    // Nested `{"origin":{"x":..,"y":..},"size":{"width":..,"height":..}}`
    let orig = f.get("origin")?;
    let sz = f.get("size")?;
    Some((
        orig.get("x").and_then(val_as_f64)?,
        orig.get("y").and_then(val_as_f64)?,
        sz.get("width").and_then(val_as_f64)?,
        sz.get("height").and_then(val_as_f64)?,
    ))
}

/// Filtering knobs for accessibility tree normalization (`xcloom sim tree`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UiTreeFilterOptions {
    /// Include private UIKit/AppKit system chrome and container classes (filtered by default).
    pub include_private_views: bool,
}

/// Returns `true` when `x/y/w/h` are finite and within sane UI point bounds (`<= 100,000pt`),
/// rejecting `CGRectInfinite` (`1.797e308`) and `CGRectNull` sentinel frames.
pub fn is_sane_ax_frame(x: f64, y: f64, width: f64, height: f64) -> bool {
    const MAX_COORD: f64 = 100_000.0;
    x.is_finite()
        && y.is_finite()
        && width.is_finite()
        && height.is_finite()
        && x.abs() <= MAX_COORD
        && y.abs() <= MAX_COORD
        && (0.0..=MAX_COORD).contains(&width)
        && (0.0..=MAX_COORD).contains(&height)
}

/// Returns `true` when `raw_name` identifies internal UIKit / Safari / WebKit / system chrome
/// classes that pollute accessibility trees without representing app controls.
pub fn is_private_uikit_chrome_name(raw_name: &str) -> bool {
    let t = raw_name.trim();
    if t.is_empty() {
        return false;
    }
    t.starts_with("_UI")
        || t.starts_with("_NS")
        || t.starts_with("_SF")
        || t.starts_with("_WK")
        || t.starts_with("UIStatusBar")
        // Module-qualified private SwiftUI / UIKit chrome such as `SwiftUI._UIScrollEdgeEffectView`.
        || t.contains("._UI")
        // Swift-mangled classes defined inside SwiftUI itself (`_TtC7SwiftUI…`, `_TtGC7SwiftUI…`).
        || t.starts_with("_TtC7SwiftUI")
        || t.starts_with("_TtGC7SwiftUI")
        || t.contains("ScrollEdgeEffectView")
        // UIKit presentation and keyboard chrome whose class names carry no underscore.
        || matches!(
            t,
            "UILayoutContainerView"
                | "UITransitionView"
                | "UIDropShadowView"
                | "UIDimmingView"
                | "UIInputSetContainerView"
                | "UIInputSetHostView"
                | "UINavigationTransitionView"
                | "UIViewControllerWrapperView"
                | "UIEditingOverlayView"
                | "UITextEffectsWindow"
                | "UIRemoteKeyboardWindow"
        )
}

/// Walk state for [`walk_raw_ax_json`]: the kept elements and, parallel to them, the raw
/// child-index path from the hierarchy root to each kept node.
struct RawWalk {
    opts: UiTreeFilterOptions,
    out: Vec<UiElementNode>,
    paths: Vec<Vec<usize>>,
    path: Vec<usize>,
}

fn walk_raw_ax_json(val: &Value, depth: usize, w: &mut RawWalk) {
    if depth > 64 || w.out.len() >= 10_000 {
        return;
    }
    if let Some(arr) = val.as_array() {
        for (i, item) in arr.iter().enumerate() {
            w.path.push(i);
            walk_raw_ax_json(item, depth, w);
            w.path.pop();
        }
        return;
    }
    let opts = w.opts;
    let Some(obj) = val.as_object() else {
        return;
    };

    let role_raw = obj
        .get("type")
        .or_else(|| obj.get("role"))
        .or_else(|| obj.get("AXRole"))
        .and_then(|v| v.as_str())
        .unwrap_or("Element");
    let class_name = obj
        .get("className")
        .or_else(|| obj.get("class"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let role = clean_role(role_raw);

    let ident = obj
        .get("AXUniqueId")
        .or_else(|| obj.get("identifier"))
        .or_else(|| obj.get("rawIdentifier"))
        .or_else(|| obj.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let label = obj
        .get("AXLabel")
        .or_else(|| obj.get("label"))
        .or_else(|| obj.get("title"))
        .or_else(|| obj.get("AXTitle"))
        .or_else(|| obj.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let value = obj
        .get("AXValue")
        .or_else(|| obj.get("value"))
        .and_then(|v| {
            v.as_str()
                .map(|s| s.to_string())
                .or_else(|| v.as_i64().map(|n| n.to_string()))
                .or_else(|| v.as_f64().map(|n| n.to_string()))
        })
        .unwrap_or_default()
        .trim()
        .to_string();

    let enabled = obj
        .get("enabled")
        .or_else(|| obj.get("AXEnabled"))
        .or_else(|| obj.get("isEnabled"))
        .and_then(val_as_bool)
        .or_else(|| obj.get("disabled").and_then(val_as_bool).map(|d| !d))
        .unwrap_or(true);

    let focused = obj
        .get("focused")
        .or_else(|| obj.get("AXFocused"))
        .or_else(|| obj.get("isFocused"))
        .or_else(|| obj.get("hasFocus"))
        .and_then(val_as_bool)
        .unwrap_or(false);

    let selected = obj
        .get("selected")
        .or_else(|| obj.get("AXSelected"))
        .or_else(|| obj.get("isSelected"))
        .and_then(val_as_bool)
        .unwrap_or(false);

    let (x, y, width, height) = parse_frame_xywh(val).unwrap_or((0.0, 0.0, 0.0, 0.0));
    let sane_frame = is_sane_ax_frame(x, y, width, height);
    let is_private_chrome = !opts.include_private_views
        && ident.is_empty()
        && (is_private_uikit_chrome_name(role_raw)
            || is_private_uikit_chrome_name(&role)
            || is_private_uikit_chrome_name(class_name));

    // Keep meaningful nodes (non-zero sane frame AND semantic identity/text, focus/selection state,
    // OR interactive control), pruning private UIKit chrome and pure anonymous layout containers
    // while always descending into children so user controls inside containers remain visible.
    let meaningful = sane_frame
        && !is_private_chrome
        && width > 0.5
        && height > 0.5
        && (!ident.is_empty()
            || !label.is_empty()
            || !value.is_empty()
            || focused
            || selected
            || !matches!(
                role.as_str(),
                "Group"
                    | "Other"
                    | "LayoutArea"
                    | "Window"
                    | "Application"
                    | "SplitGroup"
                    | "ScrollArea"
            ));

    let next_depth = if meaningful {
        let idx = w.out.len() + 1;
        w.paths.push(w.path.clone());
        w.out.push(UiElementNode {
            ref_id: format!("e{idx}"),
            role,
            identifier: ident,
            label,
            value,
            enabled,
            focused,
            selected,
            x,
            y,
            width,
            height,
            depth,
        });
        depth + 1
    } else {
        depth
    };

    if let Some(children) = obj.get("children") {
        walk_raw_ax_json(children, next_depth, w);
    }
}

/// A parsed accessibility hierarchy: the compact snapshot plus what occlusion checks need from
/// the raw tree (the unwrapped hierarchy and, per element, its raw child-index path). `paths` has
/// one entry per snapshot element; an empty path marks an element merged from the in-app
/// inspector, which has no place in the raw tree.
#[derive(Debug, Clone)]
pub struct ParsedAxTree {
    pub snapshot: UiTreeSnapshot,
    pub raw: Value,
    pub paths: Vec<Vec<usize>>,
}

impl ParsedAxTree {
    /// Merge an in-app inspector hierarchy into the snapshot (see
    /// [`crate::view_inspector::merge_ax_and_inspector_snapshot`]). Accessibility elements keep
    /// their index and path; elements only the inspector reports are appended with an empty path,
    /// so `paths` stays one entry per element.
    pub fn merge_inspector(
        &mut self,
        hierarchy: &crate::view_inspector::InspectorHierarchy,
        opts: UiTreeFilterOptions,
    ) {
        let udid = self.snapshot.udid.clone();
        let (merged, _) = crate::view_inspector::merge_ax_and_inspector_snapshot(
            &udid,
            Some(self.snapshot.clone()),
            Some(hierarchy),
            opts,
        );
        self.paths.resize(merged.elements.len(), Vec::new());
        self.snapshot = merged;
    }
}

/// Parse raw accessibility hierarchy JSON, keeping the raw tree next to the compact snapshot.
pub fn parse_ax_tree(
    udid: &str,
    raw_json: &str,
    opts: UiTreeFilterOptions,
) -> Result<ParsedAxTree> {
    let raw_val: Value =
        serde_json::from_str(raw_json.trim()).context("parsing accessibility hierarchy JSON")?;
    // Unwrap WDA `{"value": { ... }, "sessionId": "..."}` envelope when present
    let v = if raw_val.get("children").is_none()
        && raw_val.get("type").is_none()
        && raw_val.get("role").is_none()
        && raw_val
            .get("value")
            .is_some_and(|inner| inner.is_object() || inner.is_array())
    {
        raw_val["value"].clone()
    } else {
        raw_val
    };

    let (mut vw, mut vh) = (393.0f64, 852.0f64);
    if let Some(first) = v.as_array().and_then(|a| a.first()).or(Some(&v))
        && let Some((fx, fy, w, h)) = parse_frame_xywh(first)
        && is_sane_ax_frame(fx, fy, w, h)
        && w > 80.0
        && h > 80.0
    {
        vw = w;
        vh = h;
    }
    let mut walk = RawWalk {
        opts,
        out: Vec::new(),
        paths: Vec::new(),
        path: Vec::new(),
    };
    walk_raw_ax_json(&v, 0, &mut walk);
    Ok(ParsedAxTree {
        snapshot: UiTreeSnapshot {
            udid: udid.to_string(),
            viewport_width: vw,
            viewport_height: vh,
            element_count: walk.out.len(),
            elements: walk.out,
        },
        raw: v,
        paths: walk.paths,
    })
}

/// Compile raw `axe describe-ui`, macOS `ApplicationServices`, `XCLoomDeviceRunner`, or WDA `/source?format=json`
/// hierarchy into a compact Playwright-style `@e1` semantic tree.
pub fn parse_ax_json_to_snapshot(udid: &str, raw_json: &str) -> Result<UiTreeSnapshot> {
    parse_ax_json_to_snapshot_with_options(udid, raw_json, UiTreeFilterOptions::default())
}

/// Compile raw accessibility hierarchy JSON into a compact semantic tree with explicit filtering
/// options (such as `--include-private-views`).
pub fn parse_ax_json_to_snapshot_with_options(
    udid: &str,
    raw_json: &str,
    opts: UiTreeFilterOptions,
) -> Result<UiTreeSnapshot> {
    Ok(parse_ax_tree(udid, raw_json, opts)?.snapshot)
}

pub fn format_compact_tree(snap: &UiTreeSnapshot) -> String {
    format_compact_tree_marked(snap, |_| None)
}

/// [`format_compact_tree`] with a `[covered by ...]` marker on every element `covered_by`
/// returns a description for.
pub fn format_compact_tree_marked<'a>(
    snap: &UiTreeSnapshot,
    covered_by: impl Fn(&str) -> Option<&'a str>,
) -> String {
    let mut out = String::new();
    let target_kind = if snap.udid.starts_with("macos-") {
        "macOS App"
    } else if snap.udid.starts_with("device-") {
        "Device"
    } else {
        "Simulator"
    };
    out.push_str(&format!(
        "# {target_kind} {} — {} interactive/semantic elements\n",
        snap.udid, snap.element_count
    ));
    for el in &snap.elements {
        let indent = "  ".repeat(el.depth.min(6));
        let mut parts = vec![format!("{indent}[{}] {}", el.ref_id, el.role)];
        if !el.identifier.is_empty() {
            parts.push(format!("id={:?}", el.identifier));
        }
        if !el.label.is_empty() {
            parts.push(format!("label={:?}", el.label));
        }
        if !el.value.is_empty() && el.value != el.label {
            parts.push(format!("value={:?}", el.value));
        }
        if el.focused {
            parts.push("[focused]".into());
        }
        if el.selected {
            parts.push("[selected]".into());
        }
        if !el.enabled {
            parts.push("[disabled]".into());
        }
        parts.push(format!(
            "({:.0},{:.0} {:.0}x{:.0})",
            el.x, el.y, el.width, el.height
        ));
        if let Some(cover) = covered_by(&el.ref_id) {
            parts.push(format!("[covered by {cover}]"));
        }
        out.push_str(&parts.join(" "));
        out.push('\n');
    }
    out
}

/// Format a [`UiTreeSnapshot`] into concise agent-ready `@eN` lines:
/// `@e1 button "Sign In" id="login_btn" (201,320)`
/// suitable for direct copy-paste into `xcloom sim tap @e1`.
pub fn format_agent_snapshot(snap: &UiTreeSnapshot, sources: &[String]) -> String {
    let mut out = String::new();
    let src_tag = if sources.is_empty() {
        String::new()
    } else {
        format!(" [{}]", sources.join("+"))
    };
    out.push_str(&format!(
        "# Simulator {} ({:.0}x{:.0}) — {} elements{}\n",
        snap.udid, snap.viewport_width, snap.viewport_height, snap.element_count, src_tag
    ));
    for el in &snap.elements {
        let (cx, cy) = el.center_point();
        let role_lower = el.role.to_ascii_lowercase();
        let mut line = format!("@{} {}", el.ref_id, role_lower);
        if !el.label.is_empty() {
            line.push_str(&format!(" {:?}", el.label));
        } else if !el.value.is_empty() {
            line.push_str(&format!(" {:?}", el.value));
        }
        if !el.value.is_empty() && !el.label.is_empty() && el.value != el.label {
            line.push_str(&format!(" value={:?}", el.value));
        }
        if !el.identifier.is_empty() {
            line.push_str(&format!(" id={:?}", el.identifier));
        }
        if el.focused {
            line.push_str(" [focused]");
        }
        if el.selected {
            line.push_str(" [selected]");
        }
        if !el.enabled {
            line.push_str(" [disabled]");
        }
        line.push_str(&format!(" ({cx:.0},{cy:.0})\n"));
        out.push_str(&line);
    }
    out
}

pub use crate::selector::{is_ref_selector, parse_coordinate_selector, resolve_selector_point};

/// Normalize simulator hardware button names across iOS, watchOS, tvOS, and visionOS.
pub fn normalize_sim_button(button: &str) -> Result<&'static str> {
    match button.trim().to_ascii_lowercase().as_str() {
        "home" | "crown" | "digital-crown" => Ok("home"),
        "lock" | "power" | "sleep" => Ok("lock"),
        "side-button" | "side_button" | "side" | "action" => Ok("side-button"),
        "siri" | "search" => Ok("siri"),
        "apple-pay" | "apple_pay" | "applepay" | "wallet" => Ok("apple-pay"),
        other => bail!(
            "unsupported simulator hardware button '{other}' (expected home, lock, side-button, siri, or apple-pay)"
        ),
    }
}

/// Resolve a symbolic key name (tvOS Siri Remote `up`/`down`/`left`/`right`/`select`/`menu`,
/// keyboard `enter`/`escape`/`tab`/`backspace`/`space`, single ASCII char, or raw numeric HID keycode)
/// to a USB HID Keyboard/Keypad Usage ID (`0..=255`).
pub fn resolve_hid_keycode(key_name: &str) -> Result<u8> {
    let raw = key_name.trim();
    if raw.is_empty() {
        bail!("key name cannot be empty");
    }
    if let Some(hex_s) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        let code = u16::from_str_radix(hex_s, 16)
            .with_context(|| format!("invalid hex HID keycode '{raw}'"))?;
        if code <= 255 {
            return Ok(code as u8);
        }
        bail!("HID keycode {raw} out of u8 range (0..=255)");
    }
    if raw.len() > 1 && raw.chars().all(|c| c.is_ascii_digit()) {
        let code: u16 = raw
            .parse()
            .with_context(|| format!("invalid HID keycode '{raw}'"))?;
        if code <= 255 {
            return Ok(code as u8);
        }
        bail!("HID keycode {code} out of u8 range (0..=255)");
    }

    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "enter" | "return" | "select" => return Ok(40),
        "escape" | "esc" | "menu" => return Ok(41),
        "backspace" | "delete" => return Ok(42),
        "tab" => return Ok(43),
        "space" | "play_pause" | "play-pause" => return Ok(44),
        "right" | "arrow_right" | "arrow-right" => return Ok(79),
        "left" | "arrow_left" | "arrow-left" => return Ok(80),
        "down" | "arrow_down" | "arrow-down" => return Ok(81),
        "up" | "arrow_up" | "arrow-up" => return Ok(82),
        "home" => return Ok(74),
        "pageup" | "page_up" | "page-up" => return Ok(75),
        "end" => return Ok(77),
        "pagedown" | "page_down" | "page-down" => return Ok(78),
        _ => {}
    }

    if lower.len() == 1 {
        let b = lower.as_bytes()[0];
        if b.is_ascii_lowercase() {
            return Ok(4 + (b - b'a'));
        }
        if (b'1'..=b'9').contains(&b) {
            return Ok(30 + (b - b'1'));
        }
        if b == b'0' {
            return Ok(39);
        }
    }

    bail!(
        "unrecognized key '{raw}' (expected up, down, left, right, select, menu, enter, escape, tab, backspace, space, a-z, 0-9, or HID keycode 0..255)"
    )
}

/// Discover an explicitly configured or `PATH`-visible `axe` binary.
/// Never searches hardcoded Homebrew prefixes so environments without `axe` on `PATH`
/// exercise the built-in native CoreSimulator + in-app inspector paths cleanly.
pub fn discover_axe_binary() -> Option<PathBuf> {
    let explicit = std::env::var("XCLOOM_AXE_BIN").ok();
    let path_var = std::env::var("PATH").ok();
    discover_axe_binary_from_env(explicit.as_deref(), path_var.as_deref())
}

fn discover_axe_binary_from_env(explicit: Option<&str>, path_var: Option<&str>) -> Option<PathBuf> {
    if let Some(exp) = explicit {
        let p = PathBuf::from(exp.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(pv) = path_var {
        for dir in pv.split(':') {
            if dir.trim().is_empty() {
                continue;
            }
            let p = Path::new(dir).join("axe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Returns `true` when simulator accessibility trees can be inspected natively without `axe`
/// (via macOS CoreSimulator + `AccessibilityPlatformTranslation`).
pub fn native_sim_ax_available() -> bool {
    crate::ax::is_native_sim_ax_available()
}

#[cfg(test)]
#[path = "tree_tests.rs"]
mod tests;
