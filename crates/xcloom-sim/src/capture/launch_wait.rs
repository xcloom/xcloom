//! App launch baseline capture, UI-readiness polling, and post-launch settle coordination.

use super::settle::{
    is_springboard_ax_root, wait_for_screen_settle_internal, ScreenSettle, SettleGate,
    SettlePolicy, SourcedFrame, ACTION_SETTLE_QUIET_MS, LAUNCH_SETTLE_QUIET_MS,
};
use crate::display::SimDisplayTarget;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// Resolve `CFBundleIdentifier` from `<app>/Info.plist` (or `<app>/Contents/Info.plist`),
/// preferring an explicit non-empty override when supplied.
pub fn resolve_app_bundle_id(app_path: &Path, override_id: Option<&str>) -> Result<String> {
    if let Some(explicit) = override_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(explicit.to_string());
    }
    let info_plist = if app_path.join("Info.plist").is_file() {
        app_path.join("Info.plist")
    } else {
        app_path.join("Contents").join("Info.plist")
    };
    let (dict, _) = xcloom_core::plist_ext::read_plist_preserving_format(&info_plist)
        .with_context(|| {
            format!(
                "reading CFBundleIdentifier from {} (pass --bundle-id to override)",
                info_plist.display()
            )
        })?;
    let bid = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{} is missing CFBundleIdentifier (pass --bundle-id to override)",
                info_plist.display()
            )
        })?;
    Ok(bid.to_string())
}

/// `<stem>.inner.png` next to `out`: where `--duo-both` writes the iPhone Duo inner display.
pub fn derive_duo_inner_screenshot_path(out: &Path) -> PathBuf {
    let parent = out.parent().unwrap_or_else(|| Path::new(""));
    let stem = out
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("shot");
    if parent.as_os_str().is_empty() {
        PathBuf::from(format!("{stem}.inner.png"))
    } else {
        parent.join(format!("{stem}.inner.png"))
    }
}

/// Settle wait for a plain screenshot.
pub const SCREENSHOT_SETTLE_MS: u64 = 1500;
/// Settle wait after `--launch`: the app's first drawn frame plus content that loads after it.
/// An upper bound; the capture returns as soon as the app's screen is stable.
pub const LAUNCH_SCREENSHOT_SETTLE_MS: u64 = 10_000;

/// Build the final app launch arguments, prepending Apple's `-AppleLanguages` and `-AppleLocale`
/// flags when `--locale <LOCALE>` (e.g. `zh_CN`, `en_US`, `ja_JP`) is specified.
pub fn build_effective_launch_args(locale: Option<&str>, launch_args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(launch_args.len() + 4);
    if let Some(raw) = locale.map(str::trim).filter(|s| !s.is_empty()) {
        let lang = raw.replace('_', "-");
        out.push("-AppleLanguages".to_string());
        out.push(format!("({lang})"));
        out.push("-AppleLocale".to_string());
        out.push(raw.to_string());
    }
    out.extend(launch_args.iter().cloned());
    out
}

pub(super) const SPRINGBOARD_LABELS: &[&str] = &[
    "calendar",
    "photos",
    "settings",
    "safari",
    "reminders",
    "contacts",
    "files",
    "maps",
    "shortcuts",
    "app store",
    "news",
    "fitness",
    "watch",
    "health",
    "wallet",
    "messages",
    "camera",
    "clock",
    "passwords",
    "tips",
    "freeform",
    "journal",
    "spotlight",
    "dock",
    "设置",
    "照片",
    "信息",
    "文件",
    "提醒事项",
    "健身",
    "时钟",
    "日历",
    "通讯录",
    "地图",
    "钱包",
    "健康",
    "快捷指令",
    "相机",
    // zh-Hant
    "設定",
    "訊息",
    "檔案",
    "時鐘",
    "行事曆",
    "聯絡人",
    "地圖",
    "錢包",
    "捷徑",
    "提醒事項",
    "相機",
    // ja
    "写真",
    "メッセージ",
    "ファイル",
    "リマインダー",
    "フィットネス",
    "時計",
    "カレンダー",
    "連絡先",
    "マップ",
    "ウォレット",
    "ヘルスケア",
    "ショートカット",
    "カメラ",
    // de
    "einstellungen",
    "fotos",
    "nachrichten",
    "dateien",
    "erinnerungen",
    "uhr",
    "kalender",
    "kontakte",
    "karten",
    "kurzbefehle",
    "kamera",
];

/// Returns `true` when `snap` clearly represents the iOS SpringBoard Home Screen rather than a
/// foreground application (preventing a failed Home press from poisoning `LaunchBaseline` with
/// the already-foreground app's frame and AX tree).
pub(crate) fn looks_like_springboard_home_screen(snap: &crate::tree::UiTreeSnapshot) -> bool {
    is_springboard_ax_root(snap)
}

/// Returns `true` when `snap` represents a live, non-SpringBoard app accessibility tree with at
/// least one real UI element (distinguishing rendered app UI from SpringBoard Home Screen and
/// static `UILaunchScreen` snapshots that expose only an empty application shell or SpringBoard).
pub fn is_app_ui_ready_tree(
    snap: &crate::tree::UiTreeSnapshot,
    baseline_springboard: Option<&crate::tree::UiTreeSnapshot>,
) -> bool {
    if snap.elements.is_empty() {
        return false;
    }
    // Reject SpringBoard Home Screen across all locales via the canonical SpringBoard detector.
    if is_springboard_ax_root(snap) {
        return false;
    }

    let sig =
        |s: &crate::tree::UiTreeSnapshot| -> std::collections::BTreeSet<(String, String, String)> {
            s.elements
                .iter()
                .filter(|el| {
                    !el.label.trim().is_empty()
                        || !el.identifier.trim().is_empty()
                        || !el.value.trim().is_empty()
                })
                .map(|el| {
                    (
                        el.role.clone(),
                        el.label.trim().to_string(),
                        el.identifier.trim().to_string(),
                    )
                })
                .collect()
        };
    if let Some(base) = baseline_springboard {
        let base_sig = sig(base);
        if !base_sig.is_empty() && sig(snap) == base_sig {
            return false;
        }
    }

    snap.elements.iter().any(|el| {
        let role_low = el.role.to_ascii_lowercase();
        if matches!(
            role_low.as_str(),
            "application"
                | "window"
                | "group"
                | "scrollview"
                | "other"
                | "layoutarea"
                | "generic"
                | ""
        ) {
            return false;
        }
        if role_low.contains("statusbar")
            || el.identifier.to_ascii_lowercase().contains("statusbar")
        {
            return false;
        }
        // Ignore status bar clock/carrier text sitting in the top 52pt band unless interactive.
        if !el.is_interactive_control()
            && role_low == "statictext"
            && el.height > 0.0
            && (el.y + el.height) <= 52.0
        {
            return false;
        }
        el.is_interactive_control()
            || !el.label.trim().is_empty()
            || !el.value.trim().is_empty()
            || !el.identifier.trim().is_empty()
            || matches!(
                role_low.as_str(),
                "statictext"
                    | "heading"
                    | "image"
                    | "navigationbar"
                    | "tabbar"
                    | "toolbar"
                    | "webarea"
                    | "table"
                    | "collectionview"
                    | "list"
            )
    })
}

fn wait_for_launch_ui_ready(
    udid: &str,
    display: Option<SimDisplayTarget>,
    baseline_springboard: Option<&crate::tree::UiTreeSnapshot>,
    budget_ms: u64,
) -> Option<u64> {
    if budget_ms == 0
        || (!crate::tree::native_sim_ax_available() && crate::tree::discover_axe_binary().is_none())
    {
        return None;
    }
    let t0 = Instant::now();
    let deadline = Duration::from_millis(budget_ms);
    loop {
        if let Ok(snap) = crate::capture_ui_tree_for_display(udid, display)
            && is_app_ui_ready_tree(&snap, baseline_springboard)
        {
            return Some(t0.elapsed().as_millis() as u64);
        }
        if t0.elapsed() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(200));
    }
}

/// The screen before an app launch: the Home Screen frame (so `differ_from_first` can tell the
/// app's frames from it) and, when asked, the pre-launch accessibility tree to exclude (either
/// SpringBoard or the prior foreground app if Home did not reach SpringBoard, so launching a
/// different app cannot falsely pass AX readiness on the unchanged prior app).
#[derive(Default)]
pub struct LaunchBaseline {
    /// Home Screen frame, kept in the capture source it was taken with so the post-launch settle
    /// never compares a native `IOSurface` frame against a `simctl` PNG. Only retained when
    /// SpringBoard was confirmed (or `axe` is absent after native DTUHID Home succeeded).
    pub(super) reference: Option<SourcedFrame>,
    /// Pre-launch AX tree excluded by `wait_for_launch_ui_ready` (confirmed SpringBoard tree, or
    /// the prior foreground app's tree when Home failed to reach SpringBoard).
    pub(super) excluded_tree: Option<crate::tree::UiTreeSnapshot>,
    pub(super) ios: bool,
}

impl LaunchBaseline {
    /// Empty iOS launch baseline (no pixel reference or excluded tree, but enables post-launch
    /// AX readiness polling in [`wait_for_launched_app`]).
    pub fn ios_empty() -> Self {
        Self {
            reference: None,
            excluded_tree: None,
            ios: true,
        }
    }
}

/// Build a `LaunchBaseline` from a settled post-Home frame and optional accessibility tree.
///
/// - When `captured_tree` confirms SpringBoard, keeps BOTH `reference` and `excluded_tree`.
/// - When `captured_tree` shows a non-SpringBoard prior app still foreground, drops `reference`
///   (so relaunching the same app never compares against its own stale frame) while retaining the
///   prior app's tree in `excluded_tree` (so launching a different app rejects the unchanged prior
///   app in `wait_for_launch_ui_ready`).
/// - When `captured_tree` is `None` and `axe` is absent, keeps `reference` from native DTUHID Home.
/// - When `captured_tree` is `None` despite `axe` being installed, drops both so we never rely on
///   an unverified baseline frame.
pub(super) fn finalize_launch_baseline(
    reference: Option<SourcedFrame>,
    captured_tree: Option<crate::tree::UiTreeSnapshot>,
    axe_available: bool,
    with_tree: bool,
) -> LaunchBaseline {
    match captured_tree {
        Some(tree) => {
            if looks_like_springboard_home_screen(&tree) {
                LaunchBaseline {
                    reference,
                    excluded_tree: with_tree.then_some(tree),
                    ios: true,
                }
            } else {
                LaunchBaseline {
                    reference: None,
                    excluded_tree: with_tree.then_some(tree),
                    ios: true,
                }
            }
        }
        None if !axe_available => LaunchBaseline {
            reference,
            excluded_tree: None,
            ios: true,
        },
        None => LaunchBaseline {
            reference: None,
            excluded_tree: None,
            ios: true,
        },
    }
}

/// Returns to the Home Screen and records it. Launching over another app leaves a "◀ <previous
/// app>" back link in the status bar, so iOS launches start from Home. Uses native DTUHID Home
/// button (no `axe` required) and verifies via AX when available that SpringBoard actually came
/// to the foreground before keeping the frame baseline. Other platforms get an empty baseline.
pub fn capture_launch_baseline(
    udid: &str,
    display: Option<SimDisplayTarget>,
    ios: bool,
    with_tree: bool,
) -> Result<LaunchBaseline> {
    if !ios {
        return Ok(LaunchBaseline::default());
    }
    let ax_available =
        crate::tree::native_sim_ax_available() || crate::tree::discover_axe_binary().is_some();
    if let Err(err) = crate::sim_press_button_no_settle(udid, "home") {
        if !crate::daemon::should_fallback_to_axe(&err) {
            eprintln!(
                "xcloom: warning: pre-launch Home press failed after partial delivery on {udid}: {err}"
            );
        }
        // Home failed: drop pixel reference, but still capture the current foreground tree so
        // `wait_for_launch_ui_ready` rejects an unchanged prior app when launching another app.
        let pre_launch_tree = if ax_available && with_tree {
            crate::capture_ui_tree_for_display(udid, display).ok()
        } else {
            None
        };
        return Ok(LaunchBaseline {
            reference: None,
            excluded_tree: pre_launch_tree,
            ios: true,
        });
    }
    let (_, reference) = wait_for_screen_settle_internal(
        udid,
        display,
        ACTION_SETTLE_QUIET_MS,
        1500,
        SettleGate::AnyFrame,
        None,
        SettlePolicy::AllowAnimatedFallback,
        false,
    )?;
    let captured_tree = if ax_available {
        match crate::capture_ui_tree_for_display(udid, display) {
            Ok(tree) => Some(tree),
            Err(_) => {
                thread::sleep(Duration::from_millis(150));
                crate::capture_ui_tree_for_display(udid, display).ok()
            }
        }
    } else {
        None
    };
    Ok(finalize_launch_baseline(
        reference,
        captured_tree,
        ax_available,
        with_tree,
    ))
}

/// How to wait after an app launch ([`wait_for_launched_app`]).
pub struct LaunchWait<'a> {
    pub udid: &'a str,
    pub display: Option<SimDisplayTarget>,
    /// Upper bound on the whole wait, counted from `launch_t0`.
    pub settle_ms: u64,
    pub launch_t0: Instant,
    pub baseline: LaunchBaseline,
    /// Wait for this selector instead of the app's first accessibility tree.
    pub wait_for: Option<&'a str>,
    pub min_wait_ms: Option<u64>,
}

/// Result of [`wait_for_launched_app`].
pub struct LaunchedApp {
    pub ui_ready_ms: Option<u64>,
    /// The last frame; `content_drawn` is `false` when it is blank, the launch screen, or the
    /// screen from before the launch.
    pub shot: ScreenSettle,
}

/// Whether `wait_for_launched_app`'s pixel-settle phase should require frames to differ from the
/// initial reference frame.
///
/// - When `has_baseline_reference` is `true`, `first` is the pre-launch Home Screen frame, so
///   `differ_from_first` must stay `true` to prevent settling on SpringBoard before the app draws.
/// - Without a pre-launch pixel baseline, only relax `differ_from_first` when the launched app's
///   UI was positively confirmed via either `--wait-for` or an AX transition away from a captured
///   pre-launch tree (`has_excluded_tree`). When AX failed during baseline capture or never
///   reached ready state (such as a static branded `UILaunchScreen`), keep `differ_from_first = true`.
pub(crate) fn launch_settle_differ_from_first(
    has_baseline_reference: bool,
    has_excluded_tree: bool,
    used_explicit_wait_for: bool,
    ui_ready_ms: Option<u64>,
) -> bool {
    if has_baseline_reference {
        return true;
    }
    !(ui_ready_ms.is_some() && (used_explicit_wait_for || has_excluded_tree))
}

/// The one wait after an app launch, used by `sim screenshot --launch/--install` and
/// `run --smoke`: the app's accessibility tree (or `wait_for`) for up to 60% of the budget (at
/// most 8 s), so a static branded launch screen is not taken for the app, then frames until the
/// app's own content holds still for [`LAUNCH_SETTLE_QUIET_MS`].
pub fn wait_for_launched_app(w: &LaunchWait<'_>) -> Result<LaunchedApp> {
    let mut ui_ready_ms = None;
    if let Some(selector) = w.wait_for {
        crate::sim_wait_for_selector_on_display(w.udid, w.display, selector, w.settle_ms)?;
        ui_ready_ms = Some(w.launch_t0.elapsed().as_millis() as u64);
    } else if w.baseline.ios {
        let ax_budget_ms = (w.settle_ms.saturating_mul(6) / 10).min(8000);
        ui_ready_ms = wait_for_launch_ui_ready(
            w.udid,
            w.display,
            w.baseline.excluded_tree.as_ref(),
            ax_budget_ms,
        );
    }
    if let Some(min_ms) = w.min_wait_ms {
        let min_dur = Duration::from_millis(min_ms);
        let elapsed = w.launch_t0.elapsed();
        if elapsed < min_dur {
            thread::sleep(min_dur - elapsed);
        }
    }
    let remaining_ms = w
        .settle_ms
        .saturating_sub(w.launch_t0.elapsed().as_millis() as u64)
        .max(LAUNCH_SETTLE_QUIET_MS.saturating_add(600));
    let differ_from_first = launch_settle_differ_from_first(
        w.baseline.reference.is_some(),
        w.baseline.excluded_tree.is_some(),
        w.wait_for.is_some(),
        ui_ready_ms,
    );
    let (shot, _) = wait_for_screen_settle_internal(
        w.udid,
        w.display,
        LAUNCH_SETTLE_QUIET_MS,
        remaining_ms,
        SettleGate::AppContent { differ_from_first },
        w.baseline.reference.clone(),
        SettlePolicy::AllowAnimatedFallback,
        true,
    )?;
    Ok(LaunchedApp { ui_ready_ms, shot })
}
