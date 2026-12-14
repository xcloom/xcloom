use super::*;
use crate::display::SimDisplayTarget;
use crate::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use xcloom_test_support::PlistWriteNoSyncExt;

const W: u32 = 60;
const H: u32 = 130;

/// A `W x H` frame filled with `bg`, a white status-bar strip in the top 5% of rows, and, when
/// `stripes` is set, horizontal bars of `fg` every `stripes` rows through the middle.
fn frame(bg: [u8; 3], fg: [u8; 3], stripes: Option<u32>) -> Vec<u8> {
    frame_with(bg, fg, stripes, |x, y| y < H / 20 && x % 3 == 0)
}

fn frame_with(
    bg: [u8; 3],
    fg: [u8; 3],
    stripes: Option<u32>,
    status: impl Fn(u32, u32) -> bool,
) -> Vec<u8> {
    let mut pixels = Vec::with_capacity((W * H * 4) as usize);
    for y in 0..H {
        for x in 0..W {
            let status_bar = status(x, y);
            let bar = stripes.is_some_and(|n| y > H / 5 && y < H * 4 / 5 && (y / n) % 2 == 0);
            let c = if status_bar {
                [255, 255, 255]
            } else if bar {
                fg
            } else {
                bg
            };
            pixels.extend_from_slice(&[c[0], c[1], c[2], 255]);
        }
    }
    encode_png_rgba(&RgbaImage {
        width: W,
        height: H,
        pixels,
    })
    .unwrap()
}

fn launch_screen() -> Vec<u8> {
    frame([0, 0, 0], [0, 0, 0], None)
}

fn home_screen() -> Vec<u8> {
    frame([20, 40, 90], [200, 200, 220], Some(7))
}

fn app_screen() -> Vec<u8> {
    frame([14, 16, 20], [240, 240, 240], Some(4))
}

fn ms(t0: Instant, n: u64) -> Instant {
    t0 + Duration::from_millis(n)
}

const LAUNCH_GATE: SettleGate = SettleGate::AppContent {
    differ_from_first: true,
};

#[test]
fn launch_screen_with_status_bar_counts_as_blank_and_app_content_does_not() {
    assert!(is_near_uniform_frame(&launch_screen()));
    assert!(is_near_uniform_frame(&frame(
        [250, 250, 250],
        [0, 0, 0],
        None
    )));
    assert!(!is_near_uniform_frame(&app_screen()));
    assert!(!is_near_uniform_frame(&home_screen()));
    assert!(is_near_uniform_frame(b"not a png"));
    // iPhone Duo folded cover: time and Wi-Fi glyphs (about a quarter of the pixels lit) in a
    // small block at 13-22% height on the right, inside the checked band. Measured share on the
    // real frame: 0.9975.
    let duo_cover_launch = frame_with([0, 0, 0], [0, 0, 0], None, |x, y| {
        (H * 13 / 100..H * 22 / 100).contains(&y)
            && (W * 85 / 100..W * 95 / 100).contains(&x)
            && (x + y) % 4 == 0
    });
    assert!(is_near_uniform_frame(&duo_cover_launch));
}

#[test]
fn any_frame_gate_settles_on_two_matching_launch_frames() {
    let t0 = Instant::now();
    let mut t = SettleTracker::new(SettleGate::AnyFrame, Duration::from_millis(120));
    assert!(!t.push(launch_screen(), t0));
    assert!(t.push(launch_screen(), ms(t0, 130)));
    assert!(t.finish(t0, true).unwrap().content_drawn);
}

#[test]
fn launch_gate_skips_the_launch_screen_and_settles_on_app_content() {
    let t0 = Instant::now();
    let quiet = Duration::from_millis(LAUNCH_SETTLE_QUIET_MS);
    let mut t = SettleTracker::new(LAUNCH_GATE, quiet);
    assert!(!t.push(home_screen(), t0));
    for i in 1..=10 {
        assert!(
            !t.push(launch_screen(), ms(t0, i * 300)),
            "launch screen frame {i} settled"
        );
    }
    assert!(!t.content_drawn);
    assert!(!t.push(app_screen(), ms(t0, 3300)));
    assert!(!t.push(app_screen(), ms(t0, 3600)));
    assert!(t.push(app_screen(), ms(t0, 4200)));
    let s = t.finish(t0, true).unwrap();
    assert!(s.content_drawn);
    assert_eq!(s.settle_mode, ScreenSettleMode::PixelQuiet);
    assert_eq!(s.png, app_screen());
}

#[test]
fn launch_gate_never_settles_when_the_screen_keeps_showing_the_first_frame() {
    let t0 = Instant::now();
    let mut t = SettleTracker::new(LAUNCH_GATE, Duration::from_millis(120));
    for i in 0..20 {
        assert!(!t.push(home_screen(), ms(t0, i * 200)));
    }
    let s = t.finish(t0, false).unwrap();
    assert!(!s.settled);
    assert!(!s.content_drawn);
    assert_eq!(s.settle_mode, ScreenSettleMode::TimedOut);
}

#[test]
fn launch_gate_restarts_the_quiet_window_when_content_changes() {
    let t0 = Instant::now();
    let mut t = SettleTracker::new(LAUNCH_GATE, Duration::from_millis(800));
    t.push(launch_screen(), t0);
    assert!(!t.push(home_screen(), ms(t0, 300)));
    assert!(!t.push(home_screen(), ms(t0, 900)));
    assert!(!t.push(app_screen(), ms(t0, 1200)));
    assert!(!t.push(app_screen(), ms(t0, 1900)));
    assert!(t.push(app_screen(), ms(t0, 2000)));
}

#[test]
fn inner_display_gate_accepts_content_already_on_screen() {
    let t0 = Instant::now();
    let gate = SettleGate::AppContent {
        differ_from_first: false,
    };
    let mut t = SettleTracker::new(gate, Duration::from_millis(120));
    assert!(!t.push(app_screen(), t0));
    assert!(t.push(app_screen(), ms(t0, 130)));
}

fn report(content_drawn: bool) -> SimScreenshotReport {
    SimScreenshotReport {
        udid: "U".into(),
        path: PathBuf::from("out/shot.png"),
        bytes: 10,
        display: None,
        duo_both: false,
        auto_unfold: false,
        settle_ms: 5000,
        inner_path: None,
        inner_bytes: None,
        installed: None,
        launched: Some("com.example.sample.ios".into()),
        status_bar_overridden: false,
        ui: None,
        ui_restored: None,
        status_bar_restored: false,
        warnings: Vec::new(),
        ui_ready_ms: None,
        settled_ms: 5000,
        settled: content_drawn,
        content_drawn,
        settle_mode: None,
        inner_settle_mode: None,
    }
}

#[test]
fn launch_failure_names_the_bundle_budget_and_written_file() {
    assert_eq!(report(true).launch_failure(), None);
    let msg = report(false).launch_failure().unwrap();
    assert!(msg.contains("com.example.sample.ios drew no content within 5000 ms"));
    assert!(msg.contains("out/shot.png"));
    // A plain capture (no launch) of a blank frame fails too.
    let plain = SimScreenshotReport {
        launched: None,
        ..report(false)
    };
    let msg = plain.launch_failure().unwrap();
    assert!(
        msg.contains("out/shot.png is blank") && msg.contains("99.5%"),
        "{msg}"
    );
}

/// A white launch screen: black status-bar glyphs in the top 5% of rows and a dark home
/// indicator in the bottom 3%, both outside the checked band.
fn white_launch_screen() -> Vec<u8> {
    frame_with([255, 255, 255], [0, 0, 0], None, |x, y| {
        (y < H / 20 && x % 3 == 0) || (y > H * 97 / 100 && (W / 3..W * 2 / 3).contains(&x))
    })
}

#[test]
fn content_drawn_describes_the_returned_frame_not_an_earlier_one() {
    assert!(is_near_uniform_frame(&white_launch_screen()));
    let t0 = Instant::now();
    let quiet = Duration::from_millis(120);
    // The app drew once, then the screen went blank before the wait ended.
    let mut t = SettleTracker::new(LAUNCH_GATE, quiet);
    t.push(home_screen(), t0);
    t.push(app_screen(), ms(t0, 100));
    for i in 2..6 {
        assert!(!t.push(white_launch_screen(), ms(t0, i * 100)));
    }
    let s = t.finish(t0, false).unwrap();
    assert!(!s.content_drawn);
    assert_eq!(s.png, white_launch_screen());

    // The loop settled on app content but the final PNG written to the file is blank.
    let mut t = SettleTracker::new(LAUNCH_GATE, quiet);
    t.push(home_screen(), t0);
    t.push(app_screen(), ms(t0, 100));
    assert!(t.push(app_screen(), ms(t0, 300)));
    let s = t
        .finish_with_final_png(t0, true, white_launch_screen())
        .unwrap();
    assert!(!s.content_drawn);
    let mut t = SettleTracker::new(LAUNCH_GATE, quiet);
    t.push(home_screen(), t0);
    t.push(app_screen(), ms(t0, 100));
    assert!(t.push(app_screen(), ms(t0, 300)));
    assert!(
        t.finish_with_final_png(t0, true, app_screen())
            .unwrap()
            .content_drawn
    );
}

#[test]
fn pre_seeded_home_reference_allows_immediate_settle_on_ready_app_and_rejects_home() {
    let t0 = Instant::now();
    let quiet = Duration::from_millis(800);
    // App already drew its real screen by the time AX UI readiness returned: pre-seeding `first`
    // with the pre-launch Home Screen allows consecutive identical app frames to settle cleanly.
    let mut t = SettleTracker::with_initial_reference(LAUNCH_GATE, quiet, Some(home_screen()));
    assert!(!t.push(app_screen(), t0));
    assert!(t.push(app_screen(), ms(t0, 850)));
    let s = t.finish(t0, true).unwrap();
    assert!(s.settled && s.content_drawn);

    // If the app crashed back to Home Screen, frames match the pre-launch reference and are rejected.
    let mut crashed =
        SettleTracker::with_initial_reference(LAUNCH_GATE, quiet, Some(home_screen()));
    for i in 0..8 {
        assert!(!crashed.push(home_screen(), ms(t0, i * 200)));
    }
    let cs = crashed.finish(t0, false).unwrap();
    assert!(!cs.settled && !cs.content_drawn);
}

#[test]
fn build_effective_launch_args_prepends_apple_locale_flags() {
    let empty = build_effective_launch_args(None, &["-tab".into(), "home".into()]);
    assert_eq!(empty, vec!["-tab", "home"]);

    let zh = build_effective_launch_args(Some("zh_CN"), &["-demo".into()]);
    assert_eq!(
        zh,
        vec![
            "-AppleLanguages",
            "(zh-CN)",
            "-AppleLocale",
            "zh_CN",
            "-demo"
        ]
    );
}

#[test]
fn is_app_ui_ready_tree_distinguishes_springboard_and_shell_from_live_app_ui() {
    use crate::tree::{UiElementNode, UiTreeSnapshot};

    let mk = |role: &str, label: &str, id: &str, y: f64| UiElementNode {
        ref_id: "e1".into(),
        role: role.into(),
        identifier: id.into(),
        label: label.into(),
        value: String::new(),
        enabled: true,
        focused: false,
        selected: false,
        x: 0.0,
        y,
        width: 100.0,
        height: 40.0,
        depth: 1,
    };
    let snap = |els: Vec<UiElementNode>| UiTreeSnapshot {
        udid: "U".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: els.len(),
        elements: els,
    };

    // Empty or bare Application/Window shell (typical during static LaunchScreen) is NOT ready.
    assert!(!is_app_ui_ready_tree(&snap(vec![]), None));
    assert!(!is_app_ui_ready_tree(
        &snap(vec![
            mk("Application", "MyApp", "", 0.0),
            mk("Window", "", "", 0.0),
            mk("StaticText", "9:41", "", 10.0),
        ]),
        None
    ));

    // SpringBoard Home Screen is NOT ready.
    let sb = snap(vec![
        mk("Application", "SpringBoard", "", 0.0),
        mk("Icon", "Calendar", "", 120.0),
        mk("Icon", "Photos", "", 120.0),
    ]);
    assert!(!is_app_ui_ready_tree(&sb, None));
    assert!(!is_app_ui_ready_tree(
        &snap(vec![
            mk("Icon", "Settings", "", 120.0),
            mk("Icon", "Safari", "", 220.0),
            mk("Group", "", "Dock", 760.0),
        ]),
        Some(&sb)
    ));

    // Rendered app UI with real controls/text IS ready.
    let live_app = snap(vec![
        mk("Application", "Slabdrop", "", 0.0),
        mk("NavigationBar", "Drops", "", 60.0),
        mk("Button", "New Drop", "new_drop_btn", 740.0),
    ]);
    assert!(is_app_ui_ready_tree(&live_app, Some(&sb)));
}

/// Build an app screen PNG with a localized animated rectangle `(rx0..rx1, ry0..ry1)` painted with
/// phase-dependent color while the rest of the static chrome stays identical.
fn frame_with_animated_box(rx0: u32, ry0: u32, rx1: u32, ry1: u32, phase: u8) -> Vec<u8> {
    let mut pixels = Vec::with_capacity((W * H * 4) as usize);
    for y in 0..H {
        for x in 0..W {
            let c = if (rx0..rx1).contains(&x) && (ry0..ry1).contains(&y) {
                [
                    phase.wrapping_mul(37).wrapping_add(40),
                    phase.wrapping_mul(73).wrapping_add(80),
                    phase.wrapping_mul(113).wrapping_add(120),
                ]
            } else if y < H / 20 && x % 3 == 0 {
                [255, 255, 255]
            } else if y > H / 5 && y < H * 4 / 5 && (y / 4) % 2 == 0 {
                [230, 230, 235]
            } else {
                [18, 22, 30]
            };
            pixels.extend_from_slice(&[c[0], c[1], c[2], 255]);
        }
    }
    encode_png_rgba(&RgbaImage {
        width: W,
        height: H,
        pixels,
    })
    .unwrap()
}

/// Build a full-screen animated frame (simulating a 3D Metal canvas / shader shimmer across the
/// entire viewport) whose every pixel shifts smoothly with `phase`.
fn fullscreen_metal_shimmer_frame(phase: u8) -> Vec<u8> {
    let mut pixels = Vec::with_capacity((W * H * 4) as usize);
    for y in 0..H {
        for x in 0..W {
            let r = ((x.wrapping_mul(3) + y + u32::from(phase) * 19) % 255) as u8;
            let g = ((y.wrapping_mul(2) + u32::from(phase) * 29) % 255) as u8;
            let b = ((x + y.wrapping_mul(4) + u32::from(phase) * 41) % 255) as u8;
            pixels.extend_from_slice(&[r, g, b, 255]);
        }
    }
    encode_png_rgba(&RgbaImage {
        width: W,
        height: H,
        pixels,
    })
    .unwrap()
}

/// Build a frame representing a full-screen horizontal push transition or vertical list scroll at
/// `offset` pixels.
fn scrolling_list_frame(scroll_y: u32) -> Vec<u8> {
    let mut pixels = Vec::with_capacity((W * H * 4) as usize);
    for y in 0..H {
        for _x in 0..W {
            let c = if y < H / 12 {
                [245, 245, 250]
            } else {
                let row_idx = (y + scroll_y) / 9;
                if row_idx.is_multiple_of(2) {
                    [28, 36, 52]
                } else {
                    [210, 220, 235]
                }
            };
            pixels.extend_from_slice(&[c[0], c[1], c[2], 255]);
        }
    }
    encode_png_rgba(&RgbaImage {
        width: W,
        height: H,
        pixels,
    })
    .unwrap()
}

#[test]
fn static_app_settles_via_pixel_quiet_with_zero_ax_probes() {
    let t0 = Instant::now();
    let mut t = SettleTracker::with_policy(
        SettleGate::AnyFrame,
        Duration::from_millis(120),
        None,
        SettlePolicy::AllowAnimatedFallback,
        true,
    );
    assert!(!t.push(app_screen(), t0));
    assert!(!t.needs_layout_probe(t0, Duration::from_secs(2)));
    assert!(t.push(app_screen(), ms(t0, 120)));
    assert!(!t.needs_layout_probe(ms(t0, 120), Duration::from_secs(2)));
    let res = t.finish(t0, true).unwrap();
    assert!(res.settled);
    assert!(res.content_drawn);
    assert_eq!(res.settle_mode, ScreenSettleMode::PixelQuiet);
}

#[test]
fn blank_launch_screen_never_triggers_animated_or_layout_settle() {
    let t0 = Instant::now();
    let mut t = SettleTracker::with_policy(
        LAUNCH_GATE,
        Duration::from_millis(120),
        None,
        SettlePolicy::AllowAnimatedFallback,
        true,
    );
    assert!(!t.push(home_screen(), t0));
    for i in 1..=12 {
        let now = ms(t0, i * 150);
        assert!(!t.push(launch_screen(), now));
        assert!(
            !t.needs_layout_probe(now, Duration::from_secs(4)),
            "blank launch screen must never request AX layout settle"
        );
    }
    let res = t.finish(t0, false).unwrap();
    assert!(!res.settled);
    assert!(!res.content_drawn);
    assert_eq!(res.settle_mode, ScreenSettleMode::TimedOut);
}

#[test]
fn slide_transition_scrolling_list_and_moving_toast_never_settle_early() {
    let t0 = Instant::now();

    // 1. Vertical scrolling list shifting rows across >80% of viewport every frame.
    let mut scroll_tracker = SettleTracker::new(
        SettleGate::AnyFrame,
        Duration::from_millis(SWIPE_SETTLE_QUIET_MS),
    );
    for step in 0..8u64 {
        assert!(
            !scroll_tracker.push(scrolling_list_frame((step as u32) * 3), ms(t0, step * 120)),
            "scrolling list falsely settled at step {step}"
        );
    }
    assert_eq!(
        scroll_tracker.finish(t0, false).unwrap().settle_mode,
        ScreenSettleMode::TimedOut
    );

    // 2. Narrow sliding banner (<15% of screen) moving downward into NEW rows each frame:
    // the dirty-cell envelope expands each frame, resetting the stability timer until motion stops.
    let mut toast_tracker = SettleTracker::new(SettleGate::AnyFrame, Duration::from_millis(120));
    for step in 0..8u64 {
        let y0 = 15 + (step as u32) * 11;
        let frame = frame_with_animated_box(10, y0, 50, y0 + 10, 1);
        assert!(
            !toast_tracker.push(frame, ms(t0, step * 120)),
            "moving toast banner falsely settled at step {step}"
        );
    }
    // Once the toast stops at its final position, static frames settle via PixelQuiet.
    let final_toast = frame_with_animated_box(10, 92, 50, 102, 1);
    assert!(toast_tracker.push(final_toast, ms(t0, 960)));
    assert_eq!(
        toast_tracker.finish(t0, true).unwrap().settle_mode,
        ScreenSettleMode::PixelQuiet
    );
}

#[test]
fn localized_spinner_and_blinking_cursor_settle_via_steady_animation() {
    let t0 = Instant::now();

    // 1. Continuous localized spinner (~14% of screen) on static chrome waits for the 600ms
    // post-transition floor on taps (preventing premature settle during 350-500ms UIKit fades),
    // then settles cleanly via SteadyAnimation with zero AX probes.
    let mut spinner = SettleTracker::with_policy(
        SettleGate::AnyFrame,
        Duration::from_millis(120),
        None,
        SettlePolicy::AllowAnimatedFallback,
        true,
    );
    for step in 0..5u64 {
        let now = ms(t0, step * 120);
        assert!(
            !spinner.push(frame_with_animated_box(20, 45, 40, 75, step as u8), now),
            "must not settle before 600ms tap post-transition floor at {step}"
        );
        assert!(!spinner.needs_layout_probe(now, Duration::from_secs(2)));
    }
    assert!(spinner.push(frame_with_animated_box(20, 45, 40, 75, 5), ms(t0, 600)));
    let res = spinner.finish(t0, true).unwrap();
    assert!(res.settled);
    assert_eq!(res.settle_mode, ScreenSettleMode::SteadyAnimation);

    // 2. Periodic blinking cursor/badge during an 800ms launch quiet window (alternating quiet
    // and dirty pairs in the same small region) waits past the 1,100ms launch post-content floor
    // and settles via SteadyAnimation instead of timing out.
    let mut blink = SettleTracker::with_initial_reference(
        LAUNCH_GATE,
        Duration::from_millis(LAUNCH_SETTLE_QUIET_MS),
        Some(home_screen()),
    );
    let cursor_on = frame_with_animated_box(25, 50, 35, 65, 1);
    let cursor_off = frame_with_animated_box(25, 50, 35, 65, 2);
    let seq = [
        (&cursor_on, 0),
        (&cursor_off, 120),
        (&cursor_off, 240),
        (&cursor_on, 360),
        (&cursor_on, 480),
        (&cursor_off, 600),
        (&cursor_off, 720),
        (&cursor_on, 840),
        (&cursor_on, 960),
        (&cursor_off, 1080),
        (&cursor_off, 1200),
    ];
    let mut settled_at = None;
    for (img, at_ms) in seq {
        if blink.push(img.clone(), ms(t0, at_ms)) {
            settled_at = Some(at_ms);
            break;
        }
    }
    assert_eq!(settled_at, Some(1200));
    let blink_res = blink.finish(t0, true).unwrap();
    assert!(blink_res.settled);
    assert!(blink_res.content_drawn);
    assert_eq!(blink_res.settle_mode, ScreenSettleMode::SteadyAnimation);
}

#[test]
fn fullscreen_metal_shimmer_settles_on_stable_ax_layout_and_waits_when_layout_moves() {
    use crate::tree::{UiElementNode, UiTreeSnapshot};

    let make_snap = |btn_y: f64, btn_enabled: bool, clock_label: &str| UiTreeSnapshot {
        udid: "SCAMP-UDID".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 3,
        elements: vec![
            UiElementNode {
                ref_id: "e1".into(),
                role: "Application".into(),
                identifier: "com.example.scamp".into(),
                label: "Scamp".into(),
                value: String::new(),
                enabled: true,
                focused: false,
                selected: false,
                x: 0.0,
                y: 0.0,
                width: 393.0,
                height: 852.0,
                depth: 0,
            },
            UiElementNode {
                ref_id: "e2".into(),
                role: "StaticText".into(),
                identifier: "session.timer".into(),
                label: clock_label.into(),
                value: clock_label.into(),
                enabled: true,
                focused: false,
                selected: false,
                x: 20.0,
                y: 90.0,
                width: 120.0,
                height: 24.0,
                depth: 1,
            },
            UiElementNode {
                ref_id: "e3".into(),
                role: "Button".into(),
                identifier: "play.btn".into(),
                label: "Play".into(),
                value: String::new(),
                enabled: btn_enabled,
                focused: false,
                selected: false,
                x: 40.0,
                y: btn_y,
                width: 313.0,
                height: 52.0,
                depth: 1,
            },
        ],
    };

    let t0 = Instant::now();
    let mut tracker = SettleTracker::with_policy(
        LAUNCH_GATE,
        Duration::from_millis(120),
        Some(home_screen()),
        SettlePolicy::AllowAnimatedFallback,
        true,
    );
    let budget = Duration::from_secs(4);

    // Frame 0: full-screen 3D Metal canvas rendered -> content drawn, not yet settled.
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(0), t0));
    assert!(!tracker.needs_layout_probe(t0, budget));

    // Before the 1,100ms launch post-content floor, AX probing stays silent.
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(1), ms(t0, 600)));
    assert!(!tracker.needs_layout_probe(ms(t0, 600), budget));

    // At 1,100ms (>= launch floor): 100% of pixels shimmer -> AX layout probing engages.
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(2), ms(t0, 1100)));
    assert!(tracker.needs_layout_probe(ms(t0, 1100), budget));

    // Probe 1 at 1,100ms: button still sliding up from y=760 -> anchor set, not settled.
    let outcome_moving = analyze_ax_snapshot(&make_snap(760.0, false, "00:11"), LAUNCH_GATE);
    assert!(!tracker.push_layout_probe(outcome_moving, ms(t0, 1100)));

    // Probe 2 at 1,460ms (>= 360ms post-anchor): button landed at y=700 (still disabled) ->
    // layout changed, MUST keep waiting!
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(3), ms(t0, 1460)));
    assert!(tracker.needs_layout_probe(ms(t0, 1460), budget));
    let outcome_disabled = analyze_ax_snapshot(&make_snap(700.0, false, "00:12"), LAUNCH_GATE);
    assert!(!tracker.push_layout_probe(outcome_disabled, ms(t0, 1460)));

    // Probe 3 at 1,820ms: button flipped enabled=false -> enabled=true (state-only change!) ->
    // AxLayoutSignature detects state transition and resets anchor!
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(4), ms(t0, 1820)));
    assert!(tracker.needs_layout_probe(ms(t0, 1820), budget));
    let outcome_enabled_1 = analyze_ax_snapshot(&make_snap(700.0, true, "00:13"), LAUNCH_GATE);
    assert!(!tracker.push_layout_probe(outcome_enabled_1, ms(t0, 1820)));

    // At 2,000ms (only 180ms after anchor at 1,820ms < 360ms minimum layout hold): rate-limited.
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(5), ms(t0, 2000)));
    assert!(!tracker.needs_layout_probe(ms(t0, 2000), budget));

    // Probe 4 at 2,180ms (>= 360ms after anchor at 1,820ms): button stayed enabled at y=700 while
    // timer digits ticked "00:13" -> "00:14" -> settles cleanly via LayoutStable!
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(6), ms(t0, 2180)));
    assert!(tracker.needs_layout_probe(ms(t0, 2180), budget));
    let outcome_enabled_2 = analyze_ax_snapshot(&make_snap(700.0, true, "00:14"), LAUNCH_GATE);
    assert!(tracker.push_layout_probe(outcome_enabled_2, ms(t0, 2180)));

    let res = tracker.finish(t0, true).unwrap();
    assert!(res.settled);
    assert!(res.content_drawn);
    assert_eq!(res.settle_mode, ScreenSettleMode::LayoutStable);

    // Bare launch-screen shell MUST yield `None` under `AppContent` gate so it never settles.
    let bare_shell = UiTreeSnapshot {
        udid: "SCAMP-UDID".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 1,
        elements: vec![UiElementNode {
            ref_id: "e1".into(),
            role: "Application".into(),
            identifier: "com.example.scamp".into(),
            label: "Scamp".into(),
            value: String::new(),
            enabled: true,
            focused: false,
            selected: false,
            x: 0.0,
            y: 0.0,
            width: 393.0,
            height: 852.0,
            depth: 0,
        }],
    };
    assert!(AxLayoutSignature::from_snapshot(&bare_shell, LAUNCH_GATE).is_none());
}

#[test]
fn decoded_frame_caching_decodes_each_png_once_and_matches_raw_png_diff() {
    let t0 = Instant::now();
    let mut t = SettleTracker::with_initial_reference(
        LAUNCH_GATE,
        Duration::from_millis(800),
        Some(home_screen()),
    );
    // 1 decode for initial reference.
    assert_eq!(t.decode_count(), 1);

    // Push 5 frames (launch, launch, app, app, app) -> total decodes must be strictly 1 + 5 = 6
    // (previously 5 PNG decodes per poll = 25 decodes!).
    assert!(!t.push(launch_screen(), t0));
    assert!(!t.push(launch_screen(), ms(t0, 200)));
    assert!(!t.push(app_screen(), ms(t0, 400)));
    assert!(!t.push(app_screen(), ms(t0, 900)));
    assert!(t.push(app_screen(), ms(t0, 1250)));
    assert_eq!(t.decode_count(), 6, "each PNG must be decoded exactly once");

    // Verify fast cached RGBA diff agrees exactly with `compare_png_bytes(a, b, 3, 0.05, false)`.
    let pairs = [
        (app_screen(), app_screen()),
        (home_screen(), app_screen()),
        (launch_screen(), app_screen()),
        (
            frame_with_animated_box(20, 45, 40, 75, 1),
            frame_with_animated_box(20, 45, 40, 75, 2),
        ),
        (
            fullscreen_metal_shimmer_frame(0),
            fullscreen_metal_shimmer_frame(1),
        ),
    ];
    for (a_png, b_png) in pairs {
        let (raw_diff, _) =
            crate::png_diff::compare_png_bytes(&a_png, &b_png, 3, 0.05, false).unwrap();
        let a_dec = DecodedFrame::from_png(a_png, false);
        let b_dec = DecodedFrame::from_png(b_png, false);
        assert_eq!(a_dec.matches(&b_dec), raw_diff.passed);
    }

    // Verify `compare_rgba_images` rejects truncated pixel buffers cleanly instead of panicking.
    let truncated = RgbaImage {
        width: 10,
        height: 10,
        pixels: vec![0u8; 16],
    };
    let valid = RgbaImage {
        width: 10,
        height: 10,
        pixels: vec![0u8; 400],
    };
    assert!(crate::png_diff::compare_rgba_images(&truncated, &valid, 3, 0.05, false).is_err());

    // Verify `AnyFrame` does not pin `self.first` in memory.
    let mut action_tracker = SettleTracker::new(SettleGate::AnyFrame, Duration::from_millis(120));
    assert!(!action_tracker.push(app_screen(), t0));
    assert!(action_tracker.first.is_none());
}

#[test]
fn adaptive_poll_sleep_scales_down_after_slow_captures_and_never_overshoots_deadline() {
    assert_eq!(
        compute_poll_sleep(Duration::from_millis(20), Duration::from_secs(5)),
        Duration::from_millis(110)
    );
    assert_eq!(
        compute_poll_sleep(Duration::from_millis(200), Duration::from_secs(5)),
        Duration::from_millis(80)
    );
    assert_eq!(
        compute_poll_sleep(Duration::from_millis(20), Duration::from_millis(25)),
        Duration::from_millis(25)
    );
}

#[test]
fn swipe_strict_pixel_quiet_blocks_inset_carousel_deceleration() {
    let t0 = Instant::now();
    // Inset horizontal carousel occupying ~15% of viewport (< 35% cap) decelerating after a swipe.
    // Under StrictPixelQuiet (used by `settle_after_action(..., is_swipe = true)`), NEITHER
    // SteadyAnimation NOR LayoutStable may settle mid-fling!
    let mut tracker = SettleTracker::with_policy(
        SettleGate::AnyFrame,
        Duration::from_millis(SWIPE_SETTLE_QUIET_MS),
        None,
        SettlePolicy::StrictPixelQuiet,
        true,
    );
    for step in 0..16u64 {
        let now = ms(t0, step * 150);
        assert!(
            !tracker.push(frame_with_animated_box(12, 48, 48, 72, step as u8), now),
            "inset carousel falsely settled mid-deceleration at step {step}"
        );
        assert!(
            !tracker.needs_layout_probe(now, Duration::from_secs(3)),
            "StrictPixelQuiet must never request AX layout probes"
        );
    }
    // Once deceleration actually stops and frames match for SWIPE_SETTLE_QUIET_MS (450ms),
    // it settles via PixelQuiet.
    let resting = frame_with_animated_box(12, 48, 48, 72, 99);
    assert!(!tracker.push(resting.clone(), ms(t0, 2400)));
    assert!(!tracker.push(resting.clone(), ms(t0, 2700)));
    assert!(tracker.push(resting, ms(t0, 2900)));
    let res = tracker.finish(t0, true).unwrap();
    assert!(res.settled);
    assert_eq!(res.settle_mode, ScreenSettleMode::PixelQuiet);
}

#[test]
fn launch_blocks_steady_animation_on_dynamic_island_pill_and_loading_indicator() {
    use crate::tree::{UiElementNode, UiTreeSnapshot};

    let t0 = Instant::now();

    // 1. Dynamic Island launch pill animating strictly inside top status-bar band (row < 3 of 24,
    // i.e., y < H * 3 / 24 = 15px on W=60, H=120): MUST NOT settle via SteadyAnimation even well
    // past 1,100ms, waiting instead for PixelQuiet once the pill finishes fading.
    let mut di_tracker = SettleTracker::with_policy(
        LAUNCH_GATE,
        Duration::from_millis(LAUNCH_SETTLE_QUIET_MS),
        Some(home_screen()),
        SettlePolicy::AllowAnimatedFallback,
        true,
    );
    for step in 0..14u64 {
        let now = ms(t0, step * 150);
        assert!(
            !di_tracker.push(frame_with_animated_box(18, 1, 42, 10, step as u8), now),
            "Dynamic Island pill falsely settled at {}ms",
            step * 150
        );
        assert!(!di_tracker.needs_layout_probe(now, Duration::from_secs(4)));
    }
    let settled_frame = frame_with_animated_box(18, 1, 42, 10, 99);
    assert!(!di_tracker.push(settled_frame.clone(), ms(t0, 2100)));
    assert!(di_tracker.push(settled_frame, ms(t0, 2950)));
    assert_eq!(
        di_tracker.finish(t0, true).unwrap().settle_mode,
        ScreenSettleMode::PixelQuiet
    );

    // 2. Active `ActivityIndicator` during launch (`AppContent`): blocks BOTH `LayoutStable` and
    // `SteadyAnimation` until the spinner disappears and real UI loads.
    let make_el = |id: &str, role: &str, label: &str, y: f64| UiElementNode {
        ref_id: id.into(),
        role: role.into(),
        identifier: id.into(),
        label: label.into(),
        value: String::new(),
        enabled: true,
        focused: false,
        selected: false,
        x: 20.0,
        y,
        width: 200.0,
        height: 44.0,
        depth: 1,
    };
    let loading_snap = UiTreeSnapshot {
        udid: "UDID".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 3,
        elements: vec![
            make_el("app", "Application", "MyApp", 0.0),
            make_el("hdr", "StaticText", "Loading", 100.0),
            make_el("spin", "ActivityIndicator", "In progress", 300.0),
        ],
    };
    assert!(AxLayoutSignature::from_snapshot(&loading_snap, LAUNCH_GATE).is_none());
    assert_eq!(
        analyze_ax_snapshot(&loading_snap, LAUNCH_GATE),
        AxProbeOutcome::NotReady {
            has_loading_indicator: true
        }
    );

    // Also verify an app legitimately exposing "Settings" + "Photos" tabs is NOT rejected as
    // SpringBoard (whereas SpringBoard root IS rejected).
    let settings_photos_app = UiTreeSnapshot {
        udid: "UDID".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 3,
        elements: vec![
            make_el("app", "Application", "PhotoVault", 0.0),
            make_el("tab1", "Button", "Photos", 780.0),
            make_el("tab2", "Button", "Settings", 780.0),
        ],
    };
    assert!(AxLayoutSignature::from_snapshot(&settings_photos_app, LAUNCH_GATE).is_some());
    let springboard = UiTreeSnapshot {
        udid: "UDID".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 2,
        elements: vec![
            make_el("sb", "Application", "SpringBoard", 0.0),
            make_el("icon", "Button", "Photos", 200.0),
        ],
    };
    assert!(AxLayoutSignature::from_snapshot(&springboard, LAUNCH_GATE).is_none());

    let mut load_tracker = SettleTracker::with_policy(
        LAUNCH_GATE,
        Duration::from_millis(LAUNCH_SETTLE_QUIET_MS),
        Some(home_screen()),
        SettlePolicy::AllowAnimatedFallback,
        true,
    );
    let budget = Duration::from_secs(5);
    // Localized spinner animating for 1,200ms during launch triggers pending AX verification check.
    for step in 0..9u64 {
        let now = ms(t0, step * 150);
        assert!(
            !load_tracker.push(frame_with_animated_box(22, 50, 38, 66, step as u8), now),
            "launch spinner must wait for AX verification before SteadyAnimation at {}ms",
            step * 150
        );
    }
    assert!(load_tracker.needs_layout_probe(ms(t0, 1200), budget));
    // AX reports active ActivityIndicator -> rejects SteadyAnimation and resets animation state!
    assert!(!load_tracker.push_layout_probe(
        analyze_ax_snapshot(&loading_snap, LAUNCH_GATE),
        ms(t0, 1200)
    ));
    assert!(!load_tracker.steady_anim_pending_ax_check);
    assert!(load_tracker.anim_envelope.is_none());

    // Once real content loads (e.g. ambient card animation without ActivityIndicator), re-arms
    // after quiet window and settles cleanly once AX confirms ready UI.
    for step in 0..7u64 {
        let now = ms(t0, 1350 + step * 150);
        assert!(!load_tracker.push(frame_with_animated_box(22, 50, 38, 66, step as u8), now));
    }
    assert!(load_tracker.needs_layout_probe(ms(t0, 2250), budget));
    assert!(load_tracker.push_layout_probe(
        analyze_ax_snapshot(&settings_photos_app, LAUNCH_GATE),
        ms(t0, 2250)
    ));
    assert_eq!(
        load_tracker.finish(t0, true).unwrap().settle_mode,
        ScreenSettleMode::SteadyAnimation
    );
}

#[test]
fn ax_probe_respects_post_transition_floor_error_backoff_timeout_circuit_breaker_and_budget() {
    use crate::tree::{UiElementNode, UiTreeSnapshot};

    let t0 = Instant::now();
    let mut tracker = SettleTracker::with_policy(
        SettleGate::AnyFrame,
        Duration::from_millis(ACTION_SETTLE_QUIET_MS),
        None,
        SettlePolicy::AllowAnimatedFallback,
        true,
    );
    let big_budget = Duration::from_secs(3);

    // 1. Before 600ms post-transition floor: zero AX probes even when full screen changes.
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(0), t0));
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(1), ms(t0, 200)));
    assert!(!tracker.needs_layout_probe(ms(t0, 200), big_budget));
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(2), ms(t0, 550)));
    assert!(!tracker.needs_layout_probe(ms(t0, 550), big_budget));

    // 2. At 600ms floor: remaining_budget < layout_quiet (360ms) skips starting a new anchor.
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(3), ms(t0, 600)));
    assert!(!tracker.needs_layout_probe(ms(t0, 600), Duration::from_millis(300)));
    assert!(tracker.needs_layout_probe(ms(t0, 600), Duration::from_millis(400)));

    // 3. Transient Error imposes a 400ms cooldown before retrying.
    assert!(!tracker.push_layout_probe(AxProbeOutcome::Error, ms(t0, 600)));
    assert!(!tracker.needs_layout_probe(ms(t0, 800), big_budget));
    assert!(!tracker.needs_layout_probe(ms(t0, 999), big_budget));
    assert!(tracker.needs_layout_probe(ms(t0, 1000), big_budget));

    // 4. With an established anchor held >= 360ms, confirming probe runs even when remaining
    // budget is below layout_quiet (as long as >= 50ms), and skips below 50ms.
    let snap = UiTreeSnapshot {
        udid: "UDID".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 1,
        elements: vec![UiElementNode {
            ref_id: "e1".into(),
            role: "Button".into(),
            identifier: "ok".into(),
            label: "OK".into(),
            value: String::new(),
            enabled: true,
            focused: false,
            selected: false,
            x: 20.0,
            y: 120.0,
            width: 100.0,
            height: 44.0,
            depth: 1,
        }],
    };
    let sig = AxLayoutSignature::from_snapshot(&snap, SettleGate::AnyFrame).unwrap();
    assert!(!tracker.push_layout_probe(AxProbeOutcome::Signature(sig), ms(t0, 1000)));
    assert!(!tracker.needs_layout_probe(ms(t0, 1360), Duration::from_millis(30)));
    assert!(tracker.needs_layout_probe(ms(t0, 1360), Duration::from_millis(120)));

    // 5. TimedOut trips the circuit breaker, permanently disabling AX probes for this settle call.
    assert!(!tracker.push_layout_probe(AxProbeOutcome::TimedOut, ms(t0, 1360)));
    assert!(!tracker.needs_layout_probe(ms(t0, 2500), big_budget));

    // 6. Verify `run_command_with_timeout` returns immediately on zero timeout and succeeds on fast
    // commands without hanging.
    let mut zero_cmd = Command::new("/usr/bin/true");
    assert!(matches!(
        run_command_with_timeout(&mut zero_cmd, Duration::ZERO),
        CommandTimeoutOutcome::TimedOut
    ));
    let mut ok_cmd = Command::new("/usr/bin/true");
    assert!(matches!(
        run_command_with_timeout(&mut ok_cmd, Duration::from_secs(2)),
        CommandTimeoutOutcome::Output { status, .. } if status.success()
    ));
}

#[test]
fn non_primary_duo_display_disables_ax_layout_probing() {
    let valid_udid = "11111111-2222-3333-4444-555555555555";
    assert!(ax_layout_allowed_for_target(
        valid_udid,
        None,
        SettlePolicy::AllowAnimatedFallback
    ));
    assert!(ax_layout_allowed_for_target(
        valid_udid,
        Some(SimDisplayTarget::Primary),
        SettlePolicy::AllowAnimatedFallback
    ));
    assert!(ax_layout_allowed_for_target(
        valid_udid,
        Some(SimDisplayTarget::Primary),
        SettlePolicy::AllowAnimatedFallback
    ));
    for non_primary in [
        "primary-1",
        "inner",
        "unfolded",
        "tent",
        "unfolded_portrait",
    ] {
        assert!(
            !ax_layout_allowed_for_target(
                valid_udid,
                Some(non_primary.parse().unwrap()),
                SettlePolicy::AllowAnimatedFallback
            ),
            "display '{non_primary}' must disable cover-display AX layout probing"
        );
    }
    assert!(!ax_layout_allowed_for_target(
        valid_udid,
        None,
        SettlePolicy::StrictPixelQuiet
    ));
    assert!(!ax_layout_allowed_for_target(
        "booted",
        None,
        SettlePolicy::AllowAnimatedFallback
    ));

    // Tracker configured with `ax_available = false` (as on primary-1) never requests AX probes.
    let t0 = Instant::now();
    let mut tracker = SettleTracker::with_policy(
        SettleGate::AnyFrame,
        Duration::from_millis(120),
        None,
        SettlePolicy::AllowAnimatedFallback,
        false,
    );
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(0), t0));
    assert!(!tracker.push(fullscreen_metal_shimmer_frame(1), ms(t0, 700)));
    assert!(!tracker.needs_layout_probe(ms(t0, 700), Duration::from_secs(2)));
}

#[test]
fn mid_settle_dimension_change_resets_all_stability_windows() {
    use crate::tree::{UiElementNode, UiTreeSnapshot};

    // Build an alternate-geometry frame (simulating iPhone Duo unfolding mid-settle: 90x90 vs 60x120).
    let make_unfolded_frame = |accent: u8| -> Vec<u8> {
        let (uw, uh) = (90u32, 90u32);
        let mut pixels = Vec::with_capacity((uw * uh * 4) as usize);
        for y in 0..uh {
            for x in 0..uw {
                let c = if (x + y) % 7 == 0 {
                    [accent, 210, 240]
                } else {
                    [24, 30, 44]
                };
                pixels.extend_from_slice(&[c[0], c[1], c[2], 255]);
            }
        }
        encode_png_rgba(&RgbaImage {
            width: uw,
            height: uh,
            pixels,
        })
        .unwrap()
    };

    let t0 = Instant::now();
    let mut tracker = SettleTracker::with_policy(
        SettleGate::AnyFrame,
        Duration::from_millis(200),
        None,
        SettlePolicy::AllowAnimatedFallback,
        true,
    );

    // Populate pixel stability, localized animation envelope, and AX anchor at 60x120.
    assert!(!tracker.push(frame_with_animated_box(20, 45, 40, 75, 0), t0));
    assert!(!tracker.push(frame_with_animated_box(20, 45, 40, 75, 1), ms(t0, 120)));
    assert!(!tracker.push(frame_with_animated_box(20, 45, 40, 75, 1), ms(t0, 260)));
    let snap = UiTreeSnapshot {
        udid: "UDID".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 1,
        elements: vec![UiElementNode {
            ref_id: "e1".into(),
            role: "Button".into(),
            identifier: "btn".into(),
            label: "Go".into(),
            value: String::new(),
            enabled: true,
            focused: false,
            selected: false,
            x: 20.0,
            y: 120.0,
            width: 100.0,
            height: 44.0,
            depth: 1,
        }],
    };
    let sig = AxLayoutSignature::from_snapshot(&snap, SettleGate::AnyFrame).unwrap();
    assert!(!tracker.push_layout_probe(AxProbeOutcome::Signature(sig), ms(t0, 260)));
    assert!(tracker.pixel_stable_since.is_some());
    assert!(tracker.anim_envelope.is_some());
    assert!(tracker.ax_anchor.is_some());

    // Push a 90x90 unfolded frame at 300ms -> ALL stability anchors & floor must reset cleanly!
    let unfolded = make_unfolded_frame(40);
    assert!(!tracker.push(unfolded.clone(), ms(t0, 300)));
    assert!(tracker.pixel_stable_since.is_none());
    assert!(tracker.anim_envelope.is_none());
    assert!(tracker.ax_anchor.is_none());
    assert_eq!(tracker.non_matching_gated_pairs, 0);
    assert_eq!(tracker.first_gated_at, Some(ms(t0, 300)));

    // 100ms later (< 200ms quiet window) must NOT settle yet; 200ms later settles cleanly.
    assert!(!tracker.push(unfolded.clone(), ms(t0, 400)));
    assert!(tracker.push(unfolded, ms(t0, 500)));
    assert_eq!(
        tracker.finish(t0, true).unwrap().settle_mode,
        ScreenSettleMode::PixelQuiet
    );
}

#[test]
fn convert_surface_buffer_handles_bgra_rgba_argb_abgr_stride_mask_and_rejects_invalid() {
    // 2x2 BGRA surface with 64-byte aligned stride (16 bytes/row instead of 8 bytes/row).
    let mut bgra_padded = vec![0xEEu8; 2 * 16];
    // Row 0: (B=30, G=20, R=10, A=255), (B=0, G=0, R=0, A=0) [masked rounded corner]
    bgra_padded[0..8].copy_from_slice(&[30, 20, 10, 255, 0, 0, 0, 0]);
    // Row 1: (B=90, G=80, R=70, A=128), (B=200, G=150, R=100, A=255)
    bgra_padded[16..24].copy_from_slice(&[90, 80, 70, 128, 200, 150, 100, 255]);

    // Preserve alpha when flatten_alpha_over_black=false.
    let img_alpha = convert_surface_buffer_to_rgba(&bgra_padded, 2, 2, 16, FOURCC_BGRA, false)
        .expect("BGRA decode");
    assert_eq!(
        img_alpha.pixels,
        vec![
            10, 20, 30, 255, 0, 0, 0, 0, // row 0
            70, 80, 90, 128, 100, 150, 200, 255, // row 1
        ]
    );

    // Flatten premultiplied mask over opaque black (`--mask=black` parity).
    let img_flat = convert_surface_buffer_to_rgba(&bgra_padded, 2, 2, 16, FOURCC_BGRA, true)
        .expect("BGRA flatten decode");
    assert_eq!(
        img_flat.pixels,
        vec![
            10, 20, 30, 255, 0, 0, 0, 255, // row 0
            70, 80, 90, 255, 100, 150, 200, 255, // row 1
        ]
    );

    // RGBA, ARGB, ABGR 1x1 checks.
    assert_eq!(
        convert_surface_buffer_to_rgba(&[11, 22, 33, 44], 1, 1, 4, FOURCC_RGBA, false)
            .unwrap()
            .pixels,
        vec![11, 22, 33, 44]
    );
    assert_eq!(
        convert_surface_buffer_to_rgba(&[44, 11, 22, 33], 1, 1, 4, FOURCC_ARGB, false)
            .unwrap()
            .pixels,
        vec![11, 22, 33, 44]
    );
    assert_eq!(
        convert_surface_buffer_to_rgba(&[44, 33, 22, 11], 1, 1, 4, FOURCC_ABGR, false)
            .unwrap()
            .pixels,
        vec![11, 22, 33, 44]
    );

    // Fail-closed on unsupported fourcc (e.g. 10-bit HDR 'L10r'), truncated buffer, tiny stride,
    // or zero/huge dimensions.
    let hdr_fourcc = u32::from_be_bytes(*b"L10r");
    assert!(convert_surface_buffer_to_rgba(&bgra_padded, 2, 2, 16, hdr_fourcc, false).is_err());
    assert!(
        convert_surface_buffer_to_rgba(&bgra_padded[..20], 2, 2, 16, FOURCC_BGRA, false).is_err()
    );
    assert!(convert_surface_buffer_to_rgba(&bgra_padded, 2, 2, 4, FOURCC_BGRA, false).is_err());
    assert!(convert_surface_buffer_to_rgba(&bgra_padded, 0, 2, 16, FOURCC_BGRA, false).is_err());
    assert!(
        convert_surface_buffer_to_rgba(&bgra_padded, 20_000, 2, 80_000, FOURCC_BGRA, false)
            .is_err()
    );
}

#[test]
fn settle_tracker_raw_rgba_polls_zero_decodes_and_encodes_valid_final_png_once() {
    let t0 = Instant::now();
    let app_rgba = decode_png_rgba(&app_screen()).unwrap();
    let launch_rgba = decode_png_rgba(&launch_screen()).unwrap();

    // 1. Launch gate with raw RGBA polls: 0 PNG decodes, valid lossless PNG output on finish().
    let mut tracker = SettleTracker::with_policy(
        LAUNCH_GATE,
        Duration::from_millis(800),
        Some(home_screen()),
        SettlePolicy::AllowAnimatedFallback,
        false,
    );
    // Only the pre-seeded PNG initial_reference was decoded (1); subsequent raw RGBA polls add 0.
    assert_eq!(tracker.decode_count(), 1);
    assert!(!tracker.push_rgba(launch_rgba.clone(), t0));
    assert!(!tracker.push_rgba(launch_rgba, ms(t0, 200)));
    assert!(!tracker.push_rgba(app_rgba.clone(), ms(t0, 400)));
    assert!(!tracker.push_rgba(app_rgba.clone(), ms(t0, 900)));
    assert!(tracker.push_rgba(app_rgba.clone(), ms(t0, 1250)));
    assert_eq!(
        tracker.decode_count(),
        1,
        "raw RGBA polls must incur zero PNG decodes"
    );

    let res = tracker.finish(t0, true).unwrap();
    assert!(res.settled);
    assert!(res.content_drawn);
    assert_eq!(res.settle_mode, ScreenSettleMode::PixelQuiet);
    assert!(
        res.png.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]),
        "final settled frame must carry valid PNG signature"
    );
    let roundtrip = decode_png_rgba(&res.png).unwrap();
    assert_eq!(roundtrip.width, app_rgba.width);
    assert_eq!(roundtrip.height, app_rgba.height);
    assert_eq!(roundtrip.pixels, app_rgba.pixels);

    // 2. Action gate with raw RGBA polls: strictly 0 PNG decodes total.
    let mut tap_tracker = SettleTracker::new(SettleGate::AnyFrame, Duration::from_millis(120));
    assert!(!tap_tracker.push_rgba(app_rgba.clone(), t0));
    assert!(tap_tracker.push_rgba(app_rgba.clone(), ms(t0, 130)));
    assert_eq!(tap_tracker.decode_count(), 0);
    let tap_res = tap_tracker.finish(t0, true).unwrap();
    assert!(tap_res.settled);
    assert_eq!(
        decode_png_rgba(&tap_res.png).unwrap().pixels,
        app_rgba.pixels
    );
}

#[test]
fn resolve_simctl_binary_cache_keys_on_developer_dir_and_invalidates_missing_paths() {
    let dir = tempfile::tempdir().unwrap();
    let simctl_a = dir.path().join("xcode-a-simctl");
    let simctl_b = dir.path().join("xcode-b-simctl");
    std::fs::write(&simctl_a, b"#!/bin/sh\n").unwrap();
    std::fs::write(&simctl_b, b"#!/bin/sh\n").unwrap();

    let cache = Mutex::new(HashMap::new());
    let mut calls = 0usize;

    let first = resolve_simctl_binary_with_cache(&cache, Some("/XcodeA/Developer"), |dev| {
        calls += 1;
        assert_eq!(dev, Some("/XcodeA/Developer"));
        Some(simctl_a.clone())
    });
    assert_eq!(first, Some(simctl_a.clone()));
    assert_eq!(calls, 1);

    // Repeat lookup for same DEVELOPER_DIR hits cache without invoking finder.
    let cached = resolve_simctl_binary_with_cache(&cache, Some("/XcodeA/Developer"), |_| {
        calls += 1;
        Some(simctl_b.clone())
    });
    assert_eq!(cached, Some(simctl_a.clone()));
    assert_eq!(calls, 1);

    // Switching DEVELOPER_DIR misses cache and resolves the new Xcode's simctl cleanly.
    let switched = resolve_simctl_binary_with_cache(&cache, Some("/XcodeB/Developer"), |dev| {
        calls += 1;
        assert_eq!(dev, Some("/XcodeB/Developer"));
        Some(simctl_b.clone())
    });
    assert_eq!(switched, Some(simctl_b.clone()));
    assert_eq!(calls, 2);

    // Removing the cached binary on disk forces re-resolution instead of returning a stale path.
    std::fs::remove_file(&simctl_a).unwrap();
    let refreshed = resolve_simctl_binary_with_cache(&cache, Some("/XcodeA/Developer"), |_| {
        calls += 1;
        Some(simctl_b.clone())
    });
    assert_eq!(refreshed, Some(simctl_b));
    assert_eq!(calls, 3);
}

#[test]
fn settle_tracker_fails_closed_on_invalid_png_encode_and_resets_cleanly_on_source_switch() {
    let t0 = Instant::now();

    // 1. Fail-closed PNG encode: a raw 0x0 or truncated RGBA frame MUST return `Err` from
    //    `finish()` instead of writing a 0-byte `.png` file while claiming `settled: true`.
    let mut bad_tracker = SettleTracker::new(SettleGate::AnyFrame, Duration::from_millis(120));
    let bad_rgba = RgbaImage {
        width: 4,
        height: 4,
        pixels: vec![0u8; 4], // truncated (needs 64 bytes)
    };
    assert!(!bad_tracker.push_rgba(bad_rgba, t0));
    assert!(
        bad_tracker.finish(t0, false).is_err(),
        "truncated RGBA buffer must fail closed on PNG encode instead of emitting 0-byte PNG"
    );

    let empty_tracker = SettleTracker::new(SettleGate::AnyFrame, Duration::from_millis(120));
    assert!(
        empty_tracker.finish(t0, false).is_err(),
        "finishing without any captured frame must error"
    );

    // 2. `reset_for_source_switch()` clears all baselines so falling back mid-loop from native
    //    IOSurface to `simctl` never compares frames across mismatched sources.
    let mut switch_tracker = SettleTracker::with_policy(
        LAUNCH_GATE,
        Duration::from_millis(200),
        None,
        SettlePolicy::AllowAnimatedFallback,
        true,
    );
    assert!(!switch_tracker.push(home_screen(), t0));
    assert!(!switch_tracker.push(app_screen(), ms(t0, 100)));
    assert!(!switch_tracker.push(app_screen(), ms(t0, 220)));
    assert!(switch_tracker.pixel_stable_since.is_some());
    assert!(switch_tracker.first.is_some());

    switch_tracker.reset_for_source_switch();
    assert!(switch_tracker.first.is_none());
    assert!(switch_tracker.prev.is_none());
    assert!(switch_tracker.pixel_stable_since.is_none());
    assert!(switch_tracker.anim_envelope.is_none());
    assert!(switch_tracker.ax_anchor.is_none());
    assert!(switch_tracker.first_gated_at.is_none());

    // After switch, re-seeding with a new source requires a full clean quiet window.
    assert!(!switch_tracker.push(home_screen(), ms(t0, 300)));
    assert!(!switch_tracker.push(app_screen(), ms(t0, 400)));
    assert!(!switch_tracker.push(app_screen(), ms(t0, 500)));
    assert!(switch_tracker.push(app_screen(), ms(t0, 620)));
    let res = switch_tracker.finish(t0, true).unwrap();
    assert!(res.settled);
    assert_eq!(res.settle_mode, ScreenSettleMode::PixelQuiet);
}

#[test]
fn normalize_developer_dir_expands_xcode_app_bundle_paths() {
    let dir = tempfile::tempdir().unwrap();
    let app_bundle = dir.path().join("Xcode-27.app");
    let dev_subdir = app_bundle.join("Contents/Developer");
    std::fs::create_dir_all(&dev_subdir).unwrap();

    assert_eq!(
        normalize_developer_dir(&format!("  {}/  ", app_bundle.display())),
        dev_subdir.to_string_lossy()
    );
    assert_eq!(
        normalize_developer_dir(&dev_subdir.to_string_lossy()),
        dev_subdir.to_string_lossy()
    );
    assert_eq!(normalize_developer_dir("   "), "");
}

#[test]
fn launch_baseline_keeps_springboard_and_drops_foreground_app_frames() {
    use crate::tree::{UiElementNode, UiTreeSnapshot};

    let mk = |role: &str, label: &str, id: &str| UiElementNode {
        ref_id: "e1".into(),
        role: role.into(),
        label: label.into(),
        value: String::new(),
        identifier: id.into(),
        x: 0.0,
        y: 100.0,
        width: 100.0,
        height: 44.0,
        enabled: true,
        focused: false,
        selected: false,
        depth: 0,
    };
    let snap = |els: Vec<UiElementNode>| UiTreeSnapshot {
        udid: "550e8400-e29b-41d4-a716-446655440000".into(),
        viewport_width: 402.0,
        viewport_height: 874.0,
        element_count: els.len(),
        elements: els,
    };
    let sample_ref = || {
        Some((
            std::sync::Arc::new(DecodedFrame::from_rgba(
                RgbaImage {
                    width: 4,
                    height: 4,
                    pixels: vec![40u8; 64],
                },
                false,
            )),
            CaptureSource::NativeSurface,
        ))
    };

    // 1. Real SpringBoard root -> keep BOTH reference frame and excluded SpringBoard tree.
    let sb = snap(vec![
        mk("Application", "SpringBoard", "com.apple.springboard"),
        mk("Button", "Settings", ""),
        mk("Button", "Photos", ""),
    ]);
    assert!(looks_like_springboard_home_screen(&sb));
    let keep = finalize_launch_baseline(sample_ref(), Some(sb.clone()), true, true);
    assert!(keep.reference.is_some());
    assert!(keep.excluded_tree.is_some());
    assert!(keep.ios);

    // Same SpringBoard with `with_tree = false` (`--wait-for`) -> keep reference, omit tree.
    let keep_ref_only = finalize_launch_baseline(sample_ref(), Some(sb), true, false);
    assert!(keep_ref_only.reference.is_some());
    assert!(keep_ref_only.excluded_tree.is_none());

    // 2. Foreground app (`Settings`) when Home failed -> drop pixel `reference`, but RETAIN
    //    `Settings`'s tree as `excluded_tree` so launching another app (`Scamp`) rejects the
    //    unchanged `Settings` tree in `wait_for_launch_ui_ready` instead of false-passing!
    let settings = snap(vec![
        mk("Application", "Settings", "com.apple.Preferences"),
        mk("Button", "General", "com.apple.settings.general"),
        mk("Button", "Photos", "com.apple.settings.photos"),
        mk("Button", "Calendar", "com.apple.settings.calendar"),
    ]);
    assert!(
        !looks_like_springboard_home_screen(&settings),
        "non-SpringBoard Application root must NOT be treated as SpringBoard even with Photos/Calendar cells"
    );
    let prior_app_baseline =
        finalize_launch_baseline(sample_ref(), Some(settings.clone()), true, true);
    assert!(prior_app_baseline.reference.is_none());
    assert!(
        prior_app_baseline.excluded_tree.is_some(),
        "prior foreground app tree must be retained in excluded_tree to block false-green on unchanged prior app"
    );
    assert!(
        !is_app_ui_ready_tree(&settings, prior_app_baseline.excluded_tree.as_ref()),
        "wait_for_launch_ui_ready must reject unchanged prior app X when Home failed"
    );
    let launched_other_app = snap(vec![
        mk("Application", "Scamp", "com.example.Scamp"),
        mk("Button", "Start", "start_btn"),
    ]);
    assert!(
        is_app_ui_ready_tree(&launched_other_app, prior_app_baseline.excluded_tree.as_ref()),
        "wait_for_launch_ui_ready must accept newly launched app Y once its tree differs from prior app X"
    );

    // 3. Real app whose Application root has empty label + non-empty identifier + a "Dock" button
    //    must NOT be misclassified as SpringBoard.
    let id_only_app = snap(vec![
        mk("Application", "", "com.example.App"),
        mk("Button", "Dock", "Dock"),
        mk("Button", "Settings", ""),
        mk("Button", "Photos", ""),
    ]);
    assert!(
        !looks_like_springboard_home_screen(&id_only_app),
        "Application root with non-empty identifier (even empty label) must block weak Dock/label SpringBoard heuristics"
    );
    assert!(
        is_app_ui_ready_tree(&id_only_app, None),
        "app with id-only Application root and controls must be treated as live app UI"
    );

    // 4. Blank / static branded launch screen (Application root only, no controls) -> NOT SpringBoard,
    //    NOT ready UI, and cannot bypass `differ_from_first` even when `reference` is `None`.
    let splash = snap(vec![
        mk("Application", "Scamp", "com.example.Scamp"),
        mk("Window", "", ""),
    ]);
    assert!(!looks_like_springboard_home_screen(&splash));
    assert!(!is_app_ui_ready_tree(&splash, None));
    let dropped_splash = finalize_launch_baseline(sample_ref(), Some(splash), true, true);
    assert!(dropped_splash.reference.is_none());
    assert!(dropped_splash.excluded_tree.is_some());
    assert!(
        launch_settle_differ_from_first(false, true, false, None),
        "static branded UILaunchScreen (ui_ready_ms = None) must keep differ_from_first = true when reference is None"
    );

    // 5. Native DTUHID Home without `axe` installed (`axe_available == false`, `tree == None`) ->
    //    keep reference frame with `excluded_tree: None`.
    let no_axe = finalize_launch_baseline(sample_ref(), None, false, true);
    assert!(no_axe.reference.is_some());
    assert!(no_axe.excluded_tree.is_none());

    // 6. `axe` installed but AX capture failed (`tree == None`) -> drop both reference and tree,
    //    and keep `differ_from_first = true` even if AX later recovers.
    let ax_failed = finalize_launch_baseline(sample_ref(), None, true, true);
    assert!(ax_failed.reference.is_none());
    assert!(ax_failed.excluded_tree.is_none());
    assert!(
        launch_settle_differ_from_first(false, false, false, Some(250)),
        "when baseline AX failed (no reference and no excluded_tree), differ_from_first must stay true"
    );

    // 7. Localized (non-English, e.g. zh_CN) iOS 27.3 SpringBoard:
    //    (a) blank Application label (pruned by tree walker) + `Home screen icons` / `spotlight-pill`
    //    (b) localized Application root label `"主屏幕"` + `Home screen icons` (strong markers take priority!)
    let zh_sb = snap(vec![
        mk("Group", "", "Home screen icons"),
        mk("Button", "地图", "地图"),
        mk("Button", "日历", "日历"),
        mk("Slider", "搜索", "spotlight-pill"),
    ]);
    assert!(looks_like_springboard_home_screen(&zh_sb));
    assert!(!is_app_ui_ready_tree(&zh_sb, None));
    let keep_zh = finalize_launch_baseline(sample_ref(), Some(zh_sb), true, true);
    assert!(keep_zh.reference.is_some());
    assert!(keep_zh.excluded_tree.is_some());

    let zh_sb_labeled_root = snap(vec![
        mk("Application", "主屏幕", ""),
        mk("Group", "", "Home screen icons"),
        mk("Button", "地图", "地图"),
    ]);
    assert!(
        looks_like_springboard_home_screen(&zh_sb_labeled_root),
        "strong SpringBoard-exclusive identifier `Home screen icons` must beat localized Application root label"
    );
    assert!(!is_app_ui_ready_tree(&zh_sb_labeled_root, None));

    // 8. `launch_settle_differ_from_first` full matrix.
    assert!(launch_settle_differ_from_first(
        true,
        true,
        false,
        Some(300)
    ));
    assert!(launch_settle_differ_from_first(true, false, false, None));
    assert!(launch_settle_differ_from_first(false, false, false, None));
    assert!(launch_settle_differ_from_first(
        false,
        false,
        false,
        Some(300)
    ));
    assert!(launch_settle_differ_from_first(false, true, false, None));
    assert!(!launch_settle_differ_from_first(
        false,
        true,
        false,
        Some(300)
    ));
    assert!(!launch_settle_differ_from_first(
        false,
        false,
        true,
        Some(300)
    ));
}

#[test]
fn springboard_detection_needs_icon_role_and_shell_chrome_never_app_buttons() {
    use crate::tree::{UiElementNode, UiTreeSnapshot};

    let mk = |role: &str, label: &str, id: &str, y: f64| UiElementNode {
        ref_id: "e1".into(),
        role: role.into(),
        identifier: id.into(),
        label: label.into(),
        value: String::new(),
        enabled: true,
        focused: false,
        selected: false,
        x: 16.0,
        y,
        width: 80.0,
        height: 40.0,
        depth: 1,
    };
    let snap = |els: Vec<UiElementNode>| UiTreeSnapshot {
        udid: "U".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: els.len(),
        elements: els,
    };

    // 1. Pruned real-app tree (no Application root) with stock-app-named buttons, a status clock,
    //    and a bottom "Search" tab is NOT SpringBoard.
    let app_buttons = snap(vec![
        mk("StaticText", "10:54", "", 14.0),
        mk("Button", "Messages", "", 200.0),
        mk("Button", "Camera", "", 260.0),
        mk("Button", "Watch", "", 320.0),
        mk("Button", "Search", "", 800.0),
    ]);
    assert!(!is_springboard_ax_root(&app_buttons));
    assert!(is_app_ui_ready_tree(&app_buttons, None));

    // 2. A label (not identifier) reading "Home screen icons" on an arbitrary app element is NOT
    //    a strong SpringBoard marker.
    let label_only = snap(vec![
        mk("StaticText", "Home screen icons", "", 200.0),
        mk("Button", "Settings", "settings_btn", 300.0),
    ]);
    assert!(!is_springboard_ax_root(&label_only));
    // The identifier is.
    assert!(is_springboard_ax_root(&snap(vec![mk(
        "Group",
        "",
        "Home screen icons",
        90.0
    )])));

    // 3. Icon-role elements alone are not enough; Icon + Dock / Spotlight / status clock is.
    let icons_only = snap(vec![
        mk("Icon", "Fitness", "", 120.0),
        mk("Icon", "Watch", "", 120.0),
    ]);
    assert!(!is_springboard_ax_root(&icons_only));
    let mut icons_dock = icons_only.clone();
    icons_dock.elements.push(mk("Group", "", "Dock", 760.0));
    assert!(is_springboard_ax_root(&icons_dock));
    let icons_search = snap(vec![
        mk("Icon", "Settings", "", 120.0),
        mk("Slider", "Search", "", 730.0),
    ]);
    assert!(is_springboard_ax_root(&icons_search));

    // 4. Localized clocks with day-period prefixes and localized icon / search labels.
    for (clock, icon) in [
        ("上午10:54", "设置"),
        ("下午3:20", "信息"),
        ("午後3:20", "設定"),
        ("午前9:41", "カメラ"),
        ("10:54 AM", "Settings"),
    ] {
        let t = snap(vec![
            mk("StaticText", clock, "", 14.0),
            mk("Icon", icon, "", 120.0),
        ]);
        assert!(is_springboard_ax_root(&t), "clock {clock} + icon {icon}");
    }
    for (icon, search) in [
        ("訊息", "搜尋"),
        ("時鐘", "搜尋"),
        ("メッセージ", "検索"),
        ("Einstellungen", "Suchen"),
        ("Nachrichten", "Suchen"),
    ] {
        let t = snap(vec![
            mk("Icon", icon, "", 120.0),
            mk("Button", search, "", 780.0),
        ]);
        assert!(is_springboard_ax_root(&t), "icon {icon} + search {search}");
    }

    // 5. Localized SpringBoard Application roots (no identifier) do not block detection; a real
    //    app root does, even with SpringBoard-looking icons and chrome below it.
    for root in ["主畫面", "ホーム画面", "Home-Bildschirm", "上午10:54"] {
        let t = snap(vec![
            mk("Application", root, "", 0.0),
            mk("Icon", "Settings", "", 120.0),
            mk("Group", "", "Dock", 760.0),
        ]);
        assert!(is_springboard_ax_root(&t), "root {root}");
    }
    let real_root = snap(vec![
        mk("Application", "Launcher", "com.example.Launcher", 0.0),
        mk("Icon", "Settings", "", 120.0),
        mk("Group", "", "Dock", 760.0),
    ]);
    assert!(!is_springboard_ax_root(&real_root));

    // 6. Clock parsing.
    for ok in [
        "9:41",
        "10:54",
        "10:54 PM",
        "10:54 p.m.",
        "上午10:54",
        "下午 3:20",
        "오후 3:20",
    ] {
        assert!(looks_like_clock_title(ok), "{ok}");
    }
    for bad in [
        "",
        "Settings",
        "10:5",
        "123:45",
        "上午",
        "10:54:33",
        "Messages 10:54",
    ] {
        assert!(!looks_like_clock_title(bad), "{bad}");
    }
}

#[test]
fn installing_a_live_activity_app_on_a_widgets_slim_simulator_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Demo.app");
    fs::create_dir_all(&app).unwrap();
    let mut info = plist::Dictionary::new();
    info.insert("CFBundleIdentifier".into(), "dev.xcloom.demo".into());
    info.insert("CFBundleExecutable".into(), "Demo".into());
    info.insert("NSSupportsLiveActivities".into(), true.into());
    plist::Value::Dictionary(info)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    fs::write(app.join("Demo"), b"").unwrap();

    let warnings = disabled_capability_warnings(&app, &["widgets".to_string()]);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("Demo.app uses widgets"),
        "{}",
        warnings[0]
    );
    assert!(warnings[0].contains("--keep-category widgets"));
    // Nothing disabled, or a different category disabled: no warning.
    assert!(disabled_capability_warnings(&app, &[]).is_empty());
    assert!(disabled_capability_warnings(&app, &["photos".to_string()]).is_empty());
}
