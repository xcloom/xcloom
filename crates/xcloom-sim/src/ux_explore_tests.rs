use super::*;
use crate::display::SimDisplayTarget;
use crate::png_diff::{encode_png_rgba, RgbaImage};
use crate::tree::UiElementNode;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn solid_png(r: u8, g: u8, b: u8) -> Vec<u8> {
    let mut pixels = Vec::with_capacity(8 * 8 * 4);
    for _ in 0..64 {
        pixels.extend_from_slice(&[r, g, b, 255]);
    }
    encode_png_rgba(&RgbaImage {
        width: 8,
        height: 8,
        pixels,
    })
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn mk_el(
    ref_id: &str,
    role: &str,
    id: &str,
    label: &str,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
) -> UiElementNode {
    UiElementNode {
        ref_id: ref_id.to_string(),
        role: role.to_string(),
        identifier: id.to_string(),
        label: label.to_string(),
        value: String::new(),
        enabled: true,
        focused: false,
        selected: false,
        x,
        y,
        width: w,
        height: h,
        depth: 1,
    }
}

fn mk_tree(vw: f64, vh: f64, elements: Vec<UiElementNode>) -> UiTreeSnapshot {
    UiTreeSnapshot {
        udid: "11111111-2222-3333-4444-555555555555".to_string(),
        viewport_width: vw,
        viewport_height: vh,
        element_count: elements.len(),
        elements,
    }
}

#[derive(Clone)]
struct MockScreen {
    tree: UiTreeSnapshot,
    png: Vec<u8>,
}

struct MockExploreBackend {
    udid: String,
    device_name: String,
    iphone_duo: bool,
    app_groups: AppGroupsInspection,
    current_screen: String,
    active_variant: Option<UxVariantKind>,
    screens: BTreeMap<String, MockScreen>,
    variant_screens: BTreeMap<(String, String), MockScreen>,
    /// (from_screen, selector) -> to_screen
    transitions: BTreeMap<(String, String), String>,
    /// (from_screen, selector) -> crash summary
    crash_triggers: BTreeMap<(String, String), SymbolicatedCrashSummary>,
    saved_snapshots: BTreeMap<String, (String, BTreeMap<String, MockScreen>)>,
    crashes: Vec<SymbolicatedCrashSummary>,
    logs: Vec<String>,
    /// Calls to `launch_root_app` (root n0) and to `launch_app` (root + restores).
    root_launches: usize,
    launches: usize,
    /// Track cross-branch state pollution: mutating counter stored inside CoW snapshots!
    branch_counter: usize,
    saved_counters: BTreeMap<String, usize>,
    restored_count: usize,
    /// Optional fault injection hooks for verifying honest failure reporting (U1-U11).
    fail_restore: bool,
    fail_tap_selector: Option<String>,
    fail_capture_after_tap: bool,
    diverge_replay_to: Option<String>,
    foreground_override: Option<UxForegroundStatus>,
    restore_warnings: Vec<String>,
    taps_executed: usize,
}

impl MockExploreBackend {
    fn new_demo() -> Self {
        let mut screens = BTreeMap::new();
        let mut active_tab = mk_el("e5", "Tab", "home_tab", "Home", 10.0, 780.0, 100.0, 48.0);
        active_tab.selected = true;
        screens.insert(
            "home".to_string(),
            MockScreen {
                tree: mk_tree(
                    393.0,
                    852.0,
                    vec![
                        mk_el(
                            "e1",
                            "Heading",
                            "home_hdr",
                            "Home 12:34",
                            20.0,
                            60.0,
                            200.0,
                            32.0,
                        ),
                        mk_el(
                            "e2",
                            "Button",
                            "btn_settings",
                            "Settings",
                            20.0,
                            140.0,
                            140.0,
                            48.0,
                        ),
                        mk_el(
                            "e3",
                            "Button",
                            "btn_dead",
                            "Dead Button",
                            20.0,
                            220.0,
                            140.0,
                            48.0,
                        ),
                        mk_el(
                            "e4",
                            "Button",
                            "btn_delete",
                            "Delete Account",
                            20.0,
                            300.0,
                            180.0,
                            48.0,
                        ),
                        mk_el(
                            "e6",
                            "Button",
                            "btn_crash",
                            "Crash Flow",
                            20.0,
                            380.0,
                            140.0,
                            48.0,
                        ),
                        active_tab,
                    ],
                ),
                png: solid_png(240, 240, 240),
            },
        );

        screens.insert(
            "settings".to_string(),
            MockScreen {
                tree: mk_tree(
                    393.0,
                    852.0,
                    vec![
                        mk_el(
                            "e1", "Heading", "set_hdr", "Settings", 20.0, 60.0, 200.0, 32.0,
                        ),
                        mk_el("e2", "Button", "btn_back", "Back", 20.0, 120.0, 30.0, 30.0),
                        mk_el(
                            "e3",
                            "Switch",
                            "sw_notify",
                            "Notifications",
                            20.0,
                            200.0,
                            51.0,
                            31.0,
                        ),
                    ],
                ),
                png: solid_png(200, 220, 250),
            },
        );

        let mut variant_screens = BTreeMap::new();
        variant_screens.insert(
            ("settings".to_string(), "ax-xxxl".to_string()),
            MockScreen {
                tree: mk_tree(
                    393.0,
                    852.0,
                    vec![mk_el(
                        "e1",
                        "StaticText",
                        "set_long",
                        "Very long localized title…",
                        20.0,
                        60.0,
                        390.0,
                        44.0,
                    )],
                ),
                png: solid_png(30, 30, 35),
            },
        );

        let mut transitions = BTreeMap::new();
        transitions.insert(
            ("home".to_string(), "id:btn_settings".to_string()),
            "settings".to_string(),
        );
        transitions.insert(
            ("settings".to_string(), "id:btn_back".to_string()),
            "home".to_string(),
        );

        let mut crash_triggers = BTreeMap::new();
        crash_triggers.insert(
            ("home".to_string(), "id:btn_crash".to_string()),
            SymbolicatedCrashSummary {
                ips_path: PathBuf::from("/tmp/mock-crash-1.ips"),
                app_name: "DemoApp".to_string(),
                exception_summary: "EXC_BAD_ACCESS (SIGSEGV)".to_string(),
                faulting_thread: Some(0),
                symbolicated_with_dsym: true,
                top_frames: vec!["0 DemoApp CrashView.swift:42".to_string()],
                full_report: None,
            },
        );

        Self {
            udid: "11111111-2222-3333-4444-555555555555".to_string(),
            device_name: "iPhone 18 Pro".to_string(),
            iphone_duo: false,
            app_groups: AppGroupsInspection::Known(vec!["group.com.example.shared".to_string()]),
            current_screen: "home".to_string(),
            active_variant: None,
            screens,
            variant_screens,
            transitions,
            crash_triggers,
            saved_snapshots: BTreeMap::new(),
            crashes: Vec::new(),
            logs: Vec::new(),
            root_launches: 0,
            launches: 0,
            branch_counter: 0,
            saved_counters: BTreeMap::new(),
            restored_count: 0,
            fail_restore: false,
            fail_tap_selector: None,
            fail_capture_after_tap: false,
            diverge_replay_to: None,
            foreground_override: None,
            restore_warnings: Vec::new(),
            taps_executed: 0,
        }
    }

    fn current_mock(&self) -> &MockScreen {
        if let Some(v) = self.active_variant
            && let Some(vs) = self
                .variant_screens
                .get(&(self.current_screen.clone(), v.as_str().to_string()))
        {
            return vs;
        }
        self.screens.get(&self.current_screen).expect("screen")
    }
}

impl UxExploreBackend for MockExploreBackend {
    fn udid(&self) -> &str {
        &self.udid
    }
    fn device_name(&self) -> &str {
        &self.device_name
    }
    fn is_iphone_duo(&self) -> bool {
        self.iphone_duo
    }
    fn read_app_groups(&self, _bundle_id: &str) -> AppGroupsInspection {
        self.app_groups.clone()
    }
    fn launch_root_app(&mut self, bundle_id: &str, launch_args: &[String]) -> Result<()> {
        self.root_launches += 1;
        self.launch_app(bundle_id, launch_args)
    }
    fn launch_app(&mut self, _bundle_id: &str, _launch_args: &[String]) -> Result<()> {
        self.launches += 1;
        if !self.screens.contains_key(&self.current_screen) {
            self.current_screen = "home".to_string();
        }
        if let Some(ref diverged) = self.diverge_replay_to
            && self.taps_executed > 0
        {
            self.current_screen = diverged.clone();
        }
        Ok(())
    }
    fn capture_tree(&mut self, _display: Option<SimDisplayTarget>) -> Result<UiTreeSnapshot> {
        if self.fail_capture_after_tap && self.taps_executed > 0 {
            bail!("injected accessibility tree timeout");
        }
        Ok(self.current_mock().tree.clone())
    }
    fn capture_screenshot(&mut self, _display: Option<SimDisplayTarget>) -> Result<Vec<u8>> {
        if self.fail_capture_after_tap && self.taps_executed > 0 {
            bail!("injected screenshot capture timeout");
        }
        Ok(self.current_mock().png.clone())
    }
    fn tap_element(
        &mut self,
        selector: &str,
        _fallback_point: (f64, f64),
        _display: Option<SimDisplayTarget>,
        _settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        self.taps_executed += 1;
        if self.fail_tap_selector.as_deref() == Some(selector) {
            bail!("injected tap failure for {selector}");
        }
        let key = (self.current_screen.clone(), selector.to_string());
        if let Some(crash) = self.crash_triggers.get(&key).cloned() {
            self.crashes.push(crash);
            return Ok(UxBackendTapReceipt {
                driver: "mock".to_string(),
                settled_ms: Some(15),
                elapsed_ms: 15,
            });
        }
        if selector == "id:sw_notify" && self.current_screen == "settings" {
            if let Some(scr) = self.screens.get_mut("settings")
                && let Some(el) = scr
                    .tree
                    .elements
                    .iter_mut()
                    .find(|e| e.identifier == "sw_notify")
            {
                el.value = if el.value == "1" {
                    "0".to_string()
                } else {
                    "1".to_string()
                };
            }
            return Ok(UxBackendTapReceipt {
                driver: "mock".to_string(),
                settled_ms: Some(10),
                elapsed_ms: 10,
            });
        }
        if let Some(next) = self.transitions.get(&key).cloned() {
            self.branch_counter += 1;
            self.current_screen = next;
        }
        Ok(UxBackendTapReceipt {
            driver: "mock".to_string(),
            settled_ms: Some(12),
            elapsed_ms: 12,
        })
    }
    fn save_cow_snapshot(&mut self, name: &str, _bundle_id: &str) -> Result<bool> {
        self.saved_snapshots.insert(
            name.to_string(),
            (self.current_screen.clone(), self.screens.clone()),
        );
        self.saved_counters
            .insert(name.to_string(), self.branch_counter);
        // Simulate real `save_sim_app_snapshot`, which terminates the running app to freeze its container.
        self.current_screen = "__terminated__".to_string();
        Ok(true)
    }
    fn restore_cow_snapshot(&mut self, name: &str, _bundle_id: &str) -> Result<Vec<String>> {
        if self.fail_restore {
            bail!("injected restore failure for {name}");
        }
        let (screen, screens) = self
            .saved_snapshots
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing mock snapshot {name}"))?;
        self.current_screen = screen;
        self.screens = screens;
        self.branch_counter = *self.saved_counters.get(name).unwrap_or(&0);
        self.restored_count += 1;
        Ok(self.restore_warnings.clone())
    }
    fn foreground_app_status(&mut self, _bundle_id: &str) -> UxForegroundStatus {
        self.foreground_override
            .clone()
            .unwrap_or(UxForegroundStatus::RunningTarget)
    }
    fn recent_crashes(
        &mut self,
        _bundle_id: &str,
        _dsym: Option<&Path>,
    ) -> Result<Vec<SymbolicatedCrashSummary>> {
        Ok(self.crashes.clone())
    }
    fn recent_error_logs(&mut self, _bundle_id: &str, _window_secs: u64) -> Result<Vec<String>> {
        Ok(self.logs.clone())
    }
    fn apply_variant(&mut self, variant: UxVariantKind) -> Result<Option<SimDisplayTarget>> {
        self.active_variant = Some(variant);
        Ok((variant == UxVariantKind::DuoUnfolded).then_some(SimDisplayTarget::Primary1))
    }
    fn restore_baseline_ui(&mut self) -> Result<()> {
        self.active_variant = None;
        Ok(())
    }
}

#[test]
fn state_fingerprint_normalizes_dynamic_timestamps_and_tracks_control_values() {
    let t1 = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el(
                "e1",
                "Heading",
                "hdr",
                "Today 12:04 · 3 items · $4.99",
                20.0,
                60.0,
                300.0,
                32.0,
            ),
            mk_el("e2", "Button", "go", "Continue", 20.0, 200.0, 200.0, 48.0),
        ],
    );
    let t2 = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el(
                "e1",
                "Heading",
                "hdr",
                "Today 12:05 · 99 items · $128.50",
                20.0,
                60.0,
                300.0,
                32.0,
            ),
            mk_el("e2", "Button", "go", "Continue", 20.0, 200.0, 200.0, 48.0),
        ],
    );
    let mut sw_off = mk_el("e3", "Switch", "sw", "Alerts", 20.0, 280.0, 51.0, 31.0);
    sw_off.value = "0".to_string();
    let mut sw_on = sw_off.clone();
    sw_on.value = "1".to_string();

    let (fp1, _) = compute_state_fingerprint(&t1);
    let (fp2, _) = compute_state_fingerprint(&t2);
    let (fp_off, _) = compute_state_fingerprint(&mk_tree(393.0, 852.0, vec![sw_off]));
    let (fp_on, _) = compute_state_fingerprint(&mk_tree(393.0, 852.0, vec![sw_on]));
    assert_eq!(fp1, fp2);
    assert_ne!(
        fp_off, fp_on,
        "toggling a switch value must change the state fingerprint"
    );
}

#[test]
fn destructive_guard_blocks_dangerous_labels_and_prevents_allow_pattern_bypass() {
    let del = mk_el(
        "e1",
        "Button",
        "del",
        "Delete Account",
        10.0,
        100.0,
        120.0,
        48.0,
    );
    let del_settings = mk_el(
        "e1b",
        "Button",
        "del_set",
        "Delete settings",
        10.0,
        100.0,
        120.0,
        48.0,
    );
    let zh_pay = mk_el(
        "e2",
        "Button",
        "p",
        "立即订阅 Pro",
        10.0,
        160.0,
        120.0,
        48.0,
    );
    let replay = mk_el(
        "e3",
        "Button",
        "r",
        "Replay Video",
        10.0,
        220.0,
        120.0,
        48.0,
    );
    let tcc_alert = mk_el(
        "e4",
        "Button",
        "tcc",
        "Don't Allow",
        10.0,
        280.0,
        120.0,
        48.0,
    );
    let de_del = mk_el("e5", "Button", "de", "Löschen", 10.0, 340.0, 120.0, 48.0);

    assert!(matches!(
        classify_action_safety(&del, &[], &[]),
        ActionSafety::Skipped { .. }
    ));
    assert!(matches!(
        classify_action_safety(&zh_pay, &[], &[]),
        ActionSafety::Skipped { .. }
    ));
    assert!(matches!(
        classify_action_safety(&tcc_alert, &[], &[]),
        ActionSafety::Skipped { .. }
    ));
    assert!(matches!(
        classify_action_safety(&de_del, &[], &[]),
        ActionSafety::Skipped { .. }
    ));
    assert_eq!(
        classify_action_safety(&replay, &[], &[]),
        ActionSafety::Allowed
    );

    // `--allow-pattern settings` or bare `*` MUST NOT bypass "Delete settings"!
    assert!(matches!(
        classify_action_safety(&del_settings, &[], &["settings".to_string()]),
        ActionSafety::Skipped { .. }
    ));
    assert!(matches!(
        classify_action_safety(&del_settings, &[], &["*".to_string()]),
        ActionSafety::Skipped { .. }
    ));
    // Explicit allow naming the denied action works.
    assert_eq!(
        classify_action_safety(&del, &[], &["delete account".to_string()]),
        ActionSafety::Allowed
    );
    // Custom deny always takes precedence over allow.
    assert!(matches!(
        classify_action_safety(
            &del,
            &["delete account".to_string()],
            &["delete account".to_string()]
        ),
        ActionSafety::Skipped { .. }
    ));
}

#[test]
fn ambiguous_and_syntax_metachar_selectors_fall_back_to_exact_coordinates() {
    let tree = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el("e1", "Button", "", "Edit", 20.0, 100.0, 80.0, 44.0),
            mk_el("e2", "Button", "", "Edit", 20.0, 180.0, 80.0, 44.0),
            mk_el("e3", "Button", "", "Order #12", 20.0, 260.0, 120.0, 44.0),
            mk_el(
                "e4",
                "Button",
                "",
                "user@host.com",
                20.0,
                340.0,
                140.0,
                44.0,
            ),
            mk_el(
                "e5",
                "Button",
                "unique_id",
                "Unique",
                20.0,
                420.0,
                100.0,
                44.0,
            ),
        ],
    );
    let (cands, _) = extract_actionable_candidates(&tree, &[], &[]);
    assert_eq!(cands.len(), 5);
    assert_eq!(cands[0].selector, "60,122");
    assert_eq!(cands[1].selector, "60,202");
    assert_eq!(cands[2].selector, "80,282");
    assert_eq!(cands[3].selector, "90,362");
    assert_eq!(cands[4].selector, "id:unique_id");
}

#[test]
fn audit_ux_tree_detects_hig_truncation_overflow_overlap_and_duo_crease_including_main_alias() {
    let tree = mk_tree(
        951.0,
        669.0,
        vec![
            mk_el(
                "e1",
                "Button",
                "crease_btn",
                "Center",
                455.0,
                200.0,
                40.0,
                40.0,
            ),
            mk_el("e2", "Button", "ov_a", "Left", 40.0, 300.0, 100.0, 48.0),
            mk_el("e3", "Button", "ov_b", "Right", 100.0, 300.0, 100.0, 48.0),
            mk_el(
                "e4",
                "StaticText",
                "trunc",
                "Overflowing heading text…",
                800.0,
                80.0,
                200.0,
                32.0,
            ),
            // HIG intentional menu ellipsis on Button must NOT trigger TEXT_TRUNCATION.
            mk_el("e4b", "Button", "ren", "Rename…", 40.0, 80.0, 120.0, 44.0),
            // Overflowing Cell must be reported as `error` severity (matching `xcloom matrix`).
            mk_el("e4c", "Cell", "card", "Card 3", 900.0, 460.0, 120.0, 60.0),
            mk_el("e6", "Image", "hero_bg", "", -20.0, 20.0, 160.0, 160.0),
            mk_el(
                "e7",
                "StaticText",
                "body",
                "Long body copy",
                20.0,
                540.0,
                320.0,
                60.0,
            ),
            mk_el("e8", "Button", "cta", "Continue", 20.0, 580.0, 320.0, 52.0),
            mk_el("e5", "Switch", "sw", "Toggle", 40.0, 420.0, 51.0, 31.0),
        ],
    );
    // "main" alias must trigger Duo crease check identically to "inner".
    let findings = audit_ux_tree(&tree, Some("n0"), Some(SimDisplayTarget::Primary1), None);
    let codes: BTreeSet<&str> = findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains("DUO_HINGE_CREASE_OCCLUSION"), "{findings:?}");
    assert!(codes.contains("HIG_TAP_TARGET_TOO_SMALL"), "{findings:?}");
    assert!(codes.contains("SIBLING_OVERLAP"), "{findings:?}");
    assert!(codes.contains("CONTROL_OVERLAPS_TEXT"), "{findings:?}");
    assert!(codes.contains("TEXT_TRUNCATION"), "{findings:?}");
    assert!(codes.contains("VIEWPORT_OVERFLOW"), "{findings:?}");
    assert!(
        !findings
            .iter()
            .any(|f| f.code == "TEXT_TRUNCATION" && f.element_ref.as_deref() == Some("e4b")),
        "HIG menu ellipsis 'Rename…' must not trigger TEXT_TRUNCATION"
    );
    let cell_overflow = findings
        .iter()
        .find(|f| f.code == "VIEWPORT_OVERFLOW" && f.element_ref.as_deref() == Some("e4c"))
        .expect("cell overflow should be reported");
    assert_eq!(cell_overflow.severity, "error");
}

#[test]
fn explore_engine_catches_dead_tap_crash_ax_xxxl_truncation_loops_and_cow_backtracks() {
    let td = tempfile::tempdir().unwrap();
    let mut backend = MockExploreBackend::new_demo();
    backend.restore_warnings = vec!["mock cfprefsd readback warning".to_string()];
    let opts = UxExploreOptions {
        out_dir: td.path().to_path_buf(),
        strategy: UxExploreStrategy::Bfs,
        max_depth: 2,
        max_nodes: 10,
        max_edges: 20,
        max_seconds: 30,
        check_variants: vec![UxVariantKind::AxXxxl, UxVariantKind::DuoUnfolded],
        use_cow_snapshots: true,
        ..Default::default()
    };

    let graph = run_ux_explore_with_backend(&mut backend, "com.example.DemoApp", &opts, false)
        .expect("explore must complete");

    assert!(!graph.ok);
    assert!(!graph.passed);
    assert_eq!(graph.verdict, "fail");
    // home + settings(Notifications off) + settings(Notifications on) — U6 value-aware fingerprinting
    // discovers stateful switch toggles as distinct states!
    assert_eq!(graph.summary.nodes_discovered, 3);
    assert_eq!(graph.summary.dead_taps, 1);
    assert_eq!(graph.summary.crashes, 1);
    assert!(graph.summary.loop_edges >= 1);
    assert_eq!(graph.summary.skipped_destructive, 1);
    assert!(graph.cow_stats.snapshots_saved >= 1);
    assert!(graph.cow_stats.restores_performed >= 1);
    assert!(!graph.cow_stats.warnings.is_empty());
    // Only root n0 goes through the strict ready/non-blank launch; restores relaunch cheaply.
    assert_eq!(backend.root_launches, 1);
    assert!(
        backend.launches > backend.root_launches,
        "restores must relaunch via launch_app: {} launches",
        backend.launches
    );

    let codes: BTreeSet<&str> = graph.findings.iter().map(|f| f.code.as_str()).collect();
    for expected in [
        "DEAD_TAP",
        "APP_CRASH",
        "HIG_TAP_TARGET_TOO_SMALL",
        "TEXT_TRUNCATION",
        "VIEWPORT_OVERFLOW",
        "COW_RESTORE_WARNING",
    ] {
        assert!(codes.contains(expected), "missing {expected}: {codes:?}");
    }
    assert!(graph.graph_path.exists());
}

#[test]
fn explore_fails_honestly_on_restore_tap_capture_and_replay_divergence_errors() {
    // 1. Capture failure must record CAPTURE_FAILED and NOT false DEAD_TAP.
    let td1 = tempfile::tempdir().unwrap();
    let mut b1 = MockExploreBackend::new_demo();
    b1.fail_capture_after_tap = true;
    let opts1 = UxExploreOptions {
        out_dir: td1.path().to_path_buf(),
        max_depth: 1,
        max_edges: 2,
        use_cow_snapshots: false,
        ..Default::default()
    };
    let g1 = run_ux_explore_with_backend(&mut b1, "com.example.DemoApp", &opts1, false).unwrap();
    assert!(!g1.ok);
    assert!(!g1.passed);
    assert_eq!(g1.verdict, "fail");
    assert_eq!(
        g1.summary.dead_taps, 0,
        "capture failure must never be misclassified as DEAD_TAP"
    );
    assert!(
        g1.edges.iter().all(|e| e.visual_mismatch_pct.is_none()),
        "failed capture edges must record visual_mismatch_pct=None, not fabricated 0.0/100.0"
    );
    assert!(g1.summary.capture_failures >= 1);
    assert!(g1.findings.iter().any(|f| f.code == "CAPTURE_FAILED"));

    // 2. Restore failure must record RESTORE_FAILED and fail the run.
    let td2 = tempfile::tempdir().unwrap();
    let mut b2 = MockExploreBackend::new_demo();
    b2.fail_restore = true;
    let opts2 = UxExploreOptions {
        out_dir: td2.path().to_path_buf(),
        max_depth: 2,
        max_edges: 4,
        use_cow_snapshots: true,
        ..Default::default()
    };
    let g2 = run_ux_explore_with_backend(&mut b2, "com.example.DemoApp", &opts2, false).unwrap();
    assert!(!g2.ok);
    assert!(g2.summary.restore_failures >= 1);
    assert!(g2.findings.iter().any(|f| f.code == "RESTORE_FAILED"));

    // 3. Replay divergence must record REPLAY_DIVERGED instead of attaching edges to wrong parent.
    let td3 = tempfile::tempdir().unwrap();
    let mut b3 = MockExploreBackend::new_demo();
    b3.diverge_replay_to = Some("settings".to_string());
    let opts3 = UxExploreOptions {
        out_dir: td3.path().to_path_buf(),
        max_depth: 2,
        max_edges: 4,
        use_cow_snapshots: false,
        ..Default::default()
    };
    let g3 = run_ux_explore_with_backend(&mut b3, "com.example.DemoApp", &opts3, false).unwrap();
    assert!(!g3.ok);
    assert!(g3.summary.replay_divergences >= 1);
    assert!(g3.findings.iter().any(|f| f.code == "REPLAY_DIVERGED"));

    // 4. Tap failure must record TAP_FAILED instead of silent skip.
    let td4 = tempfile::tempdir().unwrap();
    let mut b4 = MockExploreBackend::new_demo();
    b4.fail_tap_selector = Some("id:btn_settings".to_string());
    let opts4 = UxExploreOptions {
        out_dir: td4.path().to_path_buf(),
        max_depth: 1,
        max_edges: 1,
        use_cow_snapshots: false,
        ..Default::default()
    };
    let g4 = run_ux_explore_with_backend(&mut b4, "com.example.DemoApp", &opts4, false).unwrap();
    assert!(!g4.ok);
    assert_eq!(g4.summary.failed_edges, 1);
    assert!(g4.findings.iter().any(|f| f.code == "TAP_FAILED"));
}

#[test]
fn explore_rejects_zero_budgets_invalid_display_and_empty_coverage_is_unverified() {
    let td = tempfile::tempdir().unwrap();
    let mut backend = MockExploreBackend::new_demo();

    let zero_edges = UxExploreOptions {
        out_dir: td.path().to_path_buf(),
        max_edges: 0,
        ..Default::default()
    };
    assert!(
        run_ux_explore_with_backend(&mut backend, "com.example.DemoApp", &zero_edges, false)
            .is_err()
    );

    // A typo in --display is rejected where the string is parsed, before any option struct.
    assert!("typo-screen".parse::<SimDisplayTarget>().is_err());

    // Screen with zero interactive controls must yield verdict="unverified", ok=false.
    backend.screens.insert(
        "home".to_string(),
        MockScreen {
            tree: mk_tree(
                393.0,
                852.0,
                vec![mk_el(
                    "e1",
                    "StaticText",
                    "s",
                    "Blank splash",
                    20.0,
                    100.0,
                    200.0,
                    30.0,
                )],
            ),
            png: solid_png(255, 255, 255),
        },
    );
    let opts = UxExploreOptions {
        out_dir: td.path().to_path_buf(),
        use_cow_snapshots: false,
        ..Default::default()
    };
    let graph =
        run_ux_explore_with_backend(&mut backend, "com.example.DemoApp", &opts, false).unwrap();
    assert_eq!(graph.verdict, "unverified");
    assert!(!graph.ok);
    assert!(!graph.passed);
}

#[test]
fn explore_refuses_to_start_when_target_app_is_not_in_foreground() {
    let td = tempfile::tempdir().unwrap();
    let mut backend = MockExploreBackend::new_demo();
    backend.foreground_override = Some(UxForegroundStatus::RunningOther(
        "com.apple.Preferences".to_string(),
    ));
    let opts = UxExploreOptions {
        out_dir: td.path().to_path_buf(),
        use_cow_snapshots: false,
        ..Default::default()
    };
    let err =
        run_ux_explore_with_backend(&mut backend, "com.example.DemoApp", &opts, false).unwrap_err();
    assert!(err.to_string().contains("did not stay in the foreground"));
}

#[test]
fn explore_respects_max_edges_and_dfs_strategy() {
    let td = tempfile::tempdir().unwrap();
    let mut backend = MockExploreBackend::new_demo();
    let opts = UxExploreOptions {
        out_dir: td.path().to_path_buf(),
        strategy: UxExploreStrategy::Dfs,
        max_depth: 3,
        max_nodes: 10,
        max_edges: 1,
        max_seconds: 30,
        use_cow_snapshots: false,
        ..Default::default()
    };
    let graph = run_ux_explore_with_backend(&mut backend, "com.example.DemoApp", &opts, false)
        .expect("explore must complete");
    assert_eq!(graph.edges.len(), 1);
    assert_eq!(graph.budget.strategy, "dfs");
    assert_eq!(graph.budget.stop_reason, "max_edges_reached");
}

#[test]
fn cow_replay_restores_clean_root_before_replaying_path_avoiding_double_side_effects() {
    // Simulate a realistic iOS app whose cold launch resets the transient nav stack to "home",
    // while persisted data (`branch_counter`) lives in the CoW container!
    struct ColdResetBackend {
        inner: MockExploreBackend,
        observed_counters_on_settings_edges: Vec<usize>,
    }
    impl UxExploreBackend for ColdResetBackend {
        fn udid(&self) -> &str {
            self.inner.udid()
        }
        fn device_name(&self) -> &str {
            self.inner.device_name()
        }
        fn is_iphone_duo(&self) -> bool {
            false
        }
        fn read_app_groups(&self, b: &str) -> AppGroupsInspection {
            self.inner.read_app_groups(b)
        }
        fn launch_app(&mut self, _b: &str, _a: &[String]) -> Result<()> {
            // Cold launch ALWAYS starts at root "home", keeping persisted `branch_counter`!
            self.inner.current_screen = "home".to_string();
            Ok(())
        }
        fn capture_tree(&mut self, d: Option<SimDisplayTarget>) -> Result<UiTreeSnapshot> {
            self.inner.capture_tree(d)
        }
        fn capture_screenshot(&mut self, d: Option<SimDisplayTarget>) -> Result<Vec<u8>> {
            self.inner.capture_screenshot(d)
        }
        fn tap_element(
            &mut self,
            sel: &str,
            pt: (f64, f64),
            d: Option<SimDisplayTarget>,
            ms: u64,
        ) -> Result<UxBackendTapReceipt> {
            if self.inner.current_screen == "settings" {
                self.observed_counters_on_settings_edges
                    .push(self.inner.branch_counter);
            }
            self.inner.tap_element(sel, pt, d, ms)
        }
        fn save_cow_snapshot(&mut self, n: &str, b: &str) -> Result<bool> {
            self.inner.save_cow_snapshot(n, b)
        }
        fn restore_cow_snapshot(&mut self, n: &str, b: &str) -> Result<Vec<String>> {
            self.inner.restore_cow_snapshot(n, b)
        }
        fn recent_crashes(
            &mut self,
            b: &str,
            dsym: Option<&Path>,
        ) -> Result<Vec<SymbolicatedCrashSummary>> {
            self.inner.recent_crashes(b, dsym)
        }
        fn recent_error_logs(&mut self, b: &str, w: u64) -> Result<Vec<String>> {
            self.inner.recent_error_logs(b, w)
        }
        fn apply_variant(&mut self, v: UxVariantKind) -> Result<Option<SimDisplayTarget>> {
            self.inner.apply_variant(v)
        }
        fn restore_baseline_ui(&mut self) -> Result<()> {
            self.inner.restore_baseline_ui()
        }
    }

    let td = tempfile::tempdir().unwrap();
    let mut backend = ColdResetBackend {
        inner: MockExploreBackend::new_demo(),
        observed_counters_on_settings_edges: Vec::new(),
    };
    let opts = UxExploreOptions {
        out_dir: td.path().to_path_buf(),
        max_depth: 2,
        max_nodes: 10,
        max_edges: 12,
        use_cow_snapshots: true,
        ..Default::default()
    };
    let graph = run_ux_explore_with_backend(&mut backend, "com.example.DemoApp", &opts, false)
        .expect("explore must complete");
    assert!(
        !backend.observed_counters_on_settings_edges.is_empty(),
        "expected child edges on settings screen"
    );
    // Every child edge starting from `settings` must see `branch_counter == 1` (path applied ONCE
    // on top of clean `ux_n0`), NEVER `2` (double-applied on top of `ux_n1`)!
    for &cnt in &backend.observed_counters_on_settings_edges {
        assert_eq!(
            cnt, 1,
            "CoW replay executed path side effects more than once: {cnt}"
        );
    }
    assert!(graph.cow_stats.restores_performed >= 2);
}

#[test]
fn detects_external_app_handoff_tcc_allow_guard_scrollbars_variant_crash_and_cancel() {
    // 1. Scrollbars excluded from fingerprint & audit_ux_tree; overlapping unlabeled SwiftUI wrapper deduped.
    let mut tree_with_bars = mk_tree(
        951.0,
        669.0,
        vec![
            mk_el("e1", "PopUpButton", "", "Archie", 20.0, 66.0, 104.0, 44.0),
            mk_el("e2", "Button", "", "", 20.0, 66.0, 104.0, 44.0),
            mk_el(
                "e3",
                "Slider",
                "",
                "Vertical scroll bar, 1 page",
                465.0,
                66.0,
                30.0,
                120.0,
            ),
        ],
    );
    let (cands, skipped) = extract_actionable_candidates(&tree_with_bars, &[], &[]);
    assert_eq!(
        cands.len(),
        1,
        "unlabeled duplicate at same center must be deduped"
    );
    assert_eq!(cands[0].label, "Archie");
    assert!(skipped.iter().any(|s| s.reason == "system_scroll_bar"));
    let findings = audit_ux_tree(
        &tree_with_bars,
        Some("n0"),
        Some(SimDisplayTarget::Primary1),
        None,
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.code == "DUO_HINGE_CREASE_OCCLUSION" || f.code == "SIBLING_OVERLAP"),
        "system scroll bars must not pollute Duo hinge or sibling overlap audits: {findings:?}"
    );
    let (fp_a, _) = compute_state_fingerprint(&tree_with_bars);
    tree_with_bars.elements[2].value = "42%".to_string();
    let (fp_b, _) = compute_state_fingerprint(&tree_with_bars);
    assert_eq!(
        fp_a, fp_b,
        "scrollbar value changes must not change fingerprint"
    );

    // 2. TCC permission alert blocks "Allow" and "OK", while normal screen allows "Allow".
    let tcc_tree = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el(
                "e1",
                "StaticText",
                "",
                "“Scamp” Would Like to Send You Notifications",
                40.0,
                300.0,
                300.0,
                40.0,
            ),
            mk_el("e2", "Button", "", "Don't Allow", 40.0, 400.0, 140.0, 44.0),
            mk_el("e3", "Button", "", "Allow", 200.0, 400.0, 140.0, 44.0),
        ],
    );
    let (tcc_cands, tcc_skipped) = extract_actionable_candidates(&tcc_tree, &[], &[]);
    assert!(
        tcc_cands.is_empty(),
        "both Don't Allow and Allow must be blocked on TCC alert"
    );
    assert_eq!(tcc_skipped.len(), 2);

    let normal_tree = mk_tree(
        393.0,
        852.0,
        vec![mk_el(
            "e1",
            "Button",
            "btn_allow_sync",
            "Allow",
            40.0,
            200.0,
            140.0,
            44.0,
        )],
    );
    let (norm_cands, _) = extract_actionable_candidates(&normal_tree, &[], &[]);
    assert_eq!(
        norm_cands.len(),
        1,
        "non-TCC screen Allow button stays explorable"
    );

    // 3. AX frontmost Application name switch catches Safari handoff even when target stays running.
    let td = tempfile::tempdir().unwrap();
    let mut b = MockExploreBackend::new_demo();
    b.screens.get_mut("home").unwrap().tree.elements.insert(
        0,
        mk_el("app0", "Application", "", "DemoApp", 0.0, 0.0, 393.0, 852.0),
    );
    b.screens.insert(
        "safari".to_string(),
        MockScreen {
            tree: mk_tree(
                393.0,
                852.0,
                vec![
                    mk_el("app1", "Application", "", "Safari", 0.0, 0.0, 393.0, 852.0),
                    mk_el("s1", "Button", "url", "Address", 20.0, 60.0, 300.0, 44.0),
                ],
            ),
            png: solid_png(250, 250, 255),
        },
    );
    b.transitions.insert(
        ("home".to_string(), "id:btn_settings".to_string()),
        "safari".to_string(),
    );
    let opts = UxExploreOptions {
        out_dir: td.path().to_path_buf(),
        max_depth: 2,
        max_edges: 1,
        use_cow_snapshots: false,
        ..Default::default()
    };
    let g = run_ux_explore_with_backend(&mut b, "com.example.DemoApp", &opts, false).unwrap();
    assert_eq!(g.edges[0].status, "app_escaped");
    assert_eq!(
        g.summary.nodes_discovered, 1,
        "Safari must not be added as an app node"
    );

    // 4. Cooperative cancellation yields stop_reason="cancelled" and verdict="unverified".
    let td_cancel = tempfile::tempdir().unwrap();
    let mut b_cancel = MockExploreBackend::new_demo();
    let cancel = Arc::new(AtomicBool::new(true));
    let g_cancel = run_ux_explore_with_backend_and_cancel(
        &mut b_cancel,
        "com.example.DemoApp",
        &UxExploreOptions {
            out_dir: td_cancel.path().to_path_buf(),
            use_cow_snapshots: false,
            ..Default::default()
        },
        false,
        Some(cancel),
    )
    .unwrap();
    assert_eq!(g_cancel.budget.stop_reason, "cancelled");
    assert_eq!(g_cancel.verdict, "unverified");
    assert!(!g_cancel.ok);

    // 5. App crash/SpringBoard during variant check fails closed as VARIANT_CHECK_FAILED.
    let td_var = tempfile::tempdir().unwrap();
    let mut b_var = MockExploreBackend::new_demo();
    b_var.variant_screens.insert(
        ("home".to_string(), "dark".to_string()),
        MockScreen {
            tree: mk_tree(
                393.0,
                852.0,
                vec![mk_el(
                    "sb",
                    "Application",
                    "",
                    "SpringBoard",
                    0.0,
                    0.0,
                    393.0,
                    852.0,
                )],
            ),
            png: solid_png(0, 0, 0),
        },
    );
    let g_var = run_ux_explore_with_backend(
        &mut b_var,
        "com.example.DemoApp",
        &UxExploreOptions {
            out_dir: td_var.path().to_path_buf(),
            max_edges: 1,
            check_variants: vec![UxVariantKind::Dark],
            use_cow_snapshots: false,
            ..Default::default()
        },
        false,
    )
    .unwrap();
    assert!(g_var.summary.variant_failures >= 1);
    assert!(g_var
        .findings
        .iter()
        .any(|f| f.code == "VARIANT_CHECK_FAILED"));
}

#[test]
fn viewport_overflow_is_error_and_ignores_system_keyboard_candidate_bar() {
    let tree = mk_tree(
        393.0,
        852.0,
        vec![
            // Real app button overflowing horizontally beyond 393pt viewport -> MUST be "error"!
            mk_el(
                "e1",
                "Button",
                "checkout_btn",
                "Proceed to Checkout",
                260.0,
                180.0,
                220.0,
                48.0,
            ),
            // Real app CTA whose identifier contains "uikb" ("quikbuy_cta") -> MUST NOT be skipped!
            mk_el(
                "e2",
                "Button",
                "quikbuy_cta",
                "QuikBuy Now",
                300.0,
                260.0,
                160.0,
                48.0,
            ),
            // Real app chat input bar sitting directly above the open keyboard candidate bar
            // (y=496..536, right above candidate bar at y=540) -> MUST NOT be hidden!
            mk_el(
                "e3",
                "Button",
                "chat_send_btn",
                "Send Message",
                320.0,
                496.0,
                120.0,
                40.0,
            ),
            // Private UIKit chrome role with empty identifier -> skipped; with explicit app id -> audited!
            mk_el(
                "priv_skip",
                "_UIButtonBarButton",
                "",
                "",
                340.0,
                60.0,
                100.0,
                44.0,
            ),
            mk_el(
                "e4",
                "_UIButtonBarButton",
                "custom_bar_btn",
                "Share",
                340.0,
                110.0,
                100.0,
                44.0,
            ),
            // System iOS software keyboard & predictive candidate bar elements extending off-screen
            // -> MUST NEVER be blamed on the app!
            mk_el(
                "kb_bar",
                "TUICandidateBar",
                "CandidateBar",
                "",
                0.0,
                540.0,
                470.0,
                44.0,
            ),
            mk_el(
                "kb1",
                "TUICandidateCell",
                "CandidateBar",
                "suggestion_overflow",
                310.0,
                540.0,
                160.0,
                40.0,
            ),
            // Generic unlabeled Button strictly inside TUICandidateBar rect -> excluded
            mk_el(
                "kb_inner",
                "Button",
                "",
                "predicted_word",
                330.0,
                542.0,
                120.0,
                38.0,
            ),
            mk_el(
                "kb2",
                "UIKeyboardLayoutStar",
                "_UIKBCompatInputView",
                "Keyboard",
                0.0,
                584.0,
                410.0,
                268.0,
            ),
            mk_el("kb3", "Key", "return", "return", 320.0, 740.0, 90.0, 44.0),
        ],
    );

    let findings = audit_ux_tree(&tree, Some("n0"), None, None);
    let mut overflow_refs: Vec<(&str, &str)> = findings
        .iter()
        .filter(|f| f.code == "VIEWPORT_OVERFLOW")
        .map(|f| (f.element_ref.as_deref().unwrap_or(""), f.severity.as_str()))
        .collect();
    overflow_refs.sort_unstable();
    assert_eq!(
        overflow_refs,
        vec![
            ("e1", "error"),
            ("e2", "error"),
            ("e3", "error"),
            ("e4", "error"),
        ],
        "real app controls (including 'quikbuy_cta' and chat input bar above keyboard) must raise error VIEWPORT_OVERFLOW while keyboard/candidate chrome is excluded: {findings:?}"
    );

    // Without a software keyboard open, a standalone app button labeled "Emoji" or "Dictation"
    // must NEVER trigger keyboard suppression and must still be audited.
    let no_kb_tree = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el(
                "app_emoji",
                "Button",
                "emoji_picker_btn",
                "Emoji",
                330.0,
                740.0,
                100.0,
                44.0,
            ),
            mk_el(
                "app_dict",
                "Button",
                "voice_btn",
                "Dictation",
                340.0,
                790.0,
                90.0,
                44.0,
            ),
        ],
    );
    let no_kb_overflows: Vec<UxFinding> = audit_ux_tree(&no_kb_tree, Some("n1"), None, None)
        .into_iter()
        .filter(|f| f.code == "VIEWPORT_OVERFLOW")
        .collect();
    assert_eq!(
        no_kb_overflows.len(),
        2,
        "standalone Emoji/Dictation app buttons must not suppress overflow auditing: {no_kb_overflows:?}"
    );
    assert!(no_kb_overflows.iter().all(|f| f.severity == "error"));
}

#[test]
fn occluded_elements_behind_sheet_are_excluded_from_audit_and_title_picks_sheet_header() {
    use crate::occlusion::{OcclusionScan, UiOcclusion};

    let tree = mk_tree(
        393.0,
        852.0,
        vec![
            // Background screen behind modal sheet (covered by sheet container)
            mk_el(
                "bg_nav",
                "NavigationBar",
                "home_nav",
                "Home Dashboard",
                0.0,
                44.0,
                393.0,
                44.0,
            ),
            mk_el(
                "bg_cta",
                "Button",
                "bg_cta",
                "Background Action",
                280.0,
                220.0,
                200.0,
                48.0,
            ),
            mk_el(
                "bg_tiny", "Button", "bg_tiny", "Tiny", 20.0, 300.0, 20.0, 20.0,
            ),
            mk_el(
                "bg_trunc",
                "StaticText",
                "bg_trunc",
                "Very long background copy truncated...",
                20.0,
                340.0,
                220.0,
                24.0,
            ),
            mk_el(
                "bg_overlap",
                "Button",
                "bg_overlap",
                "Behind Sheet",
                40.0,
                200.0,
                200.0,
                48.0,
            ),
            // Visible modal sheet elements on top
            mk_el(
                "sh_title",
                "Heading",
                "sheet_title",
                "Confirm Transfer",
                24.0,
                110.0,
                260.0,
                32.0,
            ),
            mk_el(
                "sh_body",
                "StaticText",
                "sheet_body",
                "Sheet Details",
                40.0,
                205.0,
                240.0,
                28.0,
            ),
            mk_el(
                "sh_ok",
                "Button",
                "confirm_btn",
                "Confirm",
                24.0,
                320.0,
                160.0,
                48.0,
            ),
            // Uncovered sheet button intentionally overflowing viewport -> MUST still be flagged!
            mk_el(
                "sh_overflow",
                "Button",
                "sheet_overflow_btn",
                "Overflow Sheet CTA",
                300.0,
                400.0,
                160.0,
                48.0,
            ),
        ],
    );

    let occlusion = OcclusionScan {
        unchecked: Vec::new(),
        status: "checked".into(),
        hit_tests: 5,
        covered: vec![
            UiOcclusion {
                ref_id: "bg_nav".into(),
                covered_by: "Group (0,62 393x790)".into(),
            },
            UiOcclusion {
                ref_id: "bg_cta".into(),
                covered_by: "Group (0,62 393x790)".into(),
            },
            UiOcclusion {
                ref_id: "bg_tiny".into(),
                covered_by: "Group (0,62 393x790)".into(),
            },
            UiOcclusion {
                ref_id: "bg_trunc".into(),
                covered_by: "Group (0,62 393x790)".into(),
            },
            UiOcclusion {
                ref_id: "bg_overlap".into(),
                covered_by: "Group (0,62 393x790)".into(),
            },
        ],
        reason: None,
    };

    // 1. Audit excludes covered background controls/texts (zero false positives for bg_*),
    //    while still flagging uncovered bugs on the sheet itself (`sh_overflow`).
    let findings = audit_ux_tree_with_occlusion(&tree, Some(&occlusion), Some("n1"), None, None);
    assert!(
        findings
            .iter()
            .all(|f| !f.element_ref.as_deref().unwrap_or("").starts_with("bg_")),
        "covered background elements behind sheet must never produce findings: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == "VIEWPORT_OVERFLOW"
                && f.element_ref.as_deref() == Some("sh_overflow")),
        "uncovered sheet elements must still be audited: {findings:?}"
    );
    assert!(
        !findings.iter().any(|f| f.code == "CONTROL_OVERLAPS_TEXT"),
        "covered background button must not trigger CONTROL_OVERLAPS_TEXT against sheet text: {findings:?}"
    );

    // 2. Sheet node title picks the visible sheet heading instead of covered background nav bar,
    //    AND the state fingerprint hash stays 100% deterministic even if an intermittent hit-test
    //    miss drops some/all occlusion entries on a repeated visit.
    let (fp_sheet_full, sheet_title) =
        compute_state_fingerprint_with_occlusion(&tree, Some(&occlusion));
    assert_eq!(sheet_title, "Confirm Transfer");

    let partial_occlusion = OcclusionScan {
        unchecked: Vec::new(),
        status: "checked".into(),
        hit_tests: 2,
        covered: vec![UiOcclusion {
            ref_id: "bg_nav".into(),
            covered_by: "Group (0,62 393x790)".into(),
        }],
        reason: Some("1 hit test(s) failed: transient timeout".into()),
    };
    let (fp_sheet_partial, partial_title) =
        compute_state_fingerprint_with_occlusion(&tree, Some(&partial_occlusion));
    let (fp_sheet_none, _) = compute_state_fingerprint_with_occlusion(&tree, None);
    assert_eq!(partial_title, "Confirm Transfer");
    assert_eq!(
        fp_sheet_full, fp_sheet_partial,
        "state fingerprint must not drift when a live occlusion hit test intermittently fails"
    );
    assert_eq!(
        fp_sheet_full, fp_sheet_none,
        "state fingerprint must remain deterministic purely from the accessibility tree"
    );

    // 3. Actionable candidate extraction skips covered background buttons with `occluded_by_overlay`.
    let (cands, skipped) =
        extract_actionable_candidates_with_occlusion(&tree, Some(&occlusion), &[], &[]);
    assert!(
        cands.iter().all(|c| !c.ref_id.starts_with("bg_")),
        "covered background buttons must not be queued as tap candidates: {cands:?}"
    );
    assert!(cands.iter().any(|c| c.ref_id == "sh_ok"));
    assert!(skipped
        .iter()
        .any(|s| s.ref_id == "bg_overlap" && s.reason == "occluded_by_overlay"));

    // 4. Medium-detent bottom sheet (heading below 35% height, background nav covered) still picks
    //    its own visible Heading instead of an arbitrary Button label.
    let medium_sheet_tree = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el(
                "bg_nav",
                "NavigationBar",
                "home_nav",
                "Home Dashboard",
                0.0,
                44.0,
                393.0,
                44.0,
            ),
            mk_el(
                "sh_close",
                "Button",
                "close_btn",
                "Close",
                320.0,
                440.0,
                52.0,
                44.0,
            ),
            mk_el(
                "sh_head",
                "Heading",
                "filter_heading",
                "Filter Options",
                24.0,
                448.0,
                200.0,
                32.0,
            ),
        ],
    );
    let medium_occ = OcclusionScan {
        unchecked: Vec::new(),
        status: "checked".into(),
        hit_tests: 1,
        covered: vec![UiOcclusion {
            ref_id: "bg_nav".into(),
            covered_by: "UIDimmingView (0,0 393x852)".into(),
        }],
        reason: None,
    };
    let (_fp_med, med_title) =
        compute_state_fingerprint_with_occlusion(&medium_sheet_tree, Some(&medium_occ));
    assert_eq!(med_title, "Filter Options");
}

#[test]
fn rejects_ios27_and_localized_springboard_and_blank_frames_as_root_n0() {
    use crate::capture::{is_app_ui_ready_tree, is_springboard_ax_root};

    // 1. iOS 27.3 SpringBoard (`Home screen icons`, `spotlight-pill`, `Fitness`/`Watch`, clock `'10:54'`)
    let sb_ios27 = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el("e1", "StaticText", "", "10:54", 16.0, 14.0, 56.0, 20.0),
            mk_el(
                "e2",
                "Group",
                "Home screen icons",
                "Home screen icons",
                0.0,
                90.0,
                393.0,
                620.0,
            ),
            mk_el("e3", "Icon", "Fitness", "Fitness", 24.0, 120.0, 64.0, 64.0),
            mk_el("e4", "Icon", "Watch", "Watch", 110.0, 120.0, 64.0, 64.0),
            mk_el(
                "e5",
                "Slider",
                "spotlight-pill",
                "Search",
                140.0,
                730.0,
                110.0,
                32.0,
            ),
        ],
    );
    assert!(is_springboard_ax_root(&sb_ios27));
    assert!(!is_app_ui_ready_tree(&sb_ios27, None));

    // 2. Pruned iOS 27.3 Home Screen with clock `'10:54'` + `Fitness`/`Watch` icons and no Application root
    let sb_clock_icons = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el("e1", "StaticText", "", "10:54", 16.0, 14.0, 56.0, 20.0),
            mk_el("e2", "Icon", "", "Fitness", 24.0, 120.0, 64.0, 64.0),
            mk_el("e3", "Icon", "", "Watch", 110.0, 120.0, 64.0, 64.0),
        ],
    );
    assert!(is_springboard_ax_root(&sb_clock_icons));
    assert!(!is_app_ui_ready_tree(&sb_clock_icons, None));

    // 3. Localized Chinese SpringBoard (`主屏幕` + `Home screen icons`)
    let sb_zh = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el("e0", "Application", "", "主屏幕", 0.0, 0.0, 393.0, 852.0),
            mk_el(
                "e1",
                "Group",
                "Home screen icons",
                "",
                0.0,
                90.0,
                393.0,
                620.0,
            ),
            mk_el("e2", "Button", "地图", "地图", 24.0, 120.0, 64.0, 64.0),
        ],
    );
    assert!(is_springboard_ax_root(&sb_zh));
    assert!(!is_app_ui_ready_tree(&sb_zh, None));

    // 4. Real Settings app exposing rows titled `"Fitness"` and `"Watch"` is NOT SpringBoard!
    let real_settings = mk_tree(
        393.0,
        852.0,
        vec![
            mk_el(
                "e0",
                "Application",
                "com.apple.Preferences",
                "Settings",
                0.0,
                0.0,
                393.0,
                852.0,
            ),
            mk_el(
                "e1",
                "Cell",
                "fitness_row",
                "Fitness",
                16.0,
                120.0,
                360.0,
                44.0,
            ),
            mk_el("e2", "Cell", "watch_row", "Watch", 16.0, 170.0, 360.0, 44.0),
        ],
    );
    assert!(!is_springboard_ax_root(&real_settings));
    assert!(is_app_ui_ready_tree(&real_settings, None));

    // 5. `run_ux_explore_with_backend` MUST fail closed and never mint SpringBoard as root n0.
    for (name, tree) in [
        ("ios27", sb_ios27),
        ("clock_icons", sb_clock_icons),
        ("zh_sb", sb_zh),
    ] {
        let td = tempfile::tempdir().unwrap();
        let mut backend = MockExploreBackend::new_demo();
        backend.screens.insert(
            "home".to_string(),
            MockScreen {
                tree,
                png: solid_png(240, 240, 240),
            },
        );
        let opts = UxExploreOptions {
            out_dir: td.path().join(name),
            max_depth: 2,
            max_nodes: 8,
            max_edges: 8,
            use_cow_snapshots: false,
            ..UxExploreOptions::default()
        };
        let err = run_ux_explore_with_backend(&mut backend, "com.example.DemoApp", &opts, false)
            .expect_err("SpringBoard root must be rejected");
        assert!(
            format!("{err:#}").contains("springboard=true"),
            "case {name}: expected springboard=true error, got {err:#}"
        );
        assert_eq!(
            backend.taps_executed, 0,
            "case {name}: explorer must never tap SpringBoard icons"
        );
    }

    // 6. Blank/uniform root PNG fails closed when backend enforces non-blank screenshots.
    struct StrictBlankRootBackend(MockExploreBackend);
    impl UxExploreBackend for StrictBlankRootBackend {
        fn udid(&self) -> &str {
            self.0.udid()
        }
        fn device_name(&self) -> &str {
            self.0.device_name()
        }
        fn is_iphone_duo(&self) -> bool {
            self.0.is_iphone_duo()
        }
        fn requires_non_blank_screenshots(&self) -> bool {
            true
        }
        fn read_app_groups(&self, b: &str) -> AppGroupsInspection {
            self.0.read_app_groups(b)
        }
        fn launch_app(&mut self, b: &str, a: &[String]) -> Result<()> {
            self.0.launch_app(b, a)
        }
        fn capture_tree(&mut self, d: Option<SimDisplayTarget>) -> Result<UiTreeSnapshot> {
            self.0.capture_tree(d)
        }
        fn capture_screenshot(&mut self, _d: Option<SimDisplayTarget>) -> Result<Vec<u8>> {
            Ok(solid_png(255, 255, 255))
        }
        fn tap_element(
            &mut self,
            s: &str,
            p: (f64, f64),
            d: Option<SimDisplayTarget>,
            ms: u64,
        ) -> Result<UxBackendTapReceipt> {
            self.0.tap_element(s, p, d, ms)
        }
        fn save_cow_snapshot(&mut self, n: &str, b: &str) -> Result<bool> {
            self.0.save_cow_snapshot(n, b)
        }
        fn restore_cow_snapshot(&mut self, n: &str, b: &str) -> Result<Vec<String>> {
            self.0.restore_cow_snapshot(n, b)
        }
        fn recent_crashes(
            &mut self,
            b: &str,
            d: Option<&Path>,
        ) -> Result<Vec<SymbolicatedCrashSummary>> {
            self.0.recent_crashes(b, d)
        }
        fn recent_error_logs(&mut self, b: &str, w: u64) -> Result<Vec<String>> {
            self.0.recent_error_logs(b, w)
        }
        fn apply_variant(&mut self, v: UxVariantKind) -> Result<Option<SimDisplayTarget>> {
            self.0.apply_variant(v)
        }
        fn restore_baseline_ui(&mut self) -> Result<()> {
            self.0.restore_baseline_ui()
        }
    }

    let td = tempfile::tempdir().unwrap();
    let mut strict_backend = StrictBlankRootBackend(MockExploreBackend::new_demo());
    let opts = UxExploreOptions {
        out_dir: td.path().join("blank_root"),
        use_cow_snapshots: false,
        ..UxExploreOptions::default()
    };
    let err = run_ux_explore_with_backend(&mut strict_backend, "com.example.DemoApp", &opts, false)
        .expect_err("blank white root PNG must fail closed");
    assert!(
        format!("{err:#}").contains("blank/uniform"),
        "expected blank/uniform error, got {err:#}"
    );
}

fn png_with_changed_pixels(
    width: u32,
    height: u32,
    base: [u8; 4],
    changed_pixels: usize,
) -> Vec<u8> {
    let total = (width as usize) * (height as usize);
    let mut pixels = Vec::with_capacity(total * 4);
    for idx in 0..total {
        if idx < changed_pixels {
            pixels.extend_from_slice(&[
                base[0].wrapping_add(120),
                base[1].wrapping_add(120),
                base[2].wrapping_add(120),
                255,
            ]);
        } else {
            pixels.extend_from_slice(&base);
        }
    }
    encode_png_rgba(&RgbaImage {
        width,
        height,
        pixels,
    })
    .unwrap()
}

#[test]
fn explore_png_diff_error_records_none_without_dead_tap_and_subthreshold_emits_dead_tap() {
    struct CustomShotBackend {
        inner: MockExploreBackend,
        before_png: Vec<u8>,
        after_png: Vec<u8>,
    }

    impl UxExploreBackend for CustomShotBackend {
        fn udid(&self) -> &str {
            self.inner.udid()
        }
        fn device_name(&self) -> &str {
            self.inner.device_name()
        }
        fn is_iphone_duo(&self) -> bool {
            self.inner.is_iphone_duo()
        }
        fn read_app_groups(&self, b: &str) -> AppGroupsInspection {
            self.inner.read_app_groups(b)
        }
        fn launch_app(&mut self, b: &str, a: &[String]) -> Result<()> {
            self.inner.launch_app(b, a)
        }
        fn capture_tree(&mut self, d: Option<SimDisplayTarget>) -> Result<UiTreeSnapshot> {
            self.inner.capture_tree(d)
        }
        fn capture_screenshot(&mut self, _d: Option<SimDisplayTarget>) -> Result<Vec<u8>> {
            if self.inner.taps_executed == 0 {
                Ok(self.before_png.clone())
            } else {
                Ok(self.after_png.clone())
            }
        }
        fn tap_element(
            &mut self,
            s: &str,
            p: (f64, f64),
            d: Option<SimDisplayTarget>,
            ms: u64,
        ) -> Result<UxBackendTapReceipt> {
            self.inner.tap_element(s, p, d, ms)
        }
        fn save_cow_snapshot(&mut self, n: &str, b: &str) -> Result<bool> {
            self.inner.save_cow_snapshot(n, b)
        }
        fn restore_cow_snapshot(&mut self, n: &str, b: &str) -> Result<Vec<String>> {
            self.inner.restore_cow_snapshot(n, b)
        }
        fn recent_crashes(
            &mut self,
            b: &str,
            d: Option<&Path>,
        ) -> Result<Vec<SymbolicatedCrashSummary>> {
            self.inner.recent_crashes(b, d)
        }
        fn recent_error_logs(&mut self, b: &str, w: u64) -> Result<Vec<String>> {
            self.inner.recent_error_logs(b, w)
        }
        fn apply_variant(&mut self, v: UxVariantKind) -> Result<Option<SimDisplayTarget>> {
            self.inner.apply_variant(v)
        }
        fn restore_baseline_ui(&mut self) -> Result<()> {
            self.inner.restore_baseline_ui()
        }
    }

    let make_single_button_backend = |before_png: Vec<u8>, after_png: Vec<u8>| {
        let mut inner = MockExploreBackend::new_demo();
        inner.screens.clear();
        inner.transitions.clear();
        inner.crash_triggers.clear();
        inner.screens.insert(
            "home".to_string(),
            MockScreen {
                tree: mk_tree(
                    393.0,
                    852.0,
                    vec![
                        mk_el("e1", "Heading", "hdr", "Home", 20.0, 60.0, 200.0, 32.0),
                        mk_el(
                            "e2",
                            "Button",
                            "btn_probe",
                            "Probe Button",
                            20.0,
                            160.0,
                            140.0,
                            48.0,
                        ),
                    ],
                ),
                png: before_png.clone(),
            },
        );
        CustomShotBackend {
            inner,
            before_png,
            after_png,
        }
    };

    // 1. Dimension mismatch on fold/rotation makes compare_png_bytes return Err ->
    // visual_mismatch_pct must be None and NO DEAD_TAP finding may be emitted.
    let td1 = tempfile::tempdir().unwrap();
    let mut b_dim_err = make_single_button_backend(
        png_with_changed_pixels(100, 100, [240, 240, 240, 255], 0),
        png_with_changed_pixels(200, 100, [240, 240, 240, 255], 0),
    );
    let opts1 = UxExploreOptions {
        out_dir: td1.path().to_path_buf(),
        max_depth: 1,
        max_edges: 2,
        use_cow_snapshots: false,
        ..Default::default()
    };
    let g_err =
        run_ux_explore_with_backend(&mut b_dim_err, "com.example.DemoApp", &opts1, false).unwrap();
    assert_eq!(g_err.edges.len(), 1);
    let e_err = &g_err.edges[0];
    assert_eq!(e_err.visual_mismatch_pct, None);
    assert!(!e_err.dead_tap);
    assert_eq!(g_err.summary.dead_taps, 0);
    assert!(
        !g_err.findings.iter().any(|f| f.code == "DEAD_TAP"),
        "PNG diff error must not emit DEAD_TAP: {:?}",
        g_err.findings
    );
    let serialized_err = serde_json::to_value(e_err).unwrap();
    assert!(
        serialized_err.get("visual_mismatch_pct").is_none(),
        "None visual_mismatch_pct must omit bogus numeric values: {serialized_err}"
    );

    // 2. Sub-threshold diff (5 of 10,000 pixels = 0.05% < UX_DEAD_TAP_MAX_MISMATCH_PCT=0.08%) ->
    // visual_mismatch_pct == Some(0.05) and DEAD_TAP IS emitted.
    let td2 = tempfile::tempdir().unwrap();
    let mut b_dead = make_single_button_backend(
        png_with_changed_pixels(100, 100, [240, 240, 240, 255], 0),
        png_with_changed_pixels(100, 100, [240, 240, 240, 255], 5),
    );
    let opts2 = UxExploreOptions {
        out_dir: td2.path().to_path_buf(),
        max_depth: 1,
        max_edges: 2,
        use_cow_snapshots: false,
        ..Default::default()
    };
    let g_dead =
        run_ux_explore_with_backend(&mut b_dead, "com.example.DemoApp", &opts2, false).unwrap();
    assert_eq!(g_dead.edges.len(), 1);
    let e_dead = &g_dead.edges[0];
    assert_eq!(e_dead.visual_mismatch_pct, Some(0.05));
    assert!(e_dead.dead_tap);
    assert_eq!(g_dead.summary.dead_taps, 1);
    let dead_finding = e_dead
        .findings
        .iter()
        .find(|f| f.code == "DEAD_TAP")
        .expect("sub-threshold visual diff must emit DEAD_TAP");
    assert!(
        dead_finding.message.contains("0.050%"),
        "expected formatted mismatch pct in DEAD_TAP message: {}",
        dead_finding.message
    );

    // 3. Old JSON reports with numeric, null, or omitted visual_mismatch_pct deserialize cleanly.
    let mut legacy_val = serde_json::to_value(e_dead).unwrap();
    legacy_val["visual_mismatch_pct"] = serde_json::json!(12.34);
    let parsed_num: UxExploreEdge = serde_json::from_value(legacy_val.clone()).unwrap();
    assert_eq!(parsed_num.visual_mismatch_pct, Some(12.34));

    legacy_val["visual_mismatch_pct"] = serde_json::Value::Null;
    let parsed_null: UxExploreEdge = serde_json::from_value(legacy_val.clone()).unwrap();
    assert_eq!(parsed_null.visual_mismatch_pct, None);

    legacy_val
        .as_object_mut()
        .unwrap()
        .remove("visual_mismatch_pct");
    let parsed_missing: UxExploreEdge = serde_json::from_value(legacy_val).unwrap();
    assert_eq!(parsed_missing.visual_mismatch_pct, None);
}
