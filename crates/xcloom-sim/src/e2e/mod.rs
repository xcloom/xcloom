//! Declarative YAML E2E flow runner (`xcloom e2e run`) and Maestro YAML migrator
//! (`xcloom e2e import-maestro`).

pub mod maestro;
pub mod runner;
pub mod schema;

pub use maestro::{
    convert_maestro_yaml_str, import_maestro_path, render_maestro_migration_human,
    ConvertedMaestroFlow, MaestroMigrationReport, ManualMigrationItem, MigratedFlowSummary,
};
pub use runner::{
    render_e2e_report_human, run_e2e_path, run_e2e_path_with_driver, DaemonE2eDriver, E2eDriver,
    E2eFlowReport, E2eRunOptions, E2eRunReport, E2eStepReport,
};
pub use schema::{
    discover_e2e_flow_files, load_e2e_flow_file, parse_e2e_flow_yaml, E2eAssertStep, E2eAwaitStep,
    E2eDiffUiStep, E2eFlowSpec, E2eLaunchStep, E2eScreenshotStep, E2eScrollStep, E2eStep,
    E2eSwipeStep, E2eTapStep, E2eTypeStep,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::DaemonSnapshotResult;
    use crate::png_diff::{encode_png_rgba, RgbaImage};
    use crate::session::SettleMode;
    use crate::tree::{format_agent_snapshot, UiElementNode, UiTreeSnapshot};
    use anyhow::Result;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::Duration;

    fn solid_png(r: u8, g: u8, b: u8) -> Vec<u8> {
        let mut pixels = Vec::with_capacity(16 * 16 * 4);
        for _ in 0..(16 * 16) {
            pixels.extend_from_slice(&[r, g, b, 255]);
        }
        encode_png_rgba(&RgbaImage {
            width: 16,
            height: 16,
            pixels,
        })
        .unwrap()
    }

    fn rendered_ui_png(r: u8, g: u8, b: u8) -> Vec<u8> {
        let mut pixels = Vec::with_capacity(20 * 20 * 4);
        for y in 0..20u32 {
            let px = if y < 10 {
                [r, g, b, 255]
            } else {
                [r.saturating_sub(180), g.saturating_sub(120), 40, 255]
            };
            for _ in 0..20u32 {
                pixels.extend_from_slice(&px);
            }
        }
        encode_png_rgba(&RgbaImage {
            width: 20,
            height: 20,
            pixels,
        })
        .unwrap()
    }

    struct MockE2eDriver {
        log: Mutex<Vec<String>>,
        screen_state: Mutex<usize>,
        png_rgb: (u8, u8, u8),
        blank_screenshot: bool,
        /// When `false`, `snapshot` returns an empty AX tree (static launch screen).
        ax_app_ui: bool,
        /// On the About screen: a status text with this label, drawn as the second string.
        status_text: Option<(&'static str, &'static str)>,
    }

    impl MockE2eDriver {
        fn new() -> Self {
            Self {
                log: Mutex::new(Vec::new()),
                screen_state: Mutex::new(0),
                png_rgb: (240, 240, 245),
                blank_screenshot: false,
                ax_app_ui: true,
                status_text: None,
            }
        }

        /// The About screen shows a status text labelled `label` that the screen draws as
        /// `drawn`.
        fn with_status_text(label: &'static str, drawn: &'static str) -> Self {
            Self {
                status_text: Some((label, drawn)),
                ..Self::new()
            }
        }

        /// Solid white frame and no app UI in the AX tree: a real blank window.
        fn with_blank_screenshot() -> Self {
            Self {
                blank_screenshot: true,
                png_rgb: (255, 255, 255),
                ax_app_ui: false,
                ..Self::new()
            }
        }

        /// Solid white frame while the AX tree shows rendered app UI: a sparse empty-state screen.
        fn with_sparse_screenshot_and_app_ui() -> Self {
            Self {
                blank_screenshot: true,
                png_rgb: (255, 255, 255),
                ax_app_ui: true,
                ..Self::new()
            }
        }
    }

    impl E2eDriver for MockE2eDriver {
        fn ensure_ready(&self) -> Result<()> {
            Ok(())
        }

        fn launch(
            &self,
            _udid: &str,
            bundle_id: &str,
            _args: &[String],
            terminate_existing: bool,
            clear_state: bool,
            _inspect: bool,
            _inspect_port: Option<u16>,
            settle_ms: u64,
        ) -> Result<String> {
            self.log.lock().unwrap().push(format!(
                "launch:{bundle_id}:term={terminate_existing}:clear={clear_state}:settle={settle_ms}"
            ));
            *self.screen_state.lock().unwrap() = 0;
            Ok(format!("launched {bundle_id}"))
        }

        fn snapshot(
            &self,
            udid: &str,
            _include_private_views: bool,
        ) -> Result<DaemonSnapshotResult> {
            self.log.lock().unwrap().push("snapshot".into());
            let st = *self.screen_state.lock().unwrap();
            let elements = if !self.ax_app_ui {
                Vec::new()
            } else if st == 0 {
                vec![
                    UiElementNode {
                        ref_id: "e1".into(),
                        role: "Button".into(),
                        identifier: "general_row".into(),
                        label: "General".into(),
                        value: String::new(),
                        enabled: true,
                        focused: false,
                        selected: false,
                        x: 16.0,
                        y: 200.0,
                        width: 361.0,
                        height: 44.0,
                        depth: 1,
                    },
                    UiElementNode {
                        ref_id: "e2".into(),
                        role: "TextField".into(),
                        identifier: "search_field".into(),
                        label: "Search".into(),
                        value: String::new(),
                        enabled: true,
                        focused: false,
                        selected: false,
                        x: 16.0,
                        y: 100.0,
                        width: 361.0,
                        height: 36.0,
                        depth: 1,
                    },
                ]
            } else {
                let mut about = vec![UiElementNode {
                    ref_id: "e1".into(),
                    role: "Button".into(),
                    identifier: "about_row".into(),
                    label: "About".into(),
                    value: String::new(),
                    enabled: true,
                    focused: false,
                    selected: false,
                    x: 16.0,
                    y: 160.0,
                    width: 361.0,
                    height: 44.0,
                    depth: 1,
                }];
                if let Some((label, _)) = self.status_text {
                    about.push(UiElementNode {
                        ref_id: "e2".into(),
                        role: "StaticText".into(),
                        identifier: "status".into(),
                        label: label.into(),
                        value: String::new(),
                        enabled: true,
                        focused: false,
                        selected: false,
                        x: 16.0,
                        y: 220.0,
                        width: 200.0,
                        height: 22.0,
                        depth: 1,
                    });
                }
                about
            };
            let snap = UiTreeSnapshot {
                udid: udid.to_string(),
                viewport_width: 393.0,
                viewport_height: 852.0,
                element_count: elements.len(),
                elements,
            };
            let compact_text = format_agent_snapshot(&snap, &["ax".into()]);
            Ok(DaemonSnapshotResult {
                udid: udid.to_string(),
                snapshot: snap,
                compact_text,
                sources: vec!["ax".into()],
                elapsed_ms: 1,
                under_later_layer: Vec::new(),
            })
        }

        fn tap(
            &self,
            _udid: &str,
            target: &str,
            _settle: SettleMode,
            _after_snapshot: bool,
        ) -> Result<String> {
            self.log.lock().unwrap().push(format!("tap:{target}"));
            if target.contains("General") || target == "@e1" {
                *self.screen_state.lock().unwrap() = 1;
            }
            Ok(format!("tapped {target}"))
        }

        fn type_text(&self, _udid: &str, target: Option<&str>, text: &str) -> Result<String> {
            self.log
                .lock()
                .unwrap()
                .push(format!("type:{target:?}:{text}"));
            Ok(format!("typed {text}"))
        }

        fn swipe(
            &self,
            _udid: &str,
            direction: Option<&str>,
            _distance: f64,
            _start: Option<(f64, f64)>,
            _end: Option<(f64, f64)>,
            _duration_ms: u64,
        ) -> Result<String> {
            self.log
                .lock()
                .unwrap()
                .push(format!("swipe:{direction:?}"));
            *self.screen_state.lock().unwrap() = 1;
            Ok("swiped".into())
        }

        fn button(&self, _udid: &str, button: &str) -> Result<String> {
            self.log.lock().unwrap().push(format!("button:{button}"));
            Ok(format!("button {button}"))
        }

        fn key(&self, _udid: &str, key: &str) -> Result<String> {
            self.log.lock().unwrap().push(format!("key:{key}"));
            Ok(format!("key {key}"))
        }

        fn open_url(&self, _udid: &str, url: &str) -> Result<String> {
            self.log.lock().unwrap().push(format!("open_url:{url}"));
            Ok(format!("opened {url}"))
        }

        fn settle(&self, _udid: &str, _mode: SettleMode) -> Result<String> {
            self.log.lock().unwrap().push("settle".into());
            Ok("settled".into())
        }

        fn screenshot(
            &self,
            _udid: &str,
            out_path: &Path,
            settle_ms: u64,
            allow_blank: bool,
        ) -> Result<(PathBuf, usize)> {
            self.log.lock().unwrap().push(format!(
                "screenshot:{}:settle={settle_ms}:allow_blank={allow_blank}",
                out_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("shot.png")
            ));
            let png = if self.blank_screenshot {
                solid_png(self.png_rgb.0, self.png_rgb.1, self.png_rgb.2)
            } else {
                rendered_ui_png(self.png_rgb.0, self.png_rgb.1, self.png_rgb.2)
            };
            if let Some(p) = out_path.parent().filter(|d| !d.as_os_str().is_empty()) {
                fs::create_dir_all(p)?;
            }
            fs::write(out_path, &png)?;
            Ok((out_path.to_path_buf(), png.len()))
        }

        fn poll_interval(&self) -> Duration {
            Duration::from_millis(5)
        }

        fn recent_crashes(
            &self,
            _app: Option<&str>,
        ) -> Result<Vec<crate::SymbolicatedCrashSummary>> {
            Ok(Vec::new())
        }

        fn recent_error_logs(&self, _udid: &str, _app: Option<&str>) -> Result<Vec<String>> {
            Ok(Vec::new())
        }

        fn assert_view(
            &self,
            udid: &str,
            spec: &crate::assert::SimAssertSpec,
        ) -> Result<crate::SimAssertView> {
            self.log.lock().unwrap().push("assert_view".into());
            let tree = self.snapshot(udid, spec.include_private_views)?.snapshot;
            // Every label is drawn in its frame; the status text as the mock draws it.
            let lines = tree
                .elements
                .iter()
                .map(|el| crate::text_ocr::OcrLine {
                    text: match self.status_text {
                        Some((_, drawn)) if el.identifier == "status" => drawn.into(),
                        _ => el.label.clone(),
                    },
                    confidence: 1.0,
                    x: el.x + 2.0,
                    y: el.y + 2.0,
                    w: (el.width - 4.0).min(190.0),
                    h: el.height - 4.0,
                })
                .collect();
            Ok(crate::SimAssertView {
                tree: Some(tree),
                occlusion: Some(crate::occlusion::OcclusionScan {
                    status: "single_layer".into(),
                    hit_tests: 0,
                    covered: Vec::new(),
                    unchecked: Vec::new(),
                    reason: None,
                }),
                ocr: Some(crate::text_ocr::ScreenOcr::Read(crate::text_ocr::OcrPage {
                    lines,
                })),
            })
        }
    }

    /// An E2E `assert` step judges drawn text the way `xcloom sim assert` does: OCR confirms
    /// a fitting text and catches a cut one, instead of failing every screen with text as not
    /// checked.
    #[test]
    fn e2e_assert_no_truncation_reads_the_screen_with_ocr() {
        let td = tempfile::tempdir().unwrap();
        let flow_path = td.path().join("about.yaml");
        fs::write(
            &flow_path,
            r#"name: about-text
app: com.apple.Preferences
steps:
  - launch: com.apple.Preferences
  - tap: "label:General"
  - assert:
      no_truncation: true
"#,
        )
        .unwrap();
        let fits = MockE2eDriver::with_status_text("Storage almost full", "Storage almost full");
        let report =
            run_e2e_path_with_driver(&flow_path, &E2eRunOptions::default(), &fits).unwrap();
        assert!(report.ok, "{}", render_e2e_report_human(&report));

        let cut = MockE2eDriver::with_status_text("Storage almost full", "Storage alm…");
        let report = run_e2e_path_with_driver(&flow_path, &E2eRunOptions::default(), &cut).unwrap();
        assert!(!report.ok);
        let human = render_e2e_report_human(&report);
        assert!(human.contains("cut with an ellipsis"), "{human}");
    }

    #[test]
    fn e2e_runner_executes_full_declarative_flow_including_await_assert_screenshot_and_diff_ui() {
        let td = tempfile::tempdir().unwrap();
        let baseline = td.path().join("baseline.png");
        fs::write(&baseline, rendered_ui_png(240, 240, 245)).unwrap();

        let flow_path = td.path().join("settings.yaml");
        fs::write(
            &flow_path,
            r#"name: settings-smoke
app: com.apple.Preferences
steps:
  - launch: com.apple.Preferences
  - await:
      visible: "label:General"
      timeout_ms: 1000
  - tap: "label:General"
  - await:
      visible: "label:About"
      timeout_ms: 1000
  - await:
      idle: true
  - assert:
      exists:
        - "label:About"
      not_exists:
        - "label:Nonexistent"
      no_truncation: true
      no_crashes: true
      no_error_logs: true
  - screenshot: out/about.png
  - diff_ui:
      baseline: baseline.png
      max_mismatch_pct: 0.1
"#,
        )
        .unwrap();

        let driver = MockE2eDriver::new();
        let report =
            run_e2e_path_with_driver(&flow_path, &E2eRunOptions::default(), &driver).unwrap();
        assert!(
            report.ok,
            "unexpected failure: {}",
            render_e2e_report_human(&report)
        );
        assert_eq!(report.total_flows, 1);
        assert_eq!(report.passed_flows, 1);
        assert_eq!(report.total_steps, 8);
        assert!(td.path().join("out/about.png").is_file());
    }

    #[test]
    fn maestro_migrator_converts_real_two_doc_flows_roundtrips_and_flags_manual_items() {
        let td = tempfile::tempdir().unwrap();
        let maestro_dir = td.path().join("maestro");
        let out_dir = td.path().join("xcloom-e2e");
        fs::create_dir_all(&maestro_dir).unwrap();

        fs::write(
            maestro_dir.join("login.yaml"),
            r#"appId: com.example.Shop
name: Login Flow
env:
  EMAIL: test@example.com
---
- launchApp:
    clearState: true
- extendedWaitUntil:
    visible:
      id: email_input
    timeout: 5000
- tapOn:
    id: email_input
- inputText: "buyer@example.com"
- tapOn: "Sign In"
- scrollUntilVisible:
    element: "Order History"
    direction: DOWN
- assertVisible: "Order History"
- assertNotVisible: "Login Error"
- back
- runFlow:
    file: checkout.yaml
    when:
      platform: iOS
- evalScript: "${output.done = true}"
"#,
        )
        .unwrap();

        let report = import_maestro_path(&maestro_dir, &out_dir).unwrap();
        assert!(report.ok);
        assert_eq!(report.files_converted, 1);
        assert!(report.steps_auto_migrated >= 9);
        assert!(
            report
                .manual_items
                .iter()
                .any(|m| m.command == "evalScript"),
            "must flag unsupported evalScript honestly: {:?}",
            report.manual_items
        );
        assert!(
            report.manual_items.iter().any(|m| m.command == "runFlow"),
            "must flag conditional `when:` on runFlow: {:?}",
            report.manual_items
        );
        assert!(
            report.manual_items.iter().any(|m| m.command == "back"),
            "must flag iOS back mapping note: {:?}",
            report.manual_items
        );

        // Generated XCLoom YAML MUST parse cleanly with `load_e2e_flow_file`!
        let converted_path = out_dir.join("login.yaml");
        let parsed = load_e2e_flow_file(&converted_path).unwrap();
        assert_eq!(parsed.app.as_deref(), Some("com.example.Shop"));
        assert_eq!(parsed.name.as_deref(), Some("Login Flow"));
        assert!(parsed.steps.len() >= 9);
        assert!(
            parsed.steps.iter().any(|s| matches!(
                s,
                E2eStep::Await(a) if a.visible.as_deref() == Some("label:Order History") && a.timeout_ms == Some(5000)
            )),
            "assertVisible should preserve Maestro's implicit 5s visibility wait: {:?}",
            parsed.steps
        );
        assert!(
            parsed.steps.iter().any(|s| matches!(
                s,
                E2eStep::Await(a) if a.hidden.as_deref() == Some("label:Login Error") && a.timeout_ms == Some(5000)
            )),
            "assertNotVisible should preserve Maestro's implicit 5s disappearance wait: {:?}",
            parsed.steps
        );
    }

    #[test]
    fn e2e_relative_screenshots_record_all_failed_steps_and_reject_unknown_keys() {
        let td = tempfile::tempdir().unwrap();
        let driver = MockE2eDriver::new();

        // 1. Relative screenshot path (like `e2e import-maestro` emits) resolves cleanly to an
        //    absolute path inside artifacts_dir (or flow file dir), never failing on relative path!
        let artifacts_dir = td.path().join("artifacts");
        fs::create_dir_all(&artifacts_dir).unwrap();
        let flow_rel = td.path().join("maestro_shot.yaml");
        fs::write(
            &flow_rel,
            r#"name: shot-rel
app: com.example.Demo
steps:
  - launch: com.example.Demo
  - screenshot:
      path: screen.png
      settle_ms: 400
"#,
        )
        .unwrap();
        let opts = E2eRunOptions {
            artifacts_dir: Some(artifacts_dir.clone()),
            ..E2eRunOptions::default()
        };
        let rep = run_e2e_path_with_driver(&flow_rel, &opts, &driver).unwrap();
        assert!(rep.ok, "relative screenshot must succeed: {:?}", rep.flows);
        assert_eq!(rep.flows[0].steps_passed, 2);
        assert_eq!(rep.flows[0].steps_failed, 0);
        assert!(artifacts_dir.join("screen.png").is_file());

        // 2. Failing screenshot traversal (`..`) MUST record the failed step in `steps[]` AND
        //    report `steps_failed == 1` (never omit failed steps with `steps_failed: 0`!).
        let bad_shot_flow = td.path().join("bad_shot.yaml");
        fs::write(
            &bad_shot_flow,
            r#"name: bad-shot
app: com.example.Demo
steps:
  - launch: com.example.Demo
  - screenshot: ../escape.png
"#,
        )
        .unwrap();
        let bad_rep =
            run_e2e_path_with_driver(&bad_shot_flow, &E2eRunOptions::default(), &driver).unwrap();
        assert!(!bad_rep.ok);
        assert_eq!(bad_rep.flows[0].steps_passed, 1);
        assert_eq!(bad_rep.flows[0].steps_failed, 1);
        assert_eq!(bad_rep.flows[0].steps.len(), 2);
        assert!(!bad_rep.flows[0].steps[1].ok);
        assert_eq!(bad_rep.flows[0].steps[1].op, "screenshot");
        assert!(bad_rep.flows[0].steps[1]
            .error
            .as_deref()
            .unwrap_or("")
            .contains(".."));

        // 3. Failing `assert` step ALSO records itself in `steps[]` with `steps_failed == 1`!
        let bad_assert_flow = td.path().join("bad_assert.yaml");
        fs::write(
            &bad_assert_flow,
            r#"name: bad-assert
app: com.example.Demo
steps:
  - launch: com.example.Demo
  - assert:
      exists:
        - "label:MissingControl"
"#,
        )
        .unwrap();
        let assert_rep =
            run_e2e_path_with_driver(&bad_assert_flow, &E2eRunOptions::default(), &driver).unwrap();
        assert!(!assert_rep.ok);
        assert_eq!(assert_rep.flows[0].steps_passed, 1);
        assert_eq!(assert_rep.flows[0].steps_failed, 1);
        assert_eq!(assert_rep.flows[0].steps.len(), 2);
        assert_eq!(assert_rep.flows[0].steps[1].op, "assert");
        assert!(!assert_rep.flows[0].steps[1].ok);

        // 4. Symlinked screenshot target, symlinked intermediate ancestor, dangling symlink
        //    ancestor, and symlinked `--artifacts-dir` are ALL rejected & recorded as failed steps!
        #[cfg(unix)]
        {
            let outside_dir = td.path().join("outside_dir");
            let outside_sub = outside_dir.join("sub");
            fs::create_dir_all(&outside_sub).unwrap();
            let outside = outside_dir.join("outside.png");
            fs::write(&outside, b"x").unwrap();

            let link_shot = td.path().join("link.png");
            std::os::unix::fs::symlink(&outside, &link_shot).unwrap();
            let sym_flow = td.path().join("sym_shot.yaml");
            fs::write(
                &sym_flow,
                "name: sym\napp: com.example.Demo\nsteps:\n  - screenshot: link.png\n",
            )
            .unwrap();
            let sym_rep =
                run_e2e_path_with_driver(&sym_flow, &E2eRunOptions::default(), &driver).unwrap();
            assert!(!sym_rep.ok);
            assert_eq!(sym_rep.flows[0].steps_failed, 1);
            assert!(sym_rep.flows[0].steps[0]
                .error
                .as_deref()
                .unwrap_or("")
                .contains("symlink"));

            // Existing subdir under symlinked ancestor (`/safe/sym/sub/shot.png`)
            let sym_dir = td.path().join("sym_dir");
            std::os::unix::fs::symlink(&outside_dir, &sym_dir).unwrap();
            let abs_via_sym = sym_dir.join("sub").join("shot.png");
            assert!(
                runner::resolve_e2e_output_path(td.path(), &abs_via_sym).is_err(),
                "must reject existing subdir under symlinked ancestor"
            );

            // Dangling symlink ancestor (`/safe/dangling_sym/shot.png`)
            let dangling = td.path().join("dangling_sym");
            std::os::unix::fs::symlink(td.path().join("nonexistent_target"), &dangling).unwrap();
            assert!(
                runner::resolve_e2e_output_path(td.path(), &dangling.join("shot.png")).is_err(),
                "must reject dangling symlink ancestor"
            );

            // Symlinked `--artifacts-dir`
            assert!(
                runner::resolve_e2e_output_path(&sym_dir, Path::new("shot.png")).is_err(),
                "must reject symlinked --artifacts-dir"
            );
        }

        // 5. Invalid `tap.settle` mode fails closed (recorded as failed step, not silently `None`).
        let bad_settle_flow = td.path().join("bad_settle.yaml");
        fs::write(
            &bad_settle_flow,
            "name: bad-settle\napp: com.example.Demo\nsteps:\n  - tap:\n      target: \"@e1\"\n      settle: \"stabel_typo\"\n",
        )
        .unwrap();
        let settle_rep =
            run_e2e_path_with_driver(&bad_settle_flow, &E2eRunOptions::default(), &driver).unwrap();
        assert!(!settle_rep.ok);
        assert_eq!(settle_rep.flows[0].steps_failed, 1);
        assert!(settle_rep.flows[0].steps[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("invalid tap settle mode"));

        // 6. Strict `deny_unknown_fields` on top-level flow and step mappings.
        for bad_yaml in [
            "name: bad\nbogus_top: 1\nsteps:\n  - launch\n",
            "name: bad\nsteps:\n  - tap:\n      target: \"@e1\"\n      typo_key: true\n",
            "name: bad\nsteps:\n  - screenshot:\n      path: a.png\n      bogus: 42\n",
            "name: bad\nsteps:\n  - assert:\n      exists: [\"@e1\"]\n      unknown_flag: true\n",
            "name: bad\nsteps:\n  - assert:\n      bogus: 1\n",
            "name: bad\nsteps:\n  - assert:\n      - exists: \"label:About\"\n      - bogus: 1\n",
            "name: bad\nsteps:\n  - assert: []\n",
        ] {
            assert!(
                parse_e2e_flow_yaml(bad_yaml, None).is_err(),
                "expected unknown-field / invalid-assert rejection for YAML:\n{bad_yaml}"
            );
        }
    }

    #[test]
    fn maestro_conversion_writes_yaml_that_reads_back_to_the_same_spec() {
        let conv = convert_maestro_yaml_str(
            r#"appId: com.example.Shop
name: Typed Values
---
- launchApp:
    clearState: true
    arguments:
      zeta: "1"
      alpha: true
- inputText: "NO"
- inputText: "0755"
- inputText: "123"
- inputText: "~"
- tapOn: "yes"
"#,
            "typed.yaml",
        )
        .unwrap();
        let reparsed = parse_e2e_flow_yaml(&conv.yaml, None).unwrap();
        assert_eq!(reparsed, conv.spec, "written YAML:\n{}", conv.yaml);

        let pos = |needle: &str| conv.yaml.find(needle).unwrap();
        assert!(pos("\nname:") < pos("\napp:") && pos("\napp:") < pos("\nsteps:"));

        let typed: Vec<&str> = reparsed
            .steps
            .iter()
            .filter_map(|s| match s {
                E2eStep::Type(t) => Some(t.text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(typed, ["NO", "0755", "123", "~"]);
        // YAML mappings are read with sorted keys, so launch arguments follow key order.
        let E2eStep::Launch(launch) = &reparsed.steps[0] else {
            panic!("first step must be launch: {:?}", reparsed.steps[0]);
        };
        assert_eq!(launch.args, ["-alpha", "YES", "-zeta", "1"]);
    }

    #[test]
    fn e2e_assert_supports_single_string_and_list_forms_and_maestro_step_index_is_1_based() {
        let td = tempfile::tempdir().unwrap();
        let driver = MockE2eDriver::new();

        // 1. `assert: { exists: "label:General" }` (single string), list form `assert: [{ ... }]`,
        //    and scalar `not_exists` / `text_contains` all parse and execute cleanly.
        let flow_path = td.path().join("assert_forms.yaml");
        fs::write(
            &flow_path,
            r#"name: assert-forms
app: com.example.Demo
steps:
  - launch: com.example.Demo
  - assert:
      exists: "label:General"
      not_exists: "label:Nonexistent"
      text_contains: "General"
  - assert:
      - exists: "label:General"
      - exists:
          - "id:search_field"
      - not_exists: "label:Ghost"
      - no_crashes: true
"#,
        )
        .unwrap();

        let rep = run_e2e_path_with_driver(&flow_path, &E2eRunOptions::default(), &driver).unwrap();
        assert!(
            rep.ok,
            "both map-with-scalar and list forms of `assert:` must execute cleanly: {}",
            render_e2e_report_human(&rep)
        );
        assert_eq!(rep.flows[0].steps_passed, 3);
        assert_eq!(rep.flows[0].steps_failed, 0);

        // 2. `import-maestro` uses 1-based `step_index` matching its YAML comments and human output
        //    (while header-level items like `env` use step_index 0 and render as `header`).
        let maestro_yaml = r#"appId: com.example.Demo
env:
  KEY: val
---
- launchApp
- tapOn: "Continue"
- evalScript: "${output.x = 1}"
"#;
        let conv = convert_maestro_yaml_str(maestro_yaml, "flow.yaml").unwrap();
        let env_item = conv
            .manual_items
            .iter()
            .find(|m| m.command == "env")
            .expect("env manual item");
        assert_eq!(env_item.step_index, 0);
        assert!(
            conv.yaml.contains("#   - header (env):"),
            "header item should render as header, not step #1:\n{}",
            conv.yaml
        );
        let eval_item = conv
            .manual_items
            .iter()
            .find(|m| m.command == "evalScript")
            .expect("evalScript manual item");
        assert_eq!(
            eval_item.step_index, 3,
            "3rd Maestro command must have 1-based step_index=3"
        );
        assert!(
            conv.yaml.contains("#   - step #3 (evalScript):"),
            "YAML comment must match 1-based step_index=3:\n{}",
            conv.yaml
        );
    }

    #[test]
    fn e2e_rejects_blank_screenshot_propagates_settle_and_clear_state_and_confines_container_wipe()
    {
        let td = tempfile::tempdir().unwrap();

        // 1. `launch.clear_state: true`, `launch.settle_ms: 3000`, `relaunch.settle_ms: 1500`, and
        //    `screenshot.settle_ms: 3000` propagate faithfully to `E2eDriver`.
        let flow_ok = td.path().join("propagate.yaml");
        fs::write(
            &flow_ok,
            r#"name: settle-and-clear
app: com.example.Demo
steps:
  - launch:
      clear_state: true
      settle_ms: 3000
  - relaunch:
      settle_ms: 1500
  - screenshot:
      path: rendered.png
      settle_ms: 3000
"#,
        )
        .unwrap();
        let ok_driver = MockE2eDriver::new();
        let rep =
            run_e2e_path_with_driver(&flow_ok, &E2eRunOptions::default(), &ok_driver).unwrap();
        assert!(rep.ok, "expected rendered screenshot to pass: {:?}", rep);
        let calls = ok_driver.log.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![
                "launch:com.example.Demo:term=true:clear=true:settle=3000",
                "launch:com.example.Demo:term=true:clear=false:settle=1500",
                "screenshot:rendered.png:settle=3000:allow_blank=false",
            ]
        );

        // 2. Blank white screenshot fails closed (`ok: false`, `steps_failed == 1`) with clear error.
        let flow_blank = td.path().join("blank.yaml");
        fs::write(
            &flow_blank,
            r#"name: blank-shot
app: com.example.Demo
steps:
  - launch:
      settle_ms: 3000
  - screenshot:
      path: white.png
      settle_ms: 3000
"#,
        )
        .unwrap();
        let blank_driver = MockE2eDriver::with_blank_screenshot();
        let blank_rep =
            run_e2e_path_with_driver(&flow_blank, &E2eRunOptions::default(), &blank_driver)
                .unwrap();
        assert!(!blank_rep.ok, "blank white screenshot MUST fail closed");
        assert_eq!(blank_rep.flows[0].steps_passed, 1);
        assert_eq!(blank_rep.flows[0].steps_failed, 1);
        assert!(!blank_rep.flows[0].steps[1].ok);
        let err_msg = blank_rep.flows[0].steps[1].error.as_deref().unwrap_or("");
        assert!(
            err_msg.contains("blank/uniform")
                && err_msg.contains("settle_ms=3000")
                && err_msg.contains("allow_blank"),
            "unexpected blank-frame error: {err_msg}"
        );
        assert!(
            blank_driver
                .log
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == "snapshot"),
            "a near-uniform frame must consult the AX tree before failing"
        );

        // 3. `clear_app_data_container_contents` wipes Library/Preferences/*.plist, Documents/*,
        //    Library/Caches/*, Library/Application Support/*, and tmp/* while preserving dirs,
        //    and refuses paths outside a simulator container or traversing symlinks.
        let udid = "11111111-2222-4333-8444-555555555555";
        let container = td
            .path()
            .join("CoreSimulator/Devices")
            .join(udid)
            .join("data/Containers/Data/Application/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE");
        let prefs = container.join("Library/Preferences");
        let docs = container.join("Documents");
        let caches = container.join("Library/Caches");
        let app_support = container.join("Library/Application Support");
        let tmp = container.join("tmp");
        for d in [&prefs, &docs, &caches, &app_support, &tmp] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(docs.join("nested")).unwrap();
        fs::write(prefs.join("com.example.Demo.plist"), b"plist1").unwrap();
        fs::write(prefs.join("com.example.Demo.suite.plist"), b"plist2").unwrap();
        fs::write(docs.join("state.sqlite"), b"db").unwrap();
        fs::write(docs.join("nested/note.txt"), b"note").unwrap();
        fs::write(caches.join("blob.cache"), b"cache").unwrap();
        fs::write(app_support.join("config.json"), b"{}").unwrap();
        fs::write(tmp.join("scratch.tmp"), b"tmp").unwrap();
        fs::write(container.join("ContainerSentinel.txt"), b"keep").unwrap();

        let wipe = crate::runtime_launch::clear_app_data_container_contents(udid, &container)
            .expect("confined container wipe must succeed");
        assert_eq!(wipe.cleared_subdirs.len(), 5);
        assert!(wipe.removed_entries >= 7);
        assert_eq!(
            wipe.preferences_domains,
            vec!["com.example.Demo", "com.example.Demo.suite"]
        );
        for d in [&prefs, &docs, &caches, &app_support, &tmp] {
            assert!(d.is_dir(), "directory {} must be preserved", d.display());
            assert_eq!(
                fs::read_dir(d).unwrap().count(),
                0,
                "directory {} must be emptied",
                d.display()
            );
        }
        assert!(container.join("ContainerSentinel.txt").is_file());

        // Reject outside path, wrong UDID, and `..` traversal.
        let outside = td.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"safe").unwrap();
        assert!(crate::runtime_launch::clear_app_data_container_contents(udid, &outside).is_err());
        assert!(crate::runtime_launch::clear_app_data_container_contents(
            "99999999-2222-4333-8444-555555555555",
            &container
        )
        .is_err());
        assert!(crate::runtime_launch::clear_app_data_container_contents(
            udid,
            &container.join("../other")
        )
        .is_err());

        // Unlink an escaping child symlink without following it; reject a symlinked subdir and a
        // symlinked container root without touching outside.
        #[cfg(unix)]
        {
            // (a) Escaping symlink child inside Documents/ is unlinked, its target kept.
            let escape_child = docs.join("escape.txt");
            std::os::unix::fs::symlink(outside.join("keep.txt"), &escape_child).unwrap();
            crate::runtime_launch::clear_app_data_container_contents(udid, &container)
                .expect("escaping child symlink must be unlinked, not followed");
            assert!(fs::symlink_metadata(&escape_child).is_err());
            assert!(outside.join("keep.txt").is_file());

            // (b) Symlinked Documents directory pointing outside
            fs::remove_dir(&docs).unwrap();
            std::os::unix::fs::symlink(&outside, &docs).unwrap();
            let err = crate::runtime_launch::clear_app_data_container_contents(udid, &container)
                .unwrap_err();
            assert!(format!("{err:#}").contains("symlink"));
            assert!(outside.join("keep.txt").is_file());
            fs::remove_file(&docs).unwrap();

            // (c) Symlinked container root
            let sym_container = td
                .path()
                .join("CoreSimulator/Devices")
                .join(udid)
                .join("data/Containers/Data/Application/BBBBBBBB-BBBB-CCCC-DDDD-EEEEEEEEEEEE");
            std::os::unix::fs::symlink(&outside, &sym_container).unwrap();
            let err =
                crate::runtime_launch::clear_app_data_container_contents(udid, &sym_container)
                    .unwrap_err();
            assert!(format!("{err:#}").contains("symlink"));
            assert!(outside.join("keep.txt").is_file());
        }
    }
    #[test]
    fn e2e_accepts_sparse_screen_with_app_ui_and_explicit_allow_blank() {
        let td = tempfile::tempdir().unwrap();

        // 1. Near-uniform frame (sparse/empty-state UI) passes when the AX tree shows app UI.
        let flow_sparse = td.path().join("sparse.yaml");
        fs::write(
            &flow_sparse,
            r#"name: sparse-empty-state
app: com.example.Demo
steps:
  - launch: com.example.Demo
  - screenshot:
      path: empty.png
      settle_ms: 500
  - diff_ui:
      baseline: empty_baseline.png
"#,
        )
        .unwrap();
        fs::write(
            td.path().join("empty_baseline.png"),
            solid_png(255, 255, 255),
        )
        .unwrap();
        let sparse_driver = MockE2eDriver::with_sparse_screenshot_and_app_ui();
        let rep = run_e2e_path_with_driver(&flow_sparse, &E2eRunOptions::default(), &sparse_driver)
            .unwrap();
        assert!(rep.ok, "sparse screen with live app UI must pass: {rep:?}");
        let steps = &rep.flows[0].steps;
        assert!(
            steps[1]
                .detail
                .contains("accessibility tree shows rendered app UI"),
            "{}",
            steps[1].detail
        );
        assert!(
            steps[2]
                .detail
                .contains("accessibility tree shows rendered app UI"),
            "{}",
            steps[2].detail
        );

        // 2. Truly blank frame (no AX app UI) passes only with explicit `allow_blank: true`,
        //    and the AX tree is not queried for it.
        let flow_allowed = td.path().join("allowed.yaml");
        fs::write(
            &flow_allowed,
            r#"name: solid-splash
app: com.example.Demo
steps:
  - screenshot:
      path: splash.png
      allow_blank: true
  - diff_ui:
      baseline: empty_baseline.png
      allow_blank: true
"#,
        )
        .unwrap();
        let blank_driver = MockE2eDriver::with_blank_screenshot();
        let rep = run_e2e_path_with_driver(&flow_allowed, &E2eRunOptions::default(), &blank_driver)
            .unwrap();
        assert!(
            rep.ok,
            "allow_blank must accept a solid-color screen: {rep:?}"
        );
        assert!(rep.flows[0].steps[0].detail.contains("allow_blank"));
        let calls = blank_driver.log.lock().unwrap().clone();
        assert_eq!(calls.len(), 2, "no AX snapshot with allow_blank: {calls:?}");
        assert_eq!(calls[0], "screenshot:splash.png:settle=0:allow_blank=true");
        assert!(
            calls[1].starts_with("screenshot:xcloom-e2e-diff-")
                && calls[1].ends_with(":settle=600:allow_blank=true"),
            "{calls:?}"
        );

        // 3. The same blank diff_ui without `allow_blank` fails closed.
        let flow_diff_blank = td.path().join("diff_blank.yaml");
        fs::write(
            &flow_diff_blank,
            r#"name: diff-blank
app: com.example.Demo
steps:
  - diff_ui: empty_baseline.png
"#,
        )
        .unwrap();
        let rep = run_e2e_path_with_driver(
            &flow_diff_blank,
            &E2eRunOptions::default(),
            &MockE2eDriver::with_blank_screenshot(),
        )
        .unwrap();
        assert!(!rep.ok);
        let err = rep.flows[0].steps[0].error.as_deref().unwrap_or("");
        assert!(
            err.contains("blank/uniform") && err.contains("allow_blank"),
            "{err}"
        );

        // 4. `allow_blank` defaults to false and round-trips through the schema.
        let spec = parse_e2e_flow_yaml(
            "name: s\nsteps:\n  - screenshot: a.png\n  - screenshot:\n      path: b.png\n      allow_blank: true\n",
            None,
        )
        .unwrap();
        match (&spec.steps[0], &spec.steps[1]) {
            (E2eStep::Screenshot(a), E2eStep::Screenshot(b)) => {
                assert!(!a.allow_blank);
                assert!(b.allow_blank);
            }
            other => panic!("unexpected steps: {other:?}"),
        }
    }

    #[test]
    fn classify_frame_content_consults_ax_only_for_uniform_frames_without_allow_blank() {
        use crate::capture::{classify_frame_content, FrameContentVerdict as V};
        let called = std::cell::Cell::new(0u32);
        let ready = |v: bool| {
            called.set(called.get() + 1);
            v
        };
        assert_eq!(
            classify_frame_content(false, false, || ready(false)),
            V::Drawn
        );
        assert_eq!(
            classify_frame_content(true, true, || ready(false)),
            V::UniformAllowed
        );
        assert_eq!(
            called.get(),
            0,
            "AX must not be queried for drawn or allowed frames"
        );
        assert_eq!(
            classify_frame_content(true, false, || ready(true)),
            V::UniformWithAppUi
        );
        assert_eq!(
            classify_frame_content(true, false, || ready(false)),
            V::Blank
        );
        assert_eq!(called.get(), 2);

        assert!(V::Drawn.content_drawn() && V::Drawn.accepted());
        assert!(V::UniformWithAppUi.content_drawn() && V::UniformWithAppUi.accepted());
        assert!(!V::UniformAllowed.content_drawn() && V::UniformAllowed.accepted());
        assert!(!V::Blank.content_drawn() && !V::Blank.accepted());
    }
}
