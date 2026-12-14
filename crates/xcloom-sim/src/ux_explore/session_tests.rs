//! Deterministic zero-sleep unit tests for Pass 4 interactive UX sessions (`xcloom ux session`).

use super::*;
use crate::boot::{SimPlatformFamily, SimulatorDevice};
use crate::display::SimDisplayTarget;
use crate::lease::{now_epoch_secs, LeaseToken, SimHost, SimLease};
use crate::runtime_launch::AppGroupsInspection;
use crate::snapshot::{cow_namespace_leaf, default_ux_cow_snapshots_root};
use crate::telemetry::SymbolicatedCrashSummary;
use crate::tree::{UiElementNode, UiTreeSnapshot};
use crate::ux_explore::audit::{UxBackendTapReceipt, UxForegroundStatus};
use crate::ux_explore::report::reject_symlink_components;
use crate::ux_explore::{
    generate_ux_report, verify_ux_repro_pack_result, UxExploreBackend, UxReportOptions,
    UxSnapshotSaveReceipt, UxVariantKind,
};
use anyhow::{bail, Result};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Build a tiny valid 2x2 RGBA PNG with solid color `(r, g, b, 255)` so `compare_png_bytes`,
/// `generate_ux_report`, and `verify_ux_repro_pack_result` exercise real PNG decoding & diffs.
fn solid_png(r: u8, g: u8, b: u8) -> Vec<u8> {
    fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 12);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(kind);
        hasher.update(data);
        out.extend_from_slice(&hasher.finalize().to_be_bytes());
        out
    }

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&2u32.to_be_bytes());
    ihdr.extend_from_slice(&2u32.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace

    let row = [0, r, g, b, 255, r, g, b, 255];
    let mut raw = Vec::with_capacity(2 * row.len());
    raw.extend_from_slice(&row);
    raw.extend_from_slice(&row);
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).unwrap();
    let compressed = enc.finish().unwrap();

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&chunk(b"IDAT", &compressed));
    png.extend_from_slice(&chunk(b"IEND", &[]));
    png
}

#[allow(clippy::too_many_arguments)]
fn make_el(
    ref_id: &str,
    role: &str,
    id: &str,
    label: &str,
    value: &str,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
) -> UiElementNode {
    UiElementNode {
        ref_id: ref_id.to_string(),
        role: role.to_string(),
        label: label.to_string(),
        identifier: id.to_string(),
        value: value.to_string(),
        enabled: true,
        focused: false,
        selected: false,
        depth: 1,
        x,
        y,
        width: w,
        height: h,
    }
}

fn make_tree(screen: &str, form_text: &str, include_tiny_btn: bool) -> UiTreeSnapshot {
    let mut elements = vec![make_el(
        "@e0",
        "Application",
        "com.example.demo",
        "DemoApp",
        "",
        0.0,
        0.0,
        393.0,
        852.0,
    )];
    match screen {
        "home" => {
            elements.push(make_el(
                "@e1",
                "StaticText",
                "home_title",
                "Home",
                "",
                20.0,
                60.0,
                200.0,
                32.0,
            ));
            elements.push(make_el(
                "@e2",
                "Button",
                "open_form_btn",
                "Open Form",
                "",
                20.0,
                140.0,
                180.0,
                48.0,
            ));
            elements.push(make_el(
                "@e3",
                "Button",
                "dead_btn",
                "No-op Button",
                "",
                20.0,
                210.0,
                180.0,
                48.0,
            ));
        }
        "form" => {
            elements.push(make_el(
                "@e1",
                "Button",
                "BackButton",
                "Back",
                "",
                12.0,
                56.0,
                64.0,
                44.0,
            ));
            elements.push(make_el(
                "@e2",
                "StaticText",
                "form_title",
                "Form",
                "",
                100.0,
                60.0,
                180.0,
                32.0,
            ));
            elements.push(make_el(
                "@e3",
                "TextField",
                "name_field",
                "Name",
                form_text,
                20.0,
                140.0,
                320.0,
                48.0,
            ));
            if include_tiny_btn {
                // Intentionally 20x20 (< 44pt HIG target) so audit produces a real layout finding.
                elements.push(make_el(
                    "@e4", "Button", "tiny_btn", "Save", "", 20.0, 220.0, 20.0, 20.0,
                ));
            }
        }
        "scrolled" => {
            elements.push(make_el(
                "@e1",
                "Button",
                "BackButton",
                "Back",
                "",
                12.0,
                56.0,
                64.0,
                44.0,
            ));
            elements.push(make_el(
                "@e2",
                "StaticText",
                "footer_label",
                "Footer Reached",
                "",
                20.0,
                740.0,
                200.0,
                32.0,
            ));
        }
        "springboard" => {
            elements.clear();
            elements.push(make_el(
                "@e0",
                "Application",
                "com.apple.springboard",
                "SpringBoard",
                "",
                0.0,
                0.0,
                393.0,
                852.0,
            ));
            elements.push(make_el(
                "@e1", "Icon", "Safari", "Safari", "", 20.0, 100.0, 60.0, 60.0,
            ));
            elements.push(make_el(
                "@e2", "Icon", "Settings", "Settings", "", 100.0, 100.0, 60.0, 60.0,
            ));
        }
        other => {
            elements.push(make_el(
                "@e1",
                "StaticText",
                "other",
                other,
                "",
                20.0,
                60.0,
                200.0,
                32.0,
            ));
        }
    }
    UiTreeSnapshot {
        udid: "11111111-2222-4333-8444-555555555555".to_string(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: elements.len(),
        elements,
    }
}

#[derive(Clone)]
struct MockAppState {
    screen: String,
    form_text: String,
    include_tiny_btn: bool,
}

struct MockSessionBackend {
    udid: String,
    state: MockAppState,
    snapshots: BTreeMap<String, MockAppState>,
    terminated: bool,
    launches: usize,
    taps: Vec<(String, (f64, f64))>,
    swipes: Vec<String>,
    typed_texts: Vec<String>,
    inject_crash_on_next_tap: bool,
    inject_escape_on_next_tap: bool,
    fail_snapshot_save: bool,
    fail_snapshot_restore: bool,
    reset_to_home_on_launch: bool,
    crashes: Vec<SymbolicatedCrashSummary>,
    error_logs: Vec<String>,
}

impl MockSessionBackend {
    fn new() -> Self {
        Self {
            udid: "11111111-2222-4333-8444-555555555555".to_string(),
            state: MockAppState {
                screen: "home".to_string(),
                form_text: String::new(),
                include_tiny_btn: true,
            },
            snapshots: BTreeMap::new(),
            terminated: false,
            launches: 0,
            taps: Vec::new(),
            swipes: Vec::new(),
            typed_texts: Vec::new(),
            inject_crash_on_next_tap: false,
            inject_escape_on_next_tap: false,
            fail_snapshot_save: false,
            fail_snapshot_restore: false,
            reset_to_home_on_launch: false,
            crashes: Vec::new(),
            error_logs: Vec::new(),
        }
    }
}

impl UxExploreBackend for MockSessionBackend {
    fn udid(&self) -> &str {
        &self.udid
    }

    fn device_name(&self) -> &str {
        "iPhone 18 Pro"
    }

    fn is_iphone_duo(&self) -> bool {
        false
    }

    fn read_app_groups(&self, _bundle_id: &str) -> AppGroupsInspection {
        AppGroupsInspection::Known(Vec::new())
    }

    fn launch_app(&mut self, _bundle_id: &str, _launch_args: &[String]) -> Result<()> {
        self.terminated = false;
        self.launches += 1;
        if self.reset_to_home_on_launch {
            self.state.screen = "home".to_string();
        }
        Ok(())
    }

    fn capture_tree(&mut self, _display: Option<SimDisplayTarget>) -> Result<UiTreeSnapshot> {
        Ok(make_tree(
            &self.state.screen,
            &self.state.form_text,
            self.state.include_tiny_btn,
        ))
    }

    fn capture_screenshot(&mut self, _display: Option<SimDisplayTarget>) -> Result<Vec<u8>> {
        let rgb = match (self.state.screen.as_str(), self.state.form_text.is_empty()) {
            ("home", _) => (240, 244, 250),
            ("form", true) => (220, 238, 255),
            ("form", false) => (200, 255, 220),
            ("scrolled", _) => (255, 240, 210),
            ("springboard", _) => (40, 40, 60),
            _ => (180, 180, 180),
        };
        Ok(solid_png(rgb.0, rgb.1, rgb.2))
    }

    fn tap_element(
        &mut self,
        selector: &str,
        fallback_point: (f64, f64),
        _display: Option<SimDisplayTarget>,
        _settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        self.taps.push((selector.to_string(), fallback_point));
        if self.inject_crash_on_next_tap {
            self.inject_crash_on_next_tap = false;
            self.state.screen = "springboard".to_string();
            self.crashes.push(SymbolicatedCrashSummary {
                ips_path: PathBuf::from("/tmp/mock-crash-1.ips"),
                app_name: "DemoApp".to_string(),
                exception_summary: "EXC_BAD_ACCESS (SIGSEGV)".to_string(),
                faulting_thread: Some(0),
                symbolicated_with_dsym: false,
                top_frames: vec!["DemoApp`crashHere + 12".to_string()],
                full_report: None,
            });
            return Ok(UxBackendTapReceipt {
                driver: "mock".to_string(),
                settled_ms: Some(10),
                elapsed_ms: 15,
            });
        }
        if self.inject_escape_on_next_tap {
            self.inject_escape_on_next_tap = false;
            self.state.screen = "springboard".to_string();
            return Ok(UxBackendTapReceipt {
                driver: "mock".to_string(),
                settled_ms: Some(10),
                elapsed_ms: 15,
            });
        }
        if selector.contains("open_form_btn") || selector.contains("Open Form") {
            self.state.screen = "form".to_string();
        } else if selector.contains("BackButton") || selector.contains("Back") {
            self.state.screen = "home".to_string();
        }
        // `dead_btn` intentionally mutates nothing so DEAD_TAP detection fires.
        Ok(UxBackendTapReceipt {
            driver: "mock".to_string(),
            settled_ms: Some(12),
            elapsed_ms: 20,
        })
    }

    fn swipe(
        &mut self,
        direction: &str,
        _distance: f64,
        _display: Option<SimDisplayTarget>,
        _settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        self.swipes.push(direction.to_string());
        if direction == "up" {
            self.state.screen = "scrolled".to_string();
        }
        Ok(UxBackendTapReceipt {
            driver: "mock".to_string(),
            settled_ms: Some(15),
            elapsed_ms: 25,
        })
    }

    fn type_text(
        &mut self,
        _target: Option<&str>,
        text: &str,
        _display: Option<SimDisplayTarget>,
        _settle_ms: u64,
    ) -> Result<UxBackendTapReceipt> {
        self.typed_texts.push(text.to_string());
        self.state.form_text = text.to_string();
        Ok(UxBackendTapReceipt {
            driver: "mock".to_string(),
            settled_ms: Some(8),
            elapsed_ms: 12,
        })
    }

    fn terminate_app(&mut self, _bundle_id: &str) -> Result<()> {
        self.terminated = true;
        Ok(())
    }

    fn save_cow_snapshot(&mut self, name: &str, bundle_id: &str) -> Result<bool> {
        Ok(self.save_cow_snapshot_info(name, bundle_id)?.clonefile_used)
    }

    fn save_cow_snapshot_info(
        &mut self,
        name: &str,
        _bundle_id: &str,
    ) -> Result<UxSnapshotSaveReceipt> {
        if self.fail_snapshot_save {
            bail!("simulated snapshot save failure");
        }
        self.snapshots.insert(name.to_string(), self.state.clone());
        Ok(UxSnapshotSaveReceipt {
            clonefile_used: true,
            files_copied: 7,
            container_bytes: 4096,
        })
    }

    fn restore_cow_snapshot(&mut self, name: &str, _bundle_id: &str) -> Result<Vec<String>> {
        if self.fail_snapshot_restore {
            bail!("simulated snapshot restore failure");
        }
        let saved = self
            .snapshots
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("mock snapshot '{name}' missing"))?;
        self.state = saved;
        Ok(Vec::new())
    }

    fn foreground_app_status(&mut self, _bundle_id: &str) -> UxForegroundStatus {
        if self.state.screen == "springboard" {
            UxForegroundStatus::RunningOther("com.apple.springboard".to_string())
        } else {
            UxForegroundStatus::RunningTarget
        }
    }

    fn recent_crashes(
        &mut self,
        _bundle_id: &str,
        _dsym: Option<&Path>,
    ) -> Result<Vec<SymbolicatedCrashSummary>> {
        Ok(self.crashes.clone())
    }

    fn recent_error_logs(&mut self, _bundle_id: &str, _window_secs: u64) -> Result<Vec<String>> {
        Ok(self.error_logs.clone())
    }

    fn apply_variant(&mut self, _variant: UxVariantKind) -> Result<Option<SimDisplayTarget>> {
        Ok(None)
    }

    fn restore_baseline_ui(&mut self) -> Result<()> {
        Ok(())
    }
}

struct MockLeaseSimHost {
    shutdown_calls: Vec<String>,
}

impl MockLeaseSimHost {
    fn new() -> Self {
        Self {
            shutdown_calls: Vec::new(),
        }
    }
}

const MOCK_BOOT_TOKEN: &str = "51001:1800000000";

impl SimHost for MockLeaseSimHost {
    fn list_devices(&mut self) -> Result<Vec<SimulatorDevice>> {
        Ok(Vec::new())
    }

    fn boot(&mut self, _dev: &SimulatorDevice, _slim: bool) -> Result<()> {
        Ok(())
    }

    fn shutdown(&mut self, udid: &str) -> Result<()> {
        self.shutdown_calls.push(udid.to_string());
        Ok(())
    }

    fn spawn_watchdog(&mut self, _lease_path: &Path, _lease: &SimLease) -> Option<u32> {
        None
    }
    fn disabled_slim_categories(&mut self, _udid: &str) -> Vec<String> {
        Vec::new()
    }
    fn reset_to_clean_baseline(&mut self, _udid: &str) -> crate::device_state::ResetReport {
        crate::device_state::ResetReport::default()
    }
    fn sim_boot_instance_info(&mut self, _udid: &str) -> Option<crate::boot::SimBootInstanceInfo> {
        Some(crate::boot::SimBootInstanceInfo {
            token: MOCK_BOOT_TOKEN.to_string(),
            pid: 51_001,
            start_unix_sec: Some(1_800_000_000),
        })
    }
}

fn write_mock_pool_lease(
    dir: &Path,
    udid: &str,
    owner_pid: u32,
    acquired_at: u64,
    ttl: u64,
    token: &LeaseToken,
) -> SimLease {
    let lease = SimLease {
        udid: udid.to_string(),
        device_name: "iPhone 18 Pro".to_string(),
        runtime: "iOS 27.2".to_string(),
        platform_family: SimPlatformFamily::Ios,
        owner_pid,
        owner_start_time: None,
        acquired_at_epoch_secs: acquired_at,
        heartbeat_at_epoch_secs: acquired_at,
        expires_at_epoch_secs: acquired_at + ttl,
        ttl_secs: ttl,
        reaper_pid: None,
        booted_by_xcloom: true,
        adopted: false,
        slim: true,
        slim_plan: None,
        boot_token: Some(MOCK_BOOT_TOKEN.to_string()),
        token: token.clone(),
        ..SimLease::default()
    };
    let path = dir.join(format!("{udid}.json"));
    fs::write(&path, serde_json::to_vec_pretty(&lease).unwrap()).unwrap();
    lease
}

#[test]
fn full_session_lifecycle_checkpoints_backtrack_stop_and_feeds_pass3_report_and_verify_pack() {
    let td = TempDir::new().unwrap();
    let session_dir = td.path().join("demo-session");
    let report_dir = td.path().join("demo-report");
    let pack_path = report_dir.join("session.uxpack.tar.gz");

    let mut backend = MockSessionBackend::new();
    let opts = UxSessionStartOptions {
        session_dir: session_dir.clone(),
        bundle_id: Some("com.example.demo".to_string()),
        ..Default::default()
    };

    // 1. Start session (auto-captures "root" CoW checkpoint + n0).
    let started = ux_session_start(&opts, "com.example.demo", &mut backend, false).unwrap();
    assert!(started.ok);
    assert!(started.active);
    assert_eq!(started.current_node_id, "n0");
    assert_eq!(started.current_snapshot.as_deref(), Some("root"));
    assert_eq!(started.available_snapshots, vec!["root".to_string()]);
    assert!(started.screenshot_path.is_file());
    assert!(started.graph_path.is_file());

    // 2. Named checkpoint before navigating into form.
    let cp = ux_session_checkpoint(&session_dir, "before_form", &mut backend).unwrap();
    assert!(cp.ok);
    assert_eq!(cp.checkpoint.name, "before_form");
    assert_eq!(cp.checkpoint.node_id, "n0");
    assert_eq!(cp.current_node_id, "n0");
    assert!(cp.reset_to_node.is_none());
    assert!(cp.checkpoint.clonefile_used);
    assert_eq!(cp.checkpoint.files_copied, 7);

    // 3. Step: tap @e2 ("Open Form") -> navigates to form (n1) and flags tiny 20x20 HIG button.
    let s1 = ux_session_step(
        &session_dir,
        &UxSessionStepAction::Tap {
            target: "@e2".to_string(),
        },
        &mut backend,
    )
    .unwrap();
    assert!(s1.ok);
    assert_eq!(s1.from_node_id, "n0");
    assert_eq!(s1.to_node_id, "n1");
    assert!(!s1.dead_tap);
    assert!(!s1.crashed);
    assert!(s1.visual_mismatch_pct.is_some_and(|p| p > 0.0));
    assert!(
        s1.new_findings
            .iter()
            .any(|f| f.code == "HIG_TAP_TARGET_TOO_SMALL"),
        "expected HIG_TAP_TARGET_TOO_SMALL on tiny 20x20 Save button: {:?}",
        s1.new_findings
    );

    // 4. Step: type into form field -> creates n2 with updated text and has_non_tap_ancestry=true.
    let s2 = ux_session_step(
        &session_dir,
        &UxSessionStepAction::Type {
            text: "Ada Lovelace".to_string(),
            target: Some("id:name_field".to_string()),
        },
        &mut backend,
    )
    .unwrap();
    assert!(s2.ok);
    assert_eq!(s2.action, "type");
    assert_eq!(s2.from_node_id, "n1");
    assert_eq!(s2.to_node_id, "n2");
    assert_eq!(backend.state.form_text, "Ada Lovelace");

    // 5. Step: swipe up -> reaches scrolled screen (n3).
    let s3 = ux_session_step(
        &session_dir,
        &UxSessionStepAction::Swipe {
            direction: "up".to_string(),
            distance: 280.0,
        },
        &mut backend,
    )
    .unwrap();
    assert_eq!(s3.action, "swipe");
    assert_eq!(s3.to_node_id, "n3");

    // 6. Backtrack to "before_form" -> restores container state & current_node_id == "n0" (not diverged)!
    let bt = ux_session_backtrack(&session_dir, Some("before_form"), &mut backend).unwrap();
    assert!(bt.ok);
    assert!(!bt.diverged);
    assert_eq!(bt.snapshot_name, "before_form");
    assert_eq!(bt.from_node_id, "n3");
    assert_eq!(bt.expected_node_id, "n0");
    assert_eq!(bt.current_node_id, "n0");
    assert_eq!(backend.state.screen, "home");
    assert_eq!(backend.state.form_text, "");
    assert_eq!(bt.restores_performed, 1);

    // 7. Tap dead button ("id:dead_btn") -> detects DEAD_TAP finding and records loop edge.
    let s4 = ux_session_step(
        &session_dir,
        &UxSessionStepAction::Tap {
            target: "id:dead_btn".to_string(),
        },
        &mut backend,
    )
    .unwrap();
    assert!(s4.dead_tap);
    assert!(s4.is_loop_edge);
    assert!(s4.new_findings.iter().any(|f| f.code == "DEAD_TAP"));

    // 8. Pure read-only status check.
    let status = ux_session_status(&session_dir).unwrap();
    assert!(status.ok);
    assert!(status.active);
    assert_eq!(status.step_count, 4);
    assert_eq!(status.nodes_count, 4);
    assert_eq!(status.edges_count, 4);
    assert_eq!(status.backtrack_count, 1);
    assert_eq!(status.verdict, "fail"); // DEAD_TAP finding fails verdict

    // 9. Stop with restore_root = true -> terminates app, marks inactive, writes final ux-graph.json.
    let stopped = ux_session_stop(&session_dir, &mut backend, true).unwrap();
    assert!(stopped.ok);
    assert!(!stopped.active);
    assert!(stopped.restored_root);
    assert!(backend.terminated);
    assert_eq!(stopped.verdict, "fail");

    // 10. Pass 4 -> Pass 3 composability: feed session's ux-graph.json straight into
    // `generate_ux_report` + `verify_ux_repro_pack_result`!
    let report = generate_ux_report(&UxReportOptions {
        graph_path: session_dir.clone(),
        out_dir: report_dir.clone(),
        inline_images: false,
        repro_pack: Some(pack_path.clone()),
    })
    .unwrap();
    assert!(report.ok);
    assert_eq!(report.verdict, "fail");
    assert_eq!(report.nodes_rendered, 4);
    assert_eq!(report.edges_rendered, 4);
    assert!(
        report.missing_assets.is_empty(),
        "{:?}",
        report.missing_assets
    );
    assert!(report.html_path.is_file());
    assert!(pack_path.is_file());

    let verified = verify_ux_repro_pack_result(&pack_path).unwrap();
    assert!(verified.ok);
    assert!(verified.valid);
    assert_eq!(verified.nodes_count, 4);
    assert_eq!(verified.edges_count, 4);
    assert_eq!(verified.verdict, "fail");
}

#[test]
fn lease_token_renewal_takeover_refusal_and_fail_safe_stop_release() {
    let td = TempDir::new().unwrap();
    let pool_dir = td.path().join("leases");
    fs::create_dir_all(&pool_dir).unwrap();
    let session_dir = td.path().join("owned-session");
    let udid = "11111111-2222-4333-8444-555555555555";
    let my_pid = std::process::id();
    let now = now_epoch_secs();

    // Reject --owner-pid 0 (never TTL-only).
    assert!(resolve_session_owner_pid(Some(0)).is_err());
    assert_eq!(resolve_session_owner_pid(Some(my_pid)).unwrap(), my_pid);

    let my_token = LeaseToken::generate();
    let my_lease = write_mock_pool_lease(&pool_dir, udid, my_pid, now, 900, &my_token);

    let mut backend = MockSessionBackend::new();
    let opts = UxSessionStartOptions {
        session_dir: session_dir.clone(),
        bundle_id: Some("com.example.demo".to_string()),
        owner_pid: Some(my_pid),
        ..Default::default()
    };
    let started = ux_session_start_with_owned_lease(
        &opts,
        "com.example.demo",
        &mut backend,
        true,
        Some(my_lease.clone()),
    )
    .unwrap();
    assert!(started.owned_lease);
    assert_eq!(started.lease_owner_pid, Some(my_pid));

    let canon = fs::canonicalize(&session_dir).unwrap();
    let rec = load_session_record(&canon).unwrap();

    assert_eq!(rec.lease_token.as_ref(), Some(&my_token));

    // 1. Renewal succeeds while our token holds the active lease.
    verify_and_renew_owned_lease_in_dir(&pool_dir, &rec, now + 10).unwrap();

    // 2. Another live owner (launchd stands in) takes over the simulator with its own token ->
    //    renewal MUST fail closed AND stop MUST NOT shut down their sim!
    write_mock_pool_lease(&pool_dir, udid, 1, now + 50, 900, &LeaseToken::generate());
    let renew_err = verify_and_renew_owned_lease_in_dir(&pool_dir, &rec, now + 60).unwrap_err();
    assert!(
        renew_err.to_string().contains("taken over")
            || renew_err.to_string().contains("no longer valid"),
        "expected takeover error, got: {renew_err:#}"
    );

    let mut host = MockLeaseSimHost::new();
    let (shut_down, warn) = release_owned_lease_for_record_with(&mut host, &pool_dir, &rec);
    assert!(!shut_down);
    assert!(host.shutdown_calls.is_empty());
    assert!(
        warn.as_deref()
            .unwrap_or("")
            .contains("refusing to release"),
        "{warn:?}"
    );
    assert!(
        pool_dir.join(format!("{udid}.json")).is_file(),
        "other owner's lease file must remain intact"
    );

    // 3. When our own lease is still held AND restore_root fails during stop -> stop STILL marks
    // inactive, STILL releases & shuts down our owned simulator, and records the warning!
    write_mock_pool_lease(&pool_dir, udid, my_pid, now, 900, &my_token);
    backend.fail_snapshot_restore = true;
    let stopped =
        ux_session_stop_with_lease_releaser(&session_dir, Some(&mut backend), true, |r| {
            release_owned_lease_for_record_with(&mut host, &pool_dir, r)
        })
        .unwrap();
    assert!(!stopped.active);
    assert!(!stopped.restored_root);
    assert!(stopped.released_and_shut_down);
    assert_eq!(host.shutdown_calls, vec![udid.to_string()]);
    assert!(
        stopped
            .restore_warnings
            .iter()
            .any(|w| w.contains("failed to restore 'root'")),
        "{:?}",
        stopped.restore_warnings
    );

    // 4. Explicit --udid session (owned_lease=false) NEVER touches lease host on stop.
    let explicit_dir = td.path().join("explicit-session");
    let mut b2 = MockSessionBackend::new();
    let opts2 = UxSessionStartOptions {
        session_dir: explicit_dir.clone(),
        bundle_id: Some("com.example.demo".to_string()),
        ..Default::default()
    };
    ux_session_start(&opts2, "com.example.demo", &mut b2, false).unwrap();
    let mut host2 = MockLeaseSimHost::new();
    let stopped2 = ux_session_stop_with_lease_releaser(&explicit_dir, Some(&mut b2), false, |r| {
        release_owned_lease_for_record_with(&mut host2, &pool_dir, r)
    })
    .unwrap();
    assert!(!stopped2.released_and_shut_down);
    assert!(host2.shutdown_calls.is_empty());
}

#[test]
fn missing_tap_selector_fails_closed_without_tapping_screen_center() {
    let td = TempDir::new().unwrap();
    let session_dir = td.path().join("selector-session");
    let mut backend = MockSessionBackend::new();
    let opts = UxSessionStartOptions {
        session_dir: session_dir.clone(),
        bundle_id: Some("com.example.demo".to_string()),
        ..Default::default()
    };
    ux_session_start(&opts, "com.example.demo", &mut backend, false).unwrap();

    for bad_sel in ["id:nonexistent", "label:Missing", "label~:", "id:", "   "] {
        let err = ux_session_step(
            &session_dir,
            &UxSessionStepAction::Tap {
                target: bad_sel.to_string(),
            },
            &mut backend,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("no element matching") || err.to_string().contains("empty"),
            "selector '{bad_sel}' should fail closed, got: {err:#}"
        );
    }
    assert!(
        backend.taps.is_empty(),
        "missing selectors must NEVER tap synthetic screen center: {:?}",
        backend.taps
    );

    // Unsafe selector characters (#, @, ", \) fall back to safe center coordinates in selector_for_element.
    let weird = make_el(
        "@e9",
        "Button",
        "btn#1@x",
        "Pay \"Now\"",
        "",
        10.0,
        20.0,
        80.0,
        40.0,
    );
    assert_eq!(selector_for_element(&weird), "50,40");
}

#[test]
fn crash_and_escape_do_not_mint_springboard_nodes_and_preserve_cow_failure_and_oslog_dedup() {
    let td = TempDir::new().unwrap();
    let session_dir = td.path().join("crash-escape-session");
    let mut backend = MockSessionBackend::new();
    backend.fail_snapshot_save = true; // Trigger COW_SNAPSHOT_FAILED on start!
    let opts = UxSessionStartOptions {
        session_dir: session_dir.clone(),
        bundle_id: Some("com.example.demo".to_string()),
        ..Default::default()
    };
    let started = ux_session_start(&opts, "com.example.demo", &mut backend, false).unwrap();
    assert!(started
        .findings
        .iter()
        .any(|f| f.code == "COW_SNAPSHOT_FAILED"));

    // Step 1: emit an OSLog error + tap Open Form.
    backend.error_logs = vec!["fault: database timeout".to_string()];
    let s1 = ux_session_step(
        &session_dir,
        &UxSessionStepAction::Tap {
            target: "id:open_form_btn".to_string(),
        },
        &mut backend,
    )
    .unwrap();
    assert_eq!(s1.oslog_errors, vec!["fault: database timeout".to_string()]);

    // Step 2 immediately afterward with SAME OSLog buffer -> must NOT duplicate prior step's error!
    let s2 = ux_session_step(&session_dir, &UxSessionStepAction::Back, &mut backend).unwrap();
    assert!(
        s2.oslog_errors.is_empty(),
        "back-to-back step must deduplicate already-reported OSLog errors: {:?}",
        s2.oslog_errors
    );

    // Step 3: escape to SpringBoard -> must record APP_ESCAPED loop edge, NOT mint a SpringBoard node!
    let nodes_before = ux_session_status(&session_dir).unwrap().nodes_count;
    backend.inject_escape_on_next_tap = true;
    let esc = ux_session_step(
        &session_dir,
        &UxSessionStepAction::Tap {
            target: "id:open_form_btn".to_string(),
        },
        &mut backend,
    )
    .unwrap();
    assert_eq!(esc.status, "app_escaped");
    assert!(esc.is_loop_edge);
    assert_eq!(esc.to_node_id, "n0");
    assert_eq!(
        ux_session_status(&session_dir).unwrap().nodes_count,
        nodes_before,
        "SpringBoard escape must never mint a new UxStateNode"
    );

    // Step 4: relaunch back into app, then trigger crash -> also must NOT mint a SpringBoard node!
    backend.state.screen = "home".to_string();
    ux_session_step(&session_dir, &UxSessionStepAction::Relaunch, &mut backend).unwrap();
    backend.inject_crash_on_next_tap = true;
    let crash_res = ux_session_step(
        &session_dir,
        &UxSessionStepAction::Tap {
            target: "id:open_form_btn".to_string(),
        },
        &mut backend,
    )
    .unwrap();
    assert!(crash_res.crashed);
    assert_eq!(crash_res.status, "crashed");
    assert_eq!(crash_res.to_node_id, "n0");
    assert_eq!(
        ux_session_status(&session_dir).unwrap().nodes_count,
        nodes_before
    );

    // Stop and confirm COW_SNAPSHOT_FAILED from start survived every recompute_graph_summary!
    ux_session_stop(&session_dir, &mut backend, false).unwrap();
    let graph = load_session_graph(&fs::canonicalize(&session_dir).unwrap()).unwrap();
    assert!(
        graph
            .findings
            .iter()
            .any(|f| f.code == "COW_SNAPSHOT_FAILED"),
        "COW_SNAPSHOT_FAILED must persist across steps and stop: {:?}",
        graph.findings
    );
}

#[test]
fn checkpoint_rejects_root_syncs_relaunch_reset_and_backtrack_reports_divergence() {
    let td = TempDir::new().unwrap();
    let session_dir = td.path().join("cp-sync-session");
    let mut backend = MockSessionBackend::new();
    let opts = UxSessionStartOptions {
        session_dir: session_dir.clone(),
        bundle_id: Some("com.example.demo".to_string()),
        ..Default::default()
    };
    ux_session_start(&opts, "com.example.demo", &mut backend, false).unwrap();

    // Reserved "root" name must be rejected on checkpoint.
    let root_err = ux_session_checkpoint(&session_dir, "root", &mut backend).unwrap_err();
    assert!(root_err.to_string().contains("reserved"));

    // Navigate to form (n1), then enable reset_to_home_on_launch to simulate cold-relaunch nav reset.
    ux_session_step(
        &session_dir,
        &UxSessionStepAction::Tap {
            target: "id:open_form_btn".to_string(),
        },
        &mut backend,
    )
    .unwrap();
    backend.reset_to_home_on_launch = true;
    let cp = ux_session_checkpoint(&session_dir, "on_form", &mut backend).unwrap();
    assert_eq!(cp.checkpoint.node_id, "n1");
    assert_eq!(cp.current_node_id, "n0");
    assert_eq!(cp.reset_to_node.as_deref(), Some("n0"));
    assert!(cp.warning.is_some());

    // Backtracking to "on_form" replays n1's tap-only path_from_root and lands cleanly on n1!
    let bt_replayed = ux_session_backtrack(&session_dir, Some("on_form"), &mut backend).unwrap();
    assert!(bt_replayed.ok);
    assert!(!bt_replayed.diverged);
    assert_eq!(bt_replayed.current_node_id, "n1");

    // Create a node reached via non-tap (type) and checkpoint it; when relaunch resets to home
    // without replayable non-tap ancestry, backtrack MUST fail closed (ok=false, diverged=true, landed=n0)!
    ux_session_step(
        &session_dir,
        &UxSessionStepAction::Type {
            text: "typed".to_string(),
            target: Some("id:name_field".to_string()),
        },
        &mut backend,
    )
    .unwrap();
    ux_session_checkpoint(&session_dir, "typed_form", &mut backend).unwrap();
    let bt_div = ux_session_backtrack(&session_dir, Some("typed_form"), &mut backend).unwrap();
    assert!(!bt_div.ok, "diverged backtrack must report ok=false");
    assert!(bt_div.diverged);
    assert_eq!(bt_div.expected_node_id, "n2");
    assert_eq!(bt_div.current_node_id, "n0");
    assert!(!bt_div.warnings.is_empty());

    // Reload persisted session.json & ux-graph.json from disk and verify diverged state is durable.
    let canon_dir = fs::canonicalize(&session_dir).unwrap();
    let persisted = load_session_record(&canon_dir).unwrap();
    assert_eq!(
        persisted.current_snapshot, None,
        "diverged backtrack must clear current_snapshot on disk"
    );
    assert!(
        persisted
            .backtrack_events
            .last()
            .is_some_and(|ev| ev.diverged && ev.to_node_id == "n0"),
        "persisted backtrack_events must record diverged=true"
    );
    let persisted_graph = load_session_graph(&canon_dir).unwrap();
    assert!(
        persisted_graph.cow_stats.restores_performed >= 2,
        "persisted ux-graph.json must track backtrack restore count"
    );

    // When a diverged backtrack lands on a completely unrecognized screen fingerprint, it must
    // record "unknown" rather than fabricating "n0".
    backend.reset_to_home_on_launch = false;
    backend
        .snapshots
        .iter_mut()
        .find(|(k, _)| k.ends_with("typed_form"))
        .expect("typed_form snapshot exists")
        .1
        .screen = "mystery_unseen".to_string();
    let bt_unknown = ux_session_backtrack(&session_dir, Some("typed_form"), &mut backend).unwrap();
    assert!(!bt_unknown.ok);
    assert!(bt_unknown.diverged);
    assert_eq!(bt_unknown.current_node_id, "unknown");
    let persisted2 = load_session_record(&canon_dir).unwrap();
    assert_eq!(persisted2.current_node_id, "unknown");
    assert_eq!(persisted2.current_snapshot, None);
}

#[test]
fn security_and_negative_edge_cases_reject_invalid_names_symlinks_stopped_sessions_and_lock_contention(
) {
    let td = TempDir::new().unwrap();

    // 1. Invalid checkpoint names.
    for bad in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        ".hidden",
        "-leading-dash",
        "_leading_underscore",
        "has space",
        "bad.dot",
        "nul\0byte",
        &"a".repeat(65),
    ] {
        assert!(
            validate_ux_checkpoint_name(bad).is_err(),
            "checkpoint name '{bad}' should be rejected"
        );
    }
    for good in ["root", "before_form", "step-12_ok", "A1", &"x".repeat(64)] {
        assert!(
            validate_ux_checkpoint_name(good).is_ok(),
            "checkpoint name '{good}' should be accepted"
        );
    }

    // 2. Symlinked session_dir must be refused.
    #[cfg(unix)]
    {
        let real_dir = td.path().join("real-session");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = td.path().join("sym-session");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        let mut backend = MockSessionBackend::new();
        let opts = UxSessionStartOptions {
            session_dir: sym_dir,
            bundle_id: Some("com.example.demo".to_string()),
            ..Default::default()
        };
        let err = ux_session_start(&opts, "com.example.demo", &mut backend, false).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink refusal, got: {err:#}"
        );
    }

    // 3. Start valid session, test duplicate active start, missing checkpoint, flock conflict, and stopped session rejection.
    let session_dir = td.path().join("guarded-session");
    let mut backend = MockSessionBackend::new();
    let opts = UxSessionStartOptions {
        session_dir: session_dir.clone(),
        bundle_id: Some("com.example.demo".to_string()),
        ..Default::default()
    };
    ux_session_start(&opts, "com.example.demo", &mut backend, false).unwrap();

    let dup_err = ux_session_start(&opts, "com.example.demo", &mut backend, false).unwrap_err();
    assert!(dup_err.to_string().contains("already exists"));

    let miss_err =
        ux_session_backtrack(&session_dir, Some("nonexistent"), &mut backend).unwrap_err();
    assert!(miss_err.to_string().contains("not found"));

    // Concurrent exclusive flock blocks both step and shared-lock status cleanly without sleeping.
    #[cfg(unix)]
    {
        let canon = fs::canonicalize(&session_dir).unwrap();
        let _held = SessionFileLock::acquire(&canon).unwrap();
        let lock_err = ux_session_step(&session_dir, &UxSessionStepAction::Relaunch, &mut backend)
            .unwrap_err();
        assert!(lock_err
            .to_string()
            .contains("locked by another active operation"));

        let status_lock_err = ux_session_status(&session_dir).unwrap_err();
        assert!(status_lock_err
            .to_string()
            .contains("locked by another active operation"));
    }

    ux_session_stop(&session_dir, &mut backend, false).unwrap();

    assert!(
        ux_session_step(&session_dir, &UxSessionStepAction::Relaunch, &mut backend,)
            .unwrap_err()
            .to_string()
            .contains("already stopped")
    );
    assert!(
        ux_session_checkpoint(&session_dir, "after_stop", &mut backend)
            .unwrap_err()
            .to_string()
            .contains("already stopped")
    );
    assert!(
        ux_session_backtrack(&session_dir, Some("root"), &mut backend)
            .unwrap_err()
            .to_string()
            .contains("already stopped")
    );
}

#[test]
fn session_snapshot_store_enforces_exact_expected_path_and_rejects_tampered_session_json() {
    let td = TempDir::new().unwrap();
    let session_dir = td.path().join("sess-a");
    let mut backend = MockSessionBackend::new();
    let opts = UxSessionStartOptions {
        session_dir: session_dir.clone(),
        bundle_id: Some("com.example.demo".to_string()),
        ..Default::default()
    };
    ux_session_start(&opts, "com.example.demo", &mut backend, false).unwrap();
    let canon_session_dir = fs::canonicalize(&session_dir).unwrap();
    let mut record = load_session_record(&canon_session_dir).unwrap();

    let cow_root = td.path().join("fake-cow-root");
    fs::create_dir_all(&cow_root).unwrap();
    let canon_cow_root = fs::canonicalize(&cow_root).unwrap();

    // 1. Tampered `snapshot_store_dir` pointing to an arbitrary non-existent directory must fail
    //    closed BEFORE creating that directory!
    let arbitrary = td.path().join("arbitrary-never-create");
    record.snapshot_store_dir = Some(arbitrary.clone());
    assert!(
        resolve_session_snapshot_store_with_cow_root(
            &canon_session_dir,
            &record,
            Some(&canon_cow_root)
        )
        .is_err(),
        "arbitrary path must be rejected"
    );
    assert!(
        !arbitrary.exists(),
        "rejected tampered snapshot_store_dir must NOT be created on disk"
    );

    // 2. Tampered `snapshot_store_dir` pointing to ANOTHER session's `ux-session-*` dir under
    //    `cow_root` must be rejected on resolve AND must NOT be deleted on stop cleanup!
    let other_session_leaf = cow_namespace_leaf("session:/some/other/session");
    let other_session_dir = canon_cow_root.join(&other_session_leaf);
    fs::create_dir_all(&other_session_dir).unwrap();
    fs::write(other_session_dir.join("marker.txt"), b"keep").unwrap();
    record.snapshot_store_dir = Some(other_session_dir.clone());
    assert!(
        resolve_session_snapshot_store_with_cow_root(
            &canon_session_dir,
            &record,
            Some(&canon_cow_root)
        )
        .is_err(),
        "another session's snapshot store must be rejected"
    );
    cleanup_relocated_session_snapshot_store_with_cow_root(
        &canon_session_dir,
        &other_session_dir,
        Some(&canon_cow_root),
    );
    assert!(
        other_session_dir.join("marker.txt").is_file(),
        "cleanup must never delete another session's snapshot store"
    );

    // 3. `snapshot_store_dir == cow_root` must be rejected AND never deleted!
    record.snapshot_store_dir = Some(canon_cow_root.clone());
    assert!(resolve_session_snapshot_store_with_cow_root(
        &canon_session_dir,
        &record,
        Some(&canon_cow_root)
    )
    .is_err());
    cleanup_relocated_session_snapshot_store_with_cow_root(
        &canon_session_dir,
        &canon_cow_root,
        Some(&canon_cow_root),
    );
    assert!(canon_cow_root.is_dir());

    // 4. Relocated `snapshot_store_dir` with `cow_root == None` (HOME unset) must fail closed
    //    instead of silently falling back to `<session>/snapshots`.
    let expected_own_leaf = cow_namespace_leaf(&format!("session:{}", canon_session_dir.display()));
    let expected_own_reloc = canon_cow_root.join(&expected_own_leaf);
    record.snapshot_store_dir = Some(expected_own_reloc.clone());
    assert!(
        resolve_session_snapshot_store_with_cow_root(&canon_session_dir, &record, None).is_err(),
        "relocated snapshot_store_dir must fail closed when cow_root is unavailable"
    );

    // 5. Valid relocated path matching THIS session's exact leaf resolves cleanly and is cleaned up.
    let resolved = resolve_session_snapshot_store_with_cow_root(
        &canon_session_dir,
        &record,
        Some(&canon_cow_root),
    )
    .expect("exact expected relocated path must resolve");
    assert_eq!(resolved, expected_own_reloc);
    assert!(resolved.is_dir());
    cleanup_relocated_session_snapshot_store_with_cow_root(
        &canon_session_dir,
        &resolved,
        Some(&canon_cow_root),
    );
    assert!(
        !resolved.exists(),
        "own relocated snapshot store should be cleaned up on stop"
    );

    // 6. `ux_session_checkpoint` honors a valid relocated `snapshot_store_dir` persisted in
    //    `session.json` rather than hardcoding `<session_dir>/snapshots`.
    if let Some(real_cow_root) = default_ux_cow_snapshots_root()
        && reject_symlink_components(&real_cow_root, "cow").is_ok()
    {
        let _ = fs::create_dir_all(&real_cow_root);
        if let Ok(canon_real_cow) = fs::canonicalize(&real_cow_root) {
            let real_expected = canon_real_cow.join(&expected_own_leaf);
            let mut rec = load_session_record(&canon_session_dir).unwrap();
            rec.snapshot_store_dir = Some(real_expected.clone());
            let graph = load_session_graph(&canon_session_dir).unwrap();
            persist_session_and_graph(&canon_session_dir, &rec, &graph).unwrap();

            let cp = ux_session_checkpoint(&session_dir, "reloc_cp", &mut backend).unwrap();
            assert_eq!(cp.snapshot_dir, real_expected.join("reloc_cp"));
            // Stop cleans up the relocated directory under real_cow_root.
            ux_session_stop(&session_dir, &mut backend, false).unwrap();
            assert!(!real_expected.exists());
        }
    }
}

#[test]
fn ux_session_start_rejects_ios27_and_localized_springboard_as_root_n0() {
    struct StaticTreeBackend {
        udid: String,
        tree: UiTreeSnapshot,
        png: Vec<u8>,
        strict_non_blank: bool,
    }

    impl UxExploreBackend for StaticTreeBackend {
        fn udid(&self) -> &str {
            &self.udid
        }
        fn device_name(&self) -> &str {
            "iPhone 17"
        }
        fn is_iphone_duo(&self) -> bool {
            false
        }
        fn requires_non_blank_screenshots(&self) -> bool {
            self.strict_non_blank
        }
        fn read_app_groups(&self, _bundle_id: &str) -> AppGroupsInspection {
            AppGroupsInspection::Known(Vec::new())
        }
        fn launch_app(&mut self, _bundle_id: &str, _launch_args: &[String]) -> Result<()> {
            Ok(())
        }
        fn capture_tree(&mut self, _display: Option<SimDisplayTarget>) -> Result<UiTreeSnapshot> {
            Ok(self.tree.clone())
        }
        fn capture_screenshot(&mut self, _display: Option<SimDisplayTarget>) -> Result<Vec<u8>> {
            Ok(self.png.clone())
        }
        fn tap_element(
            &mut self,
            _selector: &str,
            _fallback_point: (f64, f64),
            _display: Option<SimDisplayTarget>,
            _settle_ms: u64,
        ) -> Result<UxBackendTapReceipt> {
            unreachable!("session start must reject before any tap")
        }
        fn save_cow_snapshot(&mut self, _name: &str, _bundle_id: &str) -> Result<bool> {
            Ok(true)
        }
        fn restore_cow_snapshot(&mut self, _name: &str, _bundle_id: &str) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn recent_crashes(
            &mut self,
            _bundle_id: &str,
            _dsym: Option<&Path>,
        ) -> Result<Vec<SymbolicatedCrashSummary>> {
            Ok(Vec::new())
        }
        fn recent_error_logs(
            &mut self,
            _bundle_id: &str,
            _window_secs: u64,
        ) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn apply_variant(&mut self, _variant: UxVariantKind) -> Result<Option<SimDisplayTarget>> {
            Ok(None)
        }
        fn restore_baseline_ui(&mut self) -> Result<()> {
            Ok(())
        }
    }

    let udid = "11111111-2222-4333-8444-555555555555".to_string();
    let wrap_tree = |elements: Vec<UiElementNode>| UiTreeSnapshot {
        udid: udid.clone(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: elements.len(),
        elements,
    };

    let cases = vec![
        (
            "ios27_home",
            wrap_tree(vec![
                make_el("@e1", "StaticText", "", "10:54", "", 16.0, 14.0, 56.0, 20.0),
                make_el(
                    "@e2",
                    "Group",
                    "Home screen icons",
                    "",
                    "",
                    0.0,
                    90.0,
                    393.0,
                    620.0,
                ),
                make_el(
                    "@e3", "Icon", "Fitness", "Fitness", "", 24.0, 120.0, 64.0, 64.0,
                ),
                make_el(
                    "@e4", "Icon", "Watch", "Watch", "", 110.0, 120.0, 64.0, 64.0,
                ),
                make_el(
                    "@e5",
                    "Slider",
                    "spotlight-pill",
                    "Search",
                    "",
                    140.0,
                    730.0,
                    110.0,
                    32.0,
                ),
            ]),
            "springboard=true",
            false,
        ),
        (
            "ios27_clock_icons",
            wrap_tree(vec![
                make_el("@e1", "StaticText", "", "10:54", "", 16.0, 14.0, 56.0, 20.0),
                make_el("@e2", "Icon", "", "Fitness", "", 24.0, 120.0, 64.0, 64.0),
                make_el("@e3", "Icon", "", "Watch", "", 110.0, 120.0, 64.0, 64.0),
            ]),
            "springboard=true",
            false,
        ),
        (
            "localized_zh_sb",
            wrap_tree(vec![
                make_el(
                    "@e0",
                    "Application",
                    "",
                    "主屏幕",
                    "",
                    0.0,
                    0.0,
                    393.0,
                    852.0,
                ),
                make_el(
                    "@e1",
                    "Group",
                    "Home screen icons",
                    "",
                    "",
                    0.0,
                    90.0,
                    393.0,
                    620.0,
                ),
                make_el("@e2", "Button", "地图", "地图", "", 24.0, 120.0, 64.0, 64.0),
            ]),
            "springboard=true",
            false,
        ),
        (
            "blank_white_frame",
            make_tree("home", "", false),
            "blank/uniform",
            true,
        ),
    ];

    for (name, tree, expected_sub, strict_non_blank) in cases {
        let td = TempDir::new().unwrap();
        let session_dir = td.path().join(name);
        let opts = UxSessionStartOptions {
            session_dir: session_dir.clone(),
            ..UxSessionStartOptions::default()
        };
        let mut backend = StaticTreeBackend {
            udid: udid.clone(),
            tree,
            png: solid_png(255, 255, 255),
            strict_non_blank,
        };
        let err = ux_session_start(&opts, "com.example.demo", &mut backend, false)
            .expect_err("ux_session_start must fail closed");
        assert!(
            format!("{err:#}").contains(expected_sub),
            "case {name}: expected '{expected_sub}', got: {err:#}"
        );
        assert!(
            !session_dir.join("session.json").exists(),
            "case {name}: must not persist session.json after rejecting root n0"
        );
    }
}

#[test]
fn explore_and_session_leases_keep_what_the_app_uses() {
    use super::super::live_backend::explore_slim_plan;
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("Widgets.app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.widgets</string>
  <key>NSSupportsLiveActivities</key><true/>
</dict></plist>"#,
    )
    .unwrap();
    let resolved = explore_slim_plan(Some(&app), false);
    assert_eq!(
        resolved.source,
        crate::boot::SlimPlanSource::AppBundle {
            paths: vec![app.clone()]
        }
    );
    let plan = resolved.plan.expect("an app is analyzed");
    assert_eq!(plan.mode, "app_bundle");
    assert!(plan.kept_categories.iter().any(|k| k.id == "widgets"));
    assert!(!plan.requested);
    let stock = explore_slim_plan(Some(&app), true);
    assert_eq!(stock.source, crate::boot::SlimPlanSource::Flags, "--stock");
    assert!(stock.plan.is_none());
    for none in [None, Some(td.path().join("Gone.app"))] {
        let r = explore_slim_plan(none.as_deref(), false);
        assert_eq!(r.source, crate::boot::SlimPlanSource::Default, "{none:?}");
        assert!(r.plan.is_none());
    }
}

#[test]
fn session_step_png_diff_error_records_none_and_subthreshold_emits_dead_tap() {
    use crate::png_diff::{encode_png_rgba, RgbaImage};
    use std::collections::VecDeque;

    fn make_png(width: u32, height: u32, base: [u8; 4], changed_pixels: usize) -> Vec<u8> {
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

    struct ScriptedShotSessionBackend {
        inner: MockSessionBackend,
        shots: VecDeque<Vec<u8>>,
    }

    impl UxExploreBackend for ScriptedShotSessionBackend {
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
            Ok(self
                .shots
                .pop_front()
                .unwrap_or_else(|| make_png(100, 100, [240, 244, 250, 255], 0)))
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
        fn foreground_app_status(&mut self, b: &str) -> UxForegroundStatus {
            self.inner.foreground_app_status(b)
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

    let tmp = TempDir::new().unwrap();
    let session_dir = tmp.path().join("sess");
    let shot_100x100_base = make_png(100, 100, [240, 244, 250, 255], 0);
    let shot_200x100_fold = make_png(200, 100, [240, 244, 250, 255], 0);
    let shot_200x100_tiny_delta = make_png(200, 100, [240, 244, 250, 255], 10); // 10 / 20000 = 0.05%

    let mut backend = ScriptedShotSessionBackend {
        inner: MockSessionBackend::new(),
        shots: VecDeque::from([
            shot_100x100_base,
            shot_200x100_fold,
            shot_200x100_tiny_delta,
        ]),
    };

    let start_opts = UxSessionStartOptions {
        session_dir: session_dir.clone(),
        udid: Some(backend.udid().to_string()),
        bundle_id: Some("com.example.demo".to_string()),
        ..Default::default()
    };
    ux_session_start(&start_opts, "com.example.demo", &mut backend, false).unwrap();

    // 1. Dimension mismatch on fold/rotation (100x100 -> 200x100) with unchanged tree:
    // visual_mismatch_pct must be None and NO DEAD_TAP finding may be emitted.
    let s1 = ux_session_step(
        &session_dir,
        &UxSessionStepAction::Tap {
            target: "id:dead_btn".to_string(),
        },
        &mut backend,
    )
    .unwrap();
    assert_eq!(s1.visual_mismatch_pct, None);
    assert!(!s1.dead_tap);
    assert!(
        !s1.new_findings.iter().any(|f| f.code == "DEAD_TAP"),
        "PNG diff error in session step must never emit DEAD_TAP: {:?}",
        s1.new_findings
    );

    // 2. Sub-threshold diff (10 / 20000 = 0.05% < 0.08%) with unchanged tree:
    // visual_mismatch_pct == Some(0.05) and DEAD_TAP IS emitted.
    let s2 = ux_session_step(
        &session_dir,
        &UxSessionStepAction::Tap {
            target: "id:dead_btn".to_string(),
        },
        &mut backend,
    )
    .unwrap();
    assert_eq!(s2.visual_mismatch_pct, Some(0.05));
    assert!(s2.dead_tap);
    let dead_finding = s2
        .new_findings
        .iter()
        .find(|f| f.code == "DEAD_TAP")
        .expect("sub-threshold visual diff in session step must emit DEAD_TAP");
    assert!(
        dead_finding.message.contains("0.050%"),
        "expected formatted percentage in DEAD_TAP message: {}",
        dead_finding.message
    );

    // 3. Backwards-compatible UxSessionStepResult JSON deserialization.
    let mut val = serde_json::to_value(&s2).unwrap();
    val["visual_mismatch_pct"] = serde_json::json!(7.25);
    let from_num: UxSessionStepResult = serde_json::from_value(val.clone()).unwrap();
    assert_eq!(from_num.visual_mismatch_pct, Some(7.25));

    val.as_object_mut().unwrap().remove("visual_mismatch_pct");
    let from_omitted: UxSessionStepResult = serde_json::from_value(val).unwrap();
    assert_eq!(from_omitted.visual_mismatch_pct, None);
}
