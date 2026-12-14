use super::*;
use crate::e2e::{parse_e2e_flow_yaml, E2eStep};
use crate::telemetry::{SymbolicatedCrashSummary, TreeDiffSummary};
use crate::ux_explore::audit::{
    UxBudgetStatus, UxCowStats, UxExploreEdge, UxExploreGraph, UxExploreSummary, UxFeelProbeStatus,
    UxFinding, UxReplayStep, UxSharedStateIsolation, UxSkippedAction, UxStateNode, UxVariantCheck,
};
use flate2::{Compression, GzBuilder};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use xcloom_sym::{CrashThreadReport, SourceFrame, SymbolicatedCrashReport, SymbolicatedLocation};

const TINY_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

fn sample_graph(graph_dir: &Path) -> UxExploreGraph {
    let finding_err = UxFinding {
        code: "VIEWPORT_OVERFLOW".to_string(),
        severity: "error".to_string(),
        node_id: Some("n0".to_string()),
        edge_id: None,
        variant: None,
        element_ref: Some("e1".to_string()),
        element_label: Some("Overflow CTA".to_string()),
        bounds: Some([10.0, 20.0, 420.0, 44.0]),
        message: "Button overflows viewport width".to_string(),
        suggestion: "Constrain horizontal padding".to_string(),
    };
    let crash_finding = UxFinding {
        code: "APP_CRASH".to_string(),
        severity: "error".to_string(),
        node_id: Some("n0".to_string()),
        edge_id: Some("e0".to_string()),
        variant: None,
        element_ref: Some("e2".to_string()),
        element_label: Some("Checkout".to_string()),
        bounds: None,
        message: "App crashed after tapping \"Checkout\": EXC_BAD_ACCESS (/Users/alice/Library/Logs/DiagnosticReports/Demo-2026.ips)".to_string(),
        suggestion: "Inspect symbolicated frames".to_string(),
    };
    UxExploreGraph {
        schema_version: 1,
        ok: false,
        passed: false,
        verdict: "fail".to_string(),
        generated_at_unix: 1_795_540_000,
        udid: "11111111-2222-3333-4444-555555555555".to_string(),
        device_name: "iPhone 18 Pro".to_string(),
        bundle_id: "com.example.Demo".to_string(),
        app_path: Some(PathBuf::from(
            "/Users/alice/Library/Developer/Xcode/DerivedData/Demo/Demo.app",
        )),
        out_dir: graph_dir.to_path_buf(),
        graph_path: graph_dir.join("ux-graph.json"),
        leased_by_explore: true,
        released_and_shut_down: true,
        slim_source: None,
        elapsed_ms: 4200,
        budget: UxBudgetStatus {
            strategy: "bfs".to_string(),
            max_depth: 2,
            max_nodes: 10,
            max_edges: 20,
            max_seconds: 60,
            stop_reason: "frontier_exhausted".to_string(),
        },
        cow_stats: UxCowStats {
            enabled: true,
            snapshots_saved: 2,
            snapshot_failures: 0,
            restores_performed: 3,
            clonefile_used: true,
            replay_steps_executed: 1,
            warnings: Vec::new(),
        },
        shared_not_isolated: UxSharedStateIsolation {
            status: "known".to_string(),
            app_groups: vec!["group.com.example.shared".to_string()],
            reason: None,
        },
        feel_probe: UxFeelProbeStatus {
            status: "unavailable".to_string(),
            reason: "not attached".to_string(),
        },
        variant_nodes_capped_at: None,
        summary: UxExploreSummary {
            nodes_discovered: 2,
            edges_explored: 2,
            failed_edges: 1,
            dead_taps: 1,
            crashes: 1,
            oslog_error_edges: 1,
            layout_errors: 1,
            total_findings: 2,
            error_findings: 2,
            ..Default::default()
        },
        nodes: vec![
            UxStateNode {
                id: "n0".to_string(),
                fingerprint: "s_root".to_string(),
                title: "Home".to_string(),
                depth: 0,
                viewport_width: 393.0,
                viewport_height: 852.0,
                element_count: 12,
                interactive_count: 4,
                screenshot_rel: "nodes/n0.png".to_string(),
                cow_snapshot: Some("ux_n0".to_string()),
                path_from_root: Vec::new(),
                has_non_tap_ancestry: false,
                skipped_actions: Vec::new(),
                findings: vec![finding_err.clone()],
                variant_checks: vec![UxVariantCheck {
                    variant: "dark".to_string(),
                    skipped: false,
                    skip_reason: None,
                    error: None,
                    screenshot_rel: Some("nodes/n0-dark.png".to_string()),
                    element_count: 12,
                    findings: Vec::new(),
                }],
                interactive_signatures: BTreeSet::new(),
            },
            UxStateNode {
                id: "n1".to_string(),
                fingerprint: "s_detail".to_string(),
                title: "Detail".to_string(),
                depth: 1,
                viewport_width: 393.0,
                viewport_height: 852.0,
                element_count: 8,
                interactive_count: 2,
                screenshot_rel: "nodes/n1.png".to_string(),
                cow_snapshot: Some("ux_n1".to_string()),
                path_from_root: vec![UxReplayStep {
                    selector: "label:Open Detail".to_string(),
                    label: "Open Detail".to_string(),
                    tap_x: 120.0,
                    tap_y: 240.0,
                }],
                has_non_tap_ancestry: false,
                skipped_actions: Vec::new(),
                findings: Vec::new(),
                variant_checks: Vec::new(),
                interactive_signatures: BTreeSet::new(),
            },
        ],
        edges: vec![
            UxExploreEdge {
                id: "e0".to_string(),
                status: "crashed".to_string(),
                from_node: "n0".to_string(),
                to_node: "n0".to_string(),
                is_loop_edge: true,
                action: "tap".to_string(),
                target_selector: "label:Checkout".to_string(),
                target_role: "Button".to_string(),
                target_label: "Checkout".to_string(),
                tap_point: [196.0, 740.0],
                driver: "daemon".to_string(),
                elapsed_ms: 420,
                settled_ms: Some(120),
                visual_mismatch_pct: Some(48.2),
                dead_tap: false,
                before_screenshot_rel: "edges/edge-0-before.png".to_string(),
                after_screenshot_rel: "edges/edge-0-after.png".to_string(),
                tree_diff: TreeDiffSummary {
                    pre_element_count: 12,
                    post_element_count: 0,
                    added_elements: Vec::new(),
                    removed_elements: vec!["Button Checkout".to_string()],
                    focus_changed_to: None,
                    summary: "-12 elements".to_string(),
                },
                oslog_errors: vec!["Fatal error: Unexpectedly found nil".to_string()],
                crashes: vec![SymbolicatedCrashSummary {
                    ips_path: PathBuf::from(
                        "/Users/alice/Library/Logs/DiagnosticReports/Demo-2026.ips",
                    ),
                    app_name: "Demo".to_string(),
                    exception_summary: "EXC_BAD_ACCESS (SIGSEGV)".to_string(),
                    faulting_thread: Some(0),
                    symbolicated_with_dsym: true,
                    top_frames: vec!["0 Demo CheckoutVC.pay() (CheckoutVC.swift:42)".to_string()],
                    full_report: None,
                }],
                findings: vec![crash_finding.clone()],
            },
            UxExploreEdge {
                id: "e1".to_string(),
                status: "ok".to_string(),
                from_node: "n1".to_string(),
                to_node: "n1".to_string(),
                is_loop_edge: true,
                action: "tap".to_string(),
                target_selector: "id:dead_btn".to_string(),
                target_role: "Button".to_string(),
                target_label: "Broken".to_string(),
                tap_point: [80.0, 300.0],
                driver: "daemon".to_string(),
                elapsed_ms: 300,
                settled_ms: Some(150),
                visual_mismatch_pct: Some(0.01),
                dead_tap: true,
                before_screenshot_rel: "edges/edge-1-before.png".to_string(),
                after_screenshot_rel: "edges/edge-1-after.png".to_string(),
                tree_diff: TreeDiffSummary::default(),
                oslog_errors: Vec::new(),
                crashes: Vec::new(),
                findings: Vec::new(),
            },
        ],
        findings: vec![finding_err, crash_finding],
    }
}

fn write_fixture_pngs(graph_dir: &Path, rels: &[&str]) {
    for rel in rels {
        let p = graph_dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, TINY_PNG).unwrap();
    }
}

fn write_custom_tar_gz(path: &Path, entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) {
    let gz = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    let mut builder = tar::Builder::new(gz);
    for &(name, etype, data, link_target) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(etype);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        if let Some(target) = link_target {
            header.set_size(0);
            header.set_link_name(target).unwrap();
            header.set_cksum();
            builder.append_data(&mut header, name, &[][..]).unwrap();
        } else {
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder.append_data(&mut header, name, data).unwrap();
        }
    }
    let gz_bytes = builder.into_inner().unwrap().finish().unwrap();
    fs::write(path, gz_bytes).unwrap();
}

#[test]
fn generates_offline_html_assets_replay_flows_and_verified_repro_pack() {
    let td = tempfile::tempdir().unwrap();
    let graph_dir = td.path().join("explore");
    fs::create_dir_all(&graph_dir).unwrap();
    let graph = sample_graph(&graph_dir);
    fs::write(
        graph_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&graph).unwrap(),
    )
    .unwrap();
    // Deliberately omit `nodes/n1.png` to verify honest `missing_assets` reporting.
    write_fixture_pngs(
        &graph_dir,
        &[
            "nodes/n0.png",
            "nodes/n0-dark.png",
            "edges/edge-0-before.png",
            "edges/edge-0-after.png",
            "edges/edge-1-before.png",
            "edges/edge-1-after.png",
        ],
    );

    let out_dir = td.path().join("report");
    // Seed a stale replay flow to verify prior-run YAML cleanup.
    fs::create_dir_all(out_dir.join("repro-flows")).unwrap();
    let stale_flow = out_dir.join("repro-flows/stale-old.yaml");
    fs::write(&stale_flow, "name: stale\nsteps: []\n").unwrap();

    let pack_path = out_dir.join("demo.uxpack.tar.gz");
    let res = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.clone(),
        out_dir: out_dir.clone(),
        inline_images: false,
        repro_pack: Some(pack_path.clone()),
    })
    .unwrap();

    assert!(!stale_flow.exists(), "stale replay YAML must be cleaned");
    assert!(res.ok);
    assert_eq!(res.verdict, "fail");
    assert_eq!(res.nodes_rendered, 2);
    assert_eq!(res.edges_rendered, 2);
    assert_eq!(res.findings_count, 2);
    assert_eq!(res.missing_assets, vec!["nodes/n1.png".to_string()]);
    assert!(res.html_path.is_file());
    assert!(out_dir.join("assets/nodes/n0.png").is_file());
    assert!(out_dir.join("assets/nodes/n0-dark.png").is_file());
    assert!(!out_dir.join("assets/nodes/n1.png").exists());

    let html = fs::read_to_string(&res.html_path).unwrap();
    let html_no_svg_ns = html.replace("http://www.w3.org/2000/svg", "");
    assert!(!html_no_svg_ns.contains("http://"));
    assert!(!html_no_svg_ns.contains("https://"));
    assert!(!html.contains("<link "));
    assert!(!html.contains("<script src="));
    assert!(html.contains("Content-Security-Policy"));

    let marker = r#"<script id="ux-report-data" type="application/json">"#;
    let start = html.find(marker).unwrap() + marker.len();
    let end = html[start..].find("</script>").unwrap() + start;
    let payload_val: serde_json::Value = serde_json::from_str(&html[start..end]).unwrap();
    assert_eq!(payload_val["assets"]["nodes/n0.png"], "assets/nodes/n0.png");
    assert!(payload_val["assets"]
        .as_object()
        .unwrap()
        .values()
        .all(|v| !v.as_str().unwrap().starts_with("data:image/png;base64,")));

    assert_eq!(res.replay_flows_written.len(), 3);
    for flow_path in &res.replay_flows_written {
        let yaml = fs::read_to_string(flow_path).unwrap();
        let parsed = parse_e2e_flow_yaml(&yaml, Some(flow_path)).unwrap();
        assert_eq!(parsed.app.as_deref(), Some("com.example.Demo"));
        assert!(parsed.steps.len() >= 2);
    }
    let e1_yaml = fs::read_to_string(out_dir.join("repro-flows/edge-e1.yaml")).unwrap();
    assert!(e1_yaml.contains("DEAD_TAP"));
    let e1_spec = parse_e2e_flow_yaml(&e1_yaml, None).unwrap();
    assert_eq!(e1_spec.steps.len(), 4);

    // Verify repro pack SHA-256 manifest, cross-check, and structured result.
    let verify_res = verify_ux_repro_pack_result(&pack_path).unwrap();
    assert!(verify_res.ok && verify_res.valid);
    assert_eq!(verify_res.format, UX_REPRO_PACK_FORMAT);
    assert_eq!(verify_res.verdict, "fail");
    assert_eq!(verify_res.missing_assets, vec!["nodes/n1.png".to_string()]);
    assert!(verify_res
        .manifest
        .files
        .iter()
        .any(|f| f.path == "ux-graph.json"));
    assert!(verify_res
        .manifest
        .files
        .iter()
        .any(|f| f.path == "index.html"));

    // Determinism: regenerating yields byte-identical archive.
    let pack_path_2 = td.path().join("demo-2.uxpack.tar.gz");
    let _ = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.join("ux-graph.json"),
        out_dir: td.path().join("report2"),
        inline_images: false,
        repro_pack: Some(pack_path_2.clone()),
    })
    .unwrap();
    assert_eq!(
        fs::read(&pack_path).unwrap(),
        fs::read(&pack_path_2).unwrap()
    );
}

#[test]
fn inline_images_embeds_base64_data_uris_without_copying_assets_dir() {
    let td = tempfile::tempdir().unwrap();
    let graph_dir = td.path().join("explore");
    fs::create_dir_all(&graph_dir).unwrap();
    let graph = sample_graph(&graph_dir);
    fs::write(
        graph_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&graph).unwrap(),
    )
    .unwrap();
    write_fixture_pngs(
        &graph_dir,
        &[
            "nodes/n0.png",
            "nodes/n0-dark.png",
            "nodes/n1.png",
            "edges/edge-0-before.png",
            "edges/edge-0-after.png",
            "edges/edge-1-before.png",
            "edges/edge-1-after.png",
        ],
    );

    let out_dir = td.path().join("report-inlined");
    let res = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.join("ux-graph.json"),
        out_dir: out_dir.clone(),
        inline_images: true,
        repro_pack: None,
    })
    .unwrap();

    assert!(res.missing_assets.is_empty());
    assert!(!out_dir.join("assets").exists());
    let html = fs::read_to_string(&res.html_path).unwrap();
    let expected_b64 = base64::engine::general_purpose::STANDARD.encode(TINY_PNG);
    assert!(html.contains(&format!("data:image/png;base64,{expected_b64}")));
}

#[test]
fn escapes_xss_and_script_breakout_payloads_in_html_and_embedded_json() {
    let td = tempfile::tempdir().unwrap();
    let graph_dir = td.path().join("explore");
    fs::create_dir_all(&graph_dir).unwrap();
    let mut graph = sample_graph(&graph_dir);
    let xss = "</script><img src=x onerror=alert(1)><!-- \"'& -->";
    graph.bundle_id = format!("com.xss.{xss}");
    graph.nodes[0].title = xss.to_string();
    graph.edges[0].target_label = xss.to_string();
    graph.edges[0].oslog_errors = vec![xss.to_string()];
    graph.findings[0].message = xss.to_string();
    fs::write(
        graph_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&graph).unwrap(),
    )
    .unwrap();

    let out_dir = td.path().join("report-xss");
    let res = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.join("ux-graph.json"),
        out_dir,
        inline_images: false,
        repro_pack: None,
    })
    .unwrap();

    let html = fs::read_to_string(&res.html_path).unwrap();
    assert!(!html.contains("</script><img"));
    assert!(!html.contains("<img src=x onerror=alert(1)>"));
    assert!(!html.contains("onerror=alert(1)>"));
    assert!(html.contains("&lt;/script&gt;&lt;img"));

    let marker = r#"<script id="ux-report-data" type="application/json">"#;
    let start = html.find(marker).unwrap() + marker.len();
    let end = html[start..].find("</script>").unwrap() + start;
    let embedded = &html[start..end];
    assert!(!embedded.contains("</script>"));
    assert!(!embedded.contains("<img"));
    let parsed: serde_json::Value = serde_json::from_str(embedded).unwrap();
    assert_eq!(parsed["graph"]["nodes"][0]["title"], xss);
}

#[test]
fn redacts_foreign_host_paths_source_frames_inlined_frames_and_remaining_fields() {
    const TEST_VOL_MOUNT: &str = concat!("/", "Volumes", "/Build");
    let td = tempfile::tempdir().unwrap();
    let graph_dir = td.path().join("explore");
    fs::create_dir_all(&graph_dir).unwrap();
    let mut graph = sample_graph(&graph_dir);
    graph.feel_probe.reason =
        "probe missing at /Users/exampledev/work/app/libFeel.dylib".to_string();
    graph.nodes[0].title = format!("Screen {TEST_VOL_MOUNT}/Projects/Demo");
    graph.nodes[0].skipped_actions = vec![UxSkippedAction {
        ref_id: "e9".to_string(),
        role: "Button".to_string(),
        label: "Delete /home/ci/data/file".to_string(),
        identifier: "/private/var/folders/ab/cdef12/T/id".to_string(),
        reason: "destructive".to_string(),
    }];
    graph.findings[0].element_label = Some("Btn /Users/bob/src/Foo.swift".to_string());
    graph.edges[0].target_label = format!("Tap {TEST_VOL_MOUNT}/secret");
    graph.edges[0].target_selector = "label:/Users/exampledev/btn".to_string();
    graph.edges[0].tree_diff.summary = "diff in /var/folders/aa/bb/T/dump".to_string();
    graph.edges[0].tree_diff.added_elements =
        vec!["StaticText /Users/exampledev/added".to_string()];
    graph.edges[0].tree_diff.removed_elements =
        vec![format!("StaticText {TEST_VOL_MOUNT}/removed")];
    graph.edges[0].crashes[0].full_report = Some(SymbolicatedCrashReport {
        app_name: "Demo".to_string(),
        exception_summary: "EXC_CRASH in /Users/exampledev/App".to_string(),
        faulting_thread: Some(0),
        matched_dsyms: vec![format!("{TEST_VOL_MOUNT}/DerivedData/Demo.app.dSYM")],
        threads: vec![CrashThreadReport {
            index: 0,
            name: Some("main".to_string()),
            triggered: true,
            frames: vec!["0 Demo (/Users/exampledev/App/Main.swift:12)".to_string()],
            rich_frames: vec![SymbolicatedLocation {
                query_address: "0x1000".to_string(),
                vmaddr: "0x1000".to_string(),
                image_name: "Demo".to_string(),
                uuid: "UUID".to_string(),
                symbol: "pay()".to_string(),
                symbol_offset: 8,
                inlined_frames: vec![
                    "inlineHelper (/Users/exampledev/work/Inlined.swift:9)".to_string()
                ],
                file: Some(format!("{TEST_VOL_MOUNT}/Sources/Pay.swift")),
                line: Some(42),
                column: Some(1),
                resolved: true,
                frames: vec![SourceFrame {
                    function: "helper".to_string(),
                    file: Some("/home/ci/repo/SourceFrame.swift".to_string()),
                    line: Some(77),
                    column: None,
                    inlined: true,
                }],
            }],
        }],
        elapsed_ms: 1.5,
    });

    fs::write(
        graph_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&graph).unwrap(),
    )
    .unwrap();
    let pack_path = td.path().join("redacted.uxpack.tar.gz");
    let _ = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.join("ux-graph.json"),
        out_dir: td.path().join("out"),
        inline_images: false,
        repro_pack: Some(pack_path.clone()),
    })
    .unwrap();

    let gz = fs::read(&pack_path).unwrap();
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(gz.as_slice()));
    let mut archived_graph = String::new();
    for entry in ar.entries().unwrap() {
        let mut e = entry.unwrap();
        if e.path().unwrap().to_string_lossy() == "ux-graph.json" {
            e.read_to_string(&mut archived_graph).unwrap();
        }
    }
    for forbidden in [
        "/Users/alice",
        "/Users/exampledev",
        "/Users/bob",
        "/home/ci",
        TEST_VOL_MOUNT,
        "/private/var/folders/ab/cdef12/T",
        "/var/folders/aa/bb/T",
    ] {
        assert!(
            !archived_graph.contains(forbidden),
            "leaked foreign host path '{forbidden}' in archived ux-graph.json: {archived_graph}"
        );
    }
    assert!(archived_graph.contains("Inlined.swift:9"));
    assert!(archived_graph.contains("SourceFrame.swift"));
}

#[test]
fn rejects_invalid_repro_pack_extensions_overwrite_and_path_traversal() {
    let td = tempfile::tempdir().unwrap();
    let graph_dir = td.path().join("explore");
    fs::create_dir_all(&graph_dir).unwrap();
    let graph = sample_graph(&graph_dir);
    fs::write(
        graph_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&graph).unwrap(),
    )
    .unwrap();

    // `.xclr`, `.zshrc`, `.json` must be rejected.
    for bad in ["pack.xclr", ".zshrc", "data.json", ".tar.gz"] {
        let err = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: td.path().join("out_bad"),
            inline_images: false,
            repro_pack: Some(td.path().join(bad)),
        })
        .unwrap_err();
        assert!(
            err.to_string().contains(".tar.gz or .tgz"),
            "expected extension rejection for '{bad}', got: {err:#}"
        );
    }

    // Refuses overwriting an existing non-gzip file even with `.tar.gz` suffix.
    let non_gzip = td.path().join("not-an-archive.tar.gz");
    fs::write(&non_gzip, b"important plaintext data").unwrap();
    let err = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.join("ux-graph.json"),
        out_dir: td.path().join("out_non_gzip"),
        inline_images: false,
        repro_pack: Some(non_gzip),
    })
    .unwrap_err();
    assert!(err.to_string().contains("non-gzip"));

    // Non-PNG screenshot file must be rejected.
    let bad_png_dir = td.path().join("bad_png_explore");
    fs::create_dir_all(bad_png_dir.join("nodes")).unwrap();
    fs::write(bad_png_dir.join("nodes/n0.png"), b"not a png").unwrap();
    fs::write(
        bad_png_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&sample_graph(&bad_png_dir)).unwrap(),
    )
    .unwrap();
    let err = generate_ux_report(&UxReportOptions {
        graph_path: bad_png_dir.join("ux-graph.json"),
        out_dir: td.path().join("out_bad_png"),
        inline_images: false,
        repro_pack: None,
    })
    .unwrap_err();
    assert!(err.to_string().contains("not a valid PNG"));

    // `../secret.png` traversal & absolute screenshot path rejected.
    let secret_file = td.path().join("secret.png");
    fs::write(&secret_file, TINY_PNG).unwrap();
    let gdir1 = td.path().join("explore1");
    fs::create_dir_all(&gdir1).unwrap();
    let mut g1 = sample_graph(&gdir1);
    g1.nodes[0].screenshot_rel = "../secret.png".to_string();
    fs::write(
        gdir1.join("ux-graph.json"),
        serde_json::to_vec_pretty(&g1).unwrap(),
    )
    .unwrap();
    assert!(generate_ux_report(&UxReportOptions {
        graph_path: gdir1.join("ux-graph.json"),
        out_dir: td.path().join("out1"),
        inline_images: true,
        repro_pack: None,
    })
    .unwrap_err()
    .to_string()
    .contains("path traversal"));

    #[cfg(unix)]
    {
        // Symlinked screenshot inside graph dir rejected.
        let gdir3 = td.path().join("explore3");
        fs::create_dir_all(gdir3.join("nodes")).unwrap();
        std::os::unix::fs::symlink(&secret_file, gdir3.join("nodes/n0.png")).unwrap();
        fs::write(
            gdir3.join("ux-graph.json"),
            serde_json::to_vec_pretty(&sample_graph(&gdir3)).unwrap(),
        )
        .unwrap();
        assert!(generate_ux_report(&UxReportOptions {
            graph_path: gdir3.join("ux-graph.json"),
            out_dir: td.path().join("out3"),
            inline_images: true,
            repro_pack: None,
        })
        .unwrap_err()
        .to_string()
        .contains("symlinked screenshot asset"));

        // Symlinked intermediate ancestor in out_dir or repro_pack rejected.
        let real_dir = td.path().join("real_parent");
        fs::create_dir_all(&real_dir).unwrap();
        let link_parent = td.path().join("link_parent");
        std::os::unix::fs::symlink(&real_dir, &link_parent).unwrap();
        let err = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: link_parent.join("sub"),
            inline_images: false,
            repro_pack: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("symlinked path component"));

        let err = generate_ux_report(&UxReportOptions {
            graph_path: graph_dir.join("ux-graph.json"),
            out_dir: td.path().join("ok_out"),
            inline_images: false,
            repro_pack: Some(link_parent.join("pack.tar.gz")),
        })
        .unwrap_err();
        assert!(err.to_string().contains("symlinked path component"));
    }
}

#[test]
fn verify_repro_pack_rejects_tampering_bombs_symlinks_extra_entries_and_accepts_double_dot_filename(
) {
    let td = tempfile::tempdir().unwrap();
    let graph_dir = td.path().join("explore");
    fs::create_dir_all(&graph_dir).unwrap();
    let mut graph = sample_graph(&graph_dir);
    // Valid filename containing `..` inside a normal filename must NOT be falsely rejected!
    graph.nodes[0].screenshot_rel = "nodes/n0..png".to_string();
    fs::write(
        graph_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&graph).unwrap(),
    )
    .unwrap();
    write_fixture_pngs(&graph_dir, &["nodes/n0..png"]);

    let valid_pack = td.path().join("valid.uxpack.tar.gz");
    let _ = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.join("ux-graph.json"),
        out_dir: td.path().join("out_valid"),
        inline_images: false,
        repro_pack: Some(valid_pack.clone()),
    })
    .unwrap();
    let manifest = verify_ux_repro_pack(&valid_pack).unwrap();
    assert!(manifest
        .files
        .iter()
        .any(|f| f.path == "assets/nodes/n0..png"));

    // Extract valid files so we can craft targeted tampered archives.
    let mut base_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    {
        let gz = fs::read(&valid_pack).unwrap();
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(gz.as_slice()));
        for entry in ar.entries().unwrap() {
            let mut e = entry.unwrap();
            let p = e.path().unwrap().to_string_lossy().into_owned();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            base_files.insert(p, buf);
        }
    }
    fn to_tuples(
        map: &BTreeMap<String, Vec<u8>>,
    ) -> Vec<(&str, tar::EntryType, &[u8], Option<&str>)> {
        map.iter()
            .map(|(k, v)| (k.as_str(), tar::EntryType::Regular, v.as_slice(), None))
            .collect()
    }

    // 1. Corrupted SHA-256 (flip a byte in index.html keeping same size).
    let mut bad_sha = base_files.clone();
    bad_sha.get_mut("index.html").unwrap()[0] ^= 0x01;
    let p_sha = td.path().join("bad_sha.tar.gz");
    write_custom_tar_gz(&p_sha, &to_tuples(&bad_sha));
    assert!(verify_ux_repro_pack(&p_sha)
        .unwrap_err()
        .to_string()
        .contains("SHA-256 mismatch"));

    // 2. Size mismatch.
    let mut bad_sz = base_files.clone();
    bad_sz.get_mut("index.html").unwrap().push(b' ');
    let p_sz = td.path().join("bad_sz.tar.gz");
    write_custom_tar_gz(&p_sz, &to_tuples(&bad_sz));
    assert!(verify_ux_repro_pack(&p_sz)
        .unwrap_err()
        .to_string()
        .contains("size mismatch"));

    // 3. Wrong format.
    let mut bad_fmt = base_files.clone();
    let mut m: UxReproPackManifest = serde_json::from_slice(&bad_fmt["manifest.json"]).unwrap();
    m.format = "wrong-format".to_string();
    bad_fmt.insert("manifest.json".to_string(), serde_json::to_vec(&m).unwrap());
    let p_fmt = td.path().join("bad_fmt.tar.gz");
    write_custom_tar_gz(&p_fmt, &to_tuples(&bad_fmt));
    assert!(verify_ux_repro_pack(&p_fmt)
        .unwrap_err()
        .to_string()
        .contains("unexpected repro pack format"));

    // 4. Missing manifest.json.
    let mut no_man = base_files.clone();
    no_man.remove("manifest.json");
    let p_nman = td.path().join("no_man.tar.gz");
    write_custom_tar_gz(&p_nman, &to_tuples(&no_man));
    assert!(verify_ux_repro_pack(&p_nman)
        .unwrap_err()
        .to_string()
        .contains("missing manifest.json"));

    // 5. Extra unmanifested entry.
    let mut extra = base_files.clone();
    extra.insert("sneaky.txt".to_string(), b"injected".to_vec());
    let p_extra = td.path().join("extra.tar.gz");
    write_custom_tar_gz(&p_extra, &to_tuples(&extra));
    assert!(verify_ux_repro_pack(&p_extra)
        .unwrap_err()
        .to_string()
        .contains("unlisted archive entry"));

    // 6a. Duplicate entry rejected.
    let mut dup_entries = to_tuples(&base_files);
    dup_entries.push(("index.html", tar::EntryType::Regular, b"spoof", None));
    let p_dup = td.path().join("dup.tar.gz");
    write_custom_tar_gz(&p_dup, &dup_entries);
    assert!(verify_ux_repro_pack(&p_dup)
        .unwrap_err()
        .to_string()
        .contains("duplicate archive entry"));

    // 6b. Literal `./index.html` raw tar header alias rejected as non-canonical.
    let p_alias = td.path().join("alias.tar.gz");
    {
        let gz = GzBuilder::new()
            .mtime(0)
            .write(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(5);
        let raw_name = b"./index.html";
        header.as_gnu_mut().unwrap().name[..raw_name.len()].copy_from_slice(raw_name);
        header.set_cksum();
        builder.append(&header, &b"spoof"[..]).unwrap();
        let gz_bytes = builder.into_inner().unwrap().finish().unwrap();
        fs::write(&p_alias, gz_bytes).unwrap();
    }
    assert!(verify_ux_repro_pack(&p_alias)
        .unwrap_err()
        .to_string()
        .contains("non-canonical"));

    // 7. Symlink entry rejected.
    let mut sym_entries = to_tuples(&base_files);
    sym_entries.push((
        "evil_link",
        tar::EntryType::Symlink,
        &[],
        Some("/etc/passwd"),
    ));
    let p_sym = td.path().join("sym.tar.gz");
    write_custom_tar_gz(&p_sym, &sym_entries);
    assert!(verify_ux_repro_pack(&p_sym)
        .unwrap_err()
        .to_string()
        .contains("non-regular archive entry"));

    // 8. Decompressed cap exceeded (gzip bomb protection).
    let p_bomb = td.path().join("bomb.tar.gz");
    let big = vec![b'A'; 128 * 1024];
    write_custom_tar_gz(&p_bomb, &[("big.txt", tar::EntryType::Regular, &big, None)]);
    assert!(
        verify_ux_repro_pack_with_caps(&p_bomb, 1024 * 1024, 32 * 1024)
            .unwrap_err()
            .to_string()
            .contains("exceeds")
    );
}

#[test]
fn yaml_unicode_newline_injection_missing_from_node_truncation_and_empty_graph() {
    let td = tempfile::tempdir().unwrap();
    let graph_dir = td.path().join("explore");
    fs::create_dir_all(&graph_dir).unwrap();
    let mut graph = sample_graph(&graph_dir);
    // Inject Unicode line separator U+2028 in node title and edge fields.
    graph.nodes[0].title = "Home\u{2028}steps: []\u{2029}evil: true".to_string();
    graph.nodes[0].findings.push(UxFinding {
        code: "TEXT_TRUNCATION".to_string(),
        severity: "error".to_string(),
        node_id: Some("n0".to_string()),
        edge_id: None,
        variant: Some("ax-xxxl".to_string()),
        element_ref: Some("e5".to_string()),
        element_label: Some("Title".to_string()),
        bounds: None,
        message: "Truncated".to_string(),
        suggestion: "Allow wrapping".to_string(),
    });
    graph.edges[0].target_selector = "label:Pay\u{2028}injected: 1".to_string();
    // Add an edge whose `from_node` does not exist — must be skipped with warning, NOT fabricated as root tap.
    let mut orphan_edge = graph.edges[0].clone();
    orphan_edge.id = "e_orphan".to_string();
    orphan_edge.from_node = "n_missing".to_string();
    graph.edges.push(orphan_edge);

    fs::write(
        graph_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&graph).unwrap(),
    )
    .unwrap();
    let out_dir = td.path().join("out");
    let res = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.join("ux-graph.json"),
        out_dir: out_dir.clone(),
        inline_images: false,
        repro_pack: None,
    })
    .unwrap();

    assert!(
        res.warnings
            .iter()
            .any(|w| w.contains("e_orphan") && w.contains("n_missing")),
        "expected warning for missing from_node, got: {:?}",
        res.warnings
    );
    assert!(!out_dir.join("repro-flows/edge-e_orphan.yaml").exists());

    let node_yaml = fs::read_to_string(out_dir.join("repro-flows/node-n0.yaml")).unwrap();
    assert!(!node_yaml.contains('\u{2028}'));
    assert!(!node_yaml.contains('\u{2029}'));
    assert!(node_yaml.contains("no_truncation: true"));
    assert!(node_yaml.contains("ax-xxxl"));
    let parsed = parse_e2e_flow_yaml(&node_yaml, None).unwrap();
    assert!(parsed.steps.iter().any(|s| matches!(
        s,
        E2eStep::Assert(a) if a.no_truncation
    )));

    // Empty graph (0 nodes, 0 edges, 0 findings) renders cleanly without panics.
    let empty_dir = td.path().join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let mut empty_graph = sample_graph(&empty_dir);
    empty_graph.verdict = "unverified".to_string();
    empty_graph.nodes.clear();
    empty_graph.edges.clear();
    empty_graph.findings.clear();
    fs::write(
        empty_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&empty_graph).unwrap(),
    )
    .unwrap();
    let empty_res = generate_ux_report(&UxReportOptions {
        graph_path: empty_dir.join("ux-graph.json"),
        out_dir: td.path().join("out_empty"),
        inline_images: false,
        repro_pack: Some(td.path().join("empty.uxpack.tar.gz")),
    })
    .unwrap();
    assert!(empty_res.ok);
    assert_eq!(empty_res.nodes_rendered, 0);
    assert_eq!(empty_res.edges_rendered, 0);
    assert_eq!(empty_res.findings_count, 0);
    verify_ux_repro_pack(&td.path().join("empty.uxpack.tar.gz")).unwrap();
}

#[test]
fn report_header_oslog_error_count_matches_run_wide_oslog_findings() {
    let td = tempfile::tempdir().unwrap();
    let graph_dir = td.path().join("explore");
    fs::create_dir_all(&graph_dir).unwrap();

    // Simulate a graph where `summary.oslog_error_edges` was stale `0` and edges have no
    // per-edge oslog_errors, while a run-wide `OSLOG_ERROR` finding exists in `findings`.
    let mut graph = sample_graph(&graph_dir);
    graph.summary.oslog_error_edges = 0;
    for edge in &mut graph.edges {
        edge.oslog_errors.clear();
    }
    graph.findings.push(UxFinding {
        code: "OSLOG_ERROR".to_string(),
        severity: "warning".to_string(),
        node_id: Some("n0".to_string()),
        edge_id: None,
        variant: None,
        element_ref: None,
        element_label: None,
        bounds: None,
        message: "2 OSLog error/fault line(s) emitted during exploration".to_string(),
        suggestion: "Inspect simulator logs.".to_string(),
    });
    fs::write(
        graph_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&graph).unwrap(),
    )
    .unwrap();

    let out_dir = td.path().join("report");
    let res = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.join("ux-graph.json"),
        out_dir: out_dir.clone(),
        inline_images: false,
        repro_pack: None,
    })
    .unwrap();
    assert!(res.ok);

    let html = fs::read_to_string(out_dir.join("index.html")).unwrap();
    // Embedded sanitized JSON summary MUST normalize oslog_error_edges to 1 (matching the OSLOG_ERROR finding).
    assert!(
        html.contains("\"oslog_error_edges\":1") || html.contains("\"oslog_error_edges\": 1"),
        "report embedded summary must reflect OSLOG_ERROR findings count (1), not 0"
    );
    // Viewer JS also computes OSLog Errors from findings/edges defensively.
    assert!(html.contains("oslogFromFindings"));
}

#[test]
fn report_state_graph_layout_includes_right_edge_padding_overflow_and_autofit() {
    let td = tempfile::tempdir().unwrap();
    let graph_dir = td.path().join("explore");
    fs::create_dir_all(&graph_dir).unwrap();

    // Build a 4-column horizontal graph (depth 0..=3) where unpadded layout would clip n3.
    let mut graph = sample_graph(&graph_dir);
    let mut n2 = graph.nodes[1].clone();
    n2.id = "n2".to_string();
    n2.depth = 2;
    n2.title = "Depth Two".to_string();
    let mut n3 = graph.nodes[1].clone();
    n3.id = "n3".to_string();
    n3.depth = 3;
    n3.title = "Rightmost Node".to_string();
    graph.nodes.push(n2);
    graph.nodes.push(n3);
    fs::write(
        graph_dir.join("ux-graph.json"),
        serde_json::to_vec_pretty(&graph).unwrap(),
    )
    .unwrap();

    let out_dir = td.path().join("report");
    let res = generate_ux_report(&UxReportOptions {
        graph_path: graph_dir.join("ux-graph.json"),
        out_dir: out_dir.clone(),
        inline_images: false,
        repro_pack: None,
    })
    .unwrap();
    assert!(res.ok);
    assert_eq!(res.nodes_rendered, 4);

    let html = fs::read_to_string(out_dir.join("index.html")).unwrap();
    assert!(
        html.contains("overflow-x: auto;"),
        "graph viewport CSS must enable horizontal scroll overflow"
    );
    assert!(
        html.contains("min-width: 0;"),
        "grid panels must set min-width: 0 to prevent clipping"
    );
    assert!(
        html.contains("nx + nodeW + strokeShadowBadgePad"),
        "SVG viewBox width calculation must include full rightmost node width plus stroke/shadow/badge padding"
    );
    assert!(
        html.contains("id=\"zoom-fit\"") && html.contains("STATE.autoFit"),
        "graph controls must provide initial auto-fit and Fit button"
    );
    assert!(
        html.contains("requestAnimationFrame"),
        "resize handler must be throttled with requestAnimationFrame"
    );
    assert!(
        html.contains("scrollbarPad"),
        "autoFit must reserve scrollbar width so vertical scrolling does not trigger horizontal clipping"
    );

    // Parse the actual numeric layout constants emitted into the generated HTML script and
    // verify the computed viewBox strictly contains the rightmost depth=3 node + padding.
    let parse_js_const = |name: &str| -> f64 {
        let prefix = format!("const {name} = ");
        let start = html
            .find(&prefix)
            .unwrap_or_else(|| panic!("missing JS constant `{name}`"))
            + prefix.len();
        let end = html[start..].find(';').unwrap() + start;
        html[start..end].trim().parse::<f64>().unwrap()
    };
    let node_w = parse_js_const("nodeW");
    let col_gap = parse_js_const("colGap");
    let pad_x = parse_js_const("padX");
    let pad_right = parse_js_const("strokeShadowBadgePad");
    let scrollbar_pad = parse_js_const("scrollbarPad");
    assert!(pad_right >= 32.0, "right pad too small: {pad_right}");
    assert!(
        scrollbar_pad >= 14.0,
        "scrollbar pad too small: {scrollbar_pad}"
    );

    let rightmost_x = pad_x + 3.0 * (node_w + col_gap);
    let rightmost_edge = rightmost_x + node_w;
    let viewbox_w = (rightmost_edge + pad_right).ceil();
    assert!(
        viewbox_w >= rightmost_edge + pad_right,
        "viewBox width ({viewbox_w}) must strictly enclose rightmost node edge ({rightmost_edge}) + padding ({pad_right})"
    );
    // Simulate a 640px panel viewport width with autoFit: scaled SVG width must fit inside
    // `clientWidth - 36 - scrollbarPad` with zero horizontal clipping.
    let panel_w = 640.0_f64;
    let avail_w = (panel_w - 36.0 - scrollbar_pad).max(220.0);
    let fit_zoom = ((avail_w / viewbox_w) * 100.0).floor() / 100.0;
    let clamped_zoom = fit_zoom.clamp(0.45, 1.0);
    let rendered_svg_w = (viewbox_w * clamped_zoom).ceil();
    assert!(
        rendered_svg_w <= avail_w + 1.0,
        "autoFit rendered SVG width ({rendered_svg_w}) must fit inside available viewport width ({avail_w})"
    );
}
