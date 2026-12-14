use super::*;
use crate::{
    ColdStartAudit, DeadStripAudit, FileSizeEntry, MachoBinaryAudit, MachoSliceBuildVersion,
    UnusedResourceEntry, XrayInsight,
};
use std::collections::BTreeMap;

fn minimal_report() -> XrayReport {
    XrayReport {
        target_path: "/tmp/Demo.app".into(),
        app_name: "Demo".into(),
        bundle_id: "dev.xcloom.demo".into(),
        short_version: "1.0.0".into(),
        build_version: "1".into(),
        total_bytes: 2 * 1024 * 1024,
        uncompressed_bytes: 2 * 1024 * 1024,
        compressed_bytes: 1024 * 1024,
        compressed_is_estimate: false,
        thinned_compressed_bytes: Some(900 * 1024),
        thinning: None,
        thinned_unavailable_reason: None,
        categories: vec![("Mach-O Binaries".into(), 2 * 1024 * 1024)],
        binaries: Vec::new(),
        asset_catalogs: BTreeMap::new(),
        symbol_attribution: None,
        duplicates: Vec::new(),
        cold_start: ColdStartAudit::default(),
        dead_strip: DeadStripAudit::default(),
        insights: Vec::new(),
        top_files: Vec::new(),
        all_file_sizes: BTreeMap::new(),
        elapsed_ms: 1.5,
    }
}

#[test]
fn fmt_bytes_and_signed_bytes_format_b_kb_mb_and_signs_cleanly() {
    assert_eq!(fmt_bytes(0), "0 B");
    assert_eq!(fmt_bytes(512), "512 B");
    assert_eq!(fmt_bytes(2048), "2.0 KB");
    assert_eq!(fmt_bytes(2_000_000), "2.00 MB");
    assert_eq!(fmt_bytes(11_937_741), "11.94 MB");
    assert_eq!(fmt_signed_bytes(0), "0 B");
    assert_eq!(fmt_signed_bytes(1000), "+1.0 KB");
    assert_eq!(fmt_signed_bytes(-1000), "-1.0 KB");
}

#[test]
fn terminal_summary_labels_rendition_idiom_and_unattributed_bytes() {
    let mut r = minimal_report();
    let icon = |idiom: &str| crate::car::CarAssetRendition {
        name: "AppIcon".into(),
        kind: "Icon Image".into(),
        asset_kind: Default::default(),
        width: 1024,
        height: 1024,
        scale: 1.0,
        idiom: idiom.into(),
        appearance: String::new(),
        pixel_format: "BGRA".into(),
        compression: String::new(),
        bytes: 1_200_000,
        payload_sha256: String::new(),
    };
    r.asset_catalogs.insert(
        "Assets.car".into(),
        crate::car::CarSummary {
            total_bytes: 2_400_000,
            rendition_count: 2,
            top_renditions: vec![icon("phone"), icon("pad")],
            ..Default::default()
        },
    );
    let mut sym = crate::symbols::SymbolAttributionSummary::with_totals(
        "function-starts",
        40_000,
        2_550_000,
        0,
    );
    sym.insert_module("Shop".into(), 40_000, 12);
    sym.data_unsized_reason = Some("data sections not sized: test".into());
    sym.rebuild_tops(5);
    r.symbol_attribution = Some(sym);

    let term = render_terminal_summary(&r);
    assert!(
        term.contains("[Icon Image 1024x1024@1x phone BGRA]"),
        "{term}"
    );
    assert!(
        term.contains("[Icon Image 1024x1024@1x pad BGRA]"),
        "{term}"
    );
    assert!(
        term.contains("(function-starts, 40.0 KB attributed, 2.55 MB unattributed"),
        "{term}"
    );
    assert!(term.contains("[Unattributed]"), "{term}");
    assert!(term.contains("pass --dsym <App.dSYM>"), "{term}");
    assert!(
        term.contains("Note: data sections not sized: test"),
        "{term}"
    );
}

#[test]
fn html_treemap_escapes_script_breakout_and_html_title_characters() {
    let mut r = minimal_report();
    r.app_name = "Evil</title><script>alert(1)</script>".into();
    r.top_files.push(FileSizeEntry {
        path: "</script><img src=x onerror=alert(1)>".into(),
        category: "Other Resources".into(),
        uncompressed_bytes: 4096,
        compressed_bytes: 2048,
        sha256: "00".into(),
    });
    let html = render_html_treemap(&r);
    assert!(!html.contains("</title><script>"));
    assert!(html.contains("&lt;/title&gt;"));
    assert!(!html.contains("\"</script>"));
    assert!(html.contains("<\\/script>"));
}

#[test]
fn markdown_report_escapes_pipes_and_backticks_in_symbol_deltas() {
    let r = minimal_report();
    let diff = XrayDiffReport {
        baseline_uncompressed_bytes: 1000,
        candidate_uncompressed_bytes: 2000,
        delta_uncompressed_bytes: 1000,
        delta_uncompressed_pct: 100.0,
        baseline_compressed_bytes: 500,
        candidate_compressed_bytes: 1000,
        delta_compressed_bytes: 500,
        compressed_is_estimate: true,
        baseline_thinned_compressed_bytes: Some(450),
        candidate_thinned_compressed_bytes: Some(900),
        delta_thinned_compressed_bytes: Some(450),
        baseline_static_initializers: 1,
        candidate_static_initializers: 3,
        module_deltas: vec![("Core".into(), 1000)],
        symbol_deltas: vec![("closure `a|b` in fn".into(), 1000)],
        top_file_deltas: vec![("Demo".into(), 1000)],
    };
    let md = render_markdown_report(&r, Some(&diff));
    assert!(md.contains("closure 'a\\|b' in fn"));
    assert!(md.contains("| **Compressed (est.) Download** |"));
}

#[test]
fn compressed_sizes_without_zip_records_are_labelled_estimates() {
    let mut r = minimal_report();
    let measured = render_terminal_summary(&r);
    assert!(measured.contains("   Compressed:"), "{measured}");
    assert!(!measured.contains("estimated"), "{measured}");
    assert!(render_html_treemap(&r).contains("\"download_label\":\"Compressed\""));
    r.compressed_is_estimate = true;
    let term = render_terminal_summary(&r);
    assert!(term.contains("Compressed (est.):"), "{term}");
    assert!(term.contains("compressed sizes are estimated"), "{term}");
    assert!(render_markdown_report(&r, None).contains("**Compressed (est.) Download**"));
}

#[test]
fn terminal_and_markdown_reports_surface_multi_slice_build_versions() {
    let mut r = minimal_report();
    r.binaries.push(MachoBinaryAudit {
        relative_path: "Frameworks/PayKit.framework/PayKit".into(),
        total_file_bytes: 65_536,
        archs: vec!["arm64".into(), "arm64e".into()],
        build_versions: vec![
            MachoSliceBuildVersion {
                arch: "arm64".into(),
                platform: "ios".into(),
                platform_id: 2,
                minos: "16.0".into(),
                sdk: "18.2".into(),
            },
            MachoSliceBuildVersion {
                arch: "arm64e".into(),
                platform: "ios".into(),
                platform_id: 2,
                minos: "17.4".into(),
                sdk: "26.0".into(),
            },
        ],
        ..Default::default()
    });
    let term = render_terminal_summary(&r);
    assert!(term.contains("arm64: ios minos 16.0 sdk 18.2; arm64e: ios minos 17.4 sdk 26.0"));
    let md = render_markdown_report(&r, None);
    assert!(md
        .contains("| `Frameworks/PayKit.framework/PayKit` | `arm64e` | `ios` | `17.4` | `26.0` |"));
}

#[test]
fn reports_render_vector_glyph_only_dead_strip_section_when_present() {
    let mut r = minimal_report();
    r.dead_strip.audited_vector_glyph_count = 3;
    r.dead_strip.unused_vector_glyph_count = 1;
    r.dead_strip.unused_vector_glyph_bytes = 4000;
    r.dead_strip.unused_vector_glyphs.push(UnusedResourceEntry {
        path: "Assets.car::custom.badge.star".into(),
        bytes: 4000,
        ..Default::default()
    });
    r.insights.push(XrayInsight {
        severity: "LOW".into(),
        title: "1 unreferenced custom SF Symbol vector glyphs (.symbolset)".into(),
        detail: "Remove custom.badge.star".into(),
        estimated_savings_bytes: 4096,
    });
    let term = render_terminal_summary(&r);
    assert!(term.contains("Unused Vector Glyphs (.symbolset): 1 / 3 (4.0 KB reclaimable)"));
    assert!(term.contains("Assets.car::custom.badge.star"));
    let md = render_markdown_report(&r, None);
    assert!(md.contains("Unused Custom SF Symbols (`.symbolset` VectorGlyph)"));
}
