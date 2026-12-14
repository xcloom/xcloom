//! Offline HTML trace viewer, declarative E2E replay exporter, and SHA-256-verified repro pack
//! builder/verifier for `xcloom ux report` and `xcloom ux verify-pack` (Automatic UX Testing System Pass 3).

mod paths;
mod replay;
mod repro_pack;
mod sanitize;

pub(crate) use paths::{
    prepare_confined_out_dir, reject_symlink_components, write_bytes_atomic_nofollow,
};
pub use paths::{validate_ux_report_output_path, validate_ux_repro_pack_path};
pub use repro_pack::{verify_ux_repro_pack, verify_ux_repro_pack_result};
pub use sanitize::scrub_foreign_host_paths;

#[cfg(test)]
use repro_pack::verify_ux_repro_pack_with_caps;

use super::report_assets::{VIEWER_CSS, VIEWER_JS};
use crate::ux_explore::audit::UxExploreGraph;
use anyhow::{Context, Result};
use base64::Engine as _;
use paths::{
    clean_stale_replay_flows, normalize_relative_asset_path, read_confined_graph_asset,
    resolve_graph_file, write_confined_out_file,
};
use replay::build_replay_flows;
use repro_pack::{ensure_safe_repro_pack_destination, write_deterministic_repro_pack};
use sanitize::{effective_findings_count, sanitize_graph_for_export};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

/// Schema version for `UxReportResult`, `UxReproPackManifest`, and `UxVerifyPackResult`.
pub const UX_REPORT_SCHEMA_VERSION: u32 = 1;

/// Repro pack format identifier written inside `manifest.json`.
pub const UX_REPRO_PACK_FORMAT: &str = "xcloom-ux-repro-v1";

/// Maximum accepted single PNG asset size (64 MiB).
const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum cumulative PNG bytes read across a single report run (256 MiB).
const MAX_TOTAL_ASSETS_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum compressed `.tar.gz` / `.tgz` repro pack size accepted by `verify_ux_repro_pack` (128 MiB).
pub const MAX_REPRO_PACK_COMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum cumulative decompressed bytes accepted by `verify_ux_repro_pack` (512 MiB).
pub const MAX_REPRO_PACK_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum archive entry count accepted by `verify_ux_repro_pack`.
const MAX_REPRO_PACK_ENTRIES: usize = 4096;

/// Standard 8-byte PNG signature.
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Standard 2-byte gzip magic header.
const GZIP_MAGIC: &[u8; 2] = &[0x1f, 0x8b];

/// Configuration for `xcloom ux report`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxReportOptions {
    /// Path to `ux-graph.json` or a directory containing `ux-graph.json`.
    pub graph_path: PathBuf,
    /// Output directory where `index.html`, `repro-flows/*.yaml`, and (when not inlined) `assets/` are written.
    pub out_dir: PathBuf,
    /// Embed referenced PNG screenshots as `data:image/png;base64,...` URIs directly inside `index.html`.
    pub inline_images: bool,
    /// Optional destination path (`.tar.gz` or `.tgz`) for an unencrypted deterministic SHA-256-verified repro pack.
    pub repro_pack: Option<PathBuf>,
}

/// One SHA-256-verified archive entry recorded inside `manifest.json` of a UX repro pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxReproPackEntry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Integrity manifest written as `manifest.json` inside a UX repro pack archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxReproPackManifest {
    pub schema_version: u32,
    pub format: String,
    pub bundle_id: String,
    pub device_name: String,
    pub verdict: String,
    pub nodes_count: usize,
    pub edges_count: usize,
    pub findings_count: usize,
    pub replay_flows_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_assets: Vec<String>,
    pub files: Vec<UxReproPackEntry>,
}

/// Structured result emitted by `xcloom ux report` (CLI `--json` and MCP `xcloom_ux` `action: "report"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxReportResult {
    pub schema_version: u32,
    pub ok: bool,
    /// Mirrored directly from the source `ux-graph.json` (`"pass"`, `"fail"`, or `"unverified"`).
    pub verdict: String,
    pub bundle_id: String,
    pub device_name: String,
    pub graph_path: PathBuf,
    pub out_dir: PathBuf,
    pub html_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_pack_path: Option<PathBuf>,
    pub inline_images: bool,
    pub replay_flows_written: Vec<PathBuf>,
    pub nodes_rendered: usize,
    pub edges_rendered: usize,
    pub findings_count: usize,
    pub missing_assets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Structured result emitted by `xcloom ux verify-pack` (CLI `--json` and MCP `xcloom_ux` `action: "verify_pack"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxVerifyPackResult {
    pub schema_version: u32,
    pub ok: bool,
    pub valid: bool,
    pub pack_path: PathBuf,
    pub format: String,
    pub bundle_id: String,
    pub device_name: String,
    pub verdict: String,
    pub nodes_count: usize,
    pub edges_count: usize,
    pub findings_count: usize,
    pub replay_flows_count: usize,
    pub files_verified: usize,
    pub missing_assets: Vec<String>,
    pub manifest: UxReproPackManifest,
}

#[derive(Debug, Serialize)]
struct ViewerPayload {
    graph: UxExploreGraph,
    /// Map from normalized relative screenshot path (e.g. `"nodes/n0.png"`) to `"assets/..."` or `"data:image/png;base64,..."`.
    assets: BTreeMap<String, String>,
    missing_assets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    /// Map from target key (`"edge:<id>"` or `"node:<id>"`) to `{ filename, yaml }`.
    replay_flows: BTreeMap<String, ViewerReplayFlow>,
    inline_images: bool,
}

#[derive(Debug, Serialize)]
struct ViewerReplayFlow {
    filename: String,
    yaml: String,
}

/// Strict HTML entity escaping (`&`, `<`, `>`, `"`, `'`).
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Serialize a value to JSON safe for direct embedding inside an HTML `<script>` element.
/// Neutralizes `</script>`, `<!--`, `-->`, `<`, `>`, `&`, U+2028, and U+2029 so untrusted
/// strings can never break out of the script tag or inject HTML/JS.
pub fn serialize_json_for_html_script<T: Serialize>(value: &T) -> Result<String> {
    let raw = serde_json::to_string(value).context("serializing viewer payload JSON")?;
    let mut out = String::with_capacity(raw.len() + 32);
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let ch = raw[i..].chars().next().unwrap();
        match ch {
            '<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push_str("\\u003c\\/");
                    i += 2;
                    continue;
                }
                out.push_str("\\u003c");
            }
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
        i += ch.len_utf8();
    }
    Ok(out)
}

fn collect_referenced_screenshot_paths(graph: &UxExploreGraph) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut push_ref = |s: &str| {
        if !s.trim().is_empty() && seen.insert(s.to_string()) {
            ordered.push(s.to_string());
        }
    };
    for node in &graph.nodes {
        push_ref(&node.screenshot_rel);
        for vc in &node.variant_checks {
            if let Some(ref rel) = vc.screenshot_rel {
                push_ref(rel);
            }
        }
    }
    for edge in &graph.edges {
        push_ref(&edge.before_screenshot_rel);
        push_ref(&edge.after_screenshot_rel);
    }
    ordered
}

fn render_offline_html(payload: &ViewerPayload) -> Result<String> {
    let title = escape_html(&format!(
        "XCLoom UX Trace — {} ({})",
        payload.graph.bundle_id,
        payload.graph.verdict.to_uppercase()
    ));
    let json_blob = serialize_json_for_html_script(payload)?;

    Ok(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
<title>{title}</title>
<style>
{VIEWER_CSS}
</style>
</head>
<body>
<div id="app">
  <header id="topbar" class="topbar"></header>
  <div id="missing-banner" class="missing-banner" hidden></div>
  <section id="metrics-strip" class="metrics-strip"></section>
  <main class="workspace">
    <section class="panel graph-panel">
      <div class="panel-head">
        <h2>State-Tree Graph</h2>
        <div class="graph-controls">
          <span class="legend"><i class="dot ok"></i>ok</span>
          <span class="legend"><i class="dot loop"></i>loop</span>
          <span class="legend"><i class="dot dead"></i>dead tap</span>
          <span class="legend"><i class="dot fail"></i>crash / failed</span>
          <button type="button" id="zoom-out" class="btn-sm" title="Zoom out">-</button>
          <button type="button" id="zoom-reset" class="btn-sm" title="Reset zoom to 100%">100%</button>
          <button type="button" id="zoom-in" class="btn-sm" title="Zoom in">+</button>
          <button type="button" id="zoom-fit" class="btn-sm" title="Fit graph to panel">Fit</button>
        </div>
      </div>
      <div id="graph-viewport" class="graph-viewport"></div>
    </section>
    <aside class="panel inspector-panel">
      <div class="panel-head">
        <h2 id="inspector-title">Inspector</h2>
        <div id="inspector-subtitle" class="muted mono"></div>
      </div>
      <div id="inspector-body" class="inspector-body"></div>
    </aside>
  </main>
  <section class="panel findings-panel">
    <div class="panel-head findings-head">
      <h2>Findings</h2>
      <div class="findings-filters">
        <div id="sev-buttons" class="btn-group"></div>
        <select id="code-filter" class="select-sm" aria-label="Filter by finding code"></select>
        <label class="muted" for="search-filter">Filter</label>
        <input id="search-filter" class="input-sm" type="search" aria-label="Search findings">
      </div>
    </div>
    <div class="table-wrap">
      <table class="findings-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Code</th>
            <th>Location</th>
            <th>Element</th>
            <th>Message &amp; Suggestion</th>
          </tr>
        </thead>
        <tbody id="findings-tbody"></tbody>
      </table>
    </div>
  </section>
</div>
<script id="ux-report-data" type="application/json">{json_blob}</script>
<script>
{VIEWER_JS}
</script>
</body>
</html>
"#
    ))
}

/// Generate a self-contained offline HTML trace viewer, declarative E2E replay flows,
/// and optional deterministic SHA-256-verified `.tar.gz`/`.tgz` repro pack from a `ux-graph.json`.
pub fn generate_ux_report(opts: &UxReportOptions) -> Result<UxReportResult> {
    let (canon_graph_file, canon_graph_dir) = resolve_graph_file(&opts.graph_path)?;
    if let Some(ref pack_path) = opts.repro_pack {
        ensure_safe_repro_pack_destination(pack_path, &canon_graph_file)?;
    }

    let raw_graph = fs::read_to_string(&canon_graph_file)
        .with_context(|| format!("reading {}", canon_graph_file.display()))?;
    let graph: UxExploreGraph = serde_json::from_str(&raw_graph)
        .with_context(|| format!("parsing ux-graph.json at {}", canon_graph_file.display()))?;

    let canon_out_dir = prepare_confined_out_dir(&opts.out_dir)?;

    // Resolve and validate every referenced screenshot path (reject traversal, symlinks, non-PNGs; report missing PNGs).
    let referenced = collect_referenced_screenshot_paths(&graph);
    let need_raw_assets = opts.repro_pack.is_some();
    let mut raw_assets: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut viewer_assets: BTreeMap<String, String> = BTreeMap::new();
    let mut missing_assets_set: BTreeSet<String> = BTreeSet::new();
    let mut total_asset_bytes: u64 = 0;

    for raw_rel in &referenced {
        let Some((norm_rel, segments)) = normalize_relative_asset_path(raw_rel)? else {
            continue;
        };
        let remaining_budget = MAX_TOTAL_ASSETS_BYTES.saturating_sub(total_asset_bytes);
        match read_confined_graph_asset(&canon_graph_dir, raw_rel, &segments, remaining_budget)? {
            Some(png_bytes) => {
                total_asset_bytes = total_asset_bytes.saturating_add(png_bytes.len() as u64);
                if opts.inline_images {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
                    viewer_assets.insert(norm_rel.clone(), format!("data:image/png;base64,{b64}"));
                } else {
                    let mut dest_segments = Vec::with_capacity(segments.len() + 1);
                    dest_segments.push("assets".to_string());
                    dest_segments.extend(segments.iter().cloned());
                    let _ = write_confined_out_file(&canon_out_dir, &dest_segments, &png_bytes)?;
                    viewer_assets.insert(norm_rel.clone(), format!("assets/{norm_rel}"));
                }
                if need_raw_assets {
                    raw_assets.insert(norm_rel, png_bytes);
                }
            }
            None => {
                missing_assets_set.insert(norm_rel);
            }
        }
    }
    let missing_assets: Vec<String> = missing_assets_set.into_iter().collect();

    // Sanitize host paths for viewer HTML and repro pack archive.
    let mut sanitized_graph = sanitize_graph_for_export(&graph, &canon_graph_dir);
    for node in &mut sanitized_graph.nodes {
        if let Some((norm, _)) = normalize_relative_asset_path(&node.screenshot_rel)? {
            node.screenshot_rel = norm;
        }
        for vc in &mut node.variant_checks {
            if let Some(ref rel) = vc.screenshot_rel
                && let Some((norm, _)) = normalize_relative_asset_path(rel)?
            {
                vc.screenshot_rel = Some(norm);
            }
        }
    }
    for edge in &mut sanitized_graph.edges {
        if let Some((norm, _)) = normalize_relative_asset_path(&edge.before_screenshot_rel)? {
            edge.before_screenshot_rel = norm;
        }
        if let Some((norm, _)) = normalize_relative_asset_path(&edge.after_screenshot_rel)? {
            edge.after_screenshot_rel = norm;
        }
    }

    // Clean stale replay flows from prior runs before writing new ones.
    clean_stale_replay_flows(&canon_out_dir)?;

    let (emitted_flows, warnings) = build_replay_flows(&sanitized_graph)?;
    let mut replay_flows_written = Vec::with_capacity(emitted_flows.len());
    let mut viewer_replay_flows: BTreeMap<String, ViewerReplayFlow> = BTreeMap::new();
    for flow in &emitted_flows {
        let dest_segments = vec!["repro-flows".to_string(), flow.filename.clone()];
        let written =
            write_confined_out_file(&canon_out_dir, &dest_segments, flow.yaml.as_bytes())?;
        replay_flows_written.push(written);
        viewer_replay_flows.insert(
            flow.target_key.clone(),
            ViewerReplayFlow {
                filename: flow.rel_path.clone(),
                yaml: flow.yaml.clone(),
            },
        );
    }

    let findings_count = effective_findings_count(&sanitized_graph);

    let payload = ViewerPayload {
        graph: sanitized_graph.clone(),
        assets: viewer_assets,
        missing_assets: missing_assets.clone(),
        warnings: warnings.clone(),
        replay_flows: viewer_replay_flows,
        inline_images: opts.inline_images,
    };
    let html = render_offline_html(&payload)?;
    let html_path =
        write_confined_out_file(&canon_out_dir, &["index.html".to_string()], html.as_bytes())?;

    let repro_pack_path = if let Some(ref pack_path) = opts.repro_pack {
        let sanitized_graph_json = serde_json::to_vec_pretty(&sanitized_graph)
            .context("serializing sanitized ux-graph.json for repro pack")?;
        let _manifest = write_deterministic_repro_pack(
            pack_path,
            &canon_graph_file,
            &sanitized_graph,
            &sanitized_graph_json,
            html.as_bytes(),
            &emitted_flows,
            raw_assets,
            &missing_assets,
        )?;
        Some(pack_path.clone())
    } else {
        None
    };

    Ok(UxReportResult {
        schema_version: UX_REPORT_SCHEMA_VERSION,
        ok: true,
        verdict: graph.verdict,
        bundle_id: graph.bundle_id,
        device_name: graph.device_name,
        graph_path: canon_graph_file,
        out_dir: canon_out_dir,
        html_path,
        repro_pack_path,
        inline_images: opts.inline_images,
        replay_flows_written,
        nodes_rendered: sanitized_graph.nodes.len(),
        edges_rendered: sanitized_graph.edges.len(),
        findings_count,
        missing_assets,
        warnings,
    })
}

#[cfg(test)]
#[path = "../report_tests.rs"]
mod tests;
