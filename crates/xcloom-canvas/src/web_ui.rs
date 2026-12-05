/// Production single-file bundle of `XCLoom Canvas Studio` built from `crates/xcloom-canvas/ui/`
/// (`@xyflow/react` v12 + `@dagrejs/dagre` + `lucide-react` + `qrcode.react`).
#[cfg(feature = "studio-ui")]
pub const CANVAS_INDEX_HTML: &str = include_str!("../ui/dist/index.html");

/// Minimal headless HTML status page served when built without the `studio-ui` feature
/// (open-core builds do not embed `crates/xcloom-canvas/ui/dist/index.html`).
#[cfg(not(feature = "studio-ui"))]
pub const CANVAS_INDEX_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>XCLoom Canvas — Headless API Mode</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 2rem; color: #1d1d1f; }
  code { background: #f2f2f7; padding: 0.15rem 0.35rem; border-radius: 4px; }
</style>
</head>
<body>
  <h1>XCLoom Canvas (Headless API)</h1>
  <p>Built without the <code>studio-ui</code> feature. Canvas HTTP/SSE API and device preview routes remain active:</p>
  <ul>
    <li><code>GET /api/canvas/session</code></li>
    <li><code>GET /api/canvas/graph</code></li>
    <li><code>GET /api/canvas/events</code></li>
    <li><code>GET /preview/:id</code></li>
  </ul>
</body>
</html>
"#;

macro_rules! preview_html_template {
    ($empty_hint:literal) => {
        concat!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<title>XCLoom Preview — __NODE_LABEL__</title>
<style>
  :root {
    color-scheme: light dark;
    --canvas: #f5f5f7;
    --dots: #d2d2d7;
    --chrome: rgba(255, 255, 255, 0.88);
    --hairline: rgba(0, 0, 0, 0.08);
    --ink: #1d1d1f;
    --ink-2: #6e6e73;
    --ink-3: #86868b;
    --live: #34c759;
    --shadow: 0 0 0 0.5px rgba(0, 0, 0, 0.08), 0 12px 32px -8px rgba(0, 0, 0, 0.18), 0 32px 64px -24px rgba(0, 0, 0, 0.22);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --canvas: #161618;
      --dots: #2c2c2e;
      --chrome: rgba(30, 30, 32, 0.86);
      --hairline: rgba(255, 255, 255, 0.08);
      --ink: #f5f5f7;
      --ink-2: #a1a1a6;
      --ink-3: #8e8e93;
      --shadow: 0 0 0 0.5px rgba(255, 255, 255, 0.08), 0 24px 64px -16px rgba(0, 0, 0, 0.7);
    }
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; width: 100%; height: 100%;
    background-color: var(--canvas);
    background-image: radial-gradient(var(--dots) 1px, transparent 1.2px);
    background-size: 20px 20px;
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Display', 'SF Pro Text', 'Helvetica Neue', sans-serif;
    -webkit-font-smoothing: antialiased;
    display: flex; flex-direction: column; align-items: center; justify-content: space-between;
    overflow: hidden;
  }
  header {
    width: 100%;
    padding: calc(10px + env(safe-area-inset-top)) 16px 10px;
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    background: var(--chrome);
    -webkit-backdrop-filter: blur(20px) saturate(180%);
    backdrop-filter: blur(20px) saturate(180%);
    border-bottom: 1px solid var(--hairline);
    font-size: 13px; font-weight: 600; letter-spacing: -0.01em;
  }
  .title { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .title span { color: var(--ink-3); font-weight: 400; }
  .live-pill {
    display: inline-flex; align-items: center; gap: 6px; flex: none;
    height: 22px; padding: 0 9px; border-radius: 11px;
    background: var(--hairline);
    font-size: 11px; font-weight: 500; color: var(--ink-2);
  }
  .dot { width: 6px; height: 6px; border-radius: 50%; background: var(--live); }
  main {
    flex: 1; min-height: 0; width: 100%;
    display: flex; align-items: center; justify-content: center; padding: 20px;
  }
  #screen {
    max-width: min(420px, 92vw); max-height: calc(100vh - 140px);
    border-radius: 36px;
    box-shadow: var(--shadow);
    cursor: pointer; user-select: none; -webkit-user-select: none;
    -webkit-tap-highlight-color: transparent;
  }
  footer {
    width: 100%;
    padding: 10px 16px calc(12px + env(safe-area-inset-bottom));
    text-align: center;
    font-size: 11.5px; color: var(--ink-3);
    font-variant-numeric: tabular-nums;
  }
</style>
</head>
<body>
  <header>
    <span class="title">__NODE_LABEL__ <span>· XCLoom macOS host preview</span></span>
    <span class="live-pill"><span id="status-txt">Connecting…</span></span>
  </header>
  <main>
    <img id="screen" alt="__NODE_LABEL__" />
    <p id="empty" hidden>"#,
            $empty_hint,
            r#"</p>
  </main>
  <footer id="hud">Rendered by a macOS NSHostingView host on the Mac — not an iOS Simulator</footer>
<script>
(() => {
  const nodeId = __NODE_ID_JSON__;
  let envWidthPt = __WIDTH_PT__;
  let envHeightPt = __HEIGHT_PT__;
  const token = new URLSearchParams(location.search).get('token') || '';
  const q = token ? `token=${encodeURIComponent(token)}` : '';
  const img = document.getElementById('screen');
  const empty = document.getElementById('empty');
  const hud = document.getElementById('hud');
  const statusTxt = document.getElementById('status-txt');

  img.addEventListener('error', () => { img.hidden = true; empty.hidden = false; });
  img.addEventListener('load', () => { img.hidden = false; empty.hidden = true; });

  function reloadFrame(node) {
    img.src = `/api/canvas/nodes/${encodeURIComponent(nodeId)}/frame.png?t=${Date.now()}${q ? '&' + q : ''}`;
    if (node && node.env) {
      if (node.env.width_pt > 0) envWidthPt = node.env.width_pt;
      if (node.env.height_pt > 0) envHeightPt = node.env.height_pt;
    }
    if (node && node.telemetry) {
      const parts = [`${envWidthPt} × ${envHeightPt} pt`];
      if (node.telemetry.fps != null) parts.push(`${Math.round(node.telemetry.fps)} fps`);
      if (node.telemetry.last_patch_ms != null) parts.push(`reload ${Math.round(node.telemetry.last_patch_ms)} ms`);
      hud.textContent = parts.join(' · ') + ' · macOS host preview, not an iOS Simulator';
    }
  }
  reloadFrame();

  img.addEventListener('click', async (ev) => {
    const r = img.getBoundingClientRect();
    const x = Math.round(((ev.clientX - r.left) / Math.max(1, r.width)) * envWidthPt);
    const y = Math.round(((ev.clientY - r.top) / Math.max(1, r.height)) * envHeightPt);
    const res = await fetch(`/api/canvas/nodes/${encodeURIComponent(nodeId)}/act`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-XCLoom-Token': token },
      body: JSON.stringify({ target: `@(${x},${y})`, op: 'tap', branch_flow: false })
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      hud.textContent = body.error || `Tap failed (HTTP ${res.status})`;
    }
    reloadFrame();
  });

  const es = new EventSource(`/api/canvas/events${q ? '?' + q : ''}`);
  es.onopen = () => { statusTxt.textContent = 'Connected'; };
  es.onerror = () => { statusTxt.textContent = 'Reconnecting…'; };
  for (const evName of ['node_updated', 'graph_reset']) {
    es.addEventListener(evName, (ev) => {
      try {
        const d = JSON.parse(ev.data || '{}');
        if (d.node && d.node.id === nodeId) reloadFrame(d.node);
        else if (d.graph) {
          const match = (d.graph.nodes || []).find(x => x.id === nodeId);
          reloadFrame(match);
        }
      } catch (_) { reloadFrame(); }
    });
  }
})();
</script>
</body>
</html>
"#
        )
    };
}

/// Interactive mobile/LAN share page served by `GET /preview/:id`.
#[cfg(feature = "studio-ui")]
pub const CANVAS_PREVIEW_HTML_TEMPLATE: &str = preview_html_template!(
    "No live preview for this node yet. Boot a macOS host preview from Canvas Studio on the Mac first."
);

/// Interactive mobile/LAN share page served by `GET /preview/:id`.
#[cfg(not(feature = "studio-ui"))]
pub const CANVAS_PREVIEW_HTML_TEMPLATE: &str = preview_html_template!(
    "No live preview for this node yet. Boot a macOS preview host or pass a host control port first."
);

/// Render the standalone `/preview/:id` HTML document with escaped node metadata and logical viewport dimensions.
pub fn render_preview_html(node_id: &str, label: &str, width_pt: u32, height_pt: u32) -> String {
    let escaped_label = label
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let escaped_id_url = node_id
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        .map(char::from)
        .collect::<String>();
    let id_json = serde_json::to_string(&escaped_id_url).unwrap_or_else(|_| "\"root\"".to_string());
    let w = width_pt.max(1);
    let h = height_pt.max(1);

    CANVAS_PREVIEW_HTML_TEMPLATE
        .replace("__NODE_LABEL__", &escaped_label)
        .replace("__NODE_ID__", &escaped_id_url)
        .replace("__NODE_ID_JSON__", &id_json)
        .replace("__WIDTH_PT__", &w.to_string())
        .replace("__HEIGHT_PT__", &h.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_preview_html_escapes_xss_characters_and_clamps_dimensions() {
        let html = render_preview_html("node-1/../<script>", "<img onerror=\"alert(1)\">", 0, 0);
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;img onerror=&quot;alert(1)&quot;&gt;"));
        assert!(html.contains("let envWidthPt = 1;"));
        assert!(html.contains("let envHeightPt = 1;"));
    }

    #[cfg(feature = "studio-ui")]
    #[test]
    fn bundled_canvas_index_html_contains_motion_modifiers_and_hig_ui() {
        assert!(CANVAS_INDEX_HTML.contains("XCLoom Canvas Studio"));
        assert!(CANVAS_INDEX_HTML.contains("SwiftUI Modifier Bidirectional Inspector"));
        assert!(CANVAS_INDEX_HTML.contains("Motion"));
        assert!(CANVAS_INDEX_HTML.contains("Auditor"));
        assert!(CANVAS_INDEX_HTML.contains("motion-clip-pill"));
        assert!(CANVAS_INDEX_HTML.contains("screen-motion-video"));
        assert!(CANVAS_INDEX_HTML.contains("/motion.mp4"));
        assert!(CANVAS_INDEX_HTML.contains("MP4 playback failed"));
        assert!(CANVAS_INDEX_HTML.contains("Static · 1 frame"));
        assert!(CANVAS_INDEX_HTML.contains("live-stream-pill"));
        assert!(CANVAS_INDEX_HTML.contains("companion-surfaces-strip"));
        assert!(CANVAS_INDEX_HTML.contains("/gesture"));
        assert!(!CANVAS_INDEX_HTML.contains("60fps"));
    }

    #[cfg(not(feature = "studio-ui"))]
    #[test]
    fn headless_canvas_index_html_lists_api_endpoints_without_studio_ui() {
        assert!(CANVAS_INDEX_HTML.contains("Headless API"));
        assert!(CANVAS_INDEX_HTML.contains("/api/canvas/session"));
        assert!(CANVAS_INDEX_HTML.contains("/api/canvas/graph"));
        assert!(CANVAS_INDEX_HTML.contains("/api/canvas/events"));
        assert!(CANVAS_INDEX_HTML.contains("/preview/:id"));
        assert!(!CANVAS_INDEX_HTML.contains("Canvas Studio"));
        assert!(!CANVAS_PREVIEW_HTML_TEMPLATE.contains("Canvas Studio"));
        assert!(!render_preview_html("node-1", "Home", 393, 852).contains("Canvas Studio"));
    }
}
