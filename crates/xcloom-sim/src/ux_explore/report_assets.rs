//! Offline CSS and JavaScript bundle embedded into `xcloom ux report` HTML output.

pub(super) const VIEWER_CSS: &str = r##"
:root {
  --bg: #f6f7f9;
  --surface: #ffffff;
  --surface-2: #f0f2f5;
  --border: #d8dee6;
  --text: #161b22;
  --muted: #57606a;
  --accent: #0969da;
  --ok: #1a7f37;
  --ok-bg: #dafbe1;
  --warn: #9a6700;
  --warn-bg: #fff8c5;
  --err: #cf222e;
  --err-bg: #ffebe9;
  --loop: #6e7781;
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #0d1117;
    --surface: #161b22;
    --surface-2: #21262d;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --ok: #3fb950;
    --ok-bg: rgba(46, 160, 67, 0.18);
    --warn: #d29922;
    --warn-bg: rgba(187, 128, 9, 0.2);
    --err: #f85149;
    --err-bg: rgba(248, 81, 73, 0.18);
    --loop: #8b949e;
    --shadow: 0 1px 4px rgba(0, 0, 0, 0.4);
  }
}
:root[data-theme="dark"] {
  --bg: #0d1117;
  --surface: #161b22;
  --surface-2: #21262d;
  --border: #30363d;
  --text: #e6edf3;
  --muted: #8b949e;
  --accent: #58a6ff;
  --ok: #3fb950;
  --ok-bg: rgba(46, 160, 67, 0.18);
  --warn: #d29922;
  --warn-bg: rgba(187, 128, 9, 0.2);
  --err: #f85149;
  --err-bg: rgba(248, 81, 73, 0.18);
  --loop: #8b949e;
  --shadow: 0 1px 4px rgba(0, 0, 0, 0.4);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif;
  font-size: 13px;
  line-height: 1.45;
}
.mono { font-family: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace; }
.muted { color: var(--muted); }
.topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 18px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}
.top-left { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.top-right { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.03em;
  text-transform: uppercase;
}
.badge.pass { background: var(--ok-bg); color: var(--ok); border: 1px solid var(--ok); }
.badge.fail { background: var(--err-bg); color: var(--err); border: 1px solid var(--err); }
.badge.unverified { background: var(--warn-bg); color: var(--warn); border: 1px solid var(--warn); }
.badge.error { background: var(--err-bg); color: var(--err); }
.badge.warning { background: var(--warn-bg); color: var(--warn); }
.badge.info { background: var(--surface-2); color: var(--muted); }
.pill {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 3px 8px;
  font-size: 12px;
}
.missing-banner {
  margin: 10px 18px 0;
  padding: 10px 14px;
  background: var(--warn-bg);
  color: var(--warn);
  border: 1px solid var(--warn);
  border-radius: 8px;
  font-size: 12px;
}
.metrics-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(110px, 1fr));
  gap: 8px;
  padding: 12px 18px 0;
}
.metric-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 10px;
  box-shadow: var(--shadow);
}
.metric-label { font-size: 11px; color: var(--muted); }
.metric-value { font-size: 18px; font-weight: 700; margin-top: 2px; }
.metric-value.err { color: var(--err); }
.metric-value.warn { color: var(--warn); }
.metric-value.ok { color: var(--ok); }
.workspace {
  display: grid;
  grid-template-columns: minmax(340px, 1.15fr) minmax(360px, 1fr);
  gap: 14px;
  padding: 12px 18px;
  align-items: start;
}
@media (max-width: 980px) {
  .workspace { grid-template-columns: 1fr; }
}
.panel {
  min-width: 0;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  box-shadow: var(--shadow);
  overflow: hidden;
}
.panel-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 14px;
  background: var(--surface-2);
  border-bottom: 1px solid var(--border);
}
.panel-head h2 { margin: 0; font-size: 14px; font-weight: 600; }
.graph-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 11px; }
.legend { display: inline-flex; align-items: center; gap: 4px; color: var(--muted); }
.dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; }
.dot.ok { background: var(--accent); }
.dot.loop { background: var(--loop); }
.dot.dead { background: var(--warn); }
.dot.fail { background: var(--err); }
.graph-viewport {
  min-width: 0;
  height: 560px;
  overflow-x: auto;
  overflow-y: auto;
  padding: 14px 18px;
  background: var(--bg);
}
.graph-svg { display: block; max-width: none; }
.graph-node { cursor: pointer; }
.graph-node rect.card {
  fill: var(--surface);
  stroke: var(--border);
  stroke-width: 1.5;
  rx: 8;
}
.graph-node.selected rect.card { stroke: var(--accent); stroke-width: 2.5; }
.graph-node.has-err rect.card { stroke: var(--err); }
.graph-edge { cursor: pointer; }
.graph-edge path.hit { fill: none; stroke: transparent; stroke-width: 14; }
.graph-edge path.line { fill: none; stroke-width: 2; }
.graph-edge.selected path.line { stroke-width: 3.5; }
.inspector-body {
  padding: 14px;
  max-height: 680px;
  overflow-y: auto;
}
.btn-sm, .select-sm, .input-sm {
  font: inherit;
  font-size: 12px;
  padding: 4px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
}
.btn-sm { cursor: pointer; }
.btn-sm:hover { border-color: var(--accent); }
.btn-sm.active { background: var(--accent); color: #fff; border-color: var(--accent); }
.btn-group { display: inline-flex; gap: 4px; flex-wrap: wrap; }
.tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
.stage-wrap {
  position: relative;
  display: inline-block;
  max-width: 100%;
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
  background: #000;
}
.stage-wrap img { display: block; max-width: 100%; max-height: 460px; width: auto; height: auto; }
.overlay-svg {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
}
.overlay-svg .bbox { pointer-events: all; cursor: pointer; }
.missing-shot {
  padding: 20px 14px;
  border: 1px dashed var(--warn);
  border-radius: 8px;
  background: var(--warn-bg);
  color: var(--warn);
  font-size: 12px;
  margin-bottom: 10px;
}
.overlay-note {
  margin-top: 6px;
  font-size: 11px;
  color: var(--warn);
}
.kv-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 6px;
  margin: 10px 0;
}
.kv-item {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 8px;
  font-size: 12px;
}
.kv-item .k { font-size: 10px; text-transform: uppercase; color: var(--muted); }
.section-block { margin-top: 14px; }
.section-block h3 {
  margin: 0 0 6px;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.code-box {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px 10px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 11px;
  max-height: 220px;
}
.slider-wrap {
  position: relative;
  display: inline-block;
  max-width: 100%;
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
  background: #000;
}
.slider-wrap img.after-img {
  display: block;
  max-width: 100%;
  max-height: 440px;
  width: auto;
  height: auto;
}
.slider-wrap img.before-img {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  object-fit: contain;
}
.slider-divider {
  position: absolute;
  top: 0;
  bottom: 0;
  width: 2px;
  background: var(--accent);
  pointer-events: none;
}
.slider-controls {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 8px 0;
}
.slider-controls input[type="range"] { flex: 1; }
.side-by-side { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.side-by-side figure { margin: 0; }
.side-by-side figcaption { font-size: 11px; color: var(--muted); margin-bottom: 4px; }
.diff-list { list-style: none; padding: 0; margin: 4px 0; font-size: 11px; }
.diff-list li { padding: 2px 6px; border-radius: 4px; margin-bottom: 2px; }
.diff-list li.added { background: var(--ok-bg); color: var(--ok); }
.diff-list li.removed { background: var(--err-bg); color: var(--err); }
.findings-panel { margin: 0 18px 24px; }
.findings-filters { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.table-wrap { overflow-x: auto; max-height: 420px; overflow-y: auto; }
.findings-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.findings-table th, .findings-table td {
  padding: 8px 10px;
  text-align: left;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
.findings-table th {
  position: sticky;
  top: 0;
  background: var(--surface-2);
  font-size: 11px;
  text-transform: uppercase;
  color: var(--muted);
}
.findings-table tbody tr { cursor: pointer; }
.findings-table tbody tr:hover { background: var(--surface-2); }
.findings-table tbody tr.active-row { background: var(--warn-bg); }
"##;

pub(super) const VIEWER_JS: &str = r##"
(function () {
  "use strict";
  const MAX_RENDER_DEPTH = 64;
  const rawEl = document.getElementById("ux-report-data");
  const DATA = JSON.parse(rawEl ? rawEl.textContent : "{}");
  const G = DATA.graph || {};
  const ASSETS = DATA.assets || {};
  const MISSING = Array.isArray(DATA.missing_assets) ? DATA.missing_assets : [];
  const WARNINGS = Array.isArray(DATA.warnings) ? DATA.warnings : [];
  const REPLAYS = DATA.replay_flows || {};
  const RAW_NODES = Array.isArray(G.nodes) ? G.nodes : [];
  const EDGES = Array.isArray(G.edges) ? G.edges : [];
  const NODE_BY_ID = Object.create(null);
  const NODES = [];
  RAW_NODES.forEach(function (n) {
    if (!n || typeof n.id !== "string" || !n.id) return;
    if (!NODE_BY_ID[n.id]) {
      NODE_BY_ID[n.id] = n;
      NODES.push(n);
    }
  });
  const EDGE_BY_ID = Object.create(null);
  EDGES.forEach(function (e) {
    if (e && typeof e.id === "string" && e.id && !EDGE_BY_ID[e.id]) {
      EDGE_BY_ID[e.id] = e;
    }
  });

  let FINDINGS = Array.isArray(G.findings) ? G.findings.slice() : [];
  if (FINDINGS.length === 0) {
    NODES.forEach(function (n) {
      (n.findings || []).forEach(function (f) { FINDINGS.push(f); });
      (n.variant_checks || []).forEach(function (vc) {
        (vc.findings || []).forEach(function (f) { FINDINGS.push(f); });
      });
    });
    EDGES.forEach(function (e) {
      (e.findings || []).forEach(function (f) { FINDINGS.push(f); });
    });
  }

  const STATE = {
    selectedKind: NODES.length > 0 ? "node" : (EDGES.length > 0 ? "edge" : "none"),
    selectedId: NODES.length > 0 ? NODES[0].id : (EDGES.length > 0 ? EDGES[0].id : null),
    activeVariant: "base",
    showBoxes: true,
    sliderPct: 50,
    sideBySide: false,
    zoom: 1.0,
    autoFit: true,
    sevFilter: "all",
    codeFilter: "all",
    searchFilter: "",
    highlightedFindingIdx: -1
  };

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        const v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === "class") node.className = String(v);
        else if (k === "text") node.textContent = String(v);
        else if (k.indexOf("on") === 0 && typeof v === "function") node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, String(v));
      });
    }
    if (Array.isArray(children)) {
      children.forEach(function (c) {
        if (c === null || c === undefined) return;
        node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
      });
    }
    return node;
  }

  function svgEl(tag, attrs, children) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        const v = attrs[k];
        if (v === null || v === undefined) return;
        if (k === "text") node.textContent = String(v);
        else if (k.indexOf("on") === 0 && typeof v === "function") node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, String(v));
      });
    }
    if (Array.isArray(children)) {
      children.forEach(function (c) {
        if (c) node.appendChild(c);
      });
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function copyText(text, btn) {
    const done = function () {
      if (!btn) return;
      const orig = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(function () { btn.textContent = orig; }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () { fallbackCopy(text, done); });
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_) {}
    document.body.removeChild(ta);
    done();
  }

  function formatMs(ms) {
    if (typeof ms !== "number" || !isFinite(ms) || ms < 0) return "unavailable";
    if (ms >= 1000) return (ms / 1000).toFixed(2) + " s (" + ms + " ms)";
    return ms + " ms";
  }

  function validViewport(node) {
    if (!node) return null;
    const vw = Number(node.viewport_width);
    const vh = Number(node.viewport_height);
    if (isFinite(vw) && isFinite(vh) && vw > 0 && vh > 0) {
      return { w: vw, h: vh };
    }
    return null;
  }

  function safeImgSrc(rel) {
    if (!rel) return null;
    const v = ASSETS[rel];
    if (!v) return null;
    if (v.indexOf("assets/") === 0 || v.indexOf("data:image/png;base64,") === 0) return v;
    return null;
  }

  function edgeCategory(e) {
    if ((e.crashes && e.crashes.length > 0) || e.status === "crashed") return "crashed";
    if (e.dead_tap) return "dead_tap";
    if (e.status && e.status !== "ok") return "failed";
    if (e.is_loop_edge) return "loop";
    return "ok";
  }

  function attachAspectGuard(imgEl, overlayEl, vp, noteTarget, label) {
    if (!imgEl || !overlayEl || !vp) return;
    imgEl.addEventListener("load", function () {
      if (!(imgEl.naturalWidth > 0 && imgEl.naturalHeight > 0)) return;
      const imgAspect = imgEl.naturalWidth / imgEl.naturalHeight;
      const vpAspect = vp.w / vp.h;
      const relDiff = Math.abs(imgAspect - vpAspect) / Math.max(imgAspect, vpAspect);
      if (relDiff > 0.08) {
        overlayEl.style.display = "none";
        if (noteTarget) {
          noteTarget.textContent = label + " hidden: image aspect (" + imgEl.naturalWidth + "x" + imgEl.naturalHeight + ") differs from base viewport (" + Math.round(vp.w) + "x" + Math.round(vp.h) + " pt).";
          noteTarget.hidden = false;
        }
      }
    });
  }

  function renderTopbar() {
    const bar = document.getElementById("topbar");
    clear(bar);
    const verdict = String(G.verdict || "unverified").toLowerCase();
    const verdictClass = verdict === "pass" ? "pass" : (verdict === "fail" ? "fail" : "unverified");
    const cow = G.cow_stats || {};
    const shared = G.shared_not_isolated || {};
    const groupsText = (shared.app_groups && shared.app_groups.length > 0)
      ? shared.app_groups.join(", ")
      : (shared.reason ? (shared.status + ": " + shared.reason) : "none");

    const left = el("div", { class: "top-left" }, [
      el("span", { class: "badge " + verdictClass, text: verdict.toUpperCase() }),
      el("strong", { class: "mono", text: G.bundle_id || "(unknown bundle)" }),
      el("span", { class: "pill", text: (G.device_name || "unknown device") + " · " + formatMs(G.elapsed_ms) }),
      el("span", { class: "pill mono", text: "CoW saved=" + (typeof cow.snapshots_saved === "number" ? cow.snapshots_saved : "unavailable") + " restores=" + (typeof cow.restores_performed === "number" ? cow.restores_performed : "unavailable") + " clonefile=" + (typeof cow.clonefile_used === "boolean" ? String(cow.clonefile_used) : "unavailable") }),
      el("span", { class: "pill mono", text: "App Groups (not isolated): " + groupsText })
    ]);

    const themeBtn = el("button", {
      type: "button",
      class: "btn-sm",
      text: "Toggle Theme",
      onclick: function () {
        const root = document.documentElement;
        const cur = root.getAttribute("data-theme");
        if (cur === "dark") root.setAttribute("data-theme", "light");
        else if (cur === "light") root.setAttribute("data-theme", "dark");
        else {
          const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
          root.setAttribute("data-theme", prefersDark ? "light" : "dark");
        }
      }
    });
    const budget = G.budget || {};
    const right = el("div", { class: "top-right" }, [
      el("span", { class: "pill mono", text: (budget.strategy || "unknown") + " · stop=" + (budget.stop_reason || "unknown") }),
      themeBtn
    ]);

    bar.appendChild(left);
    bar.appendChild(right);

    const banner = document.getElementById("missing-banner");
    if (MISSING.length > 0 || WARNINGS.length > 0) {
      banner.hidden = false;
      clear(banner);
      if (MISSING.length > 0) {
        banner.appendChild(el("div", null, [
          el("strong", { text: "Missing PNG asset(s) referenced in ux-graph.json (" + MISSING.length + "): " }),
          el("span", { class: "mono", text: MISSING.join(", ") })
        ]));
      }
      if (WARNINGS.length > 0) {
        banner.appendChild(el("div", null, [
          el("strong", { text: "Report warning(s) (" + WARNINGS.length + "): " }),
          el("span", { class: "mono", text: WARNINGS.join(" | ") })
        ]));
      }
    } else {
      banner.hidden = true;
    }
  }

  function renderMetrics() {
    const strip = document.getElementById("metrics-strip");
    clear(strip);
    const s = G.summary || {};
    const oslogFromFindings = FINDINGS.filter(function (f) {
      return String(f && f.code || "").toUpperCase() === "OSLOG_ERROR";
    }).length;
    const oslogFromEdges = EDGES.filter(function (e) {
      return Array.isArray(e && e.oslog_errors) && e.oslog_errors.length > 0;
    }).length;
    const oslogCount = Math.max(
      typeof s.oslog_error_edges === "number" ? s.oslog_error_edges : 0,
      oslogFromFindings,
      oslogFromEdges
    );
    const cards = [
      { label: "Nodes", val: typeof s.nodes_discovered === "number" ? s.nodes_discovered : NODES.length, cls: "" },
      { label: "Edges", val: typeof s.edges_explored === "number" ? s.edges_explored : EDGES.length, cls: "" },
      { label: "Failed Edges", val: typeof s.failed_edges === "number" ? s.failed_edges : 0, cls: (s.failed_edges || 0) > 0 ? "err" : "ok" },
      { label: "Crashes", val: typeof s.crashes === "number" ? s.crashes : 0, cls: (s.crashes || 0) > 0 ? "err" : "ok" },
      { label: "Dead Taps", val: typeof s.dead_taps === "number" ? s.dead_taps : 0, cls: (s.dead_taps || 0) > 0 ? "warn" : "ok" },
      { label: "OSLog Errors", val: oslogCount, cls: oslogCount > 0 ? "err" : "ok" },
      { label: "Error Findings", val: typeof s.error_findings === "number" ? s.error_findings : 0, cls: (s.error_findings || 0) > 0 ? "err" : "ok" },
      { label: "Warnings", val: typeof s.warning_findings === "number" ? s.warning_findings : 0, cls: (s.warning_findings || 0) > 0 ? "warn" : "" },
      { label: "Skipped Guarded", val: typeof s.skipped_destructive === "number" ? s.skipped_destructive : 0, cls: "" },
      { label: "Replay Flows", val: Object.keys(REPLAYS).length, cls: "" }
    ];
    cards.forEach(function (c) {
      strip.appendChild(el("div", { class: "metric-card" }, [
        el("div", { class: "metric-label", text: c.label }),
        el("div", { class: "metric-value " + c.cls, text: String(c.val) })
      ]));
    });
  }

  function renderGraph() {
    const vp = document.getElementById("graph-viewport");
    clear(vp);
    if (NODES.length === 0) {
      vp.appendChild(el("div", { class: "muted", text: "No nodes recorded in ux-graph.json." }));
      return;
    }

    const byDepth = new Map();
    let maxDepth = 0;
    NODES.forEach(function (n) {
      const rawD = (typeof n.depth === "number" && isFinite(n.depth)) ? Math.floor(n.depth) : 0;
      const d = Math.max(0, Math.min(MAX_RENDER_DEPTH, rawD));
      if (d > maxDepth) maxDepth = d;
      if (!byDepth.has(d)) byDepth.set(d, []);
      byDepth.get(d).push(n);
    });

    const nodeW = 176;
    const nodeH = 70;
    const colGap = 110;
    const rowGap = 36;
    const padX = 28;
    const padY = 28;
    const strokeShadowBadgePad = 48;
    const pos = Object.create(null);
    let maxRows = 1;
    byDepth.forEach(function (list) {
      if (list.length > maxRows) maxRows = list.length;
    });

    const baseH = Math.max(240, padY * 2 + maxRows * nodeH + Math.max(0, maxRows - 1) * rowGap + 50);

    let minX = 0;
    let minY = 0;
    let maxX = 420;
    let maxY = baseH;
    for (let d = 0; d <= maxDepth; d++) {
      const list = byDepth.get(d) || [];
      const colH = list.length * nodeH + Math.max(0, list.length - 1) * rowGap;
      const startY = Math.max(padY, Math.round((baseH - colH) / 2));
      list.forEach(function (n, idx) {
        if (!pos[n.id]) {
          const nx = padX + d * (nodeW + colGap);
          const ny = startY + idx * (nodeH + rowGap);
          pos[n.id] = { x: nx, y: ny };
          // Right edge includes full node width + stroke, drop-shadow, and badge padding.
          maxX = Math.max(maxX, nx + nodeW + strokeShadowBadgePad);
          maxY = Math.max(maxY, ny + nodeH + padY + 16);
        }
      });
    }

    const pairCounts = Object.create(null);
    const edgePlans = [];
    EDGES.forEach(function (e) {
      const p1 = pos[e.from_node];
      const p2 = pos[e.to_node];
      if (!p1 || !p2) return;
      const pk = e.from_node + "->" + e.to_node;
      const idx = pairCounts[pk] || 0;
      pairCounts[pk] = idx + 1;
      const cat = edgeCategory(e);
      const stroke = cat === "ok" ? "var(--accent)"
        : (cat === "loop" ? "var(--loop)" : (cat === "dead_tap" ? "var(--warn)" : "var(--err)"));
      const dash = (cat === "loop" || cat === "dead_tap") ? "5 4" : (cat === "failed" ? "7 3" : null);

      let dStr;
      let labelX;
      let labelY;
      if (e.from_node === e.to_node) {
        const sx = p1.x + nodeW * 0.72;
        const sy = p1.y;
        const ex = p1.x + nodeW * 0.28;
        const lift = 34 + idx * 18;
        dStr = "M " + sx + " " + sy + " C " + (sx + 18) + " " + (sy - lift) + ", " + (ex - 18) + " " + (sy - lift) + ", " + ex + " " + sy;
        labelX = p1.x + nodeW * 0.5;
        labelY = sy - lift * 0.78;
        minY = Math.min(minY, sy - lift - 24);
        maxX = Math.max(maxX, sx + 24 + strokeShadowBadgePad);
      } else {
        const forward = p2.x >= p1.x;
        const sx = forward ? (p1.x + nodeW) : p1.x;
        const sy = p1.y + nodeH * 0.5 + (idx * 10 - 5);
        const ex = forward ? p2.x : (p2.x + nodeW);
        const ey = p2.y + nodeH * 0.5;
        const dx = Math.max(48, Math.abs(ex - sx) * 0.45);
        const c1x = forward ? (sx + dx) : (sx - dx);
        const c2x = forward ? (ex - dx) : (ex + dx);
        const arcOffset = forward ? (idx * 16) : (-24 - idx * 18);
        dStr = "M " + sx + " " + sy + " C " + c1x + " " + (sy + arcOffset) + ", " + c2x + " " + (ey + arcOffset) + ", " + ex + " " + ey;
        labelX = (sx + ex) * 0.5;
        labelY = (sy + ey) * 0.5 + arcOffset * 0.7 - 6;
        minX = Math.min(minX, Math.min(c1x, c2x) - 16);
        minY = Math.min(minY, Math.min(sy, ey) + Math.min(0, arcOffset) - 24);
        maxX = Math.max(maxX, Math.max(c1x, c2x) + strokeShadowBadgePad);
        maxY = Math.max(maxY, Math.max(sy, ey) + Math.max(0, arcOffset) + 24);
      }

      const tagText = e.id + (cat !== "ok" ? (" " + cat) : "");
      const tagW = Math.max(28, tagText.length * 6.5 + 10);
      minX = Math.min(minX, labelX - tagW / 2 - 12);
      minY = Math.min(minY, labelY - 20);
      maxX = Math.max(maxX, labelX + tagW / 2 + strokeShadowBadgePad);
      maxY = Math.max(maxY, labelY + 20);
      edgePlans.push({ e: e, cat: cat, stroke: stroke, dash: dash, dStr: dStr, labelX: labelX, labelY: labelY, tagText: tagText, tagW: tagW });
    });

    const vbMinX = Math.floor(minX);
    const vbMinY = Math.floor(minY);
    const totalW = Math.max(420, Math.ceil(maxX - vbMinX));
    const totalH = Math.max(240, Math.ceil(maxY - vbMinY));

    if (STATE.autoFit && vp.clientWidth > 64) {
      // Reserve horizontal padding (36px) plus vertical scrollbar width (~16px) so fitting never
      // triggers a spurious horizontal scrollbar when the graph scrolls vertically.
      const scrollbarPad = 16;
      const availW = Math.max(220, vp.clientWidth - 36 - scrollbarPad);
      const fitZoom = totalW > availW
        ? Math.max(0.45, Math.min(1.0, Math.floor((availW / totalW) * 100) / 100))
        : 1.0;
      STATE.zoom = fitZoom;
      const resetBtn = document.getElementById("zoom-reset");
      if (resetBtn) resetBtn.textContent = Math.round(STATE.zoom * 100) + "%";
    }

    const svg = svgEl("svg", {
      class: "graph-svg",
      width: Math.ceil(totalW * STATE.zoom),
      height: Math.ceil(totalH * STATE.zoom),
      viewBox: vbMinX + " " + vbMinY + " " + totalW + " " + totalH
    });

    const defs = svgEl("defs");
    [
      ["arrow-ok", "var(--accent)"],
      ["arrow-loop", "var(--loop)"],
      ["arrow-dead_tap", "var(--warn)"],
      ["arrow-crashed", "var(--err)"],
      ["arrow-failed", "var(--err)"]
    ].forEach(function (pair) {
      const marker = svgEl("marker", {
        id: pair[0],
        viewBox: "0 0 10 10",
        refX: "8",
        refY: "5",
        markerWidth: "6",
        markerHeight: "6",
        orient: "auto-start-reverse"
      }, [
        svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: pair[1] })
      ]);
      defs.appendChild(marker);
    });
    svg.appendChild(defs);

    edgePlans.forEach(function (plan) {
      const e = plan.e;
      const cat = plan.cat;
      const stroke = plan.stroke;
      const dash = plan.dash;
      const dStr = plan.dStr;
      const labelX = plan.labelX;
      const labelY = plan.labelY;
      const tagText = plan.tagText;
      const tagW = plan.tagW;

      const isSel = STATE.selectedKind === "edge" && STATE.selectedId === e.id;
      const g = svgEl("g", {
        class: "graph-edge" + (isSel ? " selected" : ""),
        onclick: function () {
          STATE.selectedKind = "edge";
          STATE.selectedId = e.id;
          renderAll();
        }
      });
      g.appendChild(svgEl("path", { class: "hit", d: dStr }));
      const lineAttrs = {
        class: "line",
        d: dStr,
        stroke: stroke,
        "marker-end": "url(#arrow-" + cat + ")"
      };
      if (dash) lineAttrs["stroke-dasharray"] = dash;
      g.appendChild(svgEl("path", lineAttrs));
      g.appendChild(svgEl("rect", {
        x: labelX - tagW / 2,
        y: labelY - 9,
        width: tagW,
        height: 17,
        rx: 4,
        fill: isSel ? stroke : "var(--surface)",
        stroke: stroke,
        "stroke-width": 1
      }));
      g.appendChild(svgEl("text", {
        x: labelX,
        y: labelY + 3,
        "text-anchor": "middle",
        "font-size": "10",
        "font-family": "ui-monospace, Menlo, monospace",
        fill: isSel ? "#ffffff" : "var(--text)",
        text: tagText
      }));
      svg.appendChild(g);
    });

    NODES.forEach(function (n) {
      const p = pos[n.id];
      if (!p) return;
      const errCount = FINDINGS.filter(function (f) {
        return f.node_id === n.id && !f.edge_id && String(f.severity).toLowerCase() === "error";
      }).length;
      const warnCount = FINDINGS.filter(function (f) {
        return f.node_id === n.id && !f.edge_id && String(f.severity).toLowerCase() === "warning";
      }).length;
      const isSel = STATE.selectedKind === "node" && STATE.selectedId === n.id;
      const g = svgEl("g", {
        class: "graph-node" + (isSel ? " selected" : "") + (errCount > 0 ? " has-err" : ""),
        transform: "translate(" + p.x + "," + p.y + ")",
        onclick: function () {
          STATE.selectedKind = "node";
          STATE.selectedId = n.id;
          STATE.activeVariant = "base";
          renderAll();
        }
      });
      g.appendChild(svgEl("rect", { class: "card", width: nodeW, height: nodeH }));
      g.appendChild(svgEl("text", {
        x: 10,
        y: 20,
        "font-size": "12",
        "font-weight": "700",
        "font-family": "ui-monospace, Menlo, monospace",
        fill: "var(--accent)",
        text: n.id + " · d" + (typeof n.depth === "number" ? n.depth : "?")
      }));
      const rawTitle = n.title || "(untitled)";
      const truncTitle = rawTitle.length > 21 ? rawTitle.slice(0, 20) + "..." : rawTitle;
      g.appendChild(svgEl("text", {
        x: 10,
        y: 38,
        "font-size": "12",
        fill: "var(--text)",
        text: truncTitle
      }));
      g.appendChild(svgEl("text", {
        x: 10,
        y: 56,
        "font-size": "10",
        "font-family": "ui-monospace, Menlo, monospace",
        fill: "var(--muted)",
        text: (typeof n.element_count === "number" ? n.element_count : "?") + " el · " + errCount + "E " + warnCount + "W"
      }));
      svg.appendChild(g);
    });

    vp.appendChild(svg);
  }

  function renderNodeInspector(node) {
    const titleEl = document.getElementById("inspector-title");
    const subEl = document.getElementById("inspector-subtitle");
    const body = document.getElementById("inspector-body");
    titleEl.textContent = "Node " + node.id + " — " + (node.title || "(untitled)");
    subEl.textContent = node.fingerprint || "";
    clear(body);

    const variants = [{ key: "base", label: "base", vc: null }];
    (node.variant_checks || []).forEach(function (vc) {
      let suffix = "";
      if (vc.error) suffix = " [err]";
      else if (vc.skipped) suffix = " [skip]";
      else if (vc.findings && vc.findings.length) suffix = " (" + vc.findings.length + ")";
      variants.push({ key: vc.variant, label: vc.variant + suffix, vc: vc });
    });
    if (!variants.some(function (v) { return v.key === STATE.activeVariant; })) {
      STATE.activeVariant = "base";
    }
    const activeEntry = variants.find(function (v) { return v.key === STATE.activeVariant; }) || variants[0];

    const tabsRow = el("div", { class: "tabs" });
    variants.forEach(function (v) {
      tabsRow.appendChild(el("button", {
        type: "button",
        class: "btn-sm" + (STATE.activeVariant === v.key ? " active" : ""),
        text: v.label,
        onclick: function () {
          STATE.activeVariant = v.key;
          renderInspector();
        }
      }));
    });
    tabsRow.appendChild(el("button", {
      type: "button",
      class: "btn-sm" + (STATE.showBoxes ? " active" : ""),
      text: STATE.showBoxes ? "Overlays: On" : "Overlays: Off",
      onclick: function () {
        STATE.showBoxes = !STATE.showBoxes;
        renderInspector();
      }
    }));
    body.appendChild(tabsRow);

    if (activeEntry.vc && activeEntry.vc.error) {
      body.appendChild(el("div", { class: "missing-shot", text: "Variant check error: " + activeEntry.vc.error }));
    } else if (activeEntry.vc && activeEntry.vc.skipped) {
      body.appendChild(el("div", { class: "missing-shot", text: "Variant skipped: " + (activeEntry.vc.skip_reason || "unsupported") }));
    }

    const shotRel = activeEntry.vc ? activeEntry.vc.screenshot_rel : node.screenshot_rel;
    const imgSrc = safeImgSrc(shotRel);
    const nodeFindings = FINDINGS.filter(function (f) {
      if (f.node_id !== node.id || f.edge_id) return false;
      if (STATE.activeVariant === "base") return !f.variant;
      return f.variant === STATE.activeVariant;
    });
    const vp = validViewport(node);
    const overlayNote = el("div", { class: "overlay-note", hidden: true });

    if (imgSrc) {
      const stage = el("div", { class: "stage-wrap" });
      const shotImg = el("img", { src: imgSrc, alt: "Screenshot of " + node.id + " (" + STATE.activeVariant + ")" });
      stage.appendChild(shotImg);
      if (STATE.showBoxes && vp) {
        const ov = svgEl("svg", {
          class: "overlay-svg",
          viewBox: "0 0 " + vp.w + " " + vp.h,
          preserveAspectRatio: "none"
        });
        nodeFindings.forEach(function (f) {
          if (!Array.isArray(f.bounds) || f.bounds.length !== 4) return;
          const bx = Number(f.bounds[0]);
          const by = Number(f.bounds[1]);
          const bw = Number(f.bounds[2]);
          const bh = Number(f.bounds[3]);
          if (!(isFinite(bx) && isFinite(by) && isFinite(bw) && isFinite(bh) && bw > 0 && bh > 0)) return;
          const isErr = String(f.severity).toLowerCase() === "error";
          const color = isErr ? "#f85149" : "#d29922";
          const rect = svgEl("rect", {
            class: "bbox",
            x: bx,
            y: by,
            width: bw,
            height: bh,
            fill: isErr ? "rgba(248,81,73,0.16)" : "rgba(210,153,34,0.14)",
            stroke: color,
            "stroke-width": 2,
            onclick: function () {
              const globalIdx = FINDINGS.indexOf(f);
              STATE.highlightedFindingIdx = globalIdx;
              renderFindingsTable();
            }
          });
          rect.appendChild(svgEl("title", { text: "[" + f.severity + "] " + f.code + ": " + f.message }));
          ov.appendChild(rect);
        });
        stage.appendChild(ov);
        attachAspectGuard(shotImg, ov, vp, overlayNote, "Bounding-box overlay");
      } else if (STATE.showBoxes && !vp && nodeFindings.some(function (f) { return Array.isArray(f.bounds); })) {
        overlayNote.textContent = "Bounding-box overlay unavailable: node viewport dimensions are missing.";
        overlayNote.hidden = false;
      }
      body.appendChild(stage);
      body.appendChild(overlayNote);
    } else if (shotRel) {
      body.appendChild(el("div", { class: "missing-shot mono", text: "Missing PNG asset: " + shotRel }));
    } else {
      body.appendChild(el("div", { class: "missing-shot", text: "No screenshot recorded for this variant." }));
    }

    const kv = el("div", { class: "kv-grid" }, [
      el("div", { class: "kv-item" }, [el("div", { class: "k", text: "Viewport" }), el("div", { class: "mono", text: vp ? (Math.round(vp.w) + "x" + Math.round(vp.h) + " pt") : "unavailable" })]),
      el("div", { class: "kv-item" }, [el("div", { class: "k", text: "Elements" }), el("div", { class: "mono", text: (typeof node.element_count === "number" ? node.element_count : "unavailable") + " (" + (typeof node.interactive_count === "number" ? node.interactive_count : "?") + " interactive)" })]),
      el("div", { class: "kv-item" }, [el("div", { class: "k", text: "CoW Snapshot" }), el("div", { class: "mono", text: node.cow_snapshot || "none" })]),
      el("div", { class: "kv-item" }, [el("div", { class: "k", text: "Depth" }), el("div", { class: "mono", text: typeof node.depth === "number" ? String(node.depth) : "unavailable" })])
    ]);
    body.appendChild(kv);

    const pathSteps = Array.isArray(node.path_from_root) ? node.path_from_root : [];
    const replayLines = pathSteps.length === 0
      ? "# Root screen (0 taps from launch)"
      : pathSteps.map(function (s, i) {
          return (i + 1) + ". tap " + (s.selector || (s.tap_x + "," + s.tap_y)) +
            (s.label ? ("  # " + s.label) : "") +
            "  @(" + Math.round(s.tap_x || 0) + "," + Math.round(s.tap_y || 0) + ")";
        }).join("\n");
    const copyPathBtn = el("button", {
      type: "button",
      class: "btn-sm",
      text: "Copy Steps",
      onclick: function () { copyText(replayLines, copyPathBtn); }
    });
    body.appendChild(el("div", { class: "section-block" }, [
      el("h3", null, [el("span", { text: "Path From Root (" + pathSteps.length + " step" + (pathSteps.length === 1 ? "" : "s") + ")" }), copyPathBtn]),
      el("pre", { class: "code-box mono", text: replayLines })
    ]));

    const flow = REPLAYS["node:" + node.id];
    if (flow) {
      const copyFlowBtn = el("button", {
        type: "button",
        class: "btn-sm",
        text: "Copy E2E YAML",
        onclick: function () { copyText(flow.yaml, copyFlowBtn); }
      });
      body.appendChild(el("div", { class: "section-block" }, [
        el("h3", null, [el("span", { text: "Replay Flow: " + flow.filename }), copyFlowBtn]),
        el("pre", { class: "code-box mono", text: flow.yaml })
      ]));
    }

    if (node.skipped_actions && node.skipped_actions.length > 0) {
      const skippedText = node.skipped_actions.map(function (sk) {
        return "[" + sk.ref_id + "] " + sk.role + " " + JSON.stringify(sk.label || "") + " (" + sk.reason + ")";
      }).join("\n");
      body.appendChild(el("div", { class: "section-block" }, [
        el("h3", null, [el("span", { text: "Skipped Controls (" + node.skipped_actions.length + ")" })]),
        el("pre", { class: "code-box mono", text: skippedText })
      ]));
    }
  }

  function renderEdgeInspector(edge) {
    const titleEl = document.getElementById("inspector-title");
    const subEl = document.getElementById("inspector-subtitle");
    const body = document.getElementById("inspector-body");
    const cat = edgeCategory(edge);
    titleEl.textContent = "Edge " + edge.id + ": " + edge.from_node + " -> " + edge.to_node;
    subEl.textContent = cat + " · " + (edge.target_label || edge.target_selector || "");
    clear(body);

    const beforeSrc = safeImgSrc(edge.before_screenshot_rel);
    const afterSrc = safeImgSrc(edge.after_screenshot_rel);
    const fromNode = NODE_BY_ID[edge.from_node];
    const vp = validViewport(fromNode);
    const tapPt = Array.isArray(edge.tap_point) && edge.tap_point.length === 2
      && isFinite(Number(edge.tap_point[0])) && isFinite(Number(edge.tap_point[1]))
      ? [Number(edge.tap_point[0]), Number(edge.tap_point[1])]
      : null;
    const overlayNote = el("div", { class: "overlay-note", hidden: true });

    function buildTapCrosshairSvg() {
      if (!tapPt || !vp) return null;
      const tx = tapPt[0];
      const ty = tapPt[1];
      return svgEl("svg", {
        class: "overlay-svg",
        viewBox: "0 0 " + vp.w + " " + vp.h,
        preserveAspectRatio: "none"
      }, [
        svgEl("line", { x1: tx, y1: Math.max(0, ty - 28), x2: tx, y2: Math.min(vp.h, ty + 28), stroke: "#ff3b30", "stroke-width": 2 }),
        svgEl("line", { x1: Math.max(0, tx - 28), y1: ty, x2: Math.min(vp.w, tx + 28), y2: ty, stroke: "#ff3b30", "stroke-width": 2 }),
        svgEl("circle", { cx: tx, cy: ty, r: 14, fill: "rgba(255,59,48,0.18)", stroke: "#ff3b30", "stroke-width": 2.5 }),
        svgEl("circle", { cx: tx, cy: ty, r: 3, fill: "#ff3b30" })
      ]);
    }

    if (beforeSrc && afterSrc) {
      const modeRow = el("div", { class: "tabs" }, [
        el("button", {
          type: "button",
          class: "btn-sm" + (!STATE.sideBySide ? " active" : ""),
          text: "Split Slider",
          onclick: function () { STATE.sideBySide = false; renderInspector(); }
        }),
        el("button", {
          type: "button",
          class: "btn-sm" + (STATE.sideBySide ? " active" : ""),
          text: "Side by Side",
          onclick: function () { STATE.sideBySide = true; renderInspector(); }
        })
      ]);
      body.appendChild(modeRow);

      if (!STATE.sideBySide) {
        const beforeImg = el("img", { class: "before-img", src: beforeSrc, alt: "Before tap" });
        const afterImg = el("img", { class: "after-img", src: afterSrc, alt: "After tap" });
        const divider = el("div", { class: "slider-divider" });
        const applyPct = function (pct) {
          STATE.sliderPct = pct;
          beforeImg.style.clipPath = "inset(0 " + (100 - pct) + "% 0 0)";
          divider.style.left = pct + "%";
        };
        applyPct(STATE.sliderPct);

        const wrap = el("div", { class: "slider-wrap" }, [afterImg, beforeImg, divider]);
        const xhair = buildTapCrosshairSvg();
        if (xhair) {
          wrap.appendChild(xhair);
          attachAspectGuard(beforeImg, xhair, vp, overlayNote, "Tap crosshair overlay");
        }
        const checkDimMismatch = function () {
          if (beforeImg.naturalWidth > 0 && afterImg.naturalWidth > 0 &&
              (beforeImg.naturalWidth !== afterImg.naturalWidth || beforeImg.naturalHeight !== afterImg.naturalHeight)) {
            overlayNote.textContent = "Before (" + beforeImg.naturalWidth + "x" + beforeImg.naturalHeight + ") and After (" + afterImg.naturalWidth + "x" + afterImg.naturalHeight + ") dimensions differ; use Side by Side for exact comparison.";
            overlayNote.hidden = false;
          }
        };
        beforeImg.addEventListener("load", checkDimMismatch);
        afterImg.addEventListener("load", checkDimMismatch);
        body.appendChild(wrap);
        body.appendChild(overlayNote);

        const pctLabel = el("span", { class: "mono muted", text: "Before " + STATE.sliderPct + "%" });
        const range = el("input", {
          type: "range",
          min: "0",
          max: "100",
          value: String(STATE.sliderPct),
          "aria-label": "Before and after split comparison slider",
          oninput: function (ev) {
            const p = Number(ev.target.value);
            applyPct(p);
            pctLabel.textContent = "Before " + p + "%";
          }
        });
        body.appendChild(el("div", { class: "slider-controls" }, [
          el("span", { class: "muted", text: "After" }),
          range,
          pctLabel
        ]));
      } else {
        const bImg = el("img", { src: beforeSrc, alt: "Before tap" });
        const bWrap = el("div", { class: "stage-wrap" }, [bImg]);
        const xhair = buildTapCrosshairSvg();
        if (xhair) {
          bWrap.appendChild(xhair);
          attachAspectGuard(bImg, xhair, vp, overlayNote, "Tap crosshair overlay");
        }
        const aWrap = el("div", { class: "stage-wrap" }, [el("img", { src: afterSrc, alt: "After tap" })]);
        body.appendChild(el("div", { class: "side-by-side" }, [
          el("figure", null, [el("figcaption", { text: "Before (with tap crosshair)" }), bWrap]),
          el("figure", null, [el("figcaption", { text: "After" }), aWrap])
        ]));
        body.appendChild(overlayNote);
      }
    } else {
      if (beforeSrc) {
        const bImg = el("img", { src: beforeSrc, alt: "Before tap" });
        const bWrap = el("div", { class: "stage-wrap" }, [bImg]);
        const xhair = buildTapCrosshairSvg();
        if (xhair) {
          bWrap.appendChild(xhair);
          attachAspectGuard(bImg, xhair, vp, overlayNote, "Tap crosshair overlay");
        }
        body.appendChild(bWrap);
        body.appendChild(overlayNote);
      } else if (edge.before_screenshot_rel) {
        body.appendChild(el("div", { class: "missing-shot mono", text: "Missing before PNG: " + edge.before_screenshot_rel }));
      }
      if (afterSrc) {
        body.appendChild(el("div", { class: "stage-wrap" }, [el("img", { src: afterSrc, alt: "After tap" })]));
      } else if (edge.after_screenshot_rel) {
        body.appendChild(el("div", { class: "missing-shot mono", text: "Missing after PNG: " + edge.after_screenshot_rel }));
      } else {
        body.appendChild(el("div", { class: "missing-shot", text: "After screenshot not captured (status=" + (edge.status || "unknown") + ")." }));
      }
    }

    const tapCoordText = tapPt ? ("(" + Math.round(tapPt[0]) + ", " + Math.round(tapPt[1]) + ") pt") : "unavailable";
    const visualDeltaText = (typeof edge.visual_mismatch_pct === "number" && isFinite(edge.visual_mismatch_pct))
      ? edge.visual_mismatch_pct.toFixed(3) + "%"
      : "unavailable";
    const kv = el("div", { class: "kv-grid" }, [
      el("div", { class: "kv-item" }, [el("div", { class: "k", text: "Status" }), el("div", { class: "mono", text: (edge.status || "unknown") + (edge.dead_tap ? " (dead_tap)" : "") })]),
      el("div", { class: "kv-item" }, [el("div", { class: "k", text: "Visual Delta" }), el("div", { class: "mono", text: visualDeltaText })]),
      el("div", { class: "kv-item" }, [el("div", { class: "k", text: "Tap Point" }), el("div", { class: "mono", text: tapCoordText })]),
      el("div", { class: "kv-item" }, [el("div", { class: "k", text: "Timing" }), el("div", { class: "mono", text: formatMs(edge.elapsed_ms) + " (driver=" + (edge.driver || "unavailable") + ")" })]),
      el("div", { class: "kv-item" }, [el("div", { class: "k", text: "Target" }), el("div", { class: "mono", text: (edge.target_role || "") + " " + (edge.target_selector || "") })])
    ]);
    body.appendChild(kv);

    const td = edge.tree_diff || {};
    const added = Array.isArray(td.added_elements) ? td.added_elements : [];
    const removed = Array.isArray(td.removed_elements) ? td.removed_elements : [];
    const diffSection = el("div", { class: "section-block" }, [
      el("h3", null, [el("span", { text: "UI Tree Diff (" + (typeof td.pre_element_count === "number" ? td.pre_element_count : "?") + " -> " + (typeof td.post_element_count === "number" ? td.post_element_count : "?") + ")" })]),
      el("div", { class: "muted mono", text: td.summary || "no diff summary" })
    ]);
    if (added.length > 0 || removed.length > 0) {
      const ul = el("ul", { class: "diff-list mono" });
      added.forEach(function (a) { ul.appendChild(el("li", { class: "added", text: "+ " + a })); });
      removed.forEach(function (r) { ul.appendChild(el("li", { class: "removed", text: "- " + r })); });
      diffSection.appendChild(ul);
    }
    body.appendChild(diffSection);

    if (edge.crashes && edge.crashes.length > 0) {
      const crashBlock = el("div", { class: "section-block" }, [
        el("h3", null, [el("span", { text: "Symbolicated Crash Frames (" + edge.crashes.length + ")" })])
      ]);
      edge.crashes.forEach(function (c) {
        const lines = [
          "App: " + (c.app_name || "unknown") + " | File: " + (c.ips_path || ""),
          "Exception: " + (c.exception_summary || "unknown") + " | Thread: " + (c.faulting_thread !== undefined && c.faulting_thread !== null ? c.faulting_thread : "n/a") + " | dSYM: " + Boolean(c.symbolicated_with_dsym)
        ].concat(c.top_frames || []);
        crashBlock.appendChild(el("pre", { class: "code-box mono", text: lines.join("\n") }));
      });
      body.appendChild(crashBlock);
    }

    if (edge.oslog_errors && edge.oslog_errors.length > 0) {
      body.appendChild(el("div", { class: "section-block" }, [
        el("h3", null, [el("span", { text: "OSLog Error Lines (" + edge.oslog_errors.length + ")" })]),
        el("pre", { class: "code-box mono", text: edge.oslog_errors.join("\n") })
      ]));
    }

    const flow = REPLAYS["edge:" + edge.id];
    if (flow) {
      const copyFlowBtn = el("button", {
        type: "button",
        class: "btn-sm",
        text: "Copy E2E YAML",
        onclick: function () { copyText(flow.yaml, copyFlowBtn); }
      });
      body.appendChild(el("div", { class: "section-block" }, [
        el("h3", null, [el("span", { text: "Replay Flow: " + flow.filename }), copyFlowBtn]),
        el("pre", { class: "code-box mono", text: flow.yaml })
      ]));
    }
  }

  function renderInspector() {
    if (STATE.selectedKind === "node" && NODE_BY_ID[STATE.selectedId]) {
      renderNodeInspector(NODE_BY_ID[STATE.selectedId]);
    } else if (STATE.selectedKind === "edge" && EDGE_BY_ID[STATE.selectedId]) {
      renderEdgeInspector(EDGE_BY_ID[STATE.selectedId]);
    } else {
      const body = document.getElementById("inspector-body");
      clear(body);
      body.appendChild(el("div", { class: "muted", text: "Click any node or edge in the State-Tree Graph to inspect it." }));
    }
  }

  function renderFindingsControls() {
    const sevWrap = document.getElementById("sev-buttons");
    clear(sevWrap);
    const counts = { all: FINDINGS.length, error: 0, warning: 0, info: 0 };
    const codes = new Set();
    FINDINGS.forEach(function (f) {
      const sv = String(f.severity || "info").toLowerCase();
      if (counts[sv] !== undefined) counts[sv] += 1;
      if (f.code) codes.add(f.code);
    });
    [
      ["all", "All (" + counts.all + ")"],
      ["error", "Error (" + counts.error + ")"],
      ["warning", "Warning (" + counts.warning + ")"],
      ["info", "Info (" + counts.info + ")"]
    ].forEach(function (pair) {
      sevWrap.appendChild(el("button", {
        type: "button",
        class: "btn-sm" + (STATE.sevFilter === pair[0] ? " active" : ""),
        text: pair[1],
        onclick: function () {
          STATE.sevFilter = pair[0];
          renderFindingsControls();
          renderFindingsTable();
        }
      }));
    });

    const codeSel = document.getElementById("code-filter");
    if (codeSel.options.length === 0) {
      codeSel.appendChild(el("option", { value: "all", text: "All codes" }));
      Array.from(codes).sort().forEach(function (code) {
        codeSel.appendChild(el("option", { value: code, text: code }));
      });
      codeSel.addEventListener("change", function (ev) {
        STATE.codeFilter = ev.target.value;
        renderFindingsTable();
      });
    }
  }

  function renderFindingsTable() {
    const tbody = document.getElementById("findings-tbody");
    clear(tbody);
    const q = STATE.searchFilter.trim().toLowerCase();
    let shown = 0;
    FINDINGS.forEach(function (f, idx) {
      const sv = String(f.severity || "info").toLowerCase();
      if (STATE.sevFilter !== "all" && sv !== STATE.sevFilter) return;
      if (STATE.codeFilter !== "all" && f.code !== STATE.codeFilter) return;
      if (q) {
        const hay = ((f.code || "") + " " + (f.message || "") + " " + (f.element_label || "") + " " + (f.node_id || "") + " " + (f.edge_id || "")).toLowerCase();
        if (hay.indexOf(q) === -1) return;
      }
      shown += 1;
      const locParts = [];
      if (f.edge_id) locParts.push("edge:" + f.edge_id);
      if (f.node_id) locParts.push("node:" + f.node_id);
      if (f.variant) locParts.push("[" + f.variant + "]");
      const elParts = [];
      if (f.element_ref) elParts.push(f.element_ref);
      if (f.element_label) elParts.push(f.element_label);

      const tr = el("tr", {
        class: idx === STATE.highlightedFindingIdx ? "active-row" : "",
        onclick: function () {
          STATE.highlightedFindingIdx = idx;
          if (f.edge_id && EDGE_BY_ID[f.edge_id]) {
            STATE.selectedKind = "edge";
            STATE.selectedId = f.edge_id;
          } else if (f.node_id && NODE_BY_ID[f.node_id]) {
            STATE.selectedKind = "node";
            STATE.selectedId = f.node_id;
            STATE.activeVariant = f.variant || "base";
          }
          renderAll();
          document.getElementById("inspector-title").scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
      }, [
        el("td", null, [el("span", { class: "badge " + sv, text: sv })]),
        el("td", { class: "mono", text: f.code || "" }),
        el("td", { class: "mono", text: locParts.join(" ") || "root" }),
        el("td", { class: "mono", text: elParts.join(" ") }),
        el("td", null, [
          el("div", { text: f.message || "" }),
          f.suggestion ? el("div", { class: "muted", text: f.suggestion }) : null
        ])
      ]);
      tbody.appendChild(tr);
    });
    if (shown === 0) {
      tbody.appendChild(el("tr", null, [
        el("td", { colspan: "5", class: "muted", text: "No findings match the active filters." })
      ]));
    }
  }

  function renderAll() {
    renderGraph();
    renderInspector();
    renderFindingsTable();
  }

  document.getElementById("zoom-in").addEventListener("click", function () {
    STATE.autoFit = false;
    STATE.zoom = Math.min(2.4, Math.round((STATE.zoom + 0.15) * 100) / 100);
    document.getElementById("zoom-reset").textContent = Math.round(STATE.zoom * 100) + "%";
    renderGraph();
  });
  document.getElementById("zoom-out").addEventListener("click", function () {
    STATE.autoFit = false;
    STATE.zoom = Math.max(0.45, Math.round((STATE.zoom - 0.15) * 100) / 100);
    document.getElementById("zoom-reset").textContent = Math.round(STATE.zoom * 100) + "%";
    renderGraph();
  });
  document.getElementById("zoom-reset").addEventListener("click", function () {
    STATE.autoFit = false;
    STATE.zoom = 1.0;
    document.getElementById("zoom-reset").textContent = "100%";
    renderGraph();
  });
  const zoomFitBtn = document.getElementById("zoom-fit");
  if (zoomFitBtn) {
    zoomFitBtn.addEventListener("click", function () {
      STATE.autoFit = true;
      renderGraph();
    });
  }
  let resizeRafId = 0;
  window.addEventListener("resize", function () {
    if (!STATE.autoFit || resizeRafId) return;
    resizeRafId = window.requestAnimationFrame(function () {
      resizeRafId = 0;
      if (STATE.autoFit) renderGraph();
    });
  });
  document.getElementById("search-filter").addEventListener("input", function (ev) {
    STATE.searchFilter = ev.target.value || "";
    renderFindingsTable();
  });

  renderTopbar();
  renderMetrics();
  renderFindingsControls();
  renderAll();
})();
"##;
