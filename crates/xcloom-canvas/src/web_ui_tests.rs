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
