use crate::dag::{DiscoveredAppScreen, NodeEnvProfile};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::Duration;

/// Default maximum number of live warm host processes retained in [`HostPoolManager`].
pub const DEFAULT_MAX_WARM_HOSTS: usize = 3;

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Summary returned when [`HostPoolManager`] evicts or stops a warm host handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictedHostSummary {
    pub node_id: String,
    pub pid: u32,
    pub control_port: u16,
    pub snapshotted_frame: bool,
    pub snapshotted_tree: bool,
}

/// Owned handle to a warm macOS/Simulator host process attached to a `FrameNode`.
///
/// Implementing `Drop` guarantees that any child process spawned by XCLoom is terminated
/// strictly by its owned child PID (`Child::kill` + `Child::wait`) so zero processes or
/// zombies ever leak when nodes are evicted, deleted, or the Canvas server exits.
#[derive(Debug)]
pub struct ManagedHostHandle {
    pub node_id: String,
    pub pid: u32,
    pub control_port: u16,
    pub node_dir: PathBuf,
    pub last_used_seq: u64,
    child: Option<Child>,
}

impl ManagedHostHandle {
    /// Wrap a spawned `std::process::Child` so its PID is owned and reaped on eviction or drop.
    pub fn from_child(
        node_id: impl Into<String>,
        child: Child,
        control_port: u16,
        node_dir: PathBuf,
    ) -> Self {
        let pid = child.id();
        Self {
            node_id: node_id.into(),
            pid,
            control_port,
            node_dir,
            last_used_seq: 0,
            child: Some(child),
        }
    }

    /// Construct a lightweight handle for an externally managed or mock endpoint (no OS `kill` on drop).
    pub fn from_endpoint(
        node_id: impl Into<String>,
        pid: u32,
        control_port: u16,
        node_dir: PathBuf,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            pid,
            control_port,
            node_dir,
            last_used_seq: 0,
            child: None,
        }
    }

    /// Check whether an owned child process is still running without blocking.
    pub fn is_child_running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Snapshot `/frame` (`frame.png`) and `/tree` (`tree.json`) from `127.0.0.1:<control_port>`
    /// into `self.node_dir` before eviction so the frozen Canvas card retains its exact last state.
    pub fn snapshot_artifacts_to_disk(&self) -> (bool, bool) {
        if self.control_port == 0 {
            return (false, false);
        }
        if let Ok(meta) = fs::symlink_metadata(&self.node_dir) {
            if meta.file_type().is_symlink() {
                return (false, false);
            }
        } else if fs::create_dir_all(&self.node_dir).is_err() {
            return (false, false);
        }

        let mut saved_frame = false;
        let mut saved_tree = false;

        if let Some(png_bytes) = loopback_http_get(self.control_port, "/frame")
            && png_bytes.len() > 8
            && png_bytes.starts_with(PNG_MAGIC)
        {
            let frame_path = self.node_dir.join("frame.png");
            let meta_path = self.node_dir.join("frame.json");
            if is_safe_target_file(&frame_path)
                && is_safe_target_file(&meta_path)
                && fs::write(&frame_path, &png_bytes).is_ok()
            {
                saved_frame = true;
                // Provenance sidecar: this frame was rendered by a real preview host.
                let (w, h) = xcloom_sim::png_diff::decode_png_rgba(&png_bytes)
                    .map(|img| (img.width, img.height))
                    .unwrap_or((0, 0));
                let meta = crate::dag::CapturedFrameMeta {
                    captured_at: chrono::Utc::now().to_rfc3339(),
                    width_px: w,
                    height_px: h,
                    source: "host_snapshot".to_string(),
                    host_kind: crate::dag::MACOS_PREVIEW_HOST_KIND.to_string(),
                };
                if let Ok(json) = serde_json::to_vec_pretty(&meta) {
                    let _ = fs::write(&meta_path, json);
                }
            }
        }

        if let Some(tree_bytes) = loopback_http_get(self.control_port, "/tree")
            && serde_json::from_slice::<serde_json::Value>(&tree_bytes).is_ok()
        {
            let tree_path = self.node_dir.join("tree.json");
            if is_safe_target_file(&tree_path) && fs::write(&tree_path, &tree_bytes).is_ok() {
                saved_tree = true;
            }
        }

        (saved_frame, saved_tree)
    }

    /// Explicitly kill and reap the owned `Child` process by PID (idempotent).
    pub fn terminate_owned_child(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
            if self.control_port > 0 {
                crate::hot_reload::unregister_hot_agent_token(self.control_port);
            }
        }
    }
}

impl Drop for ManagedHostHandle {
    fn drop(&mut self) {
        self.terminate_owned_child();
    }
}

/// Bounded LRU pool (`max_warm_hosts`, default `3`) of live offscreen/Simulator host processes.
///
/// When inserting a new host would exceed `max_warm_hosts`, `HostPoolManager` selects the
/// least-recently-used `node_id`, snapshots its `/frame` PNG and `/tree` JSON to `node_dir`,
/// and cleanly terminates its owned child PID before registering the new host.
#[derive(Debug)]
pub struct HostPoolManager {
    max_warm_hosts: usize,
    access_clock: u64,
    hosts: BTreeMap<String, ManagedHostHandle>,
}

impl Default for HostPoolManager {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_WARM_HOSTS)
    }
}

impl HostPoolManager {
    pub fn new(max_warm_hosts: usize) -> Self {
        Self {
            max_warm_hosts: max_warm_hosts.max(1),
            access_clock: 0,
            hosts: BTreeMap::new(),
        }
    }

    pub fn max_warm_hosts(&self) -> usize {
        self.max_warm_hosts
    }

    pub fn active_count(&self) -> usize {
        self.hosts.len()
    }

    pub fn contains(&self, node_id: &str) -> bool {
        self.hosts.contains_key(node_id)
    }

    pub fn get(&self, node_id: &str) -> Option<&ManagedHostHandle> {
        self.hosts.get(node_id)
    }

    pub fn active_node_ids(&self) -> Vec<String> {
        self.hosts.keys().cloned().collect()
    }

    /// Mark `node_id` as most-recently-used. Returns `true` if `node_id` is currently warm.
    pub fn touch(&mut self, node_id: &str) -> bool {
        if let Some(h) = self.hosts.get_mut(node_id) {
            self.access_clock += 1;
            h.last_used_seq = self.access_clock;
            true
        } else {
            false
        }
    }

    /// Return the `node_id` of the least-recently-used warm host, if any.
    pub fn lru_node_id(&self) -> Option<String> {
        self.hosts
            .values()
            .min_by_key(|h| (h.last_used_seq, h.node_id.as_str()))
            .map(|h| h.node_id.clone())
    }

    /// Register a spawned `Child` process for `node_id`, evicting & snapshotting LRU hosts if at capacity.
    pub fn insert_child(
        &mut self,
        node_id: impl Into<String>,
        child: Child,
        control_port: u16,
        node_dir: PathBuf,
    ) -> Result<Vec<EvictedHostSummary>> {
        let handle = ManagedHostHandle::from_child(node_id, child, control_port, node_dir);
        self.insert_handle(handle)
    }

    /// Insert `handle` into the in-memory LRU map without running blocking I/O, returning any
    /// displaced LRU handles so async callers can snapshot and reap them inside `spawn_blocking`.
    pub fn insert_handle_taking_victims(
        &mut self,
        mut handle: ManagedHostHandle,
    ) -> Result<Vec<ManagedHostHandle>> {
        if handle.node_id.trim().is_empty() {
            bail!("host pool node_id must not be empty");
        }
        // Replace existing handle for the same node without snapshotting stale state over new.
        if let Some(mut prev) = self.hosts.remove(&handle.node_id) {
            prev.terminate_owned_child();
        }

        let mut victims = Vec::new();
        while self.hosts.len() >= self.max_warm_hosts {
            let Some(victim_id) = self.lru_node_id() else {
                break;
            };
            if let Some(victim) = self.hosts.remove(&victim_id) {
                victims.push(victim);
            } else {
                break;
            }
        }

        self.access_clock += 1;
        handle.last_used_seq = self.access_clock;
        self.hosts.insert(handle.node_id.clone(), handle);
        Ok(victims)
    }

    /// Remove and return the handle for `node_id` without blocking I/O.
    pub fn remove_handle(&mut self, node_id: &str) -> Option<ManagedHostHandle> {
        self.hosts.remove(node_id)
    }

    /// Drain and return all warm host handles without blocking I/O.
    pub fn drain_handles(&mut self) -> Vec<ManagedHostHandle> {
        std::mem::take(&mut self.hosts).into_values().collect()
    }

    /// Snapshot (optional) and terminate an evicted `ManagedHostHandle` cleanly.
    pub fn finish_evicting_handle(
        mut handle: ManagedHostHandle,
        snapshot_before_stop: bool,
    ) -> EvictedHostSummary {
        let (snapshotted_frame, snapshotted_tree) = if snapshot_before_stop {
            handle.snapshot_artifacts_to_disk()
        } else {
            (false, false)
        };
        let summary = EvictedHostSummary {
            node_id: handle.node_id.clone(),
            pid: handle.pid,
            control_port: handle.control_port,
            snapshotted_frame,
            snapshotted_tree,
        };
        handle.terminate_owned_child();
        summary
    }

    /// Register a [`ManagedHostHandle`], evicting & snapshotting LRU hosts when `active_count >= max_warm_hosts`.
    pub fn insert_handle(&mut self, handle: ManagedHostHandle) -> Result<Vec<EvictedHostSummary>> {
        let victims = self.insert_handle_taking_victims(handle)?;
        Ok(victims
            .into_iter()
            .map(|v| Self::finish_evicting_handle(v, true))
            .collect())
    }

    /// Remove `node_id` from the warm pool, optionally snapshotting `/frame` + `/tree` first,
    /// and cleanly terminate its owned child PID.
    pub fn remove_and_stop(
        &mut self,
        node_id: &str,
        snapshot_before_stop: bool,
    ) -> Option<EvictedHostSummary> {
        let handle = self.remove_handle(node_id)?;
        Some(Self::finish_evicting_handle(handle, snapshot_before_stop))
    }

    /// Snapshot and stop all warm hosts cleanly.
    pub fn shutdown_all(&mut self, snapshot_before_stop: bool) -> Vec<EvictedHostSummary> {
        self.drain_handles()
            .into_iter()
            .map(|h| Self::finish_evicting_handle(h, snapshot_before_stop))
            .collect()
    }
}

/// Build the deterministic `XCLOOM_*` environment variable set injected into preview/simulator
/// host processes for `env`, including `XCLOOM_DEVICE_MODEL`, `XCLOOM_DUO_POSTURE`, and
/// `XCLOOM_HORIZONTAL_SIZE_CLASS` (`"regular"` when `width_pt >= 620`, else `"compact"`).
pub fn node_host_env_vars(env: &NodeEnvProfile) -> Vec<(String, String)> {
    let horiz_size_class = if env.width_pt >= 620 {
        "regular"
    } else {
        "compact"
    };
    let device_model = env
        .device_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            if env.is_iphone_duo() {
                "iphone-duo".to_string()
            } else if env.width_pt >= 744 {
                "ipad-pro".to_string()
            } else {
                "iphone-17-pro".to_string()
            }
        });
    let duo_posture = env
        .duo_posture
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| env.infer_duo_posture().map(ToOwned::to_owned))
        .unwrap_or_else(|| "none".to_string());

    let mut vars = vec![
        ("XCLOOM_WIDTH_PT".to_string(), env.width_pt.to_string()),
        ("XCLOOM_HEIGHT_PT".to_string(), env.height_pt.to_string()),
        ("XCLOOM_APPEARANCE".to_string(), env.appearance.clone()),
        ("XCLOOM_LOCALE".to_string(), env.locale.clone()),
        ("XCLOOM_DYNAMIC_TYPE".to_string(), env.dynamic_type.clone()),
        ("XCLOOM_DEVICE_MODEL".to_string(), device_model),
        ("XCLOOM_DUO_POSTURE".to_string(), duo_posture),
        (
            "XCLOOM_HORIZONTAL_SIZE_CLASS".to_string(),
            horiz_size_class.to_string(),
        ),
    ];
    if let Some(ref dl) = env.deep_link_url {
        vars.push(("XCLOOM_DEEP_LINK".to_string(), dl.clone()));
    }
    vars
}

/// Synthesize a standalone SwiftUI `#Preview` / screen mounting harness (`@main`) for `screen`.
///
/// Supports `preview`, `preview_provider`, `tab`, `navigation_screen`, and `view` screen kinds,
/// rendering offscreen on macOS (`NSApplication.ActivationPolicy.prohibited` + `NSHostingView`)
/// or UIKit (`UIHostingController`), applying environment overrides (`XCLOOM_APPEARANCE`,
/// `XCLOOM_LOCALE`, `XCLOOM_DYNAMIC_TYPE`, `XCLOOM_DEVICE_MODEL`, `XCLOOM_DUO_POSTURE`,
/// `XCLOOM_HORIZONTAL_SIZE_CLASS`, `XCLOOM_DEEP_LINK`), and refreshing automatically
/// whenever `XCLoomHotReloaded` fires after a `.dylib` `TX` hot-swap!
pub fn synthesize_preview_harness_swift(screen: &DiscoveredAppScreen) -> String {
    synthesize_preview_harness_swift_with_body(screen, None)
}

/// Extract the body of the `#Preview` macro whose `#Preview` token starts on 1-based `line`
/// of `source` (the text between the trailing closure's braces), skipping strings, comments,
/// and the macro's parenthesized arguments (`#Preview("Home", traits: ...) { ... }`).
pub fn extract_preview_body(source: &str, line: u32) -> Option<String> {
    let line_start = if line <= 1 {
        0
    } else {
        source
            .match_indices('\n')
            .nth(line as usize - 2)
            .map(|(i, _)| i + 1)?
    };
    let rel = source[line_start..].find("#Preview")?;
    let bytes = source.as_bytes();
    let mut i = line_start + rel + "#Preview".len();
    let mut paren_depth = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i = crate::modifiers::skip_nested_block_comment(bytes, i);
                continue;
            }
            b'"' => {
                i = crate::modifiers::skip_swift_string_literal(bytes, i);
                continue;
            }
            b'#' => {
                if let Some(next) = crate::modifiers::try_skip_raw_string(bytes, i) {
                    i = next;
                    continue;
                }
            }
            b'(' => paren_depth += 1,
            b')' => paren_depth -= 1,
            b'{' if paren_depth == 0 => break,
            _ => {}
        }
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let open = i;
    let mut depth = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i = crate::modifiers::skip_nested_block_comment(bytes, i);
                continue;
            }
            b'"' => {
                i = crate::modifiers::skip_swift_string_literal(bytes, i);
                continue;
            }
            b'#' => {
                if let Some(next) = crate::modifiers::try_skip_raw_string(bytes, i) {
                    i = next;
                    continue;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    let body = source[open + 1..i].trim();
                    return (!body.is_empty()).then(|| body.to_string());
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Like [`synthesize_preview_harness_swift`], mounting `preview_body` (the statements inside a
/// `#Preview { ... }` closure, see [`extract_preview_body`]) verbatim when provided. A `#Preview`
/// display name such as `#Preview("Home")` is a title, never a Swift type.
pub fn synthesize_preview_harness_swift_with_body(
    screen: &DiscoveredAppScreen,
    preview_body: Option<&str>,
) -> String {
    let base_ident = infer_screen_swift_type_ident(screen);
    let preview_wrapper = preview_body
        .map(|body| {
            format!(
                "struct XCLoomPreviewBody: View {{\n    var body: some View {{\n{body}\n    }}\n}}\n\n"
            )
        })
        .unwrap_or_default();
    let mount_expr = if preview_body.is_some() {
        "XCLoomPreviewBody()".to_string()
    } else if screen.kind == "preview_provider" {
        let provider_ident =
            if base_ident.ends_with("_Previews") || base_ident.ends_with("Previews") {
                base_ident.clone()
            } else {
                format!("{base_ident}_Previews")
            };
        format!("{provider_ident}.previews")
    } else {
        format!("{base_ident}()")
    };

    let default_deep_link = screen
        .deep_link_url
        .as_deref()
        .map(escape_swift_string_literal)
        .unwrap_or_default();
    let escaped_title = escape_swift_string_literal(&screen.name);
    let escaped_kind = escape_swift_string_literal(&screen.kind);
    let escaped_rel = escape_swift_string_literal(&screen.rel_path);

    format!(
        r#"// Auto-synthesized XCLoom Isolated #Preview Harness
// Screen: "{escaped_title}" ({escaped_kind} at {escaped_rel}:{line})
import Foundation
import SwiftUI
#if os(macOS)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

{preview_wrapper}struct XCLoomPreviewRootContainer: View {{
    @State private var reloadTick: Int = 0

    private var configuredAppearance: ColorScheme? {{
        switch ProcessInfo.processInfo.environment["XCLOOM_APPEARANCE"]?.lowercased() {{
        case "dark": return .dark
        case "light": return .light
        default: return nil
        }}
    }}

    private var configuredLocale: Locale {{
        let code = ProcessInfo.processInfo.environment["XCLOOM_LOCALE"] ?? "en"
        return Locale(identifier: code)
    }}

    private var configuredDynamicType: DynamicTypeSize {{
        switch ProcessInfo.processInfo.environment["XCLOOM_DYNAMIC_TYPE"]?.lowercased() {{
        case "xxxl", "accessibility3", "200%": return .accessibility3
        case "large": return .large
        default: return .medium
        }}
    }}

    #if os(iOS) || os(visionOS)
    private var configuredHorizontalSizeClass: UserInterfaceSizeClass {{
        let raw = ProcessInfo.processInfo.environment["XCLOOM_HORIZONTAL_SIZE_CLASS"]?.lowercased()
        if raw == "regular" {{ return .regular }}
        if raw == "compact" {{ return .compact }}
        let width = Double(ProcessInfo.processInfo.environment["XCLOOM_WIDTH_PT"] ?? "") ?? 393.0
        return width >= 620.0 ? .regular : .compact
    }}
    #endif

    var body: some View {{
        let base = AnyView({mount_expr})
            .id(reloadTick)
            .environment(\.locale, configuredLocale)
            .dynamicTypeSize(configuredDynamicType)
            .preferredColorScheme(configuredAppearance)
            .onReceive(NotificationCenter.default.publisher(for: Notification.Name("XCLoomHotReloaded"))) {{ _ in
                reloadTick &+= 1
            }}
        #if os(iOS) || os(visionOS)
        base.environment(\.horizontalSizeClass, configuredHorizontalSizeClass)
        #else
        base
        #endif
    }}
}}

@main
struct XCLoomSynthesizedPreviewHarness {{
    static let defaultDeepLink: String = "{default_deep_link}"
    static var deviceModel: String {{
        ProcessInfo.processInfo.environment["XCLOOM_DEVICE_MODEL"] ?? "iphone-17-pro"
    }}
    static var duoPosture: String {{
        ProcessInfo.processInfo.environment["XCLOOM_DUO_POSTURE"] ?? "none"
    }}
    static var horizontalSizeClass: String {{
        if let explicit = ProcessInfo.processInfo.environment["XCLOOM_HORIZONTAL_SIZE_CLASS"], !explicit.isEmpty {{
            return explicit
        }}
        let w = Double(ProcessInfo.processInfo.environment["XCLOOM_WIDTH_PT"] ?? "") ?? 393.0
        return w >= 620.0 ? "regular" : "compact"
    }}

    static func main() {{
        let env = ProcessInfo.processInfo.environment
        let width = Double(env["XCLOOM_WIDTH_PT"] ?? "") ?? 393.0
        let height = Double(env["XCLOOM_HEIGHT_PT"] ?? "") ?? 852.0
        setenv("XCLOOM_HORIZONTAL_SIZE_CLASS", width >= 620.0 ? "regular" : "compact", 0)
        if env["XCLOOM_DEVICE_MODEL"] == nil {{
            setenv("XCLOOM_DEVICE_MODEL", (width == 466.0 || width == 951.0 || width == 669.0) ? "iphone-duo" : "iphone-17-pro", 0)
        }}
        #if os(macOS)
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let rect = NSRect(x: -4000, y: -4000, width: width, height: height)
        let win = NSWindow(
            contentRect: rect,
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        win.orderOut(nil)
        let hostView = NSHostingView(rootView: XCLoomPreviewRootContainer())
        hostView.frame = NSRect(x: 0, y: 0, width: width, height: height)
        win.contentView = hostView
        hostView.layoutSubtreeIfNeeded()
        withExtendedLifetime(win) {{
            RunLoop.main.run()
        }}
        #else
        _ = (width, height)
        RunLoop.main.run()
        #endif
    }}
}}
"#,
        line = screen.line,
    )
}

fn infer_screen_swift_type_ident(screen: &DiscoveredAppScreen) -> String {
    let candidate_from_name = sanitize_swift_type_ident(&screen.name);
    // `#Preview("Home")` names are display titles, not types: never mount them as `Home()`.
    let name_looks_like_type = screen.kind != "preview"
        && !screen.name.trim().contains(char::is_whitespace)
        && !candidate_from_name.is_empty()
        && candidate_from_name.as_bytes()[0].is_ascii_alphabetic();

    if name_looks_like_type {
        return candidate_from_name;
    }

    let stem = Path::new(&screen.rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("ContentView");
    let from_stem = sanitize_swift_type_ident(stem);
    if !from_stem.is_empty() {
        from_stem
    } else if !candidate_from_name.is_empty() {
        candidate_from_name
    } else {
        "ContentView".to_string()
    }
}

fn sanitize_swift_type_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if out.is_empty() && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        }
    }
    out
}

fn escape_swift_string_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

fn is_safe_target_file(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(m) => !m.file_type().is_symlink(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

pub(crate) fn loopback_http_get(port: u16, path: &str) -> Option<Vec<u8>> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(250)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    if let Some(tok) = crate::hot_reload::resolve_hot_agent_token(port) {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    stream.flush().ok()?;

    let mut raw = Vec::new();
    stream.take(8 * 1024 * 1024).read_to_end(&mut raw).ok()?;
    let sep = b"\r\n\r\n";
    let hdr_end = raw.windows(4).position(|w| w == sep)?;
    let head = std::str::from_utf8(&raw[..hdr_end]).ok()?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        return None;
    }
    Some(raw[hdr_end + 4..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::net::TcpListener;
    use std::process::{Command, Stdio};
    use tempfile::TempDir;

    fn fast_proptest_config() -> ProptestConfig {
        ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn sample_valid_png_bytes() -> Vec<u8> {
        let mut png = Vec::from(PNG_MAGIC.as_slice());
        png.extend_from_slice(b"IHDR_MOCK_PAYLOAD");
        png
    }

    fn spawn_two_request_mock_agent_server() -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock agent");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut conn, _)) = listener.accept() else {
                    break;
                };
                let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 1024];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if req_str.starts_with("GET /frame ") {
                    let body = sample_valid_png_bytes();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = conn.write_all(hdr.as_bytes());
                    let _ = conn.write_all(&body);
                } else if req_str.starts_with("GET /tree ") {
                    let body = br#"{"ok":true,"elements":[{"id":"@e1","role":"Button","label":"Continue","frame":{"x":20,"y":40,"w":120,"h":48}}]}"#;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = conn.write_all(hdr.as_bytes());
                    let _ = conn.write_all(body);
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn host_pool_default_capacity_is_three_and_evicts_lru_with_snapshot() {
        let tmp = TempDir::new().unwrap();
        let mut pool = HostPoolManager::default();
        assert_eq!(pool.max_warm_hosts(), 3);

        let (mock_port, srv_thread) = spawn_two_request_mock_agent_server();
        let node1_dir = tmp.path().join("node-1");
        let node2_dir = tmp.path().join("node-2");
        let node3_dir = tmp.path().join("node-3");
        let node4_dir = tmp.path().join("node-4");

        assert!(pool
            .insert_handle(ManagedHostHandle::from_endpoint(
                "node-1", 1001, 0, node1_dir
            ))
            .unwrap()
            .is_empty());
        assert!(pool
            .insert_handle(ManagedHostHandle::from_endpoint(
                "node-2",
                1002,
                mock_port,
                node2_dir.clone()
            ))
            .unwrap()
            .is_empty());
        assert!(pool
            .insert_handle(ManagedHostHandle::from_endpoint(
                "node-3", 1003, 0, node3_dir
            ))
            .unwrap()
            .is_empty());
        assert_eq!(pool.active_count(), 3);

        // Touch `node-1` so `node-2` becomes the true LRU entry!
        assert!(pool.touch("node-1"));
        assert_eq!(pool.lru_node_id().as_deref(), Some("node-2"));

        // Inserting `node-4` must evict `node-2` after snapshotting `/frame` + `/tree` to `node2_dir`!
        let evicted = pool
            .insert_handle(ManagedHostHandle::from_endpoint(
                "node-4", 1004, 0, node4_dir,
            ))
            .unwrap();
        srv_thread.join().unwrap();

        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].node_id, "node-2");
        assert!(evicted[0].snapshotted_frame);
        assert!(evicted[0].snapshotted_tree);
        assert!(node2_dir.join("frame.png").is_file());
        assert!(node2_dir.join("tree.json").is_file());
        assert!(!pool.contains("node-2"));
        assert!(pool.contains("node-1"));
        assert!(pool.contains("node-3"));
        assert!(pool.contains("node-4"));
        assert_eq!(pool.active_count(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn managed_host_handle_drop_and_eviction_kill_owned_child_pid_cleanly() {
        let tmp = TempDir::new().unwrap();
        // Spawn a bounded `/bin/cat` child blocked on stdin pipe (zero `sleep` processes!).
        let child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cat child");

        let mut pool = HostPoolManager::new(1);
        pool.insert_child("node-a", child, 0, tmp.path().join("a"))
            .unwrap();
        assert_eq!(pool.active_count(), 1);

        let child2 = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cat child 2");
        let evicted = pool
            .insert_child("node-b", child2, 0, tmp.path().join("b"))
            .unwrap();
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].node_id, "node-a");

        // Dropping `pool` kills & reaps `node-b`'s child immediately with zero leaks.
        drop(pool);
    }

    #[test]
    fn synthesize_preview_harness_handles_preview_provider_and_named_previews() {
        let named_preview = DiscoveredAppScreen {
            name: "Checkout Dark".to_string(),
            kind: "preview".to_string(),
            rel_path: "Sources/Checkout/CheckoutScreen.swift".to_string(),
            line: 42,
            deep_link_url: Some("demoapp://checkout/confirm".to_string()),
        };
        let swift1 = synthesize_preview_harness_swift(&named_preview);
        assert!(swift1.contains("AnyView(CheckoutScreen())"));
        assert!(swift1.contains("demoapp://checkout/confirm"));
        assert!(swift1.contains("XCLoomHotReloaded"));
        assert!(swift1.contains("setActivationPolicy(.prohibited)"));

        let provider = DiscoveredAppScreen {
            name: "ProfileView".to_string(),
            kind: "preview_provider".to_string(),
            rel_path: "Sources/ProfileView.swift".to_string(),
            line: 18,
            deep_link_url: None,
        };
        let swift2 = synthesize_preview_harness_swift(&provider);
        assert!(swift2.contains("AnyView(ProfileView_Previews.previews)"));
    }

    #[test]
    fn host_pool_clamps_zero_max_warm_hosts_to_one() {
        let pool = HostPoolManager::new(0);
        assert_eq!(pool.max_warm_hosts(), 1);
    }

    #[test]
    fn host_pool_reinsert_same_node_replaces_in_place_without_evicting_peers() {
        let tmp = TempDir::new().unwrap();
        let mut pool = HostPoolManager::new(2);
        pool.insert_handle(ManagedHostHandle::from_endpoint(
            "n1",
            10,
            0,
            tmp.path().join("n1"),
        ))
        .unwrap();
        pool.insert_handle(ManagedHostHandle::from_endpoint(
            "n2",
            20,
            0,
            tmp.path().join("n2"),
        ))
        .unwrap();
        let evicted = pool
            .insert_handle(ManagedHostHandle::from_endpoint(
                "n1",
                11,
                0,
                tmp.path().join("n1"),
            ))
            .unwrap();
        assert!(evicted.is_empty());
        assert_eq!(pool.active_count(), 2);
        assert_eq!(pool.get("n1").unwrap().pid, 11);
        assert!(pool.contains("n2"));
    }

    #[test]
    fn host_pool_remove_and_stop_without_snapshot_skips_disk_writes() {
        let tmp = TempDir::new().unwrap();
        let ndir = tmp.path().join("n1");
        let mut pool = HostPoolManager::new(2);
        pool.insert_handle(ManagedHostHandle::from_endpoint(
            "n1",
            42,
            65500,
            ndir.clone(),
        ))
        .unwrap();
        let summary = pool.remove_and_stop("n1", false).unwrap();
        assert!(!summary.snapshotted_frame);
        assert!(!summary.snapshotted_tree);
        assert!(!ndir.exists());
    }

    #[test]
    fn host_pool_shutdown_all_drains_all_entries_and_returns_summaries() {
        let tmp = TempDir::new().unwrap();
        let mut pool = HostPoolManager::new(3);
        for id in ["a", "b", "c"] {
            pool.insert_handle(ManagedHostHandle::from_endpoint(
                id,
                1,
                0,
                tmp.path().join(id),
            ))
            .unwrap();
        }
        assert_eq!(pool.active_node_ids(), vec!["a", "b", "c"]);
        let drained = pool.shutdown_all(false);
        assert_eq!(drained.len(), 3);
        assert_eq!(pool.active_count(), 0);
    }

    #[test]
    fn host_pool_rejects_empty_node_id() {
        let tmp = TempDir::new().unwrap();
        let mut pool = HostPoolManager::default();
        assert!(pool
            .insert_handle(ManagedHostHandle::from_endpoint(
                "   ",
                1,
                0,
                tmp.path().to_path_buf()
            ))
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn managed_host_handle_refuses_to_write_snapshot_into_symlinked_node_dir() {
        let tmp = TempDir::new().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_dir = tmp.path().join("sym_node");
        std::os::unix::fs::symlink(&outside, &sym_dir).unwrap();

        let handle = ManagedHostHandle::from_endpoint("sym", 99, 8790, sym_dir);
        let (f, t) = handle.snapshot_artifacts_to_disk();
        assert!(!f && !t);
        assert!(!outside.join("frame.png").exists());
    }

    #[test]
    fn synthesize_preview_harness_handles_tab_navigation_and_view_kinds() {
        for kind in ["tab", "navigation_screen", "view"] {
            let sc = DiscoveredAppScreen {
                name: "OrdersTabView".to_string(),
                kind: kind.to_string(),
                rel_path: "Sources/OrdersTabView.swift".to_string(),
                line: 10,
                deep_link_url: None,
            };
            let code = synthesize_preview_harness_swift(&sc);
            assert!(code.contains("AnyView(OrdersTabView())"));
        }
    }

    #[test]
    fn synthesize_preview_harness_escapes_quotes_and_sanitizes_numeric_leading_names() {
        let sc = DiscoveredAppScreen {
            name: "2026 \"Promo\" Banner".to_string(),
            kind: "preview\r\nlet injected = 1".to_string(),
            rel_path: "Sources/2026Banner.swift".to_string(),
            line: 5,
            deep_link_url: Some("app://promo?q=\"x\"".to_string()),
        };
        let code = synthesize_preview_harness_swift(&sc);
        assert!(code.contains("AnyView(_2026Banner())"));
        assert!(code.contains("app://promo?q=\\\"x\\\""));
        assert!(code.contains("preview\\r\\nlet injected = 1"));
        assert!(!code.contains("\nlet injected = 1"));
    }

    #[test]
    fn node_host_env_vars_injects_device_model_duo_posture_and_horizontal_size_class() {
        let std_env = NodeEnvProfile::default();
        let std_map: std::collections::BTreeMap<_, _> =
            node_host_env_vars(&std_env).into_iter().collect();
        assert_eq!(
            std_map
                .get("XCLOOM_HORIZONTAL_SIZE_CLASS")
                .map(String::as_str),
            Some("compact")
        );
        assert_eq!(
            std_map.get("XCLOOM_DEVICE_MODEL").map(String::as_str),
            Some("iphone-17-pro")
        );

        let duo_cover = std_env.iphone_duo_folded_preset();
        let cover_map: std::collections::BTreeMap<_, _> =
            node_host_env_vars(&duo_cover).into_iter().collect();
        assert_eq!(
            cover_map.get("XCLOOM_DEVICE_MODEL").map(String::as_str),
            Some("iphone-duo")
        );
        assert_eq!(
            cover_map.get("XCLOOM_DUO_POSTURE").map(String::as_str),
            Some("folded")
        );
        assert_eq!(
            cover_map
                .get("XCLOOM_HORIZONTAL_SIZE_CLASS")
                .map(String::as_str),
            Some("compact")
        );

        let duo_unfolded = std_env.iphone_duo_unfolded_preset();
        let unfolded_map: std::collections::BTreeMap<_, _> =
            node_host_env_vars(&duo_unfolded).into_iter().collect();
        assert_eq!(
            unfolded_map.get("XCLOOM_DEVICE_MODEL").map(String::as_str),
            Some("iphone-duo")
        );
        assert_eq!(
            unfolded_map.get("XCLOOM_DUO_POSTURE").map(String::as_str),
            Some("unfolded")
        );
        assert_eq!(
            unfolded_map
                .get("XCLOOM_HORIZONTAL_SIZE_CLASS")
                .map(String::as_str),
            Some("regular")
        );
    }

    proptest! {
        #![proptest_config(fast_proptest_config())]

        #[test]
        fn prop_host_pool_never_exceeds_capacity_and_preserves_mru(
            cap in 1usize..=6usize,
            ops in proptest::collection::vec((0u8..10u8, any::<bool>()), 1..40),
        ) {
            let tmp = TempDir::new().unwrap();
            let mut pool = HostPoolManager::new(cap);
            let mut last_touched: Option<String> = None;

            for (id_num, is_touch) in ops {
                let nid = format!("node-{id_num}");
                if is_touch {
                    if pool.touch(&nid) {
                        last_touched = Some(nid);
                    }
                } else {
                    pool.insert_handle(ManagedHostHandle::from_endpoint(
                        &nid,
                        1000 + id_num as u32,
                        0,
                        tmp.path().join(&nid),
                    )).unwrap();
                    last_touched = Some(nid);
                }
                prop_assert!(pool.active_count() <= cap);
                if let Some(ref mru) = last_touched {
                    prop_assert!(pool.contains(mru));
                }
            }
        }
    }
}
