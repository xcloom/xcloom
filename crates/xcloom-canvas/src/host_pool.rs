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
            b'"' | b'#' => {
                if let Some((next, _)) = xcloom_core::swift_syntax::skip_swift_string_at(bytes, i) {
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
            b'"' | b'#' => {
                if let Some((next, _)) = xcloom_core::swift_syntax::skip_swift_string_at(bytes, i) {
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
#[path = "host_pool_tests.rs"]
mod tests;
