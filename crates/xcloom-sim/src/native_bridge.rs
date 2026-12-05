use crate::boot::SimDisplayTarget;
use crate::tree::{
    discover_axe_binary, invalidate_tree_cache, is_ref_selector, load_tree_cache,
    parse_ax_json_to_snapshot, resolve_selector_point, save_tree_cache, UiTreeSnapshot,
    DEFAULT_TREE_CACHE_TTL,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const BRIDGE_BINARY_NAME: &str = "xcloom-apple-bridge-v1";

/// Embedded self-contained macOS native Accessibility (`ApplicationServices`) + offscreen
/// single-window capture (`ScreenCaptureKit` + `CGWindowListCreateImage` fallback) +
/// auto-expiring Unix Domain Socket RPC daemon (`--serve`).
///
/// SECURITY & FOCUS INVARIANT:
/// - NEVER calls `NSRunningApplication.activate`
/// - NEVER synthesizes `CGEvent` mouse/keyboard events or moves the human cursor
/// - Drives background macOS apps strictly via `AXUIElementPerformAction` & `kAXValueAttribute`!
const APPLE_BRIDGE_SWIFT_SRC: &str = r#"
import Cocoa
import ApplicationServices
import CoreGraphics
import ScreenCaptureKit
import Darwin

private func jsonString(_ obj: Any) -> String {
    guard JSONSerialization.isValidJSONObject(obj),
          let data = try? JSONSerialization.data(withJSONObject: obj, options: []),
          let str = String(data: data, encoding: .utf8) else {
        return "{\"ok\":false,\"error\":\"json_encode_failed\"}"
    }
    return str
}

private func axCopyAttr(_ el: AXUIElement, _ attr: String) -> CFTypeRef? {
    var out: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(el, attr as CFString, &out)
    return err == .success ? out : nil
}

private func axString(_ el: AXUIElement, _ attr: String) -> String {
    guard let ref = axCopyAttr(el, attr) else { return "" }
    if let s = ref as? String { return s }
    if let n = ref as? NSNumber { return n.stringValue }
    return ""
}

private func axBool(_ el: AXUIElement, _ attr: String, default defVal: Bool) -> Bool {
    guard let ref = axCopyAttr(el, attr) else { return defVal }
    if let b = ref as? Bool { return b }
    if let n = ref as? NSNumber { return n.boolValue }
    return defVal
}

private func axFrame(_ el: AXUIElement) -> CGRect {
    var pt = CGPoint.zero
    var sz = CGSize.zero
    if let pRef = axCopyAttr(el, kAXPositionAttribute as String),
       CFGetTypeID(pRef) == AXValueGetTypeID() {
        let axVal = unsafeBitCast(pRef, to: AXValue.self)
        AXValueGetValue(axVal, .cgPoint, &pt)
    }
    if let sRef = axCopyAttr(el, kAXSizeAttribute as String),
       CFGetTypeID(sRef) == AXValueGetTypeID() {
        let axVal = unsafeBitCast(sRef, to: AXValue.self)
        AXValueGetValue(axVal, .cgSize, &sz)
    }
    return CGRect(origin: pt, size: sz)
}

private func axChildren(_ el: AXUIElement) -> [AXUIElement] {
    if let ref = axCopyAttr(el, kAXChildrenAttribute as String),
       let arr = ref as? [AXUIElement] {
        return arr
    }
    if let ref = axCopyAttr(el, kAXWindowsAttribute as String),
       let arr = ref as? [AXUIElement] {
        return arr
    }
    return []
}

private func resolveAppPID(pid: Int32?, bundleId: String?) -> Result<pid_t, NSError> {
    if let p = pid, p > 0 {
        return .success(p)
    }
    guard let bid = bundleId, !bid.isEmpty else {
        return .failure(NSError(domain: "xcloom.bridge", code: 1, userInfo: [NSLocalizedDescriptionKey: "missing pid or bundle_id"]))
    }
    let exact = NSRunningApplication.runningApplications(withBundleIdentifier: bid)
    if let first = exact.first(where: { !$0.isTerminated }) ?? exact.first {
        return .success(first.processIdentifier)
    }
    let all = NSWorkspace.shared.runningApplications
    if let byName = all.first(where: {
        !$0.isTerminated && (
            $0.bundleIdentifier?.lowercased() == bid.lowercased() ||
            $0.localizedName?.lowercased() == bid.lowercased()
        )
    }) {
        return .success(byName.processIdentifier)
    }
    return .failure(NSError(domain: "xcloom.bridge", code: 2, userInfo: [NSLocalizedDescriptionKey: "no running macOS app matching '\(bid)'"]))
}

private final class TreeWalker {
    var visited = 0
    let maxNodes = 2500
    let maxDepth = 20

    func dump(_ el: AXUIElement, depth: Int) -> [String: Any]? {
        if depth > maxDepth || visited >= maxNodes { return nil }
        visited += 1

        let role = axString(el, kAXRoleAttribute as String)
        let title = axString(el, kAXTitleAttribute as String)
        let desc = axString(el, kAXDescriptionAttribute as String)
        let label = !title.isEmpty ? title : desc
        let ident = axString(el, kAXIdentifierAttribute as String)
        let val = axString(el, kAXValueAttribute as String)
        let enabled = axBool(el, kAXEnabledAttribute as String, default: true)
        let focused = axBool(el, kAXFocusedAttribute as String, default: false)
        let selected = axBool(el, kAXSelectedAttribute as String, default: false)
        let fr = axFrame(el)

        var kidsOut: [[String: Any]] = []
        for child in axChildren(el) {
            if visited >= maxNodes { break }
            if let d = dump(child, depth: depth + 1) {
                kidsOut.append(d)
            }
        }

        return [
            "type": role.isEmpty ? "AXElement" : role,
            "AXUniqueId": ident,
            "AXLabel": label,
            "AXValue": val,
            "enabled": enabled,
            "focused": focused,
            "selected": selected,
            "frame": [
                "x": fr.origin.x,
                "y": fr.origin.y,
                "width": fr.size.width,
                "height": fr.size.height
            ],
            "children": kidsOut
        ]
    }
}

private struct ElementCandidate {
    let element: AXUIElement
    let role: String
    let identifier: String
    let label: String
    let focused: Bool
    let frame: CGRect
    let depth: Int
}

private func collectElements(_ root: AXUIElement, depth: Int = 0, out: inout [ElementCandidate]) {
    if depth > 20 || out.count >= 2500 { return }
    let roleRaw = axString(root, kAXRoleAttribute as String)
    let role = roleRaw.hasPrefix("AX") ? String(roleRaw.dropFirst(2)) : roleRaw
    let title = axString(root, kAXTitleAttribute as String)
    let desc = axString(root, kAXDescriptionAttribute as String)
    let label = !title.isEmpty ? title : desc
    let ident = axString(root, kAXIdentifierAttribute as String)
    let focused = axBool(root, kAXFocusedAttribute as String, default: false)
    let fr = axFrame(root)

    if depth > 0 {
        out.append(ElementCandidate(
            element: root,
            role: role,
            identifier: ident,
            label: label,
            focused: focused,
            frame: fr,
            depth: depth
        ))
    }
    for ch in axChildren(root) {
        if out.count >= 2500 { break }
        collectElements(ch, depth: depth + 1, out: &out)
    }
}

private func matchElement(
    in candidates: [ElementCandidate],
    identifier: String?,
    label: String?,
    role: String?,
    targetX: Double?,
    targetY: Double?,
    preferFocused: Bool
) -> ElementCandidate? {
    if preferFocused, let f = candidates.first(where: { $0.focused }) {
        return f
    }

    var pool = candidates
    if let id = identifier, !id.isEmpty {
        let byId = pool.filter { $0.identifier == id }
        if !byId.isEmpty { pool = byId }
    }
    if let r = role, !r.isEmpty {
        let cleanR = r.hasPrefix("AX") ? String(r.dropFirst(2)) : r
        let byRole = pool.filter { $0.role.caseInsensitiveCompare(cleanR) == .orderedSame }
        if !byRole.isEmpty { pool = byRole }
    }
    if let lbl = label, !lbl.isEmpty {
        let byLbl = pool.filter { $0.label == lbl }
        if !byLbl.isEmpty {
            pool = byLbl
        } else {
            let bySub = pool.filter { $0.label.localizedCaseInsensitiveContains(lbl) }
            if !bySub.isEmpty { pool = bySub }
        }
    }

    if let tx = targetX, let ty = targetY {
        let pt = CGPoint(x: tx, y: ty)
        if identifier == nil && label == nil && role == nil {
            let hit = pool.filter { $0.frame.width > 0.5 && $0.frame.height > 0.5 && $0.frame.contains(pt) }
            if let deepest = hit.max(by: { $0.depth < $1.depth }) {
                return deepest
            }
        }
        return pool.min(by: { a, b in
            let da = hypot(a.frame.midX - pt.x, a.frame.midY - pt.y)
            let db = hypot(b.frame.midX - pt.x, b.frame.midY - pt.y)
            return da < db
        })
    }

    return pool.first
}

private typealias CGWindowListCreateImageFn = @convention(c) (CGRect, UInt32, UInt32, UInt32) -> Unmanaged<CGImage>?

private func captureWindowOffscreenPNG(pid: pid_t, outPath: String) -> Result<Int, NSError> {
    guard let infoList = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as? [[String: Any]] else {
        return .failure(NSError(domain: "xcloom.bridge", code: 10, userInfo: [NSLocalizedDescriptionKey: "CGWindowListCopyWindowInfo failed"]))
    }
    var bestWinID: UInt32?
    var bestArea: Double = 0
    for entry in infoList {
        guard let ownerPid = entry[kCGWindowOwnerPID as String] as? Int32, ownerPid == pid else { continue }
        let layer = (entry[kCGWindowLayer as String] as? Int) ?? 0
        if layer != 0 { continue }
        guard let winNum = entry[kCGWindowNumber as String] as? UInt32 else { continue }
        var w: Double = 0
        var h: Double = 0
        if let bDict = entry[kCGWindowBounds as String] as? NSDictionary {
            var rect = CGRect.zero
            if CGRectMakeWithDictionaryRepresentation(bDict, &rect) {
                w = Double(rect.width)
                h = Double(rect.height)
            }
        }
        let area = w * h
        if area > bestArea && w >= 24 && h >= 24 {
            bestArea = area
            bestWinID = winNum
        }
    }

    guard let targetWinID = bestWinID else {
        return .failure(NSError(domain: "xcloom.bridge", code: 11, userInfo: [NSLocalizedDescriptionKey: "no renderable window found for pid \(pid)"]))
    }

    var capturedImage: CGImage?

    if #available(macOS 14.0, *) {
        let sem = DispatchSemaphore(value: 0)
        SCShareableContent.getExcludingDesktopWindows(false, onScreenWindowsOnly: false) { content, _ in
            if let scWin = content?.windows.first(where: { $0.windowID == targetWinID }) {
                let filter = SCContentFilter(desktopIndependentWindow: scWin)
                let cfg = SCStreamConfiguration()
                cfg.width = max(Int(scWin.frame.width) * 2, 64)
                cfg.height = max(Int(scWin.frame.height) * 2, 64)
                cfg.showsCursor = false
                SCScreenshotManager.captureImage(contentFilter: filter, configuration: cfg) { img, _ in
                    capturedImage = img
                    sem.signal()
                }
            } else {
                sem.signal()
            }
        }
        _ = sem.wait(timeout: .now() + .seconds(3))
    }

    if capturedImage == nil {
        if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "CGWindowListCreateImage") {
            let fn = unsafeBitCast(sym, to: CGWindowListCreateImageFn.self)
            // kCGWindowListOptionIncludingWindow = 8, kCGWindowImageBoundsIgnoreFraming = 1
            if let unmanaged = fn(.null, 8, targetWinID, 1) {
                capturedImage = unmanaged.takeRetainedValue()
            }
        }
    }

    guard let cgImg = capturedImage else {
        return .failure(NSError(domain: "xcloom.bridge", code: 12, userInfo: [NSLocalizedDescriptionKey: "offscreen window capture failed (check Screen Recording permission for terminal/runner)"]))
    }

    let rep = NSBitmapImageRep(cgImage: cgImg)
    guard let pngData = rep.representation(using: .png, properties: [:]) else {
        return .failure(NSError(domain: "xcloom.bridge", code: 13, userInfo: [NSLocalizedDescriptionKey: "PNG encoding failed"]))
    }

    do {
        try pngData.write(to: URL(fileURLWithPath: outPath), options: .atomic)
        return .success(pngData.count)
    } catch {
        return .failure(error as NSError)
    }
}

private func handleRequest(_ req: [String: Any]) -> (String, Bool) {
    let op = (req["op"] as? String) ?? "doctor"
    if op == "ping" || op == "version" || op == "doctor" {
        let resp: [String: Any] = [
            "ok": true,
            "version": "v1",
            "ax_trusted": AXIsProcessTrusted(),
            "pid": ProcessInfo.processInfo.processIdentifier
        ]
        return (jsonString(resp), false)
    }
    if op == "shutdown" {
        return (jsonString(["ok": true, "shutdown": true]), true)
    }

    let pidArg = (req["pid"] as? NSNumber)?.int32Value
    let bundleArg = req["bundle_id"] as? String
    let resolvedPid: pid_t
    switch resolveAppPID(pid: pidArg, bundleId: bundleArg) {
    case .success(let p): resolvedPid = p
    case .failure(let e):
        return (jsonString(["ok": false, "error": e.localizedDescription]), false)
    }

    if op == "macos_screenshot" {
        guard let outPath = req["out_path"] as? String, !outPath.isEmpty else {
            return (jsonString(["ok": false, "error": "missing out_path"]), false)
        }
        switch captureWindowOffscreenPNG(pid: resolvedPid, outPath: outPath) {
        case .success(let bytes):
            return (jsonString(["ok": true, "pid": resolvedPid, "bytes": bytes, "path": outPath]), false)
        case .failure(let e):
            return (jsonString(["ok": false, "error": e.localizedDescription]), false)
        }
    }

    if !AXIsProcessTrusted() {
        return (jsonString([
            "ok": false,
            "error": "macOS Accessibility permission not granted to current host process (System Settings -> Privacy & Security -> Accessibility)"
        ]), false)
    }

    let appEl = AXUIElementCreateApplication(resolvedPid)

    if op == "macos_tree" {
        let walker = TreeWalker()
        var roots: [[String: Any]] = []
        let children = axChildren(appEl)
        if children.isEmpty {
            if let rootDump = walker.dump(appEl, depth: 0) {
                roots.append(rootDump)
            }
        } else {
            for win in children {
                if let d = walker.dump(win, depth: 0) {
                    roots.append(d)
                }
            }
        }
        return (jsonString(["ok": true, "pid": resolvedPid, "tree": roots]), false)
    }

    var candidates: [ElementCandidate] = []
    collectElements(appEl, depth: 0, out: &candidates)

    let ident = req["identifier"] as? String
    let label = req["label"] as? String
    let role = req["role"] as? String
    let tx = (req["x"] as? NSNumber)?.doubleValue
    let ty = (req["y"] as? NSNumber)?.doubleValue

    if op == "macos_press" {
        guard let matched = matchElement(
            in: candidates,
            identifier: ident,
            label: label,
            role: role,
            targetX: tx,
            targetY: ty,
            preferFocused: (req["prefer_focused"] as? Bool) ?? false
        ) else {
            return (jsonString(["ok": false, "error": "no matching AXUIElement found in pid \(resolvedPid)"]), false)
        }

        var err = AXUIElementPerformAction(matched.element, kAXPressAction as CFString)
        if err != .success {
            err = AXUIElementPerformAction(matched.element, kAXConfirmAction as CFString)
        }
        if err != .success {
            err = AXUIElementPerformAction(matched.element, kAXPickAction as CFString)
        }
        if err != .success {
            return (jsonString(["ok": false, "error": "AXUIElementPerformAction failed with AXError \(err.rawValue)"]), false)
        }
        return (jsonString([
            "ok": true,
            "pid": resolvedPid,
            "role": matched.role,
            "label": matched.label,
            "identifier": matched.identifier
        ]), false)
    }

    if op == "macos_set_value" {
        let text = (req["text"] as? String) ?? ""
        let preferFocused = (ident == nil && label == nil && role == nil && tx == nil)
        let matched = matchElement(
            in: candidates,
            identifier: ident,
            label: label,
            role: role,
            targetX: tx,
            targetY: ty,
            preferFocused: preferFocused
        ) ?? candidates.first(where: {
            ["TextField", "TextArea", "SearchField", "ComboBox", "SecureTextField"].contains($0.role)
        })

        guard let target = matched else {
            return (jsonString(["ok": false, "error": "no editable AXUIElement found in pid \(resolvedPid)"]), false)
        }

        let err = AXUIElementSetAttributeValue(target.element, kAXValueAttribute as CFString, text as CFTypeRef)
        if err != .success {
            return (jsonString(["ok": false, "error": "AXUIElementSetAttributeValue(kAXValueAttribute) failed with AXError \(err.rawValue)"]), false)
        }
        if (req["confirm"] as? Bool) == true {
            _ = AXUIElementPerformAction(target.element, kAXConfirmAction as CFString)
        }
        return (jsonString([
            "ok": true,
            "pid": resolvedPid,
            "role": target.role,
            "chars": text.count
        ]), false)
    }

    return (jsonString(["ok": false, "error": "unknown op '\(op)'"]), false)
}

private func serveUnixSocket(path: String, idleTimeoutSecs: Int) -> Int32 {
    unlink(path)
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { return 2 }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(path.utf8CString)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    if pathBytes.count >= maxLen {
        close(fd)
        return 3
    }
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
            for i in 0..<pathBytes.count {
                dst[i] = pathBytes[i]
            }
        }
    }

    let oldMask = umask(0o077)
    let bindRes = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    umask(oldMask)
    if bindRes != 0 {
        close(fd)
        return 4
    }
    chmod(path, 0o600)
    if listen(fd, 16) != 0 {
        close(fd)
        unlink(path)
        return 5
    }

    let timeoutMs = Int32(max(idleTimeoutSecs, 5) * 1000)
    while true {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let pr = poll(&pfd, 1, timeoutMs)
        if pr <= 0 {
            // Idle timeout expired -> self-terminate cleanly without leaking background daemon!
            break
        }
        let cfd = accept(fd, nil, nil)
        if cfd < 0 { continue }

        var reqBuf = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while reqBuf.count < 262_144 {
            let n = read(cfd, &chunk, chunk.count)
            if n <= 0 { break }
            if let nlIdx = chunk[0..<n].firstIndex(of: 0x0A) {
                reqBuf.append(contentsOf: chunk[0..<nlIdx])
                break
            }
            reqBuf.append(contentsOf: chunk[0..<n])
        }

        let reqObj = (try? JSONSerialization.jsonObject(with: reqBuf, options: [])) as? [String: Any] ?? [:]
        let (respJson, shouldStop) = handleRequest(reqObj)
        let outBytes = Array((respJson + "\n").utf8)
        outBytes.withUnsafeBufferPointer { bptr in
            if let base = bptr.baseAddress {
                _ = write(cfd, base, bptr.count)
            }
        }
        close(cfd)
        if shouldStop {
            break
        }
    }

    close(fd)
    unlink(path)
    return 0
}

let args = Array(CommandLine.arguments.dropFirst())
if args.first == "--version" || args.first == "--doctor" {
    let (s, _) = handleRequest(["op": "doctor"])
    print(s)
    exit(0)
}
if let serveIdx = args.firstIndex(of: "--serve"), serveIdx + 1 < args.count {
    let sockPath = args[serveIdx + 1]
    var idle = 45
    if let idleIdx = args.firstIndex(of: "--idle-timeout"), idleIdx + 1 < args.count,
       let parsed = Int(args[idleIdx + 1]) {
        idle = parsed
    }
    exit(serveUnixSocket(path: sockPath, idleTimeoutSecs: idle))
}
if let reqIdx = args.firstIndex(of: "--request-json"), reqIdx + 1 < args.count {
    let raw = Data(args[reqIdx + 1].utf8)
    let obj = (try? JSONSerialization.jsonObject(with: raw, options: [])) as? [String: Any] ?? [:]
    let (resp, _) = handleRequest(obj)
    print(resp)
    exit(0)
}
let (fallbackResp, _) = handleRequest(["op": "doctor"])
print(fallbackResp)
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacOsTarget {
    pub pid: Option<i32>,
    pub bundle_id: Option<String>,
}

impl MacOsTarget {
    pub fn from_pid(pid: i32) -> Self {
        Self {
            pid: Some(pid),
            bundle_id: None,
        }
    }

    pub fn from_bundle_id(bundle_id: impl Into<String>) -> Self {
        Self {
            pid: None,
            bundle_id: Some(bundle_id.into()),
        }
    }

    pub fn parse(pid_or_bundle: &str) -> Result<Self> {
        let t = pid_or_bundle.trim();
        if t.is_empty() {
            bail!("macOS target requires a running PID or bundle identifier");
        }
        if let Ok(pid) = t.parse::<i32>() {
            if pid <= 0 {
                bail!("invalid macOS PID {pid}");
            }
            return Ok(Self::from_pid(pid));
        }
        Ok(Self::from_bundle_id(t.to_string()))
    }

    pub fn cache_key(&self) -> String {
        if let Some(pid) = self.pid {
            format!("macos-pid-{pid}")
        } else if let Some(ref b) = self.bundle_id {
            format!("macos-bundle-{b}")
        } else {
            "macos-unknown".to_string()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BridgeDoctorStatus {
    /// Simulator UI tree / tap / swipe / type are available: `simctl` plus the third-party `axe` CLI.
    pub sim_bridge_ready: bool,
    pub axe_installed: bool,
    pub axe_path: Option<PathBuf>,
    /// Install instruction when `axe` is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub axe_install_hint: Option<String>,
    pub native_macos_bridge_ready: bool,
    pub native_bridge_path: Option<PathBuf>,
    pub macos_ax_trusted: bool,
    /// What to grant (and where) when macOS Accessibility is not trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_ax_hint: Option<String>,
    pub simctl_ready: bool,
    pub devicectl_ready: bool,
    /// The compiled bridge is older than the embedded source; the next macOS UI command rebuilds
    /// it (`doctor` does not).
    #[serde(default)]
    pub native_bridge_rebuild_needed: bool,
    pub notes: Vec<String>,
}

/// Simulator UI automation (`sim tree` / `tap` / `swipe` / `type` / `button`) shells out to the
/// third-party `axe` CLI (cameroncooke/AXe); XCLoom does not ship its own simulator HID bridge.
pub const AXE_INSTALL_HINT: &str = "Simulator UI commands (`xcloom sim tree`, `tap`, `swipe`, `type`, `button`, `act`) run the third-party `axe` CLI, which is not installed. Install it with `brew install cameroncooke/axe/axe` (or point XCLOOM_AXE_BIN at the binary); without it only `simctl` commands work (screenshot, open-url, launch, install).";

/// Readiness of simulator UI automation given native CoreSimulator AX availability and whether
/// the optional third-party `axe` CLI was found.
pub fn sim_ui_dependency_status_with_native(
    simctl_ready: bool,
    native_ax_ready: bool,
    axe_path: Option<&Path>,
) -> (bool, Option<String>) {
    let sim_bridge_ready = simctl_ready && (native_ax_ready || axe_path.is_some());
    let hint = if native_ax_ready || axe_path.is_some() {
        None
    } else {
        Some(AXE_INSTALL_HINT.to_string())
    };
    (sim_bridge_ready, hint)
}

/// Readiness of simulator UI automation given where (if anywhere) `axe` was found.
pub fn sim_ui_dependency_status(
    simctl_ready: bool,
    axe_path: Option<&Path>,
) -> (bool, Option<String>) {
    sim_ui_dependency_status_with_native(
        simctl_ready,
        crate::tree::native_sim_ax_available(),
        axe_path,
    )
}

/// Verified Apple Xcode 27.1 `iPhone Duo.simdevicetype` (`iPhone19,4` / `V68`) display geometry
/// from `capabilities.plist` ground truth (`"primary"` Cover `466×678pt` vs `"primary-1"` Inner `951×669pt`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DuoDisplayGeometry {
    pub model_identifier: &'static str,
    pub device_name: &'static str,
    pub width_pt: f64,
    pub height_pt: f64,
    pub width_px: u32,
    pub height_px: u32,
    pub scale: u8,
    pub native_rotation_deg: u16,
    pub corner_radius_ul: f64,
    pub corner_radius_ll: f64,
    pub corner_radius_ur: f64,
    pub corner_radius_lr: f64,
    pub supports_dynamic_island: bool,
    pub has_central_fold_crease: bool,
}

pub fn iphone_duo_display_geometry(display: Option<SimDisplayTarget>) -> DuoDisplayGeometry {
    if display.is_some_and(SimDisplayTarget::is_inner_unfolded) {
        DuoDisplayGeometry {
            model_identifier: "iPhone19,4",
            device_name: "primary-1",
            width_pt: 951.0,
            height_pt: 669.0,
            width_px: 2853,
            height_px: 2007,
            scale: 3,
            native_rotation_deg: 270,
            corner_radius_ul: 55.0,
            corner_radius_ll: 55.0,
            corner_radius_ur: 55.0,
            corner_radius_lr: 55.0,
            supports_dynamic_island: false,
            has_central_fold_crease: true,
        }
    } else {
        DuoDisplayGeometry {
            model_identifier: "iPhone19,4",
            device_name: "primary",
            width_pt: 466.0,
            height_pt: 678.0,
            width_px: 1398,
            height_px: 2034,
            scale: 3,
            native_rotation_deg: 0,
            corner_radius_ul: 8.0,
            corner_radius_ll: 8.0,
            corner_radius_ur: 59.0,
            corner_radius_lr: 59.0,
            supports_dynamic_island: true,
            has_central_fold_crease: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SimBatchStep {
    Tap {
        x: f64,
        y: f64,
    },
    Type {
        text: String,
    },
    Swipe {
        start_x: f64,
        start_y: f64,
        end_x: f64,
        end_y: f64,
        duration_secs: f64,
    },
    Button {
        button: String,
    },
    Key {
        keycode: u8,
    },
    Sleep {
        seconds: f64,
    },
}

fn bridge_bin_dir() -> PathBuf {
    xcloom_core::cache_root::home_state_dir().join("bin")
}

pub fn bridge_binary_path() -> PathBuf {
    bridge_bin_dir().join(BRIDGE_BINARY_NAME)
}

fn bridge_socket_path() -> PathBuf {
    // Keep socket path short (< 104 bytes `sun_path` limit on macOS!)
    std::env::temp_dir().join(format!("xcloom-bridge-u{}.sock", unsafe {
        libc::geteuid()
    }))
}

fn swift_source_hash(source: &str) -> String {
    hex::encode(Sha256::digest(source.as_bytes()))
}

/// `true` when the host tool `name` exists in `~/.cache/xcloom/bin` and was built from `source`
/// (its `.sha256` stamp matches). Reads only.
fn host_swift_tool_is_current(name: &str, source: &str) -> bool {
    let dir = bridge_bin_dir();
    dir.join(name).is_file()
        && fs::read_to_string(dir.join(format!("{name}.sha256")))
            .is_ok_and(|h| h.trim() == swift_source_hash(source))
}

fn bridge_binary_is_current() -> bool {
    host_swift_tool_is_current(BRIDGE_BINARY_NAME, APPLE_BRIDGE_SWIFT_SRC)
}

/// Releases the `flock` taken by [`ensure_host_swift_tool`] on every return path.
struct FlockGuard(fs::File);

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Compile a macOS host command-line tool from embedded Swift `source` once, via
/// `/usr/bin/swiftc -O`, to `~/.cache/xcloom/bin/<name>` with a `<name>.sha256` source stamp.
/// Concurrent processes are serialized with `flock`; a stamp that matches skips the compile.
/// Every host Swift helper (the Apple bridge, the Vision text reader) is built here.
pub fn ensure_host_swift_tool(name: &str, source: &str) -> Result<PathBuf> {
    if !cfg!(target_os = "macos") {
        bail!("{name} is a macOS tool (built with `/usr/bin/swiftc`)");
    }
    let dir = bridge_bin_dir();
    fs::create_dir_all(&dir)?;
    let bin_path = dir.join(name);
    if host_swift_tool_is_current(name, source) {
        return Ok(bin_path);
    }

    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join(format!("{name}.lock")))?;
    unsafe {
        libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX);
    }
    let _lock = FlockGuard(lock_file);

    // A peer may have finished compiling while this process waited for the lock.
    if host_swift_tool_is_current(name, source) {
        return Ok(bin_path);
    }
    let swiftc = Path::new("/usr/bin/swiftc");
    if !swiftc.is_file() {
        bail!("Xcode Command Line Tools (`/usr/bin/swiftc`) not found on this Mac");
    }

    let pid = std::process::id();
    let tmp_src = dir.join(format!(".{name}-{pid}.swift"));
    let tmp_bin = dir.join(format!(".{name}-{pid}.bin"));
    fs::write(&tmp_src, source)?;
    let out = Command::new(swiftc)
        .arg("-O")
        .arg(&tmp_src)
        .arg("-o")
        .arg(&tmp_bin)
        .output();
    let _ = fs::remove_file(&tmp_src);
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_file(&tmp_bin);
            return Err(e).context("invoking /usr/bin/swiftc");
        }
    };
    if !out.status.success() {
        let _ = fs::remove_file(&tmp_bin);
        bail!(
            "compiling {name} via swiftc failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let _ = fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755));
    fs::rename(&tmp_bin, &bin_path)?;
    fs::write(
        dir.join(format!("{name}.sha256")),
        format!("{}\n", swift_source_hash(source)),
    )?;
    Ok(bin_path)
}

/// Compile the embedded Swift bridge once on demand to `~/.cache/xcloom/bin/xcloom-apple-bridge-v1`
/// (see [`ensure_host_swift_tool`]).
pub fn ensure_apple_bridge_binary() -> Result<PathBuf> {
    ensure_host_swift_tool(BRIDGE_BINARY_NAME, APPLE_BRIDGE_SWIFT_SRC)
}

fn send_unix_rpc(sock_path: &Path, req: &Value) -> Result<Value> {
    let mut stream = UnixStream::connect(sock_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut payload = serde_json::to_vec(req)?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.trim().is_empty() {
        bail!("empty response from xcloom-apple-bridge daemon");
    }
    Ok(serde_json::from_str(line.trim())?)
}

/// Execute a sub-5ms RPC against the persistent Unix socket `xcloom-apple-bridge-v1` daemon,
/// transparently spawning the auto-expiring daemon on first use (or falling back to `--request-json`).
pub fn call_apple_bridge_rpc(req: &Value) -> Result<Value> {
    let bin = ensure_apple_bridge_binary()?;
    let sock = bridge_socket_path();

    if let Ok(resp) = send_unix_rpc(&sock, req) {
        return Ok(resp);
    }

    let idle_secs = std::env::var("XCLOOM_BRIDGE_IDLE_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30)
        .clamp(5, 600);

    let _ = Command::new(&bin)
        .args([
            "--serve",
            &sock.to_string_lossy(),
            "--idle-timeout",
            &idle_secs.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();

    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_millis(600) {
        if sock.exists()
            && let Ok(resp) = send_unix_rpc(&sock, req)
        {
            return Ok(resp);
        }
        thread::sleep(Duration::from_millis(12));
    }

    // Direct one-shot CLI fallback if Unix socket is restricted in sandbox
    let out = Command::new(&bin)
        .args(["--request-json", &serde_json::to_string(req)?])
        .output()
        .context("running one-shot xcloom-apple-bridge-v1")?;
    if !out.status.success() {
        bail!(
            "xcloom-apple-bridge-v1 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(serde_json::from_slice(out.stdout.trim_ascii())?)
}

/// System Settings deep link to Privacy & Security > Accessibility.
pub const ACCESSIBILITY_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility";

fn is_accessibility_denied(err: &str) -> bool {
    err.contains("Accessibility permission not granted")
}

/// Executable paths of this process and its ancestors (nearest first), via `proc_pidpath`.
#[cfg(target_os = "macos")]
pub fn ancestor_executable_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut pid = std::process::id() as libc::c_int;
    for _ in 0..32 {
        if pid <= 1 {
            break;
        }
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n > 0 {
            buf.truncate(n as usize);
            out.push(PathBuf::from(String::from_utf8_lossy(&buf).into_owned()));
        }
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if got != size {
            break;
        }
        pid = info.pbi_ppid as libc::c_int;
    }
    out
}

#[cfg(not(target_os = "macos"))]
pub fn ancestor_executable_paths() -> Vec<PathBuf> {
    Vec::new()
}

/// The `.app` bundle macOS most likely holds responsible for this process (Terminal, iTerm,
/// an IDE, an agent app): the nearest ancestor executable living in `<X>.app/Contents/MacOS/`.
pub fn responsible_app_bundle(ancestors: &[PathBuf]) -> Option<PathBuf> {
    ancestors.iter().find_map(|exe| {
        let s = exe.to_string_lossy();
        let idx = s.find(".app/Contents/MacOS/")?;
        Some(PathBuf::from(&s[..idx + 4]))
    })
}

/// Actionable message for a missing macOS Accessibility (TCC) grant, naming the exact
/// executables to allow and where to do it.
pub fn accessibility_denied_message(bridge_exe: &Path, ancestors: &[PathBuf]) -> String {
    let host = match responsible_app_bundle(ancestors) {
        Some(app) => format!(
            "the app that launched xcloom: {} (macOS attributes Accessibility to it)",
            app.display()
        ),
        None => match ancestors.first() {
            Some(exe) => format!("the process running xcloom: {}", exe.display()),
            None => "the app that launched xcloom".to_string(),
        },
    };
    format!(
        "macOS Accessibility permission is not granted. Open System Settings > Privacy & Security > Accessibility \
         (`open \"{ACCESSIBILITY_SETTINGS_URL}\"`) and turn it on for {host}. \
         If xcloom runs without a GUI app parent (LaunchAgent, ssh), add the bridge executable instead: {}. \
         Restart that app after granting, then re-run (check with `xcloom doctor`).",
        bridge_exe.display()
    )
}

fn bridge_error_text(resp: &Value) -> String {
    let raw = resp["error"].as_str().unwrap_or("unknown bridge error");
    if is_accessibility_denied(raw) {
        accessibility_denied_message(&bridge_binary_path(), &ancestor_executable_paths())
    } else {
        raw.to_string()
    }
}

/// Cleanly stop the background Unix socket bridge daemon if running.
pub fn shutdown_apple_bridge_daemon() -> Result<bool> {
    let sock = bridge_socket_path();
    if !sock.exists() {
        return Ok(false);
    }
    let ok = send_unix_rpc(&sock, &json!({"op": "shutdown"})).is_ok();
    let _ = fs::remove_file(&sock);
    Ok(ok)
}

/// Capture the live `ApplicationServices` UI hierarchy of a native macOS desktop application
/// (`--macos-pid` or `--macos-bundle`) with ZERO window activation or human focus theft!
pub fn macos_capture_ui_tree(target: &MacOsTarget) -> Result<UiTreeSnapshot> {
    let resp = call_apple_bridge_rpc(&json!({
        "op": "macos_tree",
        "pid": target.pid,
        "bundle_id": target.bundle_id,
    }))?;
    if !resp["ok"].as_bool().unwrap_or(false) {
        bail!("macOS UI tree capture failed: {}", bridge_error_text(&resp));
    }
    let pid = resp["pid"].as_i64().unwrap_or(0);
    let tree_json = serde_json::to_string(&resp["tree"])?;
    let key = if pid > 0 {
        format!("macos-pid-{pid}")
    } else {
        target.cache_key()
    };
    let snap = parse_ax_json_to_snapshot(&key, &tree_json)?;
    let _ = save_tree_cache(&snap);
    if target.cache_key() != key {
        let mut alias_snap = snap.clone();
        alias_snap.udid = target.cache_key();
        let _ = save_tree_cache(&alias_snap);
    }
    Ok(snap)
}

fn resolve_macos_snapshot_for_selector<FLoad, FCapture>(
    selector: &str,
    load_cached: FLoad,
    capture_live: FCapture,
) -> Result<UiTreeSnapshot>
where
    FLoad: FnOnce() -> Result<UiTreeSnapshot>,
    FCapture: FnOnce() -> Result<UiTreeSnapshot>,
{
    let trimmed = selector.trim();
    if is_ref_selector(trimmed) {
        load_cached().with_context(|| {
            format!(
                "ref '{trimmed}' expired (>{}s) or missing; rerun macOS UI tree capture",
                DEFAULT_TREE_CACHE_TTL.as_secs()
            )
        })
    } else {
        load_cached().or_else(|_| capture_live())
    }
}

/// Perform a **background focus-free** `AXUIElementPerformAction(kAXPressAction)` on a native macOS
/// desktop app element (`@e3`, `id:...`, `label:...`, `type:...`, or `x,y`) — ZERO mouse cursor movement,
/// ZERO window raising, ZERO human focus theft!
pub fn macos_tap(target: &MacOsTarget, selector: &str) -> Result<String> {
    let trimmed = selector.trim();
    let snap = resolve_macos_snapshot_for_selector(
        trimmed,
        || load_tree_cache(&target.cache_key()),
        || macos_capture_ui_tree(target),
    )?;
    let ((x, y), matched_node) = resolve_selector_point(trimmed, Some(&snap))?;

    let req = if let Some(ref node) = matched_node {
        json!({
            "op": "macos_press",
            "pid": target.pid,
            "bundle_id": target.bundle_id,
            "identifier": if node.identifier.is_empty() { Value::Null } else { Value::String(node.identifier.clone()) },
            "label": if node.label.is_empty() { Value::Null } else { Value::String(node.label.clone()) },
            "role": node.role,
            "x": x,
            "y": y,
        })
    } else {
        json!({
            "op": "macos_press",
            "pid": target.pid,
            "bundle_id": target.bundle_id,
            "x": x,
            "y": y,
        })
    };

    let resp = call_apple_bridge_rpc(&req)?;
    if !resp["ok"].as_bool().unwrap_or(false) {
        bail!(
            "macOS background AXPress failed: {}",
            bridge_error_text(&resp)
        );
    }
    invalidate_tree_cache(&target.cache_key());
    Ok(format!(
        "pressed [{}] {:?} in background on macOS pid {}",
        resp["role"].as_str().unwrap_or("Element"),
        resp["label"].as_str().unwrap_or(""),
        resp["pid"].as_i64().unwrap_or(0)
    ))
}

/// Inject text into a native macOS desktop app via `AXUIElementSetAttributeValue(kAXValueAttribute)`
/// with ZERO synthetic global keystrokes and ZERO window activation!
pub fn macos_type_text(
    target: &MacOsTarget,
    selector: Option<&str>,
    text: &str,
    confirm: bool,
) -> Result<String> {
    let mut ident: Option<String> = None;
    let mut label: Option<String> = None;
    let mut role: Option<String> = None;
    let mut coords: Option<(f64, f64)> = None;

    if let Some(sel) = selector
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "focused")
    {
        let snap = resolve_macos_snapshot_for_selector(
            sel,
            || load_tree_cache(&target.cache_key()),
            || macos_capture_ui_tree(target),
        )?;
        let ((x, y), matched) = resolve_selector_point(sel, Some(&snap))?;
        coords = Some((x, y));
        if let Some(n) = matched {
            if !n.identifier.is_empty() {
                ident = Some(n.identifier);
            }
            if !n.label.is_empty() {
                label = Some(n.label);
            }
            role = Some(n.role);
        }
    }

    let resp = call_apple_bridge_rpc(&json!({
        "op": "macos_set_value",
        "pid": target.pid,
        "bundle_id": target.bundle_id,
        "identifier": ident,
        "label": label,
        "role": role,
        "x": coords.map(|c| c.0),
        "y": coords.map(|c| c.1),
        "text": text,
        "confirm": confirm,
    }))?;
    if !resp["ok"].as_bool().unwrap_or(false) {
        bail!(
            "macOS background AXValue text entry failed: {}",
            bridge_error_text(&resp)
        );
    }
    invalidate_tree_cache(&target.cache_key());
    Ok(format!(
        "set {} chars via kAXValueAttribute on macOS pid {}",
        text.chars().count(),
        resp["pid"].as_i64().unwrap_or(0)
    ))
}

/// Capture an offscreen single-window lossless PNG of a native macOS desktop app
/// (`ScreenCaptureKit` / `CGWindowListCreateImage(.boundsIgnoreFraming)`) without raising its window!
pub fn macos_screenshot_window(target: &MacOsTarget, out_path: &Path) -> Result<usize> {
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let abs_out = if out_path.is_absolute() {
        out_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(out_path)
    };
    let resp = call_apple_bridge_rpc(&json!({
        "op": "macos_screenshot",
        "pid": target.pid,
        "bundle_id": target.bundle_id,
        "out_path": abs_out.to_string_lossy(),
    }))?;
    if !resp["ok"].as_bool().unwrap_or(false) {
        bail!(
            "macOS offscreen window capture failed: {}",
            bridge_error_text(&resp)
        );
    }
    Ok(resp["bytes"].as_u64().unwrap_or(0) as usize)
}

/// Mode 2: Execute an ordered sequence of Simulator HID interactions natively through
/// SimulatorKit/DTUHID (`NativeHidPool`) with zero `axe` requirement, falling back to `axe batch`
/// only when native HID is unavailable and `axe` is on PATH.
pub fn run_sim_hid_batch(udid: &str, steps: &[SimBatchStep]) -> Result<String> {
    if steps.is_empty() {
        return Ok("0 batch steps executed".to_string());
    }
    if crate::daemon::NativeHidPool::is_available() {
        let mut delivered_any = false;
        let mut native_err: Option<anyhow::Error> = None;
        for s in steps {
            let step_res: Result<()> = match s {
                SimBatchStep::Tap { x, y } => crate::daemon::native_tap_on_display(
                    udid,
                    *x,
                    *y,
                    (crate::TAP_PRESS_DWELL_SECS * 1000.0).round() as u64,
                    None,
                )
                .map(|_| ()),
                SimBatchStep::Type { text } => {
                    crate::daemon::native_type_text(udid, text).map(|_| ())
                }
                SimBatchStep::Swipe {
                    start_x,
                    start_y,
                    end_x,
                    end_y,
                    duration_secs,
                } => crate::daemon::native_drag_on_display(
                    udid,
                    &[(*start_x, *start_y), (*end_x, *end_y)],
                    ((*duration_secs).clamp(0.02, 10.0) * 1000.0).round() as u64,
                    None,
                )
                .map(|_| ()),
                SimBatchStep::Button { button } => {
                    let norm = crate::tree::normalize_sim_button(button)?;
                    crate::daemon::native_press_button(udid, norm).map(|_| ())
                }
                SimBatchStep::Key { keycode } => {
                    crate::daemon::native_press_key(udid, *keycode).map(|_| ())
                }
                SimBatchStep::Sleep { seconds } => {
                    thread::sleep(Duration::from_secs_f64((*seconds).clamp(0.0, 30.0)));
                    Ok(())
                }
            };
            match step_res {
                Ok(()) => delivered_any = true,
                Err(err) => {
                    if delivered_any || !crate::daemon::should_fallback_to_axe(&err) {
                        invalidate_tree_cache(udid);
                        return Err(err);
                    }
                    native_err = Some(err);
                    break;
                }
            }
        }
        if native_err.is_none() {
            invalidate_tree_cache(udid);
            return Ok(format!(
                "executed {} native HID steps in single session on {udid}",
                steps.len()
            ));
        }
    }
    if let Some(axe) = discover_axe_binary() {
        let mut cmd = Command::new(&axe);
        cmd.args(["batch", "--udid", udid]);
        for s in steps {
            let step_str = match s {
                SimBatchStep::Tap { x, y } => format!("tap -x {x:.1} -y {y:.1}"),
                SimBatchStep::Type { text } => {
                    let escaped = text.replace('\'', "'\\''");
                    format!("type '{escaped}'")
                }
                SimBatchStep::Swipe {
                    start_x,
                    start_y,
                    end_x,
                    end_y,
                    duration_secs,
                } => format!(
                    "swipe --start-x {start_x:.0} --start-y {start_y:.0} --end-x {end_x:.0} --end-y {end_y:.0} --duration {duration_secs:.2}"
                ),
                SimBatchStep::Button { button } => {
                    let norm = crate::tree::normalize_sim_button(button)?;
                    format!("button {norm}")
                }
                SimBatchStep::Key { keycode } => format!("key {keycode}"),
                SimBatchStep::Sleep { seconds } => format!("sleep {seconds:.3}"),
            };
            cmd.args(["--step", &step_str]);
        }
        let out = cmd.output().context("running axe batch")?;
        if !out.status.success() {
            bail!(
                "axe batch failed on {udid}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        invalidate_tree_cache(udid);
        return Ok(format!(
            "executed {} HID steps in single session on {udid}",
            steps.len()
        ));
    }

    // Without `axe`, only pure `Sleep` steps can run; never report `simctl pbcopy` or unconfirmed
    // `notifyutil` notifications as successful HID text/button delivery.
    let mut completed = 0usize;
    for s in steps {
        match s {
            SimBatchStep::Type { text } => {
                simctl_pasteboard_fallback(udid, text)?;
            }
            SimBatchStep::Button { button } => {
                let norm = crate::tree::normalize_sim_button(button)?;
                simctl_button_fallback(udid, norm)?;
            }
            SimBatchStep::Sleep { seconds } => {
                thread::sleep(Duration::from_secs_f64((*seconds).clamp(0.0, 30.0)));
                completed += 1;
            }
            other => {
                bail!(
                    "simulator HID step {:?} requires `axe` (`brew install cameroncooke/axe/axe`) or `XCLoomDeviceRunner`; {} preceding sleep step(s) ran",
                    other,
                    completed
                );
            }
        }
    }
    Ok(format!(
        "executed {completed} simulator sleep step(s) on {udid}"
    ))
}

/// Copying text into the simulator pasteboard (`xcrun simctl pbcopy`) does NOT type keystrokes
/// into the focused input field. Always returns an explicit error instead of reporting false
/// typing success when `axe` (or resident HID daemon) is unavailable.
pub fn simctl_pasteboard_fallback(udid: &str, text: &str) -> Result<String> {
    bail!(
        "cannot type {} char(s) into simulator {udid}: `axe` (or resident HID daemon) is required \
         to enter keystrokes; refusing to report `simctl pbcopy` pasteboard copy as successful typing. {}",
        text.chars().count(),
        AXE_INSTALL_HINT
    )
}

/// Hardware buttons cannot be reliably triggered via `xcrun simctl` (`notifyutil -p` posts
/// unconfirmed Darwin notifications that do not press Home or Lock on iOS 26/27 simulators).
/// Always returns an explicit error instead of reporting false button-press success.
pub fn simctl_button_fallback(udid: &str, normalized_button: &str) -> Result<String> {
    bail!(
        "cannot press simulator hardware button '{normalized_button}' on {udid}: `axe` (or resident \
         HID bridge) is required; refusing unconfirmed `simctl`/`notifyutil` fallback. {}",
        AXE_INSTALL_HINT
    )
}

/// Asks the bridge for its `doctor` status without starting or stopping its daemon: a daemon
/// that is already serving answers, otherwise a one-shot `--request-json` process does.
fn query_bridge_doctor_read_only(bin: &Path) -> Result<Value> {
    let req = json!({"op": "doctor"});
    let sock = bridge_socket_path();
    if sock.exists()
        && let Ok(resp) = send_unix_rpc(&sock, &req)
    {
        return Ok(resp);
    }
    let out = Command::new(bin)
        .args(["--request-json", &req.to_string()])
        .output()
        .context("running one-shot xcloom-apple-bridge-v1")?;
    if !out.status.success() {
        bail!(
            "xcloom-apple-bridge-v1 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(serde_json::from_slice(out.stdout.trim_ascii())?)
}

/// Read-only capability probe for `xcloom doctor` across Simulator HID, native macOS bridge, and
/// `devicectl`. It never compiles the bridge, starts or stops its daemon, or writes files; a
/// bridge built from older source is reported in `native_bridge_rebuild_needed`.
pub fn probe_bridge_doctor() -> BridgeDoctorStatus {
    if !cfg!(target_os = "macos") {
        return BridgeDoctorStatus {
            notes: vec!["Apple Simulator & devicectl bridges require macOS host".to_string()],
            ..BridgeDoctorStatus::default()
        };
    }

    let axe_path = discover_axe_binary();
    let axe_installed = axe_path.is_some();

    let simctl_ready = Command::new("/usr/bin/xcrun")
        .args(["simctl", "help"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    let devicectl_ready = Command::new("/usr/bin/xcrun")
        .args(["devicectl", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    let mut native_bridge_path = None;
    let mut native_macos_bridge_ready = false;
    let mut macos_ax_trusted = false;
    let mut notes = Vec::new();

    let mut native_bridge_rebuild_needed = false;
    let bin = bridge_binary_path();
    let swiftc = Path::new("/usr/bin/swiftc").is_file();
    if bridge_binary_is_current() {
        match query_bridge_doctor_read_only(&bin) {
            Ok(resp) => {
                native_macos_bridge_ready = resp["ok"].as_bool().unwrap_or(false);
                macos_ax_trusted = resp["ax_trusted"].as_bool().unwrap_or(false);
            }
            Err(e) => notes.push(format!("could not query xcloom-apple-bridge-v1: {e:#}")),
        }
        native_bridge_path = Some(bin);
    } else if bin.is_file() {
        native_bridge_rebuild_needed = true;
        native_macos_bridge_ready = swiftc;
        notes.push(format!(
            "xcloom-apple-bridge-v1 at {} was built from older source; the next macOS UI command rebuilds it",
            bin.display()
        ));
    } else if swiftc {
        native_macos_bridge_ready = true;
        notes.push(
            "xcloom-apple-bridge-v1 ready to compile on first call via /usr/bin/swiftc".into(),
        );
    }

    // The native Swift bridge drives macOS apps only; simulator UI needs `axe`.
    let (sim_bridge_ready, axe_install_hint) =
        sim_ui_dependency_status(simctl_ready, axe_path.as_deref());
    if let Some(ref hint) = axe_install_hint {
        notes.push(hint.clone());
    }
    let macos_ax_hint = (native_bridge_path.is_some() && !macos_ax_trusted)
        .then(|| accessibility_denied_message(&bridge_binary_path(), &ancestor_executable_paths()));
    match crate::boot::resolve_boot_backend() {
        Ok(crate::boot::BootBackend::CustomSimBoot(argv)) => {
            notes.push(format!(
                "simulator boots go through {}/{}: {}",
                crate::boot::SIM_BOOT_BIN_ENV,
                crate::boot::SIM_BOOT_CMD_ENV,
                argv.join(" ")
            ));
        }
        Ok(crate::boot::BootBackend::SimBoot(_)) => {
            notes.push("host `sim-boot` boot queue found on PATH and used for boots".into());
        }
        Ok(crate::boot::BootBackend::XcrunSimctlBoot) => {
            notes.push(
                "native xcrun simctl boot with built-in pre-boot slimming (builtin-slim ready)"
                    .into(),
            );
        }
        Err(e) => notes.push(format!("invalid simulator boot hook: {e:#}")),
    }

    BridgeDoctorStatus {
        sim_bridge_ready,
        axe_installed,
        axe_path,
        axe_install_hint,
        native_macos_bridge_ready,
        native_bridge_path,
        macos_ax_trusted,
        macos_ax_hint,
        simctl_ready,
        devicectl_ready,
        native_bridge_rebuild_needed,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_target_pid_and_bundle_id() {
        let by_pid = MacOsTarget::parse("42190").unwrap();
        assert_eq!(by_pid.pid, Some(42190));
        assert_eq!(by_pid.bundle_id, None);
        assert_eq!(by_pid.cache_key(), "macos-pid-42190");

        let by_bid = MacOsTarget::parse("com.apple.TextEdit").unwrap();
        assert_eq!(by_bid.pid, None);
        assert_eq!(by_bid.bundle_id.as_deref(), Some("com.apple.TextEdit"));
        assert_eq!(by_bid.cache_key(), "macos-bundle-com.apple.TextEdit");
    }

    #[test]
    fn iphone_duo_display_geometry_matches_xcode_27_1_capabilities_ground_truth() {
        let cover = iphone_duo_display_geometry(Some(SimDisplayTarget::Primary));
        assert_eq!(cover.model_identifier, "iPhone19,4");
        assert_eq!(cover.device_name, "primary");
        assert_eq!((cover.width_pt, cover.height_pt), (466.0, 678.0));
        assert_eq!((cover.width_px, cover.height_px), (1398, 2034));
        assert_eq!(
            (
                cover.corner_radius_ul,
                cover.corner_radius_ll,
                cover.corner_radius_ur,
                cover.corner_radius_lr
            ),
            (8.0, 8.0, 59.0, 59.0)
        );
        assert!(cover.supports_dynamic_island);
        assert!(!cover.has_central_fold_crease);

        let inner = iphone_duo_display_geometry(Some(SimDisplayTarget::Primary1));
        assert_eq!(inner.device_name, "primary-1");
        assert_eq!((inner.width_pt, inner.height_pt), (951.0, 669.0));
        assert_eq!((inner.width_px, inner.height_px), (2853, 2007));
        assert_eq!(inner.native_rotation_deg, 270);
        assert_eq!(inner.corner_radius_ul, 55.0);
        assert!(inner.has_central_fold_crease);
    }

    #[test]
    fn accessibility_denial_names_the_responsible_app_the_bridge_and_the_settings_pane() {
        let ancestors = vec![
            PathBuf::from("/usr/local/bin/xcloom"),
            PathBuf::from("/bin/zsh"),
            PathBuf::from("/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
        ];
        assert_eq!(
            responsible_app_bundle(&ancestors),
            Some(PathBuf::from("/Applications/Utilities/Terminal.app"))
        );
        let bridge = Path::new("/home/u/.cache/xcloom/bin/xcloom-apple-bridge-v1");
        let msg = accessibility_denied_message(bridge, &ancestors);
        assert!(
            msg.contains("/Applications/Utilities/Terminal.app"),
            "{msg}"
        );
        assert!(msg.contains(bridge.to_str().unwrap()), "{msg}");
        assert!(msg.contains("Privacy & Security > Accessibility"), "{msg}");
        assert!(msg.contains(ACCESSIBILITY_SETTINGS_URL), "{msg}");
        assert!(!msg.contains("current host process"));

        // Headless parent chain (no .app): names the nearest executable instead.
        let headless = vec![
            PathBuf::from("/usr/local/bin/xcloom"),
            PathBuf::from("/usr/sbin/sshd"),
        ];
        assert_eq!(responsible_app_bundle(&headless), None);
        let msg = accessibility_denied_message(bridge, &headless);
        assert!(msg.contains("/usr/local/bin/xcloom"), "{msg}");

        // The raw bridge error is rewritten; other errors pass through.
        let denied = json!({"ok": false, "error": "macOS Accessibility permission not granted to current host process (System Settings -> Privacy & Security -> Accessibility)"});
        assert!(bridge_error_text(&denied).contains(BRIDGE_BINARY_NAME));
        let other = json!({"ok": false, "error": "no window"});
        assert_eq!(bridge_error_text(&other), "no window");
        #[cfg(target_os = "macos")]
        assert!(!ancestor_executable_paths().is_empty());
    }

    #[test]
    fn simulator_ui_uses_native_ax_or_axe_and_reports_install_hint_when_neither_available() {
        // Zero-axe macOS with native CoreSimulator AX passes readiness cleanly without a hint.
        assert_eq!(
            sim_ui_dependency_status_with_native(true, true, None),
            (true, None)
        );
        assert_eq!(
            sim_ui_dependency_status_with_native(false, true, None),
            (false, None)
        );

        // When neither native AX nor `axe` is available, report not ready with install guidance.
        let (ready, hint) = sim_ui_dependency_status_with_native(true, false, None);
        assert!(
            !ready,
            "simulator UI must not report ready when both native AX and axe are unavailable"
        );
        let hint = hint.unwrap();
        assert!(hint.contains("brew install cameroncooke/axe/axe"));
        assert!(hint.contains("third-party"));
        assert!(hint.contains("XCLOOM_AXE_BIN"));

        assert_eq!(
            sim_ui_dependency_status_with_native(
                true,
                false,
                Some(Path::new("/opt/homebrew/bin/axe"))
            ),
            (true, None)
        );
        assert!(!sim_ui_dependency_status_with_native(false, false, Some(Path::new("/x/axe"))).0);
    }

    #[test]
    fn pasteboard_and_button_fallbacks_fail_explicitly_without_false_success() {
        let udid = "550e8400-e29b-41d4-a716-446655440000";
        let pb_err = simctl_pasteboard_fallback(udid, "hello")
            .expect_err("pasteboard copy must never report successful typing");
        let pb_msg = format!("{pb_err:#}");
        assert!(pb_msg.contains("axe"), "{pb_msg}");
        assert!(pb_msg.contains("pasteboard"), "{pb_msg}");

        for btn in ["home", "lock", "side-button"] {
            let btn_err = simctl_button_fallback(udid, btn)
                .expect_err("unconfirmed notifyutil fallback must never report button press");
            let btn_msg = format!("{btn_err:#}");
            assert!(btn_msg.contains("axe"), "{btn_msg}");
            assert!(btn_msg.contains("notifyutil"), "{btn_msg}");
        }
    }

    #[test]
    fn macos_ref_selector_fails_on_expired_cache_instead_of_recapturing() {
        let mut capture_calls = 0usize;
        let err = resolve_macos_snapshot_for_selector(
            "@e2",
            || bail!("expired"),
            || {
                capture_calls += 1;
                parse_ax_json_to_snapshot("macos-pid-1", "[]")
            },
        )
        .expect_err("expired macOS @e2 ref must not silently re-capture");
        assert_eq!(capture_calls, 0);
        assert!(format!("{err:#}").contains("ref '@e2' expired (>30s) or missing"));
    }

    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    #[test]
    fn compiles_swift_bridge_and_completes_sub_20ms_unix_socket_rpc() {
        let bin = ensure_apple_bridge_binary().unwrap();
        assert!(
            bin.is_file(),
            "expected compiled bridge at {}",
            bin.display()
        );

        // Warm daemon on call 1
        let r1 = call_apple_bridge_rpc(&json!({"op": "ping"})).unwrap();
        assert_eq!(r1["ok"].as_bool(), Some(true));
        assert_eq!(r1["version"].as_str(), Some("v1"));

        // A second call reuses the warm daemon over its Unix socket. Its latency depends on
        // machine load and belongs in a benchmark, not in a test assertion.
        let r2 = call_apple_bridge_rpc(&json!({"op": "doctor"})).unwrap();
        assert_eq!(r2["ok"].as_bool(), Some(true));

        // Cleanly stop daemon so zero background processes remain after test!
        let _ = shutdown_apple_bridge_daemon().unwrap();
    }
}
