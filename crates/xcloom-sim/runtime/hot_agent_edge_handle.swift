#if DEBUG
#if XCLOOM_SEPARATE_OVERLAY_MODULE
import Foundation
import Dispatch
import QuartzCore
import ObjectiveC.runtime
#if canImport(UIKit)
import UIKit
#endif
#if canImport(SwiftUI)
import SwiftUI
#endif
#if canImport(AVFoundation)
import AVFoundation
#endif
#if canImport(CryptoKit)
import CryptoKit
#endif
import XCLoomHotKernel
#else
#if canImport(AVFoundation)
import AVFoundation
#endif
#endif

// MARK: - 15s Flight Recorder, Optional URLSession Rewrite, Overlay Bootstrap & Voice Note Lifecycle
//
// Compiled either standalone into `libXCLoomDevOverlay.dylib` (`-DXCLOOM_SEPARATE_OVERLAY_MODULE`)
// or concatenated after `XCLOOM_HOT_KERNEL_SWIFT` for single-file SPM exports.

/// C entry point invoked by `libXCLoomDevOverlay.dylib`'s `__attribute__((constructor))`
/// bootstrapper so interactive `.dev` overlay hooks register cleanly against `libXCLoomHotKernel.dylib`.
@_cdecl("xcloom_dev_overlay_autostart")
public func xcloomDevOverlayAutostart() {
    XCLoomDevOverlayBootstrap.registerIfNeeded()
}

enum XCLoomDevOverlayBootstrap {
    private static let lock = NSLock()
    private nonisolated(unsafe) static var registered = false

    static func registerIfNeeded() {
        let shouldRegister = lock.withLock { () -> Bool in
            if registered { return false }
            registered = true
            return true
        }
        guard shouldRegister else { return }

        XCLoomDeviceFlightRecorder.shared.installObserversIfNeeded()
        // Opt-in only: NEVER unconditionally swizzle URLSessionConfiguration unless branch API
        // rewriting (`XCLOOM_API_BASE_URL`) or network blackbox recording (`XCLOOM_NET_RECORD=1`)
        // is explicitly enabled.
        XCLoomHotAgentApiRewriteProtocol.installSessionHooksIfOptedIn()

        var hooks = XCLoomHotKernelOverlayHooks()
        hooks.onBreadcrumb = { kind, target, metadata in
            XCLoomDeviceFlightRecorder.shared.recordBreadcrumb(
                kind: kind,
                target: target,
                metadata: metadata
            )
        }
        #if canImport(UIKit) && !os(watchOS)
        hooks.onAgentStarted = {
            if XCLoomHotAgent.isDevShellModeEnabled() {
                XCLoomDevEdgeHandleController.shared.attachIfNeeded()
            }
        }
        hooks.onBeforeBranchSwitch = { routeKey, previousBranchId in
            XCLoomDevEdgeHandleController.shared.captureBeforeSwitchSnapshot(
                routeKey: routeKey,
                previousBranchId: previousBranchId
            )
        }
        hooks.onDidSwitchBranch = { branchId, agentSessionId in
            XCLoomDevEdgeHandleController.shared.didSwitchBranch(
                branchId: branchId,
                agentSessionId: agentSessionId
            )
        }
        hooks.isOverlayWindow = { window in
            window is XCLoomDevEdgeHandleWindow
        }
        #endif
        XCLoomHotAgent.shared.registerOverlayHooks(hooks)
    }
}

/// Outgoing `URLSession` API base rewriter (`XCLOOM_API_BASE_URL`) + opt-in 15s HTTP/SSE flight
/// recorder injector for `URLSessionConfiguration.default` and `.ephemeral`. Lives ONLY in
/// `libXCLoomDevOverlay.dylib` (never bundled under `--no-overlay`) and installs only when
/// explicitly opted in.
final class XCLoomHotAgentApiRewriteProtocol: URLProtocol, @unchecked Sendable {
    static let handledMarkerKey = "XCLoomHotAgentHandledRequest"
    private static let installLock = NSLock()
    private nonisolated(unsafe) static var installed = false
    private let forwardState = ForwardState()

    private final class ForwardState: @unchecked Sendable {
        let lock = NSRecursiveLock()
        var stopped = false
        weak var owner: XCLoomHotAgentApiRewriteProtocol?
        var forwardTask: URLSessionDataTask?
        var forwardSession: URLSession?
        var emittedResponse = false
        var statusCode: Int = 200
        var responseHeaders: [String: String] = [:]
        var capturedBody = Data()
    }

    static func installSessionHooksIfOptedIn() {
        let shouldInstall = (XCLoomRuntimeConfigStore.shared.apiBaseUrl != nil)
            || XCLoomDeviceFlightRecorder.shared.isRecordingEnabled
        guard shouldInstall else { return }
        installSessionHooksIfNeeded()
    }

    static func installSessionHooksIfNeeded() {
        installLock.lock()
        defer { installLock.unlock() }
        if installed { return }
        installed = true
        _ = URLProtocol.registerClass(XCLoomHotAgentApiRewriteProtocol.self)
        guard let meta = object_getClass(URLSessionConfiguration.self) else { return }
        let pairs: [(Selector, Selector)] = [
            (#selector(getter: URLSessionConfiguration.default), #selector(getter: URLSessionConfiguration.xcloom_hotAgentDefaultSessionConfig)),
            (#selector(getter: URLSessionConfiguration.ephemeral), #selector(getter: URLSessionConfiguration.xcloom_hotAgentEphemeralSessionConfig))
        ]
        for (origSel, swizSel) in pairs {
            if let m1 = class_getClassMethod(meta, origSel),
               let m2 = class_getClassMethod(meta, swizSel) {
                method_exchangeImplementations(m1, m2)
            }
        }
    }

    static func activeApiBaseUrl() -> String? {
        XCLoomRuntimeConfigStore.shared.apiBaseUrl
    }

    static func isHostAllowedForApiRewrite(_ url: URL, apiBase: String) -> Bool {
        guard let reqHost = url.host?.lowercased(), !reqHost.isEmpty else { return false }
        let reqHostPort: String = {
            if let p = url.port { return "\(reqHost):\(p)" }
            return reqHost
        }()
        let entries = XCLoomRuntimeConfigStore.shared.apiRewriteHosts
        if !entries.isEmpty {
            for entry in entries {
                if entry.hasPrefix("*.") {
                    let suffix = String(entry.dropFirst(1))
                    if reqHost.hasSuffix(suffix) && reqHost.count > suffix.count { return true }
                } else if entry.hasPrefix(".") {
                    if reqHost.hasSuffix(entry) && reqHost.count > entry.count { return true }
                } else if reqHost == entry || reqHostPort == entry {
                    return true
                }
            }
            return false
        }
        guard let baseHost = URL(string: apiBase)?.host?.lowercased(), !baseHost.isEmpty else {
            return false
        }
        return reqHost == baseHost
    }

    private static func isInternalTunnelOrAgentRequest(_ url: URL) -> Bool {
        if url.path.hasPrefix("/v1/edge/rooms/") { return true }
        if let tunnel = XCLoomRuntimeConfigStore.shared.tunnelUrl,
           !tunnel.isEmpty,
           url.absoluteString.hasPrefix(tunnel) {
            return true
        }
        return false
    }

    override class func canInit(with request: URLRequest) -> Bool {
        guard URLProtocol.property(forKey: handledMarkerKey, in: request) == nil,
              let url = request.url,
              let scheme = url.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"),
              !isInternalTunnelOrAgentRequest(url) else {
            return false
        }
        let cRuntimeOwnsRewrite = (NSClassFromString("XCLoomBranchApiRewriteProtocol") != nil)
        let shouldRewrite: Bool = {
            guard !cRuntimeOwnsRewrite, let apiBase = activeApiBaseUrl() else { return false }
            if url.absoluteString.hasPrefix(apiBase) { return false }
            return isHostAllowedForApiRewrite(url, apiBase: apiBase)
        }()
        let shouldRecordBlackbox = XCLoomDeviceFlightRecorder.shared.isRecordingEnabled
        return shouldRewrite || shouldRecordBlackbox
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        guard let mutable = (request as NSURLRequest).mutableCopy() as? NSMutableURLRequest else {
            return
        }
        URLProtocol.setProperty(true, forKey: Self.handledMarkerKey, in: mutable)
        let cRuntimeOwnsRewrite = (NSClassFromString("XCLoomBranchApiRewriteProtocol") != nil)
        if !cRuntimeOwnsRewrite,
           let apiBase = Self.activeApiBaseUrl(),
           let origUrl = request.url,
           !origUrl.absoluteString.hasPrefix(apiBase),
           Self.isHostAllowedForApiRewrite(origUrl, apiBase: apiBase),
           var targetComps = URLComponents(string: apiBase),
           let origComps = URLComponents(url: origUrl, resolvingAgainstBaseURL: false) {
            let prefixPath = targetComps.percentEncodedPath
            targetComps.percentEncodedPath = prefixPath + origComps.percentEncodedPath
            targetComps.percentEncodedQuery = origComps.percentEncodedQuery
            if let rewritten = targetComps.url {
                mutable.url = rewritten
                if let host = origUrl.host {
                    mutable.setValue(host, forHTTPHeaderField: "X-XCLoom-Original-Host")
                }
            }
        }
        let finalReq = mutable as URLRequest
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = (cfg.protocolClasses ?? []).filter { $0 != XCLoomHotAgentApiRewriteProtocol.self }
        let delegate = ForwardAndRecordDelegate(state: forwardState, originalRequest: finalReq)
        let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
        let task = session.dataTask(with: finalReq)
        let alreadyStopped: Bool = forwardState.lock.withLock {
            if forwardState.stopped {
                return true
            }
            forwardState.owner = self
            forwardState.forwardSession = session
            forwardState.forwardTask = task
            return false
        }
        if alreadyStopped {
            task.cancel()
            session.invalidateAndCancel()
            return
        }
        task.resume()
    }

    override func stopLoading() {
        let (task, session): (URLSessionDataTask?, URLSession?) = forwardState.lock.withLock {
            forwardState.stopped = true
            forwardState.owner = nil
            let t = forwardState.forwardTask
            let s = forwardState.forwardSession
            forwardState.forwardTask = nil
            forwardState.forwardSession = nil
            return (t, s)
        }
        task?.cancel()
        session?.invalidateAndCancel()
    }

    private final class ForwardAndRecordDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        let state: ForwardState
        let originalRequest: URLRequest
        private static let maxRecordedBodyBytes = 512 * 1024

        init(state: ForwardState, originalRequest: URLRequest) {
            self.state = state
            self.originalRequest = originalRequest
        }

        private func emitResponseIfNeededLocked(_ task: URLSessionTask) {
            guard !state.stopped, !state.emittedResponse,
                  let proto = state.owner,
                  let resp = task.response else { return }
            state.emittedResponse = true
            if let http = resp as? HTTPURLResponse {
                state.statusCode = http.statusCode
                for (k, v) in http.allHeaderFields {
                    state.responseHeaders[String(describing: k).lowercased()] = String(describing: v)
                }
            }
            proto.client?.urlProtocol(proto, didReceive: resp, cacheStoragePolicy: .notAllowed)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            state.lock.withLock {
                guard !state.stopped, let proto = state.owner else { return }
                emitResponseIfNeededLocked(dataTask)
                guard !state.stopped else { return }
                if state.capturedBody.count < Self.maxRecordedBodyBytes {
                    let rem = Self.maxRecordedBodyBytes - state.capturedBody.count
                    state.capturedBody.append(data.prefix(rem))
                }
                proto.client?.urlProtocol(proto, didLoad: data)
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            let recordPayload: (Int, [String: String], Data)? = state.lock.withLock {
                defer {
                    state.owner = nil
                    state.forwardTask = nil
                    state.forwardSession = nil
                }
                guard !state.stopped, let proto = state.owner else { return nil }
                if let err = error {
                    proto.client?.urlProtocol(proto, didFailWithError: err)
                    return nil
                }
                emitResponseIfNeededLocked(task)
                guard !state.stopped else { return nil }
                proto.client?.urlProtocolDidFinishLoading(proto)
                return (state.statusCode, state.responseHeaders, state.capturedBody)
            }
            if let (status, headers, body) = recordPayload,
               XCLoomDeviceFlightRecorder.shared.isRecordingEnabled {
                XCLoomDeviceFlightRecorder.shared.recordCompletedHttpExchange(
                    request: originalRequest,
                    status: status,
                    responseHeaders: headers,
                    responseBody: body
                )
            }
            session.finishTasksAndInvalidate()
        }
    }
}

extension URLSessionConfiguration {
    @objc fileprivate class var xcloom_hotAgentDefaultSessionConfig: URLSessionConfiguration {
        let cfg = self.xcloom_hotAgentDefaultSessionConfig
        var classes = cfg.protocolClasses ?? []
        if !classes.contains(where: { $0 == XCLoomHotAgentApiRewriteProtocol.self }) {
            classes.insert(XCLoomHotAgentApiRewriteProtocol.self, at: 0)
            cfg.protocolClasses = classes
        }
        return cfg
    }

    @objc fileprivate class var xcloom_hotAgentEphemeralSessionConfig: URLSessionConfiguration {
        let cfg = self.xcloom_hotAgentEphemeralSessionConfig
        var classes = cfg.protocolClasses ?? []
        if !classes.contains(where: { $0 == XCLoomHotAgentApiRewriteProtocol.self }) {
            classes.insert(XCLoomHotAgentApiRewriteProtocol.self, at: 0)
            cfg.protocolClasses = classes
        }
        return cfg
    }
}

public struct XCLoomNormalizedRect: Codable, Equatable, Sendable {
    public var x: Double
    public var y: Double
    public var width: Double
    public var height: Double

    public init(x: Double, y: Double, width: Double, height: Double) {
        func clamp01(_ v: Double) -> Double {
            if !v.isFinite { return 0.0 }
            return min(max(v, 0.0), 1.0)
        }
        let cx = clamp01(x)
        let cy = clamp01(y)
        let cw = min(max(width.isFinite ? width : 0.0, 0.001), max(0.001, 1.0 - cx))
        let ch = min(max(height.isFinite ? height : 0.0, 0.001), max(0.001, 1.0 - cy))
        self.x = cx
        self.y = cy
        self.width = cw
        self.height = ch
    }
}

public struct XCLoomRecordedBreadcrumb: Codable, Equatable, Sendable {
    public let timestampUnixMs: Int64
    public let kind: String
    public let target: String
    public let metadata: [String: String]

    enum CodingKeys: String, CodingKey {
        case timestampUnixMs = "timestamp_unix_ms"
        case kind
        case target
        case metadata
    }
}

public struct XCLoomRecordedSseFrame: Codable, Equatable, Sendable {
    public let event: String?
    public let id: String?
    public let data: String
    public let delayMs: UInt64

    enum CodingKeys: String, CodingKey {
        case event
        case id
        case data
        case delayMs = "delay_ms"
    }
}

public struct XCLoomRecordedNetworkExchange: Codable, Equatable, Sendable {
    public let method: String
    public let pathAndQuery: String
    public let requestHeaders: [String: String]
    public let status: Int
    public let responseHeaders: [String: String]
    public let responseText: String?
    public let sseFrames: [XCLoomRecordedSseFrame]?
    public let recordedAtUnixMs: Int64

    enum CodingKeys: String, CodingKey {
        case method
        case pathAndQuery = "path_and_query"
        case requestHeaders = "request_headers"
        case status
        case responseHeaders = "response_headers"
        case responseText = "response_text"
        case sseFrames = "sse_frames"
        case recordedAtUnixMs = "recorded_at_unix_ms"
    }
}

public struct XCLoomBlackboxConfirmationSummary: Codable, Equatable, Sendable {
    public let snapshotAtUnixMs: Int64
    public let branchId: String
    public let agentSessionId: String?
    public let breadcrumbCount: Int
    public let networkExchangeCount: Int
    public let redactedCount: Int
    public let scrubbedPayloadBytes: Int
}

public struct XCLoomFrozenBlackbox: Sendable {
    public let summary: XCLoomBlackboxConfirmationSummary
    public let scrubbedCapsuleData: Data
}

/// Bounded 15-second UI breadcrumb + `URLSession` HTTP/SSE ring buffer that freezes on an edge
/// handle hold, `UIApplication.userDidTakeScreenshotNotification` (passive pill) or an opt-in
/// shake, and scrubs sensitive tokens locally before `.xclr` push over `XCLoomEdgeTunnelClient`.
public final class XCLoomDeviceFlightRecorder: @unchecked Sendable {
    public static let shared = XCLoomDeviceFlightRecorder()
    public static let windowMs: Int64 = 15_000
    public static let maxBreadcrumbs: Int = 256
    public static let maxExchanges: Int = 128
    public static let didFreezeBlackboxNotification = Notification.Name("XCLoomDidFreezeBlackbox")

    private let lock = NSLock()
    private var breadcrumbs: [XCLoomRecordedBreadcrumb] = []
    private var exchanges: [XCLoomRecordedNetworkExchange] = []
    private var screenshotObserver: NSObjectProtocol?
    private var lastFrozen: XCLoomFrozenBlackbox?
    #if canImport(CryptoKit)
    private let scrubSaltKey = SymmetricKey(size: .bits256)
    #endif

    private var _isRecordingEnabled: Bool = XCLoomHotAgent.isTruthyFlag(
        XCLoomHotAgent.resolveConfigString("XCLOOM_NET_RECORD", plistAliases: ["XCLoomNetRecord"])
    )

    /// Opt-in network/breadcrumb recording (`false` by default unless `XCLOOM_NET_RECORD=1` or explicitly enabled).
    public var isRecordingEnabled: Bool {
        get { lock.withLock { _isRecordingEnabled } }
        set { lock.withLock { _isRecordingEnabled = newValue } }
    }

    private init() {}

    public func installObserversIfNeeded() {
        #if canImport(UIKit) && !os(watchOS)
        lock.lock()
        let already = (screenshotObserver != nil)
        lock.unlock()
        if already { return }
        let obs = NotificationCenter.default.addObserver(
            forName: UIApplication.userDidTakeScreenshotNotification,
            object: nil,
            queue: .main
        ) { _ in
            // A screenshot only offers the trace in a passive pill; it never opens a sheet.
            MainActor.assumeIsolated {
                XCLoomDevEdgeHandleController.shared.handleSystemScreenshot()
            }
        }
        lock.lock()
        screenshotObserver = obs
        lock.unlock()
        #endif
    }

    public func resetForTesting(enableRecording: Bool = true) {
        lock.lock()
        breadcrumbs.removeAll()
        exchanges.removeAll()
        lastFrozen = nil
        _isRecordingEnabled = enableRecording
        lock.unlock()
    }

    public func recordBreadcrumb(
        kind: String,
        target: String,
        metadata: [String: String] = [:],
        timestampUnixMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000.0)
    ) {
        XCLoomCrashRecorder.shared.appendBreadcrumb("\(kind) \(target)")
        guard isRecordingEnabled else { return }
        lock.lock()
        let floorTs = timestampUnixMs - Self.windowMs
        breadcrumbs.removeAll { $0.timestampUnixMs < floorTs }
        if breadcrumbs.count >= Self.maxBreadcrumbs {
            breadcrumbs.removeFirst(breadcrumbs.count - Self.maxBreadcrumbs + 1)
        }
        breadcrumbs.append(XCLoomRecordedBreadcrumb(
            timestampUnixMs: timestampUnixMs,
            kind: kind,
            target: target,
            metadata: metadata
        ))
        lock.unlock()
    }

    public func recordCompletedHttpExchange(
        request: URLRequest,
        status: Int,
        responseHeaders: [String: String],
        responseBody: Data,
        recordedAtUnixMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000.0)
    ) {
        guard isRecordingEnabled, let url = request.url else { return }
        var pathAndQuery = url.path.isEmpty ? "/" : url.path
        if let q = url.query, !q.isEmpty {
            pathAndQuery += "?\(q)"
        }
        let reqHeaders = request.allHTTPHeaderFields ?? [:]
        let contentType = (responseHeaders["content-type"] ?? "").lowercased()
        let bodyStr = String(data: responseBody, encoding: .utf8)
        let sseFrames: [XCLoomRecordedSseFrame]? = contentType.contains("text/event-stream")
            ? Self.parseSseFrames(from: bodyStr ?? "")
            : nil

        let entry = XCLoomRecordedNetworkExchange(
            method: request.httpMethod ?? "GET",
            pathAndQuery: pathAndQuery,
            requestHeaders: reqHeaders,
            status: status,
            responseHeaders: responseHeaders,
            responseText: (sseFrames == nil) ? bodyStr : nil,
            sseFrames: sseFrames,
            recordedAtUnixMs: recordedAtUnixMs
        )

        lock.lock()
        let floorTs = recordedAtUnixMs - Self.windowMs
        exchanges.removeAll { $0.recordedAtUnixMs < floorTs }
        if exchanges.count >= Self.maxExchanges {
            exchanges.removeFirst(exchanges.count - Self.maxExchanges + 1)
        }
        exchanges.append(entry)
        lock.unlock()
    }

    private static func parseSseFrames(from raw: String) -> [XCLoomRecordedSseFrame] {
        var frames: [XCLoomRecordedSseFrame] = []
        let blocks = raw.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n\n")
        for block in blocks {
            var ev: String? = nil
            var id: String? = nil
            var dataLines: [String] = []
            for line in block.split(separator: "\n", omittingEmptySubsequences: false) {
                if line.hasPrefix("event:") {
                    ev = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
                } else if line.hasPrefix("id:") {
                    id = line.dropFirst(3).trimmingCharacters(in: .whitespaces)
                } else if line.hasPrefix("data:") {
                    let v = line.dropFirst(5)
                    dataLines.append(v.hasPrefix(" ") ? String(v.dropFirst()) : String(v))
                }
            }
            if !dataLines.isEmpty {
                frames.append(XCLoomRecordedSseFrame(
                    event: ev,
                    id: id,
                    data: dataLines.joined(separator: "\n"),
                    delayMs: 0
                ))
            }
        }
        return frames
    }

    private static let sensitiveKeyFragments: [String] = [
        "authorization", "cookie", "set-cookie", "token", "secret", "password",
        "passwd", "api_key", "apikey", "x-api-key", "session_key", "private_key", "bearer"
    ]

    /// Safe HTTP header allowlist: every request/response header outside this set is redacted before
    /// leaving the device so unlisted auth headers (`x-session`, `x-auth`, `location` tokens, etc.)
    /// never leak in blackbox capsules.
    private static let allowedHeaderNames: Set<String> = [
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "content-encoding",
        "content-length",
        "content-type",
        "date",
        "etag",
        "expires",
        "if-modified-since",
        "if-none-match",
        "last-modified",
        "pragma",
        "retry-after",
        "user-agent",
        "vary",
        "x-correlation-id",
        "x-request-id",
        "x-trace-id",
        "traceparent",
        "tracestate"
    ]

    private static let sensitiveQueryParamNames: Set<String> = [
        "code", "token", "access_token", "id_token", "refresh_token",
        "sig", "signature", "x-amz-signature", "x-amz-credential", "x-amz-security-token",
        "x-goog-signature", "x-goog-credential", "key", "api_key", "apikey",
        "secret", "client_secret", "password", "passwd", "auth", "session",
        "session_id", "jwt", "bearer", "oauth_token", "state", "nonce",
        "credential", "private_key"
    ]

    private static let sensitiveQueryParamFragments: [String] = [
        "token", "secret", "password", "passwd", "signature", "credential",
        "apikey", "api_key", "private_key", "session", "auth"
    ]

    private func pseudonymizeSecret(_ raw: String) -> String {
        #if canImport(CryptoKit)
        let mac = HMAC<SHA256>.authenticationCode(for: Data(raw.utf8), using: scrubSaltKey)
        let prefixHex = mac.prefix(8).map { String(format: "%02x", $0) }.joined()
        return "XCLOOM_REDACTED_\(prefixHex)"
        #else
        return "XCLOOM_REDACTED_0000000000000000"
        #endif
    }

    private func isSensitiveFieldKey(_ key: String) -> Bool {
        let lower = key.lowercased()
        return Self.sensitiveKeyFragments.contains { lower.contains($0) }
    }

    private func isSensitiveQueryParam(_ name: String) -> Bool {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if Self.sensitiveQueryParamNames.contains(lower) {
            return true
        }
        return Self.sensitiveQueryParamFragments.contains { lower.contains($0) }
    }

    private func scrubUrlOrPathAndQuery(_ raw: String, redactedCounter: inout Int) -> String {
        guard raw.contains("?") else { return raw }
        let isRelative = !(raw.lowercased().hasPrefix("http://") || raw.lowercased().hasPrefix("https://"))
        let syntheticPrefix = "https://xcloom-scrub.invalid"
        let parseInput = isRelative
            ? (raw.hasPrefix("/") ? syntheticPrefix + raw : syntheticPrefix + "/" + raw)
            : raw
        guard var comps = URLComponents(string: parseInput),
              let items = comps.queryItems, !items.isEmpty else {
            return raw
        }
        var modified = false
        var scrubbedItems: [URLQueryItem] = []
        scrubbedItems.reserveCapacity(items.count)
        for item in items {
            guard let val = item.value, !val.isEmpty else {
                scrubbedItems.append(item)
                continue
            }
            if val.hasPrefix("XCLOOM_REDACTED_") || val.hasPrefix("XCLOOM_KC_SHADOW_") {
                scrubbedItems.append(item)
                continue
            }
            if isSensitiveQueryParam(item.name) {
                redactedCounter += 1
                modified = true
                scrubbedItems.append(URLQueryItem(name: item.name, value: pseudonymizeSecret(val)))
            } else {
                var subCount = 0
                let cleanedVal = scrubScalarToken(val, redactedCounter: &subCount)
                if subCount > 0 {
                    redactedCounter += subCount
                    modified = true
                }
                scrubbedItems.append(URLQueryItem(name: item.name, value: cleanedVal))
            }
        }
        guard modified else { return raw }
        comps.queryItems = scrubbedItems
        if isRelative {
            let pathPart = comps.percentEncodedPath
            let queryPart = comps.percentEncodedQuery ?? ""
            let fragPart = comps.percentEncodedFragment.map { "#\($0)" } ?? ""
            let base = queryPart.isEmpty ? pathPart : "\(pathPart)?\(queryPart)"
            return base + fragPart
        }
        return comps.string ?? raw
    }

    private func scrubHeadersDict(_ dict: [String: Any], redactedCounter: inout Int) -> [String: Any] {
        var out: [String: Any] = [:]
        out.reserveCapacity(dict.count)
        for (k, v) in dict {
            let lower = k.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if Self.allowedHeaderNames.contains(lower) {
                if let strVal = v as? String {
                    out[k] = scrubStringValue(strVal, redactedCounter: &redactedCounter)
                } else {
                    out[k] = scrubJsonAny(v, redactedCounter: &redactedCounter)
                }
            } else if let strVal = v as? String, !strVal.isEmpty {
                if strVal.hasPrefix("XCLOOM_REDACTED_") || strVal.hasPrefix("XCLOOM_KC_SHADOW_") {
                    out[k] = strVal
                } else if strVal.lowercased().hasPrefix("bearer ") {
                    let tok = String(strVal.dropFirst(7)).trimmingCharacters(in: .whitespaces)
                    if tok.hasPrefix("XCLOOM_REDACTED_") || tok.hasPrefix("XCLOOM_KC_SHADOW_") {
                        out[k] = strVal
                    } else {
                        redactedCounter += 1
                        out[k] = "Bearer \(pseudonymizeSecret(tok))"
                    }
                } else {
                    redactedCounter += 1
                    out[k] = pseudonymizeSecret(strVal)
                }
            } else {
                out[k] = v
            }
        }
        return out
    }

    private func scrubScalarToken(_ value: String, redactedCounter: inout Int) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("XCLOOM_REDACTED_") || trimmed.hasPrefix("XCLOOM_KC_SHADOW_") {
            return value
        }
        let lower = trimmed.lowercased()
        if lower.hasPrefix("bearer ") {
            let tok = String(trimmed.dropFirst(7)).trimmingCharacters(in: .whitespaces)
            if tok.hasPrefix("XCLOOM_REDACTED_") || tok.hasPrefix("XCLOOM_KC_SHADOW_") {
                return value
            }
            redactedCounter += 1
            return "Bearer \(pseudonymizeSecret(tok))"
        }
        if trimmed.hasPrefix("sk-") || trimmed.hasPrefix("ghp_") || trimmed.hasPrefix("github_pat_")
            || trimmed.hasPrefix("xoxb-") || trimmed.hasPrefix("AIza") {
            redactedCounter += 1
            return pseudonymizeSecret(trimmed)
        }
        // Compact JWT three-segment token check
        let dotParts = trimmed.split(separator: ".")
        if dotParts.count == 3 && trimmed.hasPrefix("eyJ") && trimmed.count >= 36 {
            redactedCounter += 1
            return pseudonymizeSecret(trimmed)
        }
        return value
    }

    private static let maxScrubDepth = 32

    private func scrubStringValue(_ value: String, redactedCounter: inout Int, depth: Int = 0) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("XCLOOM_REDACTED_") || trimmed.hasPrefix("XCLOOM_KC_SHADOW_") {
            return value
        }
        var scalarHits = 0
        let scalarScrubbed = scrubScalarToken(value, redactedCounter: &scalarHits)
        if scalarHits > 0 {
            redactedCounter += scalarHits
            return scalarScrubbed
        }
        if value.contains("?") && value.contains("=") {
            let lower = trimmed.lowercased()
            if lower.hasPrefix("http://") || lower.hasPrefix("https://") || trimmed.hasPrefix("/") {
                return scrubUrlOrPathAndQuery(value, redactedCounter: &redactedCounter)
            }
        }
        // Scrub embedded JSON inside SSE data strings (fail-closed at max recursion depth).
        let looksLikeJsonContainer = (trimmed.hasPrefix("{") && trimmed.hasSuffix("}"))
            || (trimmed.hasPrefix("[") && trimmed.hasSuffix("]"))
        if looksLikeJsonContainer {
            if depth >= Self.maxScrubDepth {
                redactedCounter += 1
                return "XCLOOM_REDACTED_MAX_DEPTH"
            }
            if let subData = trimmed.data(using: .utf8),
               let subObj = try? JSONSerialization.jsonObject(with: subData) {
                let scrubbedSub = scrubJsonAny(subObj, redactedCounter: &redactedCounter, depth: depth + 1)
                if let encoded = xcSafeJSONData(scrubbedSub, options: [.sortedKeys]),
                   let str = String(data: encoded, encoding: .utf8) {
                    return str
                }
            }
        }
        return value
    }

    private func scrubJsonAny(_ anyVal: Any, redactedCounter: inout Int, depth: Int = 0) -> Any {
        if depth >= Self.maxScrubDepth {
            if anyVal is [String: Any] || anyVal is [Any] {
                redactedCounter += 1
                return "XCLOOM_REDACTED_MAX_DEPTH"
            }
            if let s = anyVal as? String {
                return scrubStringValue(s, redactedCounter: &redactedCounter, depth: Self.maxScrubDepth)
            }
            return anyVal
        }
        if let dict = anyVal as? [String: Any] {
            var out: [String: Any] = [:]
            out.reserveCapacity(dict.count)
            for (k, v) in dict {
                let lowerKey = k.lowercased()
                if (lowerKey == "request_headers" || lowerKey == "response_headers"),
                   let hdrDict = v as? [String: Any] {
                    out[k] = scrubHeadersDict(hdrDict, redactedCounter: &redactedCounter)
                } else if (lowerKey == "path_and_query" || lowerKey == "url" || lowerKey == "uri" || lowerKey == "redirect_uri"),
                          let urlStr = v as? String {
                    out[k] = scrubUrlOrPathAndQuery(urlStr, redactedCounter: &redactedCounter)
                } else if isSensitiveFieldKey(k), let strVal = v as? String, !strVal.isEmpty {
                    if strVal.lowercased().hasPrefix("bearer ") {
                        let tok = String(strVal.dropFirst(7)).trimmingCharacters(in: .whitespaces)
                        if tok.hasPrefix("XCLOOM_REDACTED_") || tok.hasPrefix("XCLOOM_KC_SHADOW_") {
                            out[k] = strVal
                        } else {
                            redactedCounter += 1
                            out[k] = "Bearer \(pseudonymizeSecret(tok))"
                        }
                    } else if !strVal.hasPrefix("XCLOOM_REDACTED_") && !strVal.hasPrefix("XCLOOM_KC_SHADOW_") {
                        redactedCounter += 1
                        out[k] = pseudonymizeSecret(strVal)
                    } else {
                        out[k] = strVal
                    }
                } else {
                    out[k] = scrubJsonAny(v, redactedCounter: &redactedCounter, depth: depth + 1)
                }
            }
            return out
        }
        if let arr = anyVal as? [Any] {
            return arr.map { scrubJsonAny($0, redactedCounter: &redactedCounter, depth: depth + 1) }
        }
        if let s = anyVal as? String {
            return scrubStringValue(s, redactedCounter: &redactedCounter, depth: depth + 1)
        }
        return anyVal
    }

    /// Invoke Rust `xcloom_repro_scrub_json_utf8` C FFI when linked in-process, combined with
    /// local CryptoKit HMAC-SHA256 scrubbing so zero raw credentials ever leave the device.
    ///
    /// Exact C ABI (`crates/xcloom-repro/src/ffi.rs`):
    ///   `uint8_t *xcloom_repro_scrub_json_utf8(const uint8_t *input_ptr, size_t input_len, size_t *out_len);`
    ///   `void xcloom_repro_free_buf(uint8_t *buf);`
    public func scrubJsonBytes(_ rawJson: Data) -> (scrubbed: Data, redactedCount: Int) {
        var workingData = rawJson
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        if let scrubSym = dlsym(rtldDefault, "xcloom_repro_scrub_json_utf8"),
           let freeSym = dlsym(rtldDefault, "xcloom_repro_free_buf") {
            typealias ScrubFn = @convention(c) (
                UnsafePointer<UInt8>?,
                UInt,
                UnsafeMutablePointer<UInt>?
            ) -> UnsafeMutablePointer<UInt8>?
            typealias FreeFn = @convention(c) (UnsafeMutablePointer<UInt8>?) -> Void
            let scrubFn = unsafeBitCast(scrubSym, to: ScrubFn.self)
            let freeFn = unsafeBitCast(freeSym, to: FreeFn.self)
            var outLen: UInt = 0
            let outPtr: UnsafeMutablePointer<UInt8>? = rawJson.withUnsafeBytes { rawBuf in
                let base = rawBuf.bindMemory(to: UInt8.self).baseAddress
                return scrubFn(base, UInt(rawJson.count), &outLen)
            }
            if let ptr = outPtr {
                defer { freeFn(ptr) }
                if let count = Int(exactly: outLen), count > 0 {
                    workingData = Data(bytes: ptr, count: count)
                }
            }
        }

        var redactedCount = 0
        if let parsed = try? JSONSerialization.jsonObject(with: workingData) {
            let scrubbedObj = scrubJsonAny(parsed, redactedCounter: &redactedCount)
            if let encoded = xcSafeJSONData(scrubbedObj, options: [.sortedKeys]) {
                let text = String(decoding: encoded, as: UTF8.self)
                let totalMarkers = max(redactedCount, text.components(separatedBy: "XCLOOM_REDACTED_").count - 1)
                return (encoded, totalMarkers)
            }
        }
        return (workingData, redactedCount)
    }

    public func freezeBlackbox(
        atUnixMs snapshotAt: Int64 = Int64(Date().timeIntervalSince1970 * 1000.0),
        trigger: String = "manual"
    ) -> XCLoomFrozenBlackbox {
        let floorTs = snapshotAt - Self.windowMs
        lock.lock()
        let frozenBreadcrumbs = breadcrumbs.filter { $0.timestampUnixMs >= floorTs && $0.timestampUnixMs <= snapshotAt }
        let frozenExchanges = exchanges.filter { $0.recordedAtUnixMs >= floorTs && $0.recordedAtUnixMs <= snapshotAt }
        lock.unlock()

        let branchId = XCLoomHotAgent.shared.currentBranchId
        let sessionId = XCLoomHotAgent.shared.currentAgentSessionId

        // Encode exchanges directly in the canonical `xcloom_repro::NetworkExchange` wire schema
        // (`body: { "kind": "bytes", "data": "<b64>" }` or `{ "kind": "sse", "frames": [...] }`),
        // scrubbing plain response text BEFORE base64-encoding so zero raw credentials sit inside
        // opaque base64 bytes.
        var preBodyRedactions = 0
        var encodedExchanges: [[String: Any]] = []
        encodedExchanges.reserveCapacity(frozenExchanges.count)
        for ex in frozenExchanges {
            let bodyObj: [String: Any]
            if let sse = ex.sseFrames {
                let framesAny: [[String: Any]] = sse.map { f in
                    var frame: [String: Any] = [
                        "data": scrubStringValue(f.data, redactedCounter: &preBodyRedactions),
                        "delay_ms": f.delayMs
                    ]
                    if let ev = f.event { frame["event"] = ev }
                    if let id = f.id { frame["id"] = id }
                    return frame
                }
                bodyObj = ["kind": "sse", "frames": framesAny]
            } else {
                let cleanText = ex.responseText.map {
                    scrubStringValue($0, redactedCounter: &preBodyRedactions)
                } ?? ""
                bodyObj = [
                    "kind": "bytes",
                    "data": Data(cleanText.utf8).base64EncodedString()
                ]
            }
            encodedExchanges.append([
                "method": ex.method,
                "path_and_query": ex.pathAndQuery,
                "request_headers": ex.requestHeaders,
                "status": ex.status,
                "response_headers": ex.responseHeaders,
                "body": bodyObj,
                "recorded_at_unix_ms": ex.recordedAtUnixMs
            ])
        }

        // Canonical `xcloom_repro::ReproCapsulePayload` JSON sealed into binary `.xclr` by the host.
        let rawCapsuleDict: [String: Any] = [
            "virtual_clock": [
                "anchor_unix_ms": snapshotAt,
                "timezone_iana": TimeZone.current.identifier,
                "locale_id": Locale.current.identifier
            ],
            "keychain_shadow": [
                "entries": []
            ],
            "user_defaults_json": [:],
            "sqlite_slices": [:],
            "network_exchanges": encodedExchanges,
            "ui_breadcrumbs": (try? JSONSerialization.jsonObject(with: JSONEncoder().encode(frozenBreadcrumbs))) ?? []
        ]
        let rawJson = xcSafeJSONData(rawCapsuleDict, options: [.sortedKeys]) ?? Data("{}".utf8)
        let (scrubbedData, jsonRedactedCount) = scrubJsonBytes(rawJson)
        let redactedCount = jsonRedactedCount + preBodyRedactions

        let summary = XCLoomBlackboxConfirmationSummary(
            snapshotAtUnixMs: snapshotAt,
            branchId: branchId,
            agentSessionId: sessionId,
            breadcrumbCount: frozenBreadcrumbs.count,
            networkExchangeCount: frozenExchanges.count,
            redactedCount: redactedCount,
            scrubbedPayloadBytes: scrubbedData.count
        )
        let frozen = XCLoomFrozenBlackbox(summary: summary, scrubbedCapsuleData: scrubbedData)
        lock.lock()
        lastFrozen = frozen
        lock.unlock()
        NotificationCenter.default.post(
            name: Self.didFreezeBlackboxNotification,
            object: self,
            userInfo: [
                "snapshot_at_unix_ms": snapshotAt,
                "breadcrumb_count": summary.breadcrumbCount,
                "network_exchange_count": summary.networkExchangeCount,
                "redacted_count": summary.redactedCount
            ]
        )
        return frozen
    }

    @discardableResult
    public func confirmAndPushBlackbox(_ frozen: XCLoomFrozenBlackbox) async -> (pushedOnline: Bool, outboxPath: String?) {
        let capsuleId = "cap-\(UUID().uuidString.lowercased())"
        var payload: [String: Any] = [
            "kind": "repro_blackbox_xclr",
            "schema_version": 1,
            "payload_format": "repro_capsule_json",
            "capsule_id": capsuleId,
            "branch_id": frozen.summary.branchId,
            "snapshot_at_unix_ms": frozen.summary.snapshotAtUnixMs,
            "breadcrumb_count": frozen.summary.breadcrumbCount,
            "network_exchange_count": frozen.summary.networkExchangeCount,
            "redacted_count": frozen.summary.redactedCount,
            "capsule_payload_b64": frozen.scrubbedCapsuleData.base64EncodedString()
        ]
        if let sess = frozen.summary.agentSessionId, !sess.isEmpty {
            payload["agent_session_id"] = sess
        }
        return await XCLoomHotAgent.shared.pushOrQueueDeviceArtifact(
            payload: payload,
            outboxPrefix: "blackbox_\(capsuleId)"
        )
    }
}


/// A recorder the voice-note lifecycle can start and stop (`AVAudioRecorder` on device).
public protocol XCLoomVoiceNoteRecording: AnyObject {
    var currentTime: TimeInterval { get }
    func record() -> Bool
    func stop()
}

/// Audio session and recorder factory behind `XCLoomVoiceNoteLifecycle`.
public protocol XCLoomVoiceNoteAudioBackend: AnyObject {
    /// Switch the session to recording. Called once per recording, before `makeRecorder`.
    func activateSession() throws
    /// Put back whatever `activateSession` changed. Called exactly once after each activation.
    func restoreSession()
    func makeRecorder(url: URL) throws -> XCLoomVoiceNoteRecording
}

/// The circle pin's voice memo as one state machine: at most one recording exists, its temp file
/// is deleted unless it is handed over for sending, and the audio session is restored on every
/// way out (stop, discard, send, failed start).
public final class XCLoomVoiceNoteLifecycle {
    public enum Phase: Equatable {
        case idle
        case recording(URL)
        case recorded(URL, seconds: TimeInterval)
    }

    public enum Target: Equatable {
        /// Start a new recording; any running or finished one is stopped and deleted first.
        case recording
        /// Stop a running recording and keep it for sending.
        case recorded
        /// Hand the audio over for sending (stopping first if needed); the file is deleted.
        case sent
        /// Stop and delete whatever exists.
        case discarded
    }

    public private(set) var phase: Phase = .idle
    private let backend: XCLoomVoiceNoteAudioBackend
    private let directory: URL
    private var recorder: XCLoomVoiceNoteRecording?
    private var sessionActive = false

    public init(backend: XCLoomVoiceNoteAudioBackend, directory: URL = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)) {
        self.backend = backend
        self.directory = directory
    }

    public var isRecording: Bool {
        if case .recording = phase { return true }
        return false
    }

    /// Seconds recorded so far, or the length of the finished recording.
    public var elapsed: TimeInterval {
        switch phase {
        case .idle: return 0
        case .recording: return recorder?.currentTime ?? 0
        case .recorded(_, let seconds): return seconds
        }
    }

    /// Moves to `target`. Returns the audio bytes for `.sent` (nil when there was no usable
    /// recording) and nil otherwise. A failed `.recording` start leaves the machine idle with the
    /// session restored and no file, and rethrows.
    @discardableResult
    public func transition(to target: Target) throws -> Data? {
        switch target {
        case .recording:
            discardCurrent()
            let url = directory.appendingPathComponent("xcloom_voice_pin_\(UUID().uuidString).m4a", isDirectory: false)
            do {
                sessionActive = true
                try backend.activateSession()
                let started = try backend.makeRecorder(url: url)
                guard started.record() else {
                    started.stop()
                    throw NSError(domain: "XCLoomVoicePin", code: 1, userInfo: [
                        NSLocalizedDescriptionKey: "Microphone failed to start"
                    ])
                }
                recorder = started
                phase = .recording(url)
            } catch {
                try? FileManager.default.removeItem(at: url)
                endSession()
                phase = .idle
                throw error
            }
            return nil
        case .recorded:
            stopRecorder()
            return nil
        case .sent:
            stopRecorder()
            guard case .recorded(let url, _) = phase else { return nil }
            let data = try? Data(contentsOf: url)
            discardCurrent()
            return (data?.isEmpty == false) ? data : nil
        case .discarded:
            discardCurrent()
            return nil
        }
    }

    private func stopRecorder() {
        guard case .recording(let url) = phase else { return }
        let seconds = recorder?.currentTime ?? 0
        recorder?.stop()
        recorder = nil
        endSession()
        phase = .recorded(url, seconds: seconds)
    }

    private func discardCurrent() {
        recorder?.stop()
        recorder = nil
        switch phase {
        case .recording(let url), .recorded(let url, _):
            try? FileManager.default.removeItem(at: url)
        case .idle:
            break
        }
        endSession()
        phase = .idle
    }

    private func endSession() {
        guard sessionActive else { return }
        sessionActive = false
        backend.restoreSession()
    }

    deinit {
        discardCurrent()
    }
}

#if canImport(AVFoundation) && canImport(UIKit) && !os(watchOS)
extension AVAudioRecorder: XCLoomVoiceNoteRecording {}

/// `AVAudioSession` + `AVAudioRecorder` backend: mono AAC into the lifecycle's temp file.
final class XCLoomAVVoiceNoteBackend: XCLoomVoiceNoteAudioBackend {
    private var saved: (category: AVAudioSession.Category, mode: AVAudioSession.Mode, options: AVAudioSession.CategoryOptions)?

    func activateSession() throws {
        let session = AVAudioSession.sharedInstance()
        if saved == nil {
            saved = (session.category, session.mode, session.categoryOptions)
        }
        try session.setCategory(.playAndRecord, mode: .default, options: [.defaultToSpeaker])
        try session.setActive(true)
    }

    func restoreSession() {
        guard let previous = saved else { return }
        saved = nil
        let session = AVAudioSession.sharedInstance()
        try? session.setActive(false, options: .notifyOthersOnDeactivation)
        try? session.setCategory(previous.category, mode: previous.mode, options: previous.options)
    }

    func makeRecorder(url: URL) throws -> XCLoomVoiceNoteRecording {
        let settings: [String: Any] = [
            AVFormatIDKey: Int(kAudioFormatMPEG4AAC),
            AVSampleRateKey: 24_000,
            AVNumberOfChannelsKey: 1,
            AVEncoderAudioQualityKey: AVAudioQuality.medium.rawValue
        ]
        return try AVAudioRecorder(url: url, settings: settings)
    }
}
#endif
