// In-app pairing confirmation, the on-device branch store (`Library/XCLoomBranches/<id>/`),
// the pending OTA branch target, and the in-app branch API used by the edge handle UI.
// Concatenated between hot_agent_core.swift and hot_agent_edge_handle.swift inside `#if DEBUG`.

/// A pairing link that arrived (deep link / QR) and waits for the user to approve it.
public struct XCLoomPairingRequest: Equatable, Sendable {
    public let roomId: String
    /// Host of the verified https relay URL.
    public let relayHost: String
    /// First 8 bytes of SHA-256(host_pub raw bytes), uppercase hex in 4-char groups ("AB12 CD34 EF56 7890").
    public let hostPubFingerprint: String
}

/// A branch whose dylib is stored under `Library/XCLoomBranches/<id>/`.
public struct XCLoomStoredBranch: Equatable, Sendable {
    public let id: String
    public let displayName: String
    public let commit: String?
    public let savedAt: Date?
    public let dylibSha256: String

    public init(
        id: String,
        displayName: String,
        commit: String?,
        savedAt: Date?,
        dylibSha256: String = ""
    ) {
        self.id = id
        self.displayName = displayName
        self.commit = commit
        self.savedAt = savedAt
        self.dylibSha256 = dylibSha256
    }
}

public enum XCLoomBranchSwitchOutcome: Equatable, Sendable {
    case switched
    case alreadyActive
    /// Layout or binary mismatch: an OTA reinstall is needed.
    case needsColdInstall(reason: String)
    case failed(reason: String)
}

extension Notification.Name {
    /// Posted on the main queue when a pairing link is waiting for approval.
    public static let xcloomPairingRequested = Notification.Name("XCLoomPairingRequested")
    /// Posted on the main queue when the stored branch list or the active branch changed.
    public static let xcloomBranchesChanged = Notification.Name("XCLoomBranchesChanged")
}

public func xcloomPostOnMainQueue(_ name: Notification.Name, object: AnyObject?, userInfo: [String: String] = [:]) {
    let box = XCLoomUncheckedBox(object)
    DispatchQueue.main.async {
        NotificationCenter.default.post(name: name, object: box.value, userInfo: userInfo)
    }
}

public struct XCLoomUncheckedBox<T>: @unchecked Sendable {
    public let value: T
    public init(_ value: T) { self.value = value }
}

public func xcloomSha256Hex(_ data: Data) -> String? {
    #if canImport(CryptoKit)
    return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    #else
    return nil
    #endif
}

public func xcloomWriteProtected(_ data: Data, to url: URL) -> Bool {
    do {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try data.write(to: url, options: [.atomic])
        #endif
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        return true
    } catch {
        NSLog("[XCLoomHotAgent] cannot write %@: %@", url.lastPathComponent, "\(error)")
        return false
    }
}

// MARK: - Pairing links

public enum XCLoomPairingLink {
    /// Problem with a deep-link pairing config, or nil when it may be offered for approval.
    /// Deep links must name an https relay and pin the host key (`host_pub`).
    public static func validationError(_ cfg: XCLoomTunnelPairingConfig) -> String? {
        guard let url = URL(string: cfg.relayUrl),
              url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty else {
            return "pairing links must name an https:// relay"
        }
        guard let hostPub = cfg.hostPubkeyB64 else {
            return "pairing link has no host_pub, so the host key cannot be pinned"
        }
        guard fingerprint(hostPubB64: hostPub) != nil else {
            return "host_pub is not a P-256 public key"
        }
        return cfg.validationError()
    }

    public static func fingerprint(hostPubB64: String) -> String? {
        #if canImport(CryptoKit) && canImport(Compression)
        guard let raw = XCLoomEdgeTunnelClient.decodeBase64Flexible(hostPubB64),
              (try? XCLoomEdgeTunnelClient.parseP256X963(raw)) != nil else {
            return nil
        }
        let hex = SHA256.hash(data: raw).prefix(8).map { String(format: "%02X", $0) }.joined()
        var groups: [String] = []
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let end = hex.index(idx, offsetBy: 4)
            groups.append(String(hex[idx..<end]))
            idx = end
        }
        return groups.joined(separator: " ")
        #else
        return nil
        #endif
    }
}

/// Holds at most one pairing link waiting for approval. Nothing is saved or started until approved.
public final class XCLoomPairingInbox: @unchecked Sendable {
    private let lock = NSLock()
    private var pending: (request: XCLoomPairingRequest, config: XCLoomTunnelPairingConfig)?
    private var rejection: String?

    public init() {}

    public var request: XCLoomPairingRequest? { lock.withLock { pending?.request } }
    public var lastRejection: String? { lock.withLock { rejection } }

    public func offer(_ request: XCLoomPairingRequest, config: XCLoomTunnelPairingConfig) {
        lock.withLock {
            pending = (request, config)
            rejection = nil
        }
    }

    public func reject(_ reason: String) {
        lock.withLock { rejection = reason }
    }

    public func take() -> XCLoomTunnelPairingConfig? {
        lock.withLock {
            let cfg = pending?.config
            pending = nil
            return cfg
        }
    }
}

// MARK: - Opening xcloom:// links without app code

extension XCLoomHotAgent {
    /// `xcloom://pair?...` or `xcloom://edge-pair?...` (the host part is case-insensitive).
    public static func isXCLoomPairingURL(_ url: URL) -> Bool {
        guard isXCLoomURL(url) else { return false }
        let host = (url.host ?? "").lowercased()
        return host == "pair" || host == "edge-pair"
    }

    /// Any `xcloom:` URL. The agent consumes these; the app never sees them through the hook.
    public static func isXCLoomURL(_ url: URL) -> Bool {
        (url.scheme ?? "").lowercased() == "xcloom"
    }

    /// Split opened URLs into the ones the agent consumes and the ones the app keeps.
    static func partitionOpenedURLs(_ urls: [URL]) -> (agent: [URL], app: [URL]) {
        (urls.filter(isXCLoomURL), urls.filter { !isXCLoomURL($0) })
    }
}

/// Routes `xcloom:` URLs that iOS delivers to the scene delegate to `handlePairingURL`, so a
/// `.dev` build that registers the scheme pairs without any app code. Works on whatever class is
/// the scene delegate (an app's own, or SwiftUI's internal one for App lifecycle apps):
/// `-[UIScene setDelegate:]` is wrapped so every delegate class is hooked before UIKit calls it.
/// Contexts and options are read through KVC (`URL`, `URLContexts`), so the runtime part is
/// independent of UIKit types and runs in the macOS test harness too.
enum XCLoomSceneURLHook {
    static let openURLContextsSelector = NSSelectorFromString("scene:openURLContexts:")
    static let willConnectSelector = NSSelectorFromString("scene:willConnectToSession:options:")
    private static let lock = NSLock()
    nonisolated(unsafe) private static var hookedClasses: Set<ObjectIdentifier> = []
    nonisolated(unsafe) private static var setterHooked: Set<ObjectIdentifier> = []

    /// Safely narrows an Objective-C object to `NSObject` without sending `isKindOfClass:`
    /// (which throws `NSInvalidArgumentException` / aborts on `NSProxy` subclasses).
    private static func asSafeNSObject(_ raw: AnyObject?) -> NSObject? {
        guard let obj = raw,
              let cls = object_getClass(obj),
              cls is NSObject.Type else {
            return nil
        }
        return obj as? NSObject
    }

    static func urls(fromContexts raw: Any?) -> [(context: AnyObject, url: URL)] {
        guard let set = raw as? NSSet else { return [] }
        return set.allObjects.compactMap { item in
            guard let obj = asSafeNSObject(item as AnyObject),
                  obj.responds(to: NSSelectorFromString("URL")),
                  let url = obj.value(forKey: "URL") as? URL else { return nil }
            return (obj, url)
        }
    }

    /// Hand the agent's links to `handlePairingURL`; return the contexts the app keeps.
    static func routeContexts(_ raw: Any?) -> NSSet {
        let all = urls(fromContexts: raw)
        var kept: [AnyObject] = []
        for (ctx, url) in all {
            if XCLoomHotAgent.isXCLoomURL(url) {
                if !XCLoomHotAgent.shared.handlePairingURL(url) && !XCLoomHotAgent.isXCLoomPairingURL(url) {
                    XCLoomHotAgent.shared.pairingInbox.reject("unsupported xcloom link: \(url.host ?? "")")
                }
            } else {
                kept.append(ctx)
            }
        }
        return NSSet(array: kept)
    }

    /// Wrap `scene:openURLContexts:` and `scene:willConnectToSession:options:` on `cls` once.
    /// An implementation of the class itself is replaced and called for the remaining contexts;
    /// an inherited one is called the same way from a method added to `cls`; when none exists the
    /// added method only routes the agent's links.
    static func hookDelegateClass(_ cls: AnyClass) {
        guard cls is NSObject.Type else { return }
        let key = ObjectIdentifier(cls)
        let fresh = lock.withLock { hookedClasses.insert(key).inserted }
        guard fresh else { return }

        typealias OpenFn = @convention(c) (AnyObject, Selector, AnyObject?, NSSet?) -> Void
        let openOriginal = class_getInstanceMethod(cls, openURLContextsSelector).map(method_getImplementation)
        let openBlock: @convention(block) (AnyObject, AnyObject?, NSSet?) -> Void = { obj, scene, contexts in
            let kept = routeContexts(contexts)
            if kept.count > 0, let imp = openOriginal {
                unsafeBitCast(imp, to: OpenFn.self)(obj, openURLContextsSelector, scene, kept)
            }
        }
        install(cls, openURLContextsSelector, imp_implementationWithBlock(openBlock), "v@:@@")

        typealias ConnectFn = @convention(c) (AnyObject, Selector, AnyObject?, AnyObject?, AnyObject?) -> Void
        let connectOriginal = class_getInstanceMethod(cls, willConnectSelector).map(method_getImplementation)
        let connectBlock: @convention(block) (AnyObject, AnyObject?, AnyObject?, AnyObject?) -> Void = { obj, scene, session, options in
            // Cold launch: the link arrives in the connection options. They cannot be rebuilt
            // without it, so the app's willConnect still receives the same options.
            if let optObj = asSafeNSObject(options),
               optObj.responds(to: NSSelectorFromString("URLContexts")) {
                _ = routeContexts(optObj.value(forKey: "URLContexts"))
            }
            if let imp = connectOriginal {
                unsafeBitCast(imp, to: ConnectFn.self)(obj, willConnectSelector, scene, session, options)
            }
        }
        install(cls, willConnectSelector, imp_implementationWithBlock(connectBlock), "v@:@@@")
    }

    private static func install(_ cls: AnyClass, _ sel: Selector, _ imp: IMP, _ types: String) {
        if !class_addMethod(cls, sel, imp, types), let own = class_getInstanceMethod(cls, sel) {
            method_setImplementation(own, imp)
        }
    }

    /// Wrap a delegate setter (`setDelegate:`) on `cls` so each assigned delegate class is hooked.
    static func hookDelegateSetter(on cls: AnyClass, selector sel: Selector = NSSelectorFromString("setDelegate:")) {
        guard cls is NSObject.Type else { return }
        let key = ObjectIdentifier(cls)
        let fresh = lock.withLock { setterHooked.insert(key).inserted }
        guard fresh, let method = class_getInstanceMethod(cls, sel) else { return }
        typealias SetterFn = @convention(c) (AnyObject, Selector, AnyObject?) -> Void
        let original = method_getImplementation(method)
        let block: @convention(block) (AnyObject, AnyObject?) -> Void = { obj, delegate in
            if let d = delegate, let dcls = object_getClass(d) {
                hookDelegateClass(dcls)
            }
            unsafeBitCast(original, to: SetterFn.self)(obj, sel, delegate)
        }
        install(cls, sel, imp_implementationWithBlock(block), "v@:@")
    }

    static func hookDelegate(of scene: AnyObject?) {
        guard let scene = asSafeNSObject(scene),
              scene.responds(to: NSSelectorFromString("delegate")),
              let d = scene.value(forKey: "delegate") as AnyObject?,
              let dcls = object_getClass(d) else { return }
        hookDelegateClass(dcls)
    }

    /// Install before any scene connects (the agent starts from a library constructor). The
    /// `willConnect` notification is a second path in case a delegate is set without the setter.
    static func installSceneDelegateHook() {
        #if canImport(UIKit) && !os(watchOS)
        let fresh = lock.withLock { setterHooked.insert(ObjectIdentifier(NSNotification.self)).inserted }
        hookDelegateSetter(on: UIScene.self)
        if fresh {
            _ = NotificationCenter.default.addObserver(
                forName: UIScene.willConnectNotification, object: nil, queue: nil
            ) { note in
                hookDelegate(of: note.object as AnyObject?)
            }
        }
        #endif
    }

    /// Hook the delegates of scenes that connected before the agent started (manual `start()`).
    /// Reached through the runtime so it is safe before `UIApplicationMain` created the app.
    static func hookConnectedScenes() {
        #if canImport(UIKit) && !os(watchOS)
        guard let rawApp = UIApplication.perform(NSSelectorFromString("sharedApplication"))?
                .takeUnretainedValue(),
              let app = asSafeNSObject(rawApp),
              app.responds(to: NSSelectorFromString("connectedScenes")),
              let scenes = app.value(forKey: "connectedScenes") as? NSSet else { return }
        for scene in scenes.allObjects {
            hookDelegate(of: scene as AnyObject)
        }
        #endif
    }
}

// MARK: - Branch store

/// `Library/XCLoomBranches/<branchId>/patch.dylib` + `meta.json` for every branch applied in process.
enum XCLoomBranchStore {
    static let dylibFileName = "patch.dylib"
    static let metaFileName = "meta.json"
    private static let reservedIds: Set<String> = ["baseline", "hot", "outbox"]

    struct Meta: Codable, Equatable {
        var branchId: String
        var displayName: String
        var commit: String?
        var savedAt: String
        var dylibSha256: String
        var apiBaseUrl: String?
        var apiRewriteHosts: [String]?
        var sandboxDir: String?
        var agentSessionId: String?

        enum CodingKeys: String, CodingKey {
            case branchId = "branch_id"
            case displayName = "display_name"
            case commit
            case savedAt = "saved_at"
            case dylibSha256 = "dylib_sha256"
            case apiBaseUrl = "api_base_url"
            case apiRewriteHosts = "api_rewrite_hosts"
            case sandboxDir = "sandbox_dir"
            case agentSessionId = "agent_session_id"
        }
    }

    static func isValidBranchId(_ id: String) -> Bool {
        guard !id.isEmpty, id.utf8.count <= 128, !id.hasSuffix(".json"),
              !id.contains(".."), !id.hasPrefix("/"), !id.hasSuffix("/"), !id.contains("//"),
              !reservedIds.contains(id.lowercased()) else {
            return false
        }
        let validBytes = id.utf8.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)
                || b == 0x2d || b == 0x2e || b == 0x2f || b == 0x5f
        }
        guard validBytes else { return false }
        for seg in id.split(separator: "/", omittingEmptySubsequences: false) {
            if seg.isEmpty || seg.hasPrefix(".") || seg.hasSuffix(".") {
                return false
            }
        }
        return true
    }

    /// Single-component on-disk directory slug (`/` -> `~`, collision-free because `~` is disallowed).
    static func storageKey(_ id: String) -> String {
        id.replacingOccurrences(of: "/", with: "~")
    }

    static func directory(_ id: String) -> URL {
        XCLoomBranchesPaths.branchesStateDir.appendingPathComponent(storageKey(id), isDirectory: true)
    }

    static func dylibURL(_ id: String) -> URL {
        directory(id).appendingPathComponent(dylibFileName, isDirectory: false)
    }

    static func readMeta(_ id: String) -> Meta? {
        guard isValidBranchId(id),
              let data = try? Data(contentsOf: directory(id).appendingPathComponent(metaFileName)),
              let meta = try? JSONDecoder().decode(Meta.self, from: data),
              meta.branchId == id else {
            return nil
        }
        return meta
    }

    /// Write `patch.dylib` then `meta.json`; returns the dylib location or a reason.
    static func save(
        branchId: String,
        displayName: String?,
        commit: String?,
        dylib: Data,
        apiBaseUrl: String?,
        apiRewriteHosts: [String]? = nil,
        sandboxDir: String?,
        agentSessionId: String?,
        now: Date = Date()
    ) -> Result<URL, XCLoomStoreError> {
        guard isValidBranchId(branchId) else {
            return .failure(XCLoomStoreError("branch id '\(branchId)' cannot be stored (use letters, digits, '.', '-', '_', '/')"))
        }
        guard !dylib.isEmpty, let sha = xcloomSha256Hex(dylib) else {
            return .failure(XCLoomStoreError("no dylib bytes to store for branch '\(branchId)'"))
        }
        let dst = dylibURL(branchId)
        let existing = readMeta(branchId)
        let unchanged = existing?.dylibSha256 == sha && FileManager.default.fileExists(atPath: dst.path)
        if !unchanged && !xcloomWriteProtected(dylib, to: dst) {
            return .failure(XCLoomStoreError("cannot write \(dst.path)"))
        }
        let name = displayName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let meta = Meta(
            branchId: branchId,
            displayName: (name?.isEmpty == false) ? name! : (existing?.displayName ?? branchId),
            commit: commit ?? existing?.commit,
            savedAt: unchanged ? (existing?.savedAt ?? iso8601(now)) : iso8601(now),
            dylibSha256: sha,
            apiBaseUrl: apiBaseUrl,
            apiRewriteHosts: XCLoomColdLaunchBranchConfig.normalizeApiRewriteHosts(apiRewriteHosts),
            sandboxDir: sandboxDir,
            agentSessionId: agentSessionId
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let metaData = try? encoder.encode(meta),
              xcloomWriteProtected(metaData, to: directory(branchId).appendingPathComponent(metaFileName)) else {
            return .failure(XCLoomStoreError("cannot write meta.json for branch '\(branchId)'"))
        }
        return .success(dst)
    }

    /// Stored dylib bytes after checking them against `meta.json`'s SHA-256.
    static func load(_ id: String) -> Result<(Meta, Data), XCLoomStoreError> {
        guard let meta = readMeta(id) else {
            return .failure(XCLoomStoreError("branch '\(id)' is not stored on this device"))
        }
        guard let data = try? Data(contentsOf: dylibURL(id)) else {
            return .failure(XCLoomStoreError("stored dylib for branch '\(id)' is missing"))
        }
        guard let sha = xcloomSha256Hex(data), sha == meta.dylibSha256.lowercased() else {
            return .failure(XCLoomStoreError("stored dylib for branch '\(id)' failed its SHA-256 check"))
        }
        return .success((meta, data))
    }

    static func list() -> [XCLoomStoredBranch] {
        let root = XCLoomBranchesPaths.branchesStateDir
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: root,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }
        var out: [XCLoomStoredBranch] = []
        for dir in entries where (try? dir.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true {
            guard let data = try? Data(contentsOf: dir.appendingPathComponent(metaFileName)),
                  let meta = try? JSONDecoder().decode(Meta.self, from: data),
                  isValidBranchId(meta.branchId),
                  storageKey(meta.branchId) == dir.lastPathComponent,
                  FileManager.default.fileExists(atPath: dylibURL(meta.branchId).path) else {
                continue
            }
            out.append(XCLoomStoredBranch(
                id: meta.branchId,
                displayName: meta.displayName,
                commit: meta.commit,
                savedAt: parseIso8601(meta.savedAt),
                dylibSha256: meta.dylibSha256
            ))
        }
        return out.sorted {
            let a = $0.savedAt ?? .distantPast
            let b = $1.savedAt ?? .distantPast
            return a == b ? $0.id < $1.id : a > b
        }
    }

    /// `dylib_path` as written to `active_state.json`: home-relative when inside the app container
    /// (the container path can change across app updates), absolute otherwise.
    static func statePath(for url: URL) -> String {
        let home = NSHomeDirectory()
        let path = url.standardizedFileURL.path
        if path.hasPrefix(home + "/") {
            return String(path.dropFirst(home.count + 1))
        }
        return path
    }

    static func resolveStatePath(_ raw: String) -> String {
        raw.hasPrefix("/") ? raw : (NSHomeDirectory() as NSString).appendingPathComponent(raw)
    }

    static func iso8601(_ d: Date) -> String {
        ISO8601DateFormatter().string(from: d)
    }

    static func parseIso8601(_ s: String) -> Date? {
        ISO8601DateFormatter().date(from: s)
    }
}

struct XCLoomStoreError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

// MARK: - Launch-time restore (B-2) and pending OTA target (B-3)

/// Restores the branch recorded in `active_state.json` on launch. A branch whose code lives in a
/// stored dylib is only kept when that dylib passes its SHA-256 check and loads; otherwise the
/// launch falls back to baseline and the caller clears the branch label and backend URL together.
enum XCLoomBranchRestore {
    static func restore(_ cfg: XCLoomColdLaunchBranchConfig) -> (config: XCLoomColdLaunchBranchConfig, failure: String?) {
        guard cfg.branchId != "baseline", cfg.restoredFromState,
              cfg.code != "binary", cfg.code != "none" else {
            return (cfg, nil)
        }
        guard let reason = loadCode(cfg) else { return (cfg, nil) }
        try? FileManager.default.removeItem(at: XCLoomBranchesPaths.activeStateFileURL)
        let baseline = XCLoomColdLaunchBranchConfig(branchId: "baseline", agentSessionId: cfg.agentSessionId)
        return (baseline, "branch \(cfg.branchId) was not restored: \(reason)")
    }

    /// nil when the branch code is loaded, else why not.
    private static func loadCode(_ cfg: XCLoomColdLaunchBranchConfig) -> String? {
        guard let raw = cfg.dylibPath, !raw.isEmpty else {
            return "active_state.json records no stored dylib for it"
        }
        let path = (XCLoomBranchStore.resolveStatePath(raw) as NSString).standardizingPath
        guard FileManager.default.fileExists(atPath: path) else { return "\(path) is missing" }
        if path == XCLoomBranchStore.dylibURL(cfg.branchId).standardizedFileURL.path {
            guard case .success = XCLoomBranchStore.load(cfg.branchId) else {
                return "the stored dylib failed its SHA-256 check"
            }
        }
        if dlopen(path, RTLD_NOW | RTLD_NOLOAD) != nil {
            return nil  // already loaded by the branch runtime's constructor
        }
        if XCLoomBranchRuntimeCall.isAvailable {
            if let hosts = XCLoomColdLaunchBranchConfig.normalizeApiRewriteHosts(cfg.apiRewriteHosts),
               !hosts.isEmpty {
                XCLoomRuntimeConfigStore.shared.setApiRewriteHosts(hosts)
            }
            return XCLoomBranchRuntimeCall.switchTo(
                branchId: cfg.branchId, dylibPath: path, sandboxDir: cfg.sandboxDir, apiBaseUrl: cfg.apiBaseUrl
            )
        }
        if dlopen(path, RTLD_NOW) == nil {
            return dlerror().map { String(cString: $0) } ?? "dlopen failed"
        }
        return nil
    }
}

/// Calls into the reversible branch runtime (`branch_runtime.c`). It prefers
/// `xcloom_branch_switch_to(branch_id, dylib_path, api_base_url)`, after which the runtime's
/// `xcloom_active_branch_id()` reports the branch, and falls back to the earlier
/// `xcloom_branch_switch(dylib_path, sandbox_dir, api_base_url)` of older runtimes.
enum XCLoomBranchRuntimeCall {
    private static var rtldDefault: UnsafeMutableRawPointer? { UnsafeMutableRawPointer(bitPattern: -2) }

    /// Whether the running app links a reversible branch runtime at all.
    static var isAvailable: Bool {
        dlsym(rtldDefault, "xcloom_branch_switch_to") != nil || dlsym(rtldDefault, "xcloom_branch_switch") != nil
    }

    /// Whether the running app links `xcloom_branch_switch_to` (which publishes `xcloom_active_branch_id()`).
    static var hasSwitchTo: Bool {
        dlsym(rtldDefault, "xcloom_branch_switch_to") != nil
    }

    /// Current C runtime `xcloom_active_branch_id()`, or nil when unavailable or empty.
    static func activeBranchId() -> String? {
        typealias ActiveBranchFn = @convention(c) () -> UnsafePointer<CChar>?
        guard let sym = dlsym(rtldDefault, "xcloom_active_branch_id"),
              let cStr = unsafeBitCast(sym, to: ActiveBranchFn.self)() else {
            return nil
        }
        let s = String(cString: cStr)
        return s.isEmpty ? nil : s
    }

    /// Forward normalized `XCLOOM_API_REWRITE_HOSTS` to the C branch runtime's locked in-memory
    /// buffer without touching `setenv`/`unsetenv`.
    static func setApiRewriteHosts(_ hosts: String?) {
        typealias SetHostsFn = @convention(c) (UnsafePointer<CChar>?) -> Void
        guard let sym = dlsym(rtldDefault, "xcloom_branch_set_api_rewrite_hosts") else { return }
        let fn = unsafeBitCast(sym, to: SetHostsFn.self)
        if let hosts, !hosts.isEmpty {
            hosts.withCString { fn($0) }
        } else {
            fn(nil)
        }
    }

    /// Forward active tunnel relay URL to the C branch runtime's locked in-memory buffer so
    /// dynamic pairing keeps C URLProtocol exclusions in sync without touching `setenv`.
    static func setTunnelUrl(_ url: String?) {
        typealias SetTunnelFn = @convention(c) (UnsafePointer<CChar>?) -> Void
        guard let sym = dlsym(rtldDefault, "xcloom_branch_set_tunnel_url") else { return }
        let fn = unsafeBitCast(sym, to: SetTunnelFn.self)
        if let url, !url.isEmpty {
            url.withCString { fn($0) }
        } else {
            fn(nil)
        }
    }

    /// Switch to `branchId` (`dylibPath` nil returns to the installed code). Returns nil on
    /// success, the runtime's error otherwise, and an error when no runtime is linked.
    static func switchTo(branchId: String, dylibPath: String?, sandboxDir: String?, apiBaseUrl: String?) -> String? {
        typealias SwitchToFn = @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?) -> Int32
        typealias SwitchFn = @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?) -> Int32
        typealias LastErrorFn = @convention(c) () -> UnsafePointer<CChar>?
        func withOptCString<T>(_ v: String?, _ body: (UnsafePointer<CChar>?) -> T) -> T {
            guard let v = v else { return body(nil) }
            return v.withCString { body($0) }
        }
        let name: String
        let rc: Int32
        if let sym = dlsym(rtldDefault, "xcloom_branch_switch_to") {
            name = "xcloom_branch_switch_to"
            let fn = unsafeBitCast(sym, to: SwitchToFn.self)
            rc = branchId.withCString { b in
                withOptCString(dylibPath) { d in withOptCString(apiBaseUrl) { a in fn(b, d, a) } }
            }
        } else if let sym = dlsym(rtldDefault, "xcloom_branch_switch") {
            name = "xcloom_branch_switch"
            let fn = unsafeBitCast(sym, to: SwitchFn.self)
            rc = withOptCString(dylibPath) { d in
                withOptCString(sandboxDir) { s in withOptCString(apiBaseUrl) { a in fn(d, s, a) } }
            }
        } else {
            return "this build has no reversible branch runtime"
        }
        if rc == 0 { return nil }
        let detail = dlsym(rtldDefault, "xcloom_branch_last_error")
            .flatMap { unsafeBitCast($0, to: LastErrorFn.self)() }
            .map { String(cString: $0) }
            .flatMap { $0.isEmpty ? nil : $0 }
        return "\(name) failed (rc=\(rc)): \(detail ?? "no detail")"
    }
}

/// Branch an OTA fallback is about to install, written to `pending_branch.json` instead of
/// `active_state.json`. The new binary confirms it on its first launch: its `LC_UUID` must match
/// `expected_host_uuid` (or, when the host sent none, differ from the binary that wrote it).
struct XCLoomPendingBranchTarget: Codable, Equatable {
    var branchId: String
    var sandboxDir: String?
    var apiBaseUrl: String?
    var apiRewriteHosts: [String]?
    var agentSessionId: String?
    var expectedHostUuid: String?
    var writtenByHostUuid: String?
    var savedAtUnixMs: Int64

    enum CodingKeys: String, CodingKey {
        case branchId = "branch_id"
        case sandboxDir = "sandbox_dir"
        case apiBaseUrl = "api_base_url"
        case apiRewriteHosts = "api_rewrite_hosts"
        case agentSessionId = "agent_session_id"
        case expectedHostUuid = "expected_host_uuid"
        case writtenByHostUuid = "written_by_host_uuid"
        case savedAtUnixMs = "saved_at_unix_ms"
    }

    static let maxAgeMs: Int64 = 24 * 3600 * 1000

    static var fileURL: URL {
        XCLoomBranchesPaths.branchesStateDir.appendingPathComponent("pending_branch.json", isDirectory: false)
    }

    @discardableResult
    func persist() -> Bool {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(self) else { return false }
        return xcloomWriteProtected(data, to: Self.fileURL)
    }

    enum LaunchDecision: Equatable {
        case none
        case confirmed(String)
        case waiting
        case discarded(String)
    }

    static func resolveOnLaunch(
        currentHostUuid: String? = XCLoomColdLaunchBranchConfig.currentHostMachOUUID(),
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000.0)
    ) -> LaunchDecision {
        guard let data = try? Data(contentsOf: fileURL) else { return .none }
        func discard(_ why: String) -> LaunchDecision {
            try? FileManager.default.removeItem(at: fileURL)
            NSLog("[XCLoomHotAgent] discarded pending branch: %@", why)
            return .discarded(why)
        }
        guard let pending = try? JSONDecoder().decode(Self.self, from: data) else {
            return discard("pending_branch.json is unreadable")
        }
        guard nowMs - pending.savedAtUnixMs <= maxAgeMs else {
            return discard("pending branch \(pending.branchId) is older than 24 hours")
        }
        guard let current = currentHostUuid?.uppercased() else {
            return discard("this binary has no LC_UUID to confirm pending branch \(pending.branchId)")
        }
        let written = pending.writtenByHostUuid?.uppercased()
        let confirmed: Bool
        if let expected = pending.expectedHostUuid?.uppercased(), !expected.isEmpty {
            confirmed = current == expected
        } else {
            confirmed = written != nil && current != written
        }
        if !confirmed {
            if current == written { return .waiting }  // the old binary relaunched before the install
            return discard("binary \(current) does not match the binary expected for branch \(pending.branchId)")
        }
        XCLoomColdLaunchBranchConfig(
            branchId: pending.branchId,
            sandboxDir: pending.sandboxDir,
            apiBaseUrl: pending.apiBaseUrl,
            apiRewriteHosts: pending.apiRewriteHosts,
            agentSessionId: pending.agentSessionId,
            code: "binary"
        ).persist()
        try? FileManager.default.removeItem(at: fileURL)
        return .confirmed(pending.branchId)
    }
}

// MARK: - Patch ordering (R-15)

/// Last applied patch per tunnel room, persisted next to the tunnel progress
/// (`applied-patches-v1.json`): the authenticated envelope `seq` of the last state-changing
/// payload, and the last `generation` per branch when the host sends one. A relay that holds an
/// older patch back and delivers it after a newer one inside the replay window is refused.
final class XCLoomAppliedPatchLedger: @unchecked Sendable {
    static let shared = XCLoomAppliedPatchLedger()
    private let lock = NSLock()

    private var fileURL: URL {
        XCLoomAgentStore.shared.stateDir.appendingPathComponent("applied-patches-v1.json", isDirectory: false)
    }

    private func readLocked() -> [String: UInt64] {
        guard let data = try? Data(contentsOf: fileURL),
              let map = try? JSONDecoder().decode([String: UInt64].self, from: data) else {
            return [:]
        }
        return map
    }

    func last(_ key: String) -> UInt64 {
        lock.withLock { readLocked()[key] ?? 0 }
    }

    /// Raise `key` to `value`; returns whether it reached disk.
    @discardableResult
    func record(_ key: String, _ value: UInt64) -> Bool {
        lock.withLock {
            var map = readLocked()
            map[key] = max(map[key] ?? 0, value)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            guard let data = try? encoder.encode(map) else { return false }
            return xcloomWriteProtected(data, to: fileURL)
        }
    }
}

struct XCLoomPatchOrdering {
    let relayUrl: String
    let roomId: String
    let envelopeSeq: UInt64
    var ledger: XCLoomAppliedPatchLedger = .shared

    private var room: String { "\(relayUrl)|\(roomId)" }
    private var seqKey: String { "\(room)|seq" }
    private func branchKey(_ branch: String) -> String { "\(room)|branch:\(branch)" }

    func staleReason(branch: String, generation: UInt64?) -> String? {
        let lastSeq = ledger.last(seqKey)
        if envelopeSeq <= lastSeq {
            return "stale_sequence: envelope seq \(envelopeSeq) is not newer than the last applied patch (seq \(lastSeq))"
        }
        if let g = generation {
            let lastGen = ledger.last(branchKey(branch))
            if g <= lastGen {
                return "stale_generation: generation \(g) for branch \(branch) is not newer than the last applied generation \(lastGen)"
            }
        }
        return nil
    }

    func record(branch: String, generation: UInt64?) -> Bool {
        var ok = ledger.record(seqKey, envelopeSeq)
        if let g = generation {
            ok = ledger.record(branchKey(branch), g) && ok
        }
        return ok
    }
}

// MARK: - In-app API

extension XCLoomHotAgent {
    public var pendingPairingRequest: XCLoomPairingRequest? {
        pairingInbox.request
    }

    /// Why the branch recorded for this launch was not restored (nil when it was, or none was recorded).
    public var lastBranchRestoreFailure: String? {
        stateLock.withLock { branchRestoreFailure }
    }

    /// Why the last pairing link was refused (nil after a link was accepted for approval).
    public var lastRejectedPairingLink: String? {
        pairingInbox.lastRejection
    }

    /// Queue a validated pairing config for approval and tell the UI.
    @discardableResult
    public func offerPairing(_ cfg: XCLoomTunnelPairingConfig) -> Bool {
        guard let req = pairingRequest(for: cfg) else {
            NSLog("[XCLoomHotAgent] refused pairing link: no usable relay host or host_pub")
            pairingInbox.reject("pairing link has no usable relay host or host_pub")
            return false
        }
        pairingInbox.offer(req, config: cfg)
        NSLog("[XCLoomHotAgent] pairing request for room %@ via %@ (host key %@) waits for approval", cfg.roomId, req.relayHost, req.hostPubFingerprint)
        xcloomPostOnMainQueue(.xcloomPairingRequested, object: self, userInfo: ["room_id": cfg.roomId])
        return true
    }

    /// What the confirmation shows for `cfg`: room, relay host and host-key fingerprint, or nil
    /// when the relay URL has no host or `host_pub` is not a P-256 key.
    public func pairingRequest(for cfg: XCLoomTunnelPairingConfig) -> XCLoomPairingRequest? {
        guard let host = URL(string: cfg.relayUrl)?.host, !host.isEmpty,
              let hostPub = cfg.hostPubkeyB64,
              let fp = XCLoomPairingLink.fingerprint(hostPubB64: hostPub) else {
            return nil
        }
        return XCLoomPairingRequest(roomId: cfg.roomId, relayHost: host.lowercased(), hostPubFingerprint: fp)
    }

    /// Save the pending pairing config and start the tunnel with it.
    @discardableResult
    public func approvePendingPairing() -> Bool {
        #if canImport(CryptoKit) && canImport(Compression)
        guard let cfg = pairingInbox.take() else { return false }
        guard XCLoomAgentStore.shared.savePairingConfig(cfg) else {
            NSLog("[XCLoomHotAgent] refused pairing approval: could not save pairing configuration for room %@", cfg.roomId)
            pairingInbox.reject("Could not save pairing settings")
            return false
        }
        startOutboundTunnelLoop(config: cfg, forceRestart: true)
        return true
        #else
        return false
        #endif
    }

    /// Drop the pending pairing link; the current pairing stays as it is.
    public func declinePendingPairing() {
        _ = pairingInbox.take()
    }

    /// Branches stored under `Library/XCLoomBranches/` (baseline excluded), newest first.
    public func storedBranches() -> [XCLoomStoredBranch] {
        XCLoomBranchStore.list()
    }

    /// True when the linked binary includes the reversible C branch runtime (`xcloom_branch_switch`),
    /// allowing in-process unloading back to `"baseline"`.
    public var supportsReversibleBranchSwitch: Bool {
        XCLoomBranchRuntimeCall.isAvailable
    }

    /// Switch to a stored branch, or to `"baseline"`.
    public func switchToStoredBranch(_ id: String) async -> XCLoomBranchSwitchOutcome {
        let target = id.trimmingCharacters(in: .whitespacesAndNewlines)
        if target == currentBranchId { return .alreadyActive }
        var meta: XCLoomBranchSwitchMetadata
        var body = Data()
        if target == "baseline" {
            guard XCLoomBranchRuntimeCall.isAvailable else {
                return .failed(reason: "this build has no reversible branch runtime (xcloom_branch_switch), so branch code cannot be unloaded in process")
            }
            meta = XCLoomBranchSwitchMetadata(branchId: "baseline", switchGear: "in_process_dylib")
        } else {
            switch XCLoomBranchStore.load(target) {
            case .failure(let err):
                return .failed(reason: err.description)
            case .success(let (stored, data)):
                body = data
                meta = XCLoomBranchSwitchMetadata(
                    branchId: target,
                    switchGear: "in_process_dylib",
                    apiBaseUrl: stored.apiBaseUrl,
                    apiRewriteHosts: stored.apiRewriteHosts ?? [],
                    sandboxDir: stored.sandboxDir,
                    agentSessionId: stored.agentSessionId,
                    displayName: stored.displayName,
                    commit: stored.commit
                )
            }
        }
        let request = XCLoomUncheckedBox((meta, body))
        let result: XCLoomUncheckedBox<(Int, [String: Any])> = await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let (m, b) = request.value
                let r = self.stageAndReloadDylib(rawBody: b, explicitGen: nil, preferExactPatchName: false, switchMetadata: m, explicitBranchSwitch: true)
                cont.resume(returning: XCLoomUncheckedBox(r))
            }
        }
        return Self.switchOutcome(status: result.value.0, body: result.value.1)
    }

    static func switchOutcome(status: Int, body: [String: Any]) -> XCLoomBranchSwitchOutcome {
        if status == 200, body["ok"] as? Bool == true { return .switched }
        let error = (body["detail"] as? String) ?? (body["error"] as? String) ?? "branch switch failed (status \(status))"
        if body["needs_full_ota"] as? Bool == true || body["needs_cold_relaunch"] as? Bool == true {
            let reasons = (body["fallback_reasons"] as? [String]) ?? []
            return .needsColdInstall(reason: reasons.isEmpty ? error : reasons.joined(separator: "; "))
        }
        return .failed(reason: error)
    }

    /// After a successful branch switch: store the branch dylib and point `active_state.json` at it
    /// so a relaunch restores the same code. Returns nil when persisted, else the reason.
    func persistBranchAfterSwitch(
        branchId: String,
        dylib: Data,
        switchMetadata: XCLoomBranchSwitchMetadata
    ) -> String? {
        defer { xcloomPostOnMainQueue(.xcloomBranchesChanged, object: self, userInfo: ["branch_id": branchId]) }
        let rewriteHosts = XCLoomColdLaunchBranchConfig.normalizeApiRewriteHosts(
            switchMetadata.apiRewriteHosts
        )
        if branchId == "baseline" || dylib.isEmpty {
            XCLoomColdLaunchBranchConfig(
                branchId: branchId,
                sandboxDir: switchMetadata.sandboxDir,
                apiBaseUrl: switchMetadata.apiBaseUrl,
                apiRewriteHosts: branchId == "baseline" ? nil : rewriteHosts,
                agentSessionId: switchMetadata.agentSessionId,
                code: branchId == "baseline" ? nil : "none"
            ).persist()
            return nil
        }
        switch XCLoomBranchStore.save(
            branchId: branchId,
            displayName: switchMetadata.displayName,
            commit: switchMetadata.commit,
            dylib: dylib,
            apiBaseUrl: switchMetadata.apiBaseUrl,
            apiRewriteHosts: rewriteHosts,
            sandboxDir: switchMetadata.sandboxDir,
            agentSessionId: switchMetadata.agentSessionId
        ) {
        case .success(let url):
            XCLoomColdLaunchBranchConfig(
                branchId: branchId,
                sandboxDir: switchMetadata.sandboxDir,
                apiBaseUrl: switchMetadata.apiBaseUrl,
                apiRewriteHosts: rewriteHosts,
                dylibPath: XCLoomBranchStore.statePath(for: url),
                agentSessionId: switchMetadata.agentSessionId,
                code: "dylib"
            ).persist()
            return nil
        case .failure(let err):
            // A relaunch must not claim a branch whose code cannot be restored.
            try? FileManager.default.removeItem(at: XCLoomBranchesPaths.activeStateFileURL)
            return err.description
        }
    }
}
