// MARK: - Hot Kernel State: Level-Triggered DeviceState, Persistent Ordered Patch Chain & Overlay Hooks
//
// Concatenated into `XCLOOM_HOT_KERNEL_SWIFT` (inside `#if DEBUG`). Contains zero UIKit window
// creation, zero swizzling, and zero `CADisplayLink` timers.

/// Parsed `#fileID:#line` source-location tag (`xcloom.src:<file>:<line>:<viewType>`) stamped by
/// `rewrite_swiftui_opaque_bodies_with_source_tags` / `XCLoomSourceTag`.
public struct XCLoomResolvedSourceTag: Equatable, Sendable {
    public static let prefix = "xcloom.src:"
    public let file: String
    public let line: UInt32
    public let viewType: String

    public init(file: String, line: UInt32, viewType: String) {
        self.file = file
        self.line = line
        self.viewType = viewType
    }

    public static func parse(fromIdentifier raw: String?) -> XCLoomResolvedSourceTag? {
        guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              raw.hasPrefix(prefix) else {
            return nil
        }
        let rest = raw.dropFirst(prefix.count)
        guard let lastColon = rest.lastIndex(of: ":") else { return nil }
        let viewType = String(rest[rest.index(after: lastColon)...])
        let beforeView = rest[..<lastColon]
        guard let lineColon = beforeView.lastIndex(of: ":") else { return nil }
        let lineStr = String(beforeView[beforeView.index(after: lineColon)...])
        let file = String(beforeView[..<lineColon])
        guard !file.isEmpty, !viewType.isEmpty, let line = UInt32(lineStr), line > 0 else {
            return nil
        }
        return XCLoomResolvedSourceTag(file: file, line: line, viewType: viewType)
    }
}

/// Optional hooks registered at runtime by `libXCLoomDevOverlay.dylib`. When `--no-overlay` is
/// used, `libXCLoomDevOverlay.dylib` is not bundled and all hook slots stay `nil`.
public struct XCLoomHotKernelOverlayHooks: @unchecked Sendable {
    public var onAgentStarted: (@MainActor () -> Void)?
    public var onBeforeBranchSwitch: (@MainActor (_ routeKey: String, _ previousBranchId: String) -> Void)?
    public var onDidSwitchBranch: (@MainActor (_ branchId: String, _ agentSessionId: String?) -> Void)?
    public var isOverlayWindow: ((_ window: AnyObject) -> Bool)?
    public var onBreadcrumb: ((_ kind: String, _ target: String, _ metadata: [String: String]) -> Void)?
    public var sampleObservedFps: (() -> Double?)?

    public init(
        onAgentStarted: (@MainActor () -> Void)? = nil,
        onBeforeBranchSwitch: (@MainActor (_ routeKey: String, _ previousBranchId: String) -> Void)? = nil,
        onDidSwitchBranch: (@MainActor (_ branchId: String, _ agentSessionId: String?) -> Void)? = nil,
        isOverlayWindow: ((_ window: AnyObject) -> Bool)? = nil,
        onBreadcrumb: ((_ kind: String, _ target: String, _ metadata: [String: String]) -> Void)? = nil,
        sampleObservedFps: (() -> Double?)? = nil
    ) {
        self.onAgentStarted = onAgentStarted
        self.onBeforeBranchSwitch = onBeforeBranchSwitch
        self.onDidSwitchBranch = onDidSwitchBranch
        self.isOverlayWindow = isOverlayWindow
        self.onBreadcrumb = onBreadcrumb
        self.sampleObservedFps = sampleObservedFps
    }
}

/// Level-triggered device state reported on `hello`, every patch `ack`, `state_sync`,
/// and `heartbeat`. Mirrors `xcloom_core::edge_tunnel::patch_chain::DeviceState`.
public struct XCLoomDeviceState: Codable, Equatable, Sendable {
    public let schemaVersion: UInt32
    public let installId: String
    public let processEpoch: String
    public let baselineUuid: String
    public let appliedGen: UInt64
    public let foreground: Bool
    public let foreignPatches: Bool
    public let bundleBuildId: String?

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case installId = "install_id"
        case processEpoch = "process_epoch"
        case baselineUuid = "baseline_uuid"
        case appliedGen = "applied_gen"
        case foreground
        case foreignPatches = "foreign_patches"
        case bundleBuildId = "bundle_build_id"
    }

    public init(
        schemaVersion: UInt32 = 1,
        installId: String,
        processEpoch: String,
        baselineUuid: String,
        appliedGen: UInt64,
        foreground: Bool,
        foreignPatches: Bool,
        bundleBuildId: String? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.installId = installId
        self.processEpoch = processEpoch
        self.baselineUuid = baselineUuid
        self.appliedGen = appliedGen
        self.foreground = foreground
        self.foreignPatches = foreignPatches
        self.bundleBuildId = bundleBuildId
    }

    public func toDictionary() -> [String: Any] {
        var dict: [String: Any] = [
            "schema_version": Int(schemaVersion),
            "install_id": installId,
            "process_epoch": processEpoch,
            "baseline_uuid": baselineUuid,
            "applied_gen": appliedGen,
            "foreground": foreground,
            "foreign_patches": foreignPatches,
        ]
        if let bid = bundleBuildId, !bid.isEmpty {
            dict["bundle_build_id"] = bid
        }
        return dict
    }
}

/// Persistent ordered hot-patch chain store under
/// `Library/Application Support/XCLoomHotKernel/<baseline_uuid>/` (`isExcludedFromBackup = true`),
/// with strict `parent_gen == applied_gen` chain continuity, stale-baseline cleanup, and a
/// 3-consecutive-crash cold-launch rollback guard.
public final class XCLoomHotPatchChainStore: @unchecked Sendable {
    public struct Entry: Codable, Equatable, Sendable {
        public let gen: UInt64
        public let parentGen: UInt64
        public let sha256: String
        public let fileName: String

        enum CodingKeys: String, CodingKey {
            case gen
            case parentGen = "parent_gen"
            case sha256
            case fileName = "file_name"
        }

        public init(gen: UInt64, parentGen: UInt64, sha256: String, fileName: String) {
            self.gen = gen
            self.parentGen = parentGen
            self.sha256 = sha256
            self.fileName = fileName
        }
    }

    public struct Manifest: Codable, Equatable, Sendable {
        public var baselineUuid: String
        public var entries: [Entry]
        public var consecutiveLaunchCrashes: Int
        public var replayInProgress: Bool

        enum CodingKeys: String, CodingKey {
            case baselineUuid = "baseline_uuid"
            case entries
            case consecutiveLaunchCrashes = "consecutive_launch_crashes"
            case replayInProgress = "replay_in_progress"
        }

        public init(
            baselineUuid: String,
            entries: [Entry] = [],
            consecutiveLaunchCrashes: Int = 0,
            replayInProgress: Bool = false
        ) {
            self.baselineUuid = baselineUuid
            self.entries = entries
            self.consecutiveLaunchCrashes = consecutiveLaunchCrashes
            self.replayInProgress = replayInProgress
        }
    }

    public struct ReplayPlan: Equatable, Sendable {
        public let rolledBackDueToCrashes: Bool
        public let entriesToReplay: [Entry]
        public let crashCount: Int
    }

    public static let maxConsecutiveLaunchCrashes = 3
    public static let shared = XCLoomHotPatchChainStore()

    private let lock = NSLock()
    private let overrideRootURL: URL?

    public init(rootURL: URL? = nil) {
        self.overrideRootURL = rootURL
    }

    public var rootDirURL: URL {
        if let explicit = overrideRootURL {
            return explicit
        }
        let env = ProcessInfo.processInfo.environment
        if let raw = (env["XCLOOM_HOT_KERNEL_STATE_DIR"] ?? env["SIMCTL_CHILD_XCLOOM_HOT_KERNEL_STATE_DIR"])?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty {
            return URL(fileURLWithPath: raw, isDirectory: true)
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        return base.appendingPathComponent("XCLoomHotKernel", isDirectory: true)
    }

    private func ensureExcludedDirectory(_ url: URL) {
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        var mutable = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutable.setResourceValues(values)
    }

    /// Persistent per-install UUIDv4 stored under `Library/Application Support/XCLoomHotKernel/install_id`.
    /// Survives in-place OTA upgrades and cold restarts; changes on delete + reinstall.
    public func loadOrCreateInstallId() -> String {
        lock.withLock {
            let root = rootDirURL
            ensureExcludedDirectory(root)
            let url = root.appendingPathComponent("install_id", isDirectory: false)
            if let data = try? Data(contentsOf: url),
               let raw = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
               !raw.isEmpty {
                return raw.uppercased()
            }
            let fresh = UUID().uuidString.uppercased()
            _ = xcloomWriteProtected(Data(fresh.utf8), to: url)
            var mutable = url
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? mutable.setResourceValues(values)
            return fresh
        }
    }

    public func baselineDirURL(for baselineUuid: String) -> URL {
        rootDirURL.appendingPathComponent(baselineUuid.uppercased(), isDirectory: true)
    }

    public func manifestURL(for baselineUuid: String) -> URL {
        baselineDirURL(for: baselineUuid).appendingPathComponent("chain.json", isDirectory: false)
    }

    public func dylibURL(for baselineUuid: String, fileName: String) -> URL {
        baselineDirURL(for: baselineUuid).appendingPathComponent(fileName, isDirectory: false)
    }

    /// Delete persisted patch directories belonging to older baselines (e.g. after Full OTA upgrade).
    public func pruneOtherBaselines(keeping baselineUuid: String) {
        let keep = baselineUuid.uppercased()
        lock.withLock {
            let root = rootDirURL
            guard let items = try? FileManager.default.contentsOfDirectory(
                at: root,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
            ) else {
                return
            }
            for item in items {
                let name = item.lastPathComponent
                if name == "install_id" || name.uppercased() == keep {
                    continue
                }
                let isDir = (try? item.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
                if isDir {
                    try? FileManager.default.removeItem(at: item)
                }
            }
        }
    }

    public func readManifest(for baselineUuid: String) -> Manifest? {
        lock.withLock {
            readManifestLocked(for: baselineUuid)
        }
    }

    private func readManifestLocked(for baselineUuid: String) -> Manifest? {
        let url = manifestURL(for: baselineUuid)
        guard let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(Manifest.self, from: data),
              decoded.baselineUuid.uppercased() == baselineUuid.uppercased() else {
            return nil
        }
        return decoded
    }

    @discardableResult
    private func writeManifestLocked(_ manifest: Manifest) -> Bool {
        let dir = baselineDirURL(for: manifest.baselineUuid)
        ensureExcludedDirectory(dir)
        let url = manifestURL(for: manifest.baselineUuid)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(manifest) else { return false }
        let ok = xcloomWriteProtected(data, to: url)
        var mutable = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutable.setResourceValues(values)
        return ok
    }

    /// Stage a validated chain patch file under `<root>/<baseline_uuid>/gen_<gen>.dylib` before
    /// `dlopen`. Does NOT commit `chain.json` until `commitEntry` is called after `dlopen` + `rebind`.
    public func stagePatchFile(baselineUuid: String, gen: UInt64, data: Data) -> URL? {
        lock.withLock {
            let dir = baselineDirURL(for: baselineUuid)
            ensureExcludedDirectory(dir)
            let fileName = "gen_\(gen).dylib"
            let dst = dir.appendingPathComponent(fileName, isDirectory: false)
            guard xcloomWriteProtected(data, to: dst) else { return nil }
            var mutable = dst
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? mutable.setResourceValues(values)
            return dst
        }
    }

    /// Atomically append a successfully applied patch to `chain.json`.
    @discardableResult
    public func commitEntry(
        baselineUuid: String,
        gen: UInt64,
        parentGen: UInt64,
        sha256: String,
        fileName: String
    ) -> Bool {
        lock.withLock {
            var manifest = readManifestLocked(for: baselineUuid)
                ?? Manifest(baselineUuid: baselineUuid.uppercased())
            if let last = manifest.entries.last, last.gen >= gen {
                // Already recorded at or beyond this gen; keep monotonic.
                return true
            }
            manifest.entries.append(
                Entry(gen: gen, parentGen: parentGen, sha256: sha256.lowercased(), fileName: fileName)
            )
            return writeManifestLocked(manifest)
        }
    }

    /// Prepare ordered cold-launch replay for `baselineUuid`.
    /// - If the previous launch crashed while `replayInProgress == true`, increments
    ///   `consecutiveLaunchCrashes`.
    /// - At `>= 3` consecutive launch crashes, wipes the persisted chain directory and returns
    ///   `rolledBackDueToCrashes = true` with an empty list (`applied_gen = 0`).
    /// - Otherwise marks `replayInProgress = true` on disk BEFORE returning entries to replay so
    ///   a crash during `dlopen` or early UI startup is recorded on the next launch.
    public func beginColdLaunchReplay(baselineUuid: String) -> ReplayPlan {
        lock.withLock {
            let normUuid = baselineUuid.uppercased()
            guard var manifest = readManifestLocked(for: normUuid), !manifest.entries.isEmpty else {
                return ReplayPlan(rolledBackDueToCrashes: false, entriesToReplay: [], crashCount: 0)
            }
            if manifest.replayInProgress {
                manifest.consecutiveLaunchCrashes += 1
            }
            if manifest.consecutiveLaunchCrashes >= Self.maxConsecutiveLaunchCrashes {
                let count = manifest.consecutiveLaunchCrashes
                try? FileManager.default.removeItem(at: baselineDirURL(for: normUuid))
                return ReplayPlan(rolledBackDueToCrashes: true, entriesToReplay: [], crashCount: count)
            }
            manifest.replayInProgress = true
            _ = writeManifestLocked(manifest)
            let sorted = manifest.entries.sorted { $0.gen < $1.gen }
            return ReplayPlan(
                rolledBackDueToCrashes: false,
                entriesToReplay: sorted,
                crashCount: manifest.consecutiveLaunchCrashes
            )
        }
    }

    /// Truncate `chain.json` to entries with `gen <= lastGoodGen` (e.g. if a persisted entry fails
    /// sha256 or `dlopen` during replay).
    public func truncateChain(baselineUuid: String, throughGen lastGoodGen: UInt64) {
        lock.withLock {
            guard var manifest = readManifestLocked(for: baselineUuid) else { return }
            let removed = manifest.entries.filter { $0.gen > lastGoodGen }
            manifest.entries = manifest.entries.filter { $0.gen <= lastGoodGen }
            for entry in removed {
                try? FileManager.default.removeItem(at: dylibURL(for: baselineUuid, fileName: entry.fileName))
            }
            _ = writeManifestLocked(manifest)
        }
    }

    /// Mark cold-launch replay healthy once the app has survived past startup, resetting both
    /// `replayInProgress` and `consecutiveLaunchCrashes`.
    public func markReplayHealthy(baselineUuid: String) {
        lock.withLock {
            guard var manifest = readManifestLocked(for: baselineUuid) else { return }
            manifest.replayInProgress = false
            manifest.consecutiveLaunchCrashes = 0
            _ = writeManifestLocked(manifest)
        }
    }

    public func clearBaseline(baselineUuid: String) {
        lock.withLock {
            try? FileManager.default.removeItem(at: baselineDirURL(for: baselineUuid))
        }
    }
}

/// Atomic commit-vs-timeout gate used by `runOnMainBounded` so a main-queue rebind block and
/// its timeout waiter can never split-brain on committing `appliedChainGen` / `chain.json`.
final class XCLoomCancellableOnceFlag: @unchecked Sendable {
    private enum GateState {
        case pending
        case committed
        case cancelled
    }

    private let lock = NSLock()
    private var state: GateState = .pending

    /// Attempt to cancel before commit. Returns `true` iff cancellation won; returns `false` if
    /// the main-queue block already won `tryCommit()`.
    func tryCancel() -> Bool {
        lock.withLock {
            guard state == .pending else { return false }
            state = .cancelled
            return true
        }
    }

    /// Attempt to seal commit on the main thread. Returns `true` iff commit won (or was already
    /// committed); returns `false` if the timeout waiter already cancelled this invocation.
    func tryCommit() -> Bool {
        lock.withLock {
            switch state {
            case .pending:
                state = .committed
                return true
            case .committed:
                return true
            case .cancelled:
                return false
            }
        }
    }

    var isCancelled: Bool {
        lock.withLock { state == .cancelled }
    }
}

final class XCLoomLockedResultBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T? = nil

    func set(_ newValue: T) {
        lock.withLock { value = newValue }
    }

    func get() -> T? {
        lock.withLock { value }
    }
}
