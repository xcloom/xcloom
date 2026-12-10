// MARK: - Hot Kernel State: Level-Triggered DeviceState, Unified Generation Store & Overlay Hooks
//
// Concatenated into `XCLOOM_HOT_KERNEL_SWIFT` (inside `#if DEBUG`). Contains zero UIKit window
// creation, zero swizzling, and zero `CADisplayLink` timers.

/// Parsed `#fileID:#line` source-location tag (`xcloom.src:<file>:<line>:<viewType>`) stamped by
/// `rewrite_swiftui_source_tags_line_preserving` / `XCLoomSourceTag`.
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

/// Unified Application Support Generation Store under
/// `Library/Application Support/XCLoomHotKernel/store/` (`isExcludedFromBackup = true`, never
/// `Library/Caches/`), shared by hot patch chains, C-3 code generations, and C-1 resource
/// generations.
///
/// Layout:
/// - `objects/<sha256>`: immutable content-addressed object pool (`st_nlink == 1`), verified by
///   SHA-256 on write and read, atomically written via temp + `F_FULLFSYNC` + `rename` with
///   symlink/hardlink/traversal rejection. Never passed directly to `dlopen`.
/// - `generations/<gen_id>/manifest.json`: immutable append-only generation manifest (`gen_id >= 1`;
///   `0` = implicit bundle Gen-0).
/// - `generations/<gen_id>/patch_<idx>.dylib`: APFS-cloned (or copied, `st_nlink == 1`) unique
///   load path materialized for cold-launch `dlopen` so `A -> B -> A` reverts never hit dyld's
///   loaded-image path cache.
/// - `stage/patch_<gen>_<uuid>.dylib`: APFS-cloned (or copied, `st_nlink == 1`) unique load path
///   for live hot-patch `dlopen` (`A -> B -> A` safe); stale files cleaned before cold launch.
/// - `HEAD.json`: atomically written store pointer driving the pure 3-rung ladder rollback state
///   machine and quota-bounded GC pin set.
public final class XCLoomHotPatchChainStore: @unchecked Sendable {
    public static let schemaVersion: UInt32 = 1
    public static let defaultMaxCrashesBeforeRollback: UInt32 = 3
    public static let genZero: UInt64 = 0
    public static let maxHeadJsonBytes: Int = 64 * 1024
    public static let maxManifestJsonBytes: Int = 1024 * 1024
    public static let maxObjectBytes: Int = 256 * 1024 * 1024
    public static let maxPatchShasPerGeneration: Int = 256
    public static let defaultMaxRetainedGenerations: Int = 8
    public static let defaultMaxStoreBytes: UInt64 = 512 * 1024 * 1024

    static func saturatingAdd(_ a: UInt64, _ b: UInt64) -> UInt64 {
        let (sum, overflow) = a.addingReportingOverflow(b)
        return overflow ? UInt64.max : sum
    }

    /// Explicit stage of the 3-rung cold-launch rollback ladder. Mirrors Rust `RollbackStage`.
    public enum RollbackStage: String, Codable, Equatable, Sendable {
        case none = "none"
        case patchesTruncated = "patches_truncated"
        case rolledBackToPreviousGen = "rolled_back_to_previous_gen"
        case rolledBackToGen0 = "rolled_back_to_gen0"
    }

    /// Per-patch chain metadata carried alongside `patch_shas` in `GenerationManifest`.
    public struct GenerationPatchLink: Codable, Equatable, Sendable {
        public let gen: UInt64
        public let parentGen: UInt64
        public let sha256: String

        enum CodingKeys: String, CodingKey {
            case gen
            case parentGen = "parent_gen"
            case sha256
        }

        public init(gen: UInt64, parentGen: UInt64, sha256: String) {
            self.gen = gen
            self.parentGen = parentGen
            self.sha256 = sha256
        }
    }

    /// Immutable append-only generation manifest stored at `generations/<gen_id>/manifest.json`.
    /// Byte-compatible with Rust `xcloom_pack::generation_store::GenerationManifest`.
    public struct GenerationManifest: Codable, Equatable, Sendable {
        public let schemaVersion: UInt32
        public let genId: UInt64
        public let parentGenId: UInt64?
        public let bundleBuildId: String
        public let codeObjectSha: String?
        public let codeUuid: String?
        public let resourceObjectSha: String?
        public let patchShas: [String]
        public let patchLinks: [GenerationPatchLink]

        enum CodingKeys: String, CodingKey {
            case schemaVersion = "schema_version"
            case genId = "gen_id"
            case parentGenId = "parent_gen_id"
            case bundleBuildId = "bundle_build_id"
            case codeObjectSha = "code_object_sha"
            case codeUuid = "code_uuid"
            case resourceObjectSha = "resource_object_sha"
            case patchShas = "patch_shas"
            case patchLinks = "patch_links"
        }

        public init(
            schemaVersion: UInt32 = XCLoomHotPatchChainStore.schemaVersion,
            genId: UInt64,
            parentGenId: UInt64? = nil,
            bundleBuildId: String,
            codeObjectSha: String? = nil,
            codeUuid: String? = nil,
            resourceObjectSha: String? = nil,
            patchShas: [String] = [],
            patchLinks: [GenerationPatchLink] = []
        ) {
            self.schemaVersion = schemaVersion
            self.genId = genId
            self.parentGenId = parentGenId
            self.bundleBuildId = bundleBuildId
            self.codeObjectSha = codeObjectSha
            self.codeUuid = codeUuid
            self.resourceObjectSha = resourceObjectSha
            self.patchShas = patchShas
            self.patchLinks = patchLinks
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.schemaVersion = try c.decode(UInt32.self, forKey: .schemaVersion)
            self.genId = try c.decode(UInt64.self, forKey: .genId)
            self.parentGenId = try c.decodeIfPresent(UInt64.self, forKey: .parentGenId)
            self.bundleBuildId = try c.decode(String.self, forKey: .bundleBuildId)
            self.codeObjectSha = try c.decodeIfPresent(String.self, forKey: .codeObjectSha)
            self.codeUuid = try c.decodeIfPresent(String.self, forKey: .codeUuid)
            self.resourceObjectSha = try c.decodeIfPresent(String.self, forKey: .resourceObjectSha)
            self.patchShas = try c.decodeIfPresent([String].self, forKey: .patchShas) ?? []
            self.patchLinks = try c.decodeIfPresent([GenerationPatchLink].self, forKey: .patchLinks) ?? []
        }

        public func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(schemaVersion, forKey: .schemaVersion)
            try c.encode(genId, forKey: .genId)
            try c.encodeIfPresent(parentGenId, forKey: .parentGenId)
            try c.encode(bundleBuildId, forKey: .bundleBuildId)
            try c.encodeIfPresent(codeObjectSha, forKey: .codeObjectSha)
            try c.encodeIfPresent(codeUuid, forKey: .codeUuid)
            try c.encodeIfPresent(resourceObjectSha, forKey: .resourceObjectSha)
            try c.encode(patchShas, forKey: .patchShas)
            if !patchLinks.isEmpty {
                try c.encode(patchLinks, forKey: .patchLinks)
            }
        }

        public var hasBaseOverlay: Bool {
            codeObjectSha != nil || resourceObjectSha != nil
        }

        public var referencedObjectShas: Set<String> {
            var out = Set<String>()
            if let sha = codeObjectSha { out.insert(sha) }
            if let sha = resourceObjectSha { out.insert(sha) }
            for sha in patchShas { out.insert(sha) }
            return out
        }

        public var effectivePatchLinks: [GenerationPatchLink] {
            if !patchLinks.isEmpty {
                return patchLinks
            }
            return patchShas.enumerated().map { idx, sha in
                GenerationPatchLink(gen: UInt64(idx) + 1, parentGen: UInt64(idx), sha256: sha)
            }
        }

        public var isValid: Bool {
            guard schemaVersion == XCLoomHotPatchChainStore.schemaVersion,
                  genId >= 1,
                  XCLoomHotPatchChainStore.isValidBundleBuildId(bundleBuildId),
                  patchShas.count <= XCLoomHotPatchChainStore.maxPatchShasPerGeneration else {
                return false
            }
            if let parent = parentGenId, parent >= genId {
                return false
            }
            if let sha = codeObjectSha, !XCLoomHotPatchChainStore.isValidSha256Hex(sha) {
                return false
            }
            if let uuid = codeUuid, !XCLoomPatchChainMeta.isValidCanonicalUUID(uuid) {
                return false
            }
            if let sha = resourceObjectSha, !XCLoomHotPatchChainStore.isValidSha256Hex(sha) {
                return false
            }
            for sha in patchShas {
                if !XCLoomHotPatchChainStore.isValidSha256Hex(sha) {
                    return false
                }
            }
            if !patchLinks.isEmpty {
                guard patchLinks.count == patchShas.count else { return false }
                var expectedParent: UInt64 = 0
                for (link, sha) in zip(patchLinks, patchShas) {
                    guard XCLoomHotPatchChainStore.isValidSha256Hex(link.sha256),
                          link.sha256 == sha,
                          link.gen > expectedParent,
                          link.parentGen == expectedParent else {
                        return false
                    }
                    expectedParent = link.gen
                }
            }
            return true
        }
    }

    /// Atomically persisted store head at `HEAD.json`.
    /// Byte-compatible with Rust `xcloom_pack::generation_store::HeadState`.
    public struct HeadState: Codable, Equatable, Sendable {
        public var schemaVersion: UInt32
        public var bundleBuildId: String
        public var currentGen: UInt64
        public var lastHealthyGen: UInt64
        public var launchCrashCount: UInt32
        public var rollbackStage: RollbackStage
        public var maxCrashesBeforeRollback: UInt32
        public var bootInProgress: Bool
        public var nextGenId: UInt64

        enum CodingKeys: String, CodingKey {
            case schemaVersion = "schema_version"
            case bundleBuildId = "bundle_build_id"
            case currentGen = "current_gen"
            case lastHealthyGen = "last_healthy_gen"
            case launchCrashCount = "launch_crash_count"
            case rollbackStage = "rollback_stage"
            case maxCrashesBeforeRollback = "max_crashes_before_rollback"
            case bootInProgress = "boot_in_progress"
            case nextGenId = "next_gen_id"
        }

        public init(
            schemaVersion: UInt32 = XCLoomHotPatchChainStore.schemaVersion,
            bundleBuildId: String,
            currentGen: UInt64 = 0,
            lastHealthyGen: UInt64 = 0,
            launchCrashCount: UInt32 = 0,
            rollbackStage: RollbackStage = .none,
            maxCrashesBeforeRollback: UInt32 = XCLoomHotPatchChainStore.defaultMaxCrashesBeforeRollback,
            bootInProgress: Bool = false,
            nextGenId: UInt64 = 1
        ) {
            self.schemaVersion = schemaVersion
            self.bundleBuildId = bundleBuildId
            self.currentGen = currentGen
            self.lastHealthyGen = lastHealthyGen
            self.launchCrashCount = launchCrashCount
            self.rollbackStage = rollbackStage
            self.maxCrashesBeforeRollback = max(1, maxCrashesBeforeRollback)
            self.bootInProgress = bootInProgress
            self.nextGenId = max(1, nextGenId)
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.schemaVersion = try c.decode(UInt32.self, forKey: .schemaVersion)
            self.bundleBuildId = try c.decode(String.self, forKey: .bundleBuildId)
            self.currentGen = try c.decode(UInt64.self, forKey: .currentGen)
            self.lastHealthyGen = try c.decode(UInt64.self, forKey: .lastHealthyGen)
            self.launchCrashCount = try c.decode(UInt32.self, forKey: .launchCrashCount)
            self.rollbackStage = try c.decode(RollbackStage.self, forKey: .rollbackStage)
            self.maxCrashesBeforeRollback = try c.decode(UInt32.self, forKey: .maxCrashesBeforeRollback)
            self.bootInProgress = try c.decodeIfPresent(Bool.self, forKey: .bootInProgress) ?? false
            if let explicitNext = try c.decodeIfPresent(UInt64.self, forKey: .nextGenId) {
                self.nextGenId = explicitNext
            } else {
                let ceiling = max(self.currentGen, self.lastHealthyGen)
                self.nextGenId = max(1, XCLoomHotPatchChainStore.saturatingAdd(ceiling, 1))
            }
        }

        public var isValid: Bool {
            schemaVersion == XCLoomHotPatchChainStore.schemaVersion
                && XCLoomHotPatchChainStore.isValidBundleBuildId(bundleBuildId)
                && maxCrashesBeforeRollback >= 1
                && nextGenId >= 1
                && nextGenId > currentGen
                && nextGenId > lastHealthyGen
        }

        func allocatedNextGen(minNext: UInt64 = 1) -> UInt64 {
            let cNext = XCLoomHotPatchChainStore.saturatingAdd(currentGen, 1)
            let hNext = XCLoomHotPatchChainStore.saturatingAdd(lastHealthyGen, 1)
            return max(1, max(max(nextGenId, minNext), max(cNext, hNext)))
        }
    }

    /// 3-state load status for `HEAD.json` (missing never aliases corrupt).
    public enum HeadLoadState: Equatable, Sendable {
        case missing
        case corrupt(String)
        case loaded(HeadState)
    }

    public struct GcQuota: Equatable, Sendable {
        public let maxRetainedGenerations: Int
        public let maxStoreBytes: UInt64

        public static let `default` = GcQuota(
            maxRetainedGenerations: XCLoomHotPatchChainStore.defaultMaxRetainedGenerations,
            maxStoreBytes: XCLoomHotPatchChainStore.defaultMaxStoreBytes
        )

        public init(maxRetainedGenerations: Int, maxStoreBytes: UInt64) {
            self.maxRetainedGenerations = max(0, maxRetainedGenerations)
            self.maxStoreBytes = maxStoreBytes
        }
    }

    public struct GcPlan: Equatable, Sendable {
        public let keptGenerations: Set<UInt64>
        public let evictGenerations: [UInt64]
        public let keptObjects: Set<String>
        public let evictObjects: [String]
    }

    public enum ColdLaunchOutcome: Equatable, Sendable {
        case bootGen0
        case bundleBuildIdReset(previousBundleBuildId: String)
        case bootGeneration(genId: UInt64, observedCrashCount: UInt32)
        case truncatedPatches(
            previousGen: UInt64,
            targetGen: UInt64,
            observedCrashCount: UInt32,
            newManifest: GenerationManifest?
        )
        case rolledBackToPreviousGen(
            previousGen: UInt64,
            targetGen: UInt64,
            observedCrashCount: UInt32,
            corruptCurrent: Bool
        )
        case rolledBackToGen0(
            previousGen: UInt64,
            observedCrashCount: UInt32,
            corruptState: Bool
        )
    }

    public struct ColdLaunchDecision: Equatable, Sendable {
        public let nextHead: HeadState
        public let outcome: ColdLaunchOutcome
        public let needsGc: Bool

        public var observedCrashCount: UInt32 {
            switch outcome {
            case .bootGen0, .bundleBuildIdReset:
                return 0
            case .bootGeneration(_, let c),
                 .truncatedPatches(_, _, let c, _),
                 .rolledBackToPreviousGen(_, _, let c, _),
                 .rolledBackToGen0(_, let c, _):
                return c
            }
        }
    }

    public enum ReplayTruncateOutcome: Equatable, Sendable {
        case droppedToGen0(previousGen: UInt64)
        case truncatedToGeneration(
            previousGen: UInt64,
            targetGen: UInt64,
            newManifest: GenerationManifest
        )
    }

    public struct ReplayTruncateDecision: Equatable, Sendable {
        public let nextHead: HeadState
        public let outcome: ReplayTruncateOutcome
        public let needsGc: Bool
    }

    public struct LaunchPlan: Equatable, Sendable {
        public let decision: ColdLaunchDecision
        public let activeManifest: GenerationManifest?
        public let gcPlan: GcPlan?

        public var head: HeadState { decision.nextHead }
        public var rollbackStage: RollbackStage { decision.nextHead.rollbackStage }
        public var rolledBack: Bool {
            switch decision.outcome {
            case .truncatedPatches, .rolledBackToPreviousGen, .rolledBackToGen0:
                return true
            case .bootGen0, .bundleBuildIdReset, .bootGeneration:
                return false
            }
        }
        public var bundleBuildIdReset: Bool {
            if case .bundleBuildIdReset = decision.outcome { return true }
            return false
        }
        public var observedCrashCount: UInt32 {
            switch decision.outcome {
            case .bootGen0, .bundleBuildIdReset:
                return 0
            case .bootGeneration(_, let c),
                 .truncatedPatches(_, _, let c, _),
                 .rolledBackToPreviousGen(_, _, let c, _),
                 .rolledBackToGen0(_, let c, _):
                return c
            }
        }
    }

    // Legacy projection types preserved for existing hot-patch replay callers.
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
        public let activeGenId: UInt64
        public let rollbackStage: RollbackStage
        public let activeManifest: GenerationManifest?

        public init(
            rolledBackDueToCrashes: Bool,
            entriesToReplay: [Entry],
            crashCount: Int,
            activeGenId: UInt64 = 0,
            rollbackStage: RollbackStage = .none,
            activeManifest: GenerationManifest? = nil
        ) {
            self.rolledBackDueToCrashes = rolledBackDueToCrashes
            self.entriesToReplay = entriesToReplay
            self.crashCount = crashCount
            self.activeGenId = activeGenId
            self.rollbackStage = rollbackStage
            self.activeManifest = activeManifest
        }
    }

    public static let shared = XCLoomHotPatchChainStore()

    private let lock = NSLock()
    private let overrideRootURL: URL?
    private var pendingTwoLayerLaunchPlan: (bundleBuildId: String, plan: LaunchPlan)? = nil
    private var activeTwoLayerBuildIdStorage: String? = nil

    public var activeTwoLayerBundleBuildId: String? {
        lock.withLock { activeTwoLayerBuildIdStorage }
    }

    public init(rootURL: URL? = nil) {
        self.overrideRootURL = rootURL
    }

    /// Root state directory under `Library/Application Support/XCLoomHotKernel/` (never
    /// `Library/Caches/`), preserving existing `install_id` and crash recorder state continuity.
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

    /// Canonical unified generation store directory: `Library/Application Support/XCLoomHotKernel/store/`.
    public var storeDirURL: URL {
        rootDirURL.appendingPathComponent("store", isDirectory: true)
    }

    public var objectsDirURL: URL {
        storeDirURL.appendingPathComponent("objects", isDirectory: true)
    }

    public var generationsDirURL: URL {
        storeDirURL.appendingPathComponent("generations", isDirectory: true)
    }

    public var stageDirURL: URL {
        storeDirURL.appendingPathComponent("stage", isDirectory: true)
    }

    /// Content-addressed materialized resource layer directories (`store/res_layers/<layer_sha>/`).
    public var resourceLayersDirURL: URL {
        storeDirURL.appendingPathComponent("res_layers", isDirectory: true)
    }

    public var headURL: URL {
        storeDirURL.appendingPathComponent("HEAD.json", isDirectory: false)
    }

    // MARK: - Pure Validation & Pure State-Machine Reducers (Zero I/O)

    public static func isValidSha256Hex(_ raw: String) -> Bool {
        let utf8 = raw.utf8
        guard utf8.count == 64 else { return false }
        for b in utf8 {
            let isDigit = b >= 0x30 && b <= 0x39
            let isLowerHex = b >= 0x61 && b <= 0x66
            if !isDigit && !isLowerHex {
                return false
            }
        }
        return true
    }

    public static func isValidBundleBuildId(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed == raw, raw.utf8.count <= 128, !raw.contains("..") else {
            return false
        }
        for b in raw.utf8 {
            if b < 0x21 || b > 0x7E || b == 0x2F || b == 0x5C {
                return false
            }
        }
        return true
    }

    /// Pure total reducer mirroring Rust `xcloom_pack::generation_store::plan_cold_launch`.
    public static func planColdLaunch(
        head headLoad: HeadLoadState,
        bundleBuildId: String,
        currentGenManifest: GenerationManifest?,
        lastHealthyManifest: GenerationManifest?,
        minNextGenId: UInt64 = 1,
        defaultMaxCrashes: UInt32 = defaultMaxCrashesBeforeRollback
    ) -> ColdLaunchDecision {
        let maxDefault = max(1, defaultMaxCrashes)
        let minNext = max(1, minNextGenId)

        let head: HeadState
        switch headLoad {
        case .missing:
            let next = HeadState(
                bundleBuildId: bundleBuildId,
                maxCrashesBeforeRollback: maxDefault,
                nextGenId: minNext
            )
            return ColdLaunchDecision(nextHead: next, outcome: .bootGen0, needsGc: false)
        case .corrupt:
            let next = HeadState(
                bundleBuildId: bundleBuildId,
                rollbackStage: .rolledBackToGen0,
                maxCrashesBeforeRollback: maxDefault,
                nextGenId: minNext
            )
            return ColdLaunchDecision(
                nextHead: next,
                outcome: .rolledBackToGen0(previousGen: genZero, observedCrashCount: 0, corruptState: true),
                needsGc: true
            )
        case .loaded(let loaded):
            guard loaded.isValid else {
                let next = HeadState(
                    bundleBuildId: bundleBuildId,
                    rollbackStage: .rolledBackToGen0,
                    maxCrashesBeforeRollback: maxDefault,
                    nextGenId: minNext
                )
                return ColdLaunchDecision(
                    nextHead: next,
                    outcome: .rolledBackToGen0(previousGen: genZero, observedCrashCount: 0, corruptState: true),
                    needsGc: true
                )
            }
            head = loaded
        }

        if head.bundleBuildId != bundleBuildId {
            let next = HeadState(
                bundleBuildId: bundleBuildId,
                maxCrashesBeforeRollback: head.maxCrashesBeforeRollback,
                nextGenId: head.allocatedNextGen(minNext: minNext)
            )
            return ColdLaunchDecision(
                nextHead: next,
                outcome: .bundleBuildIdReset(previousBundleBuildId: head.bundleBuildId),
                needsGc: true
            )
        }

        if head.currentGen == genZero {
            var next = head
            next.launchCrashCount = 0
            next.bootInProgress = false
            next.nextGenId = head.allocatedNextGen(minNext: minNext)
            return ColdLaunchDecision(nextHead: next, outcome: .bootGen0, needsGc: false)
        }

        let healthyFallbackOk: Bool = {
            guard head.lastHealthyGen > genZero,
                  head.lastHealthyGen != head.currentGen,
                  let hm = lastHealthyManifest else {
                return false
            }
            return hm.genId == head.lastHealthyGen && hm.bundleBuildId == head.bundleBuildId && hm.isValid
        }()

        guard let currentManifest = currentGenManifest,
              currentManifest.genId == head.currentGen,
              currentManifest.bundleBuildId == head.bundleBuildId,
              currentManifest.isValid else {
            if healthyFallbackOk {
                var next = head
                next.currentGen = head.lastHealthyGen
                next.launchCrashCount = 0
                next.rollbackStage = .rolledBackToPreviousGen
                next.bootInProgress = true
                next.nextGenId = head.allocatedNextGen(minNext: minNext)
                return ColdLaunchDecision(
                    nextHead: next,
                    outcome: .rolledBackToPreviousGen(
                        previousGen: head.currentGen,
                        targetGen: head.lastHealthyGen,
                        observedCrashCount: head.launchCrashCount,
                        corruptCurrent: true
                    ),
                    needsGc: true
                )
            }
            var next = head
            next.currentGen = genZero
            next.lastHealthyGen = genZero
            next.launchCrashCount = 0
            next.rollbackStage = .rolledBackToGen0
            next.bootInProgress = false
            next.nextGenId = head.allocatedNextGen(minNext: minNext)
            return ColdLaunchDecision(
                nextHead: next,
                outcome: .rolledBackToGen0(
                    previousGen: head.currentGen,
                    observedCrashCount: head.launchCrashCount,
                    corruptState: true
                ),
                needsGc: true
            )
        }

        let observedCrashes: UInt32 = head.bootInProgress
            ? (head.launchCrashCount == UInt32.max ? UInt32.max : head.launchCrashCount + 1)
            : head.launchCrashCount
        let threshold = max(1, head.maxCrashesBeforeRollback)

        if observedCrashes < threshold {
            var next = head
            next.launchCrashCount = observedCrashes
            next.bootInProgress = true
            next.nextGenId = head.allocatedNextGen(minNext: minNext)
            return ColdLaunchDecision(
                nextHead: next,
                outcome: .bootGeneration(genId: head.currentGen, observedCrashCount: observedCrashes),
                needsGc: false
            )
        }

        // Rung 1: truncate hot patches on `current_gen` (only from `.none`).
        // When a patch-only generation has a verified distinct `last_healthy_gen`, fall through
        // to Rung 2 instead of wiping `last_healthy_gen` straight to Gen-0.
        if head.rollbackStage == .none
            && !currentManifest.patchShas.isEmpty
            && (currentManifest.hasBaseOverlay || !healthyFallbackOk) {
            if currentManifest.hasBaseOverlay {
                let newGenId = head.allocatedNextGen(minNext: minNext)
                let newManifest = GenerationManifest(
                    schemaVersion: schemaVersion,
                    genId: newGenId,
                    parentGenId: head.currentGen,
                    bundleBuildId: head.bundleBuildId,
                    codeObjectSha: currentManifest.codeObjectSha,
                    codeUuid: currentManifest.codeUuid,
                    resourceObjectSha: currentManifest.resourceObjectSha,
                    patchShas: [],
                    patchLinks: []
                )
                let nextHealthy = (head.lastHealthyGen == head.currentGen) ? genZero : head.lastHealthyGen
                var next = head
                next.currentGen = newGenId
                next.lastHealthyGen = nextHealthy
                next.launchCrashCount = 0
                next.rollbackStage = .patchesTruncated
                next.bootInProgress = true
                next.nextGenId = saturatingAdd(newGenId, 1)
                return ColdLaunchDecision(
                    nextHead: next,
                    outcome: .truncatedPatches(
                        previousGen: head.currentGen,
                        targetGen: newGenId,
                        observedCrashCount: observedCrashes,
                        newManifest: newManifest
                    ),
                    needsGc: true
                )
            }
            var next = head
            next.currentGen = genZero
            next.lastHealthyGen = genZero
            next.launchCrashCount = 0
            next.rollbackStage = .patchesTruncated
            next.bootInProgress = false
            next.nextGenId = head.allocatedNextGen(minNext: minNext)
            return ColdLaunchDecision(
                nextHead: next,
                outcome: .truncatedPatches(
                    previousGen: head.currentGen,
                    targetGen: genZero,
                    observedCrashCount: observedCrashes,
                    newManifest: nil
                ),
                needsGc: true
            )
        }

        // Rung 2: roll back to verified `last_healthy_gen` (only from `.none` or `.patchesTruncated`).
        if (head.rollbackStage == .none || head.rollbackStage == .patchesTruncated) && healthyFallbackOk {
            var next = head
            next.currentGen = head.lastHealthyGen
            next.launchCrashCount = 0
            next.rollbackStage = .rolledBackToPreviousGen
            next.bootInProgress = true
            next.nextGenId = head.allocatedNextGen(minNext: minNext)
            return ColdLaunchDecision(
                nextHead: next,
                outcome: .rolledBackToPreviousGen(
                    previousGen: head.currentGen,
                    targetGen: head.lastHealthyGen,
                    observedCrashCount: observedCrashes,
                    corruptCurrent: false
                ),
                needsGc: true
            )
        }

        // Rung 3: unconditional rollback to Gen-0 safe baseline.
        var next = head
        next.currentGen = genZero
        next.lastHealthyGen = genZero
        next.launchCrashCount = 0
        next.rollbackStage = .rolledBackToGen0
        next.bootInProgress = false
        next.nextGenId = head.allocatedNextGen(minNext: minNext)
        return ColdLaunchDecision(
            nextHead: next,
            outcome: .rolledBackToGen0(
                previousGen: head.currentGen,
                observedCrashCount: observedCrashes,
                corruptState: false
            ),
            needsGc: true
        )
    }

    /// Pure transition for truncating a hot-patch chain mid-replay. Mirrors Rust
    /// `xcloom_pack::generation_store::plan_replay_truncate`.
    public static func planReplayTruncate(
        head: HeadState,
        bundleBuildId: String,
        currentManifest: GenerationManifest?,
        throughPatchGen: UInt64,
        minNextGenId: UInt64 = 1
    ) -> ReplayTruncateDecision? {
        guard head.isValid,
              head.bundleBuildId == bundleBuildId,
              head.currentGen > genZero,
              let cur = currentManifest,
              cur.genId == head.currentGen,
              cur.bundleBuildId == bundleBuildId,
              cur.isValid else {
            return nil
        }

        let keptLinks = cur.effectivePatchLinks.filter { $0.gen <= throughPatchGen }
        let keptShas = keptLinks.map(\.sha256)
        guard keptShas.count != cur.patchShas.count else {
            return nil
        }

        let minNext = max(1, minNextGenId)
        let nextHealthy = (head.lastHealthyGen == head.currentGen) ? genZero : head.lastHealthyGen

        if !cur.hasBaseOverlay && keptShas.isEmpty {
            let nextStage: RollbackStage
            switch head.rollbackStage {
            case .none, .patchesTruncated:
                nextStage = .patchesTruncated
            case .rolledBackToPreviousGen, .rolledBackToGen0:
                nextStage = .rolledBackToGen0
            }
            let finalHealthy = (nextStage == .rolledBackToGen0) ? genZero : nextHealthy
            var next = head
            next.currentGen = genZero
            next.lastHealthyGen = finalHealthy
            next.launchCrashCount = 0
            next.rollbackStage = nextStage
            next.bootInProgress = false
            next.nextGenId = head.allocatedNextGen(minNext: minNext)
            return ReplayTruncateDecision(
                nextHead: next,
                outcome: .droppedToGen0(previousGen: cur.genId),
                needsGc: true
            )
        }

        let newGenId = head.allocatedNextGen(minNext: minNext)
        let newManifest = GenerationManifest(
            schemaVersion: schemaVersion,
            genId: newGenId,
            parentGenId: cur.genId,
            bundleBuildId: bundleBuildId,
            codeObjectSha: cur.codeObjectSha,
            codeUuid: cur.codeUuid,
            resourceObjectSha: cur.resourceObjectSha,
            patchShas: keptShas,
            patchLinks: keptLinks
        )
        let nextStage: RollbackStage = (keptShas.isEmpty && head.rollbackStage == .none)
            ? .patchesTruncated
            : head.rollbackStage
        var next = head
        next.currentGen = newGenId
        next.lastHealthyGen = nextHealthy
        next.launchCrashCount = head.launchCrashCount
        next.rollbackStage = nextStage
        next.bootInProgress = head.bootInProgress
        next.nextGenId = saturatingAdd(newGenId, 1)
        return ReplayTruncateDecision(
            nextHead: next,
            outcome: .truncatedToGeneration(
                previousGen: cur.genId,
                targetGen: newGenId,
                newManifest: newManifest
            ),
            needsGc: true
        )
    }

    /// Pure transition for `markHealthy(genId:)`.
    public static func planMarkHealthy(
        head: HeadState,
        genId: UInt64,
        manifestVerified: Bool
    ) -> HeadState? {
        guard head.isValid, genId == head.currentGen else { return nil }
        if genId > genZero && !manifestVerified {
            return nil
        }
        var next = head
        next.lastHealthyGen = head.currentGen
        next.launchCrashCount = 0
        next.rollbackStage = .none
        next.bootInProgress = false
        return next
    }

    /// Pure quota-bounded GC planner mirroring Rust `xcloom_pack::generation_store::plan_gc`.
    public static func planGc(
        head: HeadState,
        generations: [UInt64: GenerationManifest?],
        objects: [String: UInt64],
        quota: GcQuota
    ) -> GcPlan {
        var pinned = Set<UInt64>()
        for g in [head.currentGen, head.lastHealthyGen] where g > genZero {
            if let opt = generations[g],
               let m = opt,
               m.genId == g,
               m.bundleBuildId == head.bundleBuildId,
               m.isValid {
                pinned.insert(g)
            }
        }
        var keptGens = pinned
        var keptObjs = Set<String>()
        for g in keptGens {
            if let opt = generations[g], let m = opt {
                keptObjs.formUnion(m.referencedObjectShas)
            }
        }
        var usedBytes: UInt64 = 0
        for sha in keptObjs {
            usedBytes = saturatingAdd(usedBytes, objects[sha] ?? 0)
        }

        let candidates: [(UInt64, GenerationManifest)] = generations.compactMap { (genId, opt) in
            guard !pinned.contains(genId),
                  let m = opt,
                  m.genId == genId,
                  m.bundleBuildId == head.bundleBuildId,
                  m.isValid else {
                return nil
            }
            return (genId, m)
        }.sorted { $0.0 > $1.0 }

        for (genId, m) in candidates {
            if keptGens.count >= quota.maxRetainedGenerations {
                break
            }
            let refs = m.referencedObjectShas
            var added: UInt64 = 0
            for sha in refs where !keptObjs.contains(sha) {
                added = saturatingAdd(added, objects[sha] ?? 0)
            }
            if saturatingAdd(usedBytes, added) <= quota.maxStoreBytes {
                keptGens.insert(genId)
                keptObjs.formUnion(refs)
                usedBytes = saturatingAdd(usedBytes, added)
            } else {
                break
            }
        }

        let evictGens = generations.keys.filter { !keptGens.contains($0) }.sorted()
        let evictObjs = objects.keys.filter { !keptObjs.contains($0) }.sorted()
        return GcPlan(
            keptGenerations: keptGens,
            evictGenerations: evictGens,
            keptObjects: keptObjs,
            evictObjects: evictObjs
        )
    }

    // MARK: - Symlink-Safe Atomic POSIX Filesystem Helpers

    private static func syncFd(_ fd: Int32) -> Bool {
        if fcntl(fd, F_FULLFSYNC) == 0 {
            return true
        }
        return Darwin.fsync(fd) == 0
    }

    private static func isSymlinkPath(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    private static func isNonSymlinkDirectory(_ url: URL) -> Bool {
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFDIR
    }

    private static func hasRawDotDotComponent(_ url: URL) -> Bool {
        url.path.split(separator: "/").contains("..")
    }

    private static func canonicalGenerationId(from name: String) -> UInt64? {
        guard let id = UInt64(name), id >= 1, name == "\(id)" else {
            return nil
        }
        return id
    }

    private static func canonicalizeDir(_ url: URL) -> String? {
        guard let cPath = realpath(url.path, nil) else { return nil }
        defer { free(cPath) }
        return String(cString: cPath)
    }

    private static func pathForOpenFd(_ fd: Int32) -> String? {
        var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let rc = buf.withUnsafeMutableBufferPointer { ptr -> Int32 in
            guard let base = ptr.baseAddress else { return -1 }
            return fcntl(fd, F_GETPATH, base)
        }
        guard rc == 0 else { return nil }
        return String(
            decoding: buf.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)),
            as: UTF8.self
        )
    }

    private static func hasSymlinkBelow(root: URL, target: URL) -> Bool {
        if hasRawDotDotComponent(root) || hasRawDotDotComponent(target) {
            return true
        }
        if isSymlinkPath(root.path) {
            return true
        }
        let rootComps = root.standardizedFileURL.pathComponents
        let targetComps = target.standardizedFileURL.pathComponents
        guard targetComps.count >= rootComps.count,
              Array(targetComps.prefix(rootComps.count)) == rootComps else {
            return true
        }
        var cur = root
        for comp in targetComps.dropFirst(rootComps.count) {
            if comp == ".." || comp == "." || comp.isEmpty {
                return true
            }
            cur = cur.appendingPathComponent(comp, isDirectory: false)
            if isSymlinkPath(cur.path) {
                return true
            }
        }
        return false
    }

    @discardableResult
    private func ensureExcludedDirectory(_ url: URL) -> Bool {
        if Self.hasRawDotDotComponent(url) || Self.isSymlinkPath(url.path) {
            return false
        }
        do {
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        } catch {
            return false
        }
        guard Self.isNonSymlinkDirectory(url) else {
            return false
        }
        var mutable = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutable.setResourceValues(values)
        return true
    }

    private func ensureStoreDirsLocked() -> Bool {
        ensureExcludedDirectory(rootDirURL)
            && ensureExcludedDirectory(storeDirURL)
            && ensureExcludedDirectory(objectsDirURL)
            && ensureExcludedDirectory(generationsDirURL)
            && ensureExcludedDirectory(stageDirURL)
            && ensureExcludedDirectory(resourceLayersDirURL)
    }

    private static func readBoundedRegularNoFollow(at url: URL, under rootDir: URL, maxBytes: Int) -> Data? {
        guard !hasSymlinkBelow(root: rootDir, target: url),
              isNonSymlinkDirectory(rootDir),
              let canonRoot = canonicalizeDir(rootDir) else {
            return nil
        }
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_nlink == 1,
              st.st_size >= 0,
              Int64(st.st_size) <= Int64(maxBytes) else {
            return nil
        }
        // Verify the opened descriptor's kernel path stays confined inside `canonRoot` and matches
        // the on-disk `(st_dev, st_ino)` (closing TOCTOU rename/symlink/hardlink races).
        guard let openedPath = pathForOpenFd(fd),
              openedPath.hasPrefix(canonRoot + "/") else {
            return nil
        }
        var lst = stat()
        guard lstat(openedPath, &lst) == 0,
              (lst.st_mode & S_IFMT) == S_IFREG,
              lst.st_nlink == 1,
              lst.st_dev == st.st_dev,
              lst.st_ino == st.st_ino else {
            return nil
        }

        let expectedCap = Int(st.st_size)
        var out = Data()
        out.reserveCapacity(min(expectedCap, 64 * 1024))
        var buf = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            let n = buf.withUnsafeMutableBytes { raw -> Int in
                Darwin.read(fd, raw.baseAddress, raw.count)
            }
            if n > 0 {
                if out.count + n > maxBytes {
                    return nil
                }
                out.append(contentsOf: buf[0..<n])
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
        return out
    }

    private func writeAtomicSyncedNoFollow(_ data: Data, to dst: URL, under rootDir: URL) -> Bool {
        let parent = dst.deletingLastPathComponent()
        guard !Self.hasSymlinkBelow(root: rootDir, target: dst),
              ensureExcludedDirectory(parent),
              !Self.hasSymlinkBelow(root: rootDir, target: dst) else {
            return false
        }
        var existing = stat()
        if lstat(dst.path, &existing) == 0 {
            let kind = existing.st_mode & S_IFMT
            if kind != S_IFREG || existing.st_nlink != 1 {
                return false
            }
        }

        let tmpName = ".\(dst.lastPathComponent).tmp.\(UUID().uuidString)"
        let tmpURL = parent.appendingPathComponent(tmpName, isDirectory: false)
        let fd = Darwin.open(
            tmpURL.path,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            mode_t(0o600)
        )
        guard fd >= 0 else { return false }

        var writeOk = true
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let n = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                if n > 0 {
                    offset += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    writeOk = false
                    break
                }
            }
        }
        let syncOk = writeOk && Self.syncFd(fd)
        let closeOk = (Darwin.close(fd) == 0)
        guard syncOk && closeOk else {
            _ = Darwin.unlink(tmpURL.path)
            return false
        }

        #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        try? FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
            ofItemAtPath: tmpURL.path
        )
        #endif
        var mutableTmp = tmpURL
        var tmpVals = URLResourceValues()
        tmpVals.isExcludedFromBackup = true
        try? mutableTmp.setResourceValues(tmpVals)

        guard Darwin.rename(tmpURL.path, dst.path) == 0 else {
            _ = Darwin.unlink(tmpURL.path)
            return false
        }
        var mutableDst = dst
        var dstVals = URLResourceValues()
        dstVals.isExcludedFromBackup = true
        try? mutableDst.setResourceValues(dstVals)

        let dirFd = Darwin.open(parent.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if dirFd >= 0 {
            _ = Self.syncFd(dirFd)
            _ = Darwin.close(dirFd)
        }
        return true
    }

    /// Materialize a verified content-addressed object to a unique path via APFS `clonefile`
    /// (`CLONE_NOFOLLOW`, preserving `st_nlink == 1`) with atomic copy fallback so `dlopen` never
    /// loads directly from `objects/<sha256>` and `A -> B -> A` reverts always receive a fresh path.
    private func cloneOrCopyVerifiedObjectLocked(sha256: String, to dst: URL, under rootDir: URL) -> Bool {
        guard let verifiedBytes = readVerifiedObjectLocked(sha256: sha256) else {
            return false
        }
        let parent = dst.deletingLastPathComponent()
        guard !Self.hasSymlinkBelow(root: rootDir, target: dst),
              ensureExcludedDirectory(parent),
              !Self.hasSymlinkBelow(root: rootDir, target: dst) else {
            return false
        }
        var existing = stat()
        if lstat(dst.path, &existing) == 0 {
            let kind = existing.st_mode & S_IFMT
            if kind != S_IFREG || existing.st_nlink != 1 {
                return false
            }
        }

        let srcObj = objectsDirURL.appendingPathComponent(sha256, isDirectory: false)
        let tmpName = ".\(dst.lastPathComponent).clone.\(UUID().uuidString)"
        let tmpURL = parent.appendingPathComponent(tmpName, isDirectory: false)
        if clonefile(srcObj.path, tmpURL.path, UInt32(CLONE_NOFOLLOW)) == 0 {
            var cst = stat()
            if lstat(tmpURL.path, &cst) == 0,
               (cst.st_mode & S_IFMT) == S_IFREG,
               cst.st_nlink == 1 {
                #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
                try? FileManager.default.setAttributes(
                    [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                    ofItemAtPath: tmpURL.path
                )
                #endif
                var mutableTmp = tmpURL
                var tmpVals = URLResourceValues()
                tmpVals.isExcludedFromBackup = true
                try? mutableTmp.setResourceValues(tmpVals)

                let tmpFd = Darwin.open(tmpURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                let synced = tmpFd >= 0 && Self.syncFd(tmpFd)
                if tmpFd >= 0 { _ = Darwin.close(tmpFd) }
                if synced && Darwin.rename(tmpURL.path, dst.path) == 0 {
                    var mutableDst = dst
                    var dstVals = URLResourceValues()
                    dstVals.isExcludedFromBackup = true
                    try? mutableDst.setResourceValues(dstVals)
                    let dirFd = Darwin.open(parent.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                    if dirFd >= 0 {
                        _ = Self.syncFd(dirFd)
                        _ = Darwin.close(dirFd)
                    }
                    return true
                }
            }
            _ = Darwin.unlink(tmpURL.path)
        }
        return writeAtomicSyncedNoFollow(verifiedBytes, to: dst, under: rootDir)
    }

    /// Remove a file, symlink (unlinked without traversing), or directory subtree strictly confined
    /// beneath `rootDir` using parent confinement + `lstat` before every unlink/rmdir so GC never
    /// follows symlinks or unlinks outside `rootDir`.
    private static func removeSubtreeNoFollow(_ target: URL, under rootDir: URL) {
        let name = target.lastPathComponent
        guard !name.isEmpty,
              name != ".",
              name != "..",
              !hasRawDotDotComponent(target),
              !hasRawDotDotComponent(rootDir),
              isNonSymlinkDirectory(rootDir) else {
            return
        }
        let parent = target.deletingLastPathComponent()
        guard !hasSymlinkBelow(root: rootDir, target: parent),
              let canonRoot = canonicalizeDir(rootDir),
              let canonParent = canonicalizeDir(parent),
              (canonParent == canonRoot || canonParent.hasPrefix(canonRoot + "/")) else {
            return
        }
        var st = stat()
        guard lstat(target.path, &st) == 0 else { return }
        let kind = st.st_mode & S_IFMT
        if kind == S_IFLNK || kind != S_IFDIR {
            _ = Darwin.unlink(target.path)
            return
        }
        guard !hasSymlinkBelow(root: rootDir, target: target),
              let canonTarget = canonicalizeDir(target),
              canonTarget.hasPrefix(canonRoot + "/") else {
            return
        }
        if let children = try? FileManager.default.contentsOfDirectory(
            at: target,
            includingPropertiesForKeys: nil,
            options: []
        ) {
            for child in children {
                removeSubtreeNoFollow(child, under: target)
            }
        }
        _ = Darwin.rmdir(target.path)
    }

    private func cleanupStageDirLocked() {
        guard Self.isNonSymlinkDirectory(storeDirURL),
              Self.isNonSymlinkDirectory(stageDirURL),
              let items = try? FileManager.default.contentsOfDirectory(
                  at: stageDirURL,
                  includingPropertiesForKeys: nil,
                  options: []
              ) else {
            return
        }
        for item in items {
            Self.removeSubtreeNoFollow(item, under: stageDirURL)
        }
    }

    // MARK: - Persistent Install ID

    /// Persistent per-install UUIDv4 stored under `Library/Application Support/XCLoomHotKernel/install_id`.
    public func loadOrCreateInstallId() -> String {
        lock.withLock {
            let root = rootDirURL
            _ = ensureExcludedDirectory(root)
            let url = root.appendingPathComponent("install_id", isDirectory: false)
            if let data = Self.readBoundedRegularNoFollow(at: url, under: root, maxBytes: 256),
               let raw = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
               !raw.isEmpty {
                return raw.uppercased()
            }
            let fresh = UUID().uuidString.uppercased()
            _ = writeAtomicSyncedNoFollow(Data(fresh.utf8), to: url, under: root)
            return fresh
        }
    }

    // MARK: - Canonical Generation Store Operations

    /// Store immutable bytes under `objects/<sha256>` verified by SHA-256 and synced atomically.
    public func putObject(_ data: Data, expectedSha256: String? = nil) -> String? {
        lock.withLock {
            putObjectLocked(data, expectedSha256: expectedSha256)
        }
    }

    private func putObjectLocked(_ data: Data, expectedSha256: String? = nil) -> String? {
        guard data.count <= Self.maxObjectBytes,
              ensureStoreDirsLocked(),
              let actual = xcloomSha256Hex(data),
              Self.isValidSha256Hex(actual) else {
            return nil
        }
        if let exp = expectedSha256 {
            guard Self.isValidSha256Hex(exp), exp == actual else {
                return nil
            }
        }
        let dst = objectsDirURL.appendingPathComponent(actual, isDirectory: false)
        var existingStat = stat()
        if lstat(dst.path, &existingStat) == 0 {
            let kind = existingStat.st_mode & S_IFMT
            if kind != S_IFREG || existingStat.st_nlink != 1 {
                return nil
            }
        }
        if let existing = Self.readBoundedRegularNoFollow(at: dst, under: storeDirURL, maxBytes: Self.maxObjectBytes),
           xcloomSha256Hex(existing) == actual {
            return actual
        }
        guard writeAtomicSyncedNoFollow(data, to: dst, under: storeDirURL) else {
            return nil
        }
        return actual
    }

    /// Read and SHA-256 verify `objects/<sha256>` (rejecting symlinks, traversal, or tampering).
    public func readVerifiedObject(sha256: String) -> Data? {
        lock.withLock {
            readVerifiedObjectLocked(sha256: sha256)
        }
    }

    private func readVerifiedObjectLocked(sha256: String) -> Data? {
        guard Self.isValidSha256Hex(sha256) else { return nil }
        let url = objectsDirURL.appendingPathComponent(sha256, isDirectory: false)
        guard let data = Self.readBoundedRegularNoFollow(at: url, under: storeDirURL, maxBytes: Self.maxObjectBytes),
              xcloomSha256Hex(data) == sha256 else {
            return nil
        }
        return data
    }

    /// Return the confined `objects/<sha256>` URL only if `sha256` is valid and the target is a
    /// non-symlink, non-hardlinked regular file inside `objects/`.
    public func objectFileURL(sha256: String) -> URL? {
        lock.withLock {
            guard Self.isValidSha256Hex(sha256) else { return nil }
            let url = objectsDirURL.appendingPathComponent(sha256, isDirectory: false)
            guard !Self.hasSymlinkBelow(root: storeDirURL, target: url) else { return nil }
            var st = stat()
            guard lstat(url.path, &st) == 0,
                  (st.st_mode & S_IFMT) == S_IFREG,
                  st.st_nlink == 1 else {
                return nil
            }
            return url
        }
    }

    /// Materialize a verified hot-patch object from `objects/<expectedSha256>` into a unique
    /// per-generation loadable path `generations/<genId>/patch_<patchIndex>.dylib` via APFS
    /// `clonefile` (or copy fallback, preserving `st_nlink == 1`) so `dlopen` never loads directly
    /// from `objects/<sha256>` and `A -> B -> A` reverts always run fresh constructors/rebinds.
    public func materializePatchDylib(genId: UInt64, patchIndex: Int, expectedSha256: String) -> URL? {
        lock.withLock {
            let normSha = expectedSha256.lowercased()
            guard genId >= 1,
                  patchIndex >= 0,
                  Self.isValidSha256Hex(normSha),
                  ensureStoreDirsLocked() else {
                return nil
            }
            let genDir = generationsDirURL.appendingPathComponent("\(genId)", isDirectory: true)
            guard ensureExcludedDirectory(genDir) else { return nil }
            let dst = genDir.appendingPathComponent("patch_\(patchIndex).dylib", isDirectory: false)
            guard cloneOrCopyVerifiedObjectLocked(sha256: normSha, to: dst, under: storeDirURL) else {
                return nil
            }
            return dst
        }
    }

    /// Materialize a verified two-layer code dylib object from `objects/<expectedSha256>` into
    /// `generations/<genId>/code.dylib` via APFS `clonefile` (or copy fallback, `st_nlink == 1`).
    public func materializeCodeDylib(genId: UInt64, expectedSha256: String) -> URL? {
        lock.withLock {
            materializeCodeDylibLocked(genId: genId, expectedSha256: expectedSha256)
        }
    }

    private func materializeCodeDylibLocked(genId: UInt64, expectedSha256: String) -> URL? {
        let normSha = expectedSha256.lowercased()
        guard genId >= 1,
              Self.isValidSha256Hex(normSha),
              ensureStoreDirsLocked() else {
            return nil
        }
        let genDir = generationsDirURL.appendingPathComponent("\(genId)", isDirectory: true)
        guard ensureExcludedDirectory(genDir) else { return nil }
        let dst = genDir.appendingPathComponent("code.dylib", isDirectory: false)
        guard cloneOrCopyVerifiedObjectLocked(sha256: normSha, to: dst, under: storeDirURL) else {
            return nil
        }
        return dst
    }

    public func readHeadState() -> HeadLoadState {
        lock.withLock {
            readHeadStateLocked()
        }
    }

    public func readHead() -> HeadState? {
        lock.withLock {
            if case .loaded(let h) = readHeadStateLocked() { return h }
            return nil
        }
    }

    private func readHeadStateLocked() -> HeadLoadState {
        let url = headURL
        var st = stat()
        if lstat(url.path, &st) != 0 {
            if errno == ENOENT {
                return .missing
            }
            return .corrupt("cannot stat HEAD.json")
        }
        guard let data = Self.readBoundedRegularNoFollow(at: url, under: storeDirURL, maxBytes: Self.maxHeadJsonBytes) else {
            return .corrupt("HEAD.json rejected (symlink, non-regular, or oversized)")
        }
        guard let decoded = try? JSONDecoder().decode(HeadState.self, from: data), decoded.isValid else {
            return .corrupt("HEAD.json failed schema validation")
        }
        return .loaded(decoded)
    }

    @discardableResult
    private func writeHeadLocked(_ head: HeadState) -> Bool {
        guard head.isValid, ensureStoreDirsLocked() else { return false }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(head), data.count <= Self.maxHeadJsonBytes else {
            return false
        }
        return writeAtomicSyncedNoFollow(data, to: headURL, under: storeDirURL)
    }

    public func readGenerationManifest(genId: UInt64) -> GenerationManifest? {
        lock.withLock {
            readGenerationManifestLocked(genId: genId)
        }
    }

    private func readGenerationManifestLocked(genId: UInt64) -> GenerationManifest? {
        guard genId >= 1 else { return nil }
        let url = generationsDirURL
            .appendingPathComponent("\(genId)", isDirectory: true)
            .appendingPathComponent("manifest.json", isDirectory: false)
        guard let data = Self.readBoundedRegularNoFollow(at: url, under: storeDirURL, maxBytes: Self.maxManifestJsonBytes),
              let decoded = try? JSONDecoder().decode(GenerationManifest.self, from: data),
              decoded.isValid,
              decoded.genId == genId else {
            return nil
        }
        return decoded
    }

    private func readVerifiedGenerationLocked(genId: UInt64, expectedBundleBuildId: String) -> GenerationManifest? {
        guard genId >= 1,
              let manifest = readGenerationManifestLocked(genId: genId),
              manifest.bundleBuildId == expectedBundleBuildId else {
            return nil
        }
        for sha in manifest.referencedObjectShas {
            guard readVerifiedObjectLocked(sha256: sha) != nil else {
                return nil
            }
        }
        return manifest
    }

    @discardableResult
    private func writeGenerationManifestLocked(_ manifest: GenerationManifest) -> Bool {
        guard manifest.isValid, ensureStoreDirsLocked() else { return false }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(manifest), data.count <= Self.maxManifestJsonBytes else {
            return false
        }
        let dir = generationsDirURL.appendingPathComponent("\(manifest.genId)", isDirectory: true)
        guard ensureExcludedDirectory(dir) else { return false }
        let dst = dir.appendingPathComponent("manifest.json", isDirectory: false)
        return writeAtomicSyncedNoFollow(data, to: dst, under: storeDirURL)
    }

    private func highestExistingGenIdLocked() -> UInt64 {
        guard Self.isNonSymlinkDirectory(generationsDirURL),
              let items = try? FileManager.default.contentsOfDirectory(
                  at: generationsDirURL,
                  includingPropertiesForKeys: nil,
                  options: [.skipsHiddenFiles]
              ) else {
            return 0
        }
        var maxId: UInt64 = 0
        for item in items {
            if let id = Self.canonicalGenerationId(from: item.lastPathComponent) {
                maxId = max(maxId, id)
            }
        }
        return maxId
    }

    /// Install a new immutable generation (code, resources, and/or hot patches) and atomically
    /// swing `HEAD.json`. Fails closed if any referenced object is missing or fails SHA-256 check.
    /// Triggers quota-bounded GC automatically whenever steady-state growth exceeds `quota`.
    @discardableResult
    public func installGeneration(
        bundleBuildId: String,
        codeObjectSha: String? = nil,
        codeUuid: String? = nil,
        resourceObjectSha: String? = nil,
        patchShas: [String] = [],
        patchLinks: [GenerationPatchLink] = [],
        maxCrashesBeforeRollback: UInt32 = defaultMaxCrashesBeforeRollback,
        quota: GcQuota = .default
    ) -> GenerationManifest? {
        lock.withLock {
            installGenerationLocked(
                bundleBuildId: bundleBuildId,
                codeObjectSha: codeObjectSha,
                codeUuid: codeUuid,
                resourceObjectSha: resourceObjectSha,
                patchShas: patchShas,
                patchLinks: patchLinks,
                maxCrashesBeforeRollback: maxCrashesBeforeRollback,
                quota: quota
            )
        }
    }

    private func installGenerationLocked(
        bundleBuildId: String,
        codeObjectSha: String?,
        codeUuid: String?,
        resourceObjectSha: String?,
        patchShas: [String],
        patchLinks: [GenerationPatchLink],
        maxCrashesBeforeRollback: UInt32,
        quota: GcQuota = .default,
        preserveBootState: Bool = false
    ) -> GenerationManifest? {
        guard Self.isValidBundleBuildId(bundleBuildId), ensureStoreDirsLocked() else {
            return nil
        }
        let minNext = max(1, Self.saturatingAdd(highestExistingGenIdLocked(), 1))
        let baseHead: HeadState
        switch readHeadStateLocked() {
        case .loaded(let h) where h.bundleBuildId == bundleBuildId:
            baseHead = h
        case .loaded(let h):
            baseHead = HeadState(
                bundleBuildId: bundleBuildId,
                maxCrashesBeforeRollback: max(1, maxCrashesBeforeRollback),
                nextGenId: h.allocatedNextGen(minNext: minNext)
            )
        case .missing, .corrupt:
            baseHead = HeadState(
                bundleBuildId: bundleBuildId,
                maxCrashesBeforeRollback: max(1, maxCrashesBeforeRollback),
                nextGenId: minNext
            )
        }

        let genId = baseHead.allocatedNextGen(minNext: minNext)
        let parentGenId: UInt64? = baseHead.currentGen > Self.genZero ? baseHead.currentGen : nil
        let manifest = GenerationManifest(
            schemaVersion: Self.schemaVersion,
            genId: genId,
            parentGenId: parentGenId,
            bundleBuildId: bundleBuildId,
            codeObjectSha: codeObjectSha,
            codeUuid: codeUuid,
            resourceObjectSha: resourceObjectSha,
            patchShas: patchShas,
            patchLinks: patchLinks
        )
        guard manifest.isValid else { return nil }

        // Step 1: verify all referenced objects BEFORE creating manifest or touching HEAD.
        for sha in manifest.referencedObjectShas {
            guard readVerifiedObjectLocked(sha256: sha) != nil else {
                return nil
            }
        }
        // Step 2: persist immutable manifest BEFORE swinging HEAD.
        guard writeGenerationManifestLocked(manifest) else { return nil }
        // Step 3: atomically swing HEAD.json (preserving cold-launch crash accounting when asked).
        let nextHead = HeadState(
            schemaVersion: Self.schemaVersion,
            bundleBuildId: bundleBuildId,
            currentGen: genId,
            lastHealthyGen: baseHead.lastHealthyGen,
            launchCrashCount: preserveBootState ? baseHead.launchCrashCount : 0,
            rollbackStage: preserveBootState ? baseHead.rollbackStage : .none,
            maxCrashesBeforeRollback: baseHead.maxCrashesBeforeRollback,
            bootInProgress: preserveBootState ? baseHead.bootInProgress : false,
            nextGenId: Self.saturatingAdd(genId, 1)
        )
        guard writeHeadLocked(nextHead) else { return nil }
        maybeCollectGarbageForQuotaLocked(quota: quota)
        return manifest
    }

    private static func directoryRegularBytesNoFollow(_ dir: URL) -> UInt64 {
        guard isNonSymlinkDirectory(dir) else { return 0 }
        var total: UInt64 = 0
        var stack: [URL] = [dir]
        while let cur = stack.popLast() {
            guard let items = try? FileManager.default.contentsOfDirectory(
                at: cur,
                includingPropertiesForKeys: nil,
                options: []
            ) else {
                continue
            }
            for item in items {
                var st = stat()
                guard lstat(item.path, &st) == 0 else { continue }
                let kind = st.st_mode & S_IFMT
                if kind == S_IFDIR {
                    stack.append(item)
                } else if kind == S_IFREG, st.st_nlink == 1, st.st_size >= 0 {
                    total = saturatingAdd(total, UInt64(st.st_size))
                }
            }
        }
        return total
    }

    /// Run quota-bounded GC on normal steady-state installs once generation count or object +
    /// materialized resource-layer bytes exceed `quota`, without racing against staged objects.
    private func maybeCollectGarbageForQuotaLocked(quota: GcQuota) {
        guard Self.isNonSymlinkDirectory(generationsDirURL),
              Self.isNonSymlinkDirectory(objectsDirURL) else {
            return
        }
        var genCount = 0
        if let items = try? FileManager.default.contentsOfDirectory(
            at: generationsDirURL,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) {
            for item in items where Self.canonicalGenerationId(from: item.lastPathComponent) != nil {
                genCount += 1
            }
        }
        var totalObjectBytes: UInt64 = 0
        if let items = try? FileManager.default.contentsOfDirectory(
            at: objectsDirURL,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) {
            for item in items where Self.isValidSha256Hex(item.lastPathComponent) {
                var st = stat()
                if lstat(item.path, &st) == 0,
                   (st.st_mode & S_IFMT) == S_IFREG,
                   st.st_nlink == 1,
                   st.st_size >= 0 {
                    totalObjectBytes = Self.saturatingAdd(totalObjectBytes, UInt64(st.st_size))
                }
            }
        }
        let totalResLayerBytes = Self.directoryRegularBytesNoFollow(resourceLayersDirURL)
        let totalStoreBytes = Self.saturatingAdd(totalObjectBytes, totalResLayerBytes)
        if genCount > quota.maxRetainedGenerations || totalStoreBytes > quota.maxStoreBytes {
            _ = collectGarbageLocked(quota: quota)
        }
    }

    /// Append a verified hot-patch link onto the active generation (preserving active code and
    /// resource objects) by allocating a new immutable generation and swinging `HEAD.json`.
    @discardableResult
    public func appendHotPatch(
        bundleBuildId: String,
        patchGen: UInt64,
        parentPatchGen: UInt64,
        sha256: String
    ) -> GenerationManifest? {
        lock.withLock {
            appendHotPatchLocked(
                bundleBuildId: bundleBuildId,
                patchGen: patchGen,
                parentPatchGen: parentPatchGen,
                sha256: sha256.lowercased()
            )
        }
    }

    private func appendHotPatchLocked(
        bundleBuildId: String,
        patchGen: UInt64,
        parentPatchGen: UInt64,
        sha256: String
    ) -> GenerationManifest? {
        guard Self.isValidBundleBuildId(bundleBuildId),
              Self.isValidSha256Hex(sha256),
              patchGen >= 1,
              parentPatchGen < patchGen,
              readVerifiedObjectLocked(sha256: sha256) != nil else {
            return nil
        }

        let currentManifest: GenerationManifest? = {
            if case .loaded(let h) = readHeadStateLocked(),
               h.bundleBuildId == bundleBuildId,
               h.currentGen > Self.genZero {
                return readVerifiedGenerationLocked(genId: h.currentGen, expectedBundleBuildId: bundleBuildId)
            }
            return nil
        }()

        var codeObjectSha: String? = nil
        var codeUuid: String? = nil
        var resourceObjectSha: String? = nil
        var patchShas: [String] = []
        var patchLinks: [GenerationPatchLink] = []

        if let cur = currentManifest {
            codeObjectSha = cur.codeObjectSha
            codeUuid = cur.codeUuid
            resourceObjectSha = cur.resourceObjectSha
            let existingLinks = cur.effectivePatchLinks
            if let last = existingLinks.last {
                if last.gen >= patchGen {
                    return last.gen == patchGen && last.sha256 == sha256 ? cur : nil
                }
                guard parentPatchGen == last.gen else { return nil }
            } else {
                guard parentPatchGen == 0 else { return nil }
            }
            patchShas = cur.patchShas
            patchLinks = existingLinks
        } else {
            guard parentPatchGen == 0 else { return nil }
        }

        patchShas.append(sha256)
        patchLinks.append(GenerationPatchLink(gen: patchGen, parentGen: parentPatchGen, sha256: sha256))
        return installGenerationLocked(
            bundleBuildId: bundleBuildId,
            codeObjectSha: codeObjectSha,
            codeUuid: codeUuid,
            resourceObjectSha: resourceObjectSha,
            patchShas: patchShas,
            patchLinks: patchLinks,
            maxCrashesBeforeRollback: Self.defaultMaxCrashesBeforeRollback
        )
    }

    /// Atomically persist a new immutable resource-overlay stack (`XCLRL1` bytes written into
    /// `objects/<sha256>`), promote `stagedLayers` (`layerSha -> stagedDir` under `store/stage/`)
    /// into `store/res_layers/<layerSha>/`, verify every layer SHA referenced by `XCLRL1` exists
    /// with `.xcloom_layer_complete`, and swing `HEAD.json` — all inside ONE `store.lock` critical
    /// section so concurrent GC can never sweep uncommitted `XCLRL1` objects or staged layers.
    @discardableResult
    public func commitResourceOverlay(
        bundleBuildId: String,
        resourceStackBytes: Data,
        stagedLayers: [String: URL] = [:],
        quota: GcQuota = .default
    ) -> (manifest: GenerationManifest, objectSha: String)? {
        return lock.withLock {
            guard Self.isValidBundleBuildId(bundleBuildId),
                  ensureStoreDirsLocked(),
                  let decodedStack = try? XCLoomResourcePatchWireCodec.decodeLayerRefStack(resourceStackBytes) else {
                return nil
            }
            let markerName = ".xcloom_layer_complete"
            func hasValidLayerDir(_ dir: URL) -> Bool {
                guard Self.isNonSymlinkDirectory(dir) else { return false }
                let marker = dir.appendingPathComponent(markerName, isDirectory: false)
                var st = stat()
                return lstat(marker.path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG
            }
            for (rawLayerSha, stagedDir) in stagedLayers {
                let layerSha = rawLayerSha.lowercased()
                guard Self.isValidSha256Hex(layerSha),
                      !Self.hasSymlinkBelow(root: stageDirURL, target: stagedDir),
                      hasValidLayerDir(stagedDir) else {
                    return nil
                }
                let finalDir = resourceLayersDirURL.appendingPathComponent(layerSha, isDirectory: true)
                if hasValidLayerDir(finalDir) {
                    Self.removeSubtreeNoFollow(stagedDir, under: stageDirURL)
                    continue
                }
                var existingStat = stat()
                if lstat(finalDir.path, &existingStat) == 0 {
                    if (existingStat.st_mode & S_IFMT) == S_IFDIR {
                        Self.removeSubtreeNoFollow(finalDir, under: resourceLayersDirURL)
                    } else {
                        return nil
                    }
                }
                guard Darwin.rename(stagedDir.path, finalDir.path) == 0 else {
                    return nil
                }
                var mutableFinal = finalDir
                var rv = URLResourceValues()
                rv.isExcludedFromBackup = true
                try? mutableFinal.setResourceValues(rv)
            }
            // Verify EVERY layer referenced by `XCLRL1` exists as a complete non-symlink dir
            // inside `store/res_layers/` before writing `objects/<sha>` or swinging `HEAD.json`.
            for ref in decodedStack.layers {
                let layerDir = resourceLayersDirURL.appendingPathComponent(ref.sha256, isDirectory: true)
                guard hasValidLayerDir(layerDir) else {
                    return nil
                }
            }
            guard let normSha = putObjectLocked(resourceStackBytes) else {
                return nil
            }
            var codeObjectSha: String? = nil
            var codeUuid: String? = nil
            var patchShas: [String] = []
            var patchLinks: [GenerationPatchLink] = []
            if case .loaded(let h) = readHeadStateLocked(),
               h.bundleBuildId == bundleBuildId,
               h.currentGen > Self.genZero,
               let cur = readVerifiedGenerationLocked(genId: h.currentGen, expectedBundleBuildId: bundleBuildId) {
                codeObjectSha = cur.codeObjectSha
                codeUuid = cur.codeUuid
                patchShas = cur.patchShas
                patchLinks = cur.effectivePatchLinks
            }
            guard let manifest = installGenerationLocked(
                bundleBuildId: bundleBuildId,
                codeObjectSha: codeObjectSha,
                codeUuid: codeUuid,
                resourceObjectSha: normSha,
                patchShas: patchShas,
                patchLinks: patchLinks,
                maxCrashesBeforeRollback: Self.defaultMaxCrashesBeforeRollback,
                quota: quota
            ) else {
                return nil
            }
            return (manifest: manifest, objectSha: normSha)
        }
    }

    /// Clear any persisted resource overlay from the active generation (preserving active code
    /// or patch chain if present, or returning cleanly to Gen-0 when only resources were active).
    /// Pass `preserveBootState: true` when called during cold-launch replay so crash-loop
    /// accounting (`bootInProgress`, `launchCrashCount`, `rollbackStage`) is preserved.
    @discardableResult
    public func clearResourceOverlay(
        bundleBuildId: String,
        preserveBootState: Bool = false,
        quota: GcQuota = .default
    ) -> Bool {
        lock.withLock {
            guard Self.isValidBundleBuildId(bundleBuildId),
                  case .loaded(let h) = readHeadStateLocked(),
                  h.bundleBuildId == bundleBuildId,
                  h.currentGen > Self.genZero else {
                return true
            }
            if let cur = readVerifiedGenerationLocked(genId: h.currentGen, expectedBundleBuildId: bundleBuildId) {
                if cur.codeObjectSha != nil || !cur.patchShas.isEmpty {
                    return installGenerationLocked(
                        bundleBuildId: bundleBuildId,
                        codeObjectSha: cur.codeObjectSha,
                        codeUuid: cur.codeUuid,
                        resourceObjectSha: nil,
                        patchShas: cur.patchShas,
                        patchLinks: cur.effectivePatchLinks,
                        maxCrashesBeforeRollback: h.maxCrashesBeforeRollback,
                        quota: quota,
                        preserveBootState: preserveBootState
                    ) != nil
                }
            }
            let minNext = max(1, Self.saturatingAdd(highestExistingGenIdLocked(), 1))
            let nextHead = HeadState(
                schemaVersion: Self.schemaVersion,
                bundleBuildId: bundleBuildId,
                currentGen: Self.genZero,
                lastHealthyGen: Self.genZero,
                launchCrashCount: 0,
                rollbackStage: .none,
                maxCrashesBeforeRollback: h.maxCrashesBeforeRollback,
                bootInProgress: false,
                nextGenId: h.allocatedNextGen(minNext: minNext)
            )
            guard writeHeadLocked(nextHead) else { return false }
            _ = collectGarbageLocked(quota: quota)
            return true
        }
    }

    /// Return the content-addressed directory `store/res_layers/<layerSha>/` inside A2's
    /// Application Support store (creating `store/res_layers/` excluded from backup if needed).
    public func resourceLayerDirURL(layerSha: String) -> URL? {
        let normSha = layerSha.lowercased()
        return lock.withLock {
            guard Self.isValidSha256Hex(normSha), ensureStoreDirsLocked() else {
                return nil
            }
            return resourceLayersDirURL.appendingPathComponent(normSha, isDirectory: true)
        }
    }

    /// Ensure `store/res_layers/` exists and return its URL for cold-launch replay.
    public func ensureResourceLayersRootURL() -> URL? {
        lock.withLock {
            guard ensureStoreDirsLocked() else { return nil }
            return resourceLayersDirURL
        }
    }

    /// Allocate a fresh backup-excluded staging directory under `store/stage/res_<uuid>/` (outside
    /// `store/res_layers/`, immune to concurrent `collectGarbageLocked` sweeps) to be promoted
    /// atomically into `store/res_layers/<layerSha>/` inside `commitResourceOverlay`.
    public func allocateResourceStageDir() -> URL? {
        lock.withLock {
            guard ensureStoreDirsLocked() else { return nil }
            let url = stageDirURL.appendingPathComponent(
                "res_\(UUID().uuidString.lowercased())",
                isDirectory: true
            )
            return url
        }
    }

    /// Run the cold-launch ladder rollback state machine for `bundleBuildId`, persisting any
    /// Rung-1 truncated manifest BEFORE committing `HEAD.json`, and running quota-bounded GC when
    /// needed.
    public func beginColdLaunch(
        bundleBuildId: String,
        quota: GcQuota = .default
    ) -> LaunchPlan {
        lock.withLock {
            beginColdLaunchLocked(bundleBuildId: bundleBuildId, quota: quota)
        }
    }

    private func beginColdLaunchLocked(
        bundleBuildId: String,
        quota: GcQuota
    ) -> LaunchPlan {
        let effectiveBuildId = Self.isValidBundleBuildId(bundleBuildId) ? bundleBuildId : "gen0"
        _ = ensureStoreDirsLocked()
        cleanupStageDirLocked()
        let headLoad = readHeadStateLocked()
        let minNext = max(1, Self.saturatingAdd(highestExistingGenIdLocked(), 1))

        var currentManifest: GenerationManifest? = nil
        var healthyManifest: GenerationManifest? = nil
        if case .loaded(let h) = headLoad, h.bundleBuildId == effectiveBuildId {
            currentManifest = readVerifiedGenerationLocked(genId: h.currentGen, expectedBundleBuildId: effectiveBuildId)
            if h.lastHealthyGen == h.currentGen {
                healthyManifest = currentManifest
            } else {
                healthyManifest = readVerifiedGenerationLocked(genId: h.lastHealthyGen, expectedBundleBuildId: effectiveBuildId)
            }
        }

        let decision = Self.planColdLaunch(
            head: headLoad,
            bundleBuildId: effectiveBuildId,
            currentGenManifest: currentManifest,
            lastHealthyManifest: healthyManifest,
            minNextGenId: minNext,
            defaultMaxCrashes: Self.defaultMaxCrashesBeforeRollback
        )

        let preTransitionGen: UInt64 = {
            if case .loaded(let h) = headLoad {
                return h.currentGen
            }
            return Self.genZero
        }()

        func failClosedGen0(previousGen: UInt64, observedCrashes: UInt32) -> LaunchPlan {
            let failHead = HeadState(
                bundleBuildId: effectiveBuildId,
                currentGen: Self.genZero,
                lastHealthyGen: Self.genZero,
                launchCrashCount: 0,
                rollbackStage: .rolledBackToGen0,
                maxCrashesBeforeRollback: decision.nextHead.maxCrashesBeforeRollback,
                bootInProgress: false,
                nextGenId: decision.nextHead.nextGenId
            )
            let failDecision = ColdLaunchDecision(
                nextHead: failHead,
                outcome: .rolledBackToGen0(
                    previousGen: previousGen,
                    observedCrashCount: observedCrashes,
                    corruptState: true
                ),
                needsGc: false
            )
            return LaunchPlan(decision: failDecision, activeManifest: nil, gcPlan: nil)
        }

        if case .truncatedPatches(_, _, _, let newManifestOpt) = decision.outcome,
           let newManifest = newManifestOpt {
            if !writeGenerationManifestLocked(newManifest) {
                // Fail closed to Gen-0 if persisting the truncated manifest fails.
                let fallbackHead = HeadState(
                    bundleBuildId: effectiveBuildId,
                    currentGen: Self.genZero,
                    lastHealthyGen: Self.genZero,
                    launchCrashCount: 0,
                    rollbackStage: .rolledBackToGen0,
                    maxCrashesBeforeRollback: decision.nextHead.maxCrashesBeforeRollback,
                    bootInProgress: false,
                    nextGenId: decision.nextHead.nextGenId
                )
                guard writeHeadLocked(fallbackHead) else {
                    return failClosedGen0(
                        previousGen: preTransitionGen,
                        observedCrashes: decision.observedCrashCount
                    )
                }
                let fallbackDecision = ColdLaunchDecision(
                    nextHead: fallbackHead,
                    outcome: .rolledBackToGen0(
                        previousGen: preTransitionGen,
                        observedCrashCount: decision.observedCrashCount,
                        corruptState: true
                    ),
                    needsGc: true
                )
                let gc = collectGarbageLocked(quota: quota)
                return LaunchPlan(decision: fallbackDecision, activeManifest: nil, gcPlan: gc)
            }
        }

        // Fail closed to Gen-0 without replaying patches or running GC against stale disk HEAD
        // if persisting the updated HEAD.json fails (e.g. ENOSPC / read-only filesystem).
        guard writeHeadLocked(decision.nextHead) else {
            return failClosedGen0(
                previousGen: preTransitionGen,
                observedCrashes: decision.observedCrashCount
            )
        }

        let gcPlan: GcPlan? = decision.needsGc ? collectGarbageLocked(quota: quota) : nil
        let activeManifest: GenerationManifest?
        if decision.nextHead.currentGen == Self.genZero {
            activeManifest = nil
        } else {
            switch decision.outcome {
            case .truncatedPatches(_, _, _, let newManifest):
                activeManifest = newManifest
            case .rolledBackToPreviousGen:
                activeManifest = healthyManifest
            default:
                activeManifest = currentManifest
            }
        }
        return LaunchPlan(decision: decision, activeManifest: activeManifest, gcPlan: gcPlan)
    }

    /// Promote `genId` to `HEAD.last_healthy_gen`, strictly requiring `genId == HEAD.current_gen`
    /// and a verified generation manifest + objects when `genId > 0`.
    @discardableResult
    public func markHealthy(genId: UInt64) -> Bool {
        lock.withLock {
            markHealthyLocked(genId: genId)
        }
    }

    private func markHealthyLocked(genId: UInt64) -> Bool {
        guard case .loaded(let head) = readHeadStateLocked() else { return false }
        let verified = (genId == Self.genZero)
            || (readVerifiedGenerationLocked(genId: genId, expectedBundleBuildId: head.bundleBuildId) != nil)
        guard let next = Self.planMarkHealthy(head: head, genId: genId, manifestVerified: verified) else {
            return false
        }
        return writeHeadLocked(next)
    }

    /// Run quota-bounded garbage collection, strictly removing evicted generations FIRST and
    /// unreferenced objects SECOND.
    @discardableResult
    public func collectGarbage(quota: GcQuota = .default) -> GcPlan {
        lock.withLock {
            collectGarbageLocked(quota: quota)
        }
    }

    private func collectGarbageLocked(quota: GcQuota) -> GcPlan {
        let empty = GcPlan(keptGenerations: [], evictGenerations: [], keptObjects: [], evictObjects: [])
        guard ensureStoreDirsLocked(),
              Self.isNonSymlinkDirectory(storeDirURL),
              Self.isNonSymlinkDirectory(objectsDirURL),
              Self.isNonSymlinkDirectory(generationsDirURL),
              case .loaded(let head) = readHeadStateLocked() else {
            return empty
        }
        var generations: [UInt64: GenerationManifest?] = [:]
        var strayGenURLs: [URL] = []
        if let items = try? FileManager.default.contentsOfDirectory(
            at: generationsDirURL,
            includingPropertiesForKeys: nil,
            options: []
        ) {
            for item in items {
                let name = item.lastPathComponent
                var st = stat()
                guard lstat(item.path, &st) == 0 else { continue }
                if (st.st_mode & S_IFMT) == S_IFDIR,
                   let genId = Self.canonicalGenerationId(from: name) {
                    generations[genId] = readGenerationManifestLocked(genId: genId)
                } else {
                    strayGenURLs.append(item)
                }
            }
        }

        var objects: [String: UInt64] = [:]
        var strayObjURLs: [URL] = []
        if let items = try? FileManager.default.contentsOfDirectory(
            at: objectsDirURL,
            includingPropertiesForKeys: nil,
            options: []
        ) {
            for item in items {
                let name = item.lastPathComponent
                var st = stat()
                if Self.isValidSha256Hex(name),
                   lstat(item.path, &st) == 0,
                   (st.st_mode & S_IFMT) == S_IFREG,
                   st.st_nlink == 1,
                   st.st_size >= 0 {
                    objects[name] = UInt64(st.st_size)
                } else {
                    strayObjURLs.append(item)
                }
            }
        }

        var layerBytesBySha: [String: UInt64] = [:]
        var allResLayerItems: [URL] = []
        if Self.isNonSymlinkDirectory(resourceLayersDirURL),
           let items = try? FileManager.default.contentsOfDirectory(
               at: resourceLayersDirURL,
               includingPropertiesForKeys: nil,
               options: []
           ) {
            allResLayerItems = items
            for item in items {
                let name = item.lastPathComponent
                if Self.isValidSha256Hex(name), Self.isNonSymlinkDirectory(item) {
                    layerBytesBySha[name] = Self.directoryRegularBytesNoFollow(item)
                }
            }
        }

        // Map every persisted resource-overlay object SHA to the CAS layer SHAs it references,
        // and charge each layer's on-disk footprint to the object's quota weight so `planGc`
        // bounds BOTH `store/objects/` and `store/res_layers/` under `quota.maxStoreBytes`.
        var resObjToLayerShas: [String: Set<String>] = [:]
        var objectsForQuota = objects
        for (_, manifestOpt) in generations {
            guard let m = manifestOpt, let resSha = m.resourceObjectSha, resObjToLayerShas[resSha] == nil else {
                continue
            }
            guard let objData = readVerifiedObjectLocked(sha256: resSha) else { continue }
            let layerShas = XCLoomResourcePatchWireCodec.extractLayerShasFromPersistedObject(objData)
            resObjToLayerShas[resSha] = layerShas
            var layerSum: UInt64 = 0
            for lsha in layerShas {
                layerSum = Self.saturatingAdd(layerSum, layerBytesBySha[lsha] ?? 0)
            }
            if layerSum > 0, let baseBytes = objectsForQuota[resSha] {
                objectsForQuota[resSha] = Self.saturatingAdd(baseBytes, layerSum)
            }
        }

        let plan = Self.planGc(head: head, generations: generations, objects: objectsForQuota, quota: quota)

        // Phase 1: remove evicted generations FIRST (strict lstat no-follow subtree removal).
        for genId in plan.evictGenerations {
            let dir = generationsDirURL.appendingPathComponent("\(genId)", isDirectory: true)
            Self.removeSubtreeNoFollow(dir, under: generationsDirURL)
        }
        for stray in strayGenURLs {
            Self.removeSubtreeNoFollow(stray, under: generationsDirURL)
        }

        // Phase 2: remove unreferenced objects SECOND (strict lstat check before unlink).
        for sha in plan.evictObjects {
            let obj = objectsDirURL.appendingPathComponent(sha, isDirectory: false)
            var st = stat()
            if lstat(obj.path, &st) == 0, (st.st_mode & S_IFMT) != S_IFDIR {
                _ = Darwin.unlink(obj.path)
            }
        }
        for stray in strayObjURLs {
            Self.removeSubtreeNoFollow(stray, under: objectsDirURL)
        }

        // Phase 3: sweep unreferenced `store/res_layers/*` (pinning every layer SHA referenced by
        // kept generations, including `HEAD.currentGen` and `HEAD.lastHealthyGen`) and clean up
        // any legacy `generations/*/res_*` or `store/live_resources` directories.
        var pinnedLayerShas = Set<String>()
        for keptGenId in plan.keptGenerations {
            if let manifestOpt = generations[keptGenId],
               let manifest = manifestOpt,
               let resSha = manifest.resourceObjectSha,
               let shas = resObjToLayerShas[resSha] {
                pinnedLayerShas.formUnion(shas)
            }
        }
        for item in allResLayerItems {
            let name = item.lastPathComponent
            if name.hasPrefix(".tmp_") {
                continue
            }
            if !Self.isValidSha256Hex(name) || !pinnedLayerShas.contains(name) {
                Self.removeSubtreeNoFollow(item, under: resourceLayersDirURL)
            }
        }
        for keptGenId in plan.keptGenerations {
            let genDir = generationsDirURL.appendingPathComponent("\(keptGenId)", isDirectory: true)
            if Self.isNonSymlinkDirectory(genDir),
               let genChildren = try? FileManager.default.contentsOfDirectory(
                   at: genDir,
                   includingPropertiesForKeys: nil,
                   options: []
               ) {
                for child in genChildren {
                    let name = child.lastPathComponent
                    if name.hasPrefix("res_") {
                        Self.removeSubtreeNoFollow(child, under: genDir)
                    }
                }
            }
        }
        let legacyLiveResources = storeDirURL.appendingPathComponent("live_resources", isDirectory: true)
        if Self.isNonSymlinkDirectory(legacyLiveResources) {
            Self.removeSubtreeNoFollow(legacyLiveResources, under: storeDirURL)
        }
        return plan
    }

    // MARK: - One-Shot Legacy Migration (Eliminates Parallel Stores)

    /// One-shot migration from the pre-unified `<root>/<BASELINE_UUID>/chain.json` + `gen_*.dylib`
    /// layout into `store/`, removing the legacy baseline directory after migration succeeds.
    private func migrateLegacyPatchChainLocked(baselineUuid: String, bundleBuildId: String) {
        guard case .missing = readHeadStateLocked() else { return }
        let normUuid = baselineUuid.uppercased()
        guard XCLoomPatchChainMeta.isValidCanonicalUUID(normUuid) else { return }
        let dir = rootDirURL.appendingPathComponent(normUuid, isDirectory: true)
        guard Self.isNonSymlinkDirectory(dir) else { return }
        let candidate = dir.appendingPathComponent("chain.json", isDirectory: false)
        guard let data = Self.readBoundedRegularNoFollow(at: candidate, under: dir, maxBytes: Self.maxManifestJsonBytes),
              let legacy = try? JSONDecoder().decode(Manifest.self, from: data),
              legacy.baselineUuid.uppercased() == normUuid else {
            return
        }
        if legacy.entries.isEmpty {
            Self.removeSubtreeNoFollow(dir, under: rootDirURL)
            return
        }
        var patchShas: [String] = []
        var patchLinks: [GenerationPatchLink] = []
        for entry in legacy.entries.sorted(by: { $0.gen < $1.gen }) {
            let normSha = entry.sha256.lowercased()
            guard Self.isValidSha256Hex(normSha),
                  !entry.fileName.contains("/"),
                  !entry.fileName.contains("..") else {
                return
            }
            let dylibUrl = dir.appendingPathComponent(entry.fileName, isDirectory: false)
            guard let bytes = Self.readBoundedRegularNoFollow(at: dylibUrl, under: dir, maxBytes: Self.maxObjectBytes),
                  putObjectLocked(bytes, expectedSha256: normSha) == normSha else {
                return
            }
            patchShas.append(normSha)
            patchLinks.append(GenerationPatchLink(gen: entry.gen, parentGen: entry.parentGen, sha256: normSha))
        }
        if installGenerationLocked(
            bundleBuildId: bundleBuildId,
            codeObjectSha: nil,
            codeUuid: nil,
            resourceObjectSha: nil,
            patchShas: patchShas,
            patchLinks: patchLinks,
            maxCrashesBeforeRollback: Self.defaultMaxCrashesBeforeRollback
        ) != nil {
            Self.removeSubtreeNoFollow(dir, under: rootDirURL)
        }
    }

    // MARK: - Backward-Compatible Hot-Patch Chain Facade (Backed by Unified Store Only)

    private static func resolveEffectiveBuildId(bundleBuildId: String?, baselineUuid: String) -> String {
        if let bid = bundleBuildId?.trimmingCharacters(in: .whitespacesAndNewlines),
           isValidBundleBuildId(bid) {
            return bid
        }
        return baselineUuid.uppercased()
    }

    public func baselineDirURL(for baselineUuid: String) -> URL {
        rootDirURL.appendingPathComponent(baselineUuid.uppercased(), isDirectory: true)
    }

    /// Remove stale legacy `<UUID>/` baseline directories while leaving `store/`, `crash/`,
    /// `install_id`, and any non-UUID entries untouched.
    public func pruneOtherBaselines(keeping baselineUuid: String) {
        let keepUuid = baselineUuid.uppercased()
        lock.withLock {
            guard Self.isNonSymlinkDirectory(rootDirURL),
                  let items = try? FileManager.default.contentsOfDirectory(
                      at: rootDirURL,
                      includingPropertiesForKeys: nil,
                      options: [.skipsHiddenFiles]
                  ) else {
                return
            }
            for item in items {
                let name = item.lastPathComponent
                let upper = name.uppercased()
                guard upper != keepUuid, XCLoomPatchChainMeta.isValidCanonicalUUID(upper) else {
                    continue
                }
                var st = stat()
                if lstat(item.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR {
                    Self.removeSubtreeNoFollow(item, under: rootDirURL)
                }
            }
        }
    }

    public func readManifest(for baselineUuid: String, bundleBuildId: String? = nil) -> Manifest? {
        let normUuid = baselineUuid.uppercased()
        let effectiveBuildId = Self.resolveEffectiveBuildId(bundleBuildId: bundleBuildId, baselineUuid: normUuid)
        return lock.withLock {
            guard case .loaded(let head) = readHeadStateLocked(),
                  head.bundleBuildId == effectiveBuildId,
                  head.currentGen > Self.genZero,
                  let m = readGenerationManifestLocked(genId: head.currentGen),
                  m.bundleBuildId == effectiveBuildId else {
                return nil
            }
            let entries = m.effectivePatchLinks.map {
                Entry(gen: $0.gen, parentGen: $0.parentGen, sha256: $0.sha256, fileName: $0.sha256)
            }
            return Manifest(
                baselineUuid: normUuid,
                entries: entries,
                consecutiveLaunchCrashes: Int(head.launchCrashCount),
                replayInProgress: head.bootInProgress
            )
        }
    }

    /// Stage validated hot-patch bytes into the immutable content-addressed `store/objects/<sha256>`
    /// pool AND materialize a unique APFS-cloned (or copied, `st_nlink == 1`) load path under
    /// `store/stage/` for `dlopen` so `A -> B -> A` reverts never hit dyld's loaded-image path cache.
    /// Does NOT swing `HEAD.json` until `commitEntry` runs after `dlopen` + `rebind`.
    public func stagePatchFile(baselineUuid: String, gen: UInt64, data: Data) -> URL? {
        lock.withLock {
            guard let sha = putObjectLocked(data), ensureStoreDirsLocked() else { return nil }
            let stageURL = stageDirURL.appendingPathComponent(
                "patch_\(gen)_\(UUID().uuidString).dylib",
                isDirectory: false
            )
            guard cloneOrCopyVerifiedObjectLocked(sha256: sha, to: stageURL, under: storeDirURL) else {
                return nil
            }
            return stageURL
        }
    }

    /// Atomically commit an applied hot-patch link into the unified generation store.
    @discardableResult
    public func commitEntry(
        baselineUuid: String,
        bundleBuildId: String? = nil,
        gen: UInt64,
        parentGen: UInt64,
        sha256: String,
        fileName: String
    ) -> Bool {
        let effectiveBuildId = Self.resolveEffectiveBuildId(bundleBuildId: bundleBuildId, baselineUuid: baselineUuid)
        return lock.withLock {
            appendHotPatchLocked(
                bundleBuildId: effectiveBuildId,
                patchGen: gen,
                parentPatchGen: parentGen,
                sha256: sha256.lowercased()
            ) != nil
        }
    }

    /// Prepare ordered cold-launch replay through the unified generation store and 3-rung rollback
    /// ladder. When the two-layer thin launcher stub already ran `beginTwoLayerCodeLaunch` for this
    /// process and `effectiveBuildId`, consumes that single-shot launch plan so boot crashes are
    /// never double-counted.
    public func beginColdLaunchReplay(
        baselineUuid: String,
        bundleBuildId: String? = nil,
        quota: GcQuota = .default
    ) -> ReplayPlan {
        let normUuid = baselineUuid.uppercased()
        let effectiveBuildId = Self.resolveEffectiveBuildId(bundleBuildId: bundleBuildId, baselineUuid: normUuid)
        return lock.withLock {
            let plan: LaunchPlan
            if let pending = pendingTwoLayerLaunchPlan, pending.bundleBuildId == effectiveBuildId {
                pendingTwoLayerLaunchPlan = nil
                plan = pending.plan
            } else {
                migrateLegacyPatchChainLocked(baselineUuid: normUuid, bundleBuildId: effectiveBuildId)
                plan = beginColdLaunchLocked(bundleBuildId: effectiveBuildId, quota: quota)
            }
            let entries: [Entry] = (plan.activeManifest?.effectivePatchLinks ?? []).map {
                Entry(gen: $0.gen, parentGen: $0.parentGen, sha256: $0.sha256, fileName: $0.sha256)
            }
            return ReplayPlan(
                rolledBackDueToCrashes: plan.rolledBack,
                entriesToReplay: entries,
                crashCount: Int(plan.observedCrashCount),
                activeGenId: plan.head.currentGen,
                rollbackStage: plan.rollbackStage,
                activeManifest: plan.activeManifest
            )
        }
    }

    // MARK: - Two-Layer .dev Cold-Launch Code Dylib Selection

    public struct TwoLayerLaunchSelection: Equatable, Sendable {
        public let bundleBuildId: String
        public let activeGenId: UInt64
        public let stagedCodeDylibURL: URL?
        public let launchPlan: LaunchPlan
    }

    private static func readExactNoIntr(fd: Int32, into buffer: UnsafeMutableRawPointer, count: Int) -> Bool {
        var total = 0
        while total < count {
            let n = Darwin.read(fd, buffer.advanced(by: total), count - total)
            if n < 0 {
                if errno == EINTR { continue }
                return false
            }
            if n == 0 { return false }
            total += n
        }
        return true
    }

    private static func readThin64UUID(from fd: Int32, sliceOffset: off_t, sliceSize: UInt64?) -> String? {
        let headerSize = MemoryLayout<mach_header_64>.size
        guard lseek(fd, sliceOffset, SEEK_SET) == sliceOffset else { return nil }
        var hdrBytes = Data(count: headerSize)
        let hdrOk = hdrBytes.withUnsafeMutableBytes { ptr -> Bool in
            guard let base = ptr.baseAddress else { return false }
            return readExactNoIntr(fd: fd, into: base, count: headerSize)
        }
        guard hdrOk else { return nil }
        let mh = hdrBytes.withUnsafeBytes { $0.loadUnaligned(as: mach_header_64.self) }
        guard mh.magic == MH_MAGIC_64 else { return nil }
        let sizeofcmds = Int(mh.sizeofcmds)
        guard sizeofcmds >= 0, sizeofcmds <= 4 * 1024 * 1024 else { return nil }
        if let maxSz = sliceSize, UInt64(headerSize) + UInt64(sizeofcmds) > maxSz {
            return nil
        }
        var cmdBytes = Data(count: sizeofcmds)
        let cmdsOk = cmdBytes.withUnsafeMutableBytes { ptr -> Bool in
            guard let base = ptr.baseAddress else { return false }
            return readExactNoIntr(fd: fd, into: base, count: sizeofcmds)
        }
        guard cmdsOk else { return nil }
        let minCmdSize = MemoryLayout<load_command>.size
        let uuidCmdSize = MemoryLayout<uuid_command>.size
        var offset = 0
        for _ in 0..<mh.ncmds {
            guard offset <= sizeofcmds, sizeofcmds - offset >= minCmdSize else { break }
            let lc = cmdBytes.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: load_command.self) }
            let cmdSize = Int(lc.cmdsize)
            guard cmdSize >= minCmdSize, cmdSize <= sizeofcmds - offset else { break }
            if lc.cmd == UInt32(LC_UUID) && cmdSize >= uuidCmdSize {
                let uc = cmdBytes.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: uuid_command.self) }
                return UUID(uuid: uc.uuid).uuidString.uppercased()
            }
            offset += cmdSize
        }
        return nil
    }

    /// Header-only `O(sizeofcmds)` `LC_UUID` reader for a regular non-symlink Mach-O file on disk
    /// (thin 64-bit, `FAT_MAGIC`, or `FAT_MAGIC_64`), preferring `arm64`.
    public static func readMachOFileUUID(atPath path: String) -> String? {
        guard !path.isEmpty else { return nil }
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { _ = Darwin.close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size >= 32 else {
            return nil
        }
        let fileSize = UInt64(st.st_size)
        var magicBuf = [UInt8](repeating: 0, count: 8)
        let magicOk = magicBuf.withUnsafeMutableBytes { ptr -> Bool in
            guard let base = ptr.baseAddress else { return false }
            return readExactNoIntr(fd: fd, into: base, count: 8)
        }
        guard magicOk else { return nil }
        let magicLE = UInt32(magicBuf[0]) | (UInt32(magicBuf[1]) << 8)
            | (UInt32(magicBuf[2]) << 16) | (UInt32(magicBuf[3]) << 24)
        let magicBE = (UInt32(magicBuf[0]) << 24) | (UInt32(magicBuf[1]) << 16)
            | (UInt32(magicBuf[2]) << 8) | UInt32(magicBuf[3])
        if magicLE == MH_MAGIC_64 {
            return readThin64UUID(from: fd, sliceOffset: 0, sliceSize: fileSize)
        }
        if magicBE == FAT_MAGIC || magicBE == FAT_MAGIC_64 {
            let nfat = Int((UInt32(magicBuf[4]) << 24) | (UInt32(magicBuf[5]) << 16)
                | (UInt32(magicBuf[6]) << 8) | UInt32(magicBuf[7]))
            guard nfat > 0, nfat <= 64 else { return nil }
            let isFat64 = (magicBE == FAT_MAGIC_64)
            let entrySize = isFat64 ? 32 : 20
            let tableBytes = nfat * entrySize
            guard UInt64(8 + tableBytes) <= fileSize else { return nil }
            var table = Data(count: tableBytes)
            let tableOk = table.withUnsafeMutableBytes { ptr -> Bool in
                guard let base = ptr.baseAddress else { return false }
                return readExactNoIntr(fd: fd, into: base, count: tableBytes)
            }
            guard tableOk else { return nil }
            var candidates: [(cputype: UInt32, offset: UInt64, size: UInt64)] = []
            for i in 0..<nfat {
                let base = i * entrySize
                let cputype = UInt32(bigEndian: table.withUnsafeBytes {
                    $0.loadUnaligned(fromByteOffset: base, as: UInt32.self)
                })
                let offset: UInt64
                let size: UInt64
                if isFat64 {
                    offset = UInt64(bigEndian: table.withUnsafeBytes {
                        $0.loadUnaligned(fromByteOffset: base + 8, as: UInt64.self)
                    })
                    size = UInt64(bigEndian: table.withUnsafeBytes {
                        $0.loadUnaligned(fromByteOffset: base + 16, as: UInt64.self)
                    })
                } else {
                    offset = UInt64(UInt32(bigEndian: table.withUnsafeBytes {
                        $0.loadUnaligned(fromByteOffset: base + 8, as: UInt32.self)
                    }))
                    size = UInt64(UInt32(bigEndian: table.withUnsafeBytes {
                        $0.loadUnaligned(fromByteOffset: base + 12, as: UInt32.self)
                    }))
                }
                if offset <= fileSize, size <= fileSize - offset, size >= 32 {
                    candidates.append((cputype, offset, size))
                }
            }
            let ordered = candidates.sorted { lhs, rhs in
                let lArm = lhs.cputype == UInt32(bitPattern: CPU_TYPE_ARM64)
                let rArm = rhs.cputype == UInt32(bitPattern: CPU_TYPE_ARM64)
                return lArm && !rArm
            }
            for cand in ordered {
                if let uuid = readThin64UUID(from: fd, sliceOffset: off_t(cand.offset), sliceSize: cand.size) {
                    return uuid
                }
            }
        }
        return nil
    }

    private func resolveTwoLayerBuildIdLocked(gen0Path: String, explicitBundleBuildId: String?) -> String {
        if let raw = explicitBundleBuildId?.trimmingCharacters(in: .whitespacesAndNewlines),
           Self.isValidBundleBuildId(raw) {
            return raw
        }
        if let uuid = Self.readMachOFileUUID(atPath: gen0Path),
           Self.isValidBundleBuildId(uuid) {
            return uuid
        }
        return "gen0"
    }

    private func failClosedToGen0AfterCodeLoadFailureLocked(
        failedGenId: UInt64,
        effectiveBuildId: String,
        quota: GcQuota
    ) -> LaunchPlan {
        let minNext = max(1, Self.saturatingAdd(highestExistingGenIdLocked(), 1))
        var maxCrashes = Self.defaultMaxCrashesBeforeRollback
        var nextGenId = max(minNext, Self.saturatingAdd(failedGenId, 1))
        var prevCrashes: UInt32 = 0
        if case .loaded(let h) = readHeadStateLocked() {
            maxCrashes = h.maxCrashesBeforeRollback
            nextGenId = h.allocatedNextGen(minNext: nextGenId)
            prevCrashes = h.launchCrashCount
        }
        let failHead = HeadState(
            schemaVersion: Self.schemaVersion,
            bundleBuildId: effectiveBuildId,
            currentGen: Self.genZero,
            lastHealthyGen: Self.genZero,
            launchCrashCount: 0,
            rollbackStage: .rolledBackToGen0,
            maxCrashesBeforeRollback: maxCrashes,
            bootInProgress: false,
            nextGenId: nextGenId
        )
        _ = writeHeadLocked(failHead)
        let gc = collectGarbageLocked(quota: quota)
        let decision = ColdLaunchDecision(
            nextHead: failHead,
            outcome: .rolledBackToGen0(
                previousGen: failedGenId,
                observedCrashCount: prevCrashes,
                corruptState: true
            ),
            needsGc: true
        )
        let plan = LaunchPlan(decision: decision, activeManifest: nil, gcPlan: gc)
        pendingTwoLayerLaunchPlan = (bundleBuildId: effectiveBuildId, plan: plan)
        return plan
    }

    /// Select the active two-layer code dylib at process startup (called synchronously from the
    /// thin launcher stub before `dlopen`). Runs A2's 3-crash rollback state machine once, caches
    /// the resulting launch plan for `beginColdLaunchReplay` so crashes are never double-counted,
    /// and materializes `generations/<genId>/code.dylib` when the active generation overrides code.
    public func beginTwoLayerCodeLaunch(
        gen0Path: String,
        bundleBuildId: String? = nil,
        quota: GcQuota = .default
    ) -> TwoLayerLaunchSelection {
        lock.withLock {
            let effectiveBuildId = resolveTwoLayerBuildIdLocked(
                gen0Path: gen0Path,
                explicitBundleBuildId: bundleBuildId
            )
            activeTwoLayerBuildIdStorage = effectiveBuildId
            let plan = beginColdLaunchLocked(bundleBuildId: effectiveBuildId, quota: quota)
            if plan.head.currentGen > Self.genZero,
               let manifest = plan.activeManifest,
               let codeSha = manifest.codeObjectSha {
                if let materialized = materializeCodeDylibLocked(genId: manifest.genId, expectedSha256: codeSha) {
                    pendingTwoLayerLaunchPlan = (bundleBuildId: effectiveBuildId, plan: plan)
                    return TwoLayerLaunchSelection(
                        bundleBuildId: effectiveBuildId,
                        activeGenId: manifest.genId,
                        stagedCodeDylibURL: materialized,
                        launchPlan: plan
                    )
                }
                let failPlan = failClosedToGen0AfterCodeLoadFailureLocked(
                    failedGenId: manifest.genId,
                    effectiveBuildId: effectiveBuildId,
                    quota: quota
                )
                return TwoLayerLaunchSelection(
                    bundleBuildId: effectiveBuildId,
                    activeGenId: Self.genZero,
                    stagedCodeDylibURL: nil,
                    launchPlan: failPlan
                )
            }
            pendingTwoLayerLaunchPlan = (bundleBuildId: effectiveBuildId, plan: plan)
            return TwoLayerLaunchSelection(
                bundleBuildId: effectiveBuildId,
                activeGenId: plan.head.currentGen,
                stagedCodeDylibURL: nil,
                launchPlan: plan
            )
        }
    }

    /// Record a `dlopen` / `dlsym` failure for a staged two-layer code generation, rolling
    /// `HEAD.json` cleanly back to Gen-0 so both this launch and subsequent launches recover.
    @discardableResult
    public func failClosedToGen0AfterCodeLoadFailure(
        failedGenId: UInt64,
        gen0Path: String,
        bundleBuildId: String? = nil,
        quota: GcQuota = .default
    ) -> LaunchPlan {
        lock.withLock {
            let effectiveBuildId = activeTwoLayerBuildIdStorage
                ?? resolveTwoLayerBuildIdLocked(gen0Path: gen0Path, explicitBundleBuildId: bundleBuildId)
            activeTwoLayerBuildIdStorage = effectiveBuildId
            return failClosedToGen0AfterCodeLoadFailureLocked(
                failedGenId: failedGenId,
                effectiveBuildId: effectiveBuildId,
                quota: quota
            )
        }
    }

    /// Truncate the active generation's hot-patch chain to entries with `gen <= lastGoodGen` via
    /// the pure `planReplayTruncate` reducer (preserving `boot_in_progress`, `launch_crash_count`,
    /// and monotonic `rollback_stage`), persisting any new manifest BEFORE swinging `HEAD.json`.
    /// Returns `true` if truncation persisted (or was already a no-op), `false` if persistence failed.
    @discardableResult
    public func truncateChain(
        baselineUuid: String,
        bundleBuildId: String? = nil,
        throughGen lastGoodGen: UInt64
    ) -> Bool {
        let normUuid = baselineUuid.uppercased()
        let effectiveBuildId = Self.resolveEffectiveBuildId(bundleBuildId: bundleBuildId, baselineUuid: normUuid)
        return lock.withLock {
            guard case .loaded(let head) = readHeadStateLocked(),
                  head.bundleBuildId == effectiveBuildId,
                  head.currentGen > Self.genZero,
                  let cur = readGenerationManifestLocked(genId: head.currentGen),
                  cur.bundleBuildId == effectiveBuildId else {
                return false
            }
            let minNext = max(1, Self.saturatingAdd(highestExistingGenIdLocked(), 1))
            guard let decision = Self.planReplayTruncate(
                head: head,
                bundleBuildId: effectiveBuildId,
                currentManifest: cur,
                throughPatchGen: lastGoodGen,
                minNextGenId: minNext
            ) else {
                return cur.effectivePatchLinks.allSatisfy { $0.gen <= lastGoodGen }
            }
            if case .truncatedToGeneration(_, _, let newManifest) = decision.outcome {
                guard writeGenerationManifestLocked(newManifest) else { return false }
            }
            guard writeHeadLocked(decision.nextHead) else { return false }
            if decision.needsGc {
                _ = collectGarbageLocked(quota: .default)
            }
            return true
        }
    }
}

/// Atomic commit-vs-timeout gate used by `runOnMainBounded` so a main-queue rebind block and
/// its timeout waiter can never split-brain on committing `appliedChainGen` / `HEAD.json`.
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

/// C ABI bridge invoked by `xcloom_two_layer_stub.c` via `dlsym(RTLD_DEFAULT, ...)` before `dlopen`.
/// Returns `1` and writes the materialized Gen-N code dylib path into `outPathBuf` when a staged
/// generation overrides code; returns `0` when the thin stub should load Gen-0 from the `.app` bundle.
@_cdecl("xcloom_two_layer_select_code_dylib")
public func xcloomTwoLayerSelectCodeDylib(
    _ gen0PathPtr: UnsafePointer<CChar>?,
    _ bundleBuildIdPtr: UnsafePointer<CChar>?,
    _ outPathBuf: UnsafeMutablePointer<CChar>?,
    _ outPathCap: Int,
    _ outGenId: UnsafeMutablePointer<UInt64>?
) -> Int32 {
    let gen0Path = gen0PathPtr.map { String(cString: $0) } ?? ""
    let bundleBuildId = bundleBuildIdPtr.map { String(cString: $0) }
    let selection = XCLoomHotPatchChainStore.shared.beginTwoLayerCodeLaunch(
        gen0Path: gen0Path,
        bundleBuildId: bundleBuildId
    )
    outGenId?.pointee = selection.activeGenId
    guard let stagedURL = selection.stagedCodeDylibURL else {
        if let outPathBuf, outPathCap > 0 {
            outPathBuf[0] = 0
        }
        return 0
    }
    let pathBytes = Array(stagedURL.path.utf8)
    guard let outPathBuf, outPathCap > pathBytes.count else {
        _ = XCLoomHotPatchChainStore.shared.failClosedToGen0AfterCodeLoadFailure(
            failedGenId: selection.activeGenId,
            gen0Path: gen0Path,
            bundleBuildId: bundleBuildId
        )
        outGenId?.pointee = 0
        if let outPathBuf, outPathCap > 0 {
            outPathBuf[0] = 0
        }
        return 0
    }
    for (idx, byte) in pathBytes.enumerated() {
        outPathBuf[idx] = CChar(bitPattern: byte)
    }
    outPathBuf[pathBytes.count] = 0
    return 1
}

/// C ABI bridge invoked by `xcloom_two_layer_stub.c` when `dlopen` or `dlsym("xcloom_app_main")`
/// fails on a staged Gen-N code dylib, rolling `HEAD.json` cleanly back to Gen-0.
@_cdecl("xcloom_two_layer_report_code_load_failure")
public func xcloomTwoLayerReportCodeLoadFailure(
    _ failedGenId: UInt64,
    _ gen0PathPtr: UnsafePointer<CChar>?,
    _ bundleBuildIdPtr: UnsafePointer<CChar>?
) {
    let gen0Path = gen0PathPtr.map { String(cString: $0) } ?? ""
    let bundleBuildId = bundleBuildIdPtr.map { String(cString: $0) }
    _ = XCLoomHotPatchChainStore.shared.failClosedToGen0AfterCodeLoadFailure(
        failedGenId: failedGenId,
        gen0Path: gen0Path,
        bundleBuildId: bundleBuildId
    )
}

/// C ABI helper allowing a booted two-layer app generation to mark itself healthy in the unified
/// generation store (`1` on promotion, `0` otherwise).
@_cdecl("xcloom_two_layer_mark_healthy")
public func xcloomTwoLayerMarkHealthy(_ genId: UInt64) -> Int32 {
    XCLoomHotPatchChainStore.shared.markHealthy(genId: genId) ? 1 : 0
}
