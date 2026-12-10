// XCLoom C-1 Device-Side Resource Hot-Router Runtime (`libXCLoomHotKernel.dylib`)
//
// Immutable lock-protected generation snapshot, per-layer content-addressed `Bundle(url:)`
// materialization under Application Support (`store/res_layers/<layer_sha>/`, never
// `Library/Caches`), superseding-only layer compaction with fail-closed `resource_stack_full`,
// zero-`mutationLock` read paths, nil-safe re-entrant ObjC IMP hooks without
// `method_exchangeImplementations`, live SwiftUI/UIKit invalidation, and `@_cdecl` C-ABI
// bundle resolvers matching `B2`.

#if DEBUG || XCLOOM_RESOURCE_ROUTER_STANDALONE
import Foundation
import ObjectiveC.runtime
import Darwin
#if canImport(UIKit) && !os(watchOS)
import UIKit
#endif

// MARK: - Unfair Lock & Re-Entrancy Guard

private final class XCLoomResourceUnfairLock: @unchecked Sendable {
    private let storage: UnsafeMutablePointer<os_unfair_lock>

    init() {
        storage = UnsafeMutablePointer<os_unfair_lock>.allocate(capacity: 1)
        storage.initialize(to: os_unfair_lock())
    }

    deinit {
        storage.deinitialize(count: 1)
        storage.deallocate()
    }

    @inline(__always)
    func withLock<T>(_ body: () throws -> T) rethrows -> T {
        os_unfair_lock_lock(storage)
        defer { os_unfair_lock_unlock(storage) }
        return try body()
    }
}

private let xcloomResourceReentrancyKey: pthread_key_t = {
    var key: pthread_key_t = 0
    pthread_key_create(&key, nil)
    return key
}()

@inline(__always)
private func xcloomResourceIsReentrant() -> Bool {
    pthread_getspecific(xcloomResourceReentrancyKey) != nil
}

@inline(__always)
private func xcloomResourceWithReentrancyGuard<T>(_ body: () -> T) -> T {
    let prev = pthread_getspecific(xcloomResourceReentrancyKey)
    pthread_setspecific(xcloomResourceReentrancyKey, UnsafeRawPointer(bitPattern: 1))
    defer { pthread_setspecific(xcloomResourceReentrancyKey, prev) }
    return body()
}

@inline(__always)
private func xcloomNormalizeLocaleKey(_ raw: String) -> String {
    raw.trimmingCharacters(in: .whitespacesAndNewlines)
        .replacingOccurrences(of: "_", with: "-")
        .lowercased()
}

// MARK: - Immutable Router Snapshot & Materialized Layer Cache

private struct XCLoomAssetLookupKey: Hashable, Sendable {
    let sourceBundleId: String
    let compiledName: String
    let kindTag: Int32
}

private struct XCLoomLocalizedScopeKey: Hashable, Sendable {
    let sourceBundleId: String
    let tableLower: String
    let localeLower: String
}

private struct XCLoomLocalizedKeyLookup: Hashable, Sendable {
    let sourceBundleId: String
    let tableLower: String
    let localeLower: String
    let key: String
}

private struct XCLoomLocalizedFormatSlot: Hashable, Sendable {
    let sourceBundleId: String
    let tableLower: String
    let localeLower: String
    let format: XCLoomLocalizedTableFormat
}

private struct XCLoomLocalizedKeyFormatSlot: Hashable, Sendable {
    let sourceBundleId: String
    let tableLower: String
    let localeLower: String
    let format: XCLoomLocalizedTableFormat
    let key: String
}

private struct XCLoomLocalizedBundleEntry: @unchecked Sendable {
    let bundle: Bundle
    let exactLocale: String
}

private struct XCLoomMaterializedResourceLayer: @unchecked Sendable {
    let layerSha: String
    let wireByteCount: Int
    let layerDir: URL
    let manifest: XCLoomResourcePatchManifest
    // Relative bundle directory path (relative to `layerDir`) -> opened `Bundle`.
    let openedBundlesByRelDir: [String: Bundle]
    let bundleObjectIds: Set<ObjectIdentifier>
}

private final class XCLoomResourceRouterSnapshot: @unchecked Sendable {
    let isActive: Bool
    let activeGeneration: UInt64
    let assetBundles: [XCLoomAssetLookupKey: Bundle]
    // Active key-scoped overrides per `(bundle, table, locale, format, key)`.
    let localizedKeyBundles: [XCLoomLocalizedKeyFormatSlot: XCLoomLocalizedBundleEntry]
    // Active table-scoped bundles per `(bundle, table, locale)` keyed by format so `.strings`
    // and `.stringsdict` coexist cleanly without shadowing each other.
    let localizedTableBundles: [XCLoomLocalizedScopeKey: [XCLoomLocalizedTableFormat: XCLoomLocalizedBundleEntry]]
    // Key tombstones that take strict precedence over earlier table or key overrides of the
    // same format at the same or lower-priority locale.
    let tombstonedLocalizedKeys: Set<XCLoomLocalizedKeyFormatSlot>
    // Known patch bundle identities & root paths for re-entrancy / bypass detection.
    let patchBundleObjectIds: Set<ObjectIdentifier>
    let patchRootPaths: [String]
    let materializedBundles: [Bundle]
    let updatedAssetCount: Int
    let updatedLocalizedCount: Int
    let tombstoneCount: Int

    static let baseline = XCLoomResourceRouterSnapshot(
        isActive: false,
        activeGeneration: 0,
        assetBundles: [:],
        localizedKeyBundles: [:],
        localizedTableBundles: [:],
        tombstonedLocalizedKeys: [],
        patchBundleObjectIds: [],
        patchRootPaths: [],
        materializedBundles: [],
        updatedAssetCount: 0,
        updatedLocalizedCount: 0,
        tombstoneCount: 0
    )

    init(
        isActive: Bool,
        activeGeneration: UInt64,
        assetBundles: [XCLoomAssetLookupKey: Bundle],
        localizedKeyBundles: [XCLoomLocalizedKeyFormatSlot: XCLoomLocalizedBundleEntry],
        localizedTableBundles: [XCLoomLocalizedScopeKey: [XCLoomLocalizedTableFormat: XCLoomLocalizedBundleEntry]],
        tombstonedLocalizedKeys: Set<XCLoomLocalizedKeyFormatSlot>,
        patchBundleObjectIds: Set<ObjectIdentifier>,
        patchRootPaths: [String],
        materializedBundles: [Bundle],
        updatedAssetCount: Int,
        updatedLocalizedCount: Int,
        tombstoneCount: Int
    ) {
        self.isActive = isActive
        self.activeGeneration = activeGeneration
        self.assetBundles = assetBundles
        self.localizedKeyBundles = localizedKeyBundles
        self.localizedTableBundles = localizedTableBundles
        self.tombstonedLocalizedKeys = tombstonedLocalizedKeys
        self.patchBundleObjectIds = patchBundleObjectIds
        self.patchRootPaths = patchRootPaths
        self.materializedBundles = materializedBundles
        self.updatedAssetCount = updatedAssetCount
        self.updatedLocalizedCount = updatedLocalizedCount
        self.tombstoneCount = tombstoneCount
    }

    func isPatchBundle(_ bundle: Bundle?) -> Bool {
        guard let b = bundle else { return false }
        if patchBundleObjectIds.contains(ObjectIdentifier(b)) {
            return true
        }
        let path = b.bundlePath
        for root in patchRootPaths {
            if path == root || path.hasPrefix(root + "/") {
                return true
            }
        }
        return false
    }

    func resolveAsset(sourceBundleId: String, compiledName: String, kindTag: Int32) -> Bundle? {
        guard isActive else { return nil }
        return assetBundles[XCLoomAssetLookupKey(
            sourceBundleId: sourceBundleId,
            compiledName: compiledName,
            kindTag: kindTag
        )]
    }

    static func localeFallbackChain(_ rawLocale: String) -> [String] {
        let normalized = xcloomNormalizeLocaleKey(rawLocale)
        guard !normalized.isEmpty else { return [] }
        var out: [String] = []
        var cur = normalized
        while !cur.isEmpty {
            if !out.contains(cur) {
                out.append(cur)
            }
            if let dash = cur.lastIndex(of: "-") {
                cur = String(cur[..<dash])
            } else {
                break
            }
        }
        return out
    }

    func candidateLocalizedBundles(
        sourceBundleId: String,
        table: String,
        preferredLocales: [String],
        key: String
    ) -> [(bundle: Bundle, exactLocale: String)] {
        guard isActive else { return [] }
        let effectiveTableLower = (table.isEmpty ? "Localizable" : table).lowercased()
        var orderedLocales: [String] = []
        for loc in preferredLocales {
            for cand in Self.localeFallbackChain(loc) {
                if !orderedLocales.contains(cand) {
                    orderedLocales.append(cand)
                }
            }
        }

        var result: [(Bundle, String)] = []
        var seenPairs = Set<String>()
        var tombstonedFormats = Set<XCLoomLocalizedTableFormat>()

        for locLower in orderedLocales {
            let scopeKey = XCLoomLocalizedScopeKey(
                sourceBundleId: sourceBundleId,
                tableLower: effectiveTableLower,
                localeLower: locLower
            )
            let tableByFmt = localizedTableBundles[scopeKey]

            // Prefer `.stringsdict` first for plural/variant lookup, then `.strings`.
            for fmt in [XCLoomLocalizedTableFormat.stringsdict, XCLoomLocalizedTableFormat.strings] {
                if tombstonedFormats.contains(fmt) {
                    continue
                }
                let keySlot = XCLoomLocalizedKeyFormatSlot(
                    sourceBundleId: sourceBundleId,
                    tableLower: effectiveTableLower,
                    localeLower: locLower,
                    format: fmt,
                    key: key
                )
                // Strict tombstone precedence for this format: stop falling back to this or
                // lower-priority locales for `fmt`, while preserving any higher-priority locale
                // candidates already collected into `result`.
                if tombstonedLocalizedKeys.contains(keySlot) {
                    tombstonedFormats.insert(fmt)
                    continue
                }
                if let keyEntry = localizedKeyBundles[keySlot] {
                    let dedupKey = "\(ObjectIdentifier(keyEntry.bundle))::\(keyEntry.exactLocale.lowercased())"
                    if seenPairs.insert(dedupKey).inserted {
                        result.append((keyEntry.bundle, keyEntry.exactLocale))
                    }
                }
                if let tableEntry = tableByFmt?[fmt] {
                    let dedupKey = "\(ObjectIdentifier(tableEntry.bundle))::\(tableEntry.exactLocale.lowercased())"
                    if seenPairs.insert(dedupKey).inserted {
                        result.append((tableEntry.bundle, tableEntry.exactLocale))
                    }
                }
            }
            if tombstonedFormats.count == 2 {
                break
            }
        }
        return result
    }
}

// MARK: - Apply Result & Router Singleton

public struct XCLoomResourceApplyResult: Sendable {
    public let generation: UInt64
    public let activeLayerCount: Int
    public let updatedAssets: Int
    public let updatedLocalized: Int
    public let tombstones: Int
    public let storeGenerationId: UInt64?
    public let resourceObjectSha: String?
    public let applyMs: Double
}

public final class XCLoomResourceRouter: @unchecked Sendable {
    public static let shared = XCLoomResourceRouter()

    private static let layerCompleteMarkerName = ".xcloom_layer_complete"

    private let snapshotLock = XCLoomResourceUnfairLock()
    private let configLock = XCLoomResourceUnfairLock()
    private let mutationLock = NSLock()

    private var snapshot: XCLoomResourceRouterSnapshot = .baseline
    private var origBundleLocalizedIMP: IMP? = nil
    private var activeLayers: [XCLoomMaterializedResourceLayer] = []
    private var hooksInstalled: Bool = false

    private var _baselineCodeUUIDProvider: (@Sendable () -> String)? = nil
    private var _onDidApplyResources: (@Sendable () -> Void)? = nil
    private var _standaloneMaterializeRootURL: URL? = nil

    /// Optional override for baseline Mach-O LC_UUID verification (tests / host probes).
    /// Defaults to `xcloomResourceRouterHostMachOUUID()`.
    public var baselineCodeUUIDProvider: (@Sendable () -> String)? {
        get { configLock.withLock { _baselineCodeUUIDProvider } }
        set { configLock.withLock { _baselineCodeUUIDProvider = newValue } }
    }

    /// Optional callback invoked on the main thread after a resource patch or baseline reset
    /// activates (wired by `XCLoomHotAgent` to perform the single UI invalidation pass and post
    /// `XCLoomDidHotReloadResources`).
    public var onDidApplyResources: (@Sendable () -> Void)? {
        get { configLock.withLock { _onDidApplyResources } }
        set { configLock.withLock { _onDidApplyResources = newValue } }
    }

    /// Optional custom root directory for standalone per-layer materialization when no A2 store
    /// is passed.
    public var standaloneMaterializeRootURL: URL? {
        get { configLock.withLock { _standaloneMaterializeRootURL } }
        set { configLock.withLock { _standaloneMaterializeRootURL = newValue } }
    }

    public init() {}

    public var isActive: Bool {
        snapshotLock.withLock { snapshot.isActive }
    }

    public var activeGeneration: UInt64 {
        snapshotLock.withLock { snapshot.activeGeneration }
    }

    public var activeLayerCount: Int {
        mutationLock.withLock { activeLayers.count }
    }

    public func expectedBaselineCodeUUID() -> String {
        if let provider = configLock.withLock({ _baselineCodeUUIDProvider }) {
            return provider().trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        }
        return xcloomResourceRouterHostMachOUUID()
    }

    /// Reset all in-memory resource overlays back to Gen-0 baseline and refresh live UI.
    /// Pass `sweepStandaloneLayers: true` only for standalone (non-A2) callers such as the Canvas
    /// loopback agent; A2 store callers manage `store/res_layers/` exclusively under `store.lock`.
    public func resetToBaseline(triggerRedraw: Bool = true, sweepStandaloneLayers: Bool = false) {
        let oldSnapshot: XCLoomResourceRouterSnapshot = mutationLock.withLock {
            activeLayers = []
            let prev: XCLoomResourceRouterSnapshot = snapshotLock.withLock {
                let p = snapshot
                snapshot = .baseline
                return p
            }
            if sweepStandaloneLayers, let standaloneRoot = resolveStandaloneLayersRootURL() {
                Self.sweepUnreferencedStandaloneLayerDirs(in: standaloneRoot, keeping: [])
            }
            return prev
        }
        withExtendedLifetime(oldSnapshot) {}
        if triggerRedraw {
            invalidateLiveUI()
        }
    }

    /// Validate, compact superseded layers, materialize ONLY the incoming layer once into its
    /// content-addressed directory (`res_layers/<layer_sha>/`), persist the lightweight `XCLRL1`
    /// layer-ref stack, install ObjC hooks before activation, atomically swap the snapshot, and
    /// refresh live UI.
    /// Apply a single `XCLRP1` incremental resource patch bundle onto the active layer stack.
    ///
    /// **Strict Race-Free Ordering (A2 + Standalone)**:
    /// 1. Decode, validate, compact superseded layers, and check 64-layer / 128 MiB caps FIRST.
    /// 2. Persisted mode (`persistStack != nil`): stage ONLY the incoming layer into `stageLayerDir`
    ///    (`store/stage/res_<uuid>/`, outside `store/res_layers/` so concurrent A2 GC never sweeps
    ///    it), validate `Bundle(url:)` + snapshot construction BEFORE touching A2 store, then call
    ///    `persistStack(stackData, stagedLayers)` which atomically promotes the staged dir into
    ///    `store/res_layers/<layerSha>/` and swings `HEAD.json` inside the same `store.lock`
    ///    critical section. Only after commit succeeds, open final `Bundle(url:)` handles at the
    ///    pinned `res_layers/` paths, install ObjC hooks, and publish `snapshot`.
    /// 3. Standalone mode (`persistStack == nil`): materialize into `standaloneMaterializeRootURL`
    ///    (or `store/standalone_res_layers/`, isolated from A2's `store/res_layers/`), publish
    ///    `snapshot`, and sweep evicted standalone layer dirs so disk usage stays bounded.
    @discardableResult
    public func applyPatchBundleData(
        _ bundleData: Data,
        expectedBaselineCodeUUID overrideUUID: String? = nil,
        stageLayerDir: ((String) -> URL?)? = nil,
        persistStack: ((Data, [String: URL]) -> (storeGenId: UInt64, objectSha: String, resolvedLayerDirs: [String: URL])?)? = nil,
        triggerRedraw: Bool = true
    ) throws -> XCLoomResourceApplyResult {
        let t0 = CFAbsoluteTimeGetCurrent()
        let decoded = try XCLoomResourcePatchWireCodec.decodeAndVerifyBundle(bundleData)
        let expectedUUID = (overrideUUID ?? expectedBaselineCodeUUID())
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased()
        if !expectedUUID.isEmpty && decoded.manifest.baselineCodeUuid != expectedUUID {
            throw XCLoomResourcePatchValidationError(
                .invalidBaselineCodeUuid,
                "baseline_code_uuid mismatch: patch targets '\(decoded.manifest.baselineCodeUuid)', running binary is '\(expectedUUID)'"
            )
        }
        let layerSha = xcloomResourceSha256Hex(bundleData)
        let wireByteCount = bundleData.count

        let (result, oldSnapshot): (
            XCLoomResourceApplyResult,
            XCLoomResourceRouterSnapshot
        ) = try mutationLock.withLock {
            // 1. Check superseding compaction & fail-closed caps BEFORE touching disk or HEAD.
            let keptIndices = Self.compactedLayerIndices(
                existing: activeLayers.map { $0.manifest },
                incoming: decoded.manifest
            )
            let compactedExisting: [XCLoomMaterializedResourceLayer] = keptIndices.compactMap { idx in
                idx < activeLayers.count ? activeLayers[idx] : nil
            }
            let totalLayerCount = compactedExisting.count + 1
            if totalLayerCount > XCLoomResourcePatchConstants.maxActiveLayers {
                throw XCLoomResourcePatchValidationError(
                    .resourceStackFull,
                    "resource overlay stack full: \(totalLayerCount) non-superseded layers exceed limit \(XCLoomResourcePatchConstants.maxActiveLayers); reset and push a cumulative patch"
                )
            }
            let totalWireBytes = compactedExisting.reduce(wireByteCount) { $0 + $1.wireByteCount }
            if totalWireBytes > XCLoomResourcePatchConstants.maxBundleBytes {
                throw XCLoomResourcePatchValidationError(
                    .resourceStackFull,
                    "resource overlay stack full: \(totalWireBytes) bytes across \(totalLayerCount) non-superseded layers exceed limit \(XCLoomResourcePatchConstants.maxBundleBytes); reset and push a cumulative patch"
                )
            }

            let nextLayers: [XCLoomMaterializedResourceLayer]
            let nextSnapshot: XCLoomResourceRouterSnapshot
            var persistedGenId: UInt64? = nil
            var persistedSha: String? = nil
            var sweepInfo: (root: URL, keptShas: Set<String>)? = nil

            if let persistFn = persistStack {
                // Persisted A2 path: stage outside `res_layers/`, validate pre-commit, then
                // atomically promote + commit under `store.lock`.
                var stagedLayers: [String: URL] = [:]
                var cleanupStagedDir: URL? = nil
                defer {
                    if let d = cleanupStagedDir {
                        try? FileManager.default.removeItem(at: d)
                    }
                }

                let previewLayer: XCLoomMaterializedResourceLayer
                let reusedExisting = compactedExisting.first(where: {
                    $0.layerSha == layerSha && Self.verifyMaterializedFiles(in: $0.layerDir, manifest: decoded.manifest)
                })
                if let reused = reusedExisting {
                    previewLayer = reused
                } else {
                    guard let stagedDir = stageLayerDir?(layerSha) else {
                        throw XCLoomResourcePatchValidationError(
                            .invalidSchema,
                            "failed to allocate staging directory for resource layer"
                        )
                    }
                    cleanupStagedDir = stagedDir
                    try Self.materializeLayerAtomically(
                        decoded: decoded,
                        layerSha: layerSha,
                        targetDir: stagedDir
                    )
                    previewLayer = try Self.openMaterializedLayer(
                        layerSha: layerSha,
                        wireByteCount: wireByteCount,
                        layerDir: stagedDir,
                        manifest: decoded.manifest
                    )
                    stagedLayers[layerSha] = stagedDir
                }

                let previewLayers = compactedExisting + [previewLayer]
                _ = try Self.buildSnapshotFromMaterializedLayers(previewLayers)

                let refs = previewLayers.map {
                    XCLoomResourceLayerRef(
                        sha256: $0.layerSha,
                        wireBytes: $0.wireByteCount,
                        generation: $0.manifest.generation
                    )
                }
                let stackData = try XCLoomResourcePatchWireCodec.encodeLayerRefStack(
                    baselineCodeUuid: decoded.manifest.baselineCodeUuid,
                    layers: refs
                )
                guard let committed = persistFn(stackData, stagedLayers) else {
                    throw XCLoomResourcePatchValidationError(
                        .invalidSchema,
                        "failed to persist resource overlay stack in Application Support generation store"
                    )
                }
                // `commitResourceOverlay` consumed/promoted `stagedDir` into `store/res_layers/`.
                cleanupStagedDir = nil
                persistedGenId = committed.storeGenId
                persistedSha = committed.objectSha

                let finalIncomingLayer: XCLoomMaterializedResourceLayer
                if let reused = reusedExisting {
                    finalIncomingLayer = reused
                } else {
                    guard let finalDir = committed.resolvedLayerDirs[layerSha] else {
                        throw XCLoomResourcePatchValidationError(
                            .invalidSchema,
                            "missing committed resource layer dir for '\(layerSha)'"
                        )
                    }
                    finalIncomingLayer = try Self.openMaterializedLayer(
                        layerSha: layerSha,
                        wireByteCount: wireByteCount,
                        layerDir: finalDir,
                        manifest: decoded.manifest
                    )
                }
                nextLayers = compactedExisting + [finalIncomingLayer]
                nextSnapshot = try Self.buildSnapshotFromMaterializedLayers(nextLayers)
            } else {
                // Standalone path (Canvas agent / tests): isolated `standalone_res_layers/` root.
                guard let standaloneRoot = resolveStandaloneLayersRootURL() else {
                    throw XCLoomResourcePatchValidationError(
                        .invalidSchema,
                        "failed to allocate standalone resource layer directory"
                    )
                }
                let targetLayerDir = stageLayerDir?(layerSha)
                    ?? standaloneRoot.appendingPathComponent(layerSha, isDirectory: true)
                let newLayer: XCLoomMaterializedResourceLayer
                if let reused = compactedExisting.first(where: {
                    $0.layerSha == layerSha && $0.layerDir.standardizedFileURL == targetLayerDir.standardizedFileURL
                }) {
                    newLayer = reused
                } else {
                    try Self.materializeLayerAtomically(
                        decoded: decoded,
                        layerSha: layerSha,
                        targetDir: targetLayerDir
                    )
                    newLayer = try Self.openMaterializedLayer(
                        layerSha: layerSha,
                        wireByteCount: wireByteCount,
                        layerDir: targetLayerDir,
                        manifest: decoded.manifest
                    )
                }
                nextLayers = compactedExisting + [newLayer]
                nextSnapshot = try Self.buildSnapshotFromMaterializedLayers(nextLayers)
                if stageLayerDir == nil {
                    sweepInfo = (root: standaloneRoot, keptShas: Set(nextLayers.map { $0.layerSha }))
                }
            }

            // Install ObjC hooks BEFORE flipping `snapshot` to active, publish, then sweep
            // unreferenced standalone layer dirs while still serialized under `mutationLock`.
            installRuntimeHooksLocked()
            activeLayers = nextLayers
            let prevSnap: XCLoomResourceRouterSnapshot = snapshotLock.withLock {
                let prev = snapshot
                snapshot = nextSnapshot
                return prev
            }
            if let sweep = sweepInfo {
                Self.sweepUnreferencedStandaloneLayerDirs(in: sweep.root, keeping: sweep.keptShas)
            }
            let elapsedMs = max(0.0, (CFAbsoluteTimeGetCurrent() - t0) * 1000.0)
            let res = XCLoomResourceApplyResult(
                generation: nextSnapshot.activeGeneration,
                activeLayerCount: nextLayers.count,
                updatedAssets: nextSnapshot.updatedAssetCount,
                updatedLocalized: nextSnapshot.updatedLocalizedCount,
                tombstones: nextSnapshot.tombstoneCount,
                storeGenerationId: persistedGenId,
                resourceObjectSha: persistedSha,
                applyMs: elapsedMs
            )
            return (res, prevSnap)
        }

        withExtendedLifetime(oldSnapshot) {}
        if triggerRedraw {
            invalidateLiveUI()
        }
        return result
    }

    /// Encode and apply an on-disk staged resource-patch directory (`manifest.json` + assets).
    @discardableResult
    public func applyPatchDirectory(
        _ dirURL: URL,
        expectedBaselineCodeUUID overrideUUID: String? = nil,
        stageLayerDir: ((String) -> URL?)? = nil,
        persistStack: ((Data, [String: URL]) -> (storeGenId: UInt64, objectSha: String, resolvedLayerDirs: [String: URL])?)? = nil,
        triggerRedraw: Bool = true
    ) throws -> XCLoomResourceApplyResult {
        let wire = try XCLoomResourcePatchWireCodec.encodeDirectoryToBundle(dirURL: dirURL)
        return try applyPatchBundleData(
            wire,
            expectedBaselineCodeUUID: overrideUUID,
            stageLayerDir: stageLayerDir,
            persistStack: persistStack,
            triggerRedraw: triggerRedraw
        )
    }

    /// Replay a persisted `XCLRL1` layer-ref stack from A2's Application Support store at cold
    /// launch (zero disk writes, verifying every `res_layers/<layer_sha>/` file by SHA-256).
    @discardableResult
    public func replayPersistedStackData(
        _ stackData: Data,
        expectedBaselineCodeUUID overrideUUID: String? = nil,
        materializeRoot: URL,
        triggerRedraw: Bool = false
    ) throws -> XCLoomResourceApplyResult {
        let t0 = CFAbsoluteTimeGetCurrent()
        let expectedUUID = (overrideUUID ?? expectedBaselineCodeUUID())
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased()

        let (result, oldSnapshot): (XCLoomResourceApplyResult, XCLoomResourceRouterSnapshot) = try mutationLock.withLock {
            let decodedRefs = try XCLoomResourcePatchWireCodec.decodeLayerRefStack(stackData)
            if !expectedUUID.isEmpty && decodedRefs.baselineCodeUuid != expectedUUID {
                throw XCLoomResourcePatchValidationError(
                    .invalidBaselineCodeUuid,
                    "persisted layer stack baseline_code_uuid '\(decodedRefs.baselineCodeUuid)' != '\(expectedUUID)'"
                )
            }
            var loadedLayers: [XCLoomMaterializedResourceLayer] = []
            loadedLayers.reserveCapacity(decodedRefs.layers.count)
            for ref in decodedRefs.layers {
                let layerDir = materializeRoot.appendingPathComponent(ref.sha256, isDirectory: true)
                let verified = try Self.loadAndVerifyExistingLayerDir(
                    layerDir: layerDir,
                    layerSha: ref.sha256,
                    wireByteCount: ref.wireBytes,
                    expectedBaselineUUID: expectedUUID
                )
                loadedLayers.append(verified)
            }

            let nextSnapshot = try Self.buildSnapshotFromMaterializedLayers(loadedLayers)
            installRuntimeHooksLocked()
            activeLayers = loadedLayers
            let prevSnap: XCLoomResourceRouterSnapshot = snapshotLock.withLock {
                let prev = snapshot
                snapshot = nextSnapshot
                return prev
            }
            let elapsedMs = max(0.0, (CFAbsoluteTimeGetCurrent() - t0) * 1000.0)
            let res = XCLoomResourceApplyResult(
                generation: nextSnapshot.activeGeneration,
                activeLayerCount: loadedLayers.count,
                updatedAssets: nextSnapshot.updatedAssetCount,
                updatedLocalized: nextSnapshot.updatedLocalizedCount,
                tombstones: nextSnapshot.tombstoneCount,
                storeGenerationId: nil,
                resourceObjectSha: nil,
                applyMs: elapsedMs
            )
            return (res, prevSnap)
        }

        withExtendedLifetime(oldSnapshot) {}
        if triggerRedraw {
            invalidateLiveUI()
        }
        return result
    }

    // MARK: - Pure Superseding Compaction

    /// Return indices (in ascending chronological order) of layers that retain at least one
    /// non-superseded update or tombstone when `incoming` is appended on top of `existing`.
    /// The incoming layer (`existing.count`) is always kept; older layers are dropped ONLY when
    /// every update and tombstone they contain is completely superseded by newer layers.
    private static func compactedLayerIndices(
        existing: [XCLoomResourcePatchManifest],
        incoming: XCLoomResourcePatchManifest
    ) -> [Int] {
        let all = existing + [incoming]
        var coveredAssets = Set<XCLoomAssetLookupKey>()
        var coveredTables = Set<XCLoomLocalizedFormatSlot>()
        var coveredKeys = Set<XCLoomLocalizedKeyFormatSlot>()

        func recordCoverage(of manifest: XCLoomResourcePatchManifest) {
            for e in manifest.updated {
                switch e.kind {
                case .imageAsset, .colorAsset:
                    coveredAssets.insert(XCLoomAssetLookupKey(
                        sourceBundleId: e.sourceBundleId,
                        compiledName: e.compiledName,
                        kindTag: e.kind.assetKindTag
                    ))
                case .localizedStrings(let locale, let table, let format, let scope):
                    let tblLower = table.lowercased()
                    let locLower = xcloomNormalizeLocaleKey(locale)
                    switch scope {
                    case .table:
                        coveredTables.insert(XCLoomLocalizedFormatSlot(
                            sourceBundleId: e.sourceBundleId,
                            tableLower: tblLower,
                            localeLower: locLower,
                            format: format
                        ))
                    case .key:
                        coveredKeys.insert(XCLoomLocalizedKeyFormatSlot(
                            sourceBundleId: e.sourceBundleId,
                            tableLower: tblLower,
                            localeLower: locLower,
                            format: format,
                            key: e.compiledName
                        ))
                    }
                }
            }
            for t in manifest.deleted {
                switch t.kind {
                case .imageAsset, .colorAsset:
                    coveredAssets.insert(XCLoomAssetLookupKey(
                        sourceBundleId: t.sourceBundleId,
                        compiledName: t.compiledName,
                        kindTag: t.kind.assetKindTag
                    ))
                case .localizedStrings(let locale, let table, let format, let scope):
                    let tblLower = table.lowercased()
                    let locLower = xcloomNormalizeLocaleKey(locale)
                    switch scope {
                    case .table:
                        coveredTables.insert(XCLoomLocalizedFormatSlot(
                            sourceBundleId: t.sourceBundleId,
                            tableLower: tblLower,
                            localeLower: locLower,
                            format: format
                        ))
                    case .key:
                        coveredKeys.insert(XCLoomLocalizedKeyFormatSlot(
                            sourceBundleId: t.sourceBundleId,
                            tableLower: tblLower,
                            localeLower: locLower,
                            format: format,
                            key: t.compiledName
                        ))
                    }
                }
            }
        }

        func isEntrySuperseded(sourceBundleId: String, compiledName: String, kind: XCLoomResourceEntryKind) -> Bool {
            switch kind {
            case .imageAsset, .colorAsset:
                return coveredAssets.contains(XCLoomAssetLookupKey(
                    sourceBundleId: sourceBundleId,
                    compiledName: compiledName,
                    kindTag: kind.assetKindTag
                ))
            case .localizedStrings(let locale, let table, let format, let scope):
                let tblLower = table.lowercased()
                let locLower = xcloomNormalizeLocaleKey(locale)
                let tableSlot = XCLoomLocalizedFormatSlot(
                    sourceBundleId: sourceBundleId,
                    tableLower: tblLower,
                    localeLower: locLower,
                    format: format
                )
                switch scope {
                case .table:
                    return coveredTables.contains(tableSlot)
                case .key:
                    if coveredTables.contains(tableSlot) {
                        return true
                    }
                    return coveredKeys.contains(XCLoomLocalizedKeyFormatSlot(
                        sourceBundleId: sourceBundleId,
                        tableLower: tblLower,
                        localeLower: locLower,
                        format: format,
                        key: compiledName
                    ))
                }
            }
        }

        var keptReversed: [Int] = []
        keptReversed.reserveCapacity(all.count)
        let lastIdx = all.count - 1
        for idx in stride(from: lastIdx, through: 0, by: -1) {
            let m = all[idx]
            if idx == lastIdx {
                keptReversed.append(idx)
                recordCoverage(of: m)
                continue
            }
            var allSuperseded = true
            for e in m.updated {
                if !isEntrySuperseded(sourceBundleId: e.sourceBundleId, compiledName: e.compiledName, kind: e.kind) {
                    allSuperseded = false
                    break
                }
            }
            if allSuperseded {
                for t in m.deleted {
                    if !isEntrySuperseded(sourceBundleId: t.sourceBundleId, compiledName: t.compiledName, kind: t.kind) {
                        allSuperseded = false
                        break
                    }
                }
            }
            if !allSuperseded {
                keptReversed.append(idx)
                recordCoverage(of: m)
            }
        }
        return keptReversed.reversed()
    }

    // MARK: - Per-Layer Content-Addressed Materialization

    /// Isolated standalone root (`store/standalone_res_layers/`, never sharing A2's
    /// `store/res_layers/` so A2 GC can never collide with standalone / Canvas sessions).
    private func resolveStandaloneLayersRootURL() -> URL? {
        let baseRoot: URL
        if let custom = configLock.withLock({ _standaloneMaterializeRootURL }) {
            baseRoot = custom
        } else {
            let env = ProcessInfo.processInfo.environment
            if let raw = (env["XCLOOM_HOT_KERNEL_STATE_DIR"] ?? env["SIMCTL_CHILD_XCLOOM_HOT_KERNEL_STATE_DIR"])?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               !raw.isEmpty {
                baseRoot = URL(fileURLWithPath: raw, isDirectory: true)
                    .appendingPathComponent("store", isDirectory: true)
                    .appendingPathComponent("standalone_res_layers", isDirectory: true)
            } else {
                let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                    ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
                baseRoot = appSupport
                    .appendingPathComponent("XCLoomHotKernel", isDirectory: true)
                    .appendingPathComponent("store", isDirectory: true)
                    .appendingPathComponent("standalone_res_layers", isDirectory: true)
            }
        }
        do {
            try FileManager.default.createDirectory(at: baseRoot, withIntermediateDirectories: true)
            Self.excludeFromBackup(baseRoot)
            return baseRoot
        } catch {
            return nil
        }
    }

    private static func sweepUnreferencedStandaloneLayerDirs(in root: URL, keeping keptShas: Set<String>) {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(
            at: root,
            includingPropertiesForKeys: nil,
            options: []
        ) else {
            return
        }
        for item in items {
            let name = item.lastPathComponent
            if name.hasPrefix(".tmp_") || keptShas.contains(name) {
                continue
            }
            var st = stat()
            if lstat(item.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR {
                try? fm.removeItem(at: item)
            }
        }
    }

    private static func excludeFromBackup(_ url: URL) {
        var mutable = url
        var rv = URLResourceValues()
        rv.isExcludedFromBackup = true
        try? mutable.setResourceValues(rv)
    }

    private static func readRegularBoundedNoFollow(at url: URL, under rootDir: URL, maxBytes: Int) -> Data? {
        let rootPath = rootDir.standardizedFileURL.path
        let targetPath = url.standardizedFileURL.path
        guard targetPath.hasPrefix(rootPath + "/") else { return nil }
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { _ = Darwin.close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_nlink == 1,
              st.st_size >= 0,
              Int64(st.st_size) <= Int64(maxBytes) else {
            return nil
        }
        let size = Int(st.st_size)
        if size == 0 { return Data() }
        var data = Data(count: size)
        var total = 0
        let ok = data.withUnsafeMutableBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            while total < size {
                let n = Darwin.read(fd, base.advanced(by: total), size - total)
                if n > 0 {
                    total += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
        return ok ? data : nil
    }

    private static func verifyMaterializedFiles(in layerDir: URL, manifest: XCLoomResourcePatchManifest) -> Bool {
        let marker = layerDir.appendingPathComponent(layerCompleteMarkerName, isDirectory: false)
        var mst = stat()
        guard lstat(marker.path, &mst) == 0, (mst.st_mode & S_IFMT) == S_IFREG else {
            return false
        }
        for (rel, expectedSha) in manifest.fileSha256 {
            guard let expectedSize = manifest.fileSizes[rel] else { return false }
            let fileURL = layerDir.appendingPathComponent(rel, isDirectory: false)
            guard let data = readRegularBoundedNoFollow(
                at: fileURL,
                under: layerDir,
                maxBytes: Int(XCLoomResourcePatchConstants.maxFileBytes)
            ),
                  UInt64(data.count) == expectedSize,
                  xcloomResourceSha256Hex(data) == expectedSha else {
                return false
            }
        }
        return true
    }

    private static func materializeLayerAtomically(
        decoded: XCLoomDecodedResourcePatchBundle,
        layerSha: String,
        targetDir: URL
    ) throws {
        let fm = FileManager.default
        var existingStat = stat()
        if lstat(targetDir.path, &existingStat) == 0 {
            let kind = existingStat.st_mode & S_IFMT
            guard kind == S_IFDIR else {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "resource layer destination '\(targetDir.path)' exists and is not a directory"
                )
            }
            if verifyMaterializedFiles(in: targetDir, manifest: decoded.manifest) {
                excludeFromBackup(targetDir)
                return
            }
            // Incomplete or corrupt directory at target path: refuse silently overwriting non-empty
            // unknown path unless it was a partial layer dir; remove and re-materialize atomically.
            try fm.removeItem(at: targetDir)
        }

        let parent = targetDir.deletingLastPathComponent()
        var parentStat = stat()
        if lstat(parent.path, &parentStat) == 0 {
            guard (parentStat.st_mode & S_IFMT) == S_IFDIR else {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "resource layer parent '\(parent.path)' is not a directory"
                )
            }
        } else {
            try fm.createDirectory(at: parent, withIntermediateDirectories: true)
            excludeFromBackup(parent)
        }

        let tmpDir = parent.appendingPathComponent(
            ".tmp_\(layerSha.prefix(16))_\(UUID().uuidString.lowercased().prefix(8))",
            isDirectory: true
        )
        try fm.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        excludeFromBackup(tmpDir)

        var renamed = false
        defer {
            if !renamed {
                try? fm.removeItem(at: tmpDir)
            }
        }

        try decoded.manifestJsonData.write(
            to: tmpDir.appendingPathComponent("manifest.json", isDirectory: false),
            options: [.atomic]
        )
        let tmpRootPath = tmpDir.standardizedFileURL.path
        for (rel, payload) in decoded.files {
            let dst = tmpDir.appendingPathComponent(rel, isDirectory: false)
            let dstPath = dst.standardizedFileURL.path
            guard dstPath.hasPrefix(tmpRootPath + "/") else {
                throw XCLoomResourcePatchValidationError(.invalidRelPath, rel)
            }
            try fm.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true)
            try payload.write(to: dst, options: [.atomic])
        }
        try Data("ok\n".utf8).write(
            to: tmpDir.appendingPathComponent(layerCompleteMarkerName, isDirectory: false),
            options: [.atomic]
        )

        if Darwin.rename(tmpDir.path, targetDir.path) == 0 {
            renamed = true
            excludeFromBackup(targetDir)
            return
        }
        // Another writer may have atomically populated the identical CAS directory concurrently.
        var postStat = stat()
        if lstat(targetDir.path, &postStat) == 0,
           (postStat.st_mode & S_IFMT) == S_IFDIR,
           verifyMaterializedFiles(in: targetDir, manifest: decoded.manifest) {
            return
        }
        throw XCLoomResourcePatchValidationError(
            .invalidSchema,
            "failed to commit resource layer directory '\(targetDir.path)' (errno=\(errno))"
        )
    }

    private static func loadAndVerifyExistingLayerDir(
        layerDir: URL,
        layerSha: String,
        wireByteCount: Int,
        expectedBaselineUUID: String
    ) throws -> XCLoomMaterializedResourceLayer {
        var st = stat()
        guard lstat(layerDir.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
            throw XCLoomResourcePatchValidationError(
                .missingFileDigest,
                "materialized resource layer directory missing at '\(layerDir.path)'"
            )
        }
        let manifestURL = layerDir.appendingPathComponent("manifest.json", isDirectory: false)
        guard let manifestData = readRegularBoundedNoFollow(
            at: manifestURL,
            under: layerDir,
            maxBytes: XCLoomResourcePatchConstants.maxManifestBytes
        ) else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "missing or unreadable layer manifest.json")
        }
        let manifest = try XCLoomResourcePatchManifest.parseAndValidate(jsonData: manifestData)
        if !expectedBaselineUUID.isEmpty && manifest.baselineCodeUuid != expectedBaselineUUID {
            throw XCLoomResourcePatchValidationError(
                .invalidBaselineCodeUuid,
                "layer '\(layerSha)' baseline_code_uuid '\(manifest.baselineCodeUuid)' != '\(expectedBaselineUUID)'"
            )
        }
        guard verifyMaterializedFiles(in: layerDir, manifest: manifest) else {
            throw XCLoomResourcePatchValidationError(
                .invalidSha256,
                "materialized resource layer '\(layerSha)' failed file SHA-256 or completion verification"
            )
        }
        return try openMaterializedLayer(
            layerSha: layerSha,
            wireByteCount: wireByteCount,
            layerDir: layerDir,
            manifest: manifest
        )
    }

    private static func bundleRelDir(forArtifactRel rel: String, kind: XCLoomResourceEntryKind) -> String {
        let comps = rel.split(separator: "/").map(String.init)
        switch kind {
        case .imageAsset, .colorAsset:
            return comps.dropLast().joined(separator: "/")
        case .localizedStrings:
            return comps.dropLast(2).joined(separator: "/")
        }
    }

    private static func openMaterializedLayer(
        layerSha: String,
        wireByteCount: Int,
        layerDir: URL,
        manifest: XCLoomResourcePatchManifest
    ) throws -> XCLoomMaterializedResourceLayer {
        var openedByRelDir: [String: Bundle] = [:]
        var objIds = Set<ObjectIdentifier>()
        for entry in manifest.updated {
            let relDir = bundleRelDir(forArtifactRel: entry.artifactRelPath, kind: entry.kind)
            if openedByRelDir[relDir] != nil { continue }
            let bundleDirURL = relDir.isEmpty
                ? layerDir
                : layerDir.appendingPathComponent(relDir, isDirectory: true)
            guard let bundle = Bundle(url: bundleDirURL) else {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "Bundle(url:) returned nil for materialized layer dir '\(bundleDirURL.path)'"
                )
            }
            openedByRelDir[relDir] = bundle
            objIds.insert(ObjectIdentifier(bundle))
        }
        return XCLoomMaterializedResourceLayer(
            layerSha: layerSha,
            wireByteCount: wireByteCount,
            layerDir: layerDir,
            manifest: manifest,
            openedBundlesByRelDir: openedByRelDir,
            bundleObjectIds: objIds
        )
    }

    private static func buildSnapshotFromMaterializedLayers(
        _ layers: [XCLoomMaterializedResourceLayer]
    ) throws -> XCLoomResourceRouterSnapshot {
        var assetBundles: [XCLoomAssetLookupKey: Bundle] = [:]
        var localizedKeyBundles: [XCLoomLocalizedKeyFormatSlot: XCLoomLocalizedBundleEntry] = [:]
        var localizedTableBundles: [XCLoomLocalizedScopeKey: [XCLoomLocalizedTableFormat: XCLoomLocalizedBundleEntry]] = [:]
        var tombstonedLocalizedKeys = Set<XCLoomLocalizedKeyFormatSlot>()
        var patchBundleObjectIds = Set<ObjectIdentifier>()
        var patchRootPaths: [String] = []
        var materializedBundles: [Bundle] = []
        var latestGen: UInt64 = 0
        var totalTombstones = 0

        patchRootPaths.reserveCapacity(layers.count)

        for layer in layers {
            let manifest = layer.manifest
            latestGen = max(latestGen, manifest.generation)
            patchRootPaths.append(layer.layerDir.standardizedFileURL.path)
            patchBundleObjectIds.formUnion(layer.bundleObjectIds)
            materializedBundles.append(contentsOf: layer.openedBundlesByRelDir.values)

            // Apply tombstones BEFORE updates within this layer (updated/deleted are disjoint in a
            // valid manifest, and applying tombstones first cancels prior-layer overrides cleanly).
            for tomb in manifest.deleted {
                totalTombstones += 1
                switch tomb.kind {
                case .imageAsset, .colorAsset:
                    assetBundles.removeValue(forKey: XCLoomAssetLookupKey(
                        sourceBundleId: tomb.sourceBundleId,
                        compiledName: tomb.compiledName,
                        kindTag: tomb.kind.assetKindTag
                    ))
                case .localizedStrings(let locale, let table, let format, let scope):
                    let tblLower = table.lowercased()
                    let locLower = xcloomNormalizeLocaleKey(locale)
                    switch scope {
                    case .table:
                        let scopeKey = XCLoomLocalizedScopeKey(
                            sourceBundleId: tomb.sourceBundleId,
                            tableLower: tblLower,
                            localeLower: locLower
                        )
                        if var fmtMap = localizedTableBundles[scopeKey] {
                            fmtMap.removeValue(forKey: format)
                            if fmtMap.isEmpty {
                                localizedTableBundles.removeValue(forKey: scopeKey)
                            } else {
                                localizedTableBundles[scopeKey] = fmtMap
                            }
                        }
                        localizedKeyBundles = localizedKeyBundles.filter { k, _ in
                            !(k.sourceBundleId == tomb.sourceBundleId
                                && k.tableLower == tblLower
                                && k.localeLower == locLower
                                && k.format == format)
                        }
                        tombstonedLocalizedKeys = tombstonedLocalizedKeys.filter { k in
                            !(k.sourceBundleId == tomb.sourceBundleId
                                && k.tableLower == tblLower
                                && k.localeLower == locLower
                                && k.format == format)
                        }
                    case .key:
                        let keySlot = XCLoomLocalizedKeyFormatSlot(
                            sourceBundleId: tomb.sourceBundleId,
                            tableLower: tblLower,
                            localeLower: locLower,
                            format: format,
                            key: tomb.compiledName
                        )
                        localizedKeyBundles.removeValue(forKey: keySlot)
                        tombstonedLocalizedKeys.insert(keySlot)
                    }
                }
            }

            for entry in manifest.updated {
                let relDir = bundleRelDir(forArtifactRel: entry.artifactRelPath, kind: entry.kind)
                guard let patchBundle = layer.openedBundlesByRelDir[relDir] else {
                    throw XCLoomResourcePatchValidationError(
                        .invalidSchema,
                        "missing opened Bundle for relative dir '\(relDir)'"
                    )
                }
                switch entry.kind {
                case .imageAsset, .colorAsset:
                    assetBundles[XCLoomAssetLookupKey(
                        sourceBundleId: entry.sourceBundleId,
                        compiledName: entry.compiledName,
                        kindTag: entry.kind.assetKindTag
                    )] = patchBundle
                case .localizedStrings(let locale, let table, let format, let scope):
                    let tblLower = table.lowercased()
                    let locLower = xcloomNormalizeLocaleKey(locale)
                    let bundleEntry = XCLoomLocalizedBundleEntry(bundle: patchBundle, exactLocale: locale)
                    switch scope {
                    case .table:
                        let scopeKey = XCLoomLocalizedScopeKey(
                            sourceBundleId: entry.sourceBundleId,
                            tableLower: tblLower,
                            localeLower: locLower
                        )
                        var fmtMap = localizedTableBundles[scopeKey] ?? [:]
                        fmtMap[format] = bundleEntry
                        localizedTableBundles[scopeKey] = fmtMap
                        // A newer table-scoped override supersedes older key-scoped overrides and
                        // key tombstones for the exact same `(bundle, table, locale, format)`.
                        localizedKeyBundles = localizedKeyBundles.filter { k, _ in
                            !(k.sourceBundleId == entry.sourceBundleId
                                && k.tableLower == tblLower
                                && k.localeLower == locLower
                                && k.format == format)
                        }
                        tombstonedLocalizedKeys = tombstonedLocalizedKeys.filter { k in
                            !(k.sourceBundleId == entry.sourceBundleId
                                && k.tableLower == tblLower
                                && k.localeLower == locLower
                                && k.format == format)
                        }
                    case .key:
                        let keySlot = XCLoomLocalizedKeyFormatSlot(
                            sourceBundleId: entry.sourceBundleId,
                            tableLower: tblLower,
                            localeLower: locLower,
                            format: format,
                            key: entry.compiledName
                        )
                        tombstonedLocalizedKeys.remove(keySlot)
                        localizedKeyBundles[keySlot] = bundleEntry
                    }
                }
            }
        }

        let hasAnyActiveOverride = !assetBundles.isEmpty
            || !localizedKeyBundles.isEmpty
            || !localizedTableBundles.isEmpty
        return XCLoomResourceRouterSnapshot(
            isActive: hasAnyActiveOverride,
            activeGeneration: latestGen,
            assetBundles: assetBundles,
            localizedKeyBundles: localizedKeyBundles,
            localizedTableBundles: localizedTableBundles,
            tombstonedLocalizedKeys: tombstonedLocalizedKeys,
            patchBundleObjectIds: patchBundleObjectIds,
            patchRootPaths: patchRootPaths,
            materializedBundles: materializedBundles,
            updatedAssetCount: assetBundles.count,
            updatedLocalizedCount: localizedKeyBundles.count + localizedTableBundles.count,
            tombstoneCount: totalTombstones
        )
    }

    // MARK: - Lookup Entrypoints (Zero `mutationLock` on Read Path)

    public func resolveAssetBundle(
        sourceBundleId: String,
        compiledName: String,
        kindTag: Int32
    ) -> Bundle? {
        let snap = snapshotLock.withLock { snapshot }
        return snap.resolveAsset(
            sourceBundleId: sourceBundleId,
            compiledName: compiledName,
            kindTag: kindTag
        )
    }

    public func resolveLocalizedBundle(
        sourceBundleId: String,
        table: String,
        locale: String,
        key: String
    ) -> Bundle? {
        let snap = snapshotLock.withLock { snapshot }
        guard snap.isActive else { return nil }
        let preferredLocales: [String]
        if !locale.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            preferredLocales = [locale]
        } else {
            preferredLocales = Bundle.main.preferredLocalizations + Locale.preferredLanguages
        }
        let candidates = snap.candidateLocalizedBundles(
            sourceBundleId: sourceBundleId,
            table: table,
            preferredLocales: preferredLocales,
            key: key
        )
        let effectiveTable: String? = table.isEmpty ? nil : table
        for (bundle, exactLocale) in candidates {
            if lookupInPatchBundle(bundle, exactLocale: exactLocale, table: effectiveTable, key: key) != nil {
                return bundle
            }
        }
        return nil
    }

    private func callOriginalLocalizedString(
        on bundle: Bundle,
        key: NSString,
        value: NSString?,
        table: NSString?
    ) -> NSString? {
        if let orig = snapshotLock.withLock({ origBundleLocalizedIMP }) {
            typealias OrigFn = @convention(c) (AnyObject, Selector, NSString?, NSString?, NSString?) -> Unmanaged<NSString>?
            let fn = unsafeBitCast(orig, to: OrigFn.self)
            let sel = NSSelectorFromString("localizedStringForKey:value:table:")
            return fn(bundle, sel, key, value, table)?.takeUnretainedValue()
        }
        return xcloomResourceWithReentrancyGuard {
            bundle.localizedString(forKey: key as String, value: value as String?, table: table as String?) as NSString
        }
    }

    /// Resolve the exact `<exactLocale>.lproj` sub-bundle inside `patchBundle` (case-insensitive
    /// exact normalized match ONLY — never prefix matching, because `localeFallbackChain` already
    /// orders `es-419` -> `es` and `en-GB` -> `en` explicitly).
    private func resolveLprojBundle(in patchBundle: Bundle, exactLocale: String) -> Bundle? {
        if let path = patchBundle.path(forResource: exactLocale, ofType: "lproj"),
           let lproj = Bundle(path: path) {
            return lproj
        }
        let targetNorm = xcloomNormalizeLocaleKey(exactLocale)
        for loc in patchBundle.localizations {
            if xcloomNormalizeLocaleKey(loc) == targetNorm,
               let path = patchBundle.path(forResource: loc, ofType: "lproj"),
               let lproj = Bundle(path: path) {
                return lproj
            }
        }
        return nil
    }

    private func lookupInPatchBundle(
        _ patchBundle: Bundle,
        exactLocale: String,
        table: String?,
        key: String
    ) -> NSString? {
        guard let lproj = resolveLprojBundle(in: patchBundle, exactLocale: exactLocale) else {
            return nil
        }
        let sentinel = "__XCLOOM_RES_ROUTER_MISS_SENTINEL_7F3E9C1A__" as NSString
        let tbl: NSString? = (table?.isEmpty == false) ? (table! as NSString) : nil
        guard let found = callOriginalLocalizedString(on: lproj, key: key as NSString, value: sentinel, table: tbl) else {
            return nil
        }
        if found.isEqual(to: sentinel as String) {
            return nil
        }
        return found
    }

    // MARK: - Re-Entrant, Nil-Safe ObjC IMP Hooks (Zero `method_exchangeImplementations`)

    public func installRuntimeHooksIfNeeded() {
        mutationLock.withLock {
            installRuntimeHooksLocked()
        }
    }

    private func installRuntimeHooksLocked() {
        guard !hooksInstalled else { return }
        hooksInstalled = true
        installBundleLocalizedHookLocked()
        installBundleLocalizedWithLocalizationsHookLocked()
        #if canImport(UIKit) && !os(watchOS)
        installUIKitHooksLocked()
        #endif
    }

    private func installBundleLocalizedHookLocked() {
        let sel = NSSelectorFromString("localizedStringForKey:value:table:")
        guard let method = class_getInstanceMethod(Bundle.self, sel) else { return }
        let orig = method_getImplementation(method)
        snapshotLock.withLock {
            origBundleLocalizedIMP = orig
        }
        typealias OrigFn = @convention(c) (AnyObject, Selector, NSString?, NSString?, NSString?) -> Unmanaged<NSString>?

        let block: @convention(block) (AnyObject, NSString?, NSString?, NSString?) -> NSString? = { obj, key, value, table in
            let origFn = unsafeBitCast(orig, to: OrigFn.self)
            guard let key = key else {
                return origFn(obj, sel, nil, value, table)?.takeUnretainedValue()
            }
            if xcloomResourceIsReentrant() {
                return origFn(obj, sel, key, value, table)?.takeUnretainedValue()
            }
            let snap = XCLoomResourceRouter.shared.snapshotLock.withLock {
                XCLoomResourceRouter.shared.snapshot
            }
            guard snap.isActive,
                  let bundle = obj as? Bundle,
                  !snap.isPatchBundle(bundle),
                  let bid = bundle.bundleIdentifier,
                  !bid.isEmpty else {
                return origFn(obj, sel, key, value, table)?.takeUnretainedValue()
            }
            return xcloomResourceWithReentrancyGuard {
                let rawTable = (table as String?) ?? ""
                let effectiveTable = rawTable.isEmpty ? "Localizable" : rawTable
                let keyStr = key as String
                var preferredLocales = bundle.preferredLocalizations
                if preferredLocales.isEmpty {
                    preferredLocales = Locale.preferredLanguages
                }
                let candidates = snap.candidateLocalizedBundles(
                    sourceBundleId: bid,
                    table: effectiveTable,
                    preferredLocales: preferredLocales,
                    key: keyStr
                )
                for (patchBundle, exactLocale) in candidates {
                    if let hit = XCLoomResourceRouter.shared.lookupInPatchBundle(
                        patchBundle,
                        exactLocale: exactLocale,
                        table: rawTable.isEmpty ? nil : rawTable,
                        key: keyStr
                    ) {
                        return hit
                    }
                }
                return origFn(obj, sel, key, value, table)?.takeUnretainedValue()
            }
        }
        let imp = imp_implementationWithBlock(unsafeBitCast(block, to: AnyObject.self))
        method_setImplementation(method, imp)
    }

    private func installBundleLocalizedWithLocalizationsHookLocked() {
        let sel = NSSelectorFromString("localizedStringForKey:value:table:localizations:")
        guard let method = class_getInstanceMethod(Bundle.self, sel) else { return }
        let orig = method_getImplementation(method)
        typealias OrigFn = @convention(c) (AnyObject, Selector, NSString?, NSString?, NSString?, NSArray?) -> Unmanaged<NSString>?

        let block: @convention(block) (AnyObject, NSString?, NSString?, NSString?, NSArray?) -> NSString? = { obj, key, value, table, localizations in
            let origFn = unsafeBitCast(orig, to: OrigFn.self)
            guard let key = key else {
                return origFn(obj, sel, nil, value, table, localizations)?.takeUnretainedValue()
            }
            if xcloomResourceIsReentrant() {
                return origFn(obj, sel, key, value, table, localizations)?.takeUnretainedValue()
            }
            let snap = XCLoomResourceRouter.shared.snapshotLock.withLock {
                XCLoomResourceRouter.shared.snapshot
            }
            guard snap.isActive,
                  let bundle = obj as? Bundle,
                  !snap.isPatchBundle(bundle),
                  let bid = bundle.bundleIdentifier,
                  !bid.isEmpty else {
                return origFn(obj, sel, key, value, table, localizations)?.takeUnretainedValue()
            }
            return xcloomResourceWithReentrancyGuard {
                let rawTable = (table as String?) ?? ""
                let effectiveTable = rawTable.isEmpty ? "Localizable" : rawTable
                let keyStr = key as String
                let explicitLocales = (localizations as? [String])?.filter { !$0.isEmpty } ?? []
                let preferredLocales: [String]
                if !explicitLocales.isEmpty {
                    preferredLocales = explicitLocales
                } else if !bundle.preferredLocalizations.isEmpty {
                    preferredLocales = bundle.preferredLocalizations
                } else {
                    preferredLocales = Locale.preferredLanguages
                }
                let candidates = snap.candidateLocalizedBundles(
                    sourceBundleId: bid,
                    table: effectiveTable,
                    preferredLocales: preferredLocales,
                    key: keyStr
                )
                for (patchBundle, exactLocale) in candidates {
                    if let hit = XCLoomResourceRouter.shared.lookupInPatchBundle(
                        patchBundle,
                        exactLocale: exactLocale,
                        table: rawTable.isEmpty ? nil : rawTable,
                        key: keyStr
                    ) {
                        return hit
                    }
                }
                return origFn(obj, sel, key, value, table, localizations)?.takeUnretainedValue()
            }
        }
        let imp = imp_implementationWithBlock(unsafeBitCast(block, to: AnyObject.self))
        method_setImplementation(method, imp)
    }

    #if canImport(UIKit) && !os(watchOS)
    private func installUIKitHooksLocked() {
        if let imgMeta = object_getClass(UIImage.self) {
            let selTraits = NSSelectorFromString("imageNamed:inBundle:compatibleWithTraitCollection:")
            if let method = class_getInstanceMethod(imgMeta, selTraits) {
                let orig = method_getImplementation(method)
                typealias OrigFn = @convention(c) (AnyObject, Selector, NSString?, Bundle?, UITraitCollection?) -> Unmanaged<UIImage>?
                let block: @convention(block) (AnyObject, NSString?, Bundle?, UITraitCollection?) -> UIImage? = { obj, name, bundle, traits in
                    let origFn = unsafeBitCast(orig, to: OrigFn.self)
                    guard let name = name else {
                        return origFn(obj, selTraits, nil, bundle, traits)?.takeUnretainedValue()
                    }
                    if xcloomResourceIsReentrant() {
                        return origFn(obj, selTraits, name, bundle, traits)?.takeUnretainedValue()
                    }
                    let snap = XCLoomResourceRouter.shared.snapshotLock.withLock {
                        XCLoomResourceRouter.shared.snapshot
                    }
                    guard snap.isActive, !snap.isPatchBundle(bundle) else {
                        return origFn(obj, selTraits, name, bundle, traits)?.takeUnretainedValue()
                    }
                    let effectiveBid: String? = (bundle == nil) ? Bundle.main.bundleIdentifier : bundle?.bundleIdentifier
                    guard let bid = effectiveBid,
                          !bid.isEmpty,
                          let patchBundle = snap.resolveAsset(
                              sourceBundleId: bid,
                              compiledName: name as String,
                              kindTag: 1
                          ) else {
                        return origFn(obj, selTraits, name, bundle, traits)?.takeUnretainedValue()
                    }
                    return xcloomResourceWithReentrancyGuard {
                        if let img = origFn(obj, selTraits, name, patchBundle, traits)?.takeUnretainedValue() {
                            return img
                        }
                        return origFn(obj, selTraits, name, bundle, traits)?.takeUnretainedValue()
                    }
                }
                method_setImplementation(method, imp_implementationWithBlock(unsafeBitCast(block, to: AnyObject.self)))
            }

            let selConfig = NSSelectorFromString("imageNamed:inBundle:withConfiguration:")
            if let method = class_getInstanceMethod(imgMeta, selConfig) {
                let orig = method_getImplementation(method)
                typealias OrigFn = @convention(c) (AnyObject, Selector, NSString?, Bundle?, AnyObject?) -> Unmanaged<UIImage>?
                let block: @convention(block) (AnyObject, NSString?, Bundle?, AnyObject?) -> UIImage? = { obj, name, bundle, config in
                    let origFn = unsafeBitCast(orig, to: OrigFn.self)
                    guard let name = name else {
                        return origFn(obj, selConfig, nil, bundle, config)?.takeUnretainedValue()
                    }
                    if xcloomResourceIsReentrant() {
                        return origFn(obj, selConfig, name, bundle, config)?.takeUnretainedValue()
                    }
                    let snap = XCLoomResourceRouter.shared.snapshotLock.withLock {
                        XCLoomResourceRouter.shared.snapshot
                    }
                    guard snap.isActive, !snap.isPatchBundle(bundle) else {
                        return origFn(obj, selConfig, name, bundle, config)?.takeUnretainedValue()
                    }
                    let effectiveBid: String? = (bundle == nil) ? Bundle.main.bundleIdentifier : bundle?.bundleIdentifier
                    guard let bid = effectiveBid,
                          !bid.isEmpty,
                          let patchBundle = snap.resolveAsset(
                              sourceBundleId: bid,
                              compiledName: name as String,
                              kindTag: 1
                          ) else {
                        return origFn(obj, selConfig, name, bundle, config)?.takeUnretainedValue()
                    }
                    return xcloomResourceWithReentrancyGuard {
                        if let img = origFn(obj, selConfig, name, patchBundle, config)?.takeUnretainedValue() {
                            return img
                        }
                        return origFn(obj, selConfig, name, bundle, config)?.takeUnretainedValue()
                    }
                }
                method_setImplementation(method, imp_implementationWithBlock(unsafeBitCast(block, to: AnyObject.self)))
            }
        }

        if let colorMeta = object_getClass(UIColor.self) {
            let selColor = NSSelectorFromString("colorNamed:inBundle:compatibleWithTraitCollection:")
            if let method = class_getInstanceMethod(colorMeta, selColor) {
                let orig = method_getImplementation(method)
                typealias OrigFn = @convention(c) (AnyObject, Selector, NSString?, Bundle?, UITraitCollection?) -> Unmanaged<UIColor>?
                let block: @convention(block) (AnyObject, NSString?, Bundle?, UITraitCollection?) -> UIColor? = { obj, name, bundle, traits in
                    let origFn = unsafeBitCast(orig, to: OrigFn.self)
                    guard let name = name else {
                        return origFn(obj, selColor, nil, bundle, traits)?.takeUnretainedValue()
                    }
                    if xcloomResourceIsReentrant() {
                        return origFn(obj, selColor, name, bundle, traits)?.takeUnretainedValue()
                    }
                    let snap = XCLoomResourceRouter.shared.snapshotLock.withLock {
                        XCLoomResourceRouter.shared.snapshot
                    }
                    guard snap.isActive, !snap.isPatchBundle(bundle) else {
                        return origFn(obj, selColor, name, bundle, traits)?.takeUnretainedValue()
                    }
                    let effectiveBid: String? = (bundle == nil) ? Bundle.main.bundleIdentifier : bundle?.bundleIdentifier
                    guard let bid = effectiveBid,
                          !bid.isEmpty,
                          let patchBundle = snap.resolveAsset(
                              sourceBundleId: bid,
                              compiledName: name as String,
                              kindTag: 2
                          ) else {
                        return origFn(obj, selColor, name, bundle, traits)?.takeUnretainedValue()
                    }
                    return xcloomResourceWithReentrancyGuard {
                        if let color = origFn(obj, selColor, name, patchBundle, traits)?.takeUnretainedValue() {
                            return color
                        }
                        return origFn(obj, selColor, name, bundle, traits)?.takeUnretainedValue()
                    }
                }
                method_setImplementation(method, imp_implementationWithBlock(unsafeBitCast(block, to: AnyObject.self)))
            }
        }
    }
    #endif

    // MARK: - Single-Pass Live UI Invalidation

    public func invalidateLiveUI() {
        let hook = configLock.withLock { _onDidApplyResources }
        let work: @Sendable () -> Void = {
            // When `XCLoomHotAgent` registers `onDidApplyResources`, it performs the single
            // SwiftUI/UIKit window invalidation pass and posts `XCLoomDidHotReloadResources`.
            if let hook = hook {
                hook()
                return
            }
            let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
            typealias InvalidateReplaceableFn = @convention(c) () -> Int32
            typealias InvalidateHostingFn = @convention(c) (UnsafeMutableRawPointer, Int32) -> Int32
            if let sym = dlsym(rtldDefault, "xcloom_swiftui_invalidate_replaceable_views") {
                _ = unsafeBitCast(sym, to: InvalidateReplaceableFn.self)()
            }
            #if canImport(UIKit) && !os(watchOS)
            let invHosting: InvalidateHostingFn? = dlsym(rtldDefault, "xcloom_swiftui_invalidate_hosting_view")
                .map { unsafeBitCast($0, to: InvalidateHostingFn.self) }
            MainActor.assumeIsolated {
                var seen = Set<ObjectIdentifier>()
                @MainActor func walk(_ view: UIView, depth: Int) {
                    guard depth <= 64, seen.insert(ObjectIdentifier(view)).inserted else { return }
                    let clsName = NSStringFromClass(type(of: view))
                    if let fn = invHosting,
                       (clsName.hasPrefix("_TtGC7SwiftUI14_UIHostingView")
                        || clsName.hasPrefix("_TtC7SwiftUI14_UIHostingView")
                        || clsName.hasPrefix("SwiftUI._UIHostingView")) {
                        _ = fn(Unmanaged.passUnretained(view).toOpaque(), 1)
                    }
                    view.setNeedsLayout()
                    view.setNeedsDisplay()
                    for sub in view.subviews {
                        walk(sub, depth: depth + 1)
                    }
                }
                for scene in UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }) {
                    for win in scene.windows {
                        walk(win, depth: 0)
                        win.layoutIfNeeded()
                    }
                }
            }
            #endif
        }
        if Thread.isMainThread {
            work()
        } else {
            DispatchQueue.main.async(execute: work)
        }
    }
}

// MARK: - C-ABI Exports Matching `B2` (`crates/xcloom-direct/src/direct_macos/resource_hot/`)

@_cdecl("xcloom_resource_router_resolve_bundle")
public func xcloom_resource_router_resolve_bundle(
    _ sourceBundleID: UnsafePointer<CChar>?,
    _ compiledName: UnsafePointer<CChar>?,
    _ kindTag: Int32
) -> UnsafeMutableRawPointer? {
    guard let bidPtr = sourceBundleID, let namePtr = compiledName else { return nil }
    let bid = String(cString: bidPtr)
    let name = String(cString: namePtr)
    guard !bid.isEmpty, !name.isEmpty,
          let bundle = XCLoomResourceRouter.shared.resolveAssetBundle(
              sourceBundleId: bid,
              compiledName: name,
              kindTag: kindTag
          ) else {
        return nil
    }
    return Unmanaged.passRetained(bundle).toOpaque()
}

@_cdecl("xcloom_resource_router_resolve_localized_bundle")
public func xcloom_resource_router_resolve_localized_bundle(
    _ sourceBundleID: UnsafePointer<CChar>?,
    _ table: UnsafePointer<CChar>?,
    _ locale: UnsafePointer<CChar>?,
    _ key: UnsafePointer<CChar>?
) -> UnsafeMutableRawPointer? {
    guard let bidPtr = sourceBundleID, let keyPtr = key else { return nil }
    let bid = String(cString: bidPtr)
    let tbl = table.map { String(cString: $0) } ?? ""
    let loc = locale.map { String(cString: $0) } ?? ""
    let keyStr = String(cString: keyPtr)
    guard !bid.isEmpty, !keyStr.isEmpty,
          let bundle = XCLoomResourceRouter.shared.resolveLocalizedBundle(
              sourceBundleId: bid,
              table: tbl.isEmpty ? "Localizable" : tbl,
              locale: loc,
              key: keyStr
          ) else {
        return nil
    }
    return Unmanaged.passRetained(bundle).toOpaque()
}
#endif
