// MARK: - In-Process Crash Recorder Bridge, Dual Heartbeat & MetricKit Subscriber
//
// Concatenated into `XCLOOM_HOT_KERNEL_SWIFT` (inside `#if DEBUG`). Resolves C symbols from
// `xcloom_crash_recorder.c` via `dlsym(RTLD_DEFAULT, ...)` once at startup so standalone Swift
// typecheck builds compile cleanly while linked `.dylib` builds execute pure-C async-signal-safe
// handlers with zero runtime allocations on the hot path.

private final class XCLoomCrashCBridge: @unchecked Sendable {
    typealias InstallFn = @convention(c) (
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?
    ) -> Int32
    typealias AppendLogFn = @convention(c) (UInt16, UnsafePointer<CChar>?, Int) -> Void
    typealias SetU32Fn = @convention(c) (UInt32) -> Void
    typealias VoidFn = @convention(c) () -> Void
    typealias Int32Fn = @convention(c) () -> Int32
    typealias SetPatchStateFn = @convention(c) (UInt64, UInt32, UInt32) -> Void
    typealias RecordExcFn = @convention(c) (
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        UnsafePointer<UInt64>?,
        UInt32
    ) -> Void
    typealias SerializeJsonFn = @convention(c) (UnsafeMutablePointer<CChar>?, Int) -> Int32

    static let shared = XCLoomCrashCBridge()

    let install: InstallFn?
    let appendLog: AppendLogFn?
    let setLifecycle: SetU32Fn?
    let setLaunchedInBackground: SetU32Fn?
    let heartbeatTick: VoidFn?
    let aliveTick: VoidFn?
    let recordMemoryWarning: VoidFn?
    let setPatchState: SetPatchStateFn?
    let recordNSException: RecordExcFn?
    let clearPrevious: VoidFn?
    let isDebuggerAttached: Int32Fn?
    let serializePrevJson: SerializeJsonFn?
    let serializeCurrentSentinelJson: SerializeJsonFn?

    private init() {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        func sym<T>(_ name: String, as type: T.Type) -> T? {
            guard let ptr = dlsym(rtldDefault, name) else { return nil }
            return unsafeBitCast(ptr, to: T.self)
        }
        self.install = sym("xcloom_crash_install", as: InstallFn.self)
        self.appendLog = sym("xcloom_flight_log_append", as: AppendLogFn.self)
        self.setLifecycle = sym("xcloom_crash_set_lifecycle", as: SetU32Fn.self)
        self.setLaunchedInBackground = sym("xcloom_crash_set_launched_in_background", as: SetU32Fn.self)
        self.heartbeatTick = sym("xcloom_crash_heartbeat_tick", as: VoidFn.self)
        self.aliveTick = sym("xcloom_crash_alive_tick", as: VoidFn.self)
        self.recordMemoryWarning = sym("xcloom_crash_record_memory_warning", as: VoidFn.self)
        self.setPatchState = sym("xcloom_crash_set_patch_state", as: SetPatchStateFn.self)
        self.recordNSException = sym("xcloom_crash_record_nsexception", as: RecordExcFn.self)
        self.clearPrevious = sym("xcloom_crash_clear_previous", as: VoidFn.self)
        self.isDebuggerAttached = sym("xcloom_crash_is_debugger_attached", as: Int32Fn.self)
        self.serializePrevJson = sym("xcloom_crash_serialize_prev_json", as: SerializeJsonFn.self)
        self.serializeCurrentSentinelJson = sym(
            "xcloom_crash_serialize_current_sentinel_json",
            as: SerializeJsonFn.self
        )
    }

    var isAvailable: Bool { install != nil }
}

nonisolated(unsafe) private var xcloomPrevUncaughtExceptionHandler: (@convention(c) (NSException) -> Void)? = nil
nonisolated(unsafe) private var xcloomUncaughtHandlerInstalled: Bool = false

private func xcloomUncaughtExceptionTrampoline(_ exception: NSException) {
    let name = exception.name.rawValue
    let reason = exception.reason ?? ""
    let rawAddrs: [UInt64] = exception.callStackReturnAddresses.map { $0.uint64Value }
    if let recordFn = XCLoomCrashCBridge.shared.recordNSException {
        name.withCString { namePtr in
            reason.withCString { reasonPtr in
                rawAddrs.withUnsafeBufferPointer { buf in
                    recordFn(namePtr, reasonPtr, buf.baseAddress, UInt32(min(buf.count, 128)))
                }
            }
        }
    }
    if let prev = xcloomPrevUncaughtExceptionHandler {
        prev(exception)
    }
}

/// Manages the in-process C crash recorder, `64 KiB` seqlock mmap flight ring, active-only dual
/// 1s heartbeat timers (`last_main_heartbeat_ms` + `last_alive_ms`), previous-session harvesting,
/// durable outbox queueing, and optional iOS MetricKit diagnostic forwarding.
public final class XCLoomCrashRecorder: @unchecked Sendable {
    public static let shared = XCLoomCrashRecorder()

    private static let maxCrashReportBytes = 192 * 1024
    private static let lifecycleLaunching: UInt32 = 0
    private static let lifecycleActive: UInt32 = 1
    private static let lifecycleInactive: UInt32 = 2
    private static let lifecycleBackground: UInt32 = 3
    private static let lifecycleTerminated: UInt32 = 4

    private let lock = NSLock()
    private var installed = false
    private var processEpoch = ""
    private var installId = ""
    private var baselineUuid = ""
    private var bundleBuildId: String? = nil
    private var harvestedPrevSnapshot: [String: Any]? = nil
    private var prevHarvestPermanentlyUnusable = false
    private var cachedPreviousSessionFacts: [String: Any]? = nil
    private var lastQueuedPath: String? = nil
    private var metricKitSeq: UInt32 = 0

    private let aliveQueue = DispatchQueue(label: "dev.xcloom.crash.alive", qos: .utility)
    private var mainHeartbeatTimer: DispatchSourceTimer? = nil
    private var aliveTimer: DispatchSourceTimer? = nil
    private var timersRunning = false
    #if canImport(UIKit) && !os(watchOS)
    private var observers: [NSObjectProtocol] = []
    #endif
    #if canImport(MetricKit) && os(iOS)
    private var metricKitSubscriber: NSObject? = nil
    #endif

    private init() {}

    public var isAvailable: Bool {
        XCLoomCrashCBridge.shared.isAvailable
    }

    public var previousSessionFacts: [String: Any]? {
        lock.withLock { cachedPreviousSessionFacts }
    }

    public var lastQueuedCrashReportPath: String? {
        lock.withLock { lastQueuedPath }
    }

    static func resolveStateDirURL() -> URL {
        let env = ProcessInfo.processInfo.environment
        if let raw = (env["XCLOOM_CRASH_STATE_DIR"] ?? env["SIMCTL_CHILD_XCLOOM_CRASH_STATE_DIR"])?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty {
            return URL(fileURLWithPath: raw, isDirectory: true)
        }
        return XCLoomHotPatchChainStore.shared.rootDirURL.appendingPathComponent("crash", isDirectory: true)
    }

    private static func resolveBundleContainer() -> String {
        let env = ProcessInfo.processInfo.environment
        if let raw = env["XCLOOM_TEST_BUNDLE_CONTAINER"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty {
            return raw
        }
        #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        return Bundle.main.bundleURL.deletingLastPathComponent().path
        #else
        return Bundle.main.bundlePath
        #endif
    }

    private static func truncateUtf8Bytes(_ s: String, maxBytes: Int) -> String {
        guard maxBytes > 0, s.utf8.count > maxBytes else { return maxBytes > 0 ? s : "" }
        var used = 0
        var end = s.unicodeScalars.startIndex
        for scalar in s.unicodeScalars {
            let n = scalar.utf8.count
            if used + n > maxBytes {
                break
            }
            used += n
            end = s.unicodeScalars.index(after: end)
        }
        return String(s.unicodeScalars[..<end])
    }

    private static func resolveOsVersionString() -> String {
        let env = ProcessInfo.processInfo.environment
        if let raw = env["XCLOOM_TEST_OS_VERSION"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty {
            return truncateUtf8Bytes(raw, maxBytes: 63)
        }
        let v = ProcessInfo.processInfo.operatingSystemVersion
        #if os(iOS)
        let prefix = "iOS"
        #elseif os(macOS)
        let prefix = "macOS"
        #elseif os(tvOS)
        let prefix = "tvOS"
        #elseif os(visionOS)
        let prefix = "visionOS"
        #else
        let prefix = "Darwin"
        #endif
        return truncateUtf8Bytes("\(prefix) \(v.majorVersion).\(v.minorVersion).\(v.patchVersion)", maxBytes: 63)
    }

    private static func resolveDeviceModelString() -> String {
        var sys = utsname()
        uname(&sys)
        let raw = withUnsafePointer(to: &sys.machine) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) {
                String(cString: $0)
            }
        }
        return raw.isEmpty ? "unknown" : truncateUtf8Bytes(raw, maxBytes: 63)
    }

    /// Step 1 of cold launch (MUST run BEFORE 3-strike check and hot-patch chain replay):
    /// installs signal & `NSException` handlers, maps the `64 KiB` flight ring and sentinel,
    /// rotates `.prev` artifacts, and harvests any previous-launch snapshot into memory.
    public func installAndHarvestPreviousSession(
        processEpoch: String,
        installId: String,
        baselineUuid: String,
        bundleBuildId: String?
    ) {
        let shouldInstall: Bool = lock.withLock {
            if installed { return false }
            installed = true
            self.processEpoch = processEpoch
            self.installId = installId
            self.baselineUuid = baselineUuid
            self.bundleBuildId = bundleBuildId
            return true
        }
        guard shouldInstall else { return }

        guard let installFn = XCLoomCrashCBridge.shared.install else {
            return
        }

        let dirURL = Self.resolveStateDirURL()
        try? FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)
        var mutableDir = dirURL
        var dirValues = URLResourceValues()
        dirValues.isExcludedFromBackup = true
        try? mutableDir.setResourceValues(dirValues)
        #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        try? FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
            ofItemAtPath: dirURL.path
        )
        #endif

        let container = Self.resolveBundleContainer()
        let osVersion = Self.resolveOsVersionString()
        let deviceModel = Self.resolveDeviceModelString()
        let buildIdStr = bundleBuildId ?? ""

        let rc: Int32 = dirURL.path.withCString { dirPtr in
            processEpoch.withCString { epochPtr in
                installId.withCString { instPtr in
                    baselineUuid.withCString { basePtr in
                        buildIdStr.withCString { bidPtr in
                            container.withCString { contPtr in
                                osVersion.withCString { osPtr in
                                    deviceModel.withCString { modelPtr in
                                        installFn(
                                            dirPtr,
                                            epochPtr,
                                            instPtr,
                                            basePtr,
                                            bidPtr,
                                            contPtr,
                                            osPtr,
                                            modelPtr
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        guard rc == 0 else { return }

        installUncaughtExceptionHandlerIfNeeded()
        harvestPreviousSnapshotFromC()
        appendKernelLog("launch baseline=\(baselineUuid) epoch=\(processEpoch)")
        installLifecycleObserversAndTimers()
        installMetricKitSubscriberIfAvailable()
    }

    private func installUncaughtExceptionHandlerIfNeeded() {
        let testExit = ProcessInfo.processInfo.environment["XCLOOM_CRASH_TEST_EXIT"] == "1"
        if !testExit, let dbgFn = XCLoomCrashCBridge.shared.isDebuggerAttached, dbgFn() != 0 {
            return
        }
        lock.withLock {
            if xcloomUncaughtHandlerInstalled { return }
            xcloomUncaughtHandlerInstalled = true
            xcloomPrevUncaughtExceptionHandler = NSGetUncaughtExceptionHandler()
            NSSetUncaughtExceptionHandler(xcloomUncaughtExceptionTrampoline)
        }
    }

    private func harvestPreviousSnapshotFromC() {
        guard let serFn = XCLoomCrashCBridge.shared.serializePrevJson else { return }
        // Escalate capacity on `-2` (buffer overflow under heavy JSON escaping) so a full ring
        // with control/ANSI escapes is never lost; `encodeBoundedCrashPayload` trims to <= 192 KiB.
        let caps = [256 * 1024, 512 * 1024, 1024 * 1024, 2 * 1024 * 1024]
        var serializedData: Data? = nil
        var overflowedAll = false
        for cap in caps {
            var buf = [CChar](repeating: 0, count: cap)
            let n = buf.withUnsafeMutableBufferPointer { ptr in
                serFn(ptr.baseAddress, cap)
            }
            if n > 0 {
                serializedData = buf.withUnsafeBytes { raw in
                    Data(bytes: raw.baseAddress!, count: Int(n))
                }
                overflowedAll = false
                break
            } else if n == -2 {
                overflowedAll = true
                continue
            } else {
                // `0` = no `.prev` files; `-1` = unavailable. Nothing to wedge.
                return
            }
        }
        guard let data = serializedData else {
            if overflowedAll {
                lock.withLock { prevHarvestPermanentlyUnusable = true }
            }
            return
        }
        guard let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            lock.withLock { prevHarvestPermanentlyUnusable = true }
            return
        }
        lock.withLock {
            harvestedPrevSnapshot = parsed
            prevHarvestPermanentlyUnusable = false
            if let prevSess = parsed["previous_session"] as? [String: Any] {
                cachedPreviousSessionFacts = prevSess
            }
        }
    }

    private func currentSessionFactsFromC() -> [String: Any]? {
        guard let serFn = XCLoomCrashCBridge.shared.serializeCurrentSentinelJson else { return nil }
        let cap = 4096
        var buf = [CChar](repeating: 0, count: cap)
        let n = buf.withUnsafeMutableBufferPointer { ptr in
            serFn(ptr.baseAddress, cap)
        }
        guard n > 0 else { return nil }
        let data = buf.withUnsafeBytes { raw in
            Data(bytes: raw.baseAddress!, count: Int(n))
        }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    /// Step 2 of cold launch (called right after `beginColdLaunchReplay` determines 3-strike state
    /// and BEFORE replaying patch dylibs): decides whether the previous run merits a `crash_report`,
    /// writes it atomically to `outbox/` (strictly `<= 192 KiB`), and ONLY then clears `.prev`.
    @discardableResult
    public func finalizeAndQueuePendingCrashIfNeeded(
        consecutiveLaunchCrashes: Int,
        rolledBack: Bool
    ) -> String? {
        let (snapshotOpt, unusable): ([String: Any]?, Bool) = lock.withLock {
            let s = harvestedPrevSnapshot
            let u = prevHarvestPermanentlyUnusable
            harvestedPrevSnapshot = nil
            prevHarvestPermanentlyUnusable = false
            return (s, u)
        }
        guard let snapshot = snapshotOpt else {
            if unusable {
                // Permanently unparseable/oversized `.prev` must be cleared so it cannot wedge
                // every future launch's crash rotation forever.
                XCLoomCrashCBridge.shared.clearPrevious?()
            }
            return nil
        }

        let hasCrash = (snapshot["has_crash"] as? Bool) == true
        let crashDict = snapshot["crash"] as? [String: Any]
        var prevSession = snapshot["previous_session"] as? [String: Any]

        // Fallback SessionFacts if `pending_crash.bin.prev` survived without `session_sentinel.bin.prev`.
        if prevSession == nil, let c = crashDict {
            var synth: [String: Any] = [
                "process_epoch": (c["process_epoch"] as? String) ?? "unknown-prev",
                "lifecycle": "active",
                "clean_exit": false,
                "debugger_attached": false,
                "launched_in_background": false,
                "baseline_uuid": (c["baseline_uuid"] as? String) ?? baselineUuid,
                "bundle_container": (c["bundle_container"] as? String) ?? Self.resolveBundleContainer(),
                "os_version": (c["os_version"] as? String) ?? Self.resolveOsVersionString(),
                "boottime_sec": UInt64(0),
                "launched_at_ms": (c["crash_ts_ms"] as? UInt64) ?? UInt64(0),
                "applied_gen": (c["applied_gen"] as? UInt64) ?? UInt64(0),
            ]
            if let bid = c["bundle_build_id"] as? String, !bid.isEmpty {
                synth["bundle_build_id"] = bid
            }
            prevSession = synth
        }

        guard let prev = prevSession else {
            XCLoomCrashCBridge.shared.clearPrevious?()
            return nil
        }

        let prevClean = (prev["clean_exit"] as? Bool) == true
        let prevDbg = (prev["debugger_attached"] as? Bool) == true
        let prevLifecycle = (prev["lifecycle"] as? String) ?? "launching"
        let prevLaunchedBg = (prev["launched_in_background"] as? Bool) == true

        let shouldReportForegroundKill =
            !prevClean
            && !prevDbg
            && (prevLifecycle == "active" || (prevLifecycle == "launching" && !prevLaunchedBg))

        guard hasCrash || shouldReportForegroundKill else {
            XCLoomCrashCBridge.shared.clearPrevious?()
            return nil
        }

        guard let currentSession = currentSessionFactsFromC() else {
            return nil
        }

        let prevEpoch = ((crashDict?["process_epoch"] as? String)
            ?? (prev["process_epoch"] as? String)
            ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let curEpoch = (currentSession["process_epoch"] as? String) ?? processEpoch
        guard !prevEpoch.isEmpty, prevEpoch != curEpoch else {
            XCLoomCrashCBridge.shared.clearPrevious?()
            return nil
        }

        let crashSeq: UInt64 = {
            if let n = crashDict?["crash_seq"] as? UInt64, n > 0 { return n }
            if let n = crashDict?["crash_seq"] as? Int, n > 0 { return UInt64(n) }
            return 1
        }()
        let crashId = "\(prevEpoch)-\(crashSeq)"
        let resolvedInstallId = (crashDict?["install_id"] as? String)
            ?? (snapshot["prev_install_id"] as? String)
            ?? installId
        let replayInProgress = (crashDict?["replay_in_progress"] as? Bool)
            ?? (snapshot["prev_replay_in_progress"] as? Bool)
            ?? false

        var payload: [String: Any] = [
            "kind": "crash_report",
            "schema_version": 1,
            "crash_id": crashId,
            "source": "recorder",
            "install_id": resolvedInstallId.isEmpty ? installId : resolvedInstallId,
            "previous_session": prev,
            "current_session": currentSession,
            "replay_in_progress": replayInProgress,
            "consecutive_launch_crashes": max(0, consecutiveLaunchCrashes),
            "rolled_back": rolledBack,
            "crash_info_messages": (crashDict?["crash_info_messages"] as? [String]) ?? [],
            "frames": crashDict?["frames"] ?? [],
            "images": crashDict?["images"] ?? [],
            "truncated": (crashDict?["truncated"] as? Bool) == true,
        ]
        if let term = crashDict?["termination"] {
            payload["termination"] = term
        }
        if let regs = crashDict?["registers"] {
            payload["registers"] = regs
        }
        if let ring = snapshot["ring"] as? [String: Any] {
            payload["ring"] = ring
        }
        if let tail = crashDict?["stdio_tail"] as? String, !tail.isEmpty {
            payload["stdio_tail"] = Self.truncateUtf8Bytes(tail, maxBytes: 8192)
        }

        guard let encoded = encodeBoundedCrashPayload(payload) else {
            // Permanent encoding failure: clear `.prev` so future crashes are not wedged.
            XCLoomCrashCBridge.shared.clearPrevious?()
            return nil
        }

        let outPath = writeCrashArtifactToOutbox(data: encoded, crashId: crashId)
        if outPath != nil {
            XCLoomCrashCBridge.shared.clearPrevious?()
            lock.withLock {
                lastQueuedPath = outPath
            }
        }
        return outPath
    }

    private func encodeBoundedCrashPayload(_ initial: [String: Any]) -> Data? {
        var payload = initial
        guard var data = xcSafeJSONData(payload, options: [.sortedKeys]) else {
            return nil
        }
        // Enforce host's strict `MAX_CRASH_REPORT_BYTES` (192 KiB) by dropping oldest ring entries
        // first and setting `truncated = true`, so a valid crash report is never rejected for size.
        while data.count > Self.maxCrashReportBytes {
            payload["truncated"] = true
            if var ring = payload["ring"] as? [String: Any],
               var records = ring["records"] as? [[String: Any]],
               !records.isEmpty {
                let dropCount = max(1, records.count / 2)
                records.removeFirst(dropCount)
                let prevDropped = (ring["dropped"] as? UInt64)
                    ?? UInt64((ring["dropped"] as? Int) ?? 0)
                ring["dropped"] = prevDropped + UInt64(dropCount)
                ring["records"] = records
                payload["ring"] = ring
            } else if payload["stdio_tail"] != nil {
                payload.removeValue(forKey: "stdio_tail")
            } else if var msgs = payload["crash_info_messages"] as? [String], !msgs.isEmpty {
                let dropCount = max(1, msgs.count / 2)
                msgs.removeLast(dropCount)
                payload["crash_info_messages"] = msgs
            } else if var imgs = payload["images"] as? [[String: Any]], !imgs.isEmpty {
                let dropCount = max(1, imgs.count / 2)
                imgs.removeLast(dropCount)
                payload["images"] = imgs
            } else {
                break
            }
            guard let next = xcSafeJSONData(payload, options: [.sortedKeys]) else {
                return nil
            }
            data = next
        }
        return data.count <= Self.maxCrashReportBytes ? data : nil
    }

    private func writeCrashArtifactToOutbox(data: Data, crashId: String) -> String? {
        let outDir = XCLoomBranchesPaths.outboxDirURL
        do {
            try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
            let safeId = crashId.replacingOccurrences(of: "/", with: "_")
            let fileURL = outDir.appendingPathComponent("crash_\(safeId).json", isDirectory: false)
            #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
            try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            #else
            try data.write(to: fileURL, options: [.atomic])
            #endif
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
            Self.pruneOldCrashOutboxFiles(in: outDir, keep: 16)
            return fileURL.path
        } catch {
            return nil
        }
    }

    private static func pruneOldCrashOutboxFiles(in outDir: URL, keep: Int) {
        guard let files = try? FileManager.default.contentsOfDirectory(
            at: outDir,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return }
        let crashes = files.filter {
            $0.lastPathComponent.hasPrefix("crash_") && $0.pathExtension == "json"
        }
        guard crashes.count > keep else { return }
        let sorted = crashes.sorted { a, b in
            let da = (try? a.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            let db = (try? b.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            return da > db
        }
        for stale in sorted.dropFirst(keep) {
            try? FileManager.default.removeItem(at: stale)
        }
    }

    public func appendKernelLog(_ text: String) {
        guard let fn = XCLoomCrashCBridge.shared.appendLog, !text.isEmpty else { return }
        text.withCString { ptr in
            fn(0, ptr, strlen(ptr))
        }
    }

    public func appendBreadcrumb(_ text: String) {
        guard let fn = XCLoomCrashCBridge.shared.appendLog, !text.isEmpty else { return }
        text.withCString { ptr in
            fn(3, ptr, strlen(ptr))
        }
    }

    public func updatePatchState(appliedGen: UInt64, replayInProgress: Bool, consecutiveCrashes: Int) {
        XCLoomCrashCBridge.shared.setPatchState?(
            appliedGen,
            replayInProgress ? 1 : 0,
            UInt32(max(0, consecutiveCrashes))
        )
    }

    private func setTimersActive(_ active: Bool) {
        lock.withLock {
            guard let mainT = mainHeartbeatTimer, let aliveT = aliveTimer else { return }
            if active && !timersRunning {
                timersRunning = true
                mainT.resume()
                aliveT.resume()
            } else if !active && timersRunning {
                timersRunning = false
                mainT.suspend()
                aliveT.suspend()
            }
        }
    }

    private func installLifecycleObserversAndTimers() {
        let mainT = DispatchSource.makeTimerSource(queue: .main)
        mainT.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(250))
        mainT.setEventHandler {
            XCLoomCrashCBridge.shared.heartbeatTick?()
        }

        let aliveT = DispatchSource.makeTimerSource(queue: aliveQueue)
        aliveT.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(250))
        aliveT.setEventHandler {
            XCLoomCrashCBridge.shared.aliveTick?()
        }

        lock.withLock {
            mainHeartbeatTimer = mainT
            aliveTimer = aliveT
            timersRunning = false
        }

        #if canImport(UIKit) && !os(watchOS)
        let center = NotificationCenter.default
        var list: [NSObjectProtocol] = []
        list.append(center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: nil) { [weak self] _ in
            XCLoomCrashCBridge.shared.setLifecycle?(Self.lifecycleActive)
            self?.appendKernelLog("lifecycle active")
            self?.setTimersActive(true)
        })
        list.append(center.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: nil) { [weak self] _ in
            self?.setTimersActive(false)
            XCLoomCrashCBridge.shared.setLifecycle?(Self.lifecycleInactive)
            self?.appendKernelLog("lifecycle inactive")
        })
        list.append(center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: nil) { [weak self] _ in
            self?.setTimersActive(false)
            XCLoomCrashCBridge.shared.setLifecycle?(Self.lifecycleBackground)
            self?.appendKernelLog("lifecycle background")
        })
        list.append(center.addObserver(forName: UIApplication.willTerminateNotification, object: nil, queue: nil) { [weak self] _ in
            self?.setTimersActive(false)
            XCLoomCrashCBridge.shared.setLifecycle?(Self.lifecycleTerminated)
            self?.appendKernelLog("lifecycle terminating")
        })
        list.append(center.addObserver(forName: UIApplication.didReceiveMemoryWarningNotification, object: nil, queue: nil) { [weak self] _ in
            XCLoomCrashCBridge.shared.recordMemoryWarning?()
            self?.appendKernelLog("memory_warning")
        })
        lock.withLock {
            observers = list
        }
        DispatchQueue.main.async { [weak self] in
            let state = MainActor.assumeIsolated { UIApplication.shared.applicationState }
            if state == .background {
                XCLoomCrashCBridge.shared.setLaunchedInBackground?(1)
                XCLoomCrashCBridge.shared.setLifecycle?(Self.lifecycleBackground)
                self?.setTimersActive(false)
            } else if state == .active {
                XCLoomCrashCBridge.shared.setLifecycle?(Self.lifecycleActive)
                self?.setTimersActive(true)
            }
        }
        #endif
    }

    private func installMetricKitSubscriberIfAvailable() {
        #if canImport(MetricKit) && os(iOS)
        if #available(iOS 14.0, *) {
            let sub = XCLoomMetricKitCrashSubscriber(recorder: self)
            lock.withLock {
                metricKitSubscriber = sub
            }
            MXMetricManager.shared.add(sub)
        }
        #endif
    }

    fileprivate func handleMetricKitCrashDiagnostic(
        signal: Int32?,
        exceptionType: Int32?,
        exceptionCode: Int64?,
        terminationReason: String?
    ) {
        guard let currentSession = currentSessionFactsFromC() else { return }
        let (curEpoch, curInstallId, seq, prevOpt) = lock.withLock { () -> (String, String, UInt32, [String: Any]?) in
            metricKitSeq &+= 1
            return (processEpoch, installId, max(1, metricKitSeq), cachedPreviousSessionFacts)
        }
        let crashId = "\(curEpoch)-\(seq)"
        let prevSession: [String: Any] = {
            if let prev = prevOpt, (prev["process_epoch"] as? String) != curEpoch {
                return prev
            }
            let tsMs = UInt64(max(0, Int64(Date().timeIntervalSince1970 * 1000.0)))
            var synth = currentSession
            synth["process_epoch"] = "metrickit-\(tsMs)-\(seq)"
            synth["clean_exit"] = false
            return synth
        }()

        var term: [String: Any] = ["type": "metrickit"]
        if let s = signal { term["signal"] = Int(s) }
        if let et = exceptionType { term["exception_type"] = Int(et) }
        if let ec = exceptionCode { term["exception_code"] = ec }
        if let tr = terminationReason, !tr.isEmpty {
            term["termination_reason"] = Self.truncateUtf8Bytes(tr, maxBytes: 4096)
        }

        let payload: [String: Any] = [
            "kind": "crash_report",
            "schema_version": 1,
            "crash_id": crashId,
            "source": "metrickit",
            "install_id": curInstallId,
            "previous_session": prevSession,
            "current_session": currentSession,
            "replay_in_progress": false,
            "consecutive_launch_crashes": 0,
            "rolled_back": false,
            "termination": term,
            "crash_info_messages": [],
            "frames": [],
            "images": [],
            "truncated": false,
        ]
        Task.detached {
            _ = await XCLoomHotAgent.shared.pushOrQueueDeviceArtifact(
                payload: payload,
                outboxPrefix: "crash_mk_\(crashId)"
            )
        }
    }
}

#if canImport(MetricKit) && os(iOS)
@available(iOS 14.0, *)
private final class XCLoomMetricKitCrashSubscriber: NSObject, MXMetricManagerSubscriber, @unchecked Sendable {
    private weak var recorder: XCLoomCrashRecorder?

    init(recorder: XCLoomCrashRecorder) {
        self.recorder = recorder
        super.init()
    }

    func didReceive(_ payloads: [MXDiagnosticPayload]) {
        guard let recorder = recorder else { return }
        for payload in payloads {
            for diag in payload.crashDiagnostics ?? [] {
                recorder.handleMetricKitCrashDiagnostic(
                    signal: diag.signal?.int32Value,
                    exceptionType: diag.exceptionType?.int32Value,
                    exceptionCode: diag.exceptionCode?.int64Value,
                    terminationReason: diag.terminationReason
                )
            }
        }
    }
}
#endif
