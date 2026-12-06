#if canImport(CryptoKit) && canImport(Compression)
public enum XCLoomTunnelError: Error, CustomStringConvertible {
    case invalidConfiguration(String)
    case invalidPublicKey
    case handshakeFailed(String)
    case httpError(Int, String)
    case unauthenticatedSession
    case malformedEnvelope(String)
    case replayOrStale(UInt64)
    case aeadAuthenticationFailed
    case payloadTooLarge(Int)
    case lengthMismatch(String)
    case invalidDigest
    case sha256Mismatch
    case unsupportedEncoding(String)
    case statePersistenceFailed(String)
    case clientInvalidated

    public var description: String {
        switch self {
        case .invalidConfiguration(let m): return "invalidConfiguration(\(m))"
        case .invalidPublicKey: return "invalidPublicKey"
        case .handshakeFailed(let m): return "handshakeFailed(\(m))"
        case .httpError(let c, let m): return "httpError(\(c), \(m))"
        case .unauthenticatedSession: return "unauthenticatedSession"
        case .malformedEnvelope(let m): return "malformedEnvelope(\(m))"
        case .replayOrStale(let s): return "replayOrStale(\(s))"
        case .aeadAuthenticationFailed: return "aeadAuthenticationFailed"
        case .payloadTooLarge(let n): return "payloadTooLarge(\(n))"
        case .lengthMismatch(let m): return "lengthMismatch(\(m))"
        case .invalidDigest: return "invalidDigest"
        case .sha256Mismatch: return "sha256Mismatch"
        case .unsupportedEncoding(let e): return "unsupportedEncoding(\(e))"
        case .statePersistenceFailed(let m): return "statePersistenceFailed(\(m))"
        case .clientInvalidated: return "clientInvalidated"
        }
    }
}

/// Authenticated patch-chain metadata carried inside `InlineMeta` or `ChunkedPayloadManifest`.
/// Mirrors Rust `xcloom_core::edge_tunnel::patch_chain::PatchChainMeta`.
public struct XCLoomPatchChainMeta: Codable, Equatable, Sendable {
    public let baselineUuid: String
    public let gen: UInt64
    public let parentGen: UInt64
    public let patchSha256: String

    enum CodingKeys: String, CodingKey {
        case baselineUuid = "baseline_uuid"
        case gen
        case parentGen = "parent_gen"
        case patchSha256 = "patch_sha256"
    }

    public init(baselineUuid: String, gen: UInt64, parentGen: UInt64, patchSha256: String) {
        self.baselineUuid = baselineUuid
        self.gen = gen
        self.parentGen = parentGen
        self.patchSha256 = patchSha256
    }

    public static func isValidCanonicalUUID(_ raw: String) -> Bool {
        let bytes = Array(raw.utf8)
        guard bytes.count == 36 else { return false }
        for (idx, b) in bytes.enumerated() {
            if idx == 8 || idx == 13 || idx == 18 || idx == 23 {
                if b != 0x2D { return false }
            } else {
                let isDigit = b >= 0x30 && b <= 0x39
                let isUpperHex = b >= 0x41 && b <= 0x46
                if !isDigit && !isUpperHex { return false }
            }
        }
        return true
    }

    public static func isValidLowerHexSha256(_ raw: String) -> Bool {
        let bytes = Array(raw.utf8)
        guard bytes.count == 64 else { return false }
        return bytes.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    public var isValid: Bool {
        gen >= 1
            && parentGen < gen
            && Self.isValidCanonicalUUID(baselineUuid)
            && Self.isValidLowerHexSha256(patchSha256)
    }

    public static func parse(from raw: Any?) throws -> XCLoomPatchChainMeta? {
        guard let raw = raw, !(raw is NSNull) else { return nil }
        guard let dict = raw as? [String: Any],
              let uuid = dict["baseline_uuid"] as? String,
              let genNum = dict["gen"] as? NSNumber,
              let parentNum = dict["parent_gen"] as? NSNumber,
              let sha = dict["patch_sha256"] as? String else {
            throw XCLoomTunnelError.malformedEnvelope("invalid patch_chain object")
        }
        let meta = XCLoomPatchChainMeta(
            baselineUuid: uuid,
            gen: genNum.uint64Value,
            parentGen: parentNum.uint64Value,
            patchSha256: sha
        )
        guard meta.isValid else {
            throw XCLoomTunnelError.malformedEnvelope("patch_chain failed validation")
        }
        return meta
    }
}

/// True when opening an envelope failed because of a transient transport or relay error (e.g.
/// flaky 5G chunk fetch timeout or HTTP 5xx/429) rather than a permanent auth/replay/format error.
public func xcloomIsTransientOpenFailure(_ error: Error) -> Bool {
    if let openErr = error as? XCLoomEnvelopeOpenFailure {
        return xcloomIsTransientOpenFailure(openErr.underlying)
    }
    if error is URLError {
        return true
    }
    let ns = error as NSError
    if ns.domain == NSURLErrorDomain {
        return true
    }
    if let te = error as? XCLoomTunnelError, case .httpError(let code, _) = te {
        return code == 408 || code == 429 || code >= 500
    }
    return false
}

/// A host-to-device envelope that passed AEAD, with its authenticated sequence number and the
/// optional `generation` and `patch_chain` carried inside the sealed metadata.
public struct XCLoomOpenedEnvelope: Sendable {
    public let payload: Data
    public let seq: UInt64
    public let generation: UInt64?
    public let patchChain: XCLoomPatchChainMeta?

    public init(
        payload: Data,
        seq: UInt64,
        generation: UInt64?,
        patchChain: XCLoomPatchChainMeta? = nil
    ) {
        self.payload = payload
        self.seq = seq
        self.generation = generation
        self.patchChain = patchChain
    }
}

/// Why an envelope could not be opened. `authenticatedSeq` is set only when the outer frame passed
/// AEAD (a later step failed); unauthenticated envelopes have no trustworthy `seq` to answer.
public struct XCLoomEnvelopeOpenFailure: Error, CustomStringConvertible {
    public let authenticatedSeq: UInt64?
    public let underlying: Error
    public var description: String { "\(underlying)" }
}

public struct XCLoomPolledEnvelopeItem: @unchecked Sendable {
    public let relaySeq: UInt64
    public let envelope: [String: Any]
}

/// One relay poll reply. `items` is the source of messages; `envelopes` is read only when
/// `items` is missing or empty (relays that send no `items`; those envelopes are numbered up to
/// `latest_seq`). With `has_more` the next poll asks `after_seq = next_after_seq` right away.
public struct XCLoomPollPage: @unchecked Sendable {
    public let items: [XCLoomPolledEnvelopeItem]
    public let hasMore: Bool
    public let nextAfterSeq: UInt64?
    public let latestSeq: UInt64

    public var wantsNextPage: Bool { hasMore && nextAfterSeq != nil }

    /// Next poll long-poll wait in ms: returns `0` to immediately drain the next page only when
    /// `wantsNextPage` is true AND this page actually advanced the cursor past `startSeq`.
    public func nextPollWaitMs(startSeq: UInt64, endSeq: UInt64, defaultWaitMs: UInt64 = 25_000) -> UInt64 {
        (wantsNextPage && endSeq > startSeq) ? 0 : defaultWaitMs
    }

    /// Cursor once every item of this page was consumed.
    public func cursorAfterPage(_ cursor: UInt64) -> UInt64 {
        max(cursor, nextAfterSeq ?? 0)
    }

    public static func parse(_ data: Data, afterSeq: UInt64) throws -> XCLoomPollPage {
        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw XCLoomTunnelError.malformedEnvelope("poll reply is not a JSON object")
        }
        let latest = (json["latest_seq"] as? NSNumber)?.uint64Value ?? 0
        var items: [XCLoomPolledEnvelopeItem] = ((json["items"] as? [[String: Any]]) ?? []).compactMap { item in
            guard let seq = (item["seq"] as? NSNumber)?.uint64Value,
                  let env = item["envelope"] as? [String: Any] else { return nil }
            return XCLoomPolledEnvelopeItem(relaySeq: seq, envelope: env)
        }
        let legacy = (json["envelopes"] as? [[String: Any]]) ?? []
        if items.isEmpty && !legacy.isEmpty {
            let n = UInt64(legacy.count)
            let (afterPlusN, overflow) = afterSeq.addingReportingOverflow(n)
            let first: UInt64
            if !overflow && latest >= afterPlusN {
                // Safe: latest >= afterSeq + n >= n >= 1, so latest - n <= UInt64.max - 1.
                first = (latest - n) + 1
            } else {
                let (nextSeq, nextOverflow) = afterSeq.addingReportingOverflow(1)
                first = nextOverflow ? UInt64.max : nextSeq
            }
            items = legacy.enumerated().map { idx, env in
                let (seq, seqOverflow) = first.addingReportingOverflow(UInt64(idx))
                return XCLoomPolledEnvelopeItem(
                    relaySeq: seqOverflow ? UInt64.max : seq,
                    envelope: env
                )
            }
        }
        return XCLoomPollPage(
            items: items,
            hasMore: (json["has_more"] as? Bool) ?? false,
            nextAfterSeq: (json["next_after_seq"] as? NSNumber)?.uint64Value,
            latestSeq: latest
        )
    }
}

public struct XCLoomDevicePushSummary: Sendable {
    public let seq: UInt64
    public let wireFrameKind: String
    public let encoding: String
    public let totalChunks: Int
    public let uploadedChunks: Int
    public let skippedChunks: Int
}

/// Pure-outbound Apple `CryptoKit` + `Compression` (`COMPRESSION_ZLIB` raw RFC 1951 Deflate) +
/// 16-stream `URLSession` HTTP/2 E2EE client matching `xcloom_core::edge_tunnel` byte-for-byte.
public final class XCLoomEdgeTunnelClient: @unchecked Sendable {
    public static let inlineMaxCompressedBytes: Int = 256 * 1024
    public static let chunkPlaintextBytes: Int = 512 * 1024
    public static let maxChunks: Int = 4_096
    public static let maxRawPayloadBytes: Int = 256 * 1024 * 1024
    public static let maxChunkCiphertextBytes: Int = 600 * 1024
    public static let parallelHttp2Streams: Int = 16
    public static let hkdfInfo = Data("xcloom-e2ee-v1".utf8)
    public static let hkdfChunkMacInfo = Data("xcloom-e2ee-chunk-id-v1".utf8)
    public static let roomTokenHeader = "x-xcloom-room-token"
    public static let directionHeader = "x-xcloom-direction"
    public static let directionDeviceToHost = "d2h"
    public static let maxCachedChunkFiles: Int = 256
    public static let maxCachedChunkBytes: Int = 128 * 1024 * 1024

    private struct ReplayWindow128 {
        var highestSeq: UInt64 = 0
        var bitmapLo: UInt64 = 0
        var bitmapHi: UInt64 = 0

        func check(_ seq: UInt64) throws {
            if seq == 0 {
                throw XCLoomTunnelError.malformedEnvelope("seq == 0")
            }
            if highestSeq == 0 || seq > highestSeq {
                return
            }
            let diff = highestSeq - seq
            if diff >= 128 {
                throw XCLoomTunnelError.replayOrStale(seq)
            }
            let seen: Bool
            if diff < 64 {
                seen = ((bitmapLo >> diff) & 1) == 1
            } else {
                seen = ((bitmapHi >> (diff - 64)) & 1) == 1
            }
            if seen {
                throw XCLoomTunnelError.replayOrStale(seq)
            }
        }

        mutating func commit(_ seq: UInt64) {
            if highestSeq == 0 {
                highestSeq = seq
                bitmapLo = 1
                bitmapHi = 0
            } else if seq > highestSeq {
                let shift = seq - highestSeq
                if shift >= 128 {
                    bitmapLo = 1
                    bitmapHi = 0
                } else if shift >= 64 {
                    bitmapHi = bitmapLo << (shift - 64)
                    bitmapLo = 1
                } else {
                    bitmapHi = (bitmapHi << shift) | (bitmapLo >> (64 - shift))
                    bitmapLo = (bitmapLo << shift) | 1
                }
                highestSeq = seq
            } else {
                let diff = highestSeq - seq
                if diff < 64 {
                    bitmapLo |= (UInt64(1) << diff)
                } else if diff < 128 {
                    bitmapHi |= (UInt64(1) << (diff - 64))
                }
            }
        }
    }

    private typealias UploadedChunkBinding = XCLoomUploadedChunkBinding

    private struct ManifestChunkRef {
        let chunkId: String
        let plainLen: Int
        let ciphertextLen: Int
        let sealedSeq: UInt64
        let sealedPartIdx: UInt16
    }

    private final class BoundedNoRedirectDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private final class TaskState {
            let maxBytes: Int
            let continuation: CheckedContinuation<(Int, Data), Error>
            var statusCode: Int = 0
            var buffer = Data()
            var exceededMaxBytes: Int? = nil
            var blockedRedirectStatus: Int? = nil
            let sampleRoundTrip: Bool

            init(maxBytes: Int, sampleRoundTrip: Bool, continuation: CheckedContinuation<(Int, Data), Error>) {
                self.maxBytes = maxBytes
                self.sampleRoundTrip = sampleRoundTrip
                self.continuation = continuation
            }
        }

        private let taskLock = NSLock()
        /// Keyed by task object: the pool's sessions share this delegate, and task identifiers
        /// are only unique within one session.
        private var tasks: [ObjectIdentifier: TaskState] = [:]
        /// Round trip of a finished request that may feed the link estimate.
        var onRoundTrip: (@Sendable (Double) -> Void)?

        func register(
            task: URLSessionTask,
            maxBytes: Int,
            sampleRoundTrip: Bool,
            continuation: CheckedContinuation<(Int, Data), Error>
        ) {
            taskLock.lock()
            tasks[ObjectIdentifier(task)] = TaskState(
                maxBytes: maxBytes,
                sampleRoundTrip: sampleRoundTrip,
                continuation: continuation
            )
            taskLock.unlock()
        }

        func cancelUnstarted(task: URLSessionTask) {
            taskLock.lock()
            let state = tasks.removeValue(forKey: ObjectIdentifier(task))
            taskLock.unlock()
            state?.continuation.resume(throwing: CancellationError())
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            didFinishCollecting metrics: URLSessionTaskMetrics
        ) {
            taskLock.lock()
            let sample = tasks[ObjectIdentifier(task)]?.sampleRoundTrip ?? false
            let report = onRoundTrip
            taskLock.unlock()
            guard sample, task.error == nil, let seconds = XCLoomRelayRequest.roundTrip(metrics) else { return }
            report?(seconds)
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            taskLock.lock()
            tasks[ObjectIdentifier(task)]?.blockedRedirectStatus = response.statusCode
            taskLock.unlock()
            // Deny ALL HTTP redirects so X-XCLoom-Room-Token NEVER leaks cross-origin!
            completionHandler(nil)
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            taskLock.lock()
            guard let state = tasks[ObjectIdentifier(dataTask)] else {
                taskLock.unlock()
                completionHandler(.cancel)
                return
            }
            if let http = response as? HTTPURLResponse {
                state.statusCode = http.statusCode
            }
            let expected = response.expectedContentLength
            if expected > Int64(state.maxBytes) {
                state.exceededMaxBytes = Int(clamping: expected)
                taskLock.unlock()
                completionHandler(.cancel)
                return
            }
            if expected > 0 {
                state.buffer.reserveCapacity(min(Int(expected), state.maxBytes))
            }
            taskLock.unlock()
            completionHandler(.allow)
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive data: Data
        ) {
            var shouldCancel = false
            taskLock.lock()
            if let state = tasks[ObjectIdentifier(dataTask)] {
                let nextLen = state.buffer.count + data.count
                if nextLen > state.maxBytes {
                    state.exceededMaxBytes = nextLen
                    shouldCancel = true
                } else {
                    state.buffer.append(data)
                }
            }
            taskLock.unlock()
            if shouldCancel {
                dataTask.cancel()
            }
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            didCompleteWithError error: Error?
        ) {
            taskLock.lock()
            guard let state = tasks.removeValue(forKey: ObjectIdentifier(task)) else {
                taskLock.unlock()
                return
            }
            taskLock.unlock()

            if let over = state.exceededMaxBytes {
                state.continuation.resume(throwing: XCLoomTunnelError.payloadTooLarge(over))
                return
            }
            if let redir = state.blockedRedirectStatus {
                state.continuation.resume(
                    throwing: XCLoomTunnelError.httpError(
                        redir,
                        "HTTP redirect denied to preserve room token isolation"
                    )
                )
                return
            }
            if let err = error {
                state.continuation.resume(throwing: err)
                return
            }
            let finalCode = state.statusCode > 0
                ? state.statusCode
                : ((task.response as? HTTPURLResponse)?.statusCode ?? 0)
            state.continuation.resume(returning: (finalCode, state.buffer))
        }
    }

    private final class TaskCancelBox: @unchecked Sendable {
        private let lock = NSLock()
        private var cancelled = false
        private var task: URLSessionDataTask?

        func start(_ t: URLSessionDataTask) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if cancelled {
                return false
            }
            self.task = t
            t.resume()
            return true
        }

        func cancel() {
            lock.lock()
            cancelled = true
            let t = self.task
            self.task = nil
            lock.unlock()
            t?.cancel()
        }
    }

    public let relayUrl: String
    public let roomId: String
    public let roomToken: String
    public let pairSecret: String?
    public let pinnedHostPubkeyB64: String?
    public let chunkCacheDir: URL

    private let sessionDelegate: BoundedNoRedirectDelegate
    /// Leased sessions (see `XCLoomSessionPool`): renewed after a path change, a return to the
    /// foreground, a timeout, or a lost reused connection.
    private let sessions: XCLoomSessionPool<URLSession>
    private let linkLock = NSLock()
    private var link = XCLoomLinkEstimate()
    private let lock = NSLock()
    private var sessionStateObserver: (@Sendable (XCLoomTunnelSessionState) -> Void)?
    private var txReservationHook: (@Sendable (XCLoomTunnelSessionState) -> Bool)?
    private var ephemeralAgreementIdentity: P256.KeyAgreement.PrivateKey
    private var sessionCipherMaterial: SymmetricKey?
    private var chunkMacKeyMaterial: SymmetricKey?
    private var nextTxSeq: UInt64 = 1
    private var rxReplay = ReplayWindow128()
    private var txUploadedChunks: [String: UploadedChunkBinding] = [:]
    public private(set) var lastDiskCacheHits: Int = 0
    public private(set) var lastDownloadedChunks: Int = 0

    public init(
        relayUrl: String,
        roomId: String,
        roomToken: String,
        pairSecret: String? = nil,
        pinnedHostPubkeyB64: String? = nil,
        customCacheDir: URL? = nil,
        deviceKey: P256.KeyAgreement.PrivateKey? = nil
    ) throws {
        var cleanUrl = relayUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        while cleanUrl.hasSuffix("/") { cleanUrl.removeLast() }
        let cleanRoom = roomId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanToken = roomToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanUrl.isEmpty, !cleanRoom.isEmpty, !cleanToken.isEmpty else {
            throw XCLoomTunnelError.invalidConfiguration("relayUrl, roomId, and roomToken are required")
        }
        guard XCLoomTunnelPairingConfig.isAllowedRelayURL(cleanUrl) else {
            throw XCLoomTunnelError.invalidConfiguration(
                "relayUrl must use https:// (plaintext http:// is only allowed for loopback 127.0.0.1/localhost dev relays)"
            )
        }
        self.relayUrl = cleanUrl
        self.roomId = cleanRoom
        self.roomToken = cleanToken
        let trimmedSecret = pairSecret?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSecret = (trimmedSecret?.isEmpty == false) ? trimmedSecret : nil
        let trimmedHostPub = pinnedHostPubkeyB64?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanHostPub = (trimmedHostPub?.isEmpty == false) ? trimmedHostPub : nil
        guard let requiredSecret = cleanSecret else {
            throw XCLoomTunnelError.invalidConfiguration(
                "XCLOOM_PAIR_SECRET is required: the host authenticates this device only through the out-of-band pair secret (the relay-issued room token is not enough)"
            )
        }
        if let problem = XCLoomTunnelPairingConfig.pairSecretValidationError(requiredSecret) {
            throw XCLoomTunnelError.invalidConfiguration(problem)
        }
        if let pinnedB64 = cleanHostPub {
            guard let rawHostX963 = Self.decodeBase64Flexible(pinnedB64) else {
                throw XCLoomTunnelError.invalidPublicKey
            }
            _ = try Self.parseP256X963(rawHostX963)
        }
        self.pairSecret = cleanSecret
        self.pinnedHostPubkeyB64 = cleanHostPub
        self.ephemeralAgreementIdentity = deviceKey ?? P256.KeyAgreement.PrivateKey()

        if let explicitDir = customCacheDir {
            self.chunkCacheDir = explicitDir
        } else {
            self.chunkCacheDir = XCLoomBranchesPaths.chunkCacheDirURL
        }
        try? FileManager.default.createDirectory(at: self.chunkCacheDir, withIntermediateDirectories: true)

        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = []
        cfg.httpMaximumConnectionsPerHost = Self.parallelHttp2Streams
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.timeoutIntervalForRequest = 35
        cfg.timeoutIntervalForResource = 120
        let delegate = BoundedNoRedirectDelegate()
        self.sessionDelegate = delegate
        self.sessions = XCLoomSessionPool {
            URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
        }
        let linkLock = self.linkLock
        delegate.onRoundTrip = { [weak self] seconds in
            guard let self else { return }
            linkLock.withLock { self.link.answered(after: seconds) }
        }
    }

    deinit {
        sessions.close()
    }

    /// Cancel all in-flight HTTP tasks and break `URLSession`'s strong reference to its delegate.
    /// Later requests fail with `clientInvalidated`.
    public func invalidate() {
        sessions.close()
    }

    /// What the client measured of its round trip to the relay.
    var linkEstimate: XCLoomLinkEstimate { linkLock.withLock { link } }
    /// Generation of the current URL session (bumped by every renewal).
    var sessionGeneration: UInt64 { sessions.generation }
    var sessionRenewals: [String] { sessions.renewals }

    /// Open new connections for the next requests (requests in flight finish on the old ones).
    func renewConnections(reason: String) {
        sessions.renew(reason)
    }

    /// The device's network path changed: forget the old path's round trip and its connections.
    func networkPathChanged() {
        linkLock.withLock { link.pathChanged() }
        sessions.renew("path changed")
    }

    public static func deriveChunkMacKey(sessionKey: SymmetricKey, roomId: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: sessionKey,
            salt: Data(roomId.utf8),
            info: hkdfChunkMacInfo,
            outputByteCount: 32
        )
    }

    public static func computeChunkIdHex(chunkMacKey: SymmetricKey, plain: Data) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: plain, using: chunkMacKey)
        var out = ""
        out.reserveCapacity(64)
        for b in mac {
            out.append(String(format: "%02x", b))
        }
        return out
    }

    public var devicePublicKeyB64: String {
        lock.withLock { ephemeralAgreementIdentity.publicKey.x963Representation.base64EncodedString() }
    }

    public var onSessionStateChanged: (@Sendable (XCLoomTunnelSessionState) -> Void)? {
        get { lock.withLock { sessionStateObserver } }
        set { lock.withLock { sessionStateObserver = newValue } }
    }

    /// Called with the session state after each outbound sequence number is reserved and before
    /// anything is sealed. Return false when the state could not be persisted: the push is then
    /// refused, so a restart can never reuse that AES-GCM nonce. When set, it replaces
    /// `onSessionStateChanged` for outbound reservations.
    public var onTxSequenceReserved: (@Sendable (XCLoomTunnelSessionState) -> Bool)? {
        get { lock.withLock { txReservationHook } }
        set { lock.withLock { txReservationHook = newValue } }
    }

    public func exportSessionState() -> XCLoomTunnelSessionState {
        lock.withLock {
            var st = XCLoomTunnelSessionState()
            st.nextTxSeq = nextTxSeq
            st.rxHighestSeq = rxReplay.highestSeq
            st.rxBitmapLo = rxReplay.bitmapLo
            st.rxBitmapHi = rxReplay.bitmapHi
            st.uploadedChunks = txUploadedChunks
            return st
        }
    }

    public func restoreSessionState(_ st: XCLoomTunnelSessionState) {
        lock.withLock {
            let targetNext = max(nextTxSeq, max(st.nextTxSeq, 1))
            nextTxSeq = targetNext
            for (cid, binding) in st.uploadedChunks {
                let norm = cid.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard Self.isValidSha256Hex(norm),
                      binding.sealedSeq > 0,
                      binding.sealedSeq < targetNext else {
                    continue
                }
                if let existing = txUploadedChunks[norm] {
                    if binding.sealedSeq >= existing.sealedSeq {
                        txUploadedChunks[norm] = binding
                    }
                } else {
                    txUploadedChunks[norm] = binding
                }
            }
            if st.rxHighestSeq > rxReplay.highestSeq {
                rxReplay.highestSeq = st.rxHighestSeq
                rxReplay.bitmapLo = st.rxBitmapLo
                rxReplay.bitmapHi = st.rxBitmapHi
            } else if st.rxHighestSeq == rxReplay.highestSeq && st.rxHighestSeq > 0 {
                rxReplay.bitmapLo |= st.rxBitmapLo
                rxReplay.bitmapHi |= st.rxBitmapHi
            }
        }
    }

    private func notifySessionStateChanged() {
        let observer = lock.withLock { sessionStateObserver }
        if let obs = observer {
            obs(exportSessionState())
        }
    }

    static func loadOrCreatePersistentDeviceKey(store: XCLoomAgentStore) throws -> P256.KeyAgreement.PrivateKey {
        if let raw = store.readSecret(XCLoomAgentStore.deviceKeyAccount),
           let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: raw) {
            return key
        }
        let key = P256.KeyAgreement.PrivateKey()
        guard store.writeSecret(XCLoomAgentStore.deviceKeyAccount, key.rawRepresentation) else {
            throw XCLoomTunnelError.invalidConfiguration("cannot persist device key (Keychain and file store unavailable)")
        }
        return key
    }

    public static func computeRelayPairGateHex(pairSecret: String) -> String {
        let key = SymmetricKey(data: Data(pairSecret.trimmingCharacters(in: .whitespacesAndNewlines).utf8))
        let mac = HMAC<SHA256>.authenticationCode(for: Data("xcloom-relay-pair-gate-v1".utf8), using: key)
        return mac.map { String(format: "%02x", $0) }.joined()
    }

    public static func buildHkdfSalt(roomId: String, pairSecret: String?) -> Data {
        var salt = Data(roomId.utf8)
        if let sec = pairSecret?.trimmingCharacters(in: .whitespacesAndNewlines), !sec.isEmpty {
            salt.append(0x00)
            salt.append(Data(sec.utf8))
        }
        return salt
    }

    public static func sha256HexString(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        var out = ""
        out.reserveCapacity(64)
        for b in digest {
            out.append(String(format: "%02x", b))
        }
        return out
    }

    public static func constantTimeEqualsBytes(_ a: Data, _ b: Data) -> Bool {
        let da = Array(SHA256.hash(data: a))
        let db = Array(SHA256.hash(data: b))
        var diff: UInt8 = (a.count == b.count) ? 0 : 1
        for i in 0..<da.count {
            diff |= da[i] ^ db[i]
        }
        return diff == 0
    }

    public static func constantTimeEqualsAscii(_ a: String, _ b: String) -> Bool {
        constantTimeEqualsBytes(Data(a.utf8), Data(b.utf8))
    }

    public static func isValidSha256Hex(_ s: String) -> Bool {
        guard s.utf8.count == 64 else { return false }
        for b in s.utf8 {
            let isDigit = (b >= 0x30 && b <= 0x39)
            let isLowerHex = (b >= 0x61 && b <= 0x66)
            let isUpperHex = (b >= 0x41 && b <= 0x46)
            if !(isDigit || isLowerHex || isUpperHex) { return false }
        }
        return true
    }

    public static func decodeBase64Flexible(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let std = Data(base64Encoded: trimmed) {
            return std
        }
        var norm = trimmed.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = norm.count % 4
        if rem > 0 {
            norm.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: norm)
    }

    public static func parseP256X963(_ raw: Data) throws -> P256.KeyAgreement.PublicKey {
        guard raw.count == 65, raw[raw.startIndex] == 0x04 else {
            throw XCLoomTunnelError.invalidPublicKey
        }
        do {
            return try P256.KeyAgreement.PublicKey(x963Representation: raw)
        } catch {
            throw XCLoomTunnelError.invalidPublicKey
        }
    }

    public static func computePairHmacHex(
        roomToken: String,
        roomId: String,
        hostPubX963: Data,
        devicePubX963: Data
    ) -> String {
        var msg = Data(roomId.utf8)
        msg.append(hostPubX963)
        msg.append(devicePubX963)
        let key = SymmetricKey(data: Data(roomToken.utf8))
        let mac = HMAC<SHA256>.authenticationCode(for: msg, using: key)
        return mac.map { String(format: "%02x", $0) }.joined()
    }

    public static func compressPayload(_ raw: Data) throws -> (
        data: Data,
        rawLen: Int,
        compressedLen: Int,
        sha256Hex: String,
        encoding: String
    ) {
        if raw.count > maxRawPayloadBytes {
            throw XCLoomTunnelError.payloadTooLarge(raw.count)
        }
        let shaHex = sha256HexString(raw)
        if raw.isEmpty {
            return (Data(), 0, 0, shaHex, "identity")
        }
        let dstCap = raw.count + 64
        var dst = Data(count: dstCap)
        let written: Int = raw.withUnsafeBytes { srcRaw in
            dst.withUnsafeMutableBytes { dstRaw in
                guard let srcPtr = srcRaw.bindMemory(to: UInt8.self).baseAddress,
                      let dstPtr = dstRaw.bindMemory(to: UInt8.self).baseAddress else {
                    return 0
                }
                return compression_encode_buffer(dstPtr, dstCap, srcPtr, raw.count, nil, COMPRESSION_ZLIB)
            }
        }
        if written > 0 && (UInt64(written) * 100 < UInt64(raw.count) * 95) {
            let base = dst.startIndex
            return (dst.subdata(in: base..<(base + written)), raw.count, written, shaHex, "deflate-raw")
        } else {
            return (raw, raw.count, raw.count, shaHex, "identity")
        }
    }

    public static func decompressPayload(
        encoded: Data,
        rawLen: Int,
        compressedLen: Int,
        expectedShaHex: String,
        encoding: String
    ) throws -> Data {
        guard rawLen >= 0 && rawLen <= maxRawPayloadBytes else {
            throw XCLoomTunnelError.payloadTooLarge(rawLen)
        }
        guard encoded.count == compressedLen else {
            throw XCLoomTunnelError.lengthMismatch("compressed_len declared \(compressedLen), got \(encoded.count)")
        }
        guard isValidSha256Hex(expectedShaHex) else {
            throw XCLoomTunnelError.invalidDigest
        }

        let out: Data
        if encoding == "identity" {
            guard encoded.count == rawLen else {
                throw XCLoomTunnelError.lengthMismatch("identity raw_len \(rawLen) != \(encoded.count)")
            }
            out = encoded
        } else if encoding == "deflate-raw" {
            guard rawLen > 0 && !encoded.isEmpty else {
                throw XCLoomTunnelError.lengthMismatch("empty deflate-raw stream")
            }
            let dstCap = rawLen + 1
            var dst = Data(count: dstCap)
            let decodedLen: Int = encoded.withUnsafeBytes { srcRaw in
                dst.withUnsafeMutableBytes { dstRaw in
                    guard let srcPtr = srcRaw.bindMemory(to: UInt8.self).baseAddress,
                          let dstPtr = dstRaw.bindMemory(to: UInt8.self).baseAddress else {
                        return 0
                    }
                    return compression_decode_buffer(dstPtr, dstCap, srcPtr, encoded.count, nil, COMPRESSION_ZLIB)
                }
            }
            guard decodedLen == rawLen else {
                throw XCLoomTunnelError.lengthMismatch("deflate-raw decoded \(decodedLen), expected \(rawLen)")
            }
            let base = dst.startIndex
            out = dst.subdata(in: base..<(base + rawLen))
        } else {
            throw XCLoomTunnelError.unsupportedEncoding(encoding)
        }

        let actualSha = sha256HexString(out)
        guard constantTimeEqualsAscii(actualSha, expectedShaHex.lowercased()) else {
            throw XCLoomTunnelError.sha256Mismatch
        }
        return out
    }

    private static func buildNonce(
        direction: UInt8,
        frameKind: UInt8,
        partIdx: UInt16,
        seq: UInt64
    ) throws -> AES.GCM.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        bytes[0] = direction
        bytes[1] = frameKind
        bytes[2] = UInt8((partIdx >> 8) & 0xff)
        bytes[3] = UInt8(partIdx & 0xff)
        for i in 0..<8 {
            bytes[4 + i] = UInt8((seq >> ((7 - i) * 8)) & 0xff)
        }
        return try AES.GCM.Nonce(data: Data(bytes))
    }

    private static func buildAad(
        roomId: String,
        direction: UInt8,
        frameKind: UInt8,
        seq: UInt64,
        partIdx: UInt16
    ) -> Data {
        Data("\(roomId):\(direction):\(frameKind):\(seq):\(partIdx)".utf8)
    }

    func sealFrame(
        key: SymmetricKey,
        direction: UInt8,
        frameKind: UInt8,
        seq: UInt64,
        partIdx: UInt16,
        plaintext: Data
    ) throws -> Data {
        guard seq > 0 else {
            throw XCLoomTunnelError.malformedEnvelope("cannot seal seq == 0")
        }
        let nonce = try Self.buildNonce(direction: direction, frameKind: frameKind, partIdx: partIdx, seq: seq)
        let aad = Self.buildAad(roomId: roomId, direction: direction, frameKind: frameKind, seq: seq, partIdx: partIdx)
        let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        var out = Data(capacity: box.ciphertext.count + box.tag.count)
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    func decryptFrameNoCommit(
        key: SymmetricKey,
        direction: UInt8,
        frameKind: UInt8,
        seq: UInt64,
        partIdx: UInt16,
        ciphertextAndTag: Data
    ) throws -> Data {
        guard seq > 0 else {
            throw XCLoomTunnelError.malformedEnvelope("seq == 0")
        }
        guard ciphertextAndTag.count >= 16 else {
            throw XCLoomTunnelError.aeadAuthenticationFailed
        }
        let base = ciphertextAndTag.startIndex
        let ctLen = ciphertextAndTag.count - 16
        let ct = ciphertextAndTag.subdata(in: base..<(base + ctLen))
        let tag = ciphertextAndTag.subdata(in: (base + ctLen)..<(base + ciphertextAndTag.count))
        let nonce = try Self.buildNonce(direction: direction, frameKind: frameKind, partIdx: partIdx, seq: seq)
        let aad = Self.buildAad(roomId: roomId, direction: direction, frameKind: frameKind, seq: seq, partIdx: partIdx)
        do {
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw XCLoomTunnelError.aeadAuthenticationFailed
        }
    }

    static func sliceChunks(from data: Data, chunkSize: Int) -> [Data] {
        guard chunkSize > 0, !data.isEmpty else { return [] }
        let base = data.startIndex
        var out: [Data] = []
        out.reserveCapacity((data.count - 1) / chunkSize + 1)
        var offset = 0
        while offset < data.count {
            let end = min(offset + chunkSize, data.count)
            out.append(data.subdata(in: (base + offset)..<(base + end)))
            offset = end
        }
        return out
    }

    private func sendHttp(
        method: String,
        pathAndQuery: String,
        contentType: String? = nil,
        body: Data? = nil,
        extraHeaders: [String: String] = [:],
        maxResponseBytes: Int = 16 * 1024 * 1024,
        kind: XCLoomRelayRequestKind = .ordinary
    ) async throws -> Data {
        guard let url = URL(string: "\(relayUrl)\(pathAndQuery)") else {
            throw XCLoomTunnelError.invalidConfiguration("invalid URL \(relayUrl)\(pathAndQuery)")
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue(roomToken, forHTTPHeaderField: Self.roomTokenHeader)
        if let ct = contentType {
            req.setValue(ct, forHTTPHeaderField: "Content-Type")
        }
        for (name, value) in extraHeaders {
            req.setValue(value, forHTTPHeaderField: name)
        }
        req.httpBody = body
        XCLoomRelayRequest.preferHTTP3(&req)
        if let timeout = kind.timeout(with: linkEstimate) {
            req.timeoutInterval = timeout
        }
        let request = req

        let (statusCode, data): (Int, Data) = try await XCLoomInlineRetry.run {
            (attempt: Int) async -> (result: Result<(Int, Data), Error>, answeredBefore: Bool) in
            guard let lease = self.sessions.lease() else {
                return (.failure(XCLoomTunnelError.clientInvalidated), false)
            }
            defer { self.sessions.release(lease.generation) }
            do {
                let answer = try await self.perform(
                    request,
                    on: lease.session,
                    maxResponseBytes: maxResponseBytes,
                    sampleRoundTrip: kind.feedsLinkEstimate
                )
                self.sessions.markAnswered(lease.generation)
                return (.success(answer), lease.answeredBefore)
            } catch {
                let code = (error as? URLError)?.code
                if code == .timedOut {
                    // Nothing came back in time: back the estimate off, and let the next
                    // requests open new connections instead of waiting on this one again.
                    self.linkLock.withLock { self.link.heardNothing() }
                    self.sessions.renew("timed out", ifGeneration: lease.generation)
                } else if XCLoomInlineRetry.shouldRetry(error, answeredBefore: lease.answeredBefore, attempt: attempt) {
                    self.sessions.renew("connection lost", ifGeneration: lease.generation)
                    NSLog("[XCLoomHotAgent] relay connection lost on a reused connection; retrying once on a new one")
                }
                return (.failure(error), lease.answeredBefore)
            }
        }
        guard statusCode > 0 else {
            throw XCLoomTunnelError.httpError(0, "non-HTTP response")
        }
        guard (200..<300).contains(statusCode) else {
            let msg = String(decoding: data, as: UTF8.self)
            throw XCLoomTunnelError.httpError(statusCode, msg)
        }
        return data
    }

    /// One request on `session`; the caller holds the session's lease while this runs.
    private func perform(
        _ request: URLRequest,
        on session: URLSession,
        maxResponseBytes: Int,
        sampleRoundTrip: Bool
    ) async throws -> (Int, Data) {
        try Task.checkCancellation()
        let cancelBox = TaskCancelBox()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation {
                (cont: CheckedContinuation<(Int, Data), Error>) in
                let task = session.dataTask(with: request)
                self.sessionDelegate.register(
                    task: task,
                    maxBytes: maxResponseBytes,
                    sampleRoundTrip: sampleRoundTrip,
                    continuation: cont
                )
                if self.sessions.isClosed || !cancelBox.start(task) {
                    self.sessionDelegate.cancelUnstarted(task: task)
                }
            }
        } onCancel: {
            cancelBox.cancel()
        }
    }

    @discardableResult
    public func pair() async throws -> String {
        guard (pinnedHostPubkeyB64?.isEmpty == false) || (pairSecret?.isEmpty == false) else {
            throw XCLoomTunnelError.invalidConfiguration(
                "unpinned host identity: XCLOOM_HOST_PUBKEY or XCLOOM_PAIR_SECRET required"
            )
        }
        let priv: P256.KeyAgreement.PrivateKey = lock.withLock {
            self.ephemeralAgreementIdentity
        }
        let devPubX963 = priv.publicKey.x963Representation

        let hostPubB64: String
        if let pinned = pinnedHostPubkeyB64, !pinned.isEmpty {
            hostPubB64 = pinned
        } else {
            let pollData = try await sendHttp(
                method: "GET",
                pathAndQuery: "/v1/edge/rooms/\(roomId)/device-poll?after_seq=0&wait_ms=0",
                kind: .probe
            )
            guard let json = try? JSONSerialization.jsonObject(with: pollData) as? [String: Any],
                  let fetchedHostB64 = json["host_pubkey_x963_b64"] as? String,
                  !fetchedHostB64.isEmpty else {
                throw XCLoomTunnelError.handshakeFailed("missing host_pubkey_x963_b64 in device-poll")
            }
            hostPubB64 = fetchedHostB64
        }

        guard let hostPubX963 = Self.decodeBase64Flexible(hostPubB64) else {
            throw XCLoomTunnelError.invalidPublicKey
        }
        let hostPub = try Self.parseP256X963(hostPubX963)
        let pairHmac = Self.computePairHmacHex(
            roomToken: roomToken,
            roomId: roomId,
            hostPubX963: hostPubX963,
            devicePubX963: devPubX963
        )

        var reqObj: [String: Any] = [
            "device_pubkey_x963_b64": devPubX963.base64EncodedString(),
            "pair_hmac": pairHmac
        ]
        if let sec = pairSecret, !sec.isEmpty {
            reqObj["pair_secret_hmac"] = Self.computePairHmacHex(
                roomToken: sec,
                roomId: roomId,
                hostPubX963: hostPubX963,
                devicePubX963: devPubX963
            )
            reqObj["pair_gate"] = Self.computeRelayPairGateHex(pairSecret: sec)
        }
        let reqData = try xcSafeJSONDataThrowing(reqObj)
        let respData = try await sendHttp(
            method: "POST",
            pathAndQuery: "/v1/edge/rooms/\(roomId)/pair",
            contentType: "application/json",
            body: reqData,
            maxResponseBytes: 64 * 1024
        )
        guard let respJson = try? JSONSerialization.jsonObject(with: respData) as? [String: Any],
              (respJson["paired"] as? Bool) == true,
              let echoedHostB64 = respJson["host_pubkey_x963_b64"] as? String,
              let echoedHostData = Self.decodeBase64Flexible(echoedHostB64),
              Self.constantTimeEqualsBytes(echoedHostData, hostPubX963) else {
            throw XCLoomTunnelError.handshakeFailed("relay pair response failed host public key verification")
        }

        let sharedSecret = try priv.sharedSecretFromKeyAgreement(with: hostPub)
        let hkdfSalt = Self.buildHkdfSalt(roomId: roomId, pairSecret: pairSecret)
        let derivedKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: hkdfSalt,
            sharedInfo: Self.hkdfInfo,
            outputByteCount: 32
        )
        let derivedChunkMacKey = Self.deriveChunkMacKey(sessionKey: derivedKey, roomId: roomId)

        lock.withLock {
            self.sessionCipherMaterial = derivedKey
            self.chunkMacKeyMaterial = derivedChunkMacKey
        }

        return devPubX963.base64EncodedString()
    }

    public func pollEnvelopes(afterSeq: UInt64, waitMs: UInt64) async throws -> [XCLoomPolledEnvelopeItem] {
        try await pollPage(afterSeq: afterSeq, waitMs: waitMs).items
    }

    /// A probe (`wait_ms=0`) is answered by the relay at once, so it may wait only a few measured
    /// round trips (`XCLoomLinkEstimate.probeTimeout`, at most 6 s): a connection a NAT dropped
    /// shows within seconds instead of the session's 35 s. A long poll waits what it asked for
    /// plus room for the round trip.
    public func pollPage(afterSeq: UInt64, waitMs: UInt64) async throws -> XCLoomPollPage {
        let data = try await sendHttp(
            method: "GET",
            pathAndQuery: "/v1/edge/rooms/\(roomId)/device-poll?after_seq=\(afterSeq)&wait_ms=\(waitMs)",
            kind: .poll(waitMs: waitMs)
        )
        return try XCLoomPollPage.parse(data, afterSeq: afterSeq)
    }

    private func cachedChunkFileURL(_ chunkId: String) -> URL? {
        let lower = chunkId.lowercased()
        guard Self.isValidSha256Hex(lower) else { return nil }
        return chunkCacheDir.appendingPathComponent(lower, isDirectory: false)
    }

    /// Decrypt and verify an AEAD-sealed chunk cached on disk under `Library/Caches/XCLoomChunks/<hmac>`.
    public func openCachedSealedChunk(
        chunkId: String,
        plainLen: Int,
        ciphertextLen: Int,
        sealedSeq: UInt64,
        sealedPartIdx: UInt16
    ) -> Data? {
        let maybeKeys: (SymmetricKey, SymmetricKey)? = lock.withLock {
            guard let k = sessionCipherMaterial, let mk = chunkMacKeyMaterial else { return nil }
            return (k, mk)
        }
        guard let (key, chunkMacKey) = maybeKeys else { return nil }
        let cref = ManifestChunkRef(
            chunkId: chunkId.lowercased(),
            plainLen: plainLen,
            ciphertextLen: ciphertextLen,
            sealedSeq: sealedSeq,
            sealedPartIdx: sealedPartIdx
        )
        return tryOpenChunkFromDiskCache(key: key, chunkMacKey: chunkMacKey, cref: cref)
    }

    private func tryOpenChunkFromDiskCache(
        key: SymmetricKey,
        chunkMacKey: SymmetricKey,
        cref: ManifestChunkRef
    ) -> Data? {
        guard let fileUrl = cachedChunkFileURL(cref.chunkId),
              let ct = try? Data(contentsOf: fileUrl),
              ct.count == cref.ciphertextLen else {
            return nil
        }
        guard let plain = try? decryptFrameNoCommit(
            key: key,
            direction: 0x01,
            frameKind: 0x03,
            seq: cref.sealedSeq,
            partIdx: cref.sealedPartIdx,
            ciphertextAndTag: ct
        ), plain.count == cref.plainLen else {
            return nil
        }
        let actualChunkId = Self.computeChunkIdHex(chunkMacKey: chunkMacKey, plain: plain)
        guard Self.constantTimeEqualsAscii(actualChunkId, cref.chunkId.lowercased()) else {
            return nil
        }
        try? FileManager.default.setAttributes([.modificationDate: Date()], ofItemAtPath: fileUrl.path)
        return plain
    }

    private func storeVerifiedChunkCiphertext(chunkId: String, ciphertext: Data) {
        guard let fileUrl = cachedChunkFileURL(chunkId) else { return }
        try? FileManager.default.createDirectory(at: chunkCacheDir, withIntermediateDirectories: true)
        try? ciphertext.write(to: fileUrl, options: .atomic)
        pruneDiskChunkCacheIfNeeded()
    }

    private func pruneDiskChunkCacheIfNeeded() {
        let fm = FileManager.default
        let keys: [URLResourceKey] = [.isRegularFileKey, .fileSizeKey, .contentModificationDateKey]
        guard let urls = try? fm.contentsOfDirectory(
            at: chunkCacheDir,
            includingPropertiesForKeys: keys,
            options: [.skipsHiddenFiles]
        ) else {
            return
        }
        struct Entry {
            let url: URL
            let size: Int
            let modified: Date
        }
        var entries: [Entry] = []
        var totalBytes = 0
        for u in urls {
            guard let vals = try? u.resourceValues(forKeys: Set(keys)),
                  vals.isRegularFile == true else {
                continue
            }
            let sz = vals.fileSize ?? 0
            totalBytes += sz
            entries.append(Entry(url: u, size: sz, modified: vals.contentModificationDate ?? .distantPast))
        }
        if entries.count <= Self.maxCachedChunkFiles && totalBytes <= Self.maxCachedChunkBytes {
            return
        }
        entries.sort { $0.modified < $1.modified }
        var countRem = entries.count
        for e in entries {
            if countRem <= Self.maxCachedChunkFiles && totalBytes <= Self.maxCachedChunkBytes {
                break
            }
            try? fm.removeItem(at: e.url)
            countRem -= 1
            totalBytes = max(0, totalBytes - e.size)
        }
    }

    public func openEnvelope(_ env: [String: Any]) async throws -> Data {
        do {
            return try await openEnvelopeVerified(env).payload
        } catch let failure as XCLoomEnvelopeOpenFailure {
            throw failure.underlying
        }
    }

    private final class AuthenticatedSeqMark: @unchecked Sendable {
        var seq: UInt64?
    }

    /// Open an envelope; failures are `XCLoomEnvelopeOpenFailure` telling whether the outer
    /// frame had passed AEAD before the failure.
    public func openEnvelopeVerified(_ env: [String: Any]) async throws -> XCLoomOpenedEnvelope {
        let mark = AuthenticatedSeqMark()
        do {
            return try await openEnvelopeStages(env, mark: mark)
        } catch {
            throw XCLoomEnvelopeOpenFailure(authenticatedSeq: mark.seq, underlying: error)
        }
    }

    private func openEnvelopeStages(_ env: [String: Any], mark: AuthenticatedSeqMark) async throws -> XCLoomOpenedEnvelope {
        guard let envRoom = env["room_id"] as? String, envRoom == roomId else {
            throw XCLoomTunnelError.malformedEnvelope("room_id mismatch")
        }
        let dirValid: Bool = {
            if let ds = env["direction"] as? String { return ds == "host_to_device" }
            if let dn = (env["direction"] as? NSNumber)?.intValue { return dn == 1 }
            return false
        }()
        guard dirValid else {
            throw XCLoomTunnelError.malformedEnvelope("unexpected RX direction")
        }

        guard let seq = (env["seq"] as? NSNumber)?.uint64Value, seq > 0,
              let partIdx = (env["part_idx"] as? NSNumber)?.uint16Value, partIdx == 0,
              let ctB64 = env["ciphertext_b64"] as? String,
              let ct = Self.decodeBase64Flexible(ctB64) else {
            throw XCLoomTunnelError.malformedEnvelope("missing required envelope fields")
        }

        let frameKind: String = {
            if let fk = env["frame_kind"] as? String { return fk }
            if let fn = (env["frame_kind"] as? NSNumber)?.intValue {
                if fn == 1 { return "inline" }
                if fn == 2 { return "chunked_manifest" }
            }
            return ""
        }()

        let (key, chunkMacKey): (SymmetricKey, SymmetricKey) = try lock.withLock {
            guard let k = sessionCipherMaterial, let mk = chunkMacKeyMaterial else {
                throw XCLoomTunnelError.unauthenticatedSession
            }
            try rxReplay.check(seq)
            return (k, mk)
        }

        if frameKind == "inline" {
            guard ct.count <= Self.inlineMaxCompressedBytes + 16 else {
                throw XCLoomTunnelError.payloadTooLarge(ct.count)
            }
            let compressedBytes = try decryptFrameNoCommit(
                key: key,
                direction: 0x01,
                frameKind: 0x01,
                seq: seq,
                partIdx: 0,
                ciphertextAndTag: ct
            )
            guard let metaB64 = env["meta_ciphertext_b64"] as? String,
                  let metaCt = Self.decodeBase64Flexible(metaB64) else {
                throw XCLoomTunnelError.aeadAuthenticationFailed
            }
            let metaPlain = try decryptFrameNoCommit(
                key: key,
                direction: 0x01,
                frameKind: 0x04,
                seq: seq,
                partIdx: 0,
                ciphertextAndTag: metaCt
            )
            guard let metaJson = try? JSONSerialization.jsonObject(with: metaPlain) as? [String: Any],
                  let rawLen = (metaJson["raw_len"] as? NSNumber)?.intValue,
                  let compressedLen = (metaJson["compressed_len"] as? NSNumber)?.intValue,
                  let encoding = metaJson["encoding"] as? String,
                  let plaintextSha = metaJson["plaintext_sha256"] as? String else {
                throw XCLoomTunnelError.aeadAuthenticationFailed
            }
            mark.seq = seq

            let raw = try Self.decompressPayload(
                encoded: compressedBytes,
                rawLen: rawLen,
                compressedLen: compressedLen,
                expectedShaHex: plaintextSha,
                encoding: encoding
            )

            let patchChain = try XCLoomPatchChainMeta.parse(from: metaJson["patch_chain"])
            try commitReplaySeq(seq)
            lock.withLock {
                lastDiskCacheHits = 0
                lastDownloadedChunks = 0
            }
            return XCLoomOpenedEnvelope(
                payload: raw,
                seq: seq,
                generation: (metaJson["generation"] as? NSNumber)?.uint64Value,
                patchChain: patchChain
            )
        } else if frameKind == "chunked_manifest" {
            let manifestPlain = try decryptFrameNoCommit(
                key: key,
                direction: 0x01,
                frameKind: 0x02,
                seq: seq,
                partIdx: 0,
                ciphertextAndTag: ct
            )
            mark.seq = seq
            guard let mJson = try? JSONSerialization.jsonObject(with: manifestPlain) as? [String: Any],
                  let rawLen = (mJson["raw_len"] as? NSNumber)?.intValue,
                  let compressedLen = (mJson["compressed_len"] as? NSNumber)?.intValue,
                  let encoding = mJson["encoding"] as? String,
                  let plaintextSha = mJson["plaintext_sha256"] as? String,
                  let rawChunks = mJson["chunks"] as? [[String: Any]],
                  !rawChunks.isEmpty, rawChunks.count <= Self.maxChunks else {
                throw XCLoomTunnelError.malformedEnvelope("invalid ChunkedPayloadManifest")
            }

            var refs: [ManifestChunkRef] = []
            refs.reserveCapacity(rawChunks.count)
            var uniqueById: [String: ManifestChunkRef] = [:]
            for rc in rawChunks {
                guard let cid = (rc["chunk_id"] as? String)?.lowercased(),
                      Self.isValidSha256Hex(cid),
                      let pLen = (rc["plain_len"] as? NSNumber)?.intValue,
                      pLen > 0, pLen <= Self.chunkPlaintextBytes,
                      let cLen = (rc["ciphertext_len"] as? NSNumber)?.intValue,
                      cLen >= 16, cLen <= Self.maxChunkCiphertextBytes,
                      let sSeq = (rc["sealed_seq"] as? NSNumber)?.uint64Value, sSeq > 0,
                      let sPart = (rc["sealed_part_idx"] as? NSNumber)?.uint16Value else {
                    throw XCLoomTunnelError.malformedEnvelope("invalid SealedChunkRef")
                }
                let cref = ManifestChunkRef(
                    chunkId: cid,
                    plainLen: pLen,
                    ciphertextLen: cLen,
                    sealedSeq: sSeq,
                    sealedPartIdx: sPart
                )
                refs.append(cref)
                if uniqueById[cid] == nil {
                    uniqueById[cid] = cref
                }
            }
            // The chunks must add up to the authenticated compressed length before anything is fetched.
            let declaredTotal = refs.reduce(0) { $0 + $1.plainLen }
            guard compressedLen > 0, compressedLen <= Self.maxChunks * Self.chunkPlaintextBytes,
                  declaredTotal == compressedLen,
                  rawLen >= 0, rawLen <= Self.maxRawPayloadBytes else {
                throw XCLoomTunnelError.lengthMismatch(
                    "manifest chunks add up to \(declaredTotal) bytes but compressed_len is \(compressedLen) (raw_len \(rawLen))"
                )
            }

            var plainById: [String: Data] = [:]
            var toDownload: [ManifestChunkRef] = []
            var cacheHits = 0
            for (cid, cref) in uniqueById {
                if let hitPlain = tryOpenChunkFromDiskCache(key: key, chunkMacKey: chunkMacKey, cref: cref) {
                    plainById[cid] = hitPlain
                    cacheHits += 1
                } else {
                    toDownload.append(cref)
                }
            }

            if !toDownload.isEmpty {
                let downloaded = try await downloadAndVerifyChunksConcurrently(
                    key: key,
                    chunkMacKey: chunkMacKey,
                    refs: toDownload
                )
                for (cid, plain, verifiedCt) in downloaded {
                    plainById[cid] = plain
                    storeVerifiedChunkCiphertext(chunkId: cid, ciphertext: verifiedCt)
                }
            }

            var reassembled = Data(capacity: min(compressedLen, 8 * 1024 * 1024))
            for cref in refs {
                guard let chunkPlain = plainById[cref.chunkId], chunkPlain.count == cref.plainLen else {
                    throw XCLoomTunnelError.lengthMismatch("missing or mismatched reassembled chunk \(cref.chunkId)")
                }
                reassembled.append(chunkPlain)
            }

            let raw = try Self.decompressPayload(
                encoded: reassembled,
                rawLen: rawLen,
                compressedLen: compressedLen,
                expectedShaHex: plaintextSha,
                encoding: encoding
            )

            let patchChain = try XCLoomPatchChainMeta.parse(from: mJson["patch_chain"])
            try commitReplaySeq(seq)
            lock.withLock {
                lastDiskCacheHits = cacheHits
                lastDownloadedChunks = toDownload.count
            }
            return XCLoomOpenedEnvelope(
                payload: raw,
                seq: seq,
                generation: (mJson["generation"] as? NSNumber)?.uint64Value,
                patchChain: patchChain
            )
        } else {
            throw XCLoomTunnelError.malformedEnvelope("unsupported outer frame_kind \(frameKind)")
        }
    }

    private func commitReplaySeq(_ seq: UInt64) throws {
        try lock.withLock {
            try rxReplay.check(seq)
            rxReplay.commit(seq)
        }
        notifySessionStateChanged()
    }

    private func downloadAndVerifyChunksConcurrently(
        key: SymmetricKey,
        chunkMacKey: SymmetricKey,
        refs: [ManifestChunkRef]
    ) async throws -> [(String, Data, Data)] {
        return try await withThrowingTaskGroup(of: (String, Data, Data).self) { group in
            var nextIdx = 0
            let initial = min(Self.parallelHttp2Streams, refs.count)
            while nextIdx < initial {
                let cref = refs[nextIdx]
                nextIdx += 1
                group.addTask {
                    let ct = try await self.sendHttp(
                        method: "GET",
                        pathAndQuery: "/v1/edge/rooms/\(self.roomId)/chunks/\(cref.chunkId)",
                        maxResponseBytes: Self.maxChunkCiphertextBytes
                    )
                    guard ct.count == cref.ciphertextLen else {
                        throw XCLoomTunnelError.lengthMismatch("chunk \(cref.chunkId) ct len \(ct.count) != \(cref.ciphertextLen)")
                    }
                    let plain = try self.decryptFrameNoCommit(
                        key: key,
                        direction: 0x01,
                        frameKind: 0x03,
                        seq: cref.sealedSeq,
                        partIdx: cref.sealedPartIdx,
                        ciphertextAndTag: ct
                    )
                    guard plain.count == cref.plainLen else {
                        throw XCLoomTunnelError.lengthMismatch("chunk \(cref.chunkId) plain len mismatch")
                    }
                    let computedCid = Self.computeChunkIdHex(chunkMacKey: chunkMacKey, plain: plain)
                    guard Self.constantTimeEqualsAscii(computedCid, cref.chunkId) else {
                        throw XCLoomTunnelError.sha256Mismatch
                    }
                    return (cref.chunkId, plain, ct)
                }
            }

            var results: [(String, Data, Data)] = []
            results.reserveCapacity(refs.count)
            while let item = try await group.next() {
                results.append(item)
                if nextIdx < refs.count {
                    let cref = refs[nextIdx]
                    nextIdx += 1
                    group.addTask {
                        let ct = try await self.sendHttp(
                            method: "GET",
                            pathAndQuery: "/v1/edge/rooms/\(self.roomId)/chunks/\(cref.chunkId)",
                            maxResponseBytes: Self.maxChunkCiphertextBytes
                        )
                        guard ct.count == cref.ciphertextLen else {
                            throw XCLoomTunnelError.lengthMismatch("chunk \(cref.chunkId) ct len \(ct.count) != \(cref.ciphertextLen)")
                        }
                        let plain = try self.decryptFrameNoCommit(
                            key: key,
                            direction: 0x01,
                            frameKind: 0x03,
                            seq: cref.sealedSeq,
                            partIdx: cref.sealedPartIdx,
                            ciphertextAndTag: ct
                        )
                        guard plain.count == cref.plainLen else {
                            throw XCLoomTunnelError.lengthMismatch("chunk \(cref.chunkId) plain len mismatch")
                        }
                        let computedCid = Self.computeChunkIdHex(chunkMacKey: chunkMacKey, plain: plain)
                        guard Self.constantTimeEqualsAscii(computedCid, cref.chunkId) else {
                            throw XCLoomTunnelError.sha256Mismatch
                        }
                        return (cref.chunkId, plain, ct)
                    }
                }
            }
            return results
        }
    }

    @discardableResult
    public func pushPayload(_ raw: Data) async throws -> XCLoomDevicePushSummary {
        let compressed = try Self.compressPayload(raw)
        let (key, chunkMacKey, seq): (SymmetricKey, SymmetricKey, UInt64) = try lock.withLock {
            guard let k = sessionCipherMaterial, let mk = chunkMacKeyMaterial else {
                throw XCLoomTunnelError.unauthenticatedSession
            }
            let s = nextTxSeq
            nextTxSeq += 1
            return (k, mk, s)
        }
        if let reserve = onTxSequenceReserved {
            guard reserve(exportSessionState()) else {
                throw XCLoomTunnelError.statePersistenceFailed(
                    "could not persist the outbound sequence number; refusing to send seq \(seq)"
                )
            }
        } else {
            notifySessionStateChanged()
        }

        if compressed.compressedLen <= Self.inlineMaxCompressedBytes {
            let ct = try sealFrame(
                key: key,
                direction: 0x02,
                frameKind: 0x01,
                seq: seq,
                partIdx: 0,
                plaintext: compressed.data
            )
            let metaObj: [String: Any] = [
                "raw_len": compressed.rawLen,
                "compressed_len": compressed.compressedLen,
                "plaintext_sha256": compressed.sha256Hex,
                "encoding": compressed.encoding
            ]
            let metaBytes = try xcSafeJSONDataThrowing(metaObj)
            let metaCt = try sealFrame(
                key: key,
                direction: 0x02,
                frameKind: 0x04,
                seq: seq,
                partIdx: 0,
                plaintext: metaBytes
            )
            let envObj: [String: Any] = [
                "room_id": roomId,
                "direction": "device_to_host",
                "frame_kind": "inline",
                "seq": seq,
                "part_idx": 0,
                "ciphertext_b64": ct.base64EncodedString(),
                "meta_ciphertext_b64": metaCt.base64EncodedString()
            ]
            let envBytes = try xcSafeJSONDataThrowing(envObj)
            _ = try await sendHttp(
                method: "POST",
                pathAndQuery: "/v1/edge/rooms/\(roomId)/device-to-host",
                contentType: "application/json",
                body: envBytes
            )
            return XCLoomDevicePushSummary(
                seq: seq,
                wireFrameKind: "inline",
                encoding: compressed.encoding,
                totalChunks: 0,
                uploadedChunks: 0,
                skippedChunks: 0
            )
        }

        let numChunks = (compressed.compressedLen + Self.chunkPlaintextBytes - 1) / Self.chunkPlaintextBytes
        guard numChunks <= Self.maxChunks else {
            throw XCLoomTunnelError.payloadTooLarge(compressed.compressedLen)
        }

        var slices: [(partIdx: UInt16, chunkId: String, plain: Data)] = []
        slices.reserveCapacity(numChunks)
        var uniqueIds: [String] = []
        var seenUnique = Set<String>()
        var idx: UInt16 = 0
        for part in Self.sliceChunks(from: compressed.data, chunkSize: Self.chunkPlaintextBytes) {
            let cid = Self.computeChunkIdHex(chunkMacKey: chunkMacKey, plain: part)
            slices.append((partIdx: idx, chunkId: cid, plain: part))
            if seenUnique.insert(cid).inserted {
                uniqueIds.append(cid)
            }
            idx += 1
        }

        let missReq = try xcSafeJSONDataThrowing(["chunk_ids": uniqueIds])
        let missResp = try await sendHttp(
            method: "POST",
            pathAndQuery: "/v1/edge/rooms/\(roomId)/chunks/missing",
            contentType: "application/json",
            body: missReq
        )
        let missingSet: Set<String> = {
            guard let mj = try? JSONSerialization.jsonObject(with: missResp) as? [String: Any],
                  let arr = mj["missing"] as? [String] else {
                return Set(uniqueIds)
            }
            return Set(arr.map { $0.lowercased() })
        }()

        var uploads: [(chunkId: String, ciphertext: Data, binding: UploadedChunkBinding)] = []
        var manifestRefs: [[String: Any]] = []
        manifestRefs.reserveCapacity(slices.count)
        var newlySealed: [String: UploadedChunkBinding] = [:]
        var skipped = 0

        for s in slices {
            let relayMissing = missingSet.contains(s.chunkId)
            if let samePush = newlySealed[s.chunkId] {
                skipped += 1
                manifestRefs.append([
                    "chunk_id": s.chunkId,
                    "plain_len": s.plain.count,
                    "ciphertext_len": samePush.ciphertextLen,
                    "sealed_seq": samePush.sealedSeq,
                    "sealed_part_idx": Int(samePush.sealedPartIdx)
                ])
                continue
            }
            let cachedBinding: UploadedChunkBinding? = lock.withLock {
                txUploadedChunks[s.chunkId]
            }
            if !relayMissing, let existing = cachedBinding {
                skipped += 1
                manifestRefs.append([
                    "chunk_id": s.chunkId,
                    "plain_len": s.plain.count,
                    "ciphertext_len": existing.ciphertextLen,
                    "sealed_seq": existing.sealedSeq,
                    "sealed_part_idx": Int(existing.sealedPartIdx)
                ])
                continue
            }

            let ct = try sealFrame(
                key: key,
                direction: 0x02,
                frameKind: 0x03,
                seq: seq,
                partIdx: s.partIdx,
                plaintext: s.plain
            )
            let binding = UploadedChunkBinding(
                sealedSeq: seq,
                sealedPartIdx: s.partIdx,
                ciphertextLen: ct.count
            )
            newlySealed[s.chunkId] = binding
            uploads.append((chunkId: s.chunkId, ciphertext: ct, binding: binding))
            manifestRefs.append([
                "chunk_id": s.chunkId,
                "plain_len": s.plain.count,
                "ciphertext_len": ct.count,
                "sealed_seq": seq,
                "sealed_part_idx": Int(s.partIdx)
            ])
        }

        if !uploads.isEmpty {
            try await uploadChunksConcurrently(uploads)
        }

        let manifestObj: [String: Any] = [
            "raw_len": compressed.rawLen,
            "compressed_len": compressed.compressedLen,
            "plaintext_sha256": compressed.sha256Hex,
            "encoding": compressed.encoding,
            "chunks": manifestRefs
        ]
        let manifestBytes = try xcSafeJSONDataThrowing(manifestObj)
        let manifestCt = try sealFrame(
            key: key,
            direction: 0x02,
            frameKind: 0x02,
            seq: seq,
            partIdx: 0,
            plaintext: manifestBytes
        )
        let envObj: [String: Any] = [
            "room_id": roomId,
            "direction": "device_to_host",
            "frame_kind": "chunked_manifest",
            "seq": seq,
            "part_idx": 0,
            "ciphertext_b64": manifestCt.base64EncodedString(),
            "chunk_ids": uniqueIds
        ]
        let envBytes = try xcSafeJSONDataThrowing(envObj)
        _ = try await sendHttp(
            method: "POST",
            pathAndQuery: "/v1/edge/rooms/\(roomId)/device-to-host",
            contentType: "application/json",
            body: envBytes
        )

        return XCLoomDevicePushSummary(
            seq: seq,
            wireFrameKind: "chunked_manifest",
            encoding: compressed.encoding,
            totalChunks: slices.count,
            uploadedChunks: uploads.count,
            skippedChunks: skipped
        )
    }

    private func uploadChunksConcurrently(_ items: [(chunkId: String, ciphertext: Data, binding: UploadedChunkBinding)]) async throws {
        let dirHeaders = [Self.directionHeader: Self.directionDeviceToHost]
        var recordedAny = false
        defer {
            if recordedAny {
                notifySessionStateChanged()
            }
        }
        try await withThrowingTaskGroup(of: (String, UploadedChunkBinding).self) { group in
            var nextIdx = 0
            let initial = min(Self.parallelHttp2Streams, items.count)
            while nextIdx < initial {
                let item = items[nextIdx]
                nextIdx += 1
                group.addTask {
                    _ = try await self.sendHttp(
                        method: "PUT",
                        pathAndQuery: "/v1/edge/rooms/\(self.roomId)/chunks/\(item.chunkId)",
                        contentType: "application/octet-stream",
                        body: item.ciphertext,
                        extraHeaders: dirHeaders
                    )
                    return (item.chunkId, item.binding)
                }
            }
            while let (cid, binding) = try await group.next() {
                lock.withLock {
                    txUploadedChunks[cid] = binding
                }
                recordedAny = true
                if nextIdx < items.count {
                    let item = items[nextIdx]
                    nextIdx += 1
                    group.addTask {
                        _ = try await self.sendHttp(
                            method: "PUT",
                            pathAndQuery: "/v1/edge/rooms/\(self.roomId)/chunks/\(item.chunkId)",
                            contentType: "application/octet-stream",
                            body: item.ciphertext,
                            extraHeaders: dirHeaders
                        )
                        return (item.chunkId, item.binding)
                    }
                }
            }
        }
    }
}
#endif
#endif
