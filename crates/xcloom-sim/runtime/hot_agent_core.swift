#if DEBUG
import Foundation
import Dispatch
import Network
import QuartzCore
import Darwin.Mach
import MachO
import ObjectiveC.runtime
#if canImport(UIKit)
import UIKit
#endif
#if canImport(SwiftUI)
import SwiftUI
#endif
#if canImport(CryptoKit) && canImport(Compression)
import CryptoKit
import Compression
#endif
#if canImport(MetricKit) && os(iOS)
import MetricKit
#endif
import Security

/// Finite floating-point & safe `JSONSerialization` helpers shared across the assembled hot-agent
/// runtime so non-finite `CGRect`/`Double` values never trigger an uncatchable Objective-C
/// `NSInvalidArgumentException`.
@inline(__always)
public func xcFinite(_ v: Double, fallback: Double = 0.0) -> Double {
    v.isFinite ? v : fallback
}

@inline(__always)
public func xcFinite(_ v: CGFloat, fallback: Double = 0.0) -> Double {
    let d = Double(v)
    return d.isFinite ? d : fallback
}

@inline(__always)
public func xcIsFiniteRect(_ r: CGRect) -> Bool {
    !r.isNull && !r.isInfinite
        && r.origin.x.isFinite && r.origin.y.isFinite
        && r.size.width.isFinite && r.size.height.isFinite
        && r.minX.isFinite && r.minY.isFinite
        && r.width.isFinite && r.height.isFinite
}

@inline(__always)
public func xcFiniteRect(_ r: CGRect) -> CGRect {
    xcIsFiniteRect(r) ? r : .zero
}

public func xcSafeJSONData(_ obj: Any, options: JSONSerialization.WritingOptions = []) -> Data? {
    guard JSONSerialization.isValidJSONObject(obj) else { return nil }
    return try? JSONSerialization.data(withJSONObject: obj, options: options)
}

public func xcSafeJSONDataThrowing(_ obj: Any, options: JSONSerialization.WritingOptions = []) throws -> Data {
    guard JSONSerialization.isValidJSONObject(obj) else {
        throw NSError(
            domain: "XCLoomJSON",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: "object contains non-JSON or non-finite values"]
        )
    }
    return try JSONSerialization.data(withJSONObject: obj, options: options)
}

/// C entry point invoked by `libXCLoomHotKernel.dylib`'s `__attribute__((constructor))`
/// bootstrapper so injected `.dev` apps auto-start `XCLoomHotAgent` with zero source edits.
@_cdecl("xcloom_device_hot_agent_autostart")
public func xcloomDeviceHotAgentAutostart() {
    XCLoomHotAgent.shared.start()
}

/// Outbound tunnel state exposed by `XCLoomHotAgent.shared.tunnelStatus` (also posted as
/// `XCLoomHotAgent.tunnelStatusDidChangeNotification` and logged via `NSLog`).
public enum XCLoomTunnelStatus: Equatable, CustomStringConvertible, Sendable {
    case idle
    case pairing(attempt: Int)
    case paired(roomId: String)
    case reconnecting(attempt: Int, lastError: String)
    case failed(reason: String)

    public var description: String {
        switch self {
        case .idle: return "idle"
        case .pairing(let n): return "pairing(attempt \(n))"
        case .paired(let r): return "paired(\(r))"
        case .reconnecting(let n, let e): return "reconnecting(attempt \(n)): \(e)"
        case .failed(let r): return "failed: \(r)"
        }
    }

    public var isPaired: Bool {
        if case .paired = self { return true }
        return false
    }

    public var isFailed: Bool {
        if case .failed = self { return true }
        return false
    }
}

/// Pairing configuration delivered out-of-band by the host (launch environment from
/// `xcloom dev --device tunnel`, `Info.plist`, or the `xcloom://edge-pair?...` deep link / QR code).
public struct XCLoomTunnelPairingConfig: Codable, Equatable, Sendable {
    public var relayUrl: String
    public var roomId: String
    public var roomToken: String
    public var pairSecret: String
    public var hostPubkeyB64: String?

    public init(relayUrl: String, roomId: String, roomToken: String, pairSecret: String, hostPubkeyB64: String?) {
        func clean(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }
        var url = clean(relayUrl)
        while url.hasSuffix("/") { url.removeLast() }
        self.relayUrl = url
        self.roomId = clean(roomId)
        self.roomToken = clean(roomToken)
        self.pairSecret = clean(pairSecret)
        let hp = hostPubkeyB64.map(clean)
        self.hostPubkeyB64 = (hp?.isEmpty == false) ? hp : nil
    }

    /// Parse `xcloom://pair?...` or `xcloom://edge-pair?...` with `relay`, `room`, `token`,
    /// `secret` and optional `host_pub` (returns nil for other URLs).
    public init?(pairingURL url: URL) {
        guard XCLoomHotAgent.isXCLoomPairingURL(url),
              let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return nil
        }
        var q: [String: String] = [:]
        for item in comps.queryItems ?? [] {
            if let v = item.value { q[item.name] = v }
        }
        guard let relay = q["relay"], let room = q["room"], let token = q["token"], let secret = q["secret"] else {
            return nil
        }
        self.init(relayUrl: relay, roomId: room, roomToken: token, pairSecret: secret, hostPubkeyB64: q["host_pub"])
    }

    public static func isLoopbackHost(_ rawHost: String) -> Bool {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count >= 2 {
            host = String(host.dropFirst().dropLast())
        }
        while host.hasSuffix(".") {
            host.removeLast()
        }
        if host.isEmpty { return false }
        if host == "localhost" || host.hasSuffix(".localhost") {
            return true
        }
        if host == "::1" || host == "::" || host == "0.0.0.0" {
            return true
        }
        var v4 = in_addr()
        if host.withCString({ inet_aton($0, &v4) }) != 0 {
            let ip = UInt32(bigEndian: v4.s_addr)
            return (ip >> 24) == 127 || ip == 0
        }
        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            let bytes = withUnsafeBytes(of: v6) { Array($0) }
            let first15Zero = bytes[0..<15].allSatisfy { $0 == 0 }
            if first15Zero && (bytes[15] == 0 || bytes[15] == 1) {
                return true
            }
            let isV4Mapped = bytes[0..<10].allSatisfy { $0 == 0 } && bytes[10] == 0xff && bytes[11] == 0xff
            if isV4Mapped && (bytes[12] == 127 || (bytes[12] == 0 && bytes[13] == 0 && bytes[14] == 0 && bytes[15] == 0)) {
                return true
            }
        }
        return false
    }

    /// Rejects room rotations that downgrade an existing `https://` pairing to `http://` or
    /// redirect a remote `https://` pairing to a loopback/localhost address.
    public static func rotationRelayError(
        from current: XCLoomTunnelPairingConfig,
        to next: XCLoomTunnelPairingConfig
    ) -> String? {
        guard let curURL = URL(string: current.relayUrl.trimmingCharacters(in: .whitespacesAndNewlines)),
              let curScheme = curURL.scheme?.lowercased(),
              let curHost = curURL.host?.lowercased(),
              !curHost.isEmpty else {
            return nil
        }
        guard let nextURL = URL(string: next.relayUrl.trimmingCharacters(in: .whitespacesAndNewlines)),
              let nextScheme = nextURL.scheme?.lowercased(),
              let nextHost = nextURL.host?.lowercased(),
              !nextHost.isEmpty else {
            return "rotate_room relay URL is invalid"
        }
        if curScheme == "https" && nextScheme != "https" {
            return "rotate_room cannot downgrade an https:// pairing to \(nextScheme)://"
        }
        if curScheme == "https" && !isLoopbackHost(curHost) && isLoopbackHost(nextHost) {
            return "rotate_room cannot redirect a remote https:// pairing to loopback host '\(nextHost)'"
        }
        return nil
    }

    public static func isAllowedRelayURL(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              let host = url.host?.lowercased(),
              !host.isEmpty else {
            return false
        }
        if scheme == "https" {
            return true
        }
        if scheme == "http" {
            return host == "127.0.0.1" || host == "localhost" || host == "::1"
        }
        return false
    }

    /// Returns a human-readable problem, or nil when the configuration is usable.
    public func validationError() -> String? {
        if !Self.isAllowedRelayURL(relayUrl) {
            return "relay URL must use https:// (plaintext http:// is only allowed for loopback 127.0.0.1/localhost dev relays)"
        }
        if roomId.isEmpty || roomToken.isEmpty {
            return "room id and room token are required"
        }
        return Self.pairSecretValidationError(pairSecret)
    }

    /// Mirror of `xcloom_core::edge_tunnel::validate_pair_secret` (>= 22 chars and >= 128 estimated bits):
    /// the relay sees `HMAC(secret, public values)`, so a weak secret could be brute-forced offline.
    public static func pairSecretValidationError(_ raw: String) -> String? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let bytes = Array(s.utf8)
        if bytes.isEmpty { return "pair secret is missing (XCLOOM_PAIR_SECRET / secret=)" }
        if bytes.count > 256 { return "pair secret exceeds 256 characters" }
        var lower = false, upper = false, digit = false, other = false
        for b in bytes {
            if b < 0x21 || b > 0x7e { return "pair secret must be printable ASCII without whitespace" }
            if b >= 0x61 && b <= 0x7a { lower = true }
            else if b >= 0x41 && b <= 0x5a { upper = true }
            else if b >= 0x30 && b <= 0x39 { digit = true }
            else { other = true }
        }
        var alphabet = 0
        if lower { alphabet += 26 }
        if upper { alphabet += 26 }
        if digit { alphabet += 10 }
        if other { alphabet += 2 }
        let distinct = Set(bytes).count
        if alphabet < 2 || distinct < 2 { return "pair secret is too weak" }
        let effective = max(2, min(alphabet, distinct * 4))
        let bits = Double(bytes.count) * log2(Double(effective))
        if bytes.count < 22 || bits < 128 {
            return "pair secret is too weak (~\(Int(bits)) bits, need >= 128 bits and >= 22 chars)"
        }
        return nil
    }
}

public struct XCLoomUploadedChunkBinding: Codable, Equatable, Sendable {
    public var sealedSeq: UInt64
    public var sealedPartIdx: UInt16
    public var ciphertextLen: Int

    public init(sealedSeq: UInt64, sealedPartIdx: UInt16, ciphertextLen: Int) {
        self.sealedSeq = sealedSeq
        self.sealedPartIdx = sealedPartIdx
        self.ciphertextLen = ciphertextLen
    }
}

/// Session progress persisted across app restarts so a relaunched app resumes the same room without
/// reusing AES-GCM nonces (`nextTxSeq`) or re-applying already processed patches (replay window).
public struct XCLoomTunnelSessionState: Codable, Equatable, Sendable {
    public var nextTxSeq: UInt64 = 1
    public var rxHighestSeq: UInt64 = 0
    public var rxBitmapLo: UInt64 = 0
    public var rxBitmapHi: UInt64 = 0
    public var uploadedChunks: [String: XCLoomUploadedChunkBinding] = [:]

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case nextTxSeq
        case rxHighestSeq
        case rxBitmapLo
        case rxBitmapHi
        case uploadedChunks
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.nextTxSeq = try c.decodeIfPresent(UInt64.self, forKey: .nextTxSeq) ?? 1
        self.rxHighestSeq = try c.decodeIfPresent(UInt64.self, forKey: .rxHighestSeq) ?? 0
        self.rxBitmapLo = try c.decodeIfPresent(UInt64.self, forKey: .rxBitmapLo) ?? 0
        self.rxBitmapHi = try c.decodeIfPresent(UInt64.self, forKey: .rxBitmapHi) ?? 0
        self.uploadedChunks = try c.decodeIfPresent([String: XCLoomUploadedChunkBinding].self, forKey: .uploadedChunks) ?? [:]
    }
}

struct XCLoomPersistedTunnelProgress: Codable, Equatable {
    var relayUrl: String
    var roomId: String
    var session: XCLoomTunnelSessionState
    var afterRelaySeq: UInt64
}

/// Persistence for the agent: the device ECDH key, pairing config, and per-room monotonic tunnel
/// progress live in the Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) with a
/// container-local install marker (`install-marker-v1.bin`) so deleting and reinstalling the app
/// wipes stale Keychain keys and never reuses AES-GCM nonces or resets anti-replay windows.
/// `XCLOOM_AGENT_STATE_DIR` forces file-only storage in that directory (tests / isolated hosts).
final class XCLoomAgentStore: @unchecked Sendable {
    static let shared = XCLoomAgentStore()
    static let keychainService = "dev.xcloom.hot-agent"
    static let deviceKeyAccount = "device-key-v1"
    static let pairingConfigAccount = "pairing-config-v1"
    private static let progressFile = "tunnel-progress-v1.json"
    private static let installMarkerFile = "install-marker-v1.bin"

    private let lock = NSLock()
    private var installGuardChecked = false

    private var explicitDir: URL? {
        let raw = ProcessInfo.processInfo.environment["XCLOOM_AGENT_STATE_DIR"]?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return raw.isEmpty ? nil : URL(fileURLWithPath: raw, isDirectory: true)
    }

    var stateDir: URL {
        if let d = explicitDir { return d }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        return base.appendingPathComponent("XCLoomHotAgent", isDirectory: true)
    }

    private var useKeychain: Bool { explicitDir == nil }

    private func keychainQuery(_ account: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: account
        ]
        #if os(macOS)
        q[kSecUseDataProtectionKeychain as String] = true
        #endif
        return q
    }

    private func fileURL(_ name: String) -> URL {
        stateDir.appendingPathComponent(name, isDirectory: false)
    }

    private func writeFileAtomically(_ data: Data, to url: URL) -> Bool {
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
            NSLog("[XCLoomHotAgent] cannot persist %@: %@", url.lastPathComponent, "\(error)")
            return false
        }
    }

    private func readKeychainDataLocked(_ account: String) -> Data? {
        var q = keychainQuery(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        if SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data {
            return d
        }
        return nil
    }

    private func writeKeychainDataLocked(_ account: String, _ data: Data) -> Bool {
        let q = keychainQuery(account)
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    private func deleteKeychainDataLocked(_ account: String) {
        let q = keychainQuery(account)
        SecItemDelete(q as CFDictionary)
    }

    /// Detect app delete + reinstall: on iOS, Keychain items survive deletion while container files
    /// disappear. If the container-local marker and progress file are both absent while Keychain
    /// holds a prior device key, wipe the stale device key and pairing config so a fresh ECDH
    /// keypair and pairing are required and old room keys/nonces are never reused from seq=1.
    private func ensureInstallGuardLocked() {
        guard useKeychain, !installGuardChecked else { return }
        installGuardChecked = true
        let markerURL = fileURL(Self.installMarkerFile)
        let fm = FileManager.default
        if !fm.fileExists(atPath: markerURL.path) {
            let hadLocalProgress = fm.fileExists(atPath: fileURL(Self.progressFile).path)
            if !hadLocalProgress {
                let hadKeychainIdentity = (readKeychainDataLocked(Self.deviceKeyAccount) != nil)
                    || (readKeychainDataLocked(Self.pairingConfigAccount) != nil)
                if hadKeychainIdentity {
                    NSLog("[XCLoomHotAgent] fresh app container detected with prior Keychain identity; rotating device key to prevent AES-GCM nonce reuse")
                    deleteKeychainDataLocked(Self.deviceKeyAccount)
                    deleteKeychainDataLocked(Self.pairingConfigAccount)
                }
            }
            var markerBytes = [UInt8](repeating: 0, count: 32)
            let rc = SecRandomCopyBytes(kSecRandomDefault, markerBytes.count, &markerBytes)
            let markerData = (rc == errSecSuccess)
                ? Data(markerBytes)
                : Data(UUID().uuidString.utf8)
            _ = writeFileAtomically(markerData, to: markerURL)
        }
    }

    private static func progressAccountKey(relayUrl: String, roomId: String) -> String {
        let combined = "\(relayUrl)|\(roomId)"
        #if canImport(CryptoKit)
        let digest = SHA256.hash(data: Data(combined.utf8))
        let prefix = digest.prefix(12).map { String(format: "%02x", $0) }.joined()
        return "tunnel-progress-v1-\(prefix)"
        #else
        var h: UInt64 = 1469598103934665603
        for b in combined.utf8 {
            h ^= UInt64(b)
            h &*= 1099511628211
        }
        return String(format: "tunnel-progress-v1-%016llx", h)
        #endif
    }

    static func mergeSessionState(
        _ base: XCLoomTunnelSessionState,
        with incoming: XCLoomTunnelSessionState
    ) -> XCLoomTunnelSessionState {
        var merged = base
        merged.nextTxSeq = max(max(merged.nextTxSeq, 1), max(incoming.nextTxSeq, 1))
        if incoming.rxHighestSeq > merged.rxHighestSeq {
            let shift = incoming.rxHighestSeq - merged.rxHighestSeq
            var oldLo = merged.rxBitmapLo
            var oldHi = merged.rxBitmapHi
            if merged.rxHighestSeq == 0 || shift >= 128 {
                oldLo = 0
                oldHi = 0
            } else if shift >= 64 {
                oldHi = oldLo << (shift - 64)
                oldLo = 0
            } else {
                oldHi = (oldHi << shift) | (oldLo >> (64 - shift))
                oldLo = oldLo << shift
            }
            merged.rxHighestSeq = incoming.rxHighestSeq
            merged.rxBitmapLo = incoming.rxBitmapLo | oldLo
            merged.rxBitmapHi = incoming.rxBitmapHi | oldHi
        } else if incoming.rxHighestSeq == merged.rxHighestSeq {
            merged.rxBitmapLo |= incoming.rxBitmapLo
            merged.rxBitmapHi |= incoming.rxBitmapHi
        } else if incoming.rxHighestSeq > 0 {
            let diff = merged.rxHighestSeq - incoming.rxHighestSeq
            if diff < 128 {
                var shiftedLo: UInt64 = 0
                var shiftedHi: UInt64 = 0
                if diff < 64 {
                    shiftedLo = incoming.rxBitmapLo << diff
                    shiftedHi = (incoming.rxBitmapHi << diff) | (diff == 0 ? 0 : (incoming.rxBitmapLo >> (64 - diff)))
                } else {
                    shiftedHi = incoming.rxBitmapLo << (diff - 64)
                }
                merged.rxBitmapLo |= shiftedLo
                merged.rxBitmapHi |= shiftedHi
            }
        }
        for (cid, binding) in incoming.uploadedChunks {
            if let existing = merged.uploadedChunks[cid] {
                if binding.sealedSeq >= existing.sealedSeq {
                    merged.uploadedChunks[cid] = binding
                }
            } else {
                merged.uploadedChunks[cid] = binding
            }
        }
        return merged
    }

    static func mergeProgress(
        _ a: XCLoomPersistedTunnelProgress,
        _ b: XCLoomPersistedTunnelProgress
    ) -> XCLoomPersistedTunnelProgress {
        XCLoomPersistedTunnelProgress(
            relayUrl: a.relayUrl,
            roomId: a.roomId,
            session: mergeSessionState(a.session, with: b.session),
            afterRelaySeq: max(a.afterRelaySeq, b.afterRelaySeq)
        )
    }

    func readSecret(_ account: String) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        ensureInstallGuardLocked()
        if useKeychain, let d = readKeychainDataLocked(account) {
            return d
        }
        return try? Data(contentsOf: fileURL(account + ".bin"))
    }

    @discardableResult
    func writeSecret(_ account: String, _ data: Data) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        ensureInstallGuardLocked()
        if useKeychain && writeKeychainDataLocked(account, data) {
            try? FileManager.default.removeItem(at: fileURL(account + ".bin"))
            return true
        }
        return writeFileAtomically(data, to: fileURL(account + ".bin"))
    }

    @discardableResult
    func savePairingConfig(_ cfg: XCLoomTunnelPairingConfig) -> Bool {
        guard let data = try? JSONEncoder().encode(cfg) else { return false }
        return writeSecret(Self.pairingConfigAccount, data)
    }

    func loadPairingConfig() -> XCLoomTunnelPairingConfig? {
        guard let data = readSecret(Self.pairingConfigAccount) else { return nil }
        return try? JSONDecoder().decode(XCLoomTunnelPairingConfig.self, from: data)
    }

    private func loadProgressLocked(relayUrl: String, roomId: String) -> XCLoomPersistedTunnelProgress? {
        ensureInstallGuardLocked()
        var best: XCLoomPersistedTunnelProgress? = nil
        if useKeychain {
            let kcAccount = Self.progressAccountKey(relayUrl: relayUrl, roomId: roomId)
            if let kcData = readKeychainDataLocked(kcAccount),
               let kcProg = try? JSONDecoder().decode(XCLoomPersistedTunnelProgress.self, from: kcData),
               kcProg.roomId == roomId, kcProg.relayUrl == relayUrl {
                best = kcProg
            }
        }
        if let fileData = try? Data(contentsOf: fileURL(Self.progressFile)),
           let fileProg = try? JSONDecoder().decode(XCLoomPersistedTunnelProgress.self, from: fileData),
           fileProg.roomId == roomId, fileProg.relayUrl == relayUrl {
            best = best.map { Self.mergeProgress($0, fileProg) } ?? fileProg
        }
        return best
    }

    func loadProgress(for cfg: XCLoomTunnelPairingConfig) -> XCLoomPersistedTunnelProgress? {
        lock.lock()
        defer { lock.unlock() }
        return loadProgressLocked(relayUrl: cfg.relayUrl, roomId: cfg.roomId)
    }

    /// Merge and persist; `persisted` is false when neither the Keychain nor the file took it.
    @discardableResult
    func saveProgress(_ p: XCLoomPersistedTunnelProgress) -> (progress: XCLoomPersistedTunnelProgress, persisted: Bool) {
        lock.lock()
        defer { lock.unlock() }
        let merged = loadProgressLocked(relayUrl: p.relayUrl, roomId: p.roomId)
            .map { Self.mergeProgress($0, p) } ?? p
        guard let data = try? JSONEncoder().encode(merged) else { return (merged, false) }
        var keychainOk = false
        if useKeychain {
            let kcAccount = Self.progressAccountKey(relayUrl: merged.relayUrl, roomId: merged.roomId)
            keychainOk = writeKeychainDataLocked(kcAccount, data)
        }
        let fileOk = writeFileAtomically(data, to: fileURL(Self.progressFile))
        return (merged, keychainOk || fileOk)
    }
}

/// Process-wide serialized recorder merging monotonically against persisted Keychain/disk progress
/// so overlapping restarts or crashes can never regress `nextTxSeq`, replay window, or `afterRelaySeq`.
final class XCLoomTunnelProgressRecorder: @unchecked Sendable {
    static let shared = XCLoomTunnelProgressRecorder(store: XCLoomAgentStore.shared)

    private let lock = NSLock()
    private let store: XCLoomAgentStore
    private var byRoom: [String: XCLoomPersistedTunnelProgress] = [:]

    init(store: XCLoomAgentStore) {
        self.store = store
    }

    private static func roomKey(relayUrl: String, roomId: String) -> String {
        "\(relayUrl)|\(roomId)"
    }

    func snapshot(for config: XCLoomTunnelPairingConfig) -> XCLoomPersistedTunnelProgress {
        lock.lock()
        defer { lock.unlock() }
        let key = Self.roomKey(relayUrl: config.relayUrl, roomId: config.roomId)
        let persisted = store.loadProgress(for: config)
        let base = byRoom[key]
        let resolved: XCLoomPersistedTunnelProgress
        switch (base, persisted) {
        case (let a?, let b?):
            resolved = XCLoomAgentStore.mergeProgress(a, b)
        case (let a?, nil):
            resolved = a
        case (nil, let b?):
            resolved = b
        case (nil, nil):
            resolved = XCLoomPersistedTunnelProgress(
                relayUrl: config.relayUrl,
                roomId: config.roomId,
                session: XCLoomTunnelSessionState(),
                afterRelaySeq: 0
            )
        }
        byRoom[key] = resolved
        return resolved
    }

    @discardableResult
    func update(for config: XCLoomTunnelPairingConfig, session: XCLoomTunnelSessionState) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let key = Self.roomKey(relayUrl: config.relayUrl, roomId: config.roomId)
        let current = byRoom[key] ?? store.loadProgress(for: config) ?? XCLoomPersistedTunnelProgress(
            relayUrl: config.relayUrl,
            roomId: config.roomId,
            session: XCLoomTunnelSessionState(),
            afterRelaySeq: 0
        )
        var next = current
        next.session = XCLoomAgentStore.mergeSessionState(current.session, with: session)
        let saved = store.saveProgress(next)
        byRoom[key] = saved.progress
        return saved.persisted
    }

    func update(for config: XCLoomTunnelPairingConfig, afterRelaySeq: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        let key = Self.roomKey(relayUrl: config.relayUrl, roomId: config.roomId)
        let current = byRoom[key] ?? store.loadProgress(for: config) ?? XCLoomPersistedTunnelProgress(
            relayUrl: config.relayUrl,
            roomId: config.roomId,
            session: XCLoomTunnelSessionState(),
            afterRelaySeq: 0
        )
        if afterRelaySeq > current.afterRelaySeq {
            var next = current
            next.afterRelaySeq = afterRelaySeq
            byRoom[key] = store.saveProgress(next).progress
        }
    }
}

public struct XCLoomBranchTeardownSummary: Sendable, Equatable {
    public let branchId: String
    public let generation: UInt64
    public let cancelledTasks: Int
    public let removedObservers: Int
    public let teardownHooksRan: Int

    public init(
        branchId: String,
        generation: UInt64,
        cancelledTasks: Int,
        removedObservers: Int,
        teardownHooksRan: Int
    ) {
        self.branchId = branchId
        self.generation = generation
        self.cancelledTasks = cancelledTasks
        self.removedObservers = removedObservers
        self.teardownHooksRan = teardownHooksRan
    }
}

public final class XCLoomBranchLifecycleToken: @unchecked Sendable {
    public let branchId: String
    public let generation: UInt64

    private let lock = NSLock()
    private var cancelled: Bool = false
    private var taskCancels: [@Sendable () -> Void] = []
    private var observers: [(NotificationCenter, NSObjectProtocol)] = []
    private var teardownHooks: [@Sendable () -> Void] = []

    public init(branchId: String, generation: UInt64) {
        self.branchId = branchId
        self.generation = generation
    }

    public var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    public func registerTask<Success, Failure>(_ task: Task<Success, Failure>) {
        let cancelFn: @Sendable () -> Void = { task.cancel() }
        var cancelNow = false
        lock.lock()
        if cancelled {
            cancelNow = true
        } else {
            taskCancels.append(cancelFn)
        }
        lock.unlock()
        if cancelNow {
            cancelFn()
        }
    }

    @discardableResult
    public func spawnTask<Success: Sendable>(
        priority: TaskPriority? = nil,
        operation: @escaping @Sendable () async -> Success
    ) -> Task<Success, Never> {
        let task = Task(priority: priority, operation: operation)
        registerTask(task)
        return task
    }

    public func registerObserver(
        _ observer: NSObjectProtocol,
        center: NotificationCenter = .default
    ) {
        var removeNow = false
        lock.lock()
        if cancelled {
            removeNow = true
        } else {
            observers.append((center, observer))
        }
        lock.unlock()
        if removeNow {
            center.removeObserver(observer)
        }
    }

    private static func runHookOnMainThread(_ hook: @Sendable () -> Void) {
        if Thread.isMainThread {
            hook()
        } else {
            DispatchQueue.main.sync(execute: hook)
        }
    }

    public func registerTeardown(_ hook: @escaping @Sendable () -> Void) {
        var runNow = false
        lock.lock()
        if cancelled {
            runNow = true
        } else {
            teardownHooks.append(hook)
        }
        lock.unlock()
        if runNow {
            Self.runHookOnMainThread(hook)
        }
    }

    @discardableResult
    public func cancelAll() -> XCLoomBranchTeardownSummary {
        lock.lock()
        if cancelled {
            lock.unlock()
            return XCLoomBranchTeardownSummary(
                branchId: branchId,
                generation: generation,
                cancelledTasks: 0,
                removedObservers: 0,
                teardownHooksRan: 0
            )
        }
        cancelled = true
        let tasks = taskCancels
        let obs = observers
        let hooks = teardownHooks
        taskCancels.removeAll()
        observers.removeAll()
        teardownHooks.removeAll()
        lock.unlock()

        for cancelFn in tasks {
            cancelFn()
        }
        for (center, observer) in obs {
            center.removeObserver(observer)
        }
        if !hooks.isEmpty {
            Self.runHookOnMainThread {
                for hook in hooks {
                    hook()
                }
            }
        }
        return XCLoomBranchTeardownSummary(
            branchId: branchId,
            generation: generation,
            cancelledTasks: tasks.count,
            removedObservers: obs.count,
            teardownHooksRan: hooks.count
        )
    }
}

public final class XCLoomBranchTaskRegistry: @unchecked Sendable {
    public static let shared = XCLoomBranchTaskRegistry()

    private let lock = NSLock()
    private var currentToken: XCLoomBranchLifecycleToken

    public init(initialBranchId: String = "baseline") {
        self.currentToken = XCLoomBranchLifecycleToken(branchId: initialBranchId, generation: 0)
    }

    public var activeToken: XCLoomBranchLifecycleToken {
        lock.lock()
        defer { lock.unlock() }
        return currentToken
    }

    public func beginBranchSwitch(
        to branchId: String,
        generation: UInt64
    ) -> (previous: XCLoomBranchTeardownSummary, next: XCLoomBranchLifecycleToken) {
        let next = XCLoomBranchLifecycleToken(branchId: branchId, generation: generation)
        lock.lock()
        let prev = currentToken
        currentToken = next
        lock.unlock()
        let summary = prev.cancelAll()
        return (summary, next)
    }
}

/// Directory resolution helper for `Library/XCLoomBranches` (honoring `XCLOOM_BRANCHES_STATE_DIR`
/// in isolated tests while defaulting to `<AppSandbox>/Library/XCLoomBranches` on physical devices).
public enum XCLoomBranchesPaths {
    public static var branchesStateDir: URL {
        if let raw = ProcessInfo.processInfo.environment["XCLOOM_BRANCHES_STATE_DIR"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty {
            return URL(fileURLWithPath: raw, isDirectory: true)
        }
        let lib = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true).appendingPathComponent("Library", isDirectory: true)
        return lib.appendingPathComponent("XCLoomBranches", isDirectory: true)
    }

    public static var activeStateFileURL: URL {
        branchesStateDir.appendingPathComponent("active_state.json", isDirectory: false)
    }

    public static var pendingOtaStateFileURL: URL {
        branchesStateDir.appendingPathComponent("pending_ota_state.json", isDirectory: false)
    }

    public static var outboxDirURL: URL {
        branchesStateDir.appendingPathComponent("outbox", isDirectory: true)
    }

    public static var chunkCacheDirURL: URL {
        if let raw = ProcessInfo.processInfo.environment["XCLOOM_CHUNK_CACHE_DIR"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty {
            return URL(fileURLWithPath: raw, isDirectory: true)
        }
        let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        return base.appendingPathComponent("XCLoomChunks", isDirectory: true)
    }
}

/// Startup branch/sandbox/API configuration resolved on unplugged cold launches from `SIMCTL_CHILD_*`
/// / `XCLOOM_*` env vars, `Library/XCLoomBranches/active_state.json`, or `.dev` `Info.plist`
/// (`XCLoomActiveBranch`, `XCLoomApiBaseUrl`).
public struct XCLoomColdLaunchBranchConfig: Codable, Equatable, Sendable {
    public var branchId: String
    public var sandboxDir: String?
    public var apiBaseUrl: String?
    public var apiRewriteHosts: [String]?
    public var dylibPath: String?
    public var agentSessionId: String?
    /// Where the branch code lives: `"dylib"` (load `dylibPath`), `"binary"` (this binary was
    /// built for the branch), `"none"` (data-only switch). Nil in states written before this field.
    public var code: String?
    /// True when `branchId` came from `active_state.json` rather than the launch environment or `Info.plist`.
    public var restoredFromState: Bool = false

    enum CodingKeys: String, CodingKey {
        case branchId, sandboxDir, apiBaseUrl, apiRewriteHosts, dylibPath, agentSessionId, code
    }

    public init(
        branchId: String = "baseline",
        sandboxDir: String? = nil,
        apiBaseUrl: String? = nil,
        apiRewriteHosts: [String]? = nil,
        dylibPath: String? = nil,
        agentSessionId: String? = nil,
        code: String? = nil
    ) {
        self.branchId = branchId
        self.sandboxDir = sandboxDir
        self.apiBaseUrl = apiBaseUrl
        self.apiRewriteHosts = Self.normalizeApiRewriteHosts(apiRewriteHosts)
        self.dylibPath = dylibPath
        self.agentSessionId = agentSessionId
        self.code = code
    }

    static func normalizeApiRewriteHosts(_ raw: [String]?) -> [String]? {
        guard let raw = raw else { return nil }
        var out: [String] = []
        var seen = Set<String>()
        for entry in raw {
            for piece in entry.split(separator: ",") {
                let cleaned = piece.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if !cleaned.isEmpty && seen.insert(cleaned).inserted {
                    out.append(cleaned)
                }
            }
        }
        return out.isEmpty ? nil : out
    }

    static func parseApiRewriteHostsValue(_ raw: Any?) -> [String]? {
        if let arr = raw as? [String] {
            return normalizeApiRewriteHosts(arr)
        }
        if let str = raw as? String {
            return normalizeApiRewriteHosts([str])
        }
        return nil
    }

    private static func extractMachHeaderUUID(_ rawHdr: UnsafeRawPointer) -> String? {
        guard UInt(bitPattern: rawHdr) % UInt(MemoryLayout<mach_header_64>.alignment) == 0 else {
            return nil
        }
        let mh = rawHdr.assumingMemoryBound(to: mach_header_64.self).pointee
        guard mh.magic == MH_MAGIC_64 else { return nil }
        let cmdsBase = rawHdr.advanced(by: MemoryLayout<mach_header_64>.size)
        let sizeofcmds = UInt64(mh.sizeofcmds)
        let minLoadCmdSize = UInt64(MemoryLayout<load_command>.size)
        let uuidCmdSize = UInt64(MemoryLayout<uuid_command>.size)
        var offset: UInt64 = 0
        for _ in 0..<mh.ncmds {
            guard offset <= sizeofcmds, sizeofcmds - offset >= minLoadCmdSize else { break }
            let cmdPtr = cmdsBase.advanced(by: Int(offset))
            let lc = cmdPtr.assumingMemoryBound(to: load_command.self).pointee
            let cmdSize = UInt64(lc.cmdsize)
            guard cmdSize >= minLoadCmdSize, cmdSize <= sizeofcmds - offset else { break }
            if lc.cmd == UInt32(LC_UUID) && cmdSize >= uuidCmdSize {
                let uc = cmdPtr.assumingMemoryBound(to: uuid_command.self).pointee
                return UUID(uuid: uc.uuid).uuidString.uppercased()
            }
            offset += cmdSize
        }
        return nil
    }

    private static func machHeaderLinksDebugDylib(_ rawHdr: UnsafeRawPointer, expectedName: String) -> Bool {
        guard !expectedName.isEmpty,
              UInt(bitPattern: rawHdr) % UInt(MemoryLayout<mach_header_64>.alignment) == 0 else {
            return false
        }
        let mh = rawHdr.assumingMemoryBound(to: mach_header_64.self).pointee
        guard mh.magic == MH_MAGIC_64 else { return false }
        let rpathRef = "@rpath/\(expectedName)"
        let execRef = "@executable_path/\(expectedName)"
        let loaderRef = "@loader_path/\(expectedName)"
        let cmdsBase = rawHdr.advanced(by: MemoryLayout<mach_header_64>.size)
        let sizeofcmds = UInt64(mh.sizeofcmds)
        let minLoadCmdSize = UInt64(MemoryLayout<load_command>.size)
        let dylibCmdSize = UInt64(MemoryLayout<dylib_command>.size)
        var offset: UInt64 = 0
        for _ in 0..<mh.ncmds {
            guard offset <= sizeofcmds, sizeofcmds - offset >= minLoadCmdSize else { break }
            let cmdPtr = cmdsBase.advanced(by: Int(offset))
            let lc = cmdPtr.assumingMemoryBound(to: load_command.self).pointee
            let cmdSize = UInt64(lc.cmdsize)
            guard cmdSize >= minLoadCmdSize, cmdSize <= sizeofcmds - offset else { break }
            // Match LC_LOAD_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB.
            if (lc.cmd == 0x0000_000c || lc.cmd == 0x0000_0020 || lc.cmd == 0x8000_0018
                || lc.cmd == 0x8000_001f || lc.cmd == 0x8000_0023),
               cmdSize >= dylibCmdSize {
                let dc = cmdPtr.assumingMemoryBound(to: dylib_command.self).pointee
                let nameOff = UInt64(dc.dylib.name.offset)
                if nameOff >= dylibCmdSize && nameOff < cmdSize {
                    let maxLen = Int(cmdSize - nameOff)
                    let strBase = cmdPtr.advanced(by: Int(nameOff)).assumingMemoryBound(to: UInt8.self)
                    var actualLen = 0
                    while actualLen < maxLen && strBase[actualLen] != 0 {
                        actualLen += 1
                    }
                    let buf = UnsafeBufferPointer(start: strBase, count: actualLen)
                    if let loadPath = String(bytes: buf, encoding: .utf8),
                       loadPath == expectedName || loadPath == rpathRef || loadPath == execRef || loadPath == loaderRef {
                        return true
                    }
                }
            }
            offset += cmdSize
        }
        return false
    }

    private static func stripPrivatePrefix(_ path: String) -> String {
        if path.hasPrefix("/private/var/") || path.hasPrefix("/private/tmp/") || path.hasPrefix("/private/etc/") {
            return String(path.dropFirst("/private".count))
        }
        return path
    }

    public static func currentHostMachOUUID() -> String? {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        typealias HostUuidFn = @convention(c) () -> UnsafePointer<CChar>?
        if let sym = dlsym(rtldDefault, "xcloom_two_layer_active_code_path"),
           let cPath = unsafeBitCast(sym, to: HostUuidFn.self)() {
            let activePath = String(cString: cPath).trimmingCharacters(in: .whitespacesAndNewlines)
            if !activePath.isEmpty {
                let targetNorm = stripPrivatePrefix(activePath)
                let imgCount = _dyld_image_count()
                for dIdx in 0..<imgCount {
                    guard let dHdr = _dyld_get_image_header(dIdx) else { continue }
                    let dmh = dHdr.withMemoryRebound(to: mach_header_64.self, capacity: 1) { $0.pointee }
                    guard dmh.magic == MH_MAGIC_64 && dmh.filetype == UInt32(MH_DYLIB) else { continue }
                    guard let dName = _dyld_get_image_name(dIdx) else { continue }
                    if stripPrivatePrefix(String(cString: dName)) == targetNorm,
                       let codeUuid = extractMachHeaderUUID(UnsafeRawPointer(dHdr)) {
                        return codeUuid
                    }
                }
            }
        }
        if let sym = dlsym(rtldDefault, "xcloom_branch_host_uuid"),
           let cStr = unsafeBitCast(sym, to: HostUuidFn.self)() {
            let s = String(cString: cStr).trimmingCharacters(in: .whitespacesAndNewlines)
            if !s.isEmpty {
                return s.uppercased()
            }
        }
        // Pure read-only Swift fallback when `branch_runtime.c` is not linked (for example
        // `xcloom device export-agent` in Xcode `ENABLE_DEBUG_DYLIB = YES` targets).
        let imgCount = _dyld_image_count()
        for idx in 0..<imgCount {
            guard let rawHdr = _dyld_get_image_header(idx) else { continue }
            let mh = rawHdr.withMemoryRebound(to: mach_header_64.self, capacity: 1) { $0.pointee }
            guard mh.magic == MH_MAGIC_64 && mh.filetype == UInt32(MH_EXECUTE) else { continue }
            if let cName = _dyld_get_image_name(idx) {
                let execPath = String(cString: cName)
                let execName = (execPath as NSString).lastPathComponent
                if !execName.isEmpty && !execName.hasSuffix(".debug.dylib") {
                    let expectedName = "\(execName).debug.dylib"
                    if machHeaderLinksDebugDylib(UnsafeRawPointer(rawHdr), expectedName: expectedName) {
                        let targetNorm = stripPrivatePrefix("\(execPath).debug.dylib")
                        for dIdx in 0..<imgCount {
                            guard let dHdr = _dyld_get_image_header(dIdx) else { continue }
                            let dmh = dHdr.withMemoryRebound(to: mach_header_64.self, capacity: 1) { $0.pointee }
                            guard dmh.magic == MH_MAGIC_64 && dmh.filetype == UInt32(MH_DYLIB) else { continue }
                            guard let dName = _dyld_get_image_name(dIdx) else { continue }
                            if stripPrivatePrefix(String(cString: dName)) == targetNorm,
                               let dbgUuid = extractMachHeaderUUID(UnsafeRawPointer(dHdr)) {
                                return dbgUuid
                            }
                        }
                    }
                }
            }
            return extractMachHeaderUUID(UnsafeRawPointer(rawHdr))
        }
        return nil
    }

    public static func resolve(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        infoPlist: [String: Any]? = Bundle.main.infoDictionary,
        activeStateURL: URL? = nil
    ) -> XCLoomColdLaunchBranchConfig {
        func nonEmpty(_ s: String?) -> String? {
            guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else {
                return nil
            }
            return t
        }
        func envVal(_ plain: String, _ simctl: String) -> String? {
            nonEmpty(environment[plain]) ?? nonEmpty(environment[simctl])
        }

        let stateURL = activeStateURL ?? XCLoomBranchesPaths.activeStateFileURL
        var stateJson: [String: Any]? = nil
        if let raw = try? Data(contentsOf: stateURL),
           let parsed = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any] {
            if let recordedUuid = nonEmpty(parsed["host_uuid"] as? String),
               let currentUuid = Self.currentHostMachOUUID(),
               recordedUuid.caseInsensitiveCompare(currentUuid) != .orderedSame {
                try? FileManager.default.removeItem(at: stateURL)
            } else {
                stateJson = parsed
            }
        }

        let branchId = envVal("XCLOOM_BRANCH_ID", "SIMCTL_CHILD_XCLOOM_BRANCH_ID")
            ?? envVal("XCLOOM_ACTIVE_BRANCH_ID", "SIMCTL_CHILD_XCLOOM_ACTIVE_BRANCH_ID")
            ?? nonEmpty(stateJson?["branch_id"] as? String)
            ?? nonEmpty(stateJson?["active_branch"] as? String)
            ?? nonEmpty(infoPlist?["XCLoomActiveBranch"] as? String)
            ?? "baseline"

        let apiBaseUrl = envVal("XCLOOM_API_BASE_URL", "SIMCTL_CHILD_XCLOOM_API_BASE_URL")
            ?? envVal("XCLOOM_BRANCH_BACKEND_URL", "SIMCTL_CHILD_XCLOOM_BRANCH_BACKEND_URL")
            ?? nonEmpty(stateJson?["api_base_url"] as? String)
            ?? nonEmpty(stateJson?["backend_url"] as? String)
            ?? nonEmpty(infoPlist?["XCLoomApiBaseUrl"] as? String)
            ?? nonEmpty(infoPlist?["XCLoomApiBaseURL"] as? String)

        let apiRewriteHosts = parseApiRewriteHostsValue(
            envVal("XCLOOM_API_REWRITE_HOSTS", "SIMCTL_CHILD_XCLOOM_API_REWRITE_HOSTS")
        )
            ?? parseApiRewriteHostsValue(stateJson?["api_rewrite_hosts"])
            ?? parseApiRewriteHostsValue(infoPlist?["XCLoomApiRewriteHosts"])

        let sandboxDir = envVal("XCLOOM_ACTIVE_SANDBOX_DIR", "SIMCTL_CHILD_XCLOOM_ACTIVE_SANDBOX_DIR")
            ?? nonEmpty(stateJson?["sandbox_dir"] as? String)
            ?? nonEmpty(infoPlist?["XCLoomActiveSandboxDir"] as? String)

        let dylibPath = envVal("XCLOOM_BRANCH_BUNDLE_DYLIB", "SIMCTL_CHILD_XCLOOM_BRANCH_BUNDLE_DYLIB")
            ?? nonEmpty(stateJson?["dylib_path"] as? String)

        let agentSessionId = envVal("XCLOOM_AGENT_SESSION_ID", "SIMCTL_CHILD_XCLOOM_AGENT_SESSION_ID")
            ?? nonEmpty(stateJson?["agent_session_id"] as? String)
            ?? nonEmpty(infoPlist?["XCLoomAgentSessionId"] as? String)

        var cfg = XCLoomColdLaunchBranchConfig(
            branchId: branchId,
            sandboxDir: sandboxDir,
            apiBaseUrl: apiBaseUrl,
            apiRewriteHosts: apiRewriteHosts,
            dylibPath: dylibPath,
            agentSessionId: agentSessionId,
            code: nonEmpty(stateJson?["code"] as? String)
        )
        // `XCLOOM_ACTIVE_BRANCH_ID` may have been exported by the branch runtime from this same
        // state file, so only the explicit launch variable counts as a launch-environment branch.
        let stateBranch = nonEmpty(stateJson?["branch_id"] as? String) ?? nonEmpty(stateJson?["active_branch"] as? String)
        cfg.restoredFromState = stateBranch == branchId
            && envVal("XCLOOM_BRANCH_ID", "SIMCTL_CHILD_XCLOOM_BRANCH_ID") == nil
        return cfg
    }

    public func persist(to url: URL? = nil) {
        let dst = url ?? XCLoomBranchesPaths.activeStateFileURL
        var obj: [String: Any] = ["branch_id": branchId]
        if let hostUuid = Self.currentHostMachOUUID(), !hostUuid.isEmpty {
            obj["host_uuid"] = hostUuid
        }
        if let sb = sandboxDir, !sb.isEmpty { obj["sandbox_dir"] = sb }
        if let api = apiBaseUrl, !api.isEmpty { obj["api_base_url"] = api }
        if let hosts = Self.normalizeApiRewriteHosts(apiRewriteHosts), !hosts.isEmpty {
            obj["api_rewrite_hosts"] = hosts
        }
        if let dl = dylibPath, !dl.isEmpty, !dl.contains("/tmp/patch_") {
            obj["dylib_path"] = dl
        }
        if let sess = agentSessionId, !sess.isEmpty { obj["agent_session_id"] = sess }
        if let code = code, !code.isEmpty { obj["code"] = code }
        guard let data = xcSafeJSONData(obj, options: [.sortedKeys]) else {
            return
        }
        _ = xcloomWriteProtected(data, to: dst)
    }
}

/// Persisted route stack + branch metadata written to `Library/XCLoomBranches/pending_ota_state.json`
/// before an `itms-services://` OTA / cold-relaunch switch and restored on relaunch.
public struct XCLoomPendingOtaState: Codable, Equatable, Sendable {
    public var branchId: String
    public var routeStack: [String]
    public var apiBaseUrl: String?
    public var apiRewriteHosts: [String]?
    public var sandboxDir: String?
    public var agentSessionId: String?
    public var otaManifestUrl: String?
    public var savedAtUnixMs: Int64

    enum CodingKeys: String, CodingKey {
        case branchId = "branch_id"
        case routeStack = "route_stack"
        case apiBaseUrl = "api_base_url"
        case apiRewriteHosts = "api_rewrite_hosts"
        case sandboxDir = "sandbox_dir"
        case agentSessionId = "agent_session_id"
        case otaManifestUrl = "ota_manifest_url"
        case savedAtUnixMs = "saved_at_unix_ms"
    }

    public init(
        branchId: String,
        routeStack: [String],
        apiBaseUrl: String? = nil,
        apiRewriteHosts: [String]? = nil,
        sandboxDir: String? = nil,
        agentSessionId: String? = nil,
        otaManifestUrl: String? = nil,
        savedAtUnixMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000.0)
    ) {
        self.branchId = branchId
        self.routeStack = routeStack
        self.apiBaseUrl = apiBaseUrl
        self.apiRewriteHosts = XCLoomColdLaunchBranchConfig.normalizeApiRewriteHosts(apiRewriteHosts)
        self.sandboxDir = sandboxDir
        self.agentSessionId = agentSessionId
        self.otaManifestUrl = otaManifestUrl
        self.savedAtUnixMs = savedAtUnixMs
    }

    @discardableResult
    public func persist(to url: URL? = nil) -> URL {
        let dst = url ?? XCLoomBranchesPaths.pendingOtaStateFileURL
        try? FileManager.default.createDirectory(
            at: dst.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        if let data = try? JSONEncoder().encode(self) {
            #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
            try? data.write(to: dst, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            #else
            try? data.write(to: dst, options: [.atomic])
            #endif
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: dst.path)
        }
        return dst
    }

    public static func consume(from url: URL? = nil) -> XCLoomPendingOtaState? {
        let src = url ?? XCLoomBranchesPaths.pendingOtaStateFileURL
        guard let data = try? Data(contentsOf: src),
              let decoded = try? JSONDecoder().decode(XCLoomPendingOtaState.self, from: data) else {
            return nil
        }
        try? FileManager.default.removeItem(at: src)
        return decoded
    }
}

/// Thread-safe in-memory runtime configuration store for branch routing and tunnel state.
/// Seeded from launch environment once during startup hydration and updated atomically on
/// branch switches so CFNetwork `URLProtocol` hooks and background workers never touch
/// `getenv` or `ProcessInfo.processInfo.environment` concurrently with environment writes.
public final class XCLoomRuntimeConfigStore: @unchecked Sendable {
    public static let shared = XCLoomRuntimeConfigStore()

    private let lock = NSLock()
    private var seeded = false
    private var _apiBaseUrl: String?
    private var _branchBackendUrl: String?
    private var _apiRewriteHosts: [String] = []
    private var _activeBranchId: String?
    private var _activeSandboxDir: String?
    private var _tunnelUrl: String?

    private static func clean(_ raw: String?) -> String? {
        guard let t = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else {
            return nil
        }
        return t
    }

    private static func normalizeApiBase(_ raw: String?) -> String? {
        guard var s = clean(raw) else { return nil }
        while s.hasSuffix("/") { s.removeLast() }
        return s.isEmpty ? nil : s
    }

    private static func readEnv(_ env: [String: String], _ plain: String, _ simctl: String? = nil) -> String? {
        if let v = clean(env[plain]) { return v }
        if let simctl, let v = clean(env[simctl]) { return v }
        return nil
    }

    private func seedIfNeededLocked() {
        guard !seeded else { return }
        seeded = true
        let env = ProcessInfo.processInfo.environment
        if _apiBaseUrl == nil {
            _apiBaseUrl = Self.normalizeApiBase(
                Self.readEnv(env, "XCLOOM_API_BASE_URL", "SIMCTL_CHILD_XCLOOM_API_BASE_URL")
            )
        }
        if _branchBackendUrl == nil {
            _branchBackendUrl = Self.normalizeApiBase(
                Self.readEnv(env, "XCLOOM_BRANCH_BACKEND_URL", "SIMCTL_CHILD_XCLOOM_BRANCH_BACKEND_URL")
            ) ?? _apiBaseUrl
        }
        if _apiRewriteHosts.isEmpty,
           let raw = Self.readEnv(env, "XCLOOM_API_REWRITE_HOSTS", "SIMCTL_CHILD_XCLOOM_API_REWRITE_HOSTS"),
           let parsed = XCLoomColdLaunchBranchConfig.parseApiRewriteHostsValue(raw) {
            _apiRewriteHosts = parsed
        }
        if _activeBranchId == nil {
            _activeBranchId = Self.readEnv(env, "XCLOOM_ACTIVE_BRANCH_ID", "SIMCTL_CHILD_XCLOOM_ACTIVE_BRANCH_ID")
        }
        if _activeSandboxDir == nil {
            _activeSandboxDir = Self.readEnv(env, "XCLOOM_ACTIVE_SANDBOX_DIR", "SIMCTL_CHILD_XCLOOM_ACTIVE_SANDBOX_DIR")
        }
        if _tunnelUrl == nil {
            _tunnelUrl = Self.clean(Self.readEnv(env, "XCLOOM_TUNNEL_URL", "SIMCTL_CHILD_XCLOOM_TUNNEL_URL"))
        }
    }

    /// Seed from the process launch environment (called once during single-threaded startup hydration).
    func seedFromLaunchEnvironment(_ env: [String: String] = ProcessInfo.processInfo.environment) {
        let (hostsForC, tunnelForC): (String?, String?) = lock.withLock {
            seeded = true
            _apiBaseUrl = Self.normalizeApiBase(
                Self.readEnv(env, "XCLOOM_API_BASE_URL", "SIMCTL_CHILD_XCLOOM_API_BASE_URL")
            )
            _branchBackendUrl = Self.normalizeApiBase(
                Self.readEnv(env, "XCLOOM_BRANCH_BACKEND_URL", "SIMCTL_CHILD_XCLOOM_BRANCH_BACKEND_URL")
            ) ?? _apiBaseUrl
            if let raw = Self.readEnv(env, "XCLOOM_API_REWRITE_HOSTS", "SIMCTL_CHILD_XCLOOM_API_REWRITE_HOSTS"),
               let parsed = XCLoomColdLaunchBranchConfig.parseApiRewriteHostsValue(raw) {
                _apiRewriteHosts = parsed
            } else {
                _apiRewriteHosts = []
            }
            _activeBranchId = Self.readEnv(env, "XCLOOM_ACTIVE_BRANCH_ID", "SIMCTL_CHILD_XCLOOM_ACTIVE_BRANCH_ID")
            _activeSandboxDir = Self.readEnv(env, "XCLOOM_ACTIVE_SANDBOX_DIR", "SIMCTL_CHILD_XCLOOM_ACTIVE_SANDBOX_DIR")
            _tunnelUrl = Self.clean(Self.readEnv(env, "XCLOOM_TUNNEL_URL", "SIMCTL_CHILD_XCLOOM_TUNNEL_URL"))
            let hosts = _apiRewriteHosts.isEmpty ? nil : _apiRewriteHosts.joined(separator: ",")
            return (hosts, _tunnelUrl)
        }
        if let h = hostsForC {
            XCLoomBranchRuntimeCall.setApiRewriteHosts(h)
        }
        if let t = tunnelForC {
            XCLoomBranchRuntimeCall.setTunnelUrl(t)
        }
    }

    public var apiBaseUrl: String? {
        lock.withLock {
            seedIfNeededLocked()
            return _apiBaseUrl
        }
    }

    public var branchBackendUrl: String? {
        lock.withLock {
            seedIfNeededLocked()
            return _branchBackendUrl
        }
    }

    public var apiRewriteHosts: [String] {
        lock.withLock {
            seedIfNeededLocked()
            return _apiRewriteHosts
        }
    }

    public var apiRewriteHostsString: String? {
        let hosts = apiRewriteHosts
        return hosts.isEmpty ? nil : hosts.joined(separator: ",")
    }

    public var activeBranchId: String? {
        lock.withLock {
            seedIfNeededLocked()
            return _activeBranchId
        }
    }

    public var activeSandboxDir: String? {
        lock.withLock {
            seedIfNeededLocked()
            return _activeSandboxDir
        }
    }

    public var tunnelUrl: String? {
        lock.withLock {
            seedIfNeededLocked()
            return _tunnelUrl
        }
    }

    func setTunnelUrl(_ url: String?) {
        let cleaned = Self.clean(url)
        lock.withLock {
            seedIfNeededLocked()
            _tunnelUrl = cleaned
        }
        XCLoomBranchRuntimeCall.setTunnelUrl(cleaned)
    }

    func clearBranchRouting() {
        lock.withLock {
            seeded = true
            _apiBaseUrl = nil
            _branchBackendUrl = nil
            _apiRewriteHosts = []
            _activeBranchId = nil
            _activeSandboxDir = nil
        }
        XCLoomBranchRuntimeCall.setApiRewriteHosts(nil)
    }

    func setApiRewriteHosts(_ hosts: [String]?) {
        let normalized = XCLoomColdLaunchBranchConfig.normalizeApiRewriteHosts(hosts) ?? []
        lock.withLock {
            seedIfNeededLocked()
            _apiRewriteHosts = normalized
        }
        XCLoomBranchRuntimeCall.setApiRewriteHosts(normalized.isEmpty ? nil : normalized.joined(separator: ","))
    }

    func hydrateBranchDefaults(
        branchId: String?,
        apiBaseUrl: String?,
        apiRewriteHosts: [String]?,
        sandboxDir: String?
    ) {
        let normalizedHosts = XCLoomColdLaunchBranchConfig.normalizeApiRewriteHosts(apiRewriteHosts) ?? []
        let hostsForC: String? = lock.withLock {
            seedIfNeededLocked()
            if let b = Self.clean(branchId), _activeBranchId == nil {
                _activeBranchId = b
            }
            if let api = Self.normalizeApiBase(apiBaseUrl) {
                if _apiBaseUrl == nil { _apiBaseUrl = api }
                if _branchBackendUrl == nil { _branchBackendUrl = api }
            }
            if !normalizedHosts.isEmpty, _apiRewriteHosts.isEmpty {
                _apiRewriteHosts = normalizedHosts
            }
            if let sb = Self.clean(sandboxDir), _activeSandboxDir == nil {
                _activeSandboxDir = sb
            }
            return _apiRewriteHosts.isEmpty ? nil : _apiRewriteHosts.joined(separator: ",")
        }
        XCLoomBranchRuntimeCall.setApiRewriteHosts(hostsForC)
    }

    func updateBranchRouting(
        activeBranchId: String?? = nil,
        apiBaseUrl: String?? = nil,
        branchBackendUrl: String?? = nil,
        apiRewriteHosts: [String]?? = nil,
        activeSandboxDir: String?? = nil
    ) {
        var pushHosts = false
        var hostsForC: String? = nil
        lock.withLock {
            seedIfNeededLocked()
            if let b = activeBranchId {
                _activeBranchId = Self.clean(b)
            }
            if let api = apiBaseUrl {
                _apiBaseUrl = Self.normalizeApiBase(api)
            }
            if let backend = branchBackendUrl {
                _branchBackendUrl = Self.normalizeApiBase(backend)
            }
            if let hostsOpt = apiRewriteHosts {
                let normalized = XCLoomColdLaunchBranchConfig.normalizeApiRewriteHosts(hostsOpt) ?? []
                _apiRewriteHosts = normalized
                pushHosts = true
                hostsForC = normalized.isEmpty ? nil : normalized.joined(separator: ",")
            }
            if let sb = activeSandboxDir {
                _activeSandboxDir = Self.clean(sb)
            }
        }
        if pushHosts {
            XCLoomBranchRuntimeCall.setApiRewriteHosts(hostsForC)
        }
    }
}

// `XCLoomHotAgentApiRewriteProtocol` (optional `URLSession` swizzling for branch API rewriting
// and opt-in network blackbox recording) lives in `libXCLoomDevOverlay.dylib`
// (`hot_agent_edge_handle.swift`), never in `libXCLoomHotKernel.dylib`.

public struct XCLoomBranchSwitchMetadata: Sendable, Equatable {
    /// Target branch; nil means "stay on the current branch" (a plain hot patch).
    public let branchId: String?
    public let switchGear: String?
    public let layoutChanged: Bool
    public let entitlementsChanged: Bool
    public let changedTypes: [String]
    public let otaReasons: [String]
    public let apiBaseUrl: String?
    public let apiRewriteHosts: [String]
    public let sandboxDir: String?
    public let otaManifestUrl: String?
    public let agentSessionId: String?
    public let chunkIds: [String]
    public let dylibSha256: String?
    public let dylibEncoding: String?
    public let displayName: String?
    public let commit: String?
    /// `LC_UUID` of the binary an OTA fallback installs; it confirms the pending branch on first launch.
    public let targetHostUuid: String?

    public init(
        branchId: String? = nil,
        switchGear: String? = nil,
        layoutChanged: Bool = false,
        entitlementsChanged: Bool = false,
        changedTypes: [String] = [],
        otaReasons: [String] = [],
        apiBaseUrl: String? = nil,
        apiRewriteHosts: [String] = [],
        sandboxDir: String? = nil,
        otaManifestUrl: String? = nil,
        agentSessionId: String? = nil,
        chunkIds: [String] = [],
        dylibSha256: String? = nil,
        dylibEncoding: String? = nil,
        displayName: String? = nil,
        commit: String? = nil,
        targetHostUuid: String? = nil
    ) {
        self.displayName = displayName
        self.commit = commit
        self.targetHostUuid = targetHostUuid
        self.branchId = branchId
        self.switchGear = switchGear
        self.layoutChanged = layoutChanged
        self.entitlementsChanged = entitlementsChanged
        self.changedTypes = changedTypes
        self.otaReasons = otaReasons
        self.apiBaseUrl = apiBaseUrl
        self.apiRewriteHosts = apiRewriteHosts
        self.sandboxDir = sandboxDir
        self.otaManifestUrl = otaManifestUrl
        self.agentSessionId = agentSessionId
        self.chunkIds = chunkIds
        self.dylibSha256 = dylibSha256
        self.dylibEncoding = dylibEncoding
    }

    public var needsFullOta: Bool {
        if layoutChanged || entitlementsChanged || !changedTypes.isEmpty || !otaReasons.isEmpty {
            return true
        }
        if let gear = switchGear?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
            return gear == "module_shadow" || gear == "incremental_ota"
        }
        return false
    }

    public var needsColdRelaunch: Bool {
        return needsFullOta
    }

    /// Branch code is only loaded in process when the host classified the switch as
    /// `in_process_dylib`; a missing or unknown gear is refused.
    public var isExplicitInProcessGear: Bool {
        switchGear?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "in_process_dylib"
    }

    public var fallbackReasons: [String] {
        var reasons: [String] = []
        if layoutChanged && changedTypes.isEmpty {
            reasons.append("stored-property struct/class layout changed")
        }
        for ty in changedTypes {
            reasons.append("stored-property layout changed: \(ty)")
        }
        if entitlementsChanged && otaReasons.isEmpty {
            reasons.append("entitlements or signing capabilities changed")
        }
        reasons.append(contentsOf: otaReasons)
        if reasons.isEmpty, needsFullOta, switchGear != nil {
            reasons.append("This branch requires a fresh build install")
        }
        return reasons
    }

    private static func parseBool(_ raw: String?) -> Bool {
        guard let v = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return false
        }
        return v == "1" || v == "true" || v == "yes"
    }

    private static func parseCsv(_ raw: String?) -> [String] {
        guard let raw = raw else { return [] }
        return raw
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    public static func from(
        headers: [String: String] = [:],
        payloadJson: [String: Any]? = nil
    ) -> XCLoomBranchSwitchMetadata {
        let branchId = ((payloadJson?["branch_id"] as? String) ?? headers["x-xcloom-branch-id"])
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .flatMap { $0.isEmpty ? nil : $0 }
        let gear: String? = {
            if let s = payloadJson?["switch_gear"] as? String, !s.isEmpty {
                return s
            }
            if let dict = payloadJson?["switch_gear"] as? [String: Any],
               let g = dict["gear"] as? String, !g.isEmpty {
                return g
            }
            return headers["x-xcloom-switch-gear"]
        }()
        let layoutChanged = (payloadJson?["layout_changed"] as? Bool ?? false)
            || (payloadJson?["needs_full_ota"] as? Bool ?? false)
            || parseBool(headers["x-xcloom-layout-changed"])
            || parseBool(headers["x-xcloom-needs-full-ota"])
        let entitlementsChanged = (payloadJson?["entitlements_changed"] as? Bool ?? false)
            || parseBool(headers["x-xcloom-entitlements-changed"])
        var changedTypes = (payloadJson?["changed_types"] as? [String])
            ?? (payloadJson?["changed_layout_types"] as? [String])
            ?? []
        if changedTypes.isEmpty,
           let dict = payloadJson?["switch_gear"] as? [String: Any],
           let ct = dict["changed_types"] as? [String] {
            changedTypes = ct
        }
        if changedTypes.isEmpty {
            changedTypes = parseCsv(headers["x-xcloom-changed-types"])
        }
        var otaReasons = (payloadJson?["ota_reasons"] as? [String])
            ?? (payloadJson?["fallback_reasons"] as? [String])
            ?? []
        if otaReasons.isEmpty,
           let dict = payloadJson?["switch_gear"] as? [String: Any],
           let rs = dict["reasons"] as? [String] {
            otaReasons = rs
        }
        if otaReasons.isEmpty {
            otaReasons = parseCsv(headers["x-xcloom-ota-reasons"])
        }
        let apiBaseUrl = (payloadJson?["api_base_url"] as? String)
            ?? (payloadJson?["api_base_override"] as? String)
            ?? headers["x-xcloom-api-base-url"]
        let apiRewriteHosts: [String] = {
            if let arr = payloadJson?["api_rewrite_hosts"] as? [String] {
                return arr
                    .flatMap { parseCsv($0) }
                    .map { $0.lowercased() }
            }
            if let csv = payloadJson?["api_rewrite_hosts"] as? String {
                return parseCsv(csv).map { $0.lowercased() }
            }
            return parseCsv(headers["x-xcloom-api-rewrite-hosts"]).map { $0.lowercased() }
        }()
        let sandboxDir = (payloadJson?["sandbox_dir"] as? String)
            ?? headers["x-xcloom-sandbox-dir"]
        let otaManifestUrl = (payloadJson?["ota_manifest_url"] as? String)
            ?? headers["x-xcloom-ota-manifest-url"]
        let agentSessionId = (payloadJson?["agent_session_id"] as? String)
            ?? headers["x-xcloom-agent-session-id"]
        let chunkIds = (payloadJson?["chunk_ids"] as? [String])
            ?? parseCsv(headers["x-xcloom-chunk-ids"])
        let dylibSha256 = (payloadJson?["dylib_sha256"] as? String)
            ?? headers["x-xcloom-dylib-sha256"]
        let dylibEncoding = (payloadJson?["dylib_encoding"] as? String)
            ?? headers["x-xcloom-dylib-encoding"]
        let targetHostUuid = (payloadJson?["target_host_uuid"] as? String)
            ?? (payloadJson?["host_uuid"] as? String)
            ?? headers["x-xcloom-target-host-uuid"]

        return XCLoomBranchSwitchMetadata(
            branchId: branchId,
            switchGear: gear,
            layoutChanged: layoutChanged,
            entitlementsChanged: entitlementsChanged,
            changedTypes: changedTypes,
            otaReasons: otaReasons,
            apiBaseUrl: apiBaseUrl,
            apiRewriteHosts: apiRewriteHosts,
            sandboxDir: sandboxDir,
            otaManifestUrl: otaManifestUrl,
            agentSessionId: agentSessionId,
            chunkIds: chunkIds,
            dylibSha256: dylibSha256,
            dylibEncoding: dylibEncoding,
            displayName: (payloadJson?["display_name"] as? String) ?? headers["x-xcloom-branch-display-name"],
            commit: (payloadJson?["commit"] as? String) ?? headers["x-xcloom-branch-commit"],
            targetHostUuid: targetHostUuid
        )
    }
}

#if canImport(SwiftUI)
public final class XCLoomBranchRootModel: ObservableObject {
    @Published public private(set) var activeBranchId: String
    @Published public private(set) var branchGeneration: UInt64
    /// Stable view identity that ONLY changes on an explicit branch switch (never on same-branch
    /// hot-reload patches), so SwiftUI `@State` / `@StateObject` / `@Observable` storage survives
    /// every normal hot reload intact.
    @Published public private(set) var branchSwitchIdentity: String
    @Published public private(set) var rootView: AnyView
    private var rootFactory: (XCLoomBranchLifecycleToken) -> AnyView

    public init<Content: View>(
        initialBranchId: String = "baseline",
        token: XCLoomBranchLifecycleToken = XCLoomBranchTaskRegistry.shared.activeToken,
        @ViewBuilder root: @escaping (XCLoomBranchLifecycleToken) -> Content
    ) {
        self.activeBranchId = initialBranchId
        self.branchGeneration = token.generation
        self.branchSwitchIdentity = initialBranchId
        let erasedFactory: (XCLoomBranchLifecycleToken) -> AnyView = { tok in
            AnyView(root(tok))
        }
        self.rootFactory = erasedFactory
        self.rootView = erasedFactory(token)
    }

    public func setRootBuilder<Content: View>(
        @ViewBuilder _ builder: @escaping (XCLoomBranchLifecycleToken) -> Content
    ) {
        self.rootFactory = { tok in AnyView(builder(tok)) }
    }

    public func remount(
        branchId: String,
        generation: UInt64,
        token: XCLoomBranchLifecycleToken
    ) {
        self.activeBranchId = branchId
        self.branchGeneration = generation
        self.branchSwitchIdentity = "\(branchId)#\(generation)"
        self.rootView = self.rootFactory(token)
    }
}

public struct XCLoomBranchRootContainerView: View {
    @ObservedObject public var model: XCLoomBranchRootModel

    public init(model: XCLoomBranchRootModel) {
        self.model = model
    }

    public var body: some View {
        model.rootView.id(model.branchSwitchIdentity)
    }
}

#if canImport(UIKit)
public final class XCLoomBranchRootHostingController: UIHostingController<XCLoomBranchRootContainerView> {
    public let branchModel: XCLoomBranchRootModel

    public init<Content: View>(
        initialBranchId: String = "baseline",
        @ViewBuilder root: @escaping (XCLoomBranchLifecycleToken) -> Content
    ) {
        let token = XCLoomBranchTaskRegistry.shared.activeToken
        let model = XCLoomBranchRootModel(
            initialBranchId: initialBranchId,
            token: token,
            root: root
        )
        self.branchModel = model
        super.init(rootView: XCLoomBranchRootContainerView(model: model))
        XCLoomHotAgent.shared.registerBranchRootHost(self)
    }

    @available(*, unavailable)
    required dynamic init?(coder aDecoder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    public func swapRoot(
        branchId: String,
        generation: UInt64,
        token: XCLoomBranchLifecycleToken
    ) {
        let apply = {
            self.branchModel.remount(branchId: branchId, generation: generation, token: token)
            self.rootView = XCLoomBranchRootContainerView(model: self.branchModel)
            self.view.setNeedsLayout()
            self.view.layoutIfNeeded()
        }
        if Thread.isMainThread {
            apply()
        } else {
            DispatchQueue.main.sync(execute: apply)
        }
    }
}
#endif
#endif

public final class XCLoomHotAgent: NSObject, @unchecked Sendable {
    public static let shared = XCLoomHotAgent()
    public static let hotReloadNotification = Notification.Name("XCLoomHotReloadNotification")
    public static let didHotReloadDylibNotification = Notification.Name("XCLoomDidHotReloadDylib")
    public static let didHotReloadResourcesNotification = Notification.Name("XCLoomDidHotReloadResources")
    public static let tunnelStatusDidChangeNotification = Notification.Name("XCLoomTunnelStatusDidChange")
    public static let branchDidSwitchNotification = Notification.Name("XCLoomBranchDidSwitch")
    public static let branchNeedsFullOtaNotification = Notification.Name("XCLoomBranchNeedsFullOta")
    public static let didRestorePendingOtaStateNotification = Notification.Name("XCLoomDidRestorePendingOtaState")

    private static let maxHeaderBytes: Int = 64 * 1024
    private static let maxBodyBytes: UInt64 = 32 * 1024 * 1024

    private let stateLock = NSLock()
    private let branchSwitchSerialLock = NSLock()
    private let lanServerQueue = DispatchQueue(label: "dev.xcloom.hot-agent.lan-server", qos: .userInitiated)
    private let patchLoadQueue = DispatchQueue(label: "dev.xcloom.hot-agent.patch-load", qos: .userInitiated)
    private var listener: NWListener?
    private var boundLanPort: UInt16 = 8790
    private let processEpoch: String = UUID().uuidString.uppercased()
    private let installId: String = XCLoomHotPatchChainStore.shared.loadOrCreateInstallId()
    private let baselineUuid: String = XCLoomColdLaunchBranchConfig.currentHostMachOUUID() ?? "00000000-0000-0000-0000-000000000000"
    private let bundleBuildId: String? = XCLoomHotAgent.resolveBundleBuildId()
    private var effectiveStoreBundleBuildId: String {
        bundleBuildId ?? baselineUuid
    }
    private var appliedChainGen: UInt64 = 0
    private var isForegroundActive: Bool = true
    private var hasForeignPatches: Bool = false
    private var agentHasStarted: Bool = false
    private var overlayHooks: XCLoomHotKernelOverlayHooks?
    private var coldReplayHealthyWorkItem: DispatchWorkItem?
    private var hotPatchGenCounter: UInt64 = 0
    private var lastCommittedSwitchGen: UInt64 = 0
    private var previousStagedDylibPath: String?
    private var loadedExactPatchPaths: Set<String> = []
    private var configuredToken: String = ""
    private var activeBranchName: String = "baseline"
    private var activeAgentSessionId: String?
    private var lastRestoredPendingOta: XCLoomPendingOtaState?
    private var coldLaunchHydrated: Bool = false
    private var outboundTunnelStarted: Bool = false
    private var outboundTunnelGeneration: UInt64 = 0
    private var currentTunnelStatus: XCLoomTunnelStatus = .idle
    private var currentTunnelDevicePubkeyB64: String?
    private var pairAttemptsTotal: Int = 0
    private var lastTunnelFailureTransient: Bool = false
    private var statusWaiterSeq: UInt64 = 0
    private var statusWaiters: [UInt64: (@Sendable (XCLoomTunnelStatus) -> Bool, CheckedContinuation<XCLoomTunnelStatus, Never>)] = [:]
    #if canImport(CryptoKit) && canImport(Compression)
    private var activeTunnelClient: XCLoomEdgeTunnelClient?
    private var outboundTunnelTask: Task<Void, Never>?
    #endif
    private var tunnelPathTracker = XCLoomPathTracker()
    let tunnelLifecycle = XCLoomTunnelLifecycleGate()
    #if canImport(UIKit) && !os(watchOS)
    private var lifecycleObservers: [NSObjectProtocol] = []
    #endif
    #if canImport(SwiftUI) && canImport(UIKit)
    private weak var registeredBranchRootHost: XCLoomBranchRootHostingController?
    #endif
    public let pairingInbox = XCLoomPairingInbox()
    var branchRestoreFailure: String?
    /// Next room handed over the authenticated channel; the loop switches after the receipt.
    var pendingRoomRotation: XCLoomTunnelPairingConfig?

    private override init() {
        super.init()
    }

    public func registerOverlayHooks(_ hooks: XCLoomHotKernelOverlayHooks) {
        let alreadyStarted: Bool = stateLock.withLock {
            self.overlayHooks = hooks
            return self.agentHasStarted
        }
        if alreadyStarted, let onStarted = hooks.onAgentStarted {
            DispatchQueue.main.async {
                onStarted()
            }
        }
    }

    public var hasRegisteredOverlay: Bool {
        stateLock.withLock { overlayHooks != nil }
    }

    public var currentBaselineUuid: String {
        baselineUuid
    }

    public var currentAppliedChainGen: UInt64 {
        stateLock.withLock { appliedChainGen }
    }

    private static func resolveBundleBuildId() -> String? {
        if let raw = Bundle.main.object(forInfoDictionaryKey: "XCLoomBundleBuildId") as? String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if XCLoomHotPatchChainStore.isValidBundleBuildId(trimmed) {
                return trimmed
            }
        }
        let env = ProcessInfo.processInfo.environment
        if let raw = (env["XCLOOM_BUNDLE_BUILD_ID"] ?? env["SIMCTL_CHILD_XCLOOM_BUNDLE_BUILD_ID"])?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           XCLoomHotPatchChainStore.isValidBundleBuildId(raw) {
            return raw
        }
        if let twoLayerBuildId = XCLoomHotPatchChainStore.shared.activeTwoLayerBundleBuildId,
           XCLoomHotPatchChainStore.isValidBundleBuildId(twoLayerBuildId) {
            return twoLayerBuildId
        }
        return nil
    }

    public func currentDeviceState() -> XCLoomDeviceState {
        stateLock.withLock {
            XCLoomDeviceState(
                schemaVersion: 1,
                installId: installId,
                processEpoch: processEpoch,
                baselineUuid: baselineUuid,
                appliedGen: appliedChainGen,
                foreground: isForegroundActive,
                foreignPatches: hasForeignPatches,
                bundleBuildId: bundleBuildId
            )
        }
    }

    public func currentDeviceStateDict() -> [String: Any] {
        currentDeviceState().toDictionary()
    }

    func makeDeviceStateMessage(kind: String) -> [String: Any] {
        var msg: [String: Any] = [
            "ok": true,
            "ack_seq": UInt64(0),
            "kind": kind,
            "device_state": currentDeviceStateDict()
        ]
        if kind == "hello", let prev = XCLoomCrashRecorder.shared.previousSessionFacts {
            msg["previous_session"] = prev
        }
        return msg
    }

    public var activeBranchLifecycleToken: XCLoomBranchLifecycleToken {
        return XCLoomBranchTaskRegistry.shared.activeToken
    }

    public var currentBranchId: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeBranchName
    }

    #if DEBUG
    /// Debug-only hook used by simulator UI regression tests to inspect non-baseline hub rows
    /// (such as disabled "Return to Baseline" when no reversible branch runtime is linked).
    public func setDebugCurrentBranchForTesting(_ branchId: String) {
        stateLock.lock()
        activeBranchName = branchId
        stateLock.unlock()
        xcloomPostOnMainQueue(.xcloomBranchesChanged, object: nil)
    }
    #endif

    public var currentAgentSessionId: String? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeAgentSessionId
    }

    public var restoredPendingOtaState: XCLoomPendingOtaState? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return lastRestoredPendingOta
    }

    #if canImport(SwiftUI) && canImport(UIKit)
    public func registerBranchRootHost(_ host: XCLoomBranchRootHostingController) {
        stateLock.lock()
        registeredBranchRootHost = host
        stateLock.unlock()
    }

    @MainActor
    public func makeBranchRootViewController<Content: View>(
        initialBranchId: String = "baseline",
        @ViewBuilder root: @escaping (XCLoomBranchLifecycleToken) -> Content
    ) -> XCLoomBranchRootHostingController {
        let host = XCLoomBranchRootHostingController(initialBranchId: initialBranchId, root: root)
        registerBranchRootHost(host)
        return host
    }
    #endif

    public static func resolveEnvString(_ envKey: String) -> String? {
        let env = ProcessInfo.processInfo.environment
        if let raw = env[envKey]?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            return raw
        }
        if let simctl = env["SIMCTL_CHILD_\(envKey)"]?.trimmingCharacters(in: .whitespacesAndNewlines), !simctl.isEmpty {
            return simctl
        }
        return nil
    }

    public static func resolveConfigString(_ envKey: String, plistAliases: [String] = []) -> String? {
        if let envVal = resolveEnvString(envKey) {
            return envVal
        }
        if let info = Bundle.main.infoDictionary {
            for key in ([envKey] + plistAliases) {
                if let s = (info[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty {
                    return s
                }
                if let n = info[key] as? NSNumber {
                    let s = n.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !s.isEmpty { return s }
                }
            }
        }
        return nil
    }

    /// Trust-root host P-256 public key signed into `Info.plist` (`XCLoomHostPubkey`), if any.
    public static func pinnedInfoPlistHostPubkey() -> String? {
        guard let info = Bundle.main.infoDictionary,
              let raw = (info["XCLoomHostPubkey"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw
    }

    public static func isTruthyFlag(_ val: String?) -> Bool {
        guard let v = val?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return false
        }
        return v == "1" || v == "true" || v == "yes"
    }

    public static func isDevShellModeEnabled() -> Bool {
        if isTruthyFlag(resolveConfigString("XCLOOM_DEV_EDGE_HANDLE", plistAliases: ["XCLoomDevEdgeHandle", "XCLoomDevShell"])) {
            return true
        }
        if let bid = Bundle.main.bundleIdentifier?.lowercased(), bid.hasSuffix(".dev") {
            return true
        }
        return false
    }

    public var hasActiveLanListener: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return listener != nil
    }

    private static var mainRebindTimeoutSeconds: TimeInterval {
        if let raw = resolveEnvString("XCLOOM_MAIN_REBIND_TIMEOUT_MS"),
           let ms = Double(raw), ms >= 50.0, ms <= 120_000.0 {
            return ms / 1000.0
        }
        return 10.0
    }

    private static var coldReplayHealthyDelaySeconds: TimeInterval {
        if let raw = resolveEnvString("XCLOOM_REPLAY_HEALTHY_MS"),
           let ms = Double(raw), ms >= 10.0, ms <= 60_000.0 {
            return ms / 1000.0
        }
        return 5.0
    }

    /// Replays persisted hot-patch chain (`1..=k`) in strict order through the unified Application
    /// Support generation store on cold launch, advancing the 3-rung rollback ladder on crash loops.
    func replayPersistedHotPatchChainIfNeeded() {
        let store = XCLoomHotPatchChainStore.shared
        let storeBuildId = effectiveStoreBundleBuildId
        let plan = store.beginColdLaunchReplay(baselineUuid: baselineUuid, bundleBuildId: storeBuildId)
        store.pruneOtherBaselines(keeping: baselineUuid)
        let effectiveGenId = replayPersistedResourceOverlayIfNeeded(
            store: store,
            storeBuildId: storeBuildId,
            plan: plan
        )
        _ = XCLoomCrashRecorder.shared.finalizeAndQueuePendingCrashIfNeeded(
            consecutiveLaunchCrashes: plan.crashCount,
            rolledBack: plan.rolledBackDueToCrashes
        )
        if plan.rolledBackDueToCrashes {
            NSLog(
                "[XCLoomHotKernel] generation store rollback (%@) for %@ after %d launch crashes -> gen %llu",
                plan.rollbackStage.rawValue,
                baselineUuid,
                plan.crashCount,
                effectiveGenId
            )
            XCLoomCrashRecorder.shared.appendKernelLog(
                "chain_rollback stage=\(plan.rollbackStage.rawValue) gen=\(effectiveGenId) crashes=\(plan.crashCount)"
            )
            if plan.entriesToReplay.isEmpty {
                XCLoomCrashRecorder.shared.updatePatchState(
                    appliedGen: 0,
                    replayInProgress: false,
                    consecutiveCrashes: plan.crashCount
                )
                stateLock.withLock {
                    appliedChainGen = 0
                }
                if effectiveGenId > 0 {
                    scheduleColdLaunchHealthyTimer(store: store, genId: effectiveGenId)
                }
                return
            }
        }
        guard !plan.entriesToReplay.isEmpty else {
            XCLoomCrashRecorder.shared.updatePatchState(
                appliedGen: 0,
                replayInProgress: false,
                consecutiveCrashes: plan.crashCount
            )
            if effectiveGenId > 0 {
                scheduleColdLaunchHealthyTimer(store: store, genId: effectiveGenId)
            }
            return
        }
        XCLoomCrashRecorder.shared.updatePatchState(
            appliedGen: 0,
            replayInProgress: true,
            consecutiveCrashes: plan.crashCount
        )
        XCLoomCrashRecorder.shared.appendKernelLog("replay_start count=\(plan.entriesToReplay.count)")
        var lastGoodGen: UInt64 = 0
        var truncatePersistFailed = false
        for (idx, entry) in plan.entriesToReplay.enumerated() {
            guard entry.parentGen == lastGoodGen else {
                NSLog(
                    "[XCLoomHotKernel] stopping cold replay at gen %llu: expected parent_gen %llu, got %llu",
                    entry.gen, lastGoodGen, entry.parentGen
                )
                if !store.truncateChain(baselineUuid: baselineUuid, bundleBuildId: storeBuildId, throughGen: lastGoodGen) {
                    truncatePersistFailed = true
                }
                break
            }
            guard let dylibURL = store.materializePatchDylib(
                genId: effectiveGenId,
                patchIndex: idx,
                expectedSha256: entry.sha256.lowercased()
            ) else {
                NSLog("[XCLoomHotKernel] stopping cold replay at gen %llu: missing object, sha256 mismatch, or materialize failure", entry.gen)
                if !store.truncateChain(baselineUuid: baselineUuid, bundleBuildId: storeBuildId, throughGen: lastGoodGen) {
                    truncatePersistFailed = true
                }
                break
            }
            let handle = dlopen(dylibURL.path, RTLD_NOW | RTLD_GLOBAL)
            guard handle != nil else {
                let err = dlerror().map { String(cString: $0) } ?? "unknown dlopen error"
                NSLog("[XCLoomHotKernel] stopping cold replay at gen %llu: dlopen failed: %@", entry.gen, err)
                if !store.truncateChain(baselineUuid: baselineUuid, bundleBuildId: storeBuildId, throughGen: lastGoodGen) {
                    truncatePersistFailed = true
                }
                break
            }
            let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
            if let hotPatchPtr = dlsym(rtldDefault, "xcloom_branch_apply_hot_patch") {
                typealias ApplyHotPatchFn = @convention(c) (UnsafePointer<CChar>?) -> Int32
                let rc = dylibURL.path.withCString { unsafeBitCast(hotPatchPtr, to: ApplyHotPatchFn.self)($0) }
                if rc != 0 {
                    NSLog("[XCLoomHotKernel] stopping cold replay at gen %llu: branch rebind rc=%d", entry.gen, rc)
                    if !store.truncateChain(baselineUuid: baselineUuid, bundleBuildId: storeBuildId, throughGen: lastGoodGen) {
                        truncatePersistFailed = true
                    }
                    break
                }
            }
            lastGoodGen = entry.gen
            XCLoomCrashRecorder.shared.updatePatchState(
                appliedGen: lastGoodGen,
                replayInProgress: true,
                consecutiveCrashes: plan.crashCount
            )
        }
        stateLock.withLock {
            appliedChainGen = lastGoodGen
            if lastGoodGen > hotPatchGenCounter {
                hotPatchGenCounter = lastGoodGen
            }
        }
        if lastGoodGen > 0 {
            XCLoomCrashRecorder.shared.appendKernelLog("replay_done gen=\(lastGoodGen)")
            if Thread.isMainThread {
                _ = self.invalidateSwiftUIViewGraphsOnMain()
            } else {
                DispatchQueue.main.async {
                    _ = self.invalidateSwiftUIViewGraphsOnMain()
                }
            }
        }
        if truncatePersistFailed {
            XCLoomCrashRecorder.shared.updatePatchState(
                appliedGen: lastGoodGen,
                replayInProgress: false,
                consecutiveCrashes: plan.crashCount
            )
            return
        }
        let targetGenId = store.readHead()?.currentGen ?? effectiveGenId
        if targetGenId > 0 {
            scheduleColdLaunchHealthyTimer(store: store, genId: targetGenId)
        } else {
            XCLoomCrashRecorder.shared.updatePatchState(
                appliedGen: lastGoodGen,
                replayInProgress: false,
                consecutiveCrashes: 0
            )
        }
    }

    private func scheduleColdLaunchHealthyTimer(store: XCLoomHotPatchChainStore, genId: UInt64) {
        let healthyWork = DispatchWorkItem {
            guard store.markHealthy(genId: genId) else { return }
            XCLoomCrashRecorder.shared.updatePatchState(
                appliedGen: XCLoomHotAgent.shared.currentAppliedChainGen,
                replayInProgress: false,
                consecutiveCrashes: 0
            )
            XCLoomCrashRecorder.shared.appendKernelLog("replay_healthy gen=\(XCLoomHotAgent.shared.currentAppliedChainGen)")
        }
        stateLock.withLock {
            coldReplayHealthyWorkItem?.cancel()
            coldReplayHealthyWorkItem = healthyWork
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + Self.coldReplayHealthyDelaySeconds, execute: healthyWork)
    }

    private func hydrateColdLaunchAndPendingOtaIfNeeded() {
        stateLock.lock()
        if coldLaunchHydrated {
            stateLock.unlock()
            return
        }
        coldLaunchHydrated = true
        stateLock.unlock()

        XCLoomRuntimeConfigStore.shared.seedFromLaunchEnvironment()
        XCLoomResourceRouter.shared.baselineCodeUUIDProvider = { [weak self] in
            self?.baselineUuid ?? xcloomResourceRouterHostMachOUUID()
        }
        XCLoomResourceRouter.shared.onDidApplyResources = { [weak self] in
            guard let self = self else { return }
            let invalidated = self.invalidateSwiftUIViewGraphsOnMain()
            NotificationCenter.default.post(
                name: Self.didHotReloadResourcesNotification,
                object: nil,
                userInfo: [
                    "resource_generation": XCLoomResourceRouter.shared.activeGeneration,
                    "active": XCLoomResourceRouter.shared.isActive,
                    "invalidated_hosting_views": invalidated
                ]
            )
        }
        // Strict startup order: install crash recorder & harvest previous launch BEFORE
        // 3-strike check and persisted patch-chain replay so replay-time crashes are captured.
        XCLoomCrashRecorder.shared.installAndHarvestPreviousSession(
            processEpoch: processEpoch,
            installId: installId,
            baselineUuid: baselineUuid,
            bundleBuildId: bundleBuildId
        )
        replayPersistedHotPatchChainIfNeeded()
        let pendingDecision = XCLoomPendingBranchTarget.resolveOnLaunch()
        let (coldCfg, restoreFailure) = XCLoomBranchRestore.restore(XCLoomColdLaunchBranchConfig.resolve())
        if let failure = restoreFailure {
            // Baseline code must not run with a branch label, backend URL, or rewrite allowlist.
            XCLoomRuntimeConfigStore.shared.clearBranchRouting()
            NSLog("[XCLoomHotAgent] %@", failure)
        }
        let confirmedPendingOta: Bool = {
            if case .confirmed = pendingDecision { return true }
            return false
        }()
        if coldCfg.branchId != "baseline" || confirmedPendingOta {
            if (coldCfg.code == "binary" || coldCfg.code == "none" || confirmedPendingOta),
               XCLoomBranchRuntimeCall.hasSwitchTo,
               XCLoomBranchRuntimeCall.activeBranchId() != coldCfg.branchId {
                if let err = XCLoomBranchRuntimeCall.switchTo(
                    branchId: coldCfg.branchId,
                    dylibPath: nil,
                    sandboxDir: coldCfg.sandboxDir,
                    apiBaseUrl: coldCfg.apiBaseUrl
                ) {
                    NSLog("[XCLoomHotAgent] failed to publish active branch %@ to branch runtime: %@", coldCfg.branchId, err)
                }
            }
        }
        XCLoomRuntimeConfigStore.shared.hydrateBranchDefaults(
            branchId: (coldCfg.branchId != "baseline" || confirmedPendingOta) ? coldCfg.branchId : nil,
            apiBaseUrl: coldCfg.apiBaseUrl,
            apiRewriteHosts: coldCfg.apiRewriteHosts,
            sandboxDir: coldCfg.sandboxDir
        )
        stateLock.lock()
        activeBranchName = coldCfg.branchId
        branchRestoreFailure = restoreFailure
        if let sess = coldCfg.agentSessionId, !sess.isEmpty {
            activeAgentSessionId = sess
        }
        stateLock.unlock()

        // The saved route stack only comes back with the branch it was saved for; the branch
        // itself is decided by active_state.json (confirmed above), never by this file.
        if let pending = XCLoomPendingOtaState.consume() {
            guard pending.branchId == coldCfg.branchId else {
                if pendingDecision == .waiting { pending.persist() }
                return
            }
            stateLock.lock()
            lastRestoredPendingOta = pending
            if let sess = pending.agentSessionId, !sess.isEmpty {
                activeAgentSessionId = sess
            }
            stateLock.unlock()
            let userInfo: [String: Any] = [
                "branch_id": pending.branchId,
                "route_stack": pending.routeStack,
                "saved_at_unix_ms": pending.savedAtUnixMs
            ]
            let postRestore = {
                NotificationCenter.default.post(
                    name: Self.didRestorePendingOtaStateNotification,
                    object: self,
                    userInfo: userInfo
                )
            }
            if Thread.isMainThread {
                postRestore()
            } else {
                DispatchQueue.main.async(execute: postRestore)
            }
        }
    }

    public func start(port: UInt16 = 0, token: String? = nil) {
        hydrateColdLaunchAndPendingOtaIfNeeded()
        XCLoomSceneURLHook.installSceneDelegateHook()
        if !hasRegisteredOverlay,
           let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "xcloom_dev_overlay_autostart") {
            typealias OverlayInitFn = @convention(c) () -> Void
            unsafeBitCast(sym, to: OverlayInitFn.self)()
        }
        let onStartedHook: (@MainActor () -> Void)? = stateLock.withLock {
            agentHasStarted = true
            return overlayHooks?.onAgentStarted
        }

        let env = ProcessInfo.processInfo.environment
        let (tunnelConfig, tunnelConfigProblem) = Self.resolveTunnelPairingConfig()
        let hasTunnelConfig = (tunnelConfig != nil)
        if let problem = tunnelConfigProblem {
            stateLock.lock()
            outboundTunnelGeneration &+= 1
            let gen = outboundTunnelGeneration
            stateLock.unlock()
            setTunnelStatus(.failed(reason: problem), generation: gen)
        }
        let lanDisableExplicit = Self.isTruthyFlag(
            Self.resolveConfigString("XCLOOM_LAN_DISABLE", plistAliases: ["XCLoomLanDisable"])
        )
        let lanEnableExplicit = Self.isTruthyFlag(
            Self.resolveConfigString("XCLOOM_LAN_ENABLE", plistAliases: ["XCLoomLanEnable"])
        )
        let explicitLocalPortEnv = env["XCLOOM_HOT_AGENT_PORT"] ?? env["XCLOOM_HOT_PORT"]

        let shouldStartLanListener: Bool = {
            if lanDisableExplicit { return false }
            if hasTunnelConfig {
                return lanEnableExplicit || port > 0 || (explicitLocalPortEnv != nil)
            }
            return true
        }()

        #if canImport(CryptoKit) && canImport(Compression)
        if let cfg = tunnelConfig {
            startOutboundTunnelLoop(config: cfg, forceRestart: false)
        }
        #endif

        let effectivePort: UInt16 = {
            if port > 0 { return port }
            if let raw = explicitLocalPortEnv, let p = UInt16(raw), p > 0 {
                return p
            }
            return 8790
        }()
        let rawToken = token
            ?? env["XCLOOM_RUNNER_TOKEN"]
            ?? env["SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN"]
            ?? ""
        let trimmedToken = rawToken.trimmingCharacters(in: .whitespacesAndNewlines)
        stateLock.withLock {
            self.configuredToken = trimmedToken
        }

        let rawBind = (env["XCLOOM_RUNNER_BIND"] ?? "127.0.0.1")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let bindHost = rawBind.isEmpty ? "127.0.0.1" : rawBind

        let startBlock = { [self] in
            #if canImport(UIKit) && !os(watchOS)
            XCLoomSceneURLHook.hookConnectedScenes()
            #endif
            if let hook = onStartedHook {
                MainActor.assumeIsolated {
                    hook()
                }
            }
            guard shouldStartLanListener else { return }
            guard !trimmedToken.isEmpty else {
                NSLog("[XCLoomHotAgent] refusing to bind LAN loopback listener without non-empty XCLOOM_RUNNER_TOKEN")
                return
            }
            self.stateLock.lock()
            let alreadyListening = (self.listener != nil)
            self.stateLock.unlock()
            if alreadyListening { return }

            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            if bindHost != "0.0.0.0" && bindHost != "::" {
                params.requiredLocalEndpoint = NWEndpoint.hostPort(
                    host: NWEndpoint.Host(bindHost),
                    port: NWEndpoint.Port(rawValue: effectivePort)!
                )
            }
            guard let nw = (params.requiredLocalEndpoint != nil)
                ? (try? NWListener(using: params))
                : (try? NWListener(using: params, on: NWEndpoint.Port(rawValue: effectivePort)!))
            else {
                return
            }
            self.stateLock.lock()
            self.boundLanPort = effectivePort
            self.stateLock.unlock()
            nw.stateUpdateHandler = { [weak self, weak nw] state in
                guard let self = self, case .ready = state, let actualPort = nw?.port?.rawValue, actualPort > 0 else {
                    return
                }
                self.stateLock.lock()
                self.boundLanPort = actualPort
                self.stateLock.unlock()
                self.writeHotAgentDiscoveryFile(port: actualPort)
            }
            nw.newConnectionHandler = { [weak self] conn in
                guard let self = self else {
                    conn.cancel()
                    return
                }
                conn.start(queue: self.lanServerQueue)
                self.serveKeepAlive(conn, connBuffer: HttpConnectionBuffer())
            }
            nw.start(queue: self.lanServerQueue)
            self.stateLock.lock()
            self.listener = nw
            self.stateLock.unlock()
        }

        if Thread.isMainThread {
            startBlock()
        } else {
            DispatchQueue.main.async(execute: startBlock)
        }
    }

    // MARK: - Outbound tunnel status & offline outbox

    public var tunnelStatus: XCLoomTunnelStatus {
        stateLock.lock()
        defer { stateLock.unlock() }
        return currentTunnelStatus
    }

    public var tunnelDevicePublicKeyB64: String? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return currentTunnelDevicePubkeyB64
    }

    public var tunnelPairAttempts: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return pairAttemptsTotal
    }

    public func waitForTunnelStatus(
        timeout: TimeInterval,
        where predicate: @escaping @Sendable (XCLoomTunnelStatus) -> Bool
    ) async -> XCLoomTunnelStatus {
        await withCheckedContinuation { (cont: CheckedContinuation<XCLoomTunnelStatus, Never>) in
            stateLock.lock()
            let now = currentTunnelStatus
            if predicate(now) {
                stateLock.unlock()
                cont.resume(returning: now)
                return
            }
            statusWaiterSeq &+= 1
            let waiterId = statusWaiterSeq
            statusWaiters[waiterId] = (predicate, cont)
            stateLock.unlock()
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) { [weak self] in
                guard let self = self else { return }
                self.stateLock.lock()
                let pending = self.statusWaiters.removeValue(forKey: waiterId)
                let latest = self.currentTunnelStatus
                self.stateLock.unlock()
                pending?.1.resume(returning: latest)
            }
        }
    }

    private func setTunnelStatus(_ status: XCLoomTunnelStatus, generation: UInt64, transientFailure: Bool = false) {
        stateLock.lock()
        guard generation == outboundTunnelGeneration else {
            stateLock.unlock()
            return
        }
        currentTunnelStatus = status
        if case .failed = status {
            lastTunnelFailureTransient = transientFailure
        }
        var ready: [CheckedContinuation<XCLoomTunnelStatus, Never>] = []
        for (id, waiter) in statusWaiters where waiter.0(status) {
            ready.append(waiter.1)
            statusWaiters.removeValue(forKey: id)
        }
        stateLock.unlock()
        for c in ready { c.resume(returning: status) }
        NSLog("[XCLoomHotAgent] tunnel %@", status.description)
        NotificationCenter.default.post(
            name: Self.tunnelStatusDidChangeNotification,
            object: self,
            userInfo: ["status": status.description]
        )
    }

    private func isCurrentTunnelGeneration(_ gen: UInt64) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return gen == outboundTunnelGeneration
    }

    /// Push a device-originated artifact (`voice_pin`, `repro_blackbox_xclr`) over the E2EE tunnel
    /// if currently paired, or persist to `Library/XCLoomBranches/outbox/` so it flushes on reconnect.
    @discardableResult
    public func pushOrQueueDeviceArtifact(
        payload: [String: Any],
        outboxPrefix: String
    ) async -> (pushedOnline: Bool, outboxPath: String?) {
        guard let data = xcSafeJSONData(payload, options: [.sortedKeys]) else {
            return (false, nil)
        }
        #if canImport(CryptoKit) && canImport(Compression)
        let (paired, client): (Bool, XCLoomEdgeTunnelClient?) = stateLock.withLock {
            (currentTunnelStatus.isPaired, activeTunnelClient)
        }
        if paired, let client = client {
            if (try? await client.pushPayload(data)) != nil {
                return (true, nil)
            }
        }
        #endif
        let outDir = XCLoomBranchesPaths.outboxDirURL
        try? FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
        let ts = Int64(Date().timeIntervalSince1970 * 1000.0)
        let fileURL = outDir.appendingPathComponent("\(outboxPrefix)_\(ts)_\(UUID().uuidString).json", isDirectory: false)
        #if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        try? data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try? data.write(to: fileURL, options: [.atomic])
        #endif
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
        return (false, fileURL.path)
    }

    #if canImport(CryptoKit) && canImport(Compression)
    private func flushOfflineOutbox(using client: XCLoomEdgeTunnelClient) async {
        let outDir = XCLoomBranchesPaths.outboxDirURL
        guard let files = try? FileManager.default.contentsOfDirectory(
            at: outDir,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        ), !files.isEmpty else {
            return
        }
        let sorted = files.sorted { $0.lastPathComponent < $1.lastPathComponent }
        for fileURL in sorted {
            guard let raw = try? Data(contentsOf: fileURL), !raw.isEmpty else { continue }
            if (try? await client.pushPayload(raw)) != nil {
                try? FileManager.default.removeItem(at: fileURL)
            } else {
                break
            }
        }
    }
    #endif

    static func resolveTunnelPairingConfig() -> (XCLoomTunnelPairingConfig?, String?) {
        // Security (P0-6): Pairing secrets (`XCLOOM_ROOM_TOKEN`, `XCLOOM_PAIR_SECRET`) are ONLY
        // accepted from process launch environment variables (USB/simulator test launch), NEVER
        // from `Info.plist` (which rides inside an `.ipa` downloaded over `itms-services://`).
        if let info = Bundle.main.infoDictionary {
            if info["XCLoomPairSecret"] != nil || info["XCLoomRoomToken"] != nil {
                NSLog("[XCLoomHotKernel] ignoring forbidden pairing secret key in Info.plist; Info.plist is non-secret trust root only")
            }
        }
        let envTunnelUrl = resolveEnvString("XCLOOM_TUNNEL_URL")
        let envRoomId = resolveEnvString("XCLOOM_ROOM_ID")
        let envRoomToken = resolveEnvString("XCLOOM_ROOM_TOKEN")
        let envPairSecret = resolveEnvString("XCLOOM_PAIR_SECRET")
        let hostPubkey = resolveEnvString("XCLOOM_HOST_PUBKEY") ?? pinnedInfoPlistHostPubkey()
        let envProvided = [envTunnelUrl, envRoomId, envRoomToken, envPairSecret].compactMap { $0 }
        if envProvided.count == 4, let u = envTunnelUrl, let r = envRoomId, let t = envRoomToken, let s = envPairSecret {
            let cfg = XCLoomTunnelPairingConfig(relayUrl: u, roomId: r, roomToken: t, pairSecret: s, hostPubkeyB64: hostPubkey)
            if let problem = cfg.validationError() {
                return (nil, problem)
            }
            // Never clobber an existing persisted Keychain pairing (e.g. from a prior room
            // rotation) unless Keychain is empty, matches the same room, or explicitly forced.
            let stored = XCLoomAgentStore.shared.loadPairingConfig()
            let forceEnv = isTruthyFlag(resolveEnvString("XCLOOM_FORCE_PAIRING_ENV"))
            if stored == nil || stored?.roomId == cfg.roomId || forceEnv {
                _ = XCLoomAgentStore.shared.savePairingConfig(cfg)
            }
            return (cfg, nil)
        }
        if !envProvided.isEmpty {
            return (nil, "incomplete tunnel configuration: XCLOOM_TUNNEL_URL, XCLOOM_ROOM_ID, XCLOOM_ROOM_TOKEN and XCLOOM_PAIR_SECRET are all required")
        }
        if let stored = XCLoomAgentStore.shared.loadPairingConfig(), stored.validationError() == nil {
            return (stored, nil)
        }
        return (nil, nil)
    }

    static func hostPubkeysMatch(_ lhsB64: String?, _ rhsB64: String?) -> Bool {
        #if canImport(CryptoKit) && canImport(Compression)
        guard let aStr = lhsB64, let bStr = rhsB64,
              let aData = XCLoomEdgeTunnelClient.decodeBase64Flexible(aStr),
              let bData = XCLoomEdgeTunnelClient.decodeBase64Flexible(bStr),
              (try? XCLoomEdgeTunnelClient.parseP256X963(aData)) != nil,
              (try? XCLoomEdgeTunnelClient.parseP256X963(bData)) != nil else {
            return false
        }
        return aData == bData
        #else
        return false
        #endif
    }

    /// Accept an `xcloom://edge-pair?...` link. When an overlay is present or the link's host key
    /// does not match the build's Apple-signed `Info.plist` `XCLoomHostPubkey`, nothing is saved
    /// until `approvePendingPairing()` (`.xcloomPairingRequested` is posted). In headless
    /// `--no-overlay` mode, a link whose `host_pub` matches the build's signed `XCLoomHostPubkey`
    /// connects directly after the user opens it via iOS Camera QR scan.
    @discardableResult
    public func handlePairingURL(_ url: URL) -> Bool {
        guard let cfg = XCLoomTunnelPairingConfig(pairingURL: url) else {
            return false
        }
        if let problem = XCLoomPairingLink.validationError(cfg) {
            pairingInbox.reject("invalid pairing link: \(problem)")
            NSLog("[XCLoomHotAgent] refused pairing link: %@", problem)
            return false
        }
        if !hasRegisteredOverlay,
           let pinned = Self.pinnedInfoPlistHostPubkey(),
           Self.hostPubkeysMatch(cfg.hostPubkeyB64, pinned) {
            guard offerPairing(cfg) else { return false }
            return approvePendingPairing()
        }
        return offerPairing(cfg)
    }

    public func reconnectTunnel() {
        let (cfg, _) = Self.resolveTunnelPairingConfig()
        #if canImport(CryptoKit) && canImport(Compression)
        if let cfg = cfg {
            startOutboundTunnelLoop(config: cfg, forceRestart: true)
        }
        #endif
    }

    #if canImport(CryptoKit) && canImport(Compression)
    static let maxPairAttempts = 10
    static let maxConsecutivePollFailures = 20

    static func backoffMilliseconds(attempt: Int) -> Int {
        let exp = min(max(attempt - 1, 0), 6)
        return min(500 * (1 << exp), 30_000) + Int.random(in: 0...250)
    }

    static func isPermanentTunnelError(_ error: Error) -> Bool {
        guard let te = error as? XCLoomTunnelError else { return false }
        switch te {
        case .httpError(let code, _):
            return code == 400 || code == 401 || code == 403 || code == 404 || code == 409 || code == 410
        case .invalidConfiguration, .invalidPublicKey, .handshakeFailed:
            return true
        default:
            return false
        }
    }

    static func describeTunnelError(_ error: Error) -> String {
        if let te = error as? XCLoomTunnelError, case .httpError(409, _) = te {
            return "\(te) — the room is already paired with a different device key; create a new room (xcloom dev --device tunnel / xcloom tunnel start) and pair again"
        }
        if let te = error as? XCLoomTunnelError, case .httpError(404, let body) = te, body.contains("edge_room_gone") {
            return "\(te) — the relay room expired or was evicted (edge_room_gone); the host has to create a new room and this device has to pair again"
        }
        if let te = error as? XCLoomTunnelError, case .httpError(401, _) = te {
            return "\(te) — room token or pair secret rejected by the relay"
        }
        return "\(error)"
    }

    private static func waitMillisecondsAsync(_ ms: Int) async {
        let clamped = UInt64(max(0, ms))
        let (ns, overflow) = clamped.multipliedReportingOverflow(by: 1_000_000)
        try? await Task.sleep(nanoseconds: overflow ? UInt64.max : ns)
    }

    private static func looksLikeMachODylib(_ data: Data) -> Bool {
        guard data.count >= 32 else { return false }
        let b0 = UInt32(data[data.startIndex])
        let b1 = UInt32(data[data.startIndex + 1])
        let b2 = UInt32(data[data.startIndex + 2])
        let b3 = UInt32(data[data.startIndex + 3])
        let magic = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
        return magic == 0xcffaedfe || magic == 0xfeedfacf || magic == 0xcafebabe || magic == 0xbebafeca
    }

    /// The app moved to the background: park the tunnel loops (see `XCLoomTunnelLifecycleGate`).
    func tunnelAppDidEnterBackground() {
        stateLock.withLock { isForegroundActive = false }
        if tunnelLifecycle.enterBackground() {
            NSLog("[XCLoomHotAgent] tunnel parked while the app is in the background")
        }
    }

    /// The app is coming back to the foreground: wake a parked loop so it probes the relay at once,
    /// or restart a tunnel that failed for a transient reason. A tunnel the relay refused for good
    /// (401, 404 `edge_room_gone`, 409) stays failed.
    @discardableResult
    func tunnelAppWillEnterForeground() -> XCLoomTunnelForegroundAction {
        stateLock.withLock { isForegroundActive = true }
        let wasInBackground = tunnelLifecycle.enterForeground()
        #if canImport(CryptoKit) && canImport(Compression)
        if wasInBackground {
            // A carrier NAT drops idle connections while the app is away; the first probe
            // goes out on a new connection instead of waiting on a dead one.
            let client = stateLock.withLock { activeTunnelClient }
            client?.renewConnections(reason: "foreground")
            if let client = client {
                let hello = makeDeviceStateMessage(kind: "hello")
                Task.detached(priority: .utility) {
                    await Self.sendTunnelReceipt(hello, client: client)
                }
            }
        }
        #endif
        let (status, transient, started): (XCLoomTunnelStatus, Bool, Bool) = stateLock.withLock {
            (currentTunnelStatus, lastTunnelFailureTransient, outboundTunnelStarted)
        }
        if status.isFailed {
            guard transient else { return .permanentFailure }
            guard Self.resolveTunnelPairingConfig().0 != nil else { return .noTunnel }
            reconnectTunnel()
            return .restarted
        }
        guard started else { return .noTunnel }
        return wasInBackground ? .resumed : .alreadyActive
    }

    /// A network path update from `XCLoomNetworkPathWatcher` (or the oracle). A change (see
    /// `XCLoomPathTracker`) resets the link estimate, renews the client's connections and wakes a
    /// loop waiting in backoff or long-polling on the old path, so it probes at once. Returns
    /// whether the update was a change.
    @discardableResult
    func tunnelNetworkPathChanged(_ snapshot: XCLoomPathSnapshot) -> Bool {
        let changed = stateLock.withLock { tunnelPathTracker.observe(snapshot) }
        guard changed else { return false }
        NSLog("[XCLoomHotAgent] network path changed (%@); renewing relay connections", snapshot.interfaces.joined(separator: " "))
        #if canImport(CryptoKit) && canImport(Compression)
        stateLock.withLock { activeTunnelClient }?.networkPathChanged()
        #endif
        tunnelLifecycle.interrupt()
        return true
    }

    #if canImport(CryptoKit) && canImport(Compression)
    /// The running tunnel client's session generation and link estimate (oracle and diagnostics).
    var tunnelLinkState: (generation: UInt64, renewals: [String], link: XCLoomLinkEstimate)? {
        guard let client = stateLock.withLock({ activeTunnelClient }) else { return nil }
        return (client.sessionGeneration, client.sessionRenewals, client.linkEstimate)
    }
    #endif

    private func installLifecycleObserversIfNeeded() {
        #if canImport(UIKit) && !os(watchOS)
        let already: Bool = stateLock.withLock { !lifecycleObservers.isEmpty }
        if already { return }
        let center = NotificationCenter.default
        var observers: [NSObjectProtocol] = []
        observers.append(center.addObserver(
            forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: nil
        ) { [weak self] _ in
            self?.tunnelAppDidEnterBackground()
        })
        // `didBecomeActive` covers a return that skipped `willEnterForeground`; after it, the
        // second call finds the app already in the foreground and does nothing.
        for name in [UIApplication.willEnterForegroundNotification, UIApplication.didBecomeActiveNotification] {
            observers.append(center.addObserver(forName: name, object: nil, queue: nil) { [weak self] _ in
                self?.tunnelAppWillEnterForeground()
            })
        }
        let extra: [NSObjectProtocol] = stateLock.withLock {
            if lifecycleObservers.isEmpty {
                lifecycleObservers = observers
                return []
            }
            return observers
        }
        for obs in extra { center.removeObserver(obs) }
        #endif
    }

    func startOutboundTunnelLoop(config: XCLoomTunnelPairingConfig, forceRestart: Bool) {
        XCLoomRuntimeConfigStore.shared.setTunnelUrl(config.relayUrl)
        stateLock.lock()
        if outboundTunnelStarted && !forceRestart {
            stateLock.unlock()
            return
        }
        outboundTunnelStarted = true
        outboundTunnelGeneration &+= 1
        let gen = outboundTunnelGeneration
        let previousTask = outboundTunnelTask
        let previousClient = activeTunnelClient
        activeTunnelClient = nil
        stateLock.unlock()

        previousTask?.cancel()
        previousClient?.invalidate()

        setTunnelStatus(.pairing(attempt: 0), generation: gen)
        installLifecycleObserversIfNeeded()

        let newTask = Task.detached(priority: .userInitiated) { [weak self] in
            if let previousTask = previousTask {
                await previousTask.value
            }
            guard !Task.isCancelled else { return }
            await self?.runOutboundTunnel(config: config, generation: gen)
        }
        stateLock.lock()
        if outboundTunnelGeneration == gen {
            outboundTunnelTask = newTask
        } else {
            newTask.cancel()
        }
        stateLock.unlock()
    }

    private func runOutboundTunnel(config: XCLoomTunnelPairingConfig, generation gen: UInt64) async {
        guard !Task.isCancelled && isCurrentTunnelGeneration(gen) else { return }
        let store = XCLoomAgentStore.shared
        let client: XCLoomEdgeTunnelClient
        do {
            let deviceKey = try XCLoomEdgeTunnelClient.loadOrCreatePersistentDeviceKey(store: store)
            client = try XCLoomEdgeTunnelClient(
                relayUrl: config.relayUrl,
                roomId: config.roomId,
                roomToken: config.roomToken,
                pairSecret: config.pairSecret,
                pinnedHostPubkeyB64: config.hostPubkeyB64,
                deviceKey: deviceKey
            )
        } catch {
            setTunnelStatus(.failed(reason: "cannot start tunnel client: \(error)"), generation: gen)
            return
        }
        #if canImport(Network)
        let pathWatcher = XCLoomNetworkPathWatcher()
        #endif
        defer {
            #if canImport(Network)
            pathWatcher.cancel()
            #endif
            client.invalidate()
            stateLock.withLock {
                if activeTunnelClient === client {
                    activeTunnelClient = nil
                }
            }
        }
        let devicePub = client.devicePublicKeyB64
        let stillCurrent: Bool = stateLock.withLock {
            guard !Task.isCancelled && gen == outboundTunnelGeneration else { return false }
            currentTunnelDevicePubkeyB64 = devicePub
            activeTunnelClient = client
            tunnelPathTracker = XCLoomPathTracker()
            return true
        }
        guard stillCurrent else { return }
        #if canImport(Network)
        pathWatcher.start { [weak self] snapshot in
            self?.tunnelNetworkPathChanged(snapshot)
        }
        #endif

        let progress = XCLoomTunnelProgressRecorder.shared
        let initialProgress = progress.snapshot(for: config)
        client.restoreSessionState(initialProgress.session)
        client.onSessionStateChanged = { state in
            progress.update(for: config, session: state)
        }
        client.onTxSequenceReserved = { state in
            progress.update(for: config, session: state)
        }

        let lifecycle = tunnelLifecycle
        var attempt = 0
        while true {
            await lifecycle.waitWhileInBackground()
            guard !Task.isCancelled && isCurrentTunnelGeneration(gen) else { return }
            let epoch = lifecycle.epoch
            attempt += 1
            stateLock.withLock { pairAttemptsTotal += 1 }
            setTunnelStatus(.pairing(attempt: attempt), generation: gen)
            do {
                _ = try await lifecycle.run { try await client.pair() }
                break
            } catch {
                guard !Task.isCancelled && isCurrentTunnelGeneration(gen) else { return }
                if lifecycle.wasCutShort(error, startedAt: epoch) {
                    // Cut short by a move to or from the background: not a failed attempt.
                    attempt -= 1
                    continue
                }
                let reason = Self.describeTunnelError(error)
                if Self.isPermanentTunnelError(error) {
                    setTunnelStatus(.failed(reason: "pairing failed: \(reason)"), generation: gen)
                    return
                }
                if attempt >= Self.maxPairAttempts {
                    setTunnelStatus(
                        .failed(reason: "pairing gave up after \(attempt) attempts: \(reason)"),
                        generation: gen,
                        transientFailure: true
                    )
                    return
                }
                await lifecycle.sleep(milliseconds: Self.backoffMilliseconds(attempt: attempt))
            }
        }
        guard !Task.isCancelled && isCurrentTunnelGeneration(gen) else { return }
        setTunnelStatus(.paired(roomId: config.roomId), generation: gen)
        await Self.sendTunnelReceipt(self.makeDeviceStateMessage(kind: "hello"), client: client)
        var lastStateReportAt = CACurrentMediaTime()
        await flushOfflineOutbox(using: client)

        var afterSeq = progress.snapshot(for: config).afterRelaySeq
        var poll = XCLoomTunnelPollState()
        var transientRetrySeq: UInt64 = 0
        var transientRetryCount: Int = 0
        let maxEnvelopeTransientRetries = 3
        let heartbeatIntervalSeconds: CFTimeInterval = 15.0

        while !Task.isCancelled && isCurrentTunnelGeneration(gen) {
            if lifecycle.isInBackground {
                await lifecycle.waitWhileInBackground()
                poll.resumed()
                continue
            }
            let epoch = lifecycle.epoch
            let waitMs = poll.nextWaitMs
            let after = afterSeq
            let page: XCLoomPollPage
            do {
                page = try await lifecycle.run { try await client.pollPage(afterSeq: after, waitMs: waitMs) }
                if poll.pollReturned() {
                    setTunnelStatus(.paired(roomId: config.roomId), generation: gen)
                    await Self.sendTunnelReceipt(self.makeDeviceStateMessage(kind: "hello"), client: client)
                    lastStateReportAt = CACurrentMediaTime()
                    await flushOfflineOutbox(using: client)
                }
            } catch {
                guard !Task.isCancelled && isCurrentTunnelGeneration(gen) else { return }
                if lifecycle.wasCutShort(error, startedAt: epoch) {
                    // Cut short by a move to or from the background, not by the network.
                    poll.resumed()
                    continue
                }
                let reason = Self.describeTunnelError(error)
                switch poll.pollFailed(
                    permanent: Self.isPermanentTunnelError(error),
                    maxFailures: Self.maxConsecutivePollFailures
                ) {
                case .stop:
                    setTunnelStatus(.failed(reason: "relay rejected polling: \(reason)"), generation: gen)
                    return
                case .giveUp(let attempts):
                    setTunnelStatus(
                        .failed(reason: "relay unreachable after \(attempts) attempts: \(reason)"),
                        generation: gen,
                        transientFailure: true
                    )
                    return
                case .retry(let attempt):
                    setTunnelStatus(.reconnecting(attempt: attempt, lastError: reason), generation: gen)
                    await lifecycle.sleep(milliseconds: Self.backoffMilliseconds(attempt: attempt))
                    if lifecycle.epoch != epoch { poll.resumed() }
                    continue
                }
            }
            let pageStartSeq = afterSeq
            var transientOpenAbortedPage = false
            for item in page.items {
                guard !Task.isCancelled && isCurrentTunnelGeneration(gen) else { return }
                do {
                    // Download + decrypt time of this envelope, reported in its receipt as
                    // `device_fetch_ms` so the host can split a 5G round trip into segments.
                    let fetchStarted = CACurrentMediaTime()
                    let opened = try await client.openEnvelopeVerified(item.envelope)
                    let fetchMs = (CACurrentMediaTime() - fetchStarted) * 1000.0
                    if transientRetrySeq == item.relaySeq {
                        transientRetrySeq = 0
                        transientRetryCount = 0
                    }
                    var ackObj = self.processOutboundTunnelPayload(
                        opened: opened,
                        config: config,
                        deferCommitRotation: true
                    )
                    ackObj["device_fetch_ms"] = fetchMs
                    let rotation: XCLoomTunnelPairingConfig? = stateLock.withLock {
                        defer { pendingRoomRotation = nil }
                        return pendingRoomRotation
                    }
                    if let next = rotation {
                        // Pair the next room BEFORE committing it to Keychain or answering
                        // `room_rotated` on the old room, preventing split-brain if `next` fails
                        // to pair (or if the `room_rotated` receipt later drops in transit).
                        let pairedNext = await self.pairCandidateRotationRoom(next: next, store: store)
                        switch pairedNext {
                        case .success:
                            guard XCLoomAgentStore.shared.savePairingConfig(next) else {
                                await Self.sendTunnelReceipt(
                                    [
                                        "ok": false,
                                        "ack_seq": opened.seq,
                                        "kind": "room_rotated",
                                        "error": "could not save the next room's configuration",
                                        "device_state": self.currentDeviceStateDict(),
                                    ],
                                    client: client
                                )
                                break
                            }
                            let ordering = XCLoomPatchOrdering(
                                relayUrl: config.relayUrl,
                                roomId: config.roomId,
                                envelopeSeq: opened.seq
                            )
                            _ = ordering.record(branch: "rotate_room", generation: nil)
                            await Self.sendTunnelReceipt(ackObj, client: client)
                            lastStateReportAt = CACurrentMediaTime()
                            if item.relaySeq > afterSeq {
                                progress.update(for: config, afterRelaySeq: item.relaySeq)
                            }
                            startOutboundTunnelLoop(config: next, forceRestart: true)
                            return
                        case .failure(let reason):
                            await Self.sendTunnelReceipt(
                                [
                                    "ok": false,
                                    "ack_seq": opened.seq,
                                    "kind": "room_rotated",
                                    "error": "could not pair next room \(next.roomId): \(reason)",
                                    "device_state": self.currentDeviceStateDict(),
                                ],
                                client: client
                            )
                            lastStateReportAt = CACurrentMediaTime()
                        }
                    } else {
                        await Self.sendTunnelReceipt(ackObj, client: client)
                        lastStateReportAt = CACurrentMediaTime()
                    }
                } catch let failure as XCLoomEnvelopeOpenFailure {
                    if xcloomIsTransientOpenFailure(failure.underlying) {
                        let attempt = (transientRetrySeq == item.relaySeq) ? (transientRetryCount + 1) : 1
                        if attempt <= maxEnvelopeTransientRetries {
                            // I2: Do NOT advance afterSeq on transient 5G chunk download failure;
                            // retry this exact envelope after short backoff.
                            transientRetrySeq = item.relaySeq
                            transientRetryCount = attempt
                            transientOpenAbortedPage = true
                            NSLog(
                                "[XCLoomHotKernel] transient open failure at relay seq %llu (attempt %d/%d); holding cursor: %@",
                                item.relaySeq, attempt, maxEnvelopeTransientRetries, failure.description
                            )
                            await lifecycle.sleep(milliseconds: Self.backoffMilliseconds(attempt: attempt))
                            break
                        }
                        transientRetrySeq = 0
                        transientRetryCount = 0
                    }
                    if let seq = failure.authenticatedSeq {
                        await Self.sendTunnelReceipt(
                            [
                                "ok": false,
                                "ack_seq": seq,
                                "kind": "error",
                                "phase": "delivery",
                                "error": "\(failure.underlying)",
                                "device_state": self.currentDeviceStateDict(),
                            ],
                            client: client
                        )
                        lastStateReportAt = CACurrentMediaTime()
                    } else if case XCLoomTunnelError.replayOrStale = failure.underlying {
                        // Already applied before a restart (persisted replay window): never re-apply or re-ack.
                    } else {
                        // Not authenticated: its seq is attacker-controlled, so it gets no receipt.
                        NSLog("[XCLoomHotAgent] dropped unauthenticated envelope at relay seq %llu: %@", item.relaySeq, failure.description)
                    }
                } catch {
                    if xcloomIsTransientOpenFailure(error) {
                        let attempt = (transientRetrySeq == item.relaySeq) ? (transientRetryCount + 1) : 1
                        if attempt <= maxEnvelopeTransientRetries {
                            transientRetrySeq = item.relaySeq
                            transientRetryCount = attempt
                            transientOpenAbortedPage = true
                            NSLog(
                                "[XCLoomHotKernel] transient envelope failure at relay seq %llu (attempt %d/%d); holding cursor: %@",
                                item.relaySeq, attempt, maxEnvelopeTransientRetries, "\(error)"
                            )
                            await lifecycle.sleep(milliseconds: Self.backoffMilliseconds(attempt: attempt))
                            break
                        }
                        transientRetrySeq = 0
                        transientRetryCount = 0
                    }
                    NSLog("[XCLoomHotAgent] envelope at relay seq %llu failed: %@", item.relaySeq, "\(error)")
                }
                if item.relaySeq > afterSeq {
                    afterSeq = item.relaySeq
                    progress.update(for: config, afterRelaySeq: afterSeq)
                }
            }
            if transientOpenAbortedPage {
                // Retry immediately on the next loop iteration (we already slept backoff above)
                // without skipping unread items in this page.
                poll.pageHandled(nextWaitMs: 0)
                continue
            }
            let pageEnd = page.cursorAfterPage(afterSeq)
            if pageEnd > afterSeq {
                afterSeq = pageEnd
                progress.update(for: config, afterRelaySeq: afterSeq)
            }
            if page.items.isEmpty && (CACurrentMediaTime() - lastStateReportAt) >= heartbeatIntervalSeconds {
                await Self.sendTunnelReceipt(self.makeDeviceStateMessage(kind: "heartbeat"), client: client)
                lastStateReportAt = CACurrentMediaTime()
            }
            // More pages are waiting: ask for the next one without long-polling only when the
            // cursor actually advanced, so a stuck relay cannot spin this loop at 0 ms.
            poll.pageHandled(nextWaitMs: page.nextPollWaitMs(startSeq: pageStartSeq, endSeq: afterSeq))
        }
    }

    private static func sendTunnelReceipt(_ ack: [String: Any], client: XCLoomEdgeTunnelClient) async {
        guard let bytes = xcSafeJSONData(ack) else { return }
        do {
            _ = try await client.pushPayload(bytes)
        } catch {
            NSLog("[XCLoomHotAgent] receipt for seq %@ not sent: %@", "\(ack["ack_seq"] ?? "?")", "\(error)")
        }
    }

    private enum RotationPairOutcome {
        case success
        case failure(String)
    }

    private func pairCandidateRotationRoom(
        next: XCLoomTunnelPairingConfig,
        store: XCLoomAgentStore
    ) async -> RotationPairOutcome {
        let candidate: XCLoomEdgeTunnelClient
        do {
            let deviceKey = try XCLoomEdgeTunnelClient.loadOrCreatePersistentDeviceKey(store: store)
            candidate = try XCLoomEdgeTunnelClient(
                relayUrl: next.relayUrl,
                roomId: next.roomId,
                roomToken: next.roomToken,
                pairSecret: next.pairSecret,
                pinnedHostPubkeyB64: next.hostPubkeyB64,
                deviceKey: deviceKey
            )
        } catch {
            return .failure("\(error)")
        }
        defer { candidate.invalidate() }
        let maxAttempts = 3
        var lastReason = "unknown error"
        for attempt in 1...maxAttempts {
            do {
                _ = try await candidate.pair()
                return .success
            } catch {
                lastReason = Self.describeTunnelError(error)
                if Self.isPermanentTunnelError(error) || attempt == maxAttempts {
                    break
                }
                await Self.waitMillisecondsAsync(Self.backoffMilliseconds(attempt: attempt))
            }
        }
        return .failure(lastReason)
    }

    func processOutboundTunnelPayload(
        opened: XCLoomOpenedEnvelope,
        config: XCLoomTunnelPairingConfig,
        deferCommitRotation: Bool = false
    ) -> [String: Any] {
        let payload = opened.payload
        let envelopeSeq = opened.seq
        let plaintextSha256 = XCLoomEdgeTunnelClient.sha256HexString(payload)
        let ordering = XCLoomPatchOrdering(relayUrl: config.relayUrl, roomId: config.roomId, envelopeSeq: envelopeSeq)
        func refused(_ kind: String, _ reason: String, phase: String? = nil) -> [String: Any] {
            var out: [String: Any] = [
                "ok": false,
                "ack_seq": envelopeSeq,
                "kind": kind,
                "error": reason,
                "plaintext_sha256": plaintextSha256,
                "device_state": currentDeviceStateDict(),
            ]
            if let phase = phase {
                out["phase"] = phase
            }
            return out
        }
        if XCLoomResourcePatchWireCodec.looksLikeResourcePatchBundle(payload) {
            let (_, resp) = handleReloadResources(headers: [:], rawBody: payload)
            var ack = resp
            ack["ack_seq"] = envelopeSeq
            ack["kind"] = "resources_reloaded"
            ack["raw_len"] = payload.count
            ack["plaintext_sha256"] = plaintextSha256
            ack["device_state"] = currentDeviceStateDict()
            return ack
        }
        if Self.looksLikeMachODylib(payload) {
            if let chain = opened.patchChain {
                // I1: Authenticated level-triggered patch chain verification.
                guard chain.patchSha256 == plaintextSha256 else {
                    return refused("dylib_reloaded", "patch_sha256 mismatch", phase: "delivery")
                }
                let (curBaseline, curApplied): (String, UInt64) = stateLock.withLock {
                    (baselineUuid, appliedChainGen)
                }
                if chain.baselineUuid != curBaseline || chain.parentGen != curApplied {
                    // Out-of-order, already-applied, or wrong-baseline patch: no error, no mutation;
                    // reply with current DeviceState so the host reconciler converges cleanly.
                    return [
                        "ok": true,
                        "ack_seq": envelopeSeq,
                        "kind": "state_sync",
                        "raw_len": payload.count,
                        "plaintext_sha256": plaintextSha256,
                        "device_state": currentDeviceStateDict(),
                    ]
                }
                let (_, resp) = stageAndReloadDylib(
                    rawBody: payload,
                    explicitGen: chain.gen,
                    preferExactPatchName: true,
                    chainMeta: chain
                )
                var ack = resp
                ack["ack_seq"] = envelopeSeq
                ack["kind"] = "dylib_reloaded"
                ack["raw_len"] = payload.count
                ack["plaintext_sha256"] = plaintextSha256
                ack["device_state"] = currentDeviceStateDict()
                return ack
            }

            // Legacy non-chain push (e.g. standalone `xcloom tunnel push-dylib`): apply in-process
            // without polluting the persisted chain, and mark `foreign_patches = true` so an
            // attached `preview --live` reconciler cleanly escalates to `needs_full_ota`.
            let branch = currentBranchId
            if let stale = ordering.staleReason(branch: branch, generation: opened.generation) {
                return refused("dylib_reloaded", stale)
            }
            let (_, resp) = stageAndReloadDylib(
                rawBody: payload,
                explicitGen: opened.generation,
                preferExactPatchName: true
            )
            var ack = resp
            ack["ack_seq"] = envelopeSeq
            ack["kind"] = "dylib_reloaded"
            ack["raw_len"] = payload.count
            ack["plaintext_sha256"] = plaintextSha256
            if resp["ok"] as? Bool == true {
                stateLock.withLock { hasForeignPatches = true }
                ack["order_persisted"] = ordering.record(branch: branch, generation: opened.generation)
            }
            ack["device_state"] = currentDeviceStateDict()
            return ack
        }
        if let cmdJson = (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any],
           let cmd = (cmdJson["cmd"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
            switch cmd {
            #if canImport(UIKit)
            case "tree":
                var ack = snapshotForegroundSceneTreeOnMain()
                ack["ack_seq"] = envelopeSeq
                ack["kind"] = "tree"
                ack["plaintext_sha256"] = plaintextSha256
                ack["device_state"] = currentDeviceStateDict()
                return ack
            case "screenshot":
                var ack = captureForegroundSceneScreenshotOnMain().1
                ack["ack_seq"] = envelopeSeq
                ack["kind"] = "screenshot"
                ack["plaintext_sha256"] = plaintextSha256
                ack["device_state"] = currentDeviceStateDict()
                return ack
            case "act":
                var ack = performForegroundSceneActionOnMain(body: cmdJson).1
                ack["ack_seq"] = envelopeSeq
                ack["kind"] = "act"
                ack["plaintext_sha256"] = plaintextSha256
                ack["device_state"] = currentDeviceStateDict()
                return ack
            #endif
            case "rotate_room":
                // Only reachable for an envelope that passed AEAD on the current room.
                if let stale = ordering.staleReason(branch: "rotate_room", generation: nil) {
                    return refused("room_rotated", stale)
                }
                let next = XCLoomTunnelPairingConfig(
                    relayUrl: (cmdJson["relay_url"] as? String) ?? "",
                    roomId: (cmdJson["room_id"] as? String) ?? "",
                    roomToken: (cmdJson["room_token"] as? String) ?? "",
                    pairSecret: (cmdJson["pair_secret"] as? String) ?? "",
                    hostPubkeyB64: cmdJson["host_pubkey_x963_b64"] as? String
                )
                let pinnedRoot = Self.pinnedInfoPlistHostPubkey()
                let rootMismatch: String? = {
                    guard let root = pinnedRoot else { return nil }
                    return Self.hostPubkeysMatch(next.hostPubkeyB64, root)
                        ? nil
                        : "rotate_room host_pubkey does not match build's signed XCLoomHostPubkey trust root"
                }()
                let problem = next.validationError()
                    ?? XCLoomTunnelPairingConfig.rotationRelayError(from: config, to: next)
                    ?? (next.hostPubkeyB64.flatMap(XCLoomPairingLink.fingerprint(hostPubB64:)) == nil
                        ? "rotate_room needs a valid host_pubkey_x963_b64" : nil)
                    ?? rootMismatch
                    ?? (next.roomId == config.roomId ? "rotate_room names the current room" : nil)
                if let problem = problem {
                    return refused("room_rotated", "invalid rotate_room: \(problem)")
                }
                if !deferCommitRotation {
                    guard XCLoomAgentStore.shared.savePairingConfig(next) else {
                        return refused("room_rotated", "could not save the next room's configuration")
                    }
                    _ = ordering.record(branch: "rotate_room", generation: nil)
                }
                stateLock.withLock { pendingRoomRotation = next }
                return [
                    "ok": true,
                    "ack_seq": envelopeSeq,
                    "kind": "room_rotated",
                    "room_id": next.roomId,
                    "plaintext_sha256": plaintextSha256,
                    "device_state": currentDeviceStateDict(),
                ]
            case "switch_branch":
                let generation = (cmdJson["generation"] as? NSNumber)?.uint64Value ?? opened.generation
                let branch = (cmdJson["branch_id"] as? String) ?? currentBranchId
                if let stale = ordering.staleReason(branch: branch, generation: generation) {
                    return refused("branch_switched", stale)
                }
                let (_, resp) = executeSwitchBranchPayload(headers: [:], jsonBody: cmdJson, rawBody: Data(), preferExactPatchName: true)
                var ack = resp
                ack["ack_seq"] = envelopeSeq
                ack["kind"] = (resp["needs_full_ota"] as? Bool == true)
                    ? "branch_needs_full_ota"
                    : "branch_switched"
                ack["plaintext_sha256"] = plaintextSha256
                if resp["ok"] as? Bool == true {
                    ack["order_persisted"] = ordering.record(branch: branch, generation: generation)
                }
                ack["device_state"] = currentDeviceStateDict()
                return ack
            case "reload_resources":
                let (_, resp) = handleReloadResources(headers: [:], rawBody: payload)
                var ack = resp
                ack["ack_seq"] = envelopeSeq
                ack["kind"] = "resources_reloaded"
                ack["raw_len"] = payload.count
                ack["plaintext_sha256"] = plaintextSha256
                ack["device_state"] = currentDeviceStateDict()
                return ack
            default:
                break
            }
        }
        return [
            "ok": true,
            "ack_seq": envelopeSeq,
            "kind": "payload_received",
            "raw_len": payload.count,
            "plaintext_sha256": plaintextSha256,
            "phys_footprint_bytes": samplePhysFootprintBytes(),
            "device_state": currentDeviceStateDict(),
        ]
    }
    #endif

    private func samplePhysFootprintBytes() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr: kern_return_t = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return kr == KERN_SUCCESS ? UInt64(info.phys_footprint) : 0
    }

    private func constantTimeEquals(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        if ab.count != bb.count { return false }
        var diff: UInt8 = 0
        for i in 0..<ab.count {
            diff |= ab[i] ^ bb[i]
        }
        return diff == 0
    }

    private func extractRequestToken(headers: [String: String]) -> String {
        if let auth = headers["authorization"]?.trimmingCharacters(in: .whitespaces),
           auth.count > 7,
           auth.prefix(7).lowercased() == "bearer " {
            let bearer = String(auth.dropFirst(7)).trimmingCharacters(in: .whitespaces)
            if !bearer.isEmpty {
                return bearer
            }
        }
        return (headers["x-xcloom-token"] ?? "").trimmingCharacters(in: .whitespaces)
    }

    private func validateOriginAndHost(headers: [String: String]) -> (code: String, detail: String)? {
        if headers["origin"] != nil {
            return ("forbidden_origin", "Origin header is not allowed on loopback control plane")
        }
        guard let rawHost = headers["host"]?.trimmingCharacters(in: .whitespaces).lowercased(),
              !rawHost.isEmpty else {
            return ("forbidden_host", "Host header is required")
        }
        let port: UInt16 = stateLock.withLock { boundLanPort }
        let allowed = [
            "127.0.0.1:\(port)",
            "localhost:\(port)",
            "[::1]:\(port)"
        ]
        guard allowed.contains(rawHost) else {
            return ("forbidden_host", "Host header must match loopback listener 127.0.0.1:\(port) or localhost:\(port)")
        }
        return nil
    }

    private func isAuthorized(headers: [String: String]) -> Bool {
        let expected: String = stateLock.withLock { configuredToken }
        guard !expected.isEmpty else { return false }
        let provided = extractRequestToken(headers: headers)
        guard !provided.isEmpty else { return false }
        return constantTimeEquals(provided, expected)
    }

    private struct ParsedHttpHeader {
        let method: String
        let path: String
        let headers: [String: String]
        let bodyStart: Int
        let contentLength: Int
        let neededTotal: Int
    }

    private final class HttpConnectionBuffer: @unchecked Sendable {
        var storage: Data = Data()
        var parsedHeader: ParsedHttpHeader? = nil

        func consume(prefixCount: Int) {
            if prefixCount >= storage.count {
                storage.removeAll(keepingCapacity: true)
            } else if prefixCount > 0 {
                storage = Data(storage.dropFirst(prefixCount))
            }
            parsedHeader = nil
        }
    }

    private struct ParsedHttpRequest {
        let method: String
        let path: String
        let headers: [String: String]
        let rawBody: Data
    }

    private enum HttpParseOutcome {
        case incomplete
        case parsed(ParsedHttpRequest)
        case error(status: Int, code: String, detail: String)
    }

    private func tryParseHttpRequest(from connBuffer: HttpConnectionBuffer) -> HttpParseOutcome {
        let parsedHeader: ParsedHttpHeader
        if let cached = connBuffer.parsedHeader {
            parsedHeader = cached
        } else {
            let buffer = connBuffer.storage
            let headerSep = Data([13, 10, 13, 10])
            guard let sepRange = buffer.range(of: headerSep) else {
                if buffer.count > Self.maxHeaderBytes {
                    return .error(status: 400, code: "headers_too_large", detail: "HTTP header block exceeds 64 KiB limit")
                }
                return .incomplete
            }
            let headerLen = sepRange.lowerBound - buffer.startIndex
            if headerLen > Self.maxHeaderBytes {
                return .error(status: 400, code: "headers_too_large", detail: "HTTP header block exceeds 64 KiB limit")
            }

            let headerData = buffer.subdata(in: buffer.startIndex..<sepRange.lowerBound)
            let headerStr = String(decoding: headerData, as: UTF8.self)
            let lines = headerStr.components(separatedBy: "\r\n")
            let reqLine = lines.first ?? "GET /status HTTP/1.1"
            let tokens = reqLine.split(separator: " ")
            let method = tokens.count > 0 ? String(tokens[0]) : "GET"
            let path = tokens.count > 1 ? String(tokens[1]) : "/status"

            var seenContentLength: UInt64?
            var headers: [String: String] = [:]
            for line in lines.dropFirst() {
                if let colon = line.firstIndex(of: ":") {
                    let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                    let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    if k == "transfer-encoding" && !v.isEmpty {
                        return .error(status: 400, code: "unsupported_transfer_encoding", detail: "Transfer-Encoding is not supported; use Content-Length")
                    }
                    if k == "content-length" {
                        guard let parsedLen = UInt64(v) else {
                            return .error(status: 400, code: "invalid_content_length", detail: "Content-Length must be a valid non-negative integer")
                        }
                        if let prev = seenContentLength, prev != parsedLen {
                            return .error(status: 400, code: "conflicting_content_length", detail: "Conflicting Content-Length headers")
                        }
                        let bodyCap = (path == "/reload_resources" || path.hasPrefix("/reload_resources?"))
                            ? UInt64(XCLoomResourcePatchConstants.maxBundleBytes)
                            : Self.maxBodyBytes
                        if parsedLen > bodyCap {
                            let limitMiB = bodyCap / (1024 * 1024)
                            return .error(status: 413, code: "payload_too_large", detail: "Content-Length exceeds \(limitMiB) MiB limit")
                        }
                        seenContentLength = parsedLen
                    }
                    headers[k] = v
                }
            }

            let contentLengthU64 = seenContentLength ?? 0
            guard let contentLength = Int(exactly: contentLengthU64) else {
                return .error(status: 413, code: "payload_too_large", detail: "Content-Length exceeds addressable limit")
            }
            let bodyStart = sepRange.upperBound - buffer.startIndex
            let (neededTotal, overflow) = bodyStart.addingReportingOverflow(contentLength)
            if overflow {
                return .error(status: 413, code: "payload_too_large", detail: "HTTP frame length overflow")
            }
            let hdr = ParsedHttpHeader(
                method: method,
                path: path,
                headers: headers,
                bodyStart: bodyStart,
                contentLength: contentLength,
                neededTotal: neededTotal
            )
            connBuffer.parsedHeader = hdr
            parsedHeader = hdr
        }

        if connBuffer.storage.count < parsedHeader.neededTotal {
            return .incomplete
        }

        let base = connBuffer.storage.startIndex
        let bodyData = connBuffer.storage.subdata(
            in: (base + parsedHeader.bodyStart)..<(base + parsedHeader.neededTotal)
        )
        connBuffer.consume(prefixCount: parsedHeader.neededTotal)
        return .parsed(ParsedHttpRequest(
            method: parsedHeader.method,
            path: parsedHeader.path,
            headers: parsedHeader.headers,
            rawBody: bodyData
        ))
    }

    private func sendJsonAndClose(_ conn: NWConnection, status: Int, obj: [String: Any]) {
        let respBytes = xcSafeJSONData(obj) ?? Data("{}".utf8)
        let hdr = "HTTP/1.1 \(status) Error\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: \(respBytes.count)\r\n\r\n"
        var pkt = Data(hdr.utf8)
        pkt.append(respBytes)
        conn.send(content: pkt, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }

    // MARK: - Unified xcloom_branch_switch, XCBR chunk_ids reassembly, and AMFI/OTA 409 handling

    public static func requiresFullOtaForDlopenError(_ errMsg: String) -> Bool {
        let lower = errMsg.lowercased()
        return lower.contains("code signature")
            || lower.contains("amfi")
            || lower.contains("not valid for use in process")
            || lower.contains("file system sandbox blocked mmap()")
            || lower.contains("library validation")
    }

    public static func buildItmsServicesURL(manifestUrl rawManifest: String?) -> URL? {
        guard let trimmed = rawManifest?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              let parsed = URL(string: trimmed),
              parsed.scheme?.lowercased() == "https",
              let host = parsed.host?.lowercased(),
              host != "127.0.0.1",
              host != "localhost",
              host != "::1" else {
            return nil
        }
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: ":/&+=?#")
        guard let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: allowed) else {
            return nil
        }
        return URL(string: "itms-services://?action=download-manifest&url=\(encoded)")
    }

    public func captureCurrentRouteStackOnMain() -> [String] {
        #if canImport(UIKit)
        return runOnMainBounded(timeoutSeconds: 2.0) { _ in
            let ctx = Self.resolveActiveWindowContext()
            var routes: [String] = []
            var seen = Set<ObjectIdentifier>()
            func walkVC(_ vc: UIViewController?, depth: Int) {
                guard let vc = vc, depth <= 64, seen.insert(ObjectIdentifier(vc)).inserted else { return }
                if let nav = vc as? UINavigationController {
                    for child in nav.viewControllers {
                        let name: String
                        if let title = child.title, !title.isEmpty {
                            name = title
                        } else {
                            name = String(describing: type(of: child))
                        }
                        routes.append(name)
                    }
                    if let visible = nav.visibleViewController, !nav.viewControllers.contains(visible) {
                        walkVC(visible, depth: depth + 1)
                    }
                    return
                }
                if let tab = vc as? UITabBarController {
                    routes.append("tab:\(tab.selectedIndex)")
                    walkVC(tab.selectedViewController, depth: depth + 1)
                    return
                }
                let label: String
                if let title = vc.title, !title.isEmpty {
                    label = title
                } else {
                    label = String(describing: type(of: vc))
                }
                routes.append(label)
                if let presented = vc.presentedViewController {
                    walkVC(presented, depth: depth + 1)
                }
            }
            walkVC(ctx.window?.rootViewController, depth: 0)
            if routes.isEmpty {
                routes.append("/")
            }
            return routes
        } ?? ["/"]
        #else
        return ["/"]
        #endif
    }

    private func triggerOtaFallbackAndPersistState(
        branchId: String,
        switchMetadata: XCLoomBranchSwitchMetadata,
        generation: UInt64?,
        errorCode: String,
        fallbackReasons: [String]
    ) -> (Int, [String: Any]) {
        let routeStack = captureCurrentRouteStackOnMain()
        let rewriteHosts = XCLoomColdLaunchBranchConfig.normalizeApiRewriteHosts(
            switchMetadata.apiRewriteHosts
        )
        let pending = XCLoomPendingOtaState(
            branchId: branchId,
            routeStack: routeStack,
            apiBaseUrl: switchMetadata.apiBaseUrl,
            apiRewriteHosts: rewriteHosts,
            sandboxDir: switchMetadata.sandboxDir,
            agentSessionId: switchMetadata.agentSessionId,
            otaManifestUrl: switchMetadata.otaManifestUrl
        )
        let pendingURL = pending.persist()
        // Only a pending target: the binary that the OTA installs confirms it on first launch.
        let pendingTargetSaved = XCLoomPendingBranchTarget(
            branchId: branchId,
            sandboxDir: switchMetadata.sandboxDir,
            apiBaseUrl: switchMetadata.apiBaseUrl,
            apiRewriteHosts: rewriteHosts,
            agentSessionId: switchMetadata.agentSessionId,
            expectedHostUuid: switchMetadata.targetHostUuid,
            writtenByHostUuid: XCLoomColdLaunchBranchConfig.currentHostMachOUUID(),
            savedAtUnixMs: Int64(Date().timeIntervalSince1970 * 1000.0)
        ).persist()

        let itmsURL = Self.buildItmsServicesURL(manifestUrl: switchMetadata.otaManifestUrl)
        var payload: [String: Any] = [
            "ok": false,
            "branch_id": branchId,
            "needs_full_ota": true,
            "needs_cold_relaunch": true,
            "fallback_reasons": fallbackReasons,
            "route_stack": routeStack,
            "pending_ota_state_path": pendingURL.path,
            "pending_branch_path": pendingTargetSaved ? XCLoomPendingBranchTarget.fileURL.path : NSNull(),
            "cancelled_tasks": 0,
            "removed_observers": 0,
            "teardown_hooks_ran": 0,
            "itms_triggered": (itmsURL != nil),
            "error": errorCode
        ]
        if let g = generation {
            payload["generation"] = g
        }
        if let itms = itmsURL {
            payload["itms_url"] = itms.absoluteString
        }
        let notifyAndOpenOnMain = {
            NotificationCenter.default.post(
                name: Self.branchNeedsFullOtaNotification,
                object: nil,
                userInfo: payload
            )
            #if canImport(UIKit) && !os(watchOS)
            if let itms = itmsURL {
                UIApplication.shared.open(itms, options: [:], completionHandler: nil)
            }
            #endif
        }
        _ = runOnMainBounded(timeoutSeconds: 3.0) { _ in
            notifyAndOpenOnMain()
        }
        return (409, payload)
    }

    public struct SwitchPayloadError: Error, @unchecked Sendable {
        public let status: Int
        public let body: [String: Any]
    }

    /// Reassemble a branch `.dylib` from verified chunks under `Library/Caches/XCLoomChunks/<sha256>`
    /// so 5G switches avoid 33% base64 JSON bloat, keeping `dylib_base64` as fallback.
    public func reassembleSwitchBranchDylib(
        switchMetadata: XCLoomBranchSwitchMetadata,
        jsonBody: [String: Any]?
    ) -> Result<Data, SwitchPayloadError> {
        let chunkIds = switchMetadata.chunkIds
        if !chunkIds.isEmpty {
            #if canImport(CryptoKit) && canImport(Compression)
            let cacheDir = XCLoomBranchesPaths.chunkCacheDirURL
            let rawChunkRefs = (jsonBody?["chunk_refs"] as? [[String: Any]])
                ?? (jsonBody?["chunks"] as? [[String: Any]])
                ?? []
            var refById: [String: [String: Any]] = [:]
            for item in rawChunkRefs {
                if let cid = (item["chunk_id"] as? String)?.lowercased() {
                    refById[cid] = item
                }
            }
            let tunnelClient: XCLoomEdgeTunnelClient? = stateLock.withLock { activeTunnelClient }

            var missing: [String] = []
            for rawCid in chunkIds {
                let cid = rawCid.lowercased()
                guard XCLoomEdgeTunnelClient.isValidSha256Hex(cid) else {
                    return .failure(SwitchPayloadError(status: 400, body: [
                        "ok": false,
                        "error": "invalid_chunk_id",
                        "chunk_id": rawCid
                    ]))
                }
                let fileURL = cacheDir.appendingPathComponent(cid, isDirectory: false)
                if !FileManager.default.fileExists(atPath: fileURL.path) {
                    missing.append(cid)
                }
            }
            if !missing.isEmpty {
                return .failure(SwitchPayloadError(status: 409, body: [
                    "ok": false,
                    "branch_id": switchMetadata.branchId ?? currentBranchId,
                    "error": "missing_cached_chunks",
                    "missing_chunk_ids": missing
                ]))
            }

            var assembled = Data()
            for rawCid in chunkIds {
                let cid = rawCid.lowercased()
                let fileURL = cacheDir.appendingPathComponent(cid, isDirectory: false)
                guard let diskBytes = try? Data(contentsOf: fileURL) else {
                    return .failure(SwitchPayloadError(status: 409, body: [
                        "ok": false,
                        "error": "missing_cached_chunks",
                        "missing_chunk_ids": [cid]
                    ]))
                }
                let directSha = XCLoomEdgeTunnelClient.sha256HexString(diskBytes)
                if XCLoomEdgeTunnelClient.constantTimeEqualsAscii(directSha, cid) {
                    assembled.append(diskBytes)
                    continue
                }
                if let client = tunnelClient,
                   let cref = refById[cid],
                   let pLen = (cref["plain_len"] as? NSNumber)?.intValue,
                   let cLen = (cref["ciphertext_len"] as? NSNumber)?.intValue,
                   let sSeq = (cref["sealed_seq"] as? NSNumber)?.uint64Value,
                   let sPart = (cref["sealed_part_idx"] as? NSNumber)?.uint16Value,
                   let decrypted = client.openCachedSealedChunk(
                       chunkId: cid,
                       plainLen: pLen,
                       ciphertextLen: cLen,
                       sealedSeq: sSeq,
                       sealedPartIdx: sPart
                   ) {
                    assembled.append(decrypted)
                    continue
                }
                return .failure(SwitchPayloadError(status: 422, body: [
                    "ok": false,
                    "error": "corrupt_cached_chunk",
                    "chunk_id": cid
                ]))
            }

            if let enc = switchMetadata.dylibEncoding, enc == "deflate-raw" {
                guard let rawLen = (jsonBody?["dylib_raw_len"] as? NSNumber)?.intValue,
                      let expectedSha = switchMetadata.dylibSha256,
                      let decompressed = try? XCLoomEdgeTunnelClient.decompressPayload(
                          encoded: assembled,
                          rawLen: rawLen,
                          compressedLen: assembled.count,
                          expectedShaHex: expectedSha,
                          encoding: "deflate-raw"
                      ) else {
                    return .failure(SwitchPayloadError(status: 422, body: [
                        "ok": false,
                        "error": "chunk_deflate_decompress_failed"
                    ]))
                }
                return .success(decompressed)
            }

            if let expectedSha = switchMetadata.dylibSha256, !expectedSha.isEmpty {
                let actualSha = XCLoomEdgeTunnelClient.sha256HexString(assembled)
                if !XCLoomEdgeTunnelClient.constantTimeEqualsAscii(actualSha, expectedSha.lowercased()) {
                    return .failure(SwitchPayloadError(status: 422, body: [
                        "ok": false,
                        "error": "dylib_sha256_mismatch",
                        "expected": expectedSha.lowercased(),
                        "actual": actualSha
                    ]))
                }
            }
            return .success(assembled)
            #else
            return .failure(SwitchPayloadError(status: 501, body: ["ok": false, "error": "cryptokit_unavailable"]))
            #endif
        }

        if let b64 = jsonBody?["dylib_base64"] as? String {
            #if canImport(CryptoKit) && canImport(Compression)
            if let decoded = XCLoomEdgeTunnelClient.decodeBase64Flexible(b64) {
                return .success(decoded)
            }
            #else
            if let decoded = Data(base64Encoded: b64) {
                return .success(decoded)
            }
            #endif
        }
        return .success(Data())
    }

    /// Runs `work` synchronously if already on the main thread, or via `DispatchQueue.main.async`
    /// guarded by a bounded `DispatchSemaphore` timeout + atomic 3-state `XCLoomCancellableOnceFlag`
    /// gate so a hung main thread never wedges the outbound tunnel loop and a slow commit never
    /// split-brains against timeout cancellation (I5).
    private func runOnMainBounded<T>(
        timeoutSeconds: TimeInterval,
        onCancelled: (() -> Void)? = nil,
        work: @escaping (XCLoomCancellableOnceFlag) -> T
    ) -> T? {
        let gate = XCLoomCancellableOnceFlag()
        if Thread.isMainThread {
            return work(gate)
        }
        let sem = DispatchSemaphore(value: 0)
        let resultBox = XCLoomLockedResultBox<T>()
        let box = XCLoomUncheckedBox(work)
        DispatchQueue.main.async {
            guard !gate.isCancelled else { return }
            resultBox.set(box.value(gate))
            sem.signal()
        }
        if sem.wait(timeout: .now() + timeoutSeconds) == .timedOut {
            if gate.tryCancel() {
                onCancelled?()
                return nil
            }
            // Main-thread block already won `tryCommit()`; wait briefly for its final reply
            // so the host receives the truthful result instead of a phantom 504 timeout.
            _ = sem.wait(timeout: .now() + 2.0)
            return resultBox.get()
        }
        return resultBox.get()
    }

    private func stageAndReloadDylib(
        rawBody: Data,
        explicitGen: UInt64?,
        preferExactPatchName: Bool,
        switchMetadata: XCLoomBranchSwitchMetadata = XCLoomBranchSwitchMetadata(),
        explicitBranchSwitch: Bool = false,
        chainMeta: XCLoomPatchChainMeta? = nil
    ) -> (Int, [String: Any]) {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        let branchRuntimeAvailable = XCLoomBranchRuntimeCall.isAvailable
        let isBaselineRevert = rawBody.isEmpty
            && switchMetadata.branchId == "baseline"
            && branchRuntimeAvailable

        var stagedGen: UInt64 = explicitGen ?? 0
        var stagedUniqueFile: String = "baseline"
        var stagedDylibPath: String? = nil

        if !switchMetadata.needsFullOta {
            if rawBody.isEmpty && !isBaselineRevert {
                return (400, ["ok": false, "error": "empty_dylib_payload"])
            }

            if let chain = chainMeta {
                guard let dst = XCLoomHotPatchChainStore.shared.stagePatchFile(
                    baselineUuid: chain.baselineUuid,
                    gen: chain.gen,
                    data: rawBody
                ) else {
                    return (500, ["ok": false, "phase": "delivery", "error": "write_failed: could not stage persisted chain dylib"])
                }
                stagedGen = chain.gen
                stagedUniqueFile = dst.lastPathComponent
                stagedDylibPath = dst.path
                stateLock.withLock {
                    if chain.gen > hotPatchGenCounter {
                        hotPatchGenCounter = chain.gen
                    }
                }
            } else {
                stateLock.lock()
                hotPatchGenCounter += 1
                let gen: UInt64
                if let exp = explicitGen, exp > 0 {
                    gen = exp
                    if exp > hotPatchGenCounter {
                        hotPatchGenCounter = exp
                    }
                } else {
                    gen = max(hotPatchGenCounter, lastCommittedSwitchGen + 1)
                    hotPatchGenCounter = gen
                }
                let exactFile = "patch_\(gen).dylib"
                let exactPath = (NSTemporaryDirectory() as NSString).appendingPathComponent(exactFile)
                if isBaselineRevert {
                    stagedUniqueFile = "baseline"
                    stagedDylibPath = nil
                } else if preferExactPatchName && !loadedExactPatchPaths.contains(exactPath) {
                    loadedExactPatchPaths.insert(exactPath)
                    stagedUniqueFile = exactFile
                    stagedDylibPath = exactPath
                } else {
                    stagedUniqueFile = "patch_\(gen)_\(UUID().uuidString).dylib"
                    stagedDylibPath = (NSTemporaryDirectory() as NSString).appendingPathComponent(stagedUniqueFile)
                }
                stagedGen = gen
                stateLock.unlock()

                if let stagePath = stagedDylibPath {
                    do {
                        try rawBody.write(to: URL(fileURLWithPath: stagePath), options: .atomic)
                    } catch {
                        return (500, ["ok": false, "phase": "delivery", "error": "write_failed: \(error.localizedDescription)"])
                    }
                }
            }
        }

        let gen = stagedGen
        let uniqueFile = stagedUniqueFile
        let dylibPath = stagedDylibPath
        let isBranchSwitchOuter = explicitBranchSwitch
            || (switchMetadata.branchId != nil)
            || (switchMetadata.sandboxDir != nil)
            || (switchMetadata.apiBaseUrl != nil)

        // I5: Perform disk I/O + dyld mapping + AMFI verification OFF the main thread on our
        // dedicated serial `patchLoadQueue` for live hot patches ONLY when `branch_runtime.c`
        // is linked (so `hot_rebind.c`'s constructor returns immediately and `_TX` slot mutation
        // still happens atomically on the main thread via `xcloom_branch_apply_hot_patch`).
        let t0 = CACurrentMediaTime()
        var preloadedHandle: UnsafeMutableRawPointer? = nil
        if !switchMetadata.needsFullOta && !isBranchSwitchOuter && branchRuntimeAvailable, let stagePath = dylibPath {
            let loadResult: (UnsafeMutableRawPointer?, String?) = {
                if Thread.isMainThread {
                    if let h = dlopen(stagePath, RTLD_NOW | RTLD_GLOBAL) {
                        return (h, nil)
                    }
                    return (nil, dlerror().map { String(cString: $0) } ?? "unknown dlopen error")
                }
                return patchLoadQueue.sync {
                    if let h = dlopen(stagePath, RTLD_NOW | RTLD_GLOBAL) {
                        return (h, nil)
                    }
                    return (nil, dlerror().map { String(cString: $0) } ?? "unknown dlopen error")
                }
            }()
            if let errMsg = loadResult.1 {
                if chainMeta == nil {
                    try? FileManager.default.removeItem(atPath: stagePath)
                }
                if Self.requiresFullOtaForDlopenError(errMsg) {
                    return self.triggerOtaFallbackAndPersistState(
                        branchId: switchMetadata.branchId ?? self.currentBranchId,
                        switchMetadata: switchMetadata,
                        generation: gen,
                        errorCode: errMsg,
                        fallbackReasons: [errMsg]
                    )
                }
                return (500, [
                    "ok": false,
                    "generation": gen,
                    "phase": "dlopen",
                    "branch_id": switchMetadata.branchId ?? self.currentBranchId,
                    "needs_full_ota": false,
                    "needs_cold_relaunch": false,
                    "cancelled_tasks": 0,
                    "removed_observers": 0,
                    "teardown_hooks_ran": 0,
                    "error": errMsg
                ])
            }
            preloadedHandle = loadResult.0
        }

        // Hop to the main thread BEFORE acquiring branchSwitchSerialLock so a background caller
        // never holds branchSwitchSerialLock across main-thread dispatch (ABBA deadlock).
        let loadOnMain = { (commitGate: XCLoomCancellableOnceFlag) -> (Int, [String: Any]) in
            self.branchSwitchSerialLock.lock()
            defer { self.branchSwitchSerialLock.unlock() }

            if switchMetadata.needsFullOta {
                return self.triggerOtaFallbackAndPersistState(
                    branchId: switchMetadata.branchId ?? self.currentBranchId,
                    switchMetadata: switchMetadata,
                    generation: explicitGen,
                    errorCode: "branch_requires_full_ota",
                    fallbackReasons: switchMetadata.fallbackReasons
                )
            }

            #if canImport(UIKit) && !os(watchOS)
            if let beforeHook = self.stateLock.withLock({ self.overlayHooks?.onBeforeBranchSwitch }) {
                let preSwitchRouteKey = self.captureCurrentRouteStackOnMain().joined(separator: "/")
                let prevBranch = self.currentBranchId
                MainActor.assumeIsolated {
                    beforeHook(preSwitchRouteKey, prevBranch)
                }
            }
            #endif

            var loadedHandle: UnsafeMutableRawPointer? = preloadedHandle
            var switchErrorMsg: String? = nil
            var usedBranchRuntime = false

            let previousBranchName = self.currentBranchId
            let targetBranch = switchMetadata.branchId ?? previousBranchName
            let isBranchSwitch = isBranchSwitchOuter
            if isBranchSwitch, let stagePath = dylibPath, !switchMetadata.isExplicitInProcessGear {
                if chainMeta == nil {
                    try? FileManager.default.removeItem(atPath: stagePath)
                }
                return (422, [
                    "ok": false,
                    "generation": gen,
                    "branch_id": targetBranch,
                    "needs_full_ota": false,
                    "needs_cold_relaunch": false,
                    "error": "switch_gear_refused",
                    "detail": "branch code is only loaded in process for switch_gear=in_process_dylib (got \(switchMetadata.switchGear ?? "none"))"
                ])
            }

            let hotPatchSym = dlsym(rtldDefault, "xcloom_branch_apply_hot_patch")

            // Seal the commit gate strictly BEFORE mutating `_TX` slots, `dlopen`, or `HEAD.json`
            // so a timeout waiter cannot race and split-brain against an in-flight apply.
            guard commitGate.tryCommit() else {
                if chainMeta == nil, let stagePath = dylibPath {
                    try? FileManager.default.removeItem(atPath: stagePath)
                }
                return (504, [
                    "ok": false,
                    "generation": gen,
                    "phase": "timeout",
                    "branch_id": targetBranch,
                    "needs_full_ota": false,
                    "needs_cold_relaunch": false,
                    "error": "main_thread_rebind_timeout",
                    "detail": "hot-reload rebind cancelled after timeout before commit"
                ])
            }

            // STRICT ORDERING: invoke xcloom_branch_apply_hot_patch (for live additive hot patches)
            // or xcloom_branch_switch (for reversible branch switches) BEFORE
            // XCLoomBranchTaskRegistry.shared.beginBranchSwitch so a failed dlopen never
            // leaves the active branch half-torn-down!
            if !isBranchSwitch, let hotPatchPtr = hotPatchSym, let stagePath = dylibPath {
                typealias ApplyHotPatchFn = @convention(c) (UnsafePointer<CChar>?) -> Int32
                typealias BranchLastErrorFn = @convention(c) () -> UnsafePointer<CChar>?
                let applyFn = unsafeBitCast(hotPatchPtr, to: ApplyHotPatchFn.self)
                let rc = stagePath.withCString { applyFn($0) }
                if rc != 0 {
                    if let errSym = dlsym(rtldDefault, "xcloom_branch_last_error"),
                       let cStr = unsafeBitCast(errSym, to: BranchLastErrorFn.self)() {
                        let msg = String(cString: cStr)
                        switchErrorMsg = msg.isEmpty ? "xcloom_branch_apply_hot_patch failed (rc=\(rc))" : msg
                    } else {
                        switchErrorMsg = dlerror().map { String(cString: $0) } ?? "xcloom_branch_apply_hot_patch failed (rc=\(rc))"
                    }
                } else {
                    usedBranchRuntime = true
                    loadedHandle = loadedHandle ?? dlopen(stagePath, RTLD_NOW | RTLD_NOLOAD)
                }
            } else if isBranchSwitch, branchRuntimeAvailable {
                typealias SnapshotBaselineFn = @convention(c) () -> Int32
                typealias BaselineCountFn = @convention(c) () -> Int

                if let countSym = dlsym(rtldDefault, "xcloom_branch_baseline_tx_count"),
                   let snapSym = dlsym(rtldDefault, "xcloom_branch_snapshot_baseline") {
                    let countFn = unsafeBitCast(countSym, to: BaselineCountFn.self)
                    if countFn() == 0 {
                        let snapFn = unsafeBitCast(snapSym, to: SnapshotBaselineFn.self)
                        _ = snapFn()
                    }
                }

                let prevHostsForC = XCLoomRuntimeConfigStore.shared.apiRewriteHostsString
                let nextHosts: [String]?? = !switchMetadata.apiRewriteHosts.isEmpty
                    ? .some(switchMetadata.apiRewriteHosts)
                    : ((isBranchSwitch || targetBranch == "baseline" || switchMetadata.apiBaseUrl == nil) ? .some(nil) : nil)
                if let hostsOpt = nextHosts {
                    let normalized = XCLoomColdLaunchBranchConfig.normalizeApiRewriteHosts(hostsOpt) ?? []
                    XCLoomBranchRuntimeCall.setApiRewriteHosts(normalized.isEmpty ? nil : normalized.joined(separator: ","))
                }
                if let failure = XCLoomBranchRuntimeCall.switchTo(
                    branchId: targetBranch,
                    dylibPath: dylibPath,
                    sandboxDir: switchMetadata.sandboxDir,
                    apiBaseUrl: switchMetadata.apiBaseUrl
                ) {
                    if nextHosts != nil {
                        XCLoomBranchRuntimeCall.setApiRewriteHosts(prevHostsForC)
                    }
                    switchErrorMsg = failure
                } else {
                    usedBranchRuntime = true
                    let nextBranchId: String?? = targetBranch == "baseline" ? .some(nil) : .some(targetBranch)
                    let nextApi: String?? = (switchMetadata.apiBaseUrl?.isEmpty == false)
                        ? .some(switchMetadata.apiBaseUrl)
                        : .some(nil)
                    XCLoomRuntimeConfigStore.shared.updateBranchRouting(
                        activeBranchId: nextBranchId,
                        apiBaseUrl: nextApi,
                        branchBackendUrl: nextApi,
                        apiRewriteHosts: nextHosts,
                        activeSandboxDir: (switchMetadata.sandboxDir?.isEmpty == false) ? .some(switchMetadata.sandboxDir) : nil
                    )
                    if let stagePath = dylibPath {
                        loadedHandle = dlopen(stagePath, RTLD_NOW | RTLD_NOLOAD)
                    }
                }
            } else if let stagePath = dylibPath {
                if let h = loadedHandle ?? dlopen(stagePath, RTLD_NOW) {
                    loadedHandle = h
                    let nextApi: String?? = (switchMetadata.apiBaseUrl?.isEmpty == false)
                        ? .some(switchMetadata.apiBaseUrl)
                        : ((isBranchSwitch || targetBranch == "baseline") ? .some(nil) : nil)
                    let nextHosts: [String]?? = !switchMetadata.apiRewriteHosts.isEmpty
                        ? .some(switchMetadata.apiRewriteHosts)
                        : ((isBranchSwitch || targetBranch == "baseline" || switchMetadata.apiBaseUrl == nil) ? .some(nil) : nil)
                    let nextBranchId: String?? = isBranchSwitch
                        ? (targetBranch == "baseline" ? .some(nil) : .some(targetBranch))
                        : nil
                    let nextSandbox: String?? = (switchMetadata.sandboxDir?.isEmpty == false)
                        ? .some(switchMetadata.sandboxDir)
                        : nil
                    XCLoomRuntimeConfigStore.shared.updateBranchRouting(
                        activeBranchId: nextBranchId,
                        apiBaseUrl: nextApi,
                        branchBackendUrl: nextApi,
                        apiRewriteHosts: nextHosts,
                        activeSandboxDir: nextSandbox
                    )
                } else {
                    switchErrorMsg = dlerror().map { String(cString: $0) } ?? "unknown dlopen error"
                }
            }

            if let errMsg = switchErrorMsg {
                if chainMeta == nil, let stagePath = dylibPath {
                    try? FileManager.default.removeItem(atPath: stagePath)
                }
                if Self.requiresFullOtaForDlopenError(errMsg) {
                    return self.triggerOtaFallbackAndPersistState(
                        branchId: targetBranch,
                        switchMetadata: switchMetadata,
                        generation: gen,
                        errorCode: errMsg,
                        fallbackReasons: [errMsg]
                    )
                }
                if errMsg.lowercased().contains("needs_cold_relaunch") {
                    let persistError = self.persistBranchAfterSwitch(
                        branchId: targetBranch,
                        dylib: rawBody,
                        switchMetadata: switchMetadata
                    )
                    let routeStack = self.captureCurrentRouteStackOnMain()
                    let pendingURL = XCLoomPendingOtaState(
                        branchId: targetBranch,
                        routeStack: routeStack,
                        apiBaseUrl: switchMetadata.apiBaseUrl,
                        sandboxDir: switchMetadata.sandboxDir,
                        agentSessionId: switchMetadata.agentSessionId,
                        otaManifestUrl: switchMetadata.otaManifestUrl
                    ).persist()
                    return (409, [
                        "ok": false,
                        "generation": gen,
                        "branch_id": targetBranch,
                        "needs_full_ota": false,
                        "needs_cold_relaunch": true,
                        "persisted": persistError == nil,
                        "persist_error": persistError ?? NSNull(),
                        "pending_ota_state_path": pendingURL.path,
                        "cancelled_tasks": 0,
                        "removed_observers": 0,
                        "teardown_hooks_ran": 0,
                        "error": errMsg
                    ])
                }
                let failurePhase = (!isBranchSwitch && hotPatchSym != nil) ? "rebind" : "dlopen"
                return (500, [
                    "ok": false,
                    "generation": gen,
                    "phase": failurePhase,
                    "branch_id": targetBranch,
                    "needs_full_ota": false,
                    "needs_cold_relaunch": false,
                    "cancelled_tasks": 0,
                    "removed_observers": 0,
                    "teardown_hooks_ran": 0,
                    "error": errMsg
                ])
            }

            let dlMs = (CACurrentMediaTime() - t0) * 1000.0
            let (teardown, nextToken): (XCLoomBranchTeardownSummary, XCLoomBranchLifecycleToken) = {
                if isBranchSwitch {
                    return XCLoomBranchTaskRegistry.shared.beginBranchSwitch(
                        to: targetBranch,
                        generation: gen
                    )
                }
                return (
                    XCLoomBranchTeardownSummary(
                        branchId: previousBranchName,
                        generation: gen,
                        cancelledTasks: 0,
                        removedObservers: 0,
                        teardownHooksRan: 0
                    ),
                    XCLoomBranchTaskRegistry.shared.activeToken
                )
            }()

            self.stateLock.lock()
            let prevPath = self.previousStagedDylibPath
            if chainMeta == nil, let stagePath = dylibPath {
                self.previousStagedDylibPath = stagePath
            }
            self.lastCommittedSwitchGen = max(self.lastCommittedSwitchGen, gen)
            self.activeBranchName = targetBranch
            if let sess = switchMetadata.agentSessionId, !sess.isEmpty {
                self.activeAgentSessionId = sess
            }
            #if canImport(SwiftUI) && canImport(UIKit)
            let rootHost = self.registeredBranchRootHost
            #endif
            self.stateLock.unlock()

            if chainMeta == nil, (!isBranchSwitch || !branchRuntimeAvailable), let prev = prevPath, prev != dylibPath {
                try? FileManager.default.removeItem(atPath: prev)
            }

            // Persist chain patches atomically under Application Support/XCLoomHotKernel/store/
            // and advance `appliedChainGen` strictly AFTER `dlopen` + `rebind` succeed (I2/I3).
            var persistError: String? = nil
            if let chain = chainMeta {
                let committed = XCLoomHotPatchChainStore.shared.commitEntry(
                    baselineUuid: chain.baselineUuid,
                    bundleBuildId: self.effectiveStoreBundleBuildId,
                    gen: chain.gen,
                    parentGen: chain.parentGen,
                    sha256: chain.patchSha256,
                    fileName: uniqueFile
                )
                self.stateLock.withLock {
                    self.appliedChainGen = chain.gen
                }
                XCLoomCrashRecorder.shared.updatePatchState(
                    appliedGen: chain.gen,
                    replayInProgress: false,
                    consecutiveCrashes: 0
                )
                XCLoomCrashRecorder.shared.appendKernelLog("patch_applied gen=\(chain.gen)")
                if !committed {
                    persistError = "could not persist HEAD.json for gen \(chain.gen)"
                }
            } else if isBranchSwitch {
                persistError = self.persistBranchAfterSwitch(
                    branchId: targetBranch,
                    dylib: rawBody,
                    switchMetadata: switchMetadata
                )
            }

            typealias CountFn = @convention(c) () -> Int
            var reboundSwift = 0
            var reboundObjc = 0
            // Slots the branch runtime actually rewrote, and how many of them were inside earlier
            // patch images (their own copies of a function the new patch replaces). Left out of
            // the reply when the branch runtime did not apply this dylib.
            var slotWrites: Int? = nil
            var patchSlotWrites: Int? = nil
            if usedBranchRuntime {
                if let sym = dlsym(rtldDefault, "xcloom_branch_last_applied_swift_count") {
                    reboundSwift = max(0, unsafeBitCast(sym, to: CountFn.self)())
                }
                if let sym = dlsym(rtldDefault, "xcloom_branch_last_applied_objc_count") {
                    reboundObjc = max(0, unsafeBitCast(sym, to: CountFn.self)())
                }
                if let sym = dlsym(rtldDefault, "xcloom_branch_last_commit_writes") {
                    slotWrites = max(0, unsafeBitCast(sym, to: CountFn.self)())
                }
                if let sym = dlsym(rtldDefault, "xcloom_branch_last_patch_slot_writes") {
                    patchSlotWrites = max(0, unsafeBitCast(sym, to: CountFn.self)())
                }
            }
            if reboundSwift == 0 && reboundObjc == 0, let handle = loadedHandle {
                if let sym = dlsym(handle, "xcloom_last_rebound_swift_count") {
                    reboundSwift = max(0, unsafeBitCast(sym, to: CountFn.self)())
                }
                if let sym = dlsym(handle, "xcloom_last_rebound_objc_count") {
                    reboundObjc = max(0, unsafeBitCast(sym, to: CountFn.self)())
                }
            }

            var rootSwapped = false
            #if canImport(SwiftUI) && canImport(UIKit)
            if isBranchSwitch, let host = rootHost {
                host.swapRoot(branchId: targetBranch, generation: gen, token: nextToken)
                rootSwapped = true
            }
            #endif

            let invalidatedHostingViews = self.invalidateSwiftUIViewGraphsOnMain()

            #if canImport(UIKit) && !os(watchOS)
            if let didSwitchHook = self.stateLock.withLock({ self.overlayHooks?.onDidSwitchBranch }) {
                MainActor.assumeIsolated {
                    didSwitchHook(targetBranch, switchMetadata.agentSessionId)
                }
            }
            #endif

            let loadedPathStr = dylibPath ?? "baseline"
            let info: [String: Any] = [
                "generation": gen,
                "branch_id": targetBranch,
                "loaded_path": loadedPathStr,
                "rebound_swift": reboundSwift,
                "rebound_objc": reboundObjc,
                "invalidated_hosting_views": invalidatedHostingViews,
                "cancelled_tasks": teardown.cancelledTasks,
                "removed_observers": teardown.removedObservers,
                "teardown_hooks_ran": teardown.teardownHooksRan,
                "root_swapped": rootSwapped,
                "needs_full_ota": false
            ]
            NotificationCenter.default.post(
                name: Self.hotReloadNotification,
                object: nil,
                userInfo: info
            )
            NotificationCenter.default.post(
                name: Self.didHotReloadDylibNotification,
                object: nil,
                userInfo: info
            )
            NotificationCenter.default.post(
                name: Self.branchDidSwitchNotification,
                object: nil,
                userInfo: info
            )
            #if canImport(UIKit)
            for scene in Self.orderedWindowScenes() {
                for win in scene.windows where !Self.isInternalOverlayWindow(win) {
                    win.setNeedsLayout()
                    win.layoutIfNeeded()
                    win.rootViewController?.view.setNeedsLayout()
                    win.rootViewController?.view.layoutIfNeeded()
                    win.rootViewController?.view.setNeedsDisplay()
                }
            }
            #endif
            var reply: [String: Any] = [
                "ok": true,
                "generation": gen,
                "branch_id": targetBranch,
                "loaded_path": loadedPathStr,
                "dlopen_ms": dlMs,
                "rebind_ms": dlMs,
                "rebound_swift": reboundSwift,
                "rebound_objc": reboundObjc,
                "invalidated_hosting_views": invalidatedHostingViews,
                "cancelled_tasks": teardown.cancelledTasks,
                "removed_observers": teardown.removedObservers,
                "teardown_hooks_ran": teardown.teardownHooksRan,
                "root_swapped": rootSwapped,
                "needs_full_ota": false,
                "needs_cold_relaunch": false,
                "used_branch_runtime": usedBranchRuntime,
                "persisted": (isBranchSwitch || chainMeta != nil) && persistError == nil,
                "persist_error": persistError ?? NSNull(),
                "detail": "reloaded \(uniqueFile)"
            ]
            if let n = slotWrites { reply["slot_writes"] = n }
            if let n = patchSlotWrites { reply["patch_slot_writes"] = n }
            return (200, reply)
        }

        if let res = runOnMainBounded(
            timeoutSeconds: Self.mainRebindTimeoutSeconds,
            onCancelled: {
                if chainMeta == nil, let stagePath = dylibPath {
                    try? FileManager.default.removeItem(atPath: stagePath)
                }
            },
            work: loadOnMain
        ) {
            return res
        }
        return (504, [
            "ok": false,
            "generation": gen,
            "phase": "timeout",
            "branch_id": switchMetadata.branchId ?? self.currentBranchId,
            "needs_full_ota": false,
            "needs_cold_relaunch": false,
            "error": "main_thread_rebind_timeout",
            "detail": "main thread did not execute hot-reload rebind within \(Int(Self.mainRebindTimeoutSeconds * 1000))ms"
        ])
    }

    /// Zero-boilerplate `@State`-preserving SwiftUI AttributeGraph invalidation across all
    /// connected windows. Uses the verified `dlsym` C `swiftcall` bridge (`AGGraphInvalidateAllValues`
    /// + `GraphHost.emptyTransaction` + `GraphHost.flushTransactions` + `DebugReplaceableView.invalidateEverything`,
    /// deliberately skipping `GraphHost.incrementPhase()`) with safe `setNeedsLayout`/`setNeedsDisplay` fallback.
    /// Unwraps nested Swift `Optional` values reflected as `Any`, returning `nil` for `.none`.
    static func unwrapOptionalMirrorValue(_ value: Any, maxDepth: Int = 8) -> Any? {
        var current = value
        for _ in 0..<maxDepth {
            let mirror = Mirror(reflecting: current)
            guard mirror.displayStyle == .optional else {
                return current
            }
            guard let (_, wrapped) = mirror.children.first else {
                return nil
            }
            current = wrapped
        }
        let finalMirror = Mirror(reflecting: current)
        return finalMirror.displayStyle == .optional ? nil : current
    }

    /// True only when `cls` or a superclass in its Objective-C hierarchy is Apple's real
    /// `SwiftUI._UIHostingView<...>` (never a user view whose name merely contains `"UIHostingView"`).
    public static func isSwiftUIHostingViewClass(_ cls: AnyClass) -> Bool {
        var cur: AnyClass? = cls
        var steps = 0
        while let c = cur, steps < 64 {
            steps += 1
            let objcName = NSStringFromClass(c)
            if objcName.hasPrefix("_TtGC7SwiftUI14_UIHostingView")
                || objcName.hasPrefix("_TtC7SwiftUI14_UIHostingView")
                || objcName.hasPrefix("SwiftUI._UIHostingView<")
                || objcName == "SwiftUI._UIHostingView" {
                return true
            }
            let swiftName = String(reflecting: c)
            if swiftName.hasPrefix("SwiftUI._UIHostingView<")
                || swiftName == "SwiftUI._UIHostingView" {
                return true
            }
            cur = class_getSuperclass(c)
        }
        return false
    }

    /// Extracts a genuine `SwiftUI.ViewGraph` / `SwiftUI.GraphHost` (or `SwiftUICore.*`) class
    /// instance from a `Mirror` child value, rejecting `Optional.none`, `NSNull`, and value types.
    /// Real Apple `SwiftUI.ViewGraph` conforms to `CustomReflectable` with `displayStyle == nil`,
    /// so we check runtime class metadata via `type(of:) as? AnyClass` and `class_getSuperclass`.
    static func unwrapSwiftUIViewGraphObject(_ value: Any) -> AnyObject? {
        guard let unwrapped = unwrapOptionalMirrorValue(value) else { return nil }
        guard let cls = type(of: unwrapped) as? AnyClass else { return nil }
        let obj = unwrapped as AnyObject
        if obj is NSNull { return nil }
        var cur: AnyClass? = cls
        var steps = 0
        while let c = cur, steps < 16 {
            steps += 1
            let reflected = String(reflecting: c)
            if reflected == "SwiftUI.ViewGraph"
                || reflected.hasPrefix("SwiftUI.ViewGraph<")
                || reflected == "SwiftUI.GraphHost"
                || reflected.hasPrefix("SwiftUI.GraphHost<")
                || reflected == "SwiftUICore.ViewGraph"
                || reflected.hasPrefix("SwiftUICore.ViewGraph<")
                || reflected == "SwiftUICore.GraphHost"
                || reflected.hasPrefix("SwiftUICore.GraphHost<") {
                return obj
            }
            cur = class_getSuperclass(c)
        }
        return nil
    }

    /// Safely locates a `SwiftUI.ViewGraph` inside a hosting view via `Mirror` without ever
    /// bridging `Optional.none` to `NSNull` or returning a non-ViewGraph object.
    static func findGraphObject(_ root: Any, depth: Int = 0) -> AnyObject? {
        guard depth <= 2, let unwrapped = unwrapOptionalMirrorValue(root) else { return nil }
        var cur: Mirror? = Mirror(reflecting: unwrapped)
        var superSteps = 0
        while let m = cur, superSteps < 32 {
            superSteps += 1
            for child in m.children {
                if child.label == "viewGraph" {
                    if let graphObj = unwrapSwiftUIViewGraphObject(child.value) {
                        return graphObj
                    }
                }
                if child.label == "viewGraphHost" {
                    if let found = findGraphObject(child.value, depth: depth + 1) {
                        return found
                    }
                }
            }
            cur = m.superclassMirror
        }
        return nil
    }

    func invalidateSwiftUIViewGraphsOnMain() -> Int {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        typealias InvalidateReplaceableFn = @convention(c) () -> Int32
        typealias InvalidateHostingFn = @convention(c) (UnsafeMutableRawPointer, Int32) -> Int32
        typealias InvalidateGraphFn = @convention(c) (UnsafeMutableRawPointer) -> Int32
        typealias StaticVoidFn = @convention(c) () -> Void

        if let sym = dlsym(rtldDefault, "xcloom_swiftui_invalidate_replaceable_views") {
            _ = unsafeBitCast(sym, to: InvalidateReplaceableFn.self)()
        } else if let sym = dlsym(rtldDefault, "$s7SwiftUI20DebugReplaceableViewV20invalidateEverythingyyFZ")
            ?? dlsym(rtldDefault, "$s7SwiftUI20DebugReplaceableViewP20invalidateEverythingyyFZ") {
            unsafeBitCast(sym, to: StaticVoidFn.self)()
        }

        let invHostingFn: InvalidateHostingFn? = dlsym(rtldDefault, "xcloom_swiftui_invalidate_hosting_view")
            .map { unsafeBitCast($0, to: InvalidateHostingFn.self) }
        let invGraphFn: InvalidateGraphFn? = dlsym(rtldDefault, "xcloom_swiftui_invalidate_view_graph")
            .map { unsafeBitCast($0, to: InvalidateGraphFn.self) }

        func invalidateViewGraphViaMirror(_ hostingView: AnyObject) -> Bool {
            guard let invGraph = invGraphFn else { return false }
            guard let vgObj = Self.findGraphObject(hostingView, depth: 0) else { return false }
            let ptr = Unmanaged.passUnretained(vgObj).toOpaque()
            return invGraph(ptr) != 0
        }

        #if canImport(UIKit)
        return MainActor.assumeIsolated { () -> Int in
            var count = 0
            var seen = Set<ObjectIdentifier>()
            func walkIOS(_ v: UIView, depth: Int) {
                guard depth <= 64, seen.insert(ObjectIdentifier(v)).inserted else { return }
                if Self.isSwiftUIHostingViewClass(type(of: v)) {
                    var did = false
                    if let invHosting = invHostingFn {
                        let ptr = Unmanaged.passUnretained(v).toOpaque()
                        did = ((invHosting(ptr, 1) & 7) != 0)
                    }
                    if !did {
                        did = invalidateViewGraphViaMirror(v)
                    }
                    if did {
                        count += 1
                    }
                    v.setNeedsLayout()
                    v.layoutIfNeeded()
                    v.setNeedsDisplay()
                }
                for sub in v.subviews { walkIOS(sub, depth: depth + 1) }
            }
            for scene in Self.orderedWindowScenes() {
                for win in scene.windows where !Self.isInternalOverlayWindow(win) {
                    walkIOS(win, depth: 0)
                }
            }
            return count
        }
        #else
        _ = invHostingFn
        _ = invalidateViewGraphViaMirror
        return 0
        #endif
    }

    private func replayPersistedResourceOverlayIfNeeded(
        store: XCLoomHotPatchChainStore,
        storeBuildId: String,
        plan: XCLoomHotPatchChainStore.ReplayPlan
    ) -> UInt64 {
        guard let activeManifest = plan.activeManifest,
              let resSha = activeManifest.resourceObjectSha,
              plan.activeGenId > 0 else {
            XCLoomResourceRouter.shared.resetToBaseline(triggerRedraw: false)
            return plan.activeGenId
        }
        guard let stackData = store.readVerifiedObject(sha256: resSha) else {
            NSLog("[XCLoomHotKernel] persisted resource object %@ missing or corrupt; reverting to baseline", resSha)
            XCLoomResourceRouter.shared.resetToBaseline(triggerRedraw: false)
            _ = store.clearResourceOverlay(bundleBuildId: storeBuildId, preserveBootState: true)
            return store.readHead()?.currentGen ?? 0
        }
        guard let layersRoot = store.ensureResourceLayersRootURL() else {
            NSLog("[XCLoomHotKernel] failed to access resource layers directory; reverting to baseline")
            XCLoomResourceRouter.shared.resetToBaseline(triggerRedraw: false)
            return plan.activeGenId
        }
        do {
            let res = try XCLoomResourceRouter.shared.replayPersistedStackData(
                stackData,
                expectedBaselineCodeUUID: baselineUuid,
                materializeRoot: layersRoot,
                triggerRedraw: false
            )
            XCLoomCrashRecorder.shared.appendKernelLog(
                "resources_replayed gen=\(res.generation) layers=\(res.activeLayerCount)"
            )
            return plan.activeGenId
        } catch {
            NSLog("[XCLoomHotKernel] rejected persisted resource overlay on cold launch: %@", "\(error)")
            XCLoomResourceRouter.shared.resetToBaseline(triggerRedraw: false)
            _ = store.clearResourceOverlay(bundleBuildId: storeBuildId, preserveBootState: true)
            return store.readHead()?.currentGen ?? 0
        }
    }

    private func handleReloadResources(
        headers: [String: String],
        rawBody: Data
    ) -> (Int, [String: Any]) {
        _ = headers
        let store = XCLoomHotPatchChainStore.shared
        let storeBuildId = effectiveStoreBundleBuildId

        func applyWireBundle(_ bundleData: Data) -> (Int, [String: Any]) {
            do {
                let result = try XCLoomResourceRouter.shared.applyPatchBundleData(
                    bundleData,
                    expectedBaselineCodeUUID: baselineUuid,
                    stageLayerDir: { _ in
                        store.allocateResourceStageDir()
                    },
                    persistStack: { stackData, stagedLayers in
                        guard let committed = store.commitResourceOverlay(
                            bundleBuildId: storeBuildId,
                            resourceStackBytes: stackData,
                            stagedLayers: stagedLayers
                        ) else {
                            return nil
                        }
                        var resolved: [String: URL] = [:]
                        for layerSha in stagedLayers.keys {
                            if let dir = store.resourceLayerDirURL(layerSha: layerSha) {
                                resolved[layerSha] = dir
                            }
                        }
                        // Never call `store.markHealthy` eagerly here: leave `lastHealthyGen`
                        // governed by `scheduleColdLaunchHealthyTimer` so A2 Rung-2 rollback stays intact.
                        return (storeGenId: committed.manifest.genId, objectSha: committed.objectSha, resolvedLayerDirs: resolved)
                    },
                    triggerRedraw: true
                )
                XCLoomCrashRecorder.shared.appendKernelLog(
                    "resources_applied gen=\(result.generation) layers=\(result.activeLayerCount)"
                )
                var reply: [String: Any] = [
                    "ok": true,
                    "generation": result.generation,
                    "active_layers": result.activeLayerCount,
                    "updated_assets": result.updatedAssets,
                    "updated_localized": result.updatedLocalized,
                    "tombstones": result.tombstones,
                    "apply_ms": xcFinite(result.applyMs),
                    "persisted": result.storeGenerationId != nil,
                    "pid": Int(ProcessInfo.processInfo.processIdentifier)
                ]
                if let gid = result.storeGenerationId {
                    reply["store_gen_id"] = gid
                }
                if let sha = result.resourceObjectSha {
                    reply["resource_object_sha"] = sha
                }
                return (200, reply)
            } catch let valErr as XCLoomResourcePatchValidationError {
                return (422, [
                    "ok": false,
                    "error_kind": valErr.kind.rawValue,
                    "error": valErr.description
                ])
            } catch {
                return (422, [
                    "ok": false,
                    "error_kind": XCLoomResourcePatchErrorKind.invalidSchema.rawValue,
                    "error": "\(error)"
                ])
            }
        }

        if XCLoomResourcePatchWireCodec.looksLikeResourcePatchBundle(rawBody) {
            return applyWireBundle(rawBody)
        }
        guard let json = (try? JSONSerialization.jsonObject(with: rawBody)) as? [String: Any] else {
            return (400, [
                "ok": false,
                "error_kind": XCLoomResourcePatchErrorKind.invalidSchema.rawValue,
                "error": "reload_resources body must be an XCLRP1 wire bundle or JSON object"
            ])
        }
        if (json["reset"] as? Bool) == true {
            let cleared = store.clearResourceOverlay(bundleBuildId: storeBuildId)
            if !cleared {
                return (500, [
                    "ok": false,
                    "reset": false,
                    "persisted_clear": false,
                    "error_kind": "storage_error",
                    "error": "failed to clear persisted resource overlay in A2 generation store",
                    "pid": Int(ProcessInfo.processInfo.processIdentifier)
                ])
            }
            XCLoomResourceRouter.shared.resetToBaseline(triggerRedraw: true)
            return (200, [
                "ok": true,
                "reset": true,
                "generation": 0,
                "persisted_clear": true,
                "pid": Int(ProcessInfo.processInfo.processIdentifier)
            ])
        }
        if let b64 = (json["bundle_base64"] as? String) ?? (json["bundle_b64"] as? String) {
            guard let decoded = Data(base64Encoded: b64) else {
                return (400, [
                    "ok": false,
                    "error_kind": XCLoomResourcePatchErrorKind.invalidSchema.rawValue,
                    "error": "invalid base64 in bundle_base64"
                ])
            }
            return applyWireBundle(decoded)
        }
        if let dirPath = (json["patch_dir"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !dirPath.isEmpty {
            do {
                let wire = try XCLoomResourcePatchWireCodec.encodeDirectoryToBundle(
                    dirURL: URL(fileURLWithPath: dirPath, isDirectory: true)
                )
                return applyWireBundle(wire)
            } catch let valErr as XCLoomResourcePatchValidationError {
                return (422, [
                    "ok": false,
                    "error_kind": valErr.kind.rawValue,
                    "error": valErr.description
                ])
            } catch {
                return (422, [
                    "ok": false,
                    "error_kind": XCLoomResourcePatchErrorKind.invalidSchema.rawValue,
                    "error": "\(error)"
                ])
            }
        }
        return (400, [
            "ok": false,
            "error_kind": XCLoomResourcePatchErrorKind.invalidSchema.rawValue,
            "error": "reload_resources JSON must specify bundle_base64, patch_dir, or reset: true"
        ])
    }

    private func handleReloadDylib(path: String, headers: [String: String], rawBody: Data) -> (Int, [String: Any]) {
        var explicitGen: UInt64? = nil
        if let hdrGen = headers["x-xcloom-generation"], let parsed = UInt64(hdrGen), parsed > 0 {
            explicitGen = parsed
        } else if let qIdx = path.firstIndex(of: "?") {
            let query = path[path.index(after: qIdx)...]
            for pair in query.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                if kv.count == 2 && kv[0] == "gen", let parsed = UInt64(kv[1]), parsed > 0 {
                    explicitGen = parsed
                }
            }
        }
        let meta = XCLoomBranchSwitchMetadata.from(headers: headers)
        return stageAndReloadDylib(
            rawBody: rawBody,
            explicitGen: explicitGen,
            preferExactPatchName: false,
            switchMetadata: meta
        )
    }

    func executeSwitchBranchPayload(
        headers: [String: String],
        jsonBody: [String: Any]?,
        rawBody: Data,
        preferExactPatchName: Bool
    ) -> (Int, [String: Any]) {
        let meta = XCLoomBranchSwitchMetadata.from(headers: headers, payloadJson: jsonBody)
        let explicitGen = (jsonBody?["generation"] as? NSNumber)?.uint64Value
            ?? headers["x-xcloom-generation"].flatMap(UInt64.init)
        if meta.needsFullOta {
            return stageAndReloadDylib(
                rawBody: Data(),
                explicitGen: explicitGen,
                preferExactPatchName: preferExactPatchName,
                switchMetadata: meta,
                explicitBranchSwitch: true
            )
        }
        let resolvedBody: Data
        switch reassembleSwitchBranchDylib(switchMetadata: meta, jsonBody: jsonBody) {
        case .success(let data):
            if !data.isEmpty {
                resolvedBody = data
            } else if jsonBody == nil && !rawBody.isEmpty {
                resolvedBody = rawBody
            } else {
                resolvedBody = Data()
            }
        case .failure(let errResp):
            return (errResp.status, errResp.body)
        }
        return stageAndReloadDylib(
            rawBody: resolvedBody,
            explicitGen: explicitGen,
            preferExactPatchName: preferExactPatchName,
            switchMetadata: meta,
            explicitBranchSwitch: true
        )
    }

    private func handleSwitchBranch(headers: [String: String], rawBody: Data) -> (Int, [String: Any]) {
        let jsonBody = (try? JSONSerialization.jsonObject(with: rawBody)) as? [String: Any]
        return executeSwitchBranchPayload(
            headers: headers,
            jsonBody: jsonBody,
            rawBody: rawBody,
            preferExactPatchName: false
        )
    }

    private func writeHotAgentDiscoveryFile(port: UInt16) {
        guard port > 0 else { return }
        let tok: String = stateLock.withLock { configuredToken }
        var info: [String: Any] = [
            "pid": Int(ProcessInfo.processInfo.processIdentifier),
            "port": Int(port),
            "bundle_id": Bundle.main.bundleIdentifier ?? "",
            "agent": "xcloom_hot_agent"
        ]
        if !tok.isEmpty {
            info["token"] = tok
        }
        guard let data = xcSafeJSONData(info, options: []) else { return }
        let dir = NSTemporaryDirectory() as NSString
        let dstPath = dir.appendingPathComponent("xcloom_hot_agent.json")
        let tmpPath = dir.appendingPathComponent("xcloom_hot_agent.json.tmp.\(ProcessInfo.processInfo.processIdentifier)")
        let fd = open(tmpPath, O_WRONLY | O_CREAT | O_TRUNC, mode_t(0o600))
        if fd >= 0 {
            _ = fchmod(fd, mode_t(0o600))
            data.withUnsafeBytes { rawBuf in
                if let base = rawBuf.baseAddress, data.count > 0 {
                    var offset = 0
                    while offset < data.count {
                        let written = write(fd, base.advanced(by: offset), data.count - offset)
                        if written <= 0 { break }
                        offset += written
                    }
                }
            }
            close(fd)
            _ = rename(tmpPath, dstPath)
        }
    }

    #if canImport(UIKit)
    public struct ActiveWindowContext {
        public let scene: UIWindowScene?
        public let window: UIWindow?
        public let bounds: CGRect
        public let horizontalSizeClass: String?
        public let verticalSizeClass: String?
    }

    private static func isInternalOverlayWindow(_ win: UIWindow) -> Bool {
        if let pred = XCLoomHotAgent.shared.stateLock.withLock({ XCLoomHotAgent.shared.overlayHooks?.isOverlayWindow }),
           pred(win) {
            return true
        }
        let clsName = NSStringFromClass(type(of: win))
        return clsName.contains("XCLoomDevEdgeHandleWindow")
    }

    private static func sceneActivationRank(_ state: UIScene.ActivationState) -> Int {
        switch state {
        case .foregroundActive: return 0
        case .foregroundInactive: return 1
        case .background: return 2
        case .unattached: return 3
        @unknown default: return 4
        }
    }

    public static func orderedWindowScenes() -> [UIWindowScene] {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.sorted { sceneActivationRank($0.activationState) < sceneActivationRank($1.activationState) }
    }

    private static func sizeClassLabel(_ raw: UIUserInterfaceSizeClass, fallbackDimension: CGFloat) -> String? {
        switch raw {
        case .compact: return "compact"
        case .regular: return "regular"
        case .unspecified:
            guard fallbackDimension > 0 else { return nil }
            return fallbackDimension >= 620.0 ? "regular" : "compact"
        @unknown default:
            guard fallbackDimension > 0 else { return nil }
            return fallbackDimension >= 620.0 ? "regular" : "compact"
        }
    }

    /// Resolve active foreground `UIWindowScene` key-window / `coordinateSpace` bounds dynamically on every
    /// query so live `iPhone Duo` fold/unfold transitions (`466x678` `.compact` <-> `951x669` `.regular`)
    /// never freeze on static screen bounds. Excludes `XCLoomDevEdgeHandleWindow`.
    public static func resolveActiveWindowContext() -> ActiveWindowContext {
        let scenes = orderedWindowScenes()
        let activeScene = scenes.first(where: { !$0.windows.isEmpty }) ?? scenes.first
        let activeWindow: UIWindow? = {
            guard let scene = activeScene else { return nil }
            let appWindows = scene.windows.filter { !isInternalOverlayWindow($0) }
            if let kw = scene.keyWindow, !isInternalOverlayWindow(kw), !kw.isHidden, xcIsFiniteRect(kw.bounds), kw.bounds.width > 0, kw.bounds.height > 0 {
                return kw
            }
            if let kw2 = appWindows.first(where: { $0.isKeyWindow && !$0.isHidden && xcIsFiniteRect($0.bounds) && $0.bounds.width > 0 && $0.bounds.height > 0 }) {
                return kw2
            }
            if let vis = appWindows.first(where: { !$0.isHidden && xcIsFiniteRect($0.bounds) && $0.bounds.width > 0 && $0.bounds.height > 0 }) {
                return vis
            }
            return appWindows.first
        }()

        let bounds: CGRect = {
            if let win = activeWindow, xcIsFiniteRect(win.bounds), win.bounds.width > 0, win.bounds.height > 0 {
                return win.bounds
            }
            if let scene = activeScene {
                let csBounds = scene.coordinateSpace.bounds
                if xcIsFiniteRect(csBounds) && csBounds.width > 0 && csBounds.height > 0 {
                    return csBounds
                }
            }
            return .zero
        }()

        let traits = activeWindow?.traitCollection ?? activeScene?.traitCollection
        let hClass = traits.flatMap { sizeClassLabel($0.horizontalSizeClass, fallbackDimension: bounds.width) }
        let vClass = traits.flatMap { sizeClassLabel($0.verticalSizeClass, fallbackDimension: bounds.height) }

        return ActiveWindowContext(
            scene: activeScene,
            window: activeWindow,
            bounds: bounds,
            horizontalSizeClass: hClass,
            verticalSizeClass: vClass
        )
    }

    private static func isSensitiveTextInput(_ traits: UITextInputTraits) -> Bool {
        if traits.isSecureTextEntry == true {
            return true
        }
        if let contentType = traits.textContentType {
            if contentType == .password {
                return true
            }
            if #available(iOS 12.0, tvOS 12.0, *) {
                if contentType == .newPassword || contentType == .oneTimeCode {
                    return true
                }
            }
        }
        return false
    }

    private struct UncheckedBox<T>: @unchecked Sendable {
        let value: T
    }

    private struct CollectedForegroundElement {
        let id: String
        let identifier: String
        let label: String
        let value: String
        let frame: CGRect
        let interactive: Bool
        let view: UIView
        let axObject: NSObject?
        let dict: [String: Any]
    }

    @MainActor
    public static func extractAccessibilityIdentifier(_ obj: NSObject) -> String {
        if let ident = (obj as? UIAccessibilityIdentification)?.accessibilityIdentifier {
            let trimmed = ident.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        // SwiftUI.AccessibilityNode implements -accessibilityIdentifier without conforming to
        // UIAccessibilityIdentification in Swift's existential witness table.
        let sel = Selector(("accessibilityIdentifier"))
        if obj.responds(to: sel),
           let raw = obj.perform(sel)?.takeUnretainedValue() as? String {
            return raw.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return ""
    }

    @MainActor
    public static func enableSwiftUIAccessibilityIfNeeded(_ view: UIView) {
        guard Self.isSwiftUIHostingViewClass(type(of: view)) else { return }
        typealias EnableAxFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        guard let sym = dlsym(rtldDefault, "xcloom_swiftui_enable_accessibility") else { return }
        let fn = unsafeBitCast(sym, to: EnableAxFn.self)
        let didEnable = fn(Unmanaged.passUnretained(view).toOpaque())
        if didEnable != 0 {
            view.setNeedsLayout()
            view.layoutIfNeeded()
        }
    }

    @MainActor
    private static func childAccessibilityElements(of obj: NSObject) -> [Any] {
        if let elems = obj.accessibilityElements, !elems.isEmpty {
            return elems
        }
        let cnt = obj.accessibilityElementCount()
        if cnt > 0 && cnt != NSNotFound && cnt <= 200 {
            var collected: [Any] = []
            collected.reserveCapacity(cnt)
            for idx in 0..<cnt {
                if let child = obj.accessibilityElement(at: idx) {
                    collected.append(child)
                }
            }
            if !collected.isEmpty {
                return collected
            }
        }
        if #available(iOS 17.0, *), let autoElems = obj.automationElements, !autoElems.isEmpty {
            return autoElems
        }
        return []
    }

    private func collectForegroundViews(in win: UIWindow) -> (
        flat: [CollectedForegroundElement],
        nested: [[String: Any]]
    ) {
        let winBox = UncheckedBox(value: win)
        let resBox: UncheckedBox<(
            flat: [CollectedForegroundElement],
            nested: [[String: Any]]
        )> = MainActor.assumeIsolated {
        let win = winBox.value
        var flat: [CollectedForegroundElement] = []
        var counter = 0
        var seenAxIds = Set<ObjectIdentifier>()

        @MainActor func axRoleAndFlags(_ obj: NSObject, label: String) -> (role: String, interactive: Bool, enabled: Bool, selected: Bool) {
            let traits = obj.accessibilityTraits
            let isBtn = traits.contains(.button)
            let isLink = traits.contains(.link)
            let isAdj = traits.contains(.adjustable)
            let isSearch = traits.contains(.searchField)
            let isKey = traits.contains(.keyboardKey)
            let isHeader = traits.contains(.header)
            let isImg = traits.contains(.image)
            let isStaticText = traits.contains(.staticText)
            let selected = traits.contains(.selected)
            let enabled = !traits.contains(.notEnabled)
            let hasCustomActions = !(obj.accessibilityCustomActions ?? []).isEmpty
            let role: String
            if isBtn { role = "Button" }
            else if isLink { role = "Link" }
            else if isAdj { role = "Slider" }
            else if isSearch { role = "SearchField" }
            else if isKey { role = "Key" }
            else if isHeader { role = "Heading" }
            else if isImg { role = "Image" }
            else if isStaticText || !label.isEmpty { role = "StaticText" }
            else { role = String(describing: type(of: obj)) }
            let interactive = isBtn || isLink || isAdj || isSearch || isKey || hasCustomActions
            return (role, interactive, enabled, selected)
        }

        @MainActor func walkAx(_ elem: Any, hostView: UIView, depth: Int) -> [[String: Any]] {
            if depth > 16 || counter >= 1500 { return [] }
            guard let obj = elem as? NSObject else { return [] }
            if !seenAxIds.insert(ObjectIdentifier(obj)).inserted { return [] }
            if let subView = obj as? UIView, subView !== hostView { return [] }
            let rawLabel = (obj.accessibilityLabel ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let rawValue = (obj.accessibilityValue ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let rawId = Self.extractAccessibilityIdentifier(obj)
            let screenRect = obj.accessibilityFrame
            let rectSane = xcIsFiniteRect(screenRect)
                && screenRect.width > 0.5
                && screenRect.height > 0.5
            let rawRect = rectSane
                ? win.convert(screenRect, from: nil)
                : win.convert(hostView.bounds, from: hostView)
            let r = xcFiniteRect(rawRect)
            let effectiveLabel = !rawLabel.isEmpty ? rawLabel : rawValue
            let meta = axRoleAndFlags(obj, label: effectiveLabel)

            var childNodes: [[String: Any]] = []
            for child in Self.childAccessibilityElements(of: obj) {
                childNodes.append(contentsOf: walkAx(child, hostView: hostView, depth: depth + 1))
            }

            let hasSelfContent = !effectiveLabel.isEmpty || !rawId.isEmpty || !rawValue.isEmpty || meta.interactive
            if !hasSelfContent {
                return childNodes
            }
            counter += 1
            let elemId = "@e\(counter)"
            var flatDict: [String: Any] = [
                "id": elemId,
                "identifier": rawId,
                "role": meta.role,
                "type": meta.role,
                "swift_type": String(reflecting: type(of: obj)),
                "label": effectiveLabel,
                "title": effectiveLabel,
                "value": rawValue,
                "enabled": meta.enabled,
                "selected": meta.selected,
                "focused": false,
                "interactive": meta.interactive,
                "frame": [
                    "x": xcFinite(r.minX),
                    "y": xcFinite(r.minY),
                    "w": xcFinite(r.width),
                    "h": xcFinite(r.height),
                    "width": xcFinite(r.width),
                    "height": xcFinite(r.height)
                ]
            ]
            if let srcTag = XCLoomResolvedSourceTag.parse(fromIdentifier: rawId) {
                flatDict["source_file"] = srcTag.file
                flatDict["source_line"] = srcTag.line
                flatDict["source_view_type"] = srcTag.viewType
            }
            flat.append(CollectedForegroundElement(
                id: elemId,
                identifier: rawId,
                label: effectiveLabel,
                value: rawValue,
                frame: r,
                interactive: meta.interactive,
                view: hostView,
                axObject: obj,
                dict: flatDict
            ))
            var treeDict = flatDict
            treeDict["children"] = childNodes
            return [treeDict]
        }

        @MainActor func walk(_ v: UIView, depth: Int) -> [String: Any]? {
            if v.isHidden || v.alpha <= 0.01 || depth > 24 || counter >= 1500 { return nil }
            counter += 1
            let elemId = "@e\(counter)"
            let r = xcFiniteRect(win.convert(v.bounds, from: v))
            let lbl: String
            var valStr = v.accessibilityValue ?? ""
            if let ul = v as? UILabel, let t = ul.text, !t.isEmpty {
                lbl = t
            } else if let ub = v as? UIButton, let t = ub.currentTitle, !t.isEmpty {
                lbl = t
            } else if let tf = v as? UITextField {
                if Self.isSensitiveTextInput(tf) {
                    let hasText = !(tf.text ?? "").isEmpty
                    lbl = hasText ? "[REDACTED]" : (tf.placeholder ?? v.accessibilityLabel ?? "")
                    valStr = hasText ? "[REDACTED]" : ""
                } else if let t = tf.text, !t.isEmpty {
                    lbl = t
                    valStr = t
                } else {
                    lbl = tf.placeholder ?? v.accessibilityLabel ?? ""
                }
            } else if let tv = v as? UITextView {
                if Self.isSensitiveTextInput(tv) {
                    let hasText = !(tv.text ?? "").isEmpty
                    lbl = hasText ? "[REDACTED]" : (v.accessibilityLabel ?? "")
                    valStr = hasText ? "[REDACTED]" : ""
                } else if let t = tv.text, !t.isEmpty {
                    lbl = t
                    valStr = t
                } else {
                    lbl = v.accessibilityLabel ?? ""
                }
            } else if let sw = v as? UISwitch {
                lbl = v.accessibilityLabel ?? ""
                valStr = sw.isOn ? "1" : "0"
            } else if let sl = v as? UISlider {
                lbl = v.accessibilityLabel ?? ""
                valStr = String(format: "%.2f", sl.value)
            } else {
                lbl = v.accessibilityLabel ?? ""
            }
            let ident = v.accessibilityIdentifier ?? ""
            let roleName = String(describing: type(of: v))
            let enabled = (v as? UIControl)?.isEnabled ?? v.isUserInteractionEnabled
            let selected = (v as? UIControl)?.isSelected ?? false
            let focused = v.isFirstResponder
            let hasTap = v.isUserInteractionEnabled && (v.gestureRecognizers ?? []).contains { $0.isEnabled && $0 is UITapGestureRecognizer }
            let interactive = (v is UIControl) || hasTap || v.isAccessibilityElement

            var flatDict: [String: Any] = [
                "id": elemId,
                "identifier": ident.isEmpty ? elemId : ident,
                "role": roleName,
                "type": roleName,
                "swift_type": String(reflecting: type(of: v)),
                "label": lbl,
                "title": lbl,
                "value": valStr,
                "enabled": enabled,
                "selected": selected,
                "focused": focused,
                "interactive": interactive,
                "frame": [
                    "x": xcFinite(r.minX),
                    "y": xcFinite(r.minY),
                    "w": xcFinite(r.width),
                    "h": xcFinite(r.height),
                    "width": xcFinite(r.width),
                    "height": xcFinite(r.height)
                ]
            ]
            if let srcTag = XCLoomResolvedSourceTag.parse(fromIdentifier: ident) {
                flatDict["source_file"] = srcTag.file
                flatDict["source_line"] = srcTag.line
                flatDict["source_view_type"] = srcTag.viewType
            }
            flat.append(CollectedForegroundElement(
                id: elemId,
                identifier: ident,
                label: lbl,
                value: valStr,
                frame: r,
                interactive: interactive,
                view: v,
                axObject: nil,
                dict: flatDict
            ))

            var childNodes: [[String: Any]] = []
            var axChildren = Self.childAccessibilityElements(of: v)
            if axChildren.isEmpty
                && (v.subviews.isEmpty || roleName.contains("UIHostingView") || roleName.contains("PlatformViewHost")) {
                Self.enableSwiftUIAccessibilityIfNeeded(v)
                axChildren = Self.childAccessibilityElements(of: v)
            }
            for child in axChildren {
                childNodes.append(contentsOf: walkAx(child, hostView: v, depth: depth + 1))
            }
            for sub in v.subviews {
                if let child = walk(sub, depth: depth + 1) {
                    childNodes.append(child)
                }
            }
            var treeDict = flatDict
            treeDict["children"] = childNodes
            return treeDict
        }

        var roots: [[String: Any]] = []
        if let rootDict = walk(win, depth: 0) {
            roots.append(rootDict)
        }
        return UncheckedBox(value: (flat, roots))
        }
        return resBox.value
    }

    private func snapshotForegroundSceneTreeOnMain() -> [String: Any] {
        runOnMainBounded(timeoutSeconds: Self.mainRebindTimeoutSeconds) { _ in
            let ctx = Self.resolveActiveWindowContext()
            let safeBounds = xcFiniteRect(ctx.bounds)
            let w = xcFinite(safeBounds.width)
            let h = xcFinite(safeBounds.height)
            var out: [String: Any] = [
                "ok": true,
                "type": "Application",
                "role": "Application",
                "frame": [
                    "x": xcFinite(safeBounds.origin.x),
                    "y": xcFinite(safeBounds.origin.y),
                    "width": w,
                    "height": h
                ],
                "viewport": [
                    "width": w,
                    "height": h
                ]
            ]
            if let hClass = ctx.horizontalSizeClass {
                out["horizontalSizeClass"] = hClass
            }
            if let vClass = ctx.verticalSizeClass {
                out["verticalSizeClass"] = vClass
            }
            if let win = ctx.window, w > 0, h > 0 {
                let (flat, nested) = self.collectForegroundViews(in: win)
                out["elements"] = flat.map { $0.dict }
                out["children"] = nested
            } else {
                out["ok"] = false
                out["error"] = "no_active_window_scene"
            }
            return out
        } ?? [
            "ok": false,
            "phase": "timeout",
            "error": "main_thread_timeout",
            "detail": "main thread did not respond to tree snapshot within \(Int(Self.mainRebindTimeoutSeconds * 1000))ms"
        ]
    }

    private func captureForegroundSceneScreenshotOnMain() -> (Int, [String: Any]) {
        runOnMainBounded(timeoutSeconds: Self.mainRebindTimeoutSeconds) { _ in
            let ctx = Self.resolveActiveWindowContext()
            guard let win = ctx.window else {
                return (503, [
                    "ok": false,
                    "error": "no_active_window_scene",
                    "viewport": ["width": 0.0, "height": 0.0]
                ])
            }
            let renderBounds: CGRect = (xcIsFiniteRect(win.bounds) && win.bounds.width >= 1 && win.bounds.height >= 1)
                ? win.bounds
                : ctx.bounds
            guard xcIsFiniteRect(renderBounds), renderBounds.width >= 1, renderBounds.height >= 1 else {
                return (503, [
                    "ok": false,
                    "error": "no_active_window_scene",
                    "viewport": ["width": 0.0, "height": 0.0]
                ])
            }
            let renderer = UIGraphicsImageRenderer(bounds: renderBounds)
            let png = renderer.pngData { _ in
                win.drawHierarchy(in: renderBounds, afterScreenUpdates: false)
            }
            var resp: [String: Any] = [
                "ok": true,
                "sessionId": "xcloom-hot-1",
                "value": png.base64EncodedString(),
                "viewport": [
                    "width": xcFinite(renderBounds.width),
                    "height": xcFinite(renderBounds.height)
                ]
            ]
            if let hClass = ctx.horizontalSizeClass {
                resp["horizontalSizeClass"] = hClass
            }
            if let vClass = ctx.verticalSizeClass {
                resp["verticalSizeClass"] = vClass
            }
            return (200, resp)
        } ?? (504, [
            "ok": false,
            "phase": "timeout",
            "error": "main_thread_timeout",
            "detail": "main thread did not respond to screenshot capture within \(Int(Self.mainRebindTimeoutSeconds * 1000))ms"
        ])
    }

    private static func parseCoordinateTarget(_ rawTarget: String?) -> (Double, Double)? {
        guard var t = rawTarget?.trimmingCharacters(in: .whitespaces), !t.isEmpty else { return nil }
        if t.hasPrefix("@(") && t.hasSuffix(")") {
            t = String(t.dropFirst(2).dropLast())
        } else if t.hasPrefix("(") && t.hasSuffix(")") {
            t = String(t.dropFirst().dropLast())
        } else if t.hasPrefix("@e") {
            return nil
        }
        let comps = t.split(separator: ",")
        guard comps.count == 2,
              let x = Double(comps[0].trimmingCharacters(in: .whitespaces)),
              let y = Double(comps[1].trimmingCharacters(in: .whitespaces)),
              x.isFinite, y.isFinite else {
            return nil
        }
        return (x, y)
    }

    @MainActor
    private static func pickBestMatchedElement(_ matches: [CollectedForegroundElement]) -> CollectedForegroundElement? {
        if matches.isEmpty { return nil }
        return matches.first(where: { $0.interactive && $0.axObject != nil })
            ?? matches.first(where: { $0.interactive })
            ?? matches.first(where: { $0.axObject != nil })
            ?? matches.first
    }

    @MainActor
    private static func hitTestCollectedElement(
        at pt: CGPoint,
        flat: [CollectedForegroundElement],
        win: UIWindow
    ) -> CollectedForegroundElement {
        let axHits = flat.filter { el in
            el.axObject != nil
                && xcIsFiniteRect(el.frame)
                && el.frame.width > 0.5
                && el.frame.height > 0.5
                && el.frame.contains(pt)
        }
        if let bestAx = axHits.min(by: { a, b in
            if a.interactive != b.interactive {
                return a.interactive && !b.interactive
            }
            return (a.frame.width * a.frame.height) < (b.frame.width * b.frame.height)
        }) {
            return bestAx
        }
        let hitView = win.hitTest(pt, with: nil) ?? win
        if let matched = flat.first(where: { $0.axObject == nil && $0.view === hitView }) {
            return matched
        }
        return CollectedForegroundElement(
            id: "",
            identifier: hitView.accessibilityIdentifier ?? "",
            label: hitView.accessibilityLabel ?? "",
            value: hitView.accessibilityValue ?? "",
            frame: xcFiniteRect(win.convert(hitView.bounds, from: hitView)),
            interactive: hitView is UIControl || hitView.isAccessibilityElement,
            view: hitView,
            axObject: nil,
            dict: [:]
        )
    }

    @MainActor
    private static func resolveActionTarget(
        body: [String: Any],
        flat: [CollectedForegroundElement],
        win: UIWindow
    ) -> CollectedForegroundElement? {
        if let explicitX = (body["x"] as? NSNumber)?.doubleValue,
           let explicitY = (body["y"] as? NSNumber)?.doubleValue {
            guard explicitX.isFinite, explicitY.isFinite else { return nil }
            return hitTestCollectedElement(at: CGPoint(x: explicitX, y: explicitY), flat: flat, win: win)
        }
        guard let rawTarget = (body["target"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawTarget.isEmpty else {
            return flat.first(where: { $0.axObject == nil && $0.view === win })
                ?? CollectedForegroundElement(
                    id: "",
                    identifier: win.accessibilityIdentifier ?? "",
                    label: "",
                    value: "",
                    frame: win.bounds,
                    interactive: false,
                    view: win,
                    axObject: nil,
                    dict: [:]
                )
        }
        if rawTarget.hasPrefix("@e") {
            return flat.first(where: { $0.id == rawTarget })
        }
        if let (px, py) = Self.parseCoordinateTarget(rawTarget) {
            return hitTestCollectedElement(at: CGPoint(x: px, y: py), flat: flat, win: win)
        }
        if rawTarget.hasPrefix("id:") {
            let needle = String(rawTarget.dropFirst(3))
            guard !needle.isEmpty else { return nil }
            return pickBestMatchedElement(flat.filter { $0.identifier == needle })
        }
        if rawTarget.hasPrefix("label~:") {
            let needle = String(rawTarget.dropFirst(7))
            guard !needle.isEmpty else { return nil }
            return pickBestMatchedElement(flat.filter {
                $0.label.localizedCaseInsensitiveContains(needle)
            })
        }
        if rawTarget.hasPrefix("label:") {
            let needle = String(rawTarget.dropFirst(6))
            guard !needle.isEmpty else { return nil }
            return pickBestMatchedElement(flat.filter { $0.label == needle })
        }
        if rawTarget.hasPrefix("text~:") {
            let needle = String(rawTarget.dropFirst(6))
            guard !needle.isEmpty else { return nil }
            return pickBestMatchedElement(flat.filter {
                $0.label.localizedCaseInsensitiveContains(needle)
                    || $0.value.localizedCaseInsensitiveContains(needle)
            })
        }
        if rawTarget.hasPrefix("text:") {
            let needle = String(rawTarget.dropFirst(5))
            guard !needle.isEmpty else { return nil }
            return pickBestMatchedElement(flat.filter {
                $0.label == needle || $0.value == needle
            })
        }
        return pickBestMatchedElement(flat.filter {
            (!($0.identifier.isEmpty) && $0.identifier == rawTarget) || $0.label == rawTarget
        })
    }

    private func performForegroundSceneActionOnMain(body: [String: Any]) -> (Int, [String: Any]) {
        let bodyBox = UncheckedBox(value: body)
        let resBox: UncheckedBox<(Int, [String: Any])> = runOnMainBounded(timeoutSeconds: Self.mainRebindTimeoutSeconds) { _ in
            MainActor.assumeIsolated {
            let body = bodyBox.value
            let t0 = CACurrentMediaTime()
            let ctx = Self.resolveActiveWindowContext()
            guard let win = ctx.window, ctx.bounds.width > 0, ctx.bounds.height > 0 else {
                return UncheckedBox(value: (404, [
                    "ok": false,
                    "error": "no_active_window_scene"
                ]))
            }
            let op = ((body["op"] as? String) ?? "tap").trimmingCharacters(in: .whitespaces).lowercased()
            let target = body["target"] as? String
            let (flat, _) = self.collectForegroundViews(in: win)

            guard let matched = Self.resolveActionTarget(body: body, flat: flat, win: win) else {
                return UncheckedBox(value: (404, ["ok": false, "error": "target_not_found", "target": target ?? ""]))
            }
            let targetView = matched.view
            let breadcrumbTarget = target
                ?? (!matched.identifier.isEmpty ? matched.identifier : nil)
                ?? (!matched.label.isEmpty ? matched.label : nil)
                ?? String(describing: type(of: matched.axObject ?? targetView))

            switch op {
            case "type", "set_value", "fill", "input":
                let val = (body["text"] as? String) ?? ""
                var inputView: UIView? = (targetView is UITextField || targetView is UITextView) ? targetView : nil
                if inputView == nil && matched.axObject != nil {
                    inputView = flat.first(where: { el in
                        el.axObject == nil
                            && (el.view is UITextField || el.view is UITextView)
                            && el.frame.intersects(matched.frame)
                    })?.view
                }
                if let tf = inputView as? UITextField {
                    tf.text = val
                    tf.sendActions(for: .editingChanged)
                } else if let tv = inputView as? UITextView {
                    tv.text = val
                } else {
                    return UncheckedBox(value: (422, [
                        "ok": false,
                        "error": "target_not_text_input",
                        "target": target ?? "",
                        "detail": "\(type(of: matched.axObject ?? targetView)) is not a UITextField or UITextView; nothing was typed"
                    ]))
                }
                if let onBreadcrumb = self.stateLock.withLock({ self.overlayHooks?.onBreadcrumb }) {
                    onBreadcrumb("type", breadcrumbTarget, ["length": "\(val.count)"])
                }
            case "tap", "press", "click":
                var activated = false
                if let axObj = matched.axObject {
                    if axObj.accessibilityActivate() {
                        activated = true
                    } else if let ctrl = axObj as? UIControl {
                        ctrl.sendActions(for: .touchUpInside)
                        activated = true
                    }
                } else if let ctrl = targetView as? UIControl {
                    ctrl.sendActions(for: .touchUpInside)
                    activated = true
                } else if targetView.accessibilityActivate() {
                    activated = true
                }
                if !activated {
                    return UncheckedBox(value: (422, [
                        "ok": false,
                        "error": "action_not_performed",
                        "target": target ?? "",
                        "detail": "\(type(of: matched.axObject ?? targetView)) is not a UIControl and declined accessibilityActivate(); nothing was tapped"
                    ]))
                }
                if let onBreadcrumb = self.stateLock.withLock({ self.overlayHooks?.onBreadcrumb }) {
                    onBreadcrumb("tap", breadcrumbTarget, [:])
                }
            case "swipe", "scroll":
                let dir = ((body["direction"] as? String) ?? (body["dir"] as? String) ?? "up")
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                let isHorizontal = (dir == "left" || dir == "right")
                let isVertical = (dir == "up" || dir == "down")
                guard isHorizontal || isVertical else {
                    return UncheckedBox(value: (400, [
                        "ok": false,
                        "error": "invalid_direction",
                        "detail": "swipe direction must be up, down, left, or right (got '\(dir)')"
                    ]))
                }
                var scrollView: UIScrollView? = nil
                var cursor: UIView? = targetView
                while let v = cursor {
                    if let sv = v as? UIScrollView {
                        scrollView = sv
                        break
                    }
                    cursor = v.superview
                }
                if scrollView == nil {
                    let candidates = flat.compactMap { $0.view as? UIScrollView }
                    scrollView = candidates.first(where: { sv in
                        if isVertical {
                            return sv.contentSize.height > sv.bounds.height + 1.0
                        } else {
                            return sv.contentSize.width > sv.bounds.width + 1.0
                        }
                    }) ?? candidates.first
                }
                guard let sv = scrollView else {
                    return UncheckedBox(value: (422, [
                        "ok": false,
                        "error": "no_scrollable_view",
                        "detail": "no UIScrollView found in active window; swipe was not performed"
                    ]))
                }
                let inset = sv.adjustedContentInset
                let contentW = sv.contentSize.width.isFinite ? sv.contentSize.width : 0
                let contentH = sv.contentSize.height.isFinite ? sv.contentSize.height : 0
                let boundsW = sv.bounds.width.isFinite ? sv.bounds.width : 0
                let boundsH = sv.bounds.height.isFinite ? sv.bounds.height : 0
                let leftIn = inset.left.isFinite ? inset.left : 0
                let rightIn = inset.right.isFinite ? inset.right : 0
                let topIn = inset.top.isFinite ? inset.top : 0
                let bottomIn = inset.bottom.isFinite ? inset.bottom : 0
                let minX = -leftIn
                let maxX = max(minX, contentW - boundsW + rightIn)
                let minY = -topIn
                let maxY = max(minY, contentH - boundsH + bottomIn)
                let stepX = max(60.0, boundsW * 0.55)
                let stepY = max(80.0, boundsH * 0.55)
                var next = CGPoint(
                    x: sv.contentOffset.x.isFinite ? sv.contentOffset.x : minX,
                    y: sv.contentOffset.y.isFinite ? sv.contentOffset.y : minY
                )
                switch dir {
                case "up": next.y = min(maxY, next.y + stepY)
                case "down": next.y = max(minY, next.y - stepY)
                case "left": next.x = min(maxX, next.x + stepX)
                case "right": next.x = max(minX, next.x - stepX)
                default: break
                }
                if next.x.isFinite && next.y.isFinite {
                    sv.setContentOffset(next, animated: false)
                }
                if let onBreadcrumb = self.stateLock.withLock({ self.overlayHooks?.onBreadcrumb }) {
                    onBreadcrumb(
                        "swipe",
                        target ?? (sv.accessibilityIdentifier ?? String(describing: type(of: sv))),
                        ["direction": dir]
                    )
                }
            case "tree":
                break
            default:
                return UncheckedBox(value: (400, [
                    "ok": false,
                    "error": "unsupported_op",
                    "detail": "XCLoomHotAgent cannot perform '\(op)' in-process (supported: tap, type, swipe, tree)"
                ]))
            }

            win.setNeedsLayout()
            win.layoutIfNeeded()
            // Time from the action to the end of its layout pass. No settle detection happens
            // here, so the short run-loop turn below (it lets queued UI work run before the tree
            // is read) is not counted.
            let layoutMs = xcFinite((CACurrentMediaTime() - t0) * 1000.0)
            RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.006))
            let refreshedCtx = Self.resolveActiveWindowContext()
            let fpsVal: Any = {
                if let sample = self.stateLock.withLock({ self.overlayHooks?.sampleObservedFps }),
                   let fps = sample(), fps.isFinite {
                    return fps
                }
                return NSNull()
            }()
            let refreshedBounds = xcFiniteRect(refreshedCtx.bounds)

            var out: [String: Any] = [
                "ok": true,
                "detail": "executed \(op) via XCLoomHotAgent",
                "layout_ms": layoutMs,
                "phys_footprint_bytes": self.samplePhysFootprintBytes(),
                "fps": fpsVal,
                "viewport": [
                    "width": xcFinite(refreshedBounds.width),
                    "height": xcFinite(refreshedBounds.height)
                ]
            ]
            if let hClass = refreshedCtx.horizontalSizeClass {
                out["horizontalSizeClass"] = hClass
            }
            if (body["returnTree"] as? Bool) != false {
                out["tree"] = self.snapshotForegroundSceneTreeOnMain()
            }
            if (body["includeScreenshot"] as? Bool) == true {
                let (_, shotObj) = self.captureForegroundSceneScreenshotOnMain()
                if let b64 = shotObj["value"] as? String {
                    out["screenshot_png_base64"] = b64
                }
            }
            return UncheckedBox(value: (200, out))
            }
        } ?? UncheckedBox(value: (504, [
            "ok": false,
            "phase": "timeout",
            "error": "main_thread_timeout",
            "detail": "main thread did not respond to UI action within \(Int(Self.mainRebindTimeoutSeconds * 1000))ms"
        ]))
        return resBox.value
    }
    #endif

    private func currentOsMetadata() -> [String: String] {
        #if canImport(UIKit)
        return ["name": "iOS", "version": UIDevice.current.systemVersion]
        #else
        return ["name": "macOS", "version": ProcessInfo.processInfo.operatingSystemVersionString]
        #endif
    }

    private func serveKeepAlive(_ conn: NWConnection, connBuffer: HttpConnectionBuffer) {
        switch tryParseHttpRequest(from: connBuffer) {
        case .error(let status, let code, let detail):
            sendJsonAndClose(conn, status: status, obj: ["ok": false, "error": code, "detail": detail])
            return
        case .parsed(let parsed):
            if let forbidden = validateOriginAndHost(headers: parsed.headers) {
                sendJsonAndClose(conn, status: 403, obj: [
                    "ok": false,
                    "error": forbidden.code,
                    "detail": forbidden.detail
                ])
                return
            }
            if !isAuthorized(headers: parsed.headers) {
                sendJsonAndClose(conn, status: 401, obj: [
                    "ok": false,
                    "error": "unauthorized",
                    "detail": "valid Authorization: Bearer or X-XCLoom-Token header required"
                ])
                return
            }
            let (status, respObj): (Int, [String: Any])
            if parsed.path == "/reload_dylib" || parsed.path.hasPrefix("/reload_dylib?") {
                (status, respObj) = handleReloadDylib(
                    path: parsed.path,
                    headers: parsed.headers,
                    rawBody: parsed.rawBody
                )
            } else if parsed.path == "/reload_resources" || parsed.path.hasPrefix("/reload_resources?") {
                (status, respObj) = handleReloadResources(
                    headers: parsed.headers,
                    rawBody: parsed.rawBody
                )
            } else if parsed.path == "/switch_branch" || parsed.path.hasPrefix("/switch_branch?") {
                (status, respObj) = handleSwitchBranch(
                    headers: parsed.headers,
                    rawBody: parsed.rawBody
                )
            } else if parsed.path == "/status" {
                let fpsVal: Any = {
                    if let sample = stateLock.withLock({ overlayHooks?.sampleObservedFps }),
                       let fps = sample(), fps.isFinite {
                        return fps
                    }
                    return NSNull()
                }()
                var valObj: [String: Any] = [
                    "ready": true,
                    "runner": "xcloom-app-hot-agent",
                    "inProcessHotReload": true,
                    "active_branch": currentBranchId,
                    "phys_footprint_bytes": samplePhysFootprintBytes(),
                    "fps": fpsVal,
                    "os": currentOsMetadata()
                ]
                #if canImport(UIKit)
                if let ctx = runOnMainBounded(timeoutSeconds: 2.0, work: { _ in Self.resolveActiveWindowContext() }) {
                    let stBounds = xcFiniteRect(ctx.bounds)
                    if stBounds.width > 0 && stBounds.height > 0 {
                        valObj["viewport"] = [
                            "width": xcFinite(stBounds.width),
                            "height": xcFinite(stBounds.height)
                        ]
                    }
                    if let hClass = ctx.horizontalSizeClass {
                        valObj["horizontalSizeClass"] = hClass
                    }
                }
                #endif
                (status, respObj) = (200, [
                    "sessionId": "xcloom-hot-1",
                    "value": valObj
                ])
            } else if parsed.path == "/xcloom/tree" || parsed.path == "/tree" || parsed.path == "/inspector/tree" || parsed.path.hasPrefix("/source") {
                #if canImport(UIKit)
                let treeObj = snapshotForegroundSceneTreeOnMain()
                let treeStatus: Int = {
                    if (treeObj["ok"] as? Bool) == false {
                        return (treeObj["error"] as? String) == "main_thread_timeout" ? 504 : 503
                    }
                    return 200
                }()
                (status, respObj) = (treeStatus, treeObj)
                #else
                (status, respObj) = (501, ["ok": false, "error": "uikit_unavailable"])
                #endif
            } else if parsed.path == "/xcloom/screenshot" || parsed.path == "/screenshot" {
                #if canImport(UIKit)
                (status, respObj) = captureForegroundSceneScreenshotOnMain()
                #else
                (status, respObj) = (501, ["ok": false, "error": "uikit_unavailable"])
                #endif
            } else if parsed.path == "/xcloom/act" || parsed.path == "/act" {
                #if canImport(UIKit)
                let bodyObj = (try? JSONSerialization.jsonObject(with: parsed.rawBody)) as? [String: Any] ?? [:]
                (status, respObj) = performForegroundSceneActionOnMain(body: bodyObj)
                #else
                (status, respObj) = (501, ["ok": false, "error": "uikit_unavailable"])
                #endif
            } else {
                (status, respObj) = (404, ["ok": false, "error": "unknown_endpoint"])
            }
            let respBytes = xcSafeJSONData(respObj) ?? Data("{}".utf8)
            let wantsClose = parsed.headers["connection"]?.lowercased().contains("close") == true
            let connHdr = wantsClose ? "close" : "keep-alive"
            let header = "HTTP/1.1 \(status) OK\r\nContent-Type: application/json\r\nConnection: \(connHdr)\r\nContent-Length: \(respBytes.count)\r\n\r\n"
            var packet = Data(header.utf8)
            packet.append(respBytes)
            conn.send(content: packet, completion: .contentProcessed { [weak self] sendErr in
                guard let self = self, sendErr == nil, !wantsClose else {
                    conn.cancel()
                    return
                }
                self.serveKeepAlive(conn, connBuffer: connBuffer)
            })
            return
        case .incomplete:
            break
        }

        conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
            guard let self = self, error == nil else {
                conn.cancel()
                return
            }
            if let chunk = data, !chunk.isEmpty {
                connBuffer.storage.append(chunk)
                self.serveKeepAlive(conn, connBuffer: connBuffer)
            } else if isComplete {
                conn.cancel()
            }
        }
    }
}
