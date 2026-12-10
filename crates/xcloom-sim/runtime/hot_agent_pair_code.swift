// MARK: - In-app "Pair with Mac": pair-code exchange, QR scan and pasted pairing links
//
// Concatenated after hot_agent_bento_ui.swift inside `#if DEBUG`. The decisions (code
// normalization, exchange response classification, link policy, host-key match, camera access)
// are pure and driven by the macOS oracle; the UIKit sheet and the camera scanner only call them.

/// Pair-code slots of a relay-mode `.dev` build: the relay base URL, the claim id of the run that
/// built it (`pcl_`) and the Mac's host key. Read from the launch environment first (tests,
/// `simctl launch`), then `Info.plist`.
///
/// The host key also names a slot that every later `xcloom preview --live` run of the same Mac
/// fills with its new code: `"pclh_" + hex(SHA-256("xcloom-host-pair-slot-v1:" + host_pub_b64))`
/// cut to 32 digits, where `host_pub_b64` is the padded standard base64 of the 65-byte key. The
/// relay accepts a code there only when the Mac signed it with that key, so a code exchanged at the
/// host slot comes from the Mac the build pins. The exchange tries the host slot first and the
/// run's own claim only when the relay holds nothing in the host slot (an older relay or CLI).
struct XCLoomPairCodeSettings: Equatable, Sendable {
    var relayUrl: String?
    var claimId: String?
    var hostPubkeyB64: String?

    static func resolve() -> XCLoomPairCodeSettings {
        XCLoomPairCodeSettings(
            relayUrl: XCLoomHotAgent.resolveConfigString("XCLOOM_PAIR_RELAY_URL", plistAliases: ["XCLoomRelayUrl"]),
            claimId: XCLoomHotAgent.resolveConfigString("XCLOOM_PAIR_CLAIM_ID", plistAliases: ["XCLoomPairClaimId"]),
            hostPubkeyB64: XCLoomHotAgent.resolveConfigString("XCLOOM_HOST_PUBKEY", plistAliases: ["XCLoomHostPubkey"])
        )
    }

    static let hostPairSlotLabel = "xcloom-host-pair-slot-v1:"

    /// `pcl_` followed by 24 to 64 lowercase hex digits (the relay's `PAIR_CLAIM_RE`).
    static func isValidClaimId(_ raw: String) -> Bool {
        let bytes = Array(raw.utf8)
        guard (28...68).contains(bytes.count), raw.hasPrefix("pcl_") else { return false }
        return bytes[4...].allSatisfy(isLowerHex)
    }

    /// `pclh_` followed by exactly 32 lowercase hex digits (the relay's `HOST_PAIR_SLOT_RE`).
    static func isValidHostPairSlotId(_ raw: String) -> Bool {
        let bytes = Array(raw.utf8)
        guard bytes.count == 37, raw.hasPrefix("pclh_") else { return false }
        return bytes[5...].allSatisfy(isLowerHex)
    }

    private static func isLowerHex(_ b: UInt8) -> Bool {
        (0x30...0x39).contains(b) || (0x61...0x66).contains(b)
    }

    /// The host slot of a P-256 key in standard or URL-safe base64, or nil when it is not a
    /// 65-byte uncompressed point.
    static func hostPairSlotClaimId(hostPubkeyB64: String?) -> String? {
        #if canImport(CryptoKit) && canImport(Compression)
        guard let b64 = hostPubkeyB64, let raw = XCLoomEdgeTunnelClient.decodeBase64Flexible(b64),
              (try? XCLoomEdgeTunnelClient.parseP256X963(raw)) != nil else {
            return nil
        }
        let digest = SHA256.hash(data: Data((hostPairSlotLabel + raw.base64EncodedString()).utf8))
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        return "pclh_" + hex.prefix(32)
        #else
        return nil
        #endif
    }

    /// This build's host slot, from `XCLoomHostPubkey`.
    var hostPairSlotClaimId: String? { Self.hostPairSlotClaimId(hostPubkeyB64: hostPubkeyB64) }

    /// The host slot's exchange endpoint: tried first.
    var hostPairSlotExchangeURL: URL? {
        hostPairSlotClaimId.flatMap { exchangeURL(claim: $0) }
    }

    /// The exchange endpoint of the claim of the run that built the app: tried only when the
    /// host slot is not registered.
    var legacyClaimExchangeURL: URL? {
        guard let claim = claimId, Self.isValidClaimId(claim) else { return nil }
        return exchangeURL(claim: claim)
    }

    /// Whether the sheet offers the code field: some code slot is usable.
    var hasCodeSlot: Bool { hostPairSlotExchangeURL != nil || legacyClaimExchangeURL != nil }

    /// `<relay>/v1/edge/pair-codes/<claim>/exchange`, or nil when the relay is missing or is
    /// neither https nor a loopback dev relay.
    private func exchangeURL(claim: String) -> URL? {
        guard Self.isValidClaimId(claim) || Self.isValidHostPairSlotId(claim),
              let relay = relayUrl,
              XCLoomTunnelPairingConfig.isAllowedRelayURL(relay),
              var comps = URLComponents(string: relay.trimmingCharacters(in: .whitespacesAndNewlines)),
              comps.query == nil, comps.fragment == nil, comps.user == nil, comps.password == nil else {
            return nil
        }
        var path = comps.path
        while path.hasSuffix("/") { path.removeLast() }
        comps.path = path + "/v1/edge/pair-codes/\(claim)/exchange"
        return comps.url
    }
}

enum XCLoomPairCode {
    static let length = 6

    /// The six digits of a typed or pasted code ("482913", "482 913", "482-913"), or nil when the
    /// text holds anything else or a different number of digits.
    static func normalize(_ raw: String) -> String? {
        var digits = ""
        for scalar in raw.unicodeScalars {
            if scalar.value >= 0x30 && scalar.value <= 0x39 {
                digits.unicodeScalars.append(scalar)
            } else if !isSeparator(scalar) {
                return nil
            }
        }
        return digits.count == length ? digits : nil
    }

    /// Safely applies a `UITextField` `NSRange` replacement, returning `nil` for out-of-bounds
    /// or invalid UTF-16 surrogate ranges instead of throwing `NSRangeException`.
    static func proposedFieldText(current: String, range: NSRange, replacement: String) -> String? {
        guard let swiftRange = Range(range, in: current) else { return nil }
        return current.replacingCharacters(in: swiftRange, with: replacement)
    }

    /// What the code field keeps from an edit: digits only, at most six.
    static func fieldText(_ raw: String) -> String {
        var kept = String.UnicodeScalarView()
        for scalar in raw.unicodeScalars where scalar.value >= 0x30 && scalar.value <= 0x39 {
            guard kept.count < length else { break }
            kept.append(scalar)
        }
        return String(kept)
    }

    private static func isSeparator(_ s: Unicode.Scalar) -> Bool {
        switch s.value {
        case 0x20, 0x09, 0x0A, 0x0D, 0xA0, 0x2D, 0x2010, 0x2011, 0x2012, 0x2013, 0x2212, 0x202F, 0x2009:
            return true
        default:
            return false
        }
    }
}

/// What `POST <relay>/v1/edge/pair-codes/<claim_id>/exchange` answered.
enum XCLoomPairCodeExchangeResult: Equatable, Sendable {
    case pairURL(String)
    case wrongCode(remainingAttempts: Int?)
    /// 410: expired, consumed or never registered (`locked` false), or locked after too many
    /// wrong codes (`locked` true).
    case gone(locked: Bool)
    case badRequest(error: String?)
    case unexpected(status: Int)
    case invalidResponse
    case network(String)
    case notConfigured

    /// The relay refuses to store longer links (`MAX_PAIR_URL_BYTES`).
    static let maxPairURLBytes = 2048

    /// Map the relay's answer: 200 `{"ok":true,"pair_url"}`; 401 `{"ok":false,
    /// "error":"invalid_pair_code","remaining_attempts"}`; 410 `{"ok":false,"error":
    /// "pair_code_not_found"|"pair_code_expired"|"pair_code_consumed"|"pair_code_locked"}`;
    /// 400 `{"ok":false,"error":"invalid_pair_code_format"|"invalid_json"}`.
    static func classify(status: Int, body: Data) -> XCLoomPairCodeExchangeResult {
        let json = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
        let error = json?["error"] as? String
        switch status {
        case 200:
            guard json?["ok"] as? Bool == true,
                  let link = json?["pair_url"] as? String,
                  link.hasPrefix("xcloom://edge-pair?"),
                  link.utf8.count <= maxPairURLBytes else {
                return .invalidResponse
            }
            return .pairURL(link)
        case 401:
            let remaining = (json?["remaining_attempts"] as? NSNumber).map { max(0, $0.intValue) }
            return .wrongCode(remainingAttempts: remaining)
        case 410:
            return .gone(locked: error == "pair_code_locked")
        case 400:
            return .badRequest(error: error)
        default:
            return .unexpected(status: status)
        }
    }

    /// Short reason for a failed request; never includes the code or the URL.
    static func networkReason(_ error: Error) -> String {
        guard let urlError = error as? URLError else { return "request failed" }
        switch urlError.code {
        case .timedOut: return "timed out"
        case .notConnectedToInternet, .dataNotAllowed: return "no internet connection"
        case .cannotFindHost, .dnsLookupFailed: return "relay host not found"
        case .cannotConnectToHost: return "connection refused"
        case .networkConnectionLost: return "connection lost"
        case .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate,
             .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot, .clientCertificateRejected:
            return "secure connection failed"
        case .cancelled: return "cancelled"
        case .appTransportSecurityRequiresSecureConnection: return "relay must use https"
        default: return "network error \(urlError.code.rawValue)"
        }
    }

    /// English text for the pairing sheet.
    var userMessage: String {
        switch self {
        case .pairURL:
            return "Code accepted."
        case .wrongCode(let remaining?):
            if remaining == 0 {
                return "Wrong code, and no attempts are left. Run xcloom preview --live on your Mac again for a new code."
            }
            return remaining == 1 ? "Wrong code. 1 attempt left." : "Wrong code. \(remaining) attempts left."
        case .wrongCode(nil):
            return "Wrong code. Check the code on your Mac and try again."
        case .gone(locked: true):
            return "Too many wrong codes, so this code is locked. Run xcloom preview --live on your Mac again for a new code, or scan the QR code in the terminal."
        case .gone(locked: false):
            return "This code has expired or was already used. Enter the newest code that xcloom preview --live shows on your Mac (run it again for a new one), or tap Scan QR Code and scan the terminal's QR code."
        case .badRequest:
            return "The relay could not read this code. Enter the 6 digits shown on your Mac."
        case .unexpected(let status):
            return "The relay answered HTTP \(status). Try again, or scan the QR code instead."
        case .invalidResponse:
            return "The relay sent a reply this app cannot use. Scan the QR code instead."
        case .network(let reason):
            return "Could not reach the relay (\(reason)). Check the connection and try again."
        case .notConfigured:
            return "This build has no pairing code slot. Scan the QR code or paste the pairing link."
        }
    }
}

/// Never follows a redirect: the code is only ever sent to the relay baked into the build.
final class XCLoomNoRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? {
        nil
    }
}

enum XCLoomPairCodeExchange {
    static let requestTimeoutSeconds: TimeInterval = 15
    static let resourceTimeoutSeconds: TimeInterval = 20

    /// One-off session: no cache, cookies or stored credentials, bounded time, no redirects.
    static func makeSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.httpCookieAcceptPolicy = .never
        cfg.urlCredentialStorage = nil
        cfg.timeoutIntervalForRequest = requestTimeoutSeconds
        cfg.timeoutIntervalForResource = resourceTimeoutSeconds
        cfg.waitsForConnectivity = false
        return URLSession(configuration: cfg, delegate: XCLoomNoRedirectDelegate(), delegateQueue: nil)
    }

    /// The endpoints to try, in order: the host slot, then the build's own claim.
    static func endpoints(_ settings: XCLoomPairCodeSettings) -> [URL] {
        [settings.hostPairSlotExchangeURL, settings.legacyClaimExchangeURL].compactMap { $0 }
    }

    /// Whether to try the next endpoint after this answer: only when the relay holds no code at
    /// all for the slot (410 `pair_code_not_found`, which an older relay also gives for a `pclh_`
    /// id it does not know). A wrong code (401), a used, expired or locked code (410) and every
    /// other answer are final, so one typed code never spends attempts at two claims.
    static func triesNext(status: Int, body: Data) -> Bool {
        guard status == 410 else { return false }
        let json = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
        return json?["error"] as? String == "pair_code_not_found"
    }

    static func exchange(code: String, settings: XCLoomPairCodeSettings) async -> XCLoomPairCodeExchangeResult {
        let urls = endpoints(settings)
        guard !urls.isEmpty else { return .notConfigured }
        guard let digits = XCLoomPairCode.normalize(code) else {
            return .badRequest(error: "invalid_pair_code_format")
        }
        let session = makeSession()
        defer { session.finishTasksAndInvalidate() }
        for (index, url) in urls.enumerated() {
            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            request.httpBody = xcSafeJSONData(["code": digits])
            do {
                let (data, response) = try await session.data(for: request)
                guard let http = response as? HTTPURLResponse else { return .invalidResponse }
                if index + 1 < urls.count, triesNext(status: http.statusCode, body: data) {
                    continue
                }
                return .classify(status: http.statusCode, body: data)
            } catch {
                return .network(XCLoomPairCodeExchangeResult.networkReason(error))
            }
        }
        return .notConfigured
    }
}

/// Where a pairing link came from. A link from the relay is only as trustworthy as the relay; a
/// QR code is read off the Mac's own screen.
enum XCLoomPairLinkSource: String, Sendable {
    case relayCode = "relay_code"
    case qrCode = "qr_code"
}

enum XCLoomHostKeyDecision: Equatable, Sendable {
    case connectDirectly
    case confirmFingerprint
    case refuse(String)

    /// Compare the link's `host_pub` with the key baked into the build (`XCLoomHostPubkey`) as
    /// decoded bytes, in constant time. A match connects; no baked key falls back to the
    /// fingerprint confirmation; a different key is refused for relay codes and confirmed for QR
    /// codes.
    static func decide(
        linkHostPubB64: String?,
        pinnedHostPubB64: String?,
        source: XCLoomPairLinkSource
    ) -> XCLoomHostKeyDecision {
        guard let linkB64 = linkHostPubB64, let link = decodeKey(linkB64), !link.isEmpty else {
            return .refuse("The pairing link has no readable Mac key.")
        }
        let pinnedB64 = pinnedHostPubB64?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !pinnedB64.isEmpty else { return .confirmFingerprint }
        guard let pinned = decodeKey(pinnedB64), !pinned.isEmpty else {
            return .refuse("This build's Mac key (XCLoomHostPubkey) is unreadable. Reinstall the build from your Mac.")
        }
        if constantTimeEqual(link, pinned) {
            return .connectDirectly
        }
        switch source {
        case .relayCode:
            return .refuse("This code belongs to a different Mac than the one that built this app, so it was refused.")
        case .qrCode:
            return .confirmFingerprint
        }
    }

    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) {
            diff |= x ^ y
        }
        return diff == 0
    }

    private static func decodeKey(_ b64: String) -> Data? {
        #if canImport(CryptoKit) && canImport(Compression)
        return XCLoomEdgeTunnelClient.decodeBase64Flexible(b64)
        #else
        return Data(base64Encoded: b64.trimmingCharacters(in: .whitespacesAndNewlines))
        #endif
    }
}

enum XCLoomPairLinkPolicy {
    /// Parse a link that came from a QR code or a code exchange. Only `xcloom://edge-pair?...`
    /// links pass, under the deep-link rules of `XCLoomPairingLink.validationError` (https relay,
    /// pinned P-256 host key, strong secret). The one exception: a code exchanged at a loopback
    /// http dev relay may name a loopback http relay, checked with the same rules otherwise.
    static func parse(_ raw: String, exchangeRelay: String?) -> (config: XCLoomTunnelPairingConfig?, problem: String?) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              url.scheme?.lowercased() == "xcloom",
              url.host?.lowercased() == "edge-pair" else {
            return (nil, "Not an XCLoom pairing link (expected xcloom://edge-pair?...).")
        }
        guard let cfg = XCLoomTunnelPairingConfig(pairingURL: url) else {
            return (nil, "The pairing link is missing its relay, room, token or secret.")
        }
        guard let problem = XCLoomPairingLink.validationError(cfg) else {
            return (cfg, nil)
        }
        if let exchangeRelay, isLoopbackHTTP(exchangeRelay), isLoopbackHTTP(cfg.relayUrl) {
            guard let hostPub = cfg.hostPubkeyB64, XCLoomPairingLink.fingerprint(hostPubB64: hostPub) != nil else {
                return (nil, "invalid pairing link: host_pub is missing or not a P-256 public key")
            }
            if let local = cfg.validationError() {
                return (nil, "invalid pairing link: \(local)")
            }
            return (cfg, nil)
        }
        return (nil, "invalid pairing link: \(problem)")
    }

    static func isLoopbackHTTP(_ raw: String) -> Bool {
        guard let url = URL(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              url.scheme?.lowercased() == "http",
              let host = url.host else {
            return false
        }
        return XCLoomTunnelPairingConfig.isLoopbackHost(host)
    }
}

/// Camera permission as the scanner sees it (mirrors `AVAuthorizationStatus`).
enum XCLoomCameraAccess: String, Sendable {
    case authorized
    case notDetermined = "not_determined"
    case denied
    case restricted
}

enum XCLoomCameraDecision: Equatable, Sendable {
    case scan
    case askPermission
    case unavailable(String)

    /// Without `NSCameraUsageDescription` iOS ends the app on the first camera request, so a
    /// build that lacks it never asks.
    static func decide(_ access: XCLoomCameraAccess, hasUsageDescription: Bool) -> XCLoomCameraDecision {
        guard hasUsageDescription else {
            return .unavailable("This build has no camera permission text (NSCameraUsageDescription). Enter the code or paste the pairing link instead.")
        }
        switch access {
        case .authorized:
            return .scan
        case .notDetermined:
            return .askPermission
        case .denied:
            return .unavailable("Camera access is off for this app. Turn it on in Settings, or enter the code instead.")
        case .restricted:
            return .unavailable("Camera access is restricted on this device. Enter the code or paste the pairing link instead.")
        }
    }
}

/// What happened to a link handed to `acceptPairingLink`.
enum XCLoomPairLinkAcceptance: Equatable, Sendable {
    case connecting(relayHost: String)
    case awaitingConfirmation
    case refused(String)
}

extension XCLoomHotAgent {
    /// Accept a link from a code exchange or a QR code: connect at once when its host key matches
    /// the key baked into the build, otherwise queue it for the fingerprint confirmation (posting
    /// `.xcloomPairingRequested`) or refuse it. Refusals are kept in `lastRejectedPairingLink`.
    @discardableResult
    func acceptPairingLink(
        _ raw: String,
        source: XCLoomPairLinkSource,
        pinnedHostPubB64: String?,
        exchangeRelay: String?
    ) -> XCLoomPairLinkAcceptance {
        let parsed = XCLoomPairLinkPolicy.parse(raw, exchangeRelay: exchangeRelay)
        guard let cfg = parsed.config else {
            let reason = parsed.problem ?? "invalid pairing link"
            pairingInbox.reject(reason)
            NSLog("[XCLoomHotAgent] refused %@ pairing link: %@", source.rawValue, reason)
            return .refused(reason)
        }
        switch XCLoomHostKeyDecision.decide(
            linkHostPubB64: cfg.hostPubkeyB64,
            pinnedHostPubB64: pinnedHostPubB64,
            source: source
        ) {
        case .connectDirectly:
            guard let request = pairingRequest(for: cfg) else {
                return .refused("The pairing link has no usable relay host or Mac key.")
            }
            // The build already pins this Mac's key, so there is nothing for the user to confirm.
            pairingInbox.offer(request, config: cfg)
            guard approvePendingPairing() else {
                return .refused(lastRejectedPairingLink ?? "Could not start pairing")
            }
            NSLog("[XCLoomHotAgent] %@ pairing link matches the pinned host key; connecting to room %@", source.rawValue, cfg.roomId)
            return .connecting(relayHost: request.relayHost)
        case .confirmFingerprint:
            return offerPairing(cfg)
                ? .awaitingConfirmation
                : .refused(lastRejectedPairingLink ?? "invalid pairing link")
        case .refuse(let reason):
            pairingInbox.reject(reason)
            NSLog("[XCLoomHotAgent] refused %@ pairing link: %@", source.rawValue, reason)
            return .refused(reason)
        }
    }
}

#if canImport(UIKit) && !os(watchOS)
extension XCLoomDevEdgeHandleController {
    /// Opens the "Pair with Mac" sheet (code, QR scan, pasted link).
    public func presentPairWithMac() {
        guard overlayWindow != nil, interactionMode != .circleVoicePin else { return }
        if interactionMode == .comparing {
            endHoldToCompare()
        }
        dismissPresented { [weak self] in
            guard let self = self else { return }
            self.actionSheet = nil
            let sheet = XCLoomDevPairSheetController(owner: self, settings: .resolve())
            self.setMode(.pairWithMac)
            self.presentAsSheet(
                sheet,
                detents: [.large()],
                startLarge: true,
                preferredCardSize: CGSize(width: 420, height: 600)
            )
        }
    }

    /// Hand a link from a code exchange or a QR code to the agent and tell the user what happened.
    /// Returns the refusal text for the sheet, or nil when the sheet is done (connecting, or the
    /// fingerprint confirmation takes over).
    func completePairLink(_ link: String, source: XCLoomPairLinkSource, settings: XCLoomPairCodeSettings) -> String? {
        let outcome = XCLoomHotAgent.shared.acceptPairingLink(
            link,
            source: source,
            pinnedHostPubB64: settings.hostPubkeyB64,
            exchangeRelay: source == .relayCode ? settings.relayUrl : nil
        )
        switch outcome {
        case .connecting(let host):
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            dismissPresented { [weak self] in
                self?.setMode(.passthrough)
                self?.showToast("Pairing Approved", detail: "Connecting to \(host)", tone: .success)
            }
            return nil
        case .awaitingConfirmation:
            // `.xcloomPairingRequested` brings up the fingerprint confirmation in place of this sheet.
            return nil
        case .refused(let reason):
            UINotificationFeedbackGenerator().notificationOccurred(.error)
            return reason
        }
    }
}

/// `.pairWithMac`: a 6-digit code field with Connect, "Scan QR Code", and a pasted-link fallback.
@MainActor
final class XCLoomDevPairSheetController: UIViewController, UIAdaptivePresentationControllerDelegate,
    UITextFieldDelegate {
    static let identifierPrefix = "xcloom.dev.pair"

    private weak var owner: XCLoomDevEdgeHandleController?
    private let settings: XCLoomPairCodeSettings
    private let scrollView = UIScrollView()
    private let stack = UIStackView()
    private let codeField = UITextField()
    private let connectButton: UIButton
    private let scanButton: UIButton
    private let linkField = UITextField()
    private let linkButton: UIButton
    private let cancelButton: UIButton
    private let statusLabel = XCLoomDevType.label(.subheadline, color: .secondaryLabel)
    private var busy = false

    init(owner: XCLoomDevEdgeHandleController, settings: XCLoomPairCodeSettings) {
        self.owner = owner
        self.settings = settings
        let font = XCLoomDevSheetStyle.buttonFont(.semibold)
        var connect = XCLoomDevButtonStyle.prominent()
        connect.title = "Connect"
        connect.cornerStyle = .capsule
        connect.buttonSize = .large
        connect.titleTextAttributesTransformer = font
        connect.imagePadding = 8
        connectButton = UIButton(configuration: connect)
        var scan = XCLoomDevButtonStyle.glass()
        scan.title = "Scan QR Code"
        scan.image = UIImage(systemName: "qrcode.viewfinder")
        scan.imagePadding = 8
        scan.cornerStyle = .capsule
        scan.buttonSize = .large
        scan.titleTextAttributesTransformer = font
        scanButton = UIButton(configuration: scan)
        var useLink = XCLoomDevButtonStyle.glass()
        useLink.title = "Use Link"
        useLink.cornerStyle = .capsule
        useLink.buttonSize = .medium
        useLink.titleTextAttributesTransformer = font
        linkButton = UIButton(configuration: useLink)
        var cancel = UIButton.Configuration.plain()
        cancel.title = "Cancel"
        cancel.titleTextAttributesTransformer = XCLoomDevSheetStyle.buttonFont(.regular)
        cancelButton = UIButton(configuration: cancel)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.accessibilityIdentifier = "\(Self.identifierPrefix).sheet"
        XCLoomDevSheetStyle.applyGroupedBackground(to: view)
        registerForTraitChanges([
            UITraitPreferredContentSizeCategory.self,
            UITraitAccessibilityContrast.self,
            UITraitUserInterfaceStyle.self
        ]) { (controller: XCLoomDevPairSheetController, _: UITraitCollection) in
            XCLoomDevSheetStyle.syncSheetPresentation(controller)
        }
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(onReduceTransparencyDidChange),
            name: UIAccessibility.reduceTransparencyStatusDidChangeNotification,
            object: nil
        )

        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.keyboardDismissMode = .interactive
        scrollView.alwaysBounceVertical = true
        stack.axis = .vertical
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        scrollView.addSubview(stack)
        view.addSubview(scrollView)
        let margin = XCLoomDevBentoMetrics.sheetMargin
        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: view.topAnchor, constant: XCLoomDevOverlayMetrics.grabberClearance),
            scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor),
            stack.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 6),
            stack.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -20),
            stack.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: margin),
            stack.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -margin)
        ])

        cancelButton.accessibilityIdentifier = "\(Self.identifierPrefix).cancel"
        cancelButton.addTarget(self, action: #selector(onCancel), for: .touchUpInside)
        let title = XCLoomDevType.label(.title2, weight: .bold)
        title.text = "Pair with Mac"
        title.accessibilityTraits = .header
        title.accessibilityIdentifier = "\(Self.identifierPrefix).title"
        let titleRow = UIStackView(arrangedSubviews: [title, cancelButton])
        titleRow.axis = .horizontal
        titleRow.alignment = .center
        title.setContentHuggingPriority(.defaultLow, for: .horizontal)
        cancelButton.setContentHuggingPriority(.required, for: .horizontal)
        cancelButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        stack.addArrangedSubview(titleRow)

        let intro = XCLoomDevType.label(.subheadline, color: .secondaryLabel)
        intro.accessibilityIdentifier = "\(Self.identifierPrefix).intro"
        stack.addArrangedSubview(intro)

        if settings.hasCodeSlot {
            intro.text = "Enter the 6-digit code that xcloom preview --live shows on your Mac, or scan its QR code."
            configureCodeField()
            stack.addArrangedSubview(codeField)
            connectButton.accessibilityIdentifier = "\(Self.identifierPrefix).connect"
            connectButton.addTarget(self, action: #selector(onConnect), for: .touchUpInside)
            stack.addArrangedSubview(connectButton)
        } else {
            intro.text = "Scan the QR code that xcloom preview shows on your Mac, or paste the pairing link. This build has no pairing code slot."
        }
        statusLabel.accessibilityIdentifier = "\(Self.identifierPrefix).status"
        statusLabel.isHidden = true
        stack.addArrangedSubview(statusLabel)

        scanButton.accessibilityIdentifier = "\(Self.identifierPrefix).scan"
        scanButton.addTarget(self, action: #selector(onScan), for: .touchUpInside)
        stack.addArrangedSubview(scanButton)
        stack.setCustomSpacing(24, after: scanButton)

        let linkHeader = XCLoomDevType.label(.footnote, weight: .semibold, color: .secondaryLabel)
        linkHeader.text = "OR PASTE A PAIRING LINK"
        linkHeader.accessibilityLabel = "Or paste a pairing link"
        linkHeader.accessibilityTraits = .header
        stack.addArrangedSubview(linkHeader)
        stack.setCustomSpacing(6, after: linkHeader)
        configureLinkField()
        let linkRow = UIStackView(arrangedSubviews: [linkField, linkButton])
        linkRow.axis = .horizontal
        linkRow.spacing = 8
        linkRow.alignment = .center
        linkButton.setContentHuggingPriority(.required, for: .horizontal)
        linkButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        linkButton.accessibilityIdentifier = "\(Self.identifierPrefix).use_link"
        linkButton.addTarget(self, action: #selector(onUseLink), for: .touchUpInside)
        stack.addArrangedSubview(linkRow)

        refreshButtons()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        if settings.hasCodeSlot, codeField.text?.isEmpty ?? true {
            codeField.becomeFirstResponder()
        }
    }

    private func configureCodeField() {
        codeField.accessibilityIdentifier = "\(Self.identifierPrefix).code"
        codeField.accessibilityLabel = "Pairing code"
        codeField.placeholder = "000000"
        codeField.keyboardType = .numberPad
        codeField.textContentType = .oneTimeCode
        codeField.autocorrectionType = .no
        codeField.spellCheckingType = .no
        codeField.textAlignment = .center
        codeField.font = XCLoomDevType.font(.title1, weight: .semibold, monospaced: true)
        codeField.adjustsFontForContentSizeCategory = true
        codeField.borderStyle = .none
        codeField.backgroundColor = XCLoomDevMaterial.cardFill
        codeField.layer.cornerRadius = XCLoomDevBentoMetrics.tileCornerRadius
        codeField.layer.cornerCurve = .continuous
        codeField.delegate = self
        codeField.addTarget(self, action: #selector(onCodeEdited), for: .editingChanged)
        codeField.heightAnchor.constraint(greaterThanOrEqualToConstant: 60).isActive = true
    }

    private func configureLinkField() {
        linkField.accessibilityIdentifier = "\(Self.identifierPrefix).link"
        linkField.accessibilityLabel = "Pairing link"
        linkField.placeholder = "xcloom://edge-pair?…"
        linkField.keyboardType = .URL
        linkField.autocapitalizationType = .none
        linkField.autocorrectionType = .no
        linkField.spellCheckingType = .no
        linkField.clearButtonMode = .whileEditing
        linkField.borderStyle = .roundedRect
        linkField.font = XCLoomDevType.font(.body)
        linkField.adjustsFontForContentSizeCategory = true
        linkField.returnKeyType = .go
        linkField.delegate = self
        linkField.addTarget(self, action: #selector(onLinkEdited), for: .editingChanged)
    }

    // MARK: Text input

    func textField(_ textField: UITextField, shouldChangeCharactersIn range: NSRange, replacementString string: String) -> Bool {
        guard textField === codeField else { return true }
        // Typed or pasted text with spaces or hyphens keeps only its digits, at most six.
        let current = textField.text ?? ""
        guard let proposed = XCLoomPairCode.proposedFieldText(current: current, range: range, replacement: string) else {
            return false
        }
        let kept = XCLoomPairCode.fieldText(proposed)
        if kept != proposed {
            textField.text = kept
            refreshButtons()
            return false
        }
        return true
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        if textField === linkField {
            onUseLink()
        }
        return false
    }

    @objc private func onCodeEdited() {
        refreshButtons()
    }

    @objc private func onLinkEdited() {
        refreshButtons()
    }

    private func refreshButtons() {
        let codeReady = XCLoomPairCode.normalize(codeField.text ?? "") != nil
        connectButton.isEnabled = !busy && codeReady
        scanButton.isEnabled = !busy
        let linkText = (linkField.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        linkButton.isEnabled = !busy && !linkText.isEmpty
        codeField.isEnabled = !busy
        linkField.isEnabled = !busy
    }

    private func setBusy(_ isBusy: Bool) {
        busy = isBusy
        isModalInPresentation = isBusy
        var config = connectButton.configuration
        config?.showsActivityIndicator = isBusy
        config?.title = isBusy ? "Connecting…" : "Connect"
        connectButton.configuration = config
        refreshButtons()
    }

    private enum StatusTone {
        case info
        case error
    }

    private func showStatus(_ text: String, tone: StatusTone) {
        statusLabel.text = text
        statusLabel.textColor = tone == .error ? .systemRed : .secondaryLabel
        statusLabel.isHidden = false
        UIAccessibility.post(notification: .announcement, argument: text)
    }

    // MARK: Actions

    @objc private func onConnect() {
        guard !busy, let code = XCLoomPairCode.normalize(codeField.text ?? "") else { return }
        setBusy(true)
        showStatus("Connecting…", tone: .info)
        let settings = self.settings
        Task { @MainActor [weak self] in
            let result = await XCLoomPairCodeExchange.exchange(code: code, settings: settings)
            // The code is spent once the relay hands out the link, so the link is used even when
            // the sheet was closed meanwhile.
            var refusal: String?
            if case .pairURL(let link) = result {
                refusal = XCLoomDevEdgeHandleController.shared.completePairLink(link, source: .relayCode, settings: settings)
            }
            guard let self = self else { return }
            self.setBusy(false)
            switch result {
            case .pairURL:
                if let refusal {
                    self.showStatus(refusal, tone: .error)
                }
            case .gone:
                self.codeField.text = ""
                self.refreshButtons()
                self.showStatus(result.userMessage, tone: .error)
            default:
                self.codeField.selectAll(nil)
                self.showStatus(result.userMessage, tone: .error)
            }
        }
    }

    @objc private func onUseLink() {
        guard !busy else { return }
        let text = (linkField.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        guard let url = URL(string: text), XCLoomHotAgent.isXCLoomPairingURL(url) else {
            showStatus("Not an XCLoom pairing link (expected xcloom://edge-pair?...).", tone: .error)
            return
        }
        // Pasted links always go through the fingerprint confirmation.
        if !XCLoomHotAgent.shared.handlePairingURL(url) {
            let reason = XCLoomDevEdgeHandleController.userFacingPairingError(XCLoomHotAgent.shared.lastRejectedPairingLink)
            showStatus("\(reason).", tone: .error)
        }
    }

    @objc private func onScan() {
        guard !busy else { return }
        #if canImport(AVFoundation) && !targetEnvironment(simulator)
        let hasText = Bundle.main.object(forInfoDictionaryKey: "NSCameraUsageDescription") != nil
        switch XCLoomCameraDecision.decide(XCLoomDevQRScannerController.currentAccess(), hasUsageDescription: hasText) {
        case .scan:
            presentScanner()
        case .askPermission:
            Task { @MainActor [weak self] in
                let granted = await AVCaptureDevice.requestAccess(for: .video)
                guard let self = self else { return }
                if granted {
                    self.presentScanner()
                } else {
                    self.showStatus(
                        "Camera access is off for this app. Turn it on in Settings, or enter the code instead.",
                        tone: .error
                    )
                }
            }
        case .unavailable(let message):
            showStatus(message, tone: .error)
        }
        #else
        showStatus("The camera is not available in the Simulator. Enter the code or paste the pairing link.", tone: .error)
        #endif
    }

    #if canImport(AVFoundation) && !targetEnvironment(simulator)
    private func presentScanner() {
        let scanner = XCLoomDevQRScannerController()
        scanner.onLink = { [weak self, weak scanner] link in
            scanner?.dismiss(animated: true)
            guard let self = self else { return }
            if let refusal = self.owner?.completePairLink(link, source: .qrCode, settings: self.settings) {
                self.showStatus(refusal, tone: .error)
            }
        }
        scanner.onFailure = { [weak self, weak scanner] message in
            scanner?.dismiss(animated: true)
            self?.showStatus(message, tone: .error)
        }
        scanner.modalPresentationStyle = .fullScreen
        present(scanner, animated: true)
    }
    #endif

    @objc private func onReduceTransparencyDidChange() {
        XCLoomDevSheetStyle.syncSheetPresentation(self)
    }

    @objc private func onCancel() {
        guard !busy, let owner = owner else { return }
        owner.dismissPresented {
            owner.sheetWasDismissedByUser(.pairWithMac)
        }
    }

    override func accessibilityPerformEscape() -> Bool {
        guard !busy else { return false }
        onCancel()
        return true
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        owner?.sheetWasDismissedByUser(.pairWithMac)
    }
}

#if canImport(AVFoundation) && !targetEnvironment(simulator)
/// Full-screen camera that reads QR codes and hands over the first `xcloom://edge-pair` link.
@MainActor
final class XCLoomDevQRScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onLink: ((String) -> Void)?
    var onFailure: ((String) -> Void)?
    private let session = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "dev.xcloom.pair.camera")
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private let hint = XCLoomDevType.label(.subheadline, weight: .semibold, color: .white)
    private var delivered = false
    private var configured = false

    static func currentAccess() -> XCLoomCameraAccess {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .authorized
        case .notDetermined: return .notDetermined
        case .denied: return .denied
        case .restricted: return .restricted
        @unknown default: return .restricted
        }
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        view.accessibilityIdentifier = "xcloom.dev.pair.scanner"
        configured = configureSession()
        if configured {
            let layer = AVCaptureVideoPreviewLayer(session: session)
            layer.videoGravity = .resizeAspectFill
            view.layer.addSublayer(layer)
            previewLayer = layer
        }

        hint.text = "Point the camera at the QR code in your Mac's terminal."
        hint.textAlignment = .center
        hint.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(hint)
        var close = UIButton.Configuration.filled()
        close.title = "Cancel"
        close.cornerStyle = .capsule
        close.baseBackgroundColor = UIColor.black.withAlphaComponent(0.55)
        close.baseForegroundColor = .white
        let closeButton = UIButton(configuration: close)
        closeButton.accessibilityIdentifier = "xcloom.dev.pair.scanner.cancel"
        closeButton.translatesAutoresizingMaskIntoConstraints = false
        closeButton.addTarget(self, action: #selector(onClose), for: .touchUpInside)
        view.addSubview(closeButton)
        NSLayoutConstraint.activate([
            closeButton.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 12),
            closeButton.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -16),
            hint.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
            hint.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
            hint.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -24)
        ])
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard configured else {
            onFailure?("The camera could not be started. Enter the code or paste the pairing link instead.")
            return
        }
        let box = XCLoomUncheckedBox(session)
        sessionQueue.async {
            if !box.value.isRunning {
                box.value.startRunning()
            }
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let box = XCLoomUncheckedBox(session)
        sessionQueue.async {
            if box.value.isRunning {
                box.value.stopRunning()
            }
        }
    }

    private func configureSession() -> Bool {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            return false
        }
        session.beginConfiguration()
        defer { session.commitConfiguration() }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return false }
        session.addOutput(output)
        guard output.availableMetadataObjectTypes.contains(.qr) else { return false }
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        return true
    }

    nonisolated func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        let values = metadataObjects.compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
        MainActor.assumeIsolated {
            self.handleScanned(values)
        }
    }

    private func handleScanned(_ values: [String]) {
        guard !delivered else { return }
        for value in values {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().hasPrefix("xcloom://edge-pair?") {
                delivered = true
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                onLink?(trimmed)
                return
            }
        }
        if !values.isEmpty {
            hint.text = "That QR code is not an XCLoom pairing code. Scan the one in your Mac's terminal."
        }
    }

    @objc private func onClose() {
        dismiss(animated: true)
    }
}
#endif
#endif
#endif
