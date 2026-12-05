#if DEBUG
import CryptoKit
import UIKit

/// Puts the real overlay into one state for a screenshot, chosen with the launch argument
/// `-XCLoomPhoneUIState <state>`. Every state goes through the overlay's and the agent's public or
/// module-internal API; nothing here draws overlay UI of its own.
///
/// States: idle, sheet, sheet-switched, pin, blackbox, traffic, screenshot-pill, hub-trace, before,
/// compare-hub, compare-other-screen, swiftui, pairing. See also `coldAttach`.
@MainActor
enum PhoneUIStateDriver {
    static var state: String {
        UserDefaults.standard.string(forKey: "XCLoomPhoneUIState") ?? "idle"
    }

    /// `-XCLoomPhoneUIColdAttach YES`: the app delegate calls `attachIfNeeded()` before any scene
    /// exists and the agent is not started, so the handle can only appear through the overlay's
    /// own scene observers.
    static var coldAttach: Bool {
        UserDefaults.standard.bool(forKey: "XCLoomPhoneUIColdAttach")
    }

    /// `-XCLoomPhoneUIVoiceState recording|recorded` with the `pin` state: whenever capture.sh's
    /// circle brings up the composer without it (a new circle starts with no voice), the composer
    /// is told to show that voice state (4 s recording, 5 s memo) through its own `showVoiceState`. Display only: the microphone stays off (capture.sh revokes
    /// it, and a granted simulator mic would record the host's), so no audio exists behind it.
    static var stagedVoiceState: XCLoomDevCirclePinView.VoiceState? {
        switch UserDefaults.standard.string(forKey: "XCLoomPhoneUIVoiceState") {
        case "recording": return .recording(4)
        case "recorded": return .recorded(5)
        default: return nil
        }
    }

    /// Every capture starts from the installed build: no remembered handle position and no stored
    /// or active branch (a switched branch would otherwise be restored at launch).
    /// `-XCLoomPhoneUIKeepState YES` keeps both.
    static func prepareBeforeAgentStart() {
        let defaults = UserDefaults.standard
        guard !defaults.bool(forKey: "XCLoomPhoneUIKeepState") else { return }
        for key in [
            "XCLoomDevHandle.edge", "XCLoomDevHandle.yRatio", "XCLoomDevHandle.hidden",
            "XCLoomDevTriggers.screenshotQuickPill", "XCLoomDevTriggers.shakeToCapture"
        ] {
            defaults.removeObject(forKey: key)
        }
        try? FileManager.default.removeItem(at: XCLoomBranchesPaths.branchesStateDir)
    }

    static func drive(checkout: CheckoutViewController) {
        // Redraw the screen whenever the agent switches branches.
        for name in [XCLoomHotAgent.branchDidSwitchNotification, Notification.Name.xcloomBranchesChanged] {
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak checkout] _ in
                MainActor.assumeIsolated {
                    checkout?.apply(branchId: XCLoomHotAgent.shared.currentBranchId)
                }
            }
        }
        checkout.apply(branchId: XCLoomHotAgent.shared.currentBranchId)
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            let overlay = XCLoomDevEdgeHandleController.shared
            switch state {
            case "sheet":
                storeFixtureBranches()
                overlay.presentSheet()
            case "sheet-switched":
                await switchToPillBranch(checkout)
                overlay.presentSheet()
            case "pin":
                overlay.beginCircleAndVoicePin()
                if let voice = stagedVoiceState {
                    await keepVoiceStateOnComposer(voice, overlay: overlay)
                }
            case "blackbox":
                recordSampleTraffic()
                overlay.captureBlackboxNow()
            case "traffic":
                // Sample traffic only; capture.sh then holds the handle with a real touch.
                recordSampleTraffic()
            case "screenshot-pill":
                // The same notification iOS posts after a screenshot, through the agent's observer.
                recordSampleTraffic()
                postSystemScreenshot()
            case "hub-trace":
                recordSampleTraffic()
                postSystemScreenshot()
                try? await Task.sleep(nanoseconds: 600_000_000)
                overlay.presentSheet()
            case "before":
                // The agent takes the before snapshot itself while it switches.
                await switchToPillBranch(checkout)
                _ = overlay.beginCompare()
            case "compare-hub":
                // As above, then the hub, so capture.sh opens Compare with a real tap.
                await switchToPillBranch(checkout)
                try? await Task.sleep(nanoseconds: 400_000_000)
                overlay.presentSheet()
            case "swiftui":
                // A SwiftUI page (`OrdersView`) on top of Checkout, for pins on SwiftUI rows.
                checkout.navigationController?.pushViewController(OrdersPage.make(), animated: false)
            case "compare-other-screen":
                // The before snapshot is taken on Checkout, then a second page is pushed, so
                // Compare there has only Checkout's snapshot to show.
                await switchToPillBranch(checkout)
                let receipt = UIViewController()
                receipt.title = "Receipt"
                receipt.view.backgroundColor = .systemGroupedBackground
                checkout.navigationController?.pushViewController(receipt, animated: false)
                try? await Task.sleep(nanoseconds: 400_000_000)
                overlay.presentSheet()
            case "pairing":
                offerFixturePairingLink()
            default:
                break
            }
        }
    }

    /// For 120 s, puts `voice` back on the composer each time it shows without it.
    private static func keepVoiceStateOnComposer(
        _ voice: XCLoomDevCirclePinView.VoiceState,
        overlay: XCLoomDevEdgeHandleController
    ) async {
        let shownWith = voice == .recording(4) ? "xcloom.dev.pin.voice_stop" : "xcloom.dev.pin.voice_note"
        for _ in 0..<600 {
            if let pin = overlay.circleView, isShown("xcloom.dev.pin.composer", in: pin), !isShown(shownWith, in: pin) {
                pin.showVoiceState(voice)
            }
            try? await Task.sleep(nanoseconds: 200_000_000)
        }
    }

    /// Whether the view with this identifier is on screen (it and every ancestor up to `view`
    /// not hidden).
    private static func isShown(_ id: String, in view: UIView) -> Bool {
        guard !view.isHidden else { return false }
        if view.accessibilityIdentifier == id {
            return true
        }
        return view.subviews.contains { isShown(id, in: $0) }
    }

    private static func postSystemScreenshot() {
        NotificationCenter.default.post(name: UIApplication.userDidTakeScreenshotNotification, object: UIApplication.shared)
    }

    /// A real in-process switch to the stored `checkout-pill` branch.
    private static func switchToPillBranch(_ checkout: CheckoutViewController) async {
        storeFixtureBranches()
        let outcome = await XCLoomHotAgent.shared.switchToStoredBranch("checkout-pill")
        NSLog("[PhoneUIStateDriver] switch to checkout-pill: %@", String(describing: outcome))
        checkout.apply(branchId: XCLoomHotAgent.shared.currentBranchId)
    }

    /// Stores two branches through the agent's branch store, both carrying the fixture dylib
    /// (`Branch/fixture_branch.c`) that the agent can really load.
    private static func storeFixtureBranches() {
        guard let url = Bundle.main.url(forResource: "FixtureBranch", withExtension: "bin"),
              let dylib = try? Data(contentsOf: url) else {
            NSLog("[PhoneUIStateDriver] FixtureBranch.bin is missing from the bundle")
            return
        }
        let branches: [(id: String, name: String, commit: String, minutesAgo: Double)] = [
            ("checkout-pill", "Pill Checkout Button", "4e1c9a2d7b", 4),
            ("checkout-promo", "Free Delivery Banner", "b73f0e15c2", 26)
        ]
        for branch in branches {
            let result = XCLoomBranchStore.save(
                branchId: branch.id,
                displayName: branch.name,
                commit: branch.commit,
                dylib: dylib,
                apiBaseUrl: nil,
                sandboxDir: nil,
                agentSessionId: nil,
                now: Date().addingTimeInterval(-branch.minutesAgo * 60)
            )
            if case .failure(let error) = result {
                NSLog("[PhoneUIStateDriver] cannot store %@: %@", branch.id, error.description)
            }
        }
    }

    /// Opens an `xcloom://edge-pair` link the way a scanned QR code would. The relay host is a
    /// reserved example domain and the capture never approves it, so nothing connects.
    private static func offerFixturePairingLink() {
        let hostKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        var link = URLComponents()
        link.scheme = "xcloom"
        link.host = "edge-pair"
        link.queryItems = [
            URLQueryItem(name: "relay", value: "https://relay.example.com"),
            URLQueryItem(name: "room", value: "rm-7f3k2q9x"),
            URLQueryItem(name: "token", value: UUID().uuidString),
            URLQueryItem(name: "secret", value: "Fx7-" + UUID().uuidString.replacingOccurrences(of: "-", with: "")),
            URLQueryItem(name: "host_pub", value: hostKey)
        ]
        guard let url = link.url, XCLoomHotAgent.shared.handlePairingURL(url) else {
            NSLog("[PhoneUIStateDriver] pairing link refused: %@", XCLoomHotAgent.shared.lastRejectedPairingLink ?? "unknown")
            return
        }
    }

    /// Feeds the flight recorder a few taps and two HTTP exchanges carrying credentials, so the
    /// summary shows what the scrubber redacted.
    private static func recordSampleTraffic() {
        let recorder = XCLoomDeviceFlightRecorder.shared
        recorder.isRecordingEnabled = true
        for target in ["Oat Flat White", "Almond Croissant", "Place Order"] {
            recorder.recordBreadcrumb(kind: "tap", target: target)
        }
        recorder.recordBreadcrumb(kind: "type", target: "Promo code", metadata: ["length": "6"])

        // Fake credentials for the scrubber to redact, assembled at run time so secret
        // scanners do not read the fixture as a real key.
        let demoBearer = "Bearer " + ["sk", "live", "4f9a2c71d0e8"].joined(separator: "-")
        let demoJWT = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxIn0", "c2lnbmF0dXJl"].joined(separator: ".")
        var cart = URLRequest(url: URL(string: "https://api.example.com/v1/cart?session_id=abc123")!)
        cart.setValue(demoBearer, forHTTPHeaderField: "Authorization")
        recorder.recordCompletedHttpExchange(
            request: cart,
            status: 200,
            responseHeaders: ["content-type": "application/json"],
            responseBody: Data(#"{"items":3,"total":"13.30","token":"\#(demoJWT)"}"#.utf8)
        )
        var order = URLRequest(url: URL(string: "https://api.example.com/v1/orders")!)
        order.httpMethod = "POST"
        order.setValue(demoBearer, forHTTPHeaderField: "Authorization")
        recorder.recordCompletedHttpExchange(
            request: order,
            status: 201,
            responseHeaders: ["content-type": "application/json", "set-cookie": "sid=s3cr3t"],
            responseBody: Data(#"{"order_id":"A-1042","status":"placed"}"#.utf8)
        )
    }
}
#endif
