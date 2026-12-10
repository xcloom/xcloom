// MARK: - .dev edge handle controller: attach, placement, modes, sheets, compare and pins
//
// Concatenated after hot_agent_dev_overlay.swift inside `#if DEBUG`.

#if canImport(UIKit) && !os(watchOS)
@MainActor
public final class XCLoomDevEdgeHandleController: NSObject {
    public static let shared = XCLoomDevEdgeHandleController()

    static let edgeDefaultsKey = "XCLoomDevHandle.edge"
    static let yRatioDefaultsKey = "XCLoomDevHandle.yRatio"
    static let hiddenDefaultsKey = "XCLoomDevHandle.hidden"

    public private(set) var overlayWindow: XCLoomDevEdgeHandleWindow?
    public private(set) var interactionMode: XCLoomEdgeInteractionMode = .passthrough
    public private(set) var isHoldingToCompare: Bool = false
    public private(set) var pendingBlackbox: XCLoomFrozenBlackbox?
    public private(set) var handleEdge: XCLoomDevHandleEdge
    public private(set) var handleYRatio: Double
    public private(set) var isHandleHidden: Bool

    let handleView = XCLoomDevEdgeHandleView()
    let rootViewController = XCLoomDevOverlayRootViewController()
    private let compareView = XCLoomDevCompareView()
    private let gestureDelegate = XCLoomDevGestureDelegate()
    private let holdHaptics = UIImpactFeedbackGenerator(style: .medium)
    var circleView: XCLoomDevCirclePinView?
    /// Comments circled and waiting for one Send (hot_agent_dev_pin_queue.swift).
    var pinQueue = XCLoomDevPinQueue()
    /// The app's window as it was each time the pin canvas opened, by snapshot id, for the
    /// comments being written; marked and sent with them, dropped when they are sent or
    /// discarded. Separate from the Compare befores, which keep an older version on purpose.
    var pinSnapshots: [Int: (route: String, image: UIImage)] = [:]
    var pinSnapshotSeq = 0
    /// The capture the open canvas draws on.
    var currentPinSnapshotId: Int?
    /// Shown at the handle while the app is browsed with comments waiting.
    var pendingPinsPill: XCLoomDevPendingPinsPill?
    weak var actionSheet: XCLoomDevActionSheetController?
    weak var activeToast: XCLoomDevToastView?
    private var beforeSnapshots = XCLoomDevBeforeSnapshotStore()
    private var settleTask: Task<Void, Never>?
    var toastTask: Task<Void, Never>?
    /// Screenshot trace pill and the trace it offers (hot_agent_bento_ui.swift).
    var tracePill: XCLoomDevTracePillView?
    var tracePillTask: Task<Void, Never>?
    var tracePillVerticalConstraint: NSLayoutConstraint?
    var tracePillMaxWidthConstraint: NSLayoutConstraint?
    var recentTrace: XCLoomDevRecentTrace?
    var recentTraceExpiry: Task<Void, Never>?
    private var isDraggingHandle = false
    private var dragOrigin: CGPoint = .zero
    private var lastShakeAt: CFTimeInterval = 0
    private weak var previousKeyWindow: UIWindow?
    private weak var summonWindow: UIWindow?
    private var summonGesture: UITapGestureRecognizer?
    private var observers: [NSObjectProtocol] = []
    private var sceneObservers: [NSObjectProtocol] = []
    private var recordingTimer: Timer?
    /// Toast and trace pill layout: the safe area, or the handle's side of a foldable's fold.
    lazy var capsuleGuide = XCLoomDevCapsuleGuide(in: rootViewController.view)
    /// Keeps the fold card's transitioning delegate alive (`transitioningDelegate` is weak).
    private var foldCardTransitioning: XCLoomDevFoldCardTransitioning?
    #if canImport(AVFoundation)
    /// The pin's voice memo; every start, stop, discard and send goes through its `transition(to:)`.
    let voiceNotes = XCLoomVoiceNoteLifecycle(backend: XCLoomAVVoiceNoteBackend())
    #endif

    private override init() {
        let defaults = UserDefaults.standard
        handleEdge = XCLoomDevHandleEdge(rawValue: defaults.string(forKey: Self.edgeDefaultsKey) ?? "") ?? .right
        if defaults.object(forKey: Self.yRatioDefaultsKey) != nil {
            let stored = defaults.double(forKey: Self.yRatioDefaultsKey)
            handleYRatio = stored.isFinite ? min(max(stored, 0), 1) : XCLoomDevOverlayMetrics.defaultYRatio
        } else {
            handleYRatio = XCLoomDevOverlayMetrics.defaultYRatio
        }
        isHandleHidden = defaults.bool(forKey: Self.hiddenDefaultsKey)
        super.init()
        configureViews()
    }

    public var pillFrameInWindow: CGRect {
        guard let win = overlayWindow, handleView.superview != nil else { return handleView.frame }
        return handleView.convert(handleView.bounds, to: win)
    }

    public var hasBeforeSnapshot: Bool {
        !beforeSnapshots.isEmpty
    }

    func handleAcceptsTouch(atWindowPoint point: CGPoint) -> Bool {
        if tracePillAcceptsTouch(atWindowPoint: point) || pendingPinsPillAcceptsTouch(atWindowPoint: point) {
            return true
        }
        guard !handleView.isHidden, handleView.alpha > 0.01, handleView.superview != nil else {
            return false
        }
        return pillFrameInWindow.contains(point)
    }

    private func configureViews() {
        handleView.controller = self
        handleView.addTarget(self, action: #selector(onHandleTapped), for: .touchUpInside)
        handleView.addTarget(self, action: #selector(onHandleTouchDown), for: .touchDown)
        let pan = UIPanGestureRecognizer(target: self, action: #selector(onHandlePan(_:)))
        handleView.addGestureRecognizer(pan)
        // Touch and hold on the handle captures the last 15 seconds. It only starts on the handle's
        // own 36 pt strip, so it cannot collide with screenshots, app gestures or Shake to Undo.
        let longPress = UILongPressGestureRecognizer(target: self, action: #selector(onHandleLongPress(_:)))
        longPress.minimumPressDuration = 0.4
        longPress.delegate = gestureDelegate
        handleView.addGestureRecognizer(longPress)

        gestureDelegate.shouldBegin = { [weak self] recognizer in
            guard let self = self else { return false }
            if recognizer is UILongPressGestureRecognizer, recognizer.view === self.handleView {
                return self.interactionMode == .passthrough && !self.isHandleHidden
            }
            return true
        }
        gestureDelegate.recognizesSimultaneously = { [weak self] recognizer in
            recognizer === self?.summonGesture
        }

        compareView.isHidden = true
        compareView.onEnd = { [weak self] in
            self?.endHoldToCompare()
        }
    }

    // MARK: - Attach

    /// Attaches to `explicitScene` or the foreground-active scene. Called before any scene is
    /// active (cold launch from `application(_:didFinishLaunchingWithOptions:)`), it waits for
    /// `UIScene.willConnectNotification` / `didActivateNotification` and attaches then; repeated
    /// calls share one pair of observers, removed once attached.
    public func attachIfNeeded(in explicitScene: UIWindowScene? = nil) {
        if let existing = overlayWindow, !existing.isHidden {
            removeSceneObservers()
            return
        }
        let active = XCLoomHotAgent.orderedWindowScenes().first { $0.activationState == .foregroundActive }
        guard let scene = explicitScene ?? active else {
            waitForActiveScene()
            return
        }
        removeSceneObservers()
        attachToWindow(XCLoomDevEdgeHandleWindow(windowScene: scene), bounds: scene.coordinateSpace.bounds)
    }

    /// Whether `attachIfNeeded()` is waiting for a scene to become active.
    public var isWaitingForScene: Bool {
        !sceneObservers.isEmpty
    }

    private func waitForActiveScene() {
        guard sceneObservers.isEmpty else { return }
        let center = NotificationCenter.default
        for name in [UIScene.willConnectNotification, UIScene.didActivateNotification] {
            sceneObservers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.attachIfNeeded()
                }
            })
        }
    }

    private func removeSceneObservers() {
        let center = NotificationCenter.default
        for token in sceneObservers {
            center.removeObserver(token)
        }
        sceneObservers.removeAll()
    }

    #if DEBUG
    /// Debug-only hook used by simulator UI regression tests to toggle Reduce Transparency
    /// deterministically inside the overlay without mutating host simulator settings.
    public func setDebugReduceTransparencyOverride(_ enabled: Bool?) {
        XCLoomDevMaterial.debugReduceTransparencyOverride = enabled
        NotificationCenter.default.post(
            name: UIAccessibility.reduceTransparencyStatusDidChangeNotification,
            object: nil
        )
    }
    #endif

    @discardableResult
    public func attachToWindow(_ win: XCLoomDevEdgeHandleWindow, bounds: CGRect) -> XCLoomDevEdgeHandleWindow {
        if let old = overlayWindow, old !== win {
            old.rootViewController = nil
            old.isHidden = true
        }
        removeSceneObservers()
        win.controller = self
        if bounds.width > 0, bounds.height > 0 {
            win.frame = bounds
        }
        win.windowLevel = .statusBar - 1
        win.backgroundColor = .clear
        win.isOpaque = false

        rootViewController.controller = self
        let root: UIView = rootViewController.view
        compareView.frame = root.bounds
        compareView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        if compareView.superview !== root {
            root.addSubview(compareView)
        }
        if handleView.superview !== root {
            root.addSubview(handleView)
        }
        win.rootViewController = rootViewController
        win.isHidden = false
        overlayWindow = win

        installObserversIfNeeded()
        XCLoomDevShakeMonitor.installIfNeeded()
        refreshStatus()
        refreshHandleAccessibilityActions()
        applyHandleVisibility()
        if isHandleHidden {
            installSummonGesture()
        }
        layoutHandle(animated: false)
        wakeHandle()
        if XCLoomHotAgent.shared.pendingPairingRequest != nil {
            Task { @MainActor [weak self] in
                self?.presentPairingConfirmationIfNeeded()
            }
        }
        return win
    }

    private func installObserversIfNeeded() {
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default
        let refreshNames: [Notification.Name] = [
            XCLoomHotAgent.tunnelStatusDidChangeNotification,
            XCLoomHotAgent.branchDidSwitchNotification,
            .xcloomBranchesChanged
        ]
        for name in refreshNames {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.refreshStatus()
                }
            })
        }
        observers.append(center.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.appDidEnterBackground()
            }
        })
        observers.append(center.addObserver(forName: .xcloomPairingRequested, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.presentPairingConfirmationIfNeeded()
            }
        })
        observers.append(center.addObserver(
            forName: UIAccessibility.reduceTransparencyStatusDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self = self else { return }
                self.handleView.applyMaterial()
                if self.interactionMode == .passthrough {
                    self.settleHandle()
                }
            }
        })
    }

    func overlayDidLayout() {
        guard !isDraggingHandle else { return }
        layoutHandle(animated: false)
        capsuleGuide.update(anchor: handleView.center)
        compareView.foldAnchor = handleView.center
        layoutPendingPinsPill()
        layoutTracePill()
    }

    // MARK: - Status

    var connectionSummary: XCLoomDevConnectionSummary {
        XCLoomDevConnectionSummary.describe(
            XCLoomHotAgent.shared.tunnelStatus,
            branchId: XCLoomHotAgent.shared.currentBranchId
        )
    }

    func displayName(forBranchId id: String) -> String {
        if id == "baseline" {
            return "Baseline"
        }
        return XCLoomHotAgent.shared.storedBranches().first(where: { $0.id == id })?.displayName ?? id
    }

    func refreshStatus() {
        let summary = connectionSummary
        let branch = displayName(forBranchId: XCLoomHotAgent.shared.currentBranchId)
        handleView.setStatus(color: summary.dotColor, accessibilityValue: "\(branch), \(summary.subtitle)")
        actionSheet?.reloadContent()
    }

    public func didSwitchBranch(branchId: String, agentSessionId: String?) {
        refreshStatus()
    }

    /// Surfaces an explicit failure toast and restores the displayed branch indicator to the
    /// actually running branch without pretending a switch succeeded.
    public func notifyBranchSwitchFailure(branchName: String, reason: String, needsReinstall: Bool) {
        let title = needsReinstall
            ? "\(branchName) needs a reinstall"
            : "Could not switch to \(branchName)"
        refreshStatus()
        showToast(title, detail: reason, tone: .failure, durationNanoseconds: 4_000_000_000)
    }

    // MARK: - Handle placement

    static func verticalRange(bounds: CGRect, safeArea: UIEdgeInsets) -> ClosedRange<CGFloat> {
        let m = XCLoomDevOverlayMetrics.self
        let low = safeArea.top + m.topClearance
        let high = max(low, bounds.height - safeArea.bottom - m.bottomClearance)
        return low...high
    }

    static func handlePlacement(
        edge: XCLoomDevHandleEdge,
        yRatio: Double,
        bounds: CGRect,
        safeArea: UIEdgeInsets,
        sensorHousingEdge: XCLoomDevHandleEdge? = nil,
        obstacles: [CGRect] = []
    ) -> XCLoomDevHandlePlacement {
        let m = XCLoomDevOverlayMetrics.self
        let range = verticalRange(bounds: bounds, safeArea: safeArea)
        let ratio = CGFloat(yRatio.isFinite ? min(max(yRatio, 0), 1) : m.defaultYRatio)
        let y = (range.lowerBound + ratio * (range.upperBound - range.lowerBound)).rounded()
        // On the edge that holds the Dynamic Island or notch (landscape), float the capsule just
        // inside the safe area; the opposite edge only has a symmetric inset and stays flush.
        let inset = edge == .left ? safeArea.left : safeArea.right
        let floating = inset > 0.5 && (sensorHousingEdge == nil || sensorHousingEdge == edge)
        let x: CGFloat
        switch edge {
        case .left:
            x = floating ? inset : 0
        case .right:
            x = floating ? bounds.width - inset - m.hitWidth : bounds.width - m.hitWidth
        }
        // On a foldable the handle never rests on a fold across the screen or under the camera.
        let frame = XCLoomDevFold.clearing(
            CGRect(x: x, y: y, width: m.hitWidth, height: m.handleHeight),
            obstacles: obstacles,
            range: range
        )
        return XCLoomDevHandlePlacement(frame: frame, floating: floating)
    }

    private func layoutHandle(animated: Bool, velocity: CGPoint = .zero) {
        guard let root = handleView.superview else { return }
        let placement = Self.handlePlacement(
            edge: handleEdge,
            yRatio: handleYRatio,
            bounds: root.bounds,
            safeArea: root.safeAreaInsets,
            sensorHousingEdge: sensorHousingEdge,
            obstacles: XCLoomDevFold.handleObstacles(in: root)
        )
        let apply: @MainActor @Sendable () -> Void = { [handleView, handleEdge] in
            handleView.frame = placement.frame
            handleView.configure(edge: handleEdge, floating: placement.floating)
            handleView.layoutIfNeeded()
        }
        if animated {
            let distance = max(1, abs(handleView.center.x - placement.frame.midX))
            XCLoomDevMotion.animate(
                springDuration: 0.45,
                bounce: 0.18,
                initialVelocity: min(abs(velocity.x) / distance, 12),
                reduced: .instant,
                animations: apply
            )
        } else {
            UIView.performWithoutAnimation(apply)
        }
    }

    /// Edge with the Dynamic Island or notch in landscape; nil when unknown (both edges float).
    private var sensorHousingEdge: XCLoomDevHandleEdge? {
        guard let scene = overlayWindow?.windowScene else { return nil }
        switch scene.effectiveGeometry.interfaceOrientation {
        case .landscapeLeft: return .right
        case .landscapeRight: return .left
        default: return nil
        }
    }

    private func persistHandlePlacement() {
        let defaults = UserDefaults.standard
        defaults.set(handleEdge.rawValue, forKey: Self.edgeDefaultsKey)
        defaults.set(handleYRatio, forKey: Self.yRatioDefaultsKey)
    }

    public func moveHandle(to edge: XCLoomDevHandleEdge, yRatio: Double? = nil) {
        handleEdge = edge
        if let ratio = yRatio, ratio.isFinite {
            handleYRatio = min(max(ratio, 0), 1)
        }
        persistHandlePlacement()
        layoutHandle(animated: true)
        refreshHandleAccessibilityActions()
        wakeHandle()
    }

    @objc private func onHandleTouchDown() {
        wakeHandle()
        holdHaptics.prepare()
    }

    @objc private func onHandleTapped() {
        guard interactionMode == .passthrough else { return }
        presentSheet()
    }

    @objc private func onHandlePan(_ gr: UIPanGestureRecognizer) {
        guard let root = handleView.superview else { return }
        switch gr.state {
        case .began:
            isDraggingHandle = true
            settleTask?.cancel()
            handleView.alpha = 1
            dragOrigin = handleView.center
            handleView.configure(edge: handleEdge, floating: true)
            UIView.animate(withDuration: 0.12) { [handleView] in
                handleView.layoutIfNeeded()
            }
        case .changed:
            let t = gr.translation(in: root)
            let halfW = handleView.bounds.width / 2
            let halfH = handleView.bounds.height / 2
            let range = Self.verticalRange(bounds: root.bounds, safeArea: root.safeAreaInsets)
            let x = min(max(dragOrigin.x + t.x, halfW), root.bounds.width - halfW)
            let y = min(max(dragOrigin.y + t.y, range.lowerBound + halfH), range.upperBound + halfH)
            handleView.center = CGPoint(x: x, y: y)
        case .ended, .cancelled, .failed:
            let velocity = gr.velocity(in: root)
            let projectedX = handleView.center.x + velocity.x * 0.12
            let newEdge: XCLoomDevHandleEdge = projectedX < root.bounds.midX ? .left : .right
            if newEdge != handleEdge {
                UISelectionFeedbackGenerator().selectionChanged()
            }
            handleEdge = newEdge
            let range = Self.verticalRange(bounds: root.bounds, safeArea: root.safeAreaInsets)
            let span = range.upperBound - range.lowerBound
            let top = handleView.frame.minY
            handleYRatio = span > 0 ? Double(min(max((top - range.lowerBound) / span, 0), 1)) : 0
            persistHandlePlacement()
            isDraggingHandle = false
            layoutHandle(animated: true, velocity: velocity)
            refreshHandleAccessibilityActions()
            scheduleSettle()
        default:
            break
        }
    }

    @objc private func onHandleLongPress(_ gr: UILongPressGestureRecognizer) {
        guard gr.state == .began else { return }
        holdHaptics.impactOccurred()
        captureFromHandleHold()
    }

    private func refreshHandleAccessibilityActions() {
        var actions: [UIAccessibilityCustomAction] = []
        actions.append(UIAccessibilityCustomAction(name: "Capture 15s Trace") { [weak self] _ in
            self?.captureFromHandleHold()
            return true
        })
        if hasBeforeSnapshot {
            actions.append(UIAccessibilityCustomAction(name: "Compare Before and After") { [weak self] _ in
                self?.beginCompare() ?? false
            })
        }
        let other: XCLoomDevHandleEdge = handleEdge == .left ? .right : .left
        actions.append(UIAccessibilityCustomAction(name: "Move to \(other == .left ? "Left" : "Right") Edge") { [weak self] _ in
            self?.moveHandle(to: other)
            return true
        })
        actions.append(UIAccessibilityCustomAction(name: "Hide Handle") { [weak self] _ in
            self?.hideHandle()
            return true
        })
        handleView.accessibilityCustomActions = actions
    }

    // MARK: - Idle fade

    private var currentSettledAlpha: CGFloat {
        XCLoomDevMaterial.handleSettledAlpha(dark: handleView.traitCollection.userInterfaceStyle == .dark)
    }

    func refreshSettledAlphaIfIdle() {
        guard interactionMode == .passthrough, !isDraggingHandle, settleTask == nil || handleView.alpha < 0.99 else {
            return
        }
        handleView.alpha = currentSettledAlpha
    }

    private func wakeHandle() {
        settleTask?.cancel()
        UIView.animate(withDuration: 0.15, delay: 0, options: [.allowUserInteraction, .beginFromCurrentState]) { [handleView] in
            handleView.alpha = 1
        }
        scheduleSettle()
    }

    private func scheduleSettle() {
        settleTask?.cancel()
        settleTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: XCLoomDevOverlayMetrics.settleDelayNanoseconds)
            guard !Task.isCancelled else { return }
            self?.settleHandle()
        }
    }

    private func settleHandle() {
        guard interactionMode == .passthrough, !isDraggingHandle else { return }
        let target = currentSettledAlpha
        UIView.animate(withDuration: 0.6, delay: 0, options: [.allowUserInteraction, .beginFromCurrentState]) { [handleView] in
            handleView.alpha = target
        }
    }

    // MARK: - Hide and summon

    private func applyHandleVisibility() {
        let busy = interactionMode == .circleVoicePin || interactionMode == .comparing
        handleView.isHidden = isHandleHidden || busy
    }

    public func hideHandle() {
        isHandleHidden = true
        UserDefaults.standard.set(true, forKey: Self.hiddenDefaultsKey)
        installSummonGesture()
        dismissPresented { [weak self] in
            guard let self = self else { return }
            self.actionSheet = nil
            self.setMode(.passthrough)
            self.showToast(
                "Handle Hidden",
                detail: "Shake or 3-finger double-tap to restore",
                tone: .info,
                durationNanoseconds: 4_000_000_000
            )
        }
    }

    public func showHandle() {
        guard isHandleHidden else { return }
        isHandleHidden = false
        UserDefaults.standard.set(false, forKey: Self.hiddenDefaultsKey)
        removeSummonGesture()
        applyHandleVisibility()
        layoutHandle(animated: false)
        wakeHandle()
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        UIAccessibility.post(notification: .layoutChanged, argument: handleView)
    }

    private func installSummonGesture() {
        removeSummonGesture()
        guard let appWindow = XCLoomHotAgent.resolveActiveWindowContext().window else { return }
        let tap = UITapGestureRecognizer(target: self, action: #selector(onSummonGesture(_:)))
        tap.numberOfTouchesRequired = 3
        tap.numberOfTapsRequired = 2
        tap.cancelsTouchesInView = false
        tap.delaysTouchesBegan = false
        tap.delaysTouchesEnded = false
        tap.delegate = gestureDelegate
        appWindow.addGestureRecognizer(tap)
        summonGesture = tap
        summonWindow = appWindow
    }

    private func removeSummonGesture() {
        if let tap = summonGesture {
            summonWindow?.removeGestureRecognizer(tap)
        }
        summonGesture = nil
        summonWindow = nil
    }

    @objc private func onSummonGesture(_ gr: UITapGestureRecognizer) {
        if gr.state == .ended {
            showHandle()
        }
    }

    func handleShakeEvent() {
        let now = CACurrentMediaTime()
        guard now - lastShakeAt > XCLoomDevOverlayMetrics.shakeDebounceSeconds else { return }
        lastShakeAt = now
        guard overlayWindow != nil else { return }
        if isHandleHidden {
            showHandle()
            return
        }
        // Shake to Capture is opt-in (off by default) so it never competes with Shake to Undo.
        guard XCLoomDevCaptureTriggerPreferences.shakeToCaptureEnabled,
              interactionMode == .passthrough,
              !appHasActiveTextInput() else { return }
        let frozen = XCLoomDeviceFlightRecorder.shared.freezeBlackbox(trigger: "device_shake")
        presentBlackboxConfirmation(frozen)
    }

    /// Shake-to-undo belongs to the app while one of its text inputs is editing.
    private func appHasActiveTextInput() -> Bool {
        guard let appWindow = XCLoomHotAgent.resolveActiveWindowContext().window else { return false }
        var seen = Set<ObjectIdentifier>()
        var visited = 0
        func search(_ view: UIView, depth: Int) -> Bool {
            guard depth <= 64, visited < Self.hitWalkMaxNodes,
                  seen.insert(ObjectIdentifier(view)).inserted else { return false }
            visited += 1
            if view.isFirstResponder, view is UITextInput {
                return true
            }
            return view.subviews.contains { search($0, depth: depth + 1) }
        }
        return search(appWindow, depth: 0)
    }

    // MARK: - Modes, key window and presentation

    func setMode(_ mode: XCLoomEdgeInteractionMode) {
        if interactionMode == .circleVoicePin, mode != .circleVoicePin {
            discardVoiceNote()
        }
        if mode != .passthrough {
            dismissTracePill(animated: false)
        }
        let wasPassthrough = interactionMode == .passthrough
        interactionMode = mode
        if mode == .passthrough {
            restoreAppKeyWindow()
        } else if wasPassthrough, mode != .comparing {
            previousKeyWindow = XCLoomHotAgent.resolveActiveWindowContext().window
            overlayWindow?.makeKey()
        }
        applyHandleVisibility()
        refreshPendingPinsPill()
        if mode == .passthrough {
            restoreIdleHandle()
            if XCLoomHotAgent.shared.pendingPairingRequest != nil {
                Task { @MainActor [weak self] in
                    self?.presentPairingConfirmationIfNeeded()
                }
            }
        } else {
            settleTask?.cancel()
            // A sheet's dimmed backdrop would leave the handle peeking out at the edge.
            setHandleAlpha(Self.sheetModes.contains(mode) ? 0 : 1)
        }
    }

    private static let sheetModes: Set<XCLoomEdgeInteractionMode> = [.pillMenu, .blackboxSummary, .pairingConfirmation, .pairWithMac]

    /// Back to the settled idle look after a sheet or mode closes, by whatever route.
    private func restoreIdleHandle() {
        settleTask?.cancel()
        setHandleAlpha(currentSettledAlpha)
    }

    /// Fades the handle, or sets it directly when Reduce Motion is on.
    private func setHandleAlpha(_ alpha: CGFloat) {
        if UIAccessibility.isReduceMotionEnabled {
            handleView.layer.removeAllAnimations()
            handleView.alpha = alpha
            return
        }
        UIView.animate(withDuration: 0.2, delay: 0, options: [.allowUserInteraction, .beginFromCurrentState]) { [handleView] in
            handleView.alpha = alpha
        }
    }

    private func restoreAppKeyWindow() {
        guard let overlay = overlayWindow, overlay.isKeyWindow else { return }
        if let previous = previousKeyWindow, !previous.isHidden {
            previous.makeKey()
        } else {
            XCLoomHotAgent.resolveActiveWindowContext().window?.makeKey()
        }
        previousKeyWindow = nil
    }

    func dismissPresented(_ completion: @escaping @MainActor () -> Void) {
        if let presented = rootViewController.presentedViewController {
            presented.dismiss(animated: true) {
                MainActor.assumeIsolated {
                    completion()
                }
            }
        } else {
            completion()
        }
    }

    /// True on unfolded iPhone Fold / iPhone Duo and iPad canvases where a full-width page sheet
    /// would stretch awkwardly across the fold or swallow the screen.
    var isWideFoldCanvas: Bool {
        let size = rootViewController.view.bounds.size
        return size.width >= 560 && size.height >= 500
    }

    /// The region a card of `width` uses when a foldable's fold cuts the overlay (see
    /// `XCLoomDevFold.cardRegion`), or nil when no fold does.
    func foldCardRegion(width: CGFloat) -> CGRect? {
        guard isWideFoldCanvas, let root = rootViewController.view else { return nil }
        let anchor = handleView.superview != nil
            ? handleView.center
            : CGPoint(x: handleEdge == .left ? root.bounds.minX : root.bounds.maxX, y: root.bounds.midY)
        for division in XCLoomDevFold.divisions(in: root) {
            if let region = XCLoomDevFold.cardRegion(
                bounds: root.bounds,
                safeArea: root.safeAreaInsets,
                division: division,
                anchor: anchor,
                width: width
            ) {
                return region
            }
        }
        return nil
    }

    /// Left plus right safe-area inset of the overlay.
    var overlayHorizontalSafeInset: CGFloat {
        let insets = rootViewController.view.safeAreaInsets
        return insets.left + insets.right
    }

    /// Width of a card on a wide canvas: `preferred`, narrowed to fit beside the fold.
    func wideCardWidth(_ preferred: CGFloat) -> CGFloat {
        let canvasWidth = rootViewController.view.bounds.width
        let safePreferred = (preferred.isFinite && preferred > 0) ? preferred : 320
        let safeCanvas = canvasWidth.isFinite ? canvasWidth : safePreferred + 48
        let width = min(safePreferred, max(320, safeCanvas - 48))
        guard let region = foldCardRegion(width: width), xcIsFiniteRect(region) else { return max(1, width) }
        let available = region.width - 2 * XCLoomDevFold.cardMargin
        guard available.isFinite, available > 0 else { return max(1, width) }
        return max(1, min(width, available))
    }

    func presentAsSheet(
        _ viewController: UIViewController & UIAdaptivePresentationControllerDelegate,
        detents: [UISheetPresentationController.Detent],
        startLarge: Bool,
        anchorToHandleOnWideCanvas: Bool = false,
        preferredCardSize: CGSize? = nil
    ) {
        XCLoomDevMotion.prepareTransition(viewController)
        guard isWideFoldCanvas, let root = rootViewController.view else {
            presentAsPageSheet(viewController, detents: detents, startLarge: startLarge)
            return
        }
        let cardSize = preferredCardSize ?? CGSize(width: 410, height: 520)
        let width = wideCardWidth(cardSize.width)
        // On a foldable, cards sit centered on one side of the fold, never across it.
        let foldRegion = foldCardRegion(width: width)
        let anchorToHandle = foldRegion == nil && anchorToHandleOnWideCanvas
            && !handleView.isHidden && handleView.superview != nil
        let region = foldRegion ?? root.bounds.inset(by: root.safeAreaInsets)
        let safeRegion = xcIsFiniteRect(region) ? region : root.bounds
        let maxCardH: CGFloat
        if foldRegion != nil {
            let availH = safeRegion.height - 2 * XCLoomDevFold.cardMargin
            maxCardH = (availH.isFinite && availH > 0) ? availH : max(1, root.bounds.height - 96)
        } else if anchorToHandle {
            maxCardH = max(300, safeRegion.height - 24)
        } else {
            maxCardH = max(340, root.bounds.height - 96)
        }
        let safeW = (width.isFinite && width > 0) ? width : 320
        let safeH = (cardSize.height.isFinite && maxCardH.isFinite) ? max(1, min(cardSize.height, maxCardH)) : 340
        viewController.preferredContentSize = CGSize(width: safeW, height: safeH)
        if foldRegion != nil {
            let transitioning = XCLoomDevFoldCardTransitioning { [weak self] width in
                self?.foldCardRegion(width: width)
            }
            foldCardTransitioning = transitioning
            viewController.modalPresentationStyle = .custom
            viewController.transitioningDelegate = transitioning
        } else if anchorToHandle {
            viewController.modalPresentationStyle = .popover
            if let pop = viewController.popoverPresentationController {
                pop.sourceView = handleView
                pop.sourceRect = handleView.bounds
                pop.permittedArrowDirections = handleEdge == .left ? [.left] : [.right]
                pop.popoverLayoutMargins = UIEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
                XCLoomDevMaterial.applySheetBackground(to: pop, traits: rootViewController.traitCollection)
                if let popDelegate = viewController as? UIPopoverPresentationControllerDelegate {
                    pop.delegate = popDelegate
                }
            }
        } else {
            viewController.modalPresentationStyle = .formSheet
            if let sheet = viewController.sheetPresentationController {
                sheet.prefersGrabberVisible = false
                sheet.preferredCornerRadius = 28
                sheet.prefersScrollingExpandsWhenScrolledToEdge = false
                XCLoomDevMaterial.applySheetBackground(to: sheet, traits: rootViewController.traitCollection)
            }
        }
        viewController.presentationController?.delegate = viewController
        rootViewController.present(viewController, animated: true)
    }

    private func presentAsPageSheet(
        _ viewController: UIViewController & UIAdaptivePresentationControllerDelegate,
        detents: [UISheetPresentationController.Detent],
        startLarge: Bool
    ) {
        viewController.modalPresentationStyle = .pageSheet
        if let sheet = viewController.sheetPresentationController {
            sheet.detents = detents
            sheet.prefersGrabberVisible = true
            sheet.preferredCornerRadius = XCLoomDevOverlayMetrics.sheetCornerRadius
            sheet.prefersEdgeAttachedInCompactHeight = true
            sheet.widthFollowsPreferredContentSizeWhenEdgeAttached = true
            sheet.prefersScrollingExpandsWhenScrolledToEdge = true
            if startLarge, detents.count > 1 {
                sheet.selectedDetentIdentifier = .large
            }
            XCLoomDevMaterial.applySheetBackground(to: sheet, traits: rootViewController.traitCollection)
        }
        viewController.presentationController?.delegate = viewController
        rootViewController.present(viewController, animated: true)
    }

    /// Opens the status, versions and debug-actions sheet (`.pillMenu`).
    public func presentSheet() {
        guard overlayWindow != nil else { return }
        dismissPresented { [weak self] in
            guard let self = self else { return }
            let sheet = XCLoomDevActionSheetController(owner: self)
            self.actionSheet = sheet
            self.setMode(.pillMenu)
            let fit = UISheetPresentationController.Detent.custom(identifier: XCLoomDevActionSheetController.fitDetent) {
                [weak sheet, weak self] context in
                MainActor.assumeIsolated {
                    guard let sheet = sheet else { return nil }
                    let canvasW = self?.rootViewController.view.bounds.width ?? 390
                    let fitWidth = sheet.view.bounds.width > 0 ? sheet.view.bounds.width : min(canvasW, 560)
                    return min(sheet.fittingHeight(forWidth: fitWidth), context.maximumDetentValue)
                }
            }
            let startLarge = XCLoomDevType.isAccessibilitySize(self.rootViewController.traitCollection)
            let cardWidth = self.wideCardWidth(390)
            let fittedH = sheet.fittingHeight(forWidth: cardWidth, forPopover: self.isWideFoldCanvas)
            self.presentAsSheet(
                sheet,
                detents: [fit, .large()],
                startLarge: startLarge,
                anchorToHandleOnWideCanvas: true,
                preferredCardSize: CGSize(width: cardWidth, height: fittedH + 16)
            )
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
        }
    }

    /// The user swiped a sheet away or tapped the dimmed backdrop.
    func sheetWasDismissedByUser(_ mode: XCLoomEdgeInteractionMode) {
        if mode == .blackboxSummary {
            discardPendingBlackbox()
        }
        actionSheet = nil
        if interactionMode == mode {
            setMode(.passthrough)
        }
    }

    public func dismissInteractiveOverlay() {
        discardVoiceNote()
        circleView?.removeFromSuperview()
        circleView = nil
        compareView.isHidden = true
        isHoldingToCompare = false
        if rootViewController.presentedViewController != nil {
            rootViewController.dismiss(animated: true)
        }
        actionSheet = nil
        setMode(.passthrough)
    }

    // MARK: - Toast

    func showToast(
        _ title: String,
        detail: String? = nil,
        tone: XCLoomDevToastView.Tone,
        durationNanoseconds: UInt64 = XCLoomDevOverlayMetrics.toastNanoseconds
    ) {
        guard let root = overlayWindow?.rootViewController?.view else { return }
        toastTask?.cancel()
        activeToast?.removeFromSuperview()
        let compactHeight = root.traitCollection.verticalSizeClass == .compact
        let toast = XCLoomDevToastView(title: title, detail: detail, tone: tone)
        root.addSubview(toast)
        capsuleGuide.update(anchor: handleView.center)
        let guide = capsuleGuide.guide
        let verticalAnchor = compactHeight
            ? toast.bottomAnchor.constraint(equalTo: guide.bottomAnchor, constant: -12)
            : toast.topAnchor.constraint(equalTo: guide.topAnchor, constant: 8)
        NSLayoutConstraint.activate([
            verticalAnchor,
            toast.centerXAnchor.constraint(equalTo: guide.centerXAnchor),
            toast.widthAnchor.constraint(lessThanOrEqualTo: guide.widthAnchor, constant: -32),
            toast.widthAnchor.constraint(lessThanOrEqualToConstant: 440),
            XCLoomDevMaterial.fillWidth(toast, of: guide, wraps: true)
        ])
        root.layoutIfNeeded()
        activeToast = toast
        let slideOffset: CGFloat = compactHeight ? 12 : -12
        XCLoomDevMotion.enter(
            toast,
            from: CGAffineTransform(translationX: 0, y: slideOffset),
            springDuration: 0.4,
            bounce: 0.15
        )
        let spoken = [title, detail].compactMap { $0 }.joined(separator: ". ")
        UIAccessibility.post(notification: .announcement, argument: spoken)
        let dismissOffset: CGFloat = compactHeight ? 8 : -8
        toastTask = Task { @MainActor [weak toast] in
            try? await Task.sleep(nanoseconds: durationNanoseconds)
            guard !Task.isCancelled, let toast = toast else { return }
            XCLoomDevMotion.exit(toast, toward: CGAffineTransform(translationX: 0, y: dismissOffset)) {
                toast.removeFromSuperview()
            }
        }
    }

    // MARK: - Hold-to-Compare

    /// The page showing now, keyed as the before snapshots are: the app's view controller stack
    /// joined with `/`.
    func currentSnapshotRouteKey() -> String {
        XCLoomHotAgent.shared.captureCurrentRouteStackOnMain().joined(separator: "/")
    }

    /// The app's own window (never the overlay) drawn as it is now, or nil when it has no size.
    private static func renderAppWindowPNG(explicitWindow: UIWindow? = nil) -> Data? {
        guard let appWin = explicitWindow ?? XCLoomHotAgent.resolveActiveWindowContext().window,
              xcIsFiniteRect(appWin.bounds),
              appWin.bounds.width >= 1,
              appWin.bounds.height >= 1 else {
            return nil
        }
        let renderer = UIGraphicsImageRenderer(bounds: appWin.bounds)
        return renderer.pngData { _ in
            appWin.drawHierarchy(in: appWin.bounds, afterScreenUpdates: false)
        }
    }

    /// Before a branch switch or reload: the page as it is, the Before of `routeKey` from now on.
    public func captureBeforeSwitchSnapshot(routeKey: String, previousBranchId: String, explicitWindow: UIWindow? = nil) {
        guard let png = Self.renderAppWindowPNG(explicitWindow: explicitWindow) else { return }
        storeBeforeSnapshotForRoute(png, routeKey: routeKey, previousBranchId: previousBranchId)
    }

    /// On opening Circle & Pin: the page without the canvas over it, so a later Compare on this
    /// page has a Before. Skipped when the page already holds the version before the last change.
    func captureBeforeSnapshotForPin() {
        let routeKey = currentSnapshotRouteKey()
        let branchId = XCLoomHotAgent.shared.currentBranchId
        guard beforeSnapshots.wantsPinSnapshot(routeKey: routeKey, currentBranchId: branchId),
              let png = Self.renderAppWindowPNG() else {
            return
        }
        storeBeforeSnapshotForRoute(png, routeKey: routeKey, previousBranchId: branchId)
    }

    public func storeBeforeSnapshotForRoute(_ pngData: Data, routeKey: String, previousBranchId: String = "baseline") {
        beforeSnapshots.record(routeKey: routeKey, png: pngData, branchId: previousBranchId)
        refreshHandleAccessibilityActions()
        actionSheet?.reloadContent()
    }

    /// Shows the whole before snapshot, without controls, until `endHoldToCompare()` (for callers
    /// driving their own hold gesture; holding the handle itself captures diagnostics).
    @discardableResult
    public func beginHoldToCompare(routeKey: String? = nil) -> Bool {
        showCompare(routeKey: routeKey, interactive: false)
    }

    /// Opens the before/after curtain at half and half (hub Compare and VoiceOver action): drag
    /// the divider, jump with Before / Split / After, close with Done.
    @discardableResult
    public func beginCompare(routeKey: String? = nil) -> Bool {
        guard hasBeforeSnapshot else { return false }
        if rootViewController.presentedViewController != nil {
            dismissPresented { [weak self] in
                self?.actionSheet = nil
                _ = self?.showCompare(routeKey: routeKey, interactive: true)
            }
            return true
        }
        return showCompare(routeKey: routeKey, interactive: true)
    }

    /// `routeKey` nil: the page showing now. Without a snapshot of that page the newest one is
    /// shown, and its chip says it is from another screen. A Before from the current branch is
    /// shown too: live reloads change the code without changing the branch.
    private func showCompare(routeKey: String?, interactive: Bool) -> Bool {
        let lookup = beforeSnapshots.lookup(for: routeKey ?? currentSnapshotRouteKey())
        guard overlayWindow != nil, let matched = lookup, let image = UIImage(data: matched.entry.png),
              let root = overlayWindow?.rootViewController?.view else {
            return false
        }
        compareView.frame = root.bounds
        compareView.show(
            image: image,
            beforeName: displayName(forBranchId: matched.entry.branchId),
            afterName: displayName(forBranchId: XCLoomHotAgent.shared.currentBranchId),
            fromOtherScreen: !matched.matchedExactRoute,
            interactive: interactive
        )
        root.bringSubviewToFront(compareView)
        compareView.alpha = 0
        compareView.isHidden = false
        UIView.animate(withDuration: 0.15) { [compareView] in
            compareView.alpha = 1
        }
        isHoldingToCompare = true
        setMode(.comparing)
        UIAccessibility.post(notification: .screenChanged, argument: compareView)
        return true
    }

    public func endHoldToCompare() {
        isHoldingToCompare = false
        UIView.animate(withDuration: 0.15, animations: { [compareView] in
            compareView.alpha = 0
        }, completion: { [compareView] _ in
            compareView.isHidden = true
            compareView.alpha = 1
        })
        if interactionMode == .comparing {
            setMode(.passthrough)
            UIAccessibility.post(notification: .screenChanged, argument: handleView)
        }
    }

    // MARK: - Pairing Confirmation (P-5)

    /// Shows the pending `xcloom://edge-pair` request for approval. A request that arrives while the
    /// user is drawing a pin waits until they leave that mode.
    public func presentPairingConfirmationIfNeeded() {
        guard overlayWindow != nil,
              let request = XCLoomHotAgent.shared.pendingPairingRequest,
              interactionMode != .circleVoicePin,
              interactionMode != .pairingConfirmation else {
            return
        }
        if interactionMode == .comparing {
            endHoldToCompare()
        }
        dismissPresented { [weak self] in
            guard let self = self, XCLoomHotAgent.shared.pendingPairingRequest == request else { return }
            self.actionSheet = nil
            let sheet = XCLoomDevConfirmSheetController(
                content: Self.pairingContent(request),
                mode: .pairingConfirmation,
                owner: self
            )
            sheet.onPrimary = { [weak self] sheet in
                self?.approvePairing(request, from: sheet)
            }
            sheet.onSecondary = { [weak self] in
                XCLoomHotAgent.shared.declinePendingPairing()
                self?.dismissPresented {
                    self?.setMode(.passthrough)
                    self?.showToast("Pairing Declined", detail: "Current connection kept", tone: .info)
                }
            }
            self.setMode(.pairingConfirmation)
            let traits = self.rootViewController.traitCollection
            let isAX = XCLoomDevType.isAccessibilitySize(traits)
            let isCompactH = traits.verticalSizeClass == .compact && !isAX
            let canvasW = self.rootViewController.view.bounds.width
            if isCompactH && !self.isWideFoldCanvas {
                sheet.preferredContentSize = CGSize(width: min(560, max(360, canvasW - 64)), height: 0)
            }
            self.presentAsSheet(
                sheet,
                detents: isAX ? [.large()] : [.medium(), .large()],
                startLarge: isAX,
                preferredCardSize: CGSize(width: 400, height: 420)
            )
            UINotificationFeedbackGenerator().notificationOccurred(.warning)
        }
    }

    static func pairingContent(_ request: XCLoomPairingRequest) -> XCLoomDevConfirmSheetController.Content {
        XCLoomDevConfirmSheetController.Content(
            symbol: "lock.shield",
            title: "Pair with This Mac?",
            message: "Verify this fingerprint matches your Mac.",
            rows: [
                .init(key: "Room", value: request.roomId, monospaced: true, emphasized: false, identifier: "room"),
                .init(key: "Relay (HTTPS)", value: request.relayHost, monospaced: false, emphasized: false, identifier: "relay"),
                .init(key: "Fingerprint", value: request.hostPubFingerprint, monospaced: true, emphasized: true, identifier: "fingerprint")
            ],
            primaryTitle: "Pair",
            secondaryTitle: "Decline",
            secondaryIsDestructive: false,
            identifierPrefix: "xcloom.dev.pairing"
        )
    }

    /// Maps diagnostic pairing rejection strings (kept intact in `NSLog` and
    /// `lastRejectedPairingLink`) to concise sentence-case phone toast detail.
    static func userFacingPairingError(_ raw: String?) -> String {
        guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return "Pairing request expired"
        }
        let lower = raw.lowercased()
        if lower.contains("https") {
            return "Relay must use HTTPS"
        }
        if lower.contains("host_pub") || lower.contains("p-256") || lower.contains("host key") {
            return "Invalid host key"
        }
        if lower.contains("could not save") {
            return "Could not save pairing settings"
        }
        return "Invalid pairing link"
    }

    private func approvePairing(_ request: XCLoomPairingRequest, from sheet: XCLoomDevConfirmSheetController) {
        sheet.setBusy(true)
        let approved = XCLoomHotAgent.shared.approvePendingPairing()
        UINotificationFeedbackGenerator().notificationOccurred(approved ? .success : .error)
        let reason = Self.userFacingPairingError(XCLoomHotAgent.shared.lastRejectedPairingLink)
        dismissPresented { [weak self] in
            self?.setMode(.passthrough)
            if approved {
                self?.showToast("Pairing Approved", detail: "Connecting to \(request.relayHost)", tone: .success)
            } else {
                self?.showToast("Pairing Failed", detail: reason, tone: .failure)
            }
        }
    }

    // MARK: - 15s Blackbox Confirmation

    /// Opens the Bento diagnostics sheet for `frozen`. Only explicit actions call this (handle
    /// hold, the hub, an opted-in shake); a system screenshot goes to `handleSystemScreenshot()`.
    public func presentBlackboxConfirmation(_ frozen: XCLoomFrozenBlackbox) {
        pendingBlackbox = frozen
        guard overlayWindow != nil, interactionMode != .circleVoicePin else { return }
        if interactionMode == .comparing {
            endHoldToCompare()
        }
        dismissPresented { [weak self] in
            self?.presentDiagnosticsSheet()
        }
    }

    /// Freezes the flight recorder now and opens the confirmation sheet.
    public func captureBlackboxNow() {
        let frozen = XCLoomDeviceFlightRecorder.shared.freezeBlackbox(trigger: "dev_sheet")
        presentBlackboxConfirmation(frozen)
    }

    @discardableResult
    public func confirmPendingBlackboxPush() async -> (pushedOnline: Bool, outboxPath: String?)? {
        guard let frozen = pendingBlackbox else { return nil }
        pendingBlackbox = nil
        return await XCLoomDeviceFlightRecorder.shared.confirmAndPushBlackbox(frozen)
    }

    public func discardPendingBlackbox() {
        pendingBlackbox = nil
    }

    /// Wording for a push result. "Queued" is only claimed when the outbox file exists.
    static func describeDelivery(
        _ result: (pushedOnline: Bool, outboxPath: String?)?,
        online: String,
        queued: String,
        failed: String
    ) -> (title: String, detail: String?, tone: XCLoomDevToastView.Tone) {
        guard let result = result else {
            return (failed, "Nothing to send", .failure)
        }
        if result.pushedOnline {
            return (online, nil, .success)
        }
        if let path = result.outboxPath, FileManager.default.fileExists(atPath: path) {
            return (queued, "Sends when your Mac reconnects", .info)
        }
        return (failed, "Could not save locally", .failure)
    }

    // MARK: - Circle & Voice Pin

    public func beginCircleAndVoicePin() {
        guard let root = overlayWindow?.rootViewController?.view else { return }
        dismissPresented { [weak self] in
            guard let self = self else { return }
            self.actionSheet = nil
            self.discardVoiceNote()
            self.circleView?.removeFromSuperview()
            // Before the canvas covers the page (the snapshots draw the app's window only).
            self.captureBeforeSnapshotForPin()
            self.capturePinSnapshot()
            let view = XCLoomDevCirclePinView(owner: self)
            view.frame = root.bounds
            view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            root.addSubview(view)
            self.circleView = view
            self.setMode(.circleVoicePin)
            view.appear()
        }
    }

    /// Called when the finger lifts: the region and the name VoiceOver reads on the note.
    func lassoDidFinish(points: [CGPoint], in view: UIView) -> (rect: XCLoomNormalizedRect, targetLabel: String)? {
        guard let rect = Self.computeNormalizedRect(points: points, viewportBounds: view.bounds) else {
            return nil
        }
        let label = XCLoomHotAgent.resolveActiveWindowContext().window.map {
            Self.resolveHitContext(normalizedRect: rect, in: $0, route: currentPinRoute()).displayLabel
        } ?? "UI Element"
        UIImpactFeedbackGenerator(style: .soft).impactOccurred()
        return (rect, label)
    }

    /// Cancel: with comments waiting, asks before throwing them away.
    func cancelPin(writing: Bool) {
        guard !pinQueue.isEmpty else {
            clearPinSnapshots()
            dismissInteractiveOverlay()
            return
        }
        confirmDiscardPins(total: pinQueue.count + (writing ? 1 : 0))
    }

    func removePinVoiceNote() {
        discardVoiceNote()
        circleView?.showVoiceState(.none)
    }

    func toggleVoiceRecording() {
        guard let view = circleView else { return }
        #if canImport(AVFoundation)
        if voiceNotes.isRecording {
            finishVoiceRecording()
            return
        }
        guard Bundle.main.object(forInfoDictionaryKey: "NSMicrophoneUsageDescription") != nil else {
            view.showVoiceState(.problem(.missingUsageDescription))
            return
        }
        switch AVAudioApplication.shared.recordPermission {
        case .granted:
            beginVoiceRecording()
        case .undetermined:
            Task { @MainActor [weak self] in
                let granted = await AVAudioApplication.requestRecordPermission()
                guard let self = self, self.circleView === view else { return }
                if granted {
                    self.beginVoiceRecording()
                } else {
                    view.showVoiceState(.problem(.denied))
                }
            }
        case .denied:
            UINotificationFeedbackGenerator().notificationOccurred(.warning)
            view.showVoiceState(.problem(.denied))
        @unknown default:
            view.showVoiceState(.problem(.denied))
        }
        #else
        view.showVoiceState(.problem(.unavailable))
        #endif
    }

    #if canImport(AVFoundation)
    private func beginVoiceRecording() {
        guard let view = circleView else { return }
        stopRecordingTimer()
        do {
            try voiceNotes.transition(to: .recording)
        } catch {
            view.showVoiceState(.problem(.failed(error.localizedDescription)))
            return
        }
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        view.showVoiceState(.recording(0))
        recordingTimer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.tickVoiceRecording()
            }
        }
    }

    private func tickVoiceRecording() {
        guard voiceNotes.isRecording else { return }
        let elapsed = voiceNotes.elapsed
        if elapsed >= XCLoomDevOverlayMetrics.maxVoiceNoteSeconds {
            finishVoiceRecording()
            return
        }
        circleView?.showVoiceState(.recording(elapsed))
    }

    /// Stops a running recording and keeps it attached to the pin.
    func finishVoiceRecording() {
        stopRecordingTimer()
        guard voiceNotes.isRecording else { return }
        _ = try? voiceNotes.transition(to: .recorded)
        circleView?.showVoiceState(.recorded(voiceNotes.elapsed))
    }
    #endif

    func stopRecordingTimer() {
        recordingTimer?.invalidate()
        recordingTimer = nil
    }

    /// Stops and deletes any voice memo and restores the audio session.
    func discardVoiceNote() {
        stopRecordingTimer()
        #if canImport(AVFoundation)
        _ = try? voiceNotes.transition(to: .discarded)
        #endif
    }

    /// The app left the foreground mid-recording: stop, restore the session, keep the memo.
    private func appDidEnterBackground() {
        dismissTracePill(animated: false)
        #if canImport(AVFoundation)
        if voiceNotes.isRecording {
            finishVoiceRecording()
        }
        #endif
    }

    func sendPin(normalizedRect: XCLoomNormalizedRect, note: String?) {
        guard pinQueue.isEmpty else {
            sendPinQueue(current: (normalizedRect, note))
            return
        }
        stopRecordingTimer()
        #if canImport(AVFoundation)
        // Hands the bytes over and deletes the temp file whether or not the push succeeds.
        let audio = (try? voiceNotes.transition(to: .sent)) ?? nil
        #else
        let audio: Data? = nil
        #endif
        circleView?.setSending(true)
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            let result = await self.submitVoicePin(
                normalizedRect: normalizedRect,
                audioData: audio,
                note: note,
                route: self.currentPinRoute()
            )
            let delivery = Self.describeDelivery(
                (result.pushedOnline, result.outboxPath),
                online: "Pin Sent",
                queued: "Queued Offline",
                failed: "Pin Not Saved"
            )
            UINotificationFeedbackGenerator().notificationOccurred(delivery.tone == .failure ? .error : .success)
            self.showToast(delivery.title, detail: delivery.detail, tone: delivery.tone)
        }
    }

    public static func computeNormalizedRect(points: [CGPoint], viewportBounds: CGRect) -> XCLoomNormalizedRect? {
        guard !points.isEmpty, viewportBounds.width > 0, viewportBounds.height > 0 else {
            return nil
        }
        var minX = CGFloat.greatestFiniteMagnitude
        var minY = CGFloat.greatestFiniteMagnitude
        var maxX = -CGFloat.greatestFiniteMagnitude
        var maxY = -CGFloat.greatestFiniteMagnitude
        for p in points {
            minX = min(minX, p.x)
            minY = min(minY, p.y)
            maxX = max(maxX, p.x)
            maxY = max(maxY, p.y)
        }
        let nx = Double((minX - viewportBounds.minX) / viewportBounds.width)
        let ny = Double((minY - viewportBounds.minY) / viewportBounds.height)
        let nw = Double(max(4.0, maxX - minX) / viewportBounds.width)
        let nh = Double(max(4.0, maxY - minY) / viewportBounds.height)
        return XCLoomNormalizedRect(x: nx, y: ny, width: nw, height: nh)
    }

    /// What a circle on `appWindow` points at: every view and accessibility element under it
    /// (UIKit views and the elements SwiftUI hosting views expose), ranked by
    /// `XCLoomPinHitResolver`. Walks at most `hitWalkMaxNodes` nodes, `hitWalkMaxDepth` deep.
    /// Text is read from accessibility labels and values, never from a field's `text`. A text
    /// input (`hidesText`: anything editable, or a secure or secret-typed field) gives only its
    /// label or placeholder, nothing under it is walked, and no element overlapping it keeps a
    /// value (`withoutSecretValues`): SwiftUI reports a field's text on a separate element and
    /// does not pass `.textContentType` to its field, so a SwiftUI one-time-code field is only
    /// recognisable as a text input.
    static func resolveHitContext(
        normalizedRect: XCLoomNormalizedRect,
        in appWindow: UIWindow,
        route: String
    ) -> XCLoomPinHitContext {
        let wb = appWindow.bounds
        guard xcIsFiniteRect(wb), wb.width > 0, wb.height > 0 else { return XCLoomPinHitContext(elements: [], route: route) }
        guard normalizedRect.x.isFinite, normalizedRect.y.isFinite,
              normalizedRect.width.isFinite, normalizedRect.height.isFinite else {
            return XCLoomPinHitContext(elements: [], route: route)
        }
        let target = CGRect(x: normalizedRect.x, y: normalizedRect.y, width: normalizedRect.width, height: normalizedRect.height)
        let targetInWindow = CGRect(
            x: wb.minX + target.minX * wb.width,
            y: wb.minY + target.minY * wb.height,
            width: target.width * wb.width,
            height: target.height * wb.height
        )
        let screenSpace = appWindow.screen.coordinateSpace
        var found: [XCLoomPinHitElement] = []
        var visited = 0
        var seenAxIds = Set<ObjectIdentifier>()
        var secretFrames = Self.textInputFrames(in: appWindow).map(\.frame)
        func normalized(_ f: CGRect) -> CGRect {
            guard xcIsFiniteRect(f) else { return .zero }
            let n = CGRect(x: (f.minX - wb.minX) / wb.width, y: (f.minY - wb.minY) / wb.height,
                           width: f.width / wb.width, height: f.height / wb.height)
            return xcFiniteRect(n)
        }

        // Records `obj` when it touches the circle; returns the source tag its children inherit.
        func record(
            _ obj: NSObject,
            frame: CGRect,
            depth: Int,
            inherited: XCLoomResolvedSourceTag?,
            hidesText: Bool
        ) -> XCLoomResolvedSourceTag? {
            let rawIdent = XCLoomHotAgent.extractAccessibilityIdentifier(obj)
            let ident: String? = rawIdent.isEmpty ? nil : rawIdent
            let tag = XCLoomResolvedSourceTag.parse(fromIdentifier: ident) ?? inherited
            guard xcIsFiniteRect(frame), frame.width > 0, frame.height > 0, frame.intersects(targetInWindow) else { return tag }
            var label = obj.accessibilityLabel
            if label?.isEmpty ?? true {
                if let l = obj as? UILabel {
                    label = l.text
                } else if let b = obj as? UIButton {
                    label = b.currentTitle
                } else if let f = obj as? UITextField {
                    label = f.placeholder
                }
            }
            let value = hidesText ? nil : obj.accessibilityValue
            let viewType = tag?.viewType ?? (obj is UIView ? String(describing: type(of: obj)) : nil)
            let element = XCLoomPinHitElement(
                label: label,
                identifier: ident,
                value: value,
                traits: Self.hitTraitNames(obj.accessibilityTraits),
                frame: normalized(frame),
                viewType: viewType,
                sourceTag: tag.map { "\($0.file):\($0.line)" },
                depth: depth
            )
            if element.label != nil || element.identifier != nil || element.value != nil || element.sourceTag != nil {
                found.append(element)
            }
            return tag
        }

        // Accessibility children that are not views (SwiftUI exposes its Text, Button, Label and
        // list rows this way); views are walked by `walkView`.
        func walkAccessibility(_ obj: NSObject, depth: Int, tag: XCLoomResolvedSourceTag?) {
            guard depth <= Self.hitWalkMaxDepth, visited < Self.hitWalkMaxNodes else { return }
            func visit(_ child: Any) {
                guard let element = child as? NSObject, !(element is UIView) else { return }
                guard seenAxIds.insert(ObjectIdentifier(element)).inserted else { return }
                let hides = Self.hidesText(element)
                let rawAxFrame = element.accessibilityFrame
                let frame: CGRect = xcIsFiniteRect(rawAxFrame)
                    ? xcFiniteRect(appWindow.convert(rawAxFrame, from: screenSpace))
                    : .zero
                if hides && frame.width > 0 && frame.height > 0 { secretFrames.append(frame) }
                let childTag = record(element, frame: frame, depth: depth, inherited: tag, hidesText: hides)
                if !hides {
                    walkAccessibility(element, depth: depth + 1, tag: childTag)
                }
            }
            if let listed = obj.accessibilityElements, !listed.isEmpty {
                let cap = min(listed.count, Self.hitWalkMaxAxChildren)
                for index in 0..<cap {
                    guard visited < Self.hitWalkMaxNodes else { return }
                    visited += 1
                    visit(listed[index])
                }
                return
            }
            let count = obj.accessibilityElementCount()
            guard count > 0, count != NSNotFound else { return }
            let cap = min(count, Self.hitWalkMaxAxChildren)
            // One child at a time, counting every iteration before filtering nil/UIView so a
            // virtualized container cannot spin until watchdog kill.
            for index in 0..<cap {
                guard visited < Self.hitWalkMaxNodes else { return }
                visited += 1
                if let child = obj.accessibilityElement(at: index) {
                    visit(child)
                }
            }
        }

        func walkView(_ v: UIView, depth: Int, tag: XCLoomResolvedSourceTag?) {
            guard depth <= Self.hitWalkMaxDepth, visited < Self.hitWalkMaxNodes,
                  !v.isHidden, v.alpha > 0.001 else { return }
            visited += 1
            let hides = Self.hidesText(v)
            let frame = xcFiniteRect(appWindow.convert(v.bounds, from: v))
            let ownTag = record(v, frame: frame, depth: depth, inherited: tag, hidesText: hides)
            // A text input's field editor, text view and accessibility children hold its text.
            if hides { return }
            if XCLoomHotAgent.isSwiftUIHostingViewClass(type(of: v)),
               (v.accessibilityElements?.isEmpty ?? true),
               v.accessibilityElementCount() <= 0 {
                XCLoomHotAgent.enableSwiftUIAccessibilityIfNeeded(v)
            }
            walkAccessibility(v, depth: depth + 1, tag: ownTag)
            for sub in v.subviews {
                walkView(sub, depth: depth + 1, tag: ownTag)
            }
        }
        walkView(appWindow, depth: 0, tag: nil)
        let safe = XCLoomPinHitResolver.withoutSecretValues(found, secretFrames: secretFrames.map(normalized))
        return XCLoomPinHitContext(elements: XCLoomPinHitResolver.rank(safe, targetRect: target), route: route)
    }

    /// A secure text entry, or a text input whose content type is a secret (password, one-time
    /// code, card number).
    static func isSensitiveInput(_ obj: NSObject) -> Bool {
        let secure: Bool
        let contentType: UITextContentType?
        if let field = obj as? UITextField {
            (secure, contentType) = (field.isSecureTextEntry, field.textContentType)
        } else if let view = obj as? UITextView {
            (secure, contentType) = (view.isSecureTextEntry, view.textContentType)
        } else if let input = obj as? UITextInputTraits {
            (secure, contentType) = (input.isSecureTextEntry ?? false, input.textContentType ?? nil)
        } else {
            return false
        }
        return XCLoomPinHitElement.isSensitiveInput(secureTextEntry: secure, contentType: contentType?.rawValue)
    }

    /// Whether `obj`'s text stays on the device: an editable text input (`UITextField`, editable
    /// `UITextView`, any other `UITextInput`), or a secure or secret-typed field.
    static func hidesText(_ obj: NSObject) -> Bool {
        if obj is UITextField { return true }
        if let view = obj as? UITextView { return view.isEditable || isSensitiveInput(view) }
        return obj is UITextInput || isSensitiveInput(obj)
    }

    /// Frames, in `appWindow`'s coordinates, of the text inputs (`hidesText`) among its views, and
    /// whether each holds text. Elements over them lose their values in pins, and pin screenshots
    /// cover those that hold text.
    static func textInputFrames(in appWindow: UIWindow) -> [(frame: CGRect, holdsText: Bool)] {
        var frames: [(frame: CGRect, holdsText: Bool)] = []
        var visited = 0
        func walk(_ v: UIView, depth: Int) {
            guard depth <= hitWalkMaxDepth, visited < hitWalkMaxNodes,
                  !v.isHidden, v.alpha > 0.001 else { return }
            visited += 1
            if hidesText(v) {
                let frame = appWindow.convert(v.bounds, from: v)
                if xcIsFiniteRect(frame), frame.width > 0, frame.height > 0 {
                    frames.append((frame, (v as? UIKeyInput)?.hasText ?? true))
                }
                return
            }
            for sub in v.subviews {
                walk(sub, depth: depth + 1)
            }
        }
        walk(appWindow, depth: 0)
        return frames
    }

    static let hitWalkMaxDepth = 32
    static let hitWalkMaxNodes = 1500
    static let hitWalkMaxAxChildren = 200

    static func hitTraitNames(_ traits: UIAccessibilityTraits) -> [String] {
        let table: [(UIAccessibilityTraits, String)] = [
            (.button, "button"), (.header, "header"), (.selected, "selected"),
            (.staticText, "staticText"), (.link, "link"), (.image, "image"),
            (.adjustable, "adjustable"), (.searchField, "searchField"), (.tabBar, "tabBar"),
            (.notEnabled, "notEnabled")
        ]
        return table.compactMap { traits.contains($0.0) ? $0.1 : nil }
    }

    #if canImport(AVFoundation)
    /// Starts a new voice memo (stopping and deleting any earlier one) and returns its file URL.
    public func startVoiceNoteRecording() throws -> URL {
        stopRecordingTimer()
        try voiceNotes.transition(to: .recording)
        guard case .recording(let url) = voiceNotes.phase else {
            throw NSError(domain: "XCLoomVoicePin", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Microphone failed to start"
            ])
        }
        return url
    }

    /// Stops the voice memo and returns its bytes; the temp file is deleted.
    public func stopVoiceNoteRecording() -> Data? {
        stopRecordingTimer()
        return (try? voiceNotes.transition(to: .sent)) ?? nil
    }
    #endif

    /// Package and push a `voice_pin` annotation with resolved `#fileID:#line` source metadata
    /// and `agent_session_id` (falling back to `Library/XCLoomBranches/outbox/` when offline).
    /// `audioData` and `note` are both optional: a pin may carry a voice memo, a typed note, or
    /// only the circled region.
    @discardableResult
    public func submitVoicePin(
        normalizedRect: XCLoomNormalizedRect,
        audioData: Data?,
        audioMime: String = "audio/mp4",
        note: String? = nil,
        route: String = "/",
        transcriptHint: String? = nil,
        explicitAppWindow: UIWindow? = nil
    ) async -> (payload: [String: Any], pushedOnline: Bool, outboxPath: String?) {
        let draft = makePinDraft(
            normalizedRect: normalizedRect,
            note: note ?? "",
            audio: audioData,
            audioMime: audioMime,
            route: route,
            explicitAppWindow: explicitAppWindow
        )
        let pinId = draft.id
        let shot = composePinShots(for: [draft]).first
        clearPinSnapshots()
        let payload = XCLoomDevPinPayload.single(
            draft,
            branchCommit: Self.pinBranchCommit(),
            agentSessionId: XCLoomHotAgent.shared.currentAgentSessionId,
            transcriptHint: transcriptHint ?? "",
            shot: shot
        )

        dismissInteractiveOverlay()
        let delivery = await XCLoomHotAgent.shared.pushOrQueueDeviceArtifact(
            payload: payload,
            outboxPrefix: "voice_pin_\(pinId)"
        )
        return (payload, delivery.pushedOnline, delivery.outboxPath)
    }
}
#endif
