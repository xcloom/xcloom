// MARK: - .dev circle-and-voice pin: drawing scrim and note composer
//
// Concatenated after hot_agent_dev_sheets.swift inside `#if DEBUG`.

#if canImport(UIKit) && !os(watchOS)
/// `.circleVoicePin`: a light scrim the user draws on. When the finger lifts, the drawn region is
/// frozen and a composer slides up above the keyboard (or cleanly above the target if the keyboard
/// would push the composer over it).
@MainActor
final class XCLoomDevCirclePinView: UIView, UIGestureRecognizerDelegate {
    enum MicrophoneProblem: Equatable {
        case denied
        case missingUsageDescription
        case unavailable
        case failed(String)
    }

    enum VoiceState: Equatable {
        case none
        case recording(TimeInterval)
        case recorded(TimeInterval)
        case problem(MicrophoneProblem)
    }

    private weak var owner: XCLoomDevEdgeHandleController?
    private let strokeLayer = CAShapeLayer()
    private let boxLayer = CAShapeLayer()
    private let instructionWrap = UIView()
    private let instructionPill = XCLoomDevMaterial.elevatedSurfaceView(cornerRadius: 22)
    private let instructionLabel = XCLoomDevType.label(.subheadline, weight: .medium)
    private let instructionCancel: UIButton
    private let queueRow = UIStackView()
    private let browseButton = UIButton(type: .system)
    private let sendAllButton = UIButton(type: .system)
    /// Dashed outlines of the comments queued on this page, under their numbered markers.
    private let queuedLayer = CAShapeLayer()
    private var markers: [XCLoomDevPinMarker] = []
    /// The number of the comment being written, on its box, once others are queued: the number it
    /// will carry in the batch. Not interactive; the queued markers are.
    private let currentMarker = UIButton()
    /// The page this canvas was opened on (markers of other pages stay hidden).
    private var route = "/"
    private let composer = XCLoomDevPinComposerView()
    private var composerBottomConstraint: NSLayoutConstraint?
    private var composerAboveSelectionConstraint: NSLayoutConstraint?
    private let drawGesture = UIPanGestureRecognizer()
    private var points: [CGPoint] = []
    private var normalizedRect: XCLoomNormalizedRect?
    private var composerVisible = false
    /// A send is under way: the canvas takes no new circle until it ends.
    private var isSending = false
    /// The stroke in progress began over the open composer: it is only a preview until it ends.
    private var strokeOverComposer = false
    private var keyboardHeight: CGFloat = 0
    /// Instructions and composer: on a foldable, the side of the fold holding the selection (or,
    /// before one exists, the handle).
    private lazy var capsuleGuide = XCLoomDevCapsuleGuide(in: self)

    init(owner: XCLoomDevEdgeHandleController) {
        self.owner = owner
        var cancel = UIButton.Configuration.plain()
        cancel.title = "Cancel"
        cancel.baseForegroundColor = .tintColor
        cancel.contentInsets = NSDirectionalEdgeInsets(top: 6, leading: 10, bottom: 6, trailing: 6)
        cancel.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = XCLoomDevType.font(.subheadline, weight: .semibold)
            return out
        }
        instructionCancel = UIButton(configuration: cancel)
        super.init(frame: .zero)
        backgroundColor = UIColor.black.withAlphaComponent(0.10)
        accessibilityViewIsModal = true
        accessibilityIdentifier = "xcloom.dev.pin"

        let accent = XCLoomDevOverlayMetrics.lassoAccent
        strokeLayer.strokeColor = accent.cgColor
        strokeLayer.fillColor = UIColor.clear.cgColor
        strokeLayer.lineWidth = 4
        strokeLayer.lineCap = .round
        strokeLayer.lineJoin = .round
        boxLayer.strokeColor = accent.cgColor
        boxLayer.fillColor = accent.withAlphaComponent(0.10).cgColor
        boxLayer.lineWidth = 2.5
        queuedLayer.strokeColor = accent.withAlphaComponent(0.85).cgColor
        queuedLayer.fillColor = accent.withAlphaComponent(0.06).cgColor
        queuedLayer.lineWidth = 2
        queuedLayer.lineDashPattern = [6, 4]
        layer.addSublayer(queuedLayer)
        layer.addSublayer(boxLayer)
        layer.addSublayer(strokeLayer)

        configureInstruction()
        configureComposer()

        drawGesture.addTarget(self, action: #selector(onDraw(_:)))
        drawGesture.maximumNumberOfTouches = 1
        drawGesture.delegate = self
        addGestureRecognizer(drawGesture)
        let tap = UITapGestureRecognizer(target: self, action: #selector(onBackgroundTap))
        tap.cancelsTouchesInView = false
        tap.delegate = self
        addGestureRecognizer(tap)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func willMove(toWindow newWindow: UIWindow?) {
        super.willMove(toWindow: newWindow)
        let center = NotificationCenter.default
        center.removeObserver(self, name: UIResponder.keyboardWillChangeFrameNotification, object: nil)
        center.removeObserver(self, name: UIResponder.keyboardWillHideNotification, object: nil)
        if newWindow != nil {
            center.addObserver(
                self,
                selector: #selector(onKeyboardWillChangeFrame(_:)),
                name: UIResponder.keyboardWillChangeFrameNotification,
                object: nil
            )
            center.addObserver(
                self,
                selector: #selector(onKeyboardWillHide(_:)),
                name: UIResponder.keyboardWillHideNotification,
                object: nil
            )
        }
    }

    override func layoutSubviews() {
        updateCapsuleGuide()
        // Before the pass, so the row's axis is laid out in it; fitting never re-enters placement.
        composer.fitToolRow(cardWidth: composerWidth(in: capsuleGuide.region))
        super.layoutSubviews()
        if instructionWrap.bounds.height > 0 {
            let radius = min(instructionWrap.bounds.height / 2, 24)
            instructionPill.cornerRadius = radius
            instructionWrap.layer.shadowPath = UIBezierPath(
                roundedRect: instructionWrap.bounds,
                cornerRadius: radius
            ).cgPath
        }
        if let rect = currentSelectionRect(), xcIsFiniteRect(rect), rect.width > 0, rect.height > 0 {
            boxLayer.frame = bounds
            boxLayer.path = UIBezierPath(roundedRect: rect, cornerRadius: 12).cgPath
        } else {
            boxLayer.path = nil
        }
        updateBoxLayerMask()
        layoutMarkers()
        layoutCurrentMarker()
    }

    /// The composer's width in its pane: the pane less 12 pt a side, between 240 and 600 pt.
    private func composerWidth(in pane: CGRect) -> CGFloat {
        min(600, max(240, pane.width - 24))
    }

    private func configureInstruction() {
        instructionWrap.translatesAutoresizingMaskIntoConstraints = false
        XCLoomDevMaterial.applyFloatingShadow(to: instructionWrap.layer, opacity: 0.14, radius: 14, y: 5)
        instructionWrap.addSubview(instructionPill)
        NSLayoutConstraint.activate([
            instructionPill.topAnchor.constraint(equalTo: instructionWrap.topAnchor),
            instructionPill.bottomAnchor.constraint(equalTo: instructionWrap.bottomAnchor),
            instructionPill.leadingAnchor.constraint(equalTo: instructionWrap.leadingAnchor),
            instructionPill.trailingAnchor.constraint(equalTo: instructionWrap.trailingAnchor)
        ])

        instructionLabel.text = "Circle an element"
        instructionLabel.accessibilityIdentifier = "xcloom.dev.pin.instruction"
        instructionCancel.accessibilityIdentifier = "xcloom.dev.pin.cancel_top"
        instructionCancel.setContentHuggingPriority(.required, for: .horizontal)
        instructionCancel.setContentCompressionResistancePriority(.required, for: .horizontal)
        instructionCancel.addTarget(self, action: #selector(onCancel), for: .touchUpInside)
        let icon = UIImageView(image: UIImage(systemName: "pencil.and.scribble"))
        icon.tintColor = XCLoomDevOverlayMetrics.lassoAccent
        icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .subheadline, scale: .medium)
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)
        icon.isAccessibilityElement = false
        let row = UIStackView(arrangedSubviews: [icon, XCLoomDevType.wrapped(instructionLabel), instructionCancel])
        row.axis = .horizontal
        row.alignment = .center
        row.spacing = 8

        // With comments queued: back to the app to circle on another page, or send them all.
        var browse = XCLoomDevButtonStyle.glass()
        browse.title = "Browse App"
        browse.image = UIImage(systemName: "hand.point.up.left")
        browse.imagePadding = 5
        browse.cornerStyle = .capsule
        browse.titleTextAttributesTransformer = XCLoomDevSheetStyle.buttonFont(.semibold)
        browseButton.configuration = browse
        browseButton.accessibilityIdentifier = "xcloom.dev.pin.browse"
        browseButton.accessibilityHint = "Keeps the queued comments and returns to the app; the pill by the handle brings them back"
        browseButton.addAction(UIAction { [weak self] _ in self?.owner?.browseAppWithQueuedPins() }, for: .touchUpInside)
        var sendAll = XCLoomDevButtonStyle.prominent()
        // The same arrow as the composer's Send.
        sendAll.image = UIImage(systemName: "arrow.up")
        sendAll.preferredSymbolConfigurationForImage = XCLoomDevType.symbol(.subheadline, weight: .semibold, maximumPointSize: 20)
        sendAll.imagePadding = 5
        sendAll.cornerStyle = .capsule
        sendAll.titleTextAttributesTransformer = XCLoomDevSheetStyle.buttonFont(.semibold)
        sendAllButton.configuration = sendAll
        sendAllButton.accessibilityIdentifier = "xcloom.dev.pin.send_all"
        sendAllButton.addAction(UIAction { [weak self] _ in self?.owner?.sendPinQueue(current: nil) }, for: .touchUpInside)
        for button in [browseButton, sendAllButton] {
            button.heightAnchor.constraint(greaterThanOrEqualToConstant: 44).isActive = true
            queueRow.addArrangedSubview(button)
        }
        queueRow.axis = .horizontal
        queueRow.distribution = .fillEqually
        queueRow.spacing = 8
        queueRow.isHidden = true
        let column = UIStackView(arrangedSubviews: [row, queueRow])
        column.axis = .vertical
        column.spacing = 8
        XCLoomDevMaterial.pin(column, in: instructionPill, insets: NSDirectionalEdgeInsets(top: 8, leading: 14, bottom: 8, trailing: 10))
        addSubview(instructionWrap)
        let guide = capsuleGuide.guide
        NSLayoutConstraint.activate([
            instructionWrap.topAnchor.constraint(equalTo: guide.topAnchor, constant: 8),
            instructionWrap.centerXAnchor.constraint(equalTo: guide.centerXAnchor),
            instructionWrap.widthAnchor.constraint(lessThanOrEqualTo: guide.widthAnchor, constant: -32),
            instructionWrap.widthAnchor.constraint(lessThanOrEqualToConstant: 560)
        ])
        instructionWrap.accessibilityCustomActions = [
            UIAccessibilityCustomAction(name: "Pin the Entire Screen") { [weak self] _ in
                guard let self = self else { return false }
                let b = self.bounds
                self.finish(with: [CGPoint(x: b.minX, y: b.minY), CGPoint(x: b.maxX, y: b.maxY)])
                return true
            }
        ]
    }

    private func configureComposer() {
        currentMarker.isHidden = true
        currentMarker.isUserInteractionEnabled = false
        currentMarker.accessibilityIdentifier = "xcloom.dev.pin.marker.current"
        currentMarker.accessibilityTraits = .staticText
        insertSubview(currentMarker, belowSubview: instructionWrap)
        composer.isHidden = true
        addSubview(composer)
        let guide = capsuleGuide.guide
        let fullWidth = composer.widthAnchor.constraint(equalTo: guide.widthAnchor, constant: -24)
        fullWidth.priority = .defaultHigh
        // Rest on the pane bottom, but never below the keyboard or the pane (the other pane of a
        // horizontal fold). The resting pull gives way to both caps.
        let bottomConstraint = composer.bottomAnchor.constraint(equalTo: guide.bottomAnchor, constant: -8)
        bottomConstraint.priority = UILayoutPriority(740)
        let aboveConstraint = composer.bottomAnchor.constraint(equalTo: topAnchor, constant: 0)
        aboveConstraint.isActive = false
        composerBottomConstraint = bottomConstraint
        composerAboveSelectionConstraint = aboveConstraint
        NSLayoutConstraint.activate([
            composer.centerXAnchor.constraint(equalTo: guide.centerXAnchor),
            composer.leadingAnchor.constraint(greaterThanOrEqualTo: guide.leadingAnchor, constant: 12),
            composer.trailingAnchor.constraint(lessThanOrEqualTo: guide.trailingAnchor, constant: -12),
            composer.widthAnchor.constraint(lessThanOrEqualToConstant: 600),
            fullWidth,
            bottomConstraint,
            composer.bottomAnchor.constraint(lessThanOrEqualTo: guide.bottomAnchor, constant: -8),
            composer.bottomAnchor.constraint(lessThanOrEqualTo: keyboardLayoutGuide.topAnchor, constant: -8),
            composer.topAnchor.constraint(greaterThanOrEqualTo: guide.topAnchor, constant: 8)
        ])
        composer.onClose = { [weak self] in self?.redraw() }
        composer.onMicrophone = { [weak self] in self?.owner?.toggleVoiceRecording() }
        composer.onRemoveVoiceNote = { [weak self] in self?.owner?.removePinVoiceNote() }
        composer.onLayoutChanged = { [weak self] in
            self?.updateComposerPlacement(animated: false, duration: 0, curve: .linear)
        }
        composer.onSend = { [weak self] in
            guard let self = self, let rect = self.normalizedRect else { return }
            self.endEditing(true)
            self.owner?.sendPin(normalizedRect: rect, note: self.composer.noteText)
        }
        composer.onAddAnother = { [weak self] in
            _ = self?.queueCurrentComment()
        }
    }

    /// Queues the comment being written (its note and memo; a recording is stopped and kept) and
    /// clears the canvas for the next circle. On a refusal (queue full, audio too large) the
    /// refusal is shown, the comment stays as it was, and this returns false.
    private func queueCurrentComment() -> Bool {
        guard let owner = owner, let rect = normalizedRect else { return false }
        endEditing(true)
        if let refusal = owner.addPinToQueue(normalizedRect: rect, note: composer.noteText) {
            owner.presentPinQueueRefusal(refusal)
            return false
        }
        // The memo went with the queued comment; the next one starts empty.
        composer.clearNote()
        composer.showVoiceState(.none)
        clearSelection()
        refreshQueue()
        return true
    }

    /// What a stroke does now (`XCLoomDevPinQueue.stroke`).
    private func strokeDecision() -> XCLoomDevPinQueue.Stroke {
        XCLoomDevPinQueue.stroke(
            composerShowing: composerVisible,
            hasDraft: composer.hasDraft,
            queued: owner?.pinQueue.count ?? XCLoomDevPinQueue.maxPins,
            sending: isSending
        )
    }

    /// A circle finished over the open composer. A comment with words or a voice memo joins the
    /// queue, so the new circle becomes the next number; an empty one is cleared and replaced.
    /// Returns false, with the comment untouched, when the rule says no or the queue refuses.
    private func startNextCircle() -> Bool {
        switch strokeDecision() {
        case .ignore, .circle:
            return false
        case .replace:
            endEditing(true)
            composer.clearNote()
            clearSelection()
            return true
        case .queueThenCircle:
            // The rule leaves room for the new circle; checked again so comment 13 never opens.
            return queueCurrentComment() && !(owner?.pinQueue.isFull ?? true)
        }
    }

    func appear() {
        route = owner?.currentPinRoute() ?? "/"
        refreshQueue()
        alpha = 0
        UIView.animate(withDuration: 0.2) {
            self.alpha = 1
        }
        UIAccessibility.post(notification: .screenChanged, argument: instructionLabel)
    }

    // MARK: Keyboard & non-occluding placement

    @objc private func onKeyboardWillChangeFrame(_ notification: Notification) {
        guard let info = notification.userInfo,
              let endRect = (info[UIResponder.keyboardFrameEndUserInfoKey] as? NSValue)?.cgRectValue else {
            return
        }
        let local = convert(endRect, from: nil)
        let overlap = max(0, bounds.maxY - local.minY)
        keyboardHeight = overlap > 80 ? overlap : 0
        let duration = (info[UIResponder.keyboardAnimationDurationUserInfoKey] as? TimeInterval) ?? 0.25
        let rawCurve = (info[UIResponder.keyboardAnimationCurveUserInfoKey] as? Int) ?? UIView.AnimationCurve.easeInOut.rawValue
        let curve = UIView.AnimationCurve(rawValue: rawCurve) ?? .easeInOut
        updateComposerPlacement(animated: true, duration: duration, curve: curve)
    }

    @objc private func onKeyboardWillHide(_ notification: Notification) {
        keyboardHeight = 0
        let info = notification.userInfo
        let duration = (info?[UIResponder.keyboardAnimationDurationUserInfoKey] as? TimeInterval) ?? 0.25
        let rawCurve = (info?[UIResponder.keyboardAnimationCurveUserInfoKey] as? Int) ?? UIView.AnimationCurve.easeInOut.rawValue
        let curve = UIView.AnimationCurve(rawValue: rawCurve) ?? .easeInOut
        updateComposerPlacement(animated: true, duration: duration, curve: curve)
    }

    private func currentSelectionRect() -> CGRect? {
        guard let rect = normalizedRect,
              xcIsFiniteRect(bounds), bounds.width > 0, bounds.height > 0,
              rect.x.isFinite, rect.y.isFinite, rect.width.isFinite, rect.height.isFinite else {
            return nil
        }
        let raw = CGRect(
            x: bounds.minX + CGFloat(rect.x) * bounds.width,
            y: bounds.minY + CGFloat(rect.y) * bounds.height,
            width: max(0, CGFloat(rect.width) * bounds.width),
            height: max(0, CGFloat(rect.height) * bounds.height)
        ).insetBy(dx: -6, dy: -6)
        let clip = (bounds.width > 8 && bounds.height > 8) ? bounds.insetBy(dx: 4, dy: 4) : bounds
        let clipped = raw.intersection(clip)
        guard xcIsFiniteRect(clipped), clipped.width > 0, clipped.height > 0 else {
            return nil
        }
        return clipped
    }

    private func updateComposerPlacement(animated: Bool, duration: TimeInterval, curve: UIView.AnimationCurve) {
        let keyboardVisible = keyboardHeight > 80
        composer.setKeyboardCompact(keyboardVisible)
        guard composerVisible else { return }

        // Measure and place inside the selection's pane: on a foldable that is one side of the
        // fold, which can be narrower and shorter than the screen.
        updateCapsuleGuide()
        let pane = capsuleGuide.region
        let targetWidth = composerWidth(in: pane)
        composer.fitToolRow(cardWidth: targetWidth)
        let composerH = composer.systemLayoutSizeFitting(
            CGSize(width: targetWidth, height: UIView.layoutFittingCompressedSize.height),
            withHorizontalFittingPriority: .required,
            verticalFittingPriority: .fittingSizeLevel
        ).height
        let placement = XCLoomDevComposerPlacement.resolve(
            pane: pane,
            keyboardTop: keyboardVisible ? bounds.height - keyboardHeight : nil,
            selection: currentSelectionRect(),
            composerHeight: composerH
        )
        let floatAboveSelection = placement.floatsAboveSelection
        let aboveBottomY = placement.bottomY

        let apply = { [self] in
            if floatAboveSelection {
                composerBottomConstraint?.isActive = false
                composerAboveSelectionConstraint?.constant = aboveBottomY
                composerAboveSelectionConstraint?.isActive = true
            } else {
                composerAboveSelectionConstraint?.isActive = false
                composerBottomConstraint?.isActive = true
            }
            layoutIfNeeded()
            updateBoxLayerMask()
        }

        if animated, !UIAccessibility.isReduceMotionEnabled, duration > 0 {
            let animator = UIViewPropertyAnimator(duration: duration, curve: curve, animations: apply)
            animator.startAnimation()
        } else {
            UIView.performWithoutAnimation(apply)
        }
    }

    /// Prevents red selection box strokes from poking awkwardly behind the composer card whenever
    /// a very large selection still intersects the composer.
    private func updateBoxLayerMask() {
        guard composerVisible,
              !composer.isHidden,
              xcIsFiniteRect(bounds), bounds.width > 0, bounds.height > 0,
              xcIsFiniteRect(composer.frame), composer.frame.width > 0, composer.frame.height > 0,
              let sel = currentSelectionRect(),
              sel.intersects(composer.frame) else {
            boxLayer.mask = nil
            return
        }
        let cutoutRect = composer.frame.insetBy(dx: -4, dy: -4)
        guard xcIsFiniteRect(cutoutRect), cutoutRect.width > 0, cutoutRect.height > 0 else {
            boxLayer.mask = nil
            return
        }
        let maskLayer = CAShapeLayer()
        maskLayer.frame = bounds
        maskLayer.fillRule = .evenOdd
        let path = UIBezierPath(rect: bounds)
        // Concentric with the card: its 26 pt corners plus the 4 pt margin.
        let cutout = UIBezierPath(roundedRect: cutoutRect, cornerRadius: 30)
        path.append(cutout)
        maskLayer.path = path.cgPath
        boxLayer.mask = maskLayer
    }

    // MARK: Drawing

    func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldReceive touch: UITouch) -> Bool {
        guard let touched = touch.view else { return true }
        // The instruction card only keeps touches on its buttons: a circle may start under it.
        let onInstructionButton = touched.isDescendant(of: instructionWrap)
            && (touched is UIControl || touched.superview is UIControl)
        if touched.isDescendant(of: composer) || onInstructionButton
            || markers.contains(where: { touched.isDescendant(of: $0) }) {
            return false
        }
        if gestureRecognizer === drawGesture {
            return strokeDecision() != .ignore
        }
        return true
    }

    @objc private func onBackgroundTap() {
        endEditing(true)
    }

    @objc private func onDraw(_ gr: UIPanGestureRecognizer) {
        let point = gr.location(in: self)
        switch gr.state {
        case .began:
            // Over the open composer the stroke is only drawn: the comment, its box and the card
            // stay until the stroke ends as a circle.
            strokeOverComposer = composerVisible
            points = [point]
            if !strokeOverComposer {
                // Step the instruction card aside so what is under it can be circled.
                XCLoomDevMotion.animate(springDuration: 0.2, animations: { [weak self] in
                    self?.instructionWrap.alpha = 0.12
                })
                boxLayer.path = nil
                boxLayer.mask = nil
            }
            strokeLayer.removeAnimation(forKey: "xcloom.strokeFade")
            strokeLayer.opacity = 1
            strokeLayer.path = Self.smoothPath(points).cgPath
        case .changed:
            if let last = points.last, hypot(point.x - last.x, point.y - last.y) < 1.5 {
                return
            }
            points.append(point)
            strokeLayer.path = Self.smoothPath(points).cgPath
        case .ended:
            points.append(point)
            let drawn = points
            guard strokeOverComposer else {
                finish(with: drawn)
                return
            }
            guard XCLoomDevPinQueue.isCircle(drawn), startNextCircle() else {
                dropStrokePreview()
                return
            }
            // Queuing or replacing cleared the canvas, the preview with it; the new circle takes
            // the stroke back for its fade.
            strokeLayer.removeAnimation(forKey: "xcloom.strokeFade")
            strokeLayer.opacity = 1
            strokeLayer.path = Self.smoothPath(drawn).cgPath
            finish(with: drawn)
        case .cancelled, .failed:
            dropStrokePreview()
            guard !composerVisible else { return }
            XCLoomDevMotion.animate(springDuration: 0.2, animations: { [weak self] in
                self?.instructionWrap.alpha = 1
            })
        default:
            break
        }
    }

    /// Removes the stroke being drawn and nothing else.
    private func dropStrokePreview() {
        points.removeAll()
        strokeLayer.path = nil
    }

    static func smoothPath(_ pts: [CGPoint]) -> UIBezierPath {
        let path = UIBezierPath()
        guard let first = pts.first else { return path }
        path.move(to: first)
        guard pts.count > 2 else {
            pts.dropFirst().forEach { path.addLine(to: $0) }
            return path
        }
        for i in 1..<(pts.count - 1) {
            let mid = CGPoint(x: (pts[i].x + pts[i + 1].x) / 2, y: (pts[i].y + pts[i + 1].y) / 2)
            path.addQuadCurve(to: mid, controlPoint: pts[i])
        }
        if let last = pts.last {
            path.addLine(to: last)
        }
        return path
    }

    private func finish(with drawn: [CGPoint]) {
        guard let owner = owner, let result = owner.lassoDidFinish(points: drawn, in: self) else {
            strokeLayer.path = nil
            if !composerVisible {
                instructionWrap.alpha = 1
            }
            return
        }
        normalizedRect = result.rect
        if let rect = currentSelectionRect(), xcIsFiniteRect(rect), rect.width > 0, rect.height > 0 {
            boxLayer.frame = bounds
            boxLayer.path = UIBezierPath(roundedRect: rect, cornerRadius: 12).cgPath
        } else {
            boxLayer.path = nil
        }
        // Fade the raw lasso stroke out once the snapped selection box locks in so there are never
        // two competing red outlines around the element.
        if UIAccessibility.isReduceMotionEnabled {
            strokeLayer.opacity = 0
            strokeLayer.path = nil
        } else {
            let fade = CABasicAnimation(keyPath: "opacity")
            fade.fromValue = strokeLayer.opacity
            fade.toValue = 0
            fade.duration = 0.2
            strokeLayer.add(fade, forKey: "xcloom.strokeFade")
            strokeLayer.opacity = 0
        }
        composer.setCircledElement(result.targetLabel)
        layoutCurrentMarker()
        showComposer()
    }

    private func updateCapsuleGuide() {
        let anchor: CGPoint
        if let rect = currentSelectionRect(), xcIsFiniteRect(rect) {
            anchor = CGPoint(x: rect.midX, y: rect.midY)
        } else if let handle = owner?.handleView, handle.window != nil {
            anchor = handle.convert(CGPoint(x: handle.bounds.midX, y: handle.bounds.midY), to: self)
        } else {
            anchor = CGPoint(x: bounds.maxX, y: bounds.midY)
        }
        capsuleGuide.update(anchor: anchor)
    }

    private func showComposer() {
        // An exit cut short by this circle may have left the card offset; place it from rest.
        composer.transform = .identity
        updateCapsuleGuide()
        composerVisible = true
        composer.isHidden = false
        updateComposerPlacement(animated: false, duration: 0, curve: .linear)
        XCLoomDevMotion.enter(
            composer,
            from: CGAffineTransform(translationX: 0, y: composer.bounds.height + 40),
            springDuration: 0.45,
            bounce: 0.12
        ) {
            self.instructionWrap.alpha = 0
        }
        UIAccessibility.post(notification: .screenChanged, argument: composer.firstAccessibilityElement)
    }

    /// The composer's ×: only the circle goes. The note and a voice memo stay for the next circle
    /// (a recording in progress is stopped and kept), and so does the queue.
    private func redraw() {
        #if canImport(AVFoundation)
        owner?.finishVoiceRecording()
        #endif
        clearSelection()
    }

    /// Back to drawing: the selection and composer go; the note, the memo and the queue stay.
    private func clearSelection() {
        endEditing(true)
        keyboardHeight = 0
        composer.setKeyboardCompact(false)
        normalizedRect = nil
        points.removeAll()
        strokeLayer.removeAnimation(forKey: "xcloom.strokeFade")
        strokeLayer.path = nil
        strokeLayer.opacity = 1
        boxLayer.path = nil
        boxLayer.mask = nil
        currentMarker.isHidden = true
        composerVisible = false
        composerAboveSelectionConstraint?.isActive = false
        composerBottomConstraint?.isActive = true
        XCLoomDevMotion.exit(
            composer,
            toward: CGAffineTransform(translationX: 0, y: composer.bounds.height + 40),
            alongside: { self.instructionWrap.alpha = 1 },
            completion: {
                // A circle drawn before the 0.25 s exit ends has shown the composer again; the
                // interrupted exit must not hide it (the canvas would be left blank and locked).
                guard !self.composerVisible else { return }
                self.composer.isHidden = true
                self.composer.transform = .identity
                self.composer.alpha = 1
            }
        )
        UIAccessibility.post(notification: .screenChanged, argument: instructionLabel)
    }

    @objc private func onCancel() {
        endEditing(true)
        owner?.cancelPin(writing: normalizedRect != nil)
    }

    // MARK: Queue

    /// Instruction, queue buttons, markers and the composer's send title from the owner's queue.
    func refreshQueue() {
        guard let queue = owner?.pinQueue else { return }
        instructionLabel.text = XCLoomDevPinQueue.instruction(queued: queue.count)
        queueRow.isHidden = queue.isEmpty
        var sendAll = sendAllButton.configuration
        sendAll?.title = XCLoomDevPinQueue.sendTitle(queued: queue.count, writing: false)
        sendAllButton.configuration = sendAll
        composer.setQueued(queue.count, canAdd: !queue.isFull)
        for marker in markers {
            marker.removeFromSuperview()
        }
        markers = queue.markers(on: route).map { mark in
            let marker = XCLoomDevPinMarker(number: mark.number, draftId: mark.id, note: mark.note)
            marker.addAction(UIAction { [weak self, weak marker] _ in
                guard let self = self, let marker = marker else { return }
                self.endEditing(true)
                self.owner?.presentPinDraftActions(id: marker.draftId, from: marker)
            }, for: .touchUpInside)
            insertSubview(marker, belowSubview: instructionWrap)
            return marker
        }
        // Above the queued markers: circling the same element again puts both on one corner.
        insertSubview(currentMarker, belowSubview: instructionWrap)
        layoutCurrentMarker()
        setNeedsLayout()
    }

    /// A marker's frame: centred on the top-left corner of its box, kept on screen.
    private func markerFrame(around rect: CGRect) -> CGRect {
        let size = XCLoomDevPinMarker.size
        let x = min(max(rect.minX - size / 2, bounds.minX + 4), bounds.maxX - size - 4)
        let y = min(max(rect.minY - size / 2, bounds.minY + 4), bounds.maxY - size - 4)
        return CGRect(x: x, y: y, width: size, height: size)
    }

    /// The comment being written gets number N + 1 on its box while N are queued, as in the
    /// batch screenshot; a comment sent alone has no number there, so it has none here either.
    private func layoutCurrentMarker() {
        let queued = owner?.pinQueue.count ?? 0
        guard queued > 0, let rect = currentSelectionRect() else {
            currentMarker.isHidden = true
            return
        }
        let number = queued + 1
        if currentMarker.isHidden || currentMarker.configuration?.title != "\(number)" {
            XCLoomDevPinMarker.style(currentMarker, number: number)
            currentMarker.accessibilityLabel = "Comment \(number), being written"
        }
        currentMarker.frame = markerFrame(around: rect)
        currentMarker.isHidden = false
    }

    /// Markers sit on the top-left corner of their region; the regions get dashed outlines.
    private func layoutMarkers() {
        guard let queue = owner?.pinQueue, xcIsFiniteRect(bounds), bounds.width > 0, bounds.height > 0 else { return }
        let path = UIBezierPath()
        let byId = Dictionary(queue.markers(on: route).map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for marker in markers {
            guard let mark = byId[marker.draftId], xcIsFiniteRect(mark.rect) else { continue }
            let rect = CGRect(
                x: bounds.minX + mark.rect.minX * bounds.width,
                y: bounds.minY + mark.rect.minY * bounds.height,
                width: max(0, mark.rect.width * bounds.width),
                height: max(0, mark.rect.height * bounds.height)
            ).insetBy(dx: -6, dy: -6)
            guard xcIsFiniteRect(rect), rect.width > 0, rect.height > 0 else { continue }
            path.append(UIBezierPath(roundedRect: rect, cornerRadius: 12))
            marker.frame = markerFrame(around: rect)
        }
        queuedLayer.frame = bounds
        queuedLayer.path = path.cgPath
    }

    func showVoiceState(_ state: VoiceState) {
        composer.showVoiceState(state)
    }

    func setSending(_ sending: Bool) {
        isSending = sending
        composer.setSending(sending)
    }

    /// Escape does what × does while the composer shows (back to circling), else leaves Circle & Pin.
    override func accessibilityPerformEscape() -> Bool {
        if composerVisible {
            redraw()
        } else {
            onCancel()
        }
        return true
    }
}

/// A fill whose corners are always half its height, whatever height layout gives it.
@MainActor
final class XCLoomDevCapsuleFillView: UIView {
    override func layoutSubviews() {
        super.layoutSubviews()
        layer.cornerRadius = bounds.height / 2
    }
}

/// Bottom composer of the circle pin, one glass card in two bands. The red box on the canvas shows
/// what was circled, so the card names nothing:
/// - the note, full width, with no box of its own;
/// - the tool row, 34 pt high: × (back to circling, keeping the note and voice memo) and
///   `plus.viewfinder` (queue it and circle another) on the left, the microphone and Send on the
///   right. The three secondary controls are bare 17 pt glyphs; Send is the only solid control.
///   While recording, the row's left part becomes the voice bar (■, the clock, discard); Send
///   stays at the row's end in every state and sends what was recorded so far. A finished memo is
///   a chip between the two bands.
/// Controls are drawn at 32-34 pt and answer touches within 44 pt (`XCLoomDevHitButton`).
/// The keyboard changes only the card's spacing, never its controls.
@MainActor
final class XCLoomDevPinComposerView: UIView, UITextViewDelegate {
    var onClose: (() -> Void)?
    var onSend: (() -> Void)?
    var onAddAnother: (() -> Void)?
    var onMicrophone: (() -> Void)?
    var onRemoveVoiceNote: (() -> Void)?
    var onLayoutChanged: (() -> Void)?

    private let material = XCLoomDevMaterial.elevatedSurfaceView(cornerRadius: 26)
    private let contentStack = UIStackView()
    private var stackTopConstraint: NSLayoutConstraint?
    private var stackBottomConstraint: NSLayoutConstraint?

    /// Space between the card's edge and its rows.
    private static let insets = NSDirectionalEdgeInsets(top: 10, leading: 14, bottom: 10, trailing: 12)
    /// Drawn sizes: the secondary glyph buttons, and Send and Stop.
    private static let iconSide: CGFloat = 34
    private static let solidSide: CGFloat = 32
    /// Send on its own row (narrow panes, long counts, accessibility sizes).
    private static let stackedSendHeight: CGFloat = 38

    private let closeButton = XCLoomDevHitButton(configuration: .plain())

    private let noteField = UIView()
    private let noteView = UITextView()
    private let notePlaceholder = XCLoomDevType.label(.body, color: .placeholderText)
    private var noteHeightConstraint: NSLayoutConstraint?

    private let voiceChipRow = UIStackView()
    private let voiceChipLabels = UIStackView()
    private let voiceChipDot = UIView()
    private let voiceChipTime = UILabel()
    private let removeVoiceButton = XCLoomDevHitButton(configuration: .plain())

    private let problemRow = UIStackView()
    private let problemLabel = XCLoomDevType.label(.footnote)
    private let settingsButton = XCLoomDevHitButton(configuration: .plain())

    private let toolRow = UIStackView()
    private let restingTools = UIStackView()
    private let recordingBar = UIStackView()
    private let addButton = XCLoomDevHitButton(configuration: .plain())
    private let micButton = XCLoomDevHitButton(configuration: .plain())
    private let stopButton = XCLoomDevHitButton(configuration: .filled())
    private let recordingDot = UIView()
    private let recordingTime = UILabel()
    private let discardRecordingButton = XCLoomDevHitButton(configuration: .plain())
    private let sendButton = XCLoomDevHitButton(configuration: .filled())
    private var sendSquare: NSLayoutConstraint?
    private var sendHeight: NSLayoutConstraint?

    private var queuedCount = 0
    private var isRecording = false
    private var isMicMuted = false
    private var hasVoiceNote = false
    private var isKeyboardCompact = false
    /// Last width the pane offered the card; see `fitToolRow(cardWidth:)`.
    private var offeredCardWidth: CGFloat = 0

    /// Glyphs and labels of the card's controls take `.label`, the strongest contrast the system has
    /// on glass, in light and dark; Send is the one solid control (`.label` fill).
    private static let glyphColor = UIColor.label

    /// "Recording" and "Voice note": opaque greys that keep 14 pt text at 4.5:1 or more on the
    /// glass, also where a bright or coloured page shows through it. `.secondaryLabel` is
    /// translucent and lands near 3.3:1 on the light card (60,60,67 at 60% over 238).
    private static let secondaryInk = UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 209 / 255, green: 209 / 255, blue: 214 / 255, alpha: 1)
            : UIColor(red: 79 / 255, green: 79 / 255, blue: 85 / 255, alpha: 1)
    }

    /// The Settings link: a deeper blue in light mode and a lighter one in dark, so the footnote
    /// text clears 4.5:1 on the card (5.7:1 on the light card, 6.8:1 on the dark one, measured on
    /// screenshots). iOS 26 system blue, even its increased-contrast variant, renders about 4.1:1
    /// on the light card.
    private static let linkColor = UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 90 / 255, green: 172 / 255, blue: 1, alpha: 1)
            : UIColor(red: 0, green: 88 / 255, blue: 208 / 255, alpha: 1)
    }

    var noteText: String? {
        let text = noteView.text ?? ""
        return text.isEmpty ? nil : text
    }

    /// The comment holds something worth keeping: words, a voice memo, or a recording under way.
    var hasDraft: Bool {
        !(noteView.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isRecording || hasVoiceNote
    }

    /// Where VoiceOver lands when the card appears.
    var firstAccessibilityElement: UIView {
        noteView
    }

    override init(frame: CGRect) {
        super.init(frame: frame)
        translatesAutoresizingMaskIntoConstraints = false
        accessibilityIdentifier = "xcloom.dev.pin.composer"
        XCLoomDevMaterial.applyFloatingShadow(to: layer, opacity: 0.16, radius: 24, y: 8)
        addSubview(material)
        NSLayoutConstraint.activate([
            material.topAnchor.constraint(equalTo: topAnchor),
            material.bottomAnchor.constraint(equalTo: bottomAnchor),
            material.leadingAnchor.constraint(equalTo: leadingAnchor),
            material.trailingAnchor.constraint(equalTo: trailingAnchor)
        ])

        configureNoteField()
        configureVoiceChip()
        configureProblemRow()
        configureToolRow()
        applySymbolSizes()

        contentStack.axis = .vertical
        contentStack.spacing = 6
        contentStack.translatesAutoresizingMaskIntoConstraints = false
        for sub in [noteField, voiceChipRow, problemRow, toolRow] {
            contentStack.addArrangedSubview(sub)
        }
        material.contentView.addSubview(contentStack)
        let content = material.contentView
        let top = contentStack.topAnchor.constraint(equalTo: content.topAnchor, constant: Self.insets.top)
        let bottom = contentStack.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -Self.insets.bottom)
        stackTopConstraint = top
        stackBottomConstraint = bottom
        NSLayoutConstraint.activate([
            top,
            bottom,
            contentStack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: Self.insets.leading),
            contentStack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -Self.insets.trailing)
        ])

        updateAxes()
        registerForTraitChanges([UITraitPreferredContentSizeCategory.self, UITraitUserInterfaceStyle.self]) {
            (view: XCLoomDevPinComposerView, _: UITraitCollection) in
            view.updateAxes()
            view.applySymbolSizes()
            if view.refitToolRow() {
                view.onLayoutChanged?()
            }
            view.updateNoteHeight()
        }
        setQueued(0, canAdd: true)
        showVoiceState(.none)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        updateNoteHeight()
    }

    /// Small controls answer within 44 pt even where their rows (stack views) end sooner; a touch
    /// on the note or on another control stays where UIKit put it.
    override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        let hit = super.hitTest(point, with: event)
        guard let hit, !(hit is UIControl), !hit.isDescendant(of: noteView) else { return hit }
        return XCLoomDevHitButton.target(in: self, at: point) ?? hit
    }

    /// Send shares the row with ×, the queue button and the microphone (or the voice bar) while
    /// they fit in `cardWidth`. When "Send all (N)" does not (a narrow phone, a long count, the
    /// accessibility sizes) it takes its own full-width row below them; a lone Send is a 32 pt
    /// circle and always fits. Measured from the controls' own sizes, so nothing is squeezed or
    /// truncated. `cardWidth` is the width the pane offers
    /// (`XCLoomDevCirclePinView.composerWidth(in:)`), not the card's laid-out width: stacking
    /// changes the card's minimum width, so deciding from its own bounds flips the row back and
    /// forth in an endless layout loop.
    /// Only sets the row's axis and Send's height; it never calls `onLayoutChanged`, so the
    /// layout pass and placement that call it are not re-entered.
    func fitToolRow(cardWidth: CGFloat) {
        offeredCardWidth = cardWidth
        refitToolRow()
    }

    /// Returns whether the row changed, for callers outside layout to re-place the card.
    @discardableResult
    private func refitToolRow() -> Bool {
        let available = offeredCardWidth - Self.insets.leading - Self.insets.trailing
        guard available > 0 else { return false }
        let fitting = UIView.layoutFittingCompressedSize
        let tools = isRecording ? recordingBar : restingTools
        let needed = tools.systemLayoutSizeFitting(fitting).width + toolRow.spacing
            + sendButton.systemLayoutSizeFitting(fitting).width
        let stacked = queuedCount > 0 && needed > available
        guard stacked != (toolRow.axis == .vertical) else { return false }
        toolRow.axis = stacked ? .vertical : .horizontal
        toolRow.alignment = stacked ? .fill : .center
        sendButton.setContentHuggingPriority(stacked ? .defaultLow : .required, for: .horizontal)
        sendHeight?.constant = stacked ? Self.stackedSendHeight : Self.solidSide
        return true
    }

    /// With the keyboard up the card only tightens its spacing; every control stays where it was.
    func setKeyboardCompact(_ compact: Bool) {
        guard compact != isKeyboardCompact else { return }
        isKeyboardCompact = compact
        stackTopConstraint?.constant = compact ? 8 : Self.insets.top
        stackBottomConstraint?.constant = compact ? -8 : -Self.insets.bottom
        contentStack.spacing = compact ? 4 : 6
    }

    /// A 14 pt-at-default-size font (no text style has that size) that follows Dynamic Type.
    private static func scaledFont(_ size: CGFloat, weight: UIFont.Weight, maximumPointSize: CGFloat) -> UIFont {
        UIFontMetrics(forTextStyle: .subheadline).scaledFont(
            for: .systemFont(ofSize: size, weight: weight),
            maximumPointSize: maximumPointSize
        )
    }

    /// A bare glyph: 17 pt at the default text size (capped at 22 pt), drawn in `.label`, dimmed
    /// while pressed.
    private static func glyph(_ symbol: String) -> UIButton.Configuration {
        var config = UIButton.Configuration.plain()
        config.image = UIImage(systemName: symbol)
        config.baseForegroundColor = glyphColor
        config.contentInsets = .zero
        config.preferredSymbolConfigurationForImage = XCLoomDevType.symbol(.body, weight: .regular, maximumPointSize: 22)
        return config
    }

    private static func stopConfiguration() -> UIButton.Configuration {
        var stop = UIButton.Configuration.filled()
        // Drawn in its own colour: the glass re-tints template glyphs for legibility.
        stop.image = UIImage(systemName: "stop.fill")?.withTintColor(.white, renderingMode: .alwaysOriginal)
        stop.cornerStyle = .capsule
        stop.contentInsets = .zero
        stop.baseBackgroundColor = .systemRed
        stop.baseForegroundColor = .white
        stop.preferredSymbolConfigurationForImage = XCLoomDevType.symbol(.caption1, weight: .bold, maximumPointSize: 16)
        return stop
    }

    /// The light × at the end of the voice-note chip.
    private static func chipRemoveConfiguration() -> UIButton.Configuration {
        var config = UIButton.Configuration.plain()
        config.image = UIImage(systemName: "xmark")
        config.baseForegroundColor = .secondaryLabel
        config.contentInsets = .zero
        config.preferredSymbolConfigurationForImage = XCLoomDevType.symbol(.caption1, weight: .semibold, maximumPointSize: 16)
        return config
    }

    private static func settingsConfiguration() -> UIButton.Configuration {
        var settings = UIButton.Configuration.plain()
        settings.title = "Settings"
        settings.baseForegroundColor = linkColor
        settings.contentInsets = NSDirectionalEdgeInsets(top: 2, leading: 6, bottom: 2, trailing: 0)
        settings.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = XCLoomDevType.font(.footnote, weight: .semibold)
            return out
        }
        return settings
    }

    /// Glyph sizes follow Dynamic Type up to their caps, and Send's colours follow light and dark;
    /// rebuilt when either changes.
    private func applySymbolSizes() {
        closeButton.configuration = Self.glyph("xmark")
        addButton.configuration = Self.glyph("plus.viewfinder")
        // A bin, not ×: × at the row's other end closes the whole comment, this only drops the
        // recording.
        discardRecordingButton.configuration = Self.glyph("trash")
        removeVoiceButton.configuration = Self.chipRemoveConfiguration()
        stopButton.configuration = Self.stopConfiguration()
        settingsButton.configuration = Self.settingsConfiguration()
        applyMicAppearance()
        applySendAppearance()
    }

    /// A square button of `side` points that keeps its size, so the row's flexible parts take the
    /// rest.
    private static func fix(_ button: UIButton, side: CGFloat) {
        button.translatesAutoresizingMaskIntoConstraints = false
        button.setContentHuggingPriority(.required, for: .horizontal)
        button.setContentCompressionResistancePriority(.required, for: .horizontal)
        NSLayoutConstraint.activate([
            button.widthAnchor.constraint(equalToConstant: side),
            button.heightAnchor.constraint(equalToConstant: side)
        ])
    }

    private func configureNoteField() {
        noteField.translatesAutoresizingMaskIntoConstraints = false
        noteView.translatesAutoresizingMaskIntoConstraints = false
        noteView.backgroundColor = .clear
        noteView.font = XCLoomDevType.font(.body)
        noteView.adjustsFontForContentSizeCategory = true
        noteView.textColor = .label
        noteView.returnKeyType = .done
        noteView.isScrollEnabled = false
        // 8 pt in from the row edge: the text starts in line with the × glyph below it.
        noteView.textContainerInset = UIEdgeInsets(top: 5, left: 8, bottom: 5, right: 8)
        noteView.textContainer.lineFragmentPadding = 0
        noteView.delegate = self
        noteView.accessibilityIdentifier = "xcloom.dev.pin.note"
        noteView.accessibilityLabel = "Note"

        notePlaceholder.text = "Add a note…"
        notePlaceholder.numberOfLines = 1
        notePlaceholder.isUserInteractionEnabled = false
        notePlaceholder.isAccessibilityElement = false

        noteField.addSubview(noteView)
        noteField.addSubview(notePlaceholder)
        let height = noteView.heightAnchor.constraint(equalToConstant: 31)
        height.priority = UILayoutPriority(999)
        noteHeightConstraint = height
        NSLayoutConstraint.activate([
            noteView.topAnchor.constraint(equalTo: noteField.topAnchor),
            noteView.bottomAnchor.constraint(equalTo: noteField.bottomAnchor),
            noteView.leadingAnchor.constraint(equalTo: noteField.leadingAnchor),
            noteView.trailingAnchor.constraint(equalTo: noteField.trailingAnchor),
            height,
            notePlaceholder.topAnchor.constraint(equalTo: noteField.topAnchor, constant: 5),
            notePlaceholder.leadingAnchor.constraint(equalTo: noteField.leadingAnchor, constant: 8),
            notePlaceholder.trailingAnchor.constraint(lessThanOrEqualTo: noteField.trailingAnchor, constant: -8)
        ])
    }

    /// A finished voice memo: `● 00:05 Voice note ×` in one 28 pt capsule. The × answers within
    /// 44 pt through `hitTest`.
    private func configureVoiceChip() {
        let chip = XCLoomDevCapsuleFillView()
        chip.backgroundColor = .tertiarySystemFill
        chip.translatesAutoresizingMaskIntoConstraints = false
        voiceChipDot.translatesAutoresizingMaskIntoConstraints = false
        voiceChipDot.backgroundColor = .systemGreen
        voiceChipDot.layer.cornerRadius = 3.5
        voiceChipTime.font = XCLoomDevType.font(.subheadline, weight: .semibold, monospacedDigits: true, maximumPointSize: 20)
        voiceChipTime.adjustsFontForContentSizeCategory = true
        voiceChipTime.textColor = .label
        voiceChipTime.accessibilityIdentifier = "xcloom.dev.pin.voice_time"
        let label = UILabel()
        label.font = Self.scaledFont(14, weight: .regular, maximumPointSize: 20)
        label.adjustsFontForContentSizeCategory = true
        label.textColor = Self.secondaryInk
        label.text = "Voice note"
        label.numberOfLines = 1
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        for view in [voiceChipDot, voiceChipTime, label] {
            voiceChipLabels.addArrangedSubview(view)
        }
        voiceChipLabels.spacing = 6
        voiceChipLabels.alignment = .center
        voiceChipLabels.isAccessibilityElement = true
        voiceChipLabels.accessibilityIdentifier = "xcloom.dev.pin.voice_note"
        removeVoiceButton.accessibilityLabel = "Delete Voice Note"
        removeVoiceButton.accessibilityIdentifier = "xcloom.dev.pin.voice_remove"
        removeVoiceButton.addAction(UIAction { [weak self] _ in self?.onRemoveVoiceNote?() }, for: .touchUpInside)
        Self.fix(removeVoiceButton, side: 22)
        let inner = UIStackView(arrangedSubviews: [voiceChipLabels, removeVoiceButton])
        inner.spacing = 4
        inner.alignment = .center
        inner.translatesAutoresizingMaskIntoConstraints = false
        chip.addSubview(inner)
        NSLayoutConstraint.activate([
            voiceChipDot.widthAnchor.constraint(equalToConstant: 7),
            voiceChipDot.heightAnchor.constraint(equalToConstant: 7),
            inner.leadingAnchor.constraint(equalTo: chip.leadingAnchor, constant: 10),
            inner.trailingAnchor.constraint(equalTo: chip.trailingAnchor, constant: -4),
            inner.centerYAnchor.constraint(equalTo: chip.centerYAnchor),
            chip.heightAnchor.constraint(greaterThanOrEqualToConstant: 28),
            chip.heightAnchor.constraint(greaterThanOrEqualTo: inner.heightAnchor, constant: 6)
        ])
        let spacer = UIView()
        spacer.setContentHuggingPriority(.init(50), for: .horizontal)
        for view in [chip, spacer] {
            voiceChipRow.addArrangedSubview(view)
        }
        voiceChipRow.axis = .horizontal
        voiceChipRow.alignment = .center
        voiceChipRow.spacing = 0
    }

    private func configureProblemRow() {
        let icon = UIImageView(image: UIImage(systemName: "mic.slash.fill"))
        icon.tintColor = .systemOrange
        icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .footnote)
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)
        icon.isAccessibilityElement = false
        problemLabel.accessibilityIdentifier = "xcloom.dev.pin.mic_problem"
        settingsButton.accessibilityLabel = "Open Settings"
        settingsButton.accessibilityIdentifier = "xcloom.dev.pin.settings"
        settingsButton.setContentHuggingPriority(.required, for: .horizontal)
        settingsButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        settingsButton.addAction(UIAction { _ in
            if let url = URL(string: UIApplication.openSettingsURLString) {
                UIApplication.shared.open(url)
            }
        }, for: .touchUpInside)
        for view in [icon, XCLoomDevType.wrapped(problemLabel), settingsButton] {
            problemRow.addArrangedSubview(view)
        }
        problemRow.axis = .horizontal
        problemRow.alignment = .center
        problemRow.spacing = 8
        problemRow.isLayoutMarginsRelativeArrangement = true
        problemRow.directionalLayoutMargins = NSDirectionalEdgeInsets(top: 0, leading: 8, bottom: 0, trailing: 0)
    }

    private func configureToolRow() {
        closeButton.accessibilityIdentifier = "xcloom.dev.pin.close"
        closeButton.accessibilityLabel = "Close"
        closeButton.accessibilityHint = "Clears this circle so you can circle again. Your note, voice note and queued comments stay."
        Self.fix(closeButton, side: Self.iconSide)
        closeButton.addAction(UIAction { [weak self] _ in self?.onClose?() }, for: .touchUpInside)

        addButton.accessibilityIdentifier = "xcloom.dev.pin.add_another"
        addButton.accessibilityLabel = "Add to Queue and Circle Another"
        Self.fix(addButton, side: Self.iconSide)
        addButton.addAction(UIAction { [weak self] _ in self?.onAddAnother?() }, for: .touchUpInside)

        micButton.accessibilityIdentifier = "xcloom.dev.pin.mic"
        Self.fix(micButton, side: Self.iconSide)
        micButton.addAction(UIAction { [weak self] _ in self?.onMicrophone?() }, for: .touchUpInside)

        // 12 pt between neighbours: centres 46 pt apart, so their 44 pt touch areas never overlap.
        let restingSpacer = UIView()
        restingSpacer.setContentHuggingPriority(.init(50), for: .horizontal)
        restingSpacer.setContentCompressionResistancePriority(.init(50), for: .horizontal)
        for view in [closeButton, addButton, restingSpacer, micButton] {
            restingTools.addArrangedSubview(view)
        }
        restingTools.axis = .horizontal
        restingTools.alignment = .center
        restingTools.spacing = 12

        // The voice bar: ■ stops (the memo stays), the pulsing dot and clock, × throws it away.
        stopButton.accessibilityIdentifier = "xcloom.dev.pin.voice_stop"
        stopButton.accessibilityLabel = "Stop Recording"
        Self.fix(stopButton, side: Self.solidSide)
        stopButton.addAction(UIAction { [weak self] _ in self?.onMicrophone?() }, for: .touchUpInside)
        recordingDot.translatesAutoresizingMaskIntoConstraints = false
        recordingDot.backgroundColor = .systemRed
        recordingDot.layer.cornerRadius = 3.5
        recordingTime.font = XCLoomDevType.font(.subheadline, weight: .semibold, monospacedDigits: true, maximumPointSize: 20)
        recordingTime.adjustsFontForContentSizeCategory = true
        recordingTime.textColor = .label
        recordingTime.accessibilityIdentifier = "xcloom.dev.pin.voice_time"
        recordingTime.setContentHuggingPriority(.required, for: .horizontal)
        let recordingLabel = UILabel()
        recordingLabel.font = Self.scaledFont(14, weight: .regular, maximumPointSize: 20)
        recordingLabel.adjustsFontForContentSizeCategory = true
        recordingLabel.textColor = Self.secondaryInk
        recordingLabel.text = "Recording"
        recordingLabel.numberOfLines = 1
        recordingLabel.isAccessibilityElement = false
        recordingLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        discardRecordingButton.accessibilityIdentifier = "xcloom.dev.pin.voice_discard"
        discardRecordingButton.accessibilityLabel = "Discard Recording"
        discardRecordingButton.accessibilityHint = "Deletes this recording. The note and the circle stay."
        Self.fix(discardRecordingButton, side: Self.iconSide)
        discardRecordingButton.addAction(UIAction { [weak self] _ in self?.onRemoveVoiceNote?() }, for: .touchUpInside)
        let recordingSpacer = UIView()
        recordingSpacer.setContentHuggingPriority(.init(50), for: .horizontal)
        recordingSpacer.setContentCompressionResistancePriority(.init(50), for: .horizontal)
        for view in [stopButton, recordingDot, recordingTime, recordingLabel, recordingSpacer, discardRecordingButton] {
            recordingBar.addArrangedSubview(view)
        }
        recordingBar.setCustomSpacing(12, after: stopButton)
        recordingBar.axis = .horizontal
        recordingBar.alignment = .center
        recordingBar.spacing = 7
        NSLayoutConstraint.activate([
            recordingDot.widthAnchor.constraint(equalToConstant: 7),
            recordingDot.heightAnchor.constraint(equalToConstant: 7)
        ])

        sendButton.accessibilityIdentifier = "xcloom.dev.pin.send"
        sendButton.translatesAutoresizingMaskIntoConstraints = false
        sendButton.setContentHuggingPriority(.required, for: .horizontal)
        sendButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        let square = sendButton.widthAnchor.constraint(equalTo: sendButton.heightAnchor)
        let height = sendButton.heightAnchor.constraint(equalToConstant: Self.solidSide)
        sendSquare = square
        sendHeight = height
        NSLayoutConstraint.activate([
            height,
            sendButton.widthAnchor.constraint(greaterThanOrEqualToConstant: Self.solidSide),
            square
        ])
        sendButton.addAction(UIAction { [weak self] _ in self?.onSend?() }, for: .touchUpInside)

        for view in [restingTools, recordingBar, sendButton] {
            toolRow.addArrangedSubview(view)
        }
        toolRow.axis = .horizontal
        toolRow.alignment = .center
        toolRow.spacing = 12
        toolRow.heightAnchor.constraint(greaterThanOrEqualToConstant: Self.iconSide).isActive = true
    }

    /// Send: a 32 pt solid circle with an arrow while this is the only comment, a 32 pt capsule
    /// naming the count once others wait (`Send all (3)`). `.label` on `.systemBackground` in both
    /// modes.
    private func applySendAppearance(sending: Bool = false) {
        let title = XCLoomDevPinQueue.sendTitle(queued: queuedCount, writing: true)
        // The arrow and title are drawn in a colour resolved here: in dark mode the glass re-tints
        // a template glyph to white for legibility, which would leave a blank white circle.
        let ink = UIColor.systemBackground.resolvedColor(with: traitCollection)
        var config = UIButton.Configuration.filled()
        config.cornerStyle = .capsule
        config.baseBackgroundColor = .label
        config.baseForegroundColor = ink
        config.image = UIImage(systemName: "arrow.up")?.withTintColor(ink, renderingMode: .alwaysOriginal)
        config.showsActivityIndicator = sending
        if queuedCount > 0 {
            config.title = title
            config.imagePadding = 4
            config.contentInsets = NSDirectionalEdgeInsets(top: 0, leading: 12, bottom: 0, trailing: 12)
            config.preferredSymbolConfigurationForImage = XCLoomDevType.symbol(.footnote, weight: .semibold, maximumPointSize: 18)
            let font = Self.scaledFont(14, weight: .semibold, maximumPointSize: 20)
            config.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
                var out = incoming
                out.font = font
                out.foregroundColor = ink
                return out
            }
        } else {
            config.contentInsets = .zero
            config.preferredSymbolConfigurationForImage = XCLoomDevType.symbol(.subheadline, weight: .semibold, maximumPointSize: 20)
        }
        sendButton.configuration = config
        sendSquare?.isActive = queuedCount == 0
        sendButton.accessibilityLabel = title
        sendButton.accessibilityHint = queuedCount == 0
            ? "Sends the circled region, note and voice memo to the agent"
            : "Sends this comment and the \(queuedCount) queued together"
    }

    private func updateNoteHeight() {
        let width = noteView.bounds.width
        guard width > 20 else { return }
        let lineHeight = noteView.font?.lineHeight ?? 21
        let padding = noteView.textContainerInset.top + noteView.textContainerInset.bottom
        let minH = ceil(lineHeight + padding)
        let maxH = ceil(lineHeight * 3 + padding)
        let fitting = ceil(noteView.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude)).height)
        let clamped = min(max(minH, fitting), maxH)
        let shouldScroll = fitting > maxH + 1
        if noteView.isScrollEnabled != shouldScroll {
            noteView.isScrollEnabled = shouldScroll
        }
        if let constraint = noteHeightConstraint, abs(constraint.constant - clamped) > 0.5 {
            constraint.constant = clamped
            onLayoutChanged?()
        }
    }

    private func updateAxes() {
        let large = XCLoomDevType.isAccessibilitySize(traitCollection)
        problemRow.axis = large ? .vertical : .horizontal
        problemRow.alignment = large ? .leading : .center
    }

    private func applyMicAppearance() {
        // A thin outline mic; the slash says it is off. Full contrast either way, because the
        // button still answers (it shows why again).
        micButton.configuration = Self.glyph(isMicMuted ? "mic.slash" : "mic")
        if isMicMuted {
            micButton.accessibilityLabel = "Microphone Unavailable"
        } else if hasVoiceNote {
            micButton.accessibilityLabel = "Record Voice Note Again"
        } else {
            micButton.accessibilityLabel = "Record Voice Note"
        }
    }

    /// Send's look and whether the queue button has room, from the number of comments queued.
    func setQueued(_ queued: Int, canAdd: Bool) {
        queuedCount = queued
        applySendAppearance()
        if refitToolRow() {
            onLayoutChanged?()
        }
        addButton.isEnabled = canAdd
        addButton.accessibilityHint = canAdd
            ? "Keeps this comment and clears the screen for the next one"
            : XCLoomDevPinQueue.Refusal.full.message
    }

    func clearNote() {
        noteView.text = ""
        textViewDidChange(noteView)
    }

    /// VoiceOver cannot see the red box, so the note says what it is about ("Note on Place Order").
    func setCircledElement(_ label: String) {
        noteView.accessibilityLabel = "Note on \(label.replacingOccurrences(of: ":", with: ", line "))"
    }

    func showVoiceState(_ state: XCLoomDevCirclePinView.VoiceState) {
        if case .recording = state {} else {
            recordingDot.layer.removeAnimation(forKey: "xcloom.pulse")
        }
        switch state {
        case .none:
            isRecording = false
            isMicMuted = false
            hasVoiceNote = false
            problemRow.isHidden = true
        case .recording(let seconds):
            if !UIAccessibility.isReduceMotionEnabled, recordingDot.layer.animation(forKey: "xcloom.pulse") == nil {
                let pulse = CABasicAnimation(keyPath: "opacity")
                pulse.fromValue = 1.0
                pulse.toValue = 0.25
                pulse.duration = 0.6
                pulse.autoreverses = true
                pulse.repeatCount = .infinity
                recordingDot.layer.add(pulse, forKey: "xcloom.pulse")
            }
            isRecording = true
            isMicMuted = false
            hasVoiceNote = false
            problemRow.isHidden = true
            recordingTime.text = Self.clock(seconds)
            recordingTime.accessibilityLabel = "Recording, \(Self.wholeSeconds(seconds)) seconds"
        case .recorded(let seconds):
            isRecording = false
            isMicMuted = false
            hasVoiceNote = true
            problemRow.isHidden = true
            voiceChipTime.text = Self.clock(seconds)
            voiceChipLabels.accessibilityLabel = "Voice note, \(Self.wholeSeconds(seconds)) seconds"
        case .problem(let problem):
            isRecording = false
            hasVoiceNote = false
            problemRow.isHidden = false
            switch problem {
            case .denied:
                isMicMuted = true
                problemLabel.text = "Microphone is off. Enable in Settings or type a note."
                settingsButton.isHidden = false
            case .missingUsageDescription:
                isMicMuted = true
                problemLabel.text = "Missing NSMicrophoneUsageDescription in Info.plist. Type a note instead."
                settingsButton.isHidden = true
            case .unavailable:
                isMicMuted = true
                problemLabel.text = "Microphone unavailable. Type a note instead."
                settingsButton.isHidden = true
            case .failed(let reason):
                isMicMuted = false
                problemLabel.text = "Could not record: \(reason)"
                settingsButton.isHidden = true
            }
            UIAccessibility.post(notification: .announcement, argument: problemLabel.text)
        }
        restingTools.isHidden = isRecording
        recordingBar.isHidden = !isRecording
        voiceChipRow.isHidden = !hasVoiceNote
        applyMicAppearance()
        refitToolRow()
        onLayoutChanged?()
    }

    static func wholeSeconds(_ seconds: TimeInterval) -> Int {
        XCLoomDevPinLimits.wholeSeconds(seconds)
    }

    static func clock(_ seconds: TimeInterval) -> String {
        let total = Self.wholeSeconds(seconds)
        return String(format: "%02d:%02d", total / 60, total % 60)
    }

    func setSending(_ sending: Bool) {
        applySendAppearance(sending: sending)
        for control in [
            sendButton, closeButton, micButton, addButton, stopButton, discardRecordingButton, removeVoiceButton, settingsButton
        ] as [UIControl] {
            control.isEnabled = !sending
        }
        noteView.isEditable = !sending
    }

    func textView(_ textView: UITextView, shouldChangeTextIn range: NSRange, replacementText text: String) -> Bool {
        if text == "\n" {
            textView.resignFirstResponder()
            return false
        }
        // The note stops at the length the Mac keeps; a paste is cut to fit.
        let current = textView.text ?? ""
        guard let swap = Range(range, in: current) else { return true }
        let next = current.replacingCharacters(in: swap, with: text)
        guard next.unicodeScalars.count > XCLoomDevPinLimits.noteScalars else { return true }
        textView.text = XCLoomDevPinLimits.clipScalars(next, maxScalars: XCLoomDevPinLimits.noteScalars)
        textViewDidChange(textView)
        return false
    }

    func textViewDidChange(_ textView: UITextView) {
        notePlaceholder.isHidden = !(textView.text?.isEmpty ?? true)
        updateNoteHeight()
    }
}
#endif
