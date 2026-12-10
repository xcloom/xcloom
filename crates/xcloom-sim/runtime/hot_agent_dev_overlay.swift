// MARK: - .dev overlay window, edge handle, toast and compare views
//
// Concatenated after hot_agent_dev_style.swift inside `#if DEBUG`.

#if canImport(UIKit) && !os(watchOS)
/// `.dev`-only overlay `UIWindow`. In `.passthrough` it accepts touches only on the docked handle
/// and never becomes key, so the app keeps every other touch, its keyboard focus, shake-to-undo and
/// status-bar scroll-to-top.
@MainActor
public final class XCLoomDevEdgeHandleWindow: UIWindow {
    weak var controller: XCLoomDevEdgeHandleController?

    public override var canBecomeKey: Bool {
        guard let ctrl = controller else { return false }
        return ctrl.interactionMode != .passthrough
    }

    public override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        if isHidden || alpha <= 0.01 {
            return nil
        }
        guard let ctrl = controller else {
            return nil
        }
        if ctrl.interactionMode == .passthrough {
            guard ctrl.handleAcceptsTouch(atWindowPoint: point) else {
                return nil
            }
            return super.hitTest(point, with: event)
        }
        let hit = super.hitTest(point, with: event)
        if let root = rootViewController?.view, hit === root {
            return nil
        }
        return hit
    }
}

/// Root of the overlay window. Status bar and orientation follow the app underneath.
@MainActor
final class XCLoomDevOverlayRootViewController: UIViewController {
    weak var controller: XCLoomDevEdgeHandleController?

    override func loadView() {
        let root = UIView()
        root.backgroundColor = .clear
        root.isOpaque = false
        view = root
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        controller?.overlayDidLayout()
    }

    override func viewSafeAreaInsetsDidChange() {
        super.viewSafeAreaInsetsDidChange()
        controller?.overlayDidLayout()
    }

    private var appRootViewController: UIViewController? {
        XCLoomHotAgent.resolveActiveWindowContext().window?.rootViewController
    }

    private var appStatusBarOwner: UIViewController? {
        var current = appRootViewController
        var seen = Set<ObjectIdentifier>()
        var depth = 0
        while let cur = current, depth < 64, seen.insert(ObjectIdentifier(cur)).inserted {
            depth += 1
            if let next = cur.presentedViewController, !next.isBeingDismissed {
                current = next
            } else {
                break
            }
        }
        seen.removeAll()
        depth = 0
        while let cur = current, depth < 64, seen.insert(ObjectIdentifier(cur)).inserted {
            depth += 1
            if let child = cur.childForStatusBarStyle {
                current = child
            } else {
                break
            }
        }
        return current
    }

    override var preferredStatusBarStyle: UIStatusBarStyle {
        appStatusBarOwner?.preferredStatusBarStyle ?? .default
    }

    override var prefersStatusBarHidden: Bool {
        appStatusBarOwner?.prefersStatusBarHidden ?? false
    }

    override var supportedInterfaceOrientations: UIInterfaceOrientationMask {
        appRootViewController?.supportedInterfaceOrientations ?? .all
    }
}

/// The idle handle: a 14 × 40 pt capsule with a 6 pt status dot, inside a 36 × 44 pt touch target.
/// Docked, the capsule floats `capsuleEdgeInset` off the screen edge. On iOS 26+ it is interactive
/// Liquid Glass that draws its own lit edge; before iOS 26 it is a chrome blur with a hairline,
/// and with Reduce Transparency on a solid fill with a hairline.
@MainActor
final class XCLoomDevEdgeHandleView: UIControl {
    weak var controller: XCLoomDevEdgeHandleController?
    private let materialView = UIVisualEffectView(effect: nil)
    private let solidFillView = UIView()
    private let statusDot = UIView()
    private let hairlineLayer = CAShapeLayer()
    private(set) var edge: XCLoomDevHandleEdge = .right
    private(set) var isFloating = false

    override init(frame: CGRect) {
        super.init(frame: frame)
        isAccessibilityElement = true
        accessibilityLabel = "XCLoom Dev Tools"
        accessibilityHint = "Double tap to switch branches or send feedback. Touch and hold to capture the last 15 seconds."
        accessibilityTraits = .button
        accessibilityIdentifier = "xcloom.dev.edge_pill"
        for view in [materialView, solidFillView] {
            view.isUserInteractionEnabled = false
            addSubview(view)
        }
        solidFillView.clipsToBounds = true
        solidFillView.backgroundColor = .secondarySystemBackground
        statusDot.isUserInteractionEnabled = false
        statusDot.layer.cornerRadius = XCLoomDevOverlayMetrics.statusDotSize / 2
        statusDot.backgroundColor = .systemGray
        // On top of the glass, not in its content view: the glass would tint it.
        addSubview(statusDot)
        hairlineLayer.fillColor = UIColor.clear.cgColor
        hairlineLayer.lineWidth = 0.5
        layer.addSublayer(hairlineLayer)
        applyMaterial()
        registerForTraitChanges([UITraitUserInterfaceStyle.self, UITraitAccessibilityContrast.self]) {
            (view: XCLoomDevEdgeHandleView, _: UITraitCollection) in
            view.refreshHairline()
            view.controller?.refreshSettledAlphaIfIdle()
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    func applyMaterial() {
        let effect = XCLoomDevMaterial.handleEffect()
        solidFillView.isHidden = effect != nil
        materialView.isHidden = effect == nil
        materialView.effect = effect
        // Glass casts its own shadow; it is clipped only for the blur.
        materialView.clipsToBounds = !XCLoomDevMaterial.usesGlass
        refreshHairline()
    }

    /// Glass has its own lit edge; the hairline outlines the blur and the solid fill, and glass
    /// only with Increase Contrast.
    private func refreshHairline() {
        let traits = traitCollection
        let highContrast = traits.accessibilityContrast == .high
        hairlineLayer.isHidden = XCLoomDevMaterial.usesGlass && !highContrast
        let strokeColor: UIColor
        if highContrast {
            strokeColor = .opaqueSeparator
        } else if traits.userInterfaceStyle == .dark {
            strokeColor = UIColor.white.withAlphaComponent(0.18)
        } else {
            strokeColor = UIColor.label.withAlphaComponent(0.14)
        }
        hairlineLayer.strokeColor = strokeColor.resolvedColor(with: traits).cgColor
    }

    func configure(edge: XCLoomDevHandleEdge, floating: Bool) {
        self.edge = edge
        isFloating = floating
        setNeedsLayout()
    }

    func setStatus(color: UIColor, accessibilityValue value: String) {
        statusDot.backgroundColor = color
        accessibilityValue = value
    }

    /// The visible capsule in this view's coordinates: centred when floating, else
    /// `capsuleEdgeInset` off the docked edge.
    static func capsuleFrame(in bounds: CGRect, edge: XCLoomDevHandleEdge, floating: Bool) -> CGRect {
        let m = XCLoomDevOverlayMetrics.self
        let width = min(m.capsuleWidth, bounds.width)
        let height = min(m.capsuleHeight, bounds.height)
        let x: CGFloat
        if floating {
            x = bounds.midX - width / 2
        } else if edge == .left {
            x = bounds.minX + m.capsuleEdgeInset
        } else {
            x = bounds.maxX - m.capsuleEdgeInset - width
        }
        return CGRect(x: x, y: bounds.midY - height / 2, width: width, height: height)
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        let m = XCLoomDevOverlayMetrics.self
        let capsule = Self.capsuleFrame(in: bounds, edge: edge, floating: isFloating)
        let radius = capsule.width / 2
        for view in [materialView, solidFillView] {
            view.frame = capsule
            view.layer.cornerRadius = radius
            view.layer.cornerCurve = .continuous
        }
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            materialView.cornerConfiguration = .capsule()
        }
        #endif
        hairlineLayer.frame = bounds
        let hairlineRect = capsule.insetBy(dx: 0.25, dy: 0.25)
        if xcIsFiniteRect(hairlineRect), hairlineRect.width > 0, hairlineRect.height > 0 {
            hairlineLayer.path = UIBezierPath(roundedRect: hairlineRect, cornerRadius: max(0, radius)).cgPath
        } else {
            hairlineLayer.path = nil
        }
        statusDot.frame = CGRect(
            x: capsule.midX - m.statusDotSize / 2,
            y: capsule.midY - m.statusDotSize / 2,
            width: m.statusDotSize,
            height: m.statusDotSize
        )
    }

    override func accessibilityActivate() -> Bool {
        controller?.presentSheet()
        return true
    }
}

/// Short confirmation shown under the status bar. It never takes touches.
@MainActor
final class XCLoomDevToastView: UIView {
    enum Tone {
        case success
        case info
        case failure
    }

    init(title: String, detail: String?, tone: Tone) {
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        isUserInteractionEnabled = false
        accessibilityIdentifier = "xcloom.dev.toast"
        let material = XCLoomDevMaterial.elevatedSurfaceView(cornerRadius: 22)
        addSubview(material)
        NSLayoutConstraint.activate([
            material.topAnchor.constraint(equalTo: topAnchor),
            material.bottomAnchor.constraint(equalTo: bottomAnchor),
            material.leadingAnchor.constraint(equalTo: leadingAnchor),
            material.trailingAnchor.constraint(equalTo: trailingAnchor)
        ])
        XCLoomDevMaterial.applyFloatingShadow(to: layer, opacity: 0.14, radius: 16, y: 6)

        let symbol: String
        let tint: UIColor
        switch tone {
        case .success:
            symbol = "checkmark.circle.fill"
            tint = .systemGreen
        case .info:
            symbol = "tray.and.arrow.down.fill"
            tint = .secondaryLabel
        case .failure:
            symbol = "exclamationmark.triangle.fill"
            tint = .systemOrange
        }
        let icon = UIImageView(image: UIImage(systemName: symbol))
        icon.tintColor = tint
        icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .headline)
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)

        let titleLabel = XCLoomDevType.label(.subheadline, weight: .semibold)
        titleLabel.text = title
        let texts = UIStackView(arrangedSubviews: [titleLabel])
        texts.axis = .vertical
        texts.spacing = 1
        if let detail = detail, !detail.isEmpty {
            let detailLabel = XCLoomDevType.label(.footnote, color: .secondaryLabel)
            detailLabel.text = detail
            texts.addArrangedSubview(detailLabel)
        }
        let row = UIStackView(arrangedSubviews: [icon, texts])
        row.axis = .horizontal
        row.alignment = .center
        row.spacing = 10
        XCLoomDevMaterial.pin(row, in: material, insets: NSDirectionalEdgeInsets(top: 11, leading: 16, bottom: 11, trailing: 18))
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }
}

/// Before/after compare over the live app. The before snapshot fills the screen at its own
/// coordinates and is clipped at the divider, so the left of the divider is the before version
/// and the right is the app itself, still rendering under this transparent view.
///
/// Interactive (hub Compare, VoiceOver): opens at half and half. A horizontal drag anywhere moves
/// the divider with the finger; the bar at the bottom jumps to Before, Split or After, and Done
/// closes it. Hold (`beginHoldToCompare`): the whole snapshot, no controls, until released.
@MainActor
final class XCLoomDevCompareView: UIView, UIGestureRecognizerDelegate {
    var onEnd: (() -> Void)?
    /// The handle's position; on a foldable the chips and the bar stay on its side of the fold.
    var foldAnchor: CGPoint? {
        didSet { setNeedsLayout() }
    }
    private(set) var curtain = XCLoomDevCompareCurtain()
    private(set) var interactive = false

    private lazy var capsuleGuide = XCLoomDevCapsuleGuide(in: self)
    private let beforeClip = UIView()
    private let imageView = UIImageView()
    private let divider = UIView()
    private let knob = XCLoomDevCompareKnob()
    private let knobSurface = XCLoomDevMaterial.elevatedSurfaceView(cornerRadius: 20, dark: true)
    private let beforeChip = XCLoomDevMaterial.elevatedSurfaceView(cornerRadius: 14, dark: true)
    private let beforeLabel = UILabel()
    private let afterChip = XCLoomDevMaterial.elevatedSurfaceView(cornerRadius: 14, dark: true)
    private let afterLabel = UILabel()
    private let controlBar = XCLoomDevMaterial.elevatedSurfaceView(cornerRadius: 26, dark: true)
    private var modeButtons: [XCLoomDevCompareCurtain.Mode: UIButton] = [:]
    private let doneButton = UIButton(type: .system)
    private let pan = UIPanGestureRecognizer()
    private let ticks = UISelectionFeedbackGenerator()
    private var dragStartRatio: CGFloat = 0.5
    /// The pan's translation when it was recognized, so the divider does not jump by the
    /// distance the finger moved before the pan began.
    private var dragStartTranslationX: CGFloat = 0

    static let knobHitSize: CGFloat = 48

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .clear
        isOpaque = false
        accessibilityIdentifier = "xcloom.dev.compare"

        beforeClip.clipsToBounds = true
        beforeClip.backgroundColor = .black
        beforeClip.isUserInteractionEnabled = false
        addSubview(beforeClip)
        imageView.clipsToBounds = true
        beforeClip.addSubview(imageView)

        divider.backgroundColor = .white
        divider.isUserInteractionEnabled = false
        divider.layer.shadowColor = UIColor.black.cgColor
        divider.layer.shadowOpacity = 0.45
        divider.layer.shadowRadius = 3
        divider.layer.shadowOffset = .zero
        addSubview(divider)

        knobSurface.isUserInteractionEnabled = false
        knob.addSubview(knobSurface)
        let chevrons = UIImageView(image: UIImage(
            systemName: "chevron.left.chevron.right",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 14, weight: .semibold)
        ))
        chevrons.tintColor = .white
        chevrons.translatesAutoresizingMaskIntoConstraints = false
        knobSurface.contentView.addSubview(chevrons)
        NSLayoutConstraint.activate([
            knobSurface.widthAnchor.constraint(equalToConstant: 40),
            knobSurface.heightAnchor.constraint(equalToConstant: 40),
            knobSurface.centerXAnchor.constraint(equalTo: knob.centerXAnchor),
            knobSurface.centerYAnchor.constraint(equalTo: knob.centerYAnchor),
            chevrons.centerXAnchor.constraint(equalTo: knobSurface.contentView.centerXAnchor),
            chevrons.centerYAnchor.constraint(equalTo: knobSurface.contentView.centerYAnchor)
        ])
        knob.isAccessibilityElement = true
        knob.accessibilityLabel = "Compare divider"
        knob.accessibilityHint = "Swipe up or down to show more of the before or after version"
        knob.accessibilityTraits = .adjustable
        knob.accessibilityIdentifier = "xcloom.dev.compare.divider"
        knob.onStep = { [weak self] step in
            guard let self else { return }
            self.move(to: XCLoomDevCompareCurtain(ratio: self.curtain.ratio + step), animated: true)
        }
        addSubview(knob)

        for (chip, label, id) in [
            (beforeChip, beforeLabel, "xcloom.dev.compare.badge"),
            (afterChip, afterLabel, "xcloom.dev.compare.after_badge")
        ] {
            label.font = XCLoomDevType.font(.caption1, weight: .semibold, maximumPointSize: 28)
            label.adjustsFontForContentSizeCategory = true
            label.textColor = .white
            label.lineBreakMode = .byTruncatingMiddle
            label.accessibilityIdentifier = id
            XCLoomDevMaterial.pin(label, in: chip, insets: NSDirectionalEdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
            chip.isUserInteractionEnabled = false
            addSubview(chip)
        }

        let segments = UIStackView()
        segments.axis = .horizontal
        segments.spacing = 2
        for mode in XCLoomDevCompareCurtain.Mode.allCases {
            let button = UIButton(type: .system)
            button.accessibilityIdentifier = "xcloom.dev.compare.mode.\(mode.rawValue)"
            button.addAction(UIAction { [weak self] _ in self?.jump(to: mode) }, for: .touchUpInside)
            button.heightAnchor.constraint(greaterThanOrEqualToConstant: 44).isActive = true
            // One line each; the bar gives up width elsewhere first.
            button.setContentCompressionResistancePriority(UILayoutPriority(760), for: .horizontal)
            button.setContentHuggingPriority(.required, for: .horizontal)
            modeButtons[mode] = button
            segments.addArrangedSubview(button)
        }
        var done = UIButton.Configuration.filled()
        done.title = "Done"
        done.cornerStyle = .capsule
        done.baseBackgroundColor = .white
        done.baseForegroundColor = .black
        done.contentInsets = NSDirectionalEdgeInsets(top: 8, leading: 16, bottom: 8, trailing: 16)
        done.titleLineBreakMode = .byTruncatingTail
        done.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { attrs in
            var out = attrs
            out.font = XCLoomDevType.font(.subheadline, weight: .semibold, maximumPointSize: 28)
            return out
        }
        doneButton.configuration = done
        doneButton.accessibilityIdentifier = "xcloom.dev.compare.done"
        doneButton.addAction(UIAction { [weak self] _ in self?.onEnd?() }, for: .touchUpInside)
        doneButton.heightAnchor.constraint(greaterThanOrEqualToConstant: 44).isActive = true
        doneButton.setContentCompressionResistancePriority(UILayoutPriority(760), for: .horizontal)
        doneButton.setContentHuggingPriority(.required, for: .horizontal)

        let bar = UIStackView(arrangedSubviews: [segments, doneButton])
        bar.axis = .horizontal
        bar.alignment = .center
        bar.spacing = 10
        XCLoomDevMaterial.pin(bar, in: controlBar, insets: NSDirectionalEdgeInsets(top: 4, leading: 6, bottom: 4, trailing: 4))
        addSubview(controlBar)

        let guide = capsuleGuide.guide
        let chipMax: CGFloat = -40
        NSLayoutConstraint.activate([
            beforeChip.topAnchor.constraint(equalTo: guide.topAnchor, constant: XCLoomDevOverlayMetrics.badgeTopOffset),
            beforeChip.leadingAnchor.constraint(equalTo: guide.leadingAnchor, constant: 16),
            beforeChip.widthAnchor.constraint(lessThanOrEqualTo: guide.widthAnchor, multiplier: 0.5, constant: chipMax / 2),
            afterChip.topAnchor.constraint(equalTo: guide.topAnchor, constant: XCLoomDevOverlayMetrics.badgeTopOffset),
            afterChip.trailingAnchor.constraint(equalTo: guide.trailingAnchor, constant: -16),
            afterChip.widthAnchor.constraint(lessThanOrEqualTo: guide.widthAnchor, multiplier: 0.5, constant: chipMax / 2),
            controlBar.bottomAnchor.constraint(equalTo: guide.bottomAnchor, constant: -12),
            controlBar.centerXAnchor.constraint(equalTo: guide.centerXAnchor),
            controlBar.widthAnchor.constraint(lessThanOrEqualTo: guide.widthAnchor, constant: -24)
        ])

        pan.addTarget(self, action: #selector(onPan(_:)))
        pan.delegate = self
        pan.maximumNumberOfTouches = 1
        addGestureRecognizer(pan)
        applyModeHighlight()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    /// - Parameter interactive: the divider, chips and control bar (hub Compare); false shows the
    ///   whole snapshot without controls (hold to compare).
    /// `fromOtherScreen`: the snapshot was taken on another page than the one showing (this page
    /// has none yet), and the Before chip says so.
    func show(image: UIImage, beforeName: String, afterName: String, fromOtherScreen: Bool = false, interactive: Bool) {
        self.interactive = interactive
        imageView.image = image
        // OTHER SCREEN gets its own line: on one line the middle truncation would cut it.
        beforeLabel.numberOfLines = fromOtherScreen ? 2 : 1
        let titles = XCLoomDevBeforeSnapshotLookup.chipTitles(
            beforeBranch: beforeName,
            afterBranch: afterName,
            fromOtherScreen: fromOtherScreen
        )
        beforeLabel.text = titles.before
        afterLabel.text = titles.after
        curtain = XCLoomDevCompareCurtain(mode: interactive ? .split : .before)
        for v in [divider, knob, afterChip, controlBar] as [UIView] {
            v.isHidden = !interactive
        }
        pan.isEnabled = interactive
        controlBar.alpha = 1
        // Hold: one element, the snapshot, that a double tap or escape closes. Interactive: the
        // divider and the bar are separate elements and the app underneath is out of reach.
        isAccessibilityElement = !interactive
        accessibilityTraits = interactive ? [] : .image
        accessibilityLabel = interactive
            ? nil
            : "Before snapshot from \(beforeName)" + (fromOtherScreen ? ", taken on another screen" : "")
        accessibilityViewIsModal = interactive
        accessibilityElements = interactive
            ? [beforeChip, afterChip, knob] + XCLoomDevCompareCurtain.Mode.allCases.compactMap { modeButtons[$0] } + [doneButton]
            : nil
        applyCurtain()
        setNeedsLayout()
        layoutIfNeeded()
    }

    override func layoutSubviews() {
        capsuleGuide.update(anchor: foldAnchor ?? CGPoint(x: bounds.maxX, y: bounds.midY))
        super.layoutSubviews()
        layoutCurtain()
    }

    /// Frames from `curtain` for the current bounds: the snapshot keeps full-screen coordinates
    /// and only the clip moves, so a rotation or fold change keeps the same before share.
    private func layoutCurtain() {
        imageView.frame = bounds
        if let image = imageView.image, bounds.height > 0, image.size.height > 0 {
            let viewAspect = bounds.width / bounds.height
            let imageAspect = image.size.width / image.size.height
            // Same aspect: pixel-aligned with the app. Rotated since the capture: letterboxed.
            imageView.contentMode = abs(viewAspect - imageAspect) < 0.02 ? .scaleAspectFill : .scaleAspectFit
        }
        let span = curtainSpan
        let x = curtain.dividerX(span: span, bounds: bounds)
        beforeClip.frame = CGRect(x: 0, y: 0, width: x, height: bounds.height)
        let scale = max(traitCollection.displayScale, 1)
        let lineX = (x * scale).rounded() / scale
        divider.frame = CGRect(x: lineX - 1, y: 0, width: 2, height: bounds.height)
        let safeFallback = bounds.inset(by: safeAreaInsets)
        let region = !capsuleGuide.region.isEmpty
            ? capsuleGuide.region
            : (safeFallback.width > 0 && safeFallback.height > 0 ? safeFallback : bounds)
        var topClearY = region.minY
        for chip in [beforeChip, afterChip] where !chip.isHidden && chip.frame.height > 0 {
            topClearY = max(topClearY, chip.frame.maxY + 8)
        }
        let bottomClearY = (!controlBar.isHidden && controlBar.frame.height > 0 && controlBar.frame.minY > region.minY)
            ? min(region.maxY, controlBar.frame.minY - 8)
            : region.maxY
        knob.frame = XCLoomDevCompareCurtain.knobFrame(
            dividerX: lineX,
            safeRegion: region,
            topClearY: topClearY,
            bottomClearY: bottomClearY,
            hitSize: Self.knobHitSize
        )
    }

    /// Where the divider travels while dragging: inside the safe area (avoiding landscape
    /// Dynamic Island/notch insets) and on an unfolded iPhone Duo on the controls' half of the
    /// vertical fold. `.before` and `.after` endpoints still sweep to full `bounds`.
    private var curtainSpan: CGRect {
        let safeFallback = bounds.inset(by: safeAreaInsets)
        let candidate = !capsuleGuide.region.isEmpty ? capsuleGuide.region : safeFallback
        return XCLoomDevCompareCurtain.span(bounds: bounds, pane: candidate)
    }

    /// Chip fades, button highlight and the spoken value for `curtain`.
    private func applyCurtain() {
        beforeChip.alpha = curtain.beforeChipAlpha
        afterChip.alpha = interactive ? curtain.afterChipAlpha : 0
        // A chip faded out is not read by VoiceOver either.
        beforeChip.accessibilityElementsHidden = beforeChip.alpha == 0
        afterChip.accessibilityElementsHidden = afterChip.alpha == 0
        knob.accessibilityValue = curtain.accessibilityValue
        applyModeHighlight()
    }

    private func applyModeHighlight() {
        let active = curtain.mode
        for (mode, button) in modeButtons {
            let on = mode == active
            var config = on ? UIButton.Configuration.filled() : UIButton.Configuration.plain()
            config.title = mode.rawValue.capitalized
            config.cornerStyle = .capsule
            config.baseBackgroundColor = UIColor.white.withAlphaComponent(0.22)
            config.baseForegroundColor = .white
            config.contentInsets = NSDirectionalEdgeInsets(top: 8, leading: 14, bottom: 8, trailing: 14)
            config.titleLineBreakMode = .byTruncatingTail
            config.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { attrs in
                var out = attrs
                out.font = XCLoomDevType.font(.subheadline, weight: on ? .semibold : .regular, maximumPointSize: 28)
                return out
            }
            button.configuration = config
            button.accessibilityTraits = on ? [.button, .selected] : .button
        }
    }

    /// Moves the divider to `next`; animated for a button or VoiceOver step, immediate under a
    /// finger.
    private func move(to next: XCLoomDevCompareCurtain, animated: Bool) {
        let previous = curtain
        curtain = next
        if animated {
            XCLoomDevMotion.animate(springDuration: 0.35, reduced: .instant, animations: { [weak self] in
                guard let self else { return }
                self.layoutCurtain()
                self.applyCurtain()
            })
        } else {
            layoutCurtain()
            applyCurtain()
        }
        if next.reachesDetent(from: previous) {
            ticks.selectionChanged()
        }
    }

    private func jump(to mode: XCLoomDevCompareCurtain.Mode) {
        move(to: XCLoomDevCompareCurtain(mode: mode), animated: true)
    }

    @objc private func onPan(_ gesture: UIPanGestureRecognizer) {
        switch gesture.state {
        case .began:
            // Catch a divider that is still moving after a button tap where it is on screen.
            let shown = beforeClip.layer.presentation()?.bounds.width ?? beforeClip.bounds.width
            beforeClip.layer.removeAllAnimations()
            divider.layer.removeAllAnimations()
            knob.layer.removeAllAnimations()
            // Clamped: a divider at either screen edge (Before or After) starts from that end.
            dragStartRatio = XCLoomDevCompareCurtain.ratio(atDividerX: shown, span: curtainSpan)
            dragStartTranslationX = gesture.translation(in: self).x
            ticks.prepare()
            move(to: XCLoomDevCompareCurtain(ratio: dragStartRatio), animated: false)
            setBarDimmed(true)
        case .changed:
            let next = XCLoomDevCompareCurtain.dragged(
                from: dragStartRatio,
                translationX: gesture.translation(in: self).x - dragStartTranslationX,
                width: curtainSpan.width
            )
            move(to: next, animated: false)
        default:
            setBarDimmed(false)
        }
    }

    /// The bar floats over the bottom of the app; while a finger moves the divider it steps back
    /// so the content under it can be compared too.
    private func setBarDimmed(_ dimmed: Bool) {
        let alpha: CGFloat = dimmed ? 0.15 : 1
        guard controlBar.alpha != alpha else { return }
        XCLoomDevMotion.animate(springDuration: 0.2, animations: { [weak self] in
            self?.controlBar.alpha = alpha
        })
    }

    /// Drags start anywhere but on the control bar, whose buttons keep their own touches.
    func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldReceive touch: UITouch) -> Bool {
        guard gestureRecognizer === pan else { return true }
        return !controlBar.bounds.contains(touch.location(in: controlBar)) || controlBar.isHidden
    }

    override func accessibilityActivate() -> Bool {
        onEnd?()
        return true
    }

    override func accessibilityPerformEscape() -> Bool {
        onEnd?()
        return true
    }
}

/// The divider's round grip. Adjustable for VoiceOver: a swipe up or down moves it a tenth.
@MainActor
final class XCLoomDevCompareKnob: UIView {
    var onStep: ((CGFloat) -> Void)?

    override func accessibilityIncrement() {
        onStep?(0.1)
    }

    override func accessibilityDecrement() {
        onStep?(-0.1)
    }
}

/// Gesture delegate kept off the public controller type.
@MainActor
final class XCLoomDevGestureDelegate: NSObject, UIGestureRecognizerDelegate {
    var shouldBegin: ((UIGestureRecognizer) -> Bool)?
    var recognizesSimultaneously: ((UIGestureRecognizer) -> Bool)?

    func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
        shouldBegin?(gestureRecognizer) ?? true
    }

    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
    ) -> Bool {
        recognizesSimultaneously?(gestureRecognizer) ?? false
    }
}

/// Device shake reaches `UIApplication.sendEvent(_:)` whichever window is key, so the overlay can
/// react to it without becoming key and without taking the event from the app.
extension UIApplication {
    @objc dynamic func xcloom_devOverlaySendEvent(_ event: UIEvent) {
        xcloom_devOverlaySendEvent(event)
        if event.type == .motion, event.subtype == .motionShake {
            XCLoomDevEdgeHandleController.shared.handleShakeEvent()
        }
    }
}

@MainActor
enum XCLoomDevShakeMonitor {
    private static var installed = false

    static func installIfNeeded() {
        guard !installed else { return }
        installed = true
        guard let original = class_getInstanceMethod(UIApplication.self, #selector(UIApplication.sendEvent(_:))),
              let observer = class_getInstanceMethod(
                UIApplication.self,
                #selector(UIApplication.xcloom_devOverlaySendEvent(_:))
              ) else {
            return
        }
        method_exchangeImplementations(original, observer)
    }
}

/// Placement of the idle handle for a given edge, vertical ratio, bounds and safe area.
struct XCLoomDevHandlePlacement: Equatable {
    let frame: CGRect
    let floating: Bool
}
#endif
