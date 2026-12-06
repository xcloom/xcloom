// MARK: - .dev hub sheet, confirmation sheet and shared sheet styling
//
// Concatenated after hot_agent_dev_controller.swift inside `#if DEBUG`.

#if canImport(UIKit) && !os(watchOS)
/// Sheet backgrounds. With Liquid Glass (iOS 26+, Reduce Transparency off) a sheet's root view
/// carries a translucent tint (`XCLoomDevMaterial.sheetGlassTint`) that the system applies to its
/// glass; the cards on it use `XCLoomDevMaterial.cardFill`. Otherwise
/// an opaque subview pinned edge-to-edge at index 0 keeps `.systemGroupedBackground` solid (on
/// iOS 26 the system would take a root view's `backgroundColor` as a tint of its material).
@MainActor
enum XCLoomDevSheetStyle {
    static func applyGroupedBackground(to view: UIView) {
        guard !XCLoomDevMaterial.usesGlass else {
            view.backgroundColor = XCLoomDevMaterial.sheetGlassTint
            return
        }
        view.backgroundColor = .systemGroupedBackground
        let backing = UIView()
        backing.translatesAutoresizingMaskIntoConstraints = false
        backing.backgroundColor = .systemGroupedBackground
        backing.isOpaque = true
        backing.isUserInteractionEnabled = false
        view.insertSubview(backing, at: 0)
        NSLayoutConstraint.activate([
            backing.topAnchor.constraint(equalTo: view.topAnchor),
            backing.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            backing.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            backing.trailingAnchor.constraint(equalTo: view.trailingAnchor)
        ])
    }

    static func apply(to view: UIView, table: UITableView) {
        applyGroupedBackground(to: view)
        table.backgroundColor = .clear
    }

    static let keyValueReuseIdentifier = "xcloom.dev.kv"

    /// Left plus right safe-area inset of a sheet's content. A full-width page sheet takes the
    /// screen's (the iPhone Duo cover display keeps its status bar in a column on the right); a
    /// card, or a narrower edge-attached sheet in compact height, sits clear of them. Before the
    /// sheet is on screen this is read from the overlay.
    static func horizontalSafeInset(
        of controller: UIViewController,
        owner: XCLoomDevEdgeHandleController?,
        card: Bool,
        compactHeight: Bool = false
    ) -> CGFloat {
        if controller.view.window != nil {
            return controller.view.safeAreaInsets.left + controller.view.safeAreaInsets.right
        }
        guard !card, !compactHeight, let owner else { return 0 }
        return owner.overlayHorizontalSafeInset
    }

    static func makeTable() -> UITableView {
        let table = UITableView(frame: .zero, style: .insetGrouped)
        table.translatesAutoresizingMaskIntoConstraints = false
        table.rowHeight = UITableView.automaticDimension
        table.estimatedRowHeight = 56
        table.sectionHeaderHeight = UITableView.automaticDimension
        table.estimatedSectionHeaderHeight = 32
        table.sectionFooterHeight = UITableView.automaticDimension
        table.estimatedSectionFooterHeight = 0
        table.register(UITableViewCell.self, forCellReuseIdentifier: keyValueReuseIdentifier)
        return table
    }

    static func buttonFont(_ weight: UIFont.Weight) -> UIConfigurationTextAttributesTransformer {
        UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = XCLoomDevType.font(.body, weight: weight)
            return out
        }
    }
}

extension UIViewController {
    /// Shown as a fitted card (form sheet, popover or fold card) rather than an edge-attached sheet.
    var xcloomPresentedAsCard: Bool {
        switch modalPresentationStyle {
        case .formSheet, .popover, .custom: return true
        default: return false
        }
    }
}

/// Presents a card centered on one side of a foldable's fold, over a dimmed backdrop like a form
/// sheet. UIKit centers form sheets on the screen, which on an unfolded iPhone Duo puts them
/// across the crease. The transition follows `modalTransitionStyle`.
///
/// `region(width)` is asked on every layout pass, so the card follows a fold, unfold or rotation.
/// It returns the area for a card of `width` in the presenting view's coordinates, or nil when no
/// fold cuts the canvas any more; the card is then centered in the safe area.
@MainActor
final class XCLoomDevFoldCardTransitioning: NSObject, UIViewControllerTransitioningDelegate {
    typealias RegionProvider = @MainActor (CGFloat) -> CGRect?
    private let region: RegionProvider

    init(region: @escaping RegionProvider) {
        self.region = region
    }

    func presentationController(
        forPresented presented: UIViewController,
        presenting: UIViewController?,
        source: UIViewController
    ) -> UIPresentationController? {
        XCLoomDevFoldCardPresentationController(presentedViewController: presented, presenting: presenting, region: region)
    }
}

@MainActor
final class XCLoomDevFoldCardPresentationController: UIPresentationController {
    private let region: XCLoomDevFoldCardTransitioning.RegionProvider
    private let dimmingView = UIView()
    private var dismissedFromBackdrop = false

    init(
        presentedViewController: UIViewController,
        presenting: UIViewController?,
        region: @escaping XCLoomDevFoldCardTransitioning.RegionProvider
    ) {
        self.region = region
        super.init(presentedViewController: presentedViewController, presenting: presenting)
    }

    override var frameOfPresentedViewInContainerView: CGRect {
        guard let container = containerView else { return .zero }
        let preferred = presentedViewController.preferredContentSize
        let reqWidth = (preferred.width.isFinite && preferred.width > 0) ? preferred.width : 410
        let target = region(reqWidth)
            .map { container.convert($0, from: presentingViewController.view) }
            ?? container.bounds.inset(by: container.safeAreaInsets)
        guard xcIsFiniteRect(target), target.width > 0, target.height > 0 else { return .zero }
        let insetArea = target.insetBy(dx: XCLoomDevFold.cardMargin, dy: XCLoomDevFold.cardMargin)
        let area = (xcIsFiniteRect(insetArea) && insetArea.width > 0 && insetArea.height > 0) ? insetArea : target
        let prefW = (preferred.width.isFinite && preferred.width > 0) ? preferred.width : area.width
        let prefH = (preferred.height.isFinite && preferred.height > 0) ? preferred.height : area.height
        let width = max(0, min(prefW, area.width))
        let height = max(0, min(prefH, area.height))
        let frame = CGRect(x: area.midX - width / 2, y: area.midY - height / 2, width: width, height: height).integral
        return xcIsFiniteRect(frame) ? frame : .zero
    }

    override func presentationTransitionWillBegin() {
        guard let container = containerView else { return }
        dimmingView.backgroundColor = UIColor.black.withAlphaComponent(0.2)
        dimmingView.frame = container.bounds
        dimmingView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        dimmingView.alpha = 0
        dimmingView.addGestureRecognizer(UITapGestureRecognizer(target: self, action: #selector(onBackdropTap)))
        container.insertSubview(dimmingView, at: 0)
        if let card = presentedView {
            card.layer.cornerRadius = 28
            card.layer.cornerCurve = .continuous
            card.clipsToBounds = true
            card.accessibilityViewIsModal = true
            // With glass the card's own view is only a tint; this card is not a system sheet,
            // so it brings its own glass.
            if let backdrop = XCLoomDevMaterial.cardBackdrop(cornerRadius: 28) {
                card.insertSubview(backdrop, at: 0)
                NSLayoutConstraint.activate([
                    backdrop.topAnchor.constraint(equalTo: card.topAnchor),
                    backdrop.bottomAnchor.constraint(equalTo: card.bottomAnchor),
                    backdrop.leadingAnchor.constraint(equalTo: card.leadingAnchor),
                    backdrop.trailingAnchor.constraint(equalTo: card.trailingAnchor)
                ])
            }
        }
        fadeBackdrop(to: 1)
    }

    override func dismissalTransitionWillBegin() {
        fadeBackdrop(to: 0)
    }

    override func dismissalTransitionDidEnd(_ completed: Bool) {
        if completed {
            dimmingView.removeFromSuperview()
            if dismissedFromBackdrop {
                delegate?.presentationControllerDidDismiss?(self)
            }
        }
        dismissedFromBackdrop = false
    }

    override func containerViewWillLayoutSubviews() {
        super.containerViewWillLayoutSubviews()
        let f = frameOfPresentedViewInContainerView
        if xcIsFiniteRect(f) {
            presentedView?.frame = f
        }
    }

    override func viewWillTransition(to size: CGSize, with coordinator: UIViewControllerTransitionCoordinator) {
        super.viewWillTransition(to: size, with: coordinator)
        coordinator.animate(alongsideTransition: { [weak self] _ in
            self?.containerView?.setNeedsLayout()
            self?.containerView?.layoutIfNeeded()
        })
    }

    override func preferredContentSizeDidChange(forChildContentContainer container: UIContentContainer) {
        super.preferredContentSizeDidChange(forChildContentContainer: container)
        containerView?.setNeedsLayout()
    }

    private func fadeBackdrop(to alpha: CGFloat) {
        guard let coordinator = presentedViewController.transitionCoordinator else {
            dimmingView.alpha = alpha
            return
        }
        coordinator.animate(alongsideTransition: { [dimmingView] _ in
            dimmingView.alpha = alpha
        })
    }

    @objc private func onBackdropTap() {
        // Like a form sheet: a card that must be answered (pairing) or is busy (sending) stays.
        if presentedViewController.isModalInPresentation {
            delegate?.presentationControllerDidAttemptToDismiss?(self)
            return
        }
        guard delegate?.presentationControllerShouldDismiss?(self) ?? true else { return }
        dismissedFromBackdrop = true
        delegate?.presentationControllerWillDismiss?(self)
        presentedViewController.dismiss(animated: true)
    }
}

/// Hub sheet header: bold `.title2` "XCLoom Dev" title, 7pt dot + concise connection subtitle,
/// a compact trailing Hide capsule button, and "Pair with Mac" below (filled while not paired).
@MainActor
final class XCLoomDevHubHeaderView: UIView {
    let hideButton: UIButton
    let pairButton = UIButton(configuration: .filled())
    private let dot = UIView()
    private let titleLabel = XCLoomDevType.label(.title2, weight: .bold)
    private let subtitleLabel = XCLoomDevType.label(.subheadline, color: .secondaryLabel)
    private let row = UIStackView()

    override init(frame: CGRect) {
        var config = UIButton.Configuration.filled()
        config.title = "Hide"
        config.image = UIImage(systemName: "eye.slash")
        config.imagePadding = 5
        config.cornerStyle = .capsule
        config.buttonSize = .small
        config.baseBackgroundColor = .tertiarySystemFill
        config.baseForegroundColor = .label
        config.contentInsets = NSDirectionalEdgeInsets(top: 6, leading: 10, bottom: 6, trailing: 11)
        config.preferredSymbolConfigurationForImage = UIImage.SymbolConfiguration(textStyle: .footnote, scale: .medium)
        config.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = XCLoomDevType.font(.footnote, weight: .semibold, maximumPointSize: 26)
            return out
        }
        hideButton = UIButton(configuration: config)
        super.init(frame: frame)
        translatesAutoresizingMaskIntoConstraints = false

        hideButton.accessibilityLabel = "Hide Handle"
        hideButton.accessibilityHint = "Shake the device or double-tap with three fingers to show it again"
        hideButton.accessibilityIdentifier = "xcloom.dev.sheet.hide"
        hideButton.setContentHuggingPriority(.required, for: .horizontal)
        hideButton.setContentCompressionResistancePriority(.required, for: .horizontal)

        titleLabel.text = "XCLoom Dev"
        titleLabel.accessibilityTraits = .header
        titleLabel.accessibilityIdentifier = "xcloom.dev.sheet.branch"
        subtitleLabel.accessibilityIdentifier = "xcloom.dev.sheet.connection"

        dot.translatesAutoresizingMaskIntoConstraints = false
        dot.layer.cornerRadius = 3.5
        dot.setContentHuggingPriority(.required, for: .horizontal)
        dot.setContentCompressionResistancePriority(.required, for: .horizontal)
        NSLayoutConstraint.activate([
            dot.widthAnchor.constraint(equalToConstant: 7),
            dot.heightAnchor.constraint(equalToConstant: 7)
        ])
        let statusRow = UIStackView(arrangedSubviews: [dot, XCLoomDevType.wrapped(subtitleLabel)])
        statusRow.axis = .horizontal
        statusRow.alignment = .center
        statusRow.spacing = 6

        let texts = UIStackView(arrangedSubviews: [titleLabel, statusRow])
        texts.axis = .vertical
        texts.spacing = 4
        texts.setContentHuggingPriority(.defaultLow, for: .horizontal)
        texts.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        row.addArrangedSubview(texts)
        row.addArrangedSubview(hideButton)
        row.spacing = 12

        pairButton.accessibilityIdentifier = "xcloom.dev.sheet.pair"
        update(paired: false)
        let column = UIStackView(arrangedSubviews: [row, pairButton])
        column.axis = .vertical
        column.spacing = 12
        column.translatesAutoresizingMaskIntoConstraints = false
        addSubview(column)
        NSLayoutConstraint.activate([
            column.topAnchor.constraint(equalTo: topAnchor),
            column.bottomAnchor.constraint(equalTo: bottomAnchor),
            column.leadingAnchor.constraint(equalTo: leadingAnchor),
            column.trailingAnchor.constraint(equalTo: trailingAnchor)
        ])
        updateAxis()
        registerForTraitChanges([UITraitPreferredContentSizeCategory.self]) {
            (view: XCLoomDevHubHeaderView, _: UITraitCollection) in
            view.updateAxis()
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    private func updateAxis() {
        let large = XCLoomDevType.isAccessibilitySize(traitCollection)
        row.axis = large ? .vertical : .horizontal
        row.alignment = large ? .leading : .center
        row.spacing = large ? 10 : 12
    }

    func update(subtitle: String, dotColor: UIColor, paired: Bool) {
        subtitleLabel.text = subtitle
        dot.backgroundColor = dotColor
        subtitleLabel.accessibilityLabel = "Connection: \(subtitle)"
        update(paired: paired)
    }

    /// Prominent while the tunnel is not paired; a quieter gray button for re-pairing once it is.
    private func update(paired: Bool) {
        var config: UIButton.Configuration = paired ? .gray() : .filled()
        config.title = "Pair with Mac"
        config.image = UIImage(systemName: paired ? "arrow.triangle.2.circlepath" : "link")
        config.imagePadding = 6
        config.cornerStyle = .capsule
        config.buttonSize = paired ? .medium : .large
        config.titleTextAttributesTransformer = XCLoomDevSheetStyle.buttonFont(.semibold)
        pairButton.configuration = config
        pairButton.accessibilityHint = paired
            ? "Connected. Pairs again with a new code or QR code from your Mac."
            : "Enter the code or scan the QR code from xcloom preview on your Mac."
    }
}

/// `.pillMenu` hub sheet: unified Bento layout for Versions, Debug actions, and Capture Triggers
/// with an auto-fit custom detent on phones and a fitted popover on unfolded foldables.
@MainActor
final class XCLoomDevActionSheetController: UIViewController, UIPopoverPresentationControllerDelegate {
    static let fitDetent = UISheetPresentationController.Detent.Identifier("xcloom.dev.hub.fit")

    /// Result of the last switch attempt that needs the user's attention.
    struct SwitchBanner: Equatable {
        let needsReinstall: Bool
        let branchName: String
        let reason: String
    }

    private weak var owner: XCLoomDevEdgeHandleController?
    private let scrollView = XCLoomDevTileScrollView()
    private let contentStack = UIStackView()
    private let header = XCLoomDevHubHeaderView()
    private var scrollTopConstraint: NSLayoutConstraint?
    private var storedBranches: [XCLoomStoredBranch] = []
    private var switchingBranchId: String?
    private var banner: SwitchBanner?
    private var lastFittedHeight: CGFloat = 0
    private let relativeDates: RelativeDateTimeFormatter = {
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .short
        return f
    }()

    init(owner: XCLoomDevEdgeHandleController) {
        self.owner = owner
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.accessibilityIdentifier = "xcloom.dev.sheet"
        preferredContentSize = CGSize(width: 560, height: 0)
        XCLoomDevSheetStyle.applyGroupedBackground(to: view)

        scrollView.backgroundColor = .clear
        scrollView.alwaysBounceVertical = false
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        contentStack.axis = .vertical
        contentStack.spacing = 0
        contentStack.translatesAutoresizingMaskIntoConstraints = false
        scrollView.addSubview(contentStack)
        view.addSubview(scrollView)

        header.hideButton.addTarget(self, action: #selector(onHide), for: .touchUpInside)
        header.pairButton.addTarget(self, action: #selector(onPairWithMac), for: .touchUpInside)

        let margin = XCLoomDevBentoMetrics.sheetMargin
        let topConstraint = scrollView.topAnchor.constraint(
            equalTo: view.topAnchor,
            constant: XCLoomDevOverlayMetrics.grabberClearance
        )
        scrollTopConstraint = topConstraint
        NSLayoutConstraint.activate([
            topConstraint,
            scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            contentStack.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 6),
            contentStack.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -14),
            contentStack.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: margin),
            contentStack.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -margin)
        ])

        registerForTraitChanges([UITraitPreferredContentSizeCategory.self]) {
            (controller: XCLoomDevActionSheetController, _: UITraitCollection) in
            controller.reloadContent()
        }
        reloadContent()
    }

    override func viewWillLayoutSubviews() {
        super.viewWillLayoutSubviews()
        scrollTopConstraint?.constant = xcloomPresentedAsCard ? 10 : XCLoomDevOverlayMetrics.grabberClearance
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        let isPop = xcloomPresentedAsCard
        let topClearance: CGFloat = isPop ? 10 : XCLoomDevOverlayMetrics.grabberClearance
        let measured = scrollView.contentSize.height > 1 ? ceil(topClearance + scrollView.contentSize.height) : 0
        let fitted = max(fittingHeight(forPopover: isPop), measured)
        if abs(fitted - lastFittedHeight) > 1 {
            lastFittedHeight = fitted
            if isPop, let host = presentingViewController {
                let safeVertical = host.view.safeAreaInsets.top + host.view.safeAreaInsets.bottom
                let maxH = max(340, host.view.bounds.height - safeVertical - 24)
                preferredContentSize = CGSize(
                    width: owner?.wideCardWidth(390) ?? min(390, max(320, host.view.bounds.width - 48)),
                    height: min(fitted + 8, maxH)
                )
            }
            if let sheet = sheetPresentationController {
                XCLoomDevMotion.sheetChanges(sheet) {
                    sheet.invalidateDetents()
                }
            }
        }
    }

    /// Height the hub needs to show all sections without scrolling (bottom safe area excluded,
    /// matching `UISheetPresentationController.Detent.custom`).
    func fittingHeight(forWidth explicitWidth: CGFloat? = nil, forPopover: Bool = false) -> CGFloat {
        loadViewIfNeeded()
        let width: CGFloat
        if let explicitWidth, explicitWidth > 0 {
            width = explicitWidth
        } else if view.bounds.width > 0 {
            width = view.bounds.width
        } else {
            let cap = preferredContentSize.width > 0 ? preferredContentSize.width : 560
            width = min(presentingViewController?.view.bounds.width ?? 390, cap)
        }
        let safe = XCLoomDevSheetStyle.horizontalSafeInset(of: self, owner: owner, card: forPopover || xcloomPresentedAsCard)
        let inner = max(0, width - safe - 2 * XCLoomDevBentoMetrics.sheetMargin)
        let contentHeight = contentStack.systemLayoutSizeFitting(
            CGSize(width: inner, height: UIView.layoutFittingCompressedSize.height),
            withHorizontalFittingPriority: .required,
            verticalFittingPriority: .fittingSizeLevel
        ).height
        let topClearance: CGFloat = (forPopover || xcloomPresentedAsCard)
            ? 10
            : XCLoomDevOverlayMetrics.grabberClearance
        return ceil(topClearance + 6 + contentHeight + 14)
    }

    func reloadContent() {
        guard isViewLoaded, let owner = owner else { return }
        let current = XCLoomHotAgent.shared.currentBranchId
        let summary = owner.connectionSummary
        header.update(
            subtitle: summary.hubSubtitle(
                branchId: current,
                branchDisplayName: owner.displayName(forBranchId: current)
            ),
            dotColor: summary.dotColor,
            paired: XCLoomHotAgent.shared.tunnelStatus.isPaired
        )
        storedBranches = XCLoomHotAgent.shared.storedBranches()

        for sub in contentStack.arrangedSubviews {
            contentStack.removeArrangedSubview(sub)
            sub.removeFromSuperview()
        }

        let compactPopover = xcloomPresentedAsCard || owner.isWideFoldCanvas
        let headerGap: CGFloat = compactPopover ? 10 : 16
        let sectionHeaderGap: CGFloat = compactPopover ? 4 : 6
        let sectionGap: CGFloat = compactPopover ? 10 : 18

        contentStack.addArrangedSubview(header)
        contentStack.setCustomSpacing(headerGap, after: header)

        // 1. VERSIONS
        let versionsHeader = XCLoomDevHubSectionChrome.header("Versions")
        contentStack.addArrangedSubview(versionsHeader)
        contentStack.setCustomSpacing(sectionHeaderGap, after: versionsHeader)

        let versionsCard = makeVersionsCard(owner: owner, current: current)
        contentStack.addArrangedSubview(versionsCard)
        if storedBranches.isEmpty {
            contentStack.setCustomSpacing(sectionHeaderGap, after: versionsCard)
            let versionsFooter = XCLoomDevHubSectionChrome.footer("Branches pushed from Mac stay cached offline.")
            contentStack.addArrangedSubview(versionsFooter)
            contentStack.setCustomSpacing(sectionGap, after: versionsFooter)
        } else {
            contentStack.setCustomSpacing(sectionGap, after: versionsCard)
        }

        // 2. DEBUG
        let debugHeader = XCLoomDevHubSectionChrome.header("Debug")
        contentStack.addArrangedSubview(debugHeader)
        contentStack.setCustomSpacing(sectionHeaderGap, after: debugHeader)

        let debugTiles = makeDebugTiles(owner: owner, compact: compactPopover)
        contentStack.addArrangedSubview(debugTiles)
        contentStack.setCustomSpacing(sectionGap, after: debugTiles)

        // 3. TRIGGERS
        let triggersHeader = XCLoomDevHubSectionChrome.header("Triggers")
        contentStack.addArrangedSubview(triggersHeader)
        contentStack.setCustomSpacing(sectionHeaderGap, after: triggersHeader)

        let triggersCard = makeTriggersCard(compact: compactPopover)
        contentStack.addArrangedSubview(triggersCard)
        contentStack.setCustomSpacing(sectionHeaderGap, after: triggersCard)

        let triggersFooter = XCLoomDevHubSectionChrome.footer("Tip: Hold the edge handle anytime to capture 15s.")
        contentStack.addArrangedSubview(triggersFooter)

        lastFittedHeight = 0
        view.setNeedsLayout()
    }

    private func makeVersionsCard(owner: XCLoomDevEdgeHandleController, current: String) -> UIView {
        let card = XCLoomDevBentoCardGroup()
        let idle = switchingBranchId == nil
        var branchIds: [String] = ["baseline"]
        if current != "baseline", !storedBranches.contains(where: { $0.id == current }) {
            branchIds.append(current)
        }
        branchIds += storedBranches.map(\.id)

        var rows: [UIView] = branchIds.map { id in
            let active = id == current
            let switching = switchingBranchId == id
            let accessory: UIView?
            if switching {
                let spinner = UIActivityIndicatorView(style: .medium)
                spinner.startAnimating()
                accessory = spinner
            } else if active {
                let check = UIImageView(image: UIImage(systemName: "checkmark.circle.fill"))
                check.tintColor = .tintColor
                check.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .title3)
                accessory = check
            } else {
                accessory = nil
            }
            let row = XCLoomDevHubRowControl(
                symbol: id == "baseline" ? "shippingbox" : "arrow.triangle.branch",
                symbolTint: .secondaryLabel,
                title: owner.displayName(forBranchId: id),
                titleWeight: active ? .semibold : .medium,
                titleColor: .label,
                detail: versionDetail(for: id),
                trailingAccessory: accessory,
                pressable: !active,
                enabled: idle || switching,
                identifier: "xcloom.dev.sheet.version.\(id)"
            )
            row.accessibilityTraits = active ? [.button, .selected] : .button
            row.accessibilityHint = active ? nil : "Switches the app to this version"
            if !active {
                row.addAction(UIAction { [weak self] _ in self?.startSwitch(to: id) }, for: .touchUpInside)
            }
            return row
        }

        if let banner {
            let reason = banner.reason.prefix(1).uppercased() + banner.reason.dropFirst()
            let detail = banner.needsReinstall
                ? "\(reason). Install the new build from your Mac to open this version."
                : reason
            let bannerRow = XCLoomDevHubRowControl(
                symbol: banner.needsReinstall ? "arrow.down.app.fill" : "exclamationmark.triangle.fill",
                symbolTint: banner.needsReinstall ? .systemOrange : .systemRed,
                title: bannerTitle(banner),
                titleWeight: .semibold,
                titleColor: .label,
                detail: detail,
                pressable: false,
                enabled: true,
                identifier: "xcloom.dev.sheet.switch_banner"
            )
            bannerRow.accessibilityTraits = .staticText
            rows.append(bannerRow)
        }

        if current != "baseline" {
            let returnRow = XCLoomDevHubRowControl(
                symbol: "arrow.uturn.backward",
                symbolTint: .tintColor,
                title: "Return to Baseline",
                titleWeight: .semibold,
                titleColor: .tintColor,
                pressable: true,
                enabled: idle,
                identifier: "xcloom.dev.sheet.return_baseline"
            )
            returnRow.accessibilityTraits = .button
            returnRow.addAction(UIAction { [weak self] _ in self?.startSwitch(to: "baseline") }, for: .touchUpInside)
            rows.append(returnRow)
        }

        let inset: CGFloat = XCLoomDevType.isAccessibilitySize(traitCollection) ? 16 : 52
        card.setRows(rows, dividerLeadingInset: inset)
        return card
    }

    private func makeDebugTiles(owner: XCLoomDevEdgeHandleController, compact: Bool) -> UIView {
        let tiles = XCLoomDevHubActionsView(
            state: .init(
                recentTraceAge: owner.recentTraceAgeDescription,
                canCompare: owner.hasBeforeSnapshot
            ),
            compact: compact
        )
        tiles.onRecentTrace = { [weak self] in self?.owner?.openRecentTrace() }
        tiles.onCapture = { [weak self] in self?.owner?.captureBlackboxNow() }
        tiles.onCompare = { [weak self] in _ = self?.owner?.beginCompare() }
        tiles.onCircle = { [weak self] in self?.owner?.beginCircleAndVoicePin() }
        return tiles
    }

    private func makeTriggersCard(compact: Bool) -> UIView {
        let card = XCLoomDevBentoCardGroup()
        let screenshotRow = XCLoomDevHubTriggerRow(
            title: "Screenshot Pill",
            detail: "Show quick-send pill after screenshot",
            isOn: XCLoomDevCaptureTriggerPreferences.screenshotQuickPillEnabled,
            compact: compact,
            identifier: "xcloom.dev.sheet.trigger.screenshot"
        ) { isOn in
            XCLoomDevCaptureTriggerPreferences.screenshotQuickPillEnabled = isOn
        }
        let shakeRow = XCLoomDevHubTriggerRow(
            title: "Shake to Capture",
            detail: "Open 15s trace on shake",
            isOn: XCLoomDevCaptureTriggerPreferences.shakeToCaptureEnabled,
            compact: compact,
            identifier: "xcloom.dev.sheet.trigger.shake"
        ) { isOn in
            XCLoomDevCaptureTriggerPreferences.shakeToCaptureEnabled = isOn
        }
        card.setRows([screenshotRow, shakeRow], dividerLeadingInset: 16)
        return card
    }

    private func versionDetail(for id: String) -> String {
        var parts: [String] = []
        if switchingBranchId == id {
            parts.append("Switching…")
        }
        if id == "baseline" {
            parts.append("Installed build")
        } else if let stored = storedBranches.first(where: { $0.id == id }) {
            if let commit = stored.commit, !commit.isEmpty {
                parts.append(String(commit.prefix(7)))
            }
            if let saved = stored.savedAt {
                parts.append(relativeDates.localizedString(for: saved, relativeTo: Date()))
            }
            if parts.isEmpty || (parts.count == 1 && switchingBranchId == id) {
                parts.append(id)
            }
        } else {
            parts.append("Not stored on this device")
        }
        return parts.joined(separator: " · ")
    }

    private func startSwitch(to id: String) {
        guard switchingBranchId == nil, id != XCLoomHotAgent.shared.currentBranchId else { return }
        let name = owner?.displayName(forBranchId: id) ?? id
        switchingBranchId = id
        banner = nil
        reloadContent()
        UIAccessibility.post(notification: .announcement, argument: "Switching to \(name)")
        Task { @MainActor [weak self] in
            let outcome = await XCLoomHotAgent.shared.switchToStoredBranch(id)
            guard let self = self else { return }
            self.switchingBranchId = nil
            let haptics = UINotificationFeedbackGenerator()
            switch outcome {
            case .switched, .alreadyActive:
                haptics.notificationOccurred(.success)
                UIAccessibility.post(notification: .announcement, argument: "Now on \(name)")
            case .needsColdInstall(let reason):
                haptics.notificationOccurred(.error)
                self.banner = SwitchBanner(needsReinstall: true, branchName: name, reason: reason)
            case .failed(let reason):
                haptics.notificationOccurred(.error)
                self.banner = SwitchBanner(needsReinstall: false, branchName: name, reason: reason)
            }
            self.reloadContent()
            if let banner = self.banner {
                UIAccessibility.post(notification: .announcement, argument: "\(self.bannerTitle(banner)). \(banner.reason)")
            }
        }
    }

    private func bannerTitle(_ banner: SwitchBanner) -> String {
        banner.needsReinstall
            ? "\(banner.branchName) needs a reinstall"
            : "Could not switch to \(banner.branchName)"
    }

    @objc private func onHide() {
        owner?.hideHandle()
    }

    @objc private func onPairWithMac() {
        owner?.presentPairWithMac()
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        owner?.sheetWasDismissedByUser(.pillMenu)
    }
}

/// One confirmation sheet for the blackbox push (§1.6) and out-of-band pairing (§1.7): a symbol,
/// title, message, key-value rows, a primary action and a secondary action.
@MainActor
final class XCLoomDevConfirmSheetController: UIViewController, UITableViewDataSource, UITableViewDelegate,
    UIAdaptivePresentationControllerDelegate {
    struct Row {
        let key: String
        let value: String
        let monospaced: Bool
        let emphasized: Bool
        let identifier: String

        init(key: String, value: String, monospaced: Bool, emphasized: Bool = false, identifier: String) {
            self.key = key
            self.value = value
            self.monospaced = monospaced
            self.emphasized = emphasized
            self.identifier = identifier
        }
    }

    struct Content {
        let symbol: String?
        let title: String
        let message: String
        let rows: [Row]
        let primaryTitle: String
        let secondaryTitle: String
        let secondaryIsDestructive: Bool
        let identifierPrefix: String
    }

    var onPrimary: (@MainActor (XCLoomDevConfirmSheetController) async -> Void)?
    var onSecondary: (@MainActor () -> Void)?
    private let content: Content
    private let mode: XCLoomEdgeInteractionMode
    private weak var owner: XCLoomDevEdgeHandleController?
    private let tableView = XCLoomDevSheetStyle.makeTable()
    private var tableTopConstraint: NSLayoutConstraint?
    private let primaryButton: UIButton
    private let secondaryButton: UIButton
    private let buttonRow = UIStackView()
    private var busy = false

    init(content: Content, mode: XCLoomEdgeInteractionMode, owner: XCLoomDevEdgeHandleController) {
        self.content = content
        self.mode = mode
        self.owner = owner
        let buttonFont = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = XCLoomDevType.font(.body, weight: .semibold, maximumPointSize: 28)
            return out
        }
        var primary = XCLoomDevButtonStyle.prominent()
        primary.title = content.primaryTitle
        primary.cornerStyle = .capsule
        primary.buttonSize = .large
        primary.titleTextAttributesTransformer = buttonFont
        primary.titleLineBreakMode = .byWordWrapping
        primary.imagePadding = 8
        primaryButton = UIButton(configuration: primary)
        var secondary = XCLoomDevButtonStyle.glass()
        secondary.title = content.secondaryTitle
        secondary.cornerStyle = .capsule
        secondary.buttonSize = .large
        secondary.titleTextAttributesTransformer = buttonFont
        secondary.titleLineBreakMode = .byWordWrapping
        if content.secondaryIsDestructive {
            secondary.baseForegroundColor = .systemRed
        }
        secondaryButton = UIButton(configuration: secondary)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.accessibilityIdentifier = "\(content.identifierPrefix).sheet"
        isModalInPresentation = mode == .pairingConfirmation
        XCLoomDevSheetStyle.apply(to: view, table: tableView)
        tableView.dataSource = self
        tableView.delegate = self
        tableView.allowsSelection = false

        primaryButton.accessibilityIdentifier = "\(content.identifierPrefix).primary"
        secondaryButton.accessibilityIdentifier = "\(content.identifierPrefix).secondary"
        primaryButton.addTarget(self, action: #selector(onPrimaryTapped), for: .touchUpInside)
        secondaryButton.addTarget(self, action: #selector(onSecondaryTapped), for: .touchUpInside)

        buttonRow.addArrangedSubview(secondaryButton)
        buttonRow.addArrangedSubview(primaryButton)
        buttonRow.spacing = 12
        buttonRow.distribution = .fillEqually
        buttonRow.translatesAutoresizingMaskIntoConstraints = false
        updateButtonAxis()
        registerForTraitChanges([UITraitPreferredContentSizeCategory.self]) {
            (controller: XCLoomDevConfirmSheetController, _: UITraitCollection) in
            controller.updateButtonAxis()
        }

        view.addSubview(tableView)
        view.addSubview(buttonRow)
        let topConstraint = tableView.topAnchor.constraint(
            equalTo: view.topAnchor,
            constant: XCLoomDevOverlayMetrics.grabberClearance
        )
        tableTopConstraint = topConstraint
        let bottom = buttonRow.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -8)
        NSLayoutConstraint.activate([
            topConstraint,
            tableView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            tableView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            tableView.bottomAnchor.constraint(equalTo: buttonRow.topAnchor, constant: -8),
            buttonRow.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor, constant: 4),
            buttonRow.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor, constant: -4),
            buttonRow.bottomAnchor.constraint(lessThanOrEqualTo: view.bottomAnchor, constant: -16),
            bottom
        ])
        bottom.priority = .defaultHigh
    }

    override func viewWillLayoutSubviews() {
        super.viewWillLayoutSubviews()
        tableTopConstraint?.constant = xcloomPresentedAsCard ? 10 : XCLoomDevOverlayMetrics.grabberClearance
    }

    private func updateButtonAxis() {
        let large = XCLoomDevType.isAccessibilitySize(traitCollection)
        buttonRow.axis = large ? .vertical : .horizontal
        if large {
            buttonRow.removeArrangedSubview(primaryButton)
            buttonRow.insertArrangedSubview(primaryButton, at: 0)
        } else {
            buttonRow.removeArrangedSubview(secondaryButton)
            buttonRow.insertArrangedSubview(secondaryButton, at: 0)
        }
    }

    func setBusy(_ isBusy: Bool) {
        busy = isBusy
        isModalInPresentation = isBusy || mode == .pairingConfirmation
        var config = primaryButton.configuration
        config?.showsActivityIndicator = isBusy
        primaryButton.configuration = config
        primaryButton.isEnabled = !isBusy
        secondaryButton.isEnabled = !isBusy
    }

    @objc private func onPrimaryTapped() {
        guard !busy, let action = onPrimary else { return }
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            await action(self)
        }
    }

    @objc private func onSecondaryTapped() {
        guard !busy else { return }
        onSecondary?()
    }

    override func accessibilityPerformEscape() -> Bool {
        guard !busy else { return false }
        onSecondary?()
        return true
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        owner?.sheetWasDismissedByUser(mode)
    }

    // MARK: Table

    func numberOfSections(in tableView: UITableView) -> Int {
        1
    }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        content.rows.count
    }

    func tableView(_ tableView: UITableView, viewForHeaderInSection section: Int) -> UIView? {
        let title = XCLoomDevType.label(.title3, weight: .semibold)
        title.text = content.title
        title.textAlignment = .center
        title.accessibilityTraits = .header
        title.accessibilityIdentifier = "\(content.identifierPrefix).title"
        let message = XCLoomDevType.label(.subheadline, color: .secondaryLabel)
        message.text = content.message
        message.textAlignment = .center
        let stack = UIStackView(arrangedSubviews: [title, message])
        stack.axis = .vertical
        stack.alignment = .center
        stack.spacing = 4
        if let symbol = content.symbol {
            let icon = UIImageView(image: UIImage(systemName: symbol))
            icon.tintColor = .tintColor
            icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .title1)
            icon.contentMode = .scaleAspectFit
            icon.isAccessibilityElement = false
            stack.insertArrangedSubview(icon, at: 0)
            stack.setCustomSpacing(10, after: icon)
        }
        stack.translatesAutoresizingMaskIntoConstraints = false
        let container = UIView()
        container.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: container.topAnchor, constant: 8),
            stack.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -12),
            stack.leadingAnchor.constraint(equalTo: container.layoutMarginsGuide.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: container.layoutMarginsGuide.trailingAnchor)
        ])
        return container
    }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: XCLoomDevSheetStyle.keyValueReuseIdentifier, for: indexPath)
        cell.backgroundColor = XCLoomDevMaterial.cardFill
        let row = content.rows[indexPath.row]
        var config = UIListContentConfiguration.valueCell()
        config.text = row.key
        config.textProperties.font = XCLoomDevType.font(.body)
        config.secondaryText = row.value
        config.secondaryTextProperties.font = XCLoomDevType.font(
            .body,
            weight: row.emphasized ? .semibold : .regular,
            monospaced: row.monospaced
        )
        config.secondaryTextProperties.color = row.emphasized ? .label : .secondaryLabel
        config.secondaryTextProperties.numberOfLines = 0
        cell.contentConfiguration = config
        cell.selectionStyle = .none
        cell.accessibilityTraits = .staticText
        cell.accessibilityIdentifier = "\(content.identifierPrefix).row.\(row.identifier)"
        return cell
    }
}
#endif
