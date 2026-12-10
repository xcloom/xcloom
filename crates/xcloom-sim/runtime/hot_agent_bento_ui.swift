// MARK: - Bento diagnostics sheet, screenshot trace pill and capture triggers
//
// Concatenated after hot_agent_dev_pin.swift inside `#if DEBUG` (see
// `XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT`). Presentation only: freezing, scrubbing and pushing a trace
// stay in `XCLoomDeviceFlightRecorder`.

#if canImport(UIKit) && !os(watchOS)

/// On/off switches for the passive capture triggers, kept in `UserDefaults`.
///
/// Holding the edge handle always captures; these two only decide whether a system screenshot
/// offers a trace pill (on by default, never a sheet) and whether a shake opens the sheet (off by
/// default, so it never competes with Shake to Undo or a phone being carried).
public enum XCLoomDevCaptureTriggerPreferences {
    static let screenshotQuickPillKey = "XCLoomDevTriggers.screenshotQuickPill"
    static let shakeToCaptureKey = "XCLoomDevTriggers.shakeToCapture"

    public static var screenshotQuickPillEnabled: Bool {
        get { UserDefaults.standard.object(forKey: screenshotQuickPillKey) as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: screenshotQuickPillKey) }
    }

    public static var shakeToCaptureEnabled: Bool {
        get { UserDefaults.standard.object(forKey: shakeToCaptureKey) as? Bool ?? false }
        set { UserDefaults.standard.set(newValue, forKey: shakeToCaptureKey) }
    }
}

/// A screenshot trace kept in memory for one minute so the hub can still send it.
struct XCLoomDevRecentTrace {
    let frozen: XCLoomFrozenBlackbox
    let capturedAt: Date
}

/// One concise highlight line shown in the hero card so the user sees what the agent receives.
struct XCLoomDevTraceHighlight: Equatable {
    let symbol: String
    let text: String
    let badge: String?
    let isError: Bool
}

/// Everything the diagnostics sheet shows, computed once from a frozen trace.
struct XCLoomDevDiagnosticsContent: Equatable {
    let branchName: String
    let branchId: String
    let sessionId: String?
    let connection: String
    let connectionTone: XCLoomDevConnectionSummary.Tone
    let breadcrumbs: String
    let exchanges: String
    let redactedCount: Int
    let payload: String
    let highlights: [XCLoomDevTraceHighlight]
    let preview: String

    static let previewCharacterLimit = 1_600
    static let maxHighlights = 3

    var privacyBadgeText: String {
        if redactedCount == 1 { return "1 secret hidden" }
        if redactedCount > 1 { return "\(redactedCount.formatted()) secrets hidden" }
        return "Secrets scrubbed"
    }

    var headerSubtitle: String {
        let shortConn = connection.components(separatedBy: " · ").first ?? connection
        return "\(branchName) · \(shortConn)"
    }

    static func make(
        _ frozen: XCLoomFrozenBlackbox,
        branchName: String,
        connection: XCLoomDevConnectionSummary
    ) -> XCLoomDevDiagnosticsContent {
        let s = frozen.summary
        let bytes = ByteCountFormatter()
        bytes.countStyle = .file
        bytes.allowsNonnumericFormatting = false
        return XCLoomDevDiagnosticsContent(
            branchName: branchName,
            branchId: s.branchId,
            sessionId: s.agentSessionId,
            connection: connection.subtitle,
            connectionTone: connection.tone,
            breadcrumbs: s.breadcrumbCount.formatted(),
            exchanges: s.networkExchangeCount.formatted(),
            redactedCount: s.redactedCount,
            payload: bytes.string(fromByteCount: Int64(s.scrubbedPayloadBytes)),
            highlights: parseHighlights(frozen.scrubbedCapsuleData),
            preview: previewText(frozen.scrubbedCapsuleData)
        )
    }

    /// Pulls up to `maxHighlights` recent requests and user events from the scrubbed capsule so the
    /// user immediately sees what the agent will read.
    static func parseHighlights(_ capsule: Data) -> [XCLoomDevTraceHighlight] {
        guard let root = (try? JSONSerialization.jsonObject(with: capsule)) as? [String: Any] else {
            return []
        }
        var items: [XCLoomDevTraceHighlight] = []
        if let exchanges = root["network_exchanges"] as? [[String: Any]] {
            for ex in exchanges.reversed() {
                if items.count >= 2 { break }
                let method = (ex["method"] as? String ?? "GET").uppercased()
                let rawPath = (ex["path_and_query"] as? String) ?? (ex["url"] as? String) ?? ""
                let cleanPath = rawPath.split(separator: "?", maxSplits: 1).first.map(String.init) ?? rawPath
                let displayPath = URLComponents(string: cleanPath)?.path.isEmpty == false
                    ? (URLComponents(string: cleanPath)?.path ?? cleanPath)
                    : cleanPath
                let status = (ex["status"] as? Int) ?? (ex["status_code"] as? Int)
                let badge = status.map { String($0) }
                let isErr = (status ?? 200) >= 400
                let summary = displayPath.isEmpty ? method : "\(method) \(displayPath)"
                items.append(XCLoomDevTraceHighlight(
                    symbol: "arrow.up.arrow.down",
                    text: summary,
                    badge: badge,
                    isError: isErr
                ))
            }
        }
        if let crumbs = root["ui_breadcrumbs"] as? [[String: Any]] {
            for crumb in crumbs.reversed() {
                if items.count >= maxHighlights { break }
                let kind = (crumb["kind"] as? String ?? "tap").lowercased()
                let target = (crumb["target"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if target.isEmpty { continue }
                let symbol: String
                let prefix: String
                switch kind {
                case "type":
                    symbol = "keyboard"
                    prefix = "Typed"
                case "swipe":
                    symbol = "hand.draw"
                    prefix = "Swiped"
                default:
                    symbol = "hand.tap"
                    prefix = "Tapped"
                }
                items.append(XCLoomDevTraceHighlight(
                    symbol: symbol,
                    text: "\(prefix) \(target)",
                    badge: nil,
                    isError: false
                ))
            }
        }
        return items
    }

    /// Pretty-printed scrubbed capsule, cut at `previewCharacterLimit` characters.
    static func previewText(_ capsule: Data) -> String {
        var text: String
        if let object = try? JSONSerialization.jsonObject(with: capsule),
           let pretty = xcSafeJSONData(object, options: [.prettyPrinted, .sortedKeys]) {
            text = String(decoding: pretty, as: UTF8.self)
        } else {
            text = String(decoding: capsule, as: UTF8.self)
        }
        if text.count > previewCharacterLimit {
            text = String(text.prefix(previewCharacterLimit)) + "\n…"
        }
        return text
    }
}

/// Shared geometry for Bento tiles.
enum XCLoomDevBentoMetrics {
    static let tileCornerRadius: CGFloat = 18
    static let chipCornerRadius: CGFloat = 14
    static let gap: CGFloat = 10
    static let sheetMargin: CGFloat = 20
    static let tileInsets = NSDirectionalEdgeInsets(top: 14, leading: 16, bottom: 14, trailing: 16)
    static let rowInsets = NSDirectionalEdgeInsets(top: 13, leading: 16, bottom: 13, trailing: 16)
    static let handleHoldTrigger = "edge_handle_hold"
    static let pillNanoseconds: UInt64 = 3_500_000_000
    static let pillVoiceOverNanoseconds: UInt64 = 8_000_000_000
    static let recentTraceSeconds: TimeInterval = 60
}

/// Scroll view for sheets whose content is mostly custom `UIControl` tiles and rows. UIKit does
/// not cancel touches on a `UIControl` by default, so a drag that starts on a tile would not
/// scroll; this one lets the pan win and the tile cancels its tracking instead.
@MainActor
final class XCLoomDevTileScrollView: UIScrollView {
    override func touchesShouldCancel(in view: UIView) -> Bool {
        true
    }
}

/// A rounded grouped-fill tile with a hairline edge. Tappable tiles shrink slightly on a spring
/// while pressed (or dim, with Reduce Motion on).
@MainActor
class XCLoomDevBentoTile: UIControl {
    let stack = UIStackView()
    private let customFill: UIColor?
    private let customPressedFill: UIColor?
    private var fill: UIColor { customFill ?? XCLoomDevMaterial.cardFill }
    private var pressedFill: UIColor { customPressedFill ?? XCLoomDevMaterial.cardPressedFill }
    private var topConstraint: NSLayoutConstraint?
    private var bottomLimitConstraint: NSLayoutConstraint?
    private var bottomFitConstraint: NSLayoutConstraint?
    private var leadingConstraint: NSLayoutConstraint?
    private var trailingConstraint: NSLayoutConstraint?
    var isPressable = false {
        didSet {
            stack.isUserInteractionEnabled = !isPressable
        }
    }

    /// `fill` and `pressedFill` nil: the card fills of `XCLoomDevMaterial`, which follow Reduce
    /// Transparency.
    init(fill: UIColor? = nil, pressedFill: UIColor? = nil) {
        customFill = fill
        customPressedFill = pressedFill
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        backgroundColor = self.fill
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(reduceTransparencyDidChange),
            name: UIAccessibility.reduceTransparencyStatusDidChangeNotification,
            object: nil
        )
        layer.cornerRadius = XCLoomDevBentoMetrics.tileCornerRadius
        layer.cornerCurve = .continuous
        stack.axis = .vertical
        stack.spacing = 6
        stack.isUserInteractionEnabled = true
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        let insets = XCLoomDevBentoMetrics.tileInsets
        // Content sits at the top; a tile stretched by a taller neighbour in its row keeps its
        // text there instead of centring it.
        let top = stack.topAnchor.constraint(equalTo: topAnchor, constant: insets.top)
        let bottomLimit = stack.bottomAnchor.constraint(lessThanOrEqualTo: bottomAnchor, constant: -insets.bottom)
        let bottomFit = stack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -insets.bottom)
        bottomFit.priority = UILayoutPriority(999)
        let leading = stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: insets.leading)
        let trailing = stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -insets.trailing)
        topConstraint = top
        bottomLimitConstraint = bottomLimit
        bottomFitConstraint = bottomFit
        leadingConstraint = leading
        trailingConstraint = trailing
        NSLayoutConstraint.activate([top, bottomLimit, bottomFit, leading, trailing])
        refreshHairline()
        registerForTraitChanges([
            UITraitUserInterfaceStyle.self,
            UITraitAccessibilityContrast.self,
            UITraitDisplayScale.self
        ]) { (tile: XCLoomDevBentoTile, _: UITraitCollection) in
            tile.refreshHairline()
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    @objc private func reduceTransparencyDidChange() {
        backgroundColor = isHighlighted && isPressable ? pressedFill : fill
        refreshHairline()
    }

    func setTileInsets(_ insets: NSDirectionalEdgeInsets) {
        topConstraint?.constant = insets.top
        bottomLimitConstraint?.constant = -insets.bottom
        bottomFitConstraint?.constant = -insets.bottom
        leadingConstraint?.constant = insets.leading
        trailingConstraint?.constant = -insets.trailing
    }

    private func refreshHairline() {
        let traits = traitCollection
        let high = traits.accessibilityContrast == .high
        let color: UIColor = high ? .opaqueSeparator : .separator
        layer.borderColor = color.resolvedColor(with: traits).cgColor
        // On a glass sheet the translucent fill is the card's edge; a hairline only with Increase
        // Contrast.
        let hairline = !XCLoomDevMaterial.usesGlass || high
        layer.borderWidth = hairline ? 1 / max(traits.displayScale, 1) : 0
    }

    override var isHighlighted: Bool {
        didSet {
            guard isPressable, oldValue != isHighlighted else { return }
            let pressed = isHighlighted
            XCLoomDevMotion.press(self, pressed: pressed, scale: 0.97) { [self] in
                backgroundColor = pressed ? pressedFill : fill
            }
        }
    }

    /// A plain `UIControl` sends `.touchUpInside` for a finger tap but never
    /// `.primaryActionTriggered`, so actions bind to `.touchUpInside`; VoiceOver sends the same.
    override func accessibilityActivate() -> Bool {
        guard isEnabled else { return false }
        sendActions(for: .touchUpInside)
        return true
    }
}

/// Small capsule with an SF Symbol and a short label ("Scrubbed on device", "Screenshot").
@MainActor
final class XCLoomDevBentoChip: UIView {
    private let icon = UIImageView()
    private let label = XCLoomDevType.label(.footnote, weight: .semibold)

    init(symbol: String, text: String, iconTint: UIColor) {
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        backgroundColor = .tertiarySystemFill
        layer.cornerCurve = .continuous
        icon.image = UIImage(systemName: symbol)
        icon.tintColor = iconTint
        icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .footnote, scale: .medium)
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)
        icon.isAccessibilityElement = false
        label.text = text
        label.setContentHuggingPriority(.required, for: .horizontal)
        let row = UIStackView(arrangedSubviews: [icon, label])
        row.axis = .horizontal
        row.alignment = .center
        row.spacing = 5
        row.translatesAutoresizingMaskIntoConstraints = false
        addSubview(row)
        NSLayoutConstraint.activate([
            row.topAnchor.constraint(equalTo: topAnchor, constant: 5),
            row.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -5),
            row.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 10),
            row.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -11)
        ])
        isAccessibilityElement = true
        accessibilityLabel = text
        setContentHuggingPriority(.required, for: .horizontal)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        layer.cornerRadius = min(bounds.height / 2, XCLoomDevBentoMetrics.chipCornerRadius)
    }
}

/// Lays tiles out in rows of `columns`; every tile in a row takes the height of the tallest.
@MainActor
final class XCLoomDevBentoGrid: UIView {
    private let tiles: [UIView]
    private let rows = UIStackView()
    private(set) var columns = 0

    init(tiles: [UIView]) {
        self.tiles = tiles
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        rows.axis = .vertical
        rows.spacing = XCLoomDevBentoMetrics.gap
        rows.translatesAutoresizingMaskIntoConstraints = false
        addSubview(rows)
        NSLayoutConstraint.activate([
            rows.topAnchor.constraint(equalTo: topAnchor),
            rows.bottomAnchor.constraint(equalTo: bottomAnchor),
            rows.leadingAnchor.constraint(equalTo: leadingAnchor),
            rows.trailingAnchor.constraint(equalTo: trailingAnchor)
        ])
        setColumns(2)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    func setColumns(_ count: Int) {
        let count = max(1, count)
        guard count != columns else { return }
        columns = count
        for row in rows.arrangedSubviews {
            rows.removeArrangedSubview(row)
            row.removeFromSuperview()
        }
        var index = 0
        while index < tiles.count {
            var items = Array(tiles[index..<min(index + count, tiles.count)])
            while items.count < count {
                items.append(UIView())
            }
            let row = UIStackView(arrangedSubviews: items)
            row.axis = .horizontal
            row.spacing = XCLoomDevBentoMetrics.gap
            row.distribution = .fillEqually
            row.alignment = .fill
            rows.addArrangedSubview(row)
            index += count
        }
    }

    static func columns(forWidth width: CGFloat, traits: UITraitCollection) -> Int {
        if XCLoomDevType.isAccessibilitySize(traits) {
            return 1
        }
        return width >= 280 ? 3 : 2
    }
}

/// Metric tile: crisp vertical Apple Bento rhythm (symbol -> tabular numeral -> 1-word caption),
/// collapsing to a sleek horizontal row in compact-height landscape 2-column mode.
@MainActor
final class XCLoomDevMetricTile: XCLoomDevBentoTile {
    private let icon: UIImageView
    private let valueLabel: UILabel
    private let captionLabel: UILabel
    private var compactMode: Bool?

    init(symbol: String, caption: String, value: String, identifier: String) {
        icon = UIImageView(image: UIImage(systemName: symbol))
        valueLabel = XCLoomDevType.label(.title2, weight: .semibold)
        captionLabel = XCLoomDevType.label(.footnote, weight: .medium, color: .secondaryLabel)
        super.init()
        stack.isUserInteractionEnabled = false

        icon.tintColor = .secondaryLabel
        icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .footnote, scale: .medium)
        icon.contentMode = .scaleAspectFit
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)

        valueLabel.text = value
        valueLabel.numberOfLines = 1
        valueLabel.adjustsFontSizeToFitWidth = true
        valueLabel.minimumScaleFactor = 0.78
        valueLabel.accessibilityIdentifier = "\(identifier).value"

        captionLabel.text = caption
        captionLabel.numberOfLines = 1
        captionLabel.adjustsFontSizeToFitWidth = true
        captionLabel.minimumScaleFactor = 0.85

        setCompact(false)

        isAccessibilityElement = true
        accessibilityLabel = caption
        accessibilityValue = value
        accessibilityTraits = .staticText
        accessibilityIdentifier = identifier
    }

    func setCompact(_ compact: Bool) {
        guard compact != compactMode else { return }
        compactMode = compact
        for sub in stack.arrangedSubviews {
            stack.removeArrangedSubview(sub)
            sub.removeFromSuperview()
        }
        if compact {
            setTileInsets(NSDirectionalEdgeInsets(top: 10, leading: 14, bottom: 10, trailing: 14))
            valueLabel.font = XCLoomDevType.font(.headline, weight: .semibold, monospacedDigits: true)
            valueLabel.setContentHuggingPriority(.required, for: .horizontal)
            valueLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
            captionLabel.setContentHuggingPriority(.defaultLow, for: .horizontal)
            captionLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
            let row = UIStackView(arrangedSubviews: [icon, captionLabel, valueLabel])
            row.axis = .horizontal
            row.alignment = .center
            row.spacing = 8
            stack.spacing = 0
            stack.addArrangedSubview(row)
        } else {
            setTileInsets(XCLoomDevBentoMetrics.tileInsets)
            valueLabel.font = XCLoomDevType.font(.title2, weight: .semibold, monospacedDigits: true)
            valueLabel.setContentHuggingPriority(.defaultLow, for: .horizontal)
            valueLabel.setContentCompressionResistancePriority(.defaultHigh, for: .horizontal)
            let iconRow = UIStackView(arrangedSubviews: [icon, UIView()])
            iconRow.axis = .horizontal
            iconRow.alignment = .center
            stack.spacing = 4
            stack.addArrangedSubview(iconRow)
            stack.setCustomSpacing(8, after: iconRow)
            stack.addArrangedSubview(valueLabel)
            stack.addArrangedSubview(captionLabel)
        }
    }
}

/// Tappable hub tile: a symbol, a title and one line of detail. `wide` lays it out in a row with
/// a trailing chevron; otherwise the symbol sits above the text.
@MainActor
final class XCLoomDevActionTile: XCLoomDevBentoTile {
    private let wideRow = UIStackView()
    private weak var wideChevron: UIView?

    init(
        symbol: String,
        title: String,
        detail: String,
        wide: Bool,
        enabled: Bool = true,
        accent: Bool = false,
        compact: Bool = false,
        identifier: String
    ) {
        if accent {
            super.init(
                fill: UIColor.tintColor.withAlphaComponent(0.14),
                pressedFill: UIColor.tintColor.withAlphaComponent(0.24)
            )
        } else {
            super.init()
        }
        isPressable = enabled
        isEnabled = enabled
        stack.isUserInteractionEnabled = false
        if compact {
            setTileInsets(NSDirectionalEdgeInsets(top: 10, leading: 14, bottom: 10, trailing: 14))
        }
        let icon = UIImageView(image: UIImage(systemName: symbol))
        icon.tintColor = enabled ? .tintColor : .tertiaryLabel
        icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .title3, scale: .medium)
        icon.contentMode = .scaleAspectFit
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)

        let titleLabel = XCLoomDevType.label(.subheadline, weight: .semibold, color: enabled ? .label : .secondaryLabel)
        titleLabel.text = title
        let detailLabel = XCLoomDevType.label(.footnote, color: .secondaryLabel)
        detailLabel.text = detail
        let texts = UIStackView(arrangedSubviews: [titleLabel, detailLabel])
        texts.axis = .vertical
        texts.spacing = 2
        texts.setContentHuggingPriority(.defaultLow, for: .horizontal)
        texts.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        if wide {
            let chevron = UIImageView(image: UIImage(systemName: "chevron.right"))
            chevron.tintColor = .tertiaryLabel
            chevron.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .footnote, scale: .medium)
            chevron.setContentHuggingPriority(.required, for: .horizontal)
            chevron.setContentCompressionResistancePriority(.required, for: .horizontal)
            wideRow.addArrangedSubview(icon)
            wideRow.addArrangedSubview(texts)
            wideRow.addArrangedSubview(chevron)
            wideChevron = chevron
            wideRow.spacing = 12
            stack.addArrangedSubview(wideRow)
            updateWideAxis()
            registerForTraitChanges([UITraitPreferredContentSizeCategory.self]) {
                (tile: XCLoomDevActionTile, _: UITraitCollection) in
                tile.updateWideAxis()
            }
        } else {
            let iconRow = UIStackView(arrangedSubviews: [icon, UIView()])
            iconRow.axis = .horizontal
            stack.spacing = 10
            stack.addArrangedSubview(iconRow)
            stack.addArrangedSubview(texts)
        }

        isAccessibilityElement = true
        accessibilityLabel = title
        accessibilityHint = detail
        accessibilityTraits = enabled ? .button : [.button, .notEnabled]
        accessibilityIdentifier = identifier
    }

    /// At accessibility sizes the symbol moves above the text so the text keeps the full width.
    private func updateWideAxis() {
        let large = XCLoomDevType.isAccessibilitySize(traitCollection)
        wideRow.axis = large ? .vertical : .horizontal
        wideRow.alignment = large ? .leading : .center
        wideRow.spacing = large ? 8 : 12
        wideChevron?.isHidden = large
    }
}

/// Debug actions in the hub: a ready screenshot trace (for one minute), capture, compare and pin.
@MainActor
final class XCLoomDevHubActionsView: UIView {
    struct State {
        let recentTraceAge: String?
        let canCompare: Bool
    }

    var onRecentTrace: (() -> Void)?
    var onCapture: (() -> Void)?
    var onCompare: (() -> Void)?
    var onCircle: (() -> Void)?
    private let pairRow = UIStackView()

    init(state: State, compact: Bool = false) {
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        let column = UIStackView()
        column.axis = .vertical
        column.spacing = compact ? 8 : XCLoomDevBentoMetrics.gap
        column.translatesAutoresizingMaskIntoConstraints = false
        addSubview(column)
        NSLayoutConstraint.activate([
            column.topAnchor.constraint(equalTo: topAnchor),
            column.bottomAnchor.constraint(equalTo: bottomAnchor),
            column.leadingAnchor.constraint(equalTo: leadingAnchor),
            column.trailingAnchor.constraint(equalTo: trailingAnchor)
        ])

        if let age = state.recentTraceAge {
            let ready = XCLoomDevActionTile(
                symbol: "waveform.path.ecg",
                title: "Screenshot Trace Ready",
                detail: "Tap to review · \(age)",
                wide: true,
                accent: true,
                compact: compact,
                identifier: "xcloom.dev.sheet.recent_trace"
            )
            ready.addAction(UIAction { [weak self] _ in self?.onRecentTrace?() }, for: .touchUpInside)
            column.addArrangedSubview(ready)
        }

        let capture = XCLoomDevActionTile(
            symbol: "record.circle",
            title: "Capture 15s Trace",
            detail: "Taps & network, scrubbed locally",
            wide: true,
            compact: compact,
            identifier: "xcloom.dev.sheet.blackbox"
        )
        capture.addAction(UIAction { [weak self] _ in self?.onCapture?() }, for: .touchUpInside)
        column.addArrangedSubview(capture)

        let compare = XCLoomDevActionTile(
            symbol: "square.split.2x1",
            title: "Compare",
            detail: state.canCompare ? "Before & after" : "Switch branch first",
            wide: false,
            enabled: state.canCompare,
            compact: compact,
            identifier: "xcloom.dev.sheet.compare"
        )
        compare.addAction(UIAction { [weak self] _ in self?.onCompare?() }, for: .touchUpInside)
        let circle = XCLoomDevActionTile(
            symbol: "pencil.and.scribble",
            title: "Circle & Pin",
            detail: "Mark screen & note",
            wide: false,
            compact: compact,
            identifier: "xcloom.dev.sheet.circle"
        )
        circle.addAction(UIAction { [weak self] _ in self?.onCircle?() }, for: .touchUpInside)
        pairRow.addArrangedSubview(compare)
        pairRow.addArrangedSubview(circle)
        pairRow.spacing = compact ? 8 : XCLoomDevBentoMetrics.gap
        pairRow.distribution = .fillEqually
        pairRow.alignment = .fill
        column.addArrangedSubview(pairRow)
        updateAxis()
        registerForTraitChanges([UITraitPreferredContentSizeCategory.self]) {
            (view: XCLoomDevHubActionsView, _: UITraitCollection) in
            view.updateAxis()
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    private func updateAxis() {
        pairRow.axis = XCLoomDevType.isAccessibilitySize(traitCollection) ? .vertical : .horizontal
    }
}

/// Grouped Bento card matching `XCLoomDevBentoTile` geometry (`cornerRadius = 18`, hairline border)
/// for stacked rows separated by inset hairline dividers.
@MainActor
final class XCLoomDevBentoCardGroup: UIView {
    private let rowsStack = UIStackView()

    override init(frame: CGRect) {
        super.init(frame: frame)
        translatesAutoresizingMaskIntoConstraints = false
        backgroundColor = XCLoomDevMaterial.cardFill
        layer.cornerRadius = XCLoomDevBentoMetrics.tileCornerRadius
        layer.cornerCurve = .continuous
        clipsToBounds = true
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(reduceTransparencyDidChange),
            name: UIAccessibility.reduceTransparencyStatusDidChangeNotification,
            object: nil
        )
        rowsStack.axis = .vertical
        rowsStack.spacing = 0
        rowsStack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(rowsStack)
        NSLayoutConstraint.activate([
            rowsStack.topAnchor.constraint(equalTo: topAnchor),
            rowsStack.bottomAnchor.constraint(equalTo: bottomAnchor),
            rowsStack.leadingAnchor.constraint(equalTo: leadingAnchor),
            rowsStack.trailingAnchor.constraint(equalTo: trailingAnchor)
        ])
        refreshHairline()
        registerForTraitChanges([
            UITraitUserInterfaceStyle.self,
            UITraitAccessibilityContrast.self,
            UITraitDisplayScale.self
        ]) { (card: XCLoomDevBentoCardGroup, _: UITraitCollection) in
            card.refreshHairline()
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    private func refreshHairline() {
        let traits = traitCollection
        let high = traits.accessibilityContrast == .high
        let color: UIColor = high ? .opaqueSeparator : .separator
        layer.borderColor = color.resolvedColor(with: traits).cgColor
        // On a glass sheet the translucent fill is the card's edge; a hairline only with Increase
        // Contrast.
        let hairline = !XCLoomDevMaterial.usesGlass || high
        layer.borderWidth = hairline ? 1 / max(traits.displayScale, 1) : 0
    }

    @objc private func reduceTransparencyDidChange() {
        backgroundColor = XCLoomDevMaterial.cardFill
        refreshHairline()
    }

    func setRows(_ rows: [UIView], dividerLeadingInset: CGFloat = 16) {
        for sub in rowsStack.arrangedSubviews {
            rowsStack.removeArrangedSubview(sub)
            sub.removeFromSuperview()
        }
        let scale = max(traitCollection.displayScale, 1)
        for (index, row) in rows.enumerated() {
            if index > 0 {
                let dividerWrap = UIView()
                dividerWrap.translatesAutoresizingMaskIntoConstraints = false
                dividerWrap.isUserInteractionEnabled = false
                let line = UIView()
                line.translatesAutoresizingMaskIntoConstraints = false
                line.backgroundColor = .separator
                dividerWrap.addSubview(line)
                NSLayoutConstraint.activate([
                    line.topAnchor.constraint(equalTo: dividerWrap.topAnchor),
                    line.bottomAnchor.constraint(equalTo: dividerWrap.bottomAnchor),
                    line.leadingAnchor.constraint(equalTo: dividerWrap.leadingAnchor, constant: dividerLeadingInset),
                    line.trailingAnchor.constraint(equalTo: dividerWrap.trailingAnchor),
                    line.heightAnchor.constraint(equalToConstant: 1 / scale)
                ])
                rowsStack.addArrangedSubview(dividerWrap)
            }
            rowsStack.addArrangedSubview(row)
        }
    }
}

/// Quiet uppercase section headers and secondary footers for the Bento hub.
@MainActor
enum XCLoomDevHubSectionChrome {
    static func header(_ title: String) -> UIView {
        let label = XCLoomDevType.label(.footnote, weight: .semibold, color: .secondaryLabel)
        label.text = title.uppercased()
        label.accessibilityTraits = .header
        return inset(label)
    }

    static func footer(_ text: String) -> UIView {
        let label = XCLoomDevType.label(.footnote, color: .secondaryLabel)
        label.text = text
        return inset(label)
    }

    private static func inset(_ label: UILabel) -> UIView {
        let box = UIView()
        box.translatesAutoresizingMaskIntoConstraints = false
        box.addSubview(label)
        NSLayoutConstraint.activate([
            label.topAnchor.constraint(equalTo: box.topAnchor),
            label.bottomAnchor.constraint(equalTo: box.bottomAnchor),
            label.leadingAnchor.constraint(equalTo: box.leadingAnchor, constant: 4),
            label.trailingAnchor.constraint(equalTo: box.trailingAnchor, constant: -4)
        ])
        return box
    }
}

/// A single row inside a grouped hub card (branch version, return-to-baseline, or switch banner).
@MainActor
final class XCLoomDevHubRowControl: UIControl {
    var isPressable = false

    init(
        symbol: String,
        symbolTint: UIColor = .secondaryLabel,
        title: String,
        titleWeight: UIFont.Weight = .semibold,
        titleColor: UIColor = .label,
        detail: String? = nil,
        trailingAccessory: UIView? = nil,
        pressable: Bool = true,
        enabled: Bool = true,
        identifier: String
    ) {
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        backgroundColor = .clear
        isPressable = pressable && enabled
        isEnabled = enabled

        let icon = UIImageView(image: UIImage(systemName: symbol))
        icon.tintColor = symbolTint
        icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .body, scale: .medium)
        icon.contentMode = .scaleAspectFit
        icon.translatesAutoresizingMaskIntoConstraints = false
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)
        icon.isAccessibilityElement = false
        NSLayoutConstraint.activate([
            icon.widthAnchor.constraint(greaterThanOrEqualToConstant: 24)
        ])

        let titleLabel = XCLoomDevType.label(.subheadline, weight: titleWeight, color: titleColor)
        titleLabel.text = title
        let texts = UIStackView(arrangedSubviews: [titleLabel])
        texts.axis = .vertical
        texts.spacing = 2
        texts.setContentHuggingPriority(.defaultLow, for: .horizontal)
        texts.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        if let detail, !detail.isEmpty {
            let detailLabel = XCLoomDevType.label(.footnote, color: .secondaryLabel)
            detailLabel.text = detail
            texts.addArrangedSubview(detailLabel)
        }

        var items: [UIView] = [icon, texts]
        if let accessory = trailingAccessory {
            accessory.setContentHuggingPriority(.required, for: .horizontal)
            accessory.setContentCompressionResistancePriority(.required, for: .horizontal)
            accessory.isAccessibilityElement = false
            items.append(accessory)
        }

        let row = UIStackView(arrangedSubviews: items)
        row.axis = .horizontal
        row.alignment = .center
        row.spacing = 12
        row.isUserInteractionEnabled = false
        row.translatesAutoresizingMaskIntoConstraints = false
        addSubview(row)
        let insets = XCLoomDevBentoMetrics.rowInsets
        let minHeight = heightAnchor.constraint(greaterThanOrEqualToConstant: XCLoomDevOverlayMetrics.minimumRowHeight)
        minHeight.priority = UILayoutPriority(999)
        NSLayoutConstraint.activate([
            row.topAnchor.constraint(equalTo: topAnchor, constant: insets.top),
            row.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -insets.bottom),
            row.leadingAnchor.constraint(equalTo: leadingAnchor, constant: insets.leading),
            row.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -insets.trailing),
            minHeight
        ])

        isAccessibilityElement = true
        accessibilityLabel = detail.map { "\(title), \($0)" } ?? title
        accessibilityIdentifier = identifier
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var isHighlighted: Bool {
        didSet {
            guard isPressable, oldValue != isHighlighted else { return }
            let pressed = isHighlighted
            UIView.animate(
                withDuration: pressed ? 0.1 : 0.22,
                delay: 0,
                options: [.allowUserInteraction, .beginFromCurrentState]
            ) { [self] in
                backgroundColor = pressed ? XCLoomDevMaterial.cardPressedFill : .clear
            }
        }
    }

    override func accessibilityActivate() -> Bool {
        guard isEnabled else { return false }
        sendActions(for: .touchUpInside)
        return true
    }
}

/// Switch row inside the Triggers Bento card; stacks vertically at accessibility text sizes.
@MainActor
final class XCLoomDevHubTriggerRow: UIView {
    private let row = UIStackView()

    init(title: String, detail: String, isOn: Bool, compact: Bool = false, identifier: String, onChange: @escaping @MainActor (Bool) -> Void) {
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false

        let titleLabel = XCLoomDevType.label(.subheadline, weight: .semibold)
        titleLabel.text = title
        let detailLabel = XCLoomDevType.label(.footnote, color: .secondaryLabel)
        detailLabel.text = detail
        let texts = UIStackView(arrangedSubviews: [titleLabel, detailLabel])
        texts.axis = .vertical
        texts.spacing = 2
        texts.setContentHuggingPriority(.defaultLow, for: .horizontal)
        texts.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let toggle = UISwitch()
        toggle.isOn = isOn
        toggle.setContentHuggingPriority(.required, for: .horizontal)
        toggle.setContentCompressionResistancePriority(.required, for: .horizontal)
        toggle.accessibilityLabel = title
        toggle.accessibilityHint = detail
        toggle.accessibilityIdentifier = "\(identifier).switch"
        toggle.addAction(UIAction { action in
            guard let sw = action.sender as? UISwitch else { return }
            onChange(sw.isOn)
        }, for: .valueChanged)

        row.addArrangedSubview(texts)
        row.addArrangedSubview(toggle)
        row.translatesAutoresizingMaskIntoConstraints = false
        addSubview(row)
        let insets = compact
            ? NSDirectionalEdgeInsets(top: 9, leading: 14, bottom: 9, trailing: 14)
            : XCLoomDevBentoMetrics.rowInsets
        let minHeight = heightAnchor.constraint(greaterThanOrEqualToConstant: XCLoomDevOverlayMetrics.minimumRowHeight)
        minHeight.priority = UILayoutPriority(999)
        NSLayoutConstraint.activate([
            row.topAnchor.constraint(equalTo: topAnchor, constant: insets.top),
            row.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -insets.bottom),
            row.leadingAnchor.constraint(equalTo: leadingAnchor, constant: insets.leading),
            row.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -insets.trailing),
            minHeight
        ])

        accessibilityIdentifier = identifier
        accessibilityElements = [toggle]
        updateAxis()
        registerForTraitChanges([UITraitPreferredContentSizeCategory.self]) {
            (view: XCLoomDevHubTriggerRow, _: UITraitCollection) in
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
}

/// The non-blocking "15s Trace Ready · Send" capsule shown after a system screenshot. It is the
/// only overlay part besides the handle that takes touches in `.passthrough`.
@MainActor
final class XCLoomDevTracePillView: UIControl {
    var onSend: (() -> Void)?
    var onDismiss: (() -> Void)?
    private let material = XCLoomDevMaterial.elevatedSurfaceView(cornerRadius: 22)
    private let icon = UIImageView(image: UIImage(systemName: "waveform.path.ecg"))
    private let label = UILabel()
    private let sendBadge = UIView()
    private let sendLabel = UILabel()
    private let row = UIStackView()
    private let leadingGroup = UIStackView()
    private var contentInsetsConstraints: [NSLayoutConstraint] = []
    private let dismissSwipe = UISwipeGestureRecognizer()
    private(set) var anchoredBottom = false
    private(set) var compactHeight = false

    override init(frame: CGRect) {
        super.init(frame: frame)
        translatesAutoresizingMaskIntoConstraints = false
        accessibilityIdentifier = "xcloom.dev.trace_pill"
        isAccessibilityElement = true
        accessibilityLabel = "15 second trace ready, Send"
        accessibilityHint = "Double tap to review and send it to your agent"
        accessibilityTraits = .button
        material.isUserInteractionEnabled = false
        addSubview(material)
        NSLayoutConstraint.activate([
            material.topAnchor.constraint(equalTo: topAnchor),
            material.bottomAnchor.constraint(equalTo: bottomAnchor),
            material.leadingAnchor.constraint(equalTo: leadingAnchor),
            material.trailingAnchor.constraint(equalTo: trailingAnchor)
        ])
        XCLoomDevMaterial.applyFloatingShadow(to: layer, opacity: 0.14, radius: 14, y: 5)

        icon.tintColor = XCLoomDevContrast.accentForeground
        icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .subheadline, scale: .medium)
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)
        icon.isAccessibilityElement = false

        label.adjustsFontForContentSizeCategory = true
        label.textColor = .label
        label.text = "15s Trace Ready"
        label.accessibilityIdentifier = "xcloom.dev.trace_pill.label"
        label.setContentCompressionResistancePriority(.defaultHigh, for: .horizontal)

        sendLabel.adjustsFontForContentSizeCategory = true
        sendLabel.text = "Send"
        sendLabel.textAlignment = .center
        sendLabel.translatesAutoresizingMaskIntoConstraints = false
        sendLabel.setContentHuggingPriority(.required, for: .horizontal)
        sendLabel.setContentCompressionResistancePriority(.required, for: .horizontal)

        sendBadge.translatesAutoresizingMaskIntoConstraints = false
        sendBadge.isUserInteractionEnabled = false
        sendBadge.clipsToBounds = true
        sendBadge.layer.cornerCurve = .continuous
        sendBadge.accessibilityIdentifier = "xcloom.dev.trace_pill.send"
        sendBadge.addSubview(sendLabel)
        sendBadge.setContentHuggingPriority(.required, for: .horizontal)
        sendBadge.setContentCompressionResistancePriority(.required, for: .horizontal)
        NSLayoutConstraint.activate([
            sendLabel.topAnchor.constraint(equalTo: sendBadge.topAnchor, constant: 4),
            sendLabel.bottomAnchor.constraint(equalTo: sendBadge.bottomAnchor, constant: -4),
            sendLabel.leadingAnchor.constraint(equalTo: sendBadge.leadingAnchor, constant: 12),
            sendLabel.trailingAnchor.constraint(equalTo: sendBadge.trailingAnchor, constant: -12),
            sendBadge.heightAnchor.constraint(greaterThanOrEqualToConstant: 28)
        ])

        leadingGroup.axis = .horizontal
        leadingGroup.alignment = .center
        leadingGroup.spacing = 8
        leadingGroup.isUserInteractionEnabled = false
        leadingGroup.addArrangedSubview(icon)
        leadingGroup.addArrangedSubview(label)

        row.axis = .horizontal
        row.alignment = .center
        row.spacing = 10
        row.isUserInteractionEnabled = false
        row.addArrangedSubview(leadingGroup)
        row.addArrangedSubview(sendBadge)
        row.translatesAutoresizingMaskIntoConstraints = false
        material.contentView.addSubview(row)
        contentInsetsConstraints = [
            row.topAnchor.constraint(equalTo: material.contentView.topAnchor, constant: 8),
            row.bottomAnchor.constraint(equalTo: material.contentView.bottomAnchor, constant: -8),
            row.leadingAnchor.constraint(equalTo: material.contentView.leadingAnchor, constant: 14),
            row.trailingAnchor.constraint(equalTo: material.contentView.trailingAnchor, constant: -10)
        ]
        NSLayoutConstraint.activate(contentInsetsConstraints)

        let minHeight = heightAnchor.constraint(greaterThanOrEqualToConstant: 44)
        minHeight.isActive = true

        applyAppearance()
        registerForTraitChanges([
            UITraitPreferredContentSizeCategory.self,
            UITraitUserInterfaceStyle.self,
            UITraitAccessibilityContrast.self,
            UITraitVerticalSizeClass.self
        ]) { (pill: XCLoomDevTracePillView, _: UITraitCollection) in
            pill.applyAppearance()
        }

        addAction(UIAction { [weak self] _ in self?.onSend?() }, for: .touchUpInside)
        dismissSwipe.addTarget(self, action: #selector(onSwipeDismiss))
        dismissSwipe.direction = .up
        addGestureRecognizer(dismissSwipe)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    func setAnchoredBottom(_ bottom: Bool) {
        anchoredBottom = bottom
        dismissSwipe.direction = bottom ? .down : .up
    }

    func setCompactHeight(_ compact: Bool) {
        guard compactHeight != compact else { return }
        compactHeight = compact
        applyAppearance()
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        material.layoutIfNeeded()
        material.cornerRadius = min(bounds.height / 2, 26)
        sendBadge.layer.cornerRadius = max(12, sendBadge.bounds.height / 2)
        layer.shadowPath = UIBezierPath(
            roundedRect: bounds,
            cornerRadius: material.cornerRadius
        ).cgPath
    }

    override var isHighlighted: Bool {
        didSet {
            guard oldValue != isHighlighted else { return }
            XCLoomDevMotion.press(self, pressed: isHighlighted, scale: 0.96)
        }
    }

    /// Resolves typography, stacked vs inline layout, and WCAG 2.1 AA (>= 4.5:1) Send button
    /// foreground/background colors for the active appearance, contrast, and orientation.
    private func applyAppearance() {
        let isCompact = compactHeight || traitCollection.verticalSizeClass == .compact
        let large = XCLoomDevType.isAccessibilitySize(traitCollection)
        let cap: CGFloat = isCompact ? 20 : 28
        let font = XCLoomDevType.font(.subheadline, weight: .semibold, maximumPointSize: cap)
        label.font = font
        label.numberOfLines = (large && !isCompact) ? 0 : 1
        label.lineBreakMode = .byTruncatingTail
        sendLabel.font = font

        let stackVertically = large && !isCompact
        row.axis = stackVertically ? .vertical : .horizontal
        row.alignment = .center
        row.spacing = stackVertically ? 8 : 10
        if contentInsetsConstraints.count == 4 {
            contentInsetsConstraints[0].constant = isCompact ? 6 : 8
            contentInsetsConstraints[1].constant = isCompact ? -6 : -8
            contentInsetsConstraints[2].constant = 14
            contentInsetsConstraints[3].constant = stackVertically ? -14 : -10
        }

        icon.tintColor = XCLoomDevContrast.accentForeground
        sendBadge.backgroundColor = XCLoomDevContrast.sendButtonBackground
        sendLabel.textColor = XCLoomDevContrast.sendButtonForeground
    }

    @objc private func onSwipeDismiss() {
        onDismiss?()
    }

    override func accessibilityPerformEscape() -> Bool {
        onDismiss?()
        return true
    }

    override func accessibilityActivate() -> Bool {
        sendActions(for: .touchUpInside)
        return true
    }
}

/// `.blackboxSummary`: a Bento summary of the frozen 15 seconds with Send and Discard.
@MainActor
final class XCLoomDevDiagnosticsSheetController: UIViewController, UIAdaptivePresentationControllerDelegate,
    UIScrollViewDelegate {
    static let identifierPrefix = "xcloom.dev.blackbox"
    static let fitDetent = UISheetPresentationController.Detent.Identifier("xcloom.dev.diagnostics.fit")

    private struct HighlightRowRefs {
        let row: UIStackView
        let iconWidth: NSLayoutConstraint
        let iconHeight: NSLayoutConstraint
        let text: UILabel
        let pillSpacer: UIView?
    }

    var onPrimary: (@MainActor (XCLoomDevDiagnosticsSheetController) async -> Void)?
    var onSecondary: (@MainActor () -> Void)?
    let content: XCLoomDevDiagnosticsContent
    private weak var owner: XCLoomDevEdgeHandleController?
    private let scrollView = XCLoomDevTileScrollView()
    private let contentStack = UIStackView()
    private let headerStack = UIStackView()
    private let headerDot = UIView()
    private var headerDotWidth: NSLayoutConstraint?
    private var headerDotHeight: NSLayoutConstraint?
    private let bodyStack = UIStackView()
    private var heroTile: XCLoomDevBentoTile?
    private var heroCompactWidthConstraint: NSLayoutConstraint?
    private let metricTiles: [XCLoomDevMetricTile]
    private let grid: XCLoomDevBentoGrid
    private let heroTopRow = UIStackView()
    private var highlightRows: [HighlightRowRefs] = []
    private let previewButton = UIButton(configuration: .plain())
    private let previewBox = UIView()
    private let primaryButton: UIButton
    private let secondaryButton: UIButton
    private let buttonRow = UIStackView()
    private var scrollTopConstraint: NSLayoutConstraint?
    /// Hairline above the buttons, shown only while tiles continue below the visible area.
    private let scrollEdgeLine = UIView()
    private var busy = false
    private var lastFittedHeight: CGFloat = 0

    init(content: XCLoomDevDiagnosticsContent, owner: XCLoomDevEdgeHandleController) {
        self.content = content
        self.owner = owner
        let id = Self.identifierPrefix
        let tiles = [
            XCLoomDevMetricTile(symbol: "hand.tap", caption: "Events", value: content.breadcrumbs, identifier: "\(id).row.breadcrumbs"),
            XCLoomDevMetricTile(symbol: "arrow.up.arrow.down", caption: "Requests", value: content.exchanges, identifier: "\(id).row.exchanges"),
            XCLoomDevMetricTile(symbol: "doc.text", caption: "Size", value: content.payload, identifier: "\(id).row.payload")
        ]
        metricTiles = tiles
        grid = XCLoomDevBentoGrid(tiles: tiles)
        // The buttons stay pinned under the scrolling tiles, so their text stops growing at 28 pt
        // and leaves the content most of the sheet at accessibility sizes.
        let buttonFont = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = XCLoomDevType.font(.body, weight: .semibold, maximumPointSize: 28)
            return out
        }
        var primary = XCLoomDevButtonStyle.prominent()
        primary.title = content.connectionTone == .offline ? "Queue for Agent" : "Send to Agent"
        primary.cornerStyle = .capsule
        primary.buttonSize = .large
        primary.titleTextAttributesTransformer = buttonFont
        primary.titleLineBreakMode = .byWordWrapping
        primaryButton = UIButton(configuration: primary)
        var secondary = XCLoomDevButtonStyle.glass()
        secondary.title = "Discard"
        secondary.cornerStyle = .capsule
        secondary.buttonSize = .large
        secondary.titleTextAttributesTransformer = buttonFont
        secondary.titleLineBreakMode = .byWordWrapping
        secondary.baseForegroundColor = .systemRed
        secondaryButton = UIButton(configuration: secondary)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        let id = Self.identifierPrefix
        view.accessibilityIdentifier = "\(id).sheet"
        XCLoomDevSheetStyle.applyGroupedBackground(to: view)

        scrollView.backgroundColor = .clear
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.alwaysBounceVertical = false
        scrollView.contentInsetAdjustmentBehavior = .never
        contentStack.axis = .vertical
        contentStack.spacing = XCLoomDevBentoMetrics.gap
        contentStack.translatesAutoresizingMaskIntoConstraints = false
        scrollView.addSubview(contentStack)

        let header = makeHeader()
        let hero = makeHero()
        heroTile = hero

        bodyStack.axis = .vertical
        bodyStack.spacing = XCLoomDevBentoMetrics.gap
        bodyStack.alignment = .fill
        bodyStack.addArrangedSubview(hero)
        bodyStack.addArrangedSubview(grid)
        heroCompactWidthConstraint = hero.widthAnchor.constraint(equalTo: bodyStack.widthAnchor, multiplier: 0.62)

        contentStack.addArrangedSubview(header)
        contentStack.setCustomSpacing(14, after: header)
        contentStack.addArrangedSubview(bodyStack)

        primaryButton.accessibilityIdentifier = "\(id).primary"
        secondaryButton.accessibilityIdentifier = "\(id).secondary"
        primaryButton.addTarget(self, action: #selector(onPrimaryTapped), for: .touchUpInside)
        secondaryButton.addTarget(self, action: #selector(onSecondaryTapped), for: .touchUpInside)
        buttonRow.spacing = 12
        buttonRow.distribution = .fillEqually
        buttonRow.translatesAutoresizingMaskIntoConstraints = false

        scrollView.delegate = self
        scrollEdgeLine.translatesAutoresizingMaskIntoConstraints = false
        scrollEdgeLine.backgroundColor = .separator
        scrollEdgeLine.alpha = 0
        scrollEdgeLine.isUserInteractionEnabled = false
        view.addSubview(scrollView)
        view.addSubview(scrollEdgeLine)
        view.addSubview(buttonRow)
        let margin = XCLoomDevBentoMetrics.sheetMargin
        let topConstraint = scrollView.topAnchor.constraint(
            equalTo: view.topAnchor,
            constant: XCLoomDevOverlayMetrics.grabberClearance
        )
        scrollTopConstraint = topConstraint
        let bottom = buttonRow.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -8)
        bottom.priority = .defaultHigh
        NSLayoutConstraint.activate([
            topConstraint,
            scrollView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: buttonRow.topAnchor, constant: -10),
            scrollEdgeLine.bottomAnchor.constraint(equalTo: scrollView.bottomAnchor),
            scrollEdgeLine.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scrollEdgeLine.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scrollEdgeLine.heightAnchor.constraint(equalToConstant: 1 / max(traitCollection.displayScale, 1)),
            contentStack.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 6),
            contentStack.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -6),
            contentStack.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: margin),
            contentStack.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -margin),
            buttonRow.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: margin),
            buttonRow.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -margin),
            buttonRow.bottomAnchor.constraint(lessThanOrEqualTo: view.bottomAnchor, constant: -16),
            bottom
        ])

        updateAxes(using: effectiveTraits())
        registerForTraitChanges([
            UITraitPreferredContentSizeCategory.self,
            UITraitVerticalSizeClass.self,
            UITraitAccessibilityContrast.self,
            UITraitUserInterfaceStyle.self
        ]) { (controller: XCLoomDevDiagnosticsSheetController, _: UITraitCollection) in
            XCLoomDevSheetStyle.syncSheetPresentation(controller)
            controller.updateAxes(using: controller.effectiveTraits())
            controller.lastFittedHeight = 0
            controller.view.setNeedsLayout()
        }
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(onReduceTransparencyDidChange),
            name: UIAccessibility.reduceTransparencyStatusDidChangeNotification,
            object: nil
        )
    }

    @objc private func onReduceTransparencyDidChange() {
        XCLoomDevSheetStyle.syncSheetPresentation(self)
    }

    private func effectiveTraits() -> UITraitCollection {
        if view.window != nil {
            return traitCollection
        }
        return presentingViewController?.traitCollection ?? traitCollection
    }

    private func isCompactHeight(for traits: UITraitCollection) -> Bool {
        traits.verticalSizeClass == .compact && !XCLoomDevType.isAccessibilitySize(traits)
    }

    private func topClearance(forFormSheet: Bool, compactHeight: Bool) -> CGFloat {
        if forFormSheet { return 10 }
        if compactHeight { return 12 }
        return XCLoomDevOverlayMetrics.grabberClearance
    }

    override func viewWillLayoutSubviews() {
        super.viewWillLayoutSubviews()
        let traits = effectiveTraits()
        let compact = isCompactHeight(for: traits)
        let isForm = xcloomPresentedAsCard
        updateAxes(using: traits)
        scrollTopConstraint?.constant = topClearance(forFormSheet: isForm, compactHeight: compact)
        if !isForm, let host = presentingViewController {
            let desiredWidth: CGFloat = compact ? min(620, max(360, host.view.bounds.width - 64)) : 0
            if abs(preferredContentSize.width - desiredWidth) > 1 {
                preferredContentSize = CGSize(width: desiredWidth, height: 0)
            }
        }
        if compact {
            grid.setColumns(1)
        } else {
            grid.setColumns(XCLoomDevBentoGrid.columns(
                forWidth: contentWidth(for: view.bounds.width, card: xcloomPresentedAsCard, compactHeight: compact),
                traits: traits
            ))
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        updateScrollEdge()
        let isForm = xcloomPresentedAsCard
        let traits = effectiveTraits()
        let compact = isCompactHeight(for: traits)
        let fitted = fittingHeight(forFormSheet: isForm, compactHeight: compact)
        if abs(fitted - lastFittedHeight) > 1 {
            lastFittedHeight = fitted
            if isForm, let host = presentingViewController {
                let maxH = max(340, host.view.bounds.height - 96)
                let width = owner?.wideCardWidth(410) ?? min(410, max(320, host.view.bounds.width - 48))
                preferredContentSize = CGSize(width: width, height: min(fitted, maxH))
            }
            if let sheet = sheetPresentationController {
                XCLoomDevMotion.sheetChanges(sheet) {
                    sheet.invalidateDetents()
                }
            }
        }
    }

    func scrollViewDidScroll(_ scrollView: UIScrollView) {
        updateScrollEdge()
    }

    private func updateScrollEdge() {
        let hidden = scrollView.contentOffset.y + scrollView.bounds.height >= scrollView.contentSize.height - 1
        let alpha: CGFloat = hidden ? 0 : 1
        if scrollEdgeLine.alpha != alpha {
            scrollEdgeLine.alpha = alpha
        }
    }

    private func contentWidth(for viewWidth: CGFloat, card: Bool, compactHeight: Bool) -> CGFloat {
        let safe = XCLoomDevSheetStyle.horizontalSafeInset(of: self, owner: owner, card: card, compactHeight: compactHeight)
        return max(0, viewWidth - safe - 2 * XCLoomDevBentoMetrics.sheetMargin)
    }

    /// Height the sheet needs to show everything without scrolling (bottom safe area excluded,
    /// as sheet detent heights are).
    func fittingHeight(
        forWidth explicitWidth: CGFloat? = nil,
        forFormSheet: Bool? = nil,
        compactHeight: Bool? = nil
    ) -> CGFloat {
        loadViewIfNeeded()
        let traits = effectiveTraits()
        let isForm = forFormSheet ?? xcloomPresentedAsCard
        let compact = compactHeight ?? isCompactHeight(for: traits)
        updateAxes(using: traits, compactOverride: compact)
        let width: CGFloat
        if let explicitWidth, explicitWidth > 0 {
            width = explicitWidth
        } else if view.bounds.width > 0 {
            width = view.bounds.width
        } else {
            let canvasW = presentingViewController?.view.bounds.width ?? 390
            if isForm {
                width = owner?.wideCardWidth(410) ?? min(410, max(320, canvasW - 48))
            } else if compact {
                width = min(620, max(360, canvasW - 64))
            } else {
                width = canvasW
            }
        }
        let inner = contentWidth(for: width, card: isForm, compactHeight: compact)
        if compact {
            grid.setColumns(1)
        } else {
            grid.setColumns(XCLoomDevBentoGrid.columns(forWidth: inner, traits: traits))
        }
        let contentHeight = contentStack.systemLayoutSizeFitting(
            CGSize(width: inner, height: UIView.layoutFittingCompressedSize.height),
            withHorizontalFittingPriority: .required,
            verticalFittingPriority: .fittingSizeLevel
        ).height
        let buttonsHeight = buttonRow.systemLayoutSizeFitting(
            CGSize(width: inner, height: UIView.layoutFittingCompressedSize.height),
            withHorizontalFittingPriority: .required,
            verticalFittingPriority: .fittingSizeLevel
        ).height
        let clearance = topClearance(forFormSheet: isForm, compactHeight: compact)
        // A card has no bottom safe area, so the buttons keep their 16 pt floor to the edge.
        let bottomInset: CGFloat = isForm ? 16 : 8
        return ceil(clearance + 6 + contentHeight + 6 + 10 + buttonsHeight + bottomInset)
    }

    private func updateAxes(using traits: UITraitCollection, compactOverride: Bool? = nil) {
        let large = XCLoomDevType.isAccessibilitySize(traits)
        let compact = compactOverride ?? (traits.verticalSizeClass == .compact && !large)

        buttonRow.axis = large ? .vertical : .horizontal
        for button in [primaryButton, secondaryButton] {
            buttonRow.removeArrangedSubview(button)
            button.removeFromSuperview()
        }
        if large {
            buttonRow.addArrangedSubview(primaryButton)
            buttonRow.addArrangedSubview(secondaryButton)
        } else {
            buttonRow.addArrangedSubview(secondaryButton)
            buttonRow.addArrangedSubview(primaryButton)
        }

        heroTopRow.axis = large ? .vertical : .horizontal
        heroTopRow.alignment = large ? .leading : .center

        let metrics = UIFontMetrics(forTextStyle: .subheadline)
        let dotSize = round(min(metrics.scaledValue(for: 7, compatibleWith: traits), 14))
        headerDotWidth?.constant = dotSize
        headerDotHeight?.constant = dotSize
        headerDot.layer.cornerRadius = dotSize / 2

        let iconSize = round(min(metrics.scaledValue(for: 16, compatibleWith: traits), 32))
        for item in highlightRows {
            item.iconWidth.constant = iconSize
            item.iconHeight.constant = iconSize
            item.row.axis = large ? .vertical : .horizontal
            item.row.alignment = large ? .fill : .center
            item.row.spacing = large ? 4 : 8
            item.text.numberOfLines = large ? 0 : 1
            item.text.lineBreakMode = large ? .byWordWrapping : .byTruncatingTail
            item.pillSpacer?.isHidden = !large
        }

        headerStack.axis = compact ? .horizontal : .vertical
        headerStack.alignment = compact ? .firstBaseline : .fill
        headerStack.spacing = compact ? 10 : 4
        if let first = contentStack.arrangedSubviews.first {
            contentStack.setCustomSpacing(compact ? 8 : 14, after: first)
        }

        bodyStack.axis = compact ? .horizontal : .vertical
        bodyStack.alignment = compact ? .top : .fill
        heroCompactWidthConstraint?.isActive = compact
        heroTile?.setTileInsets(compact
            ? NSDirectionalEdgeInsets(top: 11, leading: 14, bottom: 11, trailing: 14)
            : XCLoomDevBentoMetrics.tileInsets)
        for tile in metricTiles {
            tile.setCompact(compact)
        }
    }

    // MARK: Building

    private func makeHeader() -> UIView {
        let title = XCLoomDevType.label(.title2, weight: .bold)
        title.text = "Send 15s Trace"
        title.accessibilityTraits = .header
        title.accessibilityIdentifier = "\(Self.identifierPrefix).title"
        title.setContentHuggingPriority(.required, for: .horizontal)

        headerDot.translatesAutoresizingMaskIntoConstraints = false
        headerDot.layer.cornerRadius = 3.5
        headerDot.backgroundColor = XCLoomDevConnectionSummary(tone: content.connectionTone, subtitle: content.connection).dotColor
        let dotW = headerDot.widthAnchor.constraint(equalToConstant: 7)
        let dotH = headerDot.heightAnchor.constraint(equalToConstant: 7)
        headerDotWidth = dotW
        headerDotHeight = dotH
        NSLayoutConstraint.activate([dotW, dotH])

        let subtitle = XCLoomDevType.label(.subheadline, color: .secondaryLabel)
        subtitle.text = content.headerSubtitle
        subtitle.accessibilityIdentifier = "\(Self.identifierPrefix).subtitle"

        let subRow = UIStackView(arrangedSubviews: [headerDot, XCLoomDevType.wrapped(subtitle)])
        subRow.axis = .horizontal
        subRow.alignment = .center
        subRow.spacing = 6

        headerStack.axis = .vertical
        headerStack.spacing = 4
        headerStack.addArrangedSubview(title)
        headerStack.addArrangedSubview(subRow)
        return headerStack
    }

    private func makeHero() -> XCLoomDevBentoTile {
        let hero = XCLoomDevBentoTile()
        hero.stack.spacing = 10
        hero.stack.isUserInteractionEnabled = true
        hero.isAccessibilityElement = false
        hero.accessibilityIdentifier = "\(Self.identifierPrefix).row.branch"

        let eyebrow = XCLoomDevType.label(.footnote, weight: .semibold, color: .secondaryLabel)
        eyebrow.text = "Included"
        eyebrow.numberOfLines = 1
        eyebrow.setContentHuggingPriority(.defaultLow, for: .horizontal)

        let badge = XCLoomDevBentoChip(
            symbol: "lock.shield.fill",
            text: content.privacyBadgeText,
            iconTint: .systemGreen
        )
        badge.accessibilityIdentifier = "\(Self.identifierPrefix).privacy"

        heroTopRow.addArrangedSubview(eyebrow)
        heroTopRow.addArrangedSubview(badge)
        heroTopRow.spacing = 8
        hero.stack.addArrangedSubview(heroTopRow)

        let listStack = UIStackView()
        listStack.axis = .vertical
        listStack.spacing = 8
        if content.highlights.isEmpty {
            let empty = XCLoomDevType.label(.subheadline, color: .secondaryLabel)
            empty.text = "Current screen only · no recent activity"
            listStack.addArrangedSubview(empty)
        } else {
            for item in content.highlights {
                listStack.addArrangedSubview(makeHighlightRow(item))
            }
        }
        hero.stack.addArrangedSubview(listStack)

        let divider = UIView()
        divider.translatesAutoresizingMaskIntoConstraints = false
        divider.backgroundColor = .separator
        divider.heightAnchor.constraint(equalToConstant: 1 / max(traitCollection.displayScale, 1)).isActive = true
        hero.stack.addArrangedSubview(divider)

        var config = UIButton.Configuration.plain()
        config.title = "Inspect JSON"
        config.baseForegroundColor = .tintColor
        config.image = UIImage(systemName: "chevron.down")
        config.imagePlacement = .trailing
        config.imagePadding = 5
        config.preferredSymbolConfigurationForImage = UIImage.SymbolConfiguration(textStyle: .caption1, scale: .medium)
        config.contentInsets = NSDirectionalEdgeInsets(top: 4, leading: 0, bottom: 2, trailing: 0)
        config.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = XCLoomDevType.font(.footnote, weight: .semibold)
            return out
        }
        previewButton.configuration = config
        previewButton.contentHorizontalAlignment = .leading
        previewButton.accessibilityIdentifier = "\(Self.identifierPrefix).preview_toggle"
        previewButton.accessibilityValue = "Collapsed"
        previewButton.addTarget(self, action: #selector(onTogglePreview), for: .touchUpInside)
        hero.stack.addArrangedSubview(previewButton)

        configurePreviewBox()
        previewBox.isHidden = true
        hero.stack.addArrangedSubview(previewBox)
        return hero
    }

    private func makeHighlightRow(_ item: XCLoomDevTraceHighlight) -> UIView {
        let icon = UIImageView(image: UIImage(systemName: item.symbol))
        icon.tintColor = item.isError ? .systemRed : .secondaryLabel
        icon.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .footnote, scale: .medium)
        icon.contentMode = .scaleAspectFit
        icon.translatesAutoresizingMaskIntoConstraints = false
        icon.setContentHuggingPriority(.required, for: .horizontal)
        icon.setContentCompressionResistancePriority(.required, for: .horizontal)
        let iconW = icon.widthAnchor.constraint(equalToConstant: 16)
        let iconH = icon.heightAnchor.constraint(equalToConstant: 16)
        NSLayoutConstraint.activate([iconW, iconH])

        let text = XCLoomDevType.label(.subheadline, weight: .medium, color: .label)
        text.text = item.text
        text.numberOfLines = 1
        text.lineBreakMode = .byTruncatingTail
        let textBox = XCLoomDevType.wrapped(text)
        textBox.setContentHuggingPriority(.init(100), for: .horizontal)
        textBox.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let leadingLine = UIStackView(arrangedSubviews: [icon, textBox])
        leadingLine.axis = .horizontal
        leadingLine.alignment = .center
        leadingLine.spacing = 8

        var views: [UIView] = [leadingLine]
        var pillSpacer: UIView?
        if let code = item.badge {
            let statusLabel = XCLoomDevType.label(.caption2, weight: .semibold, color: item.isError ? .systemRed : .secondaryLabel, monospaced: true)
            statusLabel.text = code
            statusLabel.numberOfLines = 1
            statusLabel.setContentHuggingPriority(.required, for: .horizontal)
            statusLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
            let pill = UIView()
            pill.translatesAutoresizingMaskIntoConstraints = false
            pill.backgroundColor = item.isError ? UIColor.systemRed.withAlphaComponent(0.14) : .tertiarySystemFill
            pill.layer.cornerRadius = 6
            pill.layer.cornerCurve = .continuous
            statusLabel.translatesAutoresizingMaskIntoConstraints = false
            pill.addSubview(statusLabel)
            NSLayoutConstraint.activate([
                statusLabel.topAnchor.constraint(equalTo: pill.topAnchor, constant: 2),
                statusLabel.bottomAnchor.constraint(equalTo: pill.bottomAnchor, constant: -2),
                statusLabel.leadingAnchor.constraint(equalTo: pill.leadingAnchor, constant: 6),
                statusLabel.trailingAnchor.constraint(equalTo: pill.trailingAnchor, constant: -6)
            ])
            pill.setContentHuggingPriority(.required, for: .horizontal)
            pill.setContentCompressionResistancePriority(.required, for: .horizontal)

            let spacer = UIView()
            spacer.isHidden = true
            spacer.setContentHuggingPriority(.init(50), for: .horizontal)
            pillSpacer = spacer

            let badgeLine = UIStackView(arrangedSubviews: [pill, spacer])
            badgeLine.axis = .horizontal
            badgeLine.alignment = .center
            badgeLine.setContentHuggingPriority(.required, for: .horizontal)
            badgeLine.setContentCompressionResistancePriority(.required, for: .horizontal)
            views.append(badgeLine)
        }
        let row = UIStackView(arrangedSubviews: views)
        row.axis = .horizontal
        row.alignment = .center
        row.spacing = 8
        highlightRows.append(HighlightRowRefs(
            row: row,
            iconWidth: iconW,
            iconHeight: iconH,
            text: text,
            pillSpacer: pillSpacer
        ))
        return row
    }

    private func configurePreviewBox() {
        previewBox.translatesAutoresizingMaskIntoConstraints = false
        previewBox.backgroundColor = .tertiarySystemFill
        previewBox.layer.cornerRadius = 12
        previewBox.layer.cornerCurve = .continuous
        previewBox.isAccessibilityElement = false

        let caption = XCLoomDevType.label(.caption1, weight: .semibold, color: .secondaryLabel)
        caption.text = "SCRUBBED JSON"
        let body = XCLoomDevType.label(.caption1, color: .secondaryLabel, monospaced: true)
        body.text = content.preview
        body.lineBreakMode = .byCharWrapping
        body.accessibilityIdentifier = "\(Self.identifierPrefix).preview"

        let stack = UIStackView(arrangedSubviews: [caption, body])
        stack.axis = .vertical
        stack.spacing = 6
        stack.translatesAutoresizingMaskIntoConstraints = false
        previewBox.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: previewBox.topAnchor, constant: 10),
            stack.bottomAnchor.constraint(equalTo: previewBox.bottomAnchor, constant: -10),
            stack.leadingAnchor.constraint(equalTo: previewBox.leadingAnchor, constant: 12),
            stack.trailingAnchor.constraint(equalTo: previewBox.trailingAnchor, constant: -12)
        ])
    }

    // MARK: Actions

    @objc private func onTogglePreview() {
        let expand = previewBox.isHidden
        var config = previewButton.configuration
        config?.title = expand ? "Hide JSON" : "Inspect JSON"
        config?.image = UIImage(systemName: expand ? "chevron.up" : "chevron.down")
        previewButton.configuration = config
        previewButton.accessibilityValue = expand ? "Expanded" : "Collapsed"
        let change: @MainActor @Sendable () -> Void = { [self] in
            previewBox.isHidden = !expand
            previewBox.alpha = expand ? 1 : 0
            lastFittedHeight = 0
            view.layoutIfNeeded()
        }
        XCLoomDevMotion.animate(springDuration: 0.35, reduced: .instant, animations: change)
        if let sheet = sheetPresentationController {
            XCLoomDevMotion.sheetChanges(sheet) {
                if sheet.detents.count > 1 {
                    sheet.selectedDetentIdentifier = expand ? .large : Self.fitDetent
                }
                sheet.invalidateDetents()
            }
        }
        if expand {
            DispatchQueue.main.async { [self] in
                scrollView.scrollRectToVisible(
                    previewBox.convert(previewBox.bounds, to: scrollView),
                    animated: !XCLoomDevMotion.isReduced
                )
            }
            UIAccessibility.post(notification: .layoutChanged, argument: previewBox)
        }
    }

    func setBusy(_ isBusy: Bool) {
        busy = isBusy
        isModalInPresentation = isBusy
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
        owner?.sheetWasDismissedByUser(.blackboxSummary)
    }
}

// MARK: - Controller: triggers, trace pill and the diagnostics sheet

extension XCLoomDevEdgeHandleController {
    /// A system screenshot was taken. Freezes the last 15 seconds and offers them in a passive
    /// pill; it never opens a sheet. Does nothing when the Screenshot Quick-Pill switch is off.
    public func handleSystemScreenshot() {
        guard XCLoomDevCaptureTriggerPreferences.screenshotQuickPillEnabled else { return }
        let frozen = XCLoomDeviceFlightRecorder.shared.freezeBlackbox(trigger: "user_screenshot")
        offerScreenshotTrace(frozen)
    }

    /// Keeps `frozen` for one minute and, when the user is not busy in the overlay, shows the
    /// trace pill for a few seconds.
    func offerScreenshotTrace(_ frozen: XCLoomFrozenBlackbox) {
        rememberRecentTrace(frozen)
        actionSheet?.reloadContent()
        guard interactionMode == .passthrough, overlayWindow != nil else { return }
        showTracePill()
    }

    /// Freezes the last 15 seconds from a long press on the handle and opens the sheet.
    func captureFromHandleHold() {
        let frozen = XCLoomDeviceFlightRecorder.shared.freezeBlackbox(trigger: XCLoomDevBentoMetrics.handleHoldTrigger)
        presentBlackboxConfirmation(frozen)
    }

    var recentTraceAgeDescription: String? {
        guard let recent = recentTrace,
              Date().timeIntervalSince(recent.capturedAt) < XCLoomDevBentoMetrics.recentTraceSeconds else {
            return nil
        }
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .full
        formatter.dateTimeStyle = .named
        return formatter.localizedString(for: recent.capturedAt, relativeTo: Date())
    }

    private func rememberRecentTrace(_ frozen: XCLoomFrozenBlackbox) {
        recentTrace = XCLoomDevRecentTrace(frozen: frozen, capturedAt: Date())
        recentTraceExpiry?.cancel()
        recentTraceExpiry = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(XCLoomDevBentoMetrics.recentTraceSeconds * 1_000_000_000))
            guard !Task.isCancelled, let self = self else { return }
            self.recentTrace = nil
            self.actionSheet?.reloadContent()
        }
    }

    /// Drops the remembered screenshot trace once it was sent or discarded.
    func forgetRecentTrace(matching frozen: XCLoomFrozenBlackbox?) {
        guard let recent = recentTrace else { return }
        if let frozen = frozen, frozen.summary != recent.frozen.summary {
            return
        }
        recentTrace = nil
        recentTraceExpiry?.cancel()
        recentTraceExpiry = nil
    }

    /// Opens the sheet for the remembered screenshot trace (pill tap or hub tile).
    func openRecentTrace() {
        dismissTracePill(animated: true)
        guard let recent = recentTrace else { return }
        presentBlackboxConfirmation(recent.frozen)
    }

    func tracePillAcceptsTouch(atWindowPoint point: CGPoint) -> Bool {
        guard let pill = tracePill, let win = overlayWindow, pill.superview != nil, !pill.isHidden, pill.alpha > 0.01 else {
            return false
        }
        return pill.convert(pill.bounds, to: win).contains(point)
    }

    private func showTracePill() {
        guard let root = overlayWindow?.rootViewController?.view else { return }
        dismissTracePill(animated: false)
        toastTask?.cancel()
        activeToast?.removeFromSuperview()
        let pill = XCLoomDevTracePillView()
        pill.onSend = { [weak self] in
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            self?.openRecentTrace()
        }
        pill.onDismiss = { [weak self] in
            self?.dismissTracePill(animated: true)
        }
        root.addSubview(pill)
        capsuleGuide.update(anchor: handleView.center)
        let guide = capsuleGuide.guide
        let maxW = pill.widthAnchor.constraint(lessThanOrEqualTo: guide.widthAnchor, constant: -32)
        NSLayoutConstraint.activate([
            pill.centerXAnchor.constraint(equalTo: guide.centerXAnchor),
            maxW,
            pill.widthAnchor.constraint(lessThanOrEqualToConstant: 440)
        ])
        tracePill = pill
        tracePillMaxWidthConstraint = maxW
        layoutTracePill()
        root.layoutIfNeeded()
        let slideOffset: CGFloat = pill.anchoredBottom ? 14 : -14
        XCLoomDevMotion.enter(
            pill,
            from: CGAffineTransform(translationX: 0, y: slideOffset).scaledBy(x: 0.96, y: 0.96),
            springDuration: 0.45,
            bounce: 0.2
        )
        UIAccessibility.post(notification: .announcement, argument: "15-second trace ready. Open XCLoom Dev Tools to send.")
        scheduleTracePillDismissal(
            after: UIAccessibility.isVoiceOverRunning
                ? XCLoomDevBentoMetrics.pillVoiceOverNanoseconds
                : XCLoomDevBentoMetrics.pillNanoseconds
        )
    }

    /// Re-anchors the active trace pill across portrait/landscape rotations and keeps horizontal
    /// clearance from the edge handle inside the safe area.
    func layoutTracePill() {
        guard let pill = tracePill, let root = overlayWindow?.rootViewController?.view else { return }
        let wantsBottom = root.traitCollection.verticalSizeClass == .compact
            || (root.bounds.width > root.bounds.height && root.bounds.height <= 460)
        let wasBottom = pill.anchoredBottom
        pill.setAnchoredBottom(wantsBottom)
        pill.setCompactHeight(wantsBottom)
        let guide = capsuleGuide.guide
        let expectedAttr: NSLayoutConstraint.Attribute = wantsBottom ? .bottom : .top
        let needsVerticalRebuild = tracePillVerticalConstraint == nil
            || wasBottom != wantsBottom
            || tracePillVerticalConstraint?.isActive != true
            || tracePillVerticalConstraint?.firstAttribute != expectedAttr
        if needsVerticalRebuild {
            tracePillVerticalConstraint?.isActive = false
            let vertical = wantsBottom
                ? pill.bottomAnchor.constraint(equalTo: guide.bottomAnchor, constant: -12)
                : pill.topAnchor.constraint(equalTo: guide.topAnchor, constant: 8)
            vertical.isActive = true
            tracePillVerticalConstraint = vertical
        }
        // Leave symmetric room inside `guide` so the centered capsule never collides with the
        // docked/floating edge handle in compact landscape or portrait.
        let handleVisible = !handleView.isHidden && handleView.superview != nil
        let sideClearance: CGFloat = handleVisible ? (XCLoomDevOverlayMetrics.hitWidth + 12) : 16
        let totalInset = min(max(32, sideClearance * 2), max(32, capsuleGuide.region.width - 180))
        tracePillMaxWidthConstraint?.constant = -totalInset
    }

    private func scheduleTracePillDismissal(after nanoseconds: UInt64) {
        tracePillTask?.cancel()
        tracePillTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: nanoseconds)
            guard !Task.isCancelled, let self = self, let pill = self.tracePill else { return }
            if pill.isTracking {
                // A finger is on it; wait for the tap to finish.
                self.scheduleTracePillDismissal(after: 1_000_000_000)
                return
            }
            self.dismissTracePill(animated: true)
        }
    }

    func dismissTracePill(animated: Bool) {
        tracePillTask?.cancel()
        tracePillTask = nil
        tracePillVerticalConstraint?.isActive = false
        tracePillVerticalConstraint = nil
        tracePillMaxWidthConstraint = nil
        guard let pill = tracePill else { return }
        tracePill = nil
        pill.isUserInteractionEnabled = false
        guard animated else {
            pill.removeFromSuperview()
            return
        }
        let dismissOffset: CGFloat = pill.anchoredBottom ? 10 : -10
        XCLoomDevMotion.exit(pill, toward: CGAffineTransform(translationX: 0, y: dismissOffset)) {
            pill.removeFromSuperview()
        }
    }

    static func diagnosticsContent(_ frozen: XCLoomFrozenBlackbox, owner: XCLoomDevEdgeHandleController) -> XCLoomDevDiagnosticsContent {
        XCLoomDevDiagnosticsContent.make(
            frozen,
            branchName: owner.displayName(forBranchId: frozen.summary.branchId),
            connection: owner.connectionSummary
        )
    }

    /// Presents the Bento sheet for `pendingBlackbox`, sized to its content.
    func presentDiagnosticsSheet() {
        guard let pending = pendingBlackbox else { return }
        actionSheet = nil
        let sheet = XCLoomDevDiagnosticsSheetController(content: Self.diagnosticsContent(pending, owner: self), owner: self)
        sheet.onPrimary = { [weak self] sheet in
            await self?.sendPendingBlackbox(from: sheet)
        }
        sheet.onSecondary = { [weak self] in
            self?.forgetRecentTrace(matching: self?.pendingBlackbox)
            self?.discardPendingBlackbox()
            self?.dismissPresented {
                self?.setMode(.passthrough)
            }
        }
        let traits = rootViewController.traitCollection
        let isAX = XCLoomDevType.isAccessibilitySize(traits)
        let isCompactH = traits.verticalSizeClass == .compact && !isAX
        let isWide = isWideFoldCanvas
        let canvas = rootViewController.view.bounds.size
        let targetWidth: CGFloat
        if isWide {
            targetWidth = wideCardWidth(410)
        } else if isCompactH {
            targetWidth = min(620, max(360, canvas.width - 64))
        } else {
            targetWidth = canvas.width
        }
        let fit = UISheetPresentationController.Detent.custom(identifier: XCLoomDevDiagnosticsSheetController.fitDetent) {
            [weak sheet, weak self] context in
            MainActor.assumeIsolated {
                guard let sheet = sheet else { return nil }
                let hostTraits = self?.rootViewController.traitCollection ?? sheet.traitCollection
                let compact = hostTraits.verticalSizeClass == .compact && !XCLoomDevType.isAccessibilitySize(hostTraits)
                let canvasW = self?.rootViewController.view.bounds.width ?? 390
                let w: CGFloat
                if sheet.view.bounds.width > 0 {
                    w = sheet.view.bounds.width
                } else if compact {
                    w = min(620, max(360, canvasW - 64))
                } else {
                    w = canvasW
                }
                return min(sheet.fittingHeight(forWidth: w, forFormSheet: false, compactHeight: compact), context.maximumDetentValue)
            }
        }
        setMode(.blackboxSummary)
        sheet.preferredContentSize = (isWide || isCompactH) ? CGSize(width: targetWidth, height: 0) : .zero
        let fittedH = sheet.fittingHeight(forWidth: targetWidth, forFormSheet: isWide, compactHeight: isCompactH)
        presentAsSheet(
            sheet,
            detents: isAX ? [.large()] : [fit, .large()],
            startLarge: isAX,
            preferredCardSize: CGSize(width: targetWidth, height: fittedH + 16)
        )
    }

    func sendPendingBlackbox(from sheet: XCLoomDevDiagnosticsSheetController) async {
        sheet.setBusy(true)
        forgetRecentTrace(matching: pendingBlackbox)
        let result = await confirmPendingBlackboxPush()
        let delivery = Self.describeDelivery(result, online: "Trace Sent", queued: "Queued Offline", failed: "Trace Not Saved")
        UINotificationFeedbackGenerator().notificationOccurred(delivery.tone == .failure ? .error : .success)
        dismissPresented { [weak self] in
            self?.setMode(.passthrough)
            self?.showToast(delivery.title, detail: delivery.detail, tone: delivery.tone)
        }
    }
}
#endif
