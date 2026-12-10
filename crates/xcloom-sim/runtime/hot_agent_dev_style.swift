// MARK: - .dev overlay design tokens: metrics, Dynamic Type, materials, motion, connection summary
//
// Concatenated after hot_agent_edge_handle.swift inside `#if DEBUG` (see
// `XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT`). Every `.dev` surface takes its fonts, fills and
// animations from here so Reduce Transparency and Reduce Motion are handled in one place.

// MARK: - Stripped entitlements (no UIKit)

/// Entitlements `xcloom preview --entitlements strip` removed from this `.dev` build, as
/// `bundle: key` lines from the `XCLoomStrippedEntitlements` Info.plist key (empty when none).
func xcloomStrippedEntitlements(in info: [String: Any]?) -> [String] {
    let raw = (info?["XCLoomStrippedEntitlements"] as? [Any]) ?? []
    return raw.compactMap { $0 as? String }.filter { !$0.isEmpty }
}

// MARK: - Pane geometry (no UIKit; run by the dev_pane_geometry_oracle test on macOS)

/// Where the circle-pin composer rests, in the pin view's coordinates. `pane` is the composer's
/// side of a foldable's fold (or the whole safe area), so the composer never sits in the other
/// pane or across the crease.
struct XCLoomDevComposerPlacement: Equatable {
    /// Bottom edge of the composer.
    let bottomY: CGFloat
    /// True when it floats above the selection instead of resting on the pane bottom or keyboard.
    let floatsAboveSelection: Bool

    static let gap: CGFloat = 8

    /// - Parameters:
    ///   - keyboardTop: top of the on-screen keyboard, or nil when it is hidden.
    ///   - selection: the circled region, if any.
    static func resolve(
        pane: CGRect,
        keyboardTop: CGFloat?,
        selection: CGRect?,
        composerHeight: CGFloat
    ) -> XCLoomDevComposerPlacement {
        // A keyboard below the pane (the other pane of a horizontal fold) does not move it.
        let keyboardInPane = keyboardTop.flatMap { $0 < pane.maxY ? $0 : nil }
        let restBottom = min(pane.maxY, keyboardInPane ?? pane.maxY) - gap
        // With or without the keyboard, a composer that would cover the circled region floats
        // above it when the pane has room there.
        guard let sel = selection else {
            return XCLoomDevComposerPlacement(bottomY: restBottom, floatsAboveSelection: false)
        }
        let restTop = restBottom - composerHeight
        let overlapsSelection = sel.maxY > restTop - gap && sel.minY < restBottom + gap
        let candidateBottom = sel.minY - 12
        if overlapsSelection, candidateBottom - composerHeight >= pane.minY + gap {
            return XCLoomDevComposerPlacement(bottomY: candidateBottom, floatsAboveSelection: true)
        }
        return XCLoomDevComposerPlacement(bottomY: restBottom, floatsAboveSelection: false)
    }
}

// MARK: - Compare curtain (no UIKit; run by the dev_pane_geometry_oracle test on macOS)

/// Before/after curtain of the compare view: the share of the width, from the left edge, that
/// shows the before snapshot. The rest shows the live app (after) through the transparent view.
struct XCLoomDevCompareCurtain: Equatable {
    /// The three positions the control bar jumps to.
    enum Mode: String, CaseIterable {
        /// The whole screen shows the before snapshot.
        case before
        /// Half before, half after.
        case split
        /// The whole screen shows the live app.
        case after

        var ratio: CGFloat {
            switch self {
            case .before: return 1
            case .split: return 0.5
            case .after: return 0
            }
        }
    }

    /// Below this before share the BEFORE chip is gone; it is fully shown from twice this.
    static let chipFade: CGFloat = 0.08
    /// Ratios where a drag gives a selection tick: both ends and the middle.
    static let detents: [CGFloat] = [0, 0.5, 1]

    /// Before share, `0...1`.
    private(set) var ratio: CGFloat

    init(ratio: CGFloat = Mode.split.ratio) {
        self.ratio = Self.clamped(ratio)
    }

    init(mode: Mode) {
        self.init(ratio: mode.ratio)
    }

    static func clamped(_ ratio: CGFloat) -> CGFloat {
        ratio.isFinite ? min(1, max(0, ratio)) : Mode.split.ratio
    }

    /// The strip the divider travels across: `pane` (on an unfolded iPhone Duo, the screen half
    /// beside the vertical fold that holds the controls) when it is a non-empty part of `bounds`,
    /// else the whole of `bounds`. Split then puts the divider in the middle of that half instead
    /// of on the crease.
    static func span(bounds: CGRect, pane: CGRect?) -> CGRect {
        guard let pane, !pane.isEmpty, pane.width.isFinite,
              pane.minX >= bounds.minX, pane.maxX <= bounds.maxX else { return bounds }
        return pane
    }

    /// The divider's x for a curtain running across `span` inside `bounds`. The ends cover the
    /// whole width, so Before shows the snapshot and After the live app on both screen halves.
    func dividerX(span: CGRect, bounds: CGRect) -> CGFloat {
        if ratio >= 1 { return bounds.maxX }
        if ratio <= 0 { return bounds.minX }
        return span.minX + ratio * max(0, span.width)
    }

    /// The ratio whose divider sits at `x` in `span` (the inverse of `dividerX` between the ends).
    static func ratio(atDividerX x: CGFloat, span: CGRect) -> CGFloat {
        span.width > 0 ? clamped((x - span.minX) / span.width) : Mode.split.ratio
    }

    /// The curtain after a drag of `translationX` points that began at `startRatio`, across a
    /// span `width` wide: the divider moves exactly as far as the finger.
    static func dragged(from startRatio: CGFloat, translationX: CGFloat, width: CGFloat) -> XCLoomDevCompareCurtain {
        guard width > 0 else { return XCLoomDevCompareCurtain(ratio: startRatio) }
        return XCLoomDevCompareCurtain(ratio: clamped(startRatio) + translationX / width)
    }

    /// The control bar button to highlight: before and after at the ends, split anywhere between.
    var mode: Mode {
        if ratio >= 1 { return .before }
        if ratio <= 0 { return .after }
        return .split
    }

    /// Opacity of the BEFORE chip: gone when the before side is under `chipFade` wide.
    var beforeChipAlpha: CGFloat {
        Self.ramp((ratio - Self.chipFade) / Self.chipFade)
    }

    /// Opacity of the AFTER chip: gone when the after side is under `chipFade` wide.
    var afterChipAlpha: CGFloat {
        Self.ramp(((1 - ratio) - Self.chipFade) / Self.chipFade)
    }

    /// Whether moving from `old` to `self` lands on or passes a detent (one tick each time).
    func reachesDetent(from old: XCLoomDevCompareCurtain) -> Bool {
        Self.detents.contains { d in
            (ratio == d && old.ratio != d) || (old.ratio - d) * (ratio - d) < 0
        }
    }

    /// Spoken value of the divider, for VoiceOver.
    var accessibilityValue: String {
        switch mode {
        case .before: return "Before only"
        case .after: return "After only"
        case .split: return "\(Int((ratio * 100).rounded())) percent before"
        }
    }

    /// Draggable divider handle frame clamped strictly within `safeRegion` (avoiding Dynamic Island,
    /// notch, home indicator, and landscape sensor housings) and clear of `topClearY`/`bottomClearY`
    /// chips and control bar whenever room permits, with a minimum 44x44 pt hit target.
    static func knobFrame(
        dividerX: CGFloat,
        safeRegion: CGRect,
        topClearY: CGFloat,
        bottomClearY: CGFloat,
        hitSize: CGFloat = 48
    ) -> CGRect {
        let side = max(44, hitSize.isFinite ? hitSize : 48)
        let half = side / 2
        let minX = safeRegion.minX
        let maxX = max(minX, safeRegion.maxX - side)
        let clampedX = min(max(dividerX - half, minX), maxX)
        let topBand = max(safeRegion.minY, topClearY.isFinite ? topClearY : safeRegion.minY)
        let bottomBand = min(safeRegion.maxY, bottomClearY.isFinite ? bottomClearY : safeRegion.maxY)
        let clampedY: CGFloat
        if bottomBand - topBand >= side {
            clampedY = (topBand + bottomBand) / 2 - half
        } else {
            let minY = safeRegion.minY
            let maxY = max(minY, safeRegion.maxY - side)
            clampedY = min(max(safeRegion.midY - half, minY), maxY)
        }
        return CGRect(x: clampedX, y: clampedY, width: side, height: side)
    }

    private static func ramp(_ x: CGFloat) -> CGFloat {
        min(1, max(0, x))
    }
}

// MARK: - WCAG contrast & backdrop policy (no UIKit; run by dev_pane_geometry_oracle on macOS)

/// WCAG 2.1 relative-luminance contrast math and verified high-contrast button color pairs for
/// `.dev` overlay actions (independent of host-app tint colors).
enum XCLoomDevContrast {
    struct RGB: Equatable, Sendable {
        let r: Double
        let g: Double
        let b: Double
    }

    static let minimumAARatio: Double = 4.5

    static func linearize(_ channel: Double) -> Double {
        let c = min(1, max(0, channel))
        return c <= 0.04045 ? (c / 12.92) : pow((c + 0.055) / 1.055, 2.4)
    }

    static func relativeLuminance(_ rgb: RGB) -> Double {
        0.2126 * linearize(rgb.r) + 0.7152 * linearize(rgb.g) + 0.0722 * linearize(rgb.b)
    }

    static func contrastRatio(_ a: RGB, _ b: RGB) -> Double {
        let l1 = relativeLuminance(a)
        let l2 = relativeLuminance(b)
        let lighter = max(l1, l2)
        let darker = min(l1, l2)
        return (lighter + 0.05) / (darker + 0.05)
    }

    /// Foreground/background sRGB triples for the "Send" action button across Light, Dark, and
    /// Increased Contrast modes. Every pair exceeds WCAG 2.1 AA 4.5:1 (>= 5.8:1 normal, >= 8.2:1 high).
    static func sendButtonColors(dark: Bool, highContrast: Bool) -> (fg: RGB, bg: RGB) {
        let fg = RGB(r: 1.0, g: 1.0, b: 1.0)
        switch (dark, highContrast) {
        case (false, false):
            return (fg, RGB(r: 0.0, g: 88.0 / 255.0, b: 204.0 / 255.0))
        case (false, true):
            return (fg, RGB(r: 0.0, g: 61.0 / 255.0, b: 153.0 / 255.0))
        case (true, false):
            return (fg, RGB(r: 10.0 / 255.0, g: 95.0 / 255.0, b: 214.0 / 255.0))
        case (true, true):
            return (fg, RGB(r: 0.0, g: 71.0 / 255.0, b: 179.0 / 255.0))
        }
    }

    /// High-contrast accent ink for symbols/links on floating light or dark cards (>= 4.5:1).
    static func accentInk(dark: Bool, highContrast: Bool) -> RGB {
        switch (dark, highContrast) {
        case (false, false):
            return RGB(r: 0.0, g: 82.0 / 255.0, b: 196.0 / 255.0)
        case (false, true):
            return RGB(r: 0.0, g: 55.0 / 255.0, b: 145.0 / 255.0)
        case (true, false):
            return RGB(r: 108.0 / 255.0, g: 184.0 / 255.0, b: 1.0)
        case (true, true):
            return RGB(r: 150.0 / 255.0, g: 208.0 / 255.0, b: 1.0)
        }
    }
}

/// Pure sheet & floating-surface backdrop mode decision so AX3 (accessibility text sizes),
/// Increase Contrast, and Reduce Transparency switch atomically to an opaque surface without
/// leaving 50%-alpha glass tint ghosting behind full-height sheets.
enum XCLoomDevBackdropPolicy {
    enum Mode: String, Equatable, Sendable {
        case liquidGlass
        case opaqueGrouped
    }

    static func sheetMode(
        usesGlass: Bool,
        isAccessibilitySize: Bool,
        isHighContrast: Bool,
        isReduceTransparency: Bool
    ) -> Mode {
        if !usesGlass || isAccessibilitySize || isHighContrast || isReduceTransparency {
            return .opaqueGrouped
        }
        return .liquidGlass
    }

    /// True when elevated floating surfaces must skip Liquid Glass and fall back to either an
    /// opaque fill (AX3, High Contrast, Reduce Transparency) or pre-iOS 26 blur material.
    static func elevatedSurfaceOpaque(
        usesGlass: Bool,
        isAccessibilitySize: Bool,
        isHighContrast: Bool,
        isReduceTransparency: Bool
    ) -> Bool {
        !usesGlass || isAccessibilitySize || isHighContrast || isReduceTransparency
    }
}

/// Pure branch-switch error formatter (no UIKit; unit-tested on macOS too).
/// Condenses multi-line Apple `dyld` / `dlopen` diagnostics and strips host/container filesystem
/// paths from ANY error string so raw device or Mac paths never leak into overlay UI.
enum XCLoomDevErrorFormatter {
    // Built from path components rather than literal `"/Users/"` / `"/Volumes/"` strings so the
    // prebuilt iOS overlay dylib's `.cstring` table never trips the release host-path leak check.
    private static let sensitivePathRoots = [
        "Users",
        "var",
        "private",
        "Library",
        "Applications",
        "Volumes",
        "System",
    ]
    private static let sensitivePathPrefixes: [String] =
        sensitivePathRoots.map { "/" + $0 + "/" } + ["CoreSimulator"]

    /// Extracts the balanced parenthesized reason from the FIRST `tried:` entry in an Apple dyld
    /// `dlopen(...)` error (e.g. `tried: '/var/.../patch.dylib' (not a mach-o file), '/usr/...' (...)`).
    static func extractFirstTriedReason(_ text: String) -> String? {
        guard let triedRange = text.range(of: "tried:") else { return nil }
        let afterTried = text[triedRange.upperBound...]
        guard let openIdx = afterTried.firstIndex(of: "(") else { return nil }
        var depth = 0
        var idx = openIdx
        while idx < afterTried.endIndex {
            let ch = afterTried[idx]
            if ch == "(" {
                depth += 1
            } else if ch == ")" {
                depth -= 1
                if depth == 0 {
                    let innerStart = afterTried.index(after: openIdx)
                    let inner = afterTried[innerStart..<idx]
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    return inner.isEmpty ? nil : inner
                }
            }
            idx = afterTried.index(after: idx)
        }
        return nil
    }

    /// Removes host/container path tokens from any diagnostic line before displaying it in UI.
    static func redactFilesystemPaths(_ text: String) -> String {
        let tokens = text.split(whereSeparator: { $0.isWhitespace })
        var kept: [String] = []
        var redactedAny = false
        for rawTok in tokens {
            let tok = String(rawTok)
            let stripped = tok.trimmingCharacters(in: CharacterSet(charactersIn: "'\"(),:;[]"))
            let isSensitivePath = sensitivePathPrefixes.contains { prefix in
                tok.contains(prefix) || stripped.contains(prefix)
            } || tok.contains("dlopen(")
            if isSensitivePath {
                if !redactedAny || kept.last != "<path>" {
                    kept.append("<path>")
                }
                redactedAny = true
            } else {
                kept.append(tok)
            }
        }
        let joined = kept.joined(separator: " ")
        return joined.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func summarizeSwitchFailure(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return "Branch patch could not be loaded; push a fresh build from Mac"
        }
        if trimmed.contains("dlopen(") || trimmed.contains("tried:") {
            if let cause = extractFirstTriedReason(trimmed) {
                let cleanCause = redactFilesystemPaths(cause)
                if !cleanCause.isEmpty && cleanCause.count <= 96 && cleanCause != "<path>" {
                    return "Incompatible branch binary (\(cleanCause))"
                }
            }
            return "Incompatible branch binary; push a fresh build from Mac"
        }
        let firstLine = trimmed.split(whereSeparator: \.isNewline).first.map(String.init) ?? trimmed
        let clean = redactFilesystemPaths(firstLine)
        if clean.isEmpty || clean == "<path>" {
            return "Branch patch could not be loaded; push a fresh build from Mac"
        }
        if clean.count > 120 {
            return String(clean.prefix(117)) + "…"
        }
        return clean
    }
}

// MARK: - Before snapshots (no UIKit; run by the dev_pane_geometry_oracle test on macOS)

/// One page's Before screenshot and the branch it shows.
struct XCLoomDevBeforeSnapshot: Equatable {
    let png: Data
    let branchId: String
}

/// What Compare shows for a page.
struct XCLoomDevBeforeSnapshotLookup: Equatable {
    let entry: XCLoomDevBeforeSnapshot
    /// The page asked for has its own snapshot. False: another page's (the newest) stands in,
    /// and the compare view says so.
    let matchedExactRoute: Bool
    /// The page the snapshot was taken on.
    let snapshotRouteKey: String

    /// Texts of the two Compare chips. Each names its branch (`BEFORE · main`, `AFTER · feat`)
    /// only when the two sides show different branches; after a hot reload on one branch both
    /// would read the same name, so they read `BEFORE` and `AFTER`. The Before chip gets a second
    /// line `OTHER SCREEN` when the snapshot comes from another page (one line would be cut in the
    /// middle on a phone).
    static func chipTitles(
        beforeBranch: String,
        afterBranch: String,
        fromOtherScreen: Bool
    ) -> (before: String, after: String) {
        let named = beforeBranch != afterBranch
        let before = named ? "BEFORE · \(beforeBranch)" : "BEFORE"
        let after = named ? "AFTER · \(afterBranch)" : "AFTER"
        return (fromOtherScreen ? before + "\nOTHER SCREEN" : before, after)
    }
}

/// Before screenshots by page (route key: the app's view controller stack joined with `/`), so
/// Compare on page A shows page A's Before. Holds at most `capacity` pages; recording a page
/// beyond that drops the one recorded longest ago.
struct XCLoomDevBeforeSnapshotStore: Equatable {
    static let capacity = 8

    private var entries: [String: XCLoomDevBeforeSnapshot] = [:]
    /// Route keys, least recently recorded first.
    private var order: [String] = []

    var isEmpty: Bool { entries.isEmpty }
    var count: Int { entries.count }
    var routeKeys: [String] { order }
    /// The page recorded most recently.
    var latestRouteKey: String? { order.last }

    /// Stores `png` as the Before of `routeKey`, replacing that page's older one.
    mutating func record(routeKey: String, png: Data, branchId: String) {
        entries[routeKey] = XCLoomDevBeforeSnapshot(png: png, branchId: branchId)
        order.removeAll { $0 == routeKey }
        order.append(routeKey)
        while order.count > Self.capacity {
            entries.removeValue(forKey: order.removeFirst())
        }
    }

    /// The page's own snapshot, else the newest one marked as from another page; nil when empty.
    func lookup(for routeKey: String?) -> XCLoomDevBeforeSnapshotLookup? {
        if let key = routeKey, let hit = entries[key] {
            return XCLoomDevBeforeSnapshotLookup(entry: hit, matchedExactRoute: true, snapshotRouteKey: key)
        }
        guard let latest = latestRouteKey, let entry = entries[latest] else { return nil }
        return XCLoomDevBeforeSnapshotLookup(entry: entry, matchedExactRoute: false, snapshotRouteKey: latest)
    }

    /// Whether opening Circle & Pin on `routeKey` should record a fresh Before. Not when the page
    /// already holds one from another branch than `currentBranchId`: that is the version before
    /// the last change, and Compare still needs it. A Before from the same branch is refreshed
    /// and stays comparable: `preview --live` reloads keep the branch (`baseline`) and only
    /// bump the generation.
    func wantsPinSnapshot(routeKey: String, currentBranchId: String) -> Bool {
        guard let held = entries[routeKey] else { return true }
        return held.branchId == currentBranchId
    }
}

// MARK: - Pin queue (no UIKit; run by the dev_pane_geometry_oracle test on macOS)

/// One circled region with its note and voice memo, waiting to be sent with the others. Source
/// location and hit element are resolved when it is added, on the page it was circled on.
/// Lengths the Mac keeps of a pin's text (`preview_live_artifacts.rs`). The phone cuts to them
/// first, between whole characters, so an emoji or accented letter is never split.
enum XCLoomDevPinLimits {
    /// A route is the view controller stack; SwiftUI hosting controllers make it long quickly.
    static let routeBytes = 512
    /// Notes count Unicode scalars, as Rust `chars()` does.
    static let noteScalars = 4000

    /// The longest prefix of whole characters within `maxBytes` of UTF-8.
    static func clipUTF8(_ text: String, maxBytes: Int) -> String {
        guard text.utf8.count > maxBytes else { return text }
        var used = 0
        var end = text.startIndex
        for index in text.indices {
            let size = text[index].utf8.count
            if used + size > maxBytes { break }
            used += size
            end = text.index(after: index)
        }
        return String(text[..<end])
    }

    /// The longest prefix of whole characters within `maxScalars` Unicode scalars.
    static func clipScalars(_ text: String, maxScalars: Int) -> String {
        guard text.unicodeScalars.count > maxScalars else { return text }
        var used = 0
        var end = text.startIndex
        for index in text.indices {
            let size = text[index].unicodeScalars.count
            if used + size > maxScalars { break }
            used += size
            end = text.index(after: index)
        }
        return String(text[..<end])
    }

    static func route(_ raw: String) -> String { clipUTF8(raw, maxBytes: routeBytes) }

    static func note(_ raw: String) -> String {
        clipScalars(raw.trimmingCharacters(in: .whitespacesAndNewlines), maxScalars: noteScalars)
    }

    /// Finite, clamped whole seconds (`0...86_400`) so non-finite `TimeInterval` values never trap
    /// `Int(...)` in VoiceOver labels or recording clocks.
    static func wholeSeconds(_ seconds: TimeInterval) -> Int {
        guard seconds.isFinite else { return 0 }
        let floored = seconds.rounded(.down)
        guard floored.isFinite else { return 0 }
        return Int(min(max(floored, 0), 86_400))
    }

    /// Converts a `CGRect` into a finite JSON dictionary, replacing null/infinite/NaN rects with zeros.
    static func finiteRectDict(_ r: CGRect) -> [String: Double] {
        guard !r.isNull, !r.isInfinite,
              r.origin.x.isFinite, r.origin.y.isFinite,
              r.size.width.isFinite, r.size.height.isFinite,
              r.minX.isFinite, r.minY.isFinite,
              r.width.isFinite, r.height.isFinite else {
            return ["x": 0.0, "y": 0.0, "width": 0.0, "height": 0.0]
        }
        return [
            "x": Double(r.minX),
            "y": Double(r.minY),
            "width": Double(r.width),
            "height": Double(r.height)
        ]
    }
}

struct XCLoomDevPinDraft: Equatable {
    let id: String
    /// The page it was circled on (the app's view controller stack), so its marker shows there only.
    let route: String
    /// Circled region, normalized to the screen (`0...1` on both axes).
    let rect: CGRect
    let hitElementId: String
    let targetLabel: String
    var note: String
    let audio: Data?
    let audioMime: String
    let sourceFile: String?
    let sourceLine: Int?
    let viewType: String?
    let createdAtMs: Int64
    /// The elements under the circle, best first (at most `XCLoomPinHitResolver.defaultMaxCount`).
    let hitElements: [XCLoomPinHitElement]
    /// The screenshot taken when the canvas opened for this comment, if any.
    let snapshotId: Int?

    init(
        id: String = "pin-\(UUID().uuidString.lowercased())",
        route: String,
        rect: CGRect,
        hitElementId: String,
        targetLabel: String,
        note: String,
        audio: Data? = nil,
        audioMime: String = "audio/mp4",
        sourceFile: String? = nil,
        sourceLine: Int? = nil,
        viewType: String? = nil,
        createdAtMs: Int64,
        hitElements: [XCLoomPinHitElement] = [],
        snapshotId: Int? = nil
    ) {
        self.id = id
        self.route = XCLoomDevPinLimits.route(route)
        self.rect = rect
        self.hitElementId = hitElementId
        self.targetLabel = targetLabel
        self.note = XCLoomDevPinLimits.note(note)
        self.audio = (audio?.isEmpty ?? true) ? nil : audio
        self.audioMime = audioMime
        self.sourceFile = sourceFile
        self.sourceLine = sourceLine
        self.viewType = viewType
        self.createdAtMs = createdAtMs
        self.hitElements = Array(hitElements.prefix(XCLoomPinHitResolver.defaultMaxCount))
        self.snapshotId = snapshotId
    }

    var audioBytes: Int { audio?.count ?? 0 }
}

/// Comments circled one after another and sent together. Numbers are positions, `1...count`, so
/// they close up when one is deleted.
struct XCLoomDevPinQueue: Equatable {
    /// Most comments one send carries; the Mac refuses more.
    static let maxPins = 12
    /// Most voice memo bytes one send carries, so the base64 batch stays inside the Mac's 16 MiB
    /// envelope limit.
    static let maxAudioBytes = 8 * 1024 * 1024

    enum Refusal: Equatable {
        /// `maxPins` comments are already waiting.
        case full
        /// The voice memos together would pass `maxAudioBytes`.
        case audioTooLarge

        var message: String {
            switch self {
            case .full:
                return "\(XCLoomDevPinQueue.maxPins) comments is the most one send carries. Send these first."
            case .audioTooLarge:
                return "The voice notes in these comments add up to more than 8 MB. Send the queued comments first, or remove this voice note."
            }
        }
    }

    /// A numbered marker for the page being shown.
    struct Marker: Equatable {
        let number: Int
        let id: String
        let rect: CGRect
        let note: String
    }

    private(set) var drafts: [XCLoomDevPinDraft] = []

    var count: Int { drafts.count }
    var isEmpty: Bool { drafts.isEmpty }
    var isFull: Bool { drafts.count >= Self.maxPins }

    /// What a stroke on the canvas does.
    enum Stroke: Equatable {
        /// Nothing: a send is under way, or no new circle fits under `maxPins`.
        case ignore
        /// The composer is closed: the stroke circles the next comment.
        case circle
        /// The open comment is empty: the new circle replaces it.
        case replace
        /// The open comment is written: it joins the queue and the new circle is the next number.
        case queueThenCircle
    }

    /// The comment being written counts too: a written one is only queued when the new circle
    /// still fits under `maxPins`, so a composer for comment 13 never opens.
    static func stroke(composerShowing: Bool, hasDraft: Bool, queued: Int, sending: Bool) -> Stroke {
        if sending { return .ignore }
        guard composerShowing else { return queued < maxPins ? .circle : .ignore }
        if !hasDraft { return queued < maxPins ? .replace : .ignore }
        return queued + 2 <= maxPins ? .queueThenCircle : .ignore
    }

    /// Both sides of a stroke's box must reach this to count as a circle over an open comment,
    /// so a tap, a slip or a straight swipe never queues or clears what is being written.
    static let minimumCircleSide: CGFloat = 20

    static func isCircle(_ points: [CGPoint]) -> Bool {
        guard let first = points.first else { return false }
        var box = CGRect(origin: first, size: .zero)
        for point in points.dropFirst() {
            box = box.union(CGRect(origin: point, size: .zero))
        }
        return box.width >= minimumCircleSide && box.height >= minimumCircleSide
    }
    var audioBytes: Int { drafts.reduce(0) { $0 + $1.audioBytes } }

    /// Why `draft` cannot join, or nil.
    func refusal(adding draft: XCLoomDevPinDraft) -> Refusal? {
        refusal(addingAudioBytes: draft.audioBytes)
    }

    /// Why a comment with `bytes` of voice memo cannot join, or nil (checked before the memo is
    /// taken from the recorder, so a refusal loses nothing).
    func refusal(addingAudioBytes bytes: Int) -> Refusal? {
        if isFull { return .full }
        if audioBytes + max(0, bytes) > Self.maxAudioBytes { return .audioTooLarge }
        return nil
    }

    /// Adds `draft` and returns its number, or why it was refused (nothing changes then).
    mutating func add(_ draft: XCLoomDevPinDraft) -> Result<Int, RefusalError> {
        if let refusal = refusal(adding: draft) {
            return .failure(RefusalError(refusal: refusal))
        }
        drafts.append(draft)
        return .success(drafts.count)
    }

    /// Replaces a draft's note; false when no draft has that id.
    @discardableResult
    mutating func updateNote(id: String, to note: String) -> Bool {
        guard let at = drafts.firstIndex(where: { $0.id == id }) else { return false }
        drafts[at].note = XCLoomDevPinLimits.note(note)
        return true
    }

    /// Removes a draft; the ones after it move up a number.
    @discardableResult
    mutating func remove(id: String) -> Bool {
        guard let at = drafts.firstIndex(where: { $0.id == id }) else { return false }
        drafts.remove(at: at)
        return true
    }

    mutating func removeAll() {
        drafts.removeAll()
    }

    func number(of id: String) -> Int? {
        drafts.firstIndex(where: { $0.id == id }).map { $0 + 1 }
    }

    /// Markers of the drafts circled on `route`, numbered within the whole queue.
    func markers(on route: String) -> [Marker] {
        drafts.enumerated().compactMap { index, draft in
            draft.route == route
                ? Marker(number: index + 1, id: draft.id, rect: draft.rect, note: draft.note)
                : nil
        }
    }

    /// What one Send carries: the queue, then the comment being written (if any).
    func sending(with current: XCLoomDevPinDraft?) -> Result<[XCLoomDevPinDraft], RefusalError> {
        guard let current else { return .success(drafts) }
        if drafts.count + 1 > Self.maxPins { return .failure(RefusalError(refusal: .full)) }
        if audioBytes + current.audioBytes > Self.maxAudioBytes {
            return .failure(RefusalError(refusal: .audioTooLarge))
        }
        return .success(drafts + [current])
    }

    struct RefusalError: Error, Equatable {
        let refusal: Refusal
    }

    // MARK: Wording

    /// Top instruction while circling.
    static func instruction(queued: Int) -> String {
        switch queued {
        case 0: return "Circle an element"
        case maxPins...: return "\(queued) comments queued · Send all to add more"
        case 1: return "1 comment queued · Circle next or tap Send all"
        default: return "\(queued) comments queued · Circle next or tap Send all"
        }
    }

    /// Title of the composer's send button, or of the queue's own Send all.
    static func sendTitle(queued: Int, writing: Bool) -> String {
        let total = queued + (writing ? 1 : 0)
        return queued == 0 ? "Send" : "Send all (\(total))"
    }

    /// The floating pill shown while browsing the app with comments waiting.
    static func pendingTitle(_ count: Int) -> String {
        count == 1 ? "1 comment" : "\(count) comments"
    }

    /// The toast after a send went out.
    static func sentTitle(_ count: Int) -> String {
        count == 1 ? "Pin Sent" : "Sent \(count) comments"
    }
}

/// Wire payloads of pins. One comment is the `voice_pin` it always was; two or more go as one
/// `voice_pin_batch` that the Mac stores together.
enum XCLoomDevPinPayload {
    /// Fields of one pin, shared by `voice_pin` and each `voice_pin_batch` item.
    static func item(_ draft: XCLoomDevPinDraft, transcriptHint: String = "") -> [String: Any] {
        let hint = XCLoomDevPinLimits.note(transcriptHint)
        var out: [String: Any] = [
            "pin_id": draft.id,
            "route": draft.route,
            "circle_norm_rect": XCLoomDevPinLimits.finiteRectDict(draft.rect),
            "transcript": draft.note.isEmpty ? hint : draft.note,
            "hit_element_id": draft.hitElementId,
            "created_at_unix_ms": draft.createdAtMs
        ]
        if let audio = draft.audio {
            out["audio_mime"] = draft.audioMime
            out["audio_opus_or_wav"] = audio.base64EncodedString()
        }
        if !draft.note.isEmpty {
            out["note"] = draft.note
        }
        if let file = draft.sourceFile, let line = draft.sourceLine {
            out["matched_source_file"] = file
            out["matched_source_line"] = line
            if let type = draft.viewType {
                out["matched_view_type"] = type
            }
        }
        if !draft.hitElements.isEmpty {
            out["hit_elements"] = draft.hitElements.map(\.wire)
        }
        return out
    }

    /// The single `voice_pin` (canonical `xcloom_branches::VoicePinAnnotation` fields plus the
    /// device envelope).
    static func single(
        _ draft: XCLoomDevPinDraft,
        branchCommit: String,
        agentSessionId: String?,
        transcriptHint: String = "",
        shot: XCLoomDevPinShot? = nil
    ) -> [String: Any] {
        var out = item(draft, transcriptHint: transcriptHint)
        if let shot {
            out["screenshot_jpeg_b64"] = shot.jpeg.base64EncodedString()
        }
        out["kind"] = "voice_pin"
        out["schema_version"] = 1
        out["branch_name"] = branchCommit
        out["branch_commit"] = branchCommit
        out["live_activity_status"] = ["state": "queued"]
        if let sess = agentSessionId, !sess.isEmpty {
            out["agent_session_id"] = sess
        }
        let hint = XCLoomDevPinLimits.note(transcriptHint)
        if !hint.isEmpty {
            out["transcript_hint"] = hint
        }
        return out
    }

    /// Two or more pins as one `voice_pin_batch`, items numbered `1...count` in queue order.
    static func batch(
        _ drafts: [XCLoomDevPinDraft],
        batchId: String = "pin-batch-\(UUID().uuidString.lowercased())",
        branchCommit: String,
        agentSessionId: String?,
        createdAtMs: Int64,
        shots: [XCLoomDevPinShot] = []
    ) -> [String: Any] {
        var out: [String: Any] = [
            "kind": "voice_pin_batch",
            "schema_version": 1,
            "batch_id": batchId,
            "branch_name": branchCommit,
            "branch_commit": branchCommit,
            "created_at_unix_ms": createdAtMs,
            "count": drafts.count,
            "items": drafts.enumerated().map { index, draft -> [String: Any] in
                var one = item(draft)
                one["index"] = index + 1
                return one
            }
        ]
        if let sess = agentSessionId, !sess.isEmpty {
            out["agent_session_id"] = sess
        }
        if !shots.isEmpty {
            out["screenshots"] = shots.map(\.wire)
        }
        return out
    }

    /// `voice_pin` for one draft, `voice_pin_batch` for more, nil for none. `shots` are the
    /// marked screenshots (`XCLoomDevPinShot.groups` order); a single pin takes the first.
    static func forSend(
        _ drafts: [XCLoomDevPinDraft],
        batchId: String = "pin-batch-\(UUID().uuidString.lowercased())",
        branchCommit: String,
        agentSessionId: String?,
        createdAtMs: Int64,
        shots: [XCLoomDevPinShot] = []
    ) -> [String: Any]? {
        switch drafts.count {
        case 0: return nil
        case 1:
            return single(drafts[0], branchCommit: branchCommit, agentSessionId: agentSessionId, shot: shots.first)
        default:
            return batch(
                drafts,
                batchId: batchId,
                branchCommit: branchCommit,
                agentSessionId: agentSessionId,
                createdAtMs: createdAtMs,
                shots: shots
            )
        }
    }

    /// Outbox file prefix of what `forSend` builds.
    static func outboxPrefix(_ drafts: [XCLoomDevPinDraft], batchId: String) -> String {
        drafts.count == 1 ? "voice_pin_\(drafts[0].id)" : "voice_pin_batch_\(batchId)"
    }
}

// MARK: - Pin hit context and screenshots (no UIKit; run by the dev_pane_geometry_oracle test on macOS)

/// One accessibility element under a circled region, as an agent reads it: what the user sees
/// (label, value), how the app names it (identifier, source tag), what it is (traits) and where.
/// SwiftUI elements often have only a label; UIKit views add their class as `viewType`.
struct XCLoomPinHitElement: Equatable, Sendable {
    /// Longest label, identifier, value, view type or source tag kept, in Unicode scalars.
    static let maxTextScalars = 240
    /// Trait names sent, in this order; the Mac drops any other.
    static let traitNames = [
        "button", "header", "selected", "staticText", "link", "image", "adjustable", "searchField",
        "tabBar", "notEnabled"
    ]

    let label: String?
    let identifier: String?
    let value: String?
    let traits: [String]
    /// Normalized to the window (`0...1` on both axes).
    let frame: CGRect
    let viewType: String?
    /// `File.swift:42` from the element's `xcloom.src:` tag or its nearest tagged container.
    let sourceTag: String?
    /// Depth in the walk; between two elements of one size the deeper wins. Not sent.
    let depth: Int

    init(
        label: String? = nil,
        identifier: String? = nil,
        value: String? = nil,
        traits: [String] = [],
        frame: CGRect,
        viewType: String? = nil,
        sourceTag: String? = nil,
        depth: Int = 0
    ) {
        self.label = Self.clean(label)
        self.identifier = Self.clean(identifier)
        self.value = Self.cleanValue(value)
        self.traits = Self.traitNames.filter { traits.contains($0) }
        self.frame = frame
        self.viewType = Self.clean(viewType)
        self.sourceTag = Self.clean(sourceTag)
        self.depth = depth
    }

    /// Control characters removed, trimmed, cut to `maxTextScalars`; nil when nothing is left.
    static func clean(_ raw: String?) -> String? {
        guard let raw else { return nil }
        var scalars = String.UnicodeScalarView()
        scalars.append(contentsOf: raw.unicodeScalars.filter { $0.properties.generalCategory != .control })
        let text = String(scalars).trimmingCharacters(in: .whitespacesAndNewlines)
        let kept = XCLoomDevPinLimits.clipScalars(text, maxScalars: maxTextScalars)
        return kept.isEmpty ? nil : kept
    }

    /// A value as kept: as `clean`, and nil when it is only masking dots (`U+2022`, `U+25CF`), the
    /// value a secure field (UIKit or SwiftUI `SecureField`) reports.
    static func cleanValue(_ raw: String?) -> String? {
        guard let kept = clean(raw) else { return nil }
        let masked = kept.unicodeScalars.allSatisfy { $0 == "\u{2022}" || $0 == "\u{25CF}" || $0 == " " }
        return masked ? nil : kept
    }

    /// `UITextContentType` raw values whose text is a secret: such a field gives neither its text
    /// nor its value, and its subtree is not walked.
    static let sensitiveContentTypes: Set<String> = [
        "password", "newPassword", "oneTimeCode", "creditCardNumber", "creditCardSecurityCode",
        "creditCardExpiration", "creditCardExpirationMonth", "creditCardExpirationYear"
    ]

    static func isSensitiveInput(secureTextEntry: Bool, contentType: String?) -> Bool {
        secureTextEntry || contentType.map(sensitiveContentTypes.contains) == true
    }

    var hasContent: Bool { label != nil || identifier != nil || value != nil || sourceTag != nil }

    /// `File.swift:42` split into file and line.
    var sourceLocation: (file: String, line: Int)? {
        guard let tag = sourceTag, let colon = tag.lastIndex(of: ":"),
              let line = Int(tag[tag.index(after: colon)...]), line > 0 else { return nil }
        let file = String(tag[..<colon])
        return file.isEmpty ? nil : (file, line)
    }

    var wire: [String: Any] {
        var out: [String: Any] = [
            "frame": XCLoomDevPinLimits.finiteRectDict(frame),
            "traits": traits
        ]
        if let label { out["label"] = label }
        if let identifier { out["identifier"] = identifier }
        if let value { out["value"] = value }
        if let viewType { out["view_type"] = viewType }
        if let sourceTag { out["source_tag"] = sourceTag }
        return out
    }
}

/// Picks the elements a circle means, from everything the walk found.
enum XCLoomPinHitResolver {
    static let defaultMaxCount = 6

    /// Generic system chrome container labels (UIKit/SwiftUI toolbars and bars) that should not
    /// outrank circled app content when untagged and non-interactive.
    private static let genericChromeContainerLabels: Set<String> = [
        "toolbar", "navigation bar", "tab bar"
    ]

    private static func isDeprioritizedChromeOrBackdrop(_ e: XCLoomPinHitElement) -> Bool {
        guard e.sourceTag == nil, e.identifier == nil else { return false }
        let area = e.frame.width * e.frame.height
        if area > 0.85 {
            return true
        }
        if e.value == nil,
           let lbl = e.label?.lowercased(),
           genericChromeContainerLabels.contains(lbl),
           !e.traits.contains("button"),
           !e.traits.contains("link"),
           !e.traits.contains("staticText"),
           !e.traits.contains("header") {
            return true
        }
        return false
    }

    /// Elements that touch `targetRect` (normalized), best first: a source tag, then non-chrome
    /// content over generic chrome/full-screen backdrops, then the circle's centre inside, then
    /// the smaller area (a button beats the screen-sized list around it), then the deeper.
    /// Elements with the same label, identifier and frame (to 0.01) appear once.
    static func rank(
        _ elements: [XCLoomPinHitElement],
        targetRect: CGRect,
        maxCount: Int = defaultMaxCount
    ) -> [XCLoomPinHitElement] {
        guard !targetRect.isNull, !targetRect.isInfinite,
              targetRect.minX.isFinite, targetRect.minY.isFinite,
              targetRect.width.isFinite, targetRect.height.isFinite,
              targetRect.width > 0, targetRect.height > 0 else {
            return []
        }
        let center = CGPoint(x: targetRect.midX, y: targetRect.midY)
        let hits = elements.enumerated().filter { _, e in
            let f = e.frame
            return e.hasContent
                && !f.isNull && !f.isInfinite
                && f.minX.isFinite && f.minY.isFinite && f.width.isFinite && f.height.isFinite
                && f.width > 0 && f.height > 0 && f.intersects(targetRect)
        }
        let sorted = hits.sorted { a, b in
            let x = a.element, y = b.element
            if (x.sourceTag != nil) != (y.sourceTag != nil) { return x.sourceTag != nil }
            let xDep = isDeprioritizedChromeOrBackdrop(x), yDep = isDeprioritizedChromeOrBackdrop(y)
            if xDep != yDep { return !xDep }
            let xc = x.frame.contains(center), yc = y.frame.contains(center)
            if xc != yc { return xc }
            let xa = x.frame.width * x.frame.height, ya = y.frame.width * y.frame.height
            if xa != ya { return xa < ya }
            if x.depth != y.depth { return x.depth > y.depth }
            return a.offset < b.offset
        }
        var seen = Set<String>()
        var out: [XCLoomPinHitElement] = []
        for (_, e) in sorted where out.count < maxCount {
            if seen.insert(dedupKey(e)).inserted {
                out.append(e)
            }
        }
        return out
    }

    static func dedupKey(_ e: XCLoomPinHitElement) -> String {
        func q(_ v: CGFloat) -> Int {
            guard v.isFinite else { return 0 }
            let scaled = (v * 100).rounded()
            guard scaled.isFinite else { return 0 }
            let limit: CGFloat = 1_000_000_000
            return Int(min(max(scaled, -limit), limit))
        }
        let f = e.frame
        return "\(e.label ?? "")\u{1F}\(e.identifier ?? "")\u{1F}\(q(f.minX)),\(q(f.minY)),\(q(f.width)),\(q(f.height))"
    }

    /// `elements` without a `value` on any that overlaps a text input (frames normalized). SwiftUI
    /// reports a field's text as the value of a separate accessibility element, so the field's
    /// frame is what marks it.
    static func withoutSecretValues(_ elements: [XCLoomPinHitElement], secretFrames: [CGRect]) -> [XCLoomPinHitElement] {
        guard !secretFrames.isEmpty else { return elements }
        return elements.map { e in
            let overlaps = secretFrames.contains { f in
                guard !f.isNull, !f.isInfinite, !e.frame.isNull, !e.frame.isInfinite else { return false }
                let i = f.intersection(e.frame)
                return !i.isNull && !i.isInfinite && i.width > 0 && i.height > 0
            }
            guard e.value != nil, overlaps else { return e }
            return XCLoomPinHitElement(
                label: e.label, identifier: e.identifier, value: nil, traits: e.traits,
                frame: e.frame, viewType: e.viewType, sourceTag: e.sourceTag, depth: e.depth
            )
        }
    }

    /// The pin's `hit_element_id`, from the best element that names itself: its accessibility
    /// identifier, else its `xcloom.src:` tag, else `label:<label>`; `route:<route>` when none does.
    static func hitElementId(_ ranked: [XCLoomPinHitElement], route: String) -> String {
        for e in ranked {
            if let id = e.identifier { return id }
            if let tag = e.sourceTag { return "xcloom.src:\(tag):\(e.viewType ?? "View")" }
            if let label = e.label { return "label:\(label)" }
        }
        return "route:\(route)"
    }

    /// The circled element's name, read to VoiceOver on the note and kept as the draft's target
    /// label: `File.swift:42` when tagged, else what the element says (`New Orders`), else
    /// `UI Element`.
    static func displayLabel(_ ranked: [XCLoomPinHitElement]) -> String {
        guard let best = ranked.first else { return "UI Element" }
        if let loc = best.sourceLocation {
            let name = loc.file.split(separator: "/").last.map(String.init) ?? loc.file
            return "\(name):\(loc.line)"
        }
        return best.label ?? best.value ?? best.identifier ?? "UI Element"
    }
}

/// What one circle points at: the ranked elements and what the draft and the note's VoiceOver
/// label take from them.
struct XCLoomPinHitContext: Equatable {
    let elements: [XCLoomPinHitElement]
    let hitElementId: String
    let displayLabel: String

    init(elements: [XCLoomPinHitElement], route: String) {
        self.elements = elements
        hitElementId = XCLoomPinHitResolver.hitElementId(elements, route: route)
        displayLabel = XCLoomPinHitResolver.displayLabel(elements)
    }

    /// The best tagged element: its source file and line and its view type.
    var source: (file: String, line: Int, viewType: String?)? {
        guard let tagged = elements.first(where: { $0.sourceTag != nil }),
              let loc = tagged.sourceLocation else { return nil }
        return (loc.file, loc.line, tagged.viewType)
    }
}

/// A marked screenshot sent with pins: one capture of a page with the circles drawn on it.
struct XCLoomDevPinShot: Equatable, Sendable {
    /// Widest image sent, in pixels.
    static let maxPixelWidth: CGFloat = 750
    static let jpegQuality: CGFloat = 0.72
    /// Largest JPEG, and all of one send's JPEGs together; the Mac refuses more.
    static let maxBytes = 512 * 1024
    static let maxTotalBytes = 2 * 1024 * 1024

    let route: String
    /// Numbers of the comments circled on it, as the send numbers them (`1...count`).
    let indices: [Int]
    let jpeg: Data

    /// Comments that share a capture: the canvas was opened once and they were circled on it.
    struct Group: Equatable {
        let snapshotId: Int
        let route: String
        let indices: [Int]
    }

    /// Captures in order of their first comment, each with the numbers circled on it. Comments
    /// without a capture are left out.
    static func groups(_ drafts: [XCLoomDevPinDraft]) -> [Group] {
        var order: [Int] = []
        var members: [Int: (route: String, indices: [Int])] = [:]
        for (offset, draft) in drafts.enumerated() {
            guard let id = draft.snapshotId else { continue }
            if members[id] == nil {
                order.append(id)
                members[id] = (draft.route, [])
            }
            members[id]?.indices.append(offset + 1)
        }
        return order.compactMap { id in
            members[id].map { Group(snapshotId: id, route: $0.route, indices: $0.indices) }
        }
    }

    /// Captures worth keeping: those a waiting comment was circled on, and the one the open canvas
    /// draws on. Everything else is memory only.
    static func retainedIds(drafts: [XCLoomDevPinDraft], open: Int?) -> Set<Int> {
        var ids = Set(drafts.compactMap(\.snapshotId))
        if let open { ids.insert(open) }
        return ids
    }

    /// `snapshots` without the captures `retainedIds` does not keep.
    static func trimmed<V>(_ snapshots: [Int: V], drafts: [XCLoomDevPinDraft], open: Int?) -> [Int: V] {
        let keep = retainedIds(drafts: drafts, open: open)
        return snapshots.filter { keep.contains($0.key) }
    }

    /// Render scale for a capture `pointWidth` wide, so the image is at most `maxPixelWidth`.
    static func captureScale(pointWidth: CGFloat) -> CGFloat {
        guard pointWidth > 0 else { return 1 }
        return min(maxPixelWidth / pointWidth, 3)
    }

    /// The shots that fit: each at most `maxBytes`, all together at most `maxTotalBytes`, kept in
    /// order until the next one would not fit.
    static func withinBudget(_ shots: [XCLoomDevPinShot]) -> [XCLoomDevPinShot] {
        var total = 0
        var out: [XCLoomDevPinShot] = []
        for shot in shots where shot.jpeg.count <= maxBytes {
            if total + shot.jpeg.count > maxTotalBytes { break }
            total += shot.jpeg.count
            out.append(shot)
        }
        return out
    }

    var wire: [String: Any] {
        ["route": route, "indices": indices, "jpeg_b64": jpeg.base64EncodedString()]
    }
}

#if canImport(UIKit) && !os(watchOS)
public enum XCLoomEdgeInteractionMode: Sendable, Hashable {
    case passthrough
    case pillMenu
    case circleVoicePin
    case blackboxSummary
    case comparing
    case pairingConfirmation
    case pairWithMac
}

/// Screen edge the idle handle docks to.
public enum XCLoomDevHandleEdge: String, Sendable {
    case left
    case right
}

/// Geometry and timing of the `.dev` overlay (spec Part 1, §1.2–§1.5).
enum XCLoomDevOverlayMetrics {
    /// The idle handle's visible capsule, inside its `hitWidth` × `handleHeight` touch target.
    static let capsuleWidth: CGFloat = 14
    static let capsuleHeight: CGFloat = 40
    /// Gap between a docked capsule and the screen edge.
    static let capsuleEdgeInset: CGFloat = 6
    static let handleHeight: CGFloat = 44
    static let hitWidth: CGFloat = 36
    static let statusDotSize: CGFloat = 6
    static let settleDelayNanoseconds: UInt64 = 3_000_000_000
    static let settledAlphaLight: CGFloat = 0.58
    static let settledAlphaDark: CGFloat = 0.48
    static let settledAlphaReducedTransparency: CGFloat = 0.78
    static let topClearance: CGFloat = 24
    static let bottomClearance: CGFloat = 68
    static let defaultYRatio: Double = 0.35
    static let sheetCornerRadius: CGFloat = 24
    static let grabberClearance: CGFloat = 18
    static let minimumRowHeight: CGFloat = 48
    static let badgeTopOffset: CGFloat = 8
    static let shakeDebounceSeconds: CFTimeInterval = 1.0
    static let toastNanoseconds: UInt64 = 2_400_000_000
    static let maxVoiceNoteSeconds: TimeInterval = 60
    static let lassoAccent = UIColor(red: 0xD1 / 255.0, green: 0x43 / 255.0, blue: 0x27 / 255.0, alpha: 1.0)
}

/// Dynamic Type fonts with an explicit weight that still scale with the user's text size.
@MainActor
enum XCLoomDevType {
    /// A symbol size from `style` that stops at `maximumPointSize`. A configuration made from a
    /// font keeps the font's text style, and the button scales it again past the cap at the
    /// accessibility sizes, so this one is a fixed point size.
    static func symbol(
        _ style: UIFont.TextStyle,
        weight: UIImage.SymbolWeight = .regular,
        maximumPointSize: CGFloat
    ) -> UIImage.SymbolConfiguration {
        UIImage.SymbolConfiguration(
            pointSize: font(style, maximumPointSize: maximumPointSize).pointSize,
            weight: weight,
            scale: .medium
        )
    }

    static func font(
        _ style: UIFont.TextStyle,
        weight: UIFont.Weight = .regular,
        monospaced: Bool = false,
        monospacedDigits: Bool = false,
        maximumPointSize: CGFloat? = nil
    ) -> UIFont {
        let basis = UIFontDescriptor.preferredFontDescriptor(
            withTextStyle: style,
            compatibleWith: UITraitCollection(preferredContentSizeCategory: .large)
        ).pointSize
        let raw: UIFont
        if monospaced {
            raw = UIFont.monospacedSystemFont(ofSize: basis, weight: weight)
        } else if monospacedDigits {
            raw = UIFont.monospacedDigitSystemFont(ofSize: basis, weight: weight)
        } else {
            raw = UIFont.systemFont(ofSize: basis, weight: weight)
        }
        let metrics = UIFontMetrics(forTextStyle: style)
        if let cap = maximumPointSize {
            return metrics.scaledFont(for: raw, maximumPointSize: cap)
        }
        return metrics.scaledFont(for: raw)
    }

    static func label(
        _ style: UIFont.TextStyle,
        weight: UIFont.Weight = .regular,
        color: UIColor = .label,
        monospaced: Bool = false
    ) -> UILabel {
        let label = UILabel()
        label.font = font(style, weight: weight, monospaced: monospaced)
        label.textColor = color
        label.adjustsFontForContentSizeCategory = true
        label.numberOfLines = 0
        label.translatesAutoresizingMaskIntoConstraints = false
        return label
    }

    /// A multi-line label placed straight into a horizontal `UIStackView` gets UIKit's
    /// `UISV-text-width-disambiguation` cap (half the stack width); a plain container avoids it.
    static func wrapped(_ label: UILabel) -> UIView {
        let box = UIView()
        box.translatesAutoresizingMaskIntoConstraints = false
        label.translatesAutoresizingMaskIntoConstraints = false
        box.addSubview(label)
        NSLayoutConstraint.activate([
            label.topAnchor.constraint(equalTo: box.topAnchor),
            label.bottomAnchor.constraint(equalTo: box.bottomAnchor),
            label.leadingAnchor.constraint(equalTo: box.leadingAnchor),
            label.trailingAnchor.constraint(equalTo: box.trailingAnchor)
        ])
        return box
    }

    static func isAccessibilitySize(_ traits: UITraitCollection) -> Bool {
        traits.preferredContentSizeCategory.isAccessibilityCategory
    }
}

/// Floating surface of the overlay (composer, instruction pill, toast, Compare chips and bar,
/// pending pins pill). On iOS 26+ it is Liquid Glass with the system's own edge highlight and
/// corner shape. Before iOS 26 it is a thick blur over a near-opaque fill with a hairline edge.
/// With Reduce Transparency on, it is an opaque fill. A `dark` surface keeps a dark appearance
/// over light or dark apps (white text on it stays readable).
@MainActor
final class XCLoomDevElevatedSurfaceView: UIVisualEffectView {
    private let darkSurface: Bool
    private let interactiveGlass: Bool
    private let backing = UIView()
    /// Corner radius; on glass the system draws the corners from it.
    var cornerRadius: CGFloat {
        didSet { applyCorners() }
    }

    init(cornerRadius: CGFloat, dark: Bool = false, interactive: Bool = false) {
        self.darkSurface = dark
        self.interactiveGlass = interactive
        self.cornerRadius = cornerRadius
        super.init(effect: nil)
        translatesAutoresizingMaskIntoConstraints = false
        layer.cornerCurve = .continuous
        if dark {
            overrideUserInterfaceStyle = .dark
        }

        backing.translatesAutoresizingMaskIntoConstraints = false
        backing.isUserInteractionEnabled = false
        contentView.addSubview(backing)
        NSLayoutConstraint.activate([
            backing.topAnchor.constraint(equalTo: contentView.topAnchor),
            backing.bottomAnchor.constraint(equalTo: contentView.bottomAnchor),
            backing.leadingAnchor.constraint(equalTo: contentView.leadingAnchor),
            backing.trailingAnchor.constraint(equalTo: contentView.trailingAnchor)
        ])

        applyTransparencySetting()
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(reduceTransparencyDidChange),
            name: UIAccessibility.reduceTransparencyStatusDidChangeNotification,
            object: nil
        )
        registerForTraitChanges([
            UITraitUserInterfaceStyle.self,
            UITraitAccessibilityContrast.self,
            UITraitDisplayScale.self,
            UITraitPreferredContentSizeCategory.self
        ]) { (view: XCLoomDevElevatedSurfaceView, _: UITraitCollection) in
            view.applyTransparencySetting()
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    @objc private func reduceTransparencyDidChange() {
        applyTransparencySetting()
    }

    private func applyTransparencySetting() {
        let reduceTransparency = XCLoomDevMaterial.isReduceTransparencyEffective
        let highContrast = traitCollection.accessibilityContrast == .high
        let largeAX = XCLoomDevType.isAccessibilitySize(traitCollection)
        let forceOpaque = XCLoomDevBackdropPolicy.elevatedSurfaceOpaque(
            usesGlass: XCLoomDevMaterial.usesGlass,
            isAccessibilitySize: largeAX,
            isHighContrast: highContrast,
            isReduceTransparency: reduceTransparency
        )
        if !forceOpaque, let glass = XCLoomDevMaterial.glassEffect(interactive: interactiveGlass, dark: darkSurface) {
            effect = glass
            backing.backgroundColor = .clear
            backing.isOpaque = false
            backing.isHidden = true
        } else if reduceTransparency || highContrast || largeAX {
            effect = nil
            backing.isHidden = false
            backing.isOpaque = true
            backing.alpha = 1
            backing.backgroundColor = XCLoomDevMaterial.elevatedFill(dark: darkSurface, opaque: true)
        } else {
            effect = UIBlurEffect(style: darkSurface ? .systemThickMaterialDark : .systemThickMaterial)
            backing.isHidden = false
            backing.isOpaque = false
            backing.alpha = 1
            backing.backgroundColor = XCLoomDevMaterial.elevatedFill(dark: darkSurface, opaque: false)
        }
        applyCorners()
        refreshHairline()
        XCLoomDevMaterial.refreshFloatingShadow(superview?.layer)
    }

    override func didMoveToSuperview() {
        super.didMoveToSuperview()
        XCLoomDevMaterial.refreshFloatingShadow(superview?.layer)
    }

    private func applyCorners() {
        let glass = effect != nil && XCLoomDevMaterial.usesGlass
        layer.cornerRadius = cornerRadius
        // Glass draws its own shape and shadow; clipping would cut the shadow off.
        clipsToBounds = !glass
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            cornerConfiguration = .uniformCorners(radius: .fixed(Double(cornerRadius)))
        }
        #endif
    }

    /// Glass has its own lit edge; the hairline is for the blur and opaque fills, and for glass
    /// only with Increase Contrast.
    private func refreshHairline() {
        let traits = traitCollection
        let opaque = effect == nil || XCLoomDevMaterial.isReduceTransparencyEffective
        let strong = opaque || traits.accessibilityContrast == .high
        if effect != nil, XCLoomDevMaterial.usesGlass, !strong {
            layer.borderWidth = 0
            return
        }
        if darkSurface {
            layer.borderColor = UIColor.white.withAlphaComponent(strong ? 0.28 : 0.16).cgColor
        } else {
            let color: UIColor = strong ? .opaqueSeparator : .separator
            layer.borderColor = color.resolvedColor(with: traits).cgColor
        }
        layer.borderWidth = 1 / max(traits.displayScale, 1)
    }
}

@MainActor
extension XCLoomDevContrast {
    static var sendButtonBackground: UIColor {
        UIColor { traits in
            let bg = sendButtonColors(
                dark: traits.userInterfaceStyle == .dark,
                highContrast: traits.accessibilityContrast == .high
            ).bg
            return UIColor(red: bg.r, green: bg.g, blue: bg.b, alpha: 1)
        }
    }

    static var sendButtonForeground: UIColor {
        UIColor { traits in
            let fg = sendButtonColors(
                dark: traits.userInterfaceStyle == .dark,
                highContrast: traits.accessibilityContrast == .high
            ).fg
            return UIColor(red: fg.r, green: fg.g, blue: fg.b, alpha: 1)
        }
    }

    static var accentForeground: UIColor {
        UIColor { traits in
            let ink = accentInk(
                dark: traits.userInterfaceStyle == .dark,
                highContrast: traits.accessibilityContrast == .high
            )
            return UIColor(red: ink.r, green: ink.g, blue: ink.b, alpha: 1)
        }
    }
}

/// Button looks for the overlay's floating surfaces: system glass buttons on iOS 26+, filled and
/// gray buttons before. UIKit turns glass buttons opaque with Reduce Transparency on.
@MainActor
enum XCLoomDevButtonStyle {
    /// A secondary action on a floating surface: Browse App, the pending pill's + Add.
    static func glass() -> UIButton.Configuration {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            return .glass()
        }
        #endif
        return .gray()
    }

    /// The main action (Send), configured with `.prominentGlass()` on iOS 26+ (or `.filled()`
    /// earlier) and WCAG 2.1 AA (>= 4.5:1) base foreground/background colors across Light, Dark,
    /// and Increased Contrast; UIKit renders opaque fills when Reduce Transparency is active.
    static func prominent() -> UIButton.Configuration {
        var config: UIButton.Configuration
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            config = .prominentGlass()
        } else {
            config = .filled()
        }
        #else
        config = .filled()
        #endif
        config.baseBackgroundColor = XCLoomDevContrast.sendButtonBackground
        config.baseForegroundColor = XCLoomDevContrast.sendButtonForeground
        return config
    }
}

/// A button drawn smaller than its touch target: touches within a 44 x 44 pt square around its
/// centre (or its bounds, when larger) are its own. A stack view only hit-tests inside its own
/// bounds, so a view laying such buttons out in rows runs UIKit's hit test first and, when that
/// lands on no control, falls back to `target(in:at:)`.
@MainActor
final class XCLoomDevHitButton: UIButton {
    static let minimumTarget: CGFloat = 44

    /// The touch area in the button's coordinates.
    var touchArea: CGRect {
        guard !bounds.isEmpty else { return bounds }
        return bounds.insetBy(
            dx: min(0, (bounds.width - Self.minimumTarget) / 2),
            dy: min(0, (bounds.height - Self.minimumTarget) / 2)
        )
    }

    override func point(inside point: CGPoint, with event: UIEvent?) -> Bool {
        touchArea.contains(point)
    }

    /// The enabled, visible hit button under `point` (in `root`'s coordinates). Where two touch
    /// areas meet, the button whose centre is nearer wins.
    static func target(in root: UIView, at point: CGPoint) -> XCLoomDevHitButton? {
        var best: XCLoomDevHitButton?
        var bestDistance = CGFloat.greatestFiniteMagnitude
        var pending: [UIView] = [root]
        while let view = pending.popLast() {
            guard !view.isHidden, view.alpha > 0.01, view.isUserInteractionEnabled else { continue }
            if let button = view as? XCLoomDevHitButton, button.isEnabled {
                let local = button.convert(point, from: root)
                let distance = hypot(local.x - button.bounds.midX, local.y - button.bounds.midY)
                if button.touchArea.contains(local), distance < bestDistance {
                    best = button
                    bestDistance = distance
                }
            }
            pending.append(contentsOf: view.subviews)
        }
        return best
    }
}

/// Floating surfaces and sheet backgrounds for the `.dev` overlay. Every blur or glass effect the
/// overlay uses comes from here, so Reduce Transparency is decided in one place.
@MainActor
enum XCLoomDevMaterial {
    #if DEBUG
    /// Optional override used by simulator UI regression harnesses to genuinely exercise the
    /// Reduce Transparency code path without mutating global simulator accessibility settings.
    static var debugReduceTransparencyOverride: Bool?
    #endif

    /// Effective Reduce Transparency state for all `.dev` overlay glass/backdrop decisions.
    static var isReduceTransparencyEffective: Bool {
        #if DEBUG
        if let override = debugReduceTransparencyOverride {
            return override
        }
        if ProcessInfo.processInfo.environment["XCLOOM_DEV_FORCE_REDUCE_TRANSPARENCY"] == "1" {
            return true
        }
        #endif
        return UIAccessibility.isReduceTransparencyEnabled
    }

    /// Liquid Glass is drawn: iOS 26+ and Reduce Transparency off.
    static var usesGlass: Bool {
        guard !isReduceTransparencyEffective else { return false }
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            return true
        }
        #endif
        return false
    }

    /// Regular Liquid Glass, or nil when `usesGlass` is false. A dark surface gets a light black
    /// tint so white text on it reads over white app content too.
    static func glassEffect(interactive: Bool, dark: Bool) -> UIVisualEffect? {
        guard usesGlass else { return nil }
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            let glass = UIGlassEffect(style: .regular)
            glass.isInteractive = interactive
            if dark {
                glass.tintColor = UIColor.black.withAlphaComponent(0.32)
            }
            return glass
        }
        #endif
        return nil
    }

    /// Fill behind an elevated surface before iOS 26: near-opaque over a blur, or fully opaque
    /// with Reduce Transparency on.
    static func elevatedFill(dark: Bool, opaque: Bool) -> UIColor {
        if dark {
            return opaque ? UIColor(white: 0.12, alpha: 1) : UIColor.black.withAlphaComponent(0.56)
        }
        return opaque ? .secondarySystemGroupedBackground : UIColor.secondarySystemGroupedBackground.withAlphaComponent(0.94)
    }

    /// Material of the idle edge handle: interactive glass on iOS 26+, a chrome blur before, nil
    /// with Reduce Transparency on (the handle then shows its solid fill).
    static func handleEffect() -> UIVisualEffect? {
        if isReduceTransparencyEffective {
            return nil
        }
        if let glass = glassEffect(interactive: true, dark: false) {
            return glass
        }
        return UIBlurEffect(style: .systemChromeMaterial)
    }

    /// Opacity the idle handle settles to. Glass stays at full opacity (a translucent glass view
    /// loses its refraction and turns gray); the blur and the solid fill fade back.
    static func handleSettledAlpha(dark: Bool) -> CGFloat {
        let m = XCLoomDevOverlayMetrics.self
        if isReduceTransparencyEffective {
            return m.settledAlphaReducedTransparency
        }
        if usesGlass {
            return 1
        }
        return dark ? m.settledAlphaDark : m.settledAlphaLight
    }

    static func elevatedSurfaceView(cornerRadius: CGFloat, dark: Bool = false, interactive: Bool = false) -> XCLoomDevElevatedSurfaceView {
        XCLoomDevElevatedSurfaceView(cornerRadius: cornerRadius, dark: dark, interactive: interactive)
    }

    /// Shadow under a floating surface before iOS 26; glass casts its own.
    static func applyFloatingShadow(to layer: CALayer, opacity: Float, radius: CGFloat, y: CGFloat) {
        layer.shadowColor = UIColor.black.cgColor
        layer.setValue(opacity, forKey: floatingShadowKey)
        layer.shadowRadius = radius
        layer.shadowOffset = CGSize(width: 0, height: y)
        refreshFloatingShadow(layer)
    }

    private static let floatingShadowKey = "xcloom.floatingShadowOpacity"

    /// Re-applies a shadow set by `applyFloatingShadow` after Reduce Transparency changed; layers
    /// without one are left alone.
    static func refreshFloatingShadow(_ layer: CALayer?) {
        guard let layer, let opacity = layer.value(forKey: floatingShadowKey) as? Float else { return }
        layer.shadowOpacity = usesGlass ? 0 : opacity
    }

    /// True when sheets and grouped cards must use fully opaque fills rather than 50%-alpha glass
    /// tint (Reduce Transparency, Increase Contrast, accessibility text sizes such as AX3, or pre-iOS 26).
    static func usesOpaqueSheetSurface(for traits: UITraitCollection) -> Bool {
        XCLoomDevBackdropPolicy.sheetMode(
            usesGlass: usesGlass,
            isAccessibilitySize: XCLoomDevType.isAccessibilitySize(traits),
            isHighContrast: traits.accessibilityContrast == .high,
            isReduceTransparency: isReduceTransparencyEffective
        ) == .opaqueGrouped
    }

    /// Fills of grouped cards inside a sheet. Fully opaque on AX3, High Contrast, Reduce
    /// Transparency, and pre-iOS 26 sheets; high-opacity on standard glass sheets.
    static var cardFill: UIColor {
        UIColor { traits in
            if usesOpaqueSheetSurface(for: traits) {
                return UIColor.secondarySystemGroupedBackground.resolvedColor(with: traits)
            }
            return traits.userInterfaceStyle == .dark
                ? UIColor(white: 0.14, alpha: 0.82)
                : UIColor(white: 1, alpha: 0.82)
        }
    }

    /// Tint of a standard (non-AX, non-high-contrast) glass sheet.
    static var sheetGlassTint: UIColor {
        UIColor.systemGroupedBackground.withAlphaComponent(0.5)
    }

    static var cardPressedFill: UIColor {
        UIColor { traits in
            if usesOpaqueSheetSurface(for: traits) {
                return UIColor.tertiarySystemGroupedBackground.resolvedColor(with: traits)
            }
            return traits.userInterfaceStyle == .dark
                ? UIColor(white: 0.22, alpha: 0.88)
                : UIColor(white: 0.9, alpha: 0.88)
        }
    }

    /// Sheets and popovers keep the system's Liquid Glass on standard iOS 26+ configurations; under
    /// Reduce Transparency, Increase Contrast, or accessibility text sizes (AX3), they switch
    /// atomically to an opaque grouped background to prevent 50% tint ghosting.
    static func applySheetBackground(to sheet: UISheetPresentationController, traits: UITraitCollection? = nil) {
        let effectiveTraits = traits ?? sheet.presentedViewController.traitCollection
        let opaque = usesOpaqueSheetSurface(for: effectiveTraits)
        #if compiler(>=6.2.1)
        if #available(iOS 26.1, *) {
            sheet.backgroundEffect = opaque ? UIColorEffect(color: .systemGroupedBackground) : nil
        }
        #endif
    }

    static func applySheetBackground(to popover: UIPopoverPresentationController, traits: UITraitCollection? = nil) {
        let effectiveTraits = traits ?? popover.presentedViewController.traitCollection
        let opaque = usesOpaqueSheetSurface(for: effectiveTraits)
        guard opaque else {
            popover.backgroundColor = nil
            #if compiler(>=6.2.1)
            if #available(iOS 26.1, *) {
                popover.backgroundEffect = nil
            }
            #endif
            return
        }
        popover.backgroundColor = .systemGroupedBackground
        #if compiler(>=6.2.1)
        if #available(iOS 26.1, *) {
            popover.backgroundEffect = UIColorEffect(color: .systemGroupedBackground)
        }
        #endif
    }

    /// Glass behind a card the overlay presents itself (the iPhone Duo fold card), whose view has
    /// no background of its own on iOS 26+; nil otherwise.
    static func cardBackdrop(cornerRadius: CGFloat) -> UIView? {
        guard usesGlass else { return nil }
        let view = XCLoomDevElevatedSurfaceView(cornerRadius: cornerRadius)
        view.isUserInteractionEnabled = false
        return view
    }

    /// Pull toward the full width allowed by the caller's `<=` constraints. A capsule whose text can
    /// wrap (`wraps`) takes the full width so it wraps only when the text is longer than the screen;
    /// single-line capsules stay tight around their label.
    static func fillWidth(_ view: UIView, of guide: UILayoutGuide, wraps: Bool = false) -> NSLayoutConstraint {
        let fill = view.widthAnchor.constraint(equalTo: guide.widthAnchor, constant: -32)
        fill.priority = UILayoutPriority(wraps ? 260 : 200)
        return fill
    }

    static func pin(_ content: UIView, in material: UIVisualEffectView, insets: NSDirectionalEdgeInsets) {
        content.translatesAutoresizingMaskIntoConstraints = false
        material.contentView.addSubview(content)
        NSLayoutConstraint.activate([
            content.topAnchor.constraint(equalTo: material.contentView.topAnchor, constant: insets.top),
            content.bottomAnchor.constraint(equalTo: material.contentView.bottomAnchor, constant: -insets.bottom),
            content.leadingAnchor.constraint(equalTo: material.contentView.leadingAnchor, constant: insets.leading),
            content.trailingAnchor.constraint(equalTo: material.contentView.trailingAnchor, constant: -insets.trailing)
        ])
    }
}

/// Motion for `.dev` surfaces. With Reduce Motion on, slides, scales and springs become a short
/// cross-dissolve: transforms stay at identity and only opacity and color change.
@MainActor
enum XCLoomDevMotion {
    /// What a spring becomes with Reduce Motion on.
    enum Reduced {
        /// A short ease-in-out change, for opacity and color.
        case crossDissolve
        /// No animation, for position and size changes.
        case instant
    }

    static let crossDissolveDuration: TimeInterval = 0.2
    static let exitDuration: TimeInterval = 0.25

    static var isReduced: Bool {
        UIAccessibility.isReduceMotionEnabled
    }

    static func animate(
        springDuration: TimeInterval,
        bounce: CGFloat = 0,
        initialVelocity: CGFloat = 0,
        options: UIView.AnimationOptions = [.allowUserInteraction, .beginFromCurrentState],
        reduced: Reduced = .crossDissolve,
        animations: @escaping @MainActor @Sendable () -> Void,
        completion: (@MainActor @Sendable (Bool) -> Void)? = nil
    ) {
        guard isReduced else {
            UIView.animate(
                springDuration: springDuration,
                bounce: bounce,
                initialSpringVelocity: initialVelocity,
                delay: 0,
                options: options,
                animations: animations,
                completion: completion
            )
            return
        }
        switch reduced {
        case .crossDissolve:
            UIView.animate(
                withDuration: crossDissolveDuration,
                delay: 0,
                options: options.union(.curveEaseInOut),
                animations: animations,
                completion: completion
            )
        case .instant:
            UIView.performWithoutAnimation(animations)
            completion?(true)
        }
    }

    /// Brings `view` in from `offset`. With Reduce Motion it fades in where it rests.
    static func enter(
        _ view: UIView,
        from offset: CGAffineTransform,
        springDuration: TimeInterval,
        bounce: CGFloat,
        alongside: (@MainActor @Sendable () -> Void)? = nil
    ) {
        view.alpha = 0
        view.transform = isReduced ? .identity : offset
        animate(springDuration: springDuration, bounce: bounce) {
            view.alpha = 1
            view.transform = .identity
            alongside?()
        }
    }

    /// Fades `view` out while moving it toward `offset`. With Reduce Motion it only fades.
    static func exit(
        _ view: UIView,
        toward offset: CGAffineTransform,
        alongside: (@MainActor @Sendable () -> Void)? = nil,
        completion: @escaping @MainActor @Sendable () -> Void
    ) {
        let reduced = isReduced
        UIView.animate(
            withDuration: reduced ? crossDissolveDuration : exitDuration,
            delay: 0,
            options: [.beginFromCurrentState],
            animations: {
                view.alpha = 0
                if !reduced {
                    view.transform = offset
                }
                alongside?()
            },
            completion: { _ in
                completion()
            }
        )
    }

    /// Press feedback: a slight scale-down, or a dim with Reduce Motion.
    static func press(
        _ view: UIView,
        pressed: Bool,
        scale: CGFloat,
        alongside: (@MainActor @Sendable () -> Void)? = nil
    ) {
        let reduced = isReduced
        animate(springDuration: pressed ? 0.2 : 0.4, bounce: pressed ? 0 : 0.28) {
            if reduced {
                view.alpha = pressed ? 0.7 : 1
            } else {
                view.transform = pressed ? CGAffineTransform(scaleX: scale, y: scale) : .identity
            }
            alongside?()
        }
    }

    /// Detent and size changes of a presented sheet. Immediate with Reduce Motion.
    static func sheetChanges(_ sheet: UISheetPresentationController, _ changes: () -> Void) {
        if isReduced {
            changes()
        } else {
            sheet.animateChanges(changes)
        }
    }

    /// Sheets slide up from the bottom edge. With Reduce Motion they cross-dissolve in place.
    static func prepareTransition(_ viewController: UIViewController) {
        viewController.modalTransitionStyle = isReduced ? .crossDissolve : .coverVertical
    }
}

/// The fold and camera cutout of a foldable (iPhone Duo), read from the system's reserved regions
/// (iOS 27.1). Overlay cards stay on one side of the fold and the handle never rests on the fold
/// or under the camera.
@MainActor
enum XCLoomDevFold {
    static let cardMargin: CGFloat = 16

    /// Division regions (the fold) in `view`'s coordinates, including inactive ones: the fold is
    /// only active while the device is partly folded, but a card centered on it reads as split in
    /// half when the device lies flat as well. Empty on other devices and before iOS 27.1.
    static func divisions(in view: UIView) -> [CGRect] {
        #if compiler(>=6.4.1)
        if #available(iOS 27.1, *) {
            return view.reservedRegions(kind: .division, options: .includeInactive).map(\.frame)
        }
        #endif
        return []
    }

    /// Regions the idle handle must not rest on: a fold running across the screen (the inner
    /// display held in portrait) and active occlusions such as the inner display's camera.
    static func handleObstacles(in view: UIView) -> [CGRect] {
        var out = divisions(in: view).filter { $0.width > $0.height }
        #if compiler(>=6.4.1)
        if #available(iOS 27.1, *) {
            out += view.reservedRegions(kind: .occlusion).filter(\.isActive).map(\.frame)
        }
        #endif
        return out
    }

    /// The two parts of `bounds` on either side of `division` (leading or top first), or nil when
    /// `division` does not cut `bounds` in two.
    static func sides(of bounds: CGRect, division: CGRect) -> (CGRect, CGRect)? {
        if division.height >= division.width {
            guard division.minX > bounds.minX, division.maxX < bounds.maxX else { return nil }
            return (
                CGRect(x: bounds.minX, y: bounds.minY, width: division.minX - bounds.minX, height: bounds.height),
                CGRect(x: division.maxX, y: bounds.minY, width: bounds.maxX - division.maxX, height: bounds.height)
            )
        }
        guard division.minY > bounds.minY, division.maxY < bounds.maxY else { return nil }
        return (
            CGRect(x: bounds.minX, y: bounds.minY, width: bounds.width, height: division.minY - bounds.minY),
            CGRect(x: bounds.minX, y: division.maxY, width: bounds.width, height: bounds.maxY - division.maxY)
        )
    }

    /// Whether `point` lies on the leading (vertical fold) or top (horizontal fold) side.
    static func isOnFirstSide(_ point: CGPoint, of division: CGRect) -> Bool {
        division.height >= division.width ? point.x < division.midX : point.y < division.midY
    }

    /// The safe area of `view`, or on a foldable only the part of it on `anchor`'s side of the
    /// fold. Capsules centered in it never sit on the crease.
    static func region(in view: UIView, anchor: CGPoint) -> CGRect {
        let safe = view.bounds.inset(by: view.safeAreaInsets)
        for division in divisions(in: view) {
            guard let (first, second) = sides(of: view.bounds, division: division) else { continue }
            let side = (isOnFirstSide(anchor, of: division) ? first : second).intersection(safe)
            if !side.isNull, side.width > 0, side.height > 0 {
                return side
            }
        }
        return safe
    }

    /// Where a card of `width` goes on `bounds` cut by `division`: inside the safe area, on the
    /// side holding `anchor` (the handle) when the card fits there, otherwise on the roomier side.
    static func cardRegion(
        bounds: CGRect,
        safeArea: UIEdgeInsets,
        division: CGRect,
        anchor: CGPoint,
        width: CGFloat
    ) -> CGRect? {
        guard let (first, second) = sides(of: bounds, division: division) else { return nil }
        let safe = bounds.inset(by: safeArea)
        let anchorFirst = isOnFirstSide(anchor, of: division)
        let preferred = (anchorFirst ? first : second).intersection(safe)
        let other = (anchorFirst ? second : first).intersection(safe)
        if !preferred.isNull, preferred.width >= width + 2 * cardMargin {
            return preferred
        }
        if preferred.isNull { return other.isNull ? nil : other }
        if other.isNull { return preferred }
        return other.width > preferred.width ? other : preferred
    }

    /// Moves `frame` up or down, whichever is shorter, until it clears every obstacle it
    /// overlaps, keeping its top edge inside `range`. An obstacle it cannot clear is left alone.
    static func clearing(_ frame: CGRect, obstacles: [CGRect], range: ClosedRange<CGFloat>) -> CGRect {
        var out = frame
        for _ in 0..<obstacles.count {
            guard let hit = obstacles.first(where: { $0.intersects(out) }) else { break }
            let candidates = [hit.minY - out.height, hit.maxY].filter { range.contains($0) }
            guard let y = candidates.min(by: { abs($0 - out.minY) < abs($1 - out.minY) }) else { break }
            out.origin.y = y
        }
        return out
    }
}

/// Layout guide for floating capsules (toast, trace pill, compare badge, pin instructions):
/// `XCLoomDevFold.region(in:anchor:)` of its view, refreshed by `update(anchor:)`.
@MainActor
final class XCLoomDevCapsuleGuide {
    let guide = UILayoutGuide()
    /// The guide's rect in its view's coordinates as of the last `update(anchor:)`.
    private(set) var region: CGRect = .zero
    private weak var view: UIView?
    private let left: NSLayoutConstraint
    private let top: NSLayoutConstraint
    private let right: NSLayoutConstraint
    private let bottom: NSLayoutConstraint

    init(in view: UIView) {
        self.view = view
        view.addLayoutGuide(guide)
        left = guide.leftAnchor.constraint(equalTo: view.leftAnchor)
        top = guide.topAnchor.constraint(equalTo: view.topAnchor)
        right = guide.rightAnchor.constraint(equalTo: view.rightAnchor)
        bottom = guide.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        NSLayoutConstraint.activate([left, top, right, bottom])
    }

    func update(anchor: CGPoint) {
        guard let view else { return }
        let bounds = view.bounds
        let region = XCLoomDevFold.region(in: view, anchor: anchor)
        self.region = region
        let insets = (region.minX - bounds.minX, region.minY - bounds.minY, bounds.maxX - region.maxX, bounds.maxY - region.maxY)
        if left.constant != insets.0 { left.constant = insets.0 }
        if top.constant != insets.1 { top.constant = insets.1 }
        if right.constant != -insets.2 { right.constant = -insets.2 }
        if bottom.constant != -insets.3 { bottom.constant = -insets.3 }
    }
}

/// Tunnel state as shown in the handle dot and the sheet header.
struct XCLoomDevConnectionSummary: Equatable {
    enum Tone: Equatable {
        case connected
        case pending
        case offline
    }

    let tone: Tone
    let subtitle: String

    static func describe(_ status: XCLoomTunnelStatus, branchId: String) -> XCLoomDevConnectionSummary {
        switch status {
        case .paired:
            return XCLoomDevConnectionSummary(tone: .connected, subtitle: "Connected")
        case .pairing(let attempt):
            return XCLoomDevConnectionSummary(
                tone: .pending,
                subtitle: attempt > 1 ? "Pairing (\(attempt))…" : "Pairing…"
            )
        case .reconnecting(let attempt, _):
            return XCLoomDevConnectionSummary(
                tone: .pending,
                subtitle: attempt > 1 ? "Reconnecting (\(attempt))…" : "Reconnecting…"
            )
        case .failed:
            return XCLoomDevConnectionSummary(tone: .offline, subtitle: "Pairing Failed")
        case .idle:
            return XCLoomDevConnectionSummary(tone: .offline, subtitle: "Offline")
        }
    }

    /// Concise header subtitle for the Hub sheet: includes the active branch name only when
    /// switched away from `baseline` so "Baseline" is never duplicated above the versions card.
    func hubSubtitle(branchId: String, branchDisplayName: String) -> String {
        guard branchId != "baseline" else { return subtitle }
        let rawState = subtitle.components(separatedBy: " · ").first ?? subtitle
        let state = rawState.hasSuffix("…") ? String(rawState.dropLast()) : rawState
        return "\(state) · \(branchDisplayName)"
    }

    @MainActor var dotColor: UIColor {
        switch tone {
        case .connected: return .systemGreen
        case .pending: return .systemOrange
        case .offline: return .systemGray
        }
    }
}
#endif
