// MARK: - .dev pin queue: several comments circled, then sent together
//
// Concatenated after hot_agent_dev_pin.swift inside `#if DEBUG`. The queue itself, its wording
// and the wire payloads are UIKit-free in hot_agent_dev_style.swift (`XCLoomDevPinQueue`,
// `XCLoomDevPinPayload`); this file holds the controller glue, the numbered markers and the
// floating pill shown while the app is browsed with comments waiting.

#if canImport(UIKit) && !os(watchOS)
extension XCLoomDevEdgeHandleController {
    /// The page a pin belongs to: the app's view controller stack, as the before snapshots use.
    func currentPinRoute() -> String {
        "/" + XCLoomHotAgent.shared.captureCurrentRouteStackOnMain().joined(separator: "/")
    }

    static func pinBranchCommit() -> String {
        let raw = XCLoomHotAgent.shared.currentBranchId.trimmingCharacters(in: .whitespacesAndNewlines)
        return raw.isEmpty ? "baseline" : raw
    }

    /// A draft for the region circled now, with its elements and source location resolved on the
    /// page that is showing (later, on another page, they could not be), tied to the capture the
    /// canvas opened with.
    func makePinDraft(
        normalizedRect: XCLoomNormalizedRect,
        note: String,
        audio: Data?,
        audioMime: String = "audio/mp4",
        route: String,
        explicitAppWindow: UIWindow? = nil
    ) -> XCLoomDevPinDraft {
        let appWin = explicitAppWindow ?? XCLoomHotAgent.resolveActiveWindowContext().window
        let hit = appWin.map { Self.resolveHitContext(normalizedRect: normalizedRect, in: $0, route: route) }
            ?? XCLoomPinHitContext(elements: [], route: route)
        let source = hit.source
        return XCLoomDevPinDraft(
            route: route,
            rect: CGRect(x: normalizedRect.x, y: normalizedRect.y, width: normalizedRect.width, height: normalizedRect.height),
            hitElementId: hit.hitElementId,
            targetLabel: hit.displayLabel,
            note: note,
            audio: audio,
            audioMime: audioMime,
            sourceFile: source?.file,
            sourceLine: source?.line,
            viewType: source?.viewType,
            createdAtMs: Int64(Date().timeIntervalSince1970 * 1000.0),
            hitElements: hit.elements,
            snapshotId: currentPinSnapshotId.flatMap { pinSnapshots[$0] == nil ? nil : $0 }
        )
    }

    // MARK: Screenshots

    /// The app's window as it is, before the canvas covers it, at most
    /// `XCLoomDevPinShot.maxPixelWidth` pixels wide. Captures no waiting comment uses go.
    func capturePinSnapshot() {
        currentPinSnapshotId = nil
        trimPinSnapshots()
        guard let appWin = XCLoomHotAgent.resolveActiveWindowContext().window,
              xcIsFiniteRect(appWin.bounds),
              appWin.bounds.width >= 1, appWin.bounds.height >= 1 else { return }
        let scale = XCLoomDevPinShot.captureScale(pointWidth: appWin.bounds.width)
        guard scale.isFinite, scale > 0,
              appWin.bounds.width * scale >= 1,
              appWin.bounds.height * scale >= 1 else { return }
        let format = UIGraphicsImageRendererFormat()
        format.scale = scale
        format.opaque = true
        // Text inputs that hold text (passwords, codes, anything typed) are covered, not sent.
        let secrets = Self.textInputFrames(in: appWin).filter(\.holdsText).map(\.frame)
        let image = UIGraphicsImageRenderer(bounds: appWin.bounds, format: format).image { _ in
            appWin.drawHierarchy(in: appWin.bounds, afterScreenUpdates: false)
            UIColor.systemGray3.setFill()
            for frame in secrets {
                guard xcIsFiniteRect(frame), frame.width > 0, frame.height > 0 else { continue }
                let padded = frame.insetBy(dx: -2, dy: -2)
                guard xcIsFiniteRect(padded), padded.width > 0, padded.height > 0 else { continue }
                UIBezierPath(roundedRect: padded, cornerRadius: 6).fill()
            }
        }
        pinSnapshotSeq += 1
        pinSnapshots[pinSnapshotSeq] = (currentPinRoute(), image)
        currentPinSnapshotId = pinSnapshotSeq
    }

    /// Keeps only the captures `XCLoomDevPinShot.retainedIds` names: those of waiting comments
    /// and the open canvas's.
    func trimPinSnapshots() {
        pinSnapshots = XCLoomDevPinShot.trimmed(pinSnapshots, drafts: pinQueue.drafts, open: currentPinSnapshotId)
    }

    func clearPinSnapshots() {
        pinSnapshots.removeAll()
        currentPinSnapshotId = nil
    }

    /// One marked JPEG per capture the drafts were circled on: each circle outlined in red over a
    /// white edge, numbered when `drafts` is a batch. Within `XCLoomDevPinShot`'s size limits;
    /// a capture that cannot fit is left out.
    func composePinShots(for drafts: [XCLoomDevPinDraft]) -> [XCLoomDevPinShot] {
        let numbered = drafts.count > 1
        let shots = XCLoomDevPinShot.groups(drafts).compactMap { group -> XCLoomDevPinShot? in
            guard let snap = pinSnapshots[group.snapshotId] else { return nil }
            let size = snap.image.size
            let scale = snap.image.scale
            guard size.width.isFinite, size.height.isFinite, scale.isFinite, scale > 0 else { return nil }
            let pxW = (size.width * scale).rounded()
            let pxH = (size.height * scale).rounded()
            guard pxW.isFinite, pxH.isFinite, pxW >= 1, pxH >= 1 else { return nil }
            let format = UIGraphicsImageRendererFormat()
            format.scale = 1
            format.opaque = true
            let pixel = CGSize(width: pxW, height: pxH)
            let rendered = UIGraphicsImageRenderer(size: pixel, format: format).image { _ in
                snap.image.draw(in: CGRect(origin: .zero, size: pixel))
                let line = max(3, pixel.width / 160)
                for index in group.indices {
                    guard index >= 1, index <= drafts.count else { continue }
                    let r = drafts[index - 1].rect
                    guard xcIsFiniteRect(r), r.width > 0, r.height > 0 else { continue }
                    let box = CGRect(x: r.minX * pixel.width, y: r.minY * pixel.height,
                                     width: r.width * pixel.width, height: r.height * pixel.height)
                        .insetBy(dx: -line * 1.5, dy: -line * 1.5)
                    guard xcIsFiniteRect(box), box.width > 0, box.height > 0 else { continue }
                    let path = UIBezierPath(roundedRect: box, cornerRadius: max(0, min(box.width, box.height) / 4))
                    UIColor.white.setStroke()
                    path.lineWidth = line + 3
                    path.stroke()
                    UIColor.systemRed.setStroke()
                    path.lineWidth = line
                    path.stroke()
                    guard numbered else { continue }
                    let radius = max(13, pixel.width / 50)
                    let dot = CGRect(x: box.minX - radius, y: box.minY - radius, width: radius * 2, height: radius * 2)
                    UIColor.white.setFill()
                    UIBezierPath(ovalIn: dot.insetBy(dx: -2, dy: -2)).fill()
                    UIColor.systemRed.setFill()
                    UIBezierPath(ovalIn: dot).fill()
                    let text = NSAttributedString(string: "\(index)", attributes: [
                        .font: UIFont.systemFont(ofSize: radius * 1.1, weight: .bold),
                        .foregroundColor: UIColor.white
                    ])
                    let ts = text.size()
                    text.draw(at: CGPoint(x: dot.midX - ts.width / 2, y: dot.midY - ts.height / 2))
                }
            }
            for quality in [XCLoomDevPinShot.jpegQuality, 0.55, 0.4] {
                if let jpeg = rendered.jpegData(compressionQuality: quality), jpeg.count <= XCLoomDevPinShot.maxBytes {
                    return XCLoomDevPinShot(route: group.route, indices: group.indices, jpeg: jpeg)
                }
            }
            return nil
        }
        return XCLoomDevPinShot.withinBudget(shots)
    }

    /// Bytes of the finished voice memo, read without taking it from the recorder. A recording in
    /// progress is finished first; the memo it produced is kept, not discarded.
    func pendingVoiceNoteBytes() -> Int {
        #if canImport(AVFoundation)
        if voiceNotes.isRecording {
            finishVoiceRecording()
        }
        if case .recorded(let url, _) = voiceNotes.phase,
           let size = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? NSNumber {
            return size.intValue
        }
        #endif
        return 0
    }

    /// Takes the finished voice memo (its temp file is deleted), or nil.
    private func takeVoiceNote() -> Data? {
        stopRecordingTimer()
        #if canImport(AVFoundation)
        return (try? voiceNotes.transition(to: .sent)) ?? nil
        #else
        return nil
        #endif
    }

    /// "+ Add": the comment being written joins the queue and the canvas clears for the next one.
    /// A refusal is returned before anything is taken, so the comment stays as it was.
    func addPinToQueue(normalizedRect: XCLoomNormalizedRect, note: String?) -> XCLoomDevPinQueue.Refusal? {
        if let refusal = pinQueue.refusal(addingAudioBytes: pendingVoiceNoteBytes()) {
            UINotificationFeedbackGenerator().notificationOccurred(.warning)
            return refusal
        }
        let draft = makePinDraft(
            normalizedRect: normalizedRect,
            note: note ?? "",
            audio: takeVoiceNote(),
            route: currentPinRoute()
        )
        if case .failure(let error) = pinQueue.add(draft) {
            return error.refusal
        }
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        let queued = pinQueue.count
        UIAccessibility.post(
            notification: .announcement,
            argument: "Comment \(queued) added. \(XCLoomDevPinQueue.instruction(queued: queued))"
        )
        return nil
    }

    /// Send: the queue and the comment being written (if any) as one push, then the queue empties.
    @discardableResult
    func sendPinQueue(current: (rect: XCLoomNormalizedRect, note: String?)?) -> XCLoomDevPinQueue.Refusal? {
        if current != nil, let refusal = pinQueue.refusal(addingAudioBytes: pendingVoiceNoteBytes()) {
            UINotificationFeedbackGenerator().notificationOccurred(.warning)
            presentPinQueueRefusal(refusal)
            return refusal
        }
        let currentDraft = current.map {
            makePinDraft(normalizedRect: $0.rect, note: $0.note ?? "", audio: takeVoiceNote(), route: currentPinRoute())
        }
        guard case .success(let drafts) = pinQueue.sending(with: currentDraft), !drafts.isEmpty else {
            return nil
        }
        let branchCommit = Self.pinBranchCommit()
        let agentSessionId = XCLoomHotAgent.shared.currentAgentSessionId
        let batchId = "pin-batch-\(UUID().uuidString.lowercased())"
        let shots = composePinShots(for: drafts)
        clearPinSnapshots()
        pinQueue.removeAll()
        circleView?.setSending(true)
        dismissInteractiveOverlay()
        let count = drafts.count
        Task { @MainActor [weak self] in
            // Built here, inside the task: the payload dictionary is not Sendable.
            guard let payload = XCLoomDevPinPayload.forSend(
                drafts,
                batchId: batchId,
                branchCommit: branchCommit,
                agentSessionId: agentSessionId,
                createdAtMs: Int64(Date().timeIntervalSince1970 * 1000.0),
                shots: shots
            ) else { return }
            let delivery = await XCLoomHotAgent.shared.pushOrQueueDeviceArtifact(
                payload: payload,
                outboxPrefix: XCLoomDevPinPayload.outboxPrefix(drafts, batchId: batchId)
            )
            guard let self = self else { return }
            let shown = Self.describeDelivery(
                (delivery.pushedOnline, delivery.outboxPath),
                online: XCLoomDevPinQueue.sentTitle(count),
                queued: "Queued Offline",
                failed: count == 1 ? "Pin Not Saved" : "Comments Not Saved"
            )
            UINotificationFeedbackGenerator().notificationOccurred(shown.tone == .failure ? .error : .success)
            self.showToast(shown.title, detail: shown.detail, tone: shown.tone)
        }
        return nil
    }

    func presentPinQueueRefusal(_ refusal: XCLoomDevPinQueue.Refusal) {
        let alert = UIAlertController(title: "Can't Add This Comment", message: refusal.message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .cancel))
        rootViewController.present(alert, animated: true)
    }

    /// Cancel with comments waiting: discard them all, or keep editing.
    func confirmDiscardPins(total: Int) {
        let noun = total == 1 ? "1 comment" : "\(total) comments"
        let alert = UIAlertController(
            title: "Discard \(noun)?",
            message: "They have not been sent.",
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: "Keep Editing", style: .cancel))
        alert.addAction(UIAlertAction(title: "Discard \(noun)", style: .destructive) { [weak self] _ in
            guard let self = self else { return }
            self.pinQueue.removeAll()
            self.clearPinSnapshots()
            self.dismissInteractiveOverlay()
        })
        alert.view.accessibilityIdentifier = "xcloom.dev.pin.discard_confirm"
        rootViewController.present(alert, animated: true)
    }

    /// Browse App: back to the app with the queue kept; the pill at the handle brings it back.
    func browseAppWithQueuedPins() {
        guard !pinQueue.isEmpty else { return }
        dismissInteractiveOverlay()
        // The canvas is closed: its capture stays only if a waiting comment was circled on it.
        currentPinSnapshotId = nil
        trimPinSnapshots()
    }

    /// A marker was tapped: read, edit or delete that comment.
    func presentPinDraftActions(id: String, from source: UIView) {
        guard let number = pinQueue.number(of: id),
              let draft = pinQueue.drafts.first(where: { $0.id == id }) else { return }
        let message: String = {
            var lines: [String] = [draft.note.isEmpty ? "No note" : draft.note]
            if draft.audio != nil { lines.append("Voice note attached") }
            lines.append(draft.targetLabel)
            return lines.joined(separator: "\n")
        }()
        let sheet = UIAlertController(title: "Comment \(number)", message: message, preferredStyle: .actionSheet)
        sheet.addAction(UIAlertAction(title: "Edit Note", style: .default) { [weak self] _ in
            self?.presentPinNoteEditor(id: id)
        })
        sheet.addAction(UIAlertAction(title: "Delete Comment \(number)", style: .destructive) { [weak self] _ in
            guard let self = self else { return }
            self.pinQueue.remove(id: id)
            self.trimPinSnapshots()
            self.circleView?.refreshQueue()
            UIAccessibility.post(notification: .announcement, argument: "Comment \(number) deleted")
        })
        sheet.addAction(UIAlertAction(title: "Close", style: .cancel))
        sheet.popoverPresentationController?.sourceView = source
        sheet.popoverPresentationController?.sourceRect = source.bounds
        rootViewController.present(sheet, animated: true)
    }

    private func presentPinNoteEditor(id: String) {
        guard let number = pinQueue.number(of: id),
              let draft = pinQueue.drafts.first(where: { $0.id == id }) else { return }
        let alert = UIAlertController(title: "Comment \(number)", message: nil, preferredStyle: .alert)
        alert.addTextField { field in
            field.text = draft.note
            field.placeholder = "Note"
            field.clearButtonMode = .whileEditing
            field.accessibilityIdentifier = "xcloom.dev.pin.edit_note"
            // Kept within the length the Mac stores while typing or pasting.
            field.addAction(UIAction { [weak field] _ in
                guard let field = field, let text = field.text,
                      text.unicodeScalars.count > XCLoomDevPinLimits.noteScalars else { return }
                field.text = XCLoomDevPinLimits.clipScalars(text, maxScalars: XCLoomDevPinLimits.noteScalars)
            }, for: .editingChanged)
        }
        alert.addAction(UIAlertAction(title: "Cancel", style: .cancel))
        alert.addAction(UIAlertAction(title: "Save", style: .default) { [weak self, weak alert] _ in
            guard let self = self else { return }
            self.pinQueue.updateNote(id: id, to: alert?.textFields?.first?.text ?? "")
            self.circleView?.refreshQueue()
        })
        rootViewController.present(alert, animated: true)
    }

    // MARK: Pending pill

    /// Shown in passthrough while comments wait; gone otherwise.
    func refreshPendingPinsPill() {
        let wanted = interactionMode == .passthrough && !pinQueue.isEmpty
        guard wanted, let root = overlayWindow?.rootViewController?.view else {
            pendingPinsPill?.removeFromSuperview()
            pendingPinsPill = nil
            return
        }
        let pill = pendingPinsPill ?? {
            let made = XCLoomDevPendingPinsPill()
            made.onAdd = { [weak self] in self?.beginCircleAndVoicePin() }
            made.onSend = { [weak self] in self?.sendPinQueue(current: nil) }
            return made
        }()
        if pill.superview !== root {
            root.addSubview(pill)
            XCLoomDevMotion.enter(pill, from: CGAffineTransform(scaleX: 0.9, y: 0.9), springDuration: 0.4, bounce: 0.15)
            UIAccessibility.post(
                notification: .announcement,
                argument: "\(XCLoomDevPinQueue.pendingTitle(pinQueue.count)) waiting. Add more or send them from the pill by the handle."
            )
        }
        pendingPinsPill = pill
        pill.setCount(pinQueue.count)
        layoutPendingPinsPill()
    }

    /// Beside the handle, on its edge: under it, or above it when there is no room below.
    func layoutPendingPinsPill() {
        guard let pill = pendingPinsPill, let root = pill.superview else { return }
        let safe = root.safeAreaInsets
        let bounds = root.bounds
        guard xcIsFiniteRect(bounds), bounds.width > 0, bounds.height > 0 else { return }
        let availW = max(1, bounds.width - safe.left - safe.right - 16)
        let size = pill.systemLayoutSizeFitting(
            CGSize(width: min(360, availW), height: UIView.layoutFittingCompressedSize.height),
            withHorizontalFittingPriority: .fittingSizeLevel,
            verticalFittingPriority: .fittingSizeLevel
        )
        let width = max(1, min(size.width.isFinite ? size.width : availW, availW))
        let height = max(1, size.height.isFinite ? size.height : 44)
        let handle = xcIsFiniteRect(handleView.frame) ? handleView.frame : .zero
        let x = handleEdge == .right
            ? bounds.maxX - safe.right - 8 - width
            : bounds.minX + safe.left + 8
        var y = handle.maxY + 8
        if y + height > bounds.maxY - safe.bottom - 8 {
            y = handle.minY - 8 - height
        }
        y = max(bounds.minY + safe.top + 8, y)
        let frame = CGRect(x: x, y: y, width: width, height: height)
        if xcIsFiniteRect(frame) {
            pill.frame = frame
        }
    }

    func pendingPinsPillAcceptsTouch(atWindowPoint point: CGPoint) -> Bool {
        guard let pill = pendingPinsPill, let win = overlayWindow, pill.superview != nil, !pill.isHidden, pill.alpha > 0.01 else {
            return false
        }
        return pill.convert(pill.bounds, to: win).contains(point)
    }
}

/// `N comments · + Add · Send`, next to the handle while the app is browsed with comments waiting.
@MainActor
final class XCLoomDevPendingPinsPill: UIView {
    private static let pillButtonFont = UIConfigurationTextAttributesTransformer { incoming in
        var out = incoming
        out.font = XCLoomDevType.font(.footnote, weight: .semibold, maximumPointSize: 22)
        return out
    }
    var onAdd: (() -> Void)?
    var onSend: (() -> Void)?
    private let material = XCLoomDevMaterial.elevatedSurfaceView(cornerRadius: 24)
    private let countLabel = XCLoomDevType.label(.subheadline, weight: .semibold)
    private let addButton = UIButton(type: .system)
    private let sendButton = UIButton(type: .system)

    override init(frame: CGRect) {
        super.init(frame: frame)
        accessibilityIdentifier = "xcloom.dev.pin.pending"
        XCLoomDevMaterial.applyFloatingShadow(to: layer, opacity: 0.16, radius: 14, y: 5)
        addSubview(material)
        material.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            material.topAnchor.constraint(equalTo: topAnchor),
            material.bottomAnchor.constraint(equalTo: bottomAnchor),
            material.leadingAnchor.constraint(equalTo: leadingAnchor),
            material.trailingAnchor.constraint(equalTo: trailingAnchor)
        ])

        let dot = UIImageView(image: UIImage(systemName: "text.bubble.fill"))
        dot.tintColor = XCLoomDevOverlayMetrics.lassoAccent
        dot.preferredSymbolConfiguration = UIImage.SymbolConfiguration(textStyle: .subheadline, scale: .medium)
        dot.setContentHuggingPriority(.required, for: .horizontal)
        dot.isAccessibilityElement = false
        countLabel.numberOfLines = 1
        countLabel.font = XCLoomDevType.font(.footnote, weight: .semibold, maximumPointSize: 22)
        countLabel.accessibilityIdentifier = "xcloom.dev.pin.pending.count"

        var add = XCLoomDevButtonStyle.glass()
        add.buttonSize = .small
        add.title = "Add"
        add.image = UIImage(systemName: "plus")
        add.imagePadding = 4
        add.cornerStyle = .capsule
        add.titleTextAttributesTransformer = Self.pillButtonFont
        addButton.configuration = add
        addButton.accessibilityIdentifier = "xcloom.dev.pin.pending.add"
        addButton.accessibilityLabel = "Add Another Comment"
        addButton.addAction(UIAction { [weak self] _ in self?.onAdd?() }, for: .touchUpInside)

        var send = XCLoomDevButtonStyle.prominent()
        send.buttonSize = .small
        send.title = "Send"
        // The same arrow as the composer's Send.
        send.image = UIImage(systemName: "arrow.up")
        send.preferredSymbolConfigurationForImage = XCLoomDevType.symbol(.footnote, weight: .semibold, maximumPointSize: 18)
        send.imagePadding = 4
        send.cornerStyle = .capsule
        send.titleTextAttributesTransformer = Self.pillButtonFont
        sendButton.configuration = send
        sendButton.accessibilityIdentifier = "xcloom.dev.pin.pending.send"
        sendButton.addAction(UIAction { [weak self] _ in self?.onSend?() }, for: .touchUpInside)

        for button in [addButton, sendButton] {
            button.setContentHuggingPriority(.required, for: .horizontal)
            button.setContentCompressionResistancePriority(.required, for: .horizontal)
            button.heightAnchor.constraint(greaterThanOrEqualToConstant: 44).isActive = true
        }
        let row = UIStackView(arrangedSubviews: [dot, countLabel, addButton, sendButton])
        row.axis = .horizontal
        row.alignment = .center
        row.spacing = 6
        XCLoomDevMaterial.pin(row, in: material, insets: NSDirectionalEdgeInsets(top: 2, leading: 12, bottom: 2, trailing: 2))
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    func setCount(_ count: Int) {
        countLabel.text = XCLoomDevPinQueue.pendingTitle(count)
        sendButton.accessibilityLabel = count == 1 ? "Send 1 Comment" : "Send All \(count) Comments"
    }
}

/// Numbered marker of a queued comment on the canvas: tap to read, edit or delete it.
@MainActor
final class XCLoomDevPinMarker: UIButton {
    static let size: CGFloat = 30
    let draftId: String

    init(number: Int, draftId: String, note: String) {
        self.draftId = draftId
        super.init(frame: .zero)
        Self.style(self, number: number)
        accessibilityIdentifier = "xcloom.dev.pin.marker.\(number)"
        accessibilityLabel = "Comment \(number)" + (note.isEmpty ? "" : ": \(note)")
        accessibilityHint = "Read, edit or delete this comment"
    }

    /// The red numbered dot, shared with the comment being written on the canvas.
    static func style(_ button: UIButton, number: Int) {
        var config = UIButton.Configuration.filled()
        config.title = "\(number)"
        config.cornerStyle = .capsule
        config.baseBackgroundColor = XCLoomDevOverlayMetrics.lassoAccent
        config.baseForegroundColor = .white
        config.contentInsets = .zero
        config.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var out = incoming
            out.font = XCLoomDevType.font(.footnote, weight: .bold, monospacedDigits: true, maximumPointSize: 20)
            return out
        }
        button.configuration = config
        button.layer.shadowColor = UIColor.black.cgColor
        button.layer.shadowOpacity = 0.25
        button.layer.shadowRadius = 3
        button.layer.shadowOffset = CGSize(width: 0, height: 1)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    /// A 44 pt target around the 30 pt dot.
    override func point(inside point: CGPoint, with event: UIEvent?) -> Bool {
        bounds.insetBy(dx: -7, dy: -7).contains(point)
    }
}
#endif
