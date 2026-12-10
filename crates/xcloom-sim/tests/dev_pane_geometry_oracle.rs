//! T1 oracle for the `.dev` overlay's pane geometry: the circle-pin composer placement on an
//! iPhone Duo fold. The no-UIKit section of `runtime/hot_agent_dev_style.swift` is compiled with
//! the real `swiftc` for macOS and run against upper and lower panes of a horizontal fold, a
//! narrow pane of a vertical fold, and the whole screen, with the keyboard shown and hidden.
//! The same block holds the compare view's before/after curtain, checked here too: divider
//! position, 1:1 drags, the Before / Split / After jumps, chip fades and the haptic detents.
//! And the Circle & Pin queue: numbering, per-page markers, limits, and the `voice_pin` /
//! `voice_pin_batch` payloads it sends.
#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

const STYLE: &str = include_str!("../runtime/hot_agent_dev_style.swift");

const DRIVER: &str = r#"
@main
struct PaneGeometryOracle {
    nonisolated(unsafe) static var failures = 0

    static func expect(_ name: String, _ got: XCLoomDevComposerPlacement, bottom: CGFloat, floats: Bool,
                       pane: CGRect, height: CGFloat) {
        let ok = got.bottomY == bottom && got.floatsAboveSelection == floats
            && got.bottomY <= pane.maxY - XCLoomDevComposerPlacement.gap
            && got.bottomY - height >= pane.minY
        if !ok {
            failures += 1
            print("FAIL \(name): got bottom \(got.bottomY) floats \(got.floatsAboveSelection), want \(bottom) \(floats)")
        } else {
            print("ok \(name)")
        }
    }

    static func main() {
        // Inner display held in portrait (669 x 951 pt): the fold runs across at y 455.5-495.5.
        let upper = CGRect(x: 0, y: 34, width: 669, height: 421.5)
        let lower = CGRect(x: 0, y: 495.5, width: 669, height: 421.5)
        // Unfolded landscape (951 x 669 pt): left pane beside a vertical fold at x 455.5-495.5.
        let narrow = CGRect(x: 0, y: 0, width: 455.5, height: 635)
        let screen = CGRect(x: 0, y: 59, width: 402, height: 815)

        // Upper pane, keyboard hidden: rests on the fold side of the upper pane, not the screen bottom.
        expect("upper/no-keyboard",
               .resolve(pane: upper, keyboardTop: nil, selection: CGRect(x: 40, y: 120, width: 200, height: 60), composerHeight: 180),
               bottom: 447.5, floats: false, pane: upper, height: 180)
        // Upper pane, keyboard up in the lower pane: the keyboard is ignored, so the composer does
        // what it does with no keyboard, floating above the selection it would cover at rest.
        expect("upper/keyboard-in-other-pane",
               .resolve(pane: upper, keyboardTop: 620, selection: CGRect(x: 40, y: 380, width: 200, height: 60), composerHeight: 120),
               bottom: 368, floats: true, pane: upper, height: 120)
        expect("upper/keyboard-in-other-pane-clear",
               .resolve(pane: upper, keyboardTop: 620, selection: CGRect(x: 40, y: 120, width: 200, height: 60), composerHeight: 120),
               bottom: 447.5, floats: false, pane: upper, height: 120)
        // Lower pane, keyboard up: rests on the keyboard.
        expect("lower/keyboard",
               .resolve(pane: lower, keyboardTop: 680, selection: CGRect(x: 40, y: 520, width: 200, height: 20), composerHeight: 120),
               bottom: 672, floats: false, pane: lower, height: 120)
        // Lower pane, keyboard up, selection under the composer with room above it: floats.
        expect("lower/keyboard-floats",
               .resolve(pane: lower, keyboardTop: 680, selection: CGRect(x: 40, y: 640, width: 200, height: 30), composerHeight: 120),
               bottom: 628, floats: true, pane: lower, height: 120)
        // Lower pane, no room above the selection inside the pane: stays on the keyboard.
        expect("lower/keyboard-no-room",
               .resolve(pane: lower, keyboardTop: 680, selection: CGRect(x: 40, y: 600, width: 200, height: 30), composerHeight: 120),
               bottom: 672, floats: false, pane: lower, height: 120)
        // Narrow vertical-fold pane, keyboard up, selection behind the composer: floats above it.
        expect("narrow/keyboard-floats",
               .resolve(pane: narrow, keyboardTop: 400, selection: CGRect(x: 20, y: 300, width: 400, height: 80), composerHeight: 150),
               bottom: 288, floats: true, pane: narrow, height: 150)
        // Narrow pane, keyboard hidden.
        expect("narrow/no-keyboard",
               .resolve(pane: narrow, keyboardTop: nil, selection: CGRect(x: 20, y: 300, width: 400, height: 80), composerHeight: 150),
               bottom: 627, floats: false, pane: narrow, height: 150)
        // Keyboard hidden, selection behind the resting composer, room above it: floats.
        expect("upper/no-keyboard-floats",
               .resolve(pane: upper, keyboardTop: nil, selection: CGRect(x: 40, y: 360, width: 200, height: 40), composerHeight: 120),
               bottom: 348, floats: true, pane: upper, height: 120)
        // Keyboard hidden, selection fills the pane: no room above, stays on the pane bottom.
        expect("upper/no-keyboard-no-room",
               .resolve(pane: upper, keyboardTop: nil, selection: CGRect(x: 40, y: 100, width: 200, height: 340), composerHeight: 180),
               bottom: 447.5, floats: false, pane: upper, height: 180)
        // Phone, keyboard hidden, a control near the bottom circled: the composer moves above it.
        expect("phone/no-keyboard-floats",
               .resolve(pane: screen, keyboardTop: nil, selection: CGRect(x: 20, y: 700, width: 360, height: 80), composerHeight: 200),
               bottom: 688, floats: true, pane: screen, height: 200)
        // Phone without a fold: whole safe area, as before.
        expect("phone/keyboard",
               .resolve(pane: screen, keyboardTop: 560, selection: nil, composerHeight: 140),
               bottom: 552, floats: false, pane: screen, height: 140)
        if failures > 0 {
            exit(1)
        }
    }
}
"#;

/// The no-UIKit pane geometry block at the top of the style file, verbatim.
fn pane_geometry_source() -> &'static str {
    let start = STYLE
        .find("// MARK: - Pane geometry (no UIKit")
        .expect("hot_agent_dev_style.swift must start with its no-UIKit pane geometry block");
    let end = STYLE[start..]
        .find("#if canImport(UIKit) && !os(watchOS)")
        .map(|off| start + off)
        .expect("pane geometry block must end before the UIKit guard");
    &STYLE[start..end]
}

const CURTAIN_DRIVER: &str = r#"
@main
struct CompareCurtainOracle {
    nonisolated(unsafe) static var failures = 0

    static func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            print("ok \(name)")
        } else {
            failures += 1
            print("FAIL \(name) \(detail())")
        }
    }

    static func main() {
        typealias C = XCLoomDevCompareCurtain
        // Opens at half and half; the divider sits at the middle of any width.
        let start = C()
        check("opens-split", start.ratio == 0.5 && start.mode == .split, "\(start)")
        let phone = CGRect(x: 0, y: 0, width: 402, height: 874)
        let phoneLandscape = CGRect(x: 0, y: 0, width: 874, height: 402)
        let span = C.span(bounds: phone, pane: nil)
        check("divider-portrait", span == phone && start.dividerX(span: span, bounds: phone) == 201)
        // A rotation keeps the share: 30 percent of 402 pt is 30 percent of 874 pt.
        let third = C(ratio: 0.3)
        check("rotation-keeps-share",
              abs(third.dividerX(span: phone, bounds: phone) / 402
                  - third.dividerX(span: phoneLandscape, bounds: phoneLandscape) / 874) < 1e-9)

        // Unfolded landscape (951 x 669 pt, vertical fold at x 455.5-495.5), controls on the
        // right half: Split puts the divider in the middle of that half, not on the crease, and
        // the BEFORE chip (leading + 16, at most half the half minus 20 wide) stays left of it.
        let unfolded = CGRect(x: 0, y: 0, width: 951, height: 669)
        let rightHalf = CGRect(x: 495.5, y: 0, width: 455.5, height: 669)
        let foldSpan = C.span(bounds: unfolded, pane: rightHalf)
        let splitX = start.dividerX(span: foldSpan, bounds: unfolded)
        check("fold-span-is-pane", foldSpan == rightHalf, "\(foldSpan)")
        check("fold-split-divider", splitX == 723.25, "\(splitX)")
        check("fold-split-off-crease", splitX > 495.5)
        let chipLeft = rightHalf.minX + 16
        let chipRightMax = chipLeft + rightHalf.width * 0.5 - 20
        check("fold-before-chip-left-of-divider", chipLeft < splitX && chipRightMax < splitX, "\(chipRightMax)")
        // The ends still cover both halves: Before everywhere, After everywhere.
        check("fold-before-whole-width", C(mode: .before).dividerX(span: foldSpan, bounds: unfolded) == 951)
        check("fold-after-whole-width", C(mode: .after).dividerX(span: foldSpan, bounds: unfolded) == 0)
        // The drag start is read back from the divider's x; screen edges clamp to the ends.
        check("fold-ratio-roundtrip", C.ratio(atDividerX: splitX, span: foldSpan) == 0.5)
        check("fold-ratio-ends", C.ratio(atDividerX: 0, span: foldSpan) == 0 && C.ratio(atDividerX: 951, span: foldSpan) == 1)
        // A pane that is empty or outside the view falls back to the whole width.
        check("span-fallbacks",
              C.span(bounds: unfolded, pane: .zero) == unfolded
                  && C.span(bounds: unfolded, pane: CGRect(x: 900, y: 0, width: 200, height: 669)) == unfolded)

        // Drags move the divider exactly as far as the finger, then stop at the edges.
        let drag = C.dragged(from: 0.5, translationX: -100.5, width: 402)
        check("drag-1to1", abs(drag.dividerX(span: phone, bounds: phone) - (201 - 100.5)) < 1e-9, "\(drag.ratio)")
        let foldDrag = C.dragged(from: 0.5, translationX: -100, width: foldSpan.width)
        check("fold-drag-1to1", abs(foldDrag.dividerX(span: foldSpan, bounds: unfolded) - (723.25 - 100)) < 1e-9)
        check("drag-clamps-left", C.dragged(from: 0.5, translationX: -900, width: 402).ratio == 0)
        check("drag-clamps-right", C.dragged(from: 0.5, translationX: 900, width: 402).ratio == 1)
        check("drag-zero-width", C.dragged(from: 0.4, translationX: 50, width: 0).ratio == 0.4)
        check("clamps-nan", C(ratio: .nan).ratio == 0.5 && C(ratio: -3).ratio == 0 && C(ratio: 7).ratio == 1)

        // The bar's jumps and the button it highlights.
        check("before-jump", C(mode: .before).ratio == 1 && C(mode: .before).mode == .before)
        check("after-jump", C(mode: .after).ratio == 0 && C(mode: .after).mode == .after)
        check("split-jump", C(mode: .split).ratio == 0.5)
        check("between-is-split", C(ratio: 0.97).mode == .split && C(ratio: 0.02).mode == .split)

        // Chips: BEFORE goes at a before share of 8 percent or less, AFTER at 92 percent or more.
        check("chips-at-split", start.beforeChipAlpha == 1 && start.afterChipAlpha == 1)
        check("before-chip-gone", C(ratio: 0.08).beforeChipAlpha == 0 && C(ratio: 0).beforeChipAlpha == 0)
        check("before-chip-fading", C(ratio: 0.12).beforeChipAlpha > 0 && C(ratio: 0.12).beforeChipAlpha < 1)
        check("after-chip-gone", C(ratio: 0.92).afterChipAlpha == 0 && C(ratio: 1).afterChipAlpha == 0)
        check("after-chip-shown-before-only", C(ratio: 1).beforeChipAlpha == 1)

        // One tick on reaching or passing an end or the middle; none while resting on it.
        check("tick-reach-middle", C(ratio: 0.5).reachesDetent(from: C(ratio: 0.45)))
        check("tick-pass-middle", C(ratio: 0.55).reachesDetent(from: C(ratio: 0.45)))
        check("no-tick-leaving-middle", !C(ratio: 0.55).reachesDetent(from: C(ratio: 0.5)))
        check("tick-reach-end", C(ratio: 0).reachesDetent(from: C(ratio: 0.03)))
        check("no-tick-resting-at-end", !C(ratio: 0).reachesDetent(from: C(ratio: 0)))
        check("no-tick-between", !C(ratio: 0.3).reachesDetent(from: C(ratio: 0.2)))

        check("spoken-split", C(ratio: 0.5).accessibilityValue == "50 percent before")
        check("spoken-ends", C(ratio: 1).accessibilityValue == "Before only" && C(ratio: 0).accessibilityValue == "After only")
        if failures > 0 {
            exit(1)
        }
    }
}
"#;

const PIN_QUEUE_DRIVER: &str = r#"
@main
struct PinQueueOracle {
    nonisolated(unsafe) static var failures = 0

    static func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            print("ok \(name)")
        } else {
            failures += 1
            print("FAIL \(name) \(detail())")
        }
    }

    static func draft(_ id: String, route: String = "/Checkout", note: String = "", audio: Int = 0) -> XCLoomDevPinDraft {
        XCLoomDevPinDraft(
            id: id,
            route: route,
            rect: CGRect(x: 0.1, y: 0.2, width: 0.3, height: 0.1),
            hitElementId: "xcloom.src:App/CheckoutView.swift:42:CheckoutView",
            targetLabel: "CheckoutView.swift:42",
            note: note,
            audio: audio > 0 ? Data(repeating: 7, count: audio) : nil,
            sourceFile: "App/CheckoutView.swift",
            sourceLine: 42,
            viewType: "CheckoutView",
            createdAtMs: 1_760_000_000_000
        )
    }

    static func json(_ v: [String: Any]) -> [String: Any] {
        let data = try! JSONSerialization.data(withJSONObject: v, options: [.sortedKeys])
        return try! JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    static func main() {
        typealias Q = XCLoomDevPinQueue
        var q = Q()
        check("empty", q.isEmpty && q.markers(on: "/Checkout").isEmpty)
        check("add-1", (try? q.add(draft("a", note: " Too low ")).get()) == 1)
        check("add-2", (try? q.add(draft("b", route: "/Cart")).get()) == 2)
        check("add-3", (try? q.add(draft("c", note: "Wraps")).get()) == 3)
        check("note-trimmed", q.drafts[0].note == "Too low")

        // Markers show only on their page, numbered within the whole queue.
        let checkout = q.markers(on: "/Checkout")
        check("markers-on-page", checkout.map(\.number) == [1, 3] && checkout.map(\.id) == ["a", "c"], "\(checkout)")
        check("markers-other-page", q.markers(on: "/Cart").map(\.number) == [2])
        check("markers-unknown-page", q.markers(on: "/Settings").isEmpty)

        // Edit and delete; numbers close up.
        check("edit", q.updateNote(id: "c", to: "  Price wraps ") && q.drafts[2].note == "Price wraps")
        check("edit-missing", !q.updateNote(id: "zz", to: "x"))
        check("delete", q.remove(id: "a") && q.count == 2)
        check("renumbered", q.number(of: "b") == 1 && q.number(of: "c") == 2 && q.number(of: "a") == nil)
        check("renumbered-markers", q.markers(on: "/Checkout").map(\.number) == [2])
        check("delete-missing", !q.remove(id: "a"))

        // Limits: twelve comments, and 8 MB of voice notes together.
        var full = Q()
        for i in 0..<Q.maxPins { _ = full.add(draft("p\(i)")) }
        check("full", full.isFull && full.count == 12)
        if case .failure(let e) = full.add(draft("p12")) {
            check("refuse-13th", e.refusal == .full && full.count == 12)
        } else {
            check("refuse-13th", false)
        }
        check("full-blocks-current", { if case .failure = full.sending(with: draft("x")) { return true }; return false }())
        var heavy = Q()
        _ = heavy.add(draft("h1", audio: 5 * 1024 * 1024))
        check("audio-refusal-before-taking", heavy.refusal(addingAudioBytes: 4 * 1024 * 1024) == .audioTooLarge)
        check("audio-fits", heavy.refusal(addingAudioBytes: 3 * 1024 * 1024) == nil)
        if case .failure(let e) = heavy.add(draft("h2", audio: 4 * 1024 * 1024)) {
            check("audio-refused-unchanged", e.refusal == .audioTooLarge && heavy.count == 1)
        } else {
            check("audio-refused-unchanged", false)
        }
        check("refusal-messages", Q.Refusal.full.message.contains("12") && Q.Refusal.audioTooLarge.message.contains("8 MB"))

        // Wording of the buttons and instruction.
        check("send-title-alone", Q.sendTitle(queued: 0, writing: true) == "Send")
        check("send-title-with-current", Q.sendTitle(queued: 2, writing: true) == "Send all (3)")
        check("send-title-queue-only", Q.sendTitle(queued: 2, writing: false) == "Send all (2)")
        check("instruction-empty", Q.instruction(queued: 0) == "Circle an element")
        check("instruction-one", Q.instruction(queued: 1) == "1 comment queued · Circle next or tap Send all")
        check("instruction-many", Q.instruction(queued: 3) == "3 comments queued · Circle next or tap Send all")
        check("instruction-full", Q.instruction(queued: 12) == "12 comments queued · Send all to add more")
        check("pending-title", Q.pendingTitle(1) == "1 comment" && Q.pendingTitle(4) == "4 comments")
        check("sent-title", Q.sentTitle(1) == "Pin Sent" && Q.sentTitle(3) == "Sent 3 comments")

        // One comment stays the voice_pin it always was.
        let one = json(XCLoomDevPinPayload.single(draft("solo", note: "Hi", audio: 4), branchCommit: "feat", agentSessionId: "s1"))
        let singleKeys: Set<String> = [
            "kind", "schema_version", "pin_id", "branch_name", "branch_commit", "route", "circle_norm_rect",
            "transcript", "hit_element_id", "live_activity_status", "created_at_unix_ms", "audio_mime",
            "audio_opus_or_wav", "note", "matched_source_file", "matched_source_line", "matched_view_type",
            "agent_session_id"
        ]
        check("single-keys", Set(one.keys) == singleKeys, "\(one.keys.sorted())")
        check("single-kind", one["kind"] as? String == "voice_pin" && one["transcript"] as? String == "Hi")
        let hinted = json(XCLoomDevPinPayload.single(draft("h"), branchCommit: "feat", agentSessionId: nil, transcriptHint: " spoken "))
        check("single-hint", hinted["transcript"] as? String == "spoken" && hinted["transcript_hint"] as? String == "spoken"
              && hinted["note"] == nil && hinted["agent_session_id"] == nil && hinted["audio_opus_or_wav"] == nil)
        let sendOne = XCLoomDevPinPayload.forSend([draft("solo")], branchCommit: "feat", agentSessionId: nil, createdAtMs: 9)
        check("for-send-one", sendOne?["kind"] as? String == "voice_pin")
        check("for-send-none", XCLoomDevPinPayload.forSend([], branchCommit: "feat", agentSessionId: nil, createdAtMs: 9) == nil)

        // Two or more go as one voice_pin_batch, items numbered in queue order.
        var three = Q()
        _ = three.add(draft("a", note: "one", audio: 16))
        _ = three.add(draft("b", route: "/Cart", note: "two"))
        guard case .success(let drafts) = three.sending(with: draft("c", note: "three")) else {
            check("sending-with-current", false); exit(1)
        }
        check("sending-with-current", drafts.map(\.id) == ["a", "b", "c"])
        let batch = json(XCLoomDevPinPayload.forSend(drafts, branchCommit: "feat", agentSessionId: "s1", createdAtMs: 77)!)
        check("batch-kind", batch["kind"] as? String == "voice_pin_batch" && batch["count"] as? Int == 3)
        check("batch-id", (batch["batch_id"] as? String)?.hasPrefix("pin-batch-") == true)
        check("batch-envelope", batch["branch_commit"] as? String == "feat" && batch["agent_session_id"] as? String == "s1"
              && batch["created_at_unix_ms"] as? Int == 77 && batch["schema_version"] as? Int == 1)
        let items = batch["items"] as? [[String: Any]] ?? []
        check("batch-items", items.map { $0["index"] as? Int ?? 0 } == [1, 2, 3]
              && items.map { $0["pin_id"] as? String ?? "" } == ["a", "b", "c"]
              && items.map { $0["transcript"] as? String ?? "" } == ["one", "two", "three"], "\(items)")
        check("batch-item-route", items[1]["route"] as? String == "/Cart")
        check("batch-item-audio", (items[0]["audio_opus_or_wav"] as? String).flatMap { Data(base64Encoded: $0) }?.count == 16
              && items[1]["audio_opus_or_wav"] == nil)
        let rect = items[0]["circle_norm_rect"] as? [String: Double] ?? [:]
        check("batch-item-rect", rect == ["x": 0.1, "y": 0.2, "width": 0.3, "height": 0.1], "\(rect)")
        check("batch-items-no-envelope", items.allSatisfy { $0["kind"] == nil && $0["branch_commit"] == nil })

        // Text the Mac keeps: route 512 UTF-8 bytes, note 4000 scalars, cut between characters.
        typealias Lim = XCLoomDevPinLimits
        let swiftUIRoute = "/" + Array(repeating: "UIHostingController<ModifiedContent<CheckoutView, _EnvironmentKeyWritingModifier<Optional<Store>>>>", count: 7).joined(separator: "/")
        let clippedRoute = Lim.route(swiftUIRoute)
        check("limit-route-swiftui", swiftUIRoute.utf8.count > 600 && clippedRoute.utf8.count == 512
              && swiftUIRoute.hasPrefix(clippedRoute), "\(clippedRoute.utf8.count)")
        let cjkRoute = Lim.route("/" + String(repeating: "\u{7ed3}", count: 200))
        check("limit-route-cjk-boundary", cjkRoute.utf8.count == 511 && cjkRoute == "/" + String(repeating: "\u{7ed3}", count: 170),
              "\(cjkRoute.utf8.count)")
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}"
        check("limit-route-emoji-whole", Lim.route(String(repeating: "a", count: 500) + family) == String(repeating: "a", count: 500))
        check("limit-route-short-unchanged", Lim.route("/Checkout") == "/Checkout" && Lim.route("") == "")
        check("limit-note-ascii", Lim.note(String(repeating: "x", count: 4001)).unicodeScalars.count == 4000)
        let thumb = "\u{1F44D}\u{1F3FD}"
        let fits = String(repeating: "\u{4e2d}", count: 3998) + thumb
        check("limit-note-emoji-fits", Lim.note(fits + "e") == fits)
        check("limit-note-emoji-not-split", Lim.note(String(repeating: "\u{4e2d}", count: 3999) + thumb) == String(repeating: "\u{4e2d}", count: 3999))
        check("limit-note-trims-first", Lim.note("  ok \n") == "ok")
        // What a stroke on the canvas does: the comment being written takes a number too.
        let top = Q.maxPins
        check("stroke-sending-ignored", Q.stroke(composerShowing: false, hasDraft: false, queued: 0, sending: true) == .ignore)
        check("stroke-sending-ignored-open", Q.stroke(composerShowing: true, hasDraft: true, queued: 0, sending: true) == .ignore)
        check("stroke-closed-circles", Q.stroke(composerShowing: false, hasDraft: false, queued: 0, sending: false) == .circle)
        check("stroke-closed-last-slot", Q.stroke(composerShowing: false, hasDraft: false, queued: top - 1, sending: false) == .circle)
        check("stroke-closed-full", Q.stroke(composerShowing: false, hasDraft: false, queued: top, sending: false) == .ignore)
        check("stroke-open-empty-replaces", Q.stroke(composerShowing: true, hasDraft: false, queued: 0, sending: false) == .replace)
        check("stroke-open-empty-last-slot", Q.stroke(composerShowing: true, hasDraft: false, queued: top - 1, sending: false) == .replace)
        check("stroke-open-empty-full", Q.stroke(composerShowing: true, hasDraft: false, queued: top, sending: false) == .ignore)
        check("stroke-open-written-queues", Q.stroke(composerShowing: true, hasDraft: true, queued: 0, sending: false) == .queueThenCircle)
        check("stroke-open-written-room-for-both", Q.stroke(composerShowing: true, hasDraft: true, queued: top - 2, sending: false) == .queueThenCircle)
        // 11 queued and comment 12 written: queuing it leaves no room, so no composer for 13.
        check("stroke-open-written-no-thirteenth", Q.stroke(composerShowing: true, hasDraft: true, queued: top - 1, sending: false) == .ignore)
        check("stroke-open-written-full", Q.stroke(composerShowing: true, hasDraft: true, queued: top, sending: false) == .ignore)
        check("circle-empty", !Q.isCircle([]))
        check("circle-tap", !Q.isCircle([CGPoint(x: 100, y: 100), CGPoint(x: 103, y: 102)]))
        check("circle-straight-swipe", !Q.isCircle([CGPoint(x: 100, y: 100), CGPoint(x: 104, y: 220), CGPoint(x: 102, y: 400)]))
        check("circle-just-big-enough", Q.isCircle([CGPoint(x: 10, y: 10), CGPoint(x: 30, y: 15), CGPoint(x: 20, y: 30)]))
        check("circle-one-side-short", !Q.isCircle([CGPoint(x: 10, y: 10), CGPoint(x: 90, y: 10), CGPoint(x: 50, y: 29.5)]))
        let longDraft = XCLoomDevPinDraft(
            id: "long", route: swiftUIRoute, rect: CGRect(x: 0.1, y: 0.1, width: 0.2, height: 0.2),
            hitElementId: "h", targetLabel: "t", note: String(repeating: "\u{6ce8}", count: 4100) + "end", createdAtMs: 1
        )
        check("limit-draft", longDraft.route.utf8.count == 512 && longDraft.note.unicodeScalars.count == 4000)
        let longItem = XCLoomDevPinPayload.item(longDraft)
        check("limit-payload", (longItem["route"] as? String)?.utf8.count == 512
              && (longItem["transcript"] as? String)?.unicodeScalars.count == 4000
              && (longItem["note"] as? String)?.unicodeScalars.count == 4000)
        let longHint = XCLoomDevPinPayload.single(
            XCLoomDevPinDraft(id: "h1", route: "/A", rect: CGRect(x: 0.1, y: 0.1, width: 0.2, height: 0.2),
                              hitElementId: "h", targetLabel: "t", note: "", createdAtMs: 1),
            branchCommit: "b", agentSessionId: nil, transcriptHint: String(repeating: "y", count: 5000)
        )
        check("limit-hint", (longHint["transcript"] as? String)?.count == 4000 && (longHint["transcript_hint"] as? String)?.count == 4000)
        var limited = Q()
        _ = limited.add(draft("e1"))
        _ = limited.updateNote(id: "e1", to: String(repeating: "z", count: 4500))
        check("limit-edit-note", limited.drafts.first?.note.count == 4000)
        if failures > 0 {
            exit(1)
        }
    }
}
"#;

const BEFORE_SNAPSHOT_DRIVER: &str = r#"
@main
struct BeforeSnapshotOracle {
    nonisolated(unsafe) static var failures = 0

    static func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            print("ok \(name)")
        } else {
            failures += 1
            print("FAIL \(name) \(detail())")
        }
    }

    static func png(_ byte: UInt8) -> Data { Data(repeating: byte, count: 4) }

    static func main() {
        typealias S = XCLoomDevBeforeSnapshotStore
        var s = S()
        check("empty", s.isEmpty && s.latestRouteKey == nil && s.lookup(for: "Home") == nil && s.lookup(for: nil) == nil)

        // Exact hit.
        s.record(routeKey: "Home", png: png(1), branchId: "main")
        let home = s.lookup(for: "Home")
        check("exact-hit", home?.matchedExactRoute == true && home?.snapshotRouteKey == "Home"
              && home?.entry == XCLoomDevBeforeSnapshot(png: png(1), branchId: "main"), "\(String(describing: home))")

        // Another page recorded: each page still gets its own Before.
        s.record(routeKey: "Home/Settings", png: png(2), branchId: "feat")
        let settings = s.lookup(for: "Home/Settings")
        check("exact-after-page-switch", settings?.matchedExactRoute == true && settings?.entry.png == png(2)
              && settings?.entry.branchId == "feat")
        let back = s.lookup(for: "Home")
        check("exact-back-on-first-page", back?.matchedExactRoute == true && back?.entry.png == png(1)
              && back?.entry.branchId == "main")
        check("latest", s.latestRouteKey == "Home/Settings" && s.count == 2)

        // A page without its own: the newest one, marked.
        let other = s.lookup(for: "Home/Profile")
        check("fallback-latest", other?.matchedExactRoute == false && other?.snapshotRouteKey == "Home/Settings"
              && other?.entry.png == png(2), "\(String(describing: other))")
        let none = s.lookup(for: nil)
        check("nil-route-fallback", none?.matchedExactRoute == false && none?.snapshotRouteKey == "Home/Settings")
        check("empty-route-is-a-page", s.lookup(for: "")?.matchedExactRoute == false)

        // Re-recording a page replaces it and makes it the newest.
        s.record(routeKey: "Home", png: png(3), branchId: "feat")
        check("rerecord-replaces", s.lookup(for: "Home")?.entry.png == png(3) && s.count == 2)
        check("rerecord-is-latest", s.latestRouteKey == "Home" && s.lookup(for: "Nowhere")?.snapshotRouteKey == "Home")

        // At most eight pages; the one recorded longest ago goes first.
        var lru = S()
        for i in 0..<S.capacity {
            lru.record(routeKey: "P\(i)", png: png(UInt8(i)), branchId: "main")
        }
        check("capacity-8", S.capacity == 8 && lru.count == 8)
        lru.record(routeKey: "P0", png: png(100), branchId: "main")  // P0 refreshed; P1 is now oldest.
        lru.record(routeKey: "P8", png: png(8), branchId: "main")
        check("lru-evicts-oldest", lru.count == 8 && lru.lookup(for: "P1")?.matchedExactRoute == false,
              "\(lru.routeKeys)")
        check("lru-keeps-refreshed", lru.lookup(for: "P0")?.matchedExactRoute == true && lru.lookup(for: "P0")?.entry.png == png(100))
        check("lru-order", lru.routeKeys == ["P2", "P3", "P4", "P5", "P6", "P7", "P0", "P8"], "\(lru.routeKeys)")
        for i in 9..<20 {
            lru.record(routeKey: "P\(i)", png: png(UInt8(i)), branchId: "main")
        }
        check("lru-bounded", lru.count == 8 && lru.routeKeys == (12..<20).map { "P\($0)" }, "\(lru.routeKeys)")

        // Circle & Pin keeps a Before from another branch, refreshes one from this branch.
        var pin = S()
        check("pin-wants-new-page", pin.wantsPinSnapshot(routeKey: "Home", currentBranchId: "main"))
        pin.record(routeKey: "Home", png: png(1), branchId: "main")
        check("pin-refreshes-same-branch", pin.wantsPinSnapshot(routeKey: "Home", currentBranchId: "main"))
        check("pin-keeps-other-branch", !pin.wantsPinSnapshot(routeKey: "Home", currentBranchId: "feat"))
        check("pin-other-page", pin.wantsPinSnapshot(routeKey: "Cart", currentBranchId: "feat"))

        typealias L = XCLoomDevBeforeSnapshotLookup
        let named = L.chipTitles(beforeBranch: "main", afterBranch: "feat", fromOtherScreen: false)
        check("chip-named-before", named.before == "BEFORE · main")
        check("chip-named-after", named.after == "AFTER · feat")
        let namedOther = L.chipTitles(beforeBranch: "main", afterBranch: "feat", fromOtherScreen: true)
        check("chip-named-other-screen", namedOther.before == "BEFORE · main\nOTHER SCREEN" && namedOther.after == "AFTER · feat")
        // A hot reload on one branch: the name would only repeat on both chips.
        let same = L.chipTitles(beforeBranch: "Baseline", afterBranch: "Baseline", fromOtherScreen: false)
        check("chip-same-before", same.before == "BEFORE")
        check("chip-same-after", same.after == "AFTER")
        let sameOther = L.chipTitles(beforeBranch: "Baseline", afterBranch: "Baseline", fromOtherScreen: true)
        check("chip-same-other-screen", sameOther.before == "BEFORE\nOTHER SCREEN" && sameOther.after == "AFTER")
        if failures > 0 {
            exit(1)
        }
    }
}
"#;

const HIT_CONTEXT_DRIVER: &str = r#"
@main
struct HitContextOracle {
    nonisolated(unsafe) static var failures = 0

    static func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            print("ok \(name)")
        } else {
            failures += 1
            print("FAIL \(name) \(detail())")
        }
    }

    typealias E = XCLoomPinHitElement
    typealias R = XCLoomPinHitResolver

    static func json(_ v: Any) -> Any {
        let data = try! JSONSerialization.data(withJSONObject: v, options: [.sortedKeys])
        return try! JSONSerialization.jsonObject(with: data)
    }

    static func main() {
        let circle = CGRect(x: 0.40, y: 0.30, width: 0.20, height: 0.06)
        // A SwiftUI list: the hosting view fills the window; rows are accessibility elements with a
        // label and no identifier.
        let screen = E(label: "Orders", frame: CGRect(x: 0, y: 0, width: 1, height: 1), viewType: "_UIHostingView", depth: 1)
        let list = E(label: "Orders list", frame: CGRect(x: 0, y: 0.1, width: 1, height: 0.8), depth: 2)
        let row = E(label: "New Orders", value: "3", traits: ["button", "bogus"], frame: CGRect(x: 0.05, y: 0.29, width: 0.9, height: 0.08), depth: 3)
        let away = E(label: "Settings", frame: CGRect(x: 0.05, y: 0.8, width: 0.9, height: 0.08), depth: 3)
        let ranked = R.rank([screen, list, row, away], targetRect: circle)
        check("swiftui-label-row-first", ranked.first?.label == "New Orders", "\(ranked.map(\.label))")
        check("leaf-beats-containers", ranked.map(\.label) == ["New Orders", "Orders list", "Orders"], "\(ranked.map(\.label))")
        check("outside-left-out", !ranked.contains { $0.label == "Settings" })
        check("traits-known-only", row.traits == ["button"])
        check("hit-id-label", R.hitElementId(ranked, route: "/Orders") == "label:New Orders")
        check("pill-label", R.displayLabel(ranked) == "New Orders")

        // A source tag outranks a smaller untagged element; the pill shows the file and line.
        let tagged = E(label: "Truck", frame: CGRect(x: 0, y: 0.2, width: 1, height: 0.3),
                       viewType: "TruckView", sourceTag: "App/Truck/TruckView.swift:42", depth: 2)
        let t = R.rank([row, tagged], targetRect: circle)
        check("source-tag-first", t.first?.sourceTag == "App/Truck/TruckView.swift:42")
        check("hit-id-source-tag", R.hitElementId(t, route: "/") == "xcloom.src:App/Truck/TruckView.swift:42:TruckView")
        check("pill-source-tag", R.displayLabel(t) == "TruckView.swift:42")
        check("source-location", t.first?.sourceLocation.map { "\($0.file)|\($0.line)" } == "App/Truck/TruckView.swift|42")

        // An explicit identifier names the pin.
        let ided = E(label: "Place Order", identifier: "checkout.place", frame: row.frame, depth: 4)
        check("hit-id-identifier", R.hitElementId(R.rank([ided], targetRect: circle), route: "/") == "checkout.place")

        // Centre inside beats a smaller element at the circle's edge.
        let edge = E(label: "Edge", frame: CGRect(x: 0.40, y: 0.30, width: 0.02, height: 0.02), depth: 5)
        check("centre-beats-small-edge", R.rank([edge, row], targetRect: circle).first?.label == "New Orders")

        // Same label and frame twice (a view and its accessibility element): once.
        let twin = E(label: "New Orders", frame: CGRect(x: 0.0501, y: 0.2901, width: 0.9, height: 0.08), depth: 6)
        check("dedup", R.rank([row, twin], targetRect: circle).filter { $0.label == "New Orders" }.count == 1)

        // At most six, and none without content.
        let many = (0..<10).map { i in
            E(label: "Item \(i)", frame: CGRect(x: 0.3, y: 0.25, width: 0.4 + Double(i) * 0.01, height: 0.2), depth: 1)
        }
        let empty = E(frame: circle, depth: 9)
        let capped = R.rank(many + [empty], targetRect: circle)
        check("cap-6", capped.count == 6 && capped.first?.label == "Item 0", "\(capped.count)")
        check("no-content-dropped", !R.rank([empty], targetRect: circle).contains { $0.depth == 9 })
        check("no-hit-route", R.hitElementId([], route: "/Orders") == "route:/Orders" && R.displayLabel([]) == "UI Element")

        // Text is cleaned: control characters out, 240 scalars at most, empty is nil.
        let noisy = E(label: "  New\u{0}Orders\u{7}\n ", identifier: "", value: String(repeating: "\u{1F600}", count: 300), frame: circle)
        check("clean-label", noisy.label == "NewOrders", "\(String(describing: noisy.label))")
        check("clean-empty-nil", noisy.identifier == nil)
        check("clean-cap", noisy.value?.unicodeScalars.count == 240)

        // Wire shape of one element.
        let w = json(row.wire) as! [String: Any]
        let f = w["frame"] as! [String: Double]
        check("wire-element", w["label"] as? String == "New Orders" && w["value"] as? String == "3"
              && w["traits"] as? [String] == ["button"] && w["identifier"] == nil
              && abs(f["y"]! - 0.29) < 1e-9 && f["width"]! == 0.9, "\(w)")

        // Screenshots: captures grouped by snapshot in order of their first comment.
        func draft(_ id: String, route: String, snap: Int?) -> XCLoomDevPinDraft {
            XCLoomDevPinDraft(id: id, route: route, rect: circle, hitElementId: "label:x", targetLabel: "x",
                              note: "n \(id)", createdAtMs: 1, hitElements: [row], snapshotId: snap)
        }
        let drafts = [draft("a", route: "/A", snap: 1), draft("b", route: "/B", snap: 2),
                      draft("c", route: "/A", snap: 1), draft("d", route: "/A", snap: nil),
                      draft("e", route: "/A", snap: 3)]
        let groups = XCLoomDevPinShot.groups(drafts)
        check("groups", groups == [
            .init(snapshotId: 1, route: "/A", indices: [1, 3]),
            .init(snapshotId: 2, route: "/B", indices: [2]),
            .init(snapshotId: 3, route: "/A", indices: [5])
        ], "\(groups)")
        check("capture-scale", XCLoomDevPinShot.captureScale(pointWidth: 402) * 402 == 750
              && XCLoomDevPinShot.captureScale(pointWidth: 100) == 3 && XCLoomDevPinShot.captureScale(pointWidth: 0) == 1)
        let kb = { (n: Int) in XCLoomDevPinShot(route: "/A", indices: [1], jpeg: Data(count: n * 1024)) }
        check("budget-drops-oversize", XCLoomDevPinShot.withinBudget([kb(600), kb(100)]).map(\.jpeg.count) == [100 * 1024])
        check("budget-total", XCLoomDevPinShot.withinBudget([kb(500), kb(500), kb(500), kb(500), kb(100)]).count == 4
              && XCLoomDevPinShot.withinBudget([kb(500), kb(500), kb(500), kb(500), kb(100)]).reduce(0) { $0 + $1.jpeg.count } <= 2 * 1024 * 1024)

        // Payloads: hit elements on each item, screenshots once per capture.
        let jpeg = Data([0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3])
        let shots = [XCLoomDevPinShot(route: "/A", indices: [1, 3], jpeg: jpeg), XCLoomDevPinShot(route: "/B", indices: [2], jpeg: jpeg)]
        let batch = json(XCLoomDevPinPayload.forSend(Array(drafts.prefix(3)), batchId: "pin-batch-x", branchCommit: "b",
                                                    agentSessionId: nil, createdAtMs: 9, shots: shots)!) as! [String: Any]
        let items = batch["items"] as! [[String: Any]]
        check("batch-hit-elements", items.allSatisfy { (($0["hit_elements"] as? [[String: Any]])?.first?["label"] as? String) == "New Orders" })
        let sent = batch["screenshots"] as? [[String: Any]] ?? []
        check("batch-screenshots", sent.count == 2 && sent[0]["route"] as? String == "/A"
              && sent[0]["indices"] as? [Int] == [1, 3] && sent[1]["indices"] as? [Int] == [2]
              && (sent[0]["jpeg_b64"] as? String).flatMap { Data(base64Encoded: $0) } == jpeg, "\(sent)")
        check("batch-no-single-shot-key", batch["screenshot_jpeg_b64"] == nil && items.allSatisfy { $0["screenshot_jpeg_b64"] == nil })
        let one = json(XCLoomDevPinPayload.forSend([drafts[0]], branchCommit: "b", agentSessionId: nil, createdAtMs: 9,
                                                  shots: [shots[0]])!) as! [String: Any]
        check("single-screenshot", one["kind"] as? String == "voice_pin"
              && (one["screenshot_jpeg_b64"] as? String).flatMap { Data(base64Encoded: $0) } == jpeg
              && one["screenshots"] == nil && (one["hit_elements"] as? [Any])?.count == 1)
        let bare = json(XCLoomDevPinPayload.forSend([draft("z", route: "/A", snap: nil)].map {
            XCLoomDevPinDraft(id: $0.id, route: $0.route, rect: $0.rect, hitElementId: "route:/A", targetLabel: "UI Element", note: "", createdAtMs: 1)
        }, branchCommit: "b", agentSessionId: nil, createdAtMs: 9)!) as! [String: Any]
        check("single-without-context", bare["hit_elements"] == nil && bare["screenshot_jpeg_b64"] == nil)
        let sevenRanked = XCLoomDevPinDraft(id: "m", route: "/A", rect: circle, hitElementId: "h", targetLabel: "t", note: "",
                                            createdAtMs: 1, hitElements: many)
        check("draft-keeps-6", sevenRanked.hitElements.count == 6)

        // Secret inputs: masked values are dropped, secret content types are recognised.
        let dots = E(label: "Password", value: "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}", frame: circle)
        check("masked-value-dropped", dots.value == nil && dots.label == "Password")
        check("masked-value-dropped-25cf", E(value: "\u{25CF}\u{25CF} \u{25CF}", frame: circle).value == nil)
        check("dot-in-text-kept", E(value: "a \u{2022} b", frame: circle).value == "a \u{2022} b")
        check("masked-only-no-content", !R.rank([E(value: "\u{2022}\u{2022}", frame: circle)], targetRect: circle).contains { _ in true })
        check("sensitive-secure", E.isSensitiveInput(secureTextEntry: true, contentType: nil)
              && E.isSensitiveInput(secureTextEntry: true, contentType: "username"))
        check("sensitive-types", ["password", "newPassword", "oneTimeCode", "creditCardNumber", "creditCardSecurityCode"]
              .allSatisfy { E.isSensitiveInput(secureTextEntry: false, contentType: $0) })
        check("not-sensitive", !E.isSensitiveInput(secureTextEntry: false, contentType: nil)
              && !E.isSensitiveInput(secureTextEntry: false, contentType: "username")
              && !E.isSensitiveInput(secureTextEntry: false, contentType: "emailAddress"))

        // A SwiftUI field's text arrives as the value of a separate element over its frame.
        let secret = CGRect(x: 0.1, y: 0.5, width: 0.8, height: 0.04)
        let otpRow = E(label: "One-time code", value: "otp-1", frame: CGRect(x: 0.05, y: 0.49, width: 0.9, height: 0.06))
        let below = E(label: "Cities", value: "2", frame: CGRect(x: 0.05, y: 0.6, width: 0.9, height: 0.06))
        let unmasked = R.withoutSecretValues([otpRow, below], secretFrames: [secret])
        check("secret-value-dropped", unmasked[0].value == nil && unmasked[0].label == "One-time code")
        check("neighbour-value-kept", unmasked[1].value == "2")
        check("no-secret-frames-unchanged", R.withoutSecretValues([otpRow], secretFrames: []) == [otpRow])

        // Captures kept: those waiting comments use and the open canvas's, nothing else.
        typealias Shot = XCLoomDevPinShot
        var store: [Int: String] = [:]
        var queue: [XCLoomDevPinDraft] = []
        for open in 1...5 {
            // Opened, then cancelled with nothing added: only the open capture is held.
            store[open] = "img\(open)"
            store = Shot.trimmed(store, drafts: queue, open: open)
            check("trim-open-\(open)", store.keys.sorted() == [open], "\(store.keys.sorted())")
        }
        store = Shot.trimmed(store, drafts: queue, open: nil)
        check("trim-closed-empty", store.isEmpty)
        store[6] = "img6"
        queue.append(draft("q1", route: "/A", snap: 6))
        store[7] = "img7"
        queue.append(draft("q2", route: "/B", snap: 7))
        store[8] = "img8"
        store = Shot.trimmed(store, drafts: queue, open: 8)
        check("trim-keeps-used-and-open", store.keys.sorted() == [6, 7, 8], "\(store.keys.sorted())")
        queue.removeAll { $0.id == "q1" }
        store = Shot.trimmed(store, drafts: queue, open: 8)
        check("trim-after-delete", store.keys.sorted() == [7, 8], "\(store.keys.sorted())")
        store = Shot.trimmed(store, drafts: queue, open: nil)
        check("trim-browse-app", store.keys.sorted() == [7] && store[7] == "img7", "\(store.keys.sorted())")
        check("retained-ids", Shot.retainedIds(drafts: [draft("x", route: "/", snap: nil)], open: nil).isEmpty
              && Shot.retainedIds(drafts: queue, open: 9) == [7, 9])
        if failures > 0 {
            exit(1)
        }
    }
}
"#;

/// Compile the no-UIKit block with `driver` for macOS, run it, and return its stdout.
fn run_with_driver(name: &str, driver: &str) -> String {
    assert!(
        Path::new("/usr/bin/xcrun").is_file(),
        "oracle run requires /usr/bin/xcrun (Xcode command line tools)"
    );
    let td = TempDir::new().unwrap();
    let src = td.path().join(format!("{name}.swift"));
    let bin = td.path().join(name);
    std::fs::write(
        &src,
        format!(
            "import Foundation\nimport CoreGraphics\n{}\n{driver}",
            pane_geometry_source()
        ),
    )
    .unwrap();
    let compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-swift-version",
            "6",
            "-parse-as-library",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("invoke swiftc");
    assert!(
        compile.status.success(),
        "compiling {name} failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&bin).output().expect("run oracle binary");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(run.status.success(), "{name} cases failed:\n{stdout}");
    stdout
}

#[test]
fn compare_curtain_tracks_the_finger_jumps_and_fades_its_chips() {
    let stdout = run_with_driver("compare_curtain_oracle", CURTAIN_DRIVER);
    let passed = stdout.lines().filter(|l| l.starts_with("ok ")).count();
    assert_eq!(passed, 35, "{stdout}");
}

#[test]
fn composer_stays_inside_its_fold_pane_with_and_without_keyboard() {
    let stdout = run_with_driver("pane_geometry_oracle", DRIVER);
    let passed = stdout.lines().filter(|l| l.starts_with("ok ")).count();
    assert_eq!(passed, 12, "{stdout}");
}

#[test]
fn pin_queue_numbers_routes_limits_and_payloads() {
    let stdout = run_with_driver("pin_queue_oracle", PIN_QUEUE_DRIVER);
    let passed = stdout.lines().filter(|l| l.starts_with("ok ")).count();
    assert_eq!(passed, 73, "{stdout}");
}

#[test]
fn before_snapshots_match_the_page_fall_back_and_stay_bounded() {
    let stdout = run_with_driver("before_snapshot_oracle", BEFORE_SNAPSHOT_DRIVER);
    let passed = stdout.lines().filter(|l| l.starts_with("ok ")).count();
    assert_eq!(passed, 25, "{stdout}");
}

#[test]
fn pin_hit_context_ranks_elements_and_carries_screenshots() {
    let stdout = run_with_driver("pin_hit_context_oracle", HIT_CONTEXT_DRIVER);
    let passed = stdout.lines().filter(|l| l.starts_with("ok ")).count();
    assert_eq!(passed, 50, "{stdout}");
}

const HARDENING_DRIVER: &str = r#"
@main
struct PinHardeningOracle {
    nonisolated(unsafe) static var failures = 0

    static func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            print("ok \(name)")
        } else {
            failures += 1
            print("FAIL \(name) \(detail())")
        }
    }

    typealias E = XCLoomPinHitElement
    typealias R = XCLoomPinHitResolver

    static func main() {
        let circle = CGRect(x: 0.10, y: 0.20, width: 0.80, height: 0.25)

        // 1. Non-finite frames (CGRect.infinite, CGRect.null, NaN) never trap rank/dedupKey/wire/payload.
        let infEl = E(label: "Inf", frame: .infinite, depth: 5)
        let nullEl = E(label: "Null", frame: .null, depth: 5)
        let nanEl = E(label: "NaN", frame: CGRect(x: .nan, y: 0.2, width: 0.4, height: 0.2), depth: 5)
        let hugeEl = E(label: "Huge", frame: CGRect(x: 0.1, y: 0.2, width: .infinity, height: 0.2), depth: 5)
        let card = E(label: "New Orders", value: "3", traits: ["button"], frame: CGRect(x: 0.05, y: 0.18, width: 0.90, height: 0.24), depth: 3)

        let ranked = R.rank([infEl, nullEl, nanEl, hugeEl, card], targetRect: circle)
        check("nonfinite-filtered", ranked.map(\.label) == ["New Orders"], "\(ranked.map(\.label))")
        check("nonfinite-target-empty", R.rank([card], targetRect: .infinite).isEmpty
              && R.rank([card], targetRect: .null).isEmpty
              && R.rank([card], targetRect: CGRect(x: .nan, y: 0, width: 0.2, height: 0.2)).isEmpty)
        check("dedup-nonfinite-safe", !R.dedupKey(infEl).isEmpty && !R.dedupKey(nullEl).isEmpty && !R.dedupKey(nanEl).isEmpty)
        check("secret-nonfinite-safe", R.withoutSecretValues([card, nullEl], secretFrames: [.infinite, .null]).count == 2)

        // 2. Wire & payload dictionaries sanitize non-finite rects so JSONSerialization never throws NSInvalidArgumentException.
        for (name, el) in [("wire-inf", infEl), ("wire-null", nullEl), ("wire-nan", nanEl)] {
            let w = el.wire
            let valid = JSONSerialization.isValidJSONObject(w)
            let data = valid ? (try? JSONSerialization.data(withJSONObject: w)) : nil
            check(name, valid && data != nil, "\(w)")
        }
        let badDraft = XCLoomDevPinDraft(
            id: "pin-bad-rect",
            route: "/Orders",
            rect: .infinite,
            hitElementId: "label:New Orders",
            targetLabel: "New Orders",
            note: "check layout",
            createdAtMs: 123,
            hitElements: [infEl, nullEl, nanEl, card]
        )
        let item = XCLoomDevPinPayload.item(badDraft)
        let itemValid = JSONSerialization.isValidJSONObject(item)
        let itemData = itemValid ? (try? JSONSerialization.data(withJSONObject: item)) : nil
        check("payload-item-nonfinite-valid", itemValid && itemData != nil, "\(item)")
        let single = XCLoomDevPinPayload.forSend([badDraft], branchCommit: "main", agentSessionId: nil, createdAtMs: 123)!
        let singleValid = JSONSerialization.isValidJSONObject(single)
        let singleData = singleValid ? (try? JSONSerialization.data(withJSONObject: single)) : nil
        check("payload-single-nonfinite-valid", singleValid && singleData != nil, "\(single)")

        // 3. Generic untagged "Toolbar" chrome container & screen backdrop never outrank circled "New Orders" card.
        let toolbar = E(label: "Toolbar", frame: CGRect(x: 0.0, y: 0.28, width: 1.0, height: 0.08), depth: 4)
        let backdrop = E(label: "Main Scroll", frame: CGRect(x: 0.0, y: 0.0, width: 1.0, height: 0.96), depth: 1)
        let rankedCard = R.rank([toolbar, backdrop, card], targetRect: circle)
        check("card-beats-toolbar-chrome", rankedCard.first?.label == "New Orders", "\(rankedCard.map(\.label))")
        // A real interactive button, staticText, or section header labeled "Toolbar" is not penalized as chrome.
        let toolbarBtn = E(label: "Toolbar", traits: ["button"], frame: CGRect(x: 0.4, y: 0.29, width: 0.2, height: 0.06), depth: 4)
        check("interactive-toolbar-button-not-penalized", R.rank([toolbarBtn, card], targetRect: circle).first?.label == "Toolbar")
        let toolbarText = E(label: "Toolbar", traits: ["staticText"], frame: CGRect(x: 0.4, y: 0.29, width: 0.2, height: 0.06), depth: 4)
        check("static-text-toolbar-not-penalized", R.rank([toolbarText, card], targetRect: circle).first?.label == "Toolbar")
        let toolbarHeader = E(label: "Toolbar", traits: ["header"], frame: CGRect(x: 0.4, y: 0.29, width: 0.2, height: 0.06), depth: 4)
        check("header-toolbar-not-penalized", R.rank([toolbarHeader, card], targetRect: circle).first?.label == "Toolbar")

        // 4. wholeSeconds clamps NaN, +/-Infinity, negative, and huge TimeInterval values safely.
        check("whole-seconds-nan", XCLoomDevPinLimits.wholeSeconds(.nan) == 0)
        check("whole-seconds-pos-inf", XCLoomDevPinLimits.wholeSeconds(.infinity) == 0)
        check("whole-seconds-neg-inf", XCLoomDevPinLimits.wholeSeconds(-.infinity) == 0)
        check("whole-seconds-neg", XCLoomDevPinLimits.wholeSeconds(-42.7) == 0)
        check("whole-seconds-huge", XCLoomDevPinLimits.wholeSeconds(1e20) == 86_400)
        check("whole-seconds-clamp", XCLoomDevPinLimits.wholeSeconds(90_000) == 86_400)
        check("whole-seconds-normal", XCLoomDevPinLimits.wholeSeconds(65.9) == 65)

        if failures > 0 {
            exit(1)
        }
    }
}
"#;

#[test]
fn pin_hit_and_payload_survive_non_finite_rects_chrome_and_bad_durations() {
    let stdout = run_with_driver("pin_hardening_oracle", HARDENING_DRIVER);
    let passed = stdout.lines().filter(|l| l.starts_with("ok ")).count();
    assert_eq!(passed, 20, "{stdout}");
}

const R4_CURTAIN_CONTRAST_BACKDROP_DRIVER: &str = r#"
@main
struct R4CurtainContrastBackdropOracle {
    nonisolated(unsafe) static var failures = 0

    static func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            print("ok \(name)")
        } else {
            failures += 1
            print("FAIL \(name) \(detail())")
        }
    }

    static func main() {
        typealias C = XCLoomDevCompareCurtain

        // 1. Portrait safe area with top chips & bottom control bar.
        let portraitSafe = CGRect(x: 0, y: 59, width: 402, height: 781)
        let portraitKnob = C.knobFrame(dividerX: 201, safeRegion: portraitSafe, topClearY: 120, bottomClearY: 770)
        check("knob-portrait-hit-target", portraitKnob.width >= 44 && portraitKnob.height >= 44, "\(portraitKnob)")
        check("knob-portrait-in-safe", portraitSafe.contains(portraitKnob), "\(portraitKnob)")
        check("knob-portrait-clear-bars", portraitKnob.minY >= 120 && portraitKnob.maxY <= 770, "\(portraitKnob)")
        check("knob-portrait-centered-x", abs(portraitKnob.midX - 201) < 1e-6, "\(portraitKnob)")

        // 2. Landscape with Dynamic Island + home indicator safe insets: divider at extremes stays inside safe area.
        let landSafe = CGRect(x: 62, y: 0, width: 750, height: 381)
        let leftEdgeKnob = C.knobFrame(dividerX: 0, safeRegion: landSafe, topClearY: 60, bottomClearY: 315)
        check("knob-landscape-left-clamped", leftEdgeKnob.minX == landSafe.minX && landSafe.contains(leftEdgeKnob), "\(leftEdgeKnob)")
        let rightEdgeKnob = C.knobFrame(dividerX: 874, safeRegion: landSafe, topClearY: 60, bottomClearY: 315)
        check("knob-landscape-right-clamped", rightEdgeKnob.maxX == landSafe.maxX && landSafe.contains(rightEdgeKnob), "\(rightEdgeKnob)")
        check("knob-landscape-clear-bars", leftEdgeKnob.minY >= 60 && leftEdgeKnob.maxY <= 315, "\(leftEdgeKnob)")

        // 3. Compact clearance fallback & non-finite inputs remain >= 44x44 and inside safeRegion.
        let tightKnob = C.knobFrame(dividerX: 200, safeRegion: landSafe, topClearY: 200, bottomClearY: 210, hitSize: 32)
        check("knob-tight-min-44", tightKnob.width == 44 && tightKnob.height == 44 && landSafe.contains(tightKnob), "\(tightKnob)")
        let nanKnob = C.knobFrame(dividerX: 200, safeRegion: landSafe, topClearY: .nan, bottomClearY: .infinity, hitSize: .nan)
        check("knob-nonfinite-safe", nanKnob.width >= 44 && nanKnob.height >= 44 && landSafe.contains(nanKnob), "\(nanKnob)")

        // 4. WCAG 2.1 AA contrast ratios: black/white reference + old systemBlue failure + all Send button modes.
        let bw = XCLoomDevContrast.contrastRatio(.init(r: 0, g: 0, b: 0), .init(r: 1, g: 1, b: 1))
        check("wcag-black-white-21", abs(bw - 21.0) < 0.01, "\(bw)")
        let oldTint = XCLoomDevContrast.contrastRatio(.init(r: 0, g: 122.0 / 255.0, b: 1.0), .init(r: 1, g: 1, b: 1))
        check("wcag-old-ios-tint-fails-aa", oldTint < XCLoomDevContrast.minimumAARatio, "\(oldTint)")
        for (label, dark, hc, minRatio) in [
            ("send-light", false, false, 4.5),
            ("send-dark", true, false, 4.5),
            ("send-light-hc", false, true, 7.0),
            ("send-dark-hc", true, true, 7.0),
        ] {
            let pair = XCLoomDevContrast.sendButtonColors(dark: dark, highContrast: hc)
            let ratio = XCLoomDevContrast.contrastRatio(pair.fg, pair.bg)
            check(label, ratio >= minRatio, "ratio=\(ratio)")
        }
        let lightInkRatio = XCLoomDevContrast.contrastRatio(
            XCLoomDevContrast.accentInk(dark: false, highContrast: false),
            .init(r: 1, g: 1, b: 1)
        )
        check("accent-ink-light-aa", lightInkRatio >= 4.5, "ratio=\(lightInkRatio)")
        let darkInkRatio = XCLoomDevContrast.contrastRatio(
            XCLoomDevContrast.accentInk(dark: true, highContrast: false),
            .init(r: 0x1C / 255.0, g: 0x1C / 255.0, b: 0x1E / 255.0)
        )
        check("accent-ink-dark-aa", darkInkRatio >= 4.5, "ratio=\(darkInkRatio)")

        // 5. AX3 / High Contrast / Reduce Transparency backdrop policy prevents 50% tint ghosting.
        check("backdrop-normal-glass",
              XCLoomDevBackdropPolicy.sheetMode(usesGlass: true, isAccessibilitySize: false, isHighContrast: false, isReduceTransparency: false) == .liquidGlass
              && !XCLoomDevBackdropPolicy.elevatedSurfaceOpaque(usesGlass: true, isAccessibilitySize: false, isHighContrast: false, isReduceTransparency: false))
        check("backdrop-ax3-opaque",
              XCLoomDevBackdropPolicy.sheetMode(usesGlass: true, isAccessibilitySize: true, isHighContrast: false, isReduceTransparency: false) == .opaqueGrouped
              && XCLoomDevBackdropPolicy.elevatedSurfaceOpaque(usesGlass: true, isAccessibilitySize: true, isHighContrast: false, isReduceTransparency: false))
        check("backdrop-high-contrast-opaque",
              XCLoomDevBackdropPolicy.sheetMode(usesGlass: true, isAccessibilitySize: false, isHighContrast: true, isReduceTransparency: false) == .opaqueGrouped
              && XCLoomDevBackdropPolicy.elevatedSurfaceOpaque(usesGlass: true, isAccessibilitySize: false, isHighContrast: true, isReduceTransparency: false))
        check("backdrop-reduce-transparency-opaque",
              XCLoomDevBackdropPolicy.sheetMode(usesGlass: true, isAccessibilitySize: false, isHighContrast: false, isReduceTransparency: true) == .opaqueGrouped
              && XCLoomDevBackdropPolicy.elevatedSurfaceOpaque(usesGlass: true, isAccessibilitySize: false, isHighContrast: false, isReduceTransparency: true))
        check("backdrop-non-glass-opaque",
              XCLoomDevBackdropPolicy.sheetMode(usesGlass: false, isAccessibilitySize: false, isHighContrast: false, isReduceTransparency: false) == .opaqueGrouped
              && XCLoomDevBackdropPolicy.elevatedSurfaceOpaque(usesGlass: false, isAccessibilitySize: false, isHighContrast: false, isReduceTransparency: false))

        // 6. Branch-switch failure formatter: multi-entry `tried:` takes first entry's balanced
        //    reason, and ANY error redacts host/container paths.
        let multiTried = """
        dlopen(/Users/dev/Library/Developer/CoreSimulator/Devices/ABC/data/patch.dylib, 0x0002): tried: '/Users/dev/Library/Developer/CoreSimulator/Devices/ABC/data/patch.dylib' (not a mach-o file (wrong magic)), '/usr/lib/patch.dylib' (no such file)
        """
        let s1 = XCLoomDevErrorFormatter.summarizeSwitchFailure(multiTried)
        check("error-fmt-first-tried-balanced",
              s1 == "Incompatible branch binary (not a mach-o file (wrong magic))",
              "got=\(s1)")
        let rawPathErr = "failed reading /private/var/mobile/Containers/Data/Application/XYZ/patch.dylib: permission denied"
        let s2 = XCLoomDevErrorFormatter.summarizeSwitchFailure(rawPathErr)
        check("error-fmt-redacts-non-dlopen-paths",
              !s2.contains("/private/") && !s2.contains("/var/") && s2.contains("permission denied"),
              "got=\(s2)")
        let rawUserErr = "missing manifest at /Users/alice/Library/CoreSimulator/Devices/123/meta.json"
        let s3 = XCLoomDevErrorFormatter.summarizeSwitchFailure(rawUserErr)
        check("error-fmt-redacts-users-and-coresim",
              !s3.contains("/Users/") && !s3.contains("/Library/") && !s3.contains("CoreSimulator"),
              "got=\(s3)")

        if failures > 0 {
            exit(1)
        }
    }
}
"#;

#[test]
fn compare_curtain_safe_area_contrast_and_ax3_backdrop_policy() {
    let stdout = run_with_driver(
        "r4_curtain_contrast_backdrop_oracle",
        R4_CURTAIN_CONTRAST_BACKDROP_DRIVER,
    );
    let passed = stdout.lines().filter(|l| l.starts_with("ok ")).count();
    assert_eq!(passed, 25, "{stdout}");
}
