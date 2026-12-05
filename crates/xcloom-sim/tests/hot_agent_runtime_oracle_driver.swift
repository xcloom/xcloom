import Foundation

/// JSON-lines driver for `hot_agent_runtime_oracle.rs`: one command per stdin line, one reply per
/// stdout line. Compiled into the same module as the agent so it can reach internal helpers.
final class OracleCounters: @unchecked Sendable {
    private let lock = NSLock()
    private var counts: [String: Int] = [:]

    func bump(_ key: String) {
        lock.lock()
        counts[key, default: 0] += 1
        lock.unlock()
    }

    func get(_ key: String) -> Int {
        lock.lock()
        defer { lock.unlock() }
        return counts[key, default: 0]
    }
}

// Stand-ins for UIOpenURLContext, UIScene.ConnectionOptions, UIScene and scene delegates: the
// hook reads them through KVC and the ObjC runtime only.
@objc final class FakeOpenURLContext: NSObject {
    @objc(URL) let url: URL
    init(_ url: URL) { self.url = url }
}

@objc final class FakeConnectionOptions: NSObject {
    @objc(URLContexts) let urlContexts: NSSet
    init(_ urls: [URL]) { self.urlContexts = NSSet(array: urls.map(FakeOpenURLContext.init)) }
}

@objc final class FakeScene: NSObject {
    @objc dynamic var delegate: AnyObject?
}

final class OracleLog: @unchecked Sendable {
    static let shared = OracleLog()
    private let lock = NSLock()
    private var entries: [String] = []
    func add(_ s: String) { lock.lock(); entries.append(s); lock.unlock() }
    func take() -> [String] { lock.lock(); defer { entries = []; lock.unlock() }; return entries }
}

func contextURLs(_ set: NSSet) -> [String] {
    set.allObjects.compactMap { ($0 as AnyObject).value(forKey: "URL") as? URL }.map(\.absoluteString).sorted()
}

@objc class FakeAppDelegateWithOpen: NSObject {
    @objc(scene:openURLContexts:) func scene(_ scene: AnyObject, openURLContexts contexts: NSSet) {
        OracleLog.shared.add("open:" + contextURLs(contexts).joined(separator: ","))
    }
    @objc(scene:willConnectToSession:options:) func scene(_ scene: AnyObject, willConnectTo session: AnyObject, options: AnyObject) {
        OracleLog.shared.add("connect")
    }
}

@objc class FakeInheritingParent: NSObject {
    @objc(scene:openURLContexts:) func scene(_ scene: AnyObject, openURLContexts contexts: NSSet) {
        OracleLog.shared.add("parent-open:" + contextURLs(contexts).joined(separator: ","))
    }
}
@objc final class FakeInheritingChild: FakeInheritingParent {}
@objc final class FakeBareDelegate: NSObject {}

/// Stand-in session for `XCLoomSessionPool`: counts what the pool asks of it.
final class FakePooledSession: XCLoomPooledSession, @unchecked Sendable {
    let id: Int
    private let lock = NSLock()
    private var calls: [String] = []
    init(id: Int) { self.id = id }
    func finishTasksAndInvalidate() { lock.withLock { calls.append("finish") } }
    func invalidateAndCancel() { lock.withLock { calls.append("cancel") } }
    func cancelAllTasks() { lock.withLock { calls.append("cancel_tasks") } }
    var log: [String] { lock.withLock { calls } }
}

/// The pool scenarios the oracle checks; each returns what it saw.
enum PoolScenarios {
    static func make() -> (XCLoomSessionPool<FakePooledSession>, () -> [FakePooledSession]) {
        let lock = NSLock()
        nonisolated(unsafe) var made: [FakePooledSession] = []
        let pool = XCLoomSessionPool<FakePooledSession> {
            lock.withLock {
                let s = FakePooledSession(id: made.count)
                made.append(s)
                return s
            }
        }
        return (pool, { lock.withLock { made } })
    }

    static func run() async -> [String: Any] {
        var out: [String: Any] = [:]
        // A renewed session stays valid while a lease is held; the last release finishes it.
        do {
            let (pool, made) = make()
            let a = pool.lease()!
            let b = pool.lease()!
            pool.renew("test")
            let afterRenew = made()[0].log
            pool.release(a.generation)
            let afterFirstRelease = made()[0].log
            pool.release(b.generation)
            out["held"] = [
                "generations": [a.generation, b.generation, pool.generation],
                "after_renew": afterRenew,
                "after_first_release": afterFirstRelease,
                "after_last_release": made()[0].log,
                "sessions_made": made().count,
            ]
        }
        // Renewing an idle session finishes it at once; renewals make no session until a lease.
        do {
            let (pool, made) = make()
            let a = pool.lease()!
            pool.release(a.generation)
            pool.renew("idle")
            pool.renew("again")
            let c = pool.lease()!
            pool.release(c.generation)
            out["idle"] = [
                "first_log": made()[0].log,
                "sessions_made": made().count,
                "generation": pool.generation,
                "lease_generation": c.generation,
                "renewals": pool.renewals,
            ]
        }
        // Requests that failed on one generation renew it once, however many race.
        do {
            let (pool, made) = make()
            let a = pool.lease()!
            let g = a.generation
            let renewed = await withTaskGroup(of: Bool.self) { group -> Int in
                for _ in 0..<16 {
                    group.addTask { pool.renew("timed out", ifGeneration: g) }
                }
                var n = 0
                for await r in group where r { n += 1 }
                return n
            }
            let afterConditional = pool.generation
            await withTaskGroup(of: Void.self) { group in
                for _ in 0..<8 {
                    group.addTask { pool.renew("path changed") }
                }
            }
            pool.release(a.generation)
            out["concurrent"] = [
                "start": g,
                "conditional_renewed": renewed,
                "after_conditional": afterConditional,
                "after_unconditional": pool.generation,
                "sessions_made": made().count,
                "first_log": made()[0].log,
            ]
        }
        // answeredBefore follows the session, not the client.
        do {
            let (pool, _) = make()
            let a = pool.lease()!
            pool.markAnswered(a.generation)
            pool.release(a.generation)
            let b = pool.lease()!
            pool.release(b.generation)
            pool.renew("foreground")
            let c = pool.lease()!
            pool.release(c.generation)
            out["answered"] = [a.answeredBefore, b.answeredBefore, c.answeredBefore]
        }
        // Closing: idle sessions are cancelled now, leased ones get their tasks cancelled and
        // are cancelled for good when their lease comes back; no lease after close.
        do {
            let (pool, made) = make()
            let a = pool.lease()!
            pool.close()
            let whileHeld = made()[0].log
            pool.release(a.generation)
            out["close"] = [
                "while_held": whileHeld,
                "after_release": made()[0].log,
                "lease_after_close": pool.lease() == nil ? "none" : "leased",
                "renew_after_close": pool.renew("late"),
            ]
        }
        return out
    }
}

@main
struct HotAgentRuntimeOracleDriver {
    static func reply(_ obj: [String: Any]) {
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data("{}".utf8)
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data([0x0a]))
    }

    static func pendingJson() -> Any {
        guard let p = XCLoomHotAgent.shared.pendingPairingRequest else { return NSNull() }
        return ["room_id": p.roomId, "relay_host": p.relayHost, "fingerprint": p.hostPubFingerprint]
    }

    static func storedRoom() -> Any {
        XCLoomAgentStore.shared.loadPairingConfig()?.roomId ?? NSNull()
    }

    static func outcomeJson(_ o: XCLoomBranchSwitchOutcome) -> [String: Any] {
        switch o {
        case .switched: return ["outcome": "switched"]
        case .alreadyActive: return ["outcome": "alreadyActive"]
        case .needsColdInstall(let r): return ["outcome": "needsColdInstall", "reason": r]
        case .failed(let r): return ["outcome": "failed", "reason": r]
        }
    }

    static func exchangeJson(_ r: XCLoomPairCodeExchangeResult) -> [String: Any] {
        var out: [String: Any] = ["message": r.userMessage]
        switch r {
        case .pairURL(let link): out["kind"] = "pair_url"; out["pair_url"] = link
        case .wrongCode(let n): out["kind"] = "wrong_code"; out["remaining"] = n.map { $0 as Any } ?? NSNull()
        case .gone(let locked): out["kind"] = "gone"; out["locked"] = locked
        case .badRequest(let e): out["kind"] = "bad_request"; out["error"] = e.map { $0 as Any } ?? NSNull()
        case .unexpected(let s): out["kind"] = "unexpected"; out["status"] = s
        case .invalidResponse: out["kind"] = "invalid_response"
        case .network(let reason): out["kind"] = "network"; out["reason"] = reason
        case .notConfigured: out["kind"] = "not_configured"
        }
        return out
    }

    static func acceptanceJson(_ a: XCLoomPairLinkAcceptance) -> [String: Any] {
        switch a {
        case .connecting(let host): return ["acceptance": "connecting", "relay_host": host]
        case .awaitingConfirmation: return ["acceptance": "awaiting_confirmation"]
        case .refused(let reason): return ["acceptance": "refused", "reason": reason]
        }
    }

    /// Set (or, for "", clear) launch-environment values the agent reads instead of Info.plist.
    static func applyEnv(_ obj: [String: Any]) {
        for (k, v) in (obj["env"] as? [String: String]) ?? [:] {
            if v.isEmpty { unsetenv(k) } else { setenv(k, v, 1) }
        }
    }

    static func main() async {
        let counters = OracleCounters()
        for (name, key) in [
            (Notification.Name.xcloomPairingRequested, "pairing_requested"),
            (Notification.Name.xcloomBranchesChanged, "branches_changed"),
        ] {
            _ = NotificationCenter.default.addObserver(forName: name, object: nil, queue: nil) { _ in
                counters.bump(key)
                if !Thread.isMainThread { counters.bump(key + "_off_main") }
            }
        }
        let statusLog = OracleLog()
        _ = NotificationCenter.default.addObserver(
            forName: XCLoomHotAgent.tunnelStatusDidChangeNotification, object: nil, queue: nil
        ) { note in
            statusLog.add((note.userInfo?["status"] as? String) ?? "")
        }
        let agent = XCLoomHotAgent.shared
        var lines = FileHandle.standardInput.bytes.lines.makeAsyncIterator()
        while let line = try? await lines.next() {
            guard let obj = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any],
                  let cmd = obj["cmd"] as? String else {
                reply(["ok": false, "error": "invalid command"])
                continue
            }
            switch cmd {
            case "quit":
                reply(["ok": true])
                return
            case "agent_start":
                for (k, v) in (obj["env"] as? [String: String]) ?? [:] { setenv(k, v, 1) }
                agent.start(port: 0, token: nil)
                reply(["ok": true, "status": agent.tunnelStatus.description, "branch_id": agent.currentBranchId])
            case "agent_wait_status":
                let want = (obj["want"] as? String) ?? "paired"
                let timeout = (obj["timeout_secs"] as? NSNumber)?.doubleValue ?? 10
                let started = Date()
                let minAttempt = (obj["attempt"] as? NSNumber)?.intValue ?? 1
                let st = await agent.waitForTunnelStatus(timeout: timeout) { s in
                    switch want {
                    case "paired": return s.isPaired
                    case "reconnecting":
                        if case .reconnecting(let n, _) = s { return n >= minAttempt }
                        return false
                    default: return s.isFailed
                    }
                }
                reply([
                    "ok": true, "status": st.description, "paired": st.isPaired, "failed": st.isFailed,
                    "elapsed_ms": Int(Date().timeIntervalSince(started) * 1000),
                ])
            case "app_background":
                agent.tunnelAppDidEnterBackground()
                reply(["ok": true, "status": agent.tunnelStatus.description])
            case "app_foreground":
                let action = agent.tunnelAppWillEnterForeground()
                reply([
                    "action": action.rawValue,
                    "status": agent.tunnelStatus.description,
                    "pair_attempts": agent.tunnelPairAttempts,
                ])
            case "status_history":
                reply(["statuses": statusLog.take()])
            case "poll_plan":
                // Feed `XCLoomTunnelPollState` a script of events; report what it answers.
                var state = XCLoomTunnelPollState()
                var steps: [[String: Any]] = []
                for event in (obj["events"] as? [String]) ?? [] {
                    var step: [String: Any] = ["event": event]
                    switch event {
                    case "ok": step["paired_again"] = state.pollReturned()
                    case "more_pages": state.pageHandled(nextWaitMs: 0)
                    case "page_done": state.pageHandled(nextWaitMs: XCLoomTunnelPollState.longPollWaitMs)
                    case "fail", "fail_permanent":
                        let max = (obj["max_failures"] as? Int) ?? XCLoomHotAgent.maxConsecutivePollFailures
                        switch state.pollFailed(permanent: event == "fail_permanent", maxFailures: max) {
                        case .retry(let n): step["after"] = "retry \(n)"
                        case .giveUp(let n): step["after"] = "give_up \(n)"
                        case .stop: step["after"] = "stop"
                        }
                    case "resume": state.resumed()
                    default: step["error"] = "unknown event"
                    }
                    step["next_wait_ms"] = state.nextWaitMs
                    step["failures"] = state.failures
                    steps.append(step)
                }
                reply(["steps": steps])
            case "handle_url":
                let handled = URL(string: (obj["url"] as? String) ?? "").map { agent.handlePairingURL($0) } ?? false
                // Let the main-queue notification land before answering.
                await MainActor.run {}
                reply([
                    "handled": handled,
                    "pending": pendingJson(),
                    "rejection": agent.lastRejectedPairingLink ?? NSNull(),
                    "stored_room": storedRoom(),
                    "status": agent.tunnelStatus.description,
                ])
            case "offer_pairing":
                let cfg = XCLoomTunnelPairingConfig(
                    relayUrl: (obj["relay"] as? String) ?? "",
                    roomId: (obj["room"] as? String) ?? "",
                    roomToken: (obj["token"] as? String) ?? "",
                    pairSecret: (obj["secret"] as? String) ?? "",
                    hostPubkeyB64: obj["host_pub"] as? String
                )
                let handled = agent.offerPairing(cfg)
                await MainActor.run {}
                reply(["handled": handled, "pending": pendingJson(), "stored_room": storedRoom()])
            case "approve":
                let ok = agent.approvePendingPairing()
                reply(["ok": ok, "pending": pendingJson(), "stored_room": storedRoom()])
            case "decline":
                agent.declinePendingPairing()
                reply(["ok": true, "pending": pendingJson(), "stored_room": storedRoom()])
            case "notifications":
                await MainActor.run {}
                reply([
                    "pairing_requested": counters.get("pairing_requested"),
                    "pairing_requested_off_main": counters.get("pairing_requested_off_main"),
                    "branches_changed": counters.get("branches_changed"),
                    "branches_changed_off_main": counters.get("branches_changed_off_main"),
                ])
            case "stored_branches":
                let list = agent.storedBranches().map { b -> [String: Any] in
                    ["id": b.id, "display_name": b.displayName, "commit": b.commit ?? NSNull(), "has_saved_at": b.savedAt != nil]
                }
                reply(["branches": list])
            case "switch_stored":
                var out = outcomeJson(await agent.switchToStoredBranch((obj["id"] as? String) ?? ""))
                out["current"] = agent.currentBranchId
                reply(out)
            case "current_branch":
                reply([
                    "branch_id": agent.currentBranchId,
                    "restore_failure": agent.lastBranchRestoreFailure ?? NSNull(),
                    "host_uuid": XCLoomColdLaunchBranchConfig.currentHostMachOUUID() ?? NSNull(),
                    "api_base_url": getenv("XCLOOM_API_BASE_URL").map { String(cString: $0) as Any } ?? NSNull(),
                    "api_rewrite_hosts_env": getenv("XCLOOM_API_REWRITE_HOSTS").map { String(cString: $0) as Any } ?? NSNull(),
                    "active_branch_env": getenv("XCLOOM_ACTIVE_BRANCH_ID").map { String(cString: $0) as Any } ?? NSNull(),
                    "backend_url_env": getenv("XCLOOM_BRANCH_BACKEND_URL").map { String(cString: $0) as Any } ?? NSNull(),
                ])
            case "save_pairing_config":
                let cfg = XCLoomTunnelPairingConfig(
                    relayUrl: (obj["relay"] as? String) ?? "",
                    roomId: (obj["room"] as? String) ?? "",
                    roomToken: (obj["token"] as? String) ?? "",
                    pairSecret: (obj["secret"] as? String) ?? "",
                    hostPubkeyB64: obj["host_pub"] as? String
                )
                let saved = XCLoomAgentStore.shared.savePairingConfig(cfg)
                reply(["ok": saved, "stored_room": storedRoom()])
            case "dispatch_tunnel_payload":
                let cfg = XCLoomTunnelPairingConfig(
                    relayUrl: (obj["config_relay"] as? String) ?? "",
                    roomId: (obj["config_room"] as? String) ?? "",
                    roomToken: (obj["config_token"] as? String) ?? "tok_cfg",
                    pairSecret: (obj["config_secret"] as? String) ?? "",
                    hostPubkeyB64: obj["config_host_pub"] as? String
                )
                let seq = (obj["seq"] as? NSNumber)?.uint64Value ?? 1
                let payloadData: Data
                if let b64 = obj["payload_b64"] as? String, let raw = Data(base64Encoded: b64) {
                    payloadData = raw
                } else {
                    payloadData = (try? JSONSerialization.data(withJSONObject: obj["payload"] ?? [:])) ?? Data()
                }
                let opened = XCLoomOpenedEnvelope(payload: payloadData, seq: seq, generation: nil)
                let ack = agent.processOutboundTunnelPayload(opened: opened, config: cfg)
                let stored = XCLoomAgentStore.shared.loadPairingConfig()
                let pending = agent.pendingRoomRotation
                agent.pendingRoomRotation = nil
                reply([
                    "ack": ack,
                    "stored_room": stored?.roomId ?? NSNull(),
                    "stored_relay": stored?.relayUrl ?? NSNull(),
                    "pending_room": pending?.roomId ?? NSNull(),
                    "pending_relay": pending?.relayUrl ?? NSNull(),
                ])
            case "invalidate_then_poll":
                do {
                    let c = try XCLoomEdgeTunnelClient(
                        relayUrl: "http://127.0.0.1:9",
                        roomId: "rm_invalidated",
                        roomToken: "tok_invalidated",
                        pairSecret: (obj["secret"] as? String) ?? ""
                    )
                    c.invalidate()
                    _ = try await c.pollEnvelopes(afterSeq: 0, waitMs: 0)
                    reply(["ok": true, "error": NSNull()])
                } catch {
                    reply(["ok": false, "error": "\(error)"])
                }
            case "url_decision":
                let out = ((obj["urls"] as? [String]) ?? []).map { raw -> [String: Any] in
                    let url = URL(string: raw)!
                    return [
                        "url": raw,
                        "pairing": XCLoomHotAgent.isXCLoomPairingURL(url),
                        "xcloom": XCLoomHotAgent.isXCLoomURL(url),
                        "parses": XCLoomTunnelPairingConfig(pairingURL: url) != nil,
                        "to_agent": XCLoomHotAgent.partitionOpenedURLs([url]).agent.count == 1,
                    ]
                }
                reply(["decisions": out])
            case "scene_hook":
                let link1 = URL(string: (obj["link1"] as? String) ?? "")!
                let link2 = URL(string: (obj["link2"] as? String) ?? "")!
                let appURL = URL(string: "https://app.example.test/item/42")!
                let openSel = XCLoomSceneURLHook.openURLContextsSelector
                func ctxs(_ urls: [URL]) -> NSSet { NSSet(array: urls.map(FakeOpenURLContext.init)) }
                var result: [String: Any] = [:]
                // 1. A delegate assigned through setDelegate: gets hooked; mixed contexts split.
                XCLoomSceneURLHook.hookDelegateSetter(on: FakeScene.self)
                let scene = FakeScene()
                let appDelegate = FakeAppDelegateWithOpen()
                scene.delegate = appDelegate
                _ = appDelegate.perform(openSel, with: scene, with: ctxs([appURL, link1]))
                result["mixed"] = OracleLog.shared.take()
                result["pending_after_open"] = agent.pendingPairingRequest?.roomId ?? NSNull()
                agent.declinePendingPairing()
                _ = appDelegate.perform(openSel, with: scene, with: ctxs([link1]))
                result["only_xcloom"] = OracleLog.shared.take()
                agent.declinePendingPairing()
                // 2. Cold launch through the connection options.
                typealias ConnectFn = @convention(c) (AnyObject, Selector, AnyObject, AnyObject, AnyObject) -> Void
                let connect = unsafeBitCast(
                    class_getMethodImplementation(FakeAppDelegateWithOpen.self, XCLoomSceneURLHook.willConnectSelector)!,
                    to: ConnectFn.self
                )
                connect(appDelegate, XCLoomSceneURLHook.willConnectSelector, scene, NSObject(), FakeConnectionOptions([link2]))
                result["cold_launch"] = OracleLog.shared.take()
                result["pending_after_connect"] = agent.pendingPairingRequest?.roomId ?? NSNull()
                agent.declinePendingPairing()
                // 3. Inherited implementation: the child forwards app URLs to the parent's method.
                XCLoomSceneURLHook.hookDelegateClass(FakeInheritingChild.self)
                _ = FakeInheritingChild().perform(openSel, with: scene, with: ctxs([appURL, link1]))
                result["inherited_child"] = OracleLog.shared.take()
                result["pending_after_child"] = agent.pendingPairingRequest?.roomId ?? NSNull()
                agent.declinePendingPairing()
                _ = FakeInheritingParent().perform(openSel, with: scene, with: ctxs([appURL]))
                result["parent_untouched"] = OracleLog.shared.take()
                // 4. A delegate without the method (SwiftUI's internal one may lack it).
                XCLoomSceneURLHook.hookDelegateClass(FakeBareDelegate.self)
                let bare = FakeBareDelegate()
                result["bare_responds"] = bare.responds(to: openSel)
                _ = bare.perform(openSel, with: scene, with: ctxs([link1]))
                result["pending_after_bare"] = agent.pendingPairingRequest?.roomId ?? NSNull()
                agent.declinePendingPairing()
                await MainActor.run {}
                result["pairing_requested"] = counters.get("pairing_requested")
                reply(result)
            case "parse_poll_page":
                let after = (obj["after_seq"] as? NSNumber)?.uint64Value ?? 0
                let body = (try? JSONSerialization.data(withJSONObject: obj["body"] ?? [:])) ?? Data()
                do {
                    let page = try XCLoomPollPage.parse(body, afterSeq: after)
                    var endSeq = after
                    for item in page.items where item.relaySeq > endSeq {
                        endSeq = item.relaySeq
                    }
                    endSeq = page.cursorAfterPage(endSeq)
                    reply([
                        "ok": true,
                        "seqs": page.items.map { $0.relaySeq },
                        "envelope_tags": page.items.map { ($0.envelope["tag"] as? String) ?? "" },
                        "wants_next": page.wantsNextPage,
                        "cursor": page.cursorAfterPage(page.items.last?.relaySeq ?? after),
                        "next_wait_ms": page.nextPollWaitMs(startSeq: after, endSeq: endSeq),
                    ])
                } catch {
                    reply(["ok": false, "error": "\(error)"])
                }
            case "stored_room":
                reply(["stored_room": storedRoom(), "status": agent.tunnelStatus.description])
            case "describe_error":
                let err = XCLoomTunnelError.httpError(
                    (obj["status"] as? NSNumber)?.intValue ?? 0,
                    (obj["body"] as? String) ?? ""
                )
                reply(["text": XCLoomHotAgent.describeTunnelError(err), "permanent": XCLoomHotAgent.isPermanentTunnelError(err)])
            case "pair_code_normalize":
                let inputs = (obj["inputs"] as? [String]) ?? []
                reply([
                    "normalized": inputs.map { XCLoomPairCode.normalize($0).map { $0 as Any } ?? NSNull() },
                    "field": inputs.map { XCLoomPairCode.fieldText($0) },
                ])
            case "pair_code_classify":
                let out = ((obj["cases"] as? [[String: Any]]) ?? []).map { c -> [String: Any] in
                    if let code = (c["network_code"] as? NSNumber)?.intValue {
                        let err = URLError(URLError.Code(rawValue: code))
                        return exchangeJson(.network(XCLoomPairCodeExchangeResult.networkReason(err)))
                    }
                    let status = (c["status"] as? NSNumber)?.intValue ?? 0
                    return exchangeJson(.classify(status: status, body: Data(((c["body"] as? String) ?? "").utf8)))
                }
                reply(["results": out])
            case "host_key_decision":
                let out = ((obj["cases"] as? [[String: Any]]) ?? []).map { c -> [String: Any] in
                    let source = XCLoomPairLinkSource(rawValue: (c["source"] as? String) ?? "") ?? .relayCode
                    switch XCLoomHostKeyDecision.decide(
                        linkHostPubB64: c["link"] as? String,
                        pinnedHostPubB64: c["pinned"] as? String,
                        source: source
                    ) {
                    case .connectDirectly: return ["decision": "direct"]
                    case .confirmFingerprint: return ["decision": "confirm"]
                    case .refuse(let reason): return ["decision": "refuse", "reason": reason]
                    }
                }
                reply(["decisions": out])
            case "pair_link_policy":
                let out = ((obj["cases"] as? [[String: Any]]) ?? []).map { c -> [String: Any] in
                    let parsed = XCLoomPairLinkPolicy.parse(
                        (c["url"] as? String) ?? "",
                        exchangeRelay: c["exchange_relay"] as? String
                    )
                    return [
                        "ok": parsed.config != nil,
                        "room": parsed.config?.roomId ?? NSNull(),
                        "problem": parsed.problem ?? NSNull(),
                    ]
                }
                reply(["results": out])
            case "camera_decision":
                let out = ((obj["cases"] as? [[String: Any]]) ?? []).map { c -> [String: Any] in
                    let access = XCLoomCameraAccess(rawValue: (c["access"] as? String) ?? "") ?? .restricted
                    switch XCLoomCameraDecision.decide(access, hasUsageDescription: (c["has_usage"] as? Bool) ?? false) {
                    case .scan: return ["decision": "scan"]
                    case .askPermission: return ["decision": "ask"]
                    case .unavailable(let message): return ["decision": "unavailable", "message": message]
                    }
                }
                reply(["results": out])
            case "pair_settings":
                applyEnv(obj)
                let resolved = XCLoomPairCodeSettings.resolve()
                let endpoints = { (s: XCLoomPairCodeSettings) -> [String] in
                    XCLoomPairCodeExchange.endpoints(s).map { $0.absoluteString }
                }
                let out = ((obj["cases"] as? [[String: Any]]) ?? []).map { c -> Any in
                    let s = XCLoomPairCodeSettings(
                        relayUrl: c["relay"] as? String,
                        claimId: c["claim"] as? String,
                        hostPubkeyB64: c["host_pub"] as? String
                    )
                    return [
                        "legacy": s.legacyClaimExchangeURL?.absoluteString ?? NSNull(),
                        "host_pair_slot": s.hostPairSlotExchangeURL?.absoluteString ?? NSNull(),
                        "endpoints": endpoints(s),
                        "has_code_slot": s.hasCodeSlot,
                    ] as [String: Any]
                }
                reply([
                    "cases": out,
                    "resolved_endpoints": endpoints(resolved),
                    "resolved_host_pair_slot": resolved.hostPairSlotClaimId ?? NSNull(),
                    "resolved_host_pub": resolved.hostPubkeyB64 ?? NSNull(),
                ])
            case "host_pair_slot_ids":
                let keys = (obj["keys"] as? [Any]) ?? []
                reply([
                    "slots": keys.map { XCLoomPairCodeSettings.hostPairSlotClaimId(hostPubkeyB64: $0 as? String) ?? NSNull() as Any },
                    "valid": ((obj["ids"] as? [String]) ?? []).map { XCLoomPairCodeSettings.isValidHostPairSlotId($0) },
                ])
            case "pair_code_route":
                let out = ((obj["cases"] as? [[String: Any]]) ?? []).map { c -> Bool in
                    XCLoomPairCodeExchange.triesNext(
                        status: (c["status"] as? NSNumber)?.intValue ?? 0,
                        body: Data(((c["body"] as? String) ?? "").utf8)
                    )
                }
                reply(["tries_next": out])
            case "pair_code_exchange":
                // The sheet's Connect path without UIKit: settings from the launch environment,
                // the real HTTP exchange, then the agent's link acceptance.
                applyEnv(obj)
                let settings = XCLoomPairCodeSettings.resolve()
                let result = await XCLoomPairCodeExchange.exchange(code: (obj["code"] as? String) ?? "", settings: settings)
                var out = exchangeJson(result)
                if case .pairURL(let link) = result {
                    out.merge(acceptanceJson(agent.acceptPairingLink(
                        link,
                        source: .relayCode,
                        pinnedHostPubB64: settings.hostPubkeyB64,
                        exchangeRelay: settings.relayUrl
                    ))) { a, _ in a }
                }
                await MainActor.run {}
                out["pending"] = pendingJson()
                out["stored_room"] = storedRoom()
                out["status"] = agent.tunnelStatus.description
                reply(out)
            case "accept_link":
                var out = acceptanceJson(agent.acceptPairingLink(
                    (obj["url"] as? String) ?? "",
                    source: XCLoomPairLinkSource(rawValue: (obj["source"] as? String) ?? "") ?? .qrCode,
                    pinnedHostPubB64: obj["pinned"] as? String,
                    exchangeRelay: obj["exchange_relay"] as? String
                ))
                await MainActor.run {}
                out["pending"] = pendingJson()
                out["stored_room"] = storedRoom()
                out["status"] = agent.tunnelStatus.description
                out["rejection"] = agent.lastRejectedPairingLink ?? NSNull()
                reply(out)
            case "lifecycle_cut_short":
                // The app moves to the background after the loop's check but before it reads
                // `epoch`: `run` refuses with `InBackground` and the epoch it read is current.
                let gate = XCLoomTunnelLifecycleGate()
                gate.enterBackground()
                let epoch = gate.epoch
                var raced = false
                do {
                    _ = try await gate.run { 1 }
                } catch {
                    raced = gate.wasCutShort(error, startedAt: epoch)
                }
                gate.enterForeground()
                let foregroundEpoch = gate.epoch
                let network = gate.wasCutShort(URLError(.timedOut), startedAt: foregroundEpoch)
                gate.enterBackground()
                let moved = gate.wasCutShort(URLError(.cancelled), startedAt: foregroundEpoch)
                reply(["raced_background": raced, "network_failure": network, "epoch_moved": moved])
            case "link_estimate":
                var est = XCLoomLinkEstimate()
                var steps: [[String: Any]] = []
                for event in (obj["events"] as? [[String: Any]]) ?? [] {
                    if let s = (event["answer"] as? NSNumber)?.doubleValue { est.answered(after: s) }
                    if event["timeout"] != nil { est.heardNothing() }
                    if event["path"] != nil { est.pathChanged() }
                    steps.append([
                        "probe": est.probeTimeout,
                        "rto": est.rto.map { $0 as Any } ?? NSNull(),
                        "srtt": est.srtt.map { $0 as Any } ?? NSNull(),
                        "long_poll_25s": est.longPollTimeout(waitSeconds: 25),
                    ])
                }
                reply(["steps": steps])
            case "request_kinds":
                let est = XCLoomLinkEstimate()
                let out = ((obj["wait_ms"] as? [NSNumber]) ?? []).map { n -> [String: Any] in
                    let kind = XCLoomRelayRequestKind.poll(waitMs: n.uint64Value)
                    return [
                        "feeds": kind.feedsLinkEstimate,
                        "timeout": kind.timeout(with: est).map { $0 as Any } ?? NSNull(),
                    ]
                }
                let ordinary = XCLoomRelayRequestKind.ordinary
                reply([
                    "polls": out,
                    "ordinary_feeds": ordinary.feedsLinkEstimate,
                    "ordinary_timeout": ordinary.timeout(with: est).map { $0 as Any } ?? NSNull(),
                ])
            case "session_pool":
                reply(await PoolScenarios.run())
            case "inline_retry":
                // Each scenario: the error code of every attempt (0 = success) and whether the
                // attempt's session had answered before.
                var results: [[String: Any]] = []
                do {
                    for scenario in (obj["scenarios"] as? [[String: Any]]) ?? [] {
                        let codes = (scenario["codes"] as? [NSNumber])?.map(\.intValue) ?? []
                        let answered = (scenario["answered"] as? Bool) ?? false
                        var attempts = 0
                        do {
                            _ = try await XCLoomInlineRetry.run { (attempt: Int) async -> (result: Result<Int, Error>, answeredBefore: Bool) in
                                attempts += 1
                                let code = attempt < codes.count ? codes[attempt] : codes.last ?? 0
                                if code == 0 { return (.success(attempt), answered) }
                                return (.failure(URLError(URLError.Code(rawValue: code))), answered)
                            }
                            results.append(["attempts": attempts, "ok": true])
                        } catch {
                            results.append(["attempts": attempts, "ok": false, "code": (error as? URLError)?.code.rawValue ?? 0])
                        }
                    }
                }
                reply(["results": results])
            case "path_tracker":
                var tracker = XCLoomPathTracker()
                let changes = ((obj["updates"] as? [[String: Any]]) ?? []).map { u -> Bool in
                    tracker.observe(XCLoomPathSnapshot(
                        satisfied: (u["satisfied"] as? Bool) ?? false,
                        interfaces: (u["interfaces"] as? [String]) ?? []
                    ))
                }
                reply(["changes": changes])
            case "request_h3":
                let out = ((obj["urls"] as? [String]) ?? []).map { raw -> Bool in
                    var req = URLRequest(url: URL(string: raw)!)
                    XCLoomRelayRequest.preferHTTP3(&req)
                    return req.assumesHTTP3Capable
                }
                reply(["h3": out])
            case "path_update":
                let changed = agent.tunnelNetworkPathChanged(XCLoomPathSnapshot(
                    satisfied: (obj["satisfied"] as? Bool) ?? true,
                    interfaces: (obj["interfaces"] as? [String]) ?? []
                ))
                var out: [String: Any] = ["changed": changed, "status": agent.tunnelStatus.description]
                if let s = agent.tunnelLinkState { out["generation"] = s.generation }
                reply(out)
            case "link_state":
                guard let s = agent.tunnelLinkState else {
                    reply(["running": false])
                    continue
                }
                reply([
                    "running": true,
                    "generation": s.generation,
                    "renewals": s.renewals,
                    "srtt": s.link.srtt.map { $0 as Any } ?? NSNull(),
                    "probe": s.link.probeTimeout,
                    "status": agent.tunnelStatus.description,
                ])
            case "dlsym":
                let found = dlsym(UnsafeMutableRawPointer(bitPattern: -2), (obj["name"] as? String) ?? "") != nil
                reply(["found": found])
            default:
                reply(["ok": false, "error": "unknown command \(cmd)"])
            }
        }
    }
}
