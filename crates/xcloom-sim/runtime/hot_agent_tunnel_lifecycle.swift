// MARK: - Outbound tunnel: poll state and app lifecycle

/// What the outbound tunnel's poll loop does next. The loop reports each poll result and each
/// return to the foreground, and follows the answer; nothing here does I/O.
///
/// After a failed poll, or after the app comes back to the foreground, the link may have been
/// down, so the next poll only probes (`wait_ms=0`): the relay answers at once with what is
/// queued, the tunnel shows as paired again, and only then does the loop go back to the 25 s
/// long poll. A long poll as the first request after an outage would keep the status at
/// "reconnecting" until a patch arrived or 25 s passed.
struct XCLoomTunnelPollState: Equatable, Sendable {
    static let longPollWaitMs: UInt64 = 25_000

    enum AfterFailure: Equatable, Sendable {
        /// Back off for `attempt` (see `backoffMilliseconds`) and probe again.
        case retry(attempt: Int)
        /// Too many failures in a row: the tunnel fails (transient, a return to the foreground restarts it).
        case giveUp(attempts: Int)
        /// The relay refused for good (401, 404 `edge_room_gone`, 409, ...): the tunnel fails.
        case stop
    }

    /// Consecutive failed polls since the last success or return to the foreground.
    private(set) var failures = 0
    /// The next poll probes, and its success marks the tunnel paired again.
    private(set) var recovering = false
    /// Wait the last page asked for: 0 when more pages are queued, else the long poll.
    private(set) var pageWaitMs: UInt64 = longPollWaitMs

    var nextWaitMs: UInt64 { recovering ? 0 : pageWaitMs }

    /// A poll returned a page. True when it ends a recovery: mark the tunnel paired and flush the
    /// offline outbox.
    mutating func pollReturned() -> Bool {
        let ended = recovering
        failures = 0
        recovering = false
        return ended
    }

    /// The page was handled; `nextWaitMs` is what the page asked for next.
    mutating func pageHandled(nextWaitMs: UInt64) {
        pageWaitMs = nextWaitMs
    }

    mutating func pollFailed(permanent: Bool, maxFailures: Int) -> AfterFailure {
        if permanent { return .stop }
        failures += 1
        recovering = true
        return failures >= maxFailures ? .giveUp(attempts: failures) : .retry(attempt: failures)
    }

    /// The app is in the foreground again (or a lifecycle change cut a poll short). Failures
    /// counted before no longer say anything about the link: forget them and probe at once.
    mutating func resumed() {
        failures = 0
        recovering = true
    }
}

/// Whether the app is in the background, and the tunnel requests and backoff waits in flight, so
/// a lifecycle change can cut them short.
///
/// iOS drops the app's sockets soon after it moves to the background. Polling on would only count
/// failures and grow the backoff (up to 30 s), and 20 of them fail the tunnel for good. So moving
/// to the background cancels what is in flight and refuses new requests until the app returns,
/// and the loops wait in `waitWhileInBackground`. Returning cancels the waits in flight and wakes
/// the loops, which then probe at once. `epoch` changes on every move, so a loop can tell a
/// request the gate cut short from one the network failed.
final class XCLoomTunnelLifecycleGate: @unchecked Sendable {
    struct InBackground: Error {}

    private let lock = NSLock()
    private var background = false
    private var currentEpoch: UInt64 = 0
    private var nextId: UInt64 = 0
    private var inFlight: [UInt64: () -> Void] = [:]
    private var foregroundWaiters: [UInt64: CheckedContinuation<Void, Never>] = [:]

    var isInBackground: Bool { lock.withLock { background } }
    var epoch: UInt64 { lock.withLock { currentEpoch } }

    /// Whether a request that failed with `error`, started at `epoch`, was cut short by the app
    /// moving to or from the background rather than failed by the network. The app can move to
    /// the background between a loop's background check and its read of `epoch`; `run` then
    /// throws `InBackground` with the epoch unchanged.
    func wasCutShort(_ error: Error, startedAt epoch: UInt64) -> Bool {
        error is InBackground || self.epoch != epoch
    }

    /// Returns false when the app already was in the background.
    @discardableResult
    func enterBackground() -> Bool {
        let cancels: [() -> Void]? = lock.withLock {
            guard !background else { return nil }
            background = true
            currentEpoch &+= 1
            return Array(inFlight.values)
        }
        guard let cancels = cancels else { return false }
        for cancel in cancels { cancel() }
        return true
    }

    /// Returns false when the app was not in the background (`didBecomeActive` after
    /// `willEnterForeground`, or after a system alert): then nothing is cut short.
    @discardableResult
    func enterForeground() -> Bool {
        let woken: ([() -> Void], [CheckedContinuation<Void, Never>])? = lock.withLock {
            guard background else { return nil }
            background = false
            currentEpoch &+= 1
            let waiters = Array(foregroundWaiters.values)
            foregroundWaiters.removeAll()
            return (Array(inFlight.values), waiters)
        }
        guard let (cancels, waiters) = woken else { return false }
        for cancel in cancels { cancel() }
        for waiter in waiters { waiter.resume() }
        return true
    }

    /// Cut short what is in flight (a long poll on the old path, a backoff wait) without a move
    /// to or from the background, e.g. after a network path change. The loops see the new epoch
    /// and probe at once; in the background nothing is in flight and nothing changes.
    func interrupt() {
        let cancels: [() -> Void] = lock.withLock {
            guard !background else { return [] }
            currentEpoch &+= 1
            return Array(inFlight.values)
        }
        for cancel in cancels { cancel() }
    }

    /// Run one tunnel request or wait so a lifecycle change can cancel it. Throws `InBackground`
    /// without running `op` while the app is in the background.
    func run<T: Sendable>(_ op: @escaping @Sendable () async throws -> T) async throws -> T {
        let started: (UInt64, Task<T, Error>)? = lock.withLock {
            guard !background else { return nil }
            nextId &+= 1
            let task = Task { try await op() }
            inFlight[nextId] = { task.cancel() }
            return (nextId, task)
        }
        guard let (id, task) = started else { throw InBackground() }
        defer { lock.withLock { _ = inFlight.removeValue(forKey: id) } }
        return try await withTaskCancellationHandler {
            try await task.value
        } onCancel: {
            task.cancel()
        }
    }

    /// Sleep `ms`, or less when the app moves to the background or returns.
    func sleep(milliseconds ms: Int) async {
        let (ns, overflow) = UInt64(max(0, ms)).multipliedReportingOverflow(by: 1_000_000)
        _ = try? await run { try await Task.sleep(nanoseconds: overflow ? UInt64.max : ns) }
    }

    /// Returns at once in the foreground; in the background, when the app returns or the calling
    /// task is cancelled.
    func waitWhileInBackground() async {
        let id: UInt64? = lock.withLock {
            guard background else { return nil }
            nextId &+= 1
            return nextId
        }
        guard let id = id else { return }
        await withTaskCancellationHandler {
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                let resumeNow: Bool = lock.withLock {
                    if !background || Task.isCancelled { return true }
                    foregroundWaiters[id] = cont
                    return false
                }
                if resumeNow { cont.resume() }
            }
        } onCancel: {
            let waiter = lock.withLock { foregroundWaiters.removeValue(forKey: id) }
            waiter?.resume()
        }
    }
}

/// What a return to the foreground did to the outbound tunnel.
enum XCLoomTunnelForegroundAction: String, Sendable {
    /// The poll loop was parked in the background and now probes the relay at once.
    case resumed
    /// The app was not in the background; the running loop was left alone.
    case alreadyActive
    /// The tunnel had failed for a transient reason (relay unreachable) and was restarted.
    case restarted
    /// The tunnel had failed for good (the relay refused the room); it stays failed.
    case permanentFailure
    /// No tunnel is configured.
    case noTunnel
}
