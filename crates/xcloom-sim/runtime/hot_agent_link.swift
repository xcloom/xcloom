// MARK: - Relay link: round-trip estimate, leased URL sessions, network path changes
//
// Concatenated after hot_agent_tunnel_lifecycle.swift inside `#if DEBUG`. On a phone the relay
// link moves between Wi-Fi and cellular, and carrier NATs drop idle connections without telling
// either side. The types here let the tunnel client notice a dead link in a few round trips
// instead of a fixed timeout, open fresh connections after a path change or a return to the
// foreground, and retry once when a reused connection turns out to be gone. Apple frameworks
// only (Foundation and Network). Everything but `XCLoomNetworkPathWatcher` is a pure value or a
// small locked object the macOS oracle drives directly.

/// What the client has measured of its round trip to the relay (RFC 6298: SRTT, RTTVAR, RTO with
/// alpha 1/8, beta 1/4, K 4) and the timeouts that follow from it.
///
/// Only requests the relay answers at once are samples: probes (`wait_ms=0`) and ordinary
/// requests, timed from the end of the request to the start of the response. A long poll's
/// answer time is the relay's wait, not the link's, and is never a sample.
struct XCLoomLinkEstimate: Equatable, Sendable {
    /// Lowest RTO. RFC 6298 suggests 1 s for TCP; a probe is one small request on an open
    /// connection, so a little less is enough and still leaves 3 x 0.75 s for a probe.
    static let rtoFloor: Double = 0.75
    /// Highest RTO after doubling (RFC 6298 allows a ceiling of 60 s or more).
    static let rtoCeiling: Double = 60
    /// A probe never waits longer than this, however slow the link measured.
    static let probeCeiling: Double = 6.0
    /// A probe's wait before any sample.
    static let initialProbe: Double = 5.0
    /// Most a long poll may stay silent beyond the wait it asked the relay for.
    static let longPollHeadroomCap: Double = 10.0

    private(set) var srtt: Double?
    private(set) var rttvar: Double = 0
    /// Timeouts since the last sample; each doubles the RTO (Karn, RFC 6298 section 5.5).
    private(set) var backoffs: Int = 0

    /// RTO in seconds, nil before the first sample.
    var rto: Double? {
        guard let srtt else { return nil }
        let base = max(Self.rtoFloor, srtt + 4 * rttvar)
        return min(Self.rtoCeiling, base * Double(1 << min(backoffs, 16)))
    }

    /// How long a probe may hear nothing before its connection counts as dead: three RTOs, so a
    /// link that loses one packet still has time for the transport to send it again twice.
    var probeTimeout: Double {
        guard let rto else {
            return min(Self.probeCeiling, Self.initialProbe * Double(1 << min(backoffs, 4)))
        }
        return min(Self.probeCeiling, 3 * rto)
    }

    /// A long poll's idle timeout: the wait it asked for plus room for the round trip.
    func longPollTimeout(waitSeconds: Double) -> Double {
        let headroom = rto.map { min(Self.longPollHeadroomCap, 3 * $0) } ?? Self.longPollHeadroomCap
        return waitSeconds + headroom
    }

    /// An answer began `seconds` after its request went out.
    mutating func answered(after seconds: Double) {
        guard seconds.isFinite, seconds >= 0 else { return }
        if let srtt {
            rttvar = 0.75 * rttvar + 0.25 * abs(srtt - seconds)
            self.srtt = 0.875 * srtt + 0.125 * seconds
        } else {
            srtt = seconds
            rttvar = seconds / 2
        }
        backoffs = 0
    }

    /// A request timed out without an answer: the next waits twice as long until a sample.
    mutating func heardNothing() {
        backoffs = min(backoffs + 1, 16)
    }

    /// The network path changed: what was measured belongs to the old path.
    mutating func pathChanged() {
        self = XCLoomLinkEstimate()
    }
}

/// What a relay request is, for its timeout and whether its round trip is a sample.
enum XCLoomRelayRequestKind: Equatable, Sendable {
    /// `device-poll` with `wait_ms=0`: the relay answers at once.
    case probe
    /// `device-poll` that asks the relay to hold the request up to `waitMs`.
    case longPoll(waitMs: UInt64)
    /// Any other request (pairing, pushes, chunks): keeps the session's timeout.
    case ordinary

    static func poll(waitMs: UInt64) -> XCLoomRelayRequestKind {
        waitMs == 0 ? .probe : .longPoll(waitMs: waitMs)
    }

    var feedsLinkEstimate: Bool {
        if case .longPoll = self { return false }
        return true
    }

    /// Per-request idle timeout, or nil to keep the session's.
    func timeout(with estimate: XCLoomLinkEstimate) -> TimeInterval? {
        switch self {
        case .probe: return estimate.probeTimeout
        case .longPoll(let waitMs): return estimate.longPollTimeout(waitSeconds: Double(waitMs) / 1000)
        case .ordinary: return nil
        }
    }
}

enum XCLoomRelayRequest {
    /// Ask URLSession to try HTTP/3 (QUIC) at once for an https relay rather than wait for an
    /// Alt-Svc answer first; it falls back to HTTP/2 when QUIC is blocked. Plain http (loopback
    /// test relays) has no HTTP/3.
    static func preferHTTP3(_ request: inout URLRequest) {
        guard request.url?.scheme?.lowercased() == "https" else { return }
        if #available(iOS 14.5, macOS 11.3, tvOS 14.5, watchOS 7.4, visionOS 1.0, *) {
            request.assumesHTTP3Capable = true
        }
    }

    /// Round trip of one finished request from its metrics: end of the request to the start of
    /// the response, so an upload's own time is not counted.
    static func roundTrip(_ metrics: URLSessionTaskMetrics) -> Double? {
        guard let t = metrics.transactionMetrics.last,
              let sent = t.requestEndDate ?? t.requestStartDate,
              let answered = t.responseStartDate else {
            return nil
        }
        let seconds = answered.timeIntervalSince(sent)
        return seconds >= 0 ? seconds : nil
    }
}

/// What a session pool needs from a session; `URLSession` in the client, a recorder in tests.
protocol XCLoomPooledSession: AnyObject {
    func finishTasksAndInvalidate()
    func invalidateAndCancel()
    func cancelAllTasks()
}

extension URLSession: XCLoomPooledSession {
    func cancelAllTasks() {
        getAllTasks { tasks in
            for task in tasks { task.cancel() }
        }
    }
}

struct XCLoomSessionLease<Session: AnyObject> {
    let session: Session
    let generation: UInt64
    /// Whether this session answered a request before the lease: its connections may be reused
    /// ones that a NAT or the relay dropped meanwhile.
    let answeredBefore: Bool
}

/// The client's URL sessions. Requests lease the current session for their whole run;
/// `renew` makes later leases use a new session (new connections). A retired session is
/// invalidated only when its last lease comes back: invalidating a session while a task is
/// still being created on it raises an Objective-C exception that Swift cannot catch.
final class XCLoomSessionPool<Session: XCLoomPooledSession>: @unchecked Sendable {
    private struct Entry {
        let session: Session
        var leases = 0
        var answered = false
        var retired = false
    }

    private let lock = NSLock()
    private let make: () -> Session
    private var current: UInt64 = 0
    private var entries: [UInt64: Entry] = [:]
    private var closed = false
    private var reasons: [String] = []

    init(make: @escaping () -> Session) {
        self.make = make
    }

    var generation: UInt64 { lock.withLock { current } }
    var isClosed: Bool { lock.withLock { closed } }
    /// Why the pool was renewed, oldest first (last 32).
    var renewals: [String] { lock.withLock { reasons } }

    /// The current session (made on first use), or nil once the pool is closed.
    func lease() -> XCLoomSessionLease<Session>? {
        lock.withLock {
            guard !closed else { return nil }
            var entry = entries[current] ?? Entry(session: make())
            entry.leases += 1
            entries[current] = entry
            return XCLoomSessionLease(session: entry.session, generation: current, answeredBefore: entry.answered)
        }
    }

    /// The session of `generation` answered a request.
    func markAnswered(_ generation: UInt64) {
        lock.withLock { entries[generation]?.answered = true }
    }

    func release(_ generation: UInt64) {
        let done: (Session, Bool)? = lock.withLock {
            guard var entry = entries[generation] else { return nil }
            entry.leases -= 1
            guard entry.leases <= 0, entry.retired else {
                entries[generation] = entry
                return nil
            }
            entries.removeValue(forKey: generation)
            return (entry.session, closed)
        }
        finish(done)
    }

    /// Later leases get a new session. With `ifGeneration`, only when that is still the current
    /// generation, so requests that failed together renew once. Returns whether it renewed.
    @discardableResult
    func renew(_ reason: String, ifGeneration expected: UInt64? = nil) -> Bool {
        let done: (Session, Bool)?? = lock.withLock {
            guard !closed else { return nil }
            if let expected, expected != current { return nil }
            var retiredIdle: (Session, Bool)?
            if var entry = entries[current] {
                entry.retired = true
                if entry.leases == 0 {
                    entries.removeValue(forKey: current)
                    retiredIdle = (entry.session, false)
                } else {
                    entries[current] = entry
                }
            }
            current &+= 1
            reasons.append(reason)
            if reasons.count > 32 { reasons.removeFirst(reasons.count - 32) }
            return .some(retiredIdle)
        }
        guard let done else { return false }
        finish(done)
        return true
    }

    /// No more leases. Idle sessions are cancelled now; leased ones get their tasks cancelled
    /// and are invalidated when their last lease comes back.
    func close() {
        let (idle, busy): ([Session], [Session]) = lock.withLock {
            guard !closed else { return ([], []) }
            closed = true
            var idle: [Session] = []
            var busy: [Session] = []
            for (gen, var entry) in entries {
                entry.retired = true
                if entry.leases == 0 {
                    entries.removeValue(forKey: gen)
                    idle.append(entry.session)
                } else {
                    entries[gen] = entry
                    busy.append(entry.session)
                }
            }
            return (idle, busy)
        }
        for session in idle { session.invalidateAndCancel() }
        for session in busy { session.cancelAllTasks() }
    }

    private func finish(_ done: (Session, Bool)?) {
        guard let (session, cancel) = done else { return }
        if cancel {
            session.invalidateAndCancel()
        } else {
            session.finishTasksAndInvalidate()
        }
    }
}

/// One inline retry when a connection that had answered before was lost (`NSURLErrorNetwork
/// ConnectionLost`, -1005): a carrier NAT or the relay closed an idle connection and the request
/// went out on it before anyone noticed. The retry goes on a renewed session at once, without
/// backoff, and never more than once per request.
enum XCLoomInlineRetry {
    static func shouldRetry(_ error: Error, answeredBefore: Bool, attempt: Int) -> Bool {
        guard attempt == 0, answeredBefore else { return false }
        return (error as? URLError)?.code == .networkConnectionLost
    }

    /// Run `once` (attempt 0, then at most attempt 1). `once` returns its result and whether its
    /// session had answered before.
    static func run<T>(
        _ once: (_ attempt: Int) async -> (result: Result<T, Error>, answeredBefore: Bool)
    ) async throws -> T {
        var attempt = 0
        while true {
            let (result, answeredBefore) = await once(attempt)
            switch result {
            case .success(let value):
                return value
            case .failure(let error):
                guard shouldRetry(error, answeredBefore: answeredBefore, attempt: attempt) else {
                    throw error
                }
                attempt += 1
            }
        }
    }
}

/// The parts of a network path that decide whether connections must be renewed.
struct XCLoomPathSnapshot: Equatable, Sendable {
    var satisfied: Bool
    /// `<kind>:<name>` of each available interface, e.g. `wifi:en0`, `cellular:pdp_ip0`.
    var interfaces: [String]
}

/// Decides which path updates are changes. The monitor's first callback only describes the
/// path the tunnel started on; afterwards a new set of interfaces, or a path that comes back
/// after being unsatisfied, is a change.
struct XCLoomPathTracker: Equatable, Sendable {
    private(set) var last: XCLoomPathSnapshot?

    mutating func observe(_ next: XCLoomPathSnapshot) -> Bool {
        defer { last = next }
        guard let previous = last, next.satisfied else { return false }
        if !previous.satisfied { return true }
        return Set(previous.interfaces) != Set(next.interfaces)
    }
}

#if canImport(Network)
/// `NWPathMonitor` on its own utility queue for as long as a tunnel runs.
final class XCLoomNetworkPathWatcher: @unchecked Sendable {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "dev.xcloom.tunnel.path", qos: .utility)

    func start(_ changed: @escaping @Sendable (XCLoomPathSnapshot) -> Void) {
        monitor.pathUpdateHandler = { path in
            changed(Self.snapshot(path))
        }
        monitor.start(queue: queue)
    }

    func cancel() {
        monitor.cancel()
    }

    deinit {
        monitor.cancel()
    }

    static func snapshot(_ path: NWPath) -> XCLoomPathSnapshot {
        let names = path.availableInterfaces.map { interface -> String in
            let kind: String
            switch interface.type {
            case .wifi: kind = "wifi"
            case .cellular: kind = "cellular"
            case .wiredEthernet: kind = "wired"
            case .loopback: kind = "loopback"
            default: kind = "other"
            }
            return "\(kind):\(interface.name)"
        }
        return XCLoomPathSnapshot(satisfied: path.status == .satisfied, interfaces: names.sorted())
    }
}
#endif
