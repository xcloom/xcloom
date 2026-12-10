import Darwin
import Foundation
import Testing

private final class _XCLoomInjectGate: @unchecked Sendable {
    static let shared = _XCLoomInjectGate()
    private let lock = NSLock()
    private var launched = false
    private var observers: [NSObjectProtocol] = []
    private var fallbackWorkItem: DispatchWorkItem?

    func install(observers: [NSObjectProtocol], fallbackWorkItem: DispatchWorkItem?) -> Bool {
        lock.lock()
        let alreadyLaunched = launched
        if !alreadyLaunched {
            self.observers = observers
            self.fallbackWorkItem = fallbackWorkItem
        }
        lock.unlock()
        if alreadyLaunched {
            fallbackWorkItem?.cancel()
            for obs in observers {
                NotificationCenter.default.removeObserver(obs)
            }
            return false
        }
        return true
    }

    func rescheduleFallback(delayMs: Int, block: @escaping () -> Void) {
        lock.lock()
        if launched {
            lock.unlock()
            return
        }
        let prev = fallbackWorkItem
        let next = DispatchWorkItem(block: block)
        fallbackWorkItem = next
        lock.unlock()
        prev?.cancel()
        DispatchQueue.main.asyncAfter(
            deadline: .now() + .milliseconds(delayMs),
            execute: next
        )
    }

    func claimOnce() -> Bool {
        lock.lock()
        if launched {
            lock.unlock()
            return false
        }
        launched = true
        let obsList = observers
        observers.removeAll()
        let work = fallbackWorkItem
        fallbackWorkItem = nil
        lock.unlock()

        work?.cancel()
        for obs in obsList {
            NotificationCenter.default.removeObserver(obs)
        }
        return true
    }
}

private func _xcloomSanitizeInsertLibraries() {
    guard let raw = getenv("DYLD_INSERT_LIBRARIES") else { return }
    let kept = String(cString: raw)
        .split(separator: ":")
        .map(String.init)
        .filter { !$0.contains("libxcloom-st-inject-") }
    if kept.isEmpty {
        unsetenv("DYLD_INSERT_LIBRARIES")
    } else {
        setenv("DYLD_INSERT_LIBRARIES", kept.joined(separator: ":"), 1)
    }
}

private func _xcloomFallbackDelayMilliseconds(hasAppFramework: Bool) -> Int {
    if let raw = getenv("XCLOOM_ST_LAUNCH_FALLBACK_MS") {
        let text = String(cString: raw).trimmingCharacters(in: .whitespacesAndNewlines)
        if let parsed = Int(text), parsed > 0 {
            return min(max(parsed, 50), 60_000)
        }
    }
    return hasAppFramework ? 5_000 : 350
}

private func _xcloomWriteSwiftTestingStatus(exitCode: Int32, loadError: String?) {
    guard let rawPath = getenv("XCLOOM_HOSTED_TEST_STATUS_PATH") else { return }
    let path = String(cString: rawPath)
    guard !path.isEmpty else { return }
    var dict: [String: Any] = [
        "runner": "swift-testing",
        "completed": true,
        "exit_code": Int(exitCode),
    ]
    if let loadError {
        dict["load_error"] = loadError
    }
    if let data = try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys]) {
        let tmp = path + ".tmp"
        if (try? data.write(to: URL(fileURLWithPath: tmp), options: [])) != nil {
            rename(tmp, path)
        }
    }
}

private func _xcloomRunHostedSwiftTestingOnce() {
    guard _XCLoomInjectGate.shared.claimOnce() else { return }
    Task.detached {
        if let raw = getenv("XCLOOM_TEST_BUNDLE_PATH") {
            let bundlePath = String(cString: raw)
            if !bundlePath.isEmpty && dlopen(bundlePath, RTLD_NOW | RTLD_GLOBAL) == nil {
                let err = dlerror().map { String(cString: $0) } ?? "unknown error"
                fputs("xcloom-swift-testing-inject: dlopen(\(bundlePath)) failed: \(err)\n", stderr)
                fflush(stderr)
                _xcloomWriteSwiftTestingStatus(exitCode: 2, loadError: err)
                exit(2)
            }
        }
        var args = Testing.__CommandLineArguments_v0()
        args.verbose = true
        if let rawFilters = getenv("XCLOOM_ST_FILTERS") {
            let text = String(cString: rawFilters)
            if !text.isEmpty {
                do {
                    let parsed = try JSONDecoder().decode([String].self, from: Data(text.utf8))
                    if !parsed.isEmpty {
                        args.filter = parsed
                    }
                } catch {
                    let msg = "xcloom-swift-testing-inject: invalid JSON in XCLOOM_ST_FILTERS: \(error)"
                    fputs("\(msg)\n", stderr)
                    fflush(stderr)
                    _xcloomWriteSwiftTestingStatus(exitCode: 2, loadError: msg)
                    exit(2)
                }
            }
        }
        if let rawSkips = getenv("XCLOOM_ST_SKIPS") {
            let text = String(cString: rawSkips)
            if !text.isEmpty {
                do {
                    let parsed = try JSONDecoder().decode([String].self, from: Data(text.utf8))
                    if !parsed.isEmpty {
                        args.skip = parsed
                    }
                } catch {
                    let msg = "xcloom-swift-testing-inject: invalid JSON in XCLOOM_ST_SKIPS: \(error)"
                    fputs("\(msg)\n", stderr)
                    fflush(stderr)
                    _xcloomWriteSwiftTestingStatus(exitCode: 2, loadError: msg)
                    exit(2)
                }
            }
        }
        if let rawStream = getenv("XCLOOM_ST_EVENT_STREAM_PATH") {
            let path = String(cString: rawStream)
            if !path.isEmpty {
                args.eventStreamOutputPath = path
                args.eventStreamSchemaVersion = "0"
            }
        }
        let code: Int32 = await Testing.__swiftPMEntryPoint(passing: args)
        fflush(stdout)
        fflush(stderr)
        _xcloomWriteSwiftTestingStatus(exitCode: code, loadError: nil)
        exit(code)
    }
}

@_cdecl("xcloom_swift_testing_inject_init")
public func xcloom_swift_testing_inject_init() {
    _xcloomSanitizeInsertLibraries()
    #if os(iOS) || os(tvOS) || os(visionOS)
    let launchNotification = NSNotification.Name("UIApplicationDidFinishLaunchingNotification")
    let activeNotification = NSNotification.Name("UIApplicationDidBecomeActiveNotification")
    let hasAppFramework = NSClassFromString("UIApplication") != nil
    let activeObserver = NotificationCenter.default.addObserver(
        forName: activeNotification,
        object: nil,
        queue: .main
    ) { _ in
        _xcloomRunHostedSwiftTestingOnce()
    }
    let postLaunchFallbackMs: Int = {
        if let raw = getenv("XCLOOM_ST_LAUNCH_FALLBACK_MS") {
            let text = String(cString: raw).trimmingCharacters(in: .whitespacesAndNewlines)
            if let parsed = Int(text), parsed > 0 {
                return min(max(parsed, 50), 60_000)
            }
        }
        return 1_500
    }()
    let launchObserver = NotificationCenter.default.addObserver(
        forName: launchNotification,
        object: nil,
        queue: .main
    ) { _ in
        // Normal UIKit apps activate their foreground UIWindowScene shortly after launch; keep a
        // short bounded fallback for headless / background-only hosts that never become active.
        _XCLoomInjectGate.shared.rescheduleFallback(delayMs: postLaunchFallbackMs) {
            _xcloomRunHostedSwiftTestingOnce()
        }
    }
    let observers: [NSObjectProtocol] = [activeObserver, launchObserver]
    #else
    let launchNotification = NSNotification.Name("NSApplicationDidFinishLaunchingNotification")
    let hasAppFramework = NSClassFromString("NSApplication") != nil
    let observer = NotificationCenter.default.addObserver(
        forName: launchNotification,
        object: nil,
        queue: .main
    ) { _ in
        _xcloomRunHostedSwiftTestingOnce()
    }
    let observers: [NSObjectProtocol] = [observer]
    #endif

    let fallbackDelayMs = _xcloomFallbackDelayMilliseconds(hasAppFramework: hasAppFramework)
    let fallbackWorkItem = DispatchWorkItem {
        _xcloomRunHostedSwiftTestingOnce()
    }
    if _XCLoomInjectGate.shared.install(observers: observers, fallbackWorkItem: fallbackWorkItem) {
        DispatchQueue.main.asyncAfter(
            deadline: .now() + .milliseconds(fallbackDelayMs),
            execute: fallbackWorkItem
        )
    }
}
