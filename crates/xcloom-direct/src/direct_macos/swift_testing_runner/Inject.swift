import Darwin
import Foundation
import Testing

private final class _XCLoomInjectGate: @unchecked Sendable {
    static let shared = _XCLoomInjectGate()
    private let lock = NSLock()
    private var launched = false
    private var observer: NSObjectProtocol?
    private var fallbackWorkItem: DispatchWorkItem?

    func install(observer: NSObjectProtocol?, fallbackWorkItem: DispatchWorkItem?) -> Bool {
        lock.lock()
        let alreadyLaunched = launched
        if !alreadyLaunched {
            self.observer = observer
            self.fallbackWorkItem = fallbackWorkItem
        }
        lock.unlock()
        if alreadyLaunched {
            fallbackWorkItem?.cancel()
            if let obs = observer {
                NotificationCenter.default.removeObserver(obs)
            }
            return false
        }
        return true
    }

    func claimOnce() -> Bool {
        lock.lock()
        if launched {
            lock.unlock()
            return false
        }
        launched = true
        let obs = observer
        observer = nil
        let work = fallbackWorkItem
        fallbackWorkItem = nil
        lock.unlock()

        work?.cancel()
        if let obs {
            NotificationCenter.default.removeObserver(obs)
        }
        return true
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

private func _xcloomRunHostedSwiftTestingOnce() {
    guard _XCLoomInjectGate.shared.claimOnce() else { return }
    Task.detached {
        if let raw = getenv("XCLOOM_TEST_BUNDLE_PATH") {
            let bundlePath = String(cString: raw)
            if !bundlePath.isEmpty && dlopen(bundlePath, RTLD_NOW | RTLD_GLOBAL) == nil {
                let err = dlerror().map { String(cString: $0) } ?? "unknown error"
                fputs("xcloom-swift-testing-inject: dlopen(\(bundlePath)) failed: \(err)\n", stderr)
                fflush(stderr)
                exit(2)
            }
        }
        var args = Testing.__CommandLineArguments_v0()
        args.verbose = true
        if let rawFilters = getenv("XCLOOM_ST_FILTERS") {
            let text = String(cString: rawFilters)
            if let data = text.data(using: .utf8),
               let parsed = try? JSONDecoder().decode([String].self, from: data),
               !parsed.isEmpty {
                args.filter = parsed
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
        exit(code)
    }
}

@_cdecl("xcloom_swift_testing_inject_init")
public func xcloom_swift_testing_inject_init() {
    #if os(iOS) || os(tvOS) || os(visionOS)
    let launchNotification = NSNotification.Name("UIApplicationDidFinishLaunchingNotification")
    let hasAppFramework = NSClassFromString("UIApplication") != nil
    #else
    let launchNotification = NSNotification.Name("NSApplicationDidFinishLaunchingNotification")
    let hasAppFramework = NSClassFromString("NSApplication") != nil
    #endif

    let observer = NotificationCenter.default.addObserver(
        forName: launchNotification,
        object: nil,
        queue: .main
    ) { _ in
        _xcloomRunHostedSwiftTestingOnce()
    }
    let fallbackDelayMs = _xcloomFallbackDelayMilliseconds(hasAppFramework: hasAppFramework)
    let fallbackWorkItem = DispatchWorkItem {
        _xcloomRunHostedSwiftTestingOnce()
    }
    if _XCLoomInjectGate.shared.install(observer: observer, fallbackWorkItem: fallbackWorkItem) {
        DispatchQueue.main.asyncAfter(
            deadline: .now() + .milliseconds(fallbackDelayMs),
            execute: fallbackWorkItem
        )
    }
}
