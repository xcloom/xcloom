import Darwin
import Foundation
import XCTest

@_silgen_name("xcloom_call_xctest_main")
private func xcloom_call_xctest_main(_ config: UnsafeMutableRawPointer?) -> Never

private final class _XCLoomXCTestInjectGate: @unchecked Sendable {
    static let shared = _XCLoomXCTestInjectGate()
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

private func _xcloomSanitizeXCTestInsertLibraries() {
    guard let raw = getenv("DYLD_INSERT_LIBRARIES") else { return }
    let kept = String(cString: raw)
        .split(separator: ":")
        .map(String.init)
        .filter { !$0.contains("libxcloom-xctest-inject-") }
    if kept.isEmpty {
        unsetenv("DYLD_INSERT_LIBRARIES")
    } else {
        setenv("DYLD_INSERT_LIBRARIES", kept.joined(separator: ":"), 1)
    }
}

private func _xcloomWriteXCTestStatus(
    passed: Int,
    failed: Int,
    skipped: Int,
    exitCode: Int32,
    loadError: String?
) {
    guard let rawPath = getenv("XCLOOM_HOSTED_TEST_STATUS_PATH") else { return }
    let path = String(cString: rawPath)
    guard !path.isEmpty else { return }
    var dict: [String: Any] = [
        "runner": "xctest",
        "completed": true,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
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
    fflush(stdout)
    fflush(stderr)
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

private final class _XCLoomHostedXCTestObserver: NSObject, XCTestObservation, @unchecked Sendable {
    static let shared = _XCLoomHostedXCTestObserver()
    private let lock = NSLock()
    private var targetBundleURL: URL? = nil
    private var passed = 0
    private var failed = 0
    private var skipped = 0
    private var suiteFailed = 0
    private var anySuiteFailed = false

    func setTargetBundle(_ bundle: Bundle) {
        lock.lock()
        targetBundleURL = bundle.bundleURL.standardizedFileURL.resolvingSymlinksInPath()
        passed = 0
        failed = 0
        skipped = 0
        suiteFailed = 0
        anySuiteFailed = false
        lock.unlock()
    }

    func testCaseDidFinish(_ testCase: XCTestCase) {
        guard let run = testCase.testRun else { return }
        lock.lock()
        if run.hasBeenSkipped {
            skipped += 1
        } else if run.hasSucceeded {
            passed += 1
        } else {
            failed += 1
        }
        lock.unlock()
    }

    func testSuiteDidFinish(_ testSuite: XCTestSuite) {
        guard let run = testSuite.testRun as? XCTestSuiteRun else { return }
        let total = Int(run.failureCount + run.unexpectedExceptionCount)
        let children = run.testRuns.reduce(0) {
            $0 + Int($1.failureCount + $1.unexpectedExceptionCount)
        }
        let direct = max(0, total - children)
        let suiteDidFail = !run.hasSucceeded
        lock.lock()
        suiteFailed += direct
        if suiteDidFail {
            anySuiteFailed = true
        }
        lock.unlock()
    }

    func testBundleDidFinish(_ testBundle: Bundle) {
        lock.lock()
        let expected = targetBundleURL
        let p = passed
        let f = failed
        let sf = suiteFailed
        let anyFailed = anySuiteFailed
        let s = skipped
        lock.unlock()

        if let expected {
            let actual = testBundle.bundleURL.standardizedFileURL.resolvingSymlinksInPath()
            if actual != expected {
                return
            }
        }
        let totalFailed = max(f + sf, anyFailed ? 1 : 0)
        _xcloomWriteXCTestStatus(
            passed: p,
            failed: totalFailed,
            skipped: s,
            exitCode: totalFailed > 0 ? 1 : 0,
            loadError: nil
        )
    }
}

private func _xcloomFailClosedXCTest(_ msg: String) -> Never {
    fputs("\(msg)\n", stderr)
    fflush(stderr)
    _xcloomWriteXCTestStatus(passed: 0, failed: 0, skipped: 0, exitCode: 2, loadError: msg)
    exit(2)
}

private func _xcloomRunHostedXCTestOnce() {
    guard _XCLoomXCTestInjectGate.shared.claimOnce() else { return }
    // A launch fallback runs on the main dispatch queue. XCTest spins the
    // run loop while waiting for callbacks that need that same queue.
    RunLoop.main.perform { _xcloomRunHostedXCTest() }
}

private func _xcloomRunHostedXCTest() {
    let cfgPathRaw = getenv("XCTestConfigurationFilePath").map { String(cString: $0) } ?? ""
    let hasExplicitConfigPath = !cfgPathRaw.isEmpty

    var loadedConfig: NSObject? = nil
    if let loaderCls = NSClassFromString("XCTestConfigurationLoader") as? NSObject.Type {
        let loader = loaderCls.init()
        let sel = NSSelectorFromString("loadTestConfiguration")
        if loader.responds(to: sel),
           let unmanaged = loader.perform(sel),
           let cfg = unmanaged.takeUnretainedValue() as? NSObject {
            loadedConfig = cfg
        }
    }
    if hasExplicitConfigPath && loadedConfig == nil {
        _xcloomFailClosedXCTest(
            "xcloom-xctest-inject: failed to load XCTestConfiguration from \(cfgPathRaw)"
        )
    }

    var bundleURL: URL? = nil
    if let cfg = loadedConfig {
        let urlSel = NSSelectorFromString("testBundleURL")
        if cfg.responds(to: urlSel),
           let unmanaged = cfg.perform(urlSel),
           let url = unmanaged.takeUnretainedValue() as? URL {
            bundleURL = url
        }
        if hasExplicitConfigPath && bundleURL == nil {
            _xcloomFailClosedXCTest(
                "xcloom-xctest-inject: loaded XCTestConfiguration from \(cfgPathRaw) has no testBundleURL"
            )
        }
    }
    if !hasExplicitConfigPath, bundleURL == nil, let raw = getenv("XCTestBundlePath") {
        let path = String(cString: raw)
        if !path.isEmpty {
            bundleURL = URL(fileURLWithPath: path)
        }
    }
    guard let url = bundleURL else {
        _xcloomFailClosedXCTest(
            "xcloom-xctest-inject: no testBundleURL in XCTestConfiguration or XCTestBundlePath"
        )
    }
    guard let bundle = Bundle(url: url) else {
        _xcloomFailClosedXCTest(
            "xcloom-xctest-inject: unable to initialize test bundle from \(url.path)"
        )
    }
    do {
        try bundle.loadAndReturnError()
    } catch {
        _xcloomFailClosedXCTest(
            "xcloom-xctest-inject: failed to load test bundle \(url.path): \(error)"
        )
    }

    _XCLoomHostedXCTestObserver.shared.setTargetBundle(bundle)
    XCTestObservationCenter.shared.addTestObserver(_XCLoomHostedXCTestObserver.shared)
    let cfgPtr = loadedConfig.map { Unmanaged.passUnretained($0).toOpaque() }
    xcloom_call_xctest_main(cfgPtr)
}

@_cdecl("xcloom_xctest_inject_init")
public func xcloom_xctest_inject_init() {
    _xcloomSanitizeXCTestInsertLibraries()
    #if os(iOS) || os(tvOS) || os(visionOS)
    let launchNotification = NSNotification.Name("UIApplicationDidFinishLaunchingNotification")
    let activeNotification = NSNotification.Name("UIApplicationDidBecomeActiveNotification")
    let hasAppFramework = NSClassFromString("UIApplication") != nil
    let activeObserver = NotificationCenter.default.addObserver(
        forName: activeNotification,
        object: nil,
        queue: .main
    ) { _ in
        _xcloomRunHostedXCTestOnce()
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
        // Wait briefly for SpringBoard to deliver UIApplicationDidBecomeActiveNotification so
        // foreground scenes and keyWindow reach .foregroundActive; fall back if headless.
        _XCLoomXCTestInjectGate.shared.rescheduleFallback(delayMs: postLaunchFallbackMs) {
            _xcloomRunHostedXCTestOnce()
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
        _xcloomRunHostedXCTestOnce()
    }
    let observers: [NSObjectProtocol] = [observer]
    #endif

    let fallbackDelayMs = _xcloomFallbackDelayMilliseconds(hasAppFramework: hasAppFramework)
    let fallbackWorkItem = DispatchWorkItem {
        _xcloomRunHostedXCTestOnce()
    }
    if _XCLoomXCTestInjectGate.shared.install(observers: observers, fallbackWorkItem: fallbackWorkItem) {
        DispatchQueue.main.asyncAfter(
            deadline: .now() + .milliseconds(fallbackDelayMs),
            execute: fallbackWorkItem
        )
    }
}
