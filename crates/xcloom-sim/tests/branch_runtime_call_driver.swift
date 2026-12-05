// Drives `XCLoomBranchRuntimeCall` (compiled from the real agent source) against stand-in C
// entry points of the branch runtime and prints one JSON object. Built three times:
// `-D WITH_SWITCH_TO` (current runtime), `-D WITH_LEGACY_ONLY` (older runtime), and neither.
import Foundation

nonisolated(unsafe) var calls: [String] = []
nonisolated(unsafe) var lastError = "boom"

#if WITH_SWITCH_TO
@_cdecl("xcloom_branch_switch_to")
public func fakeSwitchTo(_ branch: UnsafePointer<CChar>?, _ dylib: UnsafePointer<CChar>?, _ api: UnsafePointer<CChar>?) -> Int32 {
    let b = branch.map { String(cString: $0) } ?? "<nil>"
    calls.append("switch_to:\(b):\(dylib.map { String(cString: $0) } ?? "<nil>")")
    return b == "bad" ? -1 : 0
}
#endif

#if WITH_SWITCH_TO || WITH_LEGACY_ONLY
@_cdecl("xcloom_branch_switch")
public func fakeSwitch(_ dylib: UnsafePointer<CChar>?, _ sandbox: UnsafePointer<CChar>?, _ api: UnsafePointer<CChar>?) -> Int32 {
    calls.append("switch:\(dylib.map { String(cString: $0) } ?? "<nil>")")
    return 0
}

@_cdecl("xcloom_branch_last_error")
public func fakeLastError() -> UnsafePointer<CChar>? {
    UnsafePointer(strdup(lastError))
}
#endif

@main
struct Driver {
    static func main() {
        let available = XCLoomBranchRuntimeCall.isAvailable
        let ok = XCLoomBranchRuntimeCall.switchTo(branchId: "checkout-pill", dylibPath: "/tmp/p.dylib", sandboxDir: nil, apiBaseUrl: nil)
        let back = XCLoomBranchRuntimeCall.switchTo(branchId: "baseline", dylibPath: nil, sandboxDir: nil, apiBaseUrl: nil)
        let bad = XCLoomBranchRuntimeCall.switchTo(branchId: "bad", dylibPath: "/tmp/b.dylib", sandboxDir: nil, apiBaseUrl: nil)
        let out: [String: Any] = [
            "available": available,
            "ok_error": ok ?? NSNull(),
            "baseline_error": back ?? NSNull(),
            "bad_error": bad ?? NSNull(),
            "calls": calls,
        ]
        let data = try! JSONSerialization.data(withJSONObject: out, options: [.sortedKeys])
        print(String(decoding: data, as: UTF8.self))
    }
}
