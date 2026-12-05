import Darwin
import Testing

@main
struct XCLoomSwiftTestingRunner {
    static func main() async {
        if let raw = getenv("XCLOOM_TEST_BUNDLE_PATH") {
            let bundlePath = String(cString: raw)
            if !bundlePath.isEmpty && dlopen(bundlePath, RTLD_NOW | RTLD_GLOBAL) == nil {
                let err = dlerror().map { String(cString: $0) } ?? "unknown error"
                fputs("xcloom-swift-testing-runner: dlopen(\(bundlePath)) failed: \(err)\n", stderr)
                exit(2)
            }
        }
        // Arguments (`--filter`, `--event-stream-output-path`, ...) come from the command line.
        let code: Int32 = await Testing.__swiftPMEntryPoint(passing: nil)
        exit(code)
    }
}
