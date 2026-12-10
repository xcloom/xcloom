import Darwin
import Foundation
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
        if let useEnv = getenv("XCLOOM_ST_USE_ENV_ARGS"), String(cString: useEnv) == "1" {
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
                        fputs("xcloom-swift-testing-runner: invalid JSON in XCLOOM_ST_FILTERS: \(error)\n", stderr)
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
                        fputs("xcloom-swift-testing-runner: invalid JSON in XCLOOM_ST_SKIPS: \(error)\n", stderr)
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
            exit(code)
        }
        // Default mode: arguments (`--filter`, `--skip`, `--event-stream-output-path`, ...) come from argv.
        let code: Int32 = await Testing.__swiftPMEntryPoint(passing: nil)
        exit(code)
    }
}
