// Drives the real `XCLoomHotAgent` linked against the real compiled Darwin `branch_runtime.c`
// (`libXCLoomBranchRuntime.dylib`) and real Objective-C patch dylibs.
// Modes (argv[1]):
//   host-uuid       -> prints the binary's Mach-O LC_UUID as JSON
//   ota-cold-launch -> inspects C xcloom_active_branch_id() before & after XCLoomHotAgent.start()
//   p1-4 <hot> <v1> <v2> -> tests baseline-revert-after-hot-patch & same-branch switch_branch
import Foundation

@objc(OracleTarget)
public class OracleTarget: NSObject {
    @objc public dynamic func label() -> String { "baseline-label" }
    @objc public dynamic func extra() -> String { "baseline-extra" }
}

@_silgen_name("xcloom_active_branch_id")
func c_active_branch_id() -> UnsafePointer<CChar>

@_silgen_name("xcloom_active_api_base_url")
func c_active_api_base_url() -> UnsafePointer<CChar>

@main
struct BranchRuntimeLiveDriver {
    static func emit(_ obj: [String: Any]) {
        let data = try! JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data([0x0a]))
    }

    static func envStr(_ key: String) -> String {
        getenv(key).map { String(cString: $0) } ?? ""
    }

    static func main() {
        let args = CommandLine.arguments
        let mode = args.count > 1 ? args[1] : ""
        switch mode {
        case "host-uuid":
            emit(["host_uuid": XCLoomColdLaunchBranchConfig.currentHostMachOUUID() ?? ""])
        case "ota-cold-launch":
            let preBranch = String(cString: c_active_branch_id())
            let preApi = String(cString: c_active_api_base_url())
            let agent = XCLoomHotAgent.shared
            agent.start(port: 0, token: nil)
            emit([
                "pre_start_c_branch": preBranch,
                "pre_start_c_api": preApi,
                "c_active_branch_id": String(cString: c_active_branch_id()),
                "c_active_api_base_url": String(cString: c_active_api_base_url()),
                "swift_branch_id": agent.currentBranchId,
                "env_active_branch_id": XCLoomRuntimeConfigStore.shared.activeBranchId ?? envStr("XCLOOM_ACTIVE_BRANCH_ID"),
                "env_api_base_url": XCLoomRuntimeConfigStore.shared.apiBaseUrl ?? envStr("XCLOOM_API_BASE_URL"),
                "env_backend_url": XCLoomRuntimeConfigStore.shared.branchBackendUrl ?? envStr("XCLOOM_BRANCH_BACKEND_URL"),
            ])
        case "p1-4":
            guard args.count >= 5 else {
                fputs("usage: p1-4 <hot.dylib> <v1.dylib> <v2.dylib>\n", stderr)
                exit(2)
            }
            let hotBytes = try! Data(contentsOf: URL(fileURLWithPath: args[2]))
            let v1Bytes = try! Data(contentsOf: URL(fileURLWithPath: args[3]))
            let v2Bytes = try! Data(contentsOf: URL(fileURLWithPath: args[4]))
            let agent = XCLoomHotAgent.shared
            agent.start(port: 0, token: nil)

            let syntheticPairSecret = String(
                (0..<32).map { i -> Character in
                    Character(UnicodeScalar(97 + ((i * 7 + 3) % 26))!)
                }
            )
            let cfg = XCLoomTunnelPairingConfig(
                relayUrl: "http://127.0.0.1:8787",
                roomId: "rm_p1_4",
                roomToken: "rtk_p1_4",
                pairSecret: syntheticPairSecret,
                hostPubkeyB64: nil
            )
            var seq: UInt64 = 1
            func send(_ payload: Data) -> [String: Any] {
                defer { seq += 1 }
                return agent.processOutboundTunnelPayload(
                    opened: XCLoomOpenedEnvelope(payload: payload, seq: seq, generation: nil),
                    config: cfg
                )
            }
            func sendJson(_ obj: [String: Any]) -> [String: Any] {
                send(try! JSONSerialization.data(withJSONObject: obj))
            }

            let target = OracleTarget()
            let initialLabel = target.label()
            let initialExtra = target.extra()

            // Step 1: Plain hot patch on baseline (stays on baseline, applies via hot_patch).
            let hotAck = send(hotBytes)
            let afterHotLabel = target.label()
            let afterHotBranch = agent.currentBranchId

            // Step 2: Baseline revert after hot patch (same branch "baseline", no dylib).
            let revertAck = sendJson([
                "cmd": "switch_branch",
                "branch_id": "baseline",
            ])
            let afterRevertLabel = target.label()
            let afterRevertCBranch = String(cString: c_active_branch_id())

            // Step 3: Switch to feat-checkout with v1.dylib (overrides label AND extra).
            let v1Ack = sendJson([
                "cmd": "switch_branch",
                "branch_id": "feat-checkout",
                "switch_gear": "in_process_dylib",
                "dylib_base64": v1Bytes.base64EncodedString(),
            ])
            let afterV1Label = target.label()
            let afterV1Extra = target.extra()
            let afterV1CBranch = String(cString: c_active_branch_id())

            // Step 4: Same-branch switch to feat-checkout WITHOUT switch_gear must be refused.
            let refusedAck = sendJson([
                "cmd": "switch_branch",
                "branch_id": "feat-checkout",
                "dylib_base64": v2Bytes.base64EncodedString(),
            ])
            let afterRefusedLabel = target.label()
            let afterRefusedExtra = target.extra()

            // Step 5: Same-branch switch to feat-checkout with v2.dylib (only overrides label;
            // v1's extra() override MUST revert to baseline-extra, and v2 MUST be persisted).
            let v2Ack = sendJson([
                "cmd": "switch_branch",
                "branch_id": "feat-checkout",
                "switch_gear": "in_process_dylib",
                "dylib_base64": v2Bytes.base64EncodedString(),
            ])
            let afterV2Label = target.label()
            let afterV2Extra = target.extra()
            let afterV2CBranch = String(cString: c_active_branch_id())

            emit([
                "initial_label": initialLabel,
                "initial_extra": initialExtra,
                "hot_ack": hotAck,
                "after_hot_label": afterHotLabel,
                "after_hot_branch": afterHotBranch,
                "revert_ack": revertAck,
                "after_revert_label": afterRevertLabel,
                "after_revert_c_branch": afterRevertCBranch,
                "v1_ack": v1Ack,
                "after_v1_label": afterV1Label,
                "after_v1_extra": afterV1Extra,
                "after_v1_c_branch": afterV1CBranch,
                "refused_ack": refusedAck,
                "after_refused_label": afterRefusedLabel,
                "after_refused_extra": afterRefusedExtra,
                "v2_ack": v2Ack,
                "after_v2_label": afterV2Label,
                "after_v2_extra": afterV2Extra,
                "after_v2_c_branch": afterV2CBranch,
            ])
        default:
            fputs("unknown mode: \(mode)\n", stderr)
            exit(2)
        }
    }
}
