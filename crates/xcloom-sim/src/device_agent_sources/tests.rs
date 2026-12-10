use super::*;
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use std::path::PathBuf;
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use std::process::Command;
use tempfile::TempDir;

/// The device-side agents must answer `ok:false` when an action did not run or a tree could
/// not be read, instead of an unconditional success, default coordinates or an empty tree.
#[test]
fn device_agents_report_unperformed_actions_and_missing_trees_as_failures() {
    let runner = XCLOOM_XCTEST_RUNNER_SWIFT;
    for marker in [
        "\"selector_unresolved\"",
        "\"swipe_coordinates_missing\"",
        "\"unsupported_op\"",
        "\"snapshot_failed\"",
        "tap requires numeric x and y",
    ] {
        assert!(runner.contains(marker), "XCTest runner missing `{marker}`");
    }
    for banned in [
        "?? midX",
        "?? startY",
        "fallbackTree",
        "?? 0, y: (body[\"y\"] as? Double) ?? 0",
        "try? activeApp.snapshot()",
    ] {
        assert!(
            !runner.contains(banned),
            "XCTest runner still contains `{banned}`"
        );
    }
    let act_start = runner
        .find("if path == \"/xcloom/act\"")
        .expect("XCTest runner missing /xcloom/act");
    let act_body = &runner[act_start..];
    assert!(
        act_body.contains("if op == \"tree\"")
            && act_body.contains("return (503, [\"ok\": false, \"error\": \"snapshot_failed\""),
        "POST /xcloom/act with op=\"tree\" must return 503 ok:false when snapshot() throws"
    );

    let agent = XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT;
    for marker in [
        "\"action_not_performed\"",
        "\"target_not_text_input\"",
        "\"no_active_window_scene\"",
        "\"uikit_unavailable\"",
    ] {
        assert!(agent.contains(marker), "hot agent missing `{marker}`");
    }
    for banned in [
        "_ = targetView.accessibilityActivate()",
        "targetView.accessibilityValue = val",
        "[\"ok\": true, \"elements\": [], \"children\": []]",
    ] {
        assert!(
            !agent.contains(banned),
            "hot agent still contains `{banned}`"
        );
    }
}

#[test]
fn device_agent_templates_use_active_window_scene_bounds_and_ban_static_uiscreen_main() {
    for (label, src) in [
        (
            "XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT",
            XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT,
        ),
        ("XCLOOM_XCTEST_RUNNER_SWIFT", XCLOOM_XCTEST_RUNNER_SWIFT),
    ] {
        assert!(
            !src.contains("UIScreen.main"),
            "{label} must never rely on static/deprecated UIScreen.main.bounds on iOS 27 iPhone Duo"
        );
        assert!(
            src.contains("connectedScenes"),
            "{label} missing connectedScenes"
        );
        assert!(
            src.contains("UIWindowScene"),
            "{label} missing UIWindowScene"
        );
        assert!(
            src.contains(".foregroundActive"),
            "{label} missing .foregroundActive"
        );
        assert!(src.contains("keyWindow"), "{label} missing keyWindow");
        assert!(
            src.contains("coordinateSpace"),
            "{label} missing coordinateSpace"
        );
        assert!(
            src.contains("horizontalSizeClass"),
            "{label} missing horizontalSizeClass"
        );
        assert!(src.contains("/xcloom/tree"), "{label} missing /xcloom/tree");
        assert!(
            src.contains("/xcloom/screenshot"),
            "{label} missing /xcloom/screenshot"
        );
        assert!(src.contains("/xcloom/act"), "{label} missing /xcloom/act");
    }

    let tmp = TempDir::new().unwrap();
    let exported = export_xctest_runner_project(tmp.path(), "dev.xcloom", "TEAM12345").unwrap();
    let host_plist =
        fs::read_to_string(exported.root_dir.join("XCLoomDeviceRunnerHost/Info.plist")).unwrap();
    assert!(host_plist.contains("UIApplicationSceneManifest"));
    assert!(host_plist.contains("UIApplicationSupportsMultipleScenes"));
    let host_swift = fs::read_to_string(
        exported
            .root_dir
            .join("XCLoomDeviceRunnerHost/HostApp.swift"),
    )
    .unwrap();
    assert!(!host_swift.contains("UIScreen.main"));
    assert!(host_swift.contains("UIWindowSceneDelegate"));
}

/// An oracle run needs the Apple SDK: a missing toolchain fails the test instead of skipping it.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn require_apple_sdk(sdk: &str) {
    assert!(
        Path::new("/usr/bin/xcrun").is_file(),
        "oracle-tests needs /usr/bin/xcrun (Xcode command line tools)"
    );
    let out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", sdk, "--show-sdk-path"])
        .output()
        .unwrap_or_else(|e| panic!("oracle-tests needs `xcrun --sdk {sdk}`: {e}"));
    assert!(
        out.status.success(),
        "oracle-tests needs the {sdk} SDK: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn device_agent_swift_templates_typecheck_cleanly_under_ios_and_macos_sdks_swift6() {
    require_apple_sdk("iphoneos");

    let tmp = TempDir::new().unwrap();
    let exported = export_xctest_runner_project(tmp.path(), "dev.xcloom", "").unwrap();
    let host_swift = exported
        .root_dir
        .join("XCLoomDeviceRunnerHost/HostApp.swift");
    let agent_swift = exported
        .root_dir
        .join("XCLoomDeviceRunnerHost/XCLoomDeviceAppHotAgent.swift");

    // 1. iOS SDK + Swift 6 strict concurrency/async-lock typecheck
    let ios_tc = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphoneos",
            "swiftc",
            "-typecheck",
            "-swift-version",
            "6",
            "-target",
            "arm64-apple-ios17.0",
            "-DDEBUG",
            "-parse-as-library",
        ])
        .arg(&host_swift)
        .arg(&agent_swift)
        .output()
        .expect("invoke xcrun iphoneos swiftc -typecheck");
    assert!(
        ios_tc.status.success(),
        "iphoneos Swift 6 typecheck failed:\nstderr: {}",
        String::from_utf8_lossy(&ios_tc.stderr)
    );

    // 2. macOS SDK + Swift 6 typecheck (matching differential_swift_e2ee compilation path)
    let mac_tc = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-typecheck",
            "-swift-version",
            "6",
            "-DDEBUG",
            "-parse-as-library",
        ])
        .arg(&agent_swift)
        .output()
        .expect("invoke xcrun macosx swiftc -typecheck");
    assert!(
        mac_tc.status.success(),
        "macosx Swift 6 typecheck failed:\nstderr: {}",
        String::from_utf8_lossy(&mac_tc.stderr)
    );

    // 3. iOS XCTest Runner typecheck against Developer/Library/Frameworks/XCTest.framework
    if let Ok(plat_out) = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphoneos", "--show-sdk-platform-path"])
        .output()
    {
        let plat = String::from_utf8_lossy(&plat_out.stdout).trim().to_string();
        let fw_dir = PathBuf::from(&plat).join("Developer/Library/Frameworks");
        let lib_dir = PathBuf::from(&plat).join("Developer/usr/lib");
        if fw_dir.join("XCTest.framework").exists() {
            let runner_tc = Command::new("/usr/bin/xcrun")
                .args([
                    "--sdk",
                    "iphoneos",
                    "swiftc",
                    "-typecheck",
                    "-target",
                    "arm64-apple-ios17.0",
                    "-F",
                    fw_dir.to_str().unwrap(),
                    "-I",
                    lib_dir.to_str().unwrap(),
                    "-parse-as-library",
                ])
                .arg(&exported.runner_swift_path)
                .output()
                .expect("invoke xcrun iphoneos swiftc -typecheck for XCTest runner");
            assert!(
                runner_tc.status.success(),
                "XCTest runner Swift typecheck failed:\nstderr: {}",
                String::from_utf8_lossy(&runner_tc.stderr)
            );
        }
    }
}

/// S4: the agent has a first-class export (local Swift package or single file), entirely inside
/// `#if DEBUG`, exposing the tunnel entry points apps call.
#[test]
fn export_device_hot_agent_writes_debug_only_package_and_file() {
    let td = TempDir::new().unwrap();
    let pkg = export_device_hot_agent(&td.path().join("pkg"), true).unwrap();
    assert_eq!(pkg.format, "spm");
    let manifest = fs::read_to_string(pkg.package_swift.as_ref().unwrap()).unwrap();
    assert!(manifest.starts_with("// swift-tools-version:5.9"));
    assert!(manifest.contains(r#".library(name: "XCLoomHotAgent""#));
    assert!(manifest.contains(r#".define("DEBUG", .when(configuration: .debug))"#));
    assert!(pkg
        .swift_path
        .ends_with("XCLoomHotAgent/Sources/XCLoomHotAgent/XCLoomDeviceAppHotAgent.swift"));
    let src = fs::read_to_string(&pkg.swift_path).unwrap();
    assert!(src.starts_with("#if DEBUG\n"));
    assert!(src.trim_end().ends_with("#endif"));
    for api in [
        "public func start(",
        "public func handlePairingURL(_ url: URL) -> Bool",
        "public var tunnelStatus: XCLoomTunnelStatus",
        "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
    ] {
        assert!(src.contains(api), "exported agent must contain `{api}`");
    }

    let file = export_device_hot_agent(&td.path().join("file"), false).unwrap();
    assert_eq!(file.format, "file");
    assert!(file.package_swift.is_none());
    assert_eq!(fs::read_to_string(&file.swift_path).unwrap(), src);
}

#[test]
fn device_hot_agent_swift_includes_branch_root_hosting_and_task_teardown() {
    for sym in [
        "XCLoomBranchTeardownSummary",
        "XCLoomBranchLifecycleToken",
        "XCLoomBranchTaskRegistry",
        "XCLoomBranchSwitchMetadata",
        "XCLoomBranchRootModel",
        "XCLoomBranchRootContainerView",
        "XCLoomBranchRootHostingController",
        "UIHostingController<XCLoomBranchRootContainerView>",
        "AnyView",
        "beginBranchSwitch",
        "branchNeedsFullOtaNotification",
        "needs_full_ota",
        "/switch_branch",
        "\"switch_branch\"",
    ] {
        assert!(
            XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT.contains(sym),
            "XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT missing `{sym}`"
        );
    }
}

#[test]
fn device_hot_agent_unifies_switch_ordering_chunk_cache_amfi_409_and_edge_handle() {
    let src = XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT;

    // 1. xcloom_branch_switch must execute strictly BEFORE beginBranchSwitch inside stageAndReloadDylib,
    //    serialized by branchSwitchSerialLock, with zero nested RunLoop.current.run(until:) reentrancy.
    let stage_start = src
        .find("private func stageAndReloadDylib(")
        .expect("stageAndReloadDylib must exist");
    let stage_end = src[stage_start..]
        .find("private func handleReloadDylib(")
        .map(|off| stage_start + off)
        .expect("handleReloadDylib must follow stageAndReloadDylib");
    let stage_body = &src[stage_start..stage_end];
    assert!(
        stage_body.contains("branchSwitchSerialLock.lock()"),
        "stageAndReloadDylib must serialize switches with branchSwitchSerialLock"
    );
    assert!(
        !stage_body.contains("RunLoop.current.run("),
        "stageAndReloadDylib must not spin nested RunLoop.current.run(until:)"
    );
    let switch_call_pos = stage_body.find("XCLoomBranchRuntimeCall.switchTo(").expect(
        "stageAndReloadDylib must switch through the branch runtime (XCLoomBranchRuntimeCall)",
    );
    let teardown_pos = stage_body
        .find("XCLoomBranchTaskRegistry.shared.beginBranchSwitch(")
        .expect("stageAndReloadDylib must advance XCLoomBranchTaskRegistry after switch succeeds");
    assert!(
        switch_call_pos < teardown_pos,
        "xcloom_branch_switch must be invoked strictly BEFORE XCLoomBranchTaskRegistry.beginBranchSwitch"
    );

    // 2. XCBR chunk_ids cache reassembly, AMFI/code-signature 409 + pending_ota_state.json + itms-services://,
    //    and .dev pass-through XCLoomDevEdgeHandleWindow features.
    for required in [
        "reassembleSwitchBranchDylib",
        "missing_cached_chunks",
        "requiresFullOtaForDlopenError",
        "file system sandbox blocked mmap()",
        "not valid for use in process",
        "pending_ota_state.json",
        "itms-services://?action=download-manifest&url=",
        "XCLoomDevEdgeHandleWindow",
        "XCLoomDevEdgeHandleController",
        "captureBeforeSwitchSnapshot",
        "beginHoldToCompare",
        "UIApplication.userDidTakeScreenshotNotification",
        "freezeBlackbox",
        "xcloom_repro_scrub_json_utf8",
        "resolveHitContext",
        "AVAudioRecorder",
        "submitVoicePin",
        "agent_session_id",
    ] {
        assert!(
            src.contains(required),
            "XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT missing `{required}`"
        );
    }
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn device_hot_agent_live_swift_oracle_switch_order_chunk_reassembly_ota_state_and_blackbox() {
    require_apple_sdk("iphonesimulator");
    let tmp = TempDir::new().unwrap();
    let agent_swift = tmp.path().join("XCLoomDeviceAppHotAgent.swift");
    write_device_app_hot_agent_swift(&agent_swift).unwrap();

    // Also verify iphonesimulator Swift 6 typecheck covering UIKit + AVFoundation Edge Handle code.
    if let Ok(sim_sdk) = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        && sim_sdk.status.success()
    {
        let sim_tc = Command::new("/usr/bin/xcrun")
            .args([
                "--sdk",
                "iphonesimulator",
                "swiftc",
                "-typecheck",
                "-swift-version",
                "6",
                "-target",
                "arm64-apple-ios17.0-simulator",
                "-DDEBUG",
                "-parse-as-library",
            ])
            .arg(&agent_swift)
            .output()
            .expect("invoke xcrun iphonesimulator swiftc -typecheck");
        assert!(
            sim_tc.status.success(),
            "iphonesimulator Swift 6 typecheck failed:\n{}",
            String::from_utf8_lossy(&sim_tc.stderr)
        );
    }

    let harness_swift = tmp.path().join("HotAgentOracleMain.swift");
    let harness_bin = tmp.path().join("HotAgentOracleMain");
    let harness_src = r##"import Foundation
import CryptoKit

@main
struct HotAgentOracleMain {
    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func main() async {
        // 1. AMFI / code-signature error classification & itms-services URL builder (banning loopback).
        let amfiMatch = XCLoomHotAgent.requiresFullOtaForDlopenError(
            "dlopen(/tmp/patch.dylib): code signature in (/tmp/patch.dylib) not valid for use in process: AMFI"
        )
        let mmapMatch = XCLoomHotAgent.requiresFullOtaForDlopenError(
            "file system sandbox blocked mmap() of '/tmp/patch.dylib'"
        )
        let benignMatch = XCLoomHotAgent.requiresFullOtaForDlopenError("symbol not found: _foo")
        let validItms = XCLoomHotAgent.buildItmsServicesURL(
            manifestUrl: "https://ota.xcloom.example/builds/42/manifest.plist"
        )?.absoluteString ?? ""
        let loopbackRejected = (XCLoomHotAgent.buildItmsServicesURL(
            manifestUrl: "https://127.0.0.1:8443/manifest.plist"
        ) == nil)
        let httpRejected = (XCLoomHotAgent.buildItmsServicesURL(
            manifestUrl: "http://ota.xcloom.example/manifest.plist"
        ) == nil)

        // 2. Pending OTA state persistence + relaunch consume round-trip.
        let pendingUrl = XCLoomPendingOtaState(
            branchId: "feat-checkout-v2",
            routeStack: ["Home", "Cart", "Checkout"],
            apiBaseUrl: "https://pr-42.preview.example",
            sandboxDir: "/tmp/sb-42",
            agentSessionId: "sess-abc-42",
            otaManifestUrl: "https://ota.xcloom.example/builds/42/manifest.plist",
            savedAtUnixMs: 1_790_000_000_000
        ).persist()
        let fileExistedBeforeConsume = FileManager.default.fileExists(atPath: pendingUrl.path)
        let consumed = XCLoomPendingOtaState.consume(from: pendingUrl)
        let fileGoneAfterConsume = !FileManager.default.fileExists(atPath: pendingUrl.path)

        // 3. XCBR verified chunk_ids reassembly from XCLOOM_CHUNK_CACHE_DIR without base64 bloat.
        let chunkDir = URL(fileURLWithPath: ProcessInfo.processInfo.environment["XCLOOM_CHUNK_CACHE_DIR"]!, isDirectory: true)
        try! FileManager.default.createDirectory(at: chunkDir, withIntermediateDirectories: true)
        let partA = Data("XCLOOM_CHUNK_PART_ALPHA_".utf8)
        let partB = Data("XCLOOM_CHUNK_PART_BETA".utf8)
        let cidA = sha256Hex(partA)
        let cidB = sha256Hex(partB)
        try! partA.write(to: chunkDir.appendingPathComponent(cidA))
        try! partB.write(to: chunkDir.appendingPathComponent(cidB))
        var expectedCombined = Data()
        expectedCombined.append(partA)
        expectedCombined.append(partB)
        let combinedSha = sha256Hex(expectedCombined)

        let metaOk = XCLoomBranchSwitchMetadata.from(payloadJson: [
            "branch_id": "feat-chunked",
            "chunk_ids": [cidA, cidB],
            "dylib_sha256": combinedSha
        ])
        let reassembledOk: Bool = {
            if case .success(let bytes) = XCLoomHotAgent.shared.reassembleSwitchBranchDylib(
                switchMetadata: metaOk,
                jsonBody: ["chunk_ids": [cidA, cidB], "dylib_sha256": combinedSha]
            ) {
                return bytes == expectedCombined
            }
            return false
        }()

        let missingCid = String(repeating: "f", count: 64)
        let metaMissing = XCLoomBranchSwitchMetadata.from(payloadJson: [
            "branch_id": "feat-missing",
            "chunk_ids": [cidA, missingCid]
        ])
        let missingStatus: Int = {
            if case .failure(let err) = XCLoomHotAgent.shared.reassembleSwitchBranchDylib(
                switchMetadata: metaMissing,
                jsonBody: ["chunk_ids": [cidA, missingCid]]
            ) {
                return err.status
            }
            return 200
        }()

        // 4. Source-tag parsing & 15s Flight Recorder freeze + local secret scrubbing + offline outbox.
        let parsedTag = XCLoomResolvedSourceTag.parse(
            fromIdentifier: "xcloom.src:Sources/Checkout/PayButton.swift:88:PayButton"
        )
        let recorder = XCLoomDeviceFlightRecorder.shared
        recorder.resetForTesting()
        let anchorMs: Int64 = 1_800_000_020_000
        recorder.recordBreadcrumb(kind: "tap", target: "ExpiredBtn", timestampUnixMs: anchorMs - 20_000)
        recorder.recordBreadcrumb(kind: "tap", target: "PayNowBtn", timestampUnixMs: anchorMs - 2_000)
        var req = URLRequest(url: URL(string: "https://api.example.com/v1/charge")!)
        req.httpMethod = "POST"
        req.setValue("Bearer live-secret-jwt-value", forHTTPHeaderField: "Authorization")
        let respJson = #"{"ok":true,"api_key":"sk-live-9999999999","amount":4200}"#.data(using: .utf8)!
        recorder.recordCompletedHttpExchange(
            request: req,
            status: 200,
            responseHeaders: ["content-type": "application/json"],
            responseBody: respJson,
            recordedAtUnixMs: anchorMs - 1_000
        )
        let frozen = recorder.freezeBlackbox(atUnixMs: anchorMs, trigger: "user_screenshot")
        let scrubbedStr = String(decoding: frozen.scrubbedCapsuleData, as: UTF8.self)
        let delivery = await recorder.confirmAndPushBlackbox(frozen)

        let report: [String: Any] = [
            "amfi_match": amfiMatch,
            "mmap_match": mmapMatch,
            "benign_match": benignMatch,
            "valid_itms": validItms,
            "loopback_rejected": loopbackRejected,
            "http_rejected": httpRejected,
            "pending_existed": fileExistedBeforeConsume,
            "pending_branch": consumed?.branchId ?? "",
            "pending_routes": consumed?.routeStack ?? [],
            "pending_gone": fileGoneAfterConsume,
            "reassembled_ok": reassembledOk,
            "missing_status": missingStatus,
            "tag_file": parsedTag?.file ?? "",
            "tag_line": Int(parsedTag?.line ?? 0),
            "tag_view": parsedTag?.viewType ?? "",
            "breadcrumb_count": frozen.summary.breadcrumbCount,
            "exchange_count": frozen.summary.networkExchangeCount,
            "redacted_count": frozen.summary.redactedCount,
            "leaked_bearer": scrubbedStr.contains("live-secret-jwt-value"),
            "leaked_sk": scrubbedStr.contains("sk-live-9999999999"),
            "has_redacted_marker": scrubbedStr.contains("XCLOOM_REDACTED_"),
            "queued_offline": (!delivery.pushedOnline && delivery.outboxPath != nil)
        ]
        let out = try! JSONSerialization.data(withJSONObject: report, options: [.sortedKeys])
        FileHandle.standardOutput.write(out)
    }
}
"##;
    fs::write(&harness_swift, harness_src).unwrap();

    let compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-swift-version",
            "6",
            "-DDEBUG",
            "-parse-as-library",
            "-o",
        ])
        .arg(&harness_bin)
        .arg(&agent_swift)
        .arg(&harness_swift)
        .output()
        .expect("compile HotAgentOracleMain");
    assert!(
        compile.status.success(),
        "HotAgentOracleMain compile failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&harness_bin)
        .env("XCLOOM_AGENT_STATE_DIR", tmp.path().join("agent_state"))
        .env(
            "XCLOOM_BRANCHES_STATE_DIR",
            tmp.path().join("branches_state"),
        )
        .env("XCLOOM_CHUNK_CACHE_DIR", tmp.path().join("chunk_cache"))
        .output()
        .expect("run HotAgentOracleMain");
    assert!(
        run.status.success(),
        "HotAgentOracleMain exited non-zero:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    let doc: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(doc["amfi_match"], true);
    assert_eq!(doc["mmap_match"], true);
    assert_eq!(doc["benign_match"], false);
    assert!(doc["valid_itms"].as_str().unwrap_or("").starts_with(
        "itms-services://?action=download-manifest&url=https%3A%2F%2Fota.xcloom.example"
    ));
    assert_eq!(doc["loopback_rejected"], true);
    assert_eq!(doc["http_rejected"], true);
    assert_eq!(doc["pending_existed"], true);
    assert_eq!(doc["pending_branch"], "feat-checkout-v2");
    assert_eq!(
        doc["pending_routes"],
        serde_json::json!(["Home", "Cart", "Checkout"])
    );
    assert_eq!(doc["pending_gone"], true);
    assert_eq!(doc["reassembled_ok"], true);
    assert_eq!(doc["missing_status"], 409);
    assert_eq!(doc["tag_file"], "Sources/Checkout/PayButton.swift");
    assert_eq!(doc["tag_line"], 88);
    assert_eq!(doc["tag_view"], "PayButton");
    assert_eq!(doc["breadcrumb_count"], 1);
    assert_eq!(doc["exchange_count"], 1);
    assert!(doc["redacted_count"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(doc["leaked_bearer"], false);
    assert_eq!(doc["leaked_sk"], false);
    assert_eq!(doc["has_redacted_marker"], true);
    assert_eq!(doc["queued_offline"], true);
}

#[test]
fn device_hot_agent_enforces_non_secret_plist_trust_root_and_state_preserving_redraw() {
    let swift = XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT;
    assert!(
        swift.contains("pinnedInfoPlistHostPubkey")
            && swift.contains("ignoring forbidden pairing secret key in Info.plist"),
        "hot_agent_core.swift must refuse pairing secrets from Info.plist and use XCLoomHostPubkey as trust root"
    );
    assert!(
        !swift.contains("plistAliases: [\"XCLoomPairSecret\"]")
            && !swift.contains("plistAliases: [\"XCLoomRoomToken\"]"),
        "hot_agent_core.swift must never read XCLoomPairSecret or XCLoomRoomToken from Info.plist"
    );
    assert!(
        swift.contains("model.rootView.id(model.branchSwitchIdentity)"),
        "XCLoomBranchRootContainerView must key .id() on branchSwitchIdentity, not branchGeneration"
    );
    assert!(
        !swift.contains("model.rootView.id(model.branchGeneration)"),
        "normal hot reloads must not wipe @State via .id(model.branchGeneration)"
    );
    assert!(swift.contains("invalidateSwiftUIViewGraphsOnMain"));
    assert!(swift.contains("xcloom_device_hot_agent_autostart"));
    assert!(swift.contains("xcloom_swiftui_invalidate_hosting_view"));
    assert!(swift.contains("\"invalidated_hosting_views\""));
    assert!(swift.contains("xcloom_branch_apply_hot_patch"));
    assert!(swift.contains("xcloom_branch_last_applied_swift_count"));
    assert!(swift.contains("xcloom_branch_last_applied_objc_count"));
    assert!(swift.contains("currentHostMachOUUID"));
    assert!(swift.contains(".debug.dylib"));
    assert!(swift.contains("0x0000_0020"));
    assert!(swift.contains("\"host_uuid\""));
    assert!(swift.contains("(invHosting(ptr, 1) & 7) != 0"));

    let boot = XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C;
    for sym in [
        "__attribute__((constructor))",
        "xcloom_device_hot_agent_autostart",
        "AGGraphInvalidateAllValues",
        "$s7SwiftUI20DebugReplaceableViewV20invalidateEverythingyyFZ",
        "$s7SwiftUI14_UIHostingViewC9viewGraphAA0dF0Cvg",
        "$s7SwiftUI9GraphHostC5graphSo10AGGraphRefavg",
        "$s7SwiftUI9GraphHostC16emptyTransactionys6UInt32VAA0F0VFfA_",
        "$s7SwiftUI9GraphHostC16emptyTransactionys6UInt32VAA0F0VF",
        "$s7SwiftUI9GraphHostC17flushTransactionsyyF",
        "xcloom_swiftui_invalidate_hosting_view",
        "xcloom_swiftui_invalidate_replaceable_views",
        "swift_release",
    ] {
        assert!(
            boot.contains(sym),
            "XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C missing `{sym}`"
        );
    }
    assert!(
        !boot.contains("$s7SwiftUI9GraphHostC14incrementPhaseyyF"),
        "device bootstrap C must NOT call GraphHost.incrementPhase()"
    );
}

// T1: compiles the split `libXCLoomHotKernel.dylib` + `libXCLoomDevOverlay.dylib` pair, the only
// device runtime packaging, with real `xcrun --sdk iphoneos swiftc` + `clang` and proves with
// `nm` + `otool -L` that the kernel dylib contains zero CADisplayLink, zero
// method_exchangeImplementations, zero AVFoundation linkage, and zero overlay UI classes while the
// overlay dylib links `@executable_path/Frameworks/libXCLoomHotKernel.dylib`. In T1 a missing
// iphoneos SDK fails the test instead of skipping it. The name keeps the
// `compile_ios_device_hot_agent_dylib` prefix that the e2e workflow's oracle step filters on.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn compile_ios_device_hot_agent_dylibs_split_kernel_and_overlay_enforce_zero_intrusion_boundary() {
    let td = TempDir::new().unwrap();
    let kernel_out = td.path().join(XCLOOM_HOT_KERNEL_DYLIB_NAME);
    let overlay_out = td.path().join(XCLOOM_DEV_OVERLAY_DYLIB_NAME);
    let extra_c = [(
        "xcloom_branch_runtime.c",
        include_str!("../../../xcloom-branches/runtime/branch_runtime.c"),
    )];
    let (kernel, overlay_opt) =
        compile_ios_hot_runtime_dylibs(&kernel_out, Some(&overlay_out), &extra_c)
            .expect("compile iphoneos HotKernel + DevOverlay split dylibs with branch_runtime.c");
    let overlay = overlay_opt.expect("overlay dylib compiled");
    assert!(kernel.path.is_file() && kernel.adhoc_signed && kernel.arch == "arm64");
    assert!(overlay.path.is_file() && overlay.adhoc_signed && overlay.arch == "arm64");
    assert!(kernel.bytes > 10_000);
    assert!(overlay.bytes > 10_000);
    eprintln!(
        "measured iphoneos split dylib sizes: libXCLoomHotKernel.dylib={} bytes ({:.1} KiB), libXCLoomDevOverlay.dylib={} bytes ({:.1} KiB)",
        kernel.bytes,
        kernel.bytes as f64 / 1024.0,
        overlay.bytes,
        overlay.bytes as f64 / 1024.0,
    );

    let kernel_nm_all = std::process::Command::new("/usr/bin/nm")
        .arg(&kernel_out)
        .output()
        .expect("nm libXCLoomHotKernel.dylib");
    assert!(kernel_nm_all.status.success());
    let k_syms = String::from_utf8_lossy(&kernel_nm_all.stdout);
    for required in [
        "xcloom_device_hot_agent_autostart",
        "xcloom_branch_host_uuid",
        "xcloom_swiftui_invalidate_hosting_view",
        "XCLoomHotAgent",
        "DeviceState",
        "HotPatchChainStore",
    ] {
        assert!(
            k_syms.contains(required),
            "libXCLoomHotKernel.dylib missing `{required}`"
        );
    }
    for forbidden in [
        "CADisplayLink",
        "method_exchangeImplementations",
        "XCLoomDevEdgeHandleController",
        "XCLoomDevEdgeHandleWindow",
        "XCLoomHotAgentApiRewriteProtocol",
        "XCLoomDevShakeMonitor",
        "xcloom_dev_overlay_autostart",
    ] {
        assert!(
            !k_syms.contains(forbidden),
            "libXCLoomHotKernel.dylib MUST NOT contain forbidden overlay/swizzle symbol `{forbidden}`"
        );
    }

    let kernel_otool = std::process::Command::new("/usr/bin/otool")
        .args(["-L"])
        .arg(&kernel_out)
        .output()
        .expect("otool -L libXCLoomHotKernel.dylib");
    assert!(kernel_otool.status.success());
    let k_deps = String::from_utf8_lossy(&kernel_otool.stdout);
    assert!(
        !k_deps.contains("AVFoundation"),
        "libXCLoomHotKernel.dylib must not link AVFoundation:\n{k_deps}"
    );
    assert!(
        k_deps.contains("@executable_path/Frameworks/libXCLoomHotKernel.dylib"),
        "libXCLoomHotKernel.dylib install_name mismatch:\n{k_deps}"
    );

    let overlay_otool = std::process::Command::new("/usr/bin/otool")
        .args(["-L"])
        .arg(&overlay_out)
        .output()
        .expect("otool -L libXCLoomDevOverlay.dylib");
    assert!(overlay_otool.status.success());
    let ov_deps = String::from_utf8_lossy(&overlay_otool.stdout);
    assert!(
        ov_deps.contains("@executable_path/Frameworks/libXCLoomHotKernel.dylib"),
        "libXCLoomDevOverlay.dylib must dynamically link libXCLoomHotKernel.dylib:\n{ov_deps}"
    );
    assert!(
        ov_deps.contains("@executable_path/Frameworks/libXCLoomDevOverlay.dylib"),
        "libXCLoomDevOverlay.dylib install_name mismatch:\n{ov_deps}"
    );

    let overlay_nm = std::process::Command::new("/usr/bin/nm")
        .args(["-gU"])
        .arg(&overlay_out)
        .output()
        .expect("nm -gU libXCLoomDevOverlay.dylib");
    assert!(overlay_nm.status.success());
    let ov_syms = String::from_utf8_lossy(&overlay_nm.stdout);
    for required in [
        "xcloom_dev_overlay_autostart",
        "XCLoomDevEdgeHandleController",
    ] {
        assert!(
            ov_syms.contains(required),
            "libXCLoomDevOverlay.dylib missing `{required}`"
        );
    }
}

// T1: compiles and executes a real macOS Swift 6 harness against `XCLOOM_HOT_KERNEL_SWIFT` to
// verify I1 (`PatchChainMeta` validation), I2 (`xcloomIsTransientOpenFailure`), I3 (persisted
// ordered patch chain + 3-consecutive-crash rollback + stale baseline pruning), and P0-6
// (`resolveTunnelPairingConfig` refuses to clobber a rotated Keychain room).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn hot_kernel_swift_verifies_chain_store_3strike_rollback_and_pairing_guard() {
    let td = TempDir::new().unwrap();
    let kernel_swift = td.path().join("XCLoomHotKernel.swift");
    let main_swift = td.path().join("main.swift");
    let golden_json_path = td.path().join("golden_vectors.json");
    let ctor_log_path = td.path().join("ctor.log");
    let dylib_a_c = td.path().join("patch_a.c");
    let dylib_b_c = td.path().join("patch_b.c");
    let dylib_a_path = td.path().join("patch_a.dylib");
    let dylib_b_path = td.path().join("patch_b.dylib");
    let bin = td.path().join("kernel_check");
    fs::write(&kernel_swift, XCLOOM_HOT_KERNEL_SWIFT).unwrap();
    fs::write(
        &golden_json_path,
        xcloom_pack::generation_store::golden_vector_suite_json()
            .expect("generate golden transition vectors"),
    )
    .unwrap();
    for (src_path, out_path, tag) in [
        (&dylib_a_c, &dylib_a_path, "A"),
        (&dylib_b_c, &dylib_b_path, "B"),
    ] {
        fs::write(
            src_path,
            format!(
                "#include <stdio.h>\n#include <stdlib.h>\n\
                 __attribute__((constructor)) static void xcloom_ctor_{tag}(void) {{\n\
                     const char *p = getenv(\"XCLOOM_CTOR_LOG\");\n\
                     if (!p) return;\n\
                     FILE *f = fopen(p, \"a\");\n\
                     if (f) {{ fputs(\"{tag}\\n\", f); fclose(f); }}\n\
                 }}\n"
            ),
        )
        .unwrap();
        let mut build_cmd = std::process::Command::new("/usr/bin/xcrun");
        build_cmd
            .args(["clang", "-dynamiclib", "-O2"])
            .arg(src_path)
            .arg("-o")
            .arg(out_path);
        let build_patch = xcloom_core::process_guard::output_within(
            build_cmd,
            std::time::Duration::from_secs(60),
            true,
            "compile test patch dylib",
        )
        .expect("compile test patch dylib");
        assert!(
            build_patch.status.success(),
            "compiling {tag} test dylib failed:\n{}",
            String::from_utf8_lossy(&build_patch.stderr)
        );
    }

    let driver = r#"
import Foundation

func expect(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
}

let tmpRoot = URL(fileURLWithPath: ProcessInfo.processInfo.environment["TEST_TMP_DIR"]!, isDirectory: true)
let store = XCLoomHotPatchChainStore(rootURL: tmpRoot.appendingPathComponent("chain", isDirectory: true))

// 1. Install ID persists across calls and is canonical uppercase UUID.
let id1 = store.loadOrCreateInstallId()
let id2 = store.loadOrCreateInstallId()
expect(id1 == id2 && XCLoomPatchChainMeta.isValidCanonicalUUID(id1), "install_id must persist as canonical uppercase UUID: \(id1)")

// 2. PatchChainMeta validation (strict uppercase UUID, 64 lowercase hex sha, gen >= 1, parent < gen).
let validUuid = "11223344-5566-7788-99AA-BBCCDDEEFF00"
let sha1 = String(repeating: "a", count: 64)
let sha2 = String(repeating: "b", count: 64)
expect(XCLoomPatchChainMeta(baselineUuid: validUuid, gen: 1, parentGen: 0, patchSha256: sha1).isValid, "valid meta")
expect(!XCLoomPatchChainMeta(baselineUuid: validUuid.lowercased(), gen: 1, parentGen: 0, patchSha256: sha1).isValid, "lowercase uuid must fail")
expect(!XCLoomPatchChainMeta(baselineUuid: validUuid, gen: 0, parentGen: 0, patchSha256: sha1).isValid, "gen 0 must fail")
expect(!XCLoomPatchChainMeta(baselineUuid: validUuid, gen: 2, parentGen: 2, patchSha256: sha1).isValid, "parent == gen must fail")
expect(!XCLoomPatchChainMeta(baselineUuid: validUuid, gen: 1, parentGen: 0, patchSha256: "ABC").isValid, "short sha must fail")

// 3. Transient vs permanent open failure classification (I2).
expect(xcloomIsTransientOpenFailure(URLError(.timedOut)), "URLError.timedOut must be transient")
expect(xcloomIsTransientOpenFailure(XCLoomTunnelError.httpError(502, "bad gateway")), "HTTP 502 must be transient")
expect(xcloomIsTransientOpenFailure(XCLoomTunnelError.httpError(429, "rate limited")), "HTTP 429 must be transient")
expect(!xcloomIsTransientOpenFailure(XCLoomTunnelError.httpError(404, "not found")), "HTTP 404 must not be transient")
expect(!xcloomIsTransientOpenFailure(XCLoomTunnelError.aeadAuthenticationFailed), "AEAD failure must not be transient")

// 4. Persisted ordered chain (unified generation store) + stale legacy UUID cleanup + 3-strike rollback (I3).
let oldUuid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
let oldLegacyDir = store.baselineDirURL(for: oldUuid)
try! FileManager.default.createDirectory(at: oldLegacyDir, withIntermediateDirectories: true)
try! Data("stale".utf8).write(to: oldLegacyDir.appendingPathComponent("chain.json"))
let crashDir = store.rootDirURL.appendingPathComponent("crash", isDirectory: true)
try! FileManager.default.createDirectory(at: crashDir, withIntermediateDirectories: true)
let crashSentinel = crashDir.appendingPathComponent("pending.bin")
try! Data("keep-crash".utf8).write(to: crashSentinel)
let nonUuidDir = store.rootDirURL.appendingPathComponent("custom_subsystem", isDirectory: true)
try! FileManager.default.createDirectory(at: nonUuidDir, withIntermediateDirectories: true)
let nonUuidFile = nonUuidDir.appendingPathComponent("keep.txt")
try! Data("keep-non-uuid".utf8).write(to: nonUuidFile)

let patch1Bytes = Data("patch1".utf8)
let patch2Bytes = Data("patch2".utf8)
let realSha1 = xcloomSha256Hex(patch1Bytes)!
let realSha2 = xcloomSha256Hex(patch2Bytes)!
let p1 = store.stagePatchFile(baselineUuid: validUuid, gen: 1, data: patch1Bytes)
let p2 = store.stagePatchFile(baselineUuid: validUuid, gen: 2, data: patch2Bytes)
expect(p1 != nil && p2 != nil, "staging chain patches")
expect(!store.commitEntry(baselineUuid: validUuid, gen: 1, parentGen: 0, sha256: sha1, fileName: "gen_1.dylib"), "commit with missing/unverified sha must fail closed")
expect(store.commitEntry(baselineUuid: validUuid, gen: 1, parentGen: 0, sha256: realSha1, fileName: realSha1), "commit gen 1")
expect(store.commitEntry(baselineUuid: validUuid, gen: 2, parentGen: 1, sha256: realSha2, fileName: realSha2), "commit gen 2")

store.pruneOtherBaselines(keeping: validUuid)
expect(!FileManager.default.fileExists(atPath: oldLegacyDir.path), "stale UUID baseline dir must be pruned")
expect(FileManager.default.fileExists(atPath: crashSentinel.path), "crash/ directory must survive pruneOtherBaselines")
expect(FileManager.default.fileExists(atPath: store.rootDirURL.appendingPathComponent("install_id").path), "install_id must survive pruneOtherBaselines")
expect(FileManager.default.fileExists(atPath: nonUuidFile.path), "non-UUID sibling directories must survive pruneOtherBaselines")
expect(store.readVerifiedObject(sha256: realSha1) == patch1Bytes, "active object 1 must survive")
expect(store.readVerifiedObject(sha256: realSha2) == patch2Bytes, "active object 2 must survive")

// Simulate 3 consecutive crashes during cold-launch replay:
// Launch 1: bootInProgress false -> true (crashCount = 0), returns [1, 2]
let r1 = store.beginColdLaunchReplay(baselineUuid: validUuid)
expect(!r1.rolledBackDueToCrashes && r1.entriesToReplay.map(\.gen) == [1, 2] && r1.crashCount == 0, "launch 1 replay")
// Crash before markReplayHealthy! Launch 2 -> crashCount = 1
let r2 = store.beginColdLaunchReplay(baselineUuid: validUuid)
expect(!r2.rolledBackDueToCrashes && r2.crashCount == 1, "launch 2 replay")
// Crash again! Launch 3 -> crashCount = 2
let r3 = store.beginColdLaunchReplay(baselineUuid: validUuid)
expect(!r3.rolledBackDueToCrashes && r3.crashCount == 2, "launch 3 replay")
// Crash a 3rd time! Launch 4 -> launchCrashCount == 3 -> Rung 1 truncates patches to Gen-0!
let r4 = store.beginColdLaunchReplay(baselineUuid: validUuid)
expect(r4.rolledBackDueToCrashes && r4.entriesToReplay.isEmpty && r4.crashCount == 3 && r4.activeGenId == 0, "launch 4 must roll back after 3 crashes")
expect(store.readManifest(for: validUuid) == nil, "rolled-back manifest must be Gen-0")

// 5. DeviceState contract check and C branch_runtime.c UUID parity
let ds = XCLoomHotAgent.shared.currentDeviceState()
expect(ds.schemaVersion == 1, "schema_version == 1")
expect(XCLoomPatchChainMeta.isValidCanonicalUUID(ds.baselineUuid), "baseline_uuid canonical uppercase")
expect(XCLoomPatchChainMeta.isValidCanonicalUUID(ds.processEpoch), "process_epoch canonical uppercase")
expect(ds.appliedGen == 0 && !ds.foreignPatches, "clean initial device state")
typealias BranchUuidFn = @convention(c) () -> UnsafePointer<CChar>?
let rtldDef = UnsafeMutableRawPointer(bitPattern: -2)
guard let sym = dlsym(rtldDef, "xcloom_branch_host_uuid"),
      let cStr = unsafeBitCast(sym, to: BranchUuidFn.self)() else {
    expect(false, "xcloom_branch_host_uuid symbol must resolve when branch_runtime.c is linked")
    exit(1)
}
expect(String(cString: cStr) == ds.baselineUuid, "DeviceState.baselineUuid must agree with xcloom_branch_host_uuid")

// 6. P0-6: Keychain rotated room must NOT be clobbered by stale env on cold launch
let rotatedSecret = (0..<16).map { String(format: "%02x", ($0 * 17 + 3) & 0xff) }.joined()
let rotated = XCLoomTunnelPairingConfig(
    relayUrl: "https://relay.example.com",
    roomId: "rm_rotated_newer",
    roomToken: "rtk_rotated",
    pairSecret: rotatedSecret,
    hostPubkeyB64: nil
)
expect(XCLoomAgentStore.shared.savePairingConfig(rotated), "save rotated room")
let (resolved, problem) = XCLoomHotAgent.resolveTunnelPairingConfig()
expect(problem == nil && resolved?.roomId == "rm_env_initial", "env config returned when explicit env set")
let persistedAfter = XCLoomAgentStore.shared.loadPairingConfig()
expect(persistedAfter?.roomId == "rm_rotated_newer", "Keychain rotated room must NOT be clobbered by env room")

// 7. Zero-intrusion URLSession proof: even with branch_runtime.c linked into the hot kernel,
//    normal launch (no XCLOOM_API_BASE_URL / XCLOOM_BRANCH_BACKEND_URL) MUST NOT register
//    XCLoomBranchApiRewriteProtocol or swizzle NSURLSessionConfiguration.
expect(objc_getClass("XCLoomBranchApiRewriteProtocol") == nil, "branch_runtime.c constructor must NOT register XCLoomBranchApiRewriteProtocol at normal launch")
let defaultProtos = (URLSessionConfiguration.default.protocolClasses ?? []).map { NSStringFromClass($0) }
expect(!defaultProtos.contains(where: { $0.contains("XCLoom") }), "URLSessionConfiguration.default must not be swizzled at launch: \(defaultProtos)")

// 10. Unified Application Support Generation Store: C-3 code + C-1 resource + hot patches,
//     strict 3-rung ladder rollback (Rung 1 -> Rung 2 -> Rung 3), corrupt fail-closed,
//     quota-bounded GC pin preservation, symlink rejection, legacy migration, and bundle_build_id reset.
let genStore = XCLoomHotPatchChainStore(rootURL: tmpRoot.appendingPathComponent("gen_store", isDirectory: true))
let buildV1 = "ipa-build-v1"
let codeUuid1 = "11111111-2222-3333-4444-AABBCCDDEEFF"
let codeUuid2 = "22222222-3333-4444-5555-AABBCCDDEE00"

let code1Sha = genStore.putObject(Data("code-v1".utf8))!
let res1Sha = genStore.putObject(Data("res-v1".utf8))!
let patch1Sha = genStore.putObject(Data("patch-v1".utf8))!
let g1 = genStore.installGeneration(
    bundleBuildId: buildV1,
    codeObjectSha: code1Sha,
    codeUuid: codeUuid1,
    resourceObjectSha: res1Sha,
    patchShas: [patch1Sha],
    patchLinks: [.init(gen: 1, parentGen: 0, sha256: patch1Sha)]
)
expect(g1?.genId == 1, "install gen 1")
let boot1 = genStore.beginColdLaunch(bundleBuildId: buildV1)
expect(boot1.head.currentGen == 1 && boot1.observedCrashCount == 0 && !boot1.rolledBack, "boot gen 1")
expect(!genStore.markHealthy(genId: 99), "markHealthy must reject mismatched gen_id")
expect(genStore.markHealthy(genId: 1), "markHealthy gen 1")
expect(genStore.readHead()?.lastHealthyGen == 1, "last_healthy_gen == 1")

// Install Gen 2 (code2 + res2) and append hot patches -> Gen 3.
let code2Sha = genStore.putObject(Data("code-v2".utf8))!
let res2Sha = genStore.putObject(Data("res-v2".utf8))!
let patch2Sha = genStore.putObject(Data("patch-v2".utf8))!
let g2 = genStore.installGeneration(
    bundleBuildId: buildV1,
    codeObjectSha: code2Sha,
    codeUuid: codeUuid2,
    resourceObjectSha: res2Sha
)
expect(g2?.genId == 2 && g2?.parentGenId == 1, "install gen 2")
let g3 = genStore.appendHotPatch(bundleBuildId: buildV1, patchGen: 1, parentPatchGen: 0, sha256: patch2Sha)
expect(g3?.genId == 3 && g3?.codeObjectSha == code2Sha && g3?.resourceObjectSha == res2Sha && g3?.patchShas == [patch2Sha], "appendHotPatch preserves code+res")
expect(!genStore.markHealthy(genId: 1), "stale markHealthy(1) must fail when current_gen == 3")

// 3 crashes on Gen 3 -> Rung 1 truncates patches into Gen 4 (same code2 + res2, empty patchShas).
for c in UInt32(0)..<3 {
    let b = genStore.beginColdLaunch(bundleBuildId: buildV1)
    expect(b.head.currentGen == 3 && b.observedCrashCount == c && !b.rolledBack, "gen 3 crash \(c)")
}
let rung1 = genStore.beginColdLaunch(bundleBuildId: buildV1)
expect(rung1.rolledBack && rung1.rollbackStage == .patchesTruncated && rung1.head.currentGen == 4, "Rung 1 must truncate patches into gen 4")
expect(rung1.activeManifest?.codeObjectSha == code2Sha && rung1.activeManifest?.resourceObjectSha == res2Sha, "Rung 1 keeps code2+res2")
expect(rung1.activeManifest?.patchShas.isEmpty == true, "Rung 1 empties patch_shas")
expect(rung1.head.lastHealthyGen == 1 && rung1.head.launchCrashCount == 0, "Rung 1 preserves last_healthy_gen=1 and resets crash count")

// 3 more crashes on Gen 4 -> Rung 2 rolls back to last_healthy_gen (Gen 1).
for c in UInt32(1)..<3 {
    let b = genStore.beginColdLaunch(bundleBuildId: buildV1)
    expect(b.head.currentGen == 4 && b.observedCrashCount == c && !b.rolledBack, "gen 4 crash \(c)")
}
let rung2 = genStore.beginColdLaunch(bundleBuildId: buildV1)
expect(rung2.rolledBack && rung2.rollbackStage == .rolledBackToPreviousGen && rung2.head.currentGen == 1, "Rung 2 must roll back to gen 1")
expect(rung2.activeManifest?.codeObjectSha == code1Sha && rung2.activeManifest?.patchShas == [patch1Sha], "Rung 2 restores gen 1 manifest")

// 3 more crashes on Gen 1 (which itself has patches!) -> Rung 3 rolls back unconditionally to Gen-0 (no cycle).
for c in UInt32(1)..<3 {
    let b = genStore.beginColdLaunch(bundleBuildId: buildV1)
    expect(b.head.currentGen == 1 && b.observedCrashCount == c && !b.rolledBack, "gen 1 crash \(c)")
}
let rung3 = genStore.beginColdLaunch(bundleBuildId: buildV1)
expect(rung3.rolledBack && rung3.rollbackStage == .rolledBackToGen0 && rung3.head.currentGen == 0 && rung3.head.lastHealthyGen == 0, "Rung 3 must roll back to Gen-0")
expect(rung3.activeManifest == nil, "Gen-0 has nil manifest")

// GC pin safety: install healthy gen A, dead gen B, current gen C, orphan object; tight quota (0, 0) pins A & C only.
let cASha = genStore.putObject(Data("gc-code-a".utf8))!
let sharedResSha = genStore.putObject(Data("gc-shared-res".utf8))!
let gA = genStore.installGeneration(bundleBuildId: buildV1, codeObjectSha: cASha, codeUuid: codeUuid1, resourceObjectSha: sharedResSha)!
_ = genStore.beginColdLaunch(bundleBuildId: buildV1)
expect(genStore.markHealthy(genId: gA.genId), "mark gA healthy")
let cBSha = genStore.putObject(Data("gc-code-b-dead".utf8))!
let gB = genStore.installGeneration(bundleBuildId: buildV1, codeObjectSha: cBSha, codeUuid: codeUuid2)!
let cCSha = genStore.putObject(Data("gc-code-c-live".utf8))!
let gC = genStore.installGeneration(bundleBuildId: buildV1, codeObjectSha: cCSha, codeUuid: codeUuid2, resourceObjectSha: sharedResSha)!
let orphanSha = genStore.putObject(Data("gc-orphan".utf8))!
let gcPlan = genStore.collectGarbage(quota: .init(maxRetainedGenerations: 0, maxStoreBytes: 0))
expect(gcPlan.keptGenerations == Set([gA.genId, gC.genId]), "GC pins current and last_healthy gens")
expect(gcPlan.evictGenerations.contains(gB.genId), "GC evicts dead gen B")
expect(gcPlan.evictObjects.contains(cBSha) && gcPlan.evictObjects.contains(orphanSha), "GC evicts dead objects")
expect(genStore.readVerifiedObject(sha256: cASha) != nil && genStore.readVerifiedObject(sha256: cCSha) != nil && genStore.readVerifiedObject(sha256: sharedResSha) != nil, "pinned objects survive GC")
expect(genStore.readVerifiedObject(sha256: cBSha) == nil && genStore.readVerifiedObject(sha256: orphanSha) == nil, "evicted objects removed")

// Corrupt manifest fail-closed -> falls back to gA, then corrupt gA object -> falls back to Gen-0.
let gCManURL = genStore.generationsDirURL.appendingPathComponent("\(gC.genId)/manifest.json")
try! Data("{corrupt".utf8).write(to: gCManURL)
let corruptCur = genStore.beginColdLaunch(bundleBuildId: buildV1)
expect(corruptCur.rolledBack && corruptCur.rollbackStage == .rolledBackToPreviousGen && corruptCur.head.currentGen == gA.genId, "corrupt current manifest falls back to last_healthy")
let cAObjURL = genStore.objectsDirURL.appendingPathComponent(cASha)
try! Data("tampered".utf8).write(to: cAObjURL)
let corruptHealthy = genStore.beginColdLaunch(bundleBuildId: buildV1)
expect(corruptHealthy.rolledBack && corruptHealthy.rollbackStage == .rolledBackToGen0 && corruptHealthy.head.currentGen == 0, "tampered object fails closed to Gen-0")

// bundle_build_id bump clears stale state cleanly.
let freshCodeSha = genStore.putObject(Data("stale-code".utf8))!
let gStale = genStore.installGeneration(bundleBuildId: buildV1, codeObjectSha: freshCodeSha, codeUuid: codeUuid1)!
_ = genStore.beginColdLaunch(bundleBuildId: buildV1)
expect(genStore.markHealthy(genId: gStale.genId), "mark stale gen healthy before reinstall")
let reinstall = genStore.beginColdLaunch(bundleBuildId: "ipa-build-v2")
expect(reinstall.bundleBuildIdReset && reinstall.head.bundleBuildId == "ipa-build-v2" && reinstall.head.currentGen == 0 && reinstall.head.lastHealthyGen == 0, "bundle_build_id bump resets HEAD to Gen-0")
expect(genStore.readGenerationManifest(genId: gStale.genId) == nil && genStore.readVerifiedObject(sha256: freshCodeSha) == nil, "bundle_build_id bump GCs stale generations and objects")

// Symlink and path traversal rejection.
expect(genStore.readVerifiedObject(sha256: "../HEAD.json") == nil, "traversal sha rejected")
expect(genStore.readVerifiedObject(sha256: String(repeating: "A", count: 64)) == nil, "uppercase sha rejected")
let outsideFile = tmpRoot.appendingPathComponent("outside_secret.bin")
try! Data("secret".utf8).write(to: outsideFile)
let secretSha = xcloomSha256Hex(Data("secret".utf8))!
let symObj = genStore.objectsDirURL.appendingPathComponent(secretSha)
try! FileManager.default.createSymbolicLink(at: symObj, withDestinationURL: outsideFile)
expect(genStore.readVerifiedObject(sha256: secretSha) == nil, "symlinked object read rejected")
expect(genStore.putObject(Data("secret".utf8), expectedSha256: secretSha) == nil, "symlinked object write rejected")

// Legacy `<root>/<BASELINE_UUID>/chain.json` + `gen_1.dylib` one-shot migration + directory cleanup.
let legacyRoot = tmpRoot.appendingPathComponent("legacy_migrate", isDirectory: true)
let legacyStore = XCLoomHotPatchChainStore(rootURL: legacyRoot)
let legacyBaselineDir = legacyRoot.appendingPathComponent(validUuid, isDirectory: true)
try! FileManager.default.createDirectory(at: legacyBaselineDir, withIntermediateDirectories: true)
let legPatchBytes = Data("legacy-dylib".utf8)
let legSha = xcloomSha256Hex(legPatchBytes)!
try! legPatchBytes.write(to: legacyBaselineDir.appendingPathComponent("gen_1.dylib"))
let legManifest = XCLoomHotPatchChainStore.Manifest(
    baselineUuid: validUuid,
    entries: [.init(gen: 1, parentGen: 0, sha256: legSha, fileName: "gen_1.dylib")]
)
let legJsonURL = legacyBaselineDir.appendingPathComponent("chain.json")
try! JSONEncoder().encode(legManifest).write(to: legJsonURL)
let migPlan = legacyStore.beginColdLaunchReplay(baselineUuid: validUuid, bundleBuildId: "migrated-build")
expect(!migPlan.rolledBackDueToCrashes && migPlan.entriesToReplay.map(\.sha256) == [legSha], "legacy <UUID>/chain.json migrated")
expect(!FileManager.default.fileExists(atPath: legacyBaselineDir.path), "legacy <UUID>/ dir removed after migration")
expect(legacyStore.readVerifiedObject(sha256: legSha) == legPatchBytes, "migrated object stored in objects/")

// Emit a clean unified store snapshot for Rust-side typed `HeadState` + `GenerationManifest` round-trip.
let parityStore = XCLoomHotPatchChainStore(rootURL: tmpRoot.appendingPathComponent("parity_root", isDirectory: true))
let pCode = parityStore.putObject(Data("parity-code".utf8))!
let pRes = parityStore.putObject(Data("parity-res".utf8))!
let pPatch = parityStore.putObject(Data("parity-patch".utf8))!
let pGen = parityStore.installGeneration(
    bundleBuildId: "parity-build-1",
    codeObjectSha: pCode,
    codeUuid: codeUuid1,
    resourceObjectSha: pRes,
    patchShas: [pPatch],
    patchLinks: [.init(gen: 1, parentGen: 0, sha256: pPatch)]
)
expect(pGen?.genId == 1, "parity generation installed")

// 11. Hardlink rejection, symlink-safe GC, steady-state quota GC, fail-closed writeHead, and
//     replay truncation preserving monotonic rollback_stage.
let hardlinkOutside = tmpRoot.appendingPathComponent("hardlink_outside.bin")
try! Data("hardlink-payload".utf8).write(to: hardlinkOutside)
let hardlinkSha = xcloomSha256Hex(Data("hardlink-payload".utf8))!
let hardlinkDst = genStore.objectsDirURL.appendingPathComponent(hardlinkSha)
expect(Darwin.link(hardlinkOutside.path, hardlinkDst.path) == 0, "create hardlink fixture")
expect(genStore.readVerifiedObject(sha256: hardlinkSha) == nil, "hardlinked object (st_nlink != 1) must be rejected on read")
expect(genStore.putObject(Data("hardlink-payload".utf8), expectedSha256: hardlinkSha) == nil, "hardlinked object must be rejected on put")
_ = Darwin.unlink(hardlinkDst.path)

// Symlink-safe GC: symlink placed under generations/ pointing outside must be unlinked without
// deleting the outside directory or its contents.
let outsideDir = tmpRoot.appendingPathComponent("outside_protected_dir", isDirectory: true)
try! FileManager.default.createDirectory(at: outsideDir, withIntermediateDirectories: true)
let sentinelOutside = outsideDir.appendingPathComponent("keep_me.txt")
try! Data("must-survive".utf8).write(to: sentinelOutside)
let straySymGen = genStore.generationsDirURL.appendingPathComponent("9999")
try! FileManager.default.createSymbolicLink(at: straySymGen, withDestinationURL: outsideDir)
_ = genStore.collectGarbage(quota: .init(maxRetainedGenerations: 0, maxStoreBytes: 0))
expect(!FileManager.default.fileExists(atPath: straySymGen.path), "stray symlink in generations/ removed")
expect(FileManager.default.fileExists(atPath: sentinelOutside.path), "GC must NEVER traverse symlink into outside directory")

// Steady-state quota GC on normal installGeneration (no rollback required).
let steadyStore = XCLoomHotPatchChainStore(rootURL: tmpRoot.appendingPathComponent("steady_gc", isDirectory: true))
let steadyQuota = XCLoomHotPatchChainStore.GcQuota(maxRetainedGenerations: 2, maxStoreBytes: 1024 * 1024)
var steadyIds: [UInt64] = []
for i in 1...4 {
    let sha = steadyStore.putObject(Data("steady-code-\(i)".utf8))!
    let m = steadyStore.installGeneration(bundleBuildId: "steady-b1", codeObjectSha: sha, codeUuid: codeUuid1, quota: steadyQuota)!
    steadyIds.append(m.genId)
}
expect(steadyStore.readGenerationManifest(genId: steadyIds[0]) == nil, "steady-state quota GC evicts oldest gen 1")
expect(steadyStore.readGenerationManifest(genId: steadyIds[1]) == nil, "steady-state quota GC evicts oldest gen 2")
expect(steadyStore.readGenerationManifest(genId: steadyIds[2]) != nil, "steady-state quota GC keeps gen 3")
expect(steadyStore.readGenerationManifest(genId: steadyIds[3]) != nil, "steady-state quota GC keeps current gen 4")

// Fail-closed beginColdLaunch and truncateChain when HEAD.json cannot be written (read-only store dir).
let roStore = XCLoomHotPatchChainStore(rootURL: tmpRoot.appendingPathComponent("ro_store", isDirectory: true))
let roCode = roStore.putObject(Data("ro-code".utf8))!
let roPatch = roStore.putObject(Data("ro-patch".utf8))!
let roGen = roStore.installGeneration(
    bundleBuildId: "ro-b1",
    codeObjectSha: roCode,
    codeUuid: codeUuid1,
    patchShas: [roPatch],
    patchLinks: [.init(gen: 1, parentGen: 0, sha256: roPatch)]
)!
expect(roGen.genId == 1, "install ro gen 1")
expect(Darwin.chmod(roStore.storeDirURL.path, mode_t(0o500)) == 0, "chmod store dir read-only")
let roBoot = roStore.beginColdLaunch(bundleBuildId: "ro-b1")
let roTruncOk = roStore.truncateChain(baselineUuid: validUuid, bundleBuildId: "ro-b1", throughGen: 0)
expect(Darwin.chmod(roStore.storeDirURL.path, mode_t(0o700)) == 0, "restore store dir perms")
expect(!roTruncOk, "truncateChain must return false when store is read-only")
expect(roBoot.head.currentGen == 0 && roBoot.activeManifest == nil && roBoot.gcPlan == nil, "writeHead failure must fail closed to Gen-0 without GC")
if case .rolledBackToGen0(let prevGen, _, let corrupt) = roBoot.decision.outcome {
    expect(prevGen == 1 && corrupt, "writeHead failure must report pre-transition previousGen == 1")
} else {
    expect(false, "writeHead failure must emit rolledBackToGen0 outcome")
}
expect(roStore.readVerifiedObject(sha256: roCode) != nil, "failed writeHead must not run GC against stale HEAD")
expect(roStore.truncateChain(baselineUuid: validUuid, bundleBuildId: "ro-b1", throughGen: 0), "truncateChain succeeds once store is writable")

// 12. Real Apple dyld A -> B -> A hot-reload revert test:
//     Verifies stagePatchFile + materializePatchDylib preserve st_nlink == 1 and produce unique
//     paths so dlopen re-runs constructors on identical-SHA A after B, whereas repeating dlopen
//     on the same path hits dyld's cache.
let dyldStore = XCLoomHotPatchChainStore(rootURL: tmpRoot.appendingPathComponent("dyld_revert", isDirectory: true))
let bytesA = try! Data(contentsOf: tmpRoot.appendingPathComponent("patch_a.dylib"))
let bytesB = try! Data(contentsOf: tmpRoot.appendingPathComponent("patch_b.dylib"))
let shaA = xcloomSha256Hex(bytesA)!
let shaB = xcloomSha256Hex(bytesB)!
let ctorLogURL = tmpRoot.appendingPathComponent("ctor.log")
func readCtorLog() -> String {
    (try? String(contentsOf: ctorLogURL, encoding: .utf8)) ?? ""
}
let stageA1 = dyldStore.stagePatchFile(baselineUuid: validUuid, gen: 1, data: bytesA)!
let stageB2 = dyldStore.stagePatchFile(baselineUuid: validUuid, gen: 2, data: bytesB)!
let stageA3 = dyldStore.stagePatchFile(baselineUuid: validUuid, gen: 3, data: bytesA)!
expect(stageA1.path != stageA3.path, "A -> B -> A revert MUST stage a distinct path")
expect(!stageA1.path.contains("/objects/"), "staged patch must NOT point directly into store/objects/")
var stStage = stat()
var stObj = stat()
expect(lstat(stageA3.path, &stStage) == 0 && stStage.st_nlink == 1, "cloned staged patch must keep st_nlink == 1")
let objAUrl = dyldStore.objectFileURL(sha256: shaA)!
expect(lstat(objAUrl.path, &stObj) == 0 && stObj.st_nlink == 1, "content-addressed object must keep st_nlink == 1")
expect(dlopen(stageA1.path, RTLD_NOW | RTLD_LOCAL) != nil, "dlopen A1")
expect(dlopen(stageB2.path, RTLD_NOW | RTLD_LOCAL) != nil, "dlopen B2")
expect(dlopen(stageA3.path, RTLD_NOW | RTLD_LOCAL) != nil, "dlopen A3 (revert to A)")
expect(readCtorLog() == "A\nB\nA\n", "A -> B -> A must re-execute constructor cleanly: got \(readCtorLog().debugDescription)")
// Confirm Apple dyld really caches identical paths (proving the uniqueness above was necessary):
expect(dlopen(stageA1.path, RTLD_NOW | RTLD_LOCAL) != nil, "repeat dlopen on same path")
expect(readCtorLog() == "A\nB\nA\n", "repeat dlopen on identical path hits dyld cache")
// Confirm cold-replay materializePatchDylib also gives unique per-generation paths with st_nlink == 1:
let matG1 = dyldStore.materializePatchDylib(genId: 1, patchIndex: 0, expectedSha256: shaA)!
let matG3 = dyldStore.materializePatchDylib(genId: 3, patchIndex: 2, expectedSha256: shaA)!
expect(matG1.path != matG3.path && matG1.path.hasSuffix("/generations/1/patch_0.dylib") && matG3.path.hasSuffix("/generations/3/patch_2.dylib"), "materialized per-generation paths distinct")
var stMat = stat()
expect(lstat(matG3.path, &stMat) == 0 && stMat.st_nlink == 1, "materialized gen patch keeps st_nlink == 1")
expect(dlopen(matG1.path, RTLD_NOW | RTLD_LOCAL) != nil, "dlopen materialized gen 1")
expect(dlopen(matG3.path, RTLD_NOW | RTLD_LOCAL) != nil, "dlopen materialized gen 3")
expect(readCtorLog() == "A\nB\nA\nA\nA\n", "materialized gen paths execute constructors freshly: got \(readCtorLog().debugDescription)")

// 13. Cross-language behavioral parity: execute Rust-generated golden transition vectors
//     against Swift `XCLoomHotPatchChainStore` pure reducers and assert exact equality!
struct GoldenHeadLoad: Decodable {
    let kind: String
    let value: Value?
    enum Value: Decodable {
        case text(String)
        case head(XCLoomHotPatchChainStore.HeadState)
        init(from decoder: Decoder) throws {
            let c = try decoder.singleValueContainer()
            if let s = try? c.decode(String.self) {
                self = .text(s)
            } else {
                self = .head(try c.decode(XCLoomHotPatchChainStore.HeadState.self))
            }
        }
    }
    func toSwift() -> XCLoomHotPatchChainStore.HeadLoadState {
        switch kind {
        case "missing": return .missing
        case "corrupt":
            if case .text(let s) = value { return .corrupt(s) }
            return .corrupt("")
        case "loaded":
            if case .head(let h) = value { return .loaded(h) }
            fputs("FAIL: invalid loaded head\n", stderr); exit(1)
        default: fputs("FAIL: unknown HeadLoadState kind \(kind)\n", stderr); exit(1)
        }
    }
}
struct GoldenColdOutcome: Decodable {
    let kind: String
    let previous_bundle_build_id: String?
    let gen_id: UInt64?
    let observed_crash_count: UInt32?
    let previous_gen: UInt64?
    let target_gen: UInt64?
    let new_manifest: XCLoomHotPatchChainStore.GenerationManifest?
    let corrupt_current: Bool?
    let corrupt_state: Bool?
    func toSwift() -> XCLoomHotPatchChainStore.ColdLaunchOutcome {
        switch kind {
        case "boot_gen0": return .bootGen0
        case "bundle_build_id_reset": return .bundleBuildIdReset(previousBundleBuildId: previous_bundle_build_id!)
        case "boot_generation": return .bootGeneration(genId: gen_id!, observedCrashCount: observed_crash_count!)
        case "truncated_patches":
            return .truncatedPatches(
                previousGen: previous_gen!,
                targetGen: target_gen!,
                observedCrashCount: observed_crash_count!,
                newManifest: new_manifest
            )
        case "rolled_back_to_previous_gen":
            return .rolledBackToPreviousGen(
                previousGen: previous_gen!,
                targetGen: target_gen!,
                observedCrashCount: observed_crash_count!,
                corruptCurrent: corrupt_current!
            )
        case "rolled_back_to_gen0":
            return .rolledBackToGen0(
                previousGen: previous_gen!,
                observedCrashCount: observed_crash_count!,
                corruptState: corrupt_state!
            )
        default: fputs("FAIL: unknown ColdLaunchOutcome kind \(kind)\n", stderr); exit(1)
        }
    }
}
struct GoldenColdDecision: Decodable {
    let next_head: XCLoomHotPatchChainStore.HeadState
    let outcome: GoldenColdOutcome
    let needs_gc: Bool
}
struct GoldenColdInput: Decodable {
    let head: GoldenHeadLoad
    let bundle_build_id: String
    let current_gen_manifest: XCLoomHotPatchChainStore.GenerationManifest?
    let last_healthy_manifest: XCLoomHotPatchChainStore.GenerationManifest?
    let min_next_gen_id: UInt64
    let default_max_crashes: UInt32
}
struct GoldenColdCase: Decodable {
    let name: String
    let input: GoldenColdInput
    let expected: GoldenColdDecision
}
struct GoldenTruncOutcome: Decodable {
    let kind: String
    let previous_gen: UInt64
    let target_gen: UInt64?
    let new_manifest: XCLoomHotPatchChainStore.GenerationManifest?
    func toSwift() -> XCLoomHotPatchChainStore.ReplayTruncateOutcome {
        switch kind {
        case "dropped_to_gen0": return .droppedToGen0(previousGen: previous_gen)
        case "truncated_to_generation":
            return .truncatedToGeneration(previousGen: previous_gen, targetGen: target_gen!, newManifest: new_manifest!)
        default: fputs("FAIL: unknown ReplayTruncateOutcome \(kind)\n", stderr); exit(1)
        }
    }
}
struct GoldenTruncDecision: Decodable {
    let next_head: XCLoomHotPatchChainStore.HeadState
    let outcome: GoldenTruncOutcome
    let needs_gc: Bool
}
struct GoldenTruncInput: Decodable {
    let head: XCLoomHotPatchChainStore.HeadState
    let bundle_build_id: String
    let current_manifest: XCLoomHotPatchChainStore.GenerationManifest?
    let through_patch_gen: UInt64
    let min_next_gen_id: UInt64
}
struct GoldenTruncCase: Decodable {
    let name: String
    let input: GoldenTruncInput
    let expected: GoldenTruncDecision?
}
struct GoldenMarkHealthyCase: Decodable {
    let name: String
    let head: XCLoomHotPatchChainStore.HeadState
    let gen_id: UInt64
    let manifest_verified: Bool
    let expected: XCLoomHotPatchChainStore.HeadState?
}
struct GoldenConstants: Decodable {
    let schema_version: UInt32
    let max_patch_shas_per_generation: Int
    let default_max_crashes_before_rollback: UInt32
}
struct GoldenManEntry: Decodable {
    let gen_id: UInt64
    let manifest: XCLoomHotPatchChainStore.GenerationManifest?
}
struct GoldenInventory: Decodable {
    let generations: [GoldenManEntry]
    let objects: [String: UInt64]
}
struct GoldenQuota: Decodable {
    let max_retained_generations: Int
    let max_store_bytes: UInt64
}
struct GoldenGcPlan: Decodable {
    let kept_generations: [UInt64]
    let evict_generations: [UInt64]
    let kept_objects: [String]
    let evict_objects: [String]
}
struct GoldenGcCase: Decodable {
    let name: String
    let head: XCLoomHotPatchChainStore.HeadState
    let inventory: GoldenInventory
    let quota: GoldenQuota
    let expected: GoldenGcPlan
}
struct GoldenHeadDecodeCase: Decodable {
    let name: String
    let raw_json: String
    let expect_valid: Bool
    let expected_next_gen_id: UInt64?
}
struct GoldenManifestValidateCase: Decodable {
    let name: String
    let manifest: XCLoomHotPatchChainStore.GenerationManifest
    let expect_valid: Bool
}
struct GoldenSuite: Decodable {
    let constants: GoldenConstants
    let cold_launch: [GoldenColdCase]
    let replay_truncate: [GoldenTruncCase]
    let mark_healthy: [GoldenMarkHealthyCase]
    let gc: [GoldenGcCase]
    let head_decode: [GoldenHeadDecodeCase]
    let manifest_validate: [GoldenManifestValidateCase]
}

let goldenData = try! Data(contentsOf: tmpRoot.appendingPathComponent("golden_vectors.json"))
let suite = try! JSONDecoder().decode(GoldenSuite.self, from: goldenData)
expect(suite.constants.schema_version == XCLoomHotPatchChainStore.schemaVersion, "schema_version parity")
expect(suite.constants.max_patch_shas_per_generation == XCLoomHotPatchChainStore.maxPatchShasPerGeneration, "max_patch_shas_per_generation parity")
expect(suite.constants.default_max_crashes_before_rollback == XCLoomHotPatchChainStore.defaultMaxCrashesBeforeRollback, "default_max_crashes_before_rollback parity")
for c in suite.cold_launch {
    let got = XCLoomHotPatchChainStore.planColdLaunch(
        head: c.input.head.toSwift(),
        bundleBuildId: c.input.bundle_build_id,
        currentGenManifest: c.input.current_gen_manifest,
        lastHealthyManifest: c.input.last_healthy_manifest,
        minNextGenId: c.input.min_next_gen_id,
        defaultMaxCrashes: c.input.default_max_crashes
    )
    let exp = XCLoomHotPatchChainStore.ColdLaunchDecision(
        nextHead: c.expected.next_head,
        outcome: c.expected.outcome.toSwift(),
        needsGc: c.expected.needs_gc
    )
    expect(got == exp, "golden cold_launch mismatch for \(c.name): got=\(got) exp=\(exp)")
}
for c in suite.replay_truncate {
    let got = XCLoomHotPatchChainStore.planReplayTruncate(
        head: c.input.head,
        bundleBuildId: c.input.bundle_build_id,
        currentManifest: c.input.current_manifest,
        throughPatchGen: c.input.through_patch_gen,
        minNextGenId: c.input.min_next_gen_id
    )
    let exp = c.expected.map {
        XCLoomHotPatchChainStore.ReplayTruncateDecision(
            nextHead: $0.next_head,
            outcome: $0.outcome.toSwift(),
            needsGc: $0.needs_gc
        )
    }
    expect(got == exp, "golden replay_truncate mismatch for \(c.name): got=\(String(describing: got)) exp=\(String(describing: exp))")
}
for c in suite.mark_healthy {
    let got = XCLoomHotPatchChainStore.planMarkHealthy(
        head: c.head,
        genId: c.gen_id,
        manifestVerified: c.manifest_verified
    )
    expect(got == c.expected, "golden mark_healthy mismatch for \(c.name)")
}
for c in suite.gc {
    var genMap: [UInt64: XCLoomHotPatchChainStore.GenerationManifest?] = [:]
    for entry in c.inventory.generations {
        genMap[entry.gen_id] = entry.manifest
    }
    let got = XCLoomHotPatchChainStore.planGc(
        head: c.head,
        generations: genMap,
        objects: c.inventory.objects,
        quota: .init(maxRetainedGenerations: c.quota.max_retained_generations, maxStoreBytes: c.quota.max_store_bytes)
    )
    expect(
        got.keptGenerations == Set(c.expected.kept_generations)
            && got.evictGenerations == c.expected.evict_generations
            && got.keptObjects == Set(c.expected.kept_objects)
            && got.evictObjects == c.expected.evict_objects,
        "golden gc mismatch for \(c.name)"
    )
}
for c in suite.head_decode {
    let parsed = try! JSONDecoder().decode(XCLoomHotPatchChainStore.HeadState.self, from: Data(c.raw_json.utf8))
    expect(parsed.isValid == c.expect_valid, "golden head_decode validity mismatch for \(c.name)")
    if let expNext = c.expected_next_gen_id {
        expect(parsed.nextGenId == expNext, "golden head_decode next_gen_id mismatch for \(c.name)")
    }
}
for c in suite.manifest_validate {
    expect(c.manifest.isValid == c.expect_valid, "golden manifest_validate mismatch for \(c.name)")
}

print("KERNEL_HARDENING_OK")
"#;
    fs::write(&main_swift, driver).unwrap();

    let branch_c = td.path().join("xcloom_branch_runtime.c");
    let branch_o = td.path().join("xcloom_branch_runtime.o");
    fs::write(
        &branch_c,
        include_str!("../../../xcloom-branches/runtime/branch_runtime.c"),
    )
    .unwrap();
    let cc = std::process::Command::new("/usr/bin/xcrun")
        .args(["clang", "-c", "-O2", "-fno-objc-arc", "-x", "objective-c"])
        .arg(&branch_c)
        .arg("-o")
        .arg(&branch_o)
        .output()
        .expect("compile branch_runtime.c for macos kernel test");
    assert!(
        cc.status.success(),
        "compiling branch_runtime.c for macos kernel test failed:\n{}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let build = std::process::Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-swift-version",
            "6",
            "-DDEBUG",
            "-framework",
            "Foundation",
            "-framework",
            "Security",
            "-framework",
            "Network",
            "-framework",
            "CryptoKit",
            "-framework",
            "QuartzCore",
            "-lcompression",
            "-lobjc",
        ])
        .arg(&kernel_swift)
        .arg(&main_swift)
        .arg(&branch_o)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("compile hot_kernel_swift test harness");
    assert!(
        build.status.success(),
        "compiling hot_kernel_swift test harness failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let agent_state = td.path().join("agent_state");
    fs::create_dir_all(&agent_state).unwrap();
    let env_secret: String = (0u8..16)
        .map(|i| format!("{:02x}", i.wrapping_mul(19).wrapping_add(7)))
        .collect();
    let run = std::process::Command::new(&bin)
        .env("TEST_TMP_DIR", td.path())
        .env("XCLOOM_CTOR_LOG", &ctor_log_path)
        .env("XCLOOM_AGENT_STATE_DIR", &agent_state)
        .env("XCLOOM_TUNNEL_URL", "https://relay.example.com")
        .env("XCLOOM_ROOM_ID", "rm_env_initial")
        .env("XCLOOM_ROOM_TOKEN", "rtk_env")
        .env("XCLOOM_PAIR_SECRET", &env_secret)
        .output()
        .expect("run hot_kernel_swift test harness");
    assert!(
        run.status.success(),
        "hot_kernel_swift test harness failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("KERNEL_HARDENING_OK"));

    // Cross-language on-disk typed JSON round-trip: deserialize Swift-written `HEAD.json` and
    // `generations/1/manifest.json` directly through canonical Rust `HeadState` /
    // `GenerationManifest` types and verify `.validate()` passes!
    let store_dir = td.path().join("parity_root/store");
    let head_raw = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &store_dir.join("HEAD.json"),
        xcloom_pack::generation_store::MAX_HEAD_JSON_BYTES as u64,
        Some(&store_dir),
    )
    .expect("read Swift HEAD.json");
    let head_str = std::str::from_utf8(&head_raw).expect("Swift HEAD.json utf-8");
    let head: xcloom_pack::generation_store::HeadState =
        serde_json::from_str(head_str).expect("deserialize Swift HEAD.json as Rust HeadState");
    head.validate()
        .expect("Swift HEAD.json must satisfy Rust HeadState::validate");
    assert_eq!(head.schema_version, 1);
    assert_eq!(head.bundle_build_id, "parity-build-1");
    assert_eq!(head.current_gen, 1);
    assert_eq!(head.last_healthy_gen, 0);
    assert_eq!(head.launch_crash_count, 0);
    assert_eq!(
        head.rollback_stage,
        xcloom_pack::generation_store::RollbackStage::None
    );
    assert_eq!(head.max_crashes_before_rollback, 3);
    assert_eq!(head.next_gen_id, 2);

    let man_raw = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &store_dir.join("generations/1/manifest.json"),
        xcloom_pack::generation_store::MAX_MANIFEST_JSON_BYTES as u64,
        Some(&store_dir),
    )
    .expect("read Swift manifest.json");
    let man_str = std::str::from_utf8(&man_raw).expect("Swift manifest.json utf-8");
    let manifest: xcloom_pack::generation_store::GenerationManifest = serde_json::from_str(man_str)
        .expect("deserialize Swift manifest.json as Rust GenerationManifest");
    manifest
        .validate()
        .expect("Swift manifest.json must satisfy Rust GenerationManifest::validate");
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.gen_id, 1);
    assert_eq!(manifest.bundle_build_id, "parity-build-1");
    assert_eq!(
        manifest.code_uuid.as_deref(),
        Some("11111111-2222-3333-4444-AABBCCDDEEFF")
    );
    let code_sha = manifest
        .code_object_sha
        .as_deref()
        .expect("code_object_sha");
    let res_sha = manifest
        .resource_object_sha
        .as_deref()
        .expect("resource_object_sha");
    assert!(store_dir.join("objects").join(code_sha).is_file());
    assert!(store_dir.join("objects").join(res_sha).is_file());
    assert_eq!(manifest.patch_shas.len(), 1);
    assert!(store_dir
        .join("objects")
        .join(&manifest.patch_shas[0])
        .is_file());
}

// T1: compiles standalone Swift `XCLOOM_HOT_KERNEL_SWIFT` WITHOUT `branch_runtime.c` (mirroring
// `xcloom device export-agent` in Xcode `ENABLE_DEBUG_DYLIB = YES` targets) linking a real
// `@rpath/StandaloneHost.debug.dylib`, proving `currentHostMachOUUID()` and
// `XCLoomHotAgent.shared.currentBaselineUuid` resolve `<Exec>.debug.dylib`'s UUID matching host
// `xcloom_core::macho::resolve_executable_code_uuid`.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn standalone_swift_resolves_debug_dylib_companion_uuid_without_branch_runtime() {
    use std::process::Command;
    use std::time::Duration;
    use xcloom_core::process_guard::output_within;

    let td = TempDir::new().unwrap();
    let dbg_c = td.path().join("dbg.c");
    let dbg_dylib = td.path().join("StandaloneHost.debug.dylib");
    fs::write(
        &dbg_c,
        "int xcloom_standalone_dbg_entry(void) { return 42; }\n",
    )
    .unwrap();

    let mut cc = Command::new("/usr/bin/clang");
    cc.args([
        "-dynamiclib",
        "-install_name",
        "@rpath/StandaloneHost.debug.dylib",
        "-o",
    ])
    .arg(&dbg_dylib)
    .arg(&dbg_c);
    let cc_out = output_within(
        cc,
        Duration::from_secs(30),
        true,
        "clang StandaloneHost.debug.dylib",
    )
    .expect("compile StandaloneHost.debug.dylib");
    assert!(
        cc_out.status.success(),
        "compiling StandaloneHost.debug.dylib failed:\n{}",
        String::from_utf8_lossy(&cc_out.stderr)
    );

    let kernel_swift = td.path().join("XCLoomHotKernel.swift");
    let main_swift = td.path().join("main.swift");
    let host_bin = td.path().join("StandaloneHost");
    fs::write(&kernel_swift, XCLOOM_HOT_KERNEL_SWIFT).unwrap();
    fs::write(
        &main_swift,
        r#"
import Foundation

@_silgen_name("xcloom_standalone_dbg_entry")
func xcloom_standalone_dbg_entry() -> Int32

let rtldDef = UnsafeMutableRawPointer(bitPattern: -2)
guard dlsym(rtldDef, "xcloom_branch_host_uuid") == nil else {
    fputs("FAIL: xcloom_branch_host_uuid must not be linked in standalone Swift oracle\n", stderr)
    exit(2)
}
guard xcloom_standalone_dbg_entry() == 42 else {
    fputs("FAIL: debug dylib entry returned unexpected value\n", stderr)
    exit(3)
}
guard let resolved = XCLoomColdLaunchBranchConfig.currentHostMachOUUID(), !resolved.isEmpty else {
    fputs("FAIL: currentHostMachOUUID returned nil or empty\n", stderr)
    exit(4)
}
let agentUuid = XCLoomHotAgent.shared.currentBaselineUuid
guard agentUuid == resolved else {
    fputs("FAIL: XCLoomHotAgent.currentBaselineUuid (\(agentUuid)) != currentHostMachOUUID (\(resolved))\n", stderr)
    exit(5)
}
print("SWIFT_UUID=\(resolved)")
"#,
    )
    .unwrap();

    let mut swiftc = Command::new("/usr/bin/xcrun");
    swiftc
        .args([
            "swiftc",
            "-swift-version",
            "6",
            "-DDEBUG",
            "-framework",
            "Foundation",
            "-framework",
            "Security",
            "-framework",
            "Network",
            "-framework",
            "CryptoKit",
            "-framework",
            "QuartzCore",
            "-lcompression",
            "-Xlinker",
            "-rpath",
            "-Xlinker",
            "@executable_path",
        ])
        .arg(&dbg_dylib)
        .arg(&kernel_swift)
        .arg(&main_swift)
        .arg("-o")
        .arg(&host_bin);
    let build_out = output_within(
        swiftc,
        Duration::from_secs(90),
        true,
        "swiftc StandaloneHost",
    )
    .expect("compile StandaloneHost");
    assert!(
        build_out.status.success(),
        "compiling StandaloneHost failed:\n{}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    let stub_only_uuid = xcloom_core::macho::parse_macho_uuids(&host_bin)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .uuid;
    let host_identity = xcloom_core::macho::resolve_executable_code_uuid(&host_bin).unwrap();
    assert_eq!(host_identity.code_image_path, dbg_dylib);
    assert_ne!(host_identity.code_uuid, stub_only_uuid);

    let mut run = Command::new(&host_bin);
    run.env("HOME", td.path())
        .env("XCLOOM_AGENT_STATE_DIR", td.path().join("agent_state"))
        .env("XCLOOM_LAN_DISABLE", "1");
    let run_out = output_within(run, Duration::from_secs(15), true, "run StandaloneHost")
        .expect("run StandaloneHost");
    assert!(
        run_out.status.success(),
        "StandaloneHost failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        stdout.contains(&format!("SWIFT_UUID={}", host_identity.code_uuid)),
        "expected SWIFT_UUID={}, got:\n{stdout}",
        host_identity.code_uuid
    );
}

#[test]
fn exported_runner_project_has_debug_and_release_and_a_shared_test_scheme() {
    let tmp = TempDir::new().unwrap();
    let exported = export_xctest_runner_project(tmp.path(), "dev.acme", "TEAM12345").unwrap();
    let pbx = fs::read_to_string(&exported.xcodeproj_path).unwrap();
    assert_eq!(pbx.matches("name = Debug;").count(), 3, "{pbx}");
    assert_eq!(pbx.matches("name = Release;").count(), 3, "{pbx}");
    assert_eq!(pbx.matches("defaultConfigurationName = Debug;").count(), 3);
    assert!(pbx.contains("SWIFT_ACTIVE_COMPILATION_CONDITIONS = DEBUG;"));
    assert_eq!(pbx.matches("DEVELOPMENT_TEAM = TEAM12345;").count(), 6);
    assert_eq!(
        pbx.matches("PRODUCT_BUNDLE_IDENTIFIER = \"dev.acme.XCLoomDeviceRunnerUITests\";")
            .count(),
        2
    );
    for list in [
        "buildConfigurations = (A81000000000000000000000, A80000000000000000000000);",
        "buildConfigurations = (A81000010000000000000001, A80000010000000000000001);",
        "buildConfigurations = (A81000020000000000000002, A80000020000000000000002);",
    ] {
        assert!(pbx.contains(list), "missing {list}");
    }
    let scheme = fs::read_to_string(exported.root_dir.join(
        "XCLoomDeviceRunner.xcodeproj/xcshareddata/xcschemes/XCLoomDeviceRunnerUITests.xcscheme",
    ))
    .unwrap();
    assert!(scheme.contains("<TestAction buildConfiguration = \"Debug\""));
    assert!(scheme.contains("BlueprintIdentifier = \"A60000020000000000000002\""));
}

#[test]
fn device_e2ee_client_sends_d2h_direction_header_on_chunk_puts() {
    let e2ee = include_str!("../../runtime/hot_agent_e2ee_client.swift");
    assert!(
        e2ee.contains("public static let directionHeader = \"x-xcloom-direction\""),
        "hot_agent_e2ee_client.swift must declare x-xcloom-direction header constant matching deploy/cloudflare-relay"
    );
    assert!(
        e2ee.contains("public static let directionDeviceToHost = \"d2h\""),
        "hot_agent_e2ee_client.swift must declare d2h direction value matching deploy/cloudflare-relay"
    );
    let upload_start = e2ee
        .find("private func uploadChunksConcurrently(")
        .expect("uploadChunksConcurrently must exist");
    let upload_body = &e2ee[upload_start..];
    assert!(
        upload_body.contains("Self.directionHeader: Self.directionDeviceToHost"),
        "uploadChunksConcurrently must attach X-XCLoom-Direction: d2h on chunk PUT requests"
    );
    assert_eq!(
        upload_body.matches("extraHeaders: dirHeaders").count(),
        2,
        "both initial and sliding-window chunk PUT tasks must send dirHeaders"
    );
}

#[test]
fn edge_handle_repro_scrubber_ffi_matches_exact_rust_3arg_1arg_c_abi() {
    let handle = include_str!("../../runtime/hot_agent_edge_handle.swift");
    let fn_start = handle
        .find("public func scrubJsonBytes(")
        .expect("scrubJsonBytes must exist");
    let fn_end = handle[fn_start..]
        .find("public func freezeBlackbox(")
        .map(|off| fn_start + off)
        .expect("freezeBlackbox must follow scrubJsonBytes");
    let body = &handle[fn_start..fn_end];

    // Exact 3-arg ScrubFn returning heap pointer and 1-arg FreeFn matching crates/xcloom-repro/src/ffi.rs.
    assert!(
        body.contains("UnsafePointer<UInt8>?,")
            && body.contains("UnsafeMutablePointer<UInt>?")
            && body.contains(") -> UnsafeMutablePointer<UInt8>?"),
        "ScrubFn must match 3-arg Rust ABI (const uint8_t*, size_t, size_t*) -> uint8_t*:\n{body}"
    );
    assert!(
        body.contains("typealias FreeFn = @convention(c) (UnsafeMutablePointer<UInt8>?) -> Void"),
        "FreeFn must match 1-arg Rust ABI (uint8_t*) -> void:\n{body}"
    );
    assert!(
        body.contains("defer { freeFn(ptr) }"),
        "allocated FFI buffer must always be freed even when outLen == 0"
    );
    // Regression guard: ensure the broken 4-arg -> Int32 / 2-arg signatures never return.
    assert!(
        !body.contains(") -> Int32"),
        "broken 4-arg -> Int32 FFI cast must not exist in scrubJsonBytes"
    );
    assert!(
        !body.contains("(UnsafeMutablePointer<UInt8>?, Int) -> Void"),
        "broken 2-arg FreeFn FFI cast must not exist in scrubJsonBytes"
    );
}

#[test]
fn hot_agent_swiftui_accessibility_tree_and_action_dispatch_contract() {
    let core = include_str!("../../runtime/hot_agent_core.swift");
    let boot = XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C;

    // 1. C bootstrap enables SwiftUI _UIHostingView.accessibilityEnabled when VoiceOver is off.
    assert!(
        boot.contains("int xcloom_swiftui_enable_accessibility(void *hosting_view_ptr)")
            && boot.contains("$s7SwiftUI14_UIHostingViewC20accessibilityEnabledSbvgTj")
            && boot.contains("$s7SwiftUI14_UIHostingViewC20accessibilityEnabledSbvsTj")
            && boot.contains("$s7SwiftUI14_UIHostingViewC30updateAccessibilityEnvironmentyyF"),
        "bootstrap C bridge must enable SwiftUI _UIHostingView accessibility when VoiceOver is off"
    );

    // 2. Swift walker extracts accessibilityIdentifier via ObjC selector fallback (SwiftUI.AccessibilityNode
    //    does not conform to UIAccessibilityIdentification in Swift's existential witness table),
    //    enables SwiftUI accessibility on UIHostingView/PlatformViewHost, walks automationElements,
    //    and preserves the underlying axObject on CollectedForegroundElement.
    for marker in [
        "Selector((\"accessibilityIdentifier\"))",
        "xcloom_swiftui_enable_accessibility",
        "obj.automationElements",
        "roleName.contains(\"UIHostingView\") || roleName.contains(\"PlatformViewHost\")",
        "let axObject: NSObject?",
        "traits.contains(.searchField)",
        "if rawTarget.hasPrefix(\"id:\")",
        "if rawTarget.hasPrefix(\"label~:\")",
        "if rawTarget.hasPrefix(\"label:\")",
        "hitTestCollectedElement(at:",
        "if let axObj = matched.axObject {",
        "if axObj.accessibilityActivate() {",
    ] {
        assert!(
            core.contains(marker),
            "hot_agent_core.swift missing SwiftUI accessibility marker `{marker}`"
        );
    }
}

/// Runtime files in `XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT` order. Every `.swift` file under
/// `runtime/hot_agent_*` must be listed here and embedded, so a split file cannot drop out.
const HOT_AGENT_PARTS: [(&str, &str); 18] = [
    (
        "hot_agent_core.swift",
        include_str!("../../runtime/hot_agent_core.swift"),
    ),
    (
        "hot_agent_kernel_state.swift",
        include_str!("../../runtime/hot_agent_kernel_state.swift"),
    ),
    (
        "hot_agent_crash_recorder.swift",
        include_str!("../../runtime/hot_agent_crash_recorder.swift"),
    ),
    (
        "hot_agent_branches.swift",
        include_str!("../../runtime/hot_agent_branches.swift"),
    ),
    (
        "hot_agent_tunnel_lifecycle.swift",
        include_str!("../../runtime/hot_agent_tunnel_lifecycle.swift"),
    ),
    (
        "hot_agent_link.swift",
        include_str!("../../runtime/hot_agent_link.swift"),
    ),
    (
        "hot_agent_e2ee_client.swift",
        include_str!("../../runtime/hot_agent_e2ee_client.swift"),
    ),
    (
        "hot_agent_resource_manifest.swift",
        include_str!("../../runtime/hot_agent_resource_manifest.swift"),
    ),
    (
        "hot_agent_resource_router.swift",
        include_str!("../../runtime/hot_agent_resource_router.swift"),
    ),
    (
        "hot_agent_edge_handle.swift",
        include_str!("../../runtime/hot_agent_edge_handle.swift"),
    ),
    (
        "hot_agent_dev_style.swift",
        include_str!("../../runtime/hot_agent_dev_style.swift"),
    ),
    (
        "hot_agent_dev_overlay.swift",
        include_str!("../../runtime/hot_agent_dev_overlay.swift"),
    ),
    (
        "hot_agent_dev_controller.swift",
        include_str!("../../runtime/hot_agent_dev_controller.swift"),
    ),
    (
        "hot_agent_dev_sheets.swift",
        include_str!("../../runtime/hot_agent_dev_sheets.swift"),
    ),
    (
        "hot_agent_dev_pin.swift",
        include_str!("../../runtime/hot_agent_dev_pin.swift"),
    ),
    (
        "hot_agent_dev_pin_queue.swift",
        include_str!("../../runtime/hot_agent_dev_pin_queue.swift"),
    ),
    (
        "hot_agent_bento_ui.swift",
        include_str!("../../runtime/hot_agent_bento_ui.swift"),
    ),
    (
        "hot_agent_pair_code.swift",
        include_str!("../../runtime/hot_agent_pair_code.swift"),
    ),
];

/// The kernel and overlay sources are slices of the single embedded agent source, so a binary
/// carries the runtime Swift (about 0.93 MB) once instead of once per constant and crate.
#[test]
fn kernel_and_overlay_sources_are_slices_of_the_one_embedded_copy() {
    let all = XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT;
    assert_eq!(XCLOOM_HOT_KERNEL_SWIFT.as_ptr(), all.as_ptr());
    assert_eq!(
        XCLOOM_DEV_OVERLAY_SWIFT.as_ptr() as usize,
        all.as_ptr() as usize + XCLOOM_HOT_KERNEL_SWIFT.len() + 1
    );
    assert_eq!(
        XCLOOM_HOT_KERNEL_SWIFT.len() + 1 + XCLOOM_DEV_OVERLAY_SWIFT.len(),
        all.len()
    );
    assert_eq!(&all[XCLOOM_HOT_KERNEL_SWIFT.len()..][..1], "\n");
    assert!(XCLOOM_HOT_KERNEL_SWIFT
        .as_bytes()
        .as_ptr_range()
        .contains(&XCLOOM_HOT_RESOURCE_ROUTER_SWIFT.as_ptr()));
}

#[test]
fn hot_agent_swift_embeds_every_runtime_part_in_order() {
    let joined = HOT_AGENT_PARTS
        .iter()
        .map(|(_, src)| *src)
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT, joined);
    let join_parts = |parts: &[(&str, &str)]| {
        parts
            .iter()
            .map(|(_, src)| *src)
            .collect::<Vec<_>>()
            .join("\n")
    };
    // The first nine files are the kernel, the rest the overlay.
    assert_eq!(XCLOOM_HOT_KERNEL_SWIFT, join_parts(&HOT_AGENT_PARTS[..9]));
    assert_eq!(
        XCLOOM_HOT_RESOURCE_ROUTER_SWIFT,
        join_parts(&HOT_AGENT_PARTS[7..9])
    );
    assert_eq!(XCLOOM_DEV_OVERLAY_SWIFT, join_parts(&HOT_AGENT_PARTS[9..]));

    let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("runtime");
    let mut on_disk: Vec<String> = std::fs::read_dir(&runtime)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("hot_agent_") && n.ends_with(".swift"))
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = HOT_AGENT_PARTS.iter().map(|(n, _)| n.to_string()).collect();
    listed.sort();
    assert_eq!(
        on_disk, listed,
        "every runtime/hot_agent_*.swift file must be embedded"
    );

    // The `.dev` UI parts sit inside the overlay's `#if DEBUG` and each closes its own UIKit guard.
    for (name, src) in HOT_AGENT_PARTS.iter().filter(|(n, _)| {
        matches!(
            *n,
            "hot_agent_dev_style.swift"
                | "hot_agent_dev_overlay.swift"
                | "hot_agent_dev_controller.swift"
                | "hot_agent_dev_sheets.swift"
                | "hot_agent_dev_pin.swift"
                | "hot_agent_dev_pin_queue.swift"
                | "hot_agent_bento_ui.swift"
        )
    }) {
        assert_eq!(
            src.matches("#if canImport(UIKit) && !os(watchOS)").count(),
            1,
            "{name} must open exactly one UIKit guard"
        );
        assert!(
            src.trim_end().ends_with("#endif"),
            "{name} must close its UIKit guard"
        );
    }
}

#[test]
fn dev_overlay_motion_and_materials_go_through_the_style_module() {
    // Reduce Motion and Reduce Transparency are applied in hot_agent_dev_style.swift, so the other
    // `.dev` UI files must not start springs, blurs, glass or sheet animations of their own.
    let compact = |src: &str| src.split_whitespace().collect::<String>();
    let style = compact(
        HOT_AGENT_PARTS
            .iter()
            .find(|(n, _)| *n == "hot_agent_dev_style.swift")
            .expect("hot_agent_dev_style.swift present")
            .1,
    );
    assert!(style.contains("UIView.animate(springDuration:"));
    for (name, src) in HOT_AGENT_PARTS.iter().filter(|(n, _)| {
        matches!(
            *n,
            "hot_agent_dev_overlay.swift"
                | "hot_agent_dev_controller.swift"
                | "hot_agent_dev_sheets.swift"
                | "hot_agent_dev_pin.swift"
                | "hot_agent_dev_pin_queue.swift"
                | "hot_agent_bento_ui.swift"
                | "hot_agent_pair_code.swift"
        )
    }) {
        let src = compact(src);
        for raw in [
            "UIView.animate(springDuration:",
            "UIBlurEffect(",
            "UIGlassEffect(",
            "UIColorEffect(",
            ".animateChanges",
        ] {
            assert!(
                !src.contains(raw),
                "{name} uses `{raw}` directly; go through XCLoomDevMotion or XCLoomDevMaterial"
            );
        }
    }
    for marker in [
        "UIAccessibility.isReduceMotionEnabled",
        "UIAccessibility.isReduceTransparencyEnabled",
        "UIAccessibility.reduceTransparencyStatusDidChangeNotification",
        "viewController.modalTransitionStyle=isReduced?.crossDissolve:.coverVertical",
        "view.reservedRegions(kind:.division,options:.includeInactive)",
        "view.reservedRegions(kind:.occlusion)",
    ] {
        assert!(
            style.contains(marker),
            "hot_agent_dev_style.swift missing `{marker}`"
        );
    }

    // The pin composer is measured and placed in its pane (one side of a fold): it never rests
    // below the pane or the keyboard, and the placement math gets the pane, not the screen.
    let pin = compact(
        HOT_AGENT_PARTS
            .iter()
            .find(|(n, _)| *n == "hot_agent_dev_pin.swift")
            .expect("hot_agent_dev_pin.swift present")
            .1,
    );
    for marker in [
        "composer.bottomAnchor.constraint(lessThanOrEqualTo:guide.bottomAnchor,constant:-8)",
        "composer.bottomAnchor.constraint(lessThanOrEqualTo:keyboardLayoutGuide.topAnchor,constant:-8)",
        "letpane=capsuleGuide.region",
        "lettargetWidth=composerWidth(in:pane)",
        "privatefunccomposerWidth(inpane:CGRect)->CGFloat{min(600,max(240,pane.width-24))}",
        "XCLoomDevComposerPlacement.resolve(pane:pane,",
        // An exit interrupted by a new circle must not hide the composer that circle showed.
        "guard!self.composerVisibleelse{return}self.composer.isHidden=true",
    ] {
        assert!(pin.contains(marker), "hot_agent_dev_pin.swift missing `{marker}`");
    }
    assert!(
        !pin.contains("composer.bottomAnchor.constraint(equalTo:keyboardLayoutGuide.topAnchor"),
        "the composer must not be pinned to the whole view's keyboard guide"
    );

    // The fold card behaves like a form sheet: a modal card (pairing, busy send) ignores the
    // backdrop, and the card is placed again on every layout so a fold or rotation moves it.
    let sheets = compact(
        HOT_AGENT_PARTS
            .iter()
            .find(|(n, _)| *n == "hot_agent_dev_sheets.swift")
            .expect("hot_agent_dev_sheets.swift present")
            .1,
    );
    let tap_at = sheets
        .find("@objcprivatefunconBackdropTap(){")
        .expect("onBackdropTap");
    let tap = &sheets[tap_at..];
    let modal_at = tap
        .find("ifpresentedViewController.isModalInPresentation{delegate?.presentationControllerDidAttemptToDismiss?(self)return}")
        .expect("onBackdropTap must honor isModalInPresentation");
    let dismiss_at = tap
        .find("presentedViewController.dismiss(animated:true)")
        .expect("onBackdropTap dismisses");
    assert!(
        modal_at < dismiss_at,
        "isModalInPresentation must be checked before dismissing"
    );
    for marker in [
        "privateletregion:XCLoomDevFoldCardTransitioning.RegionProvider",
        "lettarget=region(",
        "overridefuncviewWillTransition(tosize:CGSize,withcoordinator:UIViewControllerTransitionCoordinator)",
    ] {
        assert!(
            sheets.contains(marker),
            "hot_agent_dev_sheets.swift missing `{marker}`"
        );
    }
}

#[test]
fn hot_agent_runtime_hardening_invariants() {
    let core = include_str!("../../runtime/hot_agent_core.swift");
    let branches = include_str!("../../runtime/hot_agent_branches.swift");
    let pin = include_str!("../../runtime/hot_agent_dev_pin.swift");
    let edge = include_str!("../../runtime/hot_agent_edge_handle.swift");
    let controller = include_str!("../../runtime/hot_agent_dev_controller.swift");
    let ocr = include_str!("../../runtime/xcloom_ocr.swift");
    let runner = include_str!("../../runtime/xctest_runner.swift");

    // P0-4: zero setenv/unsetenv/getenv in the assembled Swift runtime (CFNetwork / background threads
    // read exclusively from the NSLock-protected XCLoomRuntimeConfigStore).
    for (name, src) in HOT_AGENT_PARTS {
        assert!(
            !src.contains("setenv(") && !src.contains("unsetenv(") && !src.contains("getenv("),
            "{name} must not call setenv/unsetenv/getenv directly (use XCLoomRuntimeConfigStore)"
        );
    }
    assert!(core.contains("final class XCLoomRuntimeConfigStore"));

    // P0-1: safe JSON serialization helpers in all three Swift runtime targets.
    assert!(core.contains("func xcSafeJSONData("));
    assert!(core.contains("JSONSerialization.isValidJSONObject("));
    assert!(ocr.contains("JSONSerialization.isValidJSONObject("));
    assert!(runner.contains("JSONSerialization.isValidJSONObject("));

    // P0-2: exact SwiftUI _UIHostingView & ViewGraph verification before raw swiftcall.
    assert!(core.contains("static func isSwiftUIHostingViewClass("));
    assert!(core.contains("static func unwrapSwiftUIViewGraphObject("));
    assert!(core.contains("static func findGraphObject("));

    // P0-3: bounded accessibility walk with cycle detection.
    assert!(controller.contains("hitWalkMaxAxChildren"));
    assert!(controller.contains("seenAxIds"));

    // P1-5: no format-string interpolation in NSLog.
    assert!(!core.contains("NSLog(\"[XCLoomHotAgent] cannot persist \\("));
    assert!(!branches.contains("NSLog(\"[XCLoomHotAgent] cannot write \\("));

    // P1-8 & P2: bounded JSON scrub recursion, locked isRecordingEnabled, safe Dictionary init.
    assert!(edge.contains("maxScrubDepth"));
    assert!(edge.contains("private var _isRecordingEnabled"));
    assert!(!pin.contains("Dictionary(uniqueKeysWithValues:"));
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn device_hot_agent_negative_fixtures_zero_crash_oracle() {
    let tmp = TempDir::new().unwrap();
    let agent_swift = tmp.path().join("XCLoomDeviceAppHotAgent.swift");
    write_device_app_hot_agent_swift(&agent_swift).unwrap();

    let harness_swift = tmp.path().join("HardeningOracleMain.swift");
    let harness_bin = tmp.path().join("HardeningOracleMain");
    let harness_src = r##"import Foundation
import CryptoKit
import Network
import SwiftUI
import AppKit
import ObjectiveC.runtime

final class FakeViewGraph {}

final class FakeHostingWithNilGraph {
    var viewGraph: FakeViewGraph? = nil
    var viewGraphHost: FakeHostBox? = nil
}

final class FakeHostBox {
    var viewGraph: Any? = nil
}

final class FakeHostingWithValueGraph {
    var viewGraph: Int = 42
}

final class FakeHostingWithNSNullGraph {
    var viewGraph: AnyObject = NSNull()
}

final class FakeHostingWithWrongClassGraph {
    var viewGraph: FakeViewGraph = FakeViewGraph()
}

final class MyCustomUIHostingView: NSObject {}

final class PureSwiftNotNSObject {}

final class RecordingSceneDelegate: NSObject {
    @objc var openCalls = 0
    @objc var connectCalls = 0
    @objc func scene(_ scene: AnyObject?, openURLContexts contexts: NSSet?) {
        openCalls += 1
    }
    @objc func scene(_ scene: AnyObject?, willConnectToSession session: AnyObject?, options: AnyObject?) {
        connectCalls += 1
    }
}

final class FakeSceneWithProxyDelegate: NSObject {
    @objc var delegate: AnyObject?
    init(delegate: AnyObject?) {
        self.delegate = delegate
    }
}

final class RecordingProtocolClient: NSObject, URLProtocolClient, @unchecked Sendable {
    private let lock = NSLock()
    private var stopped = false
    private var _beforeStop = 0
    private var _afterStop = 0

    var callbacksBeforeStop: Int { lock.withLock { _beforeStop } }
    var callbacksAfterStop: Int { lock.withLock { _afterStop } }

    func markStopped() {
        lock.withLock { stopped = true }
    }

    private func record() {
        lock.withLock {
            if stopped {
                _afterStop += 1
            } else {
                _beforeStop += 1
            }
        }
    }

    func urlProtocol(_ protocol: URLProtocol, wasRedirectedTo request: URLRequest, redirectResponse response: URLResponse) { record() }
    func urlProtocol(_ protocol: URLProtocol, cachedResponseIsValid cachedResponse: CachedURLResponse) { record() }
    func urlProtocol(_ protocol: URLProtocol, didReceive response: URLResponse, cacheStoragePolicy policy: URLCache.StoragePolicy) { record() }
    func urlProtocol(_ protocol: URLProtocol, didLoad data: Data) { record() }
    func urlProtocolDidFinishLoading(_ protocol: URLProtocol) { record() }
    func urlProtocol(_ protocol: URLProtocol, didFailWithError error: Error) { record() }
    func urlProtocol(_ protocol: URLProtocol, didReceive challenge: URLAuthenticationChallenge) { record() }
    func urlProtocol(_ protocol: URLProtocol, didCancel challenge: URLAuthenticationChallenge) { record() }
}

@main
struct HardeningOracleMain {
    nonisolated(unsafe) static var failures = 0

    static func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            print("ok \(name)")
        } else {
            failures += 1
            print("FAIL \(name) \(detail())")
        }
    }

    static func main() async {
        // P0-1: xcSafeJSONData rejects NaN/Infinity without throwing NSInvalidArgumentException.
        check("json-rejects-nan", xcSafeJSONData(["v": Double.nan]) == nil)
        check("json-rejects-pos-inf", xcSafeJSONData(["v": Double.infinity]) == nil)
        check("json-rejects-neg-inf", xcSafeJSONData(["v": -Double.infinity]) == nil)
        check("json-accepts-sanitized", xcSafeJSONData(["v": xcFinite(Double.nan), "r": XCLoomDevPinLimits.finiteRectDict(.infinite)]) != nil)
        check("finite-rect-null", xcFiniteRect(.null) == .zero && xcFiniteRect(.infinite) == .zero)
        let badArtifact = await XCLoomHotAgent.shared.pushOrQueueDeviceArtifact(
            payload: ["bad": Double.nan],
            outboxPrefix: "bad_artifact"
        )
        check("artifact-rejects-nan-safely", !badArtifact.pushedOnline && badArtifact.outboxPath == nil)

        // P0-2: findGraphObject never bridges Optional.none to NSNull, rejects non-SwiftUI types,
        // AND positively resolves a real Apple SwiftUI ViewGraph from NSHostingView.
        check("mirror-optional-none-nil", XCLoomHotAgent.findGraphObject(FakeHostingWithNilGraph()) == nil)
        let nestedNil = FakeHostingWithNilGraph()
        nestedNil.viewGraphHost = FakeHostBox()
        check("mirror-nested-optional-none-nil", XCLoomHotAgent.findGraphObject(nestedNil) == nil)
        check("mirror-value-type-nil", XCLoomHotAgent.findGraphObject(FakeHostingWithValueGraph()) == nil)
        check("mirror-nsnull-nil", XCLoomHotAgent.findGraphObject(FakeHostingWithNSNullGraph()) == nil)
        check("mirror-wrong-class-nil", XCLoomHotAgent.findGraphObject(FakeHostingWithWrongClassGraph()) == nil)
        check("fake-uihostingview-rejected", !XCLoomHotAgent.isSwiftUIHostingViewClass(MyCustomUIHostingView.self))
        let realGraphFound: Bool = await MainActor.run {
            let hosting = NSHostingView(rootView: Text("hi"))
            return XCLoomHotAgent.findGraphObject(hosting) != nil
        }
        check("mirror-real-swiftui-viewgraph-found", realGraphFound)

        // P0-4: concurrent XCLoomRuntimeConfigStore writes vs URLProtocol reads never race or crash.
        let store = XCLoomRuntimeConfigStore.shared
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                for i in 0..<400 {
                    if i % 2 == 0 {
                        store.updateBranchRouting(
                            activeBranchId: .some("branch-\(i)"),
                            apiBaseUrl: .some("https://pr-\(i).preview.example"),
                            branchBackendUrl: .some("https://pr-\(i).preview.example"),
                            apiRewriteHosts: .some(["api.example.com", "*.staging.example.com"])
                        )
                    } else {
                        store.clearBranchRouting()
                    }
                }
            }
            for _ in 0..<4 {
                group.addTask {
                    let testURL = URL(string: "https://api.example.com/v1/orders")!
                    for _ in 0..<400 {
                        if let base = XCLoomHotAgentApiRewriteProtocol.activeApiBaseUrl() {
                            _ = XCLoomHotAgentApiRewriteProtocol.isHostAllowedForApiRewrite(testURL, apiBase: base)
                        }
                    }
                }
            }
        }
        store.clearBranchRouting()
        check("config-store-concurrent-safe", store.apiBaseUrl == nil && store.apiRewriteHosts.isEmpty)

        // P0-5: URLProtocol startLoading/stopLoading delivers ZERO URLProtocolClient callbacks after stopLoading().
        let listenerQueue = DispatchQueue(label: "oracle.urlproto.server")
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: 0)
        let listener = try! NWListener(using: params)
        let boundPort: UInt16 = await withCheckedContinuation { cont in
            let resumed = NSLock()
            nonisolated(unsafe) var didResume = false
            listener.stateUpdateHandler = { st in
                if case .ready = st, let p = listener.port?.rawValue, p > 0 {
                    let should = resumed.withLock { () -> Bool in
                        if didResume { return false }
                        didResume = true
                        return true
                    }
                    if should { cont.resume(returning: p) }
                }
            }
            listener.newConnectionHandler = { conn in
                conn.start(queue: listenerQueue)
                conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
                    let hdr = Data("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 65536\r\n\r\n".utf8)
                    let chunk = Data(repeating: 0x41, count: 4096)
                    conn.send(content: hdr + chunk, completion: .contentProcessed { _ in
                        for step in 1...6 {
                            listenerQueue.asyncAfter(deadline: .now() + .milliseconds(step * 8)) {
                                conn.send(content: chunk, completion: .contentProcessed { _ in
                                    if step == 6 { conn.cancel() }
                                })
                            }
                        }
                    })
                }
            }
            listener.start(queue: listenerQueue)
        }
        let streamReq = URLRequest(url: URL(string: "http://127.0.0.1:\(boundPort)/stream")!)
        let preClient = RecordingProtocolClient()
        let preStopped = XCLoomHotAgentApiRewriteProtocol(request: streamReq, cachedResponse: nil, client: preClient)
        preStopped.stopLoading()
        preClient.markStopped()
        preStopped.startLoading()
        preStopped.stopLoading()

        let liveClient = RecordingProtocolClient()
        let liveProto = XCLoomHotAgentApiRewriteProtocol(request: streamReq, cachedResponse: nil, client: liveClient)
        liveProto.startLoading()
        for _ in 0..<100 where liveClient.callbacksBeforeStop == 0 {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        liveProto.stopLoading()
        liveClient.markStopped()
        liveProto.stopLoading()
        try? await Task.sleep(nanoseconds: 80_000_000)
        listener.cancel()
        check(
            "urlprotocol-zero-callbacks-after-stop",
            preClient.callbacksAfterStop == 0 && liveClient.callbacksBeforeStop > 0 && liveClient.callbacksAfterStop == 0,
            "pre=\(preClient.callbacksAfterStop) before=\(liveClient.callbacksBeforeStop) after=\(liveClient.callbacksAfterStop)"
        )

        // P1-1: wholeSeconds clamps non-finite/negative/huge values.
        check("whole-seconds-hardened",
              XCLoomDevPinLimits.wholeSeconds(.nan) == 0
              && XCLoomDevPinLimits.wholeSeconds(.infinity) == 0
              && XCLoomDevPinLimits.wholeSeconds(-.infinity) == 0
              && XCLoomDevPinLimits.wholeSeconds(1e25) == 86_400
              && XCLoomDevPinLimits.wholeSeconds(42.8) == 42)

        // P1-4: non-zero startIndex Data slices work cleanly in decryptFrameNoCommit & sliceChunks.
        let client = try! XCLoomEdgeTunnelClient(
            relayUrl: "http://127.0.0.1:8787",
            roomId: "rm_slice_test",
            roomToken: "rtk_slice_test",
            pairSecret: "abcdefghijklmnopqrstuvwxyz012345",
            pinnedHostPubkeyB64: nil
        )
        let key = SymmetricKey(size: .bits256)
        let plaintext = Data("hello-nonzero-start-index".utf8)
        let sealed = try! client.sealFrame(key: key, direction: 0x01, frameKind: 0x01, seq: 1, partIdx: 0, plaintext: plaintext)
        var paddedSealed = Data([0x11, 0x22, 0x33, 0x44, 0x55])
        paddedSealed.append(sealed)
        let slicedSealed = paddedSealed.dropFirst(5)
        check("slice-has-nonzero-start", slicedSealed.startIndex == 5)
        let opened = try? client.decryptFrameNoCommit(
            key: key,
            direction: 0x01,
            frameKind: 0x01,
            seq: 1,
            partIdx: 0,
            ciphertextAndTag: slicedSealed
        )
        check("decrypt-nonzero-start-ok", opened == plaintext)

        // Chunk slicing on non-zero startIndex Data slice (simulating incompressible dropFirst slice in pushPayload).
        var rawBig = Data([0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03])
        let payloadBody = Data((0..<1000).map { UInt8(($0 * 73 + 19) & 0xff) })
        rawBig.append(payloadBody)
        let slicedPayload = rawBig.dropFirst(7)
        check("chunk-slice-nonzero-start", slicedPayload.startIndex == 7)
        let chunks = XCLoomEdgeTunnelClient.sliceChunks(from: slicedPayload, chunkSize: 128)
        let joined = chunks.reduce(into: Data()) { $0.append($1) }
        check("chunk-slice-roundtrip", joined == payloadBody && chunks.count == 8)

        // P1-6 & P0-2: XCLoomSceneURLHook skips non-NSObject & real NSProxy classes/instances without sending isKindOfClass:.
        XCLoomSceneURLHook.hookDelegateClass(PureSwiftNotNSObject.self)
        XCLoomSceneURLHook.hookDelegateSetter(on: PureSwiftNotNSObject.self)
        let proxyCls: AnyClass = objc_allocateClassPair(NSProxy.self, "XCLoomOracleTestProxy", 0)!
        objc_registerClassPair(proxyCls)
        typealias AllocFn = @convention(c) (AnyClass, Selector) -> Unmanaged<AnyObject>
        let allocSel = Selector(("alloc"))
        let allocImp = method_getImplementation(class_getClassMethod(NSProxy.self, allocSel)!)
        let proxyObj = unsafeBitCast(allocImp, to: AllocFn.self)(proxyCls, allocSel).takeRetainedValue()
        XCLoomSceneURLHook.hookDelegateClass(proxyCls)
        XCLoomSceneURLHook.hookDelegateSetter(on: proxyCls)
        XCLoomSceneURLHook.hookDelegate(of: proxyObj)
        let fakeScene = FakeSceneWithProxyDelegate(delegate: proxyObj)
        XCLoomSceneURLHook.hookDelegate(of: fakeScene)
        XCLoomSceneURLHook.hookDelegateSetter(on: FakeSceneWithProxyDelegate.self)
        fakeScene.delegate = proxyObj
        XCLoomSceneURLHook.hookDelegateClass(RecordingSceneDelegate.self)
        let del = RecordingSceneDelegate()
        del.perform(XCLoomSceneURLHook.openURLContextsSelector, with: nil, with: nil)
        typealias ConnectImp = @convention(c) (AnyObject, Selector, AnyObject?, AnyObject?, AnyObject?) -> Void
        if let m = class_getInstanceMethod(RecordingSceneDelegate.self, XCLoomSceneURLHook.willConnectSelector) {
            let fn = unsafeBitCast(method_getImplementation(m), to: ConnectImp.self)
            fn(del, XCLoomSceneURLHook.willConnectSelector, nil, nil, nil)
            fn(del, XCLoomSceneURLHook.willConnectSelector, nil, nil, proxyObj)
        }
        check("scene-hook-nil-and-nsproxy-safe", del.openCalls == 0 && del.connectCalls == 2)

        // P1-7: XCLoomPairCode.proposedFieldText rejects out-of-bounds NSRange without throwing NSRangeException.
        check("pair-range-nsnotfound", XCLoomPairCode.proposedFieldText(current: "123", range: NSRange(location: NSNotFound, length: 0), replacement: "4") == nil)
        check("pair-range-oob-loc", XCLoomPairCode.proposedFieldText(current: "123", range: NSRange(location: 99, length: 1), replacement: "4") == nil)
        check("pair-range-oob-len", XCLoomPairCode.proposedFieldText(current: "123", range: NSRange(location: 1, length: 99), replacement: "4") == nil)
        check("pair-range-valid", XCLoomPairCode.proposedFieldText(current: "123", range: NSRange(location: 1, length: 1), replacement: "9") == "193")

        // P1-8 / P1-2: deeply nested JSON + nested JSON-in-string fail CLOSED at maxScrubDepth without leaking secrets.
        let deepMarker = "deep-placeholder-value-one"
        let topAuthMarker = "top-auth-placeholder-value"
        var deepObj: [String: Any] = ["token": deepMarker]
        for i in 0..<80 {
            deepObj = ["lvl_\(i)": deepObj]
        }
        deepObj["authorization"] = "Bearer \(topAuthMarker)"
        let deepJson = try! JSONSerialization.data(withJSONObject: deepObj)
        let (scrubbedDeep, redactedDeep) = XCLoomDeviceFlightRecorder.shared.scrubJsonBytes(deepJson)
        let scrubbedStr = String(decoding: scrubbedDeep, as: UTF8.self)
        check(
            "scrub-deep-json-fail-closed",
            !scrubbedDeep.isEmpty
                && redactedDeep >= 2
                && !scrubbedStr.contains(topAuthMarker)
                && !scrubbedStr.contains(deepMarker)
                && scrubbedStr.contains("XCLOOM_REDACTED_MAX_DEPTH"),
            "redacted=\(redactedDeep)"
        )

        let nestedMarker = "nested-placeholder-value-two"
        var nestedStr = "{\"secret\":\"\(nestedMarker)\"}"
        for _ in 0..<8 {
            let wrapped = try! JSONSerialization.data(withJSONObject: ["s": nestedStr])
            nestedStr = String(decoding: wrapped, as: UTF8.self)
        }
        var deepWithEmbedded: [String: Any] = ["embedded": nestedStr]
        for i in 0..<40 {
            deepWithEmbedded = ["d_\(i)": deepWithEmbedded]
        }
        let nestedData = try! JSONSerialization.data(withJSONObject: deepWithEmbedded)
        let (scrubbedNested, _) = XCLoomDeviceFlightRecorder.shared.scrubJsonBytes(nestedData)
        let scrubbedNestedStr = String(decoding: scrubbedNested, as: UTF8.self)
        check(
            "scrub-deep-json-strings-fail-closed",
            !scrubbedNested.isEmpty
                && !scrubbedNestedStr.contains(nestedMarker)
                && scrubbedNestedStr.contains("XCLOOM_REDACTED_MAX_DEPTH")
        )

        // Also hit scrubStringValue's own depth >= maxScrubDepth branch (container depth 31 -> string at depth 32).
        let limitMarker = "atlimit-placeholder-value-three"
        var stringAtLimit: [String: Any] = ["sse_data": "{\"secret\":\"\(limitMarker)\"}"]
        for i in 0..<31 {
            stringAtLimit = ["k_\(i)": stringAtLimit]
        }
        let limitData = try! JSONSerialization.data(withJSONObject: stringAtLimit)
        let (scrubbedLimit, _) = XCLoomDeviceFlightRecorder.shared.scrubJsonBytes(limitData)
        let scrubbedLimitStr = String(decoding: scrubbedLimit, as: UTF8.self)
        check(
            "scrub-string-at-depth-limit-fail-closed",
            !scrubbedLimitStr.contains(limitMarker)
                && scrubbedLimitStr.contains("XCLOOM_REDACTED_MAX_DEPTH")
        )

        // P2: Int.max milliseconds sleep does not overflow-trap.
        let gate = XCLoomTunnelLifecycleGate()
        let sleeper = Task { await gate.sleep(milliseconds: Int.max) }
        try? await Task.sleep(nanoseconds: 10_000_000)
        sleeper.cancel()
        await sleeper.value
        check("lifecycle-sleep-intmax-no-overflow", true)

        if failures > 0 {
            exit(1)
        }
    }
}
"##;
    fs::write(&harness_swift, harness_src).unwrap();

    let compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-swift-version",
            "6",
            "-DDEBUG",
            "-parse-as-library",
            "-o",
        ])
        .arg(&harness_bin)
        .arg(&agent_swift)
        .arg(&harness_swift)
        .output()
        .expect("invoke macosx swiftc for hardening oracle");
    assert!(
        compile.status.success(),
        "compiling HardeningOracleMain failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&harness_bin)
        .env("XCLOOM_AGENT_STATE_DIR", tmp.path().join("agent_state"))
        .env(
            "XCLOOM_BRANCHES_STATE_DIR",
            tmp.path().join("branches_state"),
        )
        .env("XCLOOM_CHUNK_CACHE_DIR", tmp.path().join("chunk_cache"))
        .output()
        .expect("run HardeningOracleMain");
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "HardeningOracleMain failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let passed = stdout.lines().filter(|l| l.starts_with("ok ")).count();
    assert_eq!(passed, 29, "stdout:\n{stdout}");
}

#[test]
fn validate_repro_staticlib_path_trims_and_rejects_symlinks_and_dirs() {
    let td = TempDir::new().unwrap();
    let lib = td.path().join("librepro.a");
    fs::write(&lib, b"!<arch>\n").unwrap();

    assert_eq!(validate_repro_staticlib_path("   ").unwrap(), None);
    assert_eq!(
        validate_repro_staticlib_path(&format!("  {}  ", lib.display())).unwrap(),
        Some(lib.clone())
    );
    assert!(validate_repro_staticlib_path(&td.path().display().to_string()).is_err());
    #[cfg(unix)]
    {
        let sym = td.path().join("sym.a");
        std::os::unix::fs::symlink(&lib, &sym).unwrap();
        assert!(validate_repro_staticlib_path(&sym.display().to_string()).is_err());
    }
}

#[test]
fn ios_runtime_sources_sha256_is_deterministic_and_sensitive_to_branch_runtime() {
    let a = ios_runtime_sources_sha256("int a(void) { return 1; }");
    let a2 = ios_runtime_sources_sha256("int a(void) { return 1; }");
    let b = ios_runtime_sources_sha256("int a(void) { return 2; }");
    assert_eq!(a.len(), 64);
    assert_eq!(a, a2);
    assert_ne!(a, b);
}

fn strip_swift_line_comments(src: &str) -> String {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn extract_swift_func_body<'a>(src: &'a str, signature: &str) -> &'a str {
    let start = src
        .find(signature)
        .unwrap_or_else(|| panic!("expected Swift declaration `{signature}`"));
    let tail = &src[start..];
    let mut open_brace = None;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in tail.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => {
                if open_brace.is_none() {
                    open_brace = Some(idx);
                }
                depth += 1;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if open_brace.is_some() && depth == 0 {
                    return &tail[..=idx];
                }
            }
            _ => {}
        }
    }
    panic!("unclosed brace while extracting Swift body for `{signature}`");
}

#[test]
fn hot_kernel_and_dev_overlay_enforce_zero_interference_and_passive_window_contracts() {
    // 1. Zero-UI `libXCLoomHotKernel.dylib` (`--no-overlay`):
    //    `hot_agent_branches.swift` intentionally hooks `UIScene` delegates via
    //    `class_addMethod`/`method_setImplementation`, while the hot kernel must have ZERO
    //    `UIApplication.sendEvent` swizzling, ZERO `method_exchangeImplementations`, ZERO
    //    `makeKeyAndVisible`, ZERO `UIWindow`, and ZERO `CADisplayLink`.
    let kernel_code = strip_swift_line_comments(XCLOOM_HOT_KERNEL_SWIFT);
    for banned in [
        "sendEvent(_:)",
        "method_exchangeImplementations",
        "makeKeyAndVisible",
        "class XCLoomDevEdgeHandleWindow",
        "UIWindow(",
        "XCLoomDevShakeMonitor",
        "CADisplayLink",
    ] {
        assert!(
            !kernel_code.contains(banned),
            "XCLOOM_HOT_KERNEL_SWIFT code must not contain `{banned}`"
        );
    }

    // 2. Optional `libXCLoomDevOverlay.dylib` stays passive while idle:
    //    - Never calls `makeKeyAndVisible` (attaches via `win.isHidden = false`).
    //    - `canBecomeKey` returns `ctrl.interactionMode != .passthrough`.
    //    - `hitTest(_:with:)` returns `nil` when outside the docked handle in `.passthrough`.
    //    - `URLSessionConfiguration` swizzling is opt-in via `installSessionHooksIfOptedIn()`.
    //    - Shake observer forwards original `sendEvent` before checking `.motionShake`.
    let overlay_code = strip_swift_line_comments(XCLOOM_DEV_OVERLAY_SWIFT);
    assert!(
        !overlay_code.contains("makeKeyAndVisible"),
        "XCLOOM_DEV_OVERLAY_SWIFT must never steal key window via makeKeyAndVisible"
    );
    for required in [
        "public override var canBecomeKey: Bool",
        "return ctrl.interactionMode != .passthrough",
        "win.isHidden = false",
        "XCLoomHotAgentApiRewriteProtocol.installSessionHooksIfOptedIn()",
    ] {
        assert!(
            overlay_code.contains(required),
            "XCLOOM_DEV_OVERLAY_SWIFT missing passive-window invariant `{required}`"
        );
    }

    let hit_test_body = extract_swift_func_body(
        &overlay_code,
        "public override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView?",
    );
    let hit_test_norm = hit_test_body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        hit_test_norm
            .contains("guard ctrl.handleAcceptsTouch(atWindowPoint: point) else { return nil }"),
        "hitTest must pass through touches outside the docked handle: {hit_test_norm}"
    );

    let send_event_body = extract_swift_func_body(
        &overlay_code,
        "func xcloom_devOverlaySendEvent(_ event: UIEvent)",
    );
    let forward_pos = send_event_body
        .find("xcloom_devOverlaySendEvent(event)")
        .expect("sendEvent observer must forward original sendEvent");
    let shake_pos = send_event_body
        .find("handleShakeEvent()")
        .expect("sendEvent observer must only trigger shake handler");
    assert!(
        forward_pos < shake_pos,
        "sendEvent observer must forward original UIEvent unmodified before observing shake"
    );
}

#[test]
fn two_layer_thin_stub_and_kernel_a2_bridge_contracts_align() {
    for required in [
        "XCLoomCodeDylibRelPath",
        "xcloom_app_main",
        "objc_setHook_getImageName",
        "xcloom_pre_get_image_name_hook",
        "xcloom_post_get_image_name_hook",
        "xcloom_two_layer_select_code_dylib",
        "xcloom_two_layer_report_code_load_failure",
        "xcloom_two_layer_active_code_path",
        "xcloom_two_layer_gen0_code_path",
        "xcloom_two_layer_active_gen_id",
        "RTLD_NOW | RTLD_GLOBAL",
    ] {
        assert!(
            XCLOOM_TWO_LAYER_STUB_C.contains(required),
            "XCLOOM_TWO_LAYER_STUB_C missing required contract token `{required}`"
        );
    }

    for required in [
        "xcloom_two_layer_select_code_dylib",
        "xcloom_two_layer_report_code_load_failure",
        "xcloom_two_layer_mark_healthy",
        "xcloom_two_layer_active_code_path",
        "beginTwoLayerCodeLaunch",
        "materializeCodeDylib",
        "failClosedToGen0AfterCodeLoadFailure",
    ] {
        assert!(
            XCLOOM_HOT_KERNEL_SWIFT.contains(required),
            "XCLOOM_HOT_KERNEL_SWIFT missing required two-layer A2 bridge token `{required}`"
        );
    }
}

#[test]
fn resource_manifest_host_uuid_scans_mh_execute_not_image_zero() {
    let manifest_src = include_str!("../../runtime/hot_agent_resource_manifest.swift");
    let core_src = include_str!("../../runtime/hot_agent_core.swift");
    let fn_body = extract_swift_func_body(manifest_src, "func xcloomResolveHostMachOUUID()");
    assert!(
        !fn_body.contains("_dyld_get_image_header(0)"),
        "xcloomResolveHostMachOUUID must not assume image 0 is the host executable"
    );
    for required in [
        "xcloom_two_layer_active_code_path",
        "xcloom_branch_host_uuid",
        "_dyld_image_count()",
        "UInt32(MH_EXECUTE)",
        "xcloomMachHeaderLinksDebugDylib",
        "xcloomResourceExtractMachOUUID",
    ] {
        assert!(
            fn_body.contains(required),
            "xcloomResolveHostMachOUUID missing `{required}` in:\n{fn_body}"
        );
    }
    let core_body = extract_swift_func_body(core_src, "func currentHostMachOUUID()");
    assert!(
        core_body.contains("xcloomResolveHostMachOUUID()"),
        "hot_agent_core.swift must delegate currentHostMachOUUID() to the single canonical resolver:\n{core_body}"
    );
    let router_body =
        extract_swift_func_body(manifest_src, "func xcloomResourceRouterHostMachOUUID()");
    assert!(
        router_body.contains("xcloomResolveHostMachOUUID()"),
        "xcloomResourceRouterHostMachOUUID() must delegate to xcloomResolveHostMachOUUID():\n{router_body}"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn resource_manifest_host_uuid_matches_rust_under_dyld_insert_libraries() {
    let td = tempfile::tempdir().unwrap();
    let host_src = td.path().join("host.swift");
    let host_bin = td.path().join("host_app");
    fs::write(
        &host_src,
        "import Foundation\nimport Darwin\nif let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), \"xcloom_test_print_uuid\") {\n    let fn = unsafeBitCast(sym, to: (@convention(c) () -> Void).self)\n    fn()\n}\n",
    )
    .unwrap();

    let dylib_src = td.path().join("injected.swift");
    let dylib_bin = td.path().join("libInjectedAgent.dylib");
    let manifest = include_str!("../../runtime/hot_agent_resource_manifest.swift");
    fs::write(
        &dylib_src,
        format!(
            "{manifest}\n@_cdecl(\"xcloom_test_print_uuid\")\npublic func xcloomTestPrintUuid() {{\n    let u = xcloomResourceRouterHostMachOUUID()\n    print(\"UUID:\\(u)\")\n    fflush(stdout)\n}}\n"
        ),
    )
    .unwrap();

    let st1 = Command::new("xcrun")
        .args(["swiftc", "-Onone", "-o"])
        .arg(&host_bin)
        .arg(&host_src)
        .status()
        .expect("spawn xcrun swiftc for host");
    assert!(st1.success(), "swiftc failed to build host executable");

    let st2 = Command::new("xcrun")
        .args([
            "swiftc",
            "-Onone",
            "-DXCLOOM_RESOURCE_ROUTER_STANDALONE",
            "-emit-library",
            "-o",
        ])
        .arg(&dylib_bin)
        .arg(&dylib_src)
        .status()
        .expect("spawn xcrun swiftc for injected dylib");
    assert!(st2.success(), "swiftc failed to build injected dylib");

    let expected_host_uuid = xcloom_core::macho::resolve_executable_code_uuid(&host_bin)
        .expect("host binary must have LC_UUID")
        .code_uuid;
    let dylib_uuid = xcloom_core::macho::parse_macho_uuids(&dylib_bin)
        .expect("parse injected dylib LC_UUID")
        .into_iter()
        .next()
        .expect("dylib binary must have LC_UUID")
        .uuid;
    assert_ne!(
        expected_host_uuid, dylib_uuid,
        "test fixture host and injected dylib must have distinct LC_UUIDs"
    );

    let out = Command::new(&host_bin)
        .env("DYLD_INSERT_LIBRARIES", &dylib_bin)
        .output()
        .expect("run host executable under DYLD_INSERT_LIBRARIES");
    assert!(
        out.status.success(),
        "host exited non-zero: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let reported = stdout
        .lines()
        .find_map(|l| l.strip_prefix("UUID:"))
        .unwrap_or_else(|| panic!("missing UUID: line in stdout: {stdout:?}"));
    assert_eq!(
        reported, expected_host_uuid,
        "under DYLD_INSERT_LIBRARIES, Swift resolver must return host MH_EXECUTE UUID ({expected_host_uuid}), NOT injected dylib UUID ({dylib_uuid})"
    );
}
