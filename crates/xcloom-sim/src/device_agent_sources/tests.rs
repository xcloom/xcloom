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

// T1: runs the real `xcrun swiftc`, `clang` and `nm` (docs/testing.md, "Which tier a test
// belongs to"). In T1 a missing iphoneos SDK fails the test instead of skipping it.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn compile_ios_device_hot_agent_dylib_builds_valid_arm64_ios_dylib() {
    let td = TempDir::new().unwrap();
    let out = td.path().join("libXCLoomRuntime.dylib");
    let compiled = compile_ios_device_hot_agent_dylib(&out, &[])
        .expect("compile iphoneos XCLoomHotAgent dylib");
    assert!(compiled.path.is_file());
    assert_eq!(compiled.arch, "arm64");
    assert!(compiled.adhoc_signed);
    assert!(compiled.bytes > 10_000);
    let nm = std::process::Command::new("/usr/bin/nm")
        .args(["-gU"])
        .arg(&out)
        .output()
        .expect("nm libXCLoomRuntime.dylib");
    assert!(nm.status.success());
    let syms = String::from_utf8_lossy(&nm.stdout);
    for required in [
        "xcloom_device_hot_agent_autostart",
        "xcloom_swiftui_invalidate_hosting_view",
        "xcloom_swiftui_invalidate_replaceable_views",
        "XCLoomHotAgent",
        "11TunnelError",
        "12TunnelStatus",
    ] {
        assert!(
            syms.contains(required),
            "compiled iphoneos libXCLoomRuntime.dylib missing `{required}`"
        );
    }
}

// T1: compiles the split `libXCLoomHotKernel.dylib` + `libXCLoomDevOverlay.dylib` pair with real
// `xcrun --sdk iphoneos swiftc` + `clang` and proves with `nm` + `otool -L` that the kernel dylib
// contains zero CADisplayLink, zero method_exchangeImplementations, zero AVFoundation linkage, and
// zero overlay UI classes while the overlay dylib links `@executable_path/Frameworks/libXCLoomHotKernel.dylib`.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn compile_ios_hot_kernel_and_dev_overlay_split_enforces_zero_intrusion_boundary() {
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
    let bin = td.path().join("kernel_check");
    fs::write(&kernel_swift, XCLOOM_HOT_KERNEL_SWIFT).unwrap();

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

// 4. Persisted ordered chain + stale baseline cleanup + 3-strike crash rollback (I3).
let oldUuid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
_ = store.stagePatchFile(baselineUuid: oldUuid, gen: 1, data: Data("old".utf8))
_ = store.commitEntry(baselineUuid: oldUuid, gen: 1, parentGen: 0, sha256: sha1, fileName: "gen_1.dylib")

let p1 = store.stagePatchFile(baselineUuid: validUuid, gen: 1, data: Data("patch1".utf8))
let p2 = store.stagePatchFile(baselineUuid: validUuid, gen: 2, data: Data("patch2".utf8))
expect(p1 != nil && p2 != nil, "staging chain patches")
expect(store.commitEntry(baselineUuid: validUuid, gen: 1, parentGen: 0, sha256: sha1, fileName: "gen_1.dylib"), "commit gen 1")
expect(store.commitEntry(baselineUuid: validUuid, gen: 2, parentGen: 1, sha256: sha2, fileName: "gen_2.dylib"), "commit gen 2")

store.pruneOtherBaselines(keeping: validUuid)
expect(!FileManager.default.fileExists(atPath: store.baselineDirURL(for: oldUuid).path), "stale baseline must be pruned")
expect(FileManager.default.fileExists(atPath: store.baselineDirURL(for: validUuid).path), "active baseline must survive")

// Simulate 3 consecutive crashes during cold-launch replay:
// Launch 1: replayInProgress false -> true (crashCount = 0), returns [1, 2]
let r1 = store.beginColdLaunchReplay(baselineUuid: validUuid)
expect(!r1.rolledBackDueToCrashes && r1.entriesToReplay.map(\.gen) == [1, 2] && r1.crashCount == 0, "launch 1 replay")
// Crash before markReplayHealthy! Launch 2 -> crashCount = 1
let r2 = store.beginColdLaunchReplay(baselineUuid: validUuid)
expect(!r2.rolledBackDueToCrashes && r2.crashCount == 1, "launch 2 replay")
// Crash again! Launch 3 -> crashCount = 2
let r3 = store.beginColdLaunchReplay(baselineUuid: validUuid)
expect(!r3.rolledBackDueToCrashes && r3.crashCount == 2, "launch 3 replay")
// Crash a 3rd time! Launch 4 -> consecutiveLaunchCrashes == 3 -> rollback & wipe!
let r4 = store.beginColdLaunchReplay(baselineUuid: validUuid)
expect(r4.rolledBackDueToCrashes && r4.entriesToReplay.isEmpty && r4.crashCount == 3, "launch 4 must roll back after 3 crashes")
expect(store.readManifest(for: validUuid) == nil, "rolled-back manifest must be wiped")

// 5. DeviceState contract check
let ds = XCLoomHotAgent.shared.currentDeviceState()
expect(ds.schemaVersion == 1, "schema_version == 1")
expect(XCLoomPatchChainMeta.isValidCanonicalUUID(ds.baselineUuid), "baseline_uuid canonical uppercase")
expect(XCLoomPatchChainMeta.isValidCanonicalUUID(ds.processEpoch), "process_epoch canonical uppercase")
expect(ds.appliedGen == 0 && !ds.foreignPatches, "clean initial device state")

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
const HOT_AGENT_PARTS: [(&str, &str); 16] = [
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

#[test]
fn hot_agent_swift_embeds_every_runtime_part_in_order() {
    let joined = HOT_AGENT_PARTS
        .iter()
        .map(|(_, src)| *src)
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT, joined);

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
