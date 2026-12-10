//! Real Swift 6 Toolchain & Cross-Language Contract Oracles for C-1 Device-Side
//! `XCLoomResourceRouter` (`libXCLoomHotKernel.dylib`).
//!
//! 1. **Golden Cross-Language Contract Oracle**: Compiles the real production Swift validator
//!    (`XCLOOM_HOT_RESOURCE_ROUTER_SWIFT`) with `xcrun --sdk macosx swiftc -swift-version 6` and
//!    runs it against `crates/xcloom-pack/tests/fixtures/resource_patch_golden.json`, asserting
//!    every wire constant matches, every positive vector passes, and all 21 negative vectors fail
//!    with the exact matching `expected_error` kind.
//! 2. **A2 Store Persistence, Rollback & UUID-Mismatch Oracle**: Compiles the real production
//!    `XCLOOM_HOT_KERNEL_SWIFT` (`XCLoomHotPatchChainStore` + `XCLoomResourceRouter`) on macOS
//!    and drives real Rust-encoded `XCLRP1` bundles through Gen 0 -> Gen 1 -> Gen 2 (tombstone +
//!    cache-busting fresh bundle dir) -> cold relaunch replay -> wrong-UUID rejection -> Gen 0
//!    rollback.
//! 3. **Real `iphonesimulator` `libXCLoomHotKernel.dylib` Symbol Oracle**: Compiles the real
//!    production `libXCLoomHotKernel.dylib` for `arm64-apple-ios17.0-simulator` and asserts
//!    exported C-ABI resolver symbols and zero `method_exchangeImplementations` references.

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tempfile::TempDir;
use xcloom_core::process_guard::output_within;
use xcloom_pack::resource_patch::{
    encode_resource_patch_bundle, LocalizedPatchScope, LocalizedTableFormat, ResourceEntryKind,
    ResourcePatchEntry, ResourcePatchManifest, ResourceTombstone, GOLDEN_BASELINE_CODE_UUID,
    RESOURCE_PATCH_SCHEMA_VERSION,
};
use xcloom_sim::device_agent_sources::{
    XCLOOM_CRASH_RECORDER_C, XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C, XCLOOM_HOT_KERNEL_SWIFT,
    XCLOOM_HOT_RESOURCE_ROUTER_SWIFT,
};

const TOOL_TIMEOUT: Duration = Duration::from_secs(120);

fn run_checked(bin: &str, args: &[String], label: &str) -> String {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    let out = output_within(cmd, TOOL_TIMEOUT, true, label)
        .unwrap_or_else(|e| panic!("{label} failed to run: {e:#}"));
    assert!(
        out.status.success(),
        "{label} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn xcrun_sdk_path(sdk: &str) -> String {
    run_checked(
        "/usr/bin/xcrun",
        &["--sdk".into(), sdk.into(), "--show-sdk-path".into()],
        &format!("xcrun --sdk {sdk} --show-sdk-path"),
    )
    .trim()
    .to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn write_bundle_info_plist(bundle_id: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{bundle_id}</string>
<key>CFBundlePackageType</key><string>BNDL</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
</dict></plist>
"#
    )
    .into_bytes()
}

#[test]
fn golden_cross_language_manifest_contract_oracle() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../xcloom-pack/tests/fixtures/resource_patch_golden.json");
    assert!(
        fixture_path.is_file(),
        "golden fixture missing: {}",
        fixture_path.display()
    );

    let td = TempDir::new().expect("tempdir");
    let router_swift = td.path().join("ResourceRouter.swift");
    let driver_swift = td.path().join("GoldenDriver.swift");
    let bin_path = td.path().join("golden_driver");

    fs::write(&router_swift, XCLOOM_HOT_RESOURCE_ROUTER_SWIFT).expect("write router swift");

    let driver_src = r#"import Foundation

func fail(_ msg: String) -> Never {
    fputs("GOLDEN_FAIL: \(msg)\n", stderr)
    exit(1)
}

@main
struct GoldenDriver {
    static func main() {
        let args = CommandLine.arguments
        guard args.count == 2 else { fail("expected path to resource_patch_golden.json") }
        let url = URL(fileURLWithPath: args[1])
        guard let raw = try? Data(contentsOf: url),
              let root = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
              let constants = root["constants"] as? [String: Any],
              let manifests = root["manifests"] as? [[String: Any]] else {
            fail("could not parse golden fixture JSON")
        }

        // 1. Exact constant parity against Rust producer.
        func checkConst(_ key: String, _ actual: UInt64) {
            guard let num = constants[key] as? NSNumber else { fail("missing constant \(key)") }
            if num.uint64Value != actual {
                fail("constant mismatch for \(key): fixture=\(num.uint64Value) swift=\(actual)")
            }
        }
        checkConst("schema_version", UInt64(XCLoomResourcePatchConstants.schemaVersion))
        checkConst("max_manifest_bytes", UInt64(XCLoomResourcePatchConstants.maxManifestBytes))
        checkConst("max_entries", UInt64(XCLoomResourcePatchConstants.maxEntries))
        checkConst("max_tombstones", UInt64(XCLoomResourcePatchConstants.maxTombstones))
        checkConst("max_files", UInt64(XCLoomResourcePatchConstants.maxFiles))
        checkConst("max_file_bytes", XCLoomResourcePatchConstants.maxFileBytes)
        checkConst("max_localized_key_bytes", UInt64(XCLoomResourcePatchConstants.maxLocalizedKeyBytes))
        checkConst("max_layers", UInt64(XCLoomResourcePatchConstants.maxActiveLayers))
        checkConst("max_stack_bytes", UInt64(XCLoomResourcePatchConstants.maxBundleBytes))

        // 2. Bidirectional CaseIterable parity between Rust ResourcePatchErrorKind and Swift XCLoomResourcePatchErrorKind.
        guard let rustErrorKinds = root["error_kinds"] as? [String] else {
            fail("missing error_kinds in golden fixture")
        }
        let rustSet = Set(rustErrorKinds)
        let swiftSet = Set(XCLoomResourcePatchErrorKind.allCases.map(\.rawValue))
        if rustSet != swiftSet {
            fail("error_kinds drift: rustOnly=\(rustSet.subtracting(swiftSet).sorted()) swiftOnly=\(swiftSet.subtracting(rustSet).sorted())")
        }

        var positiveCount = 0
        var negativeCount = 0
        for item in manifests {
            guard let name = item["name"] as? String,
                  let rawJson = item["raw_json"] as? String,
                  let expectValid = item["expect_valid"] as? Bool else {
                fail("malformed manifest test case")
            }
            let data = Data(rawJson.utf8)
            if expectValid {
                do {
                    _ = try XCLoomResourcePatchManifest.parseAndValidate(jsonData: data)
                    positiveCount += 1
                } catch {
                    fail("positive vector '\(name)' failed unexpectedly: \(error)")
                }
            } else {
                guard let expectedError = item["expected_error"] as? String else {
                    fail("negative vector '\(name)' missing expected_error")
                }
                do {
                    _ = try XCLoomResourcePatchManifest.parseAndValidate(jsonData: data)
                    fail("negative vector '\(name)' unexpectedly passed (expected '\(expectedError)')")
                } catch let err as XCLoomResourcePatchValidationError {
                    if err.kind.rawValue != expectedError {
                        fail("negative vector '\(name)' wrong error kind: got '\(err.kind.rawValue)' expected '\(expectedError)' (\(err.message))")
                    }
                    negativeCount += 1
                } catch {
                    fail("negative vector '\(name)' threw non-validation error: \(error)")
                }
            }
        }
        print("GOLDEN_OK positive=\(positiveCount) negative=\(negativeCount)")
    }
}
"#;
    fs::write(&driver_swift, driver_src).expect("write driver swift");

    let mac_sdk = xcrun_sdk_path("macosx");
    run_checked(
        "/usr/bin/xcrun",
        &[
            "--sdk".into(),
            "macosx".into(),
            "swiftc".into(),
            "-swift-version".into(),
            "6".into(),
            "-DXCLOOM_RESOURCE_ROUTER_STANDALONE".into(),
            "-parse-as-library".into(),
            "-sdk".into(),
            mac_sdk,
            router_swift.display().to_string(),
            driver_swift.display().to_string(),
            "-o".into(),
            bin_path.display().to_string(),
        ],
        "swiftc golden_driver",
    );

    let stdout = run_checked(
        &bin_path.display().to_string(),
        &[fixture_path.display().to_string()],
        "run golden_driver",
    );
    let trimmed = stdout.trim();
    assert_eq!(
        trimmed, "GOLDEN_OK positive=3 negative=21",
        "unexpected golden oracle output: {trimmed}"
    );
}

fn build_test_lproj_wire_bundle(
    dir: &Path,
    generation: u64,
    baseline_uuid: &str,
    bundle_id: &str,
    en_strings: &str,
    updated_keys: &[&str],
    deleted_keys: &[&str],
) -> Vec<u8> {
    fs::create_dir_all(dir.join("en.lproj")).expect("mkdir en.lproj");
    let info_bytes = write_bundle_info_plist(bundle_id);
    let strings_bytes = en_strings.as_bytes().to_vec();
    fs::write(dir.join("Info.plist"), &info_bytes).expect("write Info.plist");
    fs::write(dir.join("en.lproj/Localizable.strings"), &strings_bytes)
        .expect("write Localizable.strings");

    let mut file_sha256 = BTreeMap::new();
    let mut file_sizes = BTreeMap::new();
    file_sha256.insert("Info.plist".to_string(), sha256_hex(&info_bytes));
    file_sizes.insert("Info.plist".to_string(), info_bytes.len() as u64);
    file_sha256.insert(
        "en.lproj/Localizable.strings".to_string(),
        sha256_hex(&strings_bytes),
    );
    file_sizes.insert(
        "en.lproj/Localizable.strings".to_string(),
        strings_bytes.len() as u64,
    );

    let updated = updated_keys
        .iter()
        .map(|k| ResourcePatchEntry {
            source_bundle_id: bundle_id.to_string(),
            compiled_name: (*k).to_string(),
            kind: ResourceEntryKind::LocalizedStrings {
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                format: LocalizedTableFormat::Strings,
                scope: LocalizedPatchScope::Key,
            },
            artifact_rel_path: "en.lproj/Localizable.strings".to_string(),
        })
        .collect();
    let deleted = deleted_keys
        .iter()
        .map(|k| ResourceTombstone {
            source_bundle_id: bundle_id.to_string(),
            compiled_name: (*k).to_string(),
            kind: ResourceEntryKind::LocalizedStrings {
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                format: LocalizedTableFormat::Strings,
                scope: LocalizedPatchScope::Key,
            },
        })
        .collect();

    let manifest = ResourcePatchManifest {
        schema_version: RESOURCE_PATCH_SCHEMA_VERSION,
        generation,
        baseline_code_uuid: baseline_uuid.to_string(),
        updated,
        deleted,
        patch_car_rel_path: None,
        bundle_patch_car_rel_paths: BTreeMap::new(),
        lproj_rel_paths: vec!["en.lproj/Localizable.strings".to_string()],
        bundle_info_plist_rel_paths: vec!["Info.plist".to_string()],
        file_sha256,
        file_sizes,
    };
    manifest.validate().expect("test manifest valid");
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("json"),
    )
    .expect("write manifest.json");
    encode_resource_patch_bundle(dir).expect("encode XCLRP1 bundle")
}

#[test]
fn a2_store_persistence_rollback_and_uuid_mismatch_oracle() {
    let td = TempDir::new().expect("tempdir");
    let bundle_id = "dev.xcloom.a2oracle";
    let wrong_uuid = "99999999-8888-7777-6666-555555555555";

    let gen1_wire = build_test_lproj_wire_bundle(
        &td.path().join("gen1_dir"),
        1,
        GOLDEN_BASELINE_CODE_UUID,
        bundle_id,
        "\"welcome_title\" = \"Gen1 Welcome\";\n\"removable_tip\" = \"Gen1 Tip\";\n",
        &["welcome_title", "removable_tip"],
        &[],
    );
    let gen2_wire = build_test_lproj_wire_bundle(
        &td.path().join("gen2_dir"),
        2,
        GOLDEN_BASELINE_CODE_UUID,
        bundle_id,
        "\"welcome_title\" = \"Gen2 Welcome\";\n",
        &["welcome_title"],
        &["removable_tip"],
    );
    let bad_uuid_wire = build_test_lproj_wire_bundle(
        &td.path().join("gen3_bad_dir"),
        3,
        wrong_uuid,
        bundle_id,
        "\"welcome_title\" = \"Should Never Apply\";\n",
        &["welcome_title"],
        &[],
    );

    let gen1_bin = td.path().join("gen1.xclrp1");
    let gen2_bin = td.path().join("gen2.xclrp1");
    let bad_bin = td.path().join("gen3_bad.xclrp1");
    fs::write(&gen1_bin, &gen1_wire).expect("write gen1.xclrp1");
    fs::write(&gen2_bin, &gen2_wire).expect("write gen2.xclrp1");
    fs::write(&bad_bin, &bad_uuid_wire).expect("write gen3_bad.xclrp1");

    let kernel_swift = td.path().join("HotKernel.swift");
    let driver_swift = td.path().join("A2Driver.swift");
    let bootstrap_c = td.path().join("bootstrap.c");
    let crash_c = td.path().join("crash.c");
    let bootstrap_o = td.path().join("bootstrap.o");
    let crash_o = td.path().join("crash.o");
    let driver_bin = td.path().join("a2_driver");

    fs::write(&kernel_swift, XCLOOM_HOT_KERNEL_SWIFT).expect("write HotKernel.swift");
    fs::write(&bootstrap_c, XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C).expect("write bootstrap.c");
    fs::write(&crash_c, XCLOOM_CRASH_RECORDER_C).expect("write crash.c");

    let driver_src = format!(
        r#"import Foundation

func check(_ cond: Bool, _ msg: String) {{
    if !cond {{
        fputs("A2_ORACLE_FAIL: \(msg)\n", stderr)
        exit(1)
    }}
}}

func resolveLocalized(_ bundleId: String, _ table: String, _ locale: String, _ key: String) -> Bundle? {{
    let raw: UnsafeMutableRawPointer? = bundleId.withCString {{ bidPtr in
        table.withCString {{ tblPtr in
            locale.withCString {{ locPtr in
                key.withCString {{ keyPtr in
                    xcloom_resource_router_resolve_localized_bundle(bidPtr, tblPtr, locPtr, keyPtr)
                }}
            }}
        }}
    }}
    guard let ptr = raw else {{ return nil }}
    return Unmanaged<Bundle>.fromOpaque(ptr).takeRetainedValue()
}}

final class XCLoomAtomicFlag: @unchecked Sendable {{
    private let lock = NSLock()
    private var flag = false
    var isSet: Bool {{ lock.lock(); defer {{ lock.unlock() }}; return flag }}
    func set() {{ lock.lock(); flag = true; lock.unlock() }}
}}

final class XCLoomThreadSafeErrors: @unchecked Sendable {{
    private let lock = NSLock()
    private var items: [String] = []
    func append(_ s: String) {{ lock.lock(); items.append(s); lock.unlock() }}
    func snapshot() -> [String] {{ lock.lock(); defer {{ lock.unlock() }}; return items }}
}}

final class XCLoomAtomicCounter: @unchecked Sendable {{
    private let lock = NSLock()
    private var val: Int = 0
    func increment() {{ lock.lock(); val += 1; lock.unlock() }}
    func get() -> Int {{ lock.lock(); defer {{ lock.unlock() }}; return val }}
}}

@main
struct A2Driver {{
    static func main() {{
        let args = CommandLine.arguments
        check(args.count == 5, "expected rootDir gen1 gen2 badUuid")
        let storeRoot = URL(fileURLWithPath: args[1])
        let gen1Data = try! Data(contentsOf: URL(fileURLWithPath: args[2]))
        let gen2Data = try! Data(contentsOf: URL(fileURLWithPath: args[3]))
        let badData = try! Data(contentsOf: URL(fileURLWithPath: args[4]))
        let baselineUUID = "{GOLDEN_BASELINE_CODE_UUID}"
        let bundleId = "{bundle_id}"

        let store = XCLoomHotPatchChainStore(rootURL: storeRoot)
        let router = XCLoomResourceRouter.shared
        router.baselineCodeUUIDProvider = {{ baselineUUID }}
        router.resetToBaseline(triggerRedraw: false)

        // 1. Gen 0 baseline: nil passthrough & zero active overlays.
        check(!router.isActive, "expected Gen 0 inactive")
        check(resolveLocalized(bundleId, "", "en", "welcome_title") == nil, "Gen 0 must return nil")

        // 2. Apply Gen 1 persisted into A2 store via atomic stage -> commitResourceOverlay promotion.
        let r1 = try! router.applyPatchBundleData(
            gen1Data,
            expectedBaselineCodeUUID: baselineUUID,
            stageLayerDir: {{ _ in store.allocateResourceStageDir() }},
            persistStack: {{ stackBytes, stagedLayers in
                guard let committed = store.commitResourceOverlay(
                    bundleBuildId: baselineUUID,
                    resourceStackBytes: stackBytes,
                    stagedLayers: stagedLayers
                ) else {{ return nil }}
                var resolved: [String: URL] = [:]
                for layerSha in stagedLayers.keys {{
                    if let dir = store.resourceLayerDirURL(layerSha: layerSha) {{
                        resolved[layerSha] = dir
                    }}
                }}
                return (storeGenId: committed.manifest.genId, objectSha: committed.objectSha, resolvedLayerDirs: resolved)
            }},
            triggerRedraw: false
        )
        check(r1.generation == 1, "expected gen 1")
        check(r1.resourceObjectSha != nil, "expected persisted A2 object sha")
        let b1Welcome = resolveLocalized(bundleId, "", "en", "welcome_title")
        let b1Tip = resolveLocalized(bundleId, "Localizable", "en", "removable_tip")
        check(b1Welcome != nil, "Gen 1 welcome_title must resolve")
        check(b1Tip != nil, "Gen 1 removable_tip must resolve")
        check(b1Welcome!.bundleURL.path.hasPrefix(storeRoot.path), "materialized dir must live inside A2 store root, not Caches")
        check(b1Welcome!.bundleURL.path.contains("/res_layers/"), "layer must materialize under store/res_layers/<sha>")
        check(!b1Welcome!.bundleURL.path.contains("/Library/Caches/"), "must never materialize in Library/Caches")
        let gen1LayerSha = b1Welcome!.bundleURL.lastPathComponent
        check(gen1LayerSha.count == 64, "Gen 1 layer dir name must be a 64-char sha256")
        check(b1Welcome!.localizedString(forKey: "welcome_title", value: nil, table: nil) == "Gen1 Welcome", "Gen 1 welcome text")
        check(b1Tip!.localizedString(forKey: "removable_tip", value: nil, table: nil) == "Gen1 Tip", "Gen 1 tip text")
        check(resolveLocalized(bundleId, "Localizable", "en", "untouched_key") == nil, "unpatched key must return nil")

        // Promote Gen 1 to healthy via cold launch + markHealthy (simulating surviving 5s timer).
        let launchGen1 = store.beginColdLaunchReplay(baselineUuid: baselineUUID, bundleBuildId: baselineUUID)
        check(launchGen1.activeGenId == r1.storeGenerationId!, "cold launch must select Gen 1")
        check(store.markHealthy(genId: launchGen1.activeGenId), "markHealthy(Gen 1) must succeed")

        // 3. Apply Gen 2 (fresh CAS bundle URL + tombstone deleting removable_tip).
        //    Do NOT eagerly mark Gen 2 healthy so lastHealthyGen stays at Gen 1!
        let r2 = try! router.applyPatchBundleData(
            gen2Data,
            expectedBaselineCodeUUID: baselineUUID,
            stageLayerDir: {{ _ in store.allocateResourceStageDir() }},
            persistStack: {{ stackBytes, stagedLayers in
                guard let committed = store.commitResourceOverlay(
                    bundleBuildId: baselineUUID,
                    resourceStackBytes: stackBytes,
                    stagedLayers: stagedLayers
                ) else {{ return nil }}
                var resolved: [String: URL] = [:]
                for layerSha in stagedLayers.keys {{
                    if let dir = store.resourceLayerDirURL(layerSha: layerSha) {{
                        resolved[layerSha] = dir
                    }}
                }}
                return (storeGenId: committed.manifest.genId, objectSha: committed.objectSha, resolvedLayerDirs: resolved)
            }},
            triggerRedraw: false
        )
        check(r2.generation == 2, "expected gen 2")
        let headAfterGen2 = store.readHead()!
        check(headAfterGen2.currentGen == r2.storeGenerationId!, "HEAD currentGen must be Gen 2")
        check(headAfterGen2.lastHealthyGen == r1.storeGenerationId!, "live resource commit must preserve lastHealthyGen == Gen 1")
        let b2Welcome = resolveLocalized(bundleId, "", "en", "welcome_title")
        check(b2Welcome != nil, "Gen 2 welcome_title must resolve")
        check(b2Welcome!.bundleURL != b1Welcome!.bundleURL, "Gen 2 must allocate fresh per-generation Bundle URL")
        check(b2Welcome!.localizedString(forKey: "welcome_title", value: nil, table: nil) == "Gen2 Welcome", "Gen 2 welcome text")
        check(resolveLocalized(bundleId, "Localizable", "en", "removable_tip") == nil, "Gen 2 tombstoned key must return nil")

        // 4. Reject mismatched baseline_code_uuid & preserve Gen 2 state.
        var rejectedKind: String = ""
        do {{
            _ = try router.applyPatchBundleData(
                badData,
                expectedBaselineCodeUUID: baselineUUID,
                stageLayerDir: {{ _ in store.allocateResourceStageDir() }},
                persistStack: nil,
                triggerRedraw: false
            )
            check(false, "mismatched baseline_code_uuid must fail")
        }} catch let err as XCLoomResourcePatchValidationError {{
            rejectedKind = err.kind.rawValue
        }} catch {{
            check(false, "unexpected error type: \(error)")
        }}
        check(rejectedKind == "invalid_baseline_code_uuid", "wrong reject kind: \(rejectedKind)")
        let bStill = resolveLocalized(bundleId, "", "en", "welcome_title")
        check(bStill?.localizedString(forKey: "welcome_title", value: nil, table: nil) == "Gen2 Welcome", "Gen 2 must stay intact after rejected Gen 3")

        // 5. Simulate repeated cold launches directly from `store/res_layers/` — ZERO new dirs created!
        let layersRoot = store.ensureResourceLayersRootURL()!
        let layerDirsBefore = (try? FileManager.default.contentsOfDirectory(atPath: layersRoot.path)) ?? []
        for _ in 0..<2 {{
            router.resetToBaseline(triggerRedraw: false)
            check(!router.isActive, "reset before simulated cold launch")
            guard let head = store.readHead(),
                  let genManifest = store.readGenerationManifest(genId: head.currentGen),
                  let resSha = genManifest.resourceObjectSha,
                  let stackBytes = store.readVerifiedObject(sha256: resSha) else {{
                check(false, "A2 store must persist verified resourceObjectSha in HEAD generation")
                exit(1)
            }}
            let replayed = try! router.replayPersistedStackData(
                stackBytes,
                expectedBaselineCodeUUID: baselineUUID,
                materializeRoot: layersRoot,
                triggerRedraw: false
            )
            check(replayed.generation == 2, "cold launch replay must restore gen 2")
            let bReplayed = resolveLocalized(bundleId, "", "en", "welcome_title")
            check(bReplayed?.localizedString(forKey: "welcome_title", value: nil, table: nil) == "Gen2 Welcome", "replayed Gen 2 welcome")
            check(resolveLocalized(bundleId, "Localizable", "en", "removable_tip") == nil, "replayed Gen 2 tombstone")
        }}
        let layerDirsAfter = (try? FileManager.default.contentsOfDirectory(atPath: layersRoot.path)) ?? []
        check(layerDirsAfter.sorted() == layerDirsBefore.sorted(), "cold launch replay must never duplicate res_layers directories")

        // 6. A2 3-strike crash rollback ladder on resource generations:
        //    Gen 2 crashes 3 times during cold launch (never calling markHealthy) -> Rung 2 rolls back to Gen 1!
        var rolledBackPlan: XCLoomHotPatchChainStore.ReplayPlan? = nil
        for attempt in 1...4 {{
            let p = store.beginColdLaunchReplay(baselineUuid: baselineUUID, bundleBuildId: baselineUUID)
            if p.rollbackStage == .rolledBackToPreviousGen {{
                rolledBackPlan = p
                break
            }}
            check(attempt < 4, "Gen 2 must trigger Rung-2 rollback within 3 crashes")
        }}
        guard let rb = rolledBackPlan else {{
            check(false, "expected Rung-2 rollback to Gen 1")
            exit(1)
        }}
        check(rb.activeGenId == r1.storeGenerationId!, "Rung-2 rollback must restore healthy Gen 1")
        guard let rbResSha = rb.activeManifest?.resourceObjectSha,
              let rbStack = store.readVerifiedObject(sha256: rbResSha) else {{
            check(false, "Gen 1 resource stack must remain pinned after Gen 2 crash rollback")
            exit(1)
        }}
        let restoredGen1 = try! router.replayPersistedStackData(
            rbStack,
            expectedBaselineCodeUUID: baselineUUID,
            materializeRoot: layersRoot,
            triggerRedraw: false
        )
        check(restoredGen1.generation == 1, "restored generation after Rung-2 rollback must be 1")
        let bRestored1 = resolveLocalized(bundleId, "", "en", "welcome_title")
        check(bRestored1?.localizedString(forKey: "welcome_title", value: nil, table: nil) == "Gen1 Welcome", "Rung-2 rollback must restore Gen 1 text")
        // Verify tight quota keeps EXACTLY pinned Gen 1 layer (`gen1LayerSha`) while sweeping Gen 2.
        _ = store.collectGarbage(quota: XCLoomHotPatchChainStore.GcQuota(maxRetainedGenerations: 1, maxStoreBytes: 1))
        let layersAfterQuota = (try? FileManager.default.contentsOfDirectory(atPath: layersRoot.path)) ?? []
        check(layersAfterQuota == [gen1LayerSha], "tight GC after Rung-2 rollback must keep EXACTLY Gen 1 layer \(gen1LayerSha), found \(layersAfterQuota)")
        check(store.readVerifiedObject(sha256: rbResSha) != nil, "pinned Gen 1 resource stack object must remain intact under tight GC")

        // 6b. Corrupt/non-XCLRL1 stack and missing layer directory MUST fail cold-launch replay cleanly.
        do {{
            _ = try router.replayPersistedStackData(
                Data("XCLRS1\0\0legacy_garbage".utf8),
                expectedBaselineCodeUUID: baselineUUID,
                materializeRoot: layersRoot,
                triggerRedraw: false
            )
            check(false, "corrupt/non-XCLRL1 stack must fail cold-launch replay")
        }} catch {{}}
        let missingLayersRoot = storeRoot.appendingPathComponent("empty_layers_root", isDirectory: true)
        try! FileManager.default.createDirectory(at: missingLayersRoot, withIntermediateDirectories: true)
        do {{
            _ = try router.replayPersistedStackData(
                rbStack,
                expectedBaselineCodeUUID: baselineUUID,
                materializeRoot: missingLayersRoot,
                triggerRedraw: false
            )
            check(false, "missing res_layers/<sha> directory must fail cold-launch replay")
        }} catch {{}}

        // 6c. Deterministic inject + concurrent A2 GC vs applyPatchBundleData stress test (0 silently deleted layers!).
        let raceStoreRoot = storeRoot.deletingLastPathComponent().appendingPathComponent("gc_race_store", isDirectory: true)
        let raceStore = XCLoomHotPatchChainStore(rootURL: raceStoreRoot)
        let raceLayersRoot = raceStore.ensureResourceLayersRootURL()!
        let raceRouter = XCLoomResourceRouter()
        raceRouter.baselineCodeUUIDProvider = {{ baselineUUID }}
        // Inject: run aggressive GC between staging into `store/stage/` and `commitResourceOverlay`.
        let injectRes = try! raceRouter.applyPatchBundleData(
            gen1Data,
            expectedBaselineCodeUUID: baselineUUID,
            stageLayerDir: {{ _ in raceStore.allocateResourceStageDir() }},
            persistStack: {{ stackBytes, stagedLayers in
                _ = raceStore.collectGarbage(quota: XCLoomHotPatchChainStore.GcQuota(maxRetainedGenerations: 1, maxStoreBytes: 1))
                guard let committed = raceStore.commitResourceOverlay(
                    bundleBuildId: baselineUUID,
                    resourceStackBytes: stackBytes,
                    stagedLayers: stagedLayers,
                    quota: XCLoomHotPatchChainStore.GcQuota(maxRetainedGenerations: 1, maxStoreBytes: 1)
                ) else {{ return nil }}
                var resolved: [String: URL] = [:]
                for layerSha in stagedLayers.keys {{
                    if let dir = raceStore.resourceLayerDirURL(layerSha: layerSha) {{
                        resolved[layerSha] = dir
                    }}
                }}
                return (storeGenId: committed.manifest.genId, objectSha: committed.objectSha, resolvedLayerDirs: resolved)
            }},
            triggerRedraw: false
        )
        check(injectRes.resourceObjectSha != nil, "injected GC before commit must still promote staged layer cleanly")
        let injectHead = raceStore.readHead()!
        let injectGen = raceStore.readGenerationManifest(genId: injectHead.currentGen)!
        let injectStack = raceStore.readVerifiedObject(sha256: injectGen.resourceObjectSha!)!
        _ = try! raceRouter.replayPersistedStackData(
            injectStack,
            expectedBaselineCodeUUID: baselineUUID,
            materializeRoot: raceLayersRoot,
            triggerRedraw: false
        )
        // Concurrent: 30 resource applies racing against up to 120 concurrent commitEntry + tight GC ticks.
        let group = DispatchGroup()
        let bgStarted = DispatchSemaphore(value: 0)
        let raceStop = XCLoomAtomicFlag()
        let raceErrors = XCLoomThreadSafeErrors()
        let bgCommits = XCLoomAtomicCounter()
        let bgSweeps = XCLoomAtomicCounter()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {{
            defer {{ group.leave() }}
            bgStarted.signal()
            let dummy = Data("patch-bytes".utf8)
            var idx: UInt64 = 1
            while !raceStop.isSet && idx <= 120 {{
                if let sha = raceStore.putObject(dummy),
                   raceStore.commitEntry(
                       baselineUuid: baselineUUID,
                       bundleBuildId: baselineUUID,
                       gen: idx,
                       parentGen: idx - 1,
                       sha256: sha,
                       fileName: sha
                   ) {{
                    bgCommits.increment()
                }}
                _ = raceStore.collectGarbage(quota: XCLoomHotPatchChainStore.GcQuota(maxRetainedGenerations: 2, maxStoreBytes: 1))
                bgSweeps.increment()
                idx += 1
            }}
        }}
        bgStarted.wait()
        for iter in 1...30 {{
            let wire = (iter % 2 == 0) ? gen1Data : gen2Data
            do {{
                _ = try raceRouter.applyPatchBundleData(
                    wire,
                    expectedBaselineCodeUUID: baselineUUID,
                    stageLayerDir: {{ _ in raceStore.allocateResourceStageDir() }},
                    persistStack: {{ stackBytes, stagedLayers in
                        guard let committed = raceStore.commitResourceOverlay(
                            bundleBuildId: baselineUUID,
                            resourceStackBytes: stackBytes,
                            stagedLayers: stagedLayers,
                            quota: XCLoomHotPatchChainStore.GcQuota(maxRetainedGenerations: 2, maxStoreBytes: 1)
                        ) else {{ return nil }}
                        var resolved: [String: URL] = [:]
                        for layerSha in stagedLayers.keys {{
                            if let dir = raceStore.resourceLayerDirURL(layerSha: layerSha) {{
                                resolved[layerSha] = dir
                            }}
                        }}
                        return (storeGenId: committed.manifest.genId, objectSha: committed.objectSha, resolvedLayerDirs: resolved)
                    }},
                    triggerRedraw: false
                )
            }} catch {{
                raceErrors.append("iter \(iter): \(error)")
            }}
        }}
        raceStop.set()
        group.wait()
        check(raceErrors.snapshot().isEmpty, "concurrent GC + apply errors: \(raceErrors.snapshot())")
        check(bgCommits.get() > 0 && bgSweeps.get() > 0, "expected real concurrent GC overlap (bgCommits=\(bgCommits.get()), bgSweeps=\(bgSweeps.get()))")
        let finalRaceHead = raceStore.readHead()!
        let finalRaceGen = raceStore.readGenerationManifest(genId: finalRaceHead.currentGen)!
        let finalRaceStack = raceStore.readVerifiedObject(sha256: finalRaceGen.resourceObjectSha!)!
        _ = try! raceRouter.replayPersistedStackData(
            finalRaceStack,
            expectedBaselineCodeUUID: baselineUUID,
            materializeRoot: raceLayersRoot,
            triggerRedraw: false
        )

        // 7. Verify `clearResourceOverlay(preserveBootState: true)` preserves crash accounting when a patch chain exists.
        let fakePatchData = Data("fake-dylib-bytes-for-boot-state-check".utf8)
        let patchSha = store.putObject(fakePatchData)!
        check(store.commitEntry(baselineUuid: baselineUUID, bundleBuildId: baselineUUID, gen: 1, parentGen: 0, sha256: patchSha, fileName: patchSha), "commitEntry must succeed")
        let bootBeforeClear = store.beginColdLaunchReplay(baselineUuid: baselineUUID, bundleBuildId: baselineUUID)
        let bootCrash2 = store.beginColdLaunchReplay(baselineUuid: baselineUUID, bundleBuildId: baselineUUID)
        check(bootBeforeClear.activeGenId > 0 && bootCrash2.crashCount >= 1, "boot crash count must advance before clear")
        check(store.clearResourceOverlay(bundleBuildId: baselineUUID, preserveBootState: true), "clearResourceOverlay(preserveBootState: true) must succeed")
        let headPreserved = store.readHead()!
        check(headPreserved.bootInProgress, "preserveBootState must keep bootInProgress=true")
        check(headPreserved.launchCrashCount == UInt32(bootCrash2.crashCount), "preserveBootState must keep launchCrashCount intact")

        // 8. Rollback to Gen 0 clears A2 resourceObjectSha, sweeps orphan/legacy dirs and evicted `res_layers/*`, and resets router.
        let orphanLayerDir = layersRoot.appendingPathComponent(String(repeating: "f", count: 64), isDirectory: true)
        try! FileManager.default.createDirectory(at: orphanLayerDir, withIntermediateDirectories: true)
        let legacyLiveDir = store.rootDirURL.appendingPathComponent("store/live_resources/stale", isDirectory: true)
        try! FileManager.default.createDirectory(at: legacyLiveDir, withIntermediateDirectories: true)
        check(store.truncateChain(baselineUuid: baselineUUID, bundleBuildId: baselineUUID, throughGen: 0), "truncateChain to 0")
        check(store.clearResourceOverlay(bundleBuildId: baselineUUID), "clearResourceOverlay must succeed")
        _ = store.collectGarbage()
        check(!FileManager.default.fileExists(atPath: orphanLayerDir.path), "default GC must sweep unreferenced res_layers dir")
        check(!FileManager.default.fileExists(atPath: legacyLiveDir.path), "default GC must sweep legacy store/live_resources dir")
        // Promote Gen 0 as healthy (`lastHealthyGen = 0`) and run tight GC: all historical generations
        // and remaining `res_layers/*` dirs must now be swept cleanly.
        check(store.markHealthy(genId: 0), "markHealthy(genId: 0) must promote Gen 0")
        _ = store.collectGarbage(quota: XCLoomHotPatchChainStore.GcQuota(maxRetainedGenerations: 0, maxStoreBytes: 0))
        router.resetToBaseline(triggerRedraw: false)
        let afterClearHead = store.readHead()
        check(afterClearHead == nil || afterClearHead!.currentGen == 0, "Gen 0 rollback must reset currentGen to 0")
        check(resolveLocalized(bundleId, "", "en", "welcome_title") == nil, "Gen 0 rollback returns nil")
        let remainingLayers = (try? FileManager.default.contentsOfDirectory(atPath: layersRoot.path)) ?? []
        check(remainingLayers.isEmpty, "GC after Gen-0 rollback with zero retained history must sweep all res_layers dirs, found \(remainingLayers)")

        print("A2_ORACLE_OK")
    }}
}}
"#
    );
    fs::write(&driver_swift, driver_src).expect("write A2Driver.swift");

    let mac_sdk = xcrun_sdk_path("macosx");
    run_checked(
        "/usr/bin/xcrun",
        &[
            "--sdk".into(),
            "macosx".into(),
            "clang".into(),
            "-isysroot".into(),
            mac_sdk.clone(),
            "-c".into(),
            bootstrap_c.display().to_string(),
            "-o".into(),
            bootstrap_o.display().to_string(),
        ],
        "clang bootstrap.c",
    );
    run_checked(
        "/usr/bin/xcrun",
        &[
            "--sdk".into(),
            "macosx".into(),
            "clang".into(),
            "-isysroot".into(),
            mac_sdk.clone(),
            "-c".into(),
            crash_c.display().to_string(),
            "-o".into(),
            crash_o.display().to_string(),
        ],
        "clang crash.c",
    );
    run_checked(
        "/usr/bin/xcrun",
        &[
            "--sdk".into(),
            "macosx".into(),
            "swiftc".into(),
            "-swift-version".into(),
            "6".into(),
            "-DDEBUG".into(),
            "-parse-as-library".into(),
            "-sdk".into(),
            mac_sdk,
            kernel_swift.display().to_string(),
            driver_swift.display().to_string(),
            bootstrap_o.display().to_string(),
            crash_o.display().to_string(),
            "-o".into(),
            driver_bin.display().to_string(),
        ],
        "swiftc a2_driver with real XCLOOM_HOT_KERNEL_SWIFT",
    );

    let a2_store_dir = td.path().join("ApplicationSupport/XCLoomHotKernel/store");
    let stdout = run_checked(
        &driver_bin.display().to_string(),
        &[
            a2_store_dir.display().to_string(),
            gen1_bin.display().to_string(),
            gen2_bin.display().to_string(),
            bad_bin.display().to_string(),
        ],
        "run a2_driver",
    );
    assert_eq!(stdout.trim(), "A2_ORACLE_OK");
}

#[test]
fn iphonesimulator_hot_kernel_dylib_exports_and_zero_banned_symbols_oracle() {
    let td = TempDir::new().expect("tempdir");
    let sim_sdk = xcrun_sdk_path("iphonesimulator");
    let arch = xcloom_sim::host_simulator_arch().expect("host_simulator_arch");
    let triple = format!("{arch}-apple-ios17.0-simulator");

    let kernel_swift = td.path().join("HotKernel.swift");
    let bootstrap_c = td.path().join("bootstrap.c");
    let crash_c = td.path().join("crash.c");
    let bootstrap_o = td.path().join("bootstrap.o");
    let crash_o = td.path().join("crash.o");
    let dylib_path = td.path().join("libXCLoomHotKernel.dylib");

    fs::write(&kernel_swift, XCLOOM_HOT_KERNEL_SWIFT).expect("write HotKernel.swift");
    fs::write(&bootstrap_c, XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C).expect("write bootstrap.c");
    fs::write(&crash_c, XCLOOM_CRASH_RECORDER_C).expect("write crash.c");

    run_checked(
        "/usr/bin/xcrun",
        &[
            "--sdk".into(),
            "iphonesimulator".into(),
            "clang".into(),
            "-target".into(),
            triple.clone(),
            "-isysroot".into(),
            sim_sdk.clone(),
            "-c".into(),
            bootstrap_c.display().to_string(),
            "-o".into(),
            bootstrap_o.display().to_string(),
        ],
        "clang bootstrap.c (iphonesimulator)",
    );
    run_checked(
        "/usr/bin/xcrun",
        &[
            "--sdk".into(),
            "iphonesimulator".into(),
            "clang".into(),
            "-target".into(),
            triple.clone(),
            "-isysroot".into(),
            sim_sdk.clone(),
            "-c".into(),
            crash_c.display().to_string(),
            "-o".into(),
            crash_o.display().to_string(),
        ],
        "clang crash.c (iphonesimulator)",
    );
    run_checked(
        "/usr/bin/xcrun",
        &[
            "--sdk".into(),
            "iphonesimulator".into(),
            "swiftc".into(),
            "-swift-version".into(),
            "6".into(),
            "-DDEBUG".into(),
            "-target".into(),
            triple,
            "-sdk".into(),
            sim_sdk,
            "-emit-library".into(),
            "-module-name".into(),
            "XCLoomHotKernel".into(),
            "-Xlinker".into(),
            "-install_name".into(),
            "-Xlinker".into(),
            "@rpath/libXCLoomHotKernel.dylib".into(),
            kernel_swift.display().to_string(),
            bootstrap_o.display().to_string(),
            crash_o.display().to_string(),
            "-o".into(),
            dylib_path.display().to_string(),
        ],
        "swiftc libXCLoomHotKernel.dylib (iphonesimulator)",
    );

    let exported = run_checked(
        "/usr/bin/nm",
        &["-gU".into(), dylib_path.display().to_string()],
        "nm -gU libXCLoomHotKernel.dylib",
    );
    assert!(
        exported.contains("_xcloom_resource_router_resolve_bundle"),
        "missing _xcloom_resource_router_resolve_bundle export"
    );
    assert!(
        exported.contains("_xcloom_resource_router_resolve_localized_bundle"),
        "missing _xcloom_resource_router_resolve_localized_bundle export"
    );
    let undefined = run_checked(
        "/usr/bin/nm",
        &["-u".into(), dylib_path.display().to_string()],
        "nm -u libXCLoomHotKernel.dylib",
    );
    assert!(
        !undefined.contains("method_exchangeImplementations"),
        "libXCLoomHotKernel.dylib must not reference method_exchangeImplementations"
    );
}

#[test]
fn resource_router_compaction_precedence_locale_bignum_and_nil_hook_oracle() {
    let td = TempDir::new().expect("tempdir");
    let router_swift = td.path().join("ResourceRouter.swift");
    let driver_swift = td.path().join("RegressionDriver.swift");
    let bin_path = td.path().join("regression_driver");

    fs::write(&router_swift, XCLOOM_HOT_RESOURCE_ROUTER_SWIFT).expect("write router swift");
    let driver_src = r#"import Foundation
import ObjectiveC.runtime

func check(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("REG_ORACLE_FAIL: \(msg)\n", stderr)
        exit(1)
    }
}

struct Upd { let locale: String; let table: String; let scope: String; let name: String; let data: Data }
struct Tomb { let locale: String; let table: String; let scope: String; let name: String }

func stringsData(_ pairs: [String: String]) -> Data {
    Data(pairs.map { "\"\($0.key)\" = \"\($0.value)\";" }.joined(separator: "\n").utf8)
}

@main
struct RegressionDriver {
    static func main() {
        let root = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let fm = FileManager.default
        let uuid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
        let bid = "dev.xcloom.reg"
        let infoPlist = try! PropertyListSerialization.data(
            fromPropertyList: [
                "CFBundleIdentifier": "dev.xcloom.respatch.reg",
                "CFBundleDevelopmentRegion": "en",
                "CFBundlePackageType": "BNDL",
                "CFBundleInfoDictionaryVersion": "6.0",
            ],
            format: .xml,
            options: 0
        )
        var seq = 0
        func makeBundle(gen: UInt64, _ upds: [Upd], tombs: [Tomb] = []) -> Data {
            seq += 1
            let dir = root.appendingPathComponent("stage_\(seq)", isDirectory: true)
            try? fm.removeItem(at: dir)
            try! fm.createDirectory(at: dir, withIntermediateDirectories: true)
            var shaMap: [String: String] = [:]
            var sizes: [String: UInt64] = [:]
            var lprojs: [String] = []
            var updated: [[String: Any]] = []
            for u in upds {
                let rel = "\(u.locale).lproj/\(u.table).strings"
                if shaMap[rel] == nil {
                    let f = dir.appendingPathComponent(rel)
                    try! fm.createDirectory(at: f.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try! u.data.write(to: f)
                    shaMap[rel] = xcloomResourceSha256Hex(u.data)
                    sizes[rel] = UInt64(u.data.count)
                    lprojs.append(rel)
                }
                updated.append([
                    "source_bundle_id": bid,
                    "compiled_name": u.name,
                    "kind": "localized_strings",
                    "locale": u.locale,
                    "table": u.table,
                    "format": "strings",
                    "scope": u.scope,
                    "artifact_rel_path": rel,
                ])
            }
            try! infoPlist.write(to: dir.appendingPathComponent("Info.plist"))
            shaMap["Info.plist"] = xcloomResourceSha256Hex(infoPlist)
            sizes["Info.plist"] = UInt64(infoPlist.count)
            let deleted: [[String: Any]] = tombs.map {
                [
                    "source_bundle_id": bid,
                    "compiled_name": $0.name,
                    "kind": "localized_strings",
                    "locale": $0.locale,
                    "table": $0.table,
                    "format": "strings",
                    "scope": $0.scope,
                ]
            }
            let manifest: [String: Any] = [
                "schema_version": 1,
                "generation": gen,
                "baseline_code_uuid": uuid,
                "updated": updated,
                "deleted": deleted,
                "lproj_rel_paths": lprojs,
                "bundle_info_plist_rel_paths": ["Info.plist"],
                "file_sha256": shaMap,
                "file_sizes": sizes,
            ]
            try! JSONSerialization.data(withJSONObject: manifest).write(to: dir.appendingPathComponent("manifest.json"))
            let wire = try! XCLoomResourcePatchWireCodec.encodeDirectoryToBundle(dirURL: dir)
            try? fm.removeItem(at: dir)
            return wire
        }

        let baseDir = root.appendingPathComponent("base.bundle", isDirectory: true)
        for loc in ["en", "es", "es-419"] {
            let d = baseDir.appendingPathComponent("\(loc).lproj", isDirectory: true)
            try! fm.createDirectory(at: d, withIntermediateDirectories: true)
            try! stringsData(["greeting": "BASE \(loc)"]).write(to: d.appendingPathComponent("Localizable.strings"))
        }
        try! PropertyListSerialization.data(
            fromPropertyList: [
                "CFBundleIdentifier": bid,
                "CFBundleDevelopmentRegion": "en",
                "CFBundlePackageType": "BNDL",
                "CFBundleInfoDictionaryVersion": "6.0",
            ],
            format: .xml,
            options: 0
        ).write(to: baseDir.appendingPathComponent("Info.plist"))
        let baseBundle = Bundle(url: baseDir)!

        let router = XCLoomResourceRouter.shared
        router.standaloneMaterializeRootURL = root.appendingPathComponent("mat", isDirectory: true)
        router.resetToBaseline(triggerRedraw: false)

        // (a) Commit-order invariant: staging/materialization failure MUST fail BEFORE persistStack runs!
        let blocker = root.appendingPathComponent("not_a_dir")
        try! Data("x".utf8).write(to: blocker)
        var persistCalls = 0
        let sampleWire = makeBundle(gen: 1, [Upd(locale: "en", table: "Localizable", scope: "table", name: "Localizable", data: stringsData(["greeting": "ok"]))])
        do {
            _ = try router.applyPatchBundleData(
                sampleWire,
                expectedBaselineCodeUUID: uuid,
                stageLayerDir: { _ in blocker },
                persistStack: { _, _ in
                    persistCalls += 1
                    return (storeGenId: 1, objectSha: String(repeating: "a", count: 64), resolvedLayerDirs: [:])
                },
                triggerRedraw: false
            )
            check(false, "apply into regular file blocker must fail")
        } catch {
            check(persistCalls == 0, "persistStack must NOT be called before materialization succeeds (called \(persistCalls)x)")
            check(router.activeLayerCount == 0, "activeLayerCount must stay 0 after failed apply")
        }

        // (b) 65 distinct non-superseded layers -> 65th fails closed with `resource_stack_full`, Layer 1 stays active!
        for i in 0..<64 {
            let w = makeBundle(gen: UInt64(i + 1), [Upd(locale: "en", table: "T\(i)", scope: "table", name: "T\(i)", data: stringsData(["k": "PATCH T\(i)"]))])
            let r = try! router.applyPatchBundleData(w, expectedBaselineCodeUUID: uuid, triggerRedraw: false)
            check(r.activeLayerCount == i + 1, "expected layer count \(i + 1), got \(r.activeLayerCount)")
        }
        let w65 = makeBundle(gen: 65, [Upd(locale: "en", table: "T64", scope: "table", name: "T64", data: stringsData(["k": "PATCH T64"]))])
        do {
            _ = try router.applyPatchBundleData(w65, expectedBaselineCodeUUID: uuid, triggerRedraw: false)
            check(false, "65th non-superseded layer must throw resource_stack_full")
        } catch let err as XCLoomResourcePatchValidationError {
            check(err.kind == .resourceStackFull, "expected resource_stack_full, got \(err.kind.rawValue)")
        } catch {
            check(false, "unexpected error on 65th layer: \(error)")
        }
        check(router.activeLayerCount == 64, "activeLayerCount must stay 64 after resource_stack_full")
        check(baseBundle.localizedString(forKey: "k", value: "<missing>", table: "T0") == "PATCH T0", "Layer 1 (T0) must NEVER be silently dropped")

        // (c) Repeated edits of the same 45 MiB resource compact superseded layers, sweep evicted
        //     standalone layer dirs, and isolate from A2 `res_layers/`!
        router.resetToBaseline(triggerRedraw: false)
        let big = Data(count: 45 * 1024 * 1024)
        for i in 1...4 {
            let w = makeBundle(gen: UInt64(i), [Upd(locale: "en", table: "Big", scope: "table", name: "Big", data: big)])
            let r = try! router.applyPatchBundleData(w, expectedBaselineCodeUUID: uuid, triggerRedraw: false)
            check(r.activeLayerCount == 1, "repeated edit #\(i) of same table must compact to 1 layer, got \(r.activeLayerCount)")
        }
        let standaloneDirs = (try? fm.contentsOfDirectory(atPath: root.appendingPathComponent("mat").path)) ?? []
        check(standaloneDirs.count == 1, "standalone compaction must sweep evicted layer dirs, found \(standaloneDirs)")
        router.resetToBaseline(triggerRedraw: false, sweepStandaloneLayers: true)
        let standaloneAfterReset = (try? fm.contentsOfDirectory(atPath: root.appendingPathComponent("mat").path)) ?? []
        check(standaloneAfterReset.isEmpty, "resetToBaseline(sweepStandaloneLayers: true) must empty standalone layer root, found \(standaloneAfterReset)")

        // (d) Key-scope vs Table-scope precedence (both directions) & en-GB override + en tombstone + es-419 exact routing!
        router.resetToBaseline(triggerRedraw: false)
        _ = try! router.applyPatchBundleData(
            makeBundle(gen: 10, [Upd(locale: "en", table: "Localizable", scope: "key", name: "greeting", data: stringsData(["greeting": "KEY v1"]))]),
            expectedBaselineCodeUUID: uuid,
            triggerRedraw: false
        )
        _ = try! router.applyPatchBundleData(
            makeBundle(gen: 11, [Upd(locale: "en", table: "Localizable", scope: "table", name: "Localizable", data: stringsData(["greeting": "TABLE v2", "secondary": "TABLE sec"]))]),
            expectedBaselineCodeUUID: uuid,
            triggerRedraw: false
        )
        check(router.activeLayerCount == 1, "newer table-scope layer must supersede older key-scope layer")
        let bTable = router.resolveLocalizedBundle(sourceBundleId: bid, table: "Localizable", locale: "en", key: "greeting")!
        let enLproj = Bundle(path: bTable.path(forResource: "en", ofType: "lproj")!)!
        check(enLproj.localizedString(forKey: "greeting", value: nil, table: nil) == "TABLE v2", "newer table-scope must win over older key-scope")
        // Newer Key-scope on top of older Table-scope: Key wins for `greeting`, Table still serves `secondary`!
        _ = try! router.applyPatchBundleData(
            makeBundle(gen: 111, [Upd(locale: "en", table: "Localizable", scope: "key", name: "greeting", data: stringsData(["greeting": "KEY v3"]))]),
            expectedBaselineCodeUUID: uuid,
            triggerRedraw: false
        )
        let bKeyWin = router.resolveLocalizedBundle(sourceBundleId: bid, table: "Localizable", locale: "en", key: "greeting")!
        let enKeyLproj = Bundle(path: bKeyWin.path(forResource: "en", ofType: "lproj")!)!
        check(enKeyLproj.localizedString(forKey: "greeting", value: nil, table: nil) == "KEY v3", "newer key-scope must win over older table-scope")
        let bTableStill = router.resolveLocalizedBundle(sourceBundleId: bid, table: "Localizable", locale: "en", key: "secondary")!
        let enTableStillLproj = Bundle(path: bTableStill.path(forResource: "en", ofType: "lproj")!)!
        check(enTableStillLproj.localizedString(forKey: "secondary", value: nil, table: nil) == "TABLE sec", "unpatched sibling key must still resolve from older table-scope")

        router.resetToBaseline(triggerRedraw: false)
        _ = try! router.applyPatchBundleData(
            makeBundle(gen: 12, [Upd(locale: "en-GB", table: "Localizable", scope: "key", name: "greeting", data: stringsData(["greeting": "KEY en-GB"]))]),
            expectedBaselineCodeUUID: uuid,
            triggerRedraw: false
        )
        _ = try! router.applyPatchBundleData(
            makeBundle(gen: 13, [Upd(locale: "en", table: "Localizable", scope: "key", name: "other", data: stringsData(["other": "o"]))],
                       tombs: [Tomb(locale: "en", table: "Localizable", scope: "key", name: "greeting")]),
            expectedBaselineCodeUUID: uuid,
            triggerRedraw: false
        )
        check(router.resolveLocalizedBundle(sourceBundleId: bid, table: "Localizable", locale: "en-GB", key: "greeting") != nil,
              "en tombstone must NOT wipe out higher-priority en-GB key override")

        router.resetToBaseline(triggerRedraw: false)
        _ = try! router.applyPatchBundleData(
            makeBundle(gen: 14, [
                Upd(locale: "es", table: "Localizable", scope: "table", name: "Localizable", data: stringsData(["greeting": "PATCH es"])),
                Upd(locale: "es-419", table: "Localizable", scope: "table", name: "Localizable", data: stringsData(["greeting": "PATCH es-419"])),
                Upd(locale: "en", table: "Localizable", scope: "table", name: "Localizable", data: stringsData(["greeting": "PATCH en"])),
            ]),
            expectedBaselineCodeUUID: uuid,
            triggerRedraw: false
        )
        let selLocs = NSSelectorFromString("localizedStringForKey:value:table:localizations:")
        if let imp = baseBundle.method(for: selLocs) {
            typealias LocFn = @convention(c) (AnyObject, Selector, NSString?, NSString?, NSString?, NSArray?) -> Unmanaged<NSString>?
            let fn = unsafeBitCast(imp, to: LocFn.self)
            let got419 = fn(baseBundle, selLocs, "greeting" as NSString, nil, nil, ["es-419"] as NSArray)?.takeUnretainedValue() as String?
            let gotEs = fn(baseBundle, selLocs, "greeting" as NSString, nil, nil, ["es"] as NSArray)?.takeUnretainedValue() as String?
            check(got419 == "PATCH es-419", "es-419 must resolve es-419.lproj, got \(got419 ?? "nil")")
            check(gotEs == "PATCH es", "es must resolve es.lproj, got \(gotEs ?? "nil")")
            // nil key MUST forward safely without crashing!
            _ = fn(baseBundle, selLocs, nil, nil, nil, ["es-419"] as NSArray)
        }

        // (e) nil key safety on primary `localizedStringForKey:value:table:` ObjC hook!
        let selMain = NSSelectorFromString("localizedStringForKey:value:table:")
        if let imp = baseBundle.method(for: selMain) {
            typealias MainFn = @convention(c) (AnyObject, Selector, NSString?, NSString?, NSString?) -> Unmanaged<NSString>?
            _ = unsafeBitCast(imp, to: MainFn.self)(baseBundle, selMain, nil, nil, nil)
        }

        // (f) `decodeExactUInt64` rejects floats (`1.0`, `1.5`, `1e19`, `1e30`), overflow, and `-1`,
        //     and `decodeLayerRefStack` (`XCLRL1`) rejects negative `generation` / floats!
        for bad in ["18446744073709551616", "1e30", "1e19", "1.0", "-1", "1.5"] {
            let j = "{\"schema_version\":1,\"generation\":\(bad),\"baseline_code_uuid\":\"\(uuid)\",\"file_sha256\":{},\"file_sizes\":{}}"
            do {
                _ = try XCLoomResourcePatchManifest.parseAndValidate(jsonData: Data(j.utf8))
                check(false, "generation \(bad) must be rejected")
            } catch {}
        }
        let fakeSha = String(repeating: "a", count: 64)
        for badGen in ["-1", "1.0", "1e19"] {
            var badRef = Data("XCLRL1\0\0".utf8)
            badRef.append(Data("{\"schema_version\":1,\"layers\":[{\"sha\":\"\(fakeSha)\",\"wire_bytes\":10,\"generation\":\(badGen)}]}".utf8))
            do {
                _ = try XCLoomResourcePatchWireCodec.decodeLayerRefStack(badRef)
                check(false, "XCLRL1 generation \(badGen) must be rejected")
            } catch {}
        }
        let maxJson = "{\"schema_version\":1,\"generation\":18446744073709551615,\"baseline_code_uuid\":\"\(uuid)\",\"file_sha256\":{},\"file_sizes\":{}}"
        let parsedMax = try! XCLoomResourcePatchManifest.parseAndValidate(jsonData: Data(maxJson.utf8))
        check(parsedMax.generation == UInt64.max, "UInt64.max must be accepted")

        print("REGRESSION_ORACLE_OK")
    }
}
"#;
    fs::write(&driver_swift, driver_src).expect("write RegressionDriver.swift");

    let mac_sdk = xcrun_sdk_path("macosx");
    run_checked(
        "/usr/bin/xcrun",
        &[
            "--sdk".into(),
            "macosx".into(),
            "swiftc".into(),
            "-swift-version".into(),
            "6".into(),
            "-DXCLOOM_RESOURCE_ROUTER_STANDALONE".into(),
            "-parse-as-library".into(),
            "-sdk".into(),
            mac_sdk,
            router_swift.display().to_string(),
            driver_swift.display().to_string(),
            "-o".into(),
            bin_path.display().to_string(),
        ],
        "swiftc regression_driver",
    );

    let work_dir = td.path().join("reg_work");
    fs::create_dir_all(&work_dir).expect("mkdir reg_work");
    let stdout = run_checked(
        &bin_path.display().to_string(),
        &[work_dir.display().to_string()],
        "run regression_driver",
    );
    assert_eq!(stdout.trim(), "REGRESSION_ORACLE_OK");
}
