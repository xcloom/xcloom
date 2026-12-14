use super::*;
use crate::SourceFrame;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;
use tempfile::TempDir;

fn pad16(s: &str) -> [u8; 16] {
    let mut b = [0u8; 16];
    let src = s.as_bytes();
    let n = src.len().min(16);
    b[..n].copy_from_slice(&src[..n]);
    b
}

/// Build a valid 64-bit arm64 Mach-O dSYM binary with a known `LC_UUID` and `LC_SYMTAB`
/// for offline UUID-matching and symbolication unit tests.
fn build_test_dsym_macho(uuid_bytes: [u8; 16], symbols: &[(u64, &str)]) -> Vec<u8> {
    const LC_SYMTAB: u32 = 0x02;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_UUID: u32 = 0x1b;

    let ncmds: u32 = 3;
    let sizeofcmds: usize = 24 + 152 + 24;
    let header_and_cmds = 32 + sizeofcmds;
    let data_start = (header_and_cmds + 15) & !15;

    let mut strtab = vec![0u8];
    let mut nlist_bytes = Vec::new();
    for &(addr, name) in symbols {
        let strx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        nlist_bytes.extend_from_slice(&strx.to_le_bytes());
        nlist_bytes.push(0x0f); // N_SECT | N_EXT
        nlist_bytes.push(1); // n_sect = 1
        nlist_bytes.extend_from_slice(&0u16.to_le_bytes());
        nlist_bytes.extend_from_slice(&addr.to_le_bytes());
    }

    let symoff = data_start;
    let stroff = symoff + nlist_bytes.len();
    let mut buf = Vec::with_capacity(stroff + strtab.len());

    // mach_header_64
    buf.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0x0au32.to_le_bytes()); // MH_DSYM
    buf.extend_from_slice(&ncmds.to_le_bytes());
    buf.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // LC_UUID
    buf.extend_from_slice(&LC_UUID.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&uuid_bytes);

    // LC_SEGMENT_64 (__TEXT + __text)
    buf.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf.extend_from_slice(&152u32.to_le_bytes());
    buf.extend_from_slice(&pad16("__TEXT"));
    buf.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf.extend_from_slice(&0x0010_0000u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&5u32.to_le_bytes());
    buf.extend_from_slice(&5u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // section_64 (__text)
    buf.extend_from_slice(&pad16("__text"));
    buf.extend_from_slice(&pad16("__TEXT"));
    buf.extend_from_slice(&0x1_0000_4000u64.to_le_bytes());
    buf.extend_from_slice(&0x000f_c000u64.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&2u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0x8000_0400u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // LC_SYMTAB
    buf.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&(symoff as u32).to_le_bytes());
    buf.extend_from_slice(&(symbols.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(stroff as u32).to_le_bytes());
    buf.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    buf.resize(data_start, 0);
    buf.extend_from_slice(&nlist_bytes);
    buf.extend_from_slice(&strtab);
    buf
}

fn sample_swift_fatal_ips_v2() -> String {
    let hdr = json!({
        "app_name": "ShopCart",
        "bundleID": "com.acme.shopcart",
        "timestamp": "2026-11-22 10:14:03.00 +0000",
        "os_version": "iPhone OS 18.2 (22C150)"
    });
    let body = json!({
        "procName": "ShopCart",
        "pid": 4821,
        "captureTime": "2026-11-22 10:14:03.1124 +0000",
        "osVersion": { "train": "iOS 18.2", "build": "22C150" },
        "exception": {
            "type": "EXC_BREAKPOINT",
            "signal": "SIGTRAP",
            "subtype": "ARM64_BRK_TRAP"
        },
        "asi": {
            "libswiftCore.dylib": [
                "ShopCart/OrderRow.swift:42: Fatal error: Unexpectedly found nil while unwrapping an Optional value"
            ]
        },
        "faultingThread": 0,
        "usedImages": [
            {
                "name": "ShopCart",
                "uuid": "a1b2c3d4-e5f6-4789-abcd-ef0123456789",
                "base": 4294967296u64,
                "path": "/private/var/containers/Bundle/Application/1234/ShopCart.app/ShopCart"
            },
            {
                "name": "libswiftCore",
                "uuid": "11111111-2222-3333-4444-555555555555",
                "base": 6442450944u64,
                "path": "/usr/lib/swift/libswiftCore.dylib"
            },
            {
                "name": "SwiftUI",
                "uuid": "22222222-3333-4444-5555-666666666666",
                "base": 6500000000u64,
                "path": "/System/Library/Frameworks/SwiftUI.framework/SwiftUI"
            },
            {
                "name": "UIKitCore",
                "uuid": "33333333-4444-5555-6666-777777777777",
                "base": 6600000000u64,
                "path": "/System/Library/PrivateFrameworks/UIKitCore.framework/UIKitCore"
            },
            {
                "name": "dyld",
                "uuid": "44444444-5555-6666-7777-888888888888",
                "base": 6700000000u64,
                "path": "/usr/lib/dyld"
            }
        ],
        "threads": [
            {
                "triggered": true,
                "queue": "com.apple.main-thread",
                "frames": [
                    { "imageIndex": 1, "imageOffset": 100, "symbol": "_swift_runtime_on_report", "symbolLocation": 0 },
                    { "imageIndex": 1, "imageOffset": 200, "symbol": "_swift_stdlib_reportFatalErrorInFile", "symbolLocation": 216 },
                    { "imageIndex": 1, "imageOffset": 300, "symbol": "_assertionFailure(_:_:file:line:flags:)", "symbolLocation": 104 },
                    {
                        "imageIndex": 0,
                        "imageOffset": 16448,
                        "symbol": "closure #1 in OrderRow.body.getter",
                        "symbolLocation": 88,
                        "sourceFile": "/src/ShopCart/Views/OrderRow.swift",
                        "sourceLine": 42
                    },
                    {
                        "imageIndex": 0,
                        "imageOffset": 20480,
                        "symbol": "OrderListView.loadItems()",
                        "symbolLocation": 44,
                        "sourceFile": "/src/ShopCart/Views/OrderListView.swift",
                        "sourceLine": 19
                    },
                    { "imageIndex": 2, "imageOffset": 400, "symbol": "SwiftUI.ViewBody.update()", "symbolLocation": 12 },
                    { "imageIndex": 2, "imageOffset": 500, "symbol": "SwiftUI.GraphHost.flushTransactions()", "symbolLocation": 64 },
                    { "imageIndex": 3, "imageOffset": 600, "symbol": "-[UIApplication _run]", "symbolLocation": 888 },
                    { "imageIndex": 3, "imageOffset": 700, "symbol": "UIApplicationMain", "symbolLocation": 340 },
                    { "imageIndex": 4, "imageOffset": 800, "symbol": "start", "symbolLocation": 2360 }
                ]
            }
        ]
    });
    format!("{hdr}\n{body}")
}

#[test]
fn discovers_and_filters_crash_reports_newest_first_symlink_safe() {
    let td = TempDir::new().unwrap();
    let dir = td.path();
    let retired = dir.join("Retired");
    fs::create_dir_all(&retired).unwrap();

    let older_path = dir.join("ShopCart-2026-11-20.ips");
    let newer_path = dir.join("ShopCart-2026-11-22.ips");
    let other_app = retired.join("Weather-2026-11-22.crash");
    let noise_file = dir.join("README.txt");

    let ips_v2 = sample_swift_fatal_ips_v2();
    let ips_v1_other = "\
Process:               WeatherApp [9012]
Identifier:            com.acme.weather
Date/Time:             2026-11-22 11:00:00.000 +0000
OS Version:            macOS 15.1 (24B83)
Exception Type:        EXC_BAD_ACCESS (SIGSEGV)
Exception Subtype:     KERN_INVALID_ADDRESS at 0x0000000000000000
Triggered by Thread:   0

Thread 0 Crashed:
0   WeatherApp   0x100004010 ForecastModel.refresh() + 16 (Forecast.swift:88)

Binary Images:
       0x100000000 -        0x100010000 +WeatherApp arm64  <99887766554433221100AABBCCDDEEFF> /Applications/WeatherApp.app/Contents/MacOS/WeatherApp
";

    fs::write(&older_path, &ips_v2).unwrap();
    fs::write(&newer_path, ips_v2.replace("10:14:03", "12:30:00")).unwrap();
    fs::write(&other_app, ips_v1_other).unwrap();
    fs::write(&noise_file, "ignore me").unwrap();

    // Symlink must be ignored cleanly
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&newer_path, dir.join("symlinked.ips")).unwrap();
    }

    let all = discover_crash_reports(&CrashDiscoveryOptions {
        search_dirs: vec![dir.to_path_buf()],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        all.len(),
        3,
        "should find 3 regular crash files and ignore symlink + txt"
    );

    let shop_only = discover_crash_reports(&CrashDiscoveryOptions {
        search_dirs: vec![dir.to_path_buf()],
        bundle_id_filter: Some("com.acme.shopcart".to_string()),
        limit: Some(1),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(shop_only.len(), 1);
    assert_eq!(shop_only[0].app_name, "ShopCart");
    assert_eq!(shop_only[0].file_path, newer_path);
    assert_eq!(shop_only[0].pid, Some(4821));
    assert_eq!(
        shop_only[0].exception_type.as_deref(),
        Some("EXC_BREAKPOINT")
    );
    assert_eq!(shop_only[0].exception_signal.as_deref(), Some("SIGTRAP"));

    let weather = discover_crash_reports(&CrashDiscoveryOptions {
        search_dirs: vec![dir.to_path_buf()],
        app_filter: Some("Weather".to_string()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(weather.len(), 1);
    assert_eq!(weather[0].app_name, "WeatherApp");
    assert_eq!(weather[0].bundle_id.as_deref(), Some("com.acme.weather"));
    assert_eq!(weather[0].pid, Some(9012));
    assert_eq!(weather[0].exception_type.as_deref(), Some("EXC_BAD_ACCESS"));
    assert_eq!(weather[0].exception_signal.as_deref(), Some("SIGSEGV"));
}

fn write_with_mtime(path: &Path, body: &str, mtime_unix: u64) {
    fs::write(path, body).unwrap();
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(mtime_unix))
        .unwrap();
}

/// A simulator app crash as ReportCrash writes it on the host: v2 `.ips`, coalition named after
/// the simulator device, process path under `CoreSimulator/Devices/<UDID>/`.
fn sample_simulator_app_ips(udid: &str) -> String {
    let hdr = json!({
        "app_name": "TwoPane",
        "bundleID": "com.example.twopane",
        "timestamp": "2026-11-22 21:37:17.00 +0700",
        "bug_type": "309"
    });
    let body = json!({
        "procName": "TwoPane",
        "procPath": format!("/Users/USER/Library/Developer/CoreSimulator/Devices/{udid}/data/Containers/Bundle/Application/7E38/TwoPane.app/TwoPane"),
        "coalitionName": format!("com.apple.CoreSimulator.SimDevice.{udid}"),
        "bundleInfo": {"CFBundleIdentifier": "com.example.twopane"},
        "pid": 14636,
        "captureTime": "2026-11-22 21:37:16.3247 +0700",
        "exception": {"type": "EXC_BREAKPOINT", "signal": "SIGTRAP"},
        "faultingThread": 0,
        "usedImages": [],
        "threads": [{"triggered": true, "frames": []}]
    });
    format!("{hdr}\n{body}")
}

fn sample_daemon_ips(name: &str) -> String {
    let hdr = json!({"app_name": name, "name": name, "is_first_party": 1, "bug_type": "309"});
    let body = json!({
        "procName": name,
        "procPath": format!("/usr/libexec/{name}"),
        "pid": 77,
        "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
        "threads": []
    });
    format!("{hdr}\n{body}")
}

#[test]
fn latest_app_crash_skips_newer_system_crashes_and_reports_simulator_udid() {
    let td = TempDir::new().unwrap();
    let dir = td.path();
    let udid = "5a1c0de0-aaaa-4bbb-8ccc-0123456789ab";
    let app = dir.join("TwoPane-2026-11-22-213717.ips");
    // The app report carries its crash time (14:37:16Z); the daemon reports have none, so their
    // mtimes (a minute and two later) order them.
    write_with_mtime(&app, &sample_simulator_app_ips(udid), 1_000);
    write_with_mtime(
        &dir.join("tccd-2026-11-22-213720.ips"),
        &sample_daemon_ips("tccd"),
        1_795_358_300,
    );
    let mut springboard = sample_daemon_ips("SpringBoard");
    springboard = springboard.replacen(
        "\"name\":\"SpringBoard\"",
        "\"name\":\"SpringBoard\",\"bundleID\":\"com.apple.springboard\"",
        1,
    );
    write_with_mtime(
        &dir.join("SpringBoard-2026-11-22-213721.ips"),
        &springboard,
        1_795_358_400,
    );

    let opts = |apps_only| CrashDiscoveryOptions {
        search_dirs: vec![dir.to_path_buf()],
        limit: Some(1),
        apps_only,
        ..Default::default()
    };
    let any = discover_crash_reports(&opts(false)).unwrap();
    assert_eq!(
        any[0].app_name, "SpringBoard",
        "unfiltered: newest of any kind"
    );

    let apps = discover_crash_reports(&opts(true)).unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].file_path, app);
    assert_eq!(apps[0].bundle_id.as_deref(), Some("com.example.twopane"));
    assert_eq!(
        apps[0].simulator_udid.as_deref(),
        Some("5A1C0DE0-AAAA-4BBB-8CCC-0123456789AB")
    );

    let report = analyze_crash_file(&app, None).unwrap();
    assert_eq!(
        report.simulator_udid.as_deref(),
        Some("5A1C0DE0-AAAA-4BBB-8CCC-0123456789AB")
    );
    let card = render_crash_report_human(&report, false);
    assert!(
        card.contains("Simulator: 5A1C0DE0-AAAA-4BBB-8CCC-0123456789AB"),
        "{card}"
    );
    assert!(card.contains("Report: "), "{card}");
}

#[test]
fn since_uses_capture_time_over_a_fresh_mtime_and_udid_filter_drops_other_simulators() {
    let td = TempDir::new().unwrap();
    let dir = td.path();
    let udid = "5A1C0DE0-AAAA-4BBB-8CCC-0123456789AB";
    let other = "0BADF00D-1111-4222-8333-944455556666";
    // captureTime 2026-11-22 21:37:16 +0700 = 1_795_358_236 (UTC 14:37:16).
    let captured = 1_795_358_236;
    let report = dir.join("TwoPane-2026-11-22-213717.ips");
    // Read a day later: the modification time moved forward, the capture time did not.
    write_with_mtime(&report, &sample_simulator_app_ips(udid), captured + 86_400);
    let other_sim = dir.join("TwoPane-2026-11-22-213718.ips");
    write_with_mtime(
        &other_sim,
        &sample_simulator_app_ips(other),
        captured + 86_400,
    );
    let find = |since: u64, sim: Option<&str>| {
        discover_crash_reports(&CrashDiscoveryOptions {
            search_dirs: vec![dir.to_path_buf()],
            since_unix: Some(since),
            simulator_udid_filter: sim.map(str::to_string),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|h| h.file_path)
        .collect::<Vec<_>>()
    };

    assert!(
        find(captured + 3_600, None).is_empty(),
        "outside the window"
    );
    assert_eq!(find(captured, None).len(), 2);
    assert_eq!(
        find(captured, Some(&udid.to_ascii_lowercase())),
        vec![report]
    );
    assert!(find(captured, Some("7B7B7B7B-1111-4222-8333-944455556666")).is_empty());
}

#[test]
fn captured_unix_parses_offset_and_utc_timestamps() {
    let hdr = |ts: Option<&str>| CrashReportHeader {
        app_name: "Sample".into(),
        bundle_id: None,
        timestamp: ts.map(str::to_string),
        modified_unix: 0,
        exception_type: None,
        exception_signal: None,
        exception_subtype: None,
        termination_reason: None,
        os_version: None,
        pid: None,
        simulator_udid: None,
        file_path: PathBuf::new(),
        size_bytes: 0,
    };
    let at = 1_795_358_236;
    assert_eq!(
        hdr(Some("2026-11-22 21:37:16.3247 +0700")).captured_unix(),
        Some(at)
    );
    assert_eq!(hdr(Some("2026-11-22 14:37:16Z")).captured_unix(), Some(at));
    assert_eq!(hdr(Some("last tuesday")).captured_unix(), None);
    assert_eq!(hdr(None).captured_unix(), None);
}

#[test]
fn simulator_daemon_coalition_is_not_a_bundle_id() {
    let udid = "1D2E3F40-5061-4728-9A0B-C1D2E3F4A5B6";
    let raw = sample_daemon_ips("tccd").replacen(
        "\"pid\":77",
        &format!("\"pid\":77,\"coalitionName\":\"com.apple.CoreSimulator.SimDevice.{udid}\""),
        1,
    );
    let hdr = extract_crash_header(&raw, Path::new("tccd.ips"), raw.len() as u64, 0).unwrap();
    assert_eq!(hdr.bundle_id, None);
    assert_eq!(hdr.simulator_udid.as_deref(), Some(udid));
    assert!(!hdr.is_third_party_app());
}

#[test]
fn simulator_udid_extraction_requires_a_uuid() {
    assert_eq!(simulator_udid_from_crash_text("/usr/libexec/tccd"), None);
    assert_eq!(
        simulator_udid_from_crash_text("com.apple.CoreSimulator.SimDevice.not-a-uuid"),
        None
    );
    assert_eq!(
        simulator_udid_from_crash_text(
            "x /CoreSimulator/Devices/7B7B7B7B-1111-4222-8333-944455556666/data/a"
        )
        .as_deref(),
        Some("7B7B7B7B-1111-4222-8333-944455556666")
    );
}

#[test]
fn discovers_uuid_matched_dsym_and_symbolicates_crash_end_to_end() {
    let td = TempDir::new().unwrap();
    let app_uuid_bytes: [u8; 16] = [
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x47, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67,
        0x89,
    ];
    let other_uuid_bytes: [u8; 16] = [
        0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
        0x0B,
    ];

    // Place matching dSYM inside a DerivedData-like tree AND an unrelated dSYM
    let dsym_dwarf = td
        .path()
        .join("DerivedData/ShopCart-abc/Build/Products/Debug-iphonesimulator/ShopCart.app.dSYM/Contents/Resources/DWARF/ShopCart");
    fs::create_dir_all(dsym_dwarf.parent().unwrap()).unwrap();
    let dsym_bytes = build_test_dsym_macho(
        app_uuid_bytes,
        &[
            (0x1_0000_4040, "_$s8ShopCart8OrderRowV4bodyQrvg"),
            (0x1_0000_5000, "_$s8ShopCart13OrderListViewV9loadItemsyyF"),
        ],
    );
    fs::write(&dsym_dwarf, &dsym_bytes).unwrap();

    let decoy_dwarf = td
        .path()
        .join("DerivedData/OtherApp/OtherApp.app.dSYM/Contents/Resources/DWARF/OtherApp");
    fs::create_dir_all(decoy_dwarf.parent().unwrap()).unwrap();
    fs::write(&decoy_dwarf, build_test_dsym_macho(other_uuid_bytes, &[])).unwrap();

    // Unsymbolicated `.ips` referencing the matching UUID by raw imageOffset
    let unsym_ips = json!({
        "procName": "ShopCart",
        "pid": 512,
        "captureTime": "2026-11-22 10:20:00Z",
        "exception": { "type": "EXC_BREAKPOINT", "signal": "SIGTRAP" },
        "asi": { "libswiftCore": ["Fatal error: Unexpectedly found nil while unwrapping an Optional value"] },
        "faultingThread": 0,
        "usedImages": [
            {
                "name": "ShopCart",
                "uuid": "A1B2C3D4-E5F6-4789-ABCD-EF0123456789",
                "base": 0x1_0000_0000u64,
                "path": "/private/var/containers/ShopCart.app/ShopCart"
            },
            {
                "name": "FeatureKit",
                "uuid": "FFFF0000-1111-2222-3333-444455556666",
                "base": 0x1_0200_0000u64,
                "path": "/private/var/containers/ShopCart.app/Frameworks/FeatureKit.framework/FeatureKit"
            },
            {
                "name": "libswiftCore",
                "uuid": "11111111-2222-3333-4444-555555555555",
                "base": 0x1_8000_0000u64,
                "path": "/usr/lib/swift/libswiftCore.dylib"
            }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 2, "imageOffset": 0x10, "symbol": "_swift_runtime_on_report", "symbolLocation": 0 },
                { "imageIndex": 0, "imageOffset": 0x4048 }
            ]
        }]
    })
    .to_string();

    let uuids = extract_ips_image_uuids(&unsym_ips).unwrap();
    assert_eq!(uuids.len(), 3);
    assert_eq!(uuids[0], "A1B2C3D4-E5F6-4789-ABCD-EF0123456789");

    let crash_file = td.path().join("ShopCart-latest.ips");
    fs::write(&crash_file, &unsym_ips).unwrap();

    let report = analyze_crash_file(
        &crash_file,
        Some(&DsymDiscoveryOptions {
            search_roots: vec![td.path().to_path_buf()],
            use_default_roots: false,
            ..Default::default()
        }),
    )
    .unwrap();

    assert_eq!(
        report.root_cause.kind,
        CrashRootCauseKind::SwiftForceUnwrapOrFatalError
    );
    let app_frame = report.first_app_frame.as_ref().expect("app frame found");
    assert_eq!(app_frame.frame_index, 1);
    assert!(app_frame.resolved, "dSYM should resolve raw imageOffset");
    assert!(
        app_frame.symbol.contains("OrderRow"),
        "expected demangled Swift symbol, got: {}",
        app_frame.symbol
    );
    assert_eq!(report.matched_app_dsyms.len(), 1);
    assert_eq!(report.missing_app_dsyms.len(), 1);
    assert_eq!(report.missing_app_dsyms[0].name, "FeatureKit");

    let rendered = render_crash_report_human(&report, false);
    assert!(rendered.contains("dSYMs matched: 1/2"));
    assert!(rendered.contains("FeatureKit (FFFF0000-1111-2222-3333-444455556666)"));
    assert!(rendered.contains("--> #1"));
}

#[test]
fn classifies_swift_fatal_error_and_collapses_apple_system_noise() {
    let raw = sample_swift_fatal_ips_v2();
    let report = analyze_crash_report(&raw, None, None).unwrap();

    assert_eq!(
        report.root_cause.kind,
        CrashRootCauseKind::SwiftForceUnwrapOrFatalError
    );
    assert_eq!(report.bundle_id.as_deref(), Some("com.acme.shopcart"));
    let first = report.first_app_frame.as_ref().unwrap();
    assert_eq!(first.frame_index, 3);
    assert_eq!(first.short_location().as_deref(), Some("OrderRow.swift:42"));

    let compact = render_crash_report_human(&report, false);
    let expected_compact = "\
Crash: ShopCart (com.acme.shopcart) | 2026-11-22 10:14:03.1124 +0000 | EXC_BREAKPOINT | SIGTRAP
Environment: iOS 18.2 (22C150) | PID 4821
Root Cause: [Swift force-unwrap or fatalError] ShopCart/OrderRow.swift:42: Fatal error: Unexpectedly found nil while unwrapping an Optional value.
Next Step:  Inspect optional unwraps, force casts (`as!`), and `precondition`/`fatalError` calls at OrderRow.swift:42 (closure #1 in OrderRow.body.getter).
First App Frame:
  --> #3  ShopCart               closure #1 in OrderRow.body.getter + 88 (OrderRow.swift:42)

Triggered Thread 0 (com.apple.main-thread):
      #0  libswiftCore           _swift_runtime_on_report + 0
      #1  libswiftCore           _swift_stdlib_reportFatalErrorInFile + 216
      #2  libswiftCore           _assertionFailure(_:_:file:line:flags:) + 104
  --> #3  ShopCart               closure #1 in OrderRow.body.getter + 88 (OrderRow.swift:42)
  --> #4  ShopCart               OrderListView.loadItems() + 44 (OrderListView.swift:19)
      ... (4 Apple system frames collapsed; pass --full to expand) ...
      #9  dyld                   start + 2360

Symbolication: dSYMs matched: 0/1 | missing dSYM UUIDs:
  - ShopCart (A1B2C3D4-E5F6-4789-ABCD-EF0123456789)
";
    assert_eq!(compact, expected_compact);

    let expanded = render_crash_report_human(&report, true);
    assert!(!expanded.contains("Apple system frames collapsed"));
    assert!(expanded.contains("UIApplicationMain"));

    let one_liner = render_crash_summary_one_liner(&report);
    assert_eq!(
        one_liner,
        "CRASH: ShopCart [EXC_BREAKPOINT/SIGTRAP] Swift force-unwrap or fatalError at OrderRow.swift:42 (closure #1 in OrderRow.body.getter)"
    );
}

#[test]
fn classifies_objc_unrecognized_selector_and_generic_objc_exception() {
    let unrec_ips = json!({
        "procName": "MailApp",
        "exception": { "type": "EXC_CRASH", "signal": "SIGABRT" },
        "asi": {
            "CoreFoundation": [
                "*** Terminating app due to uncaught exception 'NSInvalidArgumentException', reason: '-[AccountRow didTapArchive:]: unrecognized selector sent to instance 0x60000123'"
            ]
        },
        "faultingThread": 0,
        "usedImages": [
            { "name": "MailApp", "uuid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", "base": 4294967296u64, "path": "/Applications/MailApp.app/MailApp" },
            { "name": "CoreFoundation", "uuid": "11111111-1111-1111-1111-111111111111", "base": 6442450944u64, "path": "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 1, "imageOffset": 10, "symbol": "__exceptionPreprocess", "symbolLocation": 164 },
                { "imageIndex": 0, "imageOffset": 40, "symbol": "-[InboxViewController archiveSelected]", "symbolLocation": 52, "sourceFile": "InboxViewController.m", "sourceLine": 114 }
            ]
        }]
    })
    .to_string();

    let rep = analyze_crash_report(&unrec_ips, None, None).unwrap();
    assert_eq!(
        rep.root_cause.kind,
        CrashRootCauseKind::ObjCUnrecognizedSelector
    );
    assert!(rep.root_cause.summary.contains("unrecognized selector"));
    assert_eq!(
        rep.first_app_frame
            .as_ref()
            .unwrap()
            .short_location()
            .as_deref(),
        Some("InboxViewController.m:114")
    );

    let ns_range = json!({
        "procName": "MailApp",
        "exception": { "type": "EXC_CRASH", "signal": "SIGABRT" },
        "asi": {
            "CoreFoundation": [
                "*** Terminating app due to uncaught exception 'NSRangeException', reason: '*** -[__NSArray0 objectAtIndex:]: index 3 beyond bounds for empty NSArray'"
            ]
        },
        "faultingThread": 0,
        "usedImages": [
            { "name": "MailApp", "uuid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", "base": 4294967296u64, "path": "/Applications/MailApp.app/MailApp" }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 0, "imageOffset": 40, "symbol": "-[InboxViewController rowAtIndex:]", "symbolLocation": 20 }
            ]
        }]
    })
    .to_string();

    let rep2 = analyze_crash_report(&ns_range, None, None).unwrap();
    assert_eq!(rep2.root_cause.kind, CrashRootCauseKind::ObjCException);
}

#[test]
fn classifies_watchdog_background_lock_dyld_concurrency_bounds_and_bad_access() {
    // Watchdog 0x8badf00d
    let watchdog = json!({
        "procName": "SlowApp",
        "exception": { "type": "EXC_CRASH", "signal": "SIGKILL" },
        "termination": {
            "namespace": "FRONTBOARD",
            "code": 2343432205u64,
            "indicator": "0x8badf00d",
            "reasons": ["<RBSTerminateContext| domain:10 code:0x8BADF00D explanation:scene-create watchdog transgression>"]
        },
        "faultingThread": 0,
        "usedImages": [
            { "name": "SlowApp", "uuid": "10101010-2020-3030-4040-505050505050", "base": 4294967296u64 }
        ],
        "threads": [{
            "triggered": true,
            "frames": [{ "imageIndex": 0, "imageOffset": 64, "symbol": "AppDelegate.bootstrapSync()", "symbolLocation": 12 }]
        }]
    })
    .to_string();
    let rw = analyze_crash_report(&watchdog, None, None).unwrap();
    assert_eq!(
        rw.root_cause.kind,
        CrashRootCauseKind::WatchdogTimeout0x8badf00d
    );

    // Background file lock 0xdead10cc
    let bg_lock = json!({
        "procName": "DbApp",
        "exception": { "type": "EXC_CRASH", "signal": "SIGKILL" },
        "termination": { "namespace": "RUNNINGBOARD", "code": 3735883980u64, "indicator": "0xdead10cc" },
        "faultingThread": 0,
        "usedImages": [],
        "threads": []
    })
    .to_string();
    let rb = analyze_crash_report(&bg_lock, None, None).unwrap();
    assert_eq!(
        rb.root_cause.kind,
        CrashRootCauseKind::BackgroundFileLock0xdead10cc
    );

    // Dyld missing library (v1 plain text)
    let dyld_v1 = "\
Process:               LinkApp [777]
Identifier:            com.acme.linkapp
Exception Type:        EXC_CRASH (SIGABRT)
Termination Reason:    Namespace DYLD, Code 1 Library missing
Dyld Error Message:    Library not loaded: @rpath/AnalyticsSDK.framework/AnalyticsSDK
Triggered by Thread:   0

Thread 0 Crashed:
0   dyld   0x180000010 __abort_with_payload + 8

Binary Images:
       0x100000000 -        0x100020000 +LinkApp arm64  <1234567890ABCDEF1234567890ABCDEF> /Applications/LinkApp.app/LinkApp
";
    let rd = analyze_crash_report(dyld_v1, None, None).unwrap();
    assert_eq!(rd.root_cause.kind, CrashRootCauseKind::DyldMissingLibrary);
    assert!(rd.root_cause.summary.contains("AnalyticsSDK"));

    // Swift Concurrency actor trap
    let actor_trap = json!({
        "procName": "AsyncApp",
        "exception": { "type": "EXC_BREAKPOINT", "signal": "SIGTRAP" },
        "asi": { "libswift_Concurrency": ["Incorrect actor executor assumption"] },
        "faultingThread": 0,
        "usedImages": [
            { "name": "libswift_Concurrency", "uuid": "99999999-8888-7777-6666-555555555555", "base": 6442450944u64, "path": "/usr/lib/swift/libswift_Concurrency.dylib" },
            { "name": "AsyncApp", "uuid": "12121212-3434-5656-7878-909090909090", "base": 4294967296u64 }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 0, "imageOffset": 10, "symbol": "swift_task_isCurrentExecutorImpl", "symbolLocation": 144 },
                { "imageIndex": 1, "imageOffset": 20, "symbol": "FeedStore.applyDelta()", "symbolLocation": 32, "sourceFile": "FeedStore.swift", "sourceLine": 77 }
            ]
        }]
    })
    .to_string();
    let ra = analyze_crash_report(&actor_trap, None, None).unwrap();
    assert_eq!(
        ra.root_cause.kind,
        CrashRootCauseKind::SwiftConcurrencyActorTrap
    );

    // Swift array bounds
    let bounds = json!({
        "procName": "ListApp",
        "exception": { "type": "EXC_BREAKPOINT", "signal": "SIGTRAP" },
        "asi": { "libswiftCore": ["Swift/ContiguousArrayBuffer.swift:600: Fatal error: Index out of range"] },
        "faultingThread": 0,
        "usedImages": [
            { "name": "ListApp", "uuid": "ABABABAB-CDCD-EFEF-1212-343434343434", "base": 4294967296u64 }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 0, "imageOffset": 20, "symbol": "CartViewModel.item(at:)", "symbolLocation": 16, "sourceFile": "CartViewModel.swift", "sourceLine": 31 }
            ]
        }]
    })
    .to_string();
    let rarr = analyze_crash_report(&bounds, None, None).unwrap();
    assert_eq!(
        rarr.root_cause.kind,
        CrashRootCauseKind::SwiftArrayBoundsOrOverflow
    );

    // Null pointer / EXC_BAD_ACCESS
    let bad_access = json!({
        "procName": "RenderApp",
        "exception": { "type": "EXC_BAD_ACCESS", "signal": "SIGSEGV", "subtype": "KERN_INVALID_ADDRESS at 0x0000000000000010" },
        "faultingThread": 0,
        "usedImages": [
            { "name": "RenderApp", "uuid": "FEFEFEFE-0101-0202-0303-040404040404", "base": 4294967296u64 }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 0, "imageOffset": 80, "symbol": "MetalRenderer.drawFrame()", "symbolLocation": 48 }
            ]
        }]
    })
    .to_string();
    let rmem = analyze_crash_report(&bad_access, None, None).unwrap();
    assert_eq!(
        rmem.root_cause.kind,
        CrashRootCauseKind::NullPointerOrMemoryAccess
    );
}

#[test]
fn dsym_discovery_prefers_dsym_over_raw_macho_supports_xcarchive_and_honors_bounds() {
    let td = TempDir::new().unwrap();
    let target_uuid: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00,
    ];
    let uuid_str = "11223344-5566-4788-99AA-BBCCDDEEFF00".to_string();

    // Place a raw Mach-O binary in root_a (searched first) and a full .dSYM inside an .xcarchive in root_b
    let raw_bin = td.path().join("root_a/AppBin");
    fs::create_dir_all(raw_bin.parent().unwrap()).unwrap();
    fs::write(&raw_bin, build_test_dsym_macho(target_uuid, &[])).unwrap();

    let archive_dsym = td
        .path()
        .join("root_b/Release.xcarchive/dSYMs/AppBin.app.dSYM/Contents/Resources/DWARF/AppBin");
    fs::create_dir_all(archive_dsym.parent().unwrap()).unwrap();
    fs::write(
        &archive_dsym,
        build_test_dsym_macho(target_uuid, &[(0x1_0000_4100, "_app_entry")]),
    )
    .unwrap();

    // Symlink loop must be safely ignored
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(td.path(), td.path().join("root_a/loop_link")).unwrap();
    }

    let res = discover_matching_dsyms(
        std::slice::from_ref(&uuid_str),
        &DsymDiscoveryOptions {
            search_roots: vec![td.path().join("root_a"), td.path().join("root_b")],
            use_default_roots: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(res.matched_uuids, vec![uuid_str.clone()]);
    assert!(res.missing_uuids.is_empty());
    assert_eq!(
        res.loaded_dsym_paths,
        vec![archive_dsym.clone()],
        "full .dSYM bundle inside .xcarchive must take priority over raw Mach-O binary"
    );

    // Bounded max_entries truncation is reported honestly
    let tiny = discover_matching_dsyms(
        &[uuid_str],
        &DsymDiscoveryOptions {
            search_roots: vec![td.path().join("root_b")],
            use_default_roots: false,
            max_entries: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(tiny.truncated);
    assert!(tiny.matched_uuids.is_empty());
}

#[test]
fn since_unix_filter_and_unresolved_app_frame_rendering_are_honest() {
    let td = TempDir::new().unwrap();
    let ips_unresolved = json!({
        "procName": "OpaqueApp",
        "bundleInfo": { "CFBundleIdentifier": "com.acme.opaque" },
        "captureTime": "2026-11-22 10:45:00Z",
        "exception": { "type": "EXC_CRASH", "signal": "SIGABRT" },
        "faultingThread": 0,
        "usedImages": [
            {
                "name": "OpaqueApp",
                "uuid": "CAFEBABE-1111-2222-3333-444455556666",
                "base": 0x1_0000_0000u64,
                "path": "/Applications/OpaqueApp.app/OpaqueApp"
            }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 0, "imageOffset": 0x1234 }
            ]
        }]
    })
    .to_string();

    let report_path = td.path().join("OpaqueApp.ips");
    fs::write(&report_path, &ips_unresolved).unwrap();

    // Far-future since_unix filters out current file
    let future = discover_crash_reports(&CrashDiscoveryOptions {
        search_dirs: vec![td.path().to_path_buf()],
        since_unix: Some(u64::MAX - 10),
        ..Default::default()
    })
    .unwrap();
    assert!(future.is_empty());

    // Unsymbolicated report explicitly marks [unresolved] and lists missing dSYM UUID
    let rep = analyze_crash_report(&ips_unresolved, None, None).unwrap();
    let first = rep.first_app_frame.as_ref().unwrap();
    assert!(!first.resolved);
    let rendered = render_crash_report_human(&rep, false);
    assert!(rendered.contains("[unresolved]"));
    assert!(rendered.contains("dSYMs matched: 0/1"));
    assert!(rendered.contains("CAFEBABE-1111-2222-3333-444455556666"));
    let one = render_crash_summary_one_liner(&rep);
    assert!(one.contains("[unresolved]"));
}

#[test]
fn crash_header_reads_top_level_body_bundle_id_when_header_omits_it() {
    let ips = json!({
        "procName": "BodyOnlyApp",
        "bundleID": "com.example.bodyonly",
        "captureTime": "2026-11-23 12:00:00Z",
        "exception": { "type": "EXC_CRASH", "signal": "SIGABRT" },
        "faultingThread": 0,
        "usedImages": [],
        "threads": [{ "triggered": true, "frames": [] }]
    })
    .to_string();
    let rep = analyze_crash_report(&ips, None, None).unwrap();
    assert_eq!(rep.bundle_id.as_deref(), Some("com.example.bodyonly"));
}

#[test]
fn fatal_error_missing_with_dyld_on_stack_is_not_misclassified_as_dyld_missing_library() {
    let ips = json!({
        "procName": "TokenApp",
        "exception": { "type": "EXC_BREAKPOINT", "signal": "SIGTRAP" },
        "asi": {
            "libswiftCore.dylib": [
                "TokenApp/AuthClient.swift:88: Fatal error: Missing required OAuth client secret"
            ]
        },
        "faultingThread": 0,
        "usedImages": [
            { "name": "TokenApp", "uuid": "AAAAAAAA-1111-2222-3333-444444444444", "base": 4294967296u64, "path": "/Applications/TokenApp.app/TokenApp" },
            { "name": "libswiftCore", "uuid": "11111111-2222-3333-4444-555555555555", "base": 6442450944u64, "path": "/usr/lib/swift/libswiftCore.dylib" },
            { "name": "dyld", "uuid": "44444444-5555-6666-7777-888888888888", "base": 6700000000u64, "path": "/usr/lib/dyld" }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 1, "imageOffset": 100, "symbol": "_swift_runtime_on_report", "symbolLocation": 0 },
                { "imageIndex": 0, "imageOffset": 4096, "symbol": "AuthClient.loadSecret()", "symbolLocation": 48, "sourceFile": "AuthClient.swift", "sourceLine": 88 },
                { "imageIndex": 2, "imageOffset": 800, "symbol": "start", "symbolLocation": 2360 }
            ]
        }]
    })
    .to_string();

    let rep = analyze_crash_report(&ips, None, None).unwrap();
    assert_eq!(
        rep.root_cause.kind,
        CrashRootCauseKind::SwiftForceUnwrapOrFatalError,
        "fatalError('Missing ...') with dyld start on stack must not classify as DyldMissingLibrary"
    );
}

#[test]
fn force_unwrap_and_bounds_inside_swift_task_are_not_misclassified_as_actor_trap() {
    let force_unwrap_in_task = json!({
        "procName": "SyncApp",
        "exception": { "type": "EXC_BREAKPOINT", "signal": "SIGTRAP" },
        "asi": {
            "libswiftCore.dylib": [
                "SyncApp/SyncWorker.swift:54: Fatal error: Unexpectedly found nil while unwrapping an Optional value"
            ]
        },
        "faultingThread": 0,
        "usedImages": [
            { "name": "SyncApp", "uuid": "BBBBBBBB-1111-2222-3333-444444444444", "base": 4294967296u64, "path": "/Applications/SyncApp.app/SyncApp" },
            { "name": "libswiftCore", "uuid": "11111111-2222-3333-4444-555555555555", "base": 6442450944u64, "path": "/usr/lib/swift/libswiftCore.dylib" },
            { "name": "libswift_Concurrency", "uuid": "99999999-8888-7777-6666-555555555555", "base": 6500000000u64, "path": "/usr/lib/swift/libswift_Concurrency.dylib" }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 1, "imageOffset": 100, "symbol": "_swift_runtime_on_report", "symbolLocation": 0 },
                { "imageIndex": 0, "imageOffset": 2048, "symbol": "SyncWorker.run()", "symbolLocation": 32, "sourceFile": "SyncWorker.swift", "sourceLine": 54 },
                { "imageIndex": 2, "imageOffset": 400, "symbol": "swift::runJobInEstablishedExecutorContext(swift::Job*)", "symbolLocation": 240 }
            ]
        }]
    })
    .to_string();

    let rep = analyze_crash_report(&force_unwrap_in_task, None, None).unwrap();
    assert_eq!(
        rep.root_cause.kind,
        CrashRootCauseKind::SwiftForceUnwrapOrFatalError,
        "force-unwrap inside a Swift Task with libswift_Concurrency on stack must not classify as SwiftConcurrencyActorTrap"
    );

    // An unsymbolicated trap directly inside libswift_Concurrency (#0) with no SwiftCore/fatalError
    // still classifies as SwiftConcurrencyActorTrap.
    let top_frame_concurrency = json!({
        "procName": "SyncApp",
        "exception": { "type": "EXC_BREAKPOINT", "signal": "SIGTRAP" },
        "faultingThread": 0,
        "usedImages": [
            { "name": "libswift_Concurrency", "uuid": "99999999-8888-7777-6666-555555555555", "base": 6500000000u64, "path": "/usr/lib/swift/libswift_Concurrency.dylib" },
            { "name": "SyncApp", "uuid": "BBBBBBBB-1111-2222-3333-444444444444", "base": 4294967296u64, "path": "/Applications/SyncApp.app/SyncApp" }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 0, "imageOffset": 128, "symbol": "swift_task_checkIsolatedImpl", "symbolLocation": 16 },
                { "imageIndex": 1, "imageOffset": 2048, "symbol": "SyncWorker.updateUI()", "symbolLocation": 12 }
            ]
        }]
    })
    .to_string();
    let rep2 = analyze_crash_report(&top_frame_concurrency, None, None).unwrap();
    assert_eq!(
        rep2.root_cause.kind,
        CrashRootCauseKind::SwiftConcurrencyActorTrap
    );
}

#[test]
fn renderer_collapses_path_classified_apple_frameworks_like_corelocation() {
    let ips = json!({
        "procName": "GeoApp",
        "exception": { "type": "EXC_BAD_ACCESS", "signal": "SIGSEGV" },
        "faultingThread": 0,
        "usedImages": [
            { "name": "GeoApp", "uuid": "CCCCCCCC-1111-2222-3333-444444444444", "base": 4294967296u64, "path": "/Applications/GeoApp.app/GeoApp" },
            { "name": "CoreLocation", "uuid": "11111111-AAAA-BBBB-CCCC-111111111111", "base": 6500000000u64, "path": "/System/Library/Frameworks/CoreLocation.framework/CoreLocation" },
            { "name": "HealthKit", "uuid": "22222222-AAAA-BBBB-CCCC-222222222222", "base": 6600000000u64, "path": "/System/Library/Frameworks/HealthKit.framework/HealthKit" },
            { "name": "WidgetKit", "uuid": "33333333-AAAA-BBBB-CCCC-333333333333", "base": 6700000000u64, "path": "/System/Library/Frameworks/WidgetKit.framework/WidgetKit" },
            { "name": "SwiftData", "uuid": "44444444-AAAA-BBBB-CCCC-444444444444", "base": 6800000000u64, "path": "/System/Library/Frameworks/SwiftData.framework/SwiftData" },
            { "name": "dyld", "uuid": "55555555-AAAA-BBBB-CCCC-555555555555", "base": 6900000000u64, "path": "/usr/lib/dyld" }
        ],
        "threads": [{
            "triggered": true,
            "frames": [
                { "imageIndex": 1, "imageOffset": 10, "symbol": "-[CLLocationManager startUpdatingLocation]", "symbolLocation": 12 },
                { "imageIndex": 1, "imageOffset": 20, "symbol": "-[CLLocationManager _internalStart]", "symbolLocation": 24 },
                { "imageIndex": 0, "imageOffset": 40, "symbol": "MapCoordinator.beginTracking()", "symbolLocation": 8, "sourceFile": "MapCoordinator.swift", "sourceLine": 27 },
                { "imageIndex": 1, "imageOffset": 30, "symbol": "CLClientInvokeCallback", "symbolLocation": 4 },
                { "imageIndex": 2, "imageOffset": 40, "symbol": "HKHealthStoreQuery", "symbolLocation": 8 },
                { "imageIndex": 3, "imageOffset": 50, "symbol": "WidgetCenterReload", "symbolLocation": 12 },
                { "imageIndex": 4, "imageOffset": 60, "symbol": "ModelContextSave", "symbolLocation": 16 },
                { "imageIndex": 5, "imageOffset": 70, "symbol": "start", "symbolLocation": 200 }
            ]
        }]
    })
    .to_string();

    let rep = analyze_crash_report(&ips, None, None).unwrap();
    assert_eq!(
        rep.first_app_frame.as_ref().map(|f| f.image_name.as_str()),
        Some("GeoApp")
    );
    assert!(rep.image_paths.contains_key("CoreLocation"));

    let compact = render_crash_report_human(&rep, false);
    assert!(
        !compact.contains("--> #0  CoreLocation"),
        "CoreLocation must never be marked as an app frame:\n{compact}"
    );
    assert!(
        compact.contains("--> #2  GeoApp"),
        "GeoApp must be marked as an app frame:\n{compact}"
    );
    assert!(
        compact.contains("4 Apple system frames collapsed"),
        "path-classified Apple frameworks (CoreLocation/HealthKit/WidgetKit/SwiftData) must collapse:\n{compact}"
    );
}

#[test]
fn truncated_v2_json_slices_exception_block_instead_of_matching_earlier_type_field() {
    let truncated = concat!(
        r#"{"app_name":"TruncApp","bundleID":"com.acme.trunc","timestamp":"2026-11-22 10:00:00Z"}"#,
        "\n",
        r#"{"procName":"TruncApp","coalition":{"type":"user","id":99},"exception":{"type":"EXC_CRASH","signal":"SIGABRT","subtype":"abort_payload"},"threads":[{"frames":[{"#
    );
    let hdr = extract_crash_header(
        truncated,
        Path::new("TruncApp.ips"),
        truncated.len() as u64,
        1,
    )
    .expect("truncated v2 header should parse");
    assert_eq!(hdr.exception_type.as_deref(), Some("EXC_CRASH"));
    assert_eq!(hdr.exception_signal.as_deref(), Some("SIGABRT"));
    assert_eq!(hdr.exception_subtype.as_deref(), Some("abort_payload"));

    // Without an `exception` block, an unrelated `type` field must not be mistaken for exception_type.
    let truncated_no_exc = concat!(
        r#"{"app_name":"TruncApp","bundleID":"com.acme.trunc"}"#,
        "\n",
        r#"{"procName":"TruncApp","coalition":{"type":"user"},"usedImages":[{"#
    );
    let hdr2 = extract_crash_header(
        truncated_no_exc,
        Path::new("TruncApp2.ips"),
        truncated_no_exc.len() as u64,
        1,
    )
    .expect("truncated header without exception should still parse");
    assert_eq!(hdr2.exception_type, None);
    assert_eq!(hdr2.exception_signal, None);
}

#[test]
fn read_crash_file_bounded_rejects_symlinks_non_regular_files_and_caps_bytes() {
    let td = TempDir::new().unwrap();
    let real = td.path().join("real.ips");
    fs::write(&real, "0123456789abcdef").unwrap();

    let (capped, total_size) = read_crash_file_bounded(&real, 6).unwrap();
    assert_eq!(capped, "012345");
    assert_eq!(total_size, 16);

    #[cfg(unix)]
    {
        let link = td.path().join("link.ips");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = read_crash_file_bounded(&link, 1024).unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");

        let fifo = td.path().join("pipe.ips");
        let st = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(st.success(), "mkfifo should succeed");
        let fifo_err = read_crash_file_bounded(&fifo, 1024).unwrap_err();
        assert!(
            format!("{fifo_err:#}").contains("non-regular"),
            "{fifo_err:#}"
        );
    }
}

#[test]
fn build_product_dsyms_are_found_before_the_bounded_walk_runs_out() {
    let td = TempDir::new().unwrap();
    let uuid_bytes: [u8; 16] = [
        0x20, 0xA3, 0x2C, 0x73, 0xAB, 0x6A, 0x35, 0x6F, 0x9D, 0xE7, 0xAF, 0x86, 0x6A, 0xE6, 0x49,
        0x72,
    ];
    // An xcloom cache root: unrelated cache folders sort before `derived-data` and hold more
    // entries than the walk budget allows.
    for i in 0..40 {
        let p = td.path().join(format!("cas-l1/shard-{i:02}/blob"));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"x").unwrap();
    }
    let dwarf = td.path().join(
        "derived-data/ios-1234/direct-build/Products/Release-iphonesimulator/ShopCart.app.dSYM/Contents/Resources/DWARF/ShopCart",
    );
    fs::create_dir_all(dwarf.parent().unwrap()).unwrap();
    fs::write(&dwarf, build_test_dsym_macho(uuid_bytes, &[])).unwrap();

    let uuids = vec!["20A32C73-AB6A-356F-9DE7-AF866AE64972".to_string()];
    let opts = DsymDiscoveryOptions {
        search_roots: vec![td.path().to_path_buf()],
        use_default_roots: false,
        max_entries: 20,
        ..Default::default()
    };
    let found = discover_matching_dsyms(&uuids, &opts).unwrap();
    assert_eq!(found.matched_uuids, uuids);
    assert!(!found.truncated);
    assert_eq!(found.loaded_dsym_paths, vec![dwarf]);

    // The bounded walk alone hits its budget in `cas-l1/` and reports truncation.
    fs::remove_dir_all(td.path().join("derived-data")).unwrap();
    let missed = discover_matching_dsyms(&uuids, &opts).unwrap();
    assert!(missed.matched_uuids.is_empty());
    assert!(missed.truncated);
}

fn source_frame(function: &str, file: &str, line: u32, inlined: bool) -> SourceFrame {
    SourceFrame {
        function: function.to_string(),
        file: Some(file.to_string()),
        line: Some(line),
        column: None,
        inlined,
    }
}

/// Frame 3 of the sample crashes inside two `<compiler-generated>` stdlib closures inlined into
/// an app initializer, the shape `atos -i` prints for a Swift trap in `init()`.
fn report_with_inlined_runtime_frames() -> CrashAnalysisReport {
    let mut report = analyze_crash_report(&sample_swift_fatal_ips_v2(), None, None).unwrap();
    let frame = &mut report.symbolicated.threads[0].rich_frames[3];
    frame.resolved = true;
    frame.symbol_offset = 16;
    frame.frames = vec![
        source_frame(
            "closure #1 in closure #2 in Swift._unimplementedInitializer(className: Swift.StaticString) -> Swift.Never",
            "/<compiler-generated>",
            0,
            true,
        ),
        source_frame(
            "closure #2 in Swift._unimplementedInitializer(className: Swift.StaticString) -> Swift.Never",
            "/<compiler-generated>",
            0,
            true,
        ),
        source_frame(
            "ShopCart.ScannerView.Coordinator.init() -> ShopCart.ScannerView.Coordinator",
            "/src/ShopCart/Views/ScannerView.swift",
            192,
            false,
        ),
    ];
    report.first_app_frame = find_first_app_frame(&report.symbolicated, &report.image_paths);
    report
}

#[test]
fn first_app_frame_skips_compiler_generated_and_swift_runtime_inlined_frames() {
    let report = report_with_inlined_runtime_frames();
    let first = report.first_app_frame.as_ref().unwrap();
    assert_eq!(first.frame_index, 3);
    assert!(first
        .symbol
        .starts_with("ShopCart.ScannerView.Coordinator.init()"));
    assert_eq!(
        first.short_location().as_deref(),
        Some("ScannerView.swift:192")
    );
    assert!(!first.inlined);
    assert_eq!(first.symbol_offset, 16);
}

#[test]
fn first_app_frame_without_source_line_is_the_out_of_line_app_function() {
    let mut report = report_with_inlined_runtime_frames();
    let frame = &mut report.symbolicated.threads[0].rich_frames[3];
    for fr in &mut frame.frames {
        fr.file = Some("/<compiler-generated>".into());
        fr.line = None;
    }
    frame.symbol = "ShopCart.Clip.fileURL.getter : Foundation.URL".into();
    let first = find_first_app_frame(&report.symbolicated, &report.image_paths).unwrap();
    assert_eq!(first.frame_index, 3);
    assert_eq!(
        first.symbol,
        "ShopCart.Clip.fileURL.getter : Foundation.URL"
    );
    assert_eq!(first.symbol_offset, 16);
    assert!(!first.inlined);
    assert_eq!(first.short_location(), None);
    report.first_app_frame = Some(first);
    let card = render_crash_report_human(&report, false);
    assert!(
        card.contains("First App Frame:\n  --> #3  ShopCart               ShopCart.Clip.fileURL.getter : Foundation.URL + 16 (<compiler-generated>)"),
        "{card}"
    );

    // A compiler-emitted helper is never the app frame: the innermost frame is the fallback.
    report.symbolicated.threads[0].rich_frames[3].symbol =
        "reabstraction thunk helper from @escaping () -> () to @callee_unowned".into();
    report.symbolicated.threads[0].rich_frames.truncate(4);
    let first = find_first_app_frame(&report.symbolicated, &report.image_paths).unwrap();
    assert!(first.symbol.starts_with("closure #1 in closure #2"));
    assert!(first.inlined);
}

#[test]
fn app_function_names_exclude_runtime_and_compiler_helpers() {
    for app in [
        "ShopCart.Clip.fileURL.getter : Foundation.URL",
        "closure #1 in ShopCart.Cart.total() -> Swift.Int",
        "specialized ShopCart.Engine.notify<A>(A) -> ()",
        "-[InboxViewController reload]",
    ] {
        assert!(is_app_function_name(app), "{app}");
    }
    for helper in [
        "protocol witness for Swift.Equatable.== infix(A, A) -> Swift.Bool in conformance ShopCart.Status",
        "outlined copy of ShopCart.Item",
        "OUTLINED_FUNCTION_54",
        "partial apply for closure #1 in ShopCart.Cart.load()",
        "type metadata accessor for ShopCart.Cart",
        "Swift.Array.append(__owned A) -> ()",
        "0x100004000",
    ] {
        assert!(!is_app_function_name(helper), "{helper}");
    }
}

#[test]
fn is_app_source_frame_rejects_runtime_scopes_but_keeps_app_closures() {
    let app = source_frame(
        "closure #1 (Swift.Int) -> Swift.Bool in ShopCart.Cart.total(in: Swift.String) -> Swift.Int",
        "/src/ShopCart/Cart.swift",
        9,
        true,
    );
    assert!(is_app_source_frame(&app));
    let stdlib = source_frame(
        "generic specialization <ShopCart.Item> of Swift.Array.append(__owned A) -> ()",
        "/src/ShopCart/Cart.swift",
        9,
        true,
    );
    assert!(!is_app_source_frame(&stdlib));
    let no_file = SourceFrame {
        file: None,
        ..app.clone()
    };
    assert!(!is_app_source_frame(&no_file));
}

#[test]
fn text_card_prints_inlined_frames_in_symbolicate_order() {
    let mut report = report_with_inlined_runtime_frames();
    report.symbolicated.threads[0].rich_frames[3].symbol =
        "ShopCart.ScannerView.Coordinator.init() -> ShopCart.ScannerView.Coordinator".into();
    let card = render_crash_report_human(&report, false);
    let lines: Vec<&str> = card.lines().collect();
    // The last match is the stack line; the first is the "First App Frame" callout.
    let at = lines
        .iter()
        .rposition(|l| l.starts_with("  --> #3  ShopCart"))
        .unwrap_or_else(|| panic!("frame 3 missing:\n{card}"));
    // Same text and order as `xcloom symbolicate` and `atos -i`: innermost inlined frame first.
    let body: Vec<String> =
        crate::ips::frame_text_lines(&report.symbolicated.threads[0].rich_frames[3]);
    assert_eq!(body.len(), 3);
    assert!(lines[at].ends_with(&body[0]), "{card}");
    assert!(body[0].starts_with("closure #1 in closure #2"), "{body:?}");
    assert!(
        body[0].ends_with("[inlined] (<compiler-generated>:0)"),
        "{body:?}"
    );
    // `  --> #3  ` + image name padded to 22 columns + one space.
    let indent = " ".repeat(10 + 22 + 1);
    assert_eq!(lines[at + 1], format!("{indent}{}", body[1]));
    assert_eq!(
        lines[at + 2],
        format!("{indent}ShopCart.ScannerView.Coordinator.init() -> ShopCart.ScannerView.Coordinator + 16 (ScannerView.swift:192)")
    );
    assert!(lines[at + 3].starts_with("  --> #4  ShopCart"));
    assert!(card.contains(
        "First App Frame:\n  --> #3  ShopCart               ShopCart.ScannerView.Coordinator.init() -> ShopCart.ScannerView.Coordinator + 16 (ScannerView.swift:192)"
    ));
}

#[test]
fn unresolved_frame_reads_address_and_offset_in_image() {
    let ips = json!({
        "procName": "OpaqueApp",
        "exception": { "type": "EXC_CRASH", "signal": "SIGABRT" },
        "usedImages": [
            { "name": "OpaqueApp", "uuid": "CAFEBABE-1111-2222-3333-444455556666",
              "base": 0x1_0000_0000u64, "path": "/Applications/OpaqueApp.app/OpaqueApp" },
            { "name": "libsystem_kernel.dylib", "uuid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
              "base": 0x1_a000_0000u64, "path": "/usr/lib/system/libsystem_kernel.dylib" }
        ],
        "threads": [{ "triggered": true, "frames": [
            { "imageIndex": 0, "imageOffset": 0x1234 },
            { "imageIndex": 1, "imageOffset": 0x1234 }
        ]}]
    })
    .to_string();
    let rep = analyze_crash_report(&ips, None, None).unwrap();
    let card = render_crash_report_human(&rep, true);
    // The address itself, then where it falls in its image.
    assert!(
        card.contains("libsystem_kernel.dylib 0x1a0001234 (libsystem_kernel.dylib + 4660)\n"),
        "{card}"
    );
    assert!(
        card.contains("OpaqueApp              0x100001234 (OpaqueApp + 4660)\n"),
        "{card}"
    );
    assert!(
        card.contains("0x100001234 (OpaqueApp + 4660) [unresolved]"),
        "{card}"
    );
    // `xcloom symbolicate` prints the same frame text.
    assert!(rep.symbolicated.threads[0].frames[1]
        .ends_with("0x1a0001234 (libsystem_kernel.dylib + 4660)"));
}

#[test]
fn text_card_reports_truncated_dsym_search_with_search_root_hint() {
    let mut report = analyze_crash_report(&sample_swift_fatal_ips_v2(), None, None).unwrap();
    report.dsym_discovery = Some(DsymDiscoveryReport {
        entries_scanned: 25_000,
        truncated: true,
        ..Default::default()
    });
    let card = render_crash_report_human(&report, false);
    assert!(
        card.contains("dSYM search stopped after 25000 entries"),
        "{card}"
    );
    assert!(card.contains("--search-root <dir>"), "{card}");
}

#[test]
fn explicit_dsym_with_other_uuid_warns_and_falls_back_to_discovery() {
    let td = TempDir::new().unwrap();
    let app_uuid: [u8; 16] = [
        0x2F, 0x6C, 0x58, 0xCA, 0x74, 0xBF, 0x31, 0xB7, 0x8F, 0x16, 0x5A, 0xD0, 0x84, 0x54, 0xA3,
        0x47,
    ];
    let other_uuid: [u8; 16] = [0x0A; 16];
    let right = td
        .path()
        .join("dd/Demo.app.dSYM/Contents/Resources/DWARF/Demo");
    fs::create_dir_all(right.parent().unwrap()).unwrap();
    fs::write(
        &right,
        build_test_dsym_macho(app_uuid, &[(0x1_0000_4000, "_demo_entry")]),
    )
    .unwrap();
    let wrong = td
        .path()
        .join("old/Demo.app.dSYM/Contents/Resources/DWARF/Demo");
    fs::create_dir_all(wrong.parent().unwrap()).unwrap();
    fs::write(&wrong, build_test_dsym_macho(other_uuid, &[])).unwrap();

    let ips = json!({
        "procName": "Demo",
        "exception": { "type": "EXC_BREAKPOINT", "signal": "SIGTRAP" },
        "faultingThread": 0,
        "usedImages": [{
            "name": "Demo",
            "uuid": "2F6C58CA-74BF-31B7-8F16-5AD08454A347",
            "base": 0x1_0000_0000u64,
            "path": "/private/var/containers/Demo.app/Demo"
        }],
        "threads": [{ "triggered": true, "frames": [{ "imageIndex": 0, "imageOffset": 0x4000 }] }]
    })
    .to_string();
    let opts = DsymDiscoveryOptions {
        search_roots: vec![td.path().join("dd")],
        use_default_roots: false,
        ..Default::default()
    };

    let sym = symbolicate_crash_text(&ips, Some(&td.path().join("old")), &opts).unwrap();
    assert_eq!(sym.warnings.len(), 1, "{:?}", sym.warnings);
    let w = &sym.warnings[0];
    assert!(w.contains("0A0A0A0A-0A0A-0A0A-0A0A-0A0A0A0A0A0A"), "{w}");
    assert!(w.contains("2F6C58CA-74BF-31B7-8F16-5AD08454A347"), "{w}");
    let disc = sym.discovery.as_ref().expect("fell back to discovery");
    assert_eq!(disc.loaded_dsym_paths, vec![right]);
    assert_eq!(
        sym.report.matched_dsyms.len(),
        1,
        "{:?}",
        sym.report.matched_dsyms
    );
    let doc = serde_json::to_value(&sym).unwrap();
    assert!(
        doc["warnings"].is_array() && doc["dsym_discovery"].is_object(),
        "{doc}"
    );

    // Discovery found the right dSYM, so the run is not a failure.
    assert_eq!(
        sym.explicit_dsym_failure(Some(&td.path().join("old"))),
        None
    );
    // With nowhere else to look, the wrong dSYM resolves nothing and that is an error that
    // names the explicit dSYM and the UUIDs still missing.
    let nowhere = DsymDiscoveryOptions {
        search_roots: vec![td.path().join("empty")],
        use_default_roots: false,
        ..Default::default()
    };
    let old = td.path().join("old");
    let unresolved = symbolicate_crash_text(&ips, Some(&old), &nowhere).unwrap();
    let msg = unresolved
        .explicit_dsym_failure(Some(&old))
        .expect("failure");
    assert!(
        msg.starts_with(&format!("--dsym {}", old.display())),
        "{msg}"
    );
    assert!(
        msg.contains("2F6C58CA-74BF-31B7-8F16-5AD08454A347"),
        "{msg}"
    );
    assert_eq!(unresolved.explicit_dsym_failure(None), None);

    // A dSYM that matches the report is used as given, without discovery or warnings.
    let direct = symbolicate_crash_text(&ips, Some(&td.path().join("dd")), &opts).unwrap();
    assert!(direct.warnings.is_empty() && direct.discovery.is_none());
    assert_eq!(
        direct.explicit_dsym_failure(Some(&td.path().join("dd"))),
        None
    );
    assert!(serde_json::to_value(&direct)
        .unwrap()
        .get("warnings")
        .is_none());
}

#[test]
fn log_hint_follows_where_the_crashed_process_ran() {
    let hdr = |os: &str, sim: Option<&str>| CrashReportHeader {
        app_name: "Sample".into(),
        bundle_id: None,
        timestamp: None,
        modified_unix: 0,
        exception_type: None,
        exception_signal: None,
        exception_subtype: None,
        termination_reason: None,
        os_version: Some(os.into()),
        pid: None,
        simulator_udid: sim.map(str::to_string),
        file_path: PathBuf::new(),
        size_bytes: 0,
    };
    let udid = "7B7B7B7B-1111-4222-8333-944455556666";
    assert!(recent_logs_hint(&hdr("iPhone OS 27.1 (25B5)", Some(udid)))
        .contains(&format!("xcloom logs --udid {udid}")));
    let device = recent_logs_hint(&hdr("iPhone OS 27.1 (25B5)", None));
    assert!(device.contains("xcloom device crashes"), "{device}");
    assert!(!device.contains("xcloom logs"), "{device}");
    assert!(recent_logs_hint(&hdr("macOS 26.2 (25C56)", None)).contains("log show"));
}

#[test]
fn crash_list_orders_by_the_report_timestamp_not_the_file_mtime() {
    let td = TempDir::new().unwrap();
    let dir = td.path();
    let v1 = |date_line: &str| {
        format!(
            "Process:               SampleApp [42]\nIdentifier:            com.example.sample\n{date_line}OS Version:            iPhone OS 27.0 (24A434)\nException Type:        EXC_CRASH (SIGABRT)\n\nThread 0 Crashed:\n0   SampleApp   0x100004010 main + 16\n"
        )
    };
    // mtimes run the other way round from the crash times (copied or synced reports).
    let a = dir.join("SampleApp-a.ips");
    let b = dir.join("SampleApp-b.ips");
    let c = dir.join("SampleApp-c.ips");
    let undated = dir.join("SampleApp-undated.ips");
    // 2026-11-24 19:46 +0700 = 12:46Z
    write_with_mtime(
        &a,
        &v1("Date/Time:             2026-11-24 19:46:00.000 +0700\n"),
        1_900_000_300,
    );
    // 2026-11-25 07:26 +0700 = 2026-11-25 00:26Z (newest)
    write_with_mtime(
        &b,
        &v1("Date/Time:             2026-11-25 07:26:00.000 +0700\n"),
        1_900_000_100,
    );
    // 2026-11-24 16:46 +0700 = 09:46Z (oldest dated)
    write_with_mtime(
        &c,
        &v1("Date/Time:             2026-11-24 16:46:00.000 +0700\n"),
        1_900_000_200,
    );
    // No timestamp: falls back to its mtime, 2026-11-24 10:00Z.
    write_with_mtime(&undated, &v1(""), 1_795_514_400);

    let all = discover_crash_reports(&CrashDiscoveryOptions {
        search_dirs: vec![dir.to_path_buf()],
        ..Default::default()
    })
    .unwrap();
    let order: Vec<&Path> = all.iter().map(|h| h.file_path.as_path()).collect();
    assert_eq!(
        order,
        [b.as_path(), a.as_path(), undated.as_path(), c.as_path()]
    );
    assert_eq!(all[0].sort_time().1, CRASH_TIME_REPORT);
    assert_eq!(all[2].sort_time(), (1_795_514_400, CRASH_TIME_FILE_MTIME));
    assert!(all[0].sort_time_local().starts_with("2026-11-2"));
}
