use super::linkmap::{pages_spanned_by_range, signed_delta_i64};
use super::model::MAX_TRACKED_PAGES_PER_SYMBOL;
use super::runner::median_opt_u64;
use super::*;
use crate::order_file::ARM64_PAGE_BYTES;
use std::collections::BTreeSet;
use std::fs;

fn build_macho_64_for_test(
    cputype: u32,
    text_start: u64,
    text_len: u64,
    syms: &[(u64, &str)],
) -> Vec<u8> {
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_SYMTAB: u32 = 0x02;

    let p16 = |s: &str| -> [u8; 16] {
        let mut b = [0u8; 16];
        let n = s.len().min(16);
        b[..n].copy_from_slice(&s.as_bytes()[..n]);
        b
    };

    let text_base: u64 = text_start & !0xffff;
    let code_foff: usize = 0x1000;
    let mut strtab = vec![0u8];
    let mut nlist = Vec::new();
    for &(addr, name) in syms {
        let sx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        nlist.extend_from_slice(&sx.to_le_bytes());
        nlist.push(0x0f); // N_SECT | N_EXT
        nlist.push(1);
        nlist.extend_from_slice(&0u16.to_le_bytes());
        nlist.extend_from_slice(&addr.to_le_bytes());
    }

    let symoff = code_foff + 0x1000;
    let stroff = symoff + nlist.len();
    let total_len = stroff + strtab.len();

    let mut macho = Vec::with_capacity(total_len);
    macho.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho.extend_from_slice(&cputype.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&2u32.to_le_bytes());
    macho.extend_from_slice(&2u32.to_le_bytes());
    macho.extend_from_slice(&(152u32 + 24).to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    macho.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    macho.extend_from_slice(&152u32.to_le_bytes());
    macho.extend_from_slice(&p16("__TEXT"));
    macho.extend_from_slice(&text_base.to_le_bytes());
    macho.extend_from_slice(&(text_len + 0x10000).to_le_bytes());
    macho.extend_from_slice(&0u64.to_le_bytes());
    macho.extend_from_slice(&(total_len as u64).to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&1u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    macho.extend_from_slice(&p16("__text"));
    macho.extend_from_slice(&p16("__TEXT"));
    macho.extend_from_slice(&text_start.to_le_bytes());
    macho.extend_from_slice(&text_len.to_le_bytes());
    macho.extend_from_slice(&(code_foff as u32).to_le_bytes());
    macho.extend_from_slice(&2u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0x8000_0400u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    macho.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    macho.extend_from_slice(&24u32.to_le_bytes());
    macho.extend_from_slice(&(symoff as u32).to_le_bytes());
    macho.extend_from_slice(&(syms.len() as u32).to_le_bytes());
    macho.extend_from_slice(&(stroff as u32).to_le_bytes());
    macho.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    macho.resize(symoff, 0);
    macho.extend_from_slice(&nlist);
    macho.extend_from_slice(&strtab);
    macho
}

#[test]
fn classifies_pods_swiftpm_static_libs_frameworks_derived_data_and_app_targets() {
    assert_eq!(
        classify_linkmap_object("linker synthesized", Some("ShopApp")),
        (
            "linker-synthesized".to_string(),
            PackageOwnerKind::LinkerSynthesized
        )
    );
    assert_eq!(
            classify_linkmap_object(
                "/Users/dev/DerivedData/ShopApp-abc/Build/Intermediates.noindex/Pods.build/Release-iphoneos/SDWebImage.build/Objects-normal/arm64/SDWebImageManager.o",
                Some("ShopApp")
            ),
            ("SDWebImage".to_string(), PackageOwnerKind::CocoaPod)
        );
    assert_eq!(
        classify_linkmap_object(
            "/Users/dev/Shop/Pods/Alamofire/Source/Session.o",
            Some("ShopApp")
        ),
        ("Alamofire".to_string(), PackageOwnerKind::CocoaPod)
    );
    assert_eq!(
            classify_linkmap_object(
                "/Users/dev/DerivedData/ShopApp-abc/SourcePackages/checkouts/swift-collections/Sources/OrderedCollections/OrderedSet.o",
                Some("ShopApp")
            ),
            (
                "swift-collections".to_string(),
                PackageOwnerKind::SwiftPackage
            )
        );
    assert_eq!(
        classify_linkmap_object(
            "/Users/dev/Shop/.build/arm64-apple-macosx/release/NIOCore.build/EventLoop.swift.o",
            Some("ShopApp")
        ),
        ("NIOCore".to_string(), PackageOwnerKind::SwiftPackage)
    );
    assert_eq!(
        classify_linkmap_object(
            "/Users/dev/Shop/.build/arm64-apple-macosx/release/libCrypto.a(AES.o)",
            Some("ShopApp")
        ),
        ("Crypto".to_string(), PackageOwnerKind::SwiftPackage)
    );
    assert_eq!(
        classify_linkmap_object(
            "/opt/vendor/libWebRTC.a(peer_connection.o)",
            Some("ShopApp")
        ),
        ("WebRTC".to_string(), PackageOwnerKind::StaticLibrary)
    );
    assert_eq!(
        classify_linkmap_object(
            "/opt/vendor/StripeCore.framework/StripeCore(STPAPIClient.o)",
            Some("ShopApp")
        ),
        ("StripeCore".to_string(), PackageOwnerKind::Framework)
    );
    assert_eq!(
            classify_linkmap_object(
                "/Users/dev/DerivedData/ShopApp-abc/Build/Intermediates.noindex/ShopApp.build/Release-iphoneos/ShopApp.build/Objects-normal/arm64/AppDelegate.o",
                Some("ShopApp")
            ),
            ("ShopApp".to_string(), PackageOwnerKind::AppTarget)
        );
    assert_eq!(
            classify_linkmap_object(
                "/Users/dev/DerivedData/ShopApp-abc/Build/Intermediates.noindex/ShopApp.build/Release-iphoneos/FeedCore.build/Objects-normal/arm64/FeedView.o",
                Some("ShopApp")
            ),
            ("FeedCore".to_string(), PackageOwnerKind::Module)
        );
}

#[test]
fn parses_order_file_comments_arch_object_prefixes_and_cpp_namespaces() {
    let order = "\
# comment line

_main
arm64:_hot_alpha
foo.o:_hot_beta
arm64:bar.o:__ZN4core4initEv
-[AppDelegate application:didFinishLaunchingWithOptions:]
_main
";
    let entries = parse_order_file_symbols(order);
    assert_eq!(entries.len(), 5);
    assert_eq!(entries[0].symbol, "_main");
    assert_eq!(entries[1].arch.as_deref(), Some("arm64"));
    assert_eq!(entries[1].symbol, "_hot_alpha");
    assert_eq!(entries[2].object_file.as_deref(), Some("foo.o"));
    assert_eq!(entries[2].symbol, "_hot_beta");
    assert_eq!(entries[3].arch.as_deref(), Some("arm64"));
    assert_eq!(entries[3].object_file.as_deref(), Some("bar.o"));
    assert_eq!(entries[3].symbol, "__ZN4core4initEv");
    assert_eq!(
        entries[4].symbol,
        "-[AppDelegate application:didFinishLaunchingWithOptions:]"
    );
}

#[test]
fn alternating_schedule_counterbalances_abba_pairs() {
    let sched = build_alternating_schedule(4);
    assert_eq!(sched.len(), 4);
    assert_eq!(
        (sched[0].first, sched[0].second),
        (AbArm::Baseline, AbArm::Ordered)
    );
    assert_eq!(
        (sched[1].first, sched[1].second),
        (AbArm::Ordered, AbArm::Baseline)
    );
    assert_eq!(
        (sched[2].first, sched[2].second),
        (AbArm::Baseline, AbArm::Ordered)
    );
    assert_eq!(
        (sched[3].first, sched[3].second),
        (AbArm::Ordered, AbArm::Baseline)
    );
    assert_eq!(sched[0].label(), "baseline-then-ordered");
    assert_eq!(sched[1].label(), "ordered-then-baseline");
}

#[test]
fn analyzes_linkmap_page_locality_and_ranks_per_package_leaderboard() {
    let linkmap = "\
# Path: /Build/Products/Release-iphoneos/ShopApp.app/ShopApp
# Arch: arm64
# Object files:
[  0] linker synthesized
[  1] /DerivedData/ShopApp/Build/Intermediates.noindex/ShopApp.build/Release-iphoneos/ShopApp.build/Objects-normal/arm64/AppDelegate.o
[  2] /DerivedData/ShopApp/Build/Intermediates.noindex/Pods.build/Release-iphoneos/Alamofire.build/Objects-normal/arm64/Session.o
[  3] /DerivedData/ShopApp/SourcePackages/checkouts/swift-log/Sources/Logging/Logging.o
[  4] /Vendor/libWebRTC.a(peer.o)
# Sections:
# Address\tSize\tSegment\tSection
0x100004000\t0x00020000\t__TEXT\t__text
0x100024000\t0x00001000\t__DATA\t__data
# Symbols:
# Address\tSize\tFile\tName
0x100004000\t0x00000400\t[  1] _main
0x100004400\t0x00003C00\t[  1] _cold_app_ui
0x100008000\t0x00001000\t[  2] _AlamofireBoot
0x100009000\t0x00003000\t[  2] _AlamofireColdUpload
0x10000C000\t0x00000800\t[  3] _SwiftLogInit
0x10000C800\t0x00003800\t[  3] _SwiftLogColdFormat
0x100010000\t0x00000200\t[  4] _WebRTCBootstrap
0x100010200\t0x00004000\t[  4] _WebRTCColdCodec
0x100024000\t0x00000200\t[  1] _global_data_ignored_in_text
# Dead Stripped Symbols:
<<dead>>\t0x00001000\t[  2] _AlamofireDead
";
    let order = "_main\n_AlamofireBoot\n_SwiftLogInit\n_WebRTCBootstrap\n_missing_symbol\n";

    let analysis = analyze_linkmap_order_contribution(linkmap, Some(order), None).unwrap();
    assert_eq!(analysis.arch, "arm64");
    assert_eq!(analysis.page_size_bytes, 16_384);
    assert_eq!(analysis.hot_symbol_source, "order-file");
    assert_eq!(analysis.matched_order_symbols, 4);
    assert_eq!(analysis.unmatched_order_symbols, 1);
    assert_eq!(analysis.hot_symbol_bytes, 0x400 + 0x1000 + 0x800 + 0x200);
    // Scattered across 4 distinct 16 KiB pages (0x100004000, 0x100008000, 0x10000C000, 0x100010000).
    assert_eq!(analysis.hot_pages_before, 4);
    // Packed contiguously starting at 0x100004000 (7,680 B < 16 KiB) -> 1 page!
    assert_eq!(analysis.hot_pages_after, 1);
    assert_eq!(analysis.estimated_page_reduction, 3);

    // Leaderboard ranked by hot_startup_bytes DESC: Alamofire (0x1000), swift-log (0x800), ShopApp (0x400), WebRTC (0x200).
    assert_eq!(analysis.package_leaderboard.len(), 4);
    assert_eq!(analysis.package_leaderboard[0].package, "Alamofire");
    assert_eq!(
        analysis.package_leaderboard[0].kind,
        PackageOwnerKind::CocoaPod
    );
    assert_eq!(analysis.package_leaderboard[0].hot_startup_bytes, 0x1000);
    assert_eq!(analysis.package_leaderboard[0].cold_bytes, 0x3000);
    assert_eq!(analysis.package_leaderboard[0].hot_pages_touched, 1);

    assert_eq!(analysis.package_leaderboard[1].package, "swift-log");
    assert_eq!(
        analysis.package_leaderboard[1].kind,
        PackageOwnerKind::SwiftPackage
    );
    assert_eq!(analysis.package_leaderboard[2].package, "ShopApp");
    assert_eq!(
        analysis.package_leaderboard[2].kind,
        PackageOwnerKind::AppTarget
    );
    assert_eq!(analysis.package_leaderboard[3].package, "WebRTC");
    assert_eq!(
        analysis.package_leaderboard[3].kind,
        PackageOwnerKind::StaticLibrary
    );

    let total_share: f64 = analysis
        .package_leaderboard
        .iter()
        .map(|p| p.share_of_startup_pct)
        .sum();
    assert!((total_share - 100.0).abs() < 0.01);

    let md = render_linkmap_leaderboard_markdown(&analysis);
    assert!(md.contains("Alamofire"));
    assert!(md.contains("swift-log"));
    assert!(md.contains("16 KiB"));
}

#[test]
fn supports_x86_64_4kib_page_size_in_linkmap_and_macho_layout() {
    let linkmap = "\
# Arch: x86_64
# Object files:
[  1] /Build/Core.build/Objects-normal/x86_64/Core.o
# Sections:
0x100001000\t0x00004000\t__TEXT\t__text
# Symbols:
0x100001000\t0x00000100\t[  1] _hot_a
0x100001100\t0x00000F00\t[  1] _cold_a
0x100002000\t0x00000100\t[  1] _hot_b
0x100002100\t0x00000F00\t[  1] _cold_b
0x100003000\t0x00000100\t[  1] _hot_c
";
    let order = "_hot_a\n_hot_b\n_hot_c\n";
    let analysis = analyze_linkmap_order_contribution(linkmap, Some(order), None).unwrap();
    assert_eq!(analysis.page_size_bytes, 4_096);
    assert_eq!(analysis.hot_pages_before, 3);
    assert_eq!(analysis.hot_pages_after, 1);
    assert_eq!(analysis.estimated_page_reduction, 2);
}

#[test]
fn verifies_macho_symtab_packing_and_renders_markdown_and_json() {
    let tmp = tempfile::tempdir().unwrap();
    let base_bin = tmp.path().join("base");
    let ord_bin = tmp.path().join("ordered");

    let base_macho = build_macho_64_for_test(
        0x0100_000c,
        0x1_0000_4000,
        0x1_4000,
        &[
            (0x1_0000_4000, "_cold_0"),
            (0x1_0000_4080, "_hot_1"),
            (0x1_0000_4100, "_cold_1"),
            (0x1_0000_8080, "_hot_2"),
            (0x1_0000_8100, "_cold_2"),
            (0x1_0000_C080, "_hot_3"),
            (0x1_0000_C100, "_cold_3"),
            (0x1_0001_0080, "_hot_4"),
            (0x1_0001_0100, "_cold_4"),
        ],
    );
    let ord_macho = build_macho_64_for_test(
        0x0100_000c,
        0x1_0000_4000,
        0x1_4000,
        &[
            (0x1_0000_4000, "_hot_1"),
            (0x1_0000_4080, "_hot_2"),
            (0x1_0000_4100, "_hot_3"),
            (0x1_0000_4180, "_hot_4"),
            (0x1_0000_4200, "_cold_0"),
            (0x1_0000_8000, "_cold_1"),
            (0x1_0000_C000, "_cold_2"),
            (0x1_0001_0000, "_cold_3"),
            (0x1_0001_4000, "_cold_4"),
        ],
    );
    fs::write(&base_bin, &base_macho).unwrap();
    fs::write(&ord_bin, &ord_macho).unwrap();

    let entries = parse_order_file_symbols("_hot_1\n_hot_2\n_hot_3\n_hot_4\n");
    let check = verify_macho_order_layout(&base_bin, &ord_bin, &entries, None).unwrap();
    assert_eq!(check.page_size_bytes, 16_384);
    assert_eq!(check.hot_pages_before, 4);
    assert_eq!(check.hot_pages_after, 1);
    assert_eq!(check.page_reduction, 3);
    assert_eq!(check.leading_text_offset_bytes, 0);
    assert!((check.order_concordance_pct - 100.0).abs() < 0.01);
    assert!(check.contiguous_leading_verified);

    let report = OrderVerifyReport {
        status: OrderVerifyStatus::Verified,
        status_reason: "Mach-O hot pages packed 4 -> 1".to_string(),
        target_kind: "macos-executable".to_string(),
        baseline_path: base_bin.display().to_string(),
        ordered_path: ord_bin.display().to_string(),
        order_file_path: "startup.order".to_string(),
        linkmap_path: None,
        page_size_bytes: check.page_size_bytes,
        hot_pages_before: check.hot_pages_before,
        hot_pages_after: check.hot_pages_after,
        page_reduction: check.page_reduction,
        hot_symbol_bytes: check.hot_symbol_bytes_after,
        matched_order_symbols: check.matched_ordered_symbols,
        unmatched_order_symbols: check.unmatched_order_symbols,
        layout_check: check,
        rounds: Vec::new(),
        median_pageins_before: None,
        median_pageins_after: None,
        median_majflt_before: None,
        median_majflt_after: None,
        median_minflt_before: None,
        median_minflt_after: None,
        median_phys_footprint_before: None,
        median_phys_footprint_after: None,
        median_launch_ms_before: None,
        median_launch_ms_after: None,
        linkmap_analysis: None,
        package_leaderboard: Vec::new(),
    };
    let md = render_order_verify_markdown(&report);
    assert!(md.contains("## Order File Verification Report"));
    assert!(md.contains("| Hot Startup Pages (16 KiB) | 4 | 1 | -3 |"));
    let json_str = render_order_verify_json(&report).unwrap();
    let roundtrip: OrderVerifyReport = serde_json::from_str(&json_str).unwrap();
    assert_eq!(roundtrip.status, OrderVerifyStatus::Verified);
    assert_eq!(roundtrip.hot_pages_before, 4);
    assert_eq!(roundtrip.hot_pages_after, 1);
}

#[test]
fn rejects_missing_binary_empty_order_file_zero_rounds_and_empty_sim_udid() {
    let tmp = tempfile::tempdir().unwrap();
    let existing_bin = tmp.path().join("bin");
    fs::write(&existing_bin, b"not-even-used-yet").unwrap();
    let valid_order = tmp.path().join("valid.order");
    fs::write(&valid_order, "_main\n").unwrap();
    let empty_order = tmp.path().join("empty.order");
    fs::write(&empty_order, "# comments only\n\n").unwrap();

    // Missing baseline binary
    let mut opts = OrderVerifyOptions::macos_executable(
        tmp.path().join("missing_base"),
        existing_bin.clone(),
        valid_order.clone(),
    );
    let err = verify_order_file_ab(&opts).unwrap_err();
    assert!(err.to_string().contains("baseline binary does not exist"));

    // Missing ordered binary
    opts = OrderVerifyOptions::macos_executable(
        existing_bin.clone(),
        tmp.path().join("missing_ordered"),
        valid_order.clone(),
    );
    let err = verify_order_file_ab(&opts).unwrap_err();
    assert!(err.to_string().contains("ordered binary does not exist"));

    // Empty order file
    opts = OrderVerifyOptions::macos_executable(
        existing_bin.clone(),
        existing_bin.clone(),
        empty_order,
    );
    let err = verify_order_file_ab(&opts).unwrap_err();
    assert!(err.to_string().contains("no orderable symbols"));

    // Zero rounds
    opts = OrderVerifyOptions::macos_executable(
        existing_bin.clone(),
        existing_bin.clone(),
        valid_order.clone(),
    );
    opts.rounds = 0;
    let err = verify_order_file_ab(&opts).unwrap_err();
    assert!(err.to_string().contains("rounds must be at least 1"));

    // Empty simulator UDID
    let sim_app = tmp.path().join("App.app");
    fs::create_dir_all(&sim_app).unwrap();
    let sim_opts =
        OrderVerifyOptions::ios_simulator_app("   ", sim_app.clone(), sim_app, valid_order);
    let err = verify_order_file_ab(&sim_opts).unwrap_err();
    assert!(err.to_string().contains("simulator_udid must be non-empty"));
}

#[test]
fn parses_simctl_launch_pid_and_bundle_id() {
    assert_eq!(
        parse_simctl_launch_pid("com.example.App: 42195\n", "com.example.App"),
        Some(42195)
    );
    assert_eq!(
        parse_simctl_launch_pid("other.App: 123\n", "com.example.App"),
        None
    );
    assert_eq!(
        parse_simctl_launch_pid("com.example.App: 0\n", "com.example.App"),
        None
    );
}

#[test]
fn linkmap_without_order_file_uses_static_heuristic_and_respects_object_qualifiers() {
    let linkmap = "\
# Path: /Build/ShopApp.app/ShopApp
# Arch: arm64
# Object files:
[  1] /Build/ShopApp.build/Objects-normal/arm64/Startup.o
[  2] /Vendor/libPods-ShopApp.a(Pods-ShopApp-umbrella.o)
[  3] /Build/Alpha.build/Objects-normal/arm64/foo.o
[  4] /Build/Beta.build/Objects-normal/arm64/bar.o
# Sections:
0x100004000\t0x00010000\t__TEXT\t__text
# Symbols:
0x100004000\t0x00000400\t[  1] _main
0x100004400\t0x00003C00\t[  1] _cold_worker
0x100008000\t0x00000200\t[  2] +[PodsLoader load]
0x10000C000\t0x00000300\t[  3] _shared_helper
0x100010000\t0x00000500\t[  4] _shared_helper
";
    let static_analysis = analyze_linkmap_order_contribution(linkmap, None, None).unwrap();
    assert_eq!(static_analysis.hot_symbol_source, "static-heuristic");
    assert_eq!(static_analysis.matched_order_symbols, 2);
    assert_eq!(static_analysis.hot_pages_before, 2);
    assert_eq!(static_analysis.hot_pages_after, 1);
    let pods_pkg = static_analysis
        .package_leaderboard
        .iter()
        .find(|p| p.package == "Pods-ShopApp")
        .unwrap();
    assert_eq!(pods_pkg.kind, PackageOwnerKind::CocoaPod);

    // Object-qualified `.order` entry must match only `bar.o`, not `foo.o`.
    let qualified =
        analyze_linkmap_order_contribution(linkmap, Some("bar.o:_shared_helper\n"), None).unwrap();
    assert_eq!(qualified.matched_order_symbols, 1);
    assert_eq!(qualified.hot_symbol_bytes, 0x500);
    assert_eq!(qualified.package_leaderboard[0].package, "Beta");
    assert_eq!(qualified.package_leaderboard[0].hot_startup_bytes, 0x500);
}

#[test]
fn linkmap_analysis_detects_x86_64_page_size_from_optional_macho_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let macho_path = tmp.path().join("IntelApp");
    let macho = build_macho_64_for_test(
        0x0100_0007, // x86_64
        0x1_0000_1000,
        0x4000,
        &[(0x1_0000_1000, "_main"), (0x1_0000_2000, "_hot_init")],
    );
    fs::write(&macho_path, &macho).unwrap();

    // LinkMap omits `# Arch:` and `# Sections:`, so Mach-O supplies x86_64 4 KiB page size!
    let linkmap = "\
# Object files:
[  1] /Build/IntelApp.build/Objects-normal/x86_64/main.o
# Symbols:
0x100001000\t0x00000200\t[  1] _main
0x100002000\t0x00000200\t[  1] _hot_init
";
    let analysis =
        analyze_linkmap_order_contribution(linkmap, Some("_main\n_hot_init\n"), Some(&macho_path))
            .unwrap();
    assert_eq!(analysis.arch, "x86_64");
    assert_eq!(analysis.page_size_bytes, 4_096);
    assert_eq!(analysis.hot_pages_before, 2);
    assert_eq!(analysis.hot_pages_after, 1);
}

#[test]
fn order_file_dedupes_by_arch_and_filters_macho_and_linkmap_by_slice_arch() {
    let order = "\
arm64:_hot_arm
x86_64:_hot_arm
x86_64:_hot_x86
arm64:_hot_arm
";
    let entries = parse_order_file_symbols(order);
    assert_eq!(
        entries.len(),
        3,
        "same symbol with distinct arch prefixes must not be collapsed"
    );
    assert_eq!(entries[0].arch.as_deref(), Some("arm64"));
    assert_eq!(entries[1].arch.as_deref(), Some("x86_64"));
    assert_eq!(entries[2].arch.as_deref(), Some("x86_64"));

    let linkmap = "\
# Arch: arm64
# Object files:
[  1] /Build/App.build/Objects-normal/arm64/main.o
# Sections:
0x100004000\t0x00010000\t__TEXT\t__text
# Symbols:
0x100004000\t0x00000200\t[  1] _hot_arm
0x100008000\t0x00000200\t[  1] _hot_x86
";
    let analysis = analyze_linkmap_order_contribution(linkmap, Some(order), None).unwrap();
    assert_eq!(
        analysis.matched_order_symbols, 1,
        "x86_64-only entry must not match an arm64 LinkMap"
    );
    assert_eq!(analysis.unmatched_order_symbols, 0);
    assert_eq!(analysis.hot_pages_before, 1);

    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("ArmApp");
    let macho = build_macho_64_for_test(
        0x0100_000c,
        0x1_0000_4000,
        0x1_0000,
        &[(0x1_0000_4000, "_hot_arm"), (0x1_0000_8000, "_hot_x86")],
    );
    fs::write(&bin, &macho).unwrap();
    let check = verify_macho_order_layout(&bin, &bin, &entries, None).unwrap();
    assert_eq!(check.total_order_symbols, 1);
    assert_eq!(check.matched_ordered_symbols, 1);
    assert_eq!(check.hot_pages_after, 1);
}

#[test]
fn malformed_huge_symbol_sizes_are_clamped_without_oom_or_overflow() {
    let mut pages = BTreeSet::new();
    pages_spanned_by_range(
        0x1_0000_0000,
        u64::MAX,
        ARM64_PAGE_BYTES,
        u64::MAX,
        &mut pages,
    );
    assert!(pages.len() as u64 <= MAX_TRACKED_PAGES_PER_SYMBOL);

    assert_eq!(signed_delta_i64(u64::MAX, 0), i64::MAX);
    assert_eq!(signed_delta_i64(0, u64::MAX), i64::MIN);
    assert_eq!(signed_delta_i64(10, 25), -15);

    let huge_linkmap = "\
# Arch: arm64
# Object files:
[  1] /Build/Evil.build/Objects-normal/arm64/evil.o
# Sections:
0x100004000\t0x00008000\t__TEXT\t__text
# Symbols:
0x100004000\t0xFFFFFFFFFFFF0000\t[  1] _main
0x100004100\t0xFFFFFFFFFFFF0000\t[  1] _other
";
    let lm_analysis =
        analyze_linkmap_order_contribution(huge_linkmap, Some("_main\n"), None).unwrap();
    assert!(lm_analysis.hot_pages_before <= 4);
    let sym_summary = crate::symbols::parse_xcode_linkmap(huge_linkmap, 5).unwrap();
    assert_eq!(sym_summary.total_attributed_bytes, u64::MAX);
}

#[test]
fn identical_binary_path_or_sha256_returns_unavailable_never_verified() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_a = tmp.path().join("BaseApp");
    let bin_b = tmp.path().join("CopiedApp");
    let order = tmp.path().join("startup.order");
    let macho = build_macho_64_for_test(
        0x0100_000c,
        0x1_0000_4000,
        0x8000,
        &[(0x1_0000_4000, "_main")],
    );
    fs::write(&bin_a, &macho).unwrap();
    fs::write(&bin_b, &macho).unwrap();
    fs::write(&order, "_main\n").unwrap();

    let opts_same_path =
        OrderVerifyOptions::macos_executable(bin_a.clone(), bin_a.clone(), order.clone());
    let rep_same = verify_order_file_ab(&opts_same_path).unwrap();
    assert_eq!(rep_same.status, OrderVerifyStatus::Unavailable);
    assert!(rep_same.rounds.is_empty());
    assert!(rep_same.status_reason.contains("same binary"));

    let opts_same_hash = OrderVerifyOptions::macos_executable(bin_a, bin_b, order);
    let rep_copy = verify_order_file_ab(&opts_same_hash).unwrap();
    assert_eq!(rep_copy.status, OrderVerifyStatus::Unavailable);
    assert!(rep_copy.rounds.is_empty());
    assert!(rep_copy.status_reason.contains("identical SHA-256"));
}

#[test]
fn verdict_guards_against_noise_unbalanced_rounds_and_requires_layout_gain() {
    let base_layout = MachoOrderLayoutCheck {
        arch: "arm64".into(),
        page_size_bytes: ARM64_PAGE_BYTES,
        total_order_symbols: 4,
        matched_baseline_symbols: 4,
        matched_ordered_symbols: 4,
        unmatched_order_symbols: 0,
        hot_symbol_bytes_before: 1024,
        hot_symbol_bytes_after: 1024,
        hot_pages_before: 4,
        hot_pages_after: 4,
        page_reduction: 0,
        hot_span_bytes_before: 65_536,
        hot_span_bytes_after: 65_536,
        leading_text_offset_bytes: 0,
        order_concordance_pct: 100.0,
        contiguous_leading_verified: true,
    };

    // Same layout + 1-pagein noise drop must NOT be Verified.
    let (st_noise, _) = classify_order_verify_verdict(
        &base_layout,
        4,
        Some(50.0),
        Some(49.0),
        None,
        None,
        None,
        None,
    );
    assert_eq!(st_noise, OrderVerifyStatus::NoImprovement);

    // Layout improved + odd unbalanced rounds must NOT be Verified.
    let mut improved_layout = base_layout.clone();
    improved_layout.hot_pages_after = 1;
    improved_layout.page_reduction = 3;
    let (st_odd, reason_odd) = classify_order_verify_verdict(
        &improved_layout,
        3,
        Some(50.0),
        Some(40.0),
        None,
        None,
        None,
        None,
    );
    assert_eq!(st_odd, OrderVerifyStatus::NoImprovement);
    assert!(reason_odd.contains("unbalanced ABBA"));

    // Layout improved + balanced even rounds => Verified.
    let (st_ok, _) = classify_order_verify_verdict(
        &improved_layout,
        4,
        Some(50.0),
        Some(50.0),
        None,
        None,
        None,
        None,
    );
    assert_eq!(st_ok, OrderVerifyStatus::Verified);

    // Non-zero span packing + measurable pagein drop (>= 2 and >= 5%) + even rounds => Verified.
    let mut packed_span = base_layout;
    packed_span.hot_span_bytes_after = 12_000;
    let (st_span_noise, _) = classify_order_verify_verdict(
        &packed_span,
        4,
        Some(100.0),
        Some(99.0),
        None,
        None,
        None,
        None,
    );
    assert_eq!(st_span_noise, OrderVerifyStatus::NoImprovement);
    let (st_span_ok, _) = classify_order_verify_verdict(
        &packed_span,
        4,
        Some(100.0),
        Some(90.0),
        None,
        None,
        None,
        None,
    );
    assert_eq!(st_span_ok, OrderVerifyStatus::Verified);

    // Exercise median and bundle-id helpers so cfg(any(macos, test)) stays warning-free on Linux.
    assert_eq!(median_f64(&[10.0, 2.0, 6.0]), Some(6.0));
    assert_eq!(median_f64(&[1.0, 3.0]), Some(2.0));
    assert_eq!(
        median_opt_u64([Some(4), None, Some(8)].into_iter()),
        Some(6.0)
    );
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("Demo.app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(
            app_dir.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.xcloom.unit</string>
</dict></plist>"#,
        )
        .unwrap();
    assert_eq!(
        read_bundle_id_from_app_dir(&app_dir).unwrap(),
        "io.xcloom.unit"
    );
}
