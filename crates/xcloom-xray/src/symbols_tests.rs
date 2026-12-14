use super::*;

#[test]
fn parses_xcode_linkmap_and_demangles_swift_symbols() {
    let sample = "\
# Path: /Build/Products/Release-iphoneos/Demo.app/Demo
# Arch: arm64
# Object files:
[  0] linker synthesized
[  1] /DerivedData/Demo/Build/Intermediates.noindex/Sentry.build/Objects-normal/arm64/SentryClient.o
[  2] /DerivedData/Demo/Build/Intermediates.noindex/DemoCore.build/Objects-normal/arm64/FeedView.o
# Sections:
# Address\tSize\tSegment\tSection
0x100004000\t0x00001000\t__TEXT\t__text
# Symbols:
# Address\tSize\tFile\tName
0x100004000\t0x00000800\t[  1] _SentryInitClient
0x100004800\t0x00000600\t[  2] _$s7SwiftUI4ViewPAAE7paddingyQrAA4EdgeO3SetV_14CoreFoundation7CGFloatVSgtF
0x100004E00\t0x00000200\t[  2] _$s8DemoCore8FeedItemVAA12IdentifiableAAWP
# Dead Stripped Symbols:
<<dead>>\t0x00000900\t[  1] _UnusedFunc
";
    let sum = parse_xcode_linkmap(sample, 10).unwrap();
    assert_eq!(sum.total_attributed_bytes, 0x800 + 0x600 + 0x200);
    assert_eq!(sum.swift_witness_and_metadata_bytes, 0x200);
    assert_eq!(sum.top_modules[0].module, "DemoCore");
    assert_eq!(sum.top_modules[0].bytes, 0x800);
    assert_eq!(sum.top_modules[1].module, "Sentry");
    assert_eq!(sum.top_modules[1].bytes, 0x800);
    assert_eq!(sum.module_bytes.get("Sentry"), Some(&0x800));
    assert_eq!(sum.module_bytes.get("DemoCore"), Some(&0x800));
    assert!(sum.top_symbols[1].symbol.contains("SwiftUI"));
    assert_eq!(sum.symbol_bytes.len(), 3);
}

#[test]
fn select_preferred_macho_slice_64_prefers_arm64_over_x86_64_in_fat_binaries() {
    let mut x86 = vec![0u8; 64];
    x86[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    x86[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // x86_64

    let mut arm64 = vec![0u8; 64];
    arm64[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    arm64[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
    arm64[32] = 0x77;

    let mut fat = Vec::new();
    fat.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes());
    // Put x86_64 FIRST in fat header, arm64 SECOND — selector MUST still pick arm64!
    for (cpu, off) in [(0x0100_0007u32, 64u32), (0x0100_000cu32, 128u32)] {
        fat.extend_from_slice(&cpu.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&off.to_be_bytes());
        fat.extend_from_slice(&64u32.to_be_bytes());
        fat.extend_from_slice(&4u32.to_be_bytes());
    }
    fat.resize(64, 0);
    fat.extend_from_slice(&x86);
    fat.resize(128, 0);
    fat.extend_from_slice(&arm64);

    let chosen = select_preferred_macho_slice_64(&fat).unwrap();
    assert_eq!(chosen[32], 0x77);
}

#[test]
fn demangle_symbol_handles_swift_cpp_objc_and_c_linkage_prefixes() {
    assert!(demangle_symbol("_$s4Shop4CartV5totalSivg").contains("Shop.Cart.total"));
    assert!(demangle_symbol("__ZN4core6engine4initEv").contains("core::engine::init"));
    assert_eq!(
        demangle_symbol("-[ViewController viewDidLoad]"),
        "-[ViewController viewDidLoad]"
    );
    assert_eq!(demangle_symbol("_plain_c_helper"), "plain_c_helper");
}

#[test]
fn symbol_attribution_merge_aggregates_multi_binary_modules_deterministically() {
    let lm1 = "\
# Object files:
[  1] /Build/CoreUI.build/Objects-normal/arm64/Button.o
# Symbols:
0x100004000\t0x00001000\t[  1] _CoreButtonDraw
";
    let lm2 = "\
# Object files:
[  1] /Build/CoreUI.build/Objects-normal/arm64/Theme.o
[  2] /Build/NetKit.build/Objects-normal/arm64/Http.o
# Symbols:
0x100004000\t0x00002000\t[  1] _CoreThemeApply
0x100006000\t0x00000800\t[  2] _NetFetch
";
    let mut s1 = parse_xcode_linkmap(lm1, 10).unwrap();
    let s2 = parse_xcode_linkmap(lm2, 10).unwrap();
    s1.merge(s2, 10);
    assert_eq!(s1.total_attributed_bytes, 0x3800);
    assert_eq!(s1.effective_module_bytes().get("CoreUI"), Some(&0x3000));
    assert_eq!(s1.effective_module_bytes().get("NetKit"), Some(&0x800));
}
