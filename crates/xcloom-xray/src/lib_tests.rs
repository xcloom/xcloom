use super::*;
use crate::code_size::{attribute_macho_code, DsymIndex};
use crate::report::{render_markdown_report, render_terminal_diff, render_terminal_summary};
use plist::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Every analyzer the `macho_xray` fuzz target drives, on one input. None may panic.
fn run_xray_fuzz_body(data: &[u8]) {
    let _ = macho_deep::is_probably_macho(data);
    let _ = inspect_macho_deep("Fuzz.app/Fuzz", data);
    let _ = attribute_macho_code(data, &DsymIndex::empty(), 16);
    let _ = extract_macho_reachability_graph(data);
    let empty = std::collections::HashSet::new();
    let _ = analyze_macho_reachability(data, &empty, &empty);
    let _ = dead_strip::extract_macho_dead_strip_facts(data);
}

/// `fuzz/regressions/macho_xray/*`: untrusted `nsects` and section sizes must give a clean
/// "not parseable" / error result instead of a 2^32-iteration loop or a wrapped u64 sum.
#[test]
fn fuzz_regressions_macho_xray_fail_cleanly() {
    let symtab =
        include_bytes!("../../../fuzz/regressions/macho_xray/timeout-symtab-segment-nsects-u32max");
    let reach = include_bytes!(
        "../../../fuzz/regressions/macho_xray/timeout-reachability-segment-nsects-huge"
    );
    let rodata =
        include_bytes!("../../../fuzz/regressions/macho_xray/overflow-const-rodata-bytes-sum");
    let sections = include_bytes!("../../../fuzz/regressions/macho_xray/overflow-sections-map-sum");
    for data in [&symtab[..], &reach[..], &rodata[..], &sections[..]] {
        run_xray_fuzz_body(data);
    }

    assert!(attribute_macho_code(symtab, &DsymIndex::empty(), 16).is_none());
    assert!(dead_strip::extract_macho_dead_strip_facts(symtab).is_none());
    assert!(extract_macho_reachability_graph(reach).is_none());
    for data in [&rodata[..], &sections[..]] {
        let err = format!(
            "{:#}",
            inspect_macho_deep("Fuzz.app/Fuzz", data).unwrap_err()
        );
        assert!(
            err.contains("overflows")
                || err.contains("nsects")
                || err.contains("truncated")
                || err.contains("load command"),
            "{err}"
        );
    }

    // Also verify checked u64 section-size addition rejects overflow on a valid `sizeofcmds` header.
    let mut ovf = vec![0u8; 32 + 72 + 2 * 80];
    ovf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    ovf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    ovf[12..16].copy_from_slice(&2u32.to_le_bytes());
    ovf[16..20].copy_from_slice(&1u32.to_le_bytes());
    ovf[20..24].copy_from_slice(&((72 + 2 * 80) as u32).to_le_bytes());
    ovf[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    ovf[36..40].copy_from_slice(&((72 + 2 * 80) as u32).to_le_bytes());
    ovf[40..46].copy_from_slice(b"__TEXT");
    ovf[96..100].copy_from_slice(&2u32.to_le_bytes());
    for (idx, sect) in [b"__const".as_slice(), b"__rodata".as_slice()]
        .iter()
        .enumerate()
    {
        let sp = 32 + 72 + idx * 80;
        ovf[sp..sp + sect.len()].copy_from_slice(sect);
        ovf[sp + 16..sp + 22].copy_from_slice(b"__TEXT");
        ovf[sp + 40..sp + 48].copy_from_slice(&(u64::MAX - 10).to_le_bytes());
    }
    let ovf_err = format!(
        "{:#}",
        inspect_macho_deep("Fuzz.app/Fuzz", &ovf).unwrap_err()
    );
    assert!(ovf_err.contains("overflows"), "{ovf_err}");
}

#[test]
fn oversized_nsects_is_rejected_by_every_section_walker() {
    // One LC_SEGMENT_64 (cmdsize 72, no room for any section) that claims 2^32 - 1 sections.
    let mut m = vec![0u8; 32 + 72];
    m[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    m[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    m[12..16].copy_from_slice(&2u32.to_le_bytes());
    m[16..20].copy_from_slice(&1u32.to_le_bytes());
    m[20..24].copy_from_slice(&72u32.to_le_bytes());
    m[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    m[36..40].copy_from_slice(&72u32.to_le_bytes());
    m[40..46].copy_from_slice(b"__TEXT");
    m[96..100].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(attribute_macho_code(&m, &DsymIndex::empty(), 4).is_none());
    assert!(extract_macho_reachability_graph(&m).is_none());
    assert!(dead_strip::extract_macho_dead_strip_facts(&m).is_none());
    let err = format!("{:#}", inspect_macho_deep("Fuzz", &m).unwrap_err());
    assert!(err.contains("nsects 4294967295"), "{err}");
}

fn pad16(s: &str) -> [u8; 16] {
    let mut b = [0u8; 16];
    let src = s.as_bytes();
    let n = src.len().min(16);
    b[..n].copy_from_slice(&src[..n]);
    b
}

struct RawSectSpec<'a> {
    seg: &'a str,
    sect: &'a str,
    vmaddr: u64,
    flags: u32,
    data: Vec<u8>,
}

/// Build a valid 64-bit arm64 Mach-O binary from arbitrary `(__TEXT / __DATA)` sections and `LC_SYMTAB` entries!
fn build_custom_macho_64(
    sects: &[RawSectSpec<'_>],
    symbols: &[(u8, u64, &str)], // (1-based sect_idx, vmaddr, name)
) -> Vec<u8> {
    let mut text_sects: Vec<&RawSectSpec<'_>> = Vec::new();
    let mut data_sects: Vec<&RawSectSpec<'_>> = Vec::new();
    for s in sects {
        if s.seg == "__DATA" {
            data_sects.push(s);
        } else {
            text_sects.push(s);
        }
    }

    let has_data = !data_sects.is_empty();
    let ncmds: u32 = 1 + 1 + u32::from(has_data) + 1; // LC_UUID + __TEXT + optional __DATA + LC_SYMTAB
    let text_cmd_sz = 72 + text_sects.len() * 80;
    let data_cmd_sz = if has_data {
        72 + data_sects.len() * 80
    } else {
        0
    };
    let sizeofcmds = 24 + text_cmd_sz + data_cmd_sz + 24;
    let hdr_end = (32 + sizeofcmds + 15) & !15;

    let mut cursor = hdr_end;
    let mut text_offs = Vec::new();
    for s in &text_sects {
        cursor = (cursor + 7) & !7;
        text_offs.push(cursor);
        cursor += s.data.len();
    }
    let text_file_end = (cursor + 15) & !15;
    cursor = text_file_end;

    let data_file_start = cursor;
    let mut data_offs = Vec::new();
    for s in &data_sects {
        cursor = (cursor + 7) & !7;
        data_offs.push(cursor);
        cursor += s.data.len();
    }
    let data_file_end = (cursor + 15) & !15;
    cursor = data_file_end;

    let mut strtab = vec![0u8];
    let mut nlist = Vec::new();
    for &(n_sect, n_val, name) in symbols {
        // `local:` names are written without N_EXT, as in an unstripped binary.
        let (name, n_type) = match name.strip_prefix("local:") {
            Some(local) => (local, 0x0e), // N_SECT
            None => (name, 0x0f),         // N_SECT | N_EXT
        };
        let strx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        nlist.extend_from_slice(&strx.to_le_bytes());
        nlist.push(n_type);
        nlist.push(n_sect);
        nlist.extend_from_slice(&0u16.to_le_bytes());
        nlist.extend_from_slice(&n_val.to_le_bytes());
    }
    let symoff = cursor;
    cursor += nlist.len();
    let stroff = cursor;

    let mut buf = Vec::with_capacity(stroff + strtab.len());
    // mach_header_64
    buf.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf.extend_from_slice(&ncmds.to_le_bytes());
    buf.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // LC_UUID
    buf.extend_from_slice(&0x1bu32.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&[0x42; 16]);

    // LC_SEGMENT_64 (__TEXT): map file [0..text_file_end] at vmaddr 0x1_0000_0000
    let text_vmsize = (text_file_end as u64).max(0x10_0000);
    buf.extend_from_slice(&0x19u32.to_le_bytes());
    buf.extend_from_slice(&(text_cmd_sz as u32).to_le_bytes());
    buf.extend_from_slice(&pad16("__TEXT"));
    buf.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf.extend_from_slice(&text_vmsize.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&(text_file_end as u64).to_le_bytes());
    buf.extend_from_slice(&5u32.to_le_bytes());
    buf.extend_from_slice(&5u32.to_le_bytes());
    buf.extend_from_slice(&(text_sects.len() as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    for (s, &foff) in text_sects.iter().zip(text_offs.iter()) {
        let vm = if s.vmaddr != 0 {
            s.vmaddr
        } else {
            0x1_0000_0000u64 + foff as u64
        };
        buf.extend_from_slice(&pad16(s.sect));
        buf.extend_from_slice(&pad16("__TEXT"));
        buf.extend_from_slice(&vm.to_le_bytes());
        buf.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(foff as u32).to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&s.flags.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
    }

    // Optional LC_SEGMENT_64 (__DATA): map [data_file_start..data_file_end] at 0x1_0020_0000
    if has_data {
        let data_fsize = (data_file_end - data_file_start) as u64;
        let data_vmsize = data_fsize.max(0x4_0000);
        buf.extend_from_slice(&0x19u32.to_le_bytes());
        buf.extend_from_slice(&(data_cmd_sz as u32).to_le_bytes());
        buf.extend_from_slice(&pad16("__DATA"));
        buf.extend_from_slice(&0x1_0020_0000u64.to_le_bytes());
        buf.extend_from_slice(&data_vmsize.to_le_bytes());
        buf.extend_from_slice(&(data_file_start as u64).to_le_bytes());
        buf.extend_from_slice(&data_fsize.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&(data_sects.len() as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());

        for (s, &foff) in data_sects.iter().zip(data_offs.iter()) {
            let vm = if s.vmaddr != 0 {
                s.vmaddr
            } else {
                0x1_0020_0000u64 + (foff - data_file_start) as u64
            };
            buf.extend_from_slice(&pad16(s.sect));
            buf.extend_from_slice(&pad16("__DATA"));
            buf.extend_from_slice(&vm.to_le_bytes());
            buf.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
            buf.extend_from_slice(&(foff as u32).to_le_bytes());
            buf.extend_from_slice(&3u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&s.flags.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
        }
    }

    // LC_SYMTAB
    buf.extend_from_slice(&0x02u32.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&(symoff as u32).to_le_bytes());
    buf.extend_from_slice(&(symbols.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(stroff as u32).to_le_bytes());
    buf.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    for (s, &foff) in text_sects.iter().zip(text_offs.iter()) {
        buf.resize(foff, 0);
        buf.extend_from_slice(&s.data);
    }
    buf.resize(text_file_end, 0);
    for (s, &foff) in data_sects.iter().zip(data_offs.iter()) {
        buf.resize(foff, 0);
        buf.extend_from_slice(&s.data);
    }
    buf.resize(data_file_end, 0);
    buf.extend_from_slice(&nlist);
    buf.extend_from_slice(&strtab);
    buf
}

#[test]
fn pr_diff_pinpoints_module_symbol_and_thinned_ota_deltas() {
    let tmp = tempfile::tempdir().unwrap();
    let base_app = tmp.path().join("Base.app");
    let cand_app = tmp.path().join("Cand.app");
    fs::create_dir_all(&base_app).unwrap();
    fs::create_dir_all(&cand_app).unwrap();

    // Base: CoreFeed (4 KB) + Sentry (8 KB)
    let base_bin = build_custom_macho_64(
        &[RawSectSpec {
            seg: "__TEXT",
            sect: "__text",
            vmaddr: 0x1_0001_0000,
            flags: 0x8000_0400,
            data: vec![0x90; 12 * 1024],
        }],
        &[
            (1, 0x1_0001_0000, "local:_$s8CoreFeed8FeedViewV4bodyQrvg"),
            (1, 0x1_0001_1000, "_$s6Sentry12SentryClientC5startyyFZ"),
        ],
    );
    fs::write(base_app.join("DemoApp"), &base_bin).unwrap();

    // Candidate: CoreFeed (4 KB + 28 KB witness table) + Sentry (150 KB = +142 KB regression!)
    let cand_text_len = (4 + 28 + 150) * 1024;
    let cand_bin = build_custom_macho_64(
        &[RawSectSpec {
            seg: "__TEXT",
            sect: "__text",
            vmaddr: 0x1_0001_0000,
            flags: 0x8000_0400,
            data: vec![0x90; cand_text_len],
        }],
        &[
            (1, 0x1_0001_0000, "local:_$s8CoreFeed8FeedViewV4bodyQrvg"),
            (
                1,
                0x1_0001_1000,
                "_$s8CoreFeed8FeedItemVAA12IdentifiableAAWP",
            ),
            (
                1,
                0x1_0001_1000 + 28 * 1024,
                "_$s6Sentry12SentryClientC5startyyFZ",
            ),
        ],
    );
    fs::write(cand_app.join("DemoApp"), &cand_bin).unwrap();

    let base_rep = analyze_target(&base_app).unwrap();
    let cand_rep = analyze_target(&cand_app).unwrap();
    let diff = diff_reports(&base_rep, &cand_rep);

    assert!(diff.delta_thinned_compressed_bytes.unwrap() > 0);
    // Sentry grew by +142 KB (145,408 bytes), CoreFeed grew by +28 KB (28,672 bytes)
    assert_eq!(diff.module_deltas[0], ("Sentry".to_string(), 142 * 1024));
    assert_eq!(diff.module_deltas[1], ("CoreFeed".to_string(), 28 * 1024));

    // Symbol deltas contain both the Sentry function growth and the Swift protocol witness table!
    assert!(
        diff.symbol_deltas
            .iter()
            .any(|(s, d)| s.contains("Sentry") && *d == 142 * 1024),
        "got symbol_deltas: {:?}",
        diff.symbol_deltas
    );
    assert!(
        diff.symbol_deltas
            .iter()
            .any(|(s, d)| s.contains("protocol witness table") && *d == 28 * 1024),
        "got symbol_deltas: {:?}",
        diff.symbol_deltas
    );

    let md = render_markdown_report(&cand_rep, Some(&diff));
    assert!(md.contains("Est. App-Thinned OTA"));
    assert!(md.contains("### Module Size Deltas"));
    // 142 KiB = 145,408 bytes, shown in decimal units.
    assert!(md.contains("| `Sentry` | +145.4 KB |"));
    assert!(md.contains("### Symbol Size Deltas"));
    assert!(md.contains("protocol witness table"));

    let term = render_terminal_diff(&cand_rep, &diff);
    assert!(term.contains("Module Size Deltas:"));
    assert!(term.contains("Sentry"));
    assert!(term.contains("Symbol Size Deltas:"));
}

#[test]
fn unreferenced_code_insight_is_never_high_and_never_recommends_deletion() {
    let entry = |sym: &str, bytes: u64, confidence: &str| DeadFunctionEntry {
        symbol: sym.into(),
        address: "0x1".into(),
        bytes,
        confidence: confidence.into(),
        reason: "test".into(),
    };
    // 100 candidates / 897 KB, as reported for a system app: mostly low-confidence code.
    let audit = DeadStripAudit {
        dead_function_count: 100,
        estimated_reclaimable_code_bytes: 897 * 1024,
        medium_confidence_candidate_count: 2,
        medium_confidence_candidate_bytes: 300 * 1024,
        dead_functions: vec![
            entry("-[Widget refresh]", 400 * 1024, "low"),
            entry("helper", 300 * 1024, "medium"),
        ],
        ..Default::default()
    };
    let insights = generate_insights(
        0,
        Some(0),
        &[],
        &BTreeMap::new(),
        &[],
        &ColdStartAudit::default(),
        &audit,
    );
    let ins = insights
        .iter()
        .find(|i| i.title.contains("no static reference"))
        .expect("unreferenced-code insight");
    assert_ne!(ins.severity, "HIGH");
    assert!(ins.detail.contains("not proof"), "{}", ins.detail);
    assert!(
        !ins.detail.contains("remove unused types"),
        "{}",
        ins.detail
    );
    assert_eq!(ins.estimated_savings_bytes, 300 * 1024);

    let low_only = DeadStripAudit {
        dead_function_count: 100,
        estimated_reclaimable_code_bytes: 897 * 1024,
        dead_functions: vec![entry("-[Widget refresh]", 897 * 1024, "low")],
        ..Default::default()
    };
    let insights = generate_insights(
        0,
        Some(0),
        &[],
        &BTreeMap::new(),
        &[],
        &ColdStartAudit::default(),
        &low_only,
    );
    let ins = insights
        .iter()
        .find(|i| i.title.contains("no static reference"))
        .unwrap();
    assert_eq!(ins.severity, "INFO");
}

#[test]
fn dead_strip_scanner_detects_unused_objc_selectors_and_loose_resources() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Shop.app");
    fs::create_dir_all(app.join("Images")).unwrap();
    fs::create_dir_all(app.join("Config")).unwrap();
    fs::create_dir_all(app.join("_CodeSignature")).unwrap();
    fs::create_dir_all(app.join("Classifier.mlmodelc")).unwrap();

    // Info.plist references `LaunchGuide.pdf`
    let info_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>Shop</string>
    <key>CFBundleIdentifier</key><string>com.example.shop</string>
    <key>CFBundleName</key><string>Shop</string>
    <key>CustomDoc</key><string>LaunchGuide.pdf</string>
</dict>
</plist>"#;
    fs::write(app.join("Info.plist"), info_plist).unwrap();

    // Build `__objc_methname`, `__objc_classname`, `__cstring`, `__ustring`, and `__DATA` ObjC class metadata!
    // Selectors in `__objc_methname` (starting at known VMAddr 0x1_0002_0000? Let's use file-offset-derived VMAddrs? No, even cleaner:
    // let's compute exact offsets within `__objc_methname` and `__DATA,__objc_const` using explicit section VMAddrs? Wait:
    // in `build_custom_macho_64`, `fileoff` of sections is sequential from `hdr_end`, so `map_vmaddr` uses `seg.vmaddr + delta`!
    // Therefore section `vmaddr` MUST equal `seg.vmaddr + (sect_fileoff - seg.fileoff)`!).
    // Let's construct a binary first with empty placeholders or compute exact `hdr_end`!
    // 4 text sections + 3 data sections -> ncmds = 4, text_cmd_sz = 72 + 4*80 = 392, data_cmd_sz = 72 + 3*80 = 312,
    // sizeofcmds = 24 + 392 + 312 + 24 = 752 -> 32 + 752 = 784 (already 16-byte aligned! hdr_end = 784 = 0x310).
    let hdr_end: u64 = 784;
    let text_base: u64 = 0x1_0000_0000;

    let text_code = vec![0xC0u8; 256]; // at 0x310 (len 256 -> ends 0x410)
                                       // __objc_methname at 0x410:
    let mut methnames = Vec::new();
    let push_str = |buf: &mut Vec<u8>, s: &str| -> u64 {
        let off = buf.len() as u64;
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
        off
    };
    let sel_active_off = push_str(&mut methnames, "activeCheckoutTap:");
    let sel_dead_off = push_str(&mut methnames, "unusedLegacyPromo:");
    let sel_viewdidload_off = push_str(&mut methnames, "viewDidLoad");
    let sel_cxx_off = push_str(&mut methnames, ".cxx_destruct");
    // An ivar name: `__objc_methname` holds it, but it is not a method.
    let sel_orphan_off = push_str(&mut methnames, "$__lazy_storage_$_statementCache");
    let sel_prop_get_off = push_str(&mut methnames, "promoTitle");
    let sel_prop_set_off = push_str(&mut methnames, "setPromoTitle:");
    while methnames.len() % 8 != 0 {
        methnames.push(0);
    }
    let methname_foff = hdr_end + text_code.len() as u64; // 0x410
    let methname_vm = text_base + methname_foff;

    // __cstring right after methnames:
    let mut cstrings = Vec::new();
    let cls_name_off = push_str(&mut cstrings, "CheckoutController");
    let _ = push_str(&mut cstrings, "hero_banner"); // matches Images/hero_banner@3x.png
    let _ = push_str(&mut cstrings, "Config/active_routes.json");
    let prop_name_off = push_str(&mut cstrings, "promoTitle");
    let prop_attr_off = push_str(&mut cstrings, "T@\"NSString\",N,C,V_promoTitle");
    while cstrings.len() % 8 != 0 {
        cstrings.push(0);
    }
    let cstring_foff = methname_foff + methnames.len() as u64;
    let cstring_vm = text_base + cstring_foff;

    // __ustring (UTF-16LE) right after cstrings: "vip_card\0" -> matches Images/vip_card@2x.heic
    let mut ustrings = Vec::new();
    for u in "vip_card".encode_utf16().chain(std::iter::once(0u16)) {
        ustrings.extend_from_slice(&u.to_le_bytes());
    }
    while ustrings.len() % 8 != 0 {
        ustrings.push(0);
    }

    // __DATA starts at `data_base = 0x1_0020_0000`:
    // Section 1 in __DATA: `__objc_const` at `data_base + 0`:
    // - `method_list_t` at +0 (8 + 6 * 24 = 152 bytes)
    // - `class_ro_t` at +152 (72 bytes)
    // - `property_list_t` at +224 (8 + 16 = 24 bytes)
    // - `objc_class` at +248 (40 bytes)
    let data_base: u64 = 0x1_0020_0000;
    let mut objc_const = Vec::new();
    objc_const.extend_from_slice(&24u32.to_le_bytes()); // entsize = 24
    objc_const.extend_from_slice(&6u32.to_le_bytes()); // count = 6 methods
    for (sel_off, imp_off) in [
        (sel_active_off, 0u64),
        (sel_dead_off, 64u64),
        (sel_viewdidload_off, 128u64),
        (sel_cxx_off, 192u64),
        (sel_prop_get_off, 224u64),
        (sel_prop_set_off, 240u64),
    ] {
        objc_const.extend_from_slice(&(methname_vm + sel_off).to_le_bytes()); // name
        objc_const.extend_from_slice(&cstring_vm.to_le_bytes()); // types
        objc_const.extend_from_slice(&(text_base + hdr_end + imp_off).to_le_bytes());
        // imp
    }
    assert_eq!(objc_const.len(), 152);

    let ro_vm = data_base + 152;
    let props_vm = data_base + 224;
    objc_const.extend_from_slice(&0u32.to_le_bytes()); // flags
    objc_const.extend_from_slice(&8u32.to_le_bytes()); // instanceStart
    objc_const.extend_from_slice(&16u32.to_le_bytes()); // instanceSize
    objc_const.extend_from_slice(&0u32.to_le_bytes()); // reserved
    objc_const.extend_from_slice(&0u64.to_le_bytes()); // ivarLayout
    objc_const.extend_from_slice(&(cstring_vm + cls_name_off).to_le_bytes()); // name = "CheckoutController"
    objc_const.extend_from_slice(&data_base.to_le_bytes()); // baseMethodList = data_base + 0
    objc_const.extend_from_slice(&0u64.to_le_bytes()); // baseProtocols
    objc_const.extend_from_slice(&0u64.to_le_bytes()); // ivars
    objc_const.extend_from_slice(&0u64.to_le_bytes()); // weakIvarLayout
    objc_const.extend_from_slice(&props_vm.to_le_bytes()); // baseProperties
    assert_eq!(objc_const.len(), 224);
    objc_const.extend_from_slice(&16u32.to_le_bytes()); // property entsize
    objc_const.extend_from_slice(&1u32.to_le_bytes()); // property count
    objc_const.extend_from_slice(&(cstring_vm + prop_name_off).to_le_bytes());
    objc_const.extend_from_slice(&(cstring_vm + prop_attr_off).to_le_bytes());

    let cls_vm = data_base + 248;
    objc_const.extend_from_slice(&((1u64 << 63) | 3).to_le_bytes()); // external bind isa -> must be safely ignored!
    objc_const.extend_from_slice(&0u64.to_le_bytes()); // superclass
    objc_const.extend_from_slice(&0u64.to_le_bytes()); // cache1
    objc_const.extend_from_slice(&0u64.to_le_bytes()); // cache2
    objc_const.extend_from_slice(&(ro_vm | 0x2).to_le_bytes()); // bits (with Swift flag bit 0x2 set!)
    assert_eq!(objc_const.len(), 288);

    // `__objc_classlist`: 1 pointer to `cls_vm`
    let classlist = cls_vm.to_le_bytes().to_vec();
    // `__objc_selrefs`: ONLY references `activeCheckoutTap:` (the ivar name and the property
    // accessors have no selector reference either).
    let selrefs = (methname_vm + sel_active_off).to_le_bytes().to_vec();
    let _ = sel_orphan_off;

    let bin = build_custom_macho_64(
        &[
            RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0,
                flags: 0x8000_0400,
                data: text_code,
            },
            RawSectSpec {
                seg: "__TEXT",
                sect: "__objc_methname",
                vmaddr: 0,
                flags: 0x02,
                data: methnames,
            },
            RawSectSpec {
                seg: "__TEXT",
                sect: "__cstring",
                vmaddr: 0,
                flags: 0x02,
                data: cstrings,
            },
            RawSectSpec {
                seg: "__TEXT",
                sect: "__ustring",
                vmaddr: 0,
                flags: 0,
                data: ustrings,
            },
            RawSectSpec {
                seg: "__DATA",
                sect: "__objc_const",
                vmaddr: 0,
                flags: 0,
                data: objc_const,
            },
            RawSectSpec {
                seg: "__DATA",
                sect: "__objc_classlist",
                vmaddr: 0,
                flags: 0,
                data: classlist,
            },
            RawSectSpec {
                seg: "__DATA",
                sect: "__objc_selrefs",
                vmaddr: 0,
                flags: 0,
                data: selrefs,
            },
        ],
        &[
            (
                1,
                text_base + hdr_end,
                "-[CheckoutController activeCheckoutTap:]",
            ),
            (
                1,
                text_base + hdr_end + 64,
                "-[CheckoutController unusedLegacyPromo:]",
            ),
            (
                1,
                text_base + hdr_end + 128,
                "-[CheckoutController viewDidLoad]",
            ),
            (
                1,
                text_base + hdr_end + 192,
                "-[CheckoutController .cxx_destruct]",
            ),
        ],
    );
    fs::write(app.join("Shop"), &bin).unwrap();

    // Write referenced resources (must NOT be flagged!)
    fs::write(app.join("LaunchGuide.pdf"), vec![0x25; 4_000]).unwrap();
    fs::write(app.join("Images/hero_banner@3x.png"), vec![0x89; 8_000]).unwrap();
    fs::write(app.join("Images/vip_card@2x.heic"), vec![0x11; 6_000]).unwrap();
    fs::write(app.join("Config/active_routes.json"), br#"{"ok":true}"#).unwrap();
    // Write system / compiled internals (must NOT be flagged!)
    fs::write(app.join("_CodeSignature/CodeResources"), b"<plist/>").unwrap();
    fs::write(app.join("Classifier.mlmodelc/metadata.json"), b"[]").unwrap();

    // Write UNUSED loose resources (MUST be flagged!)
    fs::write(
        app.join("Images/unused_campaign_v1.png"),
        vec![0xAA; 40_000],
    )
    .unwrap();
    fs::write(
        app.join("Config/stale_experiments.json"),
        vec![b' '; 15_000],
    )
    .unwrap();

    let rep = analyze_target(&app).unwrap();
    // Only the real, unreferenced method-list entry counts: not the ivar name sitting in
    // `__objc_methname`, and not the accessors of the declared `promoTitle` property.
    assert_eq!(
        rep.dead_strip.sample_unreferenced_selectors,
        vec!["-[CheckoutController unusedLegacyPromo:]".to_string()]
    );
    assert_eq!(rep.dead_strip.unreferenced_objc_selector_count, 1);
    // Verify lifecycle & referenced methods are NOT flagged
    assert!(!rep
        .dead_strip
        .sample_unreferenced_selectors
        .iter()
        .any(|s| s.contains("viewDidLoad")
            || s.contains("cxx_destruct")
            || s.contains("activeCheckoutTap")));

    assert_eq!(
        rep.dead_strip.unused_resource_count, 2,
        "got unused resources: {:?}",
        rep.dead_strip.unused_resources
    );
    assert_eq!(rep.dead_strip.unused_resource_bytes, 55_000);
    assert_eq!(
        rep.dead_strip.unused_resources[0].path,
        "Images/unused_campaign_v1.png"
    );
    assert_eq!(
        rep.dead_strip.unused_resources[1].path,
        "Config/stale_experiments.json"
    );

    // Verify XrayInsight surfaces both dead ObjC methods and unused bundle resources
    assert!(rep
        .insights
        .iter()
        .any(|i| i.title.contains("unused loose bundle resources")
            && i.estimated_savings_bytes == 55_000));
    assert!(rep
        .insights
        .iter()
        .any(|i| i.title.contains("unreferenced Objective-C selectors")));

    let term_sum = render_terminal_summary(&rep);
    assert!(term_sum.contains("Dead-Strip & Unused Resource Audit:"));
    assert!(term_sum.contains("Images/unused_campaign_v1.png"));
}

#[test]
fn startup_order_file_orders_load_inits_main_swift_metadata_and_hot_symbols() {
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("LaunchDemo.xcarchive");
    let app_dir = archive.join("Products/Applications/LaunchDemo.app");
    let dsym_dir = archive.join("dSYMs/LaunchDemo.app.dSYM/Contents/Resources/DWARF");
    fs::create_dir_all(&app_dir).unwrap();
    fs::create_dir_all(&dsym_dir).unwrap();

    // 2 text sections (__text, __init_offsets) + 1 data section (__mod_init_func):
    // ncmds = 4 -> sizeofcmds = 24 + (72+160) + (72+80) + 24 = 432 -> 32 + 432 = 464 = 0x1d0.
    let text_start_off: u32 = 0x1d0;
    let text_vm = 0x1_0000_0000u64 + text_start_off as u64;

    // Place `__init_offsets` pointing to `text_start_off + 0x140` (`__GLOBAL__sub_I_Boot`!)
    let init_offsets_bytes = (text_start_off + 0x140).to_le_bytes().to_vec();
    // Place `__mod_init_func` pointing to `text_vm + 0x180` (`_init_analytics_sdk`!)
    let mod_init_bytes = (text_vm + 0x180).to_le_bytes().to_vec();

    let syms = [
        // Intentionally put cold symbol FIRST in address order to prove tier reordering works!
        (1u8, text_vm, "_cold_archive_export_helper"),
        (1u8, text_vm + 0x40, "_$s10LaunchDemo8RootViewVMa"),
        (1u8, text_vm + 0x80, "_$s10LaunchDemo11SessionDataCMr"),
        (1u8, text_vm + 0xC0, "_$s10LaunchDemo8RootViewV4bodyQrvg"),
        (
            1u8,
            text_vm + 0x100,
            "-[AppDelegate application:didFinishLaunchingWithOptions:]",
        ),
        (1u8, text_vm + 0x140, "__GLOBAL__sub_I_Boot"),
        (1u8, text_vm + 0x180, "_init_analytics_sdk"),
        (1u8, text_vm + 0x1C0, "+[EarlyCrashGuard load]"),
        (1u8, text_vm + 0x200, "_main"),
    ];

    // Stripped `.app` binary (empty symtab!) + full companion `.dSYM` inside `.xcarchive`!
    let stripped_app_bin = build_custom_macho_64(
        &[
            RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0,
                flags: 0x8000_0400,
                data: vec![0xC0; 0x300],
            },
            RawSectSpec {
                seg: "__TEXT",
                sect: "__init_offsets",
                vmaddr: 0,
                flags: 0x16,
                data: init_offsets_bytes.clone(),
            },
            RawSectSpec {
                seg: "__DATA",
                sect: "__mod_init_func",
                vmaddr: 0,
                flags: 0x09,
                data: mod_init_bytes.clone(),
            },
        ],
        &[],
    );
    let full_dsym_bin = build_custom_macho_64(
        &[
            RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0,
                flags: 0x8000_0400,
                data: vec![0xC0; 0x300],
            },
            RawSectSpec {
                seg: "__TEXT",
                sect: "__init_offsets",
                vmaddr: 0,
                flags: 0x16,
                data: init_offsets_bytes,
            },
            RawSectSpec {
                seg: "__DATA",
                sect: "__mod_init_func",
                vmaddr: 0,
                flags: 0x09,
                data: mod_init_bytes,
            },
        ],
        &syms,
    );

    fs::write(app_dir.join("LaunchDemo"), &stripped_app_bin).unwrap();
    fs::write(dsym_dir.join("LaunchDemo"), &full_dsym_bin).unwrap();

    let order_txt = generate_startup_order_file(&archive).unwrap();
    // The static generator guesses from names/sections and must say so in its header.
    assert!(
        order_txt.contains("# Mode: static-heuristic") && order_txt.contains("not measured"),
        "static order file must be labelled as a heuristic:\n{order_txt}"
    );
    let sym_lines: Vec<&str> = order_txt
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    let pos_of = |name: &str| -> usize {
        sym_lines
            .iter()
            .position(|&s| s == name)
            .unwrap_or_else(|| panic!("missing `{name}` in order file:\n{order_txt}"))
    };

    let p_load = pos_of("+[EarlyCrashGuard load]");
    let p_init1 = pos_of("__GLOBAL__sub_I_Boot");
    let p_init2 = pos_of("_init_analytics_sdk");
    let p_main = pos_of("_main");
    let p_launch = pos_of("-[AppDelegate application:didFinishLaunchingWithOptions:]");
    let p_ma = pos_of("_$s10LaunchDemo8RootViewVMa");
    let p_mr = pos_of("_$s10LaunchDemo11SessionDataCMr");
    let p_body = pos_of("_$s10LaunchDemo8RootViewV4bodyQrvg");
    let p_cold = pos_of("_cold_archive_export_helper");

    assert!(p_load < p_init1);
    assert!(p_init1 < p_init2);
    assert!(p_init2 < p_main);
    assert!(p_launch < p_ma);
    assert!(p_ma < p_body);
    assert!(p_mr < p_body);
    assert!(p_body < p_cold);
}

#[test]
fn linkmap_override_diff_pinpoints_exact_object_archive_modules() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Demo.app");
    fs::create_dir_all(&app).unwrap();
    let bin = build_custom_macho_64(
        &[RawSectSpec {
            seg: "__TEXT",
            sect: "__text",
            vmaddr: 0x1_0000_4000,
            flags: 0x8000_0400,
            data: vec![0x90; 4096],
        }],
        &[(1, 0x1_0000_4000, "_main")],
    );
    fs::write(app.join("Demo"), &bin).unwrap();

    let lm_base = tmp.path().join("base-linkmap.txt");
    let lm_cand = tmp.path().join("cand-linkmap.txt");
    fs::write(
            &lm_base,
            "# Object files:\n[  1] /Build/Sentry.build/Objects-normal/arm64/Client.o\n# Symbols:\n0x100004000\t0x00001000\t[  1] _SentryStart\n",
        )
        .unwrap();
    fs::write(
            &lm_cand,
            "# Object files:\n[  1] /Build/Sentry.build/Objects-normal/arm64/Client.o\n[  2] /Libs/libWebRTC.a(peer.o)\n# Symbols:\n0x100004000\t0x00024800\t[  1] _SentryStart\n0x100028800\t0x00010000\t[  2] __ZN6webrtc14PeerConnection4InitEv\n",
        )
        .unwrap();

    let r_base = analyze_target_with_linkmap(&app, Some(&lm_base)).unwrap();
    let r_cand = analyze_target_with_linkmap(&app, Some(&lm_cand)).unwrap();
    let diff = diff_reports(&r_base, &r_cand);

    assert_eq!(diff.module_deltas[0], ("Sentry".to_string(), 0x23800));
    assert_eq!(diff.module_deltas[1], ("libWebRTC.a".to_string(), 0x10000));
    assert!(diff
        .symbol_deltas
        .iter()
        .any(|(s, d)| s.contains("webrtc::PeerConnection::Init") && *d == 0x10000));
}

#[test]
fn deep_assets_car_audit_detects_duplicates_swift_image_resources_and_unused_facets() {
    use xcloom_car::{compile_xcassets, CompileXcassetsOptions};

    let tmp = tempfile::tempdir().unwrap();
    let xcassets = tmp.path().join("Assets.xcassets");
    let app_dir = tmp.path().join("CatalogDemo.app");
    fs::create_dir_all(&xcassets).unwrap();
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(
        xcassets.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // Build two distinct valid PNG payloads (using raw dataset or valid minimal PNG? Let's use `.dataset` with JSON/binary payloads
    // AND/OR valid minimal 1x1 PNGs? Wait: let's write BOTH `.dataset` and `.colorset` or a real PNG! Actually a valid 4x4 PNG or `.dataset` > 128B works everywhere!).
    // Even better: let's create `.dataset` entries >= 256B so `payload_sha256` duplicate detection & facet sizing work identically on Linux & macOS!
    let make_dataset = |name: &str, filename: &str, payload: &[u8]| {
        let dir = xcassets.join(format!("{name}.dataset"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(filename), payload).unwrap();
        fs::write(
                dir.join("Contents.json"),
                format!(
                    r#"{{"data":[{{"filename":"{filename}","idiom":"universal"}}],"info":{{"author":"xcode","version":1}}}}"#
                ),
            )
            .unwrap();
    };

    let shared_blob = vec![0x5Au8; 8_192];
    let unique_active_blob = vec![0xA5u8; 4_096];
    let unique_swift_blob = vec![0x3Cu8; 6_144];
    let unused_promo_blob = vec![0xE7u8; 12_288];

    // 1. Referenced via `__cstring` ("active_hero_config")
    make_dataset("active_hero_config", "hero.bin", &unique_active_blob);
    // 2. Referenced ONLY via Xcode 15+ Swift `ImageResource.onboardingWelcomeCard` in `LC_SYMTAB` (kebab-case in catalog!)
    make_dataset("onboarding-welcome-card", "welcome.bin", &unique_swift_blob);
    // 3 & 4. Identical payload bytes -> duplicate rendition SHA-256 group!
    make_dataset("dup_banner_primary", "b1.bin", &shared_blob);
    make_dataset("dup_banner_copy", "b2.bin", &shared_blob);
    // 5. Completely unreferenced facet -> must be flagged in `unused_car_facets`!
    make_dataset("unused_winter_2022_promo", "dead.bin", &unused_promo_blob);

    let compiled =
        compile_xcassets(&xcassets, &app_dir, &CompileXcassetsOptions::ios("17.0")).unwrap();
    assert!(compiled.car_path.is_file());

    // Build ARM64 Mach-O binary referencing:
    // - `"active_hero_config"` + `"dup_banner_primary"` + `"dup_banner_copy"` in `__cstring`
    // - `_$s21DeveloperToolsSupport13ImageResourceV4DemoE21onboardingWelcomeCardACvgZ` in `LC_SYMTAB` (reachable from `_main` via BL!)
    let mut cstrings = Vec::new();
    for lit in [
        "active_hero_config",
        "dup_banner_primary",
        "dup_banner_copy",
    ] {
        cstrings.extend_from_slice(lit.as_bytes());
        cstrings.push(0);
    }
    while cstrings.len() % 8 != 0 {
        cstrings.push(0);
    }

    // `_main` at +0 calls `BL +0x20` (`onboardingWelcomeCard` getter) so ARM64 reachability marks it LIVE!
    // Also include an UNREACHABLE `ImageResource.unusedWinter2022Promo` getter at +0x40 to prove dead auto-generated asset getters do NOT suppress unused facet detection!!
    let mut code = vec![0u8; 0x80];
    let bl_to_live: u32 = 0x9400_0000 | ((0x20u32 / 4) & 0x03ff_ffff);
    let ret_insn: u32 = 0xd65f_03c0;
    code[0..4].copy_from_slice(&bl_to_live.to_le_bytes());
    code[4..8].copy_from_slice(&ret_insn.to_le_bytes());
    code[0x20..0x24].copy_from_slice(&ret_insn.to_le_bytes());
    code[0x40..0x44].copy_from_slice(&ret_insn.to_le_bytes());

    // 2 text sections -> ncmds = 3, sizeofcmds = 24 + (72 + 160) + 24 = 280 -> 32 + 280 = 312 -> aligned hdr_end = 320 = 0x140.
    let code_vm = 0x1_0000_0140u64;
    let bin = build_custom_macho_64(
        &[
            RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0,
                flags: 0x8000_0400,
                data: code,
            },
            RawSectSpec {
                seg: "__TEXT",
                sect: "__cstring",
                vmaddr: 0,
                flags: 0x02,
                data: cstrings,
            },
        ],
        &[
            (1, code_vm, "_main"),
            (
                1,
                code_vm + 0x20,
                "_$s21DeveloperToolsSupport13ImageResourceV4DemoE21onboardingWelcomeCardACvgZ",
            ),
            (
                1,
                code_vm + 0x40,
                "_$s21DeveloperToolsSupport13ImageResourceV4DemoE21unusedWinter2022PromoACvgZ",
            ),
        ],
    );
    fs::write(app_dir.join("CatalogDemo"), &bin).unwrap();

    let rep = analyze_target(&app_dir).unwrap();
    let car = rep
        .asset_catalogs
        .get("Assets.car")
        .expect("Assets.car summary");
    assert_eq!(car.facet_count, 5);
    assert_eq!(car.asset_breakdown.len(), 5);
    assert!(
        car.duplicate_rendition_wasted_bytes > 0,
        "expected duplicate rendition wasted bytes > 0"
    );
    assert_eq!(car.duplicate_renditions.len(), 1);
    assert_eq!(car.duplicate_renditions[0].count, 2);

    // Verify unused facet detection:
    // - `active_hero_config`, `dup_banner_primary`, `dup_banner_copy` matched via `__cstring`
    // - `onboarding-welcome-card` matched via LIVE Swift `ImageResource.onboardingWelcomeCard`
    // - `unused_winter_2022_promo` had ONLY a DEAD unreachable `ImageResource.unusedWinter2022Promo` getter -> MUST BE FLAGGED!
    assert_eq!(
        rep.dead_strip.unused_car_facet_count, 1,
        "unused_car_facets: {:?}",
        rep.dead_strip.unused_car_facets
    );
    assert_eq!(
        rep.dead_strip.unused_car_facets[0].path,
        "Assets.car::unused_winter_2022_promo"
    );
    assert!(rep
        .insights
        .iter()
        .any(|i| i.title.contains("unreferenced Assets.car facets")));
    assert!(rep.insights.iter().any(|i| i
        .title
        .contains("Duplicate identical renditions inside Assets.car")));
}

#[test]
fn cross_binary_framework_import_reachability_flags_unused_dylib_exports() {
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("MultiBin.app");
    let fw_dir = app_dir.join("Frameworks/AnalyticsKit.framework");
    fs::create_dir_all(&fw_dir).unwrap();

    let ret_insn: u32 = 0xd65f_03c0;

    // 1. Main app (`MH_EXECUTE`, filetype = 2): defines `_main` AND imports undefined external `_AnalyticsTrackLaunch` (`n_type = 0x01`, `n_sect = 0`, `n_value = 0`)!
    let mut app_code = vec![0u8; 64];
    app_code[0..4].copy_from_slice(&ret_insn.to_le_bytes());
    // 1 text section -> ncmds = 3, sizeofcmds = 24 + (72 + 80) + 24 = 200 -> 32 + 200 = 232 -> aligned hdr_end = 240 = 0xF0.
    let app_code_vm = 0x1_0000_00F0u64;
    let mut app_bin = build_custom_macho_64(
        &[RawSectSpec {
            seg: "__TEXT",
            sect: "__text",
            vmaddr: 0,
            flags: 0x8000_0400,
            data: app_code,
        }],
        &[
            (1, app_code_vm, "_main"),
            (0, 0, "_AnalyticsTrackLaunch"), // placeholder patched to N_UNDF | N_EXT (0x01) below
        ],
    );
    // Patch 2nd nlist entry's `n_type` from `0x0f` to `0x01` (`N_UNDF | N_EXT`)!
    // symoff is right after aligned text_file_end: hdr_end (240) + 64 = 304 -> aligned to 16 = 304; 2nd nlist at 304 + 16 = 320 (`n_type` at 324).
    app_bin[324] = 0x01;
    fs::write(app_dir.join("MultiBin"), &app_bin).unwrap();

    // 2. Embedded framework (`MH_DYLIB`, filetype = 6):
    //    - `+0x000` (64B): `_AnalyticsTrackLaunch` (exported, imported by MultiBin!) -> `BL +0x040` (`_analyticsInternalSerialize`)
    //    - `+0x040` (64B): `_analyticsInternalSerialize` (internal helper called by live export -> LIVE!)
    //    - `+0x080` (256B): `_AnalyticsUnusedDebugDump` (exported in dylib, NEVER imported by MultiBin -> DEAD!) -> `BL +0x180`
    //    - `+0x180` (128B): `_analyticsDeadHelper` (called ONLY by dead export -> DEAD!)
    let mut dylib_code = vec![0u8; 0x200];
    let bl_pos = |rel_bytes: i32| -> u32 { 0x9400_0000 | (((rel_bytes / 4) as u32) & 0x03ff_ffff) };
    dylib_code[0x000..0x004].copy_from_slice(&bl_pos(0x40).to_le_bytes());
    dylib_code[0x004..0x008].copy_from_slice(&ret_insn.to_le_bytes());
    dylib_code[0x040..0x044].copy_from_slice(&ret_insn.to_le_bytes());
    dylib_code[0x080..0x084].copy_from_slice(&bl_pos(0x100).to_le_bytes());
    dylib_code[0x084..0x088].copy_from_slice(&ret_insn.to_le_bytes());
    dylib_code[0x180..0x184].copy_from_slice(&ret_insn.to_le_bytes());

    let mut dylib_bin = build_custom_macho_64(
        &[RawSectSpec {
            seg: "__TEXT",
            sect: "__text",
            vmaddr: 0,
            flags: 0x8000_0400,
            data: dylib_code,
        }],
        &[
            (1, app_code_vm, "_AnalyticsTrackLaunch"),
            (1, app_code_vm + 0x040, "_analyticsInternalSerialize"),
            (1, app_code_vm + 0x080, "_AnalyticsUnusedDebugDump"),
            (1, app_code_vm + 0x180, "_analyticsDeadHelper"),
        ],
    );
    // Set `mach_header_64.filetype` (offset 12..16) to `0x06` (`MH_DYLIB`)!
    dylib_bin[12..16].copy_from_slice(&6u32.to_le_bytes());
    fs::write(fw_dir.join("AnalyticsKit"), &dylib_bin).unwrap();

    let rep = analyze_target(&app_dir).unwrap();
    assert_eq!(
        rep.dead_strip.dead_function_count, 2,
        "expected 2 dead dylib functions, got: {:?}",
        rep.dead_strip.dead_functions
    );
    assert_eq!(rep.dead_strip.estimated_reclaimable_code_bytes, 256 + 128);
    assert!(rep
        .dead_strip
        .dead_functions
        .iter()
        .any(|f| f.symbol == "AnalyticsUnusedDebugDump" && f.bytes == 256));
    assert!(rep
        .dead_strip
        .dead_functions
        .iter()
        .any(|f| f.symbol == "analyticsDeadHelper" && f.bytes == 128));
    assert!(!rep
        .dead_strip
        .dead_functions
        .iter()
        .any(|f| f.symbol.contains("AnalyticsTrackLaunch")
            || f.symbol.contains("analyticsInternalSerialize")));
}

#[test]
fn end_to_end_symbolset_vector_glyph_audit_and_lc_build_version_report() {
    use crate::report::render_html_treemap;
    use xcloom_car::{compile_xcassets, CompileXcassetsOptions};

    let tmp = tempfile::tempdir().unwrap();
    let xcassets = tmp.path().join("Assets.xcassets");
    let app_dir = tmp.path().join("SymbolDemo.app");
    fs::create_dir_all(&xcassets).unwrap();
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(
        xcassets.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // A real SF Symbol template: actool (and so XCLoom) rejects one without guides.
    let svg_doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3300 2200">
 <g id="Notes"><text id="template-version">5.0</text></g>
 <g id="Guides">
  <line id="Capline-S" x1="263" y1="635.54" x2="3036" y2="635.54"/>
  <line id="Baseline-S" x1="263" y1="706.0" x2="3036" y2="706.0"/>
  <line id="Capline-M" x1="263" y1="1435.54" x2="3036" y2="1435.54"/>
  <line id="Baseline-M" x1="263" y1="1506.0" x2="3036" y2="1506.0"/>
  <line id="Capline-L" x1="263" y1="2235.54" x2="3036" y2="2235.54"/>
  <line id="Baseline-L" x1="263" y1="2306.0" x2="3036" y2="2306.0"/>
  <line id="left-margin-Regular-M" x1="1391.3" y1="1350" x2="1391.3" y2="1550"/>
  <line id="right-margin-Regular-M" x1="1508.7" y1="1350" x2="1508.7" y2="1550"/>
 </g>
 <g id="Symbols">
  <g id="Regular-M"><path d="M1395 1436 L1465 1436 L1430 1506 Z"/></g>
 </g>
</svg>"#;

    let make_symbolset = |parent: &Path, name: &str| {
        let dir = parent.join(format!("{name}.symbolset"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("symbol.svg"), svg_doc).unwrap();
        fs::write(
                dir.join("Contents.json"),
                r#"{"info":{"author":"xcode","version":1},"symbols":[{"filename":"symbol.svg","idiom":"universal"}]}"#,
            )
            .unwrap();
    };

    // 1. Referenced via `__cstring` `"wallet.pass.fill"`
    make_symbolset(&xcassets, "wallet.pass.fill");
    // 2. UNREFERENCED sibling `"wallet.pass"` (with ONLY a dead `ImageResource.walletPass` getter!) — must NOT be masked by `"wallet.pass.fill"`!
    make_symbolset(&xcassets, "wallet.pass");
    // 3. Referenced via `Info.plist` (`"badge.verified"`)
    make_symbolset(&xcassets, "badge.verified");
    // 4. Namespaced `Brand/sparkle.fill.symbolset` (`provides-namespace: true`) referenced via LIVE `ImageResource.Brand.sparkleFill`!
    let brand_dir = xcassets.join("Brand");
    fs::create_dir_all(&brand_dir).unwrap();
    fs::write(
        brand_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#,
    )
    .unwrap();
    make_symbolset(&brand_dir, "sparkle.fill");

    let compiled =
        compile_xcassets(&xcassets, &app_dir, &CompileXcassetsOptions::ios("17.0")).unwrap();
    assert!(compiled.car_path.is_file());

    let info_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>SymbolDemo</string>
    <key>CFBundleIdentifier</key><string>com.example.symboldemo</string>
    <key>CFBundleDisplayName</key><string>SymbolDemo</string>
    <key>CFBundleShortVersionString</key><string>2.4.0</string>
    <key>CFBundleVersion</key><string>42</string>
    <key>VerifiedBadgeSymbol</key><string>badge.verified</string>
</dict>
</plist>"#;
    fs::write(app_dir.join("Info.plist"), info_plist).unwrap();

    let mut cstrings = Vec::new();
    cstrings.extend_from_slice(b"wallet.pass.fill\0");
    while cstrings.len() % 8 != 0 {
        cstrings.push(0);
    }

    // `_main` at +0 calls `BL +0x20` (`ImageResource.Brand.sparkleFill` -> LIVE!), leaving `+0x40` (`ImageResource.walletPass`) DEAD!
    let mut code = vec![0u8; 0x60];
    let bl_to_live: u32 = 0x9400_0000 | ((0x20u32 / 4) & 0x03ff_ffff);
    let ret_insn: u32 = 0xd65f_03c0;
    code[0..4].copy_from_slice(&bl_to_live.to_le_bytes());
    code[4..8].copy_from_slice(&ret_insn.to_le_bytes());
    code[0x20..0x24].copy_from_slice(&ret_insn.to_le_bytes());
    code[0x40..0x44].copy_from_slice(&ret_insn.to_le_bytes());

    // Inject `LC_BUILD_VERSION` (`0x32`, 24B: platform=2 ios, minos=17.0, sdk=18.2, ntools=0) by replacing `LC_UUID` in `build_custom_macho_64`!
    let code_vm = 0x1_0000_0140u64;
    let mut bin = build_custom_macho_64(
        &[
            RawSectSpec {
                seg: "__TEXT",
                sect: "__text",
                vmaddr: 0,
                flags: 0x8000_0400,
                data: code,
            },
            RawSectSpec {
                seg: "__TEXT",
                sect: "__cstring",
                vmaddr: 0,
                flags: 0x02,
                data: cstrings,
            },
        ],
        &[
            (1, code_vm, "_main"),
            (
                1,
                code_vm + 0x20,
                "_$s21DeveloperToolsSupport13ImageResourceV4DemoE5BrandO11sparkleFillACvgZ",
            ),
            (
                1,
                code_vm + 0x40,
                "_$s21DeveloperToolsSupport13ImageResourceV4DemoE10walletPassACvgZ",
            ),
        ],
    );
    // Replace first 24-byte load command at offset 32..56 with `LC_BUILD_VERSION`!
    bin[32..36].copy_from_slice(&0x32u32.to_le_bytes());
    bin[36..40].copy_from_slice(&24u32.to_le_bytes());
    bin[40..44].copy_from_slice(&2u32.to_le_bytes()); // PLATFORM_IOS
    bin[44..48].copy_from_slice(&(17u32 << 16).to_le_bytes()); // minos 17.0
    bin[48..52].copy_from_slice(&((18u32 << 16) | (2u32 << 8)).to_le_bytes()); // sdk 18.2
    bin[52..56].copy_from_slice(&0u32.to_le_bytes()); // ntools = 0
    fs::write(app_dir.join("SymbolDemo"), &bin).unwrap();

    let rep = analyze_target(&app_dir).unwrap();

    // 1. Verify `LC_BUILD_VERSION` surfaced on `MachoBinaryAudit`, terminal summary, and Markdown report!
    assert_eq!(rep.binaries.len(), 1);
    assert_eq!(rep.binaries[0].build_versions.len(), 1);
    assert_eq!(rep.binaries[0].build_versions[0].platform, "ios");
    assert_eq!(rep.binaries[0].build_versions[0].minos, "17.0");
    assert_eq!(rep.binaries[0].build_versions[0].sdk, "18.2");

    // 2. Verify `AssetKind::VectorGlyph` classification & unused `.symbolset` detection!
    let car = rep.asset_catalogs.get("Assets.car").unwrap();
    assert_eq!(car.facet_count, 4);
    assert!(car
        .asset_breakdown
        .iter()
        .all(|f| f.asset_kind == AssetKind::VectorGlyph));

    assert_eq!(rep.dead_strip.audited_vector_glyph_count, 4);
    assert_eq!(
        rep.dead_strip.unused_vector_glyph_count, 1,
        "unused_vector_glyphs: {:?}",
        rep.dead_strip.unused_vector_glyphs
    );
    assert_eq!(
        rep.dead_strip.unused_vector_glyphs[0].path,
        "Assets.car::wallet.pass"
    );
    assert!(rep
        .insights
        .iter()
        .any(|i| i.title.contains("vector glyphs (.symbolset)")));

    let term = render_terminal_summary(&rep);
    assert!(term.contains("ios minos 17.0 sdk 18.2"), "term:\n{term}");
    assert!(
        term.contains("Unused Vector Glyphs (.symbolset): 1 / 4"),
        "term:\n{term}"
    );

    let md = render_markdown_report(&rep, None);
    assert!(
        md.contains("Mach-O Slice Build Versions (`LC_BUILD_VERSION`)"),
        "md:\n{md}"
    );
    assert!(
        md.contains("| `SymbolDemo` | `arm64` | `ios` | `17.0` | `18.2` |"),
        "md:\n{md}"
    );
    assert!(
        md.contains("Unused Custom SF Symbols (`.symbolset` VectorGlyph)"),
        "md:\n{md}"
    );

    let html = render_html_treemap(&rep);
    assert!(html.contains("SymbolDemo"));
}

#[test]
fn ipa_streaming_archive_analysis_preserves_compressed_sizes_and_build_versions() {
    use std::io::Write;
    let tmp = tempfile::tempdir().unwrap();
    let ipa_path = tmp.path().join("Demo.ipa");

    let mut bin = build_custom_macho_64(
        &[RawSectSpec {
            seg: "__TEXT",
            sect: "__text",
            vmaddr: 0x1_0000_0200,
            flags: 0x8000_0400,
            data: vec![0xd6, 0x5f, 0x03, 0xc0],
        }],
        &[(1, 0x1_0000_0200, "_main")],
    );
    bin[32..36].copy_from_slice(&0x32u32.to_le_bytes());
    bin[36..40].copy_from_slice(&24u32.to_le_bytes());
    bin[40..44].copy_from_slice(&2u32.to_le_bytes());
    bin[44..48].copy_from_slice(&(18u32 << 16).to_le_bytes());
    bin[48..52].copy_from_slice(&(26u32 << 16).to_le_bytes());
    bin[52..56].copy_from_slice(&0u32.to_le_bytes());

    // Minimal ZIP (stored method=0) containing `Payload/Demo.app/Demo`
    let name = b"Payload/Demo.app/Demo";
    let crc = {
        let mut c = 0xffff_ffffu32;
        for &b in &bin {
            c ^= b as u32;
            for _ in 0..8 {
                c = if (c & 1) != 0 {
                    (c >> 1) ^ 0xedb8_8320
                } else {
                    c >> 1
                };
            }
        }
        !c
    };
    let mut zip_bytes = Vec::new();
    // Local file header
    zip_bytes.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // stored
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&crc.to_le_bytes());
    zip_bytes.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    zip_bytes.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    zip_bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(name);
    zip_bytes.extend_from_slice(&bin);

    let cd_off = zip_bytes.len() as u32;
    zip_bytes.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&20u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&crc.to_le_bytes());
    zip_bytes.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    zip_bytes.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    zip_bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u32.to_le_bytes());
    zip_bytes.extend_from_slice(&0u32.to_le_bytes());
    zip_bytes.extend_from_slice(name);
    let cd_sz = (zip_bytes.len() as u32) - cd_off;

    zip_bytes.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&1u16.to_le_bytes());
    zip_bytes.extend_from_slice(&1u16.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_sz.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_off.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());

    let mut f = fs::File::create(&ipa_path).unwrap();
    f.write_all(&zip_bytes).unwrap();

    let rep = analyze_target(&ipa_path).unwrap();
    assert_eq!(rep.binaries.len(), 1);
    assert_eq!(rep.binaries[0].relative_path, "Demo");
    assert_eq!(rep.binaries[0].build_versions[0].minos, "18.0");
    assert_eq!(rep.binaries[0].build_versions[0].sdk, "26.0");
}

fn build_macho_with_build_version(cputype: u32, cpusubtype: u32, platform: u32) -> Vec<u8> {
    let mut bv_payload = Vec::new();
    bv_payload.extend_from_slice(&platform.to_le_bytes());
    bv_payload.extend_from_slice(&(18u32 << 16).to_le_bytes());
    bv_payload.extend_from_slice(&((18u32 << 16) | (2u32 << 8)).to_le_bytes());
    bv_payload.extend_from_slice(&0u32.to_le_bytes());
    let cmdsize: u32 = 24;
    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    out.extend_from_slice(&cputype.to_le_bytes());
    out.extend_from_slice(&cpusubtype.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&cmdsize.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x32u32.to_le_bytes()); // LC_BUILD_VERSION
    out.extend_from_slice(&cmdsize.to_le_bytes());
    out.extend_from_slice(&bv_payload);
    out.resize(4096, 0);
    out
}

fn build_fat_macho(slices: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut fat = Vec::new();
    fat.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    fat.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut cursor = (8 + slices.len() * 20 + 15) & !15;
    let mut offsets = Vec::with_capacity(slices.len());
    for (cpu, sub, bytes) in slices {
        offsets.push(cursor);
        fat.extend_from_slice(&cpu.to_be_bytes());
        fat.extend_from_slice(&sub.to_be_bytes());
        fat.extend_from_slice(&(cursor as u32).to_be_bytes());
        fat.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        fat.extend_from_slice(&4u32.to_be_bytes());
        cursor = (cursor + bytes.len() + 15) & !15;
    }
    for (idx, (_, _, bytes)) in slices.iter().enumerate() {
        fat.resize(offsets[idx], 0);
        fat.extend_from_slice(bytes);
    }
    fat
}

#[test]
fn thin_arm64_simulator_binary_is_labeled_simulator_only_without_lipo_x86_64_or_fake_savings() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("PodsApp.app");
    fs::create_dir_all(&app).unwrap();

    // Thin single-slice arm64 Mach-O with LC_BUILD_VERSION platform = 7 (PLATFORM_IOSSIMULATOR).
    let thin_sim = build_macho_with_build_version(0x0100_000c, 0, 7);
    fs::write(app.join("PodsApp"), &thin_sim).unwrap();

    let rep = analyze_target(&app).unwrap();
    assert_eq!(rep.binaries.len(), 1);
    assert_eq!(rep.binaries[0].archs, vec!["arm64"]);
    assert!(rep.binaries[0].has_simulator_or_x86_slice);

    // Must NOT emit "Simulator x86_64 slice", must NOT suggest `lipo -remove x86_64`,
    // and must NOT fabricate a 50% savings estimate or thinned OTA deduction.
    assert!(
        !rep.insights
            .iter()
            .any(|i| i.title.contains("x86_64") || i.detail.contains("lipo -remove x86_64")),
        "thin arm64 simulator binary falsely flagged as x86_64: {:?}",
        rep.insights
    );
    let sim_insight = rep
        .insights
        .iter()
        .find(|i| i.title.contains("Simulator-only arm64 binary"))
        .unwrap_or_else(|| {
            panic!(
                "expected accurate simulator-only insight, got: {:?}",
                rep.insights
            )
        });
    assert_eq!(sim_insight.severity, "INFO");
    assert_eq!(sim_insight.estimated_savings_bytes, 0);
    assert_eq!(rep.thinned_compressed_bytes, Some(rep.compressed_bytes));
}

#[test]
fn fat_arm64_plus_x86_64_binary_emits_lipo_remove_x86_64_insight_and_half_savings() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("UniversalSim.app");
    fs::create_dir_all(&app).unwrap();

    // Fat binary containing arm64 (ios-simulator) + x86_64 (ios-simulator).
    let arm64_sim = build_macho_with_build_version(0x0100_000c, 0, 7);
    let x86_sim = build_macho_with_build_version(0x0100_0007, 0, 7);
    let fat = build_fat_macho(&[(0x0100_000c, 0, arm64_sim), (0x0100_0007, 0, x86_sim)]);
    let fat_len = fat.len() as u64;
    fs::write(app.join("UniversalSim"), &fat).unwrap();

    let rep = analyze_target(&app).unwrap();
    assert_eq!(rep.binaries.len(), 1);
    assert_eq!(rep.binaries[0].archs, vec!["arm64", "x86_64"]);

    let x86_insight = rep
        .insights
        .iter()
        .find(|i| i.title.contains("Simulator x86_64 slice"))
        .unwrap_or_else(|| {
            panic!(
                "expected Simulator x86_64 slice insight for fat binary, got: {:?}",
                rep.insights
            )
        });
    assert_eq!(x86_insight.severity, "HIGH");
    assert!(x86_insight.detail.contains("lipo -remove x86_64"));
    assert_eq!(x86_insight.estimated_savings_bytes, fat_len / 2);
    assert!(rep.thinned_compressed_bytes.unwrap() < rep.compressed_bytes);
}

#[test]
fn fat_device_plus_arm64_simulator_binary_avoids_broken_lipo_x86_64_advice() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("MixedArm.app");
    fs::create_dir_all(&app).unwrap();

    let arm64e_dev = build_macho_with_build_version(0x0100_000c, 2, 2); // ios
    let arm64_sim = build_macho_with_build_version(0x0100_000c, 0, 7); // ios-simulator
    let fat = build_fat_macho(&[(0x0100_000c, 2, arm64e_dev), (0x0100_000c, 0, arm64_sim)]);
    let fat_len = fat.len() as u64;
    fs::write(app.join("MixedArm"), &fat).unwrap();

    let rep = analyze_target(&app).unwrap();
    assert!(!rep
        .insights
        .iter()
        .any(|i| i.detail.contains("lipo -remove x86_64")));
    let sim_insight = rep
        .insights
        .iter()
        .find(|i| i.title.contains("Embedded simulator slice"))
        .unwrap_or_else(|| {
            panic!(
                "expected Embedded simulator slice insight, got: {:?}",
                rep.insights
            )
        });
    assert_eq!(sim_insight.severity, "HIGH");
    assert_eq!(sim_insight.estimated_savings_bytes, fat_len / 2);
}

#[test]
fn bundled_json_and_binary_plist_catalogs_mark_referenced_assets_used_and_keep_unreferenced_flagged(
) {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("CatalogDemo.app");
    fs::create_dir_all(app.join("Images")).unwrap();

    // Info.plist
    let mut info = plist::Dictionary::new();
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("dev.xcloom.catalog".into()),
    );
    info.insert("CFBundleName".into(), Value::String("CatalogDemo".into()));
    Value::Dictionary(info)
        .to_file_xml(app.join("Info.plist"))
        .unwrap();

    // Minimal Mach-O binary so dead_strip analyzer runs
    let bin = build_macho_with_build_version(0x0100_000c, 0, 7);
    fs::write(app.join("CatalogDemo"), &bin).unwrap();

    // JSON catalog referencing `hero_card_banner` (by stem) and `Images/scene_cover_01.png` (by path),
    // PLUS prose sentences and URLs that MUST NOT hide unused assets!
    fs::write(
            app.join("catalog.json"),
            r#"{"cards":[{"hero":"hero_card_banner","cover":"Images/scene_cover_01.png","description":"Welcome to our home page with dark logo and bg","url":"https://example.com/orphan_url_image.png"}]}"#,
        )
        .unwrap();

    // Self-referential loose JSON file whose own content mentions its own stem/filename:
    // must NEVER exempt itself from unused-resource detection!
    fs::write(
        app.join("self_referential_orphan.json"),
        r#"{"id":"self_referential_orphan","file":"self_referential_orphan.json"}"#,
    )
    .unwrap();

    // Binary plist catalog referencing `plist_badge_icon.png` and `plist_theme_backdrop`
    let mut pdict = plist::Dictionary::new();
    pdict.insert("icon".into(), Value::String("plist_badge_icon.png".into()));
    pdict.insert(
        "themes".into(),
        Value::Array(vec![Value::String("plist_theme_backdrop".into())]),
    );
    pdict.insert(
        "privacy_copy".into(),
        Value::String("Uses dark logo on home screen".into()),
    );
    Value::Dictionary(pdict)
        .to_file_binary(app.join("ThemeCatalog.plist"))
        .unwrap();

    // Assets referenced ONLY via JSON or binary plist (never in Mach-O)
    let dummy_png = vec![0x89u8; 4096];
    fs::write(app.join("hero_card_banner.png"), &dummy_png).unwrap();
    fs::write(app.join("Images/scene_cover_01.png"), &dummy_png).unwrap();
    fs::write(app.join("plist_badge_icon.png"), &dummy_png).unwrap();
    fs::write(app.join("plist_theme_backdrop.jpg"), &dummy_png).unwrap();

    // Genuinely unreferenced assets (including words appearing inside prose/URLs above!)
    fs::write(app.join("truly_orphan_unused_artwork.png"), &dummy_png).unwrap();
    fs::write(app.join("home.png"), &dummy_png).unwrap();
    fs::write(app.join("logo.png"), &dummy_png).unwrap();
    fs::write(app.join("orphan_url_image.png"), &dummy_png).unwrap();

    let rep = analyze_target(&app).unwrap();
    assert_eq!(rep.total_bytes, rep.uncompressed_bytes);

    let unused_paths: Vec<&str> = rep
        .dead_strip
        .unused_resources
        .iter()
        .chain(rep.dead_strip.low_confidence_unused_resources.iter())
        .map(|e| e.path.as_str())
        .collect();

    assert!(
        !unused_paths.iter().any(|p| p.contains("hero_card_banner")),
        "JSON-referenced asset must not be flagged unused: {unused_paths:?}"
    );
    assert!(
        !unused_paths.iter().any(|p| p.contains("scene_cover_01")),
        "JSON path-referenced asset must not be flagged unused: {unused_paths:?}"
    );
    assert!(
        !unused_paths.iter().any(|p| p.contains("plist_badge_icon")),
        "binary plist-referenced asset must not be flagged unused: {unused_paths:?}"
    );
    assert!(
        !unused_paths
            .iter()
            .any(|p| p.contains("plist_theme_backdrop")),
        "binary plist stem-referenced asset must not be flagged unused: {unused_paths:?}"
    );
    for must_be_unused in [
        "truly_orphan_unused_artwork.png",
        "home.png",
        "logo.png",
        "orphan_url_image.png",
        "self_referential_orphan.json",
    ] {
        assert!(
                unused_paths.iter().any(|p| p.contains(must_be_unused)),
                "asset '{must_be_unused}' must still be flagged unused (prose/URL/self-ref must not hide it): {unused_paths:?}"
            );
    }

    let compact = crate::report::build_compact_summary_json(&rep);
    assert_eq!(compact["total_bytes"], rep.uncompressed_bytes);
    assert_eq!(compact["uncompressed_bytes"], rep.uncompressed_bytes);
    let human = crate::report::render_compact_summary(&rep, None);
    assert!(human.contains("XCLoom X-Ray Summary"), "{human}");
}

#[test]
fn xray_bundle_preserves_fat_static_archive_with_headerpad_unavailable_reason() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("ArchiveBundle.app");
    let fw = app.join("Frameworks").join("Foo.framework");
    fs::create_dir_all(&fw).unwrap();

    // Universal FAT32 binary whose slice is an ar static archive (`!<arch>\n`), not a Mach-O
    // executable/dylib. `inspect_macho_deep` must keep auditing it instead of dropping it from
    // `report.binaries`, while recording why `headerpad` is unavailable.
    let mut ar_slice = b"!<arch>\n".to_vec();
    ar_slice.resize(64, b' ');
    let slice_off = 64u32;
    let mut fat_ar = Vec::new();
    fat_ar.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    fat_ar.extend_from_slice(&1u32.to_be_bytes());
    fat_ar.extend_from_slice(&0x0100_000cu32.to_be_bytes()); // arm64
    fat_ar.extend_from_slice(&0u32.to_be_bytes());
    fat_ar.extend_from_slice(&slice_off.to_be_bytes());
    fat_ar.extend_from_slice(&(ar_slice.len() as u32).to_be_bytes());
    fat_ar.extend_from_slice(&4u32.to_be_bytes());
    fat_ar.resize(slice_off as usize, 0);
    fat_ar.extend_from_slice(&ar_slice);
    fs::write(fw.join("Foo"), &fat_ar).unwrap();

    let rep = analyze_target(&app).unwrap();
    let entry = rep
        .binaries
        .iter()
        .find(|b| b.relative_path == "Frameworks/Foo.framework/Foo")
        .expect("FAT static archive inside Frameworks/ must remain in report.binaries");
    assert_eq!(entry.fat_slices.len(), 1);
    assert_eq!(entry.fat_slices[0].arch, "arm64");
    assert!(entry.headerpad.is_none());
    let reason = entry
        .headerpad_unavailable_reason
        .as_deref()
        .expect("headerpad_unavailable_reason must explain why headerpad was not measured");
    assert!(!reason.is_empty());
}

#[test]
fn xray_bare_file_reports_headerpad_and_fails_closed_on_corrupt_macho() {
    let td = tempfile::tempdir().unwrap();

    // 1. Valid thin 64-bit Mach-O with 1 LC_SEGMENT_64 + 1 section at offset 2248.
    let seg_sz = 72u32 + 80;
    let mut valid = vec![0u8; 4096];
    for (i, w) in [0xfeed_facfu32, 0x0100_000c, 0, 2, 1, seg_sz, 0, 0]
        .into_iter()
        .enumerate()
    {
        valid[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    valid[32..36].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    valid[36..40].copy_from_slice(&seg_sz.to_le_bytes());
    valid[40..46].copy_from_slice(b"__TEXT");
    valid[80..88].copy_from_slice(&4096u64.to_le_bytes());
    valid[96..100].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1
    valid[104 + 40..104 + 48].copy_from_slice(&16u64.to_le_bytes());
    valid[104 + 48..104 + 52].copy_from_slice(&2248u32.to_le_bytes());
    let valid_path = td.path().join("ValidBin");
    fs::write(&valid_path, &valid).unwrap();

    let rep = analyze_target(&valid_path).unwrap();
    assert_eq!(rep.binaries.len(), 1);
    let hp = rep.binaries[0]
        .headerpad
        .expect("valid bare Mach-O must populate headerpad");
    assert_eq!(hp.free_headerpad_bytes, 2248 - (32 + seg_sz as u64));
    assert!(rep.binaries[0].headerpad_unavailable_reason.is_none());

    // 2. Corrupt bare Mach-O (LC_SEGMENT_64 nsects=999 exceeds cmdsize) fails closed.
    let mut corrupt = valid;
    corrupt[96..100].copy_from_slice(&999u32.to_le_bytes());
    let corrupt_path = td.path().join("CorruptBin");
    fs::write(&corrupt_path, &corrupt).unwrap();
    let err = analyze_target(&corrupt_path)
        .expect_err("corrupt bare Mach-O must fail closed instead of returning empty binaries");
    assert!(err.to_string().contains("nsects"), "{err:#}");
}
