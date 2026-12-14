use super::*;
use crate::dwarf::{clean_dwarf_name, join_dwarf_dir, macho_dwarf_section_name};
use gimli::SectionId;
use serde_json::json;
use std::fs;
use std::path::PathBuf;

/// `fuzz/regressions/dsym/timeout-dwarf-segment-nsects-u32max`: a `__DWARF` segment claiming
/// 2^32 - 1 sections (or an inconsistent `sizeofcmds` table) must be rejected before any
/// per-section loop (and allocation) runs.
#[test]
fn fuzz_regression_dsym_nsects_u32max_fails_cleanly() {
    let data = include_bytes!("../../../fuzz/regressions/dsym/timeout-dwarf-segment-nsects-u32max");
    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("dsym.dwarf");
    std::fs::write(&p, data).unwrap();
    let Err(err) = LoadedDsymSlice::load_from_macho_file(&p) else {
        panic!("a __DWARF segment with an impossible nsects must not load");
    };
    let err = format!("{err:#}");
    assert!(
        err.contains("nsects") || err.contains("load command"),
        "{err}"
    );
    assert!(DsymIndex::load(&p).is_err());

    // Also verify the `checked_segment_nsects` guard directly on a well-formed `sizeofcmds` header.
    let mut valid_hdr = vec![0u8; 32 + 72];
    valid_hdr[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    valid_hdr[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    valid_hdr[16..20].copy_from_slice(&1u32.to_le_bytes());
    valid_hdr[20..24].copy_from_slice(&72u32.to_le_bytes());
    valid_hdr[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    valid_hdr[36..40].copy_from_slice(&72u32.to_le_bytes());
    valid_hdr[40..47].copy_from_slice(b"__DWARF");
    valid_hdr[96..100].copy_from_slice(&u32::MAX.to_le_bytes());
    let p2 = td.path().join("dsym_valid_hdr.dwarf");
    std::fs::write(&p2, &valid_hdr).unwrap();
    let Err(err2) = LoadedDsymSlice::load_from_macho_file(&p2) else {
        panic!("valid_hdr with impossible nsects must fail");
    };
    let err2 = format!("{err2:#}");
    assert!(err2.contains("nsects"), "{err2}");
}

fn pad16(s: &str) -> [u8; 16] {
    let mut b = [0u8; 16];
    let src = s.as_bytes();
    let n = src.len().min(16);
    b[..n].copy_from_slice(&src[..n]);
    b
}

/// Build a synthetic 64-bit arm64 Mach-O dSYM binary with optional DWARF v4 inline & line sections!
fn build_synthetic_dsym_macho(
    uuid_bytes: [u8; 16],
    symbols: &[(u64, &str)],
    dwarf_sections: Option<(&[u8], &[u8], &[u8])>, // (__debug_abbrev, __debug_info, __debug_line)
) -> Vec<u8> {
    // Commands: LC_UUID (24) + LC_SEGMENT_64(__TEXT, 1 sect = 152) + optional LC_SEGMENT_64(__DWARF, 3 sects = 312) + LC_SYMTAB (24)
    let has_dwarf = dwarf_sections.is_some();
    let ncmds: u32 = if has_dwarf { 4 } else { 3 };
    let sizeofcmds: usize = 24 + 152 + (if has_dwarf { 72 + 3 * 80 } else { 0 }) + 24;
    let header_and_cmds = 32 + sizeofcmds;
    let data_start = (header_and_cmds + 15) & !15;

    // Build strtab + symtab
    let mut strtab = vec![0u8];
    let mut nlist_bytes = Vec::new();
    for &(addr, name) in symbols {
        let strx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        nlist_bytes.extend_from_slice(&strx.to_le_bytes());
        nlist_bytes.push(0x0f); // N_SECT | N_EXT
        nlist_bytes.push(1); // n_sect = 1 (__TEXT,__text)
        nlist_bytes.extend_from_slice(&0u16.to_le_bytes());
        nlist_bytes.extend_from_slice(&addr.to_le_bytes());
    }

    let mut cursor = data_start;
    let (abbrev_off, abbrev_len, info_off, info_len, line_off, line_len) =
        if let Some((ab, inf, ln)) = dwarf_sections {
            let ao = cursor;
            cursor += ab.len();
            let io = cursor;
            cursor += inf.len();
            let lo = cursor;
            cursor += ln.len();
            (ao, ab.len(), io, inf.len(), lo, ln.len())
        } else {
            (0, 0, 0, 0, 0, 0)
        };

    let symoff = cursor;
    cursor += nlist_bytes.len();
    let stroff = cursor;

    let mut buf = Vec::with_capacity(stroff + strtab.len());
    // mach_header_64 (LE: 0xfeedfacf -> BE 0xcffaedfe)
    buf.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0x0au32.to_le_bytes()); // MH_DSYM
    buf.extend_from_slice(&ncmds.to_le_bytes());
    buf.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // 1. LC_UUID
    buf.extend_from_slice(&LC_UUID.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&uuid_bytes);

    // 2. LC_SEGMENT_64 (__TEXT + __text)
    buf.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf.extend_from_slice(&152u32.to_le_bytes());
    buf.extend_from_slice(&pad16("__TEXT"));
    buf.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    buf.extend_from_slice(&0x0010_0000u64.to_le_bytes()); // vmsize
    buf.extend_from_slice(&0u64.to_le_bytes()); // fileoff
    buf.extend_from_slice(&0u64.to_le_bytes()); // filesize
    buf.extend_from_slice(&5u32.to_le_bytes());
    buf.extend_from_slice(&5u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes()); // nsects = 1
    buf.extend_from_slice(&0u32.to_le_bytes());
    // section_64 __text
    buf.extend_from_slice(&pad16("__text"));
    buf.extend_from_slice(&pad16("__TEXT"));
    buf.extend_from_slice(&0x1_0000_4000u64.to_le_bytes());
    // `__text` runs to the end of the 1 MiB `__TEXT` segment so synthetic symbols placed
    // anywhere in the segment sit inside a real section (symbols are bounded by section end).
    buf.extend_from_slice(&0x000f_c000u64.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&2u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0x8000_0400u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // 3. Optional LC_SEGMENT_64 (__DWARF)
    if has_dwarf {
        let dseg_cmdsize = 72 + 3 * 80;
        let total_dw = (abbrev_len + info_len + line_len) as u64;
        buf.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        buf.extend_from_slice(&(dseg_cmdsize as u32).to_le_bytes());
        buf.extend_from_slice(&pad16("__DWARF"));
        buf.extend_from_slice(&0x2_0000_0000u64.to_le_bytes());
        buf.extend_from_slice(&total_dw.max(0x4000).to_le_bytes());
        buf.extend_from_slice(&(abbrev_off as u64).to_le_bytes());
        buf.extend_from_slice(&total_dw.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes()); // nsects = 3
        buf.extend_from_slice(&0u32.to_le_bytes());

        for (sname, soff, slen) in [
            ("__debug_abbrev", abbrev_off, abbrev_len),
            ("__debug_info", info_off, info_len),
            ("__debug_line", line_off, line_len),
        ] {
            buf.extend_from_slice(&pad16(sname));
            buf.extend_from_slice(&pad16("__DWARF"));
            buf.extend_from_slice(&0u64.to_le_bytes());
            buf.extend_from_slice(&(slen as u64).to_le_bytes());
            buf.extend_from_slice(&(soff as u32).to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
        }
    }

    // 4. LC_SYMTAB
    buf.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&(symoff as u32).to_le_bytes());
    buf.extend_from_slice(&(symbols.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(stroff as u32).to_le_bytes());
    buf.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    assert_eq!(buf.len(), header_and_cmds);
    buf.resize(data_start, 0);
    if let Some((ab, inf, ln)) = dwarf_sections {
        buf.extend_from_slice(ab);
        buf.extend_from_slice(inf);
        buf.extend_from_slice(ln);
    }
    buf.extend_from_slice(&nlist_bytes);
    buf.extend_from_slice(&strtab);
    buf
}

/// Build minimal valid DWARF v4 `__debug_abbrev`, `__debug_info`, and `__debug_line`
/// with a `DW_TAG_subprogram` + two nested `DW_TAG_inlined_subroutine`s and source file:line!
fn build_minimal_dwarf_v4_with_inlines() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // __debug_abbrev:
    // [1] DW_TAG_compile_unit (0x11), children=yes (1):
    //     DW_AT_low_pc (0x11) = DW_FORM_addr (0x01)
    //     DW_AT_high_pc (0x12) = DW_FORM_addr (0x01)
    //     DW_AT_stmt_list (0x10) = DW_FORM_sec_offset (0x17)
    // [2] DW_TAG_subprogram (0x2e), children=yes (1):
    //     DW_AT_linkage_name (0x6e) = DW_FORM_string (0x08)
    //     DW_AT_low_pc (0x11) = DW_FORM_addr (0x01)
    //     DW_AT_high_pc (0x12) = DW_FORM_addr (0x01)
    // [3] DW_TAG_inlined_subroutine (0x1d), children=yes (1):
    //     DW_AT_linkage_name (0x6e) = DW_FORM_string (0x08)
    //     DW_AT_low_pc (0x11) = DW_FORM_addr (0x01)
    //     DW_AT_high_pc (0x12) = DW_FORM_addr (0x01)
    let abbrev: Vec<u8> = vec![
        1, 0x11, 1, 0x11, 0x01, 0x12, 0x01, 0x10, 0x17, 0, 0, // [1] compile_unit
        2, 0x2e, 1, 0x6e, 0x08, 0x11, 0x01, 0x12, 0x01, 0, 0, // [2] subprogram
        3, 0x1d, 1, 0x6e, 0x08, 0x11, 0x01, 0x12, 0x01, 0, 0, // [3] inlined_subroutine
        0,
    ];

    // __debug_info (DWARF v4 32-bit format, addr_size = 8):
    let mut cu_body = Vec::new();
    cu_body.extend_from_slice(&4u16.to_le_bytes()); // version = 4
    cu_body.extend_from_slice(&0u32.to_le_bytes()); // debug_abbrev_offset = 0
    cu_body.push(8); // address_size = 8

    // DIE [1] compile_unit: [0x100004000 .. 0x100005000), stmt_list = 0
    cu_body.push(1);
    cu_body.extend_from_slice(&0x1_0000_4000u64.to_le_bytes());
    cu_body.extend_from_slice(&0x1_0000_5000u64.to_le_bytes());
    cu_body.extend_from_slice(&0u32.to_le_bytes());

    // DIE [2] DW_TAG_subprogram: `_$s4Demo13CheckoutSceneV6submitYYF` [0x100004000..0x100004100)
    cu_body.push(2);
    cu_body.extend_from_slice(b"_$s4Demo13CheckoutSceneV6submitYYF\0");
    cu_body.extend_from_slice(&0x1_0000_4000u64.to_le_bytes());
    cu_body.extend_from_slice(&0x1_0000_4100u64.to_le_bytes());

    // DIE [3] outer inlined_subroutine: `_$s4Demo11CartServiceV8validateyyF` [0x100004020..0x100004080)
    cu_body.push(3);
    cu_body.extend_from_slice(b"_$s4Demo11CartServiceV8validateyyF\0");
    cu_body.extend_from_slice(&0x1_0000_4020u64.to_le_bytes());
    cu_body.extend_from_slice(&0x1_0000_4080u64.to_le_bytes());

    // DIE [3] innermost inlined_subroutine: `_$s4Demo9PriceMathV11applyCouponS2iF` [0x100004030..0x100004060)
    cu_body.push(3);
    cu_body.extend_from_slice(b"_$s4Demo9PriceMathV11applyCouponS2iF\0");
    cu_body.extend_from_slice(&0x1_0000_4030u64.to_le_bytes());
    cu_body.extend_from_slice(&0x1_0000_4060u64.to_le_bytes());
    cu_body.push(0); // end children of innermost inlined
    cu_body.push(0); // end children of outer inlined
    cu_body.push(0); // end children of subprogram
    cu_body.push(0); // end children of compile_unit

    let mut info = Vec::new();
    info.extend_from_slice(&(cu_body.len() as u32).to_le_bytes());
    info.extend_from_slice(&cu_body);

    // __debug_line (DWARF v4 line program mapping 0x100004000 -> Sources/CheckoutScene.swift:88:12):
    let mut hdr_body = vec![
        4,            // minimum_instruction_length = 4
        1,            // maximum_operations_per_instruction = 1
        1,            // default_is_stmt = 1
        (-5i8) as u8, // line_base = -5
        14,           // line_range = 14
        13,           // opcode_base = 13
    ];
    hdr_body.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]); // standard_opcode_lengths (1..12)
                                                                       // include_directories: "Sources\0" + NUL
    hdr_body.extend_from_slice(b"Sources\0\0");
    // file_names: "CheckoutScene.swift\0", dir_idx=1, mtime=0, len=0 + NUL
    hdr_body.extend_from_slice(b"CheckoutScene.swift\0");
    hdr_body.extend_from_slice(&[1, 0, 0]);
    hdr_body.push(0); // end file_names

    let mut line_ops = Vec::new();
    // Extended op DW_LNE_set_address (len=9, op=2, u64=0x1_0000_4000)
    line_ops.extend_from_slice(&[0, 9, 2]);
    line_ops.extend_from_slice(&0x1_0000_4000u64.to_le_bytes());
    // DW_LNS_advance_line (3) +87 (1 + 87 = line 88 -> unsigned/signed LEB128: 87 = 0x57; signed LEB128 for +87 needs 2 bytes since bit 6 is 1: [0x57 | 0x80, 0x00])
    line_ops.extend_from_slice(&[3, 0xd7, 0x00]);
    // DW_LNS_set_column (5) col=12
    line_ops.extend_from_slice(&[5, 12]);
    // DW_LNS_copy (1)
    line_ops.push(1);
    // DW_LNS_const_add_pc / DW_LNS_advance_pc (2): +32 instrs (*4 = +0x80 -> 0x100004080)
    line_ops.extend_from_slice(&[2, 32]);
    // Extended op DW_LNE_end_sequence (len=1, op=1)
    line_ops.extend_from_slice(&[0, 1, 1]);

    let mut line_unit = Vec::new();
    line_unit.extend_from_slice(&4u16.to_le_bytes()); // version = 4
    line_unit.extend_from_slice(&(hdr_body.len() as u32).to_le_bytes());
    line_unit.extend_from_slice(&hdr_body);
    line_unit.extend_from_slice(&line_ops);

    let mut line = Vec::new();
    line.extend_from_slice(&(line_unit.len() as u32).to_le_bytes());
    line.extend_from_slice(&line_unit);

    (abbrev, info, line)
}

#[test]
fn demangles_swift_and_cpp_in_process_without_subprocesses() {
    let swift = "_$s7SwiftUI4ViewPAAE7paddingyQrAA4EdgeO3SetV_14CoreFoundation7CGFloatVSgtF";
    let dem_swift = clean_symbol_name(swift);
    assert!(
        dem_swift.contains("SwiftUI") && dem_swift.contains("padding"),
        "expected Swift demangle, got: {dem_swift}"
    );

    let cpp = "__ZN3foo3barEii";
    let dem_cpp = clean_symbol_name(cpp);
    assert!(
        dem_cpp.contains("foo::bar"),
        "expected C++ demangle, got: {dem_cpp}"
    );
}

#[test]
fn batch_symbolication_and_ips_preserve_system_frameworks_and_inlines() {
    let tmp = tempfile::tempdir().unwrap();
    let app_dsym_dir = tmp
        .path()
        .join("ShopApp.app.dSYM")
        .join("Contents")
        .join("Resources")
        .join("DWARF");
    let ext_dsym_dir = tmp
        .path()
        .join("OrderWidget.appex.dSYM")
        .join("Contents")
        .join("Resources")
        .join("DWARF");
    fs::create_dir_all(&app_dsym_dir).unwrap();
    fs::create_dir_all(&ext_dsym_dir).unwrap();

    let (ab, inf, ln) = build_minimal_dwarf_v4_with_inlines();
    // Include `ltmp0` at the same address as `_$s4Demo13CheckoutSceneV6submitYYF` to verify local labels never shadow real symbols!
    let app_macho = build_synthetic_dsym_macho(
        [0xAA; 16],
        &[
            (0x1_0000_4000, "ltmp0"),
            (0x1_0000_4000, "__mh_execute_header"),
            (0x1_0000_4000, "_$s4Demo13CheckoutSceneV6submitYYF"),
            (0x1_0000_4200, "_$s4Demo10NetworkAPIV5fetchyyF"),
            (0x1_0000_4400, "__ZN4Core6Engine4tickEv"),
        ],
        Some((&ab, &inf, &ln)),
    );
    fs::write(app_dsym_dir.join("ShopApp"), &app_macho).unwrap();

    let ext_macho = build_synthetic_dsym_macho(
        [0xBB; 16],
        &[(0x1_0000_4000, "_$s11OrderWidget14TimelineLoaderV6reloadyyF")],
        None,
    );
    fs::write(ext_dsym_dir.join("OrderWidget"), &ext_macho).unwrap();

    let idx = DsymIndex::load(tmp.path()).unwrap();
    let app_slice = idx.primary_slice(Some("ShopApp")).unwrap();

    // 1. Test batch symbolication across 256 frames (Rayon parallel + duplicate coalescing + arm64e PAC)
    let load_addr = 0x1_0400_0000u64;
    let mut batch_addrs = Vec::with_capacity(256);
    for i in 0..256 {
        match i % 4 {
            0 => batch_addrs.push(load_addr + 0x4040), // inside nested inlines + line 88
            1 => batch_addrs.push(load_addr + 0x4210), // NetworkAPI.fetch
            2 => batch_addrs.push(load_addr + 0x4408), // Core::Engine::tick
            _ => batch_addrs.push(0x8001_0000_0000_0000 | (load_addr + 0x4040)), // arm64e PAC pointer!
        }
    }
    let batch_res = app_slice.symbolicate_batch_runtime_addresses(&batch_addrs, load_addr);
    assert_eq!(batch_res.len(), 256);
    assert!(batch_res[0].symbol.contains("CheckoutScene"));
    assert_eq!(batch_res[0].inlined_frames.len(), 2);
    // Innermost inline first (`PriceMath.applyCoupon`), then `CartService.validate`
    assert!(batch_res[0].inlined_frames[0].contains("PriceMath"));
    assert!(batch_res[0].inlined_frames[1].contains("CartService"));
    assert_eq!(
        batch_res[0].file.as_deref(),
        Some("Sources/CheckoutScene.swift")
    );
    assert_eq!(batch_res[0].line, Some(88));
    assert_eq!(batch_res[0].column, Some(12));
    assert!(batch_res[1].symbol.contains("NetworkAPI"));
    assert!(batch_res[2].symbol.contains("Core::Engine::tick"));
    assert!(batch_res[3].symbol.contains("CheckoutScene"));

    // Also test DsymIndex::symbolicate_batch_runtime_addresses directly
    let idx_batch = idx.symbolicate_batch_runtime_addresses(&batch_addrs[..16], load_addr);
    assert_eq!(idx_batch.len(), 16);
    assert!(idx_batch[0].symbol.contains("CheckoutScene"));

    // 2. Test Apple 2-part `.ips` crash report with:
    //    - App UUID (`AAAA...`) -> DWARF inlined frames + Swift demangling + file:line
    //    - Widget extension UUID (`BBBB...`) -> LC_SYMTAB Swift demangling
    //    - System frameworks (`libsystem_kernel.dylib`, `CoreFoundation`, `SwiftUI`) -> preserved `.ips` symbols!
    let ips_header = json!({"app_name": "ShopApp", "bug_type": "309"});
    let ips_body = json!({
        "procName": "ShopApp",
        "faultingThread": 0,
        "exception": {
            "type": "EXC_CRASH",
            "signal": "SIGABRT",
            "subtype": "0x0000000000000000"
        },
        "termination": {
            "indicator": "Abort trap: 6"
        },
        "usedImages": [
            {
                "uuid": "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
                "name": "ShopApp",
                "base": 4362076160u64 // 0x104000000
            },
            {
                "uuid": "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB",
                "name": "OrderWidget",
                "base": 4370000000u64
            },
            {
                "uuid": "11111111-2222-3333-4444-555555555555",
                "path": "/usr/lib/system/libsystem_kernel.dylib",
                "base": 6442450944u64
            },
            {
                "uuid": "22222222-3333-4444-5555-666666666666",
                "name": "CoreFoundation",
                "base": 6450000000u64
            },
            {
                "uuid": "33333333-4444-5555-6666-777777777777",
                "name": "SwiftUI",
                "base": 6460000000u64
            }
        ],
        "threads": [
            {
                "triggered": true,
                "name": "com.apple.main-thread",
                "frames": [
                    {
                        "imageIndex": 2,
                        "imageOffset": 29504,
                        "symbol": "__pthread_kill",
                        "symbolLocation": 8
                    },
                    {
                        "imageIndex": 3,
                        "imageOffset": 99200,
                        "symbol": "__exceptionPreprocess",
                        "symbolLocation": 176
                    },
                    {
                        "imageIndex": 0,
                        "imageOffset": 16448 // 0x4040 -> ShopApp + nested inlines!
                    },
                    {
                        "imageIndex": 1,
                        "imageOffset": 16400 // 0x4010 -> OrderWidget.TimelineLoader.reload
                    },
                    {
                        "imageIndex": 4,
                        "imageOffset": 512000,
                        "symbol": "$s7SwiftUI4AppPAAE4mainyyFZ",
                        "symbolLocation": 124
                    }
                ]
            }
        ]
    });
    let ips_text = format!(
        "{}\n{}",
        ips_header,
        serde_json::to_string_pretty(&ips_body).unwrap()
    );
    let cr = idx.symbolicate_ips_crash(&ips_text).unwrap();

    assert_eq!(cr.app_name, "ShopApp");
    assert_eq!(cr.matched_dsyms.len(), 2);
    assert_eq!(cr.threads.len(), 1);
    let th = &cr.threads[0];
    assert!(th.triggered);
    assert_eq!(th.rich_frames.len(), 5);

    // Unsymbolicated system frameworks preserve exact C symbol names & offsets (`__pthread_kill + 8`, `__exceptionPreprocess + 176`)
    assert_eq!(th.rich_frames[0].image_name, "libsystem_kernel.dylib");
    assert_eq!(th.rich_frames[0].symbol, "__pthread_kill");
    assert_eq!(th.rich_frames[0].symbol_offset, 8);

    assert_eq!(th.rich_frames[1].image_name, "CoreFoundation");
    assert_eq!(th.rich_frames[1].symbol, "__exceptionPreprocess");
    assert_eq!(th.rich_frames[1].symbol_offset, 176);

    // Matched App frame has full inlined_frames + demangled outer symbol + source location
    assert_eq!(th.rich_frames[2].image_name, "ShopApp");
    assert!(th.rich_frames[2].symbol.contains("CheckoutScene"));
    assert_eq!(th.rich_frames[2].inlined_frames.len(), 2);
    assert!(th.rich_frames[2].inlined_frames[0].contains("PriceMath"));

    // Matched Extension frame is symbolicated & demangled
    assert_eq!(th.rich_frames[3].image_name, "OrderWidget");
    assert!(th.rich_frames[3].symbol.contains("TimelineLoader"));

    // System SwiftUI frame demangles `$s7SwiftUI...` and preserves `symbolLocation: 124`
    assert_eq!(th.rich_frames[4].image_name, "SwiftUI");
    assert!(th.rich_frames[4].symbol.contains("SwiftUI"));
    assert_eq!(th.rich_frames[4].symbol_offset, 124);

    // Human-rendered lines include `[inlined]` frames AND `__pthread_kill + 8`
    let joined = th.frames.join("\n");
    assert!(joined.contains("__pthread_kill + 8"), "got:\n{joined}");
    assert!(
        joined.contains("__exceptionPreprocess + 176"),
        "got:\n{joined}"
    );
    assert!(joined.contains("[inlined]"), "got:\n{joined}");
    assert!(
        joined.contains("(CheckoutScene.swift:88)"),
        "got:\n{joined}"
    );
}

use proptest::prelude::*;
use std::sync::OnceLock;

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn build_macho_slice_custom_cpu(
    cputype: u32,
    cpusubtype: u32,
    uuid_bytes: [u8; 16],
    text_vmsize: u64,
    symbols: &[(u64, &str)],
    dwarf_sections: Option<(&[u8], &[u8], &[u8])>,
) -> Vec<u8> {
    let mut macho = build_synthetic_dsym_macho(uuid_bytes, symbols, dwarf_sections);
    macho[4..8].copy_from_slice(&cputype.to_le_bytes());
    macho[8..12].copy_from_slice(&cpusubtype.to_le_bytes());
    // LC_UUID is 24B at 32..56; LC_SEGMENT_64(__TEXT) starts at 56 (`vmsize` at 56 + 32 = 88..96)
    macho[88..96].copy_from_slice(&text_vmsize.to_le_bytes());
    macho
}

struct SharedSymFixture {
    _tmp: tempfile::TempDir,
    root_dir: PathBuf,
    fat32_path: PathBuf,
    fat64_path: PathBuf,
    xcarchive_path: PathBuf,
}

fn shared_sym_fixture() -> &'static SharedSymFixture {
    static FIX: OnceLock<SharedSymFixture> = OnceLock::new();
    FIX.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("dsyms");
        fs::create_dir_all(&root_dir).unwrap();

        let (ab, inf, ln) = build_minimal_dwarf_v4_with_inlines();
        let s_arm64 = build_macho_slice_custom_cpu(
            0x0100_000c,
            0,
            [0xAA; 16],
            0x0010_0000,
            &[
                (0x1_0000_4000, "_$s4Demo13CheckoutSceneV6submitYYF"),
                (0x1_0000_4200, "_$s4Demo10NetworkAPIV5fetchyyF"),
                (0x1_0000_4400, "__ZN4Core6Engine4tickEv"),
            ],
            Some((&ab, &inf, &ln)),
        );
        let s_arm64e = build_macho_slice_custom_cpu(
            0x0100_000c,
            2,
            [0xCC; 16],
            0x0010_0000,
            &[
                (0x1_0000_4000, "_$s4Demo13CheckoutSceneV6submitYYF"),
                (0x1_0000_4300, "_$s4Demo11AuthServiceC6signInyyYaKF"),
            ],
            Some((&ab, &inf, &ln)),
        );
        let s_x86 = build_macho_slice_custom_cpu(
            0x0100_0007,
            3,
            [0xDD; 16],
            0x0010_0000,
            &[(0x1_0000_4000, "__ZN4Core12MacDesktopUI6renderEv")],
            None,
        );

        // FAT_MAGIC (32-bit container: arm64 + x86_64)
        let mut fat32 = Vec::new();
        fat32.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat32.extend_from_slice(&2u32.to_be_bytes());
        let off1 = (8 + 2 * 20 + 15) & !15;
        let off2 = (off1 + s_arm64.len() + 15) & !15;
        for (cpu, sub, o, l) in [
            (0x0100_000cu32, 0u32, off1, s_arm64.len()),
            (0x0100_0007u32, 3u32, off2, s_x86.len()),
        ] {
            fat32.extend_from_slice(&cpu.to_be_bytes());
            fat32.extend_from_slice(&sub.to_be_bytes());
            fat32.extend_from_slice(&(o as u32).to_be_bytes());
            fat32.extend_from_slice(&(l as u32).to_be_bytes());
            fat32.extend_from_slice(&4u32.to_be_bytes());
        }
        fat32.resize(off1, 0);
        fat32.extend_from_slice(&s_arm64);
        fat32.resize(off2, 0);
        fat32.extend_from_slice(&s_x86);
        let fat32_path = root_dir.join("Universal32");
        fs::write(&fat32_path, &fat32).unwrap();

        // FAT_MAGIC_64 (64-bit container: arm64e + arm64 + x86_64)
        let mut fat64 = Vec::new();
        fat64.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
        fat64.extend_from_slice(&3u32.to_be_bytes());
        let o1 = ((8 + 3 * 32 + 15) & !15) as u64;
        let o2 = ((o1 as usize + s_arm64e.len() + 15) & !15) as u64;
        let o3 = ((o2 as usize + s_arm64.len() + 15) & !15) as u64;
        for (cpu, sub, o, l) in [
            (0x0100_000cu32, 2u32, o1, s_arm64e.len() as u64),
            (0x0100_000cu32, 0u32, o2, s_arm64.len() as u64),
            (0x0100_0007u32, 3u32, o3, s_x86.len() as u64),
        ] {
            fat64.extend_from_slice(&cpu.to_be_bytes());
            fat64.extend_from_slice(&sub.to_be_bytes());
            fat64.extend_from_slice(&o.to_be_bytes());
            fat64.extend_from_slice(&l.to_be_bytes());
            fat64.extend_from_slice(&4u32.to_be_bytes());
            fat64.extend_from_slice(&0u32.to_be_bytes());
        }
        fat64.resize(o1 as usize, 0);
        fat64.extend_from_slice(&s_arm64e);
        fat64.resize(o2 as usize, 0);
        fat64.extend_from_slice(&s_arm64);
        fat64.resize(o3 as usize, 0);
        fat64.extend_from_slice(&s_x86);
        let fat64_path = root_dir.join("ShopApp");
        fs::write(&fat64_path, &fat64).unwrap();

        // `.xcarchive/dSYMs` layout
        let xcarchive_path = tmp.path().join("Release.xcarchive");
        let arch_dw = xcarchive_path
            .join("dSYMs")
            .join("ShopApp.app.dSYM")
            .join("Contents")
            .join("Resources")
            .join("DWARF");
        fs::create_dir_all(&arch_dw).unwrap();
        fs::write(arch_dw.join("ShopApp"), &fat64).unwrap();

        let ext_dw = xcarchive_path
            .join("dSYMs")
            .join("WidgetExt.appex.dSYM")
            .join("Contents")
            .join("Resources")
            .join("DWARF");
        fs::create_dir_all(&ext_dw).unwrap();
        let s_ext = build_macho_slice_custom_cpu(
            0x0100_000c,
            2,
            [0xBB; 16],
            0x0008_0000,
            &[(0x1_0000_4000, "_$s9WidgetExt12TimelineProvV4loadyyF")],
            None,
        );
        fs::write(ext_dw.join("WidgetExt"), &s_ext).unwrap();

        SharedSymFixture {
            _tmp: tmp,
            root_dir,
            fat32_path,
            fat64_path,
            xcarchive_path,
        }
    })
}

#[test]
fn dwarf_resolves_three_level_inlines_after_formal_params_and_sibling_inlines() {
    // Regression test: `DW_TAG_subprogram` containing `DW_TAG_formal_parameter` (child 1),
    // an earlier non-matching sibling `DW_TAG_inlined_subroutine` (child 2),
    // `DW_TAG_lexical_block` (child 3), and a 3-level nested `DW_TAG_inlined_subroutine` chain!
    // Abbrev table:
    // [1] compile_unit (children=1): low_pc(addr), high_pc(addr)
    // [2] subprogram (children=1): linkage_name(string), low_pc(addr), high_pc(addr)
    // [3] formal_parameter (children=0): name(string)
    // [4] lexical_block (children=1): low_pc(addr), high_pc(addr)
    // [5] inlined_subroutine (children=1): linkage_name(string), low_pc(addr), high_pc(addr)
    let abbrev: Vec<u8> = vec![
        1, 0x11, 1, 0x11, 0x01, 0x12, 0x01, 0, 0, 2, 0x2e, 1, 0x6e, 0x08, 0x11, 0x01, 0x12, 0x01,
        0, 0, 3, 0x05, 0, 0x03, 0x08, 0, 0, 4, 0x0b, 1, 0x11, 0x01, 0x12, 0x01, 0, 0, 5, 0x1d, 1,
        0x6e, 0x08, 0x11, 0x01, 0x12, 0x01, 0, 0, 0,
    ];
    let mut cu = Vec::new();
    cu.extend_from_slice(&4u16.to_le_bytes());
    cu.extend_from_slice(&0u32.to_le_bytes());
    cu.push(8);

    // [1] CU [0x100004000..0x100005000)
    cu.push(1);
    cu.extend_from_slice(&0x1_0000_4000u64.to_le_bytes());
    cu.extend_from_slice(&0x1_0000_5000u64.to_le_bytes());

    // [2] subprogram `outerEntry` [0x100004000..0x100004200)
    cu.push(2);
    cu.extend_from_slice(b"_$s4Demo10outerEntryyyF\0");
    cu.extend_from_slice(&0x1_0000_4000u64.to_le_bytes());
    cu.extend_from_slice(&0x1_0000_4200u64.to_le_bytes());

    // [3] formal_parameter "arg0" (leaf DIE -> delta_depth = +1, next sibling delta_depth = 0!)
    cu.push(3);
    cu.extend_from_slice(b"arg0\0");

    // [5] sibling 1 inlined_subroutine `earlyInline` [0x100004010..0x100004020) (does NOT contain 0x100004090)
    cu.push(5);
    cu.extend_from_slice(b"_$s4Demo11earlyInlineyyF\0");
    cu.extend_from_slice(&0x1_0000_4010u64.to_le_bytes());
    cu.extend_from_slice(&0x1_0000_4020u64.to_le_bytes());
    cu.push(0); // end children of earlyInline

    // [4] lexical_block [0x100004040..0x100004180) wrapping 3-level nested inlines
    cu.push(4);
    cu.extend_from_slice(&0x1_0000_4040u64.to_le_bytes());
    cu.extend_from_slice(&0x1_0000_4180u64.to_le_bytes());

    // Level 1 inline [0x100004050..0x100004140)
    cu.push(5);
    cu.extend_from_slice(b"_$s4Demo12inlineLevel1yyF\0");
    cu.extend_from_slice(&0x1_0000_4050u64.to_le_bytes());
    cu.extend_from_slice(&0x1_0000_4140u64.to_le_bytes());

    // Level 2 inline [0x100004070..0x100004100)
    cu.push(5);
    cu.extend_from_slice(b"_$s4Demo12inlineLevel2yyF\0");
    cu.extend_from_slice(&0x1_0000_4070u64.to_le_bytes());
    cu.extend_from_slice(&0x1_0000_4100u64.to_le_bytes());

    // Level 3 inline [0x100004080..0x1000040B0)
    cu.push(5);
    cu.extend_from_slice(b"_$s4Demo12inlineLevel3yyF\0");
    cu.extend_from_slice(&0x1_0000_4080u64.to_le_bytes());
    cu.extend_from_slice(&0x1_0000_40B0u64.to_le_bytes());
    cu.push(0); // end level 3
    cu.push(0); // end level 2
    cu.push(0); // end level 1
    cu.push(0); // end lexical_block
    cu.push(0); // end subprogram
    cu.push(0); // end CU

    let mut info = Vec::new();
    info.extend_from_slice(&(cu.len() as u32).to_le_bytes());
    info.extend_from_slice(&cu);

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("DeepInline");
    let macho = build_synthetic_dsym_macho([0x31; 16], &[], Some((&abbrev, &info, &[])));
    fs::write(&p, &macho).unwrap();
    let slices = LoadedDsymSlice::load_from_macho_file(&p).unwrap();
    let loc = slices[0].symbolicate_runtime_address(0x1_0000_4090, 0x1_0000_0000);

    assert!(
        loc.symbol.contains("outerEntry"),
        "got outer: {}",
        loc.symbol
    );
    assert_eq!(
        loc.inlined_frames.len(),
        3,
        "got inlines: {:?}",
        loc.inlined_frames
    );
    assert!(loc.inlined_frames[0].contains("inlineLevel3"));
    assert!(loc.inlined_frames[1].contains("inlineLevel2"));
    assert!(loc.inlined_frames[2].contains("inlineLevel1"));
}

#[test]
fn dwarf_resolves_cross_cu_debug_info_ref_abstract_origin_and_specification() {
    // CU 0 holds an abstract out-of-line `DW_TAG_subprogram` specification + abstract origin;
    // CU 1 holds a concrete `DW_TAG_subprogram` + `DW_TAG_inlined_subroutine` referencing CU 0 via `DW_FORM_ref_addr` (0x10)!
    // Abbrev (shared at offset 0):
    // [1] compile_unit (children=1): low_pc(addr), high_pc(addr)
    // [2] abstract subprogram (children=0): linkage_name(string)
    // [3] concrete subprogram (children=1): specification(DW_FORM_ref_addr=0x10), low_pc(addr), high_pc(addr)
    // [4] inlined_subroutine (children=0): abstract_origin(DW_FORM_ref_addr=0x10), low_pc(addr), high_pc(addr)
    let abbrev: Vec<u8> = vec![
        1, 0x11, 1, 0x11, 0x01, 0x12, 0x01, 0, 0, 2, 0x2e, 0, 0x6e, 0x08, 0, 0, 3, 0x2e, 1, 0x47,
        0x10, 0x11, 0x01, 0x12, 0x01, 0, 0, 4, 0x1d, 0, 0x31, 0x10, 0x11, 0x01, 0x12, 0x01, 0, 0,
        0,
    ];

    // Build CU 0 (DWARF v4 -> `DW_FORM_ref_addr` is 4-byte sec_offset in 32-bit DWARF v4!)
    let mut cu0_body = Vec::new();
    cu0_body.extend_from_slice(&4u16.to_le_bytes());
    cu0_body.extend_from_slice(&0u32.to_le_bytes());
    cu0_body.push(8);
    cu0_body.push(1);
    cu0_body.extend_from_slice(&0x1_0000_1000u64.to_le_bytes());
    cu0_body.extend_from_slice(&0x1_0000_1010u64.to_le_bytes());

    let spec_off_in_info = (4 + cu0_body.len()) as u32;
    cu0_body.push(2);
    cu0_body.extend_from_slice(b"_$s3LTO14HostControllerC6renderYYF\0");

    let abs_inl_off_in_info = (4 + cu0_body.len()) as u32;
    cu0_body.push(2);
    cu0_body.extend_from_slice(b"_$s8SharedUI9ThemeFontV4boldyyF\0");
    cu0_body.push(0); // end CU 0

    let mut info = Vec::new();
    info.extend_from_slice(&(cu0_body.len() as u32).to_le_bytes());
    info.extend_from_slice(&cu0_body);

    // Build CU 1 referencing `spec_off_in_info` and `abs_inl_off_in_info` across CUs!
    let mut cu1_body = Vec::new();
    cu1_body.extend_from_slice(&4u16.to_le_bytes());
    cu1_body.extend_from_slice(&0u32.to_le_bytes());
    cu1_body.push(8);
    cu1_body.push(1);
    cu1_body.extend_from_slice(&0x1_0000_6000u64.to_le_bytes());
    cu1_body.extend_from_slice(&0x1_0000_6100u64.to_le_bytes());
    // [3] concrete subprogram -> specification = spec_off_in_info
    cu1_body.push(3);
    cu1_body.extend_from_slice(&spec_off_in_info.to_le_bytes());
    cu1_body.extend_from_slice(&0x1_0000_6000u64.to_le_bytes());
    cu1_body.extend_from_slice(&0x1_0000_6080u64.to_le_bytes());
    // [4] inlined_subroutine -> abstract_origin = abs_inl_off_in_info
    cu1_body.push(4);
    cu1_body.extend_from_slice(&abs_inl_off_in_info.to_le_bytes());
    cu1_body.extend_from_slice(&0x1_0000_6020u64.to_le_bytes());
    cu1_body.extend_from_slice(&0x1_0000_6060u64.to_le_bytes());
    cu1_body.push(0); // end subprogram
    cu1_body.push(0); // end CU 1

    info.extend_from_slice(&(cu1_body.len() as u32).to_le_bytes());
    info.extend_from_slice(&cu1_body);

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("CrossCuLto");
    fs::write(
        &p,
        build_synthetic_dsym_macho([0x32; 16], &[], Some((&abbrev, &info, &[]))),
    )
    .unwrap();
    let slices = LoadedDsymSlice::load_from_macho_file(&p).unwrap();
    let loc = slices[0].symbolicate_runtime_address(0x1_0000_6030, 0x1_0000_0000);
    assert!(loc.symbol.contains("HostController"), "got {}", loc.symbol);
    assert_eq!(loc.inlined_frames.len(), 1);
    assert!(
        loc.inlined_frames[0].contains("ThemeFont.bold"),
        "got {:?}",
        loc.inlined_frames
    );
}

#[test]
fn dwarf_binary_search_scales_across_64_units_overlapping_and_unranged_cus() {
    // Build 64 CUs + 1 unranged CU (whose range lives ONLY on its child DW_TAG_subprogram!)
    // + 1 wide bounding-box CU overlapping a specific inner CU!
    let abbrev: Vec<u8> = vec![
        1, 0x11, 1, 0x11, 0x01, 0x12, 0x01, 0, 0, // [1] ranged CU
        2, 0x2e, 0, 0x03, 0x08, 0x11, 0x01, 0x12, 0x01, 0,
        0, // [2] subprogram with DW_AT_name
        3, 0x11, 1, 0, 0, // [3] UNRANGED CU!
        0,
    ];
    let mut info = Vec::new();

    // Add an outer empty-body umbrella CU spanning [0x1_0000_4000 .. 0x1_0002_0000) to test overlap resilience!
    {
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.push(8);
        body.push(1);
        body.extend_from_slice(&0x1_0000_4000u64.to_le_bytes());
        body.extend_from_slice(&0x1_0002_0000u64.to_le_bytes());
        body.push(0);
        info.extend_from_slice(&(body.len() as u32).to_le_bytes());
        info.extend_from_slice(&body);
    }

    for u_idx in 0..64u64 {
        let base = 0x1_0000_4000 + u_idx * 0x200;
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.push(8);
        body.push(1);
        body.extend_from_slice(&base.to_le_bytes());
        body.extend_from_slice(&(base + 0x100).to_le_bytes());
        body.push(2);
        let fn_name = format!("unit_fn_{u_idx}\0");
        body.extend_from_slice(fn_name.as_bytes());
        body.extend_from_slice(&base.to_le_bytes());
        body.extend_from_slice(&(base + 0x80).to_le_bytes());
        body.push(0);
        info.extend_from_slice(&(body.len() as u32).to_le_bytes());
        info.extend_from_slice(&body);
    }

    // Unranged CU (tag [3]) with child subprogram at 0x1_0003_0000..0x1_0003_0080
    {
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.push(8);
        body.push(3);
        body.push(2);
        body.extend_from_slice(b"unranged_cu_subprogram\0");
        body.extend_from_slice(&0x1_0003_0000u64.to_le_bytes());
        body.extend_from_slice(&0x1_0003_0080u64.to_le_bytes());
        body.push(0);
        info.extend_from_slice(&(body.len() as u32).to_le_bytes());
        info.extend_from_slice(&body);
    }

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("ManyUnits");
    fs::write(
        &p,
        build_synthetic_dsym_macho([0x33; 16], &[], Some((&abbrev, &info, &[]))),
    )
    .unwrap();
    let slices = LoadedDsymSlice::load_from_macho_file(&p).unwrap();

    for probe in [0u64, 17, 42, 63] {
        let addr = 0x1_0000_4000 + probe * 0x200 + 0x10;
        let loc = slices[0].symbolicate_runtime_address(addr, 0x1_0000_0000);
        assert_eq!(loc.symbol, format!("unit_fn_{probe}"));
    }
    let unranged_loc = slices[0].symbolicate_runtime_address(0x1_0003_0020, 0x1_0000_0000);
    assert_eq!(unranged_loc.symbol, "unranged_cu_subprogram");
}

#[test]
fn arm64e_pac_stripping_covers_macos_47bit_and_ios_39bit_36bit_masks() {
    // 1. Bit 47 set (`0x0000_8001_0400_4040`) — missed by naive `> 0x0001_0000_0000_0000` checks!
    assert_eq!(
        strip_arm64e_pac(0x0000_8001_0400_4040),
        0x0000_0001_0400_4040
    );
    // 2. Bit 63 + TBI top byte (`0xa5f3_8001_0400_4040`)
    assert_eq!(
        strip_arm64e_pac(0xa5f3_8001_0400_4040),
        0x0000_0001_0400_4040
    );
    // 3. Clean user-space pointer untouched
    assert_eq!(
        strip_arm64e_pac(0x0000_0001_0400_4040),
        0x0000_0001_0400_4040
    );

    // 4. iOS 36-bit VA (`T0SZ=28`) PAC bits in `[46:36]`: `0x0000_2b41_0400_4040` vs load `0x1_0400_0000`
    let ios36_pac = 0x0000_2b41_0400_4040u64;
    assert_eq!(
        strip_arm64e_pac_with_base(ios36_pac, 0x1_0400_0000),
        0x0000_0001_0400_4040
    );

    // 5. iOS 39-bit VA (`T0SZ=25`) PAC bits in `[46:39]`: `0x0000_1d81_0400_4040` vs load `0x1_0400_0000`
    let ios39_pac = 0x0000_1d81_0400_4040u64;
    assert_eq!(
        strip_arm64e_pac_with_base(ios39_pac, 0x1_0400_0000),
        0x0000_0001_0400_4040
    );
}

#[test]
fn out_of_range_addresses_before_base_and_beyond_text_do_not_false_match() {
    let idx = DsymIndex::load(&shared_sym_fixture().fat64_path).unwrap();
    let ds = idx
        .get_by_uuid("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA")
        .unwrap();
    let load = 0x1_0400_0000u64;

    // 1. Address strictly BELOW `runtime_load_addr` must NOT clamp to offset 0 / first symbol!
    let pre = ds.symbolicate_runtime_address(0x1_0000_0100, load);
    assert_eq!(pre.symbol, "0x100000100");
    assert_eq!(pre.symbol_offset, 0);
    assert!(pre.inlined_frames.is_empty());

    // 2. Address past `preferred_text_vmaddr + preferred_text_vmsize` (0x100000 = 1 MiB) must NOT match last symbol!
    let past = ds.symbolicate_runtime_address(load + 0x0025_0000, load);
    assert!(
        past.symbol.starts_with("0x"),
        "expected raw hex for post-__TEXT address, got {}",
        past.symbol
    );
}

#[test]
fn fat32_fat64_and_xcarchive_dsym_discovery_resolves_all_arch_slices() {
    let fix = shared_sym_fixture();

    // FAT_MAGIC (32-bit header): arm64 (AAAA) + x86_64 (DDDD)
    let idx32 = DsymIndex::load(&fix.fat32_path).unwrap();
    let s_arm = idx32
        .get_by_uuid("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA")
        .unwrap();
    assert_eq!(s_arm.arch, "arm64");
    let s_x86 = idx32
        .get_by_uuid("DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD")
        .unwrap();
    assert_eq!(s_x86.arch, "x86_64");
    let x86_loc = s_x86.symbolicate_runtime_address(0x1_0800_4010, 0x1_0800_0000);
    assert!(x86_loc.symbol.contains("Core::MacDesktopUI::render"));

    // FAT_MAGIC_64 (64-bit header): arm64e (CCCC) + arm64 (AAAA) + x86_64 (DDDD)
    let idx64 = DsymIndex::load(&fix.fat64_path).unwrap();
    let s_arm64e = idx64
        .get_by_uuid("cccccccc-cccc-cccc-cccc-cccccccccccc")
        .unwrap();
    assert_eq!(s_arm64e.arch, "arm64e");
    // Verify iOS 36-bit PAC runtime pointer resolves Swift 6 async throws `AuthService.signIn`!
    let pac_pc = 0x0000_3f21_0400_4308u64;
    let loc_e = s_arm64e.symbolicate_runtime_address(pac_pc, 0x1_0400_0000);
    assert!(loc_e.symbol.contains("AuthService"), "got {}", loc_e.symbol);

    // `.xcarchive` discovery sorts larger main app ahead of smaller `.appex`
    let idx_arch = DsymIndex::load(&fix.xcarchive_path).unwrap();
    let prim = idx_arch.primary_slice(None).unwrap();
    assert_eq!(prim.image_name, "ShopApp");
    let ext = idx_arch.primary_slice(Some("WidgetExt")).unwrap();
    assert_eq!(ext.image_name, "WidgetExt");
}

#[test]
fn batch_symbolication_handles_empty_short_and_large_duplicate_stacks() {
    let idx = DsymIndex::load(&shared_sym_fixture().fat64_path).unwrap();
    let ds = idx
        .get_by_uuid("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA")
        .unwrap();

    assert!(ds
        .symbolicate_batch_runtime_addresses(&[], 0x1_0400_0000)
        .is_empty());

    // Short (< 8) fast non-Rayon path
    let short =
        ds.symbolicate_batch_runtime_addresses(&[0x1_0400_4040, 0x1_0400_4204], 0x1_0400_0000);
    assert_eq!(short.len(), 2);
    assert!(short[0].symbol.contains("CheckoutScene"));
    assert!(short[1].symbol.contains("NetworkAPI"));

    // Empty DsymIndex fallback preserves input count & query hex
    let empty_idx = DsymIndex::empty();
    let fb = empty_idx.symbolicate_batch_runtime_addresses(&[0x1_0400_4040], 0x1_0400_0000);
    assert_eq!(fb.len(), 1);
    assert_eq!(fb[0].image_name, "??");
    assert_eq!(fb[0].symbol_offset, 0x4040);
    assert!(empty_idx
        .symbolicate_batch_with_image(&[0x1_0400_4040], 0x1_0400_0000, Some("Missing"))
        .is_err());
}

#[test]
fn demangles_swift5_swift6_embedded_lto_cold_cpp_rust_v0_and_legacy() {
    // 1. Swift 5 generic & closure
    let sw5 = clean_symbol_name("_$s4Demo9PriceMathV11applyCouponS2iF");
    assert!(
        sw5.contains("PriceMath") && sw5.contains("applyCoupon"),
        "got: {sw5}"
    );

    // 2. Swift 6 async throws (`YaKF`) + `.llvm.<hash>` LTO clone suffix!
    let sw6_lto = clean_symbol_name("_$s4Demo11AuthServiceC6signInyyYaKF.llvm.9876543210abcdef");
    assert!(
        sw6_lto.contains("AuthService") && sw6_lto.contains("signIn"),
        "got: {sw6_lto}"
    );

    // 3. Swift 6 `.cold.1` hot/cold split suffix!
    let sw6_cold = clean_symbol_name("_$s4Demo13CheckoutSceneV6submitYYF.cold.1");
    assert!(sw6_cold.contains("CheckoutScene"), "got: {sw6_cold}");

    // 4. Swift 6 `$e` Embedded Swift mangling (`_$e...` / `$e...`)!
    let sw6_emb = clean_symbol_name("_$e8Embedded6SensorV4readSiyF");
    assert!(
        sw6_emb.contains("Sensor") && sw6_emb.contains("read"),
        "got: {sw6_emb}"
    );

    // 5. C++ Itanium template + `.llvm.` suffix
    let cpp = clean_symbol_name("__ZNSt3__16vectorIiNS_9allocatorIiEEE9push_backERKi.llvm.12345");
    assert!(cpp.contains("push_back"), "got: {cpp}");

    // 6. Rust legacy (`__ZN...17h...E`) & Rust v0 (`__RNv...` with Mach-O leading `_`)!
    let rust_leg = clean_symbol_name("__ZN10xcloom_sym17clean_symbol_name17h1234567890abcdefE");
    assert!(
        rust_leg.contains("xcloom_sym") && rust_leg.contains("clean_symbol_name"),
        "got: {rust_leg}"
    );

    let rust_v0 = clean_symbol_name("__RNvCs69123456_10xcloom_sym6lookup");
    assert!(
        rust_v0.contains("xcloom_sym") && rust_v0.contains("lookup"),
        "got: {rust_v0}"
    );

    // 7. Objective-C selectors & C double-underscore in `.ips` frames
    assert_eq!(
        clean_symbol_name("-[ViewController viewDidLoad]"),
        "-[ViewController viewDidLoad]"
    );
    assert_eq!(format_ips_symbol_name("__pthread_kill"), "__pthread_kill");
    assert_eq!(
        format_ips_symbol_name("__exceptionPreprocess"),
        "__exceptionPreprocess"
    );
    assert!(format_ips_symbol_name("__RNvCs69123456_10xcloom_sym6lookup").contains("lookup"));
}

// --- Multi-OS Golden `.ips` v1 & v2 Corpus (iOS 16–27 & macOS 14–26) ---

#[test]
fn golden_ips_v1_ios16_json_header_plus_plaintext_crash_symbolicates_dsym_and_system() {
    let idx = DsymIndex::load(&shared_sym_fixture().xcarchive_path).unwrap();
    let ips_v1 = r#"{"app_name":"ShopApp","timestamp":"2026-11-18 09:00:00.00 +0000","os_version":"iPhone OS 16.7.8 (20H343)","bug_type":"109"}
Incident Identifier: 9A8B7C6D-1111-2222-3333-444455556666
Process:             ShopApp [1842]
Path:                /private/var/containers/Bundle/Application/UUID/ShopApp.app/ShopApp
Identifier:          com.acme.ShopApp
OS Version:          iPhone OS 16.7.8 (20H343)
Exception Type:      EXC_BAD_ACCESS (SIGSEGV)
Exception Subtype:   KERN_INVALID_ADDRESS at 0x0000000000000018
Termination Reason:  Namespace SIGNAL, Code 11 Segmentation fault: 11
Triggered by Thread: 0

Thread 0 name:   Dispatch queue: com.apple.main-thread
Thread 0 Crashed:
0   libsystem_platform.dylib      0x00000001f0001200 _platform_memmove + 64
1   ShopApp                       0x0000000104004040 0x104000000 + 16448
2   WidgetExt                     0x0000000105004008 0x105000000 + 16392

Thread 1:
0   libsystem_kernel.dylib        0x00000001e0002100 __workq_kernreturn + 8

Binary Images:
   0x104000000 -        0x1040fffff ShopApp arm64  <aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa> /private/var/containers/Bundle/Application/UUID/ShopApp.app/ShopApp
   0x105000000 -        0x10507ffff WidgetExt arm64e  <bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb> /private/var/containers/Bundle/Application/UUID/ShopApp.app/PlugIns/WidgetExt.appex/WidgetExt
   0x1e0000000 -        0x1e004ffff libsystem_kernel.dylib arm64e  <11111111222233334444555555555555> /usr/lib/system/libsystem_kernel.dylib
   0x1f0000000 -        0x1f001ffff libsystem_platform.dylib arm64e  <22222222333344445555666677778888> /usr/lib/system/libsystem_platform.dylib
"#;
    let rep = idx.symbolicate_ips_crash(ips_v1).unwrap();
    assert_eq!(rep.app_name, "ShopApp");
    assert!(rep.exception_summary.contains("EXC_BAD_ACCESS"));
    assert!(rep.exception_summary.contains("KERN_INVALID_ADDRESS"));
    assert_eq!(rep.faulting_thread, Some(0));
    assert_eq!(rep.matched_dsyms.len(), 2);
    assert_eq!(rep.threads.len(), 2);
    assert!(rep.threads[0].triggered);
    assert_eq!(
        rep.threads[0].name.as_deref(),
        Some("Dispatch queue: com.apple.main-thread")
    );
    assert_eq!(rep.threads[0].rich_frames[0].symbol, "_platform_memmove");
    assert!(rep.threads[0].rich_frames[1]
        .symbol
        .contains("CheckoutScene"));
    assert_eq!(rep.threads[0].rich_frames[1].inlined_frames.len(), 2);
    assert!(rep.threads[0].rich_frames[2]
        .symbol
        .contains("TimelineProv"));
}

#[test]
fn golden_ips_v1_macos14_sonoma_classic_crash_text_without_json_header() {
    let idx = DsymIndex::load(&shared_sym_fixture().fat64_path).unwrap();
    let crash_txt = r#"Process:               MacStudioPro [9041]
Path:                  /Applications/MacStudioPro.app/Contents/MacOS/ShopApp
Identifier:            com.acme.MacStudioPro
Version:               2.4.0 (240)
OS Version:            macOS 14.6.1 (23G93)
Exception Type:        EXC_CRASH (SIGABRT)
Exception Codes:       0x0000000000000000, 0x0000000000000000
Crashed Thread:        1  Dispatch queue: com.acme.render-queue

Thread 0:: Dispatch queue: com.apple.main-thread
0   libsystem_kernel.dylib        0x00007ff810001000 mach_msg2_trap + 10

Thread 1 Crashed:: Dispatch queue: com.acme.render-queue
0   ShopApp                       0x0000000108004014 0x108000000 + 16404
1   ShopApp                       0x0000000108004900 _$s4Demo6WorkerC3runyyF + 28 (Worker.swift:51)

Binary Images:
   0x108000000 -        0x1080fffff +com.acme.MacStudioPro (2.4.0 - 240) <DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD> /Applications/MacStudioPro.app/Contents/MacOS/ShopApp
0x7ff810000000 -     0x7ff81003ffff libsystem_kernel.dylib (*) <99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD> /usr/lib/system/libsystem_kernel.dylib
"#;
    let rep = idx.symbolicate_ips_crash(crash_txt).unwrap();
    assert_eq!(rep.app_name, "MacStudioPro");
    assert_eq!(rep.faulting_thread, Some(1));
    assert!(!rep.threads[0].triggered);
    assert!(rep.threads[1].triggered);
    assert_eq!(
        rep.threads[1].name.as_deref(),
        Some("Dispatch queue: com.acme.render-queue")
    );
    assert!(rep.threads[1].rich_frames[0]
        .symbol
        .contains("MacDesktopUI::render"));
    // Out-of-dSYM-symtab fallback or symbolicated demangling
    let empty = DsymIndex::empty();
    let rep_no_dsym = empty.symbolicate_ips_crash(crash_txt).unwrap();
    assert!(rep_no_dsym.threads[1].rich_frames[1]
        .symbol
        .contains("Worker.run"));
    assert_eq!(rep_no_dsym.threads[1].rich_frames[1].line, Some(51));
}

#[test]
fn golden_ips_v2_ios17_swift_fatal_error_with_asi_summary() {
    let empty = DsymIndex::empty();
    let ips = r#"{"app_name":"CameraPro","os_version":"iPhone OS 17.5.1 (21F90)","bug_type":"309"}
{
  "procName": "CameraPro",
  "faultingThread": 0,
  "exception": {"type": "EXC_BREAKPOINT", "signal": "SIGTRAP", "subtype": "0x0000000199004000"},
  "asi": {"libswiftCore.dylib": ["CameraPro/CapturePipeline.swift:142: Fatal error: Unexpected nil sampleBuffer"]},
  "usedImages": [
{"uuid": "12345678-1234-1234-1234-1234567890AB", "name": "CameraPro", "base": 4300000000}
  ],
  "threads": [
{
  "triggered": true,
  "frames": [
    {"imageIndex": 0, "imageOffset": 8192, "symbol": "_$s9CameraPro15CapturePipelineC7processyyF", "symbolLocation": 64, "sourceFile": "/Build/CapturePipeline.swift", "sourceLine": 142}
  ]
}
  ]
}"#;
    let rep = empty.symbolicate_ips_crash(ips).unwrap();
    assert_eq!(rep.app_name, "CameraPro");
    assert!(rep
        .exception_summary
        .contains("Fatal error: Unexpected nil sampleBuffer"));
    assert!(rep.threads[0].rich_frames[0]
        .symbol
        .contains("CapturePipeline.process"));
    assert_eq!(rep.threads[0].rich_frames[0].line, Some(142));
}

#[test]
fn golden_ips_v2_ios18_background_dispatch_queue_faulting_thread() {
    let idx = DsymIndex::load(&shared_sym_fixture().xcarchive_path).unwrap();
    let ips = json!({
        "procName": "ShopApp",
        "osVersion": {"train": "iPhone OS 18.2", "build": "22C152"},
        "faultingThread": 1,
        "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGBUS"},
        "usedImages": [
            {"uuid": "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC", "name": "ShopApp", "base": 4362076160u64}
        ],
        "threads": [
            {"name": "com.apple.main-thread", "frames": []},
            {
                "queue": "com.acme.background-sync",
                "frames": [{"imageIndex": 0, "imageOffset": 17160}] // 0x4308 -> AuthService.signIn
            }
        ]
    });
    let rep = idx.symbolicate_ips_crash(&ips.to_string()).unwrap();
    assert_eq!(rep.faulting_thread, Some(1));
    assert!(!rep.threads[0].triggered);
    assert!(rep.threads[1].triggered);
    assert_eq!(
        rep.threads[1].name.as_deref(),
        Some("com.acme.background-sync")
    );
    assert!(rep.threads[1].rich_frames[0].symbol.contains("AuthService"));
}

#[test]
fn golden_ips_v2_ios26_hex_base_arm64e_pac_pc_and_inline_system_frames() {
    let idx = DsymIndex::load(&shared_sym_fixture().xcarchive_path).unwrap();
    let hdr =
        json!({"app_name": "ShopApp", "os_version": "iPhone OS 26.1 (23B82)", "bug_type": "309"});
    let body = json!({
        "procName": "ShopApp",
        "faultingThread": "0",
        "exception": {"type": "EXC_GUARD", "subtype": "GUARD_TYPE_USER"},
        "usedImages": [
            {"uuid": "cccccccccccccccccccccccccccccccc", "name": "ShopApp", "base": "0x104000000"},
            {"uuid": "99999999-8888-7777-6666-555555555555", "name": "SwiftUICore", "base": "0x1a0000000"}
        ],
        "threads": [
            {
                "triggered": true,
                "frames": [
                    {"imageIndex": 1, "imageOffset": "0x1200", "symbol": "$s11SwiftUICore11ViewGraphV6updateyyF", "symbolLocation": "0x20", "inline": true},
                    {"imageIndex": 0, "pc": "0x00002b4104004040"} // iOS 36-bit PAC pointer!
                ]
            }
        ]
    });
    let raw = format!("{hdr}\n{body}");
    let rep = idx.symbolicate_ips_crash(&raw).unwrap();
    assert_eq!(rep.threads[0].rich_frames.len(), 2);
    assert!(rep.threads[0].frames[0].contains("[inlined]"));
    assert!(rep.threads[0].rich_frames[1]
        .symbol
        .contains("CheckoutScene"));
    assert_eq!(rep.threads[0].rich_frames[1].inlined_frames.len(), 2);
}

#[test]
fn golden_ips_v2_ios27_utf8_bom_header_app_name_and_termination_reasons() {
    let idx = DsymIndex::load(&shared_sym_fixture().xcarchive_path).unwrap();
    let hdr = json!({"app_name": "ShopAppNext", "os_version": "iPhone OS 27.0 (24A5264n)", "bug_type": "309"});
    let body = json!({
        "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
        "termination": {
            "namespace": "DYLD",
            "code": 1,
            "reasons": ["Library missing: @rpath/MissingSDK.framework/MissingSDK"]
        },
        "usedImages": [
            {"uuid": "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA", "path": "/var/containers/Bundle/ShopApp.app/ShopApp", "base": 4362076160u64}
        ],
        "threads": [
            {
                "triggered": true,
                "frames": [{"imageIndex": 0, "imageOffset": 16896}] // 0x4200 -> NetworkAPI.fetch
            }
        ]
    });
    let raw = format!("\u{feff}{hdr}\n{body}");
    let rep = idx.symbolicate_ips_crash(&raw).unwrap();
    assert_eq!(rep.app_name, "ShopAppNext");
    assert!(rep.exception_summary.contains("Library missing"));
    assert!(rep.threads[0].rich_frames[0].symbol.contains("NetworkAPI"));
}

#[test]
fn golden_ips_v2_macos15_sequoia_and_macos26_tahoe_proc_path_and_coalition_fallbacks() {
    let empty = DsymIndex::empty();
    // macOS 15 Sequoia: coalitionName fallback
    let mac15 = json!({
        "coalitionName": "dev.xcloom.Studio",
        "osVersion": {"train": "macOS 15.3", "build": "24D60"},
        "exception": {"type": "EXC_BAD_INSTRUCTION", "signal": "SIGILL"},
        "threads": [{"triggered": true, "frames": [{"imageIndex": 99, "imageOffset": 4096}]}]
    });
    let r15 = empty.symbolicate_ips_crash(&mac15.to_string()).unwrap();
    assert_eq!(r15.app_name, "dev.xcloom.Studio");
    assert_eq!(r15.faulting_thread, Some(0));
    assert_eq!(r15.threads[0].rich_frames[0].image_name, "??");

    // macOS 26 Tahoe: procPath leaf fallback
    let mac26 = json!({
        "procPath": "/Applications/PulseStudio.app/Contents/MacOS/PulseStudio",
        "osVersion": {"train": "macOS 26.1", "build": "25B78"},
        "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
        "usedImages": [{"uuid": "ABCDEF01-2345-6789-ABCD-EF0123456789", "path": "/Applications/PulseStudio.app/Contents/MacOS/PulseStudio", "base": 4294967296u64}],
        "threads": [{"triggered": true, "frames": [{"imageIndex": 0, "imageOffset": 32768, "symbol": "_$s11PulseStudio11AudioEngineC5startyyKF.cold.2", "symbolLocation": 12}]}]
    });
    let r26 = empty.symbolicate_ips_crash(&mac26.to_string()).unwrap();
    assert_eq!(r26.app_name, "PulseStudio");
    assert!(r26.threads[0].rich_frames[0]
        .symbol
        .contains("AudioEngine.start"));
}

#[test]
fn parse_hex_or_dec_u64_handles_prefixes_whitespace_and_rejects_invalid() {
    assert_eq!(parse_hex_or_dec_u64("0x104000000").unwrap(), 0x1_0400_0000);
    assert_eq!(parse_hex_or_dec_u64("  0XCAFE  ").unwrap(), 0xcafe);
    assert_eq!(parse_hex_or_dec_u64("4294967296").unwrap(), 4_294_967_296);
    assert!(parse_hex_or_dec_u64("").is_err());
    assert!(parse_hex_or_dec_u64("0xZZZ").is_err());
    assert!(parse_hex_or_dec_u64("-42").is_err());
}

#[test]
fn rejects_empty_corrupt_macho_and_malformed_ips_inputs_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let short_p = tmp.path().join("short.bin");
    fs::write(&short_p, b"tiny").unwrap();
    assert!(LoadedDsymSlice::load_from_macho_file(&short_p).is_err());
    assert!(DsymIndex::load(&short_p).is_err());

    let bad_magic = tmp.path().join("badmagic.bin");
    fs::write(&bad_magic, [0xdeu8; 64]).unwrap();
    assert!(LoadedDsymSlice::load_from_macho_file(&bad_magic)
        .unwrap()
        .is_empty());

    let empty_dir = tmp.path().join("empty_dir");
    fs::create_dir_all(&empty_dir).unwrap();
    assert!(DsymIndex::load(&empty_dir).is_err());

    let empty_idx = DsymIndex::empty();
    assert!(empty_idx.symbolicate_ips_crash("").is_err());
    assert!(empty_idx.symbolicate_ips_crash("   \u{feff}  ").is_err());
    assert!(empty_idx
        .symbolicate_ips_crash("not a crash report at all")
        .is_err());
    assert!(empty_idx
        .symbolicate_ips_crash("{\"app_name\":\"X\"}\nnot-json-or-crash")
        .is_err());
}

#[test]
fn handles_truncated_dwarf_sections_without_panicking() {
    // Corrupt/truncated `__debug_info` & `__debug_line` inside a valid Mach-O container must degrade to LC_SYMTAB!
    let bad_abbrev = [1u8, 0x11, 1];
    let bad_info = [0xffu8, 0x00, 0x04, 0x00, 0x99];
    let bad_line = [0x10u8, 0x00, 0x00];
    let macho = build_synthetic_dsym_macho(
        [0x7E; 16],
        &[(0x1_0000_4000, "_$s4Demo12SafeFallbackV3runyyF")],
        Some((&bad_abbrev, &bad_info, &bad_line)),
    );
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("CorruptDwarf");
    fs::write(&p, &macho).unwrap();
    let slices = LoadedDsymSlice::load_from_macho_file(&p).unwrap();
    let loc = slices[0].symbolicate_runtime_address(0x1_0000_4008, 0x1_0000_0000);
    assert!(loc.symbol.contains("SafeFallback.run"));
    assert_eq!(loc.symbol_offset, 8);
}

#[test]
fn fat_cigam_little_endian_headers_load_cleanly() {
    let s_arm = build_macho_slice_custom_cpu(
        0x0100_000c,
        0,
        [0x51; 16],
        0x0008_0000,
        &[(0x1_0000_4000, "_cigam_fn")],
        None,
    );
    let mut fat_le = Vec::new();
    fat_le.extend_from_slice(&FAT_CIGAM.to_be_bytes());
    fat_le.extend_from_slice(&1u32.to_le_bytes());
    let off = 32u32;
    fat_le.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    fat_le.extend_from_slice(&0u32.to_le_bytes());
    fat_le.extend_from_slice(&off.to_le_bytes());
    fat_le.extend_from_slice(&(s_arm.len() as u32).to_le_bytes());
    fat_le.extend_from_slice(&4u32.to_le_bytes());
    fat_le.resize(off as usize, 0);
    fat_le.extend_from_slice(&s_arm);

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("FatCigam");
    fs::write(&p, &fat_le).unwrap();
    let slices = LoadedDsymSlice::load_from_macho_file(&p).unwrap();
    assert_eq!(slices.len(), 1);
    let loc = slices[0].symbolicate_runtime_address(0x1_0000_4004, 0x1_0000_0000);
    assert_eq!(loc.symbol, "cigam_fn");
}

#[test]
fn local_labels_never_shadow_real_symbols_at_identical_vmaddr() {
    let macho = build_synthetic_dsym_macho(
        [0x61; 16],
        &[
            (0x1_0000_4000, "LBB0_1"),
            (0x1_0000_4000, "Ltmp4"),
            (0x1_0000_4000, "___dso_handle"),
            (0x1_0000_4000, "__mh_dylib_header"),
            (0x1_0000_4000, "_real_exported_entry"),
        ],
        None,
    );
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("NoShadow");
    fs::write(&p, &macho).unwrap();
    let slices = LoadedDsymSlice::load_from_macho_file(&p).unwrap();
    let loc = slices[0].symbolicate_runtime_address(0x1_0000_4000, 0x1_0000_0000);
    assert_eq!(loc.symbol, "real_exported_entry");
}

#[test]
fn norm_uuid_and_hyphen_formatter_are_case_and_brace_insensitive() {
    let n = norm_uuid("{aaBBccDD-1122-3344-5566-77889900aabb}");
    assert_eq!(n, "AABBCCDD11223344556677889900AABB");
    assert_eq!(
        format_hyphenated_uuid_32(&n),
        "AABBCCDD-1122-3344-5566-77889900AABB"
    );
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_arm64e_pac_stripping_idempotent_and_recovers_offset(
        pac_hi in 1u64..=0xffffu64,
        ios_pac36 in 1u64..=0x7ffu64,
        load_slide_pages in 0u64..=0x4000u64,
        fn_off in 0u64..=0x7fff0u64,
    ) {
        let load = 0x1_0000_0000u64 + (load_slide_pages << 14);
        let true_pc = load + fn_off;

        // macOS 47-bit PAC bits in [63:47]
        let signed47 = true_pc | (pac_hi << 47);
        let s1 = strip_arm64e_pac(signed47);
        prop_assert_eq!(s1, true_pc);
        prop_assert_eq!(strip_arm64e_pac(s1), s1);

        // iOS 36-bit PAC bits in [46:36]
        let signed36 = true_pc | (ios_pac36 << 36);
        let s2 = strip_arm64e_pac_with_base(signed36, load);
        prop_assert_eq!(s2, true_pc);
    }

    #[test]
    fn prop_clean_symbol_name_never_panics_on_arbitrary_strings(
        s in "[A-Za-z0-9_$\\.\\-\\+\\[\\]:<>@]{0,256}"
    ) {
        let _ = clean_symbol_name(&s);
        let _ = format_ips_symbol_name(&s);
    }

    #[test]
    fn prop_hex_and_dec_u64_roundtrip(val in any::<u64>()) {
        let h = format!("0x{val:x}");
        let h_up = format!("0X{val:X}");
        let d = format!("{val}");
        prop_assert_eq!(parse_hex_or_dec_u64(&h).unwrap(), val);
        prop_assert_eq!(parse_hex_or_dec_u64(&h_up).unwrap(), val);
        prop_assert_eq!(parse_hex_or_dec_u64(&d).unwrap(), val);
    }

    #[test]
    fn prop_symbolicate_ips_crash_never_panics_on_arbitrary_payloads(
        raw in ".{0,512}"
    ) {
        let empty = DsymIndex::empty();
        let _ = empty.symbolicate_ips_crash(&raw);
    }

    #[test]
    fn prop_symtab_binary_search_exact_offset_invariants(
        query_off in 0u64..0x0012_0000u64
    ) {
        let idx = DsymIndex::load(&shared_sym_fixture().fat64_path).unwrap();
        let ds = idx.get_by_uuid("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA").unwrap();
        let load = 0x1_0400_0000u64;
        let loc = ds.symbolicate_runtime_address(load + query_off, load);
        if !(0x4000..0x0010_0000).contains(&query_off) {
            prop_assert!(loc.symbol.starts_with("0x"));
        } else if query_off < 0x4100 {
            prop_assert!(loc.symbol.contains("CheckoutScene"));
            prop_assert_eq!(loc.symbol_offset, query_off - 0x4000);
        } else if query_off < 0x4200 {
            // The fixture's DWARF ends `CheckoutScene` at 0x4100 while its symbol-table slot
            // runs to 0x4200. That tail is padding after the function: like `atos`, it is not
            // attributed to the function before it.
            prop_assert!(loc.symbol.starts_with("0x"), "padding resolved to {}", loc.symbol);
        } else if query_off < 0x4400 {
            prop_assert!(loc.symbol.contains("NetworkAPI"));
            prop_assert_eq!(loc.symbol_offset, query_off - 0x4200);
        } else {
            prop_assert!(loc.symbol.contains("Core::Engine::tick"));
            prop_assert_eq!(loc.symbol_offset, query_off - 0x4400);
        }
    }
}

#[test]
fn dsym_index_recursive_directory_and_bundle_loading_deduplicates_uuids() {
    let fix = shared_sym_fixture();
    let idx = DsymIndex::load(&fix.root_dir).unwrap();
    assert_eq!(idx.ordered_uuids.len(), 3);
    assert!(idx.primary_slice(Some("ShopApp")).is_some());

    let dsym_bundle = fix
        .xcarchive_path
        .join("dSYMs")
        .join("WidgetExt.appex.dSYM");
    let single_bundle_idx = DsymIndex::load(&dsym_bundle).unwrap();
    assert_eq!(single_bundle_idx.ordered_uuids.len(), 1);
    let ext = single_bundle_idx
        .get_by_uuid("{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}")
        .expect("WidgetExt UUID");
    assert_eq!(ext.arch, "arm64e");
}

#[test]
fn empty_dsym_index_behaves_deterministically_for_queries() {
    let idx = DsymIndex::empty();
    assert!(idx.ordered_uuids.is_empty());
    assert!(idx.paths_by_uuid.is_empty());
    assert!(idx.primary_slice(None).is_none());
    assert!(idx
        .get_by_uuid("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA")
        .is_none());
}

#[test]
fn golden_ips_v2_ios16_arm64e_and_macos14_x86_64_symbolicate_slices() {
    let fix = shared_sym_fixture();
    let idx = DsymIndex::load(&fix.fat64_path).unwrap();

    let ios16_ips = r#"{"app_name":"ShopApp","timestamp":"2023-05-01 09:00:00.00 +0000","os_version":"iPhone OS 16.5 (20F66)","bug_type":"309"}
{
  "procName": "ShopApp",
  "cpuType": "ARM-64",
  "faultingThread": 0,
  "osVersion": { "train": "iPhone OS 16.5", "build": "20F66" },
  "exception": { "type": "EXC_BAD_ACCESS", "signal": "SIGSEGV", "subtype": "KERN_INVALID_ADDRESS at 0x0000000000000010" },
  "usedImages": [
{ "uuid": "cccccccc-cccc-cccc-cccc-cccccccccccc", "name": "ShopApp", "arch": "arm64e", "base": 4362076160 }
  ],
  "threads": [
{ "triggered": true, "frames": [ { "imageIndex": 0, "imageOffset": 17168 } ] }
  ]
}"#;
    let rep16 = idx.symbolicate_ips_crash(ios16_ips).unwrap();
    assert_eq!(rep16.app_name, "ShopApp");
    assert!(rep16.exception_summary.contains("EXC_BAD_ACCESS"));
    assert!(rep16.threads[0].rich_frames[0]
        .symbol
        .contains("AuthService"));

    let mac14_ips = r#"{"app_name":"ShopApp","os_version":"macOS 14.5 (23F79)","bug_type":"309"}
{
  "procName": "ShopApp",
  "cpuType": "X86-64",
  "faultingThread": 0,
  "osVersion": { "train": "macOS 14.5", "build": "23F79" },
  "exception": { "type": "EXC_BAD_INSTRUCTION", "signal": "SIGILL" },
  "usedImages": [
{ "uuid": "dddddddd-dddd-dddd-dddd-dddddddddddd", "name": "ShopApp", "arch": "x86_64", "base": 4294967296 }
  ],
  "threads": [
{ "triggered": true, "frames": [ { "imageIndex": 0, "imageOffset": 16392 } ] }
  ]
}"#;
    let rep14 = idx.symbolicate_ips_crash(mac14_ips).unwrap();
    assert!(rep14.exception_summary.contains("EXC_BAD_INSTRUCTION"));
    assert!(rep14.threads[0].rich_frames[0]
        .symbol
        .contains("MacDesktopUI::render"));
    assert_eq!(rep14.threads[0].rich_frames[0].symbol_offset, 8);
}

#[test]
fn ips_v2_missing_optional_exception_and_threads_uses_graceful_defaults() {
    let minimal_ips = "{\"bug_type\":\"309\"}\n{\"procName\":\"MinimalDaemon\"}\n";
    let rep = DsymIndex::empty()
        .symbolicate_ips_crash(minimal_ips)
        .unwrap();
    assert_eq!(rep.app_name, "MinimalDaemon");
    assert_eq!(rep.exception_summary, "CRASH");
    assert_eq!(rep.faulting_thread, None);
    assert!(rep.threads.is_empty());
}

#[test]
fn ips_v1_triggered_by_nonzero_background_thread_marks_faulting_thread() {
    let fix = shared_sym_fixture();
    let idx = DsymIndex::load(&fix.fat64_path).unwrap();

    let ips_v1 = "\
Process:             ShopApp [901]
OS Version:          iPhone OS 17.2 (21C62)
Exception Type:      EXC_CRASH (SIGABRT)
Triggered by Thread: 1

Thread 0 name:   Dispatch queue: com.apple.main-thread
Thread 0:
0   libsystem_kernel.dylib        \t0x00000001e0001000 mach_msg2_trap + 8

Thread 1 name:   Dispatch queue: com.shop.sync
Thread 1 Crashed:
0   ShopApp                       \t0x0000000104004210 0x104000000 + 16912

Binary Images:
   0x104000000 -        0x1040fffff ShopApp arm64  <aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa> /var/containers/Bundle/Application/ShopApp.app/ShopApp
   0x1e0000000 -        0x1e003ffff libsystem_kernel.dylib arm64e  <11111111-2222-3333-4444-555555555555> /usr/lib/system/libsystem_kernel.dylib
";
    let rep = idx.symbolicate_ips_crash(ips_v1).unwrap();
    assert_eq!(rep.faulting_thread, Some(1));
    assert!(!rep.threads[0].triggered);
    assert!(rep.threads[1].triggered);
    assert_eq!(
        rep.threads[1].name.as_deref(),
        Some("Dispatch queue: com.shop.sync")
    );
    assert!(rep.threads[1].rich_frames[0].symbol.contains("NetworkAPI"));
}

#[test]
fn objc_selector_and_block_invoke_symbols_preserve_brackets_and_demangle_nested_swift() {
    assert_eq!(
        clean_symbol_name("-[CheckoutViewController handlePayTap:]"),
        "-[CheckoutViewController handlePayTap:]"
    );
    assert_eq!(
        clean_symbol_name("+[AppBootstrap(Startup) load]"),
        "+[AppBootstrap(Startup) load]"
    );
    assert_eq!(
        clean_symbol_name("___42-[SyncManager enqueueBatch:completion:]_block_invoke_2"),
        "__42-[SyncManager enqueueBatch:completion:]_block_invoke_2"
    );
}

#[test]
fn formatted_ips_frames_include_inline_expansion_file_line_and_asi_summary() {
    let fix = shared_sym_fixture();
    let idx = DsymIndex::load(&fix.fat32_path).unwrap();
    let ips = r#"{"app_name":"ShopApp","bug_type":"309"}
{
  "procName": "ShopApp",
  "cpuType": "ARM-64",
  "faultingThread": 0,
  "osVersion": { "train": "iPhone OS 18.0", "build": "22A3354" },
  "exception": { "type": "EXC_BREAKPOINT", "signal": "SIGTRAP", "subtype": "Swift runtime failure" },
  "asi": { "libswiftCore.dylib": ["Fatal error: Index out of range"] },
  "usedImages": [
{ "uuid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "name": "ShopApp", "arch": "arm64", "base": 4362076160 }
  ],
  "threads": [
{ "triggered": true, "frames": [ { "imageIndex": 0, "imageOffset": 16436 }, { "imageIndex": 0, "imageOffset": 16900 } ] }
  ]
}"#;
    let rep = idx.symbolicate_ips_crash(ips).unwrap();
    assert!(rep
        .exception_summary
        .contains("Fatal error: Index out of range"));
    let joined = rep.threads[0].frames.join("\n");
    assert!(joined.contains("[inlined]"), "frames:\n{joined}");
    assert!(
        joined.contains("CheckoutScene.swift:88"),
        "frames:\n{joined}"
    );
    assert!(joined.contains("NetworkAPI"));
}

#[test]
fn dwarf_high_pc_udata_relative_size_resolves_subprogram_and_inline() {
    // Test DW_AT_high_pc encoded as DW_FORM_data4 (relative length from low_pc) rather than DW_FORM_addr!
    let mut abbrev = Vec::new();
    // [1] compile_unit (children=1): low_pc(addr=0x01), high_pc(data4=0x06)
    abbrev.extend_from_slice(&[1, 0x11, 1, 0x11, 0x01, 0x12, 0x06, 0, 0]);
    // [2] subprogram (children=1): linkage_name(string=0x08), low_pc(addr=0x01), high_pc(data4=0x06)
    abbrev.extend_from_slice(&[2, 0x2e, 1, 0x6e, 0x08, 0x11, 0x01, 0x12, 0x06, 0, 0]);
    // [3] inlined_subroutine (children=0): name(string=0x08), low_pc(addr=0x01), high_pc(data4=0x06)
    abbrev.extend_from_slice(&[3, 0x1d, 0, 0x03, 0x08, 0x11, 0x01, 0x12, 0x06, 0, 0, 0]);

    let mut body = Vec::new();
    body.extend_from_slice(&4u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.push(8);

    body.push(1);
    body.extend_from_slice(&0x1_0000_5000u64.to_le_bytes());
    body.extend_from_slice(&0x200u32.to_le_bytes()); // high_pc = low_pc + 0x200

    body.push(2);
    body.extend_from_slice(b"_$s4Demo9OrderFlowV3runyyF\0");
    body.extend_from_slice(&0x1_0000_5000u64.to_le_bytes());
    body.extend_from_slice(&0x100u32.to_le_bytes());

    body.push(3);
    body.extend_from_slice(b"validateCouponInline\0");
    body.extend_from_slice(&0x1_0000_5020u64.to_le_bytes());
    body.extend_from_slice(&0x30u32.to_le_bytes());

    body.push(0); // end subprogram children
    body.push(0); // end CU children

    let mut info = Vec::new();
    info.extend_from_slice(&(body.len() as u32).to_le_bytes());
    info.extend_from_slice(&body);

    let macho = build_macho_slice_custom_cpu(
        0x0100_000c,
        0,
        [0x55; 16],
        0x0010_0000,
        &[(0x1_0000_5000, "_$s4Demo9OrderFlowV3runyyF")],
        Some((&abbrev, &info, &[])),
    );
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("RelHighPc");
    fs::write(&p, &macho).unwrap();
    let idx = DsymIndex::load(&p).unwrap();
    let ds = idx
        .get_by_uuid("55555555-5555-5555-5555-555555555555")
        .unwrap();
    let loc = ds.symbolicate_runtime_address(0x1_0000_5030, 0x1_0000_0000);
    assert!(loc.symbol.contains("OrderFlow"));
    assert_eq!(loc.inlined_frames, vec!["validateCouponInline".to_string()]);
}

#[test]
fn watchos_arm64_32_slice_symtab_loads_and_symbolicates() {
    let macho = build_macho_slice_custom_cpu(
        0x0200_000c, // CPU_TYPE_ARM64_32
        1,
        [0x32; 16],
        0x0008_0000,
        &[(0x1_0000_4000, "_watchos_complication_entry")],
        None,
    );
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("WatchSlice");
    fs::write(&p, &macho).unwrap();
    let idx = DsymIndex::load(&p).unwrap();
    let ds = idx
        .get_by_uuid("32323232-3232-3232-3232-323232323232")
        .unwrap();
    assert_eq!(ds.arch, "arm64_32");
    let loc = ds.symbolicate_runtime_address(0x1_0400_4014, 0x1_0400_0000);
    assert_eq!(loc.symbol, "watchos_complication_entry");
    assert_eq!(loc.symbol_offset, 0x14);
}

#[test]
fn dwarf_line_program_column_left_edge_and_absolute_paths_resolve_cleanly() {
    let mut line = Vec::new();
    let mut lp_body = Vec::new();
    lp_body.extend_from_slice(&4u16.to_le_bytes());
    let mut hdr = vec![4, 1, 1, (-5i8) as u8, 14, 13];
    hdr.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]);
    hdr.push(0); // empty include_directories
                 // Absolute file path in file_names table (dir_idx = 0)
    hdr.extend_from_slice(b"/Workspace/App/AbsoluteEntry.swift\0");
    hdr.extend_from_slice(&[0, 0, 0]);
    hdr.push(0);

    lp_body.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
    lp_body.extend_from_slice(&hdr);
    // Set address 0x1_0000_6000, advance line +9 (line=10), column = 0 (LeftEdge -> None), copy!
    lp_body.extend_from_slice(&[0, 9, 2]);
    lp_body.extend_from_slice(&0x1_0000_6000u64.to_le_bytes());
    lp_body.extend_from_slice(&[3, 9, 1]); // DW_LNS_advance_line(+9) -> 10, DW_LNS_copy
                                           // Advance PC +1 (4 bytes -> 0x1_0000_6004), set column = 17 (DW_LNS_set_column = 5), copy!
    lp_body.extend_from_slice(&[2, 1, 5, 17, 1]);
    // Advance PC +4 (16 bytes -> 0x1_0000_6014), end_sequence!
    lp_body.extend_from_slice(&[2, 4, 0, 1, 1]);

    line.extend_from_slice(&(lp_body.len() as u32).to_le_bytes());
    line.extend_from_slice(&lp_body);

    let abbrev = [
        1u8, 0x11,
        0, // compile_unit (no children): stmt_list(sec_offset=0x17), low_pc(addr=1), high_pc(addr=1)
        0x10, 0x17, 0x11, 0x01, 0x12, 0x01, 0, 0, 0,
    ];
    let mut cu_body = Vec::new();
    cu_body.extend_from_slice(&4u16.to_le_bytes());
    cu_body.extend_from_slice(&0u32.to_le_bytes());
    cu_body.push(8);
    cu_body.push(1);
    cu_body.extend_from_slice(&0u32.to_le_bytes());
    cu_body.extend_from_slice(&0x1_0000_6000u64.to_le_bytes());
    cu_body.extend_from_slice(&0x1_0000_6020u64.to_le_bytes());
    let mut info = Vec::new();
    info.extend_from_slice(&(cu_body.len() as u32).to_le_bytes());
    info.extend_from_slice(&cu_body);

    let macho = build_macho_slice_custom_cpu(
        0x0100_000c,
        0,
        [0x66; 16],
        0x0010_0000,
        &[(0x1_0000_6000, "_absEntry")],
        Some((&abbrev, &info, &line)),
    );
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("LineCols");
    fs::write(&p, &macho).unwrap();
    let idx = DsymIndex::load(&p).unwrap();
    let ds = idx
        .get_by_uuid("66666666-6666-6666-6666-666666666666")
        .unwrap();

    let loc0 = ds.symbolicate_runtime_address(0x1_0000_6000, 0x1_0000_0000);
    assert_eq!(
        loc0.file.as_deref(),
        Some("/Workspace/App/AbsoluteEntry.swift")
    );
    assert_eq!(loc0.line, Some(10));
    assert_eq!(loc0.column, None);

    let loc1 = ds.symbolicate_runtime_address(0x1_0000_6004, 0x1_0000_0000);
    assert_eq!(
        loc1.file.as_deref(),
        Some("/Workspace/App/AbsoluteEntry.swift")
    );
    assert_eq!(loc1.line, Some(10));
    assert_eq!(loc1.column, Some(17));
}

#[test]
fn dwarf_names_keep_every_leading_underscore_like_atos() {
    // DWARF names carry no Mach-O linkage `_`; the symbol table string does.
    for name in [
        "__swift_instantiateConcreteTypeFromMangledNameV2",
        "_swift_stdlib_malloc_size",
        "__dunder_helper",
        "main",
        "-[ViewController viewDidLoad]",
    ] {
        assert_eq!(clean_dwarf_name(name), name);
    }
    assert_eq!(
        clean_symbol_name("___swift_instantiateConcreteTypeFromMangledNameV2"),
        "__swift_instantiateConcreteTypeFromMangledNameV2"
    );
    assert_eq!(
        clean_dwarf_name("$s4Demo9PriceMathV11applyCouponS2iF"),
        clean_symbol_name("_$s4Demo9PriceMathV11applyCouponS2iF")
    );
    assert!(clean_dwarf_name("_ZN10xcloom_sym6lookup17h1234567890abcdefE").contains("lookup"));
}

#[test]
fn macho_dwarf_section_names_are_truncated_to_16_bytes_like_dsymutil() {
    assert_eq!(
        macho_dwarf_section_name(SectionId::DebugStrOffsets),
        "__debug_str_offs"
    );
    assert_eq!(
        macho_dwarf_section_name(SectionId::DebugLineStr),
        "__debug_line_str"
    );
    assert_eq!(
        macho_dwarf_section_name(SectionId::DebugRngLists),
        "__debug_rnglists"
    );
    assert_eq!(
        macho_dwarf_section_name(SectionId::DebugLocLists),
        "__debug_loclists"
    );
    assert_eq!(
        macho_dwarf_section_name(SectionId::DebugInfo),
        "__debug_info"
    );
    assert_eq!(
        macho_dwarf_section_name(SectionId::DebugAddr),
        "__debug_addr"
    );
}

#[test]
fn symtab_lookup_past_section_end_reports_unknown_instead_of_previous_symbol() {
    // `__text` spans [0x1_0000_4000, 0x1_0010_0000); `__TEXT` spans 2 MiB from 0x1_0000_0000,
    // so the tail of the segment holds non-code sections (`__unwind_info`, `__cstring`, ...).
    let macho = build_macho_slice_custom_cpu(
        0x0100_000c,
        0,
        [0x5a; 16],
        0x0020_0000,
        &[(0x1_0000_4000, "_first"), (0x1_0000_4100, "_static_helper")],
        None,
    );
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("SectionBound");
    fs::write(&p, &macho).unwrap();
    let idx = DsymIndex::load(&p).unwrap();
    let ds = idx
        .get_by_uuid("5A5A5A5A-5A5A-5A5A-5A5A-5A5A5A5A5A5A")
        .unwrap();

    let inside = ds.symbolicate_runtime_address(0x1_0000_4108, 0x1_0000_0000);
    assert!(inside.resolved);
    assert_eq!(inside.symbol, "static_helper");
    assert_eq!(inside.symbol_offset, 8);

    let first = ds.symbolicate_runtime_address(0x1_0000_40fc, 0x1_0000_0000);
    assert_eq!(first.symbol, "first");

    // Inside `__TEXT` but past the end of `__text`: no symbol can be proven to cover it.
    let past = ds.symbolicate_runtime_address(0x1_0010_0010, 0x1_0000_0000);
    assert!(!past.resolved, "got {past:?}");
    assert_eq!(past.symbol, "0x100100010");
    assert!(past.display_lines()[0].contains("unresolved"));

    // With an ASLR slide the line names the address the caller passed and its offset in the
    // image, not the file address it maps to.
    let slid = ds.symbolicate_runtime_address(0x1_0410_0010, 0x1_0400_0000);
    assert!(!slid.resolved);
    let line = &slid.display_lines()[0];
    assert!(
        line.starts_with("0x104100010 (SectionBound + 1048592) [unresolved"),
        "{line}"
    );
    assert!(!line.contains("0x100100010"), "{line}");
}

/// Differential oracle against Apple's `atos -i`: real `clang` + `dsymutil` dSYMs in both the
/// toolchain-default DWARF 5 form (which uses `DW_FORM_strx` via `__debug_str_offs`) and
/// `-gdwarf-4`, compared frame by frame (function, file, line, inline chain).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
mod apple_atos_differential {
    use super::super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::OnceLock;

    const SOURCE: &str = r#"
static volatile int sink;
static inline __attribute__((always_inline)) int leaf_mul(int x) {
sink = x * 3;
return sink + 1;
}
static inline __attribute__((always_inline)) int mid_add(int x) {
int y = leaf_mul(x + 7);
sink = y;
return y * 2;
}
static inline __attribute__((always_inline)) int top_wrap(int x) {
int z = mid_add(x ^ 5);
sink = z;
return z - 4;
}
__attribute__((noinline)) int outer_entry(int x) {
int r = top_wrap(x);
sink = r;
return r + top_wrap(r);
}
__attribute__((noinline)) static int static_helper(int x) {
sink = x;
return x + 11;
}
int main(int argc, char **argv) {
(void)argv;
return outer_entry(argc) + static_helper(argc);
}
"#;

    struct Variant {
        dwarf_file: PathBuf,
        text_start: u64,
        text_end: u64,
        load_commands: String,
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        dwarf5: Variant,
        dwarf4: Variant,
    }

    fn run(cmd: &mut Command) -> String {
        let out = cmd.output().expect("spawn Apple developer tool");
        assert!(
            out.status.success(),
            "{cmd:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn hex_field(line: &str) -> u64 {
        let v = line.split_whitespace().last().unwrap_or("");
        u64::from_str_radix(v.trim_start_matches("0x"), 16).unwrap()
    }

    fn build_variant(dir: &Path, tag: &str, extra: &[&str]) -> Variant {
        let src = dir.join("inl.c");
        let obj = dir.join(format!("{tag}.o"));
        let bin = dir.join(tag);
        let dsym = dir.join(format!("{tag}.dSYM"));
        run(Command::new("xcrun")
            .args(["clang", "-g", "-O1"])
            .args(extra)
            .arg("-c")
            .arg(&src)
            .arg("-o")
            .arg(&obj));
        run(Command::new("xcrun")
            .arg("clang")
            .arg(&obj)
            .arg("-o")
            .arg(&bin));
        run(Command::new("xcrun")
            .arg("dsymutil")
            .arg(&bin)
            .arg("-o")
            .arg(&dsym));
        let dwarf_file = dsym.join("Contents/Resources/DWARF").join(tag);
        let otool = run(Command::new("xcrun")
            .arg("otool")
            .arg("-l")
            .arg(&dwarf_file));
        let lines: Vec<&str> = otool.lines().map(str::trim).collect();
        let pos = lines
            .iter()
            .position(|l| *l == "sectname __text")
            .expect("__text section in dSYM");
        let text_start = hex_field(lines[pos + 2]);
        let text_end = text_start + hex_field(lines[pos + 3]);
        Variant {
            dwarf_file,
            text_start,
            text_end,
            load_commands: otool,
        }
    }

    fn fixture() -> &'static Fixture {
        static FIX: OnceLock<Fixture> = OnceLock::new();
        FIX.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("inl.c"), SOURCE).unwrap();
            // Build both variants concurrently: the toolchain spawns dominate test time.
            let (dwarf5, dwarf4) = std::thread::scope(|s| {
                let v5 = s.spawn(|| build_variant(dir.path(), "inl5", &[]));
                let v4 = build_variant(dir.path(), "inl4", &["-gdwarf-4"]);
                (v5.join().unwrap(), v4)
            });
            Fixture {
                _dir: dir,
                dwarf5,
                dwarf4,
            }
        })
    }

    /// `(function, file basename, line)` per frame, innermost first; empty = unresolved.
    type Frames = Vec<(String, Option<String>, Option<u32>)>;

    fn parse_atos_frame(line: &str) -> (String, Option<String>, Option<u32>) {
        let (name, rest) = line.split_once(" (in ").expect("atos frame shape");
        let loc = rest
            .rsplit_once(") (")
            .map(|(_, l)| l.trim_end_matches(')'))
            .and_then(|l| l.rsplit_once(':'))
            .map(|(f, ln)| (f.to_string(), ln.parse::<u32>().ok()));
        match loc {
            Some((f, ln)) => (name.to_string(), Some(f), ln),
            None => (name.to_string(), None, None),
        }
    }

    fn atos_frames(v: &Variant, addrs: &[u64]) -> Vec<Frames> {
        let mut cmd = Command::new("xcrun");
        cmd.args(["atos", "-i", "-o"])
            .arg(&v.dwarf_file)
            .args(["-l", "0x100000000"]);
        for a in addrs {
            cmd.arg(format!("0x{a:x}"));
        }
        let out = run(&mut cmd);
        // `atos -i` terminates every address with a blank line; an unresolved address is
        // just that blank line, so its group is empty.
        let mut groups: Vec<Frames> = out
            .split("\n\n")
            .map(|g| {
                g.lines()
                    .filter(|l| !l.is_empty())
                    .map(parse_atos_frame)
                    .collect()
            })
            .collect();
        assert_eq!(groups.pop().map(|g| g.is_empty()), Some(true), "{out}");
        assert_eq!(groups.len(), addrs.len(), "atos output: {out}");
        groups
    }

    fn basename(f: &Option<String>) -> Option<String> {
        f.as_deref()
            .map(|p| p.rsplit('/').next().unwrap_or(p).to_string())
    }

    fn xcloom_frames(loc: &SymbolicatedLocation) -> Frames {
        if !loc.resolved {
            return Vec::new();
        }
        if loc.frames.is_empty() {
            return vec![(loc.symbol.clone(), basename(&loc.file), loc.line)];
        }
        loc.frames
            .iter()
            .map(|fr| (fr.function.clone(), basename(&fr.file), fr.line))
            .collect()
    }

    fn assert_matches_atos(v: &Variant) {
        let mut addrs: Vec<u64> = (v.text_start..v.text_end + 0x40).step_by(4).collect();
        addrs.push(v.text_end + 0x400);
        let expected = atos_frames(v, &addrs);
        let ds = &LoadedDsymSlice::load_from_macho_file(&v.dwarf_file).unwrap()[0];
        let mut inline_hits = 0;
        let mut unknown_hits = 0;
        for (addr, exp) in addrs.iter().zip(&expected) {
            let loc = ds.symbolicate_runtime_address(*addr, 0x1_0000_0000);
            let got = xcloom_frames(&loc);
            assert_eq!(&got, exp, "address 0x{addr:x}: xcloom {loc:?}");
            if exp.len() >= 4 {
                inline_hits += 1;
            }
            if exp.is_empty() {
                unknown_hits += 1;
            }
        }
        assert!(
            inline_hits > 0,
            "fixture must exercise 3-deep inline chains"
        );
        assert!(
            unknown_hits > 0,
            "fixture must exercise addresses past the last function"
        );
    }

    #[test]
    fn atos_differential_dwarf5_default_dsym_inline_chains_and_unknown_tail() {
        let v = &fixture().dwarf5;
        assert!(
            v.load_commands.contains("__debug_str_offs"),
            "toolchain default must produce DWARF 5 str_offsets"
        );
        assert_matches_atos(v);
    }

    #[test]
    fn atos_differential_dwarf4_dsym_inline_chains_and_unknown_tail() {
        assert_matches_atos(&fixture().dwarf4);
    }
}

#[test]
fn swiftui_witness_classifier_matches_view_and_modifier_and_rejects_scene_and_toolbar() {
    let view_some_tw = "_$s7RunMini10HotRowViewV7SwiftUI0E0AadEP4body4BodyQzvgTW";
    let dem_debug = clean_symbol_name(view_some_tw);
    let (kind1, qual1, short1, dem1) = classify_swiftui_body_witness_symbol(view_some_tw)
        .unwrap_or_else(|| panic!("HotRowView witness must match; clean_symbol_name={dem_debug}"));
    assert_eq!(kind1, SwiftUiBodyWitnessKind::View);
    assert_eq!(qual1, "RunMini.HotRowView");
    assert_eq!(short1, "HotRowView");
    assert!(dem1.contains("View") && dem1.contains("body"));

    let view_text_tw = "_$s7RunMini17ExplicitTextBadgeV7SwiftUI4ViewAadEP4body4BodyQzvgTW";
    let (kind2, qual2, short2, _) = classify_swiftui_body_witness_symbol(view_text_tw)
        .unwrap_or_else(|| {
            panic!(
                "ExplicitTextBadge witness must match; clean_symbol_name={}",
                clean_symbol_name(view_text_tw)
            )
        });
    assert_eq!(kind2, SwiftUiBodyWitnessKind::View);
    assert_eq!(qual2, "RunMini.ExplicitTextBadge");
    assert_eq!(short2, "ExplicitTextBadge");

    let mod_tw =
        "_$s7RunMini12HighlightModV7SwiftUI12ViewModifierAadEP4body7content4BodyQzAD01_gH8_ContentVyxG_tFTW";
    let (kind3, qual3, short3, _) =
        classify_swiftui_body_witness_symbol(mod_tw).unwrap_or_else(|| {
            panic!(
                "ViewModifier witness must match; clean_symbol_name={}",
                clean_symbol_name(mod_tw)
            )
        });
    assert_eq!(kind3, SwiftUiBodyWitnessKind::ViewModifier);
    assert_eq!(qual3, "RunMini.HighlightMod");
    assert_eq!(short3, "HighlightMod");

    let scene_tw = "_$s7RunMini11UnusedSceneV7SwiftUI0D0AadEP4body4BodyQzvgTW";
    let concrete_getter = "_$s7RunMini10HotRowViewV4bodyQrvg";
    assert!(classify_swiftui_body_witness_symbol(scene_tw).is_none());
    assert!(classify_swiftui_body_witness_symbol(concrete_getter).is_none());
}

#[test]
fn dwarf_pseudo_files_are_not_joined_to_the_compile_dir() {
    assert_eq!(join_dwarf_dir("/w/App", "<stdin>".into()), "<stdin>");
    assert_eq!(
        join_dwarf_dir("/w/App", "<compiler-generated>".into()),
        "<compiler-generated>"
    );
    assert_eq!(
        join_dwarf_dir("/w/App/", "View.swift".into()),
        "/w/App/View.swift"
    );
    assert_eq!(
        join_dwarf_dir("/w/App", "/abs/View.swift".into()),
        "/abs/View.swift"
    );
    assert_eq!(join_dwarf_dir("", "View.swift".into()), "View.swift");
}
