use super::eval::classify_unreferenced_candidate;
use super::macho_decode::{
    disassemble_arm64_edges, parse_chained_fixup_rebases, resolve_swift_rel_direct,
    resolve_swift_rel_indirectable,
};
use super::*;
use xcloom_core::macho::{LC_FUNCTION_STARTS, LC_SEGMENT_64, LC_SYMTAB};

fn pad16(s: &str) -> [u8; 16] {
    let mut b = [0u8; 16];
    let src = s.as_bytes();
    let n = src.len().min(16);
    b[..n].copy_from_slice(&src[..n]);
    b
}

fn encode_uleb128(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

/// Encode ARM64 `BL` instruction (`pc -> target_pc`)
fn arm64_bl(pc: u64, target_pc: u64) -> u32 {
    let diff_words = ((target_pc as i64 - pc as i64) / 4) as i32;
    0x9400_0000 | ((diff_words as u32) & 0x03ff_ffff)
}

/// Encode ARM64 `ADRP Rd, target` + `ADD Rd, Rd, #pageoff`
fn arm64_adrp_add(rd: u32, pc: u64, target: u64) -> (u32, u32) {
    let page_diff = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
    let immlo = ((page_diff as u32) & 0x3) << 29;
    let immhi = (((page_diff as u32) >> 2) & 0x7ffff) << 5;
    let adrp = 0x9000_0000 | immlo | immhi | (rd & 0x1f);
    let pageoff = ((target & 0xfff) as u32) << 10;
    let add = 0x9100_0000 | pageoff | ((rd & 0x1f) << 5) | (rd & 0x1f);
    (adrp, add)
}

#[test]
fn arm64_call_graph_and_swift_metadata_bfs_detects_dead_functions_and_types() {
    // Layout inside a synthetic 64-bit ARM64 MH_EXECUTE:
    // Commands: LC_MAIN (24) + LC_FUNCTION_STARTS (16) + LC_SEGMENT_64(__TEXT, 3 sects = 312) + LC_SYMTAB (24) = 376B
    // Header (32) + 376 = 408 -> aligned to 0x200 (512)!
    let text_base: u64 = 0x1_0000_0000;
    let code_foff: usize = 0x1000; // page-aligned for crystal-clear ADRP testing!
    let code_vm: u64 = text_base + code_foff as u64;

    // 5 functions in `__TEXT,__text` (each 64 bytes = 0x40):
    // [0] 0x100001000: `_main` -> calls `BL _liveBoot` (0x100001040) + `ADRP+ADD X0, _closureHelper` (0x100001080)
    // [1] 0x100001040: `_liveBoot` -> calls `BL LiveModel.Ma` (0x1000010C0)
    // [2] 0x100001080: `_closureHelper` (address-taken via ADRP+ADD, never called by direct BL!)
    // [3] 0x1000010C0: `_$s4Shop9LiveModelVMa` (Swift type metadata accessor for `Shop.LiveModel`)
    // [4] 0x100001100: `_$s4Shop16DeadLegacyReportV6renderSSyF` (128 bytes = 0x80 — UNREACHABLE!)
    // [5] 0x100001180: `_$s4Shop16DeadLegacyReportVMa` (32 bytes = 0x20 — UNREACHABLE metadata accessor!)
    let mut code = vec![0u8; 0x1A0];
    let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let ret_insn: u32 = 0xd65f_03c0; // RET

    // _main at +0x00:
    write_u32(&mut code, 0x00, arm64_bl(code_vm, code_vm + 0x40));
    let (adrp, add) = arm64_adrp_add(0, code_vm + 0x04, code_vm + 0x80);
    write_u32(&mut code, 0x04, adrp);
    write_u32(&mut code, 0x08, add);
    write_u32(&mut code, 0x0C, ret_insn);

    // _liveBoot at +0x40:
    write_u32(&mut code, 0x40, arm64_bl(code_vm + 0x40, code_vm + 0xC0));
    write_u32(&mut code, 0x44, ret_insn);

    // _closureHelper at +0x80:
    write_u32(&mut code, 0x80, ret_insn);
    // LiveModel.Ma at +0xC0:
    write_u32(&mut code, 0xC0, ret_insn);
    // DeadLegacyReport.render at +0x100 (128 bytes):
    write_u32(&mut code, 0x100, ret_insn);
    // DeadLegacyReport.Ma at +0x180 (32 bytes):
    write_u32(&mut code, 0x180, ret_insn);

    // `__TEXT,__swift5_reflstr` at `0x1200`: C-strings `"Shop\0"`, `"LiveModel\0"`, `"DeadLegacyReport\0"`
    let refl_foff: usize = 0x1200;
    let refl_vm = text_base + refl_foff as u64;
    let mut refl = Vec::new();
    let mod_str_vm = refl_vm;
    refl.extend_from_slice(b"Shop\0");
    let live_str_vm = refl_vm + refl.len() as u64;
    refl.extend_from_slice(b"LiveModel\0");
    let dead_str_vm = refl_vm + refl.len() as u64;
    refl.extend_from_slice(b"DeadLegacyReport\0");
    while refl.len() % 8 != 0 {
        refl.push(0);
    }

    // `__TEXT,__swift5_types` + descriptors in `__TEXT,__const` (or inside `__swift5_reflstr` tail):
    // Place ModuleDescriptor (12B) + 2 StructDescriptors (20B each) right inside `refl` at `refl_foff + 0x40`!
    refl.resize(0x40, 0);
    let mod_desc_vm = refl_vm + 0x40;
    refl.extend_from_slice(&SWIFT_KIND_MODULE.to_le_bytes()); // Flags = Module (0)
    refl.extend_from_slice(&0i32.to_le_bytes()); // Parent = 0
    let mod_name_rel = (mod_str_vm as i64 - (mod_desc_vm as i64 + 8)) as i32;
    refl.extend_from_slice(&mod_name_rel.to_le_bytes());
    refl.resize(0x50, 0);

    // LiveModel StructDescriptor at `refl_vm + 0x50`:
    let live_desc_vm = refl_vm + 0x50;
    refl.extend_from_slice(&SWIFT_KIND_STRUCT.to_le_bytes());
    refl.extend_from_slice(
        &((mod_desc_vm as i64 - (live_desc_vm as i64 + 4)) as i32).to_le_bytes(),
    );
    refl.extend_from_slice(
        &((live_str_vm as i64 - (live_desc_vm as i64 + 8)) as i32).to_le_bytes(),
    );
    refl.extend_from_slice(
        &(((code_vm + 0xC0) as i64 - (live_desc_vm as i64 + 12)) as i32).to_le_bytes(),
    );
    refl.extend_from_slice(&0i32.to_le_bytes());
    refl.resize(0x70, 0);

    // DeadLegacyReport StructDescriptor at `refl_vm + 0x70`:
    let dead_desc_vm = refl_vm + 0x70;
    refl.extend_from_slice(&SWIFT_KIND_STRUCT.to_le_bytes());
    refl.extend_from_slice(
        &((mod_desc_vm as i64 - (dead_desc_vm as i64 + 4)) as i32).to_le_bytes(),
    );
    refl.extend_from_slice(
        &((dead_str_vm as i64 - (dead_desc_vm as i64 + 8)) as i32).to_le_bytes(),
    );
    refl.extend_from_slice(
        &(((code_vm + 0x180) as i64 - (dead_desc_vm as i64 + 12)) as i32).to_le_bytes(),
    );
    refl.extend_from_slice(&0i32.to_le_bytes());

    // `__TEXT,__swift5_types` at `0x1300`: two 4-byte relative offsets to `live_desc_vm` and `dead_desc_vm`!
    let types_foff: usize = 0x1300;
    let types_vm = text_base + types_foff as u64;
    let mut swift5_types = Vec::new();
    swift5_types.extend_from_slice(&((live_desc_vm as i64 - types_vm as i64) as i32).to_le_bytes());
    swift5_types
        .extend_from_slice(&((dead_desc_vm as i64 - (types_vm as i64 + 4)) as i32).to_le_bytes());

    // Encode `LC_FUNCTION_STARTS` ULEB128 table for the 6 function offsets `[0x1000, +0x40, +0x40, +0x40, +0x40, +0x80]`
    let mut fn_starts_blob = Vec::new();
    encode_uleb128(0x1000, &mut fn_starts_blob);
    encode_uleb128(0x40, &mut fn_starts_blob);
    encode_uleb128(0x40, &mut fn_starts_blob);
    encode_uleb128(0x40, &mut fn_starts_blob);
    encode_uleb128(0x40, &mut fn_starts_blob);
    encode_uleb128(0x80, &mut fn_starts_blob);
    let fn_starts_foff: usize = 0x1400;

    // Build LC_SYMTAB (intentionally OMIT `_closureHelper` from symtab to prove `LC_FUNCTION_STARTS` + ADRP+ADD works even for stripped anonymous functions!)
    let syms: &[(u64, &str)] = &[
        (code_vm, "_main"),
        (code_vm + 0x40, "_liveBoot"),
        (code_vm + 0xC0, "_$s4Shop9LiveModelVMa"),
        (code_vm + 0x100, "_$s4Shop16DeadLegacyReportV6renderSSyF"),
        (code_vm + 0x180, "_$s4Shop16DeadLegacyReportVMa"),
    ];
    let mut strtab = vec![0u8];
    let mut nlist = Vec::new();
    for &(addr, name) in syms {
        let sx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        nlist.extend_from_slice(&sx.to_le_bytes());
        nlist.push(0x0f);
        nlist.push(1);
        nlist.extend_from_slice(&0u16.to_le_bytes());
        nlist.extend_from_slice(&addr.to_le_bytes());
    }
    let symoff: usize = 0x1500;
    let stroff: usize = symoff + nlist.len();
    let total_len = stroff + strtab.len();

    let text_cmd_sz: u32 = 72 + 3 * 80;
    let sizeofcmds: u32 = 24 + 16 + text_cmd_sz + 24;
    let mut macho = Vec::with_capacity(total_len);
    macho.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    macho.extend_from_slice(&4u32.to_le_bytes()); // ncmds = 4
    macho.extend_from_slice(&sizeofcmds.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    // 1. LC_MAIN
    macho.extend_from_slice(&LC_MAIN.to_le_bytes());
    macho.extend_from_slice(&24u32.to_le_bytes());
    macho.extend_from_slice(&(code_foff as u64).to_le_bytes());
    macho.extend_from_slice(&0u64.to_le_bytes());

    // 2. LC_FUNCTION_STARTS
    macho.extend_from_slice(&LC_FUNCTION_STARTS.to_le_bytes());
    macho.extend_from_slice(&16u32.to_le_bytes());
    macho.extend_from_slice(&(fn_starts_foff as u32).to_le_bytes());
    macho.extend_from_slice(&(fn_starts_blob.len() as u32).to_le_bytes());

    // 3. LC_SEGMENT_64 (__TEXT)
    macho.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    macho.extend_from_slice(&text_cmd_sz.to_le_bytes());
    macho.extend_from_slice(&pad16("__TEXT"));
    macho.extend_from_slice(&text_base.to_le_bytes());
    macho.extend_from_slice(&0x4000u64.to_le_bytes());
    macho.extend_from_slice(&0u64.to_le_bytes());
    macho.extend_from_slice(&(total_len as u64).to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&3u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    for (sname, vm, sz, foff, flags) in [
        ("__text", code_vm, code.len(), code_foff, 0x8000_0400u32),
        ("__swift5_reflstr", refl_vm, refl.len(), refl_foff, 0u32),
        (
            "__swift5_types",
            types_vm,
            swift5_types.len(),
            types_foff,
            0u32,
        ),
    ] {
        macho.extend_from_slice(&pad16(sname));
        macho.extend_from_slice(&pad16("__TEXT"));
        macho.extend_from_slice(&vm.to_le_bytes());
        macho.extend_from_slice(&(sz as u64).to_le_bytes());
        macho.extend_from_slice(&(foff as u32).to_le_bytes());
        macho.extend_from_slice(&2u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&flags.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
    }

    // 4. LC_SYMTAB
    macho.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    macho.extend_from_slice(&24u32.to_le_bytes());
    macho.extend_from_slice(&(symoff as u32).to_le_bytes());
    macho.extend_from_slice(&(syms.len() as u32).to_le_bytes());
    macho.extend_from_slice(&(stroff as u32).to_le_bytes());
    macho.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    macho.resize(code_foff, 0);
    macho.extend_from_slice(&code);
    macho.resize(refl_foff, 0);
    macho.extend_from_slice(&refl);
    macho.resize(types_foff, 0);
    macho.extend_from_slice(&swift5_types);
    macho.resize(fn_starts_foff, 0);
    macho.extend_from_slice(&fn_starts_blob);
    macho.resize(symoff, 0);
    macho.extend_from_slice(&nlist);
    macho.extend_from_slice(&strtab);

    let sum = analyze_macho_reachability(&macho, &HashSet::new(), &HashSet::new()).unwrap();
    assert_eq!(sum.total_functions, 6);
    // Reachable: `_main`, `_liveBoot`, `sub_100001080` (via ADRP+ADD!), `LiveModel.Ma` = 4!
    assert_eq!(sum.reachable_functions, 4);
    // Dead user function: `DeadLegacyReport.render` (128 bytes; `DeadLegacyReport.Ma` is filtered as compiler metadata accessor helper!)
    assert_eq!(
        sum.dead_function_count, 1,
        "dead_functions: {:?}",
        sum.dead_functions
    );
    assert!(sum.dead_functions[0]
        .symbol
        .contains("DeadLegacyReport.render"));
    assert_eq!(sum.dead_functions[0].bytes, 128);
    assert_eq!(sum.reclaimable_code_bytes, 128);

    // Dead Swift types: ONLY `Shop.DeadLegacyReport` (`Shop.LiveModel` is live!)
    assert_eq!(
        sum.dead_swift_types,
        vec!["Shop.DeadLegacyReport".to_string()]
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn real_swiftc_arm64_binary_reachability_finds_dead_functions_and_dead_swift_types() {
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("ReachDemo.swift");
    let bin = tmp.path().join("ReachDemo");

    let swift_code = r#"
struct LiveCartModel {
    var itemCount: Int
    @inline(never)
    func computeSubtotal() -> Int {
        return itemCount * 99
    }
}

struct UnusedLegacyCheckoutModel {
    var couponCode: String
    var legacyDiscountCents: Int
}

@inline(never)
func unreachableDeadHelper(_ n: Int) -> Int {
    var s = n
    for i in 1...12 { s = (s &* 17) &+ i }
    return s
}

@inline(never)
func liveEntryWorkflow() -> Int {
    let cart = LiveCartModel(itemCount: 3)
    return cart.computeSubtotal()
}

let total = liveEntryWorkflow()
if total == -999999 {
    print(total)
}
"#;
    std::fs::write(&src, swift_code).unwrap();

    let status = Command::new("/usr/bin/swiftc")
        .args(["-module-name", "ReachDemo", "-Onone"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("invoking swiftc");
    assert!(status.success(), "swiftc failed");

    let bytes = std::fs::read(&bin).unwrap();
    let sum = analyze_macho_reachability(&bytes, &HashSet::new(), &HashSet::new()).unwrap();

    assert!(
        sum.dead_functions
            .iter()
            .any(|f| f.symbol.contains("unreachableDeadHelper")),
        "expected unreachableDeadHelper in dead_functions, got: {:?}",
        sum.dead_functions
    );
    assert!(
            !sum.dead_functions
                .iter()
                .any(|f| f.symbol.contains("liveEntryWorkflow")
                    || f.symbol.contains("computeSubtotal")),
            "live functions must NOT be marked dead: {:?}",
            sum.dead_functions
        );
    assert!(
        sum.dead_swift_types
            .iter()
            .any(|t| t == "ReachDemo.UnusedLegacyCheckoutModel"),
        "expected ReachDemo.UnusedLegacyCheckoutModel in dead_swift_types, got: {:?}",
        sum.dead_swift_types
    );
    assert!(
        !sum.dead_swift_types
            .iter()
            .any(|t| t.contains("LiveCartModel")),
        "LiveCartModel is instantiated and must NOT be dead: {:?}",
        sum.dead_swift_types
    );
}

#[test]
fn arm64_decoder_bl_clobbers_caller_saved_but_preserves_callee_saved_x19_x28() {
    // Test `disassemble_arm64_edges` directly:
    // - ADRP X0, 0x100004000; ADRP X19, 0x100008000; BL 0x100002000;
    // - ADD X0, X0, #0x40 (MUST NOT resolve because BL clobbered caller-saved X0!)
    // - ADD X19, X19, #0x80 (MUST resolve to 0x100008080 because X19 is callee-saved!)
    let pc_base = 0x1_0000_1000u64;
    let (adrp_x0, add_x0) = arm64_adrp_add(0, pc_base, 0x1_0000_4040);
    let (adrp_x19, add_x19) = arm64_adrp_add(19, pc_base + 4, 0x1_0000_8080);
    let bl_call = arm64_bl(pc_base + 8, 0x1_0000_2000);

    let mut slice = vec![0u8; 64];
    for (idx, insn) in [adrp_x0, adrp_x19, bl_call, add_x0, add_x19]
        .into_iter()
        .enumerate()
    {
        slice[32 + idx * 4..36 + idx * 4].copy_from_slice(&insn.to_le_bytes());
    }
    let mut edges = Vec::new();
    disassemble_arm64_edges(
        &slice,
        pc_base,
        32,
        20,
        0x1_0000_0000,
        false,
        &[],
        &[],
        &HashMap::new(),
        &mut edges,
    );
    assert!(edges.contains(&0x1_0000_2000));
    assert!(
        edges.contains(&0x1_0000_8080),
        "callee-saved X19 page base must survive BL: {edges:x?}"
    );
    assert!(
        !edges.contains(&0x1_0000_4040),
        "caller-saved X0 page base must be clobbered by BL: {edges:x?}"
    );
}

#[test]
fn arm64_decoder_branches_b_bcond_cbz_tbz_distinguish_intra_vs_inter_function_edges() {
    let fn_vm = 0x1_0000_1000u64;
    let fn_len = 0x40usize; // [0x100001000 .. 0x100001040)

    // 1. Unconditional `B` backward `-0x80` (`0x100000f80`):
    let b_back: u32 = 0x1400_0000 | (((-0x80i32 / 4) as u32) & 0x03ff_ffff);
    // 2. Intra-function `B.EQ +0x10` (`pc=0x1004 -> 0x1014`, inside fn -> NOT emitted!):
    let b_eq_intra: u32 = 0x5400_0000 | (((0x10u32 / 4) & 0x7ffff) << 5);
    // 3. Inter-function `CBZ X0, +0x100` (`pc=0x1008 -> 0x1108`, outside fn -> EMITTED!):
    let cbz_out: u32 = 0xb400_0000 | (((0x100u32 / 4) & 0x7ffff) << 5);
    // 4. Intra-function `TBZ W1, #0, +0x10` (`pc=0x100c -> 0x101c`, inside fn -> NOT emitted!):
    let tbz_intra: u32 = 0x3600_0000 | (((0x10u32 / 4) & 0x3fff) << 5) | 1;
    // 5. Inter-function `TBNZ W2, #3, -0x40` (`pc=0x1010 -> 0x0fd0`, outside fn -> EMITTED!):
    let tbnz_out: u32 = 0x3700_0000 | (3 << 19) | ((((-0x40i32 / 4) as u32) & 0x3fff) << 5) | 2;

    let mut slice = vec![0u8; 32 + fn_len];
    for (idx, insn) in [b_back, b_eq_intra, cbz_out, tbz_intra, tbnz_out]
        .into_iter()
        .enumerate()
    {
        slice[32 + idx * 4..36 + idx * 4].copy_from_slice(&insn.to_le_bytes());
    }
    let mut edges = Vec::new();
    disassemble_arm64_edges(
        &slice,
        fn_vm,
        32,
        fn_len,
        0x1_0000_0000,
        false,
        &[],
        &[],
        &HashMap::new(),
        &mut edges,
    );
    assert_eq!(edges, vec![0x1_0000_0f80, 0x1_0000_1108, 0x1_0000_0fd0]);
}

#[test]
fn arm64_decoder_adr_negative_offset_add_lsl12_xzr_and_got_deref() {
    let fn_vm = 0x1_0000_2000u64;
    // 1. `ADR X3, -0x14` at `pc = 0x100002000` -> `0x100001fec`:
    let neg21: i32 = -0x14;
    let immlo = ((neg21 as u32) & 0x3) << 29;
    let immhi = (((neg21 as u32) >> 2) & 0x7ffff) << 5;
    let adr_neg: u32 = 0x1000_0000 | immlo | immhi | 3;

    // 2. `ADRP XZR, +0x1000` (`rd=31`) + `ADD X4, XZR, #0x10` (`rn=31` -> MUST NOT resolve!):
    let (adrp_xzr, _) = arm64_adrp_add(31, fn_vm + 4, 0x1_0000_3000);
    let add_from_xzr: u32 = 0x9100_0000 | (0x10 << 10) | (31 << 5) | 4;

    // 3. `ADRP X5, 0x100002000` + `ADD X5, X5, #2, LSL #12` (`sh=1` -> `0x100004000`!):
    let (adrp_x5, _) = arm64_adrp_add(5, fn_vm + 12, 0x1_0000_2000);
    let add_lsl12: u32 = 0x9140_0000 | (2 << 10) | (5 << 5) | 5;

    // 4. `ADRP X8, 0x100010000` + `LDR X8, [X8, #16]` (GOT slot `0x100010010` -> chained rebase `0x100009900`!):
    let (adrp_got, _) = arm64_adrp_add(8, fn_vm + 20, 0x1_0001_0000);
    let ldr_got: u32 = 0xf940_0000 | (2 << 10) | (8 << 5) | 8; // scaled_off = 2 * 8 = 16

    let mut slice = vec![0u8; 64];
    for (idx, insn) in [
        adr_neg,
        adrp_xzr,
        add_from_xzr,
        adrp_x5,
        add_lsl12,
        adrp_got,
        ldr_got,
    ]
    .into_iter()
    .enumerate()
    {
        slice[32 + idx * 4..36 + idx * 4].copy_from_slice(&insn.to_le_bytes());
    }
    let mut rebases = HashMap::new();
    rebases.insert(0x1_0001_0010u64, 0x1_0000_9900u64);

    let mut edges = Vec::new();
    disassemble_arm64_edges(
        &slice,
        fn_vm,
        32,
        28,
        0x1_0000_0000,
        false,
        &[],
        &[(0x1_0001_0000, 0x1_0001_0100)],
        &rebases,
        &mut edges,
    );
    assert!(edges.contains(&0x1_0000_1fec), "ADR negative: {edges:x?}");
    assert!(
        !edges.contains(&0x1_0000_3010),
        "XZR must not carry page state"
    );
    assert!(edges.contains(&0x1_0000_4000), "ADD LSL #12: {edges:x?}");
    assert!(edges.contains(&0x1_0001_0010), "GOT slot: {edges:x?}");
    assert!(
        edges.contains(&0x1_0000_9900),
        "GOT deref target: {edges:x?}"
    );
}

#[test]
fn arm64_stubs_auth_stubs_and_objc_stubs_mark_targets_and_selectors_reachable() {
    // Synthetic arm64e Mach-O with:
    // - `__TEXT,__text` at 0x100001000:
    //     _main        (0x100001000): BL stub0 (0x100002000), BL auth_stub0 (0x100002100), BL objc_stub0 (0x100002200), RET
    //     _stubTarget  (0x100001040): RET (only reachable via __stubs!)
    //     _authTarget  (0x100001080): RET (only reachable via __auth_stubs!)
    //     _deadFn      (0x1000010c0): RET (unreachable!)
    // - `__TEXT,__stubs` at 0x100002000 (reserved2 = 12): ADRP X16, 0x100003000; LDR X16, [X16, #0]; BR X16
    // - `__TEXT,__auth_stubs` at 0x100002100 (reserved2 = 16): ADRP X17, 0x100003000; ADD X17, X17, #8; LDR X16, [X17]; BRAA X16, X17
    // - `__TEXT,__objc_stubs` at 0x100002200: ADRP X1, 0x100002000; ADD X1, X1, #0x300 (__objc_methname); ADRP X16, 0x100003000; LDR X16, [X16, #0]; BR X16
    // - `__TEXT,__objc_methname` at 0x100002300: "customAction:\0"
    // - `__DATA_CONST,__auth_got` at 0x100003000: [0] -> _stubTarget (0x100001040), [1] -> _authTarget (0x100001080)
    let text_base: u64 = 0x1_0000_0000;
    let text_foff: usize = 0x1000;
    let stubs_foff: usize = 0x2000;
    let auth_stubs_foff: usize = 0x2100;
    let objc_stubs_foff: usize = 0x2200;
    let methname_foff: usize = 0x2300;
    let got_foff: usize = 0x3000;
    let symoff: usize = 0x3200;

    let text_vm = text_base + text_foff as u64;
    let stubs_vm = text_base + stubs_foff as u64;
    let auth_stubs_vm = text_base + auth_stubs_foff as u64;
    let objc_stubs_vm = text_base + objc_stubs_foff as u64;
    let methname_vm = text_base + methname_foff as u64;
    let got_vm = text_base + got_foff as u64;

    let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let ret_insn: u32 = 0xd65f_03c0;

    let mut text = vec![0u8; 0x100];
    write_u32(&mut text, 0x00, arm64_bl(text_vm, stubs_vm));
    write_u32(&mut text, 0x04, arm64_bl(text_vm + 4, auth_stubs_vm));
    write_u32(&mut text, 0x08, arm64_bl(text_vm + 8, objc_stubs_vm));
    write_u32(&mut text, 0x0c, ret_insn);
    write_u32(&mut text, 0x40, ret_insn);
    write_u32(&mut text, 0x80, ret_insn);
    write_u32(&mut text, 0xc0, ret_insn);

    // __stubs: ADRP X16, got_vm; LDR X16, [X16, #0]; BR X16
    let (adrp_s, _) = arm64_adrp_add(16, stubs_vm, got_vm);
    let ldr_x16_0: u32 = 0xf940_0000 | (16 << 5) | 16;
    let br_x16: u32 = 0xd61f_0200;
    let mut stubs = vec![0u8; 12];
    write_u32(&mut stubs, 0, adrp_s);
    write_u32(&mut stubs, 4, ldr_x16_0);
    write_u32(&mut stubs, 8, br_x16);

    // __auth_stubs: ADRP X17, got_vm; ADD X17, X17, #8; LDR X16, [X17, #0]; BRAA X16, X17
    let (adrp_a, add_a) = arm64_adrp_add(17, auth_stubs_vm, got_vm + 8);
    let ldr_x16_x17: u32 = 0xf940_0000 | (17 << 5) | 16;
    let braa_x16_x17: u32 = 0xd71f_0a11;
    let mut auth_stubs = vec![0u8; 16];
    write_u32(&mut auth_stubs, 0, adrp_a);
    write_u32(&mut auth_stubs, 4, add_a);
    write_u32(&mut auth_stubs, 8, ldr_x16_x17);
    write_u32(&mut auth_stubs, 12, braa_x16_x17);

    // __objc_stubs: ADRP X1, methname_vm; ADD X1, X1, #0x300; ADRP X16, got_vm; LDR X16, [X16]; BR X16
    let (adrp_sel, add_sel) = arm64_adrp_add(1, objc_stubs_vm, methname_vm);
    let (adrp_o, _) = arm64_adrp_add(16, objc_stubs_vm + 8, got_vm);
    let mut objc_stubs = vec![0u8; 20];
    write_u32(&mut objc_stubs, 0, adrp_sel);
    write_u32(&mut objc_stubs, 4, add_sel);
    write_u32(&mut objc_stubs, 8, adrp_o);
    write_u32(&mut objc_stubs, 12, ldr_x16_0);
    write_u32(&mut objc_stubs, 16, br_x16);

    let methname = b"customAction:\0".to_vec();

    // __auth_got: [0] = _stubTarget, [1] = _authTarget (plain VMAddrs resolved by resolve_ptr_vm)
    let mut got = vec![0u8; 16];
    got[0..8].copy_from_slice(&(text_vm + 0x40).to_le_bytes());
    got[8..16].copy_from_slice(&(text_vm + 0x80).to_le_bytes());

    let syms: &[(u64, &str)] = &[
        (text_vm, "_main"),
        (text_vm + 0x40, "_stubTarget"),
        (text_vm + 0x80, "_authTarget"),
        (text_vm + 0xc0, "_deadFn"),
    ];
    let mut strtab = vec![0u8];
    let mut nlist = Vec::new();
    for &(addr, name) in syms {
        let sx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        nlist.extend_from_slice(&sx.to_le_bytes());
        nlist.push(0x0e); // local section-defined (not external export!)
        nlist.push(1);
        nlist.extend_from_slice(&0u16.to_le_bytes());
        nlist.extend_from_slice(&addr.to_le_bytes());
    }
    let stroff = symoff + nlist.len();
    let total_len = stroff + strtab.len();

    let text_seg_sz: u32 = 72 + 5 * 80;
    let data_seg_sz: u32 = 72 + 80;
    let sizeofcmds: u32 = 24 + text_seg_sz + data_seg_sz + 24;
    let mut macho = Vec::with_capacity(total_len);
    macho.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
    macho.extend_from_slice(&2u32.to_le_bytes()); // arm64e
    macho.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    macho.extend_from_slice(&4u32.to_le_bytes()); // ncmds
    macho.extend_from_slice(&sizeofcmds.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    // 1. LC_MAIN
    macho.extend_from_slice(&LC_MAIN.to_le_bytes());
    macho.extend_from_slice(&24u32.to_le_bytes());
    macho.extend_from_slice(&(text_foff as u64).to_le_bytes());
    macho.extend_from_slice(&0u64.to_le_bytes());

    // 2. LC_SEGMENT_64 (__TEXT: 5 sections)
    macho.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    macho.extend_from_slice(&text_seg_sz.to_le_bytes());
    macho.extend_from_slice(&pad16("__TEXT"));
    macho.extend_from_slice(&text_base.to_le_bytes());
    macho.extend_from_slice(&0x3000u64.to_le_bytes());
    macho.extend_from_slice(&0u64.to_le_bytes());
    macho.extend_from_slice(&0x3000u64.to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    for (sname, vm, sz, foff, flags, res2) in [
        (
            "__text",
            text_vm,
            text.len(),
            text_foff,
            0x8000_0400u32,
            0u32,
        ),
        (
            "__stubs",
            stubs_vm,
            stubs.len(),
            stubs_foff,
            0x8000_0408u32,
            12u32,
        ),
        (
            "__auth_stubs",
            auth_stubs_vm,
            auth_stubs.len(),
            auth_stubs_foff,
            0x8000_0408u32,
            16u32,
        ),
        (
            "__objc_stubs",
            objc_stubs_vm,
            objc_stubs.len(),
            objc_stubs_foff,
            0x8000_0400u32,
            0u32,
        ),
        (
            "__objc_methname",
            methname_vm,
            methname.len(),
            methname_foff,
            0x02u32,
            0u32,
        ),
    ] {
        macho.extend_from_slice(&pad16(sname));
        macho.extend_from_slice(&pad16("__TEXT"));
        macho.extend_from_slice(&vm.to_le_bytes());
        macho.extend_from_slice(&(sz as u64).to_le_bytes());
        macho.extend_from_slice(&(foff as u32).to_le_bytes());
        macho.extend_from_slice(&2u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&flags.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&res2.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
    }

    // 3. LC_SEGMENT_64 (__DATA_CONST: 1 section __auth_got)
    macho.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    macho.extend_from_slice(&data_seg_sz.to_le_bytes());
    macho.extend_from_slice(&pad16("__DATA_CONST"));
    macho.extend_from_slice(&got_vm.to_le_bytes());
    macho.extend_from_slice(&0x1000u64.to_le_bytes());
    macho.extend_from_slice(&(got_foff as u64).to_le_bytes());
    macho.extend_from_slice(&((total_len - got_foff) as u64).to_le_bytes());
    macho.extend_from_slice(&3u32.to_le_bytes());
    macho.extend_from_slice(&3u32.to_le_bytes());
    macho.extend_from_slice(&1u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    macho.extend_from_slice(&pad16("__auth_got"));
    macho.extend_from_slice(&pad16("__DATA_CONST"));
    macho.extend_from_slice(&got_vm.to_le_bytes());
    macho.extend_from_slice(&(got.len() as u64).to_le_bytes());
    macho.extend_from_slice(&(got_foff as u32).to_le_bytes());
    macho.extend_from_slice(&3u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0x06u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    // 4. LC_SYMTAB
    macho.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    macho.extend_from_slice(&24u32.to_le_bytes());
    macho.extend_from_slice(&(symoff as u32).to_le_bytes());
    macho.extend_from_slice(&(syms.len() as u32).to_le_bytes());
    macho.extend_from_slice(&(stroff as u32).to_le_bytes());
    macho.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    macho.resize(text_foff, 0);
    macho.extend_from_slice(&text);
    macho.resize(stubs_foff, 0);
    macho.extend_from_slice(&stubs);
    macho.resize(auth_stubs_foff, 0);
    macho.extend_from_slice(&auth_stubs);
    macho.resize(objc_stubs_foff, 0);
    macho.extend_from_slice(&objc_stubs);
    macho.resize(methname_foff, 0);
    macho.extend_from_slice(&methname);
    macho.resize(got_foff, 0);
    macho.extend_from_slice(&got);
    macho.resize(symoff, 0);
    macho.extend_from_slice(&nlist);
    macho.extend_from_slice(&strtab);

    let graph = extract_macho_reachability_graph(&macho).expect("graph must extract");
    assert!(
        graph.local_referenced_sels.contains("customAction:"),
        "__objc_stubs ADRP+ADD must recover direct __objc_methname selector: {:?}",
        graph.local_referenced_sels
    );
    let sum = evaluate_reachability_graph(&graph, &HashSet::new(), &HashSet::new(), false);
    assert_eq!(sum.total_functions, 4);
    assert_eq!(
        sum.reachable_functions, 3,
        "expected _main, _stubTarget, _authTarget reachable; dead={:?}",
        sum.dead_functions
    );
    assert_eq!(sum.dead_function_count, 1);
    assert_eq!(sum.dead_functions[0].symbol, "deadFn");
}

#[test]
fn chained_fixups_formats_1_2_6_7_12_resolve_rebases_and_ignore_binds() {
    // Build a synthetic slice with 5 segments in `segs_in_cmd_order`, one for each pointer format `1, 2, 6, 7, 12`!
    let text_vmaddr = 0x1_0000_0000u64;
    let mut slice = vec![0u8; 0x2000];

    // 5 64-byte mini segments at file offsets `0x100, 0x200, 0x300, 0x400, 0x500`:
    let segs: Vec<SegRange> = (0..5)
        .map(|i| SegRange {
            vmaddr: 0x1_0010_0000 + (i as u64) * 0x1000,
            vmsize: 0x100,
            fileoff: 0x100 + (i as u64) * 0x100,
            filesize: 0x100,
        })
        .collect();

    // Format 1 (ARM64E, stride=8): slot +0 = non-auth rebase (0x1_0000_2100, next=2 -> +16), slot +16 = auth rebase (off=0x2200, next=2 -> +32), slot +32 = bind (bit 62=1, next=0)
    let f1_0: u64 = 0x1_0000_2100 | (2u64 << 51);
    let f1_1: u64 = (1u64 << 63) | (2u64 << 51) | 0x2200;
    let f1_2: u64 = (1u64 << 62) | 0x99;
    slice[0x100..0x108].copy_from_slice(&f1_0.to_le_bytes());
    slice[0x110..0x118].copy_from_slice(&f1_1.to_le_bytes());
    slice[0x120..0x128].copy_from_slice(&f1_2.to_le_bytes());

    // Format 2 (PTR_64, stride=4): slot +0 = rebase (`target = 0x1_0000_3100`, `high8 = 0x00`, `next = 2 -> +8`), slot +8 = bind (`bit 63 = 1`)
    let f2_0: u64 = 0x1_0000_3100 | (2u64 << 51);
    let f2_1: u64 = (1u64 << 63) | 7;
    slice[0x200..0x208].copy_from_slice(&f2_0.to_le_bytes());
    slice[0x208..0x210].copy_from_slice(&f2_1.to_le_bytes());

    // Format 6 (PTR_64_OFFSET, stride=4): slot +0 = offset `0x4100` (`next = 0`)
    let f6_0: u64 = 0x4100;
    slice[0x300..0x308].copy_from_slice(&f6_0.to_le_bytes());

    // Format 7 (ARM64E_USERLAND, stride=8): slot +0 = non-auth offset `0x5100` (`next = 0`)
    let f7_0: u64 = 0x5100;
    slice[0x400..0x408].copy_from_slice(&f7_0.to_le_bytes());

    // Format 12 (ARM64E_USERLAND24, stride=8): slot +0 = auth offset `0x6100` (`next = 0`)
    let f12_0: u64 = (1u64 << 63) | 0x6100;
    slice[0x500..0x508].copy_from_slice(&f12_0.to_le_bytes());

    // Build `dyld_chained_fixups_header` (28B) + `dyld_chained_starts_in_image` at `0x800`:
    let mut fix = vec![0u8; 28];
    fix[4..8].copy_from_slice(&28u32.to_le_bytes()); // starts_offset = 28

    let mut starts = Vec::new();
    starts.extend_from_slice(&5u32.to_le_bytes()); // seg_count = 5
    let table_hdr_len = 4 + 5 * 4; // 24 bytes
    let seg_info_len = 26usize; // 22B header + 2 pages * 2B (page 0 = 0x0000, page 1 = 0xffff empty)
    for i in 0..5 {
        starts.extend_from_slice(&((table_hdr_len + i * seg_info_len) as u32).to_le_bytes());
    }
    for fmt in [1u16, 2u16, 6u16, 7u16, 12u16] {
        let mut si = vec![0u8; seg_info_len];
        si[0..4].copy_from_slice(&(seg_info_len as u32).to_le_bytes());
        si[4..6].copy_from_slice(&0x4000u16.to_le_bytes()); // 16KB page_size
        si[6..8].copy_from_slice(&fmt.to_le_bytes());
        si[20..22].copy_from_slice(&2u16.to_le_bytes()); // page_count = 2
        si[22..24].copy_from_slice(&0u16.to_le_bytes()); // page 0 starts at +0
        si[24..26].copy_from_slice(&0xffffu16.to_le_bytes()); // page 1 has no fixups
        starts.extend_from_slice(&si);
    }
    fix.extend_from_slice(&starts);
    let fix_off = 0x800usize;
    slice[fix_off..fix_off + fix.len()].copy_from_slice(&fix);

    let map = parse_chained_fixup_rebases(&slice, fix_off, fix.len(), text_vmaddr, &segs);
    assert_eq!(map.get(&0x1_0010_0000), Some(&0x1_0000_2100));
    assert_eq!(map.get(&0x1_0010_0010), Some(&0x1_0000_2200));
    assert!(!map.contains_key(&0x1_0010_0020)); // bind ignored!
    assert_eq!(map.get(&0x1_0010_1000), Some(&0x1_0000_3100));
    assert!(!map.contains_key(&0x1_0010_1008)); // bind ignored!
    assert_eq!(map.get(&0x1_0010_2000), Some(&0x1_0000_4100));
    assert_eq!(map.get(&0x1_0010_3000), Some(&0x1_0000_5100));
    assert_eq!(map.get(&0x1_0010_4000), Some(&0x1_0000_6100));
}

#[test]
fn swift5_relative_direct_and_indirectable_pointers_resolve_cleanly() {
    let mut slice = vec![0u8; 256];
    let segs = [SegRange {
        vmaddr: 0x1_0000_0000,
        vmsize: 0x1000,
        fileoff: 0,
        filesize: 256,
    }];

    // Direct relative offset at `0x40` (`vm = 0x1_0000_0040`): `+0x60` -> `0x1_0000_00a0`
    slice[0x40..0x44].copy_from_slice(&0x60i32.to_le_bytes());
    assert_eq!(
        resolve_swift_rel_direct(&slice, 0x1_0000_0040, 0x40),
        Some(0x1_0000_00a0)
    );
    // Zero relative offset -> None
    assert_eq!(resolve_swift_rel_direct(&slice, 0x1_0000_0044, 0x44), None);

    // Indirectable relative pointer with low bit = 1 (`rel = 0x41` at `0x40` -> indirect slot at `0x80`!):
    slice[0x48..0x4c].copy_from_slice(&0x39i32.to_le_bytes()); // 0x48 + 0x39 = 0x81 -> slot 0x80!
    slice[0x80..0x88].copy_from_slice(&0x1_0000_00c0u64.to_le_bytes());
    assert_eq!(
        resolve_swift_rel_indirectable(
            &slice,
            0x1_0000_0048,
            0x48,
            0x1_0000_0000,
            false,
            &segs,
            &HashMap::new()
        ),
        Some(0x1_0000_00c0)
    );
}

#[test]
fn uleb128_function_starts_decoder_strips_thumb_bit_and_handles_zero_deltas() {
    let mut blob = Vec::new();
    encode_uleb128(0x1001, &mut blob); // Thumb bit 0 set -> masked to 0x1000!
    blob.push(0); // zero delta skipped cleanly!
    encode_uleb128(0x40, &mut blob);
    blob.push(0x80); // truncated trailing continuation byte -> terminates without panic!

    let starts = decode_function_starts(&blob, 0, blob.len(), 0x1_0000_0000);
    assert_eq!(starts, vec![0x1_0000_1000, 0x1_0000_1040]);
}

use proptest::prelude::*;
proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_uleb128_function_starts_roundtrip(
        deltas in proptest::collection::vec(1u32..4096u32, 1..24)
    ) {
        let mut blob = Vec::new();
        let mut expected = Vec::with_capacity(deltas.len());
        let mut running = 0u64;
        for d in deltas {
            let aligned = (d as u64) * 4;
            encode_uleb128(aligned, &mut blob);
            running += aligned;
            expected.push(0x1_0000_0000u64 + running);
        }
        let got = decode_function_starts(&blob, 0, blob.len(), 0x1_0000_0000);
        prop_assert_eq!(got, expected);
    }

    #[test]
    fn prop_arm64_disassembler_never_panics_on_arbitrary_instruction_streams(
        raw_code in proptest::collection::vec(any::<u8>(), 0..256)
    ) {
        let mut edges = Vec::new();
        disassemble_arm64_edges(
            &raw_code,
            0x1_0000_4000,
            0,
            raw_code.len(),
            0x1_0000_0000,
            true,
            &[],
            &[(0x1_0001_0000, 0x1_0001_1000)],
            &HashMap::new(),
            &mut edges,
        );
    }
}

/// Real-toolchain fixtures for the Swift-metadata / `dlsym` reachability regressions, compiled
/// once per test binary (macOS: `swiftc` with the SwiftUI SDK, `clang`).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
mod apple_toolchain_reachability {
    use super::*;
    use std::process::Command;
    use std::sync::OnceLock;

    pub(super) struct Bins {
        _dir: tempfile::TempDir,
        pub swiftui_app: Vec<u8>,
        pub dlsym_tool: Vec<u8>,
    }

    const SWIFTUI_APP: &str = r#"
import SwiftUI

@main
struct MiniApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct ContentView: View {
    @State private var count = 0
    var body: some View {
        VStack {
            Text("Count: \(count)")
            Button("Increment") { count += 1 }
        }
        .padding()
    }
}
"#;

    const DLSYM_TOOL: &str = r#"
#include <dlfcn.h>
__attribute__((visibility("default"), noinline)) int plugin_entry(int x) { return x * 7 + 3; }
__attribute__((used, noinline)) static int truly_unreferenced_helper(int x) { return x * 31 + 17; }
int main(int argc, char **argv) {
    (void)argv;
    int (*fp)(int) = (int (*)(int))dlsym(RTLD_DEFAULT, "plugin_entry");
    return fp ? fp(argc) : 1;
}
"#;

    pub(super) fn bins() -> &'static Bins {
        static B: OnceLock<Bins> = OnceLock::new();
        B.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let swift_src = dir.path().join("App.swift");
            let swift_bin = dir.path().join("MiniApp");
            std::fs::write(&swift_src, SWIFTUI_APP).unwrap();
            let st = Command::new("/usr/bin/xcrun")
                .args([
                    "swiftc",
                    "-O",
                    "-parse-as-library",
                    "-target",
                    "arm64-apple-macos14.0",
                ])
                .arg(&swift_src)
                .arg("-o")
                .arg(&swift_bin)
                .status()
                .expect("invoking swiftc");
            assert!(st.success(), "swiftc failed");

            let c_src = dir.path().join("tool.c");
            let c_bin = dir.path().join("tool");
            std::fs::write(&c_src, DLSYM_TOOL).unwrap();
            let st = Command::new("/usr/bin/xcrun")
                .args(["clang", "-O1", "-arch", "arm64"])
                .arg(&c_src)
                .arg("-o")
                .arg(&c_bin)
                .status()
                .expect("invoking clang");
            assert!(st.success(), "clang failed");
            Bins {
                swiftui_app: std::fs::read(&swift_bin).unwrap(),
                dlsym_tool: std::fs::read(&c_bin).unwrap(),
                _dir: dir,
            }
        })
    }

    #[test]
    fn swiftui_root_view_body_closure_and_value_witnesses_are_reachable() {
        let sum = analyze_macho_reachability(&bins().swiftui_app, &HashSet::new(), &HashSet::new())
            .unwrap();
        let offenders: Vec<&DeadFunctionEntry> = sum
            .dead_functions
            .iter()
            .filter(|f| {
                f.symbol.contains("ContentView.body")
                    || f.symbol.contains("MiniApp.body")
                    || f.symbol.contains("value witness for MiniApp.ContentView")
                    || f.symbol.contains("associated type witness table accessor")
            })
            .collect();
        assert!(
            offenders.is_empty(),
            "reachable through protocol conformances / type metadata: {offenders:?}"
        );
        assert!(
            sum.dead_swift_types.is_empty(),
            "{:?}",
            sum.dead_swift_types
        );
        // Static analysis is never proof: no candidate may claim more than `medium`.
        for f in &sum.dead_functions {
            assert!(
                f.confidence == "medium" || f.confidence == "low",
                "unexpected confidence {:?}",
                f
            );
            assert!(!f.reason.is_empty());
        }
    }

    #[test]
    fn dlsym_exported_function_is_a_root_but_unreferenced_static_helper_is_a_candidate() {
        let sum = analyze_macho_reachability(&bins().dlsym_tool, &HashSet::new(), &HashSet::new())
            .unwrap();
        assert!(
            !sum.dead_functions
                .iter()
                .any(|f| f.symbol.contains("plugin_entry")),
            "dlsym-visible export reported unreachable: {:?}",
            sum.dead_functions
        );
        let helper = sum
            .dead_functions
            .iter()
            .find(|f| f.symbol.contains("truly_unreferenced_helper"))
            .unwrap_or_else(|| panic!("helper not reported: {:?}", sum.dead_functions));
        assert_eq!(helper.confidence, "medium");
    }
}

#[test]
fn dsym_names_replace_unnamed_function_placeholders() {
    let func = |start_vm: u64, name: Option<&str>| FuncInterval {
        start_vm,
        end_vm: start_vm + 0x40,
        raw_name: name.map_or_else(|| format!("sub_{start_vm:x}"), String::from),
        display_name: name.map_or_else(|| format!("sub_{start_vm:x}"), String::from),
        has_symtab_name: name.is_some(),
        is_external_export: false,
    };
    let mut graph = MachoReachabilityGraph {
        is_arm64: true,
        is_dylib_or_bundle: false,
        funcs: vec![
            func(0x1_0000_1000, Some("_main")),
            func(0x1_0000_1040, None),
            func(0x1_0000_1080, None),
        ],
        fn_edges: vec![Vec::new(); 3],
        data_blocks: Vec::new(),
        swift_types: Vec::new(),
        swift_type_idx_by_desc: HashMap::new(),
        swift_type_idx_by_access_fn: HashMap::new(),
        unconditional_root_addrs: Vec::new(),
        exported_trie_addrs: Vec::new(),
        conditional_objc_method_imps: Vec::new(),
        local_referenced_sels: HashSet::new(),
    };
    assert_eq!(
        classify_unreferenced_candidate(&graph.funcs[1]).1,
        "unnamed code (no symbol): may be a jump-table or thunk target"
    );
    let named = graph.name_unnamed_functions(|addr| {
        (addr == 0x1_0000_1040).then(|| "Shop.Report.render() -> Swift.String".to_string())
    });
    assert_eq!(named, 1);
    assert_eq!(
        graph.funcs[1].display_name,
        "Shop.Report.render() -> Swift.String"
    );
    assert!(graph.funcs[1].has_symtab_name);
    assert_ne!(
        classify_unreferenced_candidate(&graph.funcs[1]).1,
        "unnamed code (no symbol): may be a jump-table or thunk target"
    );
    // No dSYM entry: the placeholder and its reason stay.
    assert_eq!(graph.funcs[2].display_name, "sub_100001080");
    assert!(!graph.funcs[2].has_symtab_name);
    assert_eq!(graph.funcs[0].display_name, "_main");
}
