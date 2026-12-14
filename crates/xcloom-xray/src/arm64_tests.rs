use super::*;

fn enc_adrp(rd: u32, pc: u64, target_page: u64) -> u32 {
    let diff = ((target_page & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
    let immlo = ((diff as u32) & 0x3) << 29;
    let immhi = (((diff as u32) >> 2) & 0x7ffff) << 5;
    0x9000_0000 | immlo | immhi | (rd & 0x1f)
}

fn enc_add_imm(rd: u32, rn: u32, imm12: u32, shift12: bool) -> u32 {
    let sh = if shift12 { 1u32 << 22 } else { 0 };
    0x9100_0000 | sh | ((imm12 & 0xfff) << 10) | ((rn & 0x1f) << 5) | (rd & 0x1f)
}

fn enc_ldr_x_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
    0xf940_0000 | (((byte_off / 8) & 0xfff) << 10) | ((rn & 0x1f) << 5) | (rt & 0x1f)
}

fn enc_ldrsw_uoff(rt: u32, rn: u32, byte_off: u32) -> u32 {
    0xb980_0000 | (((byte_off / 4) & 0xfff) << 10) | ((rn & 0x1f) << 5) | (rt & 0x1f)
}

fn enc_prfm_uoff(prfop: u32, rn: u32, byte_off: u32) -> u32 {
    0xf980_0000 | (((byte_off / 8) & 0xfff) << 10) | ((rn & 0x1f) << 5) | (prfop & 0x1f)
}

fn enc_ldr_x_lit(rt: u32, pc: u64, target: u64) -> u32 {
    let diff_words = ((target as i64 - pc as i64) / 4) as i32;
    0x5800_0000 | (((diff_words as u32) & 0x7ffff) << 5) | (rt & 0x1f)
}

fn to_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn yaxpeax_decodes_all_direct_branch_and_call_classes() {
    let base = 0x1_0000_4000u64;
    // B +0x100, BL -0x40, B.NE +0x20, CBZ X1 +0x30, CBNZ W2 -0x20, TBZ X3 #35 +0x40, TBNZ W4 #5 -0x30
    let b_fwd = 0x1400_0000 | ((0x100u32 / 4) & 0x03ff_ffff);
    let bl_back = 0x9400_0000 | (((-0x40i32 / 4) as u32) & 0x03ff_ffff);
    let b_ne = 0x5400_0001 | (((0x20u32 / 4) & 0x7ffff) << 5);
    let cbz_x1 = 0xb400_0001 | (((0x30u32 / 4) & 0x7ffff) << 5);
    let cbnz_w2 = 0x3500_0002 | ((((-0x20i32 / 4) as u32) & 0x7ffff) << 5);
    let tbz_x3 = 0xb600_0003 | ((3u32) << 19) | (((0x40u32 / 4) & 0x3fff) << 5);
    let tbnz_w4 = 0x3700_0004 | ((5u32) << 19) | ((((-0x30i32 / 4) as u32) & 0x3fff) << 5);

    let bytes = to_bytes(&[b_fwd, bl_back, b_ne, cbz_x1, cbnz_w2, tbz_x3, tbnz_w4]);
    let decoded = decode_arm64_stream_targets(&bytes, base);
    let pairs: Vec<(u64, u64, Arm64TargetKind)> =
        decoded.iter().map(|d| (d.pc, d.target, d.kind)).collect();
    assert_eq!(
        pairs,
        vec![
            (base, base + 0x100, Arm64TargetKind::DirectBranch),
            (base + 4, base + 4 - 0x40, Arm64TargetKind::DirectCall),
            (base + 8, base + 8 + 0x20, Arm64TargetKind::DirectBranch),
            (base + 12, base + 12 + 0x30, Arm64TargetKind::DirectBranch),
            (base + 16, base + 16 - 0x20, Arm64TargetKind::DirectBranch),
            (base + 20, base + 20 + 0x40, Arm64TargetKind::DirectBranch),
            (base + 24, base + 24 - 0x30, Arm64TargetKind::DirectBranch),
        ]
    );
}

fn enc_adr(rd: u32, imm: i32) -> u32 {
    let u = imm as u32;
    0x1000_0000 | ((u & 0x3) << 29) | (((u >> 2) & 0x7ffff) << 5) | (rd & 0x1f)
}

#[test]
fn yaxpeax_decodes_adr_adrp_add_ldr_ldrsw_prfm_and_literal_ldr() {
    let base = 0x1_0000_2000u64;
    // ADR X2, +0x18 -> 0x100002018
    let adr_x2 = enc_adr(2, 0x18);
    // ADRP X10, 0x100010000
    let adrp_x10 = enc_adrp(10, base + 4, 0x1_0001_0000);
    // ADD X11, X10, #0x48 -> 0x100010048
    let add_x11 = enc_add_imm(11, 10, 0x48, false);
    // LDR X12, [X10, #0x80] -> 0x100010080
    let ldr_x12 = enc_ldr_x_uoff(12, 10, 0x80);
    // LDRSW X13, [X10, #0x24] -> 0x100010024
    let ldrsw_x13 = enc_ldrsw_uoff(13, 10, 0x24);
    // PRFM PLDL1KEEP, [X10, #0x100] -> 0x100010100
    let prfm_x10 = enc_prfm_uoff(0, 10, 0x100);
    // LDR X14, [PC + 0x200] -> base + 24 + 0x200
    let ldr_lit = enc_ldr_x_lit(14, base + 24, base + 24 + 0x200);

    let bytes = to_bytes(&[
        adr_x2, adrp_x10, add_x11, ldr_x12, ldrsw_x13, prfm_x10, ldr_lit,
    ]);
    let decoded = decode_arm64_stream_targets(&bytes, base);
    let targets: Vec<(u64, Arm64TargetKind)> = decoded.iter().map(|d| (d.target, d.kind)).collect();
    assert!(targets.contains(&(0x1_0000_2018, Arm64TargetKind::PcRelAddress)));
    assert!(targets.contains(&(0x1_0001_0000, Arm64TargetKind::AdrpPage)));
    assert!(targets.contains(&(0x1_0001_0048, Arm64TargetKind::PcRelAddress)));
    assert!(targets.contains(&(0x1_0001_0080, Arm64TargetKind::PcRelLoad)));
    assert!(targets.contains(&(0x1_0001_0024, Arm64TargetKind::PcRelLoad)));
    assert!(targets.contains(&(0x1_0001_0100, Arm64TargetKind::PcRelLoad)));
    assert!(targets.contains(&(base + 24 + 0x200, Arm64TargetKind::PcRelLoad)));
}

#[test]
fn yaxpeax_decodes_all_indirect_and_pointer_authenticated_branches_and_stubs() {
    let base = 0x1_0000_8000u64;
    // 1. Classic __stubs: ADRP X16, 0x100014000; LDR X16, [X16, #0x10]; BR X16
    // 2. arm64e __auth_stubs: ADRP X17, 0x100018000; ADD X17, X17, #0x20; LDR X16, [X17]; BRAA X16, X17
    // 3. Direct PAC branches/calls: BRAB, BRAAZ, BRABZ, BLR, BLRAA, BLRAB, BLRAAZ, BLRABZ
    let stub1 = to_bytes(&[
        enc_adrp(16, base, 0x1_0001_4000),
        enc_ldr_x_uoff(16, 16, 0x10),
        0xd61f_0200, // BR X16
    ]);
    let mut edges1 = Vec::new();
    collect_arm64_reachability_edges(
        &stub1,
        base,
        |slot| {
            if slot == 0x1_0001_4010 {
                (false, Some(0x1_0000_5500))
            } else {
                (false, None)
            }
        },
        &mut edges1,
    );
    // Even with `emit_immediately = false`, BR X16 emits the loaded pointer target!
    assert!(edges1.contains(&0x1_0001_4010));
    assert!(
        edges1.contains(&0x1_0000_5500),
        "BR X16 must emit loaded pointer target: {edges1:x?}"
    );

    let stub2 = to_bytes(&[
        enc_adrp(17, base, 0x1_0001_8000),
        enc_add_imm(17, 17, 0x20, false),
        enc_ldr_x_uoff(16, 17, 0),
        0xd71f_0a11, // BRAA X16, X17
    ]);
    let mut edges2 = Vec::new();
    collect_arm64_reachability_edges(
        &stub2,
        base,
        |slot| {
            if slot == 0x1_0001_8020 {
                (false, Some(0x1_0000_6600))
            } else {
                (false, None)
            }
        },
        &mut edges2,
    );
    assert!(edges2.contains(&0x1_0001_8020));
    assert!(
        edges2.contains(&0x1_0000_6600),
        "BRAA X16, X17 must emit loaded pointer target: {edges2:x?}"
    );

    // Verify every PAC branch variant decodes and emits its tracked register target:
    let pac_insns: &[(u32, Arm64TargetKind)] = &[
        (0xd61f_0200, Arm64TargetKind::IndirectBranch), // BR X16
        (0xd63f_0200, Arm64TargetKind::IndirectCall),   // BLR X16
        (0xd71f_0a11, Arm64TargetKind::IndirectBranch), // BRAA X16, X17
        (0xd71f_0e11, Arm64TargetKind::IndirectBranch), // BRAB X16, X17
        (0xd61f_0a1f, Arm64TargetKind::IndirectBranch), // BRAAZ X16
        (0xd61f_0e1f, Arm64TargetKind::IndirectBranch), // BRABZ X16
        (0xd73f_0a11, Arm64TargetKind::IndirectCall),   // BLRAA X16, X17
        (0xd73f_0e11, Arm64TargetKind::IndirectCall),   // BLRAB X16, X17
        (0xd63f_0a1f, Arm64TargetKind::IndirectCall),   // BLRAAZ X16
        (0xd63f_0e1f, Arm64TargetKind::IndirectCall),   // BLRABZ X16
    ];
    for &(branch_insn, expected_kind) in pac_insns {
        let seq = to_bytes(&[
            enc_adrp(16, base, 0x1_0002_0000),
            enc_add_imm(16, 16, 0x44, false),
            branch_insn,
        ]);
        let decoded = decode_arm64_stream_targets(&seq, base);
        assert!(
            decoded
                .iter()
                .any(|t| t.pc == base + 8 && t.target == 0x1_0002_0044 && t.kind == expected_kind),
            "branch 0x{branch_insn:08x} failed to emit {expected_kind:?}: {decoded:?}"
        );
    }
}

#[test]
fn yaxpeax_invalidates_overwritten_registers_between_adrp_and_add() {
    let base = 0x1_0000_3000u64;
    // ADRP X0, 0x100010000; MOVZ X0, #1; ADD X0, X0, #0x40 -> MUST NOT emit 0x100010040!
    let seq = to_bytes(&[
        enc_adrp(0, base, 0x1_0001_0000),
        0xd280_0020, // MOVZ X0, #1
        enc_add_imm(0, 0, 0x40, false),
    ]);
    let mut edges = Vec::new();
    collect_arm64_reachability_edges(&seq, base, |_| (false, None), &mut edges);
    assert!(
        !edges.contains(&0x1_0001_0040),
        "MOVZ X0 must invalidate stale ADRP page: {edges:x?}"
    );
}

#[test]
fn split_arm64_stub_entries_handles_reserved2_symtab_and_terminator_fallback() {
    let base = 0x1_0000_8000u64;
    let two_stubs = to_bytes(&[
        enc_adrp(16, base, 0x1_0001_0000),
        enc_ldr_x_uoff(16, 16, 0),
        0xd61f_0200, // BR X16
        0xd420_0020, // BRK #1 padding
        enc_adrp(16, base + 16, 0x1_0001_0000),
        enc_ldr_x_uoff(16, 16, 8),
        0xd61f_0200, // BR X16
        0xd420_0020, // BRK #1 padding
    ]);
    // 1. Explicit reserved2 = 16
    assert_eq!(
        split_arm64_stub_entries(&two_stubs, base, 16, &[]),
        vec![(base, 16), (base + 16, 16)]
    );
    // 2. Symbol starts
    assert_eq!(
        split_arm64_stub_entries(&two_stubs, base, 0, &[base, base + 16]),
        vec![(base, 16), (base + 16, 16)]
    );
    // 3. Stripped terminator-based fallback
    assert_eq!(
        split_arm64_stub_entries(&two_stubs, base, 0, &[]),
        vec![(base, 12), (base + 16, 12)]
    );
    // 4. Hostile vmaddr near u64::MAX must never overflow or wrap.
    let near_max = u64::MAX - 4;
    let clamped_reserved = split_arm64_stub_entries(&two_stubs, near_max, 16, &[]);
    assert_eq!(clamped_reserved, vec![(near_max, 16)]);
    let clamped_fallback = split_arm64_stub_entries(&two_stubs, near_max, 0, &[]);
    assert_eq!(clamped_fallback, vec![(near_max, 12)]);
}
