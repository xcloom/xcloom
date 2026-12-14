//! ARM64 (AArch64) instruction decoding built on `yaxpeax-arm`.
//!
//! Used by Mach-O reachability analysis (`reachability.rs`, including `__stubs`,
//! `__auth_stubs`, and `__objc_stubs` trampolines) and Swift small-string literal
//! recovery (`dead_strip.rs`).

use std::collections::HashSet;
use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Instruction, Opcode, Operand, ShiftStyle, SizeCode};

/// Classification of a decoded ARM64 control-flow or address-materialization target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm64TargetKind {
    /// `B`, `B.<cond>`, `BC.<cond>`, `CBZ`, `CBNZ`, `TBZ`, `TBNZ`.
    DirectBranch,
    /// `BL`.
    DirectCall,
    /// `ADRP` page base (used for `otool -tV` verification; not a standalone symbol edge).
    AdrpPage,
    /// `ADR`, or `ADRP` + `ADD` immediate resolved address.
    PcRelAddress,
    /// `LDR`/`LDRSW`/`LDUR`/`LDURSW`/`LDRAA`/`LDRAB`/`PRFM`/`PRFUM` PC-relative or
    /// `ADRP`-anchored address.
    PcRelLoad,
    /// `BR`, `BRAA`, `BRAB`, `BRAAZ`, `BRABZ` with a tracked target register.
    IndirectBranch,
    /// `BLR`, `BLRAA`, `BLRAB`, `BLRAAZ`, `BLRABZ` with a tracked target register.
    IndirectCall,
    /// Target pointer dereferenced from a GOT / `__auth_got` / `__la_symbol_ptr` / stub slot.
    GotDeref,
}

/// A single decoded target observed while scanning an ARM64 instruction stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm64DecodedTarget {
    pub pc: u64,
    pub target: u64,
    pub kind: Arm64TargetKind,
    pub is_intra_function: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegVal {
    /// Address materialized by `ADRP`, `ADR`, or `ADD` from a tracked address.
    Address(u64),
    /// Pointer target dereferenced from memory by a 64-bit `LDR`/`LDUR`/`LDRAA`/`LDRAB`.
    LoadedPtr(u64),
}

/// Decode one little-endian 32-bit AArch64 instruction word via `yaxpeax-arm`.
#[inline]
pub fn decode_arm64_word(word: [u8; 4]) -> Option<Instruction> {
    let decoder = InstDecoder::default();
    let mut reader = U8Reader::new(&word);
    let inst = decoder.decode(&mut reader).ok()?;
    if inst.opcode == Opcode::Invalid {
        None
    } else {
        Some(inst)
    }
}

/// Extract a general-purpose register index `0..31` (excluding `XZR`/`WZR`/`SP`/`WSP`).
#[inline]
fn extract_gp_reg(op: Operand) -> Option<usize> {
    match op {
        Operand::Register(_, r) | Operand::RegisterOrSP(_, r) if r < 31 => Some(r as usize),
        _ => None,
    }
}

/// Extract a 64-bit general-purpose register index `0..31` (excluding `XZR`/`SP`).
#[inline]
fn extract_x_reg(op: Operand) -> Option<usize> {
    match op {
        Operand::Register(SizeCode::X, r) | Operand::RegisterOrSP(SizeCode::X, r) if r < 31 => {
            Some(r as usize)
        }
        _ => None,
    }
}

#[inline]
fn clobber_caller_saved<T>(regs: &mut [Option<T>; 31]) {
    for r in &mut regs[0..=18] {
        *r = None;
    }
    regs[30] = None;
}

/// Invoke `on_write(reg_idx)` for every GP register `0..31` written by `inst`
/// (excluding instructions handled explicitly by the caller).
fn visit_written_gp_regs(inst: &Instruction, mut on_write: impl FnMut(usize)) {
    // Writeback base registers (`[Xn, #off]!`, `[Xn], #off`, `[Xn], Xm`) always update `Xn`.
    for op in &inst.operands {
        match *op {
            Operand::RegPreIndex(rn, _, true)
            | Operand::RegPostIndex(rn, _)
            | Operand::RegPostIndexReg(rn, _)
                if rn < 31 =>
            {
                on_write(rn as usize);
            }
            _ => {}
        }
    }

    match inst.opcode {
        // Pure control-flow, hints, barriers, comparisons, prefetches, and stores never write operands[0] as a GP dest.
        Opcode::B
        | Opcode::BL
        | Opcode::Bcc(_)
        | Opcode::BCcc(_)
        | Opcode::CBZ
        | Opcode::CBNZ
        | Opcode::TBZ
        | Opcode::TBNZ
        | Opcode::BR
        | Opcode::BLR
        | Opcode::BRAA
        | Opcode::BRAB
        | Opcode::BRAAZ
        | Opcode::BRABZ
        | Opcode::BLRAA
        | Opcode::BLRAB
        | Opcode::BLRAAZ
        | Opcode::BLRABZ
        | Opcode::RET
        | Opcode::RETAA
        | Opcode::RETAB
        | Opcode::RETAASPPC
        | Opcode::RETABSPPC
        | Opcode::RETAASPPCR
        | Opcode::RETABSPPCR
        | Opcode::ERET
        | Opcode::ERETAA
        | Opcode::ERETAB
        | Opcode::DRPS
        | Opcode::SVC
        | Opcode::HVC
        | Opcode::SMC
        | Opcode::BRK
        | Opcode::HLT
        | Opcode::UDF
        | Opcode::DCPS1
        | Opcode::DCPS2
        | Opcode::DCPS3
        | Opcode::HINT
        | Opcode::ISB
        | Opcode::DSB(_)
        | Opcode::DMB(_)
        | Opcode::SB
        | Opcode::SSBB
        | Opcode::PSSBB
        | Opcode::CLREX
        | Opcode::PRFM
        | Opcode::PRFUM
        | Opcode::MSR
        | Opcode::SYS(_)
        | Opcode::CCMP
        | Opcode::CCMN
        | Opcode::FCMP
        | Opcode::FCMPE
        | Opcode::FCCMP
        | Opcode::FCCMPE
        | Opcode::SETF8
        | Opcode::SETF16
        | Opcode::RMIF
        | Opcode::STR
        | Opcode::STRB
        | Opcode::STRH
        | Opcode::STRW
        | Opcode::STP
        | Opcode::STNP
        | Opcode::STUR
        | Opcode::STURB
        | Opcode::STURH
        | Opcode::STTR
        | Opcode::STTRB
        | Opcode::STTRH
        | Opcode::STLR
        | Opcode::STLRB
        | Opcode::STLRH
        | Opcode::STLLR
        | Opcode::STLLRB
        | Opcode::STLLRH
        | Opcode::STLUR
        | Opcode::STLURB
        | Opcode::STLURH
        | Opcode::STG
        | Opcode::STZG
        | Opcode::ST2G
        | Opcode::STZ2G
        | Opcode::STGM
        | Opcode::STZGM
        | Opcode::ST1
        | Opcode::ST2
        | Opcode::ST3
        | Opcode::ST4
        | Opcode::PACM
        | Opcode::PACIASP
        | Opcode::PACIAZ
        | Opcode::PACIA1716
        | Opcode::PACIA171615
        | Opcode::PACIASPPC
        | Opcode::PACNBIASPPC
        | Opcode::PACIBSP
        | Opcode::PACIBZ
        | Opcode::PACIB1716
        | Opcode::PACIB171615
        | Opcode::PACIBSPPC
        | Opcode::PACNBIBSPPC
        | Opcode::AUTIASP
        | Opcode::AUTIAZ
        | Opcode::AUTIA1716
        | Opcode::AUTIA171615
        | Opcode::AUTIASPPC
        | Opcode::AUTIASPPCR
        | Opcode::AUTIBSP
        | Opcode::AUTIBZ
        | Opcode::AUTIB1716
        | Opcode::AUTIB171615
        | Opcode::AUTIBSPPC
        | Opcode::AUTIBSPPCR
        | Opcode::XPACLRI => {}

        // Pair loads write both operands[0] and operands[1].
        Opcode::LDP | Opcode::LDPSW | Opcode::LDNP | Opcode::LDXP | Opcode::LDAXP => {
            if let Some(r0) = extract_gp_reg(inst.operands[0]) {
                on_write(r0);
            }
            if let Some(r1) = extract_gp_reg(inst.operands[1]) {
                on_write(r1);
            }
        }

        // Atomic RMW ops write operands[1] (Rt); CAS/CASP write operands[0] (and pair).
        Opcode::SWP(_)
        | Opcode::SWPB(_)
        | Opcode::SWPH(_)
        | Opcode::LDADD(_)
        | Opcode::LDADDB(_)
        | Opcode::LDADDH(_)
        | Opcode::LDCLR(_)
        | Opcode::LDCLRB(_)
        | Opcode::LDCLRH(_)
        | Opcode::LDEOR(_)
        | Opcode::LDEORB(_)
        | Opcode::LDEORH(_)
        | Opcode::LDSET(_)
        | Opcode::LDSETB(_)
        | Opcode::LDSETH(_)
        | Opcode::LDSMAX(_)
        | Opcode::LDSMAXB(_)
        | Opcode::LDSMAXH(_)
        | Opcode::LDSMIN(_)
        | Opcode::LDSMINB(_)
        | Opcode::LDSMINH(_)
        | Opcode::LDUMAX(_)
        | Opcode::LDUMAXB(_)
        | Opcode::LDUMAXH(_)
        | Opcode::LDUMIN(_)
        | Opcode::LDUMINB(_)
        | Opcode::LDUMINH(_) => {
            if let Some(rt) = extract_gp_reg(inst.operands[1]) {
                on_write(rt);
            }
        }

        Opcode::CAS(_) | Opcode::CASB(_) | Opcode::CASH(_) | Opcode::CASP(_) => {
            match inst.operands[0] {
                Operand::Register(_, r) if r < 31 => on_write(r as usize),
                Operand::RegisterPair(_, r) => {
                    if r < 31 {
                        on_write(r as usize);
                    }
                    if r + 1 < 31 {
                        on_write((r + 1) as usize);
                    }
                }
                _ => {}
            }
        }

        // SYSL writes operands[2] (Xt).
        Opcode::SYSL(_) => {
            if let Some(rt) = extract_gp_reg(inst.operands[2]) {
                on_write(rt);
            }
        }

        // Exclusive stores write status register in operands[0].
        Opcode::STXR
        | Opcode::STXRB
        | Opcode::STXRH
        | Opcode::STLXR
        | Opcode::STLXRB
        | Opcode::STLXRH
        | Opcode::STXP
        | Opcode::STLXP => {
            if let Some(rs) = extract_gp_reg(inst.operands[0]) {
                on_write(rs);
            }
        }

        // Default: operands[0] is the destination register if it is a GP register.
        _ => match inst.operands[0] {
            Operand::Register(_, r) | Operand::RegisterOrSP(_, r) if r < 31 => {
                on_write(r as usize);
            }
            Operand::RegisterPair(_, r) => {
                if r < 31 {
                    on_write(r as usize);
                }
                if r + 1 < 31 {
                    on_write((r + 1) as usize);
                }
            }
            _ => {}
        },
    }
}

/// Core `yaxpeax-arm` instruction stream scanner driving both Mach-O reachability
/// edge extraction and `otool -tV` differential verification.
fn scan_arm64_stream<F, E>(code: &[u8], start_vm: u64, resolve_slot: F, mut on_target: E)
where
    F: Fn(u64) -> (bool, Option<u64>),
    E: FnMut(Arm64DecodedTarget),
{
    let end_vm = start_vm.saturating_add(code.len() as u64);
    let mut regs: [Option<RegVal>; 31] = [None; 31];
    let is_intra = |target: u64| target >= start_vm && target < end_vm;

    for (idx, word) in code.as_chunks::<4>().0.iter().enumerate() {
        let pc = start_vm.saturating_add((idx as u64) * 4);
        let Some(inst) = decode_arm64_word(*word) else {
            continue;
        };

        match inst.opcode {
            Opcode::B => {
                if let Operand::PCOffset(off) = inst.operands[0] {
                    let target = pc.wrapping_add_signed(off);
                    on_target(Arm64DecodedTarget {
                        pc,
                        target,
                        kind: Arm64TargetKind::DirectBranch,
                        is_intra_function: is_intra(target),
                    });
                }
            }
            Opcode::BL => {
                if let Operand::PCOffset(off) = inst.operands[0] {
                    let target = pc.wrapping_add_signed(off);
                    on_target(Arm64DecodedTarget {
                        pc,
                        target,
                        kind: Arm64TargetKind::DirectCall,
                        is_intra_function: is_intra(target),
                    });
                }
                clobber_caller_saved(&mut regs);
            }
            Opcode::Bcc(_) | Opcode::BCcc(_) => {
                if let Operand::PCOffset(off) = inst.operands[0] {
                    let target = pc.wrapping_add_signed(off);
                    on_target(Arm64DecodedTarget {
                        pc,
                        target,
                        kind: Arm64TargetKind::DirectBranch,
                        is_intra_function: is_intra(target),
                    });
                }
            }
            Opcode::CBZ | Opcode::CBNZ => {
                if let Operand::PCOffset(off) = inst.operands[1] {
                    let target = pc.wrapping_add_signed(off);
                    on_target(Arm64DecodedTarget {
                        pc,
                        target,
                        kind: Arm64TargetKind::DirectBranch,
                        is_intra_function: is_intra(target),
                    });
                }
            }
            Opcode::TBZ | Opcode::TBNZ => {
                if let Operand::PCOffset(off) = inst.operands[2] {
                    let target = pc.wrapping_add_signed(off);
                    on_target(Arm64DecodedTarget {
                        pc,
                        target,
                        kind: Arm64TargetKind::DirectBranch,
                        is_intra_function: is_intra(target),
                    });
                }
            }
            Opcode::ADRP => {
                if let (Operand::Register(SizeCode::X, rd), Operand::PCOffset(off)) =
                    (inst.operands[0], inst.operands[1])
                {
                    let page = (pc & !0xfff).wrapping_add_signed(off);
                    on_target(Arm64DecodedTarget {
                        pc,
                        target: page,
                        kind: Arm64TargetKind::AdrpPage,
                        is_intra_function: is_intra(page),
                    });
                    if rd < 31 {
                        regs[rd as usize] = Some(RegVal::Address(page));
                    }
                }
            }
            Opcode::ADR => {
                if let (Operand::Register(SizeCode::X, rd), Operand::PCOffset(off)) =
                    (inst.operands[0], inst.operands[1])
                {
                    let target = pc.wrapping_add_signed(off);
                    on_target(Arm64DecodedTarget {
                        pc,
                        target,
                        kind: Arm64TargetKind::PcRelAddress,
                        is_intra_function: is_intra(target),
                    });
                    if rd < 31 {
                        regs[rd as usize] = Some(RegVal::Address(target));
                    }
                }
            }
            Opcode::ADD | Opcode::ADDS => {
                let rd_x = extract_x_reg(inst.operands[0]);
                let rn_x = extract_x_reg(inst.operands[1]);
                let imm_off = match inst.operands[2] {
                    Operand::Immediate(imm) => Some(u64::from(imm)),
                    Operand::ImmShift(imm, shift) => Some(u64::from(imm) << shift),
                    _ => None,
                };
                if let (Some(rn), Some(off)) = (rn_x, imm_off) {
                    match regs[rn] {
                        Some(RegVal::Address(base)) => {
                            let addr = base.wrapping_add(off);
                            on_target(Arm64DecodedTarget {
                                pc,
                                target: addr,
                                kind: Arm64TargetKind::PcRelAddress,
                                is_intra_function: is_intra(addr),
                            });
                            if let Some(rd) = rd_x {
                                regs[rd] = Some(RegVal::Address(addr));
                            }
                            continue;
                        }
                        Some(RegVal::LoadedPtr(p)) if off == 0 => {
                            if let Some(rd) = rd_x {
                                regs[rd] = Some(RegVal::LoadedPtr(p));
                            }
                            continue;
                        }
                        _ => {}
                    }
                }
                if let Some(rd) = extract_gp_reg(inst.operands[0]) {
                    regs[rd] = None;
                }
            }
            Opcode::ORR => {
                if let (
                    Operand::Register(SizeCode::X, rd),
                    Operand::Register(SizeCode::X, 31),
                    Operand::RegShift(ShiftStyle::LSL, 0, SizeCode::X, rm),
                ) = (inst.operands[0], inst.operands[1], inst.operands[2])
                {
                    if rd < 31 {
                        regs[rd as usize] = if rm < 31 { regs[rm as usize] } else { None };
                    }
                } else if let Some(rd) = extract_gp_reg(inst.operands[0]) {
                    regs[rd] = None;
                }
            }
            Opcode::LDR
            | Opcode::LDUR
            | Opcode::LDRSW
            | Opcode::LDURSW
            | Opcode::LDRAA
            | Opcode::LDRAB
            | Opcode::LDRB
            | Opcode::LDRH
            | Opcode::LDRSB
            | Opcode::LDRSH
            | Opcode::LDURB
            | Opcode::LDURH
            | Opcode::LDURSB
            | Opcode::LDURSH
            | Opcode::PRFM
            | Opcode::PRFUM => {
                let is_x_ptr_load =
                    matches!(
                        inst.opcode,
                        Opcode::LDR | Opcode::LDUR | Opcode::LDRAA | Opcode::LDRAB
                    ) && matches!(inst.operands[0], Operand::Register(SizeCode::X, _));

                let slot_vm = match inst.operands[1] {
                    Operand::PCOffset(off) => Some(pc.wrapping_add_signed(off)),
                    Operand::RegPreIndex(rn, off, _) if rn < 31 => match regs[rn as usize] {
                        Some(RegVal::Address(base)) => {
                            Some(base.wrapping_add_signed(i64::from(off)))
                        }
                        _ => None,
                    },
                    Operand::RegPostIndex(rn, _) if rn < 31 => match regs[rn as usize] {
                        Some(RegVal::Address(base)) => Some(base),
                        _ => None,
                    },
                    _ => None,
                };

                let mut loaded_val: Option<RegVal> = None;
                if let Some(slot) = slot_vm {
                    on_target(Arm64DecodedTarget {
                        pc,
                        target: slot,
                        kind: Arm64TargetKind::PcRelLoad,
                        is_intra_function: is_intra(slot),
                    });
                    if is_x_ptr_load {
                        let (emit_deref, deref_target) = resolve_slot(slot);
                        if let Some(target) = deref_target {
                            if emit_deref {
                                on_target(Arm64DecodedTarget {
                                    pc,
                                    target,
                                    kind: Arm64TargetKind::GotDeref,
                                    is_intra_function: is_intra(target),
                                });
                            }
                            loaded_val = Some(RegVal::LoadedPtr(target));
                        }
                    }
                }

                // Update writeback base register before writing destination register.
                match inst.operands[1] {
                    Operand::RegPreIndex(rn, off, true) | Operand::RegPostIndex(rn, off)
                        if rn < 31 =>
                    {
                        regs[rn as usize] = match regs[rn as usize] {
                            Some(RegVal::Address(base)) => {
                                Some(RegVal::Address(base.wrapping_add_signed(i64::from(off))))
                            }
                            _ => None,
                        };
                    }
                    Operand::RegPostIndexReg(rn, _) if rn < 31 => {
                        regs[rn as usize] = None;
                    }
                    _ => {}
                }

                if let Some(rt) = extract_gp_reg(inst.operands[0]) {
                    regs[rt] = loaded_val;
                }
            }
            Opcode::LDP | Opcode::LDPSW | Opcode::LDNP => {
                let slot_vm = match inst.operands[2] {
                    Operand::RegPreIndex(rn, off, _) if rn < 31 => match regs[rn as usize] {
                        Some(RegVal::Address(base)) => {
                            Some(base.wrapping_add_signed(i64::from(off)))
                        }
                        _ => None,
                    },
                    Operand::RegPostIndex(rn, _) if rn < 31 => match regs[rn as usize] {
                        Some(RegVal::Address(base)) => Some(base),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(slot) = slot_vm {
                    on_target(Arm64DecodedTarget {
                        pc,
                        target: slot,
                        kind: Arm64TargetKind::PcRelLoad,
                        is_intra_function: is_intra(slot),
                    });
                }
                visit_written_gp_regs(&inst, |r| regs[r] = None);
            }
            Opcode::BR | Opcode::BRAA | Opcode::BRAB | Opcode::BRAAZ | Opcode::BRABZ => {
                if let Some(rn) = extract_x_reg(inst.operands[0])
                    && let Some(RegVal::Address(target) | RegVal::LoadedPtr(target)) = regs[rn]
                {
                    on_target(Arm64DecodedTarget {
                        pc,
                        target,
                        kind: Arm64TargetKind::IndirectBranch,
                        is_intra_function: is_intra(target),
                    });
                }
            }
            Opcode::BLR | Opcode::BLRAA | Opcode::BLRAB | Opcode::BLRAAZ | Opcode::BLRABZ => {
                if let Some(rn) = extract_x_reg(inst.operands[0])
                    && let Some(RegVal::Address(target) | RegVal::LoadedPtr(target)) = regs[rn]
                {
                    on_target(Arm64DecodedTarget {
                        pc,
                        target,
                        kind: Arm64TargetKind::IndirectCall,
                        is_intra_function: is_intra(target),
                    });
                }
                clobber_caller_saved(&mut regs);
            }
            // Pointer signing / authentication / stripping keeps the logical VM address intact.
            Opcode::PACIA
            | Opcode::PACIB
            | Opcode::AUTIA
            | Opcode::AUTIB
            | Opcode::PACIZA
            | Opcode::PACIZB
            | Opcode::AUTIZA
            | Opcode::AUTIZB
            | Opcode::XPACI
            | Opcode::XPACD => {}

            _ => {
                visit_written_gp_regs(&inst, |r| regs[r] = None);
            }
        }
    }
}

/// Decode every branch, call, PC-relative address pair, and tracked indirect branch
/// from a raw ARM64 instruction slice. Used by tests and `otool -tV` differential oracles.
pub fn decode_arm64_stream_targets(code: &[u8], start_vm: u64) -> Vec<Arm64DecodedTarget> {
    let mut out = Vec::new();
    scan_arm64_stream(code, start_vm, |_| (false, None), |t| out.push(t));
    out
}

/// Extract reachability edges from an ARM64 function or stub trampoline slice.
///
/// - Direct `B`/`BL` always emit targets; conditional branches (`B.cond`, `BC.cond`,
///   `CBZ`/`CBNZ`, `TBZ`/`TBNZ`) emit inter-function targets only.
/// - `ADR`, `ADRP`+`ADD`/`LDR`/`LDRSW`/`LDUR`/`LDRAA`/`LDRAB`/`PRFM`/`PRFUM`, and
///   PC-relative literal loads emit referenced VMAddrs.
/// - Indirect and pointer-authenticated branches (`BR`, `BLR`, `BRAA`, `BRAB`, `BRAAZ`,
///   `BRABZ`, `BLRAA`, `BLRAB`, `BLRAAZ`, `BLRABZ`) emit tracked register targets.
/// - `resolve_slot(slot_vm)` returns `(emit_immediately, dereferenced_vmaddr)`.
pub(crate) fn collect_arm64_reachability_edges<F>(
    code: &[u8],
    fn_start_vm: u64,
    resolve_slot: F,
    out_targets: &mut Vec<u64>,
) where
    F: Fn(u64) -> (bool, Option<u64>),
{
    scan_arm64_stream(code, fn_start_vm, resolve_slot, |t| match t.kind {
        Arm64TargetKind::AdrpPage => {}
        Arm64TargetKind::DirectBranch => {
            // Unconditional B is always emitted (tail calls + existing test contract);
            // conditional branches are emitted only when targeting outside the function.
            let off = (t.pc.saturating_sub(fn_start_vm)) as usize;
            let is_uncond_b = code
                .get(off..off + 4)
                .and_then(|w| decode_arm64_word(w.try_into().ok()?))
                .is_some_and(|i| i.opcode == Opcode::B);
            if is_uncond_b || !t.is_intra_function {
                out_targets.push(t.target);
            }
        }
        Arm64TargetKind::DirectCall
        | Arm64TargetKind::PcRelAddress
        | Arm64TargetKind::PcRelLoad
        | Arm64TargetKind::IndirectBranch
        | Arm64TargetKind::IndirectCall
        | Arm64TargetKind::GotDeref => {
            out_targets.push(t.target);
        }
    });
}

/// Return true if a decoded instruction terminates a stub trampoline (`BR*`, `B`, `RET*`, `BRK`, `UDF`).
pub(crate) fn is_arm64_stub_terminator(word: [u8; 4]) -> bool {
    matches!(
        decode_arm64_word(word).map(|i| i.opcode),
        Some(
            Opcode::B
                | Opcode::BR
                | Opcode::BRAA
                | Opcode::BRAB
                | Opcode::BRAAZ
                | Opcode::BRABZ
                | Opcode::RET
                | Opcode::RETAA
                | Opcode::RETAB
                | Opcode::RETAASPPC
                | Opcode::RETABSPPC
                | Opcode::RETAASPPCR
                | Opcode::RETABSPPCR
                | Opcode::BRK
                | Opcode::UDF
        )
    )
}

/// Return true if a word is stub padding (`NOP`, `BRK`, `UDF`, or all-zero).
pub(crate) fn is_arm64_stub_padding(word: [u8; 4]) -> bool {
    if word == [0, 0, 0, 0] {
        return true;
    }
    match decode_arm64_word(word) {
        Some(inst) => match inst.opcode {
            Opcode::BRK | Opcode::UDF => true,
            Opcode::HINT => matches!(
                (inst.operands[0], inst.operands[1]),
                (Operand::ControlReg(0), Operand::Immediate(0))
            ),
            _ => false,
        },
        None => false,
    }
}

/// Partition an ARM64 stub section (`__stubs`, `__auth_stubs`, `__objc_stubs`) into
/// individual trampoline `(start_vm, byte_len)` slices using `reserved2` stride,
/// known symbol starts, or terminator-based splitting as fallback.
pub(crate) fn split_arm64_stub_entries(
    code: &[u8],
    sect_vmaddr: u64,
    reserved2_stride: u32,
    sym_starts: &[u64],
) -> Vec<(u64, usize)> {
    let sect_end = sect_vmaddr.saturating_add(code.len() as u64);
    let mut entries = Vec::new();

    if reserved2_stride >= 4
        && reserved2_stride.is_multiple_of(4)
        && (reserved2_stride as usize) <= code.len()
    {
        let stride = reserved2_stride as usize;
        let mut off = 0usize;
        while off + stride <= code.len() {
            let Some(entry_vm) = sect_vmaddr.checked_add(off as u64) else {
                break;
            };
            entries.push((entry_vm, stride));
            off += stride;
        }
        return entries;
    }

    let mut starts: Vec<u64> = sym_starts
        .iter()
        .copied()
        .filter(|&a| a >= sect_vmaddr && a < sect_end && (a - sect_vmaddr).is_multiple_of(4))
        .collect();
    starts.sort_unstable();
    starts.dedup();
    if !starts.is_empty() {
        for i in 0..starts.len() {
            let s = starts[i];
            let e = starts.get(i + 1).copied().unwrap_or(sect_end).min(sect_end);
            if e > s {
                entries.push((s, (e - s) as usize));
            }
        }
        return entries;
    }

    // Fallback for stripped sections without `reserved2`: split at each trampoline terminator.
    let words = code.as_chunks::<4>().0;
    let mut i = 0usize;
    while i < words.len() {
        while i < words.len() && is_arm64_stub_padding(words[i]) {
            i += 1;
        }
        if i >= words.len() {
            break;
        }
        let start_i = i;
        while i < words.len() {
            let w = words[i];
            i += 1;
            if is_arm64_stub_terminator(w) {
                break;
            }
        }
        let byte_off = start_i * 4;
        let byte_len = (i - start_i) * 4;
        let Some(entry_vm) = sect_vmaddr.checked_add(byte_off as u64) else {
            break;
        };
        entries.push((entry_vm, byte_len));
    }

    entries
}

#[derive(Clone, Copy)]
struct RegConst {
    value: u64,
    at: usize,
}

/// Track integer constants materialized by AArch64 code (`MOVZ`/`MOVN`/`MOVK`,
/// `ORR #bitmask`, register `MOV`) via `yaxpeax-arm` and recover valid Swift
/// small-string literals (`<= 15` UTF-8 bytes) materialized in register pairs.
pub(crate) fn collect_arm64_small_string_literals_yaxpeax(
    code: &[u8],
    max_strings: usize,
    pair_window: usize,
    decode_small_string: impl Fn(u64, u64) -> Option<String>,
    out: &mut HashSet<String>,
) {
    let mut regs: [Option<RegConst>; 31] = [None; 31];
    let mut word1_mask: u32 = 0;

    let forget = |regs: &mut [Option<RegConst>; 31], mask: &mut u32, r: usize| {
        if r < 31 {
            regs[r] = None;
            *mask &= !(1 << r);
        }
    };
    let looks_like_word1 = |v: u64| matches!((v >> 60) as u8, 0xE | 0xA) && (v >> 56) & 0x0f != 0;

    for (i, word) in code.as_chunks::<4>().0.iter().enumerate() {
        if out.len() >= max_strings {
            return;
        }
        let Some(inst) = decode_arm64_word(*word) else {
            continue;
        };

        let mut modeled_write: Option<(usize, Option<u64>)> = None;
        match inst.opcode {
            Opcode::MOVZ | Opcode::MOVN | Opcode::MOVK => {
                if let (Operand::Register(size, rd), Operand::ImmShift(imm16, shift)) =
                    (inst.operands[0], inst.operands[1])
                {
                    let rd = rd as usize;
                    if rd < 31 {
                        let is_64 = size == SizeCode::X;
                        let width_mask = |v: u64| if is_64 { v } else { v & 0xffff_ffff };
                        // Guard yaxpeax-arm's 32-bit hw check: W-register shifts >= 32 are unallocated.
                        let val = if !is_64 && shift >= 32 {
                            None
                        } else {
                            let shifted = u64::from(imm16) << shift;
                            match inst.opcode {
                                Opcode::MOVZ => Some(width_mask(shifted)),
                                Opcode::MOVN => Some(width_mask(!shifted)),
                                Opcode::MOVK => regs[rd].map(|c| {
                                    width_mask((c.value & !(0xffffu64 << shift)) | shifted)
                                }),
                                _ => None,
                            }
                        };
                        modeled_write = Some((rd, val));
                    } else {
                        continue;
                    }
                }
            }
            Opcode::ORR => {
                match (inst.operands[0], inst.operands[1], inst.operands[2]) {
                    // ORR (immediate): `ORR Rd, Rn, #bitmask`
                    // ARMv8 logical immediates are never 0 or all-ones (reserved encodings).
                    (
                        Operand::RegisterOrSP(size, rd),
                        Operand::Register(_, rn),
                        Operand::Immediate(imm),
                    ) => {
                        let rd = rd as usize;
                        if rd < 31 {
                            let valid = size == SizeCode::W && imm != 0 && imm != u32::MAX;
                            let base = if rn == 31 {
                                Some(0u64)
                            } else {
                                regs[rn as usize].map(|c| c.value)
                            };
                            modeled_write = Some((
                                rd,
                                if valid {
                                    base.map(|b| (b | u64::from(imm)) & 0xffff_ffff)
                                } else {
                                    None
                                },
                            ));
                        } else {
                            continue;
                        }
                    }
                    (
                        Operand::RegisterOrSP(size, rd),
                        Operand::Register(_, rn),
                        Operand::Imm64(imm),
                    ) => {
                        let rd = rd as usize;
                        if rd < 31 {
                            let valid = size == SizeCode::X && imm != 0 && imm != u64::MAX;
                            let base = if rn == 31 {
                                Some(0u64)
                            } else {
                                regs[rn as usize].map(|c| c.value)
                            };
                            modeled_write =
                                Some((rd, if valid { base.map(|b| b | imm) } else { None }));
                        } else {
                            continue;
                        }
                    }
                    // MOV (register) == ORR Rd, ZR, Rm, LSL #0
                    (
                        Operand::Register(size, rd),
                        Operand::Register(_, 31),
                        Operand::RegShift(ShiftStyle::LSL, 0, _, rm),
                    ) => {
                        let rd = rd as usize;
                        if rd < 31 {
                            let src = if rm == 31 {
                                Some(0u64)
                            } else {
                                regs[rm as usize].map(|c| c.value)
                            };
                            let mask = if size == SizeCode::X {
                                u64::MAX
                            } else {
                                0xffff_ffff
                            };
                            modeled_write = Some((rd, src.map(|v| v & mask)));
                        } else {
                            continue;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }

        let Some((rd, new_value)) = modeled_write else {
            match inst.opcode {
                Opcode::BL
                | Opcode::BLR
                | Opcode::BLRAA
                | Opcode::BLRAB
                | Opcode::BLRAAZ
                | Opcode::BLRABZ => {
                    for r in 0..=18 {
                        forget(&mut regs, &mut word1_mask, r);
                    }
                    forget(&mut regs, &mut word1_mask, 30);
                }
                Opcode::B
                | Opcode::BR
                | Opcode::BRAA
                | Opcode::BRAB
                | Opcode::BRAAZ
                | Opcode::BRABZ
                | Opcode::RET
                | Opcode::RETAA
                | Opcode::RETAB
                | Opcode::RETAASPPC
                | Opcode::RETABSPPC
                | Opcode::RETAASPPCR
                | Opcode::RETABSPPCR
                | Opcode::ERET
                | Opcode::ERETAA
                | Opcode::ERETAB
                | Opcode::SVC
                | Opcode::HVC
                | Opcode::SMC
                | Opcode::BRK
                | Opcode::HLT
                | Opcode::UDF => {
                    regs = [None; 31];
                    word1_mask = 0;
                }
                _ => {
                    visit_written_gp_regs(&inst, |r| forget(&mut regs, &mut word1_mask, r));
                }
            }
            continue;
        };

        let Some(value) = new_value else {
            forget(&mut regs, &mut word1_mask, rd);
            continue;
        };

        regs[rd] = Some(RegConst { value, at: i });
        let is_word1 = looks_like_word1(value);
        if is_word1 {
            word1_mask |= 1 << rd;
        } else {
            word1_mask &= !(1 << rd);
        }

        for (q, other) in regs.iter().enumerate() {
            let Some(other) = other else { continue };
            if q == rd || i - other.at > pair_window {
                continue;
            }
            if is_word1 && let Some(s) = decode_small_string(other.value, value) {
                out.insert(s);
            }
            if word1_mask & (1 << q) != 0
                && let Some(s) = decode_small_string(value, other.value)
            {
                out.insert(s);
            }
        }
    }
}

#[cfg(test)]
#[path = "arm64_tests.rs"]
mod tests;
