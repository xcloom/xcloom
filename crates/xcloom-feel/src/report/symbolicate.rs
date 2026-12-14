//! In-process symbol demangling and ASLR-safe DWARF frame resolution.

use super::model::{CapturedFrame, DemangledFrame};
use xcloom_sym::DsymIndex;

fn strip_compiler_clone_suffix(sym: &str) -> &str {
    for marker in [".cold", ".llvm.", ".isra.", ".part.", ".constprop."] {
        if let Some(idx) = sym.find(marker)
            && idx > 0
        {
            return &sym[..idx];
        }
    }
    sym
}

/// Demangle a raw Mach-O / `dladdr` Swift, C++, or Rust symbol in-process.
pub fn demangle_symbol(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let base = strip_compiler_clone_suffix(trimmed);
    for cand in [base, trimmed] {
        let dem = symbolic_demangle::demangle(cand);
        if dem != cand {
            return dem.into_owned();
        }

        if let Some(stripped) = cand.strip_prefix('_') {
            if stripped.starts_with("$s")
                || stripped.starts_with("$S")
                || stripped.starts_with("$e")
                || stripped.starts_with("_T0")
                || stripped.starts_with("_Z")
                || stripped.starts_with("_R")
            {
                let dem2 = symbolic_demangle::demangle(stripped);
                if dem2 != stripped {
                    return dem2.into_owned();
                }
            }
            if let Some(rest) = stripped.strip_prefix("$e") {
                let synth = format!("$s{rest}");
                let dem_e = symbolic_demangle::demangle(&synth);
                if dem_e != synth {
                    return dem_e.into_owned();
                }
            }
        }

        if let Some(rest) = cand.strip_prefix("$e") {
            let synth = format!("$s{rest}");
            let dem_e = symbolic_demangle::demangle(&synth);
            if dem_e != synth {
                return dem_e.into_owned();
            }
        }
    }

    trimmed.to_string()
}

/// Demangle all captured frames in a hitch stack trace while preserving ASLR UUID/load/offset fields.
pub fn demangle_stack_frames(frames: &[CapturedFrame]) -> Vec<DemangledFrame> {
    frames
        .iter()
        .map(|f| {
            let demangled_symbol = f.symbol.as_deref().map(demangle_symbol);
            DemangledFrame {
                address: f.address.clone(),
                raw_symbol: f.symbol.clone(),
                demangled_symbol,
                image: f.image.clone(),
                image_uuid: f.image_uuid.clone(),
                image_load_address: f.image_load_address.clone(),
                pc_offset: f.pc_offset,
                file: None,
                line: None,
                column: None,
            }
        })
        .collect()
}

/// Compute the DWARF lookup offset for a captured stack frame.
///
/// Frame `0` is the interrupted PC and is resolved as-is. Frames `>= 1` are return
/// addresses pointing to the instruction after the call site, so subtract `1` byte
/// (saturating at `0`) to attribute the call instruction's line and symbol while
/// keeping the raw `pc_offset` untouched for display.
pub fn dwarf_lookup_offset_for_frame(pc_offset: u64, frame_index: usize) -> u64 {
    if frame_index >= 1 {
        pc_offset.saturating_sub(1)
    } else {
        pc_offset
    }
}

pub(super) fn resolve_frame_with_symbolicator<F>(
    frame: &mut DemangledFrame,
    frame_index: usize,
    mut symbolicate: F,
) -> bool
where
    F: FnMut(&str, u64) -> Option<xcloom_sym::SymbolicatedLocation>,
{
    let Some(uuid) = frame.image_uuid.as_deref().filter(|u| !u.trim().is_empty()) else {
        return false;
    };
    let effective_offset = frame.pc_offset.or_else(|| {
        let addr = xcloom_sym::parse_hex_or_dec_u64(&frame.address).ok()?;
        let load = xcloom_sym::parse_hex_or_dec_u64(frame.image_load_address.as_deref()?).ok()?;
        let clean_addr = xcloom_sym::strip_arm64e_pac_with_base(addr, load);
        let clean_load = xcloom_sym::strip_arm64e_pac(load);
        (clean_addr >= clean_load).then_some(clean_addr - clean_load)
    });
    let Some(raw_pc_offset) = effective_offset else {
        return false;
    };
    let lookup_offset = dwarf_lookup_offset_for_frame(raw_pc_offset, frame_index);

    let Some(mut loc) = symbolicate(uuid, lookup_offset) else {
        return false;
    };
    if !loc.resolved {
        return false;
    }

    // ARM64 non-leaf frames record `LR = call_site + 4`, and Swift 6 emits DWARF `.loc file 0`
    // (`line == None`) across generic iterator / witness call blocks (up to ~128–200 bytes in
    // `-Onone`). Step back by 4-byte instruction words within the same symbol to recover the
    // enclosing statement line without ever crossing into an adjacent function.
    let has_concrete_line = |l: &xcloom_sym::SymbolicatedLocation| -> bool {
        l.line.unwrap_or(0) > 0 || l.frames.iter().any(|fr| fr.line.unwrap_or(0) > 0)
    };
    if !has_concrete_line(&loc) {
        for step in 1u64..=64 {
            let Some(prev_off) = lookup_offset.checked_sub(step * 4) else {
                break;
            };
            let Some(cand) = symbolicate(uuid, prev_off) else {
                break;
            };
            if !cand.resolved || cand.symbol != loc.symbol {
                break;
            }
            if has_concrete_line(&cand) {
                loc = cand;
                break;
            }
        }
    }

    let resolved_sym = loc
        .frames
        .first()
        .map(|fr| fr.function.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(loc.symbol.as_str());
    if !resolved_sym.is_empty() {
        let crossed_function_boundary = frame_index >= 1
            && lookup_offset != raw_pc_offset
            && symbolicate(uuid, raw_pc_offset)
                .is_some_and(|raw_loc| raw_loc.resolved && raw_loc.symbol != loc.symbol);
        if frame.demangled_symbol.is_none() || crossed_function_boundary {
            frame.demangled_symbol = Some(resolved_sym.to_string());
        }
    }

    // Prefer innermost frame with a concrete (non-`<compiler-generated>`) file and non-zero line.
    if let Some(best_inlined) = loc.frames.iter().find(|fr| {
        fr.line.unwrap_or(0) > 0
            && fr
                .file
                .as_deref()
                .is_some_and(|f| !f.is_empty() && !f.contains("<compiler-generated>"))
    }) {
        frame.file = best_inlined.file.clone();
        frame.line = best_inlined.line;
        frame.column = best_inlined.column;
    } else if (loc.line.unwrap_or(0) > 0
        && loc
            .file
            .as_deref()
            .is_some_and(|f| !f.is_empty() && !f.contains("<compiler-generated>")))
        || frame.file.is_none()
    {
        frame.file = loc.file;
        frame.line = loc.line;
        frame.column = loc.column;
    }

    true
}

/// Resolve a single [`SampledFrame`] (`(image_uuid, pc_offset)`) at `frame_index` against a
/// `.dSYM` or unstripped Mach-O [`DsymIndex`] into exact `File.swift:line` and symbol name.
///
/// Frame `0` resolves `pc_offset` as-is; frames `>= 1` resolve `pc_offset.saturating_sub(1)`
/// while keeping the raw `pc_offset` on `frame` for display.
pub fn resolve_frame_with_dsym_at_index(
    frame: &mut DemangledFrame,
    dsym: &DsymIndex,
    frame_index: usize,
) -> bool {
    resolve_frame_with_symbolicator(frame, frame_index, |uuid, off| {
        dsym.symbolicate_uuid_offset(uuid, off)
    })
}

/// Resolve a single [`SampledFrame`] (`(image_uuid, pc_offset)`) against a `.dSYM` or unstripped
/// Mach-O [`DsymIndex`] into exact `File.swift:line` and symbol name.
pub fn resolve_frame_with_dsym(frame: &mut DemangledFrame, dsym: &DsymIndex) -> bool {
    resolve_frame_with_dsym_at_index(frame, dsym, 0)
}
