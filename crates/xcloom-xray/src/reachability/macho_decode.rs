//! Low-level Mach-O ULEB128, `LC_FUNCTION_STARTS`, `LC_DYLD_CHAINED_FIXUPS`, export-trie,
//! pointer-chain, and ARM64 edge disassembly decoders.

use super::SegRange;
use std::collections::{HashMap, HashSet};

pub(super) fn cstr_fixed(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

pub(super) fn read_cstr_at(slice: &[u8], off: usize) -> Option<&str> {
    if off >= slice.len() {
        return None;
    }
    let rem = &slice[off..];
    let end = rem.iter().position(|&b| b == 0)?;
    if end == 0 || end > 2048 {
        return None;
    }
    let s = std::str::from_utf8(&rem[..end]).ok()?;
    if s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        Some(s)
    } else {
        None
    }
}

pub(super) fn map_vm_to_file(vm: u64, segs: &[SegRange], slice_len: usize) -> Option<usize> {
    for s in segs {
        if vm >= s.vmaddr && vm < s.vmaddr.saturating_add(s.vmsize) {
            let delta = vm - s.vmaddr;
            if delta < s.filesize {
                let foff = s.fileoff.saturating_add(delta) as usize;
                if foff >= 32 && foff < slice_len {
                    return Some(foff);
                }
            }
        }
    }
    None
}

pub(super) fn resolve_ptr_vm(
    raw_ptr: u64,
    text_vmaddr: u64,
    is_arm64e: bool,
    segs: &[SegRange],
    slice_len: usize,
) -> Option<u64> {
    if raw_ptr == 0 {
        return None;
    }
    if map_vm_to_file(raw_ptr, segs, slice_len).is_some() {
        return Some(raw_ptr);
    }
    if is_arm64e {
        if (raw_ptr >> 62) & 1 == 1 {
            return None;
        }
        if (raw_ptr >> 63) == 1 {
            let off32 = raw_ptr & 0xffff_ffff;
            let cand = text_vmaddr.saturating_add(off32);
            return (off32 >= 32 && map_vm_to_file(cand, segs, slice_len).is_some())
                .then_some(cand);
        }
        let t43 = raw_ptr & 0x0000_07ff_ffff_ffff;
        if map_vm_to_file(t43, segs, slice_len).is_some() {
            return Some(t43);
        }
        let cand = text_vmaddr.saturating_add(t43);
        return (t43 >= 32 && map_vm_to_file(cand, segs, slice_len).is_some()).then_some(cand);
    }
    if (raw_ptr >> 63) == 1 {
        return None;
    }
    let t36 = raw_ptr & 0x0000_000f_ffff_ffff;
    if map_vm_to_file(t36, segs, slice_len).is_some() {
        return Some(t36);
    }
    let cand = text_vmaddr.saturating_add(t36);
    (t36 >= 32 && map_vm_to_file(cand, segs, slice_len).is_some()).then_some(cand)
}

fn read_uleb(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            v |= ((b & 0x7f) as u64) << shift;
        }
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 70 {
            return None;
        }
    }
}

/// Walk a dyld export trie (`LC_DYLD_EXPORTS_TRIE` or `LC_DYLD_INFO.export_off`) and return the
/// image-relative addresses of regular (non-re-exported) exports.
pub(super) fn decode_export_trie(trie: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut stack = vec![0usize];
    let mut visited = HashSet::new();
    while let Some(node) = stack.pop() {
        if !visited.insert(node) || visited.len() > 1_000_000 {
            continue;
        }
        let mut pos = node;
        let Some(term_size) = read_uleb(trie, &mut pos) else {
            continue;
        };
        let children_pos = pos + term_size as usize;
        if term_size > 0 {
            let mut tp = pos;
            if let Some(flags) = read_uleb(trie, &mut tp) {
                // EXPORT_SYMBOL_FLAGS_REEXPORT = 0x08 carries no local address.
                if flags & 0x08 == 0
                    && let Some(addr) = read_uleb(trie, &mut tp)
                {
                    out.push(addr);
                }
            }
        }
        let Some(&n_children) = trie.get(children_pos) else {
            continue;
        };
        let mut cp = children_pos + 1;
        for _ in 0..n_children {
            let Some(nul) = trie.get(cp..).and_then(|r| r.iter().position(|&b| b == 0)) else {
                break;
            };
            cp += nul + 1;
            let Some(child) = read_uleb(trie, &mut cp) else {
                break;
            };
            if (child as usize) < trie.len() {
                stack.push(child as usize);
            }
        }
    }
    out
}

/// Decode `LC_FUNCTION_STARTS` ULEB128 delta table into sorted VMAddrs!
pub(crate) fn decode_function_starts(
    slice: &[u8],
    dataoff: usize,
    datasize: usize,
    text_vmaddr: u64,
) -> Vec<u64> {
    let mut out = Vec::new();
    let Some(bytes) = slice.get(dataoff..dataoff.saturating_add(datasize)) else {
        return out;
    };
    let mut pos = 0usize;
    let mut running_off = 0u64;
    while pos < bytes.len() {
        let mut delta = 0u64;
        let mut shift = 0u32;
        loop {
            if pos >= bytes.len() {
                break;
            }
            let b = bytes[pos];
            pos += 1;
            if shift < 64 {
                delta |= ((b & 0x7f) as u64) << shift;
            }
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        if delta == 0 {
            continue;
        }
        running_off = running_off.saturating_add(delta);
        out.push(text_vmaddr.saturating_add(running_off & !1));
    }
    out
}

/// Parse `LC_DYLD_CHAINED_FIXUPS` (`dyld_chained_starts_in_image`) to extract exact `(slot_vmaddr -> target_vmaddr)` rebases!
#[cfg(test)]
pub(super) fn parse_chained_fixup_rebases(
    slice: &[u8],
    dataoff: usize,
    datasize: usize,
    text_vmaddr: u64,
    segs_in_cmd_order: &[SegRange],
) -> HashMap<u64, u64> {
    parse_chained_fixups(slice, dataoff, datasize, text_vmaddr, segs_in_cmd_order).0
}

/// Parse `LC_DYLD_CHAINED_FIXUPS`: `(rebases slot -> target, every fixup slot incl. binds)`.
pub(super) fn parse_chained_fixups(
    slice: &[u8],
    dataoff: usize,
    datasize: usize,
    text_vmaddr: u64,
    segs_in_cmd_order: &[SegRange],
) -> (HashMap<u64, u64>, HashSet<u64>) {
    let mut rebases = HashMap::new();
    let mut all_slots = HashSet::new();
    let Some(fix) = slice.get(dataoff..dataoff.saturating_add(datasize)) else {
        return (rebases, all_slots);
    };
    if fix.len() < 28 {
        return (rebases, all_slots);
    }
    let starts_off = u32::from_le_bytes(fix[4..8].try_into().unwrap()) as usize;
    if starts_off + 4 > fix.len() {
        return (rebases, all_slots);
    }
    let starts = &fix[starts_off..];
    let seg_count = u32::from_le_bytes(starts[0..4].try_into().unwrap()) as usize;
    if 4 + seg_count.saturating_mul(4) > starts.len() {
        return (rebases, all_slots);
    }

    for seg_idx in 0..seg_count.min(segs_in_cmd_order.len()) {
        let info_off =
            u32::from_le_bytes(starts[4 + seg_idx * 4..8 + seg_idx * 4].try_into().unwrap())
                as usize;
        if info_off == 0 || info_off + 22 > starts.len() {
            continue;
        }
        let seg_info = &starts[info_off..];
        let page_size = u16::from_le_bytes(seg_info[4..6].try_into().unwrap()) as usize;
        let ptr_fmt = u16::from_le_bytes(seg_info[6..8].try_into().unwrap());
        let page_count = u16::from_le_bytes(seg_info[20..22].try_into().unwrap()) as usize;
        if page_size == 0 || 22 + page_count.saturating_mul(2) > seg_info.len() {
            continue;
        }
        let seg = segs_in_cmd_order[seg_idx];
        let stride: usize = match ptr_fmt {
            1 | 7 | 12 => 8, // ARM64E formats
            2 | 6 => 4,      // PTR_64 / PTR_64_OFFSET
            _ => continue,
        };

        for p_idx in 0..page_count {
            let start_val =
                u16::from_le_bytes(seg_info[22 + p_idx * 2..24 + p_idx * 2].try_into().unwrap());
            if start_val == 0xffff || (start_val & 0x8000) != 0 {
                continue;
            }
            let mut page_off = start_val as usize;
            let mut guard_steps = 0usize;
            loop {
                guard_steps += 1;
                if guard_steps > 4096 {
                    break;
                }
                let rel_in_seg = p_idx * page_size + page_off;
                let foff = seg.fileoff as usize + rel_in_seg;
                if foff + 8 > slice.len() || (rel_in_seg as u64) >= seg.filesize {
                    break;
                }
                let raw = u64::from_le_bytes(slice[foff..foff + 8].try_into().unwrap());
                let slot_vm = seg.vmaddr + rel_in_seg as u64;
                all_slots.insert(slot_vm);

                let next_units: usize = match ptr_fmt {
                    2 => {
                        // DYLD_CHAINED_PTR_64: bind = bit 63, next = bits 51..62 (12 bits), target = bits 0..36, high8 = bits 36..44
                        if (raw >> 63) == 0 {
                            let target =
                                (raw & 0x0000_000f_ffff_ffff) | (((raw >> 36) & 0xff) << 56);
                            rebases.insert(slot_vm, target);
                        }
                        ((raw >> 51) & 0xfff) as usize
                    }
                    6 => {
                        // DYLD_CHAINED_PTR_64_OFFSET: bind = bit 63, next = bits 51..62 (12 bits), target = 36-bit offset from __TEXT
                        if (raw >> 63) == 0 {
                            let target_off = raw & 0x0000_000f_ffff_ffff;
                            rebases.insert(slot_vm, text_vmaddr.saturating_add(target_off));
                        }
                        ((raw >> 51) & 0xfff) as usize
                    }
                    1 | 7 | 12 => {
                        // ARM64E: auth = bit 63, bind = bit 62, next = bits 51..61 (11 bits)
                        let is_bind = ((raw >> 62) & 1) != 0;
                        let is_auth = (raw >> 63) != 0;
                        if !is_bind {
                            let target = if is_auth {
                                text_vmaddr.saturating_add(raw & 0xffff_ffff)
                            } else if ptr_fmt == 1 {
                                raw & 0x0000_07ff_ffff_ffff
                            } else {
                                text_vmaddr.saturating_add(raw & 0x0000_07ff_ffff_ffff)
                            };
                            rebases.insert(slot_vm, target);
                        }
                        ((raw >> 51) & 0x7ff) as usize
                    }
                    _ => 0,
                };

                if next_units == 0 {
                    break;
                }
                page_off += next_units * stride;
            }
        }
    }

    (rebases, all_slots)
}

/// Resolve a Swift 32-bit signed relative indirectable pointer (`field_vmaddr + i32_rel`).
pub(super) fn resolve_swift_rel_indirectable(
    slice: &[u8],
    field_vm: u64,
    field_foff: usize,
    text_vmaddr: u64,
    is_arm64e: bool,
    segs: &[SegRange],
    chained_rebases: &HashMap<u64, u64>,
) -> Option<u64> {
    if field_foff + 4 > slice.len() {
        return None;
    }
    let rel = i32::from_le_bytes(slice[field_foff..field_foff + 4].try_into().unwrap());
    if rel == 0 {
        return None;
    }
    let raw_target = (field_vm as i64).wrapping_add(rel as i64) as u64;
    if (raw_target & 1) == 1 {
        let slot_vm = raw_target & !1;
        if let Some(&t) = chained_rebases.get(&slot_vm) {
            return Some(t);
        }
        let slot_foff = map_vm_to_file(slot_vm, segs, slice.len())?;
        if slot_foff + 8 > slice.len() {
            return None;
        }
        let ptr_val = u64::from_le_bytes(slice[slot_foff..slot_foff + 8].try_into().unwrap());
        resolve_ptr_vm(ptr_val, text_vmaddr, is_arm64e, segs, slice.len())
    } else {
        Some(raw_target)
    }
}

pub(super) fn resolve_swift_rel_direct(
    slice: &[u8],
    field_vm: u64,
    field_foff: usize,
) -> Option<u64> {
    if field_foff + 4 > slice.len() {
        return None;
    }
    let rel = i32::from_le_bytes(slice[field_foff..field_foff + 4].try_into().unwrap());
    if rel == 0 {
        return None;
    }
    Some((field_vm as i64).wrapping_add(rel as i64) as u64)
}

pub(super) fn is_apple_lifecycle_sel(sel: &str) -> bool {
    if sel.is_empty() || sel.starts_with('.') || sel.starts_with('_') {
        return true;
    }
    matches!(
        sel,
        "load"
            | "initialize"
            | "init"
            | "new"
            | "alloc"
            | "dealloc"
            | "awakeFromNib"
            | "prepareForReuse"
            | "encodeWithCoder:"
            | "initWithCoder:"
            | "supportsSecureCoding"
            | "initWithFrame:"
            | "initWithNibName:bundle:"
            | "initWithStyle:reuseIdentifier:"
            | "loadView"
            | "viewDidLoad"
            | "viewWillAppear:"
            | "viewDidAppear:"
            | "viewWillDisappear:"
            | "viewDidDisappear:"
            | "viewWillLayoutSubviews"
            | "viewDidLayoutSubviews"
            | "layoutSubviews"
            | "sizeThatFits:"
            | "intrinsicContentSize"
            | "drawRect:"
            | "traitCollectionDidChange:"
            | "didReceiveMemoryWarning"
            | "application:didFinishLaunchingWithOptions:"
            | "application:willFinishLaunchingWithOptions:"
            | "applicationDidBecomeActive:"
            | "applicationWillResignActive:"
            | "applicationDidEnterBackground:"
            | "applicationWillEnterForeground:"
            | "applicationWillTerminate:"
            | "application:openURL:options:"
            | "scene:willConnectToSession:options:"
            | "sceneDidDisconnect:"
            | "sceneDidBecomeActive:"
            | "sceneWillResignActive:"
            | "sceneWillEnterForeground:"
            | "sceneDidEnterBackground:"
            | "main"
    )
}

pub(super) fn is_compiler_runtime_helper(raw_sym: &str, demangled: &str) -> bool {
    let s = raw_sym.strip_prefix('_').unwrap_or(raw_sym);
    if s.starts_with("__sanitizer_cov")
        || s.starts_with("__clang_call_terminate")
        || s.starts_with("__swift_instantiateConcreteTypeFromMangledName")
        || s.starts_with("__swift_memcpy")
        || s.starts_with("__swift_noop_void_return")
        || s.starts_with("__swift_destroy_boxed_opaque_existential")
        || s.starts_with("__swift_project_boxed_opaque_existential")
        || s.starts_with("symbolic ")
        || s.starts_with("associated conformance ")
        || s.starts_with("objc_msgSend$")
    {
        return true;
    }
    demangled.starts_with("outlined ")
        || demangled.starts_with("type metadata accessor for ")
        || demangled.starts_with("type metadata completion function for ")
        || demangled.starts_with("lazy protocol witness table accessor for ")
        || demangled.starts_with("protocol witness for ")
        || demangled.starts_with("key path getter for ")
        || demangled.starts_with("key path setter for ")
}

/// Disassemble an ARM64 function or stub slice `[foff .. foff + len)` via `yaxpeax-arm`
/// and extract all referenced VMAddrs:
/// - Direct branches/calls (`B`, `BL`, `B.<cond>`, `BC.<cond>`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`)
/// - PC-relative address pairs (`ADR`, `ADRP` + `ADD` / `LDR` / `LDRSW` / `LDUR` / `LDRAA` / `LDRAB` / `PRFM` across `X0..X30`)
/// - Indirect and pointer-authenticated branches (`BR`, `BLR`, `BRAA`, `BRAB`, `BRAAZ`, `BRABZ`, `BLRAA`, `BLRAB`, `BLRAAZ`, `BLRABZ`)
/// - GOT / `__auth_got` / `__la_symbol_ptr` / stub slot pointer dereferencing.
#[allow(clippy::too_many_arguments)]
pub(super) fn disassemble_arm64_edges(
    slice: &[u8],
    fn_start_vm: u64,
    fn_foff: usize,
    fn_len: usize,
    text_vmaddr: u64,
    is_arm64e: bool,
    segs: &[SegRange],
    got_ranges: &[(u64, u64)],
    chained_rebases: &HashMap<u64, u64>,
    out_targets: &mut Vec<u64>,
) {
    disassemble_arm64_edges_mode(
        slice,
        fn_start_vm,
        fn_foff,
        fn_len,
        text_vmaddr,
        is_arm64e,
        segs,
        got_ranges,
        chained_rebases,
        false,
        out_targets,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn disassemble_arm64_edges_mode(
    slice: &[u8],
    fn_start_vm: u64,
    fn_foff: usize,
    fn_len: usize,
    text_vmaddr: u64,
    is_arm64e: bool,
    segs: &[SegRange],
    got_ranges: &[(u64, u64)],
    chained_rebases: &HashMap<u64, u64>,
    is_stub: bool,
    out_targets: &mut Vec<u64>,
) {
    let Some(code) = slice.get(fn_foff..fn_foff.saturating_add(fn_len)) else {
        return;
    };
    crate::arm64::collect_arm64_reachability_edges(
        code,
        fn_start_vm,
        |slot_vm| {
            let in_got = got_ranges
                .iter()
                .any(|&(gs, ge)| slot_vm >= gs && slot_vm.checked_add(8).is_some_and(|e| e <= ge));
            let has_rebase = chained_rebases.contains_key(&slot_vm);
            let target = chained_rebases.get(&slot_vm).copied().or_else(|| {
                let sfoff = map_vm_to_file(slot_vm, segs, slice.len())?;
                if sfoff + 8 > slice.len() {
                    return None;
                }
                let raw_p = u64::from_le_bytes(slice[sfoff..sfoff + 8].try_into().unwrap());
                resolve_ptr_vm(raw_p, text_vmaddr, is_arm64e, segs, slice.len())
            });
            (in_got || has_rebase || is_stub, target)
        },
        out_targets,
    );
}
