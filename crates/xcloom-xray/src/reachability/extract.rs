//! Single-pass Mach-O reachability graph extractor (load commands, symtab, data blocks,
//! ARM64 stubs, Swift 5 metadata, and Objective-C / lifecycle entry roots).

use super::macho_decode::{
    cstr_fixed, decode_export_trie, decode_function_starts, disassemble_arm64_edges,
    disassemble_arm64_edges_mode, is_apple_lifecycle_sel, map_vm_to_file, parse_chained_fixups,
    read_cstr_at, resolve_ptr_vm, resolve_swift_rel_direct, resolve_swift_rel_indirectable,
};
use super::{
    DataBlock, FuncInterval, MachoReachabilityGraph, SectSlice, SegRange, SwiftTypeRecord, LC_MAIN,
    SMALL_METHOD_LIST_FLAG, SWIFT_KIND_CLASS, SWIFT_KIND_ENUM, SWIFT_KIND_MODULE,
    SWIFT_KIND_STRUCT, S_INIT_FUNC_OFFSETS, S_MOD_INIT_FUNC_POINTERS,
};
use crate::symbols::{demangle_symbol, select_preferred_macho_slice_64};
use std::collections::{HashMap, HashSet};
use xcloom_core::macho::{
    parse_macho_load_commands, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO,
    LC_DYLD_INFO_ONLY, LC_FUNCTION_STARTS, LC_SEGMENT_64, LC_SYMTAB,
};

struct ReachabilityMachoLayout {
    is_arm64: bool,
    is_arm64e: bool,
    is_dylib_or_bundle: bool,
    segs_all_cmd_order: Vec<SegRange>,
    segs: Vec<SegRange>,
    sects: Vec<SectSlice>,
    text_vmaddr: u64,
    symtab: Option<(usize, usize, usize, usize)>,
    fn_starts_cmd: Option<(usize, usize)>,
    chained_cmd: Option<(usize, usize)>,
    export_trie_cmd: Option<(usize, usize)>,
    main_entry_off: Option<u64>,
}

fn parse_reachability_macho_layout(slice: &[u8]) -> Option<ReachabilityMachoLayout> {
    let (hdr, cmds) = parse_macho_load_commands(slice).ok()?;
    let cputype = hdr.cputype;
    let cpusubtype = hdr.cpusubtype & 0x00ff_ffff;
    let filetype = hdr.filetype;

    let is_arm64 = cputype == 0x0100_000c;
    let is_arm64e = is_arm64 && cpusubtype == 2;
    let is_dylib_or_bundle = filetype == 0x06 || filetype == 0x08;

    let mut segs_all_cmd_order = Vec::new();
    let mut segs = Vec::new();
    let mut sects = Vec::new();
    let mut text_vmaddr = 0x1_0000_0000u64;
    let mut sect_idx_counter: u8 = 0;

    let mut symtab = None;
    let mut fn_starts_cmd: Option<(usize, usize)> = None;
    let mut chained_cmd: Option<(usize, usize)> = None;
    let mut export_trie_cmd: Option<(usize, usize)> = None;
    let mut main_entry_off: Option<u64> = None;

    for lc in cmds {
        let (off, cmd, cmdsize) = (lc.offset, lc.cmd, lc.cmdsize);

        match cmd {
            LC_SEGMENT_64 if cmdsize >= 72 => {
                let segname = cstr_fixed(&slice[off + 8..off + 24]);
                let vmaddr = u64::from_le_bytes(slice[off + 24..off + 32].try_into().ok()?);
                let vmsize = u64::from_le_bytes(slice[off + 32..off + 40].try_into().ok()?);
                let fileoff = u64::from_le_bytes(slice[off + 40..off + 48].try_into().ok()?);
                let filesize = u64::from_le_bytes(slice[off + 48..off + 56].try_into().ok()?);
                let nsects = xcloom_core::macho::checked_segment_nsects(
                    u32::from_le_bytes(slice[off + 64..off + 68].try_into().ok()?),
                    cmdsize,
                    true,
                )?;

                let sr = SegRange {
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                };
                segs_all_cmd_order.push(sr);
                if segname == "__TEXT" {
                    text_vmaddr = vmaddr;
                }
                if segname != "__PAGEZERO" && vmsize > 0 {
                    segs.push(sr);
                }

                for i in 0..nsects {
                    let sp = off + 72 + i * 80;
                    if sp + 80 <= off + cmdsize {
                        sect_idx_counter = sect_idx_counter.saturating_add(1);
                        let sect = cstr_fixed(&slice[sp..sp + 16]);
                        let seg = cstr_fixed(&slice[sp + 16..sp + 32]);
                        let s_vm = u64::from_le_bytes(slice[sp + 32..sp + 40].try_into().ok()?);
                        let s_sz =
                            u64::from_le_bytes(slice[sp + 40..sp + 48].try_into().ok()?) as usize;
                        let s_foff =
                            u32::from_le_bytes(slice[sp + 48..sp + 52].try_into().ok()?) as usize;
                        let s_flags = u32::from_le_bytes(slice[sp + 64..sp + 68].try_into().ok()?);
                        let s_reserved2 =
                            u32::from_le_bytes(slice[sp + 72..sp + 76].try_into().ok()?);
                        if s_foff.saturating_add(s_sz) <= slice.len() {
                            sects.push(SectSlice {
                                index_1based: sect_idx_counter,
                                seg,
                                sect,
                                vmaddr: s_vm,
                                fileoff: s_foff,
                                size: s_sz,
                                flags: s_flags,
                                reserved2: s_reserved2,
                            });
                        }
                    }
                }
            }
            LC_SYMTAB if cmdsize >= 24 => {
                let symoff = u32::from_le_bytes(slice[off + 8..off + 12].try_into().ok()?) as usize;
                let nsyms = u32::from_le_bytes(slice[off + 12..off + 16].try_into().ok()?) as usize;
                let stroff =
                    u32::from_le_bytes(slice[off + 16..off + 20].try_into().ok()?) as usize;
                let strsize =
                    u32::from_le_bytes(slice[off + 20..off + 24].try_into().ok()?) as usize;
                symtab = Some((symoff, nsyms, stroff, strsize));
            }
            LC_FUNCTION_STARTS if cmdsize >= 16 => {
                let doff = u32::from_le_bytes(slice[off + 8..off + 12].try_into().ok()?) as usize;
                let dsz = u32::from_le_bytes(slice[off + 12..off + 16].try_into().ok()?) as usize;
                fn_starts_cmd = Some((doff, dsz));
            }
            LC_MAIN if cmdsize >= 24 => {
                let eoff = u64::from_le_bytes(slice[off + 8..off + 16].try_into().ok()?);
                main_entry_off = Some(eoff);
            }
            LC_DYLD_CHAINED_FIXUPS if cmdsize >= 16 => {
                let doff = u32::from_le_bytes(slice[off + 8..off + 12].try_into().ok()?) as usize;
                let dsz = u32::from_le_bytes(slice[off + 12..off + 16].try_into().ok()?) as usize;
                chained_cmd = Some((doff, dsz));
            }
            LC_DYLD_EXPORTS_TRIE if cmdsize >= 16 => {
                let doff = u32::from_le_bytes(slice[off + 8..off + 12].try_into().ok()?) as usize;
                let dsz = u32::from_le_bytes(slice[off + 12..off + 16].try_into().ok()?) as usize;
                export_trie_cmd = Some((doff, dsz));
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY if cmdsize >= 48 => {
                let doff = u32::from_le_bytes(slice[off + 40..off + 44].try_into().ok()?) as usize;
                let dsz = u32::from_le_bytes(slice[off + 44..off + 48].try_into().ok()?) as usize;
                if dsz > 0 {
                    export_trie_cmd = Some((doff, dsz));
                }
            }
            _ => {}
        }
    }

    Some(ReachabilityMachoLayout {
        is_arm64,
        is_arm64e,
        is_dylib_or_bundle,
        segs_all_cmd_order,
        segs,
        sects,
        text_vmaddr,
        symtab,
        fn_starts_cmd,
        chained_cmd,
        export_trie_cmd,
        main_entry_off,
    })
}

struct ReachabilitySymtabInfo {
    sym_by_addr: HashMap<u64, (String, bool)>,
    data_sym_starts_by_sect: HashMap<u8, Vec<u64>>,
    local_referenced_sels: HashSet<String>,
}

fn scan_reachability_symtab(
    slice: &[u8],
    symtab: Option<(usize, usize, usize, usize)>,
    text_sect_index: u8,
) -> ReachabilitySymtabInfo {
    let mut sym_by_addr: HashMap<u64, (String, bool)> = HashMap::new();
    let mut data_sym_starts_by_sect: HashMap<u8, Vec<u64>> = HashMap::new();
    let mut local_referenced_sels: HashSet<String> = HashSet::new();

    let Some((symoff, nsyms, stroff, strsize)) = symtab else {
        return ReachabilitySymtabInfo {
            sym_by_addr,
            data_sym_starts_by_sect,
            local_referenced_sels,
        };
    };
    if symoff == 0
        || symoff.saturating_add(nsyms.saturating_mul(16)) > slice.len()
        || stroff.saturating_add(strsize) > slice.len()
    {
        return ReachabilitySymtabInfo {
            sym_by_addr,
            data_sym_starts_by_sect,
            local_referenced_sels,
        };
    }

    let strtab = &slice[stroff..stroff + strsize];
    for i in 0..nsyms {
        let p = symoff + i * 16;
        let strx = u32::from_le_bytes(slice[p..p + 4].try_into().unwrap()) as usize;
        let n_type = slice[p + 4];
        let n_sect = slice[p + 5];
        let n_val = u64::from_le_bytes(slice[p + 8..p + 16].try_into().unwrap());
        if strx >= strtab.len() {
            continue;
        }
        let end = strtab[strx..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(strtab.len() - strx);
        let Ok(name) = std::str::from_utf8(&strtab[strx..strx + end]) else {
            continue;
        };
        if let Some(sel) = name
            .strip_prefix("_objc_msgSend$")
            .or_else(|| name.strip_prefix("objc_msgSend$"))
            && !sel.is_empty()
        {
            local_referenced_sels.insert(sel.to_string());
        }
        if (n_type & 0xe0) == 0 && (n_type & 0x0e) == 0x0e && n_sect >= 1 && n_val > 0 {
            if name.is_empty()
                || name.starts_with("ltmp")
                || name.starts_with("Ltmp")
                || name.starts_with("LBB")
                || name == "__mh_execute_header"
                || name == "__mh_dylib_header"
                || name == "__mh_bundle_header"
                || name == "___dso_handle"
            {
                continue;
            }
            let is_ext_export = (n_type & 0x01) != 0 && (n_type & 0x10) == 0;
            sym_by_addr
                .entry(n_val)
                .and_modify(|existing| {
                    existing.1 |= is_ext_export;
                    if existing.0.starts_with("___unnamed") && !name.starts_with("___unnamed") {
                        existing.0 = name.to_string();
                    }
                })
                .or_insert_with(|| (name.to_string(), is_ext_export));
            if n_sect != text_sect_index {
                data_sym_starts_by_sect
                    .entry(n_sect)
                    .or_default()
                    .push(n_val);
            }
        }
    }

    ReachabilitySymtabInfo {
        sym_by_addr,
        data_sym_starts_by_sect,
        local_referenced_sels,
    }
}

fn build_text_func_intervals(
    slice: &[u8],
    text_vmaddr: u64,
    text_sect: &SectSlice,
    fn_starts_cmd: Option<(usize, usize)>,
    sym_by_addr: &HashMap<u64, (String, bool)>,
) -> Option<Vec<FuncInterval>> {
    let text_sect_end = text_sect.vmaddr.saturating_add(text_sect.size as u64);
    let mut fn_starts: Vec<u64> = Vec::new();
    if let Some((doff, dsz)) = fn_starts_cmd {
        for addr in decode_function_starts(slice, doff, dsz, text_vmaddr) {
            if addr >= text_sect.vmaddr && addr < text_sect_end {
                fn_starts.push(addr);
            }
        }
    }
    for &addr in sym_by_addr.keys() {
        if addr >= text_sect.vmaddr && addr < text_sect_end {
            fn_starts.push(addr);
        }
    }
    fn_starts.sort_unstable();
    fn_starts.dedup();
    if fn_starts.is_empty() {
        return None;
    }

    let mut funcs: Vec<FuncInterval> = Vec::with_capacity(fn_starts.len());
    for idx in 0..fn_starts.len() {
        let start_vm = fn_starts[idx];
        let end_vm = if idx + 1 < fn_starts.len() {
            fn_starts[idx + 1].min(text_sect_end)
        } else {
            text_sect_end
        };
        if end_vm <= start_vm {
            continue;
        }
        if let Some((raw_name, is_ext)) = sym_by_addr.get(&start_vm) {
            funcs.push(FuncInterval {
                start_vm,
                end_vm,
                raw_name: raw_name.clone(),
                display_name: demangle_symbol(raw_name),
                has_symtab_name: true,
                is_external_export: *is_ext,
            });
        } else {
            funcs.push(FuncInterval {
                start_vm,
                end_vm,
                raw_name: format!("sub_{start_vm:x}"),
                display_name: format!("sub_{start_vm:x}"),
                has_symtab_name: false,
                is_external_export: false,
            });
        }
    }
    (!funcs.is_empty()).then_some(funcs)
}

struct ReachabilitySliceCtx<'a> {
    slice: &'a [u8],
    is_arm64: bool,
    is_arm64e: bool,
    text_vmaddr: u64,
    text_sect: &'a SectSlice,
    text_sect_end: u64,
    segs: &'a [SegRange],
    sects: &'a [SectSlice],
    chained_rebases: &'a HashMap<u64, u64>,
    chained_slots: &'a HashSet<u64>,
}

impl<'a> ReachabilitySliceCtx<'a> {
    fn rel_edge(
        &self,
        fn_start_set: &HashSet<u64>,
        field_vm: u64,
        field_foff: usize,
    ) -> Option<u64> {
        let raw = self.slice.get(field_foff..field_foff + 4)?;
        let rel = i32::from_le_bytes(raw.try_into().ok()?);
        if rel == 0 {
            return None;
        }
        let t = (field_vm as i64).wrapping_add(rel as i64) as u64;
        let target = if t & 1 == 1 {
            let slot = t & !1;
            if let Some(&local) = self.chained_rebases.get(&slot) {
                local
            } else if self.chained_slots.contains(&slot) {
                return None;
            } else {
                slot
            }
        } else {
            t
        };
        map_vm_to_file(target, self.segs, self.slice.len())?;
        if target >= self.text_sect.vmaddr
            && target < self.text_sect_end
            && !fn_start_set.contains(&target)
        {
            return None;
        }
        Some(target)
    }

    fn collect_objc_method_imps(
        &self,
        ml_vm: u64,
        ml_foff: usize,
        force_all_live: bool,
        selrefs_ranges: &[(usize, usize)],
        uncond_roots: &mut Vec<u64>,
        cond_imps: &mut Vec<(String, u64)>,
    ) {
        if ml_foff + 8 > self.slice.len() {
            return;
        }
        let flags_ent = u32::from_le_bytes(self.slice[ml_foff..ml_foff + 4].try_into().unwrap());
        let cnt = (u32::from_le_bytes(self.slice[ml_foff + 4..ml_foff + 8].try_into().unwrap())
            as usize)
            .min(16_384);
        let is_small = (flags_ent & SMALL_METHOD_LIST_FLAG) != 0;
        if is_small {
            for i in 0..cnt {
                let ef = ml_foff + 8 + i * 12;
                let ev = ml_vm + 8 + (i as u64) * 12;
                if ef + 12 > self.slice.len() {
                    break;
                }
                let name_rel = i32::from_le_bytes(self.slice[ef..ef + 4].try_into().unwrap());
                let imp_rel = i32::from_le_bytes(self.slice[ef + 8..ef + 12].try_into().unwrap());
                let imp_vm = (ev as i64 + 8).wrapping_add(imp_rel as i64) as u64;
                if force_all_live {
                    uncond_roots.push(imp_vm);
                    continue;
                }
                let name_vm = (ev as i64).wrapping_add(name_rel as i64) as u64;
                if let Some(tfoff) = map_vm_to_file(name_vm, self.segs, self.slice.len()) {
                    let in_sr = selrefs_ranges
                        .iter()
                        .any(|&(a, b)| tfoff >= a && tfoff + 8 <= b);
                    let sel_opt = if in_sr {
                        self.chained_rebases
                            .get(&name_vm)
                            .copied()
                            .or_else(|| {
                                let rp = u64::from_le_bytes(
                                    self.slice[tfoff..tfoff + 8].try_into().unwrap(),
                                );
                                resolve_ptr_vm(
                                    rp,
                                    self.text_vmaddr,
                                    self.is_arm64e,
                                    self.segs,
                                    self.slice.len(),
                                )
                            })
                            .and_then(|sv| map_vm_to_file(sv, self.segs, self.slice.len()))
                            .and_then(|sf| read_cstr_at(self.slice, sf))
                    } else {
                        read_cstr_at(self.slice, tfoff)
                    };
                    if let Some(sel) = sel_opt {
                        if is_apple_lifecycle_sel(sel) {
                            uncond_roots.push(imp_vm);
                        } else {
                            cond_imps.push((sel.to_string(), imp_vm));
                        }
                    }
                }
            }
        } else {
            let entsz = ((flags_ent & 0x0000_fffc) as usize).max(24);
            if entsz > 64 {
                return;
            }
            for i in 0..cnt {
                let ef = ml_foff + 8 + i * entsz;
                let ev = ml_vm + 8 + (i as u64) * (entsz as u64);
                if ef + 24 > self.slice.len() {
                    break;
                }
                let imp_vm = self.chained_rebases.get(&(ev + 16)).copied().or_else(|| {
                    let rp = u64::from_le_bytes(self.slice[ef + 16..ef + 24].try_into().unwrap());
                    resolve_ptr_vm(
                        rp,
                        self.text_vmaddr,
                        self.is_arm64e,
                        self.segs,
                        self.slice.len(),
                    )
                });
                let Some(ivm) = imp_vm else {
                    continue;
                };
                if force_all_live {
                    uncond_roots.push(ivm);
                    continue;
                }
                let name_vm = self.chained_rebases.get(&ev).copied().or_else(|| {
                    let rp = u64::from_le_bytes(self.slice[ef..ef + 8].try_into().unwrap());
                    resolve_ptr_vm(
                        rp,
                        self.text_vmaddr,
                        self.is_arm64e,
                        self.segs,
                        self.slice.len(),
                    )
                });
                if let Some(nvm) = name_vm
                    && let Some(nf) = map_vm_to_file(nvm, self.segs, self.slice.len())
                    && let Some(sel) = read_cstr_at(self.slice, nf)
                {
                    if is_apple_lifecycle_sel(sel) {
                        uncond_roots.push(ivm);
                    } else {
                        cond_imps.push((sel.to_string(), ivm));
                    }
                }
            }
        }
    }
}

struct DataBlocksResult {
    got_ranges: Vec<(u64, u64)>,
    data_blocks: Vec<DataBlock>,
    selrefs_ranges: Vec<(usize, usize)>,
}

fn collect_data_blocks_and_stubs(
    ctx: &ReachabilitySliceCtx<'_>,
    fn_start_set: &HashSet<u64>,
    sym_by_addr: &HashMap<u64, (String, bool)>,
    data_sym_starts_by_sect: &mut HashMap<u8, Vec<u64>>,
    local_referenced_sels: &mut HashSet<String>,
) -> DataBlocksResult {
    let is_swift_rel_text_sect = |s: &SectSlice| {
        s.seg == "__TEXT"
            && (s.sect == "__const"
                || s.sect == "__constg_swiftt"
                || (s.sect.starts_with("__swift") && s.sect != "__swift5_reflstr"))
    };
    let block_starts = |s: &SectSlice, extra: Vec<u64>| -> Vec<u64> {
        let mut starts = extra;
        starts.push(s.vmaddr);
        starts.retain(|&a| a >= s.vmaddr && a < s.vmaddr + s.size as u64);
        starts.sort_unstable();
        starts.dedup();
        let name_of = |a: u64| {
            sym_by_addr
                .get(&a)
                .map(|(n, _)| n.trim_start_matches('_').to_string())
                .unwrap_or_default()
        };
        let mut kept: Vec<u64> = Vec::with_capacity(starts.len());
        for a in starts {
            let n = name_of(a);
            let merge = n.starts_with("$s")
                && n.ends_with('N')
                && kept
                    .last()
                    .map(|&prev| a - prev <= 16 && name_of(prev).ends_with("Mf"))
                    .unwrap_or(false);
            if !merge {
                kept.push(a);
            }
        }
        kept
    };

    let mut got_ranges = Vec::new();
    let mut data_blocks: Vec<DataBlock> = Vec::new();
    let mut selrefs_ranges = Vec::new();
    let mut methname_ranges = Vec::new();

    for s in ctx.sects {
        if s.sect == "__objc_methname" && s.size > 0 {
            methname_ranges.push((s.vmaddr, s.vmaddr.saturating_add(s.size as u64)));
        } else if s.sect == "__objc_selrefs" {
            selrefs_ranges.push((s.fileoff, s.fileoff + s.size));
            let cnt = (s.size / 8).min(262_144);
            for i in 0..cnt {
                let p = s.fileoff + i * 8;
                let slot_vm = s.vmaddr + (i as u64) * 8;
                let target = ctx.chained_rebases.get(&slot_vm).copied().or_else(|| {
                    let raw_p = u64::from_le_bytes(ctx.slice[p..p + 8].try_into().unwrap());
                    resolve_ptr_vm(
                        raw_p,
                        ctx.text_vmaddr,
                        ctx.is_arm64e,
                        ctx.segs,
                        ctx.slice.len(),
                    )
                });
                if let Some(tvm) = target
                    && let Some(foff) = map_vm_to_file(tvm, ctx.segs, ctx.slice.len())
                    && let Some(sel) = read_cstr_at(ctx.slice, foff)
                {
                    local_referenced_sels.insert(sel.to_string());
                }
            }
        } else if s.sect == "__got" || s.sect == "__auth_got" || s.sect == "__la_symbol_ptr" {
            got_ranges.push((s.vmaddr, s.vmaddr.saturating_add(s.size as u64)));
        } else if is_swift_rel_text_sect(s) && s.size >= 4 {
            let starts = block_starts(
                s,
                data_sym_starts_by_sect
                    .remove(&s.index_1based)
                    .unwrap_or_default(),
            );
            let sect_end = s.vmaddr + s.size as u64;
            let is_mangled = s.sect == "__swift5_typeref";
            for bi in 0..starts.len() {
                let b_start = starts[bi];
                let b_end = starts
                    .get(bi + 1)
                    .copied()
                    .unwrap_or(sect_end)
                    .min(sect_end);
                let b_foff = s.fileoff + (b_start - s.vmaddr) as usize;
                let b_len = (b_end - b_start) as usize;
                let mut targets = Vec::new();
                if is_mangled {
                    let mut i = 0usize;
                    while i + 5 <= b_len {
                        let b = ctx.slice[b_foff + i];
                        if b == 0xff
                            && i + 6 <= b_len
                            && let Some(t) =
                                ctx.rel_edge(fn_start_set, b_start + i as u64 + 2, b_foff + i + 2)
                        {
                            targets.push(t);
                            i += 6;
                            continue;
                        }
                        if (0x01..=0x17).contains(&b) {
                            if let Some(t) =
                                ctx.rel_edge(fn_start_set, b_start + i as u64 + 1, b_foff + i + 1)
                            {
                                targets.push(t);
                            }
                            i += 5;
                        } else {
                            i += 1;
                        }
                    }
                } else {
                    let first = ((b_start + 3) & !3) - b_start;
                    let mut i = first as usize;
                    while i + 4 <= b_len {
                        if let Some(t) = ctx.rel_edge(fn_start_set, b_start + i as u64, b_foff + i)
                        {
                            targets.push(t);
                        }
                        i += 4;
                    }
                }
                if !targets.is_empty() {
                    data_blocks.push(DataBlock {
                        start_vm: b_start,
                        end_vm: b_end,
                        targets,
                    });
                }
            }
        } else if (s.sect == "__const" || s.sect == "__data") && s.size >= 8 {
            let starts = block_starts(
                s,
                data_sym_starts_by_sect
                    .remove(&s.index_1based)
                    .unwrap_or_default(),
            );
            let sect_end = s.vmaddr + s.size as u64;
            for bi in 0..starts.len() {
                let b_start = starts[bi];
                let b_end = starts
                    .get(bi + 1)
                    .copied()
                    .unwrap_or(sect_end)
                    .min(sect_end);
                let b_foff = s.fileoff + (b_start - s.vmaddr) as usize;
                let b_len = (b_end - b_start) as usize;
                let mut targets = Vec::new();
                for word_i in 0..(b_len / 8) {
                    let slot_vm = b_start + (word_i as u64) * 8;
                    if let Some(&tvm) = ctx.chained_rebases.get(&slot_vm) {
                        targets.push(tvm);
                    } else if ctx.chained_rebases.is_empty()
                        && b_foff + word_i * 8 + 8 <= ctx.slice.len()
                    {
                        let raw_p = u64::from_le_bytes(
                            ctx.slice[b_foff + word_i * 8..b_foff + word_i * 8 + 8]
                                .try_into()
                                .unwrap(),
                        );
                        if let Some(tvm) = resolve_ptr_vm(
                            raw_p,
                            ctx.text_vmaddr,
                            ctx.is_arm64e,
                            ctx.segs,
                            ctx.slice.len(),
                        ) {
                            targets.push(tvm);
                        }
                    }
                }
                if !ctx.chained_slots.is_empty() {
                    let mut i = 0usize;
                    while i + 4 <= b_len {
                        let w_vm = b_start + i as u64;
                        let slot = w_vm & !7;
                        if !ctx.chained_slots.contains(&slot)
                            && let Some(t) = ctx.rel_edge(fn_start_set, w_vm, b_foff + i)
                        {
                            targets.push(t);
                        }
                        i += 4;
                    }
                }
                if !targets.is_empty() {
                    data_blocks.push(DataBlock {
                        start_vm: b_start,
                        end_vm: b_end,
                        targets,
                    });
                }
            }
        }
    }

    if ctx.is_arm64 {
        for s in ctx.sects {
            if matches!(s.sect.as_str(), "__stubs" | "__auth_stubs" | "__objc_stubs") && s.size >= 4
            {
                let Some(stub_code) = ctx.slice.get(s.fileoff..s.fileoff.saturating_add(s.size))
                else {
                    continue;
                };
                let sym_starts = data_sym_starts_by_sect
                    .remove(&s.index_1based)
                    .unwrap_or_default();
                let entries = crate::arm64::split_arm64_stub_entries(
                    stub_code,
                    s.vmaddr,
                    s.reserved2,
                    &sym_starts,
                );
                let is_objc_stubs = s.sect == "__objc_stubs";
                for (stub_vm, stub_len) in entries {
                    let Some(rel_vm) = stub_vm.checked_sub(s.vmaddr) else {
                        continue;
                    };
                    let Some(stub_foff) = s.fileoff.checked_add(rel_vm as usize) else {
                        continue;
                    };
                    let mut targets = Vec::new();
                    disassemble_arm64_edges_mode(
                        ctx.slice,
                        stub_vm,
                        stub_foff,
                        stub_len,
                        ctx.text_vmaddr,
                        ctx.is_arm64e,
                        ctx.segs,
                        &got_ranges,
                        ctx.chained_rebases,
                        true,
                        &mut targets,
                    );
                    if is_objc_stubs {
                        for &t in &targets {
                            if methname_ranges.iter().any(|&(ms, me)| t >= ms && t < me)
                                && let Some(mfoff) = map_vm_to_file(t, ctx.segs, ctx.slice.len())
                                && let Some(sel) = read_cstr_at(ctx.slice, mfoff)
                            {
                                local_referenced_sels.insert(sel.to_string());
                            }
                        }
                    }
                    if !targets.is_empty() {
                        data_blocks.push(DataBlock {
                            start_vm: stub_vm,
                            end_vm: stub_vm.saturating_add(stub_len as u64),
                            targets,
                        });
                    }
                }
            }
        }
    }
    data_blocks.sort_by_key(|b| b.start_vm);

    DataBlocksResult {
        got_ranges,
        data_blocks,
        selrefs_ranges,
    }
}

struct SwiftTypesMetadata {
    swift_types: Vec<SwiftTypeRecord>,
    swift_type_idx_by_desc: HashMap<u64, usize>,
    swift_type_idx_by_access_fn: HashMap<u64, usize>,
}

fn collect_swift_types_and_conformances(ctx: &ReachabilitySliceCtx<'_>) -> SwiftTypesMetadata {
    let mut swift_types: Vec<SwiftTypeRecord> = Vec::new();
    let mut swift_type_idx_by_desc: HashMap<u64, usize> = HashMap::new();
    let mut swift_type_idx_by_access_fn: HashMap<u64, usize> = HashMap::new();

    for s in ctx.sects {
        if s.sect == "__swift5_types" && s.size >= 4 {
            for i in 0..(s.size / 4).min(131_072) {
                let f_vm = s.vmaddr + (i as u64) * 4;
                let f_foff = s.fileoff + i * 4;
                let Some(desc_vm) = resolve_swift_rel_indirectable(
                    ctx.slice,
                    f_vm,
                    f_foff,
                    ctx.text_vmaddr,
                    ctx.is_arm64e,
                    ctx.segs,
                    ctx.chained_rebases,
                ) else {
                    continue;
                };
                if swift_type_idx_by_desc.contains_key(&desc_vm) {
                    continue;
                }
                let Some(desc_foff) = map_vm_to_file(desc_vm, ctx.segs, ctx.slice.len()) else {
                    continue;
                };
                if desc_foff + 16 > ctx.slice.len() {
                    continue;
                }
                let flags =
                    u32::from_le_bytes(ctx.slice[desc_foff..desc_foff + 4].try_into().unwrap());
                let kind = flags & 0x1f;
                if kind != SWIFT_KIND_CLASS && kind != SWIFT_KIND_STRUCT && kind != SWIFT_KIND_ENUM
                {
                    continue;
                }

                let Some(name_vm) = resolve_swift_rel_direct(ctx.slice, desc_vm + 8, desc_foff + 8)
                else {
                    continue;
                };
                let Some(name_foff) = map_vm_to_file(name_vm, ctx.segs, ctx.slice.len()) else {
                    continue;
                };
                let Some(type_name) = read_cstr_at(ctx.slice, name_foff) else {
                    continue;
                };
                if type_name.starts_with('_') || type_name.starts_with('$') {
                    continue;
                }

                let mut module_name = String::new();
                if let Some(parent_vm) = resolve_swift_rel_indirectable(
                    ctx.slice,
                    desc_vm + 4,
                    desc_foff + 4,
                    ctx.text_vmaddr,
                    ctx.is_arm64e,
                    ctx.segs,
                    ctx.chained_rebases,
                ) && let Some(p_foff) = map_vm_to_file(parent_vm, ctx.segs, ctx.slice.len())
                    && p_foff + 12 <= ctx.slice.len()
                {
                    let p_flags =
                        u32::from_le_bytes(ctx.slice[p_foff..p_foff + 4].try_into().unwrap());
                    if (p_flags & 0x1f) == SWIFT_KIND_MODULE
                        && let Some(mn_vm) =
                            resolve_swift_rel_direct(ctx.slice, parent_vm + 8, p_foff + 8)
                        && let Some(mn_foff) = map_vm_to_file(mn_vm, ctx.segs, ctx.slice.len())
                        && let Some(mn) = read_cstr_at(ctx.slice, mn_foff)
                    {
                        module_name = mn.to_string();
                    }
                }

                let access_fn_vm =
                    resolve_swift_rel_direct(ctx.slice, desc_vm + 12, desc_foff + 12)
                        .filter(|&vm| vm >= ctx.text_sect.vmaddr && vm < ctx.text_sect_end);

                let mut field_targets = Vec::new();
                if desc_foff + 20 <= ctx.slice.len()
                    && let Some(fmd_vm) =
                        resolve_swift_rel_direct(ctx.slice, desc_vm + 16, desc_foff + 16)
                {
                    field_targets.push(fmd_vm);
                }

                let qualified_name = if module_name.is_empty() {
                    type_name.to_string()
                } else {
                    format!("{module_name}.{type_name}")
                };

                let idx = swift_types.len();
                swift_type_idx_by_desc.insert(desc_vm, idx);
                if let Some(afn) = access_fn_vm {
                    swift_type_idx_by_access_fn.insert(afn, idx);
                }
                swift_types.push(SwiftTypeRecord {
                    desc_vm,
                    module_name,
                    type_name: type_name.to_string(),
                    qualified_name,
                    access_fn_vm,
                    conformance_targets: field_targets,
                    is_root_protocol: false,
                });
            }
        }
    }

    for s in ctx.sects {
        if s.sect == "__swift5_proto" && s.size >= 4 {
            for i in 0..(s.size / 4).min(131_072) {
                let f_vm = s.vmaddr + (i as u64) * 4;
                let f_foff = s.fileoff + i * 4;
                let Some(conf_vm) = resolve_swift_rel_direct(ctx.slice, f_vm, f_foff) else {
                    continue;
                };
                let Some(conf_foff) = map_vm_to_file(conf_vm, ctx.segs, ctx.slice.len()) else {
                    continue;
                };
                if conf_foff + 16 > ctx.slice.len() {
                    continue;
                }
                let flags = u32::from_le_bytes(
                    ctx.slice[conf_foff + 12..conf_foff + 16]
                        .try_into()
                        .unwrap(),
                );
                let type_ref_kind = (flags >> 3) & 0x7;
                let type_desc_vm = if type_ref_kind == 0 {
                    resolve_swift_rel_direct(ctx.slice, conf_vm + 4, conf_foff + 4)
                } else if type_ref_kind == 1 {
                    resolve_swift_rel_indirectable(
                        ctx.slice,
                        conf_vm + 4,
                        conf_foff + 4,
                        ctx.text_vmaddr,
                        ctx.is_arm64e,
                        ctx.segs,
                        ctx.chained_rebases,
                    )
                } else {
                    None
                };

                let mut is_entry_proto = false;
                if let Some(proto_vm) = resolve_swift_rel_indirectable(
                    ctx.slice,
                    conf_vm,
                    conf_foff,
                    ctx.text_vmaddr,
                    ctx.is_arm64e,
                    ctx.segs,
                    ctx.chained_rebases,
                ) && let Some(p_foff) = map_vm_to_file(proto_vm, ctx.segs, ctx.slice.len())
                    && p_foff + 12 <= ctx.slice.len()
                    && let Some(pn_vm) =
                        resolve_swift_rel_direct(ctx.slice, proto_vm + 8, p_foff + 8)
                    && let Some(pn_foff) = map_vm_to_file(pn_vm, ctx.segs, ctx.slice.len())
                    && let Some(pname) = read_cstr_at(ctx.slice, pn_foff)
                    && matches!(
                        pname,
                        "App"
                            | "Scene"
                            | "Widget"
                            | "WidgetBundle"
                            | "AppIntent"
                            | "UIApplicationDelegate"
                            | "NSApplicationDelegate"
                    )
                {
                    is_entry_proto = true;
                }

                let witness_vm = resolve_swift_rel_direct(ctx.slice, conf_vm + 8, conf_foff + 8);
                if let Some(td_vm) = type_desc_vm
                    && let Some(&t_idx) = swift_type_idx_by_desc.get(&td_vm)
                {
                    if is_entry_proto {
                        swift_types[t_idx].is_root_protocol = true;
                    }
                    if let Some(w_vm) = witness_vm {
                        swift_types[t_idx].conformance_targets.push(w_vm);
                    }
                }
            }
        }
    }

    SwiftTypesMetadata {
        swift_types,
        swift_type_idx_by_desc,
        swift_type_idx_by_access_fn,
    }
}

fn collect_reachability_entry_roots(
    ctx: &ReachabilitySliceCtx<'_>,
    main_entry_off: Option<u64>,
    funcs: &[FuncInterval],
    swift_types: &[SwiftTypeRecord],
    selrefs_ranges: &[(usize, usize)],
) -> (Vec<u64>, Vec<(String, u64)>) {
    let mut unconditional_root_addrs: Vec<u64> = Vec::new();
    let mut conditional_objc_method_imps: Vec<(String, u64)> = Vec::new();
    if let Some(eoff) = main_entry_off {
        unconditional_root_addrs.push(ctx.text_vmaddr.saturating_add(eoff));
    }

    for f in funcs {
        let r = f.raw_name.as_str();
        if r == "_main"
            || r == "main"
            || r.contains("$main")
            || r.ends_with("mainyyFZ")
            || (r.starts_with("+[") && r.ends_with(" load]"))
            || r.contains("_GLOBAL__sub_I_")
            || r.contains("__cxx_global_var_init")
        {
            unconditional_root_addrs.push(f.start_vm);
        }
    }

    for s in ctx.sects {
        let stype = s.flags & 0xff;
        if stype == S_INIT_FUNC_OFFSETS || s.sect == "__init_offsets" {
            for i in 0..(s.size / 4) {
                let p = s.fileoff + i * 4;
                let rel = u32::from_le_bytes(ctx.slice[p..p + 4].try_into().unwrap()) as u64;
                unconditional_root_addrs.push(ctx.text_vmaddr.saturating_add(rel));
            }
        } else if stype == S_MOD_INIT_FUNC_POINTERS || s.sect == "__mod_init_func" {
            for i in 0..(s.size / 8) {
                let p = s.fileoff + i * 8;
                let slot_vm = s.vmaddr + (i as u64) * 8;
                let target = ctx.chained_rebases.get(&slot_vm).copied().or_else(|| {
                    let rp = u64::from_le_bytes(ctx.slice[p..p + 8].try_into().unwrap());
                    resolve_ptr_vm(
                        rp,
                        ctx.text_vmaddr,
                        ctx.is_arm64e,
                        ctx.segs,
                        ctx.slice.len(),
                    )
                });
                if let Some(tvm) = target {
                    unconditional_root_addrs.push(tvm);
                }
            }
        } else if (s.sect == "__objc_classlist" || s.sect == "__objc_nlclslist") && s.size >= 8 {
            let is_nonlazy = s.sect == "__objc_nlclslist";
            for i in 0..(s.size / 8).min(262_144) {
                let p = s.fileoff + i * 8;
                let slot_vm = s.vmaddr + (i as u64) * 8;
                let cls_vm = ctx.chained_rebases.get(&slot_vm).copied().or_else(|| {
                    let rp = u64::from_le_bytes(ctx.slice[p..p + 8].try_into().unwrap());
                    resolve_ptr_vm(
                        rp,
                        ctx.text_vmaddr,
                        ctx.is_arm64e,
                        ctx.segs,
                        ctx.slice.len(),
                    )
                });
                let Some(cvm) = cls_vm else { continue };
                let Some(cfoff) = map_vm_to_file(cvm, ctx.segs, ctx.slice.len()) else {
                    continue;
                };
                if cfoff + 40 > ctx.slice.len() {
                    continue;
                }
                for (ptr_off, force_live) in [(32usize, false), (0usize, is_nonlazy)] {
                    let obj_vm = if ptr_off == 32 {
                        Some(cvm)
                    } else {
                        ctx.chained_rebases.get(&cvm).copied().or_else(|| {
                            let rp =
                                u64::from_le_bytes(ctx.slice[cfoff..cfoff + 8].try_into().unwrap());
                            resolve_ptr_vm(
                                rp,
                                ctx.text_vmaddr,
                                ctx.is_arm64e,
                                ctx.segs,
                                ctx.slice.len(),
                            )
                        })
                    };
                    let Some(ovm) = obj_vm else { continue };
                    let Some(ofoff) = map_vm_to_file(ovm, ctx.segs, ctx.slice.len()) else {
                        continue;
                    };
                    if ofoff + 40 > ctx.slice.len() {
                        continue;
                    }
                    let ro_vm = ctx
                        .chained_rebases
                        .get(&(ovm + 32))
                        .map(|&v| v & !0x7)
                        .or_else(|| {
                            let rp = u64::from_le_bytes(
                                ctx.slice[ofoff + 32..ofoff + 40].try_into().unwrap(),
                            ) & !0x7;
                            resolve_ptr_vm(
                                rp,
                                ctx.text_vmaddr,
                                ctx.is_arm64e,
                                ctx.segs,
                                ctx.slice.len(),
                            )
                        });
                    let Some(rvm) = ro_vm else { continue };
                    let Some(rfoff) = map_vm_to_file(rvm, ctx.segs, ctx.slice.len()) else {
                        continue;
                    };
                    if rfoff + 40 > ctx.slice.len() {
                        continue;
                    }
                    let ml_vm = ctx.chained_rebases.get(&(rvm + 32)).copied().or_else(|| {
                        let rp = u64::from_le_bytes(
                            ctx.slice[rfoff + 32..rfoff + 40].try_into().unwrap(),
                        );
                        resolve_ptr_vm(
                            rp,
                            ctx.text_vmaddr,
                            ctx.is_arm64e,
                            ctx.segs,
                            ctx.slice.len(),
                        )
                    });
                    if let Some(mvm) = ml_vm
                        && let Some(mfoff) = map_vm_to_file(mvm, ctx.segs, ctx.slice.len())
                    {
                        ctx.collect_objc_method_imps(
                            mvm,
                            mfoff,
                            force_live,
                            selrefs_ranges,
                            &mut unconditional_root_addrs,
                            &mut conditional_objc_method_imps,
                        );
                    }
                }
            }
        }
    }

    for st in swift_types {
        if st.is_root_protocol {
            unconditional_root_addrs.push(st.desc_vm);
            if let Some(afn) = st.access_fn_vm {
                unconditional_root_addrs.push(afn);
            }
            for &ct in &st.conformance_targets {
                unconditional_root_addrs.push(ct);
            }
        }
    }

    (unconditional_root_addrs, conditional_objc_method_imps)
}

/// Extract compact ARM64 Call-Graph, `LC_DYLD_CHAINED_FIXUPS` Data-Graph, and Swift 5 Metadata graph
/// from a single Mach-O slice without retaining raw binary bytes (`O(single_entry)` streaming safe!).
pub fn extract_macho_reachability_graph(raw: &[u8]) -> Option<MachoReachabilityGraph> {
    let slice = select_preferred_macho_slice_64(raw)?;
    let layout = parse_reachability_macho_layout(slice)?;
    let text_sect = layout
        .sects
        .iter()
        .find(|s| s.seg == "__TEXT" && s.sect == "__text")?
        .clone();
    if text_sect.size < 4 {
        return None;
    }
    let text_sect_end = text_sect.vmaddr.saturating_add(text_sect.size as u64);

    let (chained_rebases, chained_slots) = if let Some((doff, dsz)) = layout.chained_cmd {
        parse_chained_fixups(
            slice,
            doff,
            dsz,
            layout.text_vmaddr,
            &layout.segs_all_cmd_order,
        )
    } else {
        (HashMap::new(), HashSet::new())
    };

    let mut symtab_info = scan_reachability_symtab(slice, layout.symtab, text_sect.index_1based);
    let funcs = build_text_func_intervals(
        slice,
        layout.text_vmaddr,
        &text_sect,
        layout.fn_starts_cmd,
        &symtab_info.sym_by_addr,
    )?;
    let fn_start_set: HashSet<u64> = funcs.iter().map(|f| f.start_vm).collect();

    let ctx = ReachabilitySliceCtx {
        slice,
        is_arm64: layout.is_arm64,
        is_arm64e: layout.is_arm64e,
        text_vmaddr: layout.text_vmaddr,
        text_sect: &text_sect,
        text_sect_end,
        segs: &layout.segs,
        sects: &layout.sects,
        chained_rebases: &chained_rebases,
        chained_slots: &chained_slots,
    };

    let data_res = collect_data_blocks_and_stubs(
        &ctx,
        &fn_start_set,
        &symtab_info.sym_by_addr,
        &mut symtab_info.data_sym_starts_by_sect,
        &mut symtab_info.local_referenced_sels,
    );
    let swift_meta = collect_swift_types_and_conformances(&ctx);

    let mut fn_edges: Vec<Vec<u64>> = vec![Vec::new(); funcs.len()];
    if layout.is_arm64 {
        for (idx, f) in funcs.iter().enumerate() {
            let fn_foff = text_sect.fileoff + (f.start_vm - text_sect.vmaddr) as usize;
            let fn_len = (f.end_vm - f.start_vm) as usize;
            disassemble_arm64_edges(
                slice,
                f.start_vm,
                fn_foff,
                fn_len,
                layout.text_vmaddr,
                layout.is_arm64e,
                &layout.segs,
                &data_res.got_ranges,
                &chained_rebases,
                &mut fn_edges[idx],
            );
        }
    }

    let (unconditional_root_addrs, conditional_objc_method_imps) = collect_reachability_entry_roots(
        &ctx,
        layout.main_entry_off,
        &funcs,
        &swift_meta.swift_types,
        &data_res.selrefs_ranges,
    );

    let exported_trie_addrs: Vec<u64> = layout
        .export_trie_cmd
        .and_then(|(doff, dsz)| slice.get(doff..doff.saturating_add(dsz)))
        .map(decode_export_trie)
        .unwrap_or_default()
        .into_iter()
        .map(|off| layout.text_vmaddr.saturating_add(off))
        .filter(|&a| a >= text_sect.vmaddr && a < text_sect_end)
        .collect();

    Some(MachoReachabilityGraph {
        is_arm64: layout.is_arm64,
        is_dylib_or_bundle: layout.is_dylib_or_bundle,
        exported_trie_addrs,
        funcs,
        fn_edges,
        data_blocks: data_res.data_blocks,
        swift_types: swift_meta.swift_types,
        swift_type_idx_by_desc: swift_meta.swift_type_idx_by_desc,
        swift_type_idx_by_access_fn: swift_meta.swift_type_idx_by_access_fn,
        unconditional_root_addrs,
        conditional_objc_method_imps,
        local_referenced_sels: symtab_info.local_referenced_sels,
    })
}
