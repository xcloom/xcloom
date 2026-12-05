use crate::dead_strip::DeadFunctionEntry;
use crate::symbols::{demangle_symbol, select_preferred_macho_slice_64};
use std::collections::{HashMap, HashSet, VecDeque};

const LC_SYMTAB: u32 = 0x02;
const LC_SEGMENT_64: u32 = 0x19;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_MAIN: u32 = 0x8000_0028;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;

const S_MOD_INIT_FUNC_POINTERS: u32 = 0x09;
const S_INIT_FUNC_OFFSETS: u32 = 0x16;
const SMALL_METHOD_LIST_FLAG: u32 = 0x8000_0000;

// Swift TypeContextDescriptorFlags low 5 bits (`ContextDescriptorKind`)
const SWIFT_KIND_MODULE: u32 = 0;
const SWIFT_KIND_CLASS: u32 = 16;
const SWIFT_KIND_STRUCT: u32 = 17;
const SWIFT_KIND_ENUM: u32 = 18;

#[derive(Debug, Default, Clone)]
pub struct ReachabilitySummary {
    pub total_functions: usize,
    pub reachable_functions: usize,
    pub dead_function_count: usize,
    pub reclaimable_code_bytes: u64,
    /// Candidates whose only escape hatch is an indirect call the scanner did not model.
    pub medium_confidence_count: usize,
    pub medium_confidence_bytes: u64,
    pub dead_functions: Vec<DeadFunctionEntry>,
    pub dead_swift_type_count: usize,
    pub dead_swift_types: Vec<String>,
}

#[derive(Clone, Copy)]
struct SegRange {
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
}

#[derive(Clone)]
struct SectSlice {
    index_1based: u8,
    seg: String,
    sect: String,
    vmaddr: u64,
    fileoff: usize,
    size: usize,
    flags: u32,
    reserved2: u32,
}

#[derive(Clone)]
struct FuncInterval {
    start_vm: u64,
    end_vm: u64,
    raw_name: String,
    display_name: String,
    has_symtab_name: bool,
    is_external_export: bool,
}

#[derive(Clone)]
struct DataBlock {
    start_vm: u64,
    end_vm: u64,
    targets: Vec<u64>,
}

#[derive(Clone)]
pub struct MachoReachabilityGraph {
    is_arm64: bool,
    is_dylib_or_bundle: bool,
    funcs: Vec<FuncInterval>,
    fn_edges: Vec<Vec<u64>>,
    data_blocks: Vec<DataBlock>,
    swift_types: Vec<SwiftTypeRecord>,
    swift_type_idx_by_desc: HashMap<u64, usize>,
    swift_type_idx_by_access_fn: HashMap<u64, usize>,
    unconditional_root_addrs: Vec<u64>,
    /// Addresses in the dyld export trie: what `dlsym` can find at run time.
    exported_trie_addrs: Vec<u64>,
    conditional_objc_method_imps: Vec<(String, u64)>,
    local_referenced_sels: HashSet<String>,
}
impl MachoReachabilityGraph {
    /// Name the functions the binary's symbol table leaves unnamed (`sub_<addr>`) with the name
    /// `lookup` returns for their start address (a dSYM: DWARF subprogram, demangled). Returns
    /// how many functions got a name.
    pub fn name_unnamed_functions(&mut self, lookup: impl Fn(u64) -> Option<String>) -> usize {
        let mut named = 0;
        for f in self.funcs.iter_mut().filter(|f| !f.has_symtab_name) {
            if let Some(name) = lookup(f.start_vm) {
                f.raw_name = name.clone();
                f.display_name = name;
                f.has_symtab_name = true;
                named += 1;
            }
        }
        named
    }
}

#[derive(Clone)]
struct SwiftTypeRecord {
    desc_vm: u64,
    module_name: String,
    type_name: String,
    qualified_name: String,
    access_fn_vm: Option<u64>,
    conformance_targets: Vec<u64>,
    is_root_protocol: bool,
}

fn cstr_fixed(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn read_cstr_at(slice: &[u8], off: usize) -> Option<&str> {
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

fn map_vm_to_file(vm: u64, segs: &[SegRange], slice_len: usize) -> Option<usize> {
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

fn resolve_ptr_vm(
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
fn decode_export_trie(trie: &[u8]) -> Vec<u64> {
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
fn parse_chained_fixup_rebases(
    slice: &[u8],
    dataoff: usize,
    datasize: usize,
    text_vmaddr: u64,
    segs_in_cmd_order: &[SegRange],
) -> HashMap<u64, u64> {
    parse_chained_fixups(slice, dataoff, datasize, text_vmaddr, segs_in_cmd_order).0
}

/// Parse `LC_DYLD_CHAINED_FIXUPS`: `(rebases slot -> target, every fixup slot incl. binds)`.
fn parse_chained_fixups(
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
fn resolve_swift_rel_indirectable(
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

fn resolve_swift_rel_direct(slice: &[u8], field_vm: u64, field_foff: usize) -> Option<u64> {
    if field_foff + 4 > slice.len() {
        return None;
    }
    let rel = i32::from_le_bytes(slice[field_foff..field_foff + 4].try_into().unwrap());
    if rel == 0 {
        return None;
    }
    Some((field_vm as i64).wrapping_add(rel as i64) as u64)
}

fn is_apple_lifecycle_sel(sel: &str) -> bool {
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

fn is_compiler_runtime_helper(raw_sym: &str, demangled: &str) -> bool {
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
fn disassemble_arm64_edges(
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
fn disassemble_arm64_edges_mode(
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

/// Extract compact ARM64 Call-Graph, `LC_DYLD_CHAINED_FIXUPS` Data-Graph, and Swift 5 Metadata graph
/// from a single Mach-O slice without retaining raw binary bytes (`O(single_entry)` streaming safe!).
pub fn extract_macho_reachability_graph(raw: &[u8]) -> Option<MachoReachabilityGraph> {
    let slice = select_preferred_macho_slice_64(raw)?;
    let cputype = u32::from_le_bytes(slice[4..8].try_into().ok()?);
    let cpusubtype = u32::from_le_bytes(slice[8..12].try_into().ok()?) & 0x00ff_ffff;
    let filetype = u32::from_le_bytes(slice[12..16].try_into().ok()?);
    let ncmds = u32::from_le_bytes(slice[16..20].try_into().ok()?) as usize;

    let is_arm64 = cputype == 0x0100_000c;
    let is_arm64e = is_arm64 && cpusubtype == 2;
    let is_dylib_or_bundle = filetype == 0x06 || filetype == 0x08;

    let mut segs_all_cmd_order = Vec::new();
    let mut segs = Vec::new();
    let mut sects = Vec::new();
    let mut text_vmaddr = 0x1_0000_0000u64;
    let mut sect_idx_counter: u8 = 0;

    let mut symoff = 0usize;
    let mut nsyms = 0usize;
    let mut stroff = 0usize;
    let mut strsize = 0usize;
    let mut fn_starts_cmd: Option<(usize, usize)> = None;
    let mut chained_cmd: Option<(usize, usize)> = None;
    let mut export_trie_cmd: Option<(usize, usize)> = None;
    let mut main_entry_off: Option<u64> = None;

    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > slice.len() {
            break;
        }
        let cmd = u32::from_le_bytes(slice[off..off + 4].try_into().ok()?);
        let cmdsize = u32::from_le_bytes(slice[off + 4..off + 8].try_into().ok()?) as usize;
        if cmdsize < 8 || off + cmdsize > slice.len() {
            break;
        }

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
                symoff = u32::from_le_bytes(slice[off + 8..off + 12].try_into().ok()?) as usize;
                nsyms = u32::from_le_bytes(slice[off + 12..off + 16].try_into().ok()?) as usize;
                stroff = u32::from_le_bytes(slice[off + 16..off + 20].try_into().ok()?) as usize;
                strsize = u32::from_le_bytes(slice[off + 20..off + 24].try_into().ok()?) as usize;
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
        off += cmdsize;
    }

    let text_sect = sects
        .iter()
        .find(|s| s.seg == "__TEXT" && s.sect == "__text")?
        .clone();
    if text_sect.size < 4 {
        return None;
    }
    let text_sect_end = text_sect.vmaddr.saturating_add(text_sect.size as u64);

    let (chained_rebases, chained_slots) = if let Some((doff, dsz)) = chained_cmd {
        parse_chained_fixups(slice, doff, dsz, text_vmaddr, &segs_all_cmd_order)
    } else {
        (HashMap::new(), HashSet::new())
    };

    // Parse LC_SYMTAB defined symbols & collect local ObjC selector refs
    let mut sym_by_addr: HashMap<u64, (String, bool)> = HashMap::new(); // vmaddr -> (raw_name, is_external_export)
    let mut data_sym_starts_by_sect: HashMap<u8, Vec<u64>> = HashMap::new();
    let mut local_referenced_sels: HashSet<String> = HashSet::new();

    if symoff > 0
        && symoff.saturating_add(nsyms.saturating_mul(16)) <= slice.len()
        && stroff.saturating_add(strsize) <= slice.len()
    {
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
                if n_sect != text_sect.index_1based {
                    data_sym_starts_by_sect
                        .entry(n_sect)
                        .or_default()
                        .push(n_val);
                }
            }
        }
    }

    // Build sorted `[start_vm, end_vm)` function intervals in `__TEXT,__text`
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
    if funcs.is_empty() {
        return None;
    }

    // Swift 32-bit relative pointers (`field_vm + i32`, bit 0 = indirect through a GOT slot) are
    // edges just like absolute pointers. A relative target inside `__text` must be an exact
    // function start (Swift never points into the middle of a function), which keeps numeric
    // constants that happen to look like offsets from inventing edges.
    let fn_start_set: HashSet<u64> = funcs.iter().map(|f| f.start_vm).collect();
    let rel_edge = |field_vm: u64, field_foff: usize| -> Option<u64> {
        let raw = slice.get(field_foff..field_foff + 4)?;
        let rel = i32::from_le_bytes(raw.try_into().ok()?);
        if rel == 0 {
            return None;
        }
        let t = (field_vm as i64).wrapping_add(rel as i64) as u64;
        let target = if t & 1 == 1 {
            let slot = t & !1;
            if let Some(&local) = chained_rebases.get(&slot) {
                // Indirect through a pointer slot that dyld rebases to a local target.
                local
            } else if chained_slots.contains(&slot) {
                // Indirect through a bind: the target lives in another image.
                return None;
            } else {
                // Not a pointer slot: bit 0 is a tag (e.g. resilient associated-conformance
                // entries point at a `0xFF` record with the low bit set).
                slot
            }
        } else {
            t
        };
        map_vm_to_file(target, &segs, slice.len())?;
        if target >= text_sect.vmaddr && target < text_sect_end && !fn_start_set.contains(&target) {
            return None;
        }
        Some(target)
    };
    let is_swift_rel_text_sect = |s: &SectSlice| {
        s.seg == "__TEXT"
            && (s.sect == "__const"
                || s.sect == "__constg_swiftt"
                || (s.sect.starts_with("__swift") && s.sect != "__swift5_reflstr"))
    };
    let is_mangled_name_sect = |s: &SectSlice| s.sect == "__swift5_typeref";
    let block_starts = |s: &SectSlice, extra: Vec<u64>| -> Vec<u64> {
        let mut starts = extra;
        starts.push(s.vmaddr);
        starts.retain(|&a| a >= s.vmaddr && a < s.vmaddr + s.size as u64);
        starts.sort_unstable();
        starts.dedup();
        // `$s...N` (direct type metadata) sits 8/16 bytes into `$s...Mf` (full metadata, whose
        // first word is the value witness table): keep them one block so referencing the
        // metadata reaches its value witnesses.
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

    // Collect GOT ranges & build DataBlock nodes for `__const` / `__data` sections
    let mut got_ranges = Vec::new();
    let mut data_blocks: Vec<DataBlock> = Vec::new();
    let mut selrefs_ranges = Vec::new();
    let mut methname_ranges = Vec::new();

    for s in &sects {
        if s.sect == "__objc_methname" && s.size > 0 {
            methname_ranges.push((s.vmaddr, s.vmaddr.saturating_add(s.size as u64)));
        } else if s.sect == "__objc_selrefs" {
            selrefs_ranges.push((s.fileoff, s.fileoff + s.size));
            let cnt = (s.size / 8).min(262_144);
            for i in 0..cnt {
                let p = s.fileoff + i * 8;
                let slot_vm = s.vmaddr + (i as u64) * 8;
                let target = chained_rebases.get(&slot_vm).copied().or_else(|| {
                    let raw_p = u64::from_le_bytes(slice[p..p + 8].try_into().unwrap());
                    resolve_ptr_vm(raw_p, text_vmaddr, is_arm64e, &segs, slice.len())
                });
                if let Some(tvm) = target
                    && let Some(foff) = map_vm_to_file(tvm, &segs, slice.len())
                    && let Some(sel) = read_cstr_at(slice, foff)
                {
                    local_referenced_sels.insert(sel.to_string());
                }
            }
        } else if s.sect == "__got" || s.sect == "__auth_got" || s.sect == "__la_symbol_ptr" {
            got_ranges.push((s.vmaddr, s.vmaddr.saturating_add(s.size as u64)));
        } else if is_swift_rel_text_sect(s) && s.size >= 4 {
            // Swift metadata in `__TEXT`: type / conformance / opaque-type descriptors, witness
            // table patterns, async function pointers, field / associated-type / capture records.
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
                if is_mangled_name_sect(s) {
                    // Mangled names embed symbolic references: control byte 0x01..=0x17
                    // followed by a 4-byte relative pointer to a context descriptor.
                    // Associated-conformance records are `0xFF <kind> <i32 rel to accessor>`.
                    let mut i = 0usize;
                    while i + 5 <= b_len {
                        let b = slice[b_foff + i];
                        if b == 0xff
                            && i + 6 <= b_len
                            && let Some(t) = rel_edge(b_start + i as u64 + 2, b_foff + i + 2)
                        {
                            targets.push(t);
                            i += 6;
                            continue;
                        }
                        if (0x01..=0x17).contains(&b) {
                            if let Some(t) = rel_edge(b_start + i as u64 + 1, b_foff + i + 1) {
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
                        if let Some(t) = rel_edge(b_start + i as u64, b_foff + i) {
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
                let b_end = if bi + 1 < starts.len() {
                    starts[bi + 1].min(sect_end)
                } else {
                    sect_end
                };
                let b_foff = s.fileoff + (b_start - s.vmaddr) as usize;
                let b_len = (b_end - b_start) as usize;
                let mut targets = Vec::new();
                for word_i in 0..(b_len / 8) {
                    let slot_vm = b_start + (word_i as u64) * 8;
                    if let Some(&tvm) = chained_rebases.get(&slot_vm) {
                        targets.push(tvm);
                    } else if chained_rebases.is_empty() && b_foff + word_i * 8 + 8 <= slice.len() {
                        let raw_p = u64::from_le_bytes(
                            slice[b_foff + word_i * 8..b_foff + word_i * 8 + 8]
                                .try_into()
                                .unwrap(),
                        );
                        if let Some(tvm) =
                            resolve_ptr_vm(raw_p, text_vmaddr, is_arm64e, &segs, slice.len())
                        {
                            targets.push(tvm);
                        }
                    }
                }
                // Words that carry no dyld fixup can hold Swift relative pointers (demangling
                // caches `$s...Md`, in-place metadata caches). Only decidable when the binary
                // uses chained fixups, which list every pointer slot exactly.
                if !chained_slots.is_empty() {
                    let mut i = 0usize;
                    while i + 4 <= b_len {
                        let w_vm = b_start + i as u64;
                        let slot = w_vm & !7;
                        if !chained_slots.contains(&slot)
                            && let Some(t) = rel_edge(w_vm, b_foff + i)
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

    // Decode ARM64 trampoline sections (`__stubs`, `__auth_stubs`, `__objc_stubs`) AFTER
    // `got_ranges` and `methname_ranges` are populated so `BL <stub>` transitively reaches
    // local/rebased targets and direct `__objc_methname` selector references.
    if is_arm64 {
        for s in &sects {
            if matches!(s.sect.as_str(), "__stubs" | "__auth_stubs" | "__objc_stubs") && s.size >= 4
            {
                let Some(stub_code) = slice.get(s.fileoff..s.fileoff.saturating_add(s.size)) else {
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
                        slice,
                        stub_vm,
                        stub_foff,
                        stub_len,
                        text_vmaddr,
                        is_arm64e,
                        &segs,
                        &got_ranges,
                        &chained_rebases,
                        true,
                        &mut targets,
                    );
                    if is_objc_stubs {
                        for &t in &targets {
                            if methname_ranges.iter().any(|&(ms, me)| t >= ms && t < me)
                                && let Some(mfoff) = map_vm_to_file(t, &segs, slice.len())
                                && let Some(sel) = read_cstr_at(slice, mfoff)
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

    // Parse Swift 5 nominal type descriptors in `__TEXT,__swift5_types` and conformances in `__TEXT,__swift5_proto`
    let mut swift_types: Vec<SwiftTypeRecord> = Vec::new();
    let mut swift_type_idx_by_desc: HashMap<u64, usize> = HashMap::new();
    let mut swift_type_idx_by_access_fn: HashMap<u64, usize> = HashMap::new();

    for s in &sects {
        if s.sect == "__swift5_types" && s.size >= 4 {
            for i in 0..(s.size / 4).min(131_072) {
                let f_vm = s.vmaddr + (i as u64) * 4;
                let f_foff = s.fileoff + i * 4;
                let Some(desc_vm) = resolve_swift_rel_indirectable(
                    slice,
                    f_vm,
                    f_foff,
                    text_vmaddr,
                    is_arm64e,
                    &segs,
                    &chained_rebases,
                ) else {
                    continue;
                };
                if swift_type_idx_by_desc.contains_key(&desc_vm) {
                    continue;
                }
                let Some(desc_foff) = map_vm_to_file(desc_vm, &segs, slice.len()) else {
                    continue;
                };
                if desc_foff + 16 > slice.len() {
                    continue;
                }
                let flags = u32::from_le_bytes(slice[desc_foff..desc_foff + 4].try_into().unwrap());
                let kind = flags & 0x1f;
                if kind != SWIFT_KIND_CLASS && kind != SWIFT_KIND_STRUCT && kind != SWIFT_KIND_ENUM
                {
                    continue;
                }

                // Name at +8 (direct relative i32 -> C-string in __cstring / __swift5_reflstr)
                let Some(name_vm) = resolve_swift_rel_direct(slice, desc_vm + 8, desc_foff + 8)
                else {
                    continue;
                };
                let Some(name_foff) = map_vm_to_file(name_vm, &segs, slice.len()) else {
                    continue;
                };
                let Some(type_name) = read_cstr_at(slice, name_foff) else {
                    continue;
                };
                // Skip anonymous/compiler-synthesized types (`$s...`, `_...`)
                if type_name.starts_with('_') || type_name.starts_with('$') {
                    continue;
                }

                // Parent module descriptor at +4 (indirectable relative i32)
                let mut module_name = String::new();
                if let Some(parent_vm) = resolve_swift_rel_indirectable(
                    slice,
                    desc_vm + 4,
                    desc_foff + 4,
                    text_vmaddr,
                    is_arm64e,
                    &segs,
                    &chained_rebases,
                ) && let Some(p_foff) = map_vm_to_file(parent_vm, &segs, slice.len())
                    && p_foff + 12 <= slice.len()
                {
                    let p_flags = u32::from_le_bytes(slice[p_foff..p_foff + 4].try_into().unwrap());
                    if (p_flags & 0x1f) == SWIFT_KIND_MODULE
                        && let Some(mn_vm) =
                            resolve_swift_rel_direct(slice, parent_vm + 8, p_foff + 8)
                        && let Some(mn_foff) = map_vm_to_file(mn_vm, &segs, slice.len())
                        && let Some(mn) = read_cstr_at(slice, mn_foff)
                    {
                        module_name = mn.to_string();
                    }
                }

                // AccessFunctionPtr (`Ma`) at +12 (direct relative i32 -> `__TEXT,__text`)
                let access_fn_vm = resolve_swift_rel_direct(slice, desc_vm + 12, desc_foff + 12)
                    .filter(|&vm| vm >= text_sect.vmaddr && vm < text_sect_end);

                // Also walk Fields (`__swift5_fieldmd` at +16) -> verify readable `__swift5_reflstr` names if present
                let mut field_targets = Vec::new();
                if desc_foff + 20 <= slice.len()
                    && let Some(fmd_vm) =
                        resolve_swift_rel_direct(slice, desc_vm + 16, desc_foff + 16)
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

    // Parse `__TEXT,__swift5_proto` conformances (`ProtocolConformanceDescriptor` = 16 bytes)
    for s in &sects {
        if s.sect == "__swift5_proto" && s.size >= 4 {
            for i in 0..(s.size / 4).min(131_072) {
                let f_vm = s.vmaddr + (i as u64) * 4;
                let f_foff = s.fileoff + i * 4;
                let Some(conf_vm) = resolve_swift_rel_direct(slice, f_vm, f_foff) else {
                    continue;
                };
                let Some(conf_foff) = map_vm_to_file(conf_vm, &segs, slice.len()) else {
                    continue;
                };
                if conf_foff + 16 > slice.len() {
                    continue;
                }
                let flags =
                    u32::from_le_bytes(slice[conf_foff + 12..conf_foff + 16].try_into().unwrap());
                let type_ref_kind = (flags >> 3) & 0x7;
                let type_desc_vm = if type_ref_kind == 0 {
                    resolve_swift_rel_direct(slice, conf_vm + 4, conf_foff + 4)
                } else if type_ref_kind == 1 {
                    resolve_swift_rel_indirectable(
                        slice,
                        conf_vm + 4,
                        conf_foff + 4,
                        text_vmaddr,
                        is_arm64e,
                        &segs,
                        &chained_rebases,
                    )
                } else {
                    None
                };

                // Check protocol name if local `ProtocolDescriptor` (+0 indirectable -> +8 Name)
                let mut is_entry_proto = false;
                if let Some(proto_vm) = resolve_swift_rel_indirectable(
                    slice,
                    conf_vm,
                    conf_foff,
                    text_vmaddr,
                    is_arm64e,
                    &segs,
                    &chained_rebases,
                ) && let Some(p_foff) = map_vm_to_file(proto_vm, &segs, slice.len())
                    && p_foff + 12 <= slice.len()
                    && let Some(pn_vm) = resolve_swift_rel_direct(slice, proto_vm + 8, p_foff + 8)
                    && let Some(pn_foff) = map_vm_to_file(pn_vm, &segs, slice.len())
                    && let Some(pname) = read_cstr_at(slice, pn_foff)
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

                let witness_vm = resolve_swift_rel_direct(slice, conf_vm + 8, conf_foff + 8);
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

    // Disassemble ARM64 edges for every function in `__TEXT,__text`
    let mut fn_edges: Vec<Vec<u64>> = vec![Vec::new(); funcs.len()];
    if is_arm64 {
        for (idx, f) in funcs.iter().enumerate() {
            let fn_foff = text_sect.fileoff + (f.start_vm - text_sect.vmaddr) as usize;
            let fn_len = (f.end_vm - f.start_vm) as usize;
            disassemble_arm64_edges(
                slice,
                f.start_vm,
                fn_foff,
                fn_len,
                text_vmaddr,
                is_arm64e,
                &segs,
                &got_ranges,
                &chained_rebases,
                &mut fn_edges[idx],
            );
        }
    }

    // Collect unconditional & conditional BFS Entry Roots!
    let mut unconditional_root_addrs: Vec<u64> = Vec::new();
    let mut conditional_objc_method_imps: Vec<(String, u64)> = Vec::new();
    if let Some(eoff) = main_entry_off {
        unconditional_root_addrs.push(text_vmaddr.saturating_add(eoff));
    }

    for f in &funcs {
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

    let collect_objc_method_imps =
        |ml_vm: u64,
         ml_foff: usize,
         force_all_live: bool,
         uncond_roots: &mut Vec<u64>,
         cond_imps: &mut Vec<(String, u64)>| {
            if ml_foff + 8 > slice.len() {
                return;
            }
            let flags_ent = u32::from_le_bytes(slice[ml_foff..ml_foff + 4].try_into().unwrap());
            let cnt = (u32::from_le_bytes(slice[ml_foff + 4..ml_foff + 8].try_into().unwrap())
                as usize)
                .min(16_384);
            let is_small = (flags_ent & SMALL_METHOD_LIST_FLAG) != 0;
            if is_small {
                for i in 0..cnt {
                    let ef = ml_foff + 8 + i * 12;
                    let ev = ml_vm + 8 + (i as u64) * 12;
                    if ef + 12 > slice.len() {
                        break;
                    }
                    let name_rel = i32::from_le_bytes(slice[ef..ef + 4].try_into().unwrap());
                    let imp_rel = i32::from_le_bytes(slice[ef + 8..ef + 12].try_into().unwrap());
                    let imp_vm = (ev as i64 + 8).wrapping_add(imp_rel as i64) as u64;
                    if force_all_live {
                        uncond_roots.push(imp_vm);
                        continue;
                    }
                    let name_vm = (ev as i64).wrapping_add(name_rel as i64) as u64;
                    if let Some(tfoff) = map_vm_to_file(name_vm, &segs, slice.len()) {
                        let in_sr = selrefs_ranges
                            .iter()
                            .any(|&(a, b)| tfoff >= a && tfoff + 8 <= b);
                        let sel_opt = if in_sr {
                            let slot_vm = name_vm;
                            chained_rebases
                                .get(&slot_vm)
                                .copied()
                                .or_else(|| {
                                    let rp = u64::from_le_bytes(
                                        slice[tfoff..tfoff + 8].try_into().unwrap(),
                                    );
                                    resolve_ptr_vm(rp, text_vmaddr, is_arm64e, &segs, slice.len())
                                })
                                .and_then(|sv| map_vm_to_file(sv, &segs, slice.len()))
                                .and_then(|sf| read_cstr_at(slice, sf))
                        } else {
                            read_cstr_at(slice, tfoff)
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
                    if ef + 24 > slice.len() {
                        break;
                    }
                    let imp_vm = chained_rebases.get(&(ev + 16)).copied().or_else(|| {
                        let rp = u64::from_le_bytes(slice[ef + 16..ef + 24].try_into().unwrap());
                        resolve_ptr_vm(rp, text_vmaddr, is_arm64e, &segs, slice.len())
                    });
                    let Some(ivm) = imp_vm else {
                        continue;
                    };
                    if force_all_live {
                        uncond_roots.push(ivm);
                        continue;
                    }
                    let name_vm = chained_rebases.get(&ev).copied().or_else(|| {
                        let rp = u64::from_le_bytes(slice[ef..ef + 8].try_into().unwrap());
                        resolve_ptr_vm(rp, text_vmaddr, is_arm64e, &segs, slice.len())
                    });
                    if let Some(nvm) = name_vm
                        && let Some(nf) = map_vm_to_file(nvm, &segs, slice.len())
                        && let Some(sel) = read_cstr_at(slice, nf)
                    {
                        if is_apple_lifecycle_sel(sel) {
                            uncond_roots.push(ivm);
                        } else {
                            cond_imps.push((sel.to_string(), ivm));
                        }
                    }
                }
            }
        };

    for s in &sects {
        let stype = s.flags & 0xff;
        if stype == S_INIT_FUNC_OFFSETS || s.sect == "__init_offsets" {
            for i in 0..(s.size / 4) {
                let p = s.fileoff + i * 4;
                let rel = u32::from_le_bytes(slice[p..p + 4].try_into().unwrap()) as u64;
                unconditional_root_addrs.push(text_vmaddr.saturating_add(rel));
            }
        } else if stype == S_MOD_INIT_FUNC_POINTERS || s.sect == "__mod_init_func" {
            for i in 0..(s.size / 8) {
                let p = s.fileoff + i * 8;
                let slot_vm = s.vmaddr + (i as u64) * 8;
                let target = chained_rebases.get(&slot_vm).copied().or_else(|| {
                    let rp = u64::from_le_bytes(slice[p..p + 8].try_into().unwrap());
                    resolve_ptr_vm(rp, text_vmaddr, is_arm64e, &segs, slice.len())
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
                let cls_vm = chained_rebases.get(&slot_vm).copied().or_else(|| {
                    let rp = u64::from_le_bytes(slice[p..p + 8].try_into().unwrap());
                    resolve_ptr_vm(rp, text_vmaddr, is_arm64e, &segs, slice.len())
                });
                let Some(cvm) = cls_vm else { continue };
                let Some(cfoff) = map_vm_to_file(cvm, &segs, slice.len()) else {
                    continue;
                };
                if cfoff + 40 > slice.len() {
                    continue;
                }
                for (ptr_off, force_live) in [(32usize, false), (0usize, is_nonlazy)] {
                    let obj_vm = if ptr_off == 32 {
                        Some(cvm)
                    } else {
                        chained_rebases.get(&cvm).copied().or_else(|| {
                            let rp =
                                u64::from_le_bytes(slice[cfoff..cfoff + 8].try_into().unwrap());
                            resolve_ptr_vm(rp, text_vmaddr, is_arm64e, &segs, slice.len())
                        })
                    };
                    let Some(ovm) = obj_vm else { continue };
                    let Some(ofoff) = map_vm_to_file(ovm, &segs, slice.len()) else {
                        continue;
                    };
                    if ofoff + 40 > slice.len() {
                        continue;
                    }
                    let ro_vm = chained_rebases
                        .get(&(ovm + 32))
                        .map(|&v| v & !0x7)
                        .or_else(|| {
                            let rp = u64::from_le_bytes(
                                slice[ofoff + 32..ofoff + 40].try_into().unwrap(),
                            ) & !0x7;
                            resolve_ptr_vm(rp, text_vmaddr, is_arm64e, &segs, slice.len())
                        });
                    let Some(rvm) = ro_vm else { continue };
                    let Some(rfoff) = map_vm_to_file(rvm, &segs, slice.len()) else {
                        continue;
                    };
                    if rfoff + 40 > slice.len() {
                        continue;
                    }
                    let ml_vm = chained_rebases.get(&(rvm + 32)).copied().or_else(|| {
                        let rp =
                            u64::from_le_bytes(slice[rfoff + 32..rfoff + 40].try_into().unwrap());
                        resolve_ptr_vm(rp, text_vmaddr, is_arm64e, &segs, slice.len())
                    });
                    if let Some(mvm) = ml_vm
                        && let Some(mfoff) = map_vm_to_file(mvm, &segs, slice.len())
                    {
                        collect_objc_method_imps(
                            mvm,
                            mfoff,
                            force_live,
                            &mut unconditional_root_addrs,
                            &mut conditional_objc_method_imps,
                        );
                    }
                }
            }
        }
    }

    for st in &swift_types {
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

    let exported_trie_addrs: Vec<u64> = export_trie_cmd
        .and_then(|(doff, dsz)| slice.get(doff..doff.saturating_add(dsz)))
        .map(decode_export_trie)
        .unwrap_or_default()
        .into_iter()
        .map(|off| text_vmaddr.saturating_add(off))
        .filter(|&a| a >= text_sect.vmaddr && a < text_sect_end)
        .collect();

    Some(MachoReachabilityGraph {
        is_arm64,
        is_dylib_or_bundle,
        exported_trie_addrs,
        funcs,
        fn_edges,
        data_blocks,
        swift_types,
        swift_type_idx_by_desc,
        swift_type_idx_by_access_fn,
        unconditional_root_addrs,
        conditional_objc_method_imps,
        local_referenced_sels,
    })
}

/// Confidence that an unreferenced function is really unused. Static analysis never proves it
/// (function pointers computed at run time, reflection, `dlsym`, ObjC selectors built from
/// strings, Storyboard/XIB references), so the highest level is `medium`.
fn classify_unreferenced_candidate(f: &FuncInterval) -> (&'static str, &'static str) {
    let d = f.display_name.as_str();
    if f.is_external_export {
        return (
            "low",
            "exported symbol: reachable through dlsym or other images",
        );
    }
    if !f.has_symtab_name {
        return (
            "low",
            "unnamed code (no symbol): may be a jump-table or thunk target",
        );
    }
    if d.starts_with("-[") || d.starts_with("+[") || d.contains("@objc") {
        return (
            "low",
            "Objective-C method: dispatched by selector at run time",
        );
    }
    if d.contains("witness") || d.contains("metadata") || d.contains("conformance") {
        return (
            "low",
            "Swift runtime entry point: reached through type metadata at run time",
        );
    }
    if d.starts_with("closure #")
        || d.contains("partial apply")
        || d.contains("thunk")
        || d.starts_with("merged ")
        || d.contains(" in closure #")
    {
        return (
            "low",
            "closure or thunk: usually reached through a context/function pointer",
        );
    }
    if d.contains("async function pointer") || d.contains("resume partial function") {
        return (
            "low",
            "async continuation: resumed through the task's resume pointer",
        );
    }
    ("medium", "no static reference found from entry points, initializers, exports, ObjC or Swift metadata")
}

/// Run BFS reachability over a pre-extracted `MachoReachabilityGraph` using bundle-wide
/// Objective-C selector references and cross-binary symbol imports!
pub fn evaluate_reachability_graph(
    graph: &MachoReachabilityGraph,
    extra_referenced_objc_sels: &HashSet<String>,
    bundle_imported_symbols: &HashSet<String>,
    has_peer_binaries: bool,
) -> ReachabilitySummary {
    let funcs = &graph.funcs;
    let fn_edges = &graph.fn_edges;
    let data_blocks = &graph.data_blocks;
    let swift_types = &graph.swift_types;

    let find_func_idx = |addr: u64| -> Option<usize> {
        let pp = funcs.partition_point(|f| f.start_vm <= addr);
        if pp == 0 {
            return None;
        }
        let cand = pp - 1;
        (addr >= funcs[cand].start_vm && addr < funcs[cand].end_vm).then_some(cand)
    };

    let find_data_idx = |addr: u64| -> Option<usize> {
        let pp = data_blocks.partition_point(|b| b.start_vm <= addr);
        if pp == 0 {
            return None;
        }
        let cand = pp - 1;
        (addr >= data_blocks[cand].start_vm && addr < data_blocks[cand].end_vm).then_some(cand)
    };

    let mut queue: VecDeque<u64> = graph.unconditional_root_addrs.iter().copied().collect();

    for (sel, imp_vm) in &graph.conditional_objc_method_imps {
        if graph.local_referenced_sels.contains(sel) || extra_referenced_objc_sels.contains(sel) {
            queue.push_back(*imp_vm);
        }
    }

    if !graph.is_dylib_or_bundle {
        // A function in the executable's dyld export trie can be found with
        // `dlsym(RTLD_DEFAULT, ...)`: static analysis cannot prove it unused, so it is a root.
        queue.extend(graph.exported_trie_addrs.iter().copied());
    }
    if graph.is_dylib_or_bundle {
        let restrict_to_bundle_imports = has_peer_binaries || !bundle_imported_symbols.is_empty();
        for f in funcs {
            if f.is_external_export {
                let is_used = if restrict_to_bundle_imports {
                    let bare = f.raw_name.strip_prefix('_').unwrap_or(&f.raw_name);
                    bundle_imported_symbols.contains(&f.raw_name)
                        || bundle_imported_symbols.contains(bare)
                } else {
                    true
                };
                if is_used {
                    queue.push_back(f.start_vm);
                }
            }
        }
    }

    let mut visited_funcs = vec![false; funcs.len()];
    let mut visited_data = vec![false; data_blocks.len()];
    let mut visited_swift_types = vec![false; swift_types.len()];

    let mut mangled_prefix_to_type: HashMap<String, Vec<usize>> = HashMap::new();
    for (ti, st) in swift_types.iter().enumerate() {
        if !st.module_name.is_empty() && !st.type_name.is_empty() {
            let key = format!(
                "{}{}{}{}",
                st.module_name.len(),
                st.module_name,
                st.type_name.len(),
                st.type_name
            );
            mangled_prefix_to_type.entry(key).or_default().push(ti);
        }
    }

    while let Some(addr) = queue.pop_front() {
        if let Some(f_idx) = find_func_idx(addr)
            && !visited_funcs[f_idx]
        {
            visited_funcs[f_idx] = true;
            for &edge_target in &fn_edges[f_idx] {
                queue.push_back(edge_target);
            }
            if let Some(&ti) = graph
                .swift_type_idx_by_access_fn
                .get(&funcs[f_idx].start_vm)
                && !visited_swift_types[ti]
            {
                visited_swift_types[ti] = true;
                for &ct in &swift_types[ti].conformance_targets {
                    queue.push_back(ct);
                }
            }
            let bare = funcs[f_idx]
                .raw_name
                .strip_prefix('_')
                .unwrap_or(&funcs[f_idx].raw_name);
            if let Some(rest) = bare.strip_prefix("$s").or_else(|| bare.strip_prefix("$S")) {
                for (mprefix, tids) in &mangled_prefix_to_type {
                    if rest.starts_with(mprefix.as_str()) {
                        for &ti in tids {
                            if !visited_swift_types[ti] {
                                visited_swift_types[ti] = true;
                                if let Some(afn) = swift_types[ti].access_fn_vm {
                                    queue.push_back(afn);
                                }
                                for &ct in &swift_types[ti].conformance_targets {
                                    queue.push_back(ct);
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(d_idx) = find_data_idx(addr)
            && !visited_data[d_idx]
        {
            visited_data[d_idx] = true;
            for &t in &data_blocks[d_idx].targets {
                queue.push_back(t);
            }
        }

        if let Some(&t_idx) = graph.swift_type_idx_by_desc.get(&addr)
            && !visited_swift_types[t_idx]
        {
            visited_swift_types[t_idx] = true;
            if let Some(afn) = swift_types[t_idx].access_fn_vm {
                queue.push_back(afn);
            }
            for &ct in &swift_types[t_idx].conformance_targets {
                queue.push_back(ct);
            }
        }
    }

    let reachable_count = visited_funcs.iter().filter(|&&v| v).count();
    if !graph.is_arm64 || (reachable_count == 0 && !(graph.is_dylib_or_bundle && has_peer_binaries))
    {
        return ReachabilitySummary {
            total_functions: funcs.len(),
            reachable_functions: reachable_count,
            ..Default::default()
        };
    }

    let mut dead_fns: Vec<DeadFunctionEntry> = Vec::new();
    let mut reclaimable_code_bytes = 0u64;
    for (idx, f) in funcs.iter().enumerate() {
        if visited_funcs[idx] {
            continue;
        }
        let sz = f.end_vm.saturating_sub(f.start_vm);
        if !(8..=4 * 1024 * 1024).contains(&sz) {
            continue;
        }
        if f.has_symtab_name && is_compiler_runtime_helper(&f.raw_name, &f.display_name) {
            continue;
        }
        reclaimable_code_bytes += sz;
        let (confidence, reason) = classify_unreferenced_candidate(f);
        dead_fns.push(DeadFunctionEntry {
            symbol: f.display_name.clone(),
            address: format!("0x{:x}", f.start_vm),
            bytes: sz,
            confidence: confidence.to_string(),
            reason: reason.to_string(),
        });
    }
    dead_fns.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.symbol.cmp(&b.symbol)));
    let dead_function_count = dead_fns.len();
    let medium_confidence_count = dead_fns.iter().filter(|d| d.confidence == "medium").count();
    let medium_confidence_bytes: u64 = dead_fns
        .iter()
        .filter(|d| d.confidence == "medium")
        .map(|d| d.bytes)
        .sum();
    dead_fns.truncate(50);

    let mut dead_swift_types: Vec<String> = swift_types
        .iter()
        .enumerate()
        .filter(|(idx, _)| !visited_swift_types[*idx])
        .map(|(_, st)| st.qualified_name.clone())
        .collect();
    dead_swift_types.sort();
    dead_swift_types.dedup();
    let dead_swift_type_count = dead_swift_types.len();
    dead_swift_types.truncate(50);

    ReachabilitySummary {
        total_functions: funcs.len(),
        reachable_functions: reachable_count,
        dead_function_count,
        reclaimable_code_bytes,
        medium_confidence_count,
        medium_confidence_bytes,
        dead_functions: dead_fns,
        dead_swift_type_count,
        dead_swift_types,
    }
}

/// Perform full ARM64 Call-Graph, `LC_DYLD_CHAINED_FIXUPS` Data-Graph, and Swift 5 Metadata BFS Reachability!
pub fn analyze_macho_reachability(
    raw: &[u8],
    extra_referenced_objc_sels: &HashSet<String>,
    bundle_imported_symbols: &HashSet<String>,
) -> Option<ReachabilitySummary> {
    let graph = extract_macho_reachability_graph(raw)?;
    Some(evaluate_reachability_graph(
        &graph,
        extra_referenced_objc_sels,
        bundle_imported_symbols,
        !bundle_imported_symbols.is_empty(),
    ))
}

/// Extract undefined external symbol names imported by a Mach-O binary (`(n_type & 0x0e) == 0x00 && (n_type & 0x01) != 0`).
pub(crate) fn extract_imported_external_symbols(raw: &[u8]) -> HashSet<String> {
    let mut out = HashSet::new();
    let Some(slice) = select_preferred_macho_slice_64(raw) else {
        return out;
    };
    let ncmds = u32::from_le_bytes(slice[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > slice.len() {
            break;
        }
        let cmd = u32::from_le_bytes(slice[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(slice[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || off + cmdsize > slice.len() {
            break;
        }
        if cmd == LC_SYMTAB && cmdsize >= 24 {
            let symoff = u32::from_le_bytes(slice[off + 8..off + 12].try_into().unwrap()) as usize;
            let nsyms = u32::from_le_bytes(slice[off + 12..off + 16].try_into().unwrap()) as usize;
            let stroff = u32::from_le_bytes(slice[off + 16..off + 20].try_into().unwrap()) as usize;
            let strsize =
                u32::from_le_bytes(slice[off + 20..off + 24].try_into().unwrap()) as usize;
            if symoff.saturating_add(nsyms.saturating_mul(16)) <= slice.len()
                && stroff.saturating_add(strsize) <= slice.len()
            {
                let strtab = &slice[stroff..stroff + strsize];
                for i in 0..nsyms {
                    let p = symoff + i * 16;
                    let strx = u32::from_le_bytes(slice[p..p + 4].try_into().unwrap()) as usize;
                    let n_type = slice[p + 4];
                    if (n_type & 0xe0) == 0
                        && (n_type & 0x0e) == 0x00
                        && (n_type & 0x01) != 0
                        && strx < strtab.len()
                    {
                        let end = strtab[strx..]
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(strtab.len() - strx);
                        if let Ok(name) = std::str::from_utf8(&strtab[strx..strx + end])
                            && !name.is_empty()
                        {
                            out.insert(name.to_string());
                        }
                    }
                }
            }
            break;
        }
        off += cmdsize;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        swift5_types
            .extend_from_slice(&((live_desc_vm as i64 - types_vm as i64) as i32).to_le_bytes());
        swift5_types.extend_from_slice(
            &((dead_desc_vm as i64 - (types_vm as i64 + 4)) as i32).to_le_bytes(),
        );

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
            let sum =
                analyze_macho_reachability(&bins().swiftui_app, &HashSet::new(), &HashSet::new())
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
            let sum =
                analyze_macho_reachability(&bins().dlsym_tool, &HashSet::new(), &HashSet::new())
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
}
