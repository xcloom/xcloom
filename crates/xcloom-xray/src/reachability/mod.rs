//! ARM64 call-graph, `LC_DYLD_CHAINED_FIXUPS` data-graph, and Swift 5 metadata reachability
//! analyzer for dead-code estimation.

mod eval;
mod extract;
mod macho_decode;

pub(crate) use eval::extract_imported_external_symbols;
pub use eval::{analyze_macho_reachability, evaluate_reachability_graph};
pub use extract::extract_macho_reachability_graph;
pub(crate) use macho_decode::decode_function_starts;

use crate::dead_strip::DeadFunctionEntry;
use std::collections::{HashMap, HashSet};

pub(super) const LC_MAIN: u32 = 0x8000_0028;

pub(super) const S_MOD_INIT_FUNC_POINTERS: u32 = 0x09;
pub(super) const S_INIT_FUNC_OFFSETS: u32 = 0x16;
pub(super) const SMALL_METHOD_LIST_FLAG: u32 = 0x8000_0000;

// Swift TypeContextDescriptorFlags low 5 bits (`ContextDescriptorKind`)
pub(super) const SWIFT_KIND_MODULE: u32 = 0;
pub(super) const SWIFT_KIND_CLASS: u32 = 16;
pub(super) const SWIFT_KIND_STRUCT: u32 = 17;
pub(super) const SWIFT_KIND_ENUM: u32 = 18;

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
pub(super) struct SegRange {
    pub(super) vmaddr: u64,
    pub(super) vmsize: u64,
    pub(super) fileoff: u64,
    pub(super) filesize: u64,
}

#[derive(Clone)]
pub(super) struct SectSlice {
    pub(super) index_1based: u8,
    pub(super) seg: String,
    pub(super) sect: String,
    pub(super) vmaddr: u64,
    pub(super) fileoff: usize,
    pub(super) size: usize,
    pub(super) flags: u32,
    pub(super) reserved2: u32,
}

#[derive(Clone)]
pub(super) struct FuncInterval {
    pub(super) start_vm: u64,
    pub(super) end_vm: u64,
    pub(super) raw_name: String,
    pub(super) display_name: String,
    pub(super) has_symtab_name: bool,
    pub(super) is_external_export: bool,
}

#[derive(Clone)]
pub(super) struct DataBlock {
    pub(super) start_vm: u64,
    pub(super) end_vm: u64,
    pub(super) targets: Vec<u64>,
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
pub(super) struct SwiftTypeRecord {
    pub(super) desc_vm: u64,
    pub(super) module_name: String,
    pub(super) type_name: String,
    pub(super) qualified_name: String,
    pub(super) access_fn_vm: Option<u64>,
    pub(super) conformance_targets: Vec<u64>,
    pub(super) is_root_protocol: bool,
}

#[cfg(test)]
mod tests;
