//! Reachability BFS evaluator, unreferenced-function confidence classifier, and external
//! undefined-symbol scanner.

use super::extract::extract_macho_reachability_graph;
use super::macho_decode::is_compiler_runtime_helper;
use super::{FuncInterval, MachoReachabilityGraph, ReachabilitySummary};
use crate::dead_strip::DeadFunctionEntry;
use crate::symbols::select_preferred_macho_slice_64;
use std::collections::{HashMap, HashSet, VecDeque};
use xcloom_core::macho::{parse_macho_load_commands, LC_SYMTAB};

/// Confidence that an unreferenced function is really unused. Static analysis never proves it
/// (function pointers computed at run time, reflection, `dlsym`, ObjC selectors built from
/// strings, Storyboard/XIB references), so the highest level is `medium`.
pub(super) fn classify_unreferenced_candidate(f: &FuncInterval) -> (&'static str, &'static str) {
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
    let Ok((_, cmds)) = parse_macho_load_commands(slice) else {
        return out;
    };
    for lc in cmds {
        let (off, cmd, cmdsize) = (lc.offset, lc.cmd, lc.cmdsize);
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
    }
    out
}
