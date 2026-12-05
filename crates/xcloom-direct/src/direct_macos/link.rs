use super::*;
use crate::pbxproj_build::{
    product_link_flags, split_shell_words, unique_cache_tmp_path, PbxProject, ResolvedPbxTarget,
    SourceLanguage,
};
use crate::xcframework::ResolvedXcFrameworkSlice;
use anyhow::Result;
use plist::Dictionary;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;

#[derive(Clone)]
pub(super) struct BuiltDirectTarget {
    pub(super) module_name: String,
    pub(super) product_name: String,
    pub(super) bundle_id: String,
    pub(super) short_version: String,
    pub(super) product_type: String,
    pub(super) link_path: Option<PathBuf>,
    pub(super) unstripped_macho_path: Option<PathBuf>,
    pub(super) swiftmodule_dir: Option<PathBuf>,
    pub(super) swiftmodule_abi_digest: Option<[u8; 32]>,
    pub(super) swiftmodule_abi_pruned: bool,
    pub(super) swift_recompiled_this_build: bool,
    pub(super) dynamic_export_digest: Option<[u8; 32]>,
    pub(super) is_mergeable: bool,
    pub(super) public_header_dirs: Vec<PathBuf>,
    pub(super) compile_framework_dir: Option<PathBuf>,
    pub(super) modulemap_path: Option<PathBuf>,
    pub(super) framework_bundle: Option<PathBuf>,
    pub(super) appex_bundle: Option<PathBuf>,
    pub(super) resource_bundle: Option<PathBuf>,
    pub(super) bundle_digest: String,
    pub(super) explicit_entitlements: Option<Dictionary>,
    pub(super) resolved_xcframeworks: Vec<ResolvedXcFrameworkSlice>,
    pub(super) has_cxx: bool,
    pub(super) pre_signed: bool,
    pub(super) embedded_profile_bundle_id: Option<String>,
    pub(super) hot_entry: Option<DirectHotTargetEntry>,
}

/// True when a dynamic framework / dylib target opts into Xcode's mergeable-library build setting
/// (`MERGEABLE_LIBRARY = YES` or `MAKE_MERGEABLE = YES`).
pub(super) fn target_is_mergeable_library(target: &ResolvedPbxTarget) -> bool {
    let is_dyn = matches!(
        target.product_type.as_str(),
        "com.apple.product-type.framework" | "com.apple.product-type.library.dynamic"
    );
    if !is_dyn {
        return false;
    }
    target
        .build_settings
        .get("MERGEABLE_LIBRARY")
        .or_else(|| target.build_settings.get("MAKE_MERGEABLE"))
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("YES"))
}

/// True when an app / appex target should merge its mergeable framework dependencies into its own
/// Mach-O binary (`-merge_framework`) instead of linking them dynamically (`-framework`).
///
/// Matches Xcode 15+ semantics: `MERGED_BINARY_TYPE = automatic` merges in Release (`!is_debug`)
/// while keeping dynamic frameworks separate in Debug for fast incremental Debug linking;
/// `MERGED_BINARY_TYPE = manual` merges whenever explicitly configured.
pub(super) fn target_merges_frameworks(target: &ResolvedPbxTarget, is_debug: bool) -> bool {
    let Some(raw) = target.build_settings.get("MERGED_BINARY_TYPE") else {
        return false;
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "automatic" => !is_debug,
        "manual" => true,
        _ => false,
    }
}

fn read_uleb128(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        if shift >= 64 || (shift == 63 && (b & 0x7e) != 0) {
            return None;
        }
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
}

fn read_cstr_bounded<'a>(buf: &'a [u8], pos: &mut usize, end: usize) -> Option<&'a [u8]> {
    let slice = buf.get(*pos..end)?;
    let nul = slice.iter().position(|&b| b == 0)?;
    let out = &slice[..nul];
    *pos += nul + 1;
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ExportTrieRecord {
    symbol: Vec<u8>,
    flags: u64,
    /// For `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE`: the constant value; for regular/thread-local
    /// symbols: `None` (ignoring code/data virtual addresses so body-only edits keep identical
    /// digests).
    abs_value: Option<u64>,
    /// For `EXPORT_SYMBOL_FLAGS_REEXPORT`: `(target_dylib_name_or_ordinal, imported_symbol_name)`.
    reexport: Option<(Vec<u8>, Vec<u8>)>,
}

/// Decode a Mach-O `LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_INFO(_ONLY)` export trie into sorted,
/// address-independent export records. Returns `None` on truncated, cyclic, or malformed tries.
fn parse_macho_export_trie(
    trie: &[u8],
    linked_dylibs: &[Vec<u8>],
) -> Option<BTreeSet<ExportTrieRecord>> {
    const EXPORT_SYMBOL_FLAGS_KIND_MASK: u64 = 0x03;
    const EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE: u64 = 0x02;
    const EXPORT_SYMBOL_FLAGS_REEXPORT: u64 = 0x08;
    const EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER: u64 = 0x10;
    const MAX_VISITED_NODES: usize = 512_000;
    const MAX_TRIE_DEPTH: usize = 256;

    let mut out = BTreeSet::new();
    if trie.is_empty() {
        return Some(out);
    }
    let mut stack: Vec<(usize, Vec<u8>, usize)> = vec![(0usize, Vec::new(), 0usize)];
    let mut visits = 0usize;

    while let Some((node_off, prefix, depth)) = stack.pop() {
        visits += 1;
        if visits > MAX_VISITED_NODES || depth > MAX_TRIE_DEPTH || node_off >= trie.len() {
            return None;
        }
        let mut pos = node_off;
        let term_size = usize::try_from(read_uleb128(trie, &mut pos)?).ok()?;
        let term_end = pos.checked_add(term_size)?;
        if term_end > trie.len() {
            return None;
        }
        if term_size > 0 {
            let mut tpos = pos;
            let flags = read_uleb128(trie, &mut tpos)?;
            if (flags & EXPORT_SYMBOL_FLAGS_REEXPORT) != 0 {
                let dylib_ord = usize::try_from(read_uleb128(trie, &mut tpos)?).ok()?;
                let imported = read_cstr_bounded(trie, &mut tpos, term_end)?;
                let target_dylib = if dylib_ord > 0 {
                    linked_dylibs
                        .get(dylib_ord - 1)
                        .cloned()
                        .unwrap_or_else(|| format!("ord:{dylib_ord}").into_bytes())
                } else {
                    b"self".to_vec()
                };
                let imported_name = if imported.is_empty() {
                    prefix.clone()
                } else {
                    imported.to_vec()
                };
                out.insert(ExportTrieRecord {
                    symbol: prefix.clone(),
                    flags,
                    abs_value: None,
                    reexport: Some((target_dylib, imported_name)),
                });
            } else if (flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) != 0 {
                let _stub_off = read_uleb128(trie, &mut tpos)?;
                let _resolver_off = read_uleb128(trie, &mut tpos)?;
                out.insert(ExportTrieRecord {
                    symbol: prefix.clone(),
                    flags,
                    abs_value: None,
                    reexport: None,
                });
            } else {
                let addr_or_val = read_uleb128(trie, &mut tpos)?;
                let abs_value = ((flags & EXPORT_SYMBOL_FLAGS_KIND_MASK)
                    == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE)
                    .then_some(addr_or_val);
                out.insert(ExportTrieRecord {
                    symbol: prefix.clone(),
                    flags,
                    abs_value,
                    reexport: None,
                });
            }
            pos = term_end;
        }
        let child_count = usize::from(*trie.get(pos)?);
        pos += 1;
        for _ in 0..child_count {
            let edge = read_cstr_bounded(trie, &mut pos, trie.len())?;
            let child_off = usize::try_from(read_uleb128(trie, &mut pos)?).ok()?;
            if child_off >= trie.len() || child_off == node_off {
                return None;
            }
            let mut next_prefix = Vec::with_capacity(prefix.len() + edge.len());
            next_prefix.extend_from_slice(&prefix);
            next_prefix.extend_from_slice(edge);
            stack.push((child_off, next_prefix, depth + 1));
        }
    }
    Some(out)
}

/// Pure-Rust Mach-O 64-bit dynamic export-surface digest for Debug dynamic frameworks/dylibs.
///
/// Computes the digest from the unstripped `MH_DYLIB`:
/// - Mach-O header identity (`cputype`, `cpusubtype`, `flags` including `MH_APP_EXTENSION_SAFE`)
/// - `LC_ID_DYLIB` (install name, current/compatibility versions)
/// - `LC_BUILD_VERSION` / legacy `LC_VERSION_MIN_*` platform/minOS/SDK metadata
/// - `LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_INFO(_ONLY)` export trie (symbol names, export flags,
///   absolute values, and per-symbol re-export targets — ignoring shifted code/data addresses)
/// - `LC_SYMTAB` external defined/indirect symbols including `n_type` kind and `n_desc` flags
///   (`N_WEAK_DEF`, `N_WEAK_REF`, `N_SYMBOL_RESOLVER`, `N_ALT_ENTRY`, `REFERENCED_DYNAMICALLY`,
///   `N_NO_DEAD_STRIP`)
///
/// Fails closed (returns `None`) on fat/non-64-bit/non-dylib/malformed binaries, missing export
/// trie, or whenever `LC_REEXPORT_DYLIB` / `LC_SUB_UMBRELLA` / `LC_SUB_LIBRARY` is present (so
/// callers fall back to hashing full dylib bytes and always relink conservatively).
pub(super) fn compute_macho_dynamic_export_digest(path: &Path) -> Option<[u8; 32]> {
    let bytes = fs::read(path).ok()?;
    compute_macho_dynamic_export_digest_bytes(&bytes)
}

pub(super) fn compute_macho_dynamic_export_digest_bytes(bytes: &[u8]) -> Option<[u8; 32]> {
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const MH_DYLIB: u32 = 0x6;
    const LC_SYMTAB: u32 = 0x2;
    const LC_LOAD_DYLIB: u32 = 0xc;
    const LC_ID_DYLIB: u32 = 0xd;
    const LC_SUB_UMBRELLA: u32 = 0x13;
    const LC_SUB_LIBRARY: u32 = 0x15;
    const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
    const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
    const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
    const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
    const LC_DYLD_INFO: u32 = 0x22;
    const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
    const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
    const LC_BUILD_VERSION: u32 = 0x32;
    const LC_VERSION_MIN_MACOSX: u32 = 0x24;
    const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
    const LC_VERSION_MIN_TVOS: u32 = 0x2f;
    const LC_VERSION_MIN_WATCHOS: u32 = 0x30;
    const N_STAB: u8 = 0xe0;
    const N_TYPE: u8 = 0x0e;
    const N_ABS: u8 = 0x02;
    const N_INDR: u8 = 0x0a;
    const N_SECT: u8 = 0x0e;
    const N_EXT: u8 = 0x01;
    // Semantic export-visible n_desc bits: REFERENCED_DYNAMICALLY (0x10) | N_NO_DEAD_STRIP (0x20)
    // | N_WEAK_REF (0x40) | N_WEAK_DEF (0x80) | N_SYMBOL_RESOLVER (0x100) | N_ALT_ENTRY (0x200).
    const N_DESC_EXPORT_MASK: u16 = 0x03f0;

    if bytes.len() < 32 {
        return None;
    }
    let u16_le = |off: usize| -> Option<u16> {
        let sl = bytes.get(off..off + 2)?;
        Some(u16::from_le_bytes([sl[0], sl[1]]))
    };
    let u32_le = |off: usize| -> Option<u32> {
        let sl = bytes.get(off..off + 4)?;
        Some(u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
    };
    let u64_le = |off: usize| -> Option<u64> {
        let sl = bytes.get(off..off + 8)?;
        Some(u64::from_le_bytes([
            sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
        ]))
    };
    if u32_le(0)? != MH_MAGIC_64 {
        return None;
    }
    let cputype = u32_le(4)?;
    let cpusubtype = u32_le(8)?;
    let filetype = u32_le(12)?;
    if filetype != MH_DYLIB {
        return None;
    }
    let ncmds = u32_le(16)? as usize;
    let sizeofcmds = u32_le(20)? as usize;
    let header_flags = u32_le(24)?;
    if 32usize.checked_add(sizeofcmds)? > bytes.len() {
        return None;
    }

    let mut id_dylib: Option<(Vec<u8>, u32, u32)> = None;
    let mut linked_dylibs: Vec<Vec<u8>> = Vec::new();
    let mut build_versions: Vec<(u32, u32, u32, u32)> = Vec::new();
    let mut symtab: Option<(usize, usize, usize, usize)> = None;
    let mut export_trie_range: Option<(usize, usize)> = None;

    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32_le(off)?;
        let cmdsize = u32_le(off + 4)? as usize;
        if cmdsize < 8 || off.checked_add(cmdsize)? > 32 + sizeofcmds {
            return None;
        }
        match cmd {
            // Re-exported dylibs expose transitive symbols outside this Mach-O's own export trie;
            // fail closed so downstream binaries always relink unless folded explicitly.
            LC_REEXPORT_DYLIB | LC_SUB_UMBRELLA | LC_SUB_LIBRARY => {
                return None;
            }
            LC_ID_DYLIB => {
                if cmdsize < 24 {
                    return None;
                }
                let name_off = u32_le(off + 8)? as usize;
                let cur_ver = u32_le(off + 16)?;
                let compat_ver = u32_le(off + 20)?;
                if name_off >= cmdsize {
                    return None;
                }
                let raw_name = &bytes[off + name_off..off + cmdsize];
                let nul = raw_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(raw_name.len());
                id_dylib = Some((raw_name[..nul].to_vec(), cur_ver, compat_ver));
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_LOAD_UPWARD_DYLIB | LC_LAZY_LOAD_DYLIB => {
                if cmdsize < 24 {
                    return None;
                }
                let name_off = u32_le(off + 8)? as usize;
                if name_off >= cmdsize {
                    return None;
                }
                let raw_name = &bytes[off + name_off..off + cmdsize];
                let nul = raw_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(raw_name.len());
                linked_dylibs.push(raw_name[..nul].to_vec());
            }
            LC_BUILD_VERSION => {
                if cmdsize < 24 {
                    return None;
                }
                let platform = u32_le(off + 8)?;
                let minos = u32_le(off + 12)?;
                let sdk = u32_le(off + 16)?;
                build_versions.push((cmd, platform, minos, sdk));
            }
            LC_VERSION_MIN_MACOSX
            | LC_VERSION_MIN_IPHONEOS
            | LC_VERSION_MIN_TVOS
            | LC_VERSION_MIN_WATCHOS => {
                if cmdsize < 16 {
                    return None;
                }
                let version = u32_le(off + 8)?;
                let sdk = u32_le(off + 12)?;
                build_versions.push((cmd, 0, version, sdk));
            }
            LC_SYMTAB => {
                if cmdsize < 24 {
                    return None;
                }
                let symoff = u32_le(off + 8)? as usize;
                let nsyms = u32_le(off + 12)? as usize;
                let stroff = u32_le(off + 16)? as usize;
                let strsize = u32_le(off + 20)? as usize;
                symtab = Some((symoff, nsyms, stroff, strsize));
            }
            LC_DYLD_EXPORTS_TRIE => {
                if cmdsize < 16 {
                    return None;
                }
                let dataoff = u32_le(off + 8)? as usize;
                let datasize = u32_le(off + 12)? as usize;
                export_trie_range = Some((dataoff, datasize));
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                if cmdsize < 48 {
                    return None;
                }
                let export_off = u32_le(off + 40)? as usize;
                let export_size = u32_le(off + 44)? as usize;
                if export_trie_range.is_none() {
                    export_trie_range = Some((export_off, export_size));
                }
            }
            _ => {}
        }
        off += cmdsize;
    }

    let (id_name, id_cur, id_compat) = id_dylib?;
    let (trie_off, trie_size) = export_trie_range?;
    let trie_slice = bytes.get(trie_off..trie_off.checked_add(trie_size)?)?;
    let trie_records = parse_macho_export_trie(trie_slice, &linked_dylibs)?;

    let (symoff, nsyms, stroff, strsize) = symtab?;
    let strtab = bytes.get(stroff..stroff.checked_add(strsize)?)?;
    if symoff.checked_add(nsyms.checked_mul(16)?)? > bytes.len() {
        return None;
    }

    let read_strtab = |strx: usize| -> Option<Vec<u8>> {
        if strx >= strtab.len() {
            return None;
        }
        let tail = &strtab[strx..];
        let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        (nul > 0).then(|| tail[..nul].to_vec())
    };

    type SymtabExportEntry = (Vec<u8>, u8, u16, Option<Vec<u8>>, Option<u64>);
    let mut exported_syms: BTreeSet<SymtabExportEntry> = BTreeSet::new();
    for i in 0..nsyms {
        let e = symoff + i * 16;
        let n_strx = u32_le(e)? as usize;
        let n_type = *bytes.get(e + 4)?;
        if (n_type & N_STAB) != 0 {
            continue;
        }
        let is_ext = (n_type & N_EXT) != 0;
        let sym_kind = n_type & N_TYPE;
        if is_ext
            && matches!(sym_kind, N_SECT | N_ABS | N_INDR)
            && let Some(name) = read_strtab(n_strx)
        {
            let n_desc_flags = u16_le(e + 6)? & N_DESC_EXPORT_MASK;
            let n_val = u64_le(e + 8)?;
            let indr_target = if sym_kind == N_INDR {
                usize::try_from(n_val).ok().and_then(read_strtab)
            } else {
                None
            };
            let abs_val = (sym_kind == N_ABS).then_some(n_val);
            exported_syms.insert((name, sym_kind, n_desc_flags, indr_target, abs_val));
        }
    }

    build_versions.sort();
    let mut h = Sha256::new();
    h.update(b"xcloom-macho-dylib-exports-v2\0");
    h.update(cputype.to_le_bytes());
    h.update(cpusubtype.to_le_bytes());
    h.update(header_flags.to_le_bytes());
    h.update((id_name.len() as u64).to_le_bytes());
    h.update(&id_name);
    h.update(id_cur.to_le_bytes());
    h.update(id_compat.to_le_bytes());
    h.update(b"BV\0");
    h.update((build_versions.len() as u64).to_le_bytes());
    for (cmd, plat, minos, sdk) in build_versions {
        h.update(cmd.to_le_bytes());
        h.update(plat.to_le_bytes());
        h.update(minos.to_le_bytes());
        h.update(sdk.to_le_bytes());
    }
    h.update(b"TRIE\0");
    h.update((trie_records.len() as u64).to_le_bytes());
    for rec in trie_records {
        h.update((rec.symbol.len() as u64).to_le_bytes());
        h.update(&rec.symbol);
        h.update(rec.flags.to_le_bytes());
        match rec.abs_value {
            Some(v) => {
                h.update([1u8]);
                h.update(v.to_le_bytes());
            }
            None => h.update([0u8]),
        }
        match rec.reexport {
            Some((dylib, imp)) => {
                h.update([1u8]);
                h.update((dylib.len() as u64).to_le_bytes());
                h.update(&dylib);
                h.update((imp.len() as u64).to_le_bytes());
                h.update(&imp);
            }
            None => h.update([0u8]),
        }
    }
    h.update(b"SYMS\0");
    h.update((exported_syms.len() as u64).to_le_bytes());
    for (sym, kind, desc_flags, indr, abs_val) in exported_syms {
        h.update((sym.len() as u64).to_le_bytes());
        h.update(&sym);
        h.update([kind]);
        h.update(desc_flags.to_le_bytes());
        match indr {
            Some(t) => {
                h.update([1u8]);
                h.update((t.len() as u64).to_le_bytes());
                h.update(&t);
            }
            None => h.update([0u8]),
        }
        match abs_val {
            Some(v) => {
                h.update([1u8]);
                h.update(v.to_le_bytes());
            }
            None => h.update([0u8]),
        }
    }
    Some(h.finalize().into())
}

/// Return `true` only when the Apple target triple deploys to an OS release that predates the
/// OS-provided Swift Concurrency runtime, so back-deployed `libswift_Concurrency.dylib` (and,
/// on even older targets, the Swift 5 runtime itself) must be found via `LC_RPATH /usr/lib/swift`.
/// This mirrors the swift-driver rule and Xcode's `SwiftConcurrencyMinimumDeploymentTarget`:
/// - macOS < 12.0
/// - iOS / iOS Simulator / Mac Catalyst / tvOS < 15.0
/// - watchOS < 8.0
///
/// `concurrency_min_target` is the SDK's `SwiftConcurrencyMinimumDeploymentTarget`
/// (`Toolchain::swift_concurrency_min_target`); when it parses it overrides the built-in cutoff
/// for every platform except Mac Catalyst, whose triple carries an iOS version while the SDK value
/// is a macOS version. visionOS always ships Swift Concurrency in the OS.
pub(super) fn needs_swift_backdeploy_rpath(
    triple: &str,
    concurrency_min_target: Option<&str>,
) -> bool {
    let mut parts = triple.split('-');
    let os_part = match parts.nth(2) {
        Some(part) => part.to_ascii_lowercase(),
        None => return false,
    };
    let is_catalyst = parts.any(|env| env.eq_ignore_ascii_case("macabi"));
    let (prefix, cutoff): (&str, (u32, u32, u32)) = if os_part.starts_with("macosx") {
        ("macosx", (12, 0, 0))
    } else if os_part.starts_with("macos") {
        ("macos", (12, 0, 0))
    } else if os_part.starts_with("ios") {
        ("ios", (15, 0, 0))
    } else if os_part.starts_with("watchos") {
        ("watchos", (8, 0, 0))
    } else if os_part.starts_with("tvos") {
        ("tvos", (15, 0, 0))
    } else {
        // visionOS / xrOS ship Swift Concurrency in the OS dyld shared cache from 1.0.
        return false;
    };
    let cutoff = if is_catalyst {
        cutoff
    } else {
        concurrency_min_target
            .and_then(parse_apple_version_triplet)
            .unwrap_or(cutoff)
    };
    match parse_apple_version_triplet(&os_part[prefix.len()..]) {
        Some(version) => version < cutoff,
        None => false,
    }
}

fn parse_apple_version_triplet(raw: &str) -> Option<(u32, u32, u32)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let mut nums = raw.split('.').map(|s| s.parse::<u32>().ok());
    let major = nums.next().flatten()?;
    let minor = nums.next().flatten().unwrap_or(0);
    let patch = nums.next().flatten().unwrap_or(0);
    Some((major, minor, patch))
}

pub(super) struct LinkTargetSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) is_dylib: bool,
    pub(super) is_appex: bool,
    pub(super) is_unit_test: bool,
    pub(super) export_dynamic: bool,
    pub(super) bundle_loader: Option<&'a Path>,
    pub(super) is_debug: bool,
    pub(super) install_name: Option<&'a str>,
    pub(super) triple: &'a str,
    pub(super) source_root: &'a Path,
    pub(super) object_files: &'a [PathBuf],
    pub(super) built_deps: &'a BTreeMap<String, BuiltDirectTarget>,
    pub(super) dep_graph: Option<&'a PbxProject>,
    pub(super) spm_deps: &'a [BuiltDirectSpmTarget],
    pub(super) force_load_spm_keys: Option<&'a BTreeSet<String>>,
    pub(super) xcframeworks: &'a [ResolvedXcFrameworkSlice],
    pub(super) out_path: &'a Path,
    pub(super) prev_link_key: Option<&'a str>,
    pub(super) simulator_entitlements: Option<&'a SimulatorEmbeddedEntitlements>,
}

fn resolve_ldflag_input_path(raw: &str, source_root: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        source_root.join(p)
    };
    candidate.is_file().then_some(candidate)
}

/// Extract existing input file paths referenced by file-taking `OTHER_LDFLAGS` tokens
/// (`-exported_symbols_list`, `-unexported_symbols_list`, `-order_file`, `-force_load`,
/// `-filelist`, and `-sectcreate <seg> <sect> <file>`), handling bare flags, `-Xlinker`-wrapped
/// pairs, and `-Wl,...` comma-separated driver arguments so edits to those files invalidate the
/// Direct link cache.
pub(super) fn collect_other_ldflags_input_files(
    flags: &[String],
    source_root: &Path,
) -> Vec<PathBuf> {
    let mut flat: Vec<&str> = Vec::with_capacity(flags.len());
    for tok in flags {
        let s = tok.as_str();
        if s == "-Xlinker" {
            continue;
        }
        if let Some(wl) = s.strip_prefix("-Wl,") {
            for part in wl.split(',') {
                if !part.is_empty() {
                    flat.push(part);
                }
            }
        } else {
            flat.push(s);
        }
    }

    let mut out: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };

    let mut i = 0usize;
    while i < flat.len() {
        let tok = flat[i];
        let single_arg_match: Option<(&str, &str, usize)> = match tok {
            "-exported_symbols_list"
            | "-unexported_symbols_list"
            | "-order_file"
            | "-force_load"
            | "-filelist" => flat.get(i + 1).map(|&val| (tok, val, 2)),
            _ => [
                "-exported_symbols_list=",
                "-unexported_symbols_list=",
                "-order_file=",
                "-force_load=",
                "-filelist=",
            ]
            .iter()
            .find_map(|prefix| {
                tok.strip_prefix(prefix)
                    .map(|val| (prefix.trim_end_matches('='), val, 1))
            }),
        };
        if let Some((flag_name, raw_path, step)) = single_arg_match {
            if let Some(path) = resolve_ldflag_input_path(raw_path, source_root) {
                let is_filelist = flag_name == "-filelist";
                if is_filelist && let Ok(text) = fs::read_to_string(&path) {
                    for line in text.lines() {
                        if let Some(entry_path) = resolve_ldflag_input_path(line, source_root) {
                            push_unique(entry_path);
                        }
                    }
                }
                push_unique(path);
            }
            i += step;
            continue;
        }
        if tok == "-sectcreate"
            && let Some(&raw_path) = flat.get(i + 3)
        {
            if let Some(path) = resolve_ldflag_input_path(raw_path, source_root) {
                push_unique(path);
            }
            i += 4;
            continue;
        }
        i += 1;
    }
    out
}

/// The linker arguments of `target`'s Ld.xcspec settings (see `link_settings`), in the form
/// they are passed. Fails for a value the engine cannot reproduce (preflight already falls back
/// for those) and for a symbol list that does not exist.
fn link_setting_args(
    target: &ResolvedPbxTarget,
    tc: &MacosDirectToolchain,
    source_root: &Path,
) -> Result<Vec<String>> {
    use super::link_settings as ls;
    let unsupported = |(k, v): (String, String)| {
        anyhow::anyhow!(
            "{k} = {v} of target '{}' cannot be reproduced by the direct engine",
            target.name
        )
    };
    let ld_tc = ls::ToolchainVars::new(
        &tc.sdk_path,
        &tc.toolchain_usr_dir,
        &tc.developer_dir,
        &tc.platform_dev_dir,
    );
    let mut args: Vec<String> = Vec::new();
    for d in ls::library_search_paths(&target.build_settings, source_root)
        .map_err(|entry| unsupported(("LIBRARY_SEARCH_PATHS".into(), entry)))?
    {
        args.push("-L".into());
        args.push(ld_tc.path(&d).display().to_string());
    }
    for (flag, file) in
        ls::symbols_list_files(&target.build_settings, source_root).map_err(unsupported)?
    {
        let file = ld_tc.path(&file);
        if !file.is_file() {
            anyhow::bail!(
                "{flag} file '{}' of target '{}' does not exist",
                file.display(),
                target.name
            );
        }
        args.extend([
            "-Xlinker".to_string(),
            flag.to_string(),
            "-Xlinker".to_string(),
            file.display().to_string(),
        ]);
    }
    args.extend(ls::reexport_args(&target.build_settings).map_err(unsupported)?);
    Ok(args)
}

pub(super) fn target_link_needs_libcxx(
    target: &ResolvedPbxTarget,
    dep_needs_cxx: bool,
    spm_deps: &[BuiltDirectSpmTarget],
) -> bool {
    dep_needs_cxx
        || spm_deps.iter().any(|s| s.has_cxx)
        || super::toolchain::target_enables_swift_cxx_interop(&target.build_settings)
        || target
            .sources
            .iter()
            .any(|s| matches!(s.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp))
}

pub(super) fn link_target_cached_direct(
    spec: &LinkTargetSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(String, bool, PathBuf)> {
    let LinkTargetSpec {
        target,
        is_dylib,
        is_appex,
        is_unit_test,
        export_dynamic,
        bundle_loader,
        is_debug,
        install_name,
        triple,
        source_root,
        object_files,
        built_deps,
        dep_graph,
        spm_deps,
        force_load_spm_keys,
        xcframeworks,
        out_path,
        prev_link_key,
        simulator_entitlements,
    } = *spec;
    let tc = ctx.tc;
    let tc_domain = ctx.tc_domain()?;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    let (_, plat_subdir) = platform_sdk_relpath(tc.platform);
    let mut link_flags: Vec<String> = vec![
        "-target".into(),
        triple.to_string(),
        "-isysroot".into(),
        tc.sdk_path.display().to_string(),
        "-L".into(),
        tc.sdk_path.join("usr/lib/swift").display().to_string(),
    ];
    if needs_swift_backdeploy_rpath(
        triple,
        tc.sdk_manifest.swift_concurrency_min_target.as_deref(),
    ) {
        link_flags.push("-Xlinker".into());
        link_flags.push("-rpath".into());
        link_flags.push("-Xlinker".into());
        link_flags.push("/usr/lib/swift".into());
    }
    // Default rpaths for targets that do not set LD_RUNPATH_SEARCH_PATHS (whose values are added
    // further down, as Xcode's only rpaths).
    if !target
        .build_settings
        .contains_key("LD_RUNPATH_SEARCH_PATHS")
    {
        if tc.platform == ApplePlatform::MacOs {
            link_flags.push("-Xlinker".into());
            link_flags.push("-rpath".into());
            link_flags.push("-Xlinker".into());
            link_flags.push("@executable_path/../Frameworks".into());
        }
        link_flags.push("-Xlinker".into());
        link_flags.push("-rpath".into());
        link_flags.push("-Xlinker".into());
        link_flags.push("@executable_path/Frameworks".into());
    }

    let tc_swift_plat_lib = tc.toolchain_usr_dir.join("lib/swift").join(plat_subdir);
    if tc_swift_plat_lib.is_dir() {
        link_flags.push("-L".into());
        link_flags.push(tc_swift_plat_lib.display().to_string());
    }
    if is_dylib {
        link_flags.push("-dynamiclib".into());
        if let Some(iname) = install_name {
            link_flags.push("-install_name".into());
            link_flags.push(iname.to_string());
        }
        if target_is_mergeable_library(target) {
            link_flags.push("-Xlinker".into());
            link_flags.push("-make_mergeable".into());
        }
    }
    if is_unit_test {
        link_flags.push("-bundle".into());
        for fw in test_framework_search_dirs(tc) {
            link_flags.push("-F".into());
            link_flags.push(fw.display().to_string());
            link_flags.push("-Xlinker".into());
            link_flags.push("-rpath".into());
            link_flags.push("-Xlinker".into());
            link_flags.push(fw.display().to_string());
        }
        let plat_pfw = tc.platform_dev_dir.join("Library/PrivateFrameworks");
        if plat_pfw.is_dir() {
            link_flags.push("-F".into());
            link_flags.push(plat_pfw.display().to_string());
            link_flags.push("-Xlinker".into());
            link_flags.push("-rpath".into());
            link_flags.push("-Xlinker".into());
            link_flags.push(plat_pfw.display().to_string());
        }
        let plat_usr_lib = tc.platform_dev_dir.join("usr/lib");
        if plat_usr_lib.is_dir() {
            link_flags.push("-L".into());
            link_flags.push(plat_usr_lib.display().to_string());
            link_flags.push("-Xlinker".into());
            link_flags.push("-rpath".into());
            link_flags.push("-Xlinker".into());
            link_flags.push(plat_usr_lib.display().to_string());
        }
        link_flags.push("-Xlinker".into());
        link_flags.push("-rpath".into());
        link_flags.push("-Xlinker".into());
        link_flags.push("@loader_path/Frameworks".into());
        link_flags.push("-framework".into());
        link_flags.push("XCTest".into());
        if plat_usr_lib.join("libXCTestSwiftSupport.dylib").is_file() {
            link_flags.push("-lXCTestSwiftSupport".into());
        }
        if tc
            .platform_dev_dir
            .join("Library/Frameworks/Testing.framework")
            .is_dir()
        {
            link_flags.push("-framework".into());
            link_flags.push("Testing".into());
        }
        if let Some(loader) = bundle_loader {
            link_flags.push("-Xlinker".into());
            link_flags.push("-bundle_loader".into());
            link_flags.push("-Xlinker".into());
            link_flags.push(loader.display().to_string());
        }
    }
    let app_ext_api_only = target_application_extension_api_only(target, is_appex);
    if app_ext_api_only {
        link_flags.push("-fapplication-extension".into());
    }
    // Xcode's rpaths come from LD_RUNPATH_SEARCH_PATHS alone (added below); the host-app
    // Frameworks fallback is only for extensions that do not set it.
    if is_appex
        && !target
            .build_settings
            .contains_key("LD_RUNPATH_SEARCH_PATHS")
    {
        if tc.platform == ApplePlatform::MacOs {
            link_flags.push("-Xlinker".into());
            link_flags.push("-rpath".into());
            link_flags.push("-Xlinker".into());
            link_flags.push("@executable_path/../../../../Frameworks".into());
        }
        link_flags.push("-Xlinker".into());
        link_flags.push("-rpath".into());
        link_flags.push("-Xlinker".into());
        link_flags.push("@executable_path/../../Frameworks".into());
    }
    // LD_RUNPATH_SEARCH_PATHS (Ld.xcspec: one `-Xlinker -rpath` per value) on top of the
    // defaults above, without repeating any.
    for rpath in target_runpath_search_paths(target) {
        let present = link_flags
            .windows(4)
            .any(|w| w[1] == "-rpath" && w[3] == rpath);
        if !present {
            link_flags.extend(["-Xlinker".into(), "-rpath".into(), "-Xlinker".into(), rpath]);
        }
    }
    let link_opt_flag = resolve_linker_opt_flag(&target.build_settings, is_debug);
    if link_opt_flag == "-O0" {
        link_flags.push("-Xlinker".into());
        link_flags.push("-no_deduplicate".into());
    } else {
        link_flags.push(link_opt_flag);
    }
    link_flags.push("-Xlinker".into());
    link_flags.push("-reproducible".into());
    // Xcode defaults `DEAD_CODE_STRIPPING = YES` for executables, appexes, and dynamic frameworks
    // alike (verified against Xcode 26/27 native `Ld` commands for `WMF.framework` and
    // `SignalServiceKit.framework`).
    if target
        .build_settings
        .get("DEAD_CODE_STRIPPING")
        .map(|v| {
            let t = v.trim();
            !t.eq_ignore_ascii_case("NO") && t != "0" && !t.eq_ignore_ascii_case("false")
        })
        .unwrap_or(true)
    {
        link_flags.push("-Xlinker".into());
        link_flags.push("-dead_strip".into());
    }
    if export_dynamic {
        // Keep every exported global symbol in a `TEST_HOST` app executable (including symbols
        // from force-loaded static SwiftPM archives) as dead-strip roots so hosted `.xctest`
        // bundles linking with `-bundle_loader <TEST_HOST>` resolve shared static SwiftPM types
        // directly from the host binary without duplicating Swift runtime metadata.
        link_flags.push("-Xlinker".into());
        link_flags.push("-export_dynamic".into());
    }

    let other_ldflags = super::link_settings::other_ldflags(&target.build_settings);
    validate_direct_flags_with_policy(
        &other_ldflags,
        crate::flag_policy::FlagDialect::Linker,
        source_root,
        ctx.flag_policy,
        "OTHER_LDFLAGS",
    )?;

    // LIBRARY_SEARCH_PATHS, the symbol lists and re-exports (Ld.xcspec). Every argument they
    // add goes through the flag and path policy, exactly as it is passed.
    let ld_setting_flags = link_setting_args(target, tc, source_root)?;
    validate_direct_flags_with_policy(
        &ld_setting_flags,
        crate::flag_policy::FlagDialect::Linker,
        source_root,
        ctx.flag_policy,
        "LIBRARY_SEARCH_PATHS / EXPORTED_SYMBOLS_FILE / UNEXPORTED_SYMBOLS_FILE / REEXPORTED_*_NAMES",
    )?;
    link_flags.extend(ld_setting_flags);

    let linked_dep_ids = collect_transitive_built_dep_ids_for_link(target, dep_graph, built_deps);
    let linked_dep_arts: Vec<&BuiltDirectTarget> = linked_dep_ids
        .iter()
        .filter_map(|id| built_deps.get(id))
        .collect();
    let all_linked_xcfs =
        collect_effective_xcframeworks_for_link(target, spm_deps, &linked_dep_arts, xcframeworks);

    let product_flags = product_link_flags(target, &other_ldflags, tc.platform);
    if let Some(entry) = product_flags.entry_point {
        link_flags.push("-Xlinker".into());
        link_flags.push("-e".into());
        link_flags.push("-Xlinker".into());
        link_flags.push(entry);
    }
    link_flags.extend(product_flags.libs);
    let filtered_other_ldflags =
        filter_redundant_pod_linker_flags(&other_ldflags, &linked_dep_arts, &all_linked_xcfs);
    for flag in &filtered_other_ldflags {
        link_flags.push(flag.clone());
    }
    let target_hot_ready = !is_unit_test
        && target
            .build_settings
            .get("OTHER_SWIFT_FLAGS")
            .is_some_and(|raw| {
                split_shell_words(raw)
                    .iter()
                    .any(|t| t == "-enable-implicit-dynamic")
            });
    if target_hot_ready
        && !filtered_other_ldflags
            .iter()
            .any(|f| f == "-interposable" || f == "-Wl,-interposable")
    {
        link_flags.push("-Xlinker".into());
        link_flags.push("-interposable".into());
    }

    let mut ordered_inputs: Vec<LinkKeyInput> = object_files
        .iter()
        .cloned()
        .map(LinkKeyInput::File)
        .collect();
    for ldflag_input in collect_other_ldflags_input_files(&filtered_other_ldflags, source_root) {
        ordered_inputs.push(LinkKeyInput::File(ldflag_input));
    }
    for file in super::link_settings::link_setting_inputs(
        &target.build_settings,
        &other_ldflags,
        &target.system_libraries,
        source_root,
    )
    .files
    {
        ordered_inputs.push(LinkKeyInput::File(file));
    }
    if let Some(loader) = bundle_loader
        && loader.is_file()
    {
        ordered_inputs.push(LinkKeyInput::File(loader.to_path_buf()));
    }
    for spm_art in spm_deps {
        if let Some(ref ap) = spm_art.archive_path
            && ap.is_file()
        {
            if let Some(d) = spm_art.archive_digest {
                ordered_inputs.push(LinkKeyInput::Precomputed(d));
            } else {
                ordered_inputs.push(LinkKeyInput::File(ap.clone()));
            }
        }
    }

    let mut dep_link_flags: Vec<String> = Vec::new();
    let mut dep_needs_cxx = false;

    for dep_id in &linked_dep_ids {
        if let Some(dep_art) = built_deps.get(dep_id) {
            if dep_art.appex_bundle.is_some()
                || dep_art.product_type == "com.apple.product-type.application"
            {
                continue;
            }
            if dep_art.has_cxx {
                dep_needs_cxx = true;
            }
            let Some(ref dep_link_path) = dep_art.link_path else {
                continue;
            };
            if let Some(fwb) = &dep_art.framework_bundle {
                if let Some(parent) = fwb.parent() {
                    dep_link_flags.push("-F".into());
                    dep_link_flags.push(parent.display().to_string());
                }
                let fw_name = fwb
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Framework");
                let merge_this_fw =
                    dep_art.is_mergeable && target_merges_frameworks(target, is_debug);
                if merge_this_fw {
                    dep_link_flags.push("-Xlinker".into());
                    dep_link_flags.push("-merge_framework".into());
                    dep_link_flags.push("-Xlinker".into());
                    dep_link_flags.push(fw_name.to_string());
                    ordered_inputs.push(LinkKeyInput::File(dep_link_path.clone()));
                } else {
                    dep_link_flags.push("-framework".into());
                    dep_link_flags.push(fw_name.to_string());
                    // In Debug dynamic linking, if the framework's Mach-O export surface digest
                    // (`LC_ID_DYLIB` + `LC_REEXPORT_DYLIB` + exported defined symbols) is known,
                    // key the link on that export surface so body-only edits inside a dynamic
                    // framework skip redundant host-binary relinking.
                    if is_debug && abi_pruning_enabled() {
                        if let Some(exp_dig) = dep_art.dynamic_export_digest {
                            ordered_inputs.push(LinkKeyInput::Precomputed(exp_dig));
                        } else {
                            ordered_inputs.push(LinkKeyInput::File(dep_link_path.clone()));
                        }
                    } else {
                        ordered_inputs.push(LinkKeyInput::File(dep_link_path.clone()));
                    }
                }
            } else if dep_art.product_type == "com.apple.product-type.library.dynamic"
                && dep_art.is_mergeable
                && target_merges_frameworks(target, is_debug)
            {
                dep_link_flags.push("-Xlinker".into());
                dep_link_flags.push("-merge_library".into());
                dep_link_flags.push("-Xlinker".into());
                dep_link_flags.push(dep_link_path.display().to_string());
                ordered_inputs.push(LinkKeyInput::File(dep_link_path.clone()));
            } else {
                ordered_inputs.push(LinkKeyInput::File(dep_link_path.clone()));
            }
        }
    }

    for xcf in &all_linked_xcfs {
        ordered_inputs.push(LinkKeyInput::Precomputed(fingerprint_xcframework_slice(
            xcf,
            ctx.stat_cache,
        )?));
        push_xcf_flags_dedup(xcf, is_appex, &mut dep_link_flags);
    }
    // Dynamic XCFrameworks request `-rpath @executable_path/Frameworks` (and, for appexes,
    // `@executable_path/../../Frameworks`), which the base link flags already carry as
    // `-Xlinker -rpath -Xlinker <path>`. Drop the repeats so ld does not see duplicate rpaths.
    drop_rpaths_already_in_base(&link_flags, &mut dep_link_flags);
    let mut all_fws: BTreeSet<String> = target.system_frameworks.iter().cloned().collect();
    let mut all_libs: BTreeSet<String> = target.system_libraries.iter().cloned().collect();
    for spm_art in spm_deps {
        all_fws.extend(spm_art.linker_frameworks.iter().cloned());
        all_libs.extend(spm_art.linker_libraries.iter().cloned());
    }
    for fw in &all_fws {
        if linked_dep_arts
            .iter()
            .any(|d| built_dep_matches_link_name(d, fw))
            || all_linked_xcfs
                .iter()
                .any(|x| xcframework_matches_link_name(x, fw))
        {
            continue;
        }
        dep_link_flags.push("-framework".into());
        dep_link_flags.push(fw.clone());
    }
    for lib in &all_libs {
        if linked_dep_arts
            .iter()
            .any(|d| built_dep_matches_link_name(d, lib))
            || all_linked_xcfs
                .iter()
                .any(|x| xcframework_matches_link_name(x, lib))
        {
            continue;
        }
        dep_link_flags.push(format!("-l{lib}"));
    }
    let has_cxx = target_link_needs_libcxx(target, dep_needs_cxx, spm_deps);
    if has_cxx && !all_libs.contains("c++") {
        dep_link_flags.push("-lc++".into());
    }
    if !spm_deps.is_empty()
        || !all_linked_xcfs.is_empty()
        || target.sources.iter().any(|s| {
            matches!(
                s.language,
                SourceLanguage::Swift | SourceLanguage::ObjC | SourceLanguage::ObjCpp
            )
        })
    {
        // Match Xcode's `Ld` driver flag (`-fobjc-link-runtime` instead of a trailing bare `-lobjc`)
        // so Apple's linker resolves re-exported sub-frameworks (e.g. `CFNetwork` via `Foundation`,
        // `SwiftUICore` via `SwiftUI`) through their umbrella frameworks rather than direct links.
        dep_link_flags.push("-fobjc-link-runtime".into());
    }

    let mut key_flags = link_flags.clone();
    let mut forced: Vec<&str> = spm_deps
        .iter()
        .filter(|s| should_force_load_spm_archive(s, is_dylib, force_load_spm_keys))
        .map(|s| s.key.as_str())
        .collect();
    forced.sort();
    forced.dedup();
    if !forced.is_empty() {
        key_flags.push(format!("--force-load-spm-v2:{}", forced.join(",")));
    }
    let mut i = 0usize;
    while i < dep_link_flags.len() {
        if (dep_link_flags[i] == "-F" || dep_link_flags[i] == "-L") && i + 1 < dep_link_flags.len()
        {
            i += 2;
            continue;
        }
        if dep_link_flags[i] == "-Xlinker"
            && dep_link_flags.get(i + 1).map(String::as_str) == Some("-merge_library")
            && dep_link_flags.get(i + 2).map(String::as_str) == Some("-Xlinker")
            && i + 3 < dep_link_flags.len()
        {
            let fname = Path::new(&dep_link_flags[i + 3])
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&dep_link_flags[i + 3]);
            key_flags.push(format!("-merge_library:{fname}"));
            i += 4;
            continue;
        }
        key_flags.push(dep_link_flags[i].clone());
        i += 1;
    }
    let llvm_lto = resolve_effective_link_lto_mode(&target.build_settings);
    if llvm_lto.is_enabled() {
        key_flags.push(format!("--llvm-lto={}", llvm_lto.as_str()));
    }
    if let Some(sim_ent) = simulator_entitlements {
        // Key strictly by normalized tag + SHA-256 of XML and DER payloads (never temporary paths)
        // so cross-worktree link CAS hits remain path-independent while any entitlement edit
        // invalidates the Mach-O link output.
        key_flags.push("--sim-entitlements-v1".to_string());
        ordered_inputs.push(LinkKeyInput::Precomputed(sim_ent.xml_sha256));
        ordered_inputs.push(LinkKeyInput::Precomputed(sim_ent.der_sha256));
    }

    let link_key = compute_link_cache_key_with_stat_cache(
        &LinkKeyInputs {
            tc_domain,
            triple,
            is_dylib,
            is_appex: app_ext_api_only,
            is_debug,
            install_name,
            source_root,
            normalized_link_flags: &key_flags,
            ordered_inputs: &ordered_inputs,
            cocoapods_state_digest: ctx.cocoapods_state_digest,
        },
        Some(ctx.stat_cache),
    )?;

    let cas_bin = cache_dir.join("link").join(&link_key).join("bin");
    // In Release (`!is_debug`), `out_path` is stripped in-place and `dsymutil` / strip-mode
    // switches require the unstripped CAS binary (`cas_bin`). Never claim a `prev_link_key` hit
    // with `unstripped = out_path` when `cas_bin` is absent in Release!
    if prev_link_key == Some(link_key.as_str())
        && out_path.is_file()
        && (is_debug || cas_bin.is_file())
    {
        counters.hit();
        // The worktree's binary is already this link's output: nothing is reused from the
        // cache, so the entry is checked without counting toward the recompute saving.
        let unstripped = if cas_valid_file(&cas_bin) {
            cas_bin
        } else {
            out_path.to_path_buf()
        };
        return Ok((link_key, false, unstripped));
    }

    if cas_hit_file(&cas_bin) {
        counters.hit();
        let already_identical = out_path.is_file()
            && ctx
                .stat_cache
                .hash_file(out_path)
                .ok()
                .zip(ctx.stat_cache.hash_file(&cas_bin).ok())
                .is_some_and(|(a, b)| a == b);
        if !already_identical {
            clone_or_copy_entry(&cas_bin, out_path)?;
            set_exec_permissions(out_path)?;
        }
        return Ok((link_key, !already_identical, cas_bin));
    }

    let link_leaf = out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("binary");
    counters.miss_link(format!("link '{link_leaf}'"));
    // Link into a unique scratch directory under the product's own file name: ld derives the
    // client name for allowable-client checks from the output's leaf name, and a dot-prefixed
    // temp name reads as an empty client, which let autolinked private sub-frameworks such as
    // `SwiftUICore` into the load commands (Xcode's output never has them).
    let tmp_dir = unique_cache_tmp_path(&cache_dir.join("link"), &link_key, "dir");
    fs::create_dir_all(&tmp_dir)?;
    let tmp_out = tmp_dir.join(link_leaf);

    let mut clang_args = link_flags;
    for o in object_files {
        clang_args.push(o.display().to_string());
    }
    for spm_art in spm_deps {
        if let Some(ref ap) = spm_art.archive_path
            && ap.is_file()
        {
            if should_force_load_spm_archive(spm_art, is_dylib, force_load_spm_keys) {
                // Match Xcode's SwiftPM relocatable `.o` linkage: force-load single-owner
                // dylib SPM archives (for downstream symbol resolution) and Objective-C/ObjC++
                // SPM archives (so ObjC categories like `FMDatabaseAdditions.m` are not
                // dropped by archive resolution when `OTHER_LDFLAGS` omits `-ObjC`).
                clang_args.push("-Xlinker".into());
                clang_args.push("-force_load".into());
                clang_args.push("-Xlinker".into());
                clang_args.push(ap.display().to_string());
            } else {
                clang_args.push(ap.display().to_string());
            }
        }
    }
    for dep_id in &linked_dep_ids {
        if let Some(dep_art) = built_deps.get(dep_id)
            && let Some(ref dep_link_path) = dep_art.link_path
        {
            let merged_dylib = dep_art.product_type == "com.apple.product-type.library.dynamic"
                && dep_art.is_mergeable
                && target_merges_frameworks(target, is_debug);
            if dep_art.appex_bundle.is_none()
                && dep_art.framework_bundle.is_none()
                && !merged_dylib
                && dep_art.product_type != "com.apple.product-type.application"
            {
                clang_args.push(dep_link_path.display().to_string());
            }
        }
    }
    clang_args.extend(dep_link_flags);
    let mut sim_ent_tmp_files: Vec<PathBuf> = Vec::new();
    if let Some(sim_ent) = simulator_entitlements {
        let tmp_xml = tmp_out.with_extension("sim.xcent");
        let tmp_der = tmp_out.with_extension("sim.xcent.der");
        fs::write(&tmp_xml, &sim_ent.xml_bytes)?;
        fs::write(&tmp_der, &sim_ent.der_bytes)?;
        clang_args.extend([
            "-Xlinker".into(),
            "-sectcreate".into(),
            "-Xlinker".into(),
            "__TEXT".into(),
            "-Xlinker".into(),
            "__entitlements".into(),
            "-Xlinker".into(),
            tmp_xml.display().to_string(),
            "-Xlinker".into(),
            "-sectcreate".into(),
            "-Xlinker".into(),
            "__TEXT".into(),
            "-Xlinker".into(),
            "__ents_der".into(),
            "-Xlinker".into(),
            tmp_der.display().to_string(),
        ]);
        sim_ent_tmp_files.push(tmp_xml);
        sim_ent_tmp_files.push(tmp_der);
    }
    let mut lto_obj_path_for_cleanup: Option<PathBuf> = None;
    if llvm_lto.is_enabled() {
        let has_explicit_lto_obj = other_ldflags.iter().any(|f| f == "-object_path_lto");
        if !has_explicit_lto_obj {
            // The LTO object is scratch output: keep it in the build's own directory, not in a
            // `link/<key>` directory of the shared cache that would look like a CAS entry.
            let lto_dir = match ctx.mat_dir {
                Some(mat) => mat.join("lto").join(&link_key),
                None => cache_dir.join(".staging-lto").join(&link_key),
            };
            fs::create_dir_all(&lto_dir)?;
            let lto_obj_path = lto_dir.join(if llvm_lto == LlvmLtoMode::Thin {
                "lto-thin.o"
            } else {
                "lto-full.o"
            });
            if lto_obj_path.is_dir() {
                let _ = fs::remove_dir_all(&lto_obj_path);
            } else if lto_obj_path.is_file() {
                let _ = fs::remove_file(&lto_obj_path);
            }
            clang_args.push("-Xlinker".into());
            clang_args.push("-object_path_lto".into());
            clang_args.push("-Xlinker".into());
            clang_args.push(lto_obj_path.display().to_string());
            lto_obj_path_for_cleanup = Some(lto_obj_path);
        }
        if llvm_lto == LlvmLtoMode::Thin && !other_ldflags.iter().any(|f| f == "-cache_path_lto") {
            let lto_cache_dir = cache_dir.join("lto-cache");
            fs::create_dir_all(&lto_cache_dir)?;
            clang_args.push("-Xlinker".into());
            clang_args.push("-cache_path_lto".into());
            clang_args.push("-Xlinker".into());
            clang_args.push(lto_cache_dir.display().to_string());
        }
    }
    clang_args.push("-o".into());
    clang_args.push(tmp_out.display().to_string());

    let t_link = std::time::Instant::now();
    let link_res = run_direct_tool_ctx(
        &tc.clang_bin,
        &clang_args,
        None,
        ctx,
        &format!("clang link ({})", target.module_name),
    );
    let produced = PublishMeta::measured(t_link.elapsed().as_millis() as u64, 1);
    for tmp_f in &sim_ent_tmp_files {
        let _ = fs::remove_file(tmp_f);
    }
    if let Err(err) = link_res {
        let _ = fs::remove_dir_all(&tmp_dir);
        if let Some(ref lto_p) = lto_obj_path_for_cleanup {
            if lto_p.is_dir() {
                let _ = fs::remove_dir_all(lto_p);
            } else {
                let _ = fs::remove_file(lto_p);
            }
        }
        return Err(err);
    }
    set_exec_permissions(&tmp_out)?;
    let output_identical = out_path.is_file()
        && fs::metadata(out_path)
            .ok()
            .zip(fs::metadata(&tmp_out).ok())
            .is_some_and(|(a, b)| a.len() == b.len())
        && ctx
            .stat_cache
            .hash_file(out_path)
            .ok()
            .zip(ctx.stat_cache.hash_file(&tmp_out).ok())
            .is_some_and(|(a, b)| a == b);
    let committed = atomic_commit_file_to_cas(&tmp_out, &cas_bin, produced);
    let _ = fs::remove_dir_all(&tmp_dir);
    committed?;
    if !output_identical {
        clone_or_copy_entry(&cas_bin, out_path)?;
        set_exec_permissions(out_path)?;
    }
    Ok((link_key, !output_identical, cas_bin))
}

/// `LD_RUNPATH_SEARCH_PATHS` values with build variables expanded; `$(inherited)` and values that
/// still reference an unknown variable are dropped.
pub(super) fn target_runpath_search_paths(target: &ResolvedPbxTarget) -> Vec<String> {
    let Some(raw) = target.build_settings.get("LD_RUNPATH_SEARCH_PATHS") else {
        return Vec::new();
    };
    let expanded = crate::pbxproj_build::substitute_build_variables(raw, &target.build_settings);
    split_shell_words(&expanded)
        .into_iter()
        .filter(|w| !w.is_empty() && !w.contains("$("))
        .collect()
}

pub(super) fn set_exec_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Collect deduplicated XCFramework slices for linking a target, enforcing two soundness rules:
/// 1. Static XCFrameworks already linked inside a dynamic framework/dylib dependency MUST NOT
///    propagate across the dynamic-framework boundary unless the downstream target itself links
///    them directly (or via a static library dependency).
/// 2. Duplicate XCFramework slices across `linked_dep_arts` and `spec_xcframeworks` are emitted
///    at most once.
pub(super) fn collect_effective_xcframeworks_for_link<'a>(
    target: &ResolvedPbxTarget,
    spm_deps: &[BuiltDirectSpmTarget],
    linked_dep_arts: &[&'a BuiltDirectTarget],
    spec_xcframeworks: &'a [ResolvedXcFrameworkSlice],
) -> Vec<&'a ResolvedXcFrameworkSlice> {
    let mut direct_xcf_dirs: BTreeSet<PathBuf> = target.xcframeworks.iter().cloned().collect();
    for spm_art in spm_deps {
        for xcf in &spm_art.xcframeworks {
            direct_xcf_dirs.insert(xcf.xcframework_dir.clone());
        }
    }
    let mut dynamic_dep_static_xcf_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_xcf_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut out: Vec<&'a ResolvedXcFrameworkSlice> = Vec::new();
    for dep_art in linked_dep_arts {
        if dep_art.appex_bundle.is_some()
            || dep_art.product_type == "com.apple.product-type.application"
        {
            continue;
        }
        let is_dynamic_boundary = dep_art.framework_bundle.is_some()
            || dep_art.product_type == "com.apple.product-type.library.dynamic";
        for xcf in &dep_art.resolved_xcframeworks {
            if xcf.linkage.is_static() {
                if is_dynamic_boundary {
                    dynamic_dep_static_xcf_dirs.insert(xcf.xcframework_dir.clone());
                } else if seen_xcf_dirs.insert(xcf.xcframework_dir.clone()) {
                    out.push(xcf);
                }
            }
        }
    }
    for xcf in spec_xcframeworks {
        if xcf.linkage.is_static()
            && dynamic_dep_static_xcf_dirs.contains(&xcf.xcframework_dir)
            && !direct_xcf_dirs.contains(&xcf.xcframework_dir)
        {
            continue;
        }
        if seen_xcf_dirs.insert(xcf.xcframework_dir.clone()) {
            out.push(xcf);
        }
    }
    out
}

/// Remove `-rpath <path>` pairs (and `-Xlinker -rpath -Xlinker <path>` quads) from `extra` when
/// `base` already emits the same rpath.
pub(super) fn drop_rpaths_already_in_base(base: &[String], extra: &mut Vec<String>) {
    let base_rpaths: BTreeSet<&str> = base
        .windows(4)
        .filter(|w| w[0] == "-Xlinker" && w[1] == "-rpath" && w[2] == "-Xlinker")
        .map(|w| w[3].as_str())
        .chain(
            base.windows(2)
                .enumerate()
                .filter(|&(idx, w)| {
                    w[0] == "-rpath"
                        && idx
                            .checked_sub(1)
                            .and_then(|p| base.get(p))
                            .map(String::as_str)
                            != Some("-Xlinker")
                })
                .map(|(_, w)| w[1].as_str()),
        )
        .collect();
    if base_rpaths.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(extra.len());
    let mut i = 0usize;
    while i < extra.len() {
        if extra[i] == "-Xlinker"
            && extra.get(i + 1).map(String::as_str) == Some("-rpath")
            && extra.get(i + 2).map(String::as_str) == Some("-Xlinker")
            && extra
                .get(i + 3)
                .is_some_and(|p| base_rpaths.contains(p.as_str()))
        {
            i += 4;
            continue;
        }
        if extra[i] == "-rpath"
            && extra
                .get(i + 1)
                .is_some_and(|p| base_rpaths.contains(p.as_str()))
        {
            i += 2;
            continue;
        }
        out.push(std::mem::take(&mut extra[i]));
        i += 1;
    }
    *extra = out;
}

pub(super) fn push_xcf_flags_dedup(
    xcf: &ResolvedXcFrameworkSlice,
    is_appex: bool,
    out: &mut Vec<String>,
) {
    if xcf.linkage == crate::xcframework::XcFrameworkLinkage::StaticLibrary {
        let slice_str = xcf.slice_dir.display().to_string();
        let has_l_pair = out.windows(2).any(|w| w[0] == "-L" && w[1] == slice_str);
        if !has_l_pair {
            out.push("-L".into());
            out.push(slice_str);
        }
    }
    let xcf_flags = xcf.linker_flags(is_appex);
    let mut fi = 0usize;
    while fi < xcf_flags.len() {
        if xcf_flags[fi] == "-Xlinker"
            && fi + 3 < xcf_flags.len()
            && xcf_flags[fi + 2] == "-Xlinker"
        {
            let quad = &xcf_flags[fi..fi + 4];
            if !out.windows(4).any(|w| w == quad) {
                out.extend(quad.iter().cloned());
            }
            fi += 4;
            continue;
        }
        if matches!(
            xcf_flags[fi].as_str(),
            "-F" | "-L" | "-framework" | "-weak_framework" | "-rpath" | "-Xlinker"
        ) && let Some(val) = xcf_flags.get(fi + 1)
        {
            let already = out
                .windows(2)
                .any(|w| w[0] == xcf_flags[fi] && w[1] == *val);
            if !already {
                out.push(xcf_flags[fi].clone());
                out.push(val.clone());
            }
            fi += 2;
            continue;
        }
        if !out.contains(&xcf_flags[fi]) {
            out.push(xcf_flags[fi].clone());
        }
        fi += 1;
    }
}

/// Decide whether a SwiftPM static archive (`lib<module>.a`) must be passed with `-force_load`.
///
/// Xcode links every SwiftPM target as a relocatable `.o` object file (`ld -r`) rather than a `.a`
/// archive, so Objective-C categories (`FMDatabaseAdditions.m` in `RSDatabaseObjC`) AND Swift
/// `@objc` / `@IBInspectable` extensions on UIKit/Foundation classes (`UIBarButtonItem+RSCore.swift`
/// in `RSCore`) are always loaded even when `OTHER_LDFLAGS` omits `-ObjC`. Because Direct Engine
/// archives SwiftPM targets into `lib<module>.a`, executables/appexes/unit tests force-load every
/// SwiftPM archive that does not pull a prebuilt static `.xcframework` (while `-dead_strip` still
/// strips unreferenced code), and dynamic frameworks follow `force_load_spm_keys`.
pub(super) fn should_force_load_spm_archive(
    spm_art: &BuiltDirectSpmTarget,
    is_dylib: bool,
    force_load_spm_keys: Option<&BTreeSet<String>>,
) -> bool {
    if spm_art.archive_path.is_none() {
        return false;
    }
    if is_dylib {
        match force_load_spm_keys {
            Some(ks) => ks.contains(&spm_art.key),
            None => spm_art.has_objc && !spm_art.xcframeworks.iter().any(|x| x.linkage.is_static()),
        }
    } else {
        !spm_art.xcframeworks.iter().any(|x| x.linkage.is_static())
    }
}

/// Deduplicate static SwiftPM archives when linking a hosted `.xctest` bundle against
/// `-bundle_loader <TEST_HOST>`.
///
/// Any static SwiftPM archive already force-loaded into `TEST_HOST` (which is linked with
/// `-export_dynamic`) has all of its exported symbols available through `-bundle_loader`.
/// Linking the same static archive a second time into `.xctest` creates a second copy of Swift
/// type metadata pointers across Mach-O image boundaries, breaking cross-boundary dynamic casts
/// (`catch let err as SomePackageError`, `as?`, protocol witness checks).
///
/// Strips `archive_path` and `archive_digest` on host-owned static SwiftPM entries while keeping
/// their system framework/library flags (`linker_frameworks`, `linker_libraries`, `has_cxx`) so
/// direct references from test objects still link cleanly. Returns the filtered link slice and the
/// set of host-owned SPM target keys (so bundle resource staging can avoid duplicate copies too).
pub(super) fn filter_xctest_spm_deps_for_host_bundle_loader(
    test_spm_deps: &[BuiltDirectSpmTarget],
    host_app_spm_deps: &[BuiltDirectSpmTarget],
) -> (Vec<BuiltDirectSpmTarget>, BTreeSet<String>) {
    let host_loaded_keys: BTreeSet<String> = host_app_spm_deps
        .iter()
        .filter(|a| should_force_load_spm_archive(a, false, None))
        .map(|a| a.key.clone())
        .collect();
    if host_loaded_keys.is_empty() {
        return (test_spm_deps.to_vec(), host_loaded_keys);
    }
    let filtered = test_spm_deps
        .iter()
        .map(|sa| {
            if host_loaded_keys.contains(&sa.key) {
                let mut stripped = sa.clone();
                stripped.archive_path = None;
                stripped.archive_digest = None;
                stripped
            } else {
                sa.clone()
            }
        })
        .collect();
    (filtered, host_loaded_keys)
}

/// Determine which static SwiftPM archives linked into a dynamic framework/dylib `target`
/// must be `-force_load`ed so downstream apps/extensions that depend on `target` (without
/// directly listing those SPM products themselves) resolve their exported symbols.
///
/// Rules (matching Xcode's dynamic-framework SwiftPM linking):
/// 1. Only applies when `target` has at least one non-test downstream dependent in `proj`.
/// 2. An SPM archive `spm_art` is force-loaded ONLY when NO downstream dependent of `target`
///    also directly links that same SPM target (diamond-shared SPM dependencies such as
///    `SignalServiceKit` + `Signal` both linking `LibSignalClient`/`SignalRingRTC` must use
///    normal archive resolution instead of force-loading every member into the framework).
/// 3. Never force-load an SPM archive that pulls a prebuilt static `.xcframework` (prevents
///    dragging duplicate runtime symbols such as `_rust_eh_personality` across two staticlib
///    `.xcframework`s linked into the same framework).
pub(super) fn collect_dylib_force_load_spm_keys(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    target_spm_deps: &[BuiltDirectSpmTarget],
    spm_compiled: &CompiledSpmGraphOut,
) -> BTreeSet<String> {
    let mut rev_deps: BTreeMap<&str, Vec<&ResolvedPbxTarget>> = BTreeMap::new();
    for other in &proj.targets {
        if other.is_unit_test() || other.is_ui_test() {
            continue;
        }
        for dep_id in &other.dependency_target_ids {
            rev_deps.entry(dep_id.as_str()).or_default().push(other);
        }
    }

    let mut downstream: Vec<&ResolvedPbxTarget> = Vec::new();
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    seen_ids.insert(target.id.as_str());
    let mut stack: Vec<&str> = vec![target.id.as_str()];
    while let Some(cur) = stack.pop() {
        if let Some(parents) = rev_deps.get(cur) {
            for p in parents {
                if seen_ids.insert(p.id.as_str()) {
                    downstream.push(p);
                    stack.push(p.id.as_str());
                }
            }
        }
    }
    if downstream.is_empty() {
        return BTreeSet::new();
    }

    let mut downstream_direct_spm_keys: BTreeSet<String> = BTreeSet::new();
    for other in &downstream {
        if other.swift_package_products.is_empty() {
            continue;
        }
        if let Ok(arts) = resolve_direct_spm_artifacts(&other.swift_package_products, spm_compiled)
        {
            for a in arts {
                downstream_direct_spm_keys.insert(a.key);
            }
        }
    }

    let mut out = BTreeSet::new();
    for spm_art in target_spm_deps {
        if spm_art.archive_path.is_none() {
            continue;
        }
        if downstream_direct_spm_keys.contains(&spm_art.key) {
            continue;
        }
        if spm_art.xcframeworks.iter().any(|x| x.linkage.is_static()) {
            continue;
        }
        out.insert(spm_art.key.clone());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_xcf_slice(
        name: &str,
        linkage: crate::xcframework::XcFrameworkLinkage,
    ) -> ResolvedXcFrameworkSlice {
        let dir = PathBuf::from(format!("/vendor/{name}.xcframework"));
        let slice_dir = dir.join("ios-arm64-simulator");
        let is_fw = !matches!(
            linkage,
            crate::xcframework::XcFrameworkLinkage::StaticLibrary
        );
        let lib_rel = if is_fw {
            format!("{name}.framework")
        } else {
            format!("lib{name}.a")
        };
        let lib_path = slice_dir.join(&lib_rel);
        let bin_path = if is_fw {
            lib_path.join(name)
        } else {
            lib_path.clone()
        };
        ResolvedXcFrameworkSlice {
            xcframework_dir: dir,
            xcframework_name: name.to_string(),
            info: crate::xcframework::XcFrameworkSliceInfo {
                library_identifier: "ios-arm64-simulator".into(),
                library_path: lib_rel,
                binary_path: None,
                headers_path: None,
                bitcode_symbol_maps_path: None,
                debug_symbols_path: None,
                supported_platform: "ios".into(),
                supported_platform_variant: Some("simulator".into()),
                supported_architectures: vec!["arm64".into()],
            },
            slice_dir,
            library_path: lib_path,
            binary_path: bin_path,
            binary_rel_in_framework: is_fw.then(|| PathBuf::from(name)),
            framework_name: is_fw.then(|| name.to_string()),
            headers_dir: None,
            modulemap_path: None,
            swiftmodule_search_dir: None,
            companion_bundles: Vec::new(),
            linkage,
        }
    }

    fn fake_built_dep(
        name: &str,
        product_type: &str,
        framework_bundle: Option<PathBuf>,
        xcfs: Vec<ResolvedXcFrameworkSlice>,
    ) -> BuiltDirectTarget {
        BuiltDirectTarget {
            product_name: name.into(),
            module_name: name.into(),
            bundle_id: format!("io.xcloom.{name}"),
            short_version: "1.0".into(),
            product_type: product_type.into(),
            link_path: Some(PathBuf::from(format!("/out/{name}"))),
            unstripped_macho_path: None,
            swiftmodule_dir: None,
            swiftmodule_abi_digest: None,
            swiftmodule_abi_pruned: false,
            swift_recompiled_this_build: false,
            dynamic_export_digest: None,
            is_mergeable: false,
            public_header_dirs: Vec::new(),
            compile_framework_dir: None,
            modulemap_path: None,
            framework_bundle,
            appex_bundle: None,
            resource_bundle: None,
            bundle_digest: String::new(),
            explicit_entitlements: None,
            resolved_xcframeworks: xcfs,
            has_cxx: false,
            pre_signed: false,
            embedded_profile_bundle_id: None,
            hot_entry: None,
        }
    }

    #[test]
    fn static_xcframework_does_not_cross_dynamic_framework_boundary_and_dedups_across_deps() {
        use crate::xcframework::XcFrameworkLinkage;
        let static_xcf = fake_xcf_slice("StaticSDK", XcFrameworkLinkage::StaticLibrary);
        let dyn_xcf = fake_xcf_slice("DynamicSDK", XcFrameworkLinkage::DynamicFramework);
        let app = target_with_settings(&[]);

        // 1. Dynamic framework dependency owns StaticSDK: App must NOT link StaticSDK even if
        //    present in transitive spec_xcframeworks.
        let dyn_fw = fake_built_dep(
            "CoreUI",
            "com.apple.product-type.framework",
            Some(PathBuf::from("/out/CoreUI.framework")),
            vec![static_xcf.clone()],
        );
        let spec_xcfs_1 = [static_xcf.clone(), dyn_xcf.clone()];
        let effective =
            collect_effective_xcframeworks_for_link(&app, &[], &[&dyn_fw], &spec_xcfs_1);
        let names: Vec<&str> = effective
            .iter()
            .map(|x| x.xcframework_name.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["DynamicSDK"],
            "StaticSDK inside dynamic CoreUI.framework must not propagate into App"
        );

        // 2. Static library dependency + direct spec_xcframeworks both include StaticSDK:
        //    StaticSDK must be emitted ONCE and flags deduplicated.
        let static_lib = fake_built_dep(
            "CoreStatic",
            "com.apple.product-type.library.static",
            None,
            vec![static_xcf.clone()],
        );
        let spec_xcfs_2 = [static_xcf.clone(), static_xcf.clone()];
        let deduped = collect_effective_xcframeworks_for_link(
            &app,
            &[],
            &[&static_lib, &dyn_fw],
            &spec_xcfs_2,
        );
        assert_eq!(
            deduped.len(),
            1,
            "duplicate static XCFramework across static dep and spec must be deduplicated"
        );
        let mut flags = Vec::new();
        push_xcf_flags_dedup(&static_xcf, false, &mut flags);
        push_xcf_flags_dedup(&static_xcf, false, &mut flags);
        assert_eq!(
            flags
                .iter()
                .filter(|f| f.ends_with("libStaticSDK.a"))
                .count(),
            1,
            "linker flags must not duplicate static archive path: {flags:?}"
        );

        // 3. Appex dynamic XCFramework emits two `-rpath` pairs: both pairs must survive intact
        //    without dropping the second `-rpath` flag or duplicating pairs on repeated pushes.
        let mut appex_flags = Vec::new();
        push_xcf_flags_dedup(&dyn_xcf, true, &mut appex_flags);
        push_xcf_flags_dedup(&dyn_xcf, true, &mut appex_flags);
        assert_eq!(
            appex_flags
                .windows(2)
                .filter(|w| w[0] == "-rpath" && w[1] == "@executable_path/../../Frameworks")
                .count(),
            1,
            "expected exactly one -rpath @executable_path/../../Frameworks pair: {appex_flags:?}"
        );
        assert_eq!(
            appex_flags
                .windows(2)
                .filter(|w| w[0] == "-rpath" && w[1] == "@executable_path/Frameworks")
                .count(),
            1,
            "expected exactly one -rpath @executable_path/Frameworks pair: {appex_flags:?}"
        );

        // 4. The appex base link flags already carry both rpaths as `-Xlinker` quads, so the
        //    XCFramework repeats are dropped while its `-F` / `-framework` flags survive.
        let base: Vec<String> = [
            "-Xlinker",
            "-rpath",
            "-Xlinker",
            "@executable_path/Frameworks",
            "-Xlinker",
            "-rpath",
            "-Xlinker",
            "@executable_path/../../Frameworks",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut deduped_appex = appex_flags.clone();
        deduped_appex.push("-Xlinker".into());
        deduped_appex.push("-merge_framework".into());
        deduped_appex.push("-Xlinker".into());
        deduped_appex.push("Merged".into());
        drop_rpaths_already_in_base(&base, &mut deduped_appex);
        assert!(
            !deduped_appex.iter().any(|f| f == "-rpath"),
            "rpaths already in base flags must be dropped: {deduped_appex:?}"
        );
        assert!(
            deduped_appex.windows(2).any(|w| w[0] == "-framework"),
            "non-rpath XCFramework flags must survive: {deduped_appex:?}"
        );
        assert!(
            deduped_appex
                .windows(4)
                .any(|w| w == ["-Xlinker", "-merge_framework", "-Xlinker", "Merged"]),
            "unrelated -Xlinker quads must survive: {deduped_appex:?}"
        );

        // 5. A non-appex app base only has `@executable_path/Frameworks`; an rpath the base lacks
        //    is kept.
        let mut app_flags = Vec::new();
        push_xcf_flags_dedup(&dyn_xcf, true, &mut app_flags);
        drop_rpaths_already_in_base(&base[..4], &mut app_flags);
        assert_eq!(
            app_flags
                .windows(2)
                .filter(|w| w[0] == "-rpath")
                .map(|w| w[1].as_str())
                .collect::<Vec<_>>(),
            vec!["@executable_path/../../Frameworks"],
            "only rpaths missing from the base must remain: {app_flags:?}"
        );
    }

    #[test]
    fn product_link_flags_follow_xcode_product_types_even_with_swift_main() {
        use xcloom_core::config::ApplePlatform::{Ios, IosSimulator, TvOs, WatchOs};
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("WidgetsBundle.swift");
        fs::write(&bundle, "@main\nstruct WidgetsBundle: WidgetBundle {}\n").unwrap();
        let flags = |ptype: &str, settings: &[(&str, &str)], ldflags: &[&str], p| {
            let mut t = target_with_settings(settings);
            t.product_type = ptype.into();
            t.sources = vec![crate::pbxproj_build::PbxSourceFile {
                path: bundle.clone(),
                language: SourceLanguage::Swift,
                compiler_flags: Vec::new(),
            }];
            let ldflags: Vec<String> = ldflags.iter().map(|s| s.to_string()).collect();
            product_link_flags(&t, &ldflags, p)
        };
        let ext = flags(
            "com.apple.product-type.app-extension",
            &[],
            &[],
            IosSimulator,
        );
        assert_eq!(ext.entry_point.as_deref(), Some("_NSExtensionMain"));
        assert_eq!(ext.libs, vec!["-framework", "Foundation"]);
        let ek = flags(
            "com.apple.product-type.extensionkit-extension",
            &[],
            &[],
            Ios,
        );
        assert_eq!(ek.entry_point.as_deref(), Some("_NSExtensionMain"));
        let wk = flags(
            "com.apple.product-type.watchkit2-extension",
            &[],
            &[],
            WatchOs,
        );
        assert_eq!(wk.entry_point.as_deref(), Some("_WKExtensionMain"));
        assert_eq!(wk.libs, vec!["-framework", "WatchKit"]);
        let tv = flags("com.apple.product-type.tv-app-extension", &[], &[], TvOs);
        assert_eq!(tv.entry_point.as_deref(), Some("_TVExtensionMain"));
        assert_eq!(tv.libs, vec!["-framework", "TVServices"]);
        // App Clips link AppClip.framework and have no special entry point.
        let clip = flags(
            "com.apple.product-type.application.on-demand-install-capable",
            &[],
            &[],
            IosSimulator,
        );
        assert_eq!(clip.entry_point, None);
        assert_eq!(clip.libs, vec!["-framework", "AppClip"]);
        let app = flags("com.apple.product-type.application", &[], &[], Ios);
        assert_eq!(app, crate::pbxproj_build::ProductLinkFlags::default());
        // Explicit -e, LD_ENTRY_POINT overrides and an empty LD_ENTRY_POINT.
        for explicit in [
            &["-Xlinker", "-e", "-Xlinker", "_custom"][..],
            &["-Wl,-e,_custom"],
        ] {
            let f = flags("com.apple.product-type.app-extension", &[], explicit, Ios);
            assert_eq!(f.entry_point, None);
        }
        let custom = flags(
            "com.apple.product-type.app-extension",
            &[("LD_ENTRY_POINT", "_myMain")],
            &[],
            Ios,
        );
        assert_eq!(custom.entry_point.as_deref(), Some("_myMain"));
        let off = flags(
            "com.apple.product-type.app-extension",
            &[("LD_ENTRY_POINT", "")],
            &[],
            Ios,
        );
        assert_eq!(off.entry_point, None);
        // Already linked frameworks are not repeated.
        let mut t = target_with_settings(&[]);
        t.product_type = "com.apple.product-type.app-extension".into();
        t.system_frameworks = vec!["Foundation".into()];
        assert!(product_link_flags(&t, &[], Ios).libs.is_empty());
    }

    fn target_with_settings(pairs: &[(&str, &str)]) -> ResolvedPbxTarget {
        let mut bs = BTreeMap::new();
        for (k, v) in pairs {
            bs.insert((*k).to_string(), (*v).to_string());
        }
        ResolvedPbxTarget {
            id: "T1".into(),
            name: "Demo".into(),
            product_name: "Demo".into(),
            module_name: "Demo".into(),
            bundle_id: "io.xcloom.demo".into(),
            product_type: "com.apple.product-type.framework".into(),
            deployment_target: "14.0".into(),
            explicit_deployment_target: None,
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            infoplist_file: None,
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            prefix_header: None,
            modulemap_file: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            build_settings: bs,
            sources: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            header_search_dirs: Vec::new(),
            system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            xcframeworks: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: Vec::new(),
            shell_script_phases: Vec::new(),
            settings_diagnostics: Vec::new(),
        }
    }

    #[test]
    fn mergeable_library_and_merged_binary_type_respect_debug_vs_release() {
        let t_off = target_with_settings(&[]);
        assert!(!target_is_mergeable_library(&t_off));
        assert!(!target_merges_frameworks(&t_off, true));
        assert!(!target_merges_frameworks(&t_off, false));

        let t_mergeable = target_with_settings(&[("MERGEABLE_LIBRARY", "YES")]);
        assert!(target_is_mergeable_library(&t_mergeable));

        let t_auto = target_with_settings(&[("MERGED_BINARY_TYPE", "automatic")]);
        assert!(
            !target_merges_frameworks(&t_auto, true),
            "automatic must keep Debug linking dynamic for fast incremental edits"
        );
        assert!(
            target_merges_frameworks(&t_auto, false),
            "automatic must merge mergeable frameworks in Release"
        );

        let t_manual = target_with_settings(&[("MERGED_BINARY_TYPE", "manual")]);
        assert!(target_merges_frameworks(&t_manual, true));
        assert!(target_merges_frameworks(&t_manual, false));
    }

    #[test]
    fn macho_dynamic_export_digest_fails_closed_on_non_macho_or_truncated() {
        let td = tempfile::tempdir().unwrap();
        let bad = td.path().join("bad.dylib");
        fs::write(&bad, b"not-a-macho").unwrap();
        assert!(compute_macho_dynamic_export_digest(&bad).is_none());
        let missing = td.path().join("missing.dylib");
        assert!(compute_macho_dynamic_export_digest(&missing).is_none());
    }

    fn build_synthetic_dylib_64(
        header_flags: u32,
        minos: u32,
        include_reexport_lc: bool,
        sym_desc: u16,
        trie_flags: u8,
        sym_addr: u64,
    ) -> Vec<u8> {
        const MH_MAGIC_64: u32 = 0xfeed_facf;
        const MH_DYLIB: u32 = 0x6;
        const LC_SYMTAB: u32 = 0x2;
        const LC_ID_DYLIB: u32 = 0xd;
        const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
        const LC_BUILD_VERSION: u32 = 0x32;
        const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;

        // Minimal export trie: root (term=0, 1 child "_foo" -> child_off) -> child (term=2: flags, addr_uleb, 0 children)
        let mut trie = Vec::new();
        trie.push(0u8); // root terminal size = 0
        trie.push(1u8); // 1 child
        trie.extend_from_slice(b"_foo\0");
        let child_off_pos = trie.len();
        trie.push(0u8); // placeholder uleb128 child_off
        let child_off = trie.len() as u8;
        trie[child_off_pos] = child_off;
        // encode terminal payload: flags (1 byte) + addr (1-byte uleb128 for small addr)
        let addr_byte = (sym_addr & 0x7f) as u8;
        trie.push(2u8); // terminal size = 2
        trie.push(trie_flags);
        trie.push(addr_byte);
        trie.push(0u8); // 0 children

        let mut strtab = vec![0u8];
        let foo_strx = strtab.len() as u32;
        strtab.extend_from_slice(b"_foo\0");

        let mut nlist = Vec::new();
        nlist.extend_from_slice(&foo_strx.to_le_bytes());
        nlist.push(0x0f); // N_SECT | N_EXT
        nlist.push(1); // n_sect
        nlist.extend_from_slice(&sym_desc.to_le_bytes());
        nlist.extend_from_slice(&sym_addr.to_le_bytes());

        // Build load commands
        let mut cmds = Vec::new();
        let mut ncmds = 0u32;

        // LC_ID_DYLIB
        let id_name = b"@rpath/Demo.framework/Demo\0";
        let id_cmdsize = ((24 + id_name.len() + 7) & !7) as u32;
        cmds.extend_from_slice(&LC_ID_DYLIB.to_le_bytes());
        cmds.extend_from_slice(&id_cmdsize.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes()); // name offset
        cmds.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // cur_ver
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // compat_ver
        cmds.extend_from_slice(id_name);
        while cmds.len() % 8 != 0 {
            cmds.push(0);
        }
        ncmds += 1;

        if include_reexport_lc {
            let re_name = b"@rpath/Sub.framework/Sub\0";
            let re_cmdsize = ((24 + re_name.len() + 7) & !7) as u32;
            cmds.extend_from_slice(&LC_REEXPORT_DYLIB.to_le_bytes());
            cmds.extend_from_slice(&re_cmdsize.to_le_bytes());
            cmds.extend_from_slice(&24u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
            cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
            cmds.extend_from_slice(re_name);
            while cmds.len() % 8 != 0 {
                cmds.push(0);
            }
            ncmds += 1;
        }

        // LC_BUILD_VERSION (24 bytes)
        cmds.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&1u32.to_le_bytes()); // PLATFORM_MACOS
        cmds.extend_from_slice(&minos.to_le_bytes());
        cmds.extend_from_slice(&0x000f_0000u32.to_le_bytes()); // sdk 15.0
        cmds.extend_from_slice(&0u32.to_le_bytes()); // ntools
        ncmds += 1;

        let trie_off = 32 + cmds.len() + 16 + 24; // after exports_trie (16) + symtab (24)
        let sym_off = trie_off + trie.len();
        let str_off = sym_off + nlist.len();

        // LC_DYLD_EXPORTS_TRIE (16 bytes)
        cmds.extend_from_slice(&LC_DYLD_EXPORTS_TRIE.to_le_bytes());
        cmds.extend_from_slice(&16u32.to_le_bytes());
        cmds.extend_from_slice(&(trie_off as u32).to_le_bytes());
        cmds.extend_from_slice(&(trie.len() as u32).to_le_bytes());
        ncmds += 1;

        // LC_SYMTAB (24 bytes)
        cmds.extend_from_slice(&LC_SYMTAB.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&(sym_off as u32).to_le_bytes());
        cmds.extend_from_slice(&1u32.to_le_bytes());
        cmds.extend_from_slice(&(str_off as u32).to_le_bytes());
        cmds.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
        ncmds += 1;

        let mut buf = Vec::new();
        buf.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&MH_DYLIB.to_le_bytes());
        buf.extend_from_slice(&ncmds.to_le_bytes());
        buf.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
        buf.extend_from_slice(&header_flags.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved
        buf.extend_from_slice(&cmds);
        buf.extend_from_slice(&trie);
        buf.extend_from_slice(&nlist);
        buf.extend_from_slice(&strtab);
        buf
    }

    #[test]
    fn macho_dynamic_export_digest_catches_weak_flags_header_flags_build_ver_and_reexport() {
        const MH_APP_EXTENSION_SAFE: u32 = 0x0200_0000;
        const N_WEAK_DEF: u16 = 0x0080;
        const EXPORT_WEAK_DEF: u8 = 0x04;

        let base = build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, false, 0, 0, 0x10);
        let d_base = compute_macho_dynamic_export_digest_bytes(&base).expect("valid dylib");

        // Body-only address shift keeps digest identical!
        let shifted = build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, false, 0, 0, 0x48);
        let d_shifted = compute_macho_dynamic_export_digest_bytes(&shifted).unwrap();
        assert_eq!(
            d_base, d_shifted,
            "address-only shift must keep export-surface digest stable"
        );

        // Weak vs strong export flag change (both n_desc and export trie flags) MUST invalidate!
        let weak_desc =
            build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, false, N_WEAK_DEF, 0, 0x10);
        assert_ne!(
            d_base,
            compute_macho_dynamic_export_digest_bytes(&weak_desc).unwrap(),
            "N_WEAK_DEF n_desc change MUST change export digest"
        );
        let weak_trie =
            build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, false, 0, EXPORT_WEAK_DEF, 0x10);
        assert_ne!(
            d_base,
            compute_macho_dynamic_export_digest_bytes(&weak_trie).unwrap(),
            "export trie weak-definition flag change MUST change export digest"
        );

        // `MH_APP_EXTENSION_SAFE` Mach-O header flag change MUST invalidate!
        let appext = build_synthetic_dylib_64(
            0x0010_0085 | MH_APP_EXTENSION_SAFE,
            0x000e_0000,
            false,
            0,
            0,
            0x10,
        );
        assert_ne!(
            d_base,
            compute_macho_dynamic_export_digest_bytes(&appext).unwrap(),
            "MH_APP_EXTENSION_SAFE header flag change MUST change export digest"
        );

        // `LC_BUILD_VERSION` minos change MUST invalidate!
        let newer_os = build_synthetic_dylib_64(0x0010_0085, 0x000f_0000, false, 0, 0, 0x10);
        assert_ne!(
            d_base,
            compute_macho_dynamic_export_digest_bytes(&newer_os).unwrap(),
            "LC_BUILD_VERSION minos change MUST change export digest"
        );

        // `LC_REEXPORT_DYLIB` MUST fail closed (`None`) so callers always relink!
        let reexport = build_synthetic_dylib_64(0x0010_0085, 0x000e_0000, true, 0, 0, 0x10);
        assert!(
            compute_macho_dynamic_export_digest_bytes(&reexport).is_none(),
            "LC_REEXPORT_DYLIB must fail closed (None)"
        );
    }

    #[test]
    fn collect_dylib_force_load_spm_keys_matches_single_owner_vs_diamond_and_static_xcf() {
        use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep};
        use crate::xcframework::XcFrameworkLinkage;

        let make_spm =
            |key: &str, module: &str, xcfs: Vec<ResolvedXcFrameworkSlice>| BuiltDirectSpmTarget {
                key: key.into(),
                module_name: module.into(),
                archive_path: Some(PathBuf::from(format!("/out/lib{module}.a"))),
                archive_digest: None,
                swiftmodule_dir: None,
                swiftmodule_digest: None,
                abi_pruned: false,
                recompiled_this_build: false,
                public_headers_dir: None,
                modulemap_path: None,
                resource_bundle: None,
                resource_bundle_digest: String::new(),
                macro_plugins: Vec::new(),
                xcframeworks: xcfs,
                linker_frameworks: Vec::new(),
                linker_libraries: Vec::new(),
                has_cxx: false,
                has_objc: false,
                hot_entry: None,
            };

        let owned = make_spm("pkg::OwnedUI", "OwnedUI", Vec::new());
        let shared = make_spm("pkg::SharedCore", "SharedCore", Vec::new());
        let static_ffi = make_spm(
            "pkg::RustFfiWrap",
            "RustFfiWrap",
            vec![fake_xcf_slice(
                "LibRustFfi",
                XcFrameworkLinkage::StaticLibrary,
            )],
        );

        let mut compiled = CompiledSpmGraphOut::default();
        compiled
            .graph
            .products_by_name
            .insert("OwnedUI".into(), vec!["pkg::OwnedUI".into()]);
        compiled
            .graph
            .products_by_name
            .insert("SharedCore".into(), vec!["pkg::SharedCore".into()]);
        compiled
            .graph
            .products_by_name
            .insert("RustFfiWrap".into(), vec!["pkg::RustFfiWrap".into()]);
        compiled
            .built_targets
            .insert("pkg::OwnedUI".into(), owned.clone());
        compiled
            .built_targets
            .insert("pkg::SharedCore".into(), shared.clone());
        compiled
            .built_targets
            .insert("pkg::RustFfiWrap".into(), static_ffi.clone());

        let mut fw = target_with_settings(&[]);
        fw.id = "FW".into();
        fw.name = "Kit".into();
        fw.product_type = "com.apple.product-type.framework".into();

        let mut app = target_with_settings(&[]);
        app.id = "APP".into();
        app.name = "App".into();
        app.dependency_target_ids = vec!["FW".into()];
        app.swift_package_products = vec![PbxSwiftPackageProductDep {
            product_name: "SharedCore".into(),
            remote_url: None,
            package_dir: None,
            package_identity: Some("pkg".into()),
        }];

        let proj = PbxProject {
            pbxproj_path: PathBuf::from("/tmp/App.xcodeproj/project.pbxproj"),
            source_root: PathBuf::from("/tmp"),
            targets: vec![fw.clone(), app],
            local_spm_packages: Vec::new(),
            remote_spm_packages: Vec::new(),
            unsupported_inputs: Vec::new(),
            sync_group_roots: Vec::new(),
            recursive_header_roots: Vec::new(),
            cocoapods_pods_root: None,
            available_configurations: Vec::new(),
        };

        let forced =
            collect_dylib_force_load_spm_keys(&fw, &proj, &[owned, shared, static_ffi], &compiled);
        assert!(
            forced.contains("pkg::OwnedUI"),
            "single-owner pure Swift/ObjC SPM archive must be force-loaded for downstream app"
        );
        assert!(
            !forced.contains("pkg::SharedCore"),
            "diamond-shared SPM archive linked directly by downstream app must NOT be force-loaded"
        );
        assert!(
            !forced.contains("pkg::RustFfiWrap"),
            "SPM archive backed by static .xcframework must NOT be force-loaded"
        );
    }

    #[test]
    fn should_force_load_spm_archive_preserves_objc_categories_without_breaking_static_xcf() {
        let make =
            |key: &str, has_objc: bool, xcfs: Vec<ResolvedXcFrameworkSlice>| BuiltDirectSpmTarget {
                key: key.into(),
                module_name: key.into(),
                archive_path: Some(PathBuf::from(format!("/out/lib{key}.a"))),
                archive_digest: None,
                swiftmodule_dir: None,
                swiftmodule_digest: None,
                abi_pruned: false,
                recompiled_this_build: false,
                public_headers_dir: None,
                modulemap_path: None,
                resource_bundle: None,
                resource_bundle_digest: String::new(),
                macro_plugins: Vec::new(),
                xcframeworks: xcfs,
                linker_frameworks: Vec::new(),
                linker_libraries: Vec::new(),
                has_cxx: false,
                has_objc,
                hot_entry: None,
            };

        let objc_cat = make("RSDatabaseObjC", true, Vec::new());
        let pure_swift = make("ArticlesDatabase", false, Vec::new());
        let objc_static_xcf = make(
            "ObjcWrapStaticXcf",
            true,
            vec![fake_xcf_slice(
                "VendorStatic",
                crate::xcframework::XcFrameworkLinkage::StaticLibrary,
            )],
        );

        assert!(
            should_force_load_spm_archive(&objc_cat, false, None),
            "app/test executable must force-load ObjC SwiftPM archive so categories like FMDatabaseAdditions load without -ObjC"
        );
        assert!(
            should_force_load_spm_archive(&pure_swift, false, None),
            "app/test executable must force-load Swift SwiftPM archives so @objc/@IBInspectable extensions like UIBarButtonItem+RSCore load without -ObjC"
        );
        assert!(
            !should_force_load_spm_archive(&objc_static_xcf, false, None),
            "archive pulling static .xcframework must not be force-loaded"
        );

        let mut dylib_keys = BTreeSet::new();
        dylib_keys.insert("ArticlesDatabase".to_string());
        assert!(should_force_load_spm_archive(
            &pure_swift,
            true,
            Some(&dylib_keys)
        ));
        assert!(!should_force_load_spm_archive(
            &objc_cat,
            true,
            Some(&dylib_keys)
        ));
    }

    #[test]
    fn filter_xctest_spm_deps_for_host_bundle_loader_deduplicates_host_static_spm_only() {
        let make =
            |key: &str, fws: Vec<&str>, has_cxx: bool, xcfs: Vec<ResolvedXcFrameworkSlice>| {
                BuiltDirectSpmTarget {
                    key: key.to_string(),
                    module_name: key.to_string(),
                    archive_path: Some(PathBuf::from(format!("/tmp/lib{key}.a"))),
                    archive_digest: Some([7u8; 32]),
                    swiftmodule_dir: None,
                    swiftmodule_digest: None,
                    recompiled_this_build: false,
                    abi_pruned: false,
                    public_headers_dir: None,
                    modulemap_path: None,
                    resource_bundle: None,
                    resource_bundle_digest: String::new(),
                    macro_plugins: Vec::new(),
                    xcframeworks: xcfs,
                    linker_frameworks: fws.into_iter().map(str::to_string).collect(),
                    linker_libraries: vec!["sqlite3".to_string()],
                    has_cxx,
                    has_objc: false,
                    hot_entry: None,
                }
            };

        let host_core = make(
            "FactoryCore",
            vec!["Foundation", "SwiftUI"],
            true,
            Vec::new(),
        );
        let test_only = make("FactoryCraftLint", Vec::new(), false, Vec::new());
        let static_xcf = make(
            "VendorStaticWrapper",
            Vec::new(),
            false,
            vec![fake_xcf_slice(
                "VendorStatic",
                crate::xcframework::XcFrameworkLinkage::StaticLibrary,
            )],
        );

        let (filtered, host_keys) = filter_xctest_spm_deps_for_host_bundle_loader(
            &[host_core.clone(), test_only.clone(), static_xcf.clone()],
            &[host_core.clone(), static_xcf.clone()],
        );

        assert!(host_keys.contains("FactoryCore"));
        assert!(!host_keys.contains("FactoryCraftLint"));
        assert!(
            !host_keys.contains("VendorStaticWrapper"),
            "non-force-loaded static xcframework wrapper must not be stripped from test link"
        );

        let out_core = filtered.iter().find(|a| a.key == "FactoryCore").unwrap();
        assert!(
            out_core.archive_path.is_none() && out_core.archive_digest.is_none(),
            "host-linked static SwiftPM archive must be omitted from hosted .xctest to avoid duplicate Swift metadata"
        );
        assert_eq!(out_core.linker_frameworks, vec!["Foundation", "SwiftUI"]);
        assert_eq!(out_core.linker_libraries, vec!["sqlite3"]);
        assert!(out_core.has_cxx);

        let out_lint = filtered
            .iter()
            .find(|a| a.key == "FactoryCraftLint")
            .unwrap();
        assert!(out_lint.archive_path.is_some());

        let out_xcf = filtered
            .iter()
            .find(|a| a.key == "VendorStaticWrapper")
            .unwrap();
        assert!(out_xcf.archive_path.is_some());
    }

    #[test]
    fn other_ldflags_file_taking_tokens_fold_into_link_cache_key_inputs() {
        let td = tempfile::tempdir().unwrap();
        let src = td.path();
        let exp = src.join("exports.txt");
        let unexp = src.join("unexports.txt");
        let order = src.join("app.order");
        let vendor = src.join("libVendor.a");
        let sect = src.join("embed.bin");
        let listed_obj = src.join("extra.o");
        let filelist = src.join("objs.filelist");
        fs::write(&exp, b"_keep_v1\n").unwrap();
        fs::write(&unexp, b"_hide_v1\n").unwrap();
        fs::write(&order, b"_main\n").unwrap();
        fs::write(&vendor, b"archive-v1").unwrap();
        fs::write(&sect, b"section-v1").unwrap();
        fs::write(&listed_obj, b"obj-v1").unwrap();
        fs::write(&filelist, format!("{}\n", listed_obj.display())).unwrap();

        let flags: Vec<String> = vec![
            "-Xlinker".into(),
            "-exported_symbols_list".into(),
            "-Xlinker".into(),
            "exports.txt".into(),
            format!("-Wl,-unexported_symbols_list,{}", unexp.display()),
            "-order_file".into(),
            order.display().to_string(),
            "-force_load".into(),
            vendor.display().to_string(),
            "-Wl,-sectcreate,__TEXT,__custom,".to_string() + &sect.display().to_string(),
            "-filelist".into(),
            filelist.display().to_string(),
        ];

        let found = collect_other_ldflags_input_files(&flags, src);
        for expected in [&exp, &unexp, &order, &vendor, &sect, &filelist, &listed_obj] {
            assert!(
                found.contains(expected),
                "expected {} in extracted OTHER_LDFLAGS inputs {found:?}",
                expected.display()
            );
        }

        let compute_key = || {
            let inputs: Vec<LinkKeyInput> = collect_other_ldflags_input_files(&flags, src)
                .into_iter()
                .map(LinkKeyInput::File)
                .collect();
            compute_link_cache_key_with_stat_cache(
                &LinkKeyInputs {
                    tc_domain: &[9u8; 32],
                    triple: "arm64-apple-ios18.0",
                    is_dylib: false,
                    is_appex: false,
                    is_debug: true,
                    install_name: None,
                    source_root: src,
                    normalized_link_flags: &flags,
                    ordered_inputs: &inputs,
                    cocoapods_state_digest: None,
                },
                None,
            )
            .unwrap()
        };

        let k0 = compute_key();
        fs::write(&exp, b"_keep_v2\n").unwrap();
        let k1 = compute_key();
        assert_ne!(
            k0, k1,
            "edit to -exported_symbols_list must invalidate link key"
        );

        fs::write(&order, b"_other\n").unwrap();
        let k2 = compute_key();
        assert_ne!(k1, k2, "edit to -order_file must invalidate link key");

        fs::write(&vendor, b"archive-v2").unwrap();
        let k3 = compute_key();
        assert_ne!(
            k2, k3,
            "edit to -force_load archive must invalidate link key"
        );

        fs::write(&sect, b"section-v2").unwrap();
        let k4 = compute_key();
        assert_ne!(
            k3, k4,
            "edit to -sectcreate payload must invalidate link key"
        );

        fs::write(&listed_obj, b"obj-v2").unwrap();
        let k5 = compute_key();
        assert_ne!(k4, k5, "edit to -filelist entry must invalidate link key");
    }

    #[test]
    fn swift_only_objcxx_target_links_libcxx_automatically() {
        let mut settings = BTreeMap::new();
        settings.insert("SWIFT_OBJC_INTEROP_MODE".into(), "objcxx".into());
        let swift_only_target = ResolvedPbxTarget {
            id: "T_SWIFT_CXX".into(),
            name: "SwiftCxxApp".into(),
            product_name: "SwiftCxxApp".into(),
            module_name: "SwiftCxxApp".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "io.xcloom.swiftcxx".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            infoplist_file: None,
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: vec![crate::pbxproj_build::PbxSourceFile {
                path: PathBuf::from("App.swift"),
                language: SourceLanguage::Swift,
                compiler_flags: Vec::new(),
            }],
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: Vec::new(),
            build_settings: settings,
            settings_diagnostics: Vec::new(),
        };
        assert!(
            target_link_needs_libcxx(&swift_only_target, false, &[]),
            "Swift-only target with SWIFT_OBJC_INTEROP_MODE=objcxx must link -lc++"
        );

        let mut plain_target = swift_only_target.clone();
        plain_target.build_settings.clear();
        assert!(!target_link_needs_libcxx(&plain_target, false, &[]));
        assert!(target_link_needs_libcxx(&plain_target, true, &[]));
    }
}
