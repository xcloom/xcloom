//! SwiftPM target content-addressed cache key, Clang-importer `-Xcc` flags, and testing-framework detection.

use super::super::appintents::swift_source_uses_appintents;
use super::{
    build_hot_target_entry, collect_dir_files_sorted, display_rel,
    fingerprint_header_dirs_memoized_with_repo_root, fingerprint_xcframework_slice,
    hash_modulemap_normalized, hash_swiftmodule_dir, normalize_cache_key_arg_with_roots,
    normalize_xcloom_vfsoverlay_argv, swiftc_load_plugin_executable_args, testing_swift_flags,
    BTreeMap, BTreeSet, CompiledHostMacroPlugin, DirectBuildCtx, DirectHotTargetBuildSpec,
    DirectHotTargetEntry, FullSpmGraph, HotTargetKind, Mutex, Path, PathBuf, PbxResourceItem,
    PbxSourceFile, ResolvedSpmTarget, ResolvedXcFrameworkSlice, Sha256, SourceLanguage,
    SpmBuildTuning, SpmInterfaceInfo, SpmSingleTargetSpec, SpmTargetType, StatHashCache,
};
use anyhow::Result;
use rayon::prelude::*;
use sha2::Digest;

pub(in crate::direct_macos) struct SpmTargetKeyInputs<'a> {
    pub(in crate::direct_macos) tc_domain: &'a [u8; 32],
    pub(in crate::direct_macos) xcode_product_build: &'a str,
    pub(in crate::direct_macos) spec: &'a ResolvedSpmTarget,
    pub(in crate::direct_macos) repo_root: Option<&'a Path>,
    pub(in crate::direct_macos) package_c99: &'a str,
    pub(in crate::direct_macos) is_debug: bool,
    pub(in crate::direct_macos) enable_spm_testing: bool,
    pub(in crate::direct_macos) enable_spm_hot_ready: bool,
    pub(in crate::direct_macos) uses_testing_frameworks: bool,
    pub(in crate::direct_macos) use_single_fe_wmo: bool,
    pub(in crate::direct_macos) tuning: &'a SpmBuildTuning,
    pub(in crate::direct_macos) swift_xcc_flags: &'a [String],
    pub(in crate::direct_macos) target_macros: &'a [CompiledHostMacroPlugin],
    pub(in crate::direct_macos) target_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    pub(in crate::direct_macos) dep_arts: &'a [SpmInterfaceInfo],
    pub(in crate::direct_macos) hdr_dirs: &'a [PathBuf],
    pub(in crate::direct_macos) sorted_sources: &'a [(String, &'a PbxSourceFile)],
    pub(in crate::direct_macos) plugin_generated_swift: &'a [PathBuf],
    pub(in crate::direct_macos) has_declared_resources: bool,
}

/// Return `true` when a buildable SwiftPM target contains Swift sources referencing `AppIntents`
/// (and is not a test/plugin/macro target), so we emit `.swiftconstvalues` and static
/// `Metadata.appintents/extract.actionsdata` alongside `lib<Module>.a`.
pub(in crate::direct_macos) fn spm_target_uses_appintents(
    spec: &ResolvedSpmTarget,
    sorted_sources: &[(String, &PbxSourceFile)],
    plugin_generated_swift: &[PathBuf],
    swift_shadow_map: Option<&BTreeMap<PathBuf, PathBuf>>,
    stat_cache: &StatHashCache,
) -> bool {
    if matches!(
        spec.target_type,
        SpmTargetType::Test | SpmTargetType::Plugin | SpmTargetType::Macro
    ) {
        return false;
    }
    let src_hit = sorted_sources
        .par_iter()
        .filter(|(_, sf)| sf.language == SourceLanguage::Swift)
        .any(|(_, sf)| {
            let effective = swift_shadow_map
                .and_then(|m| m.get(&sf.path))
                .map(PathBuf::as_path)
                .unwrap_or(sf.path.as_path());
            stat_cache.file_uses_appintents(effective, swift_source_uses_appintents)
        });
    if src_hit {
        return true;
    }
    plugin_generated_swift
        .par_iter()
        .any(|p| stat_cache.file_uses_appintents(p, swift_source_uses_appintents))
}

pub(in crate::direct_macos) fn compute_spm_target_cache_key(
    inputs: &SpmTargetKeyInputs<'_>,
    swift_shadow_map: Option<&BTreeMap<PathBuf, PathBuf>>,
    stat_cache: &StatHashCache,
    hdr_dir_cache: &Mutex<BTreeMap<PathBuf, [u8; 32]>>,
) -> Result<(String, [u8; 32])> {
    let spec = inputs.spec;
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-direct-spm-mod-v23\0");
    hasher.update(inputs.tc_domain);
    hasher.update(inputs.xcode_product_build.as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.package_identity.as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.package_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(inputs.package_c99.as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.name.as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.module_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.swift_language_mode.as_bytes());
    hasher.update(b"\0");
    let has_objc_sources = inputs
        .sorted_sources
        .iter()
        .any(|(_, s)| matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp));
    let objc_arc_enabled = inputs.sorted_sources.iter().any(|(_, s)| {
        matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp)
            && !spm_objc_arc_disabled(spec, s.language.clone())
    });
    let objc_modules_enabled = inputs.sorted_sources.iter().any(|(_, s)| {
        matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp)
            && !spm_objc_modules_disabled(spec, s.language.clone())
    });
    hasher.update([
        u8::from(inputs.is_debug),
        u8::from(inputs.enable_spm_testing),
        u8::from(inputs.tuning.use_wholemodule),
        u8::from(inputs.use_single_fe_wmo),
        u8::from(spec.package_access),
        u8::from(has_objc_sources),
        u8::from(objc_arc_enabled),
        u8::from(objc_modules_enabled),
        u8::from(inputs.has_declared_resources),
    ]);
    if objc_modules_enabled {
        hasher.update(b"-fmodule-name=");
        hasher.update(spec.module_name.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(inputs.tuning.swift_opt_flag.as_bytes());
    hasher.update(b"\0");
    hasher.update(inputs.tuning.clang_opt_flag.as_bytes());
    hasher.update(b"\0");
    if inputs.tuning.llvm_lto.is_enabled() {
        hasher.update(b"LTO\0");
        hasher.update(inputs.tuning.llvm_lto.as_str().as_bytes());
        hasher.update(b"\0");
    }
    if inputs.tuning.swift_lto.is_enabled() {
        hasher.update(b"SWIFT_LTO\0");
        hasher.update(inputs.tuning.swift_lto.as_str().as_bytes());
        hasher.update(b"\0");
    }
    if inputs.enable_spm_hot_ready {
        hasher.update(b"HOT_READY\0");
    }
    if inputs.uses_testing_frameworks {
        hasher.update(b"USES_TESTING_FW\0");
    }
    if spm_target_uses_appintents(
        spec,
        inputs.sorted_sources,
        inputs.plugin_generated_swift,
        swift_shadow_map,
        stat_cache,
    ) {
        hasher.update(b"APPINTENTS_STATIC_META_V1\0");
    }
    if spec.target_type == SpmTargetType::Executable
        && inputs.sorted_sources.iter().any(|(_, s)| {
            s.language == SourceLanguage::Swift
                && s.path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("main.swift"))
        })
    {
        hasher.update(b"EXEC_MAIN_SWIFT\0");
    }
    for f in normalize_xcloom_vfsoverlay_argv(&spec.swift_flags) {
        hasher.update(
            normalize_cache_key_arg_with_roots(&f, &spec.package_root, inputs.repo_root).as_bytes(),
        );
        hasher.update(b"\0");
    }
    // A shared option and a C++-only option produce different C commands.
    for flags in [&spec.c_flags, &spec.cxx_flags] {
        if !spec.c_flags.is_empty() || !spec.cxx_flags.is_empty() {
            hasher.update(flags.len().to_le_bytes());
        }
        for f in flags {
            hasher.update(
                normalize_cache_key_arg_with_roots(f, &spec.package_root, inputs.repo_root)
                    .as_bytes(),
            );
            hasher.update(b"\0");
        }
    }
    hasher.update(b"SWIFT_XCC\0");
    for f in normalize_xcloom_vfsoverlay_argv(inputs.swift_xcc_flags) {
        hasher.update(
            normalize_cache_key_arg_with_roots(&f, &spec.package_root, inputs.repo_root).as_bytes(),
        );
        hasher.update(b"\0");
    }
    hasher.update(spec.c_language_standard.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(
        spec.cxx_language_standard
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
    );
    hasher.update(b"\0");
    for mp in inputs.target_macros {
        hasher.update(mp.sha256_hex.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(b"XCF\0");
    hasher.update((inputs.target_xcframeworks.len() as u64).to_le_bytes());
    for xcf in inputs.target_xcframeworks {
        hasher.update(fingerprint_xcframework_slice(xcf, stat_cache)?);
    }
    for da in inputs.dep_arts {
        if let Some(d) = da.swiftmodule_digest {
            hasher.update(d);
        } else if let Some(ref sm) = da.swiftmodule_dir {
            hash_swiftmodule_dir(&mut hasher, &da.module_name, sm);
        }
        if let Some(ref mm) = da.modulemap_path
            && let Some(d) = hash_modulemap_normalized(mm, stat_cache)
        {
            hasher.update(d);
            if let Some(parent) = mm.parent()
                && matches!(
                    parent.file_name().and_then(|s| s.to_str()),
                    Some("objc" | "static-mod")
                )
            {
                hasher.update(stat_cache.hash_dir_headers(parent));
            }
        }
    }
    let hdr_fp = fingerprint_header_dirs_memoized_with_repo_root(
        inputs.hdr_dirs,
        &spec.package_root,
        inputs.repo_root,
        hdr_dir_cache,
        stat_cache,
    );
    hasher.update(hdr_fp);

    let src_hashes: Vec<(&str, u64, [u8; 32])> = inputs
        .sorted_sources
        .par_iter()
        .map(|(rel, sf)| -> Result<(&str, u64, [u8; 32])> {
            // Rule 2: resolve virtual shadow path FIRST before calling StatHashCache::hash_file.
            let effective = swift_shadow_map
                .and_then(|m| m.get(&sf.path))
                .map(PathBuf::as_path)
                .unwrap_or(sf.path.as_path());
            let (len, d) = stat_cache.hash_file(effective)?;
            Ok((rel.as_str(), len, d))
        })
        .collect::<Result<Vec<_>>>()?;
    for (rel, len, d) in src_hashes {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(len.to_le_bytes());
        hasher.update(d);
    }
    let plugin_hashes: Vec<(u64, [u8; 32])> = inputs
        .plugin_generated_swift
        .par_iter()
        .map(|ps| stat_cache.hash_file(ps))
        .collect::<Result<Vec<_>>>()?;
    for (len, d) in plugin_hashes {
        hasher.update(b"PLUGIN_SWIFT\0");
        hasher.update(len.to_le_bytes());
        hasher.update(d);
    }

    let mut res_entries: Vec<(String, PathBuf)> = Vec::new();
    for item in &spec.resources {
        match item {
            PbxResourceItem::XcAssets(p) => {
                let rel = display_rel(p, &spec.package_root);
                collect_dir_files_sorted(p, &rel, &mut res_entries)?;
            }
            PbxResourceItem::XcStrings(p)
            | PbxResourceItem::LocalizedFile { path: p, .. }
            | PbxResourceItem::BundleFile(p) => {
                if p.is_file() {
                    res_entries.push((display_rel(p, &spec.package_root), p.clone()));
                } else if p.is_dir() {
                    let rel = display_rel(p, &spec.package_root);
                    collect_dir_files_sorted(p, &rel, &mut res_entries)?;
                }
            }
        }
    }
    for cp in &spec.copy_resources {
        if cp.is_file() {
            res_entries.push((
                format!("COPY:{}", display_rel(cp, &spec.package_root)),
                cp.clone(),
            ));
        } else if cp.is_dir() {
            collect_dir_files_sorted(
                cp,
                &format!("COPY:{}", display_rel(cp, &spec.package_root)),
                &mut res_entries,
            )?;
        }
    }
    for cdm in &spec.core_data_models {
        let rel = display_rel(cdm, &spec.package_root);
        if cdm.is_dir() {
            collect_dir_files_sorted(cdm, &format!("CDM:{rel}"), &mut res_entries)?;
        } else if cdm.is_file() {
            res_entries.push((format!("CDM:{rel}"), cdm.clone()));
        }
    }
    for mmap in &spec.core_data_mapping_models {
        let rel = display_rel(mmap, &spec.package_root);
        if mmap.is_dir() {
            collect_dir_files_sorted(mmap, &format!("MAPC:{rel}"), &mut res_entries)?;
        } else if mmap.is_file() {
            res_entries.push((format!("MAPC:{rel}"), mmap.clone()));
        }
    }
    res_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let res_hashes: Vec<(&str, u64, [u8; 32])> = res_entries
        .par_iter()
        .map(|(rel, p)| -> Result<(&str, u64, [u8; 32])> {
            let (len, d) = stat_cache.hash_file(p)?;
            Ok((rel.as_str(), len, d))
        })
        .collect::<Result<Vec<_>>>()?;
    for (rel, len, d) in res_hashes {
        hasher.update(b"RES\0");
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(len.to_le_bytes());
        hasher.update(d);
    }

    Ok((hex::encode(hasher.finalize()), hdr_fp))
}

fn push_unique_xcc_single(out: &mut Vec<String>, seen: &mut BTreeSet<String>, flag: String) {
    if seen.insert(flag.clone()) {
        out.push(flag);
    }
}

fn push_unique_xcc_pair(out: &mut Vec<String>, seen: &mut BTreeSet<String>, flag: &str, val: &str) {
    let key = format!("{flag}\0{val}");
    if seen.insert(key) {
        out.push(flag.to_string());
        out.push(val.to_string());
    }
}

fn collect_c_defines_only(flags: &[String], out: &mut Vec<String>, seen: &mut BTreeSet<String>) {
    let mut i = 0usize;
    while i < flags.len() {
        let f = flags[i].as_str();
        if f == "-D" {
            if let Some(val) = flags.get(i + 1) {
                if !val.is_empty() {
                    push_unique_xcc_single(out, seen, format!("-D{val}"));
                }
                i += 2;
                continue;
            }
        } else if f.starts_with("-D") && f.len() > 2 {
            push_unique_xcc_single(out, seen, f.to_string());
        }
        i += 1;
    }
}

fn collect_clang_importer_safe_flags(
    flags: &[String],
    out: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) {
    let mut i = 0usize;
    while i < flags.len() {
        let f = flags[i].as_str();
        match f {
            "-D" | "-U" | "-I" | "-F" => {
                if let Some(val) = flags.get(i + 1) {
                    if !val.is_empty() {
                        push_unique_xcc_single(out, seen, format!("{f}{val}"));
                    }
                    i += 2;
                    continue;
                }
            }
            "-isystem" | "-iquote" | "-include" | "-imacros" => {
                if let Some(val) = flags.get(i + 1) {
                    if !val.is_empty() {
                        push_unique_xcc_pair(out, seen, f, val);
                    }
                    i += 2;
                    continue;
                }
            }
            "-o" | "-x" | "-target" | "-arch" | "-isysroot" | "-MF" | "-MT" | "-MQ" | "-MJ" => {
                i += 2;
                continue;
            }
            _ if (f.starts_with("-D") && f.len() > 2)
                || (f.starts_with("-U") && f.len() > 2)
                || (f.starts_with("-I") && f.len() > 2)
                || (f.starts_with("-F") && f.len() > 2)
                || (f.starts_with("-isystem") && f.len() > "-isystem".len())
                || (f.starts_with("-iquote") && f.len() > "-iquote".len())
                || (f.starts_with("-include") && f.len() > "-include".len())
                || (f.starts_with("-imacros") && f.len() > "-imacros".len())
                || f.starts_with("-fmodule-map-file=") =>
            {
                push_unique_xcc_single(out, seen, f.to_string());
            }
            _ => {}
        }
        i += 1;
    }
}

/// Collect Clang-importer `-Xcc` flags for a Swift SwiftPM target:
/// 1. Transitive C-family dependency `-D...` defines (in deterministic topological DFS order),
/// 2. The Swift target's own Clang-importer-safe `cSettings` (`c_flags`), and
/// 3. When C++ interop is enabled, transitive C++ dependency `-D...` defines and own `cxx_flags`.
///
/// Order is preserved and duplicates are removed so `swiftc` and `swift-frontend` import C/C++
/// headers with the exact same preprocessor definitions that built the C dependency targets.
pub(in crate::direct_macos) fn collect_swift_spm_xcc_flags(
    spec: &ResolvedSpmTarget,
    graph: &FullSpmGraph,
) -> Vec<String> {
    let cxx_interop = spec
        .swift_flags
        .iter()
        .any(|f| f.starts_with("-cxx-interoperability-mode"));
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(spec.key.clone());
    let mut dep_order: Vec<&ResolvedSpmTarget> = Vec::new();
    fn dfs<'a>(
        key: &str,
        graph: &'a FullSpmGraph,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<&'a ResolvedSpmTarget>,
    ) {
        if !visited.insert(key.to_string()) {
            return;
        }
        if let Some(dep) = graph.targets.get(key) {
            for dk in graph.compile_dep_keys(key) {
                dfs(dk, graph, visited, order);
            }
            order.push(dep);
        }
    }
    for dk in graph.compile_dep_keys(&spec.key) {
        dfs(dk, graph, &mut visited, &mut dep_order);
    }

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for dep in dep_order {
        let dep_has_swift = dep
            .sources
            .iter()
            .any(|s| s.language == SourceLanguage::Swift);
        if !dep_has_swift {
            collect_c_defines_only(&dep.c_flags, &mut out, &mut seen);
            if cxx_interop {
                collect_c_defines_only(&dep.cxx_flags, &mut out, &mut seen);
            }
        }
    }
    collect_clang_importer_safe_flags(&spec.c_flags, &mut out, &mut seen);
    if cxx_interop {
        collect_clang_importer_safe_flags(&spec.cxx_flags, &mut out, &mut seen);
    }
    out
}

pub(in crate::direct_macos) fn spm_objc_arc_disabled(
    spec: &ResolvedSpmTarget,
    lang: SourceLanguage,
) -> bool {
    spec.c_flags.iter().any(|f| f == "-fno-objc-arc")
        || (lang == SourceLanguage::ObjCpp && spec.cxx_flags.iter().any(|f| f == "-fno-objc-arc"))
}

pub(in crate::direct_macos) fn spm_objc_modules_disabled(
    spec: &ResolvedSpmTarget,
    lang: SourceLanguage,
) -> bool {
    spec.c_flags.iter().any(|f| f == "-fno-modules")
        || (lang == SourceLanguage::ObjCpp && spec.cxx_flags.iter().any(|f| f == "-fno-modules"))
}

fn source_file_imports_testing_cached(
    path: &Path,
    lang: &SourceLanguage,
    stat_cache: &StatHashCache,
) -> bool {
    match lang {
        SourceLanguage::Swift => stat_cache.swift_imports_testing(
            path,
            |bytes| {
                let text = String::from_utf8_lossy(bytes);
                text.contains("import Testing")
                    || text.contains("import XCTest")
                    || text.contains("XCTestCase")
            },
            swift_source_uses_appintents,
        ),
        SourceLanguage::ObjC | SourceLanguage::ObjCpp | SourceLanguage::C | SourceLanguage::Cpp => {
            stat_cache.file_imports_testing(path, |bytes| {
                let text = String::from_utf8_lossy(bytes);
                text.contains("XCTest/XCTest.h") || text.contains("@import XCTest")
            })
        }
        SourceLanguage::Assembly => false,
    }
}

/// Returns `true` when `spec` or any transitive SwiftPM dependency in `graph` imports `Testing`
/// (Swift Testing) or `XCTest` (e.g. a `SampleTestSupport` library using
/// `public import Testing` and `@Tag`). Propagating transitively ensures downstream modules that
/// import a module with `public import Testing` also receive the platform testing search paths.
pub(in crate::direct_macos) fn spm_target_uses_testing_frameworks(
    spec: &ResolvedSpmTarget,
    graph: &FullSpmGraph,
    extra_swift: &[PathBuf],
    stat_cache: &StatHashCache,
) -> bool {
    if extra_swift
        .par_iter()
        .any(|p| source_file_imports_testing_cached(p, &SourceLanguage::Swift, stat_cache))
    {
        return true;
    }
    let mut visited = BTreeSet::new();
    let mut stack = vec![spec.key.as_str()];
    while let Some(key) = stack.pop() {
        if !visited.insert(key) {
            continue;
        }
        let target = if key == spec.key.as_str() {
            Some(spec)
        } else {
            graph.targets.get(key)
        };
        let Some(t) = target else {
            continue;
        };
        if t.sources
            .par_iter()
            .any(|s| source_file_imports_testing_cached(&s.path, &s.language, stat_cache))
        {
            return true;
        }
        for dk in graph.compile_dep_keys(key) {
            if !visited.contains(dk) {
                stack.push(dk);
            }
        }
    }
    false
}

pub(super) struct SpmHotEntryInputs<'a> {
    pub(super) req: &'a SpmSingleTargetSpec<'a>,
    pub(super) ctx: &'a DirectBuildCtx<'a>,
    pub(super) package_c99: &'a str,
    pub(super) enable_spm_testing: bool,
    pub(super) enable_spm_hot_ready: bool,
    pub(super) uses_testing_frameworks: bool,
    pub(super) is_executable_with_main_swift: bool,
    pub(super) swift_xcc_flags: &'a [String],
    pub(super) target_macros: &'a [CompiledHostMacroPlugin],
    pub(super) target_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    pub(super) hdr_dirs: &'a [PathBuf],
    pub(super) sorted_sources: &'a [(String, &'a PbxSourceFile)],
    pub(super) plugin_generated_swift: &'a [PathBuf],
}

pub(super) fn build_local_spm_hot_entry(
    inputs: &SpmHotEntryInputs<'_>,
    has_res_bundle: bool,
) -> Option<DirectHotTargetEntry> {
    let SpmHotEntryInputs {
        req,
        ctx,
        package_c99,
        enable_spm_testing,
        enable_spm_hot_ready,
        uses_testing_frameworks,
        is_executable_with_main_swift,
        swift_xcc_flags,
        target_macros,
        target_xcframeworks,
        hdr_dirs,
        sorted_sources,
        plugin_generated_swift,
    } = *inputs;
    let SpmSingleTargetSpec {
        spec,
        dep_arts,
        source_root,
        min_os,
        triple,
        is_debug,
        tuning,
        is_external_pkg,
        host_plugin_flags,
        ..
    } = *req;
    let tc = ctx.tc;
    if is_external_pkg || !is_debug {
        return None;
    }
    let swift_rels: Vec<String> = sorted_sources
        .iter()
        .filter(|(_, s)| s.language == SourceLanguage::Swift)
        .map(|(_, s)| display_rel(&s.path, source_root))
        .collect();
    if swift_rels.is_empty() {
        return None;
    }
    let mut bf = vec![
        "-target".to_string(),
        triple.to_string(),
        "-sdk".to_string(),
        tc.sdk_path.display().to_string(),
        "-module-name".to_string(),
        spec.module_name.clone(),
        "-swift-version".to_string(),
        spec.swift_language_mode.clone(),
    ];
    if !is_executable_with_main_swift {
        bf.push("-parse-as-library".to_string());
    }
    bf.extend([
        tuning.swift_opt_flag.clone(),
        "-g".to_string(),
        "-enable-testing".to_string(),
        "-DDEBUG".to_string(),
        "-DSWIFT_PACKAGE".to_string(),
        if has_res_bundle {
            "-DSWIFT_MODULE_RESOURCE_BUNDLE_AVAILABLE".to_string()
        } else {
            "-DSWIFT_MODULE_RESOURCE_BUNDLE_UNAVAILABLE".to_string()
        },
    ]);
    if spec.package_access {
        bf.push("-package-name".to_string());
        bf.push(package_c99.to_string());
    }
    if !enable_spm_testing {
        bf.retain(|f| f != "-enable-testing");
    }
    if enable_spm_hot_ready
        && !spec
            .swift_flags
            .iter()
            .any(|f| f == "-enable-implicit-dynamic")
    {
        bf.push("-Xfrontend".to_string());
        bf.push("-enable-implicit-dynamic".to_string());
    }
    bf.extend(spec.swift_flags.iter().cloned());
    let hdr_i_set: BTreeSet<String> = hdr_dirs
        .iter()
        .map(|hd| format!("-I{}", hd.display()))
        .collect();
    for xf in swift_xcc_flags {
        if !hdr_i_set.contains(xf) {
            bf.push("-Xcc".into());
            bf.push(xf.clone());
        }
    }
    for xcf in target_xcframeworks {
        bf.extend(xcf.compiler_flags_swiftc());
    }
    bf.extend(host_plugin_flags.iter().cloned());
    bf.extend(swiftc_load_plugin_executable_args(target_macros));
    if uses_testing_frameworks {
        bf.extend(testing_swift_flags(tc));
    }
    let mut dep_smods: Vec<PathBuf> = Vec::new();
    let mut dep_mms: Vec<PathBuf> = Vec::new();
    for da in dep_arts {
        if let Some(ref sm) = da.swiftmodule_dir
            && !dep_smods.contains(sm)
        {
            dep_smods.push(sm.clone());
        }
        if let Some(ref mm) = da.modulemap_path
            && !dep_mms.contains(mm)
        {
            dep_mms.push(mm.clone());
        }
    }
    Some(build_hot_target_entry(DirectHotTargetBuildSpec {
        target_name: &spec.name,
        module_name: &spec.module_name,
        triple,
        tc,
        min_os,
        is_appex: false,
        application_extension_api_only: false,
        is_local_spm: true,
        target_kind: HotTargetKind::LocalSpm,
        enable_testability: enable_spm_testing,
        source_root,
        target_source_dirs: vec![spec.target_dir.clone()],
        swift_files_rel: swift_rels,
        extra_generated_swift: plugin_generated_swift.to_vec(),
        base_flags: bf,
        header_dirs: hdr_dirs.to_vec(),
        bridging_header: None,
        dep_swiftmodule_dirs: dep_smods,
        dep_modulemaps: dep_mms,
        app_bundle_path: PathBuf::new(),
        executable_path: PathBuf::new(),
        inc_dir: None,
        dep_search_args: Vec::new(),
        header_and_bridge_args: Vec::new(),
        stat_cache: Some(ctx.stat_cache),
    }))
}
