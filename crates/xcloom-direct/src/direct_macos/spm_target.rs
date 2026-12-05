use super::*;
use crate::pbxproj_build::{
    c99_ext_identifier, display_rel, hash_swiftmodule_dir, normalize_cache_key_arg_with_roots,
    PbxResourceItem, PbxSourceFile, SourceLanguage,
};
use crate::spm_graph::{
    run_spm_build_tool_plugins_cached, FullSpmGraph, ResolvedSpmTarget, SpmTargetType,
};
use crate::spm_macros::{
    ensure_or_synthesize_c_modulemap_cached, render_swift6_sendable_bundle_module_accessor,
    swiftc_load_plugin_executable_args, CompiledHostMacroPlugin,
};
use crate::xcframework::ResolvedXcFrameworkSlice;
use anyhow::Result;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Instant;
use xcloom_core::fs_clone::clone_or_copy_entry;

fn single_fe_wmo_enabled() -> bool {
    !std::env::var("XCLOOM_DIRECT_SINGLE_FE_WMO")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off"
            )
        })
}

pub(super) fn write_swift_rsp_file(path: &Path, args: &[String]) -> Result<()> {
    let mut buf = String::with_capacity(args.len() * 48);
    for a in args {
        if a.bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'"' || b == b'\\' || b == b'\'')
        {
            buf.push('"');
            for ch in a.chars() {
                if ch == '"' || ch == '\\' {
                    buf.push('\\');
                }
                buf.push(ch);
            }
            buf.push('"');
        } else {
            buf.push_str(a);
        }
        buf.push('\n');
    }
    fs::write(path, buf)?;
    Ok(())
}

pub(super) struct SpmTargetKeyInputs<'a> {
    pub(super) tc_domain: &'a [u8; 32],
    pub(super) xcode_product_build: &'a str,
    pub(super) spec: &'a ResolvedSpmTarget,
    pub(super) repo_root: Option<&'a Path>,
    pub(super) package_c99: &'a str,
    pub(super) is_debug: bool,
    pub(super) enable_spm_testing: bool,
    pub(super) enable_spm_hot_ready: bool,
    pub(super) uses_testing_frameworks: bool,
    pub(super) use_single_fe_wmo: bool,
    pub(super) tuning: &'a SpmBuildTuning,
    pub(super) swift_xcc_flags: &'a [String],
    pub(super) target_macros: &'a [CompiledHostMacroPlugin],
    pub(super) target_xcframeworks: &'a [ResolvedXcFrameworkSlice],
    pub(super) dep_arts: &'a [SpmInterfaceInfo],
    pub(super) hdr_dirs: &'a [PathBuf],
    pub(super) sorted_sources: &'a [(String, &'a PbxSourceFile)],
    pub(super) plugin_generated_swift: &'a [PathBuf],
}

pub(super) fn compute_spm_target_cache_key(
    inputs: &SpmTargetKeyInputs<'_>,
    stat_cache: &StatHashCache,
    hdr_dir_cache: &Mutex<BTreeMap<PathBuf, [u8; 32]>>,
) -> Result<(String, [u8; 32])> {
    let spec = inputs.spec;
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-direct-spm-mod-v18\0");
    hasher.update(inputs.tc_domain);
    hasher.update(inputs.xcode_product_build.as_bytes());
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
    for f in &spec.swift_flags {
        hasher.update(
            normalize_cache_key_arg_with_roots(f, &spec.package_root, inputs.repo_root).as_bytes(),
        );
        hasher.update(b"\0");
    }
    for f in &spec.c_flags {
        hasher.update(
            normalize_cache_key_arg_with_roots(f, &spec.package_root, inputs.repo_root).as_bytes(),
        );
        hasher.update(b"\0");
    }
    for f in &spec.cxx_flags {
        hasher.update(
            normalize_cache_key_arg_with_roots(f, &spec.package_root, inputs.repo_root).as_bytes(),
        );
        hasher.update(b"\0");
    }
    hasher.update(b"SWIFT_XCC\0");
    for f in inputs.swift_xcc_flags {
        hasher.update(
            normalize_cache_key_arg_with_roots(f, &spec.package_root, inputs.repo_root).as_bytes(),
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
            let (len, d) = stat_cache.hash_file(&sf.path)?;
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
pub(super) fn collect_swift_spm_xcc_flags(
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
            for dk in &dep.dependency_keys {
                dfs(dk, graph, visited, order);
            }
            order.push(dep);
        }
    }
    for dk in &spec.dependency_keys {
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

pub(super) fn spm_objc_arc_disabled(spec: &ResolvedSpmTarget, lang: SourceLanguage) -> bool {
    spec.c_flags.iter().any(|f| f == "-fno-objc-arc")
        || (lang == SourceLanguage::ObjCpp && spec.cxx_flags.iter().any(|f| f == "-fno-objc-arc"))
}

pub(super) fn spm_objc_modules_disabled(spec: &ResolvedSpmTarget, lang: SourceLanguage) -> bool {
    spec.c_flags.iter().any(|f| f == "-fno-modules")
        || (lang == SourceLanguage::ObjCpp && spec.cxx_flags.iter().any(|f| f == "-fno-modules"))
}

fn source_file_imports_testing_cached(
    path: &Path,
    lang: &SourceLanguage,
    stat_cache: &StatHashCache,
) -> bool {
    if matches!(lang, SourceLanguage::Assembly) {
        return false;
    }
    stat_cache.file_imports_testing(path, |bytes| {
        let text = String::from_utf8_lossy(bytes);
        match lang {
            SourceLanguage::Swift => {
                text.contains("import Testing")
                    || text.contains("import XCTest")
                    || text.contains("XCTestCase")
            }
            SourceLanguage::ObjC
            | SourceLanguage::ObjCpp
            | SourceLanguage::C
            | SourceLanguage::Cpp => {
                text.contains("XCTest/XCTest.h") || text.contains("@import XCTest")
            }
            SourceLanguage::Assembly => false,
        }
    })
}

/// Returns `true` when `spec` or any transitive SwiftPM dependency in `graph` imports `Testing`
/// (Swift Testing) or `XCTest` (e.g. a `SampleTestSupport` library using
/// `public import Testing` and `@Tag`). Propagating transitively ensures downstream modules that
/// import a module with `public import Testing` also receive the platform testing search paths.
pub(super) fn spm_target_uses_testing_frameworks(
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
        for dk in &t.dependency_keys {
            if !visited.contains(dk.as_str()) {
                stack.push(dk.as_str());
            }
        }
    }
    false
}

/// Copy a SwiftPM resource file or directory into a `.bundle`, dereferencing any symlink whose
/// target stays within `package_root` (e.g. `SDWebImage`'s `PrivacyInfo.xcprivacy ->
/// ../../WebImage/PrivacyInfo.xcprivacy`) so the resulting bundle is self-contained and never
/// carries bundle-escaping symlinks that fail `codesign`.
pub(super) fn copy_spm_resource_dereferencing_symlinks(
    src: &Path,
    dst: &Path,
    package_root: &Path,
) -> Result<()> {
    let canon_root = fs::canonicalize(package_root).unwrap_or_else(|_| package_root.to_path_buf());
    let canon_src = fs::canonicalize(src)?;
    if !canon_src.starts_with(&canon_root) {
        anyhow::bail!(
            "SwiftPM resource '{}' escapes package root '{}'",
            src.display(),
            package_root.display()
        );
    }
    let smeta = fs::symlink_metadata(src)?;
    if smeta.file_type().is_symlink() {
        return copy_spm_resource_dereferencing_symlinks(&canon_src, dst, &canon_root);
    }
    if smeta.is_dir() {
        if dst.symlink_metadata().is_ok() {
            if dst.is_dir() && !dst.symlink_metadata()?.file_type().is_symlink() {
                fs::remove_dir_all(dst)?;
            } else {
                fs::remove_file(dst)?;
            }
        }
        fs::create_dir_all(dst)?;
        let mut children: Vec<PathBuf> = fs::read_dir(src)?.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            if let Some(name) = child.file_name() {
                copy_spm_resource_dereferencing_symlinks(&child, &dst.join(name), package_root)?;
            }
        }
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    clone_or_copy_entry(src, dst)?;
    Ok(())
}

/// Build `(hashed_flags, unhashed_flags)` for a C/ObjC/C++/ObjC++/Assembly file in a SwiftPM
/// target. SwiftPM compiles Objective-C / Objective-C++ files with Clang modules (`-fmodules`,
/// `-fmodules-cache-path=<module_cache>`) and ARC (`-fobjc-arc`, unless `-fno-objc-arc` is set)
/// enabled by default so `@import Foundation;` and SDK module imports work out of the box.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_spm_c_source_compile_args(
    spec: &ResolvedSpmTarget,
    src: &PbxSourceFile,
    triple: &str,
    sdk_path: &Path,
    clang_opt_flag: &str,
    llvm_lto: LlvmLtoMode,
    hdr_dirs: &[PathBuf],
    dep_modulemaps: &[PathBuf],
    target_xcframeworks: &[ResolvedXcFrameworkSlice],
    shared_module_cache: &Path,
) -> (Vec<String>, Vec<String>) {
    let mut flags = vec![
        "-target".to_string(),
        triple.to_string(),
        "-isysroot".to_string(),
        sdk_path.display().to_string(),
        clang_opt_flag.to_string(),
        "-DSWIFT_PACKAGE=1".to_string(),
    ];
    if src.language != SourceLanguage::Assembly {
        if let Some(lto_flag) = llvm_lto.clang_flag() {
            flags.push(lto_flag.to_string());
        }
        flags.push("-g".into());
        if clang_opt_flag == "-O0" {
            flags.push("-DDEBUG=1".into());
        }
    }
    let is_objc = matches!(src.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp);
    let enable_modules = is_objc && !spm_objc_modules_disabled(spec, src.language.clone());
    if is_objc && !spm_objc_arc_disabled(spec, src.language.clone()) {
        flags.push("-fobjc-arc".into());
    }
    if enable_modules {
        flags.push("-fmodules".into());
        let has_explicit_module_name = spec.c_flags.iter().any(|f| f.starts_with("-fmodule-name="))
            || (src.language == SourceLanguage::ObjCpp
                && spec
                    .cxx_flags
                    .iter()
                    .any(|f| f.starts_with("-fmodule-name=")));
        if !has_explicit_module_name && !spec.module_name.is_empty() {
            flags.push(format!("-fmodule-name={}", spec.module_name));
        }
    }
    if matches!(src.language, SourceLanguage::C | SourceLanguage::ObjC) {
        if let Some(ref cstd) = spec.c_language_standard {
            flags.push(format!("-std={}", normalize_c_std(cstd)));
        }
        flags.extend(spec.c_flags.iter().cloned());
    } else if matches!(src.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp) {
        let std_cxx = spec
            .cxx_language_standard
            .as_deref()
            .map(normalize_c_std)
            .unwrap_or_else(|| "gnu++17".to_string());
        flags.push(format!("-std={std_cxx}"));
        flags.extend(spec.cxx_flags.iter().cloned());
    } else if src.language == SourceLanguage::Assembly {
        flags.extend(spec.c_flags.iter().cloned());
    }
    for hd in hdr_dirs {
        flags.push("-I".into());
        flags.push(hd.display().to_string());
    }
    for xcf in target_xcframeworks {
        flags.extend(xcf.compiler_flags_clang());
    }

    let mut unhashed = clang_unhashed_debug_prefix_flags(&spec.package_root, None);
    if enable_modules {
        unhashed.push(format!(
            "-fmodules-cache-path={}",
            shared_module_cache.display()
        ));
        let mut seen_mms: BTreeSet<&Path> = BTreeSet::new();
        for mm in dep_modulemaps {
            if mm.is_file() && seen_mms.insert(mm.as_path()) {
                unhashed.push(format!("-fmodule-map-file={}", mm.display()));
                if let Some(parent) = mm.parent() {
                    unhashed.push("-I".into());
                    unhashed.push(parent.display().to_string());
                }
            }
        }
        for xcf in target_xcframeworks {
            if xcf.framework_name.is_none()
                && let Some(ref mm) = xcf.modulemap_path
                && mm.is_file()
                && seen_mms.insert(mm.as_path())
            {
                unhashed.push(format!("-fmodule-map-file={}", mm.display()));
            }
        }
    }
    (flags, unhashed)
}

/// Render SwiftPM's Objective-C `SWIFTPM_MODULE_BUNDLE` header and implementation pair for a
/// C/ObjC SwiftPM target that declares resources (matching SwiftPM's `ClangTargetBuildDescription`).
pub(super) fn render_objc_spm_resource_bundle_accessor(
    module_name: &str,
    bundle_name: &str,
) -> (String, String) {
    let c99_mod = c99_ext_identifier(module_name);
    let escaped_bundle = bundle_name.replace('\\', "\\\\").replace('"', "\\\"");
    let hdr = format!(
        "#ifdef __OBJC__\n\
         #import <Foundation/Foundation.h>\n\n\
         #if __cplusplus\n\
         extern \"C\" {{\n\
         #endif\n\n\
         NSBundle* {c99_mod}_SWIFTPM_MODULE_BUNDLE(void);\n\n\
         #define SWIFTPM_MODULE_BUNDLE {c99_mod}_SWIFTPM_MODULE_BUNDLE()\n\n\
         #if __cplusplus\n\
         }}\n\
         #endif\n\
         #endif\n"
    );
    let impl_m = format!(
        "#import <Foundation/Foundation.h>\n\n\
         NSBundle* {c99_mod}_SWIFTPM_MODULE_BUNDLE(void) {{\n\
             NSString *bundleName = @\"{escaped_bundle}\";\n\
             NSArray<NSURL*> *candidates = @[\n\
                 NSBundle.mainBundle.resourceURL,\n\
                 [NSBundle bundleForClass:[NSObject class]].resourceURL,\n\
                 NSBundle.mainBundle.bundleURL,\n\
             ];\n\
             for (NSURL *candidate in candidates) {{\n\
                 NSURL *bundlePath = [candidate URLByAppendingPathComponent:bundleName];\n\
                 NSBundle *bundle = [NSBundle bundleWithURL:bundlePath];\n\
                 if (bundle != nil) {{\n\
                     return bundle;\n\
                 }}\n\
             }}\n\
             @throw [[NSException alloc] initWithName:@\"SwiftPMResourcesAccessor\"\n\
                                               reason:[NSString stringWithFormat:@\"unable to find bundle named %@\", bundleName]\n\
                                             userInfo:nil];\n\
         }}\n"
    );
    (hdr, impl_m)
}

/// Synthesize `<objc_dir>/module.modulemap` when a Swift SwiftPM target emitted
/// `<objc_dir>/<module_name>-Swift.h` so downstream Objective-C/ObjC++ SPM targets can
/// `@import <Module>;` cleanly.
fn write_swift_spm_objc_modulemap(
    module_name: &str,
    objc_dir: &Path,
    objc_hdr_path: &Path,
) -> Result<Option<PathBuf>> {
    if !objc_hdr_path.is_file() {
        return Ok(None);
    }
    let mm_path = objc_dir.join("module.modulemap");
    let content = format!(
        "module {module_name} {{\n  header \"{module_name}-Swift.h\"\n  requires objc\n}}\n"
    );
    fs::write(&mm_path, content)?;
    Ok(Some(mm_path))
}

pub(super) struct SpmSingleTargetSpec<'a> {
    pub(super) spec: &'a ResolvedSpmTarget,
    pub(super) graph: &'a FullSpmGraph,
    pub(super) dep_arts: &'a [SpmInterfaceInfo],
    pub(super) source_root: &'a Path,
    pub(super) work_root: &'a Path,
    pub(super) min_os: &'a str,
    pub(super) triple: &'a str,
    pub(super) is_debug: bool,
    pub(super) tuning: &'a SpmBuildTuning,
    pub(super) is_spm_leaf: bool,
    pub(super) is_external_pkg: bool,
    pub(super) allow_untrusted_plugins: bool,
    pub(super) host_plugin_flags: &'a [String],
    pub(super) priority_boost: bool,
}

pub(super) fn compile_single_spm_target_pipelined<F>(
    req: &SpmSingleTargetSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
    prof: &mut SpmTargetProfile,
    publish_iface: F,
) -> Result<BuiltDirectSpmTarget>
where
    F: FnOnce(SpmInterfaceInfo) + Send,
{
    let SpmSingleTargetSpec {
        spec,
        graph,
        dep_arts,
        source_root,
        work_root,
        min_os,
        triple,
        is_debug,
        tuning,
        is_spm_leaf,
        is_external_pkg,
        allow_untrusted_plugins,
        host_plugin_flags,
        priority_boost,
    } = *req;
    let hdr_dir_cache = ctx.hdr_dir_cache;
    let stat_cache = ctx.stat_cache;
    let budget = ctx
        .budget
        .expect("compile_single_spm_target_pipelined requires CoreBudget in DirectBuildCtx");
    let pcm_gate = ctx.pcm_gate;
    let cache_dir = ctx.cache_dir;
    let global_cache_dir = ctx.global_cache_dir;
    let shared_module_cache = ctx.shared_module_cache;
    let tc_domain = ctx.tc_domain()?;
    let tc = ctx.tc;
    let counters = ctx.counters;
    let mut publish_opt = Some(publish_iface);
    let safe_dir_name = format!("{}_{}", spec.package_identity, spec.module_name);
    let out_dir = work_root.join("local-spm").join(&safe_dir_name);
    fs::create_dir_all(&out_dir)?;

    let mut target_macros: Vec<CompiledHostMacroPlugin> = Vec::new();
    let mut target_xcframeworks: Vec<ResolvedXcFrameworkSlice> = Vec::new();
    let mut linker_frameworks = spec.linker_frameworks.clone();
    let mut linker_libraries = spec.linker_libraries.clone();
    let mut hdr_dirs = spec.header_search_dirs.clone();

    for da in dep_arts {
        for mp in &da.macro_plugins {
            if !target_macros
                .iter()
                .any(|m| m.module_name == mp.module_name)
            {
                target_macros.push(mp.clone());
            }
        }
        for xcf in &da.xcframeworks {
            if !target_xcframeworks
                .iter()
                .any(|x| x.xcframework_dir == xcf.xcframework_dir)
            {
                target_xcframeworks.push(xcf.clone());
            }
        }
        for fw in &da.linker_frameworks {
            if !linker_frameworks.contains(fw) {
                linker_frameworks.push(fw.clone());
            }
        }
        for lib in &da.linker_libraries {
            if !linker_libraries.contains(lib) {
                linker_libraries.push(lib.clone());
            }
        }
        if let Some(ref ph) = da.public_headers_dir
            && !hdr_dirs.contains(ph)
        {
            hdr_dirs.push(ph.clone());
        }
    }

    // Run any SwiftPM BuildToolPlugins (cached in CAS; external packages share global CAS!)
    let t_plug = Instant::now();
    let plugin_cache_root = global_cache_dir.unwrap_or(cache_dir);
    let mut plugin_generated_swift = run_spm_build_tool_plugins_cached(
        spec,
        graph,
        &tc.swiftc_bin,
        &tc.developer_dir,
        &tc.swift_version,
        plugin_cache_root,
        allow_untrusted_plugins,
    )?;
    let momc_generated = if !spec.core_data_models.is_empty() {
        generate_momc_sources_cached(
            &spec.core_data_models,
            &spec.package_root,
            &spec.module_name,
            min_os,
            Some(&spec.swift_language_mode),
            ctx,
        )?
    } else {
        GeneratedModelSources::default()
    };
    for sf in &momc_generated.swift_files {
        if !plugin_generated_swift.contains(sf) {
            plugin_generated_swift.push(sf.clone());
        }
    }
    for hd in &momc_generated.objc_header_dirs {
        if !hdr_dirs.contains(hd) {
            hdr_dirs.push(hd.clone());
        }
    }
    let momc_objc_sources = momc_generated.objc_pbx_sources();
    prof.plugin_ms = t_plug.elapsed().as_millis() as u64;

    // Compute cross-worktree content hash for the entire SwiftPM target (stat-cached!).
    let has_swift_sources = spec
        .sources
        .iter()
        .any(|s| s.language == SourceLanguage::Swift)
        || !plugin_generated_swift.is_empty();
    let swift_xcc_flags = if has_swift_sources {
        collect_swift_spm_xcc_flags(spec, graph)
    } else {
        Vec::new()
    };
    let package_c99 = c99_ext_identifier(&spec.package_identity);
    let enable_spm_testing = tuning.enable_testing_local && !is_external_pkg;
    let enable_spm_hot_ready = tuning.hot_ready && !is_external_pkg;
    let uses_testing_frameworks =
        spm_target_uses_testing_frameworks(spec, graph, &plugin_generated_swift, ctx.stat_cache);
    let spm_ctx_val = if is_external_pkg {
        DirectBuildCtx {
            index_store_path: None,
            mat_dir: None,
            ..*ctx
        }
    } else {
        *ctx
    };
    let ctx = &spm_ctx_val;
    let is_executable_with_main_swift = spec.target_type == SpmTargetType::Executable
        && spec.sources.iter().any(|s| {
            s.language == SourceLanguage::Swift
                && s.path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("main.swift"))
        });
    let use_single_fe_wmo = is_external_pkg
        && !is_executable_with_main_swift
        && !tuning.use_wholemodule
        && !tuning.swift_lto.is_enabled()
        && is_debug
        && tuning.swift_opt_flag == "-Onone"
        && tc.swift_frontend_bin.is_some()
        && single_fe_wmo_enabled();
    validate_direct_flags_with_policy(
        &spec.swift_flags,
        crate::flag_policy::FlagDialect::Swift,
        &spec.package_root,
        ctx.flag_policy,
        "SPM swiftSettings",
    )?;
    validate_direct_flags_with_policy(
        &spec.c_flags,
        crate::flag_policy::FlagDialect::Clang,
        &spec.package_root,
        ctx.flag_policy,
        "SPM cSettings",
    )?;
    validate_direct_flags_with_policy(
        &spec.cxx_flags,
        crate::flag_policy::FlagDialect::Clang,
        &spec.package_root,
        ctx.flag_policy,
        "SPM cxxSettings",
    )?;
    let mut sorted_sources: Vec<(String, &PbxSourceFile)> = spec
        .sources
        .iter()
        .map(|s| (display_rel(&s.path, &spec.package_root), s))
        .collect();
    for ms in &momc_objc_sources {
        let fname = ms
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Generated.m");
        sorted_sources.push((format!("__cas_generated/{fname}"), ms));
    }
    sorted_sources.sort_by(|a, b| a.0.cmp(&b.0));

    let (spm_key, hdr_fp) = compute_spm_target_cache_key(
        &SpmTargetKeyInputs {
            tc_domain,
            xcode_product_build: &tc.xcode_product_build,
            spec,
            repo_root: Some(source_root),
            package_c99: &package_c99,
            is_debug,
            enable_spm_testing,
            enable_spm_hot_ready,
            uses_testing_frameworks,
            use_single_fe_wmo,
            tuning,
            swift_xcc_flags: &swift_xcc_flags,
            target_macros: &target_macros,
            target_xcframeworks: &target_xcframeworks,
            dep_arts,
            hdr_dirs: &hdr_dirs,
            sorted_sources: &sorted_sources,
            plugin_generated_swift: &plugin_generated_swift,
        },
        stat_cache,
        hdr_dir_cache,
    )?;
    let cas_entry = cache_dir.join("spm-mod").join(&spm_key);
    let global_cas_entry = global_cache_dir.map(|g| g.join("spm-mod").join(&spm_key));
    let local_meta_path = out_dir.join("spm-meta.json");

    let build_local_spm_hot_entry = |has_res_bundle: bool| -> Option<DirectHotTargetEntry> {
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
            bf.push(package_c99.clone());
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
        for xf in &swift_xcc_flags {
            if !hdr_i_set.contains(xf) {
                bf.push("-Xcc".into());
                bf.push(xf.clone());
            }
        }
        for xcf in &target_xcframeworks {
            bf.extend(xcf.compiler_flags_swiftc());
        }
        bf.extend(host_plugin_flags.iter().cloned());
        bf.extend(swiftc_load_plugin_executable_args(&target_macros));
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
            enable_testability: enable_spm_testing,
            source_root,
            target_source_dirs: vec![spec.target_dir.clone()],
            swift_files_rel: swift_rels,
            extra_generated_swift: plugin_generated_swift.clone(),
            base_flags: bf,
            header_dirs: hdr_dirs.clone(),
            bridging_header: None,
            dep_swiftmodule_dirs: dep_smods,
            dep_modulemaps: dep_mms,
            app_bundle_path: PathBuf::new(),
            executable_path: PathBuf::new(),
            inc_dir: None,
            dep_search_args: Vec::new(),
            header_and_bridge_args: Vec::new(),
            stat_cache: Some(ctx.stat_cache),
            cache_dir: Some(ctx.cache_dir),
        }))
    };

    let has_recompiled_abi_pruned_dep = dep_arts
        .iter()
        .any(|da| da.recompiled_this_build && da.abi_pruned);

    let finish_hit = |mut art: BuiltDirectSpmTarget, pub_fn: &mut Option<F>| {
        if !abi_pruning_enabled() && art.abi_pruned {
            art.swiftmodule_digest = art
                .swiftmodule_dir
                .as_deref()
                .map(|sm| raw_swiftmodule_digest(&art.module_name, sm));
            art.abi_pruned = false;
        }
        if has_recompiled_abi_pruned_dep && has_swift_sources {
            counters.abi_pruned_targets.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(f) = pub_fn.take() {
            f(SpmInterfaceInfo {
                module_name: art.module_name.clone(),
                swiftmodule_dir: art.swiftmodule_dir.clone(),
                swiftmodule_digest: art.swiftmodule_digest,
                abi_pruned: art.abi_pruned,
                recompiled_this_build: false,
                public_headers_dir: art.public_headers_dir.clone(),
                modulemap_path: art.modulemap_path.clone(),
                macro_plugins: art.macro_plugins.clone(),
                xcframeworks: art.xcframeworks.clone(),
                linker_frameworks: art.linker_frameworks.clone(),
                linker_libraries: art.linker_libraries.clone(),
                has_cxx: art.has_cxx,
            });
        }
        art
    };

    if let Ok(raw) = fs::read_to_string(&local_meta_path)
        && let Ok(meta) = serde_json::from_str::<CachedSpmTargetMeta>(&raw)
        && meta.key == spm_key
        && verify_spm_out_dir(&out_dir, &meta)
    {
        counters.hit();
        counters.cached_spm.fetch_add(1, Ordering::Relaxed);
        counters.record_target_completed(Some(&spec.name));
        counters.record_diagnostics(&meta.diagnostics);
        let hot_entry = build_local_spm_hot_entry(meta.resource_bundle_name.is_some());
        let art = spm_artifact_from_dir(
            &out_dir,
            cache_dir,
            &meta,
            spec,
            SpmArtifactExtras {
                macro_plugins: target_macros,
                xcframeworks: target_xcframeworks,
                linker_frameworks,
                linker_libraries,
                hot_entry,
            },
        )?;
        return Ok(finish_hit(art, &mut publish_opt));
    }

    if cas_entry.join("spm-meta.json").is_file()
        && let Ok(raw) = fs::read_to_string(cas_entry.join("spm-meta.json"))
        && let Ok(meta) = serde_json::from_str::<CachedSpmTargetMeta>(&raw)
        && meta.key == spm_key
        && verify_spm_out_dir(&cas_entry, &meta)
        && cas_hit_dir(&cas_entry)
    {
        clone_or_copy_entry(&cas_entry, &out_dir)?;
        counters.hit();
        counters.cached_spm.fetch_add(1, Ordering::Relaxed);
        counters.record_target_completed(Some(&spec.name));
        counters.record_diagnostics(&meta.diagnostics);
        let hot_entry = build_local_spm_hot_entry(meta.resource_bundle_name.is_some());
        let art = spm_artifact_from_dir(
            &out_dir,
            cache_dir,
            &meta,
            spec,
            SpmArtifactExtras {
                macro_plugins: target_macros,
                xcframeworks: target_xcframeworks,
                linker_frameworks,
                linker_libraries,
                hot_entry,
            },
        )?;
        return Ok(finish_hit(art, &mut publish_opt));
    }

    if let Some(ref g_entry) = global_cas_entry
        && g_entry.join("spm-meta.json").is_file()
        && let Ok(raw) = fs::read_to_string(g_entry.join("spm-meta.json"))
        && let Ok(meta) = serde_json::from_str::<CachedSpmTargetMeta>(&raw)
        && meta.key == spm_key
        && verify_spm_out_dir(g_entry, &meta)
        && cas_hit_dir(g_entry)
    {
        clone_or_copy_entry(g_entry, &out_dir)?;
        counters.hit();
        counters.cached_spm.fetch_add(1, Ordering::Relaxed);
        counters.record_target_completed(Some(&spec.name));
        counters.record_diagnostics(&meta.diagnostics);
        counters.record_global_use("spm-mod", &spm_key);
        let hot_entry = build_local_spm_hot_entry(meta.resource_bundle_name.is_some());
        let art = spm_artifact_from_dir(
            &out_dir,
            cache_dir,
            &meta,
            spec,
            SpmArtifactExtras {
                macro_plugins: target_macros,
                xcframeworks: target_xcframeworks,
                linker_frameworks,
                linker_libraries,
                hot_entry,
            },
        )?;
        return Ok(finish_hit(art, &mut publish_opt));
    }

    counters.miss();
    // Wall time from this miss to its publish, sealed on the CAS entries as the producer cost.
    let t_target_miss = Instant::now();
    counters.compiled_spm.fetch_add(1, Ordering::Relaxed);
    counters.set_active_target(Some(&spec.name));
    counters.record_miss_example(format!("SwiftPM target '{}'", spec.name));
    let _ = fs::remove_dir_all(&out_dir);
    fs::create_dir_all(&out_dir)?;

    let device_families = resolve_target_devices(tc.platform, None);
    let has_resources = !spec.resources.is_empty()
        || !spec.copy_resources.is_empty()
        || !spec.core_data_models.is_empty()
        || !spec.core_data_mapping_models.is_empty();
    let expected_resource_bundle_name =
        has_resources.then(|| format!("{}_{}.bundle", spec.package_name, spec.name));

    let mut c_files: Vec<&PbxSourceFile> = spec
        .sources
        .iter()
        .filter(|s| s.language != SourceLanguage::Swift)
        .collect();
    c_files.extend(momc_objc_sources.iter());
    let swift_cxx_interop = spec.swift_flags.iter().any(|f| {
        f.starts_with("-cxx-interoperability-mode")
            && !f.eq_ignore_ascii_case("-cxx-interoperability-mode=off")
    });
    let has_cxx = c_files
        .iter()
        .any(|s| matches!(s.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp))
        || swift_cxx_interop
        || dep_arts.iter().any(|d| d.has_cxx);
    let has_objc = c_files
        .iter()
        .any(|s| matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp));

    let (modulemap_rel, modulemap_abs, synthesized_modulemap) = if !has_swift_sources {
        if let Some(ref pub_hdr) = spec.public_headers_dir {
            let (mm, synthesized) =
                ensure_or_synthesize_c_modulemap_cached(&spec.module_name, pub_hdr, cache_dir)?;
            let rel = if synthesized {
                None
            } else {
                mm.strip_prefix(&out_dir)
                    .ok()
                    .map(|p| p.display().to_string())
            };
            (rel, Some(mm), synthesized)
        } else {
            (None, None, false)
        }
    } else {
        (None, None, false)
    };

    // For pure-C/C++/Assembly targets, publish interface IMMEDIATELY after synthesizing
    // `module.modulemap` so downstream Swift targets start compiling right away without waiting
    // on C/C++/Assembly `.o` codegen (e.g., 400+ files in BoringSSL)!
    if !has_swift_sources && let Some(f) = publish_opt.take() {
        f(SpmInterfaceInfo {
            module_name: spec.module_name.clone(),
            swiftmodule_dir: None,
            swiftmodule_digest: None,
            abi_pruned: false,
            recompiled_this_build: true,
            public_headers_dir: spec.public_headers_dir.clone(),
            modulemap_path: modulemap_abs
                .clone()
                .or_else(|| spec.system_modulemap_path.clone()),
            macro_plugins: target_macros.clone(),
            xcframeworks: target_xcframeworks.clone(),
            linker_frameworks: linker_frameworks.clone(),
            linker_libraries: linker_libraries.clone(),
            has_cxx,
        });
    }

    // Build resource bundle (for GeneratedAssetSymbols.swift if any) + C/C++/Assembly objects!
    // Large C/C++/Assembly targets batch up to 8 inputs per `clang -c` invocation and share
    // external objects via optional global CAS.
    let build_resources = || -> Result<(Option<String>, Option<PathBuf>)> {
        let Some(ref bname) = expected_resource_bundle_name else {
            return Ok((None, None));
        };
        let bdir = out_dir.join(bname);
        fs::create_dir_all(&bdir)?;
        let mut xcassets: Vec<PathBuf> = Vec::new();
        let mut metal_sources: Vec<PathBuf> = Vec::new();
        for res_item in &spec.resources {
            match res_item {
                PbxResourceItem::XcAssets(p) => {
                    if p.is_dir() && !xcassets.contains(p) {
                        xcassets.push(p.clone());
                    }
                }
                PbxResourceItem::XcStrings(p) => {
                    if p.is_file() {
                        let _ = compile_xcstrings_cached(p, &spec.package_root, &bdir, ctx)?;
                    }
                }
                PbxResourceItem::LocalizedFile { lang, path } => {
                    if path.exists() {
                        let lproj = bdir.join(format!("{lang}.lproj"));
                        fs::create_dir_all(&lproj)?;
                        if let Some(fname) = path.file_name() {
                            copy_spm_resource_dereferencing_symlinks(
                                path,
                                &lproj.join(fname),
                                &spec.package_root,
                            )?;
                        }
                    }
                }
                PbxResourceItem::BundleFile(path) => {
                    if path.is_file()
                        && path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("metal"))
                    {
                        if !metal_sources.contains(path) {
                            metal_sources.push(path.clone());
                        }
                    } else if path.exists()
                        && let Some(fname) = path.file_name()
                    {
                        copy_spm_resource_dereferencing_symlinks(
                            path,
                            &bdir.join(fname),
                            &spec.package_root,
                        )?;
                    }
                }
            }
        }
        for cp in &spec.copy_resources {
            if cp.exists()
                && let Some(fname) = cp.file_name()
            {
                copy_spm_resource_dereferencing_symlinks(
                    cp,
                    &bdir.join(fname),
                    &spec.package_root,
                )?;
            }
        }
        let mut gen_sym: Option<PathBuf> = None;
        if !xcassets.is_empty() {
            let act = compile_xcassets_actool_cached(
                &ActoolRequest {
                    catalogs: &xcassets,
                    source_root: &spec.package_root,
                    dest_bundle_dir: Some(&bdir),
                    min_os,
                    app_icon_name: None,
                    accent_color_name: None,
                    widget_bg_color_name: None,
                    device_families: &device_families,
                    dev_lang: "en",
                    generate_swift_asset_symbols: false,
                    asset_optimization: None,
                },
                ctx,
            )?;
            gen_sym = act.generated_symbols_swift;
        }
        if !metal_sources.is_empty() {
            let _ = compile_metal_cached(&metal_sources, &spec.package_root, &bdir, min_os, ctx)?;
        }
        if !spec.core_data_models.is_empty() {
            let _ = compile_momc_cached(
                &spec.core_data_models,
                &spec.package_root,
                &bdir,
                &spec.module_name,
                min_os,
                ctx,
            )?;
        }
        if !spec.core_data_mapping_models.is_empty() {
            compile_mapc_cached(
                &spec.core_data_mapping_models,
                &spec.package_root,
                &bdir,
                ctx,
            )?;
        }
        let binfo = build_spm_resource_bundle_info_plist(
            &spec.package_name,
            &spec.name,
            min_os,
            &device_families,
            tc,
        );
        write_bundle_info_plist_file(&bdir.join("Info.plist"), &binfo, tc.platform, None)?;
        Ok((Some(bname.clone()), gen_sym))
    };

    let build_c_objs = || -> Result<Vec<PathBuf>> {
        if c_files.is_empty() {
            return Ok(Vec::new());
        }
        let dep_modulemaps: Vec<PathBuf> = dep_arts
            .iter()
            .filter_map(|da| da.modulemap_path.clone())
            .collect();
        let c_hdr_fp: [u8; 32] = if dep_modulemaps.is_empty() && target_xcframeworks.is_empty() {
            hdr_fp
        } else {
            let mut ch = Sha256::new();
            ch.update(b"xcloom-spm-c-hdr-v1\0");
            ch.update(hdr_fp);
            for mm in &dep_modulemaps {
                if let Some(d) = hash_modulemap_normalized(mm, stat_cache) {
                    ch.update(d);
                    if let Some(parent) = mm.parent()
                        && matches!(
                            parent.file_name().and_then(|s| s.to_str()),
                            Some("objc" | "static-mod")
                        )
                    {
                        ch.update(stat_cache.hash_dir_headers(parent));
                    }
                }
            }
            for xcf in &target_xcframeworks {
                ch.update(fingerprint_xcframework_slice(xcf, stat_cache)?);
            }
            ch.finalize().into()
        };
        let mut by_unhashed: BTreeMap<Vec<String>, Vec<(PathBuf, Vec<String>)>> = BTreeMap::new();
        let mut any_objc_modules = false;
        let has_objc_sources = c_files
            .iter()
            .any(|s| matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp));
        let objc_res_accessor =
            if let (Some(bname), true) = (&expected_resource_bundle_name, has_objc_sources) {
                let (hdr_txt, impl_txt) =
                    render_objc_spm_resource_bundle_accessor(&spec.module_name, bname);
                let hdr_p = out_dir.join("resource_bundle_accessor.h");
                let impl_p = out_dir.join("resource_bundle_accessor.m");
                fs::write(&hdr_p, hdr_txt)?;
                fs::write(&impl_p, impl_txt)?;
                Some((
                    hdr_p,
                    PbxSourceFile {
                        path: impl_p,
                        language: SourceLanguage::ObjC,
                        compiler_flags: Vec::new(),
                    },
                ))
            } else {
                None
            };
        for src in &c_files {
            let (flags, mut unhashed) = build_spm_c_source_compile_args(
                spec,
                src,
                triple,
                &tc.sdk_path,
                &tuning.clang_opt_flag,
                tuning.llvm_lto,
                &hdr_dirs,
                &dep_modulemaps,
                &target_xcframeworks,
                shared_module_cache,
            );
            if matches!(src.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp)
                && let Some((ref hdr_p, _)) = objc_res_accessor
            {
                unhashed.push("-include".into());
                unhashed.push(hdr_p.display().to_string());
            }
            if uses_testing_frameworks {
                for fw in test_framework_search_dirs(tc) {
                    unhashed.push("-F".into());
                    unhashed.push(fw.display().to_string());
                }
                let plat_usr_lib = tc.platform_dev_dir.join("usr/lib");
                if plat_usr_lib.is_dir() {
                    unhashed.push("-I".into());
                    unhashed.push(plat_usr_lib.display().to_string());
                }
            }
            if flags.iter().any(|f| f == "-fmodules") {
                any_objc_modules = true;
            }
            by_unhashed
                .entry(unhashed)
                .or_default()
                .push((src.path.clone(), flags));
        }
        if let Some((_, ref acc_src)) = objc_res_accessor {
            let (flags, unhashed) = build_spm_c_source_compile_args(
                spec,
                acc_src,
                triple,
                &tc.sdk_path,
                &tuning.clang_opt_flag,
                tuning.llvm_lto,
                &hdr_dirs,
                &dep_modulemaps,
                &target_xcframeworks,
                shared_module_cache,
            );
            if flags.iter().any(|f| f == "-fmodules") {
                any_objc_modules = true;
            }
            by_unhashed
                .entry(unhashed)
                .or_default()
                .push((acc_src.path.clone(), flags));
        }
        if any_objc_modules {
            wait_pcm_ready(pcm_gate);
        }
        let mut objs = Vec::with_capacity(c_files.len());
        for (unhashed, items) in by_unhashed {
            objs.extend(compile_c_files_batched_direct(
                &items,
                &spec.package_root,
                Some(source_root),
                Some(work_root),
                &unhashed,
                &c_hdr_fp,
                budget,
                ctx,
            )?);
        }
        objs.sort();
        Ok(objs)
    };

    let has_resource_bundle = expected_resource_bundle_name.is_some();
    let mut obj_files: Vec<PathBuf> = Vec::new();
    let mut has_swiftmodule = false;
    let mut swiftmodule_digest: Option<[u8; 32]> = None;
    let mut swiftmodule_abi_pruned = false;
    let mut swift_objc_modulemap_rel: Option<String> = None;
    let mut resource_bundle_name: Option<String> = None;
    let mut has_archive = false;
    let mut target_diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic> = Vec::new();

    // Run `build_resources()` (which never generates Swift symbols for SPM targets and writes only
    // to `<out_dir>/<pkg>_<target>.bundle`) concurrently with C/ObjC compilation, Swift
    // compilation (so downstream Swift/Xcode targets unblock immediately without waiting on
    // `actool` / `xcloom-car`!), and `ar rcs`, joining right before CAS commit.
    let res_and_build: Result<()> = std::thread::scope(|outer_s| {
        let res_handle = has_resource_bundle.then(|| {
            outer_s.spawn(|| {
                let tr = Instant::now();
                let r = build_resources();
                (r, tr.elapsed().as_millis() as u64)
            })
        });

        let c_swift_ar_res: Result<()> = (|| -> Result<()> {
            let tc_t = Instant::now();
            obj_files = build_c_objs()?;
            for obj in &obj_files {
                target_diagnostics.extend(read_cached_sidecar_diagnostics(obj));
            }
            prof.c_ms = tc_t.elapsed().as_millis() as u64;
            prof.c_files = c_files.len();

            let parse_spm_warns = |raw: &str| {
                parse_direct_compiler_warnings(raw, source_root, Some(&spec.package_root))
            };

            let mut swift_paths: Vec<PathBuf> = sorted_sources
                .iter()
                .filter(|(_, s)| s.language == SourceLanguage::Swift)
                .map(|(_, s)| s.path.clone())
                .collect();
            swift_paths.extend(plugin_generated_swift.iter().cloned());

            if has_resource_bundle && !swift_paths.is_empty() {
                let accessor = out_dir.join("resource_bundle_accessor.swift");
                let bname = format!("{}_{}", spec.package_name, spec.name);
                fs::write(
                    &accessor,
                    render_swift6_sendable_bundle_module_accessor(&bname),
                )?;
                swift_paths.push(accessor);
            }

            prof.swift_files = swift_paths.len();
            if swift_paths.is_empty() {
                prof.mode = "c-only";
            }
            if !swift_paths.is_empty() {
                let mod_stage = out_dir.join("swiftmod");
                fs::create_dir_all(&mod_stage)?;
                let objc_dir = out_dir.join("objc");
                fs::create_dir_all(&objc_dir)?;
                let mod_dst = mod_stage.join(format!("{}.swiftmodule", spec.module_name));
                let abi_dst = mod_stage.join(format!("{}.abi.json", spec.module_name));
                let objc_hdr_dst = objc_dir.join(format!("{}-Swift.h", spec.module_name));
                let is_debug_onone = is_debug && tuning.swift_opt_flag == "-Onone";

                let mut common_args = vec![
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
                    common_args.push("-parse-as-library".to_string());
                }
                common_args.extend([
                    tuning.swift_opt_flag.clone(),
                    "-module-cache-path".to_string(),
                    shared_module_cache.display().to_string(),
                ]);
                if let Some(lto_flag) = tuning.swift_lto.swift_flag() {
                    common_args.push(lto_flag.to_string());
                }
                if spec.package_access {
                    common_args.push("-package-name".to_string());
                    common_args.push(package_c99.clone());
                }
                common_args.push("-g".into());
                if is_debug {
                    common_args.push("-DDEBUG".into());
                }
                if enable_spm_testing {
                    common_args.push("-enable-testing".into());
                }
                if enable_spm_hot_ready
                    && !spec
                        .swift_flags
                        .iter()
                        .any(|f| f == "-enable-implicit-dynamic")
                {
                    common_args.push("-Xfrontend".into());
                    common_args.push("-enable-implicit-dynamic".into());
                }
                common_args.push("-DSWIFT_PACKAGE".into());
                common_args.push(if has_resource_bundle {
                    "-DSWIFT_MODULE_RESOURCE_BUNDLE_AVAILABLE".into()
                } else {
                    "-DSWIFT_MODULE_RESOURCE_BUNDLE_UNAVAILABLE".into()
                });
                common_args.extend(spec.swift_flags.iter().cloned());
                let mut emitted_xcc_hdrs: BTreeSet<String> = BTreeSet::new();
                for hd in &hdr_dirs {
                    let i_flag = format!("-I{}", hd.display());
                    common_args.push("-I".into());
                    common_args.push(hd.display().to_string());
                    common_args.push("-Xcc".into());
                    common_args.push(i_flag.clone());
                    emitted_xcc_hdrs.insert(i_flag);
                }
                for xf in &swift_xcc_flags {
                    if !emitted_xcc_hdrs.contains(xf) {
                        common_args.push("-Xcc".into());
                        common_args.push(xf.clone());
                    }
                }
                for xcf in &target_xcframeworks {
                    common_args.extend(xcf.compiler_flags_swiftc());
                }
                common_args.extend(host_plugin_flags.iter().cloned());
                common_args.extend(swiftc_load_plugin_executable_args(&target_macros));
                if uses_testing_frameworks {
                    common_args.extend(testing_swift_flags(tc));
                }
                for da in dep_arts {
                    if let Some(ref sm) = da.swiftmodule_dir {
                        common_args.push("-I".into());
                        common_args.push(sm.display().to_string());
                    }
                    if let Some(ref mm) = da.modulemap_path {
                        common_args.push("-Xcc".into());
                        common_args.push(format!("-fmodule-map-file={}", mm.display()));
                        if let Some(parent) = mm.parent() {
                            let i_flag = format!("-I{}", parent.display());
                            if emitted_xcc_hdrs.insert(i_flag.clone()) {
                                common_args.push("-Xcc".into());
                                common_args.push(i_flag);
                            }
                        }
                    }
                }

                let mut base_fe_common_args = swiftc_args_to_frontend_args(&common_args);
                base_fe_common_args.extend(frontend_sdk_canon_args(
                    tc.platform,
                    &tc.sdk_version,
                    is_debug,
                    ctx.session_file.filter(|p| p.is_file()),
                ));
                append_dedup_plugin_args(&mut base_fe_common_args, &tc.frontend_plugin_args);

                let spm_explicit_dir = work_root.join("spm-explicit-mods").join(&safe_dir_name);
                let swift_input_strs: Vec<String> = swift_paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                let prepared_explicit: Option<PreparedExplicitModules> =
                    if explicit_modules_enabled() && tc.swift_frontend_bin.is_some() {
                        match prepare_explicit_modules(
                            &ExplicitModulesRequest {
                                module_name: &spec.module_name,
                                source_root: &spec.package_root,
                                repo_root: Some(source_root),
                                work_root: Some(work_root),
                                target_explicit_dir: &spm_explicit_dir,
                                fe_common_args: &base_fe_common_args,
                                swift_inputs: &swift_input_strs,
                                compile_cwd: source_root,
                            },
                            ctx,
                        ) {
                            Ok(prep) => Some(prep),
                            Err(err) => {
                                record_explicit_module_fallback(&spec.module_name, &err, counters);
                                wait_pcm_ready(pcm_gate);
                                None
                            }
                        }
                    } else {
                        wait_pcm_ready(pcm_gate);
                        None
                    };

                // Single-frontend multi-threaded WMO for immutable external SwiftPM targets (and
                // shared host-macro `swift-syntax` deps): parses AST and imports SDK PCMs ONCE in
                // one `swift-frontend -frontend -c` invocation and emits `.swiftmodule` +
                // `-Swift.h` + `.abi.json` + multi-threaded `.o` files with zero `.d`/`.swiftdeps`
                // and zero per-file CAS overhead.
                let use_frontend_2pass = !tuning.use_wholemodule
                    && !use_single_fe_wmo
                    && !is_executable_with_main_swift
                    && (swift_paths.len() >= 4
                        || (is_debug_onone && tc.swift_frontend_bin.is_some()));
                if use_single_fe_wmo {
                    let sf_bin = tc
                        .swift_frontend_bin
                        .as_ref()
                        .expect("use_single_fe_wmo requires swift-frontend");
                    let objs_dir = out_dir.join("objs");
                    fs::create_dir_all(&objs_dir)?;
                    let fe_common_args = if let Some(ref prep) = prepared_explicit {
                        apply_explicit_modules_to_frontend_args(
                            &base_fe_common_args,
                            &prep.frontend_args,
                            prep.bridging_pch_path.as_deref(),
                        )
                    } else {
                        base_fe_common_args.clone()
                    };
                    let n = swift_paths.len();
                    let p_cores = perf_core_jobs();
                    let total_swift_bytes: u64 = swift_paths
                        .iter()
                        .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
                        .sum();
                    // Weight huge generated-code targets (e.g. `SwiftSyntax`: 71 files, ~6 MiB)
                    // alongside high-file-count targets (`JellyfinAPI`, `RevenueCat`, `Lottie`) so
                    // they never get trapped at 2–4 `-num-threads` for 20+ seconds while P-cores
                    // sit idle.
                    let eff_weight = n.max((total_swift_bytes / 12_000) as usize);
                    let (min_slots, max_slots) = if eff_weight <= 4 {
                        (1usize, 1usize)
                    } else if eff_weight <= 16 {
                        (1usize, (eff_weight / 3).clamp(2, 4).min(n).min(p_cores))
                    } else if eff_weight <= 48 {
                        (
                            2usize.min(n).min(p_cores),
                            (eff_weight / 5).clamp(4, 8).min(n).min(p_cores),
                        )
                    } else if eff_weight < 120 {
                        (
                            3usize.min(n).min(p_cores),
                            (eff_weight / 7).clamp(6, 12).min(n).min(p_cores),
                        )
                    } else if priority_boost {
                        (
                            (p_cores / 2).clamp(6, 10).min(n).min(p_cores),
                            p_cores.min(n),
                        )
                    } else {
                        (
                            (p_cores * 3 / 8).clamp(6, 8).min(n).min(p_cores),
                            (p_cores * 3 / 4).clamp(8, 14).min(n).min(p_cores),
                        )
                    };

                    // Large or high-byte external targets (`n >= 60 || total_swift_bytes >= 600 KiB`,
                    // e.g. `SwiftSyntax` 71 files / 4.0 MiB, `SwiftParser`, `JellyfinAPI`,
                    // `RevenueCat`, `Lottie`, `MobileCoin`, `LibSignalClient`, `Engine`, `GRDB`,
                    // `SwiftProtobuf`): at `-Onone`, `swift-frontend -c -num-threads K` still runs
                    // AST parsing, Sema, and SILGen 100% single-threaded (~85% of wall time!).
                    // Running lean multi-process LPT `swift-frontend -c -primary-file` (zero `.d`,
                    // zero `.swiftdeps`, zero per-file CAS) overlapped with Tier-0 `-emit-module`
                    // parallelizes Sema+SILGen+IRGen across cores (measured 14.92s -> 2.91s, 5.1x
                    // faster on `SwiftSyntax`!) while unlocking downstream targets immediately.
                    let use_lean_lpt = n >= 60 || total_swift_bytes >= 600_000;
                    let pipeline_stage1 = !is_spm_leaf && n >= 12;
                    let mut swift_objs: Vec<PathBuf> = Vec::new();
                    let mut io_args: Vec<String> = Vec::with_capacity(n * 3);
                    for sp in &swift_paths {
                        io_args.push(sp.display().to_string());
                    }

                    if use_lean_lpt {
                        let file_sizes_by_idx: Vec<u64> = swift_paths
                            .iter()
                            .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
                            .collect();
                        let mut obj_args: Vec<String> = Vec::with_capacity(n);
                        for (idx, sp) in swift_paths.iter().enumerate() {
                            let stem = sp.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
                            let obj_p = objs_dir.join(format!("{idx:04}_{stem}.o"));
                            obj_args.push(obj_p.display().to_string());
                            swift_objs.push(obj_p);
                        }
                        let all_idx: Vec<usize> = (0..n).collect();
                        let mut s1_args = vec![
                            "-frontend".to_string(),
                            "-emit-module".to_string(),
                            "-o".to_string(),
                            mod_dst.display().to_string(),
                            "-emit-abi-descriptor-path".to_string(),
                            abi_dst.display().to_string(),
                            "-emit-objc-header-path".to_string(),
                            objc_hdr_dst.display().to_string(),
                            "-experimental-skip-non-inlinable-function-bodies-without-types"
                                .to_string(),
                        ];
                        s1_args.extend(fe_common_args.iter().cloned());
                        if n > 64 {
                            let s1_rsp = out_dir.join("fe_s1.rsp");
                            write_swift_rsp_file(&s1_rsp, &io_args)?;
                            s1_args.push(format!("@{}", s1_rsp.display()));
                        } else {
                            s1_args.extend(io_args.iter().cloned());
                        }
                        let s1_done_gate = (Mutex::new(false), Condvar::new());
                        let throttle_s2 = !is_spm_leaf && n >= 200;
                        let s1_cap = (p_cores / 2).clamp(6, 12);
                        let pub_slot = Mutex::new(publish_opt.take());
                        let cg_tier = if priority_boost {
                            0usize
                        } else if !is_spm_leaf {
                            1usize
                        } else {
                            2usize
                        };
                        let label = format!("swift-frontend -c (spm {})", spec.module_name);
                        type LeanStage1Out = (
                            u64,
                            u64,
                            SwiftAbiDigestResult,
                            Option<PathBuf>,
                            Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
                        );
                        let mut s1_out: Option<Result<LeanStage1Out>> = None;
                        let mut s2_out: Option<(SwiftFrontendBatchResult, u64)> = None;
                        std::thread::scope(|s| {
                            let h1 = s.spawn(|| {
                                let tw1 = Instant::now();
                                let s1_permit = budget.acquire_high(1);
                                let ew_ms = tw1.elapsed().as_millis() as u64;
                                let te1 = Instant::now();
                                let r = run_direct_tool_ctx_capture(
                                    sf_bin,
                                    &s1_args,
                                    Some(source_root),
                                    ctx,
                                    &format!(
                                        "swift-frontend -emit-module (spm {})",
                                        spec.module_name
                                    ),
                                );
                                drop(s1_permit);
                                let em_ms = te1.elapsed().as_millis() as u64;
                                let res = r.and_then(|out_txt| {
                                    let s1_diags = parse_spm_warns(&out_txt);
                                    counters.record_diagnostics(&s1_diags);
                                    let swift_objc_mm = write_swift_spm_objc_modulemap(
                                        &spec.module_name,
                                        &objc_dir,
                                        &objc_hdr_dst,
                                    )?;
                                    let (abi_res, _, _) = compute_swift_module_abi_digest(
                                        &spec.module_name,
                                        &mod_stage,
                                        &swift_paths,
                                        is_debug_onone,
                                        enable_spm_testing,
                                        objc_hdr_dst.is_file().then_some(objc_hdr_dst.as_path()),
                                    );
                                    if let Some(f) = pub_slot.lock().unwrap().take() {
                                        f(SpmInterfaceInfo {
                                            module_name: spec.module_name.clone(),
                                            swiftmodule_dir: Some(mod_stage.clone()),
                                            swiftmodule_digest: Some(abi_res.digest),
                                            abi_pruned: abi_res.is_abi_pruned,
                                            recompiled_this_build: true,
                                            public_headers_dir: spec.public_headers_dir.clone(),
                                            modulemap_path: swift_objc_mm.clone(),
                                            macro_plugins: target_macros.clone(),
                                            xcframeworks: target_xcframeworks.clone(),
                                            linker_frameworks: linker_frameworks.clone(),
                                            linker_libraries: linker_libraries.clone(),
                                            has_cxx,
                                        });
                                    }
                                    Ok((ew_ms, em_ms, abi_res, swift_objc_mm, s1_diags))
                                });
                                {
                                    let mut done = s1_done_gate.0.lock().unwrap();
                                    *done = true;
                                    s1_done_gate.1.notify_all();
                                }
                                res
                            });
                            let tcg = Instant::now();
                            let bres = run_swift_frontend_lpt_batches(
                                &SwiftFrontendBatchSpec {
                                    sf_bin,
                                    tool_label: &label,
                                    source_root,
                                    compile_cwd: source_root,
                                    all_inputs: &io_args,
                                    miss_indices: &all_idx,
                                    file_sizes: &file_sizes_by_idx,
                                    obj_args: &obj_args,
                                    obj_abs_paths: &swift_objs,
                                    rel_paths: &[],
                                    file_hashes: &[],
                                    d_args: &[],
                                    d_abs_paths: &[],
                                    sd_args: &[],
                                    sd_abs_paths: &[],
                                    appintents_protocols_arg: None,
                                    const_args: &[],
                                    const_abs_paths: &[],
                                    fe_common_args: &fe_common_args,
                                    max_workers: p_cores,
                                    default_tier: cg_tier,
                                    boost_large_singletons: true,
                                    emit_perfile_deps: false,
                                    pf_env: None,
                                    count_perfile_misses: false,
                                    s1_throttle: throttle_s2.then_some((&s1_done_gate, s1_cap)),
                                },
                                ctx,
                            );
                            s2_out = Some((bres, tcg.elapsed().as_millis() as u64));
                            s1_out = Some(h1.join().unwrap_or_else(|_| {
                                Err(anyhow::anyhow!(
                                    "swift-frontend -emit-module worker panicked (spm {})",
                                    spec.module_name
                                ))
                            }));
                        });
                        let (ew_ms, em_ms, abi_res, swift_objc_mm, s1_diags) = s1_out.unwrap()?;
                        let (bres, cg_ms) = s2_out.unwrap();
                        if !bres.ok {
                            return Err(bres.first_error.unwrap_or_else(|| {
                                anyhow::anyhow!(
                                    "lean LPT swift-frontend -c failed for {}",
                                    spec.module_name
                                )
                            }));
                        }
                        target_diagnostics.extend(s1_diags);
                        target_diagnostics.extend(bres.diagnostics);
                        if swift_objc_mm.is_some() {
                            swift_objc_modulemap_rel = Some("objc/module.modulemap".to_string());
                        }
                        has_swiftmodule = true;
                        swiftmodule_digest = Some(abi_res.digest);
                        swiftmodule_abi_pruned = abi_res.is_abi_pruned;
                        prof.emit_wait_ms = ew_ms;
                        prof.emit_ms = em_ms;
                        prof.codegen_wait_ms = bres.avg_wait_ms;
                        prof.codegen_ms = cg_ms;
                        prof.slots = bres.worker_n;
                        prof.mode = "lean-lpt-fe";
                    } else if pipeline_stage1 {
                        let tw1 = Instant::now();
                        let s1_permit = budget.acquire_high(1);
                        prof.emit_wait_ms = tw1.elapsed().as_millis() as u64;
                        let te1 = Instant::now();
                        let mut s1_args = vec![
                            "-frontend".to_string(),
                            "-emit-module".to_string(),
                            "-o".to_string(),
                            mod_dst.display().to_string(),
                            "-emit-abi-descriptor-path".to_string(),
                            abi_dst.display().to_string(),
                            "-emit-objc-header-path".to_string(),
                            objc_hdr_dst.display().to_string(),
                            "-experimental-skip-non-inlinable-function-bodies-without-types"
                                .to_string(),
                        ];
                        s1_args.extend(fe_common_args.iter().cloned());
                        if n > 64 {
                            let s1_rsp = out_dir.join("fe_s1.rsp");
                            write_swift_rsp_file(&s1_rsp, &io_args)?;
                            s1_args.push(format!("@{}", s1_rsp.display()));
                        } else {
                            s1_args.extend(io_args.iter().cloned());
                        }
                        let s1_res = run_direct_tool_ctx_capture(
                            sf_bin,
                            &s1_args,
                            Some(source_root),
                            ctx,
                            &format!("swift-frontend -emit-module (spm {})", spec.module_name),
                        );
                        drop(s1_permit);
                        prof.emit_ms = te1.elapsed().as_millis() as u64;
                        let s1_out = s1_res?;
                        let s1_diags = parse_spm_warns(&s1_out);
                        counters.record_diagnostics(&s1_diags);
                        target_diagnostics.extend(s1_diags);

                        let swift_objc_mm = write_swift_spm_objc_modulemap(
                            &spec.module_name,
                            &objc_dir,
                            &objc_hdr_dst,
                        )?;
                        if swift_objc_mm.is_some() {
                            swift_objc_modulemap_rel = Some("objc/module.modulemap".to_string());
                        }
                        let (abi_res, _, _) = compute_swift_module_abi_digest(
                            &spec.module_name,
                            &mod_stage,
                            &swift_paths,
                            is_debug_onone,
                            enable_spm_testing,
                            objc_hdr_dst.is_file().then_some(objc_hdr_dst.as_path()),
                        );
                        has_swiftmodule = true;
                        swiftmodule_digest = Some(abi_res.digest);
                        swiftmodule_abi_pruned = abi_res.is_abi_pruned;
                        if let Some(f) = publish_opt.take() {
                            f(SpmInterfaceInfo {
                                module_name: spec.module_name.clone(),
                                swiftmodule_dir: Some(mod_stage),
                                swiftmodule_digest: Some(abi_res.digest),
                                abi_pruned: abi_res.is_abi_pruned,
                                recompiled_this_build: true,
                                public_headers_dir: spec.public_headers_dir.clone(),
                                modulemap_path: swift_objc_mm,
                                macro_plugins: target_macros.clone(),
                                xcframeworks: target_xcframeworks.clone(),
                                linker_frameworks: linker_frameworks.clone(),
                                linker_libraries: linker_libraries.clone(),
                                has_cxx,
                            });
                        }

                        // Stage 2: single-frontend multi-threaded WMO `.o` codegen. Keep
                        // `priority_boost` targets (such as host-macro `swift-syntax` deps) at
                        // Tier 0 so macro archives never starve behind iOS leaf work.
                        let cg_tier = if priority_boost { 0usize } else { 2usize };
                        let tw = Instant::now();
                        let permit = budget.acquire_tier_up_to(cg_tier, min_slots, max_slots);
                        prof.codegen_wait_ms = tw.elapsed().as_millis() as u64;
                        let threads = permit.slots.min(n).max(1);
                        prof.slots = threads;
                        prof.mode = "fe-wmo-pipe";

                        let mut fe_args = vec!["-frontend".to_string(), "-c".to_string()];
                        if threads > 1 {
                            fe_args.push("-num-threads".to_string());
                            fe_args.push(threads.to_string());
                        }
                        fe_args.extend(fe_common_args);
                        if threads > 1 {
                            for (idx, sp) in swift_paths.iter().enumerate() {
                                let stem =
                                    sp.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
                                let obj_p = objs_dir.join(format!("{idx:04}_{stem}.o"));
                                io_args.push("-o".to_string());
                                io_args.push(obj_p.display().to_string());
                                swift_objs.push(obj_p);
                            }
                        } else {
                            let single_obj = objs_dir.join(format!("{}.swift.o", spec.module_name));
                            io_args.push("-o".to_string());
                            io_args.push(single_obj.display().to_string());
                            swift_objs.push(single_obj);
                        }
                        if n > 64 {
                            let rsp_path = out_dir.join("fe_wmo.rsp");
                            write_swift_rsp_file(&rsp_path, &io_args)?;
                            fe_args.push(format!("@{}", rsp_path.display()));
                        } else {
                            fe_args.extend(io_args);
                        }

                        let tcg = Instant::now();
                        let res = run_direct_tool_ctx_capture(
                            sf_bin,
                            &fe_args,
                            Some(source_root),
                            ctx,
                            &format!("swift-frontend -c (spm {})", spec.module_name),
                        );
                        drop(permit);
                        prof.codegen_ms = tcg.elapsed().as_millis() as u64;
                        let fe_out = res?;
                        let fe_diags = parse_spm_warns(&fe_out);
                        counters.record_diagnostics(&fe_diags);
                        target_diagnostics.extend(fe_diags);
                    } else {
                        let tier = if priority_boost || !is_spm_leaf {
                            0usize
                        } else if n >= 48 {
                            1usize
                        } else {
                            2usize
                        };
                        let tw = Instant::now();
                        let permit = budget.acquire_tier_up_to(tier, min_slots, max_slots);
                        prof.codegen_wait_ms = tw.elapsed().as_millis() as u64;
                        let threads = permit.slots.min(n).max(1);
                        prof.slots = threads;
                        prof.mode = if threads > 1 { "fe-wmo-mt" } else { "fe-wmo" };

                        let mut fe_args = vec![
                            "-frontend".to_string(),
                            "-c".to_string(),
                            "-emit-module-path".to_string(),
                            mod_dst.display().to_string(),
                            "-emit-objc-header-path".to_string(),
                            objc_hdr_dst.display().to_string(),
                            "-emit-abi-descriptor-path".to_string(),
                            abi_dst.display().to_string(),
                        ];
                        if threads > 1 {
                            fe_args.push("-num-threads".to_string());
                            fe_args.push(threads.to_string());
                        }
                        fe_args.extend(fe_common_args);
                        if threads > 1 {
                            for (idx, sp) in swift_paths.iter().enumerate() {
                                let stem =
                                    sp.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
                                let obj_p = objs_dir.join(format!("{idx:04}_{stem}.o"));
                                io_args.push("-o".to_string());
                                io_args.push(obj_p.display().to_string());
                                swift_objs.push(obj_p);
                            }
                        } else {
                            let single_obj = objs_dir.join(format!("{}.swift.o", spec.module_name));
                            io_args.push("-o".to_string());
                            io_args.push(single_obj.display().to_string());
                            swift_objs.push(single_obj);
                        }
                        if n > 64 {
                            let rsp_path = out_dir.join("fe_wmo.rsp");
                            write_swift_rsp_file(&rsp_path, &io_args)?;
                            fe_args.push(format!("@{}", rsp_path.display()));
                        } else {
                            fe_args.extend(io_args);
                        }

                        let tcg = Instant::now();
                        let res = run_direct_tool_ctx_capture(
                            sf_bin,
                            &fe_args,
                            Some(source_root),
                            ctx,
                            &format!("swift-frontend -c (spm {})", spec.module_name),
                        );
                        drop(permit);
                        prof.codegen_ms = tcg.elapsed().as_millis() as u64;
                        let fe_out = res?;
                        let fe_diags = parse_spm_warns(&fe_out);
                        counters.record_diagnostics(&fe_diags);
                        target_diagnostics.extend(fe_diags);

                        let swift_objc_mm = write_swift_spm_objc_modulemap(
                            &spec.module_name,
                            &objc_dir,
                            &objc_hdr_dst,
                        )?;
                        if swift_objc_mm.is_some() {
                            swift_objc_modulemap_rel = Some("objc/module.modulemap".to_string());
                        }
                        let (abi_res, _, _) = compute_swift_module_abi_digest(
                            &spec.module_name,
                            &mod_stage,
                            &swift_paths,
                            is_debug_onone,
                            enable_spm_testing,
                            objc_hdr_dst.is_file().then_some(objc_hdr_dst.as_path()),
                        );
                        has_swiftmodule = true;
                        swiftmodule_digest = Some(abi_res.digest);
                        swiftmodule_abi_pruned = abi_res.is_abi_pruned;
                        if let Some(f) = publish_opt.take() {
                            f(SpmInterfaceInfo {
                                module_name: spec.module_name.clone(),
                                swiftmodule_dir: Some(mod_stage),
                                swiftmodule_digest: Some(abi_res.digest),
                                abi_pruned: abi_res.is_abi_pruned,
                                recompiled_this_build: true,
                                public_headers_dir: spec.public_headers_dir.clone(),
                                modulemap_path: swift_objc_mm,
                                macro_plugins: target_macros.clone(),
                                xcframeworks: target_xcframeworks.clone(),
                                linker_frameworks: linker_frameworks.clone(),
                                linker_libraries: linker_libraries.clone(),
                                has_cxx,
                            });
                        }
                    }
                    obj_files.extend(swift_objs);
                } else if use_frontend_2pass {
                    let objs_dir = out_dir.join("objs");
                    let deps_dir = out_dir.join("deps");
                    fs::create_dir_all(&objs_dir)?;
                    fs::create_dir_all(&deps_dir)?;
                    let mut swift_objs = Vec::with_capacity(swift_paths.len());
                    let mut swift_rels = Vec::with_capacity(swift_paths.len());
                    let mut swift_d_paths = Vec::with_capacity(swift_paths.len());
                    let mut swift_sd_paths = Vec::with_capacity(swift_paths.len());
                    for (idx, sp) in swift_paths.iter().enumerate() {
                        let stem = sp.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
                        let rel = if sp.starts_with(&out_dir) || !sp.starts_with(&spec.package_root)
                        {
                            format!("__generated/{idx}_{stem}.swift")
                        } else {
                            display_rel(sp, &spec.package_root)
                        };
                        let h8 = hex::encode(&Sha256::digest(rel.as_bytes())[..4]);
                        swift_objs.push(objs_dir.join(format!("{h8}_{stem}.o")));
                        swift_d_paths.push(deps_dir.join(format!("{h8}_{stem}.d")));
                        swift_sd_paths.push(deps_dir.join(format!("{h8}_{stem}.swiftdeps")));
                        swift_rels.push(rel);
                    }

                    let fe_common_args = if let Some(ref prep) = prepared_explicit {
                        apply_explicit_modules_to_frontend_args(
                            &base_fe_common_args,
                            &prep.frontend_args,
                            prep.bridging_pch_path.as_deref(),
                        )
                    } else {
                        base_fe_common_args.clone()
                    };

                    let normalizer = DepPathNormalizer::new(
                        &spec.package_root,
                        Some(source_root),
                        Some(work_root),
                        cache_dir,
                        tc,
                        shared_module_cache,
                    )
                    .with_global_cache_dir(global_cache_dir)
                    .with_source_packages_dirs(ctx.source_packages_dirs);

                    // Compute cross-worktree target environment key for per-file `.o` CAS.
                    let target_env_key: [u8; 32] = {
                        let mut eh = Sha256::new();
                        eh.update(b"xcloom-spm-pf-env-v4\0");
                        eh.update(tc_domain);
                        eh.update(spec.package_name.as_bytes());
                        eh.update(b"\0");
                        eh.update(package_c99.as_bytes());
                        eh.update(b"\0");
                        eh.update(spec.module_name.as_bytes());
                        eh.update(b"\0");
                        eh.update(spec.swift_language_mode.as_bytes());
                        eh.update(b"\0");
                        eh.update([
                            u8::from(is_debug),
                            u8::from(enable_spm_testing),
                            u8::from(spec.package_access),
                            u8::from(has_resource_bundle),
                        ]);
                        eh.update(tuning.swift_opt_flag.as_bytes());
                        eh.update(b"\0");
                        if tuning.swift_lto.is_enabled() {
                            eh.update(b"LTO\0");
                            eh.update(tuning.swift_lto.as_str().as_bytes());
                            eh.update(b"\0");
                        }
                        for f in &spec.swift_flags {
                            eh.update(normalizer.normalize_flag_arg(f).as_bytes());
                            eh.update(b"\0");
                        }
                        for f in &swift_xcc_flags {
                            eh.update(normalizer.normalize_flag_arg(f).as_bytes());
                            eh.update(b"\0");
                        }
                        for mp in &target_macros {
                            eh.update(mp.sha256_hex.as_bytes());
                            eh.update(b"\0");
                        }
                        for xcf in &target_xcframeworks {
                            eh.update(fingerprint_xcframework_slice(xcf, stat_cache)?);
                        }
                        for da in dep_arts {
                            if let Some(d) = da.swiftmodule_digest {
                                eh.update(da.module_name.as_bytes());
                                eh.update(b"\0");
                                eh.update(d);
                            } else if let Some(ref sm) = da.swiftmodule_dir {
                                hash_swiftmodule_dir(&mut eh, &da.module_name, sm);
                            }
                            if let Some(ref mm) = da.modulemap_path
                                && let Some(d) = hash_modulemap_normalized(mm, stat_cache)
                            {
                                eh.update(d);
                            }
                        }
                        if let Some(cp) = ctx.cocoapods_state_digest {
                            eh.update(b"CP\0");
                            eh.update(cp);
                        }
                        eh.finalize().into()
                    };

                    type Stage1Meta = (
                        bool,
                        u64,
                        u64,
                        SwiftAbiDigestResult,
                        Option<ParsedSwiftAbiDescriptor>,
                        Option<[u8; 32]>,
                        Option<PathBuf>,
                        Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
                    );
                    let run_stage1 = || -> Result<Stage1Meta> {
                        let tw = Instant::now();
                        let _permit = budget.acquire_high(1);
                        let ew_ms = tw.elapsed().as_millis() as u64;
                        let te = Instant::now();
                        let mut used_fe = false;
                        let direct_fe_res = if let Some(ref sf_bin) = tc.swift_frontend_bin {
                            let mut fe_args = vec![
                                "-frontend".to_string(),
                                "-emit-module".to_string(),
                                "-o".to_string(),
                                mod_dst.display().to_string(),
                                "-emit-abi-descriptor-path".to_string(),
                                abi_dst.display().to_string(),
                                "-emit-objc-header-path".to_string(),
                                objc_hdr_dst.display().to_string(),
                                "-experimental-skip-non-inlinable-function-bodies-without-types"
                                    .to_string(),
                            ];
                            fe_args.extend(fe_common_args.iter().cloned());
                            for sp in &swift_paths {
                                fe_args.push(sp.display().to_string());
                            }
                            run_direct_tool_ctx_capture(
                                sf_bin,
                                &fe_args,
                                Some(source_root),
                                ctx,
                                &format!("swift-frontend -emit-module (spm {})", spec.module_name),
                            )
                        } else {
                            Err(anyhow::anyhow!("swift-frontend unavailable"))
                        };
                        let res = match direct_fe_res {
                            Ok(out_txt) if mod_dst.is_file() => {
                                used_fe = true;
                                Ok(out_txt)
                            }
                            _ => {
                                wait_pcm_ready(pcm_gate);
                                let mut emit_args = vec![
                                    "-emit-module".to_string(),
                                    "-whole-module-optimization".to_string(),
                                    "-emit-module-path".to_string(),
                                    mod_dst.display().to_string(),
                                    "-emit-objc-header".to_string(),
                                    "-emit-objc-header-path".to_string(),
                                    objc_hdr_dst.display().to_string(),
                                    "-Xfrontend".to_string(),
                                    "-experimental-skip-non-inlinable-function-bodies-without-types"
                                        .to_string(),
                                ];
                                if is_debug {
                                    emit_args.push("-Xfrontend".into());
                                    emit_args.push("-dwarf-version=5".into());
                                }
                                emit_args.extend(common_args.iter().cloned());
                                for sp in &swift_paths {
                                    emit_args.push(sp.display().to_string());
                                }
                                let r = run_direct_tool_ctx_capture(
                                    &tc.swiftc_bin,
                                    &emit_args,
                                    Some(source_root),
                                    ctx,
                                    &format!("swiftc -emit-module (spm {})", spec.module_name),
                                );
                                if r.is_err() {
                                    let mut retry_args = Vec::with_capacity(emit_args.len());
                                    let mut i = 0usize;
                                    while i < emit_args.len() {
                                        if emit_args[i] == "-Xfrontend"
                                && emit_args.get(i + 1).map(String::as_str)
                                    == Some("-experimental-skip-non-inlinable-function-bodies-without-types")
                            {
                                i += 2;
                                continue;
                            }
                                        retry_args.push(emit_args[i].clone());
                                        i += 1;
                                    }
                                    run_direct_tool_ctx_capture(
                                        &tc.swiftc_bin,
                                        &retry_args,
                                        Some(source_root),
                                        ctx,
                                        &format!("swiftc -emit-module (spm {})", spec.module_name),
                                    )
                                } else {
                                    r
                                }
                            }
                        };
                        let em_ms = te.elapsed().as_millis() as u64;
                        let s1_out_txt = res?;
                        let s1_diags = parse_spm_warns(&s1_out_txt);
                        counters.record_diagnostics(&s1_diags);
                        let swift_objc_mm = write_swift_spm_objc_modulemap(
                            &spec.module_name,
                            &objc_dir,
                            &objc_hdr_dst,
                        )?;
                        let (abi_res, parsed_abi, supp) = compute_swift_module_abi_digest(
                            &spec.module_name,
                            &mod_stage,
                            &swift_paths,
                            is_debug_onone,
                            enable_spm_testing,
                            objc_hdr_dst.is_file().then_some(objc_hdr_dst.as_path()),
                        );
                        Ok((
                            used_fe,
                            ew_ms,
                            em_ms,
                            abi_res,
                            parsed_abi,
                            supp,
                            swift_objc_mm,
                            s1_diags,
                        ))
                    };

                    let run_stage2_lpt = |pf_env: Option<&SwiftPerFileEnv<'_>>,
                                          probe_existing_cas: bool,
                                          s1_throttle: Option<(&(Mutex<bool>, Condvar), usize)>|
                     -> Result<(
                        u64,
                        u64,
                        usize,
                        &'static str,
                        Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
                    )> {
                        let tcg = Instant::now();
                        let n = swift_paths.len();
                        let file_hashes: Vec<String> = swift_paths
                            .iter()
                            .map(|p| -> Result<String> {
                                let (_, d) = stat_cache.hash_file(p)?;
                                Ok(hex::encode(d))
                            })
                            .collect::<Result<Vec<_>>>()?;

                        let mut miss_indices: Vec<usize> = Vec::with_capacity(n);
                        if let Some(env) = pf_env.filter(|_| probe_existing_cas) {
                            let probe_one = |i: usize| -> Result<Option<usize>> {
                                let hit = lookup_swift_perfile_cas(
                                    env,
                                    &swift_rels[i],
                                    &file_hashes[i],
                                    &swift_objs[i],
                                    None,
                                    counters,
                                )?;
                                Ok((!hit).then_some(i))
                            };
                            let raw_misses: Vec<Option<usize>> = if n >= 16 {
                                (0..n)
                                    .into_par_iter()
                                    .map(probe_one)
                                    .collect::<Result<Vec<_>>>()?
                            } else {
                                (0..n).map(probe_one).collect::<Result<Vec<_>>>()?
                            };
                            miss_indices.extend(raw_misses.into_iter().flatten());
                        } else {
                            miss_indices.extend(0..n);
                        }

                        if miss_indices.is_empty() {
                            return Ok((
                                0,
                                tcg.elapsed().as_millis() as u64,
                                0,
                                "perfile-hit",
                                Vec::new(),
                            ));
                        }

                        let tier: usize = if priority_boost {
                            0
                        } else if n >= 150 && is_spm_leaf {
                            1
                        } else {
                            2
                        };
                        let file_sizes_by_idx: Vec<u64> = swift_paths
                            .iter()
                            .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
                            .collect();

                        if let Some(ref sf_bin) = tc.swift_frontend_bin {
                            let all_strs: Vec<String> = swift_paths
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect();
                            let obj_args: Vec<String> =
                                swift_objs.iter().map(|p| p.display().to_string()).collect();
                            let d_args: Vec<String> = swift_d_paths
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect();
                            let sd_args: Vec<String> = swift_sd_paths
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect();
                            let label = format!("swift-frontend -c (spm {})", spec.module_name);
                            let res = run_swift_frontend_lpt_batches(
                                &SwiftFrontendBatchSpec {
                                    sf_bin,
                                    tool_label: &label,
                                    source_root,
                                    compile_cwd: source_root,
                                    all_inputs: &all_strs,
                                    miss_indices: &miss_indices,
                                    file_sizes: &file_sizes_by_idx,
                                    obj_args: &obj_args,
                                    obj_abs_paths: &swift_objs,
                                    rel_paths: &swift_rels,
                                    file_hashes: &file_hashes,
                                    d_args: &d_args,
                                    d_abs_paths: &swift_d_paths,
                                    sd_args: &sd_args,
                                    sd_abs_paths: &swift_sd_paths,
                                    appintents_protocols_arg: None,
                                    const_args: &[],
                                    const_abs_paths: &[],
                                    fe_common_args: &fe_common_args,
                                    max_workers: perf_core_jobs(),
                                    default_tier: tier,
                                    boost_large_singletons: true,
                                    emit_perfile_deps: perfile_cas_enabled(),
                                    pf_env,
                                    count_perfile_misses: pf_env.is_some(),
                                    s1_throttle,
                                },
                                ctx,
                            );
                            if res.ok {
                                let cg_ms = tcg.elapsed().as_millis() as u64;
                                let mode_lbl = if miss_indices.len() < n {
                                    "pf-lpt-fe"
                                } else {
                                    "lpt-fe"
                                };
                                return Ok((
                                    res.avg_wait_ms,
                                    cg_ms,
                                    res.worker_n,
                                    mode_lbl,
                                    res.diagnostics,
                                ));
                            }
                        } else if pf_env.is_some() {
                            counters
                                .perfile_o_misses
                                .fetch_add(miss_indices.len(), Ordering::Relaxed);
                        }

                        // Fallback: `swiftc -c -enable-batch-mode -driver-batch-size-limit 4`
                        let mut ofm = serde_json::Map::new();
                        for (sp, obj_p) in swift_paths.iter().zip(swift_objs.iter()) {
                            let mut entry = serde_json::Map::new();
                            entry.insert(
                                "object".into(),
                                serde_json::Value::String(obj_p.display().to_string()),
                            );
                            if tuning.swift_lto.is_enabled() {
                                entry.insert(
                                    "llvm-bc".into(),
                                    serde_json::Value::String(obj_p.display().to_string()),
                                );
                            }
                            ofm.insert(sp.display().to_string(), serde_json::Value::Object(entry));
                        }
                        let ofm_path = out_dir.join("ofm.json");
                        fs::write(
                            &ofm_path,
                            serde_json::to_string(&serde_json::Value::Object(ofm))?,
                        )?;
                        let total_cores = effective_jobs();
                        let (min_slots, max_slots) = if n >= 60 {
                            ((total_cores / 3).clamp(6, 16), total_cores)
                        } else if n >= 15 {
                            (4usize.min(total_cores), (total_cores / 2).clamp(6, 20))
                        } else {
                            (2usize.min(total_cores), 6usize.min(total_cores))
                        };
                        let tw2 = Instant::now();
                        let permit = if n >= 15 {
                            budget.acquire_medium_up_to(min_slots, max_slots)
                        } else {
                            budget.acquire_low_up_to(min_slots, max_slots)
                        };
                        let wait_ms = tw2.elapsed().as_millis() as u64;
                        let slots_taken = permit.slots;
                        let mut comp_args = vec![
                            "-c".to_string(),
                            "-enable-batch-mode".to_string(),
                            "-driver-batch-size-limit".to_string(),
                            "4".to_string(),
                            "-j".to_string(),
                            permit.slots.to_string(),
                            "-output-file-map".to_string(),
                            ofm_path.display().to_string(),
                        ];
                        if is_debug {
                            comp_args.push("-Xfrontend".into());
                            comp_args.push("-dwarf-version=5".into());
                        }
                        comp_args.extend(common_args.iter().cloned());
                        if let Some(isp) = ctx.index_store_path
                            && !comp_args.iter().any(|a| a == "-index-store-path")
                        {
                            comp_args.push("-index-store-path".into());
                            comp_args.push(isp.display().to_string());
                        }
                        for sp in &swift_paths {
                            comp_args.push(sp.display().to_string());
                        }
                        let comp_res = run_direct_tool_ctx_capture(
                            &tc.swiftc_bin,
                            &comp_args,
                            Some(source_root),
                            ctx,
                            &format!("swiftc -c (spm {})", spec.module_name),
                        );
                        drop(permit);
                        let comp_out = comp_res?;
                        let fb_diags = parse_spm_warns(&comp_out);
                        counters.record_diagnostics(&fb_diags);
                        Ok((
                            wait_ms,
                            tcg.elapsed().as_millis() as u64,
                            slots_taken,
                            "drv-fb",
                            fb_diags,
                        ))
                    };

                    let pf_global_dir = if is_external_pkg {
                        global_cache_dir
                    } else {
                        None
                    };
                    let has_warm_perfile = perfile_cas_enabled()
                        && perfile_swift_env_seen(cache_dir, pf_global_dir, &target_env_key);
                    let own_swift_set = collect_own_swift_path_set(&swift_paths);
                    let tracked_smod_dirs = collect_tracked_swiftmodule_dirs(
                        dep_arts.iter().filter_map(|da| da.swiftmodule_dir.clone()),
                    );

                    // Cold local SwiftPM targets (`>= 24` files): overlap Tier-0 `-emit-module` with
                    // LPT Stage-2 `-c` so `.swiftmodule` publishes immediately to unlock downstream
                    // targets while Stage-2 makes concurrent progress (throttled on large non-leaf
                    // targets so Stage-1 never starves for P-cores).
                    if swift_paths.len() >= 24 && !has_warm_perfile {
                        type Stage2Out = (
                            u64,
                            u64,
                            usize,
                            &'static str,
                            Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
                        );
                        let mut s1_res: Option<Result<Stage1Meta>> = None;
                        let mut s2_res: Option<Result<Stage2Out>> = None;
                        let pub_slot = Mutex::new(publish_opt.take());
                        let s1_done_gate = (Mutex::new(false), Condvar::new());
                        let throttle_s2 = !is_spm_leaf && swift_paths.len() >= 40;
                        let s1_cap = (perf_core_jobs() / 2).clamp(4, 8);
                        std::thread::scope(|s| {
                            let h1 = s.spawn(|| {
                                let r = run_stage1();
                                if let Ok((_, _, _, abi_res, _, _, swift_objc_mm, _)) = &r
                                    && let Some(f) = pub_slot.lock().unwrap().take()
                                {
                                    f(SpmInterfaceInfo {
                                        module_name: spec.module_name.clone(),
                                        swiftmodule_dir: Some(mod_stage.clone()),
                                        swiftmodule_digest: Some(abi_res.digest),
                                        abi_pruned: abi_res.is_abi_pruned,
                                        recompiled_this_build: true,
                                        public_headers_dir: spec.public_headers_dir.clone(),
                                        modulemap_path: swift_objc_mm.clone(),
                                        macro_plugins: target_macros.clone(),
                                        xcframeworks: target_xcframeworks.clone(),
                                        linker_frameworks: linker_frameworks.clone(),
                                        linker_libraries: linker_libraries.clone(),
                                        has_cxx,
                                    });
                                }
                                {
                                    let mut done = s1_done_gate.0.lock().unwrap();
                                    *done = true;
                                    s1_done_gate.1.notify_all();
                                }
                                r
                            });
                            s2_res = Some(run_stage2_lpt(
                                None,
                                false,
                                throttle_s2.then_some((&s1_done_gate, s1_cap)),
                            ));
                            s1_res = Some(h1.join().unwrap());
                        });
                        let (
                            _used_fe,
                            ew_ms,
                            em_ms,
                            abi_res,
                            parsed_abi,
                            supp,
                            swift_objc_mm,
                            s1_diags,
                        ) = s1_res.unwrap()?;
                        if swift_objc_mm.is_some() {
                            swift_objc_modulemap_rel = Some("objc/module.modulemap".to_string());
                        }
                        let (cgw_ms, cg_ms, slots_used, cg_mode, s2_diags) = s2_res.unwrap()?;
                        target_diagnostics.extend(s1_diags);
                        target_diagnostics.extend(s2_diags);
                        for obj in &swift_objs {
                            target_diagnostics.extend(read_cached_sidecar_diagnostics(obj));
                        }
                        if perfile_cas_enabled() {
                            let intra_iface = if abi_res.is_abi_pruned && enable_spm_testing {
                                abi_res.digest
                            } else {
                                raw_swiftmodule_digest(&spec.module_name, &mod_stage)
                            };
                            let pf_env = SwiftPerFileEnv {
                                target_env_key,
                                intra_module_iface_digest: intra_iface,
                                parsed_abi: parsed_abi.as_ref(),
                                supplement_digest: supp,
                                enable_testing: enable_spm_testing,
                                uses_appintents: false,
                                normalizer: &normalizer,
                                own_swift_files: own_swift_set,
                                tracked_swiftmodule_dirs: tracked_smod_dirs,
                                cache_dir,
                                global_cache_dir: if is_external_pkg {
                                    global_cache_dir
                                } else {
                                    None
                                },
                                stat_cache,
                                memo: SwiftPerFileMemo::default(),
                            };
                            pf_env.ensure_storage_dirs();
                            let record_one = |i: usize| {
                                if let Ok((_, d)) = stat_cache.hash_file(&swift_paths[i]) {
                                    let fhex = hex::encode(d);
                                    let _ = record_swift_perfile_cas(
                                        &pf_env,
                                        &swift_rels[i],
                                        &fhex,
                                        &swift_objs[i],
                                        None,
                                        &swift_d_paths[i],
                                        Some(&swift_sd_paths[i]),
                                        Some(source_root),
                                        PublishMeta::default(),
                                    );
                                }
                            };
                            if swift_paths.len() >= 16 {
                                (0..swift_paths.len()).into_par_iter().for_each(record_one);
                            } else {
                                (0..swift_paths.len()).for_each(record_one);
                            }
                            mark_perfile_swift_env_seen(cache_dir, pf_global_dir, &target_env_key);
                        }
                        prof.emit_wait_ms = ew_ms;
                        prof.emit_ms = em_ms;
                        prof.codegen_wait_ms = cgw_ms;
                        prof.codegen_ms = cg_ms;
                        prof.slots = slots_used;
                        prof.mode = if cg_mode == "lpt-fe" {
                            "ovl-lpt-fe"
                        } else {
                            "ovl-drv"
                        };
                        has_swiftmodule = true;
                        swiftmodule_digest = Some(abi_res.digest);
                        swiftmodule_abi_pruned = abi_res.is_abi_pruned;
                        obj_files.extend(swift_objs);
                    } else {
                        let (
                            used_fe,
                            ew_ms,
                            em_ms,
                            abi_res,
                            parsed_abi,
                            supp,
                            swift_objc_mm,
                            s1_diags,
                        ) = run_stage1()?;
                        target_diagnostics.extend(s1_diags);
                        if swift_objc_mm.is_some() {
                            swift_objc_modulemap_rel = Some("objc/module.modulemap".to_string());
                        }
                        prof.emit_wait_ms = ew_ms;
                        prof.emit_ms = em_ms;
                        has_swiftmodule = true;
                        swiftmodule_digest = Some(abi_res.digest);
                        swiftmodule_abi_pruned = abi_res.is_abi_pruned;
                        if let Some(f) = publish_opt.take() {
                            f(SpmInterfaceInfo {
                                module_name: spec.module_name.clone(),
                                swiftmodule_dir: Some(mod_stage.clone()),
                                swiftmodule_digest: Some(abi_res.digest),
                                abi_pruned: abi_res.is_abi_pruned,
                                recompiled_this_build: true,
                                public_headers_dir: spec.public_headers_dir.clone(),
                                modulemap_path: swift_objc_mm,
                                macro_plugins: target_macros.clone(),
                                xcframeworks: target_xcframeworks.clone(),
                                linker_frameworks: linker_frameworks.clone(),
                                linker_libraries: linker_libraries.clone(),
                                has_cxx,
                            });
                        }
                        let intra_iface = if abi_res.is_abi_pruned && enable_spm_testing {
                            abi_res.digest
                        } else {
                            raw_swiftmodule_digest(&spec.module_name, &mod_stage)
                        };
                        let pf_env = perfile_cas_enabled().then_some(SwiftPerFileEnv {
                            target_env_key,
                            intra_module_iface_digest: intra_iface,
                            parsed_abi: parsed_abi.as_ref(),
                            supplement_digest: supp,
                            enable_testing: enable_spm_testing,
                            uses_appintents: false,
                            normalizer: &normalizer,
                            own_swift_files: own_swift_set,
                            tracked_swiftmodule_dirs: tracked_smod_dirs,
                            cache_dir,
                            global_cache_dir: if is_external_pkg {
                                global_cache_dir
                            } else {
                                None
                            },
                            stat_cache,
                            memo: SwiftPerFileMemo::default(),
                        });
                        if let Some(ref env) = pf_env {
                            env.ensure_storage_dirs();
                        }
                        let (cgw_ms, cg_ms, slots_used, cg_mode, s2_diags) =
                            run_stage2_lpt(pf_env.as_ref(), has_warm_perfile, None)?;
                        target_diagnostics.extend(s2_diags);
                        for obj in &swift_objs {
                            target_diagnostics.extend(read_cached_sidecar_diagnostics(obj));
                        }
                        if pf_env.is_some() {
                            mark_perfile_swift_env_seen(cache_dir, pf_global_dir, &target_env_key);
                        }
                        prof.codegen_wait_ms = cgw_ms;
                        prof.codegen_ms = cg_ms;
                        prof.slots = slots_used;
                        prof.mode = if used_fe && cg_mode == "lpt-fe" {
                            "2pass-lpt-fe"
                        } else {
                            cg_mode
                        };
                        obj_files.extend(swift_objs);
                    }
                    let _ = fs::remove_dir_all(&deps_dir);
                } else if swift_paths.len() > 1 {
                    // Multi-file WMO (2+ Swift inputs): emit per-file `.o` objects via
                    // `-whole-module-optimization -num-threads <N> -output-file-map` so
                    // `swift-driver` emits one `-o` per input (required when `-index-store-path`
                    // is set) and parallelizes LLVM codegen across `CoreBudget` threads.
                    let objs_dir = out_dir.join("objs");
                    fs::create_dir_all(&objs_dir)?;
                    let mut swift_objs = Vec::with_capacity(swift_paths.len());
                    let mut ofm = serde_json::Map::new();
                    for (idx, sp) in swift_paths.iter().enumerate() {
                        let stem = sp.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
                        let obj_p = objs_dir.join(format!("{idx:04}_{stem}.o"));
                        let mut entry = serde_json::Map::new();
                        entry.insert(
                            "object".into(),
                            serde_json::Value::String(obj_p.display().to_string()),
                        );
                        if tuning.swift_lto.is_enabled() {
                            entry.insert(
                                "llvm-bc".into(),
                                serde_json::Value::String(obj_p.display().to_string()),
                            );
                        }
                        ofm.insert(sp.display().to_string(), serde_json::Value::Object(entry));
                        swift_objs.push(obj_p);
                    }
                    let ofm_path = out_dir.join("ofm.json");
                    fs::write(
                        &ofm_path,
                        serde_json::to_string(&serde_json::Value::Object(ofm))?,
                    )?;
                    let n = swift_paths.len();
                    let p_cores = perf_core_jobs();
                    let (min_slots, max_slots) = if n >= 60 {
                        ((p_cores / 2).clamp(4, 12), p_cores.min(n))
                    } else if n >= 16 {
                        (2usize.min(p_cores), (p_cores / 2).clamp(4, 12).min(n))
                    } else {
                        (1, 4usize.min(p_cores).min(n))
                    };
                    let tw = Instant::now();
                    let permit = if !is_spm_leaf {
                        budget.acquire_tier_up_to(0, min_slots, max_slots)
                    } else if n >= 60 {
                        budget.acquire_medium_up_to(min_slots, max_slots)
                    } else {
                        budget.acquire_tier_up_to(2, min_slots, max_slots)
                    };
                    prof.codegen_wait_ms = tw.elapsed().as_millis() as u64;
                    prof.slots = permit.slots;
                    prof.mode = "mt-wmo";
                    let mut args = vec![
                        "-c".to_string(),
                        "-whole-module-optimization".to_string(),
                        "-num-threads".to_string(),
                        permit.slots.max(1).to_string(),
                        "-emit-module".to_string(),
                        "-emit-module-path".to_string(),
                        mod_dst.display().to_string(),
                        "-emit-objc-header".to_string(),
                        "-emit-objc-header-path".to_string(),
                        objc_hdr_dst.display().to_string(),
                        "-output-file-map".to_string(),
                        ofm_path.display().to_string(),
                    ];
                    if is_debug {
                        args.push("-Xfrontend".into());
                        args.push("-dwarf-version=5".into());
                    }
                    args.extend(common_args);
                    for sp in &swift_paths {
                        args.push(sp.display().to_string());
                    }
                    let mut final_args = if let Some(ref prep) = prepared_explicit {
                        apply_explicit_modules_to_driver_args(
                            &args,
                            &prep.driver_args(),
                            prep.bridging_pch_path.as_deref(),
                        )
                    } else {
                        args
                    };
                    if let Some(isp) = ctx.index_store_path
                        && !final_args.iter().any(|a| a == "-index-store-path")
                    {
                        final_args.push("-index-store-path".into());
                        final_args.push(isp.display().to_string());
                    }
                    let tcg = Instant::now();
                    let res = run_direct_tool_ctx_capture(
                        &tc.swiftc_bin,
                        &final_args,
                        Some(source_root),
                        ctx,
                        &format!("swiftc -wmo (spm {})", spec.module_name),
                    );
                    drop(permit);
                    prof.codegen_ms = tcg.elapsed().as_millis() as u64;
                    let wmo_out = res?;
                    let wmo_diags = parse_spm_warns(&wmo_out);
                    counters.record_diagnostics(&wmo_diags);
                    target_diagnostics.extend(wmo_diags);
                    let swift_objc_mm = write_swift_spm_objc_modulemap(
                        &spec.module_name,
                        &objc_dir,
                        &objc_hdr_dst,
                    )?;
                    if swift_objc_mm.is_some() {
                        swift_objc_modulemap_rel = Some("objc/module.modulemap".to_string());
                    }
                    has_swiftmodule = true;
                    let mut sh = Sha256::new();
                    hash_swiftmodule_dir(&mut sh, &spec.module_name, &mod_stage);
                    let sm_dig: [u8; 32] = sh.finalize().into();
                    swiftmodule_digest = Some(sm_dig);
                    if let Some(f) = publish_opt.take() {
                        f(SpmInterfaceInfo {
                            module_name: spec.module_name.clone(),
                            swiftmodule_dir: Some(mod_stage),
                            swiftmodule_digest: Some(sm_dig),
                            abi_pruned: false,
                            recompiled_this_build: true,
                            public_headers_dir: spec.public_headers_dir.clone(),
                            modulemap_path: swift_objc_mm,
                            macro_plugins: target_macros.clone(),
                            xcframeworks: target_xcframeworks.clone(),
                            linker_frameworks: linker_frameworks.clone(),
                            linker_libraries: linker_libraries.clone(),
                            has_cxx,
                        });
                    }
                    obj_files.extend(swift_objs);
                } else {
                    // Single-file SwiftPM targets: fast single-shot `-c -emit-module -wmo -o`.
                    debug_assert!(swift_paths.len() <= 1);
                    prof.mode = "small-wmo";
                    prof.slots = 1;
                    let swift_obj = out_dir.join(format!("{}.swift.o", spec.module_name));
                    let mut args = vec![
                        "-c".to_string(),
                        "-whole-module-optimization".to_string(),
                        "-emit-module".to_string(),
                        "-emit-module-path".to_string(),
                        mod_dst.display().to_string(),
                        "-emit-objc-header".to_string(),
                        "-emit-objc-header-path".to_string(),
                        objc_hdr_dst.display().to_string(),
                        "-o".to_string(),
                        swift_obj.display().to_string(),
                    ];
                    if is_debug {
                        args.push("-Xfrontend".into());
                        args.push("-dwarf-version=5".into());
                    }
                    args.extend(common_args);
                    for sp in &swift_paths {
                        args.push(sp.display().to_string());
                    }
                    let mut final_args = if let Some(ref prep) = prepared_explicit {
                        apply_explicit_modules_to_driver_args(
                            &args,
                            &prep.driver_args(),
                            prep.bridging_pch_path.as_deref(),
                        )
                    } else {
                        args
                    };
                    if let Some(isp) = ctx.index_store_path
                        && !final_args.iter().any(|a| a == "-index-store-path")
                    {
                        final_args.push("-index-store-path".into());
                        final_args.push(isp.display().to_string());
                    }
                    let small_out = {
                        let tw = Instant::now();
                        let _permit = budget.acquire_high(1);
                        prof.codegen_wait_ms = tw.elapsed().as_millis() as u64;
                        let tcg = Instant::now();
                        let out = run_direct_tool_ctx_capture(
                            &tc.swiftc_bin,
                            &final_args,
                            Some(source_root),
                            ctx,
                            &format!("swiftc (spm {})", spec.module_name),
                        )?;
                        prof.codegen_ms = tcg.elapsed().as_millis() as u64;
                        out
                    };
                    let small_diags = parse_spm_warns(&small_out);
                    counters.record_diagnostics(&small_diags);
                    target_diagnostics.extend(small_diags);
                    let swift_objc_mm = write_swift_spm_objc_modulemap(
                        &spec.module_name,
                        &objc_dir,
                        &objc_hdr_dst,
                    )?;
                    if swift_objc_mm.is_some() {
                        swift_objc_modulemap_rel = Some("objc/module.modulemap".to_string());
                    }
                    has_swiftmodule = true;
                    let mut sh = Sha256::new();
                    hash_swiftmodule_dir(&mut sh, &spec.module_name, &mod_stage);
                    let sm_dig: [u8; 32] = sh.finalize().into();
                    swiftmodule_digest = Some(sm_dig);
                    if let Some(f) = publish_opt.take() {
                        f(SpmInterfaceInfo {
                            module_name: spec.module_name.clone(),
                            swiftmodule_dir: Some(mod_stage),
                            swiftmodule_digest: Some(sm_dig),
                            abi_pruned: false,
                            recompiled_this_build: true,
                            public_headers_dir: spec.public_headers_dir.clone(),
                            modulemap_path: swift_objc_mm,
                            macro_plugins: target_macros.clone(),
                            xcframeworks: target_xcframeworks.clone(),
                            linker_frameworks: linker_frameworks.clone(),
                            linker_libraries: linker_libraries.clone(),
                            has_cxx,
                        });
                    }
                    obj_files.push(swift_obj);
                }
            } else if let Some(f) = publish_opt.take() {
                f(SpmInterfaceInfo {
                    module_name: spec.module_name.clone(),
                    swiftmodule_dir: None,
                    swiftmodule_digest: None,
                    abi_pruned: false,
                    recompiled_this_build: true,
                    public_headers_dir: spec.public_headers_dir.clone(),
                    modulemap_path: modulemap_abs.or_else(|| spec.system_modulemap_path.clone()),
                    macro_plugins: target_macros.clone(),
                    xcframeworks: target_xcframeworks.clone(),
                    linker_frameworks: linker_frameworks.clone(),
                    linker_libraries: linker_libraries.clone(),
                    has_cxx,
                });
            }

            let t_ar = Instant::now();
            let archive_path = out_dir.join(format!("lib{}.a", spec.module_name));
            has_archive = if !obj_files.is_empty() {
                let mut ar_args = vec!["rcs".to_string(), archive_path.display().to_string()];
                for o in &obj_files {
                    ar_args.push(o.display().to_string());
                }
                run_direct_tool_ctx(&tc.ar_bin, &ar_args, None, ctx, "ar rcs (spm)")?;
                let _ = fs::remove_file(out_dir.join(format!("{}.swift.o", spec.module_name)));
                let _ = fs::remove_dir_all(out_dir.join("objs"));
                let _ = fs::remove_file(out_dir.join("ofm.json"));
                let _ = fs::remove_file(out_dir.join("fe_wmo.rsp"));
                let _ = fs::remove_file(out_dir.join("resource_bundle_accessor.swift"));
                let _ = fs::remove_file(out_dir.join("resource_bundle_accessor.h"));
                let _ = fs::remove_file(out_dir.join("resource_bundle_accessor.m"));
                true
            } else {
                false
            };
            prof.ar_ms = t_ar.elapsed().as_millis() as u64;
            Ok(())
        })();

        if let Some(rh) = res_handle {
            let (rr, rms) = rh
                .join()
                .unwrap_or_else(|_| (Err(anyhow::anyhow!("SPM resource thread panicked")), 0));
            prof.res_ms = rms;
            let (rbn, _) = rr?;
            resource_bundle_name = rbn;
        }
        c_swift_ar_res
    });
    res_and_build?;

    let t_cas = Instant::now();
    let archive_digest = if has_archive {
        let ap = out_dir.join(format!("lib{}.a", spec.module_name));
        hash_file_len_prefixed(&ap).ok()
    } else {
        None
    };

    let persisted_modulemap_rel = if has_swift_sources {
        swift_objc_modulemap_rel
    } else {
        modulemap_rel
    };
    dedup_compiler_diagnostics(&mut target_diagnostics);
    let meta = CachedSpmTargetMeta {
        key: spm_key,
        module_name: spec.module_name.clone(),
        has_archive,
        has_swiftmodule,
        modulemap_rel: persisted_modulemap_rel,
        synthesized_modulemap,
        resource_bundle_name,
        has_cxx,
        has_objc,
        archive_digest,
        swiftmodule_digest,
        abi_pruned: swiftmodule_abi_pruned,
        diagnostics: target_diagnostics,
    };
    fs::write(&local_meta_path, serde_json::to_string(&meta)?)?;
    // Never commit synthesized `module.modulemap` (which embeds machine-local absolute `umbrella`
    // paths) to local/global CAS; `spm_artifact_from_dir` regenerates it locally from
    // `spec.public_headers_dir` on every cache hit.
    let cas_excludes: &[&str] = if synthesized_modulemap {
        &["module.modulemap"]
    } else {
        &[]
    };
    let produced = PublishMeta::measured(t_target_miss.elapsed().as_millis() as u64, 1);
    let _ = atomic_commit_dir_to_cas_excluding(&out_dir, &cas_entry, cas_excludes, produced);
    if let Some(ref g_entry) = global_cas_entry {
        let _ = atomic_commit_dir_to_cas_excluding(&out_dir, g_entry, cas_excludes, produced);
    }
    prof.cas_ms = t_cas.elapsed().as_millis() as u64;

    let hot_entry = build_local_spm_hot_entry(meta.resource_bundle_name.is_some());
    let mut art = spm_artifact_from_dir(
        &out_dir,
        cache_dir,
        &meta,
        spec,
        SpmArtifactExtras {
            macro_plugins: target_macros,
            xcframeworks: target_xcframeworks,
            linker_frameworks,
            linker_libraries,
            hot_entry,
        },
    )?;
    art.recompiled_this_build = true;
    counters.record_target_completed(Some(&spec.name));
    Ok(art)
}
