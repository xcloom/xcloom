//! Per-file Swift and Clang compiler option synthesis for `textDocument/sourceKitOptions`,
//! preferring real recorded Direct Engine flags from `hot-index.json` when available.

use super::BspTargetRecord;
use crate::direct_macos::{
    append_xcode_swift_concurrency_flags, normalize_xcode_swift_language_mode,
    target_uses_cxx_interop, DirectHotTargetEntry,
};
use crate::pbxproj_build::{split_shell_words, SourceLanguage};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn is_swift_document(doc_path: &Path, requested_language: Option<&str>) -> bool {
    if let Some(lang) = requested_language {
        return lang.eq_ignore_ascii_case("swift");
    }
    doc_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
}

fn rewrite_wt_relative_token(tok: &str, source_root: &Path) -> String {
    if tok == "../.wt" {
        return source_root.display().to_string();
    }
    if let Some(rel) = tok.strip_prefix("../.wt/") {
        return source_root.join(rel).display().to_string();
    }
    if tok == "-I../.wt" {
        return format!("-I{}", source_root.display());
    }
    if let Some(rel) = tok.strip_prefix("-I../.wt/") {
        return format!("-I{}", source_root.join(rel).display());
    }
    if let Some(rel) = tok.strip_prefix("-F../.wt/") {
        return format!("-F{}", source_root.join(rel).display());
    }
    if let Some(rel) = tok.strip_prefix("-fmodule-map-file=../.wt/") {
        return format!("-fmodule-map-file={}", source_root.join(rel).display());
    }
    tok.to_string()
}

pub(super) fn build_sourcekit_options(
    target: &BspTargetRecord,
    doc_path: &Path,
    requested_language: Option<&str>,
    sdk_path: Option<&Path>,
    index_store_path: &Path,
    hot_source_root: &Path,
) -> Vec<String> {
    let triple = target
        .hot_entry
        .as_ref()
        .map(|e| e.triple.trim())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| target.platform.target_triple(&target.min_os));
    if is_swift_document(doc_path, requested_language) {
        if let Some(ref entry) = target.hot_entry {
            build_swift_sourcekit_options_from_hot_entry(
                target,
                entry,
                doc_path,
                &triple,
                sdk_path,
                index_store_path,
                hot_source_root,
            )
        } else {
            build_swift_sourcekit_options(target, doc_path, &triple, sdk_path, index_store_path)
        }
    } else {
        build_clang_sourcekit_options(
            target,
            doc_path,
            &triple,
            sdk_path,
            index_store_path,
            hot_source_root,
        )
    }
}

fn build_swift_sourcekit_options_from_hot_entry(
    target: &BspTargetRecord,
    entry: &DirectHotTargetEntry,
    doc_path: &Path,
    triple: &str,
    sdk_path: Option<&Path>,
    index_store_path: &Path,
    hot_source_root: &Path,
) -> Vec<String> {
    let mut opts: Vec<String> = Vec::new();
    let mut has_sdk = false;
    let mut has_target = false;
    let mut has_module_name = false;
    let mut has_bridging_header = false;
    let mut seen_inc: BTreeSet<String> = BTreeSet::new();
    let mut seen_xcc_inc: BTreeSet<String> = BTreeSet::new();
    let mut seen_fw: BTreeSet<String> = BTreeSet::new();
    let mut seen_mm: BTreeSet<String> = BTreeSet::new();

    // 1. Copy recorded `base_flags` from Direct Engine (preserving macro plugins, xcframework
    //    flags, language mode, concurrency flags, C++ interop, custom -Xcc/-D flags, and
    //    user-supplied `-vfsoverlay` overlays) while stripping XCLoom-managed `-vfsoverlay` /
    //    `-ivfsoverlay` overlays and codegen/output driver flags unsuitable for SourceKit-LSP.
    let cleaned_base_flags = crate::direct_macos::strip_xcloom_vfsoverlay_argv(&entry.base_flags);
    let mut i = 0usize;
    while i < cleaned_base_flags.len() {
        let tok = &cleaned_base_flags[i];
        match tok.as_str() {
            "-whole-module-optimization"
            | "-wmo"
            | "-c"
            | "-emit-object"
            | "-emit-module"
            | "-emit-dependencies"
            | "-incremental" => {
                i += 1;
                continue;
            }
            "-o"
            | "-emit-module-path"
            | "-emit-objc-header-path"
            | "-index-store-path"
            | "-output-file-map"
            | "-file-compilation-dir"
            | "-module-cache-path" => {
                i += 2;
                continue;
            }
            "-sdk" => {
                has_sdk = true;
                if let Some(v) = cleaned_base_flags.get(i + 1) {
                    opts.push("-sdk".into());
                    opts.push(v.clone());
                    i += 2;
                    continue;
                }
            }
            "-target" => {
                has_target = true;
                if let Some(v) = cleaned_base_flags.get(i + 1) {
                    opts.push("-target".into());
                    opts.push(v.clone());
                    i += 2;
                    continue;
                }
            }
            "-module-name" => {
                has_module_name = true;
                if let Some(v) = cleaned_base_flags.get(i + 1) {
                    opts.push("-module-name".into());
                    opts.push(v.clone());
                    i += 2;
                    continue;
                }
            }
            "-I" => {
                if let Some(v) = cleaned_base_flags.get(i + 1) {
                    let rw = rewrite_wt_relative_token(v, hot_source_root);
                    if seen_inc.insert(rw.clone()) {
                        opts.push("-I".into());
                        opts.push(rw);
                    }
                    i += 2;
                    continue;
                }
            }
            "-F" => {
                if let Some(v) = cleaned_base_flags.get(i + 1) {
                    let rw = rewrite_wt_relative_token(v, hot_source_root);
                    if seen_fw.insert(rw.clone()) {
                        opts.push("-F".into());
                        opts.push(rw);
                    }
                    i += 2;
                    continue;
                }
            }
            "-Xcc" => {
                if let Some(v) = cleaned_base_flags.get(i + 1) {
                    let rw = rewrite_wt_relative_token(v, hot_source_root);
                    if let Some(mm) = rw.strip_prefix("-fmodule-map-file=") {
                        if seen_mm.insert(mm.to_string()) {
                            opts.push("-Xcc".into());
                            opts.push(rw);
                        }
                    } else if let Some(inc) = rw.strip_prefix("-I") {
                        if seen_xcc_inc.insert(inc.to_string()) {
                            opts.push("-Xcc".into());
                            opts.push(rw);
                        }
                    } else {
                        opts.push("-Xcc".into());
                        opts.push(rw);
                    }
                    i += 2;
                    continue;
                }
            }
            "-import-objc-header" => {
                has_bridging_header = true;
                if let Some(v) = cleaned_base_flags.get(i + 1) {
                    let rw = rewrite_wt_relative_token(v, hot_source_root);
                    opts.push("-import-objc-header".into());
                    opts.push(rw);
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        opts.push(rewrite_wt_relative_token(tok, hot_source_root));
        i += 1;
    }

    // Ensure core identity flags are always present even if a recorded entry omitted them.
    let mut prefix: Vec<String> = Vec::new();
    if !has_sdk && let Some(sdk) = sdk_path {
        prefix.push("-sdk".into());
        prefix.push(sdk.display().to_string());
    }
    if !has_target {
        prefix.push("-target".into());
        prefix.push(triple.to_string());
    }
    if !has_module_name {
        prefix.push("-module-name".into());
        prefix.push(target.module_name.clone());
    }
    if !prefix.is_empty() {
        prefix.extend(opts);
        opts = prefix;
    }

    // 2. Append recorded `header_and_bridge_args` & `dep_search_args` with `../.wt` rewritten to
    //    absolute paths under `hot_source_root` (stripping any `-vfsoverlay` / `-ivfsoverlay`
    //    defensively so `sourcekit-lsp` never sees shadow overlay paths).
    let cleaned_header_args =
        crate::direct_macos::strip_xcloom_vfsoverlay_argv(&entry.header_and_bridge_args);
    let cleaned_dep_args =
        crate::direct_macos::strip_xcloom_vfsoverlay_argv(&entry.dep_search_args);
    for slice in [&cleaned_header_args, &cleaned_dep_args] {
        let mut j = 0usize;
        while j < slice.len() {
            let tok = &slice[j];
            match tok.as_str() {
                "-import-objc-header" => {
                    if let Some(v) = slice.get(j + 1) {
                        let rw = rewrite_wt_relative_token(v, hot_source_root);
                        if !has_bridging_header && Path::new(&rw).is_file() {
                            has_bridging_header = true;
                            opts.push("-import-objc-header".into());
                            opts.push(rw);
                        }
                        j += 2;
                        continue;
                    }
                }
                "-I" => {
                    if let Some(v) = slice.get(j + 1) {
                        let rw = rewrite_wt_relative_token(v, hot_source_root);
                        if seen_inc.insert(rw.clone()) {
                            opts.push("-I".into());
                            opts.push(rw);
                        }
                        j += 2;
                        continue;
                    }
                }
                "-F" => {
                    if let Some(v) = slice.get(j + 1) {
                        let rw = rewrite_wt_relative_token(v, hot_source_root);
                        if seen_fw.insert(rw.clone()) {
                            opts.push("-F".into());
                            opts.push(rw);
                        }
                        j += 2;
                        continue;
                    }
                }
                "-Xcc" => {
                    if let Some(v) = slice.get(j + 1) {
                        let rw = rewrite_wt_relative_token(v, hot_source_root);
                        if let Some(mm) = rw.strip_prefix("-fmodule-map-file=") {
                            if Path::new(mm).is_file() && seen_mm.insert(mm.to_string()) {
                                opts.push("-Xcc".into());
                                opts.push(rw);
                            }
                        } else if let Some(inc) = rw.strip_prefix("-I") {
                            if seen_xcc_inc.insert(inc.to_string()) {
                                opts.push("-Xcc".into());
                                opts.push(rw);
                            }
                        } else {
                            opts.push("-Xcc".into());
                            opts.push(rw);
                        }
                        j += 2;
                        continue;
                    }
                }
                _ => {
                    opts.push(rewrite_wt_relative_token(tok, hot_source_root));
                }
            }
            j += 1;
        }
    }

    // 3. Fill in any bridging header, header search dirs, dependency `.swiftmodule` dirs (including
    //    remote SPM `.swiftmodule` dirs), and C/ObjC modulemaps from structured `hot-index.json`
    //    fields that were not already in `header_and_bridge_args` / `dep_search_args`.
    if !has_bridging_header
        && let Some(bh) = entry
            .bridging_header
            .as_ref()
            .or(target.bridging_header.as_ref())
        && bh.is_file()
    {
        opts.push("-import-objc-header".into());
        opts.push(bh.display().to_string());
    }

    for hd in entry.header_dirs.iter().chain(&target.header_search_dirs) {
        let s = hd.display().to_string();
        if seen_inc.insert(s.clone()) {
            opts.push("-I".into());
            opts.push(s.clone());
        }
        if seen_xcc_inc.insert(s.clone()) {
            opts.push("-Xcc".into());
            opts.push(format!("-I{s}"));
        }
    }
    for sm in entry
        .dep_swiftmodule_dirs
        .iter()
        .chain(&target.dep_module_search_dirs)
    {
        let s = sm.display().to_string();
        if seen_inc.insert(s.clone()) {
            opts.push("-I".into());
            opts.push(s);
        }
    }
    for mm in &entry.dep_modulemaps {
        if mm.is_file() {
            let mm_str = mm.display().to_string();
            if seen_mm.insert(mm_str.clone()) {
                opts.push("-Xcc".into());
                opts.push(format!("-fmodule-map-file={mm_str}"));
            }
            if let Some(parent) = mm.parent() {
                let ps = parent.display().to_string();
                if seen_inc.insert(ps.clone()) {
                    opts.push("-I".into());
                    opts.push(ps.clone());
                }
                if seen_xcc_inc.insert(ps.clone()) {
                    opts.push("-Xcc".into());
                    opts.push(format!("-I{ps}"));
                }
            }
        }
    }
    for fw in &target.framework_search_dirs {
        let s = fw.display().to_string();
        if seen_fw.insert(s.clone()) {
            opts.push("-F".into());
            opts.push(s);
        }
    }

    opts.push("-index-store-path".into());
    opts.push(index_store_path.display().to_string());

    // 4. Include all target Swift sources, recorded hot-index Swift files, generated Swift sources
    //    (e.g., `Strings.swift`, `GeneratedAssetSymbols.swift`), and the requested document.
    let mut seen_src: BTreeSet<PathBuf> = BTreeSet::new();
    for src in &target.sources {
        if src.language == SourceLanguage::Swift {
            let abs = fs::canonicalize(&src.path).unwrap_or_else(|_| src.path.clone());
            if seen_src.insert(abs.clone()) {
                opts.push(abs.display().to_string());
            }
        }
    }
    for rel in &entry.swift_files_rel {
        let joined = hot_source_root.join(rel);
        if joined.is_file() {
            let abs = fs::canonicalize(&joined).unwrap_or(joined);
            if seen_src.insert(abs.clone()) {
                opts.push(abs.display().to_string());
            }
        }
    }
    for gp in &entry.extra_generated_swift {
        if gp.is_file() {
            let abs = fs::canonicalize(gp).unwrap_or_else(|_| gp.clone());
            if seen_src.insert(abs.clone()) {
                opts.push(abs.display().to_string());
            }
        }
    }
    if seen_src.insert(doc_path.to_path_buf()) {
        opts.push(doc_path.display().to_string());
    }
    opts
}

fn build_swift_sourcekit_options(
    target: &BspTargetRecord,
    doc_path: &Path,
    triple: &str,
    sdk_path: Option<&Path>,
    index_store_path: &Path,
) -> Vec<String> {
    let mut opts: Vec<String> = Vec::new();
    if let Some(sdk) = sdk_path {
        opts.push("-sdk".into());
        opts.push(sdk.display().to_string());
    }
    opts.push("-target".into());
    opts.push(triple.to_string());
    opts.push("-module-name".into());
    opts.push(target.module_name.clone());

    if let Some(sv) = target
        .build_settings
        .get("SWIFT_VERSION")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        opts.push("-swift-version".into());
        opts.push(normalize_xcode_swift_language_mode(sv));
    }

    append_xcode_swift_concurrency_flags(&target.build_settings, &mut opts);

    let other_sf_overrides_cxx =
        target
            .build_settings
            .get("OTHER_SWIFT_FLAGS")
            .is_some_and(|raw| {
                split_shell_words(raw)
                    .iter()
                    .any(|t| t.starts_with("-cxx-interoperability-mode"))
            });
    if target_uses_cxx_interop(&target.build_settings) && !other_sf_overrides_cxx {
        opts.push("-cxx-interoperability-mode=default".into());
    }

    let has_main_swift = target.sources.iter().any(|s| {
        s.language == SourceLanguage::Swift
            && s.path.file_name().and_then(|n| n.to_str()) == Some("main.swift")
    });
    if target.is_test || !target.is_app || !has_main_swift {
        opts.push("-parse-as-library".into());
    }
    if target.is_appex
        || target
            .build_settings
            .get("APPLICATION_EXTENSION_API_ONLY")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("YES"))
    {
        opts.push("-application-extension".into());
    }
    opts.push("-enable-testing".into());

    if let Some(conds) = target
        .build_settings
        .get("SWIFT_ACTIVE_COMPILATION_CONDITIONS")
    {
        for tok in split_shell_words(conds) {
            if !tok.is_empty() && tok != "$(inherited)" {
                if tok.starts_with("-D") {
                    opts.push(tok);
                } else {
                    opts.push(format!("-D{tok}"));
                }
            }
        }
    }

    if let Some(other_sf) = target.build_settings.get("OTHER_SWIFT_FLAGS") {
        for tok in split_shell_words(other_sf) {
            if !tok.is_empty()
                && tok != "$(inherited)"
                && tok != "-whole-module-optimization"
                && tok != "-wmo"
            {
                opts.push(tok);
            }
        }
    }

    if let Some(ref bh) = target.bridging_header
        && bh.is_file()
    {
        opts.push("-import-objc-header".into());
        opts.push(bh.display().to_string());
    }

    let mut seen_inc: BTreeSet<PathBuf> = BTreeSet::new();
    for hd in &target.header_search_dirs {
        if seen_inc.insert(hd.clone()) {
            opts.push("-I".into());
            opts.push(hd.display().to_string());
            opts.push("-Xcc".into());
            opts.push(format!("-I{}", hd.display()));
        }
    }
    for sm in &target.dep_module_search_dirs {
        if seen_inc.insert(sm.clone()) {
            opts.push("-I".into());
            opts.push(sm.display().to_string());
        }
    }
    let mut seen_fw: BTreeSet<PathBuf> = BTreeSet::new();
    for fw in &target.framework_search_dirs {
        if seen_fw.insert(fw.clone()) {
            opts.push("-F".into());
            opts.push(fw.display().to_string());
        }
    }

    if let Some(defs) = target.build_settings.get("GCC_PREPROCESSOR_DEFINITIONS") {
        for tok in split_shell_words(defs) {
            if !tok.is_empty() && tok != "$(inherited)" {
                opts.push("-Xcc".into());
                if tok.starts_with("-D") {
                    opts.push(tok);
                } else {
                    opts.push(format!("-D{tok}"));
                }
            }
        }
    }

    if target.is_spm && !opts.iter().any(|f| f == "-DSWIFT_PACKAGE") {
        opts.push("-DSWIFT_PACKAGE".into());
    }

    opts.push("-index-store-path".into());
    opts.push(index_store_path.display().to_string());

    let mut seen_src: BTreeSet<PathBuf> = BTreeSet::new();
    for src in &target.sources {
        if src.language == SourceLanguage::Swift {
            let abs = fs::canonicalize(&src.path).unwrap_or_else(|_| src.path.clone());
            if seen_src.insert(abs.clone()) {
                opts.push(abs.display().to_string());
            }
        }
    }
    for gp in &target.generated_sources {
        if gp.is_file() {
            let abs = fs::canonicalize(gp).unwrap_or_else(|_| gp.clone());
            if seen_src.insert(abs.clone()) {
                opts.push(abs.display().to_string());
            }
        }
    }
    if seen_src.insert(doc_path.to_path_buf()) {
        opts.push(doc_path.display().to_string());
    }
    opts
}

fn build_clang_sourcekit_options(
    target: &BspTargetRecord,
    doc_path: &Path,
    triple: &str,
    sdk_path: Option<&Path>,
    index_store_path: &Path,
    hot_source_root: &Path,
) -> Vec<String> {
    let ext = doc_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_cpp = matches!(ext.as_str(), "cpp" | "cc" | "cxx" | "mm" | "hpp");
    let is_objc = matches!(ext.as_str(), "m" | "mm");

    let mut opts: Vec<String> = vec!["-target".into(), triple.to_string()];
    if let Some(sdk) = sdk_path {
        opts.push("-isysroot".into());
        opts.push(sdk.display().to_string());
    }
    if is_objc
        && !target
            .build_settings
            .get("CLANG_ENABLE_OBJC_ARC")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("NO"))
    {
        opts.push("-fobjc-arc".into());
    }
    if is_objc || (is_cpp && target_uses_cxx_interop(&target.build_settings)) {
        opts.push("-fmodules".into());
        if is_cpp && target_uses_cxx_interop(&target.build_settings) {
            opts.push("-fcxx-modules".into());
        }
    }

    let extra_key = if is_cpp && target.build_settings.contains_key("OTHER_CPLUSPLUSFLAGS") {
        "OTHER_CPLUSPLUSFLAGS"
    } else {
        "OTHER_CFLAGS"
    };
    if let Some(raw) = target.build_settings.get(extra_key) {
        for tok in split_shell_words(raw) {
            if !tok.is_empty() && tok != "$(inherited)" {
                opts.push(tok);
            }
        }
    }
    if let Some(defs) = target.build_settings.get("GCC_PREPROCESSOR_DEFINITIONS") {
        for tok in split_shell_words(defs) {
            if !tok.is_empty() && tok != "$(inherited)" {
                if tok.starts_with("-D") {
                    opts.push(tok);
                } else {
                    opts.push(format!("-D{tok}"));
                }
            }
        }
    }

    let mut seen_inc: BTreeSet<String> = BTreeSet::new();
    let mut seen_mm: BTreeSet<String> = BTreeSet::new();
    for hd in &target.header_search_dirs {
        let s = hd.display().to_string();
        if seen_inc.insert(s.clone()) {
            opts.push("-I".into());
            opts.push(s);
        }
    }
    if let Some(ref he) = target.hot_entry {
        for hd in &he.header_dirs {
            let s = hd.display().to_string();
            if seen_inc.insert(s.clone()) {
                opts.push("-I".into());
                opts.push(s);
            }
        }
        for mm in &he.dep_modulemaps {
            if mm.is_file() {
                let ms = mm.display().to_string();
                if seen_mm.insert(ms.clone()) {
                    opts.push(format!("-fmodule-map-file={ms}"));
                }
                if let Some(parent) = mm.parent() {
                    let ps = parent.display().to_string();
                    if seen_inc.insert(ps.clone()) {
                        opts.push("-I".into());
                        opts.push(ps);
                    }
                }
            }
        }
        // Extract `-Xcc <flag>` items from recorded Swift `base_flags` / `dep_search_args`,
        // stripping any `-vfsoverlay` / `-Xcc -ivfsoverlay` flags via the canonical helper first.
        let cleaned_base = crate::direct_macos::strip_xcloom_vfsoverlay_argv(&he.base_flags);
        let cleaned_dep = crate::direct_macos::strip_xcloom_vfsoverlay_argv(&he.dep_search_args);
        for slice in [&cleaned_base, &cleaned_dep] {
            let mut i = 0usize;
            while i + 1 < slice.len() {
                if slice[i] == "-Xcc" {
                    let rw = rewrite_wt_relative_token(&slice[i + 1], hot_source_root);
                    if let Some(mm) = rw.strip_prefix("-fmodule-map-file=") {
                        if Path::new(mm).is_file() && seen_mm.insert(mm.to_string()) {
                            opts.push(rw);
                        }
                    } else if let Some(inc) = rw.strip_prefix("-I") {
                        if seen_inc.insert(inc.to_string()) {
                            opts.push("-I".into());
                            opts.push(inc.to_string());
                        }
                    } else if !opts.contains(&rw) {
                        opts.push(rw);
                    }
                    i += 2;
                    continue;
                }
                i += 1;
            }
        }
    }
    for fw in &target.framework_search_dirs {
        opts.push("-F".into());
        opts.push(fw.display().to_string());
    }
    opts.push("-index-store-path".into());
    opts.push(index_store_path.display().to_string());
    opts.push(doc_path.display().to_string());
    opts
}
