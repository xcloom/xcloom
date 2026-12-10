//! Pure zero-I/O Clang compile planner (`.c`/`.cpp`/`.m`/`.mm`/`.S`, including Layer A
//! `Clang.xcspec` codegen flags), cache key digest, single-file argv builder, and unified
//! `ActionKeyBreakdown` producer.

use super::{
    normalize_breakdown_argv, ActionCacheOutcome, ActionKeyBreakdown, ActionKind,
    FileExistenceFact, NormalizationRoots,
};
use crate::direct_macos::clang_compile::normalize_clang_std_setting;
use crate::direct_macos::toolchain::{
    clang_unhashed_debug_prefix_flags, resolve_clang_opt_flag, resolve_llvm_lto_mode,
};
use crate::pbxproj_build::SourceLanguage;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn flag_state_disabled(flag_lists: &[&[String]], enable_flag: &str, disable_flag: &str) -> bool {
    let mut disabled = false;
    for list in flag_lists {
        for tok in *list {
            if tok == disable_flag {
                disabled = true;
            } else if tok == enable_flag {
                disabled = false;
            }
        }
    }
    disabled
}

fn bool_setting(settings: &BTreeMap<String, String>, key: &str) -> Option<bool> {
    crate::pbxproj_build::setting_values::boolean_opt(settings, key)
}

/// Borrowed zero-clone inputs for pure Clang flag assembly (called directly by `objc_fw.rs`).
pub struct ClangFlagsSpec<'a> {
    pub build_settings: &'a BTreeMap<String, String>,
    pub language: &'a SourceLanguage,
    pub per_file_flags: &'a [String],
    pub triple: &'a str,
    pub is_debug: bool,
    pub is_appex: bool,
    pub emit_debug_info: bool,
    pub source_root: &'a Path,
    pub shared_module_cache: &'a Path,
    pub generated_hdr_dir: Option<&'a Path>,
    pub effective_header_dirs: &'a [PathBuf],
    pub framework_dirs: &'a [PathBuf],
    pub dep_modulemaps: &'a [FileExistenceFact],
    pub own_framework_module_name: Option<&'a str>,
    pub extra_c_defs: &'a [String],
    pub extra_cflags: &'a [String],
    pub extra_cxxflags: &'a [String],
    pub xcf_clang_flags: &'a [String],
    pub extra_pre_flags: &'a [String],
    /// Pre-evaluated Layer A `Clang.xcspec` codegen flags (evaluated at the I/O boundary).
    pub layer_a_flags: &'a [String],
    pub prefix_header: Option<&'a FileExistenceFact>,
    pub hdr_fp_with_pch: [u8; 32],
    pub hdr_fp_without_pch: [u8; 32],
}

/// Pure zero-I/O Clang flag assembly (called directly by `objc_fw.rs::build_c_source_compile_args`).
pub fn build_clang_flags_pure(
    inp: &ClangFlagsSpec<'_>,
    sdk_path: &Path,
) -> (Vec<String>, Vec<String>, [u8; 32]) {
    let settings = inp.build_settings;
    let is_cpp_family = matches!(inp.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp);
    let is_c_or_objc = matches!(inp.language, SourceLanguage::C | SourceLanguage::ObjC);
    let is_objc_family = matches!(inp.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp);

    let active_lang_flags: &[String] = if is_cpp_family {
        if !inp.extra_cxxflags.is_empty() || settings.contains_key("OTHER_CPLUSPLUSFLAGS") {
            inp.extra_cxxflags
        } else {
            inp.extra_cflags
        }
    } else {
        inp.extra_cflags
    };

    let flag_lists: [&[String]; 2] = [active_lang_flags, inp.per_file_flags];
    let objc_arc = bool_setting(settings, "CLANG_ENABLE_OBJC_ARC").unwrap_or(true)
        && !flag_state_disabled(&flag_lists, "-fobjc-arc", "-fno-objc-arc");
    let objc_weak = bool_setting(settings, "CLANG_ENABLE_OBJC_WEAK").unwrap_or(false);
    let cxx_modules_setting = bool_setting(settings, "CLANG_ENABLE_CXX_MODULES").unwrap_or(false)
        || settings
            .get("SWIFT_OBJC_INTEROP_MODE")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("objcxx"));
    let clang_modules_setting =
        match crate::pbxproj_build::setting_values::boolean(settings, "CLANG_ENABLE_MODULES") {
            Ok(Some(v)) => v,
            Ok(None) | Err(_) => true,
        };
    let modules_disabled_by_flag = flag_state_disabled(&flag_lists, "-fmodules", "-fno-modules");
    let enable_modules = clang_modules_setting
        && !modules_disabled_by_flag
        && (is_objc_family || (*inp.language == SourceLanguage::Cpp && cxx_modules_setting));

    let opt_flag = resolve_clang_opt_flag(settings, inp.is_debug);
    let mut flags = vec![
        "-target".to_string(),
        inp.triple.to_string(),
        "-isysroot".to_string(),
        sdk_path.display().to_string(),
        opt_flag,
    ];
    if *inp.language != SourceLanguage::Assembly
        && let Some(lto_flag) = resolve_llvm_lto_mode(settings).clang_flag()
    {
        flags.push(lto_flag.to_string());
    }
    flags.extend(inp.extra_pre_flags.iter().cloned());
    if inp.emit_debug_info && *inp.language != SourceLanguage::Assembly {
        flags.push("-g".into());
    }
    let app_ext_api_only = inp.is_appex
        || settings
            .get("APPLICATION_EXTENSION_API_ONLY")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("YES"));
    if app_ext_api_only {
        flags.push("-fapplication-extension".into());
    }
    if is_objc_family && objc_arc {
        flags.push("-fobjc-arc".into());
    } else if is_objc_family && objc_weak {
        flags.push("-fobjc-weak".into());
    }
    if is_objc_family {
        let strict = bool_setting(settings, "ENABLE_STRICT_OBJC_MSGSEND").unwrap_or(false);
        flags.push(format!(
            "-DOBJC_OLD_DISPATCH_PROTOTYPES={}",
            if strict { 0 } else { 1 }
        ));
    }
    if *inp.language != SourceLanguage::Assembly
        && bool_setting(settings, "GCC_NO_COMMON_BLOCKS").unwrap_or(false)
    {
        flags.push("-fno-common".into());
    }
    if enable_modules {
        flags.push("-fmodules".into());
        if is_cpp_family && cxx_modules_setting {
            flags.push("-fcxx-modules".into());
        }
        if let Some(mod_name) = inp.own_framework_module_name {
            flags.push(format!("-fmodule-name={mod_name}"));
        }
    }
    if is_c_or_objc {
        if let Some(std_c) = settings
            .get("GCC_C_LANGUAGE_STANDARD")
            .and_then(|raw| normalize_clang_std_setting(raw))
        {
            flags.push(format!("-std={std_c}"));
        }
    } else if is_cpp_family {
        match settings.get("CLANG_CXX_LANGUAGE_STANDARD") {
            Some(raw) => {
                if let Some(std_cxx) = normalize_clang_std_setting(raw) {
                    flags.push(format!("-std={std_cxx}"));
                }
            }
            None => {
                flags.push("-std=gnu++17".into());
            }
        }
        if let Some(cxx_lib) = settings
            .get("CLANG_CXX_LIBRARY")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("compiler-default"))
        {
            flags.push(format!("-stdlib={cxx_lib}"));
        }
        if bool_setting(settings, "GCC_ENABLE_CPP_EXCEPTIONS") == Some(false) {
            flags.push("-fno-exceptions".into());
        }
        if bool_setting(settings, "GCC_ENABLE_CPP_RTTI") == Some(false) {
            flags.push("-fno-rtti".into());
        }
    }
    if *inp.language != SourceLanguage::Assembly {
        flags.extend(inp.layer_a_flags.iter().cloned());
    }
    if *inp.language != SourceLanguage::Assembly
        && bool_setting(settings, "ENABLE_NS_ASSERTIONS") == Some(false)
        && !inp
            .extra_c_defs
            .iter()
            .any(|d| d.starts_with("-DNS_BLOCK_ASSERTIONS"))
    {
        flags.push("-DNS_BLOCK_ASSERTIONS=1".into());
    }
    flags.extend(inp.extra_c_defs.iter().cloned());
    flags.extend(active_lang_flags.iter().cloned());
    for hd in inp.effective_header_dirs {
        flags.push("-I".into());
        flags.push(hd.display().to_string());
    }
    flags.extend(inp.xcf_clang_flags.iter().cloned());
    for cf in inp.per_file_flags {
        flags.push(cf.clone());
    }

    let mut unhashed = clang_unhashed_debug_prefix_flags(inp.source_root, inp.generated_hdr_dir);
    if enable_modules {
        unhashed.push(format!(
            "-fmodules-cache-path={}",
            inp.shared_module_cache.display()
        ));
        let mut seen_mms: BTreeSet<&Path> = BTreeSet::new();
        for mm in inp.dep_modulemaps {
            if mm.exists && seen_mms.insert(mm.path.as_path()) {
                unhashed.push(format!("-fmodule-map-file={}", mm.path.display()));
                if let Some(parent) = mm.path.parent() {
                    unhashed.push("-I".into());
                    unhashed.push(parent.display().to_string());
                }
            }
        }
    }
    let mut seen_fws: BTreeSet<&Path> = BTreeSet::new();
    for fw_dir in inp.framework_dirs {
        if seen_fws.insert(fw_dir.as_path()) {
            unhashed.push("-F".into());
            unhashed.push(fw_dir.display().to_string());
        }
    }

    let use_pch =
        *inp.language != SourceLanguage::Assembly && inp.prefix_header.is_some_and(|p| p.exists);
    let hdr_fp = if use_pch {
        if let Some(pch) = inp.prefix_header {
            unhashed.push("-include".into());
            unhashed.push(pch.path.display().to_string());
        }
        inp.hdr_fp_with_pch
    } else {
        inp.hdr_fp_without_pch
    };

    (flags, unhashed, hdr_fp)
}

/// Pure zero-I/O input struct for computing a Clang CAS key digest using precomputed
/// [`NormalizationRoots`].
pub struct ClangCacheKeyInput<'a> {
    pub rel: &'a str,
    pub norm_roots: &'a NormalizationRoots,
    pub flags: &'a [String],
    pub tc_domain: &'a [u8; 32],
    pub hdr_fingerprint: &'a [u8; 32],
    pub source_len: u64,
    pub source_digest: &'a [u8; 32],
    pub cocoapods_state_digest: Option<[u8; 32]>,
}

/// Pure zero-I/O Clang CAS key digest matching `clang_compile.rs::compute_c_file_cache_key*`.
pub fn compute_clang_cache_key_pure(inp: &ClangCacheKeyInput<'_>) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-clang-v4\0");
    h.update(inp.tc_domain);
    h.update(inp.rel.as_bytes());
    h.update(b"\0");
    let app_ext_api_only = inp.flags.iter().any(|f| f == "-fapplication-extension");
    h.update([u8::from(app_ext_api_only)]);
    let lto_tag: u8 = if inp.flags.iter().any(|f| f == "-flto=thin") {
        1
    } else if inp.flags.iter().any(|f| f == "-flto=full" || f == "-flto") {
        2
    } else {
        0
    };
    if lto_tag != 0 {
        h.update(b"LTO\0");
        h.update([lto_tag]);
    }
    for f in inp.flags {
        let norm = inp.norm_roots.normalize_cache_key_arg(f);
        h.update(norm.as_bytes());
        h.update(b"\0");
    }
    h.update(inp.hdr_fingerprint);
    h.update(inp.source_len.to_le_bytes());
    h.update(inp.source_digest);
    if let Some(cp_digest) = inp.cocoapods_state_digest {
        h.update(b"CP\0");
        h.update(cp_digest);
    }
    hex::encode(h.finalize())
}

/// Pure zero-I/O Clang single-file argv builder (exact parity with `clang_compile.rs`).
pub fn build_clang_single_file_argv_pure(
    src: &Path,
    output_obj: &Path,
    depfile_out: Option<&Path>,
    hashed_flags: &[String],
    unhashed_flags: &[String],
    index_store_path: Option<&Path>,
    depfile_eligible: bool,
) -> Vec<String> {
    let mut args = vec![
        "-c".to_string(),
        src.display().to_string(),
        "-o".to_string(),
        output_obj.display().to_string(),
    ];
    if let Some(dep) = depfile_out {
        args.push("-MD".into());
        args.push("-MF".into());
        args.push(dep.display().to_string());
    }
    args.extend(hashed_flags.iter().cloned());
    args.extend(unhashed_flags.iter().cloned());
    if depfile_eligible
        && let Some(isp) = index_store_path
        && !args.iter().any(|a| a == "-index-store-path")
    {
        args.push("-index-store-path".into());
        args.push(isp.display().to_string());
    }
    args
}

/// Unified spec for producing a Clang [`ActionKeyBreakdown`] in `clang_compile.rs`.
pub struct ClangBreakdownSpec<'a> {
    pub target_name: &'a str,
    pub rel: &'a str,
    pub source_digest: [u8; 32],
    pub hdr_fingerprint: [u8; 32],
    pub flags: &'a [String],
    pub roots: &'a NormalizationRoots,
    pub tool_ver: String,
    pub cocoapods_state_digest: Option<[u8; 32]>,
    pub key: String,
    pub outcome: ActionCacheOutcome,
}

/// Single canonical producer for Clang [`ActionKeyBreakdown`]s.
pub fn build_clang_action_breakdown(inp: ClangBreakdownSpec<'_>) -> ActionKeyBreakdown {
    let mut source_inputs = BTreeMap::new();
    source_inputs.insert(inp.rel.to_string(), hex::encode(inp.source_digest));
    let mut upstream_abi = BTreeMap::new();
    upstream_abi.insert("headers".to_string(), hex::encode(inp.hdr_fingerprint));
    if let Some(cp) = inp.cocoapods_state_digest {
        upstream_abi.insert("cocoapods_state".to_string(), hex::encode(cp));
    }
    ActionKeyBreakdown {
        action_id: format!("clang:{}:{}", inp.target_name, inp.rel),
        target_name: inp.target_name.to_string(),
        kind: ActionKind::ClangCompile,
        tool_ver: inp.tool_ver,
        normalized_argv: normalize_breakdown_argv(inp.flags, inp.roots),
        env: BTreeMap::new(),
        source_inputs,
        upstream_abi,
        pcm_hash: None,
        digest: inp.key,
        outcome: inp.outcome,
    }
}
