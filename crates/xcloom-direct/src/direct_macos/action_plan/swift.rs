//! Single canonical `swiftc -> swift-frontend` lowering and pure Swift flag/invocation builders
//! shared across Xcode targets (`swift_compile/prepare.rs`, `swift_compile.rs`,
//! `swift_compile/two_pass.rs`), SwiftPM targets (`spm_target/mod.rs`, `spm_target/swift_wmo.rs`,
//! `spm_target/swift_two_pass.rs`), and single-file hot-patch (`hot.rs`).

use super::{
    normalize_breakdown_argv, ActionCacheOutcome, ActionKeyBreakdown, ActionKind,
    FileExistenceFact, NormalizationRoots,
};
use crate::direct_macos::swift_settings::{
    swift_cxx_library_hardening_args_for_developer_dir, swift_exclusivity_flag,
    swift_library_evolution, swift_package_name,
};
use crate::direct_macos::toolchain::{
    append_dedup_plugin_args, append_xcode_swift_concurrency_flags, frontend_sdk_canon_args,
    normalize_xcode_swift_language_mode, target_uses_cxx_interop, LlvmLtoMode,
};
use crate::pbxproj_build::split_shell_words;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Single canonical lowering from driver-style `swiftc` flags to `swift-frontend` flags:
/// unwraps `-Xfrontend <arg>` pairs and drops driver-only scheduling options.
pub(in crate::direct_macos) fn lower_swiftc_args_to_frontend_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-Xfrontend"
            && let Some(next) = args.get(i + 1)
        {
            out.push(next.clone());
            i += 2;
            continue;
        }
        if matches!(
            a,
            "-whole-module-optimization" | "-wmo" | "-incremental" | "-enable-batch-mode"
        ) {
            i += 1;
            continue;
        }
        if a == "-j" || a == "-num-threads" {
            i += 2;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

/// Canonical lowering from `swiftc` driver args into `swift-frontend` common flags:
/// unwraps `-Xfrontend`, drops driver-only flags, appends canonical SDK/PCM bucket flags,
/// and deduplicates compiler plugin paths.
pub(in crate::direct_macos) fn lower_swiftc_to_frontend_common(
    driver_args: &[String],
    sdk_target: xcloom_core::config::SdkTarget,
    sdk_version: &str,
    emit_debug_info: bool,
    session_file: Option<&Path>,
    frontend_plugin_args: &[String],
) -> Vec<String> {
    let mut fe = lower_swiftc_args_to_frontend_args(driver_args);
    fe.extend(frontend_sdk_canon_args(
        sdk_target,
        sdk_version,
        emit_debug_info,
        session_file,
    ));
    append_dedup_plugin_args(&mut fe, frontend_plugin_args);
    fe
}

/// Borrowed zero-clone inputs for building canonical Xcode Swift target base driver flags.
pub struct XcodeSwiftBaseFlagsSpec<'a> {
    pub triple: &'a str,
    pub sdk_path: &'a Path,
    pub developer_dir: Option<&'a Path>,
    pub module_name: &'a str,
    pub build_settings: &'a BTreeMap<String, String>,
    pub opt_flag: &'a str,
    pub llvm_lto: LlvmLtoMode,
    pub emit_debug_info: bool,
    pub enable_testing: bool,
    pub app_ext_api_only: bool,
    pub is_unit_test: bool,
    pub is_lib: bool,
    pub has_main_swift: bool,
    pub testing_swift_flags: &'a [String],
    /// Pre-validated and duplicate-pod-filtered `OTHER_SWIFT_FLAGS` tokens.
    pub filtered_other_swift_flags: &'a [String],
    pub extra_c_defs: &'a [String],
    pub xcf_swiftc_flags: &'a [String],
    pub host_plugin_flags: &'a [String],
    pub macro_plugin_flags: &'a [String],
}

/// Pure zero-I/O builder for Xcode Swift target base driver flags (called directly by `prepare.rs`).
pub fn build_xcode_swift_base_flags_pure(inp: &XcodeSwiftBaseFlagsSpec<'_>) -> Vec<String> {
    let mut base_flags = vec![
        "-target".to_string(),
        inp.triple.to_string(),
        "-sdk".to_string(),
        inp.sdk_path.display().to_string(),
        "-module-name".to_string(),
        inp.module_name.to_string(),
        inp.opt_flag.to_string(),
    ];
    if let Some(excl) = swift_exclusivity_flag(inp.build_settings, inp.opt_flag) {
        base_flags.push(excl);
    }
    if swift_library_evolution(inp.build_settings) {
        base_flags.push("-enable-library-evolution".into());
    }
    if let Some(lto_flag) = inp.llvm_lto.swift_flag() {
        base_flags.push(lto_flag.to_string());
    }
    if inp.emit_debug_info {
        base_flags.push("-g".into());
    }
    if inp.enable_testing {
        base_flags.push("-enable-testing".into());
    }
    if inp.app_ext_api_only {
        base_flags.push("-application-extension".into());
    }
    if inp.is_unit_test || inp.is_lib || !inp.has_main_swift {
        base_flags.push("-parse-as-library".into());
    }
    if inp.is_unit_test {
        base_flags.extend(inp.testing_swift_flags.iter().cloned());
    }
    if let Some(sv) = inp
        .build_settings
        .get("SWIFT_VERSION")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        base_flags.push("-swift-version".into());
        base_flags.push(normalize_xcode_swift_language_mode(sv));
    }
    let other_sf_overrides_pkg_name = inp
        .filtered_other_swift_flags
        .iter()
        .any(|t| t == "-package-name")
        || inp
            .build_settings
            .get("OTHER_SWIFT_FLAGS")
            .is_some_and(|raw| split_shell_words(raw).iter().any(|t| t == "-package-name"));
    if !other_sf_overrides_pkg_name && let Some(pkg_name) = swift_package_name(inp.build_settings) {
        base_flags.push("-package-name".into());
        base_flags.push(pkg_name);
    }
    append_xcode_swift_concurrency_flags(inp.build_settings, &mut base_flags);
    let other_sf_overrides_cxx_interop =
        inp.build_settings
            .get("OTHER_SWIFT_FLAGS")
            .is_some_and(|raw| {
                split_shell_words(raw)
                    .iter()
                    .any(|t| t.starts_with("-cxx-interoperability-mode"))
            });
    if target_uses_cxx_interop(inp.build_settings) && !other_sf_overrides_cxx_interop {
        base_flags.push("-cxx-interoperability-mode=default".into());
    }
    base_flags.extend(swift_cxx_library_hardening_args_for_developer_dir(
        inp.build_settings,
        inp.developer_dir,
    ));
    let enable_bare_slash_regex = inp
        .build_settings
        .get("SWIFT_ENABLE_BARE_SLASH_REGEX")
        .map(|v| {
            let t = v.trim();
            !t.eq_ignore_ascii_case("NO") && t != "0" && !t.eq_ignore_ascii_case("false")
        })
        .unwrap_or(true);
    let other_sf_overrides_bare_slash =
        inp.build_settings
            .get("OTHER_SWIFT_FLAGS")
            .is_some_and(|raw| {
                split_shell_words(raw)
                    .iter()
                    .any(|t| t == "-enable-bare-slash-regex" || t == "-disable-bare-slash-regex")
            });
    if enable_bare_slash_regex && !other_sf_overrides_bare_slash {
        base_flags.push("-enable-bare-slash-regex".into());
    }
    if let Some(conds) = inp
        .build_settings
        .get("SWIFT_ACTIVE_COMPILATION_CONDITIONS")
    {
        for tok in split_shell_words(conds) {
            if !tok.is_empty() && tok != "$(inherited)" {
                if tok.starts_with("-D") {
                    base_flags.push(tok);
                } else {
                    base_flags.push(format!("-D{tok}"));
                }
            }
        }
    }
    base_flags.extend(inp.filtered_other_swift_flags.iter().cloned());
    for cdef in inp.extra_c_defs {
        base_flags.push("-Xcc".into());
        base_flags.push(cdef.clone());
    }
    base_flags.extend(inp.xcf_swiftc_flags.iter().cloned());
    base_flags.extend(inp.host_plugin_flags.iter().cloned());
    base_flags.extend(inp.macro_plugin_flags.iter().cloned());
    base_flags
}

/// Borrowed per-dependency SwiftPM search paths (preserving exact per-dependency interleaving of
/// `-I <swiftmodule_dir>` and `-Xcc -fmodule-map-file=<modulemap_path>`).
#[derive(Debug, Clone, Copy)]
pub struct SpmDepSearchInput<'a> {
    pub swiftmodule_dir: Option<&'a Path>,
    pub modulemap_path: Option<&'a Path>,
}

/// Borrowed zero-clone inputs for building canonical SwiftPM Swift target driver common flags.
pub struct SpmSwiftCommonFlagsSpec<'a> {
    pub triple: &'a str,
    pub sdk_path: &'a Path,
    pub module_name: &'a str,
    pub swift_language_mode: &'a str,
    pub is_executable_with_main_swift: bool,
    pub swift_opt_flag: &'a str,
    pub shared_module_cache: &'a Path,
    pub swift_lto: LlvmLtoMode,
    pub package_access: bool,
    pub package_c99: &'a str,
    pub is_debug: bool,
    pub enable_spm_testing: bool,
    pub enable_spm_hot_ready: bool,
    pub has_resource_bundle: bool,
    pub swift_flags: &'a [String],
    pub hdr_dirs: &'a [PathBuf],
    pub swift_xcc_flags: &'a [String],
    pub xcf_swiftc_flags: &'a [String],
    pub host_plugin_flags: &'a [String],
    pub macro_plugin_flags: &'a [String],
    pub uses_testing_frameworks: bool,
    pub testing_swift_flags: &'a [String],
    /// Per-dependency `(swiftmodule_dir, modulemap_path)` entries in dependency order so `-I`
    /// and `-Xcc -fmodule-map-file=` stay interleaved per dependency.
    pub dep_search_entries: &'a [SpmDepSearchInput<'a>],
}

/// Pure zero-I/O builder for SwiftPM Swift driver common args (called directly by `swift_wmo.rs`).
pub fn build_spm_swift_common_args_pure(inp: &SpmSwiftCommonFlagsSpec<'_>) -> Vec<String> {
    let mut common_args = vec![
        "-target".to_string(),
        inp.triple.to_string(),
        "-sdk".to_string(),
        inp.sdk_path.display().to_string(),
        "-module-name".to_string(),
        inp.module_name.to_string(),
        "-swift-version".to_string(),
        inp.swift_language_mode.to_string(),
    ];
    if !inp.is_executable_with_main_swift {
        common_args.push("-parse-as-library".to_string());
    }
    common_args.extend([
        inp.swift_opt_flag.to_string(),
        "-module-cache-path".to_string(),
        inp.shared_module_cache.display().to_string(),
    ]);
    if let Some(lto_flag) = inp.swift_lto.swift_flag() {
        common_args.push(lto_flag.to_string());
    }
    if inp.package_access {
        common_args.push("-package-name".to_string());
        common_args.push(inp.package_c99.to_string());
    }
    common_args.push("-g".into());
    if inp.is_debug {
        common_args.push("-DDEBUG".into());
    }
    if inp.enable_spm_testing {
        common_args.push("-enable-testing".into());
    }
    if inp.enable_spm_hot_ready
        && !inp
            .swift_flags
            .iter()
            .any(|f| f == "-enable-implicit-dynamic")
    {
        common_args.push("-Xfrontend".into());
        common_args.push("-enable-implicit-dynamic".into());
    }
    common_args.push("-DSWIFT_PACKAGE".into());
    common_args.push(if inp.has_resource_bundle {
        "-DSWIFT_MODULE_RESOURCE_BUNDLE_AVAILABLE".into()
    } else {
        "-DSWIFT_MODULE_RESOURCE_BUNDLE_UNAVAILABLE".into()
    });
    common_args.extend(inp.swift_flags.iter().cloned());
    let mut emitted_xcc_hdrs: BTreeSet<String> = BTreeSet::new();
    for hd in inp.hdr_dirs {
        let i_flag = format!("-I{}", hd.display());
        common_args.push("-I".into());
        common_args.push(hd.display().to_string());
        common_args.push("-Xcc".into());
        common_args.push(i_flag.clone());
        emitted_xcc_hdrs.insert(i_flag);
    }
    for xf in inp.swift_xcc_flags {
        if !emitted_xcc_hdrs.contains(xf) {
            common_args.push("-Xcc".into());
            common_args.push(xf.clone());
        }
    }
    common_args.extend(inp.xcf_swiftc_flags.iter().cloned());
    common_args.extend(inp.host_plugin_flags.iter().cloned());
    common_args.extend(inp.macro_plugin_flags.iter().cloned());
    if inp.uses_testing_frameworks {
        common_args.extend(inp.testing_swift_flags.iter().cloned());
    }
    for dep in inp.dep_search_entries {
        if let Some(sm) = dep.swiftmodule_dir {
            common_args.push("-I".into());
            common_args.push(sm.display().to_string());
        }
        if let Some(mm) = dep.modulemap_path {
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
    common_args
}

/// Borrowed pure inputs for building a `swift-frontend -emit-module` invocation.
pub struct SwiftEmitModuleArgSpec<'a> {
    pub mod_dst: &'a Path,
    pub abi_dst: Option<&'a Path>,
    pub objc_header_arg: Option<&'a str>,
    pub force_enable_testing: bool,
    /// When `true` (SwiftPM emit-module), emit `-emit-objc-header-path` immediately before
    /// `-experimental-skip-non-inlinable-function-bodies-without-types`; when `false` (Xcode
    /// two-pass emit-module), emit `-experimental-skip-...` first.
    pub objc_header_before_skip_bodies: bool,
    pub fe_common: &'a [String],
    pub input_args: &'a [String],
}

/// Pure zero-I/O builder for `swift-frontend -frontend -emit-module` argv.
pub fn build_swift_frontend_emit_module_args_pure(
    spec: &SwiftEmitModuleArgSpec<'_>,
) -> Vec<String> {
    let mut args = vec![
        "-frontend".to_string(),
        "-emit-module".to_string(),
        "-o".to_string(),
        spec.mod_dst.display().to_string(),
    ];
    if let Some(abi) = spec.abi_dst {
        args.push("-emit-abi-descriptor-path".to_string());
        args.push(abi.display().to_string());
    }
    if spec.objc_header_before_skip_bodies {
        if let Some(hdr) = spec.objc_header_arg {
            args.push("-emit-objc-header-path".to_string());
            args.push(hdr.to_string());
        }
        args.push("-experimental-skip-non-inlinable-function-bodies-without-types".to_string());
        if spec.force_enable_testing {
            args.push("-enable-testing".to_string());
        }
    } else {
        args.push("-experimental-skip-non-inlinable-function-bodies-without-types".to_string());
        if spec.force_enable_testing {
            args.push("-enable-testing".to_string());
        }
        if let Some(hdr) = spec.objc_header_arg {
            args.push("-emit-objc-header-path".to_string());
            args.push(hdr.to_string());
        }
    }
    args.extend(spec.fe_common.iter().cloned());
    args.extend(spec.input_args.iter().cloned());
    args
}

/// Mode for an Xcode target `swiftc -c` driver invocation (`swift_compile.rs::run_swiftc_fallback`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwiftDriverMode {
    Incremental { ofm_arg: String },
    MultiFileWmo { threads: usize, ofm_arg: String },
    SingleFileWmo { obj_arg: String },
}

/// Borrowed pure inputs for assembling a `swiftc -c` driver invocation.
pub struct SwiftDriverInvocationSpec<'a> {
    pub base_flags: &'a [String],
    pub file_compilation_dir: &'a Path,
    pub emit_debug_info: bool,
    pub appintents_protocols_arg: Option<&'a str>,
    pub shared_module_cache: &'a Path,
    pub session_file: Option<&'a Path>,
    pub jobs: usize,
    pub header_and_bridge_args: &'a [String],
    pub dep_search_args: &'a [String],
    pub emit_module_path_arg: Option<&'a str>,
    pub emit_interface_stem: Option<&'a str>,
    pub emit_objc_header_path_arg: Option<&'a str>,
    pub mode: &'a SwiftDriverMode,
    pub input_args: &'a [String],
    pub index_store_path: Option<&'a Path>,
}

/// Pure zero-I/O builder for `swiftc -c` driver argv (exact parity with `swift_compile.rs`).
pub fn build_swift_driver_invocation_pure(spec: &SwiftDriverInvocationSpec<'_>) -> Vec<String> {
    let mut cmd_args = vec!["-c".to_string()];
    cmd_args.extend(spec.base_flags.iter().cloned());
    cmd_args.push("-file-compilation-dir".into());
    cmd_args.push(spec.file_compilation_dir.display().to_string());
    if spec.emit_debug_info {
        cmd_args.push("-Xfrontend".into());
        cmd_args.push("-dwarf-version=5".into());
    }
    if let Some(proto_arg) = spec.appintents_protocols_arg {
        cmd_args.push("-emit-const-values".into());
        cmd_args.push("-Xfrontend".into());
        cmd_args.push("-const-gather-protocols-file".into());
        cmd_args.push("-Xfrontend".into());
        cmd_args.push(proto_arg.to_string());
    }
    cmd_args.push("-module-cache-path".into());
    cmd_args.push(spec.shared_module_cache.display().to_string());
    if let Some(session_file) = spec.session_file {
        cmd_args.push("-Xfrontend".into());
        cmd_args.push("-validate-clang-modules-once".into());
        cmd_args.push("-Xfrontend".into());
        cmd_args.push("-clang-build-session-file".into());
        cmd_args.push("-Xfrontend".into());
        cmd_args.push(session_file.display().to_string());
    }
    cmd_args.push("-j".into());
    cmd_args.push(spec.jobs.to_string());
    cmd_args.extend(spec.header_and_bridge_args.iter().cloned());
    cmd_args.extend(spec.dep_search_args.iter().cloned());

    if let Some(sm_arg) = spec.emit_module_path_arg {
        cmd_args.push("-emit-module".into());
        cmd_args.push("-emit-module-path".into());
        cmd_args.push(sm_arg.to_string());
        if let Some(stem) = spec.emit_interface_stem {
            cmd_args.push("-emit-module-interface-path".into());
            cmd_args.push(format!("{stem}.swiftinterface"));
            cmd_args.push("-emit-private-module-interface-path".into());
            cmd_args.push(format!("{stem}.private.swiftinterface"));
        }
    }
    if let Some(hdr_arg) = spec.emit_objc_header_path_arg {
        cmd_args.push("-emit-objc-header".into());
        cmd_args.push("-emit-objc-header-path".into());
        cmd_args.push(hdr_arg.to_string());
    }

    match spec.mode {
        SwiftDriverMode::Incremental { ofm_arg } => {
            cmd_args.push("-incremental".into());
            cmd_args.push("-enable-batch-mode".into());
            cmd_args.push("-driver-batch-size-limit".into());
            cmd_args.push("2".into());
            cmd_args.push("-output-file-map".into());
            cmd_args.push(ofm_arg.clone());
            cmd_args.extend(spec.input_args.iter().cloned());
        }
        SwiftDriverMode::MultiFileWmo { threads, ofm_arg } => {
            cmd_args.push("-whole-module-optimization".into());
            cmd_args.push("-num-threads".into());
            cmd_args.push(threads.to_string());
            cmd_args.push("-output-file-map".into());
            cmd_args.push(ofm_arg.clone());
            cmd_args.extend(spec.input_args.iter().cloned());
        }
        SwiftDriverMode::SingleFileWmo { obj_arg } => {
            cmd_args.push("-whole-module-optimization".into());
            cmd_args.push("-o".into());
            cmd_args.push(obj_arg.clone());
            cmd_args.extend(spec.input_args.iter().cloned());
        }
    }

    if let Some(isp) = spec.index_store_path
        && !cmd_args.iter().any(|a| a == "-index-store-path")
    {
        cmd_args.push("-index-store-path".into());
        cmd_args.push(isp.display().to_string());
    }
    cmd_args
}

/// Borrowed zero-clone inputs for building `hot.rs` `swift-frontend` common args.
pub struct HotFrontendCommonArgsSpec<'a> {
    pub base_flags: &'a [String],
    pub platform: ApplePlatform,
    pub sdk_version: &'a str,
    pub session_file: Option<&'a Path>,
    pub frontend_plugin_args: &'a [String],
    pub shared_module_cache: &'a Path,
    pub refreshed_smod_dir: Option<&'a Path>,
    pub reuse_inc_args: bool,
    pub header_and_bridge_args: &'a [String],
    pub dep_search_args: &'a [String],
    pub bridging_header: Option<&'a FileExistenceFact>,
    pub header_dirs: &'a [PathBuf],
    pub dep_swiftmodule_dirs: &'a [PathBuf],
    pub dep_modulemaps: &'a [FileExistenceFact],
}

/// Pure zero-I/O builder for `hot.rs::build_hot_frontend_common_args`.
pub fn build_hot_frontend_common_args_pure(inp: &HotFrontendCommonArgsSpec<'_>) -> Vec<String> {
    let has_debug_info = inp.base_flags.iter().any(|f| f == "-g");
    let triple = inp
        .base_flags
        .windows(2)
        .find_map(|w| (w[0] == "-target").then_some(w[1].as_str()))
        .unwrap_or("");
    let mut fe_args = lower_swiftc_to_frontend_common(
        inp.base_flags,
        xcloom_core::config::SdkTarget::from_platform_and_triple(inp.platform, triple),
        inp.sdk_version,
        has_debug_info,
        inp.session_file,
        inp.frontend_plugin_args,
    );
    fe_args.push("-module-cache-path".into());
    fe_args.push(inp.shared_module_cache.display().to_string());

    if let Some(refreshed) = inp.refreshed_smod_dir {
        fe_args.push("-I".into());
        fe_args.push(refreshed.display().to_string());
    }

    if inp.reuse_inc_args {
        fe_args.extend(inp.header_and_bridge_args.iter().cloned());
        fe_args.extend(inp.dep_search_args.iter().cloned());
    } else {
        if let Some(bh) = inp.bridging_header
            && bh.exists
        {
            fe_args.push("-import-objc-header".into());
            fe_args.push(bh.path.display().to_string());
        }
        let mut seen_inc: BTreeSet<PathBuf> = BTreeSet::new();
        for hd in inp.header_dirs {
            if seen_inc.insert(hd.clone()) {
                fe_args.push("-I".into());
                fe_args.push(hd.display().to_string());
                fe_args.push("-Xcc".into());
                fe_args.push(format!("-I{}", hd.display()));
            }
        }
        for sm in inp.dep_swiftmodule_dirs {
            if seen_inc.insert(sm.clone()) {
                fe_args.push("-I".into());
                fe_args.push(sm.display().to_string());
            }
        }
        for mm in inp.dep_modulemaps {
            if mm.exists {
                fe_args.push("-Xcc".into());
                fe_args.push(format!("-fmodule-map-file={}", mm.path.display()));
                if let Some(parent) = mm.path.parent()
                    && seen_inc.insert(parent.to_path_buf())
                {
                    fe_args.push("-I".into());
                    fe_args.push(parent.display().to_string());
                    fe_args.push("-Xcc".into());
                    fe_args.push(format!("-I{}", parent.display()));
                }
            }
        }
    }
    fe_args
}

/// Unified spec for producing a Swift [`ActionKeyBreakdown`] across Xcode Swift compilation
/// (`swift_compile/prepare.rs`) and SwiftPM Swift compilation (`spm_target/mod.rs`).
pub struct SwiftBreakdownSpec<'a> {
    pub action_id: String,
    pub target_name: &'a str,
    pub kind: ActionKind,
    pub tool_ver: String,
    pub argv_for_key: &'a [String],
    pub roots: &'a NormalizationRoots,
    pub source_inputs: BTreeMap<String, String>,
    pub upstream_abi: BTreeMap<String, String>,
    pub pcm_hash: Option<String>,
    /// Precomputed CAS bucket key (`whole_key` / `spm_key`); when `None`, computes the canonical
    /// structured breakdown digest.
    pub precomputed_digest: Option<String>,
    pub outcome: ActionCacheOutcome,
}

/// Single canonical producer for Swift [`ActionKeyBreakdown`]s.
pub fn build_swift_action_breakdown(inp: SwiftBreakdownSpec<'_>) -> ActionKeyBreakdown {
    let mut breakdown = ActionKeyBreakdown {
        action_id: inp.action_id,
        target_name: inp.target_name.to_string(),
        kind: inp.kind,
        tool_ver: inp.tool_ver,
        normalized_argv: normalize_breakdown_argv(inp.argv_for_key, inp.roots),
        env: BTreeMap::new(),
        source_inputs: inp.source_inputs,
        upstream_abi: inp.upstream_abi,
        pcm_hash: inp.pcm_hash,
        digest: inp.precomputed_digest.unwrap_or_default(),
        outcome: inp.outcome,
    };
    if breakdown.digest.is_empty() {
        breakdown.digest = breakdown.compute_structured_digest();
    }
    breakdown
}

/// Pure helper computing a worktree-independent PCM graph hash from prepared explicit-module
/// frontend args (extracting content-addressed leaf names for `-fmodule-file=` and bridging PCH).
pub(in crate::direct_macos) fn compute_explicit_args_pcm_hash(
    frontend_args: &[String],
    bridging_pch_path: Option<&Path>,
) -> String {
    let mut tokens: Vec<String> = Vec::new();
    for arg in frontend_args {
        if let Some(rest) = arg.strip_prefix("-fmodule-file=") {
            if let Some((mod_name, path_s)) = rest.split_once('=') {
                let leaf = Path::new(path_s)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(path_s);
                tokens.push(format!("{mod_name}={leaf}"));
            } else {
                let leaf = Path::new(rest)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(rest);
                tokens.push(leaf.to_string());
            }
        }
    }
    tokens.sort();
    tokens.dedup();
    let mut h = Sha256::new();
    h.update(b"xcloom-explicit-pcm-args-v1\0");
    for tok in tokens {
        h.update(tok.as_bytes());
        h.update(b"\0");
    }
    if let Some(pch) = bridging_pch_path {
        let leaf = pch
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("bridging.pch");
        h.update(b"PCH\0");
        h.update(leaf.as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}
