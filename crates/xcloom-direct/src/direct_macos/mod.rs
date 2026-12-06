//! Native macOS Direct Build Engine (`xcloom build --local --engine direct`).
//!
//! Bypasses `xcodebuild` / `SWBBuildService` completely by invoking Xcode's native `swiftc`,
//! `clang`, `ar`, `actool`, `ibtool`, `metal`, `xcstringstool`, and pure-Rust `xcloom-sign`
//! directly with full-action cross-worktree CAS and sound per-file incremental Swift compilation.

mod app_build;
mod app_bundle;
mod appintents;
mod bundle;
#[cfg(test)]
mod cas_relocation_tests;
mod clang_compile;
mod clang_settings;
mod cocoapods;
#[cfg(test)]
mod cocoapods_tests;
mod copy_files_embed;
mod core_budget;
#[cfg(test)]
mod deployment_target_tests;
mod eligibility;
mod entitlement_settings;
mod explicit_modules;
mod explicit_scan_cache;
mod extra_compilers;
mod host_macros;
mod hot;
pub mod hot_layout_binary;
#[cfg(test)]
mod hotpath_tests;
mod hybrid_delegate;
mod infoplist_preprocess;
mod keys;
mod link;
mod link_settings;
mod metal_settings;
mod non_app;
mod objc_fw;
mod pbx_cache;
mod pcm_seed;
mod perfile_cas;
mod preflight;
mod receipt;
mod resources;
mod setting_registry;
mod signing;
mod spm_build;
mod spm_pkg_build;
mod spm_target;
mod spm_tests_build;
#[cfg(test)]
mod standalone_spm_tests;
mod swift_abi;
mod swift_batch;
mod swift_compile;
#[cfg(test)]
mod swift_compile_tests;
mod swift_settings;
mod swift_testing_runner;
#[cfg(test)]
mod tests;
mod tests_build;
mod toolchain;
mod watch;
mod xctest_run;

pub use app_build::build_macos_direct;
pub use host_macros::probe_host_macos_product_version;
pub use hot::{
    build_direct_hot_dylib, commit_hot_index_additions, DirectHotIndex, DirectHotPatchOptions,
    DirectHotPatchResult, DirectHotTargetEntry, HotIndexAddition, HotPatchStage, HotRunControl,
};
pub use keys::{
    compute_actool_cache_key, compute_link_cache_key, compute_swift_target_cache_key,
    default_global_direct_cas_dir, DirectProgressCounters, DirectProgressSnapshot,
    MacosDirectBuildOptions, MacosDirectBuildResult, MacosDirectPhaseTimingsMs,
};
pub(crate) use pcm_seed::resolve_build_module_cache_dir;
pub use pcm_seed::{
    bake_prebaked_sdk_pcm_cache, canonicalize_module_cache_path, resolve_prebaked_pcm_root,
    resolve_shared_module_cache_dir, resolve_shared_module_cache_dir_with_override,
    try_seed_prebaked_sdk_pcm_cache, try_seed_prebaked_sdk_pcm_cache_from_root,
    PrebakedPcmManifest, PrebakedPcmSeedOutcome, PrebakedPcmSpec, DEFAULT_PREBAKED_PCM_DIR,
    PREBAKED_PCM_MANIFEST_SCHEMA_VERSION, XCLOOM_PREBAKED_PCM_DIR_ENV,
    XCLOOM_SHARED_MODULE_CACHE_PATH_ENV,
};
pub use preflight::{
    filter_first_path_segment, filter_matches_target_aliases, filter_unmatched_target_label,
    looks_like_swift_testing_id, preflight_direct_macos_eligibility,
    preflight_direct_macos_eligibility_with_cache,
    preflight_direct_macos_eligibility_with_developer_dir, preflight_direct_macos_test_eligibility,
    preflight_direct_macos_test_eligibility_with_filters,
    preflight_direct_macos_test_eligibility_with_specs, resolve_trusted_project_confine_root,
    validate_local_build_configuration, DirectAutoPreflight, DirectInvalidInputError,
    DirectInvalidInputKind, DirectTestFilterSpec,
};
pub use spm_pkg_build::DirectBuildTarget;
pub use swift_testing_runner::{
    format_swift_testing_filter_regex, swift_testing_event_stream_args,
    SWIFT_TESTING_IN_XCTEST_ENV, SWIFT_TESTING_NO_MATCH_EXIT_CODE, XCLOOM_ST_EVENT_STREAM_ENV,
    XCLOOM_ST_FILTERS_ENV, XCLOOM_TEST_BUNDLE_PATH_ENV,
};
pub use tests_build::{
    build_macos_direct_tests, direct_no_cache_env_enabled, BuiltDirectTestBundle,
    MacosDirectTestBuildOptions, MacosDirectTestBuildResult, XCLOOM_DIRECT_NO_CACHE_ENV,
};
pub(crate) use toolchain::apply_extra_build_settings_to_targets;
pub use toolchain::SDK_DEFAULT_DEPLOYMENT_TARGET_WARNING;
pub use toolchain::{
    developer_dir_has_mapc, macos_direct_target_triple, macos_direct_target_triple_for_arch,
    probe_macos_direct_toolchain, probe_macos_direct_toolchain_with_cache, MacosDirectToolchain,
};
pub use xctest_run::{run_direct_macos_xctest, DirectXctestRunResult};

pub(crate) use toolchain::{
    append_xcode_swift_concurrency_flags, normalize_xcode_swift_language_mode,
    resolve_clang_opt_flag, resolve_swift_opt_flag, target_uses_cxx_interop,
};

// Internal cross-submodule re-exports so sibling modules share cohesive helpers via `use super::*;`
use appintents::*;
use bundle::*;
use clang_compile::*;
use cocoapods::*;
use core_budget::*;
use explicit_modules::*;
use extra_compilers::*;
use host_macros::*;
use hot::{build_hot_target_entry, persist_app_hot_index, DirectHotTargetBuildSpec};
use hybrid_delegate::*;
#[cfg(test)]
use keys::compute_actool_cache_key_with_symbols;
#[cfg(test)]
use keys::compute_link_cache_key_with_precomputed;
use keys::{
    atomic_commit_dir_to_cas, atomic_commit_dir_to_cas_excluding, atomic_commit_file_to_cas,
    cas_hit_dir, cas_hit_file, cas_valid_dir, cas_valid_file, collect_dir_files_sorted,
    compute_actool_cache_key_with_backend_and_stat_cache, compute_link_cache_key_with_stat_cache,
    compute_swift_target_cache_key_fast, drop_stale_search_args, fingerprint_xcframework_slice,
    hash_bytes_hex, hash_file_len_prefixed, hash_modulemap_normalized, materialize_cas_output,
    replicate_file_to_cas, CasCounters, LinkKeyInput, LinkKeyInputs, SwiftKeyInputs,
    SWIFT_2PASS_BUCKET, SWIFT_2PASS_COMMIT_EXCLUDES,
};
use link::*;
use non_app::*;
use objc_fw::*;
use pbx_cache::*;
use pcm_seed::*;
use perfile_cas::*;
use preflight::filter_direct_plan_unsupported_inputs;
#[cfg(test)]
use preflight::{load_or_parse_xcodeproj_cached, load_or_parse_xcworkspace_cached};
use receipt::*;
use resources::*;
use signing::*;
use spm_build::*;
use spm_target::*;
use swift_abi::*;
use swift_batch::*;
use swift_compile::*;
use toolchain::{
    actool_platform_name, append_dedup_plugin_args, cached_diag_sidecar_path,
    catalog_contains_named_set, clang_unhashed_debug_prefix_flags, dedup_compiler_diagnostics,
    diagnostic_matches_source_rel, discover_macos_direct_frontend_plugin_args, effective_jobs,
    frontend_sdk_canon_args, macos_direct_target_arch, parse_direct_compiler_warnings,
    perf_core_jobs, platform_sdk_relpath, read_cached_sidecar_diagnostics,
    resolve_direct_macos_sandbox_and_policy, resolve_effective_developer_dir,
    resolve_effective_link_lto_mode, resolve_linker_opt_flag, resolve_llvm_lto_mode,
    resolve_local_index_store_path, resolve_swift_lto_mode, resolve_target_devices,
    resolve_target_min_os, run_direct_tool_ctx, run_direct_tool_ctx_capture,
    run_direct_tool_with_sandbox, run_direct_tool_with_sandbox_capture,
    sdk_default_deployment_target_note, set_path_mtime, spawn_cold_sdk_pcm_prewarm,
    swiftc_args_to_frontend_args, target_application_extension_api_only, target_supports_platform,
    test_framework_search_dirs, testing_swift_flags, validate_direct_flags_with_policy,
    wait_pcm_ready, write_cached_sidecar_diagnostics, LlvmLtoMode, SpmBuildTuning, NEXT_STAGE_SEQ,
};
use watch::*;
use xcloom_core::cas_entry::PublishMeta;

use crate::flag_policy::FlagPathPolicy;
use crate::sandbox::CommandSandbox;
use crate::spm_graph::StatHashCache;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};

/// Shared execution context threaded across direct-build stages (toolchain, domain digest,
/// CAS roots, shared Clang module cache, per-build session validation file, OS sandbox,
/// flag path policy, stat-hash cache, header-dir digest memo, core budget, cold-SDK PCM prewarm
/// gate, and CAS counters).
#[derive(Clone, Copy)]
struct DirectBuildCtx<'a> {
    tc: &'a MacosDirectToolchain,
    tc_domain: Option<&'a [u8; 32]>,
    cache_dir: &'a Path,
    global_cache_dir: Option<&'a Path>,
    shared_module_cache: &'a Path,
    session_file: Option<&'a Path>,
    sandbox: Option<&'a CommandSandbox>,
    flag_policy: Option<&'a FlagPathPolicy>,
    stat_cache: &'a StatHashCache,
    hdr_dir_cache: &'a Mutex<BTreeMap<PathBuf, [u8; 32]>>,
    budget: Option<&'a CoreBudget>,
    pcm_gate: Option<&'a (Mutex<bool>, Condvar)>,
    counters: &'a CasCounters,
    /// Worktree-independent digest of `Pods/Manifest.lock` + `Pods/**/*.xcconfig` for CocoaPods
    /// workspaces (`None` for non-CocoaPods projects).
    cocoapods_state_digest: Option<[u8; 32]>,
    /// External SwiftPM `SourcePackages` directories (`--cloned-source-packages-dir`) so per-file
    /// `.d` dependency normalization and denormalization resolve headers/modulemaps across worktrees.
    source_packages_dirs: &'a [PathBuf],
    /// Local index store directory (`<work_dir>/Index.noindex/DataStore`) populated during
    /// trusted local Direct builds for `sourcekit-lsp` / BSP. Strictly `None` when
    /// `untrusted_pr == true` (or `!allow_untrusted_plugins`).
    index_store_path: Option<&'a Path>,
    /// Build-private directory (`<work_dir>/cas-mat`) that CAS outputs handed to tools are
    /// cloned into, so no tool reads a path inside a shared cache root. `None` in unit tests and
    /// helper contexts that hand no CAS outputs to tools.
    mat_dir: Option<&'a Path>,
}

impl<'a> DirectBuildCtx<'a> {
    fn tc_domain(&self) -> anyhow::Result<&'a [u8; 32]> {
        self.tc_domain
            .ok_or_else(|| anyhow::anyhow!("DirectBuildCtx requires a toolchain domain digest"))
    }

    fn with_pcm_gate(mut self, pcm_gate: Option<&'a (Mutex<bool>, Condvar)>) -> Self {
        self.pcm_gate = pcm_gate;
        self
    }

    fn with_cache_dir(mut self, cache_dir: &'a Path) -> Self {
        self.cache_dir = cache_dir;
        self
    }

    fn with_global_cache_dir(mut self, global_cache_dir: Option<&'a Path>) -> Self {
        self.global_cache_dir = global_cache_dir;
        self
    }

    fn effective_signed_cas_root(&self) -> &'a Path {
        self.global_cache_dir.unwrap_or(self.cache_dir)
    }
}
