//! Native macOS Direct Build Engine (`xcloom build --local --engine direct`).
//!
//! Bypasses `xcodebuild` / `SWBBuildService` completely by invoking Xcode's native `swiftc`,
//! `clang`, `ar`, `actool`, `ibtool`, `metal`, `xcstringstool`, and pure-Rust `xcloom-sign`
//! directly with full-action cross-worktree CAS and sound per-file incremental Swift compilation.

pub mod action_plan;
#[cfg(test)]
mod action_plan_tests;
#[cfg(test)]
mod actool_resources_tests;
mod actool_settings;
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
pub(crate) mod eligibility;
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
pub mod parity_inspect;
mod pbx_cache;
mod pcm_seed;
mod perfile_cas;
mod phase_timing;
mod preflight;
mod receipt;
pub mod resource_hot;
#[cfg(test)]
mod resource_hot_tests;
mod resources;
mod setting_registry;
mod signing;
pub mod source_transform;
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
#[cfg(feature = "test-support")]
pub mod two_layer;
#[cfg(not(feature = "test-support"))]
pub(crate) mod two_layer;
#[cfg(test)]
mod two_layer_tests;
pub mod variant;
mod watch;
mod xctest_run;

pub use action_plan::{
    ActionCacheOutcome, ActionKeyBreakdown, ActionKind, FileExistenceFact, SwiftSourceInput,
    SwiftSourceReader, SwiftSourceView, ToolKind, ToolchainFacts,
};
pub use app_build::build_macos_direct;
pub use bundle::scheme_actions::{
    run_trusted_scheme_pre_actions_for_spm_resolve, SchemePreActionsResolveRequest,
};
pub use host_macros::probe_host_macos_product_version;
pub use hot::{
    build_direct_hot_dylib, commit_hot_index_additions, read_hot_index_json, BaselineHostImage,
    DirectHotIndex, DirectHotPatchOptions, DirectHotPatchResult, DirectHotResourceTargetMeta,
    DirectHotTargetEntry, HotIndexAddition, HotPatchStage, HotRunControl, HotTargetKind,
};
pub use keys::{
    compute_actool_cache_key, compute_link_cache_key, compute_swift_target_cache_key,
    default_global_direct_cas_dir, DirectAlwaysRunScriptPhase, DirectProgressCounters,
    DirectProgressSnapshot, MacosDirectBuildOptions, MacosDirectBuildResult,
    MacosDirectPhaseTimingsMs,
};
pub use parity_inspect::{
    classify_setting_ownership, inspect_direct_parity_preflight, xcspec_option_type_map,
    DirectParityInspectReport, DirectParityInspectRequest, SettingOwnershipBucket,
    SettingOwnershipCounts, SettingOwnershipEntry, XcspecOptionTypeInfo,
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
pub use receipt::ReceiptSkipReason;
use resource_hot::{
    apply_pbx_resource_hot_routing, is_pbx_test_product_type,
    resource_hot_disabled_from_process_env,
};
pub use resource_hot::{
    apply_target_resource_hot_routing, build_incremental_resource_patch_for_direct_target,
    materialize_routed_generated_asset_symbols, module_resource_shim_supported_for_target,
    plan_and_build_direct_resource_patch, postprocess_generated_asset_symbols_source,
    prepare_module_resource_routing_shim, render_module_resource_routing_shim,
    resource_hot_disabled_by_env, resource_hot_routing_gate, swift_version_at_least,
    DirectIncrementalResourcePatchOptions, DirectResourceChangeFile, DirectResourceHotOutcome,
    DirectResourceHotRequest, ResourceHotGateInputs, ResourceHotRoutingConfig, ResourceShimOutcome,
    ResourceShimSkippedReason, RewrittenAssetSymbols, TargetResourceHotRoutingArgs,
    UserRedeclarationFileConflict, RESOURCE_HOT_ROUTING_SCHEMA_VERSION, RESOURCE_ROUTER_KIND_COLOR,
    RESOURCE_ROUTER_KIND_IMAGE, RESOURCE_ROUTER_KIND_STRINGS,
    RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL, RESOURCE_ROUTER_RESOLVE_LOCALIZED_BUNDLE_SYMBOL,
    XCLOOM_NO_RESOURCE_HOT_ENV,
};
pub use source_transform::{
    emit_content_addressed_vfsoverlay, emit_stable_vfsoverlay, materialize_transformed_swift_file,
    merge_vfsoverlay_into_xcodebuild_args, prepare_repo_source_tags_vfsoverlay,
    prepare_repo_source_tags_vfsoverlay_for_variant, RepoSourceTagsOverlay, TransformPipeline,
    TransformSourceOutcome, VfsOverlayMapping,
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
pub use two_layer::{resolve_dev_layout_from_env, XCLOOM_TWO_LAYER_DEV_ENV};
pub use variant::{
    candidate_direct_work_dirs, contains_vfsoverlay_arg, direct_build_work_dir,
    discover_direct_hot_work_dir_for_platform, discover_direct_work_dir,
    hot_index_matches_platform, is_xcloom_managed_vfsoverlay_path,
    normalize_xcloom_vfsoverlay_argv, strip_vfsoverlay_argv, strip_xcloom_vfsoverlay_argv,
    BuildVariant, BuildVariantId, DevLayout, SourceTransformKind, CANONICAL_DISCOVERY_VARIANTS,
    TRANSFORM_PIPELINE_VERSION, VFSOVERLAY_CACHE_KEY_SENTINEL, XCLOOM_VFS_OVERLAYS_DIR_NAME,
};
pub use xctest_run::{run_direct_macos_xctest, DirectXctestRunResult};

use toolchain::probe_macos_direct_toolchain_for_target;
pub(crate) use toolchain::{
    append_xcode_swift_concurrency_flags, default_arch_for_platform,
    normalize_xcode_swift_language_mode, resolve_clang_opt_flag, resolve_swift_opt_flag,
    target_uses_cxx_interop,
};

/// Strictly parse an OS version string (`"17"`, `"17.6"`, `"10.14.4"`) into `(major, minor, patch)`.
/// Rejects empty strings, empty segments (`"15..0"`), non-digit segments (`"15.beta"`), and >3 parts.
pub(super) fn parse_os_version_strict(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut nums = [0u32; 3];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        nums[i] = part.parse().ok()?;
    }
    Some((nums[0], nums[1], nums[2]))
}

// Internal cross-submodule re-exports so sibling modules share cohesive helpers via `use super::*;`
use action_plan::*;
use appintents::*;
use bundle::*;
use clang_compile::*;
use cocoapods::*;
use core_budget::*;
use explicit_modules::*;
use extra_compilers::*;
use host_macros::*;
use hot::{
    build_hot_target_entry, persist_app_hot_index, DirectHotTargetBuildSpec, PersistAppHotIndexSpec,
};
#[cfg(feature = "oracle-tests")]
pub use hybrid_delegate::oracle_build_xcodebuild_delegate_args;
use hybrid_delegate::*;
use keys::{
    atomic_commit_dir_to_cas, atomic_commit_dir_to_cas_excluding, atomic_commit_file_to_cas,
    cas_hit_dir, cas_hit_file, cas_valid_dir, cas_valid_file, collect_dir_files_sorted,
    compute_actool_cache_key_for_inputs, compute_link_cache_key_with_stat_cache,
    compute_swift_target_cache_key_fast, drop_stale_search_args, fingerprint_xcframework_slice,
    hash_bytes_hex, hash_file_len_prefixed, hash_modulemap_normalized,
    hash_swiftmodule_dir_stat_cached, materialize_cas_output, replicate_file_to_cas,
    ActoolKeyInputs, CasCounters, LinkKeyInput, LinkKeyInputs, SwiftKeyInputs, SWIFT_2PASS_BUCKET,
    SWIFT_2PASS_COMMIT_EXCLUDES,
};
#[cfg(test)]
use keys::{
    compute_actool_cache_key_with_backend_and_stat_cache, compute_actool_cache_key_with_symbols,
    compute_link_cache_key_with_precomputed,
};
use link::*;
use non_app::*;
#[cfg(feature = "oracle-tests")]
pub use objc_fw::oracle_build_c_source_compile_args;
use objc_fw::*;
use pbx_cache::*;
use pcm_seed::*;
use perfile_cas::*;
use preflight::filter_direct_plan_unsupported_inputs;
#[cfg(test)]
use preflight::{load_or_parse_xcodeproj_cached, load_or_parse_xcworkspace_cached};
use receipt::*;
#[cfg(feature = "oracle-tests")]
pub use resources::oracle_build_actool_compile_args;
use resources::*;
use signing::*;
use source_transform::*;
use spm_build::*;
use spm_target::*;
use swift_abi::*;
use swift_batch::*;
use swift_compile::*;
#[cfg(all(test, feature = "oracle-tests"))]
use toolchain::frontend_sdk_canon_args;
#[cfg(test)]
use toolchain::{append_dedup_plugin_args, resolve_linker_opt_flag, resolve_llvm_lto_mode};
use toolchain::{
    cached_diag_sidecar_path, clang_unhashed_debug_prefix_flags, dedup_compiler_diagnostics,
    diagnostic_matches_source_rel, discover_macos_direct_frontend_plugin_args, effective_jobs,
    macos_direct_target_arch, parse_direct_compiler_warnings, perf_core_jobs,
    read_cached_sidecar_diagnostics, resolve_direct_macos_sandbox_and_policy,
    resolve_effective_developer_dir, resolve_effective_link_lto_mode,
    resolve_local_index_store_path, resolve_swift_lto_mode, resolve_target_devices,
    resolve_target_min_os, run_direct_tool_ctx, run_direct_tool_ctx_capture,
    run_direct_tool_with_sandbox, run_direct_tool_with_sandbox_capture,
    sdk_default_deployment_target_note, set_path_mtime, spawn_cold_sdk_pcm_prewarm,
    target_application_extension_api_only, target_supports_platform, test_framework_search_dirs,
    testing_swift_flags, validate_direct_flags_with_policy, wait_pcm_ready,
    write_cached_sidecar_diagnostics, LlvmLtoMode, SpmBuildTuning, NEXT_STAGE_SEQ,
};
use variant::*;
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

    /// Derive the build's `work_dir` root from `mat_dir` (`<work_dir>/cas-mat`) when present.
    /// Unlike searching for a literal `"direct-build"` segment, this works for arbitrary custom
    /// work directory names (e.g. `work-release`).
    fn work_root_from_mat_dir(&self) -> Option<&'a Path> {
        self.mat_dir.and_then(|p| p.parent())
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

    pub(super) fn variant(&self) -> BuildVariant {
        self.counters.variant
    }
}
