//! App bundle assembly for the direct engine: resource staging, trusted shell script phases
//! (with stamp/memo reuse), dSYM generation, and `.ipa` packing.

use super::cocoapods::{execute_native_cocoapods_script_phase, is_standard_cocoapods_script_phase};
use super::extra_compilers::{
    compile_coreml_models_to_cas, compile_intentdefinitions_to_cas, compile_scnassets_to_cas,
    copy_compiled_outputs_into_bundle,
};
use super::keys::{
    atomic_commit_file_to_cas, collect_dir_files_sorted, collect_dir_files_sorted_excluding,
    DirectAlwaysRunScriptPhase, MacosDirectBuildOptions,
};
use super::link::BuiltDirectTarget;
use super::non_app::DirTreeStatSig;
use super::resources::{
    compile_ibtool_to_cas, compile_mapc_to_cas, compile_metal_to_cas, compile_momc_to_cas,
    compile_target_xcassets_actool_cached, compile_xcstrings_to_cas_entry, generate_dsym_cached,
    materialize_actool_outputs, materialize_ibtool_cas, materialize_mapc_cas,
    materialize_metal_cas, materialize_momc_cas, materialize_xcstrings_cas_entry,
    resolve_asset_catalog_optimization, resolve_target_app_icon_name,
    target_generates_swift_asset_symbol_extensions, target_generates_swift_asset_symbols,
    ActoolRequest, DsymJob,
};
use super::spm_build::BuiltDirectSpmTarget;
use super::toolchain::{probe_macos_direct_toolchain_with_cache, MacosDirectToolchain};
use super::watch::BuiltWatchCompanion;
use super::DirectBuildCtx;
use crate::spm_graph::StatHashCache;
use xcloom_core::cas_entry::PublishMeta;

mod artifacts;
mod git_state;
pub(in crate::direct_macos) mod scheme_actions;
mod script_discovery;
mod script_memo;
mod script_phases;
mod staging;
#[cfg(test)]
mod tests;
mod xcrun_shim;

pub(super) use artifacts::{
    dsym_job_for_dynamic_spm_framework, generate_app_dsyms, pack_optional_app_ipa,
};
pub(super) use git_state::{git_worktree_fingerprint_only, read_git_branch_and_head_fast};
pub(super) use scheme_actions::{
    load_build_scheme_actions, quick_resolve_scheme_has_build_actions,
    run_trusted_scheme_build_actions, SchemeBuildActionEnv,
};
pub(super) use script_discovery::{discover_invoked_repo_scripts, script_text_is_memoizable};
pub(super) use script_memo::{
    dir_tree_content_digest_excluding, replay_script_memo_root_delta, ScriptMemoRootDelta,
    ScriptPhaseEnv, ScriptRunSummary,
};
pub(super) use script_phases::run_trusted_shell_script_phases;
#[cfg(test)]
pub(crate) use staging::{appex_embed_subdir, appex_embed_subdir_for_platform};
pub(super) use staging::{
    bundle_resource_outputs_present, compute_bundle_resources_digest,
    compute_bundle_resources_digest_with_stat_cache, ensure_tree_owner_writable, load_bundle_state,
    populate_direct_bundle_resources, save_bundle_state, stage_spm_resource_bundles_into_dir,
    target_asset_catalogs, BundleIncrementalState, TwoLayerBuildState,
};

// Cross-submodule helpers shared with sibling modules via `use super::*;`.
use git_state::git_worktree_state_and_fingerprint;
use script_memo::{
    build_script_memo_root_delta, hash_path_for_script_stamp, read_xcfilelist_paths,
    resolve_script_path, script_memo_enabled, script_xcrun_shim_enabled, snapshot_dir_tree,
    write_resolved_xcfilelist, CachedScriptStamp, ScriptMemoEntry, SnapshotEntry,
    SCRIPT_MEMO_MAX_GIT_DIRTY,
};
use xcrun_shim::ensure_script_xcrun_shim;
