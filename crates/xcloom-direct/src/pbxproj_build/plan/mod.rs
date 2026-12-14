//! `project.pbxproj` resolution into a `PbxProject` build plan: data model, parse entry points,
//! the whole-project and per-target resolution passes, build phases, synchronized folders, and
//! header search paths.

use super::{
    c99_ext_identifier, collect_config_list_names_ref,
    ensure_bundle_resource_confined_to_source_root, ensure_path_confined_to_source_root,
    ensure_safe_bundle_leaf_name, ensure_single_path_confined_to_source_root,
    parse_pbxproj_root_ref_with_plutil_fallback, pbx_build_rule_matches_path,
    resolve_config_list_ref, split_shell_words, substitute_build_variables,
    validate_compiler_flags, with_parsed_pbxproj_file_ref, PbxBuildRule, PbxDictRef,
    PbxLegacyTargetSpec, PbxValueRef, PRODUCT_TYPE_LEGACY,
};

mod build_phases;
mod copy_files;
mod header_search;
mod model;
mod paths;
mod project;
mod resolve;
mod source_filter;
mod sync_folder;
mod target;
mod target_files;
#[cfg(test)]
mod tests;
mod xcode_builtins;

pub(crate) use build_phases::{classify_copy_files_destination, CopyFilesEmbedDestination};
pub(crate) use copy_files::xcodegen_destination_spec;
pub use header_search::{
    is_safe_derived_source_packages_path, is_safe_sdk_usr_include_path,
    parse_derived_source_packages_header_token, partition_header_search_dirs,
    push_header_search_path_token, remap_header_search_dir, remap_sdk_usr_include,
};
pub(crate) use model::record_appex_embed_subdir;
pub use model::{
    is_embeddable_appex_product_type, require_target_bundle_id, resolve_appex_embed_subdir_flat,
    resolve_appex_embed_subdir_for_platform, AppexEmbedSubdir, PbxCopyFile, PbxProject,
    PbxRemoteSwiftPackageRef, PbxResourceItem, PbxScriptStage, PbxShellScriptPhase, PbxSourceFile,
    PbxSwiftPackageProductDep, ResolvedPbxTarget, SourceLanguage,
};
pub(crate) use paths::find_enclosing_git_root;
pub(super) use paths::{
    collect_pbx_file_tree, resolve_pbx_node_path, resolve_relative_to_root, PbxFileTree,
};
pub use paths::{display_rel, is_mapc_model_path, is_momc_model_path, is_xcstickers_path};
pub use source_filter::SourceFileFilter;
pub use sync_folder::{collect_synchronized_folder, SyncFolder, SyncSkipFiles};
pub use target_files::{classify_build_file, BuildFileKind, FileIssues, FilePhase, TargetFiles};
pub use xcode_builtins::is_reserved_xcode_setting;

// Cross-submodule helpers shared with sibling modules via `use super::*;`.
use header_search::{
    discover_local_spm_packages_in_sync_root, push_header_search_path_token_tracked,
};
