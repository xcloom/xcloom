//! `project.pbxproj` resolution into a `PbxProject` build plan: data model, parse entry points,
//! the whole-project and per-target resolution passes, build phases, synchronized folders, and
//! header search paths.

use super::*;

mod build_phases;
mod header_search;
mod model;
mod paths;
mod project;
mod resolve;
mod sync_folder;
mod target;
#[cfg(test)]
mod tests;

pub(crate) use build_phases::{classify_copy_files_destination, CopyFilesEmbedDestination};
pub use header_search::{is_safe_sdk_usr_include_path, push_header_search_path_token};
pub(crate) use model::record_appex_embed_subdir;
pub use model::{
    is_embeddable_appex_product_type, require_target_bundle_id, resolve_appex_embed_subdir_flat,
    resolve_appex_embed_subdir_for_platform, AppexEmbedSubdir, PbxProject,
    PbxRemoteSwiftPackageRef, PbxResourceItem, PbxScriptStage, PbxShellScriptPhase, PbxSourceFile,
    PbxSwiftPackageProductDep, ResolvedPbxTarget, SourceLanguage,
};
pub(crate) use paths::find_enclosing_git_root;
pub use paths::{
    classify_resource_path, display_rel, is_mapc_model_path, is_momc_model_path, is_xcstickers_path,
};
pub(super) use paths::{resolve_pbx_node_path, resolve_relative_to_root, walk_pbx_group};
pub use sync_folder::{
    collect_synchronized_folder_with_exceptions, SyncFolderIssues, SyncSkipFiles,
};

// Cross-submodule helpers shared with sibling modules via `use super::*;`.
use header_search::{
    discover_local_spm_packages_in_sync_root, push_header_search_path_token_tracked,
};
