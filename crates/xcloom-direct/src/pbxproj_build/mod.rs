//! OpenStep `.pbxproj` graph parser, `.xcworkspace` / XcodeGen / SwiftPM manifest resolvers,
//! Info.plist builders, `.xcstrings` String Catalog compiler, and path/cache helpers shared
//! between the macOS Direct Build Engine (`xcloom-direct`) and the Linux cross driver (`xcloom-linux`).

mod cocoapods;
mod lexer_parser;
mod plan;
pub(crate) mod platform_family;
mod plutil_frontend;
mod rules;
pub(crate) mod setting_values;
mod settings;
mod spm_manifest;
pub(crate) mod support;
mod workspace;

pub use cocoapods::{
    collect_cocoapods_cache_input_files, is_pods_xcodeproj_path, parse_podfile_lock_str,
    verified_generated_pods_root, ParsedPodfileLock, PodfileLockPod, PRODUCT_TYPE_RESOURCE_BUNDLE,
};
pub use lexer_parser::{
    parse_openstep_pbxproj, parse_openstep_pbxproj_ref, OpenStepParser, PbxDictRef, PbxValue,
    PbxValueRef,
};
pub(crate) use plan::xcodegen_destination_spec;
pub use plan::{
    classify_build_file, collect_synchronized_folder, display_rel,
    is_embeddable_appex_product_type, is_mapc_model_path, is_momc_model_path,
    is_reserved_xcode_setting, is_safe_derived_source_packages_path, is_safe_sdk_usr_include_path,
    is_xcstickers_path, parse_derived_source_packages_header_token, partition_header_search_dirs,
    push_header_search_path_token, remap_header_search_dir, remap_sdk_usr_include,
    require_target_bundle_id, resolve_appex_embed_subdir_flat,
    resolve_appex_embed_subdir_for_platform, AppexEmbedSubdir, BuildFileKind, FileIssues,
    FilePhase, PbxCopyFile, PbxProject, PbxRemoteSwiftPackageRef, PbxResourceItem, PbxScriptStage,
    PbxShellScriptPhase, PbxSourceFile, PbxSwiftPackageProductDep, ResolvedPbxTarget,
    SourceFileFilter, SourceLanguage, SyncFolder, SyncSkipFiles, TargetFiles,
};
pub use plutil_frontend::{
    compute_plutil_pbxproj_cache_key, crosscheck_pbxproj_with_plutil, json_value_to_pbx_value,
    parse_pbxproj_file_with_plutil_fallback, parse_pbxproj_root_with_plutil_fallback,
    parse_pbxproj_via_plutil_cached, MAX_PBXPROJ_BYTES,
};
pub(crate) use plutil_frontend::{
    parse_pbxproj_root_ref_with_plutil_fallback, with_parsed_pbxproj_file_ref,
};
pub use rules::{
    discover_subproject_paths_in_pbxproj, is_assembly_source_path, is_intent_definition_path,
    is_ml_model_path, is_scnassets_path, is_spriteatlas_path, pbx_build_rule_matches_path,
    PbxBuildRule, PbxLegacyTargetSpec, PRODUCT_TYPE_LEGACY,
};
pub use settings::{
    build_resolved_app_info_plist, build_resolved_app_info_plist_with_manifest,
    build_resolved_appex_info_plist, build_resolved_appex_info_plist_with_manifest,
    build_resolved_xctest_info_plist_with_manifest, c99_ext_identifier, collect_config_list_names,
    contains_compiler_plugin_or_macro_flag, debug_info_mode, elide_empty_info_plist_keys,
    resolve_config_list, resolve_target_explicit_entitlements, rfc1034_identifier,
    split_shell_words, substitute_build_variables, validate_compiler_flags,
    INFOPLIST_ELIDE_IF_EMPTY_KEYS,
};
pub(crate) use settings::{
    collect_config_list_names_ref, is_macho_dyld_rpath_token, resolve_config_list_ref,
};
pub(crate) use spm_manifest::SpmTargetPaths;
pub use spm_manifest::{
    discover_local_spm_test_target_names, discover_spm_executable_product,
    discover_spm_xcassets_in_package, find_built_binary_in_scratch, hash_swiftmodule_dir,
    parse_local_spm_package_manifest, parse_spm_executable_from_manifest_str,
    parse_spm_package_manifest_confined, resolve_or_fetch_remote_spm, LocalSpmPackageManifest,
    LocalSpmProductSpec, LocalSpmTargetSpec,
};
pub use support::{
    candidate_toolchain_bin_dirs, compile_xcstrings_json, compile_xcstrings_to_lproj,
    compute_object_cache_toolchain_digest, create_fs_symlink, detect_sdk_version,
    ensure_bundle_resource_confined_to_source_root, ensure_path_confined_to_source_root,
    ensure_safe_bundle_leaf_name, ensure_single_path_confined_to_source_root, env_file,
    find_executable, find_toolchain_clang_resource_dir, fingerprint_header_dirs,
    fingerprint_header_dirs_rel, finish_checked_output, finish_checked_output_captured,
    finish_checked_output_limited, is_executable_file, load_or_synthesize_sdk_manifest,
    maybe_stage_host_darwin_swift_resource_dir, normalize_cache_key_arg,
    normalize_cache_key_arg_with_root_aliases, normalize_cache_key_arg_with_roots,
    normalize_worktree_external_arg_lexically, product_link_flags, query_first_line,
    replace_path_prefix_lexically, resolve_effective_ios_deployment_target,
    run_checked_command_with_trust, stage_darwin_swift_resource_dir, strip_untrusted_compiler_env,
    unique_cache_tmp_path, verify_host_swift_sdk_compatibility, CompiledStringCatalog,
    LinuxProjectKind, ProductLinkFlags,
};
pub use workspace::{
    collect_plan_unsupported_inputs, detect_project_kind, parse_xcodeproj_with_subprojects_graph,
    parse_xcworkspace_project_for_platform, parse_xcworkspace_project_graph,
    ResolvedWorkspaceGraph,
};
pub(crate) use workspace::{find_xcodeproj_in_dir, JsonProjectManifest};
