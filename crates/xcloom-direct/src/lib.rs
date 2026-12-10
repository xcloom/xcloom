//! Open-core Apple project parsers (`.pbxproj`, `.xcworkspace`, `.xcscheme`, `.xcconfig`,
//! `project.yml`, `.xcframework`, SwiftPM manifest/graph/macros, `.xcstrings`), OS sandbox &
//! flag-path policy, and native macOS Direct Build Engine (`direct_macos`).

pub mod affected_tests;
pub mod bsp;
pub mod depcache;
pub mod direct_macos;
pub mod flag_policy;
pub mod pbxproj_build;
pub mod perf_audit;
pub mod product_spec;
pub mod sandbox;
pub mod spm_graph;
pub mod spm_macros;
pub mod unsupported;
pub mod xcconfig;
pub mod xcframework;
pub mod xcodegen;
pub mod xcscheme;
pub mod xctestplan;
pub mod xcworkspace;

/// True when `XCLOOM_DIRECT_PROFILE` is set in the process environment.
pub fn direct_profile_enabled() -> bool {
    std::env::var_os("XCLOOM_DIRECT_PROFILE").is_some()
}

pub use affected_tests::{
    compute_affected_test_targets, compute_affected_test_targets_with_policy,
    render_affected_tests_human, render_affected_tests_json, AffectedTestsMode,
    AffectedTestsReport, AffectedTestsRequest, PRODUCT_TYPE_UI_TEST,
};
pub use bsp::{run_bsp_io, run_bsp_stdio, BspServer};
pub use direct_macos::{
    apply_target_resource_hot_routing, bake_prebaked_sdk_pcm_cache, build_direct_hot_dylib,
    build_incremental_resource_patch_for_direct_target, build_macos_direct,
    build_macos_direct_tests, candidate_direct_work_dirs, canonicalize_module_cache_path,
    classify_setting_ownership, commit_hot_index_additions, compute_actool_cache_key,
    compute_link_cache_key, compute_swift_target_cache_key, contains_vfsoverlay_arg,
    default_global_direct_cas_dir, developer_dir_has_mapc, direct_build_work_dir,
    direct_no_cache_env_enabled, discover_direct_hot_work_dir_for_platform,
    discover_direct_work_dir, emit_content_addressed_vfsoverlay, emit_stable_vfsoverlay,
    filter_first_path_segment, filter_matches_target_aliases, filter_unmatched_target_label,
    format_swift_testing_filter_regex, hot_index_matches_platform, inspect_direct_parity_preflight,
    is_xcloom_managed_vfsoverlay_path, looks_like_swift_testing_id, macos_direct_target_triple,
    macos_direct_target_triple_for_arch, materialize_routed_generated_asset_symbols,
    materialize_transformed_swift_file, merge_vfsoverlay_into_xcodebuild_args,
    module_resource_shim_supported_for_target, normalize_xcloom_vfsoverlay_argv,
    plan_and_build_direct_resource_patch, postprocess_generated_asset_symbols_source,
    preflight_direct_macos_eligibility, preflight_direct_macos_eligibility_with_cache,
    preflight_direct_macos_eligibility_with_developer_dir, preflight_direct_macos_test_eligibility,
    preflight_direct_macos_test_eligibility_with_filters,
    preflight_direct_macos_test_eligibility_with_specs, prepare_module_resource_routing_shim,
    prepare_repo_source_tags_vfsoverlay, prepare_repo_source_tags_vfsoverlay_for_variant,
    probe_host_macos_product_version, probe_macos_direct_toolchain, read_hot_index_json,
    render_module_resource_routing_shim, resolve_dev_layout_from_env, resolve_prebaked_pcm_root,
    resolve_shared_module_cache_dir, resolve_shared_module_cache_dir_with_override,
    resolve_trusted_project_confine_root, resource_hot_disabled_by_env, resource_hot_routing_gate,
    run_direct_macos_xctest, strip_vfsoverlay_argv, strip_xcloom_vfsoverlay_argv,
    swift_testing_event_stream_args, swift_version_at_least, try_seed_prebaked_sdk_pcm_cache,
    try_seed_prebaked_sdk_pcm_cache_from_root, validate_local_build_configuration,
    xcspec_option_type_map, BaselineHostImage, BuildVariant, BuildVariantId, BuiltDirectTestBundle,
    DevLayout, DirectAlwaysRunScriptPhase, DirectAutoPreflight, DirectBuildTarget, DirectHotIndex,
    DirectHotPatchOptions, DirectHotPatchResult, DirectHotResourceTargetMeta, DirectHotTargetEntry,
    DirectIncrementalResourcePatchOptions, DirectInvalidInputError, DirectInvalidInputKind,
    DirectParityInspectReport, DirectParityInspectRequest, DirectProgressCounters,
    DirectProgressSnapshot, DirectResourceChangeFile, DirectResourceHotOutcome,
    DirectResourceHotRequest, DirectTestFilterSpec, DirectXctestRunResult, HotIndexAddition,
    HotPatchStage, HotRunControl, HotTargetKind, MacosDirectBuildOptions, MacosDirectBuildResult,
    MacosDirectPhaseTimingsMs, MacosDirectTestBuildOptions, MacosDirectTestBuildResult,
    MacosDirectToolchain, PrebakedPcmManifest, PrebakedPcmSeedOutcome, PrebakedPcmSpec,
    ReceiptSkipReason, RepoSourceTagsOverlay, ResourceHotGateInputs, ResourceHotRoutingConfig,
    ResourceShimOutcome, ResourceShimSkippedReason, RewrittenAssetSymbols, SettingOwnershipBucket,
    SettingOwnershipCounts, SettingOwnershipEntry, SourceTransformKind,
    TargetResourceHotRoutingArgs, TransformPipeline, TransformSourceOutcome,
    UserRedeclarationFileConflict, VfsOverlayMapping, XcspecOptionTypeInfo,
    CANONICAL_DISCOVERY_VARIANTS, DEFAULT_PREBAKED_PCM_DIR, PREBAKED_PCM_MANIFEST_SCHEMA_VERSION,
    RESOURCE_HOT_ROUTING_SCHEMA_VERSION, RESOURCE_ROUTER_KIND_COLOR, RESOURCE_ROUTER_KIND_IMAGE,
    RESOURCE_ROUTER_KIND_STRINGS, RESOURCE_ROUTER_RESOLVE_BUNDLE_SYMBOL,
    RESOURCE_ROUTER_RESOLVE_LOCALIZED_BUNDLE_SYMBOL, SDK_DEFAULT_DEPLOYMENT_TARGET_WARNING,
    SWIFT_TESTING_IN_XCTEST_ENV, SWIFT_TESTING_NO_MATCH_EXIT_CODE, TRANSFORM_PIPELINE_VERSION,
    VFSOVERLAY_CACHE_KEY_SENTINEL, XCLOOM_DIRECT_NO_CACHE_ENV, XCLOOM_NO_RESOURCE_HOT_ENV,
    XCLOOM_PREBAKED_PCM_DIR_ENV, XCLOOM_SHARED_MODULE_CACHE_PATH_ENV, XCLOOM_ST_EVENT_STREAM_ENV,
    XCLOOM_ST_FILTERS_ENV, XCLOOM_TEST_BUNDLE_PATH_ENV, XCLOOM_TWO_LAYER_DEV_ENV,
    XCLOOM_VFS_OVERLAYS_DIR_NAME,
};
pub use flag_policy::{validate_flag_paths, FlagDialect, FlagPathPolicy, FLAG_PATH_CODE};
pub use pbxproj_build::{
    build_resolved_app_info_plist, build_resolved_app_info_plist_with_manifest,
    build_resolved_appex_info_plist, build_resolved_appex_info_plist_with_manifest,
    compile_xcstrings_json, compile_xcstrings_to_lproj, compute_object_cache_toolchain_digest,
    contains_compiler_plugin_or_macro_flag, detect_project_kind, discover_spm_executable_product,
    ensure_path_confined_to_source_root, parse_local_spm_package_manifest, parse_openstep_pbxproj,
    parse_openstep_pbxproj_ref, parse_spm_executable_from_manifest_str,
    parse_xcworkspace_project_for_platform, parse_xcworkspace_project_graph,
    substitute_build_variables, validate_compiler_flags, AppexEmbedSubdir, CompiledStringCatalog,
    LinuxProjectKind, LocalSpmPackageManifest, LocalSpmProductSpec, LocalSpmTargetSpec, PbxDictRef,
    PbxProject, PbxRemoteSwiftPackageRef, PbxResourceItem, PbxScriptStage, PbxShellScriptPhase,
    PbxSourceFile, PbxSwiftPackageProductDep, PbxValue, PbxValueRef, ResolvedPbxTarget,
    ResolvedWorkspaceGraph, SourceLanguage, MAX_PBXPROJ_BYTES,
};
pub use sandbox::{
    probe_sandbox_backend, resolve_command_sandbox, CommandSandbox, SandboxBackend, SandboxMode,
    SandboxProbe, SandboxRoots, SANDBOX_REFUSED_CODE, SANDBOX_UNAVAILABLE_CODE,
};
pub use spm_macros::{
    build_host_macro_cli_args, build_host_macro_cli_args_with_system, check_custom_macros_allowed,
    compile_host_macro_target, compile_host_macro_target_with_context, compute_host_macro_pkg_hash,
    compute_host_macro_pkg_hash_with_context, contains_response_file_arg, detect_spm_macro_targets,
    detect_spm_macro_targets_from_dump_json, detect_spm_macro_targets_from_manifest_str,
    dir_has_any_spm_manifest, discover_and_parse_package_resolved, discover_host_swift_plugin_dirs,
    enforce_zero_trust_spm_tree, ensure_or_synthesize_c_modulemap,
    ensure_spm_manifest_host_eval_allowed, is_spm_manifest_filename,
    list_confined_spm_manifests_in_dir, locate_compiled_macro_plugin_in_scratch,
    parse_package_resolved_str, read_confined_manifest_file, read_confined_package_swift,
    render_swift6_sendable_bundle_module_accessor, resolve_remote_spm_checkout_dir,
    scan_manifest_for_untrusted_targets, spm_package_identity_from_url, swiftc_host_plugin_args,
    swiftc_load_plugin_executable_args, CompiledHostMacroPlugin, HostMacroHashContext,
    ResolvedSpmPin, SpmMacroTargetSpec, HOST_MACRO_STRIPPED_ENV_VARS, MAX_PACKAGE_SCAN_DEPTH,
    MAX_PACKAGE_SWIFT_BYTES,
};
pub use unsupported::{
    all_fallback_rules, enforce_supported_inputs, lookup_fallback_rule, parse_allow_unsupported,
    structured_fallback_from_direct, structured_fallback_from_unsupported,
    structured_fallbacks_from_reason, DirectUnsupportedError, FallbackAttribution,
    FallbackRuleSpec, StructuredFallback, UnsupportedInput, EXTRA_FALLBACK_RULES,
    PRODUCT_TYPE_AGGREGATE, UNSUPPORTED_CATEGORIES, UNSUPPORTED_INPUT_CODE,
};
pub use xcconfig::{
    apply_build_settings_map, eval_xcconfig_str, expand_xcconfig_value, load_and_eval_xcconfig,
    parse_setting_key, wildcard_match, ConditionalClause, ParsedSettingKey, SettingAssignment,
    SettingsStack, XcconfigContext, MAX_BUILD_SETTING_VALUE_BYTES, MAX_XCCONFIG_FILE_BYTES,
};
pub use xcframework::{
    classify_binary_linkage_bytes, extract_thin_macho_slice_bytes,
    parse_xcframework_info_plist_bytes, preflight_check_xcframework_slice,
    resolve_xcframework_slice, select_matching_xcframework_slice,
    stage_dynamic_xcframework_into_app, stage_xcframework_companion_bundles,
    thin_fat_macho_if_needed, validate_xcframework_relative_subpath, ResolvedXcFrameworkSlice,
    XcFrameworkLinkage, XcFrameworkSliceInfo, MAX_XCFRAMEWORK_INFO_PLIST_BYTES,
};
pub use xcodegen::{
    audit_xcodegen_for_untrusted_pr, parse_xcodegen_file, parse_xcodegen_str, PbxBuildPlan,
    XcodeGenUntrustedAudit, MAX_PROJECT_YML_BYTES,
};
pub use xcscheme::{
    discover_shared_schemes_in_container, parse_xcscheme_xml, resolve_scheme_blueprint_name,
    resolve_scheme_primary_blueprint, resolve_scheme_storekit_configuration,
    resolve_scheme_testable_names, resolve_workspace_scheme, select_primary_buildable,
    strip_xml_comments, ParsedXcscheme, ResolvedWorkspaceScheme, SchemeBuildActionEntry,
    SchemeBuildableRef, SchemeTestPlanRef, SchemeTestableRef,
};
pub use xctestplan::{
    classify_hosted_launch_outcome, console_indicates_crash_or_launch_failure,
    expand_safe_build_macros, expand_scheme_test_args_env,
    format_swift_testing_exact_selection_regex, looks_like_xctest_relative_id,
    normalize_target_relative_test_id, parse_xctestplan_json, partition_selection_ids_for_bundle,
    read_hosted_test_status, read_xctestplan_file, resolve_scheme_test_config_for_file,
    validate_testplan_targets_against_project, write_xctest_configuration_file, DirectExecutedPass,
    DirectSwiftTestingPassRequest, DirectTestPassContext, DirectXctestPassRequest,
    HostedLaunchOutcome, HostedTestStatus, ParsedXctestplan, ResolvedSchemeTestConfig,
    TargetTestSelection, XctestplanArgEntry, XctestplanConfiguration, XctestplanEnvEntry,
    XctestplanOptions, XctestplanTarget, XctestplanTargetRef, HOSTED_LAUNCH_KIND,
    MAX_XCTESTPLAN_BYTES, XCLOOM_HOSTED_TEST_STATUS_PATH_ENV, XCLOOM_ST_SKIPS_ENV,
};
pub use xcworkspace::{
    parse_xcworkspace, parse_xcworkspace_confined, parse_xcworkspacedata_xml, ParsedXcWorkspace,
    MAX_XCWORKSPACE_DATA_BYTES,
};

#[cfg(test)]
pub(crate) mod test_fixtures {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;
    use tempfile::TempDir;

    pub(crate) struct SharedMockToolchain {
        _temp_dir: TempDir,
        pub swift_bin: PathBuf,
        #[allow(dead_code)]
        pub swiftc_bin: PathBuf,
    }

    pub(crate) fn enable_mock_logs(test_root: &Path) -> PathBuf {
        let log_dir = test_root.join(".xcloom_mock_logs");
        fs::create_dir_all(&log_dir).unwrap();
        log_dir
    }

    pub(crate) fn shared_mock_toolchain() -> &'static SharedMockToolchain {
        static SHARED: OnceLock<SharedMockToolchain> = OnceLock::new();
        SHARED.get_or_init(|| {
            let td = tempfile::tempdir().expect("create shared mock toolchain tempdir");
            let root = td.path();

            let driver = root.join("xcloom-direct-mock-driver.sh");
            const MOCK_DRIVER_SCRIPT: &str = r#"#!/bin/sh
tool="${0##*/}"
driver_self="$(readlink "$0" 2>/dev/null || printf '%s' "$0")"
case "$driver_self" in
  /*) ;;
  *) driver_self="${0%/*}/$driver_self" ;;
esac

find_log_dir() {
  d="$1"
  for _ in 1 2 3 4 5 6 7; do
    [ -z "$d" ] || [ "$d" = "/" ] || [ "$d" = "." ] && break
    if [ -d "$d/.xcloom_mock_logs" ]; then
      printf '%s' "$d/.xcloom_mock_logs"
      return 0
    fi
    parent="${d%/*}"
    [ "$parent" = "$d" ] && break
    d="$parent"
  done
  return 1
}

case "$tool" in
  swiftc)
    if [ "$1" = "--version" ]; then
      echo "Swift version 6.1"
      exit 0
    fi
    exit 0
    ;;
  swift)
    if [ "$1" = "--version" ]; then
      echo "Swift version 6.1"
      exit 0
    fi
    if [ "$1" = "package" ]; then
      all_pkg_args="$*"
      pkg=""
      while [ $# -gt 0 ]; do
        case "$1" in
          --package-path) pkg="$2"; shift 2 ;;
          *) shift ;;
        esac
      done
      if [ -n "$pkg" ]; then
        if logd="$(find_log_dir "$pkg")"; then
          echo "DUMP_PACKAGE ARGS=$all_pkg_args" >> "$logd/swift.log"
        fi
      fi
      if [ -n "$pkg" ] && [ -f "$pkg/.mock_dump_package.json" ]; then
        cat "$pkg/.mock_dump_package.json"
        exit 0
      fi
      exit 1
    fi
    all_args="$*"
    pkg=""
    scratch=""
    cfg="release"
    prod=""
    tgt=""
    build_sys=""
    show_bin=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --build-system) build_sys="$2"; shift 2 ;;
        --package-path) pkg="$2"; shift 2 ;;
        --scratch-path) scratch="$2"; shift 2 ;;
        -c) cfg="$2"; shift 2 ;;
        --product) prod="$2"; shift 2 ;;
        --target) tgt="$2"; shift 2 ;;
        --show-bin-path) show_bin=1; shift ;;
        *) shift ;;
      esac
    done
    probe_dir="${scratch:-$pkg}"
    if [ -n "$probe_dir" ]; then
      if logd="$(find_log_dir "$probe_dir")"; then
        echo "SDKROOT=${SDKROOT:-UNSET} IPHONEOS=${IPHONEOS_DEPLOYMENT_TARGET:-UNSET} CC=${CC:-UNSET} SWIFT_EXEC=${SWIFT_EXEC:-UNSET} ARGS=$all_args" >> "$logd/swift.log"
      fi
    fi
    if [ -n "$build_sys" ] && [ -n "$pkg" ] && [ -f "$pkg/.mock_unknown_build_system" ]; then
      echo "error: Unknown option '--build-system'" >&2
      exit 1
    fi
    if [ -n "$prod" ] && [ -n "$pkg" ] && [ -f "$pkg/.mock_no_macro_product" ]; then
      echo "error: no product named '$prod'" >&2
      exit 1
    fi
    if [ -n "$tgt" ] && [ -n "$pkg" ] && [ -f "$pkg/.mock_no_macro_target" ]; then
      echo "error: no target named '$tgt'" >&2
      exit 1
    fi
    if [ -n "$prod" ] && [ -n "$pkg" ] && [ -f "$pkg/.mock_swift64_missing_product" ]; then
      echo "error: Could not find target named '${prod}-product'" >&2
      exit 1
    fi
    bindir="$scratch/$cfg"
    if [ "$show_bin" = "1" ]; then
      echo "$bindir"
      exit 0
    fi
    mname="${prod:-$tgt}"
    if [ -n "$pkg" ] && [ -f "$pkg/.mock_emit_swiftbuild_layout" ]; then
      mkdir -p "$scratch/out/Products/Release"
      cp "$driver_self" "$scratch/out/Products/Release/${mname}"
      exit 0
    fi
    mkdir -p "$bindir"
    if [ -n "$pkg" ] && [ -f "$pkg/.mock_emit_wasm_macro" ]; then
      printf '\000asm\001\000\000\000' > "$bindir/${mname}.wasm"
    else
      cp "$driver_self" "$bindir/${mname}-tool"
    fi
    exit 0
    ;;
esac
exit 0
"#;

            xcloom_test_support::link_cached_immutable_stub(&driver, MOCK_DRIVER_SCRIPT);

            let link_tool = |dir: &Path, name: &str| -> PathBuf {
                fs::create_dir_all(dir).unwrap();
                let dst = dir.join(name);
                #[cfg(unix)]
                std::os::unix::fs::symlink(&driver, &dst).unwrap();
                #[cfg(not(unix))]
                fs::copy(&driver, &dst).unwrap();
                dst
            };

            let bin_dir = root.join("toolchain/usr/bin");
            fs::create_dir_all(root.join("toolchain/usr/lib/swift/host/plugins")).unwrap();
            let swift_bin = link_tool(&bin_dir, "swift");
            let swiftc_bin = link_tool(&bin_dir, "swiftc");

            SharedMockToolchain {
                _temp_dir: td,
                swift_bin,
                swiftc_bin,
            }
        })
    }

    /// Points `<base_dir>/module-cache` at the per-user shared SDK module cache so a real
    /// `swiftc` fixture reuses prebuilt Foundation / XCTest / Testing modules instead of
    /// rebuilding them cold. The build resolves the symlink when it canonicalizes its
    /// module-cache path. When the shared cache is unavailable, the fixture keeps its own cache.
    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    pub(crate) fn share_sdk_module_cache(base_dir: &Path) {
        fs::create_dir_all(base_dir).unwrap();
        if let Some(shared) = xcloom_test_support::shared_module_cache_dir() {
            std::os::unix::fs::symlink(shared, base_dir.join("module-cache")).unwrap();
        }
    }
}
