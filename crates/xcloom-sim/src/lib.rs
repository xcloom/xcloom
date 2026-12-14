//! Apple Simulator and physical-device automation, lifecycle leasing, and UI verification.
//!
//! Owns simulator boot/slim orchestration, multi-agent slot leasing, native accessibility
//! and HID input, resident simulator daemon, matrix sweeps, screenshot capture/diffing,
//! UX exploration, and physical-device control.
//! Does not own Xcode/Swift compilation or IPA/App Store packaging.
//! Depends on `xcloom-core`, `xcloom-edge-relay`, `xcloom-sign`, and `xcloom-sym`.

pub mod act;
#[cfg(test)]
mod act_tests;
mod actions;
pub mod assert;
#[cfg(target_os = "macos")]
#[path = "ax_macos.rs"]
pub mod ax;
#[cfg(not(target_os = "macos"))]
#[path = "ax_stub.rs"]
pub mod ax;
pub mod boot;
pub mod capture;
pub mod daemon;
pub mod device_agent_sources;
pub mod device_state;
pub mod display;
pub mod e2e;
pub mod error;
mod flow;
pub mod hit_test;
pub mod lease;
#[cfg(test)]
mod lease_tests;
pub mod logs;
pub mod matrix_probe;
pub mod native_bridge;
pub mod occlusion;
pub mod parallel_matrix;
pub mod physical_device;
pub mod png_diff;
pub mod posture;
pub mod record;
pub mod runtime_launch;
pub mod screenshot_flow;
pub mod selector;
pub mod session;
pub mod snapshot;
pub mod storekit;
pub mod telemetry;
pub mod text_ocr;
pub mod tree;
pub mod tunnel_client;
pub mod tunnel_room;
pub mod type_verify;
pub mod udid;
mod ui_capture;
pub mod ui_settings;
pub mod ux_explore;
pub mod ux_primitives;
pub mod view_inspector;

#[cfg(test)]
use anyhow::bail;
#[cfg(test)]
use std::path::Path;

#[cfg(any(target_os = "macos", test))]
pub(crate) use actions::retry_transient_simctl_launch;
pub use actions::{
    list_sim_devices, parse_xy_point, sim_install_app, sim_install_app_report, sim_launch_app,
    sim_launch_app_with_env, sim_launch_app_with_terminate, sim_open_url, sim_press_button,
    sim_press_key, sim_swipe, sim_tap, sim_tap_with, sim_type_text, sim_type_text_with,
    sim_wait_for_selector, sim_wait_for_selector_on_display, sim_wait_for_selector_report,
    SimAppRunGuard, SimInstallReport, SimWaitReport, TAP_PRESS_DWELL_SECS,
};
pub(crate) use actions::{
    sim_launch_app_no_settle, sim_press_button_axe_fallback, sim_press_button_no_settle,
    sim_press_key_axe_fallback, sim_press_key_no_settle, sim_swipe_no_settle_on_display,
    sim_tap_no_settle, sim_tap_resolved, type_text_verified_with,
};
#[cfg(target_os = "macos")]
pub(crate) use actions::{
    terminate_sim_app_if_running, TERMINATE_SETTLE_MS, TRANSIENT_LAUNCH_ESRCH_BACKOFF_MS,
};
pub use flow::{
    run_sim_flow, run_sim_flow_with_options, SimFlowOptions, SimFlowReport, SimFlowStep,
    SimStepReceipt,
};
pub use png_diff::diff_png_files;
pub(crate) use ui_capture::capture_native_ax_tree_only;
pub use ui_capture::{
    capture_sim_assert_view, capture_ui_tree, capture_ui_tree_for_display,
    capture_ui_tree_with_occlusion, capture_ui_tree_with_options, run_sim_assert, SimAssertView,
};

pub use assert::{
    evaluate_sim_assertions, render_sim_assert_human, SimAssertCheck, SimAssertReport,
    SimAssertRequest, SimAssertSpec,
};
pub use boot::{
    analyze_app_slim_requirements, analyze_app_slim_requirements_for_paths,
    apply_builtin_runtime_slim_with_daemons, apply_preboot_slim_plist_at,
    apply_preboot_slim_plist_with_daemons_at, boot_simulator_report,
    boot_simulator_report_with_plan, build_slim_profiles_catalog, classify_slim_vs_stock_rerun,
    clear_status_bar, default_sim_devices_root, default_sim_launchd_tmp_root, find_slim_category,
    is_always_protected_daemon, is_iphone_duo_device_type, is_native_devicetype_iphone,
    list_sim_devicetypes_map, override_status_bar_941, parse_lstart_to_unix_sec,
    parse_sim_boot_instance_token_from_ps, parse_sim_boot_instance_token_line,
    parse_sim_devicetypes_map, query_sim_boot_instance_token, query_sim_device_state,
    render_slim_suspect_summary_human, rerun_failed_stock_env_enabled, resolve_boot_backend,
    resolve_boot_backend_from_inputs, resolve_default_slim_plan, resolve_requested_slim_plan,
    resolve_slim_plan, restore_default_preboot_slim_plist, restore_preboot_slim_plist_at,
    run_with_slim_suspect_stock_rerun, select_shutdown_native_iphone_candidates,
    shutdown_simulator_with, sim_disabled_plist_path, sim_no_slim_env_enabled, slim_plan_source,
    split_csv_items, valid_slim_category_ids_display, AppSlimPlan, BootBackend, BootReport,
    KeptCategory, ResolvedSlimPlan, SimDeviceTypeInfo, SimDisplayTarget, SimPlatformFamily,
    SimulatorDevice, SlimCategory, SlimCategoryCatalogEntry, SlimPlanInputs, SlimPlanSource,
    SlimPlanSummary, SlimPolicy, SlimProfileFile, SlimProfilesCatalog, SlimReport,
    SlimSuspectReport, ALWAYS_PROTECTED_DAEMONS, DEFAULT_POLICY_KEEP_REASON, SIM_BOOT_BIN_ENV,
    SIM_BOOT_CMD_ENV, SIM_NO_SLIM_ENV, SLIM_CATEGORIES, SLIM_DISABLED_DAEMONS, SLIM_SIGNAL_DAEMONS,
    SLIM_SUSPECT_LABEL,
};
pub use capture::{
    build_simctl_enumerate_args, build_simctl_screenshot_args, capture_duo_dual_screenshots,
    capture_launch_baseline, capture_screenshot_png_bytes,
    capture_screenshot_png_bytes_for_display, capture_screenshot_rgba_for_display,
    capture_sim_screenshot, capture_sim_screenshot_for_device, capture_simctl_image_bytes,
    classify_frame_content, derive_duo_inner_screenshot_path, enumerate_sim_displays,
    is_app_ui_ready_tree, is_near_uniform_frame, is_removable_volume_path, is_springboard_ax_root,
    is_transient_screenshot_surface_timeout, require_booted_screenshot_target,
    resolve_app_bundle_id, resolve_simctl_binary, screenshot_deadline, settle_after_action,
    sim_capture_staging_dir, wait_for_launched_app, wait_for_screen_change, wait_for_screen_settle,
    wait_for_screen_settle_with_policy, wait_until_screen_settles, write_capture_file,
    AxLayoutSignature, FrameContentVerdict, LaunchBaseline, LaunchWait, LaunchedApp, ScreenSettle,
    ScreenSettleMode, SettleGate, SettlePolicy, SimScreenshotError, SimScreenshotReport,
    SimScreenshotRequest, ACTION_SETTLE_QUIET_MS, ENV_SCREENSHOT_TIMEOUT_MS,
    LAUNCH_SCREENSHOT_SETTLE_MS, LAUNCH_SETTLE_QUIET_MS, SCREENSHOT_SETTLE_MS, SCREENSHOT_TIMEOUT,
    SIMULATOR_NOT_BOOTED, SWIPE_SETTLE_MAX_WAIT_MS, SWIPE_SETTLE_QUIET_MS,
};
pub use daemon::{
    default_daemon_idle_secs, default_daemon_socket_path, serve_sim_daemon, should_fallback_to_axe,
    should_retry_daemon_call, BootTokenQuery, DaemonActionResult, DaemonAfterSnapshot,
    DaemonLaunchResult, DaemonRequest, DaemonResponse, DaemonRpcError, DaemonScreenshotResult,
    DaemonSendStage, DaemonSettleResult, DaemonSimSessionBackend, DaemonSnapshotResult,
    DaemonStatus, HidGestureError, NativeHidPool, SimDaemonClient, SimDaemonState,
    DEFAULT_DAEMON_IDLE_SECS, ENV_SIM_DAEMON_IDLE_SECS, ENV_SIM_DAEMON_SOCK,
};
pub use e2e::{
    convert_maestro_yaml_str, discover_e2e_flow_files, import_maestro_path, load_e2e_flow_file,
    parse_e2e_flow_yaml, render_e2e_report_human, render_maestro_migration_human, run_e2e_path,
    run_e2e_path_with_driver, ConvertedMaestroFlow, DaemonE2eDriver, E2eAssertStep, E2eAwaitStep,
    E2eDiffUiStep, E2eDriver, E2eFlowReport, E2eFlowSpec, E2eLaunchStep, E2eRunOptions,
    E2eRunReport, E2eScreenshotStep, E2eScrollStep, E2eStep, E2eStepReport, E2eSwipeStep,
    E2eTapStep, E2eTypeStep, MaestroMigrationReport, ManualMigrationItem, MigratedFlowSummary,
};
pub use lease::{
    count_active_xcloom_booted_sims, default_lease_owner_pid, generate_lease_id,
    hardware_adaptive_slim_cap_for_ram_gb, lease_simulator, lease_simulator_request,
    lease_simulator_with, lease_simulator_with_budget, lease_simulator_with_budget_and_clock,
    lease_simulator_with_cap, list_active_boot_slots_in_dir, list_active_leases, list_lease_views,
    max_concurrent_sims_from_env, may_use, query_host_memory_bytes, reap_dead_boot_slots_in_dir,
    reap_expired_leases_once, release_external_sim_lease, release_lease_report,
    release_lease_report_forced, remove_guard_record_if_matching, renew_lease,
    resolve_sim_pool_budget, resolve_sim_pool_budget_from_inputs, run_reap_daemon,
    run_sim_lease_cleanup, run_sim_lease_helper_argv, select_shutdown_candidates_for_query,
    sim_boot_weight, sim_lease_cleanup_argv, sim_lease_lock_dir, sim_slot_weight_thirds,
    try_acquire_boot_slot_in_dir, validate_lease_udid, weighted_active_xcloom_slots_thirds,
    ActiveBootSlot, BootSlotGuard, Caller, Decision, ExternalSimLease, GuardedLease, HeldLease,
    LeaseRequest, LeaseState, LeaseToken, LeaseWaitClock, ReleaseOutcome, SimLease,
    SimLeaseCleanupArgs, SimLeaseFileLock, SimLeaseGuard, SimLeaseLockAttempt, SimLeaseStatePhase,
    SimLeaseTarget, SimLeaseView, SimPoolBudget, SimPoolBudgetSource, SystemLeaseClock,
    DEFAULT_MAX_CONCURRENT_BOOTS, DEFAULT_MAX_CONCURRENT_SIMS, ENV_MAX_CONCURRENT_BOOTS,
    ENV_MAX_CONCURRENT_SIMS, SLIM_BOOT_WEIGHT, SLIM_SLOT_WEIGHT_THIRDS, STOCK_BOOT_WEIGHT,
    STOCK_SLOT_WEIGHT_THIRDS,
};
pub use logs::{
    build_sim_log_args, build_sim_log_predicate, build_sim_log_stream_args,
    escape_predicate_string, fetch_sim_logs_snapshot, is_apple_framework_noise,
    parse_and_filter_unified_logs, parse_unified_log_ndjson_line, render_logs_human,
    validate_since_spec, CollapsedLogEntry, FilteredLogsResult, LogFilterOptions, LogLevel,
    StructuredLogEntry, APPLE_NOISE_SUBSYSTEMS, DEFAULT_LOG_MAX_LINES, DEFAULT_LOG_SINCE_SPEC,
};
pub use matrix_probe::{
    apply_ocr_truncation_findings, check_device_queries, choose_compact_runtime,
    choose_runtime_for_device_query, default_duo_four_cell_matrix, default_four_cell_matrix,
    discover_sim_matrix_probe_endpoint, duo_matrix_cell, ensure_matrix_probe_dylib,
    ensure_matrix_probe_dylib_in_dir, format_device_type_short_name,
    group_matrix_cells_by_content_size, is_compact_device_type,
    matrix_dynamic_type_to_simctl_content_size, matrix_dynamic_type_to_uikit_category,
    parse_ios_runtimes_json, plan_cell_captures, retain_app_findings, run_matrix_sweep,
    runtime_device_type, simctl_content_size_to_uikit_category, simulator_display_name,
    unknown_device_query, CompactSimulator, CompactSimulatorInfo, MatrixAccessibilityActReceipt,
    MatrixApplyReceipt, MatrixCapturePolicy, MatrixCellCapture, MatrixCellSpec,
    MatrixElementCounts, MatrixHitElement, MatrixLayoutFinding, MatrixProbeClient,
    MatrixProbeDiscovery, MatrixProbeEndpoint, MatrixRawCellCapture, MatrixRect, MatrixScreenInfo,
    MatrixSweep, MatrixSweepOptions, MatrixWindowGeometry, SimContentSizeGuard, SimRuntimeInfo,
    COMPACT_DEVICE_CLASS, COMPACT_DEVICE_TYPES, COMPACT_SIMULATOR_NAME, DEFAULT_MATRIX_SETTLE_MS,
    DUO_MATRIX_CELL_IDS, MATRIX_PROBE_DISCOVERY_FILENAME, MATRIX_SETTLE_QUIET_MS,
    XCLOOM_MATRIX_PROBE_OBJC,
};
pub use native_bridge::{
    ensure_apple_bridge_binary, iphone_duo_display_geometry, macos_capture_ui_tree,
    macos_screenshot_window, macos_tap, macos_type_text, probe_bridge_doctor, run_sim_hid_batch,
    shutdown_apple_bridge_daemon, BridgeDoctorStatus, DuoDisplayGeometry, MacOsTarget,
    SimBatchStep,
};
pub use parallel_matrix::{
    execute_parallel_matrix_shards, execute_parallel_matrix_shards_with_cancel,
    plan_parallel_matrix, MatrixShardRunner, MatrixStateExecution, MatrixStateShard,
    ParallelMatrixOutcome, ParallelMatrixPlan, ParallelMatrixPlanInput, ParallelMatrixTelemetry,
    DEFAULT_MAX_EFFECTIVE_WEIGHT, DEFAULT_MAX_HOST_LOAD, DEFAULT_MAX_PARALLEL_WORKERS,
    SLIM_EFFECTIVE_WEIGHT, STOCK_EFFECTIVE_WEIGHT,
};
pub use physical_device::{
    build_devicectl_launch_command, compile_and_sign_device_hot_patch,
    compile_ios_dev_overlay_dylib, compile_ios_hot_kernel_dylib, compile_ios_hot_runtime_dylibs,
    compile_swift_primary_object_in_module, device_hot_reload_host_flags, device_install_app,
    device_launch_app, device_launch_app_with_env, device_pull_crashes, device_terminate_app,
    export_device_hot_agent, export_xctest_runner_project, hot_reload_device_patch,
    list_physical_devices, list_physical_devices_within, module_context_secondaries,
    render_wireframe_png, resolve_physical_device_id, select_physical_device_id_from_list,
    split_swift_compile_and_link_flags, validate_device_hot_patch_swiftc_flags,
    write_device_app_hot_agent_swift, CompiledDeviceHotAgentDylib, DeviceActRequest,
    DeviceActResponse, DeviceHotPatchOptions, DeviceHotReloadReceipt, DeviceInstallReceipt,
    DeviceLaunchReceipt, DeviceReloadDylibResponse, DeviceRunnerClient, DeviceScreenshot,
    ExportedHotAgent, ExportedRunnerProject, PhysicalDevice, RunnerStatus, SignedDeviceHotPatch,
    SwiftPrimaryObjectCompile, XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT,
    XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C, XCLOOM_DEVICE_HOT_REBIND_C,
    XCLOOM_DEV_OVERLAY_BOOTSTRAP_C, XCLOOM_DEV_OVERLAY_DYLIB_NAME, XCLOOM_DEV_OVERLAY_SWIFT,
    XCLOOM_HOT_KERNEL_DYLIB_NAME, XCLOOM_HOT_KERNEL_SWIFT,
};
pub use posture::{
    build_devicectl_orientation_args, capture_duo_dual_screenshots_with_unfold,
    classify_hinge_posture, displays_output_indicates_foldable, sim_fold, sim_rotate_orientation,
    sim_set_hinge_angle, sim_unfold, validate_hinge_angle, SimHingeReport, SimOrientation,
    SimRotateReport, DEFAULT_HINGE_SETTLE_MS,
};
pub use record::{
    build_ffmpeg_cfr_args, build_simctl_record_video_args, discover_ffmpeg_binary,
    validate_record_options, SimVideoRecordOptions, SimVideoRecordReport, SimVideoRecorder,
};
pub use runtime_launch::{
    build_location_watchdog_spec, build_simctl_launch_env, cleanup_stale_probe_temp_files,
    clear_stale_sim_location_if_dirty, compile_ios_simulator_dylib,
    compile_ios_simulator_dylib_with_libraries, compile_ios_simulator_objc_dylib,
    detect_dyld_load_error, ensure_cached_ios_simulator_objc_dylib,
    get_simulator_app_data_container, has_dirty_sim_location_marker, host_simulator_arch,
    hydrate_container_dir, hydrate_simulator_app_container, is_launch_signal_cancelled,
    is_native_xcode_iphone_name, launch_instrumented_sim_app,
    launch_instrumented_sim_app_cancellable, launch_instrumented_sim_app_with_terminate,
    mark_sim_location_dirty, mark_sim_location_dirty_with_pid, parse_lipo_archs_contains_host,
    parse_otool_build_version, parse_simctl_launched_pid, pick_shutdown_iphone_simulator,
    read_dirty_sim_location_marker, remove_dirty_sim_location_marker,
    select_shutdown_iphone_simulator, select_shutdown_iphone_simulators,
    sim_dirty_location_marker_path, simctl_location_clear, simctl_location_set_cancellable,
    simctl_privacy_cancellable, simctl_privacy_grant_location_cancellable,
    simctl_push_apns_cancellable, validate_explicit_sim_udid,
    validate_simulator_data_container_path, verify_ios_simulator_dylib_file,
    verify_otool_ios_simulator_platform, verify_sim_app_installed, CompiledSimDylib,
    DirtySimLocationMarker, HydrationCounts, HydrationReport, MachOBuildPlatform,
    MachOBuildVersion, SimBootGuard, SimInstrumentedLaunchSpec, SimLaunchResult, SimLiveLaunch,
    SimLiveReadyState, SimLocationGuard,
};
pub use session::{
    BootedSimInfo, LumaHash16x16, SessionInvalidationReason, SettleMode, SettleReceipt,
    SimGestureReceipt, SimSession, SimSessionBackend, SimSessionFrame, SimSessionGesture,
    SimSessionManager, SystemSimSessionBackend, DEFAULT_SESSION_IDLE_TIMEOUT,
};
pub use snapshot::{
    apply_seed_snapshot, cow_namespace_leaf, default_ux_cow_snapshots_root, delete_app_snapshot,
    list_app_snapshots, render_snapshot_list_table, resolve_cow_snapshot_store_dir,
    restore_container_snapshot, restore_sim_app_snapshot, save_container_snapshot,
    save_sim_app_snapshot, sim_keychain_dir_from_container, sim_volume_anchor_for_app,
    sweep_dead_ux_explore_cow_dirs, validate_snapshot_name, write_cow_owner_pid,
    CowSnapshotStoreResolution, RestoreContainerSnapshotOptions, RestoreSimSnapshotOptions,
    RestoreSnapshotReport, SaveContainerSnapshotOptions, SaveSimSnapshotOptions,
    SimSnapshotListReport, SimSnapshotMeta, SimSnapshotStore, COW_OWNER_PID_FILENAME,
    ENV_SIM_SNAPSHOT_DIR, KEYCHAIN_DB_FILES, MAX_SNAPSHOT_NAME_LEN, SNAPSHOT_MANIFEST_FILENAME,
};
pub use telemetry::{
    diff_ui_trees, ips_matches_udid, scan_and_parse_ips_crashes_in_dir_for_udid,
    sim_act_with_telemetry, sim_recent_crashes, sim_recent_crashes_for_udid, sim_recent_logs,
    ActionOutcome, ActionTelemetry, SimActOptions, SimActionKind, SymbolicatedCrashSummary,
    TreeDiffSummary, UI_HITCH_THRESHOLD_MS,
};
pub use tree::{
    format_agent_snapshot, format_compact_tree as render_compact_ui_tree,
    is_private_uikit_chrome_name, is_ref_selector, is_sane_ax_frame, load_tree_cache_at,
    load_tree_cache_for_display_with_age, load_tree_cache_with_age_at, normalize_sim_button,
    parse_ax_json_to_snapshot_with_options, resolve_hid_keycode, save_tree_cache_at,
    save_tree_cache_for_display, save_tree_cache_for_display_with_boot_token,
    save_tree_cache_with_boot_token_at, tree_cache_key_for_display, try_load_tree_cache_with_ttl,
    LoadedTreeCache, UiElementNode, UiNode, UiTreeFilterOptions, UiTreeSnapshot,
    DEFAULT_TREE_CACHE_TTL,
};
pub use tunnel_client::{
    tunnel_hot_reload_dylib, EdgeTunnelHostClient, EdgeTunnelPairPayload, TunnelDeviceAck,
    TunnelHotReloadReceipt, TunnelPayloadKind, TunnelPushMetrics,
};
pub use udid::{validate_sim_udid, validate_strict_sim_udid, SimUdid};
pub use ui_settings::{
    parse_appearance, parse_content_size, sim_set_ui, SimUiReport, SimUiSettings, CONTENT_SIZES,
};
pub use ux_explore::{
    audit_ux_tree, audit_ux_tree_with_occlusion, ax_application_name, classify_action_safety,
    compute_state_fingerprint, compute_state_fingerprint_with_occlusion, escape_html,
    extract_actionable_candidates, extract_actionable_candidates_with_occlusion,
    generate_ux_report, is_system_scroll_bar, normalize_dynamic_text, run_ux_explore,
    run_ux_explore_with_backend, run_ux_explore_with_backend_and_cancel,
    run_ux_explore_with_cancel, run_ux_session_backtrack, run_ux_session_checkpoint,
    run_ux_session_start, run_ux_session_status, run_ux_session_step, run_ux_session_stop,
    screen_has_system_permission_prompt, scrub_foreign_host_paths, serialize_json_for_html_script,
    ux_pattern_matches, ux_session_backtrack, ux_session_checkpoint, ux_session_start,
    ux_session_status, ux_session_step, ux_session_stop, validate_explore_budgets,
    validate_ux_checkpoint_name, validate_ux_report_output_path, validate_ux_repro_pack_path,
    validate_ux_session_dir, verify_ux_repro_pack, verify_ux_repro_pack_result, ActionSafety,
    LiveSimExploreBackend, UxActionCandidate, UxBackendTapReceipt, UxBudgetStatus, UxCowStats,
    UxExploreBackend, UxExploreEdge, UxExploreGraph, UxExploreOptions, UxExploreStrategy,
    UxExploreSummary, UxFeelProbeStatus, UxFinding, UxForegroundStatus, UxReplayStep,
    UxReportOptions, UxReportResult, UxReproPackEntry, UxReproPackManifest,
    UxSessionBacktrackEvent, UxSessionBacktrackResult, UxSessionCheckpointMeta,
    UxSessionCheckpointResult, UxSessionElementBrief, UxSessionRecord, UxSessionStartOptions,
    UxSessionState, UxSessionStatusResult, UxSessionStepAction, UxSessionStepResult,
    UxSessionStopResult, UxSessionTreeSummary, UxSharedStateIsolation, UxSkippedAction,
    UxSnapshotSaveReceipt, UxStateNode, UxVariantCheck, UxVariantKind, UxVerifyPackResult,
    DEFAULT_DESTRUCTIVE_PATTERNS, MAX_REPRO_PACK_COMPRESSED_BYTES,
    MAX_REPRO_PACK_UNCOMPRESSED_BYTES, UX_DEAD_TAP_MAX_MISMATCH_PCT, UX_DUO_CREASE_WIDTH_PT,
    UX_MAX_VARIANT_NODES, UX_MIN_HIG_TAP_TARGET_PT, UX_REPORT_SCHEMA_VERSION, UX_REPRO_PACK_FORMAT,
    UX_SESSION_ROOT_SNAPSHOT, UX_SESSION_SCHEMA_VERSION,
};
pub use ux_primitives::{
    filter_and_enrich_sim_list, haversine_meters, interpolate_route_steps,
    list_sim_devices_filtered, normalize_locale_and_region, parse_capture_manifest_file,
    parse_lat_lon, parse_route_file, parse_route_str, resolve_capture_shot_path, run_sim_capture,
    sim_location_clear, sim_location_route, sim_location_set, sim_open_url_report, sim_privacy,
    sim_push_apns, sim_set_locale, validate_apns_payload_file, validate_privacy_action,
    validate_privacy_service, LocationWaypoint, SimCaptureManifest, SimCaptureOptions,
    SimCaptureReport, SimCaptureShotResult, SimCaptureShotSpec, SimListEntry, SimListFilter,
    SimListReport, SimLocaleReport, SimLocationReport, SimOpenUrlReport, SimPrivacyReport,
    SimPushReport, MAX_APNS_PAYLOAD_BYTES, MAX_ROUTE_STEPS, SIM_PRIVACY_SERVICES,
};
pub use view_inspector::{
    discover_view_inspector_endpoint, ensure_view_inspector_dylib,
    ensure_view_inspector_dylib_in_dir, launch_app_with_view_inspector,
    merge_ax_and_inspector_snapshot, InspectorHierarchy, InspectorTapReceipt, InspectorViewNode,
    ViewInspectorClient, ViewInspectorDiscovery, ViewInspectorEndpoint, ViewInspectorLaunchReceipt,
    VIEW_INSPECTOR_DISCOVERY_FILENAME, XCLOOM_VIEW_INSPECTOR_OBJC,
};
pub use xcloom_core::edge_tunnel::{PersistedChunkBinding, TunnelSessionStateSnapshot};

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
