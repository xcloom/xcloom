//! Multi-variant UI preview workspace, visual diffing, and interactive canvas server.
//!
//! Owns the variant DAG workspace, `diff-ui` baseline and PR comment pipelines,
//! layout/feel audits, live frame streaming, and hot-reload host coordination.
//! Does not own low-level simulator primitives or App Store packaging.
//! Depends on `xcloom-branches`, `xcloom-core`, `xcloom-direct`, `xcloom-feel`, `xcloom-repro`, `xcloom-sandbox`, `xcloom-sign`, `xcloom-sim`, and `xcloom-xray`.

pub mod agent_dylib;
pub mod dag;
pub mod diff_ui;
pub mod diff_ui_baseline;
pub mod diff_ui_pr;
pub mod direct_bridge;
pub mod engine_routes;
pub mod feel_gate;
pub mod gesture_broadcast;
pub mod host_pool;
pub mod hot_reload;
pub mod layout_audit;
pub mod live_stream;
pub mod matrix_act;
pub mod modifiers;
pub mod motion_video;
pub mod server;
pub mod web_ui;

pub use agent_dylib::{
    agent_target_triple, default_hot_agent_cache_dir, ensure_hot_agent_dylib,
    ensure_hot_agent_dylib_in_dir, hot_agent_dylib_filename, hot_agent_injection_env,
    hot_agent_injection_env_with_token, normalize_agent_arch, DEFAULT_HOT_AGENT_PORT,
    XCLOOM_HOT_AGENT_BOOTSTRAP_C,
};
pub use dag::{
    discover_app_screens, resolve_confined_worktree_path, validate_node_id, BranchAxis,
    CanvasEvent, CanvasGraph, CanvasNodeRect, CanvasWorkspace, CapturedFrameMeta, DiffStat,
    DiscoveredAppScreen, ForkBase, FrameNode, MotionFrameMeta, NoLayoutEvidence,
    NodeComparisonReport, NodeEnvProfile, NodePinComment, NodePreviewState, NodeTelemetryHud,
    NodeVersionEntry, PrEvidenceBundle, PreparedVariantRun, ProjectProbe, PromoteResult,
    VariantRunOutcome, MACOS_PREVIEW_HOST_KIND, POPULATE_SCREEN_LIMIT,
};
pub use diff_ui::{
    annotation_rects_from_matrix_findings, assemble_diff_ui_report, compare_png_frames,
    compare_png_frames_with_masks, compose_diff_ui_matrix_png, diff_binary_sizes,
    diff_feel_metrics, diff_layout_audits, extract_issue_annotation_rect, parse_diff_ui_range,
    render_diff_ui_markdown, validate_diff_ui_git_ref, BinarySizeDeltaReport, BinarySizeSnapshot,
    ComponentSizeDelta, DiffRangeKind, DiffUiAssembleInput, DiffUiBudgets, DiffUiRefRange,
    DiffUiReport, DiffUiStateInput, DiffUiStateReport, DiffUiVerdict, DiffUiWorktreePair,
    FeelDeltaReport, FeelSnapshot, IssueAnnotationRect, LayoutRegressionDiff, PixelDiffOptions,
    StateDiffCompositeInput, StateVisualDiff, DEFAULT_DIFF_UI_MAX_CHANGED_PCT,
    DEFAULT_PIXEL_THRESHOLD, DIFF_UI_MASK_BORDER_RGBA, DIFF_UI_PANEL_GAP_PX,
    DIFF_UI_PANEL_HEADER_PX, DIFF_UI_PANEL_PAD_PX,
};
pub use diff_ui_baseline::{
    discover_baseline_config, expand_baseline_preset, load_baseline_config,
    render_default_baseline_template, DiffUiBaselineConfig, IgnoreRegionRect, ResolvedIgnoreRegion,
    ResolvedStateBaseline, StateBaselineOverride, DIFF_UI_BASELINE_FILENAME,
    DIFF_UI_BASELINE_SCHEMA_VERSION, KNOWN_BASELINE_PRESETS, MAX_BASELINE_CONFIG_BYTES,
    PRESET_IOS_HOME_INDICATOR, PRESET_IOS_STATUS_BAR,
};
pub use diff_ui_pr::{
    find_matching_pr_comment, format_pr_comment_marker, parse_gh_issue_comments_json,
    render_pr_comment_body, upsert_github_pr_comment, validate_gh_repo, validate_pr_scheme_name,
    ExistingPrComment, PrCommentRenderOptions, PrCommentUpsertAction, PrCommentUpsertOptions,
    PrCommentUpsertReport, DIFF_UI_PR_COMMENT_MARKER, DIFF_UI_PR_SCHEME_MARKER_PREFIX,
    GITHUB_PR_COMMENT_MAX_CHARS,
};
pub use direct_bridge::{
    canvas_direct_cas_dir, canvas_node_direct_work_dir, detect_direct_macos_eligibility,
    parse_canvas_build_platform, run_direct_macos_build, try_compile_canvas_hot_patch_via_direct,
    CanvasDirectEligibility, CanvasNodeBuildSummary, CanvasNodeDirectBuildOutcome,
    CanvasNodeDirectBuildRequest, PreparedDirectNodeBuild,
};
pub use feel_gate::{
    evaluate_node_feel, format_feel_gate_rejection, CanvasNodeFeelSummary, NodeFeelEvaluateRequest,
    NodeFeelEvaluateResponse,
};
pub use gesture_broadcast::{
    annotate_hit_mismatches, compose_and_persist_broadcast_strip, read_latest_broadcast_strip_png,
    resolve_node_broadcast_target, BroadcastHitElement, BroadcastNodeReceipt,
    GestureBroadcastRequest, GestureBroadcastResponse, DEFAULT_BROADCAST_ALIGN_DELAY_MS,
};
pub use host_pool::{
    synthesize_preview_harness_swift, EvictedHostSummary, HostPoolManager, ManagedHostHandle,
    DEFAULT_MAX_WARM_HOSTS,
};
pub use hot_reload::{
    check_zero_rebound_warning, compile_hot_patch, detect_stored_property_layout_change,
    discover_module_swift_sources, extract_mirrored_swift_flags, hot_reload_host_flags,
    lookup_hot_agent_token, push_compiled_hot_patch_via_tunnel, register_hot_agent_token,
    resolve_hot_agent_token, try_compile_hot_patch, try_compile_hot_patch_with_module_sources,
    tunnel_hot_reload_dylib, unregister_hot_agent_token, validate_extra_swift_flags,
    EdgeTunnelHostClient, EdgeTunnelPairPayload, HotPatchCompileRequest, HotPatchCompileResult,
    HotPatchOutcome, StoredLayoutCheck, TunnelDeviceAck, TunnelHotReloadReceipt, TunnelPayloadKind,
    TunnelPushMetrics, XCLOOM_HOT_AGENT_SWIFT, XCLOOM_HOT_REBIND_C,
};
pub use layout_audit::{
    audit_node_layout, LayoutAuditIssue, LayoutAuditReport, DUO_CREASE_WIDTH_PT, FRAME_HITCH,
    HIG_TAP_TARGET_TOO_SMALL, HITCH_BUDGET_MS, MIN_HIG_TAP_TARGET_PT, SIBLING_OVERLAP,
    TEXT_TRUNCATION, VIEWPORT_OVERFLOW,
};
pub use live_stream::{
    capture_node_multi_surface, capture_simctl_frame_offscreen, dispatch_simulator_gesture,
    format_chunked_binary_frame, format_mjpeg_part, load_node_surfaces_manifest, locate_axe_binary,
    map_gesture_to_simulator_points, read_node_surface_png, spawn_axe_mjpeg_stream,
    CaptureSurfacesRequest, GestureDispatchResult, GestureKind, KillChildOnDrop,
    LiveStreamCoordinator, LiveStreamLease, LiveStreamStatus, MappedSimulatorGesture,
    MjpegFrameScanner, NodeGestureRequest, StreamFocusChange, CHUNKED_FRAME_MAGIC,
    CHUNKED_FRAME_VERSION, DEFAULT_STREAM_JPEG_QUALITY, DEFAULT_STREAM_TARGET_HZ,
    MAX_LIVE_FRAME_BYTES, MAX_STREAM_TARGET_HZ, MAX_SURFACE_PNG_BYTES, MEDIA_KIND_JPEG,
    MEDIA_KIND_PNG, MJPEG_BOUNDARY,
};
pub use matrix_act::{
    finalize_and_persist_matrix_capture, load_persisted_matrix_hashes,
    read_node_matrix_composite_png, resolve_requested_matrix_cells, MatrixActRequest,
    MatrixActResponse, MatrixActionSpec, MatrixCellReport, MATRIX_CELL_GAP_PX,
    MATRIX_HEADER_HEIGHT_PX, MATRIX_OUTER_PAD_PX,
};
pub use modifiers::{
    parse_swiftui_modifiers, rewrite_swiftui_modifier, ModifierKind, ModifierRewriteRequest,
    SwiftUiModifier,
};
pub use motion_video::{
    ensure_simulator_is_booted, evaluate_range_header, format_lock_recovery_hint,
    parse_single_byte_range, read_motion_video_slice, read_node_record_lock_warning,
    read_regular_file_nofollow_bounded, record_sim_motion_clip, record_sim_motion_clip_with_cancel,
    validate_explicit_simulator_udid, validate_mp4_bytes, validate_record_duration_secs,
    validate_recorded_clip_completeness, CancelOnDrop, MotionCancelGuard, MotionRecordCancel,
    MotionVideoError, MotionVideoSlice, NodeMotionVideo, ParsedMp4Metadata, RecordLockWarning,
    MAX_MOTION_VIDEO_BYTES, MAX_MOTION_VIDEO_HTTP_BODY_BYTES, MAX_RECORD_DURATION_SECS,
    MIN_RECORD_DURATION_SECS, MOTION_VIDEO_FILENAME, RECORD_LOCK_WARNING_FILENAME,
};
pub use server::{
    build_canvas_router, default_canvas_bind_addr, serve_canvas, serve_canvas_with_state,
    AddPinCommentRequest, CanvasServerState, CompareNodesQuery, FanoutNodeRequest, ForkNodeRequest,
    InitCanvasRequest, InspectModifiersQuery, NodeActRequest, NodePatchRequest, NodePatchResponse,
    PatchNodeMetaRequest, PromoteNodeRequest, RestoreNodeVersionRequest,
    RewriteNodeModifierHttpRequest, SpawnVariantsRequest, DEFAULT_CANVAS_PORT,
};
pub use web_ui::{render_preview_html, CANVAS_INDEX_HTML, CANVAS_PREVIEW_HTML_TEMPLATE};
pub use xcloom_core::diagnostics::CompilerDiagnostic;
