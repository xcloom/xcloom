//! Cross-platform Apple framework detection, trusted post-`env_clear()` build
//! environment resolution, deterministic pre-build step planning/execution,
//! and content-addressed APFS `clonefile(2)` dependency snapshot storage.

pub mod dep_snapshot;
pub mod detect;
pub mod env_resolver;
pub mod prepare;

pub use dep_snapshot::{
    compute_project_snapshot_keys, compute_snapshot_key, compute_snapshot_key_v2,
    compute_tree_stat_signature, read_snapshot_stamp, verify_snapshot_stamp,
    verify_snapshot_stamp_with_store, DepKind, DepSnapshotKey, DepSnapshotManifest,
    DepSnapshotStamp, DepSnapshotStore, GcReport, ProjectSnapshotKeys, RestoreOutcome,
    SnapshotCaptureOutcome, SnapshotError, SnapshotKeyInputs, STAMP_FILE_NAME,
};
pub use detect::{
    detect_project, detect_project_for_container, DetectError, FrameworkKind, JsPackageManager,
    MissingPrerequisite, ProjectDetection,
};
pub use env_resolver::{
    derive_env_tag_from_resolved_env, derive_env_tag_from_resolved_env_for_arch, resolve_build_env,
    EnvResolution, EnvResolverConfig, MissingTool, ResolvedBuildEnv, ToolVersionMismatch,
};
pub use prepare::{
    execute_prepare, plan_prepare, plan_prepare_with_env, PrepareConfig, PrepareError,
    PrepareExecConfig, PrepareOutcome, PreparePlan, PrepareStep, PrepareStepKind,
    PrepareTrustPolicy, StepExecution, StepFailureDetail, StepTimeoutDetail,
    DEFAULT_KMP_APPLE_FRAMEWORK_TASK, DEFAULT_PREPARE_STEP_TIMEOUT_SECS,
};
