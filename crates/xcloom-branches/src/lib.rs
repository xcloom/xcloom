//! On-device branch bundle packaging, hot-switch safety, and reversible runtime sandboxes.
//!
//! Owns the `.xcbr` content-addressed branch bundle format, switch-gear classification,
//! SwiftUI opaque-body/source-tag staging, and per-branch sandbox runtime compilation.
//! Does not own build orchestration, code signing, or simulator leasing.
//! Depends on `xcloom-core`.

pub mod bundle_store;
pub mod device_switch;
pub mod opaque_thunk;
pub mod reversible_runtime;

pub use bundle_store::{
    open_branch_bundle, seal_branch_bundle, sha256_hex, voice_pin_audio_extension,
    BeforeAfterPreviewHashes, BranchManifest, LiveActivityStatus, NormalizedRect, OpenedXcbrBundle,
    PreviewHashPair, VoicePinAnnotation, XcbrChunkStore, XcbrDedupStats, XcbrExpectation, XcbrKey,
    XcbrSealResult, XCBR_CHUNK_SIZE, XCBR_MAGIC, XCBR_VERSION,
};
pub use device_switch::{
    build_switch_branch_command, find_switch_branch_ack, normalize_api_rewrite_hosts,
    normalize_lc_uuid, SwitchBranchAck, SwitchBranchCommand, SwitchBranchOutcome, SwitchBranchSpec,
    ACK_KIND_BRANCH_NEEDS_FULL_OTA, ACK_KIND_BRANCH_SWITCHED, BASELINE_BRANCH_ID,
    SWITCH_BRANCH_CMD,
};
pub use opaque_thunk::{
    classify_branch_switch_gear, evaluate_branch_switch_safety, format_xcloom_source_tag,
    parse_xcloom_source_tag, rewrite_swiftui_opaque_bodies,
    rewrite_swiftui_source_tags_line_preserving, stage_swift_with_dev_source_tags,
    stage_swift_with_opaque_body_erasure, BranchFileDiff, BranchSwitchSafety, OpaqueBodyRewrite,
    SourceTagSite, SourceTaggedBodyRewrite, SwitchGear, BINARY_CONTENT_PREFIX,
    XCLOOM_SOURCE_TAG_PREFIX,
};
pub use reversible_runtime::{
    compile_branch_runtime_dylib, compile_branch_runtime_dylib_for_platform,
    ensure_disjoint_directories, BranchSandboxManager, BranchSandboxProvision,
    XCLOOM_BRANCH_RUNTIME_C,
};
