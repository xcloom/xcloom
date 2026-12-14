//! Cross-worktree compilation-cache orchestration for `xcloom build --local`.
//!
//! Several git worktrees of one app (one per coding agent) build on the same Mac. Each worktree
//! keeps a private DerivedData (no clobbering), while everything that can be shared is shared:
//!
//! * the embedded LLVM CAS (`cas-l1`), with cache keys made worktree-independent by mapping the
//!   worktree root and DerivedData root (in every spelling the toolchain may see, e.g. both
//!   `/private/tmp/..` and `/tmp/..`) to the fixed virtual roots `/^wt` and `/^dd`;
//! * SDK explicit modules, the SDK stat cache and the implicit module cache;
//! * SwiftPM checkouts, seeded copy-on-write from a store keyed by `Package.resolved` content;
//! * a stable build environment, so per-session variables do not invalidate link/signing tasks.
//!
//! Every knob has an environment override (see the `ENV_*` constants) and every decision is
//! reported back in the build JSON (`cache_setup`) so a slow build can be explained.

mod gc;
mod policy;
mod session;
mod spm;

#[cfg(test)]
mod tests;

pub(crate) use gc::global_direct_cas_dir;
pub use gc::{
    activity_lock_path, client_direct_cas_roots, collect_orphan_derived_data, gc_direct_cas_at,
    mark_derived_data_owner, maybe_auto_gc, stable_cas_socket, ActivityLock, DirectCasGcStats,
    AUTO_GC_INTERVAL,
};
pub use policy::{
    coverage_or_test_reason, env_fingerprint, path_spellings, plan_local_cache, plugin_cas_path,
    prefix_mappings, shared_xcode_dir, stable_build_env, write_lldb_source_map, CachePolicy,
    LocalCacheInputs, LocalCachePlan, PrefixMapMode, DEFAULT_CAS_MAX_AGE_DAYS, DEFAULT_CAS_MAX_GB,
    ENV_BUILD_ENV, ENV_BUILD_ENV_PASS, ENV_CAS_MAX_AGE_DAYS, ENV_CAS_MAX_GB, ENV_FIX_PRIORS,
    ENV_PREFIX_MAP, ENV_SHARED_MODULES, ENV_SHARED_SPM, VIRTUAL_DERIVED_DATA_ROOT,
    VIRTUAL_WORKTREE_ROOT,
};
pub use session::LocalCacheSession;
#[cfg(test)]
pub(crate) use session::CHILD_PROCESS_GATE;
pub use spm::{
    clear_source_packages_marker, expected_spm_snapshot_key, is_complete_spm_snapshot,
    mark_source_packages_verified, package_resolved_path, publish_source_packages,
    publish_source_packages_dir_for_key, seed_source_packages, source_packages_matches_key,
    spm_snapshot_key, spm_store_dir, standalone_spm_package_resolved_path, MAX_SPM_SNAPSHOTS,
};
