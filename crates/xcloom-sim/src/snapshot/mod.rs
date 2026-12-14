//! APFS `clonefile(2)` simulator app-state snapshot clone engine.
//!
//! Captures and restores an iOS/tvOS/watchOS/visionOS Simulator application's data
//! container (excluding volatile `tmp/` by default) and optional simulator Keychain
//! SQLite databases (`keychain-2-debug.db{,-wal,-shm}`), using copy-on-write APFS
//! `clonefile(2)` on macOS with a recursive copy fallback across volumes or on Linux.
//!
//! Restores verify manifest metadata, strict zero-symlink path confinement, and a
//! deterministic SHA-256 content digest before cloning into a sibling staging directory
//! and performing an atomic swap with backup and automatic rollback on failure.

mod cow;
mod save_restore;
mod store;

#[cfg(test)]
#[path = "../snapshot_tests.rs"]
mod tests;

pub use cow::{
    cow_namespace_leaf, default_ux_cow_snapshots_root, resolve_cow_snapshot_store_dir,
    sim_keychain_dir_from_container, sim_volume_anchor_for_app, sweep_dead_ux_explore_cow_dirs,
    write_cow_owner_pid, CowSnapshotStoreResolution, COW_OWNER_PID_FILENAME,
};
pub use save_restore::{
    apply_seed_snapshot, restore_container_snapshot, restore_sim_app_snapshot,
    save_container_snapshot, save_sim_app_snapshot,
};
pub use store::{
    delete_app_snapshot, list_app_snapshots, render_snapshot_list_table, validate_snapshot_name,
    RestoreContainerSnapshotOptions, RestoreSimSnapshotOptions, RestoreSnapshotReport,
    SaveContainerSnapshotOptions, SaveSimSnapshotOptions, SimSnapshotListReport, SimSnapshotMeta,
    SimSnapshotStore, ENV_SIM_SNAPSHOT_DIR, KEYCHAIN_DB_FILES, MAX_SNAPSHOT_NAME_LEN,
    SNAPSHOT_MANIFEST_FILENAME,
};

#[cfg(test)]
use cow::{
    compute_snapshot_tree_stats, filesystem_device_id_for_path,
    resolve_cow_snapshot_store_dir_with_devs, sweep_dead_ux_explore_cow_dirs_with,
    MAX_SNAPSHOT_TREE_DEPTH,
};

#[cfg(test)]
use save_restore::{
    ensure_sim_shutdown_for_keychain, is_ignorable_terminate_failure,
    parse_sim_device_state_from_json, restore_container_snapshot_with_swap,
    seed_snapshot_restore_options,
};
