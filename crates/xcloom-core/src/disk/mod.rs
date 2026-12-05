//! Developer disk auditing, safety classification, safe confined pruning, and report rendering.

mod audit;
mod derived_data;
mod prune;
mod render;
mod simctl;
mod types;

pub use audit::{measure_path, scan_developer_disk, PathUsage};
pub use prune::prune_developer_disk;
pub use render::{render_disk_audit_markdown, render_disk_audit_table, render_disk_prune_summary};
pub use simctl::{parse_simctl_devices_json, parse_simctl_runtimes_json};
pub use types::{
    format_bytes_human, DiskAuditReport, DiskCategory, DiskCategoryReport, DiskEntry,
    DiskPruneError, DiskPruneOptions, DiskPruneReport, DiskRoots, DiskScanOptions, PruneSafety,
    SimctlDeviceInventory, SkippedPruneEntry, DEFAULT_PROTECT_RECENT_SECS,
    DEFAULT_SIM_ORPHAN_MIN_AGE_SECS, XCLOOM_CAS_SUBDIRS,
};

pub(crate) use derived_data::{canonical_or_lexical, read_derived_data_workspace_path};
pub(crate) use prune::{remove_dir_tree_no_follow, verify_confined_no_symlink};

#[cfg(test)]
use audit::scan_developer_disk_with_probe;
#[cfg(test)]
use prune::prune_developer_disk_with_probe;

#[cfg(test)]
mod tests;
