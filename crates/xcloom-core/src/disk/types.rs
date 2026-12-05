use crate::config::home_dir;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Default recent-modification protection window (24 hours) for `DerivedData` and worktree caches.
pub const DEFAULT_PROTECT_RECENT_SECS: u64 = 24 * 60 * 60;

/// Minimum age (1 hour) before an unreferenced UUID directory under `CoreSimulator/Devices`
/// without a `device.plist` can be classified as an orphan, preventing deletion of simulators
/// currently being created by another process on a shared Mac.
pub const DEFAULT_SIM_ORPHAN_MIN_AGE_SECS: u64 = 60 * 60;

pub(super) const SIM_ORPHAN_NOTE_PREFIX: &str = "orphaned simulator directory";

/// Developer disk categories audited and optionally pruned by `xcloom disk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskCategory {
    DerivedData,
    SimDevicesUnavailable,
    SimCaches,
    IosDeviceSupport,
    XcodePreviews,
    Archives,
    SwiftpmCache,
    XcloomCas,
}

impl DiskCategory {
    pub const ALL: [DiskCategory; 8] = [
        Self::DerivedData,
        Self::SimDevicesUnavailable,
        Self::SimCaches,
        Self::IosDeviceSupport,
        Self::XcodePreviews,
        Self::Archives,
        Self::SwiftpmCache,
        Self::XcloomCas,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DerivedData => "derived_data",
            Self::SimDevicesUnavailable => "sim_devices_unavailable",
            Self::SimCaches => "sim_caches",
            Self::IosDeviceSupport => "ios_device_support",
            Self::XcodePreviews => "xcode_previews",
            Self::Archives => "archives",
            Self::SwiftpmCache => "swiftpm_cache",
            Self::XcloomCas => "xcloom_cas",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::DerivedData => "Xcode DerivedData",
            Self::SimDevicesUnavailable => "Unavailable Simulators",
            Self::SimCaches => "CoreSimulator Caches",
            Self::IosDeviceSupport => "iOS/watchOS DeviceSupport",
            Self::XcodePreviews => "Xcode Previews",
            Self::Archives => "Xcode Archives",
            Self::SwiftpmCache => "SwiftPM Cache",
            Self::XcloomCas => "XCLoom CAS Cache",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "derived_data" | "deriveddata" => Ok(Self::DerivedData),
            "sim_devices_unavailable" | "sim_devices" | "unavailable_simulators" | "simulators" => {
                Ok(Self::SimDevicesUnavailable)
            }
            "sim_caches" | "simulator_caches" => Ok(Self::SimCaches),
            "ios_device_support" | "device_support" | "devicesupport" => Ok(Self::IosDeviceSupport),
            "xcode_previews" | "previews" => Ok(Self::XcodePreviews),
            "archives" | "xcode_archives" => Ok(Self::Archives),
            "swiftpm_cache" | "swiftpm" | "spm_cache" | "spm" => Ok(Self::SwiftpmCache),
            "xcloom_cas" | "cas" | "direct_cas" => Ok(Self::XcloomCas),
            other => bail!(
                "unknown disk category '{other}' (expected one of: derived_data, sim_devices_unavailable, sim_caches, ios_device_support, xcode_previews, archives, swiftpm_cache, xcloom_cas)"
            ),
        }
    }
}

/// Configurable root paths for the developer disk scanner.
///
/// Production code constructs this via [`DiskRoots::default_macos`]; unit tests construct isolated
/// roots via [`DiskRoots::from_home`] backed by a `tempfile::TempDir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskRoots {
    pub home_dir: PathBuf,
    pub derived_data_dir: PathBuf,
    pub sim_devices_dir: PathBuf,
    pub sim_caches_dir: PathBuf,
    pub device_support_dir: PathBuf,
    pub previews_dir: PathBuf,
    pub archives_dir: PathBuf,
    pub spm_cache_dir: PathBuf,
    /// XCLoom build cache root (`XCLOOM_CACHE_DIR`, default `~/.cache/xcloom`).
    pub xcloom_cache_dir: PathBuf,
    /// `~/.cache/xcloom` when `xcloom_cache_dir` points elsewhere, so caches left on the home
    /// volume before a move stay visible to audit and prune.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_xcloom_cache_dir: Option<PathBuf>,
}

impl DiskRoots {
    /// Derive standard macOS Apple developer and XCLoom cache directories relative to `home`.
    pub fn from_home(home: impl AsRef<Path>) -> Self {
        let home_dir = home.as_ref().to_path_buf();
        let xcode = home_dir.join("Library").join("Developer").join("Xcode");
        let core_sim = home_dir
            .join("Library")
            .join("Developer")
            .join("CoreSimulator");
        Self {
            derived_data_dir: xcode.join("DerivedData"),
            sim_devices_dir: core_sim.join("Devices"),
            sim_caches_dir: core_sim.join("Caches"),
            device_support_dir: xcode.join("iOS DeviceSupport"),
            previews_dir: xcode.join("UserData").join("Previews"),
            archives_dir: xcode.join("Archives"),
            spm_cache_dir: home_dir
                .join("Library")
                .join("Caches")
                .join("org.swift.swiftpm"),
            xcloom_cache_dir: crate::cache_root::home_state_dir_in(&home_dir),
            home_xcloom_cache_dir: None,
            home_dir,
        }
    }

    /// Point the XCLoom cache categories at `root`, keeping `~/.cache/xcloom` as a second root
    /// when it differs.
    pub fn with_xcloom_cache_root(mut self, root: PathBuf) -> Self {
        let home_cache = crate::cache_root::home_state_dir_in(&self.home_dir);
        self.home_xcloom_cache_dir = (root != home_cache).then_some(home_cache);
        self.xcloom_cache_dir = root;
        self
    }

    /// [`Self::from_home`] with the XCLoom cache root taken from `XCLOOM_LOCAL_CACHE_DIR` /
    /// `XCLOOM_CACHE_DIR` when set.
    pub fn from_home_with_cache_env(home: impl AsRef<Path>) -> Self {
        let home = home.as_ref();
        let root = crate::cache_root::cache_root_from_inputs(
            std::env::var(crate::cache_root::LOCAL_CACHE_DIR_ENV)
                .ok()
                .as_deref(),
            std::env::var(crate::cache_root::CACHE_DIR_ENV)
                .ok()
                .as_deref(),
            home,
        );
        Self::from_home(home).with_xcloom_cache_root(root)
    }

    /// Standard macOS developer locations under `$HOME`, with the XCLoom cache root resolved
    /// from the environment.
    pub fn default_macos() -> Self {
        Self::from_home_with_cache_env(home_dir())
    }

    /// XCLoom cache roots to scan: the active root first, then the home leftover if any.
    fn xcloom_cache_dirs(&self) -> Vec<&PathBuf> {
        std::iter::once(&self.xcloom_cache_dir)
            .chain(self.home_xcloom_cache_dir.iter())
            .collect()
    }

    /// All physical directories scanned for `category` (in deterministic order).
    pub fn roots_for_category(&self, category: DiskCategory) -> Vec<PathBuf> {
        match category {
            DiskCategory::DerivedData => {
                let mut out = vec![self.derived_data_dir.clone()];
                for dir in self.xcloom_cache_dirs() {
                    out.push(dir.join("derived-data"));
                    out.push(dir.join("local-dd"));
                    out.push(dir.join("warm-slots"));
                }
                out
            }
            DiskCategory::SimDevicesUnavailable => vec![self.sim_devices_dir.clone()],
            DiskCategory::SimCaches => vec![self.sim_caches_dir.clone()],
            DiskCategory::IosDeviceSupport => {
                let mut out = vec![self.device_support_dir.clone()];
                if let Some(parent) = self.device_support_dir.parent() {
                    let watch = parent.join("watchOS DeviceSupport");
                    if watch != self.device_support_dir {
                        out.push(watch);
                    }
                }
                out
            }
            DiskCategory::XcodePreviews => vec![self.previews_dir.clone()],
            DiskCategory::Archives => vec![self.archives_dir.clone()],
            DiskCategory::SwiftpmCache => {
                let mut out = vec![self.spm_cache_dir.clone()];
                for dir in self.xcloom_cache_dirs() {
                    out.push(dir.join("spm-snapshots"));
                }
                out
            }
            DiskCategory::XcloomCas => self
                .xcloom_cache_dirs()
                .into_iter()
                .flat_map(|dir| XCLOOM_CAS_SUBDIRS.iter().map(move |rel| dir.join(rel)))
                .collect(),
        }
    }
}

/// Safety classification for a discovered disk entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PruneSafety {
    Safe,
    Caution { reason: String },
    Protected { reason: String },
    ManualReview,
}

impl PruneSafety {
    pub fn is_safe(&self) -> bool {
        matches!(self, Self::Safe)
    }

    pub fn is_caution(&self) -> bool {
        matches!(self, Self::Caution { .. })
    }

    pub fn is_protected(&self) -> bool {
        matches!(self, Self::Protected { .. })
    }

    pub fn is_manual_review(&self) -> bool {
        matches!(self, Self::ManualReview)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Caution { .. } => "caution",
            Self::Protected { .. } => "protected",
            Self::ManualReview => "manual_review",
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Caution { reason } | Self::Protected { reason } => Some(reason.as_str()),
            _ => None,
        }
    }
}

/// Options controlling read-only developer disk scanning.
#[derive(Debug, Clone)]
pub struct DiskScanOptions {
    pub roots: DiskRoots,
    /// Booted simulator UDIDs supplied by the caller. Always protected.
    pub booted_udids: BTreeSet<String>,
    /// Unavailable simulator UDIDs supplied by the caller (e.g., from `simctl` or tests).
    pub unavailable_udids: BTreeSet<String>,
    /// Known available simulator runtime identifiers. When `Some`, devices whose `device.plist`
    /// runtime is absent from this set are treated as unavailable (unless booted).
    pub available_runtimes: Option<BTreeSet<String>>,
    /// Authoritative set of all simulator UDIDs currently known to `xcrun simctl list devices -j`
    /// (any state). Orphan detection never flags a directory unless an authoritative set is
    /// available (from `query_simctl` or supplied here) and the UUID is absent from it.
    pub known_sim_udids: Option<BTreeSet<String>>,
    /// Minimum directory mtime age in seconds before an unreferenced UUID directory without
    /// `device.plist` can be classified as an orphan (default 1 hour).
    pub sim_orphan_min_age_secs: u64,
    /// When `true` on macOS (outside unit tests), run read-only `xcrun simctl list devices -j`
    /// to enrich booted and unavailable simulator sets.
    pub query_simctl: bool,
    /// Active worktree or repository roots whose DerivedData / caches must stay protected.
    pub active_worktree_roots: Vec<PathBuf>,
    /// Protect recently modified DerivedData and worktree cache entries within this window.
    pub protect_recent_secs: u64,
    /// Optional fixed Unix epoch timestamp for deterministic tests; `None` uses `SystemTime::now()`.
    pub now_epoch_secs: Option<u64>,
    /// Optional category allowlist; empty scans all 8 categories.
    pub categories: Vec<DiskCategory>,
}

impl DiskScanOptions {
    /// Production macOS scan options targeting `$HOME` with 24h recent protection and live
    /// read-only `simctl` booted-device lookup.
    pub fn default_macos() -> Self {
        Self {
            roots: DiskRoots::default_macos(),
            booted_udids: BTreeSet::new(),
            unavailable_udids: BTreeSet::new(),
            available_runtimes: None,
            known_sim_udids: None,
            sim_orphan_min_age_secs: DEFAULT_SIM_ORPHAN_MIN_AGE_SECS,
            query_simctl: true,
            active_worktree_roots: Vec::new(),
            protect_recent_secs: DEFAULT_PROTECT_RECENT_SECS,
            now_epoch_secs: None,
            categories: Vec::new(),
        }
    }

    /// Hermetic scan options for an explicit [`DiskRoots`] without spawning `simctl`.
    pub fn with_roots(roots: DiskRoots) -> Self {
        Self {
            roots,
            booted_udids: BTreeSet::new(),
            unavailable_udids: BTreeSet::new(),
            available_runtimes: None,
            known_sim_udids: None,
            sim_orphan_min_age_secs: DEFAULT_SIM_ORPHAN_MIN_AGE_SECS,
            query_simctl: false,
            active_worktree_roots: Vec::new(),
            protect_recent_secs: DEFAULT_PROTECT_RECENT_SECS,
            now_epoch_secs: None,
            categories: Vec::new(),
        }
    }
}

/// Single discovered entry under a developer disk category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskEntry {
    pub category: DiskCategory,
    pub name: String,
    pub path: PathBuf,
    pub root_dir: PathBuf,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub human_size: String,
    pub file_count: u64,
    pub symlink_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_epoch_secs: Option<u64>,
    pub safety: PruneSafety,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Aggregated report for one developer disk category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskCategoryReport {
    pub category: DiskCategory,
    pub id: String,
    pub display_name: String,
    pub roots: Vec<PathBuf>,
    pub exists: bool,
    pub item_count: usize,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub human_allocated: String,
    pub human_logical: String,
    pub reclaimable_logical_bytes: u64,
    pub reclaimable_allocated_bytes: u64,
    pub human_reclaimable: String,
    pub safe_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub caution_count: usize,
    pub protected_count: usize,
    pub manual_review_count: usize,
    pub entries: Vec<DiskEntry>,
}

/// Complete read-only developer disk audit report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskAuditReport {
    pub scanned_epoch_secs: u64,
    pub total_logical_bytes: u64,
    pub total_allocated_bytes: u64,
    pub human_total_allocated: String,
    pub human_total_logical: String,
    pub total_reclaimable_logical_bytes: u64,
    pub total_reclaimable_allocated_bytes: u64,
    pub human_total_reclaimable: String,
    pub total_items: usize,
    pub categories: Vec<DiskCategoryReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Options controlling developer disk pruning.
#[derive(Debug, Clone)]
pub struct DiskPruneOptions {
    pub scan: DiskScanOptions,
    /// When `true` (the default), no files are deleted; planned paths and reclaimable bytes are reported.
    pub dry_run: bool,
    /// When `true` (the default), only `PruneSafety::Safe` entries are eligible and `ManualReview`
    /// entries such as Xcode Archives are never deleted.
    pub safe_only: bool,
    /// Optional category names (`derived_data`, `sim_caches`, etc.). Empty selects all eligible categories.
    pub categories: Vec<String>,
    /// Optional minimum age threshold in days. Entries modified more recently than this are skipped.
    pub older_than_days: Option<u64>,
}

impl DiskPruneOptions {
    pub fn dry_run_safe(scan: DiskScanOptions) -> Self {
        Self {
            scan,
            dry_run: true,
            safe_only: true,
            categories: Vec::new(),
            older_than_days: None,
        }
    }
}

/// Entry skipped during pruning because of a protection invariant, manual review policy, or age filter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedPruneEntry {
    pub category: DiskCategory,
    pub path: PathBuf,
    pub reason: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
}

/// Per-entry error encountered while pruning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskPruneError {
    pub category: DiskCategory,
    pub path: PathBuf,
    pub message: String,
}

/// Result of a dry-run or applied developer disk prune.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskPruneReport {
    pub dry_run: bool,
    pub safe_only: bool,
    /// Actual allocated disk bytes freed on disk (`0` when `dry_run == true`).
    pub freed_bytes: u64,
    /// Actual logical bytes freed on disk (`0` when `dry_run == true`).
    pub freed_logical_bytes: u64,
    /// Allocated disk bytes that would be freed (equals `freed_bytes` when `dry_run == false` and no errors).
    pub would_free_bytes: u64,
    pub human_freed: String,
    pub human_would_free: String,
    /// Paths actually deleted on disk (always empty when `dry_run == true`).
    pub deleted_paths: Vec<PathBuf>,
    /// Paths selected for deletion (populated in both dry-run and apply modes).
    pub planned_paths: Vec<PathBuf>,
    pub skipped_protected: Vec<SkippedPruneEntry>,
    pub errors: Vec<DiskPruneError>,
}

/// Parsed read-only inventory from `xcrun simctl list devices -j`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimctlDeviceInventory {
    pub known_udids: BTreeSet<String>,
    pub booted_udids: BTreeSet<String>,
    pub unavailable_udids: BTreeSet<String>,
    pub available_runtimes: BTreeSet<String>,
    pub device_names: BTreeMap<String, String>,
}

/// Format a byte count with binary units (e.g. `14.6 GiB`, `128.0 MiB`, `512 B`), the same
/// format `xcloom cache stats` and `xcloom sim status` use.
pub fn format_bytes_human(bytes: u64) -> String {
    crate::units::format_bytes_binary(bytes)
}

/// The compilation caches under an XCLoom cache root, relative to it: the xcodebuild engine's
/// L1 CAS, the Direct Engine's trusted, untrusted and cross-project stores (each with its shared
/// Clang `module-cache`). `xcloom disk` counts them as one category and `xcloom clean --cas`
/// removes them.
pub const XCLOOM_CAS_SUBDIRS: &[&str] = &[
    "cas-l1",
    "direct-cas",
    "untrusted/direct-cas",
    "global-direct-cas",
];
