//! Optional hooks around a Direct Engine build: reuse a pre-staged cache snapshot before the
//! build, and copy the build's new Direct-CAS objects to a staging outbox in addition to the
//! remote push.
//!
//! A local CLI build installs no hooks ([`LocalBuildOptions::stage_hooks`] is `None`), so it
//! never reads a snapshot and always pushes to the configured remote CAS, if any. A remote
//! runner that prepares caches next to the build installs its own implementation.
//!
//! [`LocalBuildOptions::stage_hooks`]: super::LocalBuildOptions::stage_hooks

use anyhow::Result;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Hooks a remote runner installs on [`super::LocalBuildOptions`].
pub trait LocalStageHooks: Send + Sync + std::fmt::Debug {
    /// Open the pre-staged snapshot for this build. `Ok(None)` when no snapshot is configured
    /// or present; `Err` when one is present but fails verification.
    fn open_staged_snapshot(&self) -> Result<Option<Box<dyn StagedSnapshot>>>;

    /// True when the build's new Direct-CAS objects are also copied to a staging outbox. The
    /// remote push, when the build may push, runs either way.
    fn has_cas_outbox(&self) -> bool;

    /// Copy the build's new Direct-CAS objects into the staging outbox. Runs on a blocking
    /// thread after the build.
    fn stage_cas_outbox(&self, req: CasOutboxRequest) -> Result<CasOutboxReport>;
}

/// A verified pre-staged snapshot of SwiftPM checkouts and Direct-CAS objects.
pub trait StagedSnapshot: Send {
    /// Clone the snapshot's SwiftPM checkouts into `dd_dir`. Returns `true` on a hit.
    fn hydrate_source_packages(
        &self,
        dd_dir: &Path,
        resolved_package_path: Option<&Path>,
        xcode_build: Option<&str>,
    ) -> Result<bool>;

    /// Clone the snapshot's Direct-CAS objects into `cas_dir`.
    fn hydrate_cas(&self, cas_dir: &Path) -> Result<StagedCasHydration>;
}

/// Direct-CAS objects a snapshot supplied, as `(bucket, key)` pairs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StagedCasHydration {
    pub stage_cas_hits: usize,
    /// Every object the build is authorized to reuse was staged.
    pub cas_complete: bool,
    pub hydrated_keys: Vec<(String, String)>,
    /// Objects the snapshot did not hold; the build fetches them over the network.
    pub missing_keys: Vec<(String, String)>,
}

/// Input of [`LocalStageHooks::stage_cas_outbox`].
#[derive(Debug, Clone)]
pub struct CasOutboxRequest {
    pub cas_dir: PathBuf,
    pub global_cas_dir: Option<PathBuf>,
    pub global_modified_since: Option<SystemTime>,
    pub used_global_entries: Vec<(String, String)>,
    /// Objects the snapshot already supplied; they are not staged again.
    pub already_staged_keys: BTreeSet<(String, String)>,
    pub build_id: Option<String>,
    pub project_scope_key: Option<String>,
    pub package_resolved_scope_key: Option<String>,
    pub scope_keys: Vec<String>,
    pub zstd_level: i32,
}

impl CasOutboxRequest {
    pub fn new(cas_dir: impl Into<PathBuf>) -> Self {
        Self {
            cas_dir: cas_dir.into(),
            global_cas_dir: None,
            global_modified_since: None,
            used_global_entries: Vec::new(),
            already_staged_keys: BTreeSet::new(),
            build_id: None,
            project_scope_key: None,
            package_resolved_scope_key: None,
            scope_keys: Vec::new(),
            zstd_level: xcloom_cas::DEFAULT_DIRECT_CAS_ZSTD_LEVEL,
        }
    }
}

/// Outcome of [`LocalStageHooks::stage_cas_outbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasOutboxReport {
    /// `cas_push_mode` the build reports for the staged push.
    pub push_mode: &'static str,
    pub staged_entries: usize,
    pub elapsed_ms: u64,
}
