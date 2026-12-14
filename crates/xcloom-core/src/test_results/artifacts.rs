use crate::fs_safe::LockedFile;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

/// Retention target under `<cache>/test-runs/`. Active runs may temporarily exceed it.
pub const TEST_RUNS_KEEP: usize = 20;

const RUN_DIR_PREFIX: &str = "run-";

static RUN_SEQ: AtomicU32 = AtomicU32::new(0);

/// Files a test run left for inspection, listed in the JSON report.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TestRunArtifacts {
    pub dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_log: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xcresult: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_streams: Vec<PathBuf>,
}

/// `<cache>/test-runs/run-<utc time>-<pid>-<seq>/`, holding one run's raw log, result bundle,
/// and event streams.
#[derive(Debug, Clone)]
pub struct TestRunDir {
    dir: PathBuf,
    seq: u32,
    artifacts: TestRunArtifacts,
    _active: Arc<ActiveRun>,
}

#[derive(Debug)]
struct ActiveRun(LockedFile);

impl Drop for ActiveRun {
    fn drop(&mut self) {
        // A long test should not become the oldest report as soon as it finishes.
        // Update the directory while it is still locked, including after result decoding.
        let _ = self.0.file().set_modified(SystemTime::now());
    }
}

impl TestRunDir {
    /// Keep a run live until its last handle is dropped. Prune older, unused results.
    pub fn create(cache_root: &Path, keep: usize) -> Result<Self> {
        let parent = cache_root.join("test-runs");
        fs::create_dir_all(&parent).with_context(|| format!("creating {}", parent.display()))?;
        // Serialize admission and the directory snapshot only. No collector can
        // see a new run between mkdir and taking its lock.
        let admission = LockedFile::lock_exclusive(fs::File::open(&parent)?)?;
        let prior = fs::read_dir(&parent)
            .with_context(|| format!("listing {}", parent.display()))?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(RUN_DIR_PREFIX))
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .collect();
        let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "{RUN_DIR_PREFIX}{}-{}-{seq:08}",
            chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ"),
            std::process::id()
        );
        let dir = parent.join(name);
        fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let active = fs::File::open(&dir)
            .and_then(LockedFile::lock_shared)
            .map(ActiveRun);
        if let Ok(ref active) = active {
            // Stamp creation with the same SystemTime::now() clock that ActiveRun::drop
            // uses. On Linux, mkdir() uses coarse VFS time (1-4 ms behind CLOCK_REALTIME),
            // which otherwise makes a newly created active run sort older than an earlier
            // run whose Drop already called set_modified(SystemTime::now()).
            let _ = active.0.file().set_modified(SystemTime::now());
        }
        drop(admission);
        let active = active
            .map_err(anyhow::Error::from)
            .and_then(|active| {
                prune(prior, keep.saturating_sub(1))?;
                Ok(active)
            })
            .inspect_err(|_| {
                let _ = fs::remove_dir(&dir);
            })?;
        Ok(Self {
            _active: Arc::new(active),
            artifacts: TestRunArtifacts {
                dir: dir.clone(),
                ..TestRunArtifacts::default()
            },
            dir,
            seq,
        })
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// `xcloom-test-<pid>-<seq>.xcresult` inside the run directory, with any stale bundle at
    /// that path removed (xcodebuild refuses to overwrite one).
    pub fn result_bundle_path(&mut self) -> Result<PathBuf> {
        let path = self.dir.join(format!(
            "xcloom-test-{}-{}.xcresult",
            std::process::id(),
            self.seq
        ));
        if fs::symlink_metadata(&path).is_ok() {
            fs::remove_dir_all(&path)
                .or_else(|_| fs::remove_file(&path))
                .with_context(|| format!("removing stale result bundle {}", path.display()))?;
        }
        self.artifacts.xcresult = Some(path.clone());
        Ok(path)
    }

    /// Path for one Swift Testing event stream, named after the test bundle.
    pub fn event_stream_path(&mut self, bundle_stem: &str) -> PathBuf {
        let safe: String = bundle_stem
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let path = self.dir.join(format!(
            "{safe}-{}.events.jsonl",
            self.artifacts.event_streams.len()
        ));
        let _ = fs::remove_file(&path);
        self.artifacts.event_streams.push(path.clone());
        path
    }

    /// Write the raw console log (`console.log`).
    pub fn write_raw_log(&mut self, text: &str) -> Result<PathBuf> {
        let path = self.dir.join("console.log");
        fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
        self.artifacts.raw_log = Some(path.clone());
        Ok(path)
    }

    /// Paths written so far, with result bundles and streams that were never created left
    /// out.
    pub fn artifacts(&self) -> TestRunArtifacts {
        let mut a = self.artifacts.clone();
        a.xcresult = a.xcresult.filter(|p| p.exists());
        a.event_streams.retain(|p| p.exists());
        a
    }
}

/// Another process may have finished a run or removed its directory since
/// the snapshot. Skip a busy candidate without evicting a newer report in its place.
fn prune(runs: Vec<fs::DirEntry>, keep: usize) -> Result<()> {
    if runs.len() <= keep {
        return Ok(());
    }
    let mut by_age = Vec::with_capacity(runs.len());
    for entry in runs {
        match entry.metadata() {
            Ok(meta) => by_age.push((meta.modified()?, entry.path())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    by_age.sort_unstable();
    let excess = by_age.len().saturating_sub(keep);
    for (modified, old) in by_age.into_iter().take(excess) {
        let file = match fs::File::open(&old) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let Some(guard) = LockedFile::try_lock_exclusive(file)? else {
            continue;
        };
        if guard.file().metadata()?.modified()? != modified {
            continue;
        }
        match fs::remove_dir_all(&old) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("removing {}", old.display()));
            }
            _ => {}
        }
    }
    Ok(())
}
