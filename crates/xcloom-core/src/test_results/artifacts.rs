use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// Test run directories kept under `<cache>/test-runs/`; older ones are deleted when a new
/// run starts.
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
}

impl TestRunDir {
    /// Create a run directory under `<cache_root>/test-runs/`, deleting the oldest run
    /// directories so at most `keep` remain afterwards.
    pub fn create(cache_root: &Path, keep: usize) -> Result<Self> {
        let parent = cache_root.join("test-runs");
        fs::create_dir_all(&parent).with_context(|| format!("creating {}", parent.display()))?;
        prune(&parent, keep.saturating_sub(1))?;
        let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "{RUN_DIR_PREFIX}{}-{}-{seq}",
            chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ"),
            std::process::id()
        );
        let dir = parent.join(name);
        fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(Self {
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

/// Delete the oldest `run-*` directories under `parent` until `keep` remain. Names start
/// with the UTC start time, so name order is age order. A directory another process removed
/// first is not an error.
fn prune(parent: &Path, keep: usize) -> Result<()> {
    let mut runs: Vec<PathBuf> = fs::read_dir(parent)
        .with_context(|| format!("listing {}", parent.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(RUN_DIR_PREFIX))
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    runs.sort();
    let excess = runs.len().saturating_sub(keep);
    for old in runs.into_iter().take(excess) {
        match fs::remove_dir_all(&old) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("removing {}", old.display()));
            }
            _ => {}
        }
    }
    Ok(())
}
