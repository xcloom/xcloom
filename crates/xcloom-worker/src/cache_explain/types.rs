use super::decoder::KeyDecoder;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const CACHE_WHY_FILENAME: &str = "cache-why.json";
pub const CACHE_WHY_PRIOR_LEDGER_FILENAME: &str = "cache-why-prior-ledger.json";

/// Typed error returned when `cache-why` cannot truthfully attribute a build or log
/// (empty/non-cache log, failed build, or `--log` without a matching pre-build ledger snapshot).
#[derive(Debug, Clone)]
pub struct CacheWhyUnavailable {
    pub reason: String,
    pub worktree: PathBuf,
    pub xcodebuild_log: Option<String>,
}

impl std::fmt::Display for CacheWhyUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cache-why unavailable: {}", self.reason)
    }
}

impl std::error::Error for CacheWhyUnavailable {}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub const REASON_FIRST_SEEN: &str = "first_seen";
pub const REASON_ABSOLUTE_PATH: &str = "absolute_path_in_key";
pub const REASON_INPUT_CHANGED: &str = "input_changed";
pub const REASON_SAME_MODULE_CHANGED: &str = "same_module_changed";
pub const REASON_UPSTREAM_CHANGED: &str = "upstream_changed";
pub const REASON_SETTINGS_CHANGED: &str = "settings_changed";
pub const REASON_EVICTED: &str = "evicted_or_not_stored";
pub const REASON_UNKNOWN: &str = "unknown";
/// Upper bound on (target, task type) groups whose keys are decoded per build (each decode runs
/// a few `llvm-cas` reads).
pub const MAX_DECODED_GROUPS: usize = 32;

/// One task block of an `xcodebuild` log (header line + indented body until a blank line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskBlock {
    pub kind: String,
    /// Header without the ` (in target '..' from project '..')` suffix.
    pub subject: String,
    pub target: Option<String>,
    pub project: Option<String>,
    /// `Some(true)` = cache hit, `Some(false)` = cache miss, `None` = not a cacheable query.
    pub cache_hit: Option<bool>,
    pub key: Option<String>,
}

impl TaskBlock {
    /// Cache-query pseudo blocks (`SwiftCompile .. Compiling\ X.swift`) and driver bookkeeping are
    /// not separate units of work.
    pub fn is_bookkeeping(&self) -> bool {
        self.kind == "SwiftDriverJobDiscovery"
            || (self.cache_hit.is_some()
                && (self.subject.contains("Compiling\\ ")
                    || self.subject.contains("Emitting\\ module")))
    }

    /// `SwiftCaching*` / `ClangCaching*` key queries, materializers, uploads and pruning.
    pub fn is_cache_machinery(&self) -> bool {
        self.kind.starts_with("SwiftCaching") || self.kind.starts_with("ClangCaching")
    }

    /// A cacheable query block still waiting for its `Cache hit/miss` line.
    pub(super) fn awaits_outcome(&self) -> bool {
        if self.is_cache_machinery() || self.kind == "SwiftDriverJobDiscovery" {
            return false;
        }
        self.key.is_some()
            || self.subject.contains("Compiling\\ ")
            || self.subject.contains("Emitting\\ module")
            || matches!(
                self.kind.as_str(),
                "CompileC"
                    | "PrecompileModule"
                    | "SwiftExplicitDependencyGeneratePcm"
                    | "SwiftExplicitDependencyGenerateSwiftmodule"
            )
    }

    /// A unit of build work worth counting (see [`ParsedLog::executed_tasks`]).
    pub fn is_work(&self) -> bool {
        (self.target.is_some()
            || matches!(
                self.kind.as_str(),
                "SwiftExplicitDependencyGeneratePcm" | "PrecompileModule"
            ))
            && !self.is_bookkeeping()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimingRow {
    pub kind: String,
    pub tasks: u64,
    pub seconds: f64,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedLog {
    pub tasks: Vec<TaskBlock>,
    pub timing: Vec<TimingRow>,
    pub always_run_scripts: Vec<String>,
}

impl ParsedLog {
    pub fn hits(&self) -> usize {
        self.tasks
            .iter()
            .filter(|t| !t.is_cache_machinery() && t.cache_hit == Some(true))
            .count()
    }
    pub fn misses(&self) -> usize {
        self.tasks
            .iter()
            .filter(|t| !t.is_cache_machinery() && t.cache_hit == Some(false))
            .count()
    }
    /// Target tasks (`.. (in target ..)`) plus module precompilation, without cache-query pseudo
    /// blocks and the cache machinery's own bookkeeping (`SwiftCaching*` / `ClangCaching*`).
    pub fn executed_tasks(&self) -> usize {
        self.tasks.iter().filter(|t| t.is_work()).count()
    }
}

/// Roots replaced by placeholders so a task has the same identity in every worktree.
#[derive(Debug, Clone, Default)]
pub struct Roots {
    /// (spelling, placeholder), longest spelling first.
    pub pairs: Vec<(String, String)>,
}

impl Roots {
    pub fn new(worktree: &Path, derived_data: &Path, cache_base: &Path) -> Self {
        let mut pairs = Vec::new();
        for s in crate::worktree_cache::path_spellings(derived_data) {
            pairs.push((s, "$DD".to_string()));
        }
        for s in crate::worktree_cache::path_spellings(worktree) {
            pairs.push((s, "$WT".to_string()));
        }
        for s in crate::worktree_cache::path_spellings(cache_base) {
            pairs.push((s, "$CACHE".to_string()));
        }
        pairs.sort_by_key(|p| std::cmp::Reverse(p.0.len()));
        Self { pairs }
    }

    pub fn normalize(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (from, to) in &self.pairs {
            if out.contains(from.as_str()) {
                out = out.replace(from.as_str(), to);
            }
        }
        out
    }

    /// The placeholder of the first root found in `s`, if any.
    pub fn root_in(&self, s: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(p, _)| s.contains(p.as_str()))
            .map(|(_, r)| r.as_str())
    }
}

pub struct ExplainInputs<'a> {
    pub log: &'a str,
    pub worktree: &'a Path,
    pub derived_data: &'a Path,
    pub cache_base: &'a Path,
    /// Reads cache-key objects (command-line comparison); `KeyDecoder::None` disables it.
    pub decoder: &'a KeyDecoder,
    pub ledger_path: &'a Path,
    pub build_env: &'a HashMap<String, String>,
    pub dropped_env: &'a [String],
}
