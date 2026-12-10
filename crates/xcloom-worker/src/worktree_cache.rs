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

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// `auto` (default: on, off for coverage/test builds) | `on` | `off`.
pub const ENV_PREFIX_MAP: &str = "XCLOOM_CACHE_PREFIX_MAP";
/// `on` (default) | `off`: seed SwiftPM checkouts from the shared `Package.resolved`-keyed store.
pub const ENV_SHARED_SPM: &str = "XCLOOM_CACHE_SHARED_SPM";
/// `on` (default) | `off`: share SDK explicit modules / stat caches / module cache across worktrees.
pub const ENV_SHARED_MODULES: &str = "XCLOOM_CACHE_SHARED_MODULES";
/// `on` (default) | `off` | `0` | `false` | `no`: after a successful trusted local build, mark
/// status-1 (cache-replayed) inputs whose source mtime still matches as up to date in `.priors`
/// files written by this build (for verified `SUPPORTED_VERSIONS` only) so the next incremental
/// edit recompiles only affected files.
pub const ENV_FIX_PRIORS: &str = "XCLOOM_CACHE_FIX_PRIORS";
/// `stable` (default) | `inherit`: environment passed to `xcodebuild`.
pub const ENV_BUILD_ENV: &str = "XCLOOM_BUILD_ENV";
/// Comma-separated extra variable names to pass through in `stable` mode.
pub const ENV_BUILD_ENV_PASS: &str = "XCLOOM_BUILD_ENV_PASS";
/// Local CAS budget in GiB (default 20; `0` disables automatic collection).
pub const ENV_CAS_MAX_GB: &str = "XCLOOM_CAS_MAX_GB";
/// Local CAS max entry age in days (default 30; `0` = no age limit).
pub const ENV_CAS_MAX_AGE_DAYS: &str = "XCLOOM_CAS_MAX_AGE_DAYS";

pub const DEFAULT_CAS_MAX_GB: f64 = 20.0;
pub const DEFAULT_CAS_MAX_AGE_DAYS: u64 = 30;
/// Automatic collection runs at most once per this interval (per cache root).
pub const AUTO_GC_INTERVAL: Duration = Duration::from_secs(3600);
/// Shared SwiftPM checkout snapshots kept in the store.
pub const MAX_SPM_SNAPSHOTS: usize = 8;

pub const VIRTUAL_WORKTREE_ROOT: &str = "/^wt";
pub const VIRTUAL_DERIVED_DATA_ROOT: &str = "/^dd";
const SPM_HASH_MARKER: &str = ".xcloom-resolved-hash";
const SPM_SNAPSHOT_COMPLETE_MARKER: &str = ".xcloom-snapshot-complete";
const DD_OWNER_MARKER: &str = ".xcloom-worktree";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixMapMode {
    Auto,
    On,
    Off,
}

/// Resolved cache policy for one local build.
#[derive(Debug, Clone)]
pub struct CachePolicy {
    pub prefix_map: PrefixMapMode,
    pub shared_spm: bool,
    pub shared_modules: bool,
    pub fix_priors: bool,
    pub stable_env: bool,
    pub env_pass: Vec<String>,
    pub cas_max_bytes: u64,
    pub cas_max_age_days: u64,
}

fn flag(v: Option<String>, default: bool) -> bool {
    match v.map(|s| s.trim().to_ascii_lowercase()) {
        Some(s)
            if matches!(
                s.as_str(),
                "0" | "off" | "no" | "false" | "disable" | "disabled"
            ) =>
        {
            false
        }
        Some(s)
            if matches!(
                s.as_str(),
                "1" | "on" | "yes" | "true" | "enable" | "enabled"
            ) =>
        {
            true
        }
        _ => default,
    }
}

impl CachePolicy {
    /// Build the policy from an environment lookup (injectable for tests).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let prefix_map = match get(ENV_PREFIX_MAP).map(|s| s.trim().to_ascii_lowercase()) {
            Some(s) if matches!(s.as_str(), "on" | "1" | "yes" | "true") => PrefixMapMode::On,
            Some(s) if matches!(s.as_str(), "off" | "0" | "no" | "false") => PrefixMapMode::Off,
            _ => PrefixMapMode::Auto,
        };
        let stable_env = !matches!(
            get(ENV_BUILD_ENV)
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref(),
            Some("inherit") | Some("full") | Some("off")
        );
        let env_pass = get(ENV_BUILD_ENV_PASS)
            .unwrap_or_default()
            .split([',', ' '])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let max_gb = get(ENV_CAS_MAX_GB)
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(DEFAULT_CAS_MAX_GB);
        let cas_max_age_days = get(ENV_CAS_MAX_AGE_DAYS)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_CAS_MAX_AGE_DAYS);
        Self {
            prefix_map,
            shared_spm: flag(get(ENV_SHARED_SPM), true),
            shared_modules: flag(get(ENV_SHARED_MODULES), true),
            fix_priors: flag(get(ENV_FIX_PRIORS), true),
            stable_env,
            env_pass,
            cas_max_bytes: (max_gb * 1024.0 * 1024.0 * 1024.0) as u64,
            cas_max_age_days,
        }
    }

    pub fn from_process_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }
}

/// Split `KEY[cond=val]=VALUE` at the `=` that follows the (optional) condition brackets.
fn split_setting(a: &str) -> Option<(&str, &str)> {
    let start = a.find(']').map(|i| i + 1).unwrap_or(0);
    let eq = start + a.get(start..)?.find('=')?;
    Some((&a[..eq], &a[eq + 1..]))
}

/// Returns why source-path prefix mapping must stay off for this build, if anything in the
/// requested settings/arguments asks for coverage or test products. Prefix mapping rewrites the
/// paths embedded in coverage mappings and in `#filePath`, which coverage reports and tests that
/// locate fixtures via `#filePath` rely on.
pub fn coverage_or_test_reason<'a>(args: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let args: Vec<&str> = args.into_iter().collect();
    for (i, raw) in args.iter().enumerate() {
        let a = raw.trim();
        if matches!(a, "test" | "build-for-testing" | "test-without-building") {
            return Some(format!("xcodebuild action `{a}`"));
        }
        if a.eq_ignore_ascii_case("-enableCodeCoverage")
            && args
                .get(i + 1)
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("YES"))
        {
            return Some("-enableCodeCoverage YES".into());
        }
        let Some((k, v)) = split_setting(a) else {
            continue;
        };
        let key = k.split('[').next().unwrap_or(k).trim().to_ascii_uppercase();
        let yes = matches!(v.trim().to_ascii_uppercase().as_str(), "YES" | "TRUE" | "1");
        if yes
            && matches!(
                key.as_str(),
                "ENABLE_CODE_COVERAGE"
                    | "CLANG_COVERAGE_MAPPING"
                    | "CLANG_ENABLE_CODE_COVERAGE"
                    | "GCC_GENERATE_TEST_COVERAGE_FILES"
                    | "GCC_INSTRUMENT_PROGRAM_FLOW_ARCS"
            )
        {
            return Some(format!("{key}=YES"));
        }
        let lv = v.to_ascii_lowercase();
        if key.starts_with("OTHER_")
            && (lv.contains("-profile-coverage-mapping")
                || lv.contains("-fcoverage-mapping")
                || lv.contains("-fprofile-instr-generate"))
        {
            return Some(format!("{key} requests coverage instrumentation"));
        }
    }
    None
}

/// Every spelling of `p` the toolchain may observe: as given, canonical, and with or without the
/// macOS `/private` prefix for `/tmp`, `/var` and `/etc` (SwiftPM reports resolved paths while
/// Xcode normalizes `/private/tmp` to `/tmp`). Longest first, deduplicated.
pub fn path_spellings(p: &Path) -> Vec<String> {
    fn push(set: &mut BTreeSet<String>, s: String) {
        let t = s.trim_end_matches('/').to_string();
        if t.len() > 1 {
            set.insert(t);
        }
    }
    let mut set: BTreeSet<String> = BTreeSet::new();
    push(&mut set, p.to_string_lossy().into_owned());
    if let Ok(c) = fs::canonicalize(p) {
        push(&mut set, c.to_string_lossy().into_owned());
    }
    let snapshot: Vec<String> = set.iter().cloned().collect();
    for s in snapshot {
        for top in ["/tmp", "/var", "/etc"] {
            let private = format!("/private{top}");
            if s == private || s.starts_with(&format!("{private}/")) {
                push(&mut set, s["/private".len()..].to_string());
            } else if s == top || s.starts_with(&format!("{top}/")) {
                push(&mut set, format!("/private{s}"));
            }
        }
    }
    let mut v: Vec<String> = set.into_iter().collect();
    v.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    v
}

fn quote_list_item(s: &str) -> String {
    if s.contains(char::is_whitespace) || s.contains('"') {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

/// `SWIFT_OTHER_PREFIX_MAPPINGS` / `CLANG_OTHER_PREFIX_MAPPINGS` value mapping every spelling of
/// the worktree root to `/^wt` and of the DerivedData root to `/^dd` (longest prefix first, so a
/// DerivedData folder nested inside the worktree still maps to `/^dd`). Paths containing `=`
/// cannot be expressed as a prefix map and are skipped.
pub fn prefix_mappings(worktree: &Path, derived_data: &Path) -> Vec<String> {
    let mut pairs: Vec<(String, &str)> = Vec::new();
    for s in path_spellings(derived_data) {
        pairs.push((s, VIRTUAL_DERIVED_DATA_ROOT));
    }
    for s in path_spellings(worktree) {
        pairs.push((s, VIRTUAL_WORKTREE_ROOT));
    }
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    pairs.dedup_by(|a, b| a.0 == b.0);
    pairs
        .into_iter()
        .filter(|(p, _)| !p.contains('='))
        .map(|(p, v)| quote_list_item(&format!("{p}={v}")))
        .collect()
}

/// Inputs for [`plan_local_cache`].
pub struct LocalCacheInputs<'a> {
    pub worktree: &'a Path,
    pub derived_data: &'a Path,
    pub cache_base: &'a Path,
    pub fallback_cas: &'a Path,
    /// `COMPILATION_CACHE_*` plugin settings from the embedded CAS server (empty = on-disk CAS).
    pub cas_env: &'a [(String, String)],
    pub xcode_major: u32,
    /// Every user-requested `xcodebuild` argument / `KEY=VALUE` (repo config + CLI), used to
    /// detect coverage/test builds and settings the user pinned explicitly.
    pub requested: &'a [String],
}

/// The cache-related part of one `xcodebuild` invocation.
#[derive(Debug, Clone, Default)]
pub struct LocalCachePlan {
    /// `KEY=VALUE` build settings to append to the command line.
    pub settings: Vec<String>,
    /// Extra `xcodebuild` options (not build settings).
    pub options: Vec<String>,
    /// lldb `target.source-map` pairs restoring real paths when prefix mapping is on.
    pub lldb_source_map: Vec<(String, String)>,
    /// Human-readable record of each decision.
    pub decisions: Vec<String>,
    pub prefix_mapping: bool,
}

fn user_pinned(requested: &[String], key: &str) -> bool {
    requested.iter().any(|a| {
        split_setting(a)
            .map(|(k, _)| {
                k.split('[')
                    .next()
                    .unwrap_or(k)
                    .trim()
                    .eq_ignore_ascii_case(key)
            })
            .unwrap_or(false)
    })
}

/// Directory for caches Xcode normally keeps at the DerivedData root and shares between all
/// projects (SDK explicit modules, SDK stat caches, implicit module cache).
pub fn shared_xcode_dir(cache_base: &Path) -> PathBuf {
    cache_base.join("xcode-shared")
}

/// Shared local store of Xcode's CAS plugin (normally `<DerivedData root>/CompilationCache.noindex`).
pub fn plugin_cas_path(cache_base: &Path) -> PathBuf {
    shared_xcode_dir(cache_base).join("CompilationCache.noindex")
}

/// Compute the cache-related settings for one local build.
pub fn plan_local_cache(inp: &LocalCacheInputs<'_>, policy: &CachePolicy) -> LocalCachePlan {
    let mut plan = LocalCachePlan::default();
    let _ = fs::create_dir_all(inp.derived_data);
    let s = &mut plan.settings;
    s.push("SDK_STAT_CACHE_ENABLE=YES".into());
    // Xcode < 16 / Command Line Tools predate Swift/Clang compilation caching.
    if inp.xcode_major < 16 {
        plan.decisions.push(format!(
            "compilation caching unavailable (Xcode major {}); building without CAS",
            inp.xcode_major
        ));
        return plan;
    }
    s.push("COMPILATION_CACHE_ENABLE_CACHING=YES".into());
    // Prints the cache key of every cacheable task: the evidence `--explain-cache` works from.
    s.push("COMPILATION_CACHE_ENABLE_DIAGNOSTIC_REMARKS=YES".into());
    // The build-session file embeds a DerivedData path and a timestamp into Clang invocations.
    s.push("CLANG_MODULES_BUILD_SESSION_FILE=".into());
    if inp.cas_env.is_empty() {
        s.push(format!(
            "COMPILATION_CACHE_CAS_PATH={}",
            inp.fallback_cas.display()
        ));
    } else {
        for (k, v) in inp.cas_env {
            s.push(format!("{k}={v}"));
        }
        // The CAS plugin keeps a local on-disk store under COMPILATION_CACHE_CAS_PATH, which
        // defaults to `<DerivedData>/CompilationCache.noindex`: with one DerivedData per worktree
        // that is one full copy per worktree. Xcode's default layout shares it at the DerivedData
        // root; do the same across worktrees (the store is multi-process safe and pruned by Xcode).
        if !user_pinned(inp.requested, "COMPILATION_CACHE_CAS_PATH") {
            let p = plugin_cas_path(inp.cache_base);
            s.push(format!("COMPILATION_CACHE_CAS_PATH={}", p.display()));
            plan.decisions.push(format!(
                "CAS plugin local store shared across worktrees: {}",
                p.display()
            ));
        }
    }

    let blocker = coverage_or_test_reason(inp.requested.iter().map(String::as_str));
    let mapping_on = match policy.prefix_map {
        PrefixMapMode::On => true,
        PrefixMapMode::Off => false,
        PrefixMapMode::Auto => blocker.is_none(),
    };
    // SDK / toolchain / DEVELOPER_DIR mapping is path-stable and always safe.
    s.push("SWIFT_ENABLE_PREFIX_MAPPING=YES".into());
    s.push("CLANG_ENABLE_PREFIX_MAPPING=YES".into());
    // Xcode's own project mapping sends every target's PROJECT_DIR to the same `/^src`, which
    // makes debug info ambiguous (app vs. local package sources) and misses `-file-compilation-dir`
    // of package targets. One unambiguous worktree/DerivedData mapping replaces it.
    s.push("SWIFT_ENABLE_PROJECT_PREFIX_MAPPING=NO".into());
    s.push("CLANG_ENABLE_PROJECT_PREFIX_MAPPING=NO".into());
    if mapping_on {
        let maps = prefix_mappings(inp.worktree, inp.derived_data).join(" ");
        s.push(format!("SWIFT_OTHER_PREFIX_MAPPINGS={maps}"));
        s.push(format!("CLANG_OTHER_PREFIX_MAPPINGS={maps}"));
        plan.prefix_mapping = true;
        let wt = fs::canonicalize(inp.worktree).unwrap_or_else(|_| inp.worktree.to_path_buf());
        let dd =
            fs::canonicalize(inp.derived_data).unwrap_or_else(|_| inp.derived_data.to_path_buf());
        plan.lldb_source_map = vec![
            (
                VIRTUAL_WORKTREE_ROOT.to_string(),
                wt.to_string_lossy().into_owned(),
            ),
            (
                VIRTUAL_DERIVED_DATA_ROOT.to_string(),
                dd.to_string_lossy().into_owned(),
            ),
        ];
        plan.decisions.push(format!(
            "prefix mapping on: worktree -> {VIRTUAL_WORKTREE_ROOT}, DerivedData -> {VIRTUAL_DERIVED_DATA_ROOT} (debug info and #filePath use these roots; lldb: settings set target.source-map {VIRTUAL_WORKTREE_ROOT} <worktree>)"
        ));
    } else {
        let why = match (policy.prefix_map, &blocker) {
            (PrefixMapMode::Off, _) => format!("{ENV_PREFIX_MAP}=off"),
            (_, Some(r)) => format!("{r} (coverage / #filePath consumers need real paths)"),
            _ => "disabled".into(),
        };
        plan.decisions.push(format!(
            "prefix mapping off: {why}; cache keys include the worktree path, so other worktrees will miss"
        ));
    }

    if policy.shared_modules {
        let shared = shared_xcode_dir(inp.cache_base);
        let _ = fs::create_dir_all(&shared);
        let mut added = Vec::new();
        for (key, val) in [
            (
                "SDK_EXPLICIT_MODULES_OUTPUT_PATH",
                shared.join("SDKExplicitPrecompiledModules"),
            ),
            ("SDK_STAT_CACHE_DIR", shared.clone()),
            ("MODULE_CACHE_DIR", shared.join("ModuleCache.noindex")),
        ] {
            if !user_pinned(inp.requested, key) {
                s.push(format!("{key}={}", val.display()));
                added.push(key);
            }
        }
        plan.decisions.push(format!(
            "shared across worktrees: {} -> {}",
            added.join(", "),
            shared.display()
        ));
    }

    // Index-while-building is left at Xcode's default: turning it off measured no wall-time gain
    // (cache-hit compilations emit no index data anyway), see docs/worktree-cache.md.
    plan.options.push("-showBuildTimingSummary".into());
    plan
}

/// Write an lldb init snippet restoring real paths for prefix-mapped debug info.
pub fn write_lldb_source_map(derived_data: &Path, map: &[(String, String)]) -> Option<PathBuf> {
    if map.is_empty() {
        return None;
    }
    let mut body = String::from(
        "# Generated by xcloom: map compilation-cache virtual roots back to this worktree.\n",
    );
    body.push_str("settings set target.source-map");
    for (from, to) in map {
        body.push_str(&format!(" {} \"{}\"", from, to.replace('"', "\\\"")));
    }
    body.push('\n');
    let p = derived_data.join("xcloom-lldbinit");
    if fs::read_to_string(&p).ok().as_deref() == Some(body.as_str()) {
        return Some(p);
    }
    fs::write(&p, body).ok().map(|_| p)
}

// ------------------------------------------------------------------------------ environment

fn is_stable_env_key(upper: &str) -> bool {
    matches!(
        upper,
        "HOME"
            | "USER"
            | "LOGNAME"
            | "SHELL"
            | "__CF_USER_TEXT_ENCODING"
            | "TMPDIR"
            | "LANG"
            | "LC_ALL"
            | "LC_CTYPE"
            | "LC_MESSAGES"
            | "SDKROOT"
            | "DEVELOPER_DIR"
            | "CPATH"
            | "LIBRARY_PATH"
            | "SOURCE_DATE_EPOCH"
            | "ZERO_AR_DATE"
            | "SSH_AUTH_SOCK"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "NO_PROXY"
            | "ALL_PROXY"
            | "CI"
    ) || upper.starts_with("SWIFTPM_")
        || upper.starts_with("GIT_")
}

/// Environment for trusted local `xcodebuild` runs. `xcodebuild` imports every environment
/// variable as a build setting, and link, App Intents and Info.plist tasks fold those into their
/// signatures: a different `PATH` or a per-session variable (terminal ids, agent session ids)
/// re-runs dozens of tasks on an otherwise unchanged rebuild. `stable` keeps a fixed allowlist
/// (toolchain, locale, proxy, git/SSH credentials helpers, SwiftPM) plus `XCLOOM_BUILD_ENV_PASS`;
/// `PATH` and `DEVELOPER_DIR` are set by the caller. Returns the env and the dropped names.
pub fn stable_build_env(
    raw: impl IntoIterator<Item = (String, String)>,
    policy: &CachePolicy,
) -> (HashMap<String, String>, Vec<String>) {
    let mut keep = HashMap::new();
    let mut dropped = Vec::new();
    for (k, v) in raw {
        let upper = k.trim().to_ascii_uppercase();
        let pass = !policy.stable_env
            || is_stable_env_key(&upper)
            || policy.env_pass.iter().any(|p| p.eq_ignore_ascii_case(&k));
        if pass {
            keep.insert(k, v);
        } else {
            dropped.push(k);
        }
    }
    dropped.sort();
    (keep, dropped)
}

/// Order-independent fingerprint of the build environment (names and values).
pub fn env_fingerprint(env: &HashMap<String, String>) -> String {
    let mut keys: Vec<&String> = env.keys().collect();
    keys.sort();
    let mut h = Sha256::new();
    for k in keys {
        h.update(k.as_bytes());
        h.update([0]);
        h.update(env[k].as_bytes());
        h.update([0]);
    }
    hex::encode(&h.finalize()[..8])
}

// ------------------------------------------------------------------------------ SwiftPM checkouts

/// `Package.resolved` of the workspace/project selected by `container_args`
/// (`-workspace X` / `-project Y`), relative to `repo`.
pub fn package_resolved_path(repo: &Path, container_args: &[String]) -> Option<PathBuf> {
    let mut it = container_args.iter();
    while let Some(a) = it.next() {
        let Some(v) = it.clone().next() else { break };
        let base = repo.join(v);
        let candidate = match a.as_str() {
            "-workspace" => base.join("xcshareddata/swiftpm/Package.resolved"),
            "-project" => base.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
            _ => continue,
        };
        return candidate.is_file().then_some(candidate);
    }
    None
}

/// Locate the authoritative `Package.resolved` for a standalone `Package.swift` directory:
/// checks `<pkg_root>/Package.resolved` first, then walks ancestors up to `confine_root`
/// (inclusive) looking for `<dir>/Package.resolved`, `<dir>/*.xcworkspace/xcshareddata/swiftpm/Package.resolved`,
/// or `<dir>/*.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`.
pub fn standalone_spm_package_resolved_path(
    pkg_root: &Path,
    confine_root: &Path,
) -> Option<PathBuf> {
    let pkg_canon = fs::canonicalize(pkg_root).unwrap_or_else(|_| pkg_root.to_path_buf());
    let confine_canon =
        fs::canonicalize(confine_root).unwrap_or_else(|_| confine_root.to_path_buf());
    let direct = pkg_canon.join("Package.resolved");
    if direct.is_file() {
        return Some(direct);
    }
    let mut cur = pkg_canon.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(&confine_canon) && dir != confine_canon {
            break;
        }
        let dir_pr = dir.join("Package.resolved");
        if dir_pr.is_file() {
            return Some(dir_pr);
        }
        if let Ok(rd) = fs::read_dir(dir) {
            let mut ws_candidates: Vec<PathBuf> = Vec::new();
            let mut proj_candidates: Vec<PathBuf> = Vec::new();
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_dir() {
                    continue;
                }
                match p.extension().and_then(|s| s.to_str()) {
                    Some("xcworkspace") => {
                        let pr = p.join("xcshareddata/swiftpm/Package.resolved");
                        if pr.is_file() {
                            ws_candidates.push(pr);
                        }
                    }
                    Some("xcodeproj") => {
                        let pr =
                            p.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
                        if pr.is_file() {
                            proj_candidates.push(pr);
                        }
                    }
                    _ => {}
                }
            }
            ws_candidates.sort();
            if let Some(found) = ws_candidates.into_iter().next() {
                return Some(found);
            }
            proj_candidates.sort();
            if let Some(found) = proj_candidates.into_iter().next() {
                return Some(found);
            }
        }
        if dir == confine_canon {
            break;
        }
        cur = dir.parent();
    }
    None
}

/// Content key of a resolved package graph for one Xcode build.
pub fn spm_snapshot_key(resolved: &[u8], xcode_build: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-spm-v1\0");
    h.update(xcode_build.as_bytes());
    h.update([0]);
    h.update(resolved);
    hex::encode(&h.finalize()[..12])
}

pub fn spm_store_dir(cache_base: &Path) -> PathBuf {
    cache_base.join("source-packages")
}

/// True iff `snap` is a completely committed shared `SourcePackages` snapshot (containing both
/// `checkouts/` and the atomic completion marker `.xcloom-snapshot-complete`).
pub fn is_complete_spm_snapshot(snap: &Path) -> bool {
    snap.join("checkouts").is_dir() && snap.join(SPM_SNAPSHOT_COMPLETE_MARKER).is_file()
}

/// Compute the expected SwiftPM snapshot key for `resolved` (`Package.resolved`) and `xcode_build`.
pub fn expected_spm_snapshot_key(
    resolved: Option<&Path>,
    xcode_build: &str,
) -> Result<Option<String>> {
    let Some(resolved) = resolved.filter(|p| p.is_file()) else {
        return Ok(None);
    };
    Ok(Some(spm_snapshot_key(&fs::read(resolved)?, xcode_build)))
}

/// True iff `derived_data/SourcePackages/checkouts` exists AND its `.xcloom-resolved-hash` marker
/// matches `expected_key` exactly (proving checkouts were resolved or seeded for that exact
/// `Package.resolved` + Xcode build rather than left stale from an earlier revision).
pub fn source_packages_matches_key(derived_data: &Path, expected_key: &str) -> bool {
    let local = derived_data.join("SourcePackages");
    local.join("checkouts").is_dir()
        && fs::read_to_string(local.join(SPM_HASH_MARKER))
            .ok()
            .as_deref()
            .map(str::trim)
            == Some(expected_key)
}

/// Remove any existing `.xcloom-resolved-hash` marker inside `derived_data/SourcePackages` before
/// invoking `xcodebuild -resolvePackageDependencies` so an interrupted resolve never leaves a
/// stale marker behind.
pub fn clear_source_packages_marker(derived_data: &Path) {
    let _ = fs::remove_file(derived_data.join("SourcePackages").join(SPM_HASH_MARKER));
}

/// Stamp `derived_data/SourcePackages/.xcloom-resolved-hash` AFTER `xcodebuild` (or
/// `xcodebuild -resolvePackageDependencies`) has freshly verified/resolved checkouts against
/// `resolved` (`Package.resolved`). Never call on unverified checkouts.
pub fn mark_source_packages_verified(
    derived_data: &Path,
    resolved: Option<&Path>,
    xcode_build: &str,
) -> Result<Option<String>> {
    let Some(key) = expected_spm_snapshot_key(resolved, xcode_build)? else {
        return Ok(None);
    };
    let local = derived_data.join("SourcePackages");
    if !local.join("checkouts").is_dir() {
        return Ok(None);
    }
    fs::write(local.join(SPM_HASH_MARKER), &key)?;
    Ok(Some(key))
}

/// Seed `derived_data/SourcePackages` copy-on-write (APFS `clonefile`) from the shared snapshot
/// matching the worktree's current `Package.resolved`. Each worktree keeps a private copy, so
/// concurrent builds never write to the same SwiftPM state. Returns a decision line.
pub fn seed_source_packages(
    cache_base: &Path,
    derived_data: &Path,
    resolved: Option<&Path>,
    xcode_build: &str,
) -> Result<Option<String>> {
    let Some(resolved) = resolved else {
        return Ok(Some(
            "SwiftPM: no Package.resolved yet; packages resolve inside this worktree".into(),
        ));
    };
    let key = spm_snapshot_key(&fs::read(resolved)?, xcode_build);
    let local = derived_data.join("SourcePackages");
    if source_packages_matches_key(derived_data, &key) {
        return Ok(Some(format!(
            "SwiftPM: checkouts already match Package.resolved ({key})"
        )));
    }
    let snap = spm_store_dir(cache_base).join(&key);
    if !is_complete_spm_snapshot(&snap) {
        return Ok(Some(format!(
            "SwiftPM: first build of Package.resolved {key}; checkouts will be published for other worktrees"
        )));
    }
    let tmp = derived_data.join(format!(".SourcePackages.seed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    xcloom_core::fs_clone::clone_or_copy_entry(&snap, &tmp)
        .with_context(|| format!("cloning SwiftPM snapshot {}", snap.display()))?;
    let _ = fs::remove_file(tmp.join(SPM_SNAPSHOT_COMPLETE_MARKER));
    if local.exists() {
        fs::remove_dir_all(&local).with_context(|| format!("removing {}", local.display()))?;
    }
    fs::rename(&tmp, &local)?;
    fs::write(local.join(SPM_HASH_MARKER), &key)?;
    touch(&snap);
    Ok(Some(format!(
        "SwiftPM: checkouts seeded from shared snapshot {key}"
    )))
}

/// Publish this worktree's verified `SourcePackages` checkouts under the key of `Package.resolved`,
/// atomically, and trim old snapshots.
///
/// Safety invariant: NEVER stamps or overwrites `.xcloom-resolved-hash` on unverified checkouts!
/// Callers must only publish after `derived_data/SourcePackages` was freshly resolved by
/// `xcodebuild` (and marked via [`mark_source_packages_verified`]) or seeded for the exact key.
/// Destination snapshot check, partial-snapshot repair, rename commit, and trim are serialized
/// behind a cross-process `flock` (`.publish.lock` in the snapshot store directory) so concurrent
/// publishers can never race and delete a freshly committed snapshot.
pub fn publish_source_packages(
    cache_base: &Path,
    derived_data: &Path,
    resolved: Option<&Path>,
    xcode_build: &str,
) -> Result<Option<String>> {
    static PUBLISH_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let Some(key) = expected_spm_snapshot_key(resolved, xcode_build)? else {
        return Ok(None);
    };
    let local = derived_data.join("SourcePackages");
    if !source_packages_matches_key(derived_data, &key) {
        return Ok(None);
    }
    let store = spm_store_dir(cache_base);
    let dest = store.join(&key);
    if is_complete_spm_snapshot(&dest) {
        return Ok(None);
    }
    fs::create_dir_all(&store)?;
    let seq = PUBLISH_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = store.join(format!(".tmp-{key}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    xcloom_core::fs_clone::clone_or_copy_entry(&local, &tmp)?;
    fs::write(tmp.join(SPM_SNAPSHOT_COMPLETE_MARKER), &key)?;

    // Serialize destination existence check, partial-snapshot repair, atomic commit, and trim
    // across concurrent threads and processes via `.publish.lock` in `store`.
    let publish_lock_path = store.join(".publish.lock");
    let Some(_publish_lock) = ActivityLock::exclusive_blocking(&publish_lock_path) else {
        let _ = fs::remove_dir_all(&tmp);
        anyhow::bail!(
            "failed to acquire SwiftPM snapshot publish lock {}",
            publish_lock_path.display()
        );
    };

    // Re-check under the lock: a concurrent publisher may have committed a complete snapshot
    // while we were cloning `local -> tmp`. Never touch or replace a complete snapshot.
    if is_complete_spm_snapshot(&dest) {
        let _ = fs::remove_dir_all(&tmp);
        return Ok(None);
    }

    // Repair any interrupted/partial directory at `dest` (lacking `.xcloom-snapshot-complete`)
    // by moving it aside before renaming the new complete snapshot into place.
    if dest.exists() {
        let broken = store.join(format!(".partial-{key}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&broken);
        if fs::rename(&dest, &broken).is_ok() {
            let _ = fs::remove_dir_all(&broken);
        } else {
            let _ = fs::remove_dir_all(&dest);
        }
    }

    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(err).with_context(|| {
            format!(
                "committing SwiftPM snapshot {} -> {}",
                tmp.display(),
                dest.display()
            )
        });
    }
    trim_dir_entries(&store, MAX_SPM_SNAPSHOTS);
    Ok(Some(format!("SwiftPM: published checkouts snapshot {key}")))
}

/// Atomically publish a verified standalone `SourcePackages` directory (containing `checkouts/`)
/// into `<cache_base>/source-packages/<key>` behind `.publish.lock`, returning the committed
/// snapshot directory path so subsequent worktrees can reuse it directly with zero re-clone.
pub fn publish_source_packages_dir_for_key(
    cache_base: &Path,
    source_packages_dir: &Path,
    key: &str,
) -> Result<PathBuf> {
    static STANDALONE_PUB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let store = spm_store_dir(cache_base);
    let dest = store.join(key);
    if is_complete_spm_snapshot(&dest) {
        touch(&dest);
        return Ok(dest);
    }
    if !source_packages_dir.join("checkouts").is_dir() {
        anyhow::bail!(
            "cannot publish SwiftPM snapshot from {}: missing checkouts/",
            source_packages_dir.display()
        );
    }
    fs::create_dir_all(&store)?;
    let seq = STANDALONE_PUB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = store.join(format!(".tmp-spm-{key}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    xcloom_core::fs_clone::clone_or_copy_entry(source_packages_dir, &tmp)?;
    fs::write(tmp.join(SPM_HASH_MARKER), key)?;
    fs::write(tmp.join(SPM_SNAPSHOT_COMPLETE_MARKER), key)?;

    let publish_lock_path = store.join(".publish.lock");
    let Some(_publish_lock) = ActivityLock::exclusive_blocking(&publish_lock_path) else {
        let _ = fs::remove_dir_all(&tmp);
        anyhow::bail!(
            "failed to acquire SwiftPM snapshot publish lock {}",
            publish_lock_path.display()
        );
    };

    if is_complete_spm_snapshot(&dest) {
        let _ = fs::remove_dir_all(&tmp);
        touch(&dest);
        return Ok(dest);
    }
    if dest.exists() {
        let broken = store.join(format!(".partial-spm-{key}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&broken);
        if fs::rename(&dest, &broken).is_ok() {
            let _ = fs::remove_dir_all(&broken);
        } else {
            let _ = fs::remove_dir_all(&dest);
        }
    }
    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(err).with_context(|| {
            format!(
                "committing standalone SwiftPM snapshot {} -> {}",
                tmp.display(),
                dest.display()
            )
        });
    }
    trim_dir_entries(&store, MAX_SPM_SNAPSHOTS);
    Ok(dest)
}

fn touch(p: &Path) {
    if let Ok(f) = fs::File::open(p) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// Keep the `keep` most recently modified child directories of `dir` (dot-entries ignored).
fn trim_dir_entries(dir: &Path, keep: usize) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<(SystemTime, PathBuf)> = rd
        .flatten()
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            m.is_dir()
                .then(|| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), e.path()))
        })
        .collect();
    entries.sort_by_key(|e| std::cmp::Reverse(e.0));
    for (_, p) in entries.into_iter().skip(keep) {
        let _ = fs::remove_dir_all(p);
    }
}

// ------------------------------------------------------------------------------ disk hygiene

/// Record which worktree owns a DerivedData folder (used to collect folders of deleted worktrees).
pub fn mark_derived_data_owner(derived_data: &Path, worktree: &Path) {
    let _ = fs::create_dir_all(derived_data);
    let _ = fs::write(
        derived_data.join(DD_OWNER_MARKER),
        worktree.to_string_lossy().as_bytes(),
    );
}

/// Remove `derived-data/*` folders whose owning worktree no longer exists and which have not
/// been touched for `min_idle`. Folders without an owner marker are never touched.
pub fn collect_orphan_derived_data(
    dd_root: &Path,
    min_idle: Duration,
    now: SystemTime,
) -> (u64, u64) {
    let mut removed = 0u64;
    let mut bytes = 0u64;
    let Ok(rd) = fs::read_dir(dd_root) else {
        return (0, 0);
    };
    for e in rd.flatten() {
        let dir = e.path();
        let Ok(owner) = fs::read_to_string(dir.join(DD_OWNER_MARKER)) else {
            continue;
        };
        if owner.trim().is_empty() || Path::new(owner.trim()).exists() {
            continue;
        }
        let idle = fs::metadata(dir.join(DD_OWNER_MARKER))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .unwrap_or_default();
        if idle < min_idle {
            continue;
        }
        let sz = dir_size(&dir);
        if fs::remove_dir_all(&dir).is_ok() {
            removed += 1;
            bytes += sz;
        }
    }
    (removed, bytes)
}

fn dir_size(p: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(p) else { return 0 };
    rd.flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_size(&e.path()),
            Ok(t) if t.is_file() => e.metadata().map(|m| m.len()).unwrap_or(0),
            _ => 0,
        })
        .sum()
}

/// Advisory `flock(2)` on a lock file. Builds hold it shared while `xcodebuild` runs; automatic
/// CAS collection only proceeds when it can take it exclusively without waiting.
pub struct ActivityLock {
    _file: xcloom_core::fs_safe::LockedFile,
}

enum ActivityLockMode {
    Shared,
    ExclusiveBlocking,
    TryExclusive,
}

impl ActivityLock {
    fn lock(path: &Path, mode: ActivityLockMode) -> Option<Self> {
        if let Some(p) = path.parent() {
            let _ = fs::create_dir_all(p);
        }
        let mut opts = fs::OpenOptions::new();
        opts.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_CLOEXEC);
        }
        let file = opts.open(path).ok()?;
        let locked = match mode {
            ActivityLockMode::Shared => xcloom_core::fs_safe::LockedFile::lock_shared(file).ok()?,
            ActivityLockMode::ExclusiveBlocking => {
                xcloom_core::fs_safe::LockedFile::lock_exclusive(file).ok()?
            }
            ActivityLockMode::TryExclusive => {
                xcloom_core::fs_safe::LockedFile::try_lock_exclusive(file).ok()??
            }
        };
        Some(Self { _file: locked })
    }

    /// Shared lock held for the duration of a build (blocks only while a collection runs).
    pub fn shared(path: &Path) -> Option<Self> {
        Self::lock(path, ActivityLockMode::Shared)
    }

    /// Exclusive lock, waiting for other holders (short critical sections only).
    pub fn exclusive_blocking(path: &Path) -> Option<Self> {
        Self::lock(path, ActivityLockMode::ExclusiveBlocking)
    }

    /// Exclusive lock if nobody holds the lock, otherwise `None` immediately.
    pub fn try_exclusive(path: &Path) -> Option<Self> {
        Self::lock(path, ActivityLockMode::TryExclusive)
    }
}

pub fn activity_lock_path(cache_base: &Path) -> PathBuf {
    cache_base.join(".xcloom-build-activity.lock")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectCasGcStats {
    pub roots_scanned: usize,
    /// Roots skipped because a build held their `.gc.lock`.
    pub roots_busy: usize,
    pub total_bytes_before: u64,
    pub total_bytes_after: u64,
    pub removed_entries: usize,
    pub temp_entries_cleaned: usize,
    pub reclaimed_bytes: u64,
}

/// Collect client Direct-CAS roots (`direct-cas/`, `untrusted/direct-cas/`, and
/// `global-direct-cas/`) under `cache_base` plus an optional explicit global Direct-CAS directory.
/// The user's shared global Direct-CAS root for local builds. This crate's unit tests never get
/// it: `xcloom_direct`'s own `cfg!(test)` guard does not cover them, and without this a test
/// build's auto GC walked (and could evict from) the developer's real `~/.cache/xcloom` cache.
pub(crate) fn global_direct_cas_dir() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    xcloom_direct::default_global_direct_cas_dir()
}

pub fn client_direct_cas_roots(cache_base: &Path, global_cas_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = vec![
        cache_base.join("direct-cas"),
        cache_base.join("untrusted").join("direct-cas"),
        cache_base.join("global-direct-cas"),
    ];
    if let Some(gdir) = global_cas_dir
        && !roots.iter().any(|r| r == gdir)
    {
        roots.push(gdir.to_path_buf());
    }
    roots
}

fn direct_cas_entry_size_and_mtime(path: &Path) -> (u64, SystemTime) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, SystemTime::UNIX_EPOCH);
    };
    if meta.file_type().is_symlink() {
        return (0, meta.modified().unwrap_or(SystemTime::UNIX_EPOCH));
    }
    let mut newest = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    if meta.is_file() {
        return (meta.len(), newest);
    }
    if !meta.is_dir() {
        return (0, newest);
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if let Ok(mt) = m.modified()
                && mt > newest
            {
                newest = mt;
            }
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                total = total.saturating_add(m.len());
            }
        }
    }
    (total, newest)
}

/// Move a Direct-CAS entry (and its seal) into `<root>/.trash`. Deleted for real after the
/// root's lock is released.
fn trash_direct_cas_entry(root: &Path, path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    let Ok(trash) = xcloom_core::cas_entry::gate::trash_dir(root) else {
        return remove_direct_cas_entry_safe(path);
    };
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dest = trash.join(format!(
        "{}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        path.file_name().and_then(|n| n.to_str()).unwrap_or("entry")
    ));
    // Entry first, then its seal: an entry left in place without its seal reads as usable.
    let moved = fs::rename(path, &dest).is_ok() || remove_direct_cas_entry_safe(path);
    if moved {
        let _ = fs::remove_file(xcloom_core::cas_entry::seal_path(path));
    }
    moved
}

fn empty_trash(root: &Path) {
    let trash = root.join(xcloom_core::cas_entry::gate::TRASH_DIR_NAME);
    if let Ok(rd) = fs::read_dir(&trash) {
        for ent in rd.flatten() {
            remove_direct_cas_entry_safe(&ent.path());
        }
    }
}

fn remove_direct_cas_entry_safe(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if meta.is_dir() {
        fs::remove_dir_all(path).is_ok()
    } else if meta.is_file() {
        fs::remove_file(path).is_ok()
    } else {
        false
    }
}

/// `(root, entry, size, mtime)` of one collectable Direct-CAS entry.
type GcCandidate = (PathBuf, PathBuf, u64, SystemTime);

/// Directories under `root` whose children are cache entries: each top-level bucket, except
/// `perfile-*` buckets, whose subdirectories (`objs/`, `iface/`, `manifests/`, ...) hold the
/// entries.
fn direct_cas_buckets(root: &Path, skipped: &[&str]) -> Vec<PathBuf> {
    let subdirs = |dir: &Path| -> Vec<(String, PathBuf)> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        rd.flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                let meta = fs::symlink_metadata(e.path()).ok()?;
                (!name.starts_with('.') && meta.is_dir() && !meta.file_type().is_symlink())
                    .then(|| (name, e.path()))
            })
            .collect()
    };
    let mut out = Vec::new();
    for (name, path) in subdirs(root) {
        if skipped.contains(&name.as_str()) {
            continue;
        }
        if name.starts_with("perfile-") {
            out.extend(subdirs(&path).into_iter().map(|(_, p)| p));
        } else {
            out.push(path);
        }
    }
    out
}

/// Bounded mtime/size-budget LRU garbage collector for client Direct-CAS roots (`direct-cas/`,
/// `untrusted/direct-cas/`, `global-direct-cas/`).
///
/// 1. Cleans stale hidden temp staging files/dirs (`.stage-*`, `.tmp*`, `.work-*`, `.batch-*`,
///    `.remote-tmp-*`, `.iso*`) older than 1 hour.
/// 2. Evicts bucket entries older than `max_age_days` (when `max_age_days > 0`).
/// 3. Evicts oldest-mtime entries (LRU) until total size across all roots is `<= max_bytes`.
pub fn gc_direct_cas_at(
    roots: &[PathBuf],
    max_bytes: u64,
    max_age_days: u64,
    now: SystemTime,
) -> Result<DirectCasGcStats> {
    const STALE_TEMP_AGE: Duration = Duration::from_secs(3600);
    const SKIPPED_TOP_DIRS: &[&str] = &[
        "module-cache",
        "watchos-module-cache",
        "host-module-cache",
        "toolchain-meta",
    ];

    let mut stats = DirectCasGcStats::default();
    let mut entries: Vec<GcCandidate> = Vec::new();
    let mut seen_roots: Vec<PathBuf> = Vec::new();

    // Builds hold each root's `.gc.lock` shared while they read it; a busy root is skipped, not
    // waited for. Locks are held until every victim is in `.trash`.
    let mut gates = Vec::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if seen_roots.contains(&canon) {
            continue;
        }
        seen_roots.push(canon);
        let Some(gate) = xcloom_core::cas_entry::gate::try_exclusive(root) else {
            stats.roots_busy += 1;
            continue;
        };
        gates.push(gate);
        stats.roots_scanned += 1;

        for bpath in direct_cas_buckets(root, SKIPPED_TOP_DIRS) {
            let Ok(items) = fs::read_dir(&bpath) else {
                continue;
            };
            for item_ent in items.flatten() {
                let ipath = item_ent.path();
                let Some(iname) = item_ent.file_name().to_str().map(String::from) else {
                    continue;
                };
                let Ok(imeta) = fs::symlink_metadata(&ipath) else {
                    continue;
                };
                if imeta.file_type().is_symlink() {
                    continue;
                }
                if iname.starts_with('.') {
                    let is_temp = iname.starts_with(".stage-")
                        || iname.starts_with(".tmp")
                        || iname.starts_with(".work-")
                        || iname.starts_with(".batch-")
                        || iname.starts_with(".remote-tmp-")
                        || iname.starts_with(".iso");
                    if is_temp {
                        let (sz, mt) = direct_cas_entry_size_and_mtime(&ipath);
                        let stale = now
                            .duration_since(mt)
                            .map(|age| age >= STALE_TEMP_AGE)
                            .unwrap_or(false);
                        if stale && remove_direct_cas_entry_safe(&ipath) {
                            stats.temp_entries_cleaned += 1;
                            stats.reclaimed_bytes = stats.reclaimed_bytes.saturating_add(sz);
                        }
                    }
                    continue;
                }
                if iname == "_spm-cache" {
                    continue;
                }
                if xcloom_core::cas_entry::is_seal_name(&iname) {
                    // A seal whose entry is gone is dead weight; live seals go with their entry.
                    let entry = ipath.with_file_name(
                        iname.trim_end_matches(xcloom_core::cas_entry::SEAL_SUFFIX),
                    );
                    if fs::symlink_metadata(&entry).is_err() {
                        let _ = fs::remove_file(&ipath);
                    }
                    continue;
                }
                let (sz, mut mt) = direct_cas_entry_size_and_mtime(&ipath);
                // Hits refresh the seal, not the entry (`cas_entry::note_hit`).
                if let Ok(seal_mt) = fs::metadata(xcloom_core::cas_entry::seal_path(&ipath))
                    .and_then(|m| m.modified())
                {
                    mt = mt.max(seal_mt);
                }
                stats.total_bytes_before = stats.total_bytes_before.saturating_add(sz);
                entries.push((root.clone(), ipath, sz, mt));
            }
        }
    }

    let max_age =
        (max_age_days > 0).then(|| Duration::from_secs(max_age_days.saturating_mul(86_400)));
    let mut survivors: Vec<GcCandidate> = Vec::with_capacity(entries.len());
    let mut remaining_bytes = stats.total_bytes_before;

    for (root, path, sz, mt) in entries {
        let expired = max_age.is_some_and(|limit| {
            now.duration_since(mt)
                .map(|age| age >= limit)
                .unwrap_or(false)
        });
        if expired && trash_direct_cas_entry(&root, &path) {
            stats.removed_entries += 1;
            stats.reclaimed_bytes = stats.reclaimed_bytes.saturating_add(sz);
            remaining_bytes = remaining_bytes.saturating_sub(sz);
        } else {
            survivors.push((root, path, sz, mt));
        }
    }

    // Oldest mtime first (LRU), tie-breaking deterministically by path.
    survivors.sort_by(|a, b| a.3.cmp(&b.3).then_with(|| a.1.cmp(&b.1)));

    for (root, path, sz, _mt) in survivors {
        if remaining_bytes <= max_bytes {
            break;
        }
        if trash_direct_cas_entry(&root, &path) {
            stats.removed_entries += 1;
            stats.reclaimed_bytes = stats.reclaimed_bytes.saturating_add(sz);
            remaining_bytes = remaining_bytes.saturating_sub(sz);
        }
    }

    stats.total_bytes_after = remaining_bytes;
    let locked_roots: Vec<PathBuf> = gates.iter().map(|g| g.root().to_path_buf()).collect();
    drop(gates);
    for root in &locked_roots {
        empty_trash(root);
    }
    Ok(stats)
}

/// Automatic disk hygiene after a local build: bounded CAS (`gc_l1` + Direct-CAS LRU budget + age),
/// orphaned DerivedData folders of deleted worktrees. Runs at most once per [`AUTO_GC_INTERVAL`]
/// and only when no other local build is running. Returns a JSON summary, or `Null` when skipped.
/// `global_direct_cas` is the shared global Direct-CAS root, when the build uses one.
pub fn maybe_auto_gc(
    cache_base: &Path,
    l1_dir: &Path,
    global_direct_cas: Option<&Path>,
    policy: &CachePolicy,
    now: SystemTime,
) -> Value {
    if policy.cas_max_bytes == 0 {
        return json!({"skipped": format!("{ENV_CAS_MAX_GB}=0")});
    }
    let stamp = cache_base.join(".xcloom-auto-gc.stamp");
    let due = fs::metadata(&stamp)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| now.duration_since(t).ok())
        .is_none_or(|age| age >= AUTO_GC_INTERVAL);
    if !due {
        return Value::Null;
    }
    let Some(_excl) = ActivityLock::try_exclusive(&activity_lock_path(cache_base)) else {
        return json!({"skipped": "another local build is running"});
    };
    let gc =
        xcloom_cas::store::gc_l1_at(l1_dir, policy.cas_max_bytes, policy.cas_max_age_days, now);
    let direct_roots = client_direct_cas_roots(cache_base, global_direct_cas);
    let direct_gc = gc_direct_cas_at(
        &direct_roots,
        policy.cas_max_bytes,
        policy.cas_max_age_days,
        now,
    );
    // The next build tries again when a root was busy or a collection failed; only a complete
    // pass waits for the next interval.
    let complete = gc.is_ok() && direct_gc.as_ref().is_ok_and(|st| st.roots_busy == 0);
    if complete {
        let _ = fs::write(&stamp, b"");
    }
    let direct_error = direct_gc.as_ref().err().map(|e| e.to_string());
    let direct_gc = direct_gc.unwrap_or_default();
    let (dd_removed, dd_bytes) = collect_orphan_derived_data(
        &cache_base.join("derived-data"),
        Duration::from_secs(24 * 3600),
        now,
    );
    // The CAS plugin's local store duplicates what the embedded CAS serves; Xcode reports when it
    // exceeds COMPILATION_CACHE_LIMIT_SIZE but was not observed to shrink it, so drop it whole
    // when it exceeds the budget (no local build is running: we hold the exclusive lock).
    let stored_builds_removed =
        crate::product_reuse::collect_old_stored_builds(cache_base, policy.cas_max_age_days, now);
    let plugin = plugin_cas_path(cache_base);
    let plugin_bytes = dir_size(&plugin);
    let plugin_dropped = plugin_bytes > policy.cas_max_bytes && fs::remove_dir_all(&plugin).is_ok();
    match gc {
        Ok(st) => json!({
            "cas_bytes_before": st.total_bytes_before,
            "cas_bytes_after": st.total_bytes_after,
            "cas_removed_files": st.removed_files,
            "cas_budget_bytes": policy.cas_max_bytes,
            "cas_max_age_days": policy.cas_max_age_days,
            "direct_cas_bytes_before": direct_gc.total_bytes_before,
            "direct_cas_bytes_after": direct_gc.total_bytes_after,
            "direct_cas_removed_entries": direct_gc.removed_entries,
            "direct_cas_reclaimed_bytes": direct_gc.reclaimed_bytes,
            "direct_cas_roots_busy": direct_gc.roots_busy,
            "direct_cas_error": direct_error,
            "plugin_store_bytes": plugin_bytes,
            "plugin_store_dropped": plugin_dropped,
            "orphan_derived_data_removed": dd_removed,
            "orphan_derived_data_bytes": dd_bytes,
            "stored_builds_removed": stored_builds_removed,
        }),
        Err(e) => json!({"error": e.to_string()}),
    }
}

// ------------------------------------------------------------------------------ CAS socket path

/// Socket path for the embedded CAS server of one worktree, stable across its builds.
///
/// `COMPILATION_CACHE_REMOTE_SERVICE_PATH` is a build setting: a fresh random socket directory
/// per build makes every `ProcessInfoPlistFile` re-run on an unchanged rebuild and makes
/// swift-driver see changed arguments, which turns a one-line edit into a whole-module
/// recompilation. The path is derived from the DerivedData folder (one per worktree) under a
/// per-user `0700` directory in `/tmp` (short enough for `SUN_LEN`), and guarded by a lock so a
/// second concurrent build of the same worktree falls back to `fallback_dir`.
pub fn stable_cas_socket(
    derived_data: &Path,
    fallback_dir: &Path,
) -> (PathBuf, Option<ActivityLock>) {
    let fallback = (fallback_dir.join("c.sock"), None);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = unsafe { libc::getuid() };
        let base = PathBuf::from(format!("/tmp/xcloom-{uid}"));
        let _ = fs::create_dir(&base);
        let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
        let Ok(meta) = fs::symlink_metadata(&base) else {
            return fallback;
        };
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return fallback;
        }
        let id = hex::encode(&Sha256::digest(derived_data.to_string_lossy().as_bytes())[..6]);
        let dir = base.join(id);
        let _ = fs::create_dir(&dir);
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() && m.uid() == uid => {}
            _ => return fallback,
        }
        let sock = dir.join("c.sock");
        if sock.as_os_str().len() >= 100 {
            return fallback;
        }
        match ActivityLock::try_exclusive(&dir.join("lock")) {
            Some(lock) => (sock, Some(lock)),
            None => fallback,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = derived_data;
        fallback
    }
}

// ------------------------------------------------------------------------------ pipeline glue

fn supported_priors_versions() -> Vec<String> {
    crate::swift_priors::SUPPORTED_VERSIONS
        .iter()
        .map(|(maj, min)| format!("{maj}.{min}"))
        .collect()
}

fn is_unsupported_priors_version(reason: &str) -> bool {
    crate::swift_priors::is_unverified_version_reason(reason)
}

fn build_priors_notices(skipped: &[(PathBuf, String)]) -> Vec<String> {
    let mut order: Vec<String> = Vec::new();
    let mut grouped: HashMap<String, (usize, String)> = HashMap::new();
    for (path, reason) in skipped {
        let base = if reason.starts_with("priors fix skipped:") {
            reason.clone()
        } else {
            format!("priors fix skipped: {reason}")
        };
        let label = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(String::from)
            .unwrap_or_else(|| path.display().to_string());
        grouped
            .entry(base.clone())
            .and_modify(|(count, _)| *count += 1)
            .or_insert_with(|| {
                order.push(base);
                (1, label)
            });
    }
    order
        .into_iter()
        .filter_map(|base| {
            let (count, first) = grouped.get(&base)?;
            if *count == 1 {
                Some(format!("{base} ({first})"))
            } else {
                Some(format!("{base} ({count} files, e.g. {first})"))
            }
        })
        .collect()
}

fn write_priors_fix_notices(priors_fix: &Value, mut out: impl std::io::Write) {
    for notice in crate::cache_explain::priors_fix_notices(priors_fix) {
        let _ = writeln!(out, "xcloom: {notice}");
    }
}

fn priors_fix_skipped_json(reason: &str) -> Value {
    json!({
        "enabled": true,
        "active": false,
        "skipped_reason": reason,
        "supported_versions": supported_priors_versions(),
        "files_scanned": 0,
        "files_patched": 0,
        "inputs_marked": 0,
        "skipped_unsupported_version": 0,
        "notices": [],
    })
}

/// Per-build state threaded through `run_local_pipeline` so the pipeline itself only needs a few
/// call sites: `filter_env` -> `prepare` -> `begin_build` -> `after_build` -> `json`.
pub struct LocalCacheSession {
    pub policy: CachePolicy,
    worktree: PathBuf,
    /// Caller's real worktree root (equals `worktree` unless executing inside a warm build slot).
    caller_worktree: PathBuf,
    derived_data: PathBuf,
    cache_base: PathBuf,
    l1_dir: PathBuf,
    resolved: Option<PathBuf>,
    xcode_build: String,
    developer_dir: String,
    cas_path: PathBuf,
    plan: LocalCachePlan,
    dropped_env: Vec<String>,
    lldbinit: Option<PathBuf>,
    activity: Option<ActivityLock>,
    untrusted_pr: bool,
    build_started_at: Option<SystemTime>,
    priors_fix: Option<Value>,
    report: Value,
    gc: Value,
    after_build_timings_ms: Value,
    notes: Vec<String>,
}

impl LocalCacheSession {
    pub fn new(worktree: &Path, derived_data: &Path, cache_base: &Path, l1_dir: &Path) -> Self {
        Self {
            policy: CachePolicy::from_process_env(),
            worktree: worktree.to_path_buf(),
            caller_worktree: worktree.to_path_buf(),
            derived_data: derived_data.to_path_buf(),
            cache_base: cache_base.to_path_buf(),
            l1_dir: l1_dir.to_path_buf(),
            resolved: None,
            xcode_build: String::new(),
            developer_dir: String::new(),
            cas_path: PathBuf::new(),
            plan: LocalCachePlan::default(),
            dropped_env: Vec::new(),
            lldbinit: None,
            activity: None,
            untrusted_pr: false,
            build_started_at: None,
            priors_fix: None,
            report: Value::Null,
            gc: Value::Null,
            after_build_timings_ms: Value::Null,
            notes: Vec::new(),
        }
    }

    /// Set the caller's real worktree path when `worktree` points at a warm build slot `src/`.
    /// Keeps `repo_family_id`, `cache-explain` ledger & `cache-why.json`, and `lldb_source_map`
    /// anchored to the caller's worktree while prefix-mapping and log parsing track `worktree`.
    pub fn set_caller_worktree(&mut self, caller_worktree: PathBuf) {
        self.caller_worktree = caller_worktree;
    }

    /// Mark whether this build comes from an untrusted PR (disables trusted-only shared caches
    /// and post-build hooks such as `.priors` incremental-state repair so local untrusted runs
    /// never read or write the user's shared `xcode-shared` / SwiftPM caches).
    pub fn set_untrusted_pr(&mut self, untrusted_pr: bool) {
        self.untrusted_pr = untrusted_pr;
        if untrusted_pr {
            self.policy.shared_modules = false;
            self.policy.shared_spm = false;
        }
    }

    /// Supply a pre-resolved Xcode product build version (e.g. from `resolve_job_xcode_install`)
    /// so `prepare` skips re-reading `Xcode.app/Contents/version.plist` and `Info.plist`.
    pub fn set_xcode_build(&mut self, xcode_build: String) {
        self.xcode_build = xcode_build;
    }

    pub fn policy(&self) -> &CachePolicy {
        &self.policy
    }

    fn priors_fix_json(&self) -> Value {
        if let Some(ref v) = self.priors_fix {
            return v.clone();
        }
        if !self.policy.fix_priors {
            return json!({ "enabled": false });
        }
        let reason = if self.untrusted_pr {
            "untrusted_pr"
        } else {
            "not_run"
        };
        priors_fix_skipped_json(reason)
    }

    fn run_priors_fix(&mut self, stderr: &mut impl std::io::Write) -> Value {
        if !self.policy.fix_priors {
            return json!({ "enabled": false });
        }
        if self.untrusted_pr {
            self.notes
                .push("swift priors fix: disabled for untrusted PR build".to_string());
            return priors_fix_skipped_json("untrusted_pr");
        }
        let Some(started_at) = self.build_started_at else {
            self.notes
                .push("swift priors fix: skipped (build start timestamp unavailable)".to_string());
            return priors_fix_skipped_json("build_start_unknown");
        };
        let intermediates = self
            .derived_data
            .join("Build")
            .join("Intermediates.noindex");
        if !intermediates.is_dir() {
            self.notes
                .push("swift priors fix: no Intermediates.noindex directory".to_string());
            return json!({
                "enabled": true,
                "active": true,
                "supported_versions": supported_priors_versions(),
                "files_scanned": 0,
                "files_patched": 0,
                "inputs_marked": 0,
                "skipped_unsupported_version": 0,
                "skipped_other": 0,
                "skipped": [],
                "notices": [],
                "seconds": 0.0,
            });
        }
        let t_priors = std::time::Instant::now();
        match crate::swift_priors::mark_replayed_inputs(&intermediates, started_at) {
            Ok(report) => {
                let elapsed = t_priors.elapsed().as_secs_f64();
                let skipped_unsupported = report
                    .skipped
                    .iter()
                    .filter(|(_, reason)| is_unsupported_priors_version(reason))
                    .count();
                let skipped_other = report.skipped.len().saturating_sub(skipped_unsupported);
                let skipped_json: Vec<Value> = report
                    .skipped
                    .iter()
                    .map(|(p, r)| json!({ "path": p.to_string_lossy(), "reason": r }))
                    .collect();
                let notices = build_priors_notices(&report.skipped);
                let mut note = format!(
                    "swift priors fix: marked {} input(s) across {}/{} .priors file(s)",
                    report.inputs_marked, report.files_changed, report.files_seen
                );
                if skipped_unsupported > 0 {
                    note.push_str(&format!(
                        "; skipped {skipped_unsupported} unverified format version(s)"
                    ));
                }
                if skipped_other > 0 {
                    note.push_str(&format!("; skipped {skipped_other} other"));
                }
                self.notes.push(note);
                for notice in &notices {
                    self.notes.push(notice.clone());
                }
                let out = json!({
                    "enabled": true,
                    "active": true,
                    "supported_versions": supported_priors_versions(),
                    "files_scanned": report.files_seen,
                    "files_patched": report.files_changed,
                    "inputs_marked": report.inputs_marked,
                    "skipped_unsupported_version": skipped_unsupported,
                    "skipped_other": skipped_other,
                    "skipped": skipped_json,
                    "notices": notices,
                    "seconds": elapsed,
                });
                write_priors_fix_notices(&out, stderr);
                out
            }
            Err(err) => {
                let msg = format!("{err:#}");
                let notice = format!("priors fix skipped: {msg}");
                self.notes.push(notice.clone());
                let out = json!({
                    "enabled": true,
                    "active": true,
                    "supported_versions": supported_priors_versions(),
                    "files_scanned": 0,
                    "files_patched": 0,
                    "inputs_marked": 0,
                    "skipped_unsupported_version": 0,
                    "skipped_other": 0,
                    "skipped": [],
                    "notices": [notice],
                    "error": msg,
                    "seconds": t_priors.elapsed().as_secs_f64(),
                });
                write_priors_fix_notices(&out, stderr);
                out
            }
        }
    }

    /// Trusted-build environment (see [`stable_build_env`]).
    pub fn filter_env(
        &mut self,
        raw: impl IntoIterator<Item = (String, String)>,
    ) -> HashMap<String, String> {
        let (env, dropped) = stable_build_env(raw, &self.policy);
        if !dropped.is_empty() {
            self.notes.push(format!(
                "build environment: {} session-specific variable(s) not passed to xcodebuild ({ENV_BUILD_ENV}=inherit passes all)",
                dropped.len()
            ));
        }
        self.dropped_env = dropped;
        env
    }

    /// Plan settings and return the arguments to append to `xcodebuild`.
    pub fn prepare(
        &mut self,
        container_args: &[String],
        cas_env: &[(String, String)],
        xcode_major: u32,
        build_env: &HashMap<String, String>,
        repo_cfg: Option<&xcloom_core::config::XCLoomRepoConfig>,
        extra_xcode_args: &[String],
    ) -> Vec<String> {
        let requested: Vec<String> = repo_cfg
            .into_iter()
            .flat_map(|c| c.build_settings.iter().chain(c.build_only_settings.iter()))
            .map(|(k, v)| format!("{k}={v}"))
            .chain(extra_xcode_args.iter().cloned())
            .collect();
        let requested = requested.as_slice();
        let developer_dir = build_env
            .get("DEVELOPER_DIR")
            .map(String::as_str)
            .unwrap_or("");
        mark_derived_data_owner(&self.derived_data, &self.worktree);
        self.plan = plan_local_cache(
            &LocalCacheInputs {
                worktree: &self.worktree,
                derived_data: &self.derived_data,
                cache_base: &self.cache_base,
                fallback_cas: &self.l1_dir,
                cas_env,
                xcode_major,
                requested,
            },
            &self.policy,
        );
        if self.caller_worktree != self.worktree {
            let caller_canon = fs::canonicalize(&self.caller_worktree)
                .unwrap_or_else(|_| self.caller_worktree.clone())
                .to_string_lossy()
                .into_owned();
            for (virt, real) in &mut self.plan.lldb_source_map {
                if virt == VIRTUAL_WORKTREE_ROOT {
                    *real = caller_canon.clone();
                }
            }
        }
        self.lldbinit = write_lldb_source_map(&self.derived_data, &self.plan.lldb_source_map);
        if self.xcode_build.is_empty() {
            self.xcode_build = crate::xcode_build_version(developer_dir);
        }
        self.developer_dir = developer_dir.to_string();
        self.cas_path = self
            .plan
            .settings
            .iter()
            .chain(requested.iter())
            .rev()
            .find_map(|s| s.strip_prefix("COMPILATION_CACHE_CAS_PATH="))
            .map(PathBuf::from)
            .unwrap_or_else(|| self.derived_data.join("CompilationCache.noindex"));
        self.resolved = package_resolved_path(&self.worktree, container_args);
        let mut out = self.plan.settings.clone();
        out.extend(self.plan.options.iter().cloned());
        out
    }

    /// Seed SwiftPM checkouts, record the build start time, and hold the shared build-activity
    /// lock while `xcodebuild` runs. Not called when the build is answered from existing products.
    pub fn begin_build(&mut self) {
        self.begin_build_at(SystemTime::now());
    }

    /// Deterministic variant of [`begin_build`] with an explicit build start timestamp.
    pub fn begin_build_at(&mut self, started_at: SystemTime) {
        self.build_started_at = Some(started_at);
        if self.policy.shared_spm {
            match seed_source_packages(
                &self.cache_base,
                &self.derived_data,
                self.resolved.as_deref(),
                &self.xcode_build,
            ) {
                Ok(Some(n)) => self.notes.push(n),
                Ok(None) => {}
                Err(e) => self.notes.push(format!("SwiftPM: seeding skipped ({e})")),
            }
        }
        self.activity = ActivityLock::shared(&activity_lock_path(&self.cache_base));
    }

    /// Product build version of the Xcode this build uses (empty when unknown).
    pub fn xcode_build(&self) -> &str {
        &self.xcode_build
    }

    pub fn developer_dir(&self) -> &str {
        &self.developer_dir
    }

    /// True when the project's package graph is pinned by a `Package.resolved` in the worktree.
    pub fn has_resolved_packages(&self) -> bool {
        self.resolved.is_some()
    }

    /// Persist the log, then (on success) optionally repair `.priors` incremental status for
    /// trusted local builds, publish SwiftPM checkouts, attribute cache misses and run bounded
    /// automatic disk collection. Returns the saved log path.
    pub fn after_build(
        &mut self,
        work_dir: &Path,
        log: &str,
        build_env: &HashMap<String, String>,
        succeeded: bool,
    ) -> Option<String> {
        let mut stderr = std::io::stderr();
        self.after_build_with_stderr(work_dir, log, build_env, succeeded, &mut stderr)
    }

    /// Same as [`after_build`], writing diagnostic notices to `stderr` (injectable for tests).
    pub(crate) fn after_build_with_stderr(
        &mut self,
        work_dir: &Path,
        log: &str,
        build_env: &HashMap<String, String>,
        succeeded: bool,
        stderr: &mut impl std::io::Write,
    ) -> Option<String> {
        let ms =
            |t: std::time::Instant| (t.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        let t_log = std::time::Instant::now();
        let log_path = work_dir.join("xcodebuild.log");
        let saved = fs::write(&log_path, log)
            .ok()
            .map(|_| log_path.to_string_lossy().into_owned());
        let log_write_ms = ms(t_log);
        if !succeeded {
            self.activity = None;
            self.priors_fix = Some(if !self.policy.fix_priors {
                json!({ "enabled": false })
            } else if self.untrusted_pr {
                priors_fix_skipped_json("untrusted_pr")
            } else {
                priors_fix_skipped_json("build_failed")
            });
            let failed_record = json!({
                "status": "failed",
                "worktree": fs::canonicalize(&self.caller_worktree).unwrap_or_else(|_| self.caller_worktree.clone()),
                "derived_data": self.derived_data,
                "cache_base": self.cache_base,
                "developer_dir": self.developer_dir,
                "cas_path": self.cas_path,
                "xcodebuild_log": saved,
                "cache_setup": self.setup_json(),
                "cache_report": Value::Null,
            });
            let t_cw = std::time::Instant::now();
            if let Err(err) = crate::cache_explain::write_cache_why_record(work_dir, &failed_record)
            {
                self.notes
                    .push(format!("cache-why failed record not written ({err})"));
            }
            self.after_build_timings_ms = json!({
                "log_write_ms": log_write_ms,
                "priors_fix_ms": 0.0,
                "spm_publish_ms": 0.0,
                "repo_family_ms": 0.0,
                "prior_ledger_snapshot_ms": 0.0,
                "explain_eval_ms": 0.0,
                "cache_explain_ms": 0.0,
                "auto_gc_ms": 0.0,
                "cache_why_write_ms": ms(t_cw),
            });
            return saved;
        }
        let t_priors = std::time::Instant::now();
        let priors_fix = self.run_priors_fix(stderr);
        let priors_fix_ms = ms(t_priors);
        self.priors_fix = Some(priors_fix.clone());
        let t_spm = std::time::Instant::now();
        if self.policy.shared_spm {
            // `xcodebuild` just completed a verified build against `self.resolved`, so stamp the
            // checkouts marker before publishing into the shared worktree snapshot store.
            let _ = mark_source_packages_verified(
                &self.derived_data,
                self.resolved.as_deref(),
                &self.xcode_build,
            );
            match publish_source_packages(
                &self.cache_base,
                &self.derived_data,
                self.resolved.as_deref(),
                &self.xcode_build,
            ) {
                Ok(Some(n)) => self.notes.push(n),
                Ok(None) => {}
                Err(e) => self
                    .notes
                    .push(format!("SwiftPM: publishing skipped ({e})")),
            }
        }
        let spm_publish_ms = ms(t_spm);
        let t_explain = std::time::Instant::now();
        let t_fam = std::time::Instant::now();
        let family = crate::cache_explain::repo_family_id(&self.caller_worktree);
        let repo_family_ms = ms(t_fam);
        let explain_ledger = if self.untrusted_pr {
            // Isolate untrusted builds from the shared trusted ledger: neither read trusted flags
            // nor snapshot/write `<cache_base>/cache-explain/`.
            crate::cache_explain::ledger_path(&self.cache_base.join("untrusted"), &family)
        } else {
            crate::cache_explain::ledger_path(&self.cache_base, &family)
        };
        let t_snap = std::time::Instant::now();
        let prior_ledger_path = if self.untrusted_pr {
            None
        } else {
            crate::cache_explain::snapshot_prior_ledger(&explain_ledger, work_dir).ok()
        };
        let prior_ledger_snapshot_ms = ms(t_snap);
        let t_eval = std::time::Instant::now();
        let decoder =
            crate::cache_explain::KeyDecoder::for_xcode(&self.developer_dir, &self.cas_path);
        let explain_inputs = crate::cache_explain::ExplainInputs {
            log,
            worktree: &self.caller_worktree,
            derived_data: &self.derived_data,
            cache_base: &self.cache_base,
            decoder: &decoder,
            ledger_path: &explain_ledger,
            build_env,
            dropped_env: &self.dropped_env,
        };
        self.report = if self.untrusted_pr {
            crate::cache_explain::explain_read_only(&explain_inputs)
        } else {
            crate::cache_explain::explain(&explain_inputs)
        };
        let explain_eval_ms = ms(t_eval);
        let cache_explain_ms = ms(t_explain);
        if let Some(o) = self.report.as_object_mut() {
            o.insert(
                "attribution_seconds".into(),
                json!(t_explain.elapsed().as_secs_f64()),
            );
            o.insert("priors_fix".into(), priors_fix);
        }
        self.activity = None;
        let t_gc = std::time::Instant::now();
        self.gc = if self.untrusted_pr {
            json!({"skipped": "untrusted_pr"})
        } else {
            maybe_auto_gc(
                &self.cache_base,
                &self.l1_dir,
                global_direct_cas_dir().as_deref(),
                &self.policy,
                SystemTime::now(),
            )
        };
        let auto_gc_ms = ms(t_gc);
        let t_cw = std::time::Instant::now();
        let roots = crate::cache_explain::Roots::new(
            &self.caller_worktree,
            &self.derived_data,
            &self.cache_base,
        );
        let env_digest = crate::cache_explain::env_digest_normalized(build_env, &roots);
        let cache_why_record = json!({
            "status": "ok",
            "worktree": fs::canonicalize(&self.caller_worktree).unwrap_or_else(|_| self.caller_worktree.clone()),
            "derived_data": self.derived_data,
            "cache_base": self.cache_base,
            "developer_dir": self.developer_dir,
            "cas_path": self.cas_path,
            "family": family,
            "xcodebuild_log": saved,
            "xcodebuild_log_sha256": crate::cache_explain::sha256_hex(log.as_bytes()),
            "prior_ledger_path": prior_ledger_path,
            "build_env_digest": env_digest,
            "dropped_env_count": self.dropped_env.len(),
            "cache_setup": self.setup_json(),
            "cache_report": self.report,
        });
        if let Err(err) = crate::cache_explain::write_cache_why_record(work_dir, &cache_why_record)
        {
            self.notes
                .push(format!("cache-why record not written ({err})"));
        }
        let cache_why_write_ms = ms(t_cw);
        self.after_build_timings_ms = json!({
            "log_write_ms": log_write_ms,
            "priors_fix_ms": priors_fix_ms,
            "spm_publish_ms": spm_publish_ms,
            "repo_family_ms": repo_family_ms,
            "prior_ledger_snapshot_ms": prior_ledger_snapshot_ms,
            "explain_eval_ms": explain_eval_ms,
            "cache_explain_ms": cache_explain_ms,
            "auto_gc_ms": auto_gc_ms,
            "cache_why_write_ms": cache_why_write_ms,
        });
        saved
    }

    /// Detailed millisecond breakdown of `after_build` steps.
    pub fn after_build_timings_ms(&self) -> Value {
        self.after_build_timings_ms.clone()
    }

    /// `cache_setup` JSON: what was shared/mapped and why.
    pub fn setup_json(&self) -> Value {
        let mut decisions = self.plan.decisions.clone();
        decisions.extend(self.notes.iter().cloned());
        json!({
            "prefix_mapping": self.plan.prefix_mapping,
            "lldb_source_map": self.plan.lldb_source_map.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
            "lldbinit": self.lldbinit,
            "decisions": decisions,
            "auto_gc": self.gc,
            "priors_fix": self.priors_fix_json(),
        })
    }

    /// `cache_report` JSON (see [`crate::cache_explain::explain`]); `null` for failed builds.
    pub fn report_json(&self) -> Value {
        self.report.clone()
    }
}

/// Tests that assert on `flock` state hold this for writing; tests that start child processes
/// hold it for reading. A child process has a copy of every open lock file from the moment it is
/// spawned until it executes its program, so a lock one test has just released can look held for
/// an instant while another test starts a process.
#[cfg(test)]
pub(crate) static CHILD_PROCESS_GATE: std::sync::RwLock<()> = std::sync::RwLock::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as Map;

    fn policy(pairs: &[(&str, &str)]) -> CachePolicy {
        let m: Map<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        CachePolicy::from_lookup(|k| m.get(k).cloned())
    }

    #[test]
    fn policy_defaults_are_shared_mapped_stable_and_bounded() {
        let p = policy(&[]);
        assert_eq!(p.prefix_map, PrefixMapMode::Auto);
        assert!(p.shared_spm && p.shared_modules && p.stable_env);
        assert!(p.fix_priors, "swift priors fix must default ON");
        assert_eq!(p.cas_max_bytes, 20 * 1024 * 1024 * 1024);
        assert_eq!(p.cas_max_age_days, 30);
        let q = policy(&[
            (ENV_PREFIX_MAP, "off"),
            (ENV_SHARED_SPM, "0"),
            (ENV_FIX_PRIORS, "off"),
            (ENV_BUILD_ENV, "inherit"),
            (ENV_CAS_MAX_GB, "0"),
            (ENV_BUILD_ENV_PASS, "FOO, BAR"),
        ]);
        assert_eq!(q.prefix_map, PrefixMapMode::Off);
        assert!(!q.shared_spm && !q.stable_env);
        assert!(!q.fix_priors);
        assert!(policy(&[(ENV_FIX_PRIORS, "on")]).fix_priors);
        assert!(policy(&[(ENV_FIX_PRIORS, "1")]).fix_priors);
        assert!(policy(&[(ENV_FIX_PRIORS, "true")]).fix_priors);
        assert!(policy(&[(ENV_FIX_PRIORS, "yes")]).fix_priors);
        assert!(!policy(&[(ENV_FIX_PRIORS, "off")]).fix_priors);
        assert!(!policy(&[(ENV_FIX_PRIORS, "0")]).fix_priors);
        assert!(!policy(&[(ENV_FIX_PRIORS, "false")]).fix_priors);
        assert!(!policy(&[(ENV_FIX_PRIORS, "no")]).fix_priors);
        assert_eq!(q.cas_max_bytes, 0);
        assert_eq!(q.env_pass, vec!["FOO".to_string(), "BAR".to_string()]);
    }

    #[test]
    fn coverage_and_test_requests_are_detected() {
        assert!(coverage_or_test_reason(["ENABLE_CODE_COVERAGE=YES"]).is_some());
        assert!(coverage_or_test_reason(["CLANG_COVERAGE_MAPPING[sdk=*]=yes"]).is_some());
        assert!(coverage_or_test_reason(["-enableCodeCoverage", "YES"]).is_some());
        assert!(coverage_or_test_reason(["build-for-testing"]).is_some());
        assert!(coverage_or_test_reason([
            "OTHER_SWIFT_FLAGS=-profile-generate -profile-coverage-mapping"
        ])
        .is_some());
        assert!(coverage_or_test_reason([
            "ENABLE_CODE_COVERAGE=NO",
            "-enableCodeCoverage",
            "NO",
            "build"
        ])
        .is_none());
    }

    #[test]
    fn path_spellings_cover_private_aliases_longest_first() {
        let v = path_spellings(Path::new("/private/tmp/does-not-exist-xcloom/wt"));
        assert!(v.contains(&"/private/tmp/does-not-exist-xcloom/wt".to_string()));
        assert!(v.contains(&"/tmp/does-not-exist-xcloom/wt".to_string()));
        assert!(v[0].len() >= v[v.len() - 1].len());
        let w = path_spellings(Path::new("/var/folders/x/wt/"));
        assert!(w.contains(&"/private/var/folders/x/wt".to_string()));
        assert!(w.contains(&"/var/folders/x/wt".to_string()));
        let u = path_spellings(Path::new("/Users/someone/app"));
        assert_eq!(u, vec!["/Users/someone/app".to_string()]);
    }

    #[test]
    fn prefix_mappings_put_nested_derived_data_first_and_quote_spaces() {
        let m = prefix_mappings(
            Path::new("/Users/a/My App"),
            Path::new("/Users/a/My App/DerivedData"),
        );
        assert_eq!(m[0], "\"/Users/a/My App/DerivedData=/^dd\"");
        assert_eq!(m[1], "\"/Users/a/My App=/^wt\"");
        let n = prefix_mappings(Path::new("/w=x/app"), Path::new("/dd"));
        assert_eq!(n, vec!["/dd=/^dd".to_string()]);
    }

    #[test]
    fn plan_maps_paths_and_shares_modules() {
        let td = tempfile::tempdir().unwrap();
        let wt = td.path().join("wt");
        let dd = td.path().join("dd");
        fs::create_dir_all(&wt).unwrap();
        let cas_env = vec![(
            "COMPILATION_CACHE_ENABLE_PLUGIN".to_string(),
            "YES".to_string(),
        )];
        let plan = plan_local_cache(
            &LocalCacheInputs {
                worktree: &wt,
                derived_data: &dd,
                cache_base: td.path(),
                fallback_cas: &td.path().join("cas"),
                cas_env: &cas_env,
                xcode_major: 27,
                requested: &["MODULE_CACHE_DIR=/custom".to_string()],
            },
            &policy(&[]),
        );
        let has = |p: &str| plan.settings.iter().any(|s| s.starts_with(p));
        assert!(plan.prefix_mapping);
        assert!(has("SWIFT_OTHER_PREFIX_MAPPINGS=") && has("CLANG_OTHER_PREFIX_MAPPINGS="));
        assert!(plan
            .settings
            .contains(&"SWIFT_ENABLE_PROJECT_PREFIX_MAPPING=NO".to_string()));
        assert!(plan
            .settings
            .contains(&"COMPILATION_CACHE_ENABLE_PLUGIN=YES".to_string()));
        assert!(plan.settings.contains(&format!(
            "COMPILATION_CACHE_CAS_PATH={}",
            plugin_cas_path(td.path()).display()
        )));
        assert!(has("SDK_EXPLICIT_MODULES_OUTPUT_PATH=") && has("SDK_STAT_CACHE_DIR="));
        assert!(
            !has("MODULE_CACHE_DIR="),
            "user-pinned settings must not be overridden"
        );
        assert!(
            !has("COMPILER_INDEX_STORE_ENABLE="),
            "index store stays at Xcode default"
        );
        assert!(plan
            .options
            .contains(&"-showBuildTimingSummary".to_string()));
        assert_eq!(plan.lldb_source_map[0].0, VIRTUAL_WORKTREE_ROOT);
        let lldb = write_lldb_source_map(&dd, &plan.lldb_source_map).unwrap();
        assert!(fs::read_to_string(lldb)
            .unwrap()
            .contains("target.source-map /^wt"));

        let cov = plan_local_cache(
            &LocalCacheInputs {
                worktree: &wt,
                derived_data: &dd,
                cache_base: td.path(),
                fallback_cas: &td.path().join("cas"),
                cas_env: &[],
                xcode_major: 27,
                requested: &["ENABLE_CODE_COVERAGE=YES".to_string()],
            },
            &policy(&[]),
        );
        assert!(!cov.prefix_mapping);
        assert!(!cov
            .settings
            .iter()
            .any(|s| s.starts_with("SWIFT_OTHER_PREFIX_MAPPINGS=")));
        assert!(cov
            .settings
            .iter()
            .any(|s| s.starts_with("COMPILATION_CACHE_CAS_PATH=")));
        assert!(cov
            .decisions
            .iter()
            .any(|d| d.contains("ENABLE_CODE_COVERAGE")));

        let old = plan_local_cache(
            &LocalCacheInputs {
                worktree: &wt,
                derived_data: &dd,
                cache_base: td.path(),
                fallback_cas: &td.path().join("cas"),
                cas_env: &[],
                xcode_major: 15,
                requested: &[],
            },
            &policy(&[]),
        );
        assert_eq!(old.settings, vec!["SDK_STAT_CACHE_ENABLE=YES".to_string()]);
    }

    #[test]
    fn stable_env_drops_session_noise_and_keeps_toolchain_and_credentials_helpers() {
        let raw = vec![
            ("HOME".to_string(), "/Users/a".to_string()),
            ("TERM_SESSION_ID".to_string(), "w0t0p0:123".to_string()),
            ("AGENT_SESSION".to_string(), "abc".to_string()),
            ("SSH_AUTH_SOCK".to_string(), "/tmp/s".to_string()),
            ("GIT_SSH_COMMAND".to_string(), "ssh -i k".to_string()),
            ("SWIFTPM_NETRC".to_string(), "1".to_string()),
            ("MY_FLAG".to_string(), "1".to_string()),
        ];
        let (env, dropped) =
            stable_build_env(raw.clone(), &policy(&[(ENV_BUILD_ENV_PASS, "MY_FLAG")]));
        assert!(env.contains_key("HOME") && env.contains_key("SSH_AUTH_SOCK"));
        assert!(env.contains_key("GIT_SSH_COMMAND") && env.contains_key("SWIFTPM_NETRC"));
        assert!(env.contains_key("MY_FLAG"));
        assert_eq!(
            dropped,
            vec!["AGENT_SESSION".to_string(), "TERM_SESSION_ID".to_string()]
        );
        let (all, none) = stable_build_env(raw, &policy(&[(ENV_BUILD_ENV, "inherit")]));
        assert_eq!(all.len(), 7);
        assert!(none.is_empty());
        let mut a = Map::new();
        a.insert("A".to_string(), "1".to_string());
        a.insert("B".to_string(), "2".to_string());
        let mut b = Map::new();
        b.insert("B".to_string(), "2".to_string());
        b.insert("A".to_string(), "1".to_string());
        assert_eq!(env_fingerprint(&a), env_fingerprint(&b));
    }

    #[test]
    fn package_resolved_lookup_handles_projects_and_workspaces() {
        let td = tempfile::tempdir().unwrap();
        let pr = td
            .path()
            .join("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm");
        fs::create_dir_all(&pr).unwrap();
        fs::write(pr.join("Package.resolved"), b"{}").unwrap();
        let got =
            package_resolved_path(td.path(), &["-project".into(), "App.xcodeproj".into()]).unwrap();
        assert!(got.ends_with("project.xcworkspace/xcshareddata/swiftpm/Package.resolved"));
        assert!(
            package_resolved_path(td.path(), &["-workspace".into(), "App.xcworkspace".into()])
                .is_none()
        );
        assert!(package_resolved_path(td.path(), &[]).is_none());
    }

    #[test]
    fn source_packages_publish_then_seed_round_trip_is_idempotent() {
        let td = tempfile::tempdir().unwrap();
        let cache = td.path().join("cache");
        let resolved = td.path().join("Package.resolved");
        fs::write(
            &resolved,
            br#"{"pins":[{"identity":"dep","state":{"revision":"abc"}}]}"#,
        )
        .unwrap();
        let dd1 = td.path().join("dd1");
        let co = dd1.join("SourcePackages/checkouts/dep");
        fs::create_dir_all(&co).unwrap();
        fs::write(co.join("lib.swift"), b"public let x = 1").unwrap();

        // Unverified checkouts (no matching `.xcloom-resolved-hash`) must NEVER be published or stamped.
        assert!(
            publish_source_packages(&cache, &dd1, Some(&resolved), "27A1")
                .unwrap()
                .is_none()
        );
        assert!(
            !dd1.join("SourcePackages").join(SPM_HASH_MARKER).exists(),
            "publish_source_packages must never blindly write .xcloom-resolved-hash"
        );

        let key = mark_source_packages_verified(&dd1, Some(&resolved), "27A1")
            .unwrap()
            .unwrap();
        let msg = publish_source_packages(&cache, &dd1, Some(&resolved), "27A1")
            .unwrap()
            .unwrap();
        assert!(msg.contains("published"));
        assert!(is_complete_spm_snapshot(&spm_store_dir(&cache).join(&key)));
        assert!(
            publish_source_packages(&cache, &dd1, Some(&resolved), "27A1")
                .unwrap()
                .is_none()
        );

        let dd2 = td.path().join("dd2");
        let seeded = seed_source_packages(&cache, &dd2, Some(&resolved), "27A1")
            .unwrap()
            .unwrap();
        assert!(seeded.contains("seeded"), "{seeded}");
        assert_eq!(
            fs::read(dd2.join("SourcePackages/checkouts/dep/lib.swift")).unwrap(),
            b"public let x = 1"
        );
        let again = seed_source_packages(&cache, &dd2, Some(&resolved), "27A1")
            .unwrap()
            .unwrap();
        assert!(again.contains("already match"));
        // A different Xcode build never reuses the snapshot.
        let other = seed_source_packages(&cache, &td.path().join("dd3"), Some(&resolved), "28A1")
            .unwrap()
            .unwrap();
        assert!(other.contains("first build"));
        assert!(seed_source_packages(&cache, &dd2, None, "27A1")
            .unwrap()
            .unwrap()
            .contains("no Package.resolved"));
    }

    #[test]
    fn partial_source_packages_snapshot_is_ignored_by_seed_and_repaired_by_publish() {
        let td = tempfile::tempdir().unwrap();
        let cache = td.path().join("cache");
        let resolved = td.path().join("Package.resolved");
        fs::write(
            &resolved,
            br#"{"pins":[{"identity":"dep","state":{"revision":"rev2"}}]}"#,
        )
        .unwrap();
        let key = spm_snapshot_key(&fs::read(&resolved).unwrap(), "27A1");

        // Simulate an interrupted/partial snapshot directory lacking `.xcloom-snapshot-complete`.
        let partial_dest = spm_store_dir(&cache).join(&key);
        fs::create_dir_all(partial_dest.join("checkouts/dep")).unwrap();
        fs::write(
            partial_dest.join("checkouts/dep/lib.swift"),
            b"CORRUPT_PARTIAL",
        )
        .unwrap();
        assert!(!is_complete_spm_snapshot(&partial_dest));

        // Seeding MUST ignore the incomplete snapshot.
        let dd_seed = td.path().join("dd_seed");
        let seed_note = seed_source_packages(&cache, &dd_seed, Some(&resolved), "27A1")
            .unwrap()
            .unwrap();
        assert!(seed_note.contains("first build"), "{seed_note}");
        assert!(!dd_seed.join("SourcePackages").exists());

        // Publishing verified checkouts MUST atomically repair/replace the partial snapshot.
        let dd_good = td.path().join("dd_good");
        fs::create_dir_all(dd_good.join("SourcePackages/checkouts/dep")).unwrap();
        fs::write(
            dd_good.join("SourcePackages/checkouts/dep/lib.swift"),
            b"GOOD_REV2",
        )
        .unwrap();
        mark_source_packages_verified(&dd_good, Some(&resolved), "27A1").unwrap();
        let pub_note = publish_source_packages(&cache, &dd_good, Some(&resolved), "27A1")
            .unwrap()
            .unwrap();
        assert!(pub_note.contains("published"), "{pub_note}");
        assert!(is_complete_spm_snapshot(&partial_dest));
        assert_eq!(
            fs::read(partial_dest.join("checkouts/dep/lib.swift")).unwrap(),
            b"GOOD_REV2"
        );
    }

    #[test]
    fn concurrent_publish_source_packages_serializes_repair_and_never_deletes_committed_snapshot() {
        let td = tempfile::tempdir().unwrap();
        let cache = td.path().join("cache");
        let resolved = td.path().join("Package.resolved");
        fs::write(
            &resolved,
            br#"{"pins":[{"identity":"dep","state":{"revision":"race-rev"}}]}"#,
        )
        .unwrap();
        let key = spm_snapshot_key(&fs::read(&resolved).unwrap(), "27A1");

        // Pre-seed a broken partial snapshot at `dest` so every concurrent publisher attempts repair.
        let store = spm_store_dir(&cache);
        let dest = store.join(&key);
        fs::create_dir_all(dest.join("checkouts/dep")).unwrap();
        fs::write(dest.join("checkouts/dep/lib.swift"), b"BROKEN_PARTIAL").unwrap();

        const WORKERS: usize = 8;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(WORKERS));
        let mut handles = Vec::with_capacity(WORKERS);
        for idx in 0..WORKERS {
            let dd = td.path().join(format!("dd_{idx}"));
            fs::create_dir_all(dd.join("SourcePackages/checkouts/dep")).unwrap();
            fs::write(
                dd.join("SourcePackages/checkouts/dep/lib.swift"),
                b"GOOD_CONCURRENT",
            )
            .unwrap();
            mark_source_packages_verified(&dd, Some(&resolved), "27A1").unwrap();

            let cache_c = cache.clone();
            let resolved_c = resolved.clone();
            let bar = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                publish_source_packages(&cache_c, &dd, Some(&resolved_c), "27A1")
            }));
        }

        let mut published_count = 0usize;
        for h in handles {
            let res = h.join().expect("publisher thread must not panic").unwrap();
            if res.is_some() {
                published_count += 1;
            }
        }
        assert_eq!(
            published_count, 1,
            "exactly one concurrent publisher should commit the snapshot"
        );
        assert!(
            is_complete_spm_snapshot(&dest),
            "committed snapshot must remain complete after all concurrent publishers finish"
        );
        assert_eq!(
            fs::read(dest.join("checkouts/dep/lib.swift")).unwrap(),
            b"GOOD_CONCURRENT"
        );
        assert!(store.join(".publish.lock").is_file());
        let leftover_tmps: Vec<String> = fs::read_dir(&store)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with(".tmp-") || n.starts_with(".partial-"))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "no staging or partial dirs should remain: {leftover_tmps:?}"
        );
    }

    #[test]
    fn orphan_derived_data_is_collected_only_when_owner_is_gone_and_idle() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("derived-data");
        let live_wt = td.path().join("live");
        fs::create_dir_all(&live_wt).unwrap();
        let live = root.join("live-1");
        let gone = root.join("gone-1");
        let foreign = root.join("foreign");
        mark_derived_data_owner(&live, &live_wt);
        mark_derived_data_owner(&gone, &td.path().join("deleted-worktree"));
        fs::create_dir_all(&foreign).unwrap();
        fs::write(gone.join("blob"), vec![0u8; 100]).unwrap();
        let now = SystemTime::now();
        assert_eq!(
            collect_orphan_derived_data(&root, Duration::from_secs(3600), now).0,
            0
        );
        let later = now + Duration::from_secs(7200);
        let (n, bytes) = collect_orphan_derived_data(&root, Duration::from_secs(3600), later);
        assert_eq!(n, 1);
        assert!(bytes >= 100);
        assert!(!gone.exists() && live.exists() && foreign.exists());
    }

    #[test]
    fn cas_socket_is_stable_per_worktree_and_exclusive() {
        let td = tempfile::tempdir().unwrap();
        let fb = td.path().join("fallback");
        let dd1 = td.path().join("dd1");
        let (a, d) = {
            let _gate = CHILD_PROCESS_GATE
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let (a, lock_a) = stable_cas_socket(&dd1, &fb);
            assert!(
                lock_a.is_some(),
                "first build of a worktree gets the stable path"
            );
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let fd = lock_a.as_ref().unwrap()._file.file().as_raw_fd();
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                assert!(
                    flags >= 0 && (flags & libc::FD_CLOEXEC) != 0,
                    "ActivityLock lockfile FD must set FD_CLOEXEC (got flags={flags})"
                );
            }
            assert!(a.starts_with("/tmp/") && a.ends_with("c.sock") && a.as_os_str().len() < 104);
            // A concurrent second build of the same worktree must not share (and unlink) the socket.
            let (b, lock_b) = stable_cas_socket(&dd1, &fb);
            assert_eq!(b, fb.join("c.sock"));
            assert!(lock_b.is_none());
            drop(lock_a);
            let (c, _lock_c) = stable_cas_socket(&dd1, &fb);
            assert_eq!(c, a, "same worktree, same path across builds");
            let (d, lock_d) = stable_cas_socket(&td.path().join("dd2"), &fb);
            assert_ne!(d, a, "other worktrees get their own socket");
            drop((_lock_c, lock_d));
            (a, d)
        };
        for p in [&a, &d] {
            let _ = fs::remove_dir_all(p.parent().unwrap());
        }
    }

    #[test]
    fn auto_gc_enforces_budget_once_per_interval_and_yields_to_running_builds() {
        let td = tempfile::tempdir().unwrap();
        let cache = td.path();
        let l1 = cache.join("cas-l1");
        for i in 0..4u8 {
            let d = l1.join("raw").join(format!("0{i}"));
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join(format!("0{i}aa")), vec![i; 1000]).unwrap();
        }
        let plugin = plugin_cas_path(cache).join("plugin");
        fs::create_dir_all(&plugin).unwrap();
        fs::write(plugin.join("leaf.v1"), vec![0u8; 4000]).unwrap();
        let mut p = policy(&[]);
        p.cas_max_bytes = 2500;
        let now = SystemTime::now();
        {
            let _gate = CHILD_PROCESS_GATE
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let _busy = ActivityLock::shared(&activity_lock_path(cache)).unwrap();
            let v = maybe_auto_gc(cache, &l1, None, &p, now);
            assert_eq!(v["skipped"], "another local build is running");
        }
        let v = maybe_auto_gc(cache, &l1, None, &p, now);
        assert!(v["cas_bytes_after"].as_u64().unwrap() <= 2500, "{v}");
        assert_eq!(v["plugin_store_bytes"], 4000);
        assert_eq!(v["plugin_store_dropped"], true);
        assert!(!plugin_cas_path(cache).exists());
        assert!(maybe_auto_gc(cache, &l1, None, &p, now + Duration::from_secs(60)).is_null());
        assert!(!maybe_auto_gc(cache, &l1, None, &p, now + AUTO_GC_INTERVAL * 2).is_null());
        p.cas_max_bytes = 0;
        assert!(maybe_auto_gc(cache, &l1, None, &p, now)
            .get("skipped")
            .is_some());
    }

    fn write_test_priors_fixture(
        root: &Path,
        module: &str,
        major: u16,
        minor: u16,
        src_name: &str,
        priors_mtime: SystemTime,
    ) -> (PathBuf, Vec<u8>) {
        let src_dir = root.join("wt/Sources");
        fs::create_dir_all(&src_dir).unwrap();
        let src = fs::canonicalize(&src_dir).unwrap().join(src_name);
        fs::write(&src, format!("// {src_name}\n")).unwrap();
        let src_mtime = fs::metadata(&src)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap();
        let input = crate::swift_priors::PriorsInput {
            path: src.to_string_lossy().into_owned(),
            mod_time_secs: src_mtime.as_secs(),
            mod_time_nanos: src_mtime.subsec_nanos(),
            status: 1,
        };
        let bytes = crate::swift_priors::build_test_priors(major, minor, vec![input]);
        let dir = root.join("dd/Build/Intermediates.noindex").join(format!(
            "App.build/Debug-iphonesimulator/{module}.build/Objects-normal/arm64"
        ));
        fs::create_dir_all(&dir).unwrap();
        let priors = dir.join(format!("{module}-primary.priors"));
        fs::write(&priors, &bytes).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&priors)
            .unwrap()
            .set_modified(priors_mtime)
            .unwrap();
        (priors, bytes)
    }

    #[test]
    fn priors_fix_is_on_by_default_and_can_be_disabled_via_env() {
        let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
        let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);

        // 1. Default (env unset): fix_priors is ON and patches verified 1.6 `.priors` files.
        {
            let td = tempfile::tempdir().unwrap();
            let work_dir = td.path().join("work");
            fs::create_dir_all(&work_dir).unwrap();
            let (priors, original) =
                write_test_priors_fixture(td.path(), "CoreModel", 1, 6, "Model.swift", recent);
            let mtime_before = fs::metadata(&priors).unwrap().modified().unwrap();

            let mut session = LocalCacheSession::new(
                &td.path().join("wt"),
                &td.path().join("dd"),
                &td.path().join("cache"),
                &td.path().join("cache/cas-l1"),
            );
            session.policy = policy(&[]);
            assert!(session.policy.fix_priors, "fix_priors must default ON");
            session.begin_build_at(build_start);
            let mut stderr_buf = Vec::new();
            session.after_build_with_stderr(&work_dir, "", &HashMap::new(), true, &mut stderr_buf);

            let patched = fs::read(&priors).unwrap();
            assert_ne!(patched, original);
            assert_eq!(patched.len(), original.len());
            assert_eq!(
                crate::swift_priors::read_priors(&patched).unwrap().inputs[0].status,
                0
            );
            assert_eq!(
                fs::metadata(&priors).unwrap().modified().unwrap(),
                mtime_before
            );
            assert!(
                stderr_buf.is_empty(),
                "verified 1.6 build should not emit stderr skip notices: {}",
                String::from_utf8_lossy(&stderr_buf)
            );
            for pf in [
                &session.setup_json()["priors_fix"],
                &session.report_json()["priors_fix"],
            ] {
                assert_eq!(pf["enabled"], true);
                assert_eq!(pf["active"], true);
                assert_eq!(pf["files_patched"], 1);
                assert_eq!(pf["inputs_marked"], 1);
                assert_eq!(pf["notices"], json!([]));
            }
        }

        // 2. Explicit opt-out (`off`, `0`, `false`, `no`): leaves verified 1.6 files untouched.
        for opt_out in ["off", "0", "false", "no"] {
            let td = tempfile::tempdir().unwrap();
            let work_dir = td.path().join("work");
            fs::create_dir_all(&work_dir).unwrap();
            let (priors, original) =
                write_test_priors_fixture(td.path(), "CoreModel", 1, 6, "Model.swift", recent);

            let mut session = LocalCacheSession::new(
                &td.path().join("wt"),
                &td.path().join("dd"),
                &td.path().join("cache"),
                &td.path().join("cache/cas-l1"),
            );
            session.policy = policy(&[(ENV_FIX_PRIORS, opt_out)]);
            assert!(
                !session.policy.fix_priors,
                "{opt_out} must disable fix_priors"
            );
            session.begin_build_at(build_start);
            let mut stderr_buf = Vec::new();
            session.after_build_with_stderr(&work_dir, "", &HashMap::new(), true, &mut stderr_buf);

            assert_eq!(
                fs::read(&priors).unwrap(),
                original,
                "opt-out {opt_out} touched file"
            );
            assert_eq!(
                session.setup_json()["priors_fix"],
                json!({ "enabled": false })
            );
            assert_eq!(
                session.report_json()["priors_fix"],
                json!({ "enabled": false })
            );
            assert!(stderr_buf.is_empty());
        }
    }

    #[test]
    fn priors_fix_never_runs_for_untrusted_pr() {
        let td = tempfile::tempdir().unwrap();
        let work_dir = td.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();
        let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
        let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);
        let (priors, original) =
            write_test_priors_fixture(td.path(), "CoreModel", 1, 6, "Model.swift", recent);

        let mut session = LocalCacheSession::new(
            &td.path().join("wt"),
            &td.path().join("dd"),
            &td.path().join("cache"),
            &td.path().join("cache/cas-l1"),
        );
        // Even with the default policy (fix_priors = true), untrusted PR builds skip priors_fix.
        session.policy = policy(&[]);
        assert!(session.policy.fix_priors);
        session.set_untrusted_pr(true);
        session.begin_build_at(build_start);
        session.after_build(&work_dir, "", &HashMap::new(), true);

        assert_eq!(fs::read(&priors).unwrap(), original);
        let setup_pf = &session.setup_json()["priors_fix"];
        assert_eq!(setup_pf["enabled"], true);
        assert_eq!(setup_pf["active"], false);
        assert_eq!(setup_pf["skipped_reason"], "untrusted_pr");
        assert_eq!(setup_pf["files_patched"], 0);
        assert_eq!(session.report_json()["priors_fix"], *setup_pf);
        assert!(
            !td.path().join("cache/cache-explain").exists(),
            "untrusted_pr session.after_build must not create <cache_base>/cache-explain/"
        );
        assert!(
            !td.path().join("cache/.xcloom-auto-gc.stamp").exists(),
            "untrusted_pr session.after_build must skip maybe_auto_gc on shared cache_base"
        );
        assert_eq!(session.setup_json()["auto_gc"]["skipped"], "untrusted_pr");

        // Seed a trusted ledger and verify a subsequent untrusted_pr after_build neither reads nor
        // snapshots nor mutates `<cache_base>/cache-explain/` and skips shared auto-GC.
        let cache = td.path().join("cache");
        let wt = td.path().join("wt");
        let dd = td.path().join("dd");
        let family = crate::cache_explain::repo_family_id(&wt);
        let shared_ledger = crate::cache_explain::ledger_path(&cache, &family);
        let log_trusted = format!(
            "CompileC {dd}/o {wt}/A.m normal arm64 (in target 'App' from project 'App')\n\
             note: Cache miss for key: 0~TRUSTED1\n",
            dd = dd.display(),
            wt = wt.display(),
        );
        let mut trusted = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
        trusted.policy = policy(&[("XCLOOM_FIX_PRIORS", "0"), ("XCLOOM_CAS_MAX_GB", "0")]);
        trusted.after_build(&work_dir, &log_trusted, &HashMap::new(), true);
        let before_bytes = fs::read(&shared_ledger).unwrap();
        let before_files: std::collections::BTreeSet<String> =
            fs::read_dir(cache.join("cache-explain"))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();

        let untrusted_work = td.path().join("work-untrusted");
        fs::create_dir_all(&untrusted_work).unwrap();
        let log_untrusted = format!(
            "CompileC {dd}/o {wt}/A.m normal arm64 (in target 'App' from project 'App')\n\
             note: Cache miss for key: 0~UNTRUSTED2\n",
            dd = dd.display(),
            wt = wt.display(),
        );
        let mut untrusted = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
        untrusted.policy = policy(&[("XCLOOM_FIX_PRIORS", "0")]);
        untrusted.set_untrusted_pr(true);
        untrusted.after_build(&untrusted_work, &log_untrusted, &HashMap::new(), true);
        assert_eq!(untrusted.report_json()["misses"], 1);
        assert_eq!(
            untrusted.report_json()["keys_compared"],
            0,
            "untrusted_pr must not compare against the shared trusted ledger: {}",
            untrusted.report_json()
        );
        assert!(
            untrusted.report_json()["reasons"][0]["examples"][0]
                .as_str()
                .is_some_and(|s| s.contains("no prior ledger record")),
            "untrusted_pr must see an empty ledger, not the trusted ledger: {}",
            untrusted.report_json()
        );
        assert!(
            !untrusted.report_json().to_string().contains("TRUSTED1"),
            "untrusted_pr report must not leak keys from the shared trusted ledger"
        );
        assert!(
            !untrusted_work
                .join(crate::cache_explain::CACHE_WHY_PRIOR_LEDGER_FILENAME)
                .exists(),
            "untrusted_pr must not snapshot the shared trusted ledger into work_dir"
        );
        assert!(
            !cache.join(".xcloom-auto-gc.stamp").exists(),
            "untrusted_pr must skip maybe_auto_gc even when cas_max_bytes > 0"
        );
        assert!(
            !cache.join("untrusted/cache-explain").exists(),
            "untrusted_pr must not write untrusted/cache-explain either"
        );
        assert_eq!(
            fs::read(&shared_ledger).unwrap(),
            before_bytes,
            "untrusted_pr session.after_build must never mutate existing shared xcodebuild ledger"
        );
        let after_files: std::collections::BTreeSet<String> =
            fs::read_dir(cache.join("cache-explain"))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
        assert_eq!(after_files, before_files);
    }

    #[test]
    fn priors_fix_never_runs_on_failed_build() {
        let td = tempfile::tempdir().unwrap();
        let work_dir = td.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();
        let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
        let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);
        let (priors, original) =
            write_test_priors_fixture(td.path(), "CoreModel", 1, 6, "Model.swift", recent);

        let mut session = LocalCacheSession::new(
            &td.path().join("wt"),
            &td.path().join("dd"),
            &td.path().join("cache"),
            &td.path().join("cache/cas-l1"),
        );
        session.policy = policy(&[]);
        assert!(session.policy.fix_priors);
        session.begin_build_at(build_start);
        session.after_build(
            &work_dir,
            "error: compilation failed",
            &HashMap::new(),
            false,
        );

        assert_eq!(fs::read(&priors).unwrap(), original);
        let setup_pf = &session.setup_json()["priors_fix"];
        assert_eq!(setup_pf["enabled"], true);
        assert_eq!(setup_pf["active"], false);
        assert_eq!(setup_pf["skipped_reason"], "build_failed");
        assert_eq!(setup_pf["files_patched"], 0);
        assert!(session.report_json().is_null());
    }

    #[test]
    fn priors_fix_post_success_marks_recent_and_guards_version_and_mtime() {
        let td = tempfile::tempdir().unwrap();
        let work_dir = td.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_000);
        let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
        let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);

        let (old_priors, old_bytes) =
            write_test_priors_fixture(td.path(), "OlderMod", 1, 6, "Old.swift", old);
        let (cur_priors, cur_bytes) =
            write_test_priors_fixture(td.path(), "CurrentMod", 1, 6, "Current.swift", recent);
        let (future_ver_priors, future_ver_bytes) =
            write_test_priors_fixture(td.path(), "FutureMod", 1, 7, "Future.swift", recent);
        let cur_mtime_before = fs::metadata(&cur_priors).unwrap().modified().unwrap();

        // Without begin_build, build_started_at is unknown so nothing is touched.
        let mut unstarted = LocalCacheSession::new(
            &td.path().join("wt"),
            &td.path().join("dd"),
            &td.path().join("cache"),
            &td.path().join("cache/cas-l1"),
        );
        unstarted.policy = policy(&[]);
        unstarted.after_build(&work_dir, "", &HashMap::new(), true);
        assert_eq!(
            unstarted.setup_json()["priors_fix"]["skipped_reason"],
            "build_start_unknown"
        );
        assert_eq!(fs::read(&cur_priors).unwrap(), cur_bytes);

        // Normal trusted successful build (default policy): marks only CurrentMod (1.6, mtime >= build_start),
        // ignores OlderMod (mtime < build_start), skips FutureMod (unverified 1.7).
        let mut session = LocalCacheSession::new(
            &td.path().join("wt"),
            &td.path().join("dd"),
            &td.path().join("cache"),
            &td.path().join("cache/cas-l1"),
        );
        session.policy = policy(&[]);
        session.begin_build_at(build_start);
        let mut stderr_buf = Vec::new();
        session.after_build_with_stderr(&work_dir, "", &HashMap::new(), true, &mut stderr_buf);

        // Older and unverified-version files are untouched byte-for-byte.
        assert_eq!(fs::read(&old_priors).unwrap(), old_bytes);
        assert_eq!(fs::read(&future_ver_priors).unwrap(), future_ver_bytes);

        // CurrentMod status 1 -> 0, mtime preserved.
        let patched = fs::read(&cur_priors).unwrap();
        assert_ne!(patched, cur_bytes);
        assert_eq!(patched.len(), cur_bytes.len());
        let info = crate::swift_priors::read_priors(&patched).unwrap();
        assert_eq!(info.inputs.len(), 1);
        assert_eq!(info.inputs[0].status, 0);
        assert_eq!(
            fs::metadata(&cur_priors).unwrap().modified().unwrap(),
            cur_mtime_before
        );

        // Diagnostic notice emitted to stderr.
        let stderr_text = String::from_utf8(stderr_buf).unwrap();
        assert!(
            stderr_text.contains("priors fix skipped: format version 1.7 unverified"),
            "stderr missing unverified version notice:\n{stderr_text}"
        );

        // Telemetry in both cache_setup and cache_report is honest and structured.
        for pf in [
            &session.setup_json()["priors_fix"],
            &session.report_json()["priors_fix"],
        ] {
            assert_eq!(pf["enabled"], true);
            assert_eq!(pf["active"], true);
            assert_eq!(pf["supported_versions"], json!(["1.6"]));
            assert_eq!(pf["files_scanned"], 2);
            assert_eq!(pf["files_patched"], 1);
            assert_eq!(pf["inputs_marked"], 1);
            assert_eq!(pf["skipped_unsupported_version"], 1);
            assert_eq!(pf["skipped_other"], 0);
            assert_eq!(pf["skipped"].as_array().unwrap().len(), 1);
            assert_eq!(
                pf["skipped"][0]["reason"],
                "priors fix skipped: format version 1.7 unverified"
            );
            assert!(
                pf["notices"][0]
                    .as_str()
                    .unwrap()
                    .contains("priors fix skipped: format version 1.7 unverified"),
                "{pf}"
            );
        }
    }

    #[test]
    fn priors_fix_unverified_version_emits_stderr_json_and_cache_why_notice() {
        let td = tempfile::tempdir().unwrap();
        let wt = td.path().join("wt");
        let dd = td.path().join("dd");
        let cache = td.path().join("cache");
        let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
        let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);

        let (v17_path, v17_bytes) =
            write_test_priors_fixture(td.path(), "FutureOneSeven", 1, 7, "OneSeven.swift", recent);
        let (v20_path, v20_bytes) =
            write_test_priors_fixture(td.path(), "FutureTwoZero", 2, 0, "TwoZero.swift", recent);
        let v17_mtime = fs::metadata(&v17_path).unwrap().modified().unwrap();
        let v20_mtime = fs::metadata(&v20_path).unwrap().modified().unwrap();

        let rec_path = crate::cache_explain::cache_why_record_path(&cache, &wt).unwrap();
        let work_dir = rec_path.parent().unwrap();
        fs::create_dir_all(work_dir).unwrap();

        let cache_log = format!(
            "SwiftCompile normal arm64 Compiling\\ OneSeven.swift {}/Sources/OneSeven.swift (in target 'FutureOneSeven' from project 'App')\nCache hit\n\n** BUILD SUCCEEDED **\n",
            wt.display()
        );

        let mut session = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
        session.policy = policy(&[]);
        session.begin_build_at(build_start);
        let mut stderr_buf = Vec::new();
        session.after_build_with_stderr(
            work_dir,
            &cache_log,
            &HashMap::new(),
            true,
            &mut stderr_buf,
        );

        // Unverified files stay 100% untouched (bytes and mtime).
        assert_eq!(fs::read(&v17_path).unwrap(), v17_bytes);
        assert_eq!(fs::read(&v20_path).unwrap(), v20_bytes);
        assert_eq!(
            fs::metadata(&v17_path).unwrap().modified().unwrap(),
            v17_mtime
        );
        assert_eq!(
            fs::metadata(&v20_path).unwrap().modified().unwrap(),
            v20_mtime
        );

        // Stderr contains both exact version notices.
        let stderr_text = String::from_utf8(stderr_buf).unwrap();
        assert!(
            stderr_text.contains("priors fix skipped: format version 1.7 unverified"),
            "stderr missing 1.7 notice:\n{stderr_text}"
        );
        assert!(
            stderr_text.contains("priors fix skipped: format version 2.0 unverified"),
            "stderr missing 2.0 notice:\n{stderr_text}"
        );

        // Structured JSON reports 2 unverified skips and 0 patched.
        let pf = &session.report_json()["priors_fix"];
        assert_eq!(pf["files_patched"], 0);
        assert_eq!(pf["skipped_unsupported_version"], 2);
        assert_eq!(pf["skipped_other"], 0);
        let reasons: Vec<&str> = pf["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["reason"].as_str().unwrap())
            .collect();
        assert!(
            reasons.contains(&"priors fix skipped: format version 1.7 unverified"),
            "{pf}"
        );
        assert!(
            reasons.contains(&"priors fix skipped: format version 2.0 unverified"),
            "{pf}"
        );

        // `cache-why` (both full and target-scoped) surfaces the exact notices in JSON and human output.
        for why in [
            crate::cache_explain::run_cache_why(&wt, None, None, Some(&cache)).unwrap(),
            crate::cache_explain::run_cache_why(&wt, Some("FutureOneSeven"), None, Some(&cache))
                .unwrap(),
        ] {
            let human = crate::cache_explain::format_human(&why["cache_report"]);
            assert!(
                human.contains("priors fix skipped: format version 1.7 unverified"),
                "cache-why human output missing 1.7 notice:\n{human}"
            );
            assert!(
                human.contains("priors fix skipped: format version 2.0 unverified"),
                "cache-why human output missing 2.0 notice:\n{human}"
            );
            assert_eq!(
                why["cache_report"]["priors_fix"]["skipped_unsupported_version"],
                2
            );
        }
    }

    #[test]
    fn priors_fix_corrupt_file_leaves_files_untouched_and_reports_parse_skip() {
        let td = tempfile::tempdir().unwrap();
        let wt = td.path().join("wt");
        let dd = td.path().join("dd");
        let cache = td.path().join("cache");
        let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
        let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);

        let (valid_path, valid_bytes) =
            write_test_priors_fixture(td.path(), "TruncMod", 1, 6, "Trunc.swift", recent);
        let truncated_bytes = valid_bytes[..valid_bytes.len() / 2].to_vec();
        fs::write(&valid_path, &truncated_bytes).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&valid_path)
            .unwrap()
            .set_modified(recent)
            .unwrap();

        let bad_dir = dd.join("Build/Intermediates.noindex/App.build/Debug-iphonesimulator/CorruptMod.build/Objects-normal/arm64");
        fs::create_dir_all(&bad_dir).unwrap();
        let corrupt_path = bad_dir.join("CorruptMod-primary.priors");
        let corrupt_bytes = b"NOT_DDEP_GARBAGE_BYTES".to_vec();
        fs::write(&corrupt_path, &corrupt_bytes).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&corrupt_path)
            .unwrap()
            .set_modified(recent)
            .unwrap();

        let rec_path = crate::cache_explain::cache_why_record_path(&cache, &wt).unwrap();
        let work_dir = rec_path.parent().unwrap();
        fs::create_dir_all(work_dir).unwrap();
        let cache_log = format!(
            "SwiftCompile normal arm64 Compiling\\ Trunc.swift {}/Sources/Trunc.swift (in target 'TruncMod' from project 'App')\nCache hit\n\n** BUILD SUCCEEDED **\n",
            wt.display()
        );

        let mut session = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
        session.policy = policy(&[]);
        session.begin_build_at(build_start);
        let mut stderr_buf = Vec::new();
        let saved_log = session.after_build_with_stderr(
            work_dir,
            &cache_log,
            &HashMap::new(),
            true,
            &mut stderr_buf,
        );
        assert!(saved_log.is_some());

        // Corrupt files stay byte-for-byte untouched and build report succeeds cleanly.
        assert_eq!(fs::read(&valid_path).unwrap(), truncated_bytes);
        assert_eq!(fs::read(&corrupt_path).unwrap(), corrupt_bytes);

        let pf = &session.report_json()["priors_fix"];
        assert_eq!(pf["enabled"], true);
        assert_eq!(pf["active"], true);
        assert_eq!(pf["files_scanned"], 2);
        assert_eq!(pf["files_patched"], 0);
        assert_eq!(pf["skipped_unsupported_version"], 0);
        assert_eq!(pf["skipped_other"], 2);
        for entry in pf["skipped"].as_array().unwrap() {
            assert!(
                entry["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("priors fix skipped: failed to parse priors file ("),
                "unexpected parse-skip reason: {entry}"
            );
        }

        let stderr_text = String::from_utf8(stderr_buf).unwrap();
        assert!(
            stderr_text.contains("priors fix skipped: failed to parse priors file ("),
            "stderr missing parse failure notice:\n{stderr_text}"
        );

        let why = crate::cache_explain::run_cache_why(&wt, None, None, Some(&cache)).unwrap();
        let human = crate::cache_explain::format_human(&why["cache_report"]);
        assert!(
            human.contains("priors fix skipped: failed to parse priors file ("),
            "cache-why human output missing parse failure notice:\n{human}"
        );
    }

    #[test]
    fn set_xcode_build_idempotent_lldbinit_and_after_build_timings_ms() {
        let td = tempfile::tempdir().unwrap();
        let wt = td.path().join("wt");
        let dd = td.path().join("dd");
        let cache = td.path().join("cache");
        let work = td.path().join("work");
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(&dd).unwrap();
        fs::create_dir_all(&work).unwrap();

        // Idempotent lldbinit: second write with identical map must not rewrite the file.
        let map = vec![("/^wt".to_string(), wt.to_string_lossy().into_owned())];
        let p1 = write_lldb_source_map(&dd, &map).unwrap();
        let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        fs::OpenOptions::new()
            .write(true)
            .open(&p1)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let p2 = write_lldb_source_map(&dd, &map).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(
            fs::metadata(&p2).unwrap().modified().unwrap(),
            past,
            "unchanged lldbinit must not be rewritten"
        );

        // Pre-supplied xcode_build is preserved across prepare() without re-probing developer_dir.
        let mut session = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
        session.set_xcode_build("27A9275".to_string());
        let env = HashMap::new();
        let _ = session.prepare(&[], &[], 27, &env, None, &[]);
        assert_eq!(session.xcode_build(), "27A9275");

        // after_build_timings_ms records every sub-phase as a non-negative number.
        session.begin_build();
        let mut stderr_buf = Vec::new();
        let _ = session.after_build_with_stderr(
            &work,
            "** BUILD SUCCEEDED **\n",
            &env,
            true,
            &mut stderr_buf,
        );
        let timings = session.after_build_timings_ms();
        for key in [
            "log_write_ms",
            "priors_fix_ms",
            "spm_publish_ms",
            "repo_family_ms",
            "prior_ledger_snapshot_ms",
            "explain_eval_ms",
            "cache_explain_ms",
            "auto_gc_ms",
            "cache_why_write_ms",
        ] {
            assert!(
                timings[key].as_f64().is_some_and(|v| v >= 0.0),
                "missing or invalid timing key `{key}` in {timings}"
            );
        }
    }

    #[test]
    fn gc_direct_cas_prunes_oldest_entries_across_all_three_roots_to_budget() {
        let td = tempfile::tempdir().unwrap();
        let cache_base = td.path().join("cache-base");
        let direct = cache_base.join("direct-cas");
        let untrusted = cache_base.join("untrusted/direct-cas");
        let global = cache_base.join("global-direct-cas");

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let t_oldest = now - Duration::from_secs(5 * 86_400);
        let t_mid = now - Duration::from_secs(3 * 86_400);
        let t_newest = now - Duration::from_secs(60);
        let t_stale_tmp = now - Duration::from_secs(7200);

        let write_entry = |path: &Path, bytes: usize, mtime: SystemTime| {
            if let Some(p) = path.parent() {
                fs::create_dir_all(p).unwrap();
            }
            fs::write(path, vec![0x5Au8; bytes]).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        };

        // 3 entries of 1000 bytes each across direct-cas, untrusted/direct-cas, and global-direct-cas
        let old_direct = direct.join("clang/old.o");
        let mid_untrusted = untrusted.join("link/mid_entry/bin");
        let new_global = global.join("spm-mod/new_entry/libA.a");
        let stale_tmp = direct.join("clang/.stage-file-1-1");
        write_entry(&old_direct, 1000, t_oldest);
        write_entry(&mid_untrusted, 1000, t_mid);
        write_entry(&new_global, 1000, t_newest);
        write_entry(&stale_tmp, 500, t_stale_tmp);

        let roots = client_direct_cas_roots(&cache_base, None);
        // Budget = 1500 bytes -> must evict oldest (old_direct) + mid (mid_untrusted) and keep newest (new_global)
        let stats = gc_direct_cas_at(&roots, 1500, 30, now).unwrap();
        assert_eq!(stats.roots_scanned, 3);
        assert_eq!(stats.temp_entries_cleaned, 1);
        assert_eq!(stats.removed_entries, 2);
        assert!(stats.total_bytes_after <= 1500);
        assert!(!old_direct.exists());
        assert!(!untrusted.join("link/mid_entry").exists());
        assert!(new_global.is_file());
        assert!(!stale_tmp.exists());
        // Victims went through `.trash`, which is emptied once the lock is released.
        for root in &roots {
            let trash = root.join(xcloom_core::cas_entry::gate::TRASH_DIR_NAME);
            assert!(
                fs::read_dir(&trash).map_or(true, |mut rd| rd.next().is_none()),
                "{} not emptied",
                trash.display()
            );
        }
    }

    #[test]
    fn gc_direct_cas_skips_roots_a_build_is_reading_and_pairs_seals_with_entries() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("direct-cas");
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let old = now - Duration::from_secs(40 * 86_400);
        let entry = root.join("link/k1");
        fs::create_dir_all(&entry).unwrap();
        fs::write(entry.join("bin"), vec![1u8; 100]).unwrap();
        let seal = xcloom_core::cas_entry::seal_path(&entry);
        fs::write(&seal, b"{}").unwrap();
        let orphan_seal = xcloom_core::cas_entry::seal_path(&root.join("link/gone"));
        fs::write(&orphan_seal, b"{}").unwrap();
        for p in [&entry.join("bin"), &entry, &seal] {
            fs::File::open(p).unwrap().set_modified(old).unwrap();
        }
        let roots = vec![root.clone()];

        // A build holds the root: nothing is collected, not even 40-day-old entries.
        let reader = xcloom_core::cas_entry::gate::shared(&root).unwrap();
        let busy = gc_direct_cas_at(&roots, 0, 30, now).unwrap();
        assert_eq!(
            (busy.roots_busy, busy.roots_scanned, busy.removed_entries),
            (1, 0, 0)
        );
        assert!(entry.is_dir());
        drop(reader);

        // A hit refreshed the seal recently: the entry is not expired by age.
        fs::File::open(&seal).unwrap().set_modified(now).unwrap();
        let kept = gc_direct_cas_at(&roots, u64::MAX, 30, now).unwrap();
        assert_eq!(kept.removed_entries, 0);
        assert!(entry.is_dir());
        assert!(!orphan_seal.exists(), "seal without an entry is removed");

        // Once both are old the entry and its seal go together.
        fs::File::open(&seal).unwrap().set_modified(old).unwrap();
        let gone = gc_direct_cas_at(&roots, u64::MAX, 30, now).unwrap();
        assert_eq!(gone.removed_entries, 1);
        assert!(!entry.exists());
        assert!(!seal.exists());
    }

    #[test]
    fn perfile_buckets_are_collected_object_by_object() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("direct-cas");
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let old = now - Duration::from_secs(10 * 86_400);
        let objs = root.join("perfile-swift/objs");
        fs::create_dir_all(&objs).unwrap();
        for (name, mt) in [("a.o", old), ("b.o", now)] {
            let p = objs.join(name);
            fs::write(&p, vec![0u8; 1000]).unwrap();
            fs::File::open(&p).unwrap().set_modified(mt).unwrap();
        }
        fs::write(
            objs.join(xcloom_core::cas_entry::gate::PUBLISH_LOCK_NAME),
            b"",
        )
        .unwrap();

        // Over budget by one object: the older object goes, the bucket stays.
        let st = gc_direct_cas_at(std::slice::from_ref(&root), 1500, 0, now).unwrap();
        assert_eq!((st.removed_entries, st.total_bytes_before), (1, 2000));
        assert!(!objs.join("a.o").exists());
        assert!(objs.join("b.o").is_file());
        assert!(objs
            .join(xcloom_core::cas_entry::gate::PUBLISH_LOCK_NAME)
            .exists());
        assert_eq!(fs::read_dir(root.join(".trash")).unwrap().count(), 0);
    }

    #[test]
    fn auto_gc_retries_on_the_next_build_when_a_root_was_busy() {
        let td = tempfile::tempdir().unwrap();
        let cache = td.path().join("cache");
        let global = td.path().join("global-direct-cas");
        let l1 = cache.join("cas-l1");
        fs::create_dir_all(&l1).unwrap();
        fs::create_dir_all(global.join("link")).unwrap();
        let mut p = policy(&[]);
        p.cas_max_bytes = 1 << 30;
        let now = SystemTime::now();
        let stamp = cache.join(".xcloom-auto-gc.stamp");

        let reader = xcloom_core::cas_entry::gate::shared(&global).unwrap();
        let v = maybe_auto_gc(&cache, &l1, Some(&global), &p, now);
        assert_eq!(v["direct_cas_roots_busy"], 1, "{v}");
        assert!(!stamp.exists());
        drop(reader);

        let v = maybe_auto_gc(&cache, &l1, Some(&global), &p, now);
        assert_eq!(v["direct_cas_roots_busy"], 0, "{v}");
        assert!(stamp.exists());
    }
}
