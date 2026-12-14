//! Worktree cache policy resolution, prefix-mapping plans, and stable build-environment filtering.

use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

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

pub const VIRTUAL_WORKTREE_ROOT: &str = "/^wt";
pub const VIRTUAL_DERIVED_DATA_ROOT: &str = "/^dd";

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
