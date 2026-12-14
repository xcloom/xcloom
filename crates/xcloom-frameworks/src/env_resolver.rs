//! Trusted framework build environment resolver (post-`env_clear()` guard).
//!
//! Resolves only the minimal, deterministic tool paths and locale variables
//! required by a detected framework so child build processes never inherit
//! unrelated host secrets (`AWS_*`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, etc.).

use crate::detect::{FrameworkKind, JsPackageManager, ProjectDetection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Explicit missing toolchain diagnostic with every searched location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingTool {
    pub tool_name: String,
    pub required_by: FrameworkKind,
    pub searched_paths: Vec<PathBuf>,
}

/// Explicit version mismatch diagnostic when a repository pins a toolchain version
/// (for example via `.nvmrc`, `.node-version`, or `package.json` `engines.node`)
/// and no installed binary satisfies the requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolVersionMismatch {
    pub tool_name: String,
    pub pin_source: String,
    pub required: String,
    pub actual: String,
    pub resolved_path: Option<PathBuf>,
}

/// Minimal deterministic environment resolved for a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvResolution {
    pub vars: BTreeMap<String, String>,
    pub path_entries: Vec<PathBuf>,
    pub missing_tools: Vec<MissingTool>,
    /// Canonical detected versions for resolved tools (for example `"node" -> "22.10.0"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_versions: BTreeMap<String, String>,
    /// Explicit version pin mismatches detected against repository version files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub version_mismatches: Vec<ToolVersionMismatch>,
    /// Non-fatal environment diagnostics (for example Node version pin mismatch warnings
    /// when a best-available candidate binary was still populated for downstream callers).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Type alias matching the resolved build environment naming used across xcloom.
pub type ResolvedBuildEnv = EnvResolution;

impl EnvResolution {
    /// Returns true only when every required framework tool was found on disk
    /// and satisfies any repository version pins.
    pub fn is_complete(&self) -> bool {
        self.missing_tools.is_empty() && self.version_mismatches.is_empty()
    }
}

/// Derives a deterministic, cross-shell environment tag from a resolved build environment,
/// incorporating canonical tool binary paths, detected tool versions, OS, and host CPU architecture
/// (`std::env::consts::ARCH`).
///
/// Volatile per-shell values (`HOME`, `TMPDIR`, raw `PATH`, ephemeral `fnm_multishells`) are excluded.
pub fn derive_env_tag_from_resolved_env(env: &EnvResolution) -> String {
    derive_env_tag_from_resolved_env_for_arch(env, std::env::consts::ARCH)
}

/// Architecture-parameterized variant of [`derive_env_tag_from_resolved_env`].
pub fn derive_env_tag_from_resolved_env_for_arch(env: &EnvResolution, arch: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-env-tag-v1\0");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"\0");
    hasher.update(arch.as_bytes());
    hasher.update(b"\0");

    const TOOL_VAR_KEYS: &[&str] = &[
        "BUN_BINARY",
        "DEVELOPER_DIR",
        "FLUTTER_ROOT",
        "JAVA_HOME",
        "JS_PACKAGE_MANAGER_BINARY",
        "NODE_BINARY",
        "NPM_BINARY",
        "PNPM_BINARY",
        "POD_BINARY",
        "YARN_BINARY",
    ];

    for key in TOOL_VAR_KEYS {
        if let Some(raw_val) = env.vars.get(*key) {
            let p = Path::new(raw_val);
            let canonical = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            hasher.update(b"V\0");
            hasher.update(key.as_bytes());
            hasher.update(b"\0");
            hasher.update(canonical.to_string_lossy().as_bytes());
            hasher.update(b"\0");
        }
    }

    for (tool, ver) in &env.tool_versions {
        hasher.update(b"T\0");
        hasher.update(tool.as_bytes());
        hasher.update(b"\0");
        hasher.update(ver.as_bytes());
        hasher.update(b"\0");
    }

    let digest = hex::encode(hasher.finalize());
    format!("env-{}-{}-{}", std::env::consts::OS, arch, &digest[..16])
}

/// Configuration for resolving framework build environments.
#[derive(Debug, Clone)]
pub struct EnvResolverConfig {
    pub home_dir: Option<PathBuf>,
    pub host_env: BTreeMap<String, String>,
    pub node_override: Option<PathBuf>,
    pub flutter_root_override: Option<PathBuf>,
    pub java_home_override: Option<PathBuf>,
    pub pod_override: Option<PathBuf>,
    pub include_system_defaults: bool,
    pub allow_macos_java_home_probe: bool,
    pub baseline_system_paths: Vec<PathBuf>,
}

impl Default for EnvResolverConfig {
    fn default() -> Self {
        Self {
            home_dir: None,
            host_env: BTreeMap::new(),
            node_override: None,
            flutter_root_override: None,
            java_home_override: None,
            pod_override: None,
            include_system_defaults: true,
            allow_macos_java_home_probe: cfg!(target_os = "macos"),
            baseline_system_paths: default_baseline_system_paths(),
        }
    }
}

impl EnvResolverConfig {
    /// Captures the current host environment for controlled allowlisted lookup.
    pub fn from_host_env() -> Self {
        let host_env: BTreeMap<String, String> = std::env::vars().collect();
        let home_dir = host_env
            .get("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self {
            home_dir,
            host_env,
            ..Self::default()
        }
    }

    /// Creates a hermetic configuration rooted at a caller-provided home directory
    /// with system-wide probes disabled (useful for deterministic unit tests).
    pub fn hermetic(home_dir: PathBuf, host_env: BTreeMap<String, String>) -> Self {
        Self {
            home_dir: Some(home_dir),
            host_env,
            include_system_defaults: false,
            allow_macos_java_home_probe: false,
            baseline_system_paths: default_baseline_system_paths(),
            ..Self::default()
        }
    }
}

fn default_baseline_system_paths() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr/bin"),
        PathBuf::from("/bin"),
        PathBuf::from("/usr/sbin"),
        PathBuf::from("/sbin"),
    ]
}

/// Resolves the minimal trusted environment required by `detection`.
pub fn resolve_build_env(
    detection: &ProjectDetection,
    config: &EnvResolverConfig,
) -> EnvResolution {
    let mut vars = BTreeMap::new();
    let mut path_entries: Vec<PathBuf> = Vec::new();
    let mut missing_tools: Vec<MissingTool> = Vec::new();
    let mut tool_versions: BTreeMap<String, String> = BTreeMap::new();
    let mut version_mismatches: Vec<ToolVersionMismatch> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // Only propagate non-secret baseline OS context.
    if let Some(home) = effective_home(config) {
        vars.insert("HOME".to_string(), home.to_string_lossy().into_owned());
    }
    if let Some(tmpdir) = config.host_env.get("TMPDIR").filter(|v| !v.is_empty()) {
        vars.insert("TMPDIR".to_string(), tmpdir.clone());
    }
    if let Some(dev_dir) = config
        .host_env
        .get("DEVELOPER_DIR")
        .filter(|v| !v.is_empty())
    {
        let p = PathBuf::from(dev_dir);
        if p.is_dir() {
            let canon = fs::canonicalize(&p).unwrap_or(p);
            vars.insert(
                "DEVELOPER_DIR".to_string(),
                canon.to_string_lossy().into_owned(),
            );
        }
    }

    // 1. React Native / Expo: resolve NODE_BINARY (honoring repo version pins) and JS package manager.
    let mut resolved_node_dirs: Vec<PathBuf> = Vec::new();
    if matches!(
        detection.framework,
        FrameworkKind::ReactNative | FrameworkKind::Expo
    ) {
        let node_pin = read_repo_node_version_pin(detection);
        match resolve_node_binary_with_pin(config, node_pin.as_ref()) {
            NodeResolveOutcome::Resolved {
                binary,
                version,
                mismatch,
            } => {
                push_unique_path(&mut path_entries, binary.stable_bin_dir.clone());
                resolved_node_dirs.push(binary.stable_bin_dir.clone());
                if let Some(parent) = binary.canonical_bin.parent() {
                    let p = parent.to_path_buf();
                    if p != binary.stable_bin_dir {
                        resolved_node_dirs.push(p);
                    }
                }
                vars.insert(
                    "NODE_BINARY".to_string(),
                    binary.canonical_bin.to_string_lossy().into_owned(),
                );
                if let Some(ver) = version {
                    tool_versions.insert("node".to_string(), ver);
                }
                if let Some(m) = mismatch {
                    warnings.push(format!(
                        "node version pin mismatch: {} requires `{}` but found `{}` at {}; proceeding with best available candidate in NODE_BINARY/PATH (strict prepare will reject)",
                        m.pin_source,
                        m.required,
                        m.actual,
                        binary.canonical_bin.display()
                    ));
                    version_mismatches.push(m);
                }
            }
            NodeResolveOutcome::Missing(searched_paths) => {
                missing_tools.push(MissingTool {
                    tool_name: "node".to_string(),
                    required_by: detection.framework,
                    searched_paths,
                });
            }
        }

        if let Some(pm) = detection.js_package_manager {
            let pm_name = pm.binary_name();
            match resolve_js_package_manager(config, pm, &resolved_node_dirs) {
                Ok(pm_bin) => {
                    push_unique_path(&mut path_entries, pm_bin.stable_bin_dir.clone());
                    let bin_str = pm_bin.canonical_bin.to_string_lossy().into_owned();
                    vars.insert(pm_env_var_name(pm).to_string(), bin_str.clone());
                    vars.insert("JS_PACKAGE_MANAGER_BINARY".to_string(), bin_str);
                    if let Some(ver) = probe_js_pm_version(&pm_bin.canonical_bin) {
                        tool_versions.insert(pm_name.to_string(), ver);
                    }
                }
                Err(searched_paths) => {
                    missing_tools.push(MissingTool {
                        tool_name: pm_name.to_string(),
                        required_by: detection.framework,
                        searched_paths,
                    });
                }
            }
        }
    }

    // 2. Flutter: resolve FLUTTER_ROOT and optional PUB_CACHE.
    if detection.framework == FrameworkKind::Flutter {
        match resolve_flutter_root(config) {
            Ok(flutter_root) => {
                push_unique_path(&mut path_entries, flutter_root.join("bin"));
                if let Some(ver) = probe_flutter_version(&flutter_root) {
                    tool_versions.insert("flutter".to_string(), ver);
                }
                vars.insert(
                    "FLUTTER_ROOT".to_string(),
                    flutter_root.to_string_lossy().into_owned(),
                );
            }
            Err(searched_paths) => {
                missing_tools.push(MissingTool {
                    tool_name: "flutter".to_string(),
                    required_by: FrameworkKind::Flutter,
                    searched_paths,
                });
            }
        }

        if let Some(pub_cache) = resolve_pub_cache(config) {
            vars.insert(
                "PUB_CACHE".to_string(),
                pub_cache.to_string_lossy().into_owned(),
            );
        }
    }

    // 3. KMP: resolve JAVA_HOME.
    if detection.framework == FrameworkKind::Kmp {
        match resolve_java_home(config) {
            Ok(java_home) => {
                push_unique_path(&mut path_entries, java_home.join("bin"));
                if let Some(ver) = probe_java_version(&java_home) {
                    tool_versions.insert("java".to_string(), ver);
                }
                vars.insert(
                    "JAVA_HOME".to_string(),
                    java_home.to_string_lossy().into_owned(),
                );
            }
            Err(searched_paths) => {
                missing_tools.push(MissingTool {
                    tool_name: "java".to_string(),
                    required_by: FrameworkKind::Kmp,
                    searched_paths,
                });
            }
        }
    }

    // 4. CocoaPods: whenever Podfile is present or framework is CocoaPodsOnly
    //    (and opportunistically for Expo before `expo prebuild` generates `ios/Podfile`).
    let pods_required =
        detection.podfile.is_some() || detection.framework == FrameworkKind::CocoaPodsOnly;
    let pods_opportunistic = !pods_required && detection.framework == FrameworkKind::Expo;
    if pods_required || pods_opportunistic {
        if pods_required {
            vars.insert("LANG".to_string(), "en_US.UTF-8".to_string());
            vars.insert("LC_ALL".to_string(), "en_US.UTF-8".to_string());
        }

        match resolve_pod_binary(config) {
            Ok(pod_bin) => {
                if pods_opportunistic {
                    vars.insert("LANG".to_string(), "en_US.UTF-8".to_string());
                    vars.insert("LC_ALL".to_string(), "en_US.UTF-8".to_string());
                }
                push_unique_path(&mut path_entries, pod_bin.stable_bin_dir.clone());
                if let Some(ver) = probe_pod_version(&pod_bin.canonical_bin) {
                    tool_versions.insert("pod".to_string(), ver);
                }
                vars.insert(
                    "POD_BINARY".to_string(),
                    pod_bin.canonical_bin.to_string_lossy().into_owned(),
                );
            }
            Err(searched_paths) => {
                if pods_required {
                    missing_tools.push(MissingTool {
                        tool_name: "pod".to_string(),
                        required_by: detection.framework,
                        searched_paths,
                    });
                }
            }
        }
    }

    // Build clean deterministic PATH: resolved tool bin dirs prepended before system defaults.
    let mut final_path_dirs = path_entries.clone();
    for sys_dir in &config.baseline_system_paths {
        push_unique_path(&mut final_path_dirs, sys_dir.clone());
    }
    let joined_path = std::env::join_paths(&final_path_dirs)
        .map(|os| os.to_string_lossy().into_owned())
        .unwrap_or_else(|_| {
            final_path_dirs
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(":")
        });
    vars.insert("PATH".to_string(), joined_path);

    EnvResolution {
        vars,
        path_entries,
        missing_tools,
        tool_versions,
        version_mismatches,
        warnings,
    }
}

#[derive(Debug, Clone)]
struct ResolvedBinary {
    canonical_bin: PathBuf,
    stable_bin_dir: PathBuf,
}

#[derive(Debug, Clone)]
struct NodeVersionPin {
    source: String,
    raw: String,
}

enum NodeResolveOutcome {
    Resolved {
        binary: ResolvedBinary,
        version: Option<String>,
        mismatch: Option<ToolVersionMismatch>,
    },
    Missing(Vec<PathBuf>),
}

fn pm_env_var_name(pm: JsPackageManager) -> &'static str {
    match pm {
        JsPackageManager::Npm => "NPM_BINARY",
        JsPackageManager::Pnpm => "PNPM_BINARY",
        JsPackageManager::Yarn => "YARN_BINARY",
        JsPackageManager::Bun => "BUN_BINARY",
    }
}

/// Returns true when `path` resides inside a per-shell ephemeral directory such as
/// `fnm_multishells/<pid>_<timestamp>` that disappears when the shell exits.
fn is_ephemeral_shell_path(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(seg) => {
            let s = seg.to_string_lossy();
            s == "fnm_multishells" || s.starts_with("fnm_multishells")
        }
        _ => false,
    })
}

/// Resolves an executable candidate to its canonical path and stable bin directory,
/// rejecting any path that remains inside an ephemeral `fnm_multishells` directory
/// after canonicalization.
fn resolve_canonical_executable(candidate: &Path, tool_name: &str) -> Option<ResolvedBinary> {
    if !is_executable_file(candidate) {
        return None;
    }
    let canonical_bin = fs::canonicalize(candidate).ok()?;
    if is_ephemeral_shell_path(&canonical_bin) {
        return None;
    }
    let canonical_parent = canonical_bin.parent().map(Path::to_path_buf)?;
    let stable_bin_dir = if canonical_bin.file_name() == Some(OsStr::new(tool_name)) {
        canonical_parent
    } else {
        // Symlinks like `npm -> ../lib/node_modules/npm/bin/npm-cli.js` change filename on
        // canonicalize; resolve the symlink's parent directory so PATH still finds `tool_name`.
        let cand_parent = candidate
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .filter(|p| !is_ephemeral_shell_path(p) && is_executable_file(&p.join(tool_name)));
        cand_parent.unwrap_or(canonical_parent)
    };
    if is_ephemeral_shell_path(&stable_bin_dir) {
        return None;
    }
    Some(ResolvedBinary {
        canonical_bin,
        stable_bin_dir,
    })
}

fn read_repo_node_version_pin(detection: &ProjectDetection) -> Option<NodeVersionPin> {
    let mut roots = vec![detection.repo_root.as_path()];
    if let Some(ws) = detection.workspace_root.as_deref()
        && ws != detection.repo_root.as_path()
    {
        roots.push(ws);
    }

    for root in &roots {
        for file_name in [".nvmrc", ".node-version"] {
            let path = root.join(file_name);
            if let Ok(meta) = fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.is_file()
                && meta.len() <= 4096
                && let Ok(raw) = fs::read_to_string(&path)
                && let Some(val) = raw
                    .lines()
                    .map(str::trim)
                    .find(|line| !line.is_empty() && !line.starts_with('#'))
            {
                return Some(NodeVersionPin {
                    source: file_name.to_string(),
                    raw: val.to_string(),
                });
            }
        }
        let pkg_path = root.join("package.json");
        if let Ok(meta) = fs::symlink_metadata(&pkg_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() <= 2 * 1024 * 1024
            && let Ok(raw) = fs::read_to_string(&pkg_path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(spec) = val
                .get("engines")
                .and_then(|e| e.get("node"))
                .and_then(|n| n.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            return Some(NodeVersionPin {
                source: "package.json#engines.node".to_string(),
                raw: spec.to_string(),
            });
        }
    }
    None
}

fn effective_home(config: &EnvResolverConfig) -> Option<PathBuf> {
    config.home_dir.clone().or_else(|| {
        config
            .host_env
            .get("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
}

fn host_path_dirs(config: &EnvResolverConfig) -> Vec<PathBuf> {
    let Some(raw) = config.host_env.get("PATH") else {
        return Vec::new();
    };
    std::env::split_paths(raw)
        .filter(|p| !p.as_os_str().is_empty())
        .collect()
}

fn collect_node_candidates(config: &EnvResolverConfig) -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    // 1. Explicit overrides.
    if let Some(override_path) = &config.node_override {
        candidates.push(override_path.clone());
    }
    if let Some(env_bin) = config.host_env.get("NODE_BINARY").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(env_bin));
    }

    // 2. Host PATH.
    for dir in host_path_dirs(config) {
        candidates.push(dir.join("node"));
    }

    // 3. Version managers under HOME (highest semver first).
    if let Some(home) = effective_home(config) {
        // ~/.nvm/versions/node/*/bin/node
        let nvm_root = home.join(".nvm/versions/node");
        for ver_dir in sorted_semver_subdirs(&nvm_root) {
            candidates.push(ver_dir.join("bin/node"));
        }
        if !nvm_root.exists() {
            candidates.push(nvm_root.join("*/bin/node"));
        }

        // ~/.fnm (plus standard macOS/Linux XDG fnm data directories)
        for fnm_versions in [
            home.join(".fnm/node-versions"),
            home.join("Library/Application Support/fnm/node-versions"),
            home.join(".local/share/fnm/node-versions"),
        ] {
            for ver_dir in sorted_semver_subdirs(&fnm_versions) {
                candidates.push(ver_dir.join("installation/bin/node"));
            }
        }
        candidates.push(home.join(".fnm/aliases/default/bin/node"));
        candidates.push(home.join(".fnm/current/bin/node"));

        // ~/.volta/bin/node
        candidates.push(home.join(".volta/bin/node"));

        // ~/.asdf/shims/node and ~/.asdf/installs/nodejs/*/bin/node
        candidates.push(home.join(".asdf/shims/node"));
        for ver_dir in sorted_semver_subdirs(&home.join(".asdf/installs/nodejs")) {
            candidates.push(ver_dir.join("bin/node"));
        }

        // ~/.local/share/mise/installs/node/*/bin/node and ~/.local/share/mise/shims/node
        let mise_node = home.join(".local/share/mise/installs/node");
        for ver_dir in sorted_semver_subdirs(&mise_node) {
            candidates.push(ver_dir.join("bin/node"));
        }
        if !mise_node.exists() {
            candidates.push(mise_node.join("*/bin/node"));
        }
        candidates.push(home.join(".local/share/mise/shims/node"));

        // ~/.local/bin/node (XDG user bin; per-user runtime managers link node here)
        candidates.push(home.join(".local/bin/node"));
    }

    // 4. Standard Homebrew / system install paths.
    if config.include_system_defaults {
        candidates.push(PathBuf::from("/opt/homebrew/bin/node"));
        candidates.push(PathBuf::from("/usr/local/bin/node"));
    }

    candidates
}

fn resolve_node_binary_with_pin(
    config: &EnvResolverConfig,
    pin: Option<&NodeVersionPin>,
) -> NodeResolveOutcome {
    let candidates = collect_node_candidates(config);
    let mut searched = Vec::new();
    let mut seen_searched = BTreeSet::new();
    let mut seen_canonical = BTreeSet::new();
    let mut discovered: Vec<(ResolvedBinary, Option<String>)> = Vec::new();

    for candidate in candidates {
        if seen_searched.insert(candidate.clone()) {
            searched.push(candidate.clone());
        }
        let Some(resolved) = resolve_canonical_executable(&candidate, "node") else {
            continue;
        };
        if !seen_canonical.insert(resolved.canonical_bin.clone()) {
            continue;
        }
        let ver = probe_node_version(&resolved.canonical_bin, true);
        if pin.is_none() {
            return NodeResolveOutcome::Resolved {
                binary: resolved,
                version: ver,
                mismatch: None,
            };
        }
        // If explicit node_override was given, enforce the pin against it directly.
        if let Some(override_path) = &config.node_override {
            let override_canon = fs::canonicalize(override_path).ok();
            if override_canon.as_deref() == Some(resolved.canonical_bin.as_path()) {
                let pin_ref = pin.unwrap();
                if ver
                    .as_deref()
                    .is_some_and(|v| version_satisfies_pin(v, &pin_ref.raw))
                {
                    return NodeResolveOutcome::Resolved {
                        binary: resolved,
                        version: ver,
                        mismatch: None,
                    };
                }
                let actual = ver.clone().unwrap_or_else(|| "unknown".to_string());
                let resolved_path = Some(resolved.canonical_bin.clone());
                return NodeResolveOutcome::Resolved {
                    binary: resolved,
                    version: ver,
                    mismatch: Some(ToolVersionMismatch {
                        tool_name: "node".to_string(),
                        pin_source: pin_ref.source.clone(),
                        required: pin_ref.raw.clone(),
                        actual,
                        resolved_path,
                    }),
                };
            }
        }
        discovered.push((resolved, ver));
    }

    let Some(pin_ref) = pin else {
        return NodeResolveOutcome::Missing(searched);
    };

    if discovered.is_empty() {
        return NodeResolveOutcome::Missing(searched);
    }

    for (binary, version) in &discovered {
        if version
            .as_deref()
            .is_some_and(|v| version_satisfies_pin(v, &pin_ref.raw))
        {
            return NodeResolveOutcome::Resolved {
                binary: binary.clone(),
                version: version.clone(),
                mismatch: None,
            };
        }
    }

    let (first_bin, first_ver) = discovered.into_iter().next().unwrap();
    let actual = first_ver.clone().unwrap_or_else(|| "unknown".to_string());
    let resolved_path = Some(first_bin.canonical_bin.clone());
    NodeResolveOutcome::Resolved {
        binary: first_bin,
        version: first_ver,
        mismatch: Some(ToolVersionMismatch {
            tool_name: "node".to_string(),
            pin_source: pin_ref.source.clone(),
            required: pin_ref.raw.clone(),
            actual,
            resolved_path,
        }),
    }
}

fn resolve_js_package_manager(
    config: &EnvResolverConfig,
    pm: JsPackageManager,
    node_bin_dirs: &[PathBuf],
) -> Result<ResolvedBinary, Vec<PathBuf>> {
    let tool_name = pm.binary_name();
    let mut candidates = Vec::new();

    // 1. Explicit env override (e.g. PNPM_BINARY, YARN_BINARY, BUN_BINARY, NPM_BINARY).
    if let Some(env_bin) = config
        .host_env
        .get(pm_env_var_name(pm))
        .filter(|v| !v.is_empty())
    {
        candidates.push(PathBuf::from(env_bin));
    }

    // 2. Sibling of resolved node binary (e.g. nvm/fnm/mise node bin dir).
    for dir in node_bin_dirs {
        candidates.push(dir.join(tool_name));
    }

    // 3. Host PATH.
    for dir in host_path_dirs(config) {
        candidates.push(dir.join(tool_name));
    }

    // 4. Standard HOME package-manager locations.
    if let Some(home) = effective_home(config) {
        match pm {
            JsPackageManager::Pnpm => {
                candidates.push(home.join(".local/share/pnpm/pnpm"));
                candidates.push(home.join("Library/pnpm/pnpm"));
                candidates.push(home.join(".volta/bin/pnpm"));
                candidates.push(home.join(".asdf/shims/pnpm"));
                candidates.push(home.join(".local/share/mise/shims/pnpm"));
                candidates.push(home.join(".npm-global/bin/pnpm"));
            }
            JsPackageManager::Yarn => {
                candidates.push(home.join(".yarn/bin/yarn"));
                candidates.push(home.join(".volta/bin/yarn"));
                candidates.push(home.join(".asdf/shims/yarn"));
                candidates.push(home.join(".local/share/mise/shims/yarn"));
                candidates.push(home.join(".npm-global/bin/yarn"));
            }
            JsPackageManager::Bun => {
                candidates.push(home.join(".bun/bin/bun"));
                candidates.push(home.join(".volta/bin/bun"));
                candidates.push(home.join(".asdf/shims/bun"));
                candidates.push(home.join(".local/share/mise/shims/bun"));
            }
            JsPackageManager::Npm => {
                candidates.push(home.join(".volta/bin/npm"));
                candidates.push(home.join(".asdf/shims/npm"));
                candidates.push(home.join(".local/share/mise/shims/npm"));
            }
        }
        candidates.push(home.join(".local/bin").join(tool_name));
    }

    // 5. Standard Homebrew / system install paths (supports nvm node + brew pnpm/yarn/bun).
    if config.include_system_defaults {
        candidates.push(PathBuf::from("/opt/homebrew/bin").join(tool_name));
        candidates.push(PathBuf::from("/usr/local/bin").join(tool_name));
    }

    select_first_canonical_executable(candidates, tool_name)
}

struct SearchLog {
    searched: Vec<PathBuf>,
    seen: BTreeSet<PathBuf>,
}

impl SearchLog {
    fn new() -> Self {
        Self {
            searched: Vec::new(),
            seen: BTreeSet::new(),
        }
    }

    fn record(&mut self, path: PathBuf) {
        if self.seen.insert(path.clone()) {
            self.searched.push(path);
        }
    }

    fn try_sdk_root(&mut self, root: PathBuf, bin_rel: &str) -> Option<PathBuf> {
        let bin = root.join(bin_rel);
        self.record(bin.clone());
        if is_executable_file(&bin) {
            return Some(fs::canonicalize(&root).unwrap_or(root));
        }
        None
    }

    fn into_searched(self) -> Vec<PathBuf> {
        self.searched
    }
}

fn resolve_flutter_root(config: &EnvResolverConfig) -> Result<PathBuf, Vec<PathBuf>> {
    let mut log = SearchLog::new();

    // 1. Explicit overrides.
    if let Some(root) = &config.flutter_root_override
        && let Some(found) = log.try_sdk_root(root.clone(), "bin/flutter")
    {
        return Ok(found);
    }
    if let Some(env_root) = config
        .host_env
        .get("FLUTTER_ROOT")
        .filter(|v| !v.is_empty())
        && let Some(found) = log.try_sdk_root(PathBuf::from(env_root), "bin/flutter")
    {
        return Ok(found);
    }

    // 2. Resolve `flutter` binary on PATH via realpath -> parent -> parent.
    for dir in host_path_dirs(config) {
        let candidate_bin = dir.join("flutter");
        log.record(candidate_bin.clone());
        if is_executable_file(&candidate_bin) {
            let real = fs::canonicalize(&candidate_bin).unwrap_or(candidate_bin);
            if let Some(sdk_root) = real.parent().and_then(Path::parent)
                && is_executable_file(&sdk_root.join("bin/flutter"))
            {
                return Ok(sdk_root.to_path_buf());
            }
        }
    }

    // 3. Standard SDK paths under HOME and system directories.
    if let Some(home) = effective_home(config) {
        for rel in ["development/flutter", "flutter", "fvm/default"] {
            if let Some(found) = log.try_sdk_root(home.join(rel), "bin/flutter") {
                return Ok(found);
            }
        }
    }

    if config.include_system_defaults {
        for sys in [
            "/opt/homebrew/share/flutter",
            "/usr/local/share/flutter",
            "/opt/flutter",
        ] {
            if let Some(found) = log.try_sdk_root(PathBuf::from(sys), "bin/flutter") {
                return Ok(found);
            }
        }
    }

    Err(log.into_searched())
}

fn resolve_pub_cache(config: &EnvResolverConfig) -> Option<PathBuf> {
    if let Some(env_cache) = config.host_env.get("PUB_CACHE").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(env_cache);
        if path.is_dir() {
            return Some(fs::canonicalize(&path).unwrap_or(path));
        }
    }
    if let Some(home) = effective_home(config) {
        let default_cache = home.join(".pub-cache");
        if default_cache.is_dir() {
            return Some(fs::canonicalize(&default_cache).unwrap_or(default_cache));
        }
    }
    None
}

fn resolve_java_home(config: &EnvResolverConfig) -> Result<PathBuf, Vec<PathBuf>> {
    let mut log = SearchLog::new();

    // 1. Explicit overrides.
    if let Some(override_home) = &config.java_home_override
        && let Some(found) = log.try_sdk_root(override_home.clone(), "bin/java")
    {
        return Ok(found);
    }
    if let Some(env_home) = config.host_env.get("JAVA_HOME").filter(|v| !v.is_empty())
        && let Some(found) = log.try_sdk_root(PathBuf::from(env_home), "bin/java")
    {
        return Ok(found);
    }

    // 2. macOS `/usr/libexec/java_home`.
    if config.allow_macos_java_home_probe {
        log.record(PathBuf::from("/usr/libexec/java_home"));
        if let Some(found_home) = probe_macos_java_home()
            && let Some(found) = log.try_sdk_root(found_home, "bin/java")
        {
            return Ok(found);
        }
    }

    // 3. `java` on PATH (excluding macOS `/usr/bin/java` stub if realpath resolves to `/usr`).
    for dir in host_path_dirs(config) {
        let candidate_bin = dir.join("java");
        log.record(candidate_bin.clone());
        if is_executable_file(&candidate_bin) {
            let real = fs::canonicalize(&candidate_bin).unwrap_or(candidate_bin);
            if let Some(home) = real.parent().and_then(Path::parent)
                && home != Path::new("/usr")
                && is_executable_file(&home.join("bin/java"))
            {
                return Ok(home.to_path_buf());
            }
        }
    }

    // 4. Standard user and system JDK locations.
    if let Some(home) = effective_home(config) {
        for base in [
            home.join("Library/Java/JavaVirtualMachines"),
            home.join(".local/opt"),
        ] {
            for jdk_dir in sorted_semver_subdirs(&base) {
                let contents_home = jdk_dir.join("Contents/Home");
                if let Some(found) = log.try_sdk_root(contents_home, "bin/java") {
                    return Ok(found);
                }
                if let Some(found) = log.try_sdk_root(jdk_dir, "bin/java") {
                    return Ok(found);
                }
            }
        }
    }

    if config.include_system_defaults {
        for jvm_root in [
            PathBuf::from("/Library/Java/JavaVirtualMachines"),
            PathBuf::from("/usr/lib/jvm"),
        ] {
            for jdk_dir in sorted_semver_subdirs(&jvm_root) {
                let contents_home = jdk_dir.join("Contents/Home");
                if let Some(found) = log.try_sdk_root(contents_home, "bin/java") {
                    return Ok(found);
                }
                if let Some(found) = log.try_sdk_root(jdk_dir, "bin/java") {
                    return Ok(found);
                }
            }
        }
        for brew_jdk in [
            PathBuf::from("/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home"),
            PathBuf::from("/usr/local/opt/openjdk/libexec/openjdk.jdk/Contents/Home"),
        ] {
            if let Some(found) = log.try_sdk_root(brew_jdk, "bin/java") {
                return Ok(found);
            }
        }
    }

    Err(log.into_searched())
}

#[cfg(target_os = "macos")]
fn probe_macos_java_home() -> Option<PathBuf> {
    let java_home_tool = Path::new("/usr/libexec/java_home");
    if !is_executable_file(java_home_tool) {
        return None;
    }
    let output = std::process::Command::new(java_home_tool)
        .env_clear()
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() {
        None
    } else {
        Some(PathBuf::from(stdout))
    }
}

#[cfg(not(target_os = "macos"))]
fn probe_macos_java_home() -> Option<PathBuf> {
    None
}

fn resolve_pod_binary(config: &EnvResolverConfig) -> Result<ResolvedBinary, Vec<PathBuf>> {
    let mut candidates = Vec::new();

    // 1. Explicit overrides.
    if let Some(override_path) = &config.pod_override {
        candidates.push(override_path.clone());
    }
    if let Some(env_bin) = config.host_env.get("POD_BINARY").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(env_bin));
    }

    // 2. Host PATH.
    for dir in host_path_dirs(config) {
        candidates.push(dir.join("pod"));
    }

    // 3. Homebrew.
    if config.include_system_defaults {
        candidates.push(PathBuf::from("/opt/homebrew/bin/pod"));
        candidates.push(PathBuf::from("/opt/homebrew/opt/ruby/bin/pod"));
        candidates.push(PathBuf::from("/usr/local/bin/pod"));
    }

    // 4. rbenv, asdf, mise under HOME.
    if let Some(home) = effective_home(config) {
        candidates.push(home.join(".rbenv/shims/pod"));
        for ver_dir in sorted_semver_subdirs(&home.join(".rbenv/versions")) {
            candidates.push(ver_dir.join("bin/pod"));
        }

        candidates.push(home.join(".asdf/shims/pod"));
        for ver_dir in sorted_semver_subdirs(&home.join(".asdf/installs/ruby")) {
            candidates.push(ver_dir.join("bin/pod"));
        }

        candidates.push(home.join(".local/share/mise/shims/pod"));
        for ver_dir in sorted_semver_subdirs(&home.join(".local/share/mise/installs/ruby")) {
            candidates.push(ver_dir.join("bin/pod"));
        }
    }

    // 5. System Ruby paths.
    if config.include_system_defaults {
        candidates.push(PathBuf::from("/usr/bin/pod"));
        for ver_dir in sorted_semver_subdirs(Path::new("/Library/Ruby/Gems")) {
            candidates.push(ver_dir.join("bin/pod"));
        }
    }

    select_first_canonical_executable(candidates, "pod")
}

fn select_first_canonical_executable(
    candidates: Vec<PathBuf>,
    tool_name: &str,
) -> Result<ResolvedBinary, Vec<PathBuf>> {
    let mut searched = Vec::new();
    let mut seen = BTreeSet::new();

    for candidate in candidates {
        if seen.insert(candidate.clone()) {
            searched.push(candidate.clone());
        }
        if let Some(resolved) = resolve_canonical_executable(&candidate, tool_name) {
            return Ok(resolved);
        }
    }

    Err(searched)
}

fn probe_node_version(canonical_bin: &Path, allow_exec_fallback: bool) -> Option<String> {
    if let Some(ver) = extract_semver_from_tool_path(canonical_bin) {
        return Some(ver);
    }
    if let Some(ver) = read_node_version_header(canonical_bin) {
        return Some(ver);
    }
    if allow_exec_fallback {
        return probe_command_version(canonical_bin, &["--version"], &[]);
    }
    None
}

/// Reads `<prefix>/include/node/node_version.h` (present in standard Node.js distributions)
/// without spawning any subprocess.
fn read_node_version_header(canonical_bin: &Path) -> Option<String> {
    let prefix = canonical_bin.parent()?.parent()?;
    let header = prefix.join("include/node/node_version.h");
    let raw = fs::read_to_string(header).ok()?;
    let mut major = None;
    let mut minor = None;
    let mut patch = None;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("#define") {
            continue;
        }
        match (
            parts.next(),
            parts.next().and_then(|v| v.parse::<u64>().ok()),
        ) {
            (Some("NODE_MAJOR_VERSION"), Some(v)) => major = Some(v),
            (Some("NODE_MINOR_VERSION"), Some(v)) => minor = Some(v),
            (Some("NODE_PATCH_VERSION"), Some(v)) => patch = Some(v),
            _ => {}
        }
    }
    Some(format!("{}.{}.{}", major?, minor?, patch?))
}

fn probe_js_pm_version(canonical_bin: &Path) -> Option<String> {
    if let Some(ver) = extract_semver_from_tool_path(canonical_bin) {
        return Some(ver);
    }
    // Many JS package managers resolve to `<pkg>/bin/<cli>.js` alongside `<pkg>/package.json`.
    let mut cursor = canonical_bin.parent();
    for _ in 0..3 {
        let Some(dir) = cursor else { break };
        let pkg_json = dir.join("package.json");
        if let Ok(raw) = fs::read_to_string(&pkg_json)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(ver) = val
                .get("version")
                .and_then(|v| v.as_str())
                .and_then(extract_semver_token)
        {
            return Some(ver);
        }
        cursor = dir.parent();
    }
    None
}

fn probe_pod_version(canonical_bin: &Path) -> Option<String> {
    extract_semver_from_tool_path(canonical_bin)
}

fn probe_flutter_version(flutter_root: &Path) -> Option<String> {
    let version_file = flutter_root.join("version");
    if let Ok(raw) = fs::read_to_string(&version_file)
        && let Some(ver) = extract_semver_token(raw.trim())
    {
        return Some(ver);
    }
    extract_semver_from_tool_path(flutter_root)
}

fn probe_java_version(java_home: &Path) -> Option<String> {
    let release_file = java_home.join("release");
    if let Ok(raw) = fs::read_to_string(&release_file) {
        for line in raw.lines() {
            if let Some(rest) = line.trim().strip_prefix("JAVA_VERSION=") {
                let cleaned = rest.trim().trim_matches('"').trim_matches('\'');
                if let Some(ver) = extract_semver_token(cleaned) {
                    return Some(ver);
                }
            }
        }
    }
    extract_semver_from_tool_path(java_home)
}

fn probe_command_version(
    binary: &Path,
    args: &[&str],
    extra_path_dirs: &[PathBuf],
) -> Option<String> {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant, SystemTime};

    const CACHE_TTL: Duration = Duration::from_secs(10);
    const CACHE_MAX_ENTRIES: usize = 64;
    type Key = (
        PathBuf,
        Option<SystemTime>,
        u64,
        Option<Vec<u8>>,
        Vec<String>,
        OsString,
    );
    type Val = (Instant, Option<String>);
    static CACHE: OnceLock<Mutex<HashMap<Key, Val>>> = OnceLock::new();

    let mut dirs: Vec<PathBuf> = extra_path_dirs.to_vec();
    if let Some(parent) = binary.parent() {
        push_unique_path(&mut dirs, parent.to_path_buf());
    }
    for sys in ["/usr/bin", "/bin"] {
        push_unique_path(&mut dirs, PathBuf::from(sys));
    }
    let path_env = std::env::join_paths(&dirs).ok()?;

    let cache_key = fs::metadata(binary).ok().map(|m| {
        // Test stubs may use a shared trampoline with a mutable `<binary>.xcloom_body` sidecar,
        // or rewrite a small shell script within the same second. Include those bytes in the key
        // so in-place test overrides always invalidate immediately.
        let mut sidecar = binary.as_os_str().to_os_string();
        sidecar.push(".xcloom_body");
        let inline_bytes = fs::read(Path::new(&sidecar))
            .ok()
            .or_else(|| (m.len() <= 512).then(|| fs::read(binary).ok()).flatten());
        (
            binary.to_path_buf(),
            m.modified().ok(),
            m.len(),
            inline_bytes,
            args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
            path_env.clone(),
        )
    });
    if let Some(ref key) = cache_key {
        let map = CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((at, hit)) = map.get(key)
            && at.elapsed() < CACHE_TTL
        {
            return hit.clone();
        }
    }

    let output = std::process::Command::new(binary)
        .args(args)
        .env_clear()
        .env("PATH", path_env)
        .env("LANG", "en_US.UTF-8")
        .env("LC_ALL", "en_US.UTF-8")
        .stdin(std::process::Stdio::null())
        .output()
        .ok();
    let parsed = output.and_then(|out| {
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        extract_semver_token(stdout.trim()).or_else(|| {
            let stderr = String::from_utf8_lossy(&out.stderr);
            extract_semver_token(stderr.trim())
        })
    });
    if let Some(key) = cache_key {
        let mut map = CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() >= CACHE_MAX_ENTRIES {
            map.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if map.len() >= CACHE_MAX_ENTRIES {
                map.clear();
            }
        }
        map.insert(key, (Instant::now(), parsed.clone()));
    }
    parsed
}

/// Extracts a `major.minor.patch` (or `major.minor`) version string from command output
/// such as `v22.10.0`, `1.16.2`, or `9.15.0`.
fn extract_semver_token(raw: &str) -> Option<String> {
    for line in raw.lines() {
        for token in line.split_whitespace() {
            let trimmed =
                token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-');
            if let Some(parsed) = parse_strict_semver(trimmed) {
                return Some(format!("{}.{}.{}", parsed.0, parsed.1, parsed.2));
            }
        }
    }
    None
}

/// Extracts a version encoded in well-known version-manager or Homebrew Cellar path segments
/// (e.g. `~/.nvm/versions/node/v22.10.0/bin/node`, `Cellar/node/22.10.0/bin/node`, `jdk-21.0.12`).
fn extract_semver_from_tool_path(path: &Path) -> Option<String> {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    // Inspect up to 5 segments from the end so unrelated ancestor directories (such as
    // `/var/folders/...`) never match.
    for seg in comps.iter().rev().take(5) {
        if let Some((maj, min, pat)) = parse_strict_semver(seg) {
            return Some(format!("{maj}.{min}.{pat}"));
        }
        // Handle prefixed directory names such as `jdk-21.0.12`, `ruby-3.3.6`, `node@20`.
        for prefix in ["jdk-", "ruby-", "node-", "node@", "zulu-", "temurin-"] {
            if let Some(rest) = seg.strip_prefix(prefix) {
                if let Some((maj, min, pat)) = parse_strict_semver(rest) {
                    return Some(format!("{maj}.{min}.{pat}"));
                }
                if let Some(maj) = rest
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .filter(|d| !d.is_empty())
                    .and_then(|d| d.parse::<u64>().ok())
                {
                    return Some(format!("{maj}.0.0"));
                }
            }
        }
    }
    None
}

/// Parses `v?MAJOR.MINOR(.PATCH)?(-prerelease)?` strictly (must contain at least `MAJOR.MINOR`).
fn parse_strict_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw
        .strip_prefix('v')
        .or_else(|| raw.strip_prefix('V'))
        .unwrap_or(raw);
    let core = s.split(['-', '+']).next()?;
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    if parts
        .iter()
        .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let major = parts[0].parse::<u64>().ok()?;
    let minor = parts[1].parse::<u64>().ok()?;
    let patch = if parts.len() == 3 {
        parts[2].parse::<u64>().ok()?
    } else {
        0
    };
    Some((major, minor, patch))
}

/// Evaluates whether `actual_version` (e.g. `"20.18.0"`) satisfies a Node version pin
/// from `.nvmrc`, `.node-version`, or `package.json` `engines.node`.
pub(crate) fn version_satisfies_pin(actual_version: &str, raw_pin: &str) -> bool {
    let Some(actual) = parse_strict_semver(actual_version) else {
        return false;
    };
    let trimmed = raw_pin.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("node") {
        return true;
    }
    // Handle common `.nvmrc` LTS aliases.
    let lower = trimmed.to_ascii_lowercase();
    if lower == "lts/*" {
        return actual.0 >= 18 && actual.0 % 2 == 0;
    }
    if let Some(lts_name) = lower.strip_prefix("lts/") {
        let target_major = match lts_name {
            "gallium" => Some(16),
            "hydrogen" => Some(18),
            "iron" => Some(20),
            "jod" => Some(22),
            "krypton" => Some(24),
            _ => None,
        };
        if let Some(maj) = target_major {
            return actual.0 == maj;
        }
    }

    // Semver range with `||` OR branches and whitespace-separated AND comparators.
    trimmed.split("||").any(|branch| {
        let clauses: Vec<&str> = branch.split_whitespace().collect();
        !clauses.is_empty()
            && clauses
                .iter()
                .all(|c| satisfies_single_comparator(actual, c))
    })
}

fn satisfies_single_comparator(actual: (u64, u64, u64), clause: &str) -> bool {
    let c = clause.trim();
    if c.is_empty() || c == "*" || c.eq_ignore_ascii_case("x") {
        return true;
    }
    if let Some(rest) = c.strip_prefix(">=") {
        return parse_partial_version(rest)
            .is_some_and(|(maj, min, pat, _)| actual >= (maj, min, pat));
    }
    if let Some(rest) = c.strip_prefix("<=") {
        return parse_partial_version(rest).is_some_and(|(maj, min, pat, parts)| match parts {
            1 => actual.0 <= maj,
            2 => (actual.0, actual.1) <= (maj, min),
            _ => actual <= (maj, min, pat),
        });
    }
    if let Some(rest) = c.strip_prefix('>') {
        return parse_partial_version(rest).is_some_and(|(maj, min, pat, parts)| match parts {
            1 => actual.0 > maj,
            2 => (actual.0, actual.1) > (maj, min),
            _ => actual > (maj, min, pat),
        });
    }
    if let Some(rest) = c.strip_prefix('<') {
        return parse_partial_version(rest)
            .is_some_and(|(maj, min, pat, _)| actual < (maj, min, pat));
    }
    if let Some(rest) = c.strip_prefix('^') {
        return parse_partial_version(rest).is_some_and(|(maj, min, pat, parts)| {
            if actual < (maj, min, pat) {
                return false;
            }
            if maj > 0 {
                actual.0 == maj
            } else if parts == 1 {
                actual.0 == 0
            } else if min > 0 {
                actual.0 == 0 && actual.1 == min
            } else {
                actual == (0, 0, pat)
            }
        });
    }
    if let Some(rest) = c.strip_prefix('~') {
        return parse_partial_version(rest).is_some_and(|(maj, min, pat, parts)| {
            if actual < (maj, min, pat) {
                return false;
            }
            if parts == 1 {
                actual.0 == maj
            } else {
                actual.0 == maj && actual.1 == min
            }
        });
    }
    let stripped = c.strip_prefix('=').unwrap_or(c);
    parse_partial_version(stripped).is_some_and(|(maj, min, pat, parts)| match parts {
        1 => actual.0 == maj,
        2 => actual.0 == maj && actual.1 == min,
        _ => actual == (maj, min, pat),
    })
}

/// Parses `v?20`, `20.x`, `20.18`, `20.18.x`, `v20.18.0` into `(major, minor, patch, specified_parts)`.
fn parse_partial_version(raw: &str) -> Option<(u64, u64, u64, usize)> {
    let s = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or(raw.trim());
    let core = s.split(['-', '+']).next()?;
    let mut nums = [0u64; 3];
    let mut count = 0usize;
    for part in core.split('.').take(3) {
        if part.is_empty() || part == "*" || part.eq_ignore_ascii_case("x") {
            break;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[count] = part.parse::<u64>().ok()?;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    Some((nums[0], nums[1], nums[2], count))
}

fn push_unique_path(list: &mut Vec<PathBuf>, item: PathBuf) {
    if !list.iter().any(|existing| existing == &item) {
        list.push(item);
    }
}

/// Checks that `path` exists, resolves to a regular file, and has an executable bit on Unix.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Lists subdirectories of `root`, sorted by descending semantic version (highest version first),
/// with deterministic lexicographical tie-breaking.
fn sorted_semver_subdirs(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut items: Vec<(SemverKey, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let key = parse_semver_key(&name);
        items.push((key, name, path));
    }
    // Descending by semver, then descending by name for deterministic ordering.
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    items.into_iter().map(|(_, _, p)| p).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SemverKey {
    has_version: bool,
    major: u64,
    minor: u64,
    patch: u64,
}

fn parse_semver_key(name: &str) -> SemverKey {
    // Extract the first numeric version sequence (handles `v22.10.0`, `20.18.1`, `jdk-21.0.12`, `ruby-3.3.6`).
    let mut start = None;
    for (idx, ch) in name.char_indices() {
        if ch.is_ascii_digit() {
            start = Some(idx);
            break;
        }
    }
    let Some(idx) = start else {
        return SemverKey {
            has_version: false,
            major: 0,
            minor: 0,
            patch: 0,
        };
    };
    let tail = &name[idx..];
    let mut nums = [0u64; 3];
    for (slot, part) in tail.split('.').take(3).enumerate() {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        nums[slot] = digits.parse::<u64>().unwrap_or(0);
    }
    SemverKey {
        has_version: true,
        major: nums[0],
        minor: nums[1],
        patch: nums[2],
    }
}

#[cfg(test)]
#[path = "env_resolver_tests.rs"]
mod tests;
