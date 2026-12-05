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
mod tests {
    use super::*;
    use crate::detect::detect_project;
    use tempfile::TempDir;

    fn make_executable(path: &Path) {
        xcloom_test_support::write_cached_stub_script(path, "#!/bin/sh\nexit 0\n");
    }

    fn write_file(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    #[test]
    fn strips_host_secrets_and_picks_highest_nvm_semver() {
        let repo = TempDir::new().unwrap();
        write_file(
            repo.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(repo.path(), "package-lock.json", "{}");
        write_file(repo.path(), "ios/Podfile", "platform :ios, '16.0'\n");
        let det = detect_project(repo.path()).unwrap();

        let home = TempDir::new().unwrap();
        make_executable(&home.path().join(".nvm/versions/node/v20.18.0/bin/node"));
        make_executable(&home.path().join(".nvm/versions/node/v22.2.0/bin/node"));
        make_executable(&home.path().join(".nvm/versions/node/v22.10.0/bin/node"));
        make_executable(&home.path().join(".nvm/versions/node/v22.10.0/bin/npm"));
        make_executable(&home.path().join(".rbenv/shims/pod"));

        let mut host_env = BTreeMap::new();
        host_env.insert(
            "AWS_SECRET_ACCESS_KEY".to_string(),
            "aws-secret".to_string(),
        );
        host_env.insert("AWS_ACCESS_KEY_ID".to_string(), "AKIA1234".to_string());
        host_env.insert("GITHUB_TOKEN".to_string(), "ghp_secret".to_string());
        host_env.insert("OPENAI_API_KEY".to_string(), "sk-secret".to_string());
        host_env.insert("XCLOOM_TEST_SECRET".to_string(), "leaked".to_string());

        let cfg = EnvResolverConfig::hermetic(home.path().to_path_buf(), host_env);
        let res = resolve_build_env(&det, &cfg);

        assert!(
            res.missing_tools.is_empty(),
            "unexpected missing: {:?}",
            res.missing_tools
        );
        let expected_node =
            fs::canonicalize(home.path().join(".nvm/versions/node/v22.10.0/bin/node")).unwrap();
        let expected_pod = fs::canonicalize(home.path().join(".rbenv/shims/pod")).unwrap();
        assert_eq!(
            res.vars.get("NODE_BINARY").map(String::as_str),
            Some(expected_node.to_string_lossy().as_ref())
        );
        assert_eq!(
            res.vars.get("POD_BINARY").map(String::as_str),
            Some(expected_pod.to_string_lossy().as_ref())
        );
        assert_eq!(
            res.vars.get("LANG").map(String::as_str),
            Some("en_US.UTF-8")
        );
        assert_eq!(
            res.vars.get("LC_ALL").map(String::as_str),
            Some("en_US.UTF-8")
        );

        // Strict secret isolation: none of the injected host secrets may appear.
        for secret_key in [
            "AWS_SECRET_ACCESS_KEY",
            "AWS_ACCESS_KEY_ID",
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
            "XCLOOM_TEST_SECRET",
        ] {
            assert!(
                !res.vars.contains_key(secret_key),
                "secret {secret_key} leaked into resolved env!"
            );
        }

        // Resolved node bin dir must be prepended to PATH.
        let path_val = res.vars.get("PATH").unwrap();
        let node_bin_dir = expected_node.parent().unwrap();
        assert!(path_val.starts_with(node_bin_dir.to_string_lossy().as_ref()));
    }

    #[test]
    fn reports_explicit_missing_tool_with_exact_searched_paths() {
        let repo = TempDir::new().unwrap();
        write_file(
            repo.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"expo":"~52.0.0"}}"#,
        );
        let det = detect_project(repo.path()).unwrap();

        let home = TempDir::new().unwrap();
        let cfg = EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new());
        let res = resolve_build_env(&det, &cfg);

        assert!(!res.is_complete());
        assert!(!res.vars.contains_key("NODE_BINARY"));
        assert_eq!(res.missing_tools.len(), 1);
        let missing = &res.missing_tools[0];
        assert_eq!(missing.tool_name, "node");
        assert_eq!(missing.required_by, FrameworkKind::Expo);
        assert!(
            !missing.searched_paths.is_empty(),
            "searched_paths must record attempted locations"
        );
        assert!(missing
            .searched_paths
            .iter()
            .any(|p| p.ends_with(".volta/bin/node")));
    }

    #[test]
    fn resolves_flutter_root_and_pub_cache() {
        let repo = TempDir::new().unwrap();
        write_file(
            repo.path(),
            "pubspec.yaml",
            "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n",
        );
        let det = detect_project(repo.path()).unwrap();

        let home = TempDir::new().unwrap();
        let sdk = home.path().join("development/flutter");
        make_executable(&sdk.join("bin/flutter"));
        fs::create_dir_all(home.path().join(".pub-cache")).unwrap();

        let cfg = EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new());
        let res = resolve_build_env(&det, &cfg);

        assert!(res.is_complete());
        assert_eq!(
            PathBuf::from(res.vars.get("FLUTTER_ROOT").unwrap()),
            fs::canonicalize(&sdk).unwrap()
        );
        assert_eq!(
            PathBuf::from(res.vars.get("PUB_CACHE").unwrap()),
            fs::canonicalize(home.path().join(".pub-cache")).unwrap()
        );
    }

    #[test]
    fn resolves_kmp_java_home_and_skips_non_executable_files() {
        let repo = TempDir::new().unwrap();
        write_file(repo.path(), "gradlew", "#!/bin/sh\n");
        write_file(
            repo.path(),
            "shared/build.gradle.kts",
            "plugins { kotlin(\"multiplatform\") }\n",
        );
        let det = detect_project(repo.path()).unwrap();

        let home = TempDir::new().unwrap();
        let jdk_dir = home.path().join(".local/opt/jdk-21.0.1/Contents/Home");
        make_executable(&jdk_dir.join("bin/java"));

        let cfg = EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new());
        let res = resolve_build_env(&det, &cfg);

        assert!(res.is_complete());
        assert_eq!(
            PathBuf::from(res.vars.get("JAVA_HOME").unwrap()),
            fs::canonicalize(&jdk_dir).unwrap()
        );
    }

    #[test]
    fn semver_ordering_prefers_higher_numeric_version_over_lexical() {
        assert!(parse_semver_key("v22.10.0") > parse_semver_key("v22.2.0"));
        assert!(parse_semver_key("v20.18.0") > parse_semver_key("v9.9.9"));
        assert!(parse_semver_key("jdk-21.0.12") > parse_semver_key("jdk-17.0.9"));
    }

    #[cfg(unix)]
    #[test]
    fn p1_04_7_canonicalizes_tools_and_filters_ephemeral_fnm_multishells() {
        use std::os::unix::fs::symlink;

        let repo = TempDir::new().unwrap();
        write_file(
            repo.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(repo.path(), "package-lock.json", "{}");
        let det = detect_project(repo.path()).unwrap();

        let home = TempDir::new().unwrap();
        // Real fnm installation with npm symlink pointing to `npm-cli.js`.
        let fnm_install = home
            .path()
            .join(".local/share/fnm/node-versions/v22.10.0/installation");
        let real_node = fnm_install.join("bin/node");
        make_executable(&real_node);
        let npm_cli = fnm_install.join("lib/node_modules/npm/bin/npm-cli.js");
        make_executable(&npm_cli);
        symlink(
            "../lib/node_modules/npm/bin/npm-cli.js",
            fnm_install.join("bin/npm"),
        )
        .unwrap();

        // Ephemeral fnm_multishells/<pid>_<ts> symlink pointing to `fnm_install`.
        let multishell = home.path().join("fnm_multishells/99999_1700000001");
        fs::create_dir_all(multishell.parent().unwrap()).unwrap();
        symlink(&fnm_install, &multishell).unwrap();

        let mut host_env = BTreeMap::new();
        host_env.insert(
            "PATH".to_string(),
            multishell.join("bin").to_string_lossy().into_owned(),
        );
        let res = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(home.path().to_path_buf(), host_env),
        );
        assert!(res.is_complete(), "expected complete env: {res:?}");
        let node_val = res.vars.get("NODE_BINARY").unwrap();
        assert!(
            !node_val.contains("fnm_multishells"),
            "NODE_BINARY must not retain ephemeral fnm_multishells path: {node_val}"
        );
        assert_eq!(
            PathBuf::from(node_val),
            fs::canonicalize(&real_node).unwrap()
        );
        let path_val = res.vars.get("PATH").unwrap();
        assert!(
            !path_val.contains("fnm_multishells"),
            "PATH must not retain ephemeral fnm_multishells dir: {path_val}"
        );
        // npm symlink canonicalized to npm-cli.js, while stable bin dir containing `npm` stays in PATH.
        assert_eq!(
            PathBuf::from(res.vars.get("NPM_BINARY").unwrap()),
            fs::canonicalize(&npm_cli).unwrap()
        );
        assert!(res
            .path_entries
            .contains(&fs::canonicalize(fnm_install.join("bin")).unwrap()));

        // Case B: Non-symlink binary inside fnm_multishells must be skipped in favor of stable nvm node.
        let home2 = TempDir::new().unwrap();
        let eph_dir = home2.path().join("fnm_multishells/88888_1700000002/bin");
        make_executable(&eph_dir.join("node"));
        make_executable(&eph_dir.join("npm"));
        let stable_nvm = home2.path().join(".nvm/versions/node/v22.10.0/bin");
        make_executable(&stable_nvm.join("node"));
        make_executable(&stable_nvm.join("npm"));

        let mut host_env2 = BTreeMap::new();
        host_env2.insert("PATH".to_string(), eph_dir.to_string_lossy().into_owned());
        let res2 = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(home2.path().to_path_buf(), host_env2),
        );
        assert!(
            res2.is_complete(),
            "expected fallback to stable nvm: {res2:?}"
        );
        assert_eq!(
            PathBuf::from(res2.vars.get("NODE_BINARY").unwrap()),
            fs::canonicalize(stable_nvm.join("node")).unwrap()
        );
    }

    #[test]
    fn p1_04_7_honors_repo_node_version_pins_and_reports_mismatch_explicitly() {
        let home = TempDir::new().unwrap();
        let nvm20 = home.path().join(".nvm/versions/node/v20.18.0/bin");
        let nvm22 = home.path().join(".nvm/versions/node/v22.10.0/bin");
        make_executable(&nvm20.join("node"));
        make_executable(&nvm20.join("npm"));
        make_executable(&nvm22.join("node"));
        make_executable(&nvm22.join("npm"));

        // 1. `.nvmrc` pinning `20` must select v20.18.0 instead of highest nvm v22.10.0.
        let repo_nvmrc = TempDir::new().unwrap();
        write_file(
            repo_nvmrc.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(repo_nvmrc.path(), "package-lock.json", "{}");
        write_file(repo_nvmrc.path(), ".nvmrc", "20\n");
        let det1 = detect_project(repo_nvmrc.path()).unwrap();
        let res1 = resolve_build_env(
            &det1,
            &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
        );
        assert!(
            res1.is_complete(),
            "expected complete match for .nvmrc 20: {res1:?}"
        );
        assert_eq!(
            PathBuf::from(res1.vars.get("NODE_BINARY").unwrap()),
            fs::canonicalize(nvm20.join("node")).unwrap()
        );
        assert_eq!(
            res1.tool_versions.get("node").map(String::as_str),
            Some("20.18.0")
        );

        // 2. `.node-version` pinning exact `v20.18.0`.
        let repo_nv = TempDir::new().unwrap();
        write_file(
            repo_nv.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(repo_nv.path(), "package-lock.json", "{}");
        write_file(repo_nv.path(), ".node-version", "v20.18.0\n");
        let det2 = detect_project(repo_nv.path()).unwrap();
        let res2 = resolve_build_env(
            &det2,
            &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
        );
        assert!(res2.is_complete());
        assert_eq!(
            PathBuf::from(res2.vars.get("NODE_BINARY").unwrap()),
            fs::canonicalize(nvm20.join("node")).unwrap()
        );

        // 3. `package.json` `engines.node` requiring `>=18 <20` when only 20 & 22 are installed:
        //    MUST still populate best candidate NODE_BINARY + PATH + sibling npm (no false `npm missing`),
        //    while recording explicit ToolVersionMismatch and a clear warning.
        let repo_eng = TempDir::new().unwrap();
        write_file(
            repo_eng.path(),
            "package.json",
            r#"{"name":"app","engines":{"node":">=18 <20"},"dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(repo_eng.path(), "package-lock.json", "{}");
        let det3 = detect_project(repo_eng.path()).unwrap();
        let res3 = resolve_build_env(
            &det3,
            &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
        );
        assert!(!res3.is_complete());
        assert_eq!(
            PathBuf::from(res3.vars.get("NODE_BINARY").unwrap()),
            fs::canonicalize(nvm22.join("node")).unwrap(),
            "best available candidate must stay populated in NODE_BINARY on version pin mismatch"
        );
        assert!(
            res3.missing_tools.is_empty(),
            "sibling npm next to fallback candidate node must not be falsely flagged missing: {:?}",
            res3.missing_tools
        );
        assert_eq!(res3.version_mismatches.len(), 1);
        assert_eq!(res3.version_mismatches[0].tool_name, "node");
        assert_eq!(
            res3.version_mismatches[0].pin_source,
            "package.json#engines.node"
        );
        assert_eq!(res3.version_mismatches[0].required, ">=18 <20");
        assert!(
            res3.warnings
                .iter()
                .any(|w| w.contains("package.json#engines.node") && w.contains(">=18 <20")),
            "expected mismatch warning, got {:?}",
            res3.warnings
        );
    }

    #[test]
    fn p1_04_7_fix_a_nvmrc_mismatch_retains_node_binary_path_and_sibling_npm_with_warning() {
        let home = TempDir::new().unwrap();
        let nvm22_11 = home.path().join(".nvm/versions/node/v22.11.0/bin");
        make_executable(&nvm22_11.join("node"));
        make_executable(&nvm22_11.join("npm"));

        let repo = TempDir::new().unwrap();
        write_file(
            repo.path(),
            "package.json",
            r#"{"name":"rn-app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(repo.path(), "package-lock.json", "{}");
        write_file(repo.path(), ".nvmrc", "20\n");

        let det = detect_project(repo.path()).unwrap();
        let res = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
        );

        let expected_node = fs::canonicalize(nvm22_11.join("node")).unwrap();
        let expected_dir = expected_node.parent().unwrap().to_path_buf();
        assert_eq!(
            res.vars.get("NODE_BINARY").map(PathBuf::from),
            Some(expected_node),
            "NODE_BINARY must remain populated with v22.11.0 on .nvmrc mismatch"
        );
        assert!(
            res.path_entries.contains(&expected_dir),
            "PATH entries must include v22.11.0 bin dir: {:?}",
            res.path_entries
        );
        assert!(
            res.vars
                .get("PATH")
                .unwrap()
                .contains(expected_dir.to_string_lossy().as_ref()),
            "PATH must include v22.11.0 bin dir"
        );
        assert!(
            res.missing_tools.is_empty(),
            "sibling npm must be resolved (never falsely reported missing): {:?}",
            res.missing_tools
        );
        assert_eq!(
            res.vars.get("NPM_BINARY").map(PathBuf::from),
            Some(fs::canonicalize(nvm22_11.join("npm")).unwrap())
        );
        assert_eq!(res.version_mismatches.len(), 1);
        assert_eq!(res.version_mismatches[0].pin_source, ".nvmrc");
        assert_eq!(res.version_mismatches[0].required, "20");
        assert_eq!(res.version_mismatches[0].actual, "22.11.0");
        assert!(!res.is_complete());
        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains(".nvmrc") && w.contains("20") && w.contains("22.11.0")),
            "warnings must mention the .nvmrc mismatch: {:?}",
            res.warnings
        );
    }

    #[test]
    fn p1_04_7_resolves_cross_location_js_pm_and_reports_missing_pm_in_missing_tools() {
        let repo = TempDir::new().unwrap();
        write_file(
            repo.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(repo.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        let det = detect_project(repo.path()).unwrap();

        let home = TempDir::new().unwrap();
        let nvm_bin = home.path().join(".nvm/versions/node/v22.10.0/bin");
        make_executable(&nvm_bin.join("node"));

        // 1. Node exists in nvm, pnpm is NOT installed anywhere -> pnpm MUST be in missing_tools.
        let res_missing = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(home.path().to_path_buf(), BTreeMap::new()),
        );
        assert!(!res_missing.is_complete());
        assert!(res_missing.vars.contains_key("NODE_BINARY"));
        assert!(
            res_missing
                .missing_tools
                .iter()
                .any(|m| m.tool_name == "pnpm"),
            "expected pnpm in missing_tools, got {:?}",
            res_missing.missing_tools
        );

        // 2. Node in nvm + pnpm in separate Homebrew-like bin dir on host PATH -> BOTH resolved!
        let brew_bin = home.path().join("homebrew/bin");
        make_executable(&brew_bin.join("pnpm"));
        let mut host_env = BTreeMap::new();
        host_env.insert("PATH".to_string(), brew_bin.to_string_lossy().into_owned());
        let res_split = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(home.path().to_path_buf(), host_env),
        );
        assert!(
            res_split.is_complete(),
            "nvm node + brew pnpm must resolve cleanly: {:?}",
            res_split.missing_tools
        );
        assert_eq!(
            PathBuf::from(res_split.vars.get("NODE_BINARY").unwrap()),
            fs::canonicalize(nvm_bin.join("node")).unwrap()
        );
        assert_eq!(
            PathBuf::from(res_split.vars.get("PNPM_BINARY").unwrap()),
            fs::canonicalize(brew_bin.join("pnpm")).unwrap()
        );
        assert!(res_split
            .path_entries
            .contains(&fs::canonicalize(&nvm_bin).unwrap()));
        assert!(res_split
            .path_entries
            .contains(&fs::canonicalize(&brew_bin).unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn p1_04_5_derive_env_tag_is_cross_shell_deterministic_and_sensitive_to_version_and_arch() {
        use std::os::unix::fs::symlink;

        let repo = TempDir::new().unwrap();
        write_file(
            repo.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(repo.path(), "package-lock.json", "{}");
        let det = detect_project(repo.path()).unwrap();

        let shared_root = TempDir::new().unwrap();
        let node_22_3 = shared_root
            .path()
            .join("fnm/node-versions/v22.3.0/installation");
        make_executable(&node_22_3.join("bin/node"));
        make_executable(&node_22_3.join("bin/npm"));

        let node_22_11 = shared_root
            .path()
            .join("fnm/node-versions/v22.11.0/installation");
        make_executable(&node_22_11.join("bin/node"));
        make_executable(&node_22_11.join("bin/npm"));

        // Two shells with different HOME, TMPDIR, and ephemeral fnm_multishells paths
        // pointing to the SAME underlying v22.3.0 installation.
        let shell_a_home = TempDir::new().unwrap();
        let shell_a_eph = shell_a_home.path().join("fnm_multishells/1111_1700000001");
        fs::create_dir_all(shell_a_eph.parent().unwrap()).unwrap();
        symlink(&node_22_3, &shell_a_eph).unwrap();
        let env_a = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(
                shell_a_home.path().to_path_buf(),
                BTreeMap::from([
                    (
                        "PATH".to_string(),
                        shell_a_eph.join("bin").to_string_lossy().into_owned(),
                    ),
                    ("TMPDIR".to_string(), "/tmp/shell-a".to_string()),
                ]),
            ),
        );

        let shell_b_home = TempDir::new().unwrap();
        let shell_b_eph = shell_b_home.path().join("fnm_multishells/2222_1700009999");
        fs::create_dir_all(shell_b_eph.parent().unwrap()).unwrap();
        symlink(&node_22_3, &shell_b_eph).unwrap();
        let env_b = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(
                shell_b_home.path().to_path_buf(),
                BTreeMap::from([
                    (
                        "PATH".to_string(),
                        shell_b_eph.join("bin").to_string_lossy().into_owned(),
                    ),
                    ("TMPDIR".to_string(), "/tmp/shell-b".to_string()),
                ]),
            ),
        );

        let tag_a = derive_env_tag_from_resolved_env(&env_a);
        let tag_b = derive_env_tag_from_resolved_env(&env_b);
        assert_eq!(
            tag_a, tag_b,
            "identical underlying toolchains across shells must yield identical env_tag"
        );
        assert!(tag_a.contains(std::env::consts::ARCH));

        let digest_suffix = |tag: &str| -> String { tag.rsplit('-').next().unwrap().to_string() };

        // Different Node version (v22.11.0 vs v22.3.0) MUST yield a different env_tag.
        let env_22_11 = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(
                shell_a_home.path().to_path_buf(),
                BTreeMap::from([(
                    "PATH".to_string(),
                    node_22_11.join("bin").to_string_lossy().into_owned(),
                )]),
            ),
        );
        let tag_22_11 = derive_env_tag_from_resolved_env(&env_22_11);
        assert_ne!(
            tag_a, tag_22_11,
            "different Node versions must produce distinct env_tag"
        );

        // Same exact binary path, different version (via `include/node/node_version.h`) MUST change
        // the hashed digest suffix (fails if version hashing is removed!).
        let same_path_prefix = shared_root.path().join("fixed-node");
        make_executable(&same_path_prefix.join("bin/node"));
        make_executable(&same_path_prefix.join("bin/npm"));
        write_file(
            &same_path_prefix,
            "include/node/node_version.h",
            "#define NODE_MAJOR_VERSION 22\n#define NODE_MINOR_VERSION 3\n#define NODE_PATCH_VERSION 0\n",
        );
        let env_same_v1 = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(
                shell_a_home.path().to_path_buf(),
                BTreeMap::from([(
                    "PATH".to_string(),
                    same_path_prefix.join("bin").to_string_lossy().into_owned(),
                )]),
            ),
        );
        write_file(
            &same_path_prefix,
            "include/node/node_version.h",
            "#define NODE_MAJOR_VERSION 22\n#define NODE_MINOR_VERSION 11\n#define NODE_PATCH_VERSION 0\n",
        );
        let env_same_v2 = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(
                shell_a_home.path().to_path_buf(),
                BTreeMap::from([(
                    "PATH".to_string(),
                    same_path_prefix.join("bin").to_string_lossy().into_owned(),
                )]),
            ),
        );
        assert_eq!(
            env_same_v1.vars.get("NODE_BINARY"),
            env_same_v2.vars.get("NODE_BINARY")
        );
        assert_eq!(
            env_same_v1.tool_versions.get("node").map(String::as_str),
            Some("22.3.0")
        );
        assert_eq!(
            env_same_v2.tool_versions.get("node").map(String::as_str),
            Some("22.11.0")
        );
        let tag_same_v1 = derive_env_tag_from_resolved_env(&env_same_v1);
        let tag_same_v2 = derive_env_tag_from_resolved_env(&env_same_v2);
        assert_ne!(
            digest_suffix(&tag_same_v1),
            digest_suffix(&tag_same_v2),
            "same tool path with different version must change hashed digest suffix"
        );

        // Different CPU arch (arm64 vs x86_64 Rosetta) MUST change BOTH the tag AND the hashed
        // digest suffix (fails if arch hashing into SHA-256 is removed!).
        let tag_arm = derive_env_tag_from_resolved_env_for_arch(&env_a, "aarch64");
        let tag_x64 = derive_env_tag_from_resolved_env_for_arch(&env_a, "x86_64");
        assert_ne!(
            tag_arm, tag_x64,
            "different CPU architectures must produce distinct env_tag"
        );
        assert_ne!(
            digest_suffix(&tag_arm),
            digest_suffix(&tag_x64),
            "different CPU architectures must change hashed digest suffix, not just prefix"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolves_local_bin_and_asdf_and_mise_shims_node_under_empty_path() {
        use std::os::unix::fs::symlink;

        let repo = TempDir::new().unwrap();
        write_file(
            repo.path(),
            "package.json",
            r#"{"name":"rn-local-node","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(repo.path(), "package-lock.json", "{}");
        let det = detect_project(repo.path()).unwrap();

        // 1. `~/.local/bin/node` symlinked into a per-user runtime manager install (exact Bug #4 scenario).
        let home_local = TempDir::new().unwrap();
        let runtime_bin = home_local
            .path()
            .join(".local/share/runtime-manager/runtimes/node-v26.10.0-darwin-arm64/bin");
        make_executable(&runtime_bin.join("node"));
        make_executable(&runtime_bin.join("npm"));
        fs::create_dir_all(home_local.path().join(".local/bin")).unwrap();
        symlink(
            runtime_bin.join("node"),
            home_local.path().join(".local/bin/node"),
        )
        .unwrap();

        let res_local = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(home_local.path().to_path_buf(), BTreeMap::new()),
        );
        assert!(
            res_local.is_complete(),
            "expected ~/.local/bin/node to resolve under empty PATH: {res_local:?}"
        );
        assert_eq!(
            PathBuf::from(res_local.vars.get("NODE_BINARY").unwrap()),
            fs::canonicalize(runtime_bin.join("node")).unwrap()
        );
        assert_eq!(
            PathBuf::from(res_local.vars.get("NPM_BINARY").unwrap()),
            fs::canonicalize(runtime_bin.join("npm")).unwrap()
        );
        assert_eq!(
            res_local.tool_versions.get("node").map(String::as_str),
            Some("26.10.0")
        );

        // 2. `~/.asdf/shims/node` under empty PATH.
        let home_asdf = TempDir::new().unwrap();
        let asdf_shims = home_asdf.path().join(".asdf/shims");
        make_executable(&asdf_shims.join("node"));
        make_executable(&asdf_shims.join("npm"));

        let res_asdf = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(home_asdf.path().to_path_buf(), BTreeMap::new()),
        );
        assert!(
            res_asdf.is_complete(),
            "expected ~/.asdf/shims/node to resolve under empty PATH: {res_asdf:?}"
        );
        assert_eq!(
            PathBuf::from(res_asdf.vars.get("NODE_BINARY").unwrap()),
            fs::canonicalize(asdf_shims.join("node")).unwrap()
        );

        // 3. `~/.local/share/mise/shims/node` under empty PATH.
        let home_mise = TempDir::new().unwrap();
        let mise_shims = home_mise.path().join(".local/share/mise/shims");
        make_executable(&mise_shims.join("node"));
        make_executable(&mise_shims.join("npm"));

        let res_mise = resolve_build_env(
            &det,
            &EnvResolverConfig::hermetic(home_mise.path().to_path_buf(), BTreeMap::new()),
        );
        assert!(
            res_mise.is_complete(),
            "expected ~/.local/share/mise/shims/node to resolve under empty PATH: {res_mise:?}"
        );
        assert_eq!(
            PathBuf::from(res_mise.vars.get("NODE_BINARY").unwrap()),
            fs::canonicalize(mise_shims.join("node")).unwrap()
        );
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_secret_env_keys_never_leak_into_resolved_env(
            suffix in "[A-Z0-9_]{1,16}",
            val in "[a-zA-Z0-9_-]{4,24}",
        ) {
            static FIXTURE: std::sync::OnceLock<(TempDir, ProjectDetection, TempDir)> =
                std::sync::OnceLock::new();
            let (_repo, det, home) = FIXTURE.get_or_init(|| {
                let repo = TempDir::new().unwrap();
                write_file(
                    repo.path(),
                    "package.json",
                    r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
                );
                let det = detect_project(repo.path()).unwrap();
                let home = TempDir::new().unwrap();
                make_executable(&home.path().join(".volta/bin/node"));
                (repo, det, home)
            });

            let secret_keys = [
                format!("AWS_{suffix}"),
                format!("GITHUB_{suffix}"),
                format!("OPENAI_{suffix}"),
                format!("CUSTOM_SECRET_{suffix}"),
            ];
            let mut host_env = BTreeMap::new();
            for k in &secret_keys {
                host_env.insert(k.clone(), val.clone());
            }
            let res = resolve_build_env(
                det,
                &EnvResolverConfig::hermetic(home.path().to_path_buf(), host_env),
            );
            for k in &secret_keys {
                proptest::prop_assert!(!res.vars.contains_key(k));
            }
        }
    }
}
