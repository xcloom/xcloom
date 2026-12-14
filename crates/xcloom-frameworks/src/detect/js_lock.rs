//! JavaScript manifest parsing, monorepo workspace discovery, and lockfile parity checks.

use super::confinement::{probe_confined_file, read_text_bounded};
use super::model::{DetectError, JsPackageManager};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub(super) struct PackageJsonInfo {
    deps: BTreeSet<String>,
    package_manager_hint: Option<JsPackageManager>,
}

impl PackageJsonInfo {
    pub(super) fn has_dep(&self, name: &str) -> bool {
        self.deps.contains(name)
    }
}

pub(super) fn parse_package_json(path: &Path) -> Result<PackageJsonInfo, DetectError> {
    let raw = read_text_bounded(path, 2 * 1024 * 1024)?;
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|err| DetectError::MalformedManifest {
            path: path.to_path_buf(),
            detail: err.to_string(),
        })?;
    let mut deps = BTreeSet::new();
    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(obj) = value.get(section).and_then(|v| v.as_object()) {
            for key in obj.keys() {
                deps.insert(key.clone());
            }
        }
    }
    let package_manager_hint = value
        .get("packageManager")
        .and_then(|v| v.as_str())
        .and_then(|pm| {
            let prefix = pm.split('@').next().unwrap_or(pm);
            match prefix {
                "pnpm" => Some(JsPackageManager::Pnpm),
                "yarn" => Some(JsPackageManager::Yarn),
                "bun" => Some(JsPackageManager::Bun),
                "npm" => Some(JsPackageManager::Npm),
                _ => None,
            }
        });
    Ok(PackageJsonInfo {
        deps,
        package_manager_hint,
    })
}

fn detect_js_lockfile(
    canonical_root: &Path,
    pkg_info: Option<&PackageJsonInfo>,
) -> Result<(Option<PathBuf>, Option<JsPackageManager>), DetectError> {
    // Probe all supported lockfiles (including `bun.lockb`) so any symlink escape is caught immediately.
    let candidates = [
        (JsPackageManager::Pnpm, "pnpm-lock.yaml"),
        (JsPackageManager::Yarn, "yarn.lock"),
        (JsPackageManager::Bun, "bun.lock"),
        (JsPackageManager::Bun, "bun.lockb"),
        (JsPackageManager::Npm, "package-lock.json"),
    ];
    let mut present: Vec<(JsPackageManager, PathBuf)> = Vec::new();
    for (pm, filename) in candidates {
        if let Some(found) = probe_confined_file(canonical_root, Path::new(filename))? {
            present.push((pm, found));
        }
    }
    if let Some(hint) = pkg_info.and_then(|i| i.package_manager_hint)
        && let Some((pm, path)) = present.iter().find(|(pm, _)| *pm == hint)
    {
        return Ok((Some(path.clone()), Some(*pm)));
    }
    if let Some((pm, path)) = present.into_iter().next() {
        return Ok((Some(path), Some(pm)));
    }
    Ok((None, pkg_info.and_then(|i| i.package_manager_hint)))
}

pub(super) struct JsWorkspaceLockfile {
    pub(super) lockfile: Option<PathBuf>,
    pub(super) package_manager: Option<JsPackageManager>,
    pub(super) workspace_root: Option<PathBuf>,
}

pub(super) fn detect_js_lockfile_with_workspace(
    canonical_root: &Path,
    pkg_info: Option<&PackageJsonInfo>,
    has_package_json: bool,
) -> Result<JsWorkspaceLockfile, DetectError> {
    let (local_lock, local_pm) = detect_js_lockfile(canonical_root, pkg_info)?;
    if local_lock.is_some() {
        let ws = if has_js_workspace_marker(canonical_root) {
            Some(canonical_root.to_path_buf())
        } else {
            find_js_workspace_root(canonical_root)
        };
        return Ok(JsWorkspaceLockfile {
            lockfile: local_lock,
            package_manager: local_pm,
            workspace_root: ws,
        });
    }
    if !has_package_json {
        return Ok(JsWorkspaceLockfile {
            lockfile: None,
            package_manager: local_pm,
            workspace_root: None,
        });
    }

    // If `canonical_root` itself is a `.git` repository root, NEVER walk into parent
    // directories outside the repository (prevents escaping into an unrelated outer
    // directory's `package-lock.json` and planning installs outside the repo).
    if is_git_root(canonical_root) {
        let ws = if has_js_workspace_marker(canonical_root) {
            Some(canonical_root.to_path_buf())
        } else {
            None
        };
        return Ok(JsWorkspaceLockfile {
            lockfile: None,
            package_manager: local_pm,
            workspace_root: ws,
        });
    }

    // Walk upward from `canonical_root.parent()` up to the workspace / git repository root
    // to locate a monorepo-level JS lockfile. Never cross `/` or `$HOME`.
    let home_canon = current_home_dir().and_then(|h| fs::canonicalize(&h).ok().or(Some(h)));
    let mut cursor = canonical_root.parent().map(Path::to_path_buf);
    for _ in 0..8 {
        let Some(dir) = cursor else {
            break;
        };
        if dir.parent().is_none() || dir == Path::new("/") {
            break;
        }
        if let Some(ref home) = home_canon
            && home.starts_with(&dir)
        {
            break;
        }
        let Ok(canon_dir) = fs::canonicalize(&dir) else {
            break;
        };
        let is_git = is_git_root(&canon_dir);
        let is_ws = has_js_workspace_marker(&canon_dir);
        let parent_pkg = probe_confined_file(&canon_dir, Path::new("package.json"))
            .ok()
            .flatten()
            .and_then(|p| parse_package_json(&p).ok());
        let effective_hint = pkg_info
            .and_then(|i| i.package_manager_hint)
            .or_else(|| parent_pkg.as_ref().and_then(|i| i.package_manager_hint));
        let hint_info = effective_hint.map(|h| PackageJsonInfo {
            deps: BTreeSet::new(),
            package_manager_hint: Some(h),
        });
        // Only adopt a parent lockfile when the ancestor is an explicit JS workspace root
        // (e.g. `pnpm-workspace.yaml` or `package.json` `"workspaces"`) OR an enclosing `.git`
        // root. Non-git unpacked tarballs/archives must never escape into an unrelated parent's
        // `package-lock.json`.
        if (is_ws || is_git)
            && let Ok((Some(parent_lock), parent_pm)) =
                detect_js_lockfile(&canon_dir, hint_info.as_ref())
        {
            return Ok(JsWorkspaceLockfile {
                lockfile: Some(parent_lock),
                package_manager: parent_pm,
                workspace_root: Some(canon_dir),
            });
        }
        if is_git {
            // Stop at the git repository boundary.
            break;
        }
        cursor = dir.parent().map(Path::to_path_buf);
    }

    let ws = find_js_workspace_root(canonical_root);
    Ok(JsWorkspaceLockfile {
        lockfile: None,
        package_manager: local_pm,
        workspace_root: ws,
    })
}

/// Walks upward from `start_dir` (bounded by `.git`, `$HOME`, `/`, and depth 8) to find
/// the enclosing JS monorepo / workspace root (if any).
pub(crate) fn find_js_workspace_root(start_dir: &Path) -> Option<PathBuf> {
    let home_canon = current_home_dir().and_then(|h| fs::canonicalize(&h).ok().or(Some(h)));
    let mut cursor = fs::canonicalize(start_dir).ok();
    for _ in 0..8 {
        let dir = cursor?;
        if dir.parent().is_none() || dir == Path::new("/") {
            return None;
        }
        if let Some(ref home) = home_canon
            && home.starts_with(&dir)
        {
            return None;
        }
        if has_js_workspace_marker(&dir) {
            return Some(dir);
        }
        if is_git_root(&dir) {
            return None;
        }
        cursor = dir.parent().map(Path::to_path_buf);
    }
    None
}

/// Returns true when `dir` carries an explicit JS monorepo/workspace root marker.
pub(crate) fn has_js_workspace_marker(dir: &Path) -> bool {
    for marker in ["pnpm-workspace.yaml", "lerna.json", "nx.json", "turbo.json"] {
        if fs::symlink_metadata(dir.join(marker))
            .map(|m| !m.file_type().is_symlink() && m.is_file())
            .unwrap_or(false)
        {
            return true;
        }
    }
    let pkg = dir.join("package.json");
    if fs::symlink_metadata(&pkg)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
        && let Ok(raw) = read_text_bounded(&pkg, 2 * 1024 * 1024)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && val
            .get("workspaces")
            .is_some_and(|w| w.is_array() || w.is_object())
    {
        return true;
    }
    false
}

fn is_git_root(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(".git"))
        .map(|m| !m.file_type().is_symlink() && (m.is_dir() || m.is_file()))
        .unwrap_or(false)
}

fn current_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
}

/// Verifies whether `node_modules_dir` matches `lockfile_path` for `pm` using
/// package-manager hidden lock/state files (`.package-lock.json`, `.pnpm/lock.yaml`,
/// `.modules.yaml`, `.yarn-state.yml`, `.yarn-integrity`, `.bun-tag`).
///
/// Returns `Ok(())` when `node_modules_dir` is consistent with `lockfile_path`,
/// or `Err(reason)` describing why reinstall is required.
pub(crate) fn check_node_modules_matches_lockfile(
    pm: JsPackageManager,
    lockfile_path: &Path,
    node_modules_dir: &Path,
) -> Result<(), String> {
    let lockfile_bytes = fs::read(lockfile_path)
        .map_err(|err| format!("failed to read lockfile {}: {err}", lockfile_path.display()))?;
    let lock_mtime = fs::metadata(lockfile_path)
        .ok()
        .and_then(|m| m.modified().ok());

    match pm {
        JsPackageManager::Npm => {
            verify_npm_hidden_lockfile_bytes(&lockfile_bytes, node_modules_dir)
        }
        JsPackageManager::Pnpm => {
            let pnpm_lock = node_modules_dir.join(".pnpm/lock.yaml");
            if pnpm_lock.symlink_metadata().is_ok() {
                if !is_regular_file_nosym(&pnpm_lock) {
                    return Err("node_modules/.pnpm/lock.yaml is not a regular file".to_string());
                }
                let bytes = fs::read(&pnpm_lock)
                    .map_err(|e| format!("failed to read .pnpm/lock.yaml: {e}"))?;
                if bytes != lockfile_bytes {
                    return Err(
                        "node_modules/.pnpm/lock.yaml does not match pnpm-lock.yaml".to_string()
                    );
                }
                return Ok(());
            }
            let modules_yaml = node_modules_dir.join(".modules.yaml");
            if !is_non_empty_regular_file_nosym(&modules_yaml) {
                return Err(
                    "node_modules lacks both .pnpm/lock.yaml and non-empty .modules.yaml"
                        .to_string(),
                );
            }
            if is_file_newer_than(lock_mtime, &modules_yaml) {
                return Err("pnpm-lock.yaml is newer than node_modules/.modules.yaml".to_string());
            }
            // Check whether package specs declared in pnpm-lock.yaml are missing from .modules.yaml.
            let lock_str = String::from_utf8_lossy(&lockfile_bytes);
            let modules_str = fs::read_to_string(&modules_yaml)
                .map_err(|e| format!("failed to read .modules.yaml: {e}"))?;
            if let Some(missing_spec) =
                first_missing_pnpm_package_in_modules_yaml(&lock_str, &modules_str)
            {
                return Err(format!(
                    "package `{missing_spec}` from pnpm-lock.yaml is not reflected in node_modules/.modules.yaml"
                ));
            }
            Ok(())
        }
        JsPackageManager::Yarn => {
            let yarn_state = node_modules_dir.join(".yarn-state.yml");
            let yarn_integrity = node_modules_dir.join(".yarn-integrity");
            let lock_str = String::from_utf8_lossy(&lockfile_bytes);

            if is_non_empty_regular_file_nosym(&yarn_state) {
                if is_file_newer_than(lock_mtime, &yarn_state) {
                    return Err("yarn.lock is newer than node_modules/.yarn-state.yml".to_string());
                }
                let state_str = fs::read_to_string(&yarn_state)
                    .map_err(|e| format!("failed to read .yarn-state.yml: {e}"))?;
                if let Some(missing_res) =
                    first_missing_yarn_resolution_in_state(&lock_str, &state_str)
                {
                    return Err(format!(
                        "resolution `{missing_res}` from yarn.lock is missing in node_modules/.yarn-state.yml"
                    ));
                }
                return Ok(());
            }

            if is_non_empty_regular_file_nosym(&yarn_integrity) {
                if is_file_newer_than(lock_mtime, &yarn_integrity) {
                    return Err("yarn.lock is newer than node_modules/.yarn-integrity".to_string());
                }
                let raw = fs::read_to_string(&yarn_integrity)
                    .map_err(|e| format!("failed to read .yarn-integrity: {e}"))?;
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                    && let Some(entries) = val.get("lockfileEntries").and_then(|v| v.as_object())
                {
                    for (spec, ver_val) in entries {
                        if let Some(ver) = ver_val.as_str()
                            && (!lock_str.contains(spec.as_str()) || !lock_str.contains(ver))
                        {
                            return Err(format!(
                                "yarn.lock no longer matches .yarn-integrity entry `{spec}` -> `{ver}`"
                            ));
                        }
                    }
                }
                return Ok(());
            }

            Err(
                "node_modules lacks Yarn state file (.yarn-state.yml or .yarn-integrity)"
                    .to_string(),
            )
        }
        JsPackageManager::Bun => {
            let bun_tag = node_modules_dir.join(".bun-tag");
            let bun_cache = node_modules_dir.join(".cache");
            let bun_bin = node_modules_dir.join(".bin");
            if is_non_empty_regular_file_nosym(&bun_tag) {
                if is_file_newer_than(lock_mtime, &bun_tag) {
                    return Err("bun lockfile is newer than node_modules/.bun-tag".to_string());
                }
                return Ok(());
            }
            for marker_dir in [&bun_cache, &bun_bin] {
                if fs::symlink_metadata(marker_dir)
                    .map(|m| !m.file_type().is_symlink() && m.is_dir())
                    .unwrap_or(false)
                    && fs::read_dir(marker_dir)
                        .ok()
                        .and_then(|mut it| it.next())
                        .is_some()
                {
                    if is_file_newer_than(lock_mtime, marker_dir) {
                        return Err(format!(
                            "bun lockfile is newer than {}",
                            marker_dir.display()
                        ));
                    }
                    return Ok(());
                }
            }
            Err("node_modules lacks Bun state markers (.bun-tag, non-empty .cache, or non-empty .bin)".to_string())
        }
    }
}

/// Shared npm hidden lockfile verifier used by both `detect`/`prepare` and `dep_snapshot`.
pub(crate) fn verify_npm_hidden_lockfile_bytes(
    lockfile_bytes: &[u8],
    node_modules_dir: &Path,
) -> Result<(), String> {
    let hidden_lock = node_modules_dir.join(".package-lock.json");
    if !is_regular_file_nosym(&hidden_lock) {
        return Err("node_modules/.package-lock.json is missing or not a regular file".to_string());
    }
    let hidden_bytes = fs::read(&hidden_lock)
        .map_err(|e| format!("failed to read node_modules/.package-lock.json: {e}"))?;
    let expected_json: serde_json::Value = serde_json::from_slice(lockfile_bytes)
        .map_err(|e| format!("lockfile is not valid JSON: {e}"))?;
    let hidden_json: serde_json::Value = serde_json::from_slice(&hidden_bytes)
        .map_err(|e| format!("node_modules/.package-lock.json is not valid JSON: {e}"))?;
    if !expected_json.is_object() || !hidden_json.is_object() {
        return Err("package-lock.json and .package-lock.json must be JSON objects".to_string());
    }
    if let Some(expected_ver) = expected_json.get("lockfileVersion")
        && hidden_json.get("lockfileVersion") != Some(expected_ver)
    {
        return Err(format!(
            "node_modules/.package-lock.json lockfileVersion {:?} does not match lockfile {expected_ver}",
            hidden_json.get("lockfileVersion")
        ));
    }
    if let Some(expected_pkgs) = expected_json.get("packages").and_then(|v| v.as_object()) {
        let Some(hidden_pkgs) = hidden_json.get("packages").and_then(|v| v.as_object()) else {
            return Err("node_modules/.package-lock.json is missing `packages` map".to_string());
        };
        for (pkg_path, expected_entry) in expected_pkgs {
            if !pkg_path.starts_with("node_modules/") {
                continue;
            }
            let Some(hidden_entry) = hidden_pkgs.get(pkg_path) else {
                return Err(format!(
                    "package `{pkg_path}` from package-lock.json missing in node_modules/.package-lock.json"
                ));
            };
            if expected_entry.get("version") != hidden_entry.get("version")
                || expected_entry.get("integrity") != hidden_entry.get("integrity")
            {
                return Err(format!(
                    "package `{pkg_path}` version/integrity mismatch between package-lock.json and node_modules/.package-lock.json"
                ));
            }
        }
        for pkg_path in hidden_pkgs.keys() {
            if pkg_path.starts_with("node_modules/") && !expected_pkgs.contains_key(pkg_path) {
                return Err(format!(
                    "unexpected package `{pkg_path}` in node_modules/.package-lock.json not present in package-lock.json"
                ));
            }
        }
    } else if let Some(expected_deps) = expected_json
        .get("dependencies")
        .and_then(|v| v.as_object())
    {
        let Some(hidden_deps) = hidden_json.get("dependencies").and_then(|v| v.as_object()) else {
            return Err(
                "node_modules/.package-lock.json is missing `dependencies` map".to_string(),
            );
        };
        for (pkg_name, expected_entry) in expected_deps {
            let Some(hidden_entry) = hidden_deps.get(pkg_name) else {
                return Err(format!(
                    "dependency `{pkg_name}` from package-lock.json missing in node_modules/.package-lock.json"
                ));
            };
            if expected_entry.get("version") != hidden_entry.get("version")
                || expected_entry.get("integrity") != hidden_entry.get("integrity")
            {
                return Err(format!(
                    "dependency `{pkg_name}` version/integrity mismatch between package-lock.json and node_modules/.package-lock.json"
                ));
            }
        }
    }
    Ok(())
}

fn is_regular_file_nosym(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn is_non_empty_regular_file_nosym(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

fn is_file_newer_than(lock_mtime: Option<std::time::SystemTime>, marker_path: &Path) -> bool {
    let Some(lm) = lock_mtime else {
        return false;
    };
    let Ok(mm) = fs::metadata(marker_path).and_then(|m| m.modified()) else {
        return false;
    };
    lm > mm
}

fn first_missing_pnpm_package_in_modules_yaml(
    lock_content: &str,
    modules_yaml: &str,
) -> Option<String> {
    let mut in_packages = false;
    for line in lock_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            in_packages = trimmed == "packages:";
            continue;
        }
        if in_packages && indent == 2 && trimmed.ends_with(':') {
            let key = trimmed
                .trim_end_matches(':')
                .trim_matches('\'')
                .trim_matches('"')
                .trim_start_matches('/');
            // e.g. `react-native@0.76.0` or `@scope/pkg@1.2.3`
            if key.contains('@') && !modules_yaml.contains(key) {
                return Some(key.to_string());
            }
        }
    }
    None
}

fn first_missing_yarn_resolution_in_state(yarn_lock: &str, yarn_state: &str) -> Option<String> {
    for line in yarn_lock.lines() {
        let trimmed = line.trim();
        // Yarn Berry: `resolution: "foo@npm:1.2.3"`
        if let Some(rest) = trimmed.strip_prefix("resolution:") {
            let res = rest.trim().trim_matches('"').trim_matches('\'');
            if !res.is_empty() && !yarn_state.contains(res) {
                return Some(res.to_string());
            }
        }
    }
    None
}
