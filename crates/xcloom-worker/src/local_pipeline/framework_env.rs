//! Framework (Flutter, React Native, ...) environment configuration, warnings, and
//! prerequisite checks for local builds.

use crate::*;
use anyhow::{bail, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::{home_dir, XCLoomRepoConfig};

pub(crate) const FRAMEWORK_TOOL_OVERRIDE_KEYS: [&str; 5] = [
    "NODE_BINARY",
    "FLUTTER_ROOT",
    "JAVA_HOME",
    "POD_BINARY",
    "PUB_CACHE",
];

pub(crate) const FRAMEWORK_LOCALE_KEYS: [&str; 2] = ["LANG", "LC_ALL"];

pub(crate) fn collect_user_explicit_env_keys(
    policy: &worktree_cache::CachePolicy,
    vcfg: Option<&XCLoomRepoConfig>,
) -> HashSet<String> {
    let mut keys: HashSet<String> = policy.env_pass.iter().cloned().collect();
    if let Some(cfg) = vcfg {
        keys.extend(cfg.build_env.keys().cloned());
    }
    keys
}

/// Builds a session-independent `EnvResolverConfig` that ignores raw host `PATH` and host
/// secrets, forwarding only baseline non-secret context (`HOME`, `TMPDIR`) plus explicit
/// framework tool overrides already present in `build_env` (from `.xcloom.json` `build_env`
/// or `XCLOOM_BUILD_ENV_PASS`).
pub(crate) fn session_independent_framework_env_config(
    build_env: &HashMap<String, String>,
) -> xcloom_frameworks::EnvResolverConfig {
    let mut host_env = BTreeMap::new();
    for key in ["HOME", "TMPDIR"]
        .into_iter()
        .chain(FRAMEWORK_TOOL_OVERRIDE_KEYS)
    {
        if let Some(val) = build_env.get(key).filter(|v| !v.is_empty()) {
            host_env.insert(key.to_string(), val.clone());
        }
    }
    let home = host_env
        .get("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(home_dir);
    host_env
        .entry("HOME".to_string())
        .or_insert_with(|| home.to_string_lossy().into_owned());
    xcloom_frameworks::EnvResolverConfig {
        home_dir: Some(home),
        host_env,
        ..xcloom_frameworks::EnvResolverConfig::default()
    }
}

/// Resolves minimal deterministic framework environment variables for trusted local builds
/// of non-native projects (`ReactNative`, `Expo`, `Flutter`, `Kmp`, `CocoaPodsOnly`).
///
/// Never runs for `NativeXcode` or `NativeSwiftPm`, ignores raw host `PATH` and secrets,
/// and preserves explicit overrides supplied via `.xcloom.json` `build_env` or
/// `XCLOOM_BUILD_ENV_PASS`.
pub fn apply_framework_env(
    repo_root: &Path,
    build_env: &mut HashMap<String, String>,
    user_explicit_keys: &HashSet<String>,
) -> Option<xcloom_frameworks::EnvResolution> {
    match apply_framework_env_for_container(repo_root, build_env, user_explicit_keys, None) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("xcloom (local): warning: {err:#}");
            None
        }
    }
}

pub(crate) fn apply_framework_env_for_container(
    repo_root: &Path,
    build_env: &mut HashMap<String, String>,
    user_explicit_keys: &HashSet<String>,
    explicit_container: Option<&Path>,
) -> Result<Option<xcloom_frameworks::EnvResolution>> {
    let cfg = session_independent_framework_env_config(build_env);
    apply_framework_env_with_config_for_container(
        repo_root,
        build_env,
        user_explicit_keys,
        &cfg,
        explicit_container,
    )
}

pub fn apply_framework_env_with_config(
    repo_root: &Path,
    build_env: &mut HashMap<String, String>,
    user_explicit_keys: &HashSet<String>,
    resolver_cfg: &xcloom_frameworks::EnvResolverConfig,
) -> Option<xcloom_frameworks::EnvResolution> {
    match apply_framework_env_with_config_for_container(
        repo_root,
        build_env,
        user_explicit_keys,
        resolver_cfg,
        None,
    ) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("xcloom (local): warning: {err:#}");
            None
        }
    }
}

fn apply_framework_env_with_config_for_container(
    repo_root: &Path,
    build_env: &mut HashMap<String, String>,
    user_explicit_keys: &HashSet<String>,
    resolver_cfg: &xcloom_frameworks::EnvResolverConfig,
    explicit_container: Option<&Path>,
) -> Result<Option<xcloom_frameworks::EnvResolution>> {
    let detection =
        match xcloom_frameworks::detect_project_for_container(repo_root, explicit_container) {
            Ok(d) => d,
            Err(err @ xcloom_frameworks::DetectError::SymlinkEscape { .. }) => {
                return Err(err.into());
            }
            Err(_) => return Ok(None),
        };
    if matches!(
        detection.framework,
        xcloom_frameworks::FrameworkKind::NativeXcode
            | xcloom_frameworks::FrameworkKind::NativeSwiftPm
    ) {
        return Ok(None);
    }
    let resolution = xcloom_frameworks::resolve_build_env(&detection, resolver_cfg);
    let is_explicit = |key: &str| {
        user_explicit_keys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(key))
    };

    for key in FRAMEWORK_TOOL_OVERRIDE_KEYS {
        if is_explicit(key) && build_env.get(key).is_some_and(|v| !v.is_empty()) {
            continue;
        }
        if let Some(val) = resolution.vars.get(key) {
            build_env.insert(key.to_string(), val.clone());
        }
    }
    for key in FRAMEWORK_LOCALE_KEYS {
        if is_explicit(key) && build_env.get(key).is_some_and(|v| !v.is_empty()) {
            continue;
        }
        if let Some(val) = resolution.vars.get(key) {
            build_env.insert(key.to_string(), val.clone());
        }
    }
    if !is_explicit("PATH") && !resolution.path_entries.is_empty() {
        let mut merged_dirs: Vec<PathBuf> = Vec::new();
        for dir in &resolution.path_entries {
            if !merged_dirs.iter().any(|existing| existing == dir) {
                merged_dirs.push(dir.clone());
            }
        }
        let existing_path = build_env.get("PATH").cloned().unwrap_or_else(|| {
            "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".to_string()
        });
        for dir in std::env::split_paths(&existing_path) {
            if !dir.as_os_str().is_empty() && !merged_dirs.iter().any(|existing| existing == &dir) {
                merged_dirs.push(dir);
            }
        }
        if let Ok(joined) = std::env::join_paths(&merged_dirs) {
            build_env.insert("PATH".to_string(), joined.to_string_lossy().into_owned());
        }
    }
    Ok(Some(resolution))
}

/// Collects user-facing environment diagnostics (such as `.nvmrc`/`engines.node`
/// version pin mismatches) from a resolved framework environment so callers can
/// print them to stderr and include them in build result JSON.
pub fn collect_framework_env_warnings(
    resolution: &xcloom_frameworks::EnvResolution,
) -> Vec<String> {
    let mut warnings = resolution.warnings.clone();
    for mismatch in &resolution.version_mismatches {
        let already_covered = warnings.iter().any(|w| {
            w.contains(&mismatch.pin_source)
                && w.contains(&mismatch.required)
                && w.contains(&mismatch.actual)
        });
        if !already_covered {
            warnings.push(format!(
                "{} version pin mismatch: {} requires `{}` but found `{}`",
                mismatch.tool_name, mismatch.pin_source, mismatch.required, mismatch.actual
            ));
        }
    }
    warnings
}

fn find_flutter_generated_xcconfig(repo_root: &Path) -> Option<PathBuf> {
    for rel in [
        "ios/Flutter/Generated.xcconfig",
        "Flutter/Generated.xcconfig",
    ] {
        let p = repo_root.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn parse_xcconfig_var_value(path: &Path, key: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let mut found: Option<String> = None;
    for raw_line in raw.lines() {
        let line = match raw_line.split_once("//") {
            Some((prefix, _)) => prefix,
            None => raw_line,
        }
        .trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if lhs.trim() == key {
            let val = rhs.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                found = Some(val.to_string());
            }
        }
    }
    found
}

/// Inspects `xcloom_frameworks::detect_project_for_container(repo_root, explicit_container)`
/// (`missing_prerequisites`) and `EnvResolution.missing_tools` before invoking any native build
/// engine so missing CocoaPods (`Pods/`), Expo `ios/`, Flutter `Generated.xcconfig`, broken
/// `FLUTTER_ROOT`, or missing `node` prerequisites surface a clear actionable error instead of
/// letting a build compile and crash. When an explicit non-CocoaPods `.xcodeproj` is selected,
/// a sibling `Podfile` belonging to another `.xcodeproj` does not trigger `missing_pods_dir`.
///
/// Returns non-blocking prerequisite warning messages when no build-blocking prerequisite is
/// absent.
#[cfg(test)]
pub fn check_local_framework_prerequisites(repo_root: &Path) -> Result<Vec<String>> {
    check_local_framework_prerequisites_with_env_and_container(repo_root, None, None)
}

/// Checks local framework prerequisites with explicit user build env overrides (from `.xcloom.json`
/// `build_env` or `XCLOOM_BUILD_ENV_PASS`) and an optional explicitly selected `.xcodeproj` or
/// `.xcworkspace` container.
pub(crate) fn check_local_framework_prerequisites_with_env_and_container(
    repo_root: &Path,
    explicit_build_env: Option<&HashMap<String, String>>,
    explicit_container: Option<&Path>,
) -> Result<Vec<String>> {
    let detection =
        match xcloom_frameworks::detect_project_for_container(repo_root, explicit_container) {
            Ok(d) => d,
            Err(err @ xcloom_frameworks::DetectError::SymlinkEscape { .. }) => {
                return Err(err.into());
            }
            Err(_) => return Ok(Vec::new()),
        };
    let mut blocking: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for mp in &detection.missing_prerequisites {
        match mp.code.as_str() {
            "missing_pods_dir" if detection.pods_dir.is_none() => {
                blocking.push(format!(
                    "Pods/ directory missing (missing_pods_dir): run 'pod install' before building ({} {})",
                    mp.description, mp.remediation
                ));
            }
            "missing_expo_ios_dir" | "missing_flutter_generated_xcconfig" => {
                blocking.push(format!(
                    "{}: {} {}",
                    mp.code, mp.description, mp.remediation
                ));
            }
            _ => {
                warnings.push(format!(
                    "prerequisite warning [{}]: {} {}",
                    mp.code, mp.description, mp.remediation
                ));
            }
        }
    }

    if matches!(
        detection.framework,
        xcloom_frameworks::FrameworkKind::Flutter
            | xcloom_frameworks::FrameworkKind::ReactNative
            | xcloom_frameworks::FrameworkKind::Expo
    ) {
        let env_for_probe = explicit_build_env.cloned().unwrap_or_default();
        let resolver_cfg = session_independent_framework_env_config(&env_for_probe);
        let resolution = xcloom_frameworks::resolve_build_env(&detection, &resolver_cfg);
        match detection.framework {
            xcloom_frameworks::FrameworkKind::Flutter => {
                let flutter_missing = resolution
                    .missing_tools
                    .iter()
                    .any(|mt| mt.tool_name == "flutter");
                let has_valid_override = env_for_probe
                    .get("FLUTTER_ROOT")
                    .is_some_and(|p| !p.trim().is_empty() && Path::new(p.trim()).exists());
                if flutter_missing
                    && !has_valid_override
                    && let Some(gen_xc) = find_flutter_generated_xcconfig(repo_root)
                    && let Some(configured_root) = parse_xcconfig_var_value(&gen_xc, "FLUTTER_ROOT")
                    && !Path::new(&configured_root).exists()
                {
                    let rel_xc = gen_xc.strip_prefix(repo_root).unwrap_or(&gen_xc).display();
                    blocking.push(format!(
                                    "missing_flutter_sdk: FLUTTER_ROOT '{}' referenced by {} does not exist on disk and `flutter` was not found; install the Flutter SDK and run `flutter pub get`, or set `build_env.FLUTTER_ROOT` in `.xcloom.json`",
                                    configured_root, rel_xc
                                ));
                }
            }
            xcloom_frameworks::FrameworkKind::ReactNative
            | xcloom_frameworks::FrameworkKind::Expo => {
                let has_valid_override = env_for_probe
                    .get("NODE_BINARY")
                    .is_some_and(|p| !p.trim().is_empty() && Path::new(p.trim()).is_file());
                if !has_valid_override
                    && let Some(mt) = resolution
                        .missing_tools
                        .iter()
                        .find(|mt| mt.tool_name == "node")
                {
                    let searched = mt
                        .searched_paths
                        .iter()
                        .take(5)
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    blocking.push(format!(
                            "missing_node: Node.js binary not found (required by {:?}; searched: {}); install Node.js or set `build_env.NODE_BINARY` in `.xcloom.json`",
                            mt.required_by, searched
                        ));
                }
            }
            _ => {}
        }
    }

    if !blocking.is_empty() {
        bail!("missing build prerequisite(s): {}", blocking.join(" | "));
    }
    Ok(warnings)
}
