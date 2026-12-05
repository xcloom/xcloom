//! Direct-engine test build helpers shared by `xcloom test` execution and `--dry-run`:
//! `.xcloom.json` build_settings / framework script_env resolution, overlapped per-pin
//! remote Direct CAS scope planning, Xcode project remote SwiftPM auto-resolution, and
//! unified project-layout detection.

use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use xcloom_cas::{
    compute_direct_cas_scope_plan, compute_project_scope_fingerprint,
    compute_spm_flags_fingerprint, DirectCasScopePlan,
};
use xcloom_core::config::{home_dir, ApplePlatform, XCLoomRepoConfig};
use xcloom_worker::worktree_cache;

const FRAMEWORK_TOOL_OVERRIDE_KEYS: [&str; 5] = [
    "NODE_BINARY",
    "FLUTTER_ROOT",
    "JAVA_HOME",
    "POD_BINARY",
    "PUB_CACHE",
];
const FRAMEWORK_LOCALE_KEYS: [&str; 2] = ["LANG", "LC_ALL"];
const DEFAULT_SCRIPT_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin";

/// Unified container and standalone-SwiftPM layout detection shared by real `xcloom test`
/// execution (`devux.rs`) and `xcloom test --dry-run` (`test_extras_cli/test_dry_run.rs`).
#[derive(Debug, Clone)]
pub(crate) struct LocalTestProjectLayout {
    pub(crate) has_spm: bool,
    pub(crate) explicit_xcode: bool,
    pub(crate) standalone_spm: bool,
    pub(crate) project_rel: Option<String>,
    pub(crate) package_rel: Option<String>,
    pub(crate) resolved_project_path: PathBuf,
}

pub(crate) fn detect_local_test_project_layout(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
) -> LocalTestProjectLayout {
    let has_spm = xcloom_direct::dir_has_any_spm_manifest(repo_real);
    let detected = crate::project_detect::find_container(repo_real);
    let has_project_yml = repo_real.join("project.yml").is_file();
    let cfg_ws = vcfg
        .map(|c| c.workspace.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let cfg_proj = vcfg
        .map(|c| c.project.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let explicit_xcode = super::has_explicit_xcode_container(repo_real)
        || has_project_yml
        || detected.is_some()
        || cfg_ws.is_some()
        || cfg_proj.is_some();
    let standalone_spm = has_spm && !explicit_xcode;
    let project_rel = cfg_ws
        .or(cfg_proj)
        .or_else(|| detected.as_ref().map(|c| c.rel.clone()))
        .or_else(|| has_project_yml.then(|| "project.yml".to_string()));
    let package_rel = standalone_spm.then(|| "Package.swift".to_string());
    let resolved_project_path = match project_rel.as_deref() {
        Some(rel) => repo_real.join(rel),
        None => repo_real.to_path_buf(),
    };
    LocalTestProjectLayout {
        has_spm,
        explicit_xcode,
        standalone_spm,
        project_rel,
        package_rel,
        resolved_project_path,
    }
}

/// Resolve `.xcloom.json` `build_settings` + `build_only_settings` for Direct Engine test builds.
/// Returns an empty map under `--untrusted-pr`.
pub(crate) fn resolve_direct_test_extra_settings(
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if untrusted_pr {
        return out;
    }
    if let Some(cfg) = vcfg {
        for (k, v) in &cfg.build_settings {
            out.insert(k.clone(), v.clone());
        }
        for (k, v) in &cfg.build_only_settings {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

/// Resolve script-phase environment variables (`NODE_BINARY`, `FLUTTER_ROOT`, `JAVA_HOME`,
/// `POD_BINARY`, `PUB_CACHE`, `LANG`, `LC_ALL`, `PATH`, `.xcloom.json` `build_env`, and
/// `XCLOOM_BUILD_ENV_PASS`) for Direct Engine test builds and trusted `xcodebuild test` runs.
pub(crate) fn resolve_direct_test_script_env(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    untrusted_pr: bool,
) -> (BTreeMap<String, String>, Vec<String>) {
    let mut direct_script_env = BTreeMap::new();
    let mut framework_env_warnings = Vec::new();
    if untrusted_pr {
        return (direct_script_env, framework_env_warnings);
    }
    let policy = worktree_cache::CachePolicy::from_process_env();
    let (mut resolved_env, _) = worktree_cache::stable_build_env(std::env::vars(), &policy);
    resolved_env.insert("PATH".into(), DEFAULT_SCRIPT_PATH.into());

    let mut user_explicit_keys: HashSet<String> = policy.env_pass.iter().cloned().collect();
    if let Some(cfg) = vcfg {
        for (k, v) in &cfg.build_env {
            user_explicit_keys.insert(k.clone());
            resolved_env.insert(k.clone(), v.clone());
        }
    }
    if let Some(fw_res) =
        xcloom_worker::apply_framework_env(repo_real, &mut resolved_env, &user_explicit_keys)
    {
        framework_env_warnings = xcloom_worker::collect_framework_env_warnings(&fw_res);
        for k in FRAMEWORK_TOOL_OVERRIDE_KEYS
            .into_iter()
            .chain(FRAMEWORK_LOCALE_KEYS)
        {
            if let Some(v) = resolved_env.get(k) {
                direct_script_env.insert(k.to_string(), v.clone());
            }
        }
        if let Some(path_val) = resolved_env.get("PATH") {
            direct_script_env.insert("PATH".to_string(), path_val.clone());
        }
    }
    if let Some(cfg) = vcfg {
        for (k, v) in &cfg.build_env {
            direct_script_env.insert(k.clone(), v.clone());
        }
    }
    for pass_key in &policy.env_pass {
        if let Some(v) = resolved_env.get(pass_key) {
            direct_script_env.insert(pass_key.clone(), v.clone());
        }
    }
    (direct_script_env, framework_env_warnings)
}

/// Compute both the `"project"` and `"test"` [`DirectCasScopePlan`]s (including per-pin external
/// SwiftPM scopes bound to `sdk_build_version` and `extra_build_settings`) for `xcloom test`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_direct_test_scope_plans(
    repo_real: &Path,
    scheme_opt: Option<&str>,
    platform: ApplePlatform,
    configuration: &str,
    developer_dir: Option<&Path>,
    cache_dir: &Path,
    extra_build_settings: &BTreeMap<String, String>,
) -> Result<(DirectCasScopePlan, DirectCasScopePlan)> {
    let tc = xcloom_direct::direct_macos::probe_macos_direct_toolchain_with_cache(
        platform,
        developer_dir,
        Some(cache_dir),
    )?;
    let proj_fp = compute_project_scope_fingerprint(repo_real, scheme_opt);
    let flags_fp = compute_spm_flags_fingerprint(extra_build_settings);
    let proj_plan = compute_direct_cas_scope_plan(
        repo_real,
        &proj_fp,
        "project",
        &tc.xcode_product_build,
        &tc.swift_version,
        &tc.sdk_build_version,
        platform.as_str(),
        configuration,
        flags_fp.as_deref(),
    );
    let test_plan = compute_direct_cas_scope_plan(
        repo_real,
        &proj_fp,
        "test",
        &tc.xcode_product_build,
        &tc.swift_version,
        &tc.sdk_build_version,
        platform.as_str(),
        configuration,
        flags_fp.as_deref(),
    );
    Ok((proj_plan, test_plan))
}

/// Merge prefetch scope keys from the `"test"` plan (per-pin SPM scopes, `Package.resolved`
/// scope, and test scope) with the `"project"` scope so `xcloom test` reuses entries cached by
/// both `xcloom build` and prior `xcloom test` runs.
pub(crate) fn merge_test_prefetch_scope_keys(
    proj_plan: &DirectCasScopePlan,
    test_plan: &DirectCasScopePlan,
) -> Vec<String> {
    let mut keys = test_plan.all_prefetch_scope_keys();
    if !keys.contains(&proj_plan.project_scope_key) {
        keys.push(proj_plan.project_scope_key.clone());
    }
    keys
}

/// Return container args (`["-workspace", ...]` or `["-project", ...]`) for `.xcodeproj` /
/// `.xcworkspace` SPM resolution without spawning `xcodebuild -list` when avoidable.
pub(crate) fn resolve_xcodeproj_container_args(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
) -> Option<Vec<String>> {
    if let Some(cfg) = vcfg {
        let ws = cfg.workspace.trim();
        if !ws.is_empty() && repo_real.join(ws).exists() {
            return Some(vec!["-workspace".to_string(), ws.to_string()]);
        }
        let pj = cfg.project.trim();
        if !pj.is_empty() && repo_real.join(pj).exists() {
            return Some(vec!["-project".to_string(), pj.to_string()]);
        }
    }
    let detected = crate::project_detect::find_container(repo_real)?;
    let flag = match detected.kind {
        crate::project_detect::ContainerKind::Workspace => "-workspace",
        crate::project_detect::ContainerKind::Project => "-project",
    };
    Some(vec![flag.to_string(), detected.rel])
}

fn infer_shared_scheme_from_container(
    repo_real: &Path,
    container_args: &[String],
) -> Option<String> {
    let rel = container_args.get(1)?;
    let container = repo_real.join(rel);
    let dir = container.join("xcshareddata/xcschemes");
    let entries = fs::read_dir(&dir).ok()?;
    let mut schemes: Vec<String> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("xcscheme"))
        .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(String::from))
        .collect();
    schemes.sort();
    if schemes.len() == 1 {
        return schemes.into_iter().next();
    }
    if let Some(stem) = container.file_stem().and_then(|s| s.to_str())
        && let Some(exact) = schemes.iter().find(|s| s.eq_ignore_ascii_case(stem))
    {
        return Some(exact.clone());
    }
    schemes.into_iter().next()
}

/// True when `xcloom test` can auto-resolve missing remote SwiftPM dependencies for an Xcode
/// project/workspace (`NeedsRemoteSpmResolve`) without falling back directly to `xcodebuild test`.
pub(crate) fn can_auto_resolve_xcodeproj_spm(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    explicit_scheme: &str,
    untrusted_pr: bool,
) -> bool {
    if untrusted_pr || !xcloom_worker::direct_auto_resolve_spm_enabled() {
        return false;
    }
    let Some(container_args) = resolve_xcodeproj_container_args(repo_real, vcfg) else {
        return false;
    };
    !explicit_scheme.trim().is_empty()
        || vcfg.is_some_and(|c| !c.scheme.trim().is_empty())
        || infer_shared_scheme_from_container(repo_real, &container_args).is_some()
}

/// Resolve missing remote SwiftPM dependencies for an `.xcodeproj`/`.xcworkspace` into a
/// verified `SourcePackages` directory (and publish into the shared worktree store so subsequent
/// `xcloom build` and `xcloom test` invocations reuse it).
pub(crate) fn resolve_xcodeproj_remote_spm_for_test(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    explicit_scheme: &str,
    developer_dir_override: Option<&Path>,
    work_dir_override: Option<&Path>,
    cache_root: &Path,
) -> Result<PathBuf> {
    let container_args = resolve_xcodeproj_container_args(repo_real, vcfg).ok_or_else(|| {
        anyhow::anyhow!("no .xcworkspace or .xcodeproj found for SwiftPM resolve")
    })?;
    let scheme = if !explicit_scheme.trim().is_empty() {
        explicit_scheme.trim().to_string()
    } else if let Some(s) = vcfg.map(|c| c.scheme.trim()).filter(|s| !s.is_empty()) {
        s.to_string()
    } else if let Some(inferred) = infer_shared_scheme_from_container(repo_real, &container_args) {
        inferred
    } else {
        let (_, discovered) = xcloom_worker::discover_xcode_target_with_env(repo_real, "", None)?;
        discovered
    };

    let repo_id = xcloom_core::config::repo_id_for_dir(repo_real);
    let dd_dir = work_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| cache_root.join("derived-data").join(&repo_id));
    fs::create_dir_all(&dd_dir)
        .with_context(|| format!("creating DerivedData dir {}", dd_dir.display()))?;
    let spm_cache = cache_root.join("spm-cache");
    fs::create_dir_all(&spm_cache)
        .with_context(|| format!("creating spm cache dir {}", spm_cache.display()))?;

    let extra_dev: Vec<String> = developer_dir_override
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| vec![format!("DEVELOPER_DIR={}", d.display())])
        .unwrap_or_default();
    let (resolved_dev_dir, xcode_build) =
        xcloom_worker::resolve_early_xcode_build_and_dev_dir(repo_real, vcfg, "build", &extra_dev);
    let effective_dev = resolved_dev_dir.as_deref().or(developer_dir_override);

    let resolved_path = worktree_cache::package_resolved_path(repo_real, &container_args);
    worktree_cache::clear_source_packages_marker(&dd_dir);

    let policy = worktree_cache::CachePolicy::from_process_env();
    let (mut build_env, _) = worktree_cache::stable_build_env(std::env::vars(), &policy);
    let path_val = std::env::var("PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_SCRIPT_PATH.to_string());
    build_env.insert("PATH".to_string(), path_val);
    build_env
        .entry("HOME".to_string())
        .or_insert_with(|| home_dir().to_string_lossy().into_owned());
    if let Some(dev_dir) = effective_dev.filter(|d| !d.as_os_str().is_empty()) {
        build_env.insert(
            "DEVELOPER_DIR".to_string(),
            dev_dir.to_string_lossy().into_owned(),
        );
    }
    build_env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());

    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.arg("-resolvePackageDependencies").args(&container_args);
    if !scheme.trim().is_empty() {
        cmd.args(["-scheme", scheme.trim()]);
    }
    cmd.arg("-derivedDataPath")
        .arg(&dd_dir)
        .arg("-packageCachePath")
        .arg(&spm_cache);
    if resolved_path.is_some() {
        cmd.arg("-onlyUsePackageVersionsFromResolvedFile");
    }
    cmd.current_dir(repo_real)
        .env_clear()
        .envs(&build_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let timeout = xcloom_worker::direct_spm_resolve_timeout();
    let mut child = cmd
        .spawn()
        .context("spawning xcodebuild -resolvePackageDependencies")?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_t = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut r) = stdout {
            let _ = std::io::Read::read_to_string(&mut r, &mut s);
        }
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut r) = stderr {
            let _ = std::io::Read::read_to_string(&mut r, &mut s);
        }
        s
    });

    let started = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if started.elapsed() >= timeout {
            #[cfg(unix)]
            {
                let pgid = child.id() as libc::pid_t;
                if pgid > 1 {
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let out_s = out_t.join().unwrap_or_default();
    let err_s = err_t.join().unwrap_or_default();
    let Some(st) = status else {
        bail!(
            "xcodebuild -resolvePackageDependencies timed out after {}s",
            timeout.as_secs()
        );
    };
    if !st.success() {
        let tail = err_s
            .lines()
            .chain(out_s.lines())
            .filter(|l| !l.trim().is_empty())
            .rev()
            .take(5)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join(" | ");
        bail!("xcodebuild -resolvePackageDependencies failed ({st}): {tail}");
    }

    let final_resolved =
        resolved_path.or_else(|| worktree_cache::package_resolved_path(repo_real, &container_args));
    let _ = worktree_cache::mark_source_packages_verified(
        &dd_dir,
        final_resolved.as_deref(),
        &xcode_build,
    );
    let _ = worktree_cache::publish_source_packages(
        cache_root,
        &dd_dir,
        final_resolved.as_deref(),
        &xcode_build,
    );

    let sp_dir = dd_dir.join("SourcePackages");
    if !sp_dir.is_dir() {
        bail!(
            "xcodebuild -resolvePackageDependencies completed without creating {}",
            sp_dir.display()
        );
    }
    Ok(sp_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_test_extra_settings_and_script_env_honor_vcfg_and_gate_untrusted_pr() {
        let td = tempfile::tempdir().unwrap();
        let mut cfg = XCLoomRepoConfig::default();
        cfg.build_settings
            .insert("MY_TEST_FLAG".into(), "ENABLED".into());
        cfg.build_only_settings
            .insert("BUILD_ONLY_FLAG".into(), "1".into());
        cfg.build_env
            .insert("CUSTOM_TOOL_ROOT".into(), "/opt/tools".into());

        let trusted_settings = resolve_direct_test_extra_settings(Some(&cfg), false);
        assert_eq!(
            trusted_settings.get("MY_TEST_FLAG").map(String::as_str),
            Some("ENABLED")
        );
        assert_eq!(
            trusted_settings.get("BUILD_ONLY_FLAG").map(String::as_str),
            Some("1")
        );
        assert!(resolve_direct_test_extra_settings(Some(&cfg), true).is_empty());

        let (trusted_env, _) = resolve_direct_test_script_env(td.path(), Some(&cfg), false);
        assert_eq!(
            trusted_env.get("CUSTOM_TOOL_ROOT").map(String::as_str),
            Some("/opt/tools")
        );
        let (untrusted_env, _) = resolve_direct_test_script_env(td.path(), Some(&cfg), true);
        assert!(untrusted_env.is_empty());
    }

    #[test]
    fn merge_test_prefetch_scope_keys_includes_per_pin_spm_and_project_scopes() {
        let sample_pin = xcloom_cas::ResolvedSpmPin {
            identity: "swift-nio".into(),
            location: "github.com/apple/swift-nio".into(),
            revision: "deadbeef".into(),
            version: Some("2.0.0".into()),
            branch: None,
        };
        let proj = DirectCasScopePlan {
            project_scope_key: "project:abc".into(),
            package_resolved_scope_key: Some("package-resolved:pr1".into()),
            spm_pin_scopes: vec![xcloom_cas::SpmPinScope {
                pin: sample_pin.clone(),
                scope_key: "spm-pin:nio1".into(),
            }],
        };
        let test = DirectCasScopePlan {
            project_scope_key: "test:abc".into(),
            package_resolved_scope_key: Some("package-resolved:pr1".into()),
            spm_pin_scopes: vec![xcloom_cas::SpmPinScope {
                pin: sample_pin,
                scope_key: "spm-pin:nio1".into(),
            }],
        };
        let keys = merge_test_prefetch_scope_keys(&proj, &test);
        assert!(keys.contains(&"spm-pin:nio1".to_string()));
        assert!(keys.contains(&"package-resolved:pr1".to_string()));
        assert!(keys.contains(&"test:abc".to_string()));
        assert!(keys.contains(&"project:abc".to_string()));
        // No duplicates
        let uniq: std::collections::BTreeSet<&String> = keys.iter().collect();
        assert_eq!(uniq.len(), keys.len());
    }

    #[test]
    fn detect_local_test_project_layout_honors_vcfg_and_project_yml() {
        let td = tempfile::tempdir().unwrap();
        fs::write(
            td.path().join("Package.swift"),
            "// swift-tools-version: 6.0\n",
        )
        .unwrap();
        let spm_only = detect_local_test_project_layout(td.path(), None);
        assert!(spm_only.standalone_spm);
        assert_eq!(spm_only.package_rel.as_deref(), Some("Package.swift"));

        let cfg = XCLoomRepoConfig {
            workspace: "App/Demo.xcworkspace".into(),
            ..Default::default()
        };
        let with_cfg = detect_local_test_project_layout(td.path(), Some(&cfg));
        assert!(!with_cfg.standalone_spm);
        assert!(with_cfg.explicit_xcode);
        assert_eq!(
            with_cfg.project_rel.as_deref(),
            Some("App/Demo.xcworkspace")
        );
    }
}
