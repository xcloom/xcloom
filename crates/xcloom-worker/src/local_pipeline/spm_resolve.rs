//! SwiftPM dependency resolution for the Direct Engine: resolve toggles, container and
//! Xcode selection, source package snapshots, and remote `xcodebuild -resolvePackageDependencies`.

use crate::toolchain_select::*;
use crate::*;
use anyhow::{bail, Context, Result};
use sha2::Digest;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::config::{home_dir, XCLoomRepoConfig};

pub(crate) const ENV_SPM_RESOLVE_TIMEOUT_SECS: &str = "XCLOOM_SPM_RESOLVE_TIMEOUT_SECS";
pub(crate) const DEFAULT_SPM_RESOLVE_TIMEOUT_SECS: u64 = 300;

pub(crate) fn env_val_not_off(val: Option<&str>) -> bool {
    !val.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "off" | "no" | "false" | "disable" | "disabled"
        )
    })
}

/// Whether early cross-worktree `SourcePackages` seeding is enabled (`XCLOOM_CACHE_SPM_SEED` and
/// `XCLOOM_CACHE_SHARED_SPM` both default to enabled unless explicitly disabled).
pub fn direct_spm_seed_enabled() -> bool {
    env_val_not_off(std::env::var("XCLOOM_CACHE_SPM_SEED").ok().as_deref())
        && env_val_not_off(
            std::env::var(worktree_cache::ENV_SHARED_SPM)
                .ok()
                .as_deref(),
        )
}

/// Whether `--engine auto` may invoke `xcodebuild -resolvePackageDependencies` once on Build #1
/// when direct-engine preflight reports `DirectAutoPreflight::NeedsRemoteSpmResolve`.
pub fn direct_auto_resolve_spm_enabled() -> bool {
    env_val_not_off(
        std::env::var("XCLOOM_DIRECT_AUTO_RESOLVE_SPM")
            .ok()
            .as_deref(),
    )
}

/// Timeout for `xcodebuild -resolvePackageDependencies` (`XCLOOM_SPM_RESOLVE_TIMEOUT_SECS`,
/// defaulting to 300 seconds).
pub fn direct_spm_resolve_timeout() -> std::time::Duration {
    let secs = std::env::var(ENV_SPM_RESOLVE_TIMEOUT_SECS)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_SPM_RESOLVE_TIMEOUT_SECS);
    std::time::Duration::from_secs(secs)
}

/// Extract an explicit `-workspace` or `-project` container override from CLI `extra_xcode_args`
/// (confined to `repo_real`) or `.xcloom.json` (`vcfg.workspace` / `vcfg.project`). Returns
/// `Ok(None)` when neither explicitly selects a container.
pub(crate) fn explicit_container_override(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    extra_xcode_args: &[String],
) -> Result<Option<(&'static str, PathBuf)>> {
    let mut cli_override: Option<(&'static str, PathBuf)> = None;
    let mut arg_idx = 0usize;
    while arg_idx + 1 < extra_xcode_args.len() {
        let flag = extra_xcode_args[arg_idx].as_str();
        if flag == "-workspace" || flag == "-project" {
            let raw_c = extra_xcode_args[arg_idx + 1].trim();
            if !raw_c.is_empty() {
                let cand = if Path::new(raw_c).is_absolute() {
                    PathBuf::from(raw_c)
                } else {
                    repo_real.join(raw_c)
                };
                xcloom_direct::ensure_path_confined_to_source_root(
                    &cand,
                    repo_real,
                    &format!("{flag} override"),
                )?;
                let static_flag = if flag == "-workspace" {
                    "-workspace"
                } else {
                    "-project"
                };
                cli_override = Some((static_flag, cand));
            }
            arg_idx += 2;
            continue;
        }
        arg_idx += 1;
    }

    if let Some(ov) = cli_override {
        return Ok(Some(ov));
    }

    if let Some(cfg) = vcfg {
        let ws = cfg.workspace.trim();
        if !ws.is_empty() {
            return Ok(Some(("-workspace", repo_real.join(ws))));
        }
        let pj = cfg.project.trim();
        if !pj.is_empty() {
            return Ok(Some(("-project", repo_real.join(pj))));
        }
    }
    Ok(None)
}

/// Resolve `(["-workspace"|"-project", rel], project_path)` ONCE for preflight, `Package.resolved`
/// lookup, SwiftPM auto-resolution, and the direct build branch — honoring explicit `-workspace`
/// and `-project` overrides in `extra_xcode_args` (confined to `repo_real`), then `vcfg`, then
/// automatic container detection.
pub(crate) fn resolve_direct_container_args_and_path(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    extra_xcode_args: &[String],
) -> Result<(Vec<String>, PathBuf)> {
    if let Some((flag, path)) = explicit_container_override(repo_real, vcfg, extra_xcode_args)? {
        let rel = path
            .strip_prefix(repo_real)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let args = if rel.is_empty() {
            Vec::new()
        } else {
            vec![flag.to_string(), rel]
        };
        return Ok((args, path));
    }

    let args = match xcloom_direct::detect_project_kind(
        repo_real,
        xcloom_direct::LinuxProjectKind::Auto,
    ) {
        Ok((xcloom_direct::LinuxProjectKind::XcWorkspace, p)) => {
            let rel = p
                .strip_prefix(repo_real)
                .unwrap_or(&p)
                .to_string_lossy()
                .into_owned();
            if rel.is_empty() {
                Vec::new()
            } else {
                vec!["-workspace".to_string(), rel]
            }
        }
        Ok((xcloom_direct::LinuxProjectKind::XcodeProj, p)) => {
            let proj_dir = if p.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                p.parent().unwrap_or(&p)
            } else {
                p.as_path()
            };
            let rel = proj_dir
                .strip_prefix(repo_real)
                .unwrap_or(proj_dir)
                .to_string_lossy()
                .into_owned();
            if rel.is_empty() {
                Vec::new()
            } else {
                vec!["-project".to_string(), rel]
            }
        }
        _ => Vec::new(),
    };
    Ok((args, repo_real.to_path_buf()))
}

/// Fast local Xcode resolution returning `(developer_dir, xcode_build_version)` for worktree
/// `SourcePackages` snapshot keying, preflight tool checks (`mapc`, `appintentsmetadataprocessor`),
/// `-resolvePackageDependencies`, and the direct build branch.
pub fn resolve_early_xcode_build_and_dev_dir(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    mode: &str,
    extra_xcode_args: &[String],
) -> (Option<PathBuf>, String) {
    for arg in extra_xcode_args {
        if let Some((k, v)) = arg.split_once('=')
            && k == "DEVELOPER_DIR"
            && !v.trim().is_empty()
        {
            let dd = v.trim();
            return (Some(PathBuf::from(dd)), xcode_build_version(dd));
        }
    }
    if let Ok(xc) = resolve_job_xcode_install(Some(repo_real), None, vcfg, mode) {
        let xb = if !xc.product_build_version.is_empty() {
            xc.product_build_version
        } else {
            xcode_build_version(&xc.developer_dir.to_string_lossy())
        };
        return (Some(xc.developer_dir), xb);
    }
    let fallback_dev = select_developer_dir();
    if !fallback_dev.is_empty() {
        let xb = xcode_build_version(&fallback_dev);
        return (Some(PathBuf::from(fallback_dev)), xb);
    }
    (None, String::new())
}

/// The shared `SourcePackages` snapshot a local build already resolved and verified for this repo's
/// current `Package.resolved` and Xcode build, if one exists. `xcloom test` reads it so the direct
/// test engine can use remote packages without a second resolve. Supports both Xcode containers
/// and standalone `Package.swift` packages (including monorepo parent `Package.resolved`).
pub fn verified_source_packages_snapshot(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
) -> Option<PathBuf> {
    verified_source_packages_snapshot_in(
        repo_real,
        vcfg,
        &xcloom_core::cache_root::cache_root(),
        None,
    )
}

/// Same as [`verified_source_packages_snapshot`] with explicit `cache_base` and optional
/// `developer_dir` override.
pub fn verified_source_packages_snapshot_in(
    repo_real: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    cache_base: &Path,
    developer_dir: Option<&Path>,
) -> Option<PathBuf> {
    let extra_args: Vec<String> = developer_dir
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| vec![format!("DEVELOPER_DIR={}", d.display())])
        .unwrap_or_default();
    let (_, xcode_build) =
        resolve_early_xcode_build_and_dev_dir(repo_real, vcfg, "build", &extra_args);
    if xcode_build.is_empty() {
        return None;
    }
    let resolved = if let Ok((container_args, _)) =
        crate::scheme_discovery::discover_xcode_target(repo_real, "_")
    {
        worktree_cache::package_resolved_path(repo_real, &container_args)
    } else {
        None
    }
    .or_else(|| {
        if !xcloom_direct::dir_has_any_spm_manifest(repo_real) {
            return None;
        }
        let confine =
            xcloom_direct::resolve_trusted_project_confine_root(repo_real, repo_real, vcfg, false);
        worktree_cache::standalone_spm_package_resolved_path(repo_real, &confine)
    })?;
    let key = worktree_cache::expected_spm_snapshot_key(Some(&resolved), &xcode_build).ok()??;
    let snap = worktree_cache::spm_store_dir(cache_base).join(key);
    worktree_cache::is_complete_spm_snapshot(&snap).then_some(snap)
}

fn standalone_spm_resolve_lock_key(
    pkg_root: &Path,
    resolved_path: Option<&Path>,
    xcode_build: &str,
) -> String {
    if let Ok(Some(key)) = worktree_cache::expected_spm_snapshot_key(resolved_path, xcode_build) {
        return key;
    }
    let mut h = sha2::Sha256::new();
    h.update(b"xcloom-spm-resolve-lock-v1\0");
    h.update(xcode_build.as_bytes());
    h.update([0]);
    if let Ok(bytes) = fs::read(pkg_root.join("Package.swift")) {
        h.update(&bytes);
    } else {
        h.update(pkg_root.to_string_lossy().as_bytes());
    }
    hex::encode(&h.finalize()[..12])
}

fn should_skip_mirror_entry(name: &str) -> bool {
    name.eq_ignore_ascii_case("Package.resolved")
        || name.eq_ignore_ascii_case(".build")
        || name.eq_ignore_ascii_case(".swiftpm")
        || name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case("DerivedData")
        || name.eq_ignore_ascii_case("node_modules")
}

fn symlink_entry_for_mirror(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)
            .with_context(|| format!("symlinking {} -> {}", dst.display(), src.display()))
    }
    #[cfg(not(unix))]
    {
        xcloom_core::fs_clone::clone_or_copy_entry(src, dst)
    }
}

/// Stage a lightweight read-only mirror of `pkg_canon` (and enclosing sibling layout inside
/// `confine_canon` so relative `.package(path: "../Sibling")` references resolve identically)
/// under `mirror_root`, copying `parent_resolved` to `<staged_pkg>/Package.resolved` when present.
///
/// Guarantees `swift package resolve` NEVER writes a new `Package.resolved` into the user's source
/// tree while honoring enclosing workspace/xcodeproj `Package.resolved` pins verbatim.
fn stage_readonly_spm_package_mirror(
    pkg_canon: &Path,
    confine_canon: &Path,
    mirror_root: &Path,
    parent_resolved: Option<&Path>,
) -> Result<PathBuf> {
    fs::create_dir_all(mirror_root)
        .with_context(|| format!("creating spm mirror root {}", mirror_root.display()))?;
    let rel_pkg = pkg_canon
        .strip_prefix(confine_canon)
        .unwrap_or(Path::new(""));
    let mut cur_src = if pkg_canon.starts_with(confine_canon) {
        confine_canon.to_path_buf()
    } else {
        pkg_canon.to_path_buf()
    };
    let mut cur_dst = mirror_root.to_path_buf();

    for comp in rel_pkg.components() {
        let comp_os = comp.as_os_str();
        if let Ok(entries) = fs::read_dir(&cur_src) {
            for ent in entries.flatten() {
                let name = ent.file_name();
                if name == comp_os {
                    continue;
                }
                let name_str = name.to_string_lossy();
                if name_str.eq_ignore_ascii_case(".build")
                    || name_str.eq_ignore_ascii_case(".swiftpm")
                    || name_str.eq_ignore_ascii_case(".git")
                    || name_str.eq_ignore_ascii_case("DerivedData")
                    || name_str.eq_ignore_ascii_case("node_modules")
                {
                    continue;
                }
                symlink_entry_for_mirror(&ent.path(), &cur_dst.join(&name))?;
            }
        }
        cur_src = cur_src.join(comp_os);
        cur_dst = cur_dst.join(comp_os);
        fs::create_dir_all(&cur_dst)
            .with_context(|| format!("creating spm mirror dir {}", cur_dst.display()))?;
    }

    for ent in fs::read_dir(pkg_canon)
        .with_context(|| format!("reading SwiftPM root {}", pkg_canon.display()))?
        .flatten()
    {
        let name = ent.file_name();
        if should_skip_mirror_entry(&name.to_string_lossy()) {
            continue;
        }
        symlink_entry_for_mirror(&ent.path(), &cur_dst.join(&name))?;
    }

    if let Some(parent_pr) = parent_resolved {
        let dst_pr = cur_dst.join("Package.resolved");
        fs::copy(parent_pr, &dst_pr).with_context(|| {
            format!(
                "staging parent Package.resolved {} -> {}",
                parent_pr.display(),
                dst_pr.display()
            )
        })?;
    }

    Ok(cur_dst)
}

/// Resolve a standalone `Package.swift`'s remote SwiftPM dependencies ONCE into XCLoom's shared
/// global `<cache_base>/source-packages/<key>` snapshot (keyed by `Package.resolved` + Xcode
/// build), using a per-key exclusive lockfile to prevent concurrent worktree races.
///
/// Guarantees the source repo stays strictly read-only: when `<pkg_root>/Package.resolved` exists,
/// passes `--force-resolved-versions`; when absent, resolves inside a lightweight symlinked mirror
/// under the staging directory (copying any parent workspace/xcodeproj `Package.resolved` and
/// passing `--force-resolved-versions` so parent pins are honored, or hashing the ephemeral
/// staged `Package.resolved` without touching `<pkg_root>`).
pub fn resolve_standalone_spm_to_shared_snapshot(
    pkg_root: &Path,
    confine_root: &Path,
    cache_base: &Path,
    developer_dir: Option<&Path>,
    xcode_build: &str,
    timeout: std::time::Duration,
) -> Result<PathBuf> {
    resolve_standalone_spm_to_shared_snapshot_with_locked(
        pkg_root,
        confine_root,
        cache_base,
        developer_dir,
        xcode_build,
        timeout,
        false,
    )
}

/// Same as [`resolve_standalone_spm_to_shared_snapshot`], additionally enforcing `--locked-packages`
/// by requiring an existing `Package.resolved` and passing `--force-resolved-versions`.
pub fn resolve_standalone_spm_to_shared_snapshot_with_locked(
    pkg_root: &Path,
    confine_root: &Path,
    cache_base: &Path,
    developer_dir: Option<&Path>,
    xcode_build: &str,
    timeout: std::time::Duration,
    locked_packages: bool,
) -> Result<PathBuf> {
    use sha2::Digest;
    use std::io::Read;
    use std::process::Stdio;

    let pkg_canon = fs::canonicalize(pkg_root).unwrap_or_else(|_| pkg_root.to_path_buf());
    let confine_canon =
        fs::canonicalize(confine_root).unwrap_or_else(|_| confine_root.to_path_buf());
    let resolved_path =
        worktree_cache::standalone_spm_package_resolved_path(&pkg_canon, &confine_canon);
    if locked_packages && resolved_path.is_none() {
        bail!(
            "--locked-packages requires an existing Package.resolved file for standalone SwiftPM package {}",
            pkg_canon.display()
        );
    }
    let initial_key =
        worktree_cache::expected_spm_snapshot_key(resolved_path.as_deref(), xcode_build)?;
    let store = worktree_cache::spm_store_dir(cache_base);

    if let Some(ref key) = initial_key {
        let snap = store.join(key);
        if worktree_cache::is_complete_spm_snapshot(&snap) {
            return Ok(snap);
        }
    }

    fs::create_dir_all(&store)
        .with_context(|| format!("creating shared spm store {}", store.display()))?;
    let lock_key =
        standalone_spm_resolve_lock_key(&pkg_canon, resolved_path.as_deref(), xcode_build);
    let resolve_lock_path = store.join(format!(".resolve-{lock_key}.lock"));
    let Some(_resolve_lock) = worktree_cache::ActivityLock::exclusive_blocking(&resolve_lock_path)
    else {
        bail!(
            "failed to acquire standalone SwiftPM resolve lock {}",
            resolve_lock_path.display()
        );
    };

    // Re-check under the lock in case another worktree finished publishing the exact snapshot.
    if let Some(ref key) = initial_key {
        let snap = store.join(key);
        if worktree_cache::is_complete_spm_snapshot(&snap) {
            return Ok(snap);
        }
    }

    let spm_cache = cache_base.join("spm-cache");
    fs::create_dir_all(&spm_cache)
        .with_context(|| format!("creating spm cache dir {}", spm_cache.display()))?;

    static STAGING_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = STAGING_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let staging = store.join(format!(
        ".resolve-stage-{lock_key}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&staging);
    let scratch_out = staging.join("scratch");
    fs::create_dir_all(&scratch_out).with_context(|| {
        format!(
            "creating standalone spm staging dir {}",
            scratch_out.display()
        )
    })?;
    struct StageGuard(PathBuf);
    impl Drop for StageGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _stage_guard = StageGuard(staging.clone());

    let pkg_has_own_resolved = pkg_canon.join("Package.resolved").is_file();
    let (effective_pkg_dir, force_resolved) = if pkg_has_own_resolved {
        (pkg_canon.clone(), true)
    } else {
        let mirror_root = staging.join(".pkg-mirror");
        let staged_pkg = stage_readonly_spm_package_mirror(
            &pkg_canon,
            &confine_canon,
            &mirror_root,
            resolved_path.as_deref(),
        )?;
        (staged_pkg, locked_packages || resolved_path.is_some())
    };

    let policy = worktree_cache::CachePolicy::from_process_env();
    let (mut build_env, _) = worktree_cache::stable_build_env(std::env::vars(), &policy);
    let path_val = std::env::var("PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".to_string()
        });
    build_env.insert("PATH".to_string(), path_val);
    build_env
        .entry("HOME".to_string())
        .or_insert_with(|| home_dir().to_string_lossy().into_owned());
    if let Some(dev_dir) = developer_dir.filter(|d| !d.as_os_str().is_empty()) {
        build_env.insert(
            "DEVELOPER_DIR".to_string(),
            dev_dir.to_string_lossy().into_owned(),
        );
    }
    build_env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());

    let swift_bin = developer_dir
        .map(|d| d.join("Toolchains/XcodeDefault.xctoolchain/usr/bin/swift"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("swift"));

    let mut cmd = std::process::Command::new(&swift_bin);
    cmd.arg("package")
        .arg("--package-path")
        .arg(&effective_pkg_dir)
        .arg("--scratch-path")
        .arg(&scratch_out)
        .arg("--cache-path")
        .arg(&spm_cache);
    if force_resolved {
        cmd.arg("--force-resolved-versions");
    }
    cmd.arg("resolve")
        .current_dir(&effective_pkg_dir)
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

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning {} package resolve", swift_bin.display()))?;
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let out_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = child_stdout {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = child_stderr {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    #[cfg(unix)]
                    {
                        let pid = child.id() as libc::pid_t;
                        if pid > 0 {
                            unsafe {
                                libc::kill(-pid, libc::SIGKILL);
                            }
                        }
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_thread.join();
                let _ = err_thread.join();
                return Err(e).context("waiting for `swift package resolve`");
            }
        }
    };

    let stdout_bytes = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or_default();

    let Some(status) = status else {
        bail!(
            "`swift package resolve` timed out after {}s",
            timeout.as_secs()
        );
    };
    if !status.success() {
        let stderr_str = String::from_utf8_lossy(&stderr_bytes);
        let stdout_str = String::from_utf8_lossy(&stdout_bytes);
        let raw_detail = if !stderr_str.trim().is_empty() {
            stderr_str.trim()
        } else {
            stdout_str.trim()
        };
        let tail: String = raw_detail
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("no diagnostic output")
            .trim()
            .chars()
            .take(240)
            .collect();
        let code_str = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        bail!("`swift package resolve` exited with status {code_str}: {tail}");
    }

    if !scratch_out.join("checkouts").is_dir() {
        fs::create_dir_all(scratch_out.join("checkouts"))?;
    }
    let staged_resolved = effective_pkg_dir.join("Package.resolved");
    let final_resolved = resolved_path.as_deref().or_else(|| {
        staged_resolved
            .is_file()
            .then_some(staged_resolved.as_path())
    });
    let final_key = match worktree_cache::expected_spm_snapshot_key(final_resolved, xcode_build)? {
        Some(k) => k,
        None => {
            let mut h = sha2::Sha256::new();
            h.update(b"xcloom-spm-unresolved-v1\0");
            h.update(xcode_build.as_bytes());
            h.update([0]);
            if let Ok(ws) = fs::read(scratch_out.join("workspace-state.json")) {
                h.update(&ws);
            } else if let Ok(ms) = fs::read(pkg_canon.join("Package.swift")) {
                h.update(&ms);
            }
            hex::encode(&h.finalize()[..12])
        }
    };

    worktree_cache::publish_source_packages_dir_for_key(cache_base, &scratch_out, &final_key)
}

/// Publish verified `dd_dir/SourcePackages` to `<cache_base>/source-packages/<key>` when checkouts
/// match the expected `Package.resolved` key, logging and ignoring non-fatal errors so a
/// successful build/resolve never fails on snapshot I/O.
pub(crate) fn publish_direct_source_packages_if_present(
    cache_base: &Path,
    dd_dir: &Path,
    resolved_path: Option<&Path>,
    xcode_build: &str,
) -> Option<String> {
    if !dd_dir.join("SourcePackages").join("checkouts").is_dir() {
        return None;
    }
    match worktree_cache::publish_source_packages(cache_base, dd_dir, resolved_path, xcode_build) {
        Ok(note) => note,
        Err(e) => {
            eprintln!("xcloom (local): SwiftPM snapshot publish skipped ({e})");
            None
        }
    }
}

/// Fast subprocess-free shared `.xcscheme` discovery for `xcodebuild -resolvePackageDependencies`
/// when the caller omitted `--scheme` and `.xcloom.json` has no `scheme` field.
pub(super) fn infer_shared_scheme_for_spm_resolve(
    repo_real: &Path,
    project_path: &Path,
) -> Option<String> {
    let mut containers: Vec<PathBuf> = Vec::new();
    let is_container = |p: &Path| {
        matches!(
            p.extension().and_then(|s| s.to_str()),
            Some("xcworkspace" | "xcodeproj")
        )
    };
    if is_container(project_path) {
        containers.push(project_path.to_path_buf());
    } else if project_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
        if let Some(p) = project_path.parent() {
            containers.push(p.to_path_buf());
        }
    } else if let Ok(entries) = fs::read_dir(repo_real) {
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && is_container(p))
            .collect();
        found.sort();
        containers.extend(found);
    }

    for container in containers {
        let dir = container.join("xcshareddata/xcschemes");
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut schemes: Vec<String> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("xcscheme"))
            .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(String::from))
            .collect();
        schemes.sort();
        if schemes.is_empty() {
            continue;
        }
        if schemes.len() == 1 {
            return schemes.into_iter().next();
        }
        if let Some(stem) = container.file_stem().and_then(|s| s.to_str())
            && let Some(exact) = schemes.iter().find(|s| s.eq_ignore_ascii_case(stem))
        {
            return Some(exact.clone());
        }
        return schemes.into_iter().next();
    }
    None
}

pub(crate) struct DirectRemoteSpmResolveInput<'a> {
    pub(crate) xcodebuild_bin: &'a Path,
    pub(crate) repo_real: &'a Path,
    pub(crate) container_args: &'a [String],
    pub(crate) scheme: &'a str,
    pub(crate) dd_dir: &'a Path,
    pub(crate) cache_base: &'a Path,
    pub(crate) package_resolved_exists: bool,
    pub(crate) locked_packages: bool,
    pub(crate) developer_dir: Option<&'a Path>,
    pub(crate) timeout: std::time::Duration,
}

pub(crate) fn build_direct_spm_resolve_args(
    inp: &DirectRemoteSpmResolveInput<'_>,
    spm_cache: &Path,
) -> Result<Vec<String>> {
    if inp.locked_packages && !inp.package_resolved_exists {
        bail!(
            "--locked-packages requires an existing Package.resolved file before resolving SwiftPM dependencies in {}",
            inp.repo_real.display()
        );
    }
    let mut args = vec!["-resolvePackageDependencies".to_string()];
    args.extend(inp.container_args.iter().cloned());
    if !inp.scheme.trim().is_empty() {
        args.push("-scheme".to_string());
        args.push(inp.scheme.trim().to_string());
    }
    args.push("-derivedDataPath".to_string());
    args.push(inp.dd_dir.to_string_lossy().into_owned());
    args.push("-packageCachePath".to_string());
    args.push(spm_cache.to_string_lossy().into_owned());
    if inp.locked_packages {
        args.push("-onlyUsePackageVersionsFromResolvedFile".to_string());
        args.push("-skipPackageUpdates".to_string());
    } else if inp.package_resolved_exists {
        args.push("-onlyUsePackageVersionsFromResolvedFile".to_string());
    }
    Ok(args)
}

/// Resolve missing remote SwiftPM dependencies into `dd_dir/SourcePackages` using the repo's
/// `worktree_cache::stable_build_env` (preserving `SSH_AUTH_SOCK`, HTTP/HTTPS proxies, `GIT_*`,
/// `SWIFTPM_*`, `HOME`, `TMPDIR`, `DEVELOPER_DIR`, and `GIT_TERMINAL_PROMPT=0`) under a strict
/// wall-clock timeout so private/proxied repositories succeed and network stalls never hang.
pub(crate) fn resolve_remote_spm_for_direct(inp: &DirectRemoteSpmResolveInput<'_>) -> Result<()> {
    use std::io::Read;
    use std::process::Stdio;

    let spm_cache = inp.cache_base.join("spm-cache");
    let resolve_args = build_direct_spm_resolve_args(inp, &spm_cache)?;
    fs::create_dir_all(inp.dd_dir)
        .with_context(|| format!("creating derived data dir {}", inp.dd_dir.display()))?;
    fs::create_dir_all(&spm_cache)
        .with_context(|| format!("creating spm cache dir {}", spm_cache.display()))?;

    let policy = worktree_cache::CachePolicy::from_process_env();
    let (mut build_env, _) = worktree_cache::stable_build_env(std::env::vars(), &policy);
    let path_val = std::env::var("PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".to_string()
        });
    build_env.insert("PATH".to_string(), path_val);
    build_env
        .entry("HOME".to_string())
        .or_insert_with(|| home_dir().to_string_lossy().into_owned());
    if let Some(dev_dir) = inp.developer_dir.filter(|d| !d.as_os_str().is_empty()) {
        build_env.insert(
            "DEVELOPER_DIR".to_string(),
            dev_dir.to_string_lossy().into_owned(),
        );
    }
    build_env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());

    let mut cmd = std::process::Command::new(inp.xcodebuild_bin);
    cmd.args(&resolve_args);
    cmd.current_dir(inp.repo_real)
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

    let mut child = cmd.spawn().with_context(|| {
        format!(
            "spawning {} -resolvePackageDependencies",
            inp.xcodebuild_bin.display()
        )
    })?;

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let out_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = child_stdout {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = child_stderr {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + inp.timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    #[cfg(unix)]
                    {
                        let pid = child.id() as libc::pid_t;
                        if pid > 0 {
                            unsafe {
                                libc::kill(-pid, libc::SIGKILL);
                            }
                        }
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_thread.join();
                let _ = err_thread.join();
                return Err(e).context("waiting for xcodebuild -resolvePackageDependencies");
            }
        }
    };

    let stdout_bytes = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or_default();

    let Some(status) = status else {
        bail!(
            "xcodebuild -resolvePackageDependencies timed out after {}s",
            inp.timeout.as_secs()
        );
    };
    if status.success() {
        return Ok(());
    }
    let stderr_str = String::from_utf8_lossy(&stderr_bytes);
    let stdout_str = String::from_utf8_lossy(&stdout_bytes);
    let raw_detail = if !stderr_str.trim().is_empty() {
        stderr_str.trim()
    } else {
        stdout_str.trim()
    };
    let tail: String = raw_detail
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("no diagnostic output")
        .trim()
        .chars()
        .take(240)
        .collect();
    let code_str = status
        .code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "signal".to_string());
    bail!("xcodebuild -resolvePackageDependencies exited with status {code_str}: {tail}")
}
