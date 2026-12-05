//! Strict bare-repository archive member validation, sanitized `[remote "origin"]` git config
//! synthesis, and bounded `git fsck --full --strict` + commit SHA verification for `spm-v2`.

use super::{
    extract_bare_repositories_archive, open_file_create_nofollow, BareSpmArchiveLimits,
    CleanupGuard, STAGE_SEQ,
};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use xcloom_cas::{is_safe_git_ref_component, is_valid_bare_repo_dir_name, ExpectedBareRepoPin};

const GIT_VERIFY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_VERIFY_OUTPUT_BYTES: usize = 256 * 1024;

fn is_lower_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_git_pack_filename(name: &str) -> bool {
    if name == "multi-pack-index" {
        return true;
    }
    let Some(rest) = name.strip_prefix("pack-") else {
        return false;
    };
    for ext in [".pack", ".idx", ".rev"] {
        if let Some(hex_part) = rest.strip_suffix(ext) {
            return is_lower_hex_len(hex_part, 40);
        }
    }
    false
}

fn is_valid_bare_ref_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && !matches!(
            seg,
            ".git" | "hooks" | "config" | "modules" | "checkouts" | "artifacts"
        )
        && is_safe_git_ref_component(seg)
}

/// Validate a raw tar member path BEFORE normalization so `../repositories/...`,
/// `objects/info/alternates`, `config`, and `hooks/` are strictly rejected.
///
/// Allowed paths under `repositories/<repo>/`:
/// - `HEAD`, `packed-refs`, `shallow`
/// - `objects/[0-9a-f]{2}/[0-9a-f]{38}` (loose objects)
/// - `objects/pack/pack-[0-9a-f]{40}.(pack|idx|rev)` and `objects/pack/multi-pack-index`
/// - `refs/<safe_ref_segments...>`
/// - Intermediate directories (`repositories`, `repositories/<repo>`, `objects`, `objects/pack`,
///   `objects/[0-9a-f]{2}`, `refs`, `refs/...`)
pub fn normalize_and_validate_bare_repo_member(raw_name: &str) -> Option<String> {
    if raw_name.is_empty()
        || raw_name.contains('\0')
        || raw_name.starts_with('/')
        || raw_name.starts_with('\\')
        || raw_name.contains('\\')
    {
        return None;
    }
    if raw_name.split('/').any(|seg| seg == "..") {
        return None;
    }

    let mut norm = raw_name;
    while let Some(rest) = norm.strip_prefix("./") {
        norm = rest;
    }
    let norm = norm.trim_end_matches('/');
    if norm.is_empty() {
        return None;
    }
    if norm == "repositories" {
        return Some("repositories".to_string());
    }

    let parts: Vec<&str> = norm.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return None;
    }
    if parts[0] != "repositories" || parts.len() < 2 {
        return None;
    }
    if !is_valid_bare_repo_dir_name(parts[1]) {
        return None;
    }
    if parts.len() == 2 {
        return Some(norm.to_string());
    }
    if parts.iter().any(|p| {
        matches!(
            *p,
            ".git" | "checkouts" | "artifacts" | "hooks" | "modules" | "workspace-state.json"
        )
    }) {
        return None;
    }

    match parts[2] {
        "HEAD" | "packed-refs" | "shallow" if parts.len() == 3 => Some(norm.to_string()),
        "objects" => match parts.len() {
            3 => Some(norm.to_string()),
            4 if parts[3] == "pack" || is_lower_hex_len(parts[3], 2) => Some(norm.to_string()),
            5 if is_lower_hex_len(parts[3], 2) && is_lower_hex_len(parts[4], 38) => {
                Some(norm.to_string())
            }
            5 if parts[3] == "pack" && is_valid_git_pack_filename(parts[4]) => {
                Some(norm.to_string())
            }
            _ => None,
        },
        "refs" => {
            if parts.len() == 3 || parts[3..].iter().all(|s| is_valid_bare_ref_segment(s)) {
                Some(norm.to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// True when `norm` (already accepted by [`normalize_and_validate_bare_repo_member`]) is a valid
/// regular-file leaf path rather than a directory-only prefix like `objects/ab` or `objects/pack`.
pub(super) fn is_valid_bare_repo_regular_file(norm: &str) -> bool {
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.len() < 3 {
        return false;
    }
    match parts[2] {
        "HEAD" | "packed-refs" | "shallow" => parts.len() == 3,
        "objects" => parts.len() == 5,
        "refs" => parts.len() >= 4,
        _ => false,
    }
}

/// Synthesize a safe static bare git `config` containing ONLY minimal core settings and an
/// optional validated `[remote "origin"]` section (matching Xcode/SwiftPM mirror bare repos,
/// with zero hooks, zero credentials, zero `fsmonitor`, and `core.symlinks = false`).
pub(super) fn synthesize_bare_git_config(remote_url: Option<&str>) -> String {
    let mut cfg = String::from(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n\tsymlinks = false\n",
    );
    if let Some(url) = remote_url {
        cfg.push_str("[remote \"origin\"]\n\turl = ");
        cfg.push_str(url);
        cfg.push_str("\n\tfetch = +refs/*:refs/*\n\tmirror = true\n");
    }
    cfg
}

fn verify_no_symlinks_under(dir: &Path) -> Result<()> {
    for ent in fs::read_dir(dir).with_context(|| format!("scanning {}", dir.display()))? {
        let ent = ent?;
        let p = ent.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlink '{}' in restored bare repository",
                p.display()
            );
        }
        if meta.is_dir() {
            verify_no_symlinks_under(&p)?;
        }
    }
    Ok(())
}

struct SyncGitOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

fn read_sync_pipe_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = (&mut reader).take(max_bytes as u64).read_to_end(&mut buf);
    buf
}

#[cfg(unix)]
fn wait_until_exit_nowait(pid: u32) {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            break;
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
}

/// Run a hardened read-only `git --git-dir <repo_path>` command with `env_clear()`,
/// `GIT_CEILING_DIRECTORIES`, its own process group, single-thread reaping, and a hard timeout.
fn run_hardened_git_verify(
    repo_path: &Path,
    repos_root: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<SyncGitOutput> {
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CEILING_DIRECTORIES", repos_root)
        .args([
            "--git-dir",
            repo_path
                .to_str()
                .context("bare repository path is not valid UTF-8")?,
            "-c",
            "core.symlinks=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().context("spawning git verification command")?;
    let pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    // Gate reaping so a timeout signal can target the unreaped process group without PID-reuse race.
    let live_pid: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(Some(pid)));
    let live_pid_reaper = Arc::clone(&live_pid);
    let (tx, rx) = mpsc::channel();

    let reaper = std::thread::spawn(move || {
        let out_t = std::thread::spawn(move || {
            stdout_pipe
                .map(|r| read_sync_pipe_bounded(r, MAX_VERIFY_OUTPUT_BYTES))
                .unwrap_or_default()
        });
        let err_t = std::thread::spawn(move || {
            stderr_pipe
                .map(|r| read_sync_pipe_bounded(r, MAX_VERIFY_OUTPUT_BYTES))
                .unwrap_or_default()
        });
        #[cfg(unix)]
        wait_until_exit_nowait(pid);
        if let Ok(mut guard) = live_pid_reaper.lock() {
            *guard = None;
        }
        let status = child.wait();
        let stdout = out_t.join().unwrap_or_default();
        let stderr = err_t.join().unwrap_or_default();
        let _ = tx.send((status, stdout, stderr));
    });

    match rx.recv_timeout(timeout) {
        Ok((status_res, stdout, stderr)) => {
            let _ = reaper.join();
            let status = status_res.context("waiting for git verification command")?;
            Ok(SyncGitOutput {
                success: status.success(),
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
            })
        }
        Err(_) => {
            #[cfg(unix)]
            {
                if let Ok(guard) = live_pid.lock()
                    && let Some(p) = *guard
                    && p > 0
                    && p <= i32::MAX as u32
                {
                    unsafe {
                        let _ = libc::killpg(p as libc::pid_t, libc::SIGKILL);
                    }
                }
            }
            let _ = reaper.join();
            bail!(
                "git verification command timed out after {}s in {}",
                timeout.as_secs(),
                repo_path.display()
            );
        }
    }
}

pub(super) fn verify_bare_repositories_with_expected(
    source_packages_dir: &Path,
    expected: &BTreeMap<String, ExpectedBareRepoPin>,
) -> Result<()> {
    if expected.is_empty() {
        bail!("Package.resolved yielded zero expected bare repositories");
    }
    let repos_root = source_packages_dir.join("repositories");
    let root_meta = fs::symlink_metadata(&repos_root)
        .with_context(|| format!("missing restored repositories dir {}", repos_root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!("restored repositories dir is not a real directory");
    }
    for (repo_dir, pin) in expected {
        let repo_path = repos_root.join(repo_dir);
        let meta = fs::symlink_metadata(&repo_path).with_context(|| {
            format!(
                "missing bare repository '{repo_dir}' for pinned revision {}",
                pin.revision
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!("bare repository '{repo_dir}' is not a real directory");
        }
        let head_meta = fs::symlink_metadata(repo_path.join("HEAD"))
            .with_context(|| format!("bare repository '{repo_dir}' missing HEAD"))?;
        if head_meta.file_type().is_symlink() || !head_meta.is_file() {
            bail!("bare repository '{repo_dir}' HEAD is not a regular file");
        }
        if fs::symlink_metadata(repo_path.join("hooks")).is_ok() {
            bail!("refusing bare repository '{repo_dir}' containing hooks/");
        }
        if fs::symlink_metadata(repo_path.join("objects/info")).is_ok() {
            bail!("refusing bare repository '{repo_dir}' containing objects/info/");
        }
        verify_no_symlinks_under(&repo_path)?;

        // 1. Full strict Git object-integrity verification (catches corrupt/truncated/poisoned objects).
        let fsck = run_hardened_git_verify(
            &repo_path,
            &repos_root,
            &["fsck", "--full", "--strict", "--no-dangling"],
            GIT_VERIFY_TIMEOUT,
        )
        .with_context(|| format!("running git fsck on bare repo '{repo_dir}'"))?;
        if !fsck.success {
            bail!(
                "bare repository '{repo_dir}' failed git fsck --full --strict: {}",
                fsck.stderr.trim()
            );
        }

        // 2. Verify exact pinned commit SHA resolves to a commit object in this repo.
        let commit_spec = format!("{}^{{commit}}", pin.revision);
        let rev = run_hardened_git_verify(
            &repo_path,
            &repos_root,
            &["rev-parse", "--verify", "--quiet", &commit_spec],
            GIT_VERIFY_TIMEOUT,
        )
        .with_context(|| {
            format!(
                "verifying commit {} in bare repo '{repo_dir}'",
                pin.revision
            )
        })?;
        if !rev.success {
            bail!(
                "bare repository '{repo_dir}' does not contain pinned commit {}",
                pin.revision
            );
        }
        let actual = rev.stdout.trim();
        if actual != pin.revision {
            bail!(
                "bare repository '{repo_dir}' resolved commit {actual}, expected {}",
                pin.revision
            );
        }
    }
    Ok(())
}

/// Verify that every remote source-control pin in `resolved_path` is strictly mapped, passes
/// `git fsck --full --strict`, and contains its exact pinned commit SHA inside
/// `<source_packages>/repositories/<repo_dir>` with zero hooks, `objects/info`, or symlinks.
pub fn verify_bare_repositories_against_pins(
    source_packages_dir: &Path,
    resolved_path: &Path,
) -> Result<()> {
    let raw = fs::read(resolved_path)
        .with_context(|| format!("reading Package.resolved at {}", resolved_path.display()))?;
    let expected = xcloom_cas::expected_bare_repo_pins(&raw)?;
    verify_bare_repositories_with_expected(source_packages_dir, &expected)
}

pub(super) fn extract_and_verify_with_expected(
    archive_path: &Path,
    dest_source_packages: &Path,
    expected: &BTreeMap<String, ExpectedBareRepoPin>,
    expected_sha256: Option<&str>,
    limits: &BareSpmArchiveLimits,
) -> Result<(usize, usize)> {
    if expected.is_empty() {
        bail!("refusing bare SPM verification with empty pin map");
    }
    if let Ok(meta) = fs::symlink_metadata(dest_source_packages)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        bail!(
            "refusing non-directory or symlink destination {}",
            dest_source_packages.display()
        );
    }
    fs::create_dir_all(dest_source_packages)?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let verify_stage =
        dest_source_packages.join(format!(".spm-bare-verify-{}-{seq}", std::process::id()));
    let mut guard = CleanupGuard::new(verify_stage.clone());
    let (repo_count, file_count) =
        extract_bare_repositories_archive(archive_path, &verify_stage, expected_sha256, limits)?;

    // Fail closed if the archive contains any repository directory outside `expected` pins:
    // otherwise a poisoned L1/remote archive could smuggle unverified repositories into
    // `SourcePackages/repositories/`.
    let staged_repos = verify_stage.join("repositories");
    for ent in fs::read_dir(&staged_repos)? {
        let ent = ent?;
        let Some(name_str) = ent.file_name().to_str().map(str::to_owned) else {
            bail!("refusing non-UTF-8 entry in staged repositories directory");
        };
        if !expected.contains_key(&name_str) {
            bail!(
                "refusing unexpected bare repository '{name_str}' not declared in Package.resolved"
            );
        }
    }

    // Synthesize sanitized `[remote "origin"]` bare configs matching SwiftPM/Xcode mirror layout
    // BEFORE running `git fsck` + commit verification, so the verified repos are exact final state.
    for (repo_dir, pin) in expected {
        let repo_path = staged_repos.join(repo_dir);
        if fs::symlink_metadata(&repo_path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            let cfg_path = repo_path.join("config");
            let mut cfg = open_file_create_nofollow(&cfg_path)?;
            cfg.write_all(synthesize_bare_git_config(Some(&pin.location)).as_bytes())?;
        }
    }

    verify_bare_repositories_with_expected(&verify_stage, expected)?;

    let final_repos = dest_source_packages.join("repositories");
    if let Ok(meta) = fs::symlink_metadata(&final_repos)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        bail!(
            "refusing symlink or non-directory repositories path {}",
            final_repos.display()
        );
    }
    fs::create_dir_all(&final_repos)?;
    for repo_dir in expected.keys() {
        let src_repo = staged_repos.join(repo_dir);
        let dst_repo = final_repos.join(repo_dir);
        if let Ok(existing_meta) = fs::symlink_metadata(&dst_repo) {
            if existing_meta.file_type().is_symlink() {
                fs::remove_file(&dst_repo)
                    .with_context(|| format!("removing stale symlink at {}", dst_repo.display()))?;
                fs::rename(&src_repo, &dst_repo).with_context(|| {
                    format!("committing verified bare repo {}", dst_repo.display())
                })?;
            } else {
                let backup =
                    final_repos.join(format!(".{repo_dir}.old-{}-{seq}", std::process::id()));
                let _ = fs::remove_dir_all(&backup);
                fs::rename(&dst_repo, &backup)?;
                if let Err(err) = fs::rename(&src_repo, &dst_repo) {
                    let _ = fs::rename(&backup, &dst_repo);
                    return Err(err).with_context(|| {
                        format!("committing verified bare repo {}", dst_repo.display())
                    });
                }
                let _ = fs::remove_dir_all(&backup);
            }
        } else {
            fs::rename(&src_repo, &dst_repo)
                .with_context(|| format!("committing verified bare repo {}", dst_repo.display()))?;
        }
    }
    let _ = fs::remove_dir_all(&verify_stage);
    guard.disarm();
    Ok((repo_count, file_count))
}

/// Extract a bare-`repositories/` archive into an isolated staging directory, synthesize safe
/// `[remote "origin"]` configs from `resolved_path`, run `git fsck --full --strict` + commit SHA
/// verification for every pin, and only then atomically publish into `<dest_source_packages>/repositories/`.
pub fn extract_and_verify_bare_repositories_archive(
    archive_path: &Path,
    dest_source_packages: &Path,
    resolved_path: &Path,
    expected_sha256: Option<&str>,
    limits: &BareSpmArchiveLimits,
) -> Result<(usize, usize)> {
    let raw = fs::read(resolved_path)
        .with_context(|| format!("reading Package.resolved at {}", resolved_path.display()))?;
    let expected = xcloom_cas::expected_bare_repo_pins(&raw)?;
    extract_and_verify_with_expected(
        archive_path,
        dest_source_packages,
        &expected,
        expected_sha256,
        limits,
    )
}

/// Test-only variant accepting loopback `http://127.0.0.1:<port>/...` pins for hermetic T1 oracle
/// tests (this crate's and the remote runner's).
#[cfg(feature = "oracle-tests")]
#[doc(hidden)]
pub fn extract_and_verify_bare_repositories_archive_loopback_test(
    archive_path: &Path,
    dest_source_packages: &Path,
    resolved_path: &Path,
    expected_sha256: Option<&str>,
    limits: &BareSpmArchiveLimits,
) -> Result<(usize, usize)> {
    let raw = fs::read(resolved_path)
        .with_context(|| format!("reading Package.resolved at {}", resolved_path.display()))?;
    let expected = xcloom_cas::expected_bare_repo_pins_loopback_test(&raw)?;
    extract_and_verify_with_expected(
        archive_path,
        dest_source_packages,
        &expected,
        expected_sha256,
        limits,
    )
}
