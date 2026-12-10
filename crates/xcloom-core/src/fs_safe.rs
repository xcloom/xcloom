//! Canonical OS filesystem safety primitives shared across XCLoom crates.
//!
//! Centralizes symlink rejection, root-confined path joining, canonical prefix resolution for
//! not-yet-created paths, atomic byte writes, APFS CoW clone-or-copy, owner-safe `mtime`
//! updates, and EINTR-safe advisory file locking ([`LockedFile`] + `lock_file_*`/`unlock_file`)
//! so higher layers never duplicate subtle POSIX/macOS edge cases.
//!
//! All workspace advisory file locks route through this module and explicitly unlock on drop; the
//! sole intentional exception that drops a locked [`File`] without calling [`unlock_file`] is
//! `process_guard::spec::acquire_watchdog_flock` (see [`unlock_file`]).

use anyhow::{bail, Context, Result};
use std::collections::hash_map::RandomState;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_nonce_u64() -> u64 {
    let mut h = RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u64(ATOMIC_WRITE_SEQ.load(Ordering::Relaxed));
    h.finish()
}

/// Lexically normalize `path` by collapsing `.` and `..` without touching the filesystem or
/// dereferencing symlinks.
///
/// For absolute paths, `..` above the root directory is discarded (`/a/../../b` -> `/b`, matching
/// POSIX). For relative paths, leading `..` components are preserved (`../foo` -> `../foo`).
pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::RootDir => {
                has_root = true;
                out.push(comp.as_os_str());
            }
            Component::Prefix(_) => {
                out.push(comp.as_os_str());
            }
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir) => {
                    // POSIX: `/..` resolves to `/`.
                }
                _ => {
                    if !has_root {
                        out.push(comp.as_os_str());
                    }
                }
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// On macOS, Apple's built-in root compatibility symlinks (`/var -> private/var`,
/// `/tmp -> private/tmp`, `/etc -> private/etc`) sit above user temp dirs such as
/// `tempfile::tempdir()`. Recognize only those exact system links so `reject_symlink_components`
/// stays strict everywhere else without rejecting every macOS temp path.
#[cfg(target_os = "macos")]
fn is_macos_system_root_symlink(path: &Path) -> bool {
    let expected_prefix = match path.to_str() {
        Some("/var") => "private/var",
        Some("/tmp") => "private/tmp",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    fs::read_link(path)
        .ok()
        .is_some_and(|target| target == Path::new(expected_prefix))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_system_root_symlink(_path: &Path) -> bool {
    false
}

/// Reject any existing symlink component along `path` (from outermost prefix down to the leaf).
///
/// Missing trailing components are allowed (e.g. a not-yet-created destination file) once every
/// existing ancestor has been verified not to be a symlink. Parent-directory traversals (`..`)
/// are rejected up front.
pub fn reject_symlink_components(path: &Path, label: &str) -> Result<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            bail!(
                "refusing {label} path '{}' containing parent traversal ('..')",
                path.display()
            );
        }
        cur.push(comp.as_os_str());
        if matches!(comp, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_macos_system_root_symlink(&cur) {
                    bail!(
                        "refusing symlink component '{}' in {label} path '{}'",
                        cur.display(),
                        path.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("inspecting {label} path component '{}'", cur.display())
                });
            }
        }
    }
    Ok(())
}

/// Resolve `path` by canonicalizing its deepest existing ancestor and appending any remaining
/// lexically normalized components.
///
/// Relative paths are anchored against `std::env::current_dir()`. This enables canonical
/// containment checks even before a target file or subdirectory has been created on disk.
pub fn resolve_canonical_prefix(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .with_context(|| format!("resolving current working directory for {}", path.display()))?
            .join(path)
    };
    let norm = lexical_normalize(&abs);
    let mut cur = norm.clone();
    let mut tail = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(&cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return Ok(out);
        }
        let Some(name) = cur.file_name().map(|s| s.to_os_string()) else {
            return Ok(norm);
        };
        tail.push(name);
        if !cur.pop() {
            return Ok(norm);
        }
    }
}

/// Join a strictly relative `Component::Normal`-only path `rel` under `root`, rejecting symlinks
/// at `root` and at every existing component below `root`, and verifying canonical containment
/// inside `root`.
///
/// Returns the canonicalized path strictly inside `fs::canonicalize(root)`.
pub fn confined_join(root: &Path, rel: &Path) -> Result<PathBuf> {
    if rel.is_absolute() {
        bail!(
            "refusing absolute relative path '{}' under root '{}'",
            rel.display(),
            root.display()
        );
    }

    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => segments.push(seg.to_os_string()),
            other => bail!(
                "refusing non-normal path component '{other:?}' in '{}' under root '{}'",
                rel.display(),
                root.display()
            ),
        }
    }
    if segments.is_empty() {
        bail!(
            "refusing empty relative path under root '{}'",
            root.display()
        );
    }

    let root_meta = fs::symlink_metadata(root)
        .with_context(|| format!("checking root directory '{}'", root.display()))?;
    if root_meta.file_type().is_symlink() {
        bail!(
            "refusing symlink root directory '{}' (no symlink traversal)",
            root.display()
        );
    }
    if !root_meta.file_type().is_dir() {
        bail!("root '{}' is not a directory", root.display());
    }

    let canon_root = fs::canonicalize(root)
        .with_context(|| format!("canonicalizing root '{}'", root.display()))?;

    let mut cur = canon_root.clone();
    for seg in &segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing symlink component '{}' under root '{}'",
                        cur.display(),
                        canon_root.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("inspecting path component '{}'", cur.display()));
            }
        }
    }

    let resolved = resolve_canonical_prefix(&cur)?;
    if !resolved.starts_with(&canon_root) || resolved == canon_root {
        bail!(
            "refusing path '{}' resolving to '{}' outside root '{}'",
            rel.display(),
            resolved.display(),
            canon_root.display()
        );
    }
    Ok(cur)
}

/// Flush `file` (or its parent directory) to stable storage via `File::sync_all`, skipping
/// `F_FULLFSYNC` under `cargo test` processes.
///
/// On macOS `File::sync_all` issues `F_FULLFSYNC`, draining the entire drive write cache
/// sequentially across the host. Unit and integration tests write only into ephemeral temp
/// directories, so flushing from parallel test threads serializes the workspace suite on storage
/// I/O without testing any behavioral invariant. Production binaries always execute `sync_all`.
pub fn sync_to_disk(file: &File) -> io::Result<()> {
    if crate::config::is_cargo_test_process() {
        return Ok(());
    }
    file.sync_all()
}

/// Flush `file`'s data to stable storage via `File::sync_data`, skipping the drive flush under
/// `cargo test` processes. Production binaries always execute `sync_data`.
pub fn sync_data_to_disk(file: &File) -> io::Result<()> {
    if crate::config::is_cargo_test_process() {
        return Ok(());
    }
    file.sync_data()
}

/// Atomically replace `path` with `bytes` via a unique sibling temp file and `fs::rename`,
/// cleaning up the temp file on any write or rename error.
///
/// Provides atomic replacement for concurrent readers on POSIX filesystems; does not call
/// `fsync`/`sync_all` (callers needing power-loss durability should sync explicitly).
/// Creates missing parent directories automatically and refuses to overwrite a symlink target.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!(
            "refusing atomic write over symlink target '{}'",
            path.display()
        );
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory '{}'", parent.display()))?;
    }
    let fname = path.file_name().ok_or_else(|| {
        anyhow::anyhow!(
            "atomic_write_bytes target '{}' has no filename",
            path.display()
        )
    })?;

    let mut chosen_tmp: Option<PathBuf> = None;
    let mut file: Option<File> = None;
    let mut last_exists_err: Option<io::Error> = None;
    for _ in 0..8 {
        let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = temp_nonce_u64();
        let mut tmp_name = OsString::from(".");
        tmp_name.push(fname);
        tmp_name.push(format!(".tmp.{}.{seq}.{nonce:016x}", std::process::id()));
        let candidate = parent.join(tmp_name);
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                chosen_tmp = Some(candidate);
                file = Some(f);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_exists_err = Some(err);
                continue;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("creating temp file '{}'", candidate.display()));
            }
        }
    }
    let (tmp, mut file) = match (chosen_tmp, file) {
        (Some(t), Some(f)) => (t, f),
        _ => {
            let err = last_exists_err
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "temp collision"));
            return Err(err).with_context(|| {
                format!("allocating unique temp file next to '{}'", path.display())
            });
        }
    };

    if let Err(err) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("writing temp file '{}'", tmp.display()));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| {
            format!(
                "atomically renaming '{}' -> '{}'",
                tmp.display(),
                path.display()
            )
        });
    }
    Ok(())
}

/// Write `bytes` to `path` with mode `0600` (on Unix) via a sibling `NamedTempFile`, `fsync`,
/// atomic rename, and parent-directory `fsync`. Creates missing parent directories and refuses
/// symlink targets.
pub fn write_private_bytes_atomic(path: &Path, bytes: &[u8], label: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    if let Ok(sm) = fs::symlink_metadata(path)
        && sm.file_type().is_symlink()
    {
        bail!(
            "refusing to overwrite symlinked {label} '{}'",
            path.display()
        );
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temp {label} in '{}'", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.flush()?;
    sync_to_disk(tmp.as_file())
        .with_context(|| format!("fsyncing {label} for '{}'", path.display()))?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("renaming {label} to '{}'", path.display()))?;
    if let Ok(df) = File::open(parent) {
        let _ = sync_to_disk(&df);
    }
    Ok(())
}

/// Serialize `val` as pretty JSON with a trailing newline and persist it atomically with `0600`
/// permissions and `fsync` via [`write_private_bytes_atomic`].
pub fn write_private_json_atomic_fsync(
    path: &Path,
    val: &impl serde::Serialize,
    label: &str,
) -> Result<()> {
    let mut body = serde_json::to_vec_pretty(val)?;
    body.push(b'\n');
    write_private_bytes_atomic(path, &body, label)
}

/// Create a brand-new regular file at `path` (never following symlinks, refusing pre-existing
/// entries) with `O_NOFOLLOW | O_CLOEXEC` and Unix permission `mode`, writing `bytes` atomically
/// with cleanup on write error.
pub fn create_new_file_nofollow(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts
        .open(path)
        .with_context(|| format!("creating private file '{}'", path.display()))?;
    if let Err(err) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err).with_context(|| format!("writing private file '{}'", path.display()));
    }
    Ok(())
}

/// Clone a regular file via macOS APFS `clonefile(2)` returning `Ok(true)` on a CoW hit, or fall
/// back to a regular-file copy (preserving file permissions) returning `Ok(false)`.
///
/// Both paths enforce identical safety invariants: `src` must be a non-symlink regular file, `dst`
/// must not already exist (preventing accidental deletion of an existing destination on error),
/// and any partially created `dst` created by this call is removed if copying or setting
/// permissions fails.
pub fn apfs_clone_or_copy(src: &Path, dst: &Path) -> Result<bool> {
    let src_meta = fs::symlink_metadata(src)
        .with_context(|| format!("inspecting source '{}'", src.display()))?;
    if src_meta.file_type().is_symlink() {
        bail!("refusing to clone/copy symlink source '{}'", src.display());
    }
    if !src_meta.file_type().is_file() {
        bail!(
            "refusing to clone/copy non-regular source '{}'",
            src.display()
        );
    }
    if fs::symlink_metadata(dst).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("destination '{}' already exists", dst.display()),
        ))
        .with_context(|| format!("cloning '{}' -> '{}'", src.display(), dst.display()));
    }

    match crate::fs_clone::try_apfs_clonefile_strict(src, dst) {
        Ok(true) => return Ok(true),
        Ok(false) => {}
        Err(err) if err.kind() == io::ErrorKind::InvalidInput => {
            return Err(err)
                .with_context(|| format!("cloning '{}' -> '{}'", src.display(), dst.display()));
        }
        Err(_) => {}
    }

    let mut src_opts = OpenOptions::new();
    src_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        src_opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut src_file = src_opts.open(src).with_context(|| {
        format!(
            "opening source '{}' without following symlinks",
            src.display()
        )
    })?;
    let perms = src_file
        .metadata()
        .with_context(|| format!("reading metadata of '{}'", src.display()))?
        .permissions();

    let mut dst_opts = OpenOptions::new();
    dst_opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        dst_opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut dst_file = dst_opts
        .open(dst)
        .with_context(|| format!("creating destination '{}'", dst.display()))?;

    let copy_res = (|| -> io::Result<()> {
        io::copy(&mut src_file, &mut dst_file)?;
        dst_file.set_permissions(perms)?;
        Ok(())
    })();
    drop(dst_file);

    if let Err(err) = copy_res {
        let _ = fs::remove_file(dst);
        return Err(err)
            .with_context(|| format!("copying '{}' -> '{}'", src.display(), dst.display()));
    }
    Ok(false)
}

/// Update `path`'s modification time without following symlinks, even when `path` is read-only
/// (`0444`/`0555`).
///
/// Uses an `O_RDONLY | O_NOFOLLOW` descriptor (`futimens(2)` succeeds for the file owner on
/// POSIX/macOS) with a temporary `chmod u+w` fallback on `PermissionDenied`, always restoring
/// original permissions.
pub fn set_mtime_owner_safe(path: &Path, mtime: SystemTime) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting '{}' before updating mtime", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to update mtime on symlink '{}'", path.display());
    }
    let mut ro_opts = OpenOptions::new();
    ro_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        ro_opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let res = ro_opts.open(path).and_then(|f| f.set_modified(mtime));
    match res {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let orig_meta = fs::symlink_metadata(path)
                    .with_context(|| format!("reading permissions on '{}'", path.display()))?;
                if orig_meta.file_type().is_symlink() {
                    bail!("refusing to chmod symlink '{}'", path.display());
                }
                let orig_perms = orig_meta.permissions();
                let writable = fs::Permissions::from_mode(orig_perms.mode() | 0o200);
                fs::set_permissions(path, writable)
                    .with_context(|| format!("temporarily adding u+w on '{}'", path.display()))?;
                let set_res = OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(path)
                    .and_then(|f| f.set_modified(mtime));
                let restore_res = fs::set_permissions(path, orig_perms);
                set_res.with_context(|| format!("setting mtime on '{}'", path.display()))?;
                restore_res
                    .with_context(|| format!("restoring permissions on '{}'", path.display()))?;
                Ok(())
            }
            #[cfg(not(unix))]
            {
                Err(err).with_context(|| format!("setting mtime on '{}'", path.display()))
            }
        }
        Err(err) => Err(err).with_context(|| format!("setting mtime on '{}'", path.display())),
    }
}

/// Writes `original` (the previous contents of `target`, a file inside `repo_root`) to a new
/// owner-only file `<repo_root>/.xcloom/backups/<path__with__underscores>.xcloom-backup-<nonce>`
/// and returns its path. Backups stay out of the working tree's commits whatever the repository's
/// `.gitignore` says: the backups directory carries its own `.gitignore` of `*`, so `git add -A`
/// cannot stage a copy of a file that holds secrets (such as `.claude/settings.local.json`).
/// Refuses a symlinked or non-directory `.xcloom` or `backups`, and a backups directory that
/// resolves outside the repository.
pub fn write_repo_backup(repo_root: &Path, target: &Path, original: &[u8]) -> Result<PathBuf> {
    let canon_repo = fs::canonicalize(repo_root)
        .with_context(|| format!("canonicalizing repo_root '{}'", repo_root.display()))?;
    let xcloom_dir = canon_repo.join(".xcloom");
    if let Ok(meta) = fs::symlink_metadata(&xcloom_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        bail!(
            "refusing backup under non-directory or symlink '{}'",
            xcloom_dir.display()
        );
    }
    let backups_dir = xcloom_dir.join("backups");
    if let Ok(meta) = fs::symlink_metadata(&backups_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        bail!(
            "refusing backup under non-directory or symlink '{}'",
            backups_dir.display()
        );
    }
    fs::create_dir_all(&backups_dir)
        .with_context(|| format!("creating backup directory '{}'", backups_dir.display()))?;
    let canon_backups = fs::canonicalize(&backups_dir).with_context(|| {
        format!(
            "canonicalizing backup directory '{}'",
            backups_dir.display()
        )
    })?;
    if !canon_backups.starts_with(&canon_repo) {
        bail!(
            "backup directory '{}' escapes repo_root '{}'",
            canon_backups.display(),
            canon_repo.display()
        );
    }
    // Only inside the repository: never create or rewrite a `.gitignore` anywhere else.
    ensure_backups_gitignore(&canon_backups.join(".gitignore"))?;

    let rel_slug = target
        .strip_prefix(&canon_repo)
        .ok()
        .map(|rel| {
            rel.components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("__")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string()
        });

    for _ in 0..16 {
        let mut nonce = [0u8; 6];
        rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut nonce)
            .expect("OS CSPRNG failed");
        let cand = canon_backups.join(format!("{rel_slug}.xcloom-backup-{}", hex::encode(nonce)));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        match opts.open(&cand) {
            Ok(mut f) => {
                f.write_all(original)?;
                sync_to_disk(&f)?;
                return Ok(cand);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "creating backup file '{}' for '{}'",
                        cand.display(),
                        target.display()
                    )
                });
            }
        }
    }
    bail!(
        "failed allocating unique backup path for '{}'",
        target.display()
    )
}

/// The backups directory's own `.gitignore`: exactly `*\n`, so nothing in it can be staged.
const BACKUPS_GITIGNORE: &[u8] = b"*\n";

/// Creates `path` holding [`BACKUPS_GITIGNORE`], or rewrites an existing regular file whose
/// contents differ (an edited or truncated file could let `git add -A` stage a backup).
/// One descriptor does it all: opened without following a symlink and without blocking (a FIFO
/// would otherwise hang the open or the read), then `fstat` must show a regular file before
/// anything is read or truncated. A symlink or any other non-file at `path` is refused.
fn ensure_backups_gitignore(path: &Path) -> Result<()> {
    use std::io::{Read, Seek};

    let not_a_file = || {
        anyhow::anyhow!(
            "refusing backup: '{}' is not a regular file, so backups could be staged by git",
            path.display()
        )
    };
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let mut f = match opts.open(path) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(not_a_file()),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    let meta = f
        .metadata()
        .with_context(|| format!("inspecting {}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(not_a_file());
    }
    let mut current = Vec::new();
    f.read_to_end(&mut current)
        .with_context(|| format!("reading {}", path.display()))?;
    if current == BACKUPS_GITIGNORE {
        return Ok(());
    }
    f.set_len(0)
        .and_then(|()| f.rewind())
        .and_then(|()| f.write_all(BACKUPS_GITIGNORE))
        .with_context(|| format!("writing {}", path.display()))
}

/// Largest `.xcscheme` file XCLoom reads. Xcode writes a few KiB; anything past this is not a
/// scheme Xcode produced and is rejected instead of read.
pub const MAX_SCHEME_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Why [`read_bounded_regular_bytes`] refused to read a file.
#[derive(Debug)]
pub enum BoundedReadError {
    /// The leaf entry is a symbolic link.
    Symlink,
    /// The leaf entry is a directory.
    Directory,
    /// The leaf entry is neither a regular file nor a directory (for example a FIFO or socket).
    NotRegularFile,
    /// The file size exceeds `limit` (`observed` is `Some` when reported by metadata up front).
    TooLarge { observed: Option<u64>, limit: u64 },
    /// The canonical path resolves outside `confine_root`.
    OutsideRoot,
    /// The entry changed type or `(dev, ino)` between metadata inspection and `open`.
    ChangedDuringRead,
    /// An OS I/O error inspecting, opening, or reading the file.
    Io(io::Error),
}

impl BoundedReadError {
    /// Format this refusal into a structured `anyhow::Error` for `kind` at `path`, optionally
    /// naming `confine_root` for [`Self::OutsideRoot`], appending a policy context suffix, and
    /// preserving any underlying `io::Error` in the chain.
    pub fn into_anyhow(
        self,
        kind: &str,
        path: &Path,
        confine_root: Option<&Path>,
        policy_context: Option<&str>,
    ) -> anyhow::Error {
        let suffix = match policy_context {
            Some(ctx) if !ctx.is_empty() => format!(" {ctx}"),
            _ => String::new(),
        };
        match self {
            Self::Symlink => {
                anyhow::anyhow!("refusing symlinked {kind} '{}'{}", path.display(), suffix)
            }
            Self::Directory | Self::NotRegularFile => {
                anyhow::anyhow!("refusing non-regular {kind} '{}'{}", path.display(), suffix)
            }
            Self::TooLarge {
                observed: Some(len),
                limit,
            } => anyhow::anyhow!(
                "refusing oversized {kind} '{}' ({len} bytes > {limit}){suffix}",
                path.display()
            ),
            Self::TooLarge {
                observed: None,
                limit,
            } => anyhow::anyhow!(
                "refusing oversized {kind} '{}' (> {limit} bytes){suffix}",
                path.display()
            ),
            Self::OutsideRoot => match confine_root {
                Some(root) => anyhow::anyhow!(
                    "refusing {kind} '{}' outside confined root '{}'{suffix}",
                    path.display(),
                    root.display()
                ),
                None => anyhow::anyhow!(
                    "refusing {kind} '{}' outside confined root{suffix}",
                    path.display()
                ),
            },
            Self::ChangedDuringRead => anyhow::anyhow!(
                "refusing {kind} '{}' that changed while being read{suffix}",
                path.display()
            ),
            Self::Io(e) => {
                anyhow::Error::new(e).context(format!("reading {kind} '{}'", path.display()))
            }
        }
    }

    /// Short path-free refusal reason for diagnostic summaries such as scheme guard entries.
    pub fn short_reason(&self) -> String {
        match self {
            Self::Symlink => "file is a symbolic link".to_string(),
            Self::Directory | Self::NotRegularFile => "file is not a regular file".to_string(),
            Self::TooLarge {
                observed: Some(len),
                limit,
            } => format!("file is {len} bytes, over the {limit}-byte limit"),
            Self::TooLarge {
                observed: None,
                limit,
            } => format!("file is over the {limit}-byte limit"),
            Self::OutsideRoot => "file lies outside the project root".to_string(),
            Self::ChangedDuringRead => "file changed while it was being read".to_string(),
            Self::Io(e) => format!("could not be read ({e})"),
        }
    }
}

/// Read at most `max_bytes` from a non-symlink regular file without following a leaf symlink or
/// blocking on a FIFO.
///
/// Checks leaf `symlink_metadata`, rejects symlinks, directories and non-regular files, verifies
/// canonical confinement strictly inside `confine_root` (normalizing an empty root to `"."` and
/// running before the size check so out-of-root paths do not leak byte sizes), enforces
/// `meta.len() <= max_bytes`, opens the file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on Unix,
/// confirms the opened descriptor still names the same regular file (`(dev, ino)` on Unix), and
/// caps the read at `max_bytes + 1` bytes.
pub fn read_bounded_regular_bytes(
    path: &Path,
    max_bytes: u64,
    confine_root: Option<&Path>,
) -> std::result::Result<Vec<u8>, BoundedReadError> {
    read_bounded_regular_bytes_with_metadata(path, max_bytes, confine_root).map(|(bytes, _)| bytes)
}

/// Open a non-symlink regular file confined inside `confine_root` (when given) without following
/// a leaf symlink or blocking on a FIFO, confirming post-open `(dev, ino)` identity and enforcing
/// an optional `max_bytes` upper bound.
pub fn open_bounded_regular_file(
    path: &Path,
    max_bytes: Option<u64>,
    confine_root: Option<&Path>,
) -> std::result::Result<(File, fs::Metadata), BoundedReadError> {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let meta = fs::symlink_metadata(path).map_err(BoundedReadError::Io)?;
    if meta.file_type().is_symlink() {
        return Err(BoundedReadError::Symlink);
    }
    if meta.is_dir() {
        return Err(BoundedReadError::Directory);
    }
    if !meta.is_file() {
        return Err(BoundedReadError::NotRegularFile);
    }
    if let Some(root) = confine_root {
        let effective_root = if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        };
        let canon_root =
            fs::canonicalize(effective_root).map_err(|_| BoundedReadError::OutsideRoot)?;
        let canon_file = match fs::canonicalize(path) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(BoundedReadError::ChangedDuringRead);
            }
            Err(e) => return Err(BoundedReadError::Io(e)),
        };
        if !canon_file.starts_with(&canon_root) || canon_file == canon_root {
            return Err(BoundedReadError::OutsideRoot);
        }
        #[cfg(unix)]
        {
            let canon_meta = fs::symlink_metadata(&canon_file).map_err(BoundedReadError::Io)?;
            if !canon_meta.is_file()
                || (canon_meta.dev(), canon_meta.ino()) != (meta.dev(), meta.ino())
            {
                return Err(BoundedReadError::ChangedDuringRead);
            }
        }
    }
    if let Some(limit) = max_bytes
        && meta.len() > limit
    {
        return Err(BoundedReadError::TooLarge {
            observed: Some(meta.len()),
            limit,
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let f = match opts.open(path) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENXIO)) => {
            return Err(BoundedReadError::ChangedDuringRead);
        }
        Err(e) => return Err(BoundedReadError::Io(e)),
    };
    let opened = f.metadata().map_err(BoundedReadError::Io)?;
    #[cfg(unix)]
    let identity_ok = opened.is_file() && (opened.dev(), opened.ino()) == (meta.dev(), meta.ino());
    #[cfg(not(unix))]
    let identity_ok = opened.is_file();
    if !identity_ok {
        return Err(BoundedReadError::ChangedDuringRead);
    }

    Ok((f, opened))
}

/// Like [`read_bounded_regular_bytes`], also returning the verified `fstat` [`fs::Metadata`] of
/// the exact file descriptor that was read so callers can record stat-hash stamps without a
/// second disk read or check-then-read TOCTOU window.
pub fn read_bounded_regular_bytes_with_metadata(
    path: &Path,
    max_bytes: u64,
    confine_root: Option<&Path>,
) -> std::result::Result<(Vec<u8>, fs::Metadata), BoundedReadError> {
    use std::io::Read;

    let (f, opened) = open_bounded_regular_file(path, Some(max_bytes), confine_root)?;
    let mut bytes = Vec::new();
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(BoundedReadError::Io)?;
    if bytes.len() as u64 > max_bytes {
        return Err(BoundedReadError::TooLarge {
            observed: None,
            limit: max_bytes,
        });
    }
    Ok((bytes, opened))
}

/// Read up to `prefix_len` bytes from a non-symlink regular file without loading the whole file
/// into memory. Rejects symlinks, FIFOs, devices, and directories.
pub fn read_bounded_regular_prefix(
    path: &Path,
    prefix_len: usize,
) -> std::result::Result<Vec<u8>, BoundedReadError> {
    use std::io::Read as _;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let meta = fs::symlink_metadata(path).map_err(BoundedReadError::Io)?;
    if meta.file_type().is_symlink() {
        return Err(BoundedReadError::Symlink);
    }
    if !meta.file_type().is_file() {
        return Err(BoundedReadError::NotRegularFile);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let f = match opts.open(path) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENXIO)) => {
            return Err(BoundedReadError::ChangedDuringRead);
        }
        Err(e) => return Err(BoundedReadError::Io(e)),
    };
    let opened = f.metadata().map_err(BoundedReadError::Io)?;
    #[cfg(unix)]
    let identity_ok = opened.is_file() && (opened.dev(), opened.ino()) == (meta.dev(), meta.ino());
    #[cfg(not(unix))]
    let identity_ok = opened.is_file();
    if !identity_ok {
        return Err(BoundedReadError::ChangedDuringRead);
    }
    let mut bytes = Vec::with_capacity(prefix_len.min(4096));
    f.take(prefix_len as u64)
        .read_to_end(&mut bytes)
        .map_err(BoundedReadError::Io)?;
    Ok(bytes)
}

/// Acquire an exclusive advisory file lock via [`File::lock`], retrying on `EINTR`.
pub fn lock_file_exclusive(file: &File) -> io::Result<()> {
    loop {
        match file.lock() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

/// Acquire a shared advisory file lock via [`File::lock_shared`], retrying on `EINTR`.
pub fn lock_file_shared(file: &File) -> io::Result<()> {
    loop {
        match file.lock_shared() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

/// Attempt a non-blocking exclusive advisory file lock via [`File::try_lock`], retrying on
/// `EINTR`.
///
/// Returns `Ok(true)` when acquired, `Ok(false)` on contention ([`TryLockError::WouldBlock`]), or
/// `Err(err)` on an underlying I/O error.
pub fn try_lock_file_exclusive(file: &File) -> io::Result<bool> {
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(true),
            Err(TryLockError::WouldBlock) => return Ok(false),
            Err(TryLockError::Error(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(TryLockError::Error(err)) => return Err(err),
        }
    }
}

/// Attempt a non-blocking shared advisory file lock via [`File::try_lock_shared`], retrying on
/// `EINTR`.
///
/// Returns `Ok(true)` when acquired, `Ok(false)` on contention ([`TryLockError::WouldBlock`]), or
/// `Err(err)` on an underlying I/O error.
pub fn try_lock_file_shared(file: &File) -> io::Result<bool> {
    loop {
        match file.try_lock_shared() {
            Ok(()) => return Ok(true),
            Err(TryLockError::WouldBlock) => return Ok(false),
            Err(TryLockError::Error(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(TryLockError::Error(err)) => return Err(err),
        }
    }
}

/// Explicitly release an advisory file lock via [`File::unlock`], retrying on `EINTR`.
///
/// Call this on every `Drop` and release path before dropping `File`: on Unix, closing an
/// `O_CLOEXEC` descriptor alone leaves the open-file-description lock held until any concurrently
/// `fork()`ed child reaches `exec()` or exits.
///
/// Intentional exception: `crate::process_guard::spec::acquire_watchdog_flock` returns a raw
/// locked `File` that is shared with the detached parent-death watchdog over the same open file
/// description so closing the parent's descriptor transfers continuous lock ownership to the
/// watchdog without unlocking it.
pub fn unlock_file(file: &File) {
    while let Err(err) = file.unlock() {
        if err.kind() != io::ErrorKind::Interrupted {
            break;
        }
    }
}

/// RAII guard holding an advisory file lock acquired via this module.
///
/// Explicitly calls [`unlock_file`] on [`Drop`] before closing the underlying [`File`], preventing
/// Unix fork-window lock retention across pre-`exec()` child processes.
#[derive(Debug)]
pub struct LockedFile(File);

impl LockedFile {
    /// Acquire a blocking exclusive advisory lock on `file` (retrying `EINTR`).
    pub fn lock_exclusive(file: File) -> io::Result<Self> {
        lock_file_exclusive(&file)?;
        Ok(Self(file))
    }

    /// Acquire a blocking shared advisory lock on `file` (retrying `EINTR`).
    pub fn lock_shared(file: File) -> io::Result<Self> {
        lock_file_shared(&file)?;
        Ok(Self(file))
    }

    /// Attempt a non-blocking exclusive advisory lock on `file` (retrying `EINTR`).
    ///
    /// Returns `Ok(Some(guard))` when acquired, `Ok(None)` on contention
    /// ([`TryLockError::WouldBlock`]), or `Err(err)` on an underlying I/O error.
    pub fn try_lock_exclusive(file: File) -> io::Result<Option<Self>> {
        if try_lock_file_exclusive(&file)? {
            Ok(Some(Self(file)))
        } else {
            Ok(None)
        }
    }

    /// Attempt a non-blocking shared advisory lock on `file` (retrying `EINTR`).
    ///
    /// Returns `Ok(Some(guard))` when acquired, `Ok(None)` on contention
    /// ([`TryLockError::WouldBlock`]), or `Err(err)` on an underlying I/O error.
    pub fn try_lock_shared(file: File) -> io::Result<Option<Self>> {
        if try_lock_file_shared(&file)? {
            Ok(Some(Self(file)))
        } else {
            Ok(None)
        }
    }

    /// Wrap a `file` whose advisory lock was already acquired via `try_lock_file_*` or
    /// `lock_file_*` so it is guaranteed to call [`unlock_file`] on drop.
    pub fn from_locked(file: File) -> Self {
        Self(file)
    }

    /// Borrow the locked [`File`].
    pub fn file(&self) -> &File {
        &self.0
    }

    /// Mutably borrow the locked [`File`].
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.0
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        unlock_file(&self.0);
    }
}

#[cfg(test)]
#[path = "fs_safe_tests.rs"]
mod tests;
