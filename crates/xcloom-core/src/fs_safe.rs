//! Canonical OS filesystem safety primitives shared across XCLoom crates.
//!
//! Centralizes symlink rejection, root-confined path joining, canonical prefix resolution for
//! not-yet-created paths, atomic byte writes, APFS CoW clone-or-copy, and owner-safe `mtime`
//! updates so higher layers never duplicate subtle POSIX/macOS edge cases.

use anyhow::{bail, Context, Result};
use std::collections::hash_map::RandomState;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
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
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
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

#[cfg(test)]
#[path = "fs_safe_tests.rs"]
mod tests;
