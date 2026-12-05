//! Per-root lock that keeps garbage collection away from entries a build is reading.
//!
//! Every cache root has its own `<root>/.gc.lock`. A build takes it shared for each root it reads
//! (local and global roots can live under different parents, so one lock per parent would miss
//! one of them). The collector takes it exclusive without waiting and skips a busy root; it only
//! moves victims into `<root>/.trash` while it holds the lock and deletes them afterwards.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

/// Name of the lock file inside a cache root.
pub const GC_LOCK_NAME: &str = ".gc.lock";
/// Directory inside a cache root that holds entries the collector is about to delete.
pub const TRASH_DIR_NAME: &str = ".trash";

/// A held lock on one cache root; released on drop.
#[derive(Debug)]
pub struct GateGuard {
    file: File,
    root: PathBuf,
}

impl GateGuard {
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        unlock(&self.file);
    }
}

/// Shared locks on several roots, held together for a build.
#[derive(Debug, Default)]
pub struct ReadGuards(Vec<GateGuard>);

impl ReadGuards {
    /// Take the shared lock on each existing-or-creatable root in `roots` (duplicates and roots
    /// that cannot be created are skipped: a root that does not exist has nothing to collect).
    pub fn acquire<'a>(roots: impl IntoIterator<Item = &'a Path>) -> Self {
        let mut held: Vec<GateGuard> = Vec::new();
        for root in roots {
            if held.iter().any(|g| g.root == root) {
                continue;
            }
            if let Some(g) = shared(root) {
                held.push(g);
            }
        }
        Self(held)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Block until the shared lock on `root` is held. `None` when the lock file cannot be opened.
pub fn shared(root: &Path) -> Option<GateGuard> {
    let file = open_lock(root)?;
    lock(&file, false, true).then(|| GateGuard {
        file,
        root: root.to_path_buf(),
    })
}

/// Take the exclusive lock on `root` if nobody holds it. `None` when busy or unopenable.
pub fn try_exclusive(root: &Path) -> Option<GateGuard> {
    let file = open_lock(root)?;
    lock(&file, true, false).then(|| GateGuard {
        file,
        root: root.to_path_buf(),
    })
}

/// Name of the lock file, one per directory of entries, that serializes publishing and moving
/// aside the entries in it (the collector skips dot names that are not temporaries).
pub const PUBLISH_LOCK_NAME: &str = ".xcloom-publish.lock";

/// The exclusive publish lock of one entry directory; released on drop.
#[derive(Debug)]
pub struct PublishLock(File);

impl Drop for PublishLock {
    fn drop(&mut self) {
        unlock(&self.0);
    }
}

/// Block until the publish lock of `dir` is held.
pub fn publish_lock(dir: &Path) -> std::io::Result<PublishLock> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(PUBLISH_LOCK_NAME))?;
    if lock(&file, true, true) {
        Ok(PublishLock(file))
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// `<root>/.trash`, created on demand.
pub fn trash_dir(root: &Path) -> std::io::Result<PathBuf> {
    let dir = root.join(TRASH_DIR_NAME);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn open_lock(root: &Path) -> Option<File> {
    fs::create_dir_all(root).ok()?;
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join(GC_LOCK_NAME))
        .ok()
}

#[cfg(unix)]
fn lock(file: &File, exclusive: bool, wait: bool) -> bool {
    use std::os::unix::io::AsRawFd;
    let mut op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    if !wait {
        op |= libc::LOCK_NB;
    }
    loop {
        // SAFETY: `file` owns a valid descriptor for the duration of the call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return true;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

#[cfg(unix)]
fn unlock(file: &File) {
    use std::os::unix::io::AsRawFd;
    // SAFETY: as above.
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}

#[cfg(not(unix))]
fn lock(_file: &File, _exclusive: bool, _wait: bool) -> bool {
    true
}

#[cfg(not(unix))]
fn unlock(_file: &File) {}
