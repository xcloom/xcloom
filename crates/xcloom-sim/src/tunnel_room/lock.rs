//! The per-room lock (`<rooms_dir>/<room>.lock`, an exclusive `flock`) that serializes reads
//! and writes of one saved tunnel room's state across processes.

use super::state::sanitize_room_file_stem;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

pub(crate) struct RoomStateFileLock {
    room_id: String,
    _lock: xcloom_core::fs_safe::LockedFile,
}

impl RoomStateFileLock {
    fn acquire_blocking(room_id: String, lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(sm) = fs::symlink_metadata(lock_path)
            && sm.file_type().is_symlink()
        {
            bail!(
                "refusing symlinked tunnel lockfile '{}'",
                lock_path.display()
            );
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(lock_path)
            .with_context(|| format!("opening tunnel lockfile '{}'", lock_path.display()))?;
        let lock = xcloom_core::fs_safe::LockedFile::lock_exclusive(file)
            .with_context(|| format!("acquiring exclusive lock on '{}'", lock_path.display()))?;
        Ok(Self {
            room_id,
            _lock: lock,
        })
    }

    pub(crate) fn assert_room(&self, room_id: &str) {
        debug_assert_eq!(
            self.room_id, room_id,
            "held RoomStateFileLock for '{}' does not match target room '{room_id}'",
            self.room_id
        );
    }

    pub(crate) fn for_room_blocking(rooms_dir: &Path, room_id: &str) -> Result<Self> {
        let safe = sanitize_room_file_stem(room_id);
        if safe.is_empty() {
            bail!("invalid room_id '{room_id}'");
        }
        Self::acquire_blocking(room_id.to_string(), &rooms_dir.join(format!("{safe}.lock")))
    }

    pub(crate) async fn for_room(rooms_dir: &Path, room_id: &str) -> Result<Self> {
        let safe = sanitize_room_file_stem(room_id);
        if safe.is_empty() {
            bail!("invalid room_id '{room_id}'");
        }
        let lock_path = rooms_dir.join(format!("{safe}.lock"));
        let owned_room = room_id.to_string();
        tokio::task::spawn_blocking(move || Self::acquire_blocking(owned_room, &lock_path))
            .await
            .context("joining tunnel room lock task")?
    }
}
