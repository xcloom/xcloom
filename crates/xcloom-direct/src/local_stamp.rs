//! Metadata for local reuse only. Portable action keys use the content digest.
//! Restoring mtime after an in-place rewrite still changes Unix ctime.
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct LocalStamp {
    pub(crate) len: u64,
    pub(crate) mtime_sec: i64,
    pub(crate) mtime_nsec: u32,
    ino: u64,
    dev: u64,
    ctime_sec: i64,
    ctime_nsec: u32,
    mode: u32,
}

impl LocalStamp {
    pub(crate) fn file(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        meta.is_file().then(|| Self::new(&meta))
    }

    pub(crate) fn dir(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        meta.is_dir().then(|| Self::new(&meta))
    }

    #[cfg(unix)]
    pub(crate) fn new(meta: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec() as u32,
            ino: meta.ino(),
            dev: meta.dev(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec() as u32,
            mode: meta.mode(),
        }
    }

    #[cfg(not(unix))]
    pub(crate) fn new(meta: &fs::Metadata) -> Self {
        let time = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .unwrap_or_default();
        Self {
            len: meta.len(),
            mtime_sec: time.as_secs() as i64,
            mtime_nsec: time.subsec_nanos(),
            ino: 0,
            dev: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            mode: 0,
        }
    }

    // A whole-second change time can come from a coarse filesystem. Recheck bytes there.
    pub(crate) fn reusable(self) -> bool {
        self.ino != 0 && self.ctime_nsec != 0
    }

    pub(crate) fn bytes(self) -> [u8; 52] {
        let mut buf = [0; 52];
        buf[..8].copy_from_slice(&self.len.to_le_bytes());
        buf[8..16].copy_from_slice(&self.mtime_sec.to_le_bytes());
        buf[16..20].copy_from_slice(&self.mtime_nsec.to_le_bytes());
        buf[20..28].copy_from_slice(&self.ino.to_le_bytes());
        buf[28..36].copy_from_slice(&self.dev.to_le_bytes());
        buf[36..44].copy_from_slice(&self.ctime_sec.to_le_bytes());
        buf[44..48].copy_from_slice(&self.ctime_nsec.to_le_bytes());
        buf[48..].copy_from_slice(&self.mode.to_le_bytes());
        buf
    }

    pub(crate) fn read(buf: &mut &[u8]) -> Option<Self> {
        fn take<const N: usize>(buf: &mut &[u8]) -> Option<[u8; N]> {
            buf.split_off(..N)?.try_into().ok()
        }
        Some(Self {
            len: u64::from_le_bytes(take(buf)?),
            mtime_sec: i64::from_le_bytes(take(buf)?),
            mtime_nsec: u32::from_le_bytes(take(buf)?),
            ino: u64::from_le_bytes(take(buf)?),
            dev: u64::from_le_bytes(take(buf)?),
            ctime_sec: i64::from_le_bytes(take(buf)?),
            ctime_nsec: u32::from_le_bytes(take(buf)?),
            mode: u32::from_le_bytes(take(buf)?),
        })
    }
}
