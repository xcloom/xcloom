//! Flushing state files to stable storage.

use std::fs::File;
use std::io;

/// `File::sync_all` for a written file or its parent directory, except in this crate's unit
/// tests.
///
/// On macOS `sync_all` is `F_FULLFSYNC`, which flushes the drive's whole write cache, and the
/// drive serves those flushes one at a time. Unit tests write only into temp dirs they delete, so
/// the flush protects nothing there, while tests flushing on eight threads queued behind each
/// other made the suite wait on the drive and pushed tunnel tests past their timeouts. The write,
/// rename and error handling around this call are the same in tests and in the shipped binary.
pub(crate) fn sync_to_disk(file: &File) -> io::Result<()> {
    xcloom_core::fs_safe::sync_to_disk(file)
}
