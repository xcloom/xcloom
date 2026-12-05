//! Detects that the `xcloom` executable was replaced (upgrade or reinstall) while a long-running
//! `xcloom mcp` server kept running the old code. The server records the executable's identity
//! at startup and compares it with one `stat` per tool call.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

/// Identity of a file on disk: a reinstall changes the inode (new file renamed into place) or,
/// for an in-place copy, the size or modification time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExeStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: Option<SystemTime>,
}

impl ExeStamp {
    pub(crate) fn of(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.modified().ok(),
        })
    }
}

/// The executable path and its identity when this server started.
static STARTUP: OnceLock<Option<(PathBuf, ExeStamp)>> = OnceLock::new();

/// Record the running executable. Called once when the stdio server starts.
pub(crate) fn record_startup() {
    STARTUP.get_or_init(|| {
        let path = std::env::current_exe().ok()?;
        let stamp = ExeStamp::of(&path)?;
        Some((path, stamp))
    });
}

/// Warning text when the file at `path` no longer matches `started`.
pub(crate) fn stale_warning(path: &Path, started: &ExeStamp) -> Option<String> {
    let now = ExeStamp::of(path);
    if now.as_ref() == Some(started) {
        return None;
    }
    let what = if now.is_none() {
        "was removed or moved"
    } else {
        "was replaced"
    };
    Some(format!(
        "the xcloom executable at {} {what} after this MCP server started (version {} still running); results may differ from the CLI. Restart the MCP server (reconnect it in the client) to load the new binary.",
        path.display(),
        env!("CARGO_PKG_VERSION")
    ))
}

/// Warning for the running server, if its executable changed on disk since startup.
pub(crate) fn current_warning() -> Option<String> {
    let (path, started) = STARTUP.get()?.as_ref()?;
    stale_warning(path, started)
}

#[cfg(test)]
#[path = "exe_stamp_tests.rs"]
mod tests;
