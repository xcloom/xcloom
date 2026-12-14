//! Process-environment changes for tests.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Variables that name an XCLoom Cloud, a remote build host or remote CAS, or a token or slot for
/// one (read by `xcloom_core::config`, the CLI and the worker). [`EnvGuard::isolate_cloud`] unsets
/// them all.
pub const CLOUD_ENV_VARS: &[&str] = &[
    "XCLOOM_CLOUD_URL",
    "VELOX_CLOUD_URL",
    "XCLOOM_URL",
    "VELOX_URL",
    "XCLOOM_SERVER_URL",
    "XCLOOM_TOKEN",
    "VELOX_TOKEN",
    "XCLOOM_ADMIN_TOKEN",
    "VELOX_ADMIN_TOKEN",
    "XCLOOM_SLOT",
    "VELOX_SLOT",
    "XCLOOM_CONTEXT",
    "XCLOOM_SSH_HOST",
    "VELOX_SSH_HOST",
    "XCLOOM_REMOTE_CAS_URL",
    "XCLOOM_REMOTE_CAS_TOKEN",
    "VELOX_CONFIG",
];

/// The places the client reads cloud credentials and config from, each with a home-relative
/// default. [`EnvGuard::isolate_cloud`] points them into the test's own directory.
pub const CLOUD_CONFIG_PATH_VARS: &[&str] = &[
    "XCLOOM_CLOUD_CONFIG",
    "XCLOOM_CONFIG",
    "XCLOOM_CONFIG_DIR",
    "XDG_CONFIG_HOME",
];

/// Exclusive right to change the process environment, held for the life of one test.
///
/// Every variable changed through the guard is restored to its value from before the first
/// change when the guard drops (in reverse order, also when the test panics). Guards of one test
/// binary wait for each other, so the changes of two tests never interleave.
///
/// `std::env::set_var` and `std::env::remove_var` are `unsafe` because a concurrent read of the
/// environment from another thread is undefined behaviour on most platforms. The lock only
/// serializes writers that go through this guard: a test that holds it must not change the
/// environment while threads it started (a Tokio runtime, a server under test) read variables.
#[must_use = "dropping the guard restores the environment and releases the lock"]
pub struct EnvGuard {
    saved: Vec<(OsString, Option<OsString>)>,
    _lock: MutexGuard<'static, ()>,
}

impl EnvGuard {
    /// Take the environment lock without changing anything yet.
    pub fn new() -> Self {
        Self {
            saved: Vec::new(),
            _lock: ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner()),
        }
    }

    /// Take the lock and unset `keys`, so the test starts from a known environment.
    pub fn cleared(keys: &[&str]) -> Self {
        let mut guard = Self::new();
        for key in keys {
            guard.remove(key);
        }
        guard
    }

    /// Set `key` to `value` until the guard drops.
    pub fn set(&mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        self.save(key.as_ref());
        // SAFETY: this guard holds `ENV_LOCK`, so no other guard writes concurrently; see the
        // type-level contract for readers.
        unsafe { std::env::set_var(key, value) };
        self
    }

    /// Unset `key` until the guard drops.
    pub fn remove(&mut self, key: impl AsRef<OsStr>) -> &mut Self {
        self.save(key.as_ref());
        // SAFETY: as in `set`.
        unsafe { std::env::remove_var(key) };
        self
    }

    /// Set (`Some`) or unset (`None`) each variable in `vars`, in order.
    pub fn apply(&mut self, vars: &[(&str, Option<&str>)]) -> &mut Self {
        for &(key, value) in vars {
            match value {
                Some(v) => self.set(key, v),
                None => self.remove(key),
            };
        }
        self
    }

    /// Cut the test off from the developer's XCLoom Cloud setup, so nothing it runs can reach a
    /// real server with a real token: unset [`CLOUD_ENV_VARS`] and point
    /// [`CLOUD_CONFIG_PATH_VARS`] into `dir`, a directory the test owns and keeps free of config
    /// files. `XCLOOM_CLOUD_CONFIG` becomes `dir/cloud.json`, `XCLOOM_CONFIG`
    /// `dir/config/xcloom/config.json`, `XCLOOM_CONFIG_DIR` `dir/config/xcloom` and
    /// `XDG_CONFIG_HOME` `dir/config`. A test that needs a server sets `XCLOOM_CLOUD_URL` and
    /// `XCLOOM_TOKEN` afterwards.
    ///
    /// `HOME` stays as it is, so tests running in parallel never see it move. Every cloud reader
    /// checks one of these variables before falling back to a path under `HOME`: credentials
    /// (`~/.xcloom/cloud.json`), client config (`~/.config/xcloom/config.json`, and the legacy
    /// `~/.config/velox/config.json`, which is read only when `XCLOOM_CONFIG` is unset), and the
    /// tunnel host identity and trusted devices.
    pub fn isolate_cloud(&mut self, dir: &Path) -> &mut Self {
        for key in CLOUD_ENV_VARS {
            self.remove(key);
        }
        let config = dir.join("config");
        let xcloom = config.join("xcloom");
        self.set("XCLOOM_CLOUD_CONFIG", dir.join("cloud.json"))
            .set("XCLOOM_CONFIG", xcloom.join("config.json"))
            .set("XCLOOM_CONFIG_DIR", &xcloom)
            .set("XDG_CONFIG_HOME", &config)
    }

    fn save(&mut self, key: &OsStr) {
        if !self.saved.iter().any(|(k, _)| k == key) {
            self.saved.push((key.to_owned(), std::env::var_os(key)));
        }
    }
}

impl Default for EnvGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..).rev() {
            // SAFETY: as in `set`; the lock is released only after this loop.
            unsafe {
                match value {
                    Some(v) => std::env::set_var(&key, v),
                    None => std::env::remove_var(&key),
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "env_tests.rs"]
mod tests;
