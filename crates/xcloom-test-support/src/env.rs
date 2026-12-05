//! Process-environment changes for tests.

use std::ffi::{OsStr, OsString};
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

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
mod tests {
    use super::EnvGuard;

    #[test]
    fn drop_restores_the_first_saved_value_of_each_variable() {
        const SET: &str = "XCLOOM_TEST_SUPPORT_ENV_GUARD_SET";
        const UNSET: &str = "XCLOOM_TEST_SUPPORT_ENV_GUARD_UNSET";
        {
            let mut outer = EnvGuard::new();
            outer.set(SET, "before").remove(UNSET);
            drop(outer);
        }
        assert!(std::env::var_os(SET).is_none());

        let mut base = EnvGuard::new();
        base.set(SET, "before");
        drop(base);
        assert!(
            std::env::var_os(SET).is_none(),
            "first guard restores the unset state"
        );

        let mut env = EnvGuard::cleared(&[SET]);
        env.set(SET, "one")
            .set(SET, "two")
            .apply(&[(UNSET, Some("x")), (UNSET, None)]);
        assert_eq!(std::env::var(SET).as_deref(), Ok("two"));
        assert!(std::env::var_os(UNSET).is_none());
        drop(env);
        assert!(std::env::var_os(SET).is_none());
        assert!(std::env::var_os(UNSET).is_none());
    }
}
