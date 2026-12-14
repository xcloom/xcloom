//! A cancellation flag shared between the thread that decides to stop work and the thread doing it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// A flag one thread sets to ask another to stop. Clones share the same flag; a fresh token is
/// never canceled until someone calls [`CancelToken::cancel`].
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
    #[cfg(unix)]
    watch_termination_signal: bool,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a token that also observes an active [`super::TerminationSignalGuard`] without
    /// affecting unrelated tokens (such as post-interrupt cleanup commands).
    #[cfg(unix)]
    pub(super) fn from_termination_signal_guard() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            watch_termination_signal: true,
        }
    }

    /// Ask the work holding this token (or a clone) to stop. Idempotent.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
    }

    pub fn is_canceled(&self) -> bool {
        if self.flag.load(Ordering::Acquire) {
            return true;
        }
        #[cfg(unix)]
        if self.watch_termination_signal && super::signals::signal_guard_caught_raw() {
            return true;
        }
        false
    }

    /// A cancellation point: `Err(`[`Canceled`]`)` naming `what` once the token is canceled.
    pub fn check(&self, what: &str) -> anyhow::Result<()> {
        if self.is_canceled() {
            return Err(anyhow::Error::new(Canceled {
                label: what.to_string(),
            }));
        }
        Ok(())
    }
}

/// The error a cancellation point or a canceled child wait returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canceled {
    pub label: String,
}

impl std::fmt::Display for Canceled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} canceled", self.label)
    }
}

impl std::error::Error for Canceled {}

impl Canceled {
    /// The cancellation in `err`'s chain, if any.
    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }
}

/// RAII drop guard that sets a shared cancellation flag (`true`) when dropped.
pub struct CancelOnDrop(pub Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}
