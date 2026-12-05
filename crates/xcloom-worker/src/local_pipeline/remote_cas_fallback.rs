//! What a local build does when it cannot read the remote cache (`--remote-cas`).
//!
//! The remote cache only saves compile time; the build itself runs on this machine. So when the
//! cache cannot be reached (connection refused, DNS, timeout, a 5xx from a proxy), the build goes
//! on with the local cache and says so in one line. `--remote-cas-required` turns that into a
//! failure with code `remote_cache_unreachable`. A cache that answers and refuses (401, 403, a
//! bad manifest) is a configuration problem and fails as before, whatever the flag says.
//!
//! [`classify_remote_cas_read_error`] reads the error; [`decide_remote_cas_read_failure`] is the
//! pure table the build follows.

use std::fmt;

/// Why reading the remote cache failed, as far as the build's next step is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteCasReadFailure {
    /// Nothing answered, or the server said it is unavailable (5xx, 408, 429).
    Unreachable,
    /// The server answered and refused or sent something unusable.
    Refused,
}

/// What the build does after [`RemoteCasReadFailure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteCasReadDecision {
    /// Build with the local cache only, skip the push, print one note.
    BuildLocally,
    /// Stop with [`RemoteCacheUnreachable`] (`remote_cache_unreachable`).
    FailUnreachable,
    /// Stop with the original error.
    FailAsIs,
}

/// The fallback table. `required` is `--remote-cas-required`, or a cluster worker's
/// control-plane cache, which the build must not silently go without.
pub fn decide_remote_cas_read_failure(
    failure: RemoteCasReadFailure,
    required: bool,
) -> RemoteCasReadDecision {
    match (failure, required) {
        (RemoteCasReadFailure::Unreachable, false) => RemoteCasReadDecision::BuildLocally,
        (RemoteCasReadFailure::Unreachable, true) => RemoteCasReadDecision::FailUnreachable,
        (RemoteCasReadFailure::Refused, _) => RemoteCasReadDecision::FailAsIs,
    }
}

/// What follows a failed remote cache read: `Ok(note)` to build with the local cache and print
/// `note`, or the error that stops the build.
pub fn after_read_error(
    required: bool,
    base_url: &str,
    err: anyhow::Error,
) -> anyhow::Result<String> {
    let reason = remote_cas_failure_reason(&err);
    match decide_remote_cas_read_failure(classify_remote_cas_read_error(&err), required) {
        RemoteCasReadDecision::BuildLocally => Ok(remote_cas_fallback_note(base_url, &reason)),
        RemoteCasReadDecision::FailUnreachable => Err(anyhow::Error::new(RemoteCacheUnreachable {
            base_url: base_url.to_string(),
            reason,
        })),
        RemoteCasReadDecision::FailAsIs => Err(err),
    }
}

/// Classify an error from reading the remote cache (`prefetch_scopes`).
pub fn classify_remote_cas_read_error(err: &anyhow::Error) -> RemoteCasReadFailure {
    for cause in err.chain() {
        if let Some(status) = cause.downcast_ref::<xcloom_cas::direct_remote::DirectCasHttpStatus>()
        {
            let code = status.status.as_u16();
            return if status.status.is_server_error() || code == 408 || code == 429 {
                RemoteCasReadFailure::Unreachable
            } else {
                RemoteCasReadFailure::Refused
            };
        }
        if let Some(e) = cause.downcast_ref::<reqwest::Error>() {
            if e.is_connect() || e.is_timeout() || (e.is_request() && e.status().is_none()) {
                return RemoteCasReadFailure::Unreachable;
            }
            if e.status().is_some_and(|s| s.is_server_error()) {
                return RemoteCasReadFailure::Unreachable;
            }
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable
            )
        {
            return RemoteCasReadFailure::Unreachable;
        }
    }
    RemoteCasReadFailure::Refused
}

/// The shortest cause of `err` worth showing in one line: the innermost message, such as
/// `Connection refused (os error 61)` or `GET .../manifest/x failed (502 Bad Gateway): ...`,
/// clipped to 120 characters.
pub fn remote_cas_failure_reason(err: &anyhow::Error) -> String {
    let inner = err
        .chain()
        .last()
        .map(ToString::to_string)
        .unwrap_or_default();
    let line = inner.lines().next().unwrap_or("").trim();
    match line.char_indices().nth(120) {
        Some((i, _)) => format!("{}...", &line[..i]),
        None => line.to_string(),
    }
}

/// The one line a build prints when it went on without the remote cache.
pub fn remote_cas_fallback_note(base_url: &str, reason: &str) -> String {
    let text = format!("remote cache unreachable ({base_url}: {reason}), built locally");
    xcloom_core::redact::redact_url_userinfo(&text).into_owned()
}

/// `--remote-cas-required` and the remote cache could not be reached. The CLI reports it as
/// `remote_cache_unreachable`, once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteCacheUnreachable {
    pub base_url: String,
    pub reason: String,
}

impl RemoteCacheUnreachable {
    /// The first [`RemoteCacheUnreachable`] in `err`'s chain.
    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }
}

impl fmt::Display for RemoteCacheUnreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = format!(
            "remote cache unreachable ({}: {}); --remote-cas-required stops the build instead of building locally",
            self.base_url, self.reason
        );
        f.write_str(&xcloom_core::redact::redact_url_userinfo(&text))
    }
}

impl std::error::Error for RemoteCacheUnreachable {}

#[cfg(test)]
#[path = "remote_cas_fallback_tests.rs"]
mod tests;
