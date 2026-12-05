//! Errors with a stable machine-readable code, for CLI `--json` envelopes and MCP results.

use std::fmt;

/// Every code this crate raises through [`SimError::err`].
pub const CODES: &[&str] = &[
    "unverified_transform",
    "ambiguous_selector",
    "occluded",
    "display_off",
    "usage_error",
    "daemon_request_timeout",
    "binary_upgraded",
    "device_busy",
];

/// An error the CLI reports as `{"error": {"code": <code>, ...}}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimError {
    pub code: String,
    pub message: String,
}

impl SimError {
    pub fn err(code: impl Into<String>, message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            code: code.into(),
            message: message.into(),
        })
    }

    /// The static form of `code` when it is one of [`CODES`], for codes that crossed a process
    /// boundary as text (the simulator daemon's responses).
    pub fn known_code(code: &str) -> Option<&'static str> {
        CODES.iter().copied().find(|c| *c == code)
    }

    /// The first `SimError` in `err`'s chain.
    pub fn find(err: &anyhow::Error) -> Option<&SimError> {
        err.chain().find_map(|e| e.downcast_ref::<SimError>())
    }
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SimError {}
