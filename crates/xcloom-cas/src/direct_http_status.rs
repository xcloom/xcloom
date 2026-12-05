//! Typed Direct-CAS failures that callers classify without parsing text.

use reqwest::StatusCode;

/// A Direct-CAS HTTP request that came back with a non-success status. It travels inside the
/// `anyhow` chain so callers can tell an auth refusal from a server error without parsing text.
#[derive(Debug, Clone)]
pub struct DirectCasHttpStatus {
    pub method: &'static str,
    pub url: String,
    pub status: StatusCode,
    pub body: String,
}

impl DirectCasHttpStatus {
    pub fn new(method: &'static str, url: &str, status: StatusCode, body: String) -> Self {
        Self {
            method,
            url: url.to_string(),
            status,
            body,
        }
    }
}

impl std::fmt::Display for DirectCasHttpStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} failed ({}): {}",
            self.method, self.url, self.status, self.body
        )
    }
}

impl std::error::Error for DirectCasHttpStatus {}

/// A Direct-CAS payload that arrived but did not decode or verify: not an `XCB1` frame (a
/// proxy's HTML page, for example), bad Zstd, or an envelope for another key. It shows the
/// original message and keeps the original cause, so only its type is new.
#[derive(Debug)]
pub struct DirectCasIntegrity(anyhow::Error);

impl DirectCasIntegrity {
    /// Mark `err` as an integrity failure.
    pub fn tag(err: anyhow::Error) -> anyhow::Error {
        anyhow::Error::new(Self(err))
    }
}

impl std::fmt::Display for DirectCasIntegrity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for DirectCasIntegrity {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.chain().nth(1)
    }
}
