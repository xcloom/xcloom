//! Canonical iOS Simulator UDID validation and strongly-typed newtype.
//!
//! Unifies all simulator UDID checks across `xcloom-sim`, `xcloom-canvas`, and `xcloom-cli`
//! so shared-machine safety rules (rejecting empty strings, implicit `"booted"`, fuzzy names,
//! and path traversal) live in a single source of truth.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

/// Validated, canonical (trimmed, uppercase) explicit iOS Simulator UDID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SimUdid(String);

impl SimUdid {
    /// Validate an explicit CoreSimulator UDID (rejecting empty values, `"booted"`,
    /// fuzzy device names, and path traversal; requires at least 8 ASCII hex/hyphen chars).
    ///
    /// Returns the trimmed, canonical uppercase `SimUdid`.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = validate_explicit_sim_udid(raw)?;
        Ok(Self(trimmed.to_ascii_uppercase()))
    }

    /// Strictly validate a canonical hyphenated UUID (`8-4-4-4-12` hex digits, 36 chars),
    /// rejecting empty strings, `"booted"`, non-hyphenated UUIDs, and fuzzy device names.
    ///
    /// Returns the canonical uppercase `SimUdid`.
    pub fn parse_strict_uuid(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!(
                "simulator UDID is required; pass an explicit UUID from `xcrun simctl list devices`"
            );
        }
        if trimmed.eq_ignore_ascii_case("booted") {
            bail!("refusing implicit simulator alias \"booted\"; pass an explicit simulator UUID");
        }
        if !is_canonical_hyphenated_uuid(trimmed) {
            bail!(
                "invalid simulator UDID '{trimmed}'; expected canonical hyphenated UUID (8-4-4-4-12 hex)"
            );
        }
        Ok(Self(trimmed.to_ascii_uppercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl Deref for SimUdid {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SimUdid {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SimUdid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SimUdid {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for SimUdid {
    type Error = anyhow::Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

impl TryFrom<String> for SimUdid {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

fn is_canonical_hyphenated_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        let is_hyphen_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_hyphen_pos {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Validate an explicit CoreSimulator UDID and return a canonical uppercase [`SimUdid`].
pub fn validate_sim_udid(raw: &str) -> Result<SimUdid> {
    SimUdid::parse(raw)
}

/// Strictly validate a canonical hyphenated (`8-4-4-4-12`) simulator UUID and return a [`SimUdid`].
pub fn validate_strict_sim_udid(raw: &str) -> Result<SimUdid> {
    SimUdid::parse_strict_uuid(raw)
}

/// Validate an explicit simulator UUID for shared-machine-safe commands, returning the trimmed
/// borrowed slice.
///
/// Rejects empty values, implicit `"booted"`, leading `-` flags, non-UUID strings, and fuzzy
/// device names so a caller on a shared Mac can never accidentally target another project's
/// simulator or inject CLI options into `simctl`.
pub fn validate_explicit_sim_udid(udid: &str) -> Result<&str> {
    let trimmed = udid.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("booted") {
        bail!(
            "explicit simulator UUID is required via --udid <UUID>; implicit 'booted' is refused on shared machines"
        );
    }
    if trimmed.starts_with('-') || !is_canonical_hyphenated_uuid(trimmed) {
        bail!(
            "invalid simulator UDID '{trimmed}'; expected canonical hyphenated UUID (8-4-4-4-12 hex)"
        );
    }
    Ok(trimmed)
}

/// Validate a simulator UDID before using it in lockfile paths or `simctl` commands,
/// returning the canonical uppercase UUID string.
pub fn validate_lease_udid(udid: &str) -> Result<String> {
    validate_sim_udid(udid).map(SimUdid::into_inner)
}

/// Sanitize a simulator UDID (or synthetic test device identifier) into a safe `<key>.json`
/// filename without path separators or traversal.
pub(crate) fn sanitize_lease_filename(udid: &str) -> Result<String> {
    let trimmed = udid.trim();
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        bail!("invalid simulator UDID '{udid}'");
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if clean.is_empty() {
        bail!("invalid simulator UDID '{udid}'");
    }
    Ok(format!("{clean}.json"))
}

#[cfg(test)]
#[path = "udid_tests.rs"]
mod tests;
