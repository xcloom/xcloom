//! Strict `Package.resolved` (v2/v3) parsing, SSRF-safe pin validation, Apple SwiftPM
//! canonical bare-repo naming, and toolchain-independent `spm-v2` cache key derivation.
//!
//! Pure zero-I/O module shared between `xcloom-server` (for `@prepare` eligibility and
//! authoritative `spm-v2` promotion) and `xcloom-worker` (for Linux pure bare-`git`
//! preresolve and macOS `spm-v2` hydration). Never executes `Package.swift` or `swift`.

use anyhow::{bail, Context, Result};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

/// Maximum accepted `Package.resolved` file size for Linux `@prepare` (2 MiB).
pub const MAX_PACKAGE_RESOLVED_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of pins accepted in a single `Package.resolved` for Linux `@prepare`.
pub const MAX_PRERESOLVE_PINS: usize = 256;
/// Maximum length of a pin `location` URL.
pub const MAX_PIN_LOCATION_BYTES: usize = 2048;
/// R2 / local object-store prefix for toolchain-independent `spm-v2` caches.
pub const SPM_V2_OBJECT_PREFIX: &str = "spm-v2";

/// Default public Git hosting allowlist for the Linux bare-`git` SwiftPM pin fetch.
pub const DEFAULT_PRERESOLVE_GIT_HOSTS: &[&str] = &[
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "swift.org",
    "*.swift.org",
];

/// Control-plane and object-storage suffixes that MUST NEVER be added to the Git host allowlist.
const FORBIDDEN_GIT_ALLOWLIST_HOSTS: &[&str] =
    &["xcloom.dev", "r2.cloudflarestorage.com", "r2.dev"];

/// Validation policy for [`validate_package_resolved`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinValidationPolicy {
    /// Allowed host patterns (exact lowercase domain or `*.domain` wildcard).
    pub allowed_hosts: Vec<String>,
    /// Maximum allowed number of pins.
    pub max_pins: usize,
    /// Test-only escape hatch permitting `http://127.0.0.1:<port>/...` or
    /// `http://[::1]:<port>/...` loopback Git servers. Non-existent in production builds.
    #[cfg(any(test, feature = "test-support"))]
    allow_loopback_http: bool,
}

impl PinValidationPolicy {
    /// Strict production policy: HTTPS-only on port 443, public domain names only,
    /// default Git hosting allowlist, zero loopback/private/IP-literal URLs.
    pub fn strict() -> Self {
        Self {
            allowed_hosts: DEFAULT_PRERESOLVE_GIT_HOSTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_pins: MAX_PRERESOLVE_PINS,
            #[cfg(any(test, feature = "test-support"))]
            allow_loopback_http: false,
        }
    }

    /// Strict production policy with a caller-supplied host allowlist (normalized to lowercase).
    /// Fails closed if ANY entry is empty, malformed, private/internal, IP-literal, or targets
    /// a forbidden control-plane/storage domain (`xcloom.dev`, `r2.cloudflarestorage.com`).
    pub fn strict_with_hosts<I, S>(hosts: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let normalized = normalize_and_validate_preresolve_git_hosts(hosts)?;
        Ok(Self {
            allowed_hosts: normalized,
            max_pins: MAX_PRERESOLVE_PINS,
            #[cfg(any(test, feature = "test-support"))]
            allow_loopback_http: false,
        })
    }

    /// Parse a CSV host allowlist through the single canonical validator and return a strict policy.
    pub fn from_allowlist_csv(csv: &str) -> Result<Self> {
        let normalized = parse_preresolve_git_allowlist(csv)?;
        Ok(Self {
            allowed_hosts: normalized,
            max_pins: MAX_PRERESOLVE_PINS,
            #[cfg(any(test, feature = "test-support"))]
            allow_loopback_http: false,
        })
    }

    /// Loopback HTTP policy strictly for hermetic unit/integration tests using a local Git server.
    #[cfg(any(test, feature = "test-support"))]
    pub fn loopback_test() -> Self {
        Self {
            allowed_hosts: DEFAULT_PRERESOLVE_GIT_HOSTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_pins: MAX_PRERESOLVE_PINS,
            allow_loopback_http: true,
        }
    }

    fn allows_loopback_http(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.allow_loopback_http
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            false
        }
    }
}

/// Validate a single Git allowlist pattern (`github.com` or `*.swift.org`), rejecting malformed
/// domains, IP literals, private/internal suffixes, and control-plane/storage domains.
pub fn validate_preresolve_git_host_pattern(raw: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        bail!("empty host entry in SwiftPM preresolve allowlist");
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("invalid SwiftPM preresolve allowlist host pattern '{raw}'");
    }
    if !is_valid_host_pattern(&trimmed) {
        bail!("rejected invalid or private SwiftPM preresolve allowlist host '{raw}'");
    }
    let base = trimmed.strip_prefix("*.").unwrap_or(&trimmed);
    for forbidden in FORBIDDEN_GIT_ALLOWLIST_HOSTS {
        if base == *forbidden || base.ends_with(&format!(".{forbidden}")) {
            bail!("SwiftPM preresolve allowlist cannot include control-plane/storage host '{raw}'");
        }
    }
    Ok(trimmed)
}

/// Single canonical CSV parser for the SwiftPM egress allowlist variables
/// (`XCLOOM_SPM_EGRESS_ALLOWLIST` and the Linux host supervisor's equivalent).
/// Fails closed if the CSV is empty or if ANY entry is empty, malformed, private, IP-literal,
/// or targets a control-plane/storage domain.
pub fn parse_preresolve_git_allowlist(csv: &str) -> Result<Vec<String>> {
    if csv.trim().is_empty() {
        bail!("SwiftPM preresolve host allowlist must not be empty");
    }
    normalize_and_validate_preresolve_git_hosts(csv.split(','))
}

fn normalize_and_validate_preresolve_git_hosts<I, S>(hosts: I) -> Result<Vec<String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut normalized = Vec::new();
    for raw in hosts {
        let valid = validate_preresolve_git_host_pattern(raw.as_ref())?;
        if !normalized.contains(&valid) {
            normalized.push(valid);
        }
    }
    if normalized.is_empty() {
        bail!("SwiftPM preresolve host allowlist must contain at least one valid host");
    }
    Ok(normalized)
}

/// One validated remote Git pin from `Package.resolved` v2/v3.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StrictSpmPin {
    /// Lowercased, path-safe SwiftPM package identity.
    pub identity: String,
    /// Validated `https://` Git remote URL (trimmed, no userinfo/query/fragment).
    pub location: String,
    /// Canonical lowercase `host/path` without trailing `/` or `.git`.
    pub canonical_location: String,
    /// Apple SwiftPM `RepositoryManager::fileSystemIdentifier` directory name under `repositories/`.
    pub repo_dir: String,
    /// Strict 40-char lowercase hexadecimal Git commit SHA.
    pub revision: String,
    /// Optional validated semver tag string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional validated branch name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

/// Validated `Package.resolved` (v2/v3) ready for pure bare-`git` preresolve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedPackageResolved {
    /// `Package.resolved` schema version (`2` or `3`).
    pub version: u64,
    /// Raw SHA-256 hex digest of the input bytes.
    pub raw_sha256: String,
    /// Toolchain-independent 64-char hex digest of the normalized sorted pins (`spm-v2` key).
    pub normalized_pins_digest: String,
    /// Deterministically sorted, deduplicated remote source-control pins.
    pub pins: Vec<StrictSpmPin>,
}

/// Structured reason why the Linux bare-`git` SwiftPM pin fetch safely skipped a
/// `Package.resolved`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum SpmPinsSkipReason {
    Empty,
    Oversized { bytes: usize, max_bytes: usize },
    InvalidJson,
    UnsupportedSchemaVersion { version: Option<u64> },
    MissingPinsArray,
    TooManyPins { count: usize, max_pins: usize },
    NoRemotePins,
    UnsupportedPinKind { identity: String, kind: String },
    InvalidIdentity { index: usize },
    InvalidLocation { identity: String, reason: String },
    HostNotAllowlisted { identity: String, host: String },
    InvalidRevision { identity: String },
    InvalidRef { identity: String, field: String },
    ConflictingPin { identity: String },
    RepoDirCollision { repo_dir: String },
}

impl SpmPinsSkipReason {
    /// Machine-readable snake_case reason code for structured reports and metrics.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Empty => "empty_package_resolved",
            Self::Oversized { .. } => "oversized_package_resolved",
            Self::InvalidJson => "invalid_json",
            Self::UnsupportedSchemaVersion { .. } => "unsupported_schema_version",
            Self::MissingPinsArray => "missing_pins_array",
            Self::TooManyPins { .. } => "too_many_pins",
            Self::NoRemotePins => "no_remote_pins",
            Self::UnsupportedPinKind { .. } => "unsupported_pin_kind",
            Self::InvalidIdentity { .. } => "invalid_identity",
            Self::InvalidLocation { .. } => "invalid_location",
            Self::HostNotAllowlisted { .. } => "host_not_allowlisted",
            Self::InvalidRevision { .. } => "invalid_revision",
            Self::InvalidRef { .. } => "invalid_ref",
            Self::ConflictingPin { .. } => "conflicting_pin",
            Self::RepoDirCollision { .. } => "repo_dir_collision",
        }
    }
}

impl fmt::Display for SpmPinsSkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "Package.resolved is empty"),
            Self::Oversized { bytes, max_bytes } => {
                write!(f, "Package.resolved is {bytes} bytes (max {max_bytes})")
            }
            Self::InvalidJson => write!(f, "Package.resolved is not valid JSON"),
            Self::UnsupportedSchemaVersion { version } => match version {
                Some(v) => write!(
                    f,
                    "unsupported Package.resolved version {v} (expected 2 or 3)"
                ),
                None => write!(
                    f,
                    "Package.resolved missing integer version (expected 2 or 3)"
                ),
            },
            Self::MissingPinsArray => write!(f, "Package.resolved missing 'pins' array"),
            Self::TooManyPins { count, max_pins } => {
                write!(f, "Package.resolved has {count} pins (max {max_pins})")
            }
            Self::NoRemotePins => write!(f, "Package.resolved has zero pins"),
            Self::UnsupportedPinKind { identity, kind } => {
                write!(
                    f,
                    "pin '{identity}' has unsupported kind '{kind}' (only remoteSourceControl is allowed)"
                )
            }
            Self::InvalidIdentity { index } => {
                write!(f, "pin[{index}] has missing or unsafe identity")
            }
            Self::InvalidLocation { identity, reason } => {
                write!(f, "pin '{identity}' has invalid location: {reason}")
            }
            Self::HostNotAllowlisted { identity, host } => {
                write!(f, "pin '{identity}' host '{host}' is not allowlisted")
            }
            Self::InvalidRevision { identity } => {
                write!(
                    f,
                    "pin '{identity}' revision must be a 40-char lowercase hex commit SHA"
                )
            }
            Self::InvalidRef { identity, field } => {
                write!(f, "pin '{identity}' has unsafe git ref in '{field}'")
            }
            Self::ConflictingPin { identity } => {
                write!(
                    f,
                    "Package.resolved defines conflicting pins for '{identity}'"
                )
            }
            Self::RepoDirCollision { repo_dir } => {
                write!(
                    f,
                    "two distinct pins map to bare repo directory '{repo_dir}'"
                )
            }
        }
    }
}

/// Result of checking whether a `Package.resolved` file is eligible for the safe Linux
/// bare-`git` SwiftPM pin fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpmPinsEligibility {
    Eligible(ValidatedPackageResolved),
    Skipped {
        reason: SpmPinsSkipReason,
        detail: String,
    },
}

fn skipped(reason: SpmPinsSkipReason) -> SpmPinsEligibility {
    let detail = reason.to_string();
    SpmPinsEligibility::Skipped { reason, detail }
}

/// Return `true` when `s` is a valid 64-char lowercase hexadecimal SHA-256 digest (`spm-v2` key).
pub fn is_valid_pins_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Return `true` when `s` is a strict 40-char lowercase hexadecimal Git commit SHA.
pub fn is_strict_git_sha40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a SwiftPM pin `identity` for safe use as an identifier and directory component.
pub fn is_valid_pin_identity(identity: &str) -> bool {
    !identity.is_empty()
        && identity.len() <= 160
        && identity != "."
        && identity != ".."
        && !identity.contains("..")
        && !identity.starts_with('-')
        && !identity.starts_with('.')
        && identity
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Validate a bare repository directory name under `SourcePackages/repositories/`.
pub fn is_valid_bare_repo_dir_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 160
        && name != "."
        && name != ".."
        && !name.contains("..")
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Validate an optional `version` or `branch` ref component before passing to `git fetch` or `git update-ref`.
pub fn is_safe_git_ref_component(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 256
        || s.starts_with('-')
        || s.starts_with('/')
        || s.starts_with('.')
        || s.ends_with('/')
        || s.ends_with('.')
        || s.ends_with(".lock")
        || s.contains("..")
        || s.contains("//")
        || s.contains("@{")
        || s.contains("/.")
    {
        return false;
    }
    !s.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '~' | '^' | ':' | '\\' | '*' | '?' | '[' | '"')
    })
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_valid_public_domain_syntax(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || !host.contains('.')
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|l| is_valid_dns_label(l)) {
        return false;
    }
    // Reject obfuscated all-numeric / hex / octal IPv4 forms like `2130706433` or `0x7f.0.0.1`.
    let looks_numeric_ip = labels.iter().all(|l| {
        l.bytes().all(|b| b.is_ascii_digit())
            || l.strip_prefix("0x")
                .or_else(|| l.strip_prefix("0X"))
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    !looks_numeric_ip
}

fn is_forbidden_private_or_internal_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if matches!(
        h.as_str(),
        "localhost" | "metadata" | "instance-data" | "metadata.google.internal"
    ) {
        return true;
    }
    h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".localdomain")
        || h.ends_with(".arpa")
        || h.ends_with(".home.arpa")
        || h.ends_with(".intranet")
        || h.ends_with(".corp")
        || h.ends_with(".lan")
}

fn is_valid_host_pattern(pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        is_valid_public_domain_syntax(suffix) && !is_forbidden_private_or_internal_host(suffix)
    } else {
        is_valid_public_domain_syntax(pattern) && !is_forbidden_private_or_internal_host(pattern)
    }
}

/// Match a lowercase DNS hostname against a pattern (`"github.com"` or `"*.swift.org"`).
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    let pat = pattern.trim().to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        if let Some(prefix) = host.strip_suffix(suffix) {
            prefix.ends_with('.') && prefix.len() > 1
        } else {
            false
        }
    } else {
        host == pat
    }
}

fn parse_host_ip(host: &str) -> Option<IpAddr> {
    let stripped = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip = stripped.parse::<IpAddr>().ok()?;
    Some(match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    })
}

fn is_loopback_ip_host(url: &reqwest::Url) -> bool {
    url.host_str()
        .and_then(parse_host_ip)
        .is_some_and(|ip| ip.is_loopback())
}

/// Compute Apple SwiftPM `RepositoryManager::fileSystemIdentifier` and canonical `host/path`
/// from a validated `reqwest::Url` and `identity`.
///
/// Matches SwiftPM's `CanonicalPackageURL`: lowercase `{host}/{percent-decoded-path}` with
/// port/userinfo/query/fragment/trailing-`/`/`.git` stripped, suffixed with `_{scheme}`,
/// hashed with SHA-256[:8], appended to the original-case repository basename.
fn canonical_location_and_repo_dir(
    url: &reqwest::Url,
    host_lower: &str,
    decoded_segments: &[String],
    identity: &str,
) -> (String, String) {
    let scheme = url.scheme().to_ascii_lowercase();
    let mut segs: Vec<String> = decoded_segments.to_vec();
    if let Some(last) = segs.last_mut()
        && last.len() > 4
        && last[last.len() - 4..].eq_ignore_ascii_case(".git")
    {
        last.truncate(last.len() - 4);
    }
    let base = segs
        .last()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(identity);
    let canon_path = segs.join("/");
    let canonical_base = if canon_path.is_empty() {
        host_lower.to_string()
    } else {
        format!("{host_lower}/{canon_path}")
    };
    let canonical = canonical_base.to_lowercase();
    let swiftpm_key = format!("{canonical}_{scheme}");

    let mut clean_base: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
        .collect();
    clean_base = clean_base.trim_matches('.').to_string();
    if clean_base.is_empty() || clean_base.contains("..") || clean_base.starts_with('-') {
        clean_base = identity
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
            .take(64)
            .collect();
        clean_base = clean_base.trim_matches('.').to_string();
    }
    if clean_base.is_empty() || clean_base.contains("..") || clean_base.starts_with('-') {
        clean_base = "repo".to_string();
    }
    if clean_base.len() > 140 {
        clean_base.truncate(140);
    }

    let suffix = &hex::encode(Sha256::digest(swiftpm_key.as_bytes()))[..8];
    let mut repo_dir = format!("{clean_base}-{suffix}");
    if !is_valid_bare_repo_dir_name(&repo_dir) {
        repo_dir = format!("repo-{suffix}");
    }
    (canonical, repo_dir)
}

fn validate_raw_url_path_before_parse(location: &str) -> std::result::Result<(), String> {
    let Some((_scheme, after_scheme)) = location.split_once("://") else {
        return Err("URL missing scheme separator".to_string());
    };
    let Some((_authority, raw_path)) = after_scheme.split_once('/') else {
        return Err("URL missing path".to_string());
    };
    for raw_seg in raw_path.trim_end_matches('/').split('/') {
        if raw_seg.is_empty() {
            return Err("URL path contains empty segment".to_string());
        }
        if raw_seg == "." || raw_seg == ".." {
            return Err("URL path contains traversal segment".to_string());
        }
        let decoded = percent_decode_str(raw_seg)
            .decode_utf8()
            .map_err(|_| "URL path contains non-UTF-8 percent encoding".to_string())?;
        if decoded == "." || decoded == ".." {
            return Err("URL path contains encoded traversal segment".to_string());
        }
    }
    Ok(())
}

fn validate_and_decode_path_segments(
    url: &reqwest::Url,
) -> std::result::Result<Vec<String>, String> {
    let raw_path = url.path();
    let trimmed = raw_path.trim_matches('/');
    if trimmed.is_empty() {
        return Err("URL path must contain a repository path".to_string());
    }
    let mut out = Vec::new();
    for raw_seg in trimmed.split('/') {
        if raw_seg.is_empty() {
            return Err("URL path contains empty segment".to_string());
        }
        if raw_seg == "." || raw_seg == ".." {
            return Err("URL path contains traversal segment".to_string());
        }
        let decoded = percent_decode_str(raw_seg)
            .decode_utf8()
            .map_err(|_| "URL path contains non-UTF-8 percent encoding".to_string())?
            .into_owned();
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.starts_with('-')
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('\0')
            || decoded.chars().any(char::is_control)
        {
            return Err("URL path contains unsafe decoded segment".to_string());
        }
        out.push(decoded);
    }
    Ok(out)
}

/// Strictly parse and validate a `Package.resolved` (v2 or v3) payload for safe Linux
/// pure bare-`git` SwiftPM pin fetch. Never executes `Package.swift` or invokes `swift`.
pub fn validate_package_resolved(raw: &[u8], policy: &PinValidationPolicy) -> SpmPinsEligibility {
    if raw.is_empty() {
        return skipped(SpmPinsSkipReason::Empty);
    }
    if raw.len() > MAX_PACKAGE_RESOLVED_BYTES {
        return skipped(SpmPinsSkipReason::Oversized {
            bytes: raw.len(),
            max_bytes: MAX_PACKAGE_RESOLVED_BYTES,
        });
    }
    let raw_sha256 = hex::encode(Sha256::digest(raw));
    let root: Value = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(_) => return skipped(SpmPinsSkipReason::InvalidJson),
    };
    let Some(obj) = root.as_object() else {
        return skipped(SpmPinsSkipReason::InvalidJson);
    };
    let version = obj.get("version").and_then(Value::as_u64);
    if !matches!(version, Some(2 | 3)) {
        return skipped(SpmPinsSkipReason::UnsupportedSchemaVersion { version });
    }
    let version = version.unwrap_or(2);
    let Some(raw_pins) = obj.get("pins").and_then(Value::as_array) else {
        return skipped(SpmPinsSkipReason::MissingPinsArray);
    };
    if raw_pins.len() > policy.max_pins {
        return skipped(SpmPinsSkipReason::TooManyPins {
            count: raw_pins.len(),
            max_pins: policy.max_pins,
        });
    }
    if raw_pins.is_empty() {
        return skipped(SpmPinsSkipReason::NoRemotePins);
    }

    let mut by_identity: BTreeMap<String, StrictSpmPin> = BTreeMap::new();
    let mut by_repo_dir: BTreeMap<String, (String, String)> = BTreeMap::new();

    for (index, item) in raw_pins.iter().enumerate() {
        let Some(pin_obj) = item.as_object() else {
            return skipped(SpmPinsSkipReason::InvalidJson);
        };
        let Some(identity_raw) = pin_obj.get("identity").and_then(Value::as_str) else {
            return skipped(SpmPinsSkipReason::InvalidIdentity { index });
        };
        let identity = identity_raw.trim().to_ascii_lowercase();
        if !is_valid_pin_identity(&identity) {
            return skipped(SpmPinsSkipReason::InvalidIdentity { index });
        }

        let kind = pin_obj
            .get("kind")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if kind != "remoteSourceControl" {
            return skipped(SpmPinsSkipReason::UnsupportedPinKind {
                identity,
                kind: kind.to_string(),
            });
        }

        let Some(location_raw) = pin_obj.get("location").and_then(Value::as_str) else {
            return skipped(SpmPinsSkipReason::InvalidLocation {
                identity,
                reason: "missing location string".to_string(),
            });
        };
        let location = location_raw.trim();
        if location.is_empty()
            || location.len() > MAX_PIN_LOCATION_BYTES
            || location.contains('\\')
            || location.contains('"')
            || location
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return skipped(SpmPinsSkipReason::InvalidLocation {
                identity,
                reason: "empty, oversized, or contains disallowed characters".to_string(),
            });
        }
        if let Err(reason) = validate_raw_url_path_before_parse(location) {
            return skipped(SpmPinsSkipReason::InvalidLocation { identity, reason });
        }
        let parsed = match reqwest::Url::parse(location) {
            Ok(u) => u,
            Err(_) => {
                return skipped(SpmPinsSkipReason::InvalidLocation {
                    identity,
                    reason: "unparseable URL".to_string(),
                });
            }
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return skipped(SpmPinsSkipReason::InvalidLocation {
                identity,
                reason: "embedded userinfo/credentials are forbidden".to_string(),
            });
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return skipped(SpmPinsSkipReason::InvalidLocation {
                identity,
                reason: "query strings and fragments are forbidden".to_string(),
            });
        }

        let loopback_allowed = policy.allows_loopback_http()
            && parsed.scheme() == "http"
            && is_loopback_ip_host(&parsed);

        let host_lower = if loopback_allowed {
            let Some(h) = parsed.host_str() else {
                return skipped(SpmPinsSkipReason::InvalidLocation {
                    identity,
                    reason: "missing loopback host".to_string(),
                });
            };
            h.to_ascii_lowercase()
        } else {
            if parsed.scheme() != "https" {
                return skipped(SpmPinsSkipReason::InvalidLocation {
                    identity,
                    reason: format!("scheme '{}' is forbidden (expected https)", parsed.scheme()),
                });
            }
            if parsed.port().is_some_and(|p| p != 443) {
                return skipped(SpmPinsSkipReason::InvalidLocation {
                    identity,
                    reason: "non-443 ports are forbidden".to_string(),
                });
            }
            let Some(raw_host) = parsed.host_str() else {
                return skipped(SpmPinsSkipReason::InvalidLocation {
                    identity,
                    reason: "missing host".to_string(),
                });
            };
            if parse_host_ip(raw_host).is_some()
                || raw_host.starts_with('[')
                || raw_host.ends_with(']')
            {
                return skipped(SpmPinsSkipReason::InvalidLocation {
                    identity,
                    reason: "IP literal hosts are forbidden".to_string(),
                });
            }
            let domain = raw_host.to_ascii_lowercase();
            if !is_valid_public_domain_syntax(&domain) {
                return skipped(SpmPinsSkipReason::InvalidLocation {
                    identity,
                    reason: "invalid or non-public host syntax".to_string(),
                });
            }
            if is_forbidden_private_or_internal_host(&domain) {
                return skipped(SpmPinsSkipReason::InvalidLocation {
                    identity,
                    reason: format!("private/internal host '{domain}' is forbidden"),
                });
            }
            if !policy
                .allowed_hosts
                .iter()
                .any(|pat| host_matches_pattern(&domain, pat))
            {
                return skipped(SpmPinsSkipReason::HostNotAllowlisted {
                    identity,
                    host: domain,
                });
            }
            domain
        };

        let decoded_segments = match validate_and_decode_path_segments(&parsed) {
            Ok(s) => s,
            Err(reason) => {
                return skipped(SpmPinsSkipReason::InvalidLocation { identity, reason });
            }
        };

        let Some(state) = pin_obj.get("state").and_then(Value::as_object) else {
            return skipped(SpmPinsSkipReason::InvalidRevision { identity });
        };
        let Some(rev_raw) = state.get("revision").and_then(Value::as_str) else {
            return skipped(SpmPinsSkipReason::InvalidRevision { identity });
        };
        if !is_strict_git_sha40(rev_raw) {
            return skipped(SpmPinsSkipReason::InvalidRevision { identity });
        }
        let revision = rev_raw.to_string();

        let version_opt = match state.get("version") {
            None | Some(Value::Null) => None,
            Some(Value::String(v)) => {
                let t = v.trim();
                if !is_safe_git_ref_component(t) {
                    return skipped(SpmPinsSkipReason::InvalidRef {
                        identity,
                        field: "version".to_string(),
                    });
                }
                Some(t.to_string())
            }
            Some(_) => {
                return skipped(SpmPinsSkipReason::InvalidRef {
                    identity,
                    field: "version".to_string(),
                });
            }
        };

        let branch_opt = match state.get("branch") {
            None | Some(Value::Null) => None,
            Some(Value::String(b)) => {
                let t = b.trim();
                if !is_safe_git_ref_component(t) {
                    return skipped(SpmPinsSkipReason::InvalidRef {
                        identity,
                        field: "branch".to_string(),
                    });
                }
                Some(t.to_string())
            }
            Some(_) => {
                return skipped(SpmPinsSkipReason::InvalidRef {
                    identity,
                    field: "branch".to_string(),
                });
            }
        };

        let (canonical_location, repo_dir) =
            canonical_location_and_repo_dir(&parsed, &host_lower, &decoded_segments, &identity);

        let pin = StrictSpmPin {
            identity: identity.clone(),
            location: location.to_string(),
            canonical_location: canonical_location.clone(),
            repo_dir: repo_dir.clone(),
            revision: revision.clone(),
            version: version_opt,
            branch: branch_opt,
        };

        if let Some(prev) = by_identity.get(&identity) {
            if prev.canonical_location != pin.canonical_location || prev.revision != pin.revision {
                return skipped(SpmPinsSkipReason::ConflictingPin { identity });
            }
            continue;
        }
        if let Some((prev_loc, prev_rev)) = by_repo_dir.get(&repo_dir)
            && (prev_loc != &canonical_location || prev_rev != &revision)
        {
            return skipped(SpmPinsSkipReason::RepoDirCollision { repo_dir });
        }
        by_repo_dir.insert(repo_dir, (canonical_location, revision));
        by_identity.insert(identity, pin);
    }

    let mut pins: Vec<StrictSpmPin> = by_identity.into_values().collect();
    pins.sort();
    let normalized_pins_digest = compute_normalized_pins_digest(&pins);

    SpmPinsEligibility::Eligible(ValidatedPackageResolved {
        version,
        raw_sha256,
        normalized_pins_digest,
        pins,
    })
}

/// Compute the toolchain-independent 64-hex `spm-v2` digest from validated pins.
///
/// Keyed strictly by sorted unique `(identity, canonical_location, repo_dir, revision)` —
/// independent of Xcode build number, Swift version, iOS SDK version, pin JSON ordering,
/// `.git` suffix, or whitespace formatting, while keeping distinct `repo_dir` spellings
/// (e.g. `DemoPkg` vs `demopkg`) and schemes strictly separated.
pub fn compute_normalized_pins_digest(pins: &[StrictSpmPin]) -> String {
    compute_normalized_pins_digest_from_tuples(pins.iter().map(|p| {
        (
            p.identity.as_str(),
            p.canonical_location.as_str(),
            p.repo_dir.as_str(),
            p.revision.as_str(),
        )
    }))
}

fn compute_normalized_pins_digest_from_tuples<'a>(
    items: impl IntoIterator<Item = (&'a str, &'a str, &'a str, &'a str)>,
) -> String {
    let mut sorted: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    for (id, loc, repo_dir, rev) in items {
        sorted.insert((
            id.trim().to_ascii_lowercase(),
            loc.trim().to_lowercase(),
            repo_dir.trim().to_string(),
            rev.trim().to_ascii_lowercase(),
        ));
    }
    let mut h = Sha256::new();
    h.update(b"xcloom-spm-v2\0");
    for (id, loc, repo_dir, rev) in sorted {
        h.update(id.as_bytes());
        h.update(b"\0");
        h.update(loc.as_bytes());
        h.update(b"\0");
        h.update(repo_dir.as_bytes());
        h.update(b"\0");
        h.update(rev.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

/// Canonicalize any SwiftPM repository URL or SSH location into lowercase `host/path` without
/// credentials, default port, query, fragment, trailing `/`, or `.git`.
pub fn canonicalize_location_for_pins_digest(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(url) = reqwest::Url::parse(trimmed)
        && let Some(host) = url.host_str()
    {
        let host_lower = host.to_ascii_lowercase();
        let mut segs: Vec<String> = url
            .path()
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| percent_decode_str(s).decode_utf8_lossy().into_owned())
            .collect();
        if let Some(last) = segs.last_mut()
            && last.len() > 4
            && last[last.len() - 4..].eq_ignore_ascii_case(".git")
        {
            last.truncate(last.len() - 4);
        }
        let canon_path = segs.join("/");
        let combined = if canon_path.is_empty() {
            host_lower
        } else {
            format!("{host_lower}/{canon_path}")
        };
        return combined.to_lowercase();
    }
    crate::spm_scope::normalize_spm_location(trimmed)
}

/// One expected bare repository entry extracted strictly from `Package.resolved` v2/v3 so macOS
/// workers can verify every commit SHA, synthesize a safe `[remote "origin"]` git config, and
/// verify/present version tag refs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedBareRepoPin {
    pub identity: String,
    pub canonical_location: String,
    pub repo_dir: String,
    pub revision: String,
    /// Validated remote URL (no userinfo, query, fragment, quotes, or control chars).
    pub location: String,
    /// Optional validated `state.version` tag name.
    pub version: Option<String>,
}

fn parse_expected_bare_repo_pins_inner(
    raw: &[u8],
    allow_loopback_http: bool,
) -> Result<BTreeMap<String, ExpectedBareRepoPin>> {
    let root: Value = serde_json::from_slice(raw).context("parsing Package.resolved JSON")?;
    let Some(version) = root.get("version").and_then(Value::as_u64) else {
        bail!("Package.resolved missing integer version (expected v2 or v3 for spm-v2)");
    };
    if !matches!(version, 2 | 3) {
        bail!("Package.resolved version {version} is unsupported for spm-v2 (expected 2 or 3)");
    }
    let Some(arr) = root.get("pins").and_then(Value::as_array) else {
        bail!("Package.resolved missing 'pins' array");
    };
    if arr.is_empty() {
        bail!("Package.resolved declares zero pins");
    }

    let mut out: BTreeMap<String, ExpectedBareRepoPin> = BTreeMap::new();
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            bail!("Package.resolved pin[{idx}] is not a JSON object");
        };
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if kind != "remoteSourceControl" {
            bail!(
                "Package.resolved pin[{idx}] has unsupported kind '{kind}' (only remoteSourceControl is eligible for spm-v2)"
            );
        }
        let Some(identity_raw) = obj.get("identity").and_then(Value::as_str) else {
            bail!("Package.resolved pin[{idx}] missing identity");
        };
        let identity = identity_raw.trim().to_ascii_lowercase();
        if !is_valid_pin_identity(&identity) {
            bail!("Package.resolved pin[{idx}] has invalid identity");
        }
        let Some(loc_raw) = obj.get("location").and_then(Value::as_str) else {
            bail!("Package.resolved pin '{identity}' missing location");
        };
        let location = loc_raw.trim();
        if location.is_empty()
            || location.len() > MAX_PIN_LOCATION_BYTES
            || location.contains('\\')
            || location.contains('"')
            || location
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("Package.resolved pin '{identity}' has unsafe location characters");
        }
        if let Err(reason) = validate_raw_url_path_before_parse(location) {
            bail!("Package.resolved pin '{identity}' location invalid: {reason}");
        }
        let url = reqwest::Url::parse(location)
            .with_context(|| format!("parsing pin '{identity}' location URL"))?;
        if !url.username().is_empty() || url.password().is_some() {
            bail!("Package.resolved pin '{identity}' location must not contain credentials");
        }
        if url.query().is_some() || url.fragment().is_some() {
            bail!("Package.resolved pin '{identity}' location must not contain query/fragment");
        }
        let loopback_ok =
            allow_loopback_http && url.scheme() == "http" && is_loopback_ip_host(&url);
        if !loopback_ok {
            if url.scheme() != "https" {
                bail!(
                    "Package.resolved pin '{identity}' scheme '{}' is unsupported for spm-v2 (expected https)",
                    url.scheme()
                );
            }
            if url.port().is_some_and(|p| p != 443) {
                bail!("Package.resolved pin '{identity}' uses non-default HTTPS port");
            }
        }
        let Some(host) = url.host_str() else {
            bail!("Package.resolved pin '{identity}' missing host");
        };
        let host_lower = host.to_ascii_lowercase();
        let segs = validate_and_decode_path_segments(&url)
            .map_err(|reason| anyhow::anyhow!("pin '{identity}' invalid URL path: {reason}"))?;
        let Some(rev) = obj
            .get("state")
            .and_then(|s| s.get("revision"))
            .and_then(Value::as_str)
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .filter(|r| is_strict_git_sha40(r))
        else {
            bail!("Package.resolved pin '{identity}' missing strict 40-hex commit revision");
        };
        let version_opt = match obj
            .get("state")
            .and_then(|s| s.get("version"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => {
                if !is_safe_git_ref_component(v) {
                    bail!("Package.resolved pin '{identity}' has unsafe version tag '{v}'");
                }
                Some(v.to_string())
            }
            None => None,
        };
        let (canonical_location, repo_dir) =
            canonical_location_and_repo_dir(&url, &host_lower, &segs, &identity);
        let pin = ExpectedBareRepoPin {
            identity,
            canonical_location,
            repo_dir: repo_dir.clone(),
            revision: rev,
            location: location.to_string(),
            version: version_opt,
        };
        if let Some(prev) = out.get(&repo_dir)
            && (prev.revision != pin.revision || prev.canonical_location != pin.canonical_location)
        {
            bail!("Package.resolved has conflicting pins mapped to repo dir '{repo_dir}'");
        }
        out.insert(repo_dir, pin);
    }
    Ok(out)
}

/// Compute the toolchain-independent `spm-v2` pins digest from a `Package.resolved` (v2/v3)
/// containing strictly mapped `https://` `remoteSourceControl` pins with 40-hex commit revisions.
///
/// Returns `Ok(None)` for v1 lockfiles, empty pins, SSH/SCP pins, or any pin that cannot be
/// strictly mapped to an HTTPS `repo_dir` so callers fall back cleanly to `spm-v1` with zero
/// risk of cross-scheme or case-variant key collisions.
///
/// For any `Package.resolved` accepted by [`validate_package_resolved`] (strict policy), returns
/// the exact same 64-char hex digest as [`ValidatedPackageResolved::normalized_pins_digest`].
pub fn compute_package_resolved_pins_digest(raw: &[u8]) -> Result<Option<String>> {
    // Reject non-JSON loudly to preserve caller error semantics, then return `Ok(None)` when
    // the lockfile is not strictly mappable to `spm-v2` HTTPS pins.
    let _: Value = serde_json::from_slice(raw).context("parsing Package.resolved JSON")?;
    let Ok(pins) = parse_expected_bare_repo_pins_inner(raw, false) else {
        return Ok(None);
    };
    if pins.is_empty() {
        return Ok(None);
    }
    Ok(Some(compute_normalized_pins_digest_from_tuples(
        pins.values().map(|p| {
            (
                p.identity.as_str(),
                p.canonical_location.as_str(),
                p.repo_dir.as_str(),
                p.revision.as_str(),
            )
        }),
    )))
}

/// Extract strict `ExpectedBareRepoPin` metadata keyed by SwiftPM `repo_dir` for every pin in
/// `Package.resolved` v2/v3. Fails closed (`Err`) if the file is v1, empty, or contains ANY pin
/// that cannot be strictly mapped (SSH/non-HTTPS, non-40-hex revision, non-remote, conflicting).
pub fn expected_bare_repo_pins(raw: &[u8]) -> Result<BTreeMap<String, ExpectedBareRepoPin>> {
    parse_expected_bare_repo_pins_inner(raw, false)
}

/// Test-only variant of [`expected_bare_repo_pins`] permitting loopback `http://127.0.0.1:<port>/...`
/// Git servers for hermetic unit and oracle tests.
#[cfg(any(test, feature = "test-support"))]
pub fn expected_bare_repo_pins_loopback_test(
    raw: &[u8],
) -> Result<BTreeMap<String, ExpectedBareRepoPin>> {
    parse_expected_bare_repo_pins_inner(raw, true)
}

/// Extract `(repo_dir, revision)` pairs for every pin in `Package.resolved` v2/v3.
/// Fails closed (`Err`) if ANY pin cannot be strictly mapped or if the file has zero pins.
pub fn expected_bare_repo_revisions(raw: &[u8]) -> Result<BTreeMap<String, String>> {
    let pins = expected_bare_repo_pins(raw)?;
    Ok(pins
        .into_iter()
        .map(|(dir, pin)| (dir, pin.revision))
        .collect())
}

/// Select the build's authoritative `Package.resolved` path from a submitted manifest's relative
/// paths, matching `xcloom-worker`'s container selection precedence.
pub fn select_package_resolved_manifest_path<'a>(
    manifest_paths: impl IntoIterator<Item = &'a str>,
    workspace_hint: Option<&str>,
    project_hint: Option<&str>,
) -> Option<&'a str> {
    let paths: Vec<&'a str> = manifest_paths
        .into_iter()
        .map(|p| p.trim_start_matches("./"))
        .collect();

    if let Some(ws) = workspace_hint
        .map(|s| s.trim().trim_start_matches("./").trim_end_matches('/'))
        .filter(|s| !s.is_empty())
    {
        let target = format!("{ws}/xcshareddata/swiftpm/Package.resolved");
        if let Some(found) = paths.iter().copied().find(|p| *p == target) {
            return Some(found);
        }
    }
    if let Some(proj) = project_hint
        .map(|s| s.trim().trim_start_matches("./").trim_end_matches('/'))
        .filter(|s| !s.is_empty())
    {
        let target = format!("{proj}/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
        if let Some(found) = paths.iter().copied().find(|p| *p == target) {
            return Some(found);
        }
    }

    if let Some(root) = paths.iter().copied().find(|p| *p == "Package.resolved") {
        return Some(root);
    }

    let mut ws_matches: Vec<&'a str> = paths
        .iter()
        .copied()
        .filter(|p| {
            let parts: Vec<&str> = p.split('/').collect();
            parts.len() == 4
                && parts[0].ends_with(".xcworkspace")
                && parts[1] == "xcshareddata"
                && parts[2] == "swiftpm"
                && parts[3] == "Package.resolved"
        })
        .collect();
    ws_matches.sort_unstable();
    if let Some(first) = ws_matches.first().copied() {
        return Some(first);
    }

    let mut proj_matches: Vec<&'a str> = paths
        .iter()
        .copied()
        .filter(|p| {
            let parts: Vec<&str> = p.split('/').collect();
            parts.len() == 5
                && parts[0].ends_with(".xcodeproj")
                && parts[1] == "project.xcworkspace"
                && parts[2] == "xcshareddata"
                && parts[3] == "swiftpm"
                && parts[4] == "Package.resolved"
        })
        .collect();
    proj_matches.sort_unstable();
    proj_matches.first().copied()
}

#[cfg(test)]
#[path = "spm_pins_tests.rs"]
mod tests;
