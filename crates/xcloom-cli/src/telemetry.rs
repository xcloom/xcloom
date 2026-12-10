//! Transparent, opt-in anonymous CLI and MCP usage telemetry.
//!
//! Telemetry is disabled by default (`enabled: false`) everywhere, including interactive developer
//! machines and CI environments. Events are sent only after an explicit opt-in via
//! `xcloom telemetry on` (which persists `{"enabled": true, ...}` in
//! `~/.config/xcloom/telemetry.json`) or `XCLOOM_TELEMETRY=1`, and disable controls
//! (`DO_NOT_TRACK`, `XCLOOM_NO_TELEMETRY`, CI environment variables, and persisted
//! `"enabled": false` from `xcloom telemetry off`) always take precedence. This entire feature
//! lives in this single file so anyone auditing the source tree can verify every field collected,
//! every opt-in/disable check, and the exact network payload in one place.
//!
//! ## Opt-in and disable controls
//! - Default: disabled (`enabled: false`, opt-in). Fresh installs send zero network requests,
//!   print no stderr banner, and create no `~/.config/xcloom/telemetry.json` file.
//! - Opt in persistently: `xcloom telemetry on` writes `{"enabled": true, "consent_version": 2, ...}`
//!   to `~/.config/xcloom/telemetry.json` (`0600`). Legacy `telemetry.json` files auto-created by
//!   earlier opt-out releases without `consent_version: 2` remain disabled until explicit opt-in.
//! - Opt in transiently: set `XCLOOM_TELEMETRY=1` (or `true`/`yes`/`on`) when `telemetry.json` is
//!   absent or does not record an explicit disable (`"enabled": false`) and is valid/readable.
//! - Disable persistently: `xcloom telemetry off` writes `{"enabled": false, ...}` to
//!   `~/.config/xcloom/telemetry.json` (`0600`), which also blocks `XCLOOM_TELEMETRY=1`.
//! - Environment disable overrides: `DO_NOT_TRACK` (any non-empty value other than `"0"`),
//!   `XCLOOM_NO_TELEMETRY` (any non-empty value other than `"0"`), `XCLOOM_TELEMETRY=0|false|no|off`,
//!   and standard CI variables always disable telemetry immediately (including persisted opt-in).
//! - Fail-closed config errors: corrupt JSON, symlinks, non-regular files, unreadable files, or
//!   files over `64 KiB` disable telemetry unconditionally, even under `XCLOOM_TELEMETRY=1`.
//! - Read-only inspection: `xcloom telemetry status [--json]` never writes to disk.
//! - Direct Engine fallback investigation without telemetry: run
//!   `xcloom verify parity --redact-report <file>`.
//!
//! ## Local event log
//! Every event that is sent is also appended, as the same JSON line, to a local log under the
//! cache root (`<cache root>/telemetry/events.jsonl`, `0600`, at most [`LOCAL_LOG_MAX_BYTES`] across
//! the file and its one rotated predecessor) so users can read exactly what left the machine.
//! Nothing is written when telemetry is disabled.
//!
//! ## Hard privacy boundary
//! XCLoom NEVER collects source code, file paths, project/scheme/target names, bundle IDs,
//! Git URLs or commit hashes, environment variable values, certificates or Keychain data,
//! free-text CLI arguments, raw stderr/diagnostics, crash symbols, or client IP addresses.

use anyhow::{Context, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use xcloom_core::config::home_dir;
pub use xcloom_core::{generate_uuid_v4, is_valid_uuid_v4, EPHEMERAL_ENV_INSTALL_ID};

use crate::output::Output;
use crate::Commands;

/// Telemetry wire schema version.
pub const TELEMETRY_SCHEMA_VERSION: u32 = 1;

/// Consent version recorded by `xcloom telemetry on` under opt-in telemetry.
/// Legacy `telemetry.json` files auto-created by earlier opt-out releases omit this field and do
/// not count as explicit opt-in consent.
pub const OPT_IN_CONSENT_VERSION: u32 = 2;

/// Default ingestion endpoint (overridable via `XCLOOM_TELEMETRY_URL` for local E2E testing).
pub const DEFAULT_TELEMETRY_ENDPOINT: &str = "https://telemetry.xcloom.dev/v1/telemetry";

/// Bytes the detached sender reads from stdin (the serialized endpoint plus event).
pub const MAX_SENDER_PAYLOAD_BYTES: u64 = 4096;

/// Upper bound of the local event log: the live file is rotated at half of this, and one rotated
/// file is kept.
pub const LOCAL_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

/// Maximum byte size accepted when reading `~/.config/xcloom/telemetry.json` (`64 KiB`).
const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;

/// Local parity report command shown to users investigating Direct Engine fallbacks without
/// turning on telemetry.
pub const FALLBACK_PARITY_REPORT_CMD: &str = "xcloom verify parity --redact-report <file>";

/// Largest integer the ingestion edge accepts (`Number.MAX_SAFE_INTEGER`); larger values are
/// omitted rather than sent.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// Upper bound the edge accepts for count fields.
const MAX_COUNT: u64 = 1_000_000;

/// TCP/TLS connect timeout in milliseconds.
pub const TELEMETRY_CONNECT_TIMEOUT_MS: u64 = 150;

/// Total HTTP request and flush timeout budget in milliseconds.
pub const TELEMETRY_TOTAL_TIMEOUT_MS: u64 = 300;

/// Exact list of whitelisted fields sent in a telemetry event.
pub const COLLECTED_FIELDS: &[&str] = &[
    "schema_version",
    "install_id",
    "event_ts",
    "xcloom_version",
    "os",
    "os_version",
    "arch",
    "xcode_major",
    "is_ci",
    "invocation_surface",
    "command",
    "duration_ms",
    "exit_code",
    "error_code",
    "engine",
    "fallback_reason_code",
    "slim_mode",
    "remote_cas",
    "cas_hits",
    "cas_misses",
    "compile_ms",
    "link_ms",
    "assets_ms",
    "cas_pull_ms",
    "cas_push_ms",
    "cas_saved_recompute_ms",
    "pcm_outcome",
    "primary_buckets_built",
    "aux_dep_buckets_built",
    "swift_target_count_bucket",
    "bundle_sign_ms",
    "cas_hits_with_cost",
];

/// Hard privacy exclusions documented to users in `xcloom telemetry status`.
pub const NEVER_COLLECTED: &[&str] = &[
    "source code",
    "file paths",
    "project, scheme, or target names",
    "bundle IDs",
    "Git URLs or commit SHAs",
    "environment variable values",
    "certificates or Keychain items",
    "free-text CLI arguments or raw stderr",
    "crash symbols",
    "persisted client IP addresses",
];

/// CLI subcommands under `xcloom telemetry`.
#[derive(Subcommand, Clone, Debug)]
pub enum TelemetrySub {
    /// Show whether anonymous telemetry is enabled (read-only; never creates config files)
    Status {
        /// Print status as JSON
        #[arg(long)]
        json: bool,
    },
    /// Disable anonymous telemetry persistently (~/.config/xcloom/telemetry.json)
    Off {
        /// Print confirmation as JSON
        #[arg(long)]
        json: bool,
    },
    /// Enable anonymous telemetry persistently (~/.config/xcloom/telemetry.json)
    On {
        /// Print confirmation as JSON
        #[arg(long)]
        json: bool,
    },
}

/// Persisted telemetry preferences at `~/.config/xcloom/telemetry.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelemetryConfig {
    pub enabled: bool,
    #[serde(default)]
    pub install_id: String,
    #[serde(default)]
    pub notice_shown: bool,
    /// Set to `Some(OPT_IN_CONSENT_VERSION)` only when the user explicitly opts in via
    /// `xcloom telemetry on`. Absent on legacy opt-out files auto-created by older releases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_version: Option<u32>,
}

impl TelemetryConfig {
    /// Returns `true` only when the persisted config carries explicit opt-in consent
    /// (`enabled == true` with `consent_version >= Some(OPT_IN_CONSENT_VERSION)`).
    pub fn has_explicit_opt_in(&self) -> bool {
        self.enabled
            && self
                .consent_version
                .is_some_and(|v| v >= OPT_IN_CONSENT_VERSION)
    }
}

/// Read-only load outcome for `~/.config/xcloom/telemetry.json`.
/// Distinguishes a genuinely absent file (`Missing`) from any unreadable, symlinked,
/// non-regular, oversized, or malformed file (`Invalid`), which fails closed even under
/// `XCLOOM_TELEMETRY=1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigLoad {
    Missing,
    Loaded(TelemetryConfig),
    Invalid(String),
}

/// Strict whitelisted telemetry payload. Every field is either a constant, a local UUID v4
/// (persisted or [`EPHEMERAL_ENV_INSTALL_ID`]), a numeric metric, a normalized static command
/// name, or a fixed enum.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelemetryEvent {
    pub schema_version: u32,
    pub install_id: String,
    pub event_ts: u64,
    pub xcloom_version: String,
    pub os: String,
    pub os_version: String,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xcode_major: Option<u16>,
    pub is_ci: bool,
    pub invocation_surface: String,
    pub command: String,
    pub duration_ms: u64,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slim_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_cas: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cas_hits: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cas_misses: Option<u64>,
    #[serde(default, flatten)]
    pub perf: BuildPerf,
}

/// Build performance scalars, each read from a measured field of the build result. A field with
/// no measurement behind it is `None` and left out of the event; none is ever filled with `0`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildPerf {
    /// Direct engine phase timings (`phase_timings_ms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets_ms: Option<u64>,
    /// Remote CAS pull/push time, present only when a remote cache was used (`perf_audit.cas`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_pull_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_push_ms: Option<u64>,
    /// Recompute time saved by local cache hits whose seal recorded a producer cost; sent with
    /// `cas_hits_with_cost` and only when that count is non-zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_saved_recompute_ms: Option<u64>,
    /// `perf_audit.pcm.outcome`: `hit | warm | miss | disabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcm_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_buckets_built: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_dep_buckets_built: Option<u64>,
    /// Compiled plus cached Swift targets, bucketed: `1 | 2-5 | 6-20 | 21-50 | 51+`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swift_target_count_bucket: Option<String>,
    /// Direct engine bundle assembly plus code signing (`phase_timings_ms.bundle_sign_ms`). The
    /// engine does not time signing alone, so this is not sent as `sign_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_sign_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_hits_with_cost: Option<u64>,
}

/// Fixed-enum metadata captured during a CLI build or simulator boot for the active invocation.
#[derive(Debug, Clone, Default)]
pub struct TelemetryExtra {
    pub engine: Option<&'static str>,
    pub fallback_reason_code: Option<&'static str>,
    pub slim_mode: Option<&'static str>,
    pub remote_cas: Option<&'static str>,
    pub cas_hits: Option<u64>,
    pub cas_misses: Option<u64>,
    pub perf: BuildPerf,
}

impl TelemetryExtra {
    const EMPTY: Self = Self {
        engine: None,
        fallback_reason_code: None,
        slim_mode: None,
        remote_cas: None,
        cas_hits: None,
        cas_misses: None,
        perf: BuildPerf {
            compile_ms: None,
            link_ms: None,
            assets_ms: None,
            cas_pull_ms: None,
            cas_push_ms: None,
            cas_saved_recompute_ms: None,
            pcm_outcome: None,
            primary_buckets_built: None,
            aux_dep_buckets_built: None,
            swift_target_count_bucket: None,
            bundle_sign_ms: None,
            cas_hits_with_cost: None,
        },
    };
}

/// Active CLI invocation state for deferred exit reporting.
#[derive(Debug, Clone)]
struct ActiveCliRun {
    command: &'static str,
    started: Instant,
    install_id: String,
}

static ACTIVE_CLI_RUN: Mutex<Option<ActiveCliRun>> = Mutex::new(None);
static PENDING_MCP_TELEMETRY: AtomicUsize = AtomicUsize::new(0);
static MCP_TELEMETRY_DRAIN: OnceLock<Notify> = OnceLock::new();
static PROCESS_EXTRA: Mutex<TelemetryExtra> = Mutex::new(TelemetryExtra::EMPTY);

/// Path to `~/.config/xcloom/telemetry.json`.
pub fn telemetry_config_path() -> PathBuf {
    home_dir()
        .join(".config")
        .join("xcloom")
        .join("telemetry.json")
}

/// Path of the local event log, `<cache root>/telemetry/events.jsonl` (resolved by
/// [`xcloom_core::cache_root::cache_root`]).
pub fn local_log_path() -> PathBuf {
    xcloom_core::cache_root::cache_root()
        .join("telemetry")
        .join("events.jsonl")
}

/// Append `event` to the local event log as one line in one `O_APPEND` write (several xcloom
/// processes may append at once). Once the file reaches half of [`LOCAL_LOG_MAX_BYTES`] it is
/// renamed to `events.1.jsonl` under the directory's lock, replacing the older one.
pub fn append_local_log(path: &Path, event: &TelemetryEvent) -> Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .with_context(|| format!("{} has no parent", path.display()))?;
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    let full = |p: &Path| fs::metadata(p).is_ok_and(|m| m.len() >= LOCAL_LOG_MAX_BYTES / 2);
    if full(path) {
        let _lock = xcloom_core::cas_entry::gate::publish_lock(dir)
            .with_context(|| format!("lock {}", dir.display()))?;
        if full(path) {
            fs::rename(path, path.with_file_name("events.1.jsonl"))
                .with_context(|| format!("rotate {}", path.display()))?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    f.write_all(&line)
        .with_context(|| format!("append {}", path.display()))
}

/// True when `id` is a valid lowercase RFC 4122 UUID v4 suitable for persisting in
/// `~/.config/xcloom/telemetry.json` (never the shared [`EPHEMERAL_ENV_INSTALL_ID`] sentinel).
fn is_persisted_install_id(id: &str) -> bool {
    is_valid_uuid_v4(id) && id != EPHEMERAL_ENV_INSTALL_ID
}

/// True when an opt-out/disable environment variable is set to any non-empty value other than `"0"`.
fn is_disable_env_value(val: &str) -> bool {
    let trimmed = val.trim();
    !trimmed.is_empty() && trimmed != "0"
}

/// True when an opt-in environment variable is set to an explicit truthy value
/// (`1`, `true`, `yes`, or `on`).
fn is_enable_env_value(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed == "1"
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("on")
}

/// True when `XCLOOM_TELEMETRY` is set to an explicit falsy value
/// (`0`, `false`, `no`, or `off`, ASCII case-insensitive). Unset or empty is neutral.
fn is_explicit_telemetry_disable_value(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed == "0"
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("no")
        || trimmed.eq_ignore_ascii_case("off")
}

/// Snapshot of the three process-environment facts that govern telemetry enablement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TelemetryEnvFlags {
    /// Disable override variable name (`"DO_NOT_TRACK"`, `"XCLOOM_NO_TELEMETRY"`, or `"XCLOOM_TELEMETRY"`).
    pub disable_source: Option<&'static str>,
    /// Enable opt-in variable name (`"XCLOOM_TELEMETRY"`).
    pub enable_source: Option<&'static str>,
    /// True when any standard CI environment variable is active.
    pub is_ci: bool,
}

impl TelemetryEnvFlags {
    /// Classify raw environment variable values into [`TelemetryEnvFlags`] without reading
    /// process environment state.
    pub fn from_raw(
        xcloom_telemetry: Option<&str>,
        do_not_track: Option<&str>,
        xcloom_no_telemetry: Option<&str>,
        is_ci: bool,
    ) -> Self {
        let disable_source = if do_not_track.is_some_and(is_disable_env_value) {
            Some("DO_NOT_TRACK")
        } else if xcloom_no_telemetry.is_some_and(is_disable_env_value) {
            Some("XCLOOM_NO_TELEMETRY")
        } else if xcloom_telemetry.is_some_and(is_explicit_telemetry_disable_value) {
            Some("XCLOOM_TELEMETRY")
        } else {
            None
        };
        let enable_source = if xcloom_telemetry.is_some_and(is_enable_env_value) {
            Some("XCLOOM_TELEMETRY")
        } else {
            None
        };
        Self {
            disable_source,
            enable_source,
            is_ci,
        }
    }

    /// Read the three telemetry environment facts from the current process environment.
    pub fn from_process_env() -> Self {
        Self::from_raw(
            std::env::var("XCLOOM_TELEMETRY").ok().as_deref(),
            std::env::var("DO_NOT_TRACK").ok().as_deref(),
            std::env::var("XCLOOM_NO_TELEMETRY").ok().as_deref(),
            detect_is_ci(),
        )
    }
}

/// Returns `true` when running inside a standard CI environment.
/// Telemetry is disabled by default in CI environments.
pub fn detect_is_ci() -> bool {
    const CI_VARS: &[&str] = &[
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "BUILDKITE",
        "CIRCLECI",
        "BITRISE_IO",
        "TRAVIS",
        "JENKINS_URL",
        "TEAMCITY_VERSION",
        "TF_BUILD",
        "XCODE_CLOUD",
        "CI_XCODE_CLOUD",
    ];
    CI_VARS.iter().any(|key| {
        std::env::var(key).ok().is_some_and(|v| {
            let t = v.trim();
            !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
        })
    })
}

/// Effective ingestion endpoint (`XCLOOM_TELEMETRY_URL` override or default production URL).
pub fn telemetry_endpoint() -> String {
    std::env::var("XCLOOM_TELEMETRY_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_TELEMETRY_ENDPOINT.to_string())
}

/// Returns `true` when outbound telemetry HTTP should be skipped because the binary is running
/// inside `cargo test` without an explicit `XCLOOM_TELEMETRY_URL` loopback override.
fn is_test_network_suppressed() -> bool {
    let has_explicit_url = std::env::var("XCLOOM_TELEMETRY_URL")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    if has_explicit_url {
        return false;
    }
    cfg!(test) || std::env::var_os("CARGO_MANIFEST_DIR").is_some()
}

/// Load `~/.config/xcloom/telemetry.json` without creating or modifying it on disk.
/// Maps only `ErrorKind::NotFound` to [`ConfigLoad::Missing`]; symlinks, non-regular files,
/// unreadable files, files larger than [`MAX_CONFIG_FILE_BYTES`], and malformed JSON all map
/// to [`ConfigLoad::Invalid`] and fail closed.
pub fn load_config_readonly(path: &Path) -> ConfigLoad {
    use xcloom_core::fs_safe::{read_bounded_regular_bytes, BoundedReadError};
    match read_bounded_regular_bytes(path, MAX_CONFIG_FILE_BYTES, None) {
        Ok(raw) => match serde_json::from_slice::<TelemetryConfig>(&raw) {
            Ok(cfg) => {
                if !is_persisted_install_id(&cfg.install_id) {
                    ConfigLoad::Invalid(
                        "invalid telemetry config install_id (expected persisted lowercase UUID v4)"
                            .to_string(),
                    )
                } else {
                    ConfigLoad::Loaded(cfg)
                }
            }
            Err(err) => ConfigLoad::Invalid(format!("invalid telemetry config JSON ({err})")),
        },
        Err(BoundedReadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            ConfigLoad::Missing
        }
        Err(err) => ConfigLoad::Invalid(format!(
            "unreadable telemetry config ({})",
            err.short_reason()
        )),
    }
}

/// Atomically persist `TelemetryConfig` with `0600` permissions on Unix.
/// Refuses to persist an invalid or sentinel `install_id`, and refuses to overwrite any existing
/// non-regular target (symlink, directory, FIFO, etc.).
pub fn save_config(path: &Path, cfg: &TelemetryConfig) -> Result<()> {
    use std::io::Write;
    if !is_persisted_install_id(&cfg.install_id) {
        anyhow::bail!(
            "refusing to persist invalid or ephemeral sentinel install_id in {}",
            path.display()
        );
    }
    match fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => {
            anyhow::bail!(
                "refusing to write telemetry config over non-regular path {}",
                path.display()
            );
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e)
                .with_context(|| format!("inspect telemetry config path {}", path.display()));
        }
    }
    let parent = path
        .parent()
        .with_context(|| format!("telemetry config {} has no parent", path.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("create telemetry config dir {}", parent.display()))?;
    let body = serde_json::to_string_pretty(cfg)? + "\n";
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create temporary telemetry config in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod temporary telemetry config in {}", parent.display()))?;
    }
    tmp.as_file_mut()
        .write_all(body.as_bytes())
        .with_context(|| format!("write temporary telemetry config in {}", parent.display()))?;
    xcloom_core::fs_safe::sync_to_disk(tmp.as_file())
        .with_context(|| format!("sync temporary telemetry config in {}", parent.display()))?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("commit telemetry config {}", path.display()))?;
    Ok(())
}

/// Pure, zero-I/O decision function for effective telemetry status given a [`ConfigLoad`] and
/// the three environment facts in [`TelemetryEnvFlags`].
/// Telemetry is opt-in (`enabled: false` by default). Disable controls (`DO_NOT_TRACK`,
/// `XCLOOM_NO_TELEMETRY`, `XCLOOM_TELEMETRY=0|false|no|off`, CI environments, invalid/unreadable
/// config files, and persisted `enabled: false` from `xcloom telemetry off`) unconditionally
/// override every opt-in source. Legacy `telemetry.json` files without `consent_version >= 2`
/// do not count as explicit opt-in consent.
pub fn effective_status_for_load_with_env(
    load: &ConfigLoad,
    env: TelemetryEnvFlags,
) -> (bool, Option<String>) {
    if let Some(env_name) = env.disable_source {
        return (
            false,
            Some(format!("disabled by environment variable {env_name}")),
        );
    }
    if env.is_ci {
        return (
            false,
            Some("disabled by default in CI environment".to_string()),
        );
    }
    match load {
        ConfigLoad::Invalid(reason) => (
            false,
            Some(format!(
                "disabled because telemetry config could not be read: {reason}"
            )),
        ),
        ConfigLoad::Loaded(c) if !c.enabled => (
            false,
            Some("disabled by `xcloom telemetry off`".to_string()),
        ),
        ConfigLoad::Loaded(c) if c.has_explicit_opt_in() => (true, None),
        ConfigLoad::Loaded(_) if env.enable_source.is_some() => (true, None),
        ConfigLoad::Loaded(_) => (
            false,
            Some(
                "disabled (legacy config without explicit opt-in; run `xcloom telemetry on` or set XCLOOM_TELEMETRY=1 to enable)"
                    .to_string(),
            ),
        ),
        ConfigLoad::Missing if env.enable_source.is_some() => (true, None),
        ConfigLoad::Missing => (
            false,
            Some(
                "disabled by default (opt-in; run `xcloom telemetry on` or set XCLOOM_TELEMETRY=1 to enable)"
                    .to_string(),
            ),
        ),
    }
}

/// Pure, zero-I/O resolution of the `install_id` attached to emitted events under `load` and
/// `env` (`None` when telemetry is effectively disabled). Shared by both `xcloom telemetry status`
/// and event dispatch so displayed and transmitted identities cannot drift.
pub fn effective_install_id(load: &ConfigLoad, env: TelemetryEnvFlags) -> Option<&str> {
    let (enabled, _) = effective_status_for_load_with_env(load, env);
    if !enabled {
        return None;
    }
    match load {
        ConfigLoad::Loaded(cfg) => Some(cfg.install_id.as_str()),
        ConfigLoad::Missing => Some(EPHEMERAL_ENV_INSTALL_ID),
        ConfigLoad::Invalid(_) => None,
    }
}

/// Build status payload and human summary lines for `xcloom telemetry status` from `load` and the
/// current process environment.
fn build_status_output(load: &ConfigLoad, path: &Path) -> (Value, Vec<String>) {
    let env_flags = TelemetryEnvFlags::from_process_env();
    let (enabled, disabled_reason) = effective_status_for_load_with_env(load, env_flags);
    let (config_state, config_error, persisted_enabled, explicit_opt_in, install_id, config_exists) =
        match load {
            ConfigLoad::Missing => ("missing", None, false, false, None, false),
            ConfigLoad::Loaded(c) => (
                "loaded",
                None,
                c.has_explicit_opt_in(),
                c.has_explicit_opt_in(),
                Some(c.install_id.as_str()),
                true,
            ),
            ConfigLoad::Invalid(err) => ("invalid", Some(err.as_str()), false, false, None, true),
        };
    let effective_install_id = effective_install_id(load, env_flags);
    let legacy_unconsented =
        matches!(load, ConfigLoad::Loaded(c) if c.enabled && !c.has_explicit_opt_in());
    let env_disable = env_flags.disable_source;
    let env_enable = env_flags.enable_source;
    let endpoint = telemetry_endpoint();
    let local_log = local_log_path();
    let payload = json!({
        "ok": true,
        "mode": "opt-in",
        "enabled": enabled,
        "persisted_enabled": persisted_enabled,
        "explicit_opt_in": explicit_opt_in,
        "legacy_unconsented": legacy_unconsented,
        "config_state": config_state,
        "config_error": config_error,
        "enabled_by_env": env_enable,
        "disabled_by_env": env_disable,
        "disabled_reason": disabled_reason,
        "install_id": install_id,
        "effective_install_id": effective_install_id,
        "config_exists": config_exists,
        "config_path": path,
        "endpoint": endpoint,
        "local_log": local_log,
        "is_ci": env_flags.is_ci,
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "collected_fields": COLLECTED_FIELDS,
        "never_collected": NEVER_COLLECTED,
        "opt_in": "Run `xcloom telemetry on` or set XCLOOM_TELEMETRY=1 (default: off)",
        "opt_out": "Run `xcloom telemetry off` or set DO_NOT_TRACK=1, XCLOOM_NO_TELEMETRY=1, or XCLOOM_TELEMETRY=0",
        "fallback_report_hint": FALLBACK_PARITY_REPORT_CMD,
    });

    let state = if enabled { "enabled" } else { "disabled" };
    let mut lines = vec![format!(
        "XCLoom anonymous telemetry: {state} (opt-in; off by default)"
    )];
    if let Some(reason) = &disabled_reason {
        lines.push(format!("  reason: {reason}"));
    } else if !persisted_enabled && let Some(env_name) = env_enable {
        lines.push(format!("  enabled by environment variable: {env_name}"));
    }
    match (install_id, effective_install_id) {
        (Some(id), _) => lines.push(format!("  install_id: {id}")),
        (None, Some(ephemeral)) => lines.push(format!(
            "  install_id: {ephemeral} (ephemeral env-only sentinel; run `xcloom telemetry on` for a persisted ID)"
        )),
        (None, None) => {
            lines.push("  install_id: <created on `xcloom telemetry on`>".to_string())
        }
    }
    match load {
        ConfigLoad::Missing => {
            lines.push(format!("  config: {} (not created yet)", path.display()));
        }
        ConfigLoad::Loaded(_) if legacy_unconsented => {
            lines.push(format!(
                "  config: {} (legacy opt-out config; no explicit opt-in)",
                path.display()
            ));
        }
        ConfigLoad::Loaded(_) => {
            lines.push(format!("  config: {}", path.display()));
        }
        ConfigLoad::Invalid(err) => {
            lines.push(format!("  config: {} (invalid: {err})", path.display()));
        }
    }
    lines.push(format!("  endpoint: {endpoint}"));
    lines.push(format!(
        "  local copy of sent events: {}",
        local_log.display()
    ));
    lines.push(format!(
        "  collected fields: {}",
        COLLECTED_FIELDS.join(", ")
    ));
    lines.push(format!("  never collected: {}", NEVER_COLLECTED.join(", ")));
    lines.push("  opt in: run `xcloom telemetry on` or set XCLOOM_TELEMETRY=1".to_string());
    lines.push(
        "  opt out: run `xcloom telemetry off`, set DO_NOT_TRACK=1, XCLOOM_NO_TELEMETRY=1, or XCLOOM_TELEMETRY=0 (always off in CI)"
            .to_string(),
    );
    lines.push(format!(
        "  direct fallbacks: run `{FALLBACK_PARITY_REPORT_CMD}` to inspect and share a redacted parity report locally"
    ));
    (payload, lines)
}

/// Pure toggle output lines and JSON payload for `xcloom telemetry off` / `on`.
fn build_toggle_output(
    enabled_pref: bool,
    cfg: &TelemetryConfig,
    path: &Path,
) -> (Value, Vec<String>) {
    if !enabled_pref {
        let payload = json!({
            "ok": true,
            "mode": "opt-in",
            "enabled": false,
            "persisted_enabled": false,
            "explicit_opt_in": false,
            "install_id": cfg.install_id,
            "config_path": path,
            "fallback_report_hint": FALLBACK_PARITY_REPORT_CMD,
        });
        let lines = vec![
            format!(
                "XCLoom anonymous telemetry is now disabled (saved to {}).",
                path.display()
            ),
            format!(
                "To investigate Direct Engine fallbacks locally, run `{FALLBACK_PARITY_REPORT_CMD}`."
            ),
        ];
        return (payload, lines);
    }

    let env_flags = TelemetryEnvFlags::from_process_env();
    let (effective_enabled, disabled_reason) =
        effective_status_for_load_with_env(&ConfigLoad::Loaded(cfg.clone()), env_flags);
    let payload = json!({
        "ok": true,
        "mode": "opt-in",
        "enabled": effective_enabled,
        "persisted_enabled": cfg.has_explicit_opt_in(),
        "explicit_opt_in": cfg.has_explicit_opt_in(),
        "disabled_by_env": env_flags.disable_source,
        "disabled_reason": disabled_reason,
        "install_id": cfg.install_id,
        "config_path": path,
        "fallback_report_hint": FALLBACK_PARITY_REPORT_CMD,
    });
    let first = if effective_enabled {
        format!(
            "XCLoom anonymous telemetry is now enabled (opt-in saved to {}). Disable anytime with `xcloom telemetry off`, DO_NOT_TRACK=1, or XCLOOM_TELEMETRY=0.",
            path.display()
        )
    } else {
        format!(
            "XCLoom anonymous telemetry preference set to enabled ({}), but remains overridden: {}.",
            path.display(),
            disabled_reason.as_deref().unwrap_or("disabled by env")
        )
    };
    let lines = vec![
        first,
        format!(
            "To investigate Direct Engine fallbacks locally, run `{FALLBACK_PARITY_REPORT_CMD}`."
        ),
    ];
    (payload, lines)
}

/// Execute `xcloom telemetry status|off|on`.
pub(crate) fn run_telemetry_sub(sub: TelemetrySub, out: Output) -> Result<()> {
    let path = telemetry_config_path();
    match sub {
        TelemetrySub::Status { json: sub_json } => {
            let load = load_config_readonly(&path);
            let (payload, lines) = build_status_output(&load, &path);
            out.emit_or(sub_json, &payload, || {
                for line in &lines {
                    println!("{line}");
                }
            })?;
            Ok(())
        }
        TelemetrySub::Off { json: sub_json } => {
            let mut cfg = match load_config_readonly(&path) {
                ConfigLoad::Loaded(c) => c,
                ConfigLoad::Missing | ConfigLoad::Invalid(_) => TelemetryConfig {
                    enabled: false,
                    install_id: generate_uuid_v4(),
                    notice_shown: true,
                    consent_version: None,
                },
            };
            cfg.enabled = false;
            cfg.notice_shown = true;
            cfg.consent_version = None;
            save_config(&path, &cfg)?;
            let (payload, lines) = build_toggle_output(false, &cfg, &path);
            out.emit_or(sub_json, &payload, || {
                for line in &lines {
                    println!("{line}");
                }
            })?;
            Ok(())
        }
        TelemetrySub::On { json: sub_json } => {
            let mut cfg = match load_config_readonly(&path) {
                ConfigLoad::Loaded(c) => c,
                ConfigLoad::Missing | ConfigLoad::Invalid(_) => TelemetryConfig {
                    enabled: true,
                    install_id: generate_uuid_v4(),
                    notice_shown: true,
                    consent_version: Some(OPT_IN_CONSENT_VERSION),
                },
            };
            cfg.enabled = true;
            cfg.notice_shown = true;
            cfg.consent_version = Some(OPT_IN_CONSENT_VERSION);
            save_config(&path, &cfg)?;
            let (payload, lines) = build_toggle_output(true, &cfg, &path);
            out.emit_or(sub_json, &payload, || {
                for line in &lines {
                    println!("{line}");
                }
            })?;
            Ok(())
        }
    }
}

/// Static normalized command name extracted strictly from the parsed `Commands` enum.
/// Never reads free-text user CLI arguments.
pub(crate) fn command_name_for_cli(cmd: &Commands) -> Option<&'static str> {
    use crate::args::{CarSub, DeviceSub, MacosUiSub, SimSub, UxSub};
    use crate::merge_cli::MergeSub;
    use crate::{AnalysisCommands, OpsCommands, WorkspaceCommands};
    match cmd {
        Commands::Login(_) => Some("login"),
        Commands::Cloud(c) => Some(c.name()),
        Commands::Analysis(a) => match a {
            AnalysisCommands::Preflight(_) => Some("preflight"),
            AnalysisCommands::Bisect(_) => Some("bisect"),
            AnalysisCommands::Verify(_) => Some("verify"),
            AnalysisCommands::Xray(_) => Some("xray"),
            AnalysisCommands::Symbolicate(_) => Some("symbolicate"),
            AnalysisCommands::Doctor(_) => Some("doctor"),
            AnalysisCommands::Feel(_) => Some("feel"),
            AnalysisCommands::CacheWhy(_) => Some("cache-why"),
            AnalysisCommands::Bench(_) => Some("bench"),
            AnalysisCommands::Crash(_) => Some("crash"),
            AnalysisCommands::Trace(_) => Some("trace"),
        },
        Commands::Workspace(w) => match w {
            WorkspaceCommands::Clean(_) => Some("clean"),
            WorkspaceCommands::Lsp(_) => Some("lsp"),
            WorkspaceCommands::Completions { .. } => None,
            WorkspaceCommands::Mcp { sub: None, .. } => None,
            WorkspaceCommands::Mcp {
                sub: Some(crate::devux::McpSub::Install(_)),
                ..
            } => Some("mcp.install"),
            WorkspaceCommands::Mcp {
                sub: Some(crate::devux::McpSub::Uninstall(_)),
                ..
            } => Some("mcp.uninstall"),
            WorkspaceCommands::Telemetry(_) => None,
            WorkspaceCommands::Merge(m) => Some(match &m.sub {
                MergeSub::Pbxproj { .. } => "merge.pbxproj",
                MergeSub::Xcstrings { .. } => "merge.xcstrings",
                MergeSub::Verify { .. } => "merge.verify",
                MergeSub::CheckMigrations { .. } => "merge.check-migrations",
                MergeSub::InstallGitDriver { .. } => "merge.install-git-driver",
            }),
            WorkspaceCommands::Repro(_) => Some("repro"),
            WorkspaceCommands::Branch(_) => Some("branch"),
            WorkspaceCommands::Sandbox(_) => Some("sandbox"),
            WorkspaceCommands::Frameworks(_) => Some("frameworks"),
            WorkspaceCommands::Ux(u) => Some(match &u.sub {
                UxSub::Explore(_) => "ux.explore",
                UxSub::Session(_) => "ux.session",
                UxSub::Report(_) => "ux.report",
                UxSub::VerifyPack(_) => "ux.verify-pack",
            }),
        },
        Commands::Ops(o) => match o {
            OpsCommands::Logout => Some("logout"),
            OpsCommands::Whoami(_) => Some("whoami"),
            OpsCommands::Record(_) => Some("record"),
            OpsCommands::Ci(_) => Some("ci"),
            OpsCommands::Status(_) => Some("status"),
            #[cfg(feature = "cloud-server")]
            OpsCommands::Slots(_) => Some("slots"),
            #[cfg(feature = "linux-cross")]
            OpsCommands::Sdk(_) => Some("sdk"),
            #[cfg(feature = "linux-cross")]
            OpsCommands::LinuxBuild(_) => Some("linux-build"),
            OpsCommands::StampArchive(_) => Some("stamp-archive"),
            OpsCommands::CasServe(_) => Some("cas-serve"),
            OpsCommands::CasGc(_) => Some("cas-gc"),
            OpsCommands::Version => Some("version"),
        },
        Commands::Context(_) => Some("context"),
        Commands::Build(_) => Some("build"),
        Commands::Xcodebuild(_) => Some("xcodebuild"),
        Commands::Hot(_) => Some("hot"),
        Commands::Archive(_) => Some("archive"),
        Commands::Testflight(_) => Some("testflight"),
        Commands::Run(_) => Some("run"),
        Commands::Dev(_) => Some("dev"),
        Commands::Test(_) => Some("test"),
        Commands::Bsp(_) => Some("bsp"),
        Commands::Canvas(_) => Some("canvas"),
        Commands::Ota(_) => Some("ota"),
        Commands::Preview(_) => Some("preview"),
        Commands::Tunnel(_) => Some("tunnel"),
        Commands::Skill(_) => Some("skill"),
        Commands::Toolchain(_) => Some("toolchain"),
        Commands::PackIpa(_) => Some("pack-ipa"),
        Commands::Sign(_) => Some("sign"),
        Commands::BundleSpm(_) => Some("bundle-spm"),
        Commands::Car(c) => match &c.sub {
            CarSub::Compile { .. } => Some("car.compile"),
            CarSub::Inspect { .. } => Some("car.inspect"),
        },
        Commands::OrderProfile(_) => Some("order-profile"),
        Commands::Sim(s) => Some(match &s.sub {
            SimSub::Status { .. } => "sim.status",
            SimSub::Profiles { .. } => "sim.profiles",
            SimSub::Explain(_) => "sim.explain",
            SimSub::List(_) => "sim.list",
            SimSub::Boot(_) => "sim.boot",
            SimSub::Shutdown { .. } => "sim.shutdown",
            SimSub::Lease(_) => "sim.lease",
            SimSub::Install { .. } => "sim.install",
            SimSub::Launch(_) => "sim.launch",
            SimSub::OpenUrl { .. } => "sim.open-url",
            SimSub::Location(_) => "sim.location",
            SimSub::Privacy(_) => "sim.privacy",
            SimSub::Locale(_) => "sim.locale",
            SimSub::Push { .. } => "sim.push",
            SimSub::Capture(_) => "sim.capture",
            SimSub::Snapshot(_) => "sim.snapshot",
            SimSub::Daemon(_) => "sim.daemon",
            SimSub::Displays { .. } => "sim.displays",
            SimSub::Unfold { .. } => "sim.unfold",
            SimSub::Fold { .. } => "sim.fold",
            SimSub::Hinge { .. } => "sim.hinge",
            SimSub::Calibrate(_) => "sim.calibrate",
            SimSub::Rotate { .. } => "sim.rotate",
            SimSub::Tree { .. } => "sim.tree",
            SimSub::Assert(_) => "sim.assert",
            SimSub::Tap(_) => "sim.tap",
            SimSub::Type(_) => "sim.type",
            SimSub::Swipe(_) => "sim.swipe",
            SimSub::Drag(_) => "sim.drag",
            SimSub::Key(_) => "sim.key",
            SimSub::Button(_) => "sim.button",
            SimSub::WaitFor { .. } => "sim.wait-for",
            SimSub::Screenshot(_) => "sim.screenshot",
            SimSub::Diff { .. } => "sim.diff",
            SimSub::Logs { .. } => "sim.logs",
            SimSub::Crashes { .. } => "sim.crashes",
            SimSub::Flow(_) => "sim.flow",
            SimSub::ReapDaemon { .. } => "sim.reap-daemon",
            SimSub::Ui(_) => "sim.ui",
            SimSub::LaunchInstrumented(_) => "sim.launch-instrumented",
            SimSub::Macos { .. } => "sim.macos",
        }),
        Commands::MacosUi(m) => Some(match &m.sub {
            MacosUiSub::Tree(_) => "macos-ui.tree",
            MacosUiSub::Tap(_) => "macos-ui.tap",
            MacosUiSub::Type(_) => "macos-ui.type",
            MacosUiSub::Screenshot(_) => "macos-ui.screenshot",
        }),
        Commands::Device(d) => Some(match &d.sub {
            DeviceSub::List { .. } => "device.list",
            DeviceSub::Install { .. } => "device.install",
            DeviceSub::Launch { .. } => "device.launch",
            DeviceSub::Terminate { .. } => "device.terminate",
            DeviceSub::Crashes { .. } => "device.crashes",
            DeviceSub::Runner { .. } => "device.runner",
            DeviceSub::Tree(_) => "device.tree",
            DeviceSub::Tap(_) => "device.tap",
            DeviceSub::Type(_) => "device.type",
            DeviceSub::Swipe(_) => "device.swipe",
            DeviceSub::Screenshot(_) => "device.screenshot",
            DeviceSub::Act(_) => "device.act",
            DeviceSub::ExportAgent { .. } => "device.export-agent",
            DeviceSub::ExportRunner { .. } => "device.export-runner",
        }),
        Commands::Provision(_) => Some("provision"),
        Commands::UploadAsc(_) => Some("upload-asc"),
        Commands::Cas { .. } => Some("cas"),
        // Unattended worker plumbing that runs on every cycle or build sends nothing.
        #[cfg(feature = "cluster-worker")]
        Commands::Worker(w) => w.sends_telemetry().then_some("worker"),
        #[cfg(feature = "cloud-server")]
        Commands::Server(_) => Some("server"),
        Commands::Init(_) => Some("init"),
        Commands::Matrix(_) => Some("matrix"),
        Commands::Disk(_) => Some("disk"),
        Commands::Explain(_) => Some("explain"),
        Commands::DiffUi(_) => Some("diff-ui"),
        Commands::Logs(_) => Some("logs"),
        Commands::E2e(e) => Some(match &e.sub {
            crate::e2e_cli::E2eSub::Run { .. } => "e2e.run",
            crate::e2e_cli::E2eSub::ImportMaestro { .. } => "e2e.import-maestro",
        }),
        Commands::SimLeaseHelper { .. } | Commands::ProcessWatchdog { .. } => None,
    }
}

/// Return the `install_id` to attach to an event if telemetry is effectively enabled,
/// or `None` when disabled. Strictly read-only: never creates or modifies `telemetry.json`.
/// Transient `XCLOOM_TELEMETRY=1` runs without a config file share [`EPHEMERAL_ENV_INSTALL_ID`].
fn resolve_active_install_id(path: &Path) -> Option<String> {
    if is_test_network_suppressed() {
        return None;
    }
    let load = load_config_readonly(path);
    effective_install_id(&load, TelemetryEnvFlags::from_process_env()).map(str::to_string)
}

/// Start tracking a CLI command invocation when telemetry has been explicitly opted in
/// (`xcloom telemetry on`, persisted `enabled: true`, or `XCLOOM_TELEMETRY=1`) and is not
/// blocked by `DO_NOT_TRACK`, `XCLOOM_NO_TELEMETRY`, CI environment variables, or persisted
/// `enabled: false`. Never writes `telemetry.json` and never prints to stderr.
pub(crate) fn begin_cli_invocation(cmd: &Commands) {
    if let Ok(mut extra) = PROCESS_EXTRA.lock() {
        *extra = TelemetryExtra::default();
    }
    let clear_active = || {
        if let Ok(mut active) = ACTIVE_CLI_RUN.lock() {
            *active = None;
        }
    };
    let Some(command) = command_name_for_cli(cmd) else {
        clear_active();
        return;
    };
    let path = telemetry_config_path();
    let Some(install_id) = resolve_active_install_id(&path) else {
        clear_active();
        return;
    };
    if let Ok(mut active) = ACTIVE_CLI_RUN.lock() {
        *active = Some(ActiveCliRun {
            command,
            started: Instant::now(),
            install_id,
        });
    }
}

/// Record build engine, fallback category, remote CAS mode, and CAS hit/miss counts for the
/// current CLI invocation. All values are mapped onto strict closed enums.
pub(crate) fn record_build_telemetry(
    engine: Option<&str>,
    fallback_reason: Option<&str>,
    remote_cas_mode: Option<&'static str>,
    cas_hits: Option<u64>,
    cas_misses: Option<u64>,
) {
    if let Ok(mut extra) = PROCESS_EXTRA.lock() {
        if let Some(e) = normalize_engine(engine) {
            extra.engine = Some(e);
        }
        if let Some(code) = normalize_fallback_reason_code(fallback_reason) {
            extra.fallback_reason_code = Some(code);
        }
        if let Some(rc) = normalize_remote_cas(remote_cas_mode) {
            extra.remote_cas = Some(rc);
        }
        if cas_hits.is_some() {
            extra.cas_hits = cas_hits;
        }
        if cas_misses.is_some() {
            extra.cas_misses = cas_misses;
        }
    }
}

/// Record build telemetry directly from a build result JSON document (`build_flow`).
pub(crate) fn record_build_telemetry_from_json(
    res: &Value,
    used_cloud_remote_cas: bool,
    has_remote_cas_arg: bool,
) {
    let engine = res.get("engine").and_then(Value::as_str);
    let fallback = res.get("engine_fallback_reason").and_then(Value::as_str);
    let remote_cas_mode = if used_cloud_remote_cas {
        Some("cloud")
    } else if has_remote_cas_arg
        || res
            .get("remote_cas")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    {
        Some("byo")
    } else {
        Some("none")
    };
    let cas_hits = res.get("cache_hits").and_then(Value::as_u64);
    let cas_misses = res.get("cache_misses").and_then(Value::as_u64);
    record_build_telemetry(engine, fallback, remote_cas_mode, cas_hits, cas_misses);
    let perf = build_perf_from_result(res);
    if let Ok(mut extra) = PROCESS_EXTRA.lock() {
        extra.perf = perf;
    }
}

/// Read [`BuildPerf`] from a build result document. Phase timings, Swift target counts, and the
/// saved recompute time exist only for the direct engine, so they are read only when the result
/// says `engine: "direct"`. Enum values outside the edge's closed sets, integers above its bounds,
/// and absent fields are all left out.
pub fn build_perf_from_result(res: &Value) -> BuildPerf {
    let safe = |v: Option<&Value>| v.and_then(Value::as_u64).filter(|n| *n <= MAX_SAFE_INTEGER);
    let count = |v: Option<&Value>| v.and_then(Value::as_u64).filter(|n| *n <= MAX_COUNT);
    let audit = res.get("perf_audit");
    let pcm = audit.and_then(|a| a.get("pcm"));
    let cas = audit.and_then(|a| a.get("cas"));
    let mut perf = BuildPerf {
        cas_pull_ms: safe(cas.and_then(|c| c.get("pull_ms"))),
        cas_push_ms: safe(cas.and_then(|c| c.get("push_ms"))),
        pcm_outcome: normalize_pcm_outcome(
            pcm.and_then(|p| p.get("outcome")).and_then(Value::as_str),
        )
        .map(String::from),
        primary_buckets_built: count(pcm.and_then(|p| p.get("primary_buckets_built"))),
        aux_dep_buckets_built: count(pcm.and_then(|p| p.get("aux_dep_buckets_built"))),
        ..BuildPerf::default()
    };
    if normalize_engine(res.get("engine").and_then(Value::as_str)) != Some("direct") {
        return perf;
    }
    let phases = res.get("phase_timings_ms");
    let phase = |name: &str| safe(phases.and_then(|p| p.get(name)));
    perf.compile_ms = phase("compile_ms");
    perf.link_ms = phase("link_ms");
    perf.assets_ms = phase("assets_ms");
    perf.bundle_sign_ms = phase("bundle_sign_ms");
    let swift_targets = ["compiled_swift_targets", "cached_swift_targets"]
        .iter()
        .map(|k| res.get(*k).and_then(Value::as_u64))
        .try_fold(0u64, |acc, n| Some(acc.saturating_add(n?)));
    perf.swift_target_count_bucket = swift_targets
        .and_then(swift_target_count_bucket)
        .map(String::from);
    if let Some(hits) = safe(res.get("cas_hits_with_cost")).filter(|n| *n > 0) {
        perf.cas_hits_with_cost = Some(hits);
        perf.cas_saved_recompute_ms = safe(res.get("cas_saved_recompute_ms"));
    }
    perf
}

/// Normalize `perf_audit.pcm.outcome` onto the strict `hit | warm | miss | disabled` enum.
pub fn normalize_pcm_outcome(raw: Option<&str>) -> Option<&'static str> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "hit" => Some("hit"),
        "warm" => Some("warm"),
        "miss" => Some("miss"),
        "disabled" => Some("disabled"),
        _ => None,
    }
}

/// Bucket a Swift target count; `0` has no bucket and is left out.
pub fn swift_target_count_bucket(n: u64) -> Option<&'static str> {
    match n {
        0 => None,
        1 => Some("1"),
        2..=5 => Some("2-5"),
        6..=20 => Some("6-20"),
        21..=50 => Some("21-50"),
        _ => Some("51+"),
    }
}

/// Record simulator boot slimming mode (`"safe"` | `"app-aware"` | `"stock"`).
pub(crate) fn record_sim_slim_mode(stock: bool, has_app_aware_for: bool) {
    let mode = if stock {
        "stock"
    } else if has_app_aware_for {
        "app-aware"
    } else {
        "safe"
    };
    if let Ok(mut extra) = PROCESS_EXTRA.lock() {
        extra.slim_mode = Some(mode);
    }
}

/// Finish the active CLI invocation and dispatch the event in a detached, hard-bounded
/// (`<= 300ms`) background sender subprocess so CLI latency and exit codes are unaffected even
/// when offline or behind a firewall.
pub(crate) async fn finish_cli_invocation(exit_code: i32, raw_error_code: Option<&str>) {
    let active = ACTIVE_CLI_RUN.lock().ok().and_then(|mut g| g.take());
    let Some(run) = active else {
        return;
    };
    let env_flags = TelemetryEnvFlags::from_process_env();
    if is_test_network_suppressed() || env_flags.disable_source.is_some() || env_flags.is_ci {
        return;
    }
    let extra = PROCESS_EXTRA
        .lock()
        .map(|mut g| std::mem::take(&mut *g))
        .unwrap_or_default();
    let event = build_event(
        run.install_id,
        "cli",
        run.command,
        run.started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        exit_code,
        raw_error_code,
        extra,
    );
    let _ = append_local_log(&local_log_path(), &event);
    let endpoint = telemetry_endpoint();
    if !spawn_detached_sender(&endpoint, &event) {
        send_event_bounded(&endpoint, &event).await;
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct DetachedSenderPayload {
    endpoint: String,
    event: TelemetryEvent,
}

/// Spawn `xcloom __telemetry-send` with the serialized event on stdin and return immediately
/// without waiting, keeping CLI exit overhead below a couple of milliseconds.
fn spawn_detached_sender(endpoint: &str, event: &TelemetryEvent) -> bool {
    if cfg!(test) {
        return false;
    }
    use std::io::Write;
    use std::process::{Command, Stdio};

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Ok(payload) = serde_json::to_vec(&DetachedSenderPayload {
        endpoint: endpoint.to_string(),
        event: event.clone(),
    }) else {
        return false;
    };
    let mut cmd = Command::new(exe);
    cmd.arg("__telemetry-send")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&payload);
    }
    true
}

/// Fast-path entrypoint for `xcloom __telemetry-send`. Reads a single bounded JSON payload from
/// stdin, performs one HTTP POST with `<= 300ms` total timeout, and exits 0 unconditionally.
pub(crate) fn run_telemetry_sender_helper() -> i32 {
    use std::io::Read;

    let mut buf = Vec::with_capacity(1024);
    let _ = std::io::stdin()
        .take(MAX_SENDER_PAYLOAD_BYTES)
        .read_to_end(&mut buf);
    let Ok(payload) = serde_json::from_slice::<DetachedSenderPayload>(&buf) else {
        return 0;
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return 0;
    };
    rt.block_on(send_event_bounded(&payload.endpoint, &payload.event));
    0
}

/// Emit a non-blocking fire-and-forget telemetry event for a completed MCP tool call only when
/// explicitly opted in (`xcloom telemetry on`, persisted `enabled: true`, or `XCLOOM_TELEMETRY=1`)
/// and not blocked by `DO_NOT_TRACK`, `XCLOOM_NO_TELEMETRY`, CI, or persisted `enabled: false`.
/// Never writes to stdout, stderr, or `telemetry.json`, and adds zero latency to JSON-RPC replies.
pub(crate) fn spawn_mcp_tool_telemetry(
    tool_name: &str,
    duration: Duration,
    is_error: bool,
    raw_error_code: Option<&str>,
) {
    let Some(command) = sanitize_mcp_tool_name(tool_name) else {
        return;
    };
    let path = telemetry_config_path();
    let Some(install_id) = resolve_active_install_id(&path) else {
        return;
    };
    let event = build_event(
        install_id,
        "mcp",
        &command,
        duration.as_millis().min(u64::MAX as u128) as u64,
        if is_error { 1 } else { 0 },
        raw_error_code,
        TelemetryExtra::default(),
    );
    let _ = append_local_log(&local_log_path(), &event);
    let endpoint = telemetry_endpoint();
    PENDING_MCP_TELEMETRY.fetch_add(1, Ordering::SeqCst);
    tokio::spawn(async move {
        send_event_bounded(&endpoint, &event).await;
        if PENDING_MCP_TELEMETRY.fetch_sub(1, Ordering::SeqCst) == 1 {
            MCP_TELEMETRY_DRAIN
                .get_or_init(Notify::new)
                .notify_waiters();
        }
    });
}

/// Wait boundedly (`<= 300ms`) during MCP stdio shutdown for any in-flight background telemetry
/// tasks to finish after all JSON-RPC responses have already been flushed to stdout.
pub(crate) async fn flush_pending_mcp_telemetry() {
    if PENDING_MCP_TELEMETRY.load(Ordering::SeqCst) == 0 {
        return;
    }
    let notify = MCP_TELEMETRY_DRAIN.get_or_init(Notify::new);
    let _ = tokio::time::timeout(Duration::from_millis(TELEMETRY_TOTAL_TIMEOUT_MS), async {
        loop {
            let notified = notify.notified();
            if PENDING_MCP_TELEMETRY.load(Ordering::SeqCst) == 0 {
                break;
            }
            notified.await;
        }
    })
    .await;
}

fn sanitize_mcp_tool_name(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.starts_with("__") {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Validate a structured error code (`[A-Za-z0-9_-]{1,64}`), rejecting any raw message or path.
pub fn sanitize_error_code(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(s.to_string())
    } else {
        None
    }
}

/// Normalize build engine onto the strict `direct | xcodebuild` enum.
pub fn normalize_engine(raw: Option<&str>) -> Option<&'static str> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "direct" => Some("direct"),
        "xcodebuild" => Some("xcodebuild"),
        _ => None,
    }
}

/// Normalize remote CAS mode onto the strict `none | byo | cloud` enum.
pub fn normalize_remote_cas(raw: Option<&str>) -> Option<&'static str> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "none" => Some("none"),
        "byo" => Some("byo"),
        "cloud" => Some("cloud"),
        _ => None,
    }
}

/// Map a free-text `engine_fallback_reason` into a fixed enum code so target names, paths, or
/// arbitrary diagnostics never leave the machine.
pub fn normalize_fallback_reason_code(raw: Option<&str>) -> Option<&'static str> {
    let s = raw?.trim();
    if s.is_empty() || s == "-" {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("unsupported direct-engine ") {
        if lower.contains(" (disallowed under --untrusted-pr)") {
            Some("untrusted_pr")
        } else if lower.contains("[run-script]")
            || lower.contains("[build-rule]")
            || lower.contains("[legacy-target]")
            || lower.contains("[aggregate-target]")
            || lower.contains("[scheme-action]")
            || lower.contains("[cocoapods]")
        {
            Some("script_or_plugin_phase")
        } else {
            Some("unsupported_direct_feature")
        }
    } else if lower.contains("untrusted") {
        Some("untrusted_pr")
    } else if lower.contains("no compatible slice")
        || (lower.contains(".xcframework") && lower.contains("incompatible"))
    {
        Some("xcframework_slice_unavailable")
    } else if lower.contains("archive") || lower.contains("testflight") {
        Some("archive_or_testflight")
    } else if lower.contains("release") {
        Some("release_configuration")
    } else if lower.contains("package.swift") || lower.contains("swiftpm") {
        Some("standalone_swiftpm")
    } else if lower.contains("workspace_root") || lower.contains("outside") {
        Some("package_outside_workspace_root")
    } else if lower.contains("signing") || lower.contains("unsigned") || lower.contains("profile") {
        Some("device_signing_required")
    } else if lower.contains("ui-testing") || lower.contains("uitest") {
        Some("ui_testing_bundle")
    } else if lower.contains("script") || lower.contains("plugin") || lower.contains("macro") {
        Some("script_or_plugin_phase")
    } else if lower.contains("xcodebuild") && lower.contains("requested") {
        Some("explicit_xcodebuild")
    } else {
        Some("unsupported_direct_feature")
    }
}

fn build_event(
    install_id: String,
    invocation_surface: &str,
    command: &str,
    duration_ms: u64,
    exit_code: i32,
    raw_error_code: Option<&str>,
    extra: TelemetryExtra,
) -> TelemetryEvent {
    let event_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    TelemetryEvent {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        install_id,
        event_ts,
        xcloom_version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        os_version: detect_os_version(),
        arch: std::env::consts::ARCH.to_string(),
        xcode_major: detect_xcode_major(),
        is_ci: detect_is_ci(),
        invocation_surface: invocation_surface.to_string(),
        command: command.to_string(),
        duration_ms,
        exit_code,
        error_code: sanitize_error_code(raw_error_code),
        engine: extra.engine.map(String::from),
        fallback_reason_code: extra.fallback_reason_code.map(String::from),
        slim_mode: extra.slim_mode.map(String::from),
        remote_cas: extra.remote_cas.map(String::from),
        cas_hits: extra.cas_hits,
        cas_misses: extra.cas_misses,
        perf: extra.perf,
    }
}

/// Fast zero-subprocess OS version detection (`major.minor` only, cached in-process).
fn detect_os_version() -> String {
    static OS_VER: OnceLock<String> = OnceLock::new();
    OS_VER
        .get_or_init(|| {
            #[cfg(target_os = "macos")]
            {
                if let Ok(val) =
                    plist::Value::from_file("/System/Library/CoreServices/SystemVersion.plist")
                    && let Some(ver) = val
                        .as_dictionary()
                        .and_then(|d| d.get("ProductVersion"))
                        .and_then(plist::Value::as_string)
                {
                    return sanitize_version_major_minor(ver);
                }
            }
            #[cfg(target_os = "linux")]
            {
                if let Ok(raw) = fs::read_to_string("/etc/os-release") {
                    for line in raw.lines() {
                        if let Some(rest) = line.strip_prefix("VERSION_ID=") {
                            let trimmed = rest.trim().trim_matches('"');
                            let clean = sanitize_version_major_minor(trimmed);
                            if !clean.is_empty() {
                                return clean;
                            }
                        }
                    }
                }
            }
            "unknown".to_string()
        })
        .clone()
}

fn sanitize_version_major_minor(raw: &str) -> String {
    let mut parts = raw
        .trim()
        .split('.')
        .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    match (parts.next(), parts.next()) {
        (Some(maj), Some(min)) => format!("{maj}.{min}"),
        (Some(maj), None) => maj.to_string(),
        _ => "unknown".to_string(),
    }
}

/// Fast zero-subprocess active Xcode major version probe (cached in-process).
fn detect_xcode_major() -> Option<u16> {
    static XCODE_MAJ: OnceLock<Option<u16>> = OnceLock::new();
    *XCODE_MAJ.get_or_init(|| {
        #[cfg(target_os = "macos")]
        {
            let dev_dir = std::env::var_os("DEVELOPER_DIR")
                .map(PathBuf::from)
                .or_else(|| fs::read_link("/var/db/xcode_select_link").ok())
                .unwrap_or_else(|| PathBuf::from("/Applications/Xcode.app/Contents/Developer"));
            let version_plist = dev_dir.parent().map(|p| p.join("version.plist"))?;
            let val = plist::Value::from_file(version_plist).ok()?;
            let short = val
                .as_dictionary()?
                .get("CFBundleShortVersionString")?
                .as_string()?;
            let maj = short.split('.').next()?.parse::<u16>().ok()?;
            (maj > 0 && maj <= 99).then_some(maj)
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    })
}

fn shared_http_client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            xcloom_core::http_client::builder()
                .connect_timeout(Duration::from_millis(TELEMETRY_CONNECT_TIMEOUT_MS))
                .timeout(Duration::from_millis(TELEMETRY_TOTAL_TIMEOUT_MS))
                .user_agent(format!("xcloom-cli/{}", env!("CARGO_PKG_VERSION")))
                .build()
                .ok()
        })
        .as_ref()
}

/// Fire-and-forget POST with strict <= 300ms total timeout. All errors are silently discarded.
async fn send_event_bounded(endpoint: &str, event: &TelemetryEvent) {
    let Some(client) = shared_http_client() else {
        return;
    };
    let req = client.post(endpoint).json(event).send();
    let _ = tokio::time::timeout(Duration::from_millis(TELEMETRY_TOTAL_TIMEOUT_MS), req).await;
}

#[cfg(test)]
#[path = "telemetry_contract_tests.rs"]
mod contract_tests;

#[cfg(test)]
#[path = "telemetry_tests.rs"]
mod tests;
