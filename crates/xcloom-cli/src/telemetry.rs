//! Transparent, opt-out anonymous CLI and MCP usage telemetry.
//!
//! Telemetry is enabled by default on interactive developer machines and disabled by default in
//! CI environments (`CI=true`, `GITHUB_ACTIONS`, etc.). This entire feature lives in this single
//! file so anyone auditing the source tree can verify every field collected, every opt-out
//! control, and the exact network payload in one place.
//!
//! ## Opt-out controls
//! - Default: enabled (`enabled: true`) on non-CI hosts; disabled by default in CI environments.
//! - First-run transparency: on the first non-`--json`, non-MCP-stdio command, XCLoom prints a
//!   short notice to `stderr` stating what is collected, that this run sent nothing, and how to
//!   disable it.
//! - Disable persistently: `xcloom telemetry off` writes `{"enabled": false, ...}` to
//!   `~/.config/xcloom/telemetry.json` (`0600`). Re-enable with `xcloom telemetry on`.
//! - Environment overrides: `DO_NOT_TRACK` (any non-empty value other than `"0"`) or
//!   `XCLOOM_NO_TELEMETRY` (any non-empty value other than `"0"`) disable telemetry immediately.
//! - Read-only inspection: `xcloom telemetry status [--json]` never writes to disk.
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
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use xcloom_core::config::home_dir;

use crate::output::Output;
use crate::Commands;

/// Telemetry wire schema version.
pub const TELEMETRY_SCHEMA_VERSION: u32 = 1;

/// Default ingestion endpoint (overridable via `XCLOOM_TELEMETRY_URL` for local E2E testing).
pub const DEFAULT_TELEMETRY_ENDPOINT: &str = "https://telemetry.xcloom.dev/v1/telemetry";

/// Bytes the detached sender reads from stdin (the serialized endpoint plus event).
pub const MAX_SENDER_PAYLOAD_BYTES: u64 = 4096;

/// Upper bound of the local event log: the live file is rotated at half of this, and one rotated
/// file is kept.
pub const LOCAL_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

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
}

/// Strict whitelisted telemetry payload. Every field is either a constant, a random local UUID v4,
/// a numeric metric, a normalized static command name, or a fixed enum.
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
    enabled_for_send: bool,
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

/// Generate a random RFC 4122 UUID v4 string (`xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`).
pub fn generate_uuid_v4() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Validate a lowercase RFC 4122 UUID v4 string.
pub fn is_valid_uuid_v4(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &c) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            14 => {
                if c != b'4' {
                    return false;
                }
            }
            19 => {
                if !matches!(c, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !matches!(c, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    true
}

/// True when an opt-out environment variable is set to any non-empty value other than `"0"`.
fn is_disable_env_value(val: &str) -> bool {
    let trimmed = val.trim();
    !trimmed.is_empty() && trimmed != "0"
}

/// Returns the environment variable disabling telemetry, if any (`DO_NOT_TRACK` or
/// `XCLOOM_NO_TELEMETRY`).
pub fn env_disable_source() -> Option<&'static str> {
    if std::env::var("DO_NOT_TRACK")
        .ok()
        .is_some_and(|v| is_disable_env_value(&v))
    {
        return Some("DO_NOT_TRACK");
    }
    if std::env::var("XCLOOM_NO_TELEMETRY")
        .ok()
        .is_some_and(|v| is_disable_env_value(&v))
    {
        return Some("XCLOOM_NO_TELEMETRY");
    }
    None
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
pub fn load_config_readonly(path: &Path) -> Option<TelemetryConfig> {
    let raw = fs::read_to_string(path).ok()?;
    let mut cfg: TelemetryConfig = serde_json::from_str(&raw).ok()?;
    if !is_valid_uuid_v4(&cfg.install_id) {
        cfg.install_id = generate_uuid_v4();
    }
    Some(cfg)
}

/// Load `~/.config/xcloom/telemetry.json`, creating a default enabled (`enabled: true`,
/// opt-out) config with a random local UUID v4 `install_id` if missing or unreadable.
pub fn load_or_init_config(path: &Path) -> TelemetryConfig {
    if let Some(cfg) = load_config_readonly(path) {
        return cfg;
    }
    let cfg = TelemetryConfig {
        enabled: true,
        install_id: generate_uuid_v4(),
        notice_shown: false,
    };
    let _ = save_config(path, &cfg);
    cfg
}

/// Atomically persist `TelemetryConfig` with `0600` permissions on Unix.
pub fn save_config(path: &Path, cfg: &TelemetryConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create telemetry config dir {}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(cfg)? + "\n";
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    fs::write(&tmp, body.as_bytes())
        .with_context(|| format!("write temporary telemetry config {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)
        .with_context(|| format!("commit telemetry config {}", path.display()))?;
    Ok(())
}

/// Determine effective enabled status and optional reason string for an optional persisted config.
/// Telemetry is opt-out (`enabled: true` by default on non-CI hosts) and disabled by default in CI.
pub fn effective_status_for_config(cfg: Option<&TelemetryConfig>) -> (bool, Option<String>) {
    if let Some(env_name) = env_disable_source() {
        return (
            false,
            Some(format!("disabled by environment variable {env_name}")),
        );
    }
    if detect_is_ci() {
        return (
            false,
            Some("disabled by default in CI environment".to_string()),
        );
    }
    match cfg {
        Some(c) if !c.enabled => (
            false,
            Some("disabled by `xcloom telemetry off`".to_string()),
        ),
        None | Some(_) => (true, None),
    }
}

/// Determine effective enabled status and optional reason string.
pub fn effective_status(cfg: &TelemetryConfig) -> (bool, Option<String>) {
    effective_status_for_config(Some(cfg))
}

/// Execute `xcloom telemetry status|off|on`.
pub(crate) fn run_telemetry_sub(sub: TelemetrySub, out: Output) -> Result<()> {
    let path = telemetry_config_path();
    match sub {
        TelemetrySub::Status { json: sub_json } => {
            let cfg_opt = load_config_readonly(&path);
            let (enabled, disabled_reason) = effective_status_for_config(cfg_opt.as_ref());
            let persisted_enabled = cfg_opt.as_ref().map(|c| c.enabled).unwrap_or(true);
            let install_id = cfg_opt.as_ref().map(|c| c.install_id.as_str());
            let notice_shown = cfg_opt.as_ref().is_some_and(|c| c.notice_shown);
            let config_exists = cfg_opt.is_some();
            let env_override = env_disable_source();
            let payload = json!({
                "ok": true,
                "enabled": enabled,
                "persisted_enabled": persisted_enabled,
                "disabled_by_env": env_override,
                "disabled_reason": disabled_reason,
                "install_id": install_id,
                "notice_shown": notice_shown,
                "config_exists": config_exists,
                "config_path": path,
                "endpoint": telemetry_endpoint(),
                "local_log": local_log_path(),
                "is_ci": detect_is_ci(),
                "schema_version": TELEMETRY_SCHEMA_VERSION,
                "collected_fields": COLLECTED_FIELDS,
                "never_collected": NEVER_COLLECTED,
                "opt_out": "Run `xcloom telemetry off` or set DO_NOT_TRACK=1 or XCLOOM_NO_TELEMETRY=1",
            });
            out.emit_or(sub_json, &payload, || {
                let state = if enabled { "enabled" } else { "disabled" };
                println!("XCLoom anonymous telemetry: {state}");
                if let Some(reason) = &disabled_reason {
                    println!("  reason: {reason}");
                }
                match install_id {
                    Some(id) => println!("  install_id: {id}"),
                    None => println!("  install_id: <initialized on first run>"),
                }
                if config_exists {
                    println!("  config: {}", path.display());
                } else {
                    println!("  config: {} (not created yet)", path.display());
                }
                println!("  endpoint: {}", telemetry_endpoint());
                println!("  local copy of sent events: {}", local_log_path().display());
                println!("  collected fields: {}", COLLECTED_FIELDS.join(", "));
                println!("  never collected: {}", NEVER_COLLECTED.join(", "));
                println!(
                    "  opt out: run `xcloom telemetry off`, set DO_NOT_TRACK=1, or set XCLOOM_NO_TELEMETRY=1 (disabled by default in CI)"
                );
            })?;
            Ok(())
        }
        TelemetrySub::Off { json: sub_json } => {
            let mut cfg = load_config_readonly(&path).unwrap_or_else(|| TelemetryConfig {
                enabled: false,
                install_id: generate_uuid_v4(),
                notice_shown: true,
            });
            cfg.enabled = false;
            cfg.notice_shown = true;
            save_config(&path, &cfg)?;
            let payload = json!({
                "ok": true,
                "enabled": false,
                "persisted_enabled": false,
                "install_id": cfg.install_id,
                "config_path": path,
            });
            out.emit_or(sub_json, &payload, || {
                println!(
                    "XCLoom anonymous telemetry is now disabled (saved to {}).",
                    path.display()
                );
            })?;
            Ok(())
        }
        TelemetrySub::On { json: sub_json } => {
            let mut cfg = load_config_readonly(&path).unwrap_or_else(|| TelemetryConfig {
                enabled: true,
                install_id: generate_uuid_v4(),
                notice_shown: true,
            });
            cfg.enabled = true;
            cfg.notice_shown = true;
            save_config(&path, &cfg)?;
            let (effective_enabled, disabled_reason) = effective_status(&cfg);
            let payload = json!({
                "ok": true,
                "enabled": effective_enabled,
                "persisted_enabled": true,
                "disabled_by_env": env_disable_source(),
                "disabled_reason": disabled_reason,
                "install_id": cfg.install_id,
                "config_path": path,
            });
            out.emit_or(sub_json, &payload, || {
                if effective_enabled {
                    println!(
                        "XCLoom anonymous telemetry is now enabled (saved to {}).",
                        path.display()
                    );
                } else {
                    println!(
                        "XCLoom anonymous telemetry preference set to enabled ({}), but remains overridden: {}.",
                        path.display(),
                        disabled_reason.as_deref().unwrap_or("disabled by env")
                    );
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

/// The telemetry notice printed once to `stderr` on the first interactive (non-`--json`,
/// non-MCP-stdio, non-CI) command run. Lines stay under 100 characters, and the trailing blank
/// line separates the notice from the command's own output.
pub fn format_first_run_notice() -> &'static str {
    "xcloom collects anonymous usage stats (no source code, paths or project names).\n\
     This run sent nothing. To turn it off: xcloom telemetry off, or set DO_NOT_TRACK=1.\n\
     Details: https://github.com/xcloom/xcloom/blob/main/docs/telemetry.md\n\
     \n"
}

/// Start tracking a CLI command invocation when telemetry is enabled (opt-out on non-CI hosts;
/// disabled by default in CI environments and when `DO_NOT_TRACK` / `XCLOOM_NO_TELEMETRY` /
/// `xcloom telemetry off` is set).
///
/// On a fresh install (when `telemetry.json` did not exist yet), XCLoom prints the one-time
/// `stderr` notice (for human runs) and does NOT send a telemetry event on that first invocation,
/// giving the user a chance to run `xcloom telemetry off` before any packet is sent. Nothing is
/// sent until the notice has been shown (or the user ran `xcloom telemetry on`), so `--json` and
/// MCP stdio runs on an install that never printed the notice send nothing.
pub(crate) fn begin_cli_invocation(cmd: &Commands, as_json: bool, is_mcp_stdio: bool) {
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
    if is_test_network_suppressed() || env_disable_source().is_some() || detect_is_ci() {
        clear_active();
        return;
    }
    let path = telemetry_config_path();
    let existing = load_config_readonly(&path);
    let was_fresh = existing.is_none();
    let mut cfg = existing.unwrap_or_else(|| load_or_init_config(&path));
    if !cfg.enabled {
        clear_active();
        return;
    }
    // The run that prints the notice sends nothing, so the user can opt out first.
    let notice_now = shows_first_run_notice(command, &cfg, as_json, is_mcp_stdio);
    if notice_now {
        eprint!("{}", format_first_run_notice());
        cfg.notice_shown = true;
        let _ = save_config(&path, &cfg);
    }
    if notice_now || !may_send(&cfg, was_fresh) {
        clear_active();
        return;
    }
    if let Ok(mut active) = ACTIVE_CLI_RUN.lock() {
        *active = Some(ActiveCliRun {
            command,
            started: Instant::now(),
            enabled_for_send: true,
            install_id: cfg.install_id,
        });
    }
}

/// Whether this run prints the one-time notice: a human run (no `--json`, no MCP stdio) that has
/// not seen it yet. `xcloom version` never does: installers and scripts run it to check the
/// install, and like `--version` its output must be the version alone. The notice then waits
/// for the next command, and nothing is sent before it is shown.
fn shows_first_run_notice(
    command: &str,
    cfg: &TelemetryConfig,
    as_json: bool,
    is_mcp_stdio: bool,
) -> bool {
    !cfg.notice_shown && !as_json && !is_mcp_stdio && command != "version"
}

/// Events go out only when telemetry is enabled, the config existed before this run, and the
/// first-run notice was shown (`xcloom telemetry on` also counts as having seen it).
fn may_send(cfg: &TelemetryConfig, was_fresh: bool) -> bool {
    cfg.enabled && cfg.notice_shown && !was_fresh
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
    if !run.enabled_for_send
        || is_test_network_suppressed()
        || env_disable_source().is_some()
        || detect_is_ci()
    {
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

/// Emit a non-blocking fire-and-forget telemetry event for a completed MCP tool call unless
/// opted out (`xcloom telemetry off`, `DO_NOT_TRACK`, `XCLOOM_NO_TELEMETRY`) or running in CI.
/// Never writes to stdout or stderr, and adds zero latency to JSON-RPC replies.
pub(crate) fn spawn_mcp_tool_telemetry(
    tool_name: &str,
    duration: Duration,
    is_error: bool,
    raw_error_code: Option<&str>,
) {
    if is_test_network_suppressed() || env_disable_source().is_some() || detect_is_ci() {
        return;
    }
    let Some(command) = sanitize_mcp_tool_name(tool_name) else {
        return;
    };
    let path = telemetry_config_path();
    let existing = load_config_readonly(&path);
    let was_fresh = existing.is_none();
    let cfg = existing.unwrap_or_else(|| load_or_init_config(&path));
    if !may_send(&cfg, was_fresh) {
        return;
    }
    let event = build_event(
        cfg.install_id,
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
    if lower.contains("untrusted") {
        Some("untrusted_pr")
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
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex as StdMutex};

    #[test]
    fn first_run_notice_is_short_plain_says_nothing_was_sent_and_ends_with_a_blank_line() {
        let notice = format_first_run_notice();
        assert_eq!(
            notice,
            "xcloom collects anonymous usage stats (no source code, paths or project names).\n\
             This run sent nothing. To turn it off: xcloom telemetry off, or set DO_NOT_TRACK=1.\n\
             Details: https://github.com/xcloom/xcloom/blob/main/docs/telemetry.md\n\
             \n"
        );
        assert!(notice.ends_with(".md\n\n"), "{notice:?}");
        for line in notice.lines() {
            assert!(line.chars().count() < 100, "line too long: {line:?}");
            assert!(line.is_ascii(), "non-ASCII (em dash?) in {line:?}");
        }
    }

    #[test]
    fn uuid_v4_generation_and_validation() {
        let a = generate_uuid_v4();
        let b = generate_uuid_v4();
        assert_ne!(a, b);
        assert!(is_valid_uuid_v4(&a), "invalid uuid v4: {a}");
        assert!(is_valid_uuid_v4(&b), "invalid uuid v4: {b}");
        assert!(!is_valid_uuid_v4("not-a-uuid"));
        assert!(!is_valid_uuid_v4("00000000-0000-1000-8000-000000000000"));
        assert!(!is_valid_uuid_v4("00000000-0000-4000-c000-000000000000"));
    }

    #[test]
    fn env_opt_out_respects_do_not_track_and_xcloom_no_telemetry() {
        let mut env = xcloom_test_support::EnvGuard::new();
        {
            env.apply(&[("DO_NOT_TRACK", None), ("XCLOOM_NO_TELEMETRY", None)]);
            assert_eq!(env_disable_source(), None);
        }
        {
            env.apply(&[
                ("DO_NOT_TRACK", Some("0")),
                ("XCLOOM_NO_TELEMETRY", Some("0")),
            ]);
            assert_eq!(env_disable_source(), None);
        }
        {
            env.apply(&[("DO_NOT_TRACK", Some("1")), ("XCLOOM_NO_TELEMETRY", None)]);
            assert_eq!(env_disable_source(), Some("DO_NOT_TRACK"));
        }
        {
            env.apply(&[("DO_NOT_TRACK", Some("yes")), ("XCLOOM_NO_TELEMETRY", None)]);
            assert_eq!(env_disable_source(), Some("DO_NOT_TRACK"));
        }
        {
            env.apply(&[("DO_NOT_TRACK", None), ("XCLOOM_NO_TELEMETRY", Some("1"))]);
            assert_eq!(env_disable_source(), Some("XCLOOM_NO_TELEMETRY"));
        }
    }

    #[test]
    fn config_persistence_roundtrip_and_off_on_transitions() {
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join(".config/xcloom/telemetry.json");
        assert!(load_config_readonly(&path).is_none());
        assert!(!path.exists());

        let cfg = load_or_init_config(&path);
        assert!(
            cfg.enabled,
            "default telemetry config must be opt-out (enabled)"
        );
        assert!(!cfg.notice_shown);
        assert!(is_valid_uuid_v4(&cfg.install_id));
        assert!(path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "telemetry.json must have 0600 permissions");
        }

        let mut opted_off = cfg.clone();
        opted_off.enabled = false;
        opted_off.notice_shown = true;
        save_config(&path, &opted_off).unwrap();

        let reloaded_off = load_or_init_config(&path);
        assert!(!reloaded_off.enabled);
        assert!(reloaded_off.notice_shown);
        assert_eq!(reloaded_off.install_id, cfg.install_id);

        let mut re_enabled = reloaded_off.clone();
        re_enabled.enabled = true;
        save_config(&path, &re_enabled).unwrap();

        let reloaded_on = load_config_readonly(&path).expect("persisted config");
        assert!(reloaded_on.enabled);
        assert!(reloaded_on.notice_shown);
        assert_eq!(reloaded_on.install_id, cfg.install_id);
    }

    const ALL_CI_VARS_CLEARED: &[(&str, Option<&str>)] = &[
        ("CI", None),
        ("GITHUB_ACTIONS", None),
        ("GITLAB_CI", None),
        ("BUILDKITE", None),
        ("CIRCLECI", None),
        ("BITRISE_IO", None),
        ("TRAVIS", None),
        ("JENKINS_URL", None),
        ("TEAMCITY_VERSION", None),
        ("TF_BUILD", None),
        ("XCODE_CLOUD", None),
        ("CI_XCODE_CLOUD", None),
    ];

    #[test]
    fn telemetry_status_is_strictly_readonly_on_fresh_config_dir() {
        let mut env = xcloom_test_support::EnvGuard::new();
        let td = tempfile::tempdir().unwrap();
        let home_str = td.path().to_str().unwrap();
        env.apply(ALL_CI_VARS_CLEARED);
        env.apply(&[
            ("HOME", Some(home_str)),
            ("DO_NOT_TRACK", None),
            ("XCLOOM_NO_TELEMETRY", None),
        ]);

        let cfg_path = telemetry_config_path();
        let cfg_dir = cfg_path.parent().unwrap().to_path_buf();
        assert!(!cfg_path.exists());
        assert!(!cfg_dir.exists());

        let (eff, reason) = effective_status_for_config(load_config_readonly(&cfg_path).as_ref());
        assert!(eff, "fresh non-CI install should default to enabled");
        assert!(reason.is_none(), "unexpected disabled reason: {reason:?}");

        run_telemetry_sub(TelemetrySub::Status { json: true }, Output::new(true)).unwrap();
        run_telemetry_sub(TelemetrySub::Status { json: false }, Output::new(false)).unwrap();
        assert!(
            !cfg_path.exists(),
            "telemetry status must never create telemetry.json on disk"
        );
        assert!(
            !cfg_dir.exists(),
            "telemetry status must never create ~/.config/xcloom on disk"
        );

        // Under CI=true, effective status is disabled by default without creating config files.
        env.set("CI", "true");
        let (ci_eff, ci_reason) =
            effective_status_for_config(load_config_readonly(&cfg_path).as_ref());
        assert!(!ci_eff, "CI=true must disable telemetry by default");
        assert!(
            ci_reason.as_deref().is_some_and(|r| r.contains("CI")),
            "expected CI disabled reason, got: {ci_reason:?}"
        );
    }

    #[test]
    fn opt_out_default_sends_events_and_ci_dnt_off_block() {
        let mut env = xcloom_test_support::EnvGuard::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let received: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
            let recv_clone = received.clone();
            let app = Router::new().route(
                "/v1/telemetry",
                post(move |Json(body): Json<Value>| {
                    let recv = recv_clone.clone();
                    async move {
                        recv.lock().unwrap().push(body);
                        axum::http::StatusCode::ACCEPTED
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let td = tempfile::tempdir().unwrap();
            let home_str = td.path().to_str().unwrap();
            let url = format!("http://{addr}/v1/telemetry");
            env.apply(ALL_CI_VARS_CLEARED);
            let cache_dir = td.path().join("cache");
            env.apply(&[
                ("HOME", Some(home_str)),
                ("XCLOOM_TELEMETRY_URL", Some(&url)),
                ("DO_NOT_TRACK", None),
                ("XCLOOM_NO_TELEMETRY", None),
                ("XCLOOM_LOCAL_CACHE_DIR", cache_dir.to_str()),
            ]);

            let doctor_cmd = Commands::Analysis(crate::AnalysisCommands::Doctor(Box::new(
                crate::DoctorCmdArgs {
                    repo: None,
                    strict: false,
                    offline: false,
                    verbose: false,
                    json: false,
                },
            )));
            let cfg_path = telemetry_config_path();

            // 1. CI=true sends 0 HTTP requests and creates no config file.
            {
                env.set("CI", "true");
                begin_cli_invocation(&doctor_cmd, false, false);
                finish_cli_invocation(0, None).await;
                spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(7), false, None);
                flush_pending_mcp_telemetry().await;
                assert!(
                    received.lock().unwrap().is_empty(),
                    "CI=true must send 0 telemetry HTTP requests by default"
                );
                assert!(
                    !cfg_path.exists(),
                    "CI=true must not create telemetry.json on disk"
                );
                env.remove("CI");
            }

            // 2. Non-CI first run initializes telemetry.json (0600, enabled=true, notice_shown=true)
            //    and sends 0 events on that first run so users can opt out before any network traffic.
            begin_cli_invocation(&doctor_cmd, false, false);
            finish_cli_invocation(0, None).await;
            let persisted =
                load_config_readonly(&cfg_path).expect("first non-CI run must save config");
            assert!(persisted.enabled);
            assert!(persisted.notice_shown);
            assert!(is_valid_uuid_v4(&persisted.install_id));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            assert!(
                received.lock().unwrap().is_empty(),
                "first invocation must NOT send telemetry before the user sees the notice"
            );

            // 3. Subsequent non-CI CLI + MCP invocations deliver events.
            begin_cli_invocation(&doctor_cmd, false, false);
            finish_cli_invocation(0, None).await;
            spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(12), false, None);
            flush_pending_mcp_telemetry().await;
            {
                let items = received.lock().unwrap();
                assert_eq!(
                    items.len(),
                    2,
                    "subsequent non-CI CLI + MCP invocations should deliver 2 events"
                );
                assert_eq!(items[0]["install_id"], json!(persisted.install_id));
                assert_eq!(items[1]["install_id"], json!(persisted.install_id));
            }

            // 3. DO_NOT_TRACK=1 overrides immediately.
            {
                env.set("DO_NOT_TRACK", "1");
                begin_cli_invocation(&doctor_cmd, false, false);
                finish_cli_invocation(0, None).await;
                spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(9), false, None);
                flush_pending_mcp_telemetry().await;
                assert_eq!(
                    received.lock().unwrap().len(),
                    2,
                    "DO_NOT_TRACK=1 must block telemetry immediately"
                );
                env.remove("DO_NOT_TRACK");
            }

            // 4. `xcloom telemetry off` persists disabled=false and stops sending.
            run_telemetry_sub(TelemetrySub::Off { json: false }, Output::new(false)).unwrap();
            begin_cli_invocation(&doctor_cmd, false, false);
            finish_cli_invocation(0, None).await;
            spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(9), false, None);
            flush_pending_mcp_telemetry().await;
            assert_eq!(
                received.lock().unwrap().len(),
                2,
                "`xcloom telemetry off` must block subsequent CLI and MCP events"
            );

            // 5. `xcloom telemetry on` re-enables sending.
            run_telemetry_sub(TelemetrySub::On { json: false }, Output::new(false)).unwrap();
            begin_cli_invocation(&doctor_cmd, true, false);
            finish_cli_invocation(0, None).await;
            assert_eq!(
                received.lock().unwrap().len(),
                3,
                "`xcloom telemetry on` must re-enable subsequent CLI events"
            );

            // The local log holds exactly the events that were sent: nothing from the CI, first
            // run, DO_NOT_TRACK, or `telemetry off` invocations.
            let log = fs::read_to_string(local_log_path()).unwrap();
            let logged: Vec<Value> = log
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(logged.len(), 3);
            assert!(logged
                .iter()
                .all(|e| e["install_id"] == json!(persisted.install_id)));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(local_log_path()).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }

            srv.abort();
        });
    }

    #[test]
    fn strict_sanitizers_reject_paths_and_free_text() {
        assert_eq!(
            sanitize_error_code(Some("XCLOOM-CAR-UNSUPPORTED")).as_deref(),
            Some("XCLOOM-CAR-UNSUPPORTED")
        );
        assert_eq!(
            sanitize_error_code(Some("project_not_found")).as_deref(),
            Some("project_not_found")
        );
        assert_eq!(
            sanitize_error_code(Some("error: /Users/alice/SecretApp/App.swift failed")),
            None
        );
        assert_eq!(
            normalize_fallback_reason_code(Some(
                "target MySecretWidget in /Users/alice/Proj uses unsupported Run Script phase"
            )),
            Some("script_or_plugin_phase")
        );
        assert_eq!(
            normalize_fallback_reason_code(Some("untrusted_pr mode disables direct scripts")),
            Some("untrusted_pr")
        );
        assert_eq!(normalize_engine(Some("direct")), Some("direct"));
        assert_eq!(normalize_engine(Some("xcodebuild")), Some("xcodebuild"));
        assert_eq!(normalize_engine(Some("/usr/bin/xcodebuild")), None);
        assert_eq!(sanitize_version_major_minor("26.6.2"), "26.6");
    }

    #[test]
    fn serialized_event_contains_only_whitelisted_keys() {
        let ev = build_event(
            generate_uuid_v4(),
            "cli",
            "build",
            1250,
            0,
            Some("XCLOOM-CAR-UNSUPPORTED"),
            TelemetryExtra {
                engine: Some("direct"),
                fallback_reason_code: None,
                slim_mode: None,
                remote_cas: Some("cloud"),
                cas_hits: Some(42),
                cas_misses: Some(3),
                perf: BuildPerf {
                    compile_ms: Some(1),
                    link_ms: Some(2),
                    assets_ms: Some(3),
                    cas_pull_ms: Some(4),
                    cas_push_ms: Some(5),
                    cas_saved_recompute_ms: Some(6),
                    pcm_outcome: Some("warm".into()),
                    primary_buckets_built: Some(7),
                    aux_dep_buckets_built: Some(8),
                    swift_target_count_bucket: Some("2-5".into()),
                    bundle_sign_ms: Some(9),
                    cas_hits_with_cost: Some(10),
                },
            },
        );
        let val = serde_json::to_value(&ev).unwrap();
        let obj = val.as_object().unwrap();
        for key in obj.keys() {
            assert!(
                COLLECTED_FIELDS.contains(&key.as_str()),
                "non-whitelisted telemetry field found: {key}"
            );
        }
        assert_eq!(obj["schema_version"], json!(1));
        assert_eq!(obj["command"], json!("build"));
        assert_eq!(obj["engine"], json!("direct"));
        assert_eq!(obj["remote_cas"], json!("cloud"));
    }

    #[tokio::test]
    async fn send_event_bounded_delivers_to_loopback_and_silently_drops_on_unreachable() {
        let received: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let recv_clone = received.clone();
        let app = Router::new().route(
            "/v1/telemetry",
            post(move |Json(body): Json<Value>| {
                let recv = recv_clone.clone();
                async move {
                    recv.lock().unwrap().push(body);
                    axum::http::StatusCode::ACCEPTED
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ev = build_event(
            generate_uuid_v4(),
            "cli",
            "doctor",
            17,
            0,
            None,
            TelemetryExtra::default(),
        );
        send_event_bounded(&format!("http://{addr}/v1/telemetry"), &ev).await;
        srv.abort();

        {
            let items = received.lock().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["command"], json!("doctor"));
            assert_eq!(items[0]["install_id"], json!(ev.install_id));
        }

        // Closed loopback port returns immediately and silently without error.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let t0 = Instant::now();
        send_event_bounded(&format!("http://{closed_addr}/v1/telemetry"), &ev).await;
        assert!(
            t0.elapsed() < Duration::from_millis(TELEMETRY_TOTAL_TIMEOUT_MS + 150),
            "closed-port drop took too long: {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn json_and_mcp_runs_send_nothing_until_the_notice_was_shown() {
        let mut env = xcloom_test_support::EnvGuard::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let received: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
            let recv_clone = received.clone();
            let app = Router::new().route(
                "/v1/telemetry",
                post(move |Json(body): Json<Value>| {
                    let recv = recv_clone.clone();
                    async move {
                        recv.lock().unwrap().push(body);
                        axum::http::StatusCode::ACCEPTED
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let td = tempfile::tempdir().unwrap();
            let home_str = td.path().to_str().unwrap();
            let url = format!("http://{addr}/v1/telemetry");
            env.apply(ALL_CI_VARS_CLEARED);
            let cache_dir = td.path().join("cache");
            env.apply(&[
                ("HOME", Some(home_str)),
                ("XCLOOM_TELEMETRY_URL", Some(&url)),
                ("DO_NOT_TRACK", None),
                ("XCLOOM_NO_TELEMETRY", None),
                ("XCLOOM_LOCAL_CACHE_DIR", cache_dir.to_str()),
            ]);
            let doctor_cmd = Commands::Analysis(crate::AnalysisCommands::Doctor(Box::new(
                crate::DoctorCmdArgs {
                    repo: None,
                    strict: false,
                    offline: false,
                    verbose: false,
                    json: true,
                },
            )));
            let cfg_path = telemetry_config_path();

            // Fresh install driven only by `--json` and MCP stdio: the notice is never printed.
            for _ in 0..3 {
                begin_cli_invocation(&doctor_cmd, true, false);
                finish_cli_invocation(0, None).await;
                begin_cli_invocation(&doctor_cmd, false, true);
                finish_cli_invocation(0, None).await;
                spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(5), false, None);
                flush_pending_mcp_telemetry().await;
            }
            let cfg = load_config_readonly(&cfg_path).expect("config written");
            assert!(cfg.enabled && !cfg.notice_shown);
            assert!(
                received.lock().unwrap().is_empty(),
                "no event may leave before the first-run notice was shown"
            );

            // One interactive run shows the notice and sends nothing itself; later `--json` and
            // MCP runs may send.
            begin_cli_invocation(&doctor_cmd, false, false);
            finish_cli_invocation(0, None).await;
            assert!(load_config_readonly(&cfg_path).unwrap().notice_shown);
            assert!(received.lock().unwrap().is_empty());
            begin_cli_invocation(&doctor_cmd, true, false);
            finish_cli_invocation(0, None).await;
            spawn_mcp_tool_telemetry("xcloom_doctor", Duration::from_millis(5), false, None);
            flush_pending_mcp_telemetry().await;
            assert_eq!(received.lock().unwrap().len(), 2);
            let log = fs::read_to_string(local_log_path()).unwrap();
            assert_eq!(
                log.lines().count(),
                2,
                "only sent events are logged locally"
            );
            srv.abort();
        });
    }

    /// Every `worker` subcommand that the worker command marks as unattended plumbing sends no
    /// telemetry (and so never shows the first-run notice); every other one reports `worker`.
    #[cfg(feature = "cluster-worker")]
    #[test]
    fn unattended_worker_subcommands_send_no_telemetry() {
        use clap::{CommandFactory, Parser};
        let cmd = crate::Cli::command();
        let worker = cmd.find_subcommand("worker").expect("worker subcommand");
        let mut argvs: Vec<Vec<String>> =
            vec![vec!["xcloom".into(), "worker".into(), "--once".into()]];
        for sub in worker.get_subcommands() {
            argvs.push(vec![
                "xcloom".into(),
                "worker".into(),
                sub.get_name().to_string(),
            ]);
        }
        let (mut silent, mut reported) = (0, 0);
        for argv in &argvs {
            // Subcommands with required flags do not parse bare; only parsed ones are judged.
            let Ok(cli) = crate::Cli::try_parse_from(argv) else {
                continue;
            };
            let crate::Commands::Worker(ref w) = cli.cmd else {
                panic!("{argv:?} must parse as the worker command");
            };
            let expected = w.sends_telemetry().then_some("worker");
            assert_eq!(command_name_for_cli(&cli.cmd), expected, "{argv:?}");
            if expected.is_some() {
                reported += 1;
            } else {
                silent += 1;
            }
        }
        assert!(silent >= 1, "no unattended worker subcommand was inspected");
        assert!(reported >= 1, "the polling worker must report `worker`");
    }
}
