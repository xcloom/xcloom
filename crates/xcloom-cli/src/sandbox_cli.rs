use crate::feel_cli::decode_png_file_to_rgba8;
use anyhow::{bail, Context, Result};
use axum::routing::get;
use axum::Router;
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use xcloom_sandbox::{
    assert_zero_tcc_media_symbols, compile_virtual_peripherals_dylib_for_platform,
    compose_multi_surface_board, decode_bmp_to_rgba, decode_wav_pcm16,
    inspect_undefined_symbols_nm, validate_virtual_peripherals_platform,
    virtual_peripherals_ios_simulator_objc_source, BoardComposeOptions, BoardImageFormat,
    ChaosProxyServer, NetworkProfile, RgbaFrame, ScenarioExecutor, SurfaceCapture, SurfaceFrameSet,
    SystemScenario, VirtualNetworkChaosConfig, VirtualPeripheralConfig,
    VirtualPeripheralController, MAX_WAV_BYTES,
};
use xcloom_sim::{
    cleanup_stale_probe_temp_files, clear_stale_sim_location_if_dirty,
    compile_ios_simulator_objc_dylib, detect_dyld_load_error, get_simulator_app_data_container,
    is_launch_signal_cancelled, parse_simctl_launched_pid,
    simctl_privacy_grant_location_cancellable, simctl_push_apns_cancellable,
    validate_explicit_sim_udid, verify_ios_simulator_dylib_file, verify_sim_app_installed,
    SimInstrumentedLaunchSpec, SimLiveLaunch, SimLocationGuard,
};

const MAX_CONFIG_JSON_BYTES: usize = 1024 * 1024;
const MAX_APNS_JSON_BYTES: usize = 4096;
const NOT_INJECTED_NETWORK_STACKS: [&str; 5] = [
    "Network.framework",
    "NWConnection",
    "WKWebView",
    "URLSessionBackground",
    "SwiftNIO/gRPC",
];
static SANDBOX_RUN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Subcommand, Debug, Clone)]
pub enum SandboxSub {
    /// Compile libXCLoomVirtualPeripherals.dylib for macOS or iOS Simulator
    BuildPeripherals {
        /// Destination path for the compiled libXCLoomVirtualPeripherals.dylib
        #[arg(long)]
        out: PathBuf,
        /// Target platform (`macos` or `ios-simulator`; `ios` and `ios-device` return XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED)
        #[arg(long, default_value = "macos")]
        platform: String,
    },
    /// Launch an installed iOS Simulator app with real GPS simulation, in-process NSURLProtocol fault injection, and optional APNs push
    RunSim {
        /// Explicit booted simulator UUID (required; implicit "booted" is refused on shared machines)
        #[arg(long)]
        udid: String,
        /// Installed app bundle identifier on the target simulator
        #[arg(long = "bundle-id")]
        bundle_id: String,
        /// Optional pre-compiled iphonesimulator libXCLoomVirtualPeripherals.dylib (auto-compiled if omitted)
        #[arg(long = "vp-dylib")]
        vp_dylib: Option<PathBuf>,
        /// Optional JSON file configuring simulator GPS location (audio and StoreKit report `not_injected`)
        #[arg(long = "vp-config")]
        vp_config: Option<PathBuf>,
        /// Optional JSON file configuring in-process NSURLProtocol HTTP/HTTPS fault injection
        #[arg(long = "chaos-scenario")]
        chaos_scenario: Option<PathBuf>,
        /// Optional APNs JSON payload file (<= 4096 bytes, must contain "aps") delivered via `xcrun simctl push`
        #[arg(long = "apns-payload")]
        apns_payload: Option<PathBuf>,
        /// Optional destination path to preserve the live vp_init/vp_net JSONL evidence log
        #[arg(long = "vp-log")]
        vp_log: Option<PathBuf>,
        /// Bounded run timeout in seconds (must be > 0)
        #[arg(long = "timeout-secs", default_value_t = 15)]
        timeout_secs: u64,
        /// Keep the app, NSURLProtocol hooks, and simulated GPS active for up to N seconds (exits early if app exits)
        #[arg(long = "hold-secs", default_value_t = 0)]
        hold_secs: u64,
        /// Explicitly grant CoreLocation privacy via `xcrun simctl privacy <udid> grant location <bundle_id>` (reported as `location_privacy_mutated: true`)
        #[arg(long = "grant-location-privacy")]
        grant_location_privacy: bool,
        /// Terminate an existing running instance of the app before launching
        #[arg(long = "terminate-existing")]
        terminate_existing: bool,
    },
    /// Stitch real multi-surface PNG captures (MainApp, DynamicIsland, LiveActivity, HomeWidget) into one board
    ComposeBoard {
        /// JSON manifest mapping surface keys (`main_app`, `dynamic_island`, `lock_screen_live_activity`, `home_widget`) to PNG paths
        #[arg(long)]
        manifest: PathBuf,
        /// Destination PNG path for the stitched composite board (written only when at least one surface is captured)
        #[arg(long)]
        out: PathBuf,
        /// Pixel padding around and between placed surface panels
        #[arg(long, default_value_t = 16)]
        padding: u32,
    },
    /// Start an ephemeral local ChaosProxyServer against a local upstream and verify deterministic fault injection
    ChaosCheck {
        /// Fault profile mode: clean, http-fault, mid-stream-cut, blackhole (stalls until timeout), tcp-reset (immediate TCP RST; alias: reset), latency, or drop (alias: deterministic-drop)
        #[arg(long)]
        mode: String,
        /// HTTP status code injected when `--mode http-fault` is selected
        #[arg(long, default_value_t = 503)]
        status: u16,
        /// Byte cutoff before terminating the stream when `--mode mid-stream-cut` is selected
        #[arg(long = "cut-bytes", default_value_t = 64)]
        cut_bytes: usize,
        /// Forwarding delay in milliseconds (1..=30000) when `--mode latency` is selected
        #[arg(long = "delay-ms", default_value_t = 75)]
        delay_ms: u64,
        /// Drop every N-th request (1..=100) when `--mode drop` / `deterministic-drop` is selected
        #[arg(long = "drop-every", default_value_t = 2)]
        drop_every: usize,
    },
    /// Execute a multi-step SystemScenario JSON against a live ChaosProxyServer and VirtualPeripheralController
    Scenario {
        /// Path to a SystemScenario JSON file (`{"name": "...", "steps": [...]}`)
        #[arg(long)]
        scenario: PathBuf,
        /// Directory for deterministic XCLOOM_VP_DIR virtual peripheral fixtures (created if absent)
        #[arg(long = "vp-dir")]
        vp_dir: PathBuf,
        /// Optional 16-bit PCM WAV file staged into `<vp-dir>/audio.wav` via VirtualPeripheralController
        #[arg(long = "audio-wav")]
        audio_wav: Option<PathBuf>,
        /// Optional PNG or BMP image staged into `<vp-dir>/camera.rgba` via VirtualPeripheralController
        #[arg(long = "camera-image")]
        camera_image: Option<PathBuf>,
        /// Optional upstream HTTP(S) base URL for the live ChaosProxyServer (defaults to an ephemeral loopback upstream)
        #[arg(long = "upstream-url")]
        upstream_url: Option<String>,
    },
}

pub async fn run_sandbox_sub(sub: SandboxSub, as_json: bool) -> Result<()> {
    match sub {
        SandboxSub::BuildPeripherals { out, platform } => {
            let report = execute_build_peripherals(&out, &platform)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if report["platform"].as_str() == Some("ios-simulator") {
                println!(
                    "xcloom sandbox build-peripherals: compiled {} (platform=ios-simulator, arch={}, macho_platform_id={}, mechanism=NSURLSession_protocolClasses_swizzle)",
                    out.display(),
                    report["arch"].as_str().unwrap_or(""),
                    report["macho_platform_id"],
                );
            } else {
                println!(
                    "xcloom sandbox build-peripherals: compiled {} (platform={}, undefined_symbols={})",
                    out.display(),
                    report["platform"].as_str().unwrap_or("macos"),
                    report["undefined_symbol_count"]
                );
            }
            Ok(())
        }
        SandboxSub::RunSim {
            udid,
            bundle_id,
            vp_dylib,
            vp_config,
            chaos_scenario,
            apns_payload,
            vp_log,
            timeout_secs,
            hold_secs,
            grant_location_privacy,
            terminate_existing,
        } => {
            let opts = RunSimOptions {
                udid,
                bundle_id,
                vp_dylib,
                vp_config,
                chaos_scenario,
                apns_payload,
                vp_log,
                timeout_secs,
                hold_secs,
                grant_location_privacy,
                terminate_existing,
            };
            let report = execute_run_sim(opts).await?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if report["ok"].as_bool() == Some(false) {
                eprintln!(
                    "xcloom sandbox run-sim: FAILED udid={} bundle_id={} pid={} chaos_status={} intercepted_requests={} faulted_requests={} log={}",
                    report["udid"].as_str().unwrap_or(""),
                    report["bundle_id"].as_str().unwrap_or(""),
                    report["pid"],
                    report["peripherals"]["network_chaos"]["status"]
                        .as_str()
                        .unwrap_or("failed"),
                    report["intercepted_requests"],
                    report["faulted_requests"],
                    report["vp_log_path"].as_str().unwrap_or(""),
                );
            } else {
                println!(
                    "xcloom sandbox run-sim: udid={} bundle_id={} pid={} vp_init_verified={} gps={} intercepted_requests={} faulted_requests={} apns_simctl_exit_zero={} log={}",
                    report["udid"].as_str().unwrap_or(""),
                    report["bundle_id"].as_str().unwrap_or(""),
                    report["pid"],
                    report["vp_init_verified"],
                    report["peripherals"]["location"]["status"].as_str().unwrap_or(""),
                    report["intercepted_requests"],
                    report["faulted_requests"],
                    report["apns_simctl_exit_zero"],
                    report["vp_log_path"].as_str().unwrap_or(""),
                );
            }
            if report["ok"].as_bool() == Some(false) {
                let reason = report["failure_reason"]
                    .as_str()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| {
                        let status = report["peripherals"]["network_chaos"]["status"]
                            .as_str()
                            .unwrap_or("failed");
                        format!(
                            "sandbox run-sim failed: network chaos status={status} (intercepted_requests={})",
                            report["intercepted_requests"]
                        )
                    });
                return Err(crate::output::CliError::err(
                    "sandbox_run_sim_failed",
                    reason,
                ));
            }
            Ok(())
        }
        SandboxSub::ComposeBoard {
            manifest,
            out,
            padding,
        } => {
            let (report, unavailable_err) = execute_compose_board(&manifest, &out, padding)?;
            if as_json {
                crate::output::emit_json_report(
                    &report,
                    unavailable_err.as_deref().map(|m| ("runtime_error", m)),
                )?;
            } else if report["wrote_output"].as_bool().unwrap_or(false) {
                println!(
                    "xcloom sandbox compose-board: stitched {} surface(s) -> {} (unavailable={})",
                    report["captured_count"],
                    out.display(),
                    report["unavailable_count"]
                );
            } else {
                eprintln!(
                    "xcloom sandbox compose-board: composite unavailable (0 captured surfaces; no output written)"
                );
            }
            if let Some(reason) = unavailable_err {
                bail!("{reason}");
            }
            Ok(())
        }
        SandboxSub::ChaosCheck {
            mode,
            status,
            cut_bytes,
            delay_ms,
            drop_every,
        } => {
            let report =
                execute_chaos_check(&mode, status, cut_bytes, delay_ms, drop_every).await?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom sandbox chaos-check: mode={} verified={} status={:?} bytes={} transport_error={}",
                    mode,
                    report["verified"],
                    report["observed_status"],
                    report["observed_bytes"],
                    report["transport_error"].as_bool().unwrap_or(false)
                );
            }
            Ok(())
        }
        SandboxSub::Scenario {
            scenario,
            vp_dir,
            audio_wav,
            camera_image,
            upstream_url,
        } => {
            let report = execute_sandbox_scenario(
                &scenario,
                &vp_dir,
                audio_wav.as_deref(),
                camera_image.as_deref(),
                upstream_url.as_deref(),
            )
            .await?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom sandbox scenario: name={} steps={} vp_dir={}",
                    report["name"].as_str().unwrap_or(""),
                    report["step_count"],
                    vp_dir.display(),
                );
            }
            Ok(())
        }
    }
}

fn execute_build_peripherals(out: &Path, platform: &str) -> Result<Value> {
    let target_platform = validate_virtual_peripherals_platform(platform)?;
    if !cfg!(target_os = "macos") {
        bail!("compiling Darwin libXCLoomVirtualPeripherals.dylib requires macOS with clang");
    }
    let scratch =
        tempfile::tempdir().context("creating temporary virtual peripherals build dir")?;
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent dir {}", parent.display()))?;
    }

    match target_platform {
        "macos" => {
            let compiled =
                compile_virtual_peripherals_dylib_for_platform(scratch.path(), target_platform)?;
            let undefined_syms = inspect_undefined_symbols_nm(&compiled.dylib_path)?;
            assert_zero_tcc_media_symbols(&undefined_syms)?;

            fs::copy(&compiled.dylib_path, out).with_context(|| {
                format!(
                    "copying {} to {}",
                    compiled.dylib_path.display(),
                    out.display()
                )
            })?;
            let bytes = fs::read(out).with_context(|| format!("reading {}", out.display()))?;
            let digest = hex::encode(Sha256::digest(&bytes));
            Ok(json!({
                "ok": true,
                "platform": target_platform,
                "dylib_path": out,
                "bytes": bytes.len(),
                "sha256": digest,
                "zero_tcc_media_symbols_verified": true,
                "undefined_symbol_count": undefined_syms.len(),
            }))
        }
        "ios-simulator" => {
            let staged = scratch.path().join("libXCLoomVirtualPeripherals.dylib");
            let objc_src = virtual_peripherals_ios_simulator_objc_source();
            let compiled = compile_ios_simulator_objc_dylib(&objc_src, &staged, &["Foundation"])?;

            fs::copy(&compiled.path, out).with_context(|| {
                format!("copying {} to {}", compiled.path.display(), out.display())
            })?;
            let _verified = verify_ios_simulator_dylib_file(out)?;
            let bytes = fs::read(out).with_context(|| format!("reading {}", out.display()))?;
            let digest = hex::encode(Sha256::digest(&bytes));
            Ok(json!({
                "ok": true,
                "platform": target_platform,
                "dylib_path": out,
                "bytes": bytes.len(),
                "sha256": digest,
                "arch": compiled.arch,
                "target_triple": compiled.target_triple,
                "macho_platform": compiled.platform,
                "macho_platform_id": compiled.platform.platform_id(),
                "minos": compiled.minos,
                "sdk_version": compiled.sdk_version,
                "adhoc_signed": compiled.adhoc_signed,
                "linked_frameworks": ["Foundation"],
                "mechanism": "NSURLSession_protocolClasses_swizzle",
                "session_protocol_classes_hook": true,
                "audio_interception": "not_injected",
                "storekit_interception": "not_injected",
            }))
        }
        other => {
            bail!("XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED: unsupported target platform '{other}'")
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RunSimOptions {
    pub udid: String,
    pub bundle_id: String,
    pub vp_dylib: Option<PathBuf>,
    pub vp_config: Option<PathBuf>,
    pub chaos_scenario: Option<PathBuf>,
    pub apns_payload: Option<PathBuf>,
    pub vp_log: Option<PathBuf>,
    pub timeout_secs: u64,
    pub hold_secs: u64,
    pub grant_location_privacy: bool,
    pub terminate_existing: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SimLocationInput {
    lat: f64,
    lon: f64,
    #[serde(default)]
    accuracy_m: Option<f64>,
    #[serde(default)]
    signal_lost: Option<bool>,
}

impl SimLocationInput {
    fn validate(&self) -> Result<()> {
        if !self.lat.is_finite() || !(-90.0..=90.0).contains(&self.lat) {
            bail!(
                "invalid location.lat {} (must be finite in -90..=90)",
                self.lat
            );
        }
        if !self.lon.is_finite() || !(-180.0..=180.0).contains(&self.lon) {
            bail!(
                "invalid location.lon {} (must be finite in -180..=180)",
                self.lon
            );
        }
        if self.signal_lost == Some(true) {
            bail!(
                "XCLOOM-SANDBOX-LOCATION-UNSUPPORTED: location.signal_lost=true is not supported by xcrun simctl location set (which only sets lat,lon coordinates)"
            );
        }
        if self.accuracy_m.is_some() {
            bail!(
                "XCLOOM-SANDBOX-LOCATION-UNSUPPORTED: location.accuracy_m is not supported by xcrun simctl location set (which only accepts lat and lon); omit accuracy_m"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SimVpConfigInput {
    #[serde(default)]
    audio_wav_path: Option<PathBuf>,
    #[serde(default)]
    location: Option<SimLocationInput>,
    #[serde(default)]
    network_chaos: Option<ChaosScenarioConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChaosScenarioConfig {
    /// Explicit hostnames or domain wildcards (`"api.example.com"`, `"*.example.com"`, `"127.0.0.1"`)
    /// matching fault injection rules in `XCLoomChaosURLProtocol`. Empty `match_hosts` and global `"*"`
    /// are rejected to prevent hijacking unrelated app traffic.
    #[serde(default)]
    match_hosts: Vec<String>,
    #[serde(default = "default_chaos_mode")]
    mode: String,
    #[serde(default = "default_fault_path_prefix")]
    path_prefix: String,
    #[serde(default = "default_fault_status")]
    status_code: u16,
    #[serde(default)]
    body: Option<String>,
    #[serde(default = "default_drop_every_nth")]
    drop_every_nth: usize,
    #[serde(default)]
    latency_ms: u64,
    /// Minimum number of real fault-matching requests originated by the iOS simulator app that
    /// `XCLoomChaosURLProtocol` must intercept before returning `ok: true` (0 disables the minimum check).
    #[serde(default)]
    min_app_requests: u64,
}

fn default_chaos_mode() -> String {
    "http-fault".to_string()
}

fn default_fault_path_prefix() -> String {
    "/api/fault".to_string()
}

fn default_fault_status() -> u16 {
    502
}

fn default_drop_every_nth() -> usize {
    2
}

fn validate_chaos_match_host(raw: &str) -> Result<String> {
    let h = raw.trim().to_ascii_lowercase();
    if h.is_empty() {
        bail!(
            "XCLOOM-SANDBOX-CHAOS-INVALID: match_hosts entries must be non-empty hostnames or '*.domain' wildcards"
        );
    }
    if h == "*" {
        bail!(
            "XCLOOM-SANDBOX-CHAOS-INVALID: global wildcard '*' in match_hosts is rejected to avoid hijacking unrelated app traffic; specify explicit hostnames (e.g. '127.0.0.1', 'api.example.com') or domain wildcards ('*.example.com')"
        );
    }
    if h.chars().any(|c| c.is_whitespace() || c.is_control()) || h.contains('/') || h.contains(':')
    {
        bail!(
            "XCLOOM-SANDBOX-CHAOS-INVALID: match_hosts entry '{raw}' must be a bare hostname or '*.domain' wildcard (no scheme/port/path)"
        );
    }
    if let Some(rest) = h.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || rest.starts_with('.') || rest.ends_with('.') {
            bail!("XCLOOM-SANDBOX-CHAOS-INVALID: invalid domain wildcard '{raw}' in match_hosts");
        }
    } else if h.contains('*') {
        bail!(
            "XCLOOM-SANDBOX-CHAOS-INVALID: wildcard '*' is only supported as a leading '*.domain' prefix, got '{raw}'"
        );
    }
    Ok(h)
}

impl ChaosScenarioConfig {
    fn to_virtual_network_chaos_config(&self) -> Result<Option<VirtualNetworkChaosConfig>> {
        let mode = self.mode.trim().to_ascii_lowercase();
        if mode == "clean" {
            if self.min_app_requests > 0 {
                bail!(
                    "XCLOOM-SANDBOX-CHAOS-INVALID: chaos mode 'clean' disables NSURLProtocol interception and cannot enforce min_app_requests={} (> 0)",
                    self.min_app_requests
                );
            }
            return Ok(None);
        }
        if mode == "latency" {
            bail!(
                "XCLOOM-SANDBOX-CHAOS-UNSUPPORTED: latency-only passthrough without a terminal fault is unsupported in NSURLProtocol mode (would bypass native cookies, TLS pinning, URLCache, and WebSockets); combine latency_ms with http-fault, connection-drop, or deterministic-drop"
            );
        }
        if self.latency_ms > 30_000 {
            bail!(
                "chaos scenario latency_ms {} exceeds maximum 30000 ms",
                self.latency_ms
            );
        }

        match mode.as_str() {
            "http-fault" => {
                if !(400..=599).contains(&self.status_code) {
                    bail!(
                        "chaos scenario http-fault status_code must be in 400..=599 (got {})",
                        self.status_code
                    );
                }
                if !self.path_prefix.is_empty() && !self.path_prefix.starts_with('/') {
                    bail!(
                        "chaos scenario path_prefix '{}' must start with '/'",
                        self.path_prefix
                    );
                }
            }
            "blackhole" => {
                if self.latency_ms > 0 {
                    bail!(
                        "XCLOOM-SANDBOX-CHAOS-INVALID: blackhole mode holds requests until the app's own timeout or cancellation and does not support non-zero latency_ms (got {}); omit latency_ms or use http-fault, connection-drop, or deterministic-drop",
                        self.latency_ms
                    );
                }
                if !self.path_prefix.is_empty() && !self.path_prefix.starts_with('/') {
                    bail!(
                        "chaos scenario path_prefix '{}' must start with '/'",
                        self.path_prefix
                    );
                }
            }
            "connection-drop" => {
                if !self.path_prefix.is_empty() && !self.path_prefix.starts_with('/') {
                    bail!(
                        "chaos scenario path_prefix '{}' must start with '/'",
                        self.path_prefix
                    );
                }
            }
            "deterministic-drop" => {
                if self.drop_every_nth == 0 {
                    bail!("chaos scenario drop_every_nth must be > 0");
                }
                if !self.path_prefix.is_empty() && !self.path_prefix.starts_with('/') {
                    bail!(
                        "chaos scenario path_prefix '{}' must start with '/'",
                        self.path_prefix
                    );
                }
            }
            other => bail!(
                "unsupported chaos scenario mode '{other}'; expected one of: clean, http-fault, blackhole, connection-drop, deterministic-drop"
            ),
        }

        if self.match_hosts.is_empty() {
            bail!(
                "XCLOOM-SANDBOX-CHAOS-INVALID: match_hosts is required and must contain at least one explicit hostname or '*.domain' wildcard (never defaults to '*')"
            );
        }
        let mut normalized_hosts = Vec::with_capacity(self.match_hosts.len());
        for raw in &self.match_hosts {
            normalized_hosts.push(validate_chaos_match_host(raw)?);
        }

        let body = if mode == "http-fault" {
            Some(self.body.clone().unwrap_or_else(|| {
                format!("{{\"chaos_fault\":true,\"status\":{}}}", self.status_code)
            }))
        } else {
            None
        };

        Ok(Some(VirtualNetworkChaosConfig {
            mode,
            match_hosts: normalized_hosts,
            path_prefix: self.path_prefix.clone(),
            status_code: (self.mode.eq_ignore_ascii_case("http-fault")).then_some(self.status_code),
            body,
            drop_every_nth: (self.mode.eq_ignore_ascii_case("deterministic-drop"))
                .then_some(self.drop_every_nth),
            latency_ms: (self.latency_ms > 0).then_some(self.latency_ms),
        }))
    }
}

/// Strictly open and read a regular file without following symlinks or blocking on FIFOs
/// (`O_NOFOLLOW | O_NONBLOCK` + `fstat` `S_ISREG` + bounded read).
pub(crate) fn read_regular_file_no_follow(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    anyhow::anyhow!(
                        "refusing symlink for {label} '{}' (zero-symlink O_NOFOLLOW confinement)",
                        path.display()
                    )
                } else {
                    anyhow::Error::new(err).context(format!(
                        "opening {label} '{}' with O_NOFOLLOW | O_NONBLOCK",
                        path.display()
                    ))
                }
            })?
    };

    #[cfg(not(unix))]
    let file = {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("stat {label} '{}'", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlink for {label} '{}' (zero-symlink confinement)",
                path.display()
            );
        }
        OpenOptions::new()
            .read(true)
            .open(path)
            .with_context(|| format!("opening {label} '{}'", path.display()))?
    };

    let meta = file
        .metadata()
        .with_context(|| format!("fstat {label} '{}'", path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing non-regular file (FIFO/directory/device) for {label} '{}'",
            path.display()
        );
    }
    if meta.len() > max_bytes as u64 {
        bail!(
            "{label} '{}' exceeds maximum allowed size ({} > {max_bytes} bytes)",
            path.display(),
            meta.len()
        );
    }

    let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    let mut bounded = file.take((max_bytes as u64).saturating_add(1));
    bounded
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {label} '{}'", path.display()))?;
    if buf.len() > max_bytes {
        bail!(
            "{label} '{}' grew past maximum allowed size ({max_bytes} bytes)",
            path.display()
        );
    }
    Ok(buf)
}

/// Strictly verify an existing regular file without following symlinks or blocking on FIFOs.
fn verify_regular_file_no_follow(path: &Path, label: &str) -> Result<()> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    anyhow::anyhow!(
                        "refusing symlink for {label} '{}' (zero-symlink O_NOFOLLOW confinement)",
                        path.display()
                    )
                } else {
                    anyhow::Error::new(err).context(format!(
                        "opening {label} '{}' with O_NOFOLLOW | O_NONBLOCK",
                        path.display()
                    ))
                }
            })?
    };

    #[cfg(not(unix))]
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .with_context(|| format!("opening {label} '{}'", path.display()))?;

    let meta = file
        .metadata()
        .with_context(|| format!("fstat {label} '{}'", path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing non-regular file (FIFO/directory/device) for {label} '{}'",
            path.display()
        );
    }
    Ok(())
}

/// Reject an existing symlink or non-regular file at an output destination before writing.
fn verify_output_destination_no_follow(path: &Path, label: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to write {label} through existing symlink '{}'",
                    path.display()
                );
            }
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to write {label} to existing non-regular path '{}'",
                    path.display()
                );
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("stat {label} '{}'", path.display())),
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct StageCleanupGuard {
    paths: Vec<PathBuf>,
}

impl StageCleanupGuard {
    fn new() -> Self {
        Self { paths: Vec::new() }
    }

    fn track(&mut self, path: PathBuf) {
        self.paths.push(path);
    }
}

impl Drop for StageCleanupGuard {
    fn drop(&mut self) {
        for p in self.paths.iter().rev() {
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.file_type().is_dir() {
                    let _rm = fs::remove_dir_all(p);
                } else {
                    let _rm = fs::remove_file(p);
                }
            }
        }
    }
}

struct ExpectedVpFeeds {
    expect_config: bool,
    expect_session_swizzle: bool,
}

#[derive(Debug, Default)]
struct VpNetSummary {
    intercepted_requests: u64,
    faulted_requests: u64,
    events: Vec<Value>,
}

fn check_pre_launch_cancelled(cancel: &AtomicBool, phase: &str) -> Result<()> {
    if cancel.load(Ordering::Acquire) {
        bail!("sandbox run-sim canceled during {phase} (request canceled)");
    }
    Ok(())
}

fn check_active_cancelled(cancel: &AtomicBool, phase: &str) -> Result<()> {
    if cancel.load(Ordering::Acquire) {
        bail!("sandbox run-sim canceled during {phase} (request canceled)");
    }
    if let Some(sig) = is_launch_signal_cancelled() {
        bail!("sandbox run-sim canceled during {phase} (signal {sig})");
    }
    Ok(())
}

fn parse_verified_vp_init(
    log_path: &Path,
    expected_pid: Option<u32>,
    expected: &ExpectedVpFeeds,
) -> Result<Option<(u32, Value)>> {
    if !log_path.is_file() {
        return Ok(None);
    }
    let raw = match fs::read_to_string(log_path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("reading live vp_init log {}", log_path.display()));
        }
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val["event"].as_str() != Some("vp_init") {
            continue;
        }
        let logged_pid = val["pid"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "vp_init record at {} did not contain a valid positive pid: {:?}",
                    log_path.display(),
                    val["pid"]
                )
            })?;
        if let Some(exp_pid) = expected_pid
            && logged_pid != exp_pid
        {
            bail!(
                    "vp_init record at {} reported pid {logged_pid}, expected launched simulator app pid {exp_pid}",
                    log_path.display()
                );
        }
        if val["platform"].as_str() != Some("ios-simulator") {
            bail!(
                "vp_init record at {} reported platform {:?}, expected \"ios-simulator\"",
                log_path.display(),
                val["platform"]
            );
        }
        if expected.expect_config && val["config_parsed"].as_bool() != Some(true) {
            bail!(
                "vp_init record at {} reported config_parsed={:?} despite configured --vp-config / --chaos-scenario",
                log_path.display(),
                val["config_parsed"]
            );
        }
        if expected.expect_session_swizzle
            && val["session_swizzle_installed"].as_bool() != Some(true)
        {
            bail!(
                "vp_init record at {} reported session_swizzle_installed={:?}; NSURLSession protocolClasses swizzle failed to install",
                log_path.display(),
                val["session_swizzle_installed"]
            );
        }
        return Ok(Some((logged_pid, val)));
    }

    Ok(None)
}

fn parse_vp_net_events(log_path: &Path, expected_pid: u32) -> VpNetSummary {
    let mut summary = VpNetSummary::default();
    let Ok(raw) = fs::read_to_string(log_path) else {
        return summary;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val["event"].as_str() != Some("vp_net") {
            continue;
        }
        let pid_matches = val["pid"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .is_some_and(|p| p == expected_pid);
        if !pid_matches {
            continue;
        }
        summary.intercepted_requests = summary.intercepted_requests.saturating_add(1);
        match val["action"].as_str().unwrap_or("") {
            "http_fault" | "blackhole" | "blackhole_started" | "connection_drop"
            | "deterministic_drop" => {
                summary.faulted_requests = summary.faulted_requests.saturating_add(1);
            }
            _ => {}
        }
        summary.events.push(val);
    }
    summary
}

pub(crate) async fn execute_run_sim(opts: RunSimOptions) -> Result<Value> {
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
    execute_run_sim_cancellable(opts, cancel).await
}

pub(crate) async fn execute_run_sim_cancellable(
    opts: RunSimOptions,
    cancel: Arc<AtomicBool>,
) -> Result<Value> {
    check_pre_launch_cancelled(&cancel, "preflight")?;

    // 1. Invariant 1: Mandatory explicit simulator UUID (refuses empty / "booted" / fuzzy names).
    let explicit_udid = validate_explicit_sim_udid(&opts.udid)?.to_string();
    let bundle_id = opts.bundle_id.trim().to_string();
    if bundle_id.is_empty() {
        bail!("run-sim requires a non-empty --bundle-id");
    }
    if opts.timeout_secs == 0 {
        bail!("run-sim --timeout-secs must be greater than zero");
    }

    // 2. Invariant 3: Zero-symlink & zero-FIFO confinement (O_NOFOLLOW | O_NONBLOCK) on all user inputs
    //    BEFORE touching any simulator.
    let mut configured_location: Option<SimLocationInput> = None;
    let mut vp_config_network_chaos: Option<(u64, Option<VirtualNetworkChaosConfig>)> = None;
    let mut has_vp_config_file = false;
    if let Some(ref cfg_path) = opts.vp_config {
        let raw_bytes = read_regular_file_no_follow(cfg_path, MAX_CONFIG_JSON_BYTES, "vp-config")?;
        let cfg: SimVpConfigInput = serde_json::from_slice(&raw_bytes).map_err(|err| {
            anyhow::anyhow!(
                "XCLOOM-SANDBOX-CONFIG-INVALID: invalid --vp-config JSON {}: {err}",
                cfg_path.display()
            )
        })?;
        if let Some(ref loc) = cfg.location {
            loc.validate()?;
            configured_location = Some(loc.clone());
        }
        if let Some(ref wav_path) = cfg.audio_wav_path {
            let resolved_wav = if wav_path.is_absolute() {
                wav_path.clone()
            } else {
                cfg_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(wav_path)
            };
            let wav_bytes =
                read_regular_file_no_follow(&resolved_wav, MAX_WAV_BYTES, "audio_wav_path")?;
            let _decoded = decode_wav_pcm16(&wav_bytes).with_context(|| {
                format!(
                    "validating RIFF/WAVE 16-bit PCM header for {}",
                    resolved_wav.display()
                )
            })?;
        }
        if let Some(ref chaos) = cfg.network_chaos {
            let net_cfg = chaos.to_virtual_network_chaos_config()?;
            vp_config_network_chaos = Some((chaos.min_app_requests, net_cfg));
        }
        has_vp_config_file = true;
    }

    let mut parsed_chaos: Option<(u64, Option<VirtualNetworkChaosConfig>)> = None;
    if let Some(ref chaos_path) = opts.chaos_scenario {
        let raw_bytes =
            read_regular_file_no_follow(chaos_path, MAX_CONFIG_JSON_BYTES, "chaos-scenario")?;
        let scenario: ChaosScenarioConfig = serde_json::from_slice(&raw_bytes).map_err(|err| {
            anyhow::anyhow!(
                "XCLOOM-SANDBOX-CONFIG-INVALID: invalid --chaos-scenario JSON {}: {err}",
                chaos_path.display()
            )
        })?;
        let net_cfg = scenario.to_virtual_network_chaos_config()?;
        parsed_chaos = Some((scenario.min_app_requests, net_cfg));
    }

    let mut validated_apns_bytes: Option<Vec<u8>> = None;
    if let Some(ref apns_path) = opts.apns_payload {
        let raw_bytes =
            read_regular_file_no_follow(apns_path, MAX_APNS_JSON_BYTES, "apns-payload")?;
        let payload_val: Value = serde_json::from_slice(&raw_bytes)
            .with_context(|| format!("parsing --apns-payload JSON {}", apns_path.display()))?;
        let obj = payload_val.as_object().ok_or_else(|| {
            anyhow::anyhow!(
                "--apns-payload {} must be a JSON object (e.g. {{\"aps\":{{...}}}})",
                apns_path.display()
            )
        })?;
        if !obj.contains_key("aps") {
            bail!(
                "--apns-payload {} must contain an \"aps\" dictionary per APNs specification",
                apns_path.display()
            );
        }
        validated_apns_bytes = Some(raw_bytes);
    }

    if let Some(ref log_out) = opts.vp_log {
        verify_output_destination_no_follow(log_out, "vp-log")?;
    }

    check_pre_launch_cancelled(&cancel, "dylib_verification")?;

    // 3. Invariant 2 (pre-launch): Verify provided dylib (or compile iphonesimulator ObjC dylib on demand).
    let mut auto_dylib_scratch: Option<tempfile::TempDir> = None;
    let canonical_dylib = if let Some(ref raw_dylib) = opts.vp_dylib {
        verify_regular_file_no_follow(raw_dylib, "vp-dylib")?;
        let canonical = fs::canonicalize(raw_dylib)
            .with_context(|| format!("canonicalizing --vp-dylib {}", raw_dylib.display()))?;
        let is_dylib = canonical
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with(".dylib"));
        if !is_dylib {
            bail!("--vp-dylib '{}' must end with .dylib", canonical.display());
        }
        let _ver = verify_ios_simulator_dylib_file(&canonical)?;
        canonical
    } else {
        if !cfg!(target_os = "macos") {
            bail!(
                "auto-compiling iphonesimulator libXCLoomVirtualPeripherals.dylib requires macOS"
            );
        }
        let scratch = tempfile::tempdir()
            .context("creating scratch directory for auto-compiled virtual peripherals dylib")?;
        let staged = scratch.path().join("libXCLoomVirtualPeripherals.dylib");
        let objc_src = virtual_peripherals_ios_simulator_objc_source();
        let compiled = compile_ios_simulator_objc_dylib(&objc_src, &staged, &["Foundation"])?;
        let canonical = fs::canonicalize(&compiled.path)?;
        auto_dylib_scratch = Some(scratch);
        canonical
    };

    check_pre_launch_cancelled(&cancel, "simulator_lookup")?;

    // 4. Verify target simulator is Booted (refuses Shutdown) and app is installed.
    let resolved_udid = xcloom_sim::boot::resolve_target_udid(&explicit_udid, true)?;
    let _app_bundle = verify_sim_app_installed(&resolved_udid, &bundle_id)?;
    let data_container = get_simulator_app_data_container(&resolved_udid, &bundle_id)?;

    // 4b. Recover any stale simulated location left behind by a prior SIGKILLed run on this UDID —
    //     EVEN when the current run has NO location configured.
    check_pre_launch_cancelled(&cancel, "stale_location_recovery")?;
    let stale_udid = resolved_udid.clone();
    let location_cleared_stale =
        tokio::task::spawn_blocking(move || clear_stale_sim_location_if_dirty(&stale_udid))
            .await
            .map_err(|e| {
                anyhow::anyhow!("stale simctl location recovery worker join failed: {e}")
            })??;

    // 5. Explicitly grant location privacy ONLY when the caller passes `--grant-location-privacy`.
    let mut location_privacy_mutated = false;
    if opts.grant_location_privacy {
        check_pre_launch_cancelled(&cancel, "location_privacy_grant")?;
        let priv_udid = resolved_udid.clone();
        let priv_bundle = bundle_id.clone();
        let priv_timeout = Duration::from_secs(opts.timeout_secs.clamp(5, 15));
        let priv_cancel = Arc::clone(&cancel);
        tokio::task::spawn_blocking(move || {
            simctl_privacy_grant_location_cancellable(
                &priv_udid,
                &priv_bundle,
                priv_timeout,
                Some(priv_cancel),
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("simctl privacy grant location worker join failed: {e}"))??;
        location_privacy_mutated = true;
    }

    // 6. Activate real simulator CoreLocation GPS via `xcrun simctl location clear && set`
    //    (persists dirty marker before set; RAII cleared on exit/cancel).
    let mut location_guard: Option<SimLocationGuard> = None;
    if let Some(ref loc) = configured_location {
        check_pre_launch_cancelled(&cancel, "location_set")?;
        let loc_udid = resolved_udid.clone();
        let loc_lat = loc.lat;
        let loc_lon = loc.lon;
        let loc_timeout = Duration::from_secs(opts.timeout_secs.clamp(5, 15));
        let loc_cancel = Arc::clone(&cancel);
        let guard = tokio::task::spawn_blocking(move || {
            SimLocationGuard::set(&loc_udid, loc_lat, loc_lon, loc_timeout, Some(loc_cancel))
        })
        .await
        .map_err(|e| anyhow::anyhow!("simctl location set worker join failed: {e}"))??;
        location_guard = Some(guard);
    }

    // 7. Stage validated config + live vp_log inside app's confined data container tmp/.
    let seq = SANDBOX_RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let container_tmp = data_container.join("tmp");
    fs::create_dir_all(&container_tmp)
        .with_context(|| format!("creating simulator app tmp dir {}", container_tmp.display()))?;
    let stage_dir = container_tmp.join(format!("xcloom-vp-run-{}-{seq}", std::process::id()));
    fs::create_dir_all(&stage_dir)
        .with_context(|| format!("creating staged vp dir {}", stage_dir.display()))?;
    let mut stage_cleanup = StageCleanupGuard::new();
    stage_cleanup.track(stage_dir.clone());

    let mut staged_cfg = VirtualPeripheralConfig::default();
    let mut chaos_min_app_requests: u64 = 0;
    let mut active_chaos_cfg: Option<VirtualNetworkChaosConfig> = None;
    if let Some((min_reqs, net_cfg)) = parsed_chaos {
        chaos_min_app_requests = min_reqs;
        active_chaos_cfg = net_cfg.clone();
        staged_cfg.network_chaos = net_cfg;
    } else if let Some((min_reqs, net_cfg)) = vp_config_network_chaos {
        chaos_min_app_requests = min_reqs;
        active_chaos_cfg = net_cfg.clone();
        staged_cfg.network_chaos = net_cfg;
    }

    let staged_cfg_path = stage_dir.join("vp_config.json");
    let has_any_config = has_vp_config_file || active_chaos_cfg.is_some();
    if has_any_config {
        let cfg_bytes = serde_json::to_vec_pretty(&staged_cfg)
            .context("serializing staged virtual peripheral config")?;
        fs::write(&staged_cfg_path, cfg_bytes)
            .with_context(|| format!("writing staged vp config {}", staged_cfg_path.display()))?;
    }

    let live_vp_log =
        container_tmp.join(format!("xcloom-vp-log-{}-{seq}.jsonl", std::process::id()));
    if let Ok(meta) = fs::symlink_metadata(&live_vp_log)
        && meta.file_type().is_file()
    {
        let _rm = fs::remove_file(&live_vp_log);
    }
    cleanup_stale_probe_temp_files(&live_vp_log);

    let expected_feeds = ExpectedVpFeeds {
        expect_config: has_any_config,
        expect_session_swizzle: active_chaos_cfg.is_some(),
    };

    let mut extra_env = BTreeMap::new();
    extra_env.insert(
        "XCLOOM_VP_LOG".to_string(),
        live_vp_log.to_string_lossy().into_owned(),
    );
    if has_any_config {
        extra_env.insert(
            "XCLOOM_VP_CONFIG".to_string(),
            staged_cfg_path.to_string_lossy().into_owned(),
        );
    }

    let launch_spec = SimInstrumentedLaunchSpec {
        dylib_paths: vec![canonical_dylib.clone()],
        vp_config_path: has_any_config.then_some(staged_cfg_path.clone()),
        extra_env,
        ..Default::default()
    };

    check_pre_launch_cancelled(&cancel, "spawn")?;

    // 8. Spawn live simulator session and wait for live `vp_init` confirmation (carries live getpid()).
    let spawn_udid = resolved_udid.clone();
    let spawn_bundle = bundle_id.clone();
    let spawn_cancel = Arc::clone(&cancel);
    let wait_log = live_vp_log.clone();
    let timeout = Duration::from_secs(opts.timeout_secs);
    let terminate_existing = opts.terminate_existing;

    let (session, ready, vp_init_record) = tokio::task::spawn_blocking(move || -> Result<_> {
        let session = SimLiveLaunch::spawn(
            &spawn_udid,
            &spawn_bundle,
            &launch_spec,
            &[],
            terminate_existing,
            Some(spawn_cancel),
        )?;
        let mut confirmed_record: Option<Value> = None;
        let ready = session.wait_until_ready(timeout, |stdout_pid| {
            if let Some((pid, rec)) =
                parse_verified_vp_init(&wait_log, stdout_pid, &expected_feeds)?
            {
                confirmed_record = Some(rec);
                Ok(Some(pid))
            } else {
                Ok(None)
            }
        })?;
        let record = confirmed_record.ok_or_else(|| {
            anyhow::anyhow!(
                "vp_init record missing from {} after simulator app launch",
                wait_log.display()
            )
        })?;
        Ok((session, ready, record))
    })
    .await
    .map_err(|e| anyhow::anyhow!("sandbox run-sim launch worker join failed: {e}"))??;

    // 9. Deliver optional APNs push via `xcrun simctl push` without mutating app notification auth.
    let mut apns_simctl_exit_zero = false;
    if let Some(apns_bytes) = validated_apns_bytes {
        check_active_cancelled(&cancel, "apns_push_pre")?;
        if let Some(reason) = session.cancellation_reason() {
            bail!("sandbox run-sim canceled before APNs push ({reason})");
        }
        let apns_scratch =
            tempfile::tempdir().context("creating scratch dir for staged APNs payload")?;
        let staged_apns = apns_scratch.path().join("payload.apns");
        fs::write(&staged_apns, &apns_bytes)
            .with_context(|| format!("staging APNs payload {}", staged_apns.display()))?;
        let push_udid = resolved_udid.clone();
        let push_bundle = bundle_id.clone();
        let push_cancel = Arc::clone(&cancel);
        let push_timeout = Duration::from_secs(opts.timeout_secs.clamp(5, 15));
        tokio::task::spawn_blocking(move || {
            simctl_push_apns_cancellable(
                &push_udid,
                &push_bundle,
                &staged_apns,
                push_timeout,
                Some(push_cancel),
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("APNs push worker join failed: {e}"))??;
        apns_simctl_exit_zero = true;
    }

    // 10. Hold window / wait for real iOS app network events through XCLoomChaosURLProtocol (zero host self-probes!).
    let session = if opts.hold_secs > 0 || chaos_min_app_requests > 0 {
        check_active_cancelled(&cancel, "app_hold_pre")?;
        let wait_budget = if opts.hold_secs > 0 {
            Duration::from_secs(opts.hold_secs.min(opts.timeout_secs))
        } else {
            Duration::from_secs(opts.timeout_secs)
        };
        let hold_only = opts.hold_secs > 0;
        let min_reqs = chaos_min_app_requests;
        let poll_log = live_vp_log.clone();
        let launched_pid = ready.launched_pid;
        tokio::task::spawn_blocking(move || -> Result<SimLiveLaunch> {
            let _done = session.wait_while_running(wait_budget, || {
                if hold_only {
                    false
                } else {
                    parse_vp_net_events(&poll_log, launched_pid).intercepted_requests >= min_reqs
                }
            })?;
            Ok(session)
        })
        .await
        .map_err(|e| anyhow::anyhow!("sandbox run-sim hold worker join failed: {e}"))??
    } else {
        session
    };

    let pre_stop_cancel_reason = session.cancellation_reason();

    // 11. Cleanly terminate simulator app + simctl process group and clear simulated GPS.
    let launch_res = tokio::task::spawn_blocking(move || session.stop())
        .await
        .map_err(|e| anyhow::anyhow!("sandbox run-sim stop worker join failed: {e}"))??;
    cleanup_stale_probe_temp_files(&live_vp_log);

    let mut location_cleared_on_exit = false;
    if let Some(guard) = location_guard.take() {
        tokio::task::spawn_blocking(move || guard.clear())
            .await
            .map_err(|e| anyhow::anyhow!("simctl location clear worker join failed: {e}"))??;
        location_cleared_on_exit = true;
    }

    // Never swallow SIGINT/SIGTERM or cooperative cancellation into ok=true rc=0!
    if let Some(reason) = pre_stop_cancel_reason {
        bail!("sandbox run-sim canceled ({reason}); cleaned up simulator app and GPS");
    }
    check_active_cancelled(&cancel, "finalize")?;

    if let Some(dyld_err) = detect_dyld_load_error(&launch_res.stdout, &launch_res.stderr) {
        bail!(
            "injected libXCLoomVirtualPeripherals.dylib reported dyld error in '{bundle_id}' on {resolved_udid}: {dyld_err}"
        );
    }
    if let Some(simctl_pid) = parse_simctl_launched_pid(&launch_res.stdout, &bundle_id)
        && simctl_pid != ready.launched_pid
    {
        bail!(
                "simctl launch reported pid {simctl_pid} for '{bundle_id}', but vp_init reported pid {}",
                ready.launched_pid
            );
    }

    let net_summary = parse_vp_net_events(&live_vp_log, ready.launched_pid);

    // 12. Preserve live vp_init/vp_net JSONL evidence log (copying to --vp-log if provided).
    let preserved_log_path = if let Some(ref dest) = opts.vp_log {
        verify_output_destination_no_follow(dest, "vp-log")?;
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("creating parent dir for --vp-log {}", parent.display())
            })?;
        }
        let log_bytes =
            read_regular_file_no_follow(&live_vp_log, MAX_CONFIG_JSON_BYTES, "live vp_log")?;
        fs::write(dest, &log_bytes)
            .with_context(|| format!("preserving vp_init log to {}", dest.display()))?;
        let _rm = fs::remove_file(&live_vp_log);
        dest.clone()
    } else {
        live_vp_log
    };

    drop(stage_cleanup);
    drop(auto_dylib_scratch);

    check_active_cancelled(&cancel, "return")?;

    let location_report = if let Some(ref loc) = configured_location {
        json!({
            "status": "injected_simctl",
            "mechanism": "simctl_location_set",
            "lat": loc.lat,
            "lon": loc.lon,
            "location_cleared_stale": location_cleared_stale,
            "cleared_on_exit": location_cleared_on_exit,
            "location_privacy_mutated": location_privacy_mutated,
            "location_app_receipt_confirmed": false,
        })
    } else {
        json!({
            "status": "not_configured",
            "location_cleared_stale": location_cleared_stale,
            "location_privacy_mutated": location_privacy_mutated,
        })
    };

    let (sandbox_ok, failure_reason, network_chaos_report) = finalize_run_sim_chaos_status(
        active_chaos_cfg.as_ref(),
        &net_summary,
        chaos_min_app_requests,
        opts.hold_secs,
    );
    Ok(json!({
        "ok": sandbox_ok,
        "failure_reason": failure_reason,
        "udid": resolved_udid,
        "bundle_id": bundle_id,
        "pid": ready.launched_pid,
        "vp_dylib": canonical_dylib,
        "vp_init_verified": true,
        "vp_init": vp_init_record,
        "vp_log_path": preserved_log_path,
        "apns_simctl_exit_zero": apns_simctl_exit_zero,
        "apns_app_receipt_confirmed": false,
        "location_cleared_stale": location_cleared_stale,
        "location_privacy_mutated": location_privacy_mutated,
        "intercepted_requests": net_summary.intercepted_requests,
        "faulted_requests": net_summary.faulted_requests,
        "network_events": net_summary.events,
        "not_injected_stacks": NOT_INJECTED_NETWORK_STACKS,
        "peripherals": {
            "location": location_report,
            "network_chaos": network_chaos_report,
            "audio": {
                "status": "not_injected",
            },
            "storekit": {
                "status": "not_injected",
            },
        },
        "injected_env_keys": launch_res.injected_env_keys,
        "elapsed_ms": launch_res.elapsed_ms,
    }))
}

fn finalize_run_sim_chaos_status(
    active_chaos_cfg: Option<&VirtualNetworkChaosConfig>,
    net_summary: &VpNetSummary,
    chaos_min_app_requests: u64,
    hold_secs: u64,
) -> (bool, Option<String>, Value) {
    if let Some(cfg) = active_chaos_cfg {
        let required = chaos_min_app_requests.max(1);
        let below_required = net_summary.intercepted_requests < required;
        let status = if net_summary.intercepted_requests == 0 {
            "injected_no_requests_intercepted"
        } else if below_required {
            "injected_below_min_requests"
        } else {
            "injected_url_protocol"
        };
        let failure_reason = if below_required {
            let base = if chaos_min_app_requests > 0 {
                format!(
                    "chaos scenario required at least {chaos_min_app_requests} real iOS app fault-matching request(s), but XCLoomChaosURLProtocol intercepted {}",
                    net_summary.intercepted_requests
                )
            } else {
                "network chaos was configured, but XCLoomChaosURLProtocol intercepted 0 matching app requests".to_string()
            };
            if hold_secs == 0 && chaos_min_app_requests == 0 {
                Some(format!(
                    "{base}; pass --hold-secs or set chaos_scenario.min_app_requests to wait for the app to issue network requests"
                ))
            } else {
                Some(base)
            }
        } else {
            None
        };
        (
            !below_required,
            failure_reason,
            json!({
                "status": status,
                "mechanism": "NSURLSession_protocolClasses_swizzle",
                "mode": cfg.mode,
                "match_hosts": cfg.match_hosts,
                "path_prefix": cfg.path_prefix,
                "status_code": cfg.status_code,
                "latency_ms": cfg.latency_ms,
                "min_app_requests": chaos_min_app_requests,
                "intercepted_requests": net_summary.intercepted_requests,
                "faulted_requests": net_summary.faulted_requests,
                "not_injected_stacks": NOT_INJECTED_NETWORK_STACKS,
            }),
        )
    } else {
        (
            true,
            None,
            json!({
                "status": "not_configured",
                "not_injected_stacks": NOT_INJECTED_NETWORK_STACKS,
            }),
        )
    }
}

fn load_surface_capture(
    manifest_dir: &Path,
    entry: Option<&Value>,
    label: &str,
) -> Result<SurfaceCapture> {
    let Some(val) = entry else {
        return Ok(SurfaceCapture::unavailable(format!(
            "surface '{label}' omitted from manifest"
        )));
    };
    if val.is_null() {
        return Ok(SurfaceCapture::unavailable(format!(
            "surface '{label}' marked unavailable in manifest"
        )));
    }
    let path_str = if let Some(s) = val.as_str() {
        s
    } else if let Some(obj) = val.as_object() {
        if let Some(reason) = obj.get("unavailable").and_then(Value::as_str) {
            return Ok(SurfaceCapture::unavailable(reason));
        }
        if let Some(reason) = obj.get("reason").and_then(Value::as_str)
            && obj.get("state").and_then(Value::as_str) == Some("unavailable")
        {
            return Ok(SurfaceCapture::unavailable(reason));
        }
        match obj.get("path").and_then(Value::as_str) {
            Some(p) if !p.trim().is_empty() => p,
            _ => {
                return Ok(SurfaceCapture::unavailable(format!(
                    "surface '{label}' has no capture path in manifest"
                )));
            }
        }
    } else {
        bail!(
            "invalid manifest entry for surface '{label}': expected string path, object, or null"
        );
    };

    if path_str.trim().is_empty() {
        bail!(
            "surface '{label}' specifies an empty image path; omit the key or set it to null to mark unavailable"
        );
    }
    let candidate = PathBuf::from(path_str);
    let resolved = if candidate.is_absolute() {
        candidate
    } else {
        manifest_dir.join(candidate)
    };
    if !resolved.is_file() {
        bail!(
            "surface '{label}' image file not found at {}",
            resolved.display()
        );
    }

    let ext = resolved
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let frame = if ext == "bmp" {
        let bytes =
            fs::read(&resolved).with_context(|| format!("reading BMP {}", resolved.display()))?;
        decode_bmp_to_rgba(&bytes)
            .with_context(|| format!("decoding BMP {}", resolved.display()))?
    } else {
        let (w, h, rgba) = decode_png_file_to_rgba8(&resolved)?;
        RgbaFrame::new(w, h, rgba)?
    };
    Ok(SurfaceCapture::Captured(frame))
}

fn execute_compose_board(
    manifest_path: &Path,
    out: &Path,
    padding: u32,
) -> Result<(Value, Option<String>)> {
    if !manifest_path.is_file() {
        bail!("board manifest not found: {}", manifest_path.display());
    }
    let raw = fs::read_to_string(manifest_path)
        .with_context(|| format!("reading board manifest {}", manifest_path.display()))?;
    let doc: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing board manifest JSON {}", manifest_path.display()))?;
    let surfaces_obj = doc.get("surfaces").unwrap_or(&doc);
    let manifest_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));

    let frame_set = SurfaceFrameSet::all_unavailable("uninitialized")
        .with_main_app(load_surface_capture(
            manifest_dir,
            surfaces_obj.get("main_app"),
            "main_app",
        )?)
        .with_dynamic_island(load_surface_capture(
            manifest_dir,
            surfaces_obj.get("dynamic_island"),
            "dynamic_island",
        )?)
        .with_lock_screen_live_activity(load_surface_capture(
            manifest_dir,
            surfaces_obj.get("lock_screen_live_activity"),
            "lock_screen_live_activity",
        )?)
        .with_home_widget(load_surface_capture(
            manifest_dir,
            surfaces_obj.get("home_widget"),
            "home_widget",
        )?);

    let board = compose_multi_surface_board(
        &frame_set,
        BoardComposeOptions {
            padding,
            background_rgba: [0, 0, 0, 0],
            format: BoardImageFormat::Png,
        },
    )?;

    let mut wrote_output = false;
    let mut output_bytes = 0usize;
    let (composite_state, composite_dims, composite_reason) = match &board.composite {
        SurfaceCapture::Captured(frame) => {
            if let Some(ref encoded) = board.encoded_bytes {
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("creating output directory {}", parent.display())
                    })?;
                }
                fs::write(out, encoded)
                    .with_context(|| format!("writing composite board {}", out.display()))?;
                wrote_output = true;
                output_bytes = encoded.len();
            }
            ("captured", Some(json!([frame.width, frame.height])), None)
        }
        SurfaceCapture::Unavailable { reason } => ("unavailable", None, Some(reason.clone())),
    };

    let captured_count = board.captured_count();
    let unavailable_count = board.unavailable_surfaces().len();
    let unavailable_err = if captured_count == 0 {
        Some("composite board unavailable: 0 captured surfaces; no output written".to_string())
    } else {
        None
    };
    Ok((
        json!({
            "ok": captured_count > 0,
            "manifest": manifest_path,
            "out": out,
            "wrote_output": wrote_output,
            "output_bytes": output_bytes,
            "captured_count": captured_count,
            "unavailable_count": unavailable_count,
            "no_overlaps": board.verify_no_overlaps(),
            "composite": {
                "state": composite_state,
                "dimensions": composite_dims,
                "reason": composite_reason,
            },
            "slots": board.slots,
        }),
        unavailable_err,
    ))
}

async fn execute_chaos_check(
    mode: &str,
    fault_status: u16,
    cut_bytes: usize,
    delay_ms: u64,
    drop_every: usize,
) -> Result<Value> {
    let payload_len = cut_bytes.saturating_add(512).max(1024);
    let upstream_payload = "X".repeat(payload_len);

    let canonical_mode = match mode {
        "reset" => "tcp-reset",
        "deterministic-drop" => "drop",
        other => other,
    };

    let profile = match canonical_mode {
        "clean" => NetworkProfile::Clean,
        "http-fault" => {
            if !(400..=599).contains(&fault_status) {
                bail!("http-fault status must be in 400..=599 (got {fault_status})");
            }
            NetworkProfile::HttpFault {
                path_prefix: "/check".to_string(),
                status_code: fault_status,
                body: format!("{{\"fault_status\":{fault_status}}}").into_bytes(),
            }
        }
        "mid-stream-cut" => NetworkProfile::MidStreamCut {
            cut_after_bytes: cut_bytes,
        },
        "blackhole" => NetworkProfile::Blackhole,
        "tcp-reset" => NetworkProfile::BlackholeReset,
        "latency" => {
            if delay_ms == 0 || delay_ms > 30_000 {
                bail!("latency --delay-ms must be in 1..=30000 (got {delay_ms})");
            }
            NetworkProfile::Latency {
                path_prefix: "/check".to_string(),
                delay_ms,
            }
        }
        "drop" => {
            if drop_every == 0 || drop_every > 100 {
                bail!("drop --drop-every must be in 1..=100 (got {drop_every})");
            }
            NetworkProfile::DeterministicDrop {
                drop_every_nth: drop_every,
            }
        }
        other => bail!(
            "unsupported chaos-check mode '{other}'; expected one of: clean, http-fault, mid-stream-cut, blackhole, tcp-reset, latency, drop"
        ),
    };

    let upstream_body = upstream_payload.clone();
    let upstream_app = Router::new().route(
        "/check",
        get(move || {
            let body = upstream_body.clone();
            async move { body }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding ephemeral chaos-check upstream listener")?;
    let upstream_addr = listener.local_addr()?;
    let (up_shutdown_tx, up_shutdown_rx) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        let srv = axum::serve(listener, upstream_app).with_graceful_shutdown(async move {
            let _ = up_shutdown_rx.await;
        });
        let _ = srv.await;
    });

    let proxy = ChaosProxyServer::start(
        format!("http://127.0.0.1:{}", upstream_addr.port()),
        profile.clone(),
    )
    .await?;

    let mut client_builder = xcloom_core::http_client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0);
    if canonical_mode == "blackhole" {
        client_builder = client_builder.timeout(Duration::from_millis(150));
    }
    let client = client_builder
        .build()
        .context("building loopback HTTP client for chaos-check")?;
    let url = format!("{}/check", proxy.base_url());

    let mut observed_status: Option<u16> = None;
    let mut observed_bytes: usize = 0;
    let mut transport_error = false;
    let mut timed_out = false;
    let mut error_detail: Option<String> = None;
    let mut drop_successes: usize = 0;
    let started = std::time::Instant::now();

    let attempts = if canonical_mode == "drop" {
        drop_every
    } else {
        1
    };
    for attempt in 1..=attempts {
        observed_status = None;
        observed_bytes = 0;
        transport_error = false;
        timed_out = false;
        error_detail = None;
        let resp_result = client
            .get(&url)
            .header(reqwest::header::CONNECTION, "close")
            .send()
            .await;
        match resp_result {
            Ok(mut resp) => {
                observed_status = Some(resp.status().as_u16());
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            observed_bytes = observed_bytes.saturating_add(chunk.len());
                        }
                        Ok(None) => break,
                        Err(err) => {
                            transport_error = true;
                            timed_out = err.is_timeout();
                            error_detail = Some(err.to_string());
                            break;
                        }
                    }
                }
                if canonical_mode == "drop"
                    && attempt < drop_every
                    && observed_status == Some(200)
                    && observed_bytes == payload_len
                    && !transport_error
                {
                    drop_successes += 1;
                }
            }
            Err(err) => {
                transport_error = true;
                timed_out = err.is_timeout();
                error_detail = Some(err.to_string());
            }
        }
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let stats = proxy.stats();
    proxy.shutdown().await;
    let _ = up_shutdown_tx.send(());
    let _ = upstream_task.await;

    let verified = match canonical_mode {
        "clean" => {
            observed_status == Some(200)
                && observed_bytes == payload_len
                && !transport_error
                && stats.forwarded_requests == 1
        }
        "http-fault" => observed_status == Some(fault_status) && stats.http_faults == 1,
        "mid-stream-cut" => {
            transport_error && observed_bytes == cut_bytes && stats.mid_stream_cuts == 1
        }
        "blackhole" => {
            observed_status.is_none()
                && transport_error
                && timed_out
                && stats.blackhole_stalls == 1
                && stats.blackhole_resets == 0
        }
        "tcp-reset" => {
            observed_status.is_none()
                && transport_error
                && !timed_out
                && stats.blackhole_resets == 1
        }
        "latency" => {
            observed_status == Some(200)
                && observed_bytes == payload_len
                && !transport_error
                && stats.latency_injections == 1
                && elapsed_ms >= delay_ms.saturating_sub(15)
        }
        "drop" => {
            observed_status.is_none()
                && transport_error
                && !timed_out
                && drop_successes == drop_every.saturating_sub(1)
                && stats.deterministic_drops == 1
                && stats.forwarded_requests == (drop_every.saturating_sub(1)) as u64
        }
        _ => false,
    };

    if !verified {
        bail!(
            "chaos-check mode '{mode}' failed verification (status={observed_status:?}, bytes={observed_bytes}, elapsed_ms={elapsed_ms}, transport_error={transport_error}, timed_out={timed_out}, stats={stats:?})"
        );
    }

    Ok(json!({
        "ok": true,
        "mode": canonical_mode,
        "verified": verified,
        "profile": profile,
        "observed_status": observed_status,
        "observed_bytes": observed_bytes,
        "expected_upstream_bytes": payload_len,
        "elapsed_ms": elapsed_ms,
        "transport_error": transport_error,
        "timed_out": timed_out,
        "error_detail": error_detail,
        "stats": stats,
    }))
}

async fn execute_sandbox_scenario(
    scenario_path: &Path,
    vp_dir: &Path,
    audio_wav: Option<&Path>,
    camera_image: Option<&Path>,
    upstream_url: Option<&str>,
) -> Result<Value> {
    let raw_bytes = read_regular_file_no_follow(scenario_path, MAX_CONFIG_JSON_BYTES, "scenario")?;
    let scenario: SystemScenario = serde_json::from_slice(&raw_bytes)
        .with_context(|| format!("parsing SystemScenario JSON {}", scenario_path.display()))?;
    scenario.validate()?;

    let vp = VirtualPeripheralController::new(vp_dir)?;
    let (env_key, env_val) = vp.env_var();

    let staged_audio = if let Some(wav_path) = audio_wav {
        let wav_bytes = read_regular_file_no_follow(wav_path, MAX_WAV_BYTES, "audio-wav")?;
        let wav = decode_wav_pcm16(&wav_bytes)
            .with_context(|| format!("decoding WAV {}", wav_path.display()))?;
        Some(vp.write_audio_wav(&wav)?)
    } else {
        None
    };

    let staged_camera = if let Some(img_path) = camera_image {
        let meta = fs::symlink_metadata(img_path)
            .with_context(|| format!("stat camera image {}", img_path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "refusing non-regular or symlink camera image {}",
                img_path.display()
            );
        }
        let is_bmp = img_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("bmp"));
        let (w, h, rgba) = if is_bmp {
            let bmp_bytes = fs::read(img_path)
                .with_context(|| format!("reading BMP {}", img_path.display()))?;
            let frame = decode_bmp_to_rgba(&bmp_bytes)
                .with_context(|| format!("decoding BMP {}", img_path.display()))?;
            (frame.width, frame.height, frame.rgba)
        } else {
            decode_png_file_to_rgba8(img_path)?
        };
        Some(vp.write_camera_rgba(w, h, &rgba)?)
    } else {
        None
    };

    let mut ephemeral_upstream = None;
    let effective_upstream =
        if let Some(url) = upstream_url.map(str::trim).filter(|s| !s.is_empty()) {
            url.to_string()
        } else {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .context("binding ephemeral scenario upstream listener")?;
            let addr = listener.local_addr()?;
            let (tx, rx) = oneshot::channel::<()>();
            let app = Router::new().route("/health", get(|| async { "ok" }));
            let handle = tokio::spawn(async move {
                let srv = axum::serve(listener, app).with_graceful_shutdown(async move {
                    let _ = rx.await;
                });
                let _ = srv.await;
            });
            ephemeral_upstream = Some((tx, handle));
            format!("http://127.0.0.1:{}", addr.port())
        };

    let proxy = ChaosProxyServer::start(&effective_upstream, NetworkProfile::Clean).await?;
    let proxy_base_url = proxy.base_url();
    let mut executor = ScenarioExecutor::new(&proxy, &vp);
    let timeline = executor.run_all(&scenario)?;
    let final_state = executor.state().clone();
    let proxy_stats = proxy.stats();
    proxy.shutdown().await;
    if let Some((tx, handle)) = ephemeral_upstream {
        let _ = tx.send(());
        let _ = handle.await;
    }

    Ok(json!({
        "ok": true,
        "name": scenario.name,
        "scenario_path": scenario_path,
        "vp_dir": vp.dir(),
        "vp_env": { env_key: env_val },
        "proxy_base_url": proxy_base_url,
        "upstream_url": effective_upstream,
        "staged_audio_wav": staged_audio,
        "staged_camera_rgba": staged_camera,
        "step_count": timeline.len(),
        "timeline": timeline,
        "final_state": final_state,
        "proxy_stats": proxy_stats,
    }))
}

fn opt_u32_arg(args: &Value, key: &str, default: u32) -> Result<u32> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                anyhow::anyhow!("argument `{key}` must be a non-negative integer, got {v}")
            })?;
            u32::try_from(raw).with_context(|| format!("argument `{key}` ({raw}) out of u32 range"))
        }
    }
}

fn opt_u16_arg(args: &Value, key: &str, default: u16) -> Result<u16> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                anyhow::anyhow!("argument `{key}` must be a non-negative integer, got {v}")
            })?;
            u16::try_from(raw).with_context(|| format!("argument `{key}` ({raw}) out of u16 range"))
        }
    }
}

fn opt_usize_arg(args: &Value, key: &str, default: usize) -> Result<usize> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                anyhow::anyhow!("argument `{key}` must be a non-negative integer, got {v}")
            })?;
            usize::try_from(raw)
                .with_context(|| format!("argument `{key}` ({raw}) out of usize range"))
        }
    }
}

fn opt_path_arg(args: &Value, key: &str) -> Result<Option<PathBuf>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .filter(|raw| !raw.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("argument `{key}` must be a non-empty string"))?;
            Ok(Some(PathBuf::from(s)))
        }
    }
}

fn opt_u64_arg(args: &Value, key: &str, default: u64) -> Result<u64> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v.as_u64().ok_or_else(|| {
            anyhow::anyhow!("argument `{key}` must be a non-negative integer, got {v}")
        }),
    }
}

pub async fn run_mcp_sandbox(args: &Value) -> Result<String> {
    let action = args["action"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("xcloom_sandbox requires `action`"))?;
    match action {
        "build_peripherals" => {
            let out = req_path_arg(args, "out", "xcloom_sandbox(build_peripherals)")?;
            let platform = match args.get("platform") {
                None | Some(Value::Null) => "macos",
                Some(v) => v.as_str().ok_or_else(|| {
                    anyhow::anyhow!("argument `platform` must be a string, got {v}")
                })?,
            };
            Ok(serde_json::to_string_pretty(&execute_build_peripherals(
                &out, platform,
            )?)?)
        }
        "run_sim" => {
            let udid = args
                .get("udid")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "xcloom_sandbox(run_sim) requires explicit `udid` UUID (implicit \"booted\" is refused on shared machines)"
                    )
                })?
                .to_string();
            let bundle_id = args["bundle_id"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("xcloom_sandbox(run_sim) requires `bundle_id`"))?
                .to_string();
            let vp_dylib = opt_path_arg(args, "vp_dylib")?;
            let vp_config = opt_path_arg(args, "vp_config")?;
            let chaos_scenario = opt_path_arg(args, "chaos_scenario")?;
            let apns_payload = opt_path_arg(args, "apns_payload")?;
            let vp_log = opt_path_arg(args, "vp_log")?;
            let timeout_secs = opt_u64_arg(args, "timeout_secs", 15)?;
            let hold_secs = opt_u64_arg(args, "hold_secs", 0)?;
            let grant_location_privacy = args["grant_location_privacy"].as_bool().unwrap_or(false);
            let terminate_existing = args["terminate_existing"].as_bool().unwrap_or(false);
            let opts = RunSimOptions {
                udid,
                bundle_id,
                vp_dylib,
                vp_config,
                chaos_scenario,
                apns_payload,
                vp_log,
                timeout_secs,
                hold_secs,
                grant_location_privacy,
                terminate_existing,
            };
            let report = execute_run_sim(opts).await?;
            let rendered = serde_json::to_string_pretty(&report)?;
            if report["ok"].as_bool() == Some(false) {
                bail!("{rendered}");
            }
            Ok(rendered)
        }
        "compose_board" => {
            let manifest = req_path_arg(args, "manifest", "xcloom_sandbox(compose_board)")?;
            let out = req_path_arg(args, "out", "xcloom_sandbox(compose_board)")?;
            let padding = opt_u32_arg(args, "padding", 16)?;
            let (report, unavailable_err) = execute_compose_board(&manifest, &out, padding)?;
            if unavailable_err.is_some() {
                bail!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "chaos_check" => {
            let mode = args["mode"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("xcloom_sandbox(chaos_check) requires `mode`"))?;
            let status = opt_u16_arg(args, "status", 503)?;
            let cut_bytes = opt_usize_arg(args, "cut_bytes", 64)?;
            let delay_ms = opt_u64_arg(args, "delay_ms", 75)?;
            let drop_every = opt_usize_arg(args, "drop_every", 2)?;
            Ok(serde_json::to_string_pretty(
                &execute_chaos_check(mode, status, cut_bytes, delay_ms, drop_every).await?,
            )?)
        }
        "scenario" => {
            let scenario = req_path_arg(args, "scenario", "xcloom_sandbox(scenario)")?;
            let vp_dir = req_path_arg(args, "vp_dir", "xcloom_sandbox(scenario)")?;
            let audio_wav = opt_path_arg(args, "audio_wav")?;
            let camera_image = opt_path_arg(args, "camera_image")?;
            let upstream_url = args
                .get("upstream_url")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            Ok(serde_json::to_string_pretty(
                &execute_sandbox_scenario(
                    &scenario,
                    &vp_dir,
                    audio_wav.as_deref(),
                    camera_image.as_deref(),
                    upstream_url,
                )
                .await?,
            )?)
        }
        other => bail!(
            "xcloom_sandbox unknown action '{other}'; expected one of: build_peripherals | run_sim | compose_board | chaos_check | scenario"
        ),
    }
}

fn req_path_arg(args: &Value, key: &str, ctx: &str) -> Result<PathBuf> {
    let s = args[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("{ctx} requires `{key}`"))?;
    Ok(PathBuf::from(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use xcloom_sandbox::encode_rgba_to_png;

    fn write_solid_png(path: &Path, w: u32, h: u32, r: u8, g: u8, b: u8) {
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            rgba.extend_from_slice(&[r, g, b, 255]);
        }
        let frame = RgbaFrame::new(w, h, rgba).unwrap();
        let png = encode_rgba_to_png(&frame).unwrap();
        fs::write(path, png).unwrap();
    }

    #[tokio::test]
    async fn compose_board_fails_on_zero_surfaces_or_missing_explicit_surface_path() {
        // 02-9: Empty manifest (0 captured surfaces) must fail non-zero and MCP Err.
        let td = TempDir::new().unwrap();
        let empty_manifest = td.path().join("empty.json");
        fs::write(&empty_manifest, "{}").unwrap();
        let out_png = td.path().join("board.png");

        assert!(run_sandbox_sub(
            SandboxSub::ComposeBoard {
                manifest: empty_manifest.clone(),
                out: out_png.clone(),
                padding: 8,
            },
            false,
        )
        .await
        .is_err());
        let mcp_empty = run_mcp_sandbox(&json!({
            "action": "compose_board",
            "manifest": empty_manifest,
            "out": out_png,
        }))
        .await
        .unwrap_err();
        let empty_val: Value = serde_json::from_str(&mcp_empty.to_string()).unwrap();
        assert_eq!(empty_val["ok"], false);
        assert_eq!(empty_val["captured_count"], 0);
        assert!(!out_png.exists());

        // 02-9: Misspelled / missing explicit path must return error even when another surface exists.
        let good_png = td.path().join("main.png");
        write_solid_png(&good_png, 16, 16, 10, 20, 30);
        let typo_manifest = td.path().join("typo.json");
        fs::write(
            &typo_manifest,
            serde_json::to_vec_pretty(&json!({
                "main_app": good_png,
                "home_widget": td.path().join("does-not-exist.png"),
                "dynamic_island": null,
            }))
            .unwrap(),
        )
        .unwrap();
        let typo_err = run_sandbox_sub(
            SandboxSub::ComposeBoard {
                manifest: typo_manifest.clone(),
                out: out_png.clone(),
                padding: 8,
            },
            false,
        )
        .await
        .unwrap_err();
        assert!(
            typo_err.to_string().contains("not found"),
            "expected missing surface path error, got: {typo_err}"
        );
        assert!(run_mcp_sandbox(&json!({
            "action": "compose_board",
            "manifest": typo_manifest,
            "out": out_png,
        }))
        .await
        .is_err());

        // Explicit null / omitted surfaces remain valid Unavailable slots when >= 1 surface exists.
        let valid_manifest = td.path().join("valid.json");
        fs::write(
            &valid_manifest,
            serde_json::to_vec_pretty(&json!({
                "main_app": good_png,
                "dynamic_island": null,
            }))
            .unwrap(),
        )
        .unwrap();
        let ok_res: Value = serde_json::from_str(
            &run_mcp_sandbox(&json!({
                "action": "compose_board",
                "manifest": valid_manifest,
                "out": out_png,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ok_res["ok"], true);
        assert_eq!(ok_res["captured_count"], 1);
        assert_eq!(ok_res["unavailable_count"], 3);
    }

    #[tokio::test]
    async fn sandbox_mcp_rejects_truncating_integers_and_non_error_http_fault_status() {
        // 02-10: status=65736 (65536 + 200) must be rejected by u16::try_from, never truncated to 200.
        let overflow_err = run_mcp_sandbox(&json!({
            "action": "chaos_check",
            "mode": "http-fault",
            "status": 65736u64,
        }))
        .await
        .unwrap_err();
        assert!(
            overflow_err.to_string().contains("u16"),
            "expected u16 range error, got: {overflow_err}"
        );

        // 02-10: http-fault status outside 400..=599 (e.g. 200) must be rejected.
        let non_fault_err = run_mcp_sandbox(&json!({
            "action": "chaos_check",
            "mode": "http-fault",
            "status": 200u64,
        }))
        .await
        .unwrap_err();
        assert!(
            non_fault_err.to_string().contains("400..=599"),
            "expected 400..=599 error, got: {non_fault_err}"
        );

        // 02-10: compose_board padding overflow (> u32::MAX) must be rejected by u32::try_from.
        let td = TempDir::new().unwrap();
        let pad_err = run_mcp_sandbox(&json!({
            "action": "compose_board",
            "manifest": td.path().join("m.json"),
            "out": td.path().join("o.png"),
            "padding": 4_294_967_312u64,
        }))
        .await
        .unwrap_err();
        assert!(
            pad_err.to_string().contains("u32"),
            "expected u32 range error, got: {pad_err}"
        );

        // R8-8: chaos_check blackhole genuinely stalls until client timeout (matching `run-sim`),
        // while `tcp-reset` (alias `reset`) explicitly performs an immediate TCP RST abort.
        let bh: Value = serde_json::from_str(
            &run_mcp_sandbox(&json!({
                "action": "chaos_check",
                "mode": "blackhole",
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(bh["verified"], true);
        assert!(bh["observed_status"].is_null());
        assert_eq!(bh["transport_error"], true);
        assert_eq!(bh["timed_out"], true);
        assert_eq!(bh["stats"]["blackhole_stalls"], 1);
        assert_eq!(bh["stats"]["blackhole_resets"], 0);

        let rst: Value = serde_json::from_str(
            &run_mcp_sandbox(&json!({
                "action": "chaos_check",
                "mode": "tcp-reset",
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rst["verified"], true);
        assert!(rst["observed_status"].is_null());
        assert_eq!(rst["transport_error"], true);
        assert_eq!(rst["timed_out"], false);
        assert_eq!(rst["stats"]["blackhole_resets"], 1);
        assert_eq!(rst["stats"]["blackhole_stalls"], 0);

        // R6-8: chaos_check http-fault serializes profile.body as a readable UTF-8 JSON string,
        // never an array of byte integers.
        let hf: Value = serde_json::from_str(
            &run_mcp_sandbox(&json!({
                "action": "chaos_check",
                "mode": "http-fault",
                "status": 503u64,
            }))
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(hf["verified"], true);
        assert_eq!(hf["observed_status"], 503);
        assert!(
            hf["profile"]["body"].is_string(),
            "expected UTF-8 string body, got: {}",
            hf["profile"]["body"]
        );
        assert_eq!(
            hf["profile"]["body"].as_str(),
            Some("{\"fault_status\":503}")
        );
    }

    #[tokio::test]
    async fn build_peripherals_rejects_ios_device_and_unknown_platforms_cli_and_mcp() {
        use clap::Parser;
        let td = TempDir::new().unwrap();
        let out = td.path().join("peripherals.dylib");
        let parsed = crate::Cli::try_parse_from([
            "xcloom",
            "sandbox",
            "build-peripherals",
            "--out",
            out.to_str().unwrap(),
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .expect("CLI must accept --platform ios-simulator");
        assert!(parsed.json);

        for platform in ["ios-device", "ios", "watchos"] {
            let cli_err = run_sandbox_sub(
                SandboxSub::BuildPeripherals {
                    out: out.clone(),
                    platform: platform.to_string(),
                },
                true,
            )
            .await
            .expect_err("CLI build-peripherals must reject unsupported platform");
            assert!(
                cli_err
                    .to_string()
                    .contains("XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED"),
                "expected XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED for CLI {platform}, got: {cli_err}"
            );
            assert!(
                !out.exists(),
                "unsupported CLI platform must not write a dylib"
            );

            let mcp_err = run_mcp_sandbox(&json!({
                "action": "build_peripherals",
                "out": out,
                "platform": platform,
            }))
            .await
            .expect_err("MCP build_peripherals must reject unsupported platform");
            assert!(
                mcp_err
                    .to_string()
                    .contains("XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED"),
                "expected XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED for MCP {platform}, got: {mcp_err}"
            );
            assert!(
                !out.exists(),
                "unsupported MCP platform must not write a dylib"
            );
        }
    }

    #[tokio::test]
    async fn run_sim_cli_and_mcp_enforce_explicit_udid_and_nofollow_nonblock_confinement() {
        use clap::Parser;
        let td = TempDir::new().unwrap();
        let valid_udid = "DEAD0000-0000-4000-8000-000000000001";

        // CLI flag parsing works for full run-sim invocation.
        let parsed = crate::Cli::try_parse_from([
            "xcloom",
            "sandbox",
            "run-sim",
            "--udid",
            valid_udid,
            "--bundle-id",
            "com.example.FoodTruck",
            "--timeout-secs",
            "10",
            "--hold-secs",
            "4",
            "--grant-location-privacy",
            "--terminate-existing",
            "--json",
        ])
        .expect("CLI must parse `xcloom sandbox run-sim`");
        assert!(parsed.json);

        // Pre-set cancellation fails closed immediately (never returns ok=true).
        let cancel_flag = Arc::new(AtomicBool::new(true));
        let cancel_err = execute_run_sim_cancellable(
            RunSimOptions {
                udid: valid_udid.to_string(),
                bundle_id: "com.example.FoodTruck".to_string(),
                vp_dylib: None,
                vp_config: None,
                chaos_scenario: None,
                apns_payload: None,
                vp_log: None,
                timeout_secs: 10,
                hold_secs: 0,
                grant_location_privacy: false,
                terminate_existing: false,
            },
            cancel_flag,
        )
        .await
        .expect_err("canceled run-sim must fail closed");
        assert!(
            cancel_err.to_string().contains("canceled"),
            "expected cancellation error, got: {cancel_err}"
        );

        // APNs payload without "aps" key or > 4096 bytes fails closed.
        let bad_apns = td.path().join("no_aps.apns");
        fs::write(&bad_apns, r#"{"hello":"world"}"#).unwrap();
        let no_aps_err = run_mcp_sandbox(&json!({
            "action": "run_sim",
            "udid": valid_udid,
            "bundle_id": "com.example.FoodTruck",
            "apns_payload": bad_apns,
        }))
        .await
        .expect_err("APNs payload without aps must fail closed");
        assert!(no_aps_err.to_string().contains("aps"));

        let oversized_apns = td.path().join("oversized.apns");
        let pad = "a".repeat(4200);
        fs::write(&oversized_apns, format!(r#"{{"aps":{{"alert":"{pad}"}}}}"#)).unwrap();
        let big_err = run_mcp_sandbox(&json!({
            "action": "run_sim",
            "udid": valid_udid,
            "bundle_id": "com.example.FoodTruck",
            "apns_payload": oversized_apns,
        }))
        .await
        .expect_err("APNs payload > 4096 bytes must fail closed");
        assert!(big_err.to_string().contains("4096"));

        // Missing or implicit "booted" UDID fails closed on MCP and CLI.
        let missing_udid = run_mcp_sandbox(&json!({
            "action": "run_sim",
            "bundle_id": "com.example.FoodTruck",
        }))
        .await
        .expect_err("missing udid must fail closed");
        assert!(missing_udid.to_string().contains("udid"));

        let booted_udid = run_mcp_sandbox(&json!({
            "action": "run_sim",
            "udid": "booted",
            "bundle_id": "com.example.FoodTruck",
        }))
        .await
        .expect_err("implicit booted udid must fail closed");
        assert!(booted_udid.to_string().contains("booted"));

        let zero_timeout = run_mcp_sandbox(&json!({
            "action": "run_sim",
            "udid": valid_udid,
            "bundle_id": "com.example.FoodTruck",
            "timeout_secs": 0,
        }))
        .await
        .expect_err("zero timeout_secs must fail closed");
        assert!(zero_timeout.to_string().contains("timeout-secs"));

        // Zero-symlink & zero-FIFO (O_NOFOLLOW | O_NONBLOCK) confinement tests.
        #[cfg(unix)]
        {
            let real_cfg = td.path().join("real.json");
            fs::write(&real_cfg, r#"{"storekit_state":"active"}"#).unwrap();
            let sym_cfg = td.path().join("sym.json");
            std::os::unix::fs::symlink(&real_cfg, &sym_cfg).unwrap();

            let sym_err = run_mcp_sandbox(&json!({
                "action": "run_sim",
                "udid": valid_udid,
                "bundle_id": "com.example.FoodTruck",
                "vp_config": sym_cfg,
            }))
            .await
            .expect_err("symlink vp_config must be rejected via O_NOFOLLOW");
            assert!(
                sym_err.to_string().contains("symlink")
                    || sym_err.to_string().contains("O_NOFOLLOW"),
                "expected symlink error, got: {sym_err}"
            );

            let fifo_path = td.path().join("pipe.json");
            let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
            let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo should succeed in tempdir");

            let fifo_err = run_mcp_sandbox(&json!({
                "action": "run_sim",
                "udid": valid_udid,
                "bundle_id": "com.example.FoodTruck",
                "vp_config": fifo_path,
            }))
            .await
            .expect_err("FIFO vp_config must be rejected immediately via O_NONBLOCK");
            assert!(
                fifo_err.to_string().contains("non-regular")
                    || fifo_err.to_string().contains("FIFO"),
                "expected non-regular/FIFO error, got: {fifo_err}"
            );
        }

        // REQUIRED #1: empty match_hosts, global "*", and latency-only passthrough must fail closed.
        for (name, body, expected_code) in [
            (
                "empty_hosts.json",
                r#"{"mode":"http-fault","path_prefix":"/api/fault","status_code":502}"#,
                "XCLOOM-SANDBOX-CHAOS-INVALID",
            ),
            (
                "star_host.json",
                r#"{"mode":"http-fault","match_hosts":["*"],"path_prefix":"/api/fault","status_code":502}"#,
                "XCLOOM-SANDBOX-CHAOS-INVALID",
            ),
            (
                "latency_only.json",
                r#"{"mode":"latency","match_hosts":["127.0.0.1"],"path_prefix":"/api/fault","latency_ms":150}"#,
                "XCLOOM-SANDBOX-CHAOS-UNSUPPORTED",
            ),
            (
                "blackhole_latency.json",
                r#"{"mode":"blackhole","match_hosts":["127.0.0.1"],"path_prefix":"/api/fault","latency_ms":1500}"#,
                "XCLOOM-SANDBOX-CHAOS-INVALID",
            ),
        ] {
            let p = td.path().join(name);
            fs::write(&p, body).unwrap();
            let err = run_mcp_sandbox(&json!({
                "action": "run_sim",
                "udid": valid_udid,
                "bundle_id": "com.example.FoodTruck",
                "chaos_scenario": p,
            }))
            .await
            .expect_err(&format!("expected Err for {name}"));
            assert!(
                err.to_string().contains(expected_code),
                "expected {expected_code} for {name}, got: {err}"
            );
        }

        // Valid explicit hosts + "*.example.com" + latency_ms combined with terminal fault succeeds validation.
        let valid_chaos: ChaosScenarioConfig = serde_json::from_str(
            r#"{"mode":"http-fault","match_hosts":["127.0.0.1","*.example.com"],"path_prefix":"/api/fault","status_code":502,"latency_ms":50}"#,
        )
        .unwrap();
        let net_cfg = valid_chaos
            .to_virtual_network_chaos_config()
            .expect("explicit hosts + domain wildcard + terminal fault with latency must validate")
            .expect("http-fault produces active config");
        assert_eq!(net_cfg.match_hosts, vec!["127.0.0.1", "*.example.com"]);
        assert_eq!(net_cfg.latency_ms, Some(50));

        // REQUIRED #3: signal_lost=true and accuracy_m must fail closed (never silently accepted).
        for (name, body) in [
            (
                "signal_lost.json",
                r#"{"location":{"lat":48.8566,"lon":2.3522,"signal_lost":true}}"#,
            ),
            (
                "accuracy_m.json",
                r#"{"location":{"lat":37.7749,"lon":-122.4194,"accuracy_m":5.0}}"#,
            ),
        ] {
            let p = td.path().join(name);
            fs::write(&p, body).unwrap();
            let err = run_mcp_sandbox(&json!({
                "action": "run_sim",
                "udid": valid_udid,
                "bundle_id": "com.example.FoodTruck",
                "vp_config": p,
            }))
            .await
            .expect_err(&format!("expected Err for {name}"));
            assert!(
                err.to_string()
                    .contains("XCLOOM-SANDBOX-LOCATION-UNSUPPORTED"),
                "expected XCLOOM-SANDBOX-LOCATION-UNSUPPORTED for {name}, got: {err}"
            );
        }

        // REQUIRED #2 (R3): Strict deny_unknown_fields on SimLocationInput, SimVpConfigInput,
        // and ChaosScenarioConfig MUST fail closed with XCLOOM-SANDBOX-CONFIG-INVALID naming
        // the unknown field before touching any simulator.
        for (name, field_arg, body, bad_key) in [
            (
                "typo_statsu_code.json",
                "chaos_scenario",
                r#"{"mode":"http-fault","match_hosts":["127.0.0.1"],"statsu_code":503}"#,
                "statsu_code",
            ),
            (
                "typo_latancy_ms.json",
                "chaos_scenario",
                r#"{"mode":"http-fault","match_hosts":["127.0.0.1"],"latancy_ms":3000}"#,
                "latancy_ms",
            ),
            (
                "typo_locaton.json",
                "vp_config",
                r#"{"locaton":{"lat":37.7749,"lon":-122.4194}}"#,
                "locaton",
            ),
            (
                "typo_altitude_m.json",
                "vp_config",
                r#"{"location":{"lat":37.7749,"lon":-122.4194,"altitude_m":15.0}}"#,
                "altitude_m",
            ),
            (
                "typo_netwrok_chaos.json",
                "vp_config",
                r#"{"netwrok_chaos":{"mode":"http-fault","match_hosts":["127.0.0.1"]}}"#,
                "netwrok_chaos",
            ),
        ] {
            let p = td.path().join(name);
            fs::write(&p, body).unwrap();
            let err = run_mcp_sandbox(&json!({
                "action": "run_sim",
                "udid": valid_udid,
                "bundle_id": "com.example.FoodTruck",
                field_arg: p,
            }))
            .await
            .expect_err(&format!("expected unknown-field Err for {name}"));
            let msg = err.to_string();
            assert!(
                msg.contains("XCLOOM-SANDBOX-CONFIG-INVALID") && msg.contains(bad_key),
                "expected XCLOOM-SANDBOX-CONFIG-INVALID naming '{bad_key}' for {name}, got: {msg}"
            );
        }

        // REQUIRED #1 (R3): parse_vp_net_events counts blackhole_started in both intercepted and faulted.
        let bh_log = td.path().join("vp_blackhole.jsonl");
        fs::write(
            &bh_log,
            concat!(
                r#"{"event":"vp_init","pid":4242,"platform":"ios-simulator"}"#,
                "\n",
                r#"{"event":"vp_net","pid":4242,"action":"blackhole_started","url":"http://127.0.0.1/api/blackhole/hang"}"#,
                "\n",
                r#"{"event":"vp_net","pid":9999,"action":"blackhole_started","url":"http://127.0.0.1/other-pid"}"#,
                "\n"
            ),
        )
        .unwrap();
        let summary = parse_vp_net_events(&bh_log, 4242);
        assert_eq!(summary.intercepted_requests, 1);
        assert_eq!(summary.faulted_requests, 1);

        // G15: configured network chaos that intercepts zero (or fewer than min_app_requests)
        // requests must fail closed with actionable guidance; mode="clean" with min_app_requests>0
        // is rejected upfront.
        let clean_min_err =
            serde_json::from_str::<ChaosScenarioConfig>(r#"{"mode":"clean","min_app_requests":1}"#)
                .unwrap()
                .to_virtual_network_chaos_config()
                .expect_err("clean mode with min_app_requests>0 must fail validation");
        assert!(
            clean_min_err
                .to_string()
                .contains("XCLOOM-SANDBOX-CHAOS-INVALID"),
            "unexpected error: {clean_min_err}"
        );

        let (ok_none, reason_none, rep_none) =
            finalize_run_sim_chaos_status(None, &VpNetSummary::default(), 0, 0);
        assert!(ok_none && reason_none.is_none());
        assert_eq!(rep_none["status"], "not_configured");

        let (ok_zero, reason_zero, rep_zero) =
            finalize_run_sim_chaos_status(Some(&net_cfg), &VpNetSummary::default(), 0, 0);
        assert!(
            !ok_zero,
            "configured chaos with 0 intercepted requests must fail closed: {rep_zero}"
        );
        assert_eq!(rep_zero["status"], "injected_no_requests_intercepted");
        assert_eq!(rep_zero["intercepted_requests"], 0);
        assert!(
            reason_zero.as_deref().unwrap_or("").contains("--hold-secs"),
            "expected --hold-secs hint when hold_secs=0 && min_app_requests=0: {reason_zero:?}"
        );

        let (ok_below, reason_below, rep_below) =
            finalize_run_sim_chaos_status(Some(&net_cfg), &summary, 3, 2);
        assert!(!ok_below);
        assert_eq!(rep_below["status"], "injected_below_min_requests");
        assert!(reason_below.as_deref().unwrap_or("").contains("at least 3"));

        let (ok_hit, reason_hit, rep_hit) =
            finalize_run_sim_chaos_status(Some(&net_cfg), &summary, 1, 2);
        assert!(ok_hit && reason_hit.is_none());
        assert_eq!(rep_hit["status"], "injected_url_protocol");
        assert_eq!(rep_hit["intercepted_requests"], 1);
    }

    #[tokio::test]
    async fn chaos_check_supports_latency_and_deterministic_drop_and_scenario_executor_runs() {
        let lat = execute_chaos_check("latency", 503, 64, 40, 2)
            .await
            .expect("latency chaos-check must succeed");
        assert_eq!(lat["ok"], true);
        assert_eq!(lat["mode"], "latency");
        assert_eq!(lat["stats"]["latency_injections"], 1);
        assert!(lat["elapsed_ms"].as_u64().unwrap_or(0) >= 25);

        let drop_rep = execute_chaos_check("drop", 503, 64, 40, 2)
            .await
            .expect("deterministic drop chaos-check must succeed");
        assert_eq!(drop_rep["ok"], true);
        assert_eq!(drop_rep["mode"], "drop");
        assert_eq!(drop_rep["stats"]["deterministic_drops"], 1);
        assert_eq!(drop_rep["stats"]["forwarded_requests"], 1);

        let td = TempDir::new().unwrap();
        let scenario_path = td.path().join("scenario.json");
        let vp_dir = td.path().join("vp");
        let cam_png = td.path().join("cam.png");
        write_solid_png(&cam_png, 4, 4, 12, 34, 56);
        let wav_path = td.path().join("tone.wav");
        let wav = xcloom_sandbox::WavPcm16 {
            sample_rate: 16_000,
            channels: 1,
            samples: vec![0, 1200, -1200, 0],
        };
        fs::write(&wav_path, xcloom_sandbox::encode_wav_pcm16(&wav).unwrap()).unwrap();

        let scenario = SystemScenario::new("e2e-cli-scenario")
            .then(xcloom_sandbox::ScenarioStep::SetNetwork(
                NetworkProfile::Latency {
                    path_prefix: "/".to_string(),
                    delay_ms: 25,
                },
            ))
            .then(xcloom_sandbox::ScenarioStep::SetGps(
                xcloom_sandbox::VirtualLocation {
                    lat: 37.3349,
                    lon: -122.0090,
                    accuracy_m: 5.0,
                    signal_lost: false,
                },
            ))
            .then(xcloom_sandbox::ScenarioStep::SetStoreKit(
                xcloom_sandbox::StoreKitSimState::Active,
            ))
            .then(xcloom_sandbox::ScenarioStep::BackgroundApp)
            .then(xcloom_sandbox::ScenarioStep::ForegroundApp);
        fs::write(
            &scenario_path,
            serde_json::to_vec_pretty(&scenario).unwrap(),
        )
        .unwrap();

        let rep = execute_sandbox_scenario(
            &scenario_path,
            &vp_dir,
            Some(&wav_path),
            Some(&cam_png),
            None,
        )
        .await
        .expect("execute_sandbox_scenario must succeed");
        assert_eq!(rep["ok"], true);
        assert_eq!(rep["step_count"], 5);
        assert!(vp_dir.join("audio.wav").is_file());
        assert!(vp_dir.join("camera.rgba").is_file());
        assert!(vp_dir.join("location.txt").is_file());
        assert!(vp_dir.join("storekit.txt").is_file());

        let vp = VirtualPeripheralController::new(&vp_dir).unwrap();
        assert_eq!(
            vp.read_storekit_state(None).unwrap(),
            xcloom_sandbox::StoreKitSimState::Active
        );
        let (cw, ch, _) = vp.read_camera_rgba().unwrap();
        assert_eq!((cw, ch), (4, 4));
        assert_eq!(vp.read_audio_wav().unwrap().samples.len(), 4);
    }
}
