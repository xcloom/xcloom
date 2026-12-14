//! Virtual peripherals, simulator sandbox execution, multi-surface board stitching,
//! and local chaos-proxy verification CLI (`xcloom sandbox`) and MCP (`xcloom_sandbox`).

mod board_and_chaos;
mod fs_safety;
mod peripherals;
mod run_sim;

use board_and_chaos::{
    execute_chaos_check as run_chaos_check, execute_compose_board as run_compose_board,
    execute_sandbox_scenario as run_sandbox_scenario,
};
use peripherals::execute_build_peripherals;
use run_sim::{execute_run_sim, RunSimOptions};

use crate::mcp_server::req_path_arg;
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde_json::Value;
use std::path::PathBuf;

pub(super) const MAX_CONFIG_JSON_BYTES: usize = 1024 * 1024;
pub(super) const MAX_APNS_JSON_BYTES: usize = 4096;
pub(super) const NOT_INJECTED_NETWORK_STACKS: [&str; 5] = [
    "Network.framework",
    "NWConnection",
    "WKWebView",
    "URLSessionBackground",
    "SwiftNIO/gRPC",
];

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
            let (report, unavailable_err) = run_compose_board(&manifest, &out, padding)?;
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
            let report = run_chaos_check(&mode, status, cut_bytes, delay_ms, drop_every).await?;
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
            let report = run_sandbox_scenario(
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

fn opt_uint_arg<T>(args: &Value, key: &str, default: T, type_name: &str) -> Result<T>
where
    T: TryFrom<u64>,
    T::Error: std::error::Error + Send + Sync + 'static,
{
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                anyhow::anyhow!("argument `{key}` must be a non-negative integer, got {v}")
            })?;
            T::try_from(raw)
                .with_context(|| format!("argument `{key}` ({raw}) out of {type_name} range"))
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
            let opts = RunSimOptions {
                udid,
                bundle_id,
                vp_dylib: opt_path_arg(args, "vp_dylib")?,
                vp_config: opt_path_arg(args, "vp_config")?,
                chaos_scenario: opt_path_arg(args, "chaos_scenario")?,
                apns_payload: opt_path_arg(args, "apns_payload")?,
                vp_log: opt_path_arg(args, "vp_log")?,
                timeout_secs: opt_uint_arg(args, "timeout_secs", 15u64, "u64")?,
                hold_secs: opt_uint_arg(args, "hold_secs", 0u64, "u64")?,
                grant_location_privacy: args["grant_location_privacy"].as_bool().unwrap_or(false),
                terminate_existing: args["terminate_existing"].as_bool().unwrap_or(false),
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
            let padding = opt_uint_arg(args, "padding", 16u32, "u32")?;
            let (report, unavailable_err) = run_compose_board(&manifest, &out, padding)?;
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
            let status = opt_uint_arg(args, "status", 503u16, "u16")?;
            let cut_bytes = opt_uint_arg(args, "cut_bytes", 64usize, "usize")?;
            let delay_ms = opt_uint_arg(args, "delay_ms", 75u64, "u64")?;
            let drop_every = opt_uint_arg(args, "drop_every", 2usize, "usize")?;
            Ok(serde_json::to_string_pretty(
                &run_chaos_check(mode, status, cut_bytes, delay_ms, drop_every).await?,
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
                &run_sandbox_scenario(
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

#[cfg(test)]
#[path = "../sandbox_cli_tests.rs"]
mod tests;
