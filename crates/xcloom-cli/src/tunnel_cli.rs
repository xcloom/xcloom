//! Thin CLI & MCP adapter for end-to-end encrypted relay tunnel rooms (`xcloom tunnel ...`).
//!
//! All tunnel room state persistence, advisory locking, pairing handout & approval, R-5 rotation,
//! relay auth, shared `d2h` inbox, and blocking wait logic live canonically in
//! [`xcloom_sim::tunnel_room`]. This file owns clap argument definitions, terminal formatting,
//! MCP service registration, and `CliError` mapping.

use crate::ota_cli::{
    register_mcp_active_service, stop_mcp_active_services, McpActiveService, MCP_SERVICE_IDLE_TTL,
};
use anyhow::{anyhow, bail, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcloom_core::edge_tunnel::relay_url_is_loopback;
use xcloom_sim::EdgeTunnelHostClient;

#[cfg(test)]
pub(crate) use xcloom_sim::tunnel_room::persist_tunnel_room_state;
pub use xcloom_sim::tunnel_room::{
    approve_room_device, ensure_device_reachable_relay, execute_tunnel_approve,
    generate_recoverable_host_keypair, load_attachable_tunnel_room,
    load_attachable_tunnel_room_from_paths, load_saved_tunnel_room_from_paths,
    sanitize_room_file_stem, save_host_created_tunnel_room,
    save_host_created_tunnel_room_as_active_at, save_host_created_tunnel_room_at,
    saved_room_device_relay_url, trust_first_dev_device, wait_for_cloudflared_exit,
    wait_for_shutdown_signal, NewTunnelRoom, TunnelApproveOptions, TunnelPushOptions,
    TunnelStartOptions, TunnelStatePaths, TunnelStatusOptions, TunnelStopOptions,
};
pub(crate) use xcloom_sim::tunnel_room::{
    execute_tunnel_devices, forget_stopped_local_room, host_keypair_from_hex, opt_trim,
    persistent_scalar_for_host_pubkey, resolve_host_keypair, start_tunnel_room,
    SavedTunnelRoomState,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelAction {
    Start,
    Stop,
    #[default]
    Status,
    #[serde(alias = "push-dylib")]
    PushDylib,
    Approve,
    Wait,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TunnelMcpRequest {
    pub action: TunnelAction,
    pub state_dir: Option<PathBuf>,
}

/// Whether `tunnel start` serves in the foreground (CLI) or hands its hub to the MCP registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelStartMode {
    Foreground { print: bool, json: bool },
    McpBackground,
}

#[path = "tunnel_cli_pairing.rs"]
pub(crate) mod pairing;

pub(crate) mod rotation {
    use anyhow::Result;
    use xcloom_sim::tunnel_client::RoomRotation;
    #[cfg(test)]
    pub(crate) use xcloom_sim::tunnel_room::rotation::save_rotated_room;
    pub(crate) use xcloom_sim::tunnel_room::rotation::{on_room_gone, saved_room_client};
    use xcloom_sim::tunnel_room::TunnelStatePaths;
    use xcloom_sim::EdgeTunnelHostClient;

    /// Rotate `room_id` if the relay reports it ends soon, routing flushed artifacts into the CLI
    /// preview-artifacts store.
    pub(crate) async fn rotate_room_if_due(
        paths: &TunnelStatePaths,
        room_id: &str,
        client: &mut EdgeTunnelHostClient,
    ) -> Result<Option<RoomRotation>> {
        xcloom_sim::tunnel_room::rotation::rotate_room_if_due(
            paths,
            room_id,
            client,
            Some(&crate::preview_live::artifacts::ingest_buffered_artifacts_for_room),
        )
        .await
    }
}

pub(crate) mod status_wait {
    use crate::output::CliError;
    use anyhow::Result;
    use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser as _};
    use clap::Args;
    use serde_json::Value;
    use std::future::Future;
    use std::path::PathBuf;
    #[cfg(test)]
    pub use xcloom_sim::tunnel_room::wait::resolve_wait_targets;
    pub use xcloom_sim::tunnel_room::wait::{
        PreparedWait, StatusWaitPolling, TunnelWaitError, TunnelWaitOptions, WaitFor,
        DEFAULT_STATUS_WAIT_TIMEOUT_SECS,
    };

    /// The command `xcloom preview --live` prints so an agent can block until the device pairs.
    pub(crate) fn wait_hint_command(room_id: &str) -> String {
        format!("xcloom tunnel wait --room-id {room_id} --for paired --json")
    }

    /// `room_id` and the `tunnel wait` command, printed under the `preview --live` banner.
    pub(crate) fn render_live_room_lines(room_id: &str) -> String {
        if room_id.trim().is_empty() {
            return String::new();
        }
        format!(
            "room_id   : {room_id}\nwait      : {}\nfeedback  : xcloom tunnel wait --room-id {room_id} --for feedback --json\n",
            wait_hint_command(room_id)
        )
    }

    /// One terminal summary line for a `xcloom tunnel wait` event printed without `--json`.
    pub(crate) fn render_wait_event_line(v: &Value) -> String {
        let secs = v["elapsed_ms"].as_u64().unwrap_or(0) as f64 / 1000.0;
        let room = v["room_id"].as_str().unwrap_or("?");
        match v["event"].as_str().unwrap_or("") {
            "paired" | "ack" => {
                let dev = v["status"]["device_fingerprint"].as_str().unwrap_or("?");
                let approval = if v["status"]["device_approved"].as_bool() == Some(true) {
                    "approved"
                } else {
                    "not approved yet"
                };
                let what = match v["wait_seq"].as_u64() {
                    Some(n) => format!("device reached seq {n}"),
                    None => "device paired".to_string(),
                };
                format!(
                    "xcloom tunnel wait: {what} in room {room} (device {dev}, {approval}) after {secs:.1} s"
                )
            }
            kind => {
                let mut line = format!(
                    "xcloom tunnel wait: {kind} #{} after {secs:.1} s: {}\n  file : {}",
                    v["seq"],
                    v["summary"].as_str().unwrap_or(""),
                    v["artifact_path"].as_str().unwrap_or("")
                );
                if let Some(p) = v["voice_path"].as_str() {
                    line.push_str(&format!("\n  voice: {p}"));
                }
                if let Some(p) = v["txt_path"].as_str() {
                    line.push_str(&format!("\n  text : {p}"));
                }
                let next = if kind == "crash" { "crash" } else { "feedback" };
                line.push_str(&format!(
                    "\n  next : xcloom tunnel wait --room-id {room} --for {next} --since-seq {}",
                    v["seq"]
                ));
                line
            }
        }
    }

    /// Maps typed [`TunnelWaitError`] from `xcloom-sim` into [`CliError`] so CLI/JSON exit codes
    /// and error codes stay identical (`timeout`, `interrupted`, `usage_error`, `invalid_arguments`).
    pub(crate) fn map_wait_err(err: anyhow::Error) -> anyhow::Error {
        if let Some(we) = err.downcast_ref::<TunnelWaitError>() {
            return CliError::err(we.kind.code(), we.message.clone());
        }
        err
    }

    fn wait_for_value_parser() -> impl clap::builder::TypedValueParser<Value = WaitFor> {
        let values: Vec<PossibleValue> = WaitFor::ALL
            .iter()
            .map(|(name, help, _)| PossibleValue::new(*name).help(*help))
            .collect();
        PossibleValuesParser::new(values).try_map(|s| WaitFor::parse(&s))
    }

    /// `xcloom tunnel wait` flags.
    #[derive(Args, Clone, Debug)]
    pub struct TunnelWaitArgs {
        #[command(flatten)]
        room: crate::args::RelayRoom,
        /// Events to wait for, comma-separated or repeated [default: paired, or ack with --wait-seq]
        #[arg(long = "for", value_name = "EVENTS", value_delimiter = ',', value_parser = wait_for_value_parser())]
        pub(crate) for_events: Vec<WaitFor>,
        /// For `ack`: wait until the device cursor seq reaches N
        #[arg(long = "wait-seq", value_name = "N")]
        pub(crate) wait_seq: Option<u64>,
        /// For pin/trace/crash: only events after this seq [default: the last event already saved]
        #[arg(long = "since-seq", value_name = "N")]
        pub(crate) since_seq: Option<u64>,
        /// Directory `xcloom preview --live` saves device artifacts in [default: from the room state]
        #[arg(long = "artifacts-dir", value_name = "PATH")]
        artifacts_dir: Option<PathBuf>,
        /// Maximum seconds to wait (0 waits indefinitely)
        #[arg(long, value_name = "SECS", default_value_t = DEFAULT_STATUS_WAIT_TIMEOUT_SECS)]
        timeout: u64,
        /// Print the event as JSON
        #[arg(long)]
        pub(crate) json: bool,
    }

    impl From<TunnelWaitArgs> for TunnelWaitOptions {
        fn from(a: TunnelWaitArgs) -> Self {
            Self {
                relay_url: a.room.relay_url,
                room_id: a.room.room_id,
                room_token: a.room.room_token,
                for_events: a.for_events,
                wait_seq: a.wait_seq,
                since_seq: a.since_seq,
                artifacts_dir: a.artifacts_dir,
                timeout_secs: a.timeout,
                poll: StatusWaitPolling::default(),
            }
        }
    }

    fn cwd_artifacts_candidate() -> (PathBuf, bool) {
        let cwd = std::env::current_dir().unwrap_or_default();
        let cwd_candidate = crate::preview_live::feedback_inbox::project_artifacts_dirs(&cwd)
            .into_iter()
            .next();
        let cwd_named = cwd_candidate.clone().unwrap_or_else(|| {
            crate::preview_live::preview_artifacts_dir_for_repo(
                &std::fs::canonicalize(&cwd).unwrap_or(cwd),
            )
        });
        (cwd_named, cwd_candidate.is_some())
    }

    pub(crate) fn prepare_tunnel_wait(
        opts: &TunnelWaitOptions,
        paths: &xcloom_sim::tunnel_room::TunnelStatePaths,
    ) -> Result<PreparedWait> {
        let (cwd_named, cwd_exists) = cwd_artifacts_candidate();
        xcloom_sim::tunnel_room::wait::prepare_tunnel_wait(opts, paths, (&cwd_named, cwd_exists))
            .map_err(map_wait_err)
    }

    pub(crate) async fn execute_tunnel_wait<S: Future<Output = ()>>(
        opts: &TunnelWaitOptions,
        paths: &xcloom_sim::tunnel_room::TunnelStatePaths,
        shutdown: S,
    ) -> Result<Value> {
        prepare_tunnel_wait(opts, paths)?
            .run(shutdown)
            .await
            .map_err(map_wait_err)
    }

    pub(crate) async fn run_tunnel_wait_cli(
        args: TunnelWaitArgs,
        paths: &xcloom_sim::tunnel_room::TunnelStatePaths,
        out: crate::output::Output,
    ) -> Result<()> {
        let as_json = out.json_with(args.json);
        let opts = TunnelWaitOptions::from(args);
        let mut prepared = prepare_tunnel_wait(&opts, paths)?;
        if as_json {
            prepared = prepared.quiet();
        } else {
            eprintln!("{}", prepared.describe());
        }
        let val = prepared
            .run(crate::tunnel_cli::wait_for_shutdown_signal())
            .await
            .map_err(map_wait_err)?;
        if as_json {
            crate::emit_json_line(serde_json::to_string(&val)?);
        } else {
            println!("{}", render_wait_event_line(&val));
        }
        Ok(())
    }
}

/// Sync sequence state for `room_id`, persisting any flushed artifacts via the CLI preview store.
pub(crate) async fn sync_room_tx_state_at(
    rooms_dir: &Path,
    active_file: &Path,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    advance_tx: bool,
    bump_generation: bool,
) -> Result<Option<u64>> {
    xcloom_sim::tunnel_room::sync_room_tx_state_at(
        rooms_dir,
        active_file,
        room_id,
        client,
        advance_tx,
        bump_generation,
        Some(&crate::preview_live::artifacts::ingest_buffered_artifacts_for_room),
    )
    .await
}

/// Sync sequence state for an attached tunnel room, routing flushed artifacts to the CLI store.
pub(crate) async fn sync_attached_tunnel_room_state_at(
    rooms_dir: &Path,
    active_file: &Path,
    room_id: &str,
    client: &mut EdgeTunnelHostClient,
    bump_generation: bool,
) -> Result<Option<u64>> {
    xcloom_sim::tunnel_room::sync_attached_tunnel_room_state_at(
        rooms_dir,
        active_file,
        room_id,
        client,
        bump_generation,
        Some(&crate::preview_live::artifacts::ingest_buffered_artifacts_for_room),
    )
    .await
}

pub async fn execute_tunnel_status(
    opts: &TunnelStatusOptions,
    paths: &TunnelStatePaths,
) -> Result<Value> {
    xcloom_sim::tunnel_room::execute_tunnel_status(opts, paths)
        .await
        .map_err(status_wait::map_wait_err)
}

pub async fn execute_tunnel_push_dylib(
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
) -> Result<Value> {
    push_dylib_with(
        opts,
        paths,
        opts.ack_timeout(),
        &pairing::tty_confirm_device,
    )
    .await
}

pub(crate) async fn push_dylib_with(
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
    ack_timeout: Option<Duration>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    xcloom_sim::tunnel_room::push_dylib_with(
        opts,
        paths,
        ack_timeout,
        confirm,
        Some(&crate::preview_live::artifacts::ingest_buffered_artifacts_for_room),
    )
    .await
}

pub(crate) async fn push_resource_patch_with(
    wire_bundle: &[u8],
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
    ack_timeout: Option<Duration>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    xcloom_sim::tunnel_room::push_resource_patch_with(
        wire_bundle,
        opts,
        paths,
        ack_timeout,
        confirm,
        Some(&crate::preview_live::artifacts::ingest_buffered_artifacts_for_room),
    )
    .await
}

pub(crate) async fn reset_resources_over_tunnel_with(
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
    ack_timeout: Option<Duration>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    xcloom_sim::tunnel_room::reset_resources_over_tunnel_with(
        opts,
        paths,
        ack_timeout,
        confirm,
        Some(&crate::preview_live::artifacts::ingest_buffered_artifacts_for_room),
    )
    .await
}

#[derive(Subcommand, Clone)]
pub enum TunnelSub {
    /// Start an end-to-end encrypted relay for pushing hot-reload patches to a device, and print the pairing info
    Start {
        /// Use an external `/v1/edge` relay instead of starting a local hub
        #[arg(long = "relay-url")]
        relay_url: Option<String>,
        /// Expose the local `/v1/edge` hub via user-space `cloudflared tunnel --protocol http2`
        #[arg(long)]
        cloudflare: bool,
        /// Local `/v1/edge` hub port when `--relay-url` is omitted
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Pairing secret the device must prove (>= 128 bits); default: a generated 256-bit secret
        #[arg(long = "pair-secret")]
        pair_secret: Option<String>,
        /// Create the room on an external `--relay-url`, print the pairing payload, and exit (a local hub cannot outlive the process)
        #[arg(long)]
        once: bool,
        /// Generate a fresh one-off host keypair instead of reusing this Mac's persistent host identity
        #[arg(long = "ephemeral-host-key")]
        ephemeral_host_key: bool,
        /// Print the room summary as JSON (secrets stay in the pairing files)
        #[arg(long)]
        json: bool,
    },
    /// Check that a tunnel relay is reachable and whether a device has paired with the room
    Status {
        #[command(flatten)]
        room: crate::args::RelayRoom,
        /// Block until a device pairs with the room (and reaches --wait-seq when given), then print status and exit 0
        #[arg(long, visible_alias = "wait-pair")]
        wait: bool,
        /// Maximum seconds to wait with --wait or --wait-seq (0 waits indefinitely)
        #[arg(long, default_value_t = status_wait::DEFAULT_STATUS_WAIT_TIMEOUT_SECS, value_name = "SECS")]
        timeout: u64,
        /// Block until room.device_cursor_seq >= N (implies --wait)
        #[arg(long = "wait-seq", value_name = "N")]
        wait_seq: Option<u64>,
        /// Print the status as JSON
        #[arg(long)]
        json: bool,
    },
    /// Block until a device pairs, acknowledges a push, or sends feedback (Circle & Pin, 15 s trace), then print the event and exit 0
    Wait(status_wait::TunnelWaitArgs),
    /// Compress, encrypt and send a hot-reload `.dylib` patch to a paired device through the tunnel
    PushDylib {
        /// Positional path to `.dylib` patch
        #[arg(value_name = "DYLIB_PATH")]
        dylib_pos: Option<PathBuf>,
        /// Path to `.dylib` patch
        #[arg(long = "dylib")]
        dylib: Option<PathBuf>,
        #[command(flatten)]
        room: crate::args::RelayRoom,
        /// Extra pairing secret, if the room was started with --pair-secret
        #[arg(long = "pair-secret")]
        pair_secret: Option<String>,
        /// Host key for the room as 64 hex characters (must match the key saved by `tunnel start`)
        #[arg(long = "host-secret-hex", hide = true)]
        host_secret_hex: Option<String>,
        /// Patch generation number, sealed into the encrypted metadata (default: one more than the last push to this room)
        #[arg(long)]
        generation: Option<u64>,
        /// Approve the paired device with this key fingerprint (as printed on pairing) without a prompt
        #[arg(long = "accept-device", value_name = "FINGERPRINT")]
        accept_device: Option<String>,
        /// Compress & E2EE-seal in memory without requiring a live paired room
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Do not wait for the device's load receipt (the result then only proves relay delivery)
        #[arg(long = "no-wait-ack")]
        no_wait_ack: bool,
        /// Seconds to wait for the device's encrypted load receipt before failing
        #[arg(long = "ack-timeout-secs", default_value_t = 20)]
        ack_timeout_secs: u64,
        /// Print the transfer summary as JSON
        #[arg(long)]
        json: bool,
    },
    /// Approve the device with this key fingerprint for a room, so later pushes do not prompt
    Approve {
        /// Room to approve the device for (default: the active room)
        #[arg(long = "room-id", visible_alias = "room")]
        room_id: Option<String>,
        /// Device key fingerprint, for example `AB12 CD34 EF56 7890`
        #[arg(long, value_name = "FINGERPRINT")]
        device: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// List or revoke trusted paired devices saved on this Mac
    Devices {
        /// Revoke trust for the device with this key fingerprint (`AB12 CD34 EF56 7890`)
        #[arg(long, value_name = "FINGERPRINT")]
        revoke: Option<String>,
        /// Print the trusted device list as JSON
        #[arg(long)]
        json: bool,
    },
}

pub async fn run_tunnel_sub(sub: TunnelSub, out: crate::output::Output) -> Result<()> {
    let paths = TunnelStatePaths::home();
    match sub {
        TunnelSub::Start {
            relay_url,
            cloudflare,
            port,
            pair_secret,
            once,
            ephemeral_host_key,
            json: as_json,
        } => {
            let opts = TunnelStartOptions {
                relay_url,
                cloudflare,
                port,
                pair_secret,
                once,
                ephemeral_host_key,
            };
            let _ = execute_tunnel_start_with_paths(
                &opts,
                &paths,
                TunnelStartMode::Foreground {
                    print: true,
                    json: out.json_with(as_json),
                },
                None,
            )
            .await?;
        }
        TunnelSub::Status {
            room,
            wait,
            timeout,
            wait_seq,
            json: as_json,
        } => {
            let opts = TunnelStatusOptions {
                relay_url: room.relay_url,
                room_id: room.room_id,
                room_token: room.room_token,
                wait: wait || wait_seq.is_some(),
                timeout_secs: timeout,
                wait_seq,
                poll: status_wait::StatusWaitPolling::default(),
            };
            let val = execute_tunnel_status(&opts, &paths).await?;
            if out.json_with(as_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&val)?);
            } else {
                print!("{}", render_tunnel_status_text(&val));
            }
        }
        TunnelSub::Wait(args) => status_wait::run_tunnel_wait_cli(args, &paths, out).await?,
        TunnelSub::PushDylib {
            dylib_pos,
            dylib,
            room,
            pair_secret,
            host_secret_hex,
            generation,
            accept_device,
            dry_run,
            no_wait_ack,
            ack_timeout_secs,
            json: as_json,
        } => {
            let dylib_path = dylib.or(dylib_pos).ok_or_else(|| {
                anyhow!("specify `.dylib` path via `--dylib <path>` or positional `<path>`")
            })?;
            let opts = TunnelPushOptions {
                dylib_path,
                relay_url: room.relay_url,
                room_id: room.room_id,
                room_token: room.room_token,
                pair_secret,
                host_secret_hex,
                generation,
                accept_device,
                dry_run,
                no_wait_ack,
                ack_timeout_secs,
            };
            let val = execute_tunnel_push_dylib(&opts, &paths).await?;
            if out.json_with(as_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&val)?);
            } else {
                print!("{}", render_tunnel_push_text(&val, dry_run));
            }
        }
        TunnelSub::Approve {
            room_id,
            device,
            json: as_json,
        } => {
            let val =
                execute_tunnel_approve(&TunnelApproveOptions { room_id, device }, &paths).await?;
            if out.json_with(as_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&val)?);
            } else {
                println!(
                    "xcloom tunnel approve: device {} approved for room {}",
                    val["device_fingerprint"].as_str().unwrap_or(""),
                    val["room_id"].as_str().unwrap_or("")
                );
            }
        }
        TunnelSub::Devices {
            revoke,
            json: as_json,
        } => {
            let val = execute_tunnel_devices(revoke.as_deref(), &paths)?;
            if out.json_with(as_json) {
                crate::emit_json_line(serde_json::to_string_pretty(&val)?);
            } else {
                print!("{}", render_tunnel_devices_text(&val));
            }
        }
    }
    Ok(())
}

pub(crate) async fn execute_tunnel_start_with_paths(
    opts: &TunnelStartOptions,
    paths: &TunnelStatePaths,
    mode: TunnelStartMode,
    create_token_override: Option<&str>,
) -> Result<Value> {
    let started = start_tunnel_room(opts, paths, create_token_override).await?;
    let room_id = started.room_id;
    let out = started.report;

    if let TunnelStartMode::Foreground { print: true, json } = mode {
        if json {
            crate::emit_json_line(serde_json::to_string_pretty(&out)?);
        } else {
            println!(
                "xcloom tunnel start: room={room_id} relay={}",
                started.device_url
            );
            if relay_url_is_loopback(&started.device_url) {
                println!("  This relay is reachable from this Mac only (simulators, Mac apps). For an iPhone, use --cloudflare or --relay-url https://...");
            }
            pairing::print_pairing_for_terminal(&started.pair);
            println!(
                "  Pairing QR PNG : {}",
                started.handout.pair_qr_png_file.display()
            );
            println!("  Or launch the Debug app with these environment variables:");
            for (k, v) in started.pair.device_env_vars(true) {
                println!("    {k}={v}");
            }
            if started.local_hub.is_some() {
                println!("  Serving until Ctrl-C / SIGTERM / SIGHUP...");
            }
        }
        let _ = std::io::stdout().flush();
    }

    let Some(hub) = started.local_hub else {
        return Ok(out);
    };

    if mode == TunnelStartMode::McpBackground {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let sup_paths = paths.clone();
        let sup_room = room_id.clone();
        let local_port = hub.local_port;
        let sup_task = tokio::spawn(async move {
            let mut cf = hub.cloudflared;
            tokio::select! {
                _ = stop_rx => {}
                _ = tokio::time::sleep(MCP_SERVICE_IDLE_TTL) => {}
                _ = wait_for_cloudflared_exit(&mut cf) => {}
            }
            if let Some(tx) = hub.stop_tx {
                let _ = tx.send(());
            }
            let _ = hub.srv_task.await;
            drop(cf);
            forget_stopped_local_room(&sup_paths, &sup_room);
        });
        register_mcp_active_service(McpActiveService {
            kind: "tunnel",
            id: room_id,
            local_port,
            stop_tx: Some(stop_tx),
            task: sup_task,
        });
        return Ok(out);
    }

    let mut cf = hub.cloudflared;
    let cf_death = tokio::select! {
        _ = wait_for_shutdown_signal() => None,
        report = wait_for_cloudflared_exit(&mut cf) => Some(report),
    };
    if let Some(tx) = hub.stop_tx {
        let _ = tx.send(());
    }
    let _ = hub.srv_task.await;
    drop(cf);
    forget_stopped_local_room(paths, &room_id);
    if let Some(report) = cf_death {
        bail!("XCLOOM-TUNNEL-CLOUDFLARED-EXITED: {report}; the device can no longer reach room {room_id}");
    }
    Ok(out)
}

fn mcp_options<T: serde::de::DeserializeOwned>(args_obj: &Value) -> Result<T> {
    serde_json::from_value(args_obj.clone()).map_err(|e| anyhow!("xcloom_tunnel: {e}"))
}

pub async fn run_mcp_tunnel(args_obj: &Value) -> Result<String> {
    let req: TunnelMcpRequest = mcp_options(args_obj)?;
    let paths = match req
        .state_dir
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        Some(base) => TunnelStatePaths::under(base),
        None => TunnelStatePaths::home(),
    };
    let val = match req.action {
        TunnelAction::Start => {
            let opts: TunnelStartOptions = mcp_options(args_obj)?;
            execute_tunnel_start_with_paths(&opts, &paths, TunnelStartMode::McpBackground, None)
                .await?
        }
        TunnelAction::Stop => {
            let opts: TunnelStopOptions = mcp_options(args_obj)?;
            let (stopped, stopped_rooms) = stop_mcp_active_services(
                "tunnel",
                opt_trim(opts.room_id.as_deref()).as_deref(),
                opts.port.filter(|&p| p > 0),
            )
            .await;
            json!({ "ok": true, "stopped": stopped, "stopped_rooms": stopped_rooms })
        }
        TunnelAction::Status => {
            let opts: TunnelStatusOptions = mcp_options(args_obj)?;
            execute_tunnel_status(&opts, &paths).await?
        }
        TunnelAction::PushDylib => {
            let opts: TunnelPushOptions = mcp_options(args_obj)?;
            push_dylib_with(&opts, &paths, opts.ack_timeout(), &|_, _| None).await?
        }
        TunnelAction::Approve => {
            let opts: TunnelApproveOptions = mcp_options(args_obj)?;
            execute_tunnel_approve(&opts, &paths).await?
        }
        TunnelAction::Wait => {
            let opts: status_wait::TunnelWaitOptions = mcp_options(args_obj)?;
            status_wait::execute_tunnel_wait(&opts, &paths, wait_for_shutdown_signal()).await?
        }
    };
    Ok(serde_json::to_string_pretty(&val)?)
}

fn render_tunnel_status_text(val: &Value) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "xcloom tunnel status: relay={} health={} paired={}",
        val["relay_url"].as_str().unwrap_or(""),
        val["health"]["status"].as_str().unwrap_or("unknown"),
        val["paired"].as_bool().unwrap_or(false)
    );
    if let Some(fp) = val["device_fingerprint"].as_str() {
        let state_label = if val["device_approved"].as_bool() == Some(true) {
            "approved"
        } else if val["device_trusted"].as_bool() == Some(true) {
            "trusted (will auto-approve)"
        } else {
            "not approved yet"
        };
        let _ = writeln!(out, "  device {fp} ({state_label})");
    }
    out
}

fn render_tunnel_push_text(val: &Value, dry_run: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "xcloom tunnel push-dylib (gen={}, dry_run={dry_run}): {} B -> {} B ({}, chunks={})",
        val["generation"],
        val["raw_bytes"].as_u64().unwrap_or(0),
        val["compressed_bytes"].as_u64().unwrap_or(0),
        val["encoding"].as_str().unwrap_or(""),
        val["total_chunks"].as_u64().unwrap_or(0)
    );
    if !dry_run {
        if val["confirmed"].as_bool() == Some(true) {
            let _ = writeln!(
                out,
                "  device loaded {} (rebound swift={}, objc={})",
                val["loaded_device_path"].as_str().unwrap_or("?"),
                val["rebound_swift"].as_u64().unwrap_or(0),
                val["rebound_objc"].as_u64().unwrap_or(0)
            );
        } else {
            let _ = writeln!(
                out,
                "  delivered to the relay; device receipt not awaited (--no-wait-ack)"
            );
        }
    }
    out
}

fn render_tunnel_devices_text(val: &Value) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if let Some(revoked_fp) = val["revoked"].as_str() {
        let removed = val["removed_count"].as_u64().unwrap_or(0);
        if removed > 0 {
            let _ = writeln!(
                out,
                "xcloom tunnel devices: revoked trusted device {revoked_fp}"
            );
        } else {
            let _ = writeln!(
                out,
                "xcloom tunnel devices: {revoked_fp} was not in trusted devices"
            );
        }
    } else {
        let devices = val["devices"].as_array().cloned().unwrap_or_default();
        if let Some(hfp) = val["host_fingerprint"].as_str() {
            let _ = writeln!(out, "xcloom tunnel devices (host key {hfp}):");
        } else {
            let _ = writeln!(out, "xcloom tunnel devices:");
        }
        if devices.is_empty() {
            let _ = writeln!(out, "  (no trusted paired devices saved)");
        } else {
            for d in devices {
                let _ = writeln!(
                    out,
                    "  {}  approved_at={}",
                    d["fingerprint"].as_str().unwrap_or("?"),
                    d["approved_at"].as_str().unwrap_or("?")
                );
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "tunnel_cli_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tunnel_cli_wait_tests.rs"]
mod wait_tests;
