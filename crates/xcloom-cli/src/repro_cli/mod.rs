//! `xcloom repro`: sealed repro capsules (key management, capture packing and unpacking,
//! SQLite slicing, shim builds) and deterministic simulator replay (`replay-sim`), for the CLI
//! and the MCP `xcloom_repro` tool.

use anyhow::Result;
use clap::Subcommand;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;

mod capsule_input;
mod commands;
mod confined_fs;
mod container_snapshot;
mod keys;
mod mcp;
mod replay_runtime;
mod replay_sim;
mod replay_support;
#[cfg(test)]
mod tests;

pub(crate) use confined_fs::{
    ensure_confined_non_symlink_subdir, stage_file_into_confined_dir_nofollow,
};
pub(crate) use container_snapshot::ContainerSnapshotBackup;
#[cfg(test)]
pub(crate) use container_snapshot::RecoverySimContext;
pub(crate) use keys::{read_key_file_32, resolve_key_32, write_key_file_0600};
#[cfg(test)]
pub use mcp::run_mcp_repro;
pub use mcp::run_mcp_repro_async;
pub(crate) use replay_sim::execute_replay_sim;
#[cfg(any(target_os = "macos", test))]
pub(crate) use replay_support::parse_simctl_launch_pid;
pub(crate) use replay_support::{validate_explicit_sim_udid, ReplaySimOptions};

// Cross-submodule helpers shared with sibling modules (and tests) via `use super::*;`.
use capsule_input::load_capsule_payload_from_dir;
#[cfg(test)]
use commands::validate_build_shim_platform;
use commands::{
    execute_build_shim, execute_build_shims, execute_pack, execute_slice_sqlite, execute_unpack,
};
use confined_fs::shell_single_quote;
#[cfg(target_os = "macos")]
use confined_fs::{create_empty_file_nofollow_excl, remove_regular_file_nofollow_best_effort};
#[cfg(target_os = "macos")]
use container_snapshot::{ContainerRollbackGuard, LiveReplaySimOps, ReplaySimRuntimeOps};
use keys::execute_keygen;
#[cfg(all(test, target_os = "macos"))]
use mcp::format_replay_sim_mcp_result;
use replay_runtime::SignalCancelGuard;
#[cfg(target_os = "macos")]
use replay_runtime::{
    is_replay_cancelled, remove_stale_sqlite_sidecars_confined, replay_ui_breadcrumbs_live,
    run_simctl_launch_bounded, terminate_sim_app_best_effort, wait_for_repro_evidence_log,
    BackgroundReplayServer,
};
#[cfg(all(test, target_os = "macos"))]
use replay_sim::execute_replay_sim_with_ops;
#[cfg(target_os = "macos")]
use replay_sim::wait_for_app_exit_or_window;
#[cfg(target_os = "macos")]
use replay_support::verify_ios_simulator_shim_dylib;
use replay_support::{prepare_hydration_seed_dir, validate_bundle_id, validate_timeout_secs};

pub(crate) const REPRO_KEY_ENV: &str = "XCLOOM_REPRO_KEY_HEX";
pub(crate) const BRANCH_KEY_ENV: &str = "XCLOOM_BRANCH_KEY_HEX";
const DEFAULT_REPLAY_TIMEOUT_SECS: u64 = 30;
const MAX_REPLAY_TIMEOUT_SECS: u64 = 600;
static REPRO_EVIDENCE_SEQ: AtomicU64 = AtomicU64::new(1);
static REPRO_SIGNAL_CANCELLED: AtomicBool = AtomicBool::new(false);

#[derive(Subcommand, Debug, Clone)]
pub enum ReproSub {
    /// Generate a random 256-bit CSPRNG key for XCLR capsule encryption (writes mode 0600 with --out)
    Keygen {
        /// Optional output file path created with mode 0600 on Unix; prints hex to stdout when omitted
        #[arg(long)]
        out: Option<PathBuf>,
        /// Overwrite an existing key file at --out (warning: replacing a key makes previously sealed capsules unreadable)
        #[arg(long)]
        force: bool,
    },
    /// Slice a SQLite database down to only the schema and rows touched by recorded SELECT queries
    SliceSqlite {
        /// Path to the source SQLite database file (opened read-only)
        #[arg(long)]
        source: PathBuf,
        /// Destination path for the minimized, vacuumed SQLite slice
        #[arg(long)]
        out: PathBuf,
        /// Read-only SELECT statement observed during capture (repeatable)
        #[arg(long = "query")]
        queries: Vec<String>,
        /// Optional explicit table rowids in `table:1,2,3` format (repeatable)
        #[arg(long = "table-rowids")]
        table_rowids: Vec<String>,
        /// Optional SQLite VFS trace JSON (`xcloom-sqlite-vfs-trace-v1` emitted by libXCLoomSqliteTrace.dylib) or SqliteReadSet JSON
        #[arg(long = "trace-json")]
        trace_json: Option<PathBuf>,
    },
    /// Scrub credentials and seal a repro capture directory into an encrypted XCLR capsule
    Pack {
        /// Directory containing `capsule.json` or component files (`virtual_clock.json`, plus optional `network_exchanges.json`, `breadcrumbs.json`, `user_defaults.json`, `keychain_shadow.json`/`.tsv`, `sqlite/*.sqlite`; unrecognized files fail closed)
        #[arg(long = "input-dir")]
        input_dir: PathBuf,
        /// Destination path for the encrypted `.xclr` capsule file
        #[arg(long)]
        out: PathBuf,
        /// Path to a mode-0600 file containing the 64-character hex 256-bit organization key (recommended)
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// 64-character hex-encoded 256-bit organization AES-256-GCM key (prefer --key-file or XCLOOM_REPRO_KEY_HEX)
        #[arg(long = "key-hex")]
        key_hex: Option<String>,
    },
    /// Decrypt, verify, and hydrate an XCLR capsule into a deterministic replay sandbox
    Unpack {
        /// Path to the encrypted `.xclr` capsule file
        #[arg(long)]
        capsule: PathBuf,
        /// Output directory where the sandbox will be materialized (must be absent or empty)
        #[arg(long = "out-dir")]
        out_dir: PathBuf,
        /// Path to a mode-0600 file containing the 64-character hex 256-bit organization key (recommended)
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// 64-character hex-encoded 256-bit organization AES-256-GCM key (prefer --key-file or XCLOOM_REPRO_KEY_HEX)
        #[arg(long = "key-hex")]
        key_hex: Option<String>,
        /// Optional base app container directory cloned via APFS clonefile(2) before overlaying slices
        #[arg(long = "base-container")]
        base_container: Option<PathBuf>,
    },
    /// Write and compile the Darwin repro interpose dylib and SQLite trace shim on macOS
    BuildShims {
        /// Output directory for shim C sources and compiled Darwin artifacts
        #[arg(long = "out-dir")]
        out_dir: PathBuf,
    },
    /// Compile libXCLoomReproShim.dylib for `macos` or `ios-simulator` (with Mach-O platform verification)
    BuildShim {
        /// Target platform (`macos` or `ios-simulator`; fails closed on `ios-device` or unknown platforms)
        #[arg(long, default_value = "macos")]
        platform: String,
        /// Optional destination `.dylib` path (e.g. `./libXCLoomReproShim.dylib`)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional destination directory (writes `libXCLoomReproShim.dylib` and `xcloom_repro_shim.c`)
        #[arg(long = "out-dir")]
        out_dir: Option<PathBuf>,
        /// Optional destination `.dylib` path to also compile `libXCLoomSqliteTrace.dylib` for the same platform
        #[arg(long = "sqlite-trace-out")]
        sqlite_trace_out: Option<PathBuf>,
    },
    /// Decrypt an XCLR capsule, hydrate a booted iOS Simulator app container, serve recorded HTTP mocks, and launch with libXCLoomReproShim.dylib
    ReplaySim {
        /// Path to the encrypted `.xclr` capsule file
        #[arg(long)]
        capsule: PathBuf,
        /// Path to a mode-0600 file containing the 64-character hex 256-bit organization key (raw keys are never accepted on argv)
        #[arg(long = "key-file")]
        key_file: PathBuf,
        /// Explicit booted iOS Simulator device UDID (`booted` alias is rejected for shared-machine safety)
        #[arg(long)]
        udid: String,
        /// Installed application bundle identifier on the target simulator
        #[arg(long = "bundle-id")]
        bundle_id: String,
        /// Optional prebuilt `iphonesimulator` `libXCLoomReproShim.dylib` (auto-compiled if omitted; must be Mach-O platform 7)
        #[arg(long = "shim-dylib")]
        shim_dylib: Option<PathBuf>,
        /// Bounded timeout in seconds for launch and runtime evidence collection (1..=600)
        #[arg(long = "timeout-secs", default_value_t = DEFAULT_REPLAY_TIMEOUT_SECS)]
        timeout_secs: u64,
        /// Hydrate capsule UserDefaults plist, SQLite slices, and repro manifests into the app Data container via confined APFS clonefile
        #[arg(
            long = "hydrate-container",
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        hydrate_container: bool,
        /// Start a local 127.0.0.1 HTTP replay server serving the capsule's recorded scrubbed responses (`SIMCTL_CHILD_XCLOOM_REPRO_MOCK_URL`)
        #[arg(
            long = "serve-http-mocks",
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        serve_http_mocks: bool,
        /// Additional API hostnames (comma-separated or repeatable, e.g. `api.example.com,*.example.com`) rewritten onto the local HTTP replay server via `XCLOOM_API_REWRITE_HOSTS` (automatically merged with hosts recorded in the capsule)
        #[arg(long = "api-rewrite-hosts", value_delimiter = ',')]
        api_rewrite_hosts: Vec<String>,
        /// Replay recorded capsule `ui_breadcrumbs` against the booted simulator after app launch
        #[arg(
            long = "replay-breadcrumbs",
            default_value_t = false,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        replay_breadcrumbs: bool,
        /// Terminate any existing instance of the target bundle before launching (always enforced automatically when --hydrate-container is true)
        #[arg(
            long = "terminate-existing",
            default_value_t = false,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        terminate_existing: bool,
        /// Optional host path where a copy of the raw runtime JSONL evidence log is preserved
        #[arg(long = "evidence-log")]
        evidence_log: Option<PathBuf>,
        /// Restore the pre-hydration simulator container snapshot when replay finishes (always restores automatically on any failure)
        #[arg(
            long = "restore",
            default_value_t = false,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        restore: bool,
    },
}

pub fn run_repro_sub(sub: ReproSub, as_json: bool) -> Result<()> {
    match sub {
        ReproSub::Keygen { out, force } => {
            let report = execute_keygen(out.as_deref(), force)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if let Some(ref out_path) = out {
                println!(
                    "xcloom repro keygen: wrote 256-bit key (mode 0600) -> {}",
                    out_path.display()
                );
            } else if let Some(hex_val) = report["key_hex"].as_str() {
                println!("{hex_val}");
            }
            Ok(())
        }
        ReproSub::SliceSqlite {
            source,
            out,
            queries,
            table_rowids,
            trace_json,
        } => {
            let report = execute_slice_sqlite(
                &source,
                &out,
                &queries,
                &table_rowids,
                trace_json.as_deref(),
            )?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom repro slice-sqlite: {} -> {} (rows={}, bytes={} -> {}, integrity={})",
                    source.display(),
                    out.display(),
                    report["slice_report"]["total_rows_copied"],
                    report["slice_report"]["source_bytes"],
                    report["slice_report"]["output_bytes"],
                    report["slice_report"]["integrity_check"]
                        .as_str()
                        .unwrap_or(""),
                );
            }
            Ok(())
        }
        ReproSub::Pack {
            input_dir,
            out,
            key_file,
            key_hex,
        } => {
            let key = resolve_key_32(key_file.as_deref(), key_hex.as_deref(), REPRO_KEY_ENV)?;
            let report = execute_pack(&input_dir, &out, &key)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom repro pack: sealed {} ({} bytes, sqlite_slices={}, exchanges={}, breadcrumbs={})",
                    out.display(),
                    report["capsule_bytes"],
                    report["sqlite_slice_count"],
                    report["network_exchange_count"],
                    report["breadcrumb_count"],
                );
            }
            Ok(())
        }
        ReproSub::Unpack {
            capsule,
            out_dir,
            key_file,
            key_hex,
            base_container,
        } => {
            let key = resolve_key_32(key_file.as_deref(), key_hex.as_deref(), REPRO_KEY_ENV)?;
            let report = execute_unpack(&capsule, &out_dir, &key, base_container.as_deref())?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom repro unpack: hydrated {} (apfs_clonefile={}, sqlite_slices={})",
                    out_dir.display(),
                    report["used_apfs_clonefile"],
                    report["sqlite_slice_count"],
                );
            }
            Ok(())
        }
        ReproSub::BuildShims { out_dir } => {
            let report = execute_build_shims(&out_dir)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom repro build-shims: built {} and {}",
                    report["repro_shim_dylib"].as_str().unwrap_or(""),
                    report["sqlite_trace_object"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        ReproSub::BuildShim {
            platform,
            out,
            out_dir,
            sqlite_trace_out,
        } => {
            let report = execute_build_shim(
                &platform,
                out.as_deref(),
                out_dir.as_deref(),
                sqlite_trace_out.as_deref(),
            )?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom repro build-shim: built {} (platform={}, macho_platform_id={})",
                    report["repro_shim_dylib"].as_str().unwrap_or(""),
                    report["platform"].as_str().unwrap_or(""),
                    report["macho_platform_id"]
                );
            }
            Ok(())
        }
        ReproSub::ReplaySim {
            capsule,
            key_file,
            udid,
            bundle_id,
            shim_dylib,
            timeout_secs,
            hydrate_container,
            serve_http_mocks,
            api_rewrite_hosts,
            replay_breadcrumbs,
            terminate_existing,
            evidence_log,
            restore,
        } => {
            let _sig_guard = SignalCancelGuard::install();
            let cancel = Arc::new(AtomicBool::new(false));
            let opts = ReplaySimOptions {
                capsule,
                key_file,
                udid,
                bundle_id,
                shim_dylib,
                timeout_secs,
                hydrate_container,
                serve_http_mocks,
                api_rewrite_hosts,
                replay_breadcrumbs,
                terminate_existing,
                evidence_log,
                restore,
            };
            let report = execute_replay_sim(&opts, &cancel)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if report["ok"].as_bool() == Some(false) {
                eprintln!(
                    "xcloom repro replay-sim: FAILED {} on {} (pid={}, app_http_hits={}, app_http_misses={}, tmp_artifacts_cleaned={}, container_state={})",
                    report["bundle_id"].as_str().unwrap_or(""),
                    report["udid"].as_str().unwrap_or(""),
                    report["launched_pid"],
                    report["http_mock_server"]["app_hits"],
                    report["http_mock_server"]["app_misses"],
                    report["tmp_artifacts_cleaned"],
                    report["container_state"].as_str().unwrap_or(""),
                );
            } else {
                println!(
                    "xcloom repro replay-sim: launched {} on {} (pid={}, epoch_ms={}, hydrated_files={}, app_http_hits={}, container_state={})",
                    report["bundle_id"].as_str().unwrap_or(""),
                    report["udid"].as_str().unwrap_or(""),
                    report["launched_pid"],
                    report["virtual_epoch_ms"],
                    report["hydrated_file_count"],
                    report["http_mock_server"]["app_hits"],
                    report["container_state"].as_str().unwrap_or(""),
                );
                if report["app_exited"].as_bool() == Some(false)
                    && report["container_restored"].as_bool() != Some(true)
                {
                    if report["hydrated"].as_bool() == Some(true) {
                        println!(
                            "note: --timeout-secs elapsed while app (pid={}) is still running with hydrated capsule state; local HTTP replay server has stopped (tmp_artifacts_cleaned={}).",
                            report["launched_pid"], report["tmp_artifacts_cleaned"]
                        );
                    } else {
                        println!(
                            "note: --timeout-secs elapsed while app (pid={}) is still running (container hydration was disabled); local HTTP replay server has stopped (tmp_artifacts_cleaned={}).",
                            report["launched_pid"], report["tmp_artifacts_cleaned"]
                        );
                    }
                }
            }
            if report["ok"].as_bool() == Some(false) {
                let reasons = report["failure_reasons"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "repro replay-sim did not complete cleanly".to_string());
                return Err(crate::output::CliError::err(
                    "repro_replay_failed",
                    format!("repro replay-sim failed: {reasons}"),
                ));
            }
            Ok(())
        }
    }
}
