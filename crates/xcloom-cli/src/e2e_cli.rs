//! Declarative E2E flow runner and Maestro migrator CLI (`xcloom e2e`).

use crate::output::{CliError, Output};
use anyhow::Result;
use clap::Subcommand;
use std::path::PathBuf;
use xcloom_sim::{
    import_maestro_path, render_e2e_report_human, render_maestro_migration_human, run_e2e_path,
    E2eRunOptions,
};

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum E2eSub {
    /// Run a declarative YAML E2E flow file or a directory of flows over the resident simulator daemon
    Run {
        /// Flow YAML file or directory of `.yaml`/`.yml` flow files
        flow: PathBuf,
        /// Simulator UDID or name override (default: flow `udid:` or booted simulator)
        #[arg(long)]
        udid: Option<String>,
        /// Launch apps with the opt-in open-source debug view inspector dylib
        #[arg(long)]
        inspect: bool,
        /// Stop executing remaining flows on the first failure
        #[arg(long = "fail-fast")]
        fail_fast: bool,
        /// Default per-step await timeout in milliseconds
        #[arg(long = "timeout-ms", default_value_t = 8000)]
        timeout_ms: u64,
        /// Optional base directory for relative `screenshot` / `diff_ui` outputs (default: flow file directory)
        #[arg(long = "artifacts-dir", alias = "out-dir")]
        artifacts_dir: Option<PathBuf>,
        /// Optional simulator daemon socket path override
        #[arg(long = "daemon-socket")]
        daemon_socket: Option<PathBuf>,
        /// Print structured JSON report
        #[arg(long)]
        json: bool,
    },
    /// Convert Maestro YAML flows into XCLoom E2E YAML with an honest manual-review report
    ImportMaestro {
        /// Maestro flow file or directory of Maestro YAML flows
        maestro_path: PathBuf,
        /// Output directory where converted XCLoom E2E YAML flows will be written
        #[arg(long = "out")]
        out: PathBuf,
        /// Print migration report as JSON
        #[arg(long)]
        json: bool,
    },
}

pub(crate) async fn run_e2e_sub(sub: E2eSub, out: Output) -> Result<()> {
    let global_json = out.is_json();
    match sub {
        E2eSub::Run {
            flow,
            udid,
            inspect,
            fail_fast,
            timeout_ms,
            artifacts_dir,
            daemon_socket,
            json: sub_json,
        } => {
            let as_json = global_json || sub_json;
            let opts = E2eRunOptions {
                udid,
                inspect,
                fail_fast,
                daemon_socket,
                default_timeout_ms: timeout_ms,
                artifacts_dir,
            };
            let report = tokio::task::spawn_blocking(move || run_e2e_path(&flow, &opts))
                .await
                .map_err(|e| anyhow::anyhow!("e2e run worker panicked: {e}"))??;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", render_e2e_report_human(&report));
            }
            if !report.ok {
                return Err(CliError::err("e2e_failed", report.summary));
            }
        }
        E2eSub::ImportMaestro {
            maestro_path,
            out: out_dir,
            json: sub_json,
        } => {
            let as_json = global_json || sub_json;
            let report = import_maestro_path(&maestro_path, &out_dir)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", render_maestro_migration_human(&report));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "e2e_cli_tests.rs"]
mod tests;
