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
mod tests {
    use crate::{Cli, Commands};
    use clap::Parser;

    #[test]
    fn cli_parses_e2e_run_and_import_maestro_flags() {
        let parsed = Cli::try_parse_from([
            "xcloom",
            "e2e",
            "run",
            "./flows/login.yaml",
            "--udid",
            "11111111-2222-3333-4444-555555555555",
            "--inspect",
            "--fail-fast",
            "--timeout-ms",
            "5000",
            "--artifacts-dir",
            "./e2e-artifacts",
            "--json",
        ])
        .expect("parse xcloom e2e run");
        let Commands::E2e(cmd) = parsed.cmd else {
            panic!("expected Commands::E2e");
        };
        match cmd.sub {
            super::E2eSub::Run {
                flow,
                udid,
                inspect,
                fail_fast,
                timeout_ms,
                artifacts_dir,
                json,
                ..
            } => {
                assert_eq!(flow.to_string_lossy(), "./flows/login.yaml");
                assert_eq!(
                    udid.as_deref(),
                    Some("11111111-2222-3333-4444-555555555555")
                );
                assert!(inspect);
                assert!(fail_fast);
                assert_eq!(timeout_ms, 5000);
                assert_eq!(
                    artifacts_dir.as_deref().map(|p| p.to_string_lossy()),
                    Some("./e2e-artifacts".into())
                );
                assert!(json);
            }
            _ => panic!("expected E2eSub::Run"),
        }

        let run_keep = Cli::try_parse_from([
            "xcloom",
            "run",
            "--keep-sim",
            "--owner-pid",
            "42424",
            "--json",
        ])
        .expect("parse xcloom run --keep-sim --owner-pid");
        let Commands::Run(run_args) = run_keep.cmd else {
            panic!("expected Commands::Run");
        };
        assert!(run_args.keep_sim);
        assert_eq!(run_args.owner_pid, Some(42424));

        // Standalone `--owner-pid` without `--keep-sim` must be rejected by clap.
        assert!(Cli::try_parse_from(["xcloom", "run", "--owner-pid", "42424"]).is_err());

        let imp = Cli::try_parse_from([
            "xcloom",
            "e2e",
            "import-maestro",
            "./.maestro",
            "--out",
            "./e2e-flows",
            "--json",
        ])
        .expect("parse xcloom e2e import-maestro");
        let Commands::E2e(cmd2) = imp.cmd else {
            panic!("expected Commands::E2e");
        };
        match cmd2.sub {
            super::E2eSub::ImportMaestro {
                maestro_path,
                out,
                json,
            } => {
                assert_eq!(maestro_path.to_string_lossy(), "./.maestro");
                assert_eq!(out.to_string_lossy(), "./e2e-flows");
                assert!(json);
            }
            _ => panic!("expected E2eSub::ImportMaestro"),
        }
    }

    #[test]
    fn cli_parses_sim_daemon_live_snapshot_after_snapshot_and_inspect() {
        let daemon = Cli::try_parse_from([
            "xcloom",
            "sim",
            "daemon",
            "start",
            "--idle-timeout",
            "90",
            "--json",
        ])
        .expect("parse xcloom sim daemon start");
        let Commands::Sim(sim_cmd) = daemon.cmd else {
            panic!("expected Commands::Sim");
        };
        let crate::args::SimSub::Daemon(d) = sim_cmd.sub else {
            panic!("expected SimSub::Daemon");
        };
        assert!(matches!(
            d.sub,
            crate::args::SimDaemonSub::Start {
                idle_timeout: 90,
                json: true,
                ..
            }
        ));

        let snap = Cli::try_parse_from([
            "xcloom",
            "sim",
            "snapshot",
            "--udid",
            "11111111-2222-3333-4444-555555555555",
            "--json",
        ])
        .expect("parse live xcloom sim snapshot");
        let Commands::Sim(snap_cmd) = snap.cmd else {
            panic!("expected Commands::Sim");
        };
        let crate::args::SimSub::Snapshot(s) = snap_cmd.sub else {
            panic!("expected SimSub::Snapshot");
        };
        assert!(s.sub.is_none() && s.json);

        let tap = Cli::try_parse_from([
            "xcloom",
            "sim",
            "tap",
            "@e2",
            "--after-snapshot",
            "--settle",
            "stable",
            "--json",
        ])
        .expect("parse xcloom sim tap --after-snapshot");
        let Commands::Sim(tap_cmd) = tap.cmd else {
            panic!("expected Commands::Sim");
        };
        let crate::args::SimSub::Tap(t) = tap_cmd.sub else {
            panic!("expected SimSub::Tap");
        };
        assert!(t.after_snapshot);
        assert_eq!(t.settle.as_deref(), Some("stable"));
        assert!(t.json);

        let launch = Cli::try_parse_from([
            "xcloom",
            "sim",
            "launch",
            "com.example.App",
            "--inspect",
            "--inspect-port",
            "18990",
        ])
        .expect("parse xcloom sim launch --inspect");
        let Commands::Sim(launch_cmd) = launch.cmd else {
            panic!("expected Commands::Sim");
        };
        let crate::args::SimSub::Launch(l) = launch_cmd.sub else {
            panic!("expected SimSub::Launch");
        };
        assert!(l.inspect);
        assert_eq!(l.inspect_port, Some(18990));
    }
}
