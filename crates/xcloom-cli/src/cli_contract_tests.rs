//! Reflection-based contract tests over the full clap command tree and `--json` error envelopes.
//!
//! Expanded before modularizing `xcloom-cli` so zero subcommands, flag names, aliases, defaults,
//! help text, or `--json` `CliError` envelopes can drift across the refactor.

use crate::{
    cli_subcommands_list, error_code, format_json_error_with_asc_writes, render_cli_error_json,
    render_error_message, Cli, CliError, EXIT_FAILURE, EXIT_USAGE,
};
use clap::CommandFactory;
use serde_json::json;
use std::collections::BTreeSet;

fn walk<'a>(cmd: &'a clap::Command, path: String, out: &mut Vec<(String, &'a clap::Command)>) {
    out.push((path.clone(), cmd));
    for sc in cmd.get_subcommands() {
        if sc.get_name() == "help" {
            continue;
        }
        walk(sc, format!("{path} {}", sc.get_name()), out);
    }
}

fn built_cli() -> clap::Command {
    let mut cmd = Cli::command();
    cmd.build();
    cmd
}

fn find_cmd<'a>(root: &'a clap::Command, path: &[&str]) -> &'a clap::Command {
    let mut cur = root;
    for seg in path {
        cur = cur
            .get_subcommands()
            .find(|s| s.get_name() == *seg)
            .unwrap_or_else(|| panic!("missing subcommand '{}' in path {:?}", seg, path));
    }
    cur
}

fn long_flags(cmd: &clap::Command) -> BTreeSet<String> {
    cmd.get_arguments()
        .filter_map(|a| a.get_long().map(String::from))
        .collect()
}

fn long_and_alias_flags(cmd: &clap::Command) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for a in cmd.get_arguments() {
        if let Some(l) = a.get_long() {
            out.insert(l.to_string());
        }
        if let Some(aliases) = a.get_all_aliases() {
            for al in aliases {
                out.insert(al.to_string());
            }
        }
    }
    out
}

#[test]
fn all_51_public_top_level_subcommands_are_present_with_exact_names() {
    #[allow(unused_mut)]
    let mut expected: Vec<&str> = vec![
        "build",
        "xcodebuild",
        "hot",
        "archive",
        "testflight",
        "run",
        "dev",
        "test",
        "clean",
        "preflight",
        "lsp",
        "bsp",
        "completions",
        "canvas",
        "record",
        "ci",
        "mcp",
        "ota",
        "preview",
        "bisect",
        "tunnel",
        "skill",
        "telemetry",
        "verify",
        "toolchain",
        "pack-ipa",
        "sign",
        "bundle-spm",
        "xray",
        "car",
        "order-profile",
        "symbolicate",
        "sim",
        "macos-ui",
        "device",
        "stamp-archive",
        "provision",
        "upload-asc",
        "cas-serve",
        "cas-gc",
        "cas",
        "doctor",
        "init",
        "merge",
        "feel",
        "repro",
        "branch",
        "sandbox",
        "frameworks",
        "cache-why",
        "matrix",
        "bench",
        "disk",
        "explain",
        "diff-ui",
        "crash",
        "logs",
        "trace",
        "e2e",
        "ux",
        "login",
        "logout",
        "whoami",
        "context",
        "status",
        "builds",
        "cache",
        "usage",
        "tokens",
    ];
    #[cfg(feature = "cloud-server")]
    expected.extend(["slots", "server"]);
    #[cfg(feature = "cluster-worker")]
    expected.push("worker");
    #[cfg(feature = "linux-cross")]
    expected.extend(["sdk", "linux-build"]);

    #[cfg(all(
        feature = "cloud-server",
        feature = "cluster-worker",
        feature = "linux-cross"
    ))]
    assert_eq!(expected.len(), 74);
    #[cfg(not(any(
        feature = "cloud-server",
        feature = "cluster-worker",
        feature = "linux-cross"
    )))]
    assert_eq!(expected.len(), 69);

    let actual = cli_subcommands_list();
    assert_eq!(
        actual.len(),
        expected.len(),
        "top-level public subcommand count drifted: {actual:?}"
    );
    let expected_set: BTreeSet<&str> = expected.iter().copied().collect();
    let actual_set: BTreeSet<&str> = actual.iter().map(String::as_str).collect();
    assert_eq!(
        actual_set, expected_set,
        "top-level public subcommand names drifted"
    );

    // Hidden internal subcommands and visible aliases remain intact.
    let cmd = built_cli();
    for hidden in ["__sim-lease-helper", "__process-watchdog"] {
        let sc = cmd
            .get_subcommands()
            .find(|s| s.get_name() == hidden)
            .unwrap_or_else(|| panic!("missing hidden subcommand '{hidden}'"));
        assert!(sc.is_hide_set(), "expected '{hidden}' to stay hidden");
    }
    let cas_cmd = find_cmd(&cmd, &["cas"]);
    assert!(
        !cas_cmd.is_hide_set(),
        "`cas` subcommand must be publicly visible"
    );
    let branch_cmd = find_cmd(&cmd, &["branch"]);
    assert!(
        branch_cmd.get_all_aliases().any(|a| a == "branches"),
        "`branch` must keep `branches` alias"
    );
}

#[test]
fn representative_subcommand_help_flags_and_aliases_do_not_drift() {
    let cmd = built_cli();

    // Build / Archive / TestFlight / Hot
    for (path, required_flags) in [
        (
            &["build"][..],
            &[
                "repo",
                "scheme",
                "platform",
                "local",
                "engine",
                "remote-cas",
                "remote-cas-read-only",
                "remote-cas-token",
                "dry-run",
                "json",
            ][..],
        ),
        (
            &["archive"][..],
            &[
                "repo", "scheme", "platform", "local", "team-id", "p12", "profile", "json",
            ][..],
        ),
        (
            &["testflight"][..],
            &[
                "repo",
                "scheme",
                "team-id",
                "p12",
                "p12-password-env",
                "profile",
                "groups",
                "wait",
                "dry-run",
                "json",
            ][..],
        ),
        (
            &["sign"][..],
            &[
                "p12",
                "p12-password-env",
                "cert",
                "key",
                "chain",
                "team-id",
                "adhoc",
                "verify-only",
                "json",
            ][..],
        ),
        (
            &["pack-ipa"][..],
            &[
                "team-id",
                "method",
                "p12",
                "p12-password-env",
                "cert",
                "key",
                "chain",
                "profile",
                "rust-sign",
                "no-fallback",
                "json",
            ][..],
        ),
        (
            &["ota"][..],
            &[
                "side-by-side",
                "bundle-id-suffix",
                "badge",
                "no-badge",
                "tunnel",
                "relay-url",
                "relay-token",
                "port",
                "p12",
                "p12-password-env",
                "cert",
                "key",
                "chain",
                "profile",
                "extension-profile",
                "entitlements",
                "adhoc-inspect",
                "team-id",
                "once",
                "dry-run",
                "json",
            ][..],
        ),
        (
            &["dev"][..],
            &[
                "repo",
                "scheme",
                "device",
                "watch",
                "canvas",
                "port",
                "hot-port",
                "runner-host",
                "runner-port",
                "relay-url",
                "room-id",
                "room-token",
                "pair-secret",
                "no-wait-ack",
                "ack-timeout-secs",
                "cloudflare",
                "team-id",
                "p12",
                "p12-password-env",
                "cert",
                "key",
                "max-events",
                "skip-initial-build",
                "json",
            ][..],
        ),
        (
            &["tunnel", "start"][..],
            &[
                "relay-url",
                "cloudflare",
                "port",
                "pair-secret",
                "once",
                "json",
            ][..],
        ),
        (
            &["tunnel", "status"][..],
            &["relay-url", "room-id", "room-token", "json"][..],
        ),
        (
            &["tunnel", "push-dylib"][..],
            &[
                "dylib",
                "relay-url",
                "room-id",
                "room-token",
                "pair-secret",
                "generation",
                "dry-run",
                "no-wait-ack",
                "ack-timeout-secs",
                "json",
            ][..],
        ),
        (&["skill", "check"][..], &["repo", "json"][..]),
        (
            &["preview"][..],
            &[
                "repo",
                "target",
                "scheme",
                "team-id",
                "device-udid",
                "p12",
                "cert",
                "key",
                "profile",
                "extension-profile",
                "bundle-id-suffix",
                "entitlements",
                "tunnel",
                "relay-url",
                "runtime-dylib",
                "prepare-only",
                "once",
                "live",
                "debounce-ms",
                "max-failures",
                "json",
            ][..],
        ),
        (
            &["bisect"][..],
            &[
                "repo",
                "good",
                "bad",
                "scheme",
                "platform",
                "engine",
                "max-app-bytes",
                "max-ipa-bytes",
                "cmd",
                "json",
            ][..],
        ),
        (&["sim", "status"][..], &["json"][..]),
        (&["sim", "profiles"][..], &["category", "json"][..]),
        (
            &["sim", "explain"][..],
            &[
                "for",
                "profile",
                "keep-category",
                "disable-category",
                "keep",
                "json",
            ][..],
        ),
        (
            &["sim", "boot"][..],
            &[
                "stock",
                "for",
                "profile",
                "keep-category",
                "disable-category",
                "keep",
                "json",
            ][..],
        ),
        (
            &["canvas", "matrix-act"][..],
            &[
                "repo",
                "node",
                "op",
                "target",
                "probe-port",
                "server-url",
                "out-png",
                "json",
            ][..],
        ),
        (
            &["canvas", "broadcast"][..],
            &[
                "repo",
                "node",
                "kind",
                "x",
                "y",
                "target-accessibility-id",
                "server-url",
                "out-png",
                "json",
            ][..],
        ),
        (
            &["verify", "diff-ipa"][..],
            &["ignore-plist-key", "no-codesign", "verify-codesign", "json"][..],
        ),
        (&["verify", "bundle-invariants"][..], &["json"][..]),
        (&["device", "install"][..], &["device", "json"][..]),
        (&["device", "act"][..], &["host", "port", "json"][..]),
        (&["sim", "launch"][..], &["udid", "json"][..]),
        (
            &["sim", "lease"][..],
            &[
                "device-type",
                "ttl-secs",
                "adopt",
                "stock",
                "for",
                "profile",
                "keep-category",
                "disable-category",
                "keep",
                "list",
                "release",
                "no-shutdown",
                "json",
            ][..],
        ),
        #[cfg(feature = "cloud-server")]
        (&["server"][..], &["host", "port", "static-dir", "json"][..]),
        #[cfg(feature = "cluster-worker")]
        (
            &["worker"][..],
            &["url", "worker-token", "worker-token-file", "role", "json"][..],
        ),
        (
            &["cas-serve"][..],
            &["socket-path", "l1-dir", "s3-endpoint", "s3-bucket", "json"][..],
        ),
        (&["doctor"][..], &["repo", "json"][..]),
        (
            &["init"][..],
            &[
                "repo",
                "scheme",
                "no-generate",
                "lsp",
                "github-actions",
                "skip-merge-drivers",
                "skip-claude-hook",
                "repo-skills",
                "force",
                "json",
            ][..],
        ),
        (
            &["matrix"][..],
            &[
                "repo",
                "scheme",
                "app",
                "bundle-id",
                "tap",
                "states",
                "out",
                "udid",
                "seed",
                "parallel",
                "json",
            ][..],
        ),
        (
            &["run"][..],
            &[
                "repo",
                "scheme",
                "device",
                "smoke",
                "smoke-timeout-secs",
                "screenshot",
                "app",
                "seed",
                "json",
            ][..],
        ),
        (
            &["bench"][..],
            &[
                "repo",
                "scheme",
                "edit-file",
                "rounds",
                "platform",
                "markdown",
                "json",
            ][..],
        ),
        (
            &["disk"][..],
            &["markdown", "probe-simctl", "category", "json"][..],
        ),
        (
            &["disk", "prune"][..],
            &[
                "safe",
                "apply",
                "unsafe-include-archives",
                "category",
                "older-than-days",
                "json",
            ][..],
        ),
        (
            &["explain"][..],
            &[
                "stdin", "build", "server", "token", "repo", "fix", "apply", "json",
            ][..],
        ),
        (
            &["diff-ui"][..],
            &[
                "repo",
                "scheme",
                "out-dir",
                "out-md",
                "base-dir",
                "head-dir",
                "pixel-threshold",
                "max-changed-pct",
                "no-pixel-budget",
                "states",
                "udid",
                "parallel",
                "baseline-config",
                "no-baseline-config",
                "init-baseline",
                "force",
                "comment-pr",
                "gh-repo",
                "dry-run-comment",
                "composite-image-url",
                "run-url",
                "json",
            ][..],
        ),
        (
            &["crash"][..],
            &[
                "app",
                "bundle-id",
                "dsym",
                "search-root",
                "full",
                "limit",
                "json",
            ][..],
        ),
        (
            &["logs"][..],
            &[
                "udid",
                "bundle-id",
                "process",
                "since",
                "level",
                "subsystem",
                "raw",
                "max-lines",
                "no-crash-attach",
                "json",
            ][..],
        ),
        (
            &["trace"][..],
            &["last", "repo", "chrome-trace", "top", "json"][..],
        ),
        (
            &["test"][..],
            &[
                "repo",
                "scheme",
                "filter",
                "affected",
                "only-failed",
                "retry-flakes",
                "dry-run",
                "json",
            ][..],
        ),
        (
            &["sim", "snapshot", "save"][..],
            &["bundle-id", "udid", "keychain", "note", "overwrite", "json"][..],
        ),
        (
            &["sim", "snapshot", "restore"][..],
            &["bundle-id", "udid", "keychain", "json"][..],
        ),
        (&["sim", "snapshot", "list"][..], &["bundle-id", "json"][..]),
        (&["sim", "snapshot", "delete"][..], &["json"][..]),
        (
            &["order-profile"][..],
            &[
                "verify",
                "app",
                "ordered-app",
                "linkmap",
                "order-file",
                "rounds",
                "udid",
                "out-md",
                "json",
            ][..],
        ),
        (
            &["ux", "report"][..],
            &["out", "inline-images", "repro-pack", "json"][..],
        ),
        (&["ux", "verify-pack"][..], &["json"][..]),
        (
            &["status"][..],
            &[
                "watch", "context", "cancel", "reason", "retry", "slot", "url", "token", "ssh",
                "json",
            ][..],
        ),
        (
            &["login"][..],
            &[
                "url",
                "workspace",
                "status",
                "console-url",
                "no-open",
                "timeout-secs",
                "ssh",
                "slot",
                "token",
                "admin-token",
                "json",
            ][..],
        ),
        (&["whoami"][..], &["url", "token", "json"][..]),
        (
            &["context", "add"][..],
            &["url", "token", "ssh", "slot", "label", "use", "json"][..],
        ),
        (&["context", "use"][..], &["unset", "json"][..]),
        (&["context", "list"][..], &["json"][..]),
        (&["context", "current"][..], &["json"][..]),
        (&["context", "rm"][..], &["json"][..]),
    ] {
        let sub = find_cmd(&cmd, path);
        let flags = long_flags(sub);
        for req in required_flags {
            assert!(
                flags.contains(*req),
                "subcommand `xcloom {}` missing flag `--{req}` (has: {flags:?})",
                path.join(" ")
            );
        }
        // Also verify `--help` renders cleanly and mentions every expected flag.
        let mut sub_clone = sub.clone();
        let help = sub_clone.render_long_help().to_string();
        for req in required_flags {
            assert!(
                help.contains(&format!("--{req}")),
                "rendered --help for `xcloom {}` missing `--{req}`",
                path.join(" ")
            );
        }
    }

    // Verify visible flag aliases on tunnel status / push-dylib do not drift when flattened.
    for path in [&["tunnel", "status"][..], &["tunnel", "push-dylib"][..]] {
        let sub = find_cmd(&cmd, path);
        let all = long_and_alias_flags(sub);
        for alias in ["room-id", "room", "room-token", "token"] {
            assert!(
                all.contains(alias),
                "subcommand `xcloom {}` lost flag/alias `--{alias}`",
                path.join(" ")
            );
        }
    }
}

#[test]
fn json_cli_error_envelope_shapes_stay_stable() {
    // 1. Standard runtime error without CliError code -> "runtime_error"
    let plain = anyhow::anyhow!("xcloom: failed to reach build host");
    assert_eq!(error_code(&plain), "runtime_error");
    assert_eq!(render_error_message(&plain), "failed to reach build host");
    assert_eq!(
        crate::output::stderr_error_line("failed to reach build host"),
        "xcloom: failed to reach build host"
    );
    assert_eq!(
        crate::output::stderr_error_line("xcloom preflight failed with 1 error(s)"),
        "xcloom preflight failed with 1 error(s)"
    );
    let doc = render_cli_error_json(&plain, EXIT_FAILURE);
    assert_eq!(
        doc,
        json!({
            "ok": false,
            "error": {
                "code": "runtime_error",
                "message": "failed to reach build host",
                "exit_code": EXIT_FAILURE,
            }
        })
    );

    // 2. Explicit CliError code preserved across anyhow context layers
    let coded =
        CliError::err("usage_error", "missing --scheme").context("xcloom: parsing build options");
    assert_eq!(error_code(&coded), "usage_error");
    let doc_coded = render_cli_error_json(&coded, EXIT_USAGE);
    assert_eq!(doc_coded["ok"], json!(false));
    assert_eq!(doc_coded["error"]["code"], json!("usage_error"));
    assert_eq!(doc_coded["error"]["exit_code"], json!(EXIT_USAGE));
    assert!(doc_coded["error"]["message"]
        .as_str()
        .unwrap()
        .contains("missing --scheme"));
    assert!(doc_coded.get("asc_write_calls").is_none());

    // 2b. DirectInvalidInputError maps unknown scheme -> scheme_not_detected (exit 1) and
    //     unknown configuration -> usage_error (exit 2).
    let bad_scheme: anyhow::Error = xcloom_direct::DirectInvalidInputError::unknown_scheme(
        "scheme 'Nope' not found in Demo.xcodeproj (available schemes: Demo)",
    )
    .into();
    assert_eq!(error_code(&bad_scheme), "scheme_not_detected");
    assert_eq!(crate::output::error_exit_code(&bad_scheme), EXIT_FAILURE);

    let bad_cfg: anyhow::Error = xcloom_direct::DirectInvalidInputError::unknown_configuration(
        "configuration 'Relase' not found in Demo.xcodeproj (available configurations: Debug, Release)",
    )
    .into();
    assert_eq!(error_code(&bad_cfg), "usage_error");
    assert_eq!(crate::output::error_exit_code(&bad_cfg), EXIT_USAGE);
    let doc_cfg = render_cli_error_json(&bad_cfg, crate::output::error_exit_code(&bad_cfg));
    assert_eq!(doc_cfg["error"]["code"], json!("usage_error"));
    assert_eq!(doc_cfg["error"]["exit_code"], json!(EXIT_USAGE));

    // 2c. A lease someone else holds is `simulator_leased` on every path (renew, release,
    //     `sim shutdown`, MCP), also under context layers.
    let leased = anyhow::Error::from(xcloom_sim::lease::ForeignLeaseError {
        udid: "11111111-2222-3333-4444-555555555555".into(),
        owner: "owner pid 4242".into(),
        action: "stop".into(),
    })
    .context("xcloom sim shutdown");
    assert_eq!(error_code(&leased), "simulator_leased");

    // 3. Envelope with non-empty asc_write_calls includes the field verbatim
    let with_asc = format_json_error_with_asc_writes(
        "asc_error",
        "upload rejected",
        EXIT_FAILURE,
        &["POST /v1/builds".to_string()],
    );
    assert_eq!(
        with_asc,
        json!({
            "ok": false,
            "error": {
                "code": "asc_error",
                "message": "upload rejected",
                "exit_code": EXIT_FAILURE,
            },
            "asc_write_calls": ["POST /v1/builds"],
        })
    );
}

#[test]
fn every_cli_argument_and_subcommand_has_help_text() {
    let cmd = built_cli();
    let mut all = Vec::new();
    walk(&cmd, "xcloom".to_string(), &mut all);
    let mut missing = Vec::new();
    for (path, c) in &all {
        if path != "xcloom" && c.get_about().is_none() {
            missing.push(format!("{path} (subcommand about)"));
        }
        for a in c.get_arguments() {
            let id = a.get_id().as_str();
            if id == "help" || id == "version" {
                continue;
            }
            let help = a.get_help().map(|h| h.to_string()).unwrap_or_default();
            if help.trim().is_empty() {
                missing.push(format!("{path} --{}", a.get_long().unwrap_or(id)));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "{} argument(s)/subcommand(s) lack help text:\n{}",
        missing.len(),
        missing.join("\n")
    );
}

#[test]
fn every_subcommand_accepts_json_flag() {
    let cmd = built_cli();
    let mut all = Vec::new();
    walk(&cmd, "xcloom".to_string(), &mut all);
    let missing: Vec<&String> = all
        .iter()
        .filter(|(_, c)| !c.get_arguments().any(|a| a.get_long() == Some("json")))
        .map(|(p, _)| p)
        .collect();
    assert!(missing.is_empty(), "commands without --json: {missing:?}");
}

#[test]
fn json_flag_is_seen_before_or_after_the_subcommand() {
    for argv in [
        &["xcloom", "--json", "doctor"][..],
        &["xcloom", "doctor", "--json"][..],
        &["xcloom", "--json", "sim", "list"][..],
    ] {
        let cli = <Cli as clap::Parser>::try_parse_from(argv).unwrap();
        assert!(cli.json, "{argv:?}");
    }
}

#[test]
fn no_cli_argument_renders_an_empty_default_value() {
    let cmd = built_cli();
    let mut all = Vec::new();
    walk(&cmd, "xcloom".to_string(), &mut all);
    let mut offenders = Vec::new();
    for (path, c) in &all {
        for a in c.get_arguments() {
            let has_empty_default = a
                .get_default_values()
                .iter()
                .any(|v| v.to_string_lossy().is_empty());
            if has_empty_default && !a.is_hide_default_value_set() {
                offenders.push(format!(
                    "{path} --{}",
                    a.get_long().unwrap_or(a.get_id().as_str())
                ));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "{} argument(s) would render `[default: ]` in --help:\n{}",
        offenders.len(),
        offenders.join("\n")
    );
}

#[test]
fn sim_crashes_accepts_udid_and_sim_screenshot_accepts_settle_ms() {
    let crashes_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sim",
        "crashes",
        "--udid",
        "00000000-0000-4000-8000-0000000000A1",
        "--app",
        "Sample",
        "--json",
    ])
    .expect("`xcloom sim crashes --udid` must parse");
    match crashes_cli.cmd {
        crate::Commands::Sim(sim_cmd) => match sim_cmd.sub {
            crate::SimSub::Crashes {
                udid,
                app,
                since_secs,
                ..
            } => {
                assert_eq!(
                    udid.as_deref(),
                    Some("00000000-0000-4000-8000-0000000000A1")
                );
                assert_eq!(app.as_deref(), Some("Sample"));
                assert_eq!(since_secs, 300);
            }
            _ => panic!("expected SimSub::Crashes"),
        },
        _ => panic!("expected Commands::Sim"),
    }

    let shot_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sim",
        "screenshot",
        "cover.png",
        "--udid",
        "00000000-0000-4000-8000-0000000000A1",
        "--duo-both",
        "--auto-unfold",
        "--settle-ms",
        "2500",
        "--json",
    ])
    .expect("`xcloom sim screenshot --duo-both --auto-unfold --settle-ms` must parse");
    match shot_cli.cmd {
        crate::Commands::Sim(sim_cmd) => match sim_cmd.sub {
            crate::SimSub::Screenshot(s) => {
                assert!(s.duo_both);
                assert!(s.auto_unfold);
                assert_eq!(s.settle_ms, Some(2500));
            }
            _ => panic!("expected SimSub::Screenshot"),
        },
        _ => panic!("expected Commands::Sim"),
    }
}

#[test]
fn sim_value_errors_are_usage_errors() {
    for argv in [
        &["xcloom", "sim", "ui", "--content-size", "huge"][..],
        &["xcloom", "sim", "ui", "--appearance", "sepia"][..],
        &["xcloom", "sim", "screenshot", "s.png", "--auto-unfold"][..],
    ] {
        let err = <Cli as clap::Parser>::try_parse_from(argv)
            .err()
            .unwrap_or_else(|| panic!("{argv:?} should not parse"));
        assert_eq!(err.exit_code(), 2, "{argv:?}: {err}");
    }
    assert!(<Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sim",
        "ui",
        "--content-size",
        "ax-xxxl"
    ])
    .is_ok());

    // `sim lease` smart defaults (`iPhone`, `--wait-secs 60`) + `--runtime` / `--min-os`
    let lease_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sim",
        "lease",
        "--runtime",
        "27.3",
        "--min-os",
        "27.0",
        "--ttl-only",
    ])
    .expect("sim lease defaults and runtime flags must parse");
    match lease_cli.cmd {
        crate::Commands::Sim(sim_cmd) => match sim_cmd.sub {
            crate::SimSub::Lease(l) => {
                assert_eq!(l.device_type, "iPhone");
                assert_eq!(l.wait_secs, 60);
                assert_eq!(l.runtime.as_deref(), Some("27.3"));
                assert_eq!(l.min_os.as_deref(), Some("27.0"));
                assert!(l.ttl_only);
            }
            _ => panic!("expected SimSub::Lease"),
        },
        _ => panic!("expected Commands::Sim"),
    }

    // `sim screenshot` `--output` alias, `--display inner --auto-unfold`, `--locale`, `--wait-for`, `--min-wait-ms`, `--inner-out`
    let inner_shot = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sim",
        "screenshot",
        "--output",
        "/tmp/inner.png",
        "--display",
        "inner",
        "--auto-unfold",
        "--locale",
        "zh_CN",
        "--wait-for",
        "label~:Home",
        "--min-wait-ms",
        "1200",
    ])
    .expect("sim screenshot --output and --display inner --auto-unfold must parse");
    match inner_shot.cmd {
        crate::Commands::Sim(sim_cmd) => match sim_cmd.sub {
            crate::SimSub::Screenshot(s) => {
                assert!(s.out.is_none());
                assert_eq!(
                    s.output_flag,
                    Some(std::path::PathBuf::from("/tmp/inner.png"))
                );
                assert_eq!(
                    s.display,
                    Some(xcloom_sim::display::SimDisplayTarget::Primary1)
                );
                assert!(s.auto_unfold);
                assert_eq!(s.locale.as_deref(), Some("zh_CN"));
                assert_eq!(s.wait_for.as_deref(), Some("label~:Home"));
                assert_eq!(s.min_wait_ms, Some(1200));
            }
            _ => panic!("expected SimSub::Screenshot"),
        },
        _ => panic!("expected Commands::Sim"),
    }

    let duo_custom_inner = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sim",
        "screenshot",
        "cover.png",
        "--duo-both",
        "--inner-out",
        "unfolded.png",
    ])
    .expect("sim screenshot --duo-both --inner-out must parse");
    match duo_custom_inner.cmd {
        crate::Commands::Sim(sim_cmd) => match sim_cmd.sub {
            crate::SimSub::Screenshot(s) => {
                assert_eq!(s.out, Some(std::path::PathBuf::from("cover.png")));
                assert!(s.duo_both);
                assert_eq!(s.inner_out, Some(std::path::PathBuf::from("unfolded.png")));
            }
            _ => panic!("expected SimSub::Screenshot"),
        },
        _ => panic!("expected Commands::Sim"),
    }

    // `xcloom logs --last 2m` hidden alias for `--since`
    let logs_cli = <Cli as clap::Parser>::try_parse_from(["xcloom", "logs", "--last", "2m"])
        .expect("logs --last alias must parse");
    match logs_cli.cmd {
        crate::Commands::Logs(a) => assert_eq!(a.since, "2m"),
        _ => panic!("expected Commands::Logs"),
    }

    // Pass 1 UX primitives: sim list filters, location, privacy, locale, open-url, push, capture, --display
    let list_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sim",
        "list",
        "--shutdown",
        "--runtime",
        "27.3",
        "--device-type",
        "iPhone 18",
        "--json",
    ])
    .expect("sim list filters must parse");
    match list_cli.cmd {
        crate::Commands::Sim(s) => match s.sub {
            crate::SimSub::List(l) => {
                assert!(!l.booted);
                assert!(l.shutdown);
                assert_eq!(l.runtime.as_deref(), Some("27.3"));
                assert_eq!(l.device_type.as_deref(), Some("iPhone 18"));
                assert!(l.json);
            }
            _ => panic!("expected SimSub::List"),
        },
        _ => panic!("expected Commands::Sim"),
    }

    for argv in [
        &[
            "xcloom",
            "sim",
            "location",
            "set",
            "37.7749,-122.4194",
            "--json",
        ][..],
        &[
            "xcloom",
            "sim",
            "location",
            "route",
            "route.gpx",
            "--speed-mps",
            "5.5",
            "--interval-ms",
            "250",
            "--keep",
            "--json",
        ][..],
        &["xcloom", "sim", "location", "clear", "--json"][..],
        &[
            "xcloom",
            "sim",
            "privacy",
            "grant",
            "location",
            "--bundle-id",
            "com.example.App",
            "--json",
        ][..],
        &["xcloom", "sim", "privacy", "reset", "all", "--json"][..],
        &[
            "xcloom", "sim", "locale", "--locale", "en_GB", "--region", "GB", "--json",
        ][..],
        &["xcloom", "sim", "open-url", "myapp://open/1", "--json"][..],
        &[
            "xcloom",
            "sim",
            "push",
            "apns.json",
            "--bundle-id",
            "com.example.App",
            "--json",
        ][..],
        &[
            "xcloom",
            "sim",
            "capture",
            "shots.json",
            "--app",
            "./App.app",
            "--runtime",
            "27.3",
            "--out-dir",
            "./out",
            "--json",
        ][..],
        &["xcloom", "sim", "tap", "@e1", "--display", "inner"][..],
        &["xcloom", "sim", "type", "hello", "--display", "cover"][..],
        &["xcloom", "sim", "swipe", "up", "--display", "primary-1"][..],
        &[
            "xcloom",
            "sim",
            "wait-for",
            "label:Done",
            "--display",
            "inner",
        ][..],
        &[
            "xcloom",
            "sim",
            "screenshot",
            "cover.png",
            "--duo-display",
            "both",
            "--inner-out",
            "inner.png",
            "--auto-unfold",
            "--install",
            "/tmp/Demo.app",
            "--clean-install",
            "--launch",
            "auto",
            "--terminate-first",
            "--locale",
            "zh_CN",
            "--json",
        ][..],
        &[
            "xcloom",
            "sim",
            "launch",
            "dev.xcloom.demo",
            "--locale",
            "en_US",
            "--json",
        ][..],
        &[
            "xcloom",
            "sim",
            "ui",
            "--appearance",
            "dark",
            "--locale",
            "zh_CN",
            "--json",
        ][..],
        &["xcloom", "xray", "/tmp/Demo.app", "--summary", "--json"][..],
        &[
            "xcloom",
            "ux",
            "explore",
            "--bundle-id",
            "com.example.App",
            "--strategy",
            "dfs",
            "--max-depth",
            "4",
            "--max-nodes",
            "30",
            "--max-edges",
            "80",
            "--max-seconds",
            "90",
            "--deny-pattern",
            "reset*",
            "--allow-pattern",
            "delete draft",
            "--check-variants",
            "dark,ax-xxxl,duo-unfolded",
            "--fail-on-error",
            "--json",
        ][..],
        &[
            "xcloom",
            "ux",
            "session",
            "start",
            "--session-dir",
            "./ux-session",
            "--bundle-id",
            "com.example.App",
            "--owner-pid",
            "12345",
            "--json",
        ][..],
        &[
            "xcloom",
            "ux",
            "session",
            "step",
            "--session-dir",
            "./ux-session",
            "tap",
            "@e2",
            "--json",
        ][..],
        &[
            "xcloom",
            "ux",
            "session",
            "step",
            "--session-dir",
            "./ux-session",
            "swipe",
            "up",
            "--distance",
            "300",
            "--json",
        ][..],
        &[
            "xcloom",
            "ux",
            "session",
            "step",
            "--session-dir",
            "./ux-session",
            "type",
            "-42",
            "--target",
            "id:field",
            "--json",
        ][..],
        &[
            "xcloom",
            "ux",
            "session",
            "step",
            "--session-dir",
            "./ux-session",
            "back",
            "--json",
        ][..],
        &[
            "xcloom",
            "ux",
            "session",
            "checkpoint",
            "--session-dir",
            "./ux-session",
            "before_form",
            "--json",
        ][..],
        &[
            "xcloom",
            "ux",
            "session",
            "backtrack",
            "--session-dir",
            "./ux-session",
            "before_form",
            "--json",
        ][..],
        &[
            "xcloom",
            "ux",
            "session",
            "status",
            "--session-dir",
            "./ux-session",
            "--json",
        ][..],
        &[
            "xcloom",
            "ux",
            "session",
            "stop",
            "--session-dir",
            "./ux-session",
            "--restore-root",
            "--json",
        ][..],
    ] {
        <Cli as clap::Parser>::try_parse_from(argv)
            .unwrap_or_else(|e| panic!("Pass 1 CLI parse failed for {argv:?}: {e}"));
    }
}

#[tokio::test]
async fn global_json_before_sim_subcommands_is_preserved_and_emits_json() {
    use crate::{Commands, Output, SimSub};

    let sample_invocations: &[&[&str]] = &[
        &["xcloom", "--json", "sim", "tree"],
        &["xcloom", "--json", "sim", "assert", "--exists", "OK"],
        &["xcloom", "--json", "sim", "displays"],
        &["xcloom", "--json", "sim", "unfold"],
        &["xcloom", "--json", "sim", "fold"],
        &["xcloom", "--json", "sim", "hinge", "90"],
        &["xcloom", "--json", "sim", "rotate", "portrait"],
        &["xcloom", "--json", "sim", "key", "enter"],
        &["xcloom", "--json", "sim", "button", "home"],
        &["xcloom", "--json", "sim", "diff", "a.png", "b.png"],
        &["xcloom", "--json", "sim", "logs"],
        &["xcloom", "--json", "sim", "crashes"],
    ];

    for argv in sample_invocations {
        let parsed = <Cli as clap::Parser>::try_parse_from(*argv)
            .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        assert!(parsed.json, "global --json must be true for {argv:?}");
        let Commands::Sim(sim_cmd) = parsed.cmd else {
            panic!("expected Commands::Sim for {argv:?}");
        };
        let sub_json = match sim_cmd.sub {
            SimSub::Tree { json, .. }
            | SimSub::Displays { json, .. }
            | SimSub::Unfold { json, .. }
            | SimSub::Fold { json, .. }
            | SimSub::Hinge { json, .. }
            | SimSub::Rotate { json, .. }
            | SimSub::Diff { json, .. }
            | SimSub::Logs { json, .. }
            | SimSub::Crashes { json, .. } => json,
            SimSub::Assert(a) => a.json,
            SimSub::Key(a) => a.json,
            SimSub::Button(a) => a.json,
            _ => panic!("unexpected SimSub variant for {argv:?}"),
        };
        assert!(
            Output::new(parsed.json).json_with(sub_json),
            "Output::json_with must combine global --json for {argv:?}"
        );
    }

    // Execute a real previously-shadowed handler (`sim diff`) with local `json: false` and global
    // `Output::new(true)` (and also via `xcloom --json sim diff` CLI parsing) on two synthetic 1x1
    // PNGs to prove local `json: false` never shadows global `--json`.
    let td = tempfile::tempdir().unwrap();
    let png_a = td.path().join("a.png");
    let png_b = td.path().join("b.png");
    for p in [&png_a, &png_b] {
        let mut buf = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut buf, 1, 1);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&[10, 20, 30, 255]).unwrap();
        }
        std::fs::write(p, buf).unwrap();
    }
    let parsed = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "--json",
        "sim",
        "diff",
        png_a.to_str().unwrap(),
        png_b.to_str().unwrap(),
    ])
    .unwrap();
    assert!(parsed.json);
    let Commands::Sim(sim_cmd) = parsed.cmd else {
        panic!("expected Commands::Sim");
    };
    crate::sim_launch_cli::run_sim_sub(sim_cmd.sub, Output::new(parsed.json))
        .await
        .expect("xcloom --json sim diff should succeed");
    assert!(
        Output::was_json_emitted(),
        "global --json before `sim diff` must emit a JSON document"
    );

    // Also verify directly with `json: false` in the `SimSub::Diff` variant and `Output::new(true)`
    // so any future shadowing of `Output` by a local `json` field is caught immediately.
    let explicit_unshadowed = SimSub::Diff {
        baseline: png_a,
        candidate: png_b,
        out: None,
        tolerance: 0,
        max_mismatch_pct: 0.0,
        json: false,
    };
    crate::sim_launch_cli::run_sim_sub(explicit_unshadowed, Output::new(true))
        .await
        .expect("SimSub::Diff with local json=false and global Output(true) should succeed");
    assert!(Output::was_json_emitted());
}

#[test]
fn wave7_global_json_forwards_to_car_dev_test_and_configuration_flags_exist() {
    use crate::{Commands, Output};
    use std::path::Path;

    // 1. Global `--json` forwards into `car`, `dev`, and `test`.
    let car_parsed =
        <Cli as clap::Parser>::try_parse_from(["xcloom", "--json", "car", "inspect", "a.car"])
            .unwrap();
    assert!(car_parsed.json);
    let dev_parsed = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "--json",
        "dev",
        "--configuration",
        "Staging",
        "--chain",
        "wwdr.pem",
    ])
    .unwrap();
    assert!(dev_parsed.json);
    let Commands::Dev(dev_args) = dev_parsed.cmd else {
        panic!("expected Commands::Dev");
    };
    assert_eq!(dev_args.configuration, "Staging");
    assert_eq!(dev_args.chain.as_deref(), Some(Path::new("wwdr.pem")));
    assert!(Output::new(dev_parsed.json).json_with(dev_args.json));

    let test_parsed = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "--json",
        "test",
        "--configuration",
        "StagingTest",
        "--upload",
        "--build-id",
        "b_123",
        "--url",
        "https://cloud.xcloom.dev",
    ])
    .unwrap();
    assert!(test_parsed.json);
    let Commands::Test(test_args) = test_parsed.cmd else {
        panic!("expected Commands::Test");
    };
    assert_eq!(test_args.configuration, "StagingTest");
    assert!(test_args.upload);
    assert_eq!(test_args.build_id.as_deref(), Some("b_123"));
    assert_eq!(test_args.url.as_deref(), Some("https://cloud.xcloom.dev"));
    assert!(Output::new(test_parsed.json).json_with(test_args.json));

    let run_parsed = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "run",
        "--configuration",
        "Staging",
        "--device",
        "00008130-001234567890001E",
    ])
    .unwrap();
    let Commands::Run(run_args) = run_parsed.cmd else {
        panic!("expected Commands::Run");
    };
    assert_eq!(run_args.configuration, "Staging");

    let matrix_parsed =
        <Cli as clap::Parser>::try_parse_from(["xcloom", "matrix", "--configuration", "Staging"])
            .unwrap();
    let Commands::Matrix(matrix_args) = matrix_parsed.cmd else {
        panic!("expected Commands::Matrix");
    };
    assert_eq!(matrix_args.configuration.as_deref(), Some("Staging"));

    // 2. `xcloom car compile` emits JSON when invoked via global `Output::new(true)` even if subcommand `json: false`.
    let td = tempfile::tempdir().unwrap();
    let empty_xcassets = td.path().join("Empty.xcassets");
    std::fs::create_dir_all(&empty_xcassets).unwrap();
    let out_dir = td.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    crate::tools_cli::run_car_sub(
        crate::CarSub::Compile {
            xcassets: vec![empty_xcassets],
            out: out_dir,
            platform: "iphoneos".into(),
            app_icon: None,
            include_all_app_icons: false,
            alternate_app_icons: Vec::new(),
            min_deployment_target: "18.0".into(),
            allow_unsupported: false,
            json: false,
        },
        Output::new(true),
    )
    .expect("run_car_sub with global Output(true) should succeed");
    assert!(Output::was_json_emitted());

    // 3. `xcloom cas` is visible and exposes both `serve` and `sync-direct`.
    let cmd = built_cli();
    let cas_cmd = find_cmd(&cmd, &["cas"]);
    assert!(!cas_cmd.is_hide_set());
    let cas_subs: BTreeSet<&str> = cas_cmd.get_subcommands().map(|s| s.get_name()).collect();
    assert!(cas_subs.contains("serve"), "{cas_subs:?}");
    assert!(cas_subs.contains("sync-direct"), "{cas_subs:?}");
}

#[test]
fn cli_exposes_car_alternate_icons_bundle_spm_sdk_and_sandbox_scenario_flags() {
    use clap::Parser;

    let car_cli = crate::Cli::try_parse_from([
        "xcloom",
        "car",
        "compile",
        "App/Assets.xcassets",
        "--out",
        "out",
        "--include-all-app-icons",
        "--alternate-app-icon",
        "DarkIcon",
        "--alternate-app-icon",
        "GoldIcon",
    ])
    .expect("car compile must accept --include-all-app-icons and repeatable --alternate-app-icon");
    match car_cli.cmd {
        crate::Commands::Car(car_cmd) => match car_cmd.sub {
            crate::CarSub::Compile {
                include_all_app_icons,
                alternate_app_icons,
                ..
            } => {
                assert!(include_all_app_icons);
                assert_eq!(alternate_app_icons, vec!["DarkIcon", "GoldIcon"]);
            }
            _ => panic!("expected Car::Compile"),
        },
        _ => panic!("expected Car"),
    }

    let spm_cli = crate::Cli::try_parse_from([
        "xcloom",
        "bundle-spm",
        "--binary",
        "App",
        "--out-app",
        "App.app",
        "--sdk",
        "/tmp/iPhoneOS.sdk",
    ])
    .expect("bundle-spm must accept --sdk");
    match spm_cli.cmd {
        crate::Commands::BundleSpm(args) => {
            assert_eq!(
                args.sdk,
                Some(std::path::PathBuf::from("/tmp/iPhoneOS.sdk"))
            );
        }
        _ => panic!("expected BundleSpm"),
    }

    assert!(crate::Cli::try_parse_from([
        "xcloom",
        "sandbox",
        "chaos-check",
        "--mode",
        "latency",
        "--delay-ms",
        "50",
    ])
    .is_ok());
    assert!(crate::Cli::try_parse_from([
        "xcloom",
        "sandbox",
        "chaos-check",
        "--mode",
        "drop",
        "--drop-every",
        "3",
    ])
    .is_ok());
    assert!(crate::Cli::try_parse_from([
        "xcloom",
        "sandbox",
        "scenario",
        "--scenario",
        "s.json",
        "--vp-dir",
        "vp",
    ])
    .is_ok());
}

#[test]
fn global_json_propagates_across_all_eight_subcommand_families() {
    use crate::args::{DeviceRunnerSub, DeviceSub, MacosUiSub};
    use crate::canvas_cli::CanvasSub;
    use crate::skill_cli::SkillSub;
    use crate::toolchain_cli::ToolchainSub;
    use crate::tunnel_cli::TunnelSub;
    use crate::{Commands, Output};
    use clap::Parser;

    let parse_global = |rest: &[&str]| -> Cli {
        let mut argv = vec!["xcloom", "--json"];
        argv.extend_from_slice(rest);
        Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"))
    };
    let parse_local = |rest: &[&str]| -> Cli {
        let mut argv = vec!["xcloom"];
        argv.extend_from_slice(rest);
        argv.push("--json");
        Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"))
    };

    // 1. Canvas
    for rest in [
        &["canvas", "hot-flags"][..],
        &["canvas", "init"][..],
        &["canvas", "graph"][..],
        &["canvas", "populate"][..],
        &["canvas", "fork"][..],
        &["canvas", "fanout"][..],
        &["canvas", "duo-pair"][..],
        &["canvas", "fold-toggle"][..],
        &["canvas", "variants", "--prompt", "cleaner"][..],
        &[
            "canvas",
            "patch",
            "--node",
            "root",
            "--file",
            "A.swift",
            "--content",
            "//",
        ][..],
        &["canvas", "act", "--node", "root", "tap"][..],
        &["canvas", "matrix-act"][..],
        &["canvas", "broadcast", "--node", "root"][..],
        &["canvas", "audit"][..],
        &["canvas", "modifiers"][..],
        &["canvas", "motion"][..],
        &["canvas", "compare", "--a", "root", "--b", "n1"][..],
        &["canvas", "versions", "--node", "root"][..],
        &["canvas", "promote", "--node", "root"][..],
        &["canvas", "pr-bundle", "--node", "root"][..],
        &[
            "canvas",
            "attach-clip",
            "--node",
            "root",
            "--video",
            "a.mp4",
        ][..],
        &[
            "canvas",
            "record-clip",
            "--udid",
            "00000000-0000-0000-0000-000000000001",
            "--node",
            "root",
        ][..],
    ] {
        let g = parse_global(rest);
        assert!(g.json, "global --json must set cli.json for {rest:?}");
        let Commands::Canvas(c) = g.cmd else {
            panic!("expected Canvas for {rest:?}");
        };
        let sub_json = match c.sub {
            CanvasSub::Init { json, .. }
            | CanvasSub::Graph { json, .. }
            | CanvasSub::Populate { json, .. }
            | CanvasSub::Fork { json, .. }
            | CanvasSub::Fanout { json, .. }
            | CanvasSub::DuoPair { json, .. }
            | CanvasSub::FoldToggle { json, .. }
            | CanvasSub::Variants { json, .. }
            | CanvasSub::Audit { json, .. }
            | CanvasSub::Motion { json, .. }
            | CanvasSub::Compare { json, .. }
            | CanvasSub::Versions { json, .. }
            | CanvasSub::Promote { json, .. }
            | CanvasSub::PrBundle { json, .. }
            | CanvasSub::HotFlags { json }
            | CanvasSub::AttachClip { json, .. }
            | CanvasSub::RecordClip { json, .. } => json,
            CanvasSub::Patch(p) => p.json,
            CanvasSub::Act(a) => a.json,
            CanvasSub::MatrixAct(m) => m.json,
            CanvasSub::Broadcast(b) => b.json,
            CanvasSub::Modifiers(m) => m.json,
            CanvasSub::Serve { .. } => false,
        };
        assert!(Output::new(g.json).json_with(sub_json), "{rest:?}");

        let l = parse_local(rest);
        let Commands::Canvas(lc) = l.cmd else {
            panic!("expected Canvas for local {rest:?}");
        };
        let l_sub_json = match lc.sub {
            CanvasSub::Init { json, .. }
            | CanvasSub::Graph { json, .. }
            | CanvasSub::Populate { json, .. }
            | CanvasSub::Fork { json, .. }
            | CanvasSub::Fanout { json, .. }
            | CanvasSub::DuoPair { json, .. }
            | CanvasSub::FoldToggle { json, .. }
            | CanvasSub::Variants { json, .. }
            | CanvasSub::Audit { json, .. }
            | CanvasSub::Motion { json, .. }
            | CanvasSub::Compare { json, .. }
            | CanvasSub::Versions { json, .. }
            | CanvasSub::Promote { json, .. }
            | CanvasSub::PrBundle { json, .. }
            | CanvasSub::HotFlags { json }
            | CanvasSub::AttachClip { json, .. }
            | CanvasSub::RecordClip { json, .. } => json,
            CanvasSub::Patch(p) => p.json,
            CanvasSub::Act(a) => a.json,
            CanvasSub::MatrixAct(m) => m.json,
            CanvasSub::Broadcast(b) => b.json,
            CanvasSub::Modifiers(m) => m.json,
            CanvasSub::Serve { .. } => false,
        };
        assert!(Output::new(l.json).json_with(l_sub_json), "local {rest:?}");
    }
    let canvas_serve_g = parse_global(&["canvas", "serve"]);
    assert!(canvas_serve_g.json);

    // 2. Ota
    let ota_g = parse_global(&["ota", "App.ipa", "--dry-run"]);
    assert!(ota_g.json);
    let Commands::Ota(ota_args) = ota_g.cmd else {
        panic!("expected Ota");
    };
    assert!(Output::new(ota_g.json).json_with(ota_args.json));
    let ota_l = parse_local(&["ota", "App.ipa", "--dry-run"]);
    let Commands::Ota(ota_l_args) = ota_l.cmd else {
        panic!("expected Ota");
    };
    assert!(Output::new(ota_l.json).json_with(ota_l_args.json));

    // 3. Tunnel
    for rest in [
        &["tunnel", "start"][..],
        &["tunnel", "status"][..],
        &["tunnel", "push-dylib", "patch.dylib"][..],
        &["tunnel", "approve", "--device", "AB12"][..],
        &["tunnel", "devices"][..],
        &["tunnel", "wait", "--for", "feedback"][..],
    ] {
        let g = parse_global(rest);
        assert!(g.json);
        let Commands::Tunnel(t) = g.cmd else {
            panic!("expected Tunnel");
        };
        let sub_json = match t.sub {
            TunnelSub::Start { json, .. }
            | TunnelSub::Status { json, .. }
            | TunnelSub::PushDylib { json, .. }
            | TunnelSub::Approve { json, .. }
            | TunnelSub::Devices { json, .. } => json,
            TunnelSub::Wait(w) => w.json,
        };
        assert!(Output::new(g.json).json_with(sub_json), "{rest:?}");

        let l = parse_local(rest);
        let Commands::Tunnel(lt) = l.cmd else {
            panic!("expected Tunnel");
        };
        let l_sub_json = match lt.sub {
            TunnelSub::Start { json, .. }
            | TunnelSub::Status { json, .. }
            | TunnelSub::PushDylib { json, .. }
            | TunnelSub::Approve { json, .. }
            | TunnelSub::Devices { json, .. } => json,
            TunnelSub::Wait(w) => w.json,
        };
        assert!(Output::new(l.json).json_with(l_sub_json), "local {rest:?}");
    }

    // 4. Skill
    for rest in [
        &["skill", "install"][..],
        &["skill", "check"][..],
        &["skill", "status"][..],
    ] {
        let g = parse_global(rest);
        assert!(g.json);
        let Commands::Skill(s) = g.cmd else {
            panic!("expected Skill");
        };
        let sub_json = match s.sub {
            SkillSub::Install { json, .. }
            | SkillSub::Check { json, .. }
            | SkillSub::Status { json, .. } => json,
        };
        assert!(Output::new(g.json).json_with(sub_json), "{rest:?}");

        let l = parse_local(rest);
        let Commands::Skill(ls) = l.cmd else {
            panic!("expected Skill");
        };
        let l_sub_json = match ls.sub {
            SkillSub::Install { json, .. }
            | SkillSub::Check { json, .. }
            | SkillSub::Status { json, .. } => json,
        };
        assert!(Output::new(l.json).json_with(l_sub_json), "local {rest:?}");
    }

    // 5. Toolchain
    for rest in [
        &["toolchain", "status"][..],
        &["toolchain", "setup-script"][..],
        &["toolchain", "dockerfile"][..],
    ] {
        let g = parse_global(rest);
        assert!(g.json);
        let Commands::Toolchain(t) = g.cmd else {
            panic!("expected Toolchain");
        };
        let sub_json = match t.sub {
            ToolchainSub::Status { json, .. }
            | ToolchainSub::SetupScript { json, .. }
            | ToolchainSub::Dockerfile { json, .. } => json,
        };
        assert!(Output::new(g.json).json_with(sub_json), "{rest:?}");

        let l = parse_local(rest);
        let Commands::Toolchain(lt) = l.cmd else {
            panic!("expected Toolchain");
        };
        let l_sub_json = match lt.sub {
            ToolchainSub::Status { json, .. }
            | ToolchainSub::SetupScript { json, .. }
            | ToolchainSub::Dockerfile { json, .. } => json,
        };
        assert!(Output::new(l.json).json_with(l_sub_json), "local {rest:?}");
    }

    // 6. MacosUi (+ `sim macos`) — including Tap, Type, Screenshot which previously lacked local `--json`!
    for rest in [
        &["macos-ui", "tree", "--bundle", "com.apple.Calculator"][..],
        &["macos-ui", "tap", "@e1", "--bundle", "com.apple.Calculator"][..],
        &[
            "macos-ui",
            "type",
            "hello",
            "--bundle",
            "com.apple.Calculator",
        ][..],
        &[
            "macos-ui",
            "screenshot",
            "win.png",
            "--bundle",
            "com.apple.Calculator",
        ][..],
    ] {
        let g = parse_global(rest);
        assert!(g.json);
        let Commands::MacosUi(m) = g.cmd else {
            panic!("expected MacosUi");
        };
        let sub_json = match m.sub {
            MacosUiSub::Tree(a) => a.json,
            MacosUiSub::Tap(a) => a.json,
            MacosUiSub::Type(a) => a.json,
            MacosUiSub::Screenshot(a) => a.json,
        };
        assert!(Output::new(g.json).json_with(sub_json), "{rest:?}");

        let l = parse_local(rest);
        let Commands::MacosUi(lm) = l.cmd else {
            panic!("expected MacosUi");
        };
        let l_sub_json = match lm.sub {
            MacosUiSub::Tree(a) => a.json,
            MacosUiSub::Tap(a) => a.json,
            MacosUiSub::Type(a) => a.json,
            MacosUiSub::Screenshot(a) => a.json,
        };
        assert!(Output::new(l.json).json_with(l_sub_json), "local {rest:?}");
    }

    // 7. Device — including `terminate` (previously missing `--json`) and `runner attach`!
    for rest in [
        &["device", "list"][..],
        &["device", "install", "App.ipa"][..],
        &["device", "launch", "com.acme.App"][..],
        &["device", "terminate", "com.acme.App"][..],
        &["device", "crashes"][..],
        &["device", "runner", "start"][..],
        &["device", "runner", "stop"][..],
        &["device", "runner", "status"][..],
        &["device", "runner", "attach", "com.acme.App"][..],
        &["device", "tree"][..],
        &["device", "tap", "@e1"][..],
        &["device", "type", "hi"][..],
        &["device", "swipe", "up"][..],
        &["device", "screenshot", "out.png"][..],
        &["device", "act", "tree"][..],
        &["device", "export-agent"][..],
        &["device", "export-runner", "./out"][..],
    ] {
        let g = parse_global(rest);
        assert!(g.json);
        let Commands::Device(d) = g.cmd else {
            panic!("expected Device");
        };
        let extract_dev_json = |sub: DeviceSub| -> bool {
            match sub {
                DeviceSub::List { json }
                | DeviceSub::Install { json, .. }
                | DeviceSub::Launch { json, .. }
                | DeviceSub::Terminate { json, .. }
                | DeviceSub::Crashes { json, .. }
                | DeviceSub::ExportAgent { json, .. }
                | DeviceSub::ExportRunner { json, .. } => json,
                DeviceSub::Tree(a) => a.json,
                DeviceSub::Tap(a) => a.json,
                DeviceSub::Type(a) => a.json,
                DeviceSub::Swipe(a) => a.json,
                DeviceSub::Screenshot(a) => a.json,
                DeviceSub::Act(a) => a.json,
                DeviceSub::Runner { sub } => match sub {
                    DeviceRunnerSub::Start(a) => a.json,
                    DeviceRunnerSub::Stop { json, .. } | DeviceRunnerSub::Status { json, .. } => {
                        json
                    }
                    DeviceRunnerSub::Attach(a) => a.json,
                    DeviceRunnerSub::Serve { .. } => false,
                },
            }
        };
        assert!(
            Output::new(g.json).json_with(extract_dev_json(d.sub)),
            "{rest:?}"
        );

        let l = parse_local(rest);
        let Commands::Device(ld) = l.cmd else {
            panic!("expected Device");
        };
        assert!(
            Output::new(l.json).json_with(extract_dev_json(ld.sub)),
            "local {rest:?}"
        );
    }

    // 8. Server (`workers`, `tokens`, `users`, `keys`)
    #[cfg(feature = "cloud-server")]
    {
        for rest in [
            &["server", "workers", "list"][..],
            &["server", "workers", "add", "w-1"][..],
            &["server", "workers", "rotate", "w-1"][..],
            &["server", "workers", "revoke", "w-1"][..],
            &["server", "tokens", "list"][..],
            &["server", "tokens", "create", "ci"][..],
            &["server", "tokens", "revoke", "tok_1"][..],
            &["server", "users", "reset-passkeys", "slot-1"][..],
            &["server", "keys", "rotate-reencrypt"][..],
            &["server", "doctor", "--db", "/tmp/xcloom-copy.db"][..],
        ] {
            let g = parse_global(rest);
            assert!(g.json, "global --json must set cli.json for {rest:?}");
            let l = parse_local(rest);
            assert!(l.json, "trailing --json must set cli.json for {rest:?}");
        }
    }
}
