//! MCP tool schemas compared with the CLI flags of the same command. Every CLI flag must be an
//! MCP property under its snake_case name (or a listed rename), and every MCP property a CLI
//! flag, except the differences listed here with their reason. The listed differences must be
//! real, so the lists cannot go stale.

use crate::mcp_server::mcp_tools_schema;
use crate::Cli;
use clap::CommandFactory;
use serde_json::json;
use std::collections::BTreeSet;
use std::path::PathBuf;

struct Parity {
    tool: &'static str,
    cli_paths: &'static [&'static [&'static str]],
    /// `(cli flag in snake_case, MCP property)`.
    renamed: &'static [(&'static str, &'static str)],
    cli_only: &'static [(&'static str, &'static str)],
    mcp_only: &'static [(&'static str, &'static str)],
}

const OUTPUT: &str = "CLI output format; MCP results are always JSON";
const COMPACT: &str = "MCP result compaction; the CLI prints everything";
const SECRET: &str = "a secret; MCP reads it from the environment (XCLOOM_REMOTE_CAS_TOKEN, XCLOOM_TOKEN) or `xcloom login`, never from tool arguments";
const CLUSTER: &str = "remote cluster submission; MCP builds use the cluster settings from `xcloom login` and .xcloom.json";
const BISECT: &str = "`action: bisect`, which is the `xcloom bisect` command";
const POSITIONAL: &str = "positional CLI argument exposed as a named MCP property";
const ACTION_DISPATCH: &str = "MCP action selector dispatching across CLI subcommands";
const OPEN_GUI: &str = "CLI-only interactive macOS Preview open";
const REPO: (&str, &str) = ("repo", "repo_dir");

const PARITY: &[Parity] = &[
    Parity {
        tool: "xcloom_test",
        cli_paths: &[&["test"]],
        renamed: &[REPO],
        cli_only: &[("json", OUTPUT), ("remote_cas_token", SECRET)],
        mcp_only: &[("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_build",
        cli_paths: &[&["build"]],
        renamed: &[REPO],
        cli_only: &[
            ("json", OUTPUT),
            ("remote_cas_token", SECRET),
            ("token", SECRET),
            ("remote", CLUSTER),
            ("context", CLUSTER),
            ("url", CLUSTER),
            ("ssh", CLUSTER),
            ("slot", CLUSTER),
            ("trigger", CLUSTER),
            ("cancel_group", CLUSTER),
            ("no_wait", CLUSTER),
            ("scan_only", CLUSTER),
            ("download_app", CLUSTER),
        ],
        mcp_only: &[
            ("full_output", COMPACT),
            (
                "p12_password",
                "lets an agent pass the .p12 password inline; the CLI reads it only from the variable named by --p12-password-env",
            ),
            ("action", BISECT),
            ("good", BISECT),
            ("bad", BISECT),
            ("cmd", BISECT),
            ("build_before_cmd", BISECT),
            ("max_app_bytes", BISECT),
            ("max_ipa_bytes", BISECT),
        ],
    },
    Parity {
        tool: "xcloom_testflight",
        cli_paths: &[&["testflight"]],
        renamed: &[REPO],
        cli_only: &[
            ("json", OUTPUT),
            ("remote_cas_token", SECRET),
            ("token", SECRET),
            ("remote", CLUSTER),
            ("context", CLUSTER),
            ("url", CLUSTER),
            ("ssh", CLUSTER),
            ("slot", CLUSTER),
            ("trigger", CLUSTER),
            ("cancel_group", CLUSTER),
            (
                "dirty",
                "an agent ships only committed sources to TestFlight; a person can pass --dirty on the CLI",
            ),
            ("no_wait", CLUSTER),
            ("scan_only", CLUSTER),
            (
                "skip_preflight",
                "an agent cannot skip the App Store preflight of an upload; a person can, on the CLI",
            ),
        ],
        mcp_only: &[
            ("full_output", COMPACT),
            (
                "p12_password",
                "lets an agent pass the .p12 password inline; the CLI reads it only from the variable named by --p12-password-env",
            ),
        ],
    },
    Parity {
        tool: "xcloom_hot",
        cli_paths: &[
            &["hot"],
            &["hot", "apply"],
            &["hot", "wait"],
            &["hot", "status"],
        ],
        renamed: &[REPO],
        cli_only: &[
            ("json", OUTPUT),
            ("local", "MCP `xcloom_hot` always runs locally on the host"),
            (
                "engine",
                "MCP `xcloom_hot` always uses the Direct Engine hot-index pipeline",
            ),
            (
                "out",
                "CLI-only explicit `.dylib` output path when compiling offline without `--reload`",
            ),
            (
                "cloned_source_packages_dir",
                "CLI-only offline SwiftPM SourcePackages path override",
            ),
            ("developer_dir", "CLI-only Xcode DEVELOPER_DIR override"),
            (
                "team_id",
                "CLI-only physical-device `.dylib` signing override",
            ),
            ("cert", "CLI-only physical-device `.dylib` signing input"),
            ("key", "CLI-only physical-device `.dylib` signing input"),
            ("chain", "CLI-only physical-device `.dylib` signing input"),
            ("p12", "CLI-only physical-device `.dylib` signing input"),
            (
                "p12_password_env",
                "CLI-only physical-device `.dylib` signing input",
            ),
            (
                "adhoc_inspect",
                "CLI-only physical-device ad-hoc inspection override",
            ),
            ("reload", "MCP `xcloom_hot` always runs in 1-call reload mode"),
            ("hook", "CLI-only PostToolUse hook quiet no-op mode"),
            ("quiet", "CLI-only human terminal output suppression"),
        ],
        mcp_only: &[("action", ACTION_DISPATCH), ("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_status",
        cli_paths: &[&["status"]],
        renamed: &[],
        cli_only: &[
            ("json", OUTPUT),
            ("watch", "CLI-only live log streaming loop"),
            ("url", CLUSTER),
            ("token", SECRET),
            ("ssh", CLUSTER),
        ],
        mcp_only: &[("build_id", POSITIONAL), ("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_provision",
        cli_paths: &[&["provision"]],
        renamed: &[
            ("bundle_id", "bundle_ids"),
            ("device", "devices"),
            ("revoke_certificate", "revoke_certificate_ids"),
        ],
        cli_only: &[("json", OUTPUT)],
        mcp_only: &[("full_output", COMPACT)],
    },
    #[cfg(feature = "linux-cross")]
    Parity {
        tool: "xcloom_linux_build",
        cli_paths: &[&["linux-build"]],
        renamed: &[REPO, ("out", "output_ipa"), ("sdk", "sdk_path")],
        cli_only: &[("json", OUTPUT)],
        mcp_only: &[("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_xray",
        cli_paths: &[&["xray"]],
        renamed: &[],
        cli_only: &[("json", OUTPUT), ("token", SECRET)],
        mcp_only: &[("target", POSITIONAL), ("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_order_profile",
        cli_paths: &[&["order-profile"]],
        renamed: &[],
        cli_only: &[("json", OUTPUT)],
        mcp_only: &[("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_symbolicate",
        cli_paths: &[&["symbolicate"]],
        renamed: &[
            ("crash", "crash_file"),
            ("addr", "address"),
            ("addrs", "addresses"),
            ("load_addr", "load_address"),
        ],
        cli_only: &[("json", OUTPUT), ("image", "CLI-only image name filter")],
        mcp_only: &[
            (
                "search_roots",
                "MCP explicit extra dSYM auto-discovery directories",
            ),
            ("full_output", COMPACT),
        ],
    },
    Parity {
        tool: "xcloom_preflight",
        cli_paths: &[&["preflight"]],
        renamed: &[],
        cli_only: &[
            ("json", OUTPUT),
            (
                "verbose",
                "text output detail; MCP results always list every finding",
            ),
        ],
        mcp_only: &[("target", POSITIONAL), ("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_cas_gc",
        cli_paths: &[&["cas-gc"]],
        renamed: &[],
        cli_only: &[("json", OUTPUT)],
        mcp_only: &[("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_matrix",
        cli_paths: &[&["matrix"]],
        renamed: &[REPO, ("launch_arg", "launch_args")],
        cli_only: &[
            ("json", OUTPUT),
            ("open", OPEN_GUI),
            ("remote_cas_token", SECRET),
        ],
        mcp_only: &[
            ("taps", "MCP array form of repeatable CLI `--tap`"),
            ("full_output", COMPACT),
        ],
    },
    Parity {
        tool: "xcloom_explain",
        cli_paths: &[&["explain"]],
        renamed: &[REPO, ("build", "build_id")],
        cli_only: &[
            ("json", OUTPUT),
            (
                "stdin",
                "CLI-only stdin stream; MCP passes `text`, `file`, or `build_id`",
            ),
            ("token", SECRET),
        ],
        mcp_only: &[
            ("text", "MCP inline build error text"),
            ("file", POSITIONAL),
            ("full_output", COMPACT),
        ],
    },
    Parity {
        tool: "xcloom_diff_ui",
        cli_paths: &[&["diff-ui"]],
        renamed: &[REPO],
        cli_only: &[("json", OUTPUT), ("open", OPEN_GUI)],
        mcp_only: &[("range", POSITIONAL), ("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_crash",
        cli_paths: &[&["crash"]],
        renamed: &[("dsym", "dsyms"), ("search_root", "search_roots")],
        cli_only: &[("json", OUTPUT)],
        mcp_only: &[
            ("target", POSITIONAL),
            ("reports_dir", "MCP custom crash diagnostic directory override"),
            ("full_output", COMPACT),
        ],
    },
    Parity {
        tool: "xcloom_logs",
        cli_paths: &[&["logs"]],
        renamed: &[("subsystem", "subsystems")],
        cli_only: &[("json", OUTPUT)],
        mcp_only: &[("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_trace",
        cli_paths: &[&["trace"]],
        renamed: &[REPO, ("diff", "diff_against")],
        cli_only: &[("json", OUTPUT)],
        mcp_only: &[("target", POSITIONAL), ("full_output", COMPACT)],
    },
    Parity {
        tool: "xcloom_ota",
        cli_paths: &[&["ota"], &["preview"]],
        renamed: &[REPO, ("extension_profile", "extension_profiles")],
        cli_only: &[
            ("json", OUTPUT),
            (
                "remote",
                "`preview --remote` first runs a remote build and downloads its .app; MCP passes that .app as `target`",
            ),
        ],
        mcp_only: &[
            ("action", ACTION_DISPATCH),
            ("token", "MCP background `action: stop` server token filter"),
            ("full_output", COMPACT),
        ],
    },
    Parity {
        tool: "xcloom_tunnel",
        cli_paths: &[
            &["tunnel", "start"],
            &["tunnel", "status"],
            &["tunnel", "push-dylib"],
            &["tunnel", "approve"],
            &["tunnel", "wait"],
        ],
        renamed: &[("dylib", "dylib_path")],
        cli_only: &[("json", OUTPUT)],
        mcp_only: &[
            ("action", ACTION_DISPATCH),
            ("state_dir", "MCP custom tunnel room state directory override"),
            ("full_output", COMPACT),
        ],
    },
    Parity {
        tool: "xcloom_branch",
        cli_paths: &[
            &["branch", "keygen"],
            &["branch", "classify"],
            &["branch", "erase-opaque"],
            &["branch", "pack"],
            &["branch", "unpack"],
            &["branch", "sandbox", "init"],
            &["branch", "sandbox", "fork"],
            &["branch", "sandbox", "reset"],
            &["branch", "build-runtime"],
            &["branch", "switch-sim"],
            &["branch", "switch-device"],
            &["branch", "clean-store"],
        ],
        renamed: &[],
        cli_only: &[("json", OUTPUT)],
        mcp_only: &[
            ("action", ACTION_DISPATCH),
            ("root", POSITIONAL),
            ("branch_id", POSITIONAL),
            (
                "agent_session_id",
                "MCP `switch_device` optional agent session identifier",
            ),
            ("full_output", COMPACT),
        ],
    },
    Parity {
        tool: "xcloom_sign",
        cli_paths: &[
            &["sign"],
            &["sign", "list-keychain"],
            &["sign", "import-keychain"],
        ],
        renamed: &[
            ("sha256", "cert_sha256"),
            ("sha1", "cert_sha1"),
            ("profile_dir", "profile_dirs"),
        ],
        cli_only: &[
            ("json", OUTPUT),
            (
                "adhoc",
                "CLI-only explicit `--adhoc`; MCP defaults to ad-hoc when no cert/key/p12 is given",
            ),
        ],
        mcp_only: &[
            ("action", ACTION_DISPATCH),
            ("target", POSITIONAL),
            ("full_output", COMPACT),
        ],
    },
];

fn cli_flags(path: &[&str]) -> BTreeSet<String> {
    let mut root = Cli::command();
    root.build();
    let mut cur = &root;
    for seg in path {
        cur = cur
            .get_subcommands()
            .find(|s| s.get_name() == *seg)
            .unwrap_or_else(|| panic!("no CLI command {path:?}"));
    }
    cur.get_arguments()
        .filter_map(|a| a.get_long())
        .filter(|l| !matches!(*l, "help" | "version"))
        .map(|l| l.replace('-', "_"))
        .collect()
}

fn cli_flags_union(paths: &[&[&str]]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for path in paths {
        out.extend(cli_flags(path));
    }
    out
}

fn mcp_properties(tool: &str) -> BTreeSet<String> {
    let schema = mcp_tools_schema();
    let t = schema["tools"]
        .as_array()
        .or_else(|| schema.as_array())
        .expect("tool list")
        .iter()
        .find(|t| t["name"] == tool)
        .unwrap_or_else(|| panic!("no MCP tool {tool}"))
        .clone();
    t["inputSchema"]["properties"]
        .as_object()
        .expect("properties")
        .keys()
        .cloned()
        .collect()
}

#[test]
fn mcp_tool_schemas_match_cli_flags_except_listed_differences() {
    let mut problems = Vec::new();
    for p in PARITY {
        let cli: BTreeSet<String> = cli_flags_union(p.cli_paths)
            .into_iter()
            .map(|f| {
                p.renamed
                    .iter()
                    .find(|(c, _)| *c == f)
                    .map_or(f.clone(), |(_, m)| m.to_string())
            })
            .collect();
        let mcp = mcp_properties(p.tool);
        let cli_only: BTreeSet<String> = p.cli_only.iter().map(|(k, _)| k.to_string()).collect();
        let mcp_only: BTreeSet<String> = p.mcp_only.iter().map(|(k, _)| k.to_string()).collect();
        for f in cli.difference(&mcp) {
            if !cli_only.contains(f) {
                problems.push(format!(
                    "{}: CLI flag `{f}` has no MCP property and is not listed",
                    p.tool
                ));
            }
        }
        for m in mcp.difference(&cli) {
            if !mcp_only.contains(m) {
                problems.push(format!(
                    "{}: MCP property `{m}` has no CLI flag and is not listed",
                    p.tool
                ));
            }
        }
        for k in &cli_only {
            if !cli.contains(k) || mcp.contains(k) {
                problems.push(format!(
                    "{}: listed CLI-only `{k}` is not a CLI-only flag",
                    p.tool
                ));
            }
        }
        for k in &mcp_only {
            if !mcp.contains(k) || cli.contains(k) {
                problems.push(format!(
                    "{}: listed MCP-only `{k}` is not an MCP-only property",
                    p.tool
                ));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn mcp_arguments_reach_the_same_options_structs_as_the_cli() {
    let t = crate::test_extras_cli::test_args_from_mcp(&json!({
        "only_testing": ["AppTests/LoginTests"],
        "device_type": "iphone-se",
        "runtime": "27.3",
        "min_os": "27.0",
        "stock": true,
        "no_cache": true,
        "allow_empty": true,
        "developer_dir": "/Applications/Xcode.app/Contents/Developer",
        "untrusted_pr": true,
    }))
    .unwrap();
    assert_eq!(t.only_testing, vec!["AppTests/LoginTests".to_string()]);
    assert_eq!(t.device_type.as_deref(), Some("iphone-se"));
    assert_eq!(t.runtime.as_deref(), Some("27.3"));
    assert_eq!(t.min_os.as_deref(), Some("27.0"));
    assert!(t.stock && t.no_cache && t.allow_empty && t.untrusted_pr);
    assert!(t.developer_dir.is_some());
    assert!(crate::test_extras_cli::test_args_from_mcp(&json!({"stock": "yes"})).is_err());
    assert!(crate::test_extras_cli::test_args_from_mcp(&json!({"allow_empty": "yes"})).is_err());
    assert!(crate::test_extras_cli::test_args_from_mcp(&json!({"device_type": 42})).is_err());

    // Options main's `build_args_from_mcp` tests do not cover yet.
    let b = crate::mcp_server::build_args_from_mcp(&json!({
        "repo_dir": "/tmp/app",
        "chain": "certs/chain.pem",
        "extension_profile": ["a.mobileprovision", "/abs/b.mobileprovision"],
        "adhoc_inspect": true,
        "hot_ready": true,
        "locked_packages": true,
        "archive_out": "out/App.xcarchive",
        "build_number": "42",
        "xcode_export": true,
        "auto_bump_closed_train": true,
        "no_warm_slots": true,
    }))
    .unwrap();
    assert_eq!(b.chain, Some(PathBuf::from("/tmp/app/certs/chain.pem")));
    assert_eq!(
        b.extension_profile,
        vec![
            PathBuf::from("/tmp/app/a.mobileprovision"),
            PathBuf::from("/abs/b.mobileprovision")
        ]
    );
    assert!(
        b.adhoc_inspect
            && b.hot_ready
            && b.locked_packages
            && b.xcode_export
            && b.auto_bump_closed_train
            && b.no_warm_slots
    );
    assert!(crate::build_flow::validate_build_mode_flag_compatibility(&b, true).is_ok());
    assert!(crate::build_flow::validate_build_mode_flag_compatibility(&b, false).is_err());
    assert_eq!(
        b.archive_out,
        Some(PathBuf::from("/tmp/app/out/App.xcarchive"))
    );
    assert_eq!(b.build_number, "42");
    assert!(crate::mcp_server::build_args_from_mcp(&json!({"extension_profile": "x"})).is_err());
    assert!(crate::mcp_server::build_args_from_mcp(&json!({"overwrite": "yes"})).is_err());
    assert!(crate::mcp_server::build_args_from_mcp(&json!({"no_warm_slots": "yes"})).is_err());
    assert!(crate::mcp_server::build_args_from_mcp(&json!({"hot_ready": "yes"})).is_err());

    use clap::Parser;
    let parsed_hot = Cli::try_parse_from(["xcloom", "build", "--local", "--hot-ready"])
        .expect("CLI `build --local --hot-ready` must parse");
    match parsed_hot.cmd {
        crate::Commands::Build(a) => assert!(a.hot_ready && a.to_build_args(false).hot_ready),
        _ => unreachable!(),
    }
    for sub in ["build", "archive", "testflight"] {
        let parsed = Cli::try_parse_from(["xcloom", sub, "--no-warm-slots"])
            .unwrap_or_else(|e| panic!("CLI `{sub} --no-warm-slots` failed to parse: {e}"));
        let flag = match parsed.cmd {
            crate::Commands::Build(a) => a.common.no_warm_slots,
            crate::Commands::Archive(a) => a.common.no_warm_slots,
            crate::Commands::Testflight(a) => a.common.no_warm_slots,
            _ => unreachable!(),
        };
        assert!(flag, "CLI `{sub} --no-warm-slots` must set no_warm_slots");
    }

    let tmp_repo = tempfile::tempdir().unwrap();
    let m = crate::matrix_cli::parse_mcp_matrix_options(&json!({
        "repo_dir": tmp_repo.path(),
        "keep_sim": true,
        "lease_token": "tok-123",
        "engine": "direct",
        "remote_cas": "auto",
        "remote_cas_read_only": true,
    }))
    .unwrap();
    assert!(m.keep_sim && m.remote_cas_read_only);
    assert_eq!(m.lease_token.as_deref(), Some("tok-123"));
    assert_eq!(m.engine.as_deref(), Some("direct"));
    assert_eq!(m.remote_cas.as_deref(), Some("auto"));
    assert!(m.remote_cas_token.is_none());
    assert!(crate::matrix_cli::parse_mcp_matrix_options(&json!({
        "repo_dir": tmp_repo.path(),
        "keep_sim": "yes",
    }))
    .is_err());
    assert!(crate::matrix_cli::parse_mcp_matrix_options(&json!({
        "repo_dir": tmp_repo.path(),
        "engine": "bogus",
    }))
    .is_err());
}

#[test]
fn mcp_build_resolves_relative_out_and_workspace_root_against_repo_dir() {
    let rel = crate::mcp_server::build_args_from_mcp(&json!({
        "repo_dir": "/tmp/mono/app",
        "out": "dist/App.ipa",
        "workspace_root": "..",
    }))
    .unwrap();
    assert_eq!(rel.out, "/tmp/mono/app/dist/App.ipa");
    assert_eq!(rel.workspace_root, Some(PathBuf::from("/tmp/mono/app/..")));

    let abs = crate::mcp_server::build_args_from_mcp(&json!({
        "repo_dir": "/tmp/mono/app",
        "out": "/var/out/App.ipa",
        "workspace_root": "/opt/mono",
    }))
    .unwrap();
    assert_eq!(abs.out, "/var/out/App.ipa");
    assert_eq!(abs.workspace_root, Some(PathBuf::from("/opt/mono")));

    let no_repo = crate::mcp_server::build_args_from_mcp(&json!({
        "out": "dist/App.ipa",
        "workspace_root": "..",
    }))
    .unwrap();
    assert_eq!(no_repo.out, "dist/App.ipa");
    assert_eq!(no_repo.workspace_root, Some(PathBuf::from("..")));
}

/// `xcloom sim tap|type|swipe|drag` and MCP `xcloom_sim` with the same arguments send the same
/// daemon request: both go through `xcloom_sim::act`.
#[test]
fn sim_gestures_from_cli_and_mcp_are_the_same_request() {
    use crate::args::sim_args::SimSub;
    use clap::Parser;
    let cli_sub = |argv: &[&str]| -> SimSub {
        let mut full = vec!["xcloom", "sim"];
        full.extend_from_slice(argv);
        match crate::Cli::try_parse_from(full).unwrap().cmd {
            crate::Commands::Sim(cmd) => cmd.sub,
            _ => panic!("not a sim command"),
        }
    };
    let mcp = |v: serde_json::Value| -> xcloom_sim::act::SimActRequest {
        serde_json::from_value(v).unwrap()
    };
    let same = |a: xcloom_sim::act::SimActRequest, b: xcloom_sim::act::SimActRequest| {
        assert_eq!(
            format!("{:?}", xcloom_sim::act::daemon_request(&a).unwrap()),
            format!("{:?}", xcloom_sim::act::daemon_request(&b).unwrap())
        );
        assert_eq!(
            xcloom_sim::act::wants_telemetry_path(&a),
            xcloom_sim::act::wants_telemetry_path(&b)
        );
    };
    let SimSub::Tap(t) = cli_sub(&[
        "tap",
        "label:OK",
        "--udid",
        "U",
        "--display",
        "inner",
        "--after-snapshot",
        "--settle",
        "stable",
    ]) else {
        panic!()
    };
    same(
        crate::sim_launch_cli::tap_request(*t),
        mcp(
            json!({"action": "tap", "udid": "U", "target": "label:OK", "display": "primary-1", "after_snapshot": true, "settle": "stable"}),
        ),
    );
    let SimSub::Swipe(s) = cli_sub(&[
        "swipe",
        "left",
        "--udid",
        "U",
        "--distance",
        "150",
        "--duration",
        "0.5",
    ]) else {
        panic!()
    };
    same(
        crate::sim_launch_cli::swipe_request(*s).unwrap(),
        mcp(
            json!({"action": "swipe", "udid": "U", "direction": "left", "distance": 150.0, "duration_ms": 500}),
        ),
    );
    let SimSub::Type(ty) = cli_sub(&["type", "hello", "--udid", "U", "--target", "id:name"]) else {
        panic!()
    };
    same(
        crate::sim_launch_cli::type_request(*ty),
        mcp(json!({"action": "type", "udid": "U", "text": "hello", "target": "id:name"})),
    );
    let SimSub::Drag(d) = cli_sub(&[
        "drag",
        "--from",
        "10,20",
        "--to",
        "30,40",
        "--udid",
        "U",
        "--duration",
        "0.4",
    ]) else {
        panic!()
    };
    same(
        crate::sim_launch_cli::drag_request(*d).unwrap(),
        mcp(
            json!({"action": "drag", "udid": "U", "from": "10,20", "to": "30,40", "duration_ms": 400}),
        ),
    );
}

#[test]
fn every_newly_wired_mcp_action_and_param_passes_normalization_and_deserializes() {
    use crate::mcp_server::normalize_tool_args_for_test as norm;

    // 03-P0-1: xcloom_branch pack, unpack, clean_store
    let pack = norm(
        "xcloom_branch",
        json!({
            "action": "pack",
            "input_dir": "/tmp/in",
            "out": "/tmp/out.xcbr",
            "key_file": "/tmp/k.key",
            "chunks_dir": "/tmp/chunks",
            "sequence": 7
        }),
    )
    .expect("branch pack");
    assert_eq!(pack["sequence"], 7);

    let unpack = norm(
        "xcloom_branch",
        json!({
            "action": "unpack",
            "bundle": "/tmp/out.xcbr",
            "out_dir": "/tmp/unpacked",
            "key_file": "/tmp/k.key",
            "branch": "feat/demo",
            "commit": "0123456789abcdef",
            "after_sequence": 6
        }),
    )
    .expect("branch unpack");
    assert_eq!(unpack["commit"], "0123456789abcdef");
    assert_eq!(unpack["after_sequence"], 6);

    let clean = norm(
        "xcloom_branch",
        json!({
            "action": "clean_store",
            "store": "/tmp/store",
            "dry_run": true,
            "discard_baseline": true
        }),
    )
    .expect("branch clean_store");
    let clean_req: crate::branches_cli::CleanStoreRequest = serde_json::from_value(clean).unwrap();
    assert!(clean_req.dry_run && clean_req.discard_baseline);

    // 03-P0-2: xcloom_branch switch_device (all 12 SwitchDeviceRequest fields)
    let sw = norm(
        "xcloom_branch",
        json!({
            "action": "switch_device",
            "room_id": "room-1",
            "branch": "feat/paywall",
            "patch_dylib": "/tmp/patch.dylib",
            "gear": "in_process_dylib",
            "base": "/tmp/base",
            "target": "/tmp/target",
            "api_base_url": "https://api.example.com",
            "ota_manifest_url": "https://ota.example.com/manifest.plist",
            "agent_session_id": "sess-9",
            "accept_device": "AB12 CD34 EF56 7890",
            "target_host_uuid": "11111111-2222-3333-4444-555555555555",
            "ack_timeout_secs": 45
        }),
    )
    .expect("branch switch_device");
    let sw_req: crate::branches_cli::SwitchDeviceRequest = serde_json::from_value(sw).unwrap();
    assert_eq!(sw_req.room_id, "room-1");
    assert_eq!(sw_req.branch, "feat/paywall");
    assert_eq!(sw_req.agent_session_id.as_deref(), Some("sess-9"));
    assert_eq!(sw_req.accept_device.as_deref(), Some("AB12 CD34 EF56 7890"));
    assert_eq!(sw_req.ack_timeout_secs, 45);

    // 03-P0-3: xcloom_tunnel approve & accept_device
    let approve = norm(
        "xcloom_tunnel",
        json!({"action": "approve", "room_id": "room-1", "device": "AB12 CD34 EF56 7890"}),
    )
    .expect("tunnel approve");
    let approve_opts: crate::tunnel_cli::TunnelApproveOptions =
        serde_json::from_value(approve).unwrap();
    assert_eq!(approve_opts.room_id.as_deref(), Some("room-1"));
    assert_eq!(approve_opts.device, "AB12 CD34 EF56 7890");

    let push = norm(
        "xcloom_tunnel",
        json!({
            "action": "push_dylib",
            "room_id": "room-1",
            "dylib_path": "/tmp/patch.dylib",
            "accept_device": "AB12 CD34 EF56 7890",
            "generation": 2,
            "dry_run": true
        }),
    )
    .expect("tunnel push_dylib");
    let push_opts: crate::tunnel_cli::TunnelPushOptions = serde_json::from_value(push).unwrap();
    assert_eq!(
        push_opts.accept_device.as_deref(),
        Some("AB12 CD34 EF56 7890")
    );

    let start = norm(
        "xcloom_tunnel",
        json!({"action": "start", "ephemeral_host_key": true}),
    )
    .expect("tunnel start");
    let start_opts: crate::tunnel_cli::TunnelStartOptions = serde_json::from_value(start).unwrap();
    assert!(start_opts.ephemeral_host_key);

    let status = norm(
        "xcloom_tunnel",
        json!({"action": "status", "room_id": "room-1", "wait": true, "timeout": 45, "wait_seq": 3}),
    )
    .expect("tunnel status");
    let status_opts: crate::tunnel_cli::TunnelStatusOptions =
        serde_json::from_value(status).unwrap();
    assert!(status_opts.wait);
    assert_eq!(status_opts.timeout_secs, 45);
    assert_eq!(status_opts.wait_seq, Some(3));

    let wait = norm(
        "xcloom_tunnel",
        json!({"action": "wait", "room": "room-1", "for": ["feedback"], "since_seq": 2, "artifacts_dir": "/tmp/a", "timeout": 30}),
    )
    .expect("tunnel wait");
    let wait_opts: crate::tunnel_cli::status_wait::TunnelWaitOptions =
        serde_json::from_value(wait).unwrap();
    assert_eq!(wait_opts.room_id.as_deref(), Some("room-1"));
    assert_eq!(
        wait_opts.for_events,
        [crate::tunnel_cli::status_wait::WaitFor::Feedback]
    );
    assert_eq!((wait_opts.since_seq, wait_opts.timeout_secs), (Some(2), 30));
    assert_eq!(
        wait_opts.artifacts_dir.as_deref(),
        Some(std::path::Path::new("/tmp/a"))
    );

    // 03-P1-1: xcloom_ota serve (bool badge/tunnel + chain + p12_password_env) & preview (all 11 fields)
    let ota_serve = norm(
        "xcloom_ota",
        json!({
            "action": "serve",
            "target": "/tmp/App.ipa",
            "badge": false,
            "tunnel": true,
            "p12_password_env": "MY_P12_PW",
            "chain": "/tmp/wwdr.pem"
        }),
    )
    .expect("ota serve");
    let ota_opts: crate::ota_cli::OtaOptions = serde_json::from_value(ota_serve).unwrap();
    assert_eq!(ota_opts.badge.as_deref(), Some("false"));
    assert_eq!(ota_opts.tunnel, "cloudflare");
    assert_eq!(ota_opts.p12_password_env, "MY_P12_PW");
    assert_eq!(ota_opts.chain, Some(PathBuf::from("/tmp/wwdr.pem")));

    let ota_preview = norm(
        "xcloom_ota",
        json!({
            "action": "preview",
            "repo_dir": "/tmp/app",
            "p12_password_env": "PREVIEW_P12_PW",
            "chain": "/tmp/wwdr.pem",
            "live": true,
            "no_live": false,
            "no_runtime": false,
            "debounce_ms": 250,
            "max_failures": 5,
            "persist": true,
            "passcode": "s3cr3t",
            "build_id": "bld-42",
            "accept_device": "AB12 CD34 EF56 7890",
            "ephemeral_host_key": true
        }),
    )
    .expect("ota preview");
    let preview_opts: crate::preview_cli::PreviewOptions =
        serde_json::from_value(ota_preview).unwrap();
    assert_eq!(preview_opts.p12_password_env, "PREVIEW_P12_PW");
    assert_eq!(preview_opts.chain, Some(PathBuf::from("/tmp/wwdr.pem")));
    assert!(preview_opts.live && preview_opts.persist && preview_opts.ephemeral_host_key);
    assert_eq!(preview_opts.debounce_ms, 250);
    assert_eq!(preview_opts.max_failures, 5);
    assert_eq!(preview_opts.passcode.as_deref(), Some("s3cr3t"));
    assert_eq!(preview_opts.build_id.as_deref(), Some("bld-42"));
    assert_eq!(
        preview_opts.accept_device.as_deref(),
        Some("AB12 CD34 EF56 7890")
    );

    // 03-P1-2 & 03-P1-8: xcloom_sim distance, screenshot options, flow display, lease lifecycle
    let swipe = norm(
        "xcloom_sim",
        json!({"action": "swipe", "direction": "left", "distance": 175.5}),
    )
    .expect("sim swipe distance");
    let swipe_req: xcloom_sim::act::SimActRequest = serde_json::from_value(swipe).unwrap();
    assert_eq!(swipe_req.distance, Some(175.5));

    let shot = norm(
        "xcloom_sim",
        json!({
            "action": "screenshot",
            "path": "/tmp/s.png",
            "duo_display": "inner",
            "clean_install": true,
            "terminate_first": true
        }),
    )
    .expect("sim screenshot");
    let shot_req: xcloom_sim::screenshot_flow::ScreenshotFlowRequest =
        serde_json::from_value(shot).unwrap();
    assert_eq!(shot_req.duo_display.as_deref(), Some("inner"));
    assert!(shot_req.clean_install && shot_req.terminate_first);

    let flow_args = norm(
        "xcloom_sim",
        json!({
            "action": "flow",
            "display": "inner",
            "steps": [{"op": "tap", "target": "label:Continue"}]
        }),
    )
    .expect("sim flow display");
    let steps: Vec<xcloom_sim::SimFlowStep> =
        serde_json::from_value(flow_args["steps"].clone()).unwrap();
    let flow_display =
        xcloom_sim::display::SimDisplayTarget::from_json(flow_args.get("display")).unwrap();
    let flow_opts = crate::mcp_server::sim_flow_options_from_mcp(&flow_args, &steps, flow_display);
    assert!(flow_opts.record.is_none());
    assert_eq!(
        flow_opts.display,
        Some(xcloom_sim::display::SimDisplayTarget::Primary1)
    );

    for lease_call in [
        json!({"action": "lease", "device_type": "iphone-duo", "ttl_secs": 600, "ttl_only": true}),
        json!({"action": "lease_list"}),
        json!({"action": "lease_renew", "udid": "U-1", "ttl_secs": 1200, "lease_token": "tok", "owner_pid": 42}),
        json!({"action": "lease_release", "udid": "U-1", "no_shutdown": true, "force": true, "lease_token": "tok", "owner_pid": 42}),
        json!({"action": "lease_reap"}),
    ] {
        norm("xcloom_sim", lease_call).expect("sim lease lifecycle");
    }

    // 03-P1-3: xcloom_sign keychain_password_env & profile_dirs
    let sign_imp = norm(
        "xcloom_sign",
        json!({
            "action": "import-keychain",
            "keychain": "/tmp/ci.keychain-db",
            "keychain_password_env": "CI_KC_PW",
            "profile_dirs": ["/tmp/profiles"]
        }),
    )
    .expect("sign import-keychain");
    let imp_opts: crate::args::SignImportKeychainOptions =
        serde_json::from_value(sign_imp).unwrap();
    assert_eq!(imp_opts.keychain_password_env.as_deref(), Some("CI_KC_PW"));
    assert_eq!(imp_opts.profile_dirs, vec![PathBuf::from("/tmp/profiles")]);

    // 03-P1-4: xcloom_matrix & xcloom_diff_ui cloud upload fields
    let td = tempfile::tempdir().unwrap();
    let matrix = norm(
        "xcloom_matrix",
        json!({
            "repo_dir": td.path(),
            "upload": true,
            "pr_number": 99,
            "build_id": "bld-99"
        }),
    )
    .expect("matrix upload");
    let matrix_opts = crate::matrix_cli::parse_mcp_matrix_options(&matrix).unwrap();
    assert!(matrix_opts.upload);
    assert_eq!(matrix_opts.pr_number, Some(99));
    assert_eq!(matrix_opts.build_id.as_deref(), Some("bld-99"));

    let diff_ui = norm(
        "xcloom_diff_ui",
        json!({"repo_dir": td.path(), "upload": true, "build_id": "bld-100"}),
    )
    .expect("diff_ui upload");
    let diff_opts: crate::diff_ui_cli::DiffUiOptions = serde_json::from_value(diff_ui).unwrap();
    assert!(diff_opts.upload);
    assert_eq!(diff_opts.build_id.as_deref(), Some("bld-100"));

    // 03-P1-5: xcloom_test array filter & bool affected
    let test_v = norm(
        "xcloom_test",
        json!({"filter": ["SuiteA", "SuiteB"], "affected": true, "affected_worktree": true}),
    )
    .expect("test array filter + bool affected");
    let parsed_test = crate::test_extras_cli::test_args_from_mcp(&test_v).unwrap();
    assert_eq!(
        parsed_test.filter,
        vec!["SuiteA".to_string(), "SuiteB".to_string()]
    );
    assert!(parsed_test.affected_worktree);
    assert_eq!(parsed_test.affected.as_deref(), Some("HEAD~1..HEAD"));

    // 03-P1-6: xcloom_ux integer display ID on explore and session_start
    let ux_explore = norm(
        "xcloom_ux",
        json!({"action": "explore", "bundle_id": "com.example.app", "display": 1}),
    )
    .expect("ux explore int display");
    let ux_opts = crate::ux_cli::parse_mcp_ux_explore_options(&ux_explore).unwrap();
    assert_eq!(
        ux_opts.display,
        Some(xcloom_sim::display::SimDisplayTarget::ScreenId(1))
    );

    let ux_sess = norm(
        "xcloom_ux",
        json!({"action": "session_start", "bundle_id": "com.example.app", "display": 2}),
    )
    .expect("ux session_start int display");
    match crate::ux_cli::parse_mcp_ux_request(&ux_sess).unwrap() {
        crate::ux_cli::McpUxRequest::SessionStart(opts) => {
            assert_eq!(
                opts.display,
                Some(xcloom_sim::display::SimDisplayTarget::ScreenId(2))
            );
        }
        other => panic!("expected SessionStart, got {other:?}"),
    }

    // 03-P1-7: xcloom_linux_build all 14 options
    #[cfg(feature = "linux-cross")]
    {
        let lb = norm(
            "xcloom_linux_build",
            json!({
                "repo_dir": "/tmp/app",
                "output_ipa": "/tmp/out.ipa",
                "sdk_path": "/opt/iPhoneOS.sdk",
                "swift_sdk": "ios-arm64-6.4",
                "scheme": "App",
                "configuration": "Debug",
                "deployment_target": "18.0",
                "bundle_id": "com.example.app",
                "short_version": "2.3.4",
                "build_number": "42",
                "work_dir": "/tmp/work",
                "object_cache_dir": "/tmp/obj-cache",
                "profile": "/tmp/App.mobileprovision",
                "entitlements": "/tmp/App.entitlements",
                "team_id": "TEAM123456",
                "p12_password_env": "LINUX_P12_PW",
                "untrusted": true,
                "sandbox": "required",
                "allow_unsupported": ["run-script"]
            }),
        )
        .expect("linux_build all options");
        let lopts = crate::mcp_server::linux_build_options_from_mcp(&lb).unwrap();
        assert_eq!(lopts.swift_sdk_id.as_deref(), Some("ios-arm64-6.4"));
        assert_eq!(lopts.configuration, "Debug");
        assert_eq!(lopts.ios_deployment_target.as_deref(), Some("18.0"));
        assert_eq!(lopts.marketing_version_override.as_deref(), Some("2.3.4"));
        assert_eq!(lopts.build_number_override.as_deref(), Some("42"));
        assert_eq!(lopts.work_dir, Some(PathBuf::from("/tmp/work")));
        assert_eq!(
            lopts.object_cache_dir,
            Some(PathBuf::from("/tmp/obj-cache"))
        );
        assert_eq!(
            lopts.profile_path,
            Some(PathBuf::from("/tmp/App.mobileprovision"))
        );
        assert_eq!(
            lopts.entitlements_path,
            Some(PathBuf::from("/tmp/App.entitlements"))
        );
        assert_eq!(lopts.team_id, "TEAM123456");
        assert!(!lopts.allow_untrusted_plugins);

        // Also ensure cert/key/p12/chain pass normalization (handler checks files exist).
        assert!(norm(
            "xcloom_linux_build",
            json!({
                "p12": "/tmp/dist.p12",
                "cert": "/tmp/cert.pem",
                "key": "/tmp/key.pem",
                "chain": "/tmp/chain.pem"
            })
        )
        .is_ok());
    }

    // 03-P1-8: xcloom_status cancel/retry/reason/context/slot & xcloom_device export_agent
    assert!(norm(
        "xcloom_status",
        json!({"build_id": "bld-1", "cancel": true, "reason": "superseded", "context": "prod", "slot": "ios-pr"})
    )
    .is_ok());
    assert!(norm(
        "xcloom_status",
        json!({"build_id": "bld-1", "retry": true, "context": "prod"})
    )
    .is_ok());
    assert!(norm(
        "xcloom_device",
        json!({"action": "export_agent", "out_dir": "/tmp/agent", "format": "spm"})
    )
    .is_ok());

    // Bonus zero-drift checks: xcloom_crash reports_dir, xcloom_xray summary, xcloom_provision string entitlements + p12_password_env
    assert!(norm(
        "xcloom_crash",
        json!({"target": "list", "reports_dir": "/tmp/crashes"})
    )
    .is_ok());
    assert!(norm(
        "xcloom_xray",
        json!({"target": "/tmp/App.ipa", "summary": true})
    )
    .is_ok());
    assert!(norm(
        "xcloom_provision",
        json!({
            "bundle_ids": ["com.example.app"],
            "entitlements": "/tmp/App.entitlements",
            "p12_password_env": "CUSTOM_P12_PW"
        })
    )
    .is_ok());
}

#[tokio::test]
async fn mcp_stdio_dispatch_runs_branch_pack_unpack_device_export_agent_and_status_guards() {
    let tools = mcp_tools_schema();
    let td = tempfile::tempdir().unwrap();

    // 1. Real end-to-end JSON-RPC tools/call for xcloom_branch keygen -> pack -> unpack
    let key_file = td.path().join("workspace.key");
    let keygen_resp = crate::mcp_server::handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "xcloom_branch",
                "arguments": {"action": "keygen", "out": key_file}
            }
        }),
        &tools,
    )
    .await
    .unwrap();
    assert!(keygen_resp.get("error").is_none(), "{keygen_resp}");
    assert_eq!(keygen_resp["result"]["isError"], false, "{keygen_resp}");

    let in_dir = td.path().join("branch-in");
    std::fs::create_dir_all(&in_dir).unwrap();
    let manifest = xcloom_branches::BranchManifest {
        branch_name: "feat/mcp-pack".to_string(),
        base_commit: "1111111111111111".to_string(),
        head_commit: "deadbeef12345678".to_string(),
        switch_gear: xcloom_branches::SwitchGear::InProcessDylib,
        api_base_override: None,
        agent_session_id: None,
        dylib_bytes: vec![0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0],
        assets_car_bytes: None,
        before_after_preview_hashes: xcloom_branches::BeforeAfterPreviewHashes {
            before_sha256: "a".repeat(64),
            after_sha256: "b".repeat(64),
            route_previews: std::collections::BTreeMap::new(),
        },
    };
    std::fs::write(
        in_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let bundle_path = td.path().join("branch.xcbr");
    let pack_resp = crate::mcp_server::handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "xcloom_branch",
                "arguments": {
                    "action": "pack",
                    "input_dir": in_dir,
                    "out": bundle_path,
                    "key_file": key_file,
                    "sequence": 1
                }
            }
        }),
        &tools,
    )
    .await
    .unwrap();
    assert!(
        pack_resp.get("error").is_none(),
        "pack hit RPC error: {pack_resp}"
    );
    assert_eq!(pack_resp["result"]["isError"], false, "{pack_resp}");
    assert!(bundle_path.is_file());

    let out_dir = td.path().join("branch-out");
    let unpack_resp = crate::mcp_server::handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "xcloom_branch",
                "arguments": {
                    "action": "unpack",
                    "bundle": bundle_path,
                    "out_dir": out_dir,
                    "key_file": key_file,
                    "branch": "feat/mcp-pack",
                    "commit": "deadbeef12345678",
                    "after_sequence": 0
                }
            }
        }),
        &tools,
    )
    .await
    .unwrap();
    assert!(
        unpack_resp.get("error").is_none(),
        "unpack hit RPC error: {unpack_resp}"
    );
    assert_eq!(unpack_resp["result"]["isError"], false, "{unpack_resp}");
    assert!(out_dir.join("manifest.json").is_file());

    // 2. Real end-to-end JSON-RPC tools/call for xcloom_device export_agent
    let agent_dir = td.path().join("hot-agent");
    let export_resp = crate::mcp_server::handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "xcloom_device",
                "arguments": {"action": "export_agent", "out_dir": agent_dir, "format": "spm"}
            }
        }),
        &tools,
    )
    .await
    .unwrap();
    assert!(export_resp.get("error").is_none(), "{export_resp}");
    assert_eq!(export_resp["result"]["isError"], false, "{export_resp}");
    assert!(agent_dir.join("XCLoomHotAgent/Package.swift").is_file());

    // 3. xcloom_status guard validation passes -32602 and fails cleanly at handler
    let status_bad = crate::mcp_server::handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "xcloom_status",
                "arguments": {"build_id": "bld-1", "cancel": true, "retry": true}
            }
        }),
        &tools,
    )
    .await
    .unwrap();
    assert!(
        status_bad.get("error").is_none(),
        "must not be -32602: {status_bad}"
    );
    assert_eq!(status_bad["result"]["isError"], true, "{status_bad}");
    assert!(
        status_bad["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("cannot both be true"),
        "{status_bad}"
    );

    // 4. xcloom_sim lease validation passes -32602 and rejects ttl_only + owner_pid
    let lease_bad = crate::mcp_server::handle_mcp_request(
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "xcloom_sim",
                "arguments": {"action": "lease", "ttl_only": true, "owner_pid": 42}
            }
        }),
        &tools,
    )
    .await
    .unwrap();
    assert!(
        lease_bad.get("error").is_none(),
        "must not be -32602: {lease_bad}"
    );
    assert_eq!(lease_bad["result"]["isError"], true, "{lease_bad}");
    assert!(
        lease_bad["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("cannot be combined"),
        "{lease_bad}"
    );
}

/// Extract every JSON string key indexed on `var` (`var["key"]` or `var.get("key")`) in `src`.
fn extract_json_keys(src: &str, var: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for pat in [format!("{var}[\""), format!("{var}.get(\"")] {
        let mut rest = src;
        while let Some(idx) = rest.find(&pat) {
            let after = &rest[idx + pat.len()..];
            if let Some(end) = after.find('"') {
                let key = &after[..end];
                if !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    keys.insert(key.to_string());
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    keys
}

/// Guard against future `-32602` schema drift: every argument key directly read by inline MCP
/// handlers must exist in that tool's `mcp_tools_schema()` properties (or registered aliases).
#[test]
fn every_mcp_handler_arg_read_is_declared_in_schema() {
    let mut problems = Vec::new();
    let check = |tool: &str, keys: BTreeSet<String>, allow: &[&str], problems: &mut Vec<String>| {
        let props = mcp_properties(tool);
        for key in keys {
            if allow.contains(&key.as_str()) {
                continue;
            }
            if !props.contains(&key) && !crate::mcp_server::is_known_arg_alias(tool, &key) {
                problems.push(format!(
                    "{tool}: handler reads `{key}` which is absent from mcp_tools_schema() (causes -32602)"
                ));
            }
        }
    };

    // 1. mcp_server/device.rs (`run_mcp_device`)
    let dev_src = include_str!("mcp_server/device.rs");
    let dev_fn = dev_src
        .split("pub(super) fn run_mcp_device")
        .nth(1)
        .expect("run_mcp_device");
    check(
        "xcloom_device",
        extract_json_keys(dev_fn, "args"),
        &[],
        &mut problems,
    );

    // 2. branches_cli.rs (`run_mcp_branch_async` + `run_mcp_branch_inner`)
    let br_src = include_str!("branches_cli.rs");
    let br_fn = br_src
        .split("pub async fn run_mcp_branch_async")
        .nth(1)
        .expect("run_mcp_branch_async");
    check(
        "xcloom_branch",
        extract_json_keys(br_fn, "args"),
        &[],
        &mut problems,
    );

    // 3. skill_cli.rs (`run_mcp_skill`)
    let sk_src = include_str!("skill_cli.rs");
    let sk_fn = sk_src
        .split("pub fn run_mcp_skill")
        .nth(1)
        .and_then(|s| s.split("#[cfg(test)]").next())
        .expect("run_mcp_skill");
    check(
        "xcloom_skill",
        extract_json_keys(sk_fn, "args_obj"),
        &[],
        &mut problems,
    );

    // 4. matrix_cli/mcp.rs (`parse_mcp_matrix_options`)
    let mx_src = include_str!("matrix_cli/mcp.rs");
    let mx_fn = mx_src
        .split("pub(crate) fn parse_mcp_matrix_options")
        .nth(1)
        .and_then(|s| s.split("pub async fn run_mcp_matrix").next())
        .expect("parse_mcp_matrix_options");
    check(
        "xcloom_matrix",
        extract_json_keys(mx_fn, "args_obj"),
        &[],
        &mut problems,
    );

    // 5. test_extras_cli/mcp_args.rs (`test_args_from_mcp`)
    let te_src = include_str!("test_extras_cli/mcp_args.rs");
    let te_fn = te_src
        .split("pub(crate) fn test_args_from_mcp")
        .nth(1)
        .expect("test_args_from_mcp");
    check(
        "xcloom_test",
        extract_json_keys(te_fn, "args_obj"),
        &[],
        &mut problems,
    );

    // 6. mcp_server/dispatch_*.rs tool handler functions
    let build_src = include_str!("mcp_server/dispatch_build.rs");
    let analysis_src = include_str!("mcp_server/dispatch_analysis.rs");
    let sim_src = include_str!("mcp_server/dispatch_sim.rs");

    fn fn_section<'a>(src: &'a str, start: &str, end: Option<&str>) -> &'a str {
        let after = src
            .split(start)
            .nth(1)
            .unwrap_or_else(|| panic!("missing handler section `{start}`"));
        match end {
            Some(marker) => after
                .split(marker)
                .next()
                .unwrap_or_else(|| panic!("missing end marker `{marker}` after `{start}`")),
            None => after,
        }
    }

    let inline_tools: &[(&str, &str)] = &[
        (
            "xcloom_status",
            fn_section(
                build_src,
                "pub(super) fn handle_status",
                Some("pub(super) fn handle_provision"),
            ),
        ),
        (
            "xcloom_provision",
            fn_section(
                build_src,
                "pub(super) fn handle_provision",
                Some("pub(super) fn handle_linux_build"),
            ),
        ),
        (
            "xcloom_car",
            fn_section(
                analysis_src,
                "pub(super) fn handle_car",
                Some("pub(super) fn handle_order_profile"),
            ),
        ),
        (
            "xcloom_order_profile",
            fn_section(
                analysis_src,
                "pub(super) fn handle_order_profile",
                Some("pub(super) fn handle_symbolicate"),
            ),
        ),
        (
            "xcloom_symbolicate",
            fn_section(analysis_src, "pub(super) fn handle_symbolicate", None),
        ),
        (
            "xcloom_sign",
            fn_section(
                build_src,
                "pub(super) fn handle_sign",
                Some("pub(super) fn handle_preflight"),
            ),
        ),
        (
            "xcloom_sim",
            fn_section(
                sim_src,
                "pub(crate) fn sim_flow_options_from_mcp",
                Some("pub(super) fn handle_e2e"),
            ),
        ),
        (
            "xcloom_preflight",
            fn_section(
                build_src,
                "pub(super) fn handle_preflight",
                Some("pub(super) fn handle_cas_gc"),
            ),
        ),
        (
            "xcloom_cas_gc",
            fn_section(
                build_src,
                "pub(super) fn handle_cas_gc",
                Some("pub(super) fn handle_skill"),
            ),
        ),
        (
            "xcloom_e2e",
            fn_section(
                sim_src,
                "pub(super) fn handle_e2e",
                Some("pub(super) fn handle_matrix"),
            ),
        ),
    ];
    for (tool, section) in inline_tools {
        let keys = extract_json_keys(section, "args_obj");
        assert!(
            !keys.is_empty(),
            "expected non-empty args_obj keys extracted for {tool}"
        );
        check(tool, keys, &[], &mut problems);
    }

    #[cfg(feature = "linux-cross")]
    {
        let lb_fn = fn_section(
            build_src,
            "pub(crate) fn linux_build_options_from_mcp",
            Some("async fn run_build_or_testflight"),
        );
        let mut lb_keys = extract_json_keys(lb_fn, "args_obj");
        for helper in ["opt_str(\"", "opt_path(\""] {
            let mut rest = lb_fn;
            while let Some(idx) = rest.find(helper) {
                let after = &rest[idx + helper.len()..];
                if let Some(end) = after.find('"') {
                    lb_keys.insert(after[..end].to_string());
                    rest = &after[end + 1..];
                } else {
                    break;
                }
            }
        }
        check("xcloom_linux_build", lb_keys, &[], &mut problems);
    }

    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
