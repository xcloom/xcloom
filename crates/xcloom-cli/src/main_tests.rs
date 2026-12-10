use crate::args::*;
use crate::build_flow::*;
use crate::device_cli::*;
#[cfg(feature = "oracle-tests")]
use crate::doctor_cli::collect_doctor_report;
use crate::init_cli::*;
use crate::output::*;
use crate::scanner::scan_repo_manifest;
use crate::sign_asc_cli::*;
use crate::sim_launch_cli::*;
#[cfg(feature = "oracle-tests")]
use crate::toolchain_cli::tests::write_fake_xcode_app;
use crate::tools_cli::*;
use crate::*;
use clap::Parser;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_asc::AscCredentials;
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;
use xcloom_sign::sign_app_tree_with_settings;
use xcloom_sign::{SignSettings, SigningMaterial};
use xcloom_test_support::PlistWriteNoSyncExt;

#[cfg(feature = "embedded-server")]
#[tokio::test]
async fn remote_wait_ctrl_c_cancels_build_and_artifact_download_checks_status() {
    use xcloom_server::store::{ServerSettings, Store};
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    for sub in ["sources", "blobs", "artifacts", "logs"] {
        fs::create_dir_all(state_dir.join(sub)).unwrap();
    }
    fs::write(state_dir.join("default-slot.token"), "slot_tok\n").unwrap();
    let store = Store::open(ServerSettings {
        sources_dir: state_dir.join("sources"),
        blobs_dir: state_dir.join("blobs"),
        artifacts_dir: state_dir.join("artifacts"),
        logs_dir: state_dir.join("logs"),
        db_path: state_dir.join("xcloom.db"),
        state_dir,
        static_dir: None,
        s3_endpoint: String::new(),
        s3_worker_endpoint: String::new(),
        s3_region: "us-east-1".into(),
        s3_access_key: "xcloom".into(),
        s3_secret_key: String::new(),
        s3_root: String::new(),
        public_url: String::new(),
        affinity_wait_sec: 0.0,
        local_readonly: false,
        admin_token: "adm_tok".into(),
        worker_token: "wrk_tok".into(),
    })
    .unwrap();
    let (b, _) = store
        .enqueue_build("default", "app", "archive", "HEAD", "App", &json!({}))
        .unwrap();
    let bid = b["build_id"].as_str().unwrap().to_string();
    let app = xcloom_server::build_router(store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let http = xcloom_core::http_client::loopback_builder()
        .build()
        .unwrap();

    // Simulated Ctrl-C arrives while the build is still queued: the remote build is canceled.
    let err = stream_build_or_cancel_on(
        &http,
        &base,
        "slot_tok",
        &bid,
        true,
        &mut crate::client_phases::QueueObserver::default(),
        async {},
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("canceled remote build"), "{err}");
    let after = store.get_build(&bid).unwrap();
    assert_eq!(after["status"], "canceled");
    assert_eq!(
        after["error"],
        "canceled by user: interrupted by CLI (Ctrl-C)"
    );

    // No artifact: the download fails instead of writing the JSON error body as an .ipa.
    let out = tmp.path().join("App.ipa");
    let dl = download_artifact(
        &crate::build_flow::NoRedirectClient::loopback(),
        &base,
        "slot_tok",
        &bid,
        &out,
    )
    .await
    .unwrap_err();
    assert!(dl.to_string().contains("404"), "{dl}");
    assert!(!out.exists());
    fs::write(
        store.settings.artifacts_dir.join(format!("{bid}.ipa")),
        b"PK\x03\x04ipa",
    )
    .unwrap();
    assert_eq!(
        download_artifact(
            &crate::build_flow::NoRedirectClient::loopback(),
            &base,
            "slot_tok",
            &bid,
            &out
        )
        .await
        .unwrap(),
        7
    );
    assert_eq!(fs::read(&out).unwrap(), b"PK\x03\x04ipa");
    srv.abort();

    // New flags parse; top-level subcommand count is unchanged.
    for argv in [
        vec![
            "xcloom",
            "status",
            "vx_1",
            "--cancel",
            "--reason",
            "wrong branch",
        ],
        vec!["xcloom", "status", "vx_1", "--retry"],
        vec![
            "xcloom",
            "server",
            "workers",
            "add",
            "mac-1",
            "--role",
            "signing-only",
            "--trusted-slots",
            "a,b",
            "--can-sign",
        ],
        vec![
            "xcloom",
            "server",
            "workers",
            "update",
            "mac-1",
            "--can-sign",
            "false",
            "--accept-untrusted",
            "true",
        ],
        vec![
            "xcloom",
            "server",
            "workers",
            "rotate",
            "mac-1",
            "--url",
            "https://ci.example.internal",
        ],
        vec!["xcloom", "server", "workers", "revoke", "mac-1"],
        vec!["xcloom", "server", "workers", "list"],
        vec!["xcloom", "server", "--port", "1999"],
        vec![
            "xcloom",
            "slots",
            "create",
            "forks",
            "--untrusted",
            "--build-timeout-sec",
            "1800",
        ],
        vec![
            "xcloom",
            "slots",
            "update",
            "forks",
            "--untrusted",
            "false",
            "--max-concurrency",
            "2",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&argv).is_ok(),
            "failed to parse {argv:?}"
        );
    }
    assert!(Cli::try_parse_from(["xcloom", "status", "vx_1", "--cancel", "--retry"]).is_err());
}

#[cfg(feature = "oracle-tests")]
#[test]
fn doctor_report_resolves_release_gm_over_beta_and_preserves_legacy_keys() {
    let td = tempfile::tempdir().unwrap();
    let apps = td.path().join("Applications");
    fs::create_dir_all(&apps).unwrap();
    write_fake_xcode_app(
        &apps,
        "Xcode_26.4.app",
        "26.4",
        "17E182",
        "Xcode",
        "26.4",
        "23E200",
        Some("6.2"),
    );
    write_fake_xcode_app(
        &apps,
        "Xcode_27.0_beta.app",
        "27.0",
        "18A5241e",
        "Xcode-beta",
        "27.0",
        "24A5241e",
        Some("6.3"),
    );

    let rep = collect_doctor_report(None, Some(&apps), None, None, Some("6.2"));
    for k in [
        "embedded_cas_ready",
        "cas_plugin_supported",
        "sim_bridge_ready",
        "devicectl_ready",
        "linux_cross_ready",
        "local_apple_distribution_key",
        "local_apple_development_key",
    ] {
        assert!(
            rep.get(k).and_then(Value::as_bool).is_some(),
            "missing boolean key {k}"
        );
    }
    assert_eq!(rep["cas_plugin_supported"].as_bool(), Some(true));
    assert_eq!(
        rep["resolved_development_xcode"]["version"].as_str(),
        Some("27.0")
    );
    assert_eq!(
        rep["resolved_development_xcode"]["channel"].as_str(),
        Some("Beta")
    );
    assert_eq!(
        rep["resolved_release_xcode"]["version"].as_str(),
        Some("26.4")
    );
    assert_eq!(
        rep["resolved_release_xcode"]["channel"].as_str(),
        Some("Release")
    );
}

#[cfg(feature = "oracle-tests")]
#[test]
fn doctor_report_honors_dot_xcode_version_and_reports_cas_plugin_threshold() {
    let td = tempfile::tempdir().unwrap();
    let apps = td.path().join("Applications");
    let repo = td.path().join("repo");
    fs::create_dir_all(&apps).unwrap();
    fs::create_dir_all(&repo).unwrap();
    write_fake_xcode_app(
        &apps,
        "Xcode_16.4.app",
        "16.4",
        "16F6",
        "Xcode",
        "18.5",
        "22F76",
        Some("6.1"),
    );
    write_fake_xcode_app(
        &apps,
        "Xcode_26.4.app",
        "26.4",
        "17E182",
        "Xcode",
        "26.4",
        "23E200",
        Some("6.2"),
    );
    fs::write(repo.join(".xcode-version"), "16.4\n").unwrap();

    let rep = collect_doctor_report(Some(&repo), Some(&apps), None, None, Some("6.1"));
    assert_eq!(rep["xcode_major"].as_u64(), Some(16));
    assert_eq!(rep["cas_plugin_supported"].as_bool(), Some(false));
    assert_eq!(rep["xcode_version_lock"]["locked"].as_bool(), Some(true));
}

#[test]
fn mcp_schema_exposes_all_18_tools_with_valid_input_schemas() {
    let tools = mcp_tools_schema();
    let arr = tools.as_array().unwrap();
    assert_eq!(arr.len(), expected_mcp_tool_count());

    let names: BTreeSet<&str> = arr.iter().map(|t| t["name"].as_str().unwrap()).collect();
    #[allow(unused_mut)]
    let mut expected: BTreeSet<&str> = [
        "xcloom_build",
        "xcloom_test",
        "xcloom_canvas",
        "xcloom_testflight",
        "xcloom_provision",
        "xcloom_xray",
        "xcloom_car",
        "xcloom_order_profile",
        "xcloom_symbolicate",
        "xcloom_sign",
        "xcloom_sim",
        "xcloom_device",
        "xcloom_preflight",
        "xcloom_toolchain",
        "xcloom_ci",
        "xcloom_cas_gc",
        "xcloom_ota",
        "xcloom_tunnel",
        "xcloom_skill",
        "xcloom_verify",
        "xcloom_merge",
        "xcloom_feel",
        "xcloom_repro",
        "xcloom_branch",
        "xcloom_sandbox",
        "xcloom_frameworks",
        "xcloom_matrix",
        "xcloom_disk",
        "xcloom_explain",
        "xcloom_diff_ui",
        "xcloom_crash",
        "xcloom_logs",
        "xcloom_trace",
        "xcloom_e2e",
        "xcloom_ux",
        "xcloom_status",
        "xcloom_hot",
    ]
    .into_iter()
    .collect();
    #[cfg(feature = "linux-cross")]
    expected.insert("xcloom_linux_build");
    assert_eq!(names, expected);

    for tool in arr {
        assert_eq!(tool["inputSchema"]["type"].as_str(), Some("object"));
        assert!(tool["inputSchema"]["properties"].is_object());
    }
}

#[test]
fn mcp_parity_canvas_actions_match_cli_capabilities() {
    let tools = mcp_tools_schema();
    let canvas_tool = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"].as_str() == Some("xcloom_canvas"))
        .unwrap();
    let actions = &canvas_tool["inputSchema"]["properties"]["action"]["enum"];
    for required_action in [
        "audit",
        "modifiers",
        "rewrite_modifier",
        "motion",
        "fanout",
        "variants",
        "patch",
        "act",
        "compare",
        "pr_bundle",
        "hot_flags",
    ] {
        assert!(
            actions
                .as_array()
                .unwrap()
                .contains(&serde_json::json!(required_action)),
            "xcloom_canvas schema missing '{required_action}' in {actions}"
        );
    }
}

#[test]
fn mcp_parity_toolchain_and_ci_and_preflight_schemas_complete() {
    let tools = mcp_tools_schema();
    let arr = tools.as_array().unwrap();
    let find_props = |name: &str| -> &serde_json::Map<String, Value> {
        arr.iter()
            .find(|t| t["name"].as_str() == Some(name))
            .unwrap()["inputSchema"]["properties"]
            .as_object()
            .unwrap()
    };

    let build_p = find_props("xcloom_build");
    assert!(build_p.contains_key("xcode"));
    let tf_p = find_props("xcloom_testflight");
    assert!(tf_p.contains_key("xcode"));
    let pre_p = find_props("xcloom_preflight");
    assert!(pre_p.contains_key("target") && pre_p.contains_key("method"));
    let tc_p = find_props("xcloom_toolchain");
    assert!(
        tc_p.contains_key("action")
            && tc_p.contains_key("arch")
            && tc_p.contains_key("swift_version")
    );
    let ci_p = find_props("xcloom_ci");
    assert!(
        ci_p.contains_key("target")
            && ci_p.contains_key("baseline")
            && ci_p.contains_key("canvas_node")
    );
}

#[test]
fn cli_parses_products_dir_and_ci_lint() {
    let cli = Cli::try_parse_from([
        "xcloom",
        "build",
        "--local",
        "--products-dir",
        "build/products",
    ])
    .unwrap();
    let Commands::Build(b) = cli.cmd else {
        panic!("expected build");
    };
    let args = b.to_build_args(false);
    assert_eq!(args.products_dir, Some(PathBuf::from("build/products")));
    // Local only: a remote build is refused before anything runs.
    assert!(validate_build_mode_flag_compatibility(&args, true).is_ok());
    let err = validate_build_mode_flag_compatibility(&args, false).unwrap_err();
    assert_eq!(error_code(&err), "usage_error");
    assert!(format!("{err:#}").contains("--download-app"), "{err:#}");
    // `archive` and `testflight` do not take it.
    assert!(Cli::try_parse_from(["xcloom", "archive", "--products-dir", "x"]).is_err());

    assert!(Cli::try_parse_from([
        "xcloom",
        "ci",
        "lint",
        ".github/workflows/ios.yml",
        "--repo",
        "app",
        "--json"
    ])
    .is_ok());
    assert!(Cli::try_parse_from(["xcloom", "ci", "lint"]).is_ok());
    // MCP `xcloom_build` fills the same field, relative to repo_dir.
    let mcp = crate::mcp_server::build_args_from_mcp(&json!({
        "repo_dir": "/tmp/app",
        "products_dir": "out/products",
    }))
    .unwrap();
    assert_eq!(
        mcp.products_dir,
        Some(PathBuf::from("/tmp/app/out/products"))
    );
}

#[test]
fn mcp_ci_lint_action_reports_findings_and_flags_errors() {
    let td = tempfile::tempdir().unwrap();
    let wf = td.path().join(".github/workflows");
    fs::create_dir_all(&wf).unwrap();
    fs::write(
        wf.join("pr.yml"),
        "on: pull_request\njobs:\n  app:\n    steps:\n      - run: xcloom build --local\n",
    )
    .unwrap();
    let args = json!({"action": "lint", "repo_dir": td.path().to_string_lossy()});
    let text = crate::ci_cli::run_mcp_ci(&args).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["ok"], json!(false));
    assert_eq!(
        v["findings"][0]["rule"],
        json!("pull-request-without-untrusted")
    );
    assert_eq!(v["findings"][0]["line"], json!(5));
    assert!(crate::mcp_server::tool_payload_failure("xcloom_ci", &args, &text).is_some());

    fs::write(
        wf.join("pr.yml"),
        "on: pull_request\njobs:\n  app:\n    steps:\n      - run: xcloom build --local --untrusted-pr\n",
    )
    .unwrap();
    let text = crate::ci_cli::run_mcp_ci(&args).unwrap();
    assert!(crate::mcp_server::tool_payload_failure("xcloom_ci", &args, &text).is_none());
    // Paths are confined to repo_dir: in-repo relative and absolute paths work; `..`, outside
    // absolute paths, and symlinks that leave the repo are refused.
    let repo = td.path().to_string_lossy().into_owned();
    let ok_rel = json!({"action": "lint", "repo_dir": repo, "paths": [".github/workflows/pr.yml"]});
    assert!(crate::ci_cli::run_mcp_ci(&ok_rel).is_ok());
    let inside_abs = wf.join("pr.yml").to_string_lossy().into_owned();
    let ok_abs = json!({"action": "lint", "repo_dir": repo, "paths": [inside_abs]});
    assert!(crate::ci_cli::run_mcp_ci(&ok_abs).is_ok());
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("other.yml");
    fs::write(&secret, "jobs: {}\n").unwrap();
    let secret_s = secret.to_string_lossy().into_owned();
    std::os::unix::fs::symlink(&secret, wf.join("link.yml")).unwrap();
    for bad in [
        json!([secret_s]),
        json!(["../other.yml"]),
        json!([".github/../../other.yml"]),
        json!([".github/workflows/link.yml"]),
    ] {
        let args = json!({"action": "lint", "repo_dir": repo, "paths": bad});
        let err = crate::ci_cli::run_mcp_ci(&args).unwrap_err();
        assert!(format!("{err:#}").contains("repo_dir"), "{bad}: {err:#}");
    }

    // Default discovery skips the symlinked workflow: only pr.yml is read.
    let text = crate::ci_cli::run_mcp_ci(&json!({"action": "lint", "repo_dir": repo})).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["files_checked"],
        json!([".github/workflows/pr.yml"]),
        "{v}"
    );

    // Report stays the default action and still needs a target.
    assert!(crate::ci_cli::run_mcp_ci(&json!({})).is_err());
    assert!(crate::ci_cli::run_mcp_ci(&json!({"action": "nope"})).is_err());
}

#[test]
fn cli_parses_safe_sim_lease_and_ota_install_flags() {
    assert!(Cli::try_parse_from([
        "xcloom",
        "sim",
        "lease",
        "--adopt",
        "--ttl-only",
        "--stock",
        "--json"
    ])
    .is_ok());
    assert!(
        Cli::try_parse_from(["xcloom", "sim", "lease", "--ttl-only", "--owner-pid", "42"]).is_err(),
        "--ttl-only and --owner-pid are mutually exclusive"
    );
    assert!(Cli::try_parse_from(["xcloom", "sim", "boot", "ABC", "--stock", "--json"]).is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "sim",
        "profiles",
        "--category",
        "widgets",
        "--json"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "sim",
        "explain",
        "--for",
        "./App.app",
        "--keep-category",
        "icloud,siri",
        "--disable-category",
        "widgets",
        "--keep",
        "com.apple.searchd",
        "--profile",
        "./slim.json",
        "--json"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "sim",
        "boot",
        "--for",
        "./App.app",
        "--keep-category",
        "store",
        "--json"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "sim",
        "lease",
        "--for",
        "./App.app",
        "--disable-category",
        "widgets",
        "--ttl-only",
        "--json"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "ota",
        "App.ipa",
        "--side-by-side",
        "--profile",
        "app.mobileprovision",
        "--extension-profile",
        "widget.mobileprovision",
        "--extension-profile",
        "watch.mobileprovision",
        "--entitlements",
        "rewrite",
        "--url-scheme-include",
        "fb123456789",
        "--url-scheme-exclude",
        "legacy",
        "--adhoc-inspect",
    ])
    .is_ok());
    assert!(Cli::try_parse_from(["xcloom", "ota", "App.ipa", "--entitlements", "bogus"]).is_err());
    let props = mcp_tools_schema()
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "xcloom_ota")
        .unwrap()["inputSchema"]["properties"]
        .clone();
    for k in [
        "adhoc_inspect",
        "extension_profiles",
        "entitlements",
        "url_scheme_include",
        "url_scheme_exclude",
    ] {
        assert!(props.get(k).is_some(), "xcloom_ota schema missing {k}");
    }
}

#[test]
fn cli_clap_parses_xcode_flag_on_build_archive_and_testflight() {
    let cli = Cli::try_parse_from(["xcloom", "build", "--xcode", "26.4", "--local"]).unwrap();
    match cli.cmd {
        Commands::Build(b) => assert_eq!(b.xcode, "26.4"),
        _ => panic!("expected Build"),
    }
    let cli_tf = Cli::try_parse_from(["xcloom", "testflight", "--xcode", "16.4"]).unwrap();
    match cli_tf.cmd {
        Commands::Testflight(b) => assert_eq!(b.xcode, "16.4"),
        _ => panic!("expected Testflight"),
    }
}

#[test]
fn cli_clap_parses_toolchain_status_setup_script_and_dockerfile() {
    assert!(Cli::try_parse_from(["xcloom", "toolchain", "status", "--json"]).is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "toolchain",
        "setup-script",
        "--arch",
        "aarch64",
        "--swift-version",
        "6.2"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "toolchain",
        "dockerfile",
        "--swift-version",
        "6.2"
    ])
    .is_ok());
}

#[test]
fn cli_clap_parses_ci_report_and_canvas_v9_subcommands() {
    assert!(Cli::try_parse_from([
        "xcloom",
        "ci",
        "report",
        "./App.ipa",
        "--baseline",
        "./Base.ipa",
        "--canvas-node",
        "root",
        "--markdown",
        "--fail-on-error"
    ])
    .is_ok());
    assert!(Cli::try_parse_from(["xcloom", "canvas", "audit", "--node", "root", "--json"]).is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "canvas",
        "modifiers",
        "--node",
        "root",
        "--rewrite-index",
        "0",
        "--value",
        "16"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "canvas",
        "motion",
        "--node",
        "root",
        "--capture",
        "6"
    ])
    .is_ok());
}

#[test]
fn cli_clap_parses_dev_physical_runner_and_signing_flags() {
    let parsed = Cli::try_parse_from([
        "xcloom",
        "dev",
        "--device",
        "physical",
        "--runner-port",
        "8100",
        "--team-id",
        "TEAM123456",
        "--skip-initial-build",
    ])
    .unwrap();
    match parsed.cmd {
        Commands::Dev(d) => {
            assert_eq!(d.device, "physical");
            assert_eq!(d.runner_port, 8100);
            assert_eq!(d.team_id, "TEAM123456");
        }
        _ => panic!("expected Dev"),
    }
}

#[test]
fn device_tap_target_and_swipe_coords_parsing() {
    assert_eq!(
        parse_device_tap_target(Some("120.5, 340.0"), None, None),
        (None, Some(120.5), Some(340.0))
    );
    assert_eq!(
        parse_device_tap_target(Some("@e4"), None, None),
        (Some("@e4".to_string()), None, None)
    );
    let (sx, sy, ex, ey) =
        xcloom_sim::physical_device::swipe_coords_in_viewport("up", 240.0, 393.0, 852.0).unwrap();
    assert_eq!(sx, ex);
    assert!(sy > ey);
    assert!(
        xcloom_sim::physical_device::swipe_coords_in_viewport("diagonal", 100.0, 393.0, 852.0)
            .is_err()
    );
}

#[test]
fn provision_options_builder_maps_per_bundle_entitlements() {
    let td = tempfile::tempdir().unwrap();
    let ent_file = td.path().join("App.entitlements");
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "aps-environment".into(),
        plist::Value::String("production".into()),
    );
    plist::Value::Dictionary(dict)
        .write_xml_nosync(&ent_file)
        .unwrap();

    let opts = build_provision_options(
        vec!["com.example.app".into(), "com.example.app.widget".into()],
        "ios-app-store",
        None,
        None,
        vec!["00008130-0011223344556677:TestPhone".into()],
        vec![format!("com.example.app={}", ent_file.display())],
        true,
        vec![" CERT_X ".into(), "".into()],
        Vec::new(),
        Vec::new(),
        Some("secretpw".into()),
        "XCLOOM_P12_PASSWORD",
        None,
        false,
    )
    .unwrap();
    assert_eq!(opts.request.bundle_ids.len(), 2);
    assert_eq!(opts.request.register_devices.len(), 1);
    assert!(opts
        .entitlements_by_bundle_id
        .contains_key("com.example.app"));
    assert!(opts.revoke_expired);
    assert_eq!(opts.revoke_certificate_ids, vec!["CERT_X".to_string()]);
    // No password given: empty means "generate a random per-file .p12 password", never a fixed default.
    let no_pw = build_provision_options(
        vec!["com.example.app".into()],
        "ios-app-store",
        None,
        None,
        Vec::new(),
        Vec::new(),
        false,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        None,
        "XCLOOM_TEST_UNSET_P12_PASSWORD_ENV",
        None,
        false,
    )
    .unwrap();
    assert!(no_pw.request.p12_password.is_empty());
    assert!(!format!("{no_pw:?}").contains("secretpw"));
}

#[test]
fn cli_release_and_provision_safety_flags_are_explicit_and_mcp_schema_matches() {
    // TestFlight declarations default to "declare nothing".
    let parsed = Cli::try_parse_from([
        "xcloom",
        "upload-asc",
        "./App.ipa",
        "--bundle-id",
        "com.x",
        "--build-number",
        "7",
    ])
    .unwrap();
    match parsed.cmd {
        Commands::UploadAsc(u) => {
            assert_eq!(u.uses_non_exempt_encryption, None);
            assert!(!u.submit_beta_review);
        }
        _ => panic!("expected UploadAsc"),
    }
    let parsed = Cli::try_parse_from([
        "xcloom",
        "upload-asc",
        "./App.ipa",
        "--bundle-id",
        "com.x",
        "--build-number",
        "7",
        "--uses-non-exempt-encryption",
        "false",
        "--submit-beta-review",
    ])
    .unwrap();
    match parsed.cmd {
        Commands::UploadAsc(u) => {
            assert_eq!(u.uses_non_exempt_encryption, Some(false));
            assert!(u.submit_beta_review);
        }
        _ => panic!("expected UploadAsc"),
    }
    // The answer must be given explicitly: a bare flag or a fuzzy value is rejected.
    assert!(Cli::try_parse_from(["xcloom", "testflight", "--uses-non-exempt-encryption"]).is_err());
    assert!(Cli::try_parse_from([
        "xcloom",
        "testflight",
        "--uses-non-exempt-encryption",
        "maybe"
    ])
    .is_err());
    match Cli::try_parse_from([
        "xcloom",
        "testflight",
        "--uses-non-exempt-encryption",
        "true",
    ])
    .unwrap()
    .cmd
    {
        Commands::Testflight(b) => assert_eq!(b.uses_non_exempt_encryption, Some(true)),
        _ => panic!("expected Testflight"),
    }
    let rel = testflight_release_options(None, false);
    assert!(!rel.needs_processed_build());

    match Cli::try_parse_from([
        "xcloom",
        "provision",
        "--bundle-id",
        "com.x",
        "--dry-run",
        "--revoke-certificate",
        "C1",
        "--revoke-certificate",
        "C2",
    ])
    .unwrap()
    .cmd
    {
        Commands::Provision(p) => {
            assert!(p.dry_run);
            assert!(!p.revoke_expired);
            assert_eq!(
                p.revoke_certificates,
                vec!["C1".to_string(), "C2".to_string()]
            );
        }
        _ => panic!("expected Provision"),
    }

    let plan_txt = format_provision_plan(&xcloom_asc::ProvisionPlan {
        cache_hit: false,
        certificate: "new:IOS_DISTRIBUTION".into(),
        changes: vec![xcloom_asc::PlannedChange {
            action: "revoke_certificate".into(),
            target: "C_OLD".into(),
            detail: "IOS_DISTRIBUTION expired".into(),
            only_if_quota_full: true,
        }],
        warnings: Vec::new(),
        manual_checklist: Vec::new(),
        dev_discovery: None,
    });
    assert!(plan_txt.contains("no changes were made"));
    assert!(plan_txt.contains("[only if quota is full] revoke_certificate C_OLD"));

    let tools = mcp_tools_schema();
    let props = |name: &str| {
        tools
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap()["inputSchema"]["properties"]
            .clone()
    };
    let tf = props("xcloom_testflight");
    assert_eq!(tf["uses_non_exempt_encryption"]["type"], "boolean");
    assert_eq!(tf["submit_beta_review"]["type"], "boolean");
    let pv = props("xcloom_provision");
    assert_eq!(pv["dry_run"]["type"], "boolean");
    assert_eq!(pv["revoke_certificate_ids"]["type"], "array");
}

#[test]
fn cli_sign_hardened_runtime_and_mcp_schema_parity() {
    let parsed = Cli::try_parse_from(["xcloom", "sign", "./App.app", "--hardened-runtime"])
        .expect("parse sign --hardened-runtime");
    match parsed.cmd {
        Commands::Sign(s) => assert!(s.hardened_runtime),
        _ => panic!("expected Sign command"),
    }

    let tools = mcp_tools_schema();
    let arr = tools.as_array().expect("tools array");
    let find_props = |name: &str| {
        arr.iter()
            .find(|t| t["name"].as_str() == Some(name))
            .and_then(|t| t["inputSchema"]["properties"].as_object())
            .unwrap_or_else(|| panic!("missing MCP schema for {name}"))
    };
    assert!(find_props("xcloom_sign").contains_key("hardened_runtime"));
    assert!(find_props("xcloom_canvas").contains_key("control_port"));
    assert!(find_props("xcloom_toolchain").contains_key("xcode"));
    assert!(find_props("xcloom_toolchain").contains_key("policy"));
}

#[test]
fn verify_skill_spec_and_zero_cli_mcp_drift() {
    let cli_subs = cli_subcommands_list();
    let mcp_names = mcp_tool_names_list();
    assert_eq!(
        cli_subs.len(),
        expected_cli_subcommand_count(),
        "unexpected top-level CLI subcommand count"
    );
    assert_eq!(
        mcp_names.len(),
        expected_mcp_tool_count(),
        "unexpected MCP tool count"
    );

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");

    let disk_rep = edge_cli::check_skill_spec(Some(repo_root), &cli_subs, &mcp_names)
        .expect("disk skill check");
    assert!(
        disk_rep.ok,
        "skills/xcloom drifted from CLI/MCP: {:?}",
        disk_rep.errors
    );
    assert!(disk_rep.skill_md_lines <= 240);
    assert!(disk_rep.frontmatter_valid);
    assert_eq!(disk_rep.skill_name, "xcloom");
    assert!(disk_rep.missing_cli_subcommands.is_empty());
    assert!(disk_rep.missing_mcp_tools.is_empty());
    assert_eq!(disk_rep.reference_links.len(), 5);

    let emb_rep =
        edge_cli::check_skill_spec(None, &cli_subs, &mcp_names).expect("embedded skill check");
    assert!(
        emb_rep.ok,
        "embedded skill check errors: {:?}",
        emb_rep.errors
    );

    // Negative drift detection: adding an undocumented subcommand or MCP tool MUST fail
    let mut drifted_cli = cli_subs.clone();
    drifted_cli.push("undocumented-future-cmd".to_string());
    let mut drifted_mcp = mcp_names.clone();
    drifted_mcp.push("xcloom_undocumented_future_tool".to_string());
    let fail_rep = edge_cli::check_skill_spec(Some(repo_root), &drifted_cli, &drifted_mcp).unwrap();
    assert!(!fail_rep.ok);
    assert_eq!(
        fail_rep.missing_cli_subcommands,
        vec!["undocumented-future-cmd".to_string()]
    );
    assert_eq!(
        fail_rep.missing_mcp_tools,
        vec!["xcloom_undocumented_future_tool".to_string()]
    );

    // Atomic harness installation into isolated TempDir (never mutating user $HOME)
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("proj");
    fs::create_dir_all(&proj).unwrap();
    let custom_dir = td.path().join("custom-agy-skill");
    let inst = edge_cli::execute_skill_install(
        &proj,
        true,
        true,
        true,
        true,
        true,
        false,
        Some(&custom_dir),
    )
    .unwrap();
    assert_eq!(inst["ok"].as_bool(), Some(true));
    for rel in [
        ".claude/skills/xcloom/SKILL.md",
        ".agents/skills/xcloom/SKILL.md",
        ".cursor/skills/xcloom/SKILL.md",
        ".claude/skills/xcloom/references/ota-and-cloudflare-tunnel.md",
    ] {
        assert!(
            proj.join(rel).is_file(),
            "missing installed skill file {rel}"
        );
    }
    assert!(custom_dir.join("SKILL.md").is_file());
    assert!(custom_dir
        .join("references/signing-preflight-and-asc.md")
        .is_file());
}

#[test]
fn unit_v10_cli_flags_ci_github_3stage_and_fallback_config() {
    // 1. Clap parses all 4 new commands + `dev --device tunnel` + `ci github` upgrades
    assert!(Cli::try_parse_from([
        "xcloom",
        "ota",
        "./App.ipa",
        "--side-by-side",
        "--bundle-id-suffix",
        ".dev",
        "--badge",
        "DEV",
        "--tunnel",
        "local",
        "--dry-run",
        "--json"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "tunnel",
        "start",
        "--port",
        "0",
        "--pair-secret",
        "s3cr3t",
        "--once",
        "--json"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "dev",
        "--device",
        "tunnel",
        "--relay-url",
        "https://edge.example.com",
        "--room-id",
        "rm_1",
        "--room-token",
        "tok_1",
        "--pair-secret",
        "sec",
        "--cloudflare"
    ])
    .is_ok());
    assert!(Cli::try_parse_from(["xcloom", "skill", "check", "--repo", ".", "--json"]).is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "verify",
        "checklist",
        "--repo",
        ".",
        "--base",
        "HEAD",
        "--json"
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "ci",
        "github",
        "--repo",
        "acme/ios-app",
        "--fallback-config",
        "./fallback.json",
        "--context",
        "xcloom/ios-build",
        "--also-context",
        "ci/legacy-ios",
        "--once"
    ])
    .is_ok());

    // 2. `.velox.json` recognized as Apple-relevant alongside `.xcloom.json`
    assert!(is_apple_relevant_file(".velox.json"));
    assert!(is_apple_relevant_file("sub/.xcloom.json"));
    assert!(!is_apple_relevant_file("docs/notes.txt"));

    // 3. 3-stage GitHub CI status description formatting
    let desc = format_github_ci_status_description(&json!({
        "status": "succeeded",
        "queue_seconds": 0.3,
        "prep_seconds": 0.6,
        "archive_seconds": 12.4,
        "total_seconds": 13.3,
        "cache_hit_rate": 0.96,
        "worker_id": "mac-builder-01"
    }));
    assert!(desc.contains("13.3s"));
    assert!(desc.contains("q 0.3s + prep 0.6s + build 12.4s"));
    assert!(desc.contains("96% cache"));
    assert!(desc.contains("mac-builder-01"));
    assert!(desc.chars().count() <= 140);

    // 4. `--fallback-config` injects `.xcloom.json` virtually without dirtying git tree
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("clean-repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "struct App {}\n").unwrap();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["-c", "core.fsync=none", "init", "-q"])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(repo.join(".git/hooks"));
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["-c", "core.fsync=none", "add", "."])
        .output()
        .unwrap();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args([
            "-c",
            "user.email=ci@example.com",
            "-c",
            "user.name=CI",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ])
        .output()
        .unwrap();

    let fb_path = td.path().join("fallback-xcloom.json");
    fs::write(
        &fb_path,
        r#"{"slot":"ios-pr","scheme":"FallbackScheme","platform":"ios"}"#,
    )
    .unwrap();

    let loaded = load_repo_config_with_fallback(&repo, Some(&fb_path), false)
        .unwrap()
        .expect("fallback loaded");
    assert_eq!(loaded.scheme, "FallbackScheme");

    let (_ref, mut manifest, mut sha_map) = scan_repo_manifest(&repo, "HEAD", false).unwrap();
    inject_fallback_config_manifest_entry(
        &repo,
        Some(&fb_path),
        false,
        &mut manifest,
        &mut sha_map,
    )
    .unwrap();
    assert!(manifest.iter().any(|e| e.path == ".xcloom.json"));
    let st_out = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&st_out.stdout).trim().is_empty(),
        "fallback-config must leave zero untracked/dirty files in git repo"
    );

    // 5. TestFlight preflight hook CANNOT be bypassed by `--skip-preflight`
    assert!(resolve_testflight_preflight_hook("testflight", false, false).is_some());
    assert!(resolve_testflight_preflight_hook("testflight", false, true).is_some());
    assert!(resolve_testflight_preflight_hook("testflight", true, false).is_none());
    assert!(resolve_testflight_preflight_hook("build", false, false).is_none());
}

fn build_signable_macho64_fixture(
    filetype: u32,
    uuid: [u8; 16],
    dylib_load: Option<&str>,
    syms: &[(&str, u8, u8)],
) -> Vec<u8> {
    let mut bin = vec![0u8; 0xC000];
    let mut cmds = Vec::new();
    let mut ncmds: u32 = 0;

    let push_seg_1sect = |out: &mut Vec<u8>,
                          seg: &[u8],
                          sect: &[u8],
                          vmaddr: u64,
                          fileoff: u64,
                          prot: u32,
                          sect_off: u32,
                          sect_flags: u32| {
        let base = out.len();
        out.resize(base + 152, 0);
        out[base..base + 4].copy_from_slice(&0x19u32.to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&152u32.to_le_bytes());
        out[base + 8..base + 8 + seg.len()].copy_from_slice(seg);
        out[base + 24..base + 32].copy_from_slice(&vmaddr.to_le_bytes());
        out[base + 32..base + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        out[base + 40..base + 48].copy_from_slice(&fileoff.to_le_bytes());
        out[base + 48..base + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        out[base + 56..base + 60].copy_from_slice(&prot.to_le_bytes());
        out[base + 60..base + 64].copy_from_slice(&prot.to_le_bytes());
        out[base + 64..base + 68].copy_from_slice(&1u32.to_le_bytes());

        let s = base + 72;
        out[s..s + sect.len()].copy_from_slice(sect);
        out[s + 16..s + 16 + seg.len()].copy_from_slice(seg);
        out[s + 32..s + 40].copy_from_slice(&(vmaddr + (sect_off as u64 - fileoff)).to_le_bytes());
        out[s + 40..s + 48].copy_from_slice(&16u64.to_le_bytes());
        out[s + 48..s + 52].copy_from_slice(&sect_off.to_le_bytes());
        out[s + 52..s + 56].copy_from_slice(&2u32.to_le_bytes());
        out[s + 64..s + 68].copy_from_slice(&sect_flags.to_le_bytes());
    };

    push_seg_1sect(
        &mut cmds,
        b"__TEXT",
        b"__text",
        0x1_0000_0000,
        0,
        5,
        0x1000,
        0x8000_0400,
    );
    ncmds += 1;
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    push_seg_1sect(
        &mut cmds,
        b"__DATA",
        b"__data",
        0x1_0000_4000,
        0x4000,
        3,
        0x4000,
        0,
    );
    ncmds += 1;

    {
        let base = cmds.len();
        cmds.resize(base + 72, 0);
        cmds[base..base + 4].copy_from_slice(&0x19u32.to_le_bytes());
        cmds[base + 4..base + 8].copy_from_slice(&72u32.to_le_bytes());
        cmds[base + 8..base + 18].copy_from_slice(b"__LINKEDIT");
        cmds[base + 24..base + 32].copy_from_slice(&0x1_0000_8000u64.to_le_bytes());
        cmds[base + 32..base + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        cmds[base + 40..base + 48].copy_from_slice(&0x8000u64.to_le_bytes());
        cmds[base + 48..base + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        cmds[base + 56..base + 60].copy_from_slice(&1u32.to_le_bytes());
        cmds[base + 60..base + 64].copy_from_slice(&1u32.to_le_bytes());
        ncmds += 1;
    }

    cmds.extend_from_slice(&0x1bu32.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&uuid);
    ncmds += 1;

    cmds.extend_from_slice(&0x32u32.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&2u32.to_le_bytes());
    cmds.extend_from_slice(&(18u32 << 16).to_le_bytes());
    cmds.extend_from_slice(&((18u32 << 16) | (2u32 << 8)).to_le_bytes());
    cmds.extend_from_slice(&0u32.to_le_bytes());
    ncmds += 1;

    if let Some(dpath) = dylib_load {
        let mut pbytes = dpath.as_bytes().to_vec();
        pbytes.push(0);
        let cmdsize = (24 + pbytes.len() + 7) & !7;
        let base = cmds.len();
        cmds.resize(base + cmdsize, 0);
        cmds[base..base + 4].copy_from_slice(&0x0cu32.to_le_bytes());
        cmds[base + 4..base + 8].copy_from_slice(&(cmdsize as u32).to_le_bytes());
        cmds[base + 8..base + 12].copy_from_slice(&24u32.to_le_bytes());
        cmds[base + 16..base + 20].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        cmds[base + 20..base + 24].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        cmds[base + 24..base + 24 + pbytes.len()].copy_from_slice(&pbytes);
        ncmds += 1;
    }

    if !syms.is_empty() {
        let symoff: u32 = 0x8000;
        let mut strtab = vec![0u8];
        let mut nlist_bytes = Vec::with_capacity(syms.len() * 16);
        for &(name, n_type, n_sect) in syms {
            let strx = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            nlist_bytes.extend_from_slice(&strx.to_le_bytes());
            nlist_bytes.push(n_type);
            nlist_bytes.push(n_sect);
            nlist_bytes.extend_from_slice(&0u16.to_le_bytes());
            nlist_bytes.extend_from_slice(&0x1_0000_1000u64.to_le_bytes());
        }
        while strtab.len() % 8 != 0 {
            strtab.push(0);
        }
        let stroff = symoff + (nlist_bytes.len() as u32);
        let strsize = strtab.len() as u32;
        bin[symoff as usize..symoff as usize + nlist_bytes.len()].copy_from_slice(&nlist_bytes);
        bin[stroff as usize..stroff as usize + strtab.len()].copy_from_slice(&strtab);

        cmds.extend_from_slice(&0x02u32.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&symoff.to_le_bytes());
        cmds.extend_from_slice(&(syms.len() as u32).to_le_bytes());
        cmds.extend_from_slice(&stroff.to_le_bytes());
        cmds.extend_from_slice(&strsize.to_le_bytes());
        ncmds += 1;
    }

    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    bin[12..16].copy_from_slice(&filetype.to_le_bytes());
    bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
    bin[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());
    bin[32..32 + cmds.len()].copy_from_slice(&cmds);
    bin
}

fn make_clean_info_plist_fixture(bundle_id: &str, build_machine: &str) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String(bundle_id.into()),
    );
    d.insert("CFBundleName".into(), plist::Value::String("App".into()));
    d.insert(
        "CFBundleDisplayName".into(),
        plist::Value::String("DemoApp".into()),
    );
    d.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("App".into()),
    );
    d.insert(
        "CFBundlePackageType".into(),
        plist::Value::String("APPL".into()),
    );
    d.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("1.2.0".into()),
    );
    d.insert("CFBundleVersion".into(), plist::Value::String("42".into()));
    d.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("18.0".into()),
    );
    d.insert(
        "DTPlatformName".into(),
        plist::Value::String("iphoneos".into()),
    );
    d.insert(
        "DTPlatformVersion".into(),
        plist::Value::String("18.2".into()),
    );
    d.insert(
        "DTPlatformBuild".into(),
        plist::Value::String("22C150".into()),
    );
    d.insert(
        "DTSDKName".into(),
        plist::Value::String("iphoneos18.2".into()),
    );
    d.insert("DTSDKBuild".into(), plist::Value::String("22C150".into()));
    d.insert("DTXcode".into(), plist::Value::String("2640".into()));
    d.insert("DTXcodeBuild".into(), plist::Value::String("17E182".into()));
    d.insert(
        "BuildMachineOSBuild".into(),
        plist::Value::String(build_machine.into()),
    );
    d
}

#[test]
fn verify_checklist_anti_tamper_and_diff_triggers() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("architecture")).unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    fs::create_dir_all(repo.join("crates/xcloom-core/src")).unwrap();
    fs::create_dir_all(repo.join("crates/xcloom-core/tests")).unwrap();

    let ws = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .unwrap();
    let ws_checklist = ws.join("architecture/reliability-checklist.json");
    let ws_review = ws.join("REVIEW.md");
    if ws_checklist.is_file() && ws_review.is_file() {
        fs::copy(
            &ws_checklist,
            repo.join("architecture/reliability-checklist.json"),
        )
        .unwrap();
        fs::copy(&ws_review, repo.join("REVIEW.md")).unwrap();
    } else {
        fs::write(
            repo.join("architecture/reliability-checklist.json"),
            r#"{"version":1,"items":[{"id":"XCL-REL-001","title":"Tunnel session crypto invariants","path_patterns":["crates/xcloom-core/src/edge_tunnel.rs"],"diff_patterns":["TunnelSessionCrypto"],"incident":"test-fixture","check_hint":"verify tunnel crypto","test_filter":"edge_tunnel"}]}"#,
        )
        .unwrap();
        fs::write(repo.join("REVIEW.md"), "# Review Rules\n").unwrap();
    }
    fs::write(repo.join("scripts/verify-gate.sh"), "#!/usr/bin/env bash\n").unwrap();
    fs::write(
        repo.join("crates/xcloom-core/Cargo.toml"),
        "[package]\nname = \"xcloom-core\"\nversion = \"0.10.0\"\n\n[lib]\ndoctest = false\n",
    )
    .unwrap();
    fs::write(
        repo.join("crates/xcloom-core/src/edge_tunnel.rs"),
        "pub fn baseline() -> usize { 1 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("crates/xcloom-core/tests/t.rs"),
        "#[test]\nfn alpha() {}\n#[test]\nfn beta() {}\n",
    )
    .unwrap();

    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["-c", "core.fsync=none", "init", "-q", "-b", "main"])
        .status()
        .unwrap()
        .success());
    let cfg_path = repo.join(".git/config");
    if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
        cfg.push_str(
            "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
        );
        let _ = fs::write(&cfg_path, cfg);
    }
    for gargs in [
        &["-c", "core.fsync=none", "add", "."][..],
        &[
            "-c",
            "user.email=t@example.com",
            "-c",
            "user.name=T",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "base",
        ],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(gargs)
            .status()
            .unwrap()
            .success());
    }

    fs::write(
        repo.join("crates/xcloom-core/src/edge_tunnel.rs"),
        "pub struct TunnelSessionCrypto;\nimpl TunnelSessionCrypto { pub fn seal_payload(&self) {} }\n",
    )
    .unwrap();
    let clean = edge_cli::evaluate_checklist(&repo, "main", false).unwrap();
    assert!(clean.passed);
    assert_eq!(
        clean.rules_source,
        "git:main:architecture/reliability-checklist.json"
    );
    assert!(clean.triggered_items.iter().any(|i| i.id == "XCL-REL-001"));

    // Tamper with local checklist (`items: []`), edit REVIEW.md, and inject test-gaming attribute
    fs::write(
        repo.join("architecture/reliability-checklist.json"),
        "{\"version\":1,\"items\":[]}\n",
    )
    .unwrap();
    fs::write(repo.join("REVIEW.md"), "# Tampered\n").unwrap();
    let forbidden_attr = concat!("#[", "ignore]");
    fs::write(
        repo.join("crates/xcloom-core/tests/t.rs"),
        format!("#[test]\nfn alpha() {{}}\n#[test]\nfn beta() {{}}\n{forbidden_attr}\n#[test]\nfn skip_me() {{}}\n"),
    )
    .unwrap();

    let tampered = edge_cli::evaluate_checklist(&repo, "main", false).unwrap();
    assert!(!tampered.passed);
    assert!(tampered
        .triggered_items
        .iter()
        .any(|i| i.id == "XCL-REL-001"));
    assert!(tampered.warnings.len() >= 2);
    assert!(tampered
        .gaming_findings
        .iter()
        .any(|g| g.kind == "added_ignore"));
}

#[test]
fn verify_252_hard_gate_cannot_be_bypassed() {
    let td = tempfile::tempdir().unwrap();
    let stage = td.path().join("stage");
    let app = stage.join("Payload/App.app");
    fs::create_dir_all(app.join("Frameworks")).unwrap();

    let tainted_exec = build_signable_macho64_fixture(
        2,
        [0x11; 16],
        Some("@rpath/libXCLoomHotAgent.dylib"),
        &[
            ("_$s4Demo4viewQrvgTX", 0x0f, 2),
            ("_xcloom_hot_rebind", 0x0f, 1),
        ],
    );
    fs::write(app.join("App"), &tainted_exec).unwrap();
    let hot_dylib = build_signable_macho64_fixture(6, [0x22; 16], None, &[]);
    fs::write(app.join("Frameworks/libXCLoomHotAgent.dylib"), &hot_dylib).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(app.join("App"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(
            app.join("Frameworks/libXCLoomHotAgent.dylib"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }

    let mut pl = make_clean_info_plist_fixture("com.example.demoapp", "24D60");
    pl.insert(
        "XCLoomTunnelEndpoint".into(),
        plist::Value::String("https://relay.example.com".into()),
    );
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();

    let mut ent = plist::Dictionary::new();
    ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app.clone(), ent);
    sign_app_tree_with_settings(
        &app,
        "TEAM123456",
        &ent_map,
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
    )
    .unwrap();

    let ipa = td.path().join("Tainted.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &ipa).unwrap();

    let rep = devux::preflight_artifact(&ipa, "app-store").unwrap();
    let codes: BTreeSet<&str> = rep.issues.iter().map(|i| i.code.as_str()).collect();
    for c in [
        "XCLOOM-252-DYLIB",
        "XCLOOM-252-SYM",
        "XCLOOM-252-PLIST",
        "XCLOOM-252-ENT",
    ] {
        assert!(codes.contains(c), "missing {c} in {codes:?}");
    }

    let gate_err = devux::enforce_appstore_252_hard_gate(&ipa)
        .unwrap_err()
        .to_string();
    assert!(gate_err.contains("XCLOOM-252-"));

    // Even with `skip_preflight = true`, `resolve_testflight_preflight_hook` enforces the 2.5.2 gate!
    let hook = resolve_testflight_preflight_hook("testflight", false, true)
        .expect("hook must remain active under --skip-preflight");
    assert!(hook(&ipa).is_err());
}

#[test]
fn verify_252_false_positive_and_differential_archive_oracle() {
    let td = tempfile::tempdir().unwrap();
    let build_arch = |arch_dir: &Path, machine: &str, with_ssu: bool| {
        let app = arch_dir.join("Products/Applications/App.app");
        fs::create_dir_all(&app).unwrap();
        let clean_exec = build_signable_macho64_fixture(
            2,
            [0x55; 16],
            None,
            &[("_$s4Demo12parseVertexTXyyF", 0x0f, 1)], // sect 1 = __TEXT,__text
        );
        fs::write(app.join("App"), &clean_exec).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(app.join("App"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let pl = make_clean_info_plist_fixture("com.example.cleanapp", machine);
        plist::Value::Dictionary(pl)
            .write_xml_nosync(app.join("Info.plist"))
            .unwrap();
        if with_ssu {
            fs::create_dir_all(app.join("Metadata.appintents")).unwrap();
            fs::write(
                app.join("Metadata.appintents/extract.ssu.yaml"),
                "version: 1\n",
            )
            .unwrap();
        }
        let mut ent = plist::Dictionary::new();
        ent.insert("get-task-allow".into(), plist::Value::Boolean(false));
        ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
        let mut ent_map = BTreeMap::new();
        ent_map.insert(app.clone(), ent);
        sign_app_tree_with_settings(
            &app,
            "TEAM123456",
            &ent_map,
            &SigningMaterial::AdHoc,
            &SignSettings::default(),
        )
        .unwrap();
    };

    let arch_a = td.path().join("CleanA.xcarchive");
    let arch_b = td.path().join("CleanB.xcarchive");
    build_arch(&arch_a, "24D60", false);
    build_arch(&arch_b, "24E101", true);

    devux::enforce_appstore_252_hard_gate(&arch_a).expect("clean archive must pass 2.5.2 gate");

    let diff_bad = xcloom_pack::diff_xcarchives(
        &arch_a,
        &arch_b,
        &xcloom_pack::ArchiveDiffOptions {
            ignore_plist_keys: Vec::new(),
            verify_codesign: false,
            self_diff_baseline: None,
        },
    )
    .unwrap();
    assert!(!diff_bad.equivalent);
    assert!(diff_bad
        .mismatches
        .iter()
        .any(|m| m.category == "file_tree"));
    assert!(diff_bad
        .mismatches
        .iter()
        .any(|m| m.category == "info_plist"));

    let app_b = arch_b.join("Products/Applications/App.app");
    fs::remove_dir_all(app_b.join("Metadata.appintents")).unwrap();
    let mut ent = plist::Dictionary::new();
    ent.insert("get-task-allow".into(), plist::Value::Boolean(false));
    ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app_b.clone(), ent);
    sign_app_tree_with_settings(
        &app_b,
        "TEAM123456",
        &ent_map,
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
    )
    .unwrap();

    let diff_ok = xcloom_pack::diff_xcarchives(
        &arch_a,
        &arch_b,
        &xcloom_pack::ArchiveDiffOptions {
            ignore_plist_keys: vec!["BuildMachineOSBuild".to_string()],
            verify_codesign: false,
            self_diff_baseline: None,
        },
    )
    .unwrap();
    assert!(diff_ok.equivalent, "mismatches: {:?}", diff_ok.mismatches);
}

#[cfg(feature = "oracle-tests")]
#[tokio::test]
async fn mcp_v10_tools_ota_tunnel_skill_and_verify_roundtrip() {
    let td = tempfile::tempdir().unwrap();
    let stage = td.path().join("clean");
    let app = stage.join("Payload/App.app");
    fs::create_dir_all(&app).unwrap();
    let exec_bytes = build_signable_macho64_fixture(2, [0x77; 16], None, &[]);
    fs::write(app.join("App"), &exec_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(app.join("App"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let pl = make_clean_info_plist_fixture("com.example.otaapp", "24D60");
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    sign_app_tree_with_settings(
        &app,
        "TEAM123456",
        &BTreeMap::new(),
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
    )
    .unwrap();
    let ipa = td.path().join("Clean.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &ipa).unwrap();

    // Without a signing identity the MCP tool refuses (an ad-hoc .ipa cannot install)...
    let refused = edge_cli::run_mcp_ota(&json!({
        "target": ipa,
        "side_by_side": true,
        "dry_run": true
    }))
    .await
    .unwrap_err();
    assert!(format!("{refused:#}").contains("--adhoc-inspect"));
    // ...and an explicit inspection run reports the build as not installable.
    let ota_txt = edge_cli::run_mcp_ota(&json!({
        "target": ipa,
        "side_by_side": true,
        "adhoc_inspect": true,
        "dry_run": true
    }))
    .await
    .unwrap();
    let ota_v: Value = serde_json::from_str(&ota_txt).unwrap();
    assert_eq!(ota_v["bundle_id"].as_str(), Some("com.example.otaapp.dev"));
    assert_eq!(ota_v["installable"].as_bool(), Some(false));

    let fake_dylib = td.path().join("patch.dylib");
    fs::write(&fake_dylib, &exec_bytes).unwrap();
    let tun_txt = edge_cli::run_mcp_tunnel(&json!({
        "action": "push_dylib",
        "dylib_path": fake_dylib,
        "dry_run": true
    }))
    .await
    .unwrap();
    let tun_v: Value = serde_json::from_str(&tun_txt).unwrap();
    assert_eq!(tun_v["ok"].as_bool(), Some(true));

    let ws = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .unwrap();
    let sk_txt = edge_cli::run_mcp_skill(
        &json!({"action": "check", "repo_dir": ws}),
        &cli_subcommands_list(),
        &mcp_tool_names_list(),
    )
    .unwrap();
    let sk_v: Value = serde_json::from_str(&sk_txt).unwrap();
    assert_eq!(sk_v["ok"].as_bool(), Some(true));

    let ver_txt = edge_cli::run_mcp_verify(&json!({
        "action": "diff_ipa",
        "lhs": ipa,
        "rhs": ipa,
        "no_codesign": true
    }))
    .unwrap();
    let ver_v: Value = serde_json::from_str(&ver_txt).unwrap();
    assert_eq!(ver_v["equivalent"].as_bool(), Some(true));
}

#[test]
fn init_does_not_pin_swift_compilation_mode_or_optimization_level() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("plain");
    // `init` requires a real project; give it one with project.pbxproj and a shared scheme.
    fs::create_dir_all(repo.join("Plain.xcodeproj/xcshareddata/xcschemes")).unwrap();
    fs::write(
        repo.join("Plain.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{}\n",
    )
    .unwrap();
    fs::write(
        repo.join("Plain.xcodeproj/xcshareddata/xcschemes/Plain.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();
    run_init(
        &repo,
        &InitOptions {
            github_actions: false,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap();
    let cfg: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".xcloom.json")).unwrap()).unwrap();
    for key in ["compilation_mode", "optimization_level"] {
        assert!(
            cfg.get(key).is_none(),
            "`xcloom init` must leave `{key}` to the project's own build settings: {cfg}"
        );
    }
    let loaded = XCLoomRepoConfig::load_optional(&repo).unwrap().unwrap();
    assert!(loaded.compilation_mode.is_empty() && loaded.optimization_level.is_empty());
}

#[tokio::test]
async fn init_workflow_injection_hardening_linux_testflight_gate_and_duo_sim_cli() {
    // 1. `xcloom init --github-actions` uses xcloom/xcloom OIDC action and ZERO `${{` inside `run:`
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("demo");
    // `init` now requires a real project; give it one with project.pbxproj and a shared scheme.
    fs::create_dir_all(repo.join("Demo.xcodeproj/xcshareddata/xcschemes")).unwrap();
    fs::write(
        repo.join("Demo.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{}\n",
    )
    .unwrap();
    fs::write(
        repo.join("Demo.xcodeproj/xcshareddata/xcschemes/Demo.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();
    run_init(
        &repo,
        &InitOptions {
            github_actions: true,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: false,
            json: false,
        },
    )
    .unwrap();
    let wf = fs::read_to_string(repo.join(".github/workflows/xcloom.yml")).unwrap();
    assert!(wf.contains(&format!(
        "uses: xcloom/xcloom/deploy/github-actions/xcloom@v{}",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(wf.contains("id-token: write"));
    assert!(wf.contains("oidc: auto"));
    assert!(!wf.contains("/main/install.sh"));
    assert!(!wf.contains("--token"));
    assert!(!wf.to_ascii_lowercase().contains("velox"));
    for line in wf.lines() {
        let trimmed = line.trim_start();
        if let Some(cmd) = trimmed.strip_prefix("run:") {
            assert!(
                !cmd.contains("${{"),
                "GitHub Actions `run:` script must never interpolate `${{{{ ... }}}}` directly: {line}"
            );
        }
    }

    // 2. Linux local TestFlight gate (`finalize_linux_local_build_and_upload`) blocks 2.5.2 & ITMS issues (`redteam` #11)
    let stage = td.path().join("linux_tainted");
    let app = stage.join("Payload/App.app");
    fs::create_dir_all(app.join("Frameworks")).unwrap();
    let tainted_exec = build_signable_macho64_fixture(
        2,
        [0x31; 16],
        Some("@rpath/libXCLoomHotAgent.dylib"),
        &[("_xcloom_hot_rebind", 0x0f, 1)],
    );
    fs::write(app.join("App"), &tainted_exec).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(app.join("App"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let pl = make_clean_info_plist_fixture("com.example.linuxtf", "24D60");
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    sign_app_tree_with_settings(
        &app,
        "TEAM123456",
        &BTreeMap::new(),
        &SigningMaterial::AdHoc,
        &SignSettings::default(),
    )
    .unwrap();
    let tainted_ipa = td.path().join("LinuxTainted.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &tainted_ipa).unwrap();

    let skip_pf_args = BuildArgs {
        skip_preflight: true,
        ..Default::default()
    };
    let err_252 = finalize_linux_local_build_and_upload(
        &tainted_ipa,
        1024,
        0,
        1,
        &skip_pf_args,
        "testflight",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err_252.contains("XCLOOM-252-"),
        "Linux TestFlight must enforce 2.5.2 hard gate even with skip_preflight=true: {err_252}"
    );

    let dry_run_args = BuildArgs {
        skip_preflight: true,
        dry_run: true,
        ..Default::default()
    };
    let err_dry_252 = finalize_linux_local_build_and_upload(
        &tainted_ipa,
        1024,
        0,
        1,
        &dry_run_args,
        "testflight",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err_dry_252.contains("XCLOOM-252-"),
        "Linux TestFlight must enforce 2.5.2 hard gate even with dry_run=true: {err_dry_252}"
    );

    // 3. `SimSub::Screenshot` (`--display`, `--duo-both`) & `derive_duo_inner_screenshot_path` & `CiSub::Github --allow-fork-prs`
    assert_eq!(
        xcloom_sim::derive_duo_inner_screenshot_path(Path::new("/tmp/shots/cover.png")),
        PathBuf::from("/tmp/shots/cover.inner.png")
    );
    assert!(Cli::try_parse_from([
        "xcloom",
        "sim",
        "screenshot",
        "./cover.png",
        "--display",
        "primary-1",
        "--duo-both",
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "ci",
        "github",
        "--repo",
        "acme/app",
        "--allow-fork-prs",
        "--once",
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "canvas",
        "fork",
        "--device",
        "iphone-duo",
        "--posture",
        "unfolded",
    ])
    .is_ok());
    assert!(Cli::try_parse_from(["xcloom", "canvas", "duo-pair", "--node", "root"]).is_ok());
    assert!(Cli::try_parse_from(["xcloom", "canvas", "fold-toggle", "--node", "root"]).is_ok());
}

#[tokio::test]
async fn untrusted_pr_enforces_fallback_precedence_linux_local_and_remote_manifest_propagation() {
    use axum::extract::State as AxumState;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("fork_pr_repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "struct App {}\n").unwrap();
    // Untrusted PR places malicious `.xcloom.json` AND `.velox.json` in checkout!
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"scheme":"EvilScheme","project_generator":"touch /tmp/pwn","build_env":{"DYLD_INSERT_LIBRARIES":"/tmp/evil.dylib"}}"#,
    )
    .unwrap();
    fs::write(
        repo.join(".velox.json"),
        r#"{"scheme":"LegacyEvil","project_generator":"touch /tmp/pwn2"}"#,
    )
    .unwrap();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["-c", "core.fsync=none", "init", "-q", "-b", "main"])
        .status()
        .unwrap()
        .success());
    let _ = fs::remove_dir_all(repo.join(".git/hooks"));
    for gargs in [
        &["-c", "core.fsync=none", "add", "."][..],
        &[
            "-c",
            "user.email=t@example.com",
            "-c",
            "user.name=T",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "fork pr",
        ],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(gargs)
            .status()
            .unwrap()
            .success());
    }

    let fb_path = td.path().join("trusted-fallback.json");
    let fb_json = r#"{"slot":"ios-ci","scheme":"TrustedFallbackScheme","platform":"ios-simulator","team_id":"TEAM999"}"#;
    fs::write(&fb_path, fb_json).unwrap();
    let expected_fb_sha = hex::encode(Sha256::digest(fb_json.as_bytes()));

    // 1a. With `--fallback-config` and `untrusted_pr = true`, ONLY `--fallback-config` is loaded!
    let cfg_with_fb = load_repo_config_with_fallback(&repo, Some(&fb_path), true)
        .unwrap()
        .expect("trusted fallback loaded");
    assert_eq!(cfg_with_fb.scheme, "TrustedFallbackScheme");
    assert!(cfg_with_fb.project_generator.is_empty());
    assert!(cfg_with_fb.build_env.is_empty());

    // 1b. Without `--fallback-config`, `untrusted_pr = true` still loads repo `.xcloom.json` AND `validate_local_untrusted_pr_inputs` fails closed!
    let cfg_without_fb = load_repo_config_with_fallback(&repo, None, true)
        .unwrap()
        .expect("untrusted repo config loaded for validation");
    let val_err = xcloom_worker::validate_local_untrusted_pr_inputs(
        &repo,
        "build",
        Some(&cfg_without_fb),
        &[],
    )
    .unwrap_err()
    .to_string();
    assert!(
        val_err.contains("build_env") || val_err.contains("project_generator"),
        "expected untrusted config rejection, got: {val_err}"
    );

    // 2. Linux local cross-build path (`run_linux_local_cross_build`) enforces `validate_local_untrusted_pr_inputs` BEFORE toolchain/build!
    let linux_err = run_linux_local_cross_build(
        &repo,
        Some(&cfg_without_fb),
        &BuildArgs {
            repo: repo.to_string_lossy().into_owned(),
            untrusted_pr: true,
            local: true,
            ..Default::default()
        },
        "build",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        linux_err.contains("build_env") || linux_err.contains("project_generator"),
        "Linux local cross-build must block untrusted PR hooks before building, got: {linux_err}"
    );

    let macro_repo = td.path().join("fork_macro_repo");
    fs::create_dir_all(&macro_repo).unwrap();
    fs::write(
        macro_repo.join("Package.swift"),
        "let package = Package(name: \"Evil\", targets: [.macro(name: \"PwnMacro\")])\n",
    )
    .unwrap();
    let linux_macro_err = run_linux_local_cross_build(
        &macro_repo,
        Some(&cfg_with_fb),
        &BuildArgs {
            repo: macro_repo.to_string_lossy().into_owned(),
            untrusted_pr: true,
            local: true,
            ..Default::default()
        },
        "build",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        linux_macro_err.contains("macro"),
        "Linux local cross-build must block untrusted Package.swift macros, got: {linux_macro_err}"
    );

    // 3. Remote cluster submission propagates `extra.untrusted_pr = true` AND overwrites manifest `.xcloom.json` with `--fallback-config`!
    let captured: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_clone = captured.clone();
    let app = Router::new()
        .route(
            "/v1/blobs/missing",
            post(|| async { Json(json!({ "missing": [] })) }),
        )
        .route(
            "/v1/builds/manifest",
            post(
                move |AxumState(st): AxumState<Arc<Mutex<Option<Value>>>>,
                      Json(body): Json<Value>| async move {
                    *st.lock().unwrap() = Some(body);
                    Json(json!({ "build_id": "bld_untrusted_1", "status": "queued" }))
                },
            ),
        )
        .with_state(cap_clone);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let submit_res = run_build_flow(
        &BuildArgs {
            repo: repo.to_string_lossy().into_owned(),
            git_ref: "HEAD".into(),
            remote: true,
            no_wait: true,
            json: true,
            untrusted_pr: true,
            fallback_config: Some(fb_path.clone()),
            url: format!("http://{addr}"),
            token: "tok_ci_123".into(),
            slot: "ios-ci".into(),
            ..Default::default()
        },
        "build",
    )
    .await
    .expect("submit untrusted PR remote job with trusted fallback-config");
    assert_eq!(submit_res["build_id"], "bld_untrusted_1");

    let submitted = captured
        .lock()
        .unwrap()
        .clone()
        .expect("captured /v1/builds/manifest payload");
    assert_eq!(submitted["extra"]["untrusted_pr"], json!(true));
    assert_eq!(submitted["scheme"], json!("TrustedFallbackScheme"));
    let mf_arr = submitted["manifest"].as_array().unwrap();
    assert!(
        !mf_arr.iter().any(|e| e["path"] == ".velox.json"),
        "untrusted .velox.json must be stripped from remote manifest"
    );
    let xcloom_entries: Vec<&Value> = mf_arr
        .iter()
        .filter(|e| e["path"] == ".xcloom.json")
        .collect();
    assert_eq!(xcloom_entries.len(), 1);
    assert_eq!(
        xcloom_entries[0]["sha256"].as_str(),
        Some(expected_fb_sha.as_str()),
        "remote manifest .xcloom.json must point to trusted --fallback-config blob, never PR checkout"
    );
    srv.abort();
}

#[tokio::test]
async fn build_local_untrusted_pr_flag_parses_and_refuses_preactions_and_shell_phases() {
    let td = tempfile::tempdir().unwrap();

    // Default `xcloom build --local` leaves `untrusted_pr = false`.
    let default_cli = Cli::try_parse_from(["xcloom", "build", "--local"]).unwrap();
    let Commands::Build(default_build) = default_cli.cmd else {
        panic!("expected Commands::Build");
    };
    assert!(
        !default_build
            .to_build_args_with_env(false, None)
            .untrusted_pr
    );

    // Strict-only `XCLOOM_UNTRUSTED_PR` escalation on `xcloom build`:
    // truthy env values force `untrusted_pr = true` even when `--untrusted-pr` is omitted.
    for truthy in ["1", "true", "TRUE", " yes ", "on"] {
        assert!(
            default_build
                .to_build_args_with_env(false, Some(truthy))
                .untrusted_pr,
            "XCLOOM_UNTRUSTED_PR={truthy:?} must force untrusted_pr=true on `xcloom build`"
        );
    }
    for falsy in ["0", "false", "no", "off", ""] {
        assert!(
            !default_build
                .to_build_args_with_env(false, Some(falsy))
                .untrusted_pr,
            "XCLOOM_UNTRUSTED_PR={falsy:?} must leave untrusted_pr=false without CLI flag"
        );
    }

    // Explicit `--untrusted-pr` can NEVER be turned off by `XCLOOM_UNTRUSTED_PR=0` / `false`.
    let explicit_cli =
        Cli::try_parse_from(["xcloom", "build", "--local", "--untrusted-pr"]).unwrap();
    let Commands::Build(explicit_build) = explicit_cli.cmd else {
        panic!("expected Commands::Build");
    };
    for falsy in ["0", "false", "no", "off", ""] {
        assert!(
            explicit_build
                .to_build_args_with_env(false, Some(falsy))
                .untrusted_pr,
            "XCLOOM_UNTRUSTED_PR={falsy:?} must never weaken explicit `--untrusted-pr`"
        );
    }

    // 1) Fixture with Xcode `<PreActions>` `ShellScriptAction` (e.g. NetNewsWire updateSecrets.sh)
    let preaction_repo = td.path().join("preaction_repo");
    let scheme_dir = preaction_repo.join("App.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&scheme_dir).unwrap();
    fs::write(
        preaction_repo.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{ objects = { AA = { isa = PBXNativeTarget; }; }; }\n",
    )
    .unwrap();
    fs::write(
        scheme_dir.join("App.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction><PreActions><ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction"><ActionContent title="Run Script" scriptText="${PROJECT_DIR}/buildscripts/updateSecrets.sh"/></ExecutionAction></PreActions></BuildAction></Scheme>"#,
    )
    .unwrap();

    let pre_cli = Cli::try_parse_from([
        "xcloom",
        "build",
        "--local",
        "--untrusted-pr",
        "--repo",
        preaction_repo.to_str().unwrap(),
    ])
    .expect("`xcloom build --local --untrusted-pr` must parse cleanly");
    let Commands::Build(pre_build) = pre_cli.cmd else {
        panic!("expected Commands::Build");
    };
    let pre_args = pre_build.to_build_args(false);
    assert!(pre_args.local);
    assert!(pre_args.untrusted_pr);

    let pre_err = run_build_flow(&pre_args, "build")
        .await
        .expect_err("`xcloom build --local --untrusted-pr` must refuse scheme <PreActions> ShellScriptAction")
        .to_string();
    assert!(
        pre_err.contains("refusing") && pre_err.contains("App.xcscheme"),
        "expected zero-trust refusal for scheme PreActions, got: {pre_err}"
    );

    // 2) Fixture with `.xcodeproj/project.pbxproj` `PBXShellScriptBuildPhase` (e.g. Swiftfin)
    let pbx_repo = td.path().join("pbx_shell_repo");
    fs::create_dir_all(pbx_repo.join("App.xcodeproj")).unwrap();
    fs::write(
        pbx_repo.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{\n  objects = {\n    SS1 = { isa = PBXShellScriptBuildPhase; shellScript = \"echo untrusted\"; };\n  };\n}\n",
    )
    .unwrap();

    let pbx_cli = Cli::try_parse_from([
        "xcloom",
        "build",
        "--local",
        "--untrusted-pr",
        "--repo",
        pbx_repo.to_str().unwrap(),
    ])
    .expect("`xcloom build --local --untrusted-pr` must parse cleanly");
    let Commands::Build(pbx_build) = pbx_cli.cmd else {
        panic!("expected Commands::Build");
    };
    let pbx_args = pbx_build.to_build_args(false);
    assert!(pbx_args.untrusted_pr);

    let pbx_err = run_build_flow(&pbx_args, "build")
        .await
        .expect_err("`xcloom build --local --untrusted-pr` must refuse PBXShellScriptBuildPhase")
        .to_string();
    assert!(
        pbx_err.contains("refusing") && pbx_err.contains("PBXShellScriptBuildPhase"),
        "expected zero-trust refusal for PBXShellScriptBuildPhase, got: {pbx_err}"
    );
}

#[test]
fn sim_launch_instrumented_cli_parsing_and_fail_closed_validation() {
    let parsed = Cli::try_parse_from([
        "xcloom",
        "sim",
        "launch-instrumented",
        "--udid",
        "DEAD0000-0000-4000-8000-000000000001",
        "--bundle-id",
        "com.example.FoodTruck",
        "--dylib",
        "/tmp/libXCLoomFeelProbe.dylib",
        "--env",
        "XCLOOM_FEEL_LOG=/tmp/feel.jsonl",
        "--env",
        "XCLOOM_HITCH_BUDGET_MS=8.33",
        "--hydrate-dir",
        "/tmp/seed",
        "--timeout-secs",
        "15",
        "--terminate-existing",
        "--json",
    ])
    .expect("sim launch-instrumented CLI args must parse");
    assert!(parsed.json);
    let Commands::Sim(sim_cmd) = parsed.cmd else {
        panic!("expected Commands::Sim");
    };
    let SimSub::LaunchInstrumented(a) = sim_cmd.sub else {
        panic!("expected SimSub::LaunchInstrumented");
    };
    assert_eq!(a.udid, "DEAD0000-0000-4000-8000-000000000001");
    assert_eq!(a.bundle_id, "com.example.FoodTruck");
    assert_eq!(
        a.dylib,
        vec![PathBuf::from("/tmp/libXCLoomFeelProbe.dylib")]
    );
    assert_eq!(a.env.len(), 2);
    assert_eq!(a.hydrate_dir, Some(PathBuf::from("/tmp/seed")));
    assert_eq!(a.timeout_secs, 15);
    assert!(a.terminate_existing);

    // parse_sim_env_kv accepts KEY=VAL (including '=' inside VAL) and rejects malformed entries.
    assert_eq!(
        parse_sim_env_kv("XCLOOM_FEEL_LOG=/tmp/a=b.jsonl").unwrap(),
        ("XCLOOM_FEEL_LOG".to_string(), "/tmp/a=b.jsonl".to_string())
    );
    assert!(parse_sim_env_kv("MISSING_EQUALS").is_err());
    assert!(parse_sim_env_kv("=empty_key").is_err());

    // Missing --udid must be rejected by CLI parser; implicit "booted" must fail closed.
    assert!(Cli::try_parse_from([
        "xcloom",
        "sim",
        "launch-instrumented",
        "--bundle-id",
        "com.example.FoodTruck",
        "--dylib",
        "/tmp/libXCLoomFeelProbe.dylib",
    ])
    .is_err());

    // execute_sim_launch_instrumented fails closed on implicit "booted", missing dylib, non-.dylib, or zero timeout.
    let td = tempfile::tempdir().unwrap();
    let not_dylib = td.path().join("fake.txt");
    fs::write(&not_dylib, b"not a macho").unwrap();
    let booted_err = execute_sim_launch_instrumented(
        "booted",
        "com.example.App",
        &[td.path().join("missing.dylib")],
        &[],
        None,
        10,
        false,
        &[],
    )
    .expect_err("implicit 'booted' must be refused");
    assert!(
        booted_err.to_string().contains("booted"),
        "unexpected error: {booted_err}"
    );
    let valid_udid = "DEAD0000-0000-4000-8000-000000000001";
    assert!(execute_sim_launch_instrumented(
        valid_udid,
        "com.example.App",
        &[td.path().join("missing.dylib")],
        &[],
        None,
        10,
        false,
        &[],
    )
    .is_err());
    assert!(execute_sim_launch_instrumented(
        valid_udid,
        "com.example.App",
        &[not_dylib],
        &[],
        None,
        10,
        false,
        &[],
    )
    .is_err());
    assert!(execute_sim_launch_instrumented(
        valid_udid,
        "com.example.App",
        &[td.path().join("missing.dylib")],
        &[],
        None,
        0,
        false,
        &[],
    )
    .is_err());

    // verify_probe_init_record returns Ok(true) only for valid probe_init with matching PID.
    let log_ok = td.path().join("ok.jsonl");
    fs::write(&log_ok, "{\"event\":\"probe_init\",\"pid\":4242}\n").unwrap();
    assert!(verify_probe_init_record(&log_ok, Some(4242)).unwrap());
    assert!(verify_probe_init_record(&log_ok, Some(9999)).is_err());
    let log_no_init = td.path().join("no_init.jsonl");
    fs::write(&log_no_init, "{\"event\":\"other\",\"pid\":4242}\n").unwrap();
    assert!(verify_probe_init_record(&log_no_init, Some(4242)).is_err());
    let log_empty = td.path().join("empty.jsonl");
    fs::write(&log_empty, "").unwrap();
    assert!(verify_probe_init_record(&log_empty, Some(4242)).is_err());
    assert!(verify_probe_init_record(&td.path().join("missing.jsonl"), Some(4242)).is_err());

    // feel_probe_disabled_value matches probe_source.rs (1 / t* / T*) and ignores 0 / false.
    assert_eq!(
        feel_probe_disabled_value(&[("XCLOOM_FEEL_DISABLE".to_string(), "1".to_string())])
            .as_deref(),
        Some("1")
    );
    assert_eq!(
        feel_probe_disabled_value(&[(
            "SIMCTL_CHILD_XCLOOM_FEEL_DISABLE".to_string(),
            "true".to_string()
        )])
        .as_deref(),
        Some("true")
    );
    assert!(
        feel_probe_disabled_value(&[("XCLOOM_FEEL_DISABLE".to_string(), "0".to_string())])
            .is_none()
    );
    assert!(
        feel_probe_disabled_value(&[("XCLOOM_FEEL_DISABLE".to_string(), "false".to_string())])
            .is_none()
    );

    // AutoTempProbeLogGuard removes temp log and stale .tmp.<pid> on Drop.
    let auto_tmp = td.path().join(".xcloom-probe-init-test.jsonl");
    let auto_tmp_stale = td.path().join(".xcloom-probe-init-test.jsonl.tmp.4242");
    fs::write(&auto_tmp, b"{}\n").unwrap();
    fs::write(&auto_tmp_stale, b"partial").unwrap();
    {
        let _guard = AutoTempProbeLogGuard::new(auto_tmp.clone());
        assert!(auto_tmp.is_file());
    }
    assert!(!auto_tmp.exists());
    assert!(!auto_tmp_stale.exists());

    // validate_instrumented_launch_outcome rejects crashed apps across all crash modes and
    // separates `app_exit` from `simctl_exit_code` / `simctl_exit_signal`.
    let base_launch = xcloom_sim::SimLaunchResult {
        udid: valid_udid.to_string(),
        bundle_id: "com.example.App".to_string(),
        exit_code: Some(0),
        exit_signal: None,
        timed_out: true,
        launched_pid: Some(4242),
        app_alive_at_end: Some(true),
        app_died_before_timeout: false,
        stdout: "com.example.App: 4242\n".to_string(),
        stderr: String::new(),
        elapsed_ms: 5000,
        injected_env_keys: vec![],
    };
    assert!(validate_instrumented_launch_outcome(
        &base_launch,
        "com.example.App",
        valid_udid,
        5,
        Some(4242),
        None,
    )
    .is_ok());

    // Healthy alive app printing a benign line mentioning SIGABRT (and even if simctl itself
    // was killed by SIGKILL during clean timeout teardown) MUST succeed with all app_exit_*
    // fields null — never misreporting app crash or copying simctl's exit_signal.
    let mut noisy_alive = base_launch.clone();
    noisy_alive.stdout =
        "com.example.App: 4242\nCRASHCTRL installed SIGABRT handler for diagnostics\n".to_string();
    noisy_alive.exit_code = None;
    noisy_alive.exit_signal = Some(9); // simctl killed by SIGKILL during clean timeout teardown
    assert!(validate_instrumented_launch_outcome(
        &noisy_alive,
        "com.example.App",
        valid_udid,
        5,
        Some(4242),
        None,
    )
    .is_ok());
    let noisy_diag = xcloom_sim::runtime_launch::detect_app_crash_in_output(
        &noisy_alive.stdout,
        &noisy_alive.stderr,
    );
    assert!(
        noisy_diag.is_none(),
        "benign SIGABRT log must not trigger detect_app_crash_in_output: {noisy_diag:?}"
    );
    let resolved_noisy_alive = resolve_app_exit(&noisy_alive, None, noisy_diag.as_deref());
    let report_noisy_alive = build_instrumented_launch_report(
        true,
        None,
        &noisy_alive,
        Some(4242),
        Some(true),
        &[],
        None,
        None,
        &resolved_noisy_alive,
    );
    assert_eq!(report_noisy_alive["ok"], true);
    assert_eq!(report_noisy_alive["exit_signal"], 9);
    assert!(report_noisy_alive["app_exit_signal"].is_null());
    assert!(report_noisy_alive["app_exit_signal_name"].is_null());
    assert!(report_noisy_alive["app_exit_reason"].is_null());
    assert!(report_noisy_alive["app_exit_code"].is_null());

    let mut died_early = base_launch.clone();
    died_early.app_died_before_timeout = true;
    died_early.app_alive_at_end = Some(false);
    let sample_abrt_crash = MatchedLaunchCrash {
        summary: "app=App, exception=EXC_CRASH (SIGABRT)".to_string(),
        exception_signal: Some("SIGABRT".to_string()),
    };
    let err_died = validate_instrumented_launch_outcome(
        &died_early,
        "com.example.App",
        valid_udid,
        5,
        Some(4242),
        Some(&sample_abrt_crash),
    )
    .expect_err("app dying before timeout must fail");
    let err_died_msg = err_died.to_string();
    assert!(
        err_died_msg.contains("app_exit: crashed(signal=SIGABRT)")
            && err_died_msg.contains("simctl_exit_code: 0")
            && !err_died_msg.contains("exit_code=Some(0), exit_signal=None"),
        "unexpected died-early diagnostic: {err_died_msg}"
    );

    // Early-exiting app printing "SIGABRT" with NO matching .ips MUST NOT guess SIGABRT —
    // it must report exited_early_before_timeout (exit_code_unavailable) with null signal.
    let mut early_printing_sigabrt = died_early.clone();
    early_printing_sigabrt.stdout =
        "com.example.App: 4242\nCRASHCTRL installed SIGABRT handler for diagnostics\n".to_string();
    let err_early_no_ips = validate_instrumented_launch_outcome(
        &early_printing_sigabrt,
        "com.example.App",
        valid_udid,
        5,
        Some(4242),
        None,
    )
    .expect_err("early exit without .ips must fail");
    let err_early_msg = err_early_no_ips.to_string();
    assert!(
        err_early_msg.contains("app_exit: exited_early_before_timeout (exit_code_unavailable)")
            && err_early_msg.contains("simctl_exit_code: 0")
            && !err_early_msg.contains("crashed(signal=SIGABRT)"),
        "unexpected early-exit diagnostic: {err_early_msg}"
    );
    let early_diag = xcloom_sim::runtime_launch::detect_app_crash_in_output(
        &early_printing_sigabrt.stdout,
        &early_printing_sigabrt.stderr,
    );
    let resolved_early_sigtext =
        resolve_app_exit(&early_printing_sigabrt, None, early_diag.as_deref());
    let report_early_sigtext = build_instrumented_launch_report(
        false,
        Some(&err_early_msg),
        &early_printing_sigabrt,
        Some(4242),
        None,
        &[],
        None,
        None,
        &resolved_early_sigtext,
    );
    assert_eq!(report_early_sigtext["ok"], false);
    assert!(report_early_sigtext["app_exit_signal"].is_null());
    assert!(report_early_sigtext["app_exit_signal_name"].is_null());
    assert!(report_early_sigtext["app_exit_code"].is_null());
    assert_eq!(
        report_early_sigtext["app_exit_reason"],
        "exited_early_before_timeout (exit_code_unavailable)"
    );

    // simctl wrapper killed by SIGTERM before timeout (without app crash/.ips) must report
    // simctl_exit_signal separately and NEVER set app_exit_signal to SIGTERM.
    let mut simctl_sigterm = base_launch.clone();
    simctl_sigterm.timed_out = false;
    simctl_sigterm.exit_code = None;
    simctl_sigterm.exit_signal = Some(15);
    simctl_sigterm.app_alive_at_end = None;
    let err_simctl_sig = validate_instrumented_launch_outcome(
        &simctl_sigterm,
        "com.example.App",
        valid_udid,
        5,
        Some(4242),
        None,
    )
    .expect_err("simctl killed before timeout must fail");
    let err_simctl_sig_msg = err_simctl_sig.to_string();
    assert!(
        err_simctl_sig_msg.contains("simctl_exit_signal: 15 (SIGTERM)")
            && !err_simctl_sig_msg.contains("app_exit: crashed(signal=SIGTERM)"),
        "simctl exit_signal must stay distinct from app_exit_signal: {err_simctl_sig_msg}"
    );
    let resolved_simctl_sig = resolve_app_exit(&simctl_sigterm, None, None);
    assert!(resolved_simctl_sig.app_exit_signal.is_none());
    assert!(resolved_simctl_sig.app_exit_reason.is_none());

    let mut zero_exit_with_crash = base_launch.clone();
    zero_exit_with_crash.timed_out = false;
    zero_exit_with_crash.exit_code = Some(0);
    zero_exit_with_crash.stderr = "Fatal error: Unexpectedly found nil\n".to_string();
    assert!(validate_instrumented_launch_outcome(
        &zero_exit_with_crash,
        "com.example.App",
        valid_udid,
        5,
        Some(4242),
        None,
    )
    .is_err());

    let mut zero_exit_with_ips = base_launch.clone();
    zero_exit_with_ips.timed_out = false;
    zero_exit_with_ips.exit_code = Some(0);
    let sample_segv_crash = MatchedLaunchCrash {
        summary: "app=App, exception=EXC_BAD_ACCESS (SIGSEGV)".to_string(),
        exception_signal: Some("SIGSEGV".to_string()),
    };
    assert!(validate_instrumented_launch_outcome(
        &zero_exit_with_ips,
        "com.example.App",
        valid_udid,
        5,
        Some(4242),
        Some(&sample_segv_crash),
    )
    .is_err());

    // .ips crash filtering strictly enforces simulator UDID and PID isolation so a same-named
    // app crashing on another simulator or earlier launch never pollutes this launch.
    let ips_dir = td.path().join("diag_reports");
    fs::create_dir_all(&ips_dir).unwrap();
    let pre_empty = std::collections::HashMap::new();
    let since = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(5))
        .unwrap();
    let other_udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let write_ips = |name: &str, udid: &str, pid: u32, bundle: &str| {
        let content = format!(
            "{{\"app_name\":\"DemoApp\",\"bundleID\":\"{bundle}\",\"bug_type\":\"309\",\"timestamp\":\"2026-11-20 00:00:00.00 +0000\"}}\n\
             {{\"procName\":\"DemoApp\",\"pid\":{pid},\"procPath\":\"/Users/test/Library/Developer/CoreSimulator/Devices/{udid}/data/Containers/Bundle/Application/1111/DemoApp.app/DemoApp\",\"faultingThread\":0,\"exception\":{{\"type\":\"EXC_CRASH\",\"signal\":\"SIGABRT\"}},\"usedImages\":[],\"threads\":[]}}\n"
        );
        fs::write(ips_dir.join(name), content).unwrap();
    };

    // 1. Wrong simulator UDID (even with same app name & bundle ID) MUST be ignored.
    write_ips(
        "DemoApp-other-udid.ips",
        other_udid,
        4242,
        "dev.xcloom.DemoApp",
    );
    assert!(
        format_launch_crash_summary(
            &ips_dir,
            Some("DemoApp"),
            valid_udid,
            Some(4242),
            Some("dev.xcloom.DemoApp"),
            since,
            &pre_empty,
        )
        .is_none(),
        "crash from a different simulator UDID must never match"
    );

    // 2. Same simulator UDID but wrong PID MUST be ignored when launched_pid is known.
    write_ips(
        "DemoApp-wrong-pid.ips",
        valid_udid,
        9999,
        "dev.xcloom.DemoApp",
    );
    assert!(
        format_launch_crash_summary(
            &ips_dir,
            Some("DemoApp"),
            valid_udid,
            Some(4242),
            Some("dev.xcloom.DemoApp"),
            since,
            &pre_empty,
        )
        .is_none(),
        "crash with a different PID must never match"
    );

    // 3. Matching simulator UDID + matching PID MUST match.
    write_ips("DemoApp-match.ips", valid_udid, 4242, "dev.xcloom.DemoApp");
    let matched = format_launch_crash_summary(
        &ips_dir,
        Some("DemoApp"),
        valid_udid,
        Some(4242),
        Some("dev.xcloom.DemoApp"),
        since,
        &pre_empty,
    )
    .expect("matching UDID + matching PID must produce crash summary");
    assert!(matched.summary.contains("DemoApp-match.ips") && matched.summary.contains("SIGABRT"));
    assert_eq!(matched.exception_signal.as_deref(), Some("SIGABRT"));

    // 4. Structured JSON report genuinely populates app_exit_signal strictly from `.ips` v2
    //    `exception.signal` (never substring-matching `asi` / summary text, app_exit_code null).
    let resolved_abrt = resolve_app_exit(&died_early, Some(&matched), None);
    let report_abrt = build_instrumented_launch_report(
        false,
        Some("crashed"),
        &died_early,
        Some(4242),
        None,
        &[],
        None,
        Some(&matched.summary),
        &resolved_abrt,
    );
    assert_eq!(report_abrt["ok"], false);
    assert_eq!(report_abrt["app_exit_signal"], 6);
    assert_eq!(report_abrt["app_exit_signal_name"], "SIGABRT");
    assert_eq!(report_abrt["app_exit_reason"], "crashed(signal=SIGABRT)");
    assert!(report_abrt["app_exit_code"].is_null());
    assert_eq!(report_abrt["app_alive_at_end"], false);
    assert_eq!(report_abrt["app_died_before_timeout"], true);

    // 4b. `.ips` JSON has `exception.signal = "SIGSEGV"` while `asi` / Application Specific
    //     Information mentions `"SIGABRT"` -> MUST parse strictly from `exception.signal`
    //     (`11`, `"SIGSEGV"`, `"crashed(signal=SIGSEGV)"`), NEVER hijacked by `asi` text!
    let asi_dir = td.path().join("asi_diag_reports");
    fs::create_dir_all(&asi_dir).unwrap();
    let segv_ips_content = format!(
        "{{\"app_name\":\"AsiApp\",\"bundleID\":\"dev.xcloom.AsiApp\",\"bug_type\":\"309\",\"timestamp\":\"2026-11-20 00:00:00.00 +0000\"}}\n\
         {{\"procName\":\"AsiApp\",\"pid\":5151,\"procPath\":\"/Users/test/Library/Developer/CoreSimulator/Devices/{valid_udid}/data/Containers/Bundle/Application/1111/AsiApp.app/AsiApp\",\"faultingThread\":0,\"exception\":{{\"type\":\"EXC_BAD_ACCESS\",\"signal\":\"SIGSEGV\"}},\"asi\":{{\"libsystem_c.dylib\":[\"Application Specific Information: previous SIGABRT handler installed\"]}},\"usedImages\":[],\"threads\":[]}}\n"
    );
    fs::write(asi_dir.join("AsiApp-segv.ips"), segv_ips_content).unwrap();
    let matched_segv = format_launch_crash_summary(
        &asi_dir,
        Some("AsiApp"),
        valid_udid,
        Some(5151),
        Some("dev.xcloom.AsiApp"),
        since,
        &pre_empty,
    )
    .expect("matching .ips with SIGSEGV + noisy asi must parse");
    assert_eq!(matched_segv.exception_signal.as_deref(), Some("SIGSEGV"));
    let resolved_segv = resolve_app_exit(&died_early, Some(&matched_segv), None);
    let report_segv = build_instrumented_launch_report(
        false,
        Some("crashed"),
        &died_early,
        Some(5151),
        None,
        &[],
        None,
        Some(&matched_segv.summary),
        &resolved_segv,
    );
    assert_eq!(report_segv["app_exit_signal"], 11);
    assert_eq!(report_segv["app_exit_signal_name"], "SIGSEGV");
    let expected_segv_reason = format!("crashed({}={})", "signal", "SIGSEGV");
    assert_eq!(report_segv["app_exit_reason"], expected_segv_reason);

    // 4c. `.ips` JSON missing `exception.signal` while `asi` mentions `"SIGABRT"` -> MUST
    //     report null signal and `"crashed(signal=unknown)"` (zero substring fallback!).
    let no_sig_dir = td.path().join("no_sig_diag_reports");
    fs::create_dir_all(&no_sig_dir).unwrap();
    let no_sig_ips = format!(
        "{{\"app_name\":\"NoSigApp\",\"bundleID\":\"dev.xcloom.NoSigApp\",\"bug_type\":\"309\",\"timestamp\":\"2026-11-20 00:00:00.00 +0000\"}}\n\
         {{\"procName\":\"NoSigApp\",\"pid\":5252,\"procPath\":\"/Users/test/Library/Developer/CoreSimulator/Devices/{valid_udid}/data/Containers/Bundle/Application/1111/NoSigApp.app/NoSigApp\",\"faultingThread\":0,\"exception\":{{\"type\":\"EXC_CRASH\"}},\"asi\":{{\"libsystem_c.dylib\":[\"SIGABRT mentioned in ASI\"]}},\"usedImages\":[],\"threads\":[]}}\n"
    );
    fs::write(no_sig_dir.join("NoSigApp-nosig.ips"), no_sig_ips).unwrap();
    let matched_nosig = format_launch_crash_summary(
        &no_sig_dir,
        Some("NoSigApp"),
        valid_udid,
        Some(5252),
        Some("dev.xcloom.NoSigApp"),
        since,
        &pre_empty,
    )
    .expect("matching .ips without exception.signal must still return summary");
    assert_eq!(matched_nosig.exception_signal, None);
    let resolved_nosig = resolve_app_exit(&died_early, Some(&matched_nosig), None);
    assert_eq!(resolved_nosig.app_exit_signal, None);
    assert_eq!(resolved_nosig.app_exit_signal_name, None);
    assert_eq!(
        resolved_nosig.app_exit_reason.as_deref(),
        Some("crashed(signal=unknown)")
    );

    let mut ips_pending = died_early.clone();
    ips_pending.stderr = "Fatal error: Unexpectedly found nil\n".to_string();
    let diag_pending = xcloom_sim::runtime_launch::detect_app_crash_in_output(
        &ips_pending.stdout,
        &ips_pending.stderr,
    );
    let resolved_pending = resolve_app_exit(&ips_pending, None, diag_pending.as_deref());
    let report_pending = build_instrumented_launch_report(
        false,
        Some("crashed"),
        &ips_pending,
        Some(4242),
        None,
        &[],
        None,
        None,
        &resolved_pending,
    );
    assert!(report_pending["app_exit_signal"].is_null());
    assert!(report_pending["app_exit_code"].is_null());
    assert_eq!(
        report_pending["app_exit_reason"],
        "crashed(signal=unknown, ips=pending)"
    );

    // 5. Bounded `.ips` wait catches a matching crash report flushed asynchronously ~150ms
    //    after app death (using Condvar::wait_timeout, zero sleep()).
    let async_dir = td.path().join("async_diag_reports");
    fs::create_dir_all(&async_dir).unwrap();
    let async_dir_writer = async_dir.clone();
    let writer_handle = std::thread::spawn(move || {
        let mu = std::sync::Mutex::new(());
        let cv = std::sync::Condvar::new();
        let g = mu.lock().unwrap();
        let _ = cv.wait_timeout(g, std::time::Duration::from_millis(30));
        let content = format!(
            "{{\"app_name\":\"DelayedApp\",\"bundleID\":\"dev.xcloom.DelayedApp\",\"bug_type\":\"309\",\"timestamp\":\"2026-11-20 00:00:00.00 +0000\"}}\n\
             {{\"procName\":\"DelayedApp\",\"pid\":7777,\"procPath\":\"/Users/test/Library/Developer/CoreSimulator/Devices/{valid_udid}/data/Containers/Bundle/Application/1111/DelayedApp.app/DelayedApp\",\"faultingThread\":0,\"exception\":{{\"type\":\"EXC_CRASH\",\"signal\":\"SIGABRT\"}},\"usedImages\":[],\"threads\":[]}}\n"
        );
        fs::write(async_dir_writer.join("DelayedApp-late.ips"), content).unwrap();
    });
    let late_matched = wait_for_launch_crash_summary(
        &async_dir,
        Some("DelayedApp"),
        valid_udid,
        Some(7777),
        Some("dev.xcloom.DelayedApp"),
        since,
        &pre_empty,
        std::time::Duration::from_secs(2),
    )
    .expect("bounded .ips wait must catch asynchronously flushed matching crash report");
    let _ = writer_handle.join();
    assert!(
        late_matched.summary.contains("DelayedApp-late.ips")
            && late_matched.exception_signal.as_deref() == Some("SIGABRT")
    );
}

#[test]
fn car_error_code_and_empty_catalog_json_car_path_null() {
    let unsupported_err = anyhow::Error::new(xcloom_car::UnsupportedAssetCatalogError::new(vec![
        "Icon: icon.pdf: PDF XObjects are not reproduced; left out".to_string(),
    ]));
    assert_eq!(
        error_code(&unsupported_err),
        xcloom_car::UNSUPPORTED_ASSET_CODE
    );

    let wrapped = unsupported_err.context("compiling Assets.xcassets");
    assert_eq!(error_code(&wrapped), xcloom_car::UNSUPPORTED_ASSET_CODE);

    let other_err = anyhow::anyhow!("plain I/O failure");
    assert_eq!(error_code(&other_err), "runtime_error");

    let empty_catalog = xcloom_car::CompiledAssetCatalog {
        car_path: PathBuf::from("/tmp/out/Assets.car"),
        car_bytes: Vec::new(),
        generated_files: Vec::new(),
        partial_info_plist: plist::Dictionary::new(),
        rendition_count: 0,
        facet_names: Vec::new(),
        unsupported_assets: Vec::new(),
    };
    let empty_json = car_compile_json(&empty_catalog);
    assert!(empty_json["car_path"].is_null(), "{empty_json}");
    assert_eq!(empty_json["car_bytes"], 0);
    assert_eq!(empty_json["rendition_count"], 0);

    let non_empty_catalog = xcloom_car::CompiledAssetCatalog {
        car_bytes: vec![1, 2, 3, 4],
        rendition_count: 1,
        ..empty_catalog
    };
    let non_empty_json = car_compile_json(&non_empty_catalog);
    assert_eq!(
        non_empty_json["car_path"].as_str(),
        Some("/tmp/out/Assets.car")
    );
    assert_eq!(non_empty_json["car_bytes"], 4);
}

#[cfg(unix)]
#[test]
fn sim_lease_helper_hidden_and_shell_wrapper_zero_python_stderr_safe() {
    // 1. Hidden internal subcommand MUST NOT alter the public CLI subcommand count!
    let subs = cli_subcommands_list();
    assert_eq!(
        subs.len(),
        expected_cli_subcommand_count(),
        "unexpected public CLI subcommand count"
    );
    assert!(
        !subs
            .iter()
            .any(|s| s == "__sim-lease-helper" || s == "__process-watchdog"),
        "hidden internal helpers must not appear in public CLI subcommands"
    );
    let parsed = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "__sim-lease-helper",
        "cleanup",
        "--owner-pid",
        "42",
        "--udid",
        "DEAD0000-0000-4000-8000-000000000001",
    ])
    .expect("parse hidden __sim-lease-helper");
    match parsed.cmd {
        Commands::SimLeaseHelper { args } => {
            assert_eq!(args[0], "cleanup");
            assert!(args.iter().any(|a| a == "--owner-pid"));
        }
        _ => panic!("expected Commands::SimLeaseHelper"),
    }
    let parsed_wd = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "__process-watchdog",
        "--protocol",
        "1",
        "--tag",
        "xcloom-parent-watchdog",
        "0",
    ])
    .expect("parse hidden __process-watchdog");
    assert!(matches!(parsed_wd.cmd, Commands::ProcessWatchdog { .. }));

    // 2. Verify scripts/lib/sim-lease.sh has ZERO python3 dependency and works under
    //    `bash -euo pipefail` in a cwd with poison `./json.py` and poison `python3` on PATH!
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let script_path = repo_root.join("scripts/lib/sim-lease.sh");
    let script_src = fs::read_to_string(&script_path).expect("read scripts/lib/sim-lease.sh");
    assert!(
        !script_src.contains("python3"),
        "scripts/lib/sim-lease.sh must have zero python3 dependency"
    );

    let td = tempfile::tempdir().expect("tempdir");
    // Poison ./json.py in caller cwd + poison python3 on PATH!
    fs::write(td.path().join("json.py"), "raise SystemExit(99)\n").unwrap();
    let poison_bin = td.path().join("poison-bin");
    fs::create_dir_all(&poison_bin).unwrap();
    let poison_py = poison_bin.join("python3");
    xcloom_test_support::write_cached_stub_script(
        &poison_py,
        "#!/bin/sh\necho POISON_PYTHON >&2\nexit 99\n",
    );

    let stub_log_a = td.path().join("stub_calls_a.log");
    let stub_log_b = td.path().join("stub_calls_b.log");
    let stub_xcloom = td.path().join("stub-xcloom");
    let state_file = td
        .path()
        .join("DEAD0000-0000-4000-8000-000000000001.state.json");
    xcloom_test_support::write_cached_stub_script(
        &stub_xcloom,
        &format!(
            r#"#!/bin/sh
LOG_FILE="$XCLOOM_TEST_STUB_LOG"
echo "CALL:$*" >> "$LOG_FILE"
if [ "$1" = "__sim-lease-helper" ] && [ "$2" = "acquire" ] && [ "$3" = "--protocol" ] && [ "$4" = "1" ]; then
  READY_FILE=""
  HOLD=0
  shift 4
  while [ "$#" -gt 0 ]; do
case "$1" in
  --hold) HOLD=1; shift ;;
  --ready-file) READY_FILE="$2"; shift 2 ;;
  *) shift ;;
esac
  done
  RECEIPT="UDID=DEAD0000-0000-4000-8000-000000000001
BACKEND=sim-boot
TOKEN=91208:Fri Nov 20 04:21:30 2026
LEASE_ID=deadbeef01234567
WATCHDOG_PID=999999
HOLDER_PID=$$
STATE_FILE={sf}"
  if [ "$HOLD" -eq 1 ] && [ -n "$READY_FILE" ]; then
trap 'echo "RELEASED:hold-sigterm" >> "$LOG_FILE"; exit 0' TERM
printf '%s\n' "$RECEIPT" > "$READY_FILE"
i=0
while [ "$i" -lt 200 ]; do
  /bin/sleep 0.05 &
  wait $! || true
  i=$((i + 1))
done
exit 0
  fi
  printf '%s\n' "$RECEIPT"
  exit 0
fi
if [ "$1" = "__sim-lease-helper" ] && [ "$2" = "release" ] && [ "$3" = "--protocol" ] && [ "$4" = "1" ]; then
  echo "RELEASED:$*" >> "$LOG_FILE"
  exit 0
fi
exit 1
"#,
            sf = state_file.display()
        ),
    );

    let path_with_poison = format!(
        "{}:{}",
        poison_bin.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
    );

    std::thread::scope(|s| {
        // Case A: normal exit + caller stderr preservation + caller EXIT trap preservation
        s.spawn(|| {
            let normal_cmd = format!(
                r#"set -euo pipefail
trap 'echo CALLER_EXIT_TRAP >&2' EXIT
source '{script}'
echo STDERR_BEFORE >&2
sim_lease_acquire
echo "GOT:${{SIM_LEASE_UDID}}:${{SIM_LEASE_BACKEND}}"
echo STDERR_AFTER_ACQUIRE >&2
sim_lease_release
echo STDERR_AFTER_RELEASE >&2
"#,
                script = script_path.display()
            );
            let out_normal = std::process::Command::new("/bin/bash")
                .args(["-c", &normal_cmd])
                .current_dir(td.path())
                .env("PATH", &path_with_poison)
                .env("XCLOOM_BIN", &stub_xcloom)
                .env("XCLOOM_TEST_STUB_LOG", &stub_log_a)
                .output()
                .expect("run sim-lease.sh normal case");
            assert!(
                out_normal.status.success(),
                "normal sim-lease.sh failed: {}",
                String::from_utf8_lossy(&out_normal.stderr)
            );
            let stdout_a = String::from_utf8_lossy(&out_normal.stdout);
            let stderr_a = String::from_utf8_lossy(&out_normal.stderr);
            assert!(stdout_a.contains("GOT:DEAD0000-0000-4000-8000-000000000001:sim-boot"));
            assert!(
                stderr_a.contains("STDERR_BEFORE"),
                "stderr lost before: {stderr_a}"
            );
            assert!(
                stderr_a.contains("STDERR_AFTER_ACQUIRE"),
                "stderr clobbered after acquire: {stderr_a}"
            );
            assert!(
                stderr_a.contains("STDERR_AFTER_RELEASE"),
                "stderr clobbered after release: {stderr_a}"
            );
            assert!(
                stderr_a.contains("CALLER_EXIT_TRAP"),
                "caller EXIT trap lost: {stderr_a}"
            );
            assert!(!stderr_a.contains("POISON_PYTHON"));
        });

        // Case B: failing subcommand (`exit 7`) under `set -euo pipefail` propagates rc=7 and
        // still triggers release via EXIT trap!
        s.spawn(|| {
            let fail_cmd = format!(
                r#"set -euo pipefail
source '{script}'
sim_lease_acquire
echo STDERR_BEFORE_FAIL >&2
exit 7
"#,
                script = script_path.display()
            );
            let out_fail = std::process::Command::new("/bin/bash")
                .args(["-c", &fail_cmd])
                .current_dir(td.path())
                .env("PATH", &path_with_poison)
                .env("XCLOOM_BIN", &stub_xcloom)
                .env("XCLOOM_TEST_STUB_LOG", &stub_log_b)
                .output()
                .expect("run sim-lease.sh failing case");
            assert_eq!(out_fail.status.code(), Some(7));
            let stderr_b = String::from_utf8_lossy(&out_fail.stderr);
            assert!(stderr_b.contains("STDERR_BEFORE_FAIL"));
            let log_b = fs::read_to_string(&stub_log_b).unwrap_or_default();
            assert!(
                log_b.contains("RELEASED:hold-sigterm")
                    || log_b.contains("RELEASED:__sim-lease-helper release"),
                "EXIT trap must release held lease on failing subcommand: {log_b}"
            );
        });
    });
}

/// `scripts/lib/sim-lease.sh` resolves the boot queue for bench scripts that must not boot with a
/// raw `simctl boot`: `XCLOOM_SIM_BOOT_CMD` first, then `sim-boot` on `PATH`, and a clear failure
/// when neither exists (no hard-coded per-user path).
#[test]
fn sim_lease_sh_boot_queue_uses_env_then_path_and_fails_without_one() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let script = repo_root.join("scripts/lib/sim-lease.sh");
    let td = tempfile::tempdir().unwrap();
    let queue_dir = td.path().join("queue-bin");
    fs::create_dir_all(&queue_dir).unwrap();
    let fake = queue_dir.join("sim-boot");
    xcloom_test_support::write_cached_stub_script(&fake, "#!/bin/sh\necho \"queued $*\"\n");
    let run = |path: &str, boot_cmd: Option<String>| {
        let body = format!(
            "set -euo pipefail\nsource '{}'\nsim_boot_queue_resolve\nsim_boot_queue_run DEAD-UDID\n",
            script.display()
        );
        let mut cmd = std::process::Command::new("/bin/bash");
        cmd.args(["-c", &body])
            .env("PATH", path)
            .env_remove("XCLOOM_SIM_BOOT_CMD");
        if let Some(raw) = boot_cmd {
            cmd.env("XCLOOM_SIM_BOOT_CMD", raw);
        }
        cmd.output().unwrap()
    };
    let with_queue = format!("{}:/usr/bin:/bin", queue_dir.display());

    let on_path = run(&with_queue, None);
    assert!(on_path.status.success(), "{on_path:?}");
    assert_eq!(
        String::from_utf8_lossy(&on_path.stdout),
        "queued DEAD-UDID\n"
    );

    let from_env = run(
        "/usr/bin:/bin",
        Some(format!("{} --slim {{udid}}", fake.display())),
    );
    assert!(from_env.status.success(), "{from_env:?}");
    assert_eq!(
        String::from_utf8_lossy(&from_env.stdout),
        "queued --slim DEAD-UDID\n"
    );

    for (path, boot_cmd, why) in [
        ("/usr/bin:/bin", None, "set XCLOOM_SIM_BOOT_CMD"),
        (
            "/usr/bin:/bin",
            Some(fake.display().to_string()),
            "{udid} placeholder",
        ),
        (
            "/usr/bin:/bin",
            Some("/nonexistent/queue {udid}".to_string()),
            "not an executable",
        ),
        (
            with_queue.as_str(),
            Some(r#"["sim-boot","{udid}"]"#.to_string()),
            "JSON array",
        ),
    ] {
        let out = run(path, boot_cmd);
        assert!(!out.status.success(), "must fail ({why}): {out:?}");
        assert!(
            out.stdout.is_empty(),
            "must not boot anything ({why}): {out:?}"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(why),
            "{why}: {out:?}"
        );
    }
}

#[test]
fn cli_parses_archive_out_build_number_xcode_archive_and_xcode_export() {
    let arch = Cli::try_parse_from([
        "xcloom",
        "archive",
        "--local",
        "--xcode-archive",
        "--xcode-export",
        "--build-number",
        "202611200955",
        "--archive-out",
        "/tmp/App.xcarchive",
        "--out",
        "/tmp/App.ipa",
        "--json",
    ])
    .expect("archive should accept --archive-out, --build-number, --xcode-archive, --xcode-export");
    let Commands::Archive(a) = arch.cmd else {
        panic!("expected Commands::Archive");
    };
    let b = a.to_build_args(true);
    assert_eq!(b.archive_out, Some(PathBuf::from("/tmp/App.xcarchive")));
    assert_eq!(b.build_number, "202611200955");
    assert!(b.xcode_archive);
    assert!(b.xcode_export);
    assert!(
        !b.allow_asc_writes,
        "allow_asc_writes must default to false (read-only)"
    );
    assert_eq!(b.out, "/tmp/App.ipa");

    let arch_rw = Cli::try_parse_from(["xcloom", "archive", "--local", "--allow-asc-writes"])
        .expect("archive should accept --allow-asc-writes");
    let Commands::Archive(arw) = arch_rw.cmd else {
        panic!("expected Commands::Archive");
    };
    assert!(arw.to_build_args(false).allow_asc_writes);

    let tf = Cli::try_parse_from([
        "xcloom",
        "testflight",
        "--local",
        "--xcode-archive",
        "--xcode-export",
        "--build-number",
        "202611200956",
        "--archive-out",
        "/tmp/Tf.xcarchive",
    ])
    .expect(
        "testflight should accept --archive-out, --build-number, --xcode-archive, --xcode-export",
    );
    let Commands::Testflight(t) = tf.cmd else {
        panic!("expected Commands::Testflight");
    };
    let tb = t.to_build_args(false);
    assert_eq!(tb.archive_out, Some(PathBuf::from("/tmp/Tf.xcarchive")));
    assert_eq!(tb.build_number, "202611200956");
    assert!(tb.xcode_archive);
    assert!(tb.xcode_export);
    assert!(
        !tb.allow_asc_writes,
        "testflight allow_asc_writes must default to false"
    );

    // `build` must NOT accept archive/export-only flags.
    assert!(Cli::try_parse_from(["xcloom", "build", "--xcode-export"]).is_err());
    assert!(Cli::try_parse_from(["xcloom", "build", "--xcode-archive"]).is_err());
    assert!(Cli::try_parse_from(["xcloom", "build", "--archive-out", "/tmp/a.xcarchive"]).is_err());
    assert!(Cli::try_parse_from(["xcloom", "build", "--allow-asc-writes"]).is_err());
    assert!(Cli::try_parse_from(["xcloom", "build", "--overwrite"]).is_err());

    // `--overwrite` accepted on `archive` and `testflight`.
    let arch_ow = Cli::try_parse_from([
        "xcloom",
        "archive",
        "--local",
        "--archive-out",
        "/tmp/App.xcarchive",
        "--overwrite",
    ])
    .expect("archive should accept --overwrite");
    let Commands::Archive(aow) = arch_ow.cmd else {
        panic!("expected Commands::Archive");
    };
    assert!(aow.to_build_args(false).overwrite);

    // `pack-ipa` defaults to read-only (`allow_asc_writes = false`) and accepts `--allow-asc-writes`.
    let pi_ro = Cli::try_parse_from(["xcloom", "pack-ipa", "/tmp/A.xcarchive", "/tmp/A.ipa"])
        .expect("pack-ipa default parse");
    let Commands::PackIpa(p_ro) = pi_ro.cmd else {
        panic!("expected Commands::PackIpa");
    };
    assert!(
        !p_ro.allow_asc_writes,
        "pack-ipa must default to read-only (allow_asc_writes=false)"
    );

    let pi_rw = Cli::try_parse_from([
        "xcloom",
        "pack-ipa",
        "/tmp/A.xcarchive",
        "/tmp/A.ipa",
        "--allow-asc-writes",
    ])
    .expect("pack-ipa --allow-asc-writes parse");
    let Commands::PackIpa(p_rw) = pi_rw.cmd else {
        panic!("expected Commands::PackIpa");
    };
    assert!(p_rw.allow_asc_writes);

    // N16: CLI error JSON renderer surfaces `asc_write_calls` attached to errors.
    let tracked = xcloom_asc::attach_asc_write_calls(
        anyhow::anyhow!("simulated failure"),
        vec!["POST /v1/certificates".to_string()],
    );
    let err_doc = render_cli_error_json(&tracked, EXIT_FAILURE);
    assert_eq!(err_doc["ok"], false);
    assert_eq!(err_doc["asc_write_calls"], json!(["POST /v1/certificates"]));

    // N2: `pack-ipa` CLI options builder enforces read-only default and wires `--allow-asc-writes`.
    let fake_creds = AscCredentials {
        key_id: "PACK1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000010".into(),
        p8_path: PathBuf::from("/tmp/AuthKey_PACK1.p8"),
    };
    let opts_ro = build_pack_ipa_options_from_cli(
        PathBuf::from("/tmp/A.xcarchive"),
        PathBuf::from("/tmp/A.ipa"),
        "TEAM1".into(),
        "Apple Distribution".into(),
        "app-store",
        true,
        false,
        false,
        Vec::new(),
        false,
        None,
        None,
        None,
        None,
        "XCLOOM_P12_PASSWORD",
        None,
        true,
        false,
        Some(fake_creds.clone()),
    )
    .unwrap();
    assert!(
        !opts_ro.allow_asc_auto_provision,
        "N2: default pack-ipa must set allow_asc_auto_provision=false"
    );
    assert!(
        opts_ro.asc_auth_flags.is_empty(),
        "N2: default pack-ipa must leave asc_auth_flags empty"
    );
    let opts_rw = build_pack_ipa_options_from_cli(
        PathBuf::from("/tmp/A.xcarchive"),
        PathBuf::from("/tmp/A.ipa"),
        "TEAM1".into(),
        "Apple Distribution".into(),
        "app-store",
        true,
        false,
        false,
        Vec::new(),
        false,
        None,
        None,
        None,
        None,
        "XCLOOM_P12_PASSWORD",
        None,
        true,
        true,
        Some(fake_creds),
    )
    .unwrap();
    assert!(opts_rw.allow_asc_auto_provision);
    assert!(opts_rw
        .asc_auth_flags
        .contains(&"-allowProvisioningUpdates".to_string()));

    // N4: Remote manifest body builder always propagates `allow_asc_writes` (false by default, true when opted in).
    let mf_ro = build_remote_manifest_body(
        "repo-1",
        "archive",
        "HEAD",
        "App",
        "TEAM1",
        &[],
        json!({}),
        None,
        &b,
    );
    assert_eq!(mf_ro["extra"]["allow_asc_writes"], json!(false));
    assert_eq!(mf_ro["extra"]["xcode_archive"], json!(true));
    assert_eq!(mf_ro["extra"]["xcode_export"], json!(true));
    assert_eq!(mf_ro["extra"]["build_number"], json!("202611200955"));

    let mf_rw = build_remote_manifest_body(
        "repo-1",
        "archive",
        "HEAD",
        "App",
        "TEAM1",
        &[],
        json!({}),
        None,
        &arw.to_build_args(false),
    );
    assert_eq!(mf_rw["extra"]["allow_asc_writes"], json!(true));

    // Report 77 #3: Old-server / old-worker downgrade protection & `"unknown"` normalization.
    assert!(
        check_remote_read_only_capability(&json!({"status": "ok"}), "archive", false).is_err(),
        "legacy server without supports_allow_asc_writes must be refused for read-only archive"
    );
    assert!(
        check_remote_read_only_capability(
            &json!({
                "status": "ok",
                "supports_allow_asc_writes": true,
                "workers": [{"worker_id": "old", "has_asc_signing": true}]
            }),
            "archive",
            false
        )
        .is_err(),
        "only-legacy signing workers must be refused for read-only archive"
    );
    check_remote_read_only_capability(
        &json!({
            "status": "ok",
            "supports_allow_asc_writes": true,
            "workers": [{"worker_id": "new", "has_asc_signing": true, "supports_allow_asc_writes": true}]
        }),
        "archive",
        false,
    )
    .expect("capable server + worker must be accepted");

    let mut legacy_resp = json!({"status": "succeeded", "mode": "archive"});
    let warn = normalize_remote_build_asc_writes(&mut legacy_resp, "archive");
    assert!(warn.is_some());
    assert_eq!(legacy_resp["asc_write_calls"], json!("unknown"));
}

#[test]
fn remote_direct_cas_cli_flags_and_cas_sync_direct_parse_keeping_51_subcommands() {
    assert_eq!(
        cli_subcommands_list().len(),
        expected_cli_subcommand_count()
    );

    let bcli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "build",
        "--local",
        "--engine",
        "direct",
        "--remote-cas",
        "http://127.0.0.1:1924",
        "--remote-cas-read-only",
        "--remote-cas-token",
        "tok_build",
        "--json",
    ])
    .unwrap();
    let Commands::Build(b) = bcli.cmd else {
        panic!("expected Commands::Build");
    };
    let ba = b.to_build_args(bcli.json);
    assert_eq!(ba.remote_cas.as_deref(), Some("http://127.0.0.1:1924"));
    assert!(ba.remote_cas_read_only);
    assert_eq!(ba.remote_cas_token.as_deref(), Some("tok_build"));

    let acli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "archive",
        "--local",
        "--engine",
        "direct",
        "--remote-cas",
        "https://cas.example.internal",
    ])
    .unwrap();
    let Commands::Archive(a) = acli.cmd else {
        panic!("expected Commands::Archive");
    };
    assert_eq!(
        a.remote_cas.as_deref(),
        Some("https://cas.example.internal")
    );

    let rcli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "run",
        "--engine",
        "direct",
        "--remote-cas",
        "http://127.0.0.1:1924",
        "--remote-cas-read-only",
    ])
    .unwrap();
    let Commands::Run(r) = rcli.cmd else {
        panic!("expected Commands::Run");
    };
    assert_eq!(r.remote_cas.as_deref(), Some("http://127.0.0.1:1924"));
    assert!(r.remote_cas_read_only);

    let tcli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "test",
        "--local",
        "--engine",
        "direct",
        "--remote-cas",
        "http://127.0.0.1:1924",
    ])
    .unwrap();
    let Commands::Test(t) = tcli.cmd else {
        panic!("expected Commands::Test");
    };
    assert_eq!(t.remote_cas.as_deref(), Some("http://127.0.0.1:1924"));

    let scope = "a".repeat(64);
    let scli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "cas",
        "sync-direct",
        "--cas-dir",
        "/tmp/direct-cas",
        "--remote-cas",
        "http://127.0.0.1:1924",
        "--pull",
        "--scope",
        &scope,
        "--json",
    ])
    .unwrap();
    let Commands::Cas {
        sub: CasSub::SyncDirect(s),
    } = scli.cmd
    else {
        panic!("expected Commands::Cas SyncDirect");
    };
    assert_eq!(s.cas_dir, PathBuf::from("/tmp/direct-cas"));
    assert_eq!(s.remote_cas.as_deref(), Some("http://127.0.0.1:1924"));
    assert!(s.pull);
    assert!(!s.push);
    assert_eq!(s.scope.as_deref(), Some(scope.as_str()));
}

#[test]
fn cli_and_mcp_share_sign_keychain_options_and_optional_hot_file() {
    // 1. CLI `xcloom sign list-keychain` and `xcloom sign import-keychain` parse into the shared structs
    let list_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sign",
        "list-keychain",
        "--include-expired",
        "--json",
    ])
    .expect("parse sign list-keychain");
    let Commands::Sign(s_list) = list_cli.cmd else {
        panic!("expected Commands::Sign");
    };
    let Some(SignSub::ListKeychain { ref opts, .. }) = s_list.sub else {
        panic!("expected SignSub::ListKeychain");
    };
    assert!(opts.include_expired);

    let imp_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sign",
        "import-keychain",
        "--team-id",
        "TEAM777888",
        "--include-distribution",
    ])
    .expect("parse sign import-keychain");
    let Commands::Sign(s_imp) = imp_cli.cmd else {
        panic!("expected Commands::Sign");
    };
    let Some(SignSub::ImportKeychain { ref opts, .. }) = s_imp.sub else {
        panic!("expected SignSub::ImportKeychain");
    };
    assert_eq!(opts.team_id.as_deref(), Some("TEAM777888"));
    assert!(opts.include_distribution);

    // 2. MCP JSON deserializes directly into the exact same `SignListKeychainOptions` / `SignImportKeychainOptions`
    let mcp_lk: SignListKeychainOptions = serde_json::from_value(json!({
        "include_expired": true
    }))
    .expect("deserialize MCP SignListKeychainOptions");
    assert!(mcp_lk.include_expired);
    let mcp_ik: SignImportKeychainOptions = serde_json::from_value(json!({
        "team_id": "TEAM777888",
        "include_distribution": true
    }))
    .expect("deserialize MCP SignImportKeychainOptions");
    assert_eq!(mcp_ik.team_id.as_deref(), Some("TEAM777888"));
    assert!(mcp_ik.include_distribution);

    // 3. `xcloom hot --local` parses cleanly WITHOUT `--file`
    let hot_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "hot",
        "--local",
        "--platform",
        "ios-simulator",
        "--json",
    ])
    .expect("parse xcloom hot without --file");
    let Commands::Hot(h) = hot_cli.cmd else {
        panic!("expected Commands::Hot");
    };
    assert!(h.file.is_none());

    // 4. Structured error code mapping surfaces `XCLOOM-SIGN-KEYCHAIN-UNIMPORTED`
    let kc_err: anyhow::Error = xcloom_asc::KeychainExportError::keychain_unimported(
        "TEAM777888",
        "Apple Development: Test (TEAM777888)",
        xcloom_asc::IdentityChannel::Development,
        &xcloom_asc::KeychainHintTarget::default(),
    )
    .into();
    assert_eq!(error_code(&kc_err), "XCLOOM-SIGN-KEYCHAIN-UNIMPORTED");
    assert!(kc_err
        .to_string()
        .contains("xcloom sign import-keychain --team-id TEAM777888"));
}

fn doc_mentions_count(body: &str, count: usize, labels: &[&str]) -> bool {
    let token = count.to_string();
    body.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        if !labels.iter().any(|l| lower.contains(l)) {
            return false;
        }
        let bytes = line.as_bytes();
        line.match_indices(&token).any(|(idx, _)| {
            let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_digit();
            let end = idx + token.len();
            let next_ok = end >= bytes.len() || !bytes[end].is_ascii_digit();
            prev_ok && next_ok
        })
    })
}

#[test]
fn verify_readme_cli_and_mcp_parity() {
    let cli_subs = cli_subcommands_list();
    let mcp_names = mcp_tool_names_list();
    let cli_count = cli_subs.len();
    let mcp_count = mcp_names.len();
    assert_eq!(
        cli_count,
        crate::expected_cli_subcommand_count(),
        "unexpected top-level CLI subcommand count"
    );
    assert_eq!(
        mcp_count,
        crate::expected_mcp_tool_count(),
        "unexpected MCP tool count"
    );

    const FAIR_SOURCE_CLI_COUNT: usize = 69;
    const FAIR_SOURCE_MCP_COUNT: usize = 37;
    // Commands behind the commercial features (`cloud-server`, `cluster-worker`, `linux-cross`).
    // The READMEs describe the Fair Source surface only; the skill docs cover every command.
    const COMMERCIAL_CLI: &[&str] = &["slots", "server", "worker", "sdk", "linux-build"];
    const COMMERCIAL_MCP: &[&str] = &["xcloom_linux_build"];
    let is_oss_surface = cli_count == FAIR_SOURCE_CLI_COUNT && mcp_count == FAIR_SOURCE_MCP_COUNT;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");

    let is_ident_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    let mut skill_refs_corpus = String::new();
    let refs_dir = repo_root.join("skills/xcloom/references");
    if let Ok(rd) = fs::read_dir(&refs_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file()
                && p.extension().and_then(|s| s.to_str()) == Some("md")
                && let Ok(txt) = fs::read_to_string(&p)
            {
                skill_refs_corpus.push('\n');
                skill_refs_corpus.push_str(&txt);
            }
        }
    }

    for (rel, cli_labels, mcp_labels, include_skill_refs) in [
        (
            "README.md",
            &["cli subcommand"][..],
            &["mcp tool"][..],
            false,
        ),
        (
            "README.zh-CN.md",
            &["cli 子命令"][..],
            &["mcp 工具"][..],
            false,
        ),
        (
            "skills/xcloom/SKILL.md",
            &["cli subcommand"][..],
            &["mcp tool"][..],
            true,
        ),
    ] {
        let body = fs::read_to_string(repo_root.join(rel))
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));

        let cli_count_ok = if is_oss_surface {
            doc_mentions_count(&body, FAIR_SOURCE_CLI_COUNT, cli_labels)
        } else {
            doc_mentions_count(&body, FAIR_SOURCE_CLI_COUNT, cli_labels)
                || doc_mentions_count(&body, cli_count, cli_labels)
        };
        assert!(
            cli_count_ok,
            "{rel} missing CLI subcommand count phrase (expected Fair Source `{FAIR_SOURCE_CLI_COUNT}` or compiled `{cli_count}`)"
        );

        let mcp_count_ok = if is_oss_surface {
            doc_mentions_count(&body, FAIR_SOURCE_MCP_COUNT, mcp_labels)
        } else {
            doc_mentions_count(&body, FAIR_SOURCE_MCP_COUNT, mcp_labels)
                || doc_mentions_count(&body, mcp_count, mcp_labels)
        };
        assert!(
            mcp_count_ok,
            "{rel} missing MCP tool count phrase (expected Fair Source `{FAIR_SOURCE_MCP_COUNT}` or compiled `{mcp_count}`)"
        );

        let corpus = if include_skill_refs && !is_oss_surface {
            format!("{body}\n{skill_refs_corpus}")
        } else {
            body
        };

        let is_readme = rel.starts_with("README");
        let missing_cli: Vec<&str> = cli_subs
            .iter()
            .filter(|sub| !(is_readme && COMMERCIAL_CLI.contains(&sub.as_str())))
            .filter(|sub| !crate::skill_cli::corpus_mentions_subcommand(&corpus, sub))
            .map(String::as_str)
            .collect();
        assert!(
            missing_cli.is_empty(),
            "{rel} is missing CLI subcommands: {missing_cli:?}"
        );

        let bytes = corpus.as_bytes();
        let missing_mcp: Vec<&str> = mcp_names
            .iter()
            .filter(|tool| !(is_readme && COMMERCIAL_MCP.contains(&tool.as_str())))
            .filter(|tool| {
                let needle = tool.as_str();
                !corpus.match_indices(needle).any(|(idx, _)| {
                    let prev_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
                    let end = idx + needle.len();
                    let next_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
                    prev_ok && next_ok
                })
            })
            .map(String::as_str)
            .collect();
        assert!(
            missing_mcp.is_empty(),
            "{rel} is missing MCP tools: {missing_mcp:?}"
        );
    }
}

/// The Canvas UI package and its lockfile root carry the workspace version. The UI sources
/// ship only with the commercial `studio-ui` feature, so the check is compiled with it.
#[cfg(feature = "studio-ui")]
#[test]
fn canvas_ui_manifests_carry_the_workspace_version() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let parse_json = |rel: &str| -> Value {
        let path = repo_root.join(rel);
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read manifest {rel}: {e}"));
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("manifest {rel} is not valid JSON: {e}"))
    };
    let ui_pkg = parse_json("crates/xcloom-canvas/ui/package.json");
    let ui_lock = parse_json("crates/xcloom-canvas/ui/package-lock.json");
    for (what, v) in [
        ("package.json", &ui_pkg["version"]),
        ("package-lock.json", &ui_lock["version"]),
        (
            "package-lock.json packages[\"\"]",
            &ui_lock["packages"][""]["version"],
        ),
    ] {
        assert_eq!(
            v.as_str(),
            Some(env!("CARGO_PKG_VERSION")),
            "canvas ui {what}"
        );
    }
}

#[test]
fn verify_marketplace_manifests_and_root_skill_parity() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");

    let parse_json = |rel: &str| -> Value {
        let path = repo_root.join(rel);
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read manifest {rel}: {e}"));
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("manifest {rel} is not valid JSON: {e}"))
    };

    let server = parse_json("server.json");
    let glama = parse_json("glama.json");
    let mcp = parse_json(".cursor-plugin/mcp.json");
    let cursor_plugin = parse_json(".cursor-plugin/plugin.json");
    let claude_plugin = parse_json(".claude-plugin/plugin.json");
    let gemini_ext = parse_json("gemini-extension.json");

    // Official MCP Registry server.json requires description <= 100 UTF-8 characters.
    let server_desc = server["description"]
        .as_str()
        .expect("server.json missing string description")
        .trim();
    assert!(
        !server_desc.is_empty(),
        "server.json description must be non-empty"
    );
    assert!(
        server_desc.chars().count() <= 100,
        "server.json description exceeds 100 chars ({}): {server_desc}",
        server_desc.chars().count()
    );
    assert_eq!(server["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(
        server["repository"]["url"].as_str(),
        Some("https://github.com/xcloom/xcloom")
    );
    if let Some(packages) = server.get("packages").and_then(Value::as_array)
        && let Some(first) = packages.first()
    {
        assert_eq!(first["transport"]["type"].as_str(), Some("stdio"));
    }
    // The remote server signs in with MCP OAuth from the URL alone, so no header is required.
    let remotes = server["remotes"].as_array().expect("server.json remotes");
    assert!(!remotes.is_empty(), "server.json lists no remote");
    for remote in remotes {
        assert_eq!(remote["url"].as_str(), Some("https://cloud.xcloom.dev/mcp"));
        for header in remote["headers"].as_array().into_iter().flatten() {
            assert_eq!(
                header["isRequired"].as_bool(),
                Some(false),
                "server.json remote header must be optional (OAuth first): {header}"
            );
        }
    }

    assert_eq!(
        glama["$schema"].as_str(),
        Some("https://glama.ai/mcp/schemas/server.json")
    );
    assert!(
        glama["maintainers"]
            .as_array()
            .is_some_and(|m| m.iter().any(|v| v.as_str() == Some("xcloom"))),
        "glama.json missing maintainer xcloom"
    );

    assert_eq!(
        mcp["mcpServers"]["xcloom"]["command"].as_str(),
        Some("xcloom")
    );
    assert_eq!(mcp["mcpServers"]["xcloom"]["args"], json!(["mcp"]));

    assert_eq!(cursor_plugin["name"].as_str(), Some("xcloom"));
    assert_eq!(
        cursor_plugin["homepage"].as_str(),
        Some("https://xcloom.dev")
    );
    assert!(
        cursor_plugin["license"]
            .as_str()
            .is_some_and(|l| l.contains("Apache-2.0")),
        "cursor plugin license must include Apache-2.0 for skills"
    );
    assert_eq!(
        cursor_plugin["mcpServers"].as_str(),
        Some("./.cursor-plugin/mcp.json")
    );
    assert!(cursor_plugin["skills"].is_array());

    assert_eq!(claude_plugin["name"].as_str(), Some("xcloom"));
    assert_eq!(
        claude_plugin["homepage"].as_str(),
        Some("https://xcloom.dev")
    );
    assert!(
        claude_plugin["license"]
            .as_str()
            .is_some_and(|l| l.contains("Apache-2.0")),
        "claude plugin license must include Apache-2.0 for skills"
    );
    assert_eq!(
        claude_plugin["mcpServers"]["xcloom"]["command"].as_str(),
        Some("xcloom")
    );

    assert_eq!(gemini_ext["name"].as_str(), Some("xcloom"));
    assert_eq!(
        gemini_ext["contextFileName"].as_str(),
        Some("skills/xcloom/SKILL.md")
    );
    assert_eq!(
        gemini_ext["mcpServers"]["xcloom"]["command"].as_str(),
        Some("xcloom")
    );
    assert_eq!(gemini_ext["mcpServers"]["xcloom"]["args"], json!(["mcp"]));

    // Canonical skill lives under skills/xcloom/SKILL.md (no duplicate root SKILL.md or .mcp.json).
    assert!(repo_root.join("skills/xcloom/SKILL.md").is_file());
    assert!(!repo_root.join("SKILL.md").exists());
    assert!(!repo_root.join(".mcp.json").exists());
}

#[test]
fn wave17_cli_parsing_and_error_footer_contracts() {
    // 1. `xcloom sim snapshot {save|restore|list|delete}` requires explicit --udid on save/restore
    assert!(
        <Cli as clap::Parser>::try_parse_from([
            "xcloom",
            "sim",
            "snapshot",
            "save",
            "logged-in",
            "--bundle-id",
            "com.example.App",
        ])
        .is_err(),
        "sim snapshot save without --udid must be rejected"
    );
    assert!(
        <Cli as clap::Parser>::try_parse_from([
            "xcloom",
            "sim",
            "snapshot",
            "restore",
            "logged-in",
        ])
        .is_err(),
        "sim snapshot restore without --udid must be rejected"
    );
    assert!(
        crate::sim_launch_cli::validate_snapshot_explicit_udid("booted", "save").is_err(),
        "sim snapshot save must reject implicit 'booted'"
    );
    assert!(
        crate::sim_launch_cli::validate_snapshot_explicit_udid("BOOTED", "restore").is_err(),
        "sim snapshot restore must reject implicit 'BOOTED'"
    );
    assert!(
        crate::sim_launch_cli::validate_snapshot_explicit_udid("not-a-uuid", "save").is_err(),
        "sim snapshot save must reject non-UUID values"
    );
    assert_eq!(
        crate::sim_launch_cli::validate_snapshot_explicit_udid(
            "11111111-2222-3333-4444-555555555555",
            "save"
        )
        .unwrap(),
        "11111111-2222-3333-4444-555555555555"
    );

    let snap_save = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sim",
        "snapshot",
        "save",
        "logged-in",
        "--bundle-id",
        "com.example.App",
        "--udid",
        "11111111-2222-3333-4444-555555555555",
        "--keychain",
        "--note",
        "seeded user",
        "--overwrite",
        "--json",
    ])
    .expect("parse sim snapshot save");
    let Commands::Sim(sim_cmd) = snap_save.cmd else {
        panic!("expected Commands::Sim");
    };
    let crate::args::SimSub::Snapshot(snap) = sim_cmd.sub else {
        panic!("expected SimSub::Snapshot");
    };
    let Some(crate::args::SimSnapshotSub::Save {
        name,
        bundle_id,
        udid,
        keychain,
        overwrite,
        ..
    }) = snap.sub
    else {
        panic!("expected SimSnapshotSub::Save");
    };
    assert_eq!(name, "logged-in");
    assert_eq!(bundle_id, "com.example.App");
    assert_eq!(udid, "11111111-2222-3333-4444-555555555555");
    assert!(keychain);
    assert!(overwrite);

    // 2. `--seed` on `xcloom run` and `xcloom matrix`
    let run_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "run",
        "--device",
        "sim",
        "--seed",
        "logged-in",
        "--smoke",
    ])
    .expect("parse run --seed");
    let Commands::Run(run_args) = run_cli.cmd else {
        panic!("expected Commands::Run");
    };
    assert_eq!(run_args.seed.as_deref(), Some("logged-in"));
    assert!(run_args.smoke);

    let matrix_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "matrix",
        "--seed",
        "logged-in",
        "--states",
        "light,dark",
    ])
    .expect("parse matrix --seed");
    let Commands::Matrix(matrix_args) = matrix_cli.cmd else {
        panic!("expected Commands::Matrix");
    };
    assert_eq!(matrix_args.seed.as_deref(), Some("logged-in"));

    // 3. `xcloom disk` and `xcloom disk prune`
    let disk_prune = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "disk",
        "prune",
        "--safe",
        "--older-than-days",
        "14",
        "--category",
        "derived-data",
        "--json",
    ])
    .expect("parse disk prune");
    let Commands::Disk(disk_args) = disk_prune.cmd else {
        panic!("expected Commands::Disk");
    };
    let Some(crate::disk_cli::DiskSub::Prune {
        safe,
        apply,
        older_than_days,
        category,
        ..
    }) = disk_args.sub
    else {
        panic!("expected DiskSub::Prune");
    };
    assert!(safe);
    assert!(!apply);
    assert_eq!(older_than_days, Some(14));
    assert_eq!(category, vec!["derived-data".to_string()]);

    // 4. `xcloom explain` + 1-line stderr footer helper
    let explain_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "explain",
        "Provisioning profile doesn't include signing certificate",
        "--fix",
        "--json",
    ])
    .expect("parse explain");
    let Commands::Explain(ex_args) = explain_cli.cmd else {
        panic!("expected Commands::Explain");
    };
    assert!(ex_args.fix);
    assert!(!ex_args.apply);
    let footer = crate::explain_cli::format_error_footer(
        "Unable to install \"DemoApp\": error 0xe8008015 (A valid provisioning profile for this executable was not found.)",
    );
    assert!(
        footer
            .as_deref()
            .is_some_and(|line| line.starts_with("Hint:")),
        "expected Hint: footer for provisioning error, got: {footer:?}"
    );
    assert!(
        crate::explain_cli::format_error_footer("completely unrelated message 98765").is_none()
    );

    // 5. `xcloom order-profile --verify` + `--linkmap`
    let order_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "order-profile",
        "--verify",
        "--app",
        "/tmp/Base.app",
        "--ordered-app",
        "/tmp/Ordered.app",
        "--linkmap",
        "/tmp/LinkMap.txt",
        "--order-file",
        "/tmp/startup.order",
        "--rounds",
        "4",
        "--out-md",
        "/tmp/order.md",
        "--json",
    ])
    .expect("parse order-profile --verify");
    let Commands::OrderProfile(op_args) = order_cli.cmd else {
        panic!("expected Commands::OrderProfile");
    };
    assert!(op_args.verify);
    assert_eq!(op_args.rounds, 4);
    assert!(op_args.linkmap.is_some());
    assert!(op_args.order_file.is_some());

    // 6. `xcloom diff-ui`
    let diff_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "diff-ui",
        "--base-dir",
        "/tmp/base",
        "--head-dir",
        "/tmp/head",
        "--pixel-threshold",
        "10",
        "--max-changed-pct",
        "2.5",
        "--json",
    ])
    .expect("parse diff-ui");
    let Commands::DiffUi(du_args) = diff_cli.cmd else {
        panic!("expected Commands::DiffUi");
    };
    assert_eq!(du_args.pixel_threshold, Some(10));
    assert!((du_args.max_changed_pct.unwrap() - 2.5).abs() < 1e-6);

    // 7. `xcloom preview --live` (and reject `--live --prepare-only`)
    let prev_cli = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "preview",
        "--team-id",
        "TEAM123456",
        "--live",
        "--debounce-ms",
        "80",
        "--max-failures",
        "3",
        "--once",
        "--json",
    ])
    .expect("parse preview --live");
    let Commands::Preview(prev_args) = prev_cli.cmd else {
        panic!("expected Commands::Preview");
    };
    assert!(prev_args.live);
    assert_eq!(prev_args.debounce_ms, 80);
    assert_eq!(prev_args.max_failures, 3);
    assert!(prev_args.once);

    assert!(
        <Cli as clap::Parser>::try_parse_from([
            "xcloom",
            "preview",
            "--live",
            "--prepare-only",
            "/tmp/prep",
            "--relay-url",
            "https://preview.example.com",
        ])
        .is_err(),
        "`preview --live --prepare-only` must be rejected"
    );

    // 8. `xcloom explain --fix-id`
    let explain_fix_id = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "explain",
        "error: Sandbox: bash(1) deny(1) file-write /tmp/a",
        "--apply",
        "--fix-id",
        "user_script_sandboxing_denied",
    ])
    .expect("parse explain --fix-id");
    let Commands::Explain(ex_fix_args) = explain_fix_id.cmd else {
        panic!("expected Commands::Explain");
    };
    assert_eq!(
        ex_fix_args.fix_id.as_deref(),
        Some("user_script_sandboxing_denied")
    );
}

#[cfg(not(feature = "studio-ui"))]
#[test]
fn open_core_cli_help_and_mcp_schema_contain_no_canvas_studio_or_react_dag_ui_strings() {
    use clap::CommandFactory;
    let mut root = Cli::command();
    let mut texts = Vec::new();
    texts.push(root.render_long_help().to_string());
    for sub_name in ["clean", "dev", "canvas"] {
        if let Some(sub) = root.find_subcommand_mut(sub_name) {
            texts.push(sub.render_long_help().to_string());
            for leaf in sub.get_subcommands_mut() {
                texts.push(leaf.render_long_help().to_string());
            }
        }
    }
    let mcp_json = serde_json::to_string(&crate::mcp_server::mcp_tools_schema()).unwrap();
    texts.push(mcp_json);
    texts.push(xcloom_canvas::web_ui::CANVAS_INDEX_HTML.to_string());
    texts.push(xcloom_canvas::web_ui::CANVAS_PREVIEW_HTML_TEMPLATE.to_string());
    texts.push(xcloom_canvas::web_ui::render_preview_html(
        "node-1", "Home", 393, 852,
    ));
    let td = tempfile::tempdir().unwrap();
    let mut ws = xcloom_canvas::CanvasWorkspace::init_or_load(td.path(), Some("Root")).unwrap();
    let motion_err = ws
        .capture_motion_burst_from_host("root", 4, None)
        .unwrap_err();
    texts.push(format!("{motion_err:#}"));

    for hay in &texts {
        assert!(
            !hay.contains("Canvas Studio"),
            "open-core build must not expose 'Canvas Studio' string: {hay}"
        );
        assert!(
            !hay.contains("React DAG UI"),
            "open-core build must not expose 'React DAG UI' string: {hay}"
        );
    }
}

#[test]
fn build_summary_surfaces_delegated_targets_and_explicit_scan_cache_hits() {
    let summary = format_summary(&json!({
        "build_id": "local-direct-1",
        "status": "succeeded",
        "engine": "direct",
        "duration_sec": 3.4,
        "cas_hits": 12,
        "cas_misses": 1,
        "explicit_scan_cache_hits": 8,
        "delegated_targets": ["LegacyObjCWidget", "MetalShaders"],
    }));
    assert!(summary.contains("scan-cache 8"), "{summary}");
    assert!(
        summary.contains("delegated: LegacyObjCWidget, MetalShaders"),
        "{summary}"
    );

    let plain = format_summary(&json!({
        "build_id": "local-direct-2",
        "status": "succeeded",
        "engine": "direct",
        "duration_sec": 1.2,
        "explicit_scan_cache_hits": 0,
        "delegated_targets": [],
    }));
    assert!(!plain.contains("scan-cache"), "{plain}");
    assert!(!plain.contains("delegated:"), "{plain}");

    let local_build = format_summary(&json!({
        "build_id": "local_direct",
        "status": "succeeded",
        "mode": "build",
        "build_number": "1",
        "app_path": "/tmp/dd/Products/Debug-iphonesimulator/App.app",
    }));
    assert!(!local_build.contains("TestFlight"), "{local_build}");
    assert!(!local_build.contains("archive"), "{local_build}");
    let archived = format_summary(&json!({
        "build_id": "a1",
        "status": "succeeded",
        "mode": "archive",
        "archive_seconds": 2.5,
    }));
    assert!(archived.contains("(archive 2.5s)"), "{archived}");
    assert!(
        local_build.contains("app: /tmp/dd/Products/Debug-iphonesimulator/App.app"),
        "{local_build}"
    );
    let upload = format_summary(&json!({
        "build_id": "b1",
        "status": "succeeded",
        "mode": "testflight",
        "build_number": "202611240301",
    }));
    assert!(upload.contains("TestFlight #202611240301"), "{upload}");
}

#[test]
fn build_json_documents_carry_ok_for_success_and_failure() {
    use crate::build_flow::set_build_ok_field;
    let mut ok_doc = serde_json::json!({"status": "succeeded", "app_path": "/tmp/A.app"});
    set_build_ok_field(&mut ok_doc);
    assert_eq!(ok_doc["ok"], serde_json::json!(true));

    let mut failed = serde_json::json!({"status": "failed"});
    set_build_ok_field(&mut failed);
    assert_eq!(failed["ok"], serde_json::json!(false));

    // An explicit value and other document kinds are left alone.
    let mut explicit = serde_json::json!({"status": "succeeded", "ok": false});
    set_build_ok_field(&mut explicit);
    assert_eq!(explicit["ok"], serde_json::json!(false));
    let mut plan = serde_json::json!({"status": "dry_run"});
    set_build_ok_field(&mut plan);
    assert!(plan.get("ok").is_none());
}

#[test]
fn json_usage_error_keeps_missing_argument_names_and_tips() {
    let render = |argv: &[&str]| {
        let Err(err) = Cli::try_parse_from(argv) else {
            panic!("expected a usage error for {argv:?}");
        };
        usage_error_message(&err.render().to_string())
    };
    let missing = render(&["xcloom", "preflight", "--json"]);
    assert_eq!(
        missing,
        "the following required arguments were not provided: <TARGET>"
    );
    let unknown = render(&["xcloom", "preflight", "--bogus-flag", "App.ipa"]);
    assert!(unknown.contains("'--bogus-flag'"), "{unknown}");
    assert!(!unknown.contains("Usage:"), "{unknown}");
    assert!(!unknown.contains('\n'), "{unknown}");
    // An unknown --platform lists the valid names and the closest one, without clap's footer.
    let platform = render(&["xcloom", "build", "--platform", "ios-simualtor", "--json"]);
    assert_eq!(
        platform,
        "invalid value 'ios-simualtor' for '--platform <PLATFORM>' [possible values: ios, \
         ios-simulator, macos, visionos, tvos, watchos] tip: a similar value exists: 'ios-simulator'"
    );
}

#[test]
fn sim_snapshot_list_json_wraps_in_structured_ok_object() {
    let td = tempfile::tempdir().unwrap();
    let store = xcloom_sim::snapshot::SimSnapshotStore::new(td.path());
    let snaps = xcloom_sim::snapshot::list_app_snapshots(&store, None).unwrap();
    let report = xcloom_sim::snapshot::SimSnapshotListReport::new(store.root(), snaps);
    let doc = serde_json::to_value(&report).unwrap();
    assert_eq!(doc["ok"], serde_json::json!(true));
    assert_eq!(doc["count"], serde_json::json!(0));
    assert_eq!(
        doc["store"].as_str(),
        Some(td.path().to_string_lossy().as_ref())
    );
    assert!(doc["snapshots"].is_array());

    // Also verify CLI argument parsing and real handler execution for `xcloom sim snapshot list --json`.
    let parsed = <Cli as clap::Parser>::try_parse_from([
        "xcloom",
        "sim",
        "snapshot",
        "list",
        "--bundle-id",
        "com.example.App",
        "--json",
    ])
    .expect("parse sim snapshot list --json");
    let Commands::Sim(sim_cmd) = parsed.cmd else {
        panic!("expected Commands::Sim");
    };
    let crate::args::SimSub::Snapshot(snap) = sim_cmd.sub else {
        panic!("expected SimSub::Snapshot");
    };
    let Some(list_sub) = snap.sub else {
        panic!("expected SimSnapshotSub::List");
    };
    match &list_sub {
        crate::args::SimSnapshotSub::List {
            bundle_id,
            json: sub_json,
        } => {
            assert_eq!(bundle_id.as_deref(), Some("com.example.App"));
            assert!(*sub_json);
        }
        other => panic!("expected SimSnapshotSub::List, got {other:?}"),
    }
    // Execute the real `run_sim_snapshot_sub` CLI handler end-to-end (filtered to an unused bundle ID).
    crate::sim_launch_cli::run_sim_snapshot_sub(list_sub, true)
        .expect("run_sim_snapshot_sub(List) should succeed");
}

#[test]
fn sim_flow_help_example_parses_as_flow_steps() {
    use clap::CommandFactory;
    let root = Cli::command();
    let flow = root
        .find_subcommand("sim")
        .and_then(|s| s.find_subcommand("flow"))
        .expect("sim flow");
    let help = flow.get_after_help().expect("after_help").to_string();
    let json = &help[help.find('[').unwrap()..=help.rfind(']').unwrap()];
    let steps: Vec<xcloom_sim::SimFlowStep> = serde_json::from_str(json).unwrap();
    assert_eq!(steps.len(), 5);
    assert!(help.contains("--record demo.mp4"));
}

#[test]
fn version_names_the_package_version_and_the_commit_when_known() {
    let v = crate::LONG_VERSION;
    let pkg = env!("CARGO_PKG_VERSION");
    assert!(v.starts_with(pkg), "{v}");
    let suffix = &v[pkg.len()..];
    if !suffix.is_empty() {
        let commit = suffix
            .strip_prefix(" (")
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or_else(|| panic!("unexpected suffix in {v:?}"));
        assert!(
            !commit.is_empty()
                && commit.len() <= 12
                && commit.chars().all(|c| c.is_ascii_hexdigit()),
            "{v}"
        );
    }
    let rendered = <crate::Cli as clap::CommandFactory>::command().render_version();
    assert_eq!(rendered.trim(), format!("xcloom {v}"));
}

#[cfg(all(feature = "cloud-server", not(feature = "embedded-server")))]
#[tokio::test]
async fn server_without_embedded_server_points_at_xcloom_server_binary() {
    let err = crate::cluster_cli::run_server_cmd(None, Some(1), None)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("run `xcloom-server`"), "{err}");
    assert!(err.contains("--features embedded-server"), "{err}");

    let tmp = tempfile::tempdir().unwrap();
    let err = crate::cluster_cli::run_keys_sub(
        KeysSub::RotateReencrypt {
            state_dir: Some(tmp.path().to_path_buf()),
            conn: AdminConnArgs {
                url: String::new(),
                ssh: String::new(),
                admin_token: String::new(),
            },
        },
        Output::new(true),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("xcloom-server keys rotate-reencrypt --state-dir"),
        "{err}"
    );
    assert!(
        !tmp.path().join("xcloom.db").exists(),
        "must not touch the state directory"
    );
}
