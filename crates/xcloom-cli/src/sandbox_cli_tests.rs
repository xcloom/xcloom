use super::board_and_chaos::{execute_chaos_check, execute_sandbox_scenario};
use super::peripherals::ChaosScenarioConfig;
use super::run_sim::{
    execute_run_sim_cancellable, finalize_run_sim_chaos_status, parse_vp_net_events, VpNetSummary,
};
use super::*;
use serde_json::json;
use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tempfile::TempDir;
use xcloom_sandbox::{
    encode_rgba_to_png, NetworkProfile, RgbaFrame, SystemScenario, VirtualPeripheralController,
};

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
            sym_err.to_string().contains("symlink") || sym_err.to_string().contains("O_NOFOLLOW"),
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
            fifo_err.to_string().contains("non-regular") || fifo_err.to_string().contains("FIFO"),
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
