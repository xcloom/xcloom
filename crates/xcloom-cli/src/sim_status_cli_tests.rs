use super::*;
use xcloom_sim::boot::SimPlatformFamily;
use xcloom_sim::lease::{SimLease, SimPoolBudgetSource};

#[test]
fn sim_status_aggregates_rss_classifies_slim_stock_owners_orphans_and_renders_no_color_tui() {
    let u1 = "11111111-AAAA-BBBB-CCCC-000000000001";
    let u2 = "22222222-AAAA-BBBB-CCCC-000000000002";
    let u3 = "33333333-AAAA-BBBB-CCCC-000000000003";

    let devices = vec![
        SimulatorDevice {
            udid: u1.into(),
            name: "iPhone 17 Pro".into(),
            runtime: "iOS.26.4".into(),
            state: "Booted".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: String::new(),
        },
        SimulatorDevice {
            udid: u2.into(),
            name: "iPhone Duo".into(),
            runtime: "iOS.27.1".into(),
            state: "Booted".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "iPhone-Duo".into(),
        },
        SimulatorDevice {
            udid: u3.into(),
            name: "iPad Pro 13-inch".into(),
            runtime: "iOS.26.4".into(),
            state: "Booted".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: String::new(),
        },
        SimulatorDevice {
            udid: "44444444-0000-0000-0000-000000000004".into(),
            name: "iPhone 16e".into(),
            runtime: "iOS.26.4".into(),
            state: "Shutdown".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: String::new(),
        },
    ];

    let leases = vec![
        // u1: Active lease owned by claude agent PID 500
        SimLeaseView {
            lease: SimLease {
                udid: u1.into(),
                device_name: "iPhone 17 Pro".into(),
                runtime: "iOS.26.4".into(),
                platform_family: SimPlatformFamily::Ios,
                owner_pid: 501,
                owner_start_time: None,
                acquired_at_epoch_secs: 1000,
                heartbeat_at_epoch_secs: 1000,
                expires_at_epoch_secs: 1600,
                ttl_secs: 600,
                reaper_pid: None,
                booted_by_xcloom: true,
                adopted: false,
                slim: true,
                slim_plan: None,
                ..SimLease::default()
            },
            state: LeaseState::Active,
        },
        // u2: Orphaned lease booted by XCLoom (owner exited)
        SimLeaseView {
            lease: SimLease {
                udid: u2.into(),
                device_name: "iPhone Duo".into(),
                runtime: "iOS.27.1".into(),
                platform_family: SimPlatformFamily::Ios,
                owner_pid: 99999,
                owner_start_time: None,
                acquired_at_epoch_secs: 500,
                heartbeat_at_epoch_secs: 500,
                expires_at_epoch_secs: 1100,
                ttl_secs: 600,
                reaper_pid: None,
                booted_by_xcloom: true,
                adopted: false,
                slim: true,
                slim_plan: None,
                ..SimLease::default()
            },
            state: LeaseState::OwnerExited,
        },
    ];

    // Build synthetic `ps -axo pid=,ppid=,rss=,command=` output:
    // - u1: 3 daemons (`<= 85` -> slim), 256 MiB total, owned by shell 501 under `claude` 500
    // - u2: 2 daemons (`<= 85` -> slim), 128 MiB total, orphaned
    // - u3: 90 daemons (`> 85` -> stock), foreign owned by `codex` PID 700
    let mut ps_text = String::new();
    ps_text.push_str("  500     1  40960 /opt/homebrew/bin/claude -p test\n");
    ps_text.push_str("  501   500   4096 /bin/zsh -c xcloom sim test\n");
    ps_text.push_str(&format!(
            " 1000     1  65536 /RuntimeRoot/sbin/launchd_sim /Users/dev/Library/Developer/CoreSimulator/Devices/{u1}/data/var/run/launchd_bootstrap.plist\n"
        ));
    ps_text.push_str(
        " 1001  1000 131072 /RuntimeRoot/System/Library/CoreServices/SpringBoard.app/SpringBoard\n",
    );
    ps_text.push_str(" 1002  1000  65536 /RuntimeRoot/usr/libexec/backboardd\n");

    ps_text.push_str(&format!(
            " 2000     1 131072 /RuntimeRoot/sbin/launchd_sim /Users/dev/Library/Developer/CoreSimulator/Devices/{u2}/data/bootstrap.plist\n"
        ));

    ps_text.push_str("  700     1  32768 /usr/local/bin/codex exec --full-auto\n");
    ps_text.push_str(&format!(
        "  701   700   8192 xcrun simctl launch {u3} com.acme.app\n"
    ));
    ps_text.push_str(&format!(
            " 3000     1  16384 /RuntimeRoot/sbin/launchd_sim /Users/dev/Library/Developer/CoreSimulator/Devices/{u3}/data/bootstrap.plist\n"
        ));
    ps_text.push_str(" 3001  3000   4096 /RuntimeRoot/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/cloudd\n");
    for i in 2..=89u32 {
        ps_text.push_str(&format!(
            " {}  3000   1024 /RuntimeRoot/usr/libexec/daemon_{i}\n",
            3000 + i
        ));
    }

    let ps_rows = parse_ps_snapshot(&ps_text);
    let ctx = SimStatusHostContext {
        now_secs: 1200,
        budget: SimPoolBudget {
            max_slim_slots: 12,
            max_concurrent_boots: 2,
            host_ram_gb: Some(192),
            source: SimPoolBudgetSource::HardwareAdaptive,
        },
        loads: (3.45, 2.10, 1.80),
        builtin_slim_ready: true,
        boot_queue_backend: "builtin".to_string(),
        sim_boot_path: None,
        active_boot_slots: Vec::new(),
    };
    let rep = build_sim_status_report_from_inputs(&devices, &leases, &ps_rows, &ctx);

    assert_eq!(rep.booted_count, 3);
    assert_eq!(rep.available_pool_count, 4);
    assert_eq!(rep.max_concurrent_sims, 12);
    assert_eq!(rep.max_concurrent_boots, 2);
    assert_eq!(rep.host_ram_gb, Some(192));
    assert_eq!(rep.budget_source, "hardware-adaptive");
    assert!(rep.builtin_slim_ready);
    assert_eq!(rep.boot_queue_backend, "builtin");
    assert!(!rep.sim_boot_installed);
    // Pool-aligned accounting: 2 XCLoom-booted slim sims (1 + 1) = 2 managed slot units;
    // foreign stock simulator (u3) is tracked separately as 3 unmanaged slot units.
    assert_eq!(rep.weighted_slots_used_thirds, 2);
    assert_eq!(rep.foreign_slots_used_thirds, 3);
    assert_eq!(rep.active_leases_count, 1);
    assert_eq!(rep.orphan_xcloom_count, 1);
    assert_eq!(rep.foreign_count, 1);

    let e1 = &rep.booted[0];
    assert_eq!(e1.mode, "slim");
    assert_eq!(e1.daemon_count, 3);
    assert_eq!(e1.rss_bytes, (65536 + 131072 + 65536) * 1024);
    assert_eq!(e1.owner_agent, "claude");
    assert_eq!(e1.status, "leased");
    assert_eq!(e1.remaining_ttl_secs, Some(400));

    let e2 = &rep.booted[1];
    assert_eq!(e2.mode, "slim");
    assert_eq!(e2.status, "orphan (xcloom)");
    assert_eq!(
        e2.recommended_action.as_deref(),
        Some("xcloom sim lease --reap-once")
    );

    let e3 = &rep.booted[2];
    assert_eq!(e3.mode, "stock");
    assert_eq!(e3.daemon_count, 90);
    assert_eq!(e3.owner_agent, "codex");
    assert_eq!(e3.status, "foreign");
    assert_eq!(e3.protection, "foreign (do not touch)");
    assert_eq!(e3.recommended_action, None);
    assert_eq!(rep.memory_metric, "rss");
    assert_eq!(rep.total_rusage_pids, 0);
    assert_eq!(rep.total_rss_fallback_pids, 94);

    // NO_COLOR TUI output must contain zero ANSI escape sequences, render "builtin-slim ready"
    // by default, and NEVER mention external `simslim`!
    let tui = render_sim_status_tui(&rep, false, None);
    assert!(
        !tui.contains("\x1b["),
        "unexpected ANSI escape in NO_COLOR output: {tui}"
    );
    assert!(tui.contains("╭─ XCLoom Simulator Fleet"));
    assert!(
        tui.contains("2/12 (192.0 GiB)"),
        "unexpected TUI header: {tui}"
    );
    assert!(
        tui.contains("Foreign: 1 not managed by XCLoom, would take 3 slots (not in Slots)"),
        "unexpected TUI header: {tui}"
    );
    assert!(
        tui.contains("builtin-slim ready"),
        "unexpected TUI header: {tui}"
    );
    assert!(
        !tui.contains("simslim"),
        "TUI must never mention simslim: {tui}"
    );
    assert!(tui.contains("BootGate: 2"), "unexpected TUI header: {tui}");
    assert!(tui.contains("claude:501"));
    assert!(tui.contains("orphan (xcloom)"));
    assert!(tui.contains("foreign [do not touch]"));
    assert!(tui.contains("xcloom sim lease --reap-once"));
    assert!(
        rep.recommendations.iter().all(|r| !r.contains("simslim")),
        "recommendations must never ask to install simslim: {:?}",
        rep.recommendations
    );

    // When a host boot queue (`sim-boot` or `custom_sim_boot`) is configured, header shows
    // `"builtin-slim + boot-queue"` (still never requiring or mentioning `simslim`).
    let mut queue_ctx = ctx.clone();
    queue_ctx.boot_queue_backend = "sim-boot".to_string();
    queue_ctx.sim_boot_path = Some(PathBuf::from("/usr/local/bin/sim-boot"));
    let queue_rep = build_sim_status_report_from_inputs(&devices, &leases, &ps_rows, &queue_ctx);
    assert!(queue_rep.sim_boot_installed);
    assert_eq!(queue_rep.boot_queue_backend, "sim-boot");
    let queue_tui = render_sim_status_tui(&queue_rep, false, None);
    assert!(
        queue_tui.contains("builtin-slim + boot-queue"),
        "expected boot-queue header, got: {queue_tui}"
    );
    assert!(!queue_tui.contains("simslim"));

    let mut custom_ctx = ctx.clone();
    custom_ctx.boot_queue_backend = "custom_sim_boot".to_string();
    let custom_rep = build_sim_status_report_from_inputs(&devices, &leases, &ps_rows, &custom_ctx);
    let custom_tui = render_sim_status_tui(&custom_rep, false, None);
    assert!(
        custom_tui.contains("builtin-slim + boot-queue"),
        "expected custom boot-queue header, got: {custom_tui}"
    );

    // Env-overridden budget renders `(env)` tag clearly.
    let mut env_ctx = ctx.clone();
    env_ctx.budget = SimPoolBudget {
        max_slim_slots: 4,
        max_concurrent_boots: 3,
        host_ram_gb: Some(192),
        source: SimPoolBudgetSource::Env,
    };
    let env_rep = build_sim_status_report_from_inputs(&devices, &leases, &ps_rows, &env_ctx);
    let env_tui = render_sim_status_tui(&env_rep, false, None);
    assert!(
        env_tui.contains("■■□□ 2/4 (env)"),
        "unexpected env TUI: {env_tui}"
    );
    assert!(env_tui.contains("BootGate: 3"));

    // JSON schema serialization roundtrip with adaptive budget & builtin-slim fields.
    let as_json = serde_json::to_value(&rep).unwrap();
    assert_eq!(as_json["ok"], serde_json::json!(true));
    assert_eq!(as_json["builtin_slim_ready"], serde_json::json!(true));
    assert_eq!(as_json["boot_queue_backend"], serde_json::json!("builtin"));
    assert!(as_json.get("simslim_installed").is_none());
    assert_eq!(as_json["host_ram_gb"], serde_json::json!(192));
    assert_eq!(
        as_json["budget_source"],
        serde_json::json!("hardware-adaptive")
    );
    assert_eq!(as_json["weighted_slots_used_thirds"], serde_json::json!(2));
    assert_eq!(as_json["foreign_slots_used_thirds"], serde_json::json!(3));
    assert_eq!(as_json["max_concurrent_boots"], serde_json::json!(2));
    assert_eq!(as_json["booted"].as_array().unwrap().len(), 3);
}

#[test]
fn sim_status_slot_accounting_matches_pool_admission_for_stock_leases_adopted_and_foreign() {
    let u_stock_xcloom = "AAAA0001-0000-4000-8000-000000000001";
    let u_adopted = "BBBB0002-0000-4000-8000-000000000002";
    let u_foreign = "CCCC0003-0000-4000-8000-000000000003";

    let devices = vec![
        SimulatorDevice {
            udid: u_stock_xcloom.into(),
            name: "iPhone 17 Pro".into(),
            runtime: "iOS.26.4".into(),
            state: "Booted".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: String::new(),
        },
        SimulatorDevice {
            udid: u_adopted.into(),
            name: "iPhone 17".into(),
            runtime: "iOS.26.4".into(),
            state: "Booted".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: String::new(),
        },
        SimulatorDevice {
            udid: u_foreign.into(),
            name: "iPhone 16".into(),
            runtime: "iOS.26.4".into(),
            state: "Booted".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: String::new(),
        },
    ];

    let leases = vec![
        // XCLoom-booted stock lease (`slim = false` => 3 slot units in pool even if ps shows few daemons).
        SimLeaseView {
            lease: SimLease {
                udid: u_stock_xcloom.into(),
                device_name: "iPhone 17 Pro".into(),
                runtime: "iOS.26.4".into(),
                platform_family: SimPlatformFamily::Ios,
                owner_pid: 0,
                owner_start_time: None,
                acquired_at_epoch_secs: 1000,
                heartbeat_at_epoch_secs: 1000,
                expires_at_epoch_secs: 2000,
                ttl_secs: 1000,
                reaper_pid: None,
                booted_by_xcloom: true,
                adopted: false,
                slim: false,
                slim_plan: None,
                ..SimLease::default()
            },
            state: LeaseState::Active,
        },
        // Adopted foreign simulator (`booted_by_xcloom = false` => 0 XCLoom pool slot units).
        SimLeaseView {
            lease: SimLease {
                udid: u_adopted.into(),
                device_name: "iPhone 17".into(),
                runtime: "iOS.26.4".into(),
                platform_family: SimPlatformFamily::Ios,
                owner_pid: 0,
                owner_start_time: None,
                acquired_at_epoch_secs: 1000,
                heartbeat_at_epoch_secs: 1000,
                expires_at_epoch_secs: 2000,
                ttl_secs: 1000,
                reaper_pid: None,
                booted_by_xcloom: false,
                adopted: true,
                slim: false,
                slim_plan: None,
                ..SimLease::default()
            },
            state: LeaseState::Active,
        },
    ];

    // Minimal ps rows (low daemon count): heuristic would falsely guess "slim" for u_stock_xcloom,
    // whereas the pool uses `lease.slim == false` => 3 units!
    let ps_rows = parse_ps_snapshot(&format!(
            "1000 1 4096 /RuntimeRoot/sbin/launchd_sim /Devices/{u_stock_xcloom}/data/var/run/launchd_bootstrap.plist\n\
             2000 1 4096 /RuntimeRoot/sbin/launchd_sim /Devices/{u_adopted}/data/var/run/launchd_bootstrap.plist\n\
             3000 1 4096 /RuntimeRoot/sbin/launchd_sim /Devices/{u_foreign}/data/var/run/launchd_bootstrap.plist\n"
        ));
    let ctx = SimStatusHostContext {
        now_secs: 1200,
        budget: SimPoolBudget {
            max_slim_slots: 4,
            max_concurrent_boots: 2,
            host_ram_gb: Some(32),
            source: SimPoolBudgetSource::HardwareAdaptive,
        },
        loads: (1.0, 1.0, 1.0),
        builtin_slim_ready: true,
        boot_queue_backend: "builtin".into(),
        sim_boot_path: None,
        active_boot_slots: Vec::new(),
    };
    let rep = build_sim_status_report_from_inputs(&devices, &leases, &ps_rows, &ctx);
    let pool_raw_leases: Vec<SimLease> = leases.iter().map(|lv| lv.lease.clone()).collect();
    let pool_thirds = xcloom_sim::lease::weighted_active_xcloom_slots_thirds(
        &pool_raw_leases,
        &devices,
        ctx.now_secs,
    );
    assert_eq!(pool_thirds, 3);
    assert_eq!(
        rep.weighted_slots_used_thirds, pool_thirds,
        "sim status must match pool admission slot accounting exactly"
    );
    assert_eq!(rep.foreign_count, 2);
    assert_eq!(rep.foreign_slots_used_thirds, 2);
}

#[test]
fn sim_status_reports_ri_phys_footprint_metric_and_labels_tui() {
    let u1 = "55555555-AAAA-BBBB-CCCC-000000000005";
    let devices = vec![SimulatorDevice {
        udid: u1.into(),
        name: "iPhone 17 Pro".into(),
        runtime: "iOS.26.4".into(),
        state: "Booted".into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: String::new(),
    }];
    // Inflated ps RSS (2 GiB total) vs true ri_phys_footprint (300 MiB total).
    let mut ps_rows = parse_ps_snapshot(&format!(
            " 4000     1 1048576 /RuntimeRoot/sbin/launchd_sim /Devices/{u1}/data/var/run/launchd_bootstrap.plist\n\
              4001  4000 1048576 /RuntimeRoot/System/Library/CoreServices/SpringBoard.app/SpringBoard\n"
        ));
    ps_rows[0].phys_footprint_bytes = Some(100 * 1024 * 1024);
    ps_rows[1].phys_footprint_bytes = Some(200 * 1024 * 1024);

    let ctx = SimStatusHostContext {
        now_secs: 1200,
        budget: SimPoolBudget {
            max_slim_slots: 8,
            max_concurrent_boots: 2,
            host_ram_gb: Some(64),
            source: SimPoolBudgetSource::HardwareAdaptive,
        },
        loads: (1.25, 1.10, 0.95),
        builtin_slim_ready: true,
        boot_queue_backend: "builtin".into(),
        sim_boot_path: None,
        active_boot_slots: Vec::new(),
    };

    let rep = build_sim_status_report_from_inputs(&devices, &[], &ps_rows, &ctx);
    let expected_fp = 300 * 1024 * 1024;
    assert_eq!(rep.memory_metric, "ri_phys_footprint");
    assert_eq!(rep.total_phys_footprint_bytes, expected_fp);
    assert_eq!(rep.total_rss_bytes, expected_fp);
    assert_eq!(rep.booted[0].phys_footprint_bytes, expected_fp);
    assert_eq!(rep.booted[0].rss_bytes, expected_fp);

    let as_json = serde_json::to_value(&rep).unwrap();
    assert_eq!(
        as_json["memory_metric"],
        serde_json::json!("ri_phys_footprint")
    );
    assert_eq!(
        as_json["total_phys_footprint_bytes"],
        serde_json::json!(expected_fp)
    );
    assert_eq!(as_json["total_rss_bytes"], serde_json::json!(expected_fp));
    assert_eq!(
        as_json["booted"][0]["phys_footprint_bytes"],
        serde_json::json!(expected_fp)
    );
    assert_eq!(
        as_json["booted"][0]["rss_bytes"],
        serde_json::json!(expected_fp)
    );

    let tui = render_sim_status_tui(&rep, false, None);
    assert!(
        tui.contains("Phys Footprint:"),
        "missing Phys Footprint header: {tui}"
    );
    assert!(
        tui.contains("PHYS FOOTPRINT"),
        "missing PHYS FOOTPRINT column: {tui}"
    );
    assert!(
        tui.contains("ri_phys_footprint"),
        "missing ri_phys_footprint footer: {tui}"
    );

    let doctor_line = format_doctor_one_line_summary(&rep);
    assert!(
        doctor_line.contains("phys_footprint=300.0 MiB"),
        "unexpected doctor summary: {doctor_line}"
    );
    assert_eq!(rep.total_rusage_pids, 2);
    assert_eq!(rep.total_rss_fallback_pids, 0);
    assert_eq!(rep.booted[0].rusage_pids, 2);
    assert_eq!(rep.booted[0].rss_fallback_pids, 0);
}

#[test]
fn sim_status_never_recommends_shutting_down_unowned_foreign_simulators() {
    let u_foreign = "77777777-AAAA-BBBB-CCCC-000000000007";
    let devices = vec![SimulatorDevice {
        udid: u_foreign.into(),
        name: "iPhone 17".into(),
        runtime: "iOS.26.4".into(),
        state: "Booted".into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: String::new(),
    }];
    let ps_rows = parse_ps_snapshot(&format!(
            " 5000     1 16384 /RuntimeRoot/sbin/launchd_sim /Devices/{u_foreign}/data/var/run/launchd_bootstrap.plist\n"
        ));
    let ctx = SimStatusHostContext {
        now_secs: 1200,
        budget: SimPoolBudget {
            max_slim_slots: 8,
            max_concurrent_boots: 2,
            host_ram_gb: Some(64),
            source: SimPoolBudgetSource::HardwareAdaptive,
        },
        loads: (1.0, 1.0, 1.0),
        builtin_slim_ready: true,
        boot_queue_backend: "builtin".into(),
        sim_boot_path: None,
        active_boot_slots: Vec::new(),
    };

    let rep = build_sim_status_report_from_inputs(&devices, &[], &ps_rows, &ctx);
    assert_eq!(rep.booted.len(), 1);
    let entry = &rep.booted[0];
    assert_eq!(entry.status, "foreign");
    assert_eq!(entry.protection, "foreign (do not touch)");
    assert_eq!(
        entry.recommended_action, None,
        "foreign simulators must NEVER have a shutdown recommended_action"
    );
    assert!(
        rep.recommendations
            .iter()
            .all(|r| !r.contains("simctl shutdown")),
        "recommendations must NEVER contain `simctl shutdown` for foreign simulators: {:?}",
        rep.recommendations
    );
    let raw_json = serde_json::to_string(&rep).unwrap();
    assert!(
        !raw_json.contains("simctl shutdown"),
        "serialized JSON must never recommend `simctl shutdown` on foreign simulators: {raw_json}"
    );
}

#[test]
fn sim_status_memory_metric_reports_ri_phys_footprint_mixed_rss_and_none_honestly() {
    let u1 = "88888888-AAAA-BBBB-CCCC-000000000008";
    let device = SimulatorDevice {
        udid: u1.into(),
        name: "iPhone 17".into(),
        runtime: "iOS.26.4".into(),
        state: "Booted".into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: String::new(),
    };
    let ctx = SimStatusHostContext {
        now_secs: 1200,
        budget: SimPoolBudget {
            max_slim_slots: 8,
            max_concurrent_boots: 2,
            host_ram_gb: Some(64),
            source: SimPoolBudgetSource::HardwareAdaptive,
        },
        loads: (1.0, 1.0, 1.0),
        builtin_slim_ready: true,
        boot_queue_backend: "builtin".into(),
        sim_boot_path: None,
        active_boot_slots: Vec::new(),
    };

    // 1. Zero sampled PIDs -> "none" (NEVER falsely "ri_phys_footprint")
    let empty_rep = build_sim_status_report_from_inputs(&[], &[], &[], &ctx);
    assert_eq!(empty_rep.memory_metric, "none");
    assert_eq!(empty_rep.total_rusage_pids, 0);
    assert_eq!(empty_rep.total_rss_fallback_pids, 0);

    // 2. Mixed: 1 PID with rusage + 1 PID with RSS fallback -> "mixed"
    let mut mixed_ps = parse_ps_snapshot(&format!(
            " 6000     1 16384 /RuntimeRoot/sbin/launchd_sim /Devices/{u1}/data/var/run/launchd_bootstrap.plist\n\
              6001  6000 32768 /RuntimeRoot/System/Library/CoreServices/SpringBoard.app/SpringBoard\n"
        ));
    mixed_ps[0].phys_footprint_bytes = Some(10 * 1024 * 1024);
    mixed_ps[1].phys_footprint_bytes = None;
    let mixed_rep =
        build_sim_status_report_from_inputs(std::slice::from_ref(&device), &[], &mixed_ps, &ctx);
    assert_eq!(mixed_rep.memory_metric, "mixed");
    assert_eq!(mixed_rep.total_rusage_pids, 1);
    assert_eq!(mixed_rep.total_rss_fallback_pids, 1);
    assert_eq!(mixed_rep.booted[0].rusage_pids, 1);
    assert_eq!(mixed_rep.booted[0].rss_fallback_pids, 1);

    // 3. Only RSS fallback -> "rss"
    mixed_ps[0].phys_footprint_bytes = None;
    let rss_rep =
        build_sim_status_report_from_inputs(std::slice::from_ref(&device), &[], &mixed_ps, &ctx);
    assert_eq!(rss_rep.memory_metric, "rss");
    assert_eq!(rss_rep.total_rusage_pids, 0);
    assert_eq!(rss_rep.total_rss_fallback_pids, 2);

    // 4. All PIDs have rusage -> "ri_phys_footprint"
    mixed_ps[0].phys_footprint_bytes = Some(10 * 1024 * 1024);
    mixed_ps[1].phys_footprint_bytes = Some(20 * 1024 * 1024);
    let fp_rep = build_sim_status_report_from_inputs(&[device], &[], &mixed_ps, &ctx);
    assert_eq!(fp_rep.memory_metric, "ri_phys_footprint");
    assert_eq!(fp_rep.total_rusage_pids, 2);
    assert_eq!(fp_rep.total_rss_fallback_pids, 0);
}

#[test]
fn classify_agent_token_matches_executable_basename_not_worktree_paths() {
    assert_eq!(
        classify_agent_token("/opt/homebrew/bin/claude -p test"),
        Some("claude")
    );
    assert_eq!(
        classify_agent_token("/usr/local/bin/codex exec --full-auto"),
        Some("codex")
    );
    assert_eq!(
        classify_agent_token("/usr/local/bin/sim-boot DEADBEEF"),
        Some("boot-queue")
    );
    assert_eq!(
        classify_agent_token("/usr/local/bin/agy --headless"),
        Some("antigravity")
    );
    assert_eq!(
            classify_agent_token(
                "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/MacOS/Simulator"
            ),
            Some("xcode")
        );
    assert_eq!(
        classify_agent_token(
            "node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"
        ),
        Some("claude")
    );

    // Unrelated binary or script living inside a `.claude/worktrees` path MUST NOT classify as `"claude"`.
    assert_eq!(
        classify_agent_token(
            "/Users/dev/demo/.claude/worktrees/01a1e582/target/debug/my-helper --flag"
        ),
        None
    );
    assert_eq!(
        classify_agent_token(
            "/usr/bin/python3 /Users/dev/demo/.claude/worktrees/01a1e582/scripts/run.py"
        ),
        None
    );
    assert_eq!(
        classify_agent_token("/bin/zsh -c /Users/dev/demo/.claude/worktrees/01a1e582/build.sh"),
        None
    );
}

fn width_fixture() -> SimFleetStatusReport {
    let entry = |udid: &str,
                 name: &str,
                 mode: &str,
                 mem: &str,
                 owner: &str,
                 pid: Option<u32>,
                 ttl: Option<u64>,
                 status: &str,
                 protection: &str| {
        serde_json::json!({
            "udid": udid, "short_udid": &udid[..8], "name": name,
            "runtime": "iOS.27.2.iPhone19.4", "mode": mode, "daemon_count": 124,
            "phys_footprint_bytes": 1_568_794_368u64, "phys_footprint_human": mem,
            "rusage_pids": 124, "rss_fallback_pids": 0, "rss_bytes": 1_568_794_368u64,
            "rss_human": mem, "owner_agent": owner, "owner_pid": pid,
            "remaining_ttl_secs": ttl, "status": status, "protection": protection,
        })
    };
    serde_json::from_value(serde_json::json!({
            "ok": true, "booted_count": 3, "available_pool_count": 115,
            "max_concurrent_sims": 12, "max_concurrent_boots": 2, "host_ram_gb": 512,
            "budget_source": "hardware-adaptive", "weighted_slots_used_thirds": 4,
            "foreign_slots_used_thirds": 2, "active_leases_count": 1, "orphan_xcloom_count": 1,
            "foreign_count": 1, "memory_metric": "ri_phys_footprint", "total_rusage_pids": 242,
            "total_rss_fallback_pids": 0, "total_phys_footprint_bytes": 3_312_618_704u64,
            "total_phys_footprint_human": "3.1 GiB", "total_rss_bytes": 3_312_618_704u64,
            "total_rss_human": "3.1 GiB", "load_avg_1m": 57.87, "load_avg_5m": 50.0,
            "load_avg_15m": 41.5, "builtin_slim_ready": true, "boot_queue_backend": "sim-boot",
            "sim_boot_installed": true,
            "booted": [
                entry("06846610-4978-47BF-8633-F8EBA45984F4", "Review checkout flow on iPhone Duo",
                      "slim", "1.5 GiB", "external", Some(31288), None, "foreign",
                      "foreign (do not touch)"),
                entry("981C8288-1111-2222-3333-444455556666", "iPhone 17 Pro", "slim",
                      "512.0 MiB", "claude", Some(12345), Some(1799), "leased", "leased"),
                entry("7A7A7A7A-1111-2222-3333-444455556666", "iPad Pro 13-inch (M5)", "stock",
                      "1.1 GiB", "unknown", None, None, "orphan (xcloom-booted)", "orphan"),
            ],
            "recommendations": [
                "Foreign simulator 06846610 (Review checkout flow on iPhone Duo, owner=external) is not managed by XCLoom; do not touch.",
                "Orphan simulator 7A7A7A7A was booted by XCLoom and has no lease; shut it down with: xcloom sim shutdown 7A7A7A7A-1111-2222-3333-444455556666",
            ],
        }))
        .unwrap()
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c2 in chars.by_ref() {
                if c2 == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn sim_status_fits_80_100_120_160_columns_and_keeps_the_fixed_layout_without_a_width() {
    let rep = width_fixture();
    let fixed = render_sim_status_tui(&rep, false, None);
    let fixed_widest = fixed.lines().map(|l| l.chars().count()).max().unwrap();
    assert!(
        fixed_widest > 120,
        "fixture must overflow narrow terminals: {fixed_widest}"
    );
    assert!(
        fixed.contains("PHYS FOOTPRINT") && fixed.contains("slim (124p)"),
        "{fixed}"
    );

    for width in [80, 100, 120, 160] {
        for color in [false, true] {
            let text = strip_ansi(&render_sim_status_tui(&rep, color, Some(width)));
            for line in text.lines() {
                assert!(
                    line.chars().count() <= width,
                    "{width} cols, color={color}: {} chars in {line:?}\n{text}",
                    line.chars().count()
                );
            }
            for needle in [
                "XCLoom Simulator Fleet",
                "Slots: ",
                "Foreign: 1 not managed by XCLoom",
                "BootGate: 2",
                "iPhone 17 Pro",
                "foreign [do not touch]",
                "leased",
                "orphan (xcloom-booted)",
                "claude:12345",
                "Memory: macOS proc_pid_rusage",
                "xcloom sim shutdown 7A7A7A7A-1111-2222-3333-444455556666",
            ] {
                // Word-wrapped notes may break a phrase across lines.
                let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
                assert!(
                    flat.contains(needle),
                    "{width} cols lacks {needle:?}:\n{text}"
                );
            }
        }
    }
    // Labels read `Pool: 2 booted`, like `Slots:` and `Leased:`, never `Pool : 2`.
    assert!(fixed.contains("│ Pool: "), "{fixed}");
    assert!(!fixed.contains(" :"), "{fixed}");
    // Wide enough terminals get exactly the fixed layout.
    assert_eq!(render_sim_status_tui(&rep, false, Some(160)), fixed);
    // 100 and 120 columns drop the UDID and daemon count; 80 uses two lines per device.
    let at_100 = render_sim_status_tui(&rep, false, Some(100));
    assert!(
        at_100.contains("  DEVICE ") && !at_100.contains("UDID"),
        "{at_100}"
    );
    let at_80 = render_sim_status_tui(&rep, false, Some(80));
    assert!(
        at_80.contains("    06846610  external:31288  foreign [do not touch]"),
        "{at_80}"
    );
}

/// The slot budget is sized from whole GiB of RAM, so the header says GiB, not GB.
#[test]
fn budget_tag_labels_host_ram_in_binary_units() {
    assert_eq!(
        format_budget_source_tag(Some(512), "hardware-adaptive"),
        "512.0 GiB"
    );
    assert_eq!(
        format_budget_source_tag(Some(16), "hardware-adaptive"),
        "16.0 GiB"
    );
    assert_eq!(format_budget_source_tag(Some(512), "env"), "env");
}
