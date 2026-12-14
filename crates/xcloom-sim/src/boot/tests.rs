use super::fake::*;
use super::slim::{FileLock, PREBOOT_SLIM_LOCK_NAME, SLIM_LEDGER_NAME};
use super::*;
use std::cell::Cell;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::rc::Rc;
use xcloom_test_support::PlistWriteNoSyncExt;

fn args_has_print_disabled(args: &[String]) -> bool {
    args.iter().any(|a| a == "print-disabled")
}

fn shutdown_iphone(udid: &str) -> SimulatorDevice {
    SimulatorDevice {
        udid: udid.into(),
        name: "iPhone 17".into(),
        runtime: "iOS.26.0".into(),
        state: "Shutdown".into(),
        is_available: true,
        platform_family: SimPlatformFamily::Ios,
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".into(),
    }
}

#[test]
fn boot_cmd_template_parses_json_and_plain_argv_and_requires_udid_placeholder() {
    assert_eq!(
        parse_boot_cmd_template(r#"["/opt/q/boot", "--slim", "{udid}"]"#).unwrap(),
        vec!["/opt/q/boot", "--slim", "{udid}"]
    );
    assert_eq!(
        parse_boot_cmd_template("  queue-boot  --wait {udid} ").unwrap(),
        vec!["queue-boot", "--wait", "{udid}"]
    );
    assert!(parse_boot_cmd_template("queue-boot --wait").is_err());
    assert!(parse_boot_cmd_template("   ").is_err());
    assert!(parse_boot_cmd_template(r#"["a", 1]"#).is_err());
    assert_eq!(
        expand_boot_cmd_template(&["q".into(), "--udid={udid}".into()], "ABC"),
        vec!["q", "--udid=ABC"]
    );
}

#[test]
fn external_boot_hook_replaces_simctl_boot_and_waits_until_booted() {
    let list_calls = Rc::new(Cell::new(0usize));
    let lc = list_calls.clone();
    let mut runner = FakeRunner::new(move |prog, args| {
        if prog == "/opt/queue/boot" {
            return ok("");
        }
        if args.get(1).map(String::as_str) == Some("list") {
            lc.set(lc.get() + 1);
            // First poll: still booting; second poll: Booted
            let state = if lc.get() < 2 { "Booting" } else { "Booted" };
            return ok(&devices_json(&[("HOOK-1", "iPhone 17", state)]));
        }
        ok("")
    });
    let opts = BootOptions {
        slim: true,
        deterministic_status_bar: false,
        boot_cmd: Some(parse_boot_cmd_template("/opt/queue/boot --wait {udid}").unwrap()),
        legacy_queue_bin: Some(PathBuf::from("/should/not/run/sim-boot")),
        lock_dir: None,
        devices_root: None,
        launchd_tmp_root: None,
        reject_already_booted: false,
        ..BootOptions::default()
    };
    let rep = boot_device_with(&mut runner, &shutdown_iphone("HOOK-1"), &opts).unwrap();
    assert_eq!(rep.method, "external-hook");
    assert!(runner.ran(&["/opt/queue/boot", "--wait", "HOOK-1"]));
    assert!(
        !runner.ran(&["simctl", "boot"]),
        "simctl boot must not run: {:?}",
        runner.calls
    );
    assert!(
        !runner.ran(&["bootstatus", "HOOK-1", "-b"]),
        "bootstatus -b would boot the device"
    );
    assert!(runner.ran(&["simctl", "bootstatus", "HOOK-1"]));
    assert!(!runner.ran(&["launchctl", "bootout"]));
    assert!(!runner.calls.iter().any(|c| c[0].ends_with("sim-boot")));
    assert_eq!(runner.pauses, 1);
    assert!(rep.slim.is_none());

    // A failing hook surfaces as an error, never a silent fallback to `simctl boot`.
    let mut failing = FakeRunner::new(|prog, _| {
        if prog == "/opt/queue/boot" {
            fail(2, "queue full")
        } else {
            ok("")
        }
    });
    let err = boot_device_with(&mut failing, &shutdown_iphone("HOOK-1"), &opts).unwrap_err();
    assert!(format!("{err:#}").contains("queue full"));
    assert!(!failing.ran(&["simctl", "boot"]));
}

#[test]
fn builtin_slim_reports_stopped_not_running_and_failed_daemons() {
    // When `launchctl list` fails, runtime slim falls back to individual `bootout` calls and
    // classifies stopped, not_running, and failed daemons cleanly.
    let mut runner = FakeRunner::new(|_, args| {
        let svc = args.last().cloned().unwrap_or_default();
        if args.get(1).map(String::as_str) != Some("spawn") {
            return ok("");
        }
        if svc == "list" {
            return fail(1, "launchctl list unavailable");
        }
        match svc.as_str() {
            "system/com.apple.cloudd" | "system/com.apple.homed" => ok(""),
            "system/com.apple.searchd" => fail(5, "Boot-out failed: 5: Input/output error"),
            _ => fail(3, "Boot-out failed: 3: No such process"),
        }
    });
    let opts = BootOptions {
        slim: true,
        ..BootOptions::default()
    };
    let rep = boot_device_with(&mut runner, &shutdown_iphone("SLIM-1"), &opts).unwrap();
    assert!(
        runner.ran(&["spawn", "SLIM-1", "launchctl", "list"]),
        "runtime slim must always attempt `launchctl list` first"
    );
    let slim = rep.slim.clone().expect("builtin slim report");
    assert_eq!(slim.stopped, vec!["com.apple.cloudd", "com.apple.homed"]);
    assert_eq!(slim.failed.len(), 1);
    assert_eq!(slim.failed[0].label, "com.apple.searchd");
    assert!(slim.failed[0].detail.contains("Input/output error"));
    assert_eq!(
        slim.stopped.len() + slim.not_running.len() + slim.failed.len(),
        SLIM_DISABLED_DAEMONS.len()
    );
    assert!(rep.method_summary().contains("2 stopped"));
    assert!(rep.method_summary().contains("1 failed"));

    // Stock boot runs zero bootouts.
    let mut stock = stock_runner();
    let rep = boot_device_with(
        &mut stock,
        &shutdown_iphone("SLIM-1"),
        &BootOptions::default(),
    )
    .unwrap();
    assert!(!stock.ran(&["launchctl", "bootout"]));
    assert!(rep.slim.is_none());
}

#[test]
fn runtime_slim_always_queries_launchctl_list_first_even_without_preboot() {
    let mut runner = FakeRunner::new(|_, args| {
        if args.ends_with(&["launchctl".to_string(), "list".to_string()]) {
            return ok(
                "PID\tStatus\tLabel\n100\t0\tcom.apple.SpringBoard\n200\t0\tcom.apple.bird\n",
            );
        }
        ok("")
    });
    // `devices_root = None`, `launchd_tmp_root = None` -> preboot_slim_applied == false,
    // yet runtime sweep MUST still query `launchctl list` once and issue only 1 `bootout`.
    let opts = BootOptions {
        slim: true,
        devices_root: None,
        launchd_tmp_root: None,
        ..BootOptions::default()
    };
    let rep = boot_device_with(&mut runner, &shutdown_iphone("RT-ONLY-1"), &opts).unwrap();
    assert!(!rep.preboot_slim_applied);
    assert_eq!(rep.method, "xcloom-flock+builtin-slim");
    let slim = rep.slim.expect("slim report");
    assert_eq!(slim.stopped, vec!["com.apple.bird"]);
    assert_eq!(slim.not_running.len(), SLIM_DISABLED_DAEMONS.len() - 1);
    assert!(slim.failed.is_empty());
    let bootout_calls = runner
        .calls
        .iter()
        .filter(|c| c.iter().any(|a| a == "bootout"))
        .count();
    assert_eq!(
        bootout_calls, 1,
        "runtime-only slim must run `launchctl list` first and bootout only loaded daemons (got {bootout_calls})"
    );
}

#[test]
fn already_booted_device_is_left_untouched() {
    let mut runner = FakeRunner::new(|_, _| ok(""));
    let mut dev = shutdown_iphone("RUNNING-1");
    dev.state = "Booted".into();
    let opts = BootOptions {
        slim: true,
        deterministic_status_bar: true,
        ..BootOptions::default()
    };
    let rep = boot_device_with(&mut runner, &dev, &opts).unwrap();
    assert!(rep.already_booted);
    assert!(
        runner.calls.is_empty(),
        "touched a running simulator: {:?}",
        runner.calls
    );
}

#[test]
fn native_boot_failure_is_not_ignored() {
    let mut runner = FakeRunner::new(|_, args| {
        if args.get(1).map(String::as_str) == Some("boot") {
            fail(149, "Unable to boot device: runtime unavailable")
        } else {
            ok("")
        }
    });
    let err = boot_device_with(
        &mut runner,
        &shutdown_iphone("X-1"),
        &BootOptions::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("runtime unavailable"));
}

#[test]
fn detects_universal_simulator_families_and_status_bar_support() {
    let sample = br#"{
        "devices": {
            "com.apple.CoreSimulator.SimRuntime.iOS-26-0": [
                {
                    "udid": "11111111-1111-1111-1111-111111111111",
                    "name": "iPhone 17 Pro",
                    "state": "Booted",
                    "isAvailable": true,
                    "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro"
                },
                {
                    "udid": "22222222-2222-2222-2222-222222222222",
                    "name": "iPad Pro 13-inch",
                    "state": "Shutdown",
                    "isAvailable": true,
                    "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.iPad-Pro-13-inch"
                }
            ],
            "com.apple.CoreSimulator.SimRuntime.watchOS-26-0": [
                {
                    "udid": "33333333-3333-3333-3333-333333333333",
                    "name": "Apple Watch Ultra 3",
                    "state": "Shutdown",
                    "isAvailable": true,
                    "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Ultra-3-49mm"
                }
            ],
            "com.apple.CoreSimulator.SimRuntime.tvOS-26-0": [
                {
                    "udid": "44444444-4444-4444-4444-444444444444",
                    "name": "Apple TV 4K (3rd generation)",
                    "state": "Shutdown",
                    "isAvailable": true,
                    "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.Apple-TV-4K-3rd-generation-4K"
                }
            ],
            "com.apple.CoreSimulator.SimRuntime.xrOS-26-0": [
                {
                    "udid": "55555555-5555-5555-5555-555555555555",
                    "name": "Apple Vision Pro",
                    "state": "Shutdown",
                    "isAvailable": true,
                    "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.Apple-Vision-Pro"
                }
            ]
        }
    }"#;
    let devs = parse_simctl_devices_json(sample, false).unwrap();
    assert_eq!(devs.len(), 5);

    let by_name = |n: &str| devs.iter().find(|d| d.name == n).unwrap();
    let iphone = by_name("iPhone 17 Pro");
    assert_eq!(iphone.platform_family, SimPlatformFamily::Ios);
    assert!(iphone.platform_family.supports_status_bar_override());
    assert_eq!(
        iphone
            .platform_family
            .default_viewport(&iphone.device_type_id),
        (393.0, 852.0)
    );

    let ipad = by_name("iPad Pro 13-inch");
    assert_eq!(ipad.platform_family, SimPlatformFamily::Ios);
    assert!(ipad.platform_family.supports_status_bar_override());
    assert_eq!(
        ipad.platform_family.default_viewport(&ipad.device_type_id),
        (1024.0, 1366.0)
    );

    let watch = by_name("Apple Watch Ultra 3");
    assert_eq!(watch.platform_family, SimPlatformFamily::WatchOs);
    assert!(!watch.platform_family.supports_status_bar_override());

    let tv = by_name("Apple TV 4K (3rd generation)");
    assert_eq!(tv.platform_family, SimPlatformFamily::TvOs);
    assert!(!tv.platform_family.supports_status_bar_override());
    assert_eq!(
        tv.platform_family.default_viewport(&tv.device_type_id),
        (1920.0, 1080.0)
    );

    let vision = by_name("Apple Vision Pro");
    assert_eq!(vision.platform_family, SimPlatformFamily::VisionOs);
    assert!(!vision.platform_family.supports_status_bar_override());
}

#[test]
fn simctl_json_handles_xcode15_16_26_27_schemas_space_runtimes_and_semantic_sort() {
    let fixture = "\u{feff}{\"devices\":{
        \"iOS 16.4\": [
            {\"udid\":\"AA-16\",\"name\":\"iPhone 14\",\"state\":\"Shutdown\",\"availability\":\"(available)\"}
        ],
        \"com.apple.CoreSimulator.SimRuntime.iOS-9-3\": [
            {\"udid\":\"AA-09\",\"name\":\"iPhone 6s\",\"state\":\"Shutdown\",\"isAvailable\":true}
        ],
        \"com.apple.CoreSimulator.SimRuntime.iOS-18-2\": [
            {\"udid\":\"AA-18\",\"name\":\"iPhone 16\",\"state\":\"Shutdown\",\"isAvailable\":true,\"deviceTypeIdentifier\":\"com.apple.CoreSimulator.SimDeviceType.iPhone-16\"},
            {\"udid\":\"DEAD-18\",\"name\":\"Broken Sim\",\"state\":\"Shutdown\",\"isAvailable\":false,\"availabilityError\":\"runtime profile not found\"}
        ],
        \"com.apple.CoreSimulator.SimRuntime.iOS-26-1\": [
            {\"udid\":\"AA-26\",\"name\":\"iPhone 17\",\"state\":\"Shutdown\"}
        ],
        \"com.apple.CoreSimulator.SimRuntime.visionOS-27-0\": [
            {\"udid\":\"AA-27\",\"name\":\"Apple Vision Pro (Xcode 27)\",\"state\":\"Shutdown\",\"deviceType\":\"com.apple.CoreSimulator.SimDeviceType.Apple-Vision-Pro-2\"},
            {\"udid\":\"\",\"name\":\"Missing UDID\",\"state\":\"Booted\"}
        ]
    }}";

    let devs = parse_simctl_devices_json(fixture.as_bytes(), false).unwrap();
    let udids: Vec<&str> = devs.iter().map(|d| d.udid.as_str()).collect();
    assert_eq!(udids, vec!["AA-27", "AA-26", "AA-18", "AA-16", "AA-09"]);
    assert_eq!(devs[0].runtime, "visionOS.27.0");
    assert_eq!(devs[0].platform_family, SimPlatformFamily::VisionOs);
    assert_eq!(devs[3].runtime, "iOS.16.4");
    assert_eq!(devs[4].runtime, "iOS.9.3");

    let booted_only = parse_simctl_devices_json(fixture.as_bytes(), true).unwrap();
    assert!(booted_only.is_empty());
}

#[test]
fn simctl_json_handles_empty_or_missing_devices_map_and_case_insensitive_booted() {
    let empty = parse_simctl_devices_json(b"{}", false).unwrap();
    assert!(empty.is_empty());

    let lower_booted = br#"{"devices":{"com.apple.CoreSimulator.SimRuntime.tvOS-27-1":[{"udid":"TV-1","name":"Apple TV","state":"booted","availability":"(unavailable, runtime missing)"},{"udid":"TV-2","name":"Living Room TV","state":"booted"}]}}"#;
    let booted = parse_simctl_devices_json(lower_booted, true).unwrap();
    assert_eq!(booted.len(), 1);
    assert_eq!(booted[0].udid, "TV-2");
    assert_eq!(booted[0].state, "Booted");
    assert_eq!(booted[0].platform_family, SimPlatformFamily::TvOs);
}

#[test]
fn detects_iphone_duo_device_types_display_aliases_and_viewports() {
    for duo_id in [
        "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo",
        "com.apple.CoreSimulator.SimDeviceType.V68",
        "iPhone19,4",
        "iPhone Duo",
        "IPHONE-DUO",
    ] {
        assert!(
            is_iphone_duo_device_type(duo_id),
            "expected Duo match for {duo_id}"
        );
        assert_eq!(
            SimPlatformFamily::Ios.default_viewport(duo_id),
            (466.0, 678.0),
            "cover default viewport for {duo_id}"
        );
        for cover_alias in ["cover", "outer", "folded", "primary"] {
            let target: SimDisplayTarget = cover_alias.parse().unwrap();
            assert_eq!(target, SimDisplayTarget::Primary);
            assert_eq!(
                SimPlatformFamily::Ios.default_viewport_for_display(duo_id, Some(target)),
                (466.0, 678.0)
            );
        }
        for inner_alias in ["inner", "unfolded", "main", "primary-1"] {
            let target: SimDisplayTarget = inner_alias.parse().unwrap();
            assert_eq!(target, SimDisplayTarget::Primary1);
            assert_eq!(
                SimPlatformFamily::Ios.default_viewport_for_display(duo_id, Some(target)),
                (951.0, 669.0)
            );
        }
    }

    assert_eq!(
        serde_json::to_string(&SimDisplayTarget::Primary1).unwrap(),
        "\"primary-1\""
    );
    assert_eq!(
        serde_json::from_str::<SimDisplayTarget>("\"primary-1\"").unwrap(),
        SimDisplayTarget::Primary1
    );

    for std_iphone in [
        "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro",
        "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro",
        "iPhone 17 Pro",
    ] {
        assert!(!is_iphone_duo_device_type(std_iphone));
        assert_eq!(
            SimPlatformFamily::Ios.default_viewport(std_iphone),
            (393.0, 852.0)
        );
        assert_eq!(
            SimPlatformFamily::Ios.default_viewport_for_display(std_iphone, None),
            (393.0, 852.0)
        );
        assert_eq!(
            SimPlatformFamily::Ios
                .default_viewport_for_display(std_iphone, Some(SimDisplayTarget::Primary)),
            (393.0, 852.0)
        );
        assert_eq!(
            SimPlatformFamily::Ios
                .default_viewport_for_display(std_iphone, Some(SimDisplayTarget::Primary1)),
            (393.0, 852.0)
        );
    }

    assert!("carplay-ext".parse::<SimDisplayTarget>().is_err());

    let sample = br#"{
        "devices": {
            "com.apple.CoreSimulator.SimRuntime.iOS-27-1": [
                {
                    "udid": "D0000000-0000-0000-0000-000000000001",
                    "name": "iPhone Duo",
                    "state": "Shutdown",
                    "isAvailable": true,
                    "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo"
                }
            ]
        }
    }"#;
    let devs = parse_simctl_devices_json(sample, false).unwrap();
    assert_eq!(devs.len(), 1);
    assert!(devs[0].is_iphone_duo());
    assert_eq!(
        devs[0]
            .platform_family
            .default_viewport(&devs[0].device_type_id),
        (466.0, 678.0)
    );
}

#[test]
fn portable_three_tier_boot_resolver_and_devicetype_exact_matcher() {
    let td = tempfile::tempdir().expect("tempdir");
    let custom_bin = td.path().join("custom-sim-boot");
    #[cfg(unix)]
    xcloom_test_support::write_cached_stub_script(&custom_bin, "#!/bin/sh\nexit 0\n");
    #[cfg(not(unix))]
    fs::write(&custom_bin, "#!/bin/sh\nexit 0\n").unwrap();

    let non_exec = td.path().join("non-exec-boot");
    fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

    let path_dir = td.path().join("bin");
    fs::create_dir_all(&path_dir).unwrap();
    let path_sim_boot = path_dir.join("sim-boot");
    #[cfg(unix)]
    xcloom_test_support::write_cached_stub_script(&path_sim_boot, "#!/bin/sh\nexit 0\n");
    #[cfg(not(unix))]
    fs::write(&path_sim_boot, "#!/bin/sh\nexit 0\n").unwrap();

    let b1 =
        resolve_boot_backend_from_inputs(custom_bin.to_str(), None, Some(path_dir.as_os_str()))
            .expect("tier 1 valid custom bin");
    assert_eq!(b1.as_str(), "custom_sim_boot");
    assert!(resolve_boot_backend_from_inputs(
        Some("/nonexistent/xcloom-missing-boot"),
        None,
        Some(path_dir.as_os_str()),
    )
    .is_err());
    #[cfg(unix)]
    assert!(
        resolve_boot_backend_from_inputs(non_exec.to_str(), None, Some(path_dir.as_os_str()),)
            .is_err()
    );

    let b2 = resolve_boot_backend_from_inputs(None, None, Some(path_dir.as_os_str()))
        .expect("tier 2 PATH sim-boot");
    assert_eq!(b2, BootBackend::SimBoot(path_sim_boot));
    assert_eq!(b2.as_str(), "sim-boot");

    let empty_dir = td.path().join("empty_bin");
    fs::create_dir_all(&empty_dir).unwrap();
    let b3 = resolve_boot_backend_from_inputs(None, None, Some(empty_dir.as_os_str()))
        .expect("tier 3 xcrun_simctl_boot fallback");
    assert_eq!(b3, BootBackend::XcrunSimctlBoot);
    assert_eq!(b3.as_str(), "xcrun_simctl_boot");

    let devicetypes_json = br#"{
        "devicetypes": [
            {"identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro", "name": "iPhone 18 Pro", "productFamily": "iPhone"},
            {"identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-17", "name": "iPhone 17", "productFamily": "iPhone"},
            {"identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo", "name": "iPhone Duo", "productFamily": "iPhone"},
            {"identifier": "com.apple.CoreSimulator.SimDeviceType.Apple-Watch", "name": "Apple Watch Series 11", "productFamily": "Apple Watch"}
        ]
    }"#;
    let dts = parse_sim_devicetypes_map(devicetypes_json).expect("parse devicetypes");
    let devs = vec![
        SimulatorDevice {
            udid: "11111111-1111-4000-8000-000000000001".into(),
            name: "iPhone 18 Pro".into(),
            runtime: "iOS.27.3".into(),
            state: "Booted".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
        },
        SimulatorDevice {
            udid: "22222222-2222-4000-8000-000000000002".into(),
            name: "Custom QA iPhone".into(),
            runtime: "iOS.27.3".into(),
            state: "Shutdown".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".into(),
        },
        SimulatorDevice {
            udid: "33333333-3333-4000-8000-000000000003".into(),
            name: "iPhone 17 Custom".into(),
            runtime: "iOS.27.3".into(),
            state: "Shutdown".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".into(),
        },
        SimulatorDevice {
            udid: "44444444-4444-4000-8000-000000000004".into(),
            name: "iPhone Duo".into(),
            runtime: "iOS.27.3".into(),
            state: "Shutdown".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo".into(),
        },
        SimulatorDevice {
            udid: "55555555-5555-4000-8000-000000000005".into(),
            name: "iPhone 17".into(),
            runtime: "iOS.27.3".into(),
            state: "Shutdown".into(),
            is_available: true,
            platform_family: SimPlatformFamily::Ios,
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-17".into(),
        },
    ];
    let cands = select_shutdown_native_iphone_candidates(&devs, &dts);
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].udid, "55555555-5555-4000-8000-000000000005");

    let ps_out = "\
  101 Fri Nov 20 00:01:00 2026 /sbin/launchd
91208 Fri Nov 20 00:59:12 2026 launchd_sim /Users/test/Library/Developer/CoreSimulator/Devices/DEAD0000-0000-4000-8000-000000000001/data/var/run/launchd_bootstrap.plist
";
    assert_eq!(
        parse_sim_boot_instance_token_from_ps(ps_out, "dead0000-0000-4000-8000-000000000001")
            .as_deref(),
        Some("91208:1795136352")
    );
    assert_eq!(
        parse_sim_boot_instance_token_from_ps(ps_out, "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"),
        None
    );
}

fn dict_of(path: &std::path::Path) -> plist::Dictionary {
    xcloom_core::plist_ext::read_plist_preserving_format(path)
        .unwrap()
        .0
}

fn dict_of_bytes(bytes: &[u8]) -> plist::Dictionary {
    plist::Value::from_reader(std::io::Cursor::new(bytes))
        .unwrap()
        .into_dictionary()
        .unwrap()
}

fn slim_ledger_of(plist: &std::path::Path) -> Option<SlimKeyLedger> {
    let raw = fs::read(plist.parent().unwrap().join(SLIM_LEDGER_NAME)).ok()?;
    Some(serde_json::from_slice(&raw).unwrap())
}

/// Answers `launchctl print-disabled` with nothing disabled; everything else succeeds.
fn stock_runner() -> FakeRunner {
    FakeRunner::new(|_, args| {
        if args.iter().any(|a| a == "print-disabled") {
            return print_disabled(&[]);
        }
        ok("")
    })
}

#[test]
fn preboot_slim_records_written_keys_and_undoes_them_on_stock() {
    let td = tempfile::tempdir().expect("tempdir");
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    fs::create_dir_all(&devices_root).unwrap();
    fs::create_dir_all(&tmp_root).unwrap();

    // 1. Simulator with NO pre-existing disabled.plist
    let udid_fresh = "11111111-1111-4000-8000-000000000010";
    fs::create_dir_all(devices_root.join(udid_fresh)).unwrap();
    let fresh_plist = sim_disabled_plist_path(&tmp_root, udid_fresh).unwrap();
    let fresh_launchd_dir = fresh_plist.parent().unwrap().to_path_buf();

    let plist_existed_before_boot = Rc::new(Cell::new(false));
    let seen_flag = plist_existed_before_boot.clone();
    let fresh_plist_check = fresh_plist.clone();
    let mut runner = FakeRunner::new(move |_, args| {
        if args.get(1).map(String::as_str) == Some("boot") {
            seen_flag.set(fresh_plist_check.is_file());
        }
        if args.get(1).map(String::as_str) == Some("spawn") {
            return fail(3, "Boot-out failed: 3: No such process");
        }
        ok("")
    });
    let slim_opts = BootOptions {
        slim: true,
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        ..BootOptions::default()
    };
    let rep = boot_device_with(&mut runner, &shutdown_iphone(udid_fresh), &slim_opts).unwrap();
    assert!(
        plist_existed_before_boot.get(),
        "disabled.plist must be written BEFORE `xcrun simctl boot` executes"
    );
    assert!(rep.preboot_slim_applied);
    assert_eq!(rep.method, "xcloom-flock+builtin-preboot-slim");
    assert_eq!(rep.boot_backend, "xcrun_simctl_boot");
    assert!(fresh_plist.is_file());
    for legacy in ["disabled.plist.xcloom-orig", ".xcloom-no-orig"] {
        assert!(
            !fresh_launchd_dir.join(legacy).exists(),
            "no whole-file backup or absence marker is written ({legacy})"
        );
    }
    let ledger = slim_ledger_of(&fresh_plist).expect("per-key slim ledger");
    assert!(ledger.created_file);
    assert_eq!(ledger.writes.len(), SLIM_DISABLED_DAEMONS.len());
    assert!(ledger
        .writes
        .iter()
        .all(|w| w.before.is_none() && w.written));
    assert_eq!(
        ledger.sha256_after_write.len(),
        64,
        "the SHA-256 of the file after the write is recorded"
    );

    let (dict, fmt) = xcloom_core::plist_ext::read_plist_preserving_format(&fresh_plist).unwrap();
    assert_eq!(fmt, xcloom_core::plist_ext::PlistFormat::Xml);
    for label in SLIM_DISABLED_DAEMONS {
        assert_eq!(
            dict.get(label).and_then(|v| v.as_boolean()),
            Some(true),
            "expected {label} disabled in pre-boot plist"
        );
    }
    for preserved in [
        "com.apple.apsd",
        "com.apple.appstored",
        "com.apple.itunesstored",
        "com.apple.storekitd",
    ] {
        assert!(
            dict.get(preserved).is_none(),
            "must preserve App Store / StoreKit / Push daemon {preserved}"
        );
    }

    // Second slim boot on the same simulator undoes the first record and writes a new one that
    // still knows the file did not exist.
    let mut runner2 = FakeRunner::new(|_, _| ok(""));
    let rep2 = boot_device_with(&mut runner2, &shutdown_iphone(udid_fresh), &slim_opts).unwrap();
    assert!(rep2.preboot_slim_applied);
    assert!(slim_ledger_of(&fresh_plist).unwrap().created_file);

    // `--stock` boot removes the XCLoom-created file BEFORE `xcrun simctl boot`, and checks the
    // boot with `launchctl print-disabled`.
    let plist_removed_before_stock_boot = Rc::new(Cell::new(false));
    let removed_flag = plist_removed_before_stock_boot.clone();
    let fresh_plist_stock = fresh_plist.clone();
    let mut stock_runner_1 = FakeRunner::new(move |_, args| {
        if args.get(1).map(String::as_str) == Some("boot") {
            removed_flag.set(!fresh_plist_stock.exists());
        }
        if args.iter().any(|a| a == "print-disabled") {
            return print_disabled(&[]);
        }
        ok("")
    });
    let stock_opts = BootOptions {
        slim: false,
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        ..BootOptions::default()
    };
    let stock_rep = boot_device_with(
        &mut stock_runner_1,
        &shutdown_iphone(udid_fresh),
        &stock_opts,
    )
    .unwrap();
    assert!(
        plist_removed_before_stock_boot.get(),
        "disabled.plist must be restored/removed BEFORE stock `xcrun simctl boot`"
    );
    assert!(!stock_rep.preboot_slim_applied);
    assert_eq!(stock_rep.method, "xcloom-flock-stock");
    assert!(stock_rep.stock_verified);
    assert!(stock_runner_1.ran(&["launchctl", "print-disabled", "system"]));
    assert!(!fresh_plist.exists());
    assert!(slim_ledger_of(&fresh_plist).is_none());

    // 2. Simulator WITH pre-existing XML `disabled.plist`
    let udid_existing = "22222222-2222-4000-8000-000000000020";
    fs::create_dir_all(devices_root.join(udid_existing)).unwrap();
    let existing_plist = sim_disabled_plist_path(&tmp_root, udid_existing).unwrap();
    let existing_dir = existing_plist.parent().unwrap();
    fs::create_dir_all(existing_dir).unwrap();
    let orig_xml_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.acme.keep.false</key>
	<false/>
	<key>com.acme.keep.true</key>
	<true/>
	<key>com.apple.cloudd</key>
	<false/>
</dict>
</plist>
"#;
    fs::write(&existing_plist, orig_xml_bytes).unwrap();

    let mut r_slim1 = FakeRunner::new(|_, _| ok(""));
    let rep_e1 =
        boot_device_with(&mut r_slim1, &shutdown_iphone(udid_existing), &slim_opts).unwrap();
    assert!(rep_e1.preboot_slim_applied);
    assert_eq!(rep_e1.method, "xcloom-flock+builtin-preboot-slim");
    let merged_dict = dict_of(&existing_plist);
    assert_eq!(
        merged_dict
            .get("com.acme.keep.false")
            .and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert_eq!(
        merged_dict
            .get("com.acme.keep.true")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert_eq!(
        merged_dict
            .get("com.apple.cloudd")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
    let cloudd = slim_ledger_of(&existing_plist)
        .unwrap()
        .writes
        .into_iter()
        .find(|w| w.key == "com.apple.cloudd")
        .unwrap();
    assert_eq!(
        cloudd.before,
        Some(false),
        "the earlier `false` is recorded"
    );
    assert!(
        !slim_ledger_of(&existing_plist)
            .unwrap()
            .writes
            .iter()
            .any(|w| w.key.starts_with("com.acme.")),
        "keys XCLoom did not write are not in its record"
    );

    let mut r_slim2 = FakeRunner::new(|_, _| ok(""));
    boot_device_with(&mut r_slim2, &shutdown_iphone(udid_existing), &slim_opts).unwrap();
    assert!(!slim_ledger_of(&existing_plist).unwrap().created_file);

    let mut r_stock = stock_runner();
    boot_device_with(&mut r_stock, &shutdown_iphone(udid_existing), &stock_opts).unwrap();
    assert_eq!(
        dict_of(&existing_plist),
        dict_of_bytes(orig_xml_bytes),
        "stock puts every key XCLoom wrote back to its earlier value"
    );
    assert!(slim_ledger_of(&existing_plist).is_none());

    // 3. Binary plist keeps its binary format while slimmed and after the undo.
    let udid_bin = "33333333-3333-4000-8000-000000000030";
    fs::create_dir_all(devices_root.join(udid_bin)).unwrap();
    let bin_plist = sim_disabled_plist_path(&tmp_root, udid_bin).unwrap();
    fs::create_dir_all(bin_plist.parent().unwrap()).unwrap();
    xcloom_core::plist_ext::merge_plist_bool_entries(
        &bin_plist,
        &[("com.acme.binary.keep", false)],
        xcloom_core::plist_ext::PlistFormat::Binary,
    )
    .unwrap();
    let orig_bin_bytes = fs::read(&bin_plist).unwrap();
    assert!(orig_bin_bytes.starts_with(b"bplist"));

    let mut r_bin_slim = FakeRunner::new(|_, _| ok(""));
    let rep_bin =
        boot_device_with(&mut r_bin_slim, &shutdown_iphone(udid_bin), &slim_opts).unwrap();
    assert!(rep_bin.preboot_slim_applied);
    let (bin_dict, bin_fmt) =
        xcloom_core::plist_ext::read_plist_preserving_format(&bin_plist).unwrap();
    assert_eq!(bin_fmt, xcloom_core::plist_ext::PlistFormat::Binary);
    assert_eq!(
        bin_dict
            .get("com.acme.binary.keep")
            .and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert_eq!(
        bin_dict
            .get("com.apple.searchd")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );

    let mut r_bin_stock = stock_runner();
    boot_device_with(&mut r_bin_stock, &shutdown_iphone(udid_bin), &stock_opts).unwrap();
    let (undone, undone_fmt) =
        xcloom_core::plist_ext::read_plist_preserving_format(&bin_plist).unwrap();
    assert_eq!(undone_fmt, xcloom_core::plist_ext::PlistFormat::Binary);
    assert_eq!(undone, dict_of_bytes(&orig_bin_bytes));

    // 4. Absent `<devices_root>/<udid>` falls back cleanly without creating any directory.
    let udid_absent = "44444444-4444-4000-8000-000000000040";
    let mut r_absent = FakeRunner::new(|_, _| ok(""));
    let rep_absent =
        boot_device_with(&mut r_absent, &shutdown_iphone(udid_absent), &slim_opts).unwrap();
    assert!(!rep_absent.preboot_slim_applied);
    assert_eq!(rep_absent.method, "xcloom-flock+builtin-slim");
    assert!(!devices_root.join(udid_absent).exists());
}

#[test]
fn slim_undo_is_per_key_when_another_writer_changed_the_file() {
    let td = tempfile::tempdir().expect("tempdir");
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "EEEE5555-5555-4000-8000-000000000005";
    fs::create_dir_all(devices_root.join(udid)).unwrap();
    let plist = sim_disabled_plist_path(&tmp_root, udid).unwrap();

    // Unchanged since XCLoom's write (hash matches): every key goes back.
    apply_preboot_slim_plist_with_daemons_at(
        &devices_root,
        &tmp_root,
        udid,
        &["com.apple.searchd", "com.apple.cloudd"],
    )
    .unwrap();
    let rep = restore_preboot_slim_report_at(&devices_root, &tmp_root, udid)
        .unwrap()
        .unwrap();
    assert!(!rep.file_changed_since_write);
    assert_eq!(rep.undone.len(), 2);
    assert!(!plist.exists(), "the file XCLoom created is removed again");

    // Changed since (launchd_sim adds its own `false` entries at boot, someone re-enables
    // cloudd and adds another disable): only keys still holding XCLoom's value are undone, and
    // everything the other writers set stays.
    apply_preboot_slim_plist_with_daemons_at(
        &devices_root,
        &tmp_root,
        udid,
        &["com.apple.searchd", "com.apple.cloudd"],
    )
    .unwrap();
    xcloom_core::plist_ext::merge_plist_bool_entries(
        &plist,
        &[
            ("com.apple.cloudd", false),
            ("com.apple.pairedsyncd", false),
            ("com.apple.chronod", true),
        ],
        xcloom_core::plist_ext::PlistFormat::Xml,
    )
    .unwrap();
    let rep = restore_preboot_slim_report_at(&devices_root, &tmp_root, udid)
        .unwrap()
        .unwrap();
    assert!(rep.file_changed_since_write);
    assert_eq!(rep.undone, vec!["com.apple.searchd".to_string()]);
    assert_eq!(rep.left_changed, vec!["com.apple.cloudd".to_string()]);
    let d = dict_of(&plist);
    assert!(d.get("com.apple.searchd").is_none());
    assert_eq!(
        d.get("com.apple.cloudd").and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert_eq!(
        d.get("com.apple.pairedsyncd").and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert_eq!(
        d.get("com.apple.chronod").and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert!(slim_ledger_of(&plist).is_none());

    // The other writer's disable is reported as foreign drift, XCLoom's own keys are not.
    apply_preboot_slim_plist_with_daemons_at(
        &devices_root,
        &tmp_root,
        udid,
        &["com.apple.searchd", "com.apple.chronod"],
    )
    .unwrap();
    let foreign = foreign_disabled_daemons_at(&devices_root, &tmp_root, udid);
    assert_eq!(
        foreign,
        vec![crate::device_state::DisabledEntry {
            label: "com.apple.chronod".into(),
            layer: crate::device_state::DisabledLayer::LaunchdTmp,
        }],
        "chronod was disabled before XCLoom's write, so it is not XCLoom's"
    );
}

#[test]
fn a_simslim_polluted_plist_is_never_recorded_or_written_back_as_the_original() {
    let td = tempfile::tempdir().expect("tempdir");
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "DDDD4444-4444-4000-8000-000000000004";
    fs::create_dir_all(devices_root.join(udid)).unwrap();
    let plist = sim_disabled_plist_path(&tmp_root, udid).unwrap();
    fs::create_dir_all(plist.parent().unwrap()).unwrap();
    // `simslim` (through `sim-boot`) left the widget daemons and searchd disabled.
    xcloom_core::plist_ext::merge_plist_bool_entries(
        &plist,
        &[
            ("com.apple.chronod", true),
            ("com.apple.searchd", true),
            ("com.apple.pairedsyncd", false),
        ],
        xcloom_core::plist_ext::PlistFormat::Xml,
    )
    .unwrap();

    // An app-aware plan that keeps widgets: chronod must run, searchd stays off.
    apply_preboot_slim_plist_with_daemons_at(
        &devices_root,
        &tmp_root,
        udid,
        &["com.apple.searchd", "com.apple.cloudd"],
    )
    .unwrap();
    let d = dict_of(&plist);
    assert!(
        d.get("com.apple.chronod").is_none(),
        "kept capability starts"
    );
    let ledger = slim_ledger_of(&plist).unwrap();
    assert!(
        ledger
            .writes
            .iter()
            .all(|w| w.before != Some(true) && w.key != "com.apple.chronod"),
        "no key disabled by someone else is recorded as an original: {:?}",
        ledger.writes
    );
    assert_eq!(
        ledger
            .writes
            .iter()
            .map(|w| w.key.as_str())
            .collect::<Vec<_>>(),
        vec!["com.apple.cloudd"],
        "searchd was already disabled, so XCLoom did not write it"
    );

    restore_preboot_slim_plist_at(&devices_root, &tmp_root, udid).unwrap();
    let d = dict_of(&plist);
    assert!(
        d.get("com.apple.chronod").is_none(),
        "the undo never writes another tool's disable back"
    );
    assert!(d.get("com.apple.cloudd").is_none());
    assert_eq!(
        d.get("com.apple.searchd").and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert_eq!(
        d.get("com.apple.pairedsyncd").and_then(|v| v.as_boolean()),
        Some(false)
    );

    // A whole-file backup an older XCLoom took of a polluted file is converted, never renamed
    // back: its disables stay out of XCLoom's record.
    let udid2 = "DDDD4444-4444-4000-8000-000000000005";
    fs::create_dir_all(devices_root.join(udid2)).unwrap();
    let plist2 = sim_disabled_plist_path(&tmp_root, udid2).unwrap();
    let dir2 = plist2.parent().unwrap();
    fs::create_dir_all(dir2).unwrap();
    xcloom_core::plist_ext::merge_plist_bool_entries(
        &dir2.join("disabled.plist.xcloom-orig"),
        &[("com.apple.chronod", true)],
        xcloom_core::plist_ext::PlistFormat::Xml,
    )
    .unwrap();
    xcloom_core::plist_ext::merge_plist_bool_entries(
        &plist2,
        &[("com.apple.chronod", true), ("com.apple.searchd", true)],
        xcloom_core::plist_ext::PlistFormat::Xml,
    )
    .unwrap();
    assert!(restore_preboot_slim_plist_at(&devices_root, &tmp_root, udid2).unwrap());
    let d2 = dict_of(&plist2);
    assert!(
        d2.get("com.apple.searchd").is_none(),
        "the key old XCLoom wrote is undone"
    );
    assert_eq!(
        d2.get("com.apple.chronod").and_then(|v| v.as_boolean()),
        Some(true),
        "the other tool's key is left as it is"
    );
    assert!(!dir2.join("disabled.plist.xcloom-orig").exists());
}

#[test]
fn boot_slim_then_shutdown_undoes_xcloom_keys_and_ignores_untouched_sims() {
    let td = tempfile::tempdir().expect("tempdir");
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    fs::create_dir_all(&devices_root).unwrap();
    fs::create_dir_all(&tmp_root).unwrap();

    // Case A: Pre-existing XML disabled.plist -> boot slim -> shutdown puts the keys back.
    let udid_a = "AAAA1111-1111-4000-8000-000000000001";
    fs::create_dir_all(devices_root.join(udid_a)).unwrap();
    let plist_a = sim_disabled_plist_path(&tmp_root, udid_a).unwrap();
    fs::create_dir_all(plist_a.parent().unwrap()).unwrap();
    let orig_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.acme.original</key><false/></dict></plist>
"#;
    fs::write(&plist_a, orig_bytes).unwrap();

    let slim_opts = BootOptions {
        slim: true,
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        ..BootOptions::default()
    };
    let mut boot_runner = FakeRunner::new(|_, _| ok(""));
    let rep = boot_device_with(&mut boot_runner, &shutdown_iphone(udid_a), &slim_opts).unwrap();
    assert!(rep.preboot_slim_applied);
    assert_ne!(fs::read(&plist_a).unwrap(), orig_bytes);

    let mut shutdown_runner = FakeRunner::new(|_, _| ok(""));
    shutdown_simulator_with(
        &mut shutdown_runner,
        udid_a,
        Some(&devices_root),
        Some(&tmp_root),
    )
    .unwrap();
    assert!(shutdown_runner.ran(&["simctl", "shutdown", udid_a]));
    assert_eq!(
        dict_of(&plist_a),
        dict_of_bytes(orig_bytes),
        "shutdown MUST undo every key XCLoom wrote"
    );
    assert!(
        slim_ledger_of(&plist_a).is_none(),
        "the per-key record is removed once undone"
    );

    // Case B: Originally absent disabled.plist -> boot slim -> shutdown removes it completely!
    let udid_b = "BBBB2222-2222-4000-8000-000000000002";
    fs::create_dir_all(devices_root.join(udid_b)).unwrap();
    let plist_b = sim_disabled_plist_path(&tmp_root, udid_b).unwrap();
    let mut boot_runner_b = FakeRunner::new(|_, _| ok(""));
    let rep_b = boot_device_with(&mut boot_runner_b, &shutdown_iphone(udid_b), &slim_opts).unwrap();
    assert!(rep_b.preboot_slim_applied);
    assert!(plist_b.is_file());

    let mut shutdown_runner_b = FakeRunner::new(|_, _| ok(""));
    shutdown_simulator_with(
        &mut shutdown_runner_b,
        udid_b,
        Some(&devices_root),
        Some(&tmp_root),
    )
    .unwrap();
    assert!(
        !plist_b.exists(),
        "shutdown MUST remove XCLoom-created disabled.plist"
    );
    assert!(slim_ledger_of(&plist_b).is_none());

    // Case C: Foreign simulator never modified by XCLoom -> shutdown leaves its disabled.plist untouched!
    let udid_foreign = "CCCC3333-3333-4000-8000-000000000003";
    fs::create_dir_all(devices_root.join(udid_foreign)).unwrap();
    let plist_foreign = sim_disabled_plist_path(&tmp_root, udid_foreign).unwrap();
    fs::create_dir_all(plist_foreign.parent().unwrap()).unwrap();
    let foreign_bytes = b"<plist><dict><key>com.other.tool</key><true/></dict></plist>\n";
    fs::write(&plist_foreign, foreign_bytes).unwrap();
    let mut shutdown_foreign = FakeRunner::new(|_, _| ok(""));
    shutdown_simulator_with(
        &mut shutdown_foreign,
        udid_foreign,
        Some(&devices_root),
        Some(&tmp_root),
    )
    .unwrap();
    assert_eq!(
        fs::read(&plist_foreign).unwrap(),
        foreign_bytes,
        "shutdown MUST NEVER mutate a simulator XCLoom did not slim"
    );
}

#[test]
fn failed_boot_rollback_restores_disabled_plist() {
    let td = tempfile::tempdir().expect("tempdir");
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    fs::create_dir_all(&devices_root).unwrap();
    fs::create_dir_all(&tmp_root).unwrap();

    // 1. `simctl boot` fails after pre-boot slim -> the keys are undone immediately!
    let udid1 = "FAIL0001-1111-4000-8000-000000000001";
    fs::create_dir_all(devices_root.join(udid1)).unwrap();
    let plist1 = sim_disabled_plist_path(&tmp_root, udid1).unwrap();
    fs::create_dir_all(plist1.parent().unwrap()).unwrap();
    let orig1 = b"<plist version=\"1.0\"><dict><key>com.acme.a</key><false/></dict></plist>\n";
    fs::write(&plist1, orig1).unwrap();

    let opts = BootOptions {
        slim: true,
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        ..BootOptions::default()
    };
    let mut r_boot_fail = FakeRunner::new(|_, args| {
        if args.get(1).map(String::as_str) == Some("boot") {
            fail(149, "Unable to boot device")
        } else {
            ok("")
        }
    });
    assert!(boot_device_with(&mut r_boot_fail, &shutdown_iphone(udid1), &opts).is_err());
    assert_eq!(
        dict_of(&plist1),
        dict_of_bytes(orig1),
        "failed simctl boot MUST undo XCLoom's keys"
    );

    // 2. `simctl bootstatus -b` fails -> shuts down AND restores disabled.plist!
    let udid2 = "FAIL0002-2222-4000-8000-000000000002";
    fs::create_dir_all(devices_root.join(udid2)).unwrap();
    let plist2 = sim_disabled_plist_path(&tmp_root, udid2).unwrap();
    let mut r_bs_fail = FakeRunner::new(|_, args| match args.get(1).map(String::as_str) {
        Some("boot") => ok(""),
        Some("bootstatus") => fail(60, "bootstatus timed out"),
        Some("shutdown") => ok(""),
        _ => ok(""),
    });
    assert!(boot_device_with(&mut r_bs_fail, &shutdown_iphone(udid2), &opts).is_err());
    assert!(r_bs_fail.ran(&["simctl", "shutdown", udid2]));
    assert!(
        !plist2.exists(),
        "failed bootstatus rollback MUST remove XCLoom-created disabled.plist"
    );
}

#[test]
fn missing_launchd_tmp_root_never_writes_inside_devices_root() {
    let td = tempfile::tempdir().expect("tempdir");
    let devices_root = td.path().join("Devices");
    let udid = "NOTMP001-1111-4000-8000-000000000001";
    fs::create_dir_all(devices_root.join(udid)).unwrap();

    let opts = BootOptions {
        slim: true,
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: None,
        ..BootOptions::default()
    };
    let mut runner = FakeRunner::new(|_, _| ok(""));
    let rep = boot_device_with(&mut runner, &shutdown_iphone(udid), &opts).unwrap();
    assert!(!rep.preboot_slim_applied);
    assert_eq!(rep.method, "xcloom-flock+builtin-slim");
    assert!(
        !devices_root
            .join(format!("com.apple.CoreSimulator.SimDevice.{udid}"))
            .exists(),
        "MUST NEVER write com.apple.CoreSimulator.SimDevice.* inside CoreSimulator/Devices/"
    );
}

#[test]
fn legacy_data_volume_backups_are_converted_and_undone_on_both_slim_and_stock() {
    let td = tempfile::tempdir().expect("tempdir");
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    fs::create_dir_all(&devices_root).unwrap();
    fs::create_dir_all(&tmp_root).unwrap();
    let write = |path: &std::path::Path, entries: &[(&str, bool)]| {
        let _ = fs::remove_file(path);
        xcloom_core::plist_ext::merge_plist_bool_entries(
            path,
            entries,
            xcloom_core::plist_ext::PlistFormat::Xml,
        )
        .unwrap();
    };

    // 1. A data-volume `.xcloom-orig` backup left by an old version: the slim boot undoes the
    //    keys old XCLoom wrote there and removes the backup.
    let udid1 = "LEG00001-1111-4000-8000-000000000001";
    let legacy_dir1 = devices_root
        .join(udid1)
        .join("data/var/db/com.apple.xpc.launchd");
    fs::create_dir_all(&legacy_dir1).unwrap();
    write(
        &legacy_dir1.join("disabled.plist"),
        &[("legacy.orig", false), ("com.apple.searchd", true)],
    );
    write(
        &legacy_dir1.join("disabled.plist.xcloom-orig"),
        &[("legacy.orig", false)],
    );

    assert!(apply_preboot_slim_plist_at(&devices_root, &tmp_root, udid1).unwrap());
    let d1 = dict_of(&legacy_dir1.join("disabled.plist"));
    assert_eq!(
        d1.get("legacy.orig").and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert!(d1.get("com.apple.searchd").is_none());
    assert!(!legacy_dir1.join("disabled.plist.xcloom-orig").exists());

    // 2. A data-volume `.xcloom-no-orig` marker: the file old XCLoom created is removed.
    let udid2 = "LEG00002-2222-4000-8000-000000000002";
    let legacy_dir2 = devices_root
        .join(udid2)
        .join("data/var/db/com.apple.xpc.launchd");
    fs::create_dir_all(&legacy_dir2).unwrap();
    write(
        &legacy_dir2.join("disabled.plist"),
        &[("com.apple.searchd", true)],
    );
    fs::write(legacy_dir2.join(".xcloom-no-orig"), b"").unwrap();

    assert!(apply_preboot_slim_plist_at(&devices_root, &tmp_root, udid2).unwrap());
    assert!(!legacy_dir2.join("disabled.plist").exists());
    assert!(!legacy_dir2.join(".xcloom-no-orig").exists());

    // 3. The same on the stock / shutdown path.
    let udid3 = "LEG00003-3333-4000-8000-000000000003";
    let legacy_dir3 = devices_root
        .join(udid3)
        .join("data/var/db/com.apple.xpc.launchd");
    fs::create_dir_all(&legacy_dir3).unwrap();
    write(
        &legacy_dir3.join("disabled.plist"),
        &[("legacy.orig", false), ("com.apple.searchd", true)],
    );
    write(
        &legacy_dir3.join("disabled.plist.xcloom-orig"),
        &[("legacy.orig", false)],
    );

    restore_preboot_slim_plist_at(&devices_root, &tmp_root, udid3).unwrap();
    let d3 = dict_of(&legacy_dir3.join("disabled.plist"));
    assert_eq!(
        d3.get("legacy.orig").and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert!(d3.get("com.apple.searchd").is_none());
    assert!(!legacy_dir3.join("disabled.plist.xcloom-orig").exists());
}

#[test]
fn preboot_slim_refuses_to_mutate_booted_or_non_shutdown_devices() {
    let td = tempfile::tempdir().expect("tempdir");
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "55555555-5555-4000-8000-000000000050";
    fs::create_dir_all(devices_root.join(udid)).unwrap();
    let plist_path = sim_disabled_plist_path(&tmp_root, udid).unwrap();
    fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
    let sentinel_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.acme.untouched</key><true/></dict></plist>"#;
    fs::write(&plist_path, sentinel_xml).unwrap();

    let slim_opts = BootOptions {
        slim: true,
        devices_root: Some(devices_root),
        launchd_tmp_root: Some(tmp_root),
        ..BootOptions::default()
    };

    let mut booted_dev = shutdown_iphone(udid);
    booted_dev.state = "Booted".into();
    let mut runner = FakeRunner::new(|_, _| ok(""));
    let rep = boot_device_with(&mut runner, &booted_dev, &slim_opts).unwrap();
    assert!(rep.already_booted);
    assert!(!rep.preboot_slim_applied);
    assert!(runner.calls.is_empty());
    assert_eq!(fs::read(&plist_path).unwrap(), sentinel_xml);
    assert!(slim_ledger_of(&plist_path).is_none());

    let mut booting_dev = shutdown_iphone(udid);
    booting_dev.state = "Booting".into();
    let mut runner2 = FakeRunner::new(|_, _| ok(""));
    let rep2 = boot_device_with(&mut runner2, &booting_dev, &slim_opts).unwrap();
    assert!(!rep2.preboot_slim_applied);
    assert_eq!(rep2.method, "xcloom-flock+builtin-slim");
    assert_eq!(fs::read(&plist_path).unwrap(), sentinel_xml);
    assert!(slim_ledger_of(&plist_path).is_none());
}

#[test]
fn never_invokes_external_simslim_or_emits_sim_boot_not_found_stderr() {
    let td = tempfile::tempdir().expect("tempdir");
    let path_dir = td.path().join("bin");
    fs::create_dir_all(&path_dir).unwrap();
    let fake_simslim = path_dir.join("simslim");
    #[cfg(unix)]
    xcloom_test_support::write_cached_stub_script(
        &fake_simslim,
        "#!/bin/sh\necho MUST_NOT_RUN >&2\nexit 99\n",
    );
    #[cfg(not(unix))]
    fs::write(&fake_simslim, "#!/bin/sh\necho MUST_NOT_RUN >&2\nexit 99\n").unwrap();

    let devices_root = td.path().join("Devices");
    let udid = "66666666-6666-4000-8000-000000000060";
    fs::create_dir_all(devices_root.join(udid)).unwrap();

    let mut opts =
        BootOptions::from_env_inputs(true, false, None, None, Some(path_dir.as_os_str()), false)
            .expect("resolve native options with simslim on PATH");
    opts.lock_dir = None;
    opts.devices_root = Some(devices_root.clone());
    opts.launchd_tmp_root = Some(td.path().join("tmp"));
    assert_eq!(opts.boot_backend_name(), "xcrun_simctl_boot");

    let mut runner = FakeRunner::new(|_, _| ok(""));
    let rep = boot_device_with(&mut runner, &shutdown_iphone(udid), &opts).unwrap();
    assert!(rep.preboot_slim_applied);
    assert_eq!(rep.method, "xcloom-flock+builtin-preboot-slim");
    assert!(
        !runner
            .calls
            .iter()
            .any(|call| call.iter().any(|arg| arg.contains("simslim"))),
        "XCLoom must never invoke external simslim: {:?}",
        runner.calls
    );

    // Guard all production boot submodules against external simslim references or misleading stderr.
    for (name, src) in [
        ("boot/mod.rs", include_str!("mod.rs")),
        ("boot/slim.rs", include_str!("slim.rs")),
        ("boot/slim_profiles.rs", include_str!("slim_profiles.rs")),
        ("boot/app_analyzer.rs", include_str!("app_analyzer.rs")),
        ("boot/backend.rs", include_str!("backend.rs")),
        ("boot/device_list.rs", include_str!("device_list.rs")),
    ] {
        let prod_src = src.split("#[cfg(test)]").next().unwrap_or("");
        assert!(
            !prod_src.contains("sim-boot not found"),
            "{name} must not print misleading `sim-boot not found` stderr"
        );
        assert!(
            !prod_src.contains("simslim"),
            "{name} must have zero external `simslim` references"
        );
    }
}

#[test]
fn failed_bootstatus_or_hook_timeout_shuts_down_booted_simulator_best_effort() {
    let mut native_runner = FakeRunner::new(|_, args| match args.get(1).map(String::as_str) {
        Some("boot") => ok(""),
        Some("bootstatus") => fail(60, "timed out waiting for bootstatus"),
        Some("shutdown") => ok(""),
        _ => ok(""),
    });
    let err = boot_device_with(
        &mut native_runner,
        &shutdown_iphone("TIMEOUT-NATIVE-1"),
        &BootOptions::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("bootstatus failed"));
    assert!(
        native_runner.ran(&["simctl", "shutdown", "TIMEOUT-NATIVE-1"]),
        "failed bootstatus after simctl boot must shut down simulator: {:?}",
        native_runner.calls
    );

    let mut hook_runner = FakeRunner::new(|prog, args| {
        if prog == "/opt/queue/boot" {
            return ok("");
        }
        if args.get(1).map(String::as_str) == Some("list") {
            return ok(&devices_json(&[("TIMEOUT-HOOK-1", "iPhone 17", "Booting")]));
        }
        ok("")
    });
    let hook_opts = BootOptions {
        boot_cmd: Some(parse_boot_cmd_template("/opt/queue/boot {udid}").unwrap()),
        ..BootOptions::default()
    };
    let err = boot_device_with(
        &mut hook_runner,
        &shutdown_iphone("TIMEOUT-HOOK-1"),
        &hook_opts,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("did not reach Booted"));
    assert!(
        hook_runner.ran(&["simctl", "shutdown", "TIMEOUT-HOOK-1"]),
        "timed-out wait_until_booted_with must shut down simulator: {:?}",
        hook_runner.calls
    );

    let mut raced_runner = FakeRunner::new(|_, args| match args.get(1).map(String::as_str) {
        Some("boot") => fail(149, "Unable to boot device in current state: Booted"),
        _ if args_has_print_disabled(args) => print_disabled(&["com.apple.searchd"]),
        _ => ok(""),
    });
    let err = boot_device_with(
        &mut raced_runner,
        &shutdown_iphone("RACED-FOREIGN-1"),
        &BootOptions::default(),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("com.apple.searchd"),
        "stock check on foreign already-booted simulator should still fail read-only: {err:#}"
    );
    assert!(
        !raced_runner.ran(&["simctl", "bootstatus", "RACED-FOREIGN-1"]),
        "already-booted race must not run bootstatus -b against a foreign simulator: {:?}",
        raced_runner.calls
    );
    assert!(
        !raced_runner.ran(&["simctl", "shutdown", "RACED-FOREIGN-1"]),
        "already-booted race must never shut down foreign simulator: {:?}",
        raced_runner.calls
    );
}

#[test]
fn single_owner_disabled_plist_sim_boot_vs_prefer_builtin_slim() {
    let td = tempfile::tempdir().unwrap();
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "PREF-SLIM-0001";
    fs::create_dir_all(devices_root.join(udid)).unwrap();
    let plist_path = sim_disabled_plist_path(&tmp_root, udid).unwrap();
    fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
    let orig_bytes = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict/></plist>\n";
    fs::write(&plist_path, orig_bytes).unwrap();

    // 1. Default (`prefer_builtin_slim: false`) with `sim-boot` active:
    //    - runs `sim-boot <udid>` (slim) or `sim-boot --stock <udid>` (stock)
    //    - NEVER touches `disabled.plist` or creates `.xcloom-orig`!
    let sim_boot_opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        prefer_builtin_slim: false,
        ..BootOptions::default()
    };
    assert_eq!(sim_boot_opts.boot_backend_name(), "sim-boot");
    let mut r_sb = FakeRunner::new(|_, _| ok(""));
    let rep_sb = boot_device_with(&mut r_sb, &shutdown_iphone(udid), &sim_boot_opts).unwrap();
    assert!(!rep_sb.preboot_slim_applied);
    assert_eq!(rep_sb.boot_backend, "sim-boot");
    assert_eq!(rep_sb.method, "sim-boot-queue");
    assert!(r_sb.ran(&["/opt/bin/sim-boot", udid]));
    assert!(!r_sb.ran(&["/opt/bin/sim-boot", "--stock", udid]));
    assert_eq!(
        fs::read(&plist_path).unwrap(),
        orig_bytes,
        "sim-boot backend MUST NEVER touch disabled.plist"
    );
    assert!(slim_ledger_of(&plist_path).is_none());

    let sim_boot_stock_opts = BootOptions {
        slim: false,
        ..sim_boot_opts.clone()
    };
    let mut r_sb_stock = stock_runner();
    let rep_sb_stock = boot_device_with(
        &mut r_sb_stock,
        &shutdown_iphone(udid),
        &sim_boot_stock_opts,
    )
    .unwrap();
    assert_eq!(rep_sb_stock.method, "sim-boot-queue-stock");
    assert!(r_sb_stock.ran(&["/opt/bin/sim-boot", "--stock", udid]));
    assert_eq!(fs::read(&plist_path).unwrap(), orig_bytes);

    // 2. Explicit `prefer_builtin_slim: true` (`XCLOOM_SIM_PREFER_BUILTIN_SLIM=1`):
    //    - bypasses `sim-boot` completely (NEVER calls `/opt/bin/sim-boot --stock`!)
    //    - reports backend `"xcrun_simctl_boot"`
    //    - owns `disabled.plist` cleanly via native `flock` + `xcrun simctl boot`!
    let builtin_opts = BootOptions {
        slim: true,
        prefer_builtin_slim: true,
        ..sim_boot_opts
    };
    assert_eq!(builtin_opts.boot_backend_name(), "xcrun_simctl_boot");
    let mut r_builtin = FakeRunner::new(|_, _| ok(""));
    let rep_b = boot_device_with(&mut r_builtin, &shutdown_iphone(udid), &builtin_opts).unwrap();
    assert!(rep_b.preboot_slim_applied);
    assert_eq!(rep_b.boot_backend, "xcrun_simctl_boot");
    assert_eq!(rep_b.method, "xcloom-flock+builtin-preboot-slim");
    assert!(
        !r_builtin.calls.iter().any(|c| c[0].contains("sim-boot")),
        "prefer_builtin_slim MUST bypass sim-boot cleanly instead of calling sim-boot --stock: {:?}",
        r_builtin.calls
    );
    assert!(r_builtin.ran(&["simctl", "boot", udid]));

    let builtin_stock_opts = BootOptions {
        slim: false,
        ..builtin_opts
    };
    let mut r_builtin_stock = stock_runner();
    let rep_bs = boot_device_with(
        &mut r_builtin_stock,
        &shutdown_iphone(udid),
        &builtin_stock_opts,
    )
    .unwrap();
    assert!(!rep_bs.preboot_slim_applied);
    assert_eq!(rep_bs.boot_backend, "xcrun_simctl_boot");
    assert_eq!(rep_bs.method, "xcloom-flock-stock");
    assert!(!r_builtin_stock
        .calls
        .iter()
        .any(|c| c[0].contains("sim-boot")));
    assert_eq!(dict_of(&plist_path), dict_of_bytes(orig_bytes));
}

#[test]
fn slim_daemon_list_has_no_duplicates_preserves_critical_services_and_matches_signal_daemons() {
    let mut seen = std::collections::HashSet::new();
    for &label in SLIM_DISABLED_DAEMONS {
        assert!(
            seen.insert(label),
            "duplicate daemon label in SLIM_DISABLED_DAEMONS: {label}"
        );
    }
    for &sig in SLIM_SIGNAL_DAEMONS {
        let expected_suffix = format!(".{sig}");
        assert!(
            SLIM_DISABLED_DAEMONS
                .iter()
                .any(|label| label.ends_with(&expected_suffix)),
            "SLIM_SIGNAL_DAEMONS entry '{sig}' must correspond to a daemon in SLIM_DISABLED_DAEMONS"
        );
    }
    for preserved in [
        "com.apple.SpringBoard",
        "com.apple.backboardd",
        "com.apple.diagnosticd",
        "com.apple.dasd",
        "com.apple.sleepd",
        "com.apple.geod",
        "com.apple.managedconfiguration.profiled",
        "com.apple.apsd",
        "com.apple.appstored",
        "com.apple.itunesstored",
        "com.apple.storekitd",
        "com.apple.usernotificationsd",
        "com.apple.coredatad",
        "com.apple.assetsd",
    ] {
        assert!(
            !seen.contains(preserved),
            "critical or bootstatus-required daemon must NOT be in SLIM_DISABLED_DAEMONS: {preserved}"
        );
    }
    // Widgets are off by default; app analysis keeps them for apps that use them.
    for widget_daemon in [
        "com.apple.chronod",
        "com.apple.liveactivitiesd",
        "com.apple.PosterBoard",
    ] {
        assert!(
            seen.contains(widget_daemon),
            "{widget_daemon} must be in SLIM_DISABLED_DAEMONS"
        );
    }

    let td = tempfile::tempdir().unwrap();
    let udid = "FAST-SWEEP-0001";
    let dev_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    fs::create_dir_all(dev_root.join(udid)).unwrap();
    let mut runner = FakeRunner::new(|_, args| {
        if args.ends_with(&["launchctl".to_string(), "list".to_string()]) {
            return ok(
                "PID\tStatus\tLabel\n123\t0\tcom.apple.SpringBoard\n456\t0\tcom.apple.cloudd\n",
            );
        }
        ok("")
    });
    let opts = BootOptions {
        slim: true,
        devices_root: Some(dev_root),
        launchd_tmp_root: Some(tmp_root.clone()),
        ..BootOptions::default()
    };
    let rep = boot_device_with(&mut runner, &shutdown_iphone(udid), &opts).unwrap();
    assert!(rep.preboot_slim_applied);
    assert!(tmp_root
        .join(format!("com.apple.CoreSimulator.SimDevice.{udid}"))
        .join("disabled.plist")
        .is_file());
    let slim = rep.slim.expect("slim report");
    assert_eq!(slim.stopped, vec!["com.apple.cloudd"]);
    assert_eq!(slim.not_running.len(), SLIM_DISABLED_DAEMONS.len() - 1);
    assert!(slim.failed.is_empty());
    let bootout_calls = runner
        .calls
        .iter()
        .filter(|c| c.iter().any(|a| a == "bootout"))
        .count();
    assert_eq!(
        bootout_calls, 1,
        "preboot slim must bootout ONLY loaded daemons (expected 1, got {bootout_calls})"
    );
}

#[cfg(unix)]
#[test]
fn preboot_slim_apply_and_restore_share_per_udid_plist_lock() {
    use std::sync::{Arc, Barrier};

    let td = tempfile::tempdir().expect("tempdir");
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "LOCK0001-1111-4000-8000-000000000001";
    fs::create_dir_all(devices_root.join(udid)).unwrap();
    let plist_path = sim_disabled_plist_path(&tmp_root, udid).unwrap();
    let launchd_dir = plist_path.parent().unwrap().to_path_buf();
    fs::create_dir_all(&launchd_dir).unwrap();
    let orig_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.acme.locked.orig</key><false/></dict></plist>
"#;
    fs::write(&plist_path, orig_bytes).unwrap();

    // 1. Apply slim once, then hold the per-UDID plist lock explicitly and prove
    //    `restore_preboot_slim_plist_at` blocks until the lock is released.
    assert!(apply_preboot_slim_plist_at(&devices_root, &tmp_root, udid).unwrap());
    let held_lock = FileLock::acquire(&launchd_dir.join(PREBOOT_SLIM_LOCK_NAME)).unwrap();

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let dr_bg = devices_root.clone();
    let tr_bg = tmp_root.clone();
    let handle = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        let did = restore_preboot_slim_plist_at(&dr_bg, &tr_bg, udid).unwrap();
        done_tx.send(did).unwrap();
    });

    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        matches!(
            done_rx.recv_timeout(Duration::from_millis(20)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ),
        "restore_preboot_slim_plist_at must block while per-UDID plist lock is held"
    );
    drop(held_lock);
    let restored = done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    handle.join().unwrap();
    assert!(restored);
    assert_eq!(dict_of(&plist_path), dict_of_bytes(orig_bytes));

    // 2. Concurrent apply/restore stress across multiple threads must never error or corrupt
    //    the per-key record, and a final restore gives back the original keys.
    const THREADS: usize = 4;
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut workers = Vec::with_capacity(THREADS);
    for idx in 0..THREADS {
        let dr = devices_root.clone();
        let tr = tmp_root.clone();
        let bar = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            bar.wait();
            for step in 0..8 {
                if (idx + step) % 2 == 0 {
                    apply_preboot_slim_plist_at(&dr, &tr, udid).unwrap();
                } else {
                    restore_preboot_slim_plist_at(&dr, &tr, udid).unwrap();
                }
            }
        }));
    }
    for w in workers {
        w.join().unwrap();
    }
    let _ = restore_preboot_slim_plist_at(&devices_root, &tmp_root, udid).unwrap();
    assert_eq!(
        dict_of(&plist_path),
        dict_of_bytes(orig_bytes),
        "final restore after concurrent apply/restore must give back the original keys"
    );
    assert!(slim_ledger_of(&plist_path).is_none());
}

fn build_test_macho64_with_dylibs_and_entitlements(
    dylibs: &[(u32, &str)],
    text_entitlements_xml: Option<&[u8]>,
) -> Vec<u8> {
    const MH_MAGIC_64_LE: u32 = 0xfeedfacf;
    const LC_SEGMENT_64: u32 = 0x19;

    let mut load_cmds: Vec<u8> = Vec::new();
    let mut ncmds = 0u32;

    for &(cmd, path) in dylibs {
        let name_off = 24u32;
        let path_bytes = path.as_bytes();
        let raw_len = (name_off as usize) + path_bytes.len() + 1;
        let cmdsize = (raw_len + 7) & !7;
        let mut buf = vec![0u8; cmdsize];
        buf[0..4].copy_from_slice(&cmd.to_le_bytes());
        buf[4..8].copy_from_slice(&(cmdsize as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&name_off.to_le_bytes());
        buf[24..24 + path_bytes.len()].copy_from_slice(path_bytes);
        load_cmds.extend_from_slice(&buf);
        ncmds += 1;
    }

    let mut trailing_data: Vec<u8> = Vec::new();
    if let Some(ent_xml) = text_entitlements_xml {
        // LC_SEGMENT_64 (72 bytes) + 1 section_64 (80 bytes) = 152 bytes
        let seg_cmdsize = 72usize + 80usize;
        let data_offset = 32usize + load_cmds.len() + seg_cmdsize;
        let mut seg = vec![0u8; seg_cmdsize];
        seg[0..4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        seg[4..8].copy_from_slice(&(seg_cmdsize as u32).to_le_bytes());
        seg[8..14].copy_from_slice(b"__TEXT");
        seg[64..68].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1
                                                          // section_64 at offset 72
        let so = 72;
        seg[so..so + 14].copy_from_slice(b"__entitlements");
        seg[so + 16..so + 22].copy_from_slice(b"__TEXT");
        seg[so + 40..so + 48].copy_from_slice(&(ent_xml.len() as u64).to_le_bytes());
        seg[so + 48..so + 52].copy_from_slice(&(data_offset as u32).to_le_bytes());
        load_cmds.extend_from_slice(&seg);
        ncmds += 1;
        trailing_data.extend_from_slice(ent_xml);
    }

    let mut macho = Vec::with_capacity(32 + load_cmds.len() + trailing_data.len());
    macho.extend_from_slice(&MH_MAGIC_64_LE.to_le_bytes());
    macho.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    macho.extend_from_slice(&ncmds.to_le_bytes());
    macho.extend_from_slice(&(load_cmds.len() as u32).to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes()); // flags
    macho.extend_from_slice(&0u32.to_le_bytes()); // reserved
    macho.extend_from_slice(&load_cmds);
    macho.extend_from_slice(&trailing_data);
    macho
}

#[test]
fn always_protected_daemons_are_never_disabled_by_categories_plans_or_overrides() {
    // 1. Neither assistantd (Spotlight memory leak) nor gamed (XCUITest DTServiceHub stall)
    //    nor any other ALWAYS_PROTECTED_DAEMONS entry may appear in any category or default list.
    for required in [
        "com.apple.SpringBoard",
        "com.apple.backboardd",
        "com.apple.diagnosticd",
        "com.apple.dasd",
        "com.apple.sleepd",
        "com.apple.geod",
        "com.apple.managedconfiguration.profiled",
        "com.apple.assistantd",
        "com.apple.gamed",
        "com.apple.sharingd",
    ] {
        assert!(
            is_always_protected_daemon(required),
            "expected {required} in ALWAYS_PROTECTED_DAEMONS"
        );
        assert!(
            !SLIM_DISABLED_DAEMONS.contains(&required),
            "{required} must never appear in SLIM_DISABLED_DAEMONS"
        );
    }

    let mut all_cat_daemons = std::collections::HashSet::new();
    let mut all_cat_ids = std::collections::HashSet::new();
    for cat in SLIM_CATEGORIES {
        assert!(
            all_cat_ids.insert(cat.id),
            "duplicate category id in SLIM_CATEGORIES: {}",
            cat.id
        );
        for &d in cat.daemons {
            assert!(
                !is_always_protected_daemon(d),
                "category '{}' must not contain protected daemon '{d}'",
                cat.id
            );
            assert!(
                all_cat_daemons.insert(d),
                "duplicate daemon '{d}' across SLIM_CATEGORIES"
            );
        }
    }

    // 2. Single source of truth: SLIM_DISABLED_DAEMONS matches default_disabled categories exactly.
    let expected_default: Vec<&str> = SLIM_CATEGORIES
        .iter()
        .filter(|c| c.default_disabled)
        .flat_map(|c| c.daemons.iter().copied())
        .collect();
    assert_eq!(SLIM_DISABLED_DAEMONS, expected_default.as_slice());

    // 3. Even an explicit user profile attempting to disable EVERY category + protected daemons
    //    must block every ALWAYS_PROTECTED_DAEMONS entry and record them in protected_overrides_blocked.
    let hostile_policy = SlimPolicy {
        keep_categories: Vec::new(),
        disable_categories: SLIM_CATEGORIES.iter().map(|c| c.id.to_string()).collect(),
        keep_daemons: Vec::new(),
        disable_daemons: vec![
            "com.apple.assistantd".into(),
            "com.apple.gamed".into(),
            "com.apple.SpringBoard".into(),
            "com.apple.custom.extra".into(),
        ],
    };
    let plan = resolve_default_slim_plan(&hostile_policy).unwrap();
    for &protected in ALWAYS_PROTECTED_DAEMONS {
        assert!(
            !plan.disabled_daemons.iter().any(|d| d == protected),
            "plan must never disable protected daemon '{protected}'"
        );
    }
    assert!(plan
        .disabled_daemons
        .contains(&"com.apple.custom.extra".to_string()));
    assert!(plan
        .protected_overrides_blocked
        .contains(&"com.apple.assistantd".to_string()));
    assert!(plan
        .protected_overrides_blocked
        .contains(&"com.apple.gamed".to_string()));
    assert!(plan
        .protected_overrides_blocked
        .contains(&"com.apple.SpringBoard".to_string()));

    // 4. Defense-in-depth at pre-boot plist & runtime bootout layers too!
    let td = tempfile::tempdir().unwrap();
    let dev_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "PROT0001-1111-4000-8000-000000000001";
    fs::create_dir_all(dev_root.join(udid)).unwrap();
    apply_preboot_slim_plist_with_daemons_at(
        &dev_root,
        &tmp_root,
        udid,
        &[
            "com.apple.assistantd",
            "com.apple.gamed",
            "com.apple.SpringBoard",
            "com.apple.cloudd",
        ],
    )
    .unwrap();
    let plist_path = sim_disabled_plist_path(&tmp_root, udid).unwrap();
    let (dict, _) = xcloom_core::plist_ext::read_plist_preserving_format(&plist_path).unwrap();
    assert!(dict.get("com.apple.assistantd").is_none());
    assert!(dict.get("com.apple.gamed").is_none());
    assert!(dict.get("com.apple.SpringBoard").is_none());
    assert_eq!(
        dict.get("com.apple.cloudd").and_then(|v| v.as_boolean()),
        Some(true)
    );

    let mut runner = FakeRunner::new(|_, args| {
        if args.ends_with(&["launchctl".to_string(), "list".to_string()]) {
            return ok("PID\tStatus\tLabel\n1\t0\tcom.apple.assistantd\n2\t0\tcom.apple.gamed\n3\t0\tcom.apple.cloudd\n");
        }
        ok("")
    });
    let rt = apply_builtin_runtime_slim_with_daemons(
        &mut runner,
        udid,
        &[
            "com.apple.assistantd",
            "com.apple.gamed",
            "com.apple.cloudd",
        ],
    );
    assert_eq!(rt.stopped, vec!["com.apple.cloudd"]);
    assert!(!runner.ran(&["bootout", "system/com.apple.assistantd"]));
    assert!(!runner.ran(&["bootout", "system/com.apple.gamed"]));
}

#[test]
fn slim_profile_json_parsing_category_overrides_and_plan_switching() {
    let td = tempfile::tempdir().unwrap();
    let profile_path = td.path().join("custom-slim.json");
    fs::write(
        &profile_path,
        r#"{
            "keep_categories": ["icloud"],
            "disable_categories": ["widgets", "store"],
            "keep_daemons": ["com.apple.searchd"],
            "disable_daemons": ["com.apple.gamed", "com.apple.customd"]
        }"#,
    )
    .unwrap();

    // CLI `--keep-category store` overrides profile's `disable_categories: ["store"]` (keep wins).
    let policy = SlimPolicy::from_profile_and_overrides(
        Some(&profile_path),
        &["store".into()],
        &["photos".into()],
        &["com.apple.bird".into()],
    )
    .unwrap();
    let plan = resolve_default_slim_plan(&policy).unwrap();

    assert!(plan.kept_categories.iter().any(|k| k.id == "icloud"));
    assert!(plan.kept_categories.iter().any(|k| k.id == "store"));
    assert!(plan.disabled_categories.contains(&"widgets".to_string()));
    assert!(plan.disabled_categories.contains(&"photos".to_string()));
    assert!(plan
        .disabled_daemons
        .contains(&"com.apple.chronod".to_string()));
    assert!(plan
        .disabled_daemons
        .contains(&"com.apple.assetsd".to_string()));
    assert!(!plan
        .disabled_daemons
        .contains(&"com.apple.cloudd".to_string()));
    assert!(!plan
        .disabled_daemons
        .contains(&"com.apple.searchd".to_string()));
    assert!(!plan
        .disabled_daemons
        .contains(&"com.apple.apsd".to_string()));
    assert!(!plan
        .disabled_daemons
        .contains(&"com.apple.gamed".to_string()));
    assert!(plan
        .disabled_daemons
        .contains(&"com.apple.customd".to_string()));

    // Unknown category must fail closed.
    let err = SlimPolicy::from_profile_and_overrides(None, &["not-a-category".into()], &[], &[])
        .unwrap_err();
    assert!(format!("{err:#}").contains("unknown slim category"));

    // Switching plans on the same simulator without intermediate restore must NOT leak previous keys.
    let dev_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "SWCH0001-1111-4000-8000-000000000001";
    fs::create_dir_all(dev_root.join(udid)).unwrap();
    apply_preboot_slim_plist_with_daemons_at(&dev_root, &tmp_root, udid, &["com.apple.chronod"])
        .unwrap();
    let plist_path = sim_disabled_plist_path(&tmp_root, udid).unwrap();
    let (d1, _) = xcloom_core::plist_ext::read_plist_preserving_format(&plist_path).unwrap();
    assert_eq!(
        d1.get("com.apple.chronod").and_then(|v| v.as_boolean()),
        Some(true)
    );

    apply_preboot_slim_plist_with_daemons_at(&dev_root, &tmp_root, udid, &["com.apple.cloudd"])
        .unwrap();
    let (d2, _) = xcloom_core::plist_ext::read_plist_preserving_format(&plist_path).unwrap();
    assert!(
        d2.get("com.apple.chronod").is_none(),
        "re-slimming with a new plan must rebuild from pre-XCLoom base without stale keys"
    );
    assert_eq!(
        d2.get("com.apple.cloudd").and_then(|v| v.as_boolean()),
        Some(true)
    );
}

#[test]
fn app_analyzer_distinguishes_widget_push_app_from_minimal_app_and_inspects_all_signals() {
    const LC_LOAD_DYLIB: u32 = 0x0c;
    const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;

    let td = tempfile::tempdir().unwrap();

    // Case 1: Rich FoodTruck-like .app bundle with WidgetKit .appex, StoreKit + HealthKit Mach-O
    // loads, aps-environment + CloudKit entitlements, and PhotoLibrary Info.plist usage key.
    let rich_app = td.path().join("FoodTruck.app");
    let widget_appex = rich_app.join("PlugIns").join("FoodTruckWidgets.appex");
    fs::create_dir_all(&widget_appex).unwrap();

    fs::write(
        rich_app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.foodtruck</string>
  <key>CFBundleExecutable</key><string>FoodTruck</string>
  <key>NSSupportsLiveActivities</key><true/>
  <key>NSPhotoLibraryUsageDescription</key><string>Pick donut photos</string>
  <key>UIBackgroundModes</key><array><string>remote-notification</string></array>
</dict></plist>"#,
    )
    .unwrap();

    let ent_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>aps-environment</key><string>development</string>
  <key>com.apple.developer.icloud-services</key><array><string>CloudKit</string></array>
</dict></plist>"#;
    let rich_bin = build_test_macho64_with_dylibs_and_entitlements(
        &[
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/UIKit.framework/UIKit",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/StoreKit.framework/StoreKit",
            ),
            (
                LC_LOAD_WEAK_DYLIB,
                "/System/Library/Frameworks/HealthKit.framework/HealthKit",
            ),
        ],
        Some(ent_xml),
    );
    fs::write(rich_app.join("FoodTruck"), &rich_bin).unwrap();

    fs::write(
        widget_appex.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>FoodTruckWidgets</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.widgetkit-extension</string>
  </dict>
</dict></plist>"#,
    )
    .unwrap();
    let widget_bin = build_test_macho64_with_dylibs_and_entitlements(
        &[(
            LC_LOAD_DYLIB,
            "/System/Library/Frameworks/WidgetKit.framework/WidgetKit",
        )],
        None,
    );
    fs::write(widget_appex.join("FoodTruckWidgets"), &widget_bin).unwrap();

    let rich_plan = analyze_app_slim_requirements(&rich_app, &SlimPolicy::default()).unwrap();
    assert_eq!(rich_plan.mode, "app_bundle");
    assert!(rich_plan.inspected_artifacts >= 4);

    let kept_ids: Vec<&str> = rich_plan
        .kept_categories
        .iter()
        .map(|k| k.id.as_str())
        .collect();
    for expected_kept in ["widgets", "store", "photos", "icloud", "health"] {
        assert!(
            kept_ids.contains(&expected_kept),
            "rich app must keep '{expected_kept}', kept={kept_ids:?}"
        );
    }
    let widgets_entry = rich_plan
        .kept_categories
        .iter()
        .find(|k| k.id == "widgets")
        .unwrap();
    assert!(
        widgets_entry
            .reasons
            .iter()
            .any(|r| r.contains("FoodTruckWidgets.appex") && r.contains("widgetkit-extension")),
        "expected widgetkit .appex evidence, got: {:?}",
        widgets_entry.reasons
    );
    let store_entry = rich_plan
        .kept_categories
        .iter()
        .find(|k| k.id == "store")
        .unwrap();
    assert!(
        store_entry
            .reasons
            .iter()
            .any(|r| r.contains("LC_LOAD_DYLIB StoreKit.framework")),
        "expected StoreKit Mach-O evidence, got: {:?}",
        store_entry.reasons
    );
    assert!(rich_plan.disabled_categories.contains(&"home".to_string()));
    assert!(rich_plan
        .disabled_categories
        .contains(&"family".to_string()));
    assert!(!rich_plan
        .disabled_daemons
        .contains(&"com.apple.chronod".to_string()));
    assert!(!rich_plan
        .disabled_daemons
        .contains(&"com.apple.apsd".to_string()));
    assert!(!rich_plan
        .disabled_daemons
        .contains(&"com.apple.cloudd".to_string()));
    assert!(rich_plan
        .disabled_daemons
        .contains(&"com.apple.homed".to_string()));

    // Case 2: Minimal UIKit-only .app with ZERO widgets, push, store, or photos.
    let minimal_app = td.path().join("Minimal.app");
    fs::create_dir_all(&minimal_app).unwrap();
    fs::write(
        minimal_app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.minimal</string>
  <key>CFBundleExecutable</key><string>Minimal</string>
</dict></plist>"#,
    )
    .unwrap();
    let minimal_bin = build_test_macho64_with_dylibs_and_entitlements(
        &[
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/UIKit.framework/UIKit",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/Foundation.framework/Foundation",
            ),
        ],
        None,
    );
    fs::write(minimal_app.join("Minimal"), &minimal_bin).unwrap();

    let min_plan = analyze_app_slim_requirements(&minimal_app, &SlimPolicy::default()).unwrap();
    assert_eq!(min_plan.mode, "app_bundle");
    assert!(
        min_plan.kept_categories.is_empty(),
        "minimal app should keep 0 optional categories, got: {:?}",
        min_plan.kept_categories
    );
    for expected_disabled in ["widgets", "store", "photos", "icloud", "siri"] {
        assert!(
            min_plan
                .disabled_categories
                .contains(&expected_disabled.to_string()),
            "minimal app should disable '{expected_disabled}'"
        );
    }
    assert!(min_plan
        .disabled_daemons
        .contains(&"com.apple.chronod".to_string()));
    assert!(min_plan
        .disabled_daemons
        .contains(&"com.apple.apsd".to_string()));
    assert!(min_plan
        .disabled_daemons
        .contains(&"com.apple.assetsd".to_string()));
    assert!(!min_plan
        .disabled_daemons
        .contains(&"com.apple.assistantd".to_string()));
    assert!(!min_plan
        .disabled_daemons
        .contains(&"com.apple.gamed".to_string()));

    // Booting with `min_plan` writes chronod/apsd/assetsd to disabled.plist and never writes assistantd/gamed.
    let dev_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "MINAPP01-1111-4000-8000-000000000001";
    fs::create_dir_all(dev_root.join(udid)).unwrap();
    let boot_opts = BootOptions {
        slim: true,
        devices_root: Some(dev_root),
        launchd_tmp_root: Some(tmp_root.clone()),
        slim_plan: Some(min_plan),
        ..BootOptions::default()
    };
    let mut runner = FakeRunner::new(|_, _| ok(""));
    let boot_rep = boot_device_with(&mut runner, &shutdown_iphone(udid), &boot_opts).unwrap();
    assert!(boot_rep.preboot_slim_applied);
    assert!(boot_rep.slim_plan.is_some());
    let plist_path = sim_disabled_plist_path(&tmp_root, udid).unwrap();
    let (dict, _) = xcloom_core::plist_ext::read_plist_preserving_format(&plist_path).unwrap();
    assert_eq!(
        dict.get("com.apple.chronod").and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert_eq!(
        dict.get("com.apple.apsd").and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert!(dict.get("com.apple.assistantd").is_none());
    assert!(dict.get("com.apple.gamed").is_none());
}

#[test]
fn app_analyzer_handles_project_dirs_and_fails_closed_on_missing_path() {
    let td = tempfile::tempdir().unwrap();

    // Missing path must fail clearly (never pretend it analyzed).
    let missing = td.path().join("DoesNotExist.app");
    let err = analyze_app_slim_requirements(&missing, &SlimPolicy::default()).unwrap_err();
    assert!(format!("{err:#}").contains("does not exist"));

    // Project directory with .xcodeproj + .entitlements + project.yml
    let repo = td.path().join("SampleRepo");
    let xcodeproj = repo.join("Demo.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    fs::write(
        xcodeproj.join("project.pbxproj"),
        "INFOPLIST_KEY_NSSupportsLiveActivities = YES;\n/* MapKit.framework */\n",
    )
    .unwrap();
    fs::write(
        repo.join("Demo.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.developer.homekit</key><true/>
  <key>com.apple.developer.family-controls</key><true/>
  <key>com.apple.developer.weatherkit</key><true/>
</dict></plist>"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        "targets:\n  Demo:\n    dependencies:\n      - sdk: Contacts.framework\n",
    )
    .unwrap();
    let sources = repo.join("Sources");
    fs::create_dir_all(&sources).unwrap();
    fs::write(
        sources.join("Checkout.swift"),
        "// import CloudKit (comment must be ignored)\nimport SwiftUI\nimport StoreKit\n",
    )
    .unwrap();

    let plan = analyze_app_slim_requirements(&repo, &SlimPolicy::default()).unwrap();
    assert_eq!(plan.mode, "project_dir");
    let kept: Vec<&str> = plan.kept_categories.iter().map(|k| k.id.as_str()).collect();
    for expected in [
        "widgets", "maps_bg", "home", "family", "pim", "apps", "store", "photos",
    ] {
        assert!(
            kept.contains(&expected),
            "expected '{expected}' kept, got {kept:?}"
        );
    }
    assert!(plan.disabled_categories.contains(&"icloud".to_string()));

    // Empty directory with zero recognizable artifacts falls back conservatively (keeps
    // store/photos; widgets stay off without evidence).
    let empty_dir = td.path().join("EmptyDir");
    fs::create_dir_all(&empty_dir).unwrap();
    let empty_plan = analyze_app_slim_requirements(&empty_dir, &SlimPolicy::default()).unwrap();
    assert_eq!(empty_plan.inspected_artifacts, 0);
    let empty_kept: Vec<&str> = empty_plan
        .kept_categories
        .iter()
        .map(|k| k.id.as_str())
        .collect();
    assert!(!empty_kept.contains(&"widgets"));
    assert!(empty_kept.contains(&"store"));
    assert!(empty_kept.contains(&"photos"));
}

#[test]
fn truthful_slim_plan_reporting_and_stale_protected_key_cleanup() {
    let td = tempfile::tempdir().unwrap();
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "AAAA0001-1111-4000-8000-000000000001";
    fs::create_dir_all(devices_root.join(udid)).unwrap();
    let plist_path = sim_disabled_plist_path(&tmp_root, udid).unwrap();
    fs::create_dir_all(plist_path.parent().unwrap()).unwrap();

    // Seed original disabled.plist containing stale `true` entries for ALWAYS_PROTECTED_DAEMONS
    // written by an older external tool.
    let stale_orig = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.assistantd</key><true/>
  <key>com.apple.gamed</key><true/>
  <key>com.acme.keep.false</key><false/>
</dict></plist>"#;
    fs::write(&plist_path, stale_orig).unwrap();

    let custom_plan = resolve_requested_slim_plan(
        &SlimPolicy {
            keep_categories: vec!["icloud".into()],
            ..SlimPolicy::default()
        },
        None,
        false,
    )
    .unwrap()
    .expect("a non-empty policy yields a requested plan");
    assert!(custom_plan.requested);

    // 1. Requested slim plan with `sim-boot` present on PATH must bypass `sim-boot`, use native
    //    builtin slim, strip stale protected keys from disabled.plist, and report `slim_plan: Some(...)`.
    let custom_opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        slim_plan: Some(custom_plan.clone()),
        ..BootOptions::default()
    };
    assert_eq!(custom_opts.boot_backend_name(), "xcrun_simctl_boot");
    let mut r_native = FakeRunner::new(|_, _| ok(""));
    let rep_native = boot_device_with(&mut r_native, &shutdown_iphone(udid), &custom_opts).unwrap();
    assert_eq!(rep_native.boot_backend, "xcrun_simctl_boot");
    assert!(rep_native.preboot_slim_applied);
    assert!(rep_native.slim_plan.is_some());
    assert!(!r_native.calls.iter().any(|c| c[0].contains("sim-boot")));

    let (dict, _) = xcloom_core::plist_ext::read_plist_preserving_format(&plist_path).unwrap();
    assert!(
        dict.get("com.apple.assistantd").is_none(),
        "stale com.apple.assistantd key must be stripped before writing disabled.plist"
    );
    assert!(
        dict.get("com.apple.gamed").is_none(),
        "stale com.apple.gamed key must be stripped before writing disabled.plist"
    );
    assert_eq!(
        dict.get("com.acme.keep.false").and_then(|v| v.as_boolean()),
        Some(false)
    );

    // 2. External boot hook (`boot_cmd`) does NOT apply XCLoom's slim_plan -> MUST report `slim_plan: None`!
    let mut r_hook = FakeRunner::new(|prog, args| {
        if prog == "/opt/queue/boot" {
            return ok("");
        }
        if args.get(1).map(String::as_str) == Some("list") {
            return ok(&devices_json(&[(udid, "iPhone 17", "Booted")]));
        }
        ok("")
    });
    let hook_opts = BootOptions {
        slim: true,
        boot_cmd: Some(parse_boot_cmd_template("/opt/queue/boot {udid}").unwrap()),
        slim_plan: Some(custom_plan.clone()),
        ..BootOptions::default()
    };
    let rep_hook = boot_device_with(&mut r_hook, &shutdown_iphone(udid), &hook_opts).unwrap();
    assert_eq!(rep_hook.boot_backend, "custom_sim_boot");
    assert!(
        rep_hook.slim_plan.is_none(),
        "external hook must not falsely claim slim_plan was applied"
    );

    // 3. Already-booted device must ALSO report `slim_plan: None`!
    let mut booted_dev = shutdown_iphone(udid);
    booted_dev.state = "Booted".into();
    let mut r_booted = FakeRunner::new(|_, _| ok(""));
    let rep_booted = boot_device_with(&mut r_booted, &booted_dev, &custom_opts).unwrap();
    assert!(rep_booted.already_booted);
    assert!(
        rep_booted.slim_plan.is_none(),
        "already-booted device must not falsely claim slim_plan was applied"
    );
}

#[test]
fn derived_slim_plan_yields_to_host_sim_boot_queue() {
    let udid = "AAAA0002-1111-4000-8000-000000000002";
    // A plan XCLoom derived on its own (`xcloom test`, smoke, matrix) is not `requested`.
    let derived = resolve_default_slim_plan(&SlimPolicy::default()).unwrap();
    assert!(!derived.requested);
    let opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        slim_plan: Some(derived),
        ..BootOptions::default()
    };
    assert_eq!(opts.boot_backend_name(), "sim-boot");
    let queue_slimmed = |_: &str, args: &[String]| {
        if args.iter().any(|a| a == "print-disabled") {
            return print_disabled(&["com.apple.chronod", "com.apple.searchd"]);
        }
        ok("")
    };
    let mut runner = FakeRunner::new(queue_slimmed);
    let rep = boot_device_with(&mut runner, &shutdown_iphone(udid), &opts).unwrap();
    assert_eq!(rep.boot_backend, "sim-boot");
    assert_eq!(rep.method, "sim-boot-queue");
    assert!(!rep.preboot_slim_applied);
    assert_eq!(
        runner.calls,
        vec![
            vec!["/opt/bin/sim-boot".to_string(), udid.to_string()],
            vec![
                "/usr/bin/xcrun".to_string(),
                "simctl".to_string(),
                "spawn".to_string(),
                udid.to_string(),
                "launchctl".to_string(),
                "print-disabled".to_string(),
                "system".to_string(),
            ],
        ],
        "the queue boots the device; XCLoom never runs simctl boot itself, only reads what it disabled"
    );
    // sim-boot owns slimming: the plan reported is what `launchd_sim` runs without.
    let observed = rep.slim_plan.clone().expect("observed plan");
    assert_eq!(observed.mode, OBSERVED_SLIM_MODE);
    assert_eq!(observed.disabled_daemon_count, 2);
    assert!(observed
        .disabled_categories
        .contains(&"widgets".to_string()));
    assert_eq!(
        lease_slim_from_boot(true, Some(observed.clone())),
        (true, Some(observed))
    );

    // Also verify an app-analyzed slim plan (e.g. 119 daemons for matrix / run --smoke) yields
    // to external `sim-boot` and never attaches XCLoom's unapplied `slim_plan` to BootReport!
    let mut analyzed = resolve_default_slim_plan(&SlimPolicy::default()).unwrap();
    analyzed.mode = "app_aware".to_string();
    analyzed.disabled_daemons.truncate(119);
    analyzed.requested = false;
    // The analysis found no widget evidence (a plan that keeps widgets boots natively, see
    // `a_derived_plan_that_keeps_widgets_boots_natively_instead_of_through_the_queue`).
    analyzed.kept_categories.retain(|k| k.id != "widgets");
    assert_eq!(analyzed.summary().disabled_daemon_count, 119);
    let analyzed_opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        slim_plan: Some(analyzed),
        ..BootOptions::default()
    };
    let mut runner2 = FakeRunner::new(queue_slimmed);
    let rep2 = boot_device_with(&mut runner2, &shutdown_iphone(udid), &analyzed_opts).unwrap();
    assert_eq!(rep2.boot_backend, "sim-boot");
    assert_eq!(
        rep2.slim_plan
            .as_ref()
            .map(|p| (p.mode.as_str(), p.disabled_daemon_count)),
        Some((OBSERVED_SLIM_MODE, 2)),
        "external sim-boot must never attach XCLoom's unapplied 119-daemon slim_plan"
    );
    assert!(!rep2.preboot_slim_applied);
    assert!(rep2
        .slim_skipped_reason
        .as_deref()
        .unwrap_or("")
        .contains("sim-boot"));
}

#[test]
fn requested_slim_plan_resolution_matches_flags() {
    let empty = SlimPolicy::default();
    assert!(resolve_requested_slim_plan(&empty, None, false)
        .unwrap()
        .is_none());
    let custom = SlimPolicy {
        keep_categories: vec!["icloud".into()],
        ..SlimPolicy::default()
    };
    assert!(resolve_requested_slim_plan(&custom, None, true)
        .unwrap()
        .is_none());
    assert!(
        resolve_requested_slim_plan(&custom, None, false)
            .unwrap()
            .unwrap()
            .requested
    );
}

#[test]
fn app_analyzer_maps_swiftui_overlays_new_frameworks_image_picker_and_guards_symlinks_and_caps() {
    const LC_LOAD_DYLIB: u32 = 0x0c;

    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("OverlayDemo.app");
    fs::create_dir_all(app.join("PlugIns")).unwrap();
    fs::write(
        app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.overlay</string>
  <key>CFBundleExecutable</key><string>OverlayDemo</string>
</dict></plist>"#,
    )
    .unwrap();

    // Mach-O linking SwiftUI cross-import overlays + newly mapped system frameworks
    let mut bin = build_test_macho64_with_dylibs_and_entitlements(
        &[
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/_PhotosUI_SwiftUI.framework/_PhotosUI_SwiftUI",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/_MapKit_SwiftUI.framework/_MapKit_SwiftUI",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/_StoreKit_SwiftUI.framework/_StoreKit_SwiftUI",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/_PassKit_SwiftUI.framework/_PassKit_SwiftUI",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/_AuthenticationServices_SwiftUI.framework/_AuthenticationServices_SwiftUI",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/FoundationModels.framework/FoundationModels",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/WebKit.framework/WebKit",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/MediaPlayer.framework/MediaPlayer",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/GameController.framework/GameController",
            ),
            (
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/CoreLocation.framework/CoreLocation",
            ),
        ],
        None,
    );
    fs::write(app.join("OverlayDemo"), &bin).unwrap();

    // Symlink loop PlugIns/Loop.appex -> .. must NOT recurse or overflow stack!
    #[cfg(unix)]
    std::os::unix::fs::symlink("..", app.join("PlugIns/Loop.appex")).unwrap();

    let plan = analyze_app_slim_requirements(&app, &SlimPolicy::default()).unwrap();
    let kept: Vec<&str> = plan.kept_categories.iter().map(|k| k.id.as_str()).collect();
    for expected in ["photos", "maps_bg", "store", "web", "siri", "media", "apps"] {
        assert!(
            kept.contains(&expected),
            "expected '{expected}' kept from overlays/frameworks, got {kept:?}"
        );
    }

    // UIImagePickerController-only UIKit app preserves `photos` even without Photos.framework!
    let picker_app = td.path().join("PickerOnly.app");
    fs::create_dir_all(&picker_app).unwrap();
    fs::write(
        picker_app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.picker</string>
  <key>CFBundleExecutable</key><string>PickerOnly</string>
</dict></plist>"#,
    )
    .unwrap();
    bin = build_test_macho64_with_dylibs_and_entitlements(
        &[(
            LC_LOAD_DYLIB,
            "/System/Library/Frameworks/UIKit.framework/UIKit",
        )],
        None,
    );
    bin.extend_from_slice(b"\0_OBJC_CLASS_$_UIImagePickerController\0");
    fs::write(picker_app.join("PickerOnly"), &bin).unwrap();
    let picker_plan = analyze_app_slim_requirements(&picker_app, &SlimPolicy::default()).unwrap();
    assert!(
        picker_plan.kept_categories.iter().any(|k| k.id == "photos"),
        "UIImagePickerController symbol reference must preserve photos: {:?}",
        picker_plan.kept_categories
    );

    // Truncated project_dir (> MAX_PROJECT_SOURCE_IMPORTS_FILES Swift source files) preserves
    // store/widgets/photos defensively. Exercise the exact cap path with a small test limit so the
    // test avoids creating 513 files on disk while pinning the production constant at 512.
    assert_eq!(app_analyzer::MAX_PROJECT_SOURCE_IMPORTS_FILES, 512);
    let big_repo = td.path().join("BigMonorepo");
    let src_dir = big_repo.join("Sources");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(
        big_repo.join("Package.swift"),
        "// swift-tools-version: 6.0\nlet package = Package(name: \"Big\")\n",
    )
    .unwrap();
    let seed_file = src_dir.join("File0000.swift");
    fs::write(&seed_file, "import Foundation\n").unwrap();
    for i in 1..17 {
        let dst = src_dir.join(format!("File{i:04}.swift"));
        if fs::hard_link(&seed_file, &dst).is_err() {
            fs::write(&dst, "import Foundation\n").unwrap();
        }
    }
    let big_plan = app_analyzer::analyze_app_slim_requirements_with_max_source_files(
        &big_repo,
        &SlimPolicy::default(),
        16,
    )
    .unwrap();
    let big_kept: Vec<&str> = big_plan
        .kept_categories
        .iter()
        .map(|k| k.id.as_str())
        .collect();
    for expected in ["store", "photos"] {
        assert!(
            big_kept.contains(&expected),
            "truncated project scan must preserve '{expected}', got {big_kept:?}"
        );
    }
    assert!(
        !big_kept.contains(&"widgets"),
        "a truncated scan does not keep widgets without evidence: {big_kept:?}"
    );

    // The same truncated walk next to a built app: the app's linked frameworks decide, and the
    // walk's cap does not bring back the categories the app does not use.
    let built = td.path().join("Built.app");
    fs::create_dir_all(&built).unwrap();
    fs::write(
        built.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.built</string>
  <key>CFBundleExecutable</key><string>Built</string>
</dict></plist>"#,
    )
    .unwrap();
    fs::write(
        built.join("Built"),
        build_test_macho64_with_dylibs_and_entitlements(
            &[(
                LC_LOAD_DYLIB,
                "/System/Library/Frameworks/UIKit.framework/UIKit",
            )],
            None,
        ),
    )
    .unwrap();
    let (both, truncated) = app_analyzer::analyze_paths_with_max_source_files(
        &[&built, &big_repo],
        &SlimPolicy::default(),
        16,
    )
    .unwrap();
    assert!(truncated, "the repo walk must hit its cap in this test");
    let both_kept: Vec<&str> = both.kept_categories.iter().map(|k| k.id.as_str()).collect();
    assert!(
        both_kept.is_empty(),
        "a truncated walk must not undo the app's evidence: {both_kept:?}"
    );
}

#[test]
fn implicit_target_refuses_when_several_simulators_are_booted() {
    let booted = |udid: &str, name: &str| SimulatorDevice {
        state: "Booted".into(),
        name: name.into(),
        ..shutdown_iphone(udid)
    };
    let a = "11111111-1111-1111-1111-111111111111";
    let b = "22222222-2222-2222-2222-222222222222";

    assert!(single_booted_device(&[shutdown_iphone(a)])
        .unwrap()
        .is_none());
    let one = [shutdown_iphone(a), booted(b, "iPhone Air")];
    assert_eq!(single_booted_device(&one).unwrap().unwrap().udid, b);

    let two = [booted(a, "iPhone 17"), booted(b, "iPhone Air")];
    let err = single_booted_device(&two).unwrap_err();
    assert!(err.is::<AmbiguousBootedSimulator>());
    assert_eq!(
        err.to_string(),
        format!(
            "multiple booted simulators found (iPhone 17 ({a}), iPhone Air ({b})); pass an explicit `--udid <UUID>`"
        )
    );
}

#[test]
fn stock_boot_clears_persistent_external_slim_overrides_on_native_and_sim_boot_paths() {
    let td = tempfile::tempdir().unwrap();
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");

    let seed_external_slim = |udid: &str| -> PathBuf {
        fs::create_dir_all(devices_root.join(udid)).unwrap();
        let plist_path = sim_disabled_plist_path(&tmp_root, udid).unwrap();
        fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
        let mut dict = plist::Dictionary::new();
        dict.insert("com.apple.linkd".into(), plist::Value::Boolean(true));
        dict.insert(
            "com.apple.corespotlightservice".into(),
            plist::Value::Boolean(true),
        );
        dict.insert(
            "com.apple.MapKit.SnapshotService".into(),
            plist::Value::Boolean(true),
        );
        dict.insert("com.apple.nanomapscd".into(), plist::Value::Boolean(false));
        dict.insert("com.acme.custom.flag".into(), plist::Value::Boolean(true));
        xcloom_core::plist_ext::write_plist_with_format(
            &plist_path,
            &dict,
            xcloom_core::plist_ext::PlistFormat::Xml,
        )
        .unwrap();
        plist_path
    };

    // Case A: `sim-boot --stock` clears persistent external `com.apple.* => true` BEFORE running `sim-boot --stock`.
    let udid_sb = "STOCK-SB-0001";
    let plist_sb = seed_external_slim(udid_sb);
    let cleared_before_sb = Rc::new(Cell::new(false));
    let flag_sb = cleared_before_sb.clone();
    let plist_sb_chk = plist_sb.clone();
    let mut r_sb = FakeRunner::new(move |prog, _args| {
        if prog.ends_with("sim-boot") {
            let (d, _) =
                xcloom_core::plist_ext::read_plist_preserving_format(&plist_sb_chk).unwrap();
            flag_sb.set(
                !d.contains_key("com.apple.linkd")
                    && !d.contains_key("com.apple.corespotlightservice")
                    && !d.contains_key("com.apple.MapKit.SnapshotService"),
            );
        }
        if args_has_print_disabled(_args) {
            return print_disabled(&[]);
        }
        ok("")
    });
    let sb_opts = BootOptions {
        slim: false,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        ..BootOptions::default()
    };
    let rep_sb = boot_device_with(&mut r_sb, &shutdown_iphone(udid_sb), &sb_opts).unwrap();
    assert_eq!(rep_sb.method, "sim-boot-queue-stock");
    assert!(
        rep_sb.stock_verified,
        "checked with launchctl print-disabled after sim-boot --stock"
    );
    assert_eq!(
        rep_sb
            .stock_cleared
            .iter()
            .map(|e| (e.label.as_str(), e.layer.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("com.apple.MapKit.SnapshotService", "launchd_tmp"),
            ("com.apple.corespotlightservice", "launchd_tmp"),
            ("com.apple.linkd", "launchd_tmp"),
        ],
        "the other tool's disables are reported, not dropped silently"
    );
    assert!(
        cleared_before_sb.get(),
        "persistent external slim overrides must be cleared BEFORE sim-boot --stock runs"
    );
    let (after_sb, _) = xcloom_core::plist_ext::read_plist_preserving_format(&plist_sb).unwrap();
    assert_eq!(
        after_sb
            .get("com.apple.nanomapscd")
            .and_then(|v| v.as_boolean()),
        Some(false)
    );
    assert_eq!(
        after_sb
            .get("com.acme.custom.flag")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );

    // Case B: Native `--stock` clears persistent external `com.apple.* => true` BEFORE `xcrun simctl boot`.
    let udid_nat = "STOCK-NAT-0002";
    let plist_nat = seed_external_slim(udid_nat);
    let mut r_nat = FakeRunner::new(|_, args| {
        if args_has_print_disabled(args) {
            return print_disabled(&[]);
        }
        ok("")
    });
    let nat_opts = BootOptions {
        slim: false,
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        ..BootOptions::default()
    };
    boot_device_with(&mut r_nat, &shutdown_iphone(udid_nat), &nat_opts).unwrap();
    let (after_nat, _) = xcloom_core::plist_ext::read_plist_preserving_format(&plist_nat).unwrap();
    assert!(!after_nat.contains_key("com.apple.linkd"));
    assert!(!after_nat.contains_key("com.apple.corespotlightservice"));
    assert!(!after_nat.contains_key("com.apple.MapKit.SnapshotService"));
    assert_eq!(
        after_nat
            .get("com.apple.nanomapscd")
            .and_then(|v| v.as_boolean()),
        Some(false)
    );

    // Case C: Pre-boot slim with an explicit app plan strips stale `com.apple.* => true` entries
    // not in the requested plan (e.g. `com.apple.linkd`) while disabling the requested daemons.
    let udid_plan = "SLIM-PLAN-0003";
    let plist_plan = seed_external_slim(udid_plan);
    apply_preboot_slim_plist_with_daemons_at(
        &devices_root,
        &tmp_root,
        udid_plan,
        &["com.apple.homed"],
    )
    .unwrap();
    let (after_plan, _) =
        xcloom_core::plist_ext::read_plist_preserving_format(&plist_plan).unwrap();
    assert!(!after_plan.contains_key("com.apple.linkd"));
    assert!(!after_plan.contains_key("com.apple.corespotlightservice"));
    assert_eq!(
        after_plan
            .get("com.apple.homed")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert_eq!(
        after_plan
            .get("com.acme.custom.flag")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
}

#[test]
fn disabled_slim_categories_come_from_the_simulator_disabled_plist() {
    let tmp = tempfile::tempdir().unwrap();
    let udid = "11111111-2222-3333-4444-555555555555";
    assert!(sim_disabled_slim_categories_at(tmp.path(), udid).is_empty());
    let path = sim_disabled_plist_path(tmp.path(), udid).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut d = plist::Dictionary::new();
    d.insert("com.apple.chronod".into(), true.into());
    d.insert("com.apple.storekitd".into(), false.into());
    plist::Value::Dictionary(d)
        .write_binary_nosync(&path)
        .unwrap();
    assert_eq!(
        sim_disabled_slim_categories_at(tmp.path(), udid),
        vec!["widgets".to_string()]
    );
}

#[test]
fn stock_boot_fails_and_shuts_down_when_apple_daemons_stay_disabled() {
    let td = tempfile::tempdir().unwrap();
    let devices_root = td.path().join("Devices");
    let tmp_root = td.path().join("var_tmp");
    let udid = "57CC0001-1111-4000-8000-000000000001";
    fs::create_dir_all(devices_root.join(udid)).unwrap();
    let opts = BootOptions {
        slim: false,
        devices_root: Some(devices_root.clone()),
        launchd_tmp_root: Some(tmp_root.clone()),
        ..BootOptions::default()
    };
    // `launchd_sim` still runs without chronod (a layer the stock preparation cannot see).
    let mut runner = FakeRunner::new(|_, args| {
        if args_has_print_disabled(args) {
            return print_disabled(&["com.apple.chronod"]);
        }
        ok("")
    });
    let err = boot_device_with(&mut runner, &shutdown_iphone(udid), &opts).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("is not stock"), "{msg}");
    assert!(msg.contains("com.apple.chronod (runtime)"), "{msg}");
    assert!(
        runner.ran(&["simctl", "shutdown", udid]),
        "a stock boot that is not stock is shut down again"
    );

    // When the check itself cannot run, the boot fails too.
    let mut unreadable = FakeRunner::new(|_, args| {
        if args_has_print_disabled(args) {
            return fail(1, "launchctl: no such domain");
        }
        ok("")
    });
    assert!(boot_device_with(&mut unreadable, &shutdown_iphone(udid), &opts).is_err());
}

#[test]
fn an_already_booted_slim_simulator_cannot_switch_to_stock() {
    let udid = "57CC0002-2222-4000-8000-000000000002";
    let mut booted = shutdown_iphone(udid);
    booted.state = "Booted".into();
    let stock = BootOptions {
        slim: false,
        ..BootOptions::default()
    };
    let mut slimmed = FakeRunner::new(|_, _| print_disabled(&["com.apple.searchd"]));
    let err = boot_device_with(&mut slimmed, &booted, &stock).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("shut it down"), "{msg}");
    assert!(msg.contains("com.apple.searchd"), "{msg}");
    assert!(
        !slimmed.ran(&["simctl", "shutdown", udid]),
        "a simulator XCLoom did not boot is never shut down"
    );

    let mut stock_dev = FakeRunner::new(|_, _| print_disabled(&[]));
    let rep = boot_device_with(&mut stock_dev, &booted, &stock).unwrap();
    assert!(rep.already_booted && rep.stock_verified);
    assert_eq!(stock_dev.calls.len(), 1, "read only");
}

#[test]
fn a_derived_plan_that_keeps_widgets_boots_natively_instead_of_through_the_queue() {
    let mut keeps_widgets = resolve_default_slim_plan(&SlimPolicy::default()).unwrap();
    keeps_widgets.requested = false;
    keeps_widgets.mode = "app_bundle".into();
    keeps_widgets.kept_categories = vec![KeptCategory {
        id: "widgets".into(),
        reasons: vec!["Info.plist: NSSupportsLiveActivities".into()],
    }];
    let opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        slim_plan: Some(keeps_widgets),
        ..BootOptions::default()
    };
    assert_eq!(opts.boot_backend_name(), "xcrun_simctl_boot");
    let stock = BootOptions {
        slim: false,
        ..opts.clone()
    };
    assert_eq!(
        stock.boot_backend_name(),
        "sim-boot",
        "only a slim boot needs the plan; a stock boot still queues"
    );
}

#[test]
fn lease_slim_flag_follows_the_observed_plan() {
    let none = observed_slim_summary(&Default::default());
    assert_eq!(none.disabled_daemon_count, 0);
    assert_eq!(lease_slim_from_boot(true, Some(none)), (false, None));
    let applied = resolve_default_slim_plan(&SlimPolicy::default())
        .unwrap()
        .summary();
    assert_eq!(
        lease_slim_from_boot(true, Some(applied.clone())),
        (true, Some(applied))
    );
    assert_eq!(lease_slim_from_boot(false, None), (false, None));
}

#[test]
fn a_bounded_runner_stops_a_command_that_does_not_return() {
    use super::backend::BoundedCommandRunner;
    let mut runner = BoundedCommandRunner {
        timeout: std::time::Duration::from_millis(50),
    };
    // One process that writes `finished` once its 30 s are up. A runner that reports the timeout
    // only after the command ran to its end leaves the file behind.
    let td = tempfile::tempdir().unwrap();
    let finished = td.path().join("finished");
    let err = runner
        .run(
            "/usr/bin/perl",
            &[
                "-e".to_string(),
                "sleep 30; open(my $f, '>', $ARGV[0]) or die $!".to_string(),
                finished.display().to_string(),
            ],
        )
        .unwrap_err();
    let timed_out =
        xcloom_core::process_guard::CommandTimedOut::find(&err).expect("a timeout error");
    assert!(
        !finished.exists(),
        "the command ran to its end before the timeout was reported"
    );
    assert!(
        !xcloom_core::process_guard::is_process_alive(timed_out.pid as libc::pid_t),
        "the timed-out command {} is still running",
        timed_out.pid
    );
    // A command that returns is not cut off; the limit only has to cover a loaded host.
    runner.timeout = std::time::Duration::from_secs(60);
    let ok = runner.run("/bin/echo", &["listed".to_string()]).unwrap();
    assert!(ok.success);
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "listed");
}

#[test]
fn an_unreadable_app_dir_does_not_count_as_app_evidence() {
    // A `.app` directory with nothing readable in it next to a repository walk that hits its
    // cap: nothing vouches for what the app links, so the default-kept categories stay on.
    let td = tempfile::tempdir().unwrap();
    let empty_app = td.path().join("Broken.app");
    fs::create_dir_all(&empty_app).unwrap();
    let repo = td.path().join("Repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Package.swift"),
        "// swift-tools-version: 6.0\nlet package = Package(name: \"Repo\")\n",
    )
    .unwrap();
    for i in 0..5 {
        fs::write(
            repo.join(format!("Sources/F{i}.swift")),
            "import Foundation\n",
        )
        .unwrap();
    }
    let (plan, truncated) = app_analyzer::analyze_paths_with_max_source_files(
        &[&empty_app, &repo],
        &SlimPolicy::default(),
        2,
    )
    .unwrap();
    assert!(truncated);
    let kept: Vec<&str> = plan.kept_categories.iter().map(|k| k.id.as_str()).collect();
    for want in ["store", "photos"] {
        assert!(kept.contains(&want), "{want} missing from {kept:?}");
    }
}

#[test]
fn app_analyzer_marks_truncated_and_preserves_defaults_above_64_embedded_frameworks() {
    const LC_LOAD_DYLIB: u32 = 0x0c;

    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("ManyFrameworks.app");
    let fw_root = app.join("Frameworks");
    fs::create_dir_all(&fw_root).unwrap();
    fs::write(
        app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.manyfw</string>
  <key>CFBundleExecutable</key><string>ManyFrameworks</string>
</dict></plist>"#,
    )
    .unwrap();

    let plain_bin = build_test_macho64_with_dylibs_and_entitlements(
        &[(
            LC_LOAD_DYLIB,
            "/System/Library/Frameworks/Foundation.framework/Foundation",
        )],
        None,
    );
    fs::write(app.join("ManyFrameworks"), &plain_bin).unwrap();

    // Non-framework entry in Frameworks/ must not count toward the 64-framework limit.
    fs::write(fw_root.join("libunrelated.dylib"), &plain_bin).unwrap();

    for i in 1..=64 {
        let name = format!("Fw{i:03}");
        let fw_dir = fw_root.join(format!("{name}.framework"));
        fs::create_dir_all(&fw_dir).unwrap();
        fs::write(fw_dir.join(&name), &plain_bin).unwrap();
    }

    // Exactly 64 embedded frameworks: fully inspected, not truncated, unused defaults disabled.
    let plan64 = analyze_app_slim_requirements(&app, &SlimPolicy::default()).unwrap();
    assert!(
        !plan64.truncated,
        "exactly 64 embedded frameworks must not set truncated"
    );
    assert!(
        plan64.kept_categories.is_empty(),
        "64 plain frameworks should disable unused default-kept categories: {:?}",
        plan64.kept_categories
    );

    // Add framework #65 linking CloudKit: hits the 64-framework cap -> truncated = true and
    // preserves EVERY slim category (effective stock, zero disabled daemons) so framework #65+
    // daemons (including CloudKit, WidgetKit, HealthKit, etc.) are genuinely preserved.
    let fw65_dir = fw_root.join("Fw065.framework");
    fs::create_dir_all(&fw65_dir).unwrap();
    let cloudkit_bin = build_test_macho64_with_dylibs_and_entitlements(
        &[(
            LC_LOAD_DYLIB,
            "/System/Library/Frameworks/CloudKit.framework/CloudKit",
        )],
        None,
    );
    fs::write(fw65_dir.join("Fw065"), &cloudkit_bin).unwrap();

    let plan65 = analyze_app_slim_requirements(&app, &SlimPolicy::default()).unwrap();
    assert!(
        plan65.truncated,
        "65 embedded frameworks must set truncated=true"
    );
    assert!(
        plan65.disabled_categories.is_empty(),
        "65-framework truncated bundle must disable zero categories: {:?}",
        plan65.disabled_categories
    );
    assert!(
        plan65.disabled_daemons.is_empty(),
        "65-framework truncated bundle must disable zero daemons: {:?}",
        plan65.disabled_daemons
    );
    for cat in SLIM_CATEGORIES {
        let kept = plan65
            .kept_categories
            .iter()
            .find(|k| k.id == cat.id)
            .unwrap_or_else(|| {
                panic!(
                    "65-framework truncated bundle must preserve category '{}': {:?}",
                    cat.id, plan65.kept_categories
                )
            });
        assert!(
            kept.reasons
                .iter()
                .any(|r| r == slim_profiles::BUNDLE_FRAMEWORKS_CAP_REASON),
            "expected truncation reason on '{}', got {:?}",
            cat.id,
            kept.reasons
        );
    }

    // Pairing the truncated 65-framework bundle with a project_dir also preserves all categories.
    let repo = td.path().join("Repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("Package.swift"),
        "// swift-tools-version: 6.0\nlet package = Package(name: \"Many\")\n",
    )
    .unwrap();
    let multi =
        analyze_app_slim_requirements_for_paths(&[&app, &repo], &SlimPolicy::default()).unwrap();
    assert!(multi.truncated);
    assert!(multi.disabled_daemons.is_empty());
    assert!(multi.kept_categories.iter().any(|k| k.id == "icloud"));
    assert!(multi.kept_categories.iter().any(|k| k.id == "widgets"));
}

#[test]
fn external_sim_boot_escalates_non_store_plans_to_stock_and_verifies_required_daemons() {
    let udid = "AAAA0099-1111-4000-8000-000000000099";

    // 1. Derived app plan requires evidenced `icloud` (CloudKit) on a `sim-boot` host ->
    //    escalate BEFORE booting to `sim-boot --stock <udid>` so we stay inside the shared host
    //    queue and succeed cleanly on the first boot without boot-then-kill.
    let mut icloud_plan = resolve_default_slim_plan(&SlimPolicy::default()).unwrap();
    icloud_plan.mode = "app_bundle".into();
    icloud_plan.requested = false;
    icloud_plan.kept_categories = vec![KeptCategory {
        id: "icloud".into(),
        reasons: vec!["binary links CloudKit.framework".into()],
    }];
    let icloud_opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        slim_plan: Some(icloud_plan),
        ..BootOptions::default()
    };
    let mut r_icloud = FakeRunner::new(|_, args| {
        if args_has_print_disabled(args) {
            return print_disabled(&[]);
        }
        ok("")
    });
    let rep_icloud = boot_device_with(&mut r_icloud, &shutdown_iphone(udid), &icloud_opts)
        .expect("evidenced icloud plan should escalate sim-boot to --stock and succeed");
    assert_eq!(rep_icloud.boot_backend, "sim-boot");
    assert_eq!(rep_icloud.method, "sim-boot-queue-stock");
    assert!(
        r_icloud.ran(&["/opt/bin/sim-boot", "--stock", udid]),
        "expected sim-boot --stock escalation: {:?}",
        r_icloud.calls
    );
    assert!(
        !r_icloud.ran(&["simctl", "shutdown", udid]),
        "clean stock escalation must not shut down"
    );
    assert_eq!(
        rep_icloud
            .slim_plan
            .as_ref()
            .map(|p| p.disabled_daemon_count),
        Some(0)
    );

    // 2. Truncated >64-framework bundle stays in host `sim-boot` queue and escalates to `--stock`
    //    (even though all categories including `widgets` are kept).
    let mut trunc_plan = resolve_default_slim_plan(&SlimPolicy::default()).unwrap();
    trunc_plan.mode = "app_bundle".into();
    trunc_plan.requested = false;
    trunc_plan.truncated = true;
    trunc_plan.disabled_categories.clear();
    trunc_plan.disabled_daemons.clear();
    trunc_plan.kept_categories = SLIM_CATEGORIES
        .iter()
        .map(|c| KeptCategory {
            id: c.id.to_string(),
            reasons: vec![slim_profiles::BUNDLE_FRAMEWORKS_CAP_REASON.into()],
        })
        .collect();
    let trunc_opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        slim_plan: Some(trunc_plan),
        ..BootOptions::default()
    };
    assert_eq!(
        trunc_opts.boot_backend_name(),
        "sim-boot",
        "truncated 65-framework bundle must stay in host sim-boot queue"
    );
    let mut r_trunc = FakeRunner::new(|_, args| {
        if args_has_print_disabled(args) {
            return print_disabled(&[]);
        }
        ok("")
    });
    let rep_trunc = boot_device_with(&mut r_trunc, &shutdown_iphone(udid), &trunc_opts)
        .expect("truncated bundle should escalate sim-boot to --stock");
    assert_eq!(rep_trunc.method, "sim-boot-queue-stock");
    assert!(r_trunc.ran(&["/opt/bin/sim-boot", "--stock", udid]));

    // 3. Host `sim-boot` disabling an ALWAYS_PROTECTED daemon (`com.apple.securityd`) hard-fails,
    //    shuts down our owned boot, and does not suggest bypassing the queue with
    //    XCLOOM_SIM_PREFER_BUILTIN_SLIM=1.
    let bare_opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        slim_plan: None,
        ..BootOptions::default()
    };
    let mut r_prot = FakeRunner::new(|_, args| {
        if args_has_print_disabled(args) {
            return print_disabled(&["com.apple.securityd"]);
        }
        ok("")
    });
    let err_prot = boot_device_with(&mut r_prot, &shutdown_iphone(udid), &bare_opts)
        .expect_err("disabling ALWAYS_PROTECTED daemon must hard-fail");
    let prot_msg = format!("{err_prot:#}");
    assert!(prot_msg.contains("com.apple.securityd"), "{prot_msg}");
    assert!(prot_msg.contains("always_protected"), "{prot_msg}");
    assert!(prot_msg.contains("--stock"), "{prot_msg}");
    assert!(
        !prot_msg.contains("XCLOOM_SIM_PREFER_BUILTIN_SLIM"),
        "error message must not suggest bypassing the shared host queue: {prot_msg}"
    );
    assert!(r_prot.ran(&["simctl", "shutdown", udid]));

    // 4. Explicitly requested plan (`requested = true`) on an external `boot_cmd` hard-fails and
    //    shuts down when a required daemon is disabled.
    let mut req_plan = resolve_default_slim_plan(&SlimPolicy::default()).unwrap();
    req_plan.requested = true;
    let req_opts = BootOptions {
        slim: true,
        boot_cmd: Some(vec!["/opt/bin/custom-boot".into(), "{udid}".into()]),
        slim_plan: Some(req_plan),
        ..BootOptions::default()
    };
    let mut r_req = FakeRunner::new(|_, args| {
        if args.iter().any(|a| a == "list") {
            return ok(&devices_json(&[(udid, "iPhone 17", "Booted")]));
        }
        if args_has_print_disabled(args) {
            return print_disabled(&["com.apple.apsd"]);
        }
        ok("")
    });
    let err_req = boot_device_with(&mut r_req, &shutdown_iphone(udid), &req_opts)
        .expect_err("explicitly requested plan disabling required store daemon must hard-fail");
    assert!(format!("{err_req:#}").contains("com.apple.apsd"));
    assert!(r_req.ran(&["simctl", "shutdown", udid]));

    // 5. Non-requested inferred plan encountering an unexpected discrepancy on an external hook
    //    records a diagnostic warning in `BootReport::warnings` rather than boot-then-kill.
    let default_opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        slim_plan: Some(resolve_default_slim_plan(&SlimPolicy::default()).unwrap()),
        ..BootOptions::default()
    };
    let mut r_warn = FakeRunner::new(|_, args| {
        if args_has_print_disabled(args) {
            return print_disabled(&["com.apple.apsd"]);
        }
        ok("")
    });
    let rep_warn = boot_device_with(&mut r_warn, &shutdown_iphone(udid), &default_opts)
        .expect("non-requested inferred discrepancy should warn instead of boot-then-kill");
    assert!(
        rep_warn
            .warnings
            .iter()
            .any(|w| w.contains("com.apple.apsd")),
        "expected diagnostic warning naming com.apple.apsd: {:?}",
        rep_warn.warnings
    );
    assert!(
        !r_warn.ran(&["simctl", "shutdown", udid]),
        "warning-only discrepancy must not shut down the booted simulator"
    );

    // 6. Generic `project_dir` conservative `photos` fallback stays slim on host `sim-boot` (no
    //    `--stock` escalation) and emits zero warnings when `sim-boot` disables `assetsd`.
    let mut proj_plan = resolve_default_slim_plan(&SlimPolicy::default()).unwrap();
    proj_plan.mode = "project_dir".into();
    proj_plan.requested = false;
    proj_plan.kept_categories = vec![
        KeptCategory {
            id: "store".into(),
            reasons: vec![slim_profiles::PROJECT_DIR_CONSERVATIVE_KEEP_REASON.into()],
        },
        KeptCategory {
            id: "photos".into(),
            reasons: vec![slim_profiles::PROJECT_DIR_CONSERVATIVE_KEEP_REASON.into()],
        },
    ];
    let proj_opts = BootOptions {
        slim: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        slim_plan: Some(proj_plan),
        ..BootOptions::default()
    };
    let mut r_proj = FakeRunner::new(|_, args| {
        if args_has_print_disabled(args) {
            return print_disabled(&["com.apple.assetsd", "com.apple.searchd"]);
        }
        ok("")
    });
    let rep_proj = boot_device_with(&mut r_proj, &shutdown_iphone(udid), &proj_opts)
        .expect("generic project_dir photos fallback should boot slim cleanly");
    assert_eq!(rep_proj.boot_backend, "sim-boot");
    assert_eq!(rep_proj.method, "sim-boot-queue");
    assert!(rep_proj.warnings.is_empty(), "{:?}", rep_proj.warnings);
    assert!(
        !r_proj.ran(&["/opt/bin/sim-boot", "--stock", udid]),
        "generic project_dir fallback must not escalate to --stock"
    );
}

#[test]
fn already_booted_race_from_preboot_launchd_or_boot_output_never_modifies_or_shuts_down() {
    let udid = "AAAA0088-1111-4000-8000-000000000088";
    let pre_instance = SimBootInstanceInfo {
        pid: 55555,
        token: "55555:Mon Dec  7 12:00:00 2026".to_string(),
        start_unix_sec: Some(1_796_644_800),
    };

    // 1. Pre-boot `launchd_sim` already running + `reject_already_booted = true`: bails before
    //    running any boot command and never shuts down.
    let reject_opts = BootOptions {
        slim: true,
        deterministic_status_bar: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        reject_already_booted: true,
        ..BootOptions::default()
    };
    let mut r_pre_reject =
        FakeRunner::new(|_, _| ok("")).with_pre_boot_instance(pre_instance.clone());
    let err = boot_device_with(&mut r_pre_reject, &shutdown_iphone(udid), &reject_opts)
        .expect_err("pre-boot launchd_sim with reject_already_booted must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("was already booted"), "{msg}");
    assert!(r_pre_reject.calls.is_empty(), "must run zero commands");

    // 2. Pre-boot `launchd_sim` already running + `reject_already_booted = false`: returns
    //    already-booted immediately, skips slimming and status bar override, never shuts down.
    let adopt_opts = BootOptions {
        slim: true,
        deterministic_status_bar: true,
        legacy_queue_bin: Some(PathBuf::from("/opt/bin/sim-boot")),
        reject_already_booted: false,
        ..BootOptions::default()
    };
    let mut r_pre_adopt = FakeRunner::new(|_, _| ok("")).with_pre_boot_instance(pre_instance);
    let rep_pre = boot_device_with(&mut r_pre_adopt, &shutdown_iphone(udid), &adopt_opts)
        .expect("pre-boot launchd_sim without reject should return already-booted");
    assert!(rep_pre.already_booted);
    assert_eq!(rep_pre.method, "already-booted");
    assert_eq!(rep_pre.boot_backend, "already-booted");
    assert!(!rep_pre.status_bar_overridden);
    assert!(rep_pre.slim.is_none());
    assert!(r_pre_adopt.calls.is_empty());

    // 3. `sim-boot` prints already booted while `!reject_already_booted`: returns already-booted,
    //    skips status bar override and external verification, never shuts down.
    let mut r_simboot_race = FakeRunner::new(|prog, _| {
        if prog == "/opt/bin/sim-boot" {
            return ok("iPhone 17 is already booted: left as it is");
        }
        ok("")
    });
    let rep_sb = boot_device_with(&mut r_simboot_race, &shutdown_iphone(udid), &adopt_opts)
        .expect("sim-boot already-booted race must return already-booted");
    assert!(rep_sb.already_booted);
    assert_eq!(rep_sb.method, "already-booted");
    assert_eq!(rep_sb.boot_backend, "already-booted");
    assert!(!rep_sb.status_bar_overridden);
    assert!(!r_simboot_race.ran(&["simctl", "status_bar", udid]));
    assert!(!r_simboot_race.ran(&["simctl", "shutdown", udid]));

    // 4. Native `xcrun simctl boot` returns "current state: Booted" while `!reject_already_booted`:
    //    returns already-booted, skips runtime slimming & status bar override, never shuts down.
    let native_adopt = BootOptions {
        slim: true,
        deterministic_status_bar: true,
        legacy_queue_bin: None,
        reject_already_booted: false,
        ..BootOptions::default()
    };
    let mut r_native_race = FakeRunner::new(|_, args| {
        if args.iter().any(|a| a == "boot") {
            return fail(149, "Unable to boot device in current state: Booted");
        }
        ok("")
    });
    let rep_nat = boot_device_with(&mut r_native_race, &shutdown_iphone(udid), &native_adopt)
        .expect("native simctl boot already-booted race must return already-booted");
    assert!(rep_nat.already_booted);
    assert_eq!(rep_nat.method, "already-booted");
    assert_eq!(rep_nat.boot_backend, "already-booted");
    assert!(!rep_nat.status_bar_overridden);
    assert!(rep_nat.slim.is_none());
    assert!(!r_native_race.ran(&["launchctl", "bootout"]));
    assert!(!r_native_race.ran(&["simctl", "status_bar", udid]));
    assert!(!r_native_race.ran(&["simctl", "shutdown", udid]));
}

#[test]
fn no_slim_env_override_records_stock_lease_even_for_slim_request() {
    let opts = BootOptions::from_env_inputs(true, false, None, None, None, true).unwrap();
    assert!(!opts.slim, "XCLOOM_SIM_NO_SLIM=1 must disable opts.slim");
    let applied = crate::lease::applied_plan_for_boot_report(opts.slim, None);
    let (lease_slim, lease_plan) = lease_slim_from_boot(true, applied);
    assert!(
        !lease_slim && lease_plan.is_none(),
        "stock boot via XCLOOM_SIM_NO_SLIM=1 must commit lease.slim=false and slim_plan=None"
    );
}

#[cfg(unix)]
#[test]
fn boot_token_is_timezone_independent_across_utc_and_new_york() {
    use std::process::Command;

    // 1. Pure UTC lstart parser & canonical token line parsing.
    assert_eq!(
        parse_lstart_to_unix_sec("Thu Jan  1 00:00:00 1970"),
        Some(0)
    );
    assert_eq!(
        parse_lstart_to_unix_sec("Fri Nov 20 00:59:12 2026"),
        Some(1_795_136_352)
    );
    assert_eq!(
        parse_lstart_to_unix_sec("Sat Feb 29 12:00:00 2024"),
        Some(1_709_208_000)
    );
    assert_eq!(parse_lstart_to_unix_sec("Sun Feb 29 12:00:00 2026"), None);
    let parsed_canonical = parse_sim_boot_instance_token_line("91208:1795136352").unwrap();
    assert_eq!(parsed_canonical.pid, 91_208);
    assert_eq!(parsed_canonical.token, "91208:1795136352");
    assert_eq!(parsed_canonical.start_unix_sec, Some(1_795_136_352));

    // 2. Real `/bin/ps`: verify unpinned `lstart` differs between TZ=UTC and TZ=America/New_York
    //    (non-vacuous proof that `ps` is TZ-sensitive), while our TZ=UTC probe + canonical
    //    `<pid>:<start_unix_sec>` parser yields byte-identical boot tokens under both TZs.
    let pid = std::process::id();
    let pid_str = pid.to_string();
    let raw_lstart = |tz: &str| {
        let out = Command::new("/bin/ps")
            .env("LC_ALL", "C")
            .env("TZ", tz)
            .args(["-p", &pid_str, "-o", "lstart="])
            .output()
            .expect("ps -o lstart=");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let raw_utc = raw_lstart("UTC");
    let raw_ny = raw_lstart("America/New_York");
    assert_ne!(
        raw_utc, raw_ny,
        "non-vacuity check: /bin/ps lstart without TZ=UTC must differ between UTC and America/New_York"
    );

    // Run `ps_boot_instance_command()`'s exact env (`LC_ALL=C TZ=UTC`) from parent shells with
    // conflicting `TZ=UTC` vs `TZ=America/New_York`, then feed the line through the real parser.
    let udid = "DEAD0000-0000-4000-8000-000000000099";
    let synth_ps_line = |parent_tz: &str| {
        let out = Command::new("/bin/sh")
            .env("TZ", parent_tz)
            .args([
                "-c",
                "LC_ALL=C TZ=UTC /bin/ps -p \"$1\" -o pid=,lstart=",
                "probe",
                &pid_str,
            ])
            .output()
            .expect("sh ps probe");
        assert!(out.status.success());
        let prefix = String::from_utf8_lossy(&out.stdout).trim().to_string();
        format!(
            "{prefix} launchd_sim /Users/test/Library/Developer/CoreSimulator/Devices/{udid}/data/var/run/launchd_bootstrap.plist\n"
        )
    };
    let info_utc = parse_sim_boot_instance_info_from_ps(&synth_ps_line("UTC"), udid)
        .expect("parse UTC ps line");
    let info_ny = parse_sim_boot_instance_info_from_ps(&synth_ps_line("America/New_York"), udid)
        .expect("parse NY ps line");
    assert_eq!(
        info_utc, info_ny,
        "boot_token must be identical under TZ=UTC and TZ=America/New_York"
    );
    assert!(
        info_utc.token.starts_with(&format!("{pid}:"))
            && info_utc
                .token
                .split_once(':')
                .is_some_and(|(_, ep)| ep.parse::<u64>().is_ok()),
        "canonical boot_token must be <pid>:<unix_sec>, got {}",
        info_utc.token
    );
    if let Some(kernel_start) = process_start_unix_sec(pid) {
        let parsed_start = info_utc.start_unix_sec.expect("parsed UTC epoch");
        assert!(
            parsed_start.abs_diff(kernel_start) <= 1,
            "parsed UTC lstart ({parsed_start}) should agree with kernel pbi_start_tvsec ({kernel_start})"
        );
    }

    // Verify `ps_boot_instance_command()` itself explicitly sets `TZ=UTC` and `LC_ALL=C`.
    let ps_cmd = device_list::ps_boot_instance_command();
    let envs: Vec<(String, Option<String>)> = ps_cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|vv| vv.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert!(
        envs.contains(&("TZ".to_string(), Some("UTC".to_string()))),
        "ps_boot_instance_command must pin TZ=UTC: {envs:?}"
    );
    assert!(
        envs.contains(&("LC_ALL".to_string(), Some("C".to_string()))),
        "ps_boot_instance_command must pin LC_ALL=C: {envs:?}"
    );
}
