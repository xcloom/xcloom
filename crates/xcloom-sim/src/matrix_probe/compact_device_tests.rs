use super::*;

fn sample_runtimes() -> Vec<SimRuntimeInfo> {
    vec![
        SimRuntimeInfo {
            identifier: "com.apple.CoreSimulator.SimRuntime.iOS-26-1".into(),
            version: "26.1".into(),
            supported_device_types: vec![
                "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
                "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro".into(),
                "com.apple.CoreSimulator.SimDeviceType.iPad-mini-A17-Pro".into(),
            ],
        },
        SimRuntimeInfo {
            identifier: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
            version: "27.3".into(),
            supported_device_types: vec![
                "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
                "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
                "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro-Max".into(),
                "com.apple.CoreSimulator.SimDeviceType.iPhone-Air".into(),
                "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo".into(),
                "com.apple.CoreSimulator.SimDeviceType.iPad-Pro-13-inch-M5-16GB".into(),
                "com.apple.CoreSimulator.SimDeviceType.iPad-mini-A17-Pro".into(),
            ],
        },
    ]
}

#[test]
fn choose_runtime_for_device_query_resolves_families_and_filters() {
    let rts = sample_runtimes();
    let (rt, dt) = choose_runtime_for_device_query(&rts, "iphone-se", None, None, None).unwrap();
    assert_eq!(rt, "com.apple.CoreSimulator.SimRuntime.iOS-27-3");
    assert!(dt.ends_with("iPhone-SE-3rd-generation"));

    let (_, dt_pro) =
        choose_runtime_for_device_query(&rts, "iphone-pro", None, None, None).unwrap();
    assert!(dt_pro.ends_with("iPhone-18-Pro"));

    let (_, dt_max) =
        choose_runtime_for_device_query(&rts, "iphone-pro-max", None, None, None).unwrap();
    assert!(dt_max.ends_with("iPhone-18-Pro-Max"));

    let (_, dt_duo) =
        choose_runtime_for_device_query(&rts, "iphone-duo", None, None, None).unwrap();
    assert!(dt_duo.ends_with("iPhone-Duo"));

    let (_, dt_ipad) = choose_runtime_for_device_query(&rts, "ipad", None, None, None).unwrap();
    assert!(dt_ipad.contains("iPad-Pro"));

    let (_, dt_mini) =
        choose_runtime_for_device_query(&rts, "ipad-mini", None, None, None).unwrap();
    assert!(dt_mini.contains("iPad-mini"));

    let (rt_26, dt_17) =
        choose_runtime_for_device_query(&rts, "iphone-pro", Some("26.1"), None, None).unwrap();
    assert_eq!(rt_26, "com.apple.CoreSimulator.SimRuntime.iOS-26-1");
    assert!(dt_17.ends_with("iPhone-17-Pro"));

    assert!(
        choose_runtime_for_device_query(&rts, "iphone-duo", None, Some("28.0"), None).is_none()
    );
}

#[test]
fn unknown_device_query_accepts_families_models_names_and_udids_and_suggests_the_rest() {
    let rts = sample_runtimes();
    let names = vec!["Team Phone".to_string()];
    for ok in [
        "iphone-se",
        "IPHONE-PRO",
        "ipad",
        "ipad-mini",
        "iPhone 18 Pro",
        "iPhone-Air",
        "team phone",
        "8A3C1F2E-1B2C-4D5E-8F90-0A1B2C3D4E5F",
    ] {
        assert_eq!(unknown_device_query(&rts, &names, ok), None, "{ok}");
    }
    let err = unknown_device_query(&rts, &names, "iphon-se").unwrap();
    assert!(err.contains("unknown device 'iphon-se'"), "{err}");
    assert!(err.contains("did you mean 'iphone-se'"), "{err}");
    let err = unknown_device_query(&rts, &names, "ipda").unwrap();
    assert!(err.contains("did you mean 'ipad'"), "{err}");
    assert!(unknown_device_query(&rts, &names, "galaxy-s24").is_some());
    // With no runtime installed nothing can be created, so every model is unknown.
    assert!(unknown_device_query(&[], &[], "iphone-se").is_some());
}

#[test]
fn format_device_type_short_name_strips_reverse_dns_prefix() {
    assert_eq!(
        format_device_type_short_name(
            "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation"
        ),
        "iPhone SE 3rd generation"
    );
}

#[test]
fn generic_family_query_skips_custom_project_and_temporary_simulators() {
    let custom_se = crate::SimulatorDevice {
        udid: "11111111-2222-3333-4444-555555555551".into(),
        name: "Custom Project SE".into(),
        state: "Shutdown".into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
        platform_family: crate::SimPlatformFamily::Ios,
        is_available: true,
    };
    let temp_se = crate::SimulatorDevice {
        udid: "11111111-2222-3333-4444-555555555552".into(),
        name: "XCLoom Compact SE (temporary)".into(),
        state: "Shutdown".into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
        platform_family: crate::SimPlatformFamily::Ios,
        is_available: true,
    };
    let stock_se = crate::SimulatorDevice {
        udid: "11111111-2222-3333-4444-555555555553".into(),
        name: "iPhone SE (3rd generation)".into(),
        state: "Shutdown".into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-3".into(),
        device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".into(),
        platform_family: crate::SimPlatformFamily::Ios,
        is_available: true,
    };

    // Without any stock-named SE, generic `iphone-se` returns empty so callers create a clean
    // temporary simulator instead of borrowing another project's custom simulator.
    let only_custom = vec![custom_se.clone(), temp_se.clone()];
    let generic_none =
        crate::select_shutdown_candidates_for_query(&only_custom, "iphone-se", None, None).unwrap();
    assert!(
        generic_none.is_empty(),
        "generic family query must skip custom/temporary sims, got: {generic_none:?}"
    );

    // Explicit custom simulator name still matches directly.
    let explicit =
        crate::select_shutdown_candidates_for_query(&only_custom, "Custom Project SE", None, None)
            .unwrap();
    assert_eq!(explicit.len(), 1);
    assert_eq!(explicit[0].udid, custom_se.udid);

    // When a stock Apple-named SE exists, generic `iphone-se` selects only the stock SE.
    let with_stock = vec![custom_se, temp_se, stock_se.clone()];
    let generic_stock =
        crate::select_shutdown_candidates_for_query(&with_stock, "iphone-se", None, None).unwrap();
    assert_eq!(generic_stock.len(), 1);
    assert_eq!(generic_stock[0].udid, stock_se.udid);
}
