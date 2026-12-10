use super::two_layer::*;
use crate::direct_macos::DevLayout;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use xcloom_core::config::ApplePlatform;

fn build_tiny_macho64(filetype: u32, syms: &[(&str, u8, u8, u64)]) -> Vec<u8> {
    let sizeofcmds: u32 = 24;
    let symoff: u32 = 32 + sizeofcmds;
    let mut strtab = vec![0u8];
    let mut entries = Vec::with_capacity(syms.len() * 16);
    for &(name, n_type, n_sect, n_value) in syms {
        let strx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        entries.extend_from_slice(&strx.to_le_bytes());
        entries.push(n_type);
        entries.push(n_sect);
        entries.extend_from_slice(&0u16.to_le_bytes());
        entries.extend_from_slice(&n_value.to_le_bytes());
    }
    let stroff = symoff + entries.len() as u32;
    let strsize = strtab.len() as u32;

    let mut out = Vec::new();
    out.extend_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
    out.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&filetype.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // ncmds
    out.extend_from_slice(&sizeofcmds.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x02u32.to_le_bytes()); // LC_SYMTAB
    out.extend_from_slice(&24u32.to_le_bytes());
    out.extend_from_slice(&symoff.to_le_bytes());
    out.extend_from_slice(&(syms.len() as u32).to_le_bytes());
    out.extend_from_slice(&stroff.to_le_bytes());
    out.extend_from_slice(&strsize.to_le_bytes());
    out.extend_from_slice(&entries);
    out.extend_from_slice(&strtab);
    out
}

fn eligible_base_input() -> TwoLayerEligibilityInput {
    TwoLayerEligibilityInput {
        policy: TwoLayerDevPolicy::Enabled,
        platform: ApplePlatform::Ios,
        is_debug: true,
        is_archive: false,
        is_order_profile: false,
        no_runtime: false,
        enable_debug_dylib_setting: None,
        product_name: "DemoApp".to_string(),
        source_root: None,
        other_ldflags: Vec::new(),
        ld_setting_flags: Vec::new(),
        explicit_entry_point: None,
    }
}

#[test]
fn dev_layout_is_single_source_of_truth_and_defaults_disabled() {
    assert_eq!(TwoLayerDevPolicy::default(), TwoLayerDevPolicy::Disabled);
    assert_eq!(
        two_layer_policy_for_dev_layout(DevLayout::SingleBinary),
        TwoLayerDevPolicy::Disabled
    );
    assert_eq!(
        two_layer_policy_for_dev_layout(DevLayout::TwoLayer),
        TwoLayerDevPolicy::Enabled
    );

    assert_eq!(resolve_dev_layout_from_env(None), DevLayout::SingleBinary);
    assert_eq!(resolve_dev_layout_from_env(Some("1")), DevLayout::TwoLayer);
    assert_eq!(
        resolve_dev_layout_from_env(Some("true")),
        DevLayout::TwoLayer
    );
    assert_eq!(
        resolve_dev_layout_from_env(Some("YES")),
        DevLayout::TwoLayer
    );
    assert_eq!(
        resolve_dev_layout_from_env(Some("0")),
        DevLayout::SingleBinary
    );
    assert_eq!(
        resolve_dev_layout_from_env(Some("bogus")),
        DevLayout::SingleBinary
    );
}

#[test]
fn static_preconditions_fail_closed_and_release_never_plans_two_layer() {
    // 1. PolicyDisabled (default)
    let mut inp = eligible_base_input();
    inp.policy = TwoLayerDevPolicy::Disabled;
    assert_eq!(
        plan_two_layer_link_pure(&inp),
        TwoLayerPlan::SingleExecutable {
            reason: TwoLayerFallbackReason::PolicyDisabled,
        }
    );

    // 2. Non-Debug (Release) NEVER plans TwoLayer (so Release-only stripping can never collide).
    let mut rel = eligible_base_input();
    rel.is_debug = false;
    assert_eq!(
        plan_two_layer_link_pure(&rel),
        TwoLayerPlan::SingleExecutable {
            reason: TwoLayerFallbackReason::NonDeviceOrRelease {
                detail: "Release configuration".to_string(),
            },
        }
    );

    // 3. NonDeviceOrRelease: Simulator, macOS, Archive, order-profile
    for (label, mutate) in [
        (
            "simulator",
            (|i: &mut TwoLayerEligibilityInput| i.platform = ApplePlatform::IosSimulator)
                as fn(&mut TwoLayerEligibilityInput),
        ),
        ("macos", |i| i.platform = ApplePlatform::MacOs),
        ("archive", |i| i.is_archive = true),
        ("order-profile", |i| i.is_order_profile = true),
    ] {
        let mut case = eligible_base_input();
        mutate(&mut case);
        assert!(
            matches!(
                plan_two_layer_link_pure(&case),
                TwoLayerPlan::SingleExecutable {
                    reason: TwoLayerFallbackReason::NonDeviceOrRelease { .. }
                }
            ),
            "expected NonDeviceOrRelease fallback for {label}"
        );
    }

    // 4. NoRuntimeRequested (`--no-runtime`)
    let mut no_rt = eligible_base_input();
    no_rt.no_runtime = true;
    assert_eq!(
        plan_two_layer_link_pure(&no_rt),
        TwoLayerPlan::SingleExecutable {
            reason: TwoLayerFallbackReason::NoRuntimeRequested,
        }
    );

    // 5. DebugDylibDisabled (`ENABLE_DEBUG_DYLIB=NO`)
    for no_val in ["NO", "no", "0", "false"] {
        let mut dd = eligible_base_input();
        dd.enable_debug_dylib_setting = Some(no_val.to_string());
        assert_eq!(
            plan_two_layer_link_pure(&dd),
            TwoLayerPlan::SingleExecutable {
                reason: TwoLayerFallbackReason::DebugDylibDisabled,
            }
        );
    }
}

#[test]
fn detect_order_profile_matches_clang_and_swift_sancov_without_false_positive_on_plain_order_file()
{
    let empty_settings = BTreeMap::new();
    assert!(!detect_order_profile_pure(&empty_settings));

    // Plain `ORDER_FILE` in Debug base xcconfig must NOT falsely disable two-layer `.dev`.
    let mut with_order_file = BTreeMap::new();
    with_order_file.insert("ORDER_FILE".into(), "app.order".into());
    with_order_file.insert(
        "OTHER_LDFLAGS".into(),
        "-Wl,-order_file,startup.order".into(),
    );
    assert!(!detect_order_profile_pure(&with_order_file));

    // Clang SanitizerCoverage (`xcloom_xray::order_file::sanitizer_coverage_build_flags().clang_flags`)
    let mut with_clang_sancov = BTreeMap::new();
    with_clang_sancov.insert(
        "OTHER_CFLAGS".into(),
        "-O0 -fsanitize-coverage=func,trace-pc-guard".into(),
    );
    assert!(detect_order_profile_pure(&with_clang_sancov));

    // Swift SanitizerCoverage (`xcloom_xray::order_file::sanitizer_coverage_build_flags().swiftc_flags`)
    let mut with_swift_sancov = BTreeMap::new();
    with_swift_sancov.insert(
        "OTHER_SWIFT_FLAGS".into(),
        "-sanitize=fuzzer-no-link -sanitize-coverage=func".into(),
    );
    assert!(detect_order_profile_pure(&with_swift_sancov));
}

#[test]
fn flag_partitioning_places_code_dylib_at_bundle_root_and_routes_stub_flags_including_dyld_env() {
    let mut inp = eligible_base_input();
    inp.source_root = Some(PathBuf::from("/workspace/MyApp"));
    inp.other_ldflags = vec![
        "-ObjC".into(),
        "-framework".into(),
        "UIKit".into(),
        "-Wl,-rpath,@loader_path/Frameworks".into(),
        "-Wl,-dead_strip".into(),
        "-Wl,-pie".into(),
        "-Wl,-stack_size".into(),
        "-Wl,0x200000".into(),
        "-Wl,-dyld_env".into(),
        "-Wl,DYLD_X=y".into(),
        "-Wl,-e".into(),
        "-Wl,_custom_entry".into(),
        "-Wl,-pagezero_size".into(),
        "-Wl,0x100000000".into(),
        "-Wl,-sectcreate".into(),
        "-Wl,__TEXT".into(),
        "-Wl,__info_plist".into(),
        "-Wl,App/Info.plist".into(),
        "-sectcreate".into(),
        "__DATA".into(),
        "__custom".into(),
        "payload.bin".into(),
        "-no_pie".into(),
        "-Wl,-no_exported_symbols".into(),
        "-Wl,-exported_symbols_order,order.txt".into(),
    ];
    inp.ld_setting_flags = vec![
        "-Wl,-exported_symbols_list".into(),
        "-Wl,exports.txt".into(),
    ];

    let TwoLayerPlan::TwoLayer(plan) = plan_two_layer_link_pure(&inp) else {
        panic!("expected TwoLayer plan");
    };
    // Bundle-root placement preserves `@loader_path/Frameworks` relative rpath resolution!
    assert_eq!(plan.code_dylib_rel_path, "DemoApp.xcloom.dylib");
    assert_eq!(
        plan.code_dylib_install_name,
        "@executable_path/DemoApp.xcloom.dylib"
    );
    assert_eq!(plan.entry_symbol, "_custom_entry");
    assert_eq!(
        plan.code_dylib_extra_ldflags,
        vec![
            "-Xlinker",
            "-alias",
            "-Xlinker",
            "_custom_entry",
            "-Xlinker",
            "_xcloom_app_main",
            "-Xlinker",
            "-exported_symbol",
            "-Xlinker",
            "_xcloom_app_main",
        ]
    );
    // Stub receives executable-only flags (`-pie`, `-stack_size`, `-dyld_env`, `-pagezero_size`,
    // anchored `-sectcreate __TEXT __info_plist`, `-no_pie`), never `-e`, `-dead_strip`, or
    // `-no_exported_symbols`.
    assert_eq!(
        plan.stub_ldflags,
        vec![
            "-Xlinker",
            "-pie",
            "-Xlinker",
            "-stack_size",
            "-Xlinker",
            "0x200000",
            "-Xlinker",
            "-dyld_env",
            "-Xlinker",
            "DYLD_X=y",
            "-Xlinker",
            "-pagezero_size",
            "-Xlinker",
            "0x100000000",
            "-Xlinker",
            "-sectcreate",
            "-Xlinker",
            "__TEXT",
            "-Xlinker",
            "__info_plist",
            "-Xlinker",
            "/workspace/MyApp/App/Info.plist",
            "-Xlinker",
            "-no_pie",
        ]
    );
    // Code dylib retains frameworks, `-rpath @loader_path/Frameworks`, `-ObjC`, `-dead_strip`,
    // `-exported_symbols_order`, and non-Info.plist `-sectcreate`, while stripping stub-only flags,
    // `-e`, and `-no_exported_symbols`.
    assert!(plan.code_dylib_other_ldflags.contains(&"-ObjC".to_string()));
    assert!(plan
        .code_dylib_other_ldflags
        .contains(&"@loader_path/Frameworks".to_string()));
    assert!(plan
        .code_dylib_other_ldflags
        .contains(&"-dead_strip".to_string()));
    assert!(plan
        .code_dylib_other_ldflags
        .contains(&"-exported_symbols_order".to_string()));
    assert!(plan
        .code_dylib_other_ldflags
        .contains(&"payload.bin".to_string()));
    for forbidden in [
        "-pie",
        "-no_pie",
        "-stack_size",
        "-dyld_env",
        "DYLD_X=y",
        "-pagezero_size",
        "__info_plist",
        "-e",
        "_custom_entry",
        "-no_exported_symbols",
    ] {
        assert!(
            !plan.code_dylib_other_ldflags.iter().any(|f| f == forbidden),
            "code dylib flags must not retain `{forbidden}`: {:?}",
            plan.code_dylib_other_ldflags
        );
    }
    assert!(plan
        .notes
        .iter()
        .any(|n| n.contains("-no_exported_symbols")));
}

#[test]
fn exported_symbols_order_and_ld_setting_entry_and_response_file_handling() {
    // 1. `-exported_symbols_order` alone does NOT activate export filtering.
    let mut order_inp = eligible_base_input();
    order_inp.other_ldflags = vec!["-Wl,-exported_symbols_order,startup.order".into()];
    let TwoLayerPlan::TwoLayer(order_plan) = plan_two_layer_link_pure(&order_inp) else {
        panic!("expected TwoLayer plan");
    };
    assert!(
        !order_plan
            .code_dylib_extra_ldflags
            .iter()
            .any(|f| f == "-exported_symbol"),
        "-exported_symbols_order is an ordering hint, not an export filter: {:?}",
        order_plan.code_dylib_extra_ldflags
    );

    // 2. `-e` in `ld_setting_flags` is honored directly.
    let mut ld_entry = eligible_base_input();
    ld_entry.ld_setting_flags = vec!["-Wl,-e,_from_ld_settings".into()];
    let TwoLayerPlan::TwoLayer(ld_plan) = plan_two_layer_link_pure(&ld_entry) else {
        panic!("expected TwoLayer plan");
    };
    assert_eq!(ld_plan.entry_symbol, "_from_ld_settings");

    // 3. `@response_file` fails closed while `@rpath` / `@loader_path` / `@executable_path` pass.
    let mut rsp = eligible_base_input();
    rsp.other_ldflags = vec!["@linker.rsp".into()];
    assert!(matches!(
        plan_two_layer_link_pure(&rsp),
        TwoLayerPlan::SingleExecutable {
            reason: TwoLayerFallbackReason::UninspectableLinkInput { .. }
        }
    ));

    let mut rpaths = eligible_base_input();
    rpaths.other_ldflags = vec![
        "-Wl,-rpath,@executable_path/Frameworks".into(),
        "-Wl,-rpath,@loader_path/Frameworks".into(),
    ];
    assert!(matches!(
        plan_two_layer_link_pure(&rpaths),
        TwoLayerPlan::TwoLayer(_)
    ));
}

#[test]
fn post_link_code_dylib_verification_enforces_exported_alias_and_zero_exec_header_undef() {
    let td = tempfile::tempdir().unwrap();
    let good_dylib = td.path().join("Good.xcloom.dylib");
    fs::write(
        &good_dylib,
        build_tiny_macho64(6, &[("_xcloom_app_main", 0x0f, 1, 0)]),
    )
    .unwrap();
    verify_two_layer_code_dylib_macho(&good_dylib).expect("exported alias must pass");

    let hidden_dylib = td.path().join("Hidden.xcloom.dylib");
    fs::write(
        &hidden_dylib,
        build_tiny_macho64(6, &[("_xcloom_app_main", 0x1f, 1, 0)]), // N_SECT | N_EXT | N_PEXT
    )
    .unwrap();
    let hidden_err = verify_two_layer_code_dylib_macho(&hidden_dylib)
        .expect_err("N_PEXT hidden _xcloom_app_main must fail post-link verification");
    assert!(format!("{hidden_err:#}").contains("_xcloom_app_main"));

    let undef_hdr_dylib = td.path().join("UndefHdr.xcloom.dylib");
    fs::write(
        &undef_hdr_dylib,
        build_tiny_macho64(
            6,
            &[
                ("_xcloom_app_main", 0x0f, 1, 0),
                ("__mh_execute_header", 0x01, 0, 0),
            ],
        ),
    )
    .unwrap();
    let undef_err = verify_two_layer_code_dylib_macho(&undef_hdr_dylib)
        .expect_err("undefined __mh_execute_header in dylib must fail post-link verification");
    assert!(format!("{undef_err:#}").contains("__mh_execute_header"));
}
