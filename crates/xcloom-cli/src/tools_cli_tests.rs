use super::*;
use xcloom_test_support::PlistWriteNoSyncExt;

#[cfg(target_os = "macos")]
#[test]
fn order_profile_refuses_a_sample_with_too_few_app_functions() {
    // A small system Mach-O; a sample that never shows it hits no app function.
    let td = tempfile::tempdir().unwrap();
    let sample = td.path().join("idle.sample.txt");
    fs::write(
        &sample,
        "Call graph:\n    10 Thread_1\n    + 10 mach_msg2_trap  (in libsystem_kernel.dylib) + 8  [0x190001000]\n",
    )
    .unwrap();
    let out = td.path().join("app.order");
    let err = execute_order_profile_value(
        Some(PathBuf::from("/usr/bin/true")),
        None,
        None,
        false,
        None,
        Some(sample),
        1.0,
        Some(out.clone()),
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "sample_too_small");
    assert!(format!("{err:#}").contains("no order file was written"));
    assert!(!out.exists());
}

#[test]
fn order_verify_refuses_to_default_ordered_app_to_baseline() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("BaseApp");
    let ord_file = td.path().join("startup.order");
    fs::write(&app, b"placeholder").unwrap();
    fs::write(&ord_file, "_main\n").unwrap();

    let err = execute_order_verify_value(&OrderVerifyCliRequest {
        app: Some(app),
        ordered_app: None,
        order_file: Some(ord_file),
        linkmap: None,
        rounds: 2,
        udid: None,
        out_md: None,
    })
    .expect_err("must require explicit --ordered-app instead of comparing baseline against itself");
    assert!(
        format!("{err:#}").contains("--ordered-app"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn order_verify_with_linkmap_only_runs_static_leaderboard() {
    let td = tempfile::tempdir().unwrap();
    let lm = td.path().join("LinkMap.txt");
    fs::write(
        &lm,
        "# Path: /tmp/Sample\n\
         # Arch: arm64\n\
         # Object files:\n\
         [  0] linker synthesized\n\
         [  1] /tmp/Pods/Alamofire/Request.o\n\
         # Sections:\n\
         # Address\tSize\tSegment\tSection\n\
         0x100004000\t0x00000400\t__TEXT\t__text\n\
         # Symbols:\n\
         # Address\tSize\tFile\tName\n\
         0x100004000\t0x00000400\t[  1]\t_af_request\n",
    )
    .unwrap();

    let (val, md) = execute_order_verify_value(&OrderVerifyCliRequest {
        app: None,
        ordered_app: None,
        order_file: None,
        linkmap: Some(lm),
        rounds: 2,
        udid: None,
        out_md: None,
    })
    .expect("linkmap-only verify should run static leaderboard");
    assert_eq!(
        val["status"],
        json!("static_only"),
        "linkmap-only verify must emit status=static_only: {val}"
    );
    assert_eq!(val["ok"], json!(true));
    assert!(!val["package_leaderboard"].as_array().unwrap().is_empty());
    assert!(!md.is_empty());
}

#[cfg(unix)]
#[test]
fn symbolicate_crash_with_auto_dsym_refuses_symlinks_and_fifos() {
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("real.ips");
    fs::write(&target, "{}").unwrap();
    let link = td.path().join("link.ips");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let err = symbolicate_crash_with_auto_dsym(&link, None, &[]).unwrap_err();
    assert!(format!("{err:#}").contains("symlink"), "{err:#}");

    let fifo = td.path().join("crash.fifo");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo should succeed");
    let fifo_err = symbolicate_crash_with_auto_dsym(&fifo, None, &[]).unwrap_err();
    assert!(
        format!("{fifo_err:#}").contains("non-regular"),
        "{fifo_err:#}"
    );
}

#[test]
fn xray_json_payload_includes_top_level_ok_true() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("Demo.app");
    fs::create_dir_all(&app).unwrap();
    let mut info = plist::Dictionary::new();
    info.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("io.xcloom.demo".into()),
    );
    info.insert("CFBundleName".into(), plist::Value::String("Demo".into()));
    info.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("1.0".into()),
    );
    info.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
    plist::Value::Dictionary(info)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    fs::write(app.join("README.txt"), b"hello").unwrap();

    // CLI and MCP share the options, the run and the document.
    let stray_dsym = td.path().join("Other.app.dSYM");
    fs::create_dir_all(&stray_dsym).unwrap();
    let x: XrayArgs = serde_json::from_value(json!({
        "target": app,
        "dsym": [stray_dsym],
    }))
    .unwrap();
    let o = execute_xray(&x).unwrap();
    let doc = xray_json_document(&x, &o);
    assert_eq!(doc["ok"], json!(true));
    assert_eq!(doc["report"]["bundle_id"], json!("io.xcloom.demo"));
    let warn = doc["warnings"][0].as_str().unwrap();
    assert!(warn.contains("matches no binary"), "{warn}");
    let mcp: Value = serde_json::from_str(&run_mcp_xray(&json!({"target": app})).unwrap()).unwrap();
    assert_eq!(mcp["ok"], json!(true));
    assert_eq!(mcp["report"]["bundle_id"], json!("io.xcloom.demo"));
    let summary = xray_json_document(&XrayArgs { summary: true, ..x }, &o);
    assert_eq!(summary["summary"], json!(true));
    assert!(summary["total_bytes"].is_u64(), "{summary}");

    // MCP xcloom_xray wires upload/build_id/url/base_branch cleanly (requires build_id when upload=true).
    let upload_err = run_mcp_xray(&json!({
        "target": app,
        "upload": true,
        "build_id": "",
        "url": "https://cloud.xcloom.dev",
        "base_branch": "main",
    }))
    .unwrap_err();
    assert!(
        format!("{upload_err:#}").contains("--build-id"),
        "unexpected upload error: {upload_err:#}"
    );
}

/// Tiny valid 64-bit arm64 Mach-O executable written into `dir` so `xray` / `order-profile`
/// tests run identically on Linux and macOS without relying on host `/usr/bin/true` format.
fn small_test_macho_path(dir: &Path) -> PathBuf {
    let mut bin = vec![0u8; 0x8000];
    // mach_header_64 (arm64, MH_EXECUTE, 2 LC_SEGMENT_64 commands)
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    bin[8..12].copy_from_slice(&0u32.to_le_bytes());
    bin[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    bin[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
    bin[20..24].copy_from_slice(&(152u32 + 72u32).to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    // LC_SEGMENT_64 __TEXT with 1 section (__text)
    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 40..c0 + 48].copy_from_slice(&0u64.to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes()); // arm64 `ret`

    // LC_SEGMENT_64 __LINKEDIT
    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    let out = dir.join("small_test_arm64.macho");
    fs::write(&out, &bin).unwrap();
    out
}

#[test]
fn xray_does_not_swallow_analysis_error_when_emit_order_file_succeeds() {
    let td = tempfile::tempdir().unwrap();
    let exe = small_test_macho_path(td.path());
    let out_order = td.path().join("startup.order");
    let missing_linkmap = td.path().join("does-not-exist.linkmap");

    let err = run_xray_cmd(
        XrayArgs {
            target: exe,
            linkmap: Some(missing_linkmap),
            emit_order_file: Some(out_order.clone()),
            ..Default::default()
        },
        Output::new(false),
    )
    .expect_err(
        "G12: xray must not return Ok(()) when target analysis fails after writing order file",
    );
    assert!(out_order.is_file(), "order file should have been written");
    assert!(
        format!("{err:#}").contains("xray target analysis failed"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn order_verify_unavailable_sets_ok_false_and_cli_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let exe = small_test_macho_path(td.path());
    let make_sim_app = |name: &str| {
        let app = td.path().join(name);
        fs::create_dir_all(&app).unwrap();
        let mut info = plist::Dictionary::new();
        info.insert(
            "CFBundleExecutable".into(),
            plist::Value::String("demo".into()),
        );
        info.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("io.xcloom.demo".into()),
        );
        plist::Value::Dictionary(info)
            .write_xml_nosync(app.join("Info.plist"))
            .unwrap();
        fs::copy(&exe, app.join("demo")).unwrap();
        app
    };
    let base_app = make_sim_app("Base.app");
    let ordered_app = make_sim_app("Ordered.app");
    let order_file = td.path().join("startup.order");
    fs::write(&order_file, "_main\n").unwrap();

    let (val, _md) = execute_order_verify_value(&OrderVerifyCliRequest {
        app: Some(base_app.clone()),
        ordered_app: Some(ordered_app.clone()),
        order_file: Some(order_file.clone()),
        linkmap: None,
        rounds: 1,
        udid: None,
        out_md: None,
    })
    .expect("static simulator bundle verify returns unavailable report");
    assert_eq!(val["status"], json!("unavailable"));
    assert_eq!(
        val["ok"],
        json!(false),
        "G13: unavailable verify status must set ok=false: {val}"
    );

    let err = run_order_profile_entry(
        OrderProfileArgs {
            binary: None,
            trace_offsets: None,
            emit_probe: None,
            print_flags: false,
            sample: None,
            sample_file: None,
            duration_secs: 1.0,
            out: None,
            verify: true,
            app: Some(base_app),
            ordered_app: Some(ordered_app),
            linkmap: None,
            order_file: Some(order_file),
            rounds: 1,
            udid: None,
            out_md: None,
            json: false,
        },
        Output::new(false),
    )
    .expect_err("G13: order-profile --verify must exit non-zero on unavailable status");
    assert!(
        format!("{err:#}").contains("status=unavailable"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn car_compile_cli_wires_alternate_app_icons_and_include_all_flag() {
    let td = tempfile::tempdir().unwrap();
    let xcassets = td.path().join("Assets.xcassets");
    // Every size the iOS compiler renders (60x60 @2x/@3x, 76x76@2x, 1024x1024) has its own
    // image, as in an Xcode "All Sizes" icon set, so nothing is resampled up to 1024 px.
    let make_icon_set = |name: &str, rgb: [u8; 3]| {
        let dir = xcassets.join(format!("{name}.appiconset"));
        fs::create_dir_all(&dir).unwrap();
        let mut images = Vec::new();
        for (px, size, scale) in [
            (120u32, "60x60", "2x"),
            (180, "60x60", "3x"),
            (152, "76x76", "2x"),
            (1024, "1024x1024", "1x"),
        ] {
            let rgba = [rgb[0], rgb[1], rgb[2], 255].repeat((px * px) as usize);
            let frame = xcloom_sandbox::RgbaFrame::new(px, px, rgba).unwrap();
            let png = xcloom_sandbox::encode_rgba_to_png(&frame).unwrap();
            let filename = format!("icon{px}.png");
            fs::write(dir.join(&filename), png).unwrap();
            images.push(json!({
                "filename": filename,
                "idiom": "universal",
                "platform": "ios",
                "scale": scale,
                "size": size,
            }));
        }
        fs::write(
            dir.join("Contents.json"),
            json!({"images": images, "info": {"author": "xcode", "version": 1}}).to_string(),
        )
        .unwrap();
    };
    make_icon_set("AppIcon", [20, 40, 200]);
    make_icon_set("DarkIcon", [10, 10, 10]);
    make_icon_set("GoldIcon", [230, 190, 40]);

    // Explicit --alternate-app-icon registers only DarkIcon (not GoldIcon) in CFBundleAlternateIcons.
    let out_one = td.path().join("out_one");
    let res_one = execute_car_compile(
        std::slice::from_ref(&xcassets),
        &out_one,
        "iphoneos".to_string(),
        Some("AppIcon".to_string()),
        false,
        &["DarkIcon".to_string()],
        "17.0".to_string(),
        false,
    )
    .expect("car compile --alternate-app-icon must succeed");
    let alt_one = res_one
        .partial_info_plist
        .get("CFBundleIcons")
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("CFBundleAlternateIcons"))
        .and_then(|v| v.as_dictionary())
        .expect("CFBundleAlternateIcons must be emitted for --alternate-app-icon");
    assert!(alt_one.contains_key("DarkIcon"), "alt_one={alt_one:?}");
    assert!(!alt_one.contains_key("GoldIcon"), "alt_one={alt_one:?}");
    assert!(out_one.join("Assets.car").is_file());

    // --include-all-app-icons registers every alternate icon set in CFBundleAlternateIcons.
    let out_all = td.path().join("out_all");
    let res_all = execute_car_compile(
        std::slice::from_ref(&xcassets),
        &out_all,
        "iphoneos".to_string(),
        Some("AppIcon".to_string()),
        true,
        &[],
        "17.0".to_string(),
        false,
    )
    .expect("car compile --include-all-app-icons must succeed");
    let alt_all = res_all
        .partial_info_plist
        .get("CFBundleIcons")
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("CFBundleAlternateIcons"))
        .and_then(|v| v.as_dictionary())
        .expect("CFBundleAlternateIcons must be emitted for --include-all-app-icons");
    assert!(alt_all.contains_key("DarkIcon"), "alt_all={alt_all:?}");
    assert!(alt_all.contains_key("GoldIcon"), "alt_all={alt_all:?}");

    // run_car_sub rejects an unknown --alternate-app-icon through the CLI path.
    let missing_err = run_car_sub(
        CarSub::Compile {
            xcassets: vec![xcassets],
            out: td.path().join("out_bad"),
            platform: "iphoneos".to_string(),
            app_icon: Some("AppIcon".to_string()),
            include_all_app_icons: false,
            alternate_app_icons: vec!["NoSuchIcon".to_string()],
            min_deployment_target: "17.0".to_string(),
            allow_unsupported: false,
            json: false,
        },
        Output::new(false),
    )
    .expect_err("unknown --alternate-app-icon must fail explicitly");
    assert!(
        format!("{missing_err:#}").contains("NoSuchIcon"),
        "unexpected error: {missing_err:#}"
    );
}
