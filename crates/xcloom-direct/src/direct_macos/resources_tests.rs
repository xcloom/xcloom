use super::*;
use std::collections::BTreeMap;
use xcloom_core::config::ApplePlatform;
use xcloom_core::toolchain::SdkManifest;

fn test_manifest(platform: ApplePlatform) -> SdkManifest {
    SdkManifest {
        platform: metal_sdk_name(platform).to_string(),
        canonical_name: format!("{}27.2", metal_sdk_name(platform)),
        sdk_version: "27.2".to_string(),
        sdk_build_version: "24B8118".to_string(),
        dt_xcode: Some("2720".to_string()),
        dt_xcode_build: Some("27B52".to_string()),
        xcode_is_beta: false,
        default_deployment_target: "18.0".to_string(),
        min_deployment_target: Some("18.0".to_string()),
        max_deployment_target: Some("27.2".to_string()),
        build_version_platform_id: 7,
        swift_interface_compiler_version: None,
        swift_concurrency_min_target: None,
        swift_os_runtime_min_target: None,
        swift_compat_not_needed_starting_in: BTreeMap::new(),
    }
}

#[test]
fn spm_resource_bundle_info_plist_matches_xcode_keys_and_binary_format() {
    let manifest = test_manifest(ApplePlatform::IosSimulator);
    let dict = build_spm_resource_bundle_info_plist_from_manifest(
        "factory-core",
        "FactoryCore",
        "FactoryCore",
        "18.0",
        &["iphone".into(), "ipad".into()],
        ApplePlatform::IosSimulator,
        "25G83",
        &manifest,
    );
    assert_eq!(
        dict.get("BuildMachineOSBuild").and_then(|v| v.as_string()),
        Some("25G83")
    );
    assert_eq!(
        dict.get("CFBundleIdentifier").and_then(|v| v.as_string()),
        Some("factory-core.FactoryCore.resources")
    );
    assert_eq!(
        dict.get("CFBundleName").and_then(|v| v.as_string()),
        Some("FactoryCore_FactoryCore")
    );
    assert_eq!(
        dict.get("MinimumOSVersion").and_then(|v| v.as_string()),
        Some("18.0")
    );
    assert_eq!(
        dict.get("DTPlatformName").and_then(|v| v.as_string()),
        Some("iphonesimulator")
    );
    assert_eq!(
        dict.get("CFBundleSupportedPlatforms")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string()),
        Some("iPhoneSimulator")
    );
    assert_eq!(
        dict.get("UIDeviceFamily")
            .and_then(|v| v.as_array())
            .map(Vec::len),
        Some(2)
    );

    let td = tempfile::tempdir().unwrap();
    let ios_plist = td.path().join("ios-Info.plist");
    write_bundle_info_plist_file(&ios_plist, &dict, ApplePlatform::IosSimulator, None).unwrap();
    let raw = fs::read(&ios_plist).unwrap();
    assert!(
        raw.starts_with(b"bplist00"),
        "iOS bundle Info.plist must default to Apple binary plist"
    );

    let xml_override = td.path().join("xml-Info.plist");
    write_bundle_info_plist_file(
        &xml_override,
        &dict,
        ApplePlatform::IosSimulator,
        Some("xml"),
    )
    .unwrap();
    assert!(fs::read(&xml_override).unwrap().starts_with(b"<?xml"));

    let mac_plist = td.path().join("mac-Info.plist");
    write_bundle_info_plist_file(&mac_plist, &dict, ApplePlatform::MacOs, None).unwrap();
    assert!(fs::read(&mac_plist).unwrap().starts_with(b"<?xml"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_bin = td.path().join("ro-bin-Info.plist");
        fs::write(&ro_bin, b"stale").unwrap();
        fs::set_permissions(&ro_bin, fs::Permissions::from_mode(0o444)).unwrap();
        write_bundle_info_plist_file(&ro_bin, &dict, ApplePlatform::IosSimulator, None).unwrap();
        assert!(fs::read(&ro_bin).unwrap().starts_with(b"bplist00"));

        let ro_xml = td.path().join("ro-xml-Info.plist");
        fs::write(&ro_xml, b"stale").unwrap();
        fs::set_permissions(&ro_xml, fs::Permissions::from_mode(0o444)).unwrap();
        write_bundle_info_plist_file(&ro_xml, &dict, ApplePlatform::MacOs, None).unwrap();
        assert!(fs::read(&ro_xml).unwrap().starts_with(b"<?xml"));
    }
}

#[test]
fn sticker_xcassets_delegates_to_apple_actool_instead_of_rust_car() {
    let td = tempfile::tempdir().unwrap();
    let plain_cat = td.path().join("Plain.xcassets");
    fs::create_dir_all(plain_cat.join("AccentColor.colorset")).unwrap();
    assert!(!catalogs_contain_sticker_content(std::slice::from_ref(
        &plain_cat
    )));
    assert_eq!(
        resolve_actool_backend_tag(
            std::slice::from_ref(&plain_cat),
            None,
            None,
            None,
            &[],
            false
        ),
        "rust-car"
    );

    let sticker_cat = td.path().join("Stickers.xcassets");
    fs::create_dir_all(sticker_cat.join("Sticker Pack.stickerpack")).unwrap();
    assert!(catalogs_contain_sticker_content(std::slice::from_ref(
        &sticker_cat
    )));
    assert_eq!(
        resolve_actool_backend_tag(
            std::slice::from_ref(&sticker_cat),
            None,
            None,
            None,
            &[],
            false
        ),
        "actool"
    );
}

#[cfg(unix)]
#[test]
fn ibtool_captures_partial_info_plist_and_never_copies_internal_file_into_bundle() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let mock_ibtool = td.path().join("mock-ibtool");
    fs::write(
        &mock_ibtool,
        r#"#!/bin/sh
set -eu
partial=""
out_dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --output-partial-info-plist) partial="$2"; shift 2 ;;
    --compilation-directory) out_dir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$out_dir"
printf 'nib' > "$out_dir/Sample.nib"
if [ -n "$partial" ]; then
  cat > "$partial" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>UIAppFonts</key>
  <array><string>Georgia.ttf</string></array>
</dict></plist>
PLIST
fi
"#,
    )
    .unwrap();
    let mut perms = fs::metadata(&mock_ibtool).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_ibtool, perms).unwrap();

    let mut tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
    tc.ibtool_bin = Some(mock_ibtool);

    let xib = td.path().join("Sample.xib");
    fs::write(&xib, b"<document/>").unwrap();
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("modcache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();
    let stat_cache = StatHashCache::in_memory();
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = super::super::keys::CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let compiled = compile_ibtool_to_cas(
        &[xib],
        td.path(),
        "Demo",
        "18.0",
        &["iphone".to_string()],
        &ctx,
    )
    .unwrap();
    let fonts: Vec<&str> = compiled
        .partial_info_plist
        .get("UIAppFonts")
        .and_then(|v| v.as_array())
        .expect("ibtool partial Info.plist must include UIAppFonts")
        .iter()
        .filter_map(|v| v.as_string())
        .collect();
    assert_eq!(fonts, vec!["Georgia.ttf"]);

    let bundle_dir = td.path().join("Demo.app");
    materialize_ibtool_cas(&compiled, &bundle_dir).unwrap();
    assert!(bundle_dir.join("Sample.nib").is_file());
    assert!(
        !bundle_dir.join(".xcloom-partial-info.plist").exists(),
        "internal partial plist file must never be materialized into the app bundle"
    );
}

#[cfg(unix)]
#[test]
fn ibtool_propagates_corrupted_partial_info_plist_error() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let mock_ibtool = td.path().join("mock-ibtool-bad-plist");
    fs::write(
        &mock_ibtool,
        r#"#!/bin/sh
set -eu
partial=""
out_dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --output-partial-info-plist) partial="$2"; shift 2 ;;
    --compilation-directory) out_dir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$out_dir"
printf 'nib' > "$out_dir/Bad.nib"
if [ -n "$partial" ]; then
  printf '<<<not-a-valid-plist>>>' > "$partial"
fi
"#,
    )
    .unwrap();
    let mut perms = fs::metadata(&mock_ibtool).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_ibtool, perms).unwrap();

    let mut tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
    tc.ibtool_bin = Some(mock_ibtool);

    let xib = td.path().join("Bad.xib");
    fs::write(&xib, b"<document/>").unwrap();
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("modcache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();
    let stat_cache = StatHashCache::in_memory();
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = super::super::keys::CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let err = compile_ibtool_to_cas(
        &[xib],
        td.path(),
        "Demo",
        "18.0",
        &["iphone".to_string()],
        &ctx,
    )
    .err()
    .expect("corrupted ibtool partial Info.plist must return Err, not silently drop UIAppFonts");
    assert!(
        err.to_string().contains("partial Info.plist"),
        "unexpected error: {err:#}"
    );
}
