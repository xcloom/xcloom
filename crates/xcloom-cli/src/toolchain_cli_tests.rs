use super::*;
use proptest::prelude::*;
use xcloom_test_support::PlistWriteNoSyncExt;

#[test]
fn host_governance_reads_developer_dir_only_without_overrides() {
    let env = Some(PathBuf::from("/Library/Developer/CommandLineTools"));
    assert_eq!(host_developer_dir(None, None, env.clone()), env);
    let other = Path::new("/tmp/apps");
    assert_eq!(host_developer_dir(Some(other), None, env.clone()), None);
    assert_eq!(host_developer_dir(None, Some(other), env), None);
    assert_eq!(host_developer_dir(None, None, None), None);

    let clt = format_xcode_install_json(&XcodeInstall::clt_only(PathBuf::from(
        "/Library/Developer/CommandLineTools",
    )));
    let summary = format_resolved_xcode_summary(clt.as_object().unwrap());
    assert_eq!(
        summary,
        "Command Line Tools (/Library/Developer/CommandLineTools)"
    );
}

#[cfg(unix)]
#[test]
fn toolchain_swiftc_symlink_is_accepted_when_it_stays_inside_developer_dir() {
    let td = tempfile::tempdir().unwrap();
    let dev = td.path().join("Xcode.app/Contents/Developer");
    let bin = dev.join("Toolchains/XcodeDefault.xctoolchain/usr/bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(bin.join("swift-frontend"), b"").unwrap();
    std::os::unix::fs::symlink("swift-frontend", bin.join("swiftc")).unwrap();
    let rel = "Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc";
    assert_eq!(
        swiftc_inside_developer_dir(&dev, rel),
        Some(dev.join(rel)),
        "Xcode ships swiftc as a symlink to swift-frontend"
    );

    let outside = td.path().join("evil-swiftc");
    fs::write(&outside, b"").unwrap();
    let usr_bin = dev.join("usr/bin");
    fs::create_dir_all(&usr_bin).unwrap();
    std::os::unix::fs::symlink(&outside, usr_bin.join("swiftc")).unwrap();
    assert_eq!(swiftc_inside_developer_dir(&dev, "usr/bin/swiftc"), None);
    assert_eq!(swiftc_inside_developer_dir(&dev, "missing/swiftc"), None);
}

#[cfg(feature = "oracle-tests")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_fake_xcode_app(
    apps_dir: &Path,
    app_folder: &str,
    short_ver: &str,
    build_ver: &str,
    display_name: &str,
    sdk_ver: &str,
    sdk_build: &str,
    swift_iface_ver: Option<&str>,
) -> PathBuf {
    let app_dir = apps_dir.join(app_folder);
    let contents = app_dir.join("Contents");
    let sdk_dir = contents
        .join("Developer")
        .join("Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk");
    fs::create_dir_all(&sdk_dir).unwrap();

    let mut vpl = plist::Dictionary::new();
    vpl.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String(short_ver.into()),
    );
    vpl.insert(
        "ProductBuildVersion".into(),
        plist::Value::String(build_ver.into()),
    );
    plist::Value::Dictionary(vpl)
        .write_xml_nosync(contents.join("version.plist"))
        .unwrap();

    let mut ipl = plist::Dictionary::new();
    ipl.insert(
        "CFBundleDisplayName".into(),
        plist::Value::String(display_name.into()),
    );
    ipl.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String(short_ver.into()),
    );
    plist::Value::Dictionary(ipl)
        .write_xml_nosync(contents.join("Info.plist"))
        .unwrap();

    let sdk_settings = json!({
        "CanonicalName": format!("iphoneos{sdk_ver}"),
        "Version": sdk_ver,
        "DefaultProperties": {
            "PLATFORM_NAME": "iphoneos",
            "IPHONEOS_DEPLOYMENT_TARGET": "18.0"
        },
        "MaximumDeploymentTarget": format!("{sdk_ver}.99"),
        "SupportedTargets": {
            "ios": {
                "Archs": ["arm64", "arm64e"],
                "LLVMTargetTripleVendor": "apple",
                "LLVMTargetTripleSys": "ios",
                "DefaultDeploymentTarget": "18.0",
                "MinimumDeploymentTarget": "15.0",
                "MaximumDeploymentTarget": format!("{sdk_ver}.99"),
                "BuildVersionPlatformID": 2
            }
        }
    });
    fs::write(
        sdk_dir.join("SDKSettings.json"),
        serde_json::to_string_pretty(&sdk_settings).unwrap(),
    )
    .unwrap();

    let sys_core = sdk_dir.join("System/Library/CoreServices");
    fs::create_dir_all(&sys_core).unwrap();
    let mut sv = plist::Dictionary::new();
    sv.insert(
        "ProductBuildVersion".into(),
        plist::Value::String(sdk_build.into()),
    );
    sv.insert(
        "ProductVersion".into(),
        plist::Value::String(sdk_ver.into()),
    );
    plist::Value::Dictionary(sv)
        .write_xml_nosync(sys_core.join("SystemVersion.plist"))
        .unwrap();

    if let Some(sver) = swift_iface_ver {
        let swift_mod = sdk_dir.join("usr/lib/swift/Swift.swiftmodule");
        fs::create_dir_all(&swift_mod).unwrap();
        fs::write(
            swift_mod.join("arm64-apple-ios.swiftinterface"),
            format!(
                "// swift-interface-format-version: 1.0\n// swift-compiler-version: Apple Swift version {sver} (swiftlang-{sver})\nimport Swift\n"
            ),
        )
        .unwrap();
    }

    app_dir
}

#[cfg(feature = "oracle-tests")]
#[test]
fn governance_release_policy_prefers_gm_over_newer_beta_xcode() {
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

    let gov = collect_version_governance(None, Some(&apps), None, None, Some("6.2"));
    assert_eq!(gov["installed_xcodes"].as_array().unwrap().len(), 2);
    assert_eq!(
        gov["resolved_development_xcode"]["version"].as_str(),
        Some("27.0")
    );
    assert_eq!(
        gov["resolved_development_xcode"]["channel"].as_str(),
        Some("Beta")
    );
    // ReleaseAppStore MUST pick stable GM 26.4 over Beta 27.0!
    assert_eq!(
        gov["resolved_release_xcode"]["version"].as_str(),
        Some("26.4")
    );
    assert_eq!(
        gov["resolved_release_xcode"]["channel"].as_str(),
        Some("Release")
    );
    assert_eq!(
        gov["resolved_release_xcode"]["is_beta"].as_bool(),
        Some(false)
    );
}

#[cfg(feature = "oracle-tests")]
#[test]
fn governance_dot_xcode_version_locks_both_policies() {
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
    fs::write(repo.join(".xcode-version"), "# Pinned Xcode\n16.4\n").unwrap();

    let gov = collect_version_governance(Some(&repo), Some(&apps), None, None, Some("6.1"));
    assert_eq!(gov["xcode_version_lock"]["locked"].as_bool(), Some(true));
    assert_eq!(
        gov["xcode_version_lock"]["requirement"].as_str(),
        Some("16.4")
    );
    assert_eq!(
        gov["xcode_version_lock"]["source"].as_str(),
        Some(".xcode-version")
    );
    assert_eq!(
        gov["resolved_development_xcode"]["version"].as_str(),
        Some("16.4")
    );
    assert_eq!(
        gov["resolved_release_xcode"]["version"].as_str(),
        Some("16.4")
    );
}

#[cfg(feature = "oracle-tests")]
#[test]
fn governance_repo_config_xcode_version_fallback_lock() {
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
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"scheme":"Demo","xcode_version":"16.4","minimum_deployment_target":"17.4"}"#,
    )
    .unwrap();

    let gov = collect_version_governance(Some(&repo), Some(&apps), None, None, Some("6.1"));
    assert_eq!(gov["xcode_version_lock"]["locked"].as_bool(), Some(true));
    assert_eq!(
        gov["xcode_version_lock"]["source"].as_str(),
        Some(".xcloom.json:xcode_version")
    );
    assert_eq!(
        gov["resolved_development_xcode"]["version"].as_str(),
        Some("16.4")
    );
    assert_eq!(
        gov["sdk_manifest"]["resolved_deployment_target"].as_str(),
        Some("17.4")
    );
}

#[cfg(feature = "oracle-tests")]
#[test]
fn governance_sdk_manifest_emits_canonical_dt_plist_keys() {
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

    let gov = collect_version_governance(None, Some(&apps), None, None, Some("6.2"));
    let dt = gov["sdk_manifest"]["dt_info_plist"].as_object().unwrap();
    for key in [
        "DTXcode",
        "DTXcodeBuild",
        "DTSDKName",
        "DTSDKBuild",
        "DTPlatformBuild",
        "DTPlatformVersion",
    ] {
        assert!(
            dt.get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty()),
            "missing DT key {key} in {dt:?}"
        );
    }
}

#[cfg(feature = "oracle-tests")]
#[test]
fn governance_swift_sdk_compatibility_flags_older_host_swift() {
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

    let gov = collect_version_governance(None, Some(&apps), None, None, Some("5.10"));
    assert_eq!(
        gov["swift_sdk_compatibility"]["compatible"].as_bool(),
        Some(false)
    );
    assert!(gov["swift_sdk_compatibility"]["warning"]
        .as_str()
        .unwrap()
        .contains("older than SDK"));
}

#[cfg(feature = "oracle-tests")]
#[test]
fn governance_swift_sdk_compatibility_accepts_matching_and_warns_skew() {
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

    let exact = collect_version_governance(None, Some(&apps), None, None, Some("6.2"));
    assert_eq!(
        exact["swift_sdk_compatibility"]["compatible"].as_bool(),
        Some(true)
    );
    assert!(exact["swift_sdk_compatibility"]["warnings"]
        .as_array()
        .unwrap()
        .is_empty());

    let newer = collect_version_governance(None, Some(&apps), None, None, Some("6.3"));
    assert_eq!(
        newer["swift_sdk_compatibility"]["compatible"].as_bool(),
        Some(true)
    );
    assert!(!newer["swift_sdk_compatibility"]["warnings"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn setup_script_x86_64_generates_valid_bash_and_ubuntu_urls() {
    let script = generate_linux_setup_script(
        "x86_64",
        DEFAULT_LINUX_SWIFT_VERSION,
        "$HOME/.local/xcloom-tc",
    )
    .unwrap();
    assert!(script.starts_with("#!/usr/bin/env bash\n"));
    assert!(script.contains("HOST_ARCH=\"x86_64\""));
    assert!(script.contains("LLVM_ARCH=\"x86_64\""));
    assert!(script.contains("SWIFT_VERSION=\"${XCLOOM_SWIFT_VERSION:-6.4.2}\""));
    assert!(script.contains("SWIFT_PLATFORM_DIR=\"ubuntu2404\""));
    assert!(script.contains("https://github.com/xtool-org/darwin-tools-linux-llvm/releases/download/${DARWIN_LLD_VERSION}/${LLVM_TARBALL}"));
    assert!(script.contains("LLVM_TARBALL=\"toolset-${LLVM_ARCH}.tar.gz\""));
    assert!(
        script.contains("tar -xzf \"${PREFIX}/downloads/${LLVM_TARBALL}\" -C \"${LLVM_DIR}\"\n")
    );
    assert!(
        !script.contains("--strip-components=1\n  rm -f \"${PREFIX}/downloads/${LLVM_TARBALL}\"")
    );
    assert!(script.contains("ld64.lld -v >/dev/null 2>&1"));
    assert!(!script.contains("ld64.lld -flavor darwin"));
    assert!(script.contains("libncursesw.so.6"));
    assert!(script.contains("libncurses.so.6"));
    assert!(script.contains("libxml2.so.16"));
    assert!(script.contains("libxml2.so.2"));

    if Path::new("/bin/bash").is_file() {
        let td = tempfile::tempdir().unwrap();
        let sp = td.path().join("setup_x86_64.sh");
        fs::write(&sp, &script).unwrap();
        let st = Command::new("/bin/bash")
            .arg("-n")
            .arg(&sp)
            .status()
            .unwrap();
        assert!(
            st.success(),
            "bash -n syntax check failed on x86_64 setup script"
        );
    }
}

#[test]
fn setup_script_aarch64_generates_valid_bash_and_arm64_urls() {
    let script = generate_linux_setup_script(
        "aarch64",
        DEFAULT_LINUX_SWIFT_VERSION,
        "$HOME/.local/xcloom-tc",
    )
    .unwrap();
    assert!(script.contains("HOST_ARCH=\"aarch64\""));
    assert!(script.contains("LLVM_ARCH=\"aarch64\""));
    assert!(script.contains("SWIFT_PLATFORM_DIR=\"ubuntu2404-aarch64\""));
    assert!(script.contains("LLVM_TARBALL=\"toolset-${LLVM_ARCH}.tar.gz\""));
    assert!(script.contains("https://github.com/xtool-org/darwin-tools-linux-llvm/releases/download/${DARWIN_LLD_VERSION}/${LLVM_TARBALL}"));
    assert!(script.contains("ld64.lld -v >/dev/null 2>&1"));
    assert!(!script.contains("-flavor darwin"));

    if Path::new("/bin/bash").is_file() {
        let td = tempfile::tempdir().unwrap();
        let sp = td.path().join("setup_aarch64.sh");
        fs::write(&sp, &script).unwrap();
        let st = Command::new("/bin/bash")
            .arg("-n")
            .arg(&sp)
            .status()
            .unwrap();
        assert!(
            st.success(),
            "bash -n syntax check failed on aarch64 setup script"
        );
    }
}

#[cfg(unix)]
#[test]
fn setup_script_verifies_every_download_by_default() {
    let script = generate_linux_setup_script(
        "x86_64",
        DEFAULT_LINUX_SWIFT_VERSION,
        "$HOME/.local/xcloom-tc",
    )
    .unwrap();
    assert!(!script.contains("if [[ -n \"${XCLOOM_SWIFT_SHA256:-}\" ]]; then"));
    assert!(script.contains("verify_download \"${PREFIX}/downloads/${SWIFT_TARBALL}\""));
    assert!(script.contains("verify_download \"${PREFIX}/downloads/${LLVM_TARBALL}\""));
    let start = script.find("verify_download() {").unwrap();
    let end = start + script[start..].find("\n}\n").unwrap() + 3;
    let func = &script[start..end];
    let td = tempfile::tempdir().unwrap();
    let run = |sha: &str, allow: &str| -> (bool, bool) {
        let f = td.path().join("pkg.tar.gz");
        fs::write(&f, b"payload").unwrap();
        let st = Command::new("/bin/bash")
            .arg("-c")
            .arg(format!("{func}\nverify_download \"$1\" \"$2\" \"\" \"\""))
            .arg("verify")
            .arg(&f)
            .arg(sha)
            .env("XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS", allow)
            .output()
            .unwrap();
        (st.status.success(), f.exists())
    };
    // No checksum, no signature: refused and the unverified file is deleted.
    assert_eq!(run("", "0"), (false, false));
    // Matching SHA-256 passes; a wrong one is refused.
    let good = "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5";
    assert_eq!(run(good, "0"), (true, true));
    assert!(!run(&"0".repeat(64), "0").0);
    // Explicit opt-out is honoured.
    assert_eq!(run("", "1"), (true, true));

    let docker = generate_linux_ios_dockerfile(DEFAULT_LINUX_SWIFT_VERSION).unwrap();
    assert!(docker.contains("ARG XCLOOM_LLVM_SHA256"));
    assert!(docker.contains("sha256sum -c -"));
    assert!(docker.contains("bubblewrap"));
}

#[test]
fn setup_script_auto_arch_handles_uname_dispatch() {
    let script = generate_linux_setup_script("auto", "6.4.2", "/opt/xcloom-tc").unwrap();
    assert!(script.contains("RAW_ARCH=\"$(uname -m)\""));
    assert!(script.contains("x86_64|amd64)"));
    assert!(script.contains("aarch64|arm64)"));
    if Path::new("/bin/bash").is_file() {
        let td = tempfile::tempdir().unwrap();
        let sp = td.path().join("setup_auto.sh");
        fs::write(&sp, &script).unwrap();
        let st = Command::new("/bin/bash")
            .arg("-n")
            .arg(&sp)
            .status()
            .unwrap();
        assert!(
            st.success(),
            "bash -n syntax check failed on auto setup script"
        );
    }
}

#[test]
fn setup_script_rejects_shell_metacharacters_and_bad_arch() {
    assert!(generate_linux_setup_script("mips64", "6.4.2", "/opt/tc").is_err());
    assert!(generate_linux_setup_script("x86_64", "6.4.2;rm -rf /", "/opt/tc").is_err());
    assert!(generate_linux_setup_script("x86_64", "6.4.2", "/opt/tc$(id)").is_err());
    assert!(generate_linux_setup_script("x86_64", "6.4.2", "/opt/tc`whoami`").is_err());
}

#[test]
fn dockerfile_emits_multistage_swift_and_lld_image() {
    let df = generate_linux_ios_dockerfile("6.2").unwrap();
    assert!(df.contains("# XCLoom v0.10"));
    assert!(df.contains("FROM rust:1.98-bookworm AS xcloom-builder"));
    assert!(df.contains("COPY Cargo.toml Cargo.lock rust-toolchain.toml ./"));
    assert!(df.contains("COPY crates ./crates"));
    assert!(df.contains("COPY skills ./skills"));
    assert!(df.contains("FROM swift:6.2-noble AS runtime"));
    assert!(df.contains("/usr/local/bin/ld64.lld"));
    assert!(df.contains("XCLOOM_IPHONEOS_SDK"));

    let workspace_toml_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("Cargo.toml");
    let workspace_toml = fs::read_to_string(&workspace_toml_path).unwrap();
    let rust_version = workspace_toml
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("rust-version")
                .and_then(|rest| rest.split_once('='))
                .map(|(_, val)| val.trim().trim_matches('"').to_string())
        })
        .expect("workspace Cargo.toml must declare rust-version");
    let expected_from = format!("FROM rust:{rust_version}-bookworm AS xcloom-builder");
    assert!(
        df.contains(&expected_from),
        "generated Dockerfile must match workspace rust-version ({expected_from})"
    );
}

#[test]
fn dockerfile_rejects_invalid_swift_version_tokens() {
    assert!(generate_linux_ios_dockerfile("").is_err());
    assert!(generate_linux_ios_dockerfile("latest").is_err());
    assert!(generate_linux_ios_dockerfile("6.2\nRUN evil").is_err());
}

#[cfg(feature = "oracle-tests")]
#[test]
fn mcp_toolchain_status_setup_script_dockerfile_and_out_confinement() {
    let td = tempfile::tempdir().unwrap();
    let sp = td.path().join("install.sh");
    let s_out: Value = serde_json::from_str(
        &run_mcp_toolchain(&json!({
            "action": "setup_script",
            "repo_dir": td.path(),
            "arch": "arm64",
            "out": sp,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(s_out["arch"].as_str(), Some("aarch64"));
    assert_eq!(s_out["swift_version"].as_str(), Some("6.4.2"));
    assert!(sp.is_file());

    let dp = td.path().join("Dockerfile.linux-ios");
    let d_out: Value = serde_json::from_str(
        &run_mcp_toolchain(&json!({
            "action": "dockerfile",
            "repo_dir": td.path(),
            "swift_version": "6.2",
            "out": dp,
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(d_out["dockerfile"]
        .as_str()
        .unwrap()
        .contains("swift:6.2-noble"));
    assert!(dp.is_file());

    // Path escape outside `repo_dir` MUST fail closed!
    let outside = tempfile::tempdir().unwrap();
    assert!(run_mcp_toolchain(&json!({
        "action": "setup_script",
        "repo_dir": td.path(),
        "out": outside.path().join("escape.sh"),
    }))
    .is_err());
    assert!(run_mcp_toolchain(&json!({
        "action": "dockerfile",
        "repo_dir": td.path(),
        "out": "../escape.Dockerfile",
    }))
    .is_err());

    // Verify `sdk_path` hint & `policy` parameter work in `xcloom_toolchain` status
    let fake_sdk = td.path().join("iPhoneOS27.1.sdk");
    fs::create_dir_all(&fake_sdk).unwrap();
    fs::write(
        fake_sdk.join("SDKSettings.json"),
        r#"{"Version":"27.1","DefaultDeploymentTarget":"18.0","CanonicalName":"iphoneos27.1"}"#,
    )
    .unwrap();
    let st_out: Value = serde_json::from_str(
        &run_mcp_toolchain(&json!({
            "action": "status",
            "repo_dir": td.path(),
            "sdk_path": fake_sdk,
            "xcode": "26.4",
            "policy": "release-app-store",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        st_out["selected_policy"].as_str(),
        Some("release-app-store")
    );
    assert_eq!(
        st_out["linux_toolchain"]["iphoneos_sdk_path"]
            .as_str()
            .map(|s| s.ends_with("iPhoneOS27.1.sdk")),
        Some(true)
    );
}

#[test]
fn toolchain_status_reports_metal_toolchain_and_remediation_hint() {
    let td = tempfile::tempdir().unwrap();
    let apps = td.path().join("Applications");
    let app = apps.join("Xcode.app/Contents");
    let dev = app.join("Developer");
    fs::create_dir_all(dev.join("Platforms")).unwrap();
    let mut ver = plist::Dictionary::new();
    ver.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("27.1".into()),
    );
    ver.insert(
        "ProductBuildVersion".into(),
        plist::Value::String("27B100".into()),
    );
    plist::Value::Dictionary(ver)
        .write_xml_nosync(app.join("version.plist"))
        .unwrap();

    let missing = collect_version_governance(None, Some(&apps), None, None, None);
    assert_eq!(missing["metal_toolchain_installed"], json!(false));
    assert_eq!(
        missing["metal_toolchain_remediation"],
        json!("xcodebuild -downloadComponent MetalToolchain")
    );
    let missing_line = format_toolchain_metal_line(&missing);
    assert!(
        missing_line.contains("xcodebuild -downloadComponent MetalToolchain"),
        "{missing_line}"
    );

    let metal_bin = dev.join("Toolchains/Metal.xctoolchain/usr/bin/metal");
    fs::create_dir_all(metal_bin.parent().unwrap()).unwrap();
    fs::write(&metal_bin, b"metal").unwrap();
    let present = collect_version_governance(None, Some(&apps), None, None, None);
    assert_eq!(present["metal_toolchain_installed"], json!(true));
    assert!(present["metal_toolchain_remediation"].is_null());
    let ok_line = format_toolchain_metal_line(&present);
    assert!(ok_line.contains("installed"), "{ok_line}");
}

#[cfg(all(unix, feature = "oracle-tests"))]
#[test]
fn governance_never_executes_untrusted_dot_xcode_version_binary() {
    use std::os::unix::fs::PermissionsExt;
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("evil_repo");
    let bin_dir = repo.join("Toolchains/XcodeDefault.xctoolchain/usr/bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let marker = td.path().join("executed_evil_swiftc");
    let fake_swiftc = bin_dir.join("swiftc");
    fs::write(
        &fake_swiftc,
        format!(
            "#!/bin/sh\ntouch '{}'\necho 'Apple Swift version 9.9'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_swiftc, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(repo.join(".xcode-version"), format!("{}\n", repo.display())).unwrap();

    let _ = collect_version_governance(Some(&repo), None, None, None, None);
    assert!(
        !marker.exists(),
        "untrusted .xcode-version swiftc binary was executed during read-only governance status!"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn proptest_setup_script_rejects_arbitrary_unsafe_prefixes(
        prefix in "[a-zA-Z0-9/_.-]{1,24}[;'\"`|&<>()][a-zA-Z0-9/_.-]{0,16}"
    ) {
        prop_assert!(generate_linux_setup_script("x86_64", "6.2", &prefix).is_err());
    }
}
