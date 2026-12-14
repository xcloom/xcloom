use super::{
    build_local_xcodebuild_pack_ipa_options, classify_xcodebuild_build_kind,
    upload_local_testflight_with_closed_train_retry, ClosedTrainRetry, LocalPackIpaInput,
    LocalTestflightUploadRequest,
};
use crate::LocalBuildOptions;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use xcloom_core::config::ExportMethod;

#[test]
fn classify_xcodebuild_build_kind_distinguishes_cold_noop_and_incremental() {
    assert_eq!(classify_xcodebuild_build_kind(true, 0), "cold");
    assert_eq!(classify_xcodebuild_build_kind(true, 42), "cold");
    assert_eq!(classify_xcodebuild_build_kind(false, 0), "noop");
    assert_eq!(classify_xcodebuild_build_kind(false, 1), "incremental");
    assert_eq!(classify_xcodebuild_build_kind(false, 14), "incremental");
}

#[test]
fn build_local_xcodebuild_pack_ipa_options_forwards_pem_cert_chain_and_extension_profiles() {
    let opts = LocalBuildOptions {
        cert_path: Some(PathBuf::from("/tmp/dist.cer")),
        key_path: Some(PathBuf::from("/tmp/dist.key.pem")),
        cert_chain_path: Some(PathBuf::from("/tmp/wwdr.pem")),
        explicit_profile: Some(PathBuf::from("/tmp/app.mobileprovision")),
        extension_profiles: vec![
            PathBuf::from("/tmp/widget.mobileprovision"),
            PathBuf::from("/tmp/share.mobileprovision"),
        ],
        profile_search_dirs: vec![PathBuf::from("/tmp/profiles")],
        xcode_export: true,
        ..Default::default()
    };
    let pack = build_local_xcodebuild_pack_ipa_options(LocalPackIpaInput {
        archive_path: PathBuf::from("/tmp/Demo.xcarchive"),
        output_ipa: PathBuf::from("/tmp/Demo.ipa"),
        team_id: "TEAM123456".into(),
        export_method: ExportMethod::AppStore,
        export_internal: true,
        export_symbols: true,
        asc_auth_flags: Vec::new(),
        vcfg: None,
        opts: &opts,
    });
    assert_eq!(pack.cert_path, opts.cert_path);
    assert_eq!(pack.key_path, opts.key_path);
    assert_eq!(pack.cert_chain_path, opts.cert_chain_path);
    assert_eq!(pack.explicit_profile, opts.explicit_profile);
    assert_eq!(pack.extension_profiles, opts.extension_profiles);
    assert_eq!(pack.profile_dirs, opts.profile_search_dirs);
    assert!(pack.upload_symbols);
    assert!(
        pack.pure_rust_sign,
        "explicit PEM cert+key must enable pure_rust_sign"
    );
    assert!(
        !pack.allow_xcodebuild_fallback,
        "explicit PEM cert+key must disable xcodebuild fallback"
    );
    assert!(
        !pack.force_xcodebuild_export,
        "explicit PEM cert+key must override xcode_export"
    );
    assert!(
        pack.provisioning_cache_dir.is_none(),
        "without cache_dir_override, provisioning_cache_dir must remain None so xcloom-pack searches Xcode profile directories too"
    );
}

#[test]
fn build_local_xcodebuild_cmd_coalesces_other_swift_flags_without_clobbering_vcfg() {
    let mut vcfg = xcloom_core::config::XCLoomRepoConfig::default();
    vcfg.build_settings.insert(
        "OTHER_SWIFT_FLAGS".into(),
        "$(inherited) -D REPO_FLAG".into(),
    );
    vcfg.build_only_settings.insert(
        "OTHER_SWIFT_FLAGS".into(),
        "$(inherited) -D BUILD_ONLY".into(),
    );
    let mut extra =
        vec!["OTHER_SWIFT_FLAGS=$(inherited) -Xfrontend -enable-implicit-dynamic".to_string()];
    xcloom_direct::merge_vfsoverlay_into_xcodebuild_args(
        &mut extra,
        std::path::Path::new("/tmp/cache/vfs-overlays/repo-var.yaml"),
    );
    let container = vec!["-project".to_string(), "Demo.xcodeproj".to_string()];
    let cmd = super::build_local_xcodebuild_cmd(&super::LocalXcodebuildCmdInput {
        container_args: &container,
        scheme: "Demo",
        cfg_name: "Debug",
        platform: xcloom_core::config::ApplePlatform::MacOs,
        dd_dir: std::path::Path::new("/tmp/dd"),
        archive_path: None,
        mode: "build",
        use_xcode_archive: false,
        export_symbols: false,
        team_id: "",
        build_num: "1",
        vcfg: Some(&vcfg),
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &extra,
        auth_flags: &[],
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: false,
    });
    let osf: Vec<&String> = cmd
        .iter()
        .filter(|a| a.starts_with("OTHER_SWIFT_FLAGS="))
        .collect();
    assert_eq!(
        osf.len(),
        1,
        "expected single coalesced OTHER_SWIFT_FLAGS: {osf:?}"
    );
    assert_eq!(
        osf[0],
        "OTHER_SWIFT_FLAGS=$(inherited) -D REPO_FLAG -D BUILD_ONLY -Xfrontend -enable-implicit-dynamic -vfsoverlay /tmp/cache/vfs-overlays/repo-var.yaml"
    );
}

#[test]
fn two_layer_xcodebuild_fallback_injects_enable_debug_dylib_no_unless_explicitly_set() {
    let mut args_single = Vec::new();
    super::ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
        xcloom_direct::DevLayout::SingleBinary,
        None,
        &mut args_single,
    );
    assert!(args_single.is_empty());

    let mut args_two = Vec::new();
    super::ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
        xcloom_direct::DevLayout::TwoLayer,
        None,
        &mut args_two,
    );
    assert_eq!(args_two, vec!["ENABLE_DEBUG_DYLIB=NO"]);

    let mut args_explicit = vec!["ENABLE_DEBUG_DYLIB=YES".to_string()];
    super::ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
        xcloom_direct::DevLayout::TwoLayer,
        None,
        &mut args_explicit,
    );
    assert_eq!(args_explicit, vec!["ENABLE_DEBUG_DYLIB=YES"]);

    let mut vcfg = xcloom_core::config::XCLoomRepoConfig::default();
    vcfg.build_settings
        .insert("ENABLE_DEBUG_DYLIB".into(), "YES".into());
    let mut args_vcfg = Vec::new();
    super::ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer(
        xcloom_direct::DevLayout::TwoLayer,
        Some(&vcfg),
        &mut args_vcfg,
    );
    assert!(args_vcfg.is_empty());
}

#[tokio::test]
async fn prebuilt_ipa_upload_routes_through_closed_train_handler_and_tracks_asc_writes() {
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    use serde_json::json;

    let tmp = tempfile::tempdir().unwrap();
    let p8_key = P256SigningKey::generate();
    let p8_path = tmp.path().join("AuthKey_PRE1.p8");
    std::fs::write(
        &p8_path,
        p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    let creds = xcloom_asc::AscCredentials {
        key_id: "PRE1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000077".into(),
        p8_path,
    };
    let ipa_path = tmp.path().join("Prebuilt.ipa");
    std::fs::write(&ipa_path, b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0").unwrap();

    let router = Router::new()
        .route(
            "/v1/apps",
            get(|| async {
                Json(json!({
                    "data": [{ "id": "APP123", "attributes": { "bundleId": "com.example.prebuilt" } }]
                }))
            }),
        )
        .route(
            "/v1/buildUploads",
            post(|| async {
                (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "errors": [{
                            "status": "409",
                            "code": "STATE_ERROR",
                            "title": "Train is closed",
                            "detail": "The version train is closed and no longer accepting builds."
                        }]
                    })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base_url = format!("http://{addr}");

    // 1) auto_bump_closed_train = false attaches actionable closed-train hint + recorded writes.
    let write_log_no_bump = Arc::new(Mutex::new(Vec::<String>::new()));
    let opts_no_bump = LocalBuildOptions {
        auto_bump_closed_train: false,
        quiet: true,
        ..Default::default()
    };
    let err_no_bump =
        upload_local_testflight_with_closed_train_retry(LocalTestflightUploadRequest {
            creds: &creds,
            asc_base_url: Some(&base_url),
            asc_write_log: &write_log_no_bump,
            ipa_dest: &ipa_path,
            ipa_filename: "Prebuilt.ipa",
            asc_platform: "IOS",
            asc_app_target: "com.example.prebuilt".into(),
            short_version: "1.2.3".into(),
            build_num: "42".into(),
            ipa_bytes: 22,
            export_sec: 0.0,
            md5_hex: None,
            sha256_hex: None,
            retry: ClosedTrainRetry::PrebuiltIpaUnavailable,
            opts: &opts_no_bump,
        })
        .await
        .err()
        .expect("closed train HTTP 409 must fail");
    let msg_no_bump = format!("{err_no_bump:#}");
    assert!(
        msg_no_bump.contains("1.2.4"),
        "closed-train hint must suggest next patch version 1.2.4, got: {msg_no_bump}"
    );
    assert!(
        write_log_no_bump.lock().unwrap().is_empty(),
        "rejected HTTP 409 must not record a completed ASC write: {:?}",
        *write_log_no_bump.lock().unwrap()
    );

    // 2) auto_bump_closed_train = true on a prebuilt IPA returns an explicit archive requirement
    // hint and preserves any prior completed ASC writes on the error chain.
    let write_log_bump = Arc::new(Mutex::new(vec!["POST /v1/certificates".to_string()]));
    let opts_bump = LocalBuildOptions {
        auto_bump_closed_train: true,
        quiet: true,
        ..Default::default()
    };
    let err_bump = upload_local_testflight_with_closed_train_retry(LocalTestflightUploadRequest {
        creds: &creds,
        asc_base_url: Some(&base_url),
        asc_write_log: &write_log_bump,
        ipa_dest: &ipa_path,
        ipa_filename: "Prebuilt.ipa",
        asc_platform: "IOS",
        asc_app_target: "com.example.prebuilt".into(),
        short_version: "1.2.3".into(),
        build_num: "42".into(),
        ipa_bytes: 22,
        export_sec: 0.0,
        md5_hex: None,
        sha256_hex: None,
        retry: ClosedTrainRetry::PrebuiltIpaUnavailable,
        opts: &opts_bump,
    })
    .await
    .err()
    .expect("prebuilt IPA cannot auto-bump closed train without .xcarchive");
    let msg_bump = format!("{err_bump:#}");
    assert!(
        msg_bump.contains("prebuilt IPA") && msg_bump.contains("1.2.4"),
        "expected prebuilt IPA auto-bump hint with 1.2.4, got: {msg_bump}"
    );
    assert_eq!(
        xcloom_asc::extract_asc_write_calls(&err_bump),
        vec!["POST /v1/certificates".to_string()],
        "closed-train error must attach prior completed ASC write calls"
    );
    server.abort();
}
