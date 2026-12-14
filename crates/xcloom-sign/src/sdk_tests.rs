use super::*;

#[test]
fn generate_darwin_swift_sdk_bundle_emits_se0387_manifest_and_toolset() {
    let tmp = tempfile::tempdir().unwrap();
    let sdk = tmp.path().join("iPhoneOS.sdk");
    fs::create_dir_all(&sdk).unwrap();
    fs::write(sdk.join("SDKSettings.json"), r#"{"Version":"18.2"}"#).unwrap();

    let out_dir = tmp.path().join("bundles");
    let info = generate_darwin_swift_sdk_bundle(&LinuxDarwinSdkOptions {
        iphoneos_sdk_path: sdk,
        output_dir: out_dir,
        bundle_name: "custom-sdk".into(),
        ios_deployment_target: "17.0".into(),
    })
    .unwrap();

    assert_eq!(info.sdk_id, "arm64-apple-ios17.0");
    assert_eq!(info.target_triple, "arm64-apple-ios17.0");
    assert!(info.bundle_path.ends_with("custom-sdk.artifactbundle"));
    assert!(info.bundle_path.join("info.json").is_file());
    assert!(info
        .bundle_path
        .join("arm64-apple-ios17.0/toolset.json")
        .is_file());
    assert!(info
        .bundle_path
        .join("arm64-apple-ios17.0/swift-sdk.json")
        .is_file());
}

#[test]
fn generate_darwin_swift_sdk_bundle_rejects_missing_sdk_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let err = generate_darwin_swift_sdk_bundle(&LinuxDarwinSdkOptions {
        iphoneos_sdk_path: tmp.path().join("Missing.sdk"),
        output_dir: tmp.path().join("out"),
        bundle_name: String::new(),
        ios_deployment_target: "17.0".into(),
    })
    .unwrap_err();
    assert!(err.to_string().contains("does not exist"));
}
