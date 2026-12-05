use anyhow::{bail, Context, Result};
use serde_json::json;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct LinuxDarwinSdkOptions {
    pub iphoneos_sdk_path: PathBuf,
    pub output_dir: PathBuf,
    pub bundle_name: String,
    pub ios_deployment_target: String,
}

#[derive(Debug, Clone)]
pub struct GeneratedSdkInfo {
    pub bundle_path: PathBuf,
    pub sdk_id: String,
    pub target_triple: String,
}

/// Generate a complete SE-0387 Swift SDK bundle (`*.artifactbundle`) targeting `arm64-apple-ios`
/// so Linux hosts with the official Swift toolchain + `ld64.lld` can run:
/// `swift build --swift-sdk arm64-apple-ios -c release` and sign/pack/upload via XCLoom!
pub fn generate_darwin_swift_sdk_bundle(opts: &LinuxDarwinSdkOptions) -> Result<GeneratedSdkInfo> {
    if !opts.iphoneos_sdk_path.is_dir() {
        bail!(
            "iPhoneOS.sdk directory does not exist: {} (extract from your own Xcode.xip per Apple SLA)",
            opts.iphoneos_sdk_path.display()
        );
    }
    let sdk_settings = opts.iphoneos_sdk_path.join("SDKSettings.json");
    let detected_ver = if sdk_settings.is_file() {
        let raw = fs::read_to_string(&sdk_settings).unwrap_or_default();
        serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|v| v["Version"].as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| opts.ios_deployment_target.clone())
    } else {
        opts.ios_deployment_target.clone()
    };

    let dep_target = if opts.ios_deployment_target.is_empty() {
        detected_ver.clone()
    } else {
        opts.ios_deployment_target.clone()
    };
    let sdk_id = format!("arm64-apple-ios{dep_target}");
    let target_triple = format!("arm64-apple-ios{dep_target}");

    let bundle_name = if opts.bundle_name.is_empty() {
        format!("darwin-ios-{dep_target}.artifactbundle")
    } else if opts.bundle_name.ends_with(".artifactbundle") {
        opts.bundle_name.clone()
    } else {
        format!("{}.artifactbundle", opts.bundle_name)
    };

    let bundle_path = opts.output_dir.join(&bundle_name);
    let variant_dir = bundle_path.join(&sdk_id);
    fs::create_dir_all(&variant_dir)
        .with_context(|| format!("creating {}", variant_dir.display()))?;

    let sdk_link = variant_dir.join("iPhoneOS.sdk");
    if sdk_link.exists() || fs::symlink_metadata(&sdk_link).is_ok() {
        let _ = fs::remove_file(&sdk_link);
    }
    let abs_sdk = fs::canonicalize(&opts.iphoneos_sdk_path)?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&abs_sdk, &sdk_link)
        .with_context(|| format!("symlinking {} -> {}", sdk_link.display(), abs_sdk.display()))?;

    let info_json = json!({
        "schemaVersion": "1.0",
        "artifacts": {
            (&sdk_id): {
                "type": "swiftSDK",
                "version": dep_target,
                "variants": [
                    {
                        "path": (&sdk_id),
                        "supportedTriples": [
                            "x86_64-unknown-linux-gnu",
                            "aarch64-unknown-linux-gnu",
                            "arm64-apple-macosx",
                            "x86_64-apple-macosx"
                        ]
                    }
                ]
            }
        }
    });
    fs::write(
        bundle_path.join("info.json"),
        serde_json::to_string_pretty(&info_json)? + "\n",
    )?;

    let toolset_json = json!({
        "schemaVersion": "1.0",
        "linker": {
            "path": "ld64.lld"
        },
        "swiftCompiler": {
            "extraCLIOptions": [
                "-use-ld=lld",
                "-Xlinker", "-platform_version",
                "-Xlinker", "ios",
                "-Xlinker", (&dep_target),
                "-Xlinker", (&detected_ver)
            ]
        },
        "cCompiler": {
            "extraCLIOptions": [
                "-target", (&target_triple)
            ]
        },
        "cxxCompiler": {
            "extraCLIOptions": [
                "-target", (&target_triple)
            ]
        }
    });
    fs::write(
        variant_dir.join("toolset.json"),
        serde_json::to_string_pretty(&toolset_json)? + "\n",
    )?;

    let swift_sdk_json = json!({
        "schemaVersion": "4.0",
        "targetTriples": {
            "arm64-apple-ios": {
                "sdkRootPath": "iPhoneOS.sdk",
                "toolsetPaths": ["toolset.json"]
            },
            (&target_triple): {
                "sdkRootPath": "iPhoneOS.sdk",
                "toolsetPaths": ["toolset.json"]
            }
        }
    });
    fs::write(
        variant_dir.join("swift-sdk.json"),
        serde_json::to_string_pretty(&swift_sdk_json)? + "\n",
    )?;

    Ok(GeneratedSdkInfo {
        bundle_path,
        sdk_id,
        target_triple,
    })
}

#[cfg(test)]
mod tests {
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
}
