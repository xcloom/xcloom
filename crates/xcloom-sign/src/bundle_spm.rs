use crate::{
    sign_app_tree_pure, write_entitlements_plist_file, ProvisioningProfileMeta, SigningMaterial,
};
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_car::{compile_xcassets_multi, merge_partial_info_plist, CompileXcassetsOptions};
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::toolchain::SdkManifest;

#[derive(Clone, Default)]
pub struct BundleSpmOptions {
    pub binary_path: PathBuf,
    pub app_dir: PathBuf,
    pub product_name: String,
    pub bundle_id: String,
    pub short_version: String,
    pub build_number: String,
    pub minimum_os_version: String,
    pub resource_dirs: Vec<PathBuf>,
    pub entitlements: Option<Dictionary>,
    pub profile_path: Option<PathBuf>,
    pub team_id: String,
    pub material: SigningMaterial,
}

/// Assemble a complete Apple `.app` bundle (`Info.plist`, `PkgInfo`, executable `+x`, SwiftPM `.bundle` resources,
/// pure-Rust `.xcassets` -> `Assets.car` + `AppIcon*.png` compilation, optional `embedded.mobileprovision`,
/// and pure-Rust code signature) from a cross-compiled Mach-O binary on Linux or macOS!
pub fn assemble_and_sign_spm_app(opts: &BundleSpmOptions) -> Result<PathBuf> {
    assemble_and_sign_spm_app_with_sdk(opts, None)
}

/// Assemble and sign an Apple `.app` bundle, optionally probing `sdk_path` via [`SdkManifest::load_or_probe`]
/// to validate deployment targets and inject canonical `DT*` `Info.plist` entries.
pub fn assemble_and_sign_spm_app_with_sdk(
    opts: &BundleSpmOptions,
    sdk_path: Option<&Path>,
) -> Result<PathBuf> {
    if !opts.binary_path.is_file() {
        bail!("Mach-O binary not found at {}", opts.binary_path.display());
    }
    let sdk_manifest = match sdk_path {
        Some(sp) => Some(SdkManifest::load_or_probe(sp)?),
        None => None,
    };

    let product = if opts.product_name.trim().is_empty() {
        opts.binary_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("App")
            .to_string()
    } else {
        opts.product_name.trim().to_string()
    };

    let min_os = if let Some(ref sm) = sdk_manifest {
        let req = (!opts.minimum_os_version.trim().is_empty())
            .then_some(opts.minimum_os_version.as_str());
        sm.resolve_deployment_target(req)?
    } else if opts.minimum_os_version.trim().is_empty() {
        ApplePlatform::Ios.fallback_min_os().to_string()
    } else {
        opts.minimum_os_version.trim().to_string()
    };

    let prof_meta = match &opts.profile_path {
        Some(pp) => Some(ProvisioningProfileMeta::from_file(pp)?),
        None => None,
    };

    let effective_team = if !opts.team_id.is_empty() {
        opts.team_id.clone()
    } else if let Some(ref pm) = prof_meta {
        pm.team_id.clone()
    } else {
        String::new()
    };

    // The identifier comes from the caller or from an explicit (non-wildcard) App ID in the
    // provisioning profile; it is never invented.
    let effective_bundle_id = if !opts.bundle_id.trim().is_empty() {
        opts.bundle_id.trim().to_string()
    } else if let Some(id) = prof_meta
        .as_ref()
        .and_then(|pm| pm.bundle_id_without_team())
        .filter(|s| !s.is_empty() && !s.ends_with('*'))
    {
        id
    } else {
        bail!(
            "no bundle identifier for '{product}': pass `--bundle-id <id>`, or a provisioning profile whose App ID is explicit (not a wildcard)"
        );
    };

    if opts.app_dir.exists() {
        fs::remove_dir_all(&opts.app_dir)?;
    }
    fs::create_dir_all(&opts.app_dir)?;

    // 1. Copy executable and set 0755 permissions
    let dst_exec = opts.app_dir.join(&product);
    fs::copy(&opts.binary_path, &dst_exec)
        .with_context(|| format!("copying binary to {}", dst_exec.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&dst_exec)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&dst_exec, perms)?;
    }

    // 2. Copy adjacent SwiftPM `*.bundle` resource directories (or explicit `resource_dirs`),
    //    and collect any app-level `.xcassets` catalogs to compile into `Assets.car`!
    let mut app_level_xcassets: Vec<PathBuf> = Vec::new();
    let mut copied_bundles: Vec<PathBuf> = Vec::new();

    if let Some(bin_parent) = opts.binary_path.parent()
        && let Ok(entries) = fs::read_dir(bin_parent)
    {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("bundle") {
                let target = opts.app_dir.join(e.file_name());
                if !target.exists() {
                    clone_or_copy_entry(&p, &target)?;
                    copied_bundles.push(target);
                }
            }
        }
    }

    for rd in &opts.resource_dirs {
        let Ok(rd_meta) = fs::symlink_metadata(rd) else {
            continue;
        };
        if rd_meta.file_type().is_symlink() {
            continue;
        }
        if rd_meta.is_dir() {
            let ext = rd.extension().and_then(|s| s.to_str()).unwrap_or("");
            if ext == "xcassets" {
                if !app_level_xcassets.contains(rd) {
                    app_level_xcassets.push(rd.clone());
                }
            } else if ext == "bundle" {
                if let Some(fname) = rd.file_name() {
                    let dst = opts.app_dir.join(fname);
                    clone_or_copy_entry(rd, &dst)?;
                    if !copied_bundles.contains(&dst) {
                        copied_bundles.push(dst);
                    }
                }
            } else {
                for e in fs::read_dir(rd)?.flatten() {
                    let p = e.path();
                    let Ok(p_meta) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if p_meta.file_type().is_symlink() {
                        continue;
                    }
                    if p_meta.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("xcassets")
                    {
                        if !app_level_xcassets.contains(&p) {
                            app_level_xcassets.push(p);
                        }
                    } else {
                        clone_or_copy_entry(&p, &opts.app_dir.join(e.file_name()))?;
                    }
                }
            }
        } else if rd_meta.is_file()
            && let Some(fname) = rd.file_name()
        {
            fs::copy(rd, opts.app_dir.join(fname))?;
        }
    }

    // 2b. Compile any uncompiled `*.xcassets` inside SwiftPM `*.bundle` resource bundles on Linux,
    //     plus compile app-level `.xcassets` into `opts.app_dir/Assets.car` + `AppIcon*.png`!
    let car_opts = if let Some(ref sm) = sdk_manifest {
        CompileXcassetsOptions {
            platform: sm.platform.clone(),
            minimum_deployment_target: min_os.clone(),
            app_icon_name: None,
        }
    } else {
        CompileXcassetsOptions::ios(&min_os)
    };
    let mut partial_car_plist = Dictionary::new();

    for bundle_dir in &copied_bundles {
        compile_in_place_xcassets_in_bundle(
            bundle_dir,
            &opts.app_dir,
            &car_opts,
            &mut partial_car_plist,
        )?;
    }

    if !app_level_xcassets.is_empty() {
        let compiled = compile_xcassets_multi(&app_level_xcassets, &opts.app_dir, &car_opts)
            .context("compiling app-level .xcassets into Assets.car")?;
        merge_partial_info_plist(&mut partial_car_plist, &compiled.partial_info_plist);
    }

    // 3. Write PkgInfo + standard iOS Info.plist (merging `CFBundleIcons` from `xcloom_car`!)
    fs::write(opts.app_dir.join("PkgInfo"), b"APPL????")?;
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleDevelopmentRegion".into(),
        Value::String("en".into()),
    );
    info.insert("CFBundleExecutable".into(), Value::String(product.clone()));
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String(effective_bundle_id.clone()),
    );
    info.insert(
        "CFBundleInfoDictionaryVersion".into(),
        Value::String("6.0".into()),
    );
    info.insert("CFBundleName".into(), Value::String(product.clone()));
    info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
    info.insert(
        "CFBundleShortVersionString".into(),
        Value::String(if opts.short_version.is_empty() {
            "1.0".into()
        } else {
            opts.short_version.clone()
        }),
    );
    info.insert(
        "CFBundleVersion".into(),
        Value::String(if opts.build_number.is_empty() {
            "1".into()
        } else {
            opts.build_number.clone()
        }),
    );
    info.insert("LSRequiresIPhoneOS".into(), Value::Boolean(true));
    info.insert("MinimumOSVersion".into(), Value::String(min_os.clone()));
    if let Some(ref sm) = sdk_manifest {
        for (dt_k, dt_v) in sm.dt_info_plist_entries(&min_os) {
            info.insert(dt_k, Value::String(dt_v));
        }
    }
    info.insert(
        "UIDeviceFamily".into(),
        Value::Array(vec![Value::Integer(1.into()), Value::Integer(2.into())]),
    );
    info.insert(
        "UILaunchScreen".into(),
        Value::Dictionary(Dictionary::new()),
    );
    info.insert(
        "UIRequiredDeviceCapabilities".into(),
        Value::Array(vec![Value::String("arm64".into())]),
    );
    info.insert(
        "UISupportedInterfaceOrientations".into(),
        Value::Array(vec![
            Value::String("UIInterfaceOrientationPortrait".into()),
            Value::String("UIInterfaceOrientationLandscapeLeft".into()),
            Value::String("UIInterfaceOrientationLandscapeRight".into()),
        ]),
    );
    merge_partial_info_plist(&mut info, &partial_car_plist);
    write_entitlements_plist_file(&opts.app_dir.join("Info.plist"), &info)?;

    // 4. Embed provisioning profile if provided
    if let Some(ref pm) = prof_meta {
        fs::write(opts.app_dir.join("embedded.mobileprovision"), &pm.raw_bytes)?;
    }

    // 5. Synthesize entitlements & sign tree in pure Rust!
    let mut ent_map = BTreeMap::new();
    let final_ent = if let Some(ref explicit) = opts.entitlements {
        Some(explicit.clone())
    } else {
        prof_meta
            .as_ref()
            .map(|pm| pm.synthesized_entitlements(&effective_team, &effective_bundle_id))
    };
    if let Some(ent) = final_ent {
        ent_map.insert(opts.app_dir.clone(), ent);
    }

    sign_app_tree_pure(&opts.app_dir, &effective_team, &ent_map, &opts.material)?;
    Ok(opts.app_dir.clone())
}

/// Find any uncompiled `*.xcassets` copied into a SwiftPM `*.bundle` on Linux, compile them into
/// `<bundle_dir>/Assets.car`, hoist any generated `AppIcon*.png` + `CFBundleIcons` to `root_app_dir`,
/// and remove the raw `.xcassets` source directories before code signing!
fn compile_in_place_xcassets_in_bundle(
    bundle_dir: &Path,
    root_app_dir: &Path,
    car_opts: &CompileXcassetsOptions,
    root_partial_plist: &mut Dictionary,
) -> Result<()> {
    let mut catalogs = Vec::new();
    collect_xcassets_dirs(bundle_dir, &mut catalogs)?;
    if catalogs.is_empty() {
        return Ok(());
    }

    let compiled = compile_xcassets_multi(&catalogs, bundle_dir, car_opts)
        .with_context(|| format!("compiling .xcassets in {}", bundle_dir.display()))?;

    // If an `AppIcon.appiconset` lived inside the SwiftPM resource bundle, hoist `AppIcon*.png`
    // and `CFBundleIcons` to the root `.app` so iOS SpringBoard discovers the app icon!
    if !compiled.partial_info_plist.is_empty() && bundle_dir != root_app_dir {
        merge_partial_info_plist(root_partial_plist, &compiled.partial_info_plist);
        for gf in &compiled.generated_files {
            if let Some(fname) = gf.file_name().and_then(|s| s.to_str())
                && fname != "Assets.car"
                && fname.ends_with(".png")
                && gf.is_file()
            {
                let _ = fs::copy(gf, root_app_dir.join(fname));
            }
        }
    }

    for cat in catalogs {
        if cat.exists() {
            let _ = fs::remove_dir_all(&cat);
        }
    }
    Ok(())
}

fn collect_xcassets_dirs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for e in entries.flatten() {
        let p = e.path();
        let Ok(smeta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if smeta.file_type().is_symlink() || !smeta.is_dir() {
            continue;
        }
        if p.extension().and_then(|s| s.to_str()) == Some("xcassets") {
            out.push(p);
        } else {
            collect_xcassets_dirs(&p, out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_signature_pure;
    use xcloom_car::inspect_car;
    use xcloom_core::plist_ext::read_plist_preserving_format;

    fn minimal_arm64_macho_executable() -> Vec<u8> {
        let mut buf = vec![0u8; 0x8000];
        buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        buf[12..16].copy_from_slice(&2u32.to_le_bytes());
        buf[16..20].copy_from_slice(&2u32.to_le_bytes());
        buf[20..24].copy_from_slice(&144u32.to_le_bytes());
        buf[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        let c0 = 32usize;
        buf[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        buf[c0 + 4..c0 + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        buf[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        buf[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        buf[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());

        let c1 = 104usize;
        buf[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        buf[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        buf[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        buf[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        buf[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

        buf[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        buf
    }

    #[test]
    fn missing_bundle_id_without_explicit_profile_app_id_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("NoIdApp");
        fs::write(&bin_path, minimal_arm64_macho_executable()).unwrap();
        let app_dir = tmp.path().join("NoIdApp.app");
        let err = assemble_and_sign_spm_app(&BundleSpmOptions {
            binary_path: bin_path,
            app_dir: app_dir.clone(),
            product_name: "NoIdApp".into(),
            bundle_id: "  ".into(),
            short_version: "1.0".into(),
            build_number: "1".into(),
            minimum_os_version: "17.0".into(),
            ..Default::default()
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("--bundle-id") && !err.contains("com.example"),
            "{err}"
        );
        assert!(
            !app_dir.exists(),
            "no bundle may be written without an identifier"
        );
    }

    #[test]
    fn bundle_spm_compiles_xcassets_into_assets_car_merges_icons_and_signs_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("SpmAssetDemo");
        fs::write(&bin_path, minimal_arm64_macho_executable()).unwrap();

        // Adjacent SwiftPM `.bundle` containing an uncompiled `Media.xcassets` ColorSet
        let spm_bundle = bin_dir.join("SpmAssetDemo_SpmAssetDemo.bundle");
        fs::create_dir_all(spm_bundle.join("Media.xcassets/ThemePrimary.colorset")).unwrap();
        fs::write(
            spm_bundle.join("Media.xcassets/ThemePrimary.colorset/Contents.json"),
            r##"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"red":"0.25","green":"0.55","blue":"0.90","alpha":"1.0"}}}],"info":{"author":"xcode","version":1}}"##,
        )
        .unwrap();

        // App-level `Assets.xcassets` containing a ColorSet + DataSet
        let app_xcassets = tmp.path().join("Assets.xcassets");
        fs::create_dir_all(app_xcassets.join("AppTint.colorset")).unwrap();
        fs::write(
            app_xcassets.join("AppTint.colorset/Contents.json"),
            r##"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"red":"0.95","green":"0.30","blue":"0.20","alpha":"1.0"}}}],"info":{"author":"xcode","version":1}}"##,
        )
        .unwrap();

        let app_dir = tmp.path().join("SpmAssetDemo.app");
        assemble_and_sign_spm_app(&BundleSpmOptions {
            binary_path: bin_path,
            app_dir: app_dir.clone(),
            product_name: "SpmAssetDemo".into(),
            bundle_id: "com.acme.spmassetdemo".into(),
            short_version: "1.2.0".into(),
            build_number: "7".into(),
            minimum_os_version: "17.0".into(),
            resource_dirs: vec![app_xcassets],
            entitlements: None,
            profile_path: None,
            team_id: String::new(),
            material: SigningMaterial::AdHoc,
        })
        .unwrap();

        // App-level Assets.car compiled
        let root_car = app_dir.join("Assets.car");
        assert!(root_car.is_file());
        let root_report = inspect_car(&root_car).unwrap();
        assert!(root_report.facet_names.iter().any(|f| f == "AppTint"));

        // Nested SwiftPM `.bundle` Assets.car compiled & raw `Media.xcassets` stripped before signing!
        let nested_bundle = app_dir.join("SpmAssetDemo_SpmAssetDemo.bundle");
        assert!(nested_bundle.join("Assets.car").is_file());
        assert!(!nested_bundle.join("Media.xcassets").exists());
        let nested_report = inspect_car(nested_bundle.join("Assets.car")).unwrap();
        assert!(nested_report
            .facet_names
            .iter()
            .any(|f| f == "ThemePrimary"));

        let (pl, _) = read_plist_preserving_format(&app_dir.join("Info.plist")).unwrap();
        assert_eq!(
            pl.get("CFBundleIdentifier").and_then(|v| v.as_string()),
            Some("com.acme.spmassetdemo")
        );

        let verify = verify_signature_pure(&app_dir).unwrap();
        assert!(verify.valid);
    }

    #[test]
    fn bundle_spm_with_sdk_manifest_injects_dt_info_plist_keys_and_validates_target() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("ManifestApp");
        fs::write(&bin_path, minimal_arm64_macho_executable()).unwrap();

        let sdk_dir = tmp.path().join("iPhoneOS27.1.sdk");
        fs::create_dir_all(&sdk_dir).unwrap();
        let manifest = SdkManifest {
            platform: "iphoneos".into(),
            canonical_name: "iphoneos27.1".into(),
            sdk_version: "27.1".into(),
            sdk_build_version: "27B88".into(),
            dt_xcode: Some("2710".into()),
            dt_xcode_build: Some("27A9275".into()),
            xcode_is_beta: false,
            default_deployment_target: "18.0".into(),
            min_deployment_target: Some("16.0".into()),
            max_deployment_target: Some("27.1".into()),
            build_version_platform_id: 2,
            swift_interface_compiler_version: Some("6.4".into()),
            swift_concurrency_min_target: Some("15.0".into()),
            swift_os_runtime_min_target: None,
            swift_compat_not_needed_starting_in: std::collections::BTreeMap::new(),
        };
        manifest.save(&sdk_dir).unwrap();

        let app_dir = tmp.path().join("ManifestApp.app");
        assemble_and_sign_spm_app_with_sdk(
            &BundleSpmOptions {
                binary_path: bin_path.clone(),
                app_dir: app_dir.clone(),
                product_name: "ManifestApp".into(),
                bundle_id: "com.acme.manifestapp".into(),
                short_version: "2.0.0".into(),
                build_number: "15".into(),
                minimum_os_version: String::new(), // uses SdkManifest default_deployment_target "18.0"!
                resource_dirs: Vec::new(),
                entitlements: None,
                profile_path: None,
                team_id: "TEAMSDK001".into(),
                material: SigningMaterial::AdHoc,
            },
            Some(&sdk_dir),
        )
        .unwrap();

        let (pl, _) = read_plist_preserving_format(&app_dir.join("Info.plist")).unwrap();
        assert_eq!(
            pl.get("DTPlatformName").and_then(|v| v.as_string()),
            Some("iphoneos")
        );
        assert_eq!(
            pl.get("DTSDKName").and_then(|v| v.as_string()),
            Some("iphoneos27.1")
        );
        assert_eq!(
            pl.get("DTPlatformVersion").and_then(|v| v.as_string()),
            Some("27.1")
        );
        assert_eq!(
            pl.get("DTSDKBuild").and_then(|v| v.as_string()),
            Some("27B88")
        );
        assert_eq!(pl.get("DTXcode").and_then(|v| v.as_string()), Some("2710"));
        assert_eq!(
            pl.get("DTXcodeBuild").and_then(|v| v.as_string()),
            Some("27A9275")
        );
        assert_eq!(
            pl.get("MinimumOSVersion").and_then(|v| v.as_string()),
            Some("18.0")
        );
        assert!(verify_signature_pure(&app_dir).unwrap().valid);

        // Requesting deployment target below `min_deployment_target` ("15.0" < "16.0") must fail cleanly!
        let bad_err = assemble_and_sign_spm_app_with_sdk(
            &BundleSpmOptions {
                binary_path: bin_path,
                app_dir: tmp.path().join("BadMin.app"),
                minimum_os_version: "15.0".into(),
                ..BundleSpmOptions::default()
            },
            Some(&sdk_dir),
        )
        .unwrap_err();
        assert!(format!("{bad_err:#}").contains("below minimum supported target"));
    }

    #[test]
    fn bundle_spm_empty_min_os_uses_apple_platform_fallback_and_probed_sdk_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("FallbackApp");
        fs::write(&bin_path, minimal_arm64_macho_executable()).unwrap();

        // 1) `sdk_path = None` + empty `minimum_os_version` -> `ApplePlatform::Ios.fallback_min_os()` ("17.0")
        let app1 = tmp.path().join("Fallback1.app");
        assemble_and_sign_spm_app(&BundleSpmOptions {
            binary_path: bin_path.clone(),
            app_dir: app1.clone(),
            bundle_id: "io.xcloom.fixture.fallback".into(),
            ..BundleSpmOptions::default()
        })
        .unwrap();
        let (pl1, _) = read_plist_preserving_format(&app1.join("Info.plist")).unwrap();
        assert_eq!(
            pl1.get("MinimumOSVersion").and_then(|v| v.as_string()),
            Some(ApplePlatform::Ios.fallback_min_os())
        );

        // 2) Uncached `SDKSettings.json` directory -> probed via `SdkManifest::load_or_probe`
        let raw_sdk = tmp.path().join("iPhoneOS18.2.sdk");
        fs::create_dir_all(&raw_sdk).unwrap();
        fs::write(
            raw_sdk.join("SDKSettings.json"),
            r#"{"CanonicalName":"iphoneos18.2","Version":"18.2","DefaultDeploymentTarget":"17.4","BuildVersion":"22C150"}"#,
        )
        .unwrap();
        let app2 = tmp.path().join("Fallback2.app");
        assemble_and_sign_spm_app_with_sdk(
            &BundleSpmOptions {
                binary_path: bin_path,
                app_dir: app2.clone(),
                minimum_os_version: "17.4".into(),
                bundle_id: "io.xcloom.fixture.fallback".into(),
                ..BundleSpmOptions::default()
            },
            Some(&raw_sdk),
        )
        .unwrap();
        let (pl2, _) = read_plist_preserving_format(&app2.join("Info.plist")).unwrap();
        assert_eq!(
            pl2.get("DTSDKName").and_then(|v| v.as_string()),
            Some("iphoneos18.2")
        );
        assert_eq!(
            pl2.get("DTSDKBuild").and_then(|v| v.as_string()),
            Some("22C150")
        );
    }

    #[test]
    fn bundle_spm_hoists_nested_bundle_appicon_and_compiles_symbolset() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("SymApp");
        fs::write(&bin_path, minimal_arm64_macho_executable()).unwrap();

        let spm_bundle = bin_dir.join("SymApp_SymApp.bundle");
        let icon_set = spm_bundle.join("Media.xcassets/AppIcon.appiconset");
        let sym_set = spm_bundle.join("Media.xcassets/custom.star.symbolset");
        fs::create_dir_all(&icon_set).unwrap();
        fs::create_dir_all(&sym_set).unwrap();

        let valid_1x1_png: &[u8] = &[
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x08,
            0xd7, 0x63, 0xf8, 0xcf, 0xc0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xdd, 0x8d,
            0xb0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
        ];
        fs::write(icon_set.join("i.png"), valid_1x1_png).unwrap();
        fs::write(
            icon_set.join("Contents.json"),
            r#"{"images":[{"idiom":"universal","size":"1024x1024","filename":"i.png"}]}"#,
        )
        .unwrap();
        fs::write(
            sym_set.join("star.svg"),
            // A real SF Symbol template: actool (and so XCLoom) rejects a symbol set without the
            // Regular-M layer and its guides.
            r#"<?xml version="1.0" encoding="UTF-8"?>
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3300 2200">
 <g id="Notes"><text id="template-version">5.0</text></g>
 <g id="Guides">
  <line id="Capline-S" x1="263" y1="635.54" x2="3036" y2="635.54"/>
  <line id="Baseline-S" x1="263" y1="706.0" x2="3036" y2="706.0"/>
  <line id="Capline-M" x1="263" y1="1435.54" x2="3036" y2="1435.54"/>
  <line id="Baseline-M" x1="263" y1="1506.0" x2="3036" y2="1506.0"/>
  <line id="Capline-L" x1="263" y1="2235.54" x2="3036" y2="2235.54"/>
  <line id="Baseline-L" x1="263" y1="2306.0" x2="3036" y2="2306.0"/>
  <line id="left-margin-Regular-M" x1="1391.3" y1="1350" x2="1391.3" y2="1550"/>
  <line id="right-margin-Regular-M" x1="1508.7" y1="1350" x2="1508.7" y2="1550"/>
 </g>
 <g id="Symbols">
  <g id="Regular-M"><path d="M1395 1436 L1465 1436 L1430 1506 Z"/></g>
 </g>
</svg>"#,
        )
        .unwrap();
        fs::write(
            sym_set.join("Contents.json"),
            r#"{"symbols":[{"filename":"star.svg","idiom":"universal"}]}"#,
        )
        .unwrap();

        let app_dir = tmp.path().join("SymApp.app");
        assemble_and_sign_spm_app(&BundleSpmOptions {
            binary_path: bin_path,
            app_dir: app_dir.clone(),
            product_name: "SymApp".into(),
            bundle_id: "com.acme.symapp".into(),
            minimum_os_version: "16.0".into(), // exercises storage_version 15!
            ..BundleSpmOptions::default()
        })
        .unwrap();

        // Hoisted AppIcon PNGs at root `.app`
        assert!(app_dir.join("AppIcon60x60@2x.png").is_file());
        let nested_car = app_dir.join("SymApp_SymApp.bundle/Assets.car");
        let rep = inspect_car(&nested_car).unwrap();
        assert_eq!(rep.header.storage_version, 15);
        assert!(rep
            .renditions
            .iter()
            .any(|r| r.name == "custom.star" && r.kind == xcloom_car::AssetKind::VectorGlyph));
        assert!(verify_signature_pure(&app_dir).unwrap().valid);
    }

    #[test]
    fn bundle_spm_synthesizes_entitlements_and_embeds_mobileprovision() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("ProfApp");
        fs::write(&bin_path, minimal_arm64_macho_executable()).unwrap();

        let mut prof_ent = Dictionary::new();
        prof_ent.insert(
            "application-identifier".into(),
            Value::String("TEAM777.*".into()),
        );
        prof_ent.insert("get-task-allow".into(), Value::Boolean(true));
        let mut prof_pl = Dictionary::new();
        prof_pl.insert(
            "TeamIdentifier".into(),
            Value::Array(vec![Value::String("TEAM777".into())]),
        );
        prof_pl.insert("Entitlements".into(), Value::Dictionary(prof_ent));
        let mut xml = Vec::new();
        Value::Dictionary(prof_pl).to_writer_xml(&mut xml).unwrap();
        let cms = xcloom_test_support::cms_signed_data(&xml);
        let prof_path = tmp.path().join("dev.mobileprovision");
        fs::write(&prof_path, &cms).unwrap();

        let app_dir = tmp.path().join("ProfApp.app");
        assemble_and_sign_spm_app(&BundleSpmOptions {
            binary_path: bin_path,
            app_dir: app_dir.clone(),
            product_name: "ProfApp".into(),
            bundle_id: "com.acme.profapp".into(),
            profile_path: Some(prof_path),
            ..BundleSpmOptions::default()
        })
        .unwrap();

        assert!(app_dir.join("embedded.mobileprovision").is_file());
        let vr = verify_signature_pure(&app_dir).unwrap();
        assert!(vr.valid);
        assert!(vr.adhoc);
        assert!(vr.has_entitlements);
        assert!(vr.has_der_entitlements);
        assert!(
            vr.team_id.is_empty(),
            "ad-hoc CodeDirectory must omit TeamIdentifier (not set), got {:?}",
            vr.team_id
        );
        let signed_exec = fs::read(app_dir.join("ProfApp")).unwrap();
        assert!(
            signed_exec
                .windows(b"TEAM777.com.acme.profapp".len())
                .any(|w| w == b"TEAM777.com.acme.profapp"),
            "synthesized entitlements must still carry TEAM777.<bundle_id>"
        );
    }
}
