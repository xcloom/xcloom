use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_car::{compile_xcassets_multi, merge_partial_info_plist, CompileXcassetsOptions};
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::toolchain::SdkManifest;
use xcloom_sign::{
    sign_app_tree_pure, write_entitlements_plist_file, ProvisioningProfileMeta, SigningMaterial,
};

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
#[path = "bundle_spm_tests.rs"]
mod tests;
