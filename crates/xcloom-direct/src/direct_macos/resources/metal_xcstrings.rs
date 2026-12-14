//! Metal shader (`metal` / `metallib`), SPM resource-bundle `Info.plist` synthesis/sync,
//! and String Catalog (`.xcstrings` + `xcstringstool`) CAS compilation.

use super::super::keys::{
    atomic_commit_file_to_cas, cas_hit_dir, cas_hit_file, hash_bytes_hex, materialize_cas_output,
};
use super::super::toolchain::validate_direct_flags_with_policy;
use super::super::toolchain::{run_direct_tool_ctx, MacosDirectToolchain};
use super::super::DirectBuildCtx;
use super::{
    ensure_cas_dir_entry, hash_nul_parts, make_cas_stage_dir, run_c_tool_ctx,
    run_resource_items_parallel,
};
use crate::pbxproj_build::{compile_xcstrings_to_lproj, display_rel};
use crate::spm_graph::StatHashCache;
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::write_entitlements_plist_file;

fn metal_min_os_flag_for_toolchain(tc: &MacosDirectToolchain, min_os: &str) -> Option<String> {
    let ver = min_os.trim();
    (!ver.is_empty()).then(|| tc.sdk_target().metal_min_os_flag(ver))
}

#[cfg(test)]
pub(super) fn metal_sdk_name(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::Ios => "iphoneos",
        ApplePlatform::IosSimulator => "iphonesimulator",
        ApplePlatform::MacOs => "macosx",
        ApplePlatform::WatchOs => "watchos",
        ApplePlatform::TvOs => "appletvos",
        ApplePlatform::VisionOs => "xros",
    }
}

/// Resolve the executable `metal` compiler for `tc`.
///
/// Xcode 26/27 ships Metal as a Cryptex-mounted `MetalToolchain`; invoking
/// `XcodeDefault.xctoolchain/usr/bin/metal` directly fails with "missing Metal Toolchain" while
/// `xcrun --sdk <sdk> --find metal` resolves the mounted `Metal.xctoolchain/usr/bin/metal`.
/// Non-XcodeDefault custom binaries (such as unit-test stubs) are honored directly.
fn resolve_metal_compiler_bin(tc: &MacosDirectToolchain) -> Result<PathBuf> {
    let custom_non_default = tc.metal_bin.as_ref().filter(|p| {
        let s = p.to_string_lossy();
        !s.contains("XcodeDefault.xctoolchain")
    });
    if let Some(p) = custom_non_default {
        return Ok(p.clone());
    }
    static CACHE: std::sync::OnceLock<std::sync::Mutex<BTreeMap<(PathBuf, String), PathBuf>>> =
        std::sync::OnceLock::new();
    let sdk_name = tc.sdk_target().sdk_platform_name().to_string();
    let cache_key = (tc.developer_dir.clone(), sdk_name.clone());
    let map = CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()));
    if let Some(cached) = map
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key)
        .filter(|p| p.is_file())
        .cloned()
    {
        return Ok(cached);
    }
    if let Ok(out) = Command::new("/usr/bin/xcrun")
        .env("DEVELOPER_DIR", &tc.developer_dir)
        .args(["--sdk", &sdk_name, "--find", "metal"])
        .output()
        && out.status.success()
    {
        let resolved = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if resolved.is_file() {
            map.lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(cache_key, resolved.clone());
            return Ok(resolved);
        }
    }
    tc.metal_bin
        .clone()
        .ok_or_else(|| anyhow::anyhow!("metal compiler not found in Xcode DEVELOPER_DIR"))
}

/// Sanitize a SwiftPM package or target name into an RFC-1034 / CFBundleIdentifier component,
/// matching Xcode's SwiftPM resource bundle identifier synthesis (`<lower_pkg>.<Target>.resources`).
pub(in crate::direct_macos) fn sanitize_spm_bundle_id_component(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if out.is_empty() {
        "bundle".to_string()
    } else {
        out
    }
}

pub(in crate::direct_macos) fn spm_resource_bundle_id(
    package_identity: &str,
    target_name: &str,
) -> String {
    let pkg_id = sanitize_spm_bundle_id_component(&package_identity.to_ascii_lowercase());
    let tgt_id = sanitize_spm_bundle_id_component(target_name);
    format!("{pkg_id}.{tgt_id}.resources")
}

/// Build an Xcode-parity `Info.plist` dictionary for a SwiftPM resource bundle
/// (`<Package>_<Target>.bundle/Info.plist`), matching Xcode's `CFBundleIdentifier`
/// (`<package_identity>.<Target>.resources`), `CFBundleSupportedPlatforms`, `UIDeviceFamily`,
/// `MinimumOSVersion`, `BuildMachineOSBuild`, and `DT*` SDK metadata.
#[allow(clippy::too_many_arguments)]
pub(in crate::direct_macos) fn build_spm_resource_bundle_info_plist_from_manifest(
    package_identity: &str,
    package_name: &str,
    target_name: &str,
    min_os: &str,
    device_families: &[String],
    platform: ApplePlatform,
    host_os_build: &str,
    sdk_manifest: &xcloom_core::toolchain::SdkManifest,
) -> Dictionary {
    let mut binfo = Dictionary::new();
    let trimmed_build_os = host_os_build.trim();
    if !trimmed_build_os.is_empty() {
        binfo.insert(
            "BuildMachineOSBuild".into(),
            PlistValue::String(trimmed_build_os.into()),
        );
    }
    let bundle_name = format!("{package_name}_{target_name}");
    let bundle_id = spm_resource_bundle_id(package_identity, target_name);
    for (k, v) in [
        ("CFBundleDevelopmentRegion", "en"),
        ("CFBundleIdentifier", bundle_id.as_str()),
        ("CFBundleInfoDictionaryVersion", "6.0"),
        ("CFBundleName", bundle_name.as_str()),
        ("CFBundlePackageType", "BNDL"),
    ] {
        binfo.insert(k.into(), PlistValue::String(v.into()));
    }
    let sdk_target = xcloom_core::config::SdkTarget::from_platform_and_sdk_name(
        platform,
        &sdk_manifest.platform,
    );
    binfo.insert(
        "CFBundleSupportedPlatforms".into(),
        PlistValue::Array(vec![PlistValue::String(
            sdk_target.cf_bundle_supported_platform().into(),
        )]),
    );
    for (dt_k, dt_v) in sdk_manifest.dt_info_plist_entries(min_os) {
        binfo.insert(dt_k, PlistValue::String(dt_v));
    }
    let fam_vals: Vec<PlistValue> = match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator => {
            let mut v = Vec::new();
            for f in device_families {
                let code = match f.trim().to_ascii_lowercase().as_str() {
                    "iphone" | "1" => Some(1i64),
                    "ipad" | "2" => Some(2i64),
                    _ => None,
                };
                if let Some(n) = code.map(|n| PlistValue::Integer(n.into()))
                    && !v.contains(&n)
                {
                    v.push(n);
                }
            }
            if v.is_empty() {
                vec![PlistValue::Integer(1.into()), PlistValue::Integer(2.into())]
            } else {
                v
            }
        }
        ApplePlatform::WatchOs => vec![PlistValue::Integer(4.into())],
        ApplePlatform::TvOs => vec![PlistValue::Integer(3.into())],
        ApplePlatform::VisionOs => vec![PlistValue::Integer(7.into())],
        ApplePlatform::MacOs => Vec::new(),
    };
    if !fam_vals.is_empty() {
        binfo.insert("UIDeviceFamily".into(), PlistValue::Array(fam_vals));
    }
    binfo
}

/// Serialize a bundle `Info.plist` honoring Xcode's platform default (`binary` on iOS, watchOS,
/// tvOS, and visionOS; `xml` on macOS) and explicit `INFOPLIST_OUTPUT_FORMAT` overrides.
pub(in crate::direct_macos) fn should_write_binary_info_plist(
    platform: ApplePlatform,
    output_format_setting: Option<&str>,
) -> bool {
    match output_format_setting
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("xml" | "xml1") => false,
        Some("binary" | "binary1") => true,
        _ => platform != ApplePlatform::MacOs,
    }
}

pub(in crate::direct_macos) fn write_bundle_info_plist_file(
    path: &Path,
    dict: &Dictionary,
    platform: ApplePlatform,
    output_format_setting: Option<&str>,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // SwiftPM resource bundles can copy a read-only (0444) Info.plist from a package
    // checkout before we synthesize the bundle Info.plist; unlink it so overwriting succeeds.
    if fs::symlink_metadata(path).is_ok_and(|m| !m.is_dir()) {
        let _ = fs::remove_file(path);
    }
    if should_write_binary_info_plist(platform, output_format_setting) {
        let mut buf = Vec::new();
        plist::to_writer_binary(&mut buf, &PlistValue::Dictionary(dict.clone()))
            .with_context(|| format!("serializing binary Info.plist {}", path.display()))?;
        fs::write(path, &buf)
            .with_context(|| format!("writing binary Info.plist {}", path.display()))?;
        Ok(())
    } else {
        write_entitlements_plist_file(path, dict)
    }
}

/// Hash `dict` together with `INFOPLIST_OUTPUT_FORMAT` and write `path` when `prev_hash` differs
/// or `path` is missing; returns `(new_hash, wrote)`.
pub(in crate::direct_macos) fn sync_bundle_info_plist_if_changed(
    path: &Path,
    dict: &Dictionary,
    platform: ApplePlatform,
    build_settings: &BTreeMap<String, String>,
    prev_hash: &str,
) -> Result<(String, bool)> {
    let fmt = build_settings
        .get("INFOPLIST_OUTPUT_FORMAT")
        .map(String::as_str);
    let mut buf = vec![u8::from(should_write_binary_info_plist(platform, fmt))];
    plist::to_writer_xml(&mut buf, &PlistValue::Dictionary(dict.clone()))?;
    let hash = hash_bytes_hex(&buf);
    let wrote = if prev_hash != hash || !path.is_file() {
        write_bundle_info_plist_file(path, dict, platform, fmt)?;
        true
    } else {
        false
    };
    Ok((hash, wrote))
}

/// `settings`: the target's build settings (empty for SwiftPM targets, which have none of the
/// `MTL_*` settings).
pub(in crate::direct_macos) fn compile_metal_to_cas(
    metal_files: &[PathBuf],
    settings: &BTreeMap<String, String>,
    source_root: &Path,
    min_os: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Option<(String, PathBuf)>> {
    let tc = ctx.tc;
    let cache_dir = ctx.cache_dir;
    let counters = ctx.counters;
    if metal_files.is_empty() {
        return Ok(None);
    }
    let metal = resolve_metal_compiler_bin(tc)?;
    let setting_args =
        super::super::metal_settings::setting_args(settings, tc.platform, source_root).map_err(
            |(k, v)| anyhow::anyhow!("{k} = {v} is not a Metal setting value the engine knows"),
        )?;
    validate_direct_flags_with_policy(
        &setting_args,
        crate::flag_policy::FlagDialect::Clang,
        source_root,
        ctx.flag_policy,
        "MTL_HEADER_SEARCH_PATHS / MTL_COMPILER_FLAGS",
    )?;
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-metal-v4\0");
    if super::super::metal_settings::records_source_paths(&setting_args) {
        // Debug info records the sources' paths: no sharing across checkouts.
        h.update(b"root:");
        h.update(source_root.as_os_str().as_encoded_bytes());
        h.update(b"\0");
    }
    for a in &setting_args {
        h.update(b"arg:");
        h.update(crate::pbxproj_build::normalize_cache_key_arg(a, source_root).as_bytes());
        h.update(b"\0");
    }
    for part in [
        tc.sdk_target().sdk_platform_name(),
        min_os,
        &tc.xcode_product_build,
    ] {
        h.update(part.as_bytes());
        h.update(b"\0");
    }
    let mut sorted: Vec<(String, PathBuf)> = metal_files
        .iter()
        .map(|p| (display_rel(p, source_root), p.clone()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut include_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for (rel, p) in &sorted {
        h.update(rel.as_bytes());
        h.update(b"\0");
        let (len, dig) = ctx
            .stat_cache
            .hash_file(p)
            .with_context(|| format!("reading {}", p.display()))?;
        h.update(len.to_le_bytes());
        h.update(dig);
        if let Some(parent) = p.parent() {
            include_dirs.insert(parent.to_path_buf());
        }
    }
    // Every file the compile can include (next to the sources and under
    // MTL_HEADER_SEARCH_PATHS), so a header edit misses the cache; the build receipt lists the
    // same files (`metal_settings::header_inputs`).
    for hp in super::super::metal_settings::header_inputs(settings, metal_files, source_root) {
        h.update(b"hdr:");
        h.update(display_rel(&hp, source_root).as_bytes());
        h.update(b"\0");
        let (len, dig) = ctx
            .stat_cache
            .hash_file(&hp)
            .with_context(|| format!("reading {}", hp.display()))?;
        h.update(len.to_le_bytes());
        h.update(dig);
    }
    let key = hex::encode(h.finalize());
    let cas_lib = cache_dir.join("metal").join(&key).join("default.metallib");

    if cas_hit_file(&cas_lib) {
        counters.hit();
    } else {
        counters.miss_resource("Metal shader library");
        let t_produce = std::time::Instant::now();
        let stage = make_cas_stage_dir(cache_dir, "metal")?;
        let out_lib = stage.join("default.metallib");
        let mut args = vec!["-isysroot".into(), tc.sdk_path.display().to_string()];
        if let Some(min_flag) = metal_min_os_flag_for_toolchain(tc, min_os) {
            args.push(min_flag);
        }
        args.extend(setting_args.iter().cloned());
        for inc in &include_dirs {
            args.extend(["-I".into(), inc.display().to_string()]);
        }
        args.extend(sorted.iter().map(|(_, p)| p.display().to_string()));
        args.extend(["-o".into(), out_lib.display().to_string()]);
        let res = run_c_tool_ctx(&metal, &args, ctx, "metal").and_then(|()| {
            atomic_commit_file_to_cas(
                &out_lib,
                &cas_lib,
                PublishMeta::measured(t_produce.elapsed().as_millis() as u64, 1),
            )
            .map(|_| ())
        });
        let _ = fs::remove_dir_all(&stage);
        res?;
    }

    Ok(Some((key, cas_lib)))
}

pub(in crate::direct_macos) fn materialize_metal_cas(
    cas_lib: &Path,
    dest_bundle_dir: &Path,
) -> Result<()> {
    fs::create_dir_all(dest_bundle_dir)?;
    clone_or_copy_entry(cas_lib, &dest_bundle_dir.join("default.metallib"))
}

pub(in crate::direct_macos) fn compile_xcstrings_to_cas_entry(
    xcstrings_path: &Path,
    source_root: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(String, PathBuf)> {
    let tc = ctx.tc;
    let rel = display_rel(xcstrings_path, source_root);
    let (len, dig) = ctx
        .stat_cache
        .hash_file(xcstrings_path)
        .with_context(|| format!("reading {}", xcstrings_path.display()))?;
    let mut h = Sha256::new();
    hash_nul_parts(
        &mut h,
        &["xcloom-direct-xcstrings-v3", &rel, &tc.xcode_product_build],
    );
    h.update(len.to_le_bytes());
    h.update(dig);
    // The two compilers produce different `.strings` output; never share an entry between them.
    h.update(if tc.xcstringstool_bin.is_some() {
        b"\0backend=xcstringstool".as_slice()
    } else {
        b"\0backend=xcloom-xcstrings".as_slice()
    });
    let key = hex::encode(h.finalize());
    let cas_entry = ensure_cas_dir_entry(
        ctx,
        "xcstrings",
        &key,
        "String Catalog (.xcstrings)",
        cas_hit_dir,
        |stage| {
            let _permit = ctx.budget.map(|b| b.acquire_c_slot());
            if let Some(ref tool) = tc.xcstringstool_bin {
                let args = vec![
                    "compile".into(),
                    "--output-directory".into(),
                    stage.display().to_string(),
                    "--serialization-format".into(),
                    "binary".into(),
                    xcstrings_path.display().to_string(),
                ];
                run_direct_tool_ctx(tool, &args, None, ctx, "xcstringstool").with_context(|| {
                    format!(
                        "xcstringstool compile failed for {}",
                        xcstrings_path.display()
                    )
                })
            } else {
                compile_xcstrings_to_lproj(xcstrings_path, stage).map(|_| ())
            }
        },
    )?;
    Ok((key, cas_entry))
}

pub(in crate::direct_macos) fn materialize_xcstrings_cas_entry(
    cas_entry: &Path,
    dest_bundle_dir: &Path,
) -> Result<()> {
    super::super::extra_compilers::copy_compiled_outputs_into_bundle(cas_entry, dest_bundle_dir)
}

pub(in crate::direct_macos) fn compile_xcstrings_cached(
    xcstrings_path: &Path,
    source_root: &Path,
    dest_bundle_dir: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<String> {
    let (key, cas_entry) = compile_xcstrings_to_cas_entry(xcstrings_path, source_root, ctx)?;
    materialize_xcstrings_cas_entry(&cas_entry, dest_bundle_dir)?;
    Ok(key)
}

pub(in crate::direct_macos) fn compute_xcstrings_symbols_cache_key_with_stat_cache(
    xcstrings_path: &Path,
    source_root: &Path,
    xcode_product_build: &str,
    generate_symbols: bool,
    stat_cache: Option<&StatHashCache>,
) -> Result<String> {
    let rel = display_rel(xcstrings_path, source_root);
    let (file_len, file_sha) = if let Some(sc) = stat_cache {
        sc.hash_file(xcstrings_path)
            .with_context(|| format!("hashing {}", xcstrings_path.display()))?
    } else {
        let bytes = fs::read(xcstrings_path)
            .with_context(|| format!("reading {}", xcstrings_path.display()))?;
        (bytes.len() as u64, Sha256::digest(&bytes).into())
    };
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-xcstrings-symbols-v2\0");
    h.update(rel.as_bytes());
    h.update(b"\0");
    h.update(xcode_product_build.as_bytes());
    h.update(b"\0");
    h.update([u8::from(generate_symbols)]);
    h.update(file_len.to_le_bytes());
    h.update(file_sha);
    Ok(hex::encode(h.finalize()))
}

#[cfg(test)]
pub(in crate::direct_macos) fn compute_xcstrings_symbols_cache_key(
    xcstrings_path: &Path,
    source_root: &Path,
    xcode_product_build: &str,
    generate_symbols: bool,
) -> Result<String> {
    compute_xcstrings_symbols_cache_key_with_stat_cache(
        xcstrings_path,
        source_root,
        xcode_product_build,
        generate_symbols,
        None,
    )
}

/// Generate Swift string-catalog symbol extensions (`GeneratedStringSymbols_<Table>.swift`) via
/// `xcstringstool generate-symbols --language swift`, cached content-addressed under
/// `<cache_dir>/xcstrings-symbols/<sha256>/`.
pub(in crate::direct_macos) fn generate_xcstrings_swift_symbols_cached(
    xcstrings_paths: &[PathBuf],
    source_root: &Path,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Vec<PathBuf>> {
    if xcstrings_paths.is_empty() {
        return Ok(Vec::new());
    }
    let tc = ctx.tc;
    let per_catalog: Vec<Vec<PathBuf>> = run_resource_items_parallel(
        xcstrings_paths,
        ctx,
        |xcstrings_path| -> Result<Vec<PathBuf>> {
            if !xcstrings_path.is_file() {
                return Ok(Vec::new());
            }
            let key = compute_xcstrings_symbols_cache_key_with_stat_cache(
                xcstrings_path,
                source_root,
                &tc.xcode_product_build,
                true,
                Some(ctx.stat_cache),
            )?;
            let cas_entry = ensure_cas_dir_entry(
                ctx,
                "xcstrings-symbols",
                &key,
                "String Catalog symbols (.xcstrings)",
                cas_hit_dir,
                |stage| {
                    let Some(ref tool) = tc.xcstringstool_bin else {
                        bail!(
                            "STRING_CATALOG_GENERATE_SYMBOLS=YES requires xcstringstool under {}",
                            tc.developer_dir.display()
                        );
                    };
                    let args = vec![
                        "generate-symbols".to_string(),
                        xcstrings_path.display().to_string(),
                        "--output-directory".to_string(),
                        stage.display().to_string(),
                        "--language".to_string(),
                        "swift".to_string(),
                    ];
                    run_c_tool_ctx(tool, &args, ctx, "xcstringstool generate-symbols")
                },
            )?;
            let mut swift_files: Vec<PathBuf> = fs::read_dir(&cas_entry)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
                })
                .collect();
            swift_files.sort();
            Ok(swift_files)
        },
    )?;
    let mut generated_swift: Vec<PathBuf> = Vec::new();
    for swift_files in per_catalog {
        for sf in swift_files {
            if !generated_swift.contains(&sf) {
                generated_swift.push(sf);
            }
        }
    }
    generated_swift
        .iter()
        .map(|p| materialize_cas_output(ctx, p))
        .collect()
}
