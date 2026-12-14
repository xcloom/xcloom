//! SwiftPM resource bundle assembly and symlink-dereferencing copy helpers.

use super::{
    build_spm_resource_bundle_info_plist_from_manifest, clone_or_copy_entry,
    compile_ibtool_entries_to_cas, compile_mapc_cached, compile_metal_to_cas, compile_momc_cached,
    compile_xcassets_actool_cached, compile_xcstrings_cached, fs, materialize_ibtool_cas,
    materialize_metal_cas, write_bundle_info_plist_file, ActoolRequest, BTreeMap, DirectBuildCtx,
    Path, PathBuf, PbxResourceItem, ResolvedSpmTarget,
};
use anyhow::Context;
use anyhow::Result;

/// Copy a SwiftPM resource file or directory into a `.bundle`, dereferencing any symlink whose
/// target stays within `package_root` (e.g. `SDWebImage`'s `PrivacyInfo.xcprivacy ->
/// ../../WebImage/PrivacyInfo.xcprivacy`) so the resulting bundle is self-contained and never
/// carries bundle-escaping symlinks that fail `codesign`.
pub(in crate::direct_macos) fn copy_spm_resource_dereferencing_symlinks(
    src: &Path,
    dst: &Path,
    package_root: &Path,
) -> Result<()> {
    let canon_root = fs::canonicalize(package_root).unwrap_or_else(|_| package_root.to_path_buf());
    let canon_src = fs::canonicalize(src)?;
    if !canon_src.starts_with(&canon_root) {
        anyhow::bail!(
            "SwiftPM resource '{}' escapes package root '{}'",
            src.display(),
            package_root.display()
        );
    }
    let smeta = fs::symlink_metadata(src)?;
    if smeta.file_type().is_symlink() {
        return copy_spm_resource_dereferencing_symlinks(&canon_src, dst, &canon_root);
    }
    if smeta.is_dir() {
        if dst.symlink_metadata().is_ok() {
            if dst.is_dir() && !dst.symlink_metadata()?.file_type().is_symlink() {
                fs::remove_dir_all(dst)?;
            } else {
                fs::remove_file(dst)?;
            }
        }
        fs::create_dir_all(dst)?;
        let mut children: Vec<PathBuf> = fs::read_dir(src)?.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            if let Some(name) = child.file_name() {
                copy_spm_resource_dereferencing_symlinks(&child, &dst.join(name), package_root)?;
            }
        }
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    clone_or_copy_entry(src, dst)?;
    Ok(())
}

/// Collect deduplicated existing `.xcassets` catalog directories declared on a SwiftPM target.
///
/// Reused by t=0 `actool` pre-warming (`spm_build/mod.rs`), Swift asset symbol generation
/// (`spm_target/mod.rs`), and `.bundle` assembly (`build_spm_resource_bundle`) so all three
/// sites compute identical `actool` CAS keys.
pub(in crate::direct_macos) fn collect_spm_xcassets(spec: &ResolvedSpmTarget) -> Vec<PathBuf> {
    let mut xcassets: Vec<PathBuf> = Vec::new();
    for res_item in &spec.resources {
        if let PbxResourceItem::XcAssets(p) = res_item
            && p.is_dir()
            && !xcassets.contains(p)
        {
            xcassets.push(p.clone());
        }
    }
    xcassets
}

/// Canonical SwiftPM resource bundle stem (`<package_name>_<target_name>`, without `.bundle`
/// and without C99 hyphen conversion). Used for `.bundle` directory naming, Swift `Bundle.module`
/// accessors, and `ibtool --module` (matching Xcode's generated resource-bundle target name).
pub(in crate::direct_macos) fn spm_resource_bundle_stem(spec: &ResolvedSpmTarget) -> String {
    format!("{}_{}", spec.package_name, spec.name)
}

/// Canonical SwiftPM resource bundle directory name (`<package_name>_<target_name>.bundle`).
pub(in crate::direct_macos) fn spm_resource_bundle_name(spec: &ResolvedSpmTarget) -> String {
    format!("{}.bundle", spm_resource_bundle_stem(spec))
}

/// Whether `path` is an Interface Builder source compiled by `ibtool` (`.xib` or `.storyboard`).
pub(in crate::direct_macos) fn is_spm_ib_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xib") || e.eq_ignore_ascii_case("storyboard"))
}

fn spm_ib_compiled_output_name(path: &Path) -> Option<String> {
    let ext = path.extension()?.to_str()?;
    let stem = path.file_stem()?.to_str()?;
    if ext.eq_ignore_ascii_case("xib") {
        Some(format!("{stem}.nib"))
    } else if ext.eq_ignore_ascii_case("storyboard") {
        Some(format!("{stem}.storyboardc"))
    } else {
        None
    }
}

/// Collect processed Interface Builder resources (`.xib` / `.storyboard`) from `spec.resources`,
/// preserving optional `.lproj` locale subdirectories, verifying every path resolves to a
/// regular file confined within `package_root`, and failing closed on duplicate flattened
/// destination filenames within the same locale directory.
pub(in crate::direct_macos) fn collect_confined_spm_ib_entries(
    spec: &ResolvedSpmTarget,
    package_root: &Path,
) -> Result<Vec<(Option<String>, PathBuf)>> {
    let mut ib_entries: Vec<(Option<String>, PathBuf)> = Vec::new();
    let mut seen_outputs: BTreeMap<(Option<String>, String), (PathBuf, String)> = BTreeMap::new();
    let canon_pkg_root =
        fs::canonicalize(package_root).unwrap_or_else(|_| package_root.to_path_buf());
    let mut push_ib_entry = |lproj_opt: Option<String>, path: &Path| -> Result<()> {
        let canon_src = fs::canonicalize(path).with_context(|| {
            format!(
                "SwiftPM Interface Builder resource '{}' in package '{}' target '{}' could not be resolved",
                path.display(),
                spec.package_name,
                spec.name
            )
        })?;
        if !canon_src.starts_with(&canon_pkg_root) {
            anyhow::bail!(
                "SwiftPM Interface Builder resource '{}' escapes package root '{}'",
                path.display(),
                package_root.display()
            );
        }
        if !canon_src.is_file() {
            anyhow::bail!(
                "SwiftPM Interface Builder resource '{}' is not a regular file",
                path.display()
            );
        }
        let orig_fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        let out_name = spm_ib_compiled_output_name(path).unwrap_or_else(|| orig_fname.clone());
        let dest_key = (
            lproj_opt.as_deref().map(str::to_ascii_lowercase),
            out_name.to_ascii_lowercase(),
        );
        if let Some((prev_canon, prev_fname)) = seen_outputs.get(&dest_key) {
            if prev_canon == &canon_src {
                return Ok(());
            }
            let reported = if prev_fname.eq_ignore_ascii_case(&orig_fname) {
                orig_fname.as_str()
            } else {
                out_name.as_str()
            };
            anyhow::bail!(
                "multiple resources named '{}' in target '{}' (package '{}'): '{}' and '{}'",
                reported,
                spec.name,
                spec.package_name,
                prev_canon.display(),
                canon_src.display()
            );
        }
        seen_outputs.insert(dest_key, (canon_src, orig_fname));
        ib_entries.push((lproj_opt, path.to_path_buf()));
        Ok(())
    };
    for res_item in &spec.resources {
        match res_item {
            PbxResourceItem::LocalizedFile { lang, path } if is_spm_ib_file(path) => {
                push_ib_entry(Some(format!("{lang}.lproj")), path)?;
            }
            PbxResourceItem::BundleFile(path) if is_spm_ib_file(path) => {
                push_ib_entry(None, path)?;
            }
            _ => {}
        }
    }
    Ok(ib_entries)
}

/// Fail closed when two distinct SwiftPM target resources flatten to the same output path inside
/// `<Package>_<Target>.bundle` (including collisions between compiled IB `.nib`/`.storyboardc`
/// outputs and copied/plain `.nib`/`.storyboardc` files, or duplicate flattened files across
/// subdirectories).
pub(in crate::direct_macos) fn validate_spm_bundle_resource_destinations(
    spec: &ResolvedSpmTarget,
    ib_entries: &[(Option<String>, PathBuf)],
) -> Result<()> {
    let mut seen: BTreeMap<(Option<String>, String), (PathBuf, String, String)> = BTreeMap::new();
    let mut record = |lproj_opt: Option<String>,
                      path: &Path,
                      orig_fname: String,
                      out_name: String|
     -> Result<()> {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let key = (
            lproj_opt.as_deref().map(str::to_ascii_lowercase),
            out_name.to_ascii_lowercase(),
        );
        if let Some((prev_canon, prev_orig, prev_out)) = seen.get(&key) {
            if prev_canon == &canon {
                return Ok(());
            }
            if prev_orig.eq_ignore_ascii_case(&orig_fname) {
                anyhow::bail!(
                    "multiple resources named '{}' in target '{}' (package '{}'): '{}' and '{}'",
                    orig_fname,
                    spec.name,
                    spec.package_name,
                    prev_canon.display(),
                    canon.display()
                );
            }
            anyhow::bail!(
                "multiple resources named '{}' in target '{}' (package '{}') (from '{}' and '{}'): '{}' and '{}'",
                prev_out,
                spec.name,
                spec.package_name,
                prev_orig,
                orig_fname,
                prev_canon.display(),
                canon.display()
            );
        }
        seen.insert(key, (canon, orig_fname, out_name));
        Ok(())
    };

    for (lproj_opt, path) in ib_entries {
        let Some(orig_fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let out_name = spm_ib_compiled_output_name(path).unwrap_or_else(|| orig_fname.to_string());
        record(lproj_opt.clone(), path, orig_fname.to_string(), out_name)?;
    }
    for res_item in &spec.resources {
        match res_item {
            PbxResourceItem::XcAssets(_) | PbxResourceItem::XcStrings(_) => {}
            PbxResourceItem::LocalizedFile { lang, path } => {
                if is_spm_ib_file(path) || !path.exists() {
                    continue;
                }
                if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
                    record(
                        Some(format!("{lang}.lproj")),
                        path,
                        fname.to_string(),
                        fname.to_string(),
                    )?;
                }
            }
            PbxResourceItem::BundleFile(path) => {
                if is_spm_ib_file(path)
                    || !path.exists()
                    || (path.is_file()
                        && path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("metal")))
                {
                    continue;
                }
                if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
                    record(None, path, fname.to_string(), fname.to_string())?;
                }
            }
        }
    }
    for cp in &spec.copy_resources {
        if !cp.exists() {
            continue;
        }
        if let Some(fname) = cp.file_name().and_then(|s| s.to_str()) {
            record(None, cp, fname.to_string(), fname.to_string())?;
        }
    }
    Ok(())
}

pub(in crate::direct_macos) struct SpmResourceBundleSpec<'a> {
    pub(in crate::direct_macos) spec: &'a ResolvedSpmTarget,
    pub(in crate::direct_macos) source_root: &'a Path,
    pub(in crate::direct_macos) out_dir: &'a Path,
    pub(in crate::direct_macos) expected_resource_bundle_name: &'a Option<String>,
    pub(in crate::direct_macos) min_os: &'a str,
    pub(in crate::direct_macos) device_families: &'a [String],
    pub(in crate::direct_macos) has_swift_sources: bool,
}

pub(in crate::direct_macos) fn build_spm_resource_bundle(
    bundle: &SpmResourceBundleSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(Option<String>, Option<PathBuf>)> {
    let SpmResourceBundleSpec {
        spec,
        source_root,
        out_dir,
        expected_resource_bundle_name,
        min_os,
        device_families,
        has_swift_sources,
    } = *bundle;
    let tc = ctx.tc;
    let Some(bname) = expected_resource_bundle_name else {
        return Ok((None, None));
    };
    let bdir = out_dir.join(bname);
    fs::create_dir_all(&bdir)?;
    let xcassets = collect_spm_xcassets(spec);
    let ib_entries = collect_confined_spm_ib_entries(spec, &spec.package_root)?;
    validate_spm_bundle_resource_destinations(spec, &ib_entries)?;
    let mut metal_sources: Vec<PathBuf> = Vec::new();
    for res_item in &spec.resources {
        match res_item {
            PbxResourceItem::XcAssets(_) => {}
            PbxResourceItem::XcStrings(p) => {
                if p.is_file() {
                    let _ = compile_xcstrings_cached(p, source_root, &bdir, ctx)?;
                }
            }
            PbxResourceItem::LocalizedFile { lang, path } => {
                if is_spm_ib_file(path) {
                    continue;
                }
                if path.exists() {
                    let lproj = bdir.join(format!("{lang}.lproj"));
                    fs::create_dir_all(&lproj)?;
                    if let Some(fname) = path.file_name() {
                        copy_spm_resource_dereferencing_symlinks(
                            path,
                            &lproj.join(fname),
                            source_root,
                        )?;
                    }
                }
            }
            PbxResourceItem::BundleFile(path) => {
                if is_spm_ib_file(path) {
                    continue;
                }
                if path.is_file()
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("metal"))
                {
                    if !metal_sources.contains(path) {
                        metal_sources.push(path.clone());
                    }
                } else if path.exists()
                    && let Some(fname) = path.file_name()
                {
                    copy_spm_resource_dereferencing_symlinks(path, &bdir.join(fname), source_root)?;
                }
            }
        }
    }
    for cp in &spec.copy_resources {
        if cp.exists()
            && let Some(fname) = cp.file_name()
        {
            copy_spm_resource_dereferencing_symlinks(cp, &bdir.join(fname), source_root)?;
        }
    }
    let mut gen_sym: Option<PathBuf> = None;
    if !xcassets.is_empty() {
        let act = compile_xcassets_actool_cached(
            &ActoolRequest {
                catalogs: &xcassets,
                source_root,
                dest_bundle_dir: Some(&bdir),
                min_os,
                app_icon_name: None,
                accent_color_name: None,
                widget_bg_color_name: None,
                device_families,
                dev_lang: "en",
                generate_swift_asset_symbols: has_swift_sources,
                generate_swift_asset_symbol_extensions: false,
                asset_optimization: None,
            },
            ctx,
        )?;
        gen_sym = act.generated_symbols_swift;
    }
    if !ib_entries.is_empty() {
        let ib_module_name = spm_resource_bundle_stem(spec);
        let compiled = compile_ibtool_entries_to_cas(
            &ib_entries,
            source_root,
            &ib_module_name,
            min_os,
            device_families,
            ctx,
        )?;
        materialize_ibtool_cas(&compiled, &bdir)?;
    }
    if let Some((_, cas_lib)) =
        compile_metal_to_cas(&metal_sources, &BTreeMap::new(), source_root, min_os, ctx)?
    {
        materialize_metal_cas(&cas_lib, &bdir)?;
    }
    if !spec.core_data_models.is_empty() {
        let _ = compile_momc_cached(
            &spec.core_data_models,
            source_root,
            &bdir,
            &spec.module_name,
            min_os,
            ctx,
        )?;
    }
    if !spec.core_data_mapping_models.is_empty() {
        compile_mapc_cached(&spec.core_data_mapping_models, source_root, &bdir, ctx)?;
    }
    let binfo = build_spm_resource_bundle_info_plist_from_manifest(
        &spec.package_identity,
        &spec.package_name,
        &spec.name,
        min_os,
        device_families,
        tc.platform,
        &tc.host_os_build,
        &tc.sdk_manifest,
    );
    write_bundle_info_plist_file(&bdir.join("Info.plist"), &binfo, tc.platform, None)?;
    Ok((Some(bname.clone()), gen_sym))
}

#[cfg(test)]
#[path = "resources_tests.rs"]
mod tests;
