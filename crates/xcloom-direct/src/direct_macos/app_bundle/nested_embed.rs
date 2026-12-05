//! Nested items of an app bundle: frameworks, app extensions, dylibs, XCFramework companions,
//! SwiftPM resource bundles and Copy Files items embedded in parallel jobs, their bundle-state
//! digest keys and on-disk paths, pruning of entries a later build no longer embeds, and the
//! conflict check against the target's own resources.

use super::*;

pub(in crate::direct_macos) struct EmbeddedNestedOut {
    pub(in crate::direct_macos) ent_map: BTreeMap<PathBuf, Dictionary>,
    pub(in crate::direct_macos) embedded_digests: BTreeMap<String, String>,
    pub(in crate::direct_macos) nested_changed: bool,
    pub(in crate::direct_macos) all_appex_presigned: bool,
    pub(in crate::direct_macos) presigned_appex_paths: Vec<PathBuf>,
    pub(in crate::direct_macos) unsigned_nested_items: Vec<PathBuf>,
    pub(in crate::direct_macos) staged_dynamic_xcf: bool,
    pub(in crate::direct_macos) spm_bundle_dsts: Vec<PathBuf>,
}

pub(in crate::direct_macos) fn embedded_bundle_disk_path(
    app_dir: &Path,
    res_dest_dir: &Path,
    key: &str,
) -> Option<PathBuf> {
    if key.is_empty() || key.contains('\0') || key.contains('\\') || key.contains("..") {
        return None;
    }
    fn is_single_rel(rel: &str) -> bool {
        let mut comps = Path::new(rel).components();
        matches!(
            (comps.next(), comps.next()),
            (Some(std::path::Component::Normal(_)), None)
        )
    }
    let is_deep_bundle = res_dest_dir != app_dir;
    if let Some(rest) = key.strip_prefix("XCFrameworks/") {
        let fw_dir = if is_deep_bundle {
            app_dir.join("Contents/Frameworks")
        } else {
            app_dir.join("Frameworks")
        };
        return is_single_rel(rest).then(|| fw_dir.join(rest));
    }
    if let Some(rest) = key.strip_prefix(super::copy_files_embed::KEY_PREFIX) {
        return super::copy_files_embed::disk_path(app_dir, rest);
    }
    if let Some(rest) = key.strip_prefix("XCFrameworkBundles/") {
        return is_single_rel(rest).then(|| res_dest_dir.join(rest));
    }
    if let Some(rest) = key.strip_prefix("Resources/") {
        return is_single_rel(rest).then(|| res_dest_dir.join(rest));
    }
    for prefix in [
        "Frameworks/",
        "PlugIns/",
        "Extensions/",
        "XPCServices/",
        "Watch/",
        "AppClips/",
        "Contents/Frameworks/",
        "Contents/PlugIns/",
        "Contents/Extensions/",
        "Contents/XPCServices/",
        "Contents/AppClips/",
    ] {
        if let Some(rest) = key.strip_prefix(prefix) {
            return is_single_rel(rest).then(|| app_dir.join(key));
        }
    }
    // Unprefixed key: SPM resource bundle staged under `res_dest_dir` (`Contents/Resources` on
    // macOS, `app_dir` on iOS-family platforms).
    is_single_rel(key).then(|| res_dest_dir.join(key))
}

/// Remove nested bundles/frameworks/extensions/watch apps/dylibs that were embedded in a prior
/// incremental build (`prev_digests`) but are no longer present in `next_digests`.
pub(in crate::direct_macos) fn prune_stale_embedded_bundles(
    app_dir: &Path,
    res_dest_dir: &Path,
    prev_digests: &BTreeMap<String, String>,
    next_digests: &BTreeMap<String, String>,
) -> bool {
    let active_paths: std::collections::BTreeSet<PathBuf> = next_digests
        .keys()
        .filter_map(|k| embedded_bundle_disk_path(app_dir, res_dest_dir, k))
        .collect();
    let mut removed_any = false;
    for old_key in prev_digests.keys() {
        if next_digests.contains_key(old_key) {
            continue;
        }
        let Some(old_path) = embedded_bundle_disk_path(app_dir, res_dest_dir, old_key) else {
            continue;
        };
        if active_paths.contains(&old_path) || !old_path.starts_with(app_dir) || old_path == app_dir
        {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&old_path) {
            let res = if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(&old_path)
            } else {
                fs::remove_file(&old_path)
            };
            if res.is_ok() {
                removed_any = true;
            }
        }
    }
    removed_any
}

enum NestedEmbedJob<'a> {
    Framework {
        src: &'a Path,
        dst: PathBuf,
        key_name: String,
        digest: &'a str,
        merge_remove: bool,
        /// Drop `Headers`, `PrivateHeaders` and `Modules` from the copy (Xcode's default embed,
        /// `RemoveHeadersOnCopy`; see `ResolvedPbxTarget::dep_keep_headers`).
        remove_headers: bool,
    },
    DepResourceBundle {
        src: &'a Path,
        dst: PathBuf,
        key_name: String,
        digest: &'a str,
    },
    Appex {
        src: &'a Path,
        dst: PathBuf,
        stale_alt: PathBuf,
        key_name: String,
        product_name: &'a str,
        digest: &'a str,
        pre_signed: bool,
        entitlements: Option<&'a Dictionary>,
    },
    DynLib {
        src: &'a Path,
        dst: PathBuf,
        key_name: String,
        digest: &'a str,
        merge_remove: bool,
    },
    DynXcf {
        xcf: Box<ResolvedXcFrameworkSlice>,
        fw_dst: PathBuf,
        key_name: String,
    },
    XcfCompanion {
        src: PathBuf,
        dst: PathBuf,
        key_name: String,
    },
    /// A plain file or directory of a Copy Files phase (`PbxCopyFile`).
    CopyFile {
        item: &'a crate::pbxproj_build::PbxCopyFile,
        dst: PathBuf,
        key_name: String,
    },
    SpmResourceBundle {
        src: &'a Path,
        dst: PathBuf,
        key_name: String,
        digest: &'a str,
    },
    WatchCompanion {
        bwc: &'a BuiltWatchCompanion,
        dst: PathBuf,
        key_name: String,
        exec_name: String,
    },
}

#[derive(Default)]
struct NestedEmbedItemOut {
    nested_changed: bool,
    staged_dynamic_xcf: bool,
    appex_not_presigned: bool,
    presigned_appex_path: Option<PathBuf>,
    unsigned_nested_item: Option<PathBuf>,
    spm_bundle_dst: Option<PathBuf>,
    embedded_digest: Option<(String, String)>,
    entitlements: Vec<(PathBuf, Dictionary)>,
}

pub(in crate::direct_macos) fn embed_app_nested_bundles(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
) -> Result<EmbeddedNestedOut> {
    let target = spec.target;
    let app_dir = spec.app_dir;
    let prev_bstate = spec.prev_bstate;

    let mut all_app_xcframeworks: Vec<ResolvedXcFrameworkSlice> =
        spec.inputs.resolved_xcframeworks.clone();
    let res_dest_dir = layout.resources_dir.clone();
    fs::create_dir_all(&res_dest_dir)?;

    let merge_fws = target_merges_frameworks(target, spec.is_debug);
    let mut dirs_to_create: BTreeSet<PathBuf> = BTreeSet::new();
    let mut jobs: Vec<NestedEmbedJob<'_>> = Vec::new();
    let mut touched_paths: HashSet<PathBuf> = HashSet::new();
    let mut all_paths_disjoint = true;
    let mut mark_path = |p: &Path| {
        if !touched_paths.insert(p.to_path_buf()) {
            all_paths_disjoint = false;
        }
    };

    let embed_dep_ids =
        collect_transitive_built_dep_ids_for_embed(target, spec.proj, spec.built_deps);
    for dep_id in &embed_dep_ids {
        let Some(dep_art) = spec.built_deps.get(dep_id) else {
            continue;
        };
        for xcf in &dep_art.resolved_xcframeworks {
            if !all_app_xcframeworks
                .iter()
                .any(|x| x.xcframework_dir == xcf.xcframework_dir)
            {
                all_app_xcframeworks.push(xcf.clone());
            }
        }
        if let Some(fwb) = &dep_art.framework_bundle {
            let fname = fwb.file_name().unwrap().to_string_lossy().into_owned();
            let fw_dst = layout.frameworks_dir.join(&fname);
            let merge_remove = dep_art.is_mergeable && merge_fws;
            if !merge_remove {
                dirs_to_create.insert(layout.frameworks_dir.clone());
            }
            mark_path(&fw_dst);
            jobs.push(NestedEmbedJob::Framework {
                src: fwb.as_path(),
                dst: fw_dst,
                key_name: format!("{}/{fname}", layout.frameworks_key_prefix),
                digest: dep_art.bundle_digest.as_str(),
                merge_remove,
                remove_headers: !target.dep_keep_headers.contains(dep_id),
            });
        } else if let Some(res_bundle) = &dep_art.resource_bundle {
            if let Some(fname) = res_bundle.file_name().and_then(|s| s.to_str()) {
                let dst = res_dest_dir.join(fname);
                mark_path(&dst);
                jobs.push(NestedEmbedJob::DepResourceBundle {
                    src: res_bundle.as_path(),
                    dst,
                    key_name: format!("Resources/{fname}"),
                    digest: dep_art.bundle_digest.as_str(),
                });
            }
        } else if let Some(appex_src) = &dep_art.appex_bundle {
            // Never embed UI test bundles (`bundle.ui-testing`) inside the host application.
            if dep_art.product_type == "com.apple.product-type.bundle.ui-testing" {
                continue;
            }
            let embed_subdir = resolve_appex_embed_subdir_for_platform(
                target,
                dep_id,
                &dep_art.product_type,
                spec.app_cas_ctx.tc.platform,
            );
            let ext_dir = app_dir.join(embed_subdir);
            dirs_to_create.insert(ext_dir.clone());
            let fname = appex_src
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let appex_dst = ext_dir.join(&fname);
            let alt_subdir = if embed_subdir.ends_with("Extensions") {
                if spec.app_cas_ctx.tc.platform == ApplePlatform::MacOs {
                    "Contents/PlugIns"
                } else {
                    "PlugIns"
                }
            } else if spec.app_cas_ctx.tc.platform == ApplePlatform::MacOs {
                "Contents/Extensions"
            } else {
                "Extensions"
            };
            let stale_alt = app_dir.join(alt_subdir).join(&fname);
            mark_path(&appex_dst);
            mark_path(&stale_alt);
            jobs.push(NestedEmbedJob::Appex {
                src: appex_src.as_path(),
                dst: appex_dst,
                stale_alt,
                key_name: format!("{embed_subdir}/{fname}"),
                product_name: dep_art.product_name.as_str(),
                digest: dep_art.bundle_digest.as_str(),
                pre_signed: dep_art.pre_signed,
                entitlements: dep_art.explicit_entitlements.as_ref(),
            });
        } else if dep_art.product_type == "com.apple.product-type.library.dynamic"
            && let Some(ref dep_link_path) = dep_art.link_path
        {
            let fname = dep_link_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let dst = layout.frameworks_dir.join(&fname);
            let merge_remove = dep_art.is_mergeable && merge_fws;
            if !merge_remove {
                dirs_to_create.insert(layout.frameworks_dir.clone());
            }
            mark_path(&dst);
            jobs.push(NestedEmbedJob::DynLib {
                src: dep_link_path.as_path(),
                dst,
                key_name: format!("{}/{fname}", layout.frameworks_key_prefix),
                digest: dep_art.bundle_digest.as_str(),
                merge_remove,
            });
        }
    }

    let target_arch = macos_direct_target_arch(
        spec.app_cas_ctx.tc.platform,
        &spec.opts.extra_build_settings,
    );
    for xcf in all_app_xcframeworks {
        let companions = xcf.companion_bundles.clone();
        if xcf.linkage == XcFrameworkLinkage::DynamicFramework {
            let fw_name = xcf
                .library_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&xcf.xcframework_name)
                .to_string();
            let fw_dst = layout.frameworks_dir.join(&fw_name);
            dirs_to_create.insert(layout.frameworks_dir.clone());
            mark_path(&fw_dst);
            jobs.push(NestedEmbedJob::DynXcf {
                xcf: Box::new(xcf),
                fw_dst,
                key_name: format!("XCFrameworks/{fw_name}"),
            });
        }
        for comp in companions {
            let Some(fname) = comp
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            let comp_dst = res_dest_dir.join(&fname);
            mark_path(&comp_dst);
            jobs.push(NestedEmbedJob::XcfCompanion {
                src: comp,
                dst: comp_dst,
                key_name: format!("XCFrameworkBundles/{fname}"),
            });
        }
    }

    for item in &target.copy_files {
        let Some(rel) = super::copy_files_embed::bundle_rel(item) else {
            continue;
        };
        let dst = app_dir.join(&rel);
        mark_path(&dst);
        jobs.push(NestedEmbedJob::CopyFile {
            item,
            dst,
            key_name: format!("{}{rel}", super::copy_files_embed::KEY_PREFIX),
        });
    }

    let mut seen_spm_bundles: BTreeSet<String> = BTreeSet::new();
    for spm_art in spec
        .inputs
        .target_spm_deps
        .iter()
        .chain(spec.inputs.transitive_dep_spm_deps.iter())
    {
        if let Some(ref bpath) = spm_art.resource_bundle
            && let Some(fname) = bpath.file_name().and_then(|s| s.to_str())
        {
            if !seen_spm_bundles.insert(fname.to_string()) {
                continue;
            }
            let dst = res_dest_dir.join(fname);
            mark_path(&dst);
            jobs.push(NestedEmbedJob::SpmResourceBundle {
                src: bpath.as_path(),
                dst,
                key_name: fname.to_string(),
                digest: spm_art.resource_bundle_digest.as_str(),
            });
        }
    }

    for bwc in spec.built_watch_companions {
        let watch_dir = app_dir.join("Watch");
        dirs_to_create.insert(watch_dir.clone());
        let watch_dst = watch_dir.join(&bwc.bundle_name);
        let exec_name = bwc
            .bundle_name
            .strip_suffix(".app")
            .unwrap_or(&bwc.bundle_name)
            .to_string();
        mark_path(&watch_dst);
        jobs.push(NestedEmbedJob::WatchCompanion {
            bwc,
            dst: watch_dst,
            key_name: format!("Watch/{}", bwc.bundle_name),
            exec_name,
        });
    }

    for d in dirs_to_create {
        fs::create_dir_all(d)?;
    }

    let exec_job = |job: &NestedEmbedJob<'_>| -> Result<NestedEmbedItemOut> {
        let mut out = NestedEmbedItemOut::default();
        match job {
            NestedEmbedJob::Framework {
                src,
                dst,
                key_name,
                digest,
                merge_remove,
                remove_headers,
            } => {
                if *merge_remove {
                    if dst.exists() {
                        let _ = fs::remove_dir_all(dst);
                        out.nested_changed = true;
                    }
                } else {
                    let effective = if *remove_headers {
                        format!("{digest}:headers-removed")
                    } else {
                        (*digest).to_string()
                    };
                    if prev_bstate
                        .embedded_digests
                        .get(key_name)
                        .map(String::as_str)
                        != Some(effective.as_str())
                        || !dst.is_dir()
                    {
                        if dst.exists() {
                            fs::remove_dir_all(dst)?;
                        }
                        clone_or_copy_entry(src, dst)?;
                        if *remove_headers {
                            super::super::copy_files_embed::remove_copied_framework_headers(dst)?;
                        }
                        out.nested_changed = true;
                        out.unsigned_nested_item = Some(dst.clone());
                    }
                    out.embedded_digest = Some((key_name.clone(), effective));
                }
            }
            NestedEmbedJob::DepResourceBundle {
                src,
                dst,
                key_name,
                digest,
            } => {
                if prev_bstate
                    .embedded_digests
                    .get(key_name)
                    .map(String::as_str)
                    != Some(*digest)
                    || !dst.is_dir()
                {
                    clone_or_copy_entry(src, dst)?;
                    ensure_tree_owner_writable(dst);
                    out.nested_changed = true;
                    out.unsigned_nested_item = Some(dst.clone());
                }
                out.spm_bundle_dst = Some(dst.clone());
                out.embedded_digest = Some((key_name.clone(), (*digest).to_string()));
            }
            NestedEmbedJob::Appex {
                src,
                dst,
                stale_alt,
                key_name,
                product_name,
                digest,
                pre_signed,
                entitlements,
            } => {
                if stale_alt.exists() {
                    let _ = fs::remove_dir_all(stale_alt);
                    out.nested_changed = true;
                }
                let exec_present = dst.join(product_name).is_file()
                    || dst.join("Contents/MacOS").join(product_name).is_file();
                if prev_bstate
                    .embedded_digests
                    .get(key_name)
                    .map(String::as_str)
                    != Some(*digest)
                    || !dst.is_dir()
                    || !exec_present
                {
                    if dst.exists() {
                        let _ = fs::remove_dir_all(dst);
                    }
                    clone_or_copy_entry(src, dst)?;
                    out.nested_changed = true;
                }
                if *pre_signed
                    && (dst.join("_CodeSignature/CodeResources").is_file()
                        || dst.join("Contents/_CodeSignature/CodeResources").is_file())
                {
                    out.presigned_appex_path = Some(dst.clone());
                } else {
                    out.appex_not_presigned = true;
                    out.unsigned_nested_item = Some(dst.clone());
                }
                out.embedded_digest = Some((key_name.clone(), (*digest).to_string()));
                if let Some(ent) = entitlements {
                    out.entitlements.push((dst.clone(), (*ent).clone()));
                }
            }
            NestedEmbedJob::DynLib {
                src,
                dst,
                key_name,
                digest,
                merge_remove,
            } => {
                if *merge_remove {
                    if dst.exists() {
                        let _ = fs::remove_file(dst);
                        out.nested_changed = true;
                    }
                } else {
                    if prev_bstate
                        .embedded_digests
                        .get(key_name)
                        .map(String::as_str)
                        != Some(*digest)
                        || !dst.is_file()
                    {
                        clone_or_copy_entry(src, dst)?;
                        out.nested_changed = true;
                        out.unsigned_nested_item = Some(dst.clone());
                    }
                    out.embedded_digest = Some((key_name.clone(), (*digest).to_string()));
                }
            }
            NestedEmbedJob::DynXcf {
                xcf,
                fw_dst,
                key_name,
            } => {
                let xcf_digest = staged_dynamic_xcframework_digest(
                    xcf,
                    &target_arch,
                    spec.app_cas_ctx.stat_cache,
                )?;
                let sig_ok = !spec.opts.code_sign
                    || fw_dst.join("_CodeSignature/CodeResources").is_file()
                    || fw_dst
                        .join("Versions/Current/_CodeSignature/CodeResources")
                        .is_file();
                if prev_bstate
                    .embedded_digests
                    .get(key_name)
                    .map(String::as_str)
                    != Some(xcf_digest.as_str())
                    || !fw_dst.is_dir()
                    || !sig_ok
                {
                    stage_dynamic_xcframework_into_app(xcf, &layout.contents_root, &target_arch)?;
                    out.nested_changed = true;
                    out.staged_dynamic_xcf = true;
                }
                out.embedded_digest = Some((key_name.clone(), xcf_digest));
            }
            NestedEmbedJob::XcfCompanion { src, dst, key_name } => {
                let fname = src.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let mut hasher = Sha256::new();
                hasher.update(b"xcloom-staged-xcf-comp-v1\0");
                hasher.update(fname.as_bytes());
                if src.is_dir() {
                    let mut cfiles: Vec<(String, PathBuf)> = Vec::new();
                    collect_dir_files_sorted(src, "", &mut cfiles)?;
                    cfiles.sort_by(|a, b| a.0.cmp(&b.0));
                    for (rel, p) in cfiles {
                        let (len, d) = spec.app_cas_ctx.stat_cache.hash_file(&p)?;
                        hasher.update(rel.as_bytes());
                        hasher.update(b"\0");
                        hasher.update(len.to_le_bytes());
                        hasher.update(d);
                    }
                }
                let comp_digest = hex::encode(hasher.finalize());
                if prev_bstate
                    .embedded_digests
                    .get(key_name)
                    .map(String::as_str)
                    != Some(comp_digest.as_str())
                    || !dst.is_dir()
                {
                    if dst.exists() {
                        fs::remove_dir_all(dst)?;
                    }
                    clone_or_copy_entry(src, dst)?;
                    out.nested_changed = true;
                    out.unsigned_nested_item = Some(dst.clone());
                }
                out.embedded_digest = Some((key_name.clone(), comp_digest));
            }
            NestedEmbedJob::CopyFile {
                item,
                dst,
                key_name,
            } => {
                let applied = super::copy_files_embed::apply(
                    item,
                    dst,
                    prev_bstate
                        .embedded_digests
                        .get(key_name)
                        .map(String::as_str),
                    spec.app_cas_ctx.stat_cache,
                )?;
                if applied.copied {
                    out.nested_changed = true;
                    if item.code_sign_on_copy {
                        out.unsigned_nested_item = Some(dst.clone());
                    }
                }
                out.embedded_digest = Some((key_name.clone(), applied.digest));
            }
            NestedEmbedJob::SpmResourceBundle {
                src,
                dst,
                key_name,
                digest,
            } => {
                if prev_bstate
                    .embedded_digests
                    .get(key_name)
                    .map(String::as_str)
                    != Some(*digest)
                    || !dst.is_dir()
                {
                    clone_or_copy_entry(src, dst)?;
                    ensure_tree_owner_writable(dst);
                    out.nested_changed = true;
                    out.unsigned_nested_item = Some(dst.clone());
                }
                out.spm_bundle_dst = Some(dst.clone());
                out.embedded_digest = Some((key_name.clone(), (*digest).to_string()));
            }
            NestedEmbedJob::WatchCompanion {
                bwc,
                dst,
                key_name,
                exec_name,
            } => {
                let watch_exec_present = dst.join(exec_name).is_file()
                    || dst.join("Contents/MacOS").join(exec_name).is_file();
                if prev_bstate
                    .embedded_digests
                    .get(key_name)
                    .map(String::as_str)
                    != Some(bwc.bundle_digest.as_str())
                    || !dst.is_dir()
                    || !watch_exec_present
                {
                    clone_or_copy_entry(&bwc.app_bundle_dir, dst)?;
                    out.nested_changed = true;
                }
                if bwc.pre_signed
                    && dst.join("_CodeSignature/CodeResources").is_file()
                    && (dst.join(exec_name).is_file()
                        || dst.join("Contents/MacOS").join(exec_name).is_file())
                {
                    out.presigned_appex_path = Some(dst.clone());
                } else {
                    out.appex_not_presigned = true;
                    out.unsigned_nested_item = Some(dst.clone());
                }
                out.embedded_digest = Some((key_name.clone(), bwc.bundle_digest.clone()));
                for (rel_sub, ent_dict) in &bwc.entitlements_by_rel_path {
                    let target_p = if rel_sub.as_os_str().is_empty() {
                        dst.clone()
                    } else {
                        dst.join(rel_sub)
                    };
                    out.entitlements.push((target_p, ent_dict.clone()));
                }
            }
        }
        Ok(out)
    };

    let item_outs: Vec<NestedEmbedItemOut> = if all_paths_disjoint && jobs.len() > 1 {
        jobs.par_iter().map(exec_job).collect::<Result<Vec<_>>>()?
    } else {
        jobs.iter().map(exec_job).collect::<Result<Vec<_>>>()?
    };

    let mut ent_map: BTreeMap<PathBuf, Dictionary> = BTreeMap::new();
    let mut embedded_digests: BTreeMap<String, String> = BTreeMap::new();
    let mut nested_changed = false;
    let mut all_appex_presigned = true;
    let mut presigned_appex_paths: Vec<PathBuf> = Vec::new();
    let mut unsigned_nested_items: Vec<PathBuf> = Vec::new();
    let mut staged_dynamic_xcf = false;
    let mut spm_bundle_dsts: Vec<PathBuf> = Vec::new();

    for item in item_outs {
        nested_changed |= item.nested_changed;
        staged_dynamic_xcf |= item.staged_dynamic_xcf;
        if item.appex_not_presigned {
            all_appex_presigned = false;
        }
        if let Some(p) = item.presigned_appex_path {
            presigned_appex_paths.push(p);
        }
        if let Some(p) = item.unsigned_nested_item {
            unsigned_nested_items.push(p);
        }
        if let Some(p) = item.spm_bundle_dst {
            spm_bundle_dsts.push(p);
        }
        if let Some((k, v)) = item.embedded_digest {
            embedded_digests.insert(k, v);
        }
        for (p, d) in item.entitlements {
            ent_map.insert(p, d);
        }
    }

    if prune_stale_embedded_bundles(
        app_dir,
        &res_dest_dir,
        &prev_bstate.embedded_digests,
        &embedded_digests,
    ) {
        nested_changed = true;
    }

    Ok(EmbeddedNestedOut {
        ent_map,
        embedded_digests,
        nested_changed,
        all_appex_presigned,
        presigned_appex_paths,
        unsigned_nested_items,
        staged_dynamic_xcf,
        spm_bundle_dsts,
    })
}

pub(in crate::direct_macos) fn embed_conflicts_with_target_resources(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
) -> bool {
    let mut res_file_names: HashSet<&std::ffi::OsStr> = HashSet::new();
    for item in &spec.target.resources {
        if let crate::pbxproj_build::PbxResourceItem::BundleFile(p) = item
            && let Some(fname) = p.file_name()
        {
            res_file_names.insert(fname);
        }
    }
    if res_file_names.is_empty() {
        return false;
    }
    if !layout.is_macos
        && [
            "Frameworks",
            "PlugIns",
            "Extensions",
            "XPCServices",
            "Watch",
            "AppClips",
        ]
        .iter()
        .any(|d| res_file_names.contains(std::ffi::OsStr::new(d)))
    {
        return true;
    }
    for old_key in spec.prev_bstate.embedded_digests.keys() {
        if let Some(old_path) =
            embedded_bundle_disk_path(spec.app_dir, &layout.resources_dir, old_key)
            && let Ok(rel) = old_path.strip_prefix(&layout.resources_dir)
            && matches!(
                rel.components().next(),
                Some(std::path::Component::Normal(n)) if res_file_names.contains(n)
            )
        {
            return true;
        }
    }
    let hits = |p: &Path| p.file_name().is_some_and(|n| res_file_names.contains(n));
    spec.built_deps.values().any(|d| {
        d.resource_bundle.as_deref().is_some_and(hits)
            || d.resolved_xcframeworks
                .iter()
                .any(|x| x.companion_bundles.iter().any(|c| hits(c)))
    }) || spec
        .inputs
        .resolved_xcframeworks
        .iter()
        .any(|x| x.companion_bundles.iter().any(|c| hits(c)))
        || spec
            .inputs
            .target_spm_deps
            .iter()
            .chain(spec.inputs.transitive_dep_spm_deps.iter())
            .any(|s| s.resource_bundle.as_deref().is_some_and(hits))
}
