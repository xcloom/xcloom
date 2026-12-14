//! Nested items of an app bundle: frameworks, app extensions, dylibs, XCFramework companions,
//! SwiftPM resource bundles and Copy Files items embedded in parallel jobs, their bundle-state
//! digest keys and on-disk paths, pruning of entries a later build no longer embeds, and the
//! conflict check against the target's own resources.

use super::super::link::linked_output_is_executable;
use super::{
    atomic_commit_file_to_cas, cas_hit_file, clone_or_copy_entry, collect_dir_files_sorted,
    collect_transitive_built_dep_ids_for_embed, ensure_tree_owner_writable, fs,
    macos_direct_target_arch, parse_os_version_strict, resolve_appex_embed_subdir_for_platform,
    run_direct_tool_ctx, set_exec_permissions, stage_dynamic_xcframework_into_app,
    stage_static_xcframework_stub_into_app, staged_dynamic_xcframework_digest,
    target_merges_frameworks, AppBundleAssembleSpec, AppBundleLayout, ApplePlatform, BTreeMap,
    BTreeSet, BuiltDirectSpmTarget, BuiltWatchCompanion, BundleIncrementalState, Dictionary,
    DirectBuildCtx, HashSet, MacosDirectToolchain, Path, PathBuf, PublishMeta, ResolvedPbxTarget,
    ResolvedXcFrameworkSlice, Sha256, XcFrameworkLinkage, NEXT_STAGE_SEQ,
};
use anyhow::Context;
use anyhow::Result;
use rayon::prelude::*;
use sha2::Digest;

pub(in crate::direct_macos) struct EmbeddedNestedOut {
    pub(in crate::direct_macos) ent_map: BTreeMap<PathBuf, Dictionary>,
    pub(in crate::direct_macos) embedded_digests: BTreeMap<String, String>,
    pub(in crate::direct_macos) nested_changed: bool,
    pub(in crate::direct_macos) all_appex_presigned: bool,
    pub(in crate::direct_macos) presigned_appex_paths: Vec<PathBuf>,
    pub(in crate::direct_macos) unsigned_nested_items: Vec<PathBuf>,
    pub(in crate::direct_macos) staged_dynamic_xcf: bool,
    pub(in crate::direct_macos) spm_bundle_dsts: Vec<PathBuf>,
    /// Exact paths of SwiftPM resource `.bundle`s embedded inside promoted SwiftPM product
    /// frameworks that must be independently codesigned (passed explicitly to `xcloom-sign` via
    /// `NestedFrameworkResourceBundlePolicy::SignListedBundles`).
    pub(in crate::direct_macos) nested_signed_resource_bundles: BTreeSet<PathBuf>,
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
    if let Some(rest) = key.strip_prefix(super::super::copy_files_embed::KEY_PREFIX) {
        return super::super::copy_files_embed::disk_path(app_dir, rest);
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
        digest: std::borrow::Cow<'a, str>,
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
    StaticXcfStub {
        xcf: Box<ResolvedXcFrameworkSlice>,
        fw_dst: PathBuf,
        fw_stem: String,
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

fn fw_code_signature_present(fw_dst: &Path) -> bool {
    fw_dst.join("_CodeSignature/CodeResources").is_file()
        || fw_dst
            .join("Versions/Current/_CodeSignature/CodeResources")
            .is_file()
}

fn embedded_digest_matches(
    prev_bstate: &BundleIncrementalState,
    key_name: &str,
    expected: &str,
) -> bool {
    prev_bstate
        .embedded_digests
        .get(key_name)
        .map(String::as_str)
        == Some(expected)
}

fn execute_nested_embed_job(
    job: &NestedEmbedJob<'_>,
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
    target_arch: &str,
) -> Result<NestedEmbedItemOut> {
    let prev_bstate = spec.prev_bstate;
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
                    digest.as_ref().to_string()
                };
                if !embedded_digest_matches(prev_bstate, key_name, &effective) || !dst.is_dir() {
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
        }
        | NestedEmbedJob::SpmResourceBundle {
            src,
            dst,
            key_name,
            digest,
        } => {
            if !embedded_digest_matches(prev_bstate, key_name, digest) || !dst.is_dir() {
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
            let exec_present = linked_output_is_executable(&dst.join(product_name))
                || linked_output_is_executable(&dst.join("Contents/MacOS").join(product_name));
            if !embedded_digest_matches(prev_bstate, key_name, digest)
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
                if !embedded_digest_matches(prev_bstate, key_name, digest) || !dst.is_file() {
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
            let xcf_digest =
                staged_dynamic_xcframework_digest(xcf, target_arch, spec.app_cas_ctx.stat_cache)?;
            let sig_ok = !spec.opts.code_sign || fw_code_signature_present(fw_dst);
            if !embedded_digest_matches(prev_bstate, key_name, &xcf_digest)
                || !fw_dst.is_dir()
                || !sig_ok
            {
                stage_dynamic_xcframework_into_app(xcf, &layout.contents_root, target_arch)?;
                out.nested_changed = true;
                out.staged_dynamic_xcf = true;
            }
            out.embedded_digest = Some((key_name.clone(), xcf_digest));
        }
        NestedEmbedJob::StaticXcfStub {
            xcf,
            fw_dst,
            fw_stem,
            key_name,
        } => {
            let stub_triple = codeless_framework_stub_triple(&xcf.library_path, spec.triple);
            let (stub_key, stub_bin) =
                compile_codeless_framework_stub_cached(fw_stem, &stub_triple, spec.app_cas_ctx)?;
            let base_digest =
                staged_dynamic_xcframework_digest(xcf, target_arch, spec.app_cas_ctx.stat_cache)?;
            let xcf_digest = format!("{base_digest}:static-stub:{stub_key}");
            let sig_ok = !spec.opts.code_sign || fw_code_signature_present(fw_dst);
            if !embedded_digest_matches(prev_bstate, key_name, &xcf_digest)
                || !fw_dst.is_dir()
                || !sig_ok
            {
                stage_static_xcframework_stub_into_app(xcf, &layout.contents_root, &stub_bin)?;
                out.nested_changed = true;
                out.staged_dynamic_xcf = true;
                out.unsigned_nested_item = Some(fw_dst.clone());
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
            if !embedded_digest_matches(prev_bstate, key_name, &comp_digest) || !dst.is_dir() {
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
            let applied = super::super::copy_files_embed::apply(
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
        NestedEmbedJob::WatchCompanion {
            bwc,
            dst,
            key_name,
            exec_name,
        } => {
            let watch_exec_present = linked_output_is_executable(&dst.join(exec_name))
                || linked_output_is_executable(&dst.join("Contents/MacOS").join(exec_name));
            if !embedded_digest_matches(prev_bstate, key_name, &bwc.bundle_digest)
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
}

pub(in crate::direct_macos) fn embed_app_nested_bundles(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
    code_image_path: &Path,
) -> Result<EmbeddedNestedOut> {
    let target = spec.target;
    let app_dir = spec.app_dir;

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
                digest: std::borrow::Cow::Borrowed(dep_art.bundle_digest.as_str()),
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

    let mut allow_static_xcf_embed_dirs: BTreeSet<PathBuf> =
        target.embedded_xcframeworks.iter().cloned().collect();
    for dep_id in &embed_dep_ids {
        if let Some(dep_t) = spec.proj.targets.iter().find(|t| t.id == *dep_id) {
            allow_static_xcf_embed_dirs.extend(dep_t.embedded_xcframeworks.iter().cloned());
        }
    }
    for spm_art in spec
        .inputs
        .target_spm_deps
        .iter()
        .chain(spec.inputs.transitive_dep_spm_deps.iter())
    {
        for xcf in &spm_art.xcframeworks {
            allow_static_xcf_embed_dirs.insert(xcf.xcframework_dir.clone());
        }
    }

    let target_arch = macos_direct_target_arch(
        spec.app_cas_ctx.tc.platform,
        &spec.opts.extra_build_settings,
    );
    for xcf in all_app_xcframeworks {
        let companions = xcf.companion_bundles.clone();
        let xcf_lib_path = xcf.library_path.clone();
        let mut embedded_as_framework = false;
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
            embedded_as_framework = true;
        } else if should_embed_static_xcf_stub(&xcf, &allow_static_xcf_embed_dirs) {
            let fw_name = xcf
                .library_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&xcf.xcframework_name)
                .to_string();
            let fw_stem = xcf
                .framework_name
                .clone()
                .unwrap_or_else(|| fw_name.trim_end_matches(".framework").to_string());
            let fw_dst = layout.frameworks_dir.join(&fw_name);
            dirs_to_create.insert(layout.frameworks_dir.clone());
            mark_path(&fw_dst);
            jobs.push(NestedEmbedJob::StaticXcfStub {
                xcf: Box::new(xcf),
                fw_dst,
                fw_stem,
                key_name: format!("XCFrameworks/{fw_name}"),
            });
            embedded_as_framework = true;
        }
        for comp in companions {
            if embedded_as_framework && comp.starts_with(&xcf_lib_path) {
                continue;
            }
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
        let Some(rel) = super::super::copy_files_embed::bundle_rel(item) else {
            continue;
        };
        let dst = app_dir.join(&rel);
        mark_path(&dst);
        jobs.push(NestedEmbedJob::CopyFile {
            item,
            dst,
            key_name: format!("{}{rel}", super::super::copy_files_embed::KEY_PREFIX),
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
            && seen_spm_bundles.insert(fname.to_string())
        {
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

    let exec_job =
        |job: &NestedEmbedJob<'_>| execute_nested_embed_job(job, spec, layout, &target_arch);

    let item_outs: Vec<NestedEmbedItemOut> = if all_paths_disjoint && jobs.len() > 1 {
        jobs.par_iter().map(exec_job).collect::<Result<Vec<_>>>()?
    } else {
        jobs.iter().map(exec_job).collect::<Result<Vec<_>>>()?
    };

    finalize_nested_embed_results(spec, layout, code_image_path, item_outs)
}

fn finalize_nested_embed_results(
    spec: &AppBundleAssembleSpec<'_>,
    layout: &AppBundleLayout,
    code_image_path: &Path,
    item_outs: Vec<NestedEmbedItemOut>,
) -> Result<EmbeddedNestedOut> {
    let target = spec.target;
    let app_dir = spec.app_dir;
    let prev_bstate = spec.prev_bstate;
    let res_dest_dir = &layout.resources_dir;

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

    let all_spm_deps: Vec<&BuiltDirectSpmTarget> = spec
        .inputs
        .target_spm_deps
        .iter()
        .chain(spec.inputs.transitive_dep_spm_deps.iter())
        .chain(spec.inputs.appex_promoted_spm_deps.iter())
        .collect();
    if embed_spm_dynamic_frameworks(
        &SpmDynFwEmbedSpec {
            frameworks_dir: &layout.frameworks_dir,
            frameworks_key_prefix: layout.frameworks_key_prefix,
            spm_deps: &all_spm_deps,
            policy: SpmDynFwEmbedPolicy::All,
            code_sign: spec.opts.code_sign,
            prev_digests: &prev_bstate.embedded_digests,
        },
        &mut embedded_digests,
        Some(&mut unsigned_nested_items),
    )? {
        nested_changed = true;
    }

    let nested_signed_resource_bundles =
        collect_promoted_spm_framework_resource_bundles(&layout.frameworks_dir, &all_spm_deps);

    // Prune stale non-stdlib nested bundles BEFORE scanning for Swift stdlib dylibs so removed
    // frameworks/extensions cannot cause `swift-stdlib-tool` to keep staging obsolete dylibs.
    let prev_non_stdlib: BTreeMap<String, String> = prev_bstate
        .embedded_digests
        .iter()
        .filter(|(_, v)| !v.starts_with(SWIFT_STDLIB_DIGEST_PREFIX))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if prune_stale_embedded_bundles(app_dir, res_dest_dir, &prev_non_stdlib, &embedded_digests) {
        nested_changed = true;
    }

    let stdlib_scan_folders =
        bundle_swift_stdlib_scan_folders(&layout.contents_root, &layout.frameworks_dir);
    if embed_swift_stdlib_dylibs(
        &SwiftStdlibEmbedSpec {
            exec_path: code_image_path,
            scan_folders: &stdlib_scan_folders,
            frameworks_dir: &layout.frameworks_dir,
            frameworks_key_prefix: layout.frameworks_key_prefix,
            deployment_target: spec.min_os,
            always_embed: target_always_embed_swift_stdlib(target),
            code_sign: spec.opts.code_sign,
            prev_signed: !prev_bstate.signed_bundle_digest.is_empty(),
            prev_digests: &prev_bstate.embedded_digests,
        },
        spec.app_cas_ctx,
        &mut embedded_digests,
        &mut unsigned_nested_items,
    )? {
        nested_changed = true;
    }

    if prune_stale_embedded_bundles(
        app_dir,
        res_dest_dir,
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
        nested_signed_resource_bundles,
    })
}

/// Collect exact paths of SwiftPM resource `.bundle` directories staged inside embedded promoted
/// SwiftPM product frameworks so `xcloom-sign` signs them independently via an explicit policy
/// (without suffix sniffing in `xcloom-sign`), leaving all native/third-party framework `.bundle`s
/// sealed by their enclosing framework.
pub(in crate::direct_macos) fn collect_promoted_spm_framework_resource_bundles(
    frameworks_dir: &Path,
    spm_deps: &[&BuiltDirectSpmTarget],
) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut seen_fw: BTreeSet<String> = BTreeSet::new();
    for spm_art in spm_deps {
        if !spm_art.dynamic_framework_is_promoted {
            continue;
        }
        let Some(ref fw_src) = spm_art.dynamic_framework_bundle else {
            continue;
        };
        let Some(fname) = fw_src.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !seen_fw.insert(fname.to_string()) {
            continue;
        }
        let dst_fw = frameworks_dir.join(fname);
        let Ok(entries) = fs::read_dir(&dst_fw) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                && p.extension().and_then(|s| s.to_str()) == Some("bundle")
            {
                out.insert(p);
            }
        }
    }
    out
}

const SWIFT_STDLIB_DIGEST_PREFIX: &str = "swift-stdlib-v1:";

/// Policy selecting which dynamic SwiftPM frameworks to embed into a target bundle:
/// container apps (iOS/watchOS apps) embed all transitive dynamic SwiftPM frameworks; app
/// extensions only embed products explicitly listed in their `Embed Frameworks` phase.
pub(in crate::direct_macos) enum SpmDynFwEmbedPolicy<'a> {
    All,
    Listed(&'a [String]),
}

pub(in crate::direct_macos) struct SpmDynFwEmbedSpec<'a> {
    pub(in crate::direct_macos) frameworks_dir: &'a Path,
    pub(in crate::direct_macos) frameworks_key_prefix: &'a str,
    pub(in crate::direct_macos) spm_deps: &'a [&'a BuiltDirectSpmTarget],
    pub(in crate::direct_macos) policy: SpmDynFwEmbedPolicy<'a>,
    pub(in crate::direct_macos) code_sign: bool,
    pub(in crate::direct_macos) prev_digests: &'a BTreeMap<String, String>,
}

/// Unified dynamic SwiftPM `.framework` embedder shared across host apps, `.appex` extensions,
/// and watchOS companions. Checks code-signature state on incremental `code_sign: false -> true`
/// transitions and records digests for stale-bundle pruning.
pub(in crate::direct_macos) fn embed_spm_dynamic_frameworks(
    spec: &SpmDynFwEmbedSpec<'_>,
    embedded_digests: &mut BTreeMap<String, String>,
    mut unsigned_nested_items: Option<&mut Vec<PathBuf>>,
) -> Result<bool> {
    let mut changed = false;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for spm_art in spec.spm_deps {
        let Some(ref fw_dir) = spm_art.dynamic_framework_bundle else {
            continue;
        };
        if let SpmDynFwEmbedPolicy::Listed(allowed) = spec.policy {
            if spm_art.dynamic_framework_is_promoted {
                continue;
            }
            let Some(prod_name) = spm_art.dynamic_framework_product_name.as_deref() else {
                continue;
            };
            if !allowed.iter().any(|p| p == prod_name) {
                continue;
            }
        }
        let Some(fname) = fw_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !seen.insert(fname.to_string()) {
            continue;
        }
        let key_name = format!("{}/{fname}", spec.frameworks_key_prefix);
        let dig = spm_art
            .dynamic_framework_digest
            .map(hex::encode)
            .unwrap_or_else(|| spm_art.resource_bundle_digest.clone());
        let dst = spec.frameworks_dir.join(fname);
        let sig_ok = !spec.code_sign
            || dst.join("_CodeSignature/CodeResources").is_file()
            || dst
                .join("Versions/Current/_CodeSignature/CodeResources")
                .is_file();
        if spec.prev_digests.get(&key_name).map(String::as_str) != Some(dig.as_str())
            || !dst.is_dir()
            || !sig_ok
        {
            fs::create_dir_all(spec.frameworks_dir)?;
            if fs::symlink_metadata(&dst).is_ok() {
                fs::remove_dir_all(&dst)?;
            }
            clone_or_copy_entry(fw_dir, &dst)?;
            ensure_tree_owner_writable(&dst);
            if let Some(items) = unsigned_nested_items.as_deref_mut() {
                items.push(dst);
            }
            changed = true;
        }
        embedded_digests.insert(key_name, dig);
    }
    Ok(changed)
}

/// True when a `StaticFramework` `.xcframework` slice should be embedded as a codeless framework
/// stub (`Frameworks/<Name>.framework`): it must carry a framework `Info.plist` AND either come
/// from a SwiftPM `.binaryTarget` or be explicitly listed in `Embed Frameworks` (`allow_dirs`),
/// preventing link-only "Do Not Embed" static `.xcframework`s from leaking into `Frameworks/`.
pub(in crate::direct_macos) fn should_embed_static_xcf_stub(
    xcf: &ResolvedXcFrameworkSlice,
    allow_dirs: &BTreeSet<PathBuf>,
) -> bool {
    if xcf.linkage != XcFrameworkLinkage::StaticFramework {
        return false;
    }
    if !allow_dirs.contains(&xcf.xcframework_dir) {
        return false;
    }
    xcf.library_path.join("Info.plist").is_file()
        || xcf
            .library_path
            .join("Versions/Current/Resources/Info.plist")
            .is_file()
}

pub(in crate::direct_macos) struct SwiftStdlibEmbedSpec<'a> {
    pub(in crate::direct_macos) exec_path: &'a Path,
    pub(in crate::direct_macos) scan_folders: &'a [PathBuf],
    pub(in crate::direct_macos) frameworks_dir: &'a Path,
    pub(in crate::direct_macos) frameworks_key_prefix: &'a str,
    pub(in crate::direct_macos) deployment_target: &'a str,
    pub(in crate::direct_macos) always_embed: bool,
    pub(in crate::direct_macos) code_sign: bool,
    pub(in crate::direct_macos) prev_signed: bool,
    pub(in crate::direct_macos) prev_digests: &'a BTreeMap<String, String>,
}

pub(in crate::direct_macos) fn target_always_embed_swift_stdlib(
    target: &ResolvedPbxTarget,
) -> bool {
    target
        .build_settings
        .get("ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("YES"))
}

pub(in crate::direct_macos) fn bundle_swift_stdlib_scan_folders(
    contents_root: &Path,
    frameworks_dir: &Path,
) -> Vec<PathBuf> {
    [
        frameworks_dir.to_path_buf(),
        contents_root.join("PlugIns"),
        contents_root.join("Extensions"),
        contents_root.join("XPCServices"),
    ]
    .into_iter()
    .filter(|d| d.is_dir())
    .collect()
}

fn resolve_swift_stdlib_tool_bin(tc: &MacosDirectToolchain) -> Option<PathBuf> {
    [
        tc.toolchain_usr_dir.join("bin/swift-stdlib-tool"),
        tc.developer_dir.join("usr/bin/swift-stdlib-tool"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

struct SwiftStdlibOsFilter {
    sdk_platform_name: &'static str,
    os_runtime_min: (u32, u32, u32),
    not_needed_starting_in: BTreeMap<String, (u32, u32, u32)>,
}

fn swift_stdlib_os_filter_from_manifest(tc: &MacosDirectToolchain) -> SwiftStdlibOsFilter {
    let (default_os_min, default_conc_min) = match tc.platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator | ApplePlatform::TvOs => {
            ((12, 2, 0), (15, 0, 0))
        }
        ApplePlatform::MacOs => ((10, 14, 4), (12, 0, 0)),
        ApplePlatform::WatchOs => ((5, 2, 0), (8, 0, 0)),
        ApplePlatform::VisionOs => ((1, 0, 0), (1, 0, 0)),
    };
    let manifest = &tc.sdk_manifest;
    let os_runtime_min = manifest
        .swift_os_runtime_min_target
        .as_deref()
        .and_then(parse_os_version_strict)
        .unwrap_or(default_os_min);
    let conc_min = manifest
        .swift_concurrency_min_target
        .as_deref()
        .and_then(parse_os_version_strict)
        .unwrap_or(default_conc_min);
    let mut not_needed_starting_in = BTreeMap::from([
        ("libswift_Concurrency.dylib".to_string(), conc_min),
        ("libswiftCompatibilitySpan.dylib".to_string(), (26, 0, 0)),
    ]);
    for (lib, ver_str) in &manifest.swift_compat_not_needed_starting_in {
        if let Some(v) = parse_os_version_strict(ver_str) {
            not_needed_starting_in.insert(lib.clone(), v);
        }
    }
    SwiftStdlibOsFilter {
        sdk_platform_name: tc.sdk_target().sdk_platform_name(),
        os_runtime_min,
        not_needed_starting_in,
    }
}

fn is_swift_back_deploy_dir(src_path: &Path, sdk_platform_name: &str) -> bool {
    let Some(plat_dir) = src_path.parent() else {
        return false;
    };
    if !plat_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|p| p.eq_ignore_ascii_case(sdk_platform_name))
    {
        return false;
    }
    plat_dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .is_some_and(|dir| {
            dir.strip_prefix("swift-")
                .is_some_and(|ver| ver != "5.0" && parse_os_version_strict(ver).is_some())
        })
}

fn should_embed_swift_stdlib_dylib(
    src_path: &Path,
    dylib_name: &str,
    deployment_target: &str,
    filter: &SwiftStdlibOsFilter,
) -> bool {
    let Some(target_ver) = parse_os_version_strict(deployment_target) else {
        return true;
    };
    if let Some(&cutoff) = filter.not_needed_starting_in.get(dylib_name) {
        return target_ver < cutoff;
    }
    if is_swift_back_deploy_dir(src_path, filter.sdk_platform_name) {
        true
    } else {
        target_ver < filter.os_runtime_min
    }
}

fn macho_references_rpath_libswift(path: &Path) -> bool {
    match xcloom_core::macho::parse_macho_dylib_loads(path) {
        Ok(loads) => loads.iter().any(|l| l.path.starts_with("@rpath/libswift")),
        Err(_) => false,
    }
}

fn collect_non_stdlib_macho_binaries(
    dir: &Path,
    depth: usize,
    skip_files: &BTreeSet<PathBuf>,
    out_bins: &mut Vec<PathBuf>,
    any_rpath_libswift: &mut bool,
) {
    if depth > 7 {
        return;
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if skip_files.contains(&p) {
            continue;
        }
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if p.file_name().and_then(|s| s.to_str()) == Some("_CodeSignature") {
                continue;
            }
            collect_non_stdlib_macho_binaries(
                &p,
                depth + 1,
                skip_files,
                out_bins,
                any_rpath_libswift,
            );
        } else if meta.is_file() {
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            let is_candidate =
                ext.eq_ignore_ascii_case("dylib") || (ext.is_empty() && meta.len() >= 32);
            if is_candidate && xcloom_core::macho::is_macho_or_fat_file(&p) {
                if !*any_rpath_libswift && macho_references_rpath_libswift(&p) {
                    *any_rpath_libswift = true;
                }
                out_bins.push(p);
            }
        }
    }
}

/// Discover and copy required back-deployed Swift stdlib/compatibility dylibs (such as
/// `libswiftCompatibilitySpan.dylib` or `libswift_Concurrency.dylib`) into `frameworks_dir`
/// via Xcode's `swift-stdlib-tool`. Passes only non-stdlib Mach-O binaries via `--scan-executable`
/// (never mutating the bundle tree during scan) so removed Swift consumers prune obsolete dylibs
/// without self-triggering or risking leaked temp directories inside the bundle.
pub(in crate::direct_macos) fn embed_swift_stdlib_dylibs(
    spec: &SwiftStdlibEmbedSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
    embedded_digests: &mut BTreeMap<String, String>,
    unsigned_nested_items: &mut Vec<PathBuf>,
) -> Result<bool> {
    if !spec.exec_path.is_file() {
        return Ok(false);
    }
    let prefix = format!("{}/", spec.frameworks_key_prefix);
    let prev_stdlib_files: BTreeMap<String, PathBuf> = spec
        .prev_digests
        .iter()
        .filter(|(k, v)| k.starts_with(&prefix) && v.starts_with(SWIFT_STDLIB_DIGEST_PREFIX))
        .filter_map(|(k, _)| {
            let fname = k.strip_prefix(&prefix)?;
            crate::spm_graph::validate_single_path_component(fname, "previous Swift stdlib dylib")
                .ok()?;
            Some((fname.to_string(), spec.frameworks_dir.join(fname)))
        })
        .collect();
    let skip_paths: BTreeSet<PathBuf> = prev_stdlib_files.values().cloned().collect();

    let mut nested_machos: Vec<PathBuf> = Vec::new();
    let mut nested_has_rpath_libswift = false;
    for folder in spec.scan_folders {
        if folder.is_dir() {
            collect_non_stdlib_macho_binaries(
                folder,
                0,
                &skip_paths,
                &mut nested_machos,
                &mut nested_has_rpath_libswift,
            );
        }
    }

    let needs_scan = spec.always_embed
        || macho_references_rpath_libswift(spec.exec_path)
        || nested_has_rpath_libswift;
    if !needs_scan {
        let mut removed = false;
        for path in prev_stdlib_files.values() {
            if fs::symlink_metadata(path).is_ok() && fs::remove_file(path).is_ok() {
                removed = true;
            }
        }
        return Ok(removed);
    }
    let tool = resolve_swift_stdlib_tool_bin(ctx.tc).ok_or_else(|| {
        anyhow::anyhow!(
            "binary references @rpath/libswift*.dylib (or ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES=YES), but swift-stdlib-tool was not found under {}",
            ctx.tc.developer_dir.display()
        )
    })?;

    let mut cmd = std::process::Command::new(&tool);
    cmd.args([
        "--print",
        "--platform",
        ctx.tc.sdk_target().sdk_platform_name(),
    ])
    .arg("--scan-executable")
    .arg(spec.exec_path);
    for bin in &nested_machos {
        cmd.arg("--scan-executable").arg(bin);
    }
    cmd.env("DEVELOPER_DIR", &ctx.tc.developer_dir);
    let out = xcloom_core::process_guard::output_within(
        cmd,
        std::time::Duration::from_secs(60),
        true,
        "swift-stdlib-tool",
    )?;
    if !out.status.success() {
        anyhow::bail!(
            "swift-stdlib-tool --print failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let os_filter = swift_stdlib_os_filter_from_manifest(ctx.tc);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut changed = false;
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let src = PathBuf::from(trimmed);
        let fname = match src.file_name().and_then(|s| s.to_str()) {
            Some(n)
                if n.ends_with(".dylib")
                    && crate::spm_graph::validate_single_path_component(
                        n,
                        "Swift stdlib dylib",
                    )
                    .is_ok() =>
            {
                n.to_string()
            }
            _ => continue,
        };
        if !should_embed_swift_stdlib_dylib(&src, &fname, spec.deployment_target, &os_filter) {
            continue;
        }
        if !src.is_file() || !seen_names.insert(fname.clone()) {
            continue;
        }
        let key_name = format!("{}/{fname}", spec.frameworks_key_prefix);
        if embedded_digests.contains_key(&key_name) {
            continue;
        }
        let real_src =
            fs::canonicalize(&src).with_context(|| format!("canonicalizing {}", src.display()))?;
        let (len, dig) = ctx.stat_cache.hash_file(&real_src)?;
        let digest = format!("{SWIFT_STDLIB_DIGEST_PREFIX}{len}:{}", hex::encode(dig));
        let dst = spec.frameworks_dir.join(&fname);
        let sig_ok = !spec.code_sign
            || (spec.prev_signed
                && xcloom_core::macho::extract_macho_superblob_metadata(&dst)
                    .ok()
                    .flatten()
                    .is_some());
        if spec.prev_digests.get(&key_name).map(String::as_str) != Some(digest.as_str())
            || !dst.is_file()
            || !sig_ok
        {
            fs::create_dir_all(spec.frameworks_dir)?;
            if fs::symlink_metadata(&dst).is_ok() {
                fs::remove_file(&dst)?;
            }
            clone_or_copy_entry(&real_src, &dst)?;
            ensure_tree_owner_writable(&dst);
            unsigned_nested_items.push(dst);
            changed = true;
        }
        embedded_digests.insert(key_name, digest);
    }
    for (fname, path) in &prev_stdlib_files {
        if !seen_names.contains(fname)
            && fs::symlink_metadata(path).is_ok()
            && fs::remove_file(path).is_ok()
        {
            changed = true;
        }
    }
    Ok(changed)
}

/// Validate a dotted numeric OS version read from a framework `Info.plist` (e.g. `"100.0"`,
/// `"15.0"`, `"12.0"`, `"13.4.1"`).
fn is_valid_triple_os_version(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 32 {
        return false;
    }
    let mut count = 0usize;
    for part in raw.split('.') {
        count += 1;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    (1..=3).contains(&count)
}

/// Replace the OS version embedded in an Apple LLVM target triple
/// (`arm64-apple-ios17.0-simulator` + `"100.0"` -> `"arm64-apple-ios100.0-simulator"`).
/// Returns `triple` unchanged when `min_os` is invalid or `triple` has fewer than 3 components.
pub(in crate::direct_macos) fn replace_triple_os_version(triple: &str, min_os: &str) -> String {
    let ver = min_os.trim();
    if !is_valid_triple_os_version(ver) {
        return triple.to_string();
    }
    let mut parts: Vec<String> = triple.split('-').map(str::to_string).collect();
    if parts.len() < 3 {
        return triple.to_string();
    }
    let os_part = &parts[2];
    let os_prefix_len = os_part
        .bytes()
        .position(|b| b.is_ascii_digit())
        .unwrap_or(os_part.len());
    let os_prefix = &os_part[..os_prefix_len];
    if os_prefix.is_empty() {
        return triple.to_string();
    }
    parts[2] = format!("{os_prefix}{ver}");
    parts.join("-")
}

/// Resolve the LLVM target triple Xcode uses when synthesizing a stub Mach-O binary for a
/// codeless static `.framework` inside an `.xcframework` (`SWBCore.FileCopyTaskActionContext`
/// `stubCommandLine`): read the framework's `Info.plist` minimum OS key (`MinimumOSVersion` on
/// iOS/tvOS/watchOS/visionOS/Catalyst, `LSMinimumSystemVersion` on macOS,
/// `OSMinimumDriverKitVersion` on DriverKit) and substitute that version into `host_triple`.
/// Falls back to `host_triple` when the framework `Info.plist` omits or invalidates the key.
pub(in crate::direct_macos) fn codeless_framework_stub_triple(
    framework_dir: &Path,
    host_triple: &str,
) -> String {
    let info_path = [
        framework_dir.join("Info.plist"),
        framework_dir.join("Versions/Current/Resources/Info.plist"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    let Some(info_path) = info_path else {
        return host_triple.to_string();
    };
    let Ok((dict, _)) = xcloom_core::plist_ext::read_plist_preserving_format(&info_path) else {
        return host_triple.to_string();
    };
    // Xcode 27.2 (`SWBCore.FileCopyTaskActionContext.stubCommandLine`) resolves the stub platform
    // via `CFBundleSupportedPlatforms` in the framework's `Info.plist`; when that key is absent or
    // empty, Xcode falls back to the host target's platform and deployment target.
    let has_supported_platform = dict
        .get("CFBundleSupportedPlatforms")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|item| item.as_string().is_some_and(|s| !s.is_empty()))
        });
    if !has_supported_platform {
        return host_triple.to_string();
    }
    let parts: Vec<&str> = host_triple.split('-').collect();
    let os_part = parts.get(2).copied().unwrap_or("");
    let is_macabi = parts
        .get(3)
        .is_some_and(|env| env.eq_ignore_ascii_case("macabi"));
    let plist_key = if os_part.starts_with("driverkit") {
        "OSMinimumDriverKitVersion"
    } else if (os_part.starts_with("macos") || os_part.starts_with("macosx")) && !is_macabi {
        "LSMinimumSystemVersion"
    } else {
        "MinimumOSVersion"
    };
    let Some(min_os) = dict.get(plist_key).and_then(|v| v.as_string()) else {
        return host_triple.to_string();
    };
    replace_triple_os_version(host_triple, min_os)
}

/// Compile and CAS-cache a codeless dynamic Mach-O stub binary for an embedded static-framework
/// `.xcframework`, matching Xcode's `Injecting stub binary into codeless framework` build step.
pub(in crate::direct_macos) fn compile_codeless_framework_stub_cached(
    fw_name: &str,
    triple: &str,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(String, PathBuf)> {
    crate::spm_graph::validate_single_path_component(fw_name, "codeless framework stub name")?;
    let tc = ctx.tc;
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-codeless-fw-stub-v2\0");
    h.update(fw_name.as_bytes());
    h.update(b"\0");
    h.update(triple.as_bytes());
    h.update(b"\0");
    h.update(tc.clang_version.as_bytes());
    h.update(b"\0");
    h.update(tc.sdk_build_version.as_bytes());
    let key = hex::encode(h.finalize());
    let cas_bin = ctx
        .cache_dir
        .join("codeless-fw-stub")
        .join(&key)
        .join(fw_name);
    if cas_hit_file(&cas_bin) {
        ctx.counters.hit();
        return Ok((key, cas_bin));
    }
    ctx.counters.miss_link("codeless framework stub");
    let stage = ctx.cache_dir.join("codeless-fw-stub").join(format!(
        ".work-{}-{}",
        std::process::id(),
        NEXT_STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    fs::create_dir_all(&stage)?;
    let obj_path = stage.join("stub.o");
    let out_bin = stage.join(fw_name);
    let sdk = tc.sdk_path.display().to_string();
    let obj_s = obj_path.display().to_string();
    let out_s = out_bin.display().to_string();
    let install_name = format!("@rpath/{fw_name}.framework/{fw_name}");
    let c_args: Vec<String> = [
        "-isysroot",
        &sdk,
        "-x",
        "c",
        "-c",
        "/dev/null",
        "-target",
        triple,
        "-o",
        &obj_s,
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let ld_args: Vec<String> = [
        "-isysroot",
        &sdk,
        "-dynamiclib",
        "-Xlinker",
        "-reproducible",
        "-Xlinker",
        "-adhoc_codesign",
        "-target",
        triple,
        "-install_name",
        &install_name,
        "-o",
        &out_s,
        &obj_s,
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let compile_res = (|| -> Result<()> {
        run_direct_tool_ctx(&tc.clang_bin, &c_args, None, ctx, "clang codeless stub .o")?;
        run_direct_tool_ctx(
            &tc.clang_bin,
            &ld_args,
            None,
            ctx,
            "clang codeless stub dylib",
        )?;
        set_exec_permissions(&out_bin)?;
        atomic_commit_file_to_cas(&out_bin, &cas_bin, PublishMeta::default())?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&stage);
    compile_res?;
    Ok((key, cas_bin))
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
