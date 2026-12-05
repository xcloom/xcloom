//! Layer 2 — Per-Target Hybrid Delegation (`xcodebuild -target <ExoticTarget>`).
//!
//! When a non-app dependency target still contains an exotic unsupported build rule after Layer 1
//! native rules have been applied, Direct Engine does not reject the entire project. Instead, on
//! trusted builds (`allow_run_scripts == true`), ONLY that single dependency target is delegated
//! to an isolated `xcodebuild -target <Target> -derivedDataPath <isolated>` invocation, its
//! produced `.framework`/`.appex`/`.bundle`/`.a`/`.dylib` + `.swiftmodule` + headers are cached in
//! Direct CAS by input digest, and the main app + all other targets still build 100% natively on
//! Direct Engine. Every delegated target name is recorded honestly in
//! `MacosDirectBuildResult.delegated_targets`.

use super::*;
use crate::pbxproj_build::{display_rel, PbxProject, ResolvedPbxTarget};
use crate::unsupported::UnsupportedInput;
use anyhow::{bail, Context, Result};
use quick_xml::escape::escape;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;

const HYBRID_DELEGATE_CACHE_SUBDIR: &str = "hybrid-delegate-v3";

/// Deterministic, collision-free per-target work directory name keyed by `target.id`
/// (with a sanitized `module_name` prefix for debuggability) so two targets sharing a
/// `PRODUCT_MODULE_NAME` never overwrite each other's materialized delegation outputs.
pub(super) fn delegated_target_work_dir_name(target: &ResolvedPbxTarget) -> String {
    let prefix: String = target
        .module_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    let prefix = if prefix.is_empty() {
        "target".to_string()
    } else {
        prefix
    };
    let id_hash = hex::encode(&Sha256::digest(target.id.as_bytes())[..6]);
    format!("{prefix}-{id_hash}")
}

fn hash_local_spm_package_tree(
    pkg_dir: &Path,
    source_root: &Path,
    stat_cache: &StatHashCache,
    h: &mut Sha256,
) -> Result<()> {
    fn walk(root: &Path, dir: &Path, depth: usize, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
        if depth > 16 || !dir.is_dir() {
            return Ok(());
        }
        let mut children: Vec<PathBuf> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') || matches!(name, "build" | "DerivedData") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(root, &child, depth + 1, out)?;
            } else if meta.is_file() {
                let rel = child
                    .strip_prefix(root)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| name.to_string());
                out.push((rel, child));
            }
        }
        Ok(())
    }

    h.update(b"LOCAL_SPM_PKG\0");
    h.update(display_rel(pkg_dir, source_root).as_bytes());
    h.update(b"\0");
    let mut files = Vec::new();
    walk(pkg_dir, pkg_dir, 0, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    for (rel, path) in files {
        h.update(rel.as_bytes());
        h.update(b"\0");
        let (len, dig) = stat_cache.hash_file(&path)?;
        h.update(len.to_le_bytes());
        h.update(dig);
    }
    Ok(())
}

/// What Layer 2 delegation makes of a build graph's unsupported inputs: the dependency targets
/// handed to `xcodebuild -target`, and the inputs nothing absorbs (the build falls back on the
/// first of them). Build, archive and test planning all come through [`plan_hybrid_delegation`].
#[derive(Debug, Default)]
pub(super) struct DelegationPlan {
    pub(super) delegated_ids: BTreeSet<String>,
    pub(super) remaining: Vec<UnsupportedInput>,
}

/// Delegate every target that carries an issue when all of them are delegatable (see
/// [`find_delegatable_dep_targets`]); otherwise delegate nothing and keep every issue.
pub(super) fn plan_hybrid_delegation(
    assembled: &[&ResolvedPbxTarget],
    build_order: &[&ResolvedPbxTarget],
    issues: Vec<UnsupportedInput>,
    allow_delegation: bool,
) -> DelegationPlan {
    match find_delegatable_dep_targets(assembled, build_order, &issues, allow_delegation) {
        Some(delegated_ids) => DelegationPlan {
            delegated_ids,
            remaining: Vec::new(),
        },
        None => DelegationPlan {
            delegated_ids: BTreeSet::new(),
            remaining: issues,
        },
    }
}

/// Determine whether every remaining unsupported input in `remaining_issues` belongs exclusively
/// to delegatable dependency targets: targets of `build_order` that are not in `assembled` (the
/// app being built, or a test bundle and its host app, which the engine itself assembles).
///
/// Returns `Some(delegated_target_ids)` when Layer 2 hybrid delegation can isolate all remaining
/// issues without whole-project fallback, or `None` when a project-level / assembled-target /
/// untrusted issue still requires whole-project fallback.
pub(super) fn find_delegatable_dep_targets(
    assembled: &[&ResolvedPbxTarget],
    build_order: &[&ResolvedPbxTarget],
    remaining_issues: &[UnsupportedInput],
    allow_run_scripts: bool,
) -> Option<BTreeSet<String>> {
    if !allow_run_scripts || remaining_issues.is_empty() {
        return None;
    }

    let targets_by_name: BTreeMap<&str, &ResolvedPbxTarget> =
        build_order.iter().map(|t| (t.name.as_str(), *t)).collect();
    let mut delegated_ids: BTreeSet<String> = BTreeSet::new();

    for issue in remaining_issues {
        // Hard non-delegatable categories.
        if matches!(
            issue.category.as_str(),
            "remote-swift-package" | "main-target"
        ) {
            return None;
        }
        // Project-level issues (`target: None`) cannot be isolated to a single dependency target.
        let tname = issue.target.as_deref()?;
        if assembled.iter().any(|a| a.name == tname) {
            return None;
        }
        let target = targets_by_name.get(tname).copied()?;
        if assembled.iter().any(|a| a.id == target.id) {
            return None;
        }
        // Only delegate dependency targets that live inside a real `.xcodeproj` (not XcodeGen-only).
        delegated_ids.insert(target.id.clone());
    }

    (!delegated_ids.is_empty()).then_some(delegated_ids)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DelegatedTargetCasManifest {
    target_name: String,
    module_name: String,
    product_name: String,
    product_type: String,
    bundle_digest: String,
    link_rel: Option<String>,
    swiftmodule_dir_rel: Option<String>,
    compile_framework_dir_rel: Option<String>,
    framework_bundle_rel: Option<String>,
    appex_bundle_rel: Option<String>,
    resource_bundle_rel: Option<String>,
    public_header_dir_rels: Vec<String>,
}

fn sdk_name_for_xcodebuild(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::IosSimulator => "iphonesimulator",
        ApplePlatform::Ios => "iphoneos",
        ApplePlatform::MacOs => "macosx",
        ApplePlatform::WatchOs => "watchos",
        ApplePlatform::TvOs => "appletvos",
        ApplePlatform::VisionOs => "xros",
    }
}

/// Compute a deterministic worktree-independent CAS key for a delegated dependency target.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_hybrid_delegate_cache_key(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    configuration: &str,
    arch: &str,
    min_os: &str,
    extra_build_settings: &BTreeMap<String, String>,
    script_env: &BTreeMap<String, String>,
    workspace_path: Option<&Path>,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"xcloom-hybrid-delegate-v3\0");
    h.update(ctx.tc.xcode_product_build.as_bytes());
    h.update(b"\0");
    h.update(ctx.tc.sdk_build_version.as_bytes());
    h.update(b"\0");
    h.update(ctx.tc.platform.as_str().as_bytes());
    h.update(b"\0");
    h.update(configuration.as_bytes());
    h.update(b"\0");
    h.update(arch.as_bytes());
    h.update(b"\0");
    h.update(min_os.as_bytes());
    h.update(b"\0");
    h.update(target.name.as_bytes());
    h.update(b"\0");
    h.update(target.product_type.as_bytes());
    h.update(b"\0");
    if let Some(cp_dig) = ctx.cocoapods_state_digest {
        h.update(b"CP\0");
        h.update(cp_dig);
    }
    if proj.pbxproj_path.is_file() {
        let (len, dig) = ctx.stat_cache.hash_file(&proj.pbxproj_path)?;
        h.update(b"PBX\0");
        h.update(len.to_le_bytes());
        h.update(dig);
    }
    if let Some(ws) = workspace_path {
        let ws_data = ws.join("contents.xcworkspacedata");
        if ws_data.is_file() {
            let (len, dig) = ctx.stat_cache.hash_file(&ws_data)?;
            h.update(b"WS\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
    }
    h.update(b"SETTINGS\0");
    for (k, v) in &target.build_settings {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    h.update(b"EXTRA_SETTINGS\0");
    for (k, v) in extra_build_settings {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    h.update(b"SCRIPT_ENV\0");
    for (k, v) in script_env {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }

    // Hash all `.xcconfig` files under `proj.source_root`.
    let mut xcconfigs = Vec::new();
    super::preflight::collect_xcconfig_files(&proj.source_root, 0, &mut xcconfigs);
    xcconfigs.sort();
    xcconfigs.dedup();
    h.update(b"XCCONFIGS\0");
    for xc in &xcconfigs {
        if let Ok((len, dig)) = ctx.stat_cache.hash_file(xc) {
            h.update(display_rel(xc, &proj.source_root).as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(dig);
        }
    }

    // Hash header search directory contents (headers & modulemaps).
    let mut sorted_hdr_dirs = target.header_search_dirs.clone();
    sorted_hdr_dirs.sort();
    sorted_hdr_dirs.dedup();
    h.update(b"HDR_DIRS\0");
    for hd in &sorted_hdr_dirs {
        h.update(display_rel(hd, &proj.source_root).as_bytes());
        h.update(b"\0");
        if hd.is_dir() {
            let dig = {
                let mut guard = ctx.hdr_dir_cache.lock().unwrap();
                if let Some(d) = guard.get(hd) {
                    *d
                } else {
                    let d = ctx.stat_cache.hash_dir_headers(hd);
                    guard.insert(hd.clone(), d);
                    d
                }
            };
            h.update(dig);
        }
    }

    // Hash SwiftPM product dependencies (names, package hints, full local package sources,
    // and Package.resolved).
    let mut local_spm_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    h.update(b"SPM_PRODS\0");
    for sp in &target.swift_package_products {
        h.update(sp.product_name.as_bytes());
        h.update(b"\0");
        if let Some(ref ident) = sp.package_identity {
            h.update(ident.as_bytes());
        }
        h.update(b"\0");
        if let Some(ref url) = sp.remote_url {
            h.update(url.as_bytes());
        }
        h.update(b"\0");
        if let Some(ref pdir) = sp.package_dir {
            h.update(display_rel(pdir, &proj.source_root).as_bytes());
            h.update(b"\0");
            if pdir.is_dir() {
                local_spm_dirs.insert(pdir.clone());
            }
        }
    }
    if !target.swift_package_products.is_empty() {
        for lp in &proj.local_spm_packages {
            if lp.is_dir() {
                local_spm_dirs.insert(lp.clone());
            }
        }
    }
    for pdir in &local_spm_dirs {
        hash_local_spm_package_tree(pdir, &proj.source_root, ctx.stat_cache, &mut h)?;
    }
    if !target.swift_package_products.is_empty() {
        for cand in [
            proj.source_root.join("Package.resolved"),
            proj.pbxproj_path
                .parent()
                .map(|p| p.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved"))
                .unwrap_or_default(),
            workspace_path
                .map(|w| w.join("xcshareddata/swiftpm/Package.resolved"))
                .unwrap_or_default(),
        ] {
            if cand.is_file()
                && let Ok((len, dig)) = ctx.stat_cache.hash_file(&cand)
            {
                h.update(b"PKG_RESOLVED\0");
                h.update(len.to_le_bytes());
                h.update(dig);
            }
        }
    }

    let mut input_paths: Vec<PathBuf> = Vec::new();
    for s in &target.sources {
        input_paths.push(s.path.clone());
    }
    for r in &target.resources {
        let p = match r {
            crate::pbxproj_build::PbxResourceItem::XcStrings(p)
            | crate::pbxproj_build::PbxResourceItem::XcAssets(p)
            | crate::pbxproj_build::PbxResourceItem::BundleFile(p)
            | crate::pbxproj_build::PbxResourceItem::LocalizedFile { path: p, .. } => p,
        };
        input_paths.push(p.clone());
    }
    input_paths.extend(target.public_headers.iter().cloned());
    input_paths.extend(target.private_headers.iter().cloned());
    input_paths.extend(target.project_headers.iter().cloned());
    input_paths.extend(target.interface_builder_files.iter().cloned());
    input_paths.extend(target.metal_sources.iter().cloned());
    input_paths.extend(target.icon_bundles.iter().cloned());
    input_paths.extend(target.core_data_models.iter().cloned());
    input_paths.extend(target.core_data_mapping_models.iter().cloned());
    input_paths.extend(target.intent_definitions.iter().cloned());
    input_paths.extend(target.ml_models.iter().cloned());
    input_paths.extend(target.scn_assets.iter().cloned());
    input_paths.extend(target.sprite_atlases.iter().cloned());
    input_paths.extend(target.extra_build_rule_inputs.iter().cloned());
    input_paths.extend(target.xcframeworks.iter().cloned());
    if let Some(ref p) = target.infoplist_file {
        input_paths.push(p.clone());
    }
    if let Some(ref p) = target.bridging_header {
        input_paths.push(p.clone());
    }
    if let Some(ref p) = target.prefix_header {
        input_paths.push(p.clone());
    }
    if let Some(ref p) = target.modulemap_file {
        input_paths.push(p.clone());
    }
    input_paths.sort();
    input_paths.dedup();

    for p in &input_paths {
        let rel = display_rel(p, &proj.source_root);
        h.update(rel.as_bytes());
        h.update(b"\0");
        if p.is_file() {
            let (len, dig) = ctx.stat_cache.hash_file(p)?;
            h.update(len.to_le_bytes());
            h.update(dig);
        } else if p.is_dir() {
            let mut entries = Vec::new();
            collect_dir_files_sorted(p, "", &mut entries)?;
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (sub_rel, sub_p) in entries {
                h.update(sub_rel.as_bytes());
                h.update(b"\0");
                let (len, dig) = ctx.stat_cache.hash_file(&sub_p)?;
                h.update(len.to_le_bytes());
                h.update(dig);
            }
        }
    }

    for dep_id in &target.dependency_target_ids {
        if let Some(dep) = built_deps.get(dep_id) {
            h.update(b"DEP\0");
            h.update(dep.module_name.as_bytes());
            h.update(b"=");
            h.update(dep.bundle_digest.as_bytes());
            h.update(b"\0");
            if let Some(abi_dig) = dep.swiftmodule_abi_digest {
                h.update(b"ABI\0");
                h.update(abi_dig);
            } else {
                h.update(b"NOABI\0");
            }
            if let Some(ref lp) = dep.link_path
                && lp.is_file()
            {
                let (len, dig) = ctx.stat_cache.hash_file(lp)?;
                h.update(b"LINK\0");
                h.update(len.to_le_bytes());
                h.update(dig);
            }
        }
    }

    Ok(hex::encode(h.finalize()))
}

fn resolve_delegate_workspace_path(opts: &MacosDirectBuildOptions) -> Option<PathBuf> {
    if opts.project_path.extension().and_then(|s| s.to_str()) == Some("xcworkspace")
        && opts.project_path.is_dir()
    {
        return Some(opts.project_path.clone());
    }
    if let Ok((crate::pbxproj_build::LinuxProjectKind::XcWorkspace, p)) =
        crate::pbxproj_build::detect_project_kind(&opts.project_path, opts.project_kind)
    {
        return Some(p);
    }
    None
}

fn synthesize_delegate_workspace(
    workspace_path: Option<&Path>,
    owning_xcodeproj: &Path,
    target_name: &str,
    stage_dir: &Path,
) -> Result<PathBuf> {
    let stage_ws = stage_dir.join("Delegate.xcworkspace");
    let scheme_dir = stage_ws.join("xcshareddata/xcschemes");
    fs::create_dir_all(&scheme_dir)?;
    let mut refs_xml = String::new();
    let mut seen_projs = BTreeSet::new();
    if let Some(ws) = workspace_path
        && let Ok(parsed_ws) = crate::xcworkspace::parse_xcworkspace(ws)
    {
        for proj_p in parsed_ws.projects {
            let abs = fs::canonicalize(&proj_p).unwrap_or(proj_p);
            if seen_projs.insert(abs.clone()) {
                let abs_esc = escape(abs.display().to_string());
                refs_xml.push_str(&format!(
                    "   <FileRef location = \"absolute:{abs_esc}\"></FileRef>\n"
                ));
            }
        }
    }
    let own_abs =
        fs::canonicalize(owning_xcodeproj).unwrap_or_else(|_| owning_xcodeproj.to_path_buf());
    if seen_projs.insert(own_abs.clone()) {
        let own_esc = escape(own_abs.display().to_string());
        refs_xml.push_str(&format!(
            "   <FileRef location = \"absolute:{own_esc}\"></FileRef>\n"
        ));
    }
    fs::write(
        stage_ws.join("contents.xcworkspacedata"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Workspace version = \"1.0\">\n{refs_xml}</Workspace>\n"
        ),
    )?;
    let proj_ref = escape(format!("absolute:{}", own_abs.display()));
    let target_esc = escape(target_name);
    fs::write(
        scheme_dir.join(format!("{target_name}.xcscheme")),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "NO" buildForRunning = "YES" buildForProfiling = "NO" buildForArchiving = "NO" buildForAnalyzing = "NO">
            <BuildableReference BuildableIdentifier = "primary" BlueprintName = "{target_esc}" ReferencedContainer = "{proj_ref}"/>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>
"#
        ),
    )?;
    Ok(stage_ws)
}

#[allow(clippy::too_many_arguments)]
fn build_xcodebuild_delegate_args(
    workspace_path: Option<&Path>,
    owning_xcodeproj: &Path,
    target_name: &str,
    configuration: &str,
    sdk_name: &str,
    iso_dd: &Path,
    arch: &str,
    stage_dir: &Path,
    cloned_source_packages_dir: Option<&Path>,
    extra_build_settings: &BTreeMap<String, String>,
) -> Result<Vec<String>> {
    // Modern `xcodebuild` rejects `-derivedDataPath` combined with `-target` (exit 64:
    // "The flag -scheme, -testProductsPath, or -xctestrun is required when specifying
    // -derivedDataPath"). Always invoke via `-scheme` — using an existing shared `.xcscheme` when
    // present, or a clean staging `Delegate.xcworkspace` + `.xcscheme` under `stage_dir` so the
    // source repo is never mutated.
    let mut args = Vec::new();
    let existing_proj_scheme = owning_xcodeproj
        .join("xcshareddata/xcschemes")
        .join(format!("{target_name}.xcscheme"))
        .is_file();
    if let Some(ws) = workspace_path {
        let existing_ws_scheme = ws
            .join("xcshareddata/xcschemes")
            .join(format!("{target_name}.xcscheme"))
            .is_file()
            || existing_proj_scheme;
        let effective_ws = if existing_ws_scheme {
            ws.to_path_buf()
        } else {
            synthesize_delegate_workspace(Some(ws), owning_xcodeproj, target_name, stage_dir)?
        };
        args.push("-workspace".to_string());
        args.push(effective_ws.display().to_string());
        args.push("-scheme".to_string());
        args.push(target_name.to_string());
    } else if existing_proj_scheme {
        args.push("-project".to_string());
        args.push(owning_xcodeproj.display().to_string());
        args.push("-scheme".to_string());
        args.push(target_name.to_string());
    } else {
        let stage_ws =
            synthesize_delegate_workspace(None, owning_xcodeproj, target_name, stage_dir)?;
        args.push("-workspace".to_string());
        args.push(stage_ws.display().to_string());
        args.push("-scheme".to_string());
        args.push(target_name.to_string());
    }
    args.extend([
        "-configuration".to_string(),
        configuration.to_string(),
        "-sdk".to_string(),
        sdk_name.to_string(),
        "-derivedDataPath".to_string(),
        iso_dd.display().to_string(),
    ]);
    if let Some(sp_dir) = cloned_source_packages_dir.filter(|p| p.is_dir()) {
        args.push("-clonedSourcePackagesDirPath".to_string());
        args.push(sp_dir.display().to_string());
    }
    for (k, v) in extra_build_settings {
        let key = k.trim();
        if key.is_empty()
            || matches!(
                key,
                "ARCHS" | "ONLY_ACTIVE_ARCH" | "CODE_SIGNING_ALLOWED" | "CODE_SIGNING_REQUIRED"
            )
        {
            continue;
        }
        args.push(format!("{key}={v}"));
    }
    args.extend([
        format!("ARCHS={arch}"),
        "ONLY_ACTIVE_ARCH=YES".to_string(),
        "CODE_SIGNING_ALLOWED=NO".to_string(),
        "CODE_SIGNING_REQUIRED=NO".to_string(),
        "build".to_string(),
    ]);
    Ok(args)
}

fn resolve_target_owning_xcodeproj(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
) -> Result<PathBuf> {
    if let Some(raw) = target
        .build_settings
        .get("PROJECT_FILE_PATH")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let p = PathBuf::from(raw.trim());
        if p.is_dir() && p.join("project.pbxproj").is_file() {
            return Ok(p);
        }
    }
    if let Some(parent) = proj.pbxproj_path.parent()
        && parent.extension().and_then(|s| s.to_str()) == Some("xcodeproj")
    {
        return Ok(parent.to_path_buf());
    }
    bail!(
        "unable to resolve owning .xcodeproj for delegated target '{}'",
        target.name
    )
}

fn materialize_delegated_from_cas(
    cas_dir: &Path,
    manifest: &DelegatedTargetCasManifest,
    target: &ResolvedPbxTarget,
    out_dir: &Path,
) -> Result<BuiltDirectTarget> {
    if out_dir.exists() {
        let _ = fs::remove_dir_all(out_dir);
    }
    fs::create_dir_all(out_dir)?;
    let cas_artifacts = cas_dir.join("artifacts");
    let dst_artifacts = out_dir.join("artifacts");
    if cas_hit_dir(&cas_artifacts) {
        clone_or_copy_entry(&cas_artifacts, &dst_artifacts)?;
    }

    let resolve_opt =
        |rel: &Option<String>| -> Option<PathBuf> { rel.as_ref().map(|r| dst_artifacts.join(r)) };

    Ok(BuiltDirectTarget {
        module_name: manifest.module_name.clone(),
        product_name: manifest.product_name.clone(),
        bundle_id: target.bundle_id.clone(),
        short_version: target.marketing_version.clone(),
        product_type: manifest.product_type.clone(),
        link_path: resolve_opt(&manifest.link_rel),
        unstripped_macho_path: resolve_opt(&manifest.link_rel),
        swiftmodule_dir: resolve_opt(&manifest.swiftmodule_dir_rel),
        swiftmodule_abi_digest: None,
        swiftmodule_abi_pruned: false,
        swift_recompiled_this_build: true,
        dynamic_export_digest: None,
        is_mergeable: false,
        public_header_dirs: manifest
            .public_header_dir_rels
            .iter()
            .map(|r| dst_artifacts.join(r))
            .collect(),
        compile_framework_dir: resolve_opt(&manifest.compile_framework_dir_rel),
        modulemap_path: None,
        framework_bundle: resolve_opt(&manifest.framework_bundle_rel),
        appex_bundle: resolve_opt(&manifest.appex_bundle_rel),
        resource_bundle: resolve_opt(&manifest.resource_bundle_rel),
        bundle_digest: manifest.bundle_digest.clone(),
        explicit_entitlements: None,
        resolved_xcframeworks: Vec::new(),
        has_cxx: false,
        pre_signed: false,
        embedded_profile_bundle_id: None,
        hot_entry: None,
    })
}

/// Delegate a single exotic non-app dependency target to an isolated `xcodebuild -target` build,
/// caching its produced artifacts in Direct CAS by content digest.
#[allow(clippy::too_many_arguments)]
pub(super) fn delegate_target_via_xcodebuild_cached(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    opts: &MacosDirectBuildOptions,
    repo_min_dt: Option<&str>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(BuiltDirectTarget, MacosDirectPhaseTimingsMs)> {
    let t0 = Instant::now();
    let mut timings = MacosDirectPhaseTimingsMs::default();
    let arch = macos_direct_target_arch(ctx.tc.platform, &opts.extra_build_settings);
    let min_os = resolve_target_min_os(target, ctx.tc, repo_min_dt)?;
    let workspace_path = resolve_delegate_workspace_path(opts);
    let key = compute_hybrid_delegate_cache_key(
        target,
        proj,
        &opts.configuration,
        &arch,
        &min_os,
        &opts.extra_build_settings,
        &opts.script_env,
        workspace_path.as_deref(),
        built_deps,
        ctx,
    )?;

    let cas_entry = ctx.cache_dir.join(HYBRID_DELEGATE_CACHE_SUBDIR).join(&key);
    let manifest_path = cas_entry.join("manifest.json");
    let target_work_dir = opts
        .work_dir
        .join("delegated")
        .join(ctx.tc.platform.products_dir_name(&opts.configuration))
        .join(delegated_target_work_dir_name(target));

    if let Ok(raw) = fs::read_to_string(&manifest_path)
        && let Ok(manifest) = serde_json::from_str::<DelegatedTargetCasManifest>(&raw)
    {
        ctx.counters.hit();
        let art = materialize_delegated_from_cas(&cas_entry, &manifest, target, &target_work_dir)?;
        timings.compile_ms += t0.elapsed().as_millis() as u64;
        return Ok((art, timings));
    }

    ctx.counters
        .miss_delegated(format!("delegated target '{}'", target.name));
    let owning_xcodeproj = resolve_target_owning_xcodeproj(target, proj)?;
    let stage = tempfile::Builder::new()
        .prefix("xcloom-hybrid-delegate-")
        .tempdir_in(ctx.cache_dir)?;
    let iso_dd = stage.path().join("dd");
    fs::create_dir_all(&iso_dd)?;

    let sdk_name = sdk_name_for_xcodebuild(ctx.tc.platform);
    let existing_sp_dir = ctx.source_packages_dirs.iter().find(|p| p.is_dir());
    let xb_args = build_xcodebuild_delegate_args(
        workspace_path.as_deref(),
        &owning_xcodeproj,
        &target.name,
        &opts.configuration,
        sdk_name,
        &iso_dd,
        &arch,
        stage.path(),
        existing_sp_dir.map(PathBuf::as_path),
        &opts.extra_build_settings,
    )?;
    let mut cmd = Command::new("/usr/bin/xcodebuild");
    cmd.args(&xb_args)
        .env("DEVELOPER_DIR", &ctx.tc.developer_dir)
        .envs(&opts.script_env);

    let out = cmd.output().with_context(|| {
        format!(
            "running isolated xcodebuild for delegated target '{}'",
            target.name
        )
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tail: String = stderr
            .lines()
            .chain(stdout.lines())
            .filter(|l| l.contains("error:") || l.contains("** BUILD FAILED **"))
            .take(15)
            .collect::<Vec<_>>()
            .join("\n");
        bail!(
            "delegated xcodebuild failed for target '{}' ({}):\n{}",
            target.name,
            xcloom_core::process_guard::exit_label(&out.status),
            tail
        );
    }

    let prod_dir_name = ctx.tc.platform.products_dir_name(&opts.configuration);
    let products_root = iso_dd.join("Build/Products").join(&prod_dir_name);
    let stage_artifacts = stage.path().join("artifacts");
    fs::create_dir_all(&stage_artifacts)?;

    let mut link_rel: Option<String> = None;
    let mut swiftmodule_dir_rel: Option<String> = None;
    let mut compile_framework_dir_rel: Option<String> = None;
    let mut framework_bundle_rel: Option<String> = None;
    let mut appex_bundle_rel: Option<String> = None;
    let mut resource_bundle_rel: Option<String> = None;
    let mut public_header_dir_rels: Vec<String> = Vec::new();

    let fw_leaf = format!("{}.framework", target.product_name);
    let appex_leaf = format!("{}.appex", target.product_name);
    let bundle_leaf = format!("{}.bundle", target.product_name);
    let xpc_leaf = format!("{}.xpc", target.product_name);
    let static_leaf = format!("lib{}.a", target.product_name);
    let dylib_leaf = format!("lib{}.dylib", target.product_name);
    let smod_leaf = format!("{}.swiftmodule", target.module_name);

    let fw_src = products_root.join(&fw_leaf);
    if fw_src.is_dir() {
        let dst = stage_artifacts.join(&fw_leaf);
        clone_or_copy_entry(&fw_src, &dst)?;
        framework_bundle_rel = Some(fw_leaf.clone());
        compile_framework_dir_rel = Some(".".to_string());
        let flat_bin = dst.join(&target.product_name);
        let ver_bin = dst.join("Versions/A").join(&target.product_name);
        if flat_bin.is_file() {
            link_rel = Some(format!("{fw_leaf}/{}", target.product_name));
        } else if ver_bin.is_file() {
            link_rel = Some(format!("{fw_leaf}/Versions/A/{}", target.product_name));
        }
        if dst.join("Modules").join(&smod_leaf).is_dir() {
            swiftmodule_dir_rel = Some(format!("{fw_leaf}/Modules"));
        } else if dst.join("Versions/A/Modules").join(&smod_leaf).is_dir() {
            swiftmodule_dir_rel = Some(format!("{fw_leaf}/Versions/A/Modules"));
        }
        if dst.join("Headers").is_dir() {
            public_header_dir_rels.push(format!("{fw_leaf}/Headers"));
        } else if dst.join("Versions/A/Headers").is_dir() {
            public_header_dir_rels.push(format!("{fw_leaf}/Versions/A/Headers"));
        }
    } else if products_root.join(&appex_leaf).is_dir() {
        let dst = stage_artifacts.join(&appex_leaf);
        clone_or_copy_entry(&products_root.join(&appex_leaf), &dst)?;
        appex_bundle_rel = Some(appex_leaf.clone());
        if dst.join(&target.product_name).is_file() {
            link_rel = Some(format!("{appex_leaf}/{}", target.product_name));
        } else if dst
            .join("Contents/MacOS")
            .join(&target.product_name)
            .is_file()
        {
            link_rel = Some(format!(
                "{appex_leaf}/Contents/MacOS/{}",
                target.product_name
            ));
        }
    } else if products_root.join(&xpc_leaf).is_dir() {
        let dst = stage_artifacts.join(&xpc_leaf);
        clone_or_copy_entry(&products_root.join(&xpc_leaf), &dst)?;
        appex_bundle_rel = Some(xpc_leaf.clone());
        if dst
            .join("Contents/MacOS")
            .join(&target.product_name)
            .is_file()
        {
            link_rel = Some(format!("{xpc_leaf}/Contents/MacOS/{}", target.product_name));
        }
    } else if products_root.join(&bundle_leaf).is_dir() {
        let dst = stage_artifacts.join(&bundle_leaf);
        clone_or_copy_entry(&products_root.join(&bundle_leaf), &dst)?;
        resource_bundle_rel = Some(bundle_leaf);
    } else if products_root.join(&static_leaf).is_file() {
        clone_or_copy_entry(
            &products_root.join(&static_leaf),
            &stage_artifacts.join(&static_leaf),
        )?;
        link_rel = Some(static_leaf);
    } else if products_root.join(&dylib_leaf).is_file() {
        clone_or_copy_entry(
            &products_root.join(&dylib_leaf),
            &stage_artifacts.join(&dylib_leaf),
        )?;
        link_rel = Some(dylib_leaf);
    } else if products_root.join(&target.product_name).is_file() {
        clone_or_copy_entry(
            &products_root.join(&target.product_name),
            &stage_artifacts.join(&target.product_name),
        )?;
        link_rel = Some(target.product_name.clone());
    }

    if swiftmodule_dir_rel.is_none() && products_root.join(&smod_leaf).is_dir() {
        let smod_stage = stage_artifacts.join("swiftmodules");
        fs::create_dir_all(&smod_stage)?;
        clone_or_copy_entry(
            &products_root.join(&smod_leaf),
            &smod_stage.join(&smod_leaf),
        )?;
        swiftmodule_dir_rel = Some("swiftmodules".to_string());
    }
    let inc_src = products_root.join("include");
    if inc_src.is_dir() {
        clone_or_copy_entry(&inc_src, &stage_artifacts.join("include"))?;
        public_header_dir_rels.push("include".to_string());
    }

    let manifest = DelegatedTargetCasManifest {
        target_name: target.name.clone(),
        module_name: target.module_name.clone(),
        product_name: target.product_name.clone(),
        product_type: target.product_type.clone(),
        bundle_digest: format!("delegated-{key}"),
        link_rel,
        swiftmodule_dir_rel,
        compile_framework_dir_rel,
        framework_bundle_rel,
        appex_bundle_rel,
        resource_bundle_rel,
        public_header_dir_rels,
    };

    let cas_stage = stage.path().join("cas_commit");
    fs::create_dir_all(&cas_stage)?;
    clone_or_copy_entry(&stage_artifacts, &cas_stage.join("artifacts"))?;
    fs::write(
        cas_stage.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    atomic_commit_dir_to_cas(&cas_stage, &cas_entry, PublishMeta::default())?;

    let art = materialize_delegated_from_cas(&cas_entry, &manifest, target, &target_work_dir)?;
    timings.compile_ms += t0.elapsed().as_millis() as u64;
    Ok((art, timings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pbxproj_build::PbxProject;

    fn sample_target(id: &str, name: &str, ptype: &str) -> ResolvedPbxTarget {
        ResolvedPbxTarget {
            id: id.into(),
            name: name.into(),
            product_name: name.into(),
            module_name: name.into(),
            product_type: ptype.into(),
            bundle_id: format!("io.xcloom.{name}"),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: Some("17.0".into()),
            infoplist_file: None,
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: true,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: None,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: Vec::new(),
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            interface_builder_files: Vec::new(),
            metal_sources: Vec::new(),
            icon_bundles: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            intent_definitions: Vec::new(),
            ml_models: Vec::new(),
            scn_assets: Vec::new(),
            sprite_atlases: Vec::new(),
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files: Vec::new(),
            legacy_target: None,
            shell_script_phases: Vec::new(),
            xcframeworks: Vec::new(),
            system_frameworks: Vec::new(),
            system_libraries: Vec::new(),
            dependency_target_ids: Vec::new(),
            dep_embed_subdirs: Default::default(),
            dep_keep_headers: Default::default(),
            swift_package_products: Vec::new(),
            build_settings: BTreeMap::new(),
            settings_diagnostics: Vec::new(),
        }
    }

    #[test]
    fn hybrid_delegation_isolates_exotic_dep_and_rejects_main_or_untrusted() {
        let app = sample_target("APP", "DemoApp", "com.apple.product-type.application");
        let exotic = sample_target("EX", "ExoticKit", "com.apple.product-type.framework");
        let order = vec![&exotic, &app];

        let dep_issue = vec![UnsupportedInput::new(
            "compiled-resource",
            Some("ExoticKit"),
            "Assets/Scene.rcproject",
        )];

        // Trusted run isolates ExoticKit cleanly.
        let delegated = find_delegatable_dep_targets(&[&app], &order, &dep_issue, true)
            .expect("exotic dependency must be delegatable on trusted build");
        assert!(delegated.contains("EX"));
        assert!(!delegated.contains("APP"));

        // Untrusted PR MUST refuse delegation (never spawn xcodebuild).
        assert!(
            find_delegatable_dep_targets(&[&app], &order, &dep_issue, false).is_none(),
            "untrusted build must never delegate to xcodebuild"
        );

        // Main app issue MUST NOT be delegated.
        let app_issue = vec![UnsupportedInput::new(
            "compiled-resource",
            Some("DemoApp"),
            "Scene.rcproject",
        )];
        assert!(find_delegatable_dep_targets(&[&app], &order, &app_issue, true).is_none());

        // Project-level issue (`target: None`) MUST NOT be delegated.
        let proj_issue = vec![UnsupportedInput::new(
            "cocoapods",
            None,
            "Podfile / Pods/Pods.xcodeproj",
        )];
        assert!(find_delegatable_dep_targets(&[&app], &order, &proj_issue, true).is_none());

        let _ = std::mem::size_of::<PbxProject>();
    }

    #[test]
    fn hybrid_delegate_cas_key_tracks_static_dep_link_env_headers_xcconfig_and_workspace_args() {
        let td = tempfile::tempdir().unwrap();
        let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
        let src = td.path().join("repo");
        let cas = td.path().join("cas");
        let mc = td.path().join("mc");
        let hdr_dir = src.join("Headers");
        let xcf_dir = src.join("Vendor/Foo.xcframework");
        let icon_dir = src.join("App.icon");
        let ws_dir = src.join("App.xcworkspace");
        let xp_dir = src.join("App.xcodeproj");
        fs::create_dir_all(&hdr_dir).unwrap();
        fs::create_dir_all(&xcf_dir).unwrap();
        fs::create_dir_all(&icon_dir).unwrap();
        fs::create_dir_all(&ws_dir).unwrap();
        fs::create_dir_all(&xp_dir).unwrap();
        fs::create_dir_all(&cas).unwrap();
        fs::create_dir_all(&mc).unwrap();

        fs::write(xp_dir.join("project.pbxproj"), "{}").unwrap();
        fs::write(
            ws_dir.join("contents.xcworkspacedata"),
            "<Workspace version=\"1.0\"><FileRef location=\"group:App.xcodeproj\"/></Workspace>",
        )
        .unwrap();
        fs::write(src.join("Config.xcconfig"), "FOO = 1\n").unwrap();
        fs::write(hdr_dir.join("A.h"), "int a_v1(void);\n").unwrap();
        fs::write(xcf_dir.join("Info.plist"), "v1").unwrap();
        fs::write(icon_dir.join("icon.json"), "{}").unwrap();

        let dep_lib = td.path().join("libStaticDep.a");
        fs::write(&dep_lib, b"static-lib-v1").unwrap();

        let mut target = sample_target("EX", "ExoticKit", "com.apple.product-type.framework");
        target.dependency_target_ids.push("STATIC_DEP".into());
        target.header_search_dirs.push(hdr_dir.clone());
        target.xcframeworks.push(xcf_dir.clone());
        target.icon_bundles.push(icon_dir.clone());
        let local_pkg = src.join("Packages/LocalHelper");
        fs::create_dir_all(local_pkg.join("Sources/LocalHelper")).unwrap();
        fs::write(
            local_pkg.join("Package.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();
        fs::write(
            local_pkg.join("Sources/LocalHelper/Helper.swift"),
            "public let v = 1\n",
        )
        .unwrap();
        target
            .swift_package_products
            .push(crate::pbxproj_build::PbxSwiftPackageProductDep {
                product_name: "LocalHelper".into(),
                package_dir: Some(local_pkg.clone()),
                remote_url: None,
                package_identity: Some("localhelper".into()),
            });

        let proj = PbxProject {
            source_root: src.clone(),
            pbxproj_path: xp_dir.join("project.pbxproj"),
            local_spm_packages: vec![local_pkg.clone()],
            remote_spm_packages: Vec::new(),
            targets: vec![target.clone()],
            unsupported_inputs: Vec::new(),
            sync_group_roots: Vec::new(),
            recursive_header_roots: Vec::new(),
            cocoapods_pods_root: None,
            available_configurations: Vec::new(),
        };

        let make_dep = |abi: Option<[u8; 32]>| BuiltDirectTarget {
            module_name: "StaticDep".into(),
            product_name: "StaticDep".into(),
            bundle_id: String::new(),
            short_version: "1.0".into(),
            product_type: "com.apple.product-type.library.static".into(),
            link_path: Some(dep_lib.clone()),
            unstripped_macho_path: None,
            swiftmodule_dir: None,
            swiftmodule_abi_digest: abi,
            swiftmodule_abi_pruned: false,
            swift_recompiled_this_build: true,
            dynamic_export_digest: None,
            is_mergeable: false,
            public_header_dirs: Vec::new(),
            compile_framework_dir: None,
            modulemap_path: None,
            framework_bundle: None,
            appex_bundle: None,
            resource_bundle: None,
            bundle_digest: String::new(), // Static libs have empty bundle_digest!
            explicit_entitlements: None,
            resolved_xcframeworks: Vec::new(),
            has_cxx: false,
            pre_signed: false,
            embedded_profile_bundle_id: None,
            hot_entry: None,
        };

        let key_with = |extra_settings: &BTreeMap<String, String>,
                        env: &BTreeMap<String, String>,
                        abi: Option<[u8; 32]>| {
            let mut built = BTreeMap::new();
            built.insert("STATIC_DEP".to_string(), make_dep(abi));
            let stat_cache = StatHashCache::load(&cas);
            let hdr_cache = Mutex::new(BTreeMap::new());
            let counters = CasCounters::default();
            let ctx = DirectBuildCtx {
                tc: &tc,
                tc_domain: None,
                cache_dir: &cas,
                global_cache_dir: None,
                shared_module_cache: &mc,
                session_file: None,
                sandbox: None,
                flag_policy: None,
                stat_cache: &stat_cache,
                hdr_dir_cache: &hdr_cache,
                budget: None,
                pcm_gate: None,
                counters: &counters,
                cocoapods_state_digest: None,
                source_packages_dirs: &[],
                index_store_path: None,
                mat_dir: None,
            };
            compute_hybrid_delegate_cache_key(
                &target,
                &proj,
                "Debug",
                "arm64",
                "17.0",
                extra_settings,
                env,
                Some(&ws_dir),
                &built,
                &ctx,
            )
            .unwrap()
        };

        let empty_extra = BTreeMap::new();
        let env1 = BTreeMap::new();
        let k1 = key_with(&empty_extra, &env1, Some([1u8; 32]));

        // Changing upstream static library binary bytes (even with bundle_digest == "") MUST change key!
        fs::write(&dep_lib, b"static-lib-v2-changed").unwrap();
        let k2 = key_with(&empty_extra, &env1, Some([1u8; 32]));
        assert_ne!(
            k1, k2,
            "static-lib dep binary change must invalidate delegated CAS key"
        );

        // Changing upstream swiftmodule ABI digest MUST change key!
        let k3 = key_with(&empty_extra, &env1, Some([2u8; 32]));
        assert_ne!(k2, k3);

        // Changing script_env MUST change key!
        let mut env2 = BTreeMap::new();
        env2.insert("API_ENV".into(), "staging".into());
        let k4 = key_with(&empty_extra, &env2, Some([2u8; 32]));
        assert_ne!(k3, k4);

        // Changing .xcconfig MUST change key!
        fs::write(src.join("Config.xcconfig"), "FOO = 2\n").unwrap();
        let k5 = key_with(&empty_extra, &env2, Some([2u8; 32]));
        assert_ne!(k4, k5);

        // Changing header search dir contents MUST change key!
        fs::write(hdr_dir.join("A.h"), "int a_v2(void);\n").unwrap();
        let k6 = key_with(&empty_extra, &env2, Some([2u8; 32]));
        assert_ne!(k5, k6);

        // Changing local SPM package Swift source file MUST invalidate delegated CAS key!
        fs::write(
            local_pkg.join("Sources/LocalHelper/Helper.swift"),
            "public let v = 2\n",
        )
        .unwrap();
        let k7 = key_with(&empty_extra, &env2, Some([2u8; 32]));
        assert_ne!(
            k6, k7,
            "local SPM source mutation must invalidate delegated CAS key"
        );

        // Changing extra_build_settings MUST invalidate delegated CAS key!
        let mut extra2 = BTreeMap::new();
        extra2.insert(
            "SWIFT_ACTIVE_COMPILATION_CONDITIONS".into(),
            "FEATURE_X".into(),
        );
        let k8 = key_with(&extra2, &env2, Some([2u8; 32]));
        assert_ne!(
            k7, k8,
            "extra_build_settings change must invalidate delegated CAS key"
        );

        // Two targets sharing the same module_name with distinct IDs MUST get distinct work dirs!
        let t_a = sample_target("ID_ALPHA", "SharedMod", "com.apple.product-type.framework");
        let t_b = sample_target("ID_BETA", "SharedMod", "com.apple.product-type.bundle");
        assert_ne!(
            delegated_target_work_dir_name(&t_a),
            delegated_target_work_dir_name(&t_b),
            "targets with identical module_name and distinct IDs must not collide"
        );

        // Workspace delegation MUST use `-workspace` + `-scheme` (never `-project` + `-target`)
        // and forward `extra_build_settings`.
        let stage = td.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        let sp_dir = td.path().join("SourcePackages");
        fs::create_dir_all(&sp_dir).unwrap();
        let ws_args = build_xcodebuild_delegate_args(
            Some(&ws_dir),
            &xp_dir,
            "ExoticKit",
            "Debug",
            "iphonesimulator",
            &stage.join("dd"),
            "arm64",
            &stage,
            Some(&sp_dir),
            &extra2,
        )
        .unwrap();
        assert_eq!(ws_args[0], "-workspace");
        assert_eq!(ws_args[2], "-scheme");
        assert_eq!(ws_args[3], "ExoticKit");
        assert!(!ws_args.iter().any(|a| a == "-project" || a == "-target"));
        assert!(
            ws_args
                .iter()
                .any(|a| a == "SWIFT_ACTIVE_COMPILATION_CONDITIONS=FEATURE_X"),
            "delegation must forward extra_build_settings: {ws_args:?}"
        );
        assert!(
            ws_args
                .windows(2)
                .any(|w| w[0] == "-clonedSourcePackagesDirPath"
                    && w[1] == sp_dir.display().to_string()),
            "delegation must forward pre-resolved SourcePackages dir: {ws_args:?}"
        );

        // Standalone `.xcodeproj` delegation MUST NOT combine `-target` with `-derivedDataPath`
        // (modern Xcode exits 64). Without a shared `.xcscheme`, it synthesizes a clean staging
        // `Delegate.xcworkspace` + `-scheme <target>`.
        let stage_proj = td.path().join("stage_proj");
        fs::create_dir_all(&stage_proj).unwrap();
        let proj_args = build_xcodebuild_delegate_args(
            None,
            &xp_dir,
            "utmctl",
            "Debug",
            "macosx",
            &stage_proj.join("dd"),
            "arm64",
            &stage_proj,
            None,
            &empty_extra,
        )
        .unwrap();
        assert_eq!(proj_args[0], "-workspace");
        assert_eq!(proj_args[2], "-scheme");
        assert_eq!(proj_args[3], "utmctl");
        assert!(
            !proj_args.iter().any(|a| a == "-target"),
            "standalone .xcodeproj delegation must never pair -target with -derivedDataPath: {proj_args:?}"
        );
        assert!(stage_proj
            .join("Delegate.xcworkspace/xcshareddata/xcschemes/utmctl.xcscheme")
            .is_file());

        // XML-unsafe characters (`&`, `<`, `"`) in target names must be properly XML-escaped
        // inside synthesized `Delegate.xcworkspace` scheme files.
        let stage_amp = td.path().join("stage_amp");
        fs::create_dir_all(&stage_amp).unwrap();
        let ws_amp =
            synthesize_delegate_workspace(None, &xp_dir, "News & Alerts", &stage_amp).unwrap();
        let scheme_xml =
            fs::read_to_string(ws_amp.join("xcshareddata/xcschemes/News & Alerts.xcscheme"))
                .unwrap();
        assert!(
            scheme_xml.contains("BlueprintName = \"News &amp; Alerts\""),
            "expected XML-escaped target name in synthesized scheme:\n{scheme_xml}"
        );
    }
}
