//! Multi-`.xcodeproj` `.xcworkspace` dependency graph resolver and project container detector.

use super::platform_family::{
    declared_platform_families, infer_target_platform_family, PlatformFamily,
};
use super::*;
use crate::spm_macros::{dir_has_any_spm_manifest, is_spm_manifest_filename};
use crate::unsupported::{is_supported_product_type, UnsupportedInput, PRODUCT_TYPE_AGGREGATE};
use crate::xcscheme::{discover_shared_schemes_in_container, resolve_workspace_scheme};
use crate::xcworkspace::{parse_xcworkspace, parse_xcworkspace_confined, ParsedXcWorkspace};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Resolved multi-`.xcodeproj` `.xcworkspace` build graph merged into a single topological
/// [`PbxProject`] rooted at `workspace.workspace_root`.
#[derive(Debug, Clone)]
pub struct ResolvedWorkspaceGraph {
    pub workspace: ParsedXcWorkspace,
    pub merged_project: PbxProject,
    pub effective_target_hint: Option<String>,
    pub testable_names: Vec<String>,
    /// The `.xcscheme` file the scheme resolved to (workspace or member project), if any.
    pub scheme_file: Option<PathBuf>,
}

pub fn detect_project_kind(
    path: &Path,
    requested: LinuxProjectKind,
) -> Result<(LinuxProjectKind, PathBuf)> {
    if !path.exists() {
        bail!("project path does not exist: {}", path.display());
    }
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");

    if is_spm_manifest_filename(fname) {
        let dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        return Ok((LinuxProjectKind::SwiftPackage, dir));
    }
    if fname == "contents.xcworkspacedata" {
        let ws_dir = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("contents.xcworkspacedata has no parent directory"))?
            .to_path_buf();
        return Ok((LinuxProjectKind::XcWorkspace, ws_dir));
    }
    if ext == "xcworkspace" && fname != "project.xcworkspace" {
        return Ok((LinuxProjectKind::XcWorkspace, path.to_path_buf()));
    }
    if fname == "project.pbxproj" || ext == "xcodeproj" {
        return Ok((LinuxProjectKind::XcodeProj, path.to_path_buf()));
    }
    if fname == "project.yml" || fname == "project.yaml" {
        return Ok((LinuxProjectKind::XcodeGen, path.to_path_buf()));
    }

    match requested {
        LinuxProjectKind::SwiftPackage => {
            if dir_has_any_spm_manifest(path) {
                Ok((LinuxProjectKind::SwiftPackage, path.to_path_buf()))
            } else {
                bail!("Package.swift not found in {}", path.display())
            }
        }
        LinuxProjectKind::XcWorkspace => {
            let ws = find_xcworkspace_in_dir(path)?;
            Ok((LinuxProjectKind::XcWorkspace, ws))
        }
        LinuxProjectKind::XcodeProj => {
            let xp = find_xcodeproj_in_dir(path)?;
            Ok((LinuxProjectKind::XcodeProj, xp))
        }
        LinuxProjectKind::XcodeGen => {
            if path.join("project.yml").is_file() {
                Ok((LinuxProjectKind::XcodeGen, path.join("project.yml")))
            } else if path.join("project.yaml").is_file() {
                Ok((LinuxProjectKind::XcodeGen, path.join("project.yaml")))
            } else {
                bail!("project.yml not found in {}", path.display())
            }
        }
        LinuxProjectKind::Auto => {
            if let Ok(ws) = find_xcworkspace_in_dir(path) {
                return Ok((LinuxProjectKind::XcWorkspace, ws));
            }
            if let Ok(xp) = find_xcodeproj_in_dir(path) {
                return Ok((LinuxProjectKind::XcodeProj, xp));
            }
            if path.join("project.yml").is_file() {
                return Ok((LinuxProjectKind::XcodeGen, path.join("project.yml")));
            }
            if path.join("project.yaml").is_file() {
                return Ok((LinuxProjectKind::XcodeGen, path.join("project.yaml")));
            }
            if dir_has_any_spm_manifest(path) {
                return Ok((LinuxProjectKind::SwiftPackage, path.to_path_buf()));
            }
            bail!(
                "no *.xcworkspace, *.xcodeproj, project.yml, or Package.swift found in {}",
                path.display()
            );
        }
    }
}

pub(crate) fn find_xcworkspace_in_dir(dir: &Path) -> Result<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)
        .with_context(|| format!("reading directory {}", dir.display()))?
        .flatten()
    {
        let p = entry.path();
        if p.is_dir()
            && p.extension().and_then(|s| s.to_str()) == Some("xcworkspace")
            && p.file_stem().and_then(|s| s.to_str()) != Some("project")
            && p.join("contents.xcworkspacedata").is_file()
        {
            found.push(p);
        }
    }
    found.sort();
    found
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no .xcworkspace directory in {}", dir.display()))
}

pub(crate) fn find_xcodeproj_in_dir(dir: &Path) -> Result<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)
        .with_context(|| format!("reading directory {}", dir.display()))?
        .flatten()
    {
        let p = entry.path();
        if p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("xcodeproj") {
            found.push(p);
        }
    }
    found.sort();
    found
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no .xcodeproj directory in {}", dir.display()))
}

/// Unsupported inputs relevant to the build graph rooted at `app_target`.
pub fn collect_plan_unsupported_inputs(
    proj: &PbxProject,
    app_target: &ResolvedPbxTarget,
    build_order: &[&ResolvedPbxTarget],
) -> Vec<UnsupportedInput> {
    let names: BTreeSet<&str> = build_order.iter().map(|t| t.name.as_str()).collect();
    let mut out: Vec<UnsupportedInput> = proj
        .unsupported_inputs
        .iter()
        .filter(|i| i.target.as_deref().is_none_or(|t| names.contains(t)))
        .cloned()
        .collect();
    if app_target.product_type != "com.apple.product-type.application" {
        out.push(UnsupportedInput::new(
            "main-target",
            Some(&app_target.name),
            format!("product type {}", app_target.product_type),
        ));
    }
    for t in build_order {
        if t.id != app_target.id
            && t.product_type != PRODUCT_TYPE_AGGREGATE
            && !is_supported_product_type(&t.product_type)
        {
            out.push(UnsupportedInput::new(
                "product-type",
                Some(&t.name),
                format!("dependency '{}' ({})", t.name, t.product_type),
            ));
        }
    }
    out
}

/// Parse all member `.xcodeproj` containers of `workspace_path` and resolve cross-project
/// framework, static/dynamic library, and extension dependencies into a single [`ResolvedWorkspaceGraph`].
pub fn parse_xcworkspace_project_for_platform(
    workspace_path: &Path,
    confine_root_override: Option<&Path>,
    scheme_or_target: Option<&str>,
    configuration: &str,
    platform: ApplePlatform,
    sdk_version: Option<&str>,
) -> Result<ResolvedWorkspaceGraph> {
    let empty = BTreeMap::new();
    parse_xcworkspace_project_graph(
        workspace_path,
        confine_root_override,
        scheme_or_target,
        |xcodeproj_dir, confine_root| {
            PbxProject::parse_xcodeproj_for_platform_confined(
                xcodeproj_dir,
                configuration,
                platform,
                sdk_version,
                &empty,
                confine_root,
            )
        },
    )
}

#[derive(Debug, Clone)]
struct RawCrossProjectEdge {
    portal_xcodeproj: Option<PathBuf>,
    remote_id: Option<String>,
    remote_name: Option<String>,
    product_file_name: Option<String>,
    emits_unsupported_marker: bool,
    copy_files_dst: Option<(Result<String, String>, String)>,
}

fn target_platform_from_settings(t: &ResolvedPbxTarget) -> ApplePlatform {
    match t
        .build_settings
        .get("PLATFORM_NAME")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("macosx") => ApplePlatform::MacOs,
        Some("iphonesimulator") => ApplePlatform::IosSimulator,
        Some("watchos") => ApplePlatform::WatchOs,
        Some("appletvos") => ApplePlatform::TvOs,
        Some("xros") => ApplePlatform::VisionOs,
        _ => ApplePlatform::Ios,
    }
}

fn apply_cross_project_copy_files_edge(
    host: &mut ResolvedPbxTarget,
    up: &MemberTargetMeta,
    copy_files_dst: &(Result<String, String>, String),
    unsupported_inputs: &mut Vec<UnsupportedInput>,
) {
    let (dst_spec_res, dst_path) = copy_files_dst;
    let platform = target_platform_from_settings(host);
    let copy_dest = dst_spec_res
        .as_deref()
        .ok()
        .and_then(|s| super::plan::classify_copy_files_destination(s, dst_path, platform));
    let is_appex_dep = is_embeddable_appex_product_type(&up.product_type);
    let dest_matches_dep = match copy_dest {
        Some(super::plan::CopyFilesEmbedDestination::Extensions) => is_appex_dep,
        Some(_) => true,
        None => false,
    };
    if !dest_matches_dep {
        let spec_label = match dst_spec_res {
            Ok(dst_spec) => format!("dstSubfolderSpec={dst_spec}"),
            Err(detail) => detail.clone(),
        };
        let item = UnsupportedInput::new(
            "copy-files",
            Some(&host.name),
            format!("dependency product copied to {spec_label} dstPath='{dst_path}'"),
        );
        if !unsupported_inputs.contains(&item) {
            unsupported_inputs.push(item);
        }
    } else if copy_dest == Some(super::plan::CopyFilesEmbedDestination::Extensions) {
        super::plan::record_appex_embed_subdir(
            &mut host.dep_embed_subdirs,
            &up.namespaced_id,
            AppexEmbedSubdir::Extensions,
            &host.name,
            &up.name,
            unsupported_inputs,
        );
    } else if copy_dest == Some(super::plan::CopyFilesEmbedDestination::PlugIns) && is_appex_dep {
        super::plan::record_appex_embed_subdir(
            &mut host.dep_embed_subdirs,
            &up.namespaced_id,
            AppexEmbedSubdir::PlugIns,
            &host.name,
            &up.name,
            unsupported_inputs,
        );
    }
}

#[derive(Debug, Clone)]
struct MemberTargetMeta {
    member_idx: usize,
    xcodeproj_norm: PathBuf,
    orig_target_id: String,
    orig_product_ref_id: Option<String>,
    namespaced_id: String,
    name: String,
    product_name: String,
    product_type: String,
    /// The platform families the target declares; empty when it declares none.
    platform_families: Vec<PlatformFamily>,
}

impl MemberTargetMeta {
    fn for_target(
        member_idx: usize,
        xcodeproj_norm: &Path,
        t: &ResolvedPbxTarget,
        orig_product_ref_id: Option<String>,
        namespaced_id: String,
    ) -> Self {
        Self {
            member_idx,
            xcodeproj_norm: xcodeproj_norm.to_path_buf(),
            orig_target_id: t.id.clone(),
            orig_product_ref_id,
            namespaced_id,
            name: t.name.clone(),
            product_name: t.product_name.clone(),
            product_type: t.product_type.clone(),
            platform_families: declared_platform_families(&t.build_settings, &t.name),
        }
    }

    fn expected_product_filename(&self) -> String {
        match self.product_type.as_str() {
            "com.apple.product-type.framework" => format!("{}.framework", self.product_name),
            "com.apple.product-type.library.static" => format!("lib{}.a", self.product_name),
            "com.apple.product-type.library.dynamic" => format!("lib{}.dylib", self.product_name),
            "com.apple.product-type.bundle" => format!("{}.bundle", self.product_name),
            "com.apple.product-type.application" => format!("{}.app", self.product_name),
            t if t.contains("extension") => format!("{}.appex", self.product_name),
            _ => self.product_name.clone(),
        }
    }

    fn matches_product_filename(&self, pfn: &str) -> bool {
        if self.expected_product_filename() == pfn {
            return true;
        }
        let c99 = c99_ext_identifier(&self.name);
        match self.product_type.as_str() {
            "com.apple.product-type.framework" => {
                pfn == format!("{}.framework", self.name) || pfn == format!("{c99}.framework")
            }
            "com.apple.product-type.library.static" => {
                let stripped = self
                    .product_name
                    .strip_prefix("lib")
                    .unwrap_or(&self.product_name);
                pfn == format!("lib{stripped}.a")
                    || pfn == format!("lib{}.a", self.name)
                    || pfn == format!("lib{c99}.a")
            }
            "com.apple.product-type.library.dynamic" => {
                let stripped = self
                    .product_name
                    .strip_prefix("lib")
                    .unwrap_or(&self.product_name);
                pfn == format!("lib{stripped}.dylib")
                    || pfn == format!("lib{}.dylib", self.name)
                    || pfn == format!("lib{c99}.dylib")
            }
            "com.apple.product-type.bundle" => pfn == format!("{}.bundle", self.name),
            _ => false,
        }
    }
}

fn lexically_clean_path(path: &Path) -> PathBuf {
    let mut stack: Vec<Component<'_>> = Vec::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = PathBuf::new();
    for c in stack {
        out.push(c.as_os_str());
    }
    out
}

fn paths_refer_to_same_xcodeproj(a: &Path, b: &Path) -> bool {
    let na = lexically_clean_path(a);
    let nb = lexically_clean_path(b);
    if na == nb {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(&na), fs::canonicalize(&nb)) {
        return ca == cb;
    }
    false
}

#[derive(Default)]
struct PbxCrossProjectRefs {
    target_product_refs: BTreeMap<String, Option<String>>,
    edges_by_target: BTreeMap<String, Vec<RawCrossProjectEdge>>,
}

fn extract_pbxproj_cross_project_refs(
    pbxproj_path: &Path,
    member_source_root: &Path,
) -> Result<PbxCrossProjectRefs> {
    super::with_parsed_pbxproj_file_ref(pbxproj_path, None, |root| {
        let Some(root_dict) = root.as_dict() else {
            return Ok(PbxCrossProjectRefs::default());
        };
        let Some(objects) = root_dict.get("objects").and_then(|v| v.as_dict()) else {
            return Ok(PbxCrossProjectRefs::default());
        };
        let root_object_id = root_dict
            .get("rootObject")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Some(project_obj) = objects.get(root_object_id) else {
            return Ok(PbxCrossProjectRefs::default());
        };

        let mut file_paths = BTreeMap::new();
        let mut variant_groups = BTreeMap::new();
        let mut sync_dirs = BTreeMap::new();
        if let Some(main_group_id) = project_obj.get_str("mainGroup") {
            let mut visited = BTreeSet::new();
            super::plan::walk_pbx_group(
                objects,
                main_group_id,
                member_source_root,
                member_source_root,
                &mut visited,
                &mut file_paths,
                &mut variant_groups,
                &mut sync_dirs,
            );
        }
        for (id, obj) in objects {
            if !file_paths.contains_key(id)
                && obj.get_str("isa") == Some("PBXFileReference")
                && let Some(p) = obj.get_str("path")
            {
                file_paths.insert(
                    id.to_string(),
                    super::plan::resolve_pbx_node_path(
                        member_source_root,
                        member_source_root,
                        obj,
                        p,
                    ),
                );
            }
        }

        let mut local_product_refs = BTreeSet::new();
        let mut product_ref_by_target: BTreeMap<String, Option<String>> = BTreeMap::new();
        if let Some(tids) = project_obj.get_array("targets") {
            for tv in tids {
                if let Some(tid) = tv.as_str()
                    && let Some(tobj) = objects.get(tid)
                {
                    let pref = tobj.get_str("productReference").map(ToString::to_string);
                    if let Some(ref pr) = pref {
                        local_product_refs.insert(pr.clone());
                    }
                    product_ref_by_target.insert(tid.to_string(), pref);
                }
            }
        }

        let resolve_proxy =
            |proxy_obj: &PbxValueRef<'_>| -> (Option<PathBuf>, Option<String>, Option<String>) {
                let portal = proxy_obj
                    .get_str("containerPortal")
                    .filter(|&cp| cp != root_object_id)
                    .and_then(|cp| file_paths.get(cp))
                    .map(|p| lexically_clean_path(p));
                let r_id = proxy_obj
                    .get_str("remoteGlobalIDString")
                    .map(ToString::to_string);
                let r_name = proxy_obj.get_str("remoteInfo").map(ToString::to_string);
                (portal, r_id, r_name)
            };

        let mut edges_by_target: BTreeMap<String, Vec<RawCrossProjectEdge>> = BTreeMap::new();
        if let Some(tids) = project_obj.get_array("targets") {
            for tv in tids {
                let Some(tid) = tv.as_str() else { continue };
                let Some(tobj) = objects.get(tid) else {
                    continue;
                };
                if !matches!(
                    tobj.get_str("isa"),
                    Some("PBXNativeTarget" | "PBXAggregateTarget")
                ) {
                    continue;
                }
                let mut edges = Vec::new();

                if let Some(deps) = tobj.get_array("dependencies") {
                    for dv in deps {
                        let Some(did) = dv.as_str() else { continue };
                        let Some(dobj) = objects.get(did) else {
                            continue;
                        };
                        if dobj.get_str("target").is_none()
                            && let Some(proxy) =
                                dobj.get_str("targetProxy").and_then(|pid| objects.get(pid))
                            && proxy.get_str("containerPortal") != Some(root_object_id)
                        {
                            let (portal, r_id, r_name) = resolve_proxy(proxy);
                            edges.push(RawCrossProjectEdge {
                                portal_xcodeproj: portal,
                                remote_id: r_id,
                                remote_name: r_name,
                                product_file_name: None,
                                emits_unsupported_marker: true,
                                copy_files_dst: None,
                            });
                        }
                    }
                }

                if let Some(phases) = tobj.get_array("buildPhases") {
                    for pv in phases {
                        let Some(pid) = pv.as_str() else { continue };
                        let Some(pobj) = objects.get(pid) else {
                            continue;
                        };
                        let phase_isa = pobj.get_str("isa").unwrap_or("");
                        if !matches!(
                            phase_isa,
                            "PBXFrameworksBuildPhase" | "PBXCopyFilesBuildPhase"
                        ) {
                            continue;
                        }
                        let phase_copy_files_dst =
                            (phase_isa == "PBXCopyFilesBuildPhase").then(|| {
                                (
                                    super::plan::CopyFilesEmbedDestination::resolve_phase_dst_subfolder_spec(pobj)
                                        .map(ToString::to_string),
                                    pobj.get_str("dstPath").unwrap_or("").to_string(),
                                )
                            });
                        let Some(files) = pobj.get_array("files") else {
                            continue;
                        };
                        for fv in files {
                            let Some(bf_id) = fv.as_str() else { continue };
                            let Some(bf_obj) = objects.get(bf_id) else {
                                continue;
                            };
                            let Some(fref_id) = bf_obj.get_str("fileRef") else {
                                continue;
                            };
                            if local_product_refs.contains(fref_id) {
                                continue;
                            }
                            let Some(fref_obj) = objects.get(fref_id) else {
                                continue;
                            };
                            if fref_obj.get_str("isa") == Some("PBXReferenceProxy") {
                                let proxy_path = fref_obj
                                    .get_str("path")
                                    .and_then(|p| Path::new(p).file_name())
                                    .and_then(|s| s.to_str())
                                    .map(ToString::to_string);
                                let (portal, r_id, r_name) = fref_obj
                                    .get_str("remoteRef")
                                    .and_then(|rid| objects.get(rid))
                                    .map(resolve_proxy)
                                    .unwrap_or((None, None, None));
                                edges.push(RawCrossProjectEdge {
                                    portal_xcodeproj: portal,
                                    remote_id: r_id,
                                    remote_name: r_name,
                                    product_file_name: proxy_path,
                                    emits_unsupported_marker: phase_isa
                                        == "PBXFrameworksBuildPhase",
                                    copy_files_dst: phase_copy_files_dst.clone(),
                                });
                            } else if let Some(fpath) = file_paths.get(fref_id) {
                                let ext = fpath
                                    .extension()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                if matches!(ext.as_str(), "framework" | "a" | "dylib" | "appex")
                                    && let Some(fname) = fpath.file_name().and_then(|s| s.to_str())
                                {
                                    edges.push(RawCrossProjectEdge {
                                        portal_xcodeproj: None,
                                        remote_id: None,
                                        remote_name: None,
                                        product_file_name: Some(fname.to_string()),
                                        emits_unsupported_marker: false,
                                        copy_files_dst: phase_copy_files_dst.clone(),
                                    });
                                }
                            }
                        }
                    }
                }

                if !edges.is_empty() {
                    edges_by_target.insert(tid.to_string(), edges);
                }
            }
        }

        Ok(PbxCrossProjectRefs {
            target_product_refs: product_ref_by_target,
            edges_by_target,
        })
    })
}

/// What a cross-project edge names among the targets of the other members.
#[derive(Debug)]
enum EdgeMatch<'m> {
    Unique(&'m MemberTargetMeta),
    /// More than one target fits equally well; linking any of them would be a guess.
    Ambiguous(Vec<&'m MemberTargetMeta>),
    Unmatched,
}

/// One way an edge names a target: `None` when the edge carries no such name.
type EdgeTier<'a> = &'a dyn Fn(&MemberTargetMeta) -> Option<bool>;

/// The target `edge` (declared by a target of member `m_idx` building for `requester_platform`)
/// names. With a container portal, the candidates are that project's targets, tried by remote
/// id, then remote name, then product file name; without one, every other member's targets by
/// product file name. The first tier with a hit decides. When it has several hits, only those
/// that declare the requester's platform family or declare none stay; the edge links when one
/// stays and is ambiguous otherwise, never first-match-wins.
fn match_cross_project_edge<'m>(
    metas: &'m [MemberTargetMeta],
    m_idx: usize,
    requester_platform: Option<PlatformFamily>,
    edge: &RawCrossProjectEdge,
) -> EdgeMatch<'m> {
    let candidates: Vec<&MemberTargetMeta> = match &edge.portal_xcodeproj {
        Some(portal) => {
            let file_name_is_unique = metas
                .iter()
                .filter(|m| m.xcodeproj_norm.file_name() == portal.file_name())
                .map(|m| &m.xcodeproj_norm)
                .collect::<BTreeSet<_>>()
                .len()
                == 1;
            metas
                .iter()
                .filter(|c| c.member_idx != m_idx)
                .filter(|c| {
                    paths_refer_to_same_xcodeproj(&c.xcodeproj_norm, portal)
                        || (file_name_is_unique
                            && c.xcodeproj_norm.file_name() == portal.file_name())
                })
                .collect()
        }
        None => metas.iter().filter(|c| c.member_idx != m_idx).collect(),
    };
    let has_portal = edge.portal_xcodeproj.is_some();
    let by_id = edge.remote_id.as_ref().filter(|_| has_portal);
    let by_name = edge.remote_name.as_ref().filter(|_| has_portal);
    let tiers: [EdgeTier<'_>; 3] = [
        &|c| {
            by_id.map(|rid| &c.orig_target_id == rid || c.orig_product_ref_id.as_ref() == Some(rid))
        },
        &|c| by_name.map(|n| &c.name == n || &c.product_name == n),
        &|c| {
            edge.product_file_name
                .as_ref()
                .map(|pfn| c.matches_product_filename(pfn))
        },
    ];
    for tier in tiers {
        let hits: Vec<&MemberTargetMeta> = candidates
            .iter()
            .copied()
            .filter(|c| tier(c) == Some(true))
            .collect();
        match hits.len() {
            0 => continue,
            1 => return EdgeMatch::Unique(hits[0]),
            _ => return narrow_to_requester_platform(hits, requester_platform),
        }
    }
    EdgeMatch::Unmatched
}

/// Several targets fit an edge equally well: keep those that can build for the requester's
/// platform family (they declare it, or declare no platform). Exactly one left links; otherwise
/// the edge stays ambiguous, listing the survivors (or every hit when none survive).
fn narrow_to_requester_platform<'m>(
    hits: Vec<&'m MemberTargetMeta>,
    requester_platform: Option<PlatformFamily>,
) -> EdgeMatch<'m> {
    let Some(req) = requester_platform else {
        return EdgeMatch::Ambiguous(hits);
    };
    let compatible: Vec<&MemberTargetMeta> = hits
        .iter()
        .copied()
        .filter(|c| c.platform_families.is_empty() || c.platform_families.contains(&req))
        .collect();
    match compatible.len() {
        1 => EdgeMatch::Unique(compatible[0]),
        0 => EdgeMatch::Ambiguous(hits),
        _ => EdgeMatch::Ambiguous(compatible),
    }
}

/// Add the dependency `edge` names (`up`) to `t`: the dependency edge, a cross-project Copy Files
/// destination, and dropping the product from `t`'s system frameworks or libraries.
fn link_cross_project_dependency(
    t: &mut ResolvedPbxTarget,
    up: &MemberTargetMeta,
    edge: &RawCrossProjectEdge,
    unsupported_inputs: &mut Vec<UnsupportedInput>,
) {
    if !t.dependency_target_ids.contains(&up.namespaced_id) {
        t.dependency_target_ids.push(up.namespaced_id.clone());
    }
    if let Some(ref copy_files_dst) = edge.copy_files_dst {
        apply_cross_project_copy_files_edge(t, up, copy_files_dst, unsupported_inputs);
    }
    if up.product_type == "com.apple.product-type.framework" {
        t.system_frameworks
            .retain(|fw| fw != &up.product_name && fw != &up.name);
        t.weak_system_frameworks
            .retain(|fw| fw != &up.product_name && fw != &up.name);
    } else if matches!(
        up.product_type.as_str(),
        "com.apple.product-type.library.static" | "com.apple.product-type.library.dynamic"
    ) {
        let stripped = up
            .product_name
            .strip_prefix("lib")
            .unwrap_or(&up.product_name);
        t.system_libraries
            .retain(|lib| lib != stripped && lib != &up.product_name);
    }
}

/// Link every member target's cross-project edges to the targets they name. Returns the targets
/// left with an unresolved proxy and one `cross-project-reference` input per ambiguous edge (an
/// ambiguous edge is never linked: the build would fall back instead of guessing).
fn link_cross_project_edges(
    parsed_members: &mut [(PathBuf, PbxProject)],
    metas: &[MemberTargetMeta],
    raw_edges_by_ns_id: &BTreeMap<String, Vec<RawCrossProjectEdge>>,
    display_root: &Path,
) -> (BTreeSet<(usize, String)>, Vec<UnsupportedInput>) {
    let mut unresolved: BTreeSet<(usize, String)> = BTreeSet::new();
    let mut ambiguous: Vec<UnsupportedInput> = Vec::new();
    for (m_idx, (_, mproj)) in parsed_members.iter_mut().enumerate() {
        for t in &mut mproj.targets {
            let Some(edges) = raw_edges_by_ns_id.get(&t.id) else {
                continue;
            };
            let requester_platform = infer_target_platform_family(&t.build_settings, &t.name);
            for edge in edges {
                match match_cross_project_edge(metas, m_idx, requester_platform, edge) {
                    EdgeMatch::Unique(up) => {
                        link_cross_project_dependency(t, up, edge, &mut mproj.unsupported_inputs)
                    }
                    EdgeMatch::Ambiguous(hits) => {
                        let named = edge
                            .product_file_name
                            .as_deref()
                            .or(edge.remote_name.as_deref())
                            .or(edge.remote_id.as_deref())
                            .unwrap_or("?");
                        let matches: Vec<String> = hits
                            .iter()
                            .map(|h| {
                                format!(
                                    "'{}' in {}",
                                    h.name,
                                    display_rel(&h.xcodeproj_norm, display_root)
                                )
                            })
                            .collect();
                        let item = UnsupportedInput::new(
                            "cross-project-reference",
                            Some(&t.name),
                            format!(
                                "ambiguous dependency '{named}' matches {} targets: {}",
                                hits.len(),
                                matches.join(", ")
                            ),
                        );
                        if !ambiguous.contains(&item) {
                            ambiguous.push(item);
                        }
                    }
                    EdgeMatch::Unmatched => {
                        if edge.emits_unsupported_marker {
                            unresolved.insert((m_idx, t.name.clone()));
                        }
                    }
                }
            }
        }
    }
    (unresolved, ambiguous)
}

/// Generic multi-`.xcodeproj` `.xcworkspace` graph loader allowing callers (`direct_macos` vs
/// `pbxproj_build`) to supply their own per-member `.xcodeproj` loader (e.g. stat-hash cached).
pub fn parse_xcworkspace_project_graph<F>(
    workspace_path: &Path,
    confine_root_override: Option<&Path>,
    scheme_or_target: Option<&str>,
    mut parse_member: F,
) -> Result<ResolvedWorkspaceGraph>
where
    F: FnMut(&Path, &Path) -> Result<PbxProject>,
{
    let ws = match confine_root_override {
        Some(root) => parse_xcworkspace_confined(workspace_path, root)?,
        None => parse_xcworkspace(workspace_path)?,
    };

    let mut merged_unsupported: Vec<UnsupportedInput> = Vec::new();
    let pods_xcodeproj = ws
        .projects
        .iter()
        .find(|p| super::cocoapods::is_pods_xcodeproj_path(p))
        .cloned();
    let verified_pods_root = pods_xcodeproj
        .as_deref()
        .and_then(super::cocoapods::verified_generated_pods_root);
    let has_pods_proj = pods_xcodeproj.is_some();
    if has_pods_proj
        || ws.workspace_root.join("Podfile").is_file()
        || ws.workspace_root.join("Pods/Pods.xcodeproj").is_dir()
    {
        merged_unsupported.push(UnsupportedInput::new(
            "cocoapods",
            None,
            "Podfile / Pods/Pods.xcodeproj",
        ));
    }

    let mut member_paths: Vec<PathBuf> = Vec::new();
    let mut pods_member_idx: Option<usize> = None;
    for p in &ws.projects {
        if super::cocoapods::is_pods_xcodeproj_path(p) {
            if p.join("project.pbxproj").is_file() {
                pods_member_idx = Some(member_paths.len());
                member_paths.push(p.clone());
            }
            continue;
        }
        member_paths.push(p.clone());
    }
    let has_non_pods_member = member_paths
        .iter()
        .any(|p| !super::cocoapods::is_pods_xcodeproj_path(p));
    if !has_non_pods_member {
        bail!(
            "xcworkspace '{}' contains no buildable .xcodeproj entries",
            ws.workspace_dir.display()
        );
    }

    // Recursively discover nested sub-`.xcodeproj` (`wrapper.pb-project` / `projectReferences`)
    // referenced by any workspace member so cross-project target & product proxies resolve cleanly.
    expand_nested_subproject_members(&mut member_paths, &ws.workspace_root)?;

    let multi_member = member_paths.len() > 1;
    let mut parsed_members: Vec<(PathBuf, PbxProject)> = Vec::with_capacity(member_paths.len());
    let mut metas: Vec<MemberTargetMeta> = Vec::new();
    let mut raw_edges_by_ns_id: BTreeMap<String, Vec<RawCrossProjectEdge>> = BTreeMap::new();

    for (m_idx, xp_path) in member_paths.iter().enumerate() {
        let mut mproj = parse_member(xp_path, &ws.workspace_root)?;
        let xp_norm = lexically_clean_path(xp_path);
        let ns_prefix = display_rel(&xp_norm, &ws.workspace_root);
        let cross_refs =
            extract_pbxproj_cross_project_refs(&mproj.pbxproj_path, &mproj.source_root)?;
        let prod_refs = cross_refs.target_product_refs;
        let raw_edges = cross_refs.edges_by_target;

        let mut id_remap: BTreeMap<String, String> = BTreeMap::new();
        for t in &mproj.targets {
            let ns_id = if multi_member {
                format!("{ns_prefix}::{}", t.id)
            } else {
                t.id.clone()
            };
            id_remap.insert(t.id.clone(), ns_id.clone());
            metas.push(MemberTargetMeta::for_target(
                m_idx,
                &xp_norm,
                t,
                prod_refs.get(&t.id).cloned().flatten(),
                ns_id.clone(),
            ));
            if let Some(edges) = raw_edges.get(&t.id) {
                raw_edges_by_ns_id.insert(ns_id, edges.clone());
            }
        }

        for t in &mut mproj.targets {
            if let Some(new_id) = id_remap.get(&t.id) {
                t.id = new_id.clone();
            }
            for dep in &mut t.dependency_target_ids {
                if let Some(new_dep) = id_remap.get(dep) {
                    *dep = new_dep.clone();
                }
            }
            for dep in &mut t.dep_keep_headers {
                if let Some(new_dep) = id_remap.get(dep) {
                    *dep = new_dep.clone();
                }
            }
            if !t.dep_embed_subdirs.is_empty() {
                t.dep_embed_subdirs = std::mem::take(&mut t.dep_embed_subdirs)
                    .into_iter()
                    .map(|(dep, subdir)| {
                        let new_dep = id_remap.get(&dep).cloned().unwrap_or(dep);
                        (new_dep, subdir)
                    })
                    .collect();
            }
        }
        remap_test_target_ids(&mut mproj.test_target_ids, &id_remap);
        parsed_members.push((xp_norm, mproj));
    }

    // Resolve cross-project dependencies across sibling `.xcodeproj` members.
    let (targets_with_unresolved_proxy, ambiguous_edges) = link_cross_project_edges(
        &mut parsed_members,
        &metas,
        &raw_edges_by_ns_id,
        &ws.workspace_root,
    );

    if let (Some(p_idx), Some(pods_root)) = (pods_member_idx, verified_pods_root.as_ref()) {
        super::cocoapods::resolve_cocoapods_workspace_wiring(
            &mut parsed_members,
            p_idx,
            pods_root,
            &ws.workspace_root,
        );
    }

    // Resolve scheme -> primary `.xcodeproj` + target hint + testable targets.
    let explicit_scheme = scheme_or_target.map(str::trim).filter(|s| !s.is_empty());
    let resolved_scheme = match explicit_scheme {
        Some(s) => resolve_workspace_scheme(&ws, s),
        None => {
            let ws_rel = display_rel(&ws.workspace_dir, &ws.workspace_root);
            let discovered = discover_shared_schemes_in_container(
                &ws.workspace_root,
                &["-workspace".to_string(), ws_rel],
            );
            discovered
                .into_iter()
                .find(|s| {
                    let low = s.to_ascii_lowercase();
                    !low.contains("test")
                        && !low.contains("widget")
                        && !low.contains("watch")
                        && low != "pods"
                        && !low.starts_with("pods-")
                })
                .and_then(|s| resolve_workspace_scheme(&ws, &s))
        }
    };

    let primary_proj_norm = resolved_scheme
        .as_ref()
        .and_then(|rs| rs.primary_xcodeproj.as_ref())
        .map(|p| lexically_clean_path(p));
    let effective_target_hint = match (&resolved_scheme, explicit_scheme) {
        (Some(rs), _) if rs.primary_blueprint_name.is_some() => rs.primary_blueprint_name.clone(),
        (_, Some(s)) => Some(s.to_string()),
        _ => None,
    };
    let scheme_file = resolved_scheme.as_ref().map(|rs| rs.scheme_file.clone());
    let testable_names = resolved_scheme
        .map(|rs| rs.testable_names)
        .unwrap_or_default();

    // Order primary `.xcodeproj` first when identified by scheme so `select_application_target`
    // resolves the scheme's owning project ahead of sibling projects, and keep `Pods/Pods.xcodeproj`
    // at the end so it is never treated as the primary app project.
    let mut member_indices: Vec<usize> = (0..parsed_members.len()).collect();
    if let Some(p_idx) = pods_member_idx
        && let Some(pos) = member_indices.iter().position(|&i| i == p_idx)
    {
        member_indices.remove(pos);
        member_indices.push(p_idx);
    }
    if let Some(ref pnorm) = primary_proj_norm
        && let Some(pos) = member_indices
            .iter()
            .position(|&idx| paths_refer_to_same_xcodeproj(&parsed_members[idx].0, pnorm))
    {
        let chosen = member_indices.remove(pos);
        member_indices.insert(0, chosen);
    }

    let primary_pbxproj_path = parsed_members[member_indices[0]].1.pbxproj_path.clone();
    let mut local_spm_packages = ws.spm_packages.clone();
    let mut remote_spm_packages = Vec::new();
    let mut all_targets = Vec::new();

    for idx in member_indices {
        let (_, mproj) = &parsed_members[idx];
        for lp in &mproj.local_spm_packages {
            if !local_spm_packages.contains(lp) {
                local_spm_packages.push(lp.clone());
            }
        }
        for rp in &mproj.remote_spm_packages {
            if !remote_spm_packages
                .iter()
                .any(|x: &PbxRemoteSwiftPackageRef| x.repository_url == rp.repository_url)
            {
                remote_spm_packages.push(rp.clone());
            }
        }
        for u in &mproj.unsupported_inputs {
            if u.category == "cocoapods" {
                if u.target.is_none() {
                    if !merged_unsupported
                        .iter()
                        .any(|x| x.category == "cocoapods" && x.target.is_none())
                    {
                        merged_unsupported.push(u.clone());
                    }
                    continue;
                }
                merged_unsupported.push(u.clone());
                continue;
            }
            if u.category == "cross-project-reference" {
                let keep = u.target.as_ref().is_some_and(|tname| {
                    targets_with_unresolved_proxy.contains(&(idx, tname.clone()))
                });
                if !keep {
                    continue;
                }
            }
            merged_unsupported.push(u.clone());
        }
        all_targets.extend(mproj.targets.iter().cloned());
    }
    merged_unsupported.extend(ambiguous_edges);

    let mut sync_group_roots: Vec<PathBuf> = Vec::new();
    let mut recursive_header_roots: Vec<PathBuf> = Vec::new();
    let mut available_configurations: Vec<String> = Vec::new();
    let mut test_target_ids: BTreeMap<String, String> = BTreeMap::new();
    for (_, mproj) in &parsed_members {
        for c in &mproj.available_configurations {
            if !available_configurations.contains(c) {
                available_configurations.push(c.clone());
            }
        }
        for r in &mproj.sync_group_roots {
            if !sync_group_roots.contains(r) {
                sync_group_roots.push(r.clone());
            }
        }
        for r in &mproj.recursive_header_roots {
            if !recursive_header_roots.contains(r) {
                recursive_header_roots.push(r.clone());
            }
        }
        for (tid, hid) in &mproj.test_target_ids {
            test_target_ids.insert(tid.clone(), hid.clone());
        }
    }
    sync_group_roots.sort();
    recursive_header_roots.sort();

    let merged_project = PbxProject {
        source_root: ws.workspace_root.clone(),
        pbxproj_path: primary_pbxproj_path,
        local_spm_packages,
        remote_spm_packages,
        targets: all_targets,
        unsupported_inputs: merged_unsupported,
        sync_group_roots,
        recursive_header_roots,
        cocoapods_pods_root: verified_pods_root,
        available_configurations,
        test_target_ids,
    };

    Ok(ResolvedWorkspaceGraph {
        workspace: ws,
        merged_project,
        effective_target_hint,
        testable_names,
        scheme_file,
    })
}

/// Recursively discover nested sub-`.xcodeproj` (`wrapper.pb-project`) paths referenced by any
/// `.xcodeproj` in `member_paths` (BFS with canonical-path cycle protection, confined to
/// `confine_root`).
fn expand_nested_subproject_members(
    member_paths: &mut Vec<PathBuf>,
    confine_root: &Path,
) -> Result<()> {
    let mut visited: BTreeSet<PathBuf> = member_paths
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| lexically_clean_path(p)))
        .collect();
    let mut idx = 0usize;
    while idx < member_paths.len() {
        let xp = member_paths[idx].clone();
        idx += 1;
        let pbx_path = xp.join("project.pbxproj");
        if !pbx_path.is_file() {
            continue;
        }
        let src_root = xp.parent().unwrap_or(confine_root);
        let subs =
            super::rules::discover_subproject_paths_in_pbxproj(&pbx_path, src_root, confine_root)?;
        for sub in subs {
            let canon = fs::canonicalize(&sub).unwrap_or_else(|_| lexically_clean_path(&sub));
            if visited.insert(canon) {
                member_paths.push(sub);
            }
        }
    }
    Ok(())
}

/// Parse a standalone `.xcodeproj` and recursively merge any nested sub-`.xcodeproj`
/// (`wrapper.pb-project` / `projectReferences`) into a single [`PbxProject`] with resolved
/// cross-project dependency edges. When the project has no nested subprojects, returns the
/// parsed root project directly with zero overhead.
pub fn parse_xcodeproj_with_subprojects_graph<F>(
    xcodeproj_or_pbxproj: &Path,
    confine_root_override: Option<&Path>,
    mut parse_member: F,
) -> Result<PbxProject>
where
    F: FnMut(&Path, &Path) -> Result<PbxProject>,
{
    let xp_dir =
        if xcodeproj_or_pbxproj.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
            xcodeproj_or_pbxproj
                .parent()
                .unwrap_or(xcodeproj_or_pbxproj)
                .to_path_buf()
        } else {
            xcodeproj_or_pbxproj.to_path_buf()
        };
    let root_source_dir = xp_dir
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let confine_root = confine_root_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root_source_dir.clone());

    let mut member_paths = vec![xp_dir.clone()];
    expand_nested_subproject_members(&mut member_paths, &confine_root)?;
    if member_paths.len() <= 1 {
        return parse_member(&xp_dir, &confine_root);
    }

    let mut parsed_members: Vec<(PathBuf, PbxProject)> = Vec::with_capacity(member_paths.len());
    let mut metas: Vec<MemberTargetMeta> = Vec::new();
    let mut raw_edges_by_ns_id: BTreeMap<String, Vec<RawCrossProjectEdge>> = BTreeMap::new();

    for (m_idx, xp_path) in member_paths.iter().enumerate() {
        let mut mproj = parse_member(xp_path, &confine_root)?;
        let xp_norm = lexically_clean_path(xp_path);
        let ns_prefix = display_rel(&xp_norm, &confine_root);
        let cross_refs =
            extract_pbxproj_cross_project_refs(&mproj.pbxproj_path, &mproj.source_root)?;
        let prod_refs = cross_refs.target_product_refs;
        let raw_edges = cross_refs.edges_by_target;

        let mut id_remap: BTreeMap<String, String> = BTreeMap::new();
        for t in &mproj.targets {
            let ns_id = format!("{ns_prefix}::{}", t.id);
            id_remap.insert(t.id.clone(), ns_id.clone());
            metas.push(MemberTargetMeta::for_target(
                m_idx,
                &xp_norm,
                t,
                prod_refs.get(&t.id).cloned().flatten(),
                ns_id.clone(),
            ));
            if let Some(edges) = raw_edges.get(&t.id) {
                raw_edges_by_ns_id.insert(ns_id, edges.clone());
            }
        }
        for t in &mut mproj.targets {
            if let Some(new_id) = id_remap.get(&t.id) {
                t.id = new_id.clone();
            }
            for dep in &mut t.dependency_target_ids {
                if let Some(new_dep) = id_remap.get(dep) {
                    *dep = new_dep.clone();
                }
            }
            for dep in &mut t.dep_keep_headers {
                if let Some(new_dep) = id_remap.get(dep) {
                    *dep = new_dep.clone();
                }
            }
            if !t.dep_embed_subdirs.is_empty() {
                t.dep_embed_subdirs = std::mem::take(&mut t.dep_embed_subdirs)
                    .into_iter()
                    .map(|(dep, subdir)| {
                        let new_dep = id_remap.get(&dep).cloned().unwrap_or(dep);
                        (new_dep, subdir)
                    })
                    .collect();
            }
        }
        remap_test_target_ids(&mut mproj.test_target_ids, &id_remap);
        parsed_members.push((xp_norm, mproj));
    }

    let (targets_with_unresolved_proxy, ambiguous_edges) = link_cross_project_edges(
        &mut parsed_members,
        &metas,
        &raw_edges_by_ns_id,
        &confine_root,
    );

    let primary_pbxproj_path = parsed_members[0].1.pbxproj_path.clone();
    let mut local_spm_packages = Vec::new();
    let mut remote_spm_packages = Vec::new();
    let mut all_targets = Vec::new();
    let mut merged_unsupported = Vec::new();
    let mut sync_group_roots = Vec::new();
    let mut recursive_header_roots = Vec::new();

    for (idx, (_, mproj)) in parsed_members.iter().enumerate() {
        for lp in &mproj.local_spm_packages {
            if !local_spm_packages.contains(lp) {
                local_spm_packages.push(lp.clone());
            }
        }
        for rp in &mproj.remote_spm_packages {
            if !remote_spm_packages
                .iter()
                .any(|x: &PbxRemoteSwiftPackageRef| x.repository_url == rp.repository_url)
            {
                remote_spm_packages.push(rp.clone());
            }
        }
        for u in &mproj.unsupported_inputs {
            if u.category == "cross-project-reference" {
                let keep = u.target.as_ref().is_some_and(|tname| {
                    targets_with_unresolved_proxy.contains(&(idx, tname.clone()))
                });
                if !keep {
                    continue;
                }
            }
            merged_unsupported.push(u.clone());
        }
        for r in &mproj.sync_group_roots {
            if !sync_group_roots.contains(r) {
                sync_group_roots.push(r.clone());
            }
        }
        for r in &mproj.recursive_header_roots {
            if !recursive_header_roots.contains(r) {
                recursive_header_roots.push(r.clone());
            }
        }
        all_targets.extend(mproj.targets.iter().cloned());
    }
    merged_unsupported.extend(ambiguous_edges);
    let mut available_configurations: Vec<String> = Vec::new();
    let mut test_target_ids: BTreeMap<String, String> = BTreeMap::new();
    for (_, mproj) in &parsed_members {
        for c in &mproj.available_configurations {
            if !available_configurations.contains(c) {
                available_configurations.push(c.clone());
            }
        }
        for (tid, hid) in &mproj.test_target_ids {
            test_target_ids.insert(tid.clone(), hid.clone());
        }
    }
    sync_group_roots.sort();
    recursive_header_roots.sort();

    Ok(PbxProject {
        source_root: root_source_dir,
        pbxproj_path: primary_pbxproj_path,
        local_spm_packages,
        remote_spm_packages,
        targets: all_targets,
        unsupported_inputs: merged_unsupported,
        sync_group_roots,
        recursive_header_roots,
        cocoapods_pods_root: None,
        available_configurations,
        test_target_ids,
    })
}

fn remap_test_target_ids(
    test_target_ids: &mut BTreeMap<String, String>,
    id_remap: &BTreeMap<String, String>,
) {
    if test_target_ids.is_empty() {
        return;
    }
    *test_target_ids = std::mem::take(test_target_ids)
        .into_iter()
        .filter_map(|(tid, hid)| {
            let new_tid = id_remap.get(&tid)?.clone();
            let new_hid = id_remap.get(&hid)?.clone();
            Some((new_tid, new_hid))
        })
        .collect();
}

#[cfg(test)]
#[path = "workspace_tests.rs"]
mod tests;
