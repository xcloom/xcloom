//! Direct Engine CocoaPods (`Pods/Pods.xcodeproj` + `Pods/Manifest.lock`) preflight,
//! state-digest cache invalidation, transitive link/embed graph helpers, redundant linker/modulemap
//! flag filtering, and native execution of standard `[CP]` boilerplate script phases.

use super::*;
use crate::pbxproj_build::{
    collect_cocoapods_cache_input_files, detect_project_kind, display_rel,
    ensure_path_confined_to_source_root, substitute_build_variables, verified_generated_pods_root,
    LinuxProjectKind, PbxProject, PbxShellScriptPhase, ResolvedPbxTarget,
    PRODUCT_TYPE_RESOURCE_BUNDLE,
};
use crate::spm_graph::StatHashCache;
use crate::xcframework::ResolvedXcFrameworkSlice;
use crate::xcworkspace::{parse_xcworkspace, parse_xcworkspace_confined};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::fs_clone::clone_or_copy_entry;

/// True when `product_type` is a dependency target the native macOS Direct engine builds itself
/// ([`crate::product_spec::capability`]).
pub(super) fn is_direct_macos_supported_dep_product_type(product_type: &str) -> bool {
    crate::product_spec::capability::supports_identifier(
        product_type,
        crate::product_spec::capability::Engine::Direct,
    )
}

/// True when `phase_name` is one of CocoaPods' standard generated boilerplate script phases
/// that Direct Engine handles natively on trusted builds.
pub(super) fn is_standard_cocoapods_script_phase(phase_name: &str) -> bool {
    let trimmed = phase_name.trim();
    trimmed == "[CP] Check Pods Manifest.lock"
        || trimmed == "[CP] Embed Pods Frameworks"
        || trimmed == "[CP] Copy Pods Resources"
        || trimmed == "[CP] Copy XCFrameworks"
        || trimmed.starts_with("[CP] Check Pods Manifest.lock ")
        || trimmed.starts_with("[CP] Embed Pods Frameworks ")
        || trimmed.starts_with("[CP] Copy Pods Resources ")
        || trimmed.starts_with("[CP] Copy XCFrameworks ")
}

/// Verify whether a repository containing a `Podfile` or `Podfile.lock` has pre-generated
/// CocoaPods artifacts (`Pods/Pods.xcodeproj` referenced from the `.xcworkspace` AND
/// `Pods/Manifest.lock`). Non-CocoaPods repositories return `Ok(())`.
pub(super) fn check_cocoapods_preflight_readiness(
    repo_real: &Path,
    project_candidate: &Path,
) -> std::result::Result<(), String> {
    let candidate_dir = if project_candidate.is_dir()
        && !matches!(
            project_candidate.extension().and_then(|s| s.to_str()),
            Some("xcworkspace" | "xcodeproj")
        ) {
        project_candidate.to_path_buf()
    } else {
        project_candidate
            .parent()
            .unwrap_or(repo_real)
            .to_path_buf()
    };

    let podfile_path = [candidate_dir.join("Podfile"), repo_real.join("Podfile")]
        .into_iter()
        .find(|p| p.is_file());
    let has_podfile = podfile_path.is_some()
        || repo_real.join("Podfile.lock").is_file()
        || candidate_dir.join("Podfile.lock").is_file();
    if !has_podfile {
        return Ok(());
    }

    let missing_reason =
        || "CocoaPods project requires pod install (Pods/Pods.xcodeproj missing)".to_string();

    let Ok((kind, resolved_path)) = detect_project_kind(project_candidate, LinuxProjectKind::Auto)
    else {
        return Err(missing_reason());
    };
    if kind == LinuxProjectKind::XcodeProj {
        let xcodeproj_dir =
            if resolved_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
                resolved_path
                    .parent()
                    .unwrap_or(&resolved_path)
                    .to_path_buf()
            } else {
                resolved_path.clone()
            };
        let is_explicit_xcodeproj = project_candidate
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xcodeproj"))
            || project_candidate.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj");
        let proj_stem = xcodeproj_dir
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let pbx_integrates =
            xcloom_core::pbxproj_cocoapods::xcodeproj_integrates_cocoapods(&xcodeproj_dir)
                .unwrap_or(true);
        // An explicit non-CocoaPods `.xcodeproj` (or one excluded by a sibling `Podfile`'s
        // `project '...'` directive) with zero active CocoaPods references must not be blocked by
        // a sibling `Podfile` belonging to another `.xcodeproj`.
        if xcloom_core::pbxproj_cocoapods::xcodeproj_exempt_from_sibling_podfile(
            proj_stem,
            pbx_integrates,
            is_explicit_xcodeproj,
            podfile_path.as_deref(),
        ) {
            return Ok(());
        }
        return Err(missing_reason());
    }
    if kind != LinuxProjectKind::XcWorkspace {
        return Err(missing_reason());
    }

    let ws_real = fs::canonicalize(&resolved_path).unwrap_or(resolved_path);
    let repo_canon = fs::canonicalize(repo_real).unwrap_or_else(|_| repo_real.to_path_buf());
    let ws = if ws_real.starts_with(&repo_canon) {
        parse_xcworkspace_confined(&ws_real, &repo_canon)
    } else {
        parse_xcworkspace(&ws_real)
    }
    .map_err(|_| missing_reason())?;

    let has_verified_pods = ws
        .projects
        .iter()
        .any(|p| verified_generated_pods_root(p).is_some());
    if has_verified_pods {
        Ok(())
    } else {
        Err(missing_reason())
    }
}

/// Compute a worktree-independent digest of `Pods/Manifest.lock` and all `Pods/**/*.xcconfig`
/// files under `pods_root` so compile and link CAS keys cleanly invalidate after `pod install`.
pub(super) fn compute_cocoapods_state_digest(
    pods_root: Option<&Path>,
    stat_cache: &StatHashCache,
) -> Option<[u8; 32]> {
    let root = pods_root?;
    let mut files = Vec::new();
    collect_cocoapods_cache_input_files(root, &mut files);
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-cocoapods-state-v1\0");
    for f in &files {
        if let Ok((len, d)) = stat_cache.hash_file(f) {
            hasher.update(display_rel(f, root).as_bytes());
            hasher.update(b"\0");
            hasher.update(len.to_le_bytes());
            hasher.update(d);
        }
    }
    Some(hasher.finalize().into())
}

/// True when `target` is a static framework (`com.apple.product-type.framework` with
/// `MACH_O_TYPE = staticlib`, as emitted by CocoaPods `use_frameworks! :linkage => :static`).
pub(super) fn is_static_framework_target(target: &ResolvedPbxTarget) -> bool {
    target.product_type == "com.apple.product-type.framework"
        && target
            .build_settings
            .get("MACH_O_TYPE")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("staticlib"))
}

/// Collect direct and transitive dependency IDs that `target` must link against, walking through
/// static libraries, static frameworks, empty umbrella targets, and CocoaPods `Pods-*` umbrella
/// targets in deterministic pre-order (dependents before transitive dependencies).
pub(super) fn collect_transitive_built_dep_ids_for_link(
    target: &ResolvedPbxTarget,
    dep_graph: Option<&PbxProject>,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut visited = BTreeSet::new();
    let Some(proj) = dep_graph else {
        for dep_id in &target.dependency_target_ids {
            if visited.insert(dep_id.clone()) && built_deps.contains_key(dep_id) {
                ordered.push(dep_id.clone());
            }
        }
        return ordered;
    };

    let targets_by_id: BTreeMap<&str, &ResolvedPbxTarget> =
        proj.targets.iter().map(|t| (t.id.as_str(), t)).collect();

    fn visit(
        dep_id: &str,
        targets_by_id: &BTreeMap<&str, &ResolvedPbxTarget>,
        built_deps: &BTreeMap<String, BuiltDirectTarget>,
        visited: &mut BTreeSet<String>,
        ordered: &mut Vec<String>,
    ) {
        if !visited.insert(dep_id.to_string()) {
            return;
        }
        let Some(dep_art) = built_deps.get(dep_id) else {
            return;
        };
        if dep_art.appex_bundle.is_some()
            || dep_art.product_type == "com.apple.product-type.application"
            || dep_art.product_type == PRODUCT_TYPE_RESOURCE_BUNDLE
        {
            return;
        }
        ordered.push(dep_id.to_string());
        let is_pods_umbrella = targets_by_id
            .get(dep_id)
            .is_some_and(|t| t.name.starts_with("Pods-") || t.name.starts_with("Pods_"));
        let should_recurse = dep_art.product_type == "com.apple.product-type.library.static"
            || (dep_art.product_type == "com.apple.product-type.framework"
                && dep_art.framework_bundle.is_none())
            || dep_art.link_path.is_none()
            || is_pods_umbrella;
        if should_recurse && let Some(dep_t) = targets_by_id.get(dep_id) {
            for next_id in &dep_t.dependency_target_ids {
                visit(next_id, targets_by_id, built_deps, visited, ordered);
            }
        }
    }

    for dep_id in &target.dependency_target_ids {
        visit(
            dep_id,
            &targets_by_id,
            built_deps,
            &mut visited,
            &mut ordered,
        );
    }
    ordered
}

/// Collect all direct and transitive non-appex dependency IDs (plus direct appex targets) whose
/// frameworks, dylibs, `.xcframework`s, or resource bundles must be embedded into `target`'s app
/// bundle.
pub(super) fn collect_transitive_built_dep_ids_for_embed(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
) -> Vec<String> {
    let targets_by_id: BTreeMap<&str, &ResolvedPbxTarget> =
        proj.targets.iter().map(|t| (t.id.as_str(), t)).collect();
    let mut ordered = Vec::new();
    let mut visited = BTreeSet::new();

    fn visit(
        dep_id: &str,
        targets_by_id: &BTreeMap<&str, &ResolvedPbxTarget>,
        built_deps: &BTreeMap<String, BuiltDirectTarget>,
        visited: &mut BTreeSet<String>,
        ordered: &mut Vec<String>,
    ) {
        if !visited.insert(dep_id.to_string()) {
            return;
        }
        let Some(dep_art) = built_deps.get(dep_id) else {
            return;
        };
        if dep_art.product_type == "com.apple.product-type.application" {
            return;
        }
        ordered.push(dep_id.to_string());
        if dep_art.appex_bundle.is_some() {
            return;
        }
        if let Some(dep_t) = targets_by_id.get(dep_id) {
            for next_id in &dep_t.dependency_target_ids {
                visit(next_id, targets_by_id, built_deps, visited, ordered);
            }
        }
    }

    for dep_id in &target.dependency_target_ids {
        visit(
            dep_id,
            &targets_by_id,
            built_deps,
            &mut visited,
            &mut ordered,
        );
    }
    ordered
}

/// Canonical case-sensitive linker name match shared by CocoaPods linker-flag filtering and
/// `action_plan/link.rs` system framework/library deduplication.
pub(crate) fn dep_matches_link_name(product_name: &str, module_name: &str, raw_name: &str) -> bool {
    let stripped_raw = raw_name.strip_prefix("lib").unwrap_or(raw_name);
    let stripped_prod = product_name.strip_prefix("lib").unwrap_or(product_name);
    product_name == raw_name
        || module_name == raw_name
        || stripped_prod == raw_name
        || stripped_prod == stripped_raw
        || module_name == stripped_raw
}

pub(super) fn built_dep_matches_link_name(dep: &BuiltDirectTarget, raw_name: &str) -> bool {
    dep_matches_link_name(&dep.product_name, &dep.module_name, raw_name)
}

pub(super) fn xcframework_matches_link_name(
    xcf: &ResolvedXcFrameworkSlice,
    raw_name: &str,
) -> bool {
    let stripped_raw = raw_name.strip_prefix("lib").unwrap_or(raw_name);
    if xcf.xcframework_name.eq_ignore_ascii_case(raw_name)
        || xcf.xcframework_name.eq_ignore_ascii_case(stripped_raw)
    {
        return true;
    }
    if let Some(stem) = xcf.library_path.file_stem().and_then(|s| s.to_str()) {
        let stripped_stem = stem.strip_prefix("lib").unwrap_or(stem);
        if stem.eq_ignore_ascii_case(raw_name) || stripped_stem.eq_ignore_ascii_case(stripped_raw) {
            return true;
        }
    }
    false
}

/// Remove redundant `-l<Pod>` / `-framework <Pod>` flags emitted by `Pods-*.xcconfig` when Direct
/// Engine already passes the built Pod target archive/framework or resolved `.xcframework` slice.
/// Preserves `-ObjC`, `-all_load`, and all system/SDK library & framework flags.
pub(super) fn filter_redundant_pod_linker_flags(
    other_ldflags: &[String],
    linked_deps: &[&BuiltDirectTarget],
    xcframeworks: &[&ResolvedXcFrameworkSlice],
) -> Vec<String> {
    if linked_deps.is_empty() && xcframeworks.is_empty() {
        return other_ldflags.to_vec();
    }
    let is_provided = |name: &str| -> bool {
        linked_deps
            .iter()
            .any(|d| built_dep_matches_link_name(d, name))
            || xcframeworks
                .iter()
                .any(|x| xcframework_matches_link_name(x, name))
    };

    let mut out = Vec::with_capacity(other_ldflags.len());
    let mut i = 0usize;
    while i < other_ldflags.len() {
        let tok = other_ldflags[i].as_str();
        if tok == "-Xlinker"
            && let Some(arg) = other_ldflags.get(i + 1).map(String::as_str)
        {
            if arg == "-framework" || arg == "-weak_framework" || arg == "-l" {
                if other_ldflags.get(i + 2).map(String::as_str) == Some("-Xlinker")
                    && let Some(name) = other_ldflags.get(i + 3)
                    && is_provided(name)
                {
                    i += 4;
                    continue;
                }
                if let Some(name) = other_ldflags.get(i + 2)
                    && name != "-Xlinker"
                    && is_provided(name)
                {
                    i += 3;
                    continue;
                }
            } else if let Some(lib_name) = arg.strip_prefix("-l").filter(|s| !s.is_empty())
                && is_provided(lib_name)
            {
                i += 2;
                continue;
            }
            out.push(other_ldflags[i].clone());
            out.push(other_ldflags[i + 1].clone());
            i += 2;
            continue;
        }
        if tok == "-framework" || tok == "-weak_framework" || tok == "-l" {
            if let Some(next) = other_ldflags.get(i + 1)
                && is_provided(next)
            {
                i += 2;
                continue;
            }
        } else if let Some(lib_name) = tok.strip_prefix("-l").filter(|s| !s.is_empty())
            && is_provided(lib_name)
        {
            i += 1;
            continue;
        }
        out.push(other_ldflags[i].clone());
        i += 1;
    }
    out
}

fn extract_modulemap_declared_names(mm_path: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(stem) = mm_path.file_stem().and_then(|s| s.to_str())
        && stem != "module"
        && !stem.is_empty()
    {
        names.push(stem.to_string());
    }
    if let Ok(raw) = fs::read_to_string(mm_path) {
        for line in raw.lines() {
            let trimmed = line.trim();
            let rest = trimmed
                .strip_prefix("framework module ")
                .or_else(|| trimmed.strip_prefix("module "));
            if let Some(r) = rest {
                let name = r
                    .split(|c: char| c.is_ascii_whitespace() || c == '{')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !name.is_empty()
                    && name != "*"
                    && !name.contains('.')
                    && !names.iter().any(|n| n == name)
                {
                    names.push(name.to_string());
                }
            }
        }
    }
    names
}

/// Strip duplicate `-fmodule-map-file=...` flags from `OTHER_SWIFT_FLAGS` (`is_swift_flags=true`)
/// or `OTHER_CFLAGS`/`OTHER_CPLUSPLUSFLAGS` (`is_swift_flags=false`) when Direct Engine already
/// stages that module via `dep_framework_dirs` or `dep_modulemaps` (or when the referenced file
/// does not exist on disk), preventing Clang `redefinition of module` errors.
pub(super) fn filter_duplicate_pod_modulemap_flags(
    flags: &[String],
    provided_module_names: &BTreeSet<String>,
    is_swift_flags: bool,
) -> Vec<String> {
    let should_drop_mm = |mm_str: &str| -> bool {
        let p = Path::new(mm_str);
        if !p.is_file() {
            return true;
        }
        if provided_module_names.is_empty() {
            return false;
        }
        extract_modulemap_declared_names(p)
            .iter()
            .any(|n| provided_module_names.contains(n))
    };

    let mut out = Vec::with_capacity(flags.len());
    let mut i = 0usize;
    while i < flags.len() {
        let tok = flags[i].as_str();
        if is_swift_flags && tok == "-Xcc" {
            if let Some(next) = flags.get(i + 1) {
                if let Some(mm_str) = next.strip_prefix("-fmodule-map-file=") {
                    if should_drop_mm(mm_str) {
                        i += 2;
                        continue;
                    }
                } else if next == "-fmodule-map-file"
                    && flags.get(i + 2).map(String::as_str) == Some("-Xcc")
                    && let Some(mm_str) = flags.get(i + 3)
                    && should_drop_mm(mm_str)
                {
                    i += 4;
                    continue;
                }
            }
        } else if !is_swift_flags {
            if let Some(mm_str) = tok.strip_prefix("-fmodule-map-file=") {
                if should_drop_mm(mm_str) {
                    i += 1;
                    continue;
                }
            } else if tok == "-fmodule-map-file"
                && let Some(mm_str) = flags.get(i + 1)
                && should_drop_mm(mm_str)
            {
                i += 2;
                continue;
            }
        }
        out.push(flags[i].clone());
        i += 1;
    }
    out
}

/// Collect module names already staged by `dep_framework_dirs` and `dep_modulemaps` so duplicate
/// `Pods-*.xcconfig` `-fmodule-map-file=` flags can be filtered cleanly.
pub(super) fn collect_provided_dep_module_names(
    dep_framework_dirs: &[PathBuf],
    dep_modulemaps: &[PathBuf],
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for fw_dir in dep_framework_dirs {
        if let Ok(rd) = fs::read_dir(fw_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("framework"))
                {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        names.insert(stem.to_string());
                        names.insert(crate::pbxproj_build::c99_ext_identifier(stem));
                    }
                    let mm = p.join("Modules/module.modulemap");
                    if mm.is_file() {
                        for n in extract_modulemap_declared_names(&mm) {
                            names.insert(n);
                        }
                    }
                }
            }
        }
    }
    for mm in dep_modulemaps {
        for n in extract_modulemap_declared_names(mm) {
            names.insert(n);
        }
    }
    names
}

/// Execute one standard CocoaPods `[CP]` script phase natively on trusted builds.
/// Returns `Ok(true)` only when a file inside `bundle_dir` was actually written or modified.
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_native_cocoapods_script_phase(
    phase: &PbxShellScriptPhase,
    target: &ResolvedPbxTarget,
    base_vars: &BTreeMap<String, String>,
    expanded_outputs: &[PathBuf],
    source_root: &Path,
    bundle_dir: &Path,
    is_macos_bundle: bool,
    ctx: &DirectBuildCtx<'_>,
) -> Result<bool> {
    let trimmed = phase.name.trim();
    if trimmed == "[CP] Check Pods Manifest.lock"
        || trimmed.starts_with("[CP] Check Pods Manifest.lock ")
    {
        let pods_root = base_vars
            .get("PODS_ROOT")
            .map(|v| PathBuf::from(substitute_build_variables(v, base_vars)))
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| source_root.join("Pods"));
        let manifest_lock = pods_root.join("Manifest.lock");
        if !manifest_lock.is_file() {
            bail!(
                "CocoaPods project requires pod install ({} missing)",
                manifest_lock.display()
            );
        }
        let podfile_dir = base_vars
            .get("PODS_PODFILE_DIR_PATH")
            .map(|v| PathBuf::from(substitute_build_variables(v, base_vars)))
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| pods_root.parent().unwrap_or(source_root).to_path_buf());
        let podfile_lock = podfile_dir.join("Podfile.lock");
        if podfile_lock.is_file() {
            let m_bytes = fs::read(&manifest_lock)
                .with_context(|| format!("reading {}", manifest_lock.display()))?;
            let p_bytes = fs::read(&podfile_lock)
                .with_context(|| format!("reading {}", podfile_lock.display()))?;
            if m_bytes != p_bytes {
                bail!(
                    "The sandbox is not in sync with the Podfile.lock. Run 'pod install' or update your CocoaPods installation."
                );
            }
        }
        for out in expanded_outputs {
            if fs::read(out).ok().as_deref() != Some(b"SUCCESS\n".as_slice()) {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(out, b"SUCCESS\n")
                    .with_context(|| format!("writing {}", out.display()))?;
            }
        }
        return Ok(false);
    }

    if trimmed == "[CP] Embed Pods Frameworks"
        || trimmed.starts_with("[CP] Embed Pods Frameworks ")
        || trimmed == "[CP] Copy XCFrameworks"
        || trimmed.starts_with("[CP] Copy XCFrameworks ")
    {
        return Ok(false);
    }

    if trimmed == "[CP] Copy Pods Resources" || trimmed.starts_with("[CP] Copy Pods Resources ") {
        return copy_loose_cocoapods_resources_from_script(
            phase,
            target,
            base_vars,
            source_root,
            bundle_dir,
            is_macos_bundle,
            ctx,
        );
    }

    Ok(false)
}

/// Expand Xcode `$(VAR)`, shell `${VAR}`, AND bare shell `$VAR` references (such as
/// `$PODS_ROOT/MyPod/a.json` or `$PODS_CONFIGURATION_BUILD_DIR/Foo.bundle` emitted by real
/// CocoaPods `Pods-*-resources.sh` scripts).
pub(super) fn expand_cocoapods_shell_vars(raw: &str, vars: &BTreeMap<String, String>) -> String {
    let first_pass = substitute_build_variables(raw, vars);
    let bytes = first_pass.as_bytes();
    let mut out = String::with_capacity(first_pass.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next.is_ascii_alphabetic() || next == b'_' {
                let start = i + 1;
                let mut end = start + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let name = &first_pass[start..end];
                if let Some(val) = vars.get(name) {
                    out.push_str(&substitute_build_variables(val, vars));
                    i = end;
                    continue;
                }
            }
        }
        let ch = first_pass[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn extract_quoted_arg_after(line: &str, prefix: &str) -> Option<String> {
    let rest = line.trim().strip_prefix(prefix)?.trim();
    if let Some(inner) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                let next = chars.next()?;
                if matches!(next, '"' | '\\' | '$' | '`') {
                    out.push(next);
                } else {
                    out.push('\\');
                    out.push(next);
                }
            } else if c == '"' {
                return Some(out);
            } else {
                out.push(c);
            }
        }
        None
    } else if let Some(inner) = rest.strip_prefix('\'') {
        let end = inner.find('\'')?;
        Some(inner[..end].to_string())
    } else {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if c.is_whitespace() || c == ';' {
                break;
            } else {
                out.push(c);
            }
        }
        (!out.is_empty()).then_some(out)
    }
}

/// True when a CocoaPods loose resource path requires Xcode resource compilation (`ibtool`,
/// `actool`, `momc`, or `mapc`) rather than a raw copy into `.app`.
pub(super) fn is_uncompiled_cocoapods_resource_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "xib"
                    | "storyboard"
                    | "xcassets"
                    | "xcdatamodel"
                    | "xcdatamodeld"
                    | "xcmappingmodel"
            )
        })
}

fn eval_single_config_clause(
    clause: &str,
    active_configuration: &str,
    allow_glob: bool,
) -> Option<bool> {
    let cleaned = clause
        .trim()
        .trim_start_matches("[[")
        .trim_start_matches('[')
        .trim_end_matches("]]")
        .trim_end_matches(']')
        .trim();
    let (lhs, op, rhs) = if let Some((l, r)) = cleaned.split_once("!=") {
        (l.trim(), "!=", r.trim())
    } else if let Some((l, r)) = cleaned.split_once("==") {
        (l.trim(), "==", r.trim())
    } else if let Some((l, r)) = cleaned.split_once('=') {
        (l.trim(), "=", r.trim())
    } else {
        return None;
    };
    fn strip_q(s: &str) -> (&str, bool) {
        let t = s.trim();
        if t.len() >= 2
            && ((t.starts_with('"') && t.ends_with('"'))
                || (t.starts_with('\'') && t.ends_with('\'')))
        {
            (&t[1..t.len() - 1], true)
        } else {
            (t, false)
        }
    }
    let (lq, l_quoted) = strip_q(lhs);
    let (rq, r_quoted) = strip_q(rhs);
    let is_cfg_var = |s: &str| matches!(s, "$CONFIGURATION" | "${CONFIGURATION}");
    let (target_val, pattern_unquoted) = if is_cfg_var(lq) {
        (rq, !r_quoted)
    } else if is_cfg_var(rq) {
        (lq, !l_quoted)
    } else {
        return None;
    };
    let eq = if active_configuration.is_empty() {
        false
    } else if allow_glob
        && (pattern_unquoted || target_val.contains('*') || target_val.contains('?'))
    {
        // In bash `[[ "$CONFIGURATION" == Debug* ]]` or `[[ "$CONFIGURATION" == *"Debug"* ]]`,
        // unquoted glob metacharacters match via wildcard; strip embedded quotes from pattern.
        let cleaned_pat = target_val.replace(['"', '\''], "");
        crate::xcconfig::wildcard_match(&cleaned_pat, active_configuration, false)
    } else {
        active_configuration == target_val
    };
    Some(if op == "!=" { !eq } else { eq })
}

fn eval_cocoapods_config_guard_line(line: &str, active_configuration: &str) -> Option<bool> {
    let trimmed = line.trim();
    let cond_raw = trimmed
        .strip_prefix("if ")
        .or_else(|| trimmed.strip_prefix("elif "))?
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if !cond_raw.contains("CONFIGURATION") {
        return None;
    }
    let allow_glob = cond_raw.contains("[[");
    // Normalize POSIX `[ ... -o ... ]` / `[ ... -a ... ]` inside single-bracket tests.
    let normalized = cond_raw.replace(" -o ", " || ").replace(" -a ", " && ");
    let mut any_or_matched = false;
    let mut saw_clause = false;
    for or_part in normalized.split("||") {
        let mut and_ok = true;
        let mut saw_and = false;
        for and_part in or_part.split("&&") {
            if let Some(m) = eval_single_config_clause(and_part, active_configuration, allow_glob) {
                saw_and = true;
                saw_clause = true;
                if !m {
                    and_ok = false;
                }
            }
        }
        if saw_and && and_ok {
            any_or_matched = true;
        }
    }
    saw_clause.then_some(any_or_matched)
}

#[derive(Debug, Clone, Copy)]
struct ResourcesScriptIfFrame {
    is_config_guard: bool,
    any_branch_matched: bool,
    currently_active: bool,
}

#[derive(Debug, Clone, Copy)]
struct ResourcesScriptCaseFrame {
    is_config_case: bool,
    branch_active: bool,
    any_branch_matched: bool,
}

fn eval_case_pattern_matches(pattern_header: &str, active_configuration: &str) -> bool {
    let pats = pattern_header.trim().trim_start_matches('(').trim();
    for pat in pats.split('|') {
        let p = pat.trim().trim_matches('"').trim_matches('\'');
        if p == "*" || crate::xcconfig::wildcard_match(p, active_configuration, false) {
            return true;
        }
    }
    false
}

/// Extract active `install_resource` arguments from a CocoaPods `Pods-*-resources.sh` script for
/// `active_configuration`, honoring `if`/`elif`/`else`/`fi` guards and `case "$CONFIGURATION" in`
/// blocks, backslash continuations, and escaped quotes.
pub(super) fn parse_cocoapods_resources_script_entries(
    raw: &str,
    active_configuration: &str,
) -> Vec<String> {
    // Join backslash line continuations first so multiline `install_resource \` works cleanly.
    let mut logical_lines: Vec<String> = Vec::new();
    let mut cur_line = String::new();
    for raw_line in raw.lines() {
        let no_cr = raw_line.trim_end_matches('\r');
        if let Some(prefix) = no_cr.strip_suffix('\\') {
            cur_line.push_str(prefix);
            cur_line.push(' ');
        } else {
            cur_line.push_str(no_cr);
            logical_lines.push(std::mem::take(&mut cur_line));
        }
    }
    if !cur_line.trim().is_empty() {
        logical_lines.push(cur_line);
    }

    let mut entries = Vec::new();
    let mut stack: Vec<ResourcesScriptIfFrame> = Vec::new();
    let mut case_stack: Vec<ResourcesScriptCaseFrame> = Vec::new();
    let mut in_func_def = false;
    let mut func_brace_depth: usize = 0;

    let is_active = |if_s: &[ResourcesScriptIfFrame], case_s: &[ResourcesScriptCaseFrame]| {
        if_s.iter().all(|f| f.currently_active) && case_s.iter().all(|c| c.branch_active)
    };

    for raw_line in &logical_lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Skip boilerplate shell function definitions (e.g. `install_resource() { ... }`),
        // tracking brace depth so nested `{ ... }` inside the function body do not exit early.
        if !in_func_def
            && (trimmed.starts_with("install_resource()")
                || trimmed.starts_with("function install_resource")
                || trimmed.ends_with("() {"))
        {
            let opens = trimmed.matches('{').count();
            let closes = trimmed.matches('}').count();
            if opens > closes {
                in_func_def = true;
                func_brace_depth = opens - closes;
            }
            continue;
        }
        if in_func_def {
            if raw_line.starts_with('}') && func_brace_depth <= 1 {
                in_func_def = false;
                func_brace_depth = 0;
            } else {
                let opens = trimmed.matches('{').count();
                let closes = trimmed.matches('}').count();
                func_brace_depth = func_brace_depth
                    .saturating_add(opens)
                    .saturating_sub(closes);
                if func_brace_depth == 0 {
                    in_func_def = false;
                }
            }
            continue;
        }

        if trimmed.starts_with("case ") && trimmed.contains(" in") {
            let is_cfg = trimmed.contains("$CONFIGURATION") || trimmed.contains("${CONFIGURATION}");
            case_stack.push(ResourcesScriptCaseFrame {
                is_config_case: is_cfg,
                branch_active: !is_cfg,
                any_branch_matched: false,
            });
            continue;
        }
        if trimmed == "esac" || trimmed.starts_with("esac;") || trimmed.starts_with("esac ") {
            case_stack.pop();
            continue;
        }
        if let Some(top_case) = case_stack.last_mut()
            && top_case.is_config_case
        {
            if trimmed == ";;" {
                top_case.branch_active = false;
                continue;
            }
            if let Some((pat_hdr, after_paren)) = trimmed.split_once(')') {
                let looks_like_case_arm = !pat_hdr.contains('=')
                    && !pat_hdr.contains("install_resource")
                    && !pat_hdr.trim().starts_with("if ")
                    && !pat_hdr.trim().starts_with("elif ");
                if looks_like_case_arm {
                    let matched = !top_case.any_branch_matched
                        && eval_case_pattern_matches(pat_hdr, active_configuration);
                    top_case.branch_active = matched;
                    if matched {
                        top_case.any_branch_matched = true;
                    }
                    let rest_after = after_paren.trim();
                    if !rest_after.is_empty() {
                        let ends_arm = rest_after.ends_with(";;");
                        let stmt = rest_after.trim_end_matches(";;").trim();
                        if is_active(&stack, &case_stack)
                            && let Some(raw_res) =
                                extract_quoted_arg_after(stmt, "install_resource ")
                        {
                            entries.push(raw_res);
                        }
                        if ends_arm && let Some(tc) = case_stack.last_mut() {
                            tc.branch_active = false;
                        }
                    }
                    continue;
                }
            }
        }

        if trimmed.starts_with("if ") {
            let frame = match eval_cocoapods_config_guard_line(trimmed, active_configuration) {
                Some(matched) => ResourcesScriptIfFrame {
                    is_config_guard: true,
                    any_branch_matched: matched,
                    currently_active: matched,
                },
                None => ResourcesScriptIfFrame {
                    is_config_guard: false,
                    any_branch_matched: true,
                    currently_active: true,
                },
            };
            stack.push(frame);
            // Handle single-line `if [[ "$CONFIGURATION" == "Debug" ]]; then install_resource "..."; fi`
            if let Some((_, after_then)) = trimmed.split_once("; then") {
                let body_part = after_then
                    .trim()
                    .trim_end_matches("fi")
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if is_active(&stack, &case_stack)
                    && let Some(res) = extract_quoted_arg_after(body_part, "install_resource ")
                {
                    entries.push(res);
                }
            }
            if trimmed == "fi" || trimmed.ends_with("; fi") || trimmed.ends_with(" fi") {
                stack.pop();
            }
            continue;
        }
        if trimmed.starts_with("elif ") {
            if let Some(top) = stack.last_mut()
                && top.is_config_guard
            {
                if top.any_branch_matched {
                    top.currently_active = false;
                } else if let Some(matched) =
                    eval_cocoapods_config_guard_line(trimmed, active_configuration)
                {
                    top.currently_active = matched;
                    if matched {
                        top.any_branch_matched = true;
                    }
                } else {
                    top.currently_active = false;
                }
            }
            continue;
        }
        if trimmed == "else" || trimmed.starts_with("else ") || trimmed.starts_with("else;") {
            if let Some(top) = stack.last_mut()
                && top.is_config_guard
            {
                top.currently_active = !top.any_branch_matched;
                top.any_branch_matched = true;
            }
            continue;
        }
        if trimmed == "fi" || trimmed.starts_with("fi;") || trimmed.starts_with("fi ") {
            stack.pop();
            continue;
        }

        let stmt = trimmed
            .strip_prefix("then ")
            .map(str::trim)
            .unwrap_or(trimmed);
        let ends_case_arm = stmt.ends_with(";;");
        let stmt = stmt.trim_end_matches(";;").trim();
        if is_active(&stack, &case_stack)
            && let Some(raw_res) = extract_quoted_arg_after(stmt, "install_resource ")
        {
            entries.push(raw_res);
        }
        if ends_case_arm
            && let Some(tc) = case_stack.last_mut()
            && tc.is_config_case
        {
            tc.branch_active = false;
        }
    }
    entries
}

fn resolve_cocoapods_resources_script_path(
    phase: &PbxShellScriptPhase,
    base_vars: &BTreeMap<String, String>,
    source_root: &Path,
) -> Option<PathBuf> {
    let script_rel = phase.shell_script.lines().find_map(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return None;
        }
        let cand = trimmed
            .strip_prefix("/bin/sh -e ")
            .or_else(|| trimmed.strip_prefix("/bin/sh "))
            .or_else(|| trimmed.strip_prefix("/bin/bash -e "))
            .or_else(|| trimmed.strip_prefix("/bin/bash "))
            .or_else(|| trimmed.strip_prefix("sh -e "))
            .or_else(|| trimmed.strip_prefix("sh "))
            .or_else(|| trimmed.strip_prefix("bash -e "))
            .or_else(|| trimmed.strip_prefix("bash "))
            .unwrap_or(trimmed)
            .trim();
        let unquoted = cand.trim_matches('"').trim_matches('\'');
        if unquoted.ends_with("-resources.sh") {
            Some(unquoted.to_string())
        } else {
            None
        }
    })?;

    let script_path = PathBuf::from(expand_cocoapods_shell_vars(&script_rel, base_vars));
    if !script_path.is_file()
        || ensure_path_confined_to_source_root(
            &script_path,
            source_root,
            "CocoaPods resources script",
        )
        .is_err()
    {
        return None;
    }
    Some(script_path)
}

/// Inspect active `[CP] Copy Pods Resources` scripts across `targets` for `configuration` and
/// return a preflight fallback reason ONLY when an active uncompiled resource requires a macOS
/// Xcode compiler (`ibtool`, `momc`, or `mapc`) that is unavailable in `developer_dir`.
pub(super) fn check_cocoapods_resources_scripts_for_uncompiled(
    proj: &PbxProject,
    targets: &[&ResolvedPbxTarget],
    configuration: &str,
    developer_dir: Option<&Path>,
) -> Option<String> {
    for target in targets {
        for phase in &target.shell_script_phases {
            let trimmed = phase.name.trim();
            if trimmed != "[CP] Copy Pods Resources"
                && !trimmed.starts_with("[CP] Copy Pods Resources ")
            {
                continue;
            }
            let mut vars = target.build_settings.clone();
            vars.entry("CONFIGURATION".into())
                .or_insert_with(|| configuration.to_string());
            vars.entry("SRCROOT".into())
                .or_insert_with(|| proj.source_root.display().to_string());
            vars.entry("PROJECT_DIR".into())
                .or_insert_with(|| proj.source_root.display().to_string());
            if let Some(ref pods_root) = proj.cocoapods_pods_root {
                vars.entry("PODS_ROOT".into())
                    .or_insert_with(|| pods_root.display().to_string());
            }
            let Some(script_path) =
                resolve_cocoapods_resources_script_path(phase, &vars, &proj.source_root)
            else {
                continue;
            };
            let Ok(raw) = fs::read_to_string(&script_path) else {
                continue;
            };
            let active_cfg = vars
                .get("CONFIGURATION")
                .map(String::as_str)
                .unwrap_or(configuration);
            for raw_res in parse_cocoapods_resources_script_entries(&raw, active_cfg) {
                let expanded = expand_cocoapods_shell_vars(&raw_res, &vars);
                let res_path = PathBuf::from(&expanded);
                let ext = res_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(ext.as_str(), "xib" | "storyboard")
                    && !super::toolchain::developer_dir_has_ibtool(developer_dir)
                {
                    return Some(format!(
                        "target '{}' CocoaPods resources script '{}' installs '{}' and 'ibtool' is unavailable in DEVELOPER_DIR",
                        target.name,
                        display_rel(&script_path, &proj.source_root),
                        display_rel(&res_path, &proj.source_root)
                    ));
                }
                if matches!(ext.as_str(), "xcdatamodel" | "xcdatamodeld")
                    && !super::toolchain::developer_dir_has_momc(developer_dir)
                {
                    return Some(format!(
                        "target '{}' CocoaPods resources script '{}' installs '{}' and 'momc' is unavailable in DEVELOPER_DIR",
                        target.name,
                        display_rel(&script_path, &proj.source_root),
                        display_rel(&res_path, &proj.source_root)
                    ));
                }
                if ext == "xcmappingmodel" && !developer_dir_has_mapc(developer_dir) {
                    return Some(format!(
                        "target '{}' CocoaPods resources script '{}' installs '{}' and 'mapc' is unavailable in DEVELOPER_DIR",
                        target.name,
                        display_rel(&script_path, &proj.source_root),
                        display_rel(&res_path, &proj.source_root)
                    ));
                }
            }
        }
    }
    None
}

fn collect_tree_snapshot(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("reading directory {}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let meta = fs::symlink_metadata(&p).with_context(|| format!("stat {}", p.display()))?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&p)?;
            let mut marker = b"L:".to_vec();
            marker.extend_from_slice(link_target.to_string_lossy().as_bytes());
            out.insert(rel, marker);
        } else if meta.is_dir() {
            out.insert(rel, b"D:".to_vec());
            collect_tree_snapshot(root, &p, out)?;
        } else if meta.is_file() {
            let mut data = b"F:".to_vec();
            data.extend_from_slice(&fs::read(&p)?);
            out.insert(rel, data);
        }
    }
    Ok(())
}

fn dirs_have_identical_contents(src_dir: &Path, dst_dir: &Path) -> Result<bool> {
    if !dst_dir.is_dir() {
        return Ok(false);
    }
    let mut src_snap = BTreeMap::new();
    let mut dst_snap = BTreeMap::new();
    collect_tree_snapshot(src_dir, src_dir, &mut src_snap)?;
    collect_tree_snapshot(dst_dir, dst_dir, &mut dst_snap)?;
    Ok(src_snap == dst_snap)
}

#[allow(clippy::too_many_arguments)]
fn copy_loose_cocoapods_resources_from_script(
    phase: &PbxShellScriptPhase,
    target: &ResolvedPbxTarget,
    base_vars: &BTreeMap<String, String>,
    source_root: &Path,
    bundle_dir: &Path,
    is_macos_bundle: bool,
    ctx: &DirectBuildCtx<'_>,
) -> Result<bool> {
    let Some(script_path) = resolve_cocoapods_resources_script_path(phase, base_vars, source_root)
    else {
        return Ok(false);
    };

    let raw = fs::read_to_string(&script_path)
        .with_context(|| format!("reading {}", script_path.display()))?;
    let res_dest_dir = if is_macos_bundle {
        let r = bundle_dir.join("Contents/Resources");
        fs::create_dir_all(&r)?;
        r
    } else {
        bundle_dir.to_path_buf()
    };

    let active_cfg = base_vars
        .get("CONFIGURATION")
        .map(String::as_str)
        .unwrap_or("");
    let mut mutated = false;
    let mut uncompiled_ib: Vec<PathBuf> = Vec::new();
    let mut uncompiled_xcassets: Vec<PathBuf> = Vec::new();
    let mut uncompiled_mom: Vec<PathBuf> = Vec::new();
    let mut uncompiled_mapc: Vec<PathBuf> = Vec::new();

    for raw_res in parse_cocoapods_resources_script_entries(&raw, active_cfg) {
        let expanded = expand_cocoapods_shell_vars(&raw_res, base_vars);
        let src_path = PathBuf::from(&expanded);
        if raw_res.contains("PODS_CONFIGURATION_BUILD_DIR")
            || raw_res.contains("BUILT_PRODUCTS_DIR")
        {
            continue;
        }
        if !src_path.exists()
            || ensure_path_confined_to_source_root(&src_path, source_root, "CocoaPods resource")
                .is_err()
        {
            continue;
        }
        if is_uncompiled_cocoapods_resource_path(&src_path) {
            let ext = src_path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            match ext.as_str() {
                "xib" | "storyboard" => uncompiled_ib.push(src_path),
                "xcassets" => uncompiled_xcassets.push(src_path),
                "xcdatamodel" | "xcdatamodeld" => uncompiled_mom.push(src_path),
                "xcmappingmodel" => uncompiled_mapc.push(src_path),
                _ => {}
            }
            continue;
        }
        let Some(fname) = src_path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let dst = res_dest_dir.join(fname);
        if src_path.is_file() {
            let src_bytes = fs::read(&src_path)?;
            if fs::read(&dst).ok().as_deref() != Some(src_bytes.as_slice()) {
                fs::create_dir_all(&res_dest_dir)?;
                fs::write(&dst, &src_bytes)?;
                mutated = true;
            }
        } else if src_path.is_dir() && !dirs_have_identical_contents(&src_path, &dst)? {
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    fs::remove_dir_all(&dst)?;
                } else {
                    fs::remove_file(&dst)?;
                }
            }
            fs::create_dir_all(&res_dest_dir)?;
            clone_or_copy_entry(&src_path, &dst)?;
            mutated = true;
        }
    }

    if !uncompiled_ib.is_empty()
        || !uncompiled_xcassets.is_empty()
        || !uncompiled_mom.is_empty()
        || !uncompiled_mapc.is_empty()
    {
        let tc = ctx.tc;
        let min_os = resolve_target_min_os(target, tc, None)?;
        let dev_lang = target
            .build_settings
            .get("DEVELOPMENT_LANGUAGE")
            .cloned()
            .unwrap_or_else(|| "en".to_string());
        let device_families = resolve_target_devices(
            tc.platform,
            target
                .build_settings
                .get("TARGETED_DEVICE_FAMILY")
                .map(String::as_str),
        );
        if !uncompiled_ib.is_empty() {
            let compiled = compile_ibtool_to_cas(
                &uncompiled_ib,
                source_root,
                &target.module_name,
                &min_os,
                &device_families,
                ctx,
            )?;
            materialize_ibtool_cas(&compiled, &res_dest_dir)?;
            mutated = true;
        }
        if !uncompiled_xcassets.is_empty() {
            let _ = compile_xcassets_actool_cached(
                &ActoolRequest {
                    catalogs: &uncompiled_xcassets,
                    source_root,
                    dest_bundle_dir: Some(&res_dest_dir),
                    min_os: &min_os,
                    app_icon_name: None,
                    accent_color_name: None,
                    widget_bg_color_name: None,
                    device_families: &device_families,
                    dev_lang: &dev_lang,
                    generate_swift_asset_symbols: false,
                    generate_swift_asset_symbol_extensions: false,
                    asset_optimization: resolve_asset_catalog_optimization(&target.build_settings),
                },
                ctx,
            )?;
            mutated = true;
        }
        if !uncompiled_mom.is_empty() {
            compile_momc_cached(
                &uncompiled_mom,
                source_root,
                &res_dest_dir,
                &target.module_name,
                &min_os,
                ctx,
            )?;
            mutated = true;
        }
        if !uncompiled_mapc.is_empty() {
            compile_mapc_cached(&uncompiled_mapc, source_root, &res_dest_dir, ctx)?;
            mutated = true;
        }
    }

    Ok(mutated)
}
