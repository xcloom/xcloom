use super::*;
use crate::pbxproj_build::{
    display_rel, ensure_safe_bundle_leaf_name, substitute_build_variables, PbxProject,
    PbxSourceFile, ResolvedPbxTarget, SourceLanguage,
};
use crate::spm_graph::StatHashCache;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub(super) fn target_defines_module(target: &ResolvedPbxTarget) -> bool {
    target
        .build_settings
        .get("DEFINES_MODULE")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("YES"))
}

pub(super) fn target_needs_framework_module_staging(target: &ResolvedPbxTarget) -> bool {
    target.product_type == "com.apple.product-type.framework"
        && (target_defines_module(target)
            || !target.public_headers.is_empty()
            || !target.private_headers.is_empty()
            || target.modulemap_file.is_some())
}

pub(super) fn target_needs_static_module_staging(target: &ResolvedPbxTarget) -> bool {
    target.product_type == "com.apple.product-type.library.static"
        && (target.modulemap_file.is_some()
            || (target_defines_module(target) && !target.public_headers.is_empty()))
}

pub(super) fn target_clang_enable_modules(target: &ResolvedPbxTarget) -> bool {
    target
        .build_settings
        .get("CLANG_ENABLE_MODULES")
        .map(|v| !v.trim().eq_ignore_ascii_case("NO"))
        .unwrap_or(true)
}

pub(super) fn resolve_swift_objc_header_name(
    target: &ResolvedPbxTarget,
    force_emit: bool,
) -> Result<Option<String>> {
    let has_objc_sources = target
        .sources
        .iter()
        .any(|s| matches!(s.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp));
    if !has_objc_sources && !force_emit {
        return Ok(None);
    }
    let raw = target
        .build_settings
        .get("SWIFT_OBJC_INTERFACE_HEADER_NAME")
        .map(|v| substitute_build_variables(v, &target.build_settings))
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| format!("{}-Swift.h", target.module_name));
    ensure_safe_bundle_leaf_name(&raw, "SWIFT_OBJC_INTERFACE_HEADER_NAME")?;
    Ok(Some(raw))
}

#[derive(Debug, Clone)]
pub(super) struct StagedFrameworkStage {
    pub(super) fw_parent_dir: PathBuf,
    pub(super) has_modulemap: bool,
}

fn collect_unique_header_basenames(paths: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for p in paths {
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.is_empty() || fname.contains('/') || fname.contains('\\') {
            continue;
        }
        if seen.insert(fname.to_string()) {
            out.push((fname.to_string(), p.clone()));
        }
    }
    out
}

/// Collect `target.public_headers` plus any umbrella/explicit header referenced by
/// `target.modulemap_file` (e.g. CocoaPods `<Pod>-umbrella.h` residing beside `<Pod>.modulemap`).
fn collect_target_public_headers_with_modulemap(
    target: &ResolvedPbxTarget,
) -> Vec<(String, PathBuf)> {
    let mut out = collect_unique_header_basenames(&target.public_headers);
    let mut seen: BTreeSet<String> = out.iter().map(|(n, _)| n.clone()).collect();
    let Some(ref mm_path) = target.modulemap_file else {
        return out;
    };
    let Ok(raw) = fs::read_to_string(mm_path) else {
        return out;
    };
    let mm_parent = mm_path.parent();
    for line in raw.lines() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("umbrella header ")
            .or_else(|| trimmed.strip_prefix("header "));
        let Some(rest) = rest else {
            continue;
        };
        let Some(inner) = rest.trim().strip_prefix('"') else {
            continue;
        };
        let Some(end) = inner.find('"') else {
            continue;
        };
        let hdr_ref = &inner[..end];
        if hdr_ref.is_empty() || hdr_ref.contains('/') || hdr_ref.contains('\\') {
            continue;
        }
        if seen.contains(hdr_ref) {
            continue;
        }
        let found = mm_parent
            .map(|p| p.join(hdr_ref))
            .filter(|p| p.is_file())
            .or_else(|| {
                target
                    .header_search_dirs
                    .iter()
                    .map(|d| d.join(hdr_ref))
                    .find(|p| p.is_file())
            });
        if let Some(p) = found {
            seen.insert(hdr_ref.to_string());
            out.push((hdr_ref.to_string(), p));
        }
    }
    out
}

fn sync_symlink_dir(
    dir: &Path,
    entries: &[(String, PathBuf)],
    extra_keep_names: &[&str],
) -> Result<()> {
    fs::create_dir_all(dir)?;
    let mut keep: BTreeSet<String> = extra_keep_names.iter().map(|s| (*s).to_string()).collect();
    for (fname, src) in entries {
        if extra_keep_names.contains(&fname.as_str()) {
            continue;
        }
        ensure_symlink(src, &dir.join(fname))?;
        keep.insert(fname.clone());
    }
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !keep.contains(fname) {
                if p.symlink_metadata().is_ok_and(|m| m.file_type().is_dir()) {
                    fs::remove_dir_all(&p).with_context(|| {
                        format!("removing stale staged directory {}", p.display())
                    })?;
                } else {
                    fs::remove_file(&p)
                        .with_context(|| format!("removing stale staged file {}", p.display()))?;
                }
            }
        }
    }
    Ok(())
}

fn write_file_if_changed(path: &Path, bytes: &[u8]) -> Result<bool> {
    if fs::read(path).ok().as_deref() == Some(bytes) {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
}

fn remove_file_if_exists(path: &Path) {
    if path.symlink_metadata().is_ok() {
        let _ = fs::remove_file(path);
    }
}

fn render_base_framework_modulemap(
    target: &ResolvedPbxTarget,
    staged_public_names: &[String],
) -> Result<Option<String>> {
    if let Some(ref mm_path) = target.modulemap_file {
        if !mm_path.is_file() {
            anyhow::bail!(
                "target '{}' specifies MODULEMAP_FILE='{}', but the file does not exist",
                target.name,
                mm_path.display()
            );
        }
        let text = fs::read_to_string(mm_path)
            .with_context(|| format!("reading MODULEMAP_FILE {}", mm_path.display()))?;
        return Ok(Some(text));
    }
    if target_defines_module(target) && !staged_public_names.is_empty() {
        let prod_umbrella = format!("{}.h", target.product_name);
        let mod_umbrella = format!("{}.h", target.module_name);
        let umbrella = if staged_public_names.iter().any(|n| n == &prod_umbrella) {
            Some(prod_umbrella)
        } else if staged_public_names.iter().any(|n| n == &mod_umbrella) {
            Some(mod_umbrella)
        } else {
            None
        };
        let mm = if let Some(u) = umbrella {
            format!(
                "framework module {} {{\n  umbrella header \"{}\"\n  export *\n  module * {{ export * }}\n}}\n",
                target.module_name, u
            )
        } else {
            format!(
                "framework module {} {{\n  umbrella \"Headers\"\n  export *\n  module * {{ export * }}\n}}\n",
                target.module_name
            )
        };
        return Ok(Some(mm));
    }
    Ok(None)
}

fn stage_optional_private_modulemap(
    target: &ResolvedPbxTarget,
    fw_bundle_dir: &Path,
    staged_private_names: &[String],
) -> Result<()> {
    let priv_mm_path = fw_bundle_dir.join("Modules/module.private.modulemap");
    if target_defines_module(target) && !staged_private_names.is_empty() {
        let prod_priv = format!("{}_Private.h", target.product_name);
        let mod_priv = format!("{}_Private.h", target.module_name);
        let umbrella = if staged_private_names.iter().any(|n| n == &prod_priv) {
            Some(prod_priv)
        } else if staged_private_names.iter().any(|n| n == &mod_priv) {
            Some(mod_priv)
        } else {
            None
        };
        if let Some(u) = umbrella {
            let text = format!(
                "framework module {}_Private {{\n  umbrella header \"{}\"\n  export *\n  module * {{ export * }}\n}}\n",
                target.module_name, u
            );
            write_file_if_changed(&priv_mm_path, text.as_bytes())?;
            return Ok(());
        }
    }
    remove_file_if_exists(&priv_mm_path);
    Ok(())
}

/// Stage a target's own Project-visibility `PBXHeadersBuildPhase` headers (plus any generated
/// ObjC headers from `momc`/`coremlc`/`intentbuilderc`) under
/// `<target_work_dir>/own-project-headers/{<ProductName>,<ModuleName>}/<Header.h>` so
/// `#import <ProductName/ProjectHeader.h>` resolves inside the target's own `.m`/`.mm` files
/// (matching Xcode's `*-own-target-headers.hmap` / `*-project-headers.hmap`) without exporting
/// Project headers into `<ProductName>.framework/Headers` or shadowing Public/Private module
/// headers.
pub(super) fn stage_own_project_headers(
    target: &ResolvedPbxTarget,
    target_work_dir: &Path,
    extra_generated_hdr_dirs: &[PathBuf],
) -> Result<Option<PathBuf>> {
    let mut exported_names: BTreeSet<String> = BTreeSet::new();
    for (n, _) in collect_target_public_headers_with_modulemap(target) {
        exported_names.insert(n);
    }
    for (n, _) in collect_unique_header_basenames(&target.private_headers) {
        exported_names.insert(n);
    }

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (name, path) in collect_unique_header_basenames(&target.project_headers) {
        if !exported_names.contains(&name) && seen.insert(name.clone()) {
            entries.push((name, path));
        }
    }
    for gen_dir in extra_generated_hdr_dirs {
        if let Ok(rd) = fs::read_dir(gen_dir) {
            let mut gen_files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            gen_files.sort();
            for p in gen_files {
                if p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "h" | "hpp"))
                    && let Some(name) = p.file_name().and_then(|s| s.to_str())
                    && !exported_names.contains(name)
                    && seen.insert(name.to_string())
                {
                    entries.push((name.to_string(), p));
                }
            }
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }

    let root = target_work_dir.join("own-project-headers");
    sync_symlink_dir(&root.join(&target.product_name), &entries, &[])?;
    if target.module_name != target.product_name {
        sync_symlink_dir(&root.join(&target.module_name), &entries, &[])?;
    }
    Ok(Some(root))
}

/// Stage 1 (`fw-underlying`) BEFORE Swift compilation:
/// Stages `<target_work_dir>/fw-underlying/<ProductName>.framework/{Headers,PrivateHeaders,Modules}`
/// with only ObjC headers and the base modulemap so `swiftc -import-underlying-module` sees the
/// framework's underlying Clang module cleanly with zero source-tree mutation.
pub(super) fn stage_framework_underlying(
    target: &ResolvedPbxTarget,
    target_work_dir: &Path,
) -> Result<StagedFrameworkStage> {
    let fw_parent_dir = target_work_dir.join("fw-underlying");
    let fw_bundle_dir = fw_parent_dir.join(format!("{}.framework", target.product_name));
    fs::create_dir_all(&fw_bundle_dir)?;

    let pub_entries = collect_target_public_headers_with_modulemap(target);
    let priv_entries = collect_unique_header_basenames(&target.private_headers);
    sync_symlink_dir(&fw_bundle_dir.join("Headers"), &pub_entries, &[])?;
    if !priv_entries.is_empty() || fw_bundle_dir.join("PrivateHeaders").is_dir() {
        sync_symlink_dir(&fw_bundle_dir.join("PrivateHeaders"), &priv_entries, &[])?;
    }

    let pub_names: Vec<String> = pub_entries.iter().map(|(n, _)| n.clone()).collect();
    let priv_names: Vec<String> = priv_entries.iter().map(|(n, _)| n.clone()).collect();

    let mm_path = fw_bundle_dir.join("Modules/module.modulemap");
    let has_modulemap = if let Some(base_mm) = render_base_framework_modulemap(target, &pub_names)?
    {
        write_file_if_changed(&mm_path, base_mm.as_bytes())?;
        true
    } else {
        remove_file_if_exists(&mm_path);
        false
    };
    stage_optional_private_modulemap(target, &fw_bundle_dir, &priv_names)?;

    Ok(StagedFrameworkStage {
        fw_parent_dir,
        has_modulemap,
    })
}

/// Stage 2 (`fw-export`) AFTER Swift compilation (and BEFORE ObjC/C compilation):
/// Stages `<target_work_dir>/fw-export/<ProductName>.framework/` with all public/private headers,
/// the generated `<ModuleName>-Swift.h` inside `Headers/`, and `Modules/module.modulemap` declaring
/// the `.Swift` submodule so both this framework's own `.m` files and all downstream Swift/ObjC
/// targets import it without mutating the runtime embedded `.framework` bundle.
pub(super) fn stage_framework_export(
    target: &ResolvedPbxTarget,
    target_work_dir: &Path,
    generated_hdr_dir: Option<&Path>,
    objc_header_name: Option<&str>,
) -> Result<StagedFrameworkStage> {
    let fw_parent_dir = target_work_dir.join("fw-export");
    let fw_bundle_dir = fw_parent_dir.join(format!("{}.framework", target.product_name));
    fs::create_dir_all(&fw_bundle_dir)?;

    let swift_hdr_src = generated_hdr_dir
        .zip(objc_header_name)
        .map(|(dir, name)| (name.to_string(), dir.join(name)))
        .filter(|(_, p)| p.is_file());

    let pub_entries = collect_target_public_headers_with_modulemap(target);
    let priv_entries = collect_unique_header_basenames(&target.private_headers);
    let headers_dir = fw_bundle_dir.join("Headers");

    if let Some((ref sw_name, ref sw_src)) = swift_hdr_src {
        let bytes = fs::read(sw_src)
            .with_context(|| format!("reading generated Swift header {}", sw_src.display()))?;
        sync_symlink_dir(&headers_dir, &pub_entries, &[sw_name.as_str()])?;
        write_file_if_changed(&headers_dir.join(sw_name), &bytes)?;
    } else {
        sync_symlink_dir(&headers_dir, &pub_entries, &[])?;
    }
    if !priv_entries.is_empty() || fw_bundle_dir.join("PrivateHeaders").is_dir() {
        sync_symlink_dir(&fw_bundle_dir.join("PrivateHeaders"), &priv_entries, &[])?;
    }

    let pub_names: Vec<String> = pub_entries.iter().map(|(n, _)| n.clone()).collect();
    let priv_names: Vec<String> = priv_entries.iter().map(|(n, _)| n.clone()).collect();

    let mm_path = fw_bundle_dir.join("Modules/module.modulemap");
    let has_modulemap =
        if let Some(mut mm_text) = render_base_framework_modulemap(target, &pub_names)? {
            if let Some((ref sw_name, _)) = swift_hdr_src {
                let swift_submod_decl = format!("module {}.Swift", target.module_name);
                let swift_hdr_quoted = format!("\"{sw_name}\"");
                if !mm_text.contains(&swift_submod_decl) && !mm_text.contains(&swift_hdr_quoted) {
                    if !mm_text.ends_with('\n') {
                        mm_text.push('\n');
                    }
                    mm_text.push_str(&format!(
                        "\nmodule {}.Swift {{\n  header \"{}\"\n  requires objc\n}}\n",
                        target.module_name, sw_name
                    ));
                }
            }
            write_file_if_changed(&mm_path, mm_text.as_bytes())?;
            true
        } else if target_defines_module(target) {
            if let Some((ref sw_name, _)) = swift_hdr_src {
                let mm_text = format!(
                    "framework module {} {{\n  header \"{}\"\n  requires objc\n}}\n",
                    target.module_name, sw_name
                );
                write_file_if_changed(&mm_path, mm_text.as_bytes())?;
                true
            } else {
                remove_file_if_exists(&mm_path);
                false
            }
        } else {
            remove_file_if_exists(&mm_path);
            false
        };
    stage_optional_private_modulemap(target, &fw_bundle_dir, &priv_names)?;

    Ok(StagedFrameworkStage {
        fw_parent_dir,
        has_modulemap,
    })
}

/// Stage a modular static library (`com.apple.product-type.library.static` with `MODULEMAP_FILE`
/// or `DEFINES_MODULE = YES`, such as CocoaPods `use_modular_headers!` static Pods) into
/// `<target_work_dir>/static-mod/` with public/umbrella headers, `<ProductName>/` + `<ModuleName>/`
/// header subdirs (for angle-bracket `#import <Pod/Header.h>`), optional generated `-Swift.h`,
/// and `<ModuleName>.modulemap` (named `<ModuleName>.modulemap` rather than `module.modulemap` so
/// `-I` never collides with `-fmodule-map-file=`).
pub(super) fn stage_static_library_module(
    target: &ResolvedPbxTarget,
    target_work_dir: &Path,
    generated_hdr_dir: Option<&Path>,
    objc_header_name: Option<&str>,
) -> Result<Option<PathBuf>> {
    if !target_needs_static_module_staging(target) {
        return Ok(None);
    }
    let stage_dir = target_work_dir.join("static-mod");
    fs::create_dir_all(&stage_dir)?;

    let pub_entries = collect_target_public_headers_with_modulemap(target);
    let swift_hdr_src = generated_hdr_dir
        .zip(objc_header_name)
        .map(|(dir, name)| (name.to_string(), dir.join(name)))
        .filter(|(_, p)| p.is_file());

    let mm_leaf = format!("{}.modulemap", target.module_name);
    let mut keep_names: Vec<String> = vec![mm_leaf.clone(), target.product_name.clone()];
    if target.module_name != target.product_name {
        keep_names.push(target.module_name.clone());
    }
    if let Some((ref sw_name, _)) = swift_hdr_src {
        keep_names.push(sw_name.clone());
    }
    let keep_refs: Vec<&str> = keep_names.iter().map(String::as_str).collect();
    sync_symlink_dir(&stage_dir, &pub_entries, &keep_refs)?;
    sync_symlink_dir(&stage_dir.join(&target.product_name), &pub_entries, &[])?;
    if target.module_name != target.product_name {
        sync_symlink_dir(&stage_dir.join(&target.module_name), &pub_entries, &[])?;
    }
    if let Some((ref sw_name, ref sw_src)) = swift_hdr_src {
        let bytes = fs::read(sw_src)
            .with_context(|| format!("reading generated Swift header {}", sw_src.display()))?;
        write_file_if_changed(&stage_dir.join(sw_name), &bytes)?;
        write_file_if_changed(&stage_dir.join(&target.product_name).join(sw_name), &bytes)?;
    }

    let pub_names: Vec<String> = pub_entries.iter().map(|(n, _)| n.clone()).collect();
    let mut mm_text = if let Some(ref mm_src) = target.modulemap_file {
        if !mm_src.is_file() {
            anyhow::bail!(
                "target '{}' specifies MODULEMAP_FILE='{}', but the file does not exist",
                target.name,
                mm_src.display()
            );
        }
        let raw = fs::read_to_string(mm_src)
            .with_context(|| format!("reading MODULEMAP_FILE {}", mm_src.display()))?;
        // A static library modulemap staged outside a `.framework` bundle must use `module X`,
        // not `framework module X`, so Clang resolves headers directly from `static-mod/`.
        raw.replace("framework module ", "module ")
    } else if !pub_names.is_empty() {
        let umbrella_cand = [
            format!("{}-umbrella.h", target.product_name),
            format!("{}-umbrella.h", target.module_name),
            format!("{}.h", target.product_name),
            format!("{}.h", target.module_name),
        ]
        .into_iter()
        .find(|cand| pub_names.iter().any(|n| n == cand));
        if let Some(u) = umbrella_cand {
            format!(
                "module {} {{\n  umbrella header \"{}\"\n  export *\n  module * {{ export * }}\n}}\n",
                target.module_name, u
            )
        } else {
            let mut body = format!("module {} {{\n", target.module_name);
            for hdr in &pub_names {
                body.push_str(&format!("  header \"{hdr}\"\n"));
            }
            body.push_str("  export *\n}\n");
            body
        }
    } else {
        return Ok(None);
    };

    if let Some((ref sw_name, _)) = swift_hdr_src {
        let swift_submod_decl = format!("module {}.Swift", target.module_name);
        let swift_hdr_quoted = format!("\"{sw_name}\"");
        if !mm_text.contains(&swift_submod_decl) && !mm_text.contains(&swift_hdr_quoted) {
            if !mm_text.ends_with('\n') {
                mm_text.push('\n');
            }
            mm_text.push_str(&format!(
                "\nmodule {}.Swift {{\n  header \"{}\"\n  requires objc\n}}\n",
                target.module_name, sw_name
            ));
        }
    }

    let mm_out = stage_dir.join(&mm_leaf);
    write_file_if_changed(&mm_out, mm_text.as_bytes())?;
    Ok(Some(mm_out))
}

/// Worktree-independent content digest of all `*.framework` directories found directly under
/// `fw_dirs` (hashing each framework bundle's name and relative `Headers/` + `PrivateHeaders/` +
/// `Modules/` files via `StatHashCache`).
pub(super) fn fingerprint_framework_dirs(
    fw_dirs: &[PathBuf],
    hdr_dir_cache: &Mutex<BTreeMap<PathBuf, [u8; 32]>>,
    stat_cache: &StatHashCache,
) -> [u8; 32] {
    let mut bundles: Vec<(String, PathBuf)> = Vec::new();
    for fw_dir in fw_dirs {
        let Ok(rd) = fs::read_dir(fw_dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.ends_with(".framework") && p.is_dir() {
                bundles.push((name.to_string(), p));
            }
        }
    }
    bundles.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    bundles.dedup_by(|a, b| a.1 == b.1);

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-fw-dirs-v1\0");
    for (name, bundle_dir) in bundles {
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        let cached = hdr_dir_cache.lock().unwrap().get(&bundle_dir).copied();
        let dhash = match cached {
            Some(d) => d,
            None => {
                let computed = stat_cache.hash_dir_headers(&bundle_dir);
                hdr_dir_cache
                    .lock()
                    .unwrap()
                    .insert(bundle_dir.clone(), computed);
                computed
            }
        };
        hasher.update(dhash);
    }
    hasher.finalize().into()
}

pub(super) struct CTargetHeaderFingerprints {
    pub(super) with_pch: [u8; 32],
    pub(super) without_pch: [u8; 32],
}

/// Compute worktree-independent C/ObjC header fingerprints covering `effective_header_dirs`,
/// optional `generated_hdr_dir` (`-Swift.h`), `framework_dirs` (`fw-export`), normalized
/// `dep_modulemaps`, resolved `.xcframework` slices, and optional `GCC_PREFIX_HEADER` (`.pch`),
/// producing separate fingerprints for files with and without PCH.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_c_target_hdr_fingerprints(
    effective_header_dirs: &[PathBuf],
    generated_hdr_dir: Option<&Path>,
    framework_dirs: &[PathBuf],
    dep_modulemaps: &[PathBuf],
    resolved_xcframeworks: &[crate::xcframework::ResolvedXcFrameworkSlice],
    prefix_header: Option<&Path>,
    source_root: &Path,
    hdr_dir_cache: &Mutex<BTreeMap<PathBuf, [u8; 32]>>,
    stat_cache: &StatHashCache,
) -> Result<CTargetHeaderFingerprints> {
    let mut base = Sha256::new();
    base.update(b"xcloom-c-hdr-fp-v3\0");
    base.update(fingerprint_header_dirs_memoized(
        effective_header_dirs,
        source_root,
        hdr_dir_cache,
        stat_cache,
    ));
    if let Some(gh) = generated_hdr_dir.filter(|p| p.is_dir()) {
        base.update([1u8]);
        base.update(stat_cache.hash_dir_headers(gh));
    } else {
        base.update([0u8]);
    }
    if !framework_dirs.is_empty() {
        base.update([1u8]);
        base.update(fingerprint_framework_dirs(
            framework_dirs,
            hdr_dir_cache,
            stat_cache,
        ));
    } else {
        base.update([0u8]);
    }
    if !dep_modulemaps.is_empty() {
        base.update(b"MM\0");
        let mut mm_digests: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();
        for mm in dep_modulemaps {
            if let Some(d) = hash_modulemap_normalized(mm, stat_cache) {
                let static_hdr = mm
                    .parent()
                    .filter(|p| {
                        matches!(
                            p.file_name().and_then(|s| s.to_str()),
                            Some("objc" | "static-mod")
                        )
                    })
                    .map(|p| stat_cache.hash_dir_headers(p));
                mm_digests.push((d, static_hdr));
            }
        }
        mm_digests.sort();
        mm_digests.dedup();
        for (d, static_hdr) in mm_digests {
            base.update(d);
            if let Some(sh) = static_hdr {
                base.update([1u8]);
                base.update(sh);
            } else {
                base.update([0u8]);
            }
        }
    }
    base.update(b"XCF\0");
    base.update((resolved_xcframeworks.len() as u64).to_le_bytes());
    for xcf in resolved_xcframeworks {
        base.update(fingerprint_xcframework_slice(xcf, stat_cache)?);
    }

    let mut without_h = base.clone();
    without_h.update([0u8]);
    let without_pch: [u8; 32] = without_h.finalize().into();

    let with_pch: [u8; 32] = if let Some(pch) = prefix_header.filter(|p| p.is_file()) {
        let mut with_h = base;
        with_h.update([1u8]);
        with_h.update(display_rel(pch, source_root).as_bytes());
        with_h.update(b"\0");
        if let Ok((len, d)) = stat_cache.hash_file(pch) {
            with_h.update(len.to_le_bytes());
            with_h.update(d);
        }
        with_h.finalize().into()
    } else {
        without_pch
    };

    Ok(CTargetHeaderFingerprints {
        with_pch,
        without_pch,
    })
}

pub(super) struct CSourceCompileArgsSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) src: &'a PbxSourceFile,
    pub(super) triple: &'a str,
    pub(super) sdk_path: &'a Path,
    pub(super) is_debug: bool,
    pub(super) is_appex: bool,
    pub(super) emit_debug_info: bool,
    pub(super) source_root: &'a Path,
    pub(super) shared_module_cache: &'a Path,
    pub(super) generated_hdr_dir: Option<&'a Path>,
    pub(super) effective_header_dirs: &'a [PathBuf],
    pub(super) framework_dirs: &'a [PathBuf],
    pub(super) dep_modulemaps: &'a [PathBuf],
    pub(super) own_framework_module_name: Option<&'a str>,
    pub(super) extra_c_defs: &'a [String],
    pub(super) extra_cflags: &'a [String],
    pub(super) extra_cxxflags: &'a [String],
    pub(super) xcf_clang_flags: &'a [String],
    pub(super) extra_pre_flags: &'a [String],
    pub(super) hdr_fps: &'a CTargetHeaderFingerprints,
}

fn flag_state_disabled(flag_lists: &[&[String]], enable_flag: &str, disable_flag: &str) -> bool {
    let mut disabled = false;
    for list in flag_lists {
        for tok in *list {
            if tok == disable_flag {
                disabled = true;
            } else if tok == enable_flag {
                disabled = false;
            }
        }
    }
    disabled
}

fn target_bool_setting(target: &ResolvedPbxTarget, key: &str) -> Option<bool> {
    target.build_settings.get(key).and_then(|v| {
        let t = v.trim();
        if t.eq_ignore_ascii_case("YES") || t == "1" || t.eq_ignore_ascii_case("true") {
            Some(true)
        } else if t.eq_ignore_ascii_case("NO") || t == "0" || t.eq_ignore_ascii_case("false") {
            Some(false)
        } else {
            None
        }
    })
}

/// Build hashed Clang flags, unhashed worktree/cache-path flags, and the exact header fingerprint
/// for one C/ObjC/C++/ObjC++/Assembly source file across app, framework, appex, test, and SPM-DAG
/// target paths.
pub(super) fn build_c_source_compile_args(
    spec: &CSourceCompileArgsSpec<'_>,
) -> (Vec<String>, Vec<String>, [u8; 32]) {
    let target = spec.target;
    let src = spec.src;
    let is_cpp_family = matches!(src.language, SourceLanguage::Cpp | SourceLanguage::ObjCpp);
    let is_c_or_objc = matches!(src.language, SourceLanguage::C | SourceLanguage::ObjC);
    let is_objc_family = matches!(src.language, SourceLanguage::ObjC | SourceLanguage::ObjCpp);

    // Xcode's `OTHER_CPLUSPLUSFLAGS` defaults to `$(OTHER_CFLAGS)` when unset, but when a target
    // explicitly sets `OTHER_CPLUSPLUSFLAGS` it must NOT also inherit C-only `OTHER_CFLAGS`
    // (such as `-std=gnu99` or `-x objective-c`) onto `.cpp`/`.mm` files unless `$(OTHER_CFLAGS)`
    // was expanded into `OTHER_CPLUSPLUSFLAGS` during settings evaluation.
    let active_lang_flags: &[String] = if is_cpp_family {
        if !spec.extra_cxxflags.is_empty()
            || target.build_settings.contains_key("OTHER_CPLUSPLUSFLAGS")
        {
            spec.extra_cxxflags
        } else {
            spec.extra_cflags
        }
    } else {
        spec.extra_cflags
    };

    let flag_lists: [&[String]; 2] = [active_lang_flags, &src.compiler_flags];
    let objc_arc = target_bool_setting(target, "CLANG_ENABLE_OBJC_ARC").unwrap_or(true)
        && !flag_state_disabled(&flag_lists, "-fobjc-arc", "-fno-objc-arc");
    let objc_weak = target_bool_setting(target, "CLANG_ENABLE_OBJC_WEAK").unwrap_or(false);
    let cxx_modules_setting = target_bool_setting(target, "CLANG_ENABLE_CXX_MODULES")
        .unwrap_or(false)
        || target
            .build_settings
            .get("SWIFT_OBJC_INTEROP_MODE")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("objcxx"));
    let modules_disabled_by_flag = flag_state_disabled(&flag_lists, "-fmodules", "-fno-modules");
    let enable_modules = target_clang_enable_modules(target)
        && !modules_disabled_by_flag
        && (is_objc_family || (src.language == SourceLanguage::Cpp && cxx_modules_setting));

    let opt_flag = resolve_clang_opt_flag(&target.build_settings, spec.is_debug);
    let mut flags = vec![
        "-target".to_string(),
        spec.triple.to_string(),
        "-isysroot".to_string(),
        spec.sdk_path.display().to_string(),
        opt_flag.clone(),
    ];
    if src.language != SourceLanguage::Assembly
        && let Some(lto_flag) = resolve_llvm_lto_mode(&target.build_settings).clang_flag()
    {
        flags.push(lto_flag.to_string());
    }
    flags.extend(spec.extra_pre_flags.iter().cloned());
    if spec.emit_debug_info && src.language != SourceLanguage::Assembly {
        flags.push("-g".into());
    }
    if target_application_extension_api_only(target, spec.is_appex) {
        flags.push("-fapplication-extension".into());
    }
    if is_objc_family && objc_arc {
        flags.push("-fobjc-arc".into());
    } else if is_objc_family && objc_weak {
        flags.push("-fobjc-weak".into());
    }
    // Clang.xcspec: ENABLE_STRICT_OBJC_MSGSEND applies to Objective-C(++) sources only and
    // defaults to NO; GCC_NO_COMMON_BLOCKS = YES adds `-fno-common`.
    if is_objc_family {
        let strict = target_bool_setting(target, "ENABLE_STRICT_OBJC_MSGSEND").unwrap_or(false);
        flags.push(format!(
            "-DOBJC_OLD_DISPATCH_PROTOTYPES={}",
            if strict { 0 } else { 1 }
        ));
    }
    if src.language != SourceLanguage::Assembly
        && target_bool_setting(target, "GCC_NO_COMMON_BLOCKS").unwrap_or(false)
    {
        flags.push("-fno-common".into());
    }
    if src.language != SourceLanguage::Assembly {
        flags.extend(super::clang_settings::clang_codegen_setting_flags(
            &target.build_settings,
            &src.language,
            &opt_flag,
        ));
    }
    if enable_modules {
        flags.push("-fmodules".into());
        if is_cpp_family && cxx_modules_setting {
            flags.push("-fcxx-modules".into());
        }
        if let Some(mod_name) = spec.own_framework_module_name {
            flags.push(format!("-fmodule-name={mod_name}"));
        }
    }
    if is_c_or_objc {
        if let Some(std_c) = target
            .build_settings
            .get("GCC_C_LANGUAGE_STANDARD")
            .and_then(|raw| normalize_clang_std_setting(raw))
        {
            flags.push(format!("-std={std_c}"));
        }
    } else if is_cpp_family {
        match target.build_settings.get("CLANG_CXX_LANGUAGE_STANDARD") {
            Some(raw) => {
                if let Some(std_cxx) = normalize_clang_std_setting(raw) {
                    flags.push(format!("-std={std_cxx}"));
                }
            }
            None => {
                flags.push("-std=gnu++17".into());
            }
        }
        if let Some(cxx_lib) = target
            .build_settings
            .get("CLANG_CXX_LIBRARY")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("compiler-default"))
        {
            flags.push(format!("-stdlib={cxx_lib}"));
        }
        if target_bool_setting(target, "GCC_ENABLE_CPP_EXCEPTIONS") == Some(false) {
            flags.push("-fno-exceptions".into());
        }
        if target_bool_setting(target, "GCC_ENABLE_CPP_RTTI") == Some(false) {
            flags.push("-fno-rtti".into());
        }
    }
    if src.language != SourceLanguage::Assembly
        && target_bool_setting(target, "ENABLE_NS_ASSERTIONS") == Some(false)
        && !spec
            .extra_c_defs
            .iter()
            .any(|d| d.starts_with("-DNS_BLOCK_ASSERTIONS"))
    {
        flags.push("-DNS_BLOCK_ASSERTIONS=1".into());
    }
    flags.extend(spec.extra_c_defs.iter().cloned());
    flags.extend(active_lang_flags.iter().cloned());
    for hd in spec.effective_header_dirs {
        flags.push("-I".into());
        flags.push(hd.display().to_string());
    }
    flags.extend(spec.xcf_clang_flags.iter().cloned());

    for cf in &src.compiler_flags {
        flags.push(cf.clone());
    }

    let mut unhashed = clang_unhashed_debug_prefix_flags(spec.source_root, spec.generated_hdr_dir);
    if enable_modules {
        unhashed.push(format!(
            "-fmodules-cache-path={}",
            spec.shared_module_cache.display()
        ));
        let mut seen_mms: BTreeSet<&Path> = BTreeSet::new();
        for mm in spec.dep_modulemaps {
            if mm.is_file() && seen_mms.insert(mm.as_path()) {
                unhashed.push(format!("-fmodule-map-file={}", mm.display()));
                if let Some(parent) = mm.parent() {
                    unhashed.push("-I".into());
                    unhashed.push(parent.display().to_string());
                }
            }
        }
    }
    let mut seen_fws: BTreeSet<&Path> = BTreeSet::new();
    for fw_dir in spec.framework_dirs {
        if seen_fws.insert(fw_dir.as_path()) {
            unhashed.push("-F".into());
            unhashed.push(fw_dir.display().to_string());
        }
    }

    let use_pch = src.language != SourceLanguage::Assembly
        && target.prefix_header.as_deref().is_some_and(Path::is_file);
    let hdr_fp = if use_pch {
        if let Some(pch) = target.prefix_header.as_deref() {
            unhashed.push("-include".into());
            unhashed.push(pch.display().to_string());
        }
        spec.hdr_fps.with_pch
    } else {
        spec.hdr_fps.without_pch
    };

    (flags, unhashed, hdr_fp)
}

/// Collect compile-time search paths (`.swiftmodule` dirs, public header dirs, and compile
/// framework search dirs preferring Stage-2 `fw-export` over lean runtime bundles) from direct
/// and transitive non-app/non-appex target dependencies in `built_deps`.
///
/// Returns `true` when any upstream Swift dependency was recompiled in this build with an
/// ABI-pruned canonical digest.
pub(super) fn collect_built_dep_compile_inputs(
    target: &ResolvedPbxTarget,
    proj: &PbxProject,
    built_deps: &BTreeMap<String, BuiltDirectTarget>,
    dep_swiftmodules: &mut Vec<(String, PathBuf, Option<[u8; 32]>)>,
    dep_modulemaps: &mut Vec<PathBuf>,
    dep_framework_dirs: &mut Vec<PathBuf>,
    effective_header_dirs: &mut Vec<PathBuf>,
) -> bool {
    let targets_by_id: BTreeMap<&str, &ResolvedPbxTarget> =
        proj.targets.iter().map(|t| (t.id.as_str(), t)).collect();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut ordered_dep_ids: Vec<String> = Vec::new();
    let mut has_recompiled_abi_pruned_dep = false;

    fn visit_dep(
        dep_id: &str,
        targets_by_id: &BTreeMap<&str, &ResolvedPbxTarget>,
        built_deps: &BTreeMap<String, BuiltDirectTarget>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) {
        if !visited.insert(dep_id.to_string()) {
            return;
        }
        if let Some(dep_art) = built_deps.get(dep_id) {
            if dep_art.appex_bundle.is_some() {
                return;
            }
            if let Some(dep_t) = targets_by_id.get(dep_id) {
                for next_id in &dep_t.dependency_target_ids {
                    visit_dep(next_id, targets_by_id, built_deps, visited, out);
                }
            }
            out.push(dep_id.to_string());
        }
    }

    for dep_id in &target.dependency_target_ids {
        visit_dep(
            dep_id,
            &targets_by_id,
            built_deps,
            &mut visited,
            &mut ordered_dep_ids,
        );
    }

    for dep_id in ordered_dep_ids {
        if let Some(dep_art) = built_deps.get(&dep_id) {
            if let Some(ref sm) = dep_art.swiftmodule_dir {
                if !dep_swiftmodules
                    .iter()
                    .any(|(m, d, _)| m == &dep_art.module_name && d == sm)
                {
                    dep_swiftmodules.push((
                        dep_art.module_name.clone(),
                        sm.clone(),
                        dep_art.swiftmodule_abi_digest,
                    ));
                }
                if dep_art.swift_recompiled_this_build && dep_art.swiftmodule_abi_pruned {
                    has_recompiled_abi_pruned_dep = true;
                }
            }
            for hd in &dep_art.public_header_dirs {
                if !effective_header_dirs.contains(hd) {
                    effective_header_dirs.push(hd.clone());
                }
            }
            let fw_search_dir = dep_art.compile_framework_dir.clone().or_else(|| {
                dep_art
                    .framework_bundle
                    .as_ref()
                    .and_then(|p| p.parent().map(Path::to_path_buf))
            });
            if let Some(fp) = fw_search_dir
                && !dep_framework_dirs.contains(&fp)
            {
                dep_framework_dirs.push(fp);
            }
            if let Some(ref mm) = dep_art.modulemap_path
                && !dep_modulemaps.contains(mm)
            {
                dep_modulemaps.push(mm.clone());
            }
        }
    }
    has_recompiled_abi_pruned_dep
}

#[cfg(test)]
mod c_flags_tests {
    use super::*;

    fn minimal_target(settings: &[(&str, &str)]) -> ResolvedPbxTarget {
        let mut build_settings = BTreeMap::new();
        for (k, v) in settings {
            build_settings.insert((*k).to_string(), (*v).to_string());
        }
        ResolvedPbxTarget {
            id: "T1".into(),
            name: "Demo".into(),
            product_name: "Demo".into(),
            module_name: "Demo".into(),
            product_type: "com.apple.product-type.framework".into(),
            bundle_id: "io.xcloom.demo".into(),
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
            build_settings,
            settings_diagnostics: Vec::new(),
        }
    }

    #[test]
    fn objcpp_and_c_flags_respect_standards_stdlib_exceptions_rtti_arc_modules_and_isolation() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let mc = root.join("mc");
        let mm_path = root.join("Foo.mm");
        let c_path = root.join("Bar.c");
        let hdr_fps = CTargetHeaderFingerprints {
            with_pch: [1u8; 32],
            without_pch: [2u8; 32],
        };

        // 1. `compiler-default` must NEVER emit `-std=compiler-default`, while `libc++`,
        //    `-fno-exceptions`, `-fno-rtti`, `ENABLE_NS_ASSERTIONS=NO`, and explicit
        //    `OTHER_CPLUSPLUSFLAGS` isolation from C-only `OTHER_CFLAGS` all apply cleanly.
        let tgt_default = minimal_target(&[
            ("CLANG_CXX_LANGUAGE_STANDARD", "compiler-default"),
            ("CLANG_CXX_LIBRARY", "libc++"),
            ("GCC_ENABLE_CPP_EXCEPTIONS", "NO"),
            ("GCC_ENABLE_CPP_RTTI", "NO"),
            ("ENABLE_NS_ASSERTIONS", "NO"),
            ("OTHER_CFLAGS", "-std=gnu99 -DC_ONLY=1"),
            ("OTHER_CPLUSPLUSFLAGS", "-DCXX_ONLY=1"),
        ]);
        let mm_src = PbxSourceFile {
            path: mm_path.clone(),
            language: SourceLanguage::ObjCpp,
            compiler_flags: vec!["-fno-objc-arc".into(), "-fno-modules".into()],
        };
        let (flags, unhashed, _) = build_c_source_compile_args(&CSourceCompileArgsSpec {
            target: &tgt_default,
            src: &mm_src,
            triple: "arm64-apple-ios17.0-simulator",
            sdk_path: Path::new("/SDK"),
            is_debug: false,
            is_appex: false,
            emit_debug_info: true,
            source_root: root,
            shared_module_cache: &mc,
            generated_hdr_dir: None,
            effective_header_dirs: &[],
            framework_dirs: &[],
            dep_modulemaps: &[],
            own_framework_module_name: Some("Demo"),
            extra_c_defs: &[],
            extra_cflags: &["-std=gnu99".into(), "-DC_ONLY=1".into()],
            extra_cxxflags: &["-DCXX_ONLY=1".into()],
            xcf_clang_flags: &[],
            extra_pre_flags: &[],
            hdr_fps: &hdr_fps,
        });
        assert!(flags.contains(&"-O2".to_string()));
        assert!(!flags.iter().any(|f| f.starts_with("-std=")), "{flags:?}");
        assert!(flags.contains(&"-stdlib=libc++".to_string()));
        assert!(flags.contains(&"-fno-exceptions".to_string()));
        assert!(flags.contains(&"-fno-rtti".to_string()));
        assert!(flags.contains(&"-DNS_BLOCK_ASSERTIONS=1".to_string()));
        assert!(flags.contains(&"-DCXX_ONLY=1".to_string()));
        assert!(!flags.contains(&"-DC_ONLY=1".to_string()), "{flags:?}");
        assert!(!flags.contains(&"-fobjc-arc".to_string()), "{flags:?}");
        assert!(!flags.contains(&"-fmodules".to_string()), "{flags:?}");
        assert!(
            !unhashed
                .iter()
                .any(|f| f.starts_with("-fmodules-cache-path=")),
            "{unhashed:?}"
        );

        // 2. `gnucxx20` / `gnu11` normalization, `-fcxx-modules`, and `-fobjc-weak` when ARC=NO.
        let tgt_std = minimal_target(&[
            ("CLANG_CXX_LANGUAGE_STANDARD", "gnucxx20"),
            ("GCC_C_LANGUAGE_STANDARD", "gnu11"),
            ("CLANG_ENABLE_OBJC_ARC", "NO"),
            ("CLANG_ENABLE_OBJC_WEAK", "YES"),
            ("CLANG_ENABLE_CXX_MODULES", "YES"),
        ]);
        let mm_plain = PbxSourceFile {
            path: mm_path,
            language: SourceLanguage::ObjCpp,
            compiler_flags: Vec::new(),
        };
        let (mm_flags, _, _) = build_c_source_compile_args(&CSourceCompileArgsSpec {
            target: &tgt_std,
            src: &mm_plain,
            triple: "arm64-apple-ios17.0-simulator",
            sdk_path: Path::new("/SDK"),
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            source_root: root,
            shared_module_cache: &mc,
            generated_hdr_dir: None,
            effective_header_dirs: &[],
            framework_dirs: &[],
            dep_modulemaps: &[],
            own_framework_module_name: None,
            extra_c_defs: &[],
            extra_cflags: &["-DSHARED_FALLBACK=1".into()],
            extra_cxxflags: &[],
            xcf_clang_flags: &[],
            extra_pre_flags: &[],
            hdr_fps: &hdr_fps,
        });
        assert!(mm_flags.contains(&"-O0".to_string()));
        assert!(mm_flags.contains(&"-std=gnu++20".to_string()));
        assert!(mm_flags.contains(&"-fobjc-weak".to_string()));
        assert!(mm_flags.contains(&"-fcxx-modules".to_string()));
        // When `OTHER_CPLUSPLUSFLAGS` is unset, Xcode defaults it to `$(OTHER_CFLAGS)`.
        assert!(mm_flags.contains(&"-DSHARED_FALLBACK=1".to_string()));

        let c_src = PbxSourceFile {
            path: c_path,
            language: SourceLanguage::C,
            compiler_flags: Vec::new(),
        };
        let (c_flags, _, _) = build_c_source_compile_args(&CSourceCompileArgsSpec {
            target: &tgt_std,
            src: &c_src,
            triple: "arm64-apple-ios17.0-simulator",
            sdk_path: Path::new("/SDK"),
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            source_root: root,
            shared_module_cache: &mc,
            generated_hdr_dir: None,
            effective_header_dirs: &[],
            framework_dirs: &[],
            dep_modulemaps: &[],
            own_framework_module_name: None,
            extra_c_defs: &[],
            extra_cflags: &[],
            extra_cxxflags: &[],
            xcf_clang_flags: &[],
            extra_pre_flags: &[],
            hdr_fps: &hdr_fps,
        });
        assert!(c_flags.contains(&"-std=gnu11".to_string()));
        assert!(!c_flags.contains(&"-fmodules".to_string()));
    }
}
