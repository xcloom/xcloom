use super::action_plan::SwiftSourceReader;
use super::bundle::ensure_tree_owner_writable;
use super::keys::{atomic_commit_dir_to_cas, cas_hit_dir};
use super::link::{set_exec_permissions, BuiltDirectTarget};
use super::spm_build::BuiltDirectSpmTarget;
use super::toolchain::{
    direct_command_with_sandbox, resolve_effective_developer_dir, run_direct_tool_with_sandbox,
    MacosDirectToolchain, NEXT_STAGE_SEQ,
};
use super::DirectBuildCtx;
use crate::pbxproj_build::{
    finish_checked_output, unique_cache_tmp_path, PbxSourceFile, ResolvedPbxTarget,
};
use crate::spm_graph::StatHashCache;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::swift_syntax::strip_swift_comments_and_strings;

const DEFAULT_APPINTENTS_PROTOCOLS: &[&str] = &[
    "AppEntity",
    "AppEnum",
    "AppIntent",
    "AppShortcutsProvider",
    "AudioPlaybackIntent",
    "AudioRecordingIntent",
    "ControlConfigurationIntent",
    "DeleteIntent",
    "DeprecatedAppIntent",
    "DynamicOptionsProvider",
    "EnumerableEntityQuery",
    "EntityPropertyQuery",
    "EntityQuery",
    "EntityStringQuery",
    "FileEntity",
    "ForegroundContinuableIntent",
    "IndexedEntity",
    "InstanceDisplayRepresentable",
    "IntentValueQuery",
    "LiveActivityIntent",
    "OpenIntent",
    "PersistentlyIdentifiable",
    "ProgressReportingIntent",
    "RelevantContextProvider",
    "SetValueIntent",
    "ShowInAppSearchResultsIntent",
    "SnippetIntent",
    "SystemIntent",
    "TransientAppEntity",
    "TypeDisplayRepresentable",
    "UniqueAppEntity",
    "URLRepresentableEntity",
    "URLRepresentableEnum",
    "URLRepresentableIntent",
    "WidgetConfigurationIntent",
    "_AssistantIntentsProvider",
    "_IntentValueRepresentable",
];

fn contains_ident_token(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return false;
    }
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(needle) {
        let idx = pos + rel;
        let prev_ok = idx == 0 || !is_ident(hb[idx - 1]);
        let end = idx + nb.len();
        let next_ok = end >= hb.len() || !is_ident(hb[end]);
        if prev_ok && next_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

/// Detect whether a Swift source file imports `AppIntents` or conforms to `AppIntent` /
/// `AppShortcutsProvider` / `WidgetConfigurationIntent`.
pub(crate) fn swift_source_uses_appintents(bytes: &[u8]) -> bool {
    let raw = String::from_utf8_lossy(bytes);
    if !raw.contains("AppIntent")
        && !raw.contains("AppShortcutsProvider")
        && !raw.contains("WidgetConfigurationIntent")
    {
        return false;
    }
    let cleaned = strip_swift_comments_and_strings(&raw);
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if (trimmed.starts_with("import ") || trimmed.contains(" import "))
            && contains_ident_token(trimmed, "AppIntents")
        {
            return true;
        }
    }
    cleaned.contains(": AppIntent")
        || cleaned.contains(": AppShortcutsProvider")
        || cleaned.contains(": WidgetConfigurationIntent")
        || contains_ident_token(&cleaned, "AppShortcutsProvider")
}

pub(super) fn target_sources_use_appintents(
    swift_files: &[&PbxSourceFile],
    extra_swift: &[PathBuf],
) -> bool {
    use rayon::prelude::*;
    swift_files.par_iter().any(|sf| {
        SwiftSourceReader::read_bytes(&sf.path)
            .map(|b| swift_source_uses_appintents(&b))
            .unwrap_or(false)
    }) || extra_swift.par_iter().any(|p| {
        SwiftSourceReader::read_bytes(p)
            .map(|b| swift_source_uses_appintents(&b))
            .unwrap_or(false)
    })
}

pub(super) fn target_sources_use_appintents_cached(
    swift_files: &[&PbxSourceFile],
    extra_swift: &[PathBuf],
    stat_cache: &StatHashCache,
) -> bool {
    use rayon::prelude::*;
    swift_files
        .par_iter()
        .any(|sf| stat_cache.file_uses_appintents(&sf.path, swift_source_uses_appintents))
        || extra_swift
            .par_iter()
            .any(|p| stat_cache.file_uses_appintents(p, swift_source_uses_appintents))
}

pub(super) fn target_effective_paths_use_appintents_cached(
    effective_paths: &[PathBuf],
    stat_cache: &StatHashCache,
) -> bool {
    use rayon::prelude::*;
    effective_paths
        .par_iter()
        .any(|p| stat_cache.file_uses_appintents(p, swift_source_uses_appintents))
}

pub(super) fn developer_dir_has_appintents_processor(developer_dir: Option<&Path>) -> bool {
    let dev_dir = resolve_effective_developer_dir(developer_dir);
    dev_dir
        .join("Toolchains/XcodeDefault.xctoolchain/usr/bin/appintentsmetadataprocessor")
        .is_file()
        || dev_dir
            .join("usr/bin/appintentsmetadataprocessor")
            .is_file()
}

/// Materialize the flat JSON protocol array expected by `swift-frontend -const-gather-protocols-file`
/// from `<toolchain_usr_dir>/share/swift/SwiftConstantValues/*.json` (with built-in fallback).
pub(super) fn ensure_appintents_protocols_file(
    toolchain_usr_dir: &Path,
    out_path: &Path,
) -> Result<()> {
    let mut protocols: BTreeSet<String> = DEFAULT_APPINTENTS_PROTOCOLS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let share_dir = toolchain_usr_dir.join("share/swift/SwiftConstantValues");
    if let Ok(rd) = fs::read_dir(&share_dir) {
        let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&p) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            if let Some(arr) = val.as_array() {
                for item in arr.iter().filter_map(|v| v.as_str()) {
                    if !item.trim().is_empty() {
                        protocols.insert(item.trim().to_string());
                    }
                }
            } else if let Some(arr) = val.get("constValueProtocols").and_then(|v| v.as_array()) {
                for item in arr.iter().filter_map(|v| v.as_str()) {
                    if !item.trim().is_empty() {
                        protocols.insert(item.trim().to_string());
                    }
                }
            }
        }
    }
    let list: Vec<String> = protocols.into_iter().collect();
    let json = serde_json::to_string(&list)?;
    if fs::read_to_string(out_path).ok().as_deref() != Some(json.as_str()) {
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, json)?;
    }
    Ok(())
}

fn appintents_platform_family(platform: ApplePlatform) -> &'static str {
    match platform {
        ApplePlatform::Ios | ApplePlatform::IosSimulator => "iOS",
        ApplePlatform::MacOs => "macOS",
        ApplePlatform::WatchOs => "watchOS",
        ApplePlatform::TvOs => "tvOS",
        ApplePlatform::VisionOs => "visionOS",
    }
}

pub(super) struct AppIntentsExtractSpec<'a> {
    pub(super) target_name: &'a str,
    pub(super) module_name: &'a str,
    pub(super) bundle_id: Option<&'a str>,
    pub(super) info_plist_path: Option<&'a Path>,
    pub(super) is_debug: bool,
    pub(super) min_os: &'a str,
    pub(super) triple: &'a str,
    pub(super) source_root: &'a Path,
    pub(super) compile_cwd: &'a Path,
    pub(super) swift_sources: &'a [PathBuf],
    pub(super) const_values_files: &'a [PathBuf],
    /// Extracted `Metadata.appintents/extract.actionsdata` files from linked static libraries
    /// (both SwiftPM static targets and Xcode static library targets), passed via
    /// `--static-metadata-file-list` matching Xcode 27.2's `AppIntentsMetadataProcessor`.
    pub(super) static_metadata_files: &'a [PathBuf],
    pub(super) binary_file: &'a Path,
    pub(super) dest_resources_dir: &'a Path,
}

/// Collect `Metadata.appintents/extract.actionsdata` files produced by static SwiftPM targets
/// and static Xcode library dependencies linked directly into a bundle target.
///
/// Promoted dynamic SwiftPM frameworks and dynamic Xcode frameworks own their own
/// `<Framework>.framework/Metadata.appintents/` and are excluded here so host bundles never
/// duplicate dynamic-framework AppIntents metadata.
pub(super) fn collect_static_appintents_metadata_files(
    spm_deps: &[BuiltDirectSpmTarget],
    built_deps: Option<(&ResolvedPbxTarget, &BTreeMap<String, BuiltDirectTarget>)>,
) -> Vec<PathBuf> {
    let mut out: BTreeSet<PathBuf> = BTreeSet::new();
    for dep in spm_deps {
        if dep.dynamic_framework_bundle.is_some() {
            continue;
        }
        if let Some(ref archive) = dep.archive_path
            && let Some(dir) = archive.parent()
        {
            let candidate = dir.join("Metadata.appintents/extract.actionsdata");
            if candidate.is_file() {
                out.insert(candidate);
            }
        }
    }
    if let Some((target, deps)) = built_deps {
        for dep_id in &target.dependency_target_ids {
            let Some(dep) = deps.get(dep_id) else {
                continue;
            };
            if dep.product_type != "com.apple.product-type.library.static" {
                continue;
            }
            if let Some(dir) = dep.link_path.as_deref().and_then(Path::parent) {
                let candidate = dir.join("Metadata.appintents/extract.actionsdata");
                if candidate.is_file() {
                    out.insert(candidate);
                }
            }
        }
    }
    out.into_iter().collect()
}

pub(super) struct StaticLibraryAppIntentsSpec<'a> {
    pub(super) module_name: &'a str,
    pub(super) min_os: &'a str,
    pub(super) triple: &'a str,
    pub(super) source_root: Option<&'a Path>,
    pub(super) compile_cwd: &'a Path,
    pub(super) swift_sources: &'a [PathBuf],
    pub(super) const_values_files: &'a [PathBuf],
    pub(super) archive_file: &'a Path,
    pub(super) out_dir: &'a Path,
}

/// Extract static-library AppIntents metadata (`<out_dir>/Metadata.appintents/extract.actionsdata`)
/// for a static SwiftPM or Xcode library target using Xcode 27.2's
/// `appintentsmetadataprocessor --force --compile-time-extraction --deployment-aware-processing
/// --no-app-shortcuts-localization` flags so downstream host apps/extensions/frameworks can link
/// it via `--static-metadata-file-list`.
pub(super) fn extract_static_library_appintents_metadata(
    spec: &StaticLibraryAppIntentsSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<()> {
    let meta_dir = spec.out_dir.join("Metadata.appintents");
    if meta_dir.exists() {
        let _ = fs::remove_dir_all(&meta_dir);
    }
    if spec.const_values_files.is_empty() {
        return Ok(());
    }
    validate_expected_appintents_files(
        spec.module_name,
        "AppIntents .swiftconstvalues",
        spec.const_values_files,
    )?;
    let processor = ctx.tc.appintents_processor_bin.as_ref().ok_or_else(|| {
        anyhow::Error::new(crate::unsupported::DirectUnsupportedError::prefixed(
            format!(
                "static library '{}' imports AppIntents, but 'appintentsmetadataprocessor' was not found under {}",
                spec.module_name,
                ctx.tc.developer_dir.display()
            ),
        ))
    })?;
    let stage_root = ctx.cache_dir.join("appintents").join(format!(
        ".static-work-{}-{}",
        std::process::id(),
        NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&stage_root)?;
    let mut sorted_srcs: Vec<String> = if let Some(sr) = spec.source_root {
        let cwd = if spec.compile_cwd.is_dir() {
            spec.compile_cwd
        } else {
            sr
        };
        resolve_appintents_source_entries(cwd, sr, spec.swift_sources)
            .into_iter()
            .map(|(entry, _)| entry)
            .collect()
    } else {
        spec.swift_sources
            .iter()
            .map(|p| p.display().to_string())
            .collect()
    };
    sorted_srcs.sort();
    sorted_srcs.dedup();
    let mut sorted_consts: Vec<String> = spec
        .const_values_files
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    sorted_consts.sort();
    let src_list_path = stage_root.join("sources.filelist");
    let const_list_path = stage_root.join("consts.filelist");
    write_newline_filelist(&src_list_path, sorted_srcs.iter().map(String::as_str))?;
    write_newline_filelist(&const_list_path, sorted_consts.iter().map(String::as_str))?;
    let mut args = build_appintents_processor_base_args(
        &AppIntentsProcessorBaseArgs {
            out_dir: spec.out_dir,
            module_name: spec.module_name,
            min_os: spec.min_os,
            triple: spec.triple,
            src_list_path: &src_list_path,
            const_list_path: &const_list_path,
            binary_file: spec.archive_file,
        },
        ctx.tc,
    );
    args.push("--force".to_string());
    args.push("--compile-time-extraction".to_string());
    args.push("--deployment-aware-processing".to_string());
    args.push("--no-app-shortcuts-localization".to_string());
    let run_res = run_appintents_tool_ctx(
        processor,
        &args,
        Some(spec.compile_cwd),
        ctx,
        &format!("appintentsmetadataprocessor (static {})", spec.module_name),
    );
    let _ = fs::remove_dir_all(&stage_root);
    run_res
}

fn write_newline_filelist<S: AsRef<str>>(
    path: &Path,
    items: impl IntoIterator<Item = S>,
) -> Result<()> {
    let body: String = items
        .into_iter()
        .map(|s| format!("{}\n", s.as_ref()))
        .collect();
    fs::write(path, body)?;
    Ok(())
}

struct AppIntentsProcessorBaseArgs<'a> {
    out_dir: &'a Path,
    module_name: &'a str,
    min_os: &'a str,
    triple: &'a str,
    src_list_path: &'a Path,
    const_list_path: &'a Path,
    binary_file: &'a Path,
}

fn build_appintents_processor_base_args(
    args_spec: &AppIntentsProcessorBaseArgs<'_>,
    tc: &MacosDirectToolchain,
) -> Vec<String> {
    let toolchain_dir = tc
        .toolchain_usr_dir
        .parent()
        .unwrap_or(&tc.toolchain_usr_dir);
    vec![
        "--output".to_string(),
        args_spec.out_dir.display().to_string(),
        "--toolchain-dir".to_string(),
        toolchain_dir.display().to_string(),
        "--module-name".to_string(),
        args_spec.module_name.to_string(),
        "--sdk-root".to_string(),
        tc.sdk_path.display().to_string(),
        "--xcode-version".to_string(),
        tc.xcode_product_build.clone(),
        "--platform-family".to_string(),
        appintents_platform_family(tc.platform).to_string(),
        "--deployment-target".to_string(),
        args_spec.min_os.to_string(),
        "--target-triple".to_string(),
        args_spec.triple.to_string(),
        "--source-file-list".to_string(),
        args_spec.src_list_path.display().to_string(),
        "--swift-const-vals-list".to_string(),
        args_spec.const_list_path.display().to_string(),
        "--binary-file".to_string(),
        args_spec.binary_file.display().to_string(),
    ]
}

fn stage_appintents_nl_product_dir(
    info_plist: &Path,
    dest_resources_dir: &Path,
    nl_prod: &Path,
) -> Result<PathBuf> {
    fs::create_dir_all(nl_prod)?;
    let staged_info = nl_prod.join("Info.plist");
    clone_or_copy_entry(info_plist, &staged_info)?;
    if let Ok(rd) = fs::read_dir(dest_resources_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if (p.is_file() && name.ends_with(".loctable"))
                || (p.is_dir() && name.ends_with(".lproj"))
            {
                let dst = nl_prod.join(name);
                if !dst.exists() {
                    clone_or_copy_entry(&p, &dst)?;
                }
            }
        }
    }
    Ok(staged_info)
}

fn hash_appintents_localization_inputs(
    dest_resources_dir: &Path,
    stat_cache: &StatHashCache,
    hasher: &mut Sha256,
) -> Result<()> {
    let mut loc_files: Vec<(String, PathBuf)> = Vec::new();
    if let Ok(rd) = fs::read_dir(dest_resources_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if p.is_file() && name.ends_with(".loctable") {
                loc_files.push((name.to_string(), p));
            } else if p.is_dir()
                && name.ends_with(".lproj")
                && let Ok(sub_rd) = fs::read_dir(&p)
            {
                for sub in sub_rd.flatten() {
                    let sp = sub.path();
                    let Some(sname) = sp.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if sp.is_file()
                        && (sname.ends_with(".strings")
                            || sname.ends_with(".stringsdict")
                            || sname.ends_with(".loctable"))
                    {
                        loc_files.push((format!("{name}/{sname}"), sp));
                    }
                }
            }
        }
    }
    loc_files.sort_by(|a, b| a.0.cmp(&b.0));
    hasher.update((loc_files.len() as u64).to_le_bytes());
    for (rel, p) in loc_files {
        let (len, d) = stat_cache.hash_file(&p)?;
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(len.to_le_bytes());
        hasher.update(d);
    }
    Ok(())
}

pub(super) fn resolve_appintents_source_entries<'a>(
    compile_cwd: &Path,
    source_root: &Path,
    swift_sources: &'a [PathBuf],
) -> Vec<(String, &'a PathBuf)> {
    // `swift_compile.rs` passes `compile_cwd` explicitly (its shadow `.src` dir, or `source_root`
    // fallback) so `--source-file-list` entries match the exact relative paths recorded inside
    // `.swiftconstvalues` without guessing paths from output locations.
    let mut sorted_srcs: Vec<(String, &'a PathBuf)> = swift_sources
        .iter()
        .map(|p| {
            let list_entry = p
                .strip_prefix(compile_cwd)
                .or_else(|_| p.strip_prefix(source_root))
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| p.display().to_string());
            (list_entry, p)
        })
        .collect();
    sorted_srcs.sort_by(|a, b| a.0.cmp(&b.0));
    sorted_srcs
}

fn validate_expected_appintents_files(
    target_name: &str,
    label: &str,
    files: &[PathBuf],
) -> Result<()> {
    let missing: Vec<String> = files
        .iter()
        .filter(|p| !p.is_file())
        .map(|p| p.display().to_string())
        .collect();
    if !missing.is_empty() {
        bail!(
            "target '{}' is missing expected {label} file(s): {}",
            target_name,
            missing.join(", ")
        );
    }
    Ok(())
}

struct PreparedAppIntentsInputs<'a> {
    key: String,
    compile_cwd: &'a Path,
    sorted_srcs: Vec<(String, &'a PathBuf)>,
    sorted_consts: Vec<(String, &'a PathBuf)>,
    sorted_static: Vec<(String, &'a PathBuf)>,
    bundle_id: Option<&'a str>,
    info_plist: Option<&'a Path>,
}

fn prepare_appintents_cas_inputs<'a>(
    spec: &'a AppIntentsExtractSpec<'a>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<PreparedAppIntentsInputs<'a>> {
    let tc = ctx.tc;
    let compile_cwd = if spec.compile_cwd.is_dir() {
        spec.compile_cwd
    } else {
        spec.source_root
    };
    let sorted_srcs =
        resolve_appintents_source_entries(compile_cwd, spec.source_root, spec.swift_sources);
    let bundle_id = spec.bundle_id.filter(|b| !b.is_empty());
    let info_plist = spec.info_plist_path.filter(|p| p.is_file());
    let run_nl_training =
        tc.appintents_nl_processor_bin.is_some() && info_plist.is_some() && bundle_id.is_some();

    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-direct-appintents-v6\0");
    for part in [
        tc.xcode_product_build.as_str(),
        tc.sdk_version.as_str(),
        tc.sdk_build_version.as_str(),
        tc.platform.as_str(),
        spec.min_os,
        spec.triple,
        spec.module_name,
        bundle_id.unwrap_or(""),
    ] {
        hasher.update(part.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update([u8::from(spec.is_debug), u8::from(run_nl_training)]);
    if let Some(ip) = info_plist {
        let (ip_len, ip_dig) = ctx.stat_cache.hash_file(ip)?;
        hasher.update(ip_len.to_le_bytes());
        hasher.update(ip_dig);
    }
    if run_nl_training {
        hash_appintents_localization_inputs(spec.dest_resources_dir, ctx.stat_cache, &mut hasher)?;
    }
    let (bin_len, bin_dig) = ctx.stat_cache.hash_file(spec.binary_file)?;
    hasher.update(bin_len.to_le_bytes());
    hasher.update(bin_dig);

    for (rel, p) in &sorted_srcs {
        let (len, d) = ctx.stat_cache.hash_file(p)?;
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(len.to_le_bytes());
        hasher.update(d);
    }

    let mut sorted_consts: Vec<(String, &'a PathBuf)> = spec
        .const_values_files
        .iter()
        .map(|p| {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            (name, p)
        })
        .collect();
    sorted_consts.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, p) in &sorted_consts {
        let bytes = fs::read(p).with_context(|| format!("reading {}", p.display()))?;
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(Sha256::digest(&bytes));
    }

    let mut sorted_static: Vec<(String, &'a PathBuf)> = spec
        .static_metadata_files
        .iter()
        .map(|p| {
            let label = p
                .parent()
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            (label, p)
        })
        .collect();
    sorted_static.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    hasher.update(b"STATIC_META\0");
    hasher.update((sorted_static.len() as u64).to_le_bytes());
    for (label, p) in &sorted_static {
        let bytes = fs::read(p).with_context(|| format!("reading {}", p.display()))?;
        hasher.update(label.as_bytes());
        hasher.update(b"\0");
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(Sha256::digest(&bytes));
    }

    Ok(PreparedAppIntentsInputs {
        key: hex::encode(hasher.finalize()),
        compile_cwd,
        sorted_srcs,
        sorted_consts,
        sorted_static,
        bundle_id,
        info_plist,
    })
}

/// Invoke Xcode's `appintentsmetadataprocessor` (and `appintentsnltrainingprocessor` when SSU
/// training inputs are present), cached in local CAS by binary + `.swiftconstvalues` + source +
/// Info.plist/localization + SDK digest, to emit `<Bundle>/Metadata.appintents/`.
pub(super) fn extract_appintents_metadata_cached(
    spec: &AppIntentsExtractSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<Option<String>> {
    if spec.const_values_files.is_empty() && spec.static_metadata_files.is_empty() {
        return Ok(None);
    }
    validate_expected_appintents_files(
        spec.target_name,
        "AppIntents .swiftconstvalues",
        spec.const_values_files,
    )?;
    validate_expected_appintents_files(
        spec.target_name,
        "static AppIntents metadata",
        spec.static_metadata_files,
    )?;
    let tc = ctx.tc;
    let processor = tc.appintents_processor_bin.as_ref().ok_or_else(|| {
        anyhow::Error::new(crate::unsupported::DirectUnsupportedError::prefixed(
            format!(
                "target '{}' imports AppIntents, but 'appintentsmetadataprocessor' was not found under {}",
                spec.target_name,
                tc.developer_dir.display()
            ),
        ))
    })?;
    let PreparedAppIntentsInputs {
        key,
        compile_cwd,
        sorted_srcs,
        sorted_consts,
        sorted_static,
        bundle_id,
        info_plist,
    } = prepare_appintents_cas_inputs(spec, ctx)?;
    let cas_entry = ctx.cache_dir.join("appintents").join(&key);
    let cas_meta_dir = cas_entry.join("Metadata.appintents");
    let cas_empty_sentinel = cas_entry.join(".no-intents");

    // The seal belongs to `cas_entry`; its two possible outputs only tell which kind it holds.
    if (cas_meta_dir.is_dir() || cas_empty_sentinel.is_file()) && cas_hit_dir(&cas_entry) {
        ctx.counters.hit();
    } else {
        ctx.counters.miss_resource("AppIntents metadata");
        let t_produce = std::time::Instant::now();
        let stage_root = ctx.cache_dir.join("appintents").join(format!(
            ".work-{}-{}",
            std::process::id(),
            NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let stage_out = stage_root.join("out");
        fs::create_dir_all(&stage_out)?;
        let src_list_path = stage_root.join("sources.filelist");
        let const_list_path = stage_root.join("consts.filelist");
        write_newline_filelist(&src_list_path, sorted_srcs.iter().map(|(e, _)| e.as_str()))?;
        write_newline_filelist(
            &const_list_path,
            sorted_consts.iter().map(|(_, p)| p.display().to_string()),
        )?;

        let mut args = build_appintents_processor_base_args(
            &AppIntentsProcessorBaseArgs {
                out_dir: &stage_out,
                module_name: spec.module_name,
                min_os: spec.min_os,
                triple: spec.triple,
                src_list_path: &src_list_path,
                const_list_path: &const_list_path,
                binary_file: spec.binary_file,
            },
            tc,
        );
        args.push("--compile-time-extraction".to_string());
        args.push("--deployment-aware-processing".to_string());
        if !sorted_static.is_empty() {
            let static_list_path = stage_root.join("static-metadata.filelist");
            write_newline_filelist(
                &static_list_path,
                sorted_static.iter().map(|(_, p)| p.display().to_string()),
            )?;
            args.push("--static-metadata-file-list".to_string());
            args.push(static_list_path.display().to_string());
        }
        if let Some(bid) = bundle_id {
            args.push("--bundle-identifier".to_string());
            args.push(bid.to_string());
        }
        let run_res = run_appintents_tool_ctx(
            processor,
            &args,
            Some(compile_cwd),
            ctx,
            &format!("appintentsmetadataprocessor ({})", spec.module_name),
        );
        if let Err(err) = run_res {
            let _ = fs::remove_dir_all(&stage_root);
            return Err(err);
        }
        let staged_meta_dir = stage_out.join("Metadata.appintents");
        if staged_meta_dir.join("extract.actionsdata").is_file() {
            if let (Some(nl_bin), Some(ip), Some(bid)) = (
                tc.appintents_nl_processor_bin.as_ref(),
                info_plist,
                bundle_id,
            ) {
                // `appintentsnltrainingprocessor` writes `nlu/` under `<product-path>/Metadata.appintents`
                // and Debug `root.ssu.yaml` under `<extracted-metadata-path>`, so stage an isolated
                // product dir inside `stage_root` where both point at the same `Metadata.appintents`.
                let nl_prod = stage_root.join("nl_prod");
                let staged_info =
                    stage_appintents_nl_product_dir(ip, spec.dest_resources_dir, &nl_prod)?;
                let nl_meta_dir = nl_prod.join("Metadata.appintents");
                fs::rename(&staged_meta_dir, &nl_meta_dir)?;
                let ssu_tmp = stage_root.join("ssu");
                fs::create_dir_all(&ssu_tmp)?;
                let dep_meta_list = stage_root.join("dep-metadata.filelist");
                fs::write(&dep_meta_list, "")?;
                let mut nl_args = vec![
                    "--infoplist-path".to_string(),
                    staged_info.display().to_string(),
                    "--temp-dir-path".to_string(),
                    ssu_tmp.display().to_string(),
                    "--bundle-id".to_string(),
                    bid.to_string(),
                    "--product-path".to_string(),
                    nl_prod.display().to_string(),
                    "--extracted-metadata-path".to_string(),
                    nl_meta_dir.display().to_string(),
                ];
                if !spec.is_debug {
                    nl_args.push("--deployment-postprocessing".to_string());
                }
                nl_args.extend([
                    "--metadata-file-list".to_string(),
                    dep_meta_list.display().to_string(),
                    "--source-file".to_string(),
                    staged_info.display().to_string(),
                    "--archive-ssu-assets".to_string(),
                ]);
                let nl_res = run_appintents_tool_ctx(
                    nl_bin,
                    &nl_args,
                    Some(compile_cwd),
                    ctx,
                    &format!("appintentsnltrainingprocessor ({})", spec.module_name),
                );
                if let Err(err) = nl_res {
                    let _ = fs::remove_dir_all(&stage_root);
                    return Err(err);
                }
                fs::rename(&nl_meta_dir, &staged_meta_dir)?;
                // With `--archive-ssu-assets` the processor also writes one
                // `<lang>.lproj/nlu.appintents` per localization at the product root (App
                // Shortcuts phrase recognition); keep them next to `Metadata.appintents`.
                collect_nlu_locale_assets(&nl_prod, &stage_out.join(NLU_LOCALES_DIR))?;
            }
        } else if !staged_meta_dir.is_dir() {
            fs::write(stage_out.join(".no-intents"), b"1")?;
        }
        let commit_res = atomic_commit_dir_to_cas(
            &stage_out,
            &cas_entry,
            PublishMeta::measured(t_produce.elapsed().as_millis() as u64, 1),
        );
        let _ = fs::remove_dir_all(&stage_root);
        commit_res?;
    }

    let dst_meta = spec.dest_resources_dir.join("Metadata.appintents");
    if cas_meta_dir.is_dir() {
        fs::create_dir_all(spec.dest_resources_dir)?;
        if dst_meta.exists() {
            let _ = fs::remove_dir_all(&dst_meta);
        }
        clone_or_copy_entry(&cas_meta_dir, &dst_meta)?;
        ensure_tree_owner_writable(&dst_meta);
        install_nlu_locale_assets(&cas_entry.join(NLU_LOCALES_DIR), spec.dest_resources_dir)?;
        if !dst_meta.join("extract.actionsdata").is_file() {
            bail!(
                "appintentsmetadataprocessor for '{}' did not emit Metadata.appintents/extract.actionsdata",
                spec.module_name
            );
        }
        Ok(Some(key))
    } else {
        if dst_meta.exists() {
            let _ = fs::remove_dir_all(&dst_meta);
        }
        Ok(None)
    }
}

/// Xcode `STRIP_STYLE` mode controlling which symbols `strip` removes from installed Mach-O binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StripStyle {
    All,
    NonGlobal,
    Debugging,
}

impl StripStyle {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::NonGlobal => "non-global",
            Self::Debugging => "debugging",
        }
    }

    /// Map `STRIP_STYLE` + `STRIP_SWIFT_SYMBOLS` to valid Apple `strip` flags for an executable
    /// (`is_dylib_or_bundle == false`) vs a dynamic library / framework / loadable bundle
    /// (`is_dylib_or_bundle == true`, where bare `strip` would discard exported global symbols
    /// required by dynamic linkers).
    ///
    /// Xcode defaults `STRIP_SWIFT_SYMBOLS=YES`, passing `-T` to remove `_$s`/`_$S` Swift entries
    /// from `LC_SYMTAB`. Apple's `strip -T` cannot run without `-S`/`-x`/`-r -u`, so `All` on an
    /// executable uses `-r -u -T` when `strip_swift_symbols` is enabled.
    pub(crate) fn strip_flags(
        self,
        is_dylib_or_bundle: bool,
        strip_swift_symbols: bool,
    ) -> &'static [&'static str] {
        match (self, is_dylib_or_bundle, strip_swift_symbols) {
            (Self::Debugging, _, false) => &["-S"],
            (Self::Debugging, _, true) => &["-S", "-T"],
            (Self::NonGlobal, _, false) => &["-S", "-x"],
            (Self::NonGlobal, _, true) => &["-S", "-x", "-T"],
            (Self::All, true, false) => &["-S", "-x"],
            (Self::All, true, true) => &["-S", "-x", "-T"],
            (Self::All, false, false) => &[],
            (Self::All, false, true) => &["-r", "-u", "-T"],
        }
    }
}

pub(crate) fn resolve_strip_style(target: &ResolvedPbxTarget) -> StripStyle {
    match target
        .build_settings
        .get("STRIP_STYLE")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("non-global" | "nonglobal" | "non_global") => StripStyle::NonGlobal,
        Some("debugging" | "debug") => StripStyle::Debugging,
        _ => StripStyle::All,
    }
}

/// Honor Xcode `STRIP_SWIFT_SYMBOLS` (defaults to `YES` unless explicitly set to `NO`).
pub(crate) fn should_strip_swift_symbols(target: &ResolvedPbxTarget) -> bool {
    target
        .build_settings
        .get("STRIP_SWIFT_SYMBOLS")
        .and_then(|v| parse_yes_no_setting(v))
        .unwrap_or(true)
}

pub(crate) fn format_strip_tag(
    strip_installed: bool,
    style: StripStyle,
    strip_swift_symbols: bool,
) -> String {
    if !strip_installed {
        return "nostrip".to_string();
    }
    if strip_swift_symbols {
        format!("strip:{}:T", style.as_str())
    } else {
        format!("strip:{}", style.as_str())
    }
}

fn parse_yes_no_setting(raw: &str) -> Option<bool> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("YES") || t == "1" || t.eq_ignore_ascii_case("true") {
        Some(true)
    } else if t.eq_ignore_ascii_case("NO") || t == "0" || t.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// Honor Xcode `STRIP_INSTALLED_PRODUCT` and `DEPLOYMENT_POSTPROCESSING` semantics on Release builds:
/// - Debug builds never strip.
/// - Explicit `STRIP_INSTALLED_PRODUCT=NO` disables stripping everywhere.
/// - Release archive builds (`is_archive == true`) strip by default unless `STRIP_INSTALLED_PRODUCT=NO`.
/// - Non-archive Release builds strip when `STRIP_INSTALLED_PRODUCT=YES` AND `DEPLOYMENT_POSTPROCESSING=YES`.
pub(crate) fn should_strip_installed_product(
    target: &ResolvedPbxTarget,
    is_debug: bool,
    is_archive: bool,
) -> bool {
    if is_debug {
        return false;
    }
    let strip_setting = target
        .build_settings
        .get("STRIP_INSTALLED_PRODUCT")
        .and_then(|v| parse_yes_no_setting(v));
    if strip_setting == Some(false) {
        return false;
    }
    if is_archive {
        return true;
    }
    let deploy_post = target
        .build_settings
        .get("DEPLOYMENT_POSTPROCESSING")
        .and_then(|v| parse_yes_no_setting(v))
        .unwrap_or(false);
    strip_setting == Some(true) && deploy_post
}

/// Strip a copied bundle Mach-O binary via an isolated sibling temp file according to `style`
/// (`STRIP_STYLE`) so immutable CAS unstripped binaries (used by `dsymutil`) are never mutated.
pub(super) fn strip_installed_macho_in_place(
    exec_path: &Path,
    style: StripStyle,
    is_dylib_or_bundle: bool,
    strip_swift_symbols: bool,
    tc: &MacosDirectToolchain,
    sandbox: Option<&crate::sandbox::CommandSandbox>,
) -> Result<()> {
    let Some(ref strip_bin) = tc.strip_bin else {
        return Ok(());
    };
    if !exec_path.is_file() {
        return Ok(());
    }
    let parent = exec_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = unique_cache_tmp_path(parent, "strip", "macho");
    fs::copy(exec_path, &tmp)
        .with_context(|| format!("staging {} for strip", exec_path.display()))?;
    set_exec_permissions(&tmp)?;
    let style_flags = style.strip_flags(is_dylib_or_bundle, strip_swift_symbols);
    let mut args: Vec<String> = style_flags.iter().map(|s| (*s).to_string()).collect();
    args.push(tmp.display().to_string());
    let label = if style_flags.is_empty() {
        "strip".to_string()
    } else {
        format!("strip {}", style_flags.join(" "))
    };
    if let Err(err) = run_direct_tool_with_sandbox(strip_bin, &args, None, tc, sandbox, &label) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    set_exec_permissions(&tmp)?;
    fs::rename(&tmp, exec_path)
        .with_context(|| format!("replacing stripped binary {}", exec_path.display()))?;
    Ok(())
}

/// Directory inside an App Intents CAS entry holding `<lang>.lproj/nlu.appintents` trees.
const NLU_LOCALES_DIR: &str = "nlu-locales";

/// Move every `<product>/<lang>.lproj/nlu.appintents` the NL training processor wrote into
/// `dest/<lang>.lproj/nlu.appintents`.
fn collect_nlu_locale_assets(product: &Path, dest: &Path) -> Result<()> {
    let Ok(rd) = fs::read_dir(product) else {
        return Ok(());
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(lang_dir) = name.to_str().filter(|n| n.ends_with(".lproj")) else {
            continue;
        };
        let nlu = ent.path().join("nlu.appintents");
        if nlu.is_dir() {
            let to = dest.join(lang_dir);
            fs::create_dir_all(&to)?;
            fs::rename(&nlu, to.join("nlu.appintents"))?;
        }
    }
    Ok(())
}

/// Install cached `<lang>.lproj/nlu.appintents` trees into the bundle's resources directory,
/// replacing earlier copies.
fn install_nlu_locale_assets(cached: &Path, resources_dir: &Path) -> Result<()> {
    let Ok(rd) = fs::read_dir(cached) else {
        return Ok(());
    };
    for ent in rd.flatten() {
        let src = ent.path().join("nlu.appintents");
        if !src.is_dir() {
            continue;
        }
        let dst_lang = resources_dir.join(ent.file_name());
        fs::create_dir_all(&dst_lang)?;
        let dst = dst_lang.join("nlu.appintents");
        if dst.exists() {
            let _ = fs::remove_dir_all(&dst);
        }
        clone_or_copy_entry(&src, &dst)?;
        ensure_tree_owner_writable(&dst);
    }
    Ok(())
}

/// Build a sandboxed `Command` for Apple's AppIntents toolchain binaries with
/// `SWIFT_DETERMINISTIC_HASHING=1`.
///
/// Verified on Xcode 27.2 (`SiriSSUKitModel` / `ssu-cli-app` invoked by
/// `appintentsnltrainingprocessor`): `root.ssu.yaml` and `SSUKitModel.hash(for:)` iterate Swift
/// `Dictionary`/`Set` collections (locales and parameter synonyms) using the default randomized
/// `Swift.Hasher` seed, emitting different `<lang>.lproj/nlu.appintents/<32-hex>.version`
/// filenames on every run unless `SWIFT_DETERMINISTIC_HASHING=1` is set.
pub(super) fn build_appintents_tool_command(
    bin: &Path,
    args: &[String],
    cwd: Option<&Path>,
    tc: &MacosDirectToolchain,
    sandbox: Option<&crate::sandbox::CommandSandbox>,
) -> std::process::Command {
    let mut cmd = direct_command_with_sandbox(bin, args, cwd, tc, sandbox);
    cmd.env("SWIFT_DETERMINISTIC_HASHING", "1");
    cmd
}

fn run_appintents_tool_ctx(
    bin: &Path,
    args: &[String],
    cwd: Option<&Path>,
    ctx: &DirectBuildCtx<'_>,
    step_label: &str,
) -> Result<()> {
    if std::env::var_os("XCLOOM_DIRECT_TRACE_TOOLS").is_some() {
        eprintln!(
            "xcloom tool [{step_label}]: SWIFT_DETERMINISTIC_HASHING=1 {} {}",
            bin.display(),
            args.join(" ")
        );
    }
    let cmd = build_appintents_tool_command(bin, args, cwd, ctx.tc, ctx.sandbox);
    finish_checked_output(cmd, bin, step_label)
}

#[cfg(test)]
#[path = "appintents_tests.rs"]
mod tests;
