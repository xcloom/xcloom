//! XcodeGen `sources` / `resources` entries lowered into a target's files: each path is walked
//! (honoring `excludes`, `optional`, `buildPhase`) and every file goes through the shared
//! classifier (`pbxproj_build::TargetFiles`), so XcodeGen targets build the same files as the
//! equivalent `.xcodeproj`. `buildPhase: {copyFiles: ...}` entries become Copy Files items.

use super::{resolve_rel_path, yaml_value_is_non_empty, YamlMap, YamlValue};
use crate::pbxproj_build::{
    classify_build_file, display_rel, ensure_bundle_resource_confined_to_source_root,
    ensure_path_confined_to_source_root, ensure_safe_bundle_leaf_name, split_shell_words,
    validate_compiler_flags, BuildFileKind, FileIssues, FilePhase, SourceLanguage, TargetFiles,
};
use crate::unsupported::UnsupportedInput;
use crate::xcconfig::wildcard_match;
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// What every entry of one target shares.
pub(super) struct SourceEntries<'a> {
    pub(super) source_root: &'a Path,
    pub(super) infoplist_file: Option<&'a Path>,
    pub(super) entitlements_file: Option<&'a Path>,
    /// Outputs of pre-build scripts, which may not exist yet.
    pub(super) pre_script_outputs: &'a BTreeSet<PathBuf>,
}

/// The entries of a `sources` (`force_resources == false`) or `resources` node.
pub(super) fn collect_source_entries(
    node: &YamlValue,
    ctx: &SourceEntries<'_>,
    force_resources: bool,
    files: &mut TargetFiles,
    issues: &mut FileIssues<'_>,
) -> Result<()> {
    match node {
        YamlValue::String(_) | YamlValue::Object(_) => {
            collect_entry(node, ctx, force_resources, files, issues)
        }
        YamlValue::Array(seq) => {
            for item in seq {
                collect_entry(item, ctx, force_resources, files, issues)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn collect_entry(
    item: &YamlValue,
    ctx: &SourceEntries<'_>,
    force_resources: bool,
    files: &mut TargetFiles,
    issues: &mut FileIssues<'_>,
) -> Result<()> {
    let (raw_path, excludes, compiler_flags, is_res_override, optional, resource_tags) = match item
    {
        YamlValue::String(s) => (
            s.trim().to_string(),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        ),
        YamlValue::Object(m) => {
            let p = m
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let excl: Vec<String> = m
                .get("excludes")
                .and_then(|v| v.as_array())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let cflags: Vec<String> = match m.get("compilerFlags") {
                Some(YamlValue::String(s)) => split_shell_words(s),
                Some(YamlValue::Array(seq)) => seq
                    .iter()
                    .filter_map(|x| x.as_str())
                    .flat_map(split_shell_words)
                    .collect(),
                _ => Vec::new(),
            };
            // `buildPhase: {copyFiles: ...}` items are lowered by `collect_xcodegen_copy_files`;
            // `buildPhase: none` keeps the file out of every phase.
            if matches!(m.get("buildPhase"), Some(YamlValue::Object(_)))
                || m.get("buildPhase").and_then(|v| v.as_str()) == Some("none")
            {
                return Ok(());
            }
            let phase = m
                .get("buildPhase")
                .or_else(|| m.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let is_opt = m.get("optional").and_then(|v| v.as_bool()).unwrap_or(false);
            let resource_tags: Vec<String> = match m.get("resourceTags") {
                Some(YamlValue::Array(seq)) => {
                    let mut tags = Vec::new();
                    for x in seq {
                        match x.as_str() {
                            Some(s) => {
                                let trimmed = s.trim();
                                if !trimmed.is_empty() {
                                    tags.push(trimmed.to_string());
                                }
                            }
                            None if x.is_null() => {}
                            None => tags.push("<non-string>".to_string()),
                        }
                    }
                    tags
                }
                Some(YamlValue::String(s)) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        Vec::new()
                    } else {
                        vec![trimmed.to_string()]
                    }
                }
                Some(YamlValue::Null) | None => Vec::new(),
                Some(_) => vec!["<invalid>".to_string()],
            };
            (
                p,
                excl,
                cflags,
                phase.eq_ignore_ascii_case("resources") || phase.eq_ignore_ascii_case("resource"),
                is_opt,
                resource_tags,
            )
        }
        _ => return Ok(()),
    };
    if raw_path.is_empty() {
        return Ok(());
    }
    validate_compiler_flags(&compiler_flags)?;

    let resolved = resolve_rel_path(ctx.source_root, &raw_path);
    ensure_path_confined_to_source_root(&resolved, ctx.source_root, "project.yml source path")?;
    // XcodeGen puts a file in the phase its type belongs to (like a synchronized folder) unless
    // the entry or the node says resources.
    let phase = if force_resources || is_res_override {
        FilePhase::Resources
    } else {
        FilePhase::Folder
    };

    if !resolved.exists() {
        if optional {
            return Ok(());
        }
        if phase != FilePhase::Resources
            && ctx.pre_script_outputs.contains(&resolved)
            && let Some(lang) = SourceLanguage::from_path(&resolved)
        {
            files.add(
                &resolved,
                BuildFileKind::Source(lang),
                phase,
                compiler_flags,
                issues,
            );
            return Ok(());
        }
        bail!(
            "source path '{}' declared in project.yml does not exist",
            resolved.display()
        );
    }

    let walk = Walk {
        spec_root: &resolved,
        excludes: &excludes,
        compiler_flags: &compiler_flags,
        phase,
        resource_tags: &resource_tags,
    };
    walk_path(&resolved, ctx, &walk, files, issues)
}

/// One entry's walk.
struct Walk<'a> {
    spec_root: &'a Path,
    excludes: &'a [String],
    compiler_flags: &'a [String],
    phase: FilePhase,
    resource_tags: &'a [String],
}

fn record_xcodegen_resource_tags(
    resource_tags: &[String],
    path: &Path,
    files: &TargetFiles,
    ctx: &SourceEntries<'_>,
    issues: &mut FileIssues<'_>,
) {
    if resource_tags.is_empty() || !files.keeps(path) {
        return;
    }
    issues.unsupported.push(
        UnsupportedInput::new(
            "on-demand-resources",
            Some(issues.target_name),
            format!(
                "resource '{}' has On-Demand Resources resourceTags ({})",
                display_rel(path, ctx.source_root),
                resource_tags.join(", ")
            ),
        )
        .with_path(path),
    );
}

fn walk_path(
    cur: &Path,
    ctx: &SourceEntries<'_>,
    walk: &Walk<'_>,
    files: &mut TargetFiles,
    issues: &mut FileIssues<'_>,
) -> Result<()> {
    ensure_path_confined_to_source_root(cur, ctx.source_root, "project.yml walked file")?;
    if ctx.infoplist_file == Some(cur) || ctx.entitlements_file == Some(cur) {
        return Ok(());
    }
    if cur != walk.spec_root && !walk.excludes.is_empty() {
        let rel_str = cur
            .strip_prefix(walk.spec_root)
            .unwrap_or(cur)
            .to_string_lossy()
            .replace('\\', "/");
        let fname = cur.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if walk
            .excludes
            .iter()
            .any(|pat| matches_xcodegen_exclude(pat, &rel_str, fname))
        {
            return Ok(());
        }
    }
    let fname = cur.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let kind = classify_build_file(cur, None);
    if cur.is_dir() && kind == BuildFileKind::Other {
        if let Some(lang) = fname.strip_suffix(".lproj") {
            ensure_safe_bundle_leaf_name(lang, "project.yml .lproj language")?;
            let mut subs: Vec<PathBuf> = fs::read_dir(cur)?.flatten().map(|e| e.path()).collect();
            subs.sort();
            for sp in subs {
                ensure_bundle_resource_confined_to_source_root(
                    &sp,
                    ctx.source_root,
                    "project.yml .lproj file",
                )?;
                if sp.is_file() || classify_build_file(&sp, None) != BuildFileKind::Other {
                    record_xcodegen_resource_tags(walk.resource_tags, &sp, files, ctx, issues);
                    files.add_localized(lang, &sp, issues);
                }
            }
            return Ok(());
        }
        if !fname.ends_with(".bundle") {
            let mut entries: Vec<PathBuf> =
                fs::read_dir(cur)?.flatten().map(|e| e.path()).collect();
            entries.sort();
            for p in entries {
                let Some(sub_name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if sub_name.starts_with('.')
                    || crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(sub_name)
                {
                    continue;
                }
                walk_path(&p, ctx, walk, files, issues)?;
            }
            return Ok(());
        }
    }
    // A target's Info.plist found by walking its sources is not a resource.
    if walk.phase != FilePhase::Resources && fname == "Info.plist" {
        return Ok(());
    }
    if cur.is_dir() && kind == BuildFileKind::Other {
        ensure_bundle_resource_confined_to_source_root(
            cur,
            ctx.source_root,
            "project.yml bundle resource",
        )?;
    }
    record_xcodegen_resource_tags(walk.resource_tags, cur, files, ctx, issues);
    files.add(cur, kind, walk.phase, walk.compiler_flags.to_vec(), issues);
    Ok(())
}

/// The `sources` / `resources` entries with `buildPhase: {copyFiles: {destination, subpath}}`,
/// lowered the way XcodeGen writes them: a file, a `type: folder` reference or a directory with
/// an extension (a bundle such as `.framework`) is one item; a plain directory (a group) adds
/// each file in it. Destinations without a bundle folder, nested groups, `excludes` and
/// `.xcframework`s are reported as `copy-files`.
pub(super) fn collect_xcodegen_copy_files(
    node: Option<&YamlValue>,
    source_root: &Path,
    platform: ApplePlatform,
    target_name: &str,
    unsupported: &mut Vec<UnsupportedInput>,
) -> Result<Vec<crate::pbxproj_build::PbxCopyFile>> {
    let entries: Vec<&YamlMap<String, YamlValue>> = match node {
        Some(YamlValue::Array(seq)) => seq.iter().filter_map(|v| v.as_object()).collect(),
        Some(YamlValue::Object(m)) => vec![m],
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for m in entries {
        let Some(phase) = m.get("buildPhase").and_then(|v| v.as_object()) else {
            continue;
        };
        let raw_path = m.get("path").and_then(|v| v.as_str()).unwrap_or("").trim();
        let Some(settings) = phase.get("copyFiles").and_then(|v| v.as_object()) else {
            bail!("project.yml source '{raw_path}': unknown buildPhase {phase:?}");
        };
        let src = resolve_rel_path(source_root, raw_path);
        ensure_bundle_resource_confined_to_source_root(
            &src,
            source_root,
            "project.yml copyFiles path",
        )?;
        if !src.exists() {
            if m.get("optional").and_then(|v| v.as_bool()) == Some(true) {
                continue;
            }
            bail!(
                "source path '{}' declared in project.yml does not exist",
                src.display()
            );
        }
        let destination = settings
            .get("destination")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let subpath = settings
            .get("subpath")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let attributes: Vec<&str> = m
            .get("attributes")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let mut report = |why: &str| {
            unsupported.push(UnsupportedInput::new(
                "copy-files",
                Some(target_name),
                format!(
                    "{} ({why}; destination '{destination}', subpath '{subpath}')",
                    display_rel(&src, source_root)
                ),
            ))
        };
        let is_folder_ref = m.get("type").and_then(|v| v.as_str()) == Some("folder");
        let is_wrapper = src.extension().is_some();
        if src
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("xcframework"))
        {
            report(".xcframework in a Copy Files phase");
            continue;
        }
        let files: Vec<PathBuf> = if !src.is_dir() || is_folder_ref || is_wrapper {
            vec![src.clone()]
        } else if m.get("excludes").is_some_and(yaml_value_is_non_empty) {
            report("excludes in a Copy Files group");
            continue;
        } else {
            let mut listed: Vec<PathBuf> = fs::read_dir(&src)
                .with_context(|| format!("reading {}", src.display()))?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    !p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with('.'))
                })
                .collect();
            listed.sort();
            if listed.iter().any(|p| p.is_dir() && p.extension().is_none()) {
                report("nested group in a Copy Files phase");
                continue;
            }
            listed
        };
        let Some(spec) = crate::pbxproj_build::xcodegen_destination_spec(destination) else {
            report("unknown destination");
            continue;
        };
        for f in files {
            match crate::pbxproj_build::PbxCopyFile::new(f, spec, subpath, platform, &attributes) {
                Some(item) if !out.contains(&item) => out.push(item),
                Some(_) => {}
                None => {
                    report("destination outside the product bundle");
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn matches_xcodegen_exclude(pattern: &str, rel_path: &str, file_name: &str) -> bool {
    let clean_pat = pattern.trim_start_matches("./");
    if let Some(suffix_pat) = clean_pat.strip_prefix("**/")
        && (wildcard_match(suffix_pat, file_name, false)
            || wildcard_match(suffix_pat, rel_path, false))
    {
        return true;
    }
    if let Some(dir_prefix) = clean_pat.strip_suffix("/**")
        && (rel_path == dir_prefix || rel_path.starts_with(&format!("{dir_prefix}/")))
    {
        return true;
    }
    wildcard_match(clean_pat, rel_path, false) || wildcard_match(clean_pat, file_name, false)
}
