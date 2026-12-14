//! Pure-Rust Zero-Mac `project.yml` (XcodeGen) parser and build-graph lowerer.
//!
//! Enforces `MAX_PROJECT_YML_BYTES = 2 * 1024 * 1024` before parsing,
//! evaluates project & target `.xcconfig` files + `settingGroups` + per-configuration settings,
//! resolves local (`path:`) & remote (`url:` / `github:`) SwiftPM packages, `.xcframework`s,
//! SDK frameworks/tbd libraries, `info` & `entitlements` dictionaries, and lowers directly into
//! [`PbxBuildPlan`] (`PbxProject`).

use crate::pbxproj_build::{
    c99_ext_identifier, ensure_path_confined_to_source_root, ensure_safe_bundle_leaf_name,
    rfc1034_identifier, split_shell_words, substitute_build_variables, validate_compiler_flags,
    PbxProject, PbxRemoteSwiftPackageRef, PbxSwiftPackageProductDep, ResolvedPbxTarget,
};
use crate::spm_macros::spm_package_identity_from_url;
use crate::unsupported::UnsupportedInput;
use crate::xcconfig::{wildcard_match, xcode_builtin_settings, SettingsStack, XcconfigContext};
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use serde::Deserialize;
use serde_json::{Map as YamlMap, Value as YamlValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_safe::{read_bounded_regular_bytes, BoundedReadError};
use xcloom_core::toolchain::SemanticVersion;

mod setting_presets;
mod sources;
mod spec_guard;
use setting_presets::{
    xcodegen_project_setting_presets, xcodegen_setting_presets_flags,
    xcodegen_target_setting_presets,
};
pub use spec_guard::{
    xcodegen_declared_scheme_names, xcodegen_resolve_scheme_target_hint,
    xcodegen_resolve_scheme_testable_names, xcodegen_scheme_unsupported_inputs,
};
#[cfg(test)]
#[path = "xcodegen/spec_guard_tests.rs"]
mod spec_guard_tests;

/// Hard 2 MiB upper bound on `project.yml` size enforced before parsing.
pub const MAX_PROJECT_YML_BYTES: usize = 2 * 1024 * 1024;
/// Hard 2 MiB upper bound on external shell script files referenced via `path:` in `project.yml`.
pub const MAX_XCODEGEN_SCRIPT_BYTES: usize = 2 * 1024 * 1024;

/// Unified resolved build plan shared by `.xcodeproj` (`project.pbxproj`) and `project.yml` (XcodeGen).
pub type PbxBuildPlan = PbxProject;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawXcodeGenSpec {
    #[serde(default)]
    name: String,
    #[serde(default)]
    include: Option<YamlValue>,
    #[serde(default)]
    options: RawXcodeGenOptions,
    #[serde(default)]
    configs: BTreeMap<String, String>,
    #[serde(default)]
    config_files: BTreeMap<String, String>,
    #[serde(default, alias = "settingPresets")]
    setting_groups: BTreeMap<String, YamlValue>,
    #[serde(default)]
    settings: Option<YamlValue>,
    #[serde(default)]
    packages: BTreeMap<String, RawPackageSpec>,
    #[serde(default)]
    targets: BTreeMap<String, RawTargetSpec>,
    #[serde(default)]
    target_templates: Option<YamlValue>,
    #[serde(default)]
    schemes: Option<YamlValue>,
    #[serde(default)]
    scheme_templates: Option<YamlValue>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawXcodeGenOptions {
    #[serde(default)]
    bundle_id_prefix: Option<String>,
    #[serde(default)]
    development_team: Option<String>,
    #[serde(default)]
    deployment_target: Option<YamlValue>,
    #[serde(default)]
    default_config: Option<String>,
    #[serde(default)]
    setting_presets: Option<YamlValue>,
    #[serde(default)]
    pre_gen_command: Option<YamlValue>,
    #[serde(default)]
    post_gen_command: Option<YamlValue>,
    /// Any additional `options:` keys not explicitly modeled above (audited fail-closed by
    /// `spec_guard::guard_xcodegen_options`).
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPackageSpec {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    github: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTargetSpec {
    #[serde(default, rename = "type")]
    target_type: String,
    #[serde(default)]
    platform: Option<YamlValue>,
    #[serde(default)]
    deployment_target: Option<YamlValue>,
    #[serde(default)]
    sources: Option<YamlValue>,
    #[serde(default)]
    resources: Option<YamlValue>,
    #[serde(default)]
    config_files: BTreeMap<String, String>,
    #[serde(default)]
    settings: Option<YamlValue>,
    #[serde(default)]
    dependencies: Vec<RawDependencySpec>,
    #[serde(default)]
    info: Option<RawPlistSpec>,
    #[serde(default)]
    entitlements: Option<RawPlistSpec>,
    #[serde(default)]
    pre_build_scripts: Option<YamlValue>,
    #[serde(default)]
    post_compile_scripts: Option<YamlValue>,
    #[serde(default)]
    post_build_scripts: Option<YamlValue>,
    #[serde(default)]
    build_rules: Option<YamlValue>,
    #[serde(default)]
    build_tool_plugins: Option<YamlValue>,
    #[serde(default)]
    scheme: Option<YamlValue>,
    #[serde(default)]
    templates: Option<YamlValue>,
    /// Any additional target keys not explicitly modeled above (audited fail-closed by
    /// `spec_guard::guard_target_extra_keys`).
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDependencySpec {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    package: Option<String>,
    #[serde(default)]
    product: Option<String>,
    #[serde(default)]
    products: Vec<String>,
    #[serde(default)]
    framework: Option<String>,
    #[serde(default)]
    sdk: Option<String>,
    /// `removeHeaders` (default true): whether the embed copy drops `Headers` and `Modules`.
    #[serde(default)]
    remove_headers: Option<bool>,
    /// Any additional dependency keys not explicitly modeled above (audited fail-closed by
    /// `spec_guard::guard_target_dependency_extra_keys`).
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPlistSpec {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    properties: BTreeMap<String, YamlValue>,
}

#[derive(Debug, Clone)]
enum ResolvedXcodeGenPkg {
    Local(PathBuf),
    Remote { url: String, identity: String },
}

/// Maximum allowed YAML alias (`*name`) expansions in a single `project.yml`.
const MAX_YAML_ALIASES: usize = 16;
/// Maximum allowed YAML flow/block nesting depth in `project.yml`.
const MAX_YAML_NESTING_DEPTH: usize = 64;

/// Read and lower a `project.yml` / `project.yaml` file on disk directly into a [`PbxBuildPlan`].
/// Untrusted-PR audit findings extracted from a `project.yml` / `project.yaml` XcodeGen spec
/// (and any transitively included YAML files).
#[derive(Debug, Default)]
pub struct XcodeGenUntrustedAudit {
    /// Forbidden XcodeGen script/rule/plugin features found (e.g. `options.preGenCommand`,
    /// `targets.App.preBuildScripts`, `schemes.App.build.preActions`).
    pub forbidden_features: Vec<String>,
    /// All build setting assignments `(key, values)` across top-level `settings`, `settingGroups`,
    /// and per-target `settings` (preserving YAML sequences as multi-element `Vec<String>`).
    pub build_settings: Vec<(String, Vec<String>)>,
    /// Confined `.xcconfig` (or other config) files referenced by `configFiles`.
    pub config_files: Vec<PathBuf>,
}

const MAX_XCODEGEN_INCLUDE_DEPTH: usize = 16;
const MAX_XCODEGEN_TOTAL_INCLUDES: usize = 512;

fn yaml_value_is_non_empty(v: &YamlValue) -> bool {
    match v {
        YamlValue::Null => false,
        YamlValue::Bool(b) => *b,
        YamlValue::String(s) => !s.trim().is_empty(),
        YamlValue::Array(seq) => !seq.is_empty(),
        YamlValue::Object(map) => !map.is_empty(),
        _ => true,
    }
}

fn yaml_scalar_to_string(v: &YamlValue, ctx_label: &str) -> Result<String> {
    match v {
        YamlValue::String(s) => Ok(s.clone()),
        YamlValue::Bool(b) => Ok(if *b { "YES".into() } else { "NO".into() }),
        YamlValue::Number(n) => Ok(n.to_string()),
        YamlValue::Null => Ok(String::new()),
        other => bail!("unsupported non-scalar YAML value in {ctx_label}: {other:?}"),
    }
}

fn collect_yaml_settings_map(
    val: &YamlValue,
    ctx_label: &str,
    out: &mut Vec<(String, Vec<String>)>,
    depth: usize,
) -> Result<()> {
    if depth > 16 {
        bail!("excessive nesting in XcodeGen {ctx_label}");
    }
    let Some(map) = val.as_object() else {
        if val.is_null() {
            return Ok(());
        }
        bail!("expected YAML mapping in XcodeGen {ctx_label}");
    };
    let has_structured =
        map.contains_key("base") || map.contains_key("configs") || map.contains_key("groups");
    if has_structured {
        if let Some(base) = map.get("base") {
            collect_yaml_flat_settings(base, &format!("{ctx_label}.base"), out)?;
        }
        if let Some(configs) = map.get("configs") {
            if let Some(cmap) = configs.as_object() {
                for (cname, cv) in cmap {
                    collect_yaml_flat_settings(cv, &format!("{ctx_label}.configs.{cname}"), out)?;
                }
            } else if !configs.is_null() {
                bail!("expected mapping for {ctx_label}.configs");
            }
        }
        for (ks, v) in map {
            if matches!(ks.as_str(), "base" | "configs" | "groups") {
                continue;
            }
            collect_yaml_single_setting(ks, v, ctx_label, out)?;
        }
    } else {
        collect_yaml_flat_settings(val, ctx_label, out)?;
    }
    Ok(())
}

fn collect_yaml_flat_settings(
    val: &YamlValue,
    ctx_label: &str,
    out: &mut Vec<(String, Vec<String>)>,
) -> Result<()> {
    if val.is_null() {
        return Ok(());
    }
    let Some(map) = val.as_object() else {
        bail!("expected YAML mapping for build settings in {ctx_label}");
    };
    for (ks, v) in map {
        collect_yaml_single_setting(ks, v, ctx_label, out)?;
    }
    Ok(())
}

fn collect_yaml_single_setting(
    key: &str,
    val: &YamlValue,
    ctx_label: &str,
    out: &mut Vec<(String, Vec<String>)>,
) -> Result<()> {
    match val {
        YamlValue::Array(seq) => {
            let mut elems = Vec::with_capacity(seq.len());
            for item in seq {
                elems.push(yaml_scalar_to_string(item, &format!("{ctx_label}.{key}"))?);
            }
            out.push((key.to_string(), elems));
        }
        _ => {
            let s = yaml_scalar_to_string(val, &format!("{ctx_label}.{key}"))?;
            out.push((key.to_string(), vec![s]));
        }
    }
    Ok(())
}

fn audit_xcodegen_scheme_actions(
    scheme_val: &YamlValue,
    prefix: &str,
    out: &mut XcodeGenUntrustedAudit,
) {
    let Some(map) = scheme_val.as_object() else {
        return;
    };
    for (ks, v) in map {
        if matches!(ks.as_str(), "preActions" | "postActions") && yaml_value_is_non_empty(v) {
            out.forbidden_features.push(format!("{prefix}.{ks}"));
        } else if v.is_object() {
            audit_xcodegen_scheme_actions(v, &format!("{prefix}.{ks}"), out);
        }
    }
}

fn audit_xcodegen_file_recursive(
    yml_path: &Path,
    repo_root: &Path,
    depth: usize,
    total_includes: &mut usize,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut XcodeGenUntrustedAudit,
) -> Result<()> {
    if depth > MAX_XCODEGEN_INCLUDE_DEPTH {
        bail!(
            "project.yml include nesting exceeded limit ({MAX_XCODEGEN_INCLUDE_DEPTH}) at '{}'",
            yml_path.display()
        );
    }
    *total_includes += 1;
    if *total_includes > MAX_XCODEGEN_TOTAL_INCLUDES {
        bail!(
            "project.yml include count exceeded limit ({MAX_XCODEGEN_TOTAL_INCLUDES}) at '{}'",
            yml_path.display()
        );
    }
    ensure_path_confined_to_source_root(yml_path, repo_root, "XcodeGen project.yml")?;
    // Short-circuit already-visited regular files before reading, while ensuring leaf symlinks,
    // FIFOs, directories, and out-of-root paths always flow through `read_bounded_regular_bytes`.
    if let Ok(meta) = fs::symlink_metadata(yml_path)
        && !meta.file_type().is_symlink()
        && meta.is_file()
        && let Ok(canon) = fs::canonicalize(yml_path)
        && visited.contains(&canon)
    {
        return Ok(());
    }
    let raw_bytes =
        read_bounded_regular_bytes(yml_path, MAX_PROJECT_YML_BYTES as u64, Some(repo_root))
            .map_err(|err| err.into_anyhow("project.yml", yml_path, Some(repo_root), None))?;
    let canon = fs::canonicalize(yml_path).unwrap_or_else(|_| yml_path.to_path_buf());
    if !visited.insert(canon) {
        return Ok(());
    }
    let raw = std::str::from_utf8(&raw_bytes)
        .with_context(|| format!("non-UTF8 project.yml '{}'", yml_path.display()))?;
    let root: YamlValue = parse_project_yml(raw)
        .with_context(|| format!("parsing project.yml '{}'", yml_path.display()))?;
    let Some(root_map) = root.as_object() else {
        if root.is_null() {
            return Ok(());
        }
        bail!(
            "project.yml '{}' root must be a YAML mapping",
            yml_path.display()
        );
    };
    let yml_dir = yml_path.parent().unwrap_or(repo_root);

    // 1. Recursive `include:` specs (confined inside repo_root).
    if let Some(inc) = root_map.get("include") {
        let mut inc_paths = Vec::new();
        match inc {
            YamlValue::String(s) => inc_paths.push(s.clone()),
            YamlValue::Object(m) => match m.get("path").and_then(|v| v.as_str()) {
                Some(p) if !p.trim().is_empty() => inc_paths.push(p.to_string()),
                _ => bail!(
                    "unsupported include entry in '{}' (missing string 'path')",
                    yml_path.display()
                ),
            },
            YamlValue::Array(seq) => {
                for item in seq {
                    match item {
                        YamlValue::String(s) => inc_paths.push(s.clone()),
                        YamlValue::Object(m) => match m.get("path").and_then(|v| v.as_str()) {
                            Some(p) if !p.trim().is_empty() => inc_paths.push(p.to_string()),
                            _ => bail!(
                                "unsupported include entry in '{}' (missing string 'path')",
                                yml_path.display()
                            ),
                        },
                        _ => bail!("unsupported include entry in '{}'", yml_path.display()),
                    }
                }
            }
            YamlValue::Null => {}
            _ => bail!("invalid include field in '{}'", yml_path.display()),
        }
        for rel in inc_paths {
            let p = if Path::new(&rel).is_absolute() {
                PathBuf::from(&rel)
            } else {
                yml_dir.join(&rel)
            };
            ensure_path_confined_to_source_root(&p, repo_root, "project.yml include")?;
            if fs::symlink_metadata(&p).is_ok() {
                audit_xcodegen_file_recursive(
                    &p,
                    repo_root,
                    depth + 1,
                    total_includes,
                    visited,
                    out,
                )?;
            }
        }
    }

    // 2. `options.preGenCommand` / `options.postGenCommand`
    if let Some(opts) = root_map.get("options").and_then(|v| v.as_object()) {
        for cmd_key in ["preGenCommand", "postGenCommand"] {
            if let Some(v) = opts.get(cmd_key)
                && yaml_value_is_non_empty(v)
            {
                out.forbidden_features.push(format!("options.{cmd_key}"));
            }
        }
    }

    // 3. Top-level `configFiles`
    if let Some(cf) = root_map.get("configFiles").and_then(|v| v.as_object()) {
        for (_, v) in cf {
            if let Some(rel) = v.as_str().filter(|s| !s.trim().is_empty()) {
                let p = yml_dir.join(rel);
                ensure_path_confined_to_source_root(&p, repo_root, "project.yml configFiles")?;
                if fs::symlink_metadata(&p).is_ok() {
                    out.config_files.push(p);
                }
            }
        }
    }

    // 4. Top-level `settings` & `settingGroups` / `settingPresets`
    if let Some(s) = root_map.get("settings") {
        collect_yaml_settings_map(s, "settings", &mut out.build_settings, 0)?;
    }
    for group_key in ["settingGroups", "settingPresets"] {
        if let Some(sg) = root_map.get(group_key).and_then(|v| v.as_object()) {
            for (gname, gv) in sg {
                collect_yaml_settings_map(
                    gv,
                    &format!("{group_key}.{gname}"),
                    &mut out.build_settings,
                    0,
                )?;
            }
        }
    }

    // 5. `targets`, `targetTemplates`, and `aggregateTargets`
    for targets_key in ["targets", "targetTemplates", "aggregateTargets"] {
        if let Some(tmap) = root_map.get(targets_key).and_then(|v| v.as_object()) {
            for (tname, tv) in tmap {
                let Some(tdict) = tv.as_object() else {
                    continue;
                };
                for forbidden in [
                    "buildScripts",
                    "preBuildScripts",
                    "prebuildScripts",
                    "postCompileScripts",
                    "postBuildScripts",
                    "postbuildScripts",
                    "buildRules",
                    "buildToolPlugins",
                    "legacy",
                ] {
                    if let Some(v) = tdict.get(forbidden)
                        && yaml_value_is_non_empty(v)
                    {
                        out.forbidden_features
                            .push(format!("{targets_key}.{tname}.{forbidden}"));
                    }
                }
                if let Some(s) = tdict.get("settings") {
                    collect_yaml_settings_map(
                        s,
                        &format!("{targets_key}.{tname}.settings"),
                        &mut out.build_settings,
                        0,
                    )?;
                }
                if let Some(cf) = tdict.get("configFiles").and_then(|v| v.as_object()) {
                    for (_, v) in cf {
                        if let Some(rel) = v.as_str().filter(|s| !s.trim().is_empty()) {
                            let p = yml_dir.join(rel);
                            ensure_path_confined_to_source_root(
                                &p,
                                repo_root,
                                "project.yml target configFiles",
                            )?;
                            if fs::symlink_metadata(&p).is_ok() {
                                out.config_files.push(p);
                            }
                        }
                    }
                }
                if let Some(sch) = tdict.get("scheme") {
                    audit_xcodegen_scheme_actions(
                        sch,
                        &format!("{targets_key}.{tname}.scheme"),
                        out,
                    );
                }
            }
        }
    }

    // 6. Top-level `schemes` & `schemeTemplates`
    for schemes_key in ["schemes", "schemeTemplates"] {
        if let Some(smap) = root_map.get(schemes_key).and_then(|v| v.as_object()) {
            for (sname, sv) in smap {
                audit_xcodegen_scheme_actions(sv, &format!("{schemes_key}.{sname}"), out);
            }
        }
    }

    Ok(())
}

/// Parse and audit a `project.yml` / `project.yaml` spec for `--untrusted-pr` / zero-trust
/// policy enforcement without executing any external tool.
pub fn audit_xcodegen_for_untrusted_pr(
    yml_path: &Path,
    repo_root: &Path,
) -> Result<XcodeGenUntrustedAudit> {
    let mut visited = BTreeSet::new();
    let mut total_includes = 0usize;
    let mut audit = XcodeGenUntrustedAudit::default();
    audit_xcodegen_file_recursive(
        yml_path,
        repo_root,
        0,
        &mut total_includes,
        &mut visited,
        &mut audit,
    )?;
    Ok(audit)
}

pub fn parse_xcodegen_file(
    yml_path: &Path,
    configuration: &str,
    sdk_version: Option<&str>,
) -> Result<PbxBuildPlan> {
    let raw_bytes = read_bounded_regular_bytes(yml_path, MAX_PROJECT_YML_BYTES as u64, None)
        .map_err(|err| {
            let ctx = matches!(err, BoundedReadError::TooLarge { .. })
                .then_some("(MAX_PROJECT_YML_BYTES)");
            err.into_anyhow("project.yml", yml_path, None, ctx)
        })?;
    let raw = String::from_utf8(raw_bytes)
        .with_context(|| format!("non-UTF8 project.yml '{}'", yml_path.display()))?;
    let source_root = yml_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let installed_xcodegen = spec_guard::probe_installed_xcodegen_version();
    parse_xcodegen_str_with_installed_xcodegen_version(
        &raw,
        &source_root,
        yml_path,
        configuration,
        sdk_version,
        installed_xcodegen,
    )
}

/// Parse `project.yml` text under a tight [`serde_saphyr::Budget`] (at most
/// `MAX_YAML_ALIASES` aliases and `MAX_YAML_NESTING_DEPTH` levels of block or flow nesting),
/// then refuse aliases placed inside an anchored collection.
fn parse_project_yml<T: serde::de::DeserializeOwned>(raw_yml: &str) -> Result<T> {
    let mut options = xcloom_core::yaml::yaml_options();
    if let Some(budget) = options.budget.as_mut() {
        budget.max_aliases = MAX_YAML_ALIASES;
        budget.max_depth = MAX_YAML_NESTING_DEPTH;
        budget.flow_nesting_limit = MAX_YAML_NESTING_DEPTH;
    }
    let parsed = serde_saphyr::from_str_with_options(raw_yml, options)?;
    reject_aliases_inside_anchors(raw_yml)?;
    Ok(parsed)
}

/// Reject an alias that sits inside an anchored sequence or mapping (`a1: &a1 [*a0, *a0]`).
/// Such anchors are the building block of nested billion-laughs expansions; a plain shared
/// anchor referenced from outside (`settings: *shared`) stays allowed. Runs on parser events
/// after [`parse_project_yml`] has bounded the input with its budget.
fn reject_aliases_inside_anchors(raw_yml: &str) -> Result<()> {
    use serde_saphyr::granit_parser::{Event, Parser};
    // One entry per open collection: true when it or an enclosing collection has an anchor.
    let mut anchored: Vec<bool> = Vec::new();
    for item in Parser::new_from_str(raw_yml) {
        let (event, span) = item.map_err(|e| anyhow::anyhow!("parsing project.yml: {e}"))?;
        match event {
            Event::SequenceStart(_, anchor, _) | Event::MappingStart(_, anchor, _) => {
                let inherited = anchored.last().copied().unwrap_or(false);
                anchored.push(inherited || anchor != 0);
            }
            Event::SequenceEnd | Event::MappingEnd => {
                anchored.pop();
            }
            Event::Alias(_) if anchored.last().copied().unwrap_or(false) => bail!(
                "project.yml line {}: alias inside an anchored collection (nested YAML alias expansion is refused)",
                span.start.line()
            ),
            _ => {}
        }
    }
    Ok(())
}

/// Parse an in-memory `project.yml` string (enforcing `MAX_PROJECT_YML_BYTES` before parsing)
/// and lower it directly into a [`PbxBuildPlan`]. Pure (never probes the host `xcodegen` binary).
pub fn parse_xcodegen_str(
    raw_yml: &str,
    source_root: &Path,
    yml_path: &Path,
    configuration: &str,
    sdk_version: Option<&str>,
) -> Result<PbxBuildPlan> {
    parse_xcodegen_str_with_installed_xcodegen_version(
        raw_yml,
        source_root,
        yml_path,
        configuration,
        sdk_version,
        None,
    )
}

fn parse_xcodegen_str_with_installed_xcodegen_version(
    raw_yml: &str,
    source_root: &Path,
    yml_path: &Path,
    configuration: &str,
    sdk_version: Option<&str>,
    installed_xcodegen_version: Option<&str>,
) -> Result<PbxBuildPlan> {
    if raw_yml.len() > MAX_PROJECT_YML_BYTES {
        bail!(
            "project.yml payload ({} bytes) exceeds MAX_PROJECT_YML_BYTES ({} bytes)",
            raw_yml.len(),
            MAX_PROJECT_YML_BYTES
        );
    }
    let spec: RawXcodeGenSpec = parse_project_yml(raw_yml)
        .with_context(|| format!("parsing XcodeGen YAML {}", yml_path.display()))?;

    let mut early_include_issues: Vec<UnsupportedInput> = Vec::new();
    spec_guard::guard_xcodegen_include(spec.include.as_ref(), &mut early_include_issues);
    if spec.targets.is_empty() {
        if let Some(inc_issue) = early_include_issues.first() {
            return Err(
                crate::unsupported::DirectUnsupportedError::prefixed(format!(
                    "unsupported direct-engine build rule [{}]: {}",
                    inc_issue.category, inc_issue.item
                ))
                .into(),
            );
        }
        bail!("project.yml '{}' declares zero targets", yml_path.display());
    }

    let active_config = resolve_active_config_name(
        configuration,
        &spec.configs,
        spec.options.default_config.as_deref(),
    );
    let xcconfig_ctx = XcconfigContext::for_ios(&active_config, sdk_version);

    // 1. Resolve `packages:` (both local `path:` and remote `url:` / `github:`)
    let mut local_spm_packages = Vec::new();
    let mut remote_spm_packages = Vec::new();
    let mut resolved_pkgs: BTreeMap<String, ResolvedXcodeGenPkg> = BTreeMap::new();

    for (pkg_key, pkg_spec) in &spec.packages {
        if let Some(rel_path) = pkg_spec.path.as_ref().filter(|s| !s.trim().is_empty()) {
            let pkg_dir = resolve_rel_path(source_root, rel_path);
            ensure_path_confined_to_source_root(
                &pkg_dir,
                source_root,
                "project.yml local package",
            )?;
            if !local_spm_packages.contains(&pkg_dir) {
                local_spm_packages.push(pkg_dir.clone());
            }
            resolved_pkgs.insert(pkg_key.clone(), ResolvedXcodeGenPkg::Local(pkg_dir));
        } else {
            let url = if let Some(u) = pkg_spec.url.as_ref().filter(|s| !s.trim().is_empty()) {
                u.trim().to_string()
            } else if let Some(gh) = pkg_spec.github.as_ref().filter(|s| !s.trim().is_empty()) {
                format!(
                    "https://github.com/{}.git",
                    gh.trim().trim_end_matches(".git")
                )
            } else {
                bail!(
                    "package '{}' in project.yml specifies neither 'path' nor 'url'/'github'",
                    pkg_key
                );
            };
            let identity = spm_package_identity_from_url(&url);
            remote_spm_packages.push(PbxRemoteSwiftPackageRef {
                id: format!("XCGEN_PKG_{pkg_key}"),
                repository_url: url.clone(),
                identity: identity.clone(),
            });
            resolved_pkgs.insert(
                pkg_key.clone(),
                ResolvedXcodeGenPkg::Remote { url, identity },
            );
        }
    }

    // 2. Project-level assignments: `.xcconfig` (`configFiles`), then the one `buildSettings`
    // dictionary XcodeGen writes from `settingGroups` + `settings` (`base`, `configs`). Kept
    // unevaluated: Xcode evaluates them per target (see `SettingsStack`).
    let mut proj_xcconfig = SettingsStack::new();
    if let Some(proj_xcconfig_rel) = lookup_config_map_ci(&spec.config_files, &active_config) {
        let xc_path = resolve_rel_path(source_root, proj_xcconfig_rel);
        ensure_path_confined_to_source_root(
            &xc_path,
            source_root,
            "project.yml project configFiles",
        )?;
        if fs::symlink_metadata(&xc_path).is_ok() {
            proj_xcconfig.push_xcconfig_file(&xc_path, source_root)?;
        }
    }
    let (apply_project_presets, apply_target_presets) =
        xcodegen_setting_presets_flags(spec.options.setting_presets.as_ref());
    let mut proj_stack = proj_xcconfig.clone();
    {
        // XcodeGen writes project-level `SettingPresets` (`Configs/{debug,release}.yml` when
        // `options.settingPresets` includes `project`/`all`) and `options.deploymentTarget` into
        // the project build settings (minus keys the project `.xcconfig` sets), then merges
        // `settings` over them.
        let mut dict: BTreeMap<String, String> = if apply_project_presets {
            xcodegen_project_setting_presets(&spec.configs, &active_config)
                .into_iter()
                .filter(|(key, _)| !proj_xcconfig.assigns(key, &xcconfig_ctx))
                .collect()
        } else {
            BTreeMap::new()
        };
        for (key, val) in
            project_deployment_target_settings(spec.options.deployment_target.as_ref())
        {
            if !proj_xcconfig.assigns(&key, &xcconfig_ctx) {
                dict.insert(key, val);
            }
        }
        if let Some(ref ps) = spec.settings {
            let mut active_groups = BTreeSet::new();
            merge_xcodegen_settings_node(
                ps,
                &spec.setting_groups,
                &active_config,
                &mut active_groups,
                &mut dict,
            )?;
        }
        proj_stack.push_settings_map(&dict);
    }

    // Assign deterministic target IDs so `dependencies: - target: ...` resolves cleanly
    let mut target_id_by_name: BTreeMap<String, String> = BTreeMap::new();
    for (idx, tname) in spec.targets.keys().enumerate() {
        target_id_by_name.insert(tname.clone(), format!("XCGEN_TGT_{idx:04}_{tname}"));
    }

    // 3. Lower each target into `ResolvedPbxTarget`
    let mut lowered_targets = Vec::with_capacity(spec.targets.len());
    let mut unsupported_inputs: Vec<UnsupportedInput> = early_include_issues;
    spec_guard::guard_xcodegen_options(
        &spec.options,
        installed_xcodegen_version,
        &mut unsupported_inputs,
    );
    spec_guard::guard_xcodegen_templates(
        spec.scheme_templates.as_ref(),
        spec.target_templates.as_ref(),
        &mut unsupported_inputs,
    );
    if source_root.join("Podfile").is_file() {
        unsupported_inputs.push(UnsupportedInput::new("cocoapods", None, "Podfile"));
    }
    for (tname, tspec) in &spec.targets {
        spec_guard::guard_target_templates(
            tname,
            tspec.templates.as_ref(),
            &mut unsupported_inputs,
        );
        spec_guard::guard_target_extra_keys(tname, &tspec.extra, &mut unsupported_inputs);
        spec_guard::guard_target_dependency_extra_keys(
            tname,
            &tspec.dependencies,
            &mut unsupported_inputs,
        );
        ensure_safe_bundle_leaf_name(tname, "project.yml target name")?;
        let tid = target_id_by_name[tname].clone();
        let product_type = normalize_xcodegen_product_type(&tspec.target_type);
        let target_platform_hint = extract_primary_platform_name(tspec.platform.as_ref());
        let deployment_target_key = xcodegen_deployment_target_setting(&target_platform_hint);

        // Level 3: target `configFiles[active_config]`
        let mut levels = proj_stack.clone();
        let mut tgt_xcconfig = SettingsStack::new();
        if let Some(tgt_xcconfig_rel) = lookup_config_map_ci(&tspec.config_files, &active_config) {
            let xc_path = resolve_rel_path(source_root, tgt_xcconfig_rel);
            ensure_path_confined_to_source_root(
                &xc_path,
                source_root,
                "project.yml target configFiles",
            )?;
            if fs::symlink_metadata(&xc_path).is_ok() {
                tgt_xcconfig.push_xcconfig_file(&xc_path, source_root)?;
            }
        }
        levels.extend(&tgt_xcconfig);

        // Level 4: XcodeGen built-in target `SettingPresets` (Platforms -> Products ->
        // Product_Platform, unless disabled by `options.settingPresets: none` / `project`),
        // minus keys assigned by the target or project `.xcconfig`, then target `deploymentTarget`,
        // then target `settings` (`groups` -> `base` -> `configs[active_config]`).
        let mut dict: BTreeMap<String, String> = if apply_target_presets {
            xcodegen_target_setting_presets(
                &tspec.target_type,
                &product_type,
                &target_platform_hint,
            )
            .into_iter()
            .filter(|(key, _)| {
                !tgt_xcconfig.assigns(key, &xcconfig_ctx)
                    && !proj_xcconfig.assigns(key, &xcconfig_ctx)
            })
            .collect()
        } else {
            BTreeMap::new()
        };
        if let Some(version) = extract_platform_deployment_target(
            tspec.deployment_target.as_ref(),
            &target_platform_hint,
        ) && !tgt_xcconfig.assigns(deployment_target_key, &xcconfig_ctx)
            && !proj_xcconfig.assigns(deployment_target_key, &xcconfig_ctx)
        {
            dict.insert(deployment_target_key.to_string(), version);
        }
        if let Some(ref ts) = tspec.settings {
            let mut active_groups = BTreeSet::new();
            merge_xcodegen_settings_node(
                ts,
                &spec.setting_groups,
                &active_config,
                &mut active_groups,
                &mut dict,
            )?;
        }
        levels.push_settings_map(&dict);

        // Level 0: built-ins; then one lazy evaluation of all levels.
        let project_name = if spec.name.trim().is_empty() {
            "project".to_string()
        } else {
            spec.name.trim().to_string()
        };
        let mut builtins = xcode_builtin_settings(
            &xcconfig_ctx,
            &source_root.join(format!("{project_name}.xcodeproj")),
            source_root,
            tname,
            Some(&product_type),
            None,
        );
        if !levels.assigns("PRODUCT_NAME", &xcconfig_ctx) {
            builtins.insert("PRODUCT_NAME".into(), "$(TARGET_NAME)".into());
        }
        let mut stack = SettingsStack::from_values(&builtins);
        stack.extend(&levels);
        let evaluated = stack.evaluate(&xcconfig_ctx);
        let settings_diagnostics = evaluated.diagnostics;
        let mut settings = evaluated.values;

        let raw_prod_name = settings
            .get("PRODUCT_NAME")
            .cloned()
            .unwrap_or_else(|| tname.clone());
        let product_name = substitute_build_variables(&raw_prod_name, &settings);
        ensure_safe_bundle_leaf_name(&product_name, "project.yml PRODUCT_NAME")?;
        settings.insert("PRODUCT_NAME".into(), product_name.clone());
        settings.insert("EXECUTABLE_NAME".into(), product_name.clone());

        let raw_mod_name = settings
            .get("PRODUCT_MODULE_NAME")
            .cloned()
            .unwrap_or_else(|| c99_ext_identifier(&product_name));
        let module_name = c99_ext_identifier(&substitute_build_variables(&raw_mod_name, &settings));
        settings.insert("PRODUCT_MODULE_NAME".into(), module_name.clone());

        if !settings.contains_key("DEVELOPMENT_LANGUAGE") {
            settings.insert("DEVELOPMENT_LANGUAGE".into(), "en".into());
        }
        if settings
            .get("DEVELOPMENT_TEAM")
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
            && let Some(opt_team) = spec
                .options
                .development_team
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            settings.insert("DEVELOPMENT_TEAM".into(), opt_team.to_string());
        }

        // Like XcodeGen: `options.bundleIdPrefix` derives `<prefix>.<name>` when the target sets
        // no PRODUCT_BUNDLE_IDENTIFIER. With neither, the identifier stays unset (empty) and
        // building a bundle fails with a message naming the target.
        let bundle_prefix = spec
            .options
            .bundle_id_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let bundle_id = settings
            .get("PRODUCT_BUNDLE_IDENTIFIER")
            .map(|v| substitute_build_variables(v, &settings))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                bundle_prefix
                    .map(|prefix| format!("{prefix}.{}", rfc1034_identifier(&product_name)))
            })
            .unwrap_or_default();
        if !bundle_id.is_empty() {
            settings.insert("PRODUCT_BUNDLE_IDENTIFIER".into(), bundle_id.clone());
        }

        // Empty when the project never sets MARKETING_VERSION (Xcode invents no version).
        let marketing_version = settings
            .get("MARKETING_VERSION")
            .map(|v| substitute_build_variables(v, &settings))
            .unwrap_or_default();

        // Empty when the project never sets CURRENT_PROJECT_VERSION (NativeBuildSystem.xcspec
        // defines DefaultValue = "").
        let current_project_version = settings
            .get("CURRENT_PROJECT_VERSION")
            .map(|v| substitute_build_variables(v, &settings))
            .unwrap_or_default();
        if !current_project_version.is_empty() {
            settings.insert(
                "CURRENT_PROJECT_VERSION".into(),
                current_project_version.clone(),
            );
        }

        // The target's own platform setting, after every level above. When nothing sets it,
        // XcodeGen writes none and Xcode builds for the SDK's default deployment target; the
        // build resolves that and reports it (`resolve_target_min_os`).
        let explicit_deployment_target = settings
            .get(deployment_target_key)
            .map(|v| substitute_build_variables(v, &settings))
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty());
        match &explicit_deployment_target {
            Some(v) => {
                settings.insert(deployment_target_key.to_string(), v.clone());
            }
            None => {
                settings.remove(deployment_target_key);
            }
        }
        let deployment_target = explicit_deployment_target.clone().unwrap_or_default();

        // Info.plist (`info.path` + `info.properties` + `INFOPLIST_FILE`)
        let mut info_plist_properties = Dictionary::new();
        let mut infoplist_file = resolve_confined_xcodegen_setting_path(
            &settings,
            "INFOPLIST_FILE",
            source_root,
            false,
        )?;
        if let Some(ref info_spec) = tspec.info {
            if let Some(rel) = info_spec.path.as_ref().filter(|s| !s.trim().is_empty()) {
                let p = resolve_rel_path(source_root, rel);
                ensure_path_confined_to_source_root(&p, source_root, "project.yml info.path")?;
                infoplist_file = Some(p);
            }
            for (k, v) in &info_spec.properties {
                if let Some(pv) = yaml_to_plist_value(v) {
                    info_plist_properties.insert(k.clone(), pv);
                }
            }
        }
        let generate_infoplist = !info_plist_properties.is_empty()
            || infoplist_file.is_none()
            || settings
                .get("GENERATE_INFOPLIST_FILE")
                .map(|v| v.eq_ignore_ascii_case("YES"))
                .unwrap_or(false);

        // Entitlements (`entitlements.path` + `entitlements.properties` + `CODE_SIGN_ENTITLEMENTS`)
        let mut code_sign_entitlements = resolve_confined_xcodegen_setting_path(
            &settings,
            "CODE_SIGN_ENTITLEMENTS",
            source_root,
            false,
        )?;
        let mut inline_entitlements: Option<Dictionary> = None;
        if let Some(ref ent_spec) = tspec.entitlements {
            if let Some(rel) = ent_spec.path.as_ref().filter(|s| !s.trim().is_empty()) {
                let p = resolve_rel_path(source_root, rel);
                ensure_path_confined_to_source_root(
                    &p,
                    source_root,
                    "project.yml entitlements.path",
                )?;
                code_sign_entitlements = Some(p);
            }
            if !ent_spec.properties.is_empty() {
                let mut d = Dictionary::new();
                for (k, v) in &ent_spec.properties {
                    if let Some(pv) = yaml_to_plist_value(v) {
                        d.insert(k.clone(), pv);
                    }
                }
                inline_entitlements = Some(d);
            }
        }

        let bridging_header = resolve_confined_xcodegen_setting_path(
            &settings,
            "SWIFT_OBJC_BRIDGING_HEADER",
            source_root,
            true,
        )?;
        let prefix_header = resolve_confined_xcodegen_setting_path(
            &settings,
            "GCC_PREFIX_HEADER",
            source_root,
            true,
        )?;
        let modulemap_file =
            resolve_confined_xcodegen_setting_path(&settings, "MODULEMAP_FILE", source_root, true)?;

        // Collect scripts, sources, headers, and resources
        let mut files = crate::pbxproj_build::TargetFiles::new(
            crate::pbxproj_build::SourceFileFilter::from_settings_pure(&settings)
                .ok()
                .flatten(),
        );
        let mut shell_script_phases = Vec::new();

        for (yaml_key, node, stage) in [
            (
                "preBuildScripts",
                &tspec.pre_build_scripts,
                crate::pbxproj_build::PbxScriptStage::PreCompile,
            ),
            (
                "postCompileScripts",
                &tspec.post_compile_scripts,
                crate::pbxproj_build::PbxScriptStage::PostCompile,
            ),
            (
                "postBuildScripts",
                &tspec.post_build_scripts,
                crate::pbxproj_build::PbxScriptStage::PostLink,
            ),
        ] {
            parse_xcodegen_script_phases(
                yaml_key,
                node.as_ref(),
                stage,
                source_root,
                tname,
                &mut shell_script_phases,
                &mut unsupported_inputs,
            )?;
        }

        for (key, node, cat) in [
            ("buildRules", &tspec.build_rules, "build-rule"),
            ("buildToolPlugins", &tspec.build_tool_plugins, "build-rule"),
        ] {
            let count = match node {
                Some(YamlValue::Array(seq)) => seq.len(),
                Some(YamlValue::Null) | None => 0,
                Some(_) => 1,
            };
            if count > 0 {
                unsupported_inputs.push(UnsupportedInput::new(
                    cat,
                    Some(tname),
                    format!(
                        "project.yml `{key}` ({count} entr{})",
                        if count == 1 { "y" } else { "ies" }
                    ),
                ));
            }
        }

        let mut pre_script_source_outputs: BTreeSet<PathBuf> = BTreeSet::new();
        {
            let mut script_vars = settings.clone();
            script_vars.insert("SRCROOT".into(), source_root.display().to_string());
            script_vars.insert("PROJECT_DIR".into(), source_root.display().to_string());
            for sp in &shell_script_phases {
                if sp.stage == crate::pbxproj_build::PbxScriptStage::PreCompile {
                    for out_raw in &sp.output_paths {
                        let expanded = substitute_build_variables(out_raw, &script_vars);
                        let p = resolve_rel_path(source_root, expanded.trim());
                        pre_script_source_outputs.insert(p);
                    }
                }
            }
        }

        let entries = sources::SourceEntries {
            source_root,
            infoplist_file: infoplist_file.as_deref(),
            entitlements_file: code_sign_entitlements.as_deref(),
            pre_script_outputs: &pre_script_source_outputs,
        };
        let mut issues = crate::pbxproj_build::FileIssues {
            unsupported: &mut unsupported_inputs,
            target_name: tname,
            source_root,
        };
        for (node, force_resources) in [(&tspec.sources, false), (&tspec.resources, true)] {
            if let Some(node) = node {
                sources::collect_source_entries(
                    node,
                    &entries,
                    force_resources,
                    &mut files,
                    &mut issues,
                )?;
            }
        }

        let mut copy_files = Vec::new();
        for node in [&tspec.sources, &tspec.resources] {
            let platform = target_platform_hint
                .parse::<ApplePlatform>()
                .unwrap_or(ApplePlatform::Ios);
            copy_files.extend(sources::collect_xcodegen_copy_files(
                node.as_ref(),
                source_root,
                platform,
                tname,
                &mut unsupported_inputs,
            )?);
        }

        let mut header_search_dirs: Vec<PathBuf> =
            std::mem::take(&mut files.header_dirs).into_iter().collect();
        if let Some(raw_hdr_paths) = settings.get("HEADER_SEARCH_PATHS") {
            for tok in split_shell_words(&substitute_build_variables(raw_hdr_paths, &settings)) {
                if tok != "$(inherited)" && !tok.is_empty() {
                    crate::pbxproj_build::push_header_search_path_token(
                        &tok,
                        source_root,
                        source_root,
                        &mut header_search_dirs,
                        None,
                    )?;
                }
            }
        }

        if let Some(se) = settings.get("SWIFT_EXEC").filter(|s| !s.trim().is_empty()) {
            bail!(
                "disallowed SWIFT_EXEC compiler override in project.yml target '{}': '{se}'",
                tname
            );
        }
        for flag_key in [
            "OTHER_CFLAGS",
            "OTHER_CPLUSPLUSFLAGS",
            "OTHER_SWIFT_FLAGS",
            "OTHER_LDFLAGS",
        ] {
            if let Some(raw_flags) = settings.get(flag_key) {
                validate_compiler_flags(&split_shell_words(raw_flags))?;
                let expanded_flags = substitute_build_variables(raw_flags, &settings);
                validate_compiler_flags(&split_shell_words(&expanded_flags))?;
            }
        }

        // Resolve `dependencies:` (`target`, `package`, `framework`, `sdk`)
        let mut dependency_target_ids = Vec::new();
        let mut dep_keep_headers = Vec::new();
        let mut swift_package_products = Vec::new();
        let mut xcframeworks = Vec::new();
        let mut system_frameworks = Vec::new();
        let mut system_libraries = Vec::new();

        for dep in &tspec.dependencies {
            if let Some(dep_tname) = dep.target.as_ref().filter(|s| !s.trim().is_empty()) {
                let dep_tid = target_id_by_name.get(dep_tname.trim()).ok_or_else(|| {
                    anyhow::anyhow!(
                        "target '{}' depends on unknown target '{}' in project.yml",
                        tname,
                        dep_tname
                    )
                })?;
                if dep.remove_headers == Some(false) && !dep_keep_headers.contains(dep_tid) {
                    dep_keep_headers.push(dep_tid.clone());
                }
                if !dependency_target_ids.contains(dep_tid) {
                    dependency_target_ids.push(dep_tid.clone());
                }
            }

            if let Some(pkg_name) = dep.package.as_ref().filter(|s| !s.trim().is_empty()) {
                let resolved_pkg = resolved_pkgs.get(pkg_name.trim()).ok_or_else(|| {
                    anyhow::anyhow!(
                        "target '{}' depends on undeclared package '{}' in project.yml",
                        tname,
                        pkg_name
                    )
                })?;
                let mut prod_names: Vec<String> = Vec::new();
                if let Some(single) = dep.product.as_ref().filter(|s| !s.trim().is_empty()) {
                    prod_names.push(single.trim().to_string());
                }
                for p in &dep.products {
                    if !p.trim().is_empty() && !prod_names.contains(&p.trim().to_string()) {
                        prod_names.push(p.trim().to_string());
                    }
                }
                if prod_names.is_empty() {
                    prod_names.push(pkg_name.trim().to_string());
                }
                for prod in prod_names {
                    let item = match resolved_pkg {
                        ResolvedXcodeGenPkg::Local(pdir) => PbxSwiftPackageProductDep {
                            product_name: prod,
                            package_dir: Some(pdir.clone()),
                            remote_url: None,
                            package_identity: None,
                        },
                        ResolvedXcodeGenPkg::Remote { url, identity } => {
                            PbxSwiftPackageProductDep {
                                product_name: prod,
                                package_dir: None,
                                remote_url: Some(url.clone()),
                                package_identity: Some(identity.clone()),
                            }
                        }
                    };
                    if !swift_package_products.contains(&item) {
                        swift_package_products.push(item);
                    }
                }
            }

            if let Some(fw_raw) = dep.framework.as_ref().filter(|s| !s.trim().is_empty()) {
                let expanded_fw = substitute_build_variables(fw_raw.trim(), &settings);
                let fw_path = resolve_rel_path(source_root, &expanded_fw);
                ensure_path_confined_to_source_root(
                    &fw_path,
                    source_root,
                    "project.yml framework dependency",
                )?;
                let ext = fw_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ext == "xcframework" {
                    if !xcframeworks.contains(&fw_path) {
                        xcframeworks.push(fw_path);
                    }
                } else if ext == "framework" {
                    if let Some(stem) = fw_path.file_stem().and_then(|s| s.to_str()) {
                        if fw_path.exists() {
                            if let Some(parent) = fw_path.parent() {
                                let prev =
                                    settings.get("OTHER_LDFLAGS").cloned().unwrap_or_default();
                                settings.insert(
                                    "OTHER_LDFLAGS".into(),
                                    format!("{prev} -F {} -framework {stem}", parent.display())
                                        .trim()
                                        .to_string(),
                                );
                            }
                        } else if !system_frameworks.iter().any(|x| x == stem) {
                            system_frameworks.push(stem.to_string());
                        }
                    }
                } else if ext == "a" || ext == "dylib" || ext == "tbd" {
                    if fw_path.is_file() {
                        let prev = settings.get("OTHER_LDFLAGS").cloned().unwrap_or_default();
                        settings.insert(
                            "OTHER_LDFLAGS".into(),
                            format!("{prev} {}", fw_path.display()).trim().to_string(),
                        );
                    } else if let Some(stem) = fw_path.file_stem().and_then(|s| s.to_str()) {
                        let lib = stem.strip_prefix("lib").unwrap_or(stem);
                        if !lib.is_empty() && !system_libraries.iter().any(|l| l == lib) {
                            system_libraries.push(lib.to_string());
                        }
                    }
                }
            }

            if let Some(sdk_raw) = dep.sdk.as_ref().filter(|s| !s.trim().is_empty()) {
                classify_xcodegen_sdk_dep(
                    sdk_raw.trim(),
                    &mut system_frameworks,
                    &mut system_libraries,
                );
            }
        }

        let mut lowered = ResolvedPbxTarget {
            id: tid,
            name: tname.clone(),
            product_name,
            module_name,
            product_type,
            bundle_id,
            marketing_version,
            current_project_version,
            deployment_target,
            explicit_deployment_target,
            infoplist_file,
            info_plist_properties,
            generate_infoplist,
            code_sign_entitlements,
            inline_entitlements,
            bridging_header,
            public_headers: Vec::new(),
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header,
            modulemap_file,
            sources: files.sources,
            header_search_dirs,
            resources: files.resources,
            interface_builder_files: files.interface_builder_files,
            metal_sources: files.metal_sources,
            icon_bundles: files.icon_bundles,
            core_data_models: files.core_data_models,
            core_data_mapping_models: files.core_data_mapping_models,
            intent_definitions: files.intent_definitions,
            ml_models: files.ml_models,
            scn_assets: files.scn_assets,
            sprite_atlases: files.sprite_atlases,
            build_rules: Vec::new(),
            extra_build_rule_inputs: Vec::new(),
            copy_files,
            legacy_target: None,
            shell_script_phases,
            xcframeworks,
            system_frameworks,
            weak_system_frameworks: Vec::new(),
            system_libraries,
            dependency_target_ids,
            dep_embed_subdirs: BTreeMap::new(),
            dep_keep_headers,
            swift_package_products,
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            build_settings: settings,
            settings_diagnostics,
        };
        lowered.apply_source_file_name_filters(&mut unsupported_inputs);
        lowered_targets.push(lowered);
    }

    let available_configurations: Vec<String> = if !spec.configs.is_empty() {
        spec.configs.keys().cloned().collect()
    } else {
        vec!["Debug".to_string(), "Release".to_string()]
    };

    Ok(PbxProject {
        source_root: source_root.to_path_buf(),
        pbxproj_path: yml_path.to_path_buf(),
        local_spm_packages,
        remote_spm_packages,
        targets: lowered_targets,
        unsupported_inputs,
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations,
        test_target_ids: BTreeMap::new(),
    })
}

fn resolve_confined_xcodegen_setting_path(
    settings: &BTreeMap<String, String>,
    key: &str,
    source_root: &Path,
    trim_value: bool,
) -> Result<Option<PathBuf>> {
    match settings
        .get(key)
        .map(|v| substitute_build_variables(v, settings))
        .filter(|s| !s.trim().is_empty())
    {
        Some(rel) => {
            let p = resolve_rel_path(source_root, if trim_value { rel.trim() } else { &rel });
            ensure_path_confined_to_source_root(&p, source_root, key)?;
            Ok(Some(p))
        }
        None => Ok(None),
    }
}

fn resolve_rel_path(source_root: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        source_root.join(p)
    }
}

fn resolve_active_config_name(
    requested: &str,
    configs: &BTreeMap<String, String>,
    default_cfg: Option<&str>,
) -> String {
    let req = requested.trim();
    if !req.is_empty() {
        if let Some(exact_or_ci) = configs.keys().find(|k| k.eq_ignore_ascii_case(req)) {
            return exact_or_ci.clone();
        }
        return req.to_string();
    }
    if let Some(def) = default_cfg.map(str::trim).filter(|s| !s.is_empty()) {
        return def.to_string();
    }
    configs
        .keys()
        .find(|k| k.eq_ignore_ascii_case("Release"))
        .cloned()
        .or_else(|| configs.keys().next().cloned())
        .unwrap_or_else(|| "Release".to_string())
}

fn lookup_config_map_ci<'a>(map: &'a BTreeMap<String, String>, cfg: &str) -> Option<&'a str> {
    map.get(cfg)
        .or_else(|| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(cfg))
                .map(|(_, v)| v)
        })
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn normalize_xcodegen_product_type(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("com.apple.product-type.") {
        return trimmed.to_string();
    }
    match trimmed {
        "" | "application" => "com.apple.product-type.application".to_string(),
        "app-extension" | "widget-extension" | "intents-service-extension" => {
            "com.apple.product-type.app-extension".to_string()
        }
        "extensionkit-extension" => "com.apple.product-type.extensionkit-extension".to_string(),
        "watchkit2-extension" => "com.apple.product-type.watchkit2-extension".to_string(),
        "framework" => "com.apple.product-type.framework".to_string(),
        "library.static" | "staticLibrary" => "com.apple.product-type.library.static".to_string(),
        "library.dynamic" | "dynamicLibrary" => {
            "com.apple.product-type.library.dynamic".to_string()
        }
        "bundle" => "com.apple.product-type.bundle".to_string(),
        "tool" => "com.apple.product-type.tool".to_string(),
        "bundle.unit-test" | "unit-test" => "com.apple.product-type.bundle.unit-test".to_string(),
        "bundle.ui-testing" | "ui-testing" => {
            "com.apple.product-type.bundle.ui-testing".to_string()
        }
        other => format!("com.apple.product-type.{other}"),
    }
}

fn extract_primary_platform_name(val: Option<&YamlValue>) -> String {
    match val {
        Some(YamlValue::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
        Some(YamlValue::Array(seq)) => seq
            .iter()
            .filter_map(|v| v.as_str())
            .find(|p| p.eq_ignore_ascii_case("iOS"))
            .or_else(|| seq.iter().find_map(|v| v.as_str()))
            .unwrap_or("iOS")
            .to_string(),
        _ => "iOS".to_string(),
    }
}

/// The deployment-target build setting XcodeGen writes for a target `platform:` name
/// (`Platform.deploymentTargetSetting`): `macOS` -> `MACOSX_DEPLOYMENT_TARGET`. A name XCLoom does
/// not know (XcodeGen's `auto`) keeps the iOS setting, as before.
fn xcodegen_deployment_target_setting(platform: &str) -> &'static str {
    platform
        .parse::<ApplePlatform>()
        .unwrap_or(ApplePlatform::Ios)
        .deployment_target_setting()
}

/// `options.deploymentTarget` as XcodeGen writes it into the project build settings: one
/// `<PLATFORM>_DEPLOYMENT_TARGET` per platform listed (`macOS: "14.0"` ->
/// `MACOSX_DEPLOYMENT_TARGET = 14.0`). Unknown platform keys and non-version values are skipped.
fn project_deployment_target_settings(val: Option<&YamlValue>) -> BTreeMap<String, String> {
    let Some(YamlValue::Object(map)) = val else {
        return BTreeMap::new();
    };
    map.iter()
        .filter_map(|(platform, v)| {
            let setting = platform
                .parse::<ApplePlatform>()
                .ok()?
                .deployment_target_setting();
            Some((setting.to_string(), yaml_scalar_to_version(v)?))
        })
        .collect()
}

/// A target's `deploymentTarget:`. XcodeGen takes a version string; a per-platform map is read
/// for `platform_hint` only, never for another platform.
fn extract_platform_deployment_target(
    val: Option<&YamlValue>,
    platform_hint: &str,
) -> Option<String> {
    let v = val?;
    match v {
        YamlValue::String(_) | YamlValue::Number(_) => yaml_scalar_to_version(v),
        YamlValue::Object(map) => map
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(platform_hint))
            .and_then(|(_, sub_v)| yaml_scalar_to_version(sub_v)),
        _ => None,
    }
}

fn yaml_scalar_to_version(v: &YamlValue) -> Option<String> {
    let raw = match v {
        YamlValue::String(s) => s.trim().to_string(),
        YamlValue::Number(n) => n.to_string(),
        _ => return None,
    };
    if raw.is_empty() {
        return None;
    }
    if let Ok(sem) = SemanticVersion::parse(&raw) {
        Some(sem.to_string())
    } else {
        Some(raw)
    }
}

/// Merge a `settings:` node into the one `buildSettings` dictionary XcodeGen writes for the
/// active configuration: `groups` / `presets`, then `base`, then `configs[active]`, later keys
/// replacing earlier ones (a dictionary merge, not `$(inherited)` levels).
fn merge_xcodegen_settings_node(
    node: &YamlValue,
    groups: &BTreeMap<String, YamlValue>,
    active_config: &str,
    active_group_stack: &mut BTreeSet<String>,
    state: &mut BTreeMap<String, String>,
) -> Result<()> {
    let Some(map) = node.as_object() else {
        return Ok(());
    };

    let has_structured_keys = map
        .keys()
        .any(|k| matches!(k.as_str(), "base" | "configs" | "groups" | "presets"));

    if !has_structured_keys {
        let flat = yaml_mapping_to_settings_map(map);
        state.extend(flat);
        return Ok(());
    }

    // 1. `groups:` / `presets:`
    for gkey in ["groups", "presets"] {
        if let Some(YamlValue::Array(seq)) = map.get(gkey) {
            for item in seq {
                let Some(gname) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };
                if !active_group_stack.insert(gname.to_string()) {
                    continue;
                }
                if let Some(group_node) = groups.get(gname) {
                    merge_xcodegen_settings_node(
                        group_node,
                        groups,
                        active_config,
                        active_group_stack,
                        state,
                    )?;
                } else {
                    active_group_stack.remove(gname);
                    bail!("unknown settingGroup '{gname}' referenced in project.yml");
                }
                active_group_stack.remove(gname);
            }
        }
    }

    // 2. `base:`
    if let Some(YamlValue::Object(base_map)) = map.get("base") {
        let flat = yaml_mapping_to_settings_map(base_map);
        state.extend(flat);
    }

    // 3. `configs[active_config]:`
    if let Some(YamlValue::Object(cfgs_map)) = map.get("configs") {
        for (ck_str, cv) in cfgs_map {
            if (ck_str.eq_ignore_ascii_case(active_config)
                || wildcard_match(ck_str, active_config, true))
                && let YamlValue::Object(sub_map) = cv
            {
                let flat = yaml_mapping_to_settings_map(sub_map);
                state.extend(flat);
            }
        }
    }

    Ok(())
}

fn yaml_mapping_to_settings_map(map: &YamlMap<String, YamlValue>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (key_str, v) in map {
        if let Some(val_str) = yaml_setting_value_to_string(v) {
            out.insert(key_str.to_string(), val_str);
        }
    }
    out
}

fn yaml_setting_value_to_string(v: &YamlValue) -> Option<String> {
    match v {
        YamlValue::Null => None,
        YamlValue::Bool(b) => Some(if *b { "YES".into() } else { "NO".into() }),
        YamlValue::Number(n) => Some(n.to_string()),
        YamlValue::String(s) => Some(s.clone()),
        YamlValue::Array(seq) => {
            let parts: Vec<String> = seq
                .iter()
                .filter_map(yaml_setting_value_to_string)
                .collect();
            Some(parts.join(" "))
        }
        YamlValue::Object(_) => None,
    }
}

fn yaml_to_plist_value(v: &YamlValue) -> Option<PlistValue> {
    match v {
        YamlValue::Null => None,
        YamlValue::Bool(b) => Some(PlistValue::Boolean(*b)),
        YamlValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(PlistValue::Integer(i.into()))
            } else if let Some(u) = n.as_u64() {
                Some(PlistValue::Integer(u.into()))
            } else {
                n.as_f64().map(PlistValue::Real)
            }
        }
        YamlValue::String(s) => Some(PlistValue::String(s.clone())),
        YamlValue::Array(seq) => Some(PlistValue::Array(
            seq.iter().filter_map(yaml_to_plist_value).collect(),
        )),
        YamlValue::Object(map) => {
            let mut d = Dictionary::new();
            for (ks, sub_v) in map {
                if let Some(pv) = yaml_to_plist_value(sub_v) {
                    d.insert(ks.clone(), pv);
                }
            }
            Some(PlistValue::Dictionary(d))
        }
    }
}

fn classify_xcodegen_sdk_dep(
    raw: &str,
    system_frameworks: &mut Vec<String>,
    system_libraries: &mut Vec<String>,
) {
    let fname = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(raw);
    if let Some(fw) = fname.strip_suffix(".framework") {
        if !fw.is_empty() && !system_frameworks.iter().any(|f| f == fw) {
            system_frameworks.push(fw.to_string());
        }
        return;
    }
    for lib_ext in [".tbd", ".dylib", ".a"] {
        if let Some(stem) = fname.strip_suffix(lib_ext) {
            let lib = stem.strip_prefix("lib").unwrap_or(stem);
            if !lib.is_empty() && !system_libraries.iter().any(|l| l == lib) {
                system_libraries.push(lib.to_string());
            }
            return;
        }
    }
    if let Some(lib) = fname.strip_prefix("lib") {
        if !lib.is_empty() && !system_libraries.iter().any(|l| l == lib) {
            system_libraries.push(lib.to_string());
        }
    } else if !fname.is_empty() && !system_frameworks.iter().any(|f| f == fname) {
        system_frameworks.push(fname.to_string());
    }
}

fn yaml_str_seq(map: &YamlMap<String, YamlValue>, key: &str) -> Vec<String> {
    match map.get(key) {
        Some(YamlValue::Array(seq)) => seq
            .iter()
            .filter_map(|v| v.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect(),
        Some(YamlValue::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn parse_xcodegen_script_phases(
    yaml_key: &str,
    node: Option<&YamlValue>,
    stage: crate::pbxproj_build::PbxScriptStage,
    source_root: &Path,
    target_name: &str,
    out_phases: &mut Vec<crate::pbxproj_build::PbxShellScriptPhase>,
    unsupported_inputs: &mut Vec<UnsupportedInput>,
) -> Result<()> {
    let items: Vec<&YamlValue> = match node {
        Some(YamlValue::Array(seq)) => seq.iter().collect(),
        Some(YamlValue::Null) | None => return Ok(()),
        Some(other) => vec![other],
    };
    if items.is_empty() {
        return Ok(());
    }
    let mut has_cocoapods = false;
    for (idx, item) in items.iter().enumerate() {
        let Some(map) = item.as_object() else {
            continue;
        };
        let phase_name = map
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Run Script {}", idx + 1));
        let shell_path = map
            .get("shell")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("/bin/sh")
            .to_string();
        let shell_script = if let Some(inline) = map.get("script").and_then(|v| v.as_str()) {
            inline.to_string()
        } else if let Some(rel_script) = map
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let sp = resolve_rel_path(source_root, rel_script);
            ensure_path_confined_to_source_root(&sp, source_root, "project.yml script path")?;
            let bytes = read_bounded_regular_bytes(
                &sp,
                MAX_XCODEGEN_SCRIPT_BYTES as u64,
                Some(source_root),
            )
            .map_err(|err| err.into_anyhow("project.yml script", &sp, Some(source_root), None))?;
            String::from_utf8(bytes)
                .with_context(|| format!("non-UTF8 script '{}' in project.yml", sp.display()))?
        } else {
            String::new()
        };
        let input_paths = yaml_str_seq(map, "inputFiles");
        let output_paths = yaml_str_seq(map, "outputFiles");
        let input_file_list_paths = yaml_str_seq(map, "inputFileLists");
        let output_file_list_paths = yaml_str_seq(map, "outputFileLists");
        let based_on_dependency_analysis = map
            .get("basedOnDependencyAnalysis")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let run_only_for_deployment_postprocessing = map
            .get("runOnlyForDeploymentPostprocessing")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if phase_name.starts_with("[CP]") {
            has_cocoapods = true;
        }
        out_phases.push(crate::pbxproj_build::PbxShellScriptPhase {
            name: phase_name,
            shell_path,
            shell_script,
            input_paths,
            output_paths,
            input_file_list_paths,
            output_file_list_paths,
            stage,
            based_on_dependency_analysis,
            run_only_for_deployment_postprocessing,
        });
    }
    let count = items.len();
    unsupported_inputs.push(UnsupportedInput::new(
        if has_cocoapods {
            "cocoapods"
        } else {
            "run-script"
        },
        Some(target_name),
        format!(
            "project.yml `{yaml_key}` ({count} entr{})",
            if count == 1 { "y" } else { "ies" }
        ),
    ));
    Ok(())
}

#[cfg(test)]
#[path = "xcodegen_tests.rs"]
mod tests;
