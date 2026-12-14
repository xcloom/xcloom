//! Fail-closed validation for unmodeled XcodeGen `project.yml` features (`include:`,
//! `schemes:`, `schemeTemplates:`, `targetTemplates:`, `targets.<name>.scheme`, and
//! `options.preGenCommand`/`postGenCommand`).
//!
//! Project-wide directives (`include:`, templates, `options.preGenCommand`/`postGenCommand`) are
//! recorded during `parse_xcodegen_str`. Scheme definitions (`schemes:` and
//! `targets.<name>.scheme`) are evaluated on demand by [`xcodegen_scheme_unsupported_inputs`] for
//! the active scheme name and [`SchemeUse`] (`Build`, `Archive`, or `Test`), matching
//! `xcscheme/guard.rs` so unrelated sibling schemes, `test.*`, `archive.*`, or
//! `run.environmentVariables` never cause false rejections during plain builds.

use super::{
    parse_project_yml, yaml_value_is_non_empty, RawDependencySpec, RawXcodeGenOptions,
    RawXcodeGenSpec, YamlMap, YamlValue, MAX_PROJECT_YML_BYTES,
};
use crate::pbxproj_build::{PbxProject, ResolvedPbxTarget};
use crate::unsupported::UnsupportedInput;
use crate::xcscheme::SchemeUse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;
use xcloom_core::fs_safe::read_bounded_regular_bytes;

/// Highest XcodeGen version modeled by XCLoom's direct `project.yml` parser.
const DIRECT_SUPPORTED_XCODEGEN_VERSION: (u64, u64, u64) = (2, 46, 0);

/// Parsed XcodeGen version (`v?major[.minor[.patch]][-prerelease][+build]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct XcodeGenSemver {
    major: u64,
    minor: u64,
    patch: u64,
}

impl XcodeGenSemver {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let body = trimmed.strip_prefix('v').unwrap_or(trimmed);
        if body.is_empty() {
            return None;
        }
        let no_build = body.split_once('+').map_or(body, |(b, _)| b);
        let core = match no_build.split_once('-') {
            Some((c, pre)) if !pre.is_empty() => c,
            Some(_) => return None,
            None => no_build,
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.is_empty() || parts.len() > 3 {
            return None;
        }
        let parse_num = |s: &str| -> Option<u64> {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse::<u64>().ok()
        };
        let major = parse_num(parts[0])?;
        let minor = if parts.len() >= 2 {
            parse_num(parts[1])?
        } else {
            0
        };
        let patch = if parts.len() == 3 {
            parse_num(parts[2])?
        } else {
            0
        };
        Some(Self {
            major,
            minor,
            patch,
        })
    }

    fn exceeds_release(self, ceiling: (u64, u64, u64)) -> bool {
        (self.major, self.minor, self.patch) > ceiling
    }
}

/// Probe and cache the host `xcodegen --version` string at the I/O boundary (`parse_xcodegen_file`).
pub(super) fn probe_installed_xcodegen_version() -> Option<&'static str> {
    static CACHED: OnceLock<Option<String>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            let mut cmd = std::process::Command::new("xcodegen");
            cmd.arg("--version");
            let out = xcloom_core::process_guard::output_within(
                cmd,
                std::time::Duration::from_secs(3),
                false,
                "xcodegen --version",
            )
            .ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            for tok in text.split_whitespace().rev() {
                if XcodeGenSemver::parse(tok).is_some() {
                    return Some(tok.to_string());
                }
            }
            None
        })
        .as_deref()
}

pub(super) fn effective_xcodegen_version_ceiling_for(
    installed_xcodegen_version: Option<&str>,
) -> (u64, u64, u64) {
    match installed_xcodegen_version.and_then(XcodeGenSemver::parse) {
        Some(v) if (v.major, v.minor, v.patch) < DIRECT_SUPPORTED_XCODEGEN_VERSION => {
            (v.major, v.minor, v.patch)
        }
        _ => DIRECT_SUPPORTED_XCODEGEN_VERSION,
    }
}

pub(super) fn validate_minimum_xcodegen_version_against(
    val: &YamlValue,
    ceiling: (u64, u64, u64),
) -> Result<(), String> {
    let raw_str = match val {
        YamlValue::Null => return Ok(()),
        YamlValue::String(s) => s.trim().to_string(),
        YamlValue::Number(n) if n.as_f64().is_some_and(|v| v.is_finite() && v > 0.0) => {
            n.to_string()
        }
        _ => {
            return Err(format!(
                "project.yml sets invalid `options.minimumXcodeGenVersion` = {val}"
            ));
        }
    };
    let Some(parsed) = XcodeGenSemver::parse(&raw_str) else {
        return Err(format!(
            "project.yml sets invalid `options.minimumXcodeGenVersion` = {val}"
        ));
    };
    if parsed.exceeds_release(ceiling) {
        return Err(format!(
            "project.yml `options.minimumXcodeGenVersion` = {raw_str} exceeds supported XcodeGen version {}.{}.{}",
            ceiling.0, ceiling.1, ceiling.2
        ));
    }
    Ok(())
}

fn yaml_is_explicit_false(v: &YamlValue) -> bool {
    match v {
        YamlValue::Null | YamlValue::Bool(false) => true,
        YamlValue::String(s) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("NO") || t.eq_ignore_ascii_case("false") || t == "0"
        }
        _ => false,
    }
}

fn yaml_is_explicit_true(v: &YamlValue) -> bool {
    match v {
        YamlValue::Bool(true) => true,
        YamlValue::String(s) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("YES") || t.eq_ignore_ascii_case("true") || t == "1"
        }
        _ => false,
    }
}

fn yaml_is_explicit_bool_or_null(v: &YamlValue) -> bool {
    matches!(v, YamlValue::Null) || yaml_is_explicit_true(v) || yaml_is_explicit_false(v)
}

fn yaml_is_valid_version_scalar_or_null(v: &YamlValue) -> bool {
    match v {
        YamlValue::Null => true,
        YamlValue::String(s) => !s.trim().is_empty(),
        // Modern Xcode version numbers (including Apple's jump to Xcode 26.x / 27.x / 28.x) are
        // frequently written unquoted in YAML (`xcodeVersion: 26.0`), which parses as a float.
        YamlValue::Number(n) => n.as_f64().is_some_and(|v| v.is_finite() && v > 0.0),
        _ => false,
    }
}

fn yaml_is_empty(v: &YamlValue) -> bool {
    !yaml_value_is_non_empty(v)
}

/// Record an unsupported input when `project.yml` declares a non-empty `include:` directive,
/// because `parse_xcodegen_str` lowers a single YAML document and does not merge external YAML
/// fragments (whether bare strings, lists, or `{path, relativePaths}` objects).
pub(super) fn guard_xcodegen_include(include: Option<&YamlValue>, out: &mut Vec<UnsupportedInput>) {
    let Some(inc) = include else {
        return;
    };
    if yaml_is_empty(inc) {
        return;
    }
    let detail = match inc {
        YamlValue::String(s) => format!("1 entry: {}", s.trim()),
        YamlValue::Array(seq) => {
            let labels: Vec<String> = seq
                .iter()
                .take(3)
                .map(|item| match item {
                    YamlValue::String(s) => s.trim().to_string(),
                    YamlValue::Object(m) => m
                        .get("path")
                        .and_then(|v| v.as_str())
                        .map(|p| format!("{{path: {}}}", p.trim()))
                        .unwrap_or_else(|| "{<non-string path>}".to_string()),
                    other => format!("{other}"),
                })
                .collect();
            let more = if seq.len() > 3 {
                format!(" and {} more", seq.len() - 3)
            } else {
                String::new()
            };
            format!(
                "{} entr{}: {}{more}",
                seq.len(),
                if seq.len() == 1 { "y" } else { "ies" },
                labels.join(", ")
            )
        }
        YamlValue::Object(m) => m
            .get("path")
            .and_then(|v| v.as_str())
            .map(|p| format!("mapping entry {{path: {}}}", p.trim()))
            .unwrap_or_else(|| "mapping entry without string 'path'".to_string()),
        other => format!("unsupported value {other}"),
    };
    out.push(UnsupportedInput::new(
        "xcodegen-spec",
        None,
        format!("project.yml `include` ({detail}) is not expanded by the direct XcodeGen parser"),
    ));
}

pub(super) fn guard_xcodegen_options(
    options: &RawXcodeGenOptions,
    installed_xcodegen_version: Option<&str>,
    out: &mut Vec<UnsupportedInput>,
) {
    for (key, val) in [
        ("preGenCommand", options.pre_gen_command.as_ref()),
        ("postGenCommand", options.post_gen_command.as_ref()),
    ] {
        if let Some(v) = val
            && yaml_value_is_non_empty(v)
        {
            out.push(UnsupportedInput::new(
                "xcodegen-spec",
                None,
                format!("project.yml `options.{key}` is not executed by the direct parser"),
            ));
        }
    }
    if let Some(sp) = options.setting_presets.as_ref() {
        let valid = match sp {
            YamlValue::Null => true,
            YamlValue::String(s) => matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "all" | "project" | "targets" | "none"
            ),
            _ => false,
        };
        if !valid {
            out.push(UnsupportedInput::new(
                "xcodegen-spec",
                None,
                format!("project.yml sets invalid `options.settingPresets` = {sp}"),
            ));
        }
    }
    for (key, val) in &options.extra {
        match key.as_str() {
            // Pure Xcode IDE / project-file group layout & editor formatting options.
            // Both `usesTabs` (canonical XcodeGen key) and `useTabs` (common alias ignored with
            // zero build effect by XcodeGen) are IDE-only formatting metadata.
            "createIntermediateGroups" | "usesTabs" | "useTabs" | "generateEmptyDirectories" => {
                if !yaml_is_explicit_bool_or_null(val) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        None,
                        format!("project.yml sets invalid `options.{key}` = {val}"),
                    ));
                }
            }
            "groupSortPosition" => {
                if !matches!(val, YamlValue::Null | YamlValue::String(_)) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        None,
                        format!("project.yml sets invalid `options.{key}` = {val}"),
                    ));
                }
            }
            "xcodeVersion" => {
                if !yaml_is_valid_version_scalar_or_null(val) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        None,
                        format!("project.yml sets invalid `options.{key}` = {val}"),
                    ));
                }
            }
            "minimumXcodeGenVersion" => {
                if let Err(msg) = validate_minimum_xcodegen_version_against(
                    val,
                    effective_xcodegen_version_ceiling_for(installed_xcodegen_version),
                ) {
                    out.push(UnsupportedInput::new("xcodegen-spec", None, msg));
                }
            }
            "indentWidth" | "tabWidth" => {
                if !matches!(val, YamlValue::Null | YamlValue::Number(_)) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        None,
                        format!("project.yml sets invalid `options.{key}` = {val}"),
                    ));
                }
            }
            "groupOrdering" => {
                if !matches!(val, YamlValue::Null | YamlValue::Array(_)) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        None,
                        format!("project.yml sets invalid `options.{key}` = {val}"),
                    ));
                }
            }
            // XcodeGen defaults `useBaseInternationalization` to `true` (Base.lproj enabled).
            "useBaseInternationalization" => {
                if !matches!(val, YamlValue::Null) && !yaml_is_explicit_true(val) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        None,
                        format!("project.yml sets unmodeled `options.{key}` = {val}"),
                    ));
                }
            }
            // XcodeGen defaults `developmentLanguage` to `"en"` (which matches Direct's default
            // `actool --development-region en`). Non-English development regions fail closed.
            "developmentLanguage" => {
                if !matches!(val, YamlValue::Null)
                    && !val
                        .as_str()
                        .is_some_and(|s| s.trim().eq_ignore_ascii_case("en"))
                {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        None,
                        format!("project.yml sets unmodeled `options.{key}` = {val}"),
                    ));
                }
            }
            // XcodeGen defaults `transitivelyLinkDependencies` to `false` (no-op).
            "transitivelyLinkDependencies" => {
                if !yaml_is_explicit_false(val) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        None,
                        format!("project.yml sets unmodeled `options.{key}` = {val}"),
                    ));
                }
            }
            // XcodeGen defaults `findCarthageFrameworks` to `true`, so only an explicit `false`
            // is Direct-compatible (`null` or `true` fails closed).
            "findCarthageFrameworks" => {
                if matches!(val, YamlValue::Null) || !yaml_is_explicit_false(val) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        None,
                        format!("project.yml sets unmodeled `options.{key}` = {val}"),
                    ));
                }
            }
            other => {
                out.push(UnsupportedInput::new(
                    "xcodegen-spec",
                    None,
                    format!("project.yml `options.{other}` is not modeled by the direct parser"),
                ));
            }
        }
    }
}

/// Fail closed on any dependency property not explicitly modeled by [`RawDependencySpec`].
pub(super) fn guard_target_dependency_extra_keys(
    target_name: &str,
    deps: &[RawDependencySpec],
    out: &mut Vec<UnsupportedInput>,
) {
    for dep in deps {
        for (key, val) in &dep.extra {
            match key.as_str() {
                "weak" | "implicit" => {
                    if !yaml_is_explicit_false(val) {
                        out.push(UnsupportedInput::new(
                            "xcodegen-spec",
                            Some(target_name),
                            format!(
                                "project.yml target '{target_name}' dependency sets unmodeled `{key}` = {val}"
                            ),
                        ));
                    }
                }
                other => {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        Some(target_name),
                        format!(
                            "project.yml target '{target_name}' dependency uses unknown or unmodeled property `{other}`"
                        ),
                    ));
                }
            }
        }
    }
}

pub(super) fn guard_xcodegen_templates(
    scheme_templates: Option<&YamlValue>,
    target_templates: Option<&YamlValue>,
    out: &mut Vec<UnsupportedInput>,
) {
    if let Some(v) = scheme_templates
        && yaml_value_is_non_empty(v)
    {
        out.push(UnsupportedInput::new(
            "xcodegen-spec",
            None,
            "project.yml `schemeTemplates` is not expanded by the direct parser",
        ));
    }
    if let Some(v) = target_templates
        && yaml_value_is_non_empty(v)
    {
        out.push(UnsupportedInput::new(
            "xcodegen-spec",
            None,
            "project.yml `targetTemplates` is not expanded by the direct parser",
        ));
    }
}

pub(super) fn guard_target_templates(
    target_name: &str,
    templates: Option<&YamlValue>,
    out: &mut Vec<UnsupportedInput>,
) {
    if let Some(v) = templates
        && yaml_value_is_non_empty(v)
    {
        out.push(UnsupportedInput::new(
            "xcodegen-spec",
            Some(target_name),
            format!("project.yml target '{target_name}' uses unmodeled `templates`"),
        ));
    }
}

/// Fail closed on any target property not explicitly modeled by [`super::RawTargetSpec`].
///
/// Only genuinely build-output-neutral metadata (`attributes` mapping/null) or explicitly false
/// default-off boolean toggles (`transitivelyLinkDependencies`,
/// `directlyEmbedCarthageDependencies`, `onlyCopyFilesOnInstall`, `putResourcesBeforeSources`)
/// pass without recording an unsupported input. Build-affecting keys (`supportedDestinations`,
/// `legacy`, `templateAttributes`, `requiresObjCLinking`) and any unknown key (e.g. typos or
/// future XcodeGen features) emit a target-scoped `xcodegen-spec` unsupported input so active
/// targets fail closed while unrelated sibling targets outside the selected scheme stay ignored.
pub(super) fn guard_target_extra_keys(
    target_name: &str,
    extra: &BTreeMap<String, YamlValue>,
    out: &mut Vec<UnsupportedInput>,
) {
    for (key, val) in extra {
        match key.as_str() {
            // `PBXProject.attributes.TargetAttributes.<id>` (e.g. `ProvisioningStyle: Manual`).
            "attributes" => {
                if !matches!(val, YamlValue::Null | YamlValue::Object(_)) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        Some(target_name),
                        format!(
                            "project.yml target '{target_name}' sets non-mapping `attributes` = {val}"
                        ),
                    ));
                }
            }
            // Standard XcodeGen boolean target flags whose default is `false` (no-op).
            "transitivelyLinkDependencies"
            | "directlyEmbedCarthageDependencies"
            | "onlyCopyFilesOnInstall"
            | "putResourcesBeforeSources" => {
                if !yaml_is_explicit_false(val) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        Some(target_name),
                        format!(
                            "project.yml target '{target_name}' sets unmodeled `{key}` = {val}"
                        ),
                    ));
                }
            }
            // Known XcodeGen target keys that change build settings, product kind, templates, or
            // linking and are not modeled by the direct lowerer.
            "supportedDestinations" | "legacy" | "templateAttributes" => {
                if !yaml_is_empty(val) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        Some(target_name),
                        format!("project.yml target '{target_name}' uses unmodeled `{key}`"),
                    ));
                }
            }
            "requiresObjCLinking" => {
                if !matches!(val, YamlValue::Null) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        Some(target_name),
                        format!(
                            "project.yml target '{target_name}' sets unmodeled `{key}` = {val}"
                        ),
                    ));
                }
            }
            other => {
                out.push(UnsupportedInput::new(
                    "xcodegen-spec",
                    Some(target_name),
                    format!(
                        "project.yml target '{target_name}' uses unknown or unmodeled property `{other}`"
                    ),
                ));
            }
        }
    }
}

fn read_raw_xcodegen_spec(yml_path: &Path, confine_root: &Path) -> Result<RawXcodeGenSpec, String> {
    let bytes =
        read_bounded_regular_bytes(yml_path, MAX_PROJECT_YML_BYTES as u64, Some(confine_root))
            .map_err(|e| e.short_reason())?;
    let raw = String::from_utf8(bytes).map_err(|_| "file is not valid UTF-8".to_string())?;
    parse_project_yml::<RawXcodeGenSpec>(&raw).map_err(|e| format!("{e:#}"))
}

/// Top-level `schemes:` names declared in `project.yml`, for scheme-existence checks.
pub fn xcodegen_declared_scheme_names(yml_path: &Path, confine_root: &Path) -> Vec<String> {
    let Ok(spec) = read_raw_xcodegen_spec(yml_path, confine_root) else {
        return Vec::new();
    };
    let Some(map) = spec.schemes.as_ref().and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    map.keys().cloned().collect()
}

/// Resolve an XcodeGen `schemes.<scheme_name>` entry (whose name may differ from any target name,
/// e.g. `Demo-Staging` building `Demo`) to its primary target name in `proj`.
pub fn xcodegen_resolve_scheme_target_hint(
    yml_path: &Path,
    confine_root: &Path,
    scheme_name: &str,
    proj: &PbxProject,
) -> Option<String> {
    let s = scheme_name.trim();
    if s.is_empty() {
        return None;
    }
    if proj
        .targets
        .iter()
        .any(|t| !t.is_aggregate() && (t.name == s || t.product_name == s))
    {
        return Some(s.to_string());
    }
    let spec = read_raw_xcodegen_spec(yml_path, confine_root).ok()?;
    let smap = spec.schemes.as_ref()?.as_object()?.get(s)?.as_object()?;
    let tmap = smap
        .get("build")?
        .as_object()?
        .get("targets")?
        .as_object()?;
    let mut buildable: Vec<&str> = Vec::new();
    for (tk, tv) in tmap {
        if let Some(actions) = parse_build_target_actions(tv)
            && actions.builds_for_use(SchemeUse::Build)
        {
            buildable.push(tk.as_str());
        }
    }
    // Prefer an application target among buildable scheme entries; otherwise take the first
    // buildable target present in `proj`.
    if let Some(app) = buildable.iter().find(|&&name| {
        proj.targets
            .iter()
            .any(|t| t.name == name && t.product_type == "com.apple.product-type.application")
    }) {
        return Some((*app).to_string());
    }
    buildable
        .into_iter()
        .find(|&name| proj.targets.iter().any(|t| t.name == name))
        .map(str::to_string)
}

fn test_scheme_name<'a>(spec: &'a RawXcodeGenSpec, requested: &'a str) -> &'a str {
    if !requested.is_empty() {
        return requested;
    }
    let top = spec.schemes.as_ref().and_then(YamlValue::as_object);
    let has_app = spec
        .targets
        .values()
        .any(|t| is_application_type(&t.target_type));
    let mut names = top
        .into_iter()
        .flat_map(|m| m.keys())
        .chain(spec.targets.iter().filter_map(|(name, t)| {
            let tests = t.scheme.as_ref()?.as_object()?.contains_key("testTargets");
            (tests
                && (!has_app || is_application_type(&t.target_type))
                && !top.is_some_and(|m| m.contains_key(name)))
            .then_some(name)
        }));
    match (names.next(), names.next()) {
        (Some(name), None) => name,
        _ => requested,
    }
}

/// Testable target names listed in `schemes.<scheme_name>.test.targets` or
/// `targets.<scheme_name>.scheme.testTargets`.
pub fn xcodegen_resolve_scheme_testable_names(
    yml_path: &Path,
    confine_root: &Path,
    scheme_name: &str,
) -> Vec<String> {
    let Ok(spec) = read_raw_xcodegen_spec(yml_path, confine_root) else {
        return Vec::new();
    };
    let s = test_scheme_name(&spec, scheme_name.trim());
    let mut out = Vec::new();
    let push_from_arr = |val: Option<&YamlValue>, dst: &mut Vec<String>| {
        let Some(YamlValue::Array(arr)) = val else {
            return;
        };
        for item in arr {
            let name = match item {
                YamlValue::String(name) => Some(name.trim()),
                YamlValue::Object(m) => m.get("name").and_then(|v| v.as_str()).map(str::trim),
                _ => None,
            };
            if let Some(n) = name.filter(|n| !n.is_empty())
                && !dst.iter().any(|x| x == n)
            {
                dst.push(n.to_string());
            }
        }
    };
    if let Some(smap) = spec
        .schemes
        .as_ref()
        .and_then(|v| v.as_object())
        .and_then(|m| m.get(s))
        .and_then(|v| v.as_object())
    {
        push_from_arr(
            smap.get("test")
                .and_then(|v| v.as_object())
                .and_then(|t| t.get("targets")),
            &mut out,
        );
    }
    if out.is_empty()
        && let Some(tspec) = spec.targets.get(s)
        && let Some(smap) = tspec.scheme.as_ref().and_then(|v| v.as_object())
    {
        push_from_arr(smap.get("testTargets"), &mut out);
    }
    out
}

/// Evaluate XcodeGen `schemes:` and `targets.<name>.scheme` for the active `scheme_name`,
/// `active_targets`, and `use_` (`Build`, `Archive`, or `Test`).
pub fn xcodegen_scheme_unsupported_inputs(
    yml_path: &Path,
    confine_root: &Path,
    scheme_name: &str,
    active_targets: &[&ResolvedPbxTarget],
    use_: SchemeUse,
) -> Vec<UnsupportedInput> {
    let spec = match read_raw_xcodegen_spec(yml_path, confine_root) {
        Ok(s) => s,
        Err(err) => {
            return vec![UnsupportedInput::new(
                "xcodegen-spec",
                None,
                format!("project.yml scheme guard could not read spec ({err})"),
            )];
        }
    };
    let active_names: BTreeSet<&str> = active_targets.iter().map(|t| t.name.as_str()).collect();
    let ordered_names: Vec<&str> = active_targets.iter().map(|t| t.name.as_str()).collect();
    guard_active_xcodegen_schemes(&spec, scheme_name, &ordered_names, &active_names, use_)
}

#[cfg(test)]
pub(crate) fn xcodegen_scheme_unsupported_inputs_from_str(
    raw_yml: &str,
    scheme_name: &str,
    active_target_names: &[&str],
    use_: SchemeUse,
) -> Vec<UnsupportedInput> {
    let spec = match parse_project_yml::<RawXcodeGenSpec>(raw_yml) {
        Ok(s) => s,
        Err(err) => {
            return vec![UnsupportedInput::new(
                "xcodegen-spec",
                None,
                format!("project.yml scheme guard could not parse spec ({err:#})"),
            )];
        }
    };
    let active_names: BTreeSet<&str> = active_target_names.iter().copied().collect();
    guard_active_xcodegen_schemes(&spec, scheme_name, active_target_names, &active_names, use_)
}

fn is_application_type(target_type: &str) -> bool {
    target_type.eq_ignore_ascii_case("application")
        || target_type.eq_ignore_ascii_case("application.on-demand-install-capable")
        || target_type.eq_ignore_ascii_case("com.apple.product-type.application")
        || target_type
            .eq_ignore_ascii_case("com.apple.product-type.application.on-demand-install-capable")
}

fn guard_active_xcodegen_schemes(
    spec: &RawXcodeGenSpec,
    scheme_name: &str,
    ordered_active_targets: &[&str],
    active_target_names: &BTreeSet<&str>,
    use_: SchemeUse,
) -> Vec<UnsupportedInput> {
    let mut out = Vec::new();
    let declared_targets: BTreeSet<&str> = spec.targets.keys().map(String::as_str).collect();
    let ui_test_targets: BTreeSet<&str> = spec
        .targets
        .iter()
        .filter(|(_, ts)| ts.target_type.eq_ignore_ascii_case("bundle.ui-testing"))
        .map(|(n, _)| n.as_str())
        .collect();
    let ctx = SchemeGuardCtx {
        declared_targets: &declared_targets,
        active_target_names,
        ui_test_targets: &ui_test_targets,
        use_,
    };

    let req = if use_ == SchemeUse::Test {
        test_scheme_name(spec, scheme_name.trim())
    } else {
        scheme_name.trim()
    };
    let root_target_name = ordered_active_targets.last().copied();
    let mut lookup_names: Vec<&str> = Vec::new();
    if !req.is_empty() {
        lookup_names.push(req);
    } else {
        if let Some(root) = root_target_name {
            lookup_names.push(root);
        }
        // When `xcodegen_scheme_unsupported_inputs` is called directly in `SchemeUse::Test` with
        // an empty `scheme_name`, `ordered_active_targets.last()` is typically the test target
        // (e.g. `AppTests`) while the scheme lives under the host application (`targets.App.scheme`
        // or `schemes.App`). Fall back only to the host application target (not arbitrary library
        // dependencies whose own `targets.<Lib>.scheme` is unrelated to this test run).
        if use_ == SchemeUse::Test
            && let Some(&host_app) = ordered_active_targets.iter().rev().find(|&&name| {
                !lookup_names.contains(&name)
                    && spec
                        .targets
                        .get(name)
                        .is_some_and(|ts| is_application_type(&ts.target_type))
            })
        {
            lookup_names.push(host_app);
        }
    }

    // 1. Check top-level `schemes:` ONLY for the active scheme (never unrelated sibling schemes).
    let mut matched_top_level_scheme = false;
    if let Some(node) = spec.schemes.as_ref()
        && !yaml_is_empty(node)
    {
        match node.as_object() {
            None => {
                out.push(UnsupportedInput::new(
                    "xcodegen-spec",
                    None,
                    "project.yml `schemes` must be a YAML mapping",
                ));
            }
            Some(map) => {
                let selected: Option<(&str, &YamlValue)> = if !lookup_names.is_empty() {
                    lookup_names
                        .iter()
                        .find_map(|name| map.get_key_value(*name).map(|(k, v)| (k.as_str(), v)))
                } else if map.len() == 1 {
                    map.iter().next().map(|(k, v)| (k.as_str(), v))
                } else {
                    None
                };
                if let Some((sname, sval)) = selected {
                    matched_top_level_scheme = true;
                    if !yaml_is_empty(sval) {
                        match sval.as_object() {
                            Some(smap) => {
                                guard_scheme_object(sname, None, smap, false, &ctx, &mut out);
                            }
                            None => out.push(UnsupportedInput::new(
                                "xcodegen-spec",
                                None,
                                format!("project.yml scheme '{sname}' must be a YAML mapping"),
                            )),
                        }
                    }
                }
            }
        }
    }

    // 2. Check `targets.<name>.scheme` shorthand ONLY for the active scheme target when not
    //    overridden by an explicit top-level `schemes.<name>` block.
    if !matched_top_level_scheme {
        for name in lookup_names {
            if let Some(tspec) = spec.targets.get(name)
                && let Some(node) = tspec.scheme.as_ref()
                && !yaml_is_empty(node)
            {
                match node.as_object() {
                    Some(smap) => guard_scheme_object(name, Some(name), smap, true, &ctx, &mut out),
                    None => out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        Some(name),
                        format!("project.yml target '{name}' `scheme` must be a YAML mapping"),
                    )),
                }
                break;
            }
        }
    }

    out
}

struct SchemeGuardCtx<'a> {
    declared_targets: &'a BTreeSet<&'a str>,
    active_target_names: &'a BTreeSet<&'a str>,
    ui_test_targets: &'a BTreeSet<&'a str>,
    use_: SchemeUse,
}

/// Compile/link-affecting sanitizers that alter generated code (checked on `Build` from `run:` and
/// `targets.<name>.scheme`, as well as on `Test` from `test:`).
const BUILD_SANITIZER_FLAGS: &[&str] = &[
    "enableAddressSanitizer",
    "enableASanStackUseAfterReturn",
    "enableMemoryTaggingAddressSanitizer",
    "enableThreadSanitizer",
    "enableUndefinedBehaviorSanitizer",
    "enableUBSanitizer",
];

/// Additional runtime diagnostic flags checked during `Test`.
const TEST_DIAGNOSTIC_FLAGS: &[&str] = &[
    "enableMainThreadChecker",
    "stopOnEveryMainThreadCheckerIssue",
    "enableZombieObjects",
    "enableMallocStackLogging",
    "enableGPUFrameCaptureMode",
    "enableGPUValidationMode",
];

#[derive(Default, Clone, Copy)]
struct BuildTargetActions {
    build: bool,
    run: bool,
    test: bool,
    archive: bool,
}

impl BuildTargetActions {
    fn builds_for_use(self, use_: SchemeUse) -> bool {
        match use_ {
            SchemeUse::Build => self.build || self.run,
            SchemeUse::Archive => self.build || self.archive,
            SchemeUse::Test => self.build || self.run || self.test,
        }
    }
}

fn parse_action_token(tok: &str, actions: &mut BuildTargetActions) -> bool {
    match tok.trim().to_ascii_lowercase().as_str() {
        "all" => {
            actions.build = true;
            actions.run = true;
            actions.test = true;
            actions.archive = true;
            true
        }
        "none" => true,
        "build" => {
            actions.build = true;
            true
        }
        "run" | "running" => {
            actions.run = true;
            true
        }
        "test" | "testing" => {
            actions.test = true;
            true
        }
        "archive" | "archiving" => {
            actions.archive = true;
            true
        }
        "profile" | "profiling" | "analyze" | "analyzing" => true,
        _ => false,
    }
}

fn parse_build_target_actions(val: &YamlValue) -> Option<BuildTargetActions> {
    let mut actions = BuildTargetActions::default();
    match val {
        YamlValue::String(s) => parse_action_token(s, &mut actions).then_some(actions),
        YamlValue::Array(arr) => {
            if arr.is_empty() {
                return None;
            }
            for item in arr {
                let s = item.as_str()?;
                if !parse_action_token(s, &mut actions) {
                    return None;
                }
            }
            Some(actions)
        }
        YamlValue::Object(m) => {
            if m.is_empty() {
                return None;
            }
            for (k, v) in m {
                if !yaml_is_explicit_bool_or_null(v) {
                    return None;
                }
                let mut tmp = BuildTargetActions::default();
                if !parse_action_token(k, &mut tmp) {
                    return None;
                }
                if yaml_is_explicit_true(v) {
                    actions.build |= tmp.build;
                    actions.run |= tmp.run;
                    actions.test |= tmp.test;
                    actions.archive |= tmp.archive;
                }
            }
            Some(actions)
        }
        _ => None,
    }
}

fn guard_scheme_object(
    scheme_name: &str,
    target: Option<&str>,
    smap: &YamlMap<String, YamlValue>,
    is_target_shorthand: bool,
    ctx: &SchemeGuardCtx<'_>,
    out: &mut Vec<UnsupportedInput>,
) {
    for (key, val) in smap {
        match key.as_str() {
            "management" => {
                if !matches!(
                    val,
                    YamlValue::Null | YamlValue::Object(_) | YamlValue::Bool(_)
                ) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        target,
                        format!(
                            "project.yml scheme '{scheme_name}' has invalid `management` value"
                        ),
                    ));
                }
            }
            "managementType" | "shared" => {
                if !matches!(
                    val,
                    YamlValue::Null | YamlValue::String(_) | YamlValue::Bool(_)
                ) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        target,
                        format!("project.yml scheme '{scheme_name}' has invalid `{key}` value"),
                    ));
                }
            }
            "templates" => {
                if !yaml_is_empty(val) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        target,
                        format!("project.yml scheme '{scheme_name}' uses unmodeled `templates`"),
                    ));
                }
            }
            "build" => guard_build_section(scheme_name, target, val, ctx, out),
            "run" => match ctx.use_ {
                SchemeUse::Build => guard_run_section_for_build(scheme_name, target, val, out),
                SchemeUse::Test => {
                    // XcodeGen emits `shouldUseLaunchSchemeArgsEnv = "YES"` on `<TestAction>`
                    // whenever `test:` omits non-empty `environmentVariables` and
                    // `commandLineArguments`, causing `xcodebuild test` to pass `run:` env/args
                    // to the test process.
                    if !test_section_defines_own_args_env(smap) {
                        guard_run_section_for_test(scheme_name, target, val, out);
                    }
                }
                SchemeUse::Archive => {}
            },
            "archive" => {
                if ctx.use_ == SchemeUse::Archive {
                    guard_archive_section(scheme_name, target, val, out);
                }
            }
            "test" => {
                if ctx.use_ == SchemeUse::Test {
                    guard_test_section(scheme_name, target, val, out);
                }
            }
            "profile" | "analyze" => {
                // `xcodebuild build`, `archive`, and `test` do not execute Profile or Analyze
                // actions; match `xcscheme/guard.rs` by ignoring them here.
            }
            _ if is_target_shorthand => {
                guard_target_shorthand_field(scheme_name, target, key, val, ctx, out);
            }
            other => {
                out.push(UnsupportedInput::new(
                    "xcodegen-spec",
                    target,
                    format!("project.yml scheme '{scheme_name}' uses unmodeled property `{other}`"),
                ));
            }
        }
    }
}

fn guard_build_section(
    scheme_name: &str,
    target: Option<&str>,
    val: &YamlValue,
    ctx: &SchemeGuardCtx<'_>,
    out: &mut Vec<UnsupportedInput>,
) {
    if yaml_is_empty(val) {
        return;
    }
    let Some(map) = val.as_object() else {
        out.push(UnsupportedInput::new(
            "xcodegen-spec",
            target,
            format!("project.yml scheme '{scheme_name}' `build` must be a YAML mapping"),
        ));
        return;
    };
    for (k, v) in map {
        match k.as_str() {
            "parallelizeBuild" => {
                if !yaml_is_explicit_bool_or_null(v) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        target,
                        format!(
                            "project.yml scheme '{scheme_name}' sets unsupported build.parallelizeBuild = {v}"
                        ),
                    ));
                }
            }
            "buildImplicitDependencies" => {
                if !matches!(v, YamlValue::Null) && !yaml_is_explicit_true(v) {
                    out.push(UnsupportedInput::new(
                        "scheme-build-setting",
                        target,
                        format!(
                            "project.yml scheme '{scheme_name}' sets build.buildImplicitDependencies = {v}"
                        ),
                    ));
                }
            }
            "preActions" | "postActions" => {
                if !yaml_is_empty(v) {
                    out.push(UnsupportedInput::new(
                        "scheme-action",
                        target,
                        format!("project.yml scheme '{scheme_name}' defines build.{k}"),
                    ));
                }
            }
            "targets" => guard_build_targets(scheme_name, target, v, ctx, out),
            "config" => {
                if !matches!(v, YamlValue::Null | YamlValue::String(_)) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        target,
                        format!("project.yml scheme '{scheme_name}' has non-string build.config"),
                    ));
                }
            }
            other => {
                out.push(UnsupportedInput::new(
                    "xcodegen-spec",
                    target,
                    format!("project.yml scheme '{scheme_name}' uses unmodeled build.{other}"),
                ));
            }
        }
    }
}

fn guard_build_targets(
    scheme_name: &str,
    target: Option<&str>,
    v: &YamlValue,
    ctx: &SchemeGuardCtx<'_>,
    out: &mut Vec<UnsupportedInput>,
) {
    if matches!(v, YamlValue::Null) {
        return;
    }
    let Some(tmap) = v.as_object() else {
        out.push(UnsupportedInput::new(
            "xcodegen-spec",
            target,
            format!("project.yml scheme '{scheme_name}' `build.targets` must be a YAML mapping"),
        ));
        return;
    };
    for (tk, tv) in tmap {
        if !ctx.declared_targets.contains(tk.as_str()) {
            out.push(UnsupportedInput::new(
                "xcodegen-spec",
                target,
                format!(
                    "project.yml scheme '{scheme_name}' build.targets references unknown target '{tk}'"
                ),
            ));
            continue;
        }
        let Some(actions) = parse_build_target_actions(tv) else {
            out.push(UnsupportedInput::new(
                "xcodegen-spec",
                target,
                format!(
                    "project.yml scheme '{scheme_name}' build.targets['{tk}'] uses unsupported action spec"
                ),
            ));
            continue;
        };
        if actions.builds_for_use(ctx.use_)
            && !ctx.active_target_names.contains(tk.as_str())
            && !(ctx.use_ == SchemeUse::Test && ctx.ui_test_targets.contains(tk.as_str()))
        {
            out.push(UnsupportedInput::new(
                "xcodegen-spec",
                target,
                format!(
                    "project.yml scheme '{scheme_name}' build.targets includes extra target '{tk}' outside the active build graph"
                ),
            ));
        }
    }
}

/// Returns true when the `test:` mapping explicitly defines non-empty `environmentVariables`,
/// `commandLineArguments`, or `arguments`, in which case XcodeGen sets
/// `shouldUseLaunchSchemeArgsEnv = "NO"` (and `guard_test_section` already reports
/// `[test-environment]` for `test.*`).
fn test_section_defines_own_args_env(smap: &YamlMap<String, YamlValue>) -> bool {
    let Some(tmap) = smap.get("test").and_then(YamlValue::as_object) else {
        return false;
    };
    ["environmentVariables", "commandLineArguments", "arguments"]
        .iter()
        .any(|k| tmap.get(*k).is_some_and(|v| !yaml_is_empty(v)))
}

fn run_args_or_env_has_enabled_entry(key: &str, val: &YamlValue) -> bool {
    if yaml_is_empty(val) {
        return false;
    }
    match key {
        "commandLineArguments" => match val {
            YamlValue::Object(m) => m.values().any(|v| !yaml_is_explicit_false(v)),
            _ => true,
        },
        "environmentVariables" => match val {
            YamlValue::Object(m) => !m.is_empty(),
            YamlValue::Array(arr) => arr.iter().any(|item| match item.as_object() {
                Some(m) => m
                    .get("isEnabled")
                    .map(|v| !yaml_is_explicit_false(v))
                    .unwrap_or(true),
                None => true,
            }),
            _ => true,
        },
        _ => true,
    }
}

fn expect_scheme_yaml_map<'a>(
    scheme_name: &str,
    section: &str,
    target: Option<&str>,
    val: &'a YamlValue,
    out: &mut Vec<UnsupportedInput>,
) -> Option<&'a serde_json::Map<String, YamlValue>> {
    if yaml_is_empty(val) {
        return None;
    }
    let Some(map) = val.as_object() else {
        out.push(UnsupportedInput::new(
            "xcodegen-spec",
            target,
            format!("project.yml scheme '{scheme_name}' `{section}` must be a YAML mapping"),
        ));
        return None;
    };
    Some(map)
}

/// During `Test`, when `test:` inherits launch scheme args/env (`shouldUseLaunchSchemeArgsEnv =
/// "YES"`), inspect `run:` for active `environmentVariables`, `commandLineArguments`, or
/// `arguments`.
fn guard_run_section_for_test(
    scheme_name: &str,
    target: Option<&str>,
    val: &YamlValue,
    out: &mut Vec<UnsupportedInput>,
) {
    let Some(map) = expect_scheme_yaml_map(scheme_name, "run", target, val, out) else {
        return;
    };
    for key in ["environmentVariables", "commandLineArguments", "arguments"] {
        if let Some(v) = map.get(key)
            && run_args_or_env_has_enabled_entry(key, v)
        {
            out.push(UnsupportedInput::new(
                "test-environment",
                target,
                format!(
                    "project.yml scheme '{scheme_name}' passes run.{key} to tests (shouldUseLaunchSchemeArgsEnv = YES)"
                ),
            ));
        }
    }
}

/// During `Build`, inspect `run:` ONLY for compile/link-affecting sanitizers, matching
/// `xcscheme/guard.rs`'s `<LaunchAction>` check (ignoring `run.environmentVariables`,
/// `run.commandLineArguments`, `run.config`, `run.preActions`, etc.).
fn guard_run_section_for_build(
    scheme_name: &str,
    target: Option<&str>,
    val: &YamlValue,
    out: &mut Vec<UnsupportedInput>,
) {
    let Some(map) = expect_scheme_yaml_map(scheme_name, "run", target, val, out) else {
        return;
    };
    for (k, v) in map {
        if BUILD_SANITIZER_FLAGS.contains(&k.as_str()) && !yaml_is_explicit_false(v) {
            out.push(UnsupportedInput::new(
                "scheme-build-setting",
                target,
                format!("project.yml scheme '{scheme_name}' enables run.{k} = {v}"),
            ));
        }
    }
}

fn guard_archive_section(
    scheme_name: &str,
    target: Option<&str>,
    val: &YamlValue,
    out: &mut Vec<UnsupportedInput>,
) {
    let Some(map) = expect_scheme_yaml_map(scheme_name, "archive", target, val, out) else {
        return;
    };
    for (k, v) in map {
        match k.as_str() {
            "config" | "revealArchiveInOrganizer" | "debugEnabled" => {
                if !matches!(
                    v,
                    YamlValue::Null | YamlValue::String(_) | YamlValue::Bool(_)
                ) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        target,
                        format!("project.yml scheme '{scheme_name}' has invalid archive.{k}"),
                    ));
                }
            }
            "preActions" | "postActions" => {
                if !yaml_is_empty(v) {
                    out.push(UnsupportedInput::new(
                        "scheme-action",
                        target,
                        format!("project.yml scheme '{scheme_name}' defines archive.{k}"),
                    ));
                }
            }
            other => {
                if !yaml_is_empty(v) {
                    out.push(UnsupportedInput::new(
                        "xcodegen-spec",
                        target,
                        format!(
                            "project.yml scheme '{scheme_name}' uses unmodeled archive.{other}"
                        ),
                    ));
                }
            }
        }
    }
}

fn guard_test_section(
    scheme_name: &str,
    target: Option<&str>,
    val: &YamlValue,
    out: &mut Vec<UnsupportedInput>,
) {
    let Some(map) = expect_scheme_yaml_map(scheme_name, "test", target, val, out) else {
        return;
    };
    for (k, v) in map {
        guard_test_field(scheme_name, target, "test", k, v, out);
    }
}

fn guard_test_targets_list(
    scheme_name: &str,
    target: Option<&str>,
    action: &str,
    key: &str,
    val: &YamlValue,
    out: &mut Vec<UnsupportedInput>,
) {
    if yaml_is_empty(val) {
        out.push(UnsupportedInput::new(
            "test-selection",
            target,
            format!("project.yml scheme '{scheme_name}' has no enabled targets in {action}.{key}"),
        ));
        return;
    }
    let Some(arr) = val.as_array() else {
        out.push(UnsupportedInput::new(
            "test-option",
            target,
            format!("project.yml scheme '{scheme_name}' {action}.{key} must be a YAML sequence"),
        ));
        return;
    };
    for item in arr {
        match item {
            YamlValue::String(s) if !s.trim().is_empty() => {}
            YamlValue::Object(m) => {
                let has_name = m
                    .get("name")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty());
                if !has_name {
                    out.push(UnsupportedInput::new(
                        "test-option",
                        target,
                        format!(
                            "project.yml scheme '{scheme_name}' {action}.{key} entry is missing string `name`"
                        ),
                    ));
                    continue;
                }
                for (ek, ev) in m {
                    match ek.as_str() {
                        "name" => {}
                        "parallelizable" => {
                            if !yaml_is_explicit_bool_or_null(ev) {
                                out.push(UnsupportedInput::new(
                                    "test-option",
                                    target,
                                    format!(
                                        "project.yml scheme '{scheme_name}' {action}.{key} sets invalid parallelizable = {ev}"
                                    ),
                                ));
                            }
                        }
                        "randomExecutionOrder" => {
                            if !yaml_is_explicit_false(ev) {
                                out.push(UnsupportedInput::new(
                                    "test-option",
                                    target,
                                    format!(
                                        "project.yml scheme '{scheme_name}' {action}.{key} enables randomExecutionOrder = {ev}"
                                    ),
                                ));
                            }
                        }
                        "skippedTests"
                        | "selectedTests"
                        | "onlyTestIdentifiers"
                        | "skipTestIdentifiers" => {
                            if !yaml_is_empty(ev) {
                                out.push(UnsupportedInput::new(
                                    "test-selection",
                                    target,
                                    format!(
                                        "project.yml scheme '{scheme_name}' {action}.{key} configures {ek}"
                                    ),
                                ));
                            }
                        }
                        other => {
                            if !yaml_is_empty(ev) {
                                out.push(UnsupportedInput::new(
                                    "test-option",
                                    target,
                                    format!(
                                        "project.yml scheme '{scheme_name}' {action}.{key} uses unmodeled option `{other}`"
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            _ => {
                out.push(UnsupportedInput::new(
                    "test-option",
                    target,
                    format!(
                        "project.yml scheme '{scheme_name}' {action}.{key} has unsupported entry"
                    ),
                ));
            }
        }
    }
}

fn guard_test_field(
    scheme_name: &str,
    target: Option<&str>,
    action: &str,
    key: &str,
    val: &YamlValue,
    out: &mut Vec<UnsupportedInput>,
) {
    match key {
        "config" | "debugEnabled" => {
            if !matches!(
                val,
                YamlValue::Null | YamlValue::String(_) | YamlValue::Bool(_)
            ) {
                out.push(UnsupportedInput::new(
                    "test-option",
                    target,
                    format!("project.yml scheme '{scheme_name}' has invalid {action}.{key}"),
                ));
            }
        }
        "disableMainThreadChecker"
        | "disablePerformanceAntipatternChecker"
        | "enableThreadPerformanceChecker" => {
            if !yaml_is_explicit_bool_or_null(val) {
                out.push(UnsupportedInput::new(
                    "test-option",
                    target,
                    format!(
                        "project.yml scheme '{scheme_name}' sets unsupported {action}.{key} = {val}"
                    ),
                ));
            }
        }
        "targets" | "testTargets" => {
            guard_test_targets_list(scheme_name, target, action, key, val, out);
        }
        "preActions" | "postActions" => {
            if !yaml_is_empty(val) {
                out.push(UnsupportedInput::new(
                    "scheme-action",
                    target,
                    format!("project.yml scheme '{scheme_name}' defines {action}.{key}"),
                ));
            }
        }
        "gatherCoverageData" => {
            if !yaml_is_explicit_false(val) {
                out.push(UnsupportedInput::new(
                    "test-option",
                    target,
                    format!(
                        "project.yml scheme '{scheme_name}' sets {action}.gatherCoverageData = {val}"
                    ),
                ));
            }
        }
        k if BUILD_SANITIZER_FLAGS.contains(&k) => {
            if !yaml_is_explicit_false(val) {
                out.push(UnsupportedInput::new(
                    "scheme-build-setting",
                    target,
                    format!("project.yml scheme '{scheme_name}' enables {action}.{k} = {val}"),
                ));
            }
        }
        k if TEST_DIAGNOSTIC_FLAGS.contains(&k) => {
            if !yaml_is_explicit_false(val) {
                out.push(UnsupportedInput::new(
                    "test-option",
                    target,
                    format!("project.yml scheme '{scheme_name}' enables {action}.{k} = {val}"),
                ));
            }
        }
        "testPlans" => {
            if !yaml_is_empty(val) {
                out.push(UnsupportedInput::new(
                    "test-plan",
                    target,
                    format!("project.yml scheme '{scheme_name}' configures {action}.testPlans"),
                ));
            }
        }
        "commandLineArguments" | "environmentVariables" | "arguments" => {
            if !yaml_is_empty(val) {
                out.push(UnsupportedInput::new(
                    "test-environment",
                    target,
                    format!("project.yml scheme '{scheme_name}' configures {action}.{key}"),
                ));
            }
        }
        "randomExecutionOrder" => {
            if !yaml_is_explicit_false(val) {
                out.push(UnsupportedInput::new(
                    "test-option",
                    target,
                    format!(
                        "project.yml scheme '{scheme_name}' enables {action}.randomExecutionOrder = {val}"
                    ),
                ));
            }
        }
        "coverageTargets"
        | "storeKitConfiguration"
        | "language"
        | "region"
        | "macroExpansion"
        | "simulateLocation" => {
            if !yaml_is_empty(val) {
                out.push(UnsupportedInput::new(
                    "test-option",
                    target,
                    format!("project.yml scheme '{scheme_name}' configures {action}.{key}"),
                ));
            }
        }
        other => {
            out.push(UnsupportedInput::new(
                "xcodegen-spec",
                target,
                format!("project.yml scheme '{scheme_name}' uses unmodeled {action}.{other}"),
            ));
        }
    }
}

fn guard_target_shorthand_field(
    scheme_name: &str,
    target: Option<&str>,
    key: &str,
    val: &YamlValue,
    ctx: &SchemeGuardCtx<'_>,
    out: &mut Vec<UnsupportedInput>,
) {
    match key {
        "config" | "debugEnabled" | "revealArchiveInOrganizer" => {
            if !matches!(
                val,
                YamlValue::Null | YamlValue::String(_) | YamlValue::Bool(_)
            ) {
                out.push(UnsupportedInput::new(
                    "xcodegen-spec",
                    target,
                    format!("project.yml scheme '{scheme_name}' has invalid scheme.{key}"),
                ));
            }
        }
        "parallelizeBuild" => {
            if !yaml_is_explicit_bool_or_null(val) {
                out.push(UnsupportedInput::new(
                    "xcodegen-spec",
                    target,
                    format!(
                        "project.yml scheme '{scheme_name}' sets unsupported scheme.parallelizeBuild = {val}"
                    ),
                ));
            }
        }
        "buildImplicitDependencies" => {
            if !matches!(val, YamlValue::Null) && !yaml_is_explicit_true(val) {
                out.push(UnsupportedInput::new(
                    "scheme-build-setting",
                    target,
                    format!(
                        "project.yml scheme '{scheme_name}' sets scheme.buildImplicitDependencies = {val}"
                    ),
                ));
            }
        }
        "configVariants" => {
            if !yaml_is_empty(val) {
                out.push(UnsupportedInput::new(
                    "xcodegen-spec",
                    target,
                    format!("project.yml scheme '{scheme_name}' uses unmodeled configVariants"),
                ));
            }
        }
        "preActions" | "postActions" => {
            if !yaml_is_empty(val) {
                out.push(UnsupportedInput::new(
                    "scheme-action",
                    target,
                    format!("project.yml scheme '{scheme_name}' defines scheme.{key}"),
                ));
            }
        }
        k if BUILD_SANITIZER_FLAGS.contains(&k) => {
            if matches!(ctx.use_, SchemeUse::Build | SchemeUse::Test)
                && !yaml_is_explicit_false(val)
            {
                out.push(UnsupportedInput::new(
                    "scheme-build-setting",
                    target,
                    format!("project.yml scheme '{scheme_name}' enables scheme.{k} = {val}"),
                ));
            }
        }
        "testTargets"
        | "gatherCoverageData"
        | "coverageTargets"
        | "testPlans"
        | "randomExecutionOrder"
        | "commandLineArguments"
        | "environmentVariables"
        | "arguments"
        | "language"
        | "region"
        | "storeKitConfiguration"
        | "macroExpansion"
        | "simulateLocation"
        | "disableMainThreadChecker"
        | "disablePerformanceAntipatternChecker"
        | "enableThreadPerformanceChecker" => {
            if ctx.use_ == SchemeUse::Test {
                guard_test_field(scheme_name, target, "scheme", key, val, out);
            }
        }
        k if TEST_DIAGNOSTIC_FLAGS.contains(&k) => {
            if ctx.use_ == SchemeUse::Test {
                guard_test_field(scheme_name, target, "scheme", key, val, out);
            }
        }
        other => {
            out.push(UnsupportedInput::new(
                "xcodegen-spec",
                target,
                format!("project.yml scheme '{scheme_name}' uses unmodeled scheme.{other}"),
            ));
        }
    }
}
