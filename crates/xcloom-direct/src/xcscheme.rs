//! Unified pure-Rust `.xcscheme` XML parser and shared scheme discovery.
//!
//! Shared by both the macOS direct build engine (`xcloom-linux`) and the worker
//! scheme-discovery pipeline (`xcloom-worker`). Fixes target resolution when a
//! scheme's `<BuildActionEntries>` lists a framework or helper target ahead of
//! the primary `.app` target by preferring `<LaunchAction>` ->
//! `<BuildableProductRunnable>` and `.app` `BuildableName` entries first, and
//! resolves multi-`.xcodeproj` schemes across `.xcworkspace` containers.

use crate::xcworkspace::{parse_xcworkspace, parse_xcworkspace_confined, ParsedXcWorkspace};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Build configuration names declared across the actions of an `.xcscheme`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeBuildConfigurations {
    pub launch: Option<String>,
    pub test: Option<String>,
    pub archive: Option<String>,
    pub profile: Option<String>,
    pub analyze: Option<String>,
}

/// A single `<BuildableReference .../>` element inside an `.xcscheme`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeBuildableRef {
    pub blueprint_name: String,
    pub buildable_name: String,
    pub blueprint_identifier: String,
    pub referenced_container: String,
}

/// An entry in `<BuildActionEntries>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeBuildActionEntry {
    pub buildable: SchemeBuildableRef,
    pub build_for_running: bool,
    pub build_for_archiving: bool,
    pub build_for_testing: bool,
}

/// An entry in `<TestAction><Testables><TestableReference ...>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeTestableRef {
    pub buildable: SchemeBuildableRef,
    pub skipped: bool,
}

/// Structured representation of an Xcode `.xcscheme` XML file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedXcscheme {
    /// Primary runnable from `<LaunchAction><BuildableProductRunnable>`.
    pub launch_runnable: Option<SchemeBuildableRef>,
    /// All `<BuildActionEntry>` items in document order.
    pub build_entries: Vec<SchemeBuildActionEntry>,
    /// All `<TestableReference>` items in document order.
    pub testables: Vec<SchemeTestableRef>,
    /// Fallback list of all `<BuildableReference>` elements seen outside comments.
    pub all_buildables: Vec<SchemeBuildableRef>,
    /// `identifier` attribute of `<StoreKitConfigurationFileReference>` under `<LaunchAction>`.
    pub launch_storekit_configuration: Option<String>,
    /// `identifier` attribute of `<StoreKitConfigurationFileReference>` under `<TestAction>`.
    pub test_storekit_configuration: Option<String>,
    /// Whether `<TestAction shouldUseLaunchSchemeArgsEnv="YES">` inherits `<LaunchAction>` settings.
    pub test_uses_launch_scheme_args_env: bool,
    /// `buildConfiguration` attribute of `<LaunchAction>`.
    pub launch_configuration: Option<String>,
    /// `buildConfiguration` attribute of `<TestAction>`.
    pub test_configuration: Option<String>,
    /// `buildConfiguration` attribute of `<ArchiveAction>`.
    pub archive_configuration: Option<String>,
    /// `buildConfiguration` attribute of `<ProfileAction>`.
    pub profile_configuration: Option<String>,
    /// `buildConfiguration` attribute of `<AnalyzeAction>`.
    pub analyze_configuration: Option<String>,
}

impl ParsedXcscheme {
    /// Extract the declared `buildConfiguration` names for each scheme action.
    pub fn build_configurations(&self) -> SchemeBuildConfigurations {
        SchemeBuildConfigurations {
            launch: self.launch_configuration.clone(),
            test: self.test_configuration.clone(),
            archive: self.archive_configuration.clone(),
            profile: self.profile_configuration.clone(),
            analyze: self.analyze_configuration.clone(),
        }
    }
}

/// Resolved scheme metadata inside a multi-`.xcodeproj` `.xcworkspace`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedWorkspaceScheme {
    pub scheme_name: String,
    pub scheme_file: PathBuf,
    pub primary_blueprint_name: Option<String>,
    pub primary_xcodeproj: Option<PathBuf>,
    pub testable_names: Vec<String>,
}

/// Strip XML comments (`<!-- ... -->`) while preserving non-comment markup.
pub fn strip_xml_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        match rest[start + 4..].find("-->") {
            Some(end) => rest = &rest[start + 4 + end + 3..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

fn collect_qxml_attrs(e: &quick_xml::events::BytesStart<'_>) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    for attr in e.attributes().with_checks(false).flatten() {
        let key: &str = attr.key.as_ref();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map(|c| c.trim().to_string())
            .unwrap_or_else(|_| attr.value.trim().to_string());
        if !key.is_empty() {
            attrs.push((key.to_string(), val));
        }
    }
    attrs
}

fn attr_value<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn attr_yes(attrs: &[(String, String)], key: &str) -> bool {
    attr_value(attrs, key).is_some_and(|v| v.eq_ignore_ascii_case("YES"))
}

fn buildable_from_attrs(attrs: &[(String, String)]) -> SchemeBuildableRef {
    SchemeBuildableRef {
        blueprint_name: attr_value(attrs, "BlueprintName").unwrap_or("").to_string(),
        buildable_name: attr_value(attrs, "BuildableName").unwrap_or("").to_string(),
        blueprint_identifier: attr_value(attrs, "BlueprintIdentifier")
            .unwrap_or("")
            .to_string(),
        referenced_container: attr_value(attrs, "ReferencedContainer")
            .unwrap_or("")
            .to_string(),
    }
}

/// Parse an `.xcscheme` XML document into a [`ParsedXcscheme`] via `quick-xml`.
pub fn parse_xcscheme_xml(raw: &str) -> ParsedXcscheme {
    use quick_xml::events::Event;

    let mut reader = quick_xml::Reader::from_str(raw);
    reader.config_mut().check_end_names = false;
    reader.config_mut().check_comments = false;

    let mut parsed = ParsedXcscheme::default();
    let mut stack: Vec<String> = Vec::new();

    let mut cur_build_entry: Option<(bool, bool, bool, Option<SchemeBuildableRef>)> = None;
    let mut cur_testable: Option<(bool, Option<SchemeBuildableRef>)> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag_name = e.name().as_ref().to_string();
                let attrs = collect_qxml_attrs(&e);
                handle_xcscheme_open(
                    &tag_name,
                    &attrs,
                    false,
                    &mut parsed,
                    &stack,
                    &mut cur_build_entry,
                    &mut cur_testable,
                );
                stack.push(tag_name);
            }
            Ok(Event::Empty(e)) => {
                let tag_name = e.name().as_ref().to_string();
                let attrs = collect_qxml_attrs(&e);
                handle_xcscheme_open(
                    &tag_name,
                    &attrs,
                    true,
                    &mut parsed,
                    &stack,
                    &mut cur_build_entry,
                    &mut cur_testable,
                );
            }
            Ok(Event::End(e)) => {
                let close_qname = e.name();
                let close_name: &str = close_qname.as_ref();
                if close_name.eq_ignore_ascii_case("BuildActionEntry") {
                    if let Some((for_run, for_arch, for_test, Some(buildable))) =
                        cur_build_entry.take()
                    {
                        parsed.build_entries.push(SchemeBuildActionEntry {
                            buildable,
                            build_for_running: for_run,
                            build_for_archiving: for_arch,
                            build_for_testing: for_test,
                        });
                    }
                } else if close_name.eq_ignore_ascii_case("TestableReference")
                    && let Some((skipped, Some(buildable))) = cur_testable.take()
                {
                    parsed
                        .testables
                        .push(SchemeTestableRef { buildable, skipped });
                }
                if let Some(idx) = stack
                    .iter()
                    .rposition(|tag| tag.eq_ignore_ascii_case(close_name))
                {
                    stack.truncate(idx);
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }

    parsed
}

fn handle_xcscheme_open(
    tag_name: &str,
    attrs: &[(String, String)],
    self_closing: bool,
    parsed: &mut ParsedXcscheme,
    stack: &[String],
    cur_build_entry: &mut Option<(bool, bool, bool, Option<SchemeBuildableRef>)>,
    cur_testable: &mut Option<(bool, Option<SchemeBuildableRef>)>,
) {
    if tag_name.eq_ignore_ascii_case("LaunchAction") {
        if parsed.launch_configuration.is_none() {
            parsed.launch_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("TestAction") {
        if attr_yes(attrs, "shouldUseLaunchSchemeArgsEnv") {
            parsed.test_uses_launch_scheme_args_env = true;
        }
        if parsed.test_configuration.is_none() {
            parsed.test_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("ArchiveAction") {
        if parsed.archive_configuration.is_none() {
            parsed.archive_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("ProfileAction") {
        if parsed.profile_configuration.is_none() {
            parsed.profile_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("AnalyzeAction") {
        if parsed.analyze_configuration.is_none() {
            parsed.analyze_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("StoreKitConfigurationFileReference") {
        if let Some(ident) = attr_value(attrs, "identifier")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let in_test = stack.iter().any(|t| t.eq_ignore_ascii_case("TestAction"));
            let in_launch = stack.iter().any(|t| t.eq_ignore_ascii_case("LaunchAction"));
            if in_test && parsed.test_storekit_configuration.is_none() {
                parsed.test_storekit_configuration = Some(ident.to_string());
            } else if in_launch && parsed.launch_storekit_configuration.is_none() {
                parsed.launch_storekit_configuration = Some(ident.to_string());
            }
        }
    } else if tag_name.eq_ignore_ascii_case("BuildActionEntry") && !self_closing {
        *cur_build_entry = Some((
            attr_yes(attrs, "buildForRunning"),
            attr_yes(attrs, "buildForArchiving"),
            attr_yes(attrs, "buildForTesting"),
            None,
        ));
    } else if tag_name.eq_ignore_ascii_case("TestableReference") && !self_closing {
        *cur_testable = Some((attr_yes(attrs, "skipped"), None));
    } else if tag_name.eq_ignore_ascii_case("BuildableReference") {
        let b = buildable_from_attrs(attrs);
        if !b.blueprint_name.is_empty() {
            parsed.all_buildables.push(b.clone());
        }
        let in_launch_runnable = stack.iter().any(|t| t.eq_ignore_ascii_case("LaunchAction"))
            && stack
                .iter()
                .any(|t| t.eq_ignore_ascii_case("BuildableProductRunnable"));
        if in_launch_runnable && parsed.launch_runnable.is_none() && !b.blueprint_name.is_empty() {
            parsed.launch_runnable = Some(b.clone());
        }
        if let Some((_, _, _, slot)) = cur_build_entry
            && slot.is_none()
            && !b.blueprint_name.is_empty()
        {
            *slot = Some(b.clone());
        }
        if let Some((_, slot)) = cur_testable
            && slot.is_none()
            && !b.blueprint_name.is_empty()
        {
            *slot = Some(b);
        }
    }
}

/// Select the primary [`SchemeBuildableRef`] from a parsed `.xcscheme`.
///
/// Priority order:
/// 1. `<LaunchAction><BuildableProductRunnable><BuildableReference BlueprintName="...">`
/// 2. `<BuildActionEntries>` entry whose `BuildableName` ends with `.app` and is built for
///    running or archiving
/// 3. Any `<BuildActionEntries>` entry whose `BuildableName` ends with `.app`
/// 4. First `<BuildActionEntries>` entry with `buildForRunning = "YES"`
/// 5. First `<BuildActionEntries>` entry
/// 6. Fallback: first non-empty `BlueprintName` anywhere in the scheme
pub fn select_primary_buildable(parsed: &ParsedXcscheme) -> Option<&SchemeBuildableRef> {
    if let Some(ref runnable) = parsed.launch_runnable
        && !runnable.blueprint_name.is_empty()
    {
        return Some(runnable);
    }

    let is_app_buildable =
        |b: &SchemeBuildableRef| b.buildable_name.to_ascii_lowercase().ends_with(".app");

    if let Some(entry) = parsed.build_entries.iter().find(|e| {
        !e.buildable.blueprint_name.is_empty()
            && is_app_buildable(&e.buildable)
            && (e.build_for_running || e.build_for_archiving)
    }) {
        return Some(&entry.buildable);
    }

    if let Some(entry) = parsed
        .build_entries
        .iter()
        .find(|e| !e.buildable.blueprint_name.is_empty() && is_app_buildable(&e.buildable))
    {
        return Some(&entry.buildable);
    }

    if let Some(entry) = parsed
        .build_entries
        .iter()
        .find(|e| !e.buildable.blueprint_name.is_empty() && e.build_for_running)
    {
        return Some(&entry.buildable);
    }

    if let Some(entry) = parsed
        .build_entries
        .iter()
        .find(|e| !e.buildable.blueprint_name.is_empty())
    {
        return Some(&entry.buildable);
    }

    parsed
        .all_buildables
        .iter()
        .find(|b| !b.blueprint_name.is_empty())
}

/// Resolve the primary build target `BlueprintName` from raw `.xcscheme` XML.
pub fn resolve_scheme_primary_blueprint(raw: &str) -> Option<String> {
    let parsed = parse_xcscheme_xml(raw);
    select_primary_buildable(&parsed).map(|b| b.blueprint_name.clone())
}

/// Resolve the primary `BlueprintName` for `scheme` inside `xcodeproj`.
pub fn resolve_scheme_blueprint_name(xcodeproj: &Path, scheme: &str) -> Option<String> {
    let scheme_file = xcodeproj
        .join("xcshareddata/xcschemes")
        .join(format!("{scheme}.xcscheme"));
    let raw = fs::read_to_string(scheme_file).ok()?;
    resolve_scheme_primary_blueprint(&raw)
}

fn collect_non_skipped_testables(parsed: &ParsedXcscheme) -> Vec<String> {
    let mut out = Vec::new();
    for t in &parsed.testables {
        if !t.skipped
            && !t.buildable.blueprint_name.is_empty()
            && !out.iter().any(|x| x == &t.buildable.blueprint_name)
        {
            out.push(t.buildable.blueprint_name.clone());
        }
    }
    out
}

/// Resolve all non-skipped testable `BlueprintName`s for `scheme` inside `xcodeproj`.
pub fn resolve_scheme_testable_names(xcodeproj: &Path, scheme: &str) -> Vec<String> {
    let scheme_file = xcodeproj
        .join("xcshareddata/xcschemes")
        .join(format!("{scheme}.xcscheme"));
    let Ok(raw) = fs::read_to_string(scheme_file) else {
        return Vec::new();
    };
    let parsed = parse_xcscheme_xml(&raw);
    collect_non_skipped_testables(&parsed)
}

fn validate_confined_storekit_file(cand: &Path, confine_root: Option<&Path>) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(cand).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if !cand
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("storekit"))
    {
        return None;
    }
    let canon = fs::canonicalize(cand).ok()?;
    if let Some(root) = confine_root {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        if !canon.starts_with(&canon_root) {
            return None;
        }
    }
    Some(canon)
}

fn resolve_storekit_ref_for_scheme_file(
    scheme_file: &Path,
    owner_container: &Path,
    parsed: &ParsedXcscheme,
    confine_root: Option<&Path>,
) -> Option<PathBuf> {
    let raw = parsed
        .test_storekit_configuration
        .as_deref()
        .or_else(|| {
            parsed
                .test_uses_launch_scheme_args_env
                .then_some(parsed.launch_storekit_configuration.as_deref())
                .flatten()
        })?
        .trim();
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let rel = Path::new(raw);
    if rel.is_absolute() {
        return validate_confined_storekit_file(rel, confine_root);
    }

    let mut bases: Vec<&Path> = Vec::new();
    if let Some(xcschemes_dir) = scheme_file.parent() {
        bases.push(xcschemes_dir);
        if let Some(xcshareddata_dir) = xcschemes_dir.parent() {
            bases.push(xcshareddata_dir);
        }
    }
    bases.push(owner_container);
    if let Some(container_parent) = owner_container.parent() {
        bases.push(container_parent);
    }
    for base in bases {
        let cand = base.join(rel);
        if let Some(valid) = validate_confined_storekit_file(&cand, confine_root) {
            return Some(valid);
        }
    }
    if let Some(container_parent) = owner_container.parent() {
        let mut stripped = raw;
        while let Some(rest) = stripped.strip_prefix("../") {
            stripped = rest;
        }
        if !stripped.is_empty() && stripped != raw {
            let cand = container_parent.join(stripped);
            if let Some(valid) = validate_confined_storekit_file(&cand, confine_root) {
                return Some(valid);
            }
        }
    }
    None
}

/// Resolve the active `.storekit` configuration file declared via
/// `<StoreKitConfigurationFileReference>` in `scheme` inside an `.xcodeproj` or `.xcworkspace`.
///
/// Prefers `<TestAction><StoreKitConfigurationFileReference>`, falling back to
/// `<LaunchAction><StoreKitConfigurationFileReference>` when `shouldUseLaunchSchemeArgsEnv="YES"`.
/// Rejects symlinks and paths escaping `confine_root` when provided.
pub fn resolve_scheme_storekit_configuration(
    container_path: &Path,
    scheme: &str,
    confine_root: Option<&Path>,
) -> Option<PathBuf> {
    let trimmed = scheme.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ext = container_path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    if ext.as_deref() == Some("xcworkspace") {
        let ws = match confine_root {
            Some(root) => parse_xcworkspace_confined(container_path, root).ok()?,
            None => parse_xcworkspace(container_path).ok()?,
        };
        let resolved = resolve_workspace_scheme(&ws, trimmed)?;
        let raw = fs::read_to_string(&resolved.scheme_file).ok()?;
        let parsed = parse_xcscheme_xml(&raw);
        let owner = resolved
            .scheme_file
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .unwrap_or(container_path);
        return resolve_storekit_ref_for_scheme_file(
            &resolved.scheme_file,
            owner,
            &parsed,
            confine_root,
        );
    }
    let scheme_file = container_path
        .join("xcshareddata/xcschemes")
        .join(format!("{trimmed}.xcscheme"));
    let raw = fs::read_to_string(&scheme_file).ok()?;
    let parsed = parse_xcscheme_xml(&raw);
    resolve_storekit_ref_for_scheme_file(&scheme_file, container_path, &parsed, confine_root)
}

fn match_referenced_container_to_workspace_project(
    referenced_container: &str,
    scheme_owner_container: &Path,
    ws: &ParsedXcWorkspace,
) -> Option<PathBuf> {
    let trimmed = referenced_container.trim();
    if trimmed.is_empty() {
        if scheme_owner_container.extension().and_then(|s| s.to_str()) == Some("xcodeproj") {
            return Some(scheme_owner_container.to_path_buf());
        }
        return None;
    }
    let rel = trimmed
        .strip_prefix("container:")
        .or_else(|| trimmed.strip_prefix("group:"))
        .unwrap_or(trimmed)
        .trim();
    if rel.is_empty() {
        if scheme_owner_container.extension().and_then(|s| s.to_str()) == Some("xcodeproj") {
            return Some(scheme_owner_container.to_path_buf());
        }
        return None;
    }

    let owner_parent = scheme_owner_container
        .parent()
        .unwrap_or(&ws.workspace_root);
    let direct_cand = owner_parent.join(rel);
    if let Some(found) = ws.projects.iter().find(|p| **p == direct_cand) {
        return Some(found.clone());
    }
    if let Ok(canon_cand) = fs::canonicalize(&direct_cand) {
        for p in &ws.projects {
            if fs::canonicalize(p).ok().as_ref() == Some(&canon_cand) {
                return Some(p.clone());
            }
        }
    }
    let ws_rel_cand = ws.workspace_root.join(rel);
    if let Some(found) = ws.projects.iter().find(|p| **p == ws_rel_cand) {
        return Some(found.clone());
    }
    let req_name = Path::new(rel).file_name()?;
    let matches: Vec<&PathBuf> = ws
        .projects
        .iter()
        .filter(|p| p.file_name() == Some(req_name))
        .collect();
    if matches.len() == 1 {
        return Some(matches[0].clone());
    }
    None
}

fn is_pods_xcodeproj(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xcodeproj"))
        && path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("pods"))
}

/// Parse `buildConfiguration` attributes from raw `.xcscheme` XML.
pub fn parse_xcscheme_configurations(raw: &str) -> SchemeBuildConfigurations {
    parse_xcscheme_xml(raw).build_configurations()
}

fn clean_pbx_scalar_value(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some(idx) = s.find("/*") {
        s = s[..idx].trim();
    }
    s = s.trim_end_matches(';').trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = &s[1..s.len() - 1];
    }
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn extract_pbx_block_body(rest: &str) -> &str {
    let bytes = rest.as_bytes();
    let mut depth = 1i32;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &rest[..i];
                }
            }
            _ => {}
        }
        i += 1;
    }
    rest
}

/// Extract the project-level `defaultConfigurationName` from an OpenStep `project.pbxproj`
/// (preferring the `XCConfigurationList` referenced by `PBXProject.buildConfigurationList`,
/// falling back to the first `XCConfigurationList` declaring `defaultConfigurationName`).
pub fn parse_pbxproj_default_configuration_name(pbxproj_raw: &str) -> Option<String> {
    let mut project_cfg_list_id: Option<String> = None;
    for part in pbxproj_raw.split("isa = PBXProject;").skip(1) {
        let body = extract_pbx_block_body(part);
        for stmt in body.split(';') {
            let t = stmt.trim();
            if let Some(rhs) = t.strip_prefix("buildConfigurationList =")
                && let Some(id) = clean_pbx_scalar_value(rhs)
            {
                project_cfg_list_id = Some(id);
                break;
            }
        }
        if project_cfg_list_id.is_some() {
            break;
        }
    }

    let mut fallback: Option<String> = None;
    let mut search_pos = 0usize;
    while let Some(rel_idx) = pbxproj_raw[search_pos..].find("isa = XCConfigurationList;") {
        let abs_idx = search_pos + rel_idx;
        let prefix = &pbxproj_raw[..abs_idx];
        let obj_id = prefix
            .rfind('{')
            .and_then(|brace| prefix[..brace].rfind('='))
            .and_then(|eq| {
                let before_eq = prefix[..eq].trim_end();
                let line = before_eq.rsplit('\n').next().unwrap_or(before_eq).trim();
                clean_pbx_scalar_value(line)
            });
        let after = &pbxproj_raw[abs_idx + "isa = XCConfigurationList;".len()..];
        let body = extract_pbx_block_body(after);
        let mut def_name: Option<String> = None;
        for stmt in body.split(';') {
            let t = stmt.trim();
            if let Some(rhs) = t.strip_prefix("defaultConfigurationName =") {
                def_name = clean_pbx_scalar_value(rhs);
                break;
            }
        }
        if let Some(name) = def_name {
            if project_cfg_list_id.is_some() && obj_id == project_cfg_list_id {
                return Some(name);
            }
            if fallback.is_none() {
                fallback = Some(name);
            }
        }
        search_pos = abs_idx + "isa = XCConfigurationList;".len();
    }
    fallback
}

/// Resolve the `buildConfiguration` names declared by `scheme` inside an `.xcodeproj` or
/// `.xcworkspace` container (excluding `Pods.xcodeproj`).
pub fn resolve_scheme_build_configurations(
    container_path: &Path,
    scheme: &str,
    confine_root: Option<&Path>,
) -> SchemeBuildConfigurations {
    let trimmed = scheme.trim();
    if trimmed.is_empty() || is_pods_xcodeproj(container_path) {
        return SchemeBuildConfigurations::default();
    }
    let ext = container_path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    if ext.as_deref() == Some("xcworkspace") {
        let ws = match confine_root {
            Some(root) => parse_xcworkspace_confined(container_path, root).ok(),
            None => parse_xcworkspace(container_path).ok(),
        };
        if let Some(ws) = ws
            && let Some(resolved) = resolve_workspace_scheme(&ws, trimmed)
            && let Ok(raw) = fs::read_to_string(&resolved.scheme_file)
        {
            return parse_xcscheme_configurations(&raw);
        }
        return SchemeBuildConfigurations::default();
    }
    let xcodeproj_dir =
        if container_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
            container_path.parent().unwrap_or(container_path)
        } else {
            container_path
        };
    if is_pods_xcodeproj(xcodeproj_dir) {
        return SchemeBuildConfigurations::default();
    }
    let scheme_file = xcodeproj_dir
        .join("xcshareddata/xcschemes")
        .join(format!("{trimmed}.xcscheme"));
    fs::read_to_string(scheme_file)
        .map(|raw| parse_xcscheme_configurations(&raw))
        .unwrap_or_default()
}

/// Resolve the default build configuration for `container_path` (`.xcodeproj`, `.xcworkspace`, or
/// `project.pbxproj`) and optional `scheme`:
/// 1. Matching `.xcscheme` action `buildConfiguration` (`ArchiveAction` when `for_archive`,
///    `TestAction` when `for_test`, else `LaunchAction`, with cross-action fallback).
/// 2. Fallback to `defaultConfigurationName` in the target/workspace's `project.pbxproj`.
pub fn resolve_scheme_default_configuration(
    container_path: &Path,
    scheme: Option<&str>,
    for_test: bool,
    for_archive: bool,
    confine_root: Option<&Path>,
) -> Option<String> {
    if let Some(s) = scheme.map(str::trim).filter(|s| !s.is_empty()) {
        let cfgs = resolve_scheme_build_configurations(container_path, s, confine_root);
        let picked = if for_archive {
            cfgs.archive.or(cfgs.launch)
        } else if for_test {
            cfgs.test.or(cfgs.launch)
        } else {
            cfgs.launch.or(cfgs.test)
        };
        if picked.is_some() {
            return picked;
        }
    }

    let ext = container_path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    if ext.as_deref() == Some("xcworkspace") {
        let ws = match confine_root {
            Some(root) => parse_xcworkspace_confined(container_path, root).ok(),
            None => parse_xcworkspace(container_path).ok(),
        };
        if let Some(ws) = ws {
            if let Some(s) = scheme.map(str::trim).filter(|s| !s.is_empty())
                && let Some(res) = resolve_workspace_scheme(&ws, s)
                && let Some(ref primary_xp) = res.primary_xcodeproj
                && !is_pods_xcodeproj(primary_xp)
                && let Ok(raw) = fs::read_to_string(primary_xp.join("project.pbxproj"))
                && let Some(def) = parse_pbxproj_default_configuration_name(&raw)
            {
                return Some(def);
            }
            for proj in &ws.projects {
                if is_pods_xcodeproj(proj) {
                    continue;
                }
                if let Ok(raw) = fs::read_to_string(proj.join("project.pbxproj"))
                    && let Some(def) = parse_pbxproj_default_configuration_name(&raw)
                {
                    return Some(def);
                }
            }
        }
        return None;
    }

    let pbx_path = if container_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj")
    {
        container_path.to_path_buf()
    } else {
        if is_pods_xcodeproj(container_path) {
            return None;
        }
        container_path.join("project.pbxproj")
    };
    fs::read_to_string(pbx_path)
        .ok()
        .and_then(|raw| parse_pbxproj_default_configuration_name(&raw))
}

/// Classify a parsed `.xcscheme` into `(is_primary_app, is_extension)`, matching
/// `project_detect.rs` rules: app extension schemes list an `.appex` target in
/// `<BuildActionEntries>` (with `buildForRunning="YES"` or first entry) even when `<LaunchAction>`
/// points to the host `.app`.
pub fn classify_xcscheme_product(parsed: &ParsedXcscheme) -> (bool, bool) {
    let primary = select_primary_buildable(parsed);
    let has_running_appex = parsed.build_entries.iter().any(|e| {
        e.build_for_running
            && e.buildable
                .buildable_name
                .to_ascii_lowercase()
                .ends_with(".appex")
    });
    let first_entry_is_appex = parsed.build_entries.first().is_some_and(|e| {
        e.buildable
            .buildable_name
            .to_ascii_lowercase()
            .ends_with(".appex")
    });
    let primary_is_appex =
        primary.is_some_and(|b| b.buildable_name.to_ascii_lowercase().ends_with(".appex"));
    let is_extension = has_running_appex || first_entry_is_appex || primary_is_appex;

    let launch_is_app = parsed
        .launch_runnable
        .as_ref()
        .is_some_and(|b| b.buildable_name.to_ascii_lowercase().ends_with(".app"));
    let has_running_app = parsed.build_entries.iter().any(|e| {
        e.build_for_running
            && e.buildable
                .buildable_name
                .to_ascii_lowercase()
                .ends_with(".app")
    });
    let primary_is_app =
        primary.is_some_and(|b| b.buildable_name.to_ascii_lowercase().ends_with(".app"));

    let is_primary_app = if is_extension {
        false
    } else if parsed.build_entries.is_empty() {
        launch_is_app
    } else {
        has_running_app && (launch_is_app || primary_is_app)
    };
    (is_primary_app, is_extension)
}

/// Resolve `scheme` inside an `.xcworkspace` — checking `<Workspace>.xcworkspace/xcshareddata/xcschemes/`
/// first, then `<Member>.xcodeproj/xcshareddata/xcschemes/` in workspace declaration order.
pub fn resolve_workspace_scheme(
    ws: &ParsedXcWorkspace,
    scheme: &str,
) -> Option<ResolvedWorkspaceScheme> {
    let trimmed = scheme.trim();
    if trimmed.is_empty() {
        return None;
    }
    let fname = format!("{trimmed}.xcscheme");
    let mut candidates: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(1 + ws.projects.len());
    candidates.push((
        ws.workspace_dir.clone(),
        ws.workspace_dir.join("xcshareddata/xcschemes").join(&fname),
    ));
    for proj in &ws.projects {
        if is_pods_xcodeproj(proj) {
            continue;
        }
        candidates.push((
            proj.clone(),
            proj.join("xcshareddata/xcschemes").join(&fname),
        ));
    }

    for (owner_container, scheme_file) in candidates {
        let Ok(raw) = fs::read_to_string(&scheme_file) else {
            continue;
        };
        let parsed = parse_xcscheme_xml(&raw);
        let primary = select_primary_buildable(&parsed);
        let primary_blueprint_name = primary.map(|b| b.blueprint_name.clone());
        let primary_xcodeproj = primary
            .and_then(|b| {
                match_referenced_container_to_workspace_project(
                    &b.referenced_container,
                    &owner_container,
                    ws,
                )
            })
            .or_else(|| {
                (owner_container.extension().and_then(|s| s.to_str()) == Some("xcodeproj"))
                    .then_some(owner_container)
            });
        return Some(ResolvedWorkspaceScheme {
            scheme_name: trimmed.to_string(),
            scheme_file,
            primary_blueprint_name,
            primary_xcodeproj,
            testable_names: collect_non_skipped_testables(&parsed),
        });
    }
    None
}

fn workspace_member_projects_for_discovery(src_dir: &Path, ws_path: &Path) -> Vec<PathBuf> {
    let mut members: Vec<PathBuf> = Vec::new();
    let parsed_opt = parse_xcworkspace_confined(ws_path, src_dir)
        .or_else(|_| parse_xcworkspace(ws_path))
        .ok();
    if let Some(ws) = parsed_opt {
        for p in ws.projects {
            if !is_pods_xcodeproj(&p) && !members.contains(&p) {
                members.push(p);
            }
        }
    }
    if let Some(parent) = ws_path.parent()
        && let Ok(entries) = fs::read_dir(parent)
    {
        let mut sibs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|s| s.to_str()) == Some("xcodeproj") && !is_pods_xcodeproj(p)
            })
            .collect();
        sibs.sort();
        for s in sibs {
            if !members.contains(&s) {
                members.push(s);
            }
        }
    }
    members
}

fn normalize_alnum(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn split_scheme_tokens(s: &str) -> Vec<String> {
    let mut raw = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = s.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                raw.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            continue;
        }
        let split_camel = idx > 0
            && !cur.is_empty()
            && ch.is_ascii_uppercase()
            && (chars[idx - 1].is_ascii_lowercase()
                || (chars[idx - 1].is_ascii_uppercase()
                    && chars.get(idx + 1).is_some_and(|n| n.is_ascii_lowercase())));
        if split_camel {
            raw.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        raw.push(cur.to_ascii_lowercase());
    }
    let mut merged = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if i + 1 < raw.len() {
            let joined = match (raw[i].as_str(), raw[i + 1].as_str()) {
                ("i", "os") => Some("ios"),
                ("mac", "os") => Some("macos"),
                ("tv", "os") => Some("tvos"),
                ("watch", "os") => Some("watchos"),
                ("vision", "os") => Some("visionos"),
                ("xr", "os") => Some("xros"),
                ("i", "phone") => Some("iphone"),
                ("i", "pad") => Some("ipad"),
                _ => None,
            };
            if let Some(j) = joined {
                merged.push(j.to_string());
                i += 2;
                continue;
            }
        }
        merged.push(raw[i].clone());
        i += 1;
    }
    merged
}

fn has_any_token(tokens: &[String], targets: &[&str]) -> bool {
    tokens.iter().any(|t| targets.contains(&t.as_str()))
}

fn strip_platform_and_config_tokens(name: &str) -> String {
    const STRIP: [&str; 12] = [
        "ios", "iphone", "ipad", "macos", "mac", "osx", "tvos", "watchos", "watch", "visionos",
        "debug", "release",
    ];
    split_scheme_tokens(name)
        .into_iter()
        .filter(|t| !STRIP.contains(&t.as_str()))
        .collect::<Vec<_>>()
        .join("")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemePlatformCue {
    Ios,
    MacOs,
    TvOs,
    WatchOs,
    VisionOs,
}

impl SchemePlatformCue {
    fn from_apple_platform(p: ApplePlatform) -> Self {
        match p {
            ApplePlatform::Ios | ApplePlatform::IosSimulator => Self::Ios,
            ApplePlatform::MacOs => Self::MacOs,
            ApplePlatform::TvOs => Self::TvOs,
            ApplePlatform::WatchOs => Self::WatchOs,
            ApplePlatform::VisionOs => Self::VisionOs,
        }
    }
}

fn detect_scheme_platform_cue(
    name: &str,
    primary_blueprint: Option<&str>,
) -> Option<SchemePlatformCue> {
    let mut tokens = split_scheme_tokens(name);
    if let Some(bp) = primary_blueprint {
        tokens.extend(split_scheme_tokens(bp));
    }
    if has_any_token(&tokens, &["watch", "watchos", "watchapp", "watchkit"]) {
        return Some(SchemePlatformCue::WatchOs);
    }
    if has_any_token(&tokens, &["tvos", "appletv"]) {
        return Some(SchemePlatformCue::TvOs);
    }
    if has_any_token(&tokens, &["visionos", "xros"]) {
        return Some(SchemePlatformCue::VisionOs);
    }
    if has_any_token(&tokens, &["macos", "mac", "osx"]) {
        return Some(SchemePlatformCue::MacOs);
    }
    if has_any_token(&tokens, &["ios", "iphone", "ipad"]) {
        return Some(SchemePlatformCue::Ios);
    }
    None
}

fn is_non_app_scheme_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    let tokens = split_scheme_tokens(name);
    low.contains("test")
        || low.contains("widget")
        || low.contains("extension")
        || low == "pods"
        || low.starts_with("pods-")
        || has_any_token(
            &tokens,
            &[
                "framework",
                "library",
                "package",
                "watch",
                "watchos",
                "watchapp",
                "stickers",
                "nse",
            ],
        )
}

fn score_discovered_app_scheme(
    name: &str,
    primary_blueprint: Option<&str>,
    primary_buildable_name: Option<&str>,
    container_stem: &str,
    platform: Option<ApplePlatform>,
) -> i32 {
    let mut score = 0i32;
    let stem_norm = normalize_alnum(container_stem);
    let name_norm = normalize_alnum(name);
    let stripped_norm = strip_platform_and_config_tokens(name);
    let name_tokens = split_scheme_tokens(name);

    if let Some(target_plat) = platform {
        let want = SchemePlatformCue::from_apple_platform(target_plat);
        if let Some(cue) = detect_scheme_platform_cue(name, primary_blueprint) {
            if cue == want {
                score += 60;
            } else {
                score -= 120;
            }
        }
    }

    if !stem_norm.is_empty() {
        if name.eq_ignore_ascii_case(container_stem) {
            score += 100;
        } else if name_norm == stem_norm {
            score += 95;
        } else if stripped_norm == stem_norm {
            score += 90;
        } else if name_norm.starts_with(&stem_norm) {
            score += 40;
        } else if let Some(bname) = primary_buildable_name {
            let bstem = bname.strip_suffix(".app").unwrap_or(bname);
            let bnorm = normalize_alnum(bstem);
            if bnorm == stem_norm {
                score += 70;
            } else if bnorm.starts_with(&stem_norm) {
                score += 20;
            }
        }
    }

    const NON_PRIMARY_CHANNELS: [&str; 9] = [
        "beta",
        "staging",
        "enterprise",
        "alpha",
        "experimental",
        "nightly",
        "canary",
        "preview",
        "rtl",
    ];
    if has_any_token(&name_tokens, &NON_PRIMARY_CHANNELS) {
        score -= 30;
    }
    const HELPER_APPS: [&str; 7] = [
        "launcher",
        "helper",
        "installer",
        "updater",
        "daemon",
        "agent",
        "service",
    ];
    if has_any_token(&name_tokens, &HELPER_APPS) {
        score -= 40;
    }
    if is_non_app_scheme_name(name) {
        score -= 80;
    }
    if name_tokens.last().is_some_and(|t| t == "debug") {
        score += 20;
    } else if name_tokens.last().is_some_and(|t| t == "release") {
        score -= 10;
    }
    score
}

fn collect_shared_schemes_split(
    src_dir: &Path,
    container_args: &[String],
    platform: Option<ApplePlatform>,
) -> (Vec<String>, Vec<String>, Vec<PathBuf>) {
    let mut scheme_dirs: Vec<PathBuf> = Vec::new();
    let mut ws_members: Vec<PathBuf> = Vec::new();
    let mut container_stem = String::new();

    if container_args.len() == 2 {
        let container_path = src_dir.join(&container_args[1]);
        if !is_pods_xcodeproj(&container_path) {
            container_stem = container_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            scheme_dirs.push(container_path.join("xcshareddata").join("xcschemes"));
            if container_args[0] == "-workspace" {
                ws_members = workspace_member_projects_for_discovery(src_dir, &container_path);
                for p in &ws_members {
                    scheme_dirs.push(p.join("xcshareddata").join("xcschemes"));
                }
            }
        }
    }

    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut app_scored: Vec<(i32, String)> = Vec::new();
    let mut other_non_ext: Vec<String> = Vec::new();
    let mut other_ext: Vec<String> = Vec::new();
    for sdir in scheme_dirs {
        let Ok(entries) = fs::read_dir(&sdir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
        for p in files {
            if p.extension().and_then(|s| s.to_str()) != Some("xcscheme") {
                continue;
            }
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let s = stem.to_string();
            if !seen.insert(s.clone()) {
                continue;
            }
            let (is_app, is_ext, bp, bname) = fs::read_to_string(&p)
                .ok()
                .map(|raw| {
                    let parsed = parse_xcscheme_xml(&raw);
                    let (is_app, is_ext) = classify_xcscheme_product(&parsed);
                    let primary = select_primary_buildable(&parsed);
                    (
                        is_app,
                        is_ext,
                        primary
                            .map(|b| b.blueprint_name.clone())
                            .filter(|v| !v.is_empty()),
                        primary
                            .map(|b| b.buildable_name.clone())
                            .filter(|v| !v.is_empty()),
                    )
                })
                .unwrap_or((false, false, None, None));
            if is_app {
                let score = score_discovered_app_scheme(
                    &s,
                    bp.as_deref(),
                    bname.as_deref(),
                    &container_stem,
                    platform,
                );
                app_scored.push((score, s));
            } else if is_ext {
                other_ext.push(s);
            } else {
                other_non_ext.push(s);
            }
        }
    }
    app_scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let app_schemes = app_scored.into_iter().map(|(_, s)| s).collect();
    other_non_ext.sort();
    other_ext.sort();
    other_non_ext.extend(other_ext);
    (app_schemes, other_non_ext, ws_members)
}

/// Discover only shared `.xcscheme` files whose primary buildable is a runnable `.app` bundle
/// (excluding `.appex` extension schemes and `Pods.xcodeproj`), ranked by stem/platform score.
pub fn discover_shared_app_schemes_in_container_for_platform(
    src_dir: &Path,
    container_args: &[String],
    platform: Option<ApplePlatform>,
) -> Vec<String> {
    collect_shared_schemes_split(src_dir, container_args, platform).0
}

/// Discover only shared `.xcscheme` files whose primary buildable is an `.app` bundle.
/// Used when auto-inferring a default application scheme so sole test/extension schemes are never
/// mistakenly selected as the build/archive scheme.
pub fn discover_shared_app_schemes_in_container(
    src_dir: &Path,
    container_args: &[String],
) -> Vec<String> {
    discover_shared_app_schemes_in_container_for_platform(src_dir, container_args, None)
}

/// Platform-aware variant of [`discover_shared_schemes_in_container`].
pub fn discover_shared_schemes_in_container_for_platform(
    src_dir: &Path,
    container_args: &[String],
    platform: Option<ApplePlatform>,
) -> Vec<String> {
    let (mut app_schemes, other_schemes, ws_members) =
        collect_shared_schemes_split(src_dir, container_args, platform);
    if !app_schemes.is_empty() || !other_schemes.is_empty() {
        app_schemes.extend(other_schemes);
        return app_schemes;
    }

    // Fallback 2: parse application PBXNativeTarget names straight from `project.pbxproj` (< 1 ms, zero network!)
    let mut pbx_paths = Vec::new();
    let mut container_stem = String::new();
    if container_args.len() == 2 && container_args[0] == "-project" {
        let proj = src_dir.join(&container_args[1]);
        if !is_pods_xcodeproj(&proj) {
            container_stem = proj
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            pbx_paths.push(proj.join("project.pbxproj"));
        }
    } else if container_args.len() == 2 && container_args[0] == "-workspace" {
        let ws = src_dir.join(&container_args[1]);
        container_stem = ws
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        for m in &ws_members {
            if !is_pods_xcodeproj(m) {
                pbx_paths.push(m.join("project.pbxproj"));
            }
        }
    }
    let mut schemes = Vec::new();
    for pbx in pbx_paths {
        if let Ok(txt) = fs::read_to_string(&pbx) {
            for block in txt.split("isa = PBXNativeTarget;").skip(1) {
                let body = extract_pbx_block_body(block);
                let mut is_app = false;
                let mut target_name: Option<String> = None;
                for stmt in body.split(';') {
                    let t = stmt.trim();
                    if let Some(rhs) = t.strip_prefix("productType =") {
                        if clean_pbx_scalar_value(rhs).as_deref()
                            == Some("com.apple.product-type.application")
                        {
                            is_app = true;
                        }
                    } else if target_name.is_none()
                        && let Some(rhs) = t.strip_prefix("name =")
                    {
                        target_name = clean_pbx_scalar_value(rhs);
                    }
                }
                if is_app
                    && let Some(n) = target_name
                    && !schemes.contains(&n)
                {
                    schemes.push(n);
                }
            }
        }
    }
    let mut scored: Vec<(i32, String)> = schemes
        .into_iter()
        .map(|s| {
            let sc = score_discovered_app_scheme(&s, Some(&s), None, &container_stem, platform);
            (sc, s)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, s)| s).collect()
}

/// Fast on-disk scheme discovery for a workspace or project (`-workspace`/`-project` container args).
///
/// Reads shared `xcshareddata/xcschemes/*.xcscheme` files across `<Foo>.xcworkspace` and all member
/// `<Member>.xcodeproj` projects (preferring schemes whose parsed XML resolves to a primary `.app`
/// target ahead of framework/extension/helper schemes, ranked by container stem and naming score),
/// and falls back to reading application `PBXNativeTarget` names from `project.pbxproj`.
pub fn discover_shared_schemes_in_container(
    src_dir: &Path,
    container_args: &[String],
) -> Vec<String> {
    discover_shared_schemes_in_container_for_platform(src_dir, container_args, None)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod wave7_xcscheme_tests {
    use super::*;

    #[test]
    fn parses_custom_build_configurations_from_xcscheme_and_pbxproj_default() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <TestAction buildConfiguration = "DevDebug" shouldUseLaunchSchemeArgsEnv = "YES">
   </TestAction>
   <LaunchAction buildConfiguration = "Staging">
      <BuildableProductRunnable>
         <BuildableReference BuildableName = "Demo.app" BlueprintName = "Demo" ReferencedContainer = "container:Demo.xcodeproj" />
      </BuildableProductRunnable>
   </LaunchAction>
   <ProfileAction buildConfiguration = "StagingProfile" />
   <AnalyzeAction buildConfiguration = "DevDebug" />
   <ArchiveAction buildConfiguration = "ProdRelease" revealArchiveInOrganizer = "YES" />
</Scheme>"#;
        let parsed = parse_xcscheme_xml(xml);
        assert_eq!(parsed.launch_configuration.as_deref(), Some("Staging"));
        assert_eq!(parsed.test_configuration.as_deref(), Some("DevDebug"));
        assert_eq!(parsed.archive_configuration.as_deref(), Some("ProdRelease"));
        assert_eq!(
            parsed.profile_configuration.as_deref(),
            Some("StagingProfile")
        );
        assert_eq!(parsed.analyze_configuration.as_deref(), Some("DevDebug"));

        let cfgs = parse_xcscheme_configurations(xml);
        assert_eq!(cfgs, parsed.build_configurations());

        let td = tempfile::tempdir().unwrap();
        let proj = td.path().join("Demo.xcodeproj");
        fs::create_dir_all(proj.join("xcshareddata/xcschemes")).unwrap();
        fs::write(proj.join("xcshareddata/xcschemes/Demo.xcscheme"), xml).unwrap();
        fs::write(
            proj.join("project.pbxproj"),
            r#"// !$*UTF8*$!
{
  objects = {
    T_CL = { isa = XCConfigurationList; buildConfigurations = (C1); defaultConfigurationName = TargetOnly; };
    P_CL = { isa = XCConfigurationList; buildConfigurations = (C1, C2); defaultConfigurationName = "CustomDefault"; };
    PROJ = { isa = PBXProject; buildConfigurationList = P_CL /* Build configuration list for PBXProject */; targets = (); };
  };
}
"#,
        )
        .unwrap();

        assert_eq!(
            resolve_scheme_default_configuration(&proj, Some("Demo"), false, false, None)
                .as_deref(),
            Some("Staging")
        );
        assert_eq!(
            resolve_scheme_default_configuration(&proj, Some("Demo"), true, false, None).as_deref(),
            Some("DevDebug")
        );
        assert_eq!(
            resolve_scheme_default_configuration(&proj, Some("Demo"), false, true, None).as_deref(),
            Some("ProdRelease")
        );
        assert_eq!(
            resolve_scheme_default_configuration(&proj, Some("Missing"), false, false, None)
                .as_deref(),
            Some("CustomDefault")
        );
        assert_eq!(
            resolve_scheme_default_configuration(&proj, None, false, false, None).as_deref(),
            Some("CustomDefault")
        );
    }

    #[test]
    fn deprioritizes_appex_excludes_pods_and_scores_stem_and_platform() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let proj = root.join("NetNewsWire.xcodeproj");
        let sdir = proj.join("xcshareddata/xcschemes");
        fs::create_dir_all(&sdir).unwrap();
        fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();

        let app_xml = |bp: &str, app: &str| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries>
    <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
      <BuildableReference BlueprintName="{bp}" BuildableName="{app}" ReferencedContainer="container:NetNewsWire.xcodeproj" />
    </BuildActionEntry>
  </BuildActionEntries></BuildAction>
  <LaunchAction buildConfiguration="Debug"><BuildableProductRunnable>
    <BuildableReference BlueprintName="{bp}" BuildableName="{app}" ReferencedContainer="container:NetNewsWire.xcodeproj" />
  </BuildableProductRunnable></LaunchAction>
</Scheme>"#
            )
        };
        let ext_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries>
    <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
      <BuildableReference BlueprintName="AAAWidgetExtension" BuildableName="AAAWidgetExtension.appex" ReferencedContainer="container:NetNewsWire.xcodeproj" />
    </BuildActionEntry>
    <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
      <BuildableReference BlueprintName="NetNewsWire-iOS" BuildableName="NetNewsWire.app" ReferencedContainer="container:NetNewsWire.xcodeproj" />
    </BuildActionEntry>
  </BuildActionEntries></BuildAction>
  <LaunchAction buildConfiguration="Debug"><BuildableProductRunnable>
    <BuildableReference BlueprintName="NetNewsWire-iOS" BuildableName="NetNewsWire.app" ReferencedContainer="container:NetNewsWire.xcodeproj" />
  </BuildableProductRunnable></LaunchAction>
</Scheme>"#;

        fs::write(sdir.join("AAAWidgetExtension.xcscheme"), ext_xml).unwrap();
        fs::write(
            sdir.join("NetNewsWire-Beta.xcscheme"),
            app_xml("NetNewsWire-iOS", "NetNewsWire.app"),
        )
        .unwrap();
        fs::write(
            sdir.join("NetNewsWire-macOS.xcscheme"),
            app_xml("NetNewsWire-macOS", "NetNewsWire.app"),
        )
        .unwrap();
        fs::write(
            sdir.join("NetNewsWire-iOS.xcscheme"),
            app_xml("NetNewsWire-iOS", "NetNewsWire.app"),
        )
        .unwrap();

        let args = vec!["-project".to_string(), "NetNewsWire.xcodeproj".to_string()];
        let ios_apps = discover_shared_app_schemes_in_container_for_platform(
            root,
            &args,
            Some(ApplePlatform::IosSimulator),
        );
        assert_eq!(
            ios_apps.first().map(String::as_str),
            Some("NetNewsWire-iOS")
        );
        assert!(
            !ios_apps.contains(&"AAAWidgetExtension".to_string()),
            ".appex scheme must NOT be classified as a primary .app scheme: {ios_apps:?}"
        );

        let mac_apps = discover_shared_app_schemes_in_container_for_platform(
            root,
            &args,
            Some(ApplePlatform::MacOs),
        );
        assert_eq!(
            mac_apps.first().map(String::as_str),
            Some("NetNewsWire-macOS")
        );

        let all = discover_shared_schemes_in_container_for_platform(
            root,
            &args,
            Some(ApplePlatform::IosSimulator),
        );
        assert_eq!(all.first().map(String::as_str), Some("NetNewsWire-iOS"));
        assert_eq!(all.last().map(String::as_str), Some("AAAWidgetExtension"));

        // Pods.xcodeproj must be excluded even when passed directly or inside a workspace.
        let pods = root.join("Pods/Pods.xcodeproj");
        fs::create_dir_all(pods.join("xcshareddata/xcschemes")).unwrap();
        fs::write(
            pods.join("xcshareddata/xcschemes/PodsApp.xcscheme"),
            app_xml("PodsApp", "PodsApp.app"),
        )
        .unwrap();
        let pods_args = vec!["-project".to_string(), "Pods/Pods.xcodeproj".to_string()];
        assert!(discover_shared_schemes_in_container(root, &pods_args).is_empty());
        assert!(discover_shared_app_schemes_in_container(root, &pods_args).is_empty());
    }
}
