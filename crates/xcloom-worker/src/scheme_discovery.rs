//! Xcode container & scheme discovery backed by the unified `xcloom_direct::xcscheme` parser
//! and aligned with `project_detect.rs` `.appex` deprioritization, stem/platform scoring,
//! `Pods.xcodeproj` exclusion, and custom `buildConfiguration` extraction.

use crate::*;
use anyhow::{bail, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_safe::read_bounded_regular_bytes;
use xcloom_direct::discover_spm_executable_product;
use xcloom_direct::xcscheme::{
    parse_xcscheme_xml, read_scheme_file, select_primary_buildable, strip_xml_comments,
};
use xcloom_direct::xcworkspace::parse_xcworkspace_confined;

/// Build configurations declared in an `.xcscheme` action or `project.pbxproj`
/// (`XCConfigurationList.defaultConfigurationName`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredSchemeConfig {
    pub launch: Option<String>,
    pub test: Option<String>,
    pub archive: Option<String>,
    pub profile: Option<String>,
    pub analyze: Option<String>,
    pub pbxproj_default: Option<String>,
}

impl DiscoveredSchemeConfig {
    /// Resolve the preferred build configuration name for an XCLoom build `mode`
    /// (`"build"`, `"run"`, `"dev"`, `"test"`, `"archive"`, `"testflight"`, `"profile"`, `"analyze"`).
    pub fn for_mode(&self, mode: &str) -> Option<&str> {
        fn pick(opt: &Option<String>) -> Option<&str> {
            opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
        }
        match mode.trim().to_ascii_lowercase().as_str() {
            "archive" | "testflight" => pick(&self.archive)
                .or_else(|| pick(&self.profile))
                .or_else(|| pick(&self.pbxproj_default))
                .or_else(|| pick(&self.launch)),
            "test" => pick(&self.test)
                .or_else(|| pick(&self.launch))
                .or_else(|| pick(&self.pbxproj_default)),
            "profile" => pick(&self.profile)
                .or_else(|| pick(&self.archive))
                .or_else(|| pick(&self.launch))
                .or_else(|| pick(&self.pbxproj_default)),
            "analyze" => pick(&self.analyze)
                .or_else(|| pick(&self.launch))
                .or_else(|| pick(&self.pbxproj_default)),
            _ => pick(&self.launch)
                .or_else(|| pick(&self.pbxproj_default))
                .or_else(|| pick(&self.archive)),
        }
    }
    /// Select the discovered configuration for `mode` when no explicit `--configuration` or
    /// `.xcloom.json` configuration was supplied. Avoids overriding `mode`'s standard `Debug` /
    /// `Release` default when the configuration comes only from
    /// `XCConfigurationList.defaultConfigurationName` or a cross-action fallback (such as
    /// `ArchiveAction` on a library scheme during `build`), while preserving custom
    /// configurations such as `Debug-QA` and explicit same-action `.xcscheme` configurations.
    pub fn select_for_local_mode(&self, mode: &str) -> Option<&str> {
        fn pick(opt: &Option<String>) -> Option<&str> {
            opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
        }
        let from_action = match mode.trim().to_ascii_lowercase().as_str() {
            "archive" | "testflight" => pick(&self.archive).or_else(|| pick(&self.profile)),
            "test" => pick(&self.test).or_else(|| pick(&self.launch)),
            "profile" => pick(&self.profile)
                .or_else(|| pick(&self.archive))
                .or_else(|| pick(&self.launch)),
            "analyze" => pick(&self.analyze).or_else(|| pick(&self.launch)),
            _ => pick(&self.launch),
        };
        if let Some(cfg) = from_action {
            return Some(cfg);
        }
        self.for_mode(mode)
            .filter(|c| !c.eq_ignore_ascii_case("Debug") && !c.eq_ignore_ascii_case("Release"))
    }
}

/// Discovered Xcode container, scheme, and extracted custom build configurations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredXcodeTarget {
    pub container_args: Vec<String>,
    pub scheme: String,
    pub build_configuration: DiscoveredSchemeConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SchemeCandidate {
    name: String,
    has_xml: bool,
    is_primary_app: bool,
    is_extension: bool,
    primary_blueprint: Option<String>,
    primary_buildable_name: Option<String>,
    build_configuration: DiscoveredSchemeConfig,
}

impl SchemeCandidate {
    fn from_name(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    fn from_pbxproj_app_target(name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            primary_blueprint: Some(name.clone()),
            primary_buildable_name: Some(format!("{name}.app")),
            name,
            has_xml: false,
            is_primary_app: true,
            is_extension: false,
            build_configuration: DiscoveredSchemeConfig::default(),
        }
    }
}

pub fn bundle_info_plist_path(app_p: &Path) -> PathBuf {
    let ios_plist = app_p.join("Info.plist");
    if ios_plist.is_file() {
        return ios_plist;
    }
    let mac_plist = app_p.join("Contents").join("Info.plist");
    if mac_plist.is_file() {
        return mac_plist;
    }
    ios_plist
}

/// Bundle IDs, `DEVELOPMENT_TEAM`, and per-bundle-ID target entitlements inferred from an
/// Xcode workspace, `.xcodeproj`, or `project.yml` without invoking `xcodebuild`.
#[derive(Debug, Default, Clone)]
pub struct HeadlessProjectSigningInfo {
    pub bundle_ids: Vec<String>,
    pub dev_team: Option<String>,
    pub entitlements_by_bundle_id: std::collections::BTreeMap<String, plist::Dictionary>,
}

fn load_target_entitlements(
    target: &xcloom_direct::ResolvedPbxTarget,
) -> Option<plist::Dictionary> {
    if let Some(ref inline) = target.inline_entitlements
        && !inline.is_empty()
    {
        return Some(inline.clone());
    }
    let path = target.code_sign_entitlements.as_deref()?;
    xcloom_sign::load_entitlements_plist_file(path)
        .ok()
        .filter(|d| !d.is_empty())
}

pub fn infer_headless_project_signing_info(
    src_dir: &Path,
    scheme: &str,
    cfg_name: &str,
    platform: ApplePlatform,
) -> HeadlessProjectSigningInfo {
    let Ok((kind, proj_path)) =
        xcloom_direct::detect_project_kind(src_dir, xcloom_direct::LinuxProjectKind::Auto)
    else {
        return HeadlessProjectSigningInfo::default();
    };
    let parsed = match kind {
        xcloom_direct::LinuxProjectKind::XcWorkspace => {
            let scheme_opt = (!scheme.trim().is_empty()).then_some(scheme.trim());
            xcloom_direct::parse_xcworkspace_project_for_platform(
                &proj_path,
                Some(src_dir),
                scheme_opt,
                cfg_name,
                platform,
                None,
            )
            .ok()
            .map(|ws| ws.merged_project)
        }
        xcloom_direct::LinuxProjectKind::XcodeProj => {
            xcloom_direct::PbxProject::parse_xcodeproj_for_platform(
                &proj_path, cfg_name, platform, None,
            )
            .ok()
        }
        xcloom_direct::LinuxProjectKind::XcodeGen => {
            xcloom_direct::parse_xcodegen_file(&proj_path, cfg_name, None).ok()
        }
        _ => None,
    };
    let Some(proj) = parsed else {
        return HeadlessProjectSigningInfo::default();
    };
    let hint = (!scheme.trim().is_empty()).then_some(scheme.trim());
    let Ok(app_target) = proj.select_application_target(hint) else {
        return HeadlessProjectSigningInfo::default();
    };
    let mut info = HeadlessProjectSigningInfo::default();
    let root_bid = app_target.bundle_id.trim();
    if !root_bid.is_empty() {
        info.bundle_ids.push(root_bid.to_string());
        if let Some(ent) = load_target_entitlements(app_target) {
            info.entitlements_by_bundle_id
                .insert(root_bid.to_string(), ent);
        }
    }
    if let Ok(order) = proj.topological_build_order(&app_target.id) {
        for t in order {
            if t.id != app_target.id
                && (t.is_app_extension() || t.is_watch_app() || t.is_app_clip())
                && !t.bundle_id.trim().is_empty()
            {
                let bid = t.bundle_id.trim().to_string();
                if !info.bundle_ids.contains(&bid) {
                    info.bundle_ids.push(bid.clone());
                }
                if let Some(ent) = load_target_entitlements(t) {
                    info.entitlements_by_bundle_id.insert(bid, ent);
                }
            }
        }
    }
    info.dev_team = app_target
        .build_settings
        .get("DEVELOPMENT_TEAM")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    info
}

pub fn infer_headless_project_bundle_ids_and_team(
    src_dir: &Path,
    scheme: &str,
    cfg_name: &str,
    platform: ApplePlatform,
) -> (Vec<String>, Option<String>) {
    let info = infer_headless_project_signing_info(src_dir, scheme, cfg_name, platform);
    (info.bundle_ids, info.dev_team)
}

fn is_pods_xcodeproj_path(p: &Path) -> bool {
    if p.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|st| st.eq_ignore_ascii_case("Pods"))
    {
        return true;
    }
    p.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("Pods"))
    })
}

fn extract_xml_tag_attr(xml_no_comments: &str, tag_name: &str, attr_name: &str) -> Option<String> {
    let lower = xml_no_comments.to_ascii_lowercase();
    let needle = format!("<{}", tag_name.to_ascii_lowercase());
    let attr_lower = attr_name.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(&needle) {
        let start = pos + rel;
        let after_tag = start + needle.len();
        let boundary_ok = lower
            .as_bytes()
            .get(after_tag)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/');
        if !boundary_ok {
            pos = after_tag;
            continue;
        }
        let end_rel = lower[after_tag..].find('>')?;
        let tag_body = &xml_no_comments[after_tag..after_tag + end_rel];
        let tag_body_low = &lower[after_tag..after_tag + end_rel];
        let mut attr_pos = 0usize;
        while let Some(arel) = tag_body_low[attr_pos..].find(&attr_lower) {
            let astart = attr_pos + arel;
            let pre_ok = astart == 0
                || tag_body_low
                    .as_bytes()
                    .get(astart - 1)
                    .is_some_and(|b| b.is_ascii_whitespace());
            let mut cursor = astart + attr_lower.len();
            if !pre_ok {
                attr_pos = cursor;
                continue;
            }
            let bytes = tag_body.as_bytes();
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'=') {
                attr_pos = cursor;
                continue;
            }
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            let Some(&quote) = bytes.get(cursor) else {
                break;
            };
            if quote != b'"' && quote != b'\'' {
                attr_pos = cursor;
                continue;
            }
            let val_start = cursor + 1;
            if let Some(val_end_rel) = tag_body[val_start..].find(quote as char) {
                let val = tag_body[val_start..val_start + val_end_rel].trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
            break;
        }
        pos = after_tag + end_rel + 1;
    }
    None
}

/// Extract custom `buildConfiguration` attributes from an `.xcscheme` XML document
/// (`LaunchAction`, `TestAction`, `ArchiveAction`, `ProfileAction`, `AnalyzeAction`).
pub fn parse_xcscheme_build_configurations(raw_xml: &str) -> DiscoveredSchemeConfig {
    let cleaned = strip_xml_comments(raw_xml);
    DiscoveredSchemeConfig {
        launch: extract_xml_tag_attr(&cleaned, "LaunchAction", "buildConfiguration"),
        test: extract_xml_tag_attr(&cleaned, "TestAction", "buildConfiguration"),
        archive: extract_xml_tag_attr(&cleaned, "ArchiveAction", "buildConfiguration"),
        profile: extract_xml_tag_attr(&cleaned, "ProfileAction", "buildConfiguration"),
        analyze: extract_xml_tag_attr(&cleaned, "AnalyzeAction", "buildConfiguration"),
        pbxproj_default: None,
    }
}

fn extract_pbx_object_body(rest: &str) -> &str {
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

fn parse_pbx_stmt_value(body: &str, key: &str) -> Option<String> {
    let prefix = format!("{key} =");
    for stmt in body.split(';') {
        let t = stmt.trim();
        if let Some(rhs) = t.strip_prefix(&prefix) {
            let trimmed = rhs.trim();
            // Strip inline `/* comment */` suffix when present (e.g. `1234ABCD /* Build configuration list */`).
            let before_comment = trimmed
                .split("/*")
                .next()
                .unwrap_or(trimmed)
                .trim()
                .trim_matches('"')
                .trim();
            if !before_comment.is_empty() {
                return Some(before_comment.to_string());
            }
        }
    }
    None
}

/// Extract `defaultConfigurationName` from `project.pbxproj`, preferring the `PBXProject`'s own
/// `XCConfigurationList` when resolvable, else the first non-empty `XCConfigurationList` default.
pub fn parse_pbxproj_default_configuration_name(pbxproj: &str) -> Option<String> {
    let proj_cfg_list_id = pbxproj
        .split("isa = PBXProject;")
        .nth(1)
        .map(extract_pbx_object_body)
        .and_then(|body| parse_pbx_stmt_value(body, "buildConfigurationList"));

    let mut fallback: Option<String> = None;
    let mut search_from = 0usize;
    let marker = "isa = XCConfigurationList;";
    while let Some(rel) = pbxproj[search_from..].find(marker) {
        let isa_pos = search_from + rel;
        let body = extract_pbx_object_body(&pbxproj[isa_pos + marker.len()..]);
        if let Some(cfg_name) = parse_pbx_stmt_value(body, "defaultConfigurationName") {
            if let Some(ref target_id) = proj_cfg_list_id {
                let before = &pbxproj[..isa_pos];
                if let Some(open_brace) = before.rfind('{') {
                    let header = before[..open_brace]
                        .lines()
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("");
                    if header.contains(target_id.as_str()) {
                        return Some(cfg_name);
                    }
                }
            }
            if fallback.is_none() {
                fallback = Some(cfg_name);
            }
        }
        search_from = isa_pos + marker.len();
    }
    fallback
}

fn parse_pbxproj_app_targets_from_str(txt: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for part in txt.split("isa = PBXNativeTarget;").skip(1) {
        let body = extract_pbx_object_body(part);
        let is_app = parse_pbx_stmt_value(body, "productType")
            .is_some_and(|v| v == "com.apple.product-type.application");
        if is_app
            && let Some(name) = parse_pbx_stmt_value(body, "name")
            && !targets.contains(&name)
        {
            targets.push(name);
        }
    }
    targets.sort();
    targets
}

fn classify_xcscheme_xml(name: String, raw: &str) -> SchemeCandidate {
    let parsed = parse_xcscheme_xml(raw);
    let build_configuration = parse_xcscheme_build_configurations(raw);
    let has_xml = !parsed.all_buildables.is_empty()
        || parsed.launch_runnable.is_some()
        || !parsed.build_entries.is_empty();
    if !has_xml {
        return SchemeCandidate {
            name,
            build_configuration,
            ..SchemeCandidate::default()
        };
    }

    let primary = select_primary_buildable(&parsed);
    let primary_blueprint = primary
        .map(|b| b.blueprint_name.clone())
        .filter(|s| !s.is_empty());
    let primary_buildable_name = primary
        .map(|b| b.buildable_name.clone())
        .filter(|s| !s.is_empty());

    // App Extension schemes list the `.appex` target in `<BuildActionEntries>` with
    // `buildForRunning="YES"` (or as the first entry) while setting `<LaunchAction>` to the host `.app`.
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
    let is_extension = has_running_appex || first_entry_is_appex;

    let has_running_app = parsed.build_entries.iter().any(|e| {
        e.build_for_running
            && e.buildable
                .buildable_name
                .to_ascii_lowercase()
                .ends_with(".app")
    });
    let launch_is_app = parsed
        .launch_runnable
        .as_ref()
        .is_some_and(|b| b.buildable_name.to_ascii_lowercase().ends_with(".app"));

    let is_primary_app = !is_extension
        && has_running_app
        && (launch_is_app
            || primary_buildable_name
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().ends_with(".app")));

    SchemeCandidate {
        name,
        has_xml: true,
        is_primary_app,
        is_extension,
        primary_blueprint,
        primary_buildable_name,
        build_configuration,
    }
}

fn workspace_member_projects(src_dir: &Path, ws_path: &Path) -> Vec<PathBuf> {
    let mut members: Vec<PathBuf> = Vec::new();
    let parsed_opt = parse_xcworkspace_confined(ws_path, src_dir).ok();
    if let Some(ws) = parsed_opt {
        for p in ws.projects {
            if !is_pods_xcodeproj_path(&p) && !members.contains(&p) {
                members.push(p);
            }
        }
    }
    if let Some(parent) = ws_path.parent()
        && let Ok(canon_src) = fs::canonicalize(src_dir)
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && canon_parent.starts_with(&canon_src)
        && let Ok(entries) = fs::read_dir(parent)
    {
        let mut sibs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|s| s.to_str()) == Some("xcodeproj")
                    && !is_pods_xcodeproj_path(p)
                    && fs::canonicalize(p).is_ok_and(|c| c.starts_with(&canon_src))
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

fn container_member_projects(src_dir: &Path, container_args: &[String]) -> Vec<PathBuf> {
    if container_args.len() < 2 {
        return Vec::new();
    }
    let container_path = src_dir.join(&container_args[1]);
    if container_args[0] == "-workspace" {
        workspace_member_projects(src_dir, &container_path)
    } else if container_args[0] == "-project" && !is_pods_xcodeproj_path(&container_path) {
        vec![container_path]
    } else {
        Vec::new()
    }
}

fn read_confined_pbxproj_utf8(proj: &Path, src_dir: &Path) -> Option<String> {
    let pbx_path = proj.join("project.pbxproj");
    let bytes = read_bounded_regular_bytes(
        &pbx_path,
        xcloom_direct::MAX_PBXPROJ_BYTES as u64,
        Some(src_dir),
    )
    .ok()?;
    String::from_utf8(bytes).ok()
}

fn find_member_pbxproj_default_configuration(
    member_projects: &[PathBuf],
    src_dir: &Path,
) -> Option<String> {
    member_projects.iter().find_map(|proj| {
        read_confined_pbxproj_utf8(proj, src_dir)
            .and_then(|txt| parse_pbxproj_default_configuration_name(&txt))
    })
}

fn collect_on_disk_scheme_candidates(
    src_dir: &Path,
    container_args: &[String],
) -> Vec<SchemeCandidate> {
    let mut scheme_dirs: Vec<PathBuf> = Vec::new();
    let member_projects = container_member_projects(src_dir, container_args);
    if container_args.len() >= 2 {
        let container_path = src_dir.join(&container_args[1]);
        if !is_pods_xcodeproj_path(&container_path) {
            let container_confined = fs::canonicalize(src_dir)
                .ok()
                .zip(fs::canonicalize(&container_path).ok())
                .is_some_and(|(canon_src, canon_c)| canon_c.starts_with(&canon_src));
            if container_confined {
                scheme_dirs.push(container_path.join("xcshareddata").join("xcschemes"));
            }
        }
        if container_args[0] == "-workspace" {
            for proj in &member_projects {
                let sd = proj.join("xcshareddata").join("xcschemes");
                if !scheme_dirs.contains(&sd) {
                    scheme_dirs.push(sd);
                }
            }
        }
    }

    let pbx_default = find_member_pbxproj_default_configuration(&member_projects, src_dir);

    let mut out: Vec<SchemeCandidate> = Vec::new();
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
            if out.iter().any(|c| c.name == stem) {
                continue;
            }
            let mut cand = match read_scheme_file(&p, Some(src_dir)) {
                Ok(raw) => classify_xcscheme_xml(stem.to_string(), &raw),
                Err(_) => SchemeCandidate::from_name(stem),
            };
            if cand.build_configuration.pbxproj_default.is_none() {
                cand.build_configuration.pbxproj_default = pbx_default.clone();
            }
            out.push(cand);
        }
    }
    if !out.is_empty() {
        out.sort_by(|a, b| a.name.cmp(&b.name));
        return out;
    }

    // Fallback: read application PBXNativeTarget names directly from project.pbxproj.
    let mut app_targets: Vec<String> = Vec::new();
    for proj in &member_projects {
        if let Some(txt) = read_confined_pbxproj_utf8(proj, src_dir) {
            for t in parse_pbxproj_app_targets_from_str(&txt) {
                if !app_targets.contains(&t) {
                    app_targets.push(t);
                }
            }
        }
    }
    app_targets.sort();
    app_targets
        .into_iter()
        .map(|name| {
            let mut c = SchemeCandidate::from_pbxproj_app_target(name);
            c.build_configuration.pbxproj_default = pbx_default.clone();
            c
        })
        .collect()
}

fn normalize_alnum(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn split_tokens(s: &str) -> Vec<String> {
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

fn meaningful_repo_tokens(names: &[&str]) -> Vec<String> {
    const GENERIC: [&str; 14] = [
        "ios", "macos", "osx", "apple", "app", "client", "root", "main", "src", "repo", "project",
        "mobile", "swift", "xcode",
    ];
    let mut out = Vec::new();
    for name in names {
        for tok in split_tokens(name) {
            if tok.len() >= 3 && !GENERIC.contains(&tok.as_str()) && !out.contains(&tok) {
                out.push(tok);
            }
        }
    }
    out
}

fn canonical_target_platform(platform: ApplePlatform) -> ApplePlatform {
    match platform {
        ApplePlatform::IosSimulator => ApplePlatform::Ios,
        other => other,
    }
}

fn scheme_platform_cue(cand: &SchemeCandidate) -> Option<ApplePlatform> {
    let mut tokens = split_tokens(&cand.name);
    if let Some(ref bp) = cand.primary_blueprint {
        tokens.extend(split_tokens(bp));
    }
    if has_any_token(&tokens, &["watch", "watchos", "watchapp", "watchkit"]) {
        return Some(ApplePlatform::WatchOs);
    }
    if has_any_token(&tokens, &["tvos", "appletv"]) {
        return Some(ApplePlatform::TvOs);
    }
    if has_any_token(&tokens, &["visionos", "xros"]) {
        return Some(ApplePlatform::VisionOs);
    }
    if has_any_token(&tokens, &["macos", "mac", "osx"]) {
        return Some(ApplePlatform::MacOs);
    }
    if has_any_token(&tokens, &["ios", "iphone", "ipad"]) {
        return Some(ApplePlatform::Ios);
    }
    None
}

fn is_non_app_scheme_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    let tokens = split_tokens(name);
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

fn strip_platform_and_config_tokens(name: &str) -> String {
    const STRIP: [&str; 12] = [
        "ios", "iphone", "ipad", "macos", "mac", "osx", "tvos", "watchos", "watch", "visionos",
        "debug", "release",
    ];
    split_tokens(name)
        .into_iter()
        .filter(|t| !STRIP.contains(&t.as_str()))
        .collect::<Vec<_>>()
        .join("")
}

fn select_best_scheme_candidate<'a>(
    candidates: &'a [SchemeCandidate],
    container_stem: &str,
    repo_hints: &[&str],
    platform: ApplePlatform,
) -> Option<&'a SchemeCandidate> {
    if candidates.is_empty() {
        return None;
    }
    if candidates.len() == 1 {
        return Some(&candidates[0]);
    }

    let target_plat = canonical_target_platform(platform);
    let any_xml_primary_app = candidates.iter().any(|c| c.has_xml && c.is_primary_app);
    let mut pool: Vec<&SchemeCandidate> = if any_xml_primary_app {
        let strict: Vec<&SchemeCandidate> = candidates
            .iter()
            .filter(|c| c.is_primary_app && !c.is_extension && !is_non_app_scheme_name(&c.name))
            .collect();
        if !strict.is_empty() {
            strict
        } else {
            candidates
                .iter()
                .filter(|c| c.is_primary_app && !c.is_extension)
                .collect()
        }
    } else {
        let non_ext_app: Vec<&SchemeCandidate> = candidates
            .iter()
            .filter(|c| !c.is_extension && !is_non_app_scheme_name(&c.name))
            .collect();
        if !non_ext_app.is_empty() {
            non_ext_app
        } else {
            let non_ext: Vec<&SchemeCandidate> =
                candidates.iter().filter(|c| !c.is_extension).collect();
            if !non_ext.is_empty() {
                non_ext
            } else {
                candidates.iter().collect()
            }
        }
    };

    let platform_compatible: Vec<&SchemeCandidate> = pool
        .iter()
        .copied()
        .filter(|c| match scheme_platform_cue(c) {
            Some(cue) => cue == target_plat,
            None => true,
        })
        .collect();
    if !platform_compatible.is_empty() {
        pool = platform_compatible;
    }

    if pool.len() == 1 {
        return Some(pool[0]);
    }

    let stem_norm = normalize_alnum(container_stem);
    let repo_tokens = meaningful_repo_tokens(repo_hints);
    let any_matches_container_stem = pool.iter().any(|c| {
        let n = normalize_alnum(&c.name);
        let stripped = strip_platform_and_config_tokens(&c.name);
        !stem_norm.is_empty() && (n == stem_norm || stripped == stem_norm)
    });

    let mut scored: Vec<(i32, &SchemeCandidate)> = Vec::with_capacity(pool.len());
    for cand in pool {
        let mut score = 0i32;
        let name_norm = normalize_alnum(&cand.name);
        let stripped_norm = strip_platform_and_config_tokens(&cand.name);
        let name_tokens = split_tokens(&cand.name);

        if scheme_platform_cue(cand) == Some(target_plat) {
            score += 60;
        }

        if !stem_norm.is_empty() {
            if cand.name.eq_ignore_ascii_case(container_stem) {
                score += 100;
            } else if name_norm == stem_norm {
                score += 95;
            } else if stripped_norm == stem_norm {
                score += 90;
            } else if name_norm.starts_with(&stem_norm) {
                score += 40;
            } else if let Some(ref bname) = cand.primary_buildable_name {
                let bstem = bname.strip_suffix(".app").unwrap_or(bname);
                let bnorm = normalize_alnum(bstem);
                if bnorm == stem_norm {
                    score += 70;
                } else if bnorm.starts_with(&stem_norm) {
                    score += 20;
                }
            }
        }

        if !repo_tokens.is_empty() {
            if repo_tokens
                .iter()
                .any(|t| name_norm == *t || stripped_norm == *t)
            {
                score += 80;
            } else if repo_tokens
                .iter()
                .any(|t| name_norm.starts_with(t.as_str()))
            {
                score += 50;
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

        if name_tokens.last().is_some_and(|t| t == "debug") {
            score += 20;
        } else if name_tokens.last().is_some_and(|t| t == "release") {
            score -= 10;
        }
        if !any_matches_container_stem && name_tokens.first().is_some_and(|t| t == "app") {
            score += 10;
        }

        scored.push((score, cand));
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
    scored.into_iter().next().map(|(_, c)| c)
}

/// Unified container-level app scheme selection (used by Direct Engine and local discovery)
/// applying `.appex` deprioritization, `Pods.xcodeproj` exclusion, and stem/platform scoring.
pub(crate) fn discover_best_app_scheme_in_container(
    src_dir: &Path,
    container_args: &[String],
    platform: Option<ApplePlatform>,
) -> Option<String> {
    let candidates: Vec<SchemeCandidate> =
        collect_on_disk_scheme_candidates(src_dir, container_args)
            .into_iter()
            .filter(|c| {
                c.is_primary_app
                    || (!c.has_xml && !c.is_extension && !is_non_app_scheme_name(&c.name))
            })
            .collect();
    if candidates.is_empty() {
        return None;
    }
    let container_stem = container_args
        .get(1)
        .and_then(|c| Path::new(c).file_stem())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let repo_name = src_dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let hints: Vec<&str> = (!repo_name.is_empty())
        .then_some(repo_name)
        .into_iter()
        .collect();
    select_best_scheme_candidate(
        &candidates,
        container_stem,
        &hints,
        platform.unwrap_or(ApplePlatform::Ios),
    )
    .map(|c| c.name.clone())
}

/// Extract custom build configurations for `scheme` inside `container_args` from its `.xcscheme`
/// XML (falling back to `project.pbxproj` `defaultConfigurationName`).
pub fn discover_scheme_build_configuration(
    src_dir: &Path,
    container_args: &[String],
    scheme: &str,
) -> DiscoveredSchemeConfig {
    let candidates = collect_on_disk_scheme_candidates(src_dir, container_args);
    let target = scheme.trim();
    if !target.is_empty() {
        if let Some(found) = candidates
            .iter()
            .find(|c| c.name == target || c.name.eq_ignore_ascii_case(target))
        {
            return found.build_configuration.clone();
        }
    } else if candidates.len() == 1 {
        return candidates[0].build_configuration.clone();
    }
    let member_projects = container_member_projects(src_dir, container_args);
    let pbx_default = find_member_pbxproj_default_configuration(&member_projects, src_dir);
    DiscoveredSchemeConfig {
        pbxproj_default: pbx_default,
        ..DiscoveredSchemeConfig::default()
    }
}

pub(crate) fn resolve_xcode_list_env(
    build_env: Option<&HashMap<String, String>>,
    fallback_raw_env: impl IntoIterator<Item = (String, String)>,
) -> HashMap<String, String> {
    match build_env {
        Some(env) => env.clone(),
        None => build_scrubbed_untrusted_build_env(fallback_raw_env),
    }
}

pub fn discover_xcode_target(
    src_dir: &Path,
    requested_scheme: &str,
) -> Result<(Vec<String>, String)> {
    discover_xcode_target_with_env(src_dir, requested_scheme, None)
}

pub fn discover_xcode_target_with_env(
    src_dir: &Path,
    requested_scheme: &str,
    build_env: Option<&HashMap<String, String>>,
) -> Result<(Vec<String>, String)> {
    discover_xcode_target_inner(
        src_dir,
        requested_scheme,
        build_env,
        Path::new("/usr/bin/xcodebuild"),
    )
}

/// Discover the Xcode container, best scheme (using `.appex` deprioritization, `Pods.xcodeproj`
/// exclusion, and stem/platform scoring), and custom `buildConfiguration` metadata.
pub fn discover_xcode_target_detailed(
    src_dir: &Path,
    requested_scheme: &str,
    platform: Option<ApplePlatform>,
    build_env: Option<&HashMap<String, String>>,
) -> Result<DiscoveredXcodeTarget> {
    discover_xcode_target_detailed_inner(
        src_dir,
        requested_scheme,
        platform,
        build_env,
        Path::new("/usr/bin/xcodebuild"),
    )
}

pub(crate) fn discover_xcode_target_inner(
    src_dir: &Path,
    requested_scheme: &str,
    build_env: Option<&HashMap<String, String>>,
    xcodebuild_bin: &Path,
) -> Result<(Vec<String>, String)> {
    let detailed = discover_xcode_target_detailed_inner(
        src_dir,
        requested_scheme,
        None,
        build_env,
        xcodebuild_bin,
    )?;
    Ok((detailed.container_args, detailed.scheme))
}

fn discover_xcode_target_detailed_inner(
    src_dir: &Path,
    requested_scheme: &str,
    platform: Option<ApplePlatform>,
    build_env: Option<&HashMap<String, String>>,
    xcodebuild_bin: &Path,
) -> Result<DiscoveredXcodeTarget> {
    let mut workspaces = Vec::new();
    let mut projects = Vec::new();

    // Scan repository root AND standard cross-platform subdirectories (React Native / Flutter / Expo / KMP).
    let mut search_dirs = vec![src_dir.to_path_buf()];
    for sub in ["ios", "iosApp", "apple", "macos"] {
        let cand = src_dir.join(sub);
        if cand.is_dir() {
            search_dirs.push(cand);
        }
    }

    for dir in &search_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            let rel = p
                .strip_prefix(src_dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .into_owned();
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            match p.extension().and_then(|s| s.to_str()) {
                Some("xcworkspace") if !stem.eq_ignore_ascii_case("project") => {
                    workspaces.push(rel)
                }
                Some("xcodeproj") if !stem.eq_ignore_ascii_case("Pods") => projects.push(rel),
                _ => {}
            }
        }
        if !workspaces.is_empty() || !projects.is_empty() {
            break;
        }
    }
    workspaces.sort();
    projects.sort();

    let container_args = if let Some(ws) = workspaces.first() {
        vec!["-workspace".to_string(), ws.clone()]
    } else if let Some(pj) = projects.first() {
        vec!["-project".to_string(), pj.clone()]
    } else if src_dir.join("Package.swift").is_file() {
        Vec::new()
    } else {
        bail!(
            "no .xcworkspace, .xcodeproj, or Package.swift found in {} (or ios/)",
            src_dir.display()
        );
    };

    if !requested_scheme.is_empty() {
        let build_configuration =
            discover_scheme_build_configuration(src_dir, &container_args, requested_scheme);
        return Ok(DiscoveredXcodeTarget {
            container_args,
            scheme: requested_scheme.to_string(),
            build_configuration,
        });
    }

    // Fast path (< 1 ms, zero SwiftPM network resolution!): read shared `.xcscheme` files or `project.pbxproj` targets directly.
    let mut candidates = collect_on_disk_scheme_candidates(src_dir, &container_args);
    if candidates.is_empty() && container_args.is_empty() && src_dir.join("Package.swift").is_file()
    {
        if let Ok(spm_exec) = discover_spm_executable_product(src_dir, None) {
            return Ok(DiscoveredXcodeTarget {
                container_args,
                scheme: spm_exec,
                build_configuration: DiscoveredSchemeConfig::default(),
            });
        }
        if let Some(dir_name) = src_dir.file_name().and_then(|s| s.to_str()) {
            return Ok(DiscoveredXcodeTarget {
                container_args,
                scheme: dir_name.to_string(),
                build_configuration: DiscoveredSchemeConfig::default(),
            });
        }
    }
    if candidates.is_empty() {
        let list_env = resolve_xcode_list_env(build_env, std::env::vars());
        let mut list_cmd = Command::new(xcodebuild_bin);
        list_cmd
            .args([
                "-list",
                "-json",
                "-disableAutomaticPackageResolution",
                "-skipPackagePluginValidation",
            ])
            .args(&container_args)
            .current_dir(src_dir);
        apply_clean_build_env(&mut list_cmd, &list_env);
        let out = list_cmd.output()?;
        if !out.status.success() {
            bail!("xcodebuild -list failed");
        }
        let info: Value = serde_json::from_slice(&out.stdout)?;
        let raw_schemes: Vec<String> = info
            .get("workspace")
            .or_else(|| info.get("project"))
            .and_then(|o| o.get("schemes"))
            .and_then(|a| a.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let member_projects = container_member_projects(src_dir, &container_args);
        let pbx_default = find_member_pbxproj_default_configuration(&member_projects, src_dir);
        candidates = raw_schemes
            .into_iter()
            .map(|name| {
                let mut c = SchemeCandidate::from_name(name);
                c.build_configuration.pbxproj_default = pbx_default.clone();
                c
            })
            .collect();
    }
    if candidates.is_empty() {
        bail!("no Xcode schemes found");
    }

    let container_stem = container_args
        .get(1)
        .and_then(|c| Path::new(c).file_stem())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let repo_name = src_dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let hints: Vec<&str> = (!repo_name.is_empty())
        .then_some(repo_name)
        .into_iter()
        .collect();
    let target_plat = platform.unwrap_or(ApplePlatform::Ios);
    let chosen = select_best_scheme_candidate(&candidates, container_stem, &hints, target_plat)
        .unwrap_or(&candidates[0]);
    Ok(DiscoveredXcodeTarget {
        container_args,
        scheme: chosen.name.clone(),
        build_configuration: chosen.build_configuration.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_scheme(proj: &Path, name: &str, xml: &str) {
        let dir = proj.join("xcshareddata/xcschemes");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("{name}.xcscheme")), xml).unwrap();
    }

    fn app_scheme_xml(
        blueprint: &str,
        buildable: &str,
        launch_cfg: &str,
        test_cfg: &str,
        archive_cfg: &str,
    ) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{blueprint}" BuildableName="{buildable}" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
  <TestAction buildConfiguration="{test_cfg}" />
  <LaunchAction buildConfiguration="{launch_cfg}">
    <BuildableProductRunnable>
      <BuildableReference BlueprintName="{blueprint}" BuildableName="{buildable}" ReferencedContainer="container:App.xcodeproj"/>
    </BuildableProductRunnable>
  </LaunchAction>
  <ArchiveAction buildConfiguration="{archive_cfg}" />
</Scheme>"#
        )
    }

    fn appex_scheme_xml(ext_name: &str, host_bp: &str, host_app: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{ext_name}" BuildableName="{ext_name}.appex" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{host_bp}" BuildableName="{host_app}" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
  <LaunchAction buildConfiguration="Debug">
    <BuildableProductRunnable>
      <BuildableReference BlueprintName="{host_bp}" BuildableName="{host_app}" ReferencedContainer="container:App.xcodeproj"/>
    </BuildableProductRunnable>
  </LaunchAction>
</Scheme>"#
        )
    }

    #[test]
    fn scheme_discovery_excludes_pods_xcodeproj_and_deprioritizes_appex_schemes() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("demo-repo");

        // Pods.xcodeproj sits alphabetically before ZApp.xcodeproj and inside workspace members.
        let pods_proj = repo.join("Pods/Pods.xcodeproj");
        fs::create_dir_all(&pods_proj).unwrap();
        write_scheme(
            &pods_proj,
            "AAA-PodsHost",
            &app_scheme_xml(
                "AAA-PodsHost",
                "AAA-PodsHost.app",
                "Debug",
                "Debug",
                "Release",
            ),
        );
        let root_pods = repo.join("Pods.xcodeproj");
        fs::create_dir_all(&root_pods).unwrap();
        write_scheme(
            &root_pods,
            "AAAPods",
            &app_scheme_xml("AAAPods", "AAAPods.app", "Debug", "Debug", "Release"),
        );

        let app_proj = repo.join("ZApp.xcodeproj");
        fs::create_dir_all(&app_proj).unwrap();
        fs::write(app_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
        // Alphabetically first scheme is an `.appex` extension whose LaunchAction points to ZApp.app.
        write_scheme(
            &app_proj,
            "A_ShareSheet",
            &appex_scheme_xml("A_ShareSheet", "ZApp", "ZApp.app"),
        );
        write_scheme(
            &app_proj,
            "ZApp",
            &app_scheme_xml("ZApp", "ZApp.app", "Debug", "Debug", "Release"),
        );

        let (container, scheme) = discover_xcode_target(&repo, "").unwrap();
        assert_eq!(container, vec!["-project", "ZApp.xcodeproj"]);
        assert_eq!(
            scheme, "ZApp",
            "must exclude Pods.xcodeproj and never pick .appex scheme over host app"
        );
    }

    #[test]
    fn scheme_discovery_applies_stem_and_platform_scoring() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("netnewswire");
        let proj = repo.join("NetNewsWire.xcodeproj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();

        write_scheme(
            &proj,
            "NetNewsWire",
            &app_scheme_xml(
                "NetNewsWire",
                "NetNewsWire.app",
                "Debug",
                "Debug",
                "Release",
            ),
        );
        write_scheme(
            &proj,
            "NetNewsWire-iOS",
            &app_scheme_xml(
                "NetNewsWire-iOS",
                "NetNewsWire.app",
                "StagingDebug",
                "StagingTest",
                "AppStoreRelease",
            ),
        );
        write_scheme(
            &proj,
            "NetNewsWire-iOS-Beta",
            &app_scheme_xml(
                "NetNewsWire-iOS",
                "NetNewsWire.app",
                "BetaDebug",
                "BetaDebug",
                "BetaRelease",
            ),
        );
        write_scheme(
            &proj,
            "NetNewsWire Share Extension",
            &appex_scheme_xml(
                "NetNewsWire Share Extension",
                "NetNewsWire-iOS",
                "NetNewsWire.app",
            ),
        );

        let ios_res =
            discover_xcode_target_detailed(&repo, "", Some(ApplePlatform::Ios), None).unwrap();
        assert_eq!(ios_res.scheme, "NetNewsWire-iOS");
        assert_eq!(
            ios_res.build_configuration.for_mode("build"),
            Some("StagingDebug")
        );
        assert_eq!(
            ios_res.build_configuration.for_mode("test"),
            Some("StagingTest")
        );
        assert_eq!(
            ios_res.build_configuration.for_mode("archive"),
            Some("AppStoreRelease")
        );
        assert_eq!(
            ios_res.build_configuration.for_mode("testflight"),
            Some("AppStoreRelease")
        );

        let mac_res =
            discover_xcode_target_detailed(&repo, "", Some(ApplePlatform::MacOs), None).unwrap();
        assert_eq!(mac_res.scheme, "NetNewsWire");
    }

    #[test]
    fn scheme_discovery_extracts_pbxproj_default_configuration_fallback() {
        let td = tempfile::tempdir().unwrap();
        let proj = td.path().join("CustomCfg.xcodeproj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(
            proj.join("project.pbxproj"),
            r#"// !$*UTF8*$!
{
  objects = {
    1000 /* PBXProject */ = {
      isa = PBXProject;
      buildConfigurationList = 2000 /* Build configuration list for PBXProject */;
    };
    2000 /* Build configuration list for PBXProject */ = {
      isa = XCConfigurationList;
      buildConfigurations = ( 3001, 3002 );
      defaultConfigurationIsVisible = 0;
      defaultConfigurationName = "Staging";
    };
    9000 /* Target config list */ = {
      isa = XCConfigurationList;
      defaultConfigurationName = "OtherConfig";
    };
    4000 /* CustomCfg */ = {
      isa = PBXNativeTarget;
      name = "CustomCfg";
      productType = "com.apple.product-type.application";
    };
  };
}
"#,
        )
        .unwrap();

        let detailed = discover_xcode_target_detailed(td.path(), "", None, None).unwrap();
        assert_eq!(detailed.scheme, "CustomCfg");
        assert_eq!(
            detailed.build_configuration.pbxproj_default.as_deref(),
            Some("Staging")
        );
        assert_eq!(
            detailed.build_configuration.for_mode("build"),
            Some("Staging")
        );
        assert_eq!(
            detailed.build_configuration.for_mode("archive"),
            Some("Staging")
        );
    }

    #[test]
    fn select_for_local_mode_does_not_override_debug_build_from_library_scheme_archive_or_pbxproj_release(
    ) {
        let library_scheme = DiscoveredSchemeConfig {
            launch: None,
            test: Some("Debug".into()),
            archive: Some("Release".into()),
            profile: Some("Release".into()),
            analyze: Some("Debug".into()),
            pbxproj_default: Some("Release".into()),
        };
        assert_eq!(
            library_scheme.select_for_local_mode("build"),
            None,
            "library scheme without LaunchAction must not override Debug build default with pbxproj Release"
        );
        assert_eq!(
            library_scheme.select_for_local_mode("archive"),
            Some("Release")
        );
        assert_eq!(library_scheme.select_for_local_mode("test"), Some("Debug"));

        let custom_pbx_default = DiscoveredSchemeConfig {
            launch: None,
            archive: Some("Release".into()),
            pbxproj_default: Some("Debug-QA".into()),
            ..DiscoveredSchemeConfig::default()
        };
        assert_eq!(
            custom_pbx_default.select_for_local_mode("build"),
            Some("Debug-QA")
        );

        let explicit_launch_release = DiscoveredSchemeConfig {
            launch: Some("Release".into()),
            pbxproj_default: Some("Release".into()),
            ..DiscoveredSchemeConfig::default()
        };
        assert_eq!(
            explicit_launch_release.select_for_local_mode("build"),
            Some("Release")
        );
    }

    #[cfg(unix)]
    #[test]
    fn scheme_discovery_uses_bounded_confined_reader_for_symlinks_oversized_non_utf8_and_out_of_root(
    ) {
        use std::os::unix::fs::symlink;
        use std::time::Duration;
        use xcloom_direct::xcscheme::MAX_SCHEME_FILE_BYTES;
        use xcloom_test_support::{hang_guard, mkfifo};

        let td = tempfile::tempdir().unwrap();
        let src_dir = td.path().join("repo");
        let outside = td.path().join("outside");
        fs::create_dir_all(outside.join("xcshareddata/xcschemes")).unwrap();

        // Valid workspace + member project inside src_dir.
        let ws = src_dir.join("App.xcworkspace");
        let member = src_dir.join("Member.xcodeproj");
        let escaped_proj = src_dir.join("Escaped.xcodeproj");
        fs::create_dir_all(ws.join("xcshareddata/xcschemes")).unwrap();
        fs::create_dir_all(member.join("xcshareddata/xcschemes")).unwrap();
        fs::create_dir_all(&escaped_proj).unwrap();
        fs::write(
            ws.join("contents.xcworkspacedata"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:Member.xcodeproj"></FileRef>
   <FileRef location = "group:Escaped.xcodeproj"></FileRef>
</Workspace>
"#,
        )
        .unwrap();
        fs::write(member.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
        fs::write(escaped_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();

        // 1. Valid in-root scheme in workspace member parses normally.
        write_scheme(
            &member,
            "ValidApp",
            &app_scheme_xml(
                "ValidApp",
                "ValidApp.app",
                "CustomStage",
                "CustomTest",
                "CustomArchive",
            ),
        );

        let sdir = ws.join("xcshareddata/xcschemes");

        // 2. Symlinked `.xcscheme` pointing to an IN-ROOT regular file must NOT be parsed
        //    (proving leaf-symlink rejection independently of out-of-root confinement).
        let target_xml = src_dir.join("in_root_target.xcscheme");
        fs::write(
            &target_xml,
            app_scheme_xml(
                "LeakedApp",
                "LeakedApp.app",
                "LeakedCfg",
                "LeakedTest",
                "LeakedArchive",
            ),
        )
        .unwrap();
        symlink(&target_xml, sdir.join("Symlinked.xcscheme")).unwrap();

        // 3. Oversized (> MAX_SCHEME_FILE_BYTES) `.xcscheme` must NOT be read/parsed.
        let oversized = format!(
            "{}{}",
            app_scheme_xml("HugeApp", "HugeApp.app", "HugeCfg", "HugeTest", "HugeArch"),
            " ".repeat((MAX_SCHEME_FILE_BYTES as usize) + 1)
        );
        fs::write(sdir.join("Oversized.xcscheme"), oversized).unwrap();

        // 4. Non-UTF-8 `.xcscheme` must be handled cleanly without panicking.
        fs::write(sdir.join("NonUtf8.xcscheme"), [0xff, 0xfe, 0x00]).unwrap();

        // 5. FIFO `.xcscheme` must NOT block discovery.
        let fifo = sdir.join("Fifo.xcscheme");
        mkfifo(&fifo);

        // 6. Regular file outside src_dir reached through a symlinked `xcshareddata/` dir.
        fs::write(
            outside.join("xcshareddata/xcschemes/Escaped.xcscheme"),
            app_scheme_xml(
                "EscapedApp",
                "EscapedApp.app",
                "EscapedCfg",
                "EscapedTest",
                "EscapedArch",
            ),
        )
        .unwrap();
        symlink(
            outside.join("xcshareddata"),
            escaped_proj.join("xcshareddata"),
        )
        .unwrap();

        let args = vec!["-workspace".to_string(), "App.xcworkspace".to_string()];
        let (sd, ca) = (src_dir.clone(), args.clone());
        let cands = hang_guard(
            Duration::from_secs(30),
            "collect_on_disk_scheme_candidates on FIFO .xcscheme",
            move || collect_on_disk_scheme_candidates(&sd, &ca),
        );

        let by_name = |name: &str| {
            cands
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("missing candidate {name} in {cands:?}"))
        };

        let valid = by_name("ValidApp");
        assert!(valid.has_xml);
        assert!(valid.is_primary_app);
        assert_eq!(valid.primary_blueprint.as_deref(), Some("ValidApp"));
        assert_eq!(
            valid.build_configuration.launch.as_deref(),
            Some("CustomStage")
        );

        for refused in ["Symlinked", "Oversized", "NonUtf8", "Fifo", "Escaped"] {
            let cand = by_name(refused);
            assert!(
                !cand.has_xml && !cand.is_primary_app && cand.primary_blueprint.is_none(),
                "{refused} must fall back to name-only SchemeCandidate: {cand:?}"
            );
            assert_eq!(
                cand.build_configuration.launch, None,
                "{refused} must not expose target XML buildConfiguration: {cand:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn scheme_discovery_pbxproj_and_workspace_readers_refuse_fifo_symlink_oversized_and_out_of_root(
    ) {
        use std::os::unix::fs::symlink;
        use std::time::Duration;
        use xcloom_direct::MAX_PBXPROJ_BYTES;
        use xcloom_test_support::{hang_guard, mkfifo};

        let sample_pbx = |cfg: &str, app_name: &str| {
            format!(
                r#"// !$*UTF8*$!
{{
  objects = {{
    1000 = {{
      isa = PBXProject;
      buildConfigurationList = 2000;
    }};
    2000 = {{
      isa = XCConfigurationList;
      defaultConfigurationName = "{cfg}";
    }};
    3000 = {{
      isa = PBXNativeTarget;
      name = "{app_name}";
      productType = "com.apple.product-type.application";
    }};
  }};
}}
"#
            )
        };

        let td = tempfile::tempdir().unwrap();
        let src_dir = td.path().join("repo");
        let outside = td.path().join("outside");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // 1. Valid normal `project.pbxproj` extracts defaultConfigurationName and app target.
        let valid_proj = src_dir.join("Valid.xcodeproj");
        fs::create_dir_all(&valid_proj).unwrap();
        fs::write(
            valid_proj.join("project.pbxproj"),
            sample_pbx("ValidStage", "ValidTarget"),
        )
        .unwrap();
        let valid_args = vec!["-project".to_string(), "Valid.xcodeproj".to_string()];
        let valid_cands = collect_on_disk_scheme_candidates(&src_dir, &valid_args);
        assert_eq!(valid_cands.len(), 1);
        assert_eq!(valid_cands[0].name, "ValidTarget");
        assert_eq!(
            valid_cands[0]
                .build_configuration
                .pbxproj_default
                .as_deref(),
            Some("ValidStage")
        );
        let valid_cfg = discover_scheme_build_configuration(&src_dir, &valid_args, "Missing");
        assert_eq!(valid_cfg.pbxproj_default.as_deref(), Some("ValidStage"));

        // 2. FIFO `project.pbxproj` must never block in either scheme discovery or config lookup.
        let fifo_proj = src_dir.join("Fifo.xcodeproj");
        fs::create_dir_all(&fifo_proj).unwrap();
        mkfifo(&fifo_proj.join("project.pbxproj"));
        let fifo_args = vec!["-project".to_string(), "Fifo.xcodeproj".to_string()];

        let (sd, fa) = (src_dir.clone(), fifo_args.clone());
        let fifo_cands = hang_guard(
            Duration::from_secs(30),
            "collect_on_disk_scheme_candidates on FIFO project.pbxproj",
            move || collect_on_disk_scheme_candidates(&sd, &fa),
        );
        assert!(fifo_cands.is_empty(), "{fifo_cands:?}");

        let (sd2, fa2) = (src_dir.clone(), fifo_args.clone());
        let fifo_cfg = hang_guard(
            Duration::from_secs(30),
            "discover_scheme_build_configuration on FIFO project.pbxproj",
            move || discover_scheme_build_configuration(&sd2, &fa2, "Missing"),
        );
        assert_eq!(fifo_cfg.pbxproj_default, None);

        // 3. In-root leaf symlink at `project.pbxproj` must not be read or expose target metadata.
        let sym_proj = src_dir.join("Sym.xcodeproj");
        fs::create_dir_all(&sym_proj).unwrap();
        symlink(
            valid_proj.join("project.pbxproj"),
            sym_proj.join("project.pbxproj"),
        )
        .unwrap();
        let sym_args = vec!["-project".to_string(), "Sym.xcodeproj".to_string()];
        assert!(collect_on_disk_scheme_candidates(&src_dir, &sym_args).is_empty());
        assert_eq!(
            discover_scheme_build_configuration(&src_dir, &sym_args, "Missing").pbxproj_default,
            None
        );

        // 4. Oversized (> MAX_PBXPROJ_BYTES) sparse `project.pbxproj` must be skipped cleanly.
        let big_proj = src_dir.join("Big.xcodeproj");
        fs::create_dir_all(&big_proj).unwrap();
        fs::File::create(big_proj.join("project.pbxproj"))
            .unwrap()
            .set_len((MAX_PBXPROJ_BYTES as u64) + 1)
            .unwrap();
        let big_args = vec!["-project".to_string(), "Big.xcodeproj".to_string()];
        assert!(collect_on_disk_scheme_candidates(&src_dir, &big_args).is_empty());
        assert_eq!(
            discover_scheme_build_configuration(&src_dir, &big_args, "Missing").pbxproj_default,
            None
        );

        // 5. Out-of-root `project.pbxproj` reached via symlinked `.xcodeproj` must not be read.
        let ext_proj = outside.join("Ext.xcodeproj");
        fs::create_dir_all(&ext_proj).unwrap();
        fs::write(
            ext_proj.join("project.pbxproj"),
            sample_pbx("LeakedStage", "LeakedApp"),
        )
        .unwrap();
        symlink(&ext_proj, src_dir.join("Escaped.xcodeproj")).unwrap();
        let esc_args = vec!["-project".to_string(), "Escaped.xcodeproj".to_string()];
        assert!(collect_on_disk_scheme_candidates(&src_dir, &esc_args).is_empty());
        assert_eq!(
            discover_scheme_build_configuration(&src_dir, &esc_args, "Missing").pbxproj_default,
            None
        );

        // 6. Non-UTF-8 `project.pbxproj` must be skipped cleanly without panicking.
        let utf8_proj = src_dir.join("BadUtf8.xcodeproj");
        fs::create_dir_all(&utf8_proj).unwrap();
        fs::write(utf8_proj.join("project.pbxproj"), [0xff, 0xfe, 0x00]).unwrap();
        let utf8_args = vec!["-project".to_string(), "BadUtf8.xcodeproj".to_string()];
        assert!(collect_on_disk_scheme_candidates(&src_dir, &utf8_args).is_empty());

        // 7. FIFO `contents.xcworkspacedata` must never block workspace scheme discovery.
        let fifo_ws = src_dir.join("FifoWs.xcworkspace");
        fs::create_dir_all(&fifo_ws).unwrap();
        mkfifo(&fifo_ws.join("contents.xcworkspacedata"));
        let ws_args = vec!["-workspace".to_string(), "FifoWs.xcworkspace".to_string()];
        let (sd3, wa3) = (src_dir.clone(), ws_args.clone());
        let ws_cands = hang_guard(
            Duration::from_secs(30),
            "collect_on_disk_scheme_candidates on FIFO contents.xcworkspacedata",
            move || collect_on_disk_scheme_candidates(&sd3, &wa3),
        );
        // Sibling `Valid.xcodeproj` is still discovered cleanly after the FIFO workspace fails.
        assert!(
            ws_cands.iter().any(|c| c.name == "ValidTarget"),
            "expected sibling ValidTarget to remain discoverable: {ws_cands:?}"
        );

        // 8. Symlinked subdir `src_dir/ios -> outside` containing `App.xcworkspace` must NOT
        //    escape `src_dir` to read `/outside/App.xcworkspace/contents.xcworkspacedata`,
        //    member projects, or workspace/member schemes.
        let ext_ws = outside.join("App.xcworkspace");
        fs::create_dir_all(ext_ws.join("xcshareddata/xcschemes")).unwrap();
        fs::write(
            ext_ws.join("contents.xcworkspacedata"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
   <FileRef location="group:Ext.xcodeproj"></FileRef>
</Workspace>
"#,
        )
        .unwrap();
        write_scheme(
            &ext_ws,
            "LeakedWsScheme",
            &app_scheme_xml(
                "LeakedApp",
                "LeakedApp.app",
                "LeakedStage",
                "LeakedTest",
                "LeakedArchive",
            ),
        );
        write_scheme(
            &ext_proj,
            "LeakedProjScheme",
            &app_scheme_xml(
                "LeakedApp",
                "LeakedApp.app",
                "LeakedStage",
                "LeakedTest",
                "LeakedArchive",
            ),
        );
        symlink(&outside, src_dir.join("ios")).unwrap();
        let esc_ws_args = vec!["-workspace".to_string(), "ios/App.xcworkspace".to_string()];
        let esc_ws_cands = collect_on_disk_scheme_candidates(&src_dir, &esc_ws_args);
        assert!(
            esc_ws_cands.is_empty(),
            "symlinked ios/ subdir escaping src_dir must not discover external workspace or schemes: {esc_ws_cands:?}"
        );
        assert_eq!(
            discover_scheme_build_configuration(&src_dir, &esc_ws_args, "Missing").pbxproj_default,
            None
        );

        // 9. Symlinked sibling `EvilSibling.xcodeproj -> outside/EvilSibling.xcodeproj` next to
        //    a real in-root `Empty.xcworkspace` must NOT leak external schemes or `project.pbxproj`.
        let sibling_src = td.path().join("sibling_repo");
        let sibling_ws = sibling_src.join("Empty.xcworkspace");
        let ext_sibling = outside.join("EvilSibling.xcodeproj");
        fs::create_dir_all(&sibling_ws).unwrap();
        fs::create_dir_all(ext_sibling.join("xcshareddata/xcschemes")).unwrap();
        fs::write(
            sibling_ws.join("contents.xcworkspacedata"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
</Workspace>
"#,
        )
        .unwrap();
        fs::write(
            ext_sibling.join("project.pbxproj"),
            sample_pbx("EvilStage", "EvilApp"),
        )
        .unwrap();
        write_scheme(
            &ext_sibling,
            "EvilSiblingScheme",
            &app_scheme_xml(
                "EvilApp",
                "EvilApp.app",
                "EvilStage",
                "EvilTest",
                "EvilArchive",
            ),
        );
        symlink(&ext_sibling, sibling_src.join("EvilSibling.xcodeproj")).unwrap();
        let sib_args = vec!["-workspace".to_string(), "Empty.xcworkspace".to_string()];
        let sib_cands = collect_on_disk_scheme_candidates(&sibling_src, &sib_args);
        assert!(
            sib_cands.is_empty(),
            "symlinked sibling .xcodeproj escaping src_dir must not leak schemes or targets: {sib_cands:?}"
        );
        assert_eq!(
            discover_scheme_build_configuration(&sibling_src, &sib_args, "Missing").pbxproj_default,
            None
        );
    }
}
