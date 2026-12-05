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
use xcloom_direct::discover_spm_executable_product;
use xcloom_direct::xcscheme::{parse_xcscheme_xml, select_primary_buildable, strip_xml_comments};
use xcloom_direct::xcworkspace::{parse_xcworkspace, parse_xcworkspace_confined};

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
}

/// Enriched result of [`discover_xcode_target_detailed`], exposing container args, selected scheme,
/// and extracted custom build configurations.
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

pub fn infer_headless_project_bundle_ids_and_team(
    src_dir: &Path,
    scheme: &str,
    cfg_name: &str,
    platform: ApplePlatform,
) -> (Vec<String>, Option<String>) {
    let Ok((kind, proj_path)) =
        xcloom_direct::detect_project_kind(src_dir, xcloom_direct::LinuxProjectKind::Auto)
    else {
        return (Vec::new(), None);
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
        return (Vec::new(), None);
    };
    let hint = (!scheme.trim().is_empty()).then_some(scheme.trim());
    let Ok(app_target) = proj.select_application_target(hint) else {
        return (Vec::new(), None);
    };
    let mut bundle_ids = Vec::new();
    if !app_target.bundle_id.trim().is_empty() {
        bundle_ids.push(app_target.bundle_id.trim().to_string());
    }
    if let Ok(order) = proj.topological_build_order(&app_target.id) {
        for t in order {
            if t.id != app_target.id
                && t.is_app_extension()
                && !t.bundle_id.trim().is_empty()
                && !bundle_ids.contains(&t.bundle_id.trim().to_string())
            {
                bundle_ids.push(t.bundle_id.trim().to_string());
            }
        }
    }
    let dev_team = app_target
        .build_settings
        .get("DEVELOPMENT_TEAM")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (bundle_ids, dev_team)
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
    let parsed_opt = parse_xcworkspace_confined(ws_path, src_dir)
        .or_else(|_| parse_xcworkspace(ws_path))
        .ok();
    if let Some(ws) = parsed_opt {
        for p in ws.projects {
            if !is_pods_xcodeproj_path(&p) && !members.contains(&p) {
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
                p.extension().and_then(|s| s.to_str()) == Some("xcodeproj")
                    && !is_pods_xcodeproj_path(p)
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

fn collect_on_disk_scheme_candidates(
    src_dir: &Path,
    container_args: &[String],
) -> Vec<SchemeCandidate> {
    let mut scheme_dirs: Vec<PathBuf> = Vec::new();
    let member_projects = container_member_projects(src_dir, container_args);
    if container_args.len() >= 2 {
        let container_path = src_dir.join(&container_args[1]);
        if !is_pods_xcodeproj_path(&container_path) {
            scheme_dirs.push(container_path.join("xcshareddata").join("xcschemes"));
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

    let pbx_default: Option<String> = member_projects.iter().find_map(|proj| {
        fs::read_to_string(proj.join("project.pbxproj"))
            .ok()
            .and_then(|txt| parse_pbxproj_default_configuration_name(&txt))
    });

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
            let mut cand = match fs::read_to_string(&p) {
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
        if let Ok(txt) = fs::read_to_string(proj.join("project.pbxproj")) {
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
    if let Some(found) = candidates
        .iter()
        .find(|c| c.name == target || c.name.eq_ignore_ascii_case(target))
    {
        return found.build_configuration.clone();
    }
    let pbx_default = container_member_projects(src_dir, container_args)
        .iter()
        .find_map(|proj| {
            fs::read_to_string(proj.join("project.pbxproj"))
                .ok()
                .and_then(|txt| parse_pbxproj_default_configuration_name(&txt))
        });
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
        let pbx_default = container_member_projects(src_dir, &container_args)
            .iter()
            .find_map(|proj| {
                fs::read_to_string(proj.join("project.pbxproj"))
                    .ok()
                    .and_then(|txt| parse_pbxproj_default_configuration_name(&txt))
            });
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
}
