use super::body_guard::extract_swift_body_sensitive_fragments;
use super::swift_layout::{
    extract_swift_declaration_skeleton, extract_swift_nominal_layouts, NominalTypeLayout,
};
use super::{is_binary_content, lex_swift, BranchFileDiff, SwitchGear, TokenKind};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Classify the minimal safe branch switch gear between baseline and target branch diffs.
///
/// The in-process gear is returned only when every changed file is Swift app source whose
/// declaration skeleton, stored layouts, opaque-result bodies and body-local types are all
/// unchanged. Every other change, including any C, C++ or Objective-C source and any compiled
/// resource such as `Assets.car`, needs the cold gear: the branch runtime rebinds only Swift
/// dynamic replacements and `XCLoomBranchPatch_*` Objective-C classes.
pub fn classify_branch_switch_gear(diffs: &[BranchFileDiff]) -> SwitchGear {
    let mut reasons: BTreeSet<String> = BTreeSet::new();
    let mut swift_diffs: Vec<&BranchFileDiff> = Vec::new();

    for diff in diffs {
        if diff.base_contents == diff.branch_contents {
            continue;
        }
        if let Some(reason) = non_swift_change_reason(diff) {
            reasons.insert(reason);
        } else {
            swift_diffs.push(diff);
        }
    }

    let mut changed_types: Vec<String> = Vec::new();
    classify_swift_diffs(&swift_diffs, &mut reasons, &mut changed_types);

    if reasons.is_empty() && changed_types.is_empty() {
        return SwitchGear::InProcessDylib;
    }
    changed_types.sort();
    changed_types.dedup();
    for ty in &changed_types {
        reasons.insert(format!(
            "stored-property layout or declaration changed: {ty}"
        ));
    }
    SwitchGear::IncrementalOta {
        reasons: reasons.into_iter().collect(),
        changed_types,
    }
}

/// Reason a changed file rules out the in-process gear, or `None` for Swift app source that
/// still needs the Swift analysis.
fn non_swift_change_reason(diff: &BranchFileDiff) -> Option<String> {
    let path_lower = diff.path.to_ascii_lowercase();
    let path = &diff.path;
    if path_lower.ends_with(".entitlements") {
        return Some(format!("entitlements changed: {path}"));
    }
    if is_appex_diff(diff, &path_lower) {
        return Some(format!("app extension (.appex) target changed: {path}"));
    }
    let has_binary_content = diff.base_contents.as_deref().is_some_and(is_binary_content)
        || diff
            .branch_contents
            .as_deref()
            .is_some_and(is_binary_content);
    if has_binary_content {
        return Some(format!("binary/non-text file changed: {path}"));
    }
    if is_info_plist_path(&path_lower) {
        let base_str = diff.base_contents.as_deref().unwrap_or("");
        let branch_str = diff.branch_contents.as_deref().unwrap_or("");
        return Some(
            detect_info_plist_capability_change(path, base_str, branch_str)
                .unwrap_or_else(|| format!("Info.plist changed (requires OTA): {path}")),
        );
    }
    if is_swift_manifest_path(&path_lower) {
        return Some(format!(
            "Swift/Tuist manifest changed (requires OTA): {path}"
        ));
    }
    if is_test_target_path(path) {
        return Some(format!("test target file changed (requires OTA): {path}"));
    }
    if path_lower.ends_with(".pbxproj") || path_lower.ends_with("project.yml") {
        return Some(
            if project_diff_touches_ota_surface(
                diff.base_contents.as_deref().unwrap_or(""),
                diff.branch_contents.as_deref().unwrap_or(""),
            ) {
                format!("project extension/entitlements configuration changed: {path}")
            } else {
                format!("project configuration changed (requires OTA): {path}")
            },
        );
    }
    if is_c_family_source_path(&path_lower) {
        return Some(format!(
            "C/C++/Objective-C source changed (the branch runtime rebinds only Swift dynamic replacements and XCLoomBranchPatch_ classes): {path}"
        ));
    }
    if path_lower.ends_with(".swift") {
        return None;
    }
    Some(format!(
        "unrecognized or non-dylib file changed (fail-closed to OTA): {path}"
    ))
}

/// Compare Swift declaration skeletons, stored layouts (keyed by `(file, type)` so same-named
/// types in different files never collide) and body-sensitive fragments. Parse errors fail
/// closed.
fn classify_swift_diffs(
    diffs: &[&BranchFileDiff],
    reasons: &mut BTreeSet<String>,
    changed_types: &mut Vec<String>,
) {
    let mut base_types: BTreeMap<(String, String), NominalTypeLayout> = BTreeMap::new();
    let mut branch_types: BTreeMap<(String, String), NominalTypeLayout> = BTreeMap::new();
    let mut skeleton_changed_files: BTreeSet<String> = BTreeSet::new();

    for diff in diffs {
        let path = &diff.path;
        let mut parse = |side: &str, src: Option<&str>| -> Option<(Vec<String>, Vec<String>)> {
            let src = src?;
            let parsed = extract_swift_declaration_skeleton(src).and_then(|skel| {
                extract_swift_body_sensitive_fragments(src).map(|frags| (skel, frags))
            });
            match parsed {
                Ok(v) => Some(v),
                Err(err) => {
                    reasons.insert(format!("Swift parse failed in {side} {path}: {err}"));
                    None
                }
            }
        };
        let base = parse("base", diff.base_contents.as_deref());
        let branch = parse("branch", diff.branch_contents.as_deref());
        let (base_skel, base_frags) = base.unzip();
        let (branch_skel, branch_frags) = branch.unzip();
        if base_skel != branch_skel {
            skeleton_changed_files.insert(path.clone());
        }
        if let (Some(b), Some(r)) = (&base_frags, &branch_frags)
            && b != r
        {
            reasons.insert(format!(
                "body of an opaque `some` declaration or a body-local type changed: {path}"
            ));
        }

        for (side, src, out) in [
            ("base", diff.base_contents.as_deref(), &mut base_types),
            ("branch", diff.branch_contents.as_deref(), &mut branch_types),
        ] {
            let Some(src) = src else { continue };
            match extract_swift_nominal_layouts(src) {
                Ok(parsed) => {
                    for (fq_name, layout) in parsed {
                        out.insert((path.clone(), fq_name), layout);
                    }
                }
                Err(err) => {
                    reasons.insert(format!("Swift parse failed in {side} {path}: {err}"));
                }
            }
        }
    }

    // Count occurrences of each qualified Swift type name across files so duplicate names
    // in different files are reported with their file path disambiguator.
    let mut name_file_counts: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (file_path, fq_name) in base_types.keys().chain(branch_types.keys()) {
        name_file_counts
            .entry(fq_name.as_str())
            .or_default()
            .insert(file_path.as_str());
    }
    let mut files_with_named_changes: BTreeSet<String> = BTreeSet::new();
    for ((file_path, fq_name), base_layout) in &base_types {
        let Some(branch_layout) = branch_types.get(&(file_path.clone(), fq_name.clone())) else {
            continue;
        };
        if base_layout == branch_layout {
            continue;
        }
        files_with_named_changes.insert(file_path.clone());
        let multi_file = name_file_counts
            .get(fq_name.as_str())
            .is_some_and(|files| files.len() > 1);
        changed_types.push(if multi_file {
            format!("{file_path}::{fq_name}")
        } else {
            fq_name.clone()
        });
    }
    // A changed declaration skeleton (signature, protocol requirement, access level, property
    // wrapper, generic constraint, added or removed declaration) names the file.
    for file_path in skeleton_changed_files {
        if !files_with_named_changes.contains(&file_path) {
            changed_types.push(file_path);
        }
    }
}

fn is_swift_manifest_path(path_lower: &str) -> bool {
    let parts: Vec<&str> = path_lower
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();
    let Some(file_name) = parts.last().copied() else {
        return false;
    };
    if file_name == "package.swift"
        || (file_name.starts_with("package@swift-") && file_name.ends_with(".swift"))
        || file_name == "project.swift"
        || file_name == "workspace.swift"
        || file_name == "tuist.swift"
    {
        return true;
    }
    // Any Swift file under a `Tuist/` manifest/helpers directory alters project generation.
    if file_name.ends_with(".swift") && parts[..parts.len() - 1].contains(&"tuist") {
        return true;
    }
    false
}

fn is_test_target_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }
    for dir in &parts[..parts.len() - 1] {
        let dir_lower = dir.to_ascii_lowercase();
        if matches!(
            dir_lower.as_str(),
            "tests" | "test" | "uitests" | "unittests" | "integrationtests" | "snapshottests"
        ) || dir.ends_with("Tests")
            || dir.ends_with("Test")
            || dir_lower.ends_with("_tests")
            || dir_lower.ends_with("-tests")
            || dir_lower.ends_with("_test")
            || dir_lower.ends_with("-test")
        {
            return true;
        }
    }
    if let Some(file_name) = parts.last() {
        let stem = file_name.rsplit_once('.').map_or(*file_name, |(s, _)| s);
        let stem_lower = stem.to_ascii_lowercase();
        if stem.ends_with("Tests")
            || stem.ends_with("UITests")
            || stem_lower.ends_with("_tests")
            || stem_lower.ends_with("-tests")
            || stem_lower.ends_with("_test")
            || stem_lower.ends_with("-test")
        {
            return true;
        }
    }
    false
}

fn is_c_family_source_path(path_lower: &str) -> bool {
    matches!(
        Path::new(path_lower).extension().and_then(|e| e.to_str()),
        Some("h" | "hh" | "hpp" | "hxx" | "pch" | "m" | "mm" | "c" | "cc" | "cpp" | "cxx")
    )
}

fn is_appex_diff(diff: &BranchFileDiff, path_lower: &str) -> bool {
    if let Some(ext) = diff.target_extension.as_deref()
        && !ext.trim().is_empty()
    {
        return true;
    }
    if path_lower.ends_with(".appex")
        || path_lower.contains(".appex/")
        || path_lower.contains(".appex\\")
    {
        return true;
    }
    // Detect Swift files that define a standalone Widget / LiveActivity extension entry point
    // using the Swift lexer so comments and string literals never false-positive.
    if path_lower.ends_with(".swift") {
        let touches_widget_bundle = [
            diff.base_contents.as_deref(),
            diff.branch_contents.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|src| {
            let Ok(toks) = lex_swift(src) else {
                return false;
            };
            let mut has_widget_bundle = false;
            let mut has_at_main = false;
            let mut has_activity_config = false;
            for win in toks.windows(2) {
                if matches!(win[0].kind, TokenKind::At)
                    && matches!(&win[1].kind, TokenKind::Ident(s) if s == "main")
                {
                    has_at_main = true;
                }
            }
            for tok in &toks {
                if let TokenKind::Ident(s) = &tok.kind {
                    if s == "WidgetBundle" {
                        has_widget_bundle = true;
                    } else if s == "ActivityConfiguration" {
                        has_activity_config = true;
                    }
                }
            }
            has_widget_bundle || (has_at_main && has_activity_config)
        });
        if touches_widget_bundle {
            return true;
        }
    }
    false
}

fn is_info_plist_path(path_lower: &str) -> bool {
    path_lower == "info.plist"
        || path_lower.ends_with("/info.plist")
        || path_lower.ends_with("\\info.plist")
        || path_lower.ends_with("-info.plist")
}

fn detect_info_plist_capability_change(path: &str, base: &str, branch: &str) -> Option<String> {
    let base_map = parse_plist_top_level_entries(base);
    let branch_map = parse_plist_top_level_entries(branch);

    match (base_map, branch_map) {
        (Some(bm), Some(rm)) => {
            let mut changed_cap_keys: Vec<String> = Vec::new();
            let all_keys: BTreeSet<&String> = bm.keys().chain(rm.keys()).collect();
            for key in all_keys {
                if bm.get(key) != rm.get(key) && is_capability_plist_key(key) {
                    changed_cap_keys.push(key.clone());
                }
            }
            if !changed_cap_keys.is_empty() {
                Some(format!(
                    "Info.plist capabilities changed in {path}: {}",
                    changed_cap_keys.join(", ")
                ))
            } else {
                None
            }
        }
        _ => {
            // Unparseable or binary plist diff cannot be proven capability-free.
            Some(format!(
                "Info.plist modified (non-XML or unreadable): {path}"
            ))
        }
    }
}

fn is_capability_plist_key(key: &str) -> bool {
    if key.ends_with("UsageDescription") || key.starts_with("com.apple.") {
        return true;
    }
    matches!(
        key,
        "NSExtension"
            | "EXAppExtensionAttributes"
            | "UIBackgroundModes"
            | "UIRequiredDeviceCapabilities"
            | "CFBundleURLTypes"
            | "LSApplicationQueriesSchemes"
            | "NSAppTransportSecurity"
            | "NSSupportsLiveActivities"
            | "NSSupportsLiveActivitiesFrequentUpdates"
            | "BGTaskSchedulerPermittedIdentifiers"
            | "UIApplicationSceneManifest"
            | "WKCompanionAppBundleIdentifier"
            | "NSUserActivityTypes"
            | "ITSAppUsesNonExemptEncryption"
            | "NFCReaderUsageDescription"
            | "CFBundleDocumentTypes"
            | "UTExportedTypeDeclarations"
            | "UTImportedTypeDeclarations"
    )
}

/// Parse top-level plist `<dict>` entries via `plist::Value::from_reader` (handles both XML and
/// binary `bplist00` formats, XML comments/entities, and nested containers cleanly).
fn parse_plist_top_level_entries(raw: &str) -> Option<plist::Dictionary> {
    if raw.trim().is_empty() {
        return Some(plist::Dictionary::new());
    }
    plist::Value::from_reader(std::io::Cursor::new(raw.as_bytes()))
        .ok()?
        .into_dictionary()
}

fn project_diff_touches_ota_surface(base: &str, branch: &str) -> bool {
    let extract_sensitive = |src: &str| -> Vec<String> {
        src.lines()
            .map(str::trim)
            .filter(|l| {
                l.contains(".appex")
                    || l.contains("CODE_SIGN_ENTITLEMENTS")
                    || l.contains("com.apple.product-type.app-extension")
                    || l.contains("app-extension")
            })
            .map(ToString::to_string)
            .collect()
    };
    extract_sensitive(base) != extract_sensitive(branch)
}
