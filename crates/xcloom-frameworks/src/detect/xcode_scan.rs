//! Flutter/KMP marker inspection and Xcode workspace/project discovery.

use super::confinement::{
    lexical_resolve, probe_any_confined_file, probe_confined_dir, probe_confined_file,
    read_text_bounded,
};
use super::model::DetectError;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::pbxproj_cocoapods::extract_pbx_object_body;

pub(super) fn pubspec_indicates_flutter_module(content: &str) -> bool {
    let mut in_flutter_block = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            in_flutter_block = trimmed.starts_with("flutter:");
            continue;
        }
        if in_flutter_block && trimmed.starts_with("module:") {
            return true;
        }
    }
    false
}

pub(super) fn podfile_indicates_flutter_add_to_app(content: &str) -> bool {
    const MARKERS: &[&str] = &[
        "podhelper.rb",
        "install_all_flutter_pods",
        "flutter_application_path",
        "flutter_post_install",
    ];
    MARKERS.iter().any(|m| content.contains(m))
}

pub(super) fn extract_flutter_application_path(podfile_content: &str) -> Option<String> {
    for line in podfile_content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("flutter_application_path") {
            let rhs = rest.trim().strip_prefix('=')?.trim();
            if let Some(inner) = rhs.strip_prefix('\'').and_then(|s| s.split('\'').next())
                && !inner.is_empty()
            {
                return Some(inner.to_string());
            }
            if let Some(inner) = rhs.strip_prefix('"').and_then(|s| s.split('"').next())
                && !inner.is_empty()
            {
                return Some(inner.to_string());
            }
        }
    }
    None
}

pub(super) fn detect_kmp_markers(
    canonical_root: &Path,
    has_gradlew: bool,
    has_ios_app_dir: bool,
) -> Result<bool, DetectError> {
    let settings_gradle =
        probe_any_confined_file(canonical_root, &["settings.gradle.kts", "settings.gradle"])?;
    let root_gradle =
        probe_any_confined_file(canonical_root, &["build.gradle.kts", "build.gradle"])?;
    let version_catalog =
        probe_confined_file(canonical_root, Path::new("gradle/libs.versions.toml"))?;

    if !has_gradlew && settings_gradle.is_none() && root_gradle.is_none() {
        return Ok(false);
    }

    let mut gradle_files = Vec::new();
    if let Some(p) = root_gradle {
        gradle_files.push(p);
    }
    if let Some(p) = version_catalog {
        gradle_files.push(p);
    }
    for sub in ["shared", "composeApp", "common", "kmp"] {
        for name in ["build.gradle.kts", "build.gradle"] {
            let rel = Path::new(sub).join(name);
            if let Some(p) = probe_confined_file(canonical_root, &rel)? {
                gradle_files.push(p);
            }
        }
    }

    for path in &gradle_files {
        let content = read_text_bounded(path, 512 * 1024)?;
        if content_indicates_kmp(&content) {
            return Ok(true);
        }
    }

    // Standard KMP repository layout: Gradle wrapper or settings.gradle(.kts) plus iosApp/.
    Ok((has_gradlew || settings_gradle.is_some()) && has_ios_app_dir)
}

fn content_indicates_kmp(content: &str) -> bool {
    const MARKERS: &[&str] = &[
        "kotlin(\"multiplatform\")",
        "kotlin('multiplatform')",
        "org.jetbrains.kotlin.multiplatform",
        "kotlin-multiplatform",
        "iosArm64",
        "iosSimulatorArm64",
        "iosX64",
    ];
    MARKERS.iter().any(|m| content.contains(m))
}

const SKIPPED_MONOREPO_DIRS: [&str; 17] = [
    "pods",
    "deriveddata",
    "thirdparty",
    "third_party",
    "carthage",
    "node_modules",
    "build",
    "vendor",
    "docs",
    "doc",
    "scripts",
    "tools",
    "tests",
    "test",
    "uitests",
    "fixtures",
    "benchmarks",
];

const PACKAGE_SWIFT_TOOLING_NAMES: [&str; 12] = [
    "danger",
    "dangerdeps",
    "dangerdependencies",
    "swiftlint",
    "swiftformat",
    "swift-format",
    "periphery",
    "komondor",
    "sourcery",
    "swiftgen",
    "rocket",
    "mint",
];

fn package_swift_has_tooling_header_name(low: &str) -> bool {
    let header = low
        .find("package(")
        .map(|idx| &low[idx + "package(".len()..])
        .unwrap_or(low);
    let mut inspected = String::new();
    for line in header.lines().take(30) {
        let trimmed = line.trim();
        if trimmed.starts_with("products:")
            || trimmed.starts_with("dependencies:")
            || trimmed.starts_with("targets:")
        {
            break;
        }
        inspected.push_str(line);
        inspected.push('\n');
    }
    if let Some((_, rest)) = inspected.split_once("name:") {
        let val = rest.trim_start();
        return PACKAGE_SWIFT_TOOLING_NAMES
            .iter()
            .any(|t| val.starts_with(&format!("\"{t}\"")));
    }
    false
}

/// Returns `true` when a root `Package.swift` is exclusively dev-tooling (Danger, Mint,
/// swift-format, SwiftLint, etc.) rather than a buildable app or library package.
pub(super) fn is_tooling_only_package_swift(pkg_path: &Path) -> Result<bool, DetectError> {
    let raw = read_text_bounded(pkg_path, 512 * 1024)?;
    let low = raw.to_ascii_lowercase();
    if package_swift_has_tooling_header_name(&low) {
        return Ok(true);
    }
    let has_executable = low.contains(".executable(") || low.contains(".executabletarget(");
    if !has_executable {
        const TOOLING_MARKERS: [&str; 6] = [
            "danger/swift",
            "\"dangerdeps\"",
            "\"dangerdependencies\"",
            "yonaskolb/mint",
            "apple/swift-format",
            "swiftlang/swift-format",
        ];
        if TOOLING_MARKERS.iter().any(|m| low.contains(m)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Mirrors `xcloom init`'s `Package.swift` heuristic: returns `true` when the manifest is
/// dev-tooling or declares no executable product/target.
pub(super) fn is_tooling_or_non_executable_package_swift(
    pkg_path: &Path,
) -> Result<bool, DetectError> {
    let raw = read_text_bounded(pkg_path, 512 * 1024)?;
    let low = raw.to_ascii_lowercase();
    let has_executable = low.contains(".executable(") || low.contains(".executabletarget(");
    if !has_executable {
        return Ok(true);
    }
    Ok(package_swift_has_tooling_header_name(&low))
}

fn is_auxiliary_example_dirname(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.starts_with("sample")
        || low.starts_with("example")
        || low.starts_with("demo")
        || low.starts_with("playground")
        || low.starts_with("test")
        || low.starts_with("benchmark")
        || low.ends_with("sample")
        || low.ends_with("samples")
        || low.ends_with("example")
        || low.ends_with("examples")
}

fn normalize_alnum(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn split_monorepo_tokens(s: &str) -> Vec<String> {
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

fn meaningful_repo_tokens(names: &[&str]) -> Vec<String> {
    const GENERIC: [&str; 14] = [
        "ios", "macos", "osx", "apple", "app", "client", "root", "main", "src", "repo", "project",
        "mobile", "swift", "xcode",
    ];
    let mut out = Vec::new();
    for name in names {
        for tok in split_monorepo_tokens(name) {
            if tok.len() >= 3 && !GENERIC.contains(&tok.as_str()) && !out.contains(&tok) {
                out.push(tok);
            }
        }
    }
    out
}

fn pbxproj_has_app_target(txt: &str) -> bool {
    for part in txt.split("isa = PBXNativeTarget;").skip(1) {
        let body = extract_pbx_object_body(part);
        for stmt in body.split(';') {
            let t = stmt.trim();
            if let Some(rhs) = t.strip_prefix("productType =")
                && rhs.trim().trim_matches('"') == "com.apple.product-type.application"
            {
                return true;
            }
        }
    }
    false
}

fn xcscheme_xml_is_primary_app(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    let has_appex = low.contains(".appex\"");
    if has_appex {
        return false;
    }
    low.contains("buildforrunning = \"yes\"") && low.contains(".app\"")
}

fn workspace_member_projects(
    canonical_root: &Path,
    workspace_path: &Path,
) -> Result<Vec<PathBuf>, DetectError> {
    let mut projects = Vec::new();
    let ws_parent = workspace_path.parent().unwrap_or(canonical_root);
    let data_file = workspace_path.join("contents.xcworkspacedata");
    if let Ok(rel) = data_file.strip_prefix(canonical_root)
        && let Some(confined) = probe_confined_file(canonical_root, rel)?
        && let Ok(xml) = read_text_bounded(&confined, 2 * 1024 * 1024)
    {
        for part in xml.split("location").skip(1) {
            let Some(eq) = part.find('=') else { continue };
            let after_eq = part[eq + 1..].trim_start();
            let Some(rest) = after_eq.strip_prefix('"') else {
                continue;
            };
            let Some(end) = rest.find('"') else { continue };
            let loc = &rest[..end];
            let rel_ref = loc
                .strip_prefix("group:")
                .or_else(|| loc.strip_prefix("container:"))
                .unwrap_or(loc);
            if !rel_ref.ends_with(".xcodeproj") {
                continue;
            }
            let resolved = lexical_resolve(ws_parent, Path::new(rel_ref));
            if let Ok(rel_from_root) = resolved.strip_prefix(canonical_root)
                && let Ok(Some(proj_dir)) = probe_confined_dir(canonical_root, rel_from_root)
            {
                let stem = proj_dir.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                if stem != "Pods"
                    && probe_confined_file(canonical_root, &rel_from_root.join("project.pbxproj"))?
                        .is_some()
                    && !projects.contains(&proj_dir)
                {
                    projects.push(proj_dir);
                }
            }
        }
    }
    if let Ok(entries) = fs::read_dir(ws_parent) {
        let mut sibs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sibs.sort();
        for p in sibs {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !name.ends_with(".xcodeproj") || name == "Pods.xcodeproj" {
                continue;
            }
            if let Ok(rel) = p.strip_prefix(canonical_root)
                && let Some(proj_dir) = probe_confined_dir(canonical_root, rel)?
                && probe_confined_file(canonical_root, &rel.join("project.pbxproj"))?.is_some()
                && !projects.contains(&proj_dir)
            {
                projects.push(proj_dir);
            }
        }
    }
    Ok(projects)
}

pub(super) fn inspect_container_app_signals(
    canonical_root: &Path,
    container_path: &Path,
) -> Result<(bool, Vec<String>), DetectError> {
    let is_ws = container_path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e == "xcworkspace");

    let mut scheme_dirs = vec![container_path.to_path_buf()];
    let member_projects = if is_ws {
        workspace_member_projects(canonical_root, container_path)?
    } else {
        vec![container_path.to_path_buf()]
    };
    for p in &member_projects {
        if !scheme_dirs.contains(p) {
            scheme_dirs.push(p.clone());
        }
    }

    let mut shared_app_schemes = Vec::new();
    for d in &scheme_dirs {
        let schemes_path = d.join("xcshareddata/xcschemes");
        let Ok(rel_dir) = schemes_path.strip_prefix(canonical_root) else {
            continue;
        };
        let Some(confined_schemes_dir) = probe_confined_dir(canonical_root, rel_dir)? else {
            continue;
        };
        let Ok(entries) = fs::read_dir(&confined_schemes_dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
        for f in files {
            if f.extension().and_then(|s| s.to_str()) != Some("xcscheme") {
                continue;
            }
            let Some(stem) = f.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Ok(rel_f) = f.strip_prefix(canonical_root)
                && probe_confined_file(canonical_root, rel_f)?.is_some()
                && let Ok(bytes) = xcloom_core::fs_safe::read_bounded_regular_bytes(
                    &f,
                    xcloom_core::fs_safe::MAX_SCHEME_FILE_BYTES,
                    Some(canonical_root),
                )
                && let Ok(raw) = String::from_utf8(bytes)
                && xcscheme_xml_is_primary_app(&raw)
                && !shared_app_schemes.iter().any(|s| s == stem)
            {
                shared_app_schemes.push(stem.to_string());
            }
        }
    }

    let mut has_pbx_app = false;
    for proj in &member_projects {
        let pbx = proj.join("project.pbxproj");
        if let Ok(rel_pbx) = pbx.strip_prefix(canonical_root)
            && let Some(confined_pbx) = probe_confined_file(canonical_root, rel_pbx)?
            && let Ok(txt) = read_text_bounded(&confined_pbx, 32 * 1024 * 1024)
            && pbxproj_has_app_target(&txt)
        {
            has_pbx_app = true;
            break;
        }
    }

    let has_app = !shared_app_schemes.is_empty() || has_pbx_app;
    Ok((has_app, shared_app_schemes))
}

pub(super) fn find_depth2_monorepo_xcode_container(
    canonical_root: &Path,
    root_has_real_exec_pkg: bool,
) -> Result<Option<PathBuf>, DetectError> {
    let entries = fs::read_dir(canonical_root).map_err(|source| DetectError::Io {
        path: canonical_root.to_path_buf(),
        source,
    })?;
    let mut top_names: Vec<std::ffi::OsString> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| DetectError::Io {
            path: canonical_root.to_path_buf(),
            source,
        })?;
        top_names.push(entry.file_name());
    }
    top_names.sort();

    let repo_dir_name = canonical_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let repo_norm = normalize_alnum(repo_dir_name);
    let repo_tokens = meaningful_repo_tokens(&[repo_dir_name]);

    let mut candidates: Vec<(i32, PathBuf)> = Vec::new();
    for name in top_names {
        let Some(sub_name) = name.to_str() else {
            continue;
        };
        if sub_name.starts_with('.') {
            continue;
        }
        let sub_low = sub_name.to_ascii_lowercase();
        if matches!(sub_low.as_str(), "ios" | "iosapp" | "apple" | "macos")
            || SKIPPED_MONOREPO_DIRS.contains(&sub_low.as_str())
        {
            continue;
        }
        let is_aux_example = is_auxiliary_example_dirname(sub_name);
        if root_has_real_exec_pkg && is_aux_example {
            continue;
        }
        let sub_dir = match probe_confined_dir(canonical_root, Path::new(sub_name)) {
            Ok(Some(dir)) => dir,
            Ok(None) | Err(DetectError::Io { .. }) => continue,
            Err(err) => return Err(err),
        };
        let container_path = match find_xcode_container(canonical_root, &sub_dir) {
            Ok(Some(path)) => path,
            Ok(None) | Err(DetectError::Io { .. }) => continue,
            Err(err) => return Err(err),
        };
        let (has_app, shared_app_schemes) =
            match inspect_container_app_signals(canonical_root, &container_path) {
                Ok(signals) => signals,
                Err(DetectError::Io { .. }) => continue,
                Err(err) => return Err(err),
            };
        if !has_app {
            continue;
        }
        let stem = container_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let is_ws = container_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e == "xcworkspace");

        let sub_norm = normalize_alnum(sub_name);
        let sub_tokens = meaningful_repo_tokens(&[sub_name, stem]);
        let overlap = repo_tokens
            .iter()
            .filter(|t| {
                sub_tokens.contains(t)
                    || shared_app_schemes.iter().any(|s| normalize_alnum(s) == **t)
            })
            .count() as i32;
        let dir_prefix_match = !sub_norm.is_empty()
            && !repo_norm.is_empty()
            && (repo_norm == sub_norm
                || repo_norm.starts_with(&sub_norm)
                || sub_norm.starts_with(&repo_norm));

        let mut score = 0i32;
        if !is_aux_example {
            score += 100;
        }
        if dir_prefix_match {
            score += 80;
        }
        score += overlap * 40;
        if !shared_app_schemes.is_empty() {
            score += 30;
        }
        if is_ws {
            score += 10;
        }
        candidates.push((score, container_path));
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    Ok(candidates.into_iter().next().map(|(_, p)| p))
}

pub(super) fn find_xcode_container(
    canonical_root: &Path,
    search_dir: &Path,
) -> Result<Option<PathBuf>, DetectError> {
    let entries = match fs::read_dir(search_dir) {
        Ok(rd) => rd,
        Err(source)
            if search_dir != canonical_root
                && source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            return Ok(None);
        }
        Err(source) => {
            return Err(DetectError::Io {
                path: search_dir.to_path_buf(),
                source,
            });
        }
    };
    let mut workspaces = Vec::new();
    let mut projects = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(source)
                if search_dir != canonical_root
                    && source.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                continue;
            }
            Err(source) => {
                return Err(DetectError::Io {
                    path: search_dir.to_path_buf(),
                    source,
                });
            }
        };
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let is_ws = name_str.ends_with(".xcworkspace") && name_str != "project.xcworkspace";
        let is_proj = name_str.ends_with(".xcodeproj") && name_str != "Pods.xcodeproj";
        if !is_ws && !is_proj {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(canonical_root)
            .unwrap_or(&path)
            .to_path_buf();
        let confined_opt = match probe_confined_dir(canonical_root, &rel) {
            Ok(c) => c,
            Err(DetectError::Io { ref source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        if let Some(confined) = confined_opt {
            if is_ws {
                match probe_confined_file(canonical_root, &rel.join("contents.xcworkspacedata")) {
                    Ok(Some(_)) => workspaces.push(confined),
                    Ok(None) => {}
                    Err(DetectError::Io { ref source, .. })
                        if source.kind() == std::io::ErrorKind::PermissionDenied => {}
                    Err(err) => return Err(err),
                }
            } else {
                match probe_confined_file(canonical_root, &rel.join("project.pbxproj")) {
                    Ok(Some(_)) => projects.push(confined),
                    Ok(None) => {}
                    Err(DetectError::Io { ref source, .. })
                        if source.kind() == std::io::ErrorKind::PermissionDenied => {}
                    Err(err) => return Err(err),
                }
            }
        }
    }
    workspaces.sort();
    projects.sort();
    Ok(workspaces
        .into_iter()
        .next()
        .or_else(|| projects.into_iter().next()))
}
