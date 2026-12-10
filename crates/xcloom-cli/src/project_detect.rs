//! Locating the Xcode project / workspace in a repository and deciding which scheme to build.
//!
//! Used by `xcloom init` (which writes the result to `.xcloom.json`) and by `--dry-run` plans.
//! Every answer records where it came from, and a scheme that was picked heuristically is
//! reported as a guess instead of being presented as a fact.

use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_direct::xcscheme::{parse_xcscheme_xml, read_scheme_file, select_primary_buildable};
use xcloom_direct::xcworkspace::parse_xcworkspace;

const XCODEBUILD_LIST_TIMEOUT: Duration = Duration::from_secs(30);

/// Sub-directories searched (after the repository root) for projects and workspaces.
pub(crate) const PROJECT_SEARCH_SUBDIRS: [&str; 4] = ["ios", "iosApp", "apple", "macos"];

/// Top-level directories skipped during depth-2 monorepo container discovery.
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

/// Human-readable list of everything `xcloom init` looks for, used in error messages.
/// For the common `<app>/ios` layout: when `repo` holds no Xcode project of its own and a native
/// app project lives directly in `ios/`, return that directory so local builds and tests run there
/// (and can use the direct engine) instead of falling back to a slow xcodebuild discovery. Repos
/// with their own `.xcloom.json` and cross-platform layouts (React Native, Expo, Flutter, KMP) are
/// left alone because their pre-build steps run from the repo root.
pub(crate) fn native_ios_subdir(repo: &Path) -> Option<PathBuf> {
    if repo.join(".xcloom.json").is_file() {
        return None;
    }
    let det = xcloom_frameworks::detect_project(repo).ok()?;
    if det.framework != xcloom_frameworks::FrameworkKind::NativeXcode {
        return None;
    }
    let ios_dir = det.ios_dir?;
    let container = det.workspace_or_project?;
    (ios_dir != det.repo_root && container.parent() == Some(ios_dir.as_path())).then_some(ios_dir)
}

#[cfg(test)]
thread_local! {
    /// Notices [`rebase_to_native_ios_subdir`] printed on this thread, so a test can check that a
    /// command tells the user once.
    pub(crate) static REBASE_NOTICES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Apply [`native_ios_subdir`] and tell the user which directory is used. Call it once per
/// command; later steps of the same command use the silent [`native_ios_subdir`].
pub(crate) fn rebase_to_native_ios_subdir(repo: PathBuf) -> PathBuf {
    match native_ios_subdir(&repo) {
        Some(ios_dir) => {
            #[cfg(test)]
            REBASE_NOTICES.with(|n| n.set(n.get() + 1));
            eprintln!(
                "xcloom: no Xcode project in {}; using {}",
                repo.display(),
                ios_dir.display()
            );
            ios_dir
        }
        None => repo,
    }
}

pub(crate) fn searched_description(repo: &Path) -> String {
    format!(
        "looked in {} and its {} (plus top-level app) sub-directories for: an Xcode workspace (*.xcworkspace), \
         an Xcode project (*.xcodeproj), a SwiftPM package with an executable product (Package.swift), \
         an XcodeGen spec (project.yml) or a Tuist manifest (Project.swift)",
        repo.display(),
        PROJECT_SEARCH_SUBDIRS.join("/, ") + "/"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ContainerKind {
    Workspace,
    Project,
}

#[derive(Clone, Debug)]
pub(crate) struct Container {
    pub(crate) kind: ContainerKind,
    /// Path relative to the repository root.
    pub(crate) rel: String,
    pub(crate) path: PathBuf,
}

impl Container {
    pub(crate) fn stem(&self) -> &str {
        self.path.file_stem().and_then(|s| s.to_str()).unwrap_or("")
    }

    pub(crate) fn xcodebuild_flag(&self) -> &'static str {
        match self.kind {
            ContainerKind::Workspace => "-workspace",
            ContainerKind::Project => "-project",
        }
    }
}

/// Actionable diagnostic recorded when a partial `.xcworkspace` or `.xcodeproj` directory is
/// skipped because its required manifest (`contents.xcworkspacedata` or `project.pbxproj`) is absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PartialContainerHint {
    pub(crate) rel: String,
    pub(crate) kind: ContainerKind,
    pub(crate) message: String,
}

#[derive(Clone, Debug)]
pub(crate) struct ContainerSearch {
    pub(crate) container: Option<Container>,
    pub(crate) partial_hints: Vec<PartialContainerHint>,
}

fn is_complete_workspace(path: &Path) -> bool {
    path.is_dir() && path.join("contents.xcworkspacedata").is_file()
}

fn is_complete_xcodeproj(path: &Path) -> bool {
    path.is_dir() && path.join("project.pbxproj").is_file()
}

fn build_partial_hint(
    repo: &Path,
    dir: &Path,
    path: &Path,
    kind: ContainerKind,
) -> PartialContainerHint {
    let rel = path
        .strip_prefix(repo)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned();
    let has_podfile = dir.join("Podfile").is_file() || repo.join("Podfile").is_file();
    let has_xcodegen = dir.join("project.yml").is_file()
        || dir.join("project.yaml").is_file()
        || repo.join("project.yml").is_file()
        || repo.join("project.yaml").is_file();
    let has_tuist = dir.join("Project.swift").is_file() || repo.join("Project.swift").is_file();

    let message = match kind {
        ContainerKind::Workspace => {
            if has_podfile {
                format!(
                    "skipped incomplete workspace `{rel}` (missing `contents.xcworkspacedata`): run `pod install` to generate the CocoaPods workspace"
                )
            } else if has_xcodegen {
                format!(
                    "skipped incomplete workspace `{rel}` (missing `contents.xcworkspacedata`): run `xcodegen generate` to generate the workspace"
                )
            } else {
                format!("skipped incomplete workspace `{rel}` (missing `contents.xcworkspacedata`)")
            }
        }
        ContainerKind::Project => {
            if has_xcodegen {
                format!(
                    "skipped incomplete project `{rel}` (missing `project.pbxproj`): run `xcodegen generate` to generate the Xcode project"
                )
            } else if has_tuist {
                format!(
                    "skipped incomplete project `{rel}` (missing `project.pbxproj`): run `tuist generate` to generate the Xcode project"
                )
            } else if has_podfile {
                format!(
                    "skipped incomplete project `{rel}` (missing `project.pbxproj`): run `pod install` or your project generator first"
                )
            } else {
                format!("skipped incomplete project `{rel}` (missing `project.pbxproj`)")
            }
        }
    };
    PartialContainerHint { rel, kind, message }
}

fn scan_dir_for_containers(
    repo: &Path,
    dir: &Path,
    partial_hints: &mut Vec<PartialContainerHint>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (Vec::new(), Vec::new());
    };
    let mut workspaces = Vec::new();
    let mut projects = Vec::new();
    let mut raw_paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    raw_paths.sort();
    for p in raw_paths {
        if !p.is_dir() {
            continue;
        }
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        match p.extension().and_then(|s| s.to_str()) {
            Some("xcworkspace") if stem != "project" => {
                if is_complete_workspace(&p) {
                    workspaces.push(p);
                } else {
                    partial_hints.push(build_partial_hint(repo, dir, &p, ContainerKind::Workspace));
                }
            }
            Some("xcodeproj") if stem != "Pods" => {
                if is_complete_xcodeproj(&p) {
                    projects.push(p);
                } else {
                    partial_hints.push(build_partial_hint(repo, dir, &p, ContainerKind::Project));
                }
            }
            _ => {}
        }
    }
    (workspaces, projects)
}

fn make_container(repo: &Path, kind: ContainerKind, path: PathBuf) -> Container {
    let rel = path
        .strip_prefix(repo)
        .unwrap_or(&path)
        .to_string_lossy()
        .into_owned();
    Container { kind, rel, path }
}

/// Returns `true` when a root `Package.swift` appears to be dev-tooling (e.g. Danger, SwiftLint)
/// or declares no executable product/target (library-only manifest).
pub(crate) fn is_tooling_or_non_executable_package_swift(pkg_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(pkg_path) else {
        return false;
    };
    let low = raw.to_ascii_lowercase();
    let has_executable = low.contains(".executable(") || low.contains(".executabletarget(");
    if !has_executable {
        return true;
    }
    const TOOLING_NAMES: [&str; 9] = [
        "danger",
        "swiftlint",
        "swiftformat",
        "periphery",
        "komondor",
        "sourcery",
        "swiftgen",
        "rocket",
        "mint",
    ];
    for line in low.lines().take(30) {
        let trimmed = line.trim();
        if trimmed.starts_with("name:")
            && TOOLING_NAMES
                .iter()
                .any(|t| trimmed.contains(&format!("\"{t}\"")))
        {
            return true;
        }
    }
    false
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

/// Split an identifier/name into lowercase tokens on separators and camelCase boundaries,
/// preserving canonical Apple platform names (`iOS`, `macOS`, `tvOS`, `watchOS`, `visionOS`,
/// `xrOS`, `iPhone`, `iPad`) as single tokens.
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
            let pair = (raw[i].as_str(), raw[i + 1].as_str());
            let joined = match pair {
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
        for tok in split_tokens(name) {
            if tok.len() >= 3 && !GENERIC.contains(&tok.as_str()) && !out.contains(&tok) {
                out.push(tok);
            }
        }
    }
    out
}

fn container_has_app_target(container: &Container) -> bool {
    let schemes = discover_shared_scheme_candidates(container);
    if schemes.iter().any(|s| s.is_primary_app) {
        return true;
    }
    !pbxproj_app_target_names(container).is_empty()
}

/// Finds the workspace (preferred) or project to build, validating manifest completeness and
/// falling back to depth-2 monorepo top-level sub-directories when needed.
pub(crate) fn find_container_detailed(repo: &Path) -> ContainerSearch {
    let mut partial_hints = Vec::new();

    // Pass 1: repository root and standard cross-platform sub-directories.
    let mut primary_dirs = vec![repo.to_path_buf()];
    primary_dirs.extend(
        PROJECT_SEARCH_SUBDIRS
            .iter()
            .map(|s| repo.join(s))
            .filter(|p| p.is_dir()),
    );
    for dir in primary_dirs {
        let (workspaces, projects) = scan_dir_for_containers(repo, &dir, &mut partial_hints);
        let pick = workspaces
            .into_iter()
            .next()
            .map(|p| (ContainerKind::Workspace, p))
            .or_else(|| {
                projects
                    .into_iter()
                    .next()
                    .map(|p| (ContainerKind::Project, p))
            });
        if let Some((kind, path)) = pick {
            return ContainerSearch {
                container: Some(make_container(repo, kind, path)),
                partial_hints,
            };
        }
    }

    // Pass 2: depth-2 monorepo scan of top-level sub-directories for real `.app` containers
    // (e.g. `firefox-ios/Client.xcodeproj` alongside a root Danger `Package.swift`).
    let root_pkg = repo.join("Package.swift");
    let root_has_real_exec_pkg =
        root_pkg.is_file() && !is_tooling_or_non_executable_package_swift(&root_pkg);
    let repo_dir_name = repo.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let repo_norm = normalize_alnum(repo_dir_name);
    let repo_tokens = meaningful_repo_tokens(&[repo_dir_name]);

    let Ok(top_entries) = fs::read_dir(repo) else {
        return ContainerSearch {
            container: None,
            partial_hints,
        };
    };
    let mut top_dirs: Vec<PathBuf> = top_entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    top_dirs.sort();

    let mut nested_candidates: Vec<(i32, Container)> = Vec::new();
    for dir in top_dirs {
        let Some(sub_name) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if sub_name.starts_with('.') {
            continue;
        }
        let sub_low = sub_name.to_ascii_lowercase();
        if PROJECT_SEARCH_SUBDIRS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(sub_name))
            || SKIPPED_MONOREPO_DIRS.contains(&sub_low.as_str())
        {
            continue;
        }
        let is_aux_example = is_auxiliary_example_dirname(sub_name);
        if root_has_real_exec_pkg && is_aux_example {
            continue;
        }
        let mut sub_hints = Vec::new();
        let (workspaces, projects) = scan_dir_for_containers(repo, &dir, &mut sub_hints);
        let pick = workspaces
            .into_iter()
            .next()
            .map(|p| (ContainerKind::Workspace, p))
            .or_else(|| {
                projects
                    .into_iter()
                    .next()
                    .map(|p| (ContainerKind::Project, p))
            });
        let Some((kind, path)) = pick else {
            continue;
        };
        let cand = make_container(repo, kind, path);
        if !container_has_app_target(&cand) {
            continue;
        }
        let shared = discover_shared_scheme_candidates(&cand);
        let has_shared_app = shared.iter().any(|s| s.is_primary_app);
        let sub_norm = normalize_alnum(sub_name);
        let sub_tokens = meaningful_repo_tokens(&[sub_name, cand.stem()]);
        let overlap = repo_tokens
            .iter()
            .filter(|t| {
                sub_tokens.contains(t)
                    || shared
                        .iter()
                        .any(|s| s.is_primary_app && normalize_alnum(&s.name) == **t)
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
        if has_shared_app {
            score += 30;
        }
        if cand.kind == ContainerKind::Workspace {
            score += 10;
        }
        nested_candidates.push((score, cand));
    }

    nested_candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.rel.cmp(&b.1.rel)));
    ContainerSearch {
        container: nested_candidates.into_iter().next().map(|(_, c)| c),
        partial_hints,
    }
}

/// Finds the workspace (preferred) or project to build.
pub(crate) fn find_container(repo: &Path) -> Option<Container> {
    find_container_detailed(repo).container
}

/// A project generator whose spec sits at the repository root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProjectGenerator {
    pub(crate) kind: ProjectKind,
    /// The spec file that marks the repository (`project.yml`, `Project.swift`).
    pub(crate) spec: &'static str,
    /// What `init` runs and writes to `.xcloom.json` as `project_generator`.
    pub(crate) command: &'static str,
    pub(crate) program: &'static str,
    pub(crate) args: &'static [&'static str],
}

pub(crate) const XCODEGEN: ProjectGenerator = ProjectGenerator {
    kind: ProjectKind::XcodeGen,
    spec: "project.yml",
    command: "xcodegen generate",
    program: "xcodegen",
    args: &["generate"],
};

pub(crate) const TUIST: ProjectGenerator = ProjectGenerator {
    kind: ProjectKind::Tuist,
    spec: "Project.swift",
    command: "tuist generate --no-open",
    program: "tuist",
    args: &["generate", "--no-open"],
};

/// What a repository is, as `init` and `build --dry-run` both report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProjectKind {
    Workspace,
    XcodeProject,
    XcodeGen,
    Tuist,
    SwiftPackage,
}

impl ProjectKind {
    /// The `project_kind` value in `--json`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::XcodeProject => "xcodeproj",
            Self::XcodeGen => "xcodegen",
            Self::Tuist => "tuist",
            Self::SwiftPackage => "swiftpm",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        [
            Self::Workspace,
            Self::XcodeProject,
            Self::XcodeGen,
            Self::Tuist,
            Self::SwiftPackage,
        ]
        .into_iter()
        .find(|k| k.as_str() == raw)
    }
}

/// The project in a repository before anything is generated: the Xcode container if one exists,
/// the generator spec at the root (which wins over a container it generated), and whether there is
/// a root `Package.swift`.
pub(crate) struct DetectedProject {
    pub(crate) search: ContainerSearch,
    pub(crate) generator: Option<ProjectGenerator>,
    pub(crate) has_package: bool,
}

impl DetectedProject {
    pub(crate) fn kind(&self) -> Option<ProjectKind> {
        if let Some(g) = &self.generator {
            return Some(g.kind);
        }
        match &self.search.container {
            Some(c) if c.kind == ContainerKind::Workspace => Some(ProjectKind::Workspace),
            Some(_) => Some(ProjectKind::XcodeProject),
            None if self.has_package => Some(ProjectKind::SwiftPackage),
            None => None,
        }
    }
}

/// The project as the first line of `init` names it: `project App.xcodeproj`,
/// `XcodeGen project.yml`, `SwiftPM package`, ...
pub(crate) fn describe_project(
    kind: Option<ProjectKind>,
    container: Option<(&ContainerKind, &str)>,
) -> String {
    let generated_by = match kind {
        Some(ProjectKind::XcodeGen) => Some(XCODEGEN),
        Some(ProjectKind::Tuist) => Some(TUIST),
        _ => None,
    };
    match (container, generated_by) {
        (Some((ContainerKind::Workspace, rel)), None) => format!("workspace {rel}"),
        (Some((ContainerKind::Project, rel)), None) => format!("project {rel}"),
        (Some((ContainerKind::Workspace, rel)), Some(g)) => {
            format!("workspace {rel} (generated from {})", g.spec)
        }
        (Some((ContainerKind::Project, rel)), Some(g)) => {
            format!("project {rel} (generated from {})", g.spec)
        }
        (None, Some(g)) if g.kind == ProjectKind::XcodeGen => format!("XcodeGen {}", g.spec),
        (None, Some(g)) => format!("Tuist {}", g.spec),
        (None, None) if kind == Some(ProjectKind::SwiftPackage) => "SwiftPM package".to_string(),
        (None, None) => "no project".to_string(),
    }
}

/// The one project detection `init` and `build --dry-run` share.
pub(crate) fn detect_project(repo: &Path) -> DetectedProject {
    let generator = if repo.join(XCODEGEN.spec).is_file() {
        Some(XCODEGEN)
    } else if repo.join(TUIST.spec).is_file() {
        Some(TUIST)
    } else {
        None
    };
    DetectedProject {
        search: find_container_detailed(repo),
        generator,
        has_package: repo.join("Package.swift").is_file(),
    }
}

/// Largest `project.yml` [`xcodegen_app_targets`] reads.
const MAX_XCODEGEN_SPEC_BYTES: u64 = 4 * 1024 * 1024;

/// Application targets declared in `<repo>/project.yml`, in name order: the schemes XcodeGen and
/// the direct engine build without a generated `.xcodeproj`. Targets with several platforms (which
/// XcodeGen renames per platform) and targets that come from `include:` files are not listed, and
/// an unreadable spec lists none, so callers fall back to detecting the scheme at build time.
pub(crate) fn xcodegen_app_targets(repo: &Path) -> Vec<String> {
    let path = repo.join(XCODEGEN.spec);
    let small_file = fs::symlink_metadata(&path)
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_XCODEGEN_SPEC_BYTES);
    let Some(raw) = small_file.then(|| fs::read_to_string(&path).ok()).flatten() else {
        return Vec::new();
    };
    let Ok(doc) = xcloom_sim::yaml::from_yaml_str::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    let mut names: Vec<String> = doc["targets"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, t)| t["type"].as_str() == Some("application") && !t["platform"].is_array())
        .map(|(name, _)| name.clone())
        .collect();
    names.sort();
    names
}

fn container_member_projects(container: &Container) -> Vec<PathBuf> {
    let mut projects = Vec::new();
    match container.kind {
        ContainerKind::Project => {
            if is_complete_xcodeproj(&container.path) {
                projects.push(container.path.clone());
            }
        }
        ContainerKind::Workspace => {
            if let Ok(ws) = parse_xcworkspace(&container.path) {
                for p in ws.projects {
                    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                    if stem != "Pods" && is_complete_xcodeproj(&p) && !projects.contains(&p) {
                        projects.push(p);
                    }
                }
            }
            if let Some(parent) = container.path.parent()
                && let Ok(entries) = fs::read_dir(parent)
            {
                let mut sibs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.extension().and_then(|s| s.to_str()) == Some("xcodeproj")
                            && p.file_stem().and_then(|s| s.to_str()) != Some("Pods")
                            && is_complete_xcodeproj(p)
                    })
                    .collect();
                sibs.sort();
                for s in sibs {
                    if !projects.contains(&s) {
                        projects.push(s);
                    }
                }
            }
        }
    }
    projects
}

/// Target platform context used when scoring competing platform schemes (e.g. `NetNewsWire-iOS`
/// vs `NetNewsWire` macOS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetPlatform {
    Ios,
    MacOs,
    #[allow(dead_code)]
    TvOs,
    #[allow(dead_code)]
    WatchOs,
    #[allow(dead_code)]
    VisionOs,
}

/// Enriched scheme candidate produced from `.xcscheme` XML, `.pbxproj` application targets, or
/// plain scheme name lists.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SchemeCandidate {
    pub(crate) name: String,
    /// True when `.xcscheme` XML contained buildable references that classify its product type.
    pub(crate) has_xml: bool,
    /// True when XML shows a runnable `.app` target and not an `.appex` extension scheme.
    pub(crate) is_primary_app: bool,
    pub(crate) is_extension: bool,
    pub(crate) primary_blueprint: Option<String>,
    pub(crate) primary_buildable_name: Option<String>,
}

impl SchemeCandidate {
    pub(crate) fn from_name(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    pub(crate) fn from_pbxproj_app_target(name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            primary_blueprint: Some(name.clone()),
            primary_buildable_name: Some(format!("{name}.app")),
            name,
            has_xml: false,
            is_primary_app: true,
            is_extension: false,
        }
    }
}

fn classify_xcscheme_xml(name: String, raw: &str) -> SchemeCandidate {
    let parsed = parse_xcscheme_xml(raw);
    let has_xml = !parsed.all_buildables.is_empty()
        || parsed.launch_runnable.is_some()
        || !parsed.build_entries.is_empty();
    if !has_xml {
        return SchemeCandidate::from_name(name);
    }

    let primary = select_primary_buildable(&parsed);
    let primary_blueprint = primary
        .map(|b| b.blueprint_name.clone())
        .filter(|s| !s.is_empty());
    let primary_buildable_name = primary
        .map(|b| b.buildable_name.clone())
        .filter(|s| !s.is_empty());

    // In Xcode, App Extension schemes list the `.appex` target in `<BuildActionEntries>` with
    // `buildForRunning="YES"` while setting `<LaunchAction>` to the host `.app`.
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

    // Require an active build-for-running `.app` entry when `<BuildActionEntries>` is present
    // (or `launch_is_app` if entries list only non-appex items and is non-empty) so UI-test
    // schemes with empty `<BuildActionEntries>` are not treated as buildable app schemes.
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
    }
}

/// Discovers shared schemes (`xcshareddata/xcschemes/*.xcscheme`) of the container (and for a
/// workspace, its member/sibling projects) along with parsed XML buildable metadata.
pub(crate) fn discover_shared_scheme_candidates(container: &Container) -> Vec<SchemeCandidate> {
    let confine_root = container.path.parent();
    let mut dirs = vec![container.path.clone()];
    if container.kind == ContainerKind::Workspace {
        for p in container_member_projects(container) {
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    let mut out: Vec<SchemeCandidate> = Vec::new();
    for d in dirs {
        let Ok(entries) = fs::read_dir(d.join("xcshareddata").join("xcschemes")) else {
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
            let cand = match read_scheme_file(&p, confine_root) {
                Ok(raw) => classify_xcscheme_xml(stem.to_string(), &raw),
                Err(_) => SchemeCandidate::from_name(stem),
            };
            out.push(cand);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Shared scheme names (`xcshareddata/xcschemes/*.xcscheme`) of the container; for a workspace
/// also those of the projects next to it.
pub(crate) fn shared_scheme_names(container: &Container) -> Vec<String> {
    discover_shared_scheme_candidates(container)
        .into_iter()
        .map(|c| c.name)
        .collect()
}

/// Extracts the body of a `PBXNativeTarget` object starting immediately after
/// `isa = PBXNativeTarget;`, advancing until its enclosing `{ ... }` block closes.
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

fn parse_pbxproj_app_targets_from_str(txt: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for part in txt.split("isa = PBXNativeTarget;").skip(1) {
        let body = extract_pbx_object_body(part);
        let mut is_app = false;
        let mut target_name: Option<String> = None;
        for stmt in body.split(';') {
            let t = stmt.trim();
            if let Some(rhs) = t.strip_prefix("productType =") {
                let v = rhs.trim().trim_matches('"');
                if v == "com.apple.product-type.application" {
                    is_app = true;
                }
            } else if target_name.is_none()
                && let Some(rhs) = t.strip_prefix("name =")
            {
                let name = rhs.trim().trim_matches('"').to_string();
                if !name.is_empty() {
                    target_name = Some(name);
                }
            }
        }
        if is_app
            && let Some(name) = target_name
            && !targets.contains(&name)
        {
            targets.push(name);
        }
    }
    targets.sort();
    targets
}

/// Parses native `.app` targets (`PBXNativeTarget` with `com.apple.product-type.application`)
/// directly from `project.pbxproj` when `xcshareddata/xcschemes` is empty or `xcodebuild -list`
/// fails (e.g. exit 74 due to stale `Package.resolved`).
pub(crate) fn pbxproj_app_target_names(container: &Container) -> Vec<String> {
    let mut out = Vec::new();
    for proj in container_member_projects(container) {
        let pbx = proj.join("project.pbxproj");
        if let Ok(txt) = fs::read_to_string(&pbx) {
            for t in parse_pbxproj_app_targets_from_str(&txt) {
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        }
    }
    out.sort();
    out
}

fn kill_child_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pgid = child.id() as libc::pid_t;
        if pgid > 0 {
            // Child was spawned with `process_group(0)`, so its PID is its PGID.
            // Killing `-pgid` terminates the child and every descendant holding stdout/stderr.
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<Output, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not run `{label}`: {e}"))?;

    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();
    let stdout_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut out) = child_stdout {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut err) = child_stderr {
            let _ = err.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_child_process_group(&mut child);
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(format!(
                        "`{label}` timed out after {}s",
                        timeout.as_secs().max(1)
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                kill_child_process_group(&mut child);
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(format!("waiting for `{label}` failed: {e}"));
            }
        }
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn xcodebuild_list_schemes_with(
    program: &str,
    repo: &Path,
    container: &Container,
    timeout: Duration,
) -> Result<Vec<String>, String> {
    let label = format!(
        "xcodebuild -list -json {} {}",
        container.xcodebuild_flag(),
        container.rel
    );
    let mut cmd = Command::new(program);
    cmd.args(["-list", "-json", "-disableAutomaticPackageResolution"])
        .args([container.xcodebuild_flag(), container.rel.as_str()])
        .current_dir(repo);
    let out = run_command_with_timeout(&mut cmd, timeout, &label)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = err.lines().filter(|l| !l.trim().is_empty()).collect();
        return Err(format!(
            "`{label}` failed ({}): {}",
            out.status,
            tail[tail.len().saturating_sub(3)..].join(" | ")
        ));
    }
    let v: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("`xcodebuild -list -json` printed invalid JSON: {e}"))?;
    Ok(v.get("workspace")
        .or_else(|| v.get("project"))
        .and_then(|o| o.get("schemes"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default())
}

/// Asks `xcodebuild -list -json` (found on `PATH`) for the container's schemes with a 30s timeout.
pub(crate) fn xcodebuild_list_schemes(
    repo: &Path,
    container: &Container,
) -> Result<Vec<String>, String> {
    xcodebuild_list_schemes_with("xcodebuild", repo, container, XCODEBUILD_LIST_TIMEOUT)
}

fn has_any_token(tokens: &[String], targets: &[&str]) -> bool {
    tokens.iter().any(|t| targets.contains(&t.as_str()))
}

fn scheme_platform_cue(cand: &SchemeCandidate) -> Option<TargetPlatform> {
    let mut tokens = split_tokens(&cand.name);
    if let Some(ref bp) = cand.primary_blueprint {
        tokens.extend(split_tokens(bp));
    }
    if has_any_token(&tokens, &["watch", "watchos", "watchapp", "watchkit"]) {
        return Some(TargetPlatform::WatchOs);
    }
    if has_any_token(&tokens, &["tvos", "appletv"]) {
        return Some(TargetPlatform::TvOs);
    }
    if has_any_token(&tokens, &["visionos", "xros"]) {
        return Some(TargetPlatform::VisionOs);
    }
    if has_any_token(&tokens, &["macos", "mac", "osx"]) {
        return Some(TargetPlatform::MacOs);
    }
    if has_any_token(&tokens, &["ios", "iphone", "ipad"]) {
        return Some(TargetPlatform::Ios);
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

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SchemeChoice {
    pub(crate) scheme: String,
    /// True when several app schemes existed and one was picked heuristically.
    pub(crate) guessed: bool,
    pub(crate) warnings: Vec<String>,
}

/// Picks the scheme to build from enriched candidates using XML `.app` classification, target
/// platform cues, container stem matching, and repository hints.
pub(crate) fn choose_scheme_for_context(
    candidates: &[SchemeCandidate],
    container_stem: &str,
    repo_hints: &[&str],
    platform: TargetPlatform,
) -> Result<SchemeChoice, String> {
    if candidates.is_empty() {
        return Err("no schemes found".to_string());
    }
    let all_names: Vec<String> = candidates.iter().map(|c| c.name.clone()).collect();
    if candidates.len() == 1 {
        return Ok(SchemeChoice {
            scheme: candidates[0].name.clone(),
            guessed: false,
            warnings: Vec::new(),
        });
    }

    let others = |picked: &str| -> Vec<String> {
        all_names
            .iter()
            .filter(|s| s.as_str() != picked)
            .cloned()
            .collect()
    };

    // Prefer XML-verified primary `.app` schemes whenever XML metadata identifies at least one.
    let any_xml_primary_app = candidates.iter().any(|c| c.has_xml && c.is_primary_app);
    let mut pool: Vec<&SchemeCandidate> = if any_xml_primary_app {
        candidates
            .iter()
            .filter(|c| c.is_primary_app && !c.is_extension && !is_non_app_scheme_name(&c.name))
            .collect()
    } else {
        candidates
            .iter()
            .filter(|c| !c.is_extension && !is_non_app_scheme_name(&c.name))
            .collect()
    };

    // Filter out schemes that explicitly target a different Apple platform when compatible schemes exist.
    let platform_compatible: Vec<&SchemeCandidate> = pool
        .iter()
        .copied()
        .filter(|c| match scheme_platform_cue(c) {
            Some(cue) => cue == platform,
            None => true,
        })
        .collect();
    if !platform_compatible.is_empty() {
        pool = platform_compatible;
    }

    if pool.len() == 1 {
        let picked = pool[0].name.clone();
        return Ok(SchemeChoice {
            warnings: vec![format!(
                "picked `{picked}`, the only runnable app scheme for this platform (others: {})",
                others(&picked).join(", ")
            )],
            scheme: picked,
            guessed: false,
        });
    }

    let stem_norm = normalize_alnum(container_stem);
    let repo_tokens = meaningful_repo_tokens(repo_hints);
    let any_matches_container_stem = pool.iter().any(|c| {
        let n = normalize_alnum(&c.name);
        let stripped = strip_platform_and_config_tokens(&c.name);
        !stem_norm.is_empty() && (n == stem_norm || stripped == stem_norm)
    });

    let mut scored: Vec<(i32, &SchemeCandidate, &'static str)> = Vec::with_capacity(pool.len());
    for cand in &pool {
        let mut score = 0i32;
        let mut reason = "its metadata and naming score highest";

        let name_norm = normalize_alnum(&cand.name);
        let stripped_norm = strip_platform_and_config_tokens(&cand.name);
        let name_tokens = split_tokens(&cand.name);

        // 1. Explicit target platform cue (`-iOS`, ` iOS`, `BlueprintName="...-iOS"`).
        if scheme_platform_cue(cand) == Some(platform) {
            score += 60;
            reason = "it matches the target platform";
        }

        // 2. Container stem matching (exact, normalized, platform-stripped, prefix, or `.app` BuildableName).
        if !stem_norm.is_empty() {
            if cand.name.eq_ignore_ascii_case(container_stem) {
                score += 100;
                reason = "it matches the project name";
            } else if name_norm == stem_norm {
                score += 95;
                reason = "it matches the project name";
            } else if stripped_norm == stem_norm {
                score += 90;
                reason = "it matches the project name and target platform";
            } else if name_norm.starts_with(&stem_norm) {
                score += 40;
                reason = "its name starts with the project name";
            } else if let Some(ref bname) = cand.primary_buildable_name {
                let bstem = bname.strip_suffix(".app").unwrap_or(bname);
                let bnorm = normalize_alnum(bstem);
                if bnorm == stem_norm {
                    score += 70;
                    reason = "its `.app` bundle name matches the project";
                } else if bnorm.starts_with(&stem_norm) {
                    score += 20;
                }
            }
        }

        // 3. Repository/parent-directory hint match (helps when `.xcodeproj` is generic like `Client.xcodeproj`).
        if !repo_tokens.is_empty() {
            if repo_tokens
                .iter()
                .any(|t| name_norm == *t || stripped_norm == *t)
            {
                score += 80;
                reason = "it matches the repository name";
            } else if repo_tokens
                .iter()
                .any(|t| name_norm.starts_with(t.as_str()))
            {
                score += 50;
            }
        }

        // 4. Configuration / channel / helper tie-breakers.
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

        scored.push((score, cand, reason));
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));

    if let Some(&(best_score, best_cand, reason)) = scored.first() {
        let second_score = scored.get(1).map(|x| x.0).unwrap_or(i32::MIN);
        if best_score > 0 && best_score > second_score {
            let picked = best_cand.name.clone();
            return Ok(SchemeChoice {
                warnings: vec![format!(
                    "guessed `{picked}` because {reason}; other schemes: {} (pass --scheme to choose)",
                    others(&picked).join(", ")
                )],
                scheme: picked,
                guessed: true,
            });
        }
    }

    Err(format!(
        "found several schemes and none is clearly the app: {}",
        all_names.join(", ")
    ))
}

/// Picks the scheme to build from plain scheme name candidates (defaulting to iOS platform cues),
/// or explains why it cannot.
pub(crate) fn choose_scheme(
    candidates: &[String],
    container_stem: &str,
) -> Result<SchemeChoice, String> {
    let enriched: Vec<SchemeCandidate> =
        candidates.iter().map(SchemeCandidate::from_name).collect();
    choose_scheme_for_context(&enriched, container_stem, &[], TargetPlatform::Ios)
}

/// The absolute, symlink-free path of the `--repo` directory. A path that does not exist is
/// `repo_not_found` ("no directory at <path>") and a path that is not a directory is
/// `invalid_repo`, so a mistyped `--repo` gets a usage-level error instead of a bare
/// `No such file or directory`. `error_guidance` turns either into `xcloom <command> --repo
/// <path/to/App>` for the command that failed.
const REPO_FLAG_TAKES: &str =
    "--repo takes the folder that holds the Xcode project or Package.swift";

pub(crate) fn resolve_repo_dir(repo: impl AsRef<Path>) -> anyhow::Result<PathBuf> {
    let repo = repo.as_ref();
    match fs::metadata(repo) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(crate::output::CliError::err(
                "repo_not_found",
                format!("no directory at {}; {REPO_FLAG_TAKES}", repo.display()),
            ));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(crate::output::CliError::err(
                "invalid_repo",
                format!("{} is a file; {REPO_FLAG_TAKES}", repo.display()),
            ));
        }
        _ => {}
    }
    use anyhow::Context as _;
    fs::canonicalize(repo).with_context(|| format!("resolving --repo {}", repo.display()))
}

/// The one `project_not_found` error for commands that build or test the project in `repo_dir`
/// (`build`, `archive`, `testflight`, `test`): fails when no Xcode container, SwiftPM or project
/// generator manifest, or `.xcloom.json` project is found there or in the standard
/// sub-directories. `next_step` tells the user what to run instead.
/// `project_not_found` unless `repo_dir` (or its app sub-directories) holds something `xcloom
/// <command>` can build. The message names the one next step that works from anywhere.
pub(crate) fn require_local_project(
    repo_dir: &Path,
    vcfg: Option<&XCLoomRepoConfig>,
    command: &str,
) -> anyhow::Result<()> {
    if has_local_project(repo_dir, vcfg) {
        return Ok(());
    }
    let facts = crate::error_guidance::ErrorFacts {
        next_command: child_project_dir(repo_dir).map(|dir| {
            let shown = std::env::current_dir()
                .ok()
                .and_then(|cwd| dir.strip_prefix(cwd).ok().map(Path::to_path_buf))
                .filter(|rel| !rel.as_os_str().is_empty())
                .unwrap_or(dir);
            let shown = shown.to_string_lossy();
            let quoted = shlex::try_quote(&shown).map_or_else(|_| shown.to_string(), |q| q.into());
            format!("xcloom {command} --repo {quoted}")
        }),
        ..Default::default()
    };
    Err(crate::output::CliError::with_facts(
        "project_not_found",
        format!(
            "no Xcode project, workspace, Package.swift or project.yml in {}\n  \
             run it from your app folder, or: xcloom {command} --repo path/to/App",
            repo_dir.display()
        ),
        facts,
    ))
}

/// The first direct sub-directory of `repo_dir` (in name order) holding a project
/// [`has_local_project`] accepts, so `project_not_found` can name the `--repo` to pass. Hidden
/// and dependency directories are skipped and at most 256 entries are read.
fn child_project_dir(repo_dir: &Path) -> Option<PathBuf> {
    const SKIP: &[&str] = &["node_modules", "Pods", "Carthage", "build", "DerivedData"];
    let mut dirs: Vec<PathBuf> = fs::read_dir(repo_dir)
        .ok()?
        .take(256)
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| !n.starts_with('.') && !SKIP.contains(&n))
        })
        .map(|e| e.path())
        .collect();
    dirs.sort();
    dirs.into_iter().find(|d| has_local_project(d, None))
}

fn has_local_project(repo_dir: &Path, vcfg: Option<&XCLoomRepoConfig>) -> bool {
    if find_container(repo_dir).is_some() {
        return true;
    }
    if let Some(cfg) = vcfg
        && (!cfg.workspace.trim().is_empty()
            || !cfg.project.trim().is_empty()
            || !cfg.project_generator.trim().is_empty())
    {
        return true;
    }
    let has_manifest = |dir: &Path| {
        dir.join("Package.swift").is_file()
            || dir.join("project.yml").is_file()
            || dir.join("project.yaml").is_file()
            || dir.join("Project.swift").is_file()
    };
    if has_manifest(repo_dir) {
        return true;
    }
    PROJECT_SEARCH_SUBDIRS
        .iter()
        .any(|sub| has_manifest(&repo_dir.join(sub)))
}

#[cfg(test)]
#[path = "project_detect_tests.rs"]
mod tests;
