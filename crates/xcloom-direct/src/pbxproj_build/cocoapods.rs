//! Pre-generated CocoaPods (`Pods/Pods.xcodeproj` + `Pods/Manifest.lock`) project metadata,
//! built-in variable defaults (`PODS_ROOT`, `PODS_CONFIGURATION_BUILD_DIR`,
//! `PODS_XCFRAMEWORKS_BUILD_DIR`, `PODS_TARGET_SRCROOT`), cross-project target wiring,
//! vendored `.xcframework` discovery, and cache-key file collection.

use super::{
    c99_ext_identifier, ensure_path_confined_to_source_root, split_shell_words,
    substitute_build_variables, PbxProject, ResolvedPbxTarget,
};
use anyhow::{bail, Context, Result};
use plist::Value as PlistValue;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Parsed entry from the `PODS:` section of a CocoaPods `Podfile.lock` / `Manifest.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodfileLockPod {
    /// Full pod or subspec name (e.g. `"AFNetworking"`, `"AFNetworking/NSURLSession"`).
    pub name: String,
    /// Root pod name before any `/` subspec separator (e.g. `"AFNetworking"`).
    pub root_pod: String,
    /// Resolved version string (e.g. `"4.0.1"`, `"4.33.0-SNAPSHOT"`, `"12.0.0-lite"`).
    pub version: String,
    /// Direct pod/subspec dependencies declared under this entry.
    pub dependencies: Vec<String>,
}

/// Structured representation of a CocoaPods `Podfile.lock` / `Pods/Manifest.lock` YAML file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedPodfileLock {
    pub pods: Vec<PodfileLockPod>,
    pub dependencies: Vec<String>,
    /// External source paths/options (`EXTERNAL SOURCES:` mapping pod name -> `:path` / `:git` / `:podspec`).
    pub external_sources: BTreeMap<String, BTreeMap<String, String>>,
    /// Per-root-pod SHA-1 checksums (`SPEC CHECKSUMS:`).
    pub spec_checksums: BTreeMap<String, String>,
    pub podfile_checksum: Option<String>,
    pub cocoapods_version: Option<String>,
}

fn parse_pod_name_and_version(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if let Some(open) = trimmed.rfind(" (")
        && let Some(inner) = trimmed[open + 2..].strip_suffix(')')
    {
        let name = trimmed[..open].trim().to_string();
        let ver = inner.trim().to_string();
        if !name.is_empty() && !ver.is_empty() {
            return (name, ver);
        }
    }
    (trimmed.to_string(), String::new())
}

/// Parse a CocoaPods `Podfile.lock` or `Pods/Manifest.lock` YAML document.
///
/// Handles both bare pod entries (`- Foo (1.0.0)`) and entries with nested dependency lists
/// (`- Foo/Sub (1.0.0-SNAPSHOT): [Bar (~> 2.0)]`), pre-release versions, `EXTERNAL SOURCES:` with
/// Ruby symbol keys (`:path`, `:git`, `:podspec`), `SPEC CHECKSUMS:`, `PODFILE CHECKSUM:`, and
/// `COCOAPODS:`.
pub fn parse_podfile_lock_str(raw: &str) -> Result<ParsedPodfileLock> {
    let clean = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let doc: serde_json::Value = xcloom_sim::yaml::from_yaml_str(clean)
        .context("parsing Podfile.lock / Manifest.lock YAML")?;
    let Some(map) = doc.as_object() else {
        bail!("Podfile.lock root must be a YAML mapping");
    };

    let get_key = |k: &str| map.get(k);

    let mut out = ParsedPodfileLock::default();

    if let Some(pods_seq) = get_key("PODS").and_then(|v| v.as_array()) {
        for item in pods_seq {
            if let Some(s) = item.as_str() {
                let (name, version) = parse_pod_name_and_version(s);
                let root_pod = name.split('/').next().unwrap_or(&name).to_string();
                out.pods.push(PodfileLockPod {
                    name,
                    root_pod,
                    version,
                    dependencies: Vec::new(),
                });
            } else if let Some(entry_map) = item.as_object() {
                for (k, v) in entry_map {
                    let (name, version) = parse_pod_name_and_version(k);
                    let root_pod = name.split('/').next().unwrap_or(&name).to_string();
                    let deps = v
                        .as_array()
                        .map(|seq| {
                            seq.iter()
                                .filter_map(|d| d.as_str().map(|s| s.trim().to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    out.pods.push(PodfileLockPod {
                        name,
                        root_pod,
                        version,
                        dependencies: deps,
                    });
                }
            }
        }
    }

    if let Some(deps_seq) = get_key("DEPENDENCIES").and_then(|v| v.as_array()) {
        for d in deps_seq {
            if let Some(s) = d.as_str() {
                out.dependencies.push(s.trim().to_string());
            }
        }
    }

    if let Some(ext_map) = get_key("EXTERNAL SOURCES").and_then(|v| v.as_object()) {
        for (pod_name, v) in ext_map {
            let mut inner = BTreeMap::new();
            if let Some(sub) = v.as_object() {
                for (sk, sv) in sub {
                    if let Some(svs) = sv.as_str() {
                        inner.insert(sk.trim().to_string(), svs.trim().to_string());
                    }
                }
            }
            out.external_sources
                .insert(pod_name.trim().to_string(), inner);
        }
    }

    if let Some(cs_map) = get_key("SPEC CHECKSUMS").and_then(|v| v.as_object()) {
        for (k, v) in cs_map {
            if let Some(vs) = v.as_str() {
                out.spec_checksums
                    .insert(k.trim().to_string(), vs.trim().to_string());
            }
        }
    }

    out.podfile_checksum = get_key("PODFILE CHECKSUM")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string());
    out.cocoapods_version = get_key("COCOAPODS").and_then(|v| {
        v.as_str()
            .map(|s| s.trim().to_string())
            .or_else(|| v.as_f64().map(|n| n.to_string()))
    });

    Ok(out)
}

/// Xcode product type for CocoaPods / app resource bundle targets (`*.bundle`).
pub const PRODUCT_TYPE_RESOURCE_BUNDLE: &str = "com.apple.product-type.bundle";

/// True when `path` points to a CocoaPods generated `Pods.xcodeproj` container.
pub fn is_pods_xcodeproj_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xcodeproj"))
        && path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s == "Pods")
}

/// Return the `Pods/` directory containing `pods_xcodeproj` when both `project.pbxproj` and
/// `Manifest.lock` exist on disk.
pub fn verified_generated_pods_root(pods_xcodeproj: &Path) -> Option<PathBuf> {
    if !is_pods_xcodeproj_path(pods_xcodeproj) {
        return None;
    }
    if !pods_xcodeproj.join("project.pbxproj").is_file() {
        return None;
    }
    let pods_dir = pods_xcodeproj.parent()?;
    if !pods_dir.join("Manifest.lock").is_file() {
        return None;
    }
    Some(pods_dir.to_path_buf())
}

/// Inject level-0 CocoaPods built-in defaults (`BUILD_DIR`, `PODS_ROOT`, `PODS_BUILD_DIR`,
/// `PODS_CONFIGURATION_BUILD_DIR`, `PODS_XCFRAMEWORKS_BUILD_DIR`, `PODS_PODFILE_DIR_PATH`,
/// and for `Pods/Pods.xcodeproj` targets `PODS_TARGET_SRCROOT`) whenever a `Pods/` directory
/// exists under `source_root` or `confine_root`.
///
/// Because these sit at level 0 of `SettingsStack`, any explicit assignment in `Pods-*.xcconfig`,
/// target `buildSettings`, or `extra_build_settings` cleanly overrides them.
pub(super) fn inject_cocoapods_builtin_settings(
    builtins: &mut BTreeMap<String, String>,
    source_root: &Path,
    confine_root: &Path,
    pbxproj_path: &Path,
) {
    let is_pods_proj = pbxproj_path.parent().is_some_and(is_pods_xcodeproj_path);
    let pods_root = if is_pods_proj {
        Some(source_root.to_path_buf())
    } else if source_root.join("Pods").is_dir() {
        Some(source_root.join("Pods"))
    } else if confine_root.join("Pods").is_dir() {
        Some(confine_root.join("Pods"))
    } else {
        None
    };

    let Some(pods_root) = pods_root else {
        return;
    };

    let build_dir_str = pods_root.join("Build").display().to_string();
    builtins.entry("BUILD_DIR".into()).or_insert(build_dir_str);
    builtins
        .entry("PODS_ROOT".into())
        .or_insert_with(|| pods_root.display().to_string());
    builtins
        .entry("PODS_BUILD_DIR".into())
        .or_insert_with(|| "$(BUILD_DIR)".into());
    builtins
        .entry("PODS_CONFIGURATION_BUILD_DIR".into())
        .or_insert_with(|| "$(PODS_BUILD_DIR)/$(CONFIGURATION)$(EFFECTIVE_PLATFORM_NAME)".into());
    builtins
        .entry("PODS_XCFRAMEWORKS_BUILD_DIR".into())
        .or_insert_with(|| "$(PODS_CONFIGURATION_BUILD_DIR)/XCFrameworkIntermediates".into());
    if let Some(podfile_dir) = pods_root.parent() {
        builtins
            .entry("PODS_PODFILE_DIR_PATH".into())
            .or_insert_with(|| podfile_dir.display().to_string());
    }
    if is_pods_proj {
        builtins
            .entry("PODS_TARGET_SRCROOT".into())
            .or_insert_with(|| "$(PODS_ROOT)/$(TARGET_NAME)".into());
    }
}

/// Collect `Pods/Manifest.lock` and all `Pods/**/*.xcconfig` (`Pods/*.xcconfig` and
/// `Pods/Target Support Files/**/*.xcconfig`) relevant to `root` in deterministic sorted order
/// so plan, compile, and link cache keys invalidate cleanly after `pod install`.
pub fn collect_cocoapods_cache_input_files(root: &Path, out: &mut Vec<PathBuf>) {
    let mut candidate_pods_dirs: Vec<PathBuf> = Vec::new();
    if root.join("Manifest.lock").is_file() || root.join("Target Support Files").is_dir() {
        candidate_pods_dirs.push(root.to_path_buf());
    }
    let child_pods = root.join("Pods");
    if child_pods.is_dir() && !candidate_pods_dirs.contains(&child_pods) {
        candidate_pods_dirs.push(child_pods);
    }

    for pods_dir in candidate_pods_dirs {
        let manifest_lock = pods_dir.join("Manifest.lock");
        if manifest_lock.is_file() {
            out.push(manifest_lock);
        }
        if let Ok(rd) = fs::read_dir(&pods_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("xcconfig"))
                {
                    out.push(p);
                }
            }
        }
        let tsf = pods_dir.join("Target Support Files");
        if tsf.is_dir() {
            collect_xcconfigs_bounded(&tsf, 0, out);
        }
    }
    out.sort();
    out.dedup();
}

fn collect_xcconfigs_bounded(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 4 || !dir.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for p in children {
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() {
            continue;
        }
        if sm.is_dir() {
            collect_xcconfigs_bounded(&p, depth + 1, out);
        } else if sm.is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("xcconfig"))
        {
            out.push(p);
        }
    }
}

#[derive(Default)]
struct VendoredPodsXcFrameworkIndex {
    /// Lowercase stem / framework name / library name -> `.xcframework` paths
    by_name: BTreeMap<String, Vec<PathBuf>>,
    /// Lowercase top-level Pod folder name (`Pods/<Pod>/...`) -> `.xcframework` paths
    by_pod_folder: BTreeMap<String, Vec<PathBuf>>,
}

impl VendoredPodsXcFrameworkIndex {
    fn build(pods_root: &Path) -> Self {
        let mut idx = Self::default();
        if !pods_root.is_dir() {
            return idx;
        }
        idx.walk(pods_root, pods_root, 0);
        for v in idx.by_name.values_mut() {
            v.sort();
            v.dedup();
        }
        for v in idx.by_pod_folder.values_mut() {
            v.sort();
            v.dedup();
        }
        idx
    }

    fn walk(&mut self, pods_root: &Path, dir: &Path, depth: usize) {
        if depth > 5 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();
        for p in children {
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname.starts_with('.') {
                continue;
            }
            if depth == 0
                && matches!(
                    fname,
                    "Build" | "Headers" | "Target Support Files" | "Pods.xcodeproj"
                )
            {
                continue;
            }
            let Ok(sm) = fs::symlink_metadata(&p) else {
                continue;
            };
            if sm.file_type().is_symlink() || !sm.is_dir() {
                continue;
            }
            if p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("xcframework"))
                && p.join("Info.plist").is_file()
            {
                self.register(pods_root, &p);
                continue;
            }
            self.walk(pods_root, &p, depth + 1);
        }
    }

    fn register(&mut self, pods_root: &Path, xcf_dir: &Path) {
        if let Some(stem) = xcf_dir.file_stem().and_then(|s| s.to_str()) {
            let low = stem.to_ascii_lowercase();
            self.by_name
                .entry(low.clone())
                .or_default()
                .push(xcf_dir.to_path_buf());
            if let Some(stripped) = low.strip_prefix("lib")
                && !stripped.is_empty()
            {
                self.by_name
                    .entry(stripped.to_string())
                    .or_default()
                    .push(xcf_dir.to_path_buf());
            }
        }
        if let Ok(rel) = xcf_dir.strip_prefix(pods_root)
            && let Some(first) = rel.components().next()
        {
            let pod = first.as_os_str().to_string_lossy().to_ascii_lowercase();
            self.by_pod_folder
                .entry(pod)
                .or_default()
                .push(xcf_dir.to_path_buf());
        }
        // Index `AvailableLibraries[*].LibraryPath` names from `Info.plist` so xcframeworks whose
        // inner framework/library name differs from the `.xcframework` filename still match `-framework`/`-l`.
        if let Ok(PlistValue::Dictionary(dict)) = PlistValue::from_file(xcf_dir.join("Info.plist"))
            && let Some(PlistValue::Array(libs)) = dict.get("AvailableLibraries")
        {
            for item in libs {
                if let Some(lib_path) = item
                    .as_dictionary()
                    .and_then(|d| d.get("LibraryPath"))
                    .and_then(|v| v.as_string())
                    && let Some(stem) = Path::new(lib_path).file_stem().and_then(|s| s.to_str())
                {
                    let low = stem.to_ascii_lowercase();
                    self.by_name
                        .entry(low.clone())
                        .or_default()
                        .push(xcf_dir.to_path_buf());
                    if let Some(stripped) = low.strip_prefix("lib")
                        && !stripped.is_empty()
                    {
                        self.by_name
                            .entry(stripped.to_string())
                            .or_default()
                            .push(xcf_dir.to_path_buf());
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PodPlatformFamily {
    Ios,
    MacOs,
    WatchOs,
    TvOs,
    VisionOs,
}

impl PodPlatformFamily {
    fn from_platform_token(tok: &str) -> Option<Self> {
        let low = tok.trim().to_ascii_lowercase();
        if low.contains("iphone") || low == "ios" {
            Some(Self::Ios)
        } else if low.contains("macos") || low == "osx" {
            Some(Self::MacOs)
        } else if low.contains("watch") {
            Some(Self::WatchOs)
        } else if low.contains("appletv") || low == "tvos" {
            Some(Self::TvOs)
        } else if low.contains("xros") || low.contains("xrsimulator") || low.contains("vision") {
            Some(Self::VisionOs)
        } else {
            None
        }
    }

    fn from_target_name_suffix(name: &str) -> Option<Self> {
        let low = name.to_ascii_lowercase();
        if low.ends_with("-ios") || low.ends_with("_ios") {
            Some(Self::Ios)
        } else if low.ends_with("-macos") || low.ends_with("_macos") || low.ends_with("-osx") {
            Some(Self::MacOs)
        } else if low.ends_with("-watchos") || low.ends_with("_watchos") {
            Some(Self::WatchOs)
        } else if low.ends_with("-tvos") || low.ends_with("_tvos") {
            Some(Self::TvOs)
        } else if low.ends_with("-visionos") || low.ends_with("_visionos") || low.ends_with("-xros")
        {
            Some(Self::VisionOs)
        } else {
            None
        }
    }

    fn suffix(self) -> &'static str {
        match self {
            Self::Ios => "iOS",
            Self::MacOs => "macOS",
            Self::WatchOs => "watchOS",
            Self::TvOs => "tvOS",
            Self::VisionOs => "visionOS",
        }
    }
}

fn infer_target_platform_family(target: &ResolvedPbxTarget) -> Option<PodPlatformFamily> {
    if let Some(sdk) = target
        .build_settings
        .get("SDKROOT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
        && let Some(fam) = PodPlatformFamily::from_platform_token(sdk)
    {
        return Some(fam);
    }
    if let Some(sp) = target
        .build_settings
        .get("SUPPORTED_PLATFORMS")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let mut fams = Vec::new();
        for tok in split_shell_words(sp) {
            if let Some(fam) = PodPlatformFamily::from_platform_token(&tok)
                && !fams.contains(&fam)
            {
                fams.push(fam);
            }
        }
        if fams.len() == 1 {
            return Some(fams[0]);
        }
    }
    if let Some(eff) = target
        .build_settings
        .get("EFFECTIVE_PLATFORM_NAME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        && let Some(fam) = PodPlatformFamily::from_platform_token(eff)
    {
        return Some(fam);
    }
    PodPlatformFamily::from_target_name_suffix(&target.name)
}

struct PodTargetIndexEntry {
    namespaced_id: String,
    name: String,
    product_name: String,
    module_name: String,
    product_type: String,
    platform_family: Option<PodPlatformFamily>,
}

fn target_uses_cocoapods(target: &ResolvedPbxTarget) -> bool {
    target
        .build_settings
        .get("PODS_ROOT")
        .is_some_and(|v| !v.trim().is_empty())
        && (target
            .build_settings
            .get("GCC_PREPROCESSOR_DEFINITIONS")
            .is_some_and(|v| v.contains("COCOAPODS"))
            || target
                .build_settings
                .get("OTHER_SWIFT_FLAGS")
                .is_some_and(|v| v.contains("COCOAPODS"))
            || target
                .build_settings
                .get("OTHER_LDFLAGS")
                .is_some_and(|v| !v.trim().is_empty())
            || target
                .build_settings
                .get("FRAMEWORK_SEARCH_PATHS")
                .is_some_and(|v| v.contains("Pods"))
            || target
                .shell_script_phases
                .iter()
                .any(|p| p.name.starts_with("[CP]")))
}

fn push_confined_xcframework(target: &mut ResolvedPbxTarget, xcf: &Path, confine_root: &Path) {
    if !xcf.is_dir() || !xcf.join("Info.plist").is_file() {
        return;
    }
    if ensure_path_confined_to_source_root(xcf, confine_root, "CocoaPods vendored .xcframework")
        .is_err()
    {
        return;
    }
    if !target.xcframeworks.iter().any(|p| p == xcf) {
        target.xcframeworks.push(xcf.to_path_buf());
    }
}

/// Wire cross-project CocoaPods dependencies from app/extension targets into `Pods/Pods.xcodeproj`
/// (via `OTHER_LDFLAGS` `-l`/`-framework` and umbrella `Pods-<Target>` targets) and attach any
/// vendored `.xcframework` slices referenced through `Pods-*.xcconfig` (`FRAMEWORK_SEARCH_PATHS`,
/// `OTHER_LDFLAGS`, or `[CP] Copy XCFrameworks` script inputs).
pub(super) fn resolve_cocoapods_workspace_wiring(
    parsed_members: &mut [(PathBuf, PbxProject)],
    pods_member_idx: usize,
    pods_root: &Path,
    confine_root: &Path,
) {
    let mut pod_targets: Vec<PodTargetIndexEntry> = Vec::new();
    let mut pod_target_ids: BTreeSet<String> = BTreeSet::new();
    for t in &parsed_members[pods_member_idx].1.targets {
        pod_target_ids.insert(t.id.clone());
        pod_targets.push(PodTargetIndexEntry {
            namespaced_id: t.id.clone(),
            name: t.name.clone(),
            product_name: t.product_name.clone(),
            module_name: t.module_name.clone(),
            product_type: t.product_type.clone(),
            platform_family: infer_target_platform_family(t),
        });
    }

    let find_pod_target = |raw_name: &str,
                           requester_platform: Option<PodPlatformFamily>|
     -> Option<&PodTargetIndexEntry> {
        let stripped = raw_name.strip_prefix("lib").unwrap_or(raw_name);
        let c99 = c99_ext_identifier(raw_name);
        let platform_scoped_name =
            requester_platform.map(|pf| format!("{raw_name}-{}", pf.suffix()));
        let platform_scoped_stripped =
            requester_platform.map(|pf| format!("{stripped}-{}", pf.suffix()));

        let mut best: Option<(u8, &PodTargetIndexEntry)> = None;
        for pt in &pod_targets {
            if !matches!(
                pt.product_type.as_str(),
                "com.apple.product-type.framework"
                    | "com.apple.product-type.library.static"
                    | "com.apple.product-type.library.dynamic"
            ) {
                continue;
            }
            let scoped_name_hit = platform_scoped_name
                .as_deref()
                .is_some_and(|s| pt.name.eq_ignore_ascii_case(s))
                || platform_scoped_stripped
                    .as_deref()
                    .is_some_and(|s| pt.name.eq_ignore_ascii_case(s));
            let name_hit = scoped_name_hit
                || pt.name == raw_name
                || pt.product_name == raw_name
                || pt.module_name == raw_name
                || pt.product_name == stripped
                || pt.name == stripped
                || pt.module_name == c99;
            if !name_hit {
                continue;
            }

            // Rank platform-matching Pod target variants strictly above cross-platform matches:
            // 0: explicit `<Pod>-<Platform>` name match on the requester's platform
            // 1: product/module match with matching platform family
            // 2: platform-agnostic pod target (no SDKROOT/SUPPORTED_PLATFORMS/suffix)
            // 3: fallback to another platform only if no matching/agnostic variant exists
            let rank = match (requester_platform, pt.platform_family) {
                (Some(req), Some(pf)) if req == pf && scoped_name_hit => 0u8,
                (Some(req), Some(pf)) if req == pf => 1u8,
                (_, None) => 2u8,
                _ => 3u8,
            };
            if best.is_none_or(|(br, _)| rank < br) {
                best = Some((rank, pt));
            }
        }
        best.map(|(_, pt)| pt)
    };

    let xcf_index = VendoredPodsXcFrameworkIndex::build(pods_root);

    for (m_idx, (_, mproj)) in parsed_members.iter_mut().enumerate() {
        let is_pods_member = m_idx == pods_member_idx;
        for t in &mut mproj.targets {
            let requester_platform = infer_target_platform_family(t);
            // 1. Wire CocoaPods library/framework targets referenced via `OTHER_LDFLAGS` or umbrella
            //    `Pods-<Target>` in non-Pods members.
            if !is_pods_member && target_uses_cocoapods(t) {
                let already_linked_pods_umbrella = t
                    .dependency_target_ids
                    .iter()
                    .any(|dep_id| pod_target_ids.contains(dep_id));
                if !already_linked_pods_umbrella {
                    let umbrella_candidates = [
                        format!("Pods-{}", t.name),
                        format!("Pods-{}", t.product_name),
                        format!("Pods_{}", c99_ext_identifier(&t.name)),
                    ];
                    for cand in &umbrella_candidates {
                        if let Some(up) = find_pod_target(cand, requester_platform) {
                            if !t.dependency_target_ids.contains(&up.namespaced_id) {
                                t.dependency_target_ids.push(up.namespaced_id.clone());
                            }
                            break;
                        }
                    }
                }
            }

            // 2. Inspect `OTHER_LDFLAGS` for `-l<Pod>` / `-framework <Pod>` -> wire Pod target deps
            //    or attach vendored `.xcframework` slices from `Pods/`.
            let other_ldflags_tokens: Vec<String> = t
                .build_settings
                .get("OTHER_LDFLAGS")
                .map(|s| split_shell_words(s))
                .unwrap_or_default();
            let mut ld_i = 0usize;
            while ld_i < other_ldflags_tokens.len() {
                let tok = other_ldflags_tokens[ld_i].as_str();
                if tok == "-framework" || tok == "-weak_framework" {
                    if let Some(fw_name) = other_ldflags_tokens.get(ld_i + 1) {
                        if !is_pods_member {
                            if let Some(up) = find_pod_target(fw_name, requester_platform) {
                                if !t.dependency_target_ids.contains(&up.namespaced_id) {
                                    t.dependency_target_ids.push(up.namespaced_id.clone());
                                }
                                t.system_frameworks
                                    .retain(|f| f != fw_name && f != &up.product_name);
                            } else if let Some(xcfs) =
                                xcf_index.by_name.get(&fw_name.to_ascii_lowercase())
                            {
                                for xcf in xcfs {
                                    push_confined_xcframework(t, xcf, confine_root);
                                }
                                t.system_frameworks.retain(|f| f != fw_name);
                            }
                        } else if let Some(xcfs) =
                            xcf_index.by_name.get(&fw_name.to_ascii_lowercase())
                        {
                            for xcf in xcfs {
                                push_confined_xcframework(t, xcf, confine_root);
                            }
                            t.system_frameworks.retain(|f| f != fw_name);
                        }
                    }
                    ld_i += 2;
                    continue;
                }
                let lib_name_opt = if tok == "-l" {
                    ld_i += 1;
                    other_ldflags_tokens.get(ld_i).map(String::as_str)
                } else {
                    tok.strip_prefix("-l").filter(|s| !s.is_empty())
                };
                if let Some(lib_name) = lib_name_opt {
                    if !is_pods_member {
                        if let Some(up) = find_pod_target(lib_name, requester_platform) {
                            if !t.dependency_target_ids.contains(&up.namespaced_id) {
                                t.dependency_target_ids.push(up.namespaced_id.clone());
                            }
                            t.system_libraries
                                .retain(|l| l != lib_name && l != &up.product_name);
                        } else if let Some(xcfs) =
                            xcf_index.by_name.get(&lib_name.to_ascii_lowercase())
                        {
                            for xcf in xcfs {
                                push_confined_xcframework(t, xcf, confine_root);
                            }
                            t.system_libraries.retain(|l| l != lib_name);
                        }
                    } else if let Some(xcfs) = xcf_index.by_name.get(&lib_name.to_ascii_lowercase())
                    {
                        for xcf in xcfs {
                            push_confined_xcframework(t, xcf, confine_root);
                        }
                        t.system_libraries.retain(|l| l != lib_name);
                    }
                }
                ld_i += 1;
            }

            // 3. Inspect `FRAMEWORK_SEARCH_PATHS` for `${PODS_XCFRAMEWORKS_BUILD_DIR}/<Pod>` and
            //    directories inside `PODS_ROOT` containing vendored `*.xcframework` bundles.
            let xcf_build_dir = t
                .build_settings
                .get("PODS_XCFRAMEWORKS_BUILD_DIR")
                .cloned()
                .unwrap_or_default();
            if let Some(raw_fw_paths) = t.build_settings.get("FRAMEWORK_SEARCH_PATHS").cloned() {
                let expanded_fw = substitute_build_variables(&raw_fw_paths, &t.build_settings);
                for tok in split_shell_words(&expanded_fw) {
                    if tok.is_empty() || tok == "$(inherited)" {
                        continue;
                    }
                    if !xcf_build_dir.is_empty() {
                        let prefix = format!("{}/", xcf_build_dir.trim_end_matches('/'));
                        if let Some(rest) = tok.strip_prefix(&prefix) {
                            if let Some(pod_seg) = rest.split('/').next().filter(|s| !s.is_empty())
                            {
                                let low = pod_seg.to_ascii_lowercase();
                                if let Some(xcfs) = xcf_index
                                    .by_pod_folder
                                    .get(&low)
                                    .or_else(|| xcf_index.by_name.get(&low))
                                {
                                    for xcf in xcfs {
                                        push_confined_xcframework(t, xcf, confine_root);
                                    }
                                }
                            }
                            continue;
                        }
                    }
                    let cand = PathBuf::from(&tok);
                    if cand.is_dir()
                        && cand.starts_with(pods_root)
                        && let Ok(rd) = fs::read_dir(&cand)
                    {
                        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                        entries.sort();
                        for entry in entries {
                            if entry
                                .extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("xcframework"))
                            {
                                push_confined_xcframework(t, &entry, confine_root);
                            }
                        }
                    }
                }
            }

            // 4. Inspect `[CP] Copy XCFrameworks` phase `inputPaths` for explicit `.xcframework` paths.
            let script_xcfs: Vec<PathBuf> = t
                .shell_script_phases
                .iter()
                .filter(|p| p.name.starts_with("[CP] Copy XCFrameworks"))
                .flat_map(|p| p.input_paths.iter())
                .map(|raw| PathBuf::from(substitute_build_variables(raw, &t.build_settings)))
                .filter(|p| {
                    p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("xcframework"))
                })
                .collect();
            for xcf in script_xcfs {
                push_confined_xcframework(t, &xcf, confine_root);
            }
        }
    }
}
