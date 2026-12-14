//! Target, `.dev` bundle ID, and `.entitlements` discovery for `xcloom provision --dev-for <repo-or-app>`.
//!
//! Uses `xcloom-pack`'s canonical `dev_root_ids` / `plan_nested_bundles` / `rewrite_nested_bundle_id`
//! rules so every main app, `.appex`, Watch app, Watch extension, and App Clip derives the exact
//! same `.dev` bundle ID that `xcloom preview` and `xcloom ota --side-by-side` sign.

use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use xcloom_asc::{
    compute_dev_manual_checklist, DevProvisionDiscoverySummary, DevProvisionTargetSummary,
    ManualChecklistItem,
};
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_safe::read_bounded_regular_bytes;
use xcloom_direct::ResolvedPbxTarget;
use xcloom_pack::archive::read_archived_entitlements;
use xcloom_pack::ota::{
    dev_root_ids, plan_nested_bundles, rewrite_nested_bundle_id, validate_bundle_id,
    validate_bundle_id_suffix, NestedBundleKind,
};

const MAX_PLIST_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_DEV_BUNDLE_ID_SUFFIX: &str = ".dev";

/// One discovered app, extension, Watch app, or App Clip target and its derived `.dev` bundle ID.
#[derive(Debug, Clone)]
pub struct DiscoveredDevTarget {
    pub kind: String,
    pub original_bundle_id: String,
    pub dev_bundle_id: String,
    pub entitlements: Dictionary,
}

/// Complete discovery result for `xcloom provision --dev-for <repo-or-app>`.
#[derive(Debug, Clone)]
pub struct DevProvisionDiscovery {
    pub source_kind: String,
    pub source_path: PathBuf,
    pub suffix: String,
    pub team_id: Option<String>,
    pub is_macos: bool,
    pub targets: Vec<DiscoveredDevTarget>,
    pub unresolved_targets: Vec<String>,
    pub warnings: Vec<String>,
}

impl DevProvisionDiscovery {
    /// Ordered `.dev` bundle IDs (main app first, then nested targets, deduplicated).
    pub fn dev_bundle_ids(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(self.targets.len());
        for t in &self.targets {
            if seen.insert(t.dev_bundle_id.clone()) {
                out.push(t.dev_bundle_id.clone());
            }
        }
        out
    }

    /// Discovered non-empty entitlements keyed by `.dev` bundle ID.
    pub fn entitlements_by_dev_bundle_id(&self) -> BTreeMap<String, Dictionary> {
        let mut out = BTreeMap::new();
        for t in &self.targets {
            if !t.entitlements.is_empty() {
                out.insert(t.dev_bundle_id.clone(), t.entitlements.clone());
            }
        }
        out
    }

    /// Structured summary serialized into `--json` output of `xcloom provision --dev-for`.
    pub fn summary(&self) -> DevProvisionDiscoverySummary {
        DevProvisionDiscoverySummary {
            source_kind: self.source_kind.clone(),
            source_path: self.source_path.display().to_string(),
            suffix: self.suffix.clone(),
            team_id: self.team_id.clone(),
            targets: self
                .targets
                .iter()
                .map(|t| DevProvisionTargetSummary {
                    kind: t.kind.clone(),
                    original_bundle_id: t.original_bundle_id.clone(),
                    dev_bundle_id: t.dev_bundle_id.clone(),
                    entitlement_keys: t.entitlements.keys().cloned().collect(),
                })
                .collect(),
            unresolved_targets: self.unresolved_targets.clone(),
            warnings: self.warnings.clone(),
        }
    }

    /// Actionable manual checklist for capabilities and account constraints ASC API v1 cannot
    /// automate.
    pub fn manual_checklist(&self, has_asc_api_credentials: bool) -> Vec<ManualChecklistItem> {
        compute_dev_manual_checklist(
            &self.dev_bundle_ids(),
            &self.entitlements_by_dev_bundle_id(),
            has_asc_api_credentials,
            &self.suffix,
        )
    }
}

/// Validate `--bundle-id-suffix` using the shared `xcloom-pack` rule used by `xcloom preview`.
pub fn validate_dev_bundle_id_suffix(raw: &str) -> Result<String> {
    validate_bundle_id_suffix(raw)
}

fn read_plist_dict_bounded(path: &Path, confine_root: Option<&Path>) -> Result<Dictionary> {
    let bytes = read_bounded_regular_bytes(path, MAX_PLIST_BYTES, confine_root)
        .map_err(|e| anyhow::anyhow!("reading plist {}: {e:?}", path.display()))?;
    match Value::from_reader(Cursor::new(&bytes))
        .with_context(|| format!("parsing plist {}", path.display()))?
    {
        Value::Dictionary(dict) => Ok(dict),
        _ => bail!("{} root is not a plist dictionary", path.display()),
    }
}

fn is_app_bundle_dir(path: &Path) -> bool {
    path.is_dir()
        && path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
}

fn nested_kind_label(kind: NestedBundleKind) -> &'static str {
    match kind {
        NestedBundleKind::Extension => "app_extension",
        NestedBundleKind::WatchApp => "watch_app",
        NestedBundleKind::AppClip => "app_clip",
    }
}

fn ensure_not_symlink_if_present(path: &Path, label: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink {label} at {}", path.display());
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("inspecting {label} {}", path.display())),
    }
}

fn read_app_bundle_entitlements(
    bundle_dir: &Path,
    app_canon: &Path,
    is_macos: bool,
) -> Result<Dictionary> {
    let candidates = if is_macos {
        [
            bundle_dir
                .join("Contents")
                .join("archived-expanded-entitlements.xcent"),
            bundle_dir.join("archived-expanded-entitlements.xcent"),
        ]
    } else {
        [
            bundle_dir.join("archived-expanded-entitlements.xcent"),
            bundle_dir
                .join("Contents")
                .join("archived-expanded-entitlements.xcent"),
        ]
    };
    for xcent in candidates {
        if ensure_not_symlink_if_present(&xcent, "entitlements plist")? {
            let dict = read_plist_dict_bounded(&xcent, Some(app_canon))?;
            if !dict.is_empty() {
                return Ok(dict);
            }
        }
    }
    Ok(read_archived_entitlements(bundle_dir))
}

fn discover_from_app_bundle(app_dir: &Path, suffix: &str) -> Result<DevProvisionDiscovery> {
    let app_canon =
        fs::canonicalize(app_dir).with_context(|| format!("resolving {}", app_dir.display()))?;
    let ios_info = app_canon.join("Info.plist");
    let contents_dir = app_canon.join("Contents");
    let mac_info = contents_dir.join("Info.plist");
    let (info_path, is_macos) = if ensure_not_symlink_if_present(&ios_info, "Info.plist")? {
        (ios_info, false)
    } else if ensure_not_symlink_if_present(&contents_dir, "Contents directory")?
        && ensure_not_symlink_if_present(&mac_info, "Contents/Info.plist")?
    {
        (mac_info, true)
    } else {
        bail!("missing Info.plist inside {}", app_dir.display());
    };
    let root_info = read_plist_dict_bounded(&info_path, Some(&app_canon))?;
    let raw_root_id = root_info
        .get("CFBundleIdentifier")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("{} has no CFBundleIdentifier", info_path.display()))?;
    if raw_root_id.contains("$(") || raw_root_id.contains("${") {
        bail!(
            "{} has unexpanded CFBundleIdentifier '{}'",
            info_path.display(),
            raw_root_id
        );
    }
    validate_bundle_id(raw_root_id)
        .with_context(|| format!("invalid CFBundleIdentifier in {}", info_path.display()))?;
    let (base_root_id, new_root_id) = dev_root_ids(raw_root_id, suffix);
    validate_bundle_id(&new_root_id)
        .with_context(|| format!("derived .dev bundle ID '{new_root_id}' is invalid"))?;

    let mut targets = Vec::new();
    let root_ent = read_app_bundle_entitlements(&app_canon, &app_canon, is_macos)?;
    targets.push(DiscoveredDevTarget {
        kind: "main_app".to_string(),
        original_bundle_id: raw_root_id.to_string(),
        dev_bundle_id: new_root_id.clone(),
        entitlements: root_ent,
    });

    for nested in plan_nested_bundles(&app_canon, &base_root_id, &new_root_id)? {
        if nested.raw_id.contains("$(") || nested.raw_id.contains("${") {
            bail!(
                "nested bundle {} has unexpanded CFBundleIdentifier '{}'",
                nested.dir.display(),
                nested.raw_id
            );
        }
        validate_bundle_id(&nested.new_id).with_context(|| {
            format!(
                "derived nested .dev bundle ID '{}' for {} is invalid",
                nested.new_id,
                nested.dir.display()
            )
        })?;
        let ent = read_app_bundle_entitlements(&nested.dir, &app_canon, is_macos)?;
        targets.push(DiscoveredDevTarget {
            kind: nested_kind_label(nested.kind).to_string(),
            original_bundle_id: nested.raw_id,
            dev_bundle_id: nested.new_id,
            entitlements: ent,
        });
    }

    Ok(DevProvisionDiscovery {
        source_kind: "app_bundle".to_string(),
        source_path: app_dir.to_path_buf(),
        suffix: suffix.to_string(),
        team_id: None,
        is_macos,
        targets,
        unresolved_targets: Vec::new(),
        warnings: Vec::new(),
    })
}

fn load_target_entitlements_bounded(
    target: &ResolvedPbxTarget,
    repo_canon: &Path,
) -> Result<Dictionary> {
    if let Some(ref inline) = target.inline_entitlements
        && !inline.is_empty()
    {
        return Ok(inline.clone());
    }
    let Some(path) = target.code_sign_entitlements.as_deref() else {
        return Ok(Dictionary::new());
    };
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        repo_canon.join(path)
    };
    let meta = fs::symlink_metadata(&resolved).with_context(|| {
        format!(
            "target '{}' declares CODE_SIGN_ENTITLEMENTS '{}' which does not exist at {}",
            target.name,
            path.display(),
            resolved.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        bail!(
            "target '{}' declares symlink CODE_SIGN_ENTITLEMENTS at {}",
            target.name,
            resolved.display()
        );
    }
    read_plist_dict_bounded(&resolved, Some(repo_canon))
}

fn target_is_macos(target: &ResolvedPbxTarget) -> bool {
    target
        .build_settings
        .get("SDKROOT")
        .or_else(|| target.build_settings.get("SUPPORTED_PLATFORMS"))
        .map(|s| s.to_ascii_lowercase())
        .is_some_and(|s| s.contains("macosx") && !s.contains("iphone"))
}

fn target_is_watch_app(target: &ResolvedPbxTarget) -> bool {
    if target.is_watch_app() {
        return true;
    }
    if target.product_type != "com.apple.product-type.application" {
        return false;
    }
    let sdk = target
        .build_settings
        .get("SDKROOT")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let platforms = target
        .build_settings
        .get("SUPPORTED_PLATFORMS")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let has_watch_deploy = target
        .build_settings
        .get("WATCHOS_DEPLOYMENT_TARGET")
        .is_some_and(|v| !v.trim().is_empty());
    let has_non_watch_deploy = [
        "IPHONEOS_DEPLOYMENT_TARGET",
        "MACOSX_DEPLOYMENT_TARGET",
        "TVOS_DEPLOYMENT_TARGET",
        "XROS_DEPLOYMENT_TARGET",
    ]
    .iter()
    .any(|k| {
        target
            .build_settings
            .get(*k)
            .is_some_and(|v| !v.trim().is_empty())
    });
    sdk.contains("watchos")
        || sdk.contains("watchsimulator")
        || (platforms.contains("watch")
            && !platforms.contains("iphone")
            && !platforms.contains("macosx"))
        || (sdk.is_empty() && platforms.is_empty() && has_watch_deploy && !has_non_watch_deploy)
}

fn target_fallback_stem(target: &ResolvedPbxTarget) -> &str {
    if !target.product_name.is_empty() {
        &target.product_name
    } else {
        &target.name
    }
}

fn select_main_app_target<'a>(
    proj: &'a xcloom_direct::PbxProject,
    hint: Option<&str>,
) -> Result<&'a ResolvedPbxTarget> {
    if let Some(h) = hint.filter(|s| !s.trim().is_empty()) {
        return proj.select_application_target(Some(h));
    }
    if let Some(app) = proj
        .targets
        .iter()
        .find(|t| t.product_type == "com.apple.product-type.application" && !target_is_watch_app(t))
    {
        return Ok(app);
    }
    proj.select_application_target(None)
}

fn resolve_container_repo_root(container_path: &Path) -> PathBuf {
    container_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf()
}

fn parse_project_for_dev_discovery(
    target_path: &Path,
    scheme: Option<&str>,
) -> Result<(String, PathBuf, xcloom_direct::PbxProject, Option<String>)> {
    let ext = target_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let file_name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    if ext.eq_ignore_ascii_case("xcarchive") || ext.eq_ignore_ascii_case("ipa") {
        bail!(
            "--dev-for expects a repository directory, .xcworkspace, .xcodeproj, project.yml, or .app bundle (not '{}'); pass explicit --bundle-id for .xcarchive/.ipa artifacts",
            target_path.display()
        );
    }

    let (kind, proj_path, repo_root) = if target_path.is_dir()
        && ext.eq_ignore_ascii_case("xcodeproj")
    {
        (
            xcloom_direct::LinuxProjectKind::XcodeProj,
            target_path.to_path_buf(),
            resolve_container_repo_root(target_path),
        )
    } else if target_path.is_dir() && ext.eq_ignore_ascii_case("xcworkspace") {
        (
            xcloom_direct::LinuxProjectKind::XcWorkspace,
            target_path.to_path_buf(),
            resolve_container_repo_root(target_path),
        )
    } else if target_path.is_file()
        && (file_name.eq_ignore_ascii_case("project.yml")
            || ext.eq_ignore_ascii_case("yml")
            || ext.eq_ignore_ascii_case("yaml"))
    {
        (
            xcloom_direct::LinuxProjectKind::XcodeGen,
            target_path.to_path_buf(),
            resolve_container_repo_root(target_path),
        )
    } else if target_path.is_dir() {
        let (k, p) =
            xcloom_direct::detect_project_kind(target_path, xcloom_direct::LinuxProjectKind::Auto)
                .with_context(|| {
                    format!(
                        "no .xcworkspace, .xcodeproj, project.yml, or .app bundle found at {}",
                        target_path.display()
                    )
                })?;
        (k, p, target_path.to_path_buf())
    } else {
        bail!(
            "--dev-for path {} is neither an .app bundle nor an Xcode project / workspace / project.yml directory",
            target_path.display()
        );
    };

    let proj_meta = fs::symlink_metadata(&proj_path)
        .with_context(|| format!("inspecting project container {}", proj_path.display()))?;
    if proj_meta.file_type().is_symlink() {
        bail!("refusing symlink project container {}", proj_path.display());
    }

    let repo_canon = fs::canonicalize(&repo_root)
        .with_context(|| format!("resolving {}", repo_root.display()))?;
    let proj_canon = fs::canonicalize(&proj_path)
        .with_context(|| format!("resolving {}", proj_path.display()))?;
    if !proj_canon.starts_with(&repo_canon) {
        bail!(
            "project container {} escapes repository root {}",
            proj_canon.display(),
            repo_canon.display()
        );
    }

    let scheme_opt = scheme.map(str::trim).filter(|s| !s.is_empty());

    let (source_kind, project, target_hint) = match kind {
        xcloom_direct::LinuxProjectKind::XcWorkspace => {
            let ws = xcloom_direct::parse_xcworkspace_project_for_platform(
                &proj_canon,
                Some(&repo_canon),
                scheme_opt,
                "Debug",
                ApplePlatform::Ios,
                None,
            )
            .or_else(|_| {
                xcloom_direct::parse_xcworkspace_project_for_platform(
                    &proj_canon,
                    Some(&repo_canon),
                    scheme_opt,
                    "Debug",
                    ApplePlatform::MacOs,
                    None,
                )
            })
            .with_context(|| format!("parsing workspace {}", proj_canon.display()))?;
            let hint = ws
                .effective_target_hint
                .or_else(|| scheme_opt.map(String::from));
            ("xcworkspace".to_string(), ws.merged_project, hint)
        }
        xcloom_direct::LinuxProjectKind::XcodeProj => {
            let empty_overrides = BTreeMap::new();
            let proj = xcloom_direct::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
                &proj_canon,
                Some(&repo_canon),
                |p, confine| {
                    xcloom_direct::PbxProject::parse_xcodeproj_for_platform_confined(
                        p,
                        "Debug",
                        ApplePlatform::Ios,
                        None,
                        &empty_overrides,
                        confine,
                    )
                },
            )
            .or_else(|_| {
                xcloom_direct::PbxProject::parse_xcodeproj_for_platform_confined(
                    &proj_canon,
                    "Debug",
                    ApplePlatform::MacOs,
                    None,
                    &empty_overrides,
                    &repo_canon,
                )
            })
            .with_context(|| format!("parsing project {}", proj_canon.display()))?;
            let hint = scheme_opt
                .and_then(|s| {
                    xcloom_direct::resolve_scheme_blueprint_name(&proj_canon, s, Some(&repo_canon))
                })
                .or_else(|| scheme_opt.map(String::from));
            ("xcodeproj".to_string(), proj, hint)
        }
        xcloom_direct::LinuxProjectKind::XcodeGen => {
            let proj = xcloom_direct::parse_xcodegen_file(&proj_canon, "Debug", None)
                .with_context(|| format!("parsing XcodeGen spec {}", proj_canon.display()))?;
            let hint = scheme_opt
                .and_then(|s| {
                    xcloom_direct::xcodegen::xcodegen_resolve_scheme_target_hint(
                        &proj_canon,
                        &repo_canon,
                        s,
                        &proj,
                    )
                })
                .or_else(|| scheme_opt.map(String::from));
            ("project_yml".to_string(), proj, hint)
        }
        other => {
            bail!(
                "--dev-for does not support project kind {:?} at {} (expected .app, .xcworkspace, .xcodeproj, or project.yml)",
                other,
                proj_canon.display()
            );
        }
    };

    Ok((source_kind, repo_canon, project, target_hint))
}

/// Discover the main app target, every nested extension/Watch/App Clip target, their derived
/// `.dev` bundle IDs (matching `ota.rs` exactly), and each target's `.entitlements` plist from
/// either an existing `.app` bundle or an Xcode repo/workspace/project/`project.yml`.
pub fn discover_dev_provision_targets(
    path: &Path,
    scheme: Option<&str>,
    suffix: &str,
) -> Result<DevProvisionDiscovery> {
    let sfx = validate_dev_bundle_id_suffix(suffix)?;
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting --dev-for path {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing symlink --dev-for path {} (pass the real repo or .app path)",
            path.display()
        );
    }

    if is_app_bundle_dir(path) {
        return discover_from_app_bundle(path, &sfx);
    }

    let (source_kind, repo_canon, proj, resolved_hint) =
        parse_project_for_dev_discovery(path, scheme)?;
    let app_target = select_main_app_target(&proj, resolved_hint.as_deref())
        .with_context(|| format!("selecting application target in {}", path.display()))?;

    let raw_root_id = app_target.bundle_id.trim();
    if raw_root_id.is_empty() || raw_root_id.contains("$(") || raw_root_id.contains("${") {
        bail!(
            "application target '{}' in {} has no concrete PRODUCT_BUNDLE_IDENTIFIER ('{}')",
            app_target.name,
            path.display(),
            raw_root_id
        );
    }
    validate_bundle_id(raw_root_id).with_context(|| {
        format!(
            "application target '{}' has invalid PRODUCT_BUNDLE_IDENTIFIER '{raw_root_id}'",
            app_target.name
        )
    })?;
    let (base_root_id, new_root_id) = dev_root_ids(raw_root_id, &sfx);
    validate_bundle_id(&new_root_id)
        .with_context(|| format!("derived .dev bundle ID '{new_root_id}' is invalid"))?;

    let team_id = app_target
        .build_settings
        .get("DEVELOPMENT_TEAM")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains("$(") && !s.contains("${"));

    let mut targets = Vec::new();
    let mut unresolved_targets = Vec::new();
    let mut warnings = Vec::new();
    let root_ent = load_target_entitlements_bounded(app_target, &repo_canon)?;
    targets.push(DiscoveredDevTarget {
        kind: "main_app".to_string(),
        original_bundle_id: raw_root_id.to_string(),
        dev_bundle_id: new_root_id.clone(),
        entitlements: root_ent,
    });

    // Collect nested targets in dependency order: Watch apps & App Clips first so Watch extensions
    // resolve under their parent Watch app's `.dev` bundle ID. Dependency cycles fail closed.
    let ordered_deps: Vec<&ResolvedPbxTarget> = proj
        .topological_build_order(&app_target.id)
        .with_context(|| format!("resolving target dependency graph in {}", path.display()))?
        .into_iter()
        .filter(|t| {
            t.id != app_target.id
                && (t.is_app_extension() || target_is_watch_app(t) || t.is_app_clip())
        })
        .collect();

    let mut watch_dev_by_id: BTreeMap<String, (String, String)> = BTreeMap::new();
    for t in &ordered_deps {
        if target_is_watch_app(t) {
            let raw_id = t.bundle_id.trim();
            if raw_id.is_empty() || raw_id.contains("$(") || raw_id.contains("${") {
                continue;
            }
            let dev_id = rewrite_nested_bundle_id(
                raw_id,
                &base_root_id,
                &new_root_id,
                &new_root_id,
                target_fallback_stem(t),
            );
            watch_dev_by_id.insert(t.id.clone(), (raw_id.to_string(), dev_id));
        }
    }

    for t in ordered_deps {
        let raw_id = t.bundle_id.trim();
        if raw_id.is_empty() || raw_id.contains("$(") || raw_id.contains("${") {
            let label = if raw_id.is_empty() {
                format!("{} (<empty>)", t.name)
            } else {
                format!("{} ({raw_id})", t.name)
            };
            unresolved_targets.push(label.clone());
            warnings.push(format!(
                "nested target {label} has no concrete PRODUCT_BUNDLE_IDENTIFIER; register its {sfx} App ID manually or pass --bundle-id"
            ));
            continue;
        }
        let kind = if target_is_watch_app(t) {
            "watch_app"
        } else if t.is_app_clip() {
            "app_clip"
        } else {
            "app_extension"
        };
        let required_parent = if t.is_app_extension() {
            // If this extension is embedded in a Watch app (by dependency or bundle ID prefix),
            // keep it nested under the Watch app's `.dev` bundle ID.
            watch_dev_by_id
                .iter()
                .find_map(|(watch_target_id, (watch_raw, watch_dev))| {
                    let watch_depends_on_ext = proj
                        .targets
                        .iter()
                        .find(|cand| &cand.id == watch_target_id)
                        .is_some_and(|w| w.dependency_target_ids.contains(&t.id));
                    let prefix_matches = raw_id.starts_with(&format!("{watch_raw}."));
                    (watch_depends_on_ext || prefix_matches).then_some(watch_dev.as_str())
                })
                .unwrap_or(&new_root_id)
        } else {
            &new_root_id
        };
        let dev_id = rewrite_nested_bundle_id(
            raw_id,
            &base_root_id,
            &new_root_id,
            required_parent,
            target_fallback_stem(t),
        );
        validate_bundle_id(&dev_id).with_context(|| {
            format!(
                "derived .dev bundle ID '{dev_id}' for nested target '{}' is invalid",
                t.name
            )
        })?;
        let ent = load_target_entitlements_bounded(t, &repo_canon)?;
        targets.push(DiscoveredDevTarget {
            kind: kind.to_string(),
            original_bundle_id: raw_id.to_string(),
            dev_bundle_id: dev_id,
            entitlements: ent,
        });
    }

    Ok(DevProvisionDiscovery {
        source_kind,
        source_path: path.to_path_buf(),
        suffix: sfx,
        team_id,
        is_macos: target_is_macos(app_target),
        targets,
        unresolved_targets,
        warnings,
    })
}

#[cfg(test)]
#[path = "dev_provision_tests.rs"]
mod tests;
