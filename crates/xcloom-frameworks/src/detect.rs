//! Deterministic cross-platform Apple project and prerequisite detector.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Supported project framework classifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameworkKind {
    ReactNative,
    Expo,
    Flutter,
    Kmp,
    CocoaPodsOnly,
    NativeXcode,
    NativeSwiftPm,
}

impl FrameworkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReactNative => "react_native",
            Self::Expo => "expo",
            Self::Flutter => "flutter",
            Self::Kmp => "kmp",
            Self::CocoaPodsOnly => "cocoapods_only",
            Self::NativeXcode => "native_xcode",
            Self::NativeSwiftPm => "native_swift_pm",
        }
    }
}

impl fmt::Display for FrameworkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported JavaScript package managers inferred from lockfiles and `package.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsPackageManager {
    Npm,
    Pnpm,
    Yarn,
    Bun,
}

impl JsPackageManager {
    pub fn lockfile_name(self) -> &'static str {
        match self {
            Self::Npm => "package-lock.json",
            Self::Pnpm => "pnpm-lock.yaml",
            Self::Yarn => "yarn.lock",
            Self::Bun => "bun.lock",
        }
    }

    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
            Self::Bun => "bun",
        }
    }

    pub fn frozen_install_command(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Npm => ("npm", &["ci"]),
            Self::Pnpm => ("pnpm", &["install", "--frozen-lockfile"]),
            Self::Yarn => ("yarn", &["install", "--frozen-lockfile"]),
            Self::Bun => ("bun", &["install", "--frozen-lockfile"]),
        }
    }
}

/// A missing or stale prerequisite detected before invoking the native build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingPrerequisite {
    pub code: String,
    pub description: String,
    pub expected_path: PathBuf,
    pub remediation: String,
}

/// Deterministic project detection output for a repository root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDetection {
    pub repo_root: PathBuf,
    pub framework: FrameworkKind,
    pub ios_dir: Option<PathBuf>,
    pub workspace_or_project: Option<PathBuf>,
    pub podfile: Option<PathBuf>,
    pub podfile_lock: Option<PathBuf>,
    pub pods_dir: Option<PathBuf>,
    pub pods_manifest_lock: Option<PathBuf>,
    pub node_modules_dir: Option<PathBuf>,
    pub js_lockfile: Option<PathBuf>,
    pub js_package_manager: Option<JsPackageManager>,
    pub pubspec_yaml: Option<PathBuf>,
    pub flutter_generated_xcconfig: Option<PathBuf>,
    pub gradle_wrapper: Option<PathBuf>,
    pub package_swift: Option<PathBuf>,
    pub missing_prerequisites: Vec<MissingPrerequisite>,
    /// Monorepo / JS workspace root when `repo_root` is a workspace package (or itself a workspace root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<PathBuf>,
    /// True when the project is a Flutter module using a hidden `.ios/` host directory.
    #[serde(default)]
    pub is_flutter_module: bool,
    /// True when a native iOS host integrates a Flutter module (add-to-app via `podhelper.rb`).
    #[serde(default)]
    pub is_flutter_add_to_app: bool,
}

/// Explicit error returned when detection cannot safely proceed.
#[derive(Debug)]
pub enum DetectError {
    InvalidRepoRoot {
        path: PathBuf,
        detail: String,
    },
    SymlinkEscape {
        path: PathBuf,
        target: PathBuf,
        repo_root: PathBuf,
    },
    MalformedManifest {
        path: PathBuf,
        detail: String,
    },
    UnrecognizedProject {
        repo_root: PathBuf,
    },
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl fmt::Display for DetectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRepoRoot { path, detail } => {
                write!(f, "invalid repository root {}: {detail}", path.display())
            }
            Self::SymlinkEscape {
                path,
                target,
                repo_root,
            } => write!(
                f,
                "symlink {} -> {} escapes repository root {}",
                path.display(),
                target.display(),
                repo_root.display()
            ),
            Self::MalformedManifest { path, detail } => {
                write!(f, "malformed manifest {}: {detail}", path.display())
            }
            Self::UnrecognizedProject { repo_root } => {
                write!(
                    f,
                    "no supported Apple or cross-platform project markers found in {}",
                    repo_root.display()
                )
            }
            Self::Io { path, source } => {
                write!(f, "I/O error probing {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for DetectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Inspects `repo_root` deterministically, rejecting symlinks that escape `repo_root`.
pub fn detect_project(repo_root: &Path) -> Result<ProjectDetection, DetectError> {
    detect_project_for_container(repo_root, None)
}

/// Inspects `repo_root` deterministically with an optional explicitly selected `.xcodeproj` or
/// `.xcworkspace` container. When an explicit `.xcodeproj` has zero active CocoaPods references,
/// a sibling `Podfile` belonging to another `.xcodeproj` does not trigger `missing_pods_dir`.
pub fn detect_project_for_container(
    repo_root: &Path,
    explicit_container: Option<&Path>,
) -> Result<ProjectDetection, DetectError> {
    let meta = fs::metadata(repo_root).map_err(|err| DetectError::InvalidRepoRoot {
        path: repo_root.to_path_buf(),
        detail: err.to_string(),
    })?;
    if !meta.is_dir() {
        return Err(DetectError::InvalidRepoRoot {
            path: repo_root.to_path_buf(),
            detail: "path is not a directory".to_string(),
        });
    }
    let canonical_root = fs::canonicalize(repo_root).map_err(|source| DetectError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;

    // Probe top-level project markers with strict symlink confinement.
    let mut pubspec_yaml = probe_confined_file(&canonical_root, Path::new("pubspec.yaml"))?;
    let package_json = probe_confined_file(&canonical_root, Path::new("package.json"))?;
    let app_json = probe_confined_file(&canonical_root, Path::new("app.json"))?;
    let react_native_config = probe_any_confined_file(
        &canonical_root,
        &[
            "react-native.config.js",
            "react-native.config.ts",
            "metro.config.js",
            "metro.config.cjs",
            "metro.config.ts",
        ],
    )?;
    let gradle_wrapper = probe_confined_file(&canonical_root, Path::new("gradlew"))?;
    let raw_package_swift = probe_confined_file(&canonical_root, Path::new("Package.swift"))?;
    let package_swift = match raw_package_swift {
        Some(path) if is_tooling_only_package_swift(&path).unwrap_or(false) => None,
        other => other,
    };
    let mut node_modules_dir = probe_confined_dir(&canonical_root, Path::new("node_modules"))?;

    let ios_subdir = probe_confined_dir(&canonical_root, Path::new("ios"))?;
    let dot_ios_subdir = probe_confined_dir(&canonical_root, Path::new(".ios"))?;
    let ios_app_subdir = probe_confined_dir(&canonical_root, Path::new("iosApp"))?;

    // Parse package.json if present.
    let pkg_info = match &package_json {
        Some(path) => Some(parse_package_json(path)?),
        None => None,
    };

    // Detect JS lockfile deterministically (including monorepo parent directories up to workspace/repo root).
    let JsWorkspaceLockfile {
        lockfile: js_lockfile,
        package_manager: js_package_manager,
        workspace_root,
    } = detect_js_lockfile_with_workspace(
        &canonical_root,
        pkg_info.as_ref(),
        package_json.is_some(),
    )?;

    // If `node_modules/` is absent in the package dir, check hoisted `<workspace_root>/node_modules`.
    if node_modules_dir.is_none()
        && let Some(ws_root) = &workspace_root
        && ws_root != &canonical_root
    {
        node_modules_dir = probe_confined_dir(ws_root, Path::new("node_modules"))?;
    }

    // Probe Xcode workspaces/projects and Podfiles in ios/, .ios/, iosApp/, and root.
    let ios_podfile = probe_confined_file(&canonical_root, Path::new("ios/Podfile"))?;
    let dot_ios_podfile = probe_confined_file(&canonical_root, Path::new(".ios/Podfile"))?;
    let ios_app_podfile = probe_confined_file(&canonical_root, Path::new("iosApp/Podfile"))?;
    let root_podfile = probe_confined_file(&canonical_root, Path::new("Podfile"))?;

    let ios_xc = match &ios_subdir {
        Some(dir) => find_xcode_container(&canonical_root, dir)?,
        None => None,
    };
    let dot_ios_xc = match &dot_ios_subdir {
        Some(dir) => find_xcode_container(&canonical_root, dir)?,
        None => None,
    };
    let ios_app_xc = match &ios_app_subdir {
        Some(dir) => find_xcode_container(&canonical_root, dir)?,
        None => None,
    };
    let root_xc = find_xcode_container(&canonical_root, &canonical_root)?;

    let (mut podfile, mut pod_base_dir) = if let Some(p) = ios_podfile {
        (Some(p), ios_subdir.clone())
    } else if let Some(p) = dot_ios_podfile {
        (Some(p), dot_ios_subdir.clone())
    } else if let Some(p) = ios_app_podfile {
        (Some(p), ios_app_subdir.clone())
    } else if let Some(p) = root_podfile {
        (Some(p), Some(canonical_root.clone()))
    } else {
        (None, None)
    };

    // Detect Flutter markers (standard app `ios/`, Flutter module `.ios/`, and add-to-app hybrid hosts).
    let flutter_dir = probe_confined_dir(&canonical_root, Path::new("ios/Flutter"))?.or(
        probe_confined_dir(&canonical_root, Path::new(".ios/Flutter"))?,
    );
    let mut flutter_generated_xcconfig =
        probe_confined_file(&canonical_root, Path::new("ios/Flutter/Generated.xcconfig"))?
            .or(probe_confined_file(
                &canonical_root,
                Path::new(".ios/Flutter/Generated.xcconfig"),
            )?)
            .or(probe_confined_file(
                &canonical_root,
                Path::new("Flutter/Generated.xcconfig"),
            )?);

    let mut is_flutter_module = false;
    let mut is_flutter_add_to_app = false;

    let is_flutter_from_pubspec = match &pubspec_yaml {
        Some(pubspec) => {
            let content = read_text_bounded(pubspec, 512 * 1024)?;
            let has_module_block = pubspec_indicates_flutter_module(&content);
            if has_module_block || (dot_ios_subdir.is_some() && ios_subdir.is_none()) {
                is_flutter_module = true;
            }
            flutter_dir.is_some()
                || has_module_block
                || content.contains("sdk: flutter")
                || content
                    .lines()
                    .any(|line| line.trim_start().starts_with("flutter:"))
        }
        None => false,
    };

    // Detect Flutter add-to-app hybrid host via Podfile integration (`podhelper.rb`, `install_all_flutter_pods`, etc.).
    let is_flutter_from_podfile = if !is_flutter_from_pubspec {
        if let Some(pf) = &podfile {
            let pf_content = read_text_bounded(pf, 512 * 1024)?;
            if podfile_indicates_flutter_add_to_app(&pf_content) {
                is_flutter_add_to_app = true;
                // If `flutter_application_path` points to a confined subdirectory inside the repo,
                // probe its `pubspec.yaml` and `.ios/Flutter/Generated.xcconfig`.
                if let Some(rel_mod_path) = extract_flutter_application_path(&pf_content) {
                    let pf_parent = pf.parent().unwrap_or(&canonical_root);
                    let candidate_mod = lexical_resolve(pf_parent, Path::new(&rel_mod_path));
                    if let Ok(rel_from_root) = candidate_mod.strip_prefix(&canonical_root)
                        && let Ok(Some(mod_dir)) =
                            probe_confined_dir(&canonical_root, rel_from_root)
                    {
                        let rel_mod = mod_dir
                            .strip_prefix(&canonical_root)
                            .unwrap_or(Path::new(""));
                        if pubspec_yaml.is_none() {
                            pubspec_yaml = probe_confined_file(
                                &canonical_root,
                                &rel_mod.join("pubspec.yaml"),
                            )?;
                        }
                        if flutter_generated_xcconfig.is_none() {
                            flutter_generated_xcconfig = probe_confined_file(
                                &canonical_root,
                                &rel_mod.join(".ios/Flutter/Generated.xcconfig"),
                            )?
                            .or(probe_confined_file(
                                &canonical_root,
                                &rel_mod.join("ios/Flutter/Generated.xcconfig"),
                            )?);
                        }
                    }
                }
                true
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    let is_flutter = is_flutter_from_pubspec || is_flutter_from_podfile;

    // Detect Expo markers (must precede ReactNative since Expo apps also depend on react-native).
    let app_json_has_expo = match &app_json {
        Some(path) => {
            let raw = read_text_bounded(path, 512 * 1024)?;
            serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| v.get("expo").cloned())
                .is_some()
        }
        None => false,
    };
    let is_expo = pkg_info.as_ref().is_some_and(|info| {
        info.has_dep("expo") || (info.has_dep("react-native") && app_json_has_expo)
    }) || (package_json.is_some() && app_json_has_expo);

    // Detect React Native markers.
    let is_react_native = !is_expo
        && (pkg_info.as_ref().is_some_and(|info| {
            info.has_dep("react-native") || info.has_dep("react-native-macos")
        }) || (package_json.is_some()
            && react_native_config.is_some()
            && ios_subdir.is_some()));

    // Detect KMP markers.
    let is_kmp = !is_flutter
        && !is_expo
        && !is_react_native
        && detect_kmp_markers(
            &canonical_root,
            gradle_wrapper.is_some(),
            ios_app_subdir.is_some(),
        )?;

    let mut workspace_or_project = ios_xc.or(dot_ios_xc).or(ios_app_xc).or(root_xc);

    // Honor an explicitly selected `.xcodeproj` or `.xcworkspace` confined inside `canonical_root`.
    // Never follow or swallow escaping symlinks (relative or absolute).
    let mut explicit_xcodeproj_selected = false;
    if let Some(raw_container) = explicit_container {
        let rel = if raw_container.is_absolute() {
            if let Ok(r) = raw_container.strip_prefix(&canonical_root) {
                r.to_path_buf()
            } else if let Ok(r) = raw_container.strip_prefix(repo_root) {
                r.to_path_buf()
            } else if let (Some(parent), Some(leaf)) =
                (raw_container.parent(), raw_container.file_name())
                && let Ok(canon_parent) = fs::canonicalize(parent)
                && let Ok(rel_parent) = canon_parent.strip_prefix(&canonical_root)
            {
                rel_parent.join(leaf)
            } else {
                let target =
                    fs::canonicalize(raw_container).unwrap_or_else(|_| raw_container.to_path_buf());
                return Err(DetectError::SymlinkEscape {
                    path: raw_container.to_path_buf(),
                    target,
                    repo_root: canonical_root.clone(),
                });
            }
        } else {
            raw_container.to_path_buf()
        };

        if let Some(confined_dir) = probe_confined_dir(&canonical_root, &rel)? {
            let ext = confined_dir
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if ext.eq_ignore_ascii_case("xcodeproj")
                && probe_confined_file(&canonical_root, &rel.join("project.pbxproj"))?.is_some()
            {
                workspace_or_project = Some(confined_dir);
                explicit_xcodeproj_selected = true;
            } else if ext.eq_ignore_ascii_case("xcworkspace")
                && probe_confined_file(&canonical_root, &rel.join("contents.xcworkspacedata"))?
                    .is_some()
            {
                workspace_or_project = Some(confined_dir);
            }
        }
    }

    // Do not hard-block an independent pure-SPM / non-CocoaPods `.xcodeproj` due to a sibling
    // `Podfile` in the same directory targeting a different `.xcodeproj`.
    if let (Some(pf), Some(xp)) = (&podfile, &workspace_or_project)
        && xp
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xcodeproj"))
    {
        let xp_stem = xp.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let pbx_integrates =
            xcloom_core::pbxproj_cocoapods::xcodeproj_integrates_cocoapods(xp).unwrap_or(true);
        if xcloom_core::pbxproj_cocoapods::xcodeproj_exempt_from_sibling_podfile(
            xp_stem,
            pbx_integrates,
            explicit_xcodeproj_selected,
            Some(pf),
        ) {
            podfile = None;
            pod_base_dir = None;
        }
    }

    if workspace_or_project.is_none()
        && !is_flutter
        && !is_expo
        && !is_react_native
        && !is_kmp
        && podfile.is_none()
    {
        for extra_sub in ["apple", "macos"] {
            let dir_opt = match probe_confined_dir(&canonical_root, Path::new(extra_sub)) {
                Ok(d) => d,
                Err(DetectError::Io { .. }) => continue,
                Err(err) => return Err(err),
            };
            if let Some(dir) = dir_opt {
                match find_xcode_container(&canonical_root, &dir) {
                    Ok(Some(found)) => {
                        workspace_or_project = Some(found);
                        break;
                    }
                    Ok(None) | Err(DetectError::Io { .. }) => {}
                    Err(err) => return Err(err),
                }
            }
        }
        if workspace_or_project.is_none() {
            let root_has_real_exec_pkg = match &package_swift {
                Some(pkg) => !is_tooling_or_non_executable_package_swift(pkg).unwrap_or(false),
                None => false,
            };
            workspace_or_project =
                find_depth2_monorepo_xcode_container(&canonical_root, root_has_real_exec_pkg)?;
        }
    }

    // Classify framework deterministically.
    let framework = if is_flutter {
        FrameworkKind::Flutter
    } else if is_expo {
        FrameworkKind::Expo
    } else if is_react_native {
        FrameworkKind::ReactNative
    } else if is_kmp {
        FrameworkKind::Kmp
    } else if podfile.is_some() {
        FrameworkKind::CocoaPodsOnly
    } else if workspace_or_project.is_some() {
        FrameworkKind::NativeXcode
    } else if package_swift.is_some() {
        FrameworkKind::NativeSwiftPm
    } else {
        return Err(DetectError::UnrecognizedProject {
            repo_root: canonical_root,
        });
    };

    // Determine effective ios_dir.
    let ios_dir = if let Some(dir) = ios_subdir {
        Some(dir)
    } else if framework == FrameworkKind::Flutter && dot_ios_subdir.is_some() {
        dot_ios_subdir
    } else if let Some(dir) = ios_app_subdir {
        Some(dir)
    } else if matches!(
        framework,
        FrameworkKind::CocoaPodsOnly | FrameworkKind::NativeXcode
    ) || (framework == FrameworkKind::Flutter && is_flutter_add_to_app)
    {
        workspace_or_project
            .as_deref()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .or_else(|| Some(canonical_root.clone()))
    } else {
        None
    };

    // Probe Podfile.lock, Pods/, and Pods/Manifest.lock relative to the Podfile's directory.
    let (podfile_lock, pods_dir, pods_manifest_lock) = if let Some(base) = &pod_base_dir {
        let rel_base = base.strip_prefix(&canonical_root).unwrap_or(Path::new(""));
        let lock = probe_confined_file(&canonical_root, &rel_base.join("Podfile.lock"))?;
        let pods = probe_confined_dir(&canonical_root, &rel_base.join("Pods"))?;
        let manifest = probe_confined_file(&canonical_root, &rel_base.join("Pods/Manifest.lock"))?;
        (lock, pods, manifest)
    } else {
        (None, None, None)
    };

    // Collect actionable missing prerequisites.
    let mut missing_prerequisites = Vec::new();

    if matches!(framework, FrameworkKind::ReactNative | FrameworkKind::Expo) {
        if js_lockfile.is_none() {
            missing_prerequisites.push(MissingPrerequisite {
                code: "missing_js_lockfile".to_string(),
                description: "No supported JavaScript lockfile found (package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock, or bun.lockb).".to_string(),
                expected_path: canonical_root.join("package-lock.json"),
                remediation: "Generate and commit a JS lockfile before running deterministic builds.".to_string(),
            });
        }
        let install_cwd = workspace_root.as_deref().unwrap_or(&canonical_root);
        if node_modules_dir.is_none() {
            let remediation = match js_package_manager {
                Some(pm) => {
                    let (prog, args) = pm.frozen_install_command();
                    format!(
                        "Run `{prog} {}` in {}.",
                        args.join(" "),
                        install_cwd.display()
                    )
                }
                None => format!(
                    "Install JS dependencies (for example `npm ci` once a lockfile exists) in {}.",
                    install_cwd.display()
                ),
            };
            missing_prerequisites.push(MissingPrerequisite {
                code: "missing_node_modules".to_string(),
                description: "JavaScript dependencies directory node_modules/ is missing."
                    .to_string(),
                expected_path: install_cwd.join("node_modules"),
                remediation,
            });
        } else if let (Some(nm_dir), Some(lock_path), Some(pm)) =
            (&node_modules_dir, &js_lockfile, js_package_manager)
            && let Err(detail) = check_node_modules_matches_lockfile(pm, lock_path, nm_dir)
        {
            let (prog, args) = pm.frozen_install_command();
            missing_prerequisites.push(MissingPrerequisite {
                code: "stale_node_modules".to_string(),
                description: format!(
                    "node_modules/ is out of sync with {}: {detail}",
                    lock_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(pm.lockfile_name())
                ),
                expected_path: nm_dir.clone(),
                remediation: format!(
                    "Run `{prog} {}` in {}.",
                    args.join(" "),
                    install_cwd.display()
                ),
            });
        }
    }

    if framework == FrameworkKind::Expo && ios_dir.is_none() {
        missing_prerequisites.push(MissingPrerequisite {
            code: "missing_expo_ios_dir".to_string(),
            description: "Expo native ios/ directory has not been generated yet.".to_string(),
            expected_path: canonical_root.join("ios"),
            remediation: "Run `npx expo prebuild --platform ios --no-install` to generate ios/."
                .to_string(),
        });
    }

    if let (Some(_pf), Some(base)) = (&podfile, &pod_base_dir) {
        if podfile_lock.is_none() {
            missing_prerequisites.push(MissingPrerequisite {
                code: "missing_podfile_lock".to_string(),
                description: "Podfile.lock is missing next to Podfile.".to_string(),
                expected_path: base.join("Podfile.lock"),
                remediation: format!(
                    "Run `pod install` in {} and commit Podfile.lock.",
                    base.display()
                ),
            });
        }
        if pods_dir.is_none() {
            let cmd = if podfile_lock.is_some() {
                "pod install --deployment"
            } else {
                "pod install"
            };
            missing_prerequisites.push(MissingPrerequisite {
                code: "missing_pods_dir".to_string(),
                description: "CocoaPods Pods/ directory is missing while Podfile is present."
                    .to_string(),
                expected_path: base.join("Pods"),
                remediation: format!("Run `{cmd}` in {}.", base.display()),
            });
        } else if let Some(lock_path) = &podfile_lock {
            let manifest_stale = match &pods_manifest_lock {
                None => true,
                Some(manifest_path) => {
                    let lock_bytes = read_bytes_confined(lock_path)?;
                    let manifest_bytes = read_bytes_confined(manifest_path)?;
                    lock_bytes != manifest_bytes
                }
            };
            if manifest_stale {
                missing_prerequisites.push(MissingPrerequisite {
                    code: "stale_pods_manifest".to_string(),
                    description: "Pods/Manifest.lock is missing or out of sync with Podfile.lock."
                        .to_string(),
                    expected_path: base.join("Pods/Manifest.lock"),
                    remediation: format!("Run `pod install --deployment` in {}.", base.display()),
                });
            }
        }
    }

    if framework == FrameworkKind::Flutter && flutter_generated_xcconfig.is_none() {
        let expected_rel = if is_flutter_module {
            ".ios/Flutter/Generated.xcconfig"
        } else {
            "ios/Flutter/Generated.xcconfig"
        };
        let expected_base = pubspec_yaml
            .as_deref()
            .and_then(Path::parent)
            .unwrap_or(&canonical_root);
        missing_prerequisites.push(MissingPrerequisite {
            code: "missing_flutter_generated_xcconfig".to_string(),
            description: format!("Flutter {expected_rel} is missing."),
            expected_path: expected_base.join(expected_rel),
            remediation: format!("Run `flutter pub get` to generate {expected_rel}."),
        });
    }

    if framework == FrameworkKind::Kmp && gradle_wrapper.is_none() {
        missing_prerequisites.push(MissingPrerequisite {
            code: "missing_gradle_wrapper".to_string(),
            description: "Gradle wrapper ./gradlew is missing at the repository root.".to_string(),
            expected_path: canonical_root.join("gradlew"),
            remediation:
                "Generate and commit the Gradle wrapper (`gradle wrapper`) at the repository root."
                    .to_string(),
        });
    }

    Ok(ProjectDetection {
        repo_root: canonical_root,
        framework,
        ios_dir,
        workspace_or_project,
        podfile,
        podfile_lock,
        pods_dir,
        pods_manifest_lock,
        node_modules_dir,
        js_lockfile,
        js_package_manager,
        pubspec_yaml,
        flutter_generated_xcconfig,
        gradle_wrapper,
        package_swift,
        missing_prerequisites,
        workspace_root,
        is_flutter_module,
        is_flutter_add_to_app,
    })
}

#[derive(Debug)]
struct PackageJsonInfo {
    deps: BTreeSet<String>,
    package_manager_hint: Option<JsPackageManager>,
}

impl PackageJsonInfo {
    fn has_dep(&self, name: &str) -> bool {
        self.deps.contains(name)
    }
}

fn parse_package_json(path: &Path) -> Result<PackageJsonInfo, DetectError> {
    let raw = read_text_bounded(path, 2 * 1024 * 1024)?;
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|err| DetectError::MalformedManifest {
            path: path.to_path_buf(),
            detail: err.to_string(),
        })?;
    let mut deps = BTreeSet::new();
    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(obj) = value.get(section).and_then(|v| v.as_object()) {
            for key in obj.keys() {
                deps.insert(key.clone());
            }
        }
    }
    let package_manager_hint = value
        .get("packageManager")
        .and_then(|v| v.as_str())
        .and_then(|pm| {
            let prefix = pm.split('@').next().unwrap_or(pm);
            match prefix {
                "pnpm" => Some(JsPackageManager::Pnpm),
                "yarn" => Some(JsPackageManager::Yarn),
                "bun" => Some(JsPackageManager::Bun),
                "npm" => Some(JsPackageManager::Npm),
                _ => None,
            }
        });
    Ok(PackageJsonInfo {
        deps,
        package_manager_hint,
    })
}

fn detect_js_lockfile(
    canonical_root: &Path,
    pkg_info: Option<&PackageJsonInfo>,
) -> Result<(Option<PathBuf>, Option<JsPackageManager>), DetectError> {
    // Probe all supported lockfiles (including `bun.lockb`) so any symlink escape is caught immediately.
    let candidates = [
        (JsPackageManager::Pnpm, "pnpm-lock.yaml"),
        (JsPackageManager::Yarn, "yarn.lock"),
        (JsPackageManager::Bun, "bun.lock"),
        (JsPackageManager::Bun, "bun.lockb"),
        (JsPackageManager::Npm, "package-lock.json"),
    ];
    let mut present: Vec<(JsPackageManager, PathBuf)> = Vec::new();
    for (pm, filename) in candidates {
        if let Some(found) = probe_confined_file(canonical_root, Path::new(filename))? {
            present.push((pm, found));
        }
    }
    if let Some(hint) = pkg_info.and_then(|i| i.package_manager_hint)
        && let Some((pm, path)) = present.iter().find(|(pm, _)| *pm == hint)
    {
        return Ok((Some(path.clone()), Some(*pm)));
    }
    if let Some((pm, path)) = present.into_iter().next() {
        return Ok((Some(path), Some(pm)));
    }
    Ok((None, pkg_info.and_then(|i| i.package_manager_hint)))
}

struct JsWorkspaceLockfile {
    lockfile: Option<PathBuf>,
    package_manager: Option<JsPackageManager>,
    workspace_root: Option<PathBuf>,
}

fn detect_js_lockfile_with_workspace(
    canonical_root: &Path,
    pkg_info: Option<&PackageJsonInfo>,
    has_package_json: bool,
) -> Result<JsWorkspaceLockfile, DetectError> {
    let (local_lock, local_pm) = detect_js_lockfile(canonical_root, pkg_info)?;
    if local_lock.is_some() {
        let ws = if has_js_workspace_marker(canonical_root) {
            Some(canonical_root.to_path_buf())
        } else {
            find_js_workspace_root(canonical_root)
        };
        return Ok(JsWorkspaceLockfile {
            lockfile: local_lock,
            package_manager: local_pm,
            workspace_root: ws,
        });
    }
    if !has_package_json {
        return Ok(JsWorkspaceLockfile {
            lockfile: None,
            package_manager: local_pm,
            workspace_root: None,
        });
    }

    // If `canonical_root` itself is a `.git` repository root, NEVER walk into parent
    // directories outside the repository (prevents escaping into an unrelated outer
    // directory's `package-lock.json` and planning installs outside the repo).
    if is_git_root(canonical_root) {
        let ws = if has_js_workspace_marker(canonical_root) {
            Some(canonical_root.to_path_buf())
        } else {
            None
        };
        return Ok(JsWorkspaceLockfile {
            lockfile: None,
            package_manager: local_pm,
            workspace_root: ws,
        });
    }

    // Walk upward from `canonical_root.parent()` up to the workspace / git repository root
    // to locate a monorepo-level JS lockfile. Never cross `/` or `$HOME`.
    let home_canon = current_home_dir().and_then(|h| fs::canonicalize(&h).ok().or(Some(h)));
    let mut cursor = canonical_root.parent().map(Path::to_path_buf);
    for _ in 0..8 {
        let Some(dir) = cursor else {
            break;
        };
        if dir.parent().is_none() || dir == Path::new("/") {
            break;
        }
        if let Some(ref home) = home_canon
            && home.starts_with(&dir)
        {
            break;
        }
        let Ok(canon_dir) = fs::canonicalize(&dir) else {
            break;
        };
        let is_git = is_git_root(&canon_dir);
        let is_ws = has_js_workspace_marker(&canon_dir);
        let parent_pkg = probe_confined_file(&canon_dir, Path::new("package.json"))
            .ok()
            .flatten()
            .and_then(|p| parse_package_json(&p).ok());
        let effective_hint = pkg_info
            .and_then(|i| i.package_manager_hint)
            .or_else(|| parent_pkg.as_ref().and_then(|i| i.package_manager_hint));
        let hint_info = effective_hint.map(|h| PackageJsonInfo {
            deps: BTreeSet::new(),
            package_manager_hint: Some(h),
        });
        // Only adopt a parent lockfile when the ancestor is an explicit JS workspace root
        // (e.g. `pnpm-workspace.yaml` or `package.json` `"workspaces"`) OR an enclosing `.git`
        // root. Non-git unpacked tarballs/archives must never escape into an unrelated parent's
        // `package-lock.json`.
        if (is_ws || is_git)
            && let Ok((Some(parent_lock), parent_pm)) =
                detect_js_lockfile(&canon_dir, hint_info.as_ref())
        {
            return Ok(JsWorkspaceLockfile {
                lockfile: Some(parent_lock),
                package_manager: parent_pm,
                workspace_root: Some(canon_dir),
            });
        }
        if is_git {
            // Stop at the git repository boundary.
            break;
        }
        cursor = dir.parent().map(Path::to_path_buf);
    }

    let ws = find_js_workspace_root(canonical_root);
    Ok(JsWorkspaceLockfile {
        lockfile: None,
        package_manager: local_pm,
        workspace_root: ws,
    })
}

/// Walks upward from `start_dir` (bounded by `.git`, `$HOME`, `/`, and depth 8) to find
/// the enclosing JS monorepo / workspace root (if any).
pub(crate) fn find_js_workspace_root(start_dir: &Path) -> Option<PathBuf> {
    let home_canon = current_home_dir().and_then(|h| fs::canonicalize(&h).ok().or(Some(h)));
    let mut cursor = fs::canonicalize(start_dir).ok();
    for _ in 0..8 {
        let dir = cursor?;
        if dir.parent().is_none() || dir == Path::new("/") {
            return None;
        }
        if let Some(ref home) = home_canon
            && home.starts_with(&dir)
        {
            return None;
        }
        if has_js_workspace_marker(&dir) {
            return Some(dir);
        }
        if is_git_root(&dir) {
            return None;
        }
        cursor = dir.parent().map(Path::to_path_buf);
    }
    None
}

/// Returns true when `dir` carries an explicit JS monorepo/workspace root marker.
pub(crate) fn has_js_workspace_marker(dir: &Path) -> bool {
    for marker in ["pnpm-workspace.yaml", "lerna.json", "nx.json", "turbo.json"] {
        if fs::symlink_metadata(dir.join(marker))
            .map(|m| !m.file_type().is_symlink() && m.is_file())
            .unwrap_or(false)
        {
            return true;
        }
    }
    let pkg = dir.join("package.json");
    if fs::symlink_metadata(&pkg)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
        && let Ok(raw) = read_text_bounded(&pkg, 2 * 1024 * 1024)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && val
            .get("workspaces")
            .is_some_and(|w| w.is_array() || w.is_object())
    {
        return true;
    }
    false
}

fn is_git_root(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(".git"))
        .map(|m| !m.file_type().is_symlink() && (m.is_dir() || m.is_file()))
        .unwrap_or(false)
}

fn current_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
}

fn pubspec_indicates_flutter_module(content: &str) -> bool {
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

fn podfile_indicates_flutter_add_to_app(content: &str) -> bool {
    const MARKERS: &[&str] = &[
        "podhelper.rb",
        "install_all_flutter_pods",
        "flutter_application_path",
        "flutter_post_install",
    ];
    MARKERS.iter().any(|m| content.contains(m))
}

fn extract_flutter_application_path(podfile_content: &str) -> Option<String> {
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

/// Verifies whether `node_modules_dir` matches `lockfile_path` for `pm` using
/// package-manager hidden lock/state files (`.package-lock.json`, `.pnpm/lock.yaml`,
/// `.modules.yaml`, `.yarn-state.yml`, `.yarn-integrity`, `.bun-tag`).
///
/// Returns `Ok(())` when `node_modules_dir` is consistent with `lockfile_path`,
/// or `Err(reason)` describing why reinstall is required.
pub(crate) fn check_node_modules_matches_lockfile(
    pm: JsPackageManager,
    lockfile_path: &Path,
    node_modules_dir: &Path,
) -> Result<(), String> {
    let lockfile_bytes = fs::read(lockfile_path)
        .map_err(|err| format!("failed to read lockfile {}: {err}", lockfile_path.display()))?;
    let lock_mtime = fs::metadata(lockfile_path)
        .ok()
        .and_then(|m| m.modified().ok());

    match pm {
        JsPackageManager::Npm => {
            verify_npm_hidden_lockfile_bytes(&lockfile_bytes, node_modules_dir)
        }
        JsPackageManager::Pnpm => {
            let pnpm_lock = node_modules_dir.join(".pnpm/lock.yaml");
            if pnpm_lock.symlink_metadata().is_ok() {
                if !is_regular_file_nosym(&pnpm_lock) {
                    return Err("node_modules/.pnpm/lock.yaml is not a regular file".to_string());
                }
                let bytes = fs::read(&pnpm_lock)
                    .map_err(|e| format!("failed to read .pnpm/lock.yaml: {e}"))?;
                if bytes != lockfile_bytes {
                    return Err(
                        "node_modules/.pnpm/lock.yaml does not match pnpm-lock.yaml".to_string()
                    );
                }
                return Ok(());
            }
            let modules_yaml = node_modules_dir.join(".modules.yaml");
            if !is_non_empty_regular_file_nosym(&modules_yaml) {
                return Err(
                    "node_modules lacks both .pnpm/lock.yaml and non-empty .modules.yaml"
                        .to_string(),
                );
            }
            if is_file_newer_than(lock_mtime, &modules_yaml) {
                return Err("pnpm-lock.yaml is newer than node_modules/.modules.yaml".to_string());
            }
            // Check whether package specs declared in pnpm-lock.yaml are missing from .modules.yaml.
            let lock_str = String::from_utf8_lossy(&lockfile_bytes);
            let modules_str = fs::read_to_string(&modules_yaml)
                .map_err(|e| format!("failed to read .modules.yaml: {e}"))?;
            if let Some(missing_spec) =
                first_missing_pnpm_package_in_modules_yaml(&lock_str, &modules_str)
            {
                return Err(format!(
                    "package `{missing_spec}` from pnpm-lock.yaml is not reflected in node_modules/.modules.yaml"
                ));
            }
            Ok(())
        }
        JsPackageManager::Yarn => {
            let yarn_state = node_modules_dir.join(".yarn-state.yml");
            let yarn_integrity = node_modules_dir.join(".yarn-integrity");
            let lock_str = String::from_utf8_lossy(&lockfile_bytes);

            if is_non_empty_regular_file_nosym(&yarn_state) {
                if is_file_newer_than(lock_mtime, &yarn_state) {
                    return Err("yarn.lock is newer than node_modules/.yarn-state.yml".to_string());
                }
                let state_str = fs::read_to_string(&yarn_state)
                    .map_err(|e| format!("failed to read .yarn-state.yml: {e}"))?;
                if let Some(missing_res) =
                    first_missing_yarn_resolution_in_state(&lock_str, &state_str)
                {
                    return Err(format!(
                        "resolution `{missing_res}` from yarn.lock is missing in node_modules/.yarn-state.yml"
                    ));
                }
                return Ok(());
            }

            if is_non_empty_regular_file_nosym(&yarn_integrity) {
                if is_file_newer_than(lock_mtime, &yarn_integrity) {
                    return Err("yarn.lock is newer than node_modules/.yarn-integrity".to_string());
                }
                let raw = fs::read_to_string(&yarn_integrity)
                    .map_err(|e| format!("failed to read .yarn-integrity: {e}"))?;
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                    && let Some(entries) = val.get("lockfileEntries").and_then(|v| v.as_object())
                {
                    for (spec, ver_val) in entries {
                        if let Some(ver) = ver_val.as_str()
                            && (!lock_str.contains(spec.as_str()) || !lock_str.contains(ver))
                        {
                            return Err(format!(
                                        "yarn.lock no longer matches .yarn-integrity entry `{spec}` -> `{ver}`"
                                    ));
                        }
                    }
                }
                return Ok(());
            }

            Err(
                "node_modules lacks Yarn state file (.yarn-state.yml or .yarn-integrity)"
                    .to_string(),
            )
        }
        JsPackageManager::Bun => {
            let bun_tag = node_modules_dir.join(".bun-tag");
            let bun_cache = node_modules_dir.join(".cache");
            let bun_bin = node_modules_dir.join(".bin");
            if is_non_empty_regular_file_nosym(&bun_tag) {
                if is_file_newer_than(lock_mtime, &bun_tag) {
                    return Err("bun lockfile is newer than node_modules/.bun-tag".to_string());
                }
                return Ok(());
            }
            for marker_dir in [&bun_cache, &bun_bin] {
                if fs::symlink_metadata(marker_dir)
                    .map(|m| !m.file_type().is_symlink() && m.is_dir())
                    .unwrap_or(false)
                    && fs::read_dir(marker_dir)
                        .ok()
                        .and_then(|mut it| it.next())
                        .is_some()
                {
                    if is_file_newer_than(lock_mtime, marker_dir) {
                        return Err(format!(
                            "bun lockfile is newer than {}",
                            marker_dir.display()
                        ));
                    }
                    return Ok(());
                }
            }
            Err("node_modules lacks Bun state markers (.bun-tag, non-empty .cache, or non-empty .bin)".to_string())
        }
    }
}

/// Shared npm hidden lockfile verifier used by both `detect`/`prepare` and `dep_snapshot`.
pub(crate) fn verify_npm_hidden_lockfile_bytes(
    lockfile_bytes: &[u8],
    node_modules_dir: &Path,
) -> Result<(), String> {
    let hidden_lock = node_modules_dir.join(".package-lock.json");
    if !is_regular_file_nosym(&hidden_lock) {
        return Err("node_modules/.package-lock.json is missing or not a regular file".to_string());
    }
    let hidden_bytes = fs::read(&hidden_lock)
        .map_err(|e| format!("failed to read node_modules/.package-lock.json: {e}"))?;
    let expected_json: serde_json::Value = serde_json::from_slice(lockfile_bytes)
        .map_err(|e| format!("lockfile is not valid JSON: {e}"))?;
    let hidden_json: serde_json::Value = serde_json::from_slice(&hidden_bytes)
        .map_err(|e| format!("node_modules/.package-lock.json is not valid JSON: {e}"))?;
    if !expected_json.is_object() || !hidden_json.is_object() {
        return Err("package-lock.json and .package-lock.json must be JSON objects".to_string());
    }
    if let Some(expected_ver) = expected_json.get("lockfileVersion")
        && hidden_json.get("lockfileVersion") != Some(expected_ver)
    {
        return Err(format!(
                "node_modules/.package-lock.json lockfileVersion {:?} does not match lockfile {expected_ver}",
                hidden_json.get("lockfileVersion")
            ));
    }
    if let Some(expected_pkgs) = expected_json.get("packages").and_then(|v| v.as_object()) {
        let Some(hidden_pkgs) = hidden_json.get("packages").and_then(|v| v.as_object()) else {
            return Err("node_modules/.package-lock.json is missing `packages` map".to_string());
        };
        for (pkg_path, expected_entry) in expected_pkgs {
            if !pkg_path.starts_with("node_modules/") {
                continue;
            }
            let Some(hidden_entry) = hidden_pkgs.get(pkg_path) else {
                return Err(format!(
                    "package `{pkg_path}` from package-lock.json missing in node_modules/.package-lock.json"
                ));
            };
            if expected_entry.get("version") != hidden_entry.get("version")
                || expected_entry.get("integrity") != hidden_entry.get("integrity")
            {
                return Err(format!(
                    "package `{pkg_path}` version/integrity mismatch between package-lock.json and node_modules/.package-lock.json"
                ));
            }
        }
        for pkg_path in hidden_pkgs.keys() {
            if pkg_path.starts_with("node_modules/") && !expected_pkgs.contains_key(pkg_path) {
                return Err(format!(
                    "unexpected package `{pkg_path}` in node_modules/.package-lock.json not present in package-lock.json"
                ));
            }
        }
    } else if let Some(expected_deps) = expected_json
        .get("dependencies")
        .and_then(|v| v.as_object())
    {
        let Some(hidden_deps) = hidden_json.get("dependencies").and_then(|v| v.as_object()) else {
            return Err(
                "node_modules/.package-lock.json is missing `dependencies` map".to_string(),
            );
        };
        for (pkg_name, expected_entry) in expected_deps {
            let Some(hidden_entry) = hidden_deps.get(pkg_name) else {
                return Err(format!(
                    "dependency `{pkg_name}` from package-lock.json missing in node_modules/.package-lock.json"
                ));
            };
            if expected_entry.get("version") != hidden_entry.get("version")
                || expected_entry.get("integrity") != hidden_entry.get("integrity")
            {
                return Err(format!(
                    "dependency `{pkg_name}` version/integrity mismatch between package-lock.json and node_modules/.package-lock.json"
                ));
            }
        }
    }
    Ok(())
}

fn is_regular_file_nosym(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn is_non_empty_regular_file_nosym(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

fn is_file_newer_than(lock_mtime: Option<std::time::SystemTime>, marker_path: &Path) -> bool {
    let Some(lm) = lock_mtime else {
        return false;
    };
    let Ok(mm) = fs::metadata(marker_path).and_then(|m| m.modified()) else {
        return false;
    };
    lm > mm
}

fn first_missing_pnpm_package_in_modules_yaml(
    lock_content: &str,
    modules_yaml: &str,
) -> Option<String> {
    let mut in_packages = false;
    for line in lock_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            in_packages = trimmed == "packages:";
            continue;
        }
        if in_packages && indent == 2 && trimmed.ends_with(':') {
            let key = trimmed
                .trim_end_matches(':')
                .trim_matches('\'')
                .trim_matches('"')
                .trim_start_matches('/');
            // e.g. `react-native@0.76.0` or `@scope/pkg@1.2.3`
            if key.contains('@') && !modules_yaml.contains(key) {
                return Some(key.to_string());
            }
        }
    }
    None
}

fn first_missing_yarn_resolution_in_state(yarn_lock: &str, yarn_state: &str) -> Option<String> {
    for line in yarn_lock.lines() {
        let trimmed = line.trim();
        // Yarn Berry: `resolution: "foo@npm:1.2.3"`
        if let Some(rest) = trimmed.strip_prefix("resolution:") {
            let res = rest.trim().trim_matches('"').trim_matches('\'');
            if !res.is_empty() && !yarn_state.contains(res) {
                return Some(res.to_string());
            }
        }
    }
    None
}

fn detect_kmp_markers(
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
fn is_tooling_only_package_swift(pkg_path: &Path) -> Result<bool, DetectError> {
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
fn is_tooling_or_non_executable_package_swift(pkg_path: &Path) -> Result<bool, DetectError> {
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

fn inspect_container_app_signals(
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

fn find_depth2_monorepo_xcode_container(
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

fn find_xcode_container(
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

fn probe_any_confined_file(
    canonical_root: &Path,
    candidates: &[&str],
) -> Result<Option<PathBuf>, DetectError> {
    let mut first = None;
    for candidate in candidates {
        if let Some(found) = probe_confined_file(canonical_root, Path::new(candidate))?
            && first.is_none()
        {
            first = Some(found);
        }
    }
    Ok(first)
}

fn probe_confined_file(
    canonical_root: &Path,
    rel_path: &Path,
) -> Result<Option<PathBuf>, DetectError> {
    let Some(resolved) = probe_confined_entry(canonical_root, rel_path)? else {
        return Ok(None);
    };
    let meta = fs::metadata(&resolved).map_err(|source| DetectError::Io {
        path: resolved.clone(),
        source,
    })?;
    if meta.is_file() {
        Ok(Some(resolved))
    } else {
        Ok(None)
    }
}

fn probe_confined_dir(
    canonical_root: &Path,
    rel_path: &Path,
) -> Result<Option<PathBuf>, DetectError> {
    let Some(resolved) = probe_confined_entry(canonical_root, rel_path)? else {
        return Ok(None);
    };
    let meta = fs::metadata(&resolved).map_err(|source| DetectError::Io {
        path: resolved.clone(),
        source,
    })?;
    if meta.is_dir() {
        Ok(Some(resolved))
    } else {
        Ok(None)
    }
}

/// Walks every component of `rel_path` under `canonical_root` and rejects any
/// symlink (live or dangling) whose target escapes `canonical_root`.
fn probe_confined_entry(
    canonical_root: &Path,
    rel_path: &Path,
) -> Result<Option<PathBuf>, DetectError> {
    let mut current = canonical_root.to_path_buf();
    for component in rel_path.components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                current.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DetectError::SymlinkEscape {
                    path: rel_path.to_path_buf(),
                    target: rel_path.to_path_buf(),
                    repo_root: canonical_root.to_path_buf(),
                });
            }
        }

        let meta = match fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => return Ok(None),
            Err(source) => {
                return Err(DetectError::Io {
                    path: current,
                    source,
                });
            }
        };

        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&current).map_err(|source| DetectError::Io {
                path: current.clone(),
                source,
            })?;
            // First check live canonicalization if the target exists.
            match fs::canonicalize(&current) {
                Ok(resolved) => {
                    if !resolved.starts_with(canonical_root) {
                        return Err(DetectError::SymlinkEscape {
                            path: current,
                            target: link_target,
                            repo_root: canonical_root.to_path_buf(),
                        });
                    }
                    current = resolved;
                }
                Err(_) => {
                    // Dangling symlink: resolve lexically to check whether it escapes repo_root.
                    let parent = current.parent().unwrap_or(canonical_root);
                    let lexical = lexical_resolve(parent, &link_target);
                    if !lexical.starts_with(canonical_root) {
                        return Err(DetectError::SymlinkEscape {
                            path: current,
                            target: link_target,
                            repo_root: canonical_root.to_path_buf(),
                        });
                    }
                    // Dangling symlink confined inside repo_root does not point to an existing file.
                    return Ok(None);
                }
            }
        }
    }

    // Defense-in-depth canonical check on the final path.
    match fs::canonicalize(&current) {
        Ok(resolved) => {
            if !resolved.starts_with(canonical_root) {
                return Err(DetectError::SymlinkEscape {
                    path: current,
                    target: resolved,
                    repo_root: canonical_root.to_path_buf(),
                });
            }
            Ok(Some(resolved))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(DetectError::Io {
            path: current,
            source,
        }),
    }
}

pub(crate) fn lexical_resolve(base: &Path, target: &Path) -> PathBuf {
    let joined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(comp.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn read_text_bounded(path: &Path, max_bytes: u64) -> Result<String, DetectError> {
    let meta = fs::metadata(path).map_err(|source| DetectError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.len() > max_bytes {
        return Err(DetectError::MalformedManifest {
            path: path.to_path_buf(),
            detail: format!(
                "manifest exceeds size limit ({} > {max_bytes} bytes)",
                meta.len()
            ),
        });
    }
    fs::read_to_string(path).map_err(|source| DetectError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn read_bytes_confined(path: &Path) -> Result<Vec<u8>, DetectError> {
    fs::read(path).map_err(|source| DetectError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tempfile::TempDir;

    fn write_file(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    #[test]
    fn detects_react_native_with_missing_prereqs() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(dir.path(), "yarn.lock", "# yarn lockfile v1\n");
        write_file(dir.path(), "ios/Podfile", "platform :ios, '15.0'\n");
        write_file(dir.path(), "ios/Podfile.lock", "PODS:\n  - Hermes (1.0)\n");
        write_file(
            dir.path(),
            "ios/App.xcworkspace/contents.xcworkspacedata",
            "<Workspace version=\"1.0\"></Workspace>\n",
        );

        let det = detect_project(dir.path()).unwrap();
        assert_eq!(det.framework, FrameworkKind::ReactNative);
        assert_eq!(det.js_package_manager, Some(JsPackageManager::Yarn));
        assert!(det.js_lockfile.as_ref().unwrap().ends_with("yarn.lock"));
        assert!(det.podfile.as_ref().unwrap().ends_with("ios/Podfile"));
        assert!(det
            .workspace_or_project
            .as_ref()
            .unwrap()
            .ends_with("App.xcworkspace"));

        let codes: Vec<&str> = det
            .missing_prerequisites
            .iter()
            .map(|p| p.code.as_str())
            .collect();
        assert!(codes.contains(&"missing_node_modules"));
        assert!(codes.contains(&"missing_pods_dir"));
    }

    #[test]
    fn detects_expo_over_react_native_when_ios_absent() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"expoapp","dependencies":{"expo":"~52.0.0","react-native":"0.76.0"}}"#,
        );
        write_file(dir.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");

        let det = detect_project(dir.path()).unwrap();
        assert_eq!(det.framework, FrameworkKind::Expo);
        assert_eq!(det.js_package_manager, Some(JsPackageManager::Pnpm));
        assert!(det.ios_dir.is_none());

        let codes: Vec<&str> = det
            .missing_prerequisites
            .iter()
            .map(|p| p.code.as_str())
            .collect();
        assert!(codes.contains(&"missing_expo_ios_dir"));
        assert!(codes.contains(&"missing_node_modules"));
    }

    #[test]
    fn detects_flutter_and_generated_xcconfig_prerequisite() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "pubspec.yaml",
            "name: my_flutter\ndependencies:\n  flutter:\n    sdk: flutter\n",
        );
        fs::create_dir_all(dir.path().join("ios/Flutter")).unwrap();
        write_file(
            dir.path(),
            "ios/Runner.xcworkspace/contents.xcworkspacedata",
            "<Workspace version=\"1.0\"></Workspace>\n",
        );
        write_file(dir.path(), "ios/Podfile", "platform :ios, '14.0'\n");
        write_file(dir.path(), "ios/Podfile.lock", "PODS:\n");
        write_file(dir.path(), "ios/Pods/Manifest.lock", "PODS:\n");

        let det = detect_project(dir.path()).unwrap();
        assert_eq!(det.framework, FrameworkKind::Flutter);
        assert!(det.pubspec_yaml.is_some());
        assert!(det.flutter_generated_xcconfig.is_none());
        assert_eq!(det.missing_prerequisites.len(), 1);
        assert_eq!(
            det.missing_prerequisites[0].code,
            "missing_flutter_generated_xcconfig"
        );

        // Once Generated.xcconfig exists, prerequisites are satisfied.
        write_file(
            dir.path(),
            "ios/Flutter/Generated.xcconfig",
            "FLUTTER_ROOT=/opt/flutter\n",
        );
        let det2 = detect_project(dir.path()).unwrap();
        assert!(det2.flutter_generated_xcconfig.is_some());
        assert!(det2.missing_prerequisites.is_empty());
    }

    #[test]
    fn detects_kmp_with_gradle_wrapper_and_ios_app() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "gradlew", "#!/bin/sh\n");
        write_file(
            dir.path(),
            "shared/build.gradle.kts",
            "plugins { kotlin(\"multiplatform\") }\nkotlin { iosSimulatorArm64() }\n",
        );
        write_file(
            dir.path(),
            "iosApp/iosApp.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n",
        );

        let det = detect_project(dir.path()).unwrap();
        assert_eq!(det.framework, FrameworkKind::Kmp);
        assert!(det.gradle_wrapper.is_some());
        assert!(det.ios_dir.as_ref().unwrap().ends_with("iosApp"));
        assert!(det
            .workspace_or_project
            .as_ref()
            .unwrap()
            .ends_with("iosApp.xcodeproj"));
        assert!(det.missing_prerequisites.is_empty());
    }

    #[test]
    fn detects_cocoapods_only_and_stale_manifest() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "Podfile", "target 'App' do\nend\n");
        write_file(dir.path(), "Podfile.lock", "PODS:\n  - Alamofire (5.9.1)\n");
        write_file(
            dir.path(),
            "Pods/Manifest.lock",
            "PODS:\n  - Alamofire (5.8.0)\n",
        );
        write_file(
            dir.path(),
            "App.xcworkspace/contents.xcworkspacedata",
            "<Workspace version=\"1.0\"></Workspace>\n",
        );

        let det = detect_project(dir.path()).unwrap();
        assert_eq!(det.framework, FrameworkKind::CocoaPodsOnly);
        assert!(det
            .missing_prerequisites
            .iter()
            .any(|p| p.code == "stale_pods_manifest"));
    }

    #[test]
    fn detects_native_xcode_and_native_swiftpm() {
        let xcode_dir = TempDir::new().unwrap();
        write_file(
            xcode_dir.path(),
            "MyApp.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n",
        );
        let det_xcode = detect_project(xcode_dir.path()).unwrap();
        assert_eq!(det_xcode.framework, FrameworkKind::NativeXcode);
        assert!(det_xcode.missing_prerequisites.is_empty());

        let spm_dir = TempDir::new().unwrap();
        write_file(
            spm_dir.path(),
            "Package.swift",
            "// swift-tools-version: 6.0\nimport PackageDescription\n",
        );
        let det_spm = detect_project(spm_dir.path()).unwrap();
        assert_eq!(det_spm.framework, FrameworkKind::NativeSwiftPm);
        assert!(det_spm.package_swift.is_some());
        assert!(det_spm.missing_prerequisites.is_empty());
    }

    #[test]
    fn detects_all_four_js_lockfiles_with_deterministic_precedence() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"app","dependencies":{"react-native":"0.76.0"}}"#,
        );
        fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        write_file(dir.path(), "package-lock.json", "{}");
        assert_eq!(
            detect_project(dir.path()).unwrap().js_package_manager,
            Some(JsPackageManager::Npm)
        );

        write_file(dir.path(), "bun.lock", "{}");
        assert_eq!(
            detect_project(dir.path()).unwrap().js_package_manager,
            Some(JsPackageManager::Bun)
        );

        write_file(dir.path(), "yarn.lock", "");
        assert_eq!(
            detect_project(dir.path()).unwrap().js_package_manager,
            Some(JsPackageManager::Yarn)
        );

        write_file(dir.path(), "pnpm-lock.yaml", "");
        assert_eq!(
            detect_project(dir.path()).unwrap().js_package_manager,
            Some(JsPackageManager::Pnpm)
        );

        // Explicit packageManager hint overrides default precedence when that lockfile exists.
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"app","packageManager":"bun@1.2.0","dependencies":{"react-native":"0.76.0"}}"#,
        );
        assert_eq!(
            detect_project(dir.path()).unwrap().js_package_manager,
            Some(JsPackageManager::Bun)
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escaping_repo_root() {
        use std::os::unix::fs::symlink;

        let outer = TempDir::new().unwrap();
        let outside_file = outer.path().join("secret-podfile");
        fs::write(&outside_file, "platform :ios, '16.0'\n").unwrap();

        let repo = outer.path().join("repo");
        fs::create_dir_all(repo.join("ios")).unwrap();
        symlink(&outside_file, repo.join("ios/Podfile")).unwrap();

        let err = detect_project(&repo).unwrap_err();
        assert!(
            matches!(err, DetectError::SymlinkEscape { .. }),
            "expected SymlinkEscape, got {err:?}"
        );

        // Also test dangling symlink escaping repo root.
        let repo2 = outer.path().join("repo2");
        fs::create_dir_all(&repo2).unwrap();
        symlink(
            "/nonexistent/outside/package.json",
            repo2.join("package.json"),
        )
        .unwrap();
        let err2 = detect_project(&repo2).unwrap_err();
        assert!(
            matches!(err2, DetectError::SymlinkEscape { .. }),
            "expected SymlinkEscape for dangling link, got {err2:?}"
        );
    }

    #[test]
    fn returns_unrecognized_for_empty_directory() {
        let dir = TempDir::new().unwrap();
        let err = detect_project(dir.path()).unwrap_err();
        assert!(matches!(err, DetectError::UnrecognizedProject { .. }));
    }

    #[test]
    fn p1_04_9_detects_bun_lockb_and_bun_lock() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "package.json",
            r#"{"name":"bun-rn","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(dir.path(), "bun.lockb", "binary-bun-lockfile");

        let det = detect_project(dir.path()).unwrap();
        assert_eq!(det.framework, FrameworkKind::ReactNative);
        assert_eq!(det.js_package_manager, Some(JsPackageManager::Bun));
        assert!(
            det.js_lockfile.as_ref().unwrap().ends_with("bun.lockb"),
            "expected bun.lockb, got {:?}",
            det.js_lockfile
        );

        // When both bun.lock and bun.lockb exist, bun.lock wins deterministically.
        write_file(dir.path(), "bun.lock", "{}");
        let det2 = detect_project(dir.path()).unwrap();
        assert_eq!(det2.js_package_manager, Some(JsPackageManager::Bun));
        assert!(det2.js_lockfile.as_ref().unwrap().ends_with("bun.lock"));
    }

    #[test]
    fn p1_04_9_detects_monorepo_parent_lockfile_and_stops_at_git_root() {
        let outer = TempDir::new().unwrap();
        // Plant an unrelated lockfile outside the git repo to verify traversal stops at `.git`.
        write_file(outer.path(), "yarn.lock", "# outer\n");

        let mono = outer.path().join("monorepo");
        fs::create_dir_all(mono.join(".git")).unwrap();
        write_file(
            &mono,
            "pnpm-workspace.yaml",
            "packages:\n  - 'apps/*'\n  - 'packages/*'\n",
        );
        let pnpm_lock =
            "lockfileVersion: '9.0'\npackages:\n  react-native@0.76.0:\n    resolution: {}\n";
        write_file(&mono, "pnpm-lock.yaml", pnpm_lock);
        write_file(&mono, "node_modules/.pnpm/lock.yaml", pnpm_lock);
        write_file(&mono, "node_modules/.modules.yaml", "layoutVersion: 5\n");

        let mobile = mono.join("apps/mobile");
        write_file(
            &mobile,
            "package.json",
            r#"{"name":"mobile","dependencies":{"react-native":"0.76.0"}}"#,
        );
        write_file(&mobile, "ios/Podfile", "platform :ios, '16.0'\n");
        write_file(&mobile, "ios/Podfile.lock", "PODS:\n");
        write_file(&mobile, "ios/Pods/Manifest.lock", "PODS:\n");

        let det = detect_project(&mobile).unwrap();
        assert_eq!(det.framework, FrameworkKind::ReactNative);
        assert_eq!(det.js_package_manager, Some(JsPackageManager::Pnpm));
        assert_eq!(
            det.js_lockfile,
            Some(fs::canonicalize(mono.join("pnpm-lock.yaml")).unwrap())
        );
        assert_eq!(det.workspace_root, Some(fs::canonicalize(&mono).unwrap()));
        assert_eq!(
            det.node_modules_dir,
            Some(fs::canonicalize(mono.join("node_modules")).unwrap())
        );
        assert!(
            det.missing_prerequisites.is_empty(),
            "expected no missing prerequisites in synced monorepo, got {:?}",
            det.missing_prerequisites
        );

        // A separate git repo without its own lockfile must NOT walk past `.git` to `outer/yarn.lock`.
        let isolated = outer.path().join("isolated-repo");
        fs::create_dir_all(isolated.join(".git")).unwrap();
        let pkg = isolated.join("apps/app");
        write_file(
            &pkg,
            "package.json",
            r#"{"name":"isolated","dependencies":{"react-native":"0.76.0"}}"#,
        );
        let det_iso = detect_project(&pkg).unwrap();
        assert!(
            det_iso.js_lockfile.is_none(),
            "lockfile search must not escape past .git boundary: {:?}",
            det_iso.js_lockfile
        );

        // Fix C: When `canonical_root` ITSELF has `.git` and no lockfile, NEVER escape
        // to an outer directory's `package-lock.json`!
        let outer_npm = TempDir::new().unwrap();
        write_file(outer_npm.path(), "package.json", r#"{"name":"outer"}"#);
        write_file(outer_npm.path(), "package-lock.json", "{}");
        let inner_repo = outer_npm.path().join("repo");
        fs::create_dir_all(inner_repo.join(".git")).unwrap();
        write_file(
            &inner_repo,
            "package.json",
            r#"{"name":"inner-rn","dependencies":{"react-native":"0.76.0"}}"#,
        );
        let det_inner = detect_project(&inner_repo).unwrap();
        assert!(
            det_inner.js_lockfile.is_none(),
            "git repo root must never inherit outer directory's package-lock.json: {:?}",
            det_inner.js_lockfile
        );
        assert!(
            det_inner.workspace_root.is_none(),
            "git repo root must never adopt outer directory as workspace_root: {:?}",
            det_inner.workspace_root
        );
        assert!(det_inner
            .missing_prerequisites
            .iter()
            .any(|p| p.code == "missing_js_lockfile"));

        // P2 #4: Non-git unpacked tarball/archive directory (`c3/repo/` with NO `.git`)
        // MUST NOT escape into an unrelated parent `c3/package-lock.json` when `c3/` does
        // not declare a JS workspace!
        let c3 = TempDir::new().unwrap();
        write_file(c3.path(), "package.json", r#"{"name":"unrelated-outer"}"#);
        write_file(c3.path(), "package-lock.json", "{}");
        let tarball_repo = c3.path().join("repo");
        write_file(
            &tarball_repo,
            "package.json",
            r#"{"name":"tarball-rn","dependencies":{"react-native":"0.76.0"}}"#,
        );
        let det_tarball = detect_project(&tarball_repo).unwrap();
        assert!(
            det_tarball.js_lockfile.is_none(),
            "non-git archive dir must not inherit unrelated parent package-lock.json: {:?}",
            det_tarball.js_lockfile
        );
        assert!(
            det_tarball.workspace_root.is_none(),
            "non-git archive dir must not adopt non-workspace parent as workspace_root: {:?}",
            det_tarball.workspace_root
        );
    }

    #[test]
    fn p1_04_9_detects_flutter_module_dot_ios_and_add_to_app_hybrid_host() {
        // 1. Flutter module using hidden `.ios/` directory.
        let mod_dir = TempDir::new().unwrap();
        write_file(
            mod_dir.path(),
            "pubspec.yaml",
            "name: my_mod\ndependencies:\n  flutter:\n    sdk: flutter\nflutter:\n  module:\n    iosBundleIdentifier: com.test.myMod\n",
        );
        fs::create_dir_all(mod_dir.path().join(".ios/Flutter")).unwrap();
        write_file(
            mod_dir.path(),
            ".ios/Runner.xcworkspace/contents.xcworkspacedata",
            "<Workspace version=\"1.0\"></Workspace>\n",
        );
        write_file(mod_dir.path(), ".ios/Podfile", "platform :ios, '15.0'\n");
        write_file(mod_dir.path(), ".ios/Podfile.lock", "PODS:\n");
        write_file(mod_dir.path(), ".ios/Pods/Manifest.lock", "PODS:\n");
        write_file(
            mod_dir.path(),
            ".ios/Flutter/Generated.xcconfig",
            "FLUTTER_ROOT=/opt/flutter\n",
        );

        let det_mod = detect_project(mod_dir.path()).unwrap();
        assert_eq!(det_mod.framework, FrameworkKind::Flutter);
        assert!(det_mod.is_flutter_module);
        assert!(!det_mod.is_flutter_add_to_app);
        assert!(det_mod.ios_dir.as_ref().unwrap().ends_with(".ios"));
        assert!(det_mod.podfile.as_ref().unwrap().ends_with(".ios/Podfile"));
        assert!(det_mod
            .workspace_or_project
            .as_ref()
            .unwrap()
            .ends_with("Runner.xcworkspace"));
        assert!(det_mod
            .flutter_generated_xcconfig
            .as_ref()
            .unwrap()
            .ends_with(".ios/Flutter/Generated.xcconfig"));
        assert!(det_mod.missing_prerequisites.is_empty());

        // 2. Flutter add-to-app hybrid iOS host (no root pubspec.yaml, Podfile loads podhelper.rb).
        let host_dir = TempDir::new().unwrap();
        write_file(
            host_dir.path(),
            "HostApp.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n",
        );
        write_file(
            host_dir.path(),
            "Podfile",
            "platform :ios, '15.0'\nflutter_application_path = 'my_flutter'\nload File.join(flutter_application_path, '.ios', 'Flutter', 'podhelper.rb')\ntarget 'HostApp' do\n  install_all_flutter_pods(flutter_application_path)\nend\n",
        );
        write_file(host_dir.path(), "Podfile.lock", "PODS:\n");
        write_file(host_dir.path(), "Pods/Manifest.lock", "PODS:\n");
        write_file(
            host_dir.path(),
            "my_flutter/pubspec.yaml",
            "name: my_flutter\ndependencies:\n  flutter:\n    sdk: flutter\nflutter:\n  module:\n    iosBundleIdentifier: com.test.mod\n",
        );

        let det_host = detect_project(host_dir.path()).unwrap();
        assert_eq!(
            det_host.framework,
            FrameworkKind::Flutter,
            "add-to-app host must be classified as Flutter, not CocoaPodsOnly"
        );
        assert!(det_host.is_flutter_add_to_app);
        assert!(det_host
            .pubspec_yaml
            .as_ref()
            .unwrap()
            .ends_with("my_flutter/pubspec.yaml"));
        assert!(det_host
            .missing_prerequisites
            .iter()
            .any(|p| p.code == "missing_flutter_generated_xcconfig"));
    }

    #[test]
    fn skips_incomplete_containers_modeling_element_ios() {
        // Models element-ios before `xcodegen generate` / `pod install`:
        // partial `Riot.xcworkspace` (no contents.xcworkspacedata) + `project.yml` + `Podfile`.
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "Riot.xcworkspace/xcshareddata/IDEWorkspaceChecks.plist",
            "<plist></plist>\n",
        );
        fs::create_dir_all(dir.path().join("Incomplete.xcodeproj")).unwrap();
        write_file(dir.path(), "project.yml", "name: Riot\n");
        write_file(dir.path(), "Podfile", "platform :ios, '15.0'\n");

        let det = detect_project(dir.path()).unwrap();
        assert_eq!(det.framework, FrameworkKind::CocoaPodsOnly);
        assert!(
            det.workspace_or_project.is_none(),
            "incomplete Riot.xcworkspace and Incomplete.xcodeproj must be skipped, got {:?}",
            det.workspace_or_project
        );
        assert!(det
            .missing_prerequisites
            .iter()
            .any(|p| p.code == "missing_pods_dir"));

        // Once `xcodegen generate` creates a complete `Riot.xcodeproj/project.pbxproj`, it resolves.
        write_file(
            dir.path(),
            "Riot.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n",
        );
        let det_after = detect_project(dir.path()).unwrap();
        assert_eq!(
            det_after.workspace_or_project,
            Some(fs::canonicalize(dir.path().join("Riot.xcodeproj")).unwrap())
        );

        // Standalone incomplete containers without Podfile/Package.swift are unrecognized.
        let bare = TempDir::new().unwrap();
        fs::create_dir_all(bare.path().join("Partial.xcworkspace")).unwrap();
        fs::create_dir_all(bare.path().join("Partial.xcodeproj")).unwrap();
        let err = detect_project(bare.path()).unwrap_err();
        assert!(matches!(err, DetectError::UnrecognizedProject { .. }));
    }

    #[test]
    fn explicit_pure_spm_xcodeproj_ignores_sibling_podfile_while_cocoapods_xcodeproj_requires_pods()
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "Podfile",
            "platform :ios, '13.0'\ntarget 'FLEXample' do\n  project 'FLEXample-Cocoapods'\n  pod 'FLEX', :path => '../'\nend\n",
        );
        write_file(
            dir.path(),
            "FLEXample-SPM.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n{\n  objects = {\n    B1 = {isa = PBXFileReference; path = \"libPods-FLEXample.a\"; sourceTree = BUILT_PRODUCTS_DIR; };\n    R = {isa = PBXProject; targets = (); };\n  };\n  rootObject = R;\n}\n",
        );
        write_file(
            dir.path(),
            "FLEXample-Cocoapods.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n{\n  objects = {\n    F1 = {isa = PBXFileReference; name = \"Pods-FLEXample.debug.xcconfig\"; path = \"Pods/Target Support Files/Pods-FLEXample/Pods-FLEXample.debug.xcconfig\"; sourceTree = \"<group>\"; };\n    C1 = {isa = XCBuildConfiguration; baseConfigurationReference = F1; name = Debug; };\n    P1 = {isa = PBXShellScriptBuildPhase; name = \"[CP] Check Pods Manifest.lock\"; shellScript = \"echo ok\"; };\n    R = {isa = PBXProject; targets = (); };\n  };\n  rootObject = R;\n}\n",
        );

        // Explicit pure-SPM `.xcodeproj`: sibling Podfile must NOT emit `missing_pods_dir`.
        let spm_det =
            detect_project_for_container(dir.path(), Some(Path::new("FLEXample-SPM.xcodeproj")))
                .unwrap();
        assert_eq!(spm_det.framework, FrameworkKind::NativeXcode);
        assert!(spm_det.podfile.is_none());
        assert!(
            !spm_det
                .missing_prerequisites
                .iter()
                .any(|p| p.code == "missing_pods_dir"),
            "pure-SPM .xcodeproj must not be blocked by sibling Podfile: {:?}",
            spm_det.missing_prerequisites
        );

        // Explicit CocoaPods `.xcodeproj`: missing `Pods/` MUST still fail closed with `missing_pods_dir`.
        let pods_det = detect_project_for_container(
            dir.path(),
            Some(Path::new("FLEXample-Cocoapods.xcodeproj")),
        )
        .unwrap();
        assert_eq!(pods_det.framework, FrameworkKind::CocoaPodsOnly);
        assert!(
            pods_det
                .missing_prerequisites
                .iter()
                .any(|p| p.code == "missing_pods_dir"),
            "CocoaPods .xcodeproj referencing Pods/ must still report missing_pods_dir: {:?}",
            pods_det.missing_prerequisites
        );

        // Escaping explicit container paths (relative `..`, relative symlink, absolute symlink,
        // and absolute outside path) MUST fail closed with DetectError::SymlinkEscape.
        let outside = TempDir::new().unwrap();
        write_file(
            outside.path(),
            "Outside.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n{ objects = { R = { isa = PBXProject; targets = (); }; }; rootObject = R; }\n",
        );
        let rel_trav =
            detect_project_for_container(dir.path(), Some(Path::new("../Outside.xcodeproj")));
        assert!(
            matches!(rel_trav, Err(DetectError::SymlinkEscape { .. })),
            "relative traversal explicit_container must return SymlinkEscape, got: {rel_trav:?}"
        );
        let abs_out = detect_project_for_container(
            dir.path(),
            Some(&outside.path().join("Outside.xcodeproj")),
        );
        assert!(
            matches!(abs_out, Err(DetectError::SymlinkEscape { .. })),
            "absolute outside explicit_container must return SymlinkEscape, got: {abs_out:?}"
        );
        #[cfg(unix)]
        {
            let link_in_repo = dir.path().join("EscapeLink.xcodeproj");
            std::os::unix::fs::symlink(outside.path().join("Outside.xcodeproj"), &link_in_repo)
                .unwrap();
            let rel_sym =
                detect_project_for_container(dir.path(), Some(Path::new("EscapeLink.xcodeproj")));
            assert!(
                matches!(rel_sym, Err(DetectError::SymlinkEscape { .. })),
                "relative escaping symlink explicit_container must return SymlinkEscape, got: {rel_sym:?}"
            );
            let abs_sym = detect_project_for_container(dir.path(), Some(&link_in_repo));
            assert!(
                matches!(abs_sym, Err(DetectError::SymlinkEscape { .. })),
                "absolute escaping symlink explicit_container must return SymlinkEscape, got: {abs_sym:?}"
            );
        }
    }

    #[test]
    fn detects_depth2_monorepo_ignoring_root_danger_package_swift_modeling_firefox_ios() {
        let outer = TempDir::new().unwrap();
        let repo = outer.path().join("firefox-ios");
        fs::create_dir_all(&repo).unwrap();

        // Root Danger tooling manifest (models mozilla-mobile/firefox-ios root Package.swift).
        write_file(
            &repo,
            "Package.swift",
            r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "firefox-ios",
    products: [
        .library(name: "DangerDeps", type: .dynamic, targets: ["DangerDependencies"]),
    ],
    dependencies: [
        .package(url: "https://github.com/danger/swift.git", from: "3.17.1"),
    ],
    targets: [
        .target(name: "DangerDependencies", dependencies: [.product(name: "Danger", package: "swift")]),
    ]
)
"#,
        );

        // Primary depth-2 iOS app project.
        write_file(
            &repo,
            "firefox-ios/Client.xcodeproj/project.pbxproj",
            r#"// !$*UTF8*$!
{
    objects = {
        AAAA = {
            isa = PBXNativeTarget;
            name = Client;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
        );
        write_file(
            &repo,
            "firefox-ios/Client.xcodeproj/xcshareddata/xcschemes/Firefox.xcscheme",
            r#"<Scheme><BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES"><BuildableReference BuildableName = "Client.app"/></BuildActionEntry></BuildActionEntries></BuildAction></Scheme>"#,
        );

        // Competing secondary app and auxiliary sample app + library-only subproject.
        write_file(
            &repo,
            "focus-ios/Blockzilla.xcodeproj/project.pbxproj",
            r#"// !$*UTF8*$!
{
    objects = {
        BBBB = {
            isa = PBXNativeTarget;
            name = Blockzilla;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
        );
        write_file(
            &repo,
            "SampleComponentLibraryApp/SampleComponentLibraryApp.xcodeproj/project.pbxproj",
            r#"// !$*UTF8*$!
{
    objects = {
        CCCC = {
            isa = PBXNativeTarget;
            name = SampleComponentLibraryApp;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
        );
        write_file(
            &repo,
            "BrowserKit/BrowserKit.xcodeproj/project.pbxproj",
            r#"// !$*UTF8*$!
{
    objects = {
        DDDD = {
            isa = PBXNativeTarget;
            name = BrowserKit;
            productType = "com.apple.product-type.framework";
        };
    };
}
"#,
        );

        let det = detect_project(&repo).unwrap();
        assert_eq!(det.framework, FrameworkKind::NativeXcode);
        assert_eq!(
            det.workspace_or_project,
            Some(fs::canonicalize(repo.join("firefox-ios/Client.xcodeproj")).unwrap())
        );
        assert_eq!(
            det.ios_dir,
            Some(fs::canonicalize(repo.join("firefox-ios")).unwrap())
        );
        assert!(
            det.package_swift.is_none(),
            "tooling-only Danger Package.swift must be filtered out"
        );

        // A standalone tooling-only Package.swift (Danger/Mint/swift-format) with no Xcode project
        // must not falsely classify as NativeSwiftPm.
        let tooling_only = TempDir::new().unwrap();
        write_file(
            tooling_only.path(),
            "Package.swift",
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "Mint", dependencies: [])
"#,
        );
        assert!(matches!(
            detect_project(tooling_only.path()).unwrap_err(),
            DetectError::UnrecognizedProject { .. }
        ));

        // A real executable root Package.swift with an auxiliary Examples/Demo.xcodeproj
        // stays NativeSwiftPm.
        let real_spm = TempDir::new().unwrap();
        write_file(
            real_spm.path(),
            "Package.swift",
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "MyTool",
    targets: [.executableTarget(name: "MyTool")]
)
"#,
        );
        write_file(
            real_spm.path(),
            "Examples/ExampleApp.xcodeproj/project.pbxproj",
            r#"// !$*UTF8*$!
{
    objects = {
        EEEE = {
            isa = PBXNativeTarget;
            name = ExampleApp;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
        );
        let det_spm = detect_project(real_spm.path()).unwrap();
        assert_eq!(det_spm.framework, FrameworkKind::NativeSwiftPm);
        assert!(det_spm.workspace_or_project.is_none());
        assert!(det_spm.package_swift.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn skips_unreadable_sibling_dir_and_tolerates_non_utf8_package_swift() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let locked = dir.path().join("AAA_UnreadableSibling");
        fs::create_dir_all(&locked).unwrap();
        let is_root = unsafe { libc::geteuid() == 0 };
        if !is_root {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        }

        // Write a real Xcode app in a sibling subdirectory.
        write_file(
            dir.path(),
            "AppSub/Demo.xcodeproj/project.pbxproj",
            r#"// !$*UTF8*$!
{
    objects = {
        AAAA = {
            isa = PBXNativeTarget;
            name = Demo;
            productType = "com.apple.product-type.application";
        };
    };
}
"#,
        );
        // Non-UTF-8 Package.swift must not abort detect_project.
        fs::write(dir.path().join("Package.swift"), [0xff, 0xfe, 0x00, 0x01]).unwrap();

        let det = detect_project(dir.path());
        if !is_root {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let det = det.expect("unreadable sibling dir and non-UTF-8 Package.swift must not abort");
        assert_eq!(det.framework, FrameworkKind::NativeXcode);
        assert!(det
            .workspace_or_project
            .as_ref()
            .is_some_and(|p| p.ends_with("AppSub/Demo.xcodeproj")));
    }

    #[cfg(unix)]
    #[test]
    fn inspect_container_app_signals_ignores_symlinked_and_oversized_schemes() {
        use std::os::unix::fs::symlink;

        let td = TempDir::new().unwrap();
        let repo = td.path().join("repo");
        let outside = td.path().join("outside");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();

        write_file(
            &repo,
            "Demo.xcodeproj/project.pbxproj",
            r#"// !$*UTF8*$!
{
    objects = {
        AAAA = {
            isa = PBXNativeTarget;
            name = DemoLib;
            productType = "com.apple.product-type.framework";
        };
    };
}
"#,
        );
        let app_xml = r#"<Scheme><BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES"><BuildableReference BuildableName = "Demo.app"/></BuildActionEntry></BuildActionEntries></BuildAction></Scheme>"#;
        let in_repo_target = repo.join("target.xcscheme");
        fs::write(&in_repo_target, app_xml).unwrap();

        let sdir = repo.join("Demo.xcodeproj/xcshareddata/xcschemes");
        fs::create_dir_all(&sdir).unwrap();
        // In-repo symlinked `.xcscheme` must NOT be followed/classified as a primary app scheme.
        symlink(&in_repo_target, sdir.join("Symlinked.xcscheme")).unwrap();
        // Oversized (> MAX_SCHEME_FILE_BYTES) `.xcscheme` must NOT be classified.
        let oversized = format!(
            "{app_xml}{}",
            " ".repeat((xcloom_core::fs_safe::MAX_SCHEME_FILE_BYTES as usize) + 1)
        );
        fs::write(sdir.join("Oversized.xcscheme"), oversized).unwrap();
        // Non-UTF-8 `.xcscheme` must be ignored cleanly.
        fs::write(sdir.join("NonUtf8.xcscheme"), [0xff, 0xfe, 0x00]).unwrap();

        let canon_repo = fs::canonicalize(&repo).unwrap();
        let canon_proj = fs::canonicalize(repo.join("Demo.xcodeproj")).unwrap();
        let (has_app, schemes) = inspect_container_app_signals(&canon_repo, &canon_proj).unwrap();
        assert!(
            !has_app,
            "refused schemes must not trigger has_app: {schemes:?}"
        );
        assert!(schemes.is_empty(), "{schemes:?}");

        // Valid regular `.xcscheme` still classifies normally.
        fs::write(sdir.join("RealApp.xcscheme"), app_xml).unwrap();
        let (has_app, schemes) = inspect_container_app_signals(&canon_repo, &canon_proj).unwrap();
        assert!(has_app);
        assert_eq!(schemes, vec!["RealApp"]);

        // Escaping symlink continues to fail closed with `DetectError::SymlinkEscape`.
        let ext_scheme = outside.join("ext.xcscheme");
        fs::write(&ext_scheme, app_xml).unwrap();
        symlink(&ext_scheme, sdir.join("Escaping.xcscheme")).unwrap();
        let err = inspect_container_app_signals(&canon_repo, &canon_proj).unwrap_err();
        assert!(
            matches!(err, DetectError::SymlinkEscape { .. }),
            "expected SymlinkEscape, got {err:?}"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn lockfile_precedence_is_deterministic_across_subsets(
            has_npm in any::<bool>(),
            has_bun in any::<bool>(),
            has_yarn in any::<bool>(),
            has_pnpm in any::<bool>(),
        ) {
            let dir = TempDir::new().unwrap();
            write_file(
                dir.path(),
                "package.json",
                r#"{"name":"prop","dependencies":{"react-native":"0.76.0"}}"#,
            );
            fs::create_dir_all(dir.path().join("node_modules")).unwrap();
            if has_npm { write_file(dir.path(), "package-lock.json", "{}"); }
            if has_bun { write_file(dir.path(), "bun.lock", "{}"); }
            if has_yarn { write_file(dir.path(), "yarn.lock", ""); }
            if has_pnpm { write_file(dir.path(), "pnpm-lock.yaml", ""); }

            let d1 = detect_project(dir.path()).unwrap();
            let d2 = detect_project(dir.path()).unwrap();
            prop_assert_eq!(d1.clone(), d2);

            let expected = if has_pnpm {
                Some(JsPackageManager::Pnpm)
            } else if has_yarn {
                Some(JsPackageManager::Yarn)
            } else if has_bun {
                Some(JsPackageManager::Bun)
            } else if has_npm {
                Some(JsPackageManager::Npm)
            } else {
                None
            };
            prop_assert_eq!(d1.js_package_manager, expected);
        }
    }
}
