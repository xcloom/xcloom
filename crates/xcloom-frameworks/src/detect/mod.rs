//! Deterministic cross-platform Apple project and prerequisite detector.

mod confinement;
mod js_lock;
mod model;
mod xcode_scan;

pub(crate) use confinement::lexical_resolve;
pub(crate) use js_lock::{
    check_node_modules_matches_lockfile, find_js_workspace_root, verify_npm_hidden_lockfile_bytes,
};
pub use model::{
    DetectError, FrameworkKind, JsPackageManager, MissingPrerequisite, ProjectDetection,
};

use confinement::{
    probe_any_confined_file, probe_confined_dir, probe_confined_file, read_bytes_confined,
    read_text_bounded,
};
use js_lock::{detect_js_lockfile_with_workspace, parse_package_json, JsWorkspaceLockfile};
use std::fs;
use std::path::{Path, PathBuf};
use xcode_scan::{
    detect_kmp_markers, extract_flutter_application_path, find_depth2_monorepo_xcode_container,
    find_xcode_container, is_tooling_only_package_swift,
    is_tooling_or_non_executable_package_swift, podfile_indicates_flutter_add_to_app,
    pubspec_indicates_flutter_module,
};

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
    let pubspec_yaml = probe_confined_file(&canonical_root, Path::new("pubspec.yaml"))?;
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

    let flutter = probe_flutter_signals(
        &canonical_root,
        ios_subdir.as_deref(),
        dot_ios_subdir.as_deref(),
        podfile.as_deref(),
        pubspec_yaml,
    )?;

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
    let is_kmp = !flutter.is_flutter
        && !is_expo
        && !is_react_native
        && detect_kmp_markers(
            &canonical_root,
            gradle_wrapper.is_some(),
            ios_app_subdir.is_some(),
        )?;

    // A native root `.xcworkspace` can own schemes shared across iOS, macOS and Swift packages;
    // entering its ios/ member first would hide those schemes from the test runner. A bare root
    // `.xcodeproj` (such as an auxiliary tooling project) still yields to a nested `ios/` container.
    let nested = ios_xc.or(dot_ios_xc).or(ios_app_xc);
    let root_is_workspace = root_xc.as_deref().is_some_and(|p| {
        p.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xcworkspace"))
    });
    let mut workspace_or_project = if !flutter.is_flutter
        && !is_expo
        && !is_react_native
        && !is_kmp
        && podfile.is_none()
        && root_is_workspace
    {
        root_xc.or(nested)
    } else {
        nested.or(root_xc)
    };

    // Honor an explicitly selected `.xcodeproj` or `.xcworkspace` confined inside `canonical_root`.
    // Never follow or swallow escaping symlinks (relative or absolute).
    let mut explicit_xcodeproj_selected = false;
    if let Some(raw_container) = explicit_container
        && let Some((container, is_xcodeproj)) =
            resolve_explicit_container(repo_root, &canonical_root, raw_container)?
    {
        workspace_or_project = Some(container);
        explicit_xcodeproj_selected = is_xcodeproj;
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
        && !flutter.is_flutter
        && !is_expo
        && !is_react_native
        && !is_kmp
        && podfile.is_none()
    {
        workspace_or_project =
            find_fallback_xcode_container(&canonical_root, package_swift.as_deref())?;
    }

    // Classify framework deterministically.
    let framework = if flutter.is_flutter {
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
    let ios_dir = if framework == FrameworkKind::NativeXcode {
        workspace_or_project
            .as_deref()
            .and_then(Path::parent)
            .map(Path::to_owned)
    } else if let Some(dir) = ios_subdir {
        Some(dir)
    } else if framework == FrameworkKind::Flutter && dot_ios_subdir.is_some() {
        dot_ios_subdir
    } else if let Some(dir) = ios_app_subdir {
        Some(dir)
    } else if framework == FrameworkKind::CocoaPodsOnly
        || (framework == FrameworkKind::Flutter && flutter.is_flutter_add_to_app)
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

    let mut detection = ProjectDetection {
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
        pubspec_yaml: flutter.pubspec_yaml,
        flutter_generated_xcconfig: flutter.flutter_generated_xcconfig,
        gradle_wrapper,
        package_swift,
        missing_prerequisites: Vec::new(),
        workspace_root,
        is_flutter_module: flutter.is_flutter_module,
        is_flutter_add_to_app: flutter.is_flutter_add_to_app,
    };
    detection.missing_prerequisites =
        collect_missing_prerequisites(&detection, pod_base_dir.as_deref())?;
    Ok(detection)
}

struct FlutterSignals {
    is_flutter: bool,
    is_flutter_module: bool,
    is_flutter_add_to_app: bool,
    pubspec_yaml: Option<PathBuf>,
    flutter_generated_xcconfig: Option<PathBuf>,
}

fn probe_flutter_signals(
    canonical_root: &Path,
    ios_subdir: Option<&Path>,
    dot_ios_subdir: Option<&Path>,
    podfile: Option<&Path>,
    mut pubspec_yaml: Option<PathBuf>,
) -> Result<FlutterSignals, DetectError> {
    let flutter_dir = probe_confined_dir(canonical_root, Path::new("ios/Flutter"))?.or(
        probe_confined_dir(canonical_root, Path::new(".ios/Flutter"))?,
    );
    let mut flutter_generated_xcconfig =
        probe_confined_file(canonical_root, Path::new("ios/Flutter/Generated.xcconfig"))?
            .or(probe_confined_file(
                canonical_root,
                Path::new(".ios/Flutter/Generated.xcconfig"),
            )?)
            .or(probe_confined_file(
                canonical_root,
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
        if let Some(pf) = podfile {
            let pf_content = read_text_bounded(pf, 512 * 1024)?;
            if podfile_indicates_flutter_add_to_app(&pf_content) {
                is_flutter_add_to_app = true;
                // If `flutter_application_path` points to a confined subdirectory inside the repo,
                // probe its `pubspec.yaml` and `.ios/Flutter/Generated.xcconfig`.
                if let Some(rel_mod_path) = extract_flutter_application_path(&pf_content) {
                    let pf_parent = pf.parent().unwrap_or(canonical_root);
                    let candidate_mod = lexical_resolve(pf_parent, Path::new(&rel_mod_path));
                    if let Ok(rel_from_root) = candidate_mod.strip_prefix(canonical_root)
                        && let Ok(Some(mod_dir)) = probe_confined_dir(canonical_root, rel_from_root)
                    {
                        let rel_mod = mod_dir
                            .strip_prefix(canonical_root)
                            .unwrap_or(Path::new(""));
                        if pubspec_yaml.is_none() {
                            pubspec_yaml =
                                probe_confined_file(canonical_root, &rel_mod.join("pubspec.yaml"))?;
                        }
                        if flutter_generated_xcconfig.is_none() {
                            flutter_generated_xcconfig = probe_confined_file(
                                canonical_root,
                                &rel_mod.join(".ios/Flutter/Generated.xcconfig"),
                            )?
                            .or(probe_confined_file(
                                canonical_root,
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

    Ok(FlutterSignals {
        is_flutter: is_flutter_from_pubspec || is_flutter_from_podfile,
        is_flutter_module,
        is_flutter_add_to_app,
        pubspec_yaml,
        flutter_generated_xcconfig,
    })
}

fn resolve_explicit_container(
    repo_root: &Path,
    canonical_root: &Path,
    raw_container: &Path,
) -> Result<Option<(PathBuf, bool)>, DetectError> {
    let rel = if raw_container.is_absolute() {
        if let Ok(r) = raw_container.strip_prefix(canonical_root) {
            r.to_path_buf()
        } else if let Ok(r) = raw_container.strip_prefix(repo_root) {
            r.to_path_buf()
        } else if let (Some(parent), Some(leaf)) =
            (raw_container.parent(), raw_container.file_name())
            && let Ok(canon_parent) = fs::canonicalize(parent)
            && let Ok(rel_parent) = canon_parent.strip_prefix(canonical_root)
        {
            rel_parent.join(leaf)
        } else {
            let target =
                fs::canonicalize(raw_container).unwrap_or_else(|_| raw_container.to_path_buf());
            return Err(DetectError::SymlinkEscape {
                path: raw_container.to_path_buf(),
                target,
                repo_root: canonical_root.to_path_buf(),
            });
        }
    } else {
        raw_container.to_path_buf()
    };

    if let Some(confined_dir) = probe_confined_dir(canonical_root, &rel)? {
        let ext = confined_dir
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if ext.eq_ignore_ascii_case("xcodeproj")
            && probe_confined_file(canonical_root, &rel.join("project.pbxproj"))?.is_some()
        {
            return Ok(Some((confined_dir, true)));
        }
        if ext.eq_ignore_ascii_case("xcworkspace")
            && probe_confined_file(canonical_root, &rel.join("contents.xcworkspacedata"))?.is_some()
        {
            return Ok(Some((confined_dir, false)));
        }
    }
    Ok(None)
}

fn find_fallback_xcode_container(
    canonical_root: &Path,
    package_swift: Option<&Path>,
) -> Result<Option<PathBuf>, DetectError> {
    for extra_sub in ["apple", "macos"] {
        let dir_opt = match probe_confined_dir(canonical_root, Path::new(extra_sub)) {
            Ok(d) => d,
            Err(DetectError::Io { .. }) => continue,
            Err(err) => return Err(err),
        };
        if let Some(dir) = dir_opt {
            match find_xcode_container(canonical_root, &dir) {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) | Err(DetectError::Io { .. }) => {}
                Err(err) => return Err(err),
            }
        }
    }
    let root_has_real_exec_pkg = match package_swift {
        Some(pkg) => !is_tooling_or_non_executable_package_swift(pkg).unwrap_or(false),
        None => false,
    };
    find_depth2_monorepo_xcode_container(canonical_root, root_has_real_exec_pkg)
}

fn collect_missing_prerequisites(
    det: &ProjectDetection,
    pod_base_dir: Option<&Path>,
) -> Result<Vec<MissingPrerequisite>, DetectError> {
    let mut missing = Vec::new();

    if matches!(
        det.framework,
        FrameworkKind::ReactNative | FrameworkKind::Expo
    ) {
        if det.js_lockfile.is_none() {
            missing.push(MissingPrerequisite {
                code: "missing_js_lockfile".to_string(),
                description: "No supported JavaScript lockfile found (package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock, or bun.lockb).".to_string(),
                expected_path: det.repo_root.join("package-lock.json"),
                remediation: "Generate and commit a JS lockfile before running deterministic builds.".to_string(),
            });
        }
        let install_cwd = det.workspace_root.as_deref().unwrap_or(&det.repo_root);
        if det.node_modules_dir.is_none() {
            let remediation = match det.js_package_manager {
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
            missing.push(MissingPrerequisite {
                code: "missing_node_modules".to_string(),
                description: "JavaScript dependencies directory node_modules/ is missing."
                    .to_string(),
                expected_path: install_cwd.join("node_modules"),
                remediation,
            });
        } else if let (Some(nm_dir), Some(lock_path), Some(pm)) = (
            &det.node_modules_dir,
            &det.js_lockfile,
            det.js_package_manager,
        ) && let Err(detail) = check_node_modules_matches_lockfile(pm, lock_path, nm_dir)
        {
            let (prog, args) = pm.frozen_install_command();
            missing.push(MissingPrerequisite {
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

    if det.framework == FrameworkKind::Expo && det.ios_dir.is_none() {
        missing.push(MissingPrerequisite {
            code: "missing_expo_ios_dir".to_string(),
            description: "Expo native ios/ directory has not been generated yet.".to_string(),
            expected_path: det.repo_root.join("ios"),
            remediation: "Run `npx expo prebuild --platform ios --no-install` to generate ios/."
                .to_string(),
        });
    }

    if let (Some(_pf), Some(base)) = (&det.podfile, pod_base_dir) {
        if det.podfile_lock.is_none() {
            missing.push(MissingPrerequisite {
                code: "missing_podfile_lock".to_string(),
                description: "Podfile.lock is missing next to Podfile.".to_string(),
                expected_path: base.join("Podfile.lock"),
                remediation: format!(
                    "Run `pod install` in {} and commit Podfile.lock.",
                    base.display()
                ),
            });
        }
        if det.pods_dir.is_none() {
            let cmd = if det.podfile_lock.is_some() {
                "pod install --deployment"
            } else {
                "pod install"
            };
            missing.push(MissingPrerequisite {
                code: "missing_pods_dir".to_string(),
                description: "CocoaPods Pods/ directory is missing while Podfile is present."
                    .to_string(),
                expected_path: base.join("Pods"),
                remediation: format!("Run `{cmd}` in {}.", base.display()),
            });
        } else if let Some(lock_path) = &det.podfile_lock {
            let manifest_stale = match &det.pods_manifest_lock {
                None => true,
                Some(manifest_path) => {
                    let lock_bytes = read_bytes_confined(lock_path)?;
                    let manifest_bytes = read_bytes_confined(manifest_path)?;
                    lock_bytes != manifest_bytes
                }
            };
            if manifest_stale {
                missing.push(MissingPrerequisite {
                    code: "stale_pods_manifest".to_string(),
                    description: "Pods/Manifest.lock is missing or out of sync with Podfile.lock."
                        .to_string(),
                    expected_path: base.join("Pods/Manifest.lock"),
                    remediation: format!("Run `pod install --deployment` in {}.", base.display()),
                });
            }
        }
    }

    if det.framework == FrameworkKind::Flutter && det.flutter_generated_xcconfig.is_none() {
        let expected_rel = if det.is_flutter_module {
            ".ios/Flutter/Generated.xcconfig"
        } else {
            "ios/Flutter/Generated.xcconfig"
        };
        let expected_base = det
            .pubspec_yaml
            .as_deref()
            .and_then(Path::parent)
            .unwrap_or(&det.repo_root);
        missing.push(MissingPrerequisite {
            code: "missing_flutter_generated_xcconfig".to_string(),
            description: format!("Flutter {expected_rel} is missing."),
            expected_path: expected_base.join(expected_rel),
            remediation: format!("Run `flutter pub get` to generate {expected_rel}."),
        });
    }

    if det.framework == FrameworkKind::Kmp && det.gradle_wrapper.is_none() {
        missing.push(MissingPrerequisite {
            code: "missing_gradle_wrapper".to_string(),
            description: "Gradle wrapper ./gradlew is missing at the repository root.".to_string(),
            expected_path: det.repo_root.join("gradlew"),
            remediation:
                "Generate and commit the Gradle wrapper (`gradle wrapper`) at the repository root."
                    .to_string(),
        });
    }

    Ok(missing)
}

#[cfg(test)]
mod tests;
