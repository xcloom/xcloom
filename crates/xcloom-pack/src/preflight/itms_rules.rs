use super::guideline_252::collect_appstore_252_issues;
use super::nested_versions::{
    check_embedded_app_clips, check_embedded_watch_apps, check_nested_bundle_versions,
    HostBundleIdentity, NestedBundleKind,
};
use super::privacy_manifest::audit_app_privacy_manifests_with_layout;
use super::purpose_strings::{check_purpose_strings, PurposeUnit};
use super::signing_checks::{
    check_appex_signing, check_bundle_signing_and_profile, check_framework_signing_appstore,
    is_pure_simulator_macho,
};
use super::third_party_sdks::audit_third_party_sdk_requirements;
use super::{
    push_unique_preflight_issue, PreflightIssue, MAX_252_WALK_DEPTH, MAX_252_WALK_VISITED,
};
use anyhow::Result;
use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use xcloom_car::inspect_car;
use xcloom_core::config::ExportMethod;
use xcloom_core::macho::{
    macho_file_archs, macho_file_build_versions, macho_platform_name, PLATFORM_IOS,
    PLATFORM_IOSSIMULATOR, PLATFORM_MACOS, PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOSSIMULATOR,
    PLATFORM_XROSSIMULATOR,
};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_core::toolchain::{is_beta_xcode_build, SemanticVersion};

pub(crate) struct SingleBundlePreflight {
    pub bundle_id: String,
    pub short_version: String,
    pub build_version: String,
    pub checks_passed: usize,
    pub issues: Vec<PreflightIssue>,
    /// Every `LC_BUILD_VERSION` slice of the main executable targets a Simulator platform.
    pub is_simulator_build: bool,
    /// `true` when the bundle uses the macOS `Contents/MacOS` layout.
    pub is_macos_bundle: bool,
}

pub(crate) fn preflight_single_app_bundle(
    target: &Path,
    app_dir: &Path,
    method: ExportMethod,
    _strict_mode: bool,
    scan_app_symlinks: bool,
) -> Result<SingleBundlePreflight> {
    let is_app_store = method == ExportMethod::AppStore;
    let mut issues: Vec<PreflightIssue> = Vec::new();
    let mut checks_passed = 0usize;

    let is_macos_bundle =
        app_dir.join("Contents").join("MacOS").is_dir() && !app_dir.join("Info.plist").is_file();

    if scan_app_symlinks {
        for sym_err in scan_bundle_for_illegal_symlinks(app_dir, is_macos_bundle) {
            issues.push(PreflightIssue {
                code: "ITMS-90035".into(),
                severity: "error".into(),
                message: sym_err,
            });
        }
    }

    let info_path = if is_macos_bundle {
        app_dir.join("Contents").join("Info.plist")
    } else {
        app_dir.join("Info.plist")
    };
    let info_is_regular = fs::symlink_metadata(&info_path)
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false);

    if !info_is_regular {
        issues.push(PreflightIssue {
            code: "ITMS-90056".into(),
            severity: "error".into(),
            message: format!("missing root Info.plist inside {}", app_dir.display()),
        });
        return Ok(SingleBundlePreflight {
            bundle_id: String::new(),
            short_version: String::new(),
            build_version: String::new(),
            checks_passed,
            issues,
            is_simulator_build: false,
            is_macos_bundle,
        });
    }

    let pl = match read_plist_preserving_format(&info_path) {
        Ok((dict, _)) => dict,
        Err(e) => {
            issues.push(PreflightIssue {
                code: "ITMS-90056".into(),
                severity: "error".into(),
                message: format!("malformed root Info.plist '{}': {e}", info_path.display()),
            });
            if is_app_store {
                issues.push(PreflightIssue {
                    code: "XCLOOM-252-PLIST".into(),
                    severity: "error".into(),
                    message: format!(
                        "malformed root Info.plist '{}' failed 2.5.2 inspection: {e}",
                        info_path.display()
                    ),
                });
            }
            return Ok(SingleBundlePreflight {
                bundle_id: String::new(),
                short_version: String::new(),
                build_version: String::new(),
                checks_passed,
                issues,
                is_simulator_build: false,
                is_macos_bundle,
            });
        }
    };

    let bundle_id = pl
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .trim()
        .to_string();
    let short_version = pl
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .trim()
        .to_string();
    let build_version = pl
        .get("CFBundleVersion")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .trim()
        .to_string();
    let exec_name = pl
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .trim()
        .to_string();
    let min_os = pl
        .get("MinimumOSVersion")
        .or_else(|| pl.get("LSMinimumSystemVersion"))
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .trim()
        .to_string();

    // Check 1: Info.plist required metadata & App Store DT* / Beta Xcode governance
    let bid_valid_chars = !bundle_id.is_empty()
        && bundle_id.contains('.')
        && !bundle_id.starts_with('.')
        && !bundle_id.ends_with('.')
        && !bundle_id.contains("$(")
        && bundle_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    if !bid_valid_chars {
        issues.push(PreflightIssue {
            code: "ITMS-90057".into(),
            severity: "error".into(),
            message: format!("invalid or missing CFBundleIdentifier '{bundle_id}'"),
        });
    } else {
        checks_passed += 1;
    }

    let ver_invalid = short_version.is_empty()
        || build_version.is_empty()
        || short_version.contains("$(")
        || build_version.contains("$(")
        || (is_app_store
            && (!short_version
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.')
                || !build_version
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'.')));
    if ver_invalid {
        issues.push(PreflightIssue {
            code: "ITMS-90059".into(),
            severity: "error".into(),
            message: format!(
                "CFBundleShortVersionString ('{short_version}') and CFBundleVersion ('{build_version}') must be valid non-empty version strings"
            ),
        });
    } else {
        checks_passed += 1;
    }

    let parsed_host_min_os = SemanticVersion::parse(&min_os).ok();
    if min_os.is_empty() || min_os.contains("$(") || parsed_host_min_os.is_none() {
        if is_app_store || !min_os.is_empty() {
            issues.push(PreflightIssue {
                code: "ITMS-90208".into(),
                severity: "error".into(),
                message: format!(
                    "missing or invalid MinimumOSVersion / LSMinimumSystemVersion ('{min_os}') in Info.plist"
                ),
            });
        } else {
            issues.push(PreflightIssue {
                code: "ITMS-90208".into(),
                severity: "warning".into(),
                message: "MinimumOSVersion / LSMinimumSystemVersion is omitted in Info.plist"
                    .into(),
            });
        }
    } else {
        checks_passed += 1;
    }

    if is_app_store {
        let dt_str = |key: &str| -> String {
            pl.get(key)
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let dt_xcode = dt_str("DTXcode");
        let dt_xcode_build = dt_str("DTXcodeBuild");
        let dt_sdk_name = dt_str("DTSDKName");
        let dt_sdk_build = dt_str("DTSDKBuild");
        let dt_platform_build = dt_str("DTPlatformBuild");
        let dt_platform_version = dt_str("DTPlatformVersion");

        if dt_sdk_name.is_empty()
            || dt_sdk_build.is_empty()
            || dt_sdk_name.contains("$(")
            || dt_sdk_build.contains("$(")
        {
            issues.push(PreflightIssue {
                code: "ITMS-90725".into(),
                severity: "error".into(),
                message: format!(
                    "App Store Info.plist is missing required SDK metadata (DTSDKName='{dt_sdk_name}', DTSDKBuild='{dt_sdk_build}')"
                ),
            });
        } else {
            checks_passed += 1;
        }

        if dt_xcode.is_empty()
            || dt_xcode_build.is_empty()
            || dt_platform_build.is_empty()
            || dt_platform_version.is_empty()
            || dt_xcode.contains("$(")
            || dt_xcode_build.contains("$(")
            || dt_platform_build.contains("$(")
            || dt_platform_version.contains("$(")
        {
            issues.push(PreflightIssue {
                code: "ITMS-90111".into(),
                severity: "error".into(),
                message: format!(
                    "App Store Info.plist is missing required Xcode toolchain metadata (DTXcode='{dt_xcode}', DTXcodeBuild='{dt_xcode_build}', DTPlatformBuild='{dt_platform_build}', DTPlatformVersion='{dt_platform_version}')"
                ),
            });
        } else if is_beta_xcode_build(&dt_xcode_build, "", &dt_sdk_name)
            || is_beta_xcode_build(&dt_sdk_build, "", &dt_sdk_name)
            || is_beta_xcode_build(&dt_platform_build, "", "")
        {
            issues.push(PreflightIssue {
                code: "ITMS-90111".into(),
                severity: "error".into(),
                message: format!(
                    "App Store submission built with Beta/Seed Xcode (DTXcodeBuild='{dt_xcode_build}', DTSDKBuild='{dt_sdk_build}') is rejected by App Store Connect"
                ),
            });
        } else {
            checks_passed += 1;
        }
    }

    if !is_macos_bundle {
        let dt_plat = pl
            .get("DTPlatformName")
            .and_then(|v| v.as_string())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_non_ios_platform = matches!(
            dt_plat.as_str(),
            "macosx"
                | "watchos"
                | "watchsimulator"
                | "appletvos"
                | "appletvsimulator"
                | "xros"
                | "xrsimulator"
        );
        let targets_iphone = !is_non_ios_platform
            && match pl.get("UIDeviceFamily") {
                None => true,
                Some(plist::Value::Array(arr)) => arr.iter().any(|v| {
                    v.as_signed_integer() == Some(1)
                        || v.as_unsigned_integer() == Some(1)
                        || v.as_string().is_some_and(|s| s.trim() == "1")
                }),
                Some(plist::Value::Integer(i)) => {
                    i.as_signed() == Some(1) || i.as_unsigned() == Some(1)
                }
                Some(plist::Value::String(s)) => s.trim() == "1",
                _ => false,
            };
        let requires_full_screen = match pl.get("UIRequiresFullScreen") {
            Some(plist::Value::Boolean(b)) => *b,
            Some(plist::Value::String(s)) => {
                matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "yes" | "1")
            }
            _ => false,
        };
        if targets_iphone {
            if requires_full_screen {
                issues.push(PreflightIssue {
                    code: "XCLOOM-DUO-001".into(),
                    severity: "warning".into(),
                    message: "UIRequiresFullScreen=YES disables resizable/adaptive multitasking layouts on foldable and iPadOS displays; adopt UIApplicationSceneManifest adaptive scene sizing (NavigationSplitView or .tabViewStyle(.sidebarAdaptable))".into(),
                });
            } else {
                checks_passed += 1;
            }
        }
    }

    // Check 2: Main executable confinement, ARM64 Mach-O slice, Unix +x permission, simulator slice & multi-slice LC_BUILD_VERSION
    let mut host_platform_id: Option<u32> = None;
    let mut host_effective_min: Option<SemanticVersion> = parsed_host_min_os;
    let mut resolved_main_bin: Option<PathBuf> = None;

    match resolve_confined_bundle_executable(app_dir, is_macos_bundle, &exec_name, false) {
        Err(exec_err) => {
            issues.push(PreflightIssue {
                code: "ITMS-90086".into(),
                severity: "error".into(),
                message: exec_err,
            });
        }
        Ok(main_bin) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::symlink_metadata(&main_bin) {
                    if (meta.permissions().mode() & 0o111) == 0 {
                        issues.push(PreflightIssue {
                            code: "ITMS-90086".into(),
                            severity: "error".into(),
                            message: format!(
                                "executable '{}' lacks Unix +x execute permission",
                                exec_name
                            ),
                        });
                    } else {
                        checks_passed += 1;
                    }
                }
            }

            let archs = macho_file_archs(&main_bin).unwrap_or_default();
            if !archs.iter().any(|a| a.starts_with("arm64")) {
                issues.push(PreflightIssue {
                    code: "ITMS-90086".into(),
                    severity: "error".into(),
                    message: format!(
                        "executable '{}' lacks required arm64 slice (found: {:?})",
                        exec_name, archs
                    ),
                });
            } else {
                checks_passed += 1;
            }

            if is_app_store
                && !is_macos_bundle
                && archs.iter().any(|a| a == "x86_64" || a == "i386")
            {
                issues.push(PreflightIssue {
                    code: "ITMS-90087".into(),
                    severity: "error".into(),
                    message: format!(
                        "iOS App Store executable '{}' contains forbidden simulator slice ({:?})",
                        exec_name, archs
                    ),
                });
            }

            let main_bvs = macho_file_build_versions(&main_bin).unwrap_or_default();
            if main_bvs.is_empty() {
                if is_app_store {
                    issues.push(PreflightIssue {
                        code: "ITMS-90208".into(),
                        severity: "error".into(),
                        message: format!(
                            "executable '{}' lacks LC_BUILD_VERSION load command required for App Store submission",
                            exec_name
                        ),
                    });
                }
            } else {
                let primary_bv = main_bvs
                    .iter()
                    .find(|b| b.arch.starts_with("arm64"))
                    .unwrap_or(&main_bvs[0]);
                host_platform_id = Some(primary_bv.platform_id);
                if host_effective_min.is_none()
                    && let Ok(pmin) = SemanticVersion::parse(&primary_bv.minos)
                {
                    host_effective_min = Some(pmin);
                }

                // Inspect EVERY slice in thin/FAT/FAT64 binaries so a leaked simulator or mismatched-minos slice never hides behind slice 0!
                let mut all_slices_clean = true;
                for bv in &main_bvs {
                    let is_sim_plat = matches!(
                        bv.platform_id,
                        PLATFORM_IOSSIMULATOR
                            | PLATFORM_TVOSSIMULATOR
                            | PLATFORM_WATCHOSSIMULATOR
                            | PLATFORM_XROSSIMULATOR
                    );
                    if is_app_store && is_sim_plat {
                        all_slices_clean = false;
                        issues.push(PreflightIssue {
                            code: "ITMS-90208".into(),
                            severity: "error".into(),
                            message: format!(
                                "executable '{}' slice '{}' LC_BUILD_VERSION targets simulator platform '{}'",
                                exec_name,
                                bv.arch,
                                macho_platform_name(bv.platform_id)
                            ),
                        });
                    } else if (is_macos_bundle && bv.platform_id == PLATFORM_IOS)
                        || (!is_macos_bundle && bv.platform_id == PLATFORM_MACOS)
                    {
                        all_slices_clean = false;
                        issues.push(PreflightIssue {
                            code: "ITMS-90208".into(),
                            severity: "error".into(),
                            message: format!(
                                "executable '{}' slice '{}' LC_BUILD_VERSION platform '{}' conflicts with bundle layout",
                                exec_name,
                                bv.arch,
                                macho_platform_name(bv.platform_id)
                            ),
                        });
                    }

                    if is_app_store && (bv.sdk.is_empty() || bv.sdk == "0.0" || bv.sdk == "0.0.0") {
                        all_slices_clean = false;
                        issues.push(PreflightIssue {
                            code: "ITMS-90208".into(),
                            severity: "error".into(),
                            message: format!(
                                "executable '{}' slice '{}' has missing or zero SDK version ('{}') in LC_BUILD_VERSION",
                                exec_name, bv.arch, bv.sdk
                            ),
                        });
                    }

                    match SemanticVersion::parse(&bv.minos) {
                        Ok(bin_min) => {
                            if is_app_store && bin_min.major == 0 {
                                all_slices_clean = false;
                                issues.push(PreflightIssue {
                                    code: "ITMS-90208".into(),
                                    severity: "error".into(),
                                    message: format!(
                                        "executable '{}' slice '{}' has zero minos ('{}') in LC_BUILD_VERSION",
                                        exec_name, bv.arch, bv.minos
                                    ),
                                });
                            } else if let Some(plist_min) = parsed_host_min_os
                                && bin_min != plist_min
                            {
                                all_slices_clean = false;
                                issues.push(PreflightIssue {
                                        code: "ITMS-90208".into(),
                                        severity: "error".into(),
                                        message: format!(
                                            "Info.plist MinimumOSVersion ('{min_os}') mismatches Mach-O LC_BUILD_VERSION minos ('{}') on slice '{}' in '{exec_name}'",
                                            bv.minos, bv.arch
                                        ),
                                    });
                            }
                        }
                        Err(_) if is_app_store => {
                            all_slices_clean = false;
                            issues.push(PreflightIssue {
                                code: "ITMS-90208".into(),
                                severity: "error".into(),
                                message: format!(
                                    "executable '{}' slice '{}' has unparseable LC_BUILD_VERSION minos ('{}')",
                                    exec_name, bv.arch, bv.minos
                                ),
                            });
                        }
                        Err(_) => {}
                    }
                }
                if all_slices_clean {
                    checks_passed += 1;
                }
            }
            resolved_main_bin = Some(main_bin);
        }
    }

    // Check 3: Cryptographic signature, multi-slice App Store entitlements & provisioning profile expiration
    let main_team_id = check_bundle_signing_and_profile(
        app_dir,
        &bundle_id,
        is_macos_bundle,
        method,
        resolved_main_bin.as_deref(),
        &mut checks_passed,
        &mut issues,
    );

    // Check 4: `Assets.car` & real AppIcon payload / loose PNG dimension compliance (`ITMS-90022`, `ITMS-90023`, `ITMS-90713`)
    let car_path = if is_macos_bundle {
        app_dir
            .join("Contents")
            .join("Resources")
            .join("Assets.car")
    } else {
        app_dir.join("Assets.car")
    };
    let loose_icons = inspect_loose_bundle_icon_files(app_dir, is_macos_bundle, &pl);
    let loose_icons_present = loose_icons.count > 0;
    let mut has_compiled_car_icon = false;

    if car_path.is_file() {
        match inspect_car(&car_path) {
            Ok(car_rep) => {
                checks_passed += 1;
                if is_app_store {
                    has_compiled_car_icon =
                        car_rep.facet_names.iter().any(|n| n.contains("AppIcon"))
                            || car_rep.renditions.iter().any(|r| {
                                r.name.contains("AppIcon") || r.asset_type.contains("Icon")
                            });
                    if !has_compiled_car_icon && !loose_icons_present {
                        issues.push(PreflightIssue {
                            code: "ITMS-90022".into(),
                            severity: "error".into(),
                            message: "Assets.car contains no compiled AppIcon facet/rendition and no loose AppIcon .png/.icns files exist in bundle".into(),
                        });
                    } else {
                        checks_passed += 1;
                    }
                }
            }
            Err(e) => {
                issues.push(PreflightIssue {
                    code: "ITMS-90713".into(),
                    severity: "error".into(),
                    message: format!("corrupt Assets.car BOMStore: {e}"),
                });
            }
        }
    } else if is_app_store {
        if !loose_icons_present {
            issues.push(PreflightIssue {
                code: "ITMS-90022".into(),
                severity: "error".into(),
                message: "missing Assets.car with compiled AppIcon and no loose AppIcon .png/.icns files found on disk".into(),
            });
        } else {
            checks_passed += 1;
        }
    }

    if is_app_store && loose_icons_present {
        if let Some(ref bad_msg) = loose_icons.invalid_png_error {
            issues.push(PreflightIssue {
                code: "ITMS-90023".into(),
                severity: "error".into(),
                message: bad_msg.clone(),
            });
        } else if !has_compiled_car_icon && !is_macos_bundle && !loose_icons.has_1024_square {
            issues.push(PreflightIssue {
                code: "ITMS-90023".into(),
                severity: "error".into(),
                message: format!(
                    "loose AppIcon PNGs are missing required 1024x1024px App Store marketing icon (max found: {}x{}px)",
                    loose_icons.max_dim, loose_icons.max_dim
                ),
            });
        }
    }

    // Binaries whose protected-resource API use the root Info.plist must explain (Check 5d), and
    // the same for each app extension.
    let mut root_purpose_bins: Vec<PathBuf> = resolved_main_bin.iter().cloned().collect();
    let mut appex_purpose_units: Vec<(String, plist::Dictionary, PathBuf)> = Vec::new();

    // Check 5a: Embedded `Frameworks/*.framework` static-archive/headers/modules/arm64/minos/signature checks
    let frameworks_dir = if is_macos_bundle {
        app_dir.join("Contents").join("Frameworks")
    } else {
        app_dir.join("Frameworks")
    };
    if frameworks_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&frameworks_dir)
    {
        let mut sorted_fw: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sorted_fw.sort();
        for fw in sorted_fw {
            if fw.is_file() && fw.extension().and_then(|s| s.to_str()) == Some("a") {
                issues.push(PreflightIssue {
                    code: "ITMS-90205".into(),
                    severity: "error".into(),
                    message: format!(
                        "static archive '{}' is forbidden inside Frameworks/",
                        fw.file_name().unwrap_or_default().to_string_lossy()
                    ),
                });
                continue;
            }
            if fw.extension().and_then(|s| s.to_str()) != Some("framework") || !fw.is_dir() {
                continue;
            }
            let fw_disp = fw
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();

            if !is_macos_bundle || is_app_store {
                for forbidden_dir in ["Headers", "PrivateHeaders", "Modules", "BCSymbolMaps"] {
                    let cand_a = fw.join(forbidden_dir);
                    let cand_b = fw.join("Versions").join("A").join(forbidden_dir);
                    if cand_a.exists() || cand_b.exists() {
                        issues.push(PreflightIssue {
                                code: "ITMS-90205".into(),
                                severity: "error".into(),
                                message: format!(
                                    "embedded framework '{fw_disp}' contains leftover '{forbidden_dir}' directory"
                                ),
                            });
                    }
                }
            }

            if let Ok(fw_ents) = fs::read_dir(&fw) {
                for fe in fw_ents.flatten() {
                    if fe.path().extension().and_then(|s| s.to_str()) == Some("a") {
                        issues.push(PreflightIssue {
                            code: "ITMS-90205".into(),
                            severity: "error".into(),
                            message: format!(
                                "embedded framework '{fw_disp}' contains static '.a' library '{}'",
                                fe.file_name().to_string_lossy()
                            ),
                        });
                    }
                }
            }

            let stem = fw
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let fw_plist = if fw.join("Info.plist").is_file() {
                fw.join("Info.plist")
            } else if fw.join("Resources").join("Info.plist").is_file() {
                fw.join("Resources").join("Info.plist")
            } else {
                fw.join("Versions")
                    .join("A")
                    .join("Resources")
                    .join("Info.plist")
            };
            let fw_pl_opt = read_plist_preserving_format(&fw_plist).ok().map(|(d, _)| d);
            if let (Some(fpl), Some(hmin)) = (&fw_pl_opt, host_effective_min)
                && let Some(fw_min_str) = fpl
                    .get("MinimumOSVersion")
                    .or_else(|| fpl.get("LSMinimumSystemVersion"))
                    .and_then(|v| v.as_string())
                && let Ok(fmin) = SemanticVersion::parse(fw_min_str)
                && fmin > hmin
            {
                issues.push(PreflightIssue {
                                    code: "ITMS-90208".into(),
                                    severity: "error".into(),
                                    message: format!(
                                        "framework '{fw_disp}' Info.plist MinimumOSVersion ({fw_min_str}) exceeds host app MinimumOSVersion ({hmin})"
                                    ),
                                });
            }

            let fw_exec = fw_pl_opt
                .as_ref()
                .and_then(|fpl| {
                    fpl.get("CFBundleExecutable")
                        .and_then(|v| v.as_string())
                        .map(String::from)
                })
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(stem);

            if !fw_exec.is_empty() {
                match resolve_confined_bundle_executable(&fw, is_macos_bundle, &fw_exec, true) {
                    Err(fw_exec_err) => {
                        if fw_exec_err.contains("unsafe") || fw_exec_err.contains("symlink") {
                            issues.push(PreflightIssue {
                                code: "ITMS-90086".into(),
                                severity: "error".into(),
                                message: format!("framework '{fw_disp}': {fw_exec_err}"),
                            });
                        }
                    }
                    Ok(fw_bin) => {
                        root_purpose_bins.push(fw_bin.clone());
                        if is_static_archive_or_object_file(&fw_bin) {
                            issues.push(PreflightIssue {
                                    code: "ITMS-90171".into(),
                                    severity: if is_app_store { "error" } else { "warning" }.into(),
                                    message: format!(
                                        "Invalid Bundle Structure: framework '{fw_disp}' binary '{fw_exec}' is a static '!<arch>' library or unlinked object file (dyld does not load static archives at runtime; on-device behavior is unverified, and App Store Connect rejects embedded static frameworks)"
                                    ),
                                });
                        } else {
                            let archs = macho_file_archs(&fw_bin).unwrap_or_default();
                            if !archs.iter().any(|a| a.starts_with("arm64")) {
                                issues.push(PreflightIssue {
                                        code: "ITMS-90086".into(),
                                        severity: "error".into(),
                                        message: format!(
                                            "framework '{fw_disp}' binary lacks arm64 slice (found: {archs:?})"
                                        ),
                                    });
                            } else {
                                checks_passed += 1;
                            }
                            if is_app_store
                                && !is_macos_bundle
                                && archs.iter().any(|a| a == "x86_64" || a == "i386")
                            {
                                issues.push(PreflightIssue {
                                        code: "ITMS-90087".into(),
                                        severity: "error".into(),
                                        message: format!(
                                            "framework '{fw_disp}' contains simulator slice ({archs:?})"
                                        ),
                                    });
                            }
                            for fbv in macho_file_build_versions(&fw_bin).unwrap_or_default() {
                                let fbv_is_sim = matches!(
                                    fbv.platform_id,
                                    PLATFORM_IOSSIMULATOR
                                        | PLATFORM_TVOSSIMULATOR
                                        | PLATFORM_WATCHOSSIMULATOR
                                        | PLATFORM_XROSSIMULATOR
                                );
                                if is_app_store && fbv_is_sim {
                                    issues.push(PreflightIssue {
                                            code: "ITMS-90208".into(),
                                            severity: "error".into(),
                                            message: format!(
                                                "framework '{fw_disp}' slice '{}' targets simulator platform '{}'",
                                                fbv.arch,
                                                macho_platform_name(fbv.platform_id)
                                            ),
                                        });
                                } else if let Some(hp) = host_platform_id
                                    && fbv.platform_id != hp
                                {
                                    issues.push(PreflightIssue {
                                                code: "ITMS-90208".into(),
                                                severity: "error".into(),
                                                message: format!(
                                                    "framework '{fw_disp}' slice '{}' LC_BUILD_VERSION platform '{}' conflicts with host platform '{}'",
                                                    fbv.arch,
                                                    macho_platform_name(fbv.platform_id),
                                                    macho_platform_name(hp)
                                                ),
                                            });
                                }
                                if let (Some(hmin), Ok(fmin)) =
                                    (host_effective_min, SemanticVersion::parse(&fbv.minos))
                                    && fmin > hmin
                                {
                                    issues.push(PreflightIssue {
                                                code: "ITMS-90208".into(),
                                                severity: "error".into(),
                                                message: format!(
                                                    "framework '{fw_disp}' slice '{}' LC_BUILD_VERSION minos ({}) exceeds host app MinimumOSVersion ({hmin})",
                                                    fbv.arch, fbv.minos
                                                ),
                                            });
                                }
                            }
                        }
                    }
                }
            }

            if is_app_store {
                check_framework_signing_appstore(
                    &fw,
                    &fw_disp,
                    &main_team_id,
                    &mut checks_passed,
                    &mut issues,
                );
            }
        }
    }

    // Check 5b: Nested `PlugIns/*.appex` (& `Extensions/*.appex`) bundle-ID prefix, version
    // consistency (`ITMS-90473`), arm64, LC_BUILD_VERSION, signature & TeamIdentifier
    let app_label = app_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let host_identity = HostBundleIdentity {
        app_label: &app_label,
        bundle_id: &bundle_id,
        short_version: &short_version,
        build_version: &build_version,
    };
    let ext_parent_dirs = if is_macos_bundle {
        vec![
            app_dir.join("Contents").join("PlugIns"),
            app_dir.join("Contents").join("Extensions"),
        ]
    } else {
        vec![app_dir.join("PlugIns"), app_dir.join("Extensions")]
    };
    let expected_prefix = format!("{bundle_id}.");
    for plugins_dir in ext_parent_dirs {
        if !plugins_dir.is_dir() {
            continue;
        }
        let parent_dir_name = plugins_dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if let Ok(entries) = fs::read_dir(&plugins_dir) {
            let mut sorted_ext: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            sorted_ext.sort();
            for p in sorted_ext {
                if p.extension().and_then(|s| s.to_str()) != Some("appex") {
                    continue;
                }
                let ext_name = p
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                let ext_rel = format!("{parent_dir_name}/{ext_name}");
                let ext_plist = if p.join("Info.plist").is_file() {
                    p.join("Info.plist")
                } else {
                    p.join("Contents").join("Info.plist")
                };
                let mut resolved_ext_bin: Option<PathBuf> = None;
                let mut ext_bid_owned = String::new();
                if let Ok((epl, _)) = read_plist_preserving_format(&ext_plist) {
                    let ext_bid = epl
                        .get("CFBundleIdentifier")
                        .and_then(|v| v.as_string())
                        .unwrap_or("")
                        .trim();
                    ext_bid_owned = ext_bid.to_string();
                    if !bundle_id.is_empty() && !ext_bid.starts_with(&expected_prefix) {
                        issues.push(PreflightIssue {
                            code: "ITMS-90347".into(),
                            severity: "error".into(),
                            message: format!(
                                "appex '{ext_name}' CFBundleIdentifier '{ext_bid}' must start with '{expected_prefix}'"
                            ),
                        });
                    } else {
                        checks_passed += 1;
                    }

                    check_nested_bundle_versions(
                        &host_identity,
                        NestedBundleKind::AppExtension,
                        &ext_rel,
                        &epl,
                        is_app_store,
                        &mut checks_passed,
                        &mut issues,
                    );

                    if let (Some(hmin), Some(ext_min_str)) = (
                        host_effective_min,
                        epl.get("MinimumOSVersion")
                            .or_else(|| epl.get("LSMinimumSystemVersion"))
                            .and_then(|v| v.as_string()),
                    ) && let Ok(emin) = SemanticVersion::parse(ext_min_str)
                        && emin > hmin
                    {
                        issues.push(PreflightIssue {
                                    code: "ITMS-90208".into(),
                                    severity: "warning".into(),
                                    message: format!(
                                        "appex '{ext_name}' MinimumOSVersion ({ext_min_str}) exceeds host app MinimumOSVersion ({hmin}); Apple permits extensions (e.g. WidgetKit, Live Activities, Control Center) to target a newer OS than the host app, and older OS versions simply omit the extension"
                                    ),
                                });
                    }

                    if let Some(ext_exec) =
                        epl.get("CFBundleExecutable").and_then(|v| v.as_string())
                    {
                        let ext_is_macos = p.join("Contents").join("MacOS").is_dir()
                            && !p.join("Info.plist").is_file();
                        match resolve_confined_bundle_executable(&p, ext_is_macos, ext_exec, false)
                        {
                            Err(ext_err) => {
                                issues.push(PreflightIssue {
                                    code: "ITMS-90086".into(),
                                    severity: "error".into(),
                                    message: format!("appex '{ext_name}': {ext_err}"),
                                });
                            }
                            Ok(ext_bin) => {
                                let archs = macho_file_archs(&ext_bin).unwrap_or_default();
                                if !archs.iter().any(|a| a.starts_with("arm64")) {
                                    issues.push(PreflightIssue {
                                        code: "ITMS-90086".into(),
                                        severity: "error".into(),
                                        message: format!(
                                            "appex '{}' binary lacks arm64 slice",
                                            ext_exec
                                        ),
                                    });
                                } else {
                                    checks_passed += 1;
                                }
                                if is_app_store
                                    && !is_macos_bundle
                                    && archs.iter().any(|a| a == "x86_64" || a == "i386")
                                {
                                    issues.push(PreflightIssue {
                                        code: "ITMS-90087".into(),
                                        severity: "error".into(),
                                        message: format!(
                                            "appex '{ext_name}' contains forbidden simulator slice ({archs:?})"
                                        ),
                                    });
                                }
                                for ebv in macho_file_build_versions(&ext_bin).unwrap_or_default() {
                                    let ebv_is_sim = matches!(
                                        ebv.platform_id,
                                        PLATFORM_IOSSIMULATOR
                                            | PLATFORM_TVOSSIMULATOR
                                            | PLATFORM_WATCHOSSIMULATOR
                                            | PLATFORM_XROSSIMULATOR
                                    );
                                    let same_platform =
                                        host_platform_id.is_none_or(|hp| ebv.platform_id == hp);
                                    if is_app_store && ebv_is_sim {
                                        issues.push(PreflightIssue {
                                            code: "ITMS-90208".into(),
                                            severity: "error".into(),
                                            message: format!(
                                                "appex '{ext_name}' slice '{}' targets simulator platform '{}'",
                                                ebv.arch,
                                                macho_platform_name(ebv.platform_id)
                                            ),
                                        });
                                    } else if let Some(hp) = host_platform_id
                                        && ebv.platform_id != hp
                                    {
                                        issues.push(PreflightIssue {
                                                code: "ITMS-90208".into(),
                                                severity: "error".into(),
                                                message: format!(
                                                    "appex '{ext_name}' slice '{}' LC_BUILD_VERSION platform '{}' conflicts with host platform '{}'",
                                                    ebv.arch,
                                                    macho_platform_name(ebv.platform_id),
                                                    macho_platform_name(hp)
                                                ),
                                            });
                                    }
                                    if same_platform
                                        && let (Some(hmin), Ok(emin)) =
                                            (host_effective_min, SemanticVersion::parse(&ebv.minos))
                                        && emin > hmin
                                    {
                                        issues.push(PreflightIssue {
                                                    code: "ITMS-90208".into(),
                                                    severity: "warning".into(),
                                                    message: format!(
                                                        "appex '{ext_name}' slice '{}' LC_BUILD_VERSION minos ({}) exceeds host app MinimumOSVersion ({hmin}); Apple permits extensions to target a newer OS than the host app",
                                                        ebv.arch, ebv.minos
                                                    ),
                                                });
                                    }
                                }
                                appex_purpose_units.push((
                                    ext_name.clone(),
                                    epl.clone(),
                                    ext_bin.clone(),
                                ));
                                resolved_ext_bin = Some(ext_bin);
                            }
                        }
                    }
                }
                check_appex_signing(
                    &p,
                    &ext_name,
                    &ext_bid_owned,
                    &main_team_id,
                    is_macos_bundle,
                    method,
                    resolved_ext_bin.as_deref(),
                    &mut checks_passed,
                    &mut issues,
                );
            }
        }
    }

    // Check 5b-watch & 5b-appclips: Companion `Watch/*.app` (and nested WatchKit `.appex`) and
    // embedded `AppClips/*.app` bundle-ID & version consistency (`ITMS-90347` / `ITMS-90473`).
    if !is_macos_bundle {
        check_embedded_watch_apps(
            app_dir,
            &host_identity,
            is_app_store,
            &mut checks_passed,
            &mut issues,
        );
        check_embedded_app_clips(
            app_dir,
            &host_identity,
            is_app_store,
            &mut checks_passed,
            &mut issues,
        );
    }

    // Check 5c: Offline Apple `PrivacyInfo.xcprivacy` Required-Reason API Audit (`ITMS-91053` / `ITMS-91056`)
    let privacy_issues = audit_app_privacy_manifests_with_layout(app_dir, method, is_macos_bundle);
    if privacy_issues.is_empty() {
        checks_passed += 1;
    } else {
        for pi in privacy_issues {
            push_unique_preflight_issue(&mut issues, pi);
        }
    }

    // Check 5c-sdk: Commonly used third-party SDK privacy manifest (`ITMS-91061`).
    // Vendor `.xcframework` signatures (`ITMS-91065`) are checked separately on `.xcarchive/Signatures/`
    // and standalone `.xcframework` targets in `preflight_artifact_with_options`.
    let sdk_issues = audit_third_party_sdk_requirements(app_dir, method, is_macos_bundle);
    if sdk_issues.is_empty() {
        checks_passed += 1;
    } else {
        for si in sdk_issues {
            push_unique_preflight_issue(&mut issues, si);
        }
    }

    // Check 5d: Purpose strings for protected-resource APIs the binaries reference (`ITMS-90683`)
    let purpose_severity = if is_app_store && !is_macos_bundle {
        "error"
    } else {
        "warning"
    };
    let mut purpose_issues = check_purpose_strings(
        &PurposeUnit {
            label: app_label,
            info: &pl,
            binaries: root_purpose_bins,
        },
        purpose_severity,
    );
    for (ext_name, epl, ext_bin) in &appex_purpose_units {
        purpose_issues.extend(check_purpose_strings(
            &PurposeUnit {
                label: ext_name.clone(),
                info: epl,
                binaries: vec![ext_bin.clone()],
            },
            purpose_severity,
        ));
    }
    if purpose_issues.is_empty() {
        checks_passed += 1;
    }
    for pi in purpose_issues {
        push_unique_preflight_issue(&mut issues, pi);
    }

    // Check 6: Un-bypassable App Store Review Guideline 2.5.2 Zero-Leak Hard Gate (`XCLOOM-252-*`)
    if is_app_store {
        let gate_issues = collect_appstore_252_issues(target, app_dir)?;
        if gate_issues.is_empty() {
            checks_passed += 1;
        } else {
            for gi in gate_issues {
                push_unique_preflight_issue(&mut issues, gi);
            }
        }
    }

    Ok(SingleBundlePreflight {
        bundle_id,
        short_version,
        build_version,
        checks_passed,
        issues,
        is_simulator_build: is_pure_simulator_macho(resolved_main_bin.as_deref()),
        is_macos_bundle,
    })
}

#[derive(Default)]
struct LooseIconInspection {
    count: usize,
    max_dim: u32,
    has_1024_square: bool,
    invalid_png_error: Option<String>,
}

fn inspect_loose_bundle_icon_files(
    app_dir: &Path,
    is_macos_bundle: bool,
    pl: &plist::Dictionary,
) -> LooseIconInspection {
    let mut out = LooseIconInspection::default();
    let mut prefixes: Vec<String> = vec!["AppIcon".to_string()];
    if let Some(s) = pl.get("CFBundleIconFile").and_then(|v| v.as_string()) {
        let trimmed = s.trim().trim_end_matches(".png").trim_end_matches(".icns");
        if !trimmed.is_empty() {
            prefixes.push(trimmed.to_string());
        }
    }
    if let Some(arr) = pl.get("CFBundleIconFiles").and_then(|v| v.as_array()) {
        for item in arr.iter().filter_map(|v| v.as_string()) {
            let trimmed = item
                .trim()
                .trim_end_matches(".png")
                .trim_end_matches(".icns");
            if !trimmed.is_empty() {
                prefixes.push(trimmed.to_string());
            }
        }
    }
    if let Some(icons_dict) = pl.get("CFBundleIcons").and_then(|v| v.as_dictionary())
        && let Some(primary) = icons_dict
            .get("CFBundlePrimaryIcon")
            .and_then(|v| v.as_dictionary())
    {
        if let Some(s) = primary.get("CFBundleIconName").and_then(|v| v.as_string())
            && !s.trim().is_empty()
        {
            prefixes.push(s.trim().to_string());
        }
        if let Some(arr) = primary.get("CFBundleIconFiles").and_then(|v| v.as_array()) {
            for item in arr.iter().filter_map(|v| v.as_string()) {
                let trimmed = item
                    .trim()
                    .trim_end_matches(".png")
                    .trim_end_matches(".icns");
                if !trimmed.is_empty() {
                    prefixes.push(trimmed.to_string());
                }
            }
        }
    }

    let res_dir = if is_macos_bundle {
        app_dir.join("Contents").join("Resources")
    } else {
        app_dir.to_path_buf()
    };
    let Ok(entries) = fs::read_dir(&res_dir) else {
        return out;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() == 0 {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let valid_ext = ext == "png" || (is_macos_bundle && ext == "icns");
        if !valid_ext {
            continue;
        }
        let fname = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if !prefixes.iter().any(|pref| fname.starts_with(pref.as_str())) {
            continue;
        }
        out.count += 1;
        if ext == "png" {
            match parse_png_ihdr_dimensions(&p) {
                Some((w, h)) if w > 0 && h > 0 && w == h && w >= 20 => {
                    if w > out.max_dim {
                        out.max_dim = w;
                    }
                    if w == 1024 && h == 1024 {
                        out.has_1024_square = true;
                    }
                }
                Some((w, h)) => {
                    if out.invalid_png_error.is_none() {
                        out.invalid_png_error = Some(format!(
                            "invalid AppIcon PNG dimensions {w}x{h}px in '{}' (icons must be square and >= 20x20px)",
                            p.file_name().unwrap_or_default().to_string_lossy()
                        ));
                    }
                }
                None => {
                    if out.invalid_png_error.is_none() {
                        out.invalid_png_error = Some(format!(
                            "corrupt PNG header in icon file '{}'",
                            p.file_name().unwrap_or_default().to_string_lossy()
                        ));
                    }
                }
            }
        }
    }
    out
}

/// Read `(width, height)` from a PNG's `IHDR` chunk by walking the chunk stream.
///
/// Standard PNGs carry `IHDR` as the first chunk (byte 12). Device builds produced by Xcode run
/// `pngcrush -iphone` on loose icons, which emits Apple's CgBI variant: a 4-byte `CgBI` chunk sits
/// between the signature and `IHDR`. Only `CgBI` may precede `IHDR`; anything else is malformed.
pub(crate) fn parse_png_ihdr_dimensions(path: &Path) -> Option<(u32, u32)> {
    let mut f = fs::File::open(path).ok()?;
    let mut sig = [0u8; 8];
    f.read_exact(&mut sig).ok()?;
    if &sig != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let mut saw_cgbi = false;
    loop {
        let mut chunk_hdr = [0u8; 8];
        f.read_exact(&mut chunk_hdr).ok()?;
        let len = u32::from_be_bytes([chunk_hdr[0], chunk_hdr[1], chunk_hdr[2], chunk_hdr[3]]);
        match &chunk_hdr[4..8] {
            b"IHDR" => {
                if len != 13 {
                    return None;
                }
                let mut dims = [0u8; 8];
                f.read_exact(&mut dims).ok()?;
                let w = u32::from_be_bytes([dims[0], dims[1], dims[2], dims[3]]);
                let h = u32::from_be_bytes([dims[4], dims[5], dims[6], dims[7]]);
                return Some((w, h));
            }
            // Apple CgBI chunk payload is 4 bytes; skip payload + 4-byte CRC.
            b"CgBI" if !saw_cgbi && len == 4 => {
                saw_cgbi = true;
                f.seek(SeekFrom::Current(i64::from(len) + 4)).ok()?;
            }
            _ => return None,
        }
    }
}

fn resolve_confined_bundle_executable(
    bundle_dir: &Path,
    is_macos_bundle: bool,
    raw_exec_name: &str,
    allow_versioned_framework_layout: bool,
) -> std::result::Result<PathBuf, String> {
    let exec_name = raw_exec_name.trim();
    if exec_name.is_empty() {
        return Err(format!(
            "missing CFBundleExecutable in '{}'",
            bundle_dir.display()
        ));
    }
    if exec_name == "."
        || exec_name == ".."
        || exec_name.contains('/')
        || exec_name.contains('\\')
        || exec_name.contains('\0')
    {
        return Err(format!(
            "unsafe CFBundleExecutable '{exec_name}' contains path separator or traversal component"
        ));
    }
    let Ok(canon_bundle) = fs::canonicalize(bundle_dir) else {
        return Err(format!(
            "unable to canonicalize bundle directory '{}'",
            bundle_dir.display()
        ));
    };

    let candidate = if allow_versioned_framework_layout {
        let root_cand = bundle_dir.join(exec_name);
        if root_cand.exists() {
            root_cand
        } else {
            bundle_dir.join("Versions").join("A").join(exec_name)
        }
    } else if is_macos_bundle {
        let contents = bundle_dir.join("Contents");
        let macos_dir = contents.join("MacOS");
        for sub in [&contents, &macos_dir] {
            if let Ok(m) = fs::symlink_metadata(sub)
                && m.file_type().is_symlink()
            {
                return Err(format!(
                    "bundle directory '{}' must not be a symbolic link",
                    sub.display()
                ));
            }
        }
        macos_dir.join(exec_name)
    } else {
        bundle_dir.join(exec_name)
    };

    let Ok(sym_meta) = fs::symlink_metadata(&candidate) else {
        return Err(format!(
            "missing executable '{}' in bundle",
            candidate.display()
        ));
    };
    if sym_meta.file_type().is_symlink() && (!allow_versioned_framework_layout || !is_macos_bundle)
    {
        return Err(format!(
            "executable '{}' must not be a symbolic link",
            exec_name
        ));
    }
    let Ok(canon_exec) = fs::canonicalize(&candidate) else {
        return Err(format!(
            "broken or unreadable executable '{}' in bundle",
            candidate.display()
        ));
    };
    if !canon_exec.starts_with(&canon_bundle) || canon_exec == canon_bundle {
        return Err(format!(
            "unsafe executable '{}' escapes bundle root '{}'",
            exec_name,
            canon_bundle.display()
        ));
    }
    if !canon_exec.is_file() {
        return Err(format!(
            "executable '{}' is not a regular file",
            candidate.display()
        ));
    }
    Ok(canon_exec)
}

/// Lexically resolve a relative symlink target against the link's parent (relative to the bundle
/// root) component by component. Returns `true` when the target is absolute or a `..` component
/// climbs above the bundle root. Names that merely contain `..` (`a..b.txt`) are ordinary names.
pub(crate) fn symlink_target_escapes_root(link_rel: &Path, target: &Path) -> bool {
    use std::path::Component;
    if target.has_root() {
        return true;
    }
    let mut depth: usize = 0;
    if let Some(parent) = link_rel.parent() {
        for comp in parent.components() {
            match comp {
                Component::Normal(_) => depth += 1,
                Component::CurDir => {}
                _ => return true,
            }
        }
    }
    for comp in target.components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

/// `true` when `rel` lies inside the `Contents/` of a macOS `.app` (`.../X.app/Contents/...`).
fn is_inside_macos_app_contents(rel: &Path) -> bool {
    let comps: Vec<&std::ffi::OsStr> = rel.components().map(|c| c.as_os_str()).collect();
    comps.windows(2).any(|w| {
        Path::new(w[0]).extension().and_then(|e| e.to_str()) == Some("app") && w[1] == "Contents"
    })
}

pub(crate) fn scan_bundle_for_illegal_symlinks(
    root_dir: &Path,
    is_macos_bundle: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    let Ok(root_meta) = fs::symlink_metadata(root_dir) else {
        errors.push(format!(
            "unable to inspect bundle root '{}'",
            root_dir.display()
        ));
        return errors;
    };
    if root_meta.file_type().is_symlink() {
        errors.push(format!(
            "bundle root '{}' must not be a symbolic link",
            root_dir.display()
        ));
        return errors;
    }
    let Ok(canon_root) = fs::canonicalize(root_dir) else {
        errors.push(format!(
            "unable to canonicalize bundle root '{}'",
            root_dir.display()
        ));
        return errors;
    };

    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((root_dir.to_path_buf(), 0));
    let mut visited = 0usize;

    while let Some((dir, depth)) = queue.pop_front() {
        if depth > MAX_252_WALK_DEPTH || visited > MAX_252_WALK_VISITED {
            errors.push(format!(
                "bundle directory tree '{}' exceeds safety traversal cap (depth={depth}, visited={visited})",
                root_dir.display()
            ));
            break;
        }
        visited += 1;
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(err) => {
                errors.push(format!(
                    "unreadable directory '{}' in bundle: {err}",
                    dir.display()
                ));
                continue;
            }
        };
        let mut sorted: Vec<PathBuf> = Vec::new();
        for ent_res in entries {
            match ent_res {
                Ok(ent) => sorted.push(ent.path()),
                Err(err) => errors.push(format!(
                    "unreadable entry inside '{}': {err}",
                    dir.display()
                )),
            }
        }
        sorted.sort();

        for p in sorted {
            visited += 1;
            if visited > MAX_252_WALK_VISITED {
                errors.push(format!(
                    "bundle directory tree '{}' exceeds {} visited entries safety cap",
                    root_dir.display(),
                    MAX_252_WALK_VISITED
                ));
                return errors;
            }
            let sm = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(err) => {
                    errors.push(format!("unreadable metadata for '{}': {err}", p.display()));
                    continue;
                }
            };
            if sm.file_type().is_symlink() {
                let rel_disp = p
                    .strip_prefix(root_dir)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .into_owned();
                let Ok(link_target) = fs::read_link(&p) else {
                    errors.push(format!("unreadable symbolic link '{rel_disp}' in bundle"));
                    continue;
                };
                let target_str = link_target.to_string_lossy();
                let link_rel = p.strip_prefix(root_dir).unwrap_or(&p);
                if symlink_target_escapes_root(link_rel, &link_target) {
                    errors.push(format!(
                        "illegal symbolic link '{rel_disp}' -> '{target_str}' (absolute target or parent traversal out of the bundle)"
                    ));
                    continue;
                }
                match fs::canonicalize(&p) {
                    Err(_) => {
                        errors.push(format!(
                            "dangling symbolic link '{rel_disp}' -> '{target_str}' in bundle"
                        ));
                    }
                    Ok(canon_t) => {
                        if !canon_t.starts_with(&canon_root) {
                            errors.push(format!("symbolic link '{rel_disp}' escapes bundle root"));
                        } else if canon_t.is_dir() {
                            // Versioned frameworks (`Versions/Current`, `Resources`, ...) are the
                            // standard macOS layout. When an archive is scanned, the macOS context
                            // comes from the path: inside `<Name>.app/Contents/`.
                            let in_macos_versioned_fw = (is_macos_bundle
                                || is_inside_macos_app_contents(link_rel))
                                && rel_disp.contains(".framework/");
                            if !in_macos_versioned_fw {
                                errors.push(format!(
                                    "directory symbolic link '{rel_disp}' -> '{target_str}' is forbidden inside bundle"
                                ));
                            }
                        }
                    }
                }
            } else if sm.is_dir() {
                queue.push_back((p, depth + 1));
            }
        }
    }
    errors
}

fn is_slice_static_or_mh_object(sbuf: &[u8]) -> bool {
    if sbuf.len() < 8 {
        return false;
    }
    if sbuf.starts_with(b"!<arch>\n") || sbuf.starts_with(b"!<thin>\n") {
        return true;
    }
    if sbuf.len() >= 16 {
        let magic_be = u32::from_be_bytes([sbuf[0], sbuf[1], sbuf[2], sbuf[3]]);
        match magic_be {
            0xFEED_FACF | 0xFEED_FACE => {
                let filetype = u32::from_be_bytes([sbuf[12], sbuf[13], sbuf[14], sbuf[15]]);
                if filetype == 1 {
                    return true;
                }
            }
            0xCFFA_EDFE | 0xCEFA_EDFE => {
                let filetype = u32::from_le_bytes([sbuf[12], sbuf[13], sbuf[14], sbuf[15]]);
                if filetype == 1 {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn is_static_archive_or_object_file(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 32];
    let n = f.read(&mut buf).unwrap_or(0);
    if n < 8 {
        return false;
    }
    if is_slice_static_or_mh_object(&buf[..n]) {
        return true;
    }
    let magic_be = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    match magic_be {
        0xCAFE_BABE | 0xBEBA_FECA => {
            let be = magic_be == 0xCAFE_BABE;
            let nfat = if be {
                u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]])
            } else {
                u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]])
            } as usize;
            if (1..=64).contains(&nfat) && f.seek(SeekFrom::Start(8)).is_ok() {
                let mut tbl = vec![0u8; nfat * 20];
                if f.read_exact(&mut tbl).is_ok() {
                    for i in 0..nfat {
                        let off_pos = i * 20 + 8;
                        let slice_off = if be {
                            u32::from_be_bytes(tbl[off_pos..off_pos + 4].try_into().unwrap()) as u64
                        } else {
                            u32::from_le_bytes(tbl[off_pos..off_pos + 4].try_into().unwrap()) as u64
                        };
                        if slice_off > 0 && f.seek(SeekFrom::Start(slice_off)).is_ok() {
                            let mut sbuf = [0u8; 16];
                            let sn = f.read(&mut sbuf).unwrap_or(0);
                            if is_slice_static_or_mh_object(&sbuf[..sn]) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        0xCAFE_BABF | 0xBFBA_FECA => {
            let be = magic_be == 0xCAFE_BABF;
            let nfat = if be {
                u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]])
            } else {
                u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]])
            } as usize;
            if (1..=64).contains(&nfat) && f.seek(SeekFrom::Start(8)).is_ok() {
                let mut tbl = vec![0u8; nfat * 32];
                if f.read_exact(&mut tbl).is_ok() {
                    for i in 0..nfat {
                        let off_pos = i * 32 + 8;
                        let slice_off = if be {
                            u64::from_be_bytes(tbl[off_pos..off_pos + 8].try_into().unwrap())
                        } else {
                            u64::from_le_bytes(tbl[off_pos..off_pos + 8].try_into().unwrap())
                        };
                        if slice_off > 0 && f.seek(SeekFrom::Start(slice_off)).is_ok() {
                            let mut sbuf = [0u8; 16];
                            let sn = f.read(&mut sbuf).unwrap_or(0);
                            if is_slice_static_or_mh_object(&sbuf[..sn]) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    false
}
