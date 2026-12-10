//! Nested bundle (`*.appex`, `Watch/*.app`, and `AppClips/*.app`) version consistency checks
//! (`ITMS-90473`) and bundle-ID prefix validation (`ITMS-90347`).
//!
//! Apple App Store Connect validates that nested app extensions (`PlugIns/*.appex`,
//! `Extensions/*.appex`, `Contents/PlugIns/*.appex`, `Contents/Extensions/*.appex`), companion
//! Watch apps (`Watch/*.app` and their nested `PlugIns/*.appex`), and App Clips (`AppClips/*.app`)
//! keep their `CFBundleVersion` and `CFBundleShortVersionString` synchronized with the containing
//! app:
//!
//! - `Watch/*.app` and `AppClips/*.app`: `CFBundleVersion` and `CFBundleShortVersionString`
//!   mismatches (`ITMS-90473`) emit `"error"` under App Store distribution (`"warning"` outside
//!   App Store).
//! - `.appex` extensions (`PlugIns/*.appex`, `Extensions/*.appex`, Watch extensions):
//!   `CFBundleVersion` and `CFBundleShortVersionString` mismatches (`ITMS-90473`) emit
//!   `"warning"`, matching Apple App Store Connect's `WARNING ITMS-90473` email warnings.

use super::PreflightIssue;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::plist_ext::read_plist_preserving_format;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NestedBundleKind {
    AppExtension,
    WatchApp,
    AppClip,
}

impl NestedBundleKind {
    fn label(self) -> &'static str {
        match self {
            Self::AppExtension => "extension",
            Self::WatchApp => "Watch app",
            Self::AppClip => "App Clip",
        }
    }
}

pub(crate) struct HostBundleIdentity<'a> {
    pub app_label: &'a str,
    pub bundle_id: &'a str,
    pub short_version: &'a str,
    pub build_version: &'a str,
}

/// Compare a nested bundle's `CFBundleVersion` and `CFBundleShortVersionString` against the
/// containing host application.
pub(crate) fn check_nested_bundle_versions(
    host: &HostBundleIdentity<'_>,
    kind: NestedBundleKind,
    nested_rel: &str,
    nested_plist: &plist::Dictionary,
    is_app_store: bool,
    checks_passed: &mut usize,
    issues: &mut Vec<PreflightIssue>,
) {
    let kind_label = kind.label();
    let mismatch_severity = match kind {
        NestedBundleKind::WatchApp | NestedBundleKind::AppClip if is_app_store => "error",
        NestedBundleKind::WatchApp | NestedBundleKind::AppClip | NestedBundleKind::AppExtension => {
            "warning"
        }
    };

    if !host.build_version.is_empty() {
        let nested_build = nested_plist
            .get("CFBundleVersion")
            .and_then(|v| v.as_string())
            .unwrap_or("")
            .trim();
        if nested_build != host.build_version {
            let msg = if nested_build.is_empty() {
                format!(
                    "CFBundleVersion Mismatch: {kind_label} '{nested_rel}' is missing CFBundleVersion (containing app '{}' has CFBundleVersion '{}')",
                    host.app_label, host.build_version
                )
            } else {
                format!(
                    "CFBundleVersion Mismatch: {kind_label} '{nested_rel}' has CFBundleVersion '{nested_build}', which does not match containing app '{}' CFBundleVersion '{}'",
                    host.app_label, host.build_version
                )
            };
            issues.push(PreflightIssue {
                code: "ITMS-90473".into(),
                severity: mismatch_severity.into(),
                message: msg,
            });
        } else {
            *checks_passed += 1;
        }
    }

    if !host.short_version.is_empty() {
        let nested_short = nested_plist
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string())
            .unwrap_or("")
            .trim();
        if nested_short != host.short_version {
            let msg = if nested_short.is_empty() {
                format!(
                    "CFBundleShortVersionString Mismatch: {kind_label} '{nested_rel}' is missing CFBundleShortVersionString (containing app '{}' has CFBundleShortVersionString '{}')",
                    host.app_label, host.short_version
                )
            } else {
                format!(
                    "CFBundleShortVersionString Mismatch: {kind_label} '{nested_rel}' has CFBundleShortVersionString '{nested_short}', which does not match containing app '{}' CFBundleShortVersionString '{}'",
                    host.app_label, host.short_version
                )
            };
            issues.push(PreflightIssue {
                code: "ITMS-90473".into(),
                severity: mismatch_severity.into(),
                message: msg,
            });
        } else {
            *checks_passed += 1;
        }
    }
}

/// Inspect companion Watch apps under `<App>.app/Watch/*.app` (and any WatchKit extensions nested
/// inside `Watch/<Watch>.app/PlugIns/*.appex` or `Extensions/*.appex`) for bundle-ID prefix
/// (`ITMS-90347`) and version consistency (`ITMS-90473`).
pub(crate) fn check_embedded_watch_apps(
    app_dir: &Path,
    host: &HostBundleIdentity<'_>,
    is_app_store: bool,
    checks_passed: &mut usize,
    issues: &mut Vec<PreflightIssue>,
) {
    let watch_dir = app_dir.join("Watch");
    let Ok(watch_meta) = fs::symlink_metadata(&watch_dir) else {
        return;
    };
    if watch_meta.file_type().is_symlink() || !watch_meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(&watch_dir) else {
        return;
    };
    let mut watch_apps: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    watch_apps.sort();

    let expected_host_prefix = format!("{}.", host.bundle_id);
    for watch_app in watch_apps {
        let Ok(meta) = fs::symlink_metadata(&watch_app) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || watch_app.extension().and_then(|s| s.to_str()) != Some("app")
        {
            continue;
        }
        let watch_name = watch_app
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let watch_rel = format!("Watch/{watch_name}");
        let watch_plist_path = if watch_app.join("Info.plist").is_file() {
            watch_app.join("Info.plist")
        } else {
            watch_app.join("Contents").join("Info.plist")
        };

        let mut watch_bid = String::new();
        match read_plist_preserving_format(&watch_plist_path) {
            Ok((wpl, _)) => {
                watch_bid = wpl
                    .get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !host.bundle_id.is_empty() && !watch_bid.starts_with(&expected_host_prefix) {
                    issues.push(PreflightIssue {
                        code: "ITMS-90347".into(),
                        severity: "error".into(),
                        message: format!(
                            "Watch app '{watch_rel}' CFBundleIdentifier '{watch_bid}' must start with '{expected_host_prefix}'"
                        ),
                    });
                } else if !host.bundle_id.is_empty() {
                    *checks_passed += 1;
                }
                check_nested_bundle_versions(
                    host,
                    NestedBundleKind::WatchApp,
                    &watch_rel,
                    &wpl,
                    is_app_store,
                    checks_passed,
                    issues,
                );
            }
            Err(e) => {
                issues.push(PreflightIssue {
                    code: "ITMS-90056".into(),
                    severity: "error".into(),
                    message: format!(
                        "Watch app '{watch_rel}' has missing or malformed Info.plist: {e}"
                    ),
                });
            }
        }

        // Also validate WatchKit extensions nested inside `Watch/<Watch>.app/{PlugIns,Extensions}/*.appex`.
        let expected_watch_prefix = if !watch_bid.is_empty() {
            format!("{watch_bid}.")
        } else if !host.bundle_id.is_empty() {
            expected_host_prefix.clone()
        } else {
            String::new()
        };
        for sub_name in ["PlugIns", "Extensions"] {
            let sub_dir = watch_app.join(sub_name);
            let Ok(sub_meta) = fs::symlink_metadata(&sub_dir) else {
                continue;
            };
            if sub_meta.file_type().is_symlink() || !sub_meta.is_dir() {
                continue;
            }
            let Ok(sub_entries) = fs::read_dir(&sub_dir) else {
                continue;
            };
            let mut ext_paths: Vec<PathBuf> = sub_entries.flatten().map(|e| e.path()).collect();
            ext_paths.sort();
            for ext in ext_paths {
                let Ok(em) = fs::symlink_metadata(&ext) else {
                    continue;
                };
                if em.file_type().is_symlink()
                    || !em.is_dir()
                    || ext.extension().and_then(|s| s.to_str()) != Some("appex")
                {
                    continue;
                }
                let ext_name = ext
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                let ext_rel = format!("{watch_rel}/{sub_name}/{ext_name}");
                let ext_plist = if ext.join("Info.plist").is_file() {
                    ext.join("Info.plist")
                } else {
                    ext.join("Contents").join("Info.plist")
                };
                if let Ok((epl, _)) = read_plist_preserving_format(&ext_plist) {
                    let ext_bid = epl
                        .get("CFBundleIdentifier")
                        .and_then(|v| v.as_string())
                        .unwrap_or("")
                        .trim();
                    if !expected_watch_prefix.is_empty()
                        && !ext_bid.starts_with(&expected_watch_prefix)
                    {
                        issues.push(PreflightIssue {
                            code: "ITMS-90347".into(),
                            severity: "error".into(),
                            message: format!(
                                "Watch extension '{ext_rel}' CFBundleIdentifier '{ext_bid}' must start with '{expected_watch_prefix}'"
                            ),
                        });
                    } else if !expected_watch_prefix.is_empty() {
                        *checks_passed += 1;
                    }
                    check_nested_bundle_versions(
                        host,
                        NestedBundleKind::AppExtension,
                        &ext_rel,
                        &epl,
                        is_app_store,
                        checks_passed,
                        issues,
                    );
                }
            }
        }
    }
}

/// Inspect embedded App Clips under `<App>.app/AppClips/*.app` for bundle-ID prefix
/// (`ITMS-90347`) and version consistency (`ITMS-90473`).
pub(crate) fn check_embedded_app_clips(
    app_dir: &Path,
    host: &HostBundleIdentity<'_>,
    is_app_store: bool,
    checks_passed: &mut usize,
    issues: &mut Vec<PreflightIssue>,
) {
    let clips_dir = app_dir.join("AppClips");
    let Ok(dir_meta) = fs::symlink_metadata(&clips_dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(&clips_dir) else {
        return;
    };
    let mut clip_apps: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    clip_apps.sort();

    let expected_host_prefix = if !host.bundle_id.is_empty() {
        format!("{}.", host.bundle_id)
    } else {
        String::new()
    };
    for clip_app in clip_apps {
        let Ok(meta) = fs::symlink_metadata(&clip_app) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || clip_app.extension().and_then(|s| s.to_str()) != Some("app")
        {
            continue;
        }
        let clip_name = clip_app
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let clip_rel = format!("AppClips/{clip_name}");
        let clip_plist_path = if clip_app.join("Info.plist").is_file() {
            clip_app.join("Info.plist")
        } else {
            clip_app.join("Contents").join("Info.plist")
        };
        match read_plist_preserving_format(&clip_plist_path) {
            Ok((cpl, _)) => {
                let clip_bid = cpl
                    .get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .unwrap_or("")
                    .trim();
                if !expected_host_prefix.is_empty() && !clip_bid.starts_with(&expected_host_prefix)
                {
                    issues.push(PreflightIssue {
                        code: "ITMS-90347".into(),
                        severity: "error".into(),
                        message: format!(
                            "App Clip '{clip_rel}' CFBundleIdentifier '{clip_bid}' must start with '{expected_host_prefix}'"
                        ),
                    });
                } else if !expected_host_prefix.is_empty() {
                    *checks_passed += 1;
                }
                check_nested_bundle_versions(
                    host,
                    NestedBundleKind::AppClip,
                    &clip_rel,
                    &cpl,
                    is_app_store,
                    checks_passed,
                    issues,
                );
            }
            Err(e) => {
                issues.push(PreflightIssue {
                    code: "ITMS-90056".into(),
                    severity: "error".into(),
                    message: format!(
                        "App Clip '{clip_rel}' has missing or malformed Info.plist: {e}"
                    ),
                });
            }
        }
    }
}
