//! What a `.xcarchive` assembled from Direct Engine products must hold before it is reported:
//! the parts an xcodebuild archive of the same scheme has and that export, upload and
//! symbolication read. `--engine auto` sends an archive to the Direct Engine only when it can
//! sign it for distribution (see `xcloom_direct` `archive_or_build_mode_reason`); this check makes
//! a missing piece an error instead of an archive that fails later.

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_core::macho::{is_macho_or_fat_file, macho_file_archs, parse_macho_uuids, MachoUuid};
use xcloom_pack::archive::{bundle_executable, discover_executable_bundles};

/// Check `archive`: an `Info.plist` naming the application under `Products/` (a relative path
/// without `..`), an application whose signature verifies, matching `.dSYM` bundles with
/// per-architecture `LC_UUID` parity for the main executable and every nested `.appex` / Watch
/// `.app` / AppClip `.app` / `.xpc` executable (plus UUID parity whenever a matching-named or
/// partial-UUID `.dSYM` is present for embedded `.framework` or standalone `.dylib` binaries,
/// skipping Apple `libswift*.dylib` runtime compatibility libraries), and, when `require_profile`,
/// an embedded provisioning profile on device platforms other than macOS (an `--adhoc-inspect`
/// archive has none).
pub fn verify_direct_archive(
    archive: &Path,
    platform: ApplePlatform,
    require_profile: bool,
) -> Result<()> {
    let info_path = archive.join("Info.plist");
    let info = plist::Value::from_file(&info_path)
        .with_context(|| format!("XCLOOM-DIRECT-ARCHIVE: reading {}", info_path.display()))?;
    let Some(app_rel) = info
        .as_dictionary()
        .and_then(|d| d.get("ApplicationProperties"))
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("ApplicationPath"))
        .and_then(|v| v.as_string())
    else {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: {} has no ApplicationProperties.ApplicationPath",
            info_path.display()
        );
    };
    let rel = Path::new(app_rel);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: ApplicationPath '{app_rel}' in {} is not a path inside Products/",
            info_path.display()
        );
    }
    let app = archive.join("Products").join(rel);
    if !app.is_dir() {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: the archive's application {} is missing",
            app.display()
        );
    }
    xcloom_sign::verify_signature_pure(&app).with_context(|| {
        format!(
            "XCLOOM-DIRECT-ARCHIVE: the signature of {} does not verify",
            app.display()
        )
    })?;
    let device = !matches!(platform, ApplePlatform::MacOs | ApplePlatform::IosSimulator);
    if device && require_profile && !app.join("embedded.mobileprovision").is_file() {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: {} has no embedded.mobileprovision",
            app.display()
        );
    }
    verify_archive_dsyms(archive, &app)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveBinaryKind {
    /// Root `.app`, nested `.appex`, Watch `.app`, AppClip `.app`, `.xpc`: matching `.dSYM` is
    /// required in `dSYMs/`.
    AppOrExtension,
    /// Embedded `.framework` or standalone `.dylib`: prebuilt third-party binaries may omit a
    /// `.dSYM`, but when a matching-named or partial-UUID `.dSYM` is present every slice UUID
    /// must match.
    FrameworkOrDylib,
}

struct ArchiveDsym {
    name: String,
    uuids: BTreeSet<MachoUuid>,
}

struct ArchiveMachoBinary {
    rel_path: String,
    bundle_name: String,
    exec_path: PathBuf,
    kind: ArchiveBinaryKind,
}

fn posix_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn format_uuid_slices(uuids: &BTreeSet<MachoUuid>) -> String {
    uuids
        .iter()
        .map(|u| format!("{}:{}", u.arch, u.uuid))
        .collect::<Vec<_>>()
        .join(", ")
}

fn collect_framework_dylibs(
    dir: &Path,
    app: &Path,
    seen_canon: &mut BTreeSet<PathBuf>,
    out: &mut Vec<ArchiveMachoBinary>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    let in_frameworks_dir = dir.file_name().and_then(|s| s.to_str()) == Some("Frameworks");
    for p in paths {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if meta.is_dir() {
            if name != "_CodeSignature" && name != "SC_Info" {
                collect_framework_dylibs(&p, app, seen_canon, out);
            }
            continue;
        }
        if !in_frameworks_dir || !meta.is_file() {
            continue;
        }
        let lower_name = name.to_ascii_lowercase();
        if lower_name.starts_with("libswift") && lower_name.ends_with(".dylib") {
            // Apple ships Swift runtime compatibility dylibs stripped without dSYMs.
            continue;
        }
        if p.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("dylib"))
            && is_macho_or_fat_file(&p)
        {
            let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if seen_canon.insert(canon) {
                out.push(ArchiveMachoBinary {
                    rel_path: posix_rel(app, &p),
                    bundle_name: name.to_string(),
                    exec_path: p,
                    kind: ArchiveBinaryKind::FrameworkOrDylib,
                });
            }
        }
    }
}

fn collect_archive_macho_binaries(app: &Path) -> Result<Vec<ArchiveMachoBinary>> {
    let mut out = Vec::new();
    let mut seen_canon = BTreeSet::new();

    let Some(apps_parent) = app.parent() else {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: application path {} has no parent directory",
            app.display()
        );
    };
    let mut bundles: Vec<PathBuf> = discover_executable_bundles(apps_parent)
        .into_iter()
        .filter(|b| b == app || b.starts_with(app))
        .collect();
    // Always include the root app even if its extension or nesting is unusual.
    if !bundles.iter().any(|b| b == app) {
        bundles.push(app.to_path_buf());
    }
    bundles.sort_by_key(|a| posix_rel(app, a));

    for bundle in bundles {
        let ext = bundle
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let bundle_name = bundle
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let kind = if ext == "framework" {
            ArchiveBinaryKind::FrameworkOrDylib
        } else {
            ArchiveBinaryKind::AppOrExtension
        };
        match bundle_executable(&bundle) {
            Some(exec_path) if is_macho_or_fat_file(&exec_path) => {
                let canon = fs::canonicalize(&exec_path).unwrap_or_else(|_| exec_path.clone());
                if seen_canon.insert(canon) {
                    out.push(ArchiveMachoBinary {
                        rel_path: posix_rel(app, &exec_path),
                        bundle_name,
                        exec_path,
                        kind,
                    });
                }
            }
            Some(exec_path) if ext != "framework" => {
                bail!(
                    "XCLOOM-DIRECT-ARCHIVE: executable '{}' in bundle '{}' is not a valid Mach-O binary",
                    posix_rel(app, &exec_path),
                    posix_rel(app, &bundle)
                );
            }
            None if ext != "framework" => {
                let rel = posix_rel(app, &bundle);
                let label = if rel.is_empty() { bundle_name } else { rel };
                bail!(
                    "XCLOOM-DIRECT-ARCHIVE: bundle '{label}' has no resolvable Mach-O executable"
                );
            }
            _ => {}
        }
    }

    collect_framework_dylibs(app, app, &mut seen_canon, &mut out);
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

fn verify_archive_dsyms(archive: &Path, app: &Path) -> Result<()> {
    let dsyms_dir = archive.join("dSYMs");
    if !dsyms_dir.is_dir() {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: {} is missing dSYMs/ directory",
            archive.display()
        );
    }

    let mut dsym_paths: Vec<PathBuf> = fs::read_dir(&dsyms_dir)
        .with_context(|| format!("XCLOOM-DIRECT-ARCHIVE: reading {}", dsyms_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("dSYM"))
        .collect();
    dsym_paths.sort();

    let mut dsyms: Vec<ArchiveDsym> = Vec::with_capacity(dsym_paths.len());
    for dp in dsym_paths {
        let name = dp
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let uuids = parse_macho_uuids(&dp).with_context(|| {
            format!(
                "XCLOOM-DIRECT-ARCHIVE: invalid .dSYM bundle 'dSYMs/{name}' in {}",
                archive.display()
            )
        })?;
        if uuids.is_empty() {
            bail!(
                "XCLOOM-DIRECT-ARCHIVE: .dSYM bundle 'dSYMs/{name}' contains no DWARF Mach-O LC_UUID"
            );
        }
        dsyms.push(ArchiveDsym { name, uuids });
    }

    let all_dsym_uuids: BTreeSet<MachoUuid> =
        dsyms.iter().flat_map(|d| d.uuids.iter().cloned()).collect();

    let binaries = collect_archive_macho_binaries(app)?;
    let app_name = app
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.app");
    let mut problems: Vec<String> = Vec::new();

    for bin in &binaries {
        let display_bin = format!("{app_name}/{}", bin.rel_path);
        let bin_uuids = match parse_macho_uuids(&bin.exec_path) {
            Ok(u) => u,
            Err(e) => {
                problems.push(format!(
                    "failed to read Mach-O LC_UUID from '{display_bin}': {e:#}"
                ));
                continue;
            }
        };
        if bin_uuids.is_empty() {
            problems.push(format!(
                "Mach-O binary '{display_bin}' has no LC_UUID load command"
            ));
            continue;
        }
        // Detect universal binaries where one architecture slice omits LC_UUID.
        if let Ok(archs) = macho_file_archs(&bin.exec_path) {
            let uuid_archs: BTreeSet<&str> = bin_uuids.iter().map(|u| u.arch.as_str()).collect();
            let missing_uuid_archs: Vec<String> = archs
                .into_iter()
                .filter(|arch| !uuid_archs.contains(arch.as_str()))
                .collect();
            if !missing_uuid_archs.is_empty() {
                problems.push(format!(
                    "Mach-O binary '{display_bin}' is missing LC_UUID in architecture slice(s): [{}]",
                    missing_uuid_archs.join(", ")
                ));
                continue;
            }
        }

        // Check against the union of all parsed dSYM slices so universal binaries matched across
        // per-slice UUID-named dSYMs (`<ARM64_UUID>.dSYM` + `<X86_64_UUID>.dSYM`) pass cleanly.
        if bin_uuids.is_subset(&all_dsym_uuids) {
            continue;
        }

        let expected_bundle_dsym = format!("{}.dSYM", bin.bundle_name);
        let exec_fname = bin
            .exec_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let expected_exec_dsym = format!("{exec_fname}.dSYM");

        let partial_or_named = dsyms
            .iter()
            .find(|d| !bin_uuids.is_disjoint(&d.uuids))
            .or_else(|| {
                dsyms.iter().find(|d| {
                    d.name.eq_ignore_ascii_case(&expected_bundle_dsym)
                        || d.name.eq_ignore_ascii_case(&expected_exec_dsym)
                })
            });

        let expected_fmt = format_uuid_slices(&bin_uuids);
        if let Some(found) = partial_or_named {
            let found_fmt = format_uuid_slices(&found.uuids);
            problems.push(format!(
                "dSYM UUID mismatch for '{display_bin}': expected [{expected_fmt}], but 'dSYMs/{}' has [{found_fmt}]",
                found.name
            ));
        } else if bin.kind == ArchiveBinaryKind::AppOrExtension {
            problems.push(format!(
                "missing matching .dSYM in dSYMs/ for '{display_bin}' (expected UUID(s): [{expected_fmt}])"
            ));
        }
    }

    if !problems.is_empty() {
        bail!(
            "XCLOOM-DIRECT-ARCHIVE: dSYM/UUID verification failed ({} issue(s)):\n  - {}",
            problems.len(),
            problems.join("\n  - ")
        );
    }
    Ok(())
}

pub(super) enum PrePublishInvariantsOutcome {
    Skipped,
    Passed(xcloom_pack::BundleInvariantsReport),
    DirectFailed {
        report: Option<xcloom_pack::BundleInvariantsReport>,
        message: String,
    },
}

/// Evaluate single-sided bundle invariants on a Direct Engine `.app` bundle (either in `build`
/// mode before CAS push or inside a staged `.xcarchive` before committing `--archive-out` and
/// exporting `.ipa`). Under `--engine auto`, removes `discard_on_auto_fallback` (when present) and
/// returns `Err(DirectInvariantFallbackError)` so `pipeline.rs` falls back cleanly to `xcodebuild`.
pub(super) fn check_direct_app_invariants_pre_publish(
    app_path: &Path,
    engine_requested: super::LocalBuildEngine,
    discard_on_auto_fallback: Option<&Path>,
) -> Result<PrePublishInvariantsOutcome> {
    let expects_app_bundle = app_path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"));
    if !expects_app_bundle {
        if app_path.exists() {
            return Ok(PrePublishInvariantsOutcome::Skipped);
        }
        let message = format!(
            "direct post-build invariant failed: Direct build output missing at {}",
            app_path.display()
        );
        if engine_requested == super::LocalBuildEngine::Auto {
            return Err(anyhow::Error::new(
                super::pipeline::DirectInvariantFallbackError::new(message),
            ));
        }
        return Ok(PrePublishInvariantsOutcome::DirectFailed {
            report: None,
            message,
        });
    }
    if !app_path.is_dir() {
        let message = format!(
            "direct post-build invariant failed: expected .app bundle directory missing at {}",
            app_path.display()
        );
        if engine_requested == super::LocalBuildEngine::Auto {
            if let Some(discard) = discard_on_auto_fallback {
                let _ = fs::remove_dir_all(discard);
            }
            return Err(anyhow::Error::new(
                super::pipeline::DirectInvariantFallbackError::new(message),
            ));
        }
        return Ok(PrePublishInvariantsOutcome::DirectFailed {
            report: None,
            message,
        });
    }
    match xcloom_pack::check_bundle_invariants(app_path) {
        Ok(rep) if rep.ok => Ok(PrePublishInvariantsOutcome::Passed(rep)),
        Ok(rep) => {
            let message = format!("direct post-build invariant failed: {}", rep.summary_line());
            if engine_requested == super::LocalBuildEngine::Auto {
                if let Some(discard) = discard_on_auto_fallback {
                    let _ = fs::remove_dir_all(discard);
                }
                return Err(anyhow::Error::new(
                    super::pipeline::DirectInvariantFallbackError::new(message),
                ));
            }
            Ok(PrePublishInvariantsOutcome::DirectFailed {
                report: Some(rep),
                message,
            })
        }
        Err(err) => {
            let message = format!("direct post-build invariant check error: {err:#}");
            if engine_requested == super::LocalBuildEngine::Auto {
                if let Some(discard) = discard_on_auto_fallback {
                    let _ = fs::remove_dir_all(discard);
                }
                return Err(anyhow::Error::new(
                    super::pipeline::DirectInvariantFallbackError::new(message),
                ));
            }
            Ok(PrePublishInvariantsOutcome::DirectFailed {
                report: None,
                message,
            })
        }
    }
}

#[cfg(test)]
#[path = "archive_check_tests.rs"]
mod tests;
