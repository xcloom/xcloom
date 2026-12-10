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
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use xcloom_test_support::PlistWriteNoSyncExt;

    const CPU_TYPE_ARM64: u32 = 0x0100_000c;
    const CPU_TYPE_X86_64: u32 = 0x0100_0007;
    const MH_EXECUTE: u32 = 2;
    const MH_DYLIB: u32 = 6;
    const MH_DSYM: u32 = 10;

    fn write_info(archive: &Path, app_path: Option<&str>) {
        let mut props = plist::Dictionary::new();
        if let Some(p) = app_path {
            props.insert("ApplicationPath".into(), plist::Value::String(p.into()));
        }
        let mut d = plist::Dictionary::new();
        d.insert(
            "ApplicationProperties".into(),
            plist::Value::Dictionary(props),
        );
        plist::Value::Dictionary(d)
            .write_xml_nosync(archive.join("Info.plist"))
            .unwrap();
    }

    /// Build a minimal valid 64-bit Mach-O binary (`MH_EXECUTE`, `MH_DYLIB`, or `MH_DSYM`)
    /// with `__TEXT`, `__LINKEDIT`, and a deterministic `LC_UUID`, signable by `xcloom-sign`.
    fn build_macho_64(cputype: u32, cpusubtype: u32, filetype: u32, uuid: [u8; 16]) -> Vec<u8> {
        let mut bin = vec![0u8; 0x8000];
        bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin[4..8].copy_from_slice(&cputype.to_le_bytes());
        bin[8..12].copy_from_slice(&cpusubtype.to_le_bytes());
        bin[12..16].copy_from_slice(&filetype.to_le_bytes());
        bin[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds
        bin[20..24].copy_from_slice(&(152u32 + 72u32 + 24u32).to_le_bytes()); // sizeofcmds
        bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        // LC_SEGMENT_64 __TEXT + __text section
        let c0 = 32usize;
        bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
        bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
        let s0 = c0 + 72;
        bin[s0..s0 + 6].copy_from_slice(b"__text");
        bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
        bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
        bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

        // LC_SEGMENT_64 __LINKEDIT
        let c1 = 184usize;
        bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

        // LC_UUID
        let c2 = 256usize;
        bin[c2..c2 + 4].copy_from_slice(&0x1bu32.to_le_bytes());
        bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
        bin[c2 + 8..c2 + 24].copy_from_slice(&uuid);
        bin
    }

    /// Combine thin 64-bit Mach-O slices into a valid Universal FAT32 Mach-O binary.
    fn build_fat_macho(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let align = 0x4000usize;
        let mut next_off = align;
        let mut offsets = Vec::with_capacity(slices.len());
        for (cputype, cpusubtype, bytes) in slices {
            out.extend_from_slice(&cputype.to_be_bytes());
            out.extend_from_slice(&cpusubtype.to_be_bytes());
            out.extend_from_slice(&(next_off as u32).to_be_bytes());
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(&14u32.to_be_bytes());
            offsets.push(next_off);
            next_off = (next_off + bytes.len()).div_ceil(align) * align;
        }
        for ((_, _, bytes), off) in slices.iter().zip(offsets) {
            if out.len() < off {
                out.resize(off, 0);
            }
            out.extend_from_slice(bytes);
        }
        out
    }

    fn write_dsym(archive: &Path, dsym_bundle_name: &str, dwarf_name: &str, bytes: &[u8]) {
        let dwarf_dir = archive
            .join("dSYMs")
            .join(dsym_bundle_name)
            .join("Contents/Resources/DWARF");
        fs::create_dir_all(&dwarf_dir).unwrap();
        fs::write(dwarf_dir.join(dwarf_name), bytes).unwrap();
    }

    fn write_bundle_plist(plist_path: &Path, bundle_id: &str, exec_name: &str, pkg_type: &str) {
        let mut info = plist::Dictionary::new();
        for (k, v) in [
            ("CFBundleIdentifier", bundle_id),
            ("CFBundleExecutable", exec_name),
            ("CFBundlePackageType", pkg_type),
            ("CFBundleVersion", "1"),
        ] {
            info.insert(k.into(), plist::Value::String(v.into()));
        }
        plist::Value::Dictionary(info)
            .write_xml_nosync(plist_path)
            .unwrap();
    }

    fn sign_app(app: &Path) {
        xcloom_sign::sign_app_tree_pure(
            app,
            "",
            &BTreeMap::new(),
            &xcloom_sign::SigningMaterial::AdHoc,
        )
        .unwrap();
    }

    fn create_ios_app_with_main_binary(app: &Path, uuid: [u8; 16]) {
        fs::create_dir_all(app).unwrap();
        let bin = build_macho_64(CPU_TYPE_ARM64, 0, MH_EXECUTE, uuid);
        fs::write(app.join("App"), &bin).unwrap();
        write_bundle_plist(
            &app.join("Info.plist"),
            "dev.xcloom.fixture.App",
            "App",
            "APPL",
        );
    }

    #[test]
    fn each_missing_part_is_reported() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("A.xcarchive");
        fs::create_dir_all(a.join("Products/Applications")).unwrap();
        let err = |a: &Path, p| format!("{:#}", verify_direct_archive(a, p, true).unwrap_err());

        assert!(err(&a, ApplePlatform::Ios).contains("Info.plist"));
        write_info(&a, None);
        assert!(err(&a, ApplePlatform::Ios).contains("ApplicationPath"));
        write_info(&a, Some("Applications/App.app"));
        assert!(err(&a, ApplePlatform::Ios).contains("is missing"));
        for bad in [
            "/Applications/App.app",
            "../Outside.app",
            "Applications/../../x.app",
        ] {
            write_info(&a, Some(bad));
            assert!(
                err(&a, ApplePlatform::Ios).contains("not a path inside"),
                "{bad}"
            );
        }
        write_info(&a, Some("Applications/App.app"));
        // An unsigned application does not verify.
        fs::create_dir_all(a.join("Products/Applications/App.app")).unwrap();
        assert!(err(&a, ApplePlatform::Ios).contains("does not verify"));
    }

    #[test]
    fn the_profile_is_required_only_when_the_archive_is_signed_for_distribution() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("A.xcarchive");
        fs::create_dir_all(&a).unwrap();
        write_info(&a, Some("Applications/App.app"));
        let app = a.join("Products/Applications/App.app");
        let uuid = [0x11u8; 16];
        create_ios_app_with_main_binary(&app, uuid);
        sign_app(&app);
        write_dsym(
            &a,
            "App.app.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, uuid),
        );

        // Device archive signed for distribution: the profile is required.
        let e = verify_direct_archive(&a, ApplePlatform::Ios, true).unwrap_err();
        assert!(
            format!("{e:#}").contains("embedded.mobileprovision"),
            "{e:#}"
        );
        // --adhoc-inspect: no profile, accepted; macOS never needs one.
        verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap();
        verify_direct_archive(&a, ApplePlatform::MacOs, true).unwrap();
    }

    #[test]
    fn verifies_matching_dsyms_for_app_appex_framework_and_dylib() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("Full.xcarchive");
        fs::create_dir_all(&a).unwrap();
        write_info(&a, Some("Applications/App.app"));
        let app = a.join("Products/Applications/App.app");

        let app_uuid = [0x10u8; 16];
        let ext_uuid = [0x20u8; 16];
        let fw_uuid = [0x30u8; 16];
        let dylib_uuid = [0x40u8; 16];

        create_ios_app_with_main_binary(&app, app_uuid);

        let appex = app.join("PlugIns/Widget.appex");
        fs::create_dir_all(&appex).unwrap();
        fs::write(
            appex.join("Widget"),
            build_macho_64(CPU_TYPE_ARM64, 0, MH_EXECUTE, ext_uuid),
        )
        .unwrap();
        write_bundle_plist(
            &appex.join("Info.plist"),
            "dev.xcloom.fixture.App.Widget",
            "Widget",
            "XPC!",
        );

        let fw = app.join("Frameworks/CoreKit.framework");
        fs::create_dir_all(&fw).unwrap();
        fs::write(
            fw.join("CoreKit"),
            build_macho_64(CPU_TYPE_ARM64, 0, MH_DYLIB, fw_uuid),
        )
        .unwrap();
        write_bundle_plist(
            &fw.join("Info.plist"),
            "dev.xcloom.fixture.CoreKit",
            "CoreKit",
            "FMWK",
        );

        fs::write(
            app.join("Frameworks/libHelper.dylib"),
            build_macho_64(CPU_TYPE_ARM64, 0, MH_DYLIB, dylib_uuid),
        )
        .unwrap();

        sign_app(&app);

        write_dsym(
            &a,
            "App.app.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, app_uuid),
        );
        write_dsym(
            &a,
            "Widget.appex.dSYM",
            "Widget",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, ext_uuid),
        );
        write_dsym(
            &a,
            "CoreKit.framework.dSYM",
            "CoreKit",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, fw_uuid),
        );
        write_dsym(
            &a,
            "libHelper.dylib.dSYM",
            "libHelper.dylib",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, dylib_uuid),
        );

        verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap();
    }

    #[test]
    fn rejects_missing_dsym_dir_and_missing_main_dsym() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("Missing.xcarchive");
        fs::create_dir_all(&a).unwrap();
        write_info(&a, Some("Applications/App.app"));
        let app = a.join("Products/Applications/App.app");
        let app_uuid = [
            0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
            0xAA, 0xBB,
        ];
        create_ios_app_with_main_binary(&app, app_uuid);
        sign_app(&app);

        let missing_dir = format!(
            "{:#}",
            verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap_err()
        );
        assert!(
            missing_dir.contains("missing dSYMs/ directory"),
            "expected missing dSYMs dir error, got: {missing_dir}"
        );

        // Empty dSYMs/ dir -> names binary and expected UUID.
        fs::create_dir_all(a.join("dSYMs")).unwrap();
        let missing_main = format!(
            "{:#}",
            verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap_err()
        );
        assert!(
            missing_main.contains("App.app/App")
                && missing_main.contains("AABBCCDD-1122-3344-5566-77889900AABB"),
            "expected binary and UUID in error, got: {missing_main}"
        );
    }

    #[test]
    fn rejects_mismatched_dsym_uuid_and_partial_universal_slice_mismatch() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("Mismatch.xcarchive");
        fs::create_dir_all(&a).unwrap();
        write_info(&a, Some("Applications/App.app"));
        let app = a.join("Products/Applications/App.app");

        let arm_uuid = [0xAAu8; 16];
        let x86_uuid = [0xBBu8; 16];
        let wrong_uuid = [0xCCu8; 16];

        fs::create_dir_all(&app).unwrap();
        let arm_slice = build_macho_64(CPU_TYPE_ARM64, 0, MH_EXECUTE, arm_uuid);
        let x86_slice = build_macho_64(CPU_TYPE_X86_64, 3, MH_EXECUTE, x86_uuid);
        fs::write(
            app.join("App"),
            build_fat_macho(&[
                (CPU_TYPE_ARM64, 0, &arm_slice),
                (CPU_TYPE_X86_64, 3, &x86_slice),
            ]),
        )
        .unwrap();
        write_bundle_plist(
            &app.join("Info.plist"),
            "dev.xcloom.fixture.App",
            "App",
            "APPL",
        );
        sign_app(&app);

        // 1. Completely mismatched UUID in App.app.dSYM.
        write_dsym(
            &a,
            "App.app.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, wrong_uuid),
        );
        let err1 = format!(
            "{:#}",
            verify_direct_archive(&a, ApplePlatform::MacOs, false).unwrap_err()
        );
        assert!(
            err1.contains("dSYM UUID mismatch")
                && err1.contains("App.app/App")
                && err1.contains("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA")
                && err1.contains("CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC"),
            "expected mismatch listing expected and actual UUIDs, got: {err1}"
        );

        // 2. Partial slice match: arm64 matches, x86_64 missing -> must still fail.
        write_dsym(
            &a,
            "App.app.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, arm_uuid),
        );
        let err2 = format!(
            "{:#}",
            verify_direct_archive(&a, ApplePlatform::MacOs, false).unwrap_err()
        );
        assert!(
            err2.contains("dSYM UUID mismatch")
                && err2.contains("x86_64:BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB"),
            "expected per-slice mismatch for missing x86_64 UUID, got: {err2}"
        );

        // 3. Per-slice UUID-named dSYMs across two separate .dSYM bundles -> passes.
        fs::remove_dir_all(a.join("dSYMs/App.app.dSYM")).unwrap();
        write_dsym(
            &a,
            "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, arm_uuid),
        );
        write_dsym(
            &a,
            "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_X86_64, 3, MH_DSYM, x86_uuid),
        );
        verify_direct_archive(&a, ApplePlatform::MacOs, false).unwrap();

        // 4. Universal dSYM matching both slices -> passes.
        fs::remove_dir_all(a.join("dSYMs/AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA.dSYM")).unwrap();
        fs::remove_dir_all(a.join("dSYMs/BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB.dSYM")).unwrap();
        let dsym_arm = build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, arm_uuid);
        let dsym_x86 = build_macho_64(CPU_TYPE_X86_64, 3, MH_DSYM, x86_uuid);
        write_dsym(
            &a,
            "App.app.dSYM",
            "App",
            &build_fat_macho(&[
                (CPU_TYPE_ARM64, 0, &dsym_arm),
                (CPU_TYPE_X86_64, 3, &dsym_x86),
            ]),
        );
        verify_direct_archive(&a, ApplePlatform::MacOs, false).unwrap();
    }

    #[test]
    fn rejects_nested_appex_missing_dsym_and_allows_prebuilt_framework_and_libswift_without_dsym() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("NestedMissing.xcarchive");
        fs::create_dir_all(&a).unwrap();
        write_info(&a, Some("Applications/App.app"));
        let app = a.join("Products/Applications/App.app");

        let app_uuid = [0x12u8; 16];
        let ext_uuid = [0x34u8; 16];
        let fw_uuid = [0x56u8; 16];
        let wrong_fw_uuid = [0x78u8; 16];
        let swift_rt_uuid = [0x9Au8; 16];
        create_ios_app_with_main_binary(&app, app_uuid);

        let appex = app.join("PlugIns/ShareExt.appex");
        fs::create_dir_all(&appex).unwrap();
        fs::write(
            appex.join("ShareExt"),
            build_macho_64(CPU_TYPE_ARM64, 0, MH_EXECUTE, ext_uuid),
        )
        .unwrap();
        write_bundle_plist(
            &appex.join("Info.plist"),
            "dev.xcloom.fixture.App.ShareExt",
            "ShareExt",
            "XPC!",
        );

        let fw = app.join("Frameworks/PrebuiltSDK.framework");
        fs::create_dir_all(&fw).unwrap();
        fs::write(
            fw.join("PrebuiltSDK"),
            build_macho_64(CPU_TYPE_ARM64, 0, MH_DYLIB, fw_uuid),
        )
        .unwrap();
        write_bundle_plist(
            &fw.join("Info.plist"),
            "dev.xcloom.fixture.PrebuiltSDK",
            "PrebuiltSDK",
            "FMWK",
        );

        // Apple Swift runtime compat dylib shipped stripped without a dSYM.
        fs::write(
            app.join("Frameworks/libswiftCore.dylib"),
            build_macho_64(CPU_TYPE_ARM64, 0, MH_DYLIB, swift_rt_uuid),
        )
        .unwrap();

        sign_app(&app);
        write_dsym(
            &a,
            "App.app.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, app_uuid),
        );

        // Missing ShareExt.appex dSYM fails; prebuilt framework and libswiftCore.dylib are NOT
        // flagged when no dSYM is present for them.
        let err = format!(
            "{:#}",
            verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap_err()
        );
        assert!(
            err.contains("PlugIns/ShareExt.appex/ShareExt")
                && err.contains("34343434-3434-3434-3434-343434343434"),
            "expected missing appex dSYM diagnostic, got: {err}"
        );
        assert!(
            !err.contains("PrebuiltSDK.framework") && !err.contains("libswiftCore.dylib"),
            "prebuilt framework and libswift runtime dylib without dSYMs must not fail: {err}"
        );

        // Supply matching ShareExt.appex.dSYM -> archive now passes even without PrebuiltSDK or
        // libswiftCore dSYMs.
        write_dsym(
            &a,
            "ShareExt.appex.dSYM",
            "ShareExt",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, ext_uuid),
        );
        verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap();

        // Adding a matching-named PrebuiltSDK.framework.dSYM with a mismatched UUID fails.
        write_dsym(
            &a,
            "PrebuiltSDK.framework.dSYM",
            "PrebuiltSDK",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, wrong_fw_uuid),
        );
        let mismatch = format!(
            "{:#}",
            verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap_err()
        );
        assert!(
            mismatch.contains("PrebuiltSDK.framework/PrebuiltSDK")
                && mismatch.contains("56565656-5656-5656-5656-565656565656")
                && mismatch.contains("78787878-7878-7878-7878-787878787878"),
            "mismatched framework dSYM must fail explicitly, got: {mismatch}"
        );
    }

    #[test]
    fn rejects_partial_lc_uuid_omission_and_survives_symlink_cycles() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("PartialUuid.xcarchive");
        fs::create_dir_all(&a).unwrap();
        write_info(&a, Some("Applications/App.app"));
        let app = a.join("Products/Applications/App.app");
        fs::create_dir_all(app.join("PlugIns")).unwrap();

        let arm_uuid = [0x21u8; 16];
        let arm_slice = build_macho_64(CPU_TYPE_ARM64, 0, MH_EXECUTE, arm_uuid);
        // Valid x86_64 slice with __TEXT and __LINKEDIT, but omitting LC_UUID (ncmds=2).
        let mut x86_no_uuid = build_macho_64(CPU_TYPE_X86_64, 3, MH_EXECUTE, [0u8; 16]);
        x86_no_uuid[16..20].copy_from_slice(&2u32.to_le_bytes());
        x86_no_uuid[20..24].copy_from_slice(&(152u32 + 72u32).to_le_bytes());
        x86_no_uuid[256..280].fill(0);

        fs::write(
            app.join("App"),
            build_fat_macho(&[
                (CPU_TYPE_ARM64, 0, &arm_slice),
                (CPU_TYPE_X86_64, 3, &x86_no_uuid),
            ]),
        )
        .unwrap();
        write_bundle_plist(
            &app.join("Info.plist"),
            "dev.xcloom.fixture.App",
            "App",
            "APPL",
        );
        sign_app(&app);
        write_dsym(
            &a,
            "App.app.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, arm_uuid),
        );

        let err = format!(
            "{:#}",
            verify_direct_archive(&a, ApplePlatform::MacOs, false).unwrap_err()
        );
        assert!(
            err.contains("missing LC_UUID in architecture slice") && err.contains("x86_64"),
            "expected partial LC_UUID omission diagnostic for x86_64, got: {err}"
        );

        // Symlink cycle inside PlugIns/ must not overflow the stack in discover_executable_bundles.
        #[cfg(unix)]
        std::os::unix::fs::symlink("..", app.join("PlugIns/Cycle.appex")).unwrap();
        let discovered = discover_executable_bundles(&a.join("Products/Applications"));
        assert_eq!(discovered, vec![app]);
    }

    #[test]
    fn assemble_and_stamp_copies_dylib_dsym_and_passes_verify_direct_archive() {
        let td = tempfile::tempdir().unwrap();
        let products = td.path().join("Build/Products/Release-iphoneos");
        let app_src = products.join("App.app");
        let app_uuid = [0x41u8; 16];
        let dylib_uuid = [0x42u8; 16];
        let prebuilt_uuid = [0x43u8; 16];

        create_ios_app_with_main_binary(&app_src, app_uuid);
        fs::create_dir_all(app_src.join("Frameworks/Prebuilt.framework")).unwrap();
        fs::write(
            app_src.join("Frameworks/libHelper.dylib"),
            build_macho_64(CPU_TYPE_ARM64, 0, MH_DYLIB, dylib_uuid),
        )
        .unwrap();
        fs::write(
            app_src.join("Frameworks/Prebuilt.framework/Prebuilt"),
            build_macho_64(CPU_TYPE_ARM64, 0, MH_DYLIB, prebuilt_uuid),
        )
        .unwrap();
        write_bundle_plist(
            &app_src.join("Frameworks/Prebuilt.framework/Info.plist"),
            "dev.xcloom.fixture.Prebuilt",
            "Prebuilt",
            "FMWK",
        );
        // Place matching .dSYMs for App.app and libHelper.dylib in DerivedData products,
        // intentionally omitting Prebuilt.framework.dSYM.
        let write_prod_dsym = |name: &str, dwarf: &str, bytes: &[u8]| {
            let dir = products.join(name).join("Contents/Resources/DWARF");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(dwarf), bytes).unwrap();
        };
        write_prod_dsym(
            "App.app.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, app_uuid),
        );
        write_prod_dsym(
            "libHelper.dylib.dSYM",
            "libHelper.dylib",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, dylib_uuid),
        );

        // Sign products before assembly (`skip_resign: true` preserves signed products byte-for-byte
        // without running external `strip`).
        sign_app(&app_src);

        let archive_out = td.path().join("Out/App.xcarchive");
        fs::create_dir_all(archive_out.parent().unwrap()).unwrap();
        let opts = xcloom_pack::archive::AssembleArchiveOptions {
            archive_path: archive_out.clone(),
            build_number: "1".into(),
            commit_sha: String::new(),
            commit_plist_key: None,
            resign_identity: String::new(),
            assemble_from_derived_data: None,
            configuration: "Release".into(),
            scheme: "App".into(),
            platform: ApplePlatform::Ios,
            allow_async_dsym: false,
            skip_resign: true,
            extra_app_info_plist_defaults: BTreeMap::new(),
        };
        let _rep =
            xcloom_pack::archive::assemble_and_stamp_archive_from_products(&opts, &products, None)
                .unwrap();
        assert!(
            archive_out.join("dSYMs/libHelper.dylib.dSYM").is_dir(),
            "assemble_and_stamp_archive_from_products must copy libHelper.dylib.dSYM"
        );
        verify_direct_archive(&archive_out, ApplePlatform::Ios, false).unwrap();
    }

    #[test]
    fn rejects_corrupt_dsym_and_mismatched_dylib_uuid() {
        let td = tempfile::tempdir().unwrap();
        let a = td.path().join("Corrupt.xcarchive");
        fs::create_dir_all(&a).unwrap();
        write_info(&a, Some("Applications/App.app"));
        let app = a.join("Products/Applications/App.app");

        let app_uuid = [0x77u8; 16];
        let dylib_uuid = [0x88u8; 16];
        let wrong_dylib_uuid = [0x99u8; 16];
        create_ios_app_with_main_binary(&app, app_uuid);
        fs::create_dir_all(app.join("Frameworks")).unwrap();
        fs::write(
            app.join("Frameworks/libExtra.dylib"),
            build_macho_64(CPU_TYPE_ARM64, 0, MH_DYLIB, dylib_uuid),
        )
        .unwrap();
        sign_app(&app);

        write_dsym(
            &a,
            "App.app.dSYM",
            "App",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, app_uuid),
        );
        // Corrupt dSYM missing Contents/Resources/DWARF must fail explicitly.
        fs::create_dir_all(a.join("dSYMs/Broken.dSYM")).unwrap();
        let corrupt_err = format!(
            "{:#}",
            verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap_err()
        );
        assert!(
            corrupt_err.contains("Broken.dSYM"),
            "expected corrupt dSYM error, got: {corrupt_err}"
        );

        // Replace corrupt dSYM with a dSYM for libExtra.dylib carrying the wrong UUID.
        fs::remove_dir_all(a.join("dSYMs/Broken.dSYM")).unwrap();
        write_dsym(
            &a,
            "libExtra.dylib.dSYM",
            "libExtra.dylib",
            &build_macho_64(CPU_TYPE_ARM64, 0, MH_DSYM, wrong_dylib_uuid),
        );
        let dylib_err = format!(
            "{:#}",
            verify_direct_archive(&a, ApplePlatform::Ios, false).unwrap_err()
        );
        assert!(
            dylib_err.contains("Frameworks/libExtra.dylib")
                && dylib_err.contains("88888888-8888-8888-8888-888888888888")
                && dylib_err.contains("99999999-9999-9999-9999-999999999999"),
            "expected dylib UUID mismatch diagnostic, got: {dylib_err}"
        );
    }
}
