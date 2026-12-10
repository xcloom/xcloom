//! Content-addressed prebuilt split iOS runtime loader (`libXCLoomHotKernel.dylib` +
//! `libXCLoomDevOverlay.dylib`), iOS 17+ deployment-target preflight/bump logic, and the
//! Mac-less static device preview repackage/sign/IPA pipeline (Cloud Stage A).
//!
//! All file reads in this module are bounded regular-file reads (rejecting symlinks, directories,
//! FIFOs, and path escapes). Prebuilt dylibs are verified directly on the in-memory bytes read
//! once (exact byte size, constant-time SHA-256, `MH_DYLIB` `filetype == 6`, `arm64`,
//! `PLATFORM_IOS`, and `minos <= manifest.min_ios`) and passed into bundle assembly in memory to
//! eliminate path-reopen TOCTOU races.

use super::installability::validate_safe_single_component;
use super::{
    check_device_installability, ensure_not_symlink, find_bundle_info_plist_strict,
    prepare_side_by_side_app, same_filesystem_path, signing_leaf_certificate, InstallabilityReport,
    RuntimeDylibInjection, SideBySideOptions, SideBySideReport,
};
use crate::zip_parallel::pack_directory_to_ipa_zip;
use anyhow::{anyhow, bail, Context, Result};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::edge_tunnel::constant_time_eq_bytes;
use xcloom_core::fs_safe::{atomic_write_bytes, confined_join, read_bounded_regular_bytes};
use xcloom_core::macho::{
    macho_file_build_versions, parse_macho_archive_or_object_summary, MachoBuildVersion,
    MachoContainerKind, PLATFORM_IOS,
};
use xcloom_sign::{verify_signature_pure, SigningMaterial};

/// Current `manifest.json` schema version for prebuilt iOS split runtime bundles.
pub const PREBUILT_RUNTIME_MANIFEST_VERSION: u32 = 1;

/// Filename of the content-addressed manifest inside a prebuilt runtime directory.
pub const PREBUILT_RUNTIME_MANIFEST_FILENAME: &str = "manifest.json";

/// Environment variable pointing at a prebuilt iOS runtime directory containing `manifest.json`,
/// `libXCLoomHotKernel.dylib`, and `libXCLoomDevOverlay.dylib`.
pub const PREBUILT_RUNTIME_DIR_ENV: &str = "XCLOOM_PREBUILT_RUNTIME_DIR";

/// Environment variable forcing prebuilt-only runtime resolution (`1`/`true`), forbidding any
/// local `xcrun`/`swiftc` compilation fallback.
pub const PREBUILT_RUNTIME_ONLY_ENV: &str = "XCLOOM_PREBUILT_RUNTIME_ONLY";

/// Canonical bundle filename of the zero-UI hot-reload kernel dylib.
pub const HOT_KERNEL_DYLIB_NAME: &str = "libXCLoomHotKernel.dylib";

/// Canonical bundle filename of the interactive `.dev` overlay dylib.
pub const DEV_OVERLAY_DYLIB_NAME: &str = "libXCLoomDevOverlay.dylib";

/// Minimum iOS deployment target of the split runtime dylibs.
pub const RUNTIME_MIN_IOS_VERSION: &str = "17.0";

/// Structured error code emitted when an iOS bundle's deployment target is malformed/missing or
/// when an explicit target device runs an iOS version below the split runtime's floor.
pub const CODE_RUNTIME_MIN_IOS: &str = "XCLOOM-RUNTIME-MIN-IOS";

/// Structured error code emitted when a prebuilt runtime directory, manifest, or dylib fails
/// schema, confinement, staleness, Mach-O `MH_DYLIB`, or SHA-256 verification.
pub const CODE_PREBUILT_RUNTIME_INVALID: &str = "XCLOOM-PREBUILT-RUNTIME-INVALID";

/// Maximum accepted size of an app `Info.plist` when checking `MinimumOSVersion` (8 MiB).
pub const MAX_INFO_PLIST_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum accepted size of a prebuilt runtime `manifest.json` (1 MiB).
pub const MAX_PREBUILT_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Maximum accepted size of one prebuilt iOS runtime `.dylib` (64 MiB).
pub const MAX_PREBUILT_DYLIB_BYTES: u64 = 64 * 1024 * 1024;

/// Mach-O header `filetype` for a dynamically linked shared library (`MH_DYLIB`).
const MH_DYLIB: u32 = 6;

/// Parse a dotted numeric iOS version string (`"17"`, `"17.0"`, `"17.5"`, `"16.4.1"`) into
/// `(major, minor, patch)`. Rejects empty strings, whitespace, non-numeric segments, or more than
/// three dot-separated components.
pub fn parse_ios_version_tuple(raw: &str) -> Result<(u64, u64, u64)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty iOS version string");
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        bail!("invalid iOS version '{trimmed}' (expected MAJOR[.MINOR[.PATCH]])");
    }
    let mut nums = [0u64; 3];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid iOS version '{trimmed}' (non-numeric component '{part}')");
        }
        nums[idx] = part
            .parse::<u64>()
            .with_context(|| format!("iOS version component overflow in '{trimmed}'"))?;
    }
    Ok((nums[0], nums[1], nums[2]))
}

/// Result of preflighting an iOS `.app` bundle against the injected split runtime's minimum iOS
/// version (`runtime_min_ios`).
///
/// On real iOS devices, `dyld` checks an embedded dylib's `LC_BUILD_VERSION` `minos` against the
/// device's running iOS version, not the host app's `MinimumOSVersion`. An iOS 15/16 app can
/// therefore run with the iOS 17+ split runtime on an iOS 17+ test phone once the `.dev` copy's
/// `Info.plist` `MinimumOSVersion` is raised to `max(app_min_ios, runtime_min_ios)` (so older
/// iOS 15/16 phones refuse installation cleanly at install time rather than crashing in `dyld`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IosMinOsPreflight {
    /// Original app minimum iOS version read from `Info.plist` (or executable `LC_BUILD_VERSION`).
    pub app_min_ios: Option<String>,
    /// When the app targets `< runtime_min_ios`, the raised `MinimumOSVersion` to write into the
    /// `.dev` copy's `Info.plist` (`max(app_min_ios, runtime_min_ios)`).
    pub bumped_dev_min_ios: Option<String>,
    /// Non-fatal warning describing the `.dev` `MinimumOSVersion` bump and `--no-runtime` option.
    pub warning: Option<String>,
}

/// Pure inputs for [`preflight_ios_runtime_min_os_pure`].
pub(crate) struct MinOsPreflightInput<'a> {
    pub bundle_label: &'a str,
    pub info_plist_label: &'a str,
    pub is_macos_bundle: bool,
    pub root_info: &'a Dictionary,
    pub main_exe_label: &'a str,
    pub main_exe_build_versions: Option<&'a [MachoBuildVersion]>,
    pub runtime_min_ios: &'a str,
    pub target_device_os: Option<&'a str>,
    pub require_known_min_ios: bool,
}

/// Pure zero-I/O deployment-target preflight shared by [`preflight_ios_runtime_min_os`] and
/// `plan_side_by_side`.
pub(crate) fn preflight_ios_runtime_min_os_pure(
    input: &MinOsPreflightInput<'_>,
) -> Result<IosMinOsPreflight> {
    let required_str = input.runtime_min_ios.trim();
    let required = parse_ios_version_tuple(required_str)
        .with_context(|| format!("{CODE_RUNTIME_MIN_IOS}: invalid required minimum iOS version"))?;

    if let Some(dev_raw) = input
        .target_device_os
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let dev_ver = parse_ios_version_tuple(dev_raw).map_err(|err| {
            anyhow!("{CODE_RUNTIME_MIN_IOS}: invalid target device iOS version '{dev_raw}' ({err})")
        })?;
        if dev_ver < required {
            bail!(
                "{CODE_RUNTIME_MIN_IOS}: target device runs iOS '{dev_raw}', which is below the \
                 split runtime floor iOS {required_str} (dyld cannot load {HOT_KERNEL_DYLIB_NAME} \
                 + {DEV_OVERLAY_DYLIB_NAME} on iOS < {required_str}). Pass `--no-runtime` for \
                 static OTA preview on this device."
            );
        }
    }

    // macOS bundles live under `<App>.app/Contents/Info.plist` and use LSMinimumSystemVersion.
    if input.is_macos_bundle {
        return Ok(IosMinOsPreflight::default());
    }

    let classify = |detected: &str| -> Result<IosMinOsPreflight> {
        let actual = parse_ios_version_tuple(detected).map_err(|err| {
            anyhow!(
                "{CODE_RUNTIME_MIN_IOS}: invalid app MinimumOSVersion '{detected}' ({err}); \
                 pass `--no-runtime` for static OTA preview or fix MinimumOSVersion in Info.plist"
            )
        })?;
        if actual < required {
            Ok(IosMinOsPreflight {
                app_min_ios: Some(detected.to_string()),
                bumped_dev_min_ios: Some(required_str.to_string()),
                warning: Some(format!(
                    "app MinimumOSVersion '{detected}' is below the split runtime floor iOS \
                     {required_str}; raised the .dev copy's MinimumOSVersion to {required_str} \
                     so iOS {required_str}+ test devices can preview it (pass `--no-runtime` for \
                     static OTA preview on iOS {detected} devices)"
                )),
            })
        } else {
            Ok(IosMinOsPreflight {
                app_min_ios: Some(detected.to_string()),
                bumped_dev_min_ios: None,
                warning: None,
            })
        }
    };

    if let Some(raw_val) = input.root_info.get("MinimumOSVersion") {
        let min_os = raw_val
            .as_string()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "{CODE_RUNTIME_MIN_IOS}: Info.plist MinimumOSVersion is empty or non-string in {}; \
                     pass `--no-runtime` for static OTA preview or set a valid MinimumOSVersion",
                    input.info_plist_label
                )
            })?;
        return classify(min_os);
    }

    // Fallback: inspect main executable Mach-O LC_BUILD_VERSION PLATFORM_IOS minos if present.
    if let Some(bvs) = input.main_exe_build_versions {
        let mut lowest: Option<((u64, u64, u64), String)> = None;
        for bv in bvs.iter().filter(|b| b.platform_id == PLATFORM_IOS) {
            let parsed = parse_ios_version_tuple(&bv.minos).map_err(|err| {
                anyhow!(
                    "{CODE_RUNTIME_MIN_IOS}: invalid Mach-O PLATFORM_IOS minos '{}' in {} ({err})",
                    bv.minos,
                    input.main_exe_label
                )
            })?;
            if lowest.as_ref().is_none_or(|(cur, _)| parsed < *cur) {
                lowest = Some((parsed, bv.minos.clone()));
            }
        }
        if let Some((_, min_str)) = lowest {
            return classify(&min_str);
        }
    }

    if input.require_known_min_ios {
        bail!(
            "{CODE_RUNTIME_MIN_IOS}: app bundle {} omits MinimumOSVersion in Info.plist and its \
             main executable carries no parseable PLATFORM_IOS LC_BUILD_VERSION; cannot verify \
             iOS {required_str}+ runtime compatibility (set MinimumOSVersion or pass `--no-runtime`)",
            input.bundle_label
        );
    }
    Ok(IosMinOsPreflight::default())
}

/// Preflight an `.app` bundle (and optional explicit target device iOS version) against an
/// injected runtime's `runtime_min_ios` (for example `"17.0"`).
///
/// Rules:
/// - If `target_device_os` is `Some` and `< runtime_min_ios` (or malformed), fails closed with
///   [`CODE_RUNTIME_MIN_IOS`] and directs the caller to `--no-runtime`.
/// - macOS bundles (`Contents/Info.plist`) return an empty preflight result.
/// - Reads `Info.plist` via a bounded regular-file read confined to `app_dir`.
/// - If `MinimumOSVersion` is present and empty/non-string/malformed, fails closed with
///   [`CODE_RUNTIME_MIN_IOS`].
/// - If `MinimumOSVersion` is `< runtime_min_ios`, returns `bumped_dev_min_ios = Some(runtime_min_ios)`
///   plus a clear warning so the `.dev` copy raises `MinimumOSVersion` for iOS 17+ test devices.
/// - If `Info.plist` omits `MinimumOSVersion`, inspects the main executable's Mach-O
///   `LC_BUILD_VERSION` (`PLATFORM_IOS`). If neither `Info.plist` nor the executable yields a
///   parseable iOS deployment target and `require_known_min_ios` is `true`, fails closed with
///   [`CODE_RUNTIME_MIN_IOS`].
pub fn preflight_ios_runtime_min_os(
    app_dir: &Path,
    runtime_min_ios: &str,
    target_device_os: Option<&str>,
    require_known_min_ios: bool,
) -> Result<IosMinOsPreflight> {
    let required_str = runtime_min_ios.trim();
    let required = parse_ios_version_tuple(required_str)
        .with_context(|| format!("{CODE_RUNTIME_MIN_IOS}: invalid required minimum iOS version"))?;

    if let Some(dev_raw) = target_device_os.map(str::trim).filter(|s| !s.is_empty()) {
        let dev_ver = parse_ios_version_tuple(dev_raw).map_err(|err| {
            anyhow!("{CODE_RUNTIME_MIN_IOS}: invalid target device iOS version '{dev_raw}' ({err})")
        })?;
        if dev_ver < required {
            bail!(
                "{CODE_RUNTIME_MIN_IOS}: target device runs iOS '{dev_raw}', which is below the \
                 split runtime floor iOS {required_str} (dyld cannot load {HOT_KERNEL_DYLIB_NAME} \
                 + {DEV_OVERLAY_DYLIB_NAME} on iOS < {required_str}). Pass `--no-runtime` for \
                 static OTA preview on this device."
            );
        }
    }

    let Some(app_sm) = ensure_not_symlink(app_dir, "app bundle")? else {
        bail!("app bundle directory does not exist: {}", app_dir.display());
    };
    if !app_sm.is_dir() {
        bail!("app bundle path is not a directory: {}", app_dir.display());
    }
    let Some(info_path) = find_bundle_info_plist_strict(app_dir)? else {
        if require_known_min_ios {
            bail!(
                "{CODE_RUNTIME_MIN_IOS}: missing Info.plist in {}; cannot verify iOS deployment \
                 target for iOS {required_str}+ runtime injection (pass `--no-runtime` to skip \
                 runtime injection)",
                app_dir.display()
            );
        }
        return Ok(IosMinOsPreflight::default());
    };
    let is_macos_bundle = info_path
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n == "Contents");
    if is_macos_bundle {
        return Ok(IosMinOsPreflight::default());
    }

    let canon_app = fs::canonicalize(app_dir)
        .with_context(|| format!("canonicalizing app bundle {}", app_dir.display()))?;
    let info_bytes = read_bounded_regular_bytes(&info_path, MAX_INFO_PLIST_BYTES, Some(&canon_app))
        .map_err(|e| e.into_anyhow("app Info.plist", &info_path, Some(&canon_app), None))?;
    let plist_val: Value = plist::from_bytes(&info_bytes)
        .with_context(|| format!("parsing Info.plist in {}", info_path.display()))?;
    let dict = plist_val.as_dictionary().ok_or_else(|| {
        anyhow!(
            "root Info.plist is not a dictionary in {}",
            info_path.display()
        )
    })?;

    let mut exe_label = String::new();
    let mut exe_bvs: Option<Vec<MachoBuildVersion>> = None;
    if dict.get("MinimumOSVersion").is_none()
        && let Some(exe_name) = dict
            .get("CFBundleExecutable")
            .and_then(Value::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\') && !s.contains(".."))
    {
        let joined = confined_join(&canon_app, Path::new(exe_name)).ok();
        if let Some(exe_path) = joined
            && ensure_not_symlink(&exe_path, "main executable")?.is_some_and(|m| m.is_file())
        {
            exe_label = exe_path.display().to_string();
            exe_bvs = macho_file_build_versions(&exe_path).ok();
        }
    }

    preflight_ios_runtime_min_os_pure(&MinOsPreflightInput {
        bundle_label: &app_dir.display().to_string(),
        info_plist_label: &info_path.display().to_string(),
        is_macos_bundle,
        root_info: dict,
        main_exe_label: &exe_label,
        main_exe_build_versions: exe_bvs.as_deref(),
        runtime_min_ios: required_str,
        target_device_os,
        require_known_min_ios,
    })
}

/// One prebuilt runtime dylib entry inside [`PrebuiltIosRuntimeManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrebuiltDylibEntry {
    pub filename: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Content-addressed manifest describing a prebuilt `arm64-apple-ios17.0` split runtime pair
/// (`libXCLoomHotKernel.dylib` + `libXCLoomDevOverlay.dylib`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrebuiltIosRuntimeManifest {
    pub schema_version: u32,
    pub swift_version: String,
    pub sdk_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_build_version: Option<String>,
    /// Canonical SHA-256 over all embedded Swift/C split runtime sources compiled into this pair.
    pub source_sha256: String,
    pub min_ios: String,
    pub arch: String,
    pub kernel: PrebuiltDylibEntry,
    pub overlay: PrebuiltDylibEntry,
}

/// Provenance metadata supplied when constructing a [`PrebuiltIosRuntimeManifest`] from compiled
/// dylibs on disk.
#[derive(Debug, Clone, Copy)]
pub struct PrebuiltManifestMetadata<'a> {
    pub swift_version: &'a str,
    pub sdk_version: &'a str,
    pub sdk_build_version: Option<&'a str>,
    pub source_sha256: &'a str,
    pub min_ios: &'a str,
}

/// A runtime dylib whose bytes have already been read once, confined, SHA-256-verified, and
/// validated as an `arm64` `PLATFORM_IOS` `MH_DYLIB`, carried in memory into bundle assembly so
/// there is no second path-reopen TOCTOU window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRuntimeDylib {
    pub bundle_filename: String,
    pub min_ios: String,
    pub bytes: Vec<u8>,
}

/// One runtime dylib loaded once into memory for `prepare_side_by_side_app`.
pub(crate) struct ResolvedRuntimePayload {
    pub(crate) bundle_filename: String,
    pub(crate) bytes: Vec<u8>,
}

fn validate_bundle_dylib_filename(raw: &str) -> Result<String> {
    validate_safe_single_component(raw, "inject_runtime_dylibs bundle_filename", None)
}

/// Load runtime dylib payloads once into memory (preferring already-verified in-memory
/// `verified_runtime_dylibs`, else reading `inject_runtime_dylibs` once via bounded regular-file
/// reads) and compute the highest `PLATFORM_IOS` `minos` required across all loaded dylibs.
pub(crate) fn load_runtime_payloads_for_injection(
    verified: &[VerifiedRuntimeDylib],
    paths: &[RuntimeDylibInjection],
) -> Result<(Vec<ResolvedRuntimePayload>, Option<String>)> {
    let mut payloads = Vec::new();
    let mut max_minos: Option<((u64, u64, u64), String)> = None;
    let mut record_minos = |minos: &str| {
        if let Ok(parsed) = parse_ios_version_tuple(minos)
            && max_minos.as_ref().is_none_or(|(cur, _)| parsed > *cur)
        {
            max_minos = Some((parsed, minos.to_string()));
        }
    };

    if !verified.is_empty() {
        for v in verified {
            let fname = validate_bundle_dylib_filename(&v.bundle_filename)?;
            record_minos(&v.min_ios);
            payloads.push(ResolvedRuntimePayload {
                bundle_filename: fname,
                bytes: v.bytes.clone(),
            });
        }
    } else {
        for inj in paths {
            let fname = validate_bundle_dylib_filename(&inj.bundle_filename)?;
            let Some(rt_sm) = ensure_not_symlink(&inj.source, "inject_runtime_dylibs source")?
            else {
                bail!(
                    "inject_runtime_dylibs source does not exist: {}",
                    inj.source.display()
                );
            };
            if !rt_sm.is_file() {
                bail!(
                    "inject_runtime_dylibs source is not a regular file: {}",
                    inj.source.display()
                );
            }
            let bytes = read_bounded_regular_bytes(&inj.source, MAX_PREBUILT_DYLIB_BYTES, None)
                .map_err(|e| e.into_anyhow("runtime dylib", &inj.source, None, None))?;
            if let Some(minos) = extract_ios_dylib_min_ios_bytes(&bytes) {
                record_minos(&minos);
            }
            payloads.push(ResolvedRuntimePayload {
                bundle_filename: fname,
                bytes,
            });
        }
    }

    Ok((payloads, max_minos.map(|(_, s)| s)))
}

/// Verified prebuilt runtime bundle loaded from disk with exact byte-size, SHA-256, `MH_DYLIB`,
/// `PLATFORM_IOS`, `minos <= manifest.min_ios`, and `source_sha256` checks passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrebuiltIosRuntime {
    pub manifest: PrebuiltIosRuntimeManifest,
    pub root_dir: PathBuf,
    pub kernel_path: PathBuf,
    pub overlay_path: PathBuf,
    pub injections: Vec<RuntimeDylibInjection>,
    pub verified_dylibs: Vec<VerifiedRuntimeDylib>,
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_entry_metadata(entry: &PrebuiltDylibEntry, expected_filename: &str) -> Result<()> {
    if entry.filename != expected_filename {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: manifest entry filename '{}' does not match expected '{expected_filename}'",
            entry.filename
        );
    }
    if !is_valid_sha256_hex(&entry.sha256) {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: manifest entry '{expected_filename}' has invalid sha256 '{}' (expected 64 lowercase hex digits)",
            entry.sha256
        );
    }
    if entry.bytes == 0 || entry.bytes > MAX_PREBUILT_DYLIB_BYTES {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: manifest entry '{expected_filename}' has invalid byte length {} (must be in 1..={MAX_PREBUILT_DYLIB_BYTES})",
            entry.bytes
        );
    }
    Ok(())
}

/// Validate manifest schema, toolchain fields, `source_sha256`, `min_ios >= 17.0`, `arch == "arm64"`,
/// and dylib metadata (without reading dylib files from disk).
pub fn validate_prebuilt_manifest(manifest: &PrebuiltIosRuntimeManifest) -> Result<()> {
    if manifest.schema_version != PREBUILT_RUNTIME_MANIFEST_VERSION {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: unsupported prebuilt runtime manifest schema_version {} (expected {PREBUILT_RUNTIME_MANIFEST_VERSION})",
            manifest.schema_version
        );
    }
    if manifest.swift_version.trim().is_empty() {
        bail!("{CODE_PREBUILT_RUNTIME_INVALID}: manifest missing non-empty swift_version");
    }
    if manifest.sdk_version.trim().is_empty() {
        bail!("{CODE_PREBUILT_RUNTIME_INVALID}: manifest missing non-empty sdk_version");
    }
    if manifest.arch != "arm64" {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: unsupported prebuilt runtime arch '{}' (expected 'arm64')",
            manifest.arch
        );
    }
    let min_ver = parse_ios_version_tuple(&manifest.min_ios).map_err(|err| {
        anyhow!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: invalid manifest min_ios '{}' ({err})",
            manifest.min_ios
        )
    })?;
    let floor = parse_ios_version_tuple(RUNTIME_MIN_IOS_VERSION)?;
    if min_ver < floor {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: manifest min_ios '{}' is below required floor {RUNTIME_MIN_IOS_VERSION}",
            manifest.min_ios
        );
    }
    if !is_valid_sha256_hex(&manifest.source_sha256) {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: manifest source_sha256 '{}' is not 64 lowercase hex digits",
            manifest.source_sha256
        );
    }
    validate_entry_metadata(&manifest.kernel, HOT_KERNEL_DYLIB_NAME)?;
    validate_entry_metadata(&manifest.overlay, DEV_OVERLAY_DYLIB_NAME)?;
    Ok(())
}

/// Extract the `PLATFORM_IOS` `minos` from an in-memory Mach-O dylib buffer if it carries a
/// parseable `arm64` `MH_DYLIB` `PLATFORM_IOS` slice.
pub(crate) fn extract_ios_dylib_min_ios_bytes(bytes: &[u8]) -> Option<String> {
    let summary = parse_macho_archive_or_object_summary(bytes).ok()?;
    if !matches!(
        summary.kind,
        MachoContainerKind::ThinObject | MachoContainerKind::FatBinary
    ) {
        return None;
    }
    summary.slices.iter().find_map(|s| {
        (s.arch == "arm64" && s.filetype == MH_DYLIB)
            .then(|| {
                s.build_versions
                    .iter()
                    .find(|bv| bv.platform_id == PLATFORM_IOS)
                    .map(|bv| bv.minos.clone())
            })
            .flatten()
    })
}

/// Verify already-read dylib bytes directly in memory (zero path reopen / zero TOCTOU):
/// requires `ThinObject | FatBinary` (rejecting static `.a` archives), an `arm64` slice with
/// `filetype == MH_DYLIB (6)` and `PLATFORM_IOS` `LC_BUILD_VERSION`, and `minos <= max_minos`.
fn verify_ios_arm64_dylib_bytes(bytes: &[u8], label: &str, max_minos: &str) -> Result<String> {
    let max_tuple = parse_ios_version_tuple(max_minos).map_err(|err| {
        anyhow!("{CODE_PREBUILT_RUNTIME_INVALID}: invalid manifest min_ios '{max_minos}' ({err})")
    })?;
    let summary = parse_macho_archive_or_object_summary(bytes).map_err(|err| {
        anyhow!("{CODE_PREBUILT_RUNTIME_INVALID}: {label} is not a valid Mach-O binary: {err:#}")
    })?;
    if !matches!(
        summary.kind,
        MachoContainerKind::ThinObject | MachoContainerKind::FatBinary
    ) {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: {label} has unsupported Mach-O container kind {:?} (expected thin or fat dylib)",
            summary.kind
        );
    }
    let slice = summary
        .slices
        .iter()
        .find(|s| s.arch == "arm64")
        .ok_or_else(|| {
            anyhow!("{CODE_PREBUILT_RUNTIME_INVALID}: {label} lacks an arm64 Mach-O slice")
        })?;
    if slice.filetype != MH_DYLIB {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: {label} has Mach-O filetype {} (expected MH_DYLIB={MH_DYLIB})",
            slice.filetype
        );
    }
    let bv = slice
        .build_versions
        .iter()
        .find(|b| b.platform_id == PLATFORM_IOS)
        .ok_or_else(|| {
            anyhow!(
                "{CODE_PREBUILT_RUNTIME_INVALID}: {label} lacks a PLATFORM_IOS LC_BUILD_VERSION slice"
            )
        })?;
    let actual_tuple = parse_ios_version_tuple(&bv.minos).map_err(|err| {
        anyhow!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: {label} has invalid LC_BUILD_VERSION minos '{}' ({err})",
            bv.minos
        )
    })?;
    if actual_tuple > max_tuple {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: {label} LC_BUILD_VERSION minos '{}' exceeds manifest min_ios '{max_minos}'",
            bv.minos
        );
    }
    Ok(bv.minos.clone())
}

fn verify_prebuilt_dylib_file(
    canon_root: &Path,
    entry: &PrebuiltDylibEntry,
    manifest_min_ios: &str,
) -> Result<(PathBuf, Vec<u8>, String)> {
    let dylib_path = confined_join(canon_root, Path::new(&entry.filename)).map_err(|err| {
        anyhow!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: refusing prebuilt dylib path '{}': {err:#}",
            entry.filename
        )
    })?;
    let bytes = read_bounded_regular_bytes(&dylib_path, MAX_PREBUILT_DYLIB_BYTES, Some(canon_root))
        .map_err(|err| {
            anyhow!(
                "{CODE_PREBUILT_RUNTIME_INVALID}: failed reading prebuilt dylib '{}': {}",
                entry.filename,
                err.short_reason()
            )
        })?;
    if bytes.len() as u64 != entry.bytes {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: prebuilt dylib '{}' byte size mismatch (expected {} bytes, got {} bytes)",
            entry.filename,
            entry.bytes,
            bytes.len()
        );
    }
    let actual_sha = hex::encode(Sha256::digest(&bytes));
    if !constant_time_eq_bytes(actual_sha.as_bytes(), entry.sha256.as_bytes()) {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: prebuilt dylib '{}' SHA-256 mismatch (expected {}, got {})",
            entry.filename,
            entry.sha256,
            actual_sha
        );
    }
    let dylib_minos = verify_ios_arm64_dylib_bytes(&bytes, &entry.filename, manifest_min_ios)?;
    Ok((dylib_path, bytes, dylib_minos))
}

/// Inspect `libXCLoomHotKernel.dylib` and `libXCLoomDevOverlay.dylib` in `dir`, verify both in
/// memory as valid `arm64` `PLATFORM_IOS` `MH_DYLIB` binaries with `minos <= meta.min_ios`, and
/// construct a validated [`PrebuiltIosRuntimeManifest`].
pub fn build_prebuilt_ios_runtime_manifest_from_dir(
    dir: &Path,
    meta: &PrebuiltManifestMetadata<'_>,
) -> Result<PrebuiltIosRuntimeManifest> {
    let Some(sm) = ensure_not_symlink(dir, "prebuilt runtime directory")? else {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: prebuilt runtime directory does not exist: {}",
            dir.display()
        );
    };
    if !sm.is_dir() {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: prebuilt runtime path is not a directory: {}",
            dir.display()
        );
    }
    let canon_dir = fs::canonicalize(dir)
        .with_context(|| format!("canonicalizing prebuilt runtime dir {}", dir.display()))?;
    let min_ios = meta.min_ios.trim();

    let measure = |filename: &str| -> Result<PrebuiltDylibEntry> {
        let p = confined_join(&canon_dir, Path::new(filename))?;
        let data = read_bounded_regular_bytes(&p, MAX_PREBUILT_DYLIB_BYTES, Some(&canon_dir))
            .map_err(|e| e.into_anyhow(filename, &p, Some(&canon_dir), None))?;
        let _ = verify_ios_arm64_dylib_bytes(&data, filename, min_ios)?;
        Ok(PrebuiltDylibEntry {
            filename: filename.to_string(),
            sha256: hex::encode(Sha256::digest(&data)),
            bytes: data.len() as u64,
        })
    };

    let manifest = PrebuiltIosRuntimeManifest {
        schema_version: PREBUILT_RUNTIME_MANIFEST_VERSION,
        swift_version: meta.swift_version.trim().to_string(),
        sdk_version: meta.sdk_version.trim().to_string(),
        sdk_build_version: meta
            .sdk_build_version
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        source_sha256: meta.source_sha256.trim().to_string(),
        min_ios: min_ios.to_string(),
        arch: "arm64".to_string(),
        kernel: measure(HOT_KERNEL_DYLIB_NAME)?,
        overlay: measure(DEV_OVERLAY_DYLIB_NAME)?,
    };
    validate_prebuilt_manifest(&manifest)?;
    Ok(manifest)
}

/// Validate and atomically write `manifest.json` inside `dir`.
pub fn write_prebuilt_ios_runtime_manifest(
    dir: &Path,
    manifest: &PrebuiltIosRuntimeManifest,
) -> Result<PathBuf> {
    validate_prebuilt_manifest(manifest)?;
    fs::create_dir_all(dir)
        .with_context(|| format!("creating prebuilt runtime dir {}", dir.display()))?;
    let canon_dir = fs::canonicalize(dir)
        .with_context(|| format!("canonicalizing prebuilt runtime dir {}", dir.display()))?;
    let manifest_path = confined_join(&canon_dir, Path::new(PREBUILT_RUNTIME_MANIFEST_FILENAME))?;
    let mut json_bytes =
        serde_json::to_vec_pretty(manifest).context("serializing prebuilt runtime manifest")?;
    json_bytes.push(b'\n');
    atomic_write_bytes(&manifest_path, &json_bytes)?;
    Ok(manifest_path)
}

/// Load and strictly verify a prebuilt split iOS runtime directory (`manifest.json` +
/// `libXCLoomHotKernel.dylib` + `libXCLoomDevOverlay.dylib`).
///
/// Fails closed on missing files, symlink escapes, schema errors, byte-size or SHA-256 mismatches,
/// wrong Mach-O container/filetype/arch/platform, `minos > manifest.min_ios`, or (when
/// `expected_source_sha256` is `Some`) `source_sha256` staleness.
pub fn load_verified_prebuilt_ios_runtime(
    dir: &Path,
    include_overlay: bool,
    expected_source_sha256: Option<&str>,
) -> Result<VerifiedPrebuiltIosRuntime> {
    let Some(dir_sm) = ensure_not_symlink(dir, "prebuilt runtime directory")? else {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: prebuilt runtime directory does not exist: {}",
            dir.display()
        );
    };
    if !dir_sm.is_dir() {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: prebuilt runtime path is not a directory: {}",
            dir.display()
        );
    }
    let canon_dir = fs::canonicalize(dir)
        .with_context(|| format!("canonicalizing prebuilt runtime dir {}", dir.display()))?;
    let manifest_path = confined_join(&canon_dir, Path::new(PREBUILT_RUNTIME_MANIFEST_FILENAME))
        .map_err(|err| {
            anyhow!("{CODE_PREBUILT_RUNTIME_INVALID}: invalid manifest path: {err:#}")
        })?;
    let manifest_bytes = read_bounded_regular_bytes(
        &manifest_path,
        MAX_PREBUILT_MANIFEST_BYTES,
        Some(&canon_dir),
    )
    .map_err(|err| {
        anyhow!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: failed reading {}: {}",
            manifest_path.display(),
            err.short_reason()
        )
    })?;
    let manifest: PrebuiltIosRuntimeManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|err| {
            anyhow!(
                "{CODE_PREBUILT_RUNTIME_INVALID}: invalid JSON in {}: {err}",
                manifest_path.display()
            )
        })?;
    validate_prebuilt_manifest(&manifest)?;

    if let Some(expected_src) = expected_source_sha256
        && !constant_time_eq_bytes(manifest.source_sha256.as_bytes(), expected_src.as_bytes())
    {
        bail!(
            "{CODE_PREBUILT_RUNTIME_INVALID}: prebuilt runtime source_sha256 '{}' does not match \
             this xcloom build ('{expected_src}'); rebuild with `scripts/build-prebuilt-runtime.sh` \
             or unset {PREBUILT_RUNTIME_DIR_ENV}",
            manifest.source_sha256
        );
    }

    // Always verify BOTH paired dylibs against the manifest so partial/corrupted bundles fail fast.
    let (kernel_path, kernel_bytes, kernel_minos) =
        verify_prebuilt_dylib_file(&canon_dir, &manifest.kernel, &manifest.min_ios)?;
    let (overlay_path, overlay_bytes, overlay_minos) =
        verify_prebuilt_dylib_file(&canon_dir, &manifest.overlay, &manifest.min_ios)?;

    let mut injections = vec![RuntimeDylibInjection {
        source: kernel_path.clone(),
        bundle_filename: HOT_KERNEL_DYLIB_NAME.to_string(),
    }];
    let mut verified_dylibs = vec![VerifiedRuntimeDylib {
        bundle_filename: HOT_KERNEL_DYLIB_NAME.to_string(),
        min_ios: kernel_minos,
        bytes: kernel_bytes,
    }];
    if include_overlay {
        injections.push(RuntimeDylibInjection {
            source: overlay_path.clone(),
            bundle_filename: DEV_OVERLAY_DYLIB_NAME.to_string(),
        });
        verified_dylibs.push(VerifiedRuntimeDylib {
            bundle_filename: DEV_OVERLAY_DYLIB_NAME.to_string(),
            min_ios: overlay_minos,
            bytes: overlay_bytes,
        });
    }
    Ok(VerifiedPrebuiltIosRuntime {
        manifest,
        root_dir: canon_dir,
        kernel_path,
        overlay_path,
        injections,
        verified_dylibs,
    })
}

/// Parse an env-style boolean flag (`1`, `true`, `yes`, `on` case-insensitive).
pub fn parse_env_bool_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Whether `XCLOOM_PREBUILT_RUNTIME_ONLY` forces prebuilt-only resolution without invoking
/// `xcrun`/`swiftc`.
pub fn prebuilt_runtime_only_enabled() -> bool {
    std::env::var(PREBUILT_RUNTIME_ONLY_ENV)
        .ok()
        .is_some_and(|v| parse_env_bool_flag(&v))
}

/// Pure, injectable discovery of a prebuilt iOS runtime directory.
///
/// Precedence:
/// 1. `explicit` (fails closed if missing or lacks `manifest.json`)
/// 2. `env_dir` (`XCLOOM_PREBUILT_RUNTIME_DIR`, fails closed if non-empty and missing/incomplete)
/// 3. Bundled locations relative to `exe_path` (and its canonical path if symlinked, e.g. Homebrew):
///    - `<exe_dir>/runtime/ios`
///    - `<exe_dir>/../share/xcloom/runtime/ios`
pub fn discover_prebuilt_ios_runtime_dir_with(
    explicit: Option<&Path>,
    env_dir: Option<&str>,
    exe_path: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let check_configured = |p: &Path, source_label: &str| -> Result<PathBuf> {
        let Some(sm) = ensure_not_symlink(p, source_label)? else {
            bail!(
                "{CODE_PREBUILT_RUNTIME_INVALID}: {source_label} does not exist: {}",
                p.display()
            );
        };
        if !sm.is_dir() {
            bail!(
                "{CODE_PREBUILT_RUNTIME_INVALID}: {source_label} is not a directory: {}",
                p.display()
            );
        }
        let manifest = p.join(PREBUILT_RUNTIME_MANIFEST_FILENAME);
        if !ensure_not_symlink(&manifest, "prebuilt runtime manifest")?.is_some_and(|m| m.is_file())
        {
            bail!(
                "{CODE_PREBUILT_RUNTIME_INVALID}: {source_label} '{}' is missing {PREBUILT_RUNTIME_MANIFEST_FILENAME}",
                p.display()
            );
        }
        Ok(p.to_path_buf())
    };

    if let Some(p) = explicit {
        return Ok(Some(check_configured(p, "explicit prebuilt runtime dir")?));
    }
    if let Some(raw) = env_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(check_configured(
            Path::new(raw),
            PREBUILT_RUNTIME_DIR_ENV,
        )?));
    }

    let mut exe_roots = Vec::new();
    if let Some(exe) = exe_path {
        exe_roots.push(exe.to_path_buf());
        if let Ok(canon) = fs::canonicalize(exe)
            && canon != exe
        {
            exe_roots.push(canon);
        }
    }

    let mut candidates = Vec::new();
    for root in exe_roots {
        if let Some(exe_dir) = root.parent() {
            candidates.push(exe_dir.join("runtime").join("ios"));
            if let Some(prefix) = exe_dir.parent() {
                candidates.push(
                    prefix
                        .join("share")
                        .join("xcloom")
                        .join("runtime")
                        .join("ios"),
                );
            }
        }
    }

    for cand in candidates {
        if let Ok(Some(sm)) = ensure_not_symlink(&cand, "prebuilt runtime candidate")
            && sm.is_dir()
        {
            let manifest = cand.join(PREBUILT_RUNTIME_MANIFEST_FILENAME);
            if let Ok(Some(msm)) = ensure_not_symlink(&manifest, "prebuilt runtime manifest")
                && msm.is_file()
            {
                return Ok(Some(cand));
            }
        }
    }
    Ok(None)
}

/// Discover a prebuilt iOS runtime directory using the process environment and running binary path.
pub fn discover_prebuilt_ios_runtime_dir(explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    let env_dir = std::env::var(PREBUILT_RUNTIME_DIR_ENV).ok();
    let exe_path = std::env::current_exe().ok();
    discover_prebuilt_ios_runtime_dir_with(explicit, env_dir.as_deref(), exe_path.as_deref())
}

/// Runtime injection strategy for [`repackage_app_to_dev_ipa_macless`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaclessRuntimeMode {
    /// Static OTA preview without runtime dylib injection (`--no-runtime`). Leaves
    /// `MinimumOSVersion` untouched and supports older iOS devices.
    NoRuntime,
    /// Inject SHA-256-verified prebuilt split runtime dylibs (`libXCLoomHotKernel.dylib`, and
    /// `libXCLoomDevOverlay.dylib` when `include_overlay` is `true`) without invoking `swiftc` or
    /// `xcrun`.
    Prebuilt {
        runtime_dir: Option<PathBuf>,
        include_overlay: bool,
        /// When `Some`, requires `manifest.source_sha256` to match this exact 64-hex digest.
        expected_source_sha256: Option<String>,
    },
}

/// Inputs for Mac-less static device preview repackaging, signing, and `.ipa` packaging.
#[derive(Clone)]
pub struct MaclessRepackageRequest<'a> {
    pub src_app: &'a Path,
    pub out_ipa: &'a Path,
    /// Optional persistent staging directory holding `Payload/<App>.app`. Must not be a symlink,
    /// must not alias or contain `src_app`, and `Payload/` must not contain stale sibling entries.
    pub stage_dir: Option<&'a Path>,
    pub side_by_side: SideBySideOptions,
    pub runtime_mode: MaclessRuntimeMode,
    pub signing_material: &'a SigningMaterial,
    /// Optional explicit target device running iOS version (e.g. `"16.4"`). When `< 17.0` and
    /// runtime injection is enabled, fails closed with [`CODE_RUNTIME_MIN_IOS`].
    pub target_device_os: Option<String>,
    /// When `true`, fail closed if [`check_device_installability`] reports any issue (missing
    /// profile, ad-hoc signature, ungranted entitlement). Always verifies code signatures.
    pub require_device_installable: bool,
}

/// Output metadata from [`repackage_app_to_dev_ipa_macless`].
#[derive(Debug, Clone)]
pub struct MaclessRepackageResult {
    pub ipa_path: PathBuf,
    pub ipa_bytes: u64,
    pub ipa_sha256: String,
    pub staged_app_path: Option<PathBuf>,
    pub side_by_side: SideBySideReport,
    pub prebuilt_manifest: Option<PrebuiltIosRuntimeManifest>,
    pub installability: InstallabilityReport,
}

/// Prepare and validate `stage_root/Payload/<app_name>` against symlink traversal, source/dest
/// aliasing, nested source containment, non-directory destinations, and stale sibling entries.
fn prepare_confined_payload_dst(
    src_app: &Path,
    stage_root: &Path,
    app_name: &str,
) -> Result<PathBuf> {
    let Some(src_sm) = ensure_not_symlink(src_app, "source .app bundle")? else {
        bail!("source .app bundle does not exist: {}", src_app.display());
    };
    if !src_sm.is_dir() {
        bail!(
            "source .app bundle is not a directory: {}",
            src_app.display()
        );
    }
    let canon_src = fs::canonicalize(src_app)
        .with_context(|| format!("canonicalizing source app {}", src_app.display()))?;

    // Check reverse nesting BEFORE creating `stage_root` so a rejected path inside `src_app`
    // never mutates the source bundle.
    let mut probe_ancestor = stage_root.to_path_buf();
    let mut pending_tail: Vec<std::ffi::OsString> = Vec::new();
    while !probe_ancestor.exists() {
        let Some(name) = probe_ancestor.file_name() else {
            break;
        };
        pending_tail.push(name.to_os_string());
        let Some(parent) = probe_ancestor.parent() else {
            break;
        };
        probe_ancestor = parent.to_path_buf();
    }
    if probe_ancestor.exists()
        && let Ok(mut planned_stage) = fs::canonicalize(&probe_ancestor)
    {
        for comp in pending_tail.iter().rev() {
            planned_stage.push(comp);
        }
        if planned_stage.starts_with(&canon_src) {
            bail!(
                "refusing stage_dir ({}) located inside source .app ({})",
                planned_stage.display(),
                canon_src.display()
            );
        }
    }

    if let Some(sm) = ensure_not_symlink(stage_root, "stage_dir")? {
        if !sm.is_dir() {
            bail!("stage_dir is not a directory: {}", stage_root.display());
        }
    } else {
        fs::create_dir_all(stage_root)
            .with_context(|| format!("creating stage_dir {}", stage_root.display()))?;
    }
    let canon_stage = fs::canonicalize(stage_root)
        .with_context(|| format!("canonicalizing stage_dir {}", stage_root.display()))?;
    if canon_stage.starts_with(&canon_src) {
        bail!(
            "refusing stage_dir ({}) located inside source .app ({})",
            canon_stage.display(),
            canon_src.display()
        );
    }

    let payload_dir = confined_join(&canon_stage, Path::new("Payload"))?;
    if let Some(psm) = ensure_not_symlink(&payload_dir, "Payload directory")? {
        if !psm.is_dir() {
            bail!("Payload path is not a directory: {}", payload_dir.display());
        }
        let canon_payload = fs::canonicalize(&payload_dir)
            .with_context(|| format!("canonicalizing {}", payload_dir.display()))?;
        if canon_src.starts_with(&canon_payload) {
            bail!(
                "refusing source .app ({}) located inside staging Payload directory ({})",
                canon_src.display(),
                canon_payload.display()
            );
        }
        // Reject stale sibling entries inside Payload/ so pack_directory_to_ipa_zip never archives
        // unrelated files left behind from an earlier run.
        for entry in fs::read_dir(&payload_dir)
            .with_context(|| format!("scanning {}", payload_dir.display()))?
        {
            let entry = entry?;
            let entry_name = entry.file_name();
            if entry_name.to_str() != Some(app_name) {
                bail!(
                    "refusing stale sibling entry '{}' inside staging Payload directory {}",
                    entry.path().display(),
                    payload_dir.display()
                );
            }
        }
    } else {
        fs::create_dir_all(&payload_dir)
            .with_context(|| format!("creating {}", payload_dir.display()))?;
    }

    let dst_app = confined_join(&payload_dir, Path::new(app_name))?;
    if let Some(dsm) = ensure_not_symlink(&dst_app, "staged .app destination")? {
        if same_filesystem_path(src_app, &dst_app) {
            bail!(
                "refusing in-place aliasing between source .app ({}) and staging destination ({})",
                src_app.display(),
                dst_app.display()
            );
        }
        if !dsm.is_dir() {
            bail!(
                "staged .app destination exists and is not a directory: {}",
                dst_app.display()
            );
        }
        fs::remove_dir_all(&dst_app)
            .with_context(|| format!("clearing existing {}", dst_app.display()))?;
    }
    Ok(dst_app)
}

/// Repackage an `.app` bundle into a signed `.dev` `.ipa` completely without Xcode/macOS host
/// tools (`xcrun`, `swiftc`, `xcodebuild`):
/// - In [`MaclessRuntimeMode::Prebuilt`], discovers and SHA-256-verifies the paired prebuilt split
///   runtime dylibs in memory, preflights `MinimumOSVersion` (bumping `< runtime_min_ios` `.dev`
///   copies for iOS 17+ test devices and failing closed on malformed/missing deployment targets or
///   explicit target devices `< runtime_min_ios`), embeds the verified bytes in `Frameworks/`, and
///   injects `LC_LOAD_DYLIB`.
/// - In [`MaclessRuntimeMode::NoRuntime`], skips runtime injection and leaves `MinimumOSVersion`
///   untouched for older iOS devices.
/// - Rewrites bundle metadata, signs nested-first via `xcloom-sign`, verifies signatures, and
///   packs the output `.ipa`.
pub fn repackage_app_to_dev_ipa_macless(
    req: &MaclessRepackageRequest<'_>,
) -> Result<MaclessRepackageResult> {
    let mut sbs_opts = req.side_by_side.clone();
    let prebuilt_manifest = match &req.runtime_mode {
        MaclessRuntimeMode::NoRuntime => {
            sbs_opts.inject_runtime_dylibs.clear();
            sbs_opts.verified_runtime_dylibs.clear();
            None
        }
        MaclessRuntimeMode::Prebuilt {
            runtime_dir,
            include_overlay,
            expected_source_sha256,
        } => {
            let dir = discover_prebuilt_ios_runtime_dir(runtime_dir.as_deref())?.ok_or_else(|| {
                anyhow!(
                    "{CODE_PREBUILT_RUNTIME_INVALID}: no prebuilt iOS split runtime found (set \
                     {PREBUILT_RUNTIME_DIR_ENV}=<dir> containing {PREBUILT_RUNTIME_MANIFEST_FILENAME} \
                     + {HOT_KERNEL_DYLIB_NAME} + {DEV_OVERLAY_DYLIB_NAME}, bundle runtime/ios next \
                     to xcloom, or pass `--no-runtime` for static OTA preview)"
                )
            })?;
            let verified = load_verified_prebuilt_ios_runtime(
                &dir,
                *include_overlay,
                expected_source_sha256.as_deref(),
            )?;
            let _ = preflight_ios_runtime_min_os(
                req.src_app,
                &verified.manifest.min_ios,
                req.target_device_os.as_deref(),
                true,
            )?;
            sbs_opts.inject_runtime_dylibs.clear();
            sbs_opts.verified_runtime_dylibs = verified.verified_dylibs;
            Some(verified.manifest)
        }
    };

    let temp_stage = if req.stage_dir.is_none() {
        Some(tempfile::tempdir().context("creating temporary stage dir for Mac-less repackage")?)
    } else {
        None
    };
    let stage_root = match req.stage_dir {
        Some(dir) => dir.to_path_buf(),
        None => temp_stage
            .as_ref()
            .expect("temp_stage created when stage_dir is None")
            .path()
            .to_path_buf(),
    };

    let app_name = req
        .src_app
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\') && !s.contains(".."))
        .unwrap_or("App.app");
    let dst_app = prepare_confined_payload_dst(req.src_app, &stage_root, app_name)?;

    let side_by_side =
        prepare_side_by_side_app(req.src_app, &dst_app, &sbs_opts, Some(req.signing_material))?;

    let sig_rep = verify_signature_pure(&dst_app)
        .with_context(|| format!("verifying signature on {}", dst_app.display()))?;
    if !sig_rep.valid {
        bail!(
            "repackaged .dev bundle failed code signature verification: {}",
            dst_app.display()
        );
    }

    let installability =
        check_device_installability(&dst_app, signing_leaf_certificate(req.signing_material))?;
    if req.require_device_installable && !installability.installable {
        bail!(
            "repackaged .dev bundle failed device-installability check:\n  {}",
            installability.problem_lines().join("\n  ")
        );
    }

    if let Some(parent) = req.out_ipa.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }
    let zip_info = pack_directory_to_ipa_zip(&stage_root, &["Payload"], req.out_ipa)?;

    Ok(MaclessRepackageResult {
        ipa_path: req.out_ipa.to_path_buf(),
        ipa_bytes: zip_info.ipa_bytes,
        ipa_sha256: zip_info.sha256_hex,
        staged_app_path: req.stage_dir.map(|_| dst_app),
        side_by_side,
        prebuilt_manifest,
        installability,
    })
}

#[cfg(test)]
#[path = "prebuilt_runtime_tests.rs"]
mod tests;
