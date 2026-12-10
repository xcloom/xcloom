//! Device installability checks mirroring what Apple's `installd` enforces before an OTA install:
//! Mach-O target platform (rejecting simulator and mismatched-platform binaries across the main
//! executable, `.debug.dylib` companions, two-layer code dylibs, nested `.app`/`.appex` bundles,
//! and embedded `Frameworks/` flat and versioned `.framework`/`.dylib` binaries), code signature
//! validity, provisioning profile presence/channel/expiry/team/certificate/entitlement subset, and
//! `itms-services` HTTPS reachability.

use super::plan::{check_snapshot_device_platform, check_snapshot_device_platform_by_bundle};
use super::snapshot::{
    BundleSnapshot, SnapshotReadOptions, MAX_INFO_PLIST_BYTES, MAX_PROFILE_BYTES,
};
use super::{bundle_embedded_profile_path, ensure_not_symlink, find_bundle_info_plist_strict};
use crate::archive::read_archived_entitlements;
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};
use xcloom_core::fs_safe::{read_bounded_regular_bytes, read_bounded_regular_prefix};
use xcloom_core::macho::{
    is_macho_magic, macho_file_build_versions, MachoBuildVersion, PLATFORM_IOS,
    PLATFORM_IOSSIMULATOR, PLATFORM_MACCATALYST, PLATFORM_MACOS, PLATFORM_TVOS,
    PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOS, PLATFORM_WATCHOSSIMULATOR, PLATFORM_XROS,
    PLATFORM_XROSSIMULATOR,
};
use xcloom_sign::profile::{entitlement_violations, profile_app_id_matches, ProfileChannel};
use xcloom_sign::{verify_signature_pure, ProvisioningProfileMeta, SigningMaterial};

const MAX_FRAMEWORKS_DEPTH: usize = 8;

/// Target Apple device platform family inferred for an enclosing bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetPlatformFamily {
    Ios,
    MacOs,
    WatchOs,
    TvOs,
    VisionOs,
    Unknown,
}

impl TargetPlatformFamily {
    fn accepts_device_platform(self, platform_id: u32) -> bool {
        match self {
            Self::Ios => platform_id == PLATFORM_IOS,
            Self::MacOs => matches!(platform_id, PLATFORM_MACOS | PLATFORM_MACCATALYST),
            Self::WatchOs => platform_id == PLATFORM_WATCHOS,
            Self::TvOs => platform_id == PLATFORM_TVOS,
            Self::VisionOs => platform_id == PLATFORM_XROS,
            Self::Unknown => true,
        }
    }

    fn expected_label(self) -> &'static str {
        match self {
            Self::Ios => "iOS device (PLATFORM_IOS, platform=2)",
            Self::MacOs => "macOS (PLATFORM_MACOS=1 or PLATFORM_MACCATALYST=6)",
            Self::WatchOs => "watchOS device (PLATFORM_WATCHOS, platform=4)",
            Self::TvOs => "tvOS device (PLATFORM_TVOS, platform=3)",
            Self::VisionOs => "visionOS device (PLATFORM_XROS, platform=11)",
            Self::Unknown => "device",
        }
    }
}

/// One Mach-O binary (or framework metadata failure) discovered under `Frameworks/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InspectedFrameworkEntry {
    Binary {
        /// Path relative to the enclosing bundle (e.g. `Frameworks/Foo.framework/Foo`).
        rel_path: PathBuf,
        is_framework_executable: bool,
        build_versions: std::result::Result<Vec<MachoBuildVersion>, String>,
    },
    Problem(String),
}

/// Result of checking one `.app` / `.appex` bundle for on-device installability.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInstallCheck {
    /// Path relative to the root `.app` (`""` for the root bundle).
    pub bundle: String,
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    /// `development`, `ad-hoc`, `enterprise`, or `app-store`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_kind: Option<String>,
    pub provisioned_devices: usize,
    pub problems: Vec<String>,
}

/// Device-installability verdict for a whole `.app` tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallabilityReport {
    pub installable: bool,
    pub bundles: Vec<BundleInstallCheck>,
}

impl InstallabilityReport {
    /// One line per problem, prefixed by the bundle it belongs to.
    pub fn problem_lines(&self) -> Vec<String> {
        self.bundles
            .iter()
            .flat_map(|b| {
                let label = if b.bundle.is_empty() {
                    format!("{} (main app)", b.bundle_id)
                } else {
                    format!("{} ({})", b.bundle, b.bundle_id)
                };
                b.problems.iter().map(move |p| format!("{label}: {p}"))
            })
            .collect()
    }
}

/// Render `path` with `/`-separated components.
pub(crate) fn path_to_slash_string(path: &Path) -> String {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// `path` relative to `root`, `/`-separated (`""` for the root itself).
pub(crate) fn rel_path_string(root: &Path, path: &Path) -> String {
    path_to_slash_string(path.strip_prefix(root).unwrap_or(path))
}

pub(crate) fn is_simulator_build_version(bv: &MachoBuildVersion) -> bool {
    matches!(
        bv.platform_id,
        PLATFORM_IOSSIMULATOR
            | PLATFORM_TVOSSIMULATOR
            | PLATFORM_WATCHOSSIMULATOR
            | PLATFORM_XROSSIMULATOR
    ) || (matches!(
        bv.platform_id,
        PLATFORM_IOS | PLATFORM_TVOS | PLATFORM_WATCHOS
    ) && matches!(bv.arch.as_str(), "x86_64" | "i386"))
}

/// Infer the target platform family of a bundle from its layout/location, `Info.plist`, and
/// primary executable's Mach-O slices. Pure function.
///
/// For non-macOS bundles (flat layout without `Contents/Info.plist`), a fat primary executable
/// containing both `PLATFORM_IOS` and `PLATFORM_MACOS` is classified as [`TargetPlatformFamily::Ios`]
/// so the mismatched `PLATFORM_MACOS` slice is rejected rather than silently disabling iOS guards.
pub(crate) fn infer_bundle_platform_family(
    bundle_rel: &str,
    is_macos_bundle: bool,
    info_dict: Option<&Dictionary>,
    primary_build_versions: &[MachoBuildVersion],
) -> TargetPlatformFamily {
    let plist_dt_platform = info_dict
        .and_then(|d| d.get("DTPlatformName"))
        .and_then(Value::as_string)
        .map(|s| s.trim().to_ascii_lowercase());

    if let Some(ref plat) = plist_dt_platform {
        match plat.as_str() {
            "iphoneos" => return TargetPlatformFamily::Ios,
            "macosx" => return TargetPlatformFamily::MacOs,
            "watchos" => return TargetPlatformFamily::WatchOs,
            "appletvos" => return TargetPlatformFamily::TvOs,
            "xros" => return TargetPlatformFamily::VisionOs,
            _ => {}
        }
    }

    let mut saw_ios = false;
    let mut saw_macos = false;
    let mut saw_watchos = false;
    let mut saw_tvos = false;
    let mut saw_visionos = false;
    for bv in primary_build_versions {
        if is_simulator_build_version(bv) {
            continue;
        }
        match bv.platform_id {
            PLATFORM_IOS => saw_ios = true,
            PLATFORM_MACOS | PLATFORM_MACCATALYST => saw_macos = true,
            PLATFORM_WATCHOS => saw_watchos = true,
            PLATFORM_TVOS => saw_tvos = true,
            PLATFORM_XROS => saw_visionos = true,
            _ => {}
        }
    }

    if is_macos_bundle {
        if saw_macos {
            return TargetPlatformFamily::MacOs;
        }
        if saw_ios {
            return TargetPlatformFamily::Ios;
        }
        return TargetPlatformFamily::MacOs;
    }

    if bundle_rel.starts_with("Watch/") {
        return TargetPlatformFamily::WatchOs;
    }
    if saw_ios {
        return TargetPlatformFamily::Ios;
    }
    if saw_watchos {
        return TargetPlatformFamily::WatchOs;
    }
    if saw_tvos {
        return TargetPlatformFamily::TvOs;
    }
    if saw_visionos {
        return TargetPlatformFamily::VisionOs;
    }
    if saw_macos {
        return TargetPlatformFamily::MacOs;
    }
    if info_dict
        .and_then(|d| d.get("MinimumOSVersion"))
        .and_then(Value::as_string)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return TargetPlatformFamily::Ios;
    }
    TargetPlatformFamily::Unknown
}

/// Evaluate parsed Mach-O build versions of one binary for physical-device installability.
///
/// Pure function shared by [`check_app_tree_device_platform`], [`check_device_installability`],
/// and `plan_side_by_side`.
pub(crate) fn check_macho_build_versions_for_device(
    binary_label: &str,
    bvs: &[MachoBuildVersion],
    bundle_family: TargetPlatformFamily,
) -> Vec<String> {
    let mut problems = Vec::new();
    for bv in bvs {
        if is_simulator_build_version(bv) {
            let msg = format!(
                "binary '{binary_label}' targets simulator platform '{}' (platform={}, arch={}); physical devices cannot install or run simulator binaries (rebuild for --platform ios / -sdk iphoneos)",
                bv.platform_name(),
                bv.platform_id,
                bv.arch
            );
            if !problems.contains(&msg) {
                problems.push(msg);
            }
        } else if !bundle_family.accepts_device_platform(bv.platform_id) {
            let msg = format!(
                "binary '{binary_label}' targets non-matching platform '{}' (platform={}, arch={}); bundle requires {}",
                bv.platform_name(),
                bv.platform_id,
                bv.arch,
                bundle_family.expected_label()
            );
            if !problems.contains(&msg) {
                problems.push(msg);
            }
        }
    }
    problems
}

fn read_bounded_plist_dict(path: &Path, root_canon: &Path, label: &str) -> Result<Dictionary> {
    let bytes = read_bounded_regular_bytes(path, MAX_INFO_PLIST_BYTES, Some(root_canon))
        .map_err(|e| e.into_anyhow(label, path, Some(root_canon), None))?;
    let val = Value::from_reader(Cursor::new(&bytes))
        .with_context(|| format!("parsing {label} {}", path.display()))?;
    match val {
        Value::Dictionary(dict) => Ok(dict),
        _ => bail!("root of {label} {} is not a dictionary", path.display()),
    }
}

/// Validate that `raw` (after trimming) is a single plain filename component with no path
/// separators, `.`, `..`, NUL, or control characters.
pub(super) fn validate_safe_single_component(
    raw: &str,
    role: &str,
    context_path: Option<&Path>,
) -> Result<String> {
    let trimmed = raw.trim();
    let mut comps = Path::new(trimmed).components();
    let is_single_normal = matches!(comps.next(), Some(Component::Normal(_)))
        && comps.next().is_none()
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("..")
        && !trimmed.chars().any(|c| c.is_control() || c == '\0');
    if !is_single_normal {
        match context_path {
            Some(ctx) => bail!("refusing unsafe {role} '{raw}' in {}", ctx.display()),
            None => bail!("invalid {role} '{raw}'"),
        }
    }
    Ok(trimmed.to_string())
}

pub(super) enum ConfinedFrameworkEntry {
    Missing,
    File(PathBuf),
    Dir(PathBuf),
}

/// Resolve `path` strictly inside `fw_canon`, allowing regular entries and internal relative
/// symlinks (as used by standard macOS versioned `.framework` bundles such as `Versions/Current -> A`,
/// `Resources -> Versions/Current/Resources`, `<Name> -> Versions/Current/<Name>`, and Sparkle 2
/// `Updater.app -> Versions/Current/Updater.app`) while failing closed on absolute, dangling, or
/// escaping symlinks.
pub(super) fn resolve_confined_in_framework(
    path: &Path,
    fw_canon: &Path,
    role: &str,
) -> Result<ConfinedFrameworkEntry> {
    let sm = match fs::symlink_metadata(path) {
        Ok(sm) => sm,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ConfinedFrameworkEntry::Missing);
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("inspecting {role} metadata: {}", path.display()));
        }
    };
    if sm.file_type().is_symlink() {
        let link_target = fs::read_link(path)
            .with_context(|| format!("reading symlink target for {role}: {}", path.display()))?;
        if link_target.is_absolute() {
            bail!(
                "refusing absolute symlink for {role}: {} -> {}",
                path.display(),
                link_target.display()
            );
        }
        let canon = fs::canonicalize(path).with_context(|| {
            format!(
                "refusing dangling or unreadable symlink for {role}: {}",
                path.display()
            )
        })?;
        if !canon.starts_with(fw_canon) {
            bail!(
                "refusing symlink for {role} escaping framework bundle ({} -> {})",
                path.display(),
                canon.display()
            );
        }
        let target_meta = fs::metadata(&canon)
            .with_context(|| format!("inspecting resolved {role}: {}", canon.display()))?;
        if target_meta.is_file() {
            return Ok(ConfinedFrameworkEntry::File(canon));
        }
        if target_meta.is_dir() {
            return Ok(ConfinedFrameworkEntry::Dir(canon));
        }
        bail!("refusing non-regular {role}: {}", canon.display());
    }
    let canon =
        fs::canonicalize(path).with_context(|| format!("canonicalizing {}", path.display()))?;
    if !canon.starts_with(fw_canon) {
        bail!(
            "{role} resolves outside framework bundle ({} -> {})",
            path.display(),
            canon.display()
        );
    }
    if sm.is_file() {
        return Ok(ConfinedFrameworkEntry::File(canon));
    }
    if sm.is_dir() {
        return Ok(ConfinedFrameworkEntry::Dir(canon));
    }
    bail!("refusing non-regular {role}: {}", path.display());
}

struct FrameworkSliceCtx<'a> {
    bundle_dir: &'a Path,
    bundle_canon: &'a Path,
    fw_canon: &'a Path,
    fw_stem: &'a str,
    fw_rel: &'a str,
    depth: usize,
}

/// Locate `Info.plist` or `Resources/Info.plist` inside `slice_dir` (a framework root or
/// `Versions/<ver>` directory), permitting internal relative symlinks confined inside `fw_canon`.
pub(super) fn resolve_confined_framework_info_plist(
    slice_dir: &Path,
    fw_canon: &Path,
) -> Result<Option<PathBuf>> {
    match resolve_confined_in_framework(
        &slice_dir.join("Info.plist"),
        fw_canon,
        "framework Info.plist",
    )? {
        ConfinedFrameworkEntry::File(p) => Ok(Some(p)),
        ConfinedFrameworkEntry::Dir(p) => {
            bail!("refusing directory framework Info.plist: {}", p.display());
        }
        ConfinedFrameworkEntry::Missing => match resolve_confined_in_framework(
            &slice_dir.join("Resources"),
            fw_canon,
            "framework Resources directory",
        )? {
            ConfinedFrameworkEntry::Dir(res_dir) => match resolve_confined_in_framework(
                &res_dir.join("Info.plist"),
                fw_canon,
                "framework Resources/Info.plist",
            )? {
                ConfinedFrameworkEntry::File(p) => Ok(Some(p)),
                ConfinedFrameworkEntry::Dir(p) => {
                    bail!(
                        "refusing directory framework Resources/Info.plist: {}",
                        p.display()
                    );
                }
                ConfinedFrameworkEntry::Missing => Ok(None),
            },
            ConfinedFrameworkEntry::File(_) | ConfinedFrameworkEntry::Missing => Ok(None),
        },
    }
}

/// Inspect one concrete framework root or version directory (e.g. `Foo.framework` or
/// `Foo.framework/Versions/A`), resolving `Info.plist` / `Resources/Info.plist`, checking its
/// `CFBundleExecutable` (or stem fallback when regular Mach-O), and recursing into nested
/// `Frameworks/`.
fn inspect_framework_slice_dir(
    ctx: &FrameworkSliceCtx<'_>,
    slice_dir: &Path,
    seen_canon_bins: &mut BTreeSet<PathBuf>,
    out: &mut Vec<InspectedFrameworkEntry>,
) -> Result<()> {
    let slice_canon = fs::canonicalize(slice_dir)
        .with_context(|| format!("canonicalizing framework slice {}", slice_dir.display()))?;
    if !slice_canon.starts_with(ctx.fw_canon) {
        bail!(
            "framework version directory escapes framework bundle ({} -> {})",
            slice_dir.display(),
            slice_canon.display()
        );
    }

    let info_canon = resolve_confined_framework_info_plist(slice_dir, ctx.fw_canon)?;

    let mut declared_exe: Option<String> = None;
    let mut info_invalid = false;
    if let Some(ip_canon) = info_canon {
        let info_rel = rel_path_string(ctx.bundle_canon, &ip_canon);
        match read_bounded_plist_dict(&ip_canon, ctx.fw_canon, "framework Info.plist") {
            Ok(dict) => {
                if let Some(raw_val) = dict.get("CFBundleExecutable") {
                    let Some(raw_str) = raw_val.as_string() else {
                        bail!(
                            "refusing non-string CFBundleExecutable in framework Info.plist {}",
                            ip_canon.display()
                        );
                    };
                    let exe_name = validate_safe_single_component(
                        raw_str,
                        "CFBundleExecutable",
                        Some(&ip_canon),
                    )?;
                    declared_exe = Some(exe_name);
                }
            }
            Err(err) => {
                out.push(InspectedFrameworkEntry::Problem(format!(
                    "framework '{}' has unreadable Info.plist '{info_rel}' ({err:#})",
                    ctx.fw_rel
                )));
                info_invalid = true;
            }
        }
    }

    if !info_invalid {
        if let Some(exe_name) = declared_exe {
            let exe_path = slice_dir.join(&exe_name);
            match resolve_confined_in_framework(&exe_path, ctx.fw_canon, "framework executable")? {
                ConfinedFrameworkEntry::File(canon_exe) => {
                    if seen_canon_bins.insert(canon_exe.clone()) {
                        let rel = canon_exe
                            .strip_prefix(ctx.bundle_canon)
                            .unwrap_or(&canon_exe)
                            .to_path_buf();
                        let bvs =
                            macho_file_build_versions(&canon_exe).map_err(|err| format!("{err:#}"));
                        out.push(InspectedFrameworkEntry::Binary {
                            rel_path: rel,
                            is_framework_executable: true,
                            build_versions: bvs,
                        });
                    }
                }
                ConfinedFrameworkEntry::Dir(p) => {
                    bail!("refusing directory framework executable: {}", p.display());
                }
                ConfinedFrameworkEntry::Missing => {
                    out.push(InspectedFrameworkEntry::Problem(format!(
                        "framework '{}' declares CFBundleExecutable '{exe_name}' which is missing",
                        ctx.fw_rel
                    )));
                }
            }
        } else {
            let stem_name =
                validate_safe_single_component(ctx.fw_stem, "framework stem", Some(slice_dir))?;
            let stem_path = slice_dir.join(&stem_name);
            if let ConfinedFrameworkEntry::File(canon_exe) =
                resolve_confined_in_framework(&stem_path, ctx.fw_canon, "framework executable")?
            {
                let head = read_bounded_regular_prefix(&canon_exe, 4).map_err(|e| {
                    e.into_anyhow(
                        "framework executable",
                        &canon_exe,
                        Some(ctx.bundle_canon),
                        None,
                    )
                })?;
                if is_macho_magic(&head) && seen_canon_bins.insert(canon_exe.clone()) {
                    let rel = canon_exe
                        .strip_prefix(ctx.bundle_canon)
                        .unwrap_or(&canon_exe)
                        .to_path_buf();
                    let bvs =
                        macho_file_build_versions(&canon_exe).map_err(|err| format!("{err:#}"));
                    out.push(InspectedFrameworkEntry::Binary {
                        rel_path: rel,
                        is_framework_executable: true,
                        build_versions: bvs,
                    });
                }
            }
        }
    }

    if let ConfinedFrameworkEntry::Dir(nested_fw_dir) = resolve_confined_in_framework(
        &slice_dir.join("Frameworks"),
        ctx.fw_canon,
        "nested framework Frameworks directory",
    )? {
        if ctx.depth >= MAX_FRAMEWORKS_DEPTH {
            bail!(
                "nested Frameworks directory depth exceeded limit ({MAX_FRAMEWORKS_DEPTH}) at {}",
                nested_fw_dir.display()
            );
        }
        inspect_frameworks_container(
            ctx.bundle_dir,
            ctx.bundle_canon,
            &nested_fw_dir,
            ctx.depth + 1,
            seen_canon_bins,
            out,
        )?;
    }
    Ok(())
}

fn inspect_framework_bundle(
    bundle_dir: &Path,
    bundle_canon: &Path,
    fw_dir: &Path,
    depth: usize,
    seen_canon_bins: &mut BTreeSet<PathBuf>,
    out: &mut Vec<InspectedFrameworkEntry>,
) -> Result<()> {
    let fw_canon = fs::canonicalize(fw_dir)
        .with_context(|| format!("canonicalizing framework {}", fw_dir.display()))?;
    if !fw_canon.starts_with(bundle_canon) {
        bail!(
            "framework bundle escapes enclosing bundle root ({} -> {})",
            fw_dir.display(),
            fw_canon.display()
        );
    }
    let fw_rel = rel_path_string(bundle_canon, &fw_canon);
    let fw_stem = fw_dir
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("framework");

    let ctx = FrameworkSliceCtx {
        bundle_dir,
        bundle_canon,
        fw_canon: &fw_canon,
        fw_stem,
        fw_rel: &fw_rel,
        depth,
    };

    // 1. Inspect standard macOS versioned layout (`Versions/Current` and every `Versions/*` dir),
    //    deduplicating canonical version directories and canonical binaries.
    let mut inspected_version_dirs = BTreeSet::new();
    let versions_path = fw_dir.join("Versions");
    if let ConfinedFrameworkEntry::Dir(versions_canon) =
        resolve_confined_in_framework(&versions_path, &fw_canon, "framework Versions directory")?
    {
        let mut version_entries: Vec<PathBuf> = fs::read_dir(&versions_canon)
            .with_context(|| format!("reading framework Versions {}", versions_canon.display()))?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|e| e.path())
            .collect();
        version_entries.sort();
        for entry in version_entries {
            let name = entry.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == "_CodeSignature" || name == "SC_Info" || name.starts_with("._") {
                continue;
            }
            if let ConfinedFrameworkEntry::Dir(ver_canon) =
                resolve_confined_in_framework(&entry, &fw_canon, "framework version entry")?
                && inspected_version_dirs.insert(ver_canon.clone())
            {
                inspect_framework_slice_dir(&ctx, &ver_canon, seen_canon_bins, out)?;
            }
        }
    }

    // 2. Inspect top-level flat framework layout (still resolves internal relative symlinks like
    //    `Foo -> Versions/Current/Foo` so any escaping top-level symlink fails closed while
    //    `seen_canon_bins` avoids double-reporting already-inspected versioned binaries).
    inspect_framework_slice_dir(&ctx, fw_dir, seen_canon_bins, out)?;
    Ok(())
}

fn inspect_frameworks_container(
    bundle_dir: &Path,
    bundle_canon: &Path,
    fw_container: &Path,
    depth: usize,
    seen_canon_bins: &mut BTreeSet<PathBuf>,
    out: &mut Vec<InspectedFrameworkEntry>,
) -> Result<()> {
    let Some(csm) = ensure_not_symlink(fw_container, "Frameworks directory")? else {
        return Ok(());
    };
    if !csm.is_dir() {
        return Ok(());
    }
    let container_canon = fs::canonicalize(fw_container)
        .with_context(|| format!("canonicalizing {}", fw_container.display()))?;
    if !container_canon.starts_with(bundle_canon) {
        bail!(
            "Frameworks directory escapes enclosing bundle root ({} -> {})",
            fw_container.display(),
            container_canon.display()
        );
    }

    let mut entries: Vec<PathBuf> = fs::read_dir(fw_container)
        .with_context(|| format!("reading Frameworks directory {}", fw_container.display()))?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for entry in entries {
        let name = entry.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "_CodeSignature" || name == "SC_Info" || name.starts_with("._") {
            continue;
        }
        let sm = fs::symlink_metadata(&entry)
            .with_context(|| format!("inspecting Frameworks entry {}", entry.display()))?;
        let ext = entry.extension().and_then(|s| s.to_str()).unwrap_or("");
        if sm.file_type().is_symlink() {
            if matches!(ext, "framework" | "dylib") {
                bail!("refusing symlinked Frameworks binary: {}", entry.display());
            }
            match fs::canonicalize(&entry) {
                Ok(resolved) if !resolved.starts_with(bundle_canon) => {
                    bail!(
                        "symlink inside Frameworks escapes bundle root ({} -> {})",
                        entry.display(),
                        resolved.display()
                    );
                }
                Ok(_) | Err(_) => continue,
            }
        }
        if sm.is_file() && ext == "dylib" {
            let canon_dylib = fs::canonicalize(&entry)
                .with_context(|| format!("canonicalizing {}", entry.display()))?;
            if !canon_dylib.starts_with(bundle_canon) {
                bail!(
                    "Frameworks dylib resolves outside bundle root: {}",
                    entry.display()
                );
            }
            if seen_canon_bins.insert(canon_dylib.clone()) {
                let rel = canon_dylib
                    .strip_prefix(bundle_canon)
                    .unwrap_or(&canon_dylib)
                    .to_path_buf();
                let bvs = macho_file_build_versions(&canon_dylib).map_err(|err| format!("{err:#}"));
                out.push(InspectedFrameworkEntry::Binary {
                    rel_path: rel,
                    is_framework_executable: false,
                    build_versions: bvs,
                });
            }
        } else if sm.is_dir() && ext == "framework" {
            inspect_framework_bundle(
                bundle_dir,
                bundle_canon,
                &entry,
                depth,
                seen_canon_bins,
                out,
            )?;
        }
    }
    Ok(())
}

/// Inspect every embedded `Frameworks/*.framework/<Executable>` (both flat and standard macOS
/// `Versions/<ver>/` layouts) and `Frameworks/*.dylib` (plus `Contents/Frameworks/*` and nested
/// `<fw>/Frameworks/*`) inside `bundle_dir`, failing closed on escaping/absolute/dangling symlinks
/// and path traversal and deduplicating against `seen_canon_bins`.
pub(crate) fn collect_bundle_framework_binaries(
    bundle_dir: &Path,
    bundle_canon: &Path,
    seen_canon_bins: &mut BTreeSet<PathBuf>,
) -> Result<Vec<InspectedFrameworkEntry>> {
    let mut out = Vec::new();
    inspect_frameworks_container(
        bundle_dir,
        bundle_canon,
        &bundle_dir.join("Frameworks"),
        0,
        seen_canon_bins,
        &mut out,
    )?;
    let contents = bundle_dir.join("Contents");
    if ensure_not_symlink(&contents, "Contents directory")?.is_some_and(|sm| sm.is_dir()) {
        inspect_frameworks_container(
            bundle_dir,
            bundle_canon,
            &contents.join("Frameworks"),
            0,
            seen_canon_bins,
            &mut out,
        )?;
    }
    Ok(out)
}

/// Inspect `app_dir` (root `.app` plus every nested `.app` / `.appex`, including linked
/// `.debug.dylib` companions, declared two-layer code dylibs, and embedded
/// `Frameworks/*.framework/<Executable>` and `Frameworks/*.dylib` binaries) and return formatted
/// problem lines for any binary targeting a simulator or non-matching device platform.
///
/// Delegates directly to the canonical [`BundleSnapshot`] + [`check_snapshot_device_platform`]
/// pipeline so disk inspection and `prepare_side_by_side_app` execute identical logic.
pub fn check_app_tree_device_platform(app_dir: &Path) -> Result<Vec<String>> {
    let snapshot =
        BundleSnapshot::read_with_options(app_dir, SnapshotReadOptions::platform_only())?;
    Ok(check_snapshot_device_platform(&snapshot))
}

fn check_one_bundle(
    root: &Path,
    bundle: &Path,
    platform_problems: &[String],
    signing_leaf_der: Option<&[u8]>,
) -> Result<BundleInstallCheck> {
    let rel = rel_path_string(root, bundle);
    let bundle_canon = fs::canonicalize(bundle)
        .with_context(|| format!("canonicalizing bundle {}", bundle.display()))?;
    let bundle_id = match find_bundle_info_plist_strict(bundle)? {
        Some(ip) => match read_bounded_plist_dict(&ip, &bundle_canon, "Info.plist") {
            Ok(d) => d
                .get("CFBundleIdentifier")
                .and_then(Value::as_string)
                .map(str::to_string)
                .unwrap_or_default(),
            Err(_) => String::new(),
        },
        None => String::new(),
    };
    let mut check = BundleInstallCheck {
        bundle: rel,
        bundle_id: bundle_id.clone(),
        ..BundleInstallCheck::default()
    };

    check.problems.extend_from_slice(platform_problems);

    let sig = verify_signature_pure(bundle);
    let sig_team = match sig {
        Ok(ref rep) if rep.valid && !rep.adhoc => Some(rep.team_id.clone()),
        Ok(ref rep) if rep.adhoc => {
            check.problems.push(
                "ad-hoc signature: devices only install apps signed with an Apple Development or Apple Distribution (Ad Hoc) certificate"
                    .into(),
            );
            None
        }
        Ok(_) => {
            check.problems.push("code signature does not verify".into());
            None
        }
        Err(e) => {
            check.problems.push(format!("not code signed ({e:#})"));
            None
        }
    };

    let prof_path = bundle_embedded_profile_path(bundle)?;
    if !prof_path.is_file() {
        check.problems.push(
            "no embedded.mobileprovision: pass a Development or Ad Hoc profile covering this bundle ID (`--profile` for the app, `--extension-profile` for extensions)"
                .into(),
        );
        return Ok(check);
    }
    let prof_bytes =
        match read_bounded_regular_bytes(&prof_path, MAX_PROFILE_BYTES, Some(&bundle_canon)) {
            Ok(b) => b,
            Err(e) => {
                check.problems.push(format!(
                    "embedded.mobileprovision is unreadable ({})",
                    e.short_reason()
                ));
                return Ok(check);
            }
        };
    let pm = match ProvisioningProfileMeta::from_bytes(prof_bytes) {
        Ok(pm) => pm,
        Err(e) => {
            check
                .problems
                .push(format!("embedded.mobileprovision is unreadable ({e:#})"));
            return Ok(check);
        }
    };
    if !pm.name.is_empty() {
        check.profile_name = Some(pm.name.clone());
    }

    if pm.is_expired() {
        check
            .problems
            .push("provisioning profile is expired".into());
    }
    check.provisioned_devices = pm.provisioned_udids.len();
    let kind = pm.profile_channel.as_str();
    check.profile_kind = Some(kind.to_string());
    if pm.profile_channel == ProfileChannel::AppStore {
        check.problems.push(
            "App Store / TestFlight distribution profile (no ProvisionedDevices): it cannot be installed over the air; use a Development or Ad Hoc profile that lists the device UDID"
                .into(),
        );
    }

    let check_prefix = pm.effective_app_id_prefix(&pm.team_id);
    if !profile_app_id_matches(&pm.app_id_pattern, &check_prefix, &bundle_id) {
        check.problems.push(format!(
            "provisioning profile app ID '{}' does not cover bundle ID '{}.{}'",
            pm.app_id_pattern, check_prefix, bundle_id
        ));
    }
    if let Some(team) = sig_team
        && !team.is_empty()
        && !pm.team_id.is_empty()
        && team != pm.team_id
    {
        check.problems.push(format!(
            "signed for team '{team}' but the profile belongs to team '{}'",
            pm.team_id
        ));
    }
    if let Some(leaf) = signing_leaf_der
        && !pm.contains_cert_der(leaf)
    {
        check.problems.push(
            "the signing certificate is not one of the profile's DeveloperCertificates (regenerate the profile with this certificate, or sign with a certificate it lists)"
                .into(),
        );
    }
    let ent = read_archived_entitlements(bundle);
    check
        .problems
        .extend(entitlement_violations(&ent, &pm.entitlements));
    Ok(check)
}

/// Check whether `app_dir` (root `.app` plus every nested `.app` / `.appex`, including embedded
/// `Frameworks/` binaries) can be installed on a device: device Mach-O target platform (never
/// simulator or non-matching-platform binaries), non-ad-hoc valid signature, a non-expired
/// Development / Ad Hoc / Enterprise profile per bundle covering its bundle ID and team, the
/// signing certificate listed in the profile (when `signing_leaf_der` is known), and entitlements
/// that are a subset of the profile's.
pub fn check_device_installability(
    app_dir: &Path,
    signing_leaf_der: Option<&[u8]>,
) -> Result<InstallabilityReport> {
    let snapshot =
        BundleSnapshot::read_with_options(app_dir, SnapshotReadOptions::platform_only())?;
    let platform_by_bundle = check_snapshot_device_platform_by_bundle(&snapshot);
    let mut bundles = Vec::new();
    for item in &snapshot.signable_items {
        if !item.kind.is_app_or_extension() {
            continue;
        }
        let bundle_path = if item.rel_path.as_os_str().is_empty() {
            app_dir.to_path_buf()
        } else {
            app_dir.join(&item.rel_path)
        };
        let rel = path_to_slash_string(&item.rel_path);
        let probs = platform_by_bundle
            .get(&rel)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        bundles.push(check_one_bundle(
            app_dir,
            &bundle_path,
            probs,
            signing_leaf_der,
        )?);
    }
    let installable = bundles.iter().all(|b| b.problems.is_empty());
    Ok(InstallabilityReport {
        installable,
        bundles,
    })
}

/// The DER leaf certificate a [`SigningMaterial`] signs with (`None` for ad-hoc).
pub fn signing_leaf_certificate(material: &SigningMaterial) -> Option<&[u8]> {
    match material {
        SigningMaterial::AdHoc => None,
        SigningMaterial::Certificate { certs_der, .. } => certs_der.first().map(Vec::as_slice),
    }
}

/// Why `base_url` cannot back an `itms-services` install link on a device, if it cannot:
/// iOS only fetches OTA manifests over HTTPS from a host the device can reach.
pub fn itms_services_url_problem(base_url: &str) -> Option<String> {
    let u = base_url.trim();
    let Some(rest) = u.strip_prefix("https://") else {
        return Some(format!(
            "`itms-services` needs an HTTPS URL the device can reach, but the OTA base URL is {u} (iOS refuses plain HTTP manifests)"
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host.to_ascii_lowercase();
    if host == "localhost"
        || host == "::1"
        || host.starts_with("127.")
        || host == "0.0.0.0"
        || host.ends_with(".localhost")
    {
        return Some(format!(
            "`itms-services` URL {u} points at this computer's loopback address, which the device cannot reach"
        ));
    }
    None
}
