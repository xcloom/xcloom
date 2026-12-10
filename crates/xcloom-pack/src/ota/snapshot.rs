//! Stage 1 of the side-by-side OTA packaging pipeline: immutable, bounded, symlink-safe
//! [`BundleSnapshot`] reader.
//!
//! Reads every piece of metadata required by the pure zero-I/O planner (`Info.plist` dictionaries,
//! [`ObservedAppLayout`] and Mach-O build versions across main executables, companions, two-layer
//! code dylibs, and embedded `Frameworks/` binaries, nested `.app`/`.appex` descriptors,
//! app-icon relative paths, embedded provisioning profiles, and signable items with compiled
//! entitlements) in a single read-only pass without mutating the inspected `.app`.

use super::installability::{
    collect_bundle_framework_binaries, resolve_confined_framework_info_plist,
    resolve_confined_in_framework, InspectedFrameworkEntry,
};
use super::nested_bundles::{
    bundles_in, discover_nested_bundles, NestedBundleKind, NESTED_BUNDLE_CONTAINERS,
};
use crate::archive::read_archived_entitlements;
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use xcloom_core::fs_safe::read_bounded_regular_bytes;
use xcloom_core::macho::{
    inspect_macho_file_injection_headroom, macho_file_build_versions, observe_app_layout,
    CodeIdentityError, InjectionHeadroom, MachoBuildVersion, ObservedAppLayout,
};
use xcloom_core::plist_ext::PlistFormat;
use xcloom_sign::ProvisioningProfileMeta;

/// Maximum `Info.plist` size accepted while snapshotting a bundle (4 MiB).
pub(crate) const MAX_INFO_PLIST_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum provisioning profile size accepted (4 MiB).
pub(crate) const MAX_PROFILE_BYTES: u64 = 4 * 1024 * 1024;

/// Options controlling on-demand reads during [`BundleSnapshot::read_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SnapshotReadOptions {
    /// Whether to inspect bundle Mach-O layouts, build versions, and `Frameworks/` binaries.
    pub inspect_platforms: bool,
    /// Whether to inspect the root runtime injection target's Mach-O headerpad headroom.
    pub inspect_headerpad: bool,
    /// Whether to walk all signable items (`collect_signable_bundles`) and non-standard nested
    /// profiled `.app`/`.appex` bundles.
    pub read_signables: bool,
    /// Whether to extract existing compiled entitlements from signable items.
    pub read_entitlements: bool,
    /// Whether to read embedded provisioning profiles.
    pub read_embedded_profiles: bool,
    /// Whether to walk the bundle tree to discover app-icon PNGs for badging.
    pub read_icons: bool,
    /// Whether to require a root `Info.plist` with a non-empty `CFBundleIdentifier`.
    pub require_root_bundle_id: bool,
}

impl Default for SnapshotReadOptions {
    fn default() -> Self {
        Self {
            inspect_platforms: true,
            inspect_headerpad: true,
            read_signables: true,
            read_entitlements: true,
            read_embedded_profiles: true,
            read_icons: true,
            require_root_bundle_id: true,
        }
    }
}

impl SnapshotReadOptions {
    /// Minimal snapshot options for `check_app_tree_device_platform` and
    /// `check_device_installability`: inspects Mach-O layouts and `Frameworks/` across the root
    /// and all nested `.app`/`.appex` bundles without walking icons, headerpad, entitlements, or
    /// profiles.
    pub(crate) fn platform_only() -> Self {
        Self {
            inspect_platforms: true,
            inspect_headerpad: false,
            read_signables: true,
            read_entitlements: false,
            read_embedded_profiles: false,
            read_icons: false,
            require_root_bundle_id: false,
        }
    }
}

/// Snapshot of one `Info.plist` file preserving its original XML/binary format.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct InfoPlistSnapshot {
    /// Path relative to the root `.app` (e.g. `Info.plist`, `PlugIns/Widget.appex/Info.plist`).
    pub rel_path: PathBuf,
    pub dict: Dictionary,
    pub format: PlistFormat,
}

/// Role of a Mach-O binary observed inside a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BinaryRole {
    MainExecutable,
    DebugDylibCompanion,
    TwoLayerCodeDylib,
    FrameworkExecutable,
    FrameworkDylib,
}

/// Snapshot of one Mach-O binary's header-level build versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MachoBinarySnapshot {
    /// Path relative to the owning bundle (e.g. `Sample`, `Frameworks/Foo.framework/Foo`).
    pub rel_path: PathBuf,
    pub role: BinaryRole,
    pub build_versions: std::result::Result<Vec<MachoBuildVersion>, String>,
}

/// Observed layout of a bundle's launch executable and code image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BundleLayoutSnapshot {
    /// Platform/layout inspection was not requested for this snapshot.
    NotInspected,
    Observed {
        layout: ObservedAppLayout,
        launch_executable_rel: PathBuf,
        code_image_rel: PathBuf,
        runtime_injection_target_rel: PathBuf,
    },
    /// Bundle has no `CFBundleExecutable` or its main executable is absent on disk.
    Missing { reason: String },
    /// Bundle has a broken layout contract (invalid plist, missing debug dylib, missing code dylib).
    Invalid { reason: String },
}

/// Presence and parsed status of an embedded provisioning profile (no illegal half-populated state).
#[derive(Debug, Clone)]
pub(crate) enum EmbeddedProfileState {
    Absent,
    Present {
        raw_bytes: Vec<u8>,
        parsed: std::result::Result<Box<ProvisioningProfileMeta>, String>,
    },
}

/// Snapshot of a bundle's `embedded.mobileprovision` (or macOS `Contents/embedded.provisionprofile`).
#[derive(Debug, Clone)]
pub(crate) struct EmbeddedProfileSnapshot {
    /// Path relative to the root `.app` (e.g. `embedded.mobileprovision`).
    pub rel_path: PathBuf,
    pub state: EmbeddedProfileState,
}

/// Snapshot of one nested bundle under `PlugIns/`, `Extensions/`, `Watch/`, or `AppClips/`.
#[derive(Debug, Clone)]
pub(crate) struct NestedBundleSnapshot {
    /// Path relative to the root `.app` (e.g. `PlugIns/Widget.appex`).
    pub rel_dir: PathBuf,
    /// Relative path of the containing bundle (`""` for direct children of root).
    pub parent_rel_dir: PathBuf,
    pub kind: NestedBundleKind,
    pub in_watch_app: bool,
    pub info_plist: InfoPlistSnapshot,
    pub raw_bundle_id: String,
    pub layout: BundleLayoutSnapshot,
    pub macho_binaries: Vec<MachoBinarySnapshot>,
    pub framework_problems: Vec<String>,
    pub embedded_profile: EmbeddedProfileSnapshot,
}

/// Snapshot of a profiled `.app` / `.appex` nested outside `PlugIns`/`Extensions`/`Watch`/`AppClips`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ExtraProfiledBundleSnapshot {
    pub rel_dir: PathBuf,
    pub info_plist: Option<InfoPlistSnapshot>,
    pub layout: BundleLayoutSnapshot,
    pub macho_binaries: Vec<MachoBinarySnapshot>,
    pub framework_problems: Vec<String>,
}

/// Classification of one code-signable entry inside an `.app` tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignableItemKind {
    RootApp,
    NestedApp,
    Extension,
    Framework,
    Dylib,
    Xpc,
    Bundle,
}

impl SignableItemKind {
    pub(crate) fn is_app_or_extension(self) -> bool {
        matches!(self, Self::RootApp | Self::NestedApp | Self::Extension)
    }
}

/// Snapshot of one code-signable item inside an `.app` tree.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SignableItemSnapshot {
    /// Path relative to the root `.app` (`""` for the root `.app`).
    pub rel_path: PathBuf,
    pub kind: SignableItemKind,
    pub bundle_id: Option<String>,
    pub compiled_entitlements: Dictionary,
}

/// Immutable read-only snapshot of an `.app` bundle tree read once via bounded safe readers.
#[derive(Debug, Clone)]
pub(crate) struct BundleSnapshot {
    pub bundle_stem: String,
    pub is_macos_bundle: bool,
    pub root_info: InfoPlistSnapshot,
    pub root_raw_bundle_id: String,
    pub root_layout: BundleLayoutSnapshot,
    /// Read-only Mach-O headerpad headroom of the root bundle's runtime injection target,
    /// captured when `opts.inspect_headerpad` is enabled so Stage 2 [`super::plan::plan_side_by_side`]
    /// fails closed on tight or non-zero headerpad before any Stage 3 disk mutation.
    pub injection_target_headerpad: Option<InjectionHeadroom>,
    pub root_macho_binaries: Vec<MachoBinarySnapshot>,
    pub root_framework_problems: Vec<String>,
    pub root_embedded_profile: EmbeddedProfileSnapshot,
    pub nested_bundles: Vec<NestedBundleSnapshot>,
    pub other_profiled_bundles: Vec<ExtraProfiledBundleSnapshot>,
    pub icon_rel_paths: Vec<PathBuf>,
    pub signable_items: Vec<SignableItemSnapshot>,
}

pub(super) fn ensure_not_symlink(path: &Path, role: &str) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(sm) => {
            if sm.file_type().is_symlink() {
                bail!("refusing symlinked {role}: {}", path.display());
            }
            Ok(Some(sm))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("inspecting {role} metadata: {}", path.display())),
    }
}

pub(super) fn same_filesystem_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub(super) fn find_bundle_info_plist_strict(bundle_dir: &Path) -> Result<Option<PathBuf>> {
    let flat = bundle_dir.join("Info.plist");
    if let Some(sm) = ensure_not_symlink(&flat, "Info.plist inside bundle")?
        && sm.is_file()
    {
        return Ok(Some(flat));
    }
    let contents = bundle_dir.join("Contents");
    if let Some(csm) = ensure_not_symlink(&contents, "Contents directory inside bundle")?
        && csm.is_dir()
    {
        let macos = contents.join("Info.plist");
        if let Some(sm) = ensure_not_symlink(&macos, "Contents/Info.plist inside bundle")?
            && sm.is_file()
        {
            return Ok(Some(macos));
        }
    }
    Ok(None)
}

pub(super) fn bundle_embedded_profile_path(bundle_dir: &Path) -> Result<PathBuf> {
    let contents = bundle_dir.join("Contents");
    let target =
        if ensure_not_symlink(&contents, "Contents directory")?.is_some_and(|sm| sm.is_dir()) {
            contents.join("embedded.provisionprofile")
        } else {
            bundle_dir.join("embedded.mobileprovision")
        };
    ensure_not_symlink(&target, "embedded provisioning profile")?;
    Ok(target)
}

pub(super) fn reject_forbidden_bundle_symlinks(bundle_dir: &Path) -> Result<()> {
    let Some(bsm) = ensure_not_symlink(bundle_dir, "bundle directory")? else {
        bail!("bundle directory does not exist: {}", bundle_dir.display());
    };
    if !bsm.is_dir() {
        bail!("bundle path is not a directory: {}", bundle_dir.display());
    }
    let _ = find_bundle_info_plist_strict(bundle_dir)?;
    let _ = bundle_embedded_profile_path(bundle_dir)?;

    let mut bases = vec![bundle_dir.to_path_buf()];
    let contents = bundle_dir.join("Contents");
    if ensure_not_symlink(&contents, "Contents directory")?.is_some_and(|sm| sm.is_dir()) {
        bases.push(contents);
    }
    for base in bases {
        for (container_name, ext, _) in NESTED_BUNDLE_CONTAINERS {
            for child in bundles_in(&base.join(container_name), ext)? {
                reject_forbidden_bundle_symlinks(&child)?;
            }
        }
    }
    Ok(())
}

/// Collect signable bundles and dylibs under `dir`.
///
/// Outside `.framework` bundles, symlinked `.app`/`.appex`/`.xpc`/`.bundle`/`.dylib` and
/// container/plist entries are refused, and any symlink escaping `root_canon` fails closed.
/// Inside a `.framework` bundle (`enclosing_framework_canon == Some(fw_canon)`), internal
/// relative symlinks confined strictly within `fw_canon` (such as standard macOS versioned
/// framework symlinks and Sparkle 2 `Updater.app -> Versions/Current/Updater.app`) are validated
/// via [`resolve_confined_in_framework`] and skipped so their real targets under `Versions/*` are
/// walked once without duplication while escaping, absolute, or dangling symlinks fail closed.
fn collect_signable_bundles_inner(
    root_canon: &Path,
    dir: &Path,
    enclosing_framework_canon: Option<&Path>,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| format!("reading bundle directory {}", dir.display()));
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    paths.sort();
    for p in paths {
        let sm = fs::symlink_metadata(&p)
            .with_context(|| format!("inspecting bundle entry {}", p.display()))?;
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "_CodeSignature" || name == "SC_Info" || name.starts_with("._") {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if sm.file_type().is_symlink() {
            if let Some(fw_canon) = enclosing_framework_canon {
                let _ = resolve_confined_in_framework(&p, fw_canon, "framework symlink")?;
                continue;
            }
            if matches!(ext, "app" | "appex" | "xpc" | "bundle" | "dylib")
                || matches!(
                    name,
                    "Info.plist" | "PlugIns" | "Extensions" | "Watch" | "AppClips"
                )
            {
                bail!("refusing symlinked bundle component: {}", p.display());
            }
            match fs::canonicalize(&p) {
                Ok(resolved) if !resolved.starts_with(root_canon) => {
                    bail!(
                        "symlink inside bundle escapes bundle root ({} -> {})",
                        p.display(),
                        resolved.display()
                    );
                }
                Ok(_) | Err(_) => continue,
            }
        }
        if sm.is_file() {
            if ext == "dylib" {
                out.push(p);
            }
            continue;
        }
        match ext {
            "app" | "appex" | "xpc" | "bundle" => {
                if find_bundle_info_plist_strict(&p)?.is_some() {
                    out.push(p.clone());
                }
                // Reset framework symlink relaxation when entering a real nested bundle so
                // symlinks inside e.g. `Sparkle.framework/Versions/B/Updater.app` obey standard
                // strict bundle rules (any nested `.framework` inside it sets its own scope).
                collect_signable_bundles_inner(root_canon, &p, None, out)?;
            }
            "framework" => {
                let fw_canon = fs::canonicalize(&p)
                    .with_context(|| format!("canonicalizing framework {}", p.display()))?;
                if !fw_canon.starts_with(root_canon) {
                    bail!(
                        "framework bundle escapes bundle root ({} -> {})",
                        p.display(),
                        fw_canon.display()
                    );
                }
                out.push(p.clone());
                collect_signable_bundles_inner(root_canon, &p, Some(&fw_canon), out)?;
            }
            _ => {
                collect_signable_bundles_inner(root_canon, &p, enclosing_framework_canon, out)?;
            }
        }
    }
    Ok(())
}

pub(super) fn collect_signable_bundles(
    root_canon: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    collect_signable_bundles_inner(root_canon, dir, None, out)
}

/// `app` and every `.app` / `.appex` inside it: the bundles signed against a provisioning
/// profile (frameworks and dylibs keep their own entitlements).
pub(crate) fn profiled_bundles(app: &Path) -> Result<Vec<PathBuf>> {
    let root_canon =
        fs::canonicalize(app).with_context(|| format!("canonicalizing {}", app.display()))?;
    let mut bundles = vec![app.to_path_buf()];
    collect_signable_bundles(&root_canon, app, &mut bundles)?;
    bundles.retain(|p| {
        p == app
            || matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("app" | "appex")
            )
    });
    Ok(bundles)
}

/// Bounded non-symlink reader for `Info.plist` files preserving XML vs binary plist format.
///
/// Safety violations (symlinks, path escapes, non-regular files, oversized plists) ALWAYS fail
/// closed. When `allow_corrupt_plist` is `true` (used by read-only platform/installability
/// checks), corrupt XML/binary plist content falls back to an empty dictionary so per-bundle
/// layout inspection reports `InvalidInfoPlist` rather than aborting the whole tree scan.
fn read_bounded_plist_with_policy(
    path: &Path,
    root_canon: Option<&Path>,
    allow_corrupt_plist: bool,
) -> Result<(Dictionary, PlistFormat)> {
    let raw = read_bounded_regular_bytes(path, MAX_INFO_PLIST_BYTES, root_canon)
        .map_err(|e| e.into_anyhow("plist", path, root_canon, None))?;
    let fmt = if raw.starts_with(b"bplist") {
        PlistFormat::Binary
    } else {
        PlistFormat::Xml
    };
    match Value::from_reader(Cursor::new(&raw)) {
        Ok(Value::Dictionary(dict)) => Ok((dict, fmt)),
        Ok(_) if allow_corrupt_plist => Ok((Dictionary::new(), fmt)),
        Ok(_) => bail!("root of plist {} is not a dictionary", path.display()),
        Err(_) if allow_corrupt_plist => Ok((Dictionary::new(), fmt)),
        Err(err) => Err(err).with_context(|| format!("parsing plist {}", path.display())),
    }
}

/// Bounded non-symlink reader for `Info.plist` files preserving XML vs binary plist format.
pub(super) fn read_bounded_plist_preserving_format(
    path: &Path,
    root_canon: Option<&Path>,
) -> Result<(Dictionary, PlistFormat)> {
    read_bounded_plist_with_policy(path, root_canon, false)
}

/// Load a provisioning profile via a bounded non-symlink read and validate expiry (at `now_unix`)
/// and team ID.
pub(super) fn load_and_validate_profile(
    prof_path: &Path,
    team_id: &str,
    now_unix: i64,
) -> Result<ProvisioningProfileMeta> {
    ensure_not_symlink(prof_path, "provisioning profile")?;
    let raw = read_bounded_regular_bytes(prof_path, MAX_PROFILE_BYTES, None)
        .map_err(|e| e.into_anyhow("provisioning profile", prof_path, None, None))?;
    let pm = ProvisioningProfileMeta::from_bytes(raw)
        .with_context(|| format!("parsing CMS plist in {}", prof_path.display()))?;
    if pm.is_expired_at(now_unix) {
        bail!("provisioning profile {} is expired", prof_path.display());
    }
    if !team_id.is_empty() && !pm.team_id.is_empty() && team_id != pm.team_id {
        bail!(
            "provisioning profile team '{}' does not match requested team_id '{}'",
            pm.team_id,
            team_id
        );
    }
    Ok(pm)
}

fn read_embedded_profile_snapshot(
    root_app: &Path,
    root_canon: &Path,
    bundle_dir: &Path,
) -> Result<EmbeddedProfileSnapshot> {
    let target = bundle_embedded_profile_path(bundle_dir)?;
    let rel_path = target
        .strip_prefix(root_app)
        .unwrap_or(&target)
        .to_path_buf();
    let Some(sm) = ensure_not_symlink(&target, "embedded provisioning profile")? else {
        return Ok(EmbeddedProfileSnapshot {
            rel_path,
            state: EmbeddedProfileState::Absent,
        });
    };
    if !sm.is_file() {
        return Ok(EmbeddedProfileSnapshot {
            rel_path,
            state: EmbeddedProfileState::Absent,
        });
    }
    let raw =
        read_bounded_regular_bytes(&target, MAX_PROFILE_BYTES, Some(root_canon)).map_err(|e| {
            e.into_anyhow(
                "embedded provisioning profile",
                &target,
                Some(root_canon),
                None,
            )
        })?;
    let parsed = ProvisioningProfileMeta::from_bytes(raw.clone())
        .map(Box::new)
        .map_err(|err| format!("{err:#}"));
    Ok(EmbeddedProfileSnapshot {
        rel_path,
        state: EmbeddedProfileState::Present {
            raw_bytes: raw,
            parsed,
        },
    })
}

fn inspect_bundle_layout_and_binaries(
    bundle_dir: &Path,
) -> Result<(BundleLayoutSnapshot, Vec<MachoBinarySnapshot>, Vec<String>)> {
    let bundle_canon = fs::canonicalize(bundle_dir)
        .with_context(|| format!("canonicalizing bundle {}", bundle_dir.display()))?;
    let mut binaries = Vec::new();
    let mut framework_problems = Vec::new();
    let mut seen_canon_bins = BTreeSet::new();

    let layout = match observe_app_layout(bundle_dir) {
        Ok(obs) => {
            let launch_rel = obs
                .launch_executable_path
                .strip_prefix(bundle_dir)
                .unwrap_or(&obs.launch_executable_path)
                .to_path_buf();
            let code_rel = obs
                .code_image_path
                .strip_prefix(bundle_dir)
                .unwrap_or(&obs.code_image_path)
                .to_path_buf();
            let inj_path = obs.runtime_injection_target();
            let inj_rel = inj_path
                .strip_prefix(bundle_dir)
                .unwrap_or(inj_path)
                .to_path_buf();

            for (idx, bin_path) in obs.all_macho_binaries().into_iter().enumerate() {
                let canon = fs::canonicalize(bin_path)
                    .with_context(|| format!("canonicalizing {}", bin_path.display()))?;
                seen_canon_bins.insert(canon);
                let rel_path = bin_path
                    .strip_prefix(bundle_dir)
                    .unwrap_or(bin_path)
                    .to_path_buf();
                let role = if idx == 0 {
                    BinaryRole::MainExecutable
                } else {
                    match obs.layout {
                        ObservedAppLayout::XcodeDebugDylib { .. } => {
                            BinaryRole::DebugDylibCompanion
                        }
                        ObservedAppLayout::XcloomTwoLayer { .. } => BinaryRole::TwoLayerCodeDylib,
                        ObservedAppLayout::SingleBinary => {
                            bail!(
                                "unexpected secondary Mach-O binary '{}' in SingleBinary bundle {}",
                                bin_path.display(),
                                bundle_dir.display()
                            );
                        }
                    }
                };
                let build_versions =
                    macho_file_build_versions(bin_path).map_err(|err| format!("{err:#}"));
                binaries.push(MachoBinarySnapshot {
                    rel_path,
                    role,
                    build_versions,
                });
            }

            BundleLayoutSnapshot::Observed {
                layout: obs.layout,
                launch_executable_rel: launch_rel,
                code_image_rel: code_rel,
                runtime_injection_target_rel: inj_rel,
            }
        }
        Err(err) => {
            if let Some(ci_err) = err.downcast_ref::<CodeIdentityError>() {
                if ci_err.is_safety_violation() {
                    return Err(err);
                }
                if matches!(
                    ci_err,
                    CodeIdentityError::MissingInfoPlist(_)
                        | CodeIdentityError::MissingBundleExecutable(_)
                        | CodeIdentityError::MainExecutableMissing(_)
                ) {
                    BundleLayoutSnapshot::Missing {
                        reason: format!("{ci_err}"),
                    }
                } else {
                    BundleLayoutSnapshot::Invalid {
                        reason: format!("{ci_err}"),
                    }
                }
            } else {
                BundleLayoutSnapshot::Invalid {
                    reason: format!("bundle binary could not be parsed as Mach-O ({err:#})"),
                }
            }
        }
    };

    for entry in collect_bundle_framework_binaries(bundle_dir, &bundle_canon, &mut seen_canon_bins)?
    {
        match entry {
            InspectedFrameworkEntry::Problem(msg) => {
                if !framework_problems.contains(&msg) {
                    framework_problems.push(msg);
                }
            }
            InspectedFrameworkEntry::Binary {
                rel_path,
                is_framework_executable,
                build_versions,
            } => binaries.push(MachoBinarySnapshot {
                rel_path,
                role: if is_framework_executable {
                    BinaryRole::FrameworkExecutable
                } else {
                    BinaryRole::FrameworkDylib
                },
                build_versions,
            }),
        }
    }

    Ok((layout, binaries, framework_problems))
}

fn classify_signable_kind(root_app: &Path, item_path: &Path) -> SignableItemKind {
    if item_path == root_app {
        return SignableItemKind::RootApp;
    }
    match item_path.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "app" => SignableItemKind::NestedApp,
        "appex" => SignableItemKind::Extension,
        "framework" => SignableItemKind::Framework,
        "dylib" => SignableItemKind::Dylib,
        "xpc" => SignableItemKind::Xpc,
        _ => SignableItemKind::Bundle,
    }
}

fn read_framework_info_plist_confined(
    app_canon: &Path,
    fw_dir: &Path,
) -> Result<Option<InfoPlistSnapshot>> {
    let fw_canon = fs::canonicalize(fw_dir)
        .with_context(|| format!("canonicalizing framework {}", fw_dir.display()))?;
    let Some(ip) = resolve_confined_framework_info_plist(fw_dir, &fw_canon)? else {
        return Ok(None);
    };
    let Ok((dict, format)) = read_bounded_plist_preserving_format(&ip, Some(&fw_canon)) else {
        return Ok(None);
    };
    Ok(Some(InfoPlistSnapshot {
        rel_path: ip.strip_prefix(app_canon).unwrap_or(&ip).to_path_buf(),
        dict,
        format,
    }))
}

impl BundleSnapshot {
    /// Read a complete immutable snapshot of `app_dir`, including compiled entitlements, failing
    /// closed on symlinks, path escapes, oversized plists/profiles, or missing root metadata.
    #[cfg(test)]
    pub(crate) fn read(app_dir: &Path) -> Result<Self> {
        Self::read_with_options(app_dir, SnapshotReadOptions::default())
    }

    /// Read an immutable snapshot of `app_dir` with explicit on-demand read options.
    pub(crate) fn read_with_options(app_dir: &Path, opts: SnapshotReadOptions) -> Result<Self> {
        let Some(src_sm) = ensure_not_symlink(app_dir, "source .app bundle")? else {
            bail!(
                "source .app bundle directory does not exist: {}",
                app_dir.display()
            );
        };
        if !src_sm.is_dir() {
            bail!(
                "source .app bundle path is not a directory: {}",
                app_dir.display()
            );
        }

        reject_forbidden_bundle_symlinks(app_dir)?;
        let app_canon = fs::canonicalize(app_dir)
            .with_context(|| format!("canonicalizing {}", app_dir.display()))?;

        let allow_corrupt_plist = !opts.require_root_bundle_id;
        let (root_info_rel, root_dict, root_format, root_raw_bundle_id) =
            match find_bundle_info_plist_strict(app_dir)? {
                Some(root_info_path) => {
                    let rel = root_info_path
                        .strip_prefix(app_dir)
                        .unwrap_or(&root_info_path)
                        .to_path_buf();
                    let (dict, format) = read_bounded_plist_with_policy(
                        &root_info_path,
                        Some(&app_canon),
                        allow_corrupt_plist,
                    )?;
                    let bid = dict
                        .get("CFBundleIdentifier")
                        .and_then(Value::as_string)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let raw_bid = match bid {
                        Some(b) => b,
                        None if opts.require_root_bundle_id => {
                            bail!(
                                "root Info.plist missing non-empty CFBundleIdentifier in {}",
                                root_info_path.display()
                            );
                        }
                        None => String::new(),
                    };
                    (rel, dict, format, raw_bid)
                }
                None if opts.require_root_bundle_id => {
                    bail!("missing Info.plist inside bundle {}", app_dir.display());
                }
                None => (
                    PathBuf::from("Info.plist"),
                    Dictionary::new(),
                    PlistFormat::Xml,
                    String::new(),
                ),
            };

        let is_macos_bundle = root_info_rel
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == "Contents");

        let (root_layout, root_macho_binaries, root_framework_problems) =
            if opts.inspect_platforms || opts.inspect_headerpad {
                inspect_bundle_layout_and_binaries(app_dir)?
            } else {
                (BundleLayoutSnapshot::NotInspected, Vec::new(), Vec::new())
            };

        let injection_target_headerpad = if opts.inspect_headerpad {
            match &root_layout {
                BundleLayoutSnapshot::Observed {
                    runtime_injection_target_rel,
                    ..
                } => {
                    let target_path = app_dir.join(runtime_injection_target_rel);
                    let headroom = inspect_macho_file_injection_headroom(&target_path)
                        .with_context(|| {
                            format!(
                                "inspecting Mach-O headerpad of runtime injection target {}",
                                target_path.display()
                            )
                        })?;
                    Some(headroom)
                }
                _ => None,
            }
        } else {
            None
        };

        let root_embedded_profile = if opts.read_embedded_profiles {
            read_embedded_profile_snapshot(app_dir, &app_canon, app_dir)?
        } else {
            EmbeddedProfileSnapshot {
                rel_path: if is_macos_bundle {
                    PathBuf::from("Contents/embedded.provisionprofile")
                } else {
                    PathBuf::from("embedded.mobileprovision")
                },
                state: EmbeddedProfileState::Absent,
            }
        };

        // Single canonical nested-bundle walk via `nested_bundles::discover_nested_bundles`.
        let discovered_nested = discover_nested_bundles(app_dir, false)?;
        let mut nested_bundles = Vec::with_capacity(discovered_nested.len());
        for entry in discovered_nested {
            let (dict, format) = read_bounded_plist_with_policy(
                &entry.info_plist_path,
                Some(&app_canon),
                allow_corrupt_plist,
            )?;
            let raw_bundle_id = dict
                .get("CFBundleIdentifier")
                .and_then(Value::as_string)
                .unwrap_or("")
                .to_string();
            let info_rel = entry
                .info_plist_path
                .strip_prefix(app_dir)
                .unwrap_or(&entry.info_plist_path)
                .to_path_buf();
            let (layout, macho_binaries, framework_problems) = if opts.inspect_platforms {
                inspect_bundle_layout_and_binaries(&entry.dir)?
            } else {
                (BundleLayoutSnapshot::NotInspected, Vec::new(), Vec::new())
            };
            let embedded_profile = if opts.read_embedded_profiles {
                read_embedded_profile_snapshot(app_dir, &app_canon, &entry.dir)?
            } else {
                EmbeddedProfileSnapshot {
                    rel_path: entry.rel_dir.join("embedded.mobileprovision"),
                    state: EmbeddedProfileState::Absent,
                }
            };
            nested_bundles.push(NestedBundleSnapshot {
                rel_dir: entry.rel_dir,
                parent_rel_dir: entry.parent_rel_dir,
                kind: entry.kind,
                in_watch_app: entry.in_watch_app,
                info_plist: InfoPlistSnapshot {
                    rel_path: info_rel,
                    dict,
                    format,
                },
                raw_bundle_id,
                layout,
                macho_binaries,
                framework_problems,
                embedded_profile,
            });
        }

        let nested_info_by_rel: BTreeMap<&Path, &InfoPlistSnapshot> = nested_bundles
            .iter()
            .map(|n| (n.rel_dir.as_path(), &n.info_plist))
            .collect();

        let mut signable_items = Vec::new();
        let mut other_profiled_bundles = Vec::new();
        if opts.read_signables {
            let mut raw_signables = vec![app_dir.to_path_buf()];
            collect_signable_bundles(&app_canon, app_dir, &mut raw_signables)?;

            signable_items.reserve(raw_signables.len());
            for item_path in &raw_signables {
                let rel_path = item_path
                    .strip_prefix(app_dir)
                    .unwrap_or(item_path)
                    .to_path_buf();
                let kind = classify_signable_kind(app_dir, item_path);
                let is_known_nested = nested_info_by_rel.contains_key(rel_path.as_path());
                let item_info = if item_path == app_dir {
                    Some(InfoPlistSnapshot {
                        rel_path: root_info_rel.clone(),
                        dict: root_dict.clone(),
                        format: root_format,
                    })
                } else if let Some(cached) = nested_info_by_rel.get(rel_path.as_path()) {
                    Some((*cached).clone())
                } else if kind == SignableItemKind::Framework {
                    read_framework_info_plist_confined(&app_canon, item_path)?
                } else if item_path.is_dir() {
                    match find_bundle_info_plist_strict(item_path)? {
                        Some(ip) => {
                            match read_bounded_plist_preserving_format(&ip, Some(&app_canon)) {
                                Ok((d, fmt)) => Some(InfoPlistSnapshot {
                                    rel_path: ip.strip_prefix(app_dir).unwrap_or(&ip).to_path_buf(),
                                    dict: d,
                                    format: fmt,
                                }),
                                Err(_) => None,
                            }
                        }
                        None => None,
                    }
                } else {
                    None
                };
                let bundle_id = item_info.as_ref().and_then(|info| {
                    info.dict
                        .get("CFBundleIdentifier")
                        .and_then(Value::as_string)
                        .map(str::to_string)
                });
                let compiled_entitlements = if opts.read_entitlements {
                    read_archived_entitlements(item_path)
                } else {
                    Dictionary::new()
                };
                signable_items.push(SignableItemSnapshot {
                    rel_path: rel_path.clone(),
                    kind,
                    bundle_id,
                    compiled_entitlements,
                });

                if kind.is_app_or_extension()
                    && !rel_path.as_os_str().is_empty()
                    && !is_known_nested
                {
                    let (layout, macho_binaries, framework_problems) = if opts.inspect_platforms {
                        inspect_bundle_layout_and_binaries(item_path)?
                    } else {
                        (BundleLayoutSnapshot::NotInspected, Vec::new(), Vec::new())
                    };
                    other_profiled_bundles.push(ExtraProfiledBundleSnapshot {
                        rel_dir: rel_path,
                        info_plist: item_info,
                        layout,
                        macho_binaries,
                        framework_problems,
                    });
                }
            }
        }

        let icon_rel_paths = if opts.read_icons {
            xcloom_car::badge::collect_app_icon_pngs(app_dir)?
        } else {
            Vec::new()
        };

        let bundle_stem = app_dir
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("App")
            .to_string();

        Ok(Self {
            bundle_stem,
            is_macos_bundle,
            root_info: InfoPlistSnapshot {
                rel_path: root_info_rel,
                dict: root_dict,
                format: root_format,
            },
            root_raw_bundle_id,
            root_layout,
            injection_target_headerpad,
            root_macho_binaries,
            root_framework_problems,
            root_embedded_profile,
            nested_bundles,
            other_profiled_bundles,
            icon_rel_paths,
            signable_items,
        })
    }
}
