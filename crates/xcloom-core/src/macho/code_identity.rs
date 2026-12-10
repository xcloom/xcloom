//! Canonical app bundle layout observation and code identity resolution.
//!
//! One single source of truth for locating an `.app` bundle's active Mach-O code image and
//! resolving its `LC_UUID` across all three layouts:
//! - [`ObservedAppLayout::SingleBinary`]: app code lives in `CFBundleExecutable`.
//! - [`ObservedAppLayout::XcodeDebugDylib`]: Xcode 16/26/27 `ENABLE_DEBUG_DYLIB = YES` stub
//!   linking `<Exec>.debug.dylib` beside the launch executable.
//! - [`ObservedAppLayout::XcloomTwoLayer`]: XCLoom thin stub whose `Info.plist` declares
//!   `XCLoomCodeDylibRelPath`.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};

use super::parse::{
    enumerate_macho_file_slices, parse_macho_dylib_loads_from_file, parse_macho_uuids_from_file,
};
use super::{MachoDylibLoad, MachoUuid};
use crate::edge_tunnel::patch_chain::BaselineUuid;
use crate::fs_safe::{open_bounded_regular_file, read_bounded_regular_bytes, BoundedReadError};

/// `Info.plist` key declaring the bundle-relative path of the Gen-0 code dylib for
/// [`ObservedAppLayout::XcloomTwoLayer`] (for example `"Frameworks/libXCLoomAppCode.dylib"` or
/// `"Demo.xcloom-code.dylib"`). Absence selects normal `SingleBinary` / `XcodeDebugDylib`
/// detection.
pub const XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY: &str = "XCLoomCodeDylibRelPath";

/// Maximum `Info.plist` size accepted while observing an app bundle (4 MiB).
const MAX_INFO_PLIST_BYTES: u64 = 4 * 1024 * 1024;

/// Binary layout observed inside an `.app` bundle on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObservedAppLayout {
    /// Executable and app code share one Mach-O binary (`CFBundleExecutable`).
    SingleBinary,
    /// Xcode `ENABLE_DEBUG_DYLIB = YES`: launch stub loads `<Exec>.debug.dylib`.
    XcodeDebugDylib { companion_rel_path: String },
    /// XCLoom two-layer bundle: thin launch stub plus explicit `XCLoomCodeDylibRelPath`
    /// pointing to the Gen-0 code dylib inside the `.app` bundle.
    XcloomTwoLayer { code_dylib_rel_path: String },
}

impl ObservedAppLayout {
    /// Binary that `ota.rs` should inject runtime `LC_LOAD_DYLIB` commands into.
    ///
    /// - `SingleBinary`: the single executable itself.
    /// - `XcodeDebugDylib`: the companion `<Exec>.debug.dylib` (Xcode's stub has tight headerpad
    ///   and always loads the companion at startup).
    /// - `XcloomTwoLayer`: the thin launch stub (it stays loaded across all Gen-0..Gen-N code
    ///   dylibs and is linked with full headerpad).
    pub fn runtime_injection_target<'a>(
        &self,
        launch_executable_path: &'a Path,
        code_image_path: &'a Path,
    ) -> &'a Path {
        match self {
            Self::SingleBinary | Self::XcloomTwoLayer { .. } => launch_executable_path,
            Self::XcodeDebugDylib { .. } => code_image_path,
        }
    }
}

/// Observed bundle layout and Mach-O paths before `LC_UUID` extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedAppBundle {
    pub layout: ObservedAppLayout,
    pub launch_executable_path: PathBuf,
    pub code_image_path: PathBuf,
}

impl ObservedAppBundle {
    /// Binary that `ota.rs` should inject runtime `LC_LOAD_DYLIB` commands into.
    pub fn runtime_injection_target(&self) -> &Path {
        self.layout
            .runtime_injection_target(&self.launch_executable_path, &self.code_image_path)
    }

    /// Distinct Mach-O binaries making up this bundle's launch + code surface (for platform and
    /// installability verification).
    pub fn all_macho_binaries(&self) -> Vec<&Path> {
        if self.code_image_path == self.launch_executable_path {
            vec![self.launch_executable_path.as_path()]
        } else {
            vec![
                self.launch_executable_path.as_path(),
                self.code_image_path.as_path(),
            ]
        }
    }
}

/// Canonical code identity for an `.app` bundle or executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeIdentity {
    pub layout: ObservedAppLayout,
    pub launch_executable_path: PathBuf,
    pub code_image_path: PathBuf,
    pub code_uuid: String,
}

impl CodeIdentity {
    /// Typed [`BaselineUuid`] corresponding to [`Self::code_uuid`].
    pub fn baseline_uuid(&self) -> Result<BaselineUuid> {
        BaselineUuid::parse(&self.code_uuid).map_err(anyhow::Error::from)
    }

    /// Binary that `ota.rs` should inject runtime `LC_LOAD_DYLIB` commands into.
    pub fn runtime_injection_target(&self) -> &Path {
        self.layout
            .runtime_injection_target(&self.launch_executable_path, &self.code_image_path)
    }
}

/// Typed fail-closed error returned by [`observe_app_layout`], [`resolve_app_code_uuid`],
/// [`observe_executable_code_image`], and [`resolve_executable_code_uuid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeIdentityError {
    MissingInfoPlist(PathBuf),
    InvalidInfoPlist { path: PathBuf, detail: String },
    MissingBundleExecutable(PathBuf),
    MainExecutableMissing(PathBuf),
    MissingDebugDylibCompanion(PathBuf),
    MissingCodeDylib(PathBuf),
    MissingMachoUuid(PathBuf),
    SafetyViolation { path: PathBuf, detail: String },
}

impl CodeIdentityError {
    /// Returns `true` when the error represents a path-confinement, symlink, non-regular file, or
    /// invalid layout contract violation that callers must always fail closed on.
    pub fn is_safety_violation(&self) -> bool {
        matches!(self, Self::SafetyViolation { .. })
    }
}

impl std::fmt::Display for CodeIdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingInfoPlist(p) => {
                write!(f, "app bundle missing Info.plist: {}", p.display())
            }
            Self::InvalidInfoPlist { path, detail } => {
                write!(f, "invalid Info.plist {}: {}", path.display(), detail)
            }
            Self::MissingBundleExecutable(p) => {
                write!(f, "Info.plist missing CFBundleExecutable: {}", p.display())
            }
            Self::MainExecutableMissing(p) => {
                write!(f, "main executable does not exist: {}", p.display())
            }
            Self::MissingDebugDylibCompanion(p) => {
                write!(
                    f,
                    "linked debug dylib companion is missing: {}",
                    p.display()
                )
            }
            Self::MissingCodeDylib(p) => {
                write!(
                    f,
                    "declared two-layer code dylib is missing: {}",
                    p.display()
                )
            }
            Self::MissingMachoUuid(p) => {
                write!(f, "Mach-O binary has no LC_UUID: {}", p.display())
            }
            Self::SafetyViolation { path, detail } => {
                write!(f, "{detail}: {}", path.display())
            }
        }
    }
}

impl std::error::Error for CodeIdentityError {}

#[derive(Clone, Copy)]
enum BundleFileRole {
    MainExecutable,
    DebugDylibCompanion,
    TwoLayerCodeDylib,
}

impl BundleFileRole {
    fn label(self) -> &'static str {
        match self {
            Self::MainExecutable => "main executable",
            Self::DebugDylibCompanion => "debug dylib companion",
            Self::TwoLayerCodeDylib => "two-layer code dylib",
        }
    }

    fn missing_err(self, path: PathBuf) -> CodeIdentityError {
        match self {
            Self::MainExecutable => CodeIdentityError::MainExecutableMissing(path),
            Self::DebugDylibCompanion => CodeIdentityError::MissingDebugDylibCompanion(path),
            Self::TwoLayerCodeDylib => CodeIdentityError::MissingCodeDylib(path),
        }
    }

    fn symlink_err(self, path: PathBuf) -> CodeIdentityError {
        CodeIdentityError::SafetyViolation {
            path,
            detail: format!("refusing symlinked {}", self.label()),
        }
    }

    fn non_regular_err(self, path: PathBuf) -> CodeIdentityError {
        CodeIdentityError::SafetyViolation {
            path,
            detail: format!("refusing non-regular {}", self.label()),
        }
    }
}

/// Select the primary `LC_UUID` from a thin or Universal Mach-O UUID set, preferring `arm64`,
/// then `arm64e`, then the first remaining slice.
pub fn select_primary_macho_uuid(uuids: &BTreeSet<MachoUuid>) -> Option<&MachoUuid> {
    uuids
        .iter()
        .find(|u| u.arch == "arm64")
        .or_else(|| uuids.iter().find(|u| u.arch == "arm64e"))
        .or_else(|| uuids.iter().next())
}

fn validate_bundle_rel_path_pure(
    raw: &str,
    label: &str,
) -> std::result::Result<String, CodeIdentityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains("//")
    {
        return Err(CodeIdentityError::SafetyViolation {
            path: PathBuf::from(raw),
            detail: format!("invalid {label} '{raw}'"),
        });
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(CodeIdentityError::SafetyViolation {
                path: PathBuf::from(raw),
                detail: format!("invalid {label} '{raw}'"),
            });
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

fn loads_reference_debug_dylib(loads: &[MachoDylibLoad], expected_name: &str) -> bool {
    let rpath_ref = format!("@rpath/{expected_name}");
    let exec_ref = format!("@executable_path/{expected_name}");
    let loader_ref = format!("@loader_path/{expected_name}");
    loads.iter().any(|d| {
        d.path == rpath_ref || d.path == exec_ref || d.path == loader_ref || d.path == expected_name
    })
}

/// Pure, zero-I/O bundle layout classifier shared between filesystem [`observe_app_layout`] /
/// [`observe_executable_code_image`] and immutable bundle-snapshot callers.
///
/// `launch_rel_path` must be a clean bundle-relative path (for example `"Demo"` for iOS or
/// `"Contents/MacOS/Demo"` for macOS). When `declared_code_dylib_rel` (`Info.plist`'s
/// `XCLoomCodeDylibRelPath`) is `Some`, it must be a clean bundle-relative path distinct from
/// `launch_rel_path` and selects [`ObservedAppLayout::XcloomTwoLayer`]. Otherwise a load command
/// referencing `<Exec>.debug.dylib` selects [`ObservedAppLayout::XcodeDebugDylib`], and all other
/// executables classify as [`ObservedAppLayout::SingleBinary`].
pub fn classify_app_layout_pure(
    launch_rel_path: &str,
    declared_code_dylib_rel: Option<&str>,
    load_commands: &[MachoDylibLoad],
) -> std::result::Result<ObservedAppLayout, CodeIdentityError> {
    let normalized_launch_rel =
        validate_bundle_rel_path_pure(launch_rel_path, "launch executable path")?;

    if let Some(raw) = declared_code_dylib_rel {
        let code_dylib_rel_path =
            validate_bundle_rel_path_pure(raw, XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY)?;
        if code_dylib_rel_path == normalized_launch_rel {
            return Err(CodeIdentityError::SafetyViolation {
                path: PathBuf::from(&code_dylib_rel_path),
                detail: format!(
                    "invalid {XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY} '{code_dylib_rel_path}'"
                ),
            });
        }
        return Ok(ObservedAppLayout::XcloomTwoLayer {
            code_dylib_rel_path,
        });
    }

    let launch_name = normalized_launch_rel
        .rsplit('/')
        .next()
        .unwrap_or(&normalized_launch_rel);
    if !launch_name.ends_with(".debug.dylib") {
        let expected_name = format!("{launch_name}.debug.dylib");
        if loads_reference_debug_dylib(load_commands, &expected_name) {
            return Ok(ObservedAppLayout::XcodeDebugDylib {
                companion_rel_path: format!("{normalized_launch_rel}.debug.dylib"),
            });
        }
    }

    Ok(ObservedAppLayout::SingleBinary)
}

fn validate_single_filename(plist_path: &Path, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(CodeIdentityError::SafetyViolation {
            path: plist_path.to_path_buf(),
            detail: format!("invalid CFBundleExecutable '{raw}'"),
        }
        .into());
    }
    Ok(trimmed.to_string())
}

fn check_regular_info_plist(
    canon_path: &Path,
    display_path: PathBuf,
    context_label: &str,
) -> Result<bool> {
    match fs::symlink_metadata(canon_path) {
        Ok(sm) => {
            if sm.file_type().is_symlink() {
                return Err(CodeIdentityError::SafetyViolation {
                    path: display_path,
                    detail: "refusing symlinked Info.plist path".to_string(),
                }
                .into());
            }
            if sm.is_file() {
                return Ok(true);
            }
            Err(CodeIdentityError::SafetyViolation {
                path: display_path,
                detail: "refusing non-regular Info.plist path".to_string(),
            }
            .into())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("inspecting {context_label}")),
    }
}

fn locate_bundle_info_plist(canon_app: &Path, app_dir: &Path) -> Result<(PathBuf, bool)> {
    let flat_canon = canon_app.join("Info.plist");
    if check_regular_info_plist(
        &flat_canon,
        app_dir.join("Info.plist"),
        &format!("Info.plist metadata in {}", app_dir.display()),
    )? {
        return Ok((flat_canon, false));
    }

    let contents_canon = canon_app.join("Contents");
    match fs::symlink_metadata(&contents_canon) {
        Ok(csm) => {
            if csm.file_type().is_symlink() {
                return Err(CodeIdentityError::SafetyViolation {
                    path: app_dir.join("Contents"),
                    detail: "refusing symlinked Info.plist path".to_string(),
                }
                .into());
            }
            if csm.is_dir() {
                let mac_canon = contents_canon.join("Info.plist");
                if check_regular_info_plist(
                    &mac_canon,
                    app_dir.join("Contents").join("Info.plist"),
                    &format!("Contents/Info.plist metadata in {}", app_dir.display()),
                )? {
                    return Ok((mac_canon, true));
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "inspecting Contents directory metadata in {}",
                    app_dir.display()
                )
            });
        }
    }

    Err(CodeIdentityError::MissingInfoPlist(app_dir.to_path_buf()).into())
}

fn read_bundle_info_dict(
    canon_app: &Path,
    info_canon: &Path,
    info_display: &Path,
) -> Result<Dictionary> {
    let raw = read_bounded_regular_bytes(info_canon, MAX_INFO_PLIST_BYTES, Some(canon_app))
        .map_err(|e| match e {
            BoundedReadError::Symlink => anyhow::Error::from(CodeIdentityError::SafetyViolation {
                path: info_display.to_path_buf(),
                detail: "refusing symlinked Info.plist path".to_string(),
            }),
            BoundedReadError::Directory | BoundedReadError::NotRegularFile => {
                anyhow::Error::from(CodeIdentityError::SafetyViolation {
                    path: info_display.to_path_buf(),
                    detail: "refusing non-regular Info.plist path".to_string(),
                })
            }
            BoundedReadError::OutsideRoot => {
                anyhow::Error::from(CodeIdentityError::SafetyViolation {
                    path: info_display.to_path_buf(),
                    detail: "refusing Info.plist outside app bundle".to_string(),
                })
            }
            other => anyhow::Error::from(CodeIdentityError::InvalidInfoPlist {
                path: info_display.to_path_buf(),
                detail: other.short_reason(),
            }),
        })?;
    let val =
        Value::from_reader(Cursor::new(&raw)).map_err(|e| CodeIdentityError::InvalidInfoPlist {
            path: info_display.to_path_buf(),
            detail: format!("failed to parse plist: {e}"),
        })?;
    match val {
        Value::Dictionary(dict) => Ok(dict),
        _ => Err(CodeIdentityError::InvalidInfoPlist {
            path: info_display.to_path_buf(),
            detail: "root of plist is not a dictionary".to_string(),
        }
        .into()),
    }
}

fn open_bundle_confined_regular_file(
    canon_app: &Path,
    app_dir: &Path,
    rel_path: &str,
    role: BundleFileRole,
) -> Result<(PathBuf, File)> {
    let display_path = app_dir.join(rel_path);
    let mut cur = canon_app.to_path_buf();
    let segments: Vec<&str> = rel_path.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let is_leaf = idx + 1 == segments.len();
        match fs::symlink_metadata(&cur) {
            Ok(sm) => {
                if sm.file_type().is_symlink() {
                    return Err(role.symlink_err(display_path).into());
                }
                if is_leaf {
                    if !sm.is_file() {
                        return Err(role.non_regular_err(display_path).into());
                    }
                } else if !sm.is_dir() {
                    return Err(role.non_regular_err(display_path).into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(role.missing_err(display_path).into());
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "inspecting bundle file metadata: {}",
                        display_path.display()
                    )
                });
            }
        }
    }

    let (file, _) =
        open_bounded_regular_file(&cur, None, Some(canon_app)).map_err(|e| match e {
            BoundedReadError::Symlink => {
                anyhow::Error::from(role.symlink_err(display_path.clone()))
            }
            BoundedReadError::Directory | BoundedReadError::NotRegularFile => {
                anyhow::Error::from(role.non_regular_err(display_path.clone()))
            }
            BoundedReadError::OutsideRoot => {
                anyhow::Error::from(CodeIdentityError::SafetyViolation {
                    path: display_path.clone(),
                    detail: "refusing code image outside app bundle".to_string(),
                })
            }
            BoundedReadError::Io(ref io_err) if io_err.kind() == io::ErrorKind::NotFound => {
                anyhow::Error::from(role.missing_err(display_path.clone()))
            }
            other => other.into_anyhow("bundle Mach-O", &display_path, Some(canon_app), None),
        })?;

    Ok((display_path, file))
}

fn observe_app_layout_open(app_dir: &Path) -> Result<(ObservedAppBundle, File)> {
    let app_meta = fs::symlink_metadata(app_dir)
        .with_context(|| format!("inspecting app bundle {}", app_dir.display()))?;
    if app_meta.file_type().is_symlink() {
        return Err(CodeIdentityError::SafetyViolation {
            path: app_dir.to_path_buf(),
            detail: "refusing symlinked app bundle".to_string(),
        }
        .into());
    }
    if !app_meta.is_dir() {
        bail!("app bundle is not a directory: {}", app_dir.display());
    }
    let canon_app = fs::canonicalize(app_dir)
        .with_context(|| format!("canonicalizing app bundle {}", app_dir.display()))?;

    let (info_canon, is_macos) = locate_bundle_info_plist(&canon_app, app_dir)?;
    let info_display = if is_macos {
        app_dir.join("Contents").join("Info.plist")
    } else {
        app_dir.join("Info.plist")
    };
    let dict = read_bundle_info_dict(&canon_app, &info_canon, &info_display)?;

    let raw_exe = dict
        .get("CFBundleExecutable")
        .ok_or_else(|| CodeIdentityError::MissingBundleExecutable(info_display.clone()))?;
    let exe_str = raw_exe
        .as_string()
        .ok_or_else(|| CodeIdentityError::SafetyViolation {
            path: info_display.clone(),
            detail: format!("invalid CFBundleExecutable '{raw_exe:?}'"),
        })?;
    let exe_name = validate_single_filename(&info_display, exe_str)?;
    let launch_rel = if is_macos {
        format!("Contents/MacOS/{exe_name}")
    } else {
        exe_name
    };

    let (launch_executable_path, mut launch_file) = open_bundle_confined_regular_file(
        &canon_app,
        app_dir,
        &launch_rel,
        BundleFileRole::MainExecutable,
    )?;

    // Validate `launch_file` as a genuine Mach-O across every layout branch.
    let loads = parse_macho_dylib_loads_from_file(&mut launch_file).with_context(|| {
        format!(
            "inspecting dylib loads of {}",
            launch_executable_path.display()
        )
    })?;

    let declared_code_dylib_rel = match dict.get(XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY) {
        None => None,
        Some(val) => Some(
            val.as_string()
                .ok_or_else(|| CodeIdentityError::SafetyViolation {
                    path: info_display.clone(),
                    detail: format!("invalid {XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY} '{val:?}'"),
                })?,
        ),
    };

    let layout =
        classify_app_layout_pure(&launch_rel, declared_code_dylib_rel, &loads).map_err(|err| {
            match err {
                CodeIdentityError::SafetyViolation { detail, .. } => {
                    CodeIdentityError::SafetyViolation {
                        path: info_display,
                        detail,
                    }
                }
                other => other,
            }
        })?;

    match layout {
        ObservedAppLayout::XcloomTwoLayer {
            code_dylib_rel_path,
        } => {
            let (code_image_path, mut code_file) = open_bundle_confined_regular_file(
                &canon_app,
                app_dir,
                &code_dylib_rel_path,
                BundleFileRole::TwoLayerCodeDylib,
            )?;
            enumerate_macho_file_slices(&mut code_file).with_context(|| {
                format!(
                    "validating declared two-layer code dylib Mach-O {}",
                    code_image_path.display()
                )
            })?;
            Ok((
                ObservedAppBundle {
                    layout: ObservedAppLayout::XcloomTwoLayer {
                        code_dylib_rel_path,
                    },
                    launch_executable_path,
                    code_image_path,
                },
                code_file,
            ))
        }
        ObservedAppLayout::XcodeDebugDylib { companion_rel_path } => {
            let (code_image_path, mut companion_file) = open_bundle_confined_regular_file(
                &canon_app,
                app_dir,
                &companion_rel_path,
                BundleFileRole::DebugDylibCompanion,
            )?;
            enumerate_macho_file_slices(&mut companion_file).with_context(|| {
                format!(
                    "validating debug dylib companion Mach-O {}",
                    code_image_path.display()
                )
            })?;
            Ok((
                ObservedAppBundle {
                    layout: ObservedAppLayout::XcodeDebugDylib { companion_rel_path },
                    launch_executable_path,
                    code_image_path,
                },
                companion_file,
            ))
        }
        ObservedAppLayout::SingleBinary => Ok((
            ObservedAppBundle {
                layout: ObservedAppLayout::SingleBinary,
                launch_executable_path: launch_executable_path.clone(),
                code_image_path: launch_executable_path,
            },
            launch_file,
        )),
    }
}

fn observe_executable_open(main_exe: &Path) -> Result<(ObservedAppBundle, File)> {
    let (mut launch_file, _) =
        open_bounded_regular_file(main_exe, None, None).map_err(|e| match e {
            BoundedReadError::Symlink => anyhow::Error::from(
                BundleFileRole::MainExecutable.symlink_err(main_exe.to_path_buf()),
            ),
            BoundedReadError::Directory | BoundedReadError::NotRegularFile => anyhow::Error::from(
                BundleFileRole::MainExecutable.non_regular_err(main_exe.to_path_buf()),
            ),
            BoundedReadError::Io(ref io_err) if io_err.kind() == io::ErrorKind::NotFound => {
                anyhow::Error::from(CodeIdentityError::MainExecutableMissing(
                    main_exe.to_path_buf(),
                ))
            }
            other => other.into_anyhow("main executable", main_exe, None, None),
        })?;

    let loads = parse_macho_dylib_loads_from_file(&mut launch_file)
        .with_context(|| format!("inspecting dylib loads of {}", main_exe.display()))?;

    if let Some(exe_name) = main_exe.file_name().and_then(|s| s.to_str()) {
        let layout = classify_app_layout_pure(exe_name, None, &loads).map_err(|err| match err {
            CodeIdentityError::SafetyViolation { detail, .. } => {
                CodeIdentityError::SafetyViolation {
                    path: main_exe.to_path_buf(),
                    detail,
                }
            }
            other => other,
        })?;
        if let ObservedAppLayout::XcodeDebugDylib { companion_rel_path } = layout {
            let parent = main_exe.parent().unwrap_or_else(|| Path::new("."));
            let companion_path = parent.join(&companion_rel_path);
            let (mut companion_file, _) = open_bounded_regular_file(
                &companion_path,
                None,
                Some(parent),
            )
            .map_err(|e| match e {
                BoundedReadError::Symlink => anyhow::Error::from(
                    BundleFileRole::DebugDylibCompanion.symlink_err(companion_path.clone()),
                ),
                BoundedReadError::Directory | BoundedReadError::NotRegularFile => {
                    anyhow::Error::from(
                        BundleFileRole::DebugDylibCompanion.non_regular_err(companion_path.clone()),
                    )
                }
                BoundedReadError::OutsideRoot => {
                    anyhow::Error::from(CodeIdentityError::SafetyViolation {
                        path: companion_path.clone(),
                        detail: "refusing code image outside app bundle".to_string(),
                    })
                }
                BoundedReadError::Io(ref io_err) if io_err.kind() == io::ErrorKind::NotFound => {
                    anyhow::Error::from(CodeIdentityError::MissingDebugDylibCompanion(
                        companion_path.clone(),
                    ))
                }
                other => other.into_anyhow("debug dylib companion", &companion_path, None, None),
            })?;
            enumerate_macho_file_slices(&mut companion_file).with_context(|| {
                format!(
                    "validating debug dylib companion Mach-O {}",
                    companion_path.display()
                )
            })?;
            return Ok((
                ObservedAppBundle {
                    layout: ObservedAppLayout::XcodeDebugDylib { companion_rel_path },
                    launch_executable_path: main_exe.to_path_buf(),
                    code_image_path: companion_path,
                },
                companion_file,
            ));
        }
    }

    Ok((
        ObservedAppBundle {
            layout: ObservedAppLayout::SingleBinary,
            launch_executable_path: main_exe.to_path_buf(),
            code_image_path: main_exe.to_path_buf(),
        },
        launch_file,
    ))
}

fn finalize_code_uuid(observed: ObservedAppBundle, mut code_file: File) -> Result<CodeIdentity> {
    let uuids = parse_macho_uuids_from_file(&mut code_file)
        .with_context(|| format!("reading LC_UUID of {}", observed.code_image_path.display()))?;
    let chosen = select_primary_macho_uuid(&uuids)
        .ok_or_else(|| CodeIdentityError::MissingMachoUuid(observed.code_image_path.clone()))?;
    let code_uuid = BaselineUuid::parse(&chosen.uuid)
        .map_err(anyhow::Error::from)?
        .as_str()
        .to_string();
    Ok(CodeIdentity {
        layout: observed.layout,
        launch_executable_path: observed.launch_executable_path,
        code_image_path: observed.code_image_path,
        code_uuid,
    })
}

/// Observe an `.app` bundle's binary layout (`SingleBinary`, `XcodeDebugDylib`, or
/// `XcloomTwoLayer`) and return its verified launch executable and active code image paths.
///
/// Enforces bounded non-symlink regular-file reads confined strictly inside `app_dir` and fails
/// closed on missing, symlinked, escaping, or non-Mach-O companions / two-layer code dylibs.
pub fn observe_app_layout(app_dir: &Path) -> Result<ObservedAppBundle> {
    let (observed, _) = observe_app_layout_open(app_dir)?;
    Ok(observed)
}

/// Header-only (`O(sizeofcmds)`) [`CodeIdentity`] resolution returning `code_uuid` for an `.app`
/// bundle, reading `Info.plist` and Mach-O headers from verified `O_NOFOLLOW` descriptors.
pub fn resolve_app_code_uuid(app_dir: &Path) -> Result<CodeIdentity> {
    let (observed, code_file) = observe_app_layout_open(app_dir)?;
    finalize_code_uuid(observed, code_file)
}

/// Observe the active code image for a standalone Mach-O executable path (when no `Info.plist`
/// bundle metadata is present), following a linked `<Exec>.debug.dylib` companion and failing
/// closed when that companion is missing, symlinked, or non-regular.
pub fn observe_executable_code_image(main_exe: &Path) -> Result<ObservedAppBundle> {
    let (observed, _) = observe_executable_open(main_exe)?;
    Ok(observed)
}

/// Header-only (`O(sizeofcmds)`) [`CodeIdentity`] resolution for a standalone Mach-O executable
/// path, following linked `<Exec>.debug.dylib` companions.
pub fn resolve_executable_code_uuid(main_exe: &Path) -> Result<CodeIdentity> {
    let (observed, code_file) = observe_executable_open(main_exe)?;
    finalize_code_uuid(observed, code_file)
}
