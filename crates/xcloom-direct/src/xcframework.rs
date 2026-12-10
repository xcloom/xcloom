//! Pure-Rust `.xcframework` (`XFWK`) slice resolver, Mach-O/archive linkage classifier,
//! fat Mach-O slice thinner, bundle stripper (`Headers`, `PrivateHeaders`, `Modules`,
//! `*.bcsymbolmap`), companion `.bundle` copier, and linker/compiler flag generator.

use anyhow::{bail, Context, Result};
use plist::Value as PlistValue;
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_core::config::{ApplePlatform, SdkTarget};
use xcloom_core::fs_clone::clone_or_copy_entry;

const MH_MAGIC: u32 = 0xfeed_face;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_CIGAM_64: u32 = 0xbfba_feca;

const MH_OBJECT: u32 = 1;
const MH_DYLIB: u32 = 6;
const MH_DYLIB_STUB: u32 = 9;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const THIN_AR_MAGIC: &[u8; 8] = b"!<thin>\n";

/// Binary linkage kind of a resolved `.xcframework` library slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XcFrameworkLinkage {
    /// Dynamic Mach-O framework (`MH_DYLIB`): linked via `-F` + `-framework`, embedded into
    /// `App.app/Frameworks/<Name>.framework`, stripped of headers/modules/bcsymbolmaps, and signed.
    DynamicFramework,
    /// Static `.framework` wrapping an `!<arch>` archive or relocatable `MH_OBJECT`:
    /// headers/modules exposed via `-F` / `-I`, archive linked directly, NEVER copied into `Frameworks/`.
    StaticFramework,
    /// Standalone static `.a` archive (`!<arch>` or `MH_OBJECT`):
    /// headers exposed via `-I` / modulemap, linked directly, NEVER copied into `Frameworks/`.
    StaticLibrary,
}

impl XcFrameworkLinkage {
    pub fn is_dynamic(self) -> bool {
        matches!(self, Self::DynamicFramework)
    }

    pub fn is_static(self) -> bool {
        matches!(self, Self::StaticFramework | Self::StaticLibrary)
    }
}

/// Parsed entry from `<Name>.xcframework/Info.plist` -> `AvailableLibraries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XcFrameworkSliceInfo {
    pub library_identifier: String,
    pub library_path: String,
    pub binary_path: Option<String>,
    pub headers_path: Option<String>,
    pub bitcode_symbol_maps_path: Option<String>,
    pub debug_symbols_path: Option<String>,
    pub supported_platform: String,
    pub supported_platform_variant: Option<String>,
    pub supported_architectures: Vec<String>,
}

/// Concrete resolved slice on disk for a target `(ApplePlatform, arch)`.
#[derive(Debug, Clone)]
pub struct ResolvedXcFrameworkSlice {
    pub xcframework_dir: PathBuf,
    pub xcframework_name: String,
    pub info: XcFrameworkSliceInfo,
    /// `<xcframework_dir>/<LibraryIdentifier>`
    pub slice_dir: PathBuf,
    /// `<slice_dir>/<LibraryPath>` (`.framework` dir or `.a` file)
    pub library_path: PathBuf,
    /// Concrete Mach-O dylib or static archive file inside `library_path`
    pub binary_path: PathBuf,
    /// Relative path of `binary_path` inside `library_path` when `library_path` is a `.framework`
    pub binary_rel_in_framework: Option<PathBuf>,
    /// Framework stem name when `library_path` is `<Name>.framework`
    pub framework_name: Option<String>,
    /// Optional resolved headers directory (`<slice_dir>/<HeadersPath>` or `<framework>/Headers`)
    pub headers_dir: Option<PathBuf>,
    /// Optional `module.modulemap` path when present
    pub modulemap_path: Option<PathBuf>,
    /// Optional parent directory containing `<Module>.swiftmodule`
    pub swiftmodule_search_dir: Option<PathBuf>,
    /// Companion `*.bundle` resource bundles found inside the slice (or static framework)
    pub companion_bundles: Vec<PathBuf>,
    pub linkage: XcFrameworkLinkage,
}

impl ResolvedXcFrameworkSlice {
    /// Clang search flags (`-F` / `-I`) for C/ObjC/C++ targets importing this `.xcframework`.
    pub fn compiler_flags_clang(&self) -> Vec<String> {
        let mut flags = Vec::new();
        if self.framework_name.is_some() {
            flags.push("-F".to_string());
            flags.push(self.slice_dir.display().to_string());
        }
        if let Some(ref hdr) = self.headers_dir {
            flags.push("-I".to_string());
            flags.push(hdr.display().to_string());
        }
        flags
    }

    /// `swiftc` search flags (`-F`, `-I`, `-Xcc -fmodule-map-file=...`) for Swift targets.
    pub fn compiler_flags_swiftc(&self) -> Vec<String> {
        let mut flags = Vec::new();
        if self.framework_name.is_some() {
            flags.push("-F".to_string());
            flags.push(self.slice_dir.display().to_string());
        }
        if let Some(ref smod_dir) = self.swiftmodule_search_dir {
            flags.push("-I".to_string());
            flags.push(smod_dir.display().to_string());
        }
        if let Some(ref hdr) = self.headers_dir {
            if self.framework_name.is_none() {
                flags.push("-I".to_string());
                flags.push(hdr.display().to_string());
            }
            flags.push("-Xcc".to_string());
            flags.push(format!("-I{}", hdr.display()));
        }
        if self.framework_name.is_none()
            && let Some(ref mm) = self.modulemap_path
        {
            flags.push("-Xcc".to_string());
            flags.push(format!("-fmodule-map-file={}", mm.display()));
        }
        flags
    }

    /// Linker arguments for `ld64.lld` (`-F` + `-framework` + `-rpath` for dynamic frameworks;
    /// direct archive path for static `.a` / static `.framework`).
    pub fn linker_flags(&self, is_appex: bool) -> Vec<String> {
        match self.linkage {
            XcFrameworkLinkage::DynamicFramework => {
                let fw_name = self
                    .framework_name
                    .as_deref()
                    .unwrap_or(self.xcframework_name.as_str());
                let mut args = vec![
                    "-F".to_string(),
                    self.slice_dir.display().to_string(),
                    "-framework".to_string(),
                    fw_name.to_string(),
                    "-rpath".to_string(),
                    if is_appex {
                        "@executable_path/../../Frameworks".to_string()
                    } else {
                        "@executable_path/Frameworks".to_string()
                    },
                ];
                if is_appex {
                    args.push("-rpath".to_string());
                    args.push("@executable_path/Frameworks".to_string());
                }
                args
            }
            XcFrameworkLinkage::StaticFramework | XcFrameworkLinkage::StaticLibrary => {
                vec![self.binary_path.display().to_string()]
            }
        }
    }
}

/// Validate a relative path from `.xcframework/Info.plist`, rejecting empty paths, absolute paths,
/// backslashes, NULs, and any `.` or `..` traversal components.
pub fn validate_xcframework_relative_subpath(raw: &str, field_label: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty {field_label} in .xcframework/Info.plist");
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        bail!("invalid path characters or absolute path in .xcframework {field_label}: '{raw}'");
    }
    let mut clean = PathBuf::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            bail!(
                "path traversal component '{seg}' rejected in .xcframework {field_label}: '{raw}'"
            );
        }
        clean.push(seg);
    }
    if clean.as_os_str().is_empty() {
        bail!("empty normalized {field_label} in .xcframework/Info.plist");
    }
    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            bail!("disallowed path component in .xcframework {field_label}: '{raw}'");
        }
    }
    Ok(clean)
}

fn ensure_tree_confined_to_xcframework(
    path: &Path,
    canon_xcf_root: &Path,
    label: &str,
) -> Result<()> {
    let smeta = fs::symlink_metadata(path)
        .with_context(|| format!("stat .xcframework {label} '{}'", path.display()))?;
    let resolved = fs::canonicalize(path)
        .with_context(|| format!("resolving .xcframework {label} '{}'", path.display()))?;
    if !resolved.starts_with(canon_xcf_root) {
        bail!(
            ".xcframework {label} '{}' escapes xcframework root '{}' (resolved to '{}')",
            path.display(),
            canon_xcf_root.display(),
            resolved.display()
        );
    }
    if smeta.is_dir() && !smeta.file_type().is_symlink() {
        for entry in fs::read_dir(path)?.flatten() {
            ensure_tree_confined_to_xcframework(&entry.path(), canon_xcf_root, label)?;
        }
    }
    Ok(())
}

/// Parse all `AvailableLibraries` slice entries from `<Name>.xcframework/Info.plist`,
/// enforcing strict relative-path sanitization on every path field before returning.
pub fn parse_xcframework_info_plist_bytes(plist_bytes: &[u8]) -> Result<Vec<XcFrameworkSliceInfo>> {
    let root_val: PlistValue =
        plist::from_bytes(plist_bytes).context("parsing .xcframework/Info.plist")?;
    let root_dict = root_val
        .as_dictionary()
        .ok_or_else(|| anyhow::anyhow!(".xcframework/Info.plist root is not a dictionary"))?;

    if let Some(pkg_type) = root_dict
        .get("CFBundlePackageType")
        .and_then(|v| v.as_string())
        && pkg_type != "XFWK"
    {
        bail!(
                "unexpected CFBundlePackageType '{pkg_type}' in .xcframework/Info.plist (expected 'XFWK')"
            );
    }

    let libs = root_dict
        .get("AvailableLibraries")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            anyhow::anyhow!(".xcframework/Info.plist missing AvailableLibraries array")
        })?;

    let mut out = Vec::with_capacity(libs.len());
    for (idx, item) in libs.iter().enumerate() {
        let d = item.as_dictionary().ok_or_else(|| {
            anyhow::anyhow!("AvailableLibraries[{idx}] in .xcframework/Info.plist is not a dict")
        })?;

        let raw_id = d
            .get("LibraryIdentifier")
            .and_then(|v| v.as_string())
            .ok_or_else(|| {
                anyhow::anyhow!("AvailableLibraries[{idx}] missing LibraryIdentifier")
            })?;
        validate_xcframework_relative_subpath(raw_id, "LibraryIdentifier")?;

        let raw_lib_path = d
            .get("LibraryPath")
            .and_then(|v| v.as_string())
            .ok_or_else(|| anyhow::anyhow!("AvailableLibraries[{idx}] missing LibraryPath"))?;
        validate_xcframework_relative_subpath(raw_lib_path, "LibraryPath")?;

        let binary_path = match d.get("BinaryPath").and_then(|v| v.as_string()) {
            Some(bp) if !bp.trim().is_empty() => {
                validate_xcframework_relative_subpath(bp, "BinaryPath")?;
                Some(bp.trim().to_string())
            }
            _ => None,
        };
        let headers_path = match d.get("HeadersPath").and_then(|v| v.as_string()) {
            Some(hp) if !hp.trim().is_empty() => {
                validate_xcframework_relative_subpath(hp, "HeadersPath")?;
                Some(hp.trim().to_string())
            }
            _ => None,
        };
        let bitcode_symbol_maps_path =
            match d.get("BitcodeSymbolMapsPath").and_then(|v| v.as_string()) {
                Some(bsp) if !bsp.trim().is_empty() => {
                    validate_xcframework_relative_subpath(bsp, "BitcodeSymbolMapsPath")?;
                    Some(bsp.trim().to_string())
                }
                _ => None,
            };
        let debug_symbols_path = match d.get("DebugSymbolsPath").and_then(|v| v.as_string()) {
            Some(dsp) if !dsp.trim().is_empty() => {
                validate_xcframework_relative_subpath(dsp, "DebugSymbolsPath")?;
                Some(dsp.trim().to_string())
            }
            _ => None,
        };

        let supported_platform = d
            .get("SupportedPlatform")
            .and_then(|v| v.as_string())
            .ok_or_else(|| anyhow::anyhow!("AvailableLibraries[{idx}] missing SupportedPlatform"))?
            .trim()
            .to_ascii_lowercase();

        let supported_platform_variant = d
            .get("SupportedPlatformVariant")
            .and_then(|v| v.as_string())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let supported_architectures: Vec<String> = d
            .get("SupportedArchitectures")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                anyhow::anyhow!("AvailableLibraries[{idx}] missing SupportedArchitectures")
            })?
            .iter()
            .filter_map(|v| v.as_string().map(|s| s.trim().to_ascii_lowercase()))
            .filter(|s| !s.is_empty())
            .collect();

        out.push(XcFrameworkSliceInfo {
            library_identifier: raw_id.trim().to_string(),
            library_path: raw_lib_path.trim().to_string(),
            binary_path,
            headers_path,
            bitcode_symbol_maps_path,
            debug_symbols_path,
            supported_platform,
            supported_platform_variant,
            supported_architectures,
        });
    }

    Ok(out)
}

/// Select the matching `XcFrameworkSliceInfo` for `(platform, arch)`.
pub fn select_matching_xcframework_slice<'a>(
    slices: &'a [XcFrameworkSliceInfo],
    platform: ApplePlatform,
    arch: &str,
) -> Option<&'a XcFrameworkSliceInfo> {
    select_matching_xcframework_slice_for_target(slices, SdkTarget::from_platform(platform), arch)
}

/// Select the matching `XcFrameworkSliceInfo` for `(target, arch)` (including Watch Simulator).
pub fn select_matching_xcframework_slice_for_target<'a>(
    slices: &'a [XcFrameworkSliceInfo],
    target: SdkTarget,
    arch: &str,
) -> Option<&'a XcFrameworkSliceInfo> {
    let (want_plats, want_variant) = target.xcframework_platform_and_variant();
    let arch_lower = arch.trim().to_ascii_lowercase();
    slices.iter().find(|s| {
        want_plats.contains(&s.supported_platform.as_str())
            && s.supported_platform_variant.as_deref() == want_variant
            && s.supported_architectures.iter().any(|a| a == &arch_lower)
    })
}

/// Hard byte ceiling for an `.xcframework/Info.plist` read (2 MiB) so an untrusted or malformed
/// `.xcframework` cannot exhaust memory or block on a special file during preflight or builds.
pub const MAX_XCFRAMEWORK_INFO_PLIST_BYTES: u64 = 2 * 1024 * 1024;

struct ConfinedXcFrameworkSlice {
    canon_xcf_root: PathBuf,
    xcf_name: String,
    chosen: XcFrameworkSliceInfo,
    slice_dir: PathBuf,
    library_path: PathBuf,
}

fn select_and_confine_xcframework_slice(
    xcframework_dir: &Path,
    target: SdkTarget,
    arch: &str,
) -> Result<ConfinedXcFrameworkSlice> {
    if !xcframework_dir.is_dir() {
        bail!(
            ".xcframework directory does not exist: {}",
            xcframework_dir.display()
        );
    }
    let canon_xcf_root = fs::canonicalize(xcframework_dir)
        .with_context(|| format!("canonicalizing {}", xcframework_dir.display()))?;
    let xcf_name = xcframework_dir
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Framework")
        .to_string();

    let info_plist_path = xcframework_dir.join("Info.plist");
    let plist_bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &info_plist_path,
        MAX_XCFRAMEWORK_INFO_PLIST_BYTES,
        Some(&canon_xcf_root),
    )
    .map_err(|err| {
        err.into_anyhow(
            ".xcframework Info.plist",
            &info_plist_path,
            Some(&canon_xcf_root),
            None,
        )
    })?;
    let slices = parse_xcframework_info_plist_bytes(&plist_bytes)
        .with_context(|| format!("in {}", info_plist_path.display()))?;

    let chosen = select_matching_xcframework_slice_for_target(&slices, target, arch)
        .ok_or_else(|| {
            let available: Vec<String> = slices
                .iter()
                .map(|s| {
                    format!(
                        "{} ({}{} [{}])",
                        s.library_identifier,
                        s.supported_platform,
                        s.supported_platform_variant
                            .as_deref()
                            .map(|v| format!("-{v}"))
                            .unwrap_or_default(),
                        s.supported_architectures.join(",")
                    )
                })
                .collect();
            anyhow::Error::new(crate::unsupported::DirectUnsupportedError::plain(format!(
                "no compatible slice in '{}' for platform='{}' arch='{}' (available: [{}])",
                xcframework_dir.display(),
                target.sdk_platform_name(),
                arch,
                available.join("; ")
            )))
        })?
        .clone();

    let rel_id =
        validate_xcframework_relative_subpath(&chosen.library_identifier, "LibraryIdentifier")?;
    let rel_lib = validate_xcframework_relative_subpath(&chosen.library_path, "LibraryPath")?;

    let slice_dir = xcframework_dir.join(&rel_id);
    if !slice_dir.is_dir() {
        bail!(
            ".xcframework slice directory missing: {}",
            slice_dir.display()
        );
    }
    ensure_tree_confined_to_xcframework(&slice_dir, &canon_xcf_root, "slice directory")?;

    let library_path = slice_dir.join(&rel_lib);
    if !library_path.exists() {
        bail!(
            ".xcframework LibraryPath missing: {}",
            library_path.display()
        );
    }
    ensure_tree_confined_to_xcframework(&library_path, &canon_xcf_root, "LibraryPath")?;

    Ok(ConfinedXcFrameworkSlice {
        canon_xcf_root,
        xcf_name,
        chosen,
        slice_dir,
        library_path,
    })
}

/// Fast preflight check verifying that an `.xcframework` on disk has a valid `Info.plist`,
/// a slice compatible with `(platform, arch)`, and a confined slice/library path — without
/// reading the slice's Mach-O binary bytes.
pub fn preflight_check_xcframework_slice(
    xcframework_dir: &Path,
    platform: ApplePlatform,
    arch: &str,
) -> Result<()> {
    let _ = select_and_confine_xcframework_slice(
        xcframework_dir,
        SdkTarget::from_platform(platform),
        arch,
    )?;
    Ok(())
}

/// Resolve, confine, and classify a binary `.xcframework` on disk for `(platform, arch)`.
pub fn resolve_xcframework_slice(
    xcframework_dir: &Path,
    platform: ApplePlatform,
    arch: &str,
) -> Result<ResolvedXcFrameworkSlice> {
    resolve_xcframework_slice_for_target(xcframework_dir, SdkTarget::from_platform(platform), arch)
}

/// Resolve, confine, and classify a binary `.xcframework` on disk for `(target, arch)`.
pub fn resolve_xcframework_slice_for_target(
    xcframework_dir: &Path,
    target: SdkTarget,
    arch: &str,
) -> Result<ResolvedXcFrameworkSlice> {
    let ConfinedXcFrameworkSlice {
        canon_xcf_root,
        xcf_name,
        chosen,
        slice_dir,
        library_path,
    } = select_and_confine_xcframework_slice(xcframework_dir, target, arch)?;

    let is_framework_bundle = library_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| e.eq_ignore_ascii_case("framework"))
        .unwrap_or(false);

    let (binary_path, binary_rel_in_framework, framework_name) = if is_framework_bundle {
        let fw_stem = library_path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&xcf_name)
            .to_string();
        let bin_path = if let Some(ref bp_str) = chosen.binary_path {
            let rel_bp = validate_xcframework_relative_subpath(bp_str, "BinaryPath")?;
            slice_dir.join(rel_bp)
        } else {
            resolve_framework_executable_path(&library_path, &fw_stem)
        };
        if !bin_path.is_file() {
            bail!(
                "framework binary not found inside .xcframework slice at {}",
                bin_path.display()
            );
        }
        ensure_tree_confined_to_xcframework(&bin_path, &canon_xcf_root, "framework binary")?;
        let rel_in_fw = bin_path
            .strip_prefix(&library_path)
            .ok()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&fw_stem));
        (bin_path, Some(rel_in_fw), Some(fw_stem))
    } else {
        if !library_path.is_file() {
            bail!(
                ".xcframework static library is not a regular file: {}",
                library_path.display()
            );
        }
        (library_path.clone(), None, None)
    };

    let binary_bytes =
        fs::read(&binary_path).with_context(|| format!("reading {}", binary_path.display()))?;
    let linkage = classify_binary_linkage_bytes(&binary_bytes, is_framework_bundle, arch)
        .with_context(|| format!("classifying binary {}", binary_path.display()))?;

    let headers_dir = if let Some(ref hp_str) = chosen.headers_path {
        let rel_hp = validate_xcframework_relative_subpath(hp_str, "HeadersPath")?;
        let cand = slice_dir.join(rel_hp);
        if cand.is_dir() {
            ensure_tree_confined_to_xcframework(&cand, &canon_xcf_root, "HeadersPath")?;
            Some(cand)
        } else {
            None
        }
    } else if is_framework_bundle {
        let fw_hdr = library_path.join("Headers");
        if fw_hdr.is_dir() {
            Some(fw_hdr)
        } else {
            None
        }
    } else {
        None
    };

    let modulemap_path = headers_dir
        .as_ref()
        .map(|h| h.join("module.modulemap"))
        .filter(|p| p.is_file())
        .or_else(|| {
            if is_framework_bundle {
                let p = library_path.join("Modules").join("module.modulemap");
                p.is_file().then_some(p)
            } else {
                let p = slice_dir.join("module.modulemap");
                p.is_file().then_some(p)
            }
        });

    let swiftmodule_search_dir =
        find_swiftmodule_parent_in_slice(&slice_dir, headers_dir.as_deref());

    let mut companion_bundles = Vec::new();
    collect_companion_bundles_in_dir(&slice_dir, &canon_xcf_root, &mut companion_bundles)?;
    if is_framework_bundle && linkage.is_static() {
        collect_companion_bundles_in_dir(&library_path, &canon_xcf_root, &mut companion_bundles)?;
    }

    Ok(ResolvedXcFrameworkSlice {
        xcframework_dir: xcframework_dir.to_path_buf(),
        xcframework_name: xcf_name,
        info: chosen.clone(),
        slice_dir,
        library_path,
        binary_path,
        binary_rel_in_framework,
        framework_name,
        headers_dir,
        modulemap_path,
        swiftmodule_search_dir,
        companion_bundles,
        linkage,
    })
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

fn resolve_framework_executable_candidate(fw_dir: &Path, exec: &str) -> Option<PathBuf> {
    let direct = fw_dir.join(exec);
    if is_regular_non_symlink(&direct) {
        return Some(direct);
    }
    let current = fw_dir.join("Versions").join("Current").join(exec);
    if let Ok(canon_fw) = fs::canonicalize(fw_dir)
        && let Ok(canon_cur) = fs::canonicalize(&current)
        && canon_cur.starts_with(&canon_fw)
        && is_regular_non_symlink(&canon_cur)
        && let Ok(rel) = canon_cur.strip_prefix(&canon_fw)
    {
        return Some(fw_dir.join(rel));
    }
    let versioned = fw_dir.join("Versions").join("A").join(exec);
    if is_regular_non_symlink(&versioned) {
        return Some(versioned);
    }
    None
}

fn resolve_framework_executable_path(fw_dir: &Path, fw_stem: &str) -> PathBuf {
    let info_plists = [
        fw_dir.join("Info.plist"),
        fw_dir.join("Contents").join("Info.plist"),
        fw_dir.join("Versions/Current/Resources/Info.plist"),
        fw_dir.join("Versions/A/Resources/Info.plist"),
    ];
    for ip in &info_plists {
        if ip.is_file()
            && let Ok(PlistValue::Dictionary(d)) = PlistValue::from_file(ip)
            && let Some(exec) = d
                .get("CFBundleExecutable")
                .and_then(|v| v.as_string())
                .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains(".."))
            && let Some(resolved) = resolve_framework_executable_candidate(fw_dir, exec)
        {
            return resolved;
        }
    }
    resolve_framework_executable_candidate(fw_dir, fw_stem).unwrap_or_else(|| fw_dir.join(fw_stem))
}

fn find_swiftmodule_parent_in_slice(
    slice_dir: &Path,
    headers_dir: Option<&Path>,
) -> Option<PathBuf> {
    for dir in [Some(slice_dir), headers_dir].into_iter().flatten() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("swiftmodule") {
                return Some(dir.to_path_buf());
            }
        }
    }
    None
}

fn collect_companion_bundles_in_dir(
    dir: &Path,
    canon_xcf_root: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext.eq_ignore_ascii_case("bundle") && p.is_dir() {
            ensure_tree_confined_to_xcframework(&p, canon_xcf_root, "companion .bundle")?;
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    Ok(())
}

fn read_u32_endian(buf: &[u8], off: usize, be: bool) -> Result<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("unexpected EOF reading Mach-O header at {off}"))?;
    let arr: [u8; 4] = slice.try_into().unwrap();
    Ok(if be {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    })
}

fn read_u64_endian(buf: &[u8], off: usize, be: bool) -> Result<u64> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| anyhow::anyhow!("unexpected EOF reading fat_arch_64 at {off}"))?;
    let arr: [u8; 8] = slice.try_into().unwrap();
    Ok(if be {
        u64::from_be_bytes(arr)
    } else {
        u64::from_le_bytes(arr)
    })
}

fn macho_arch_name(cputype: u32, cpusubtype: u32) -> &'static str {
    let sub = cpusubtype & 0x00ff_ffff;
    match cputype {
        0x0100_000c => {
            if sub == 2 {
                "arm64e"
            } else {
                "arm64"
            }
        }
        0x0200_000c => "arm64_32",
        0x0100_0007 => "x86_64",
        0x0000_000c => "armv7",
        0x0000_0007 => "i386",
        _ => "unknown",
    }
}

/// Classify an in-memory Mach-O, fat universal binary, or Unix `!<arch>` archive into
/// [`XcFrameworkLinkage`].
pub fn classify_binary_linkage_bytes(
    buf: &[u8],
    in_framework_bundle: bool,
    desired_arch: &str,
) -> Result<XcFrameworkLinkage> {
    if buf.len() >= 8 && (&buf[..8] == AR_MAGIC || &buf[..8] == THIN_AR_MAGIC) {
        return Ok(if in_framework_bundle {
            XcFrameworkLinkage::StaticFramework
        } else {
            XcFrameworkLinkage::StaticLibrary
        });
    }
    if buf.len() < 16 {
        bail!("binary too small ({} bytes) to classify linkage", buf.len());
    }
    let raw_be = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    match raw_be {
        FAT_MAGIC | FAT_CIGAM => {
            let be = raw_be == FAT_MAGIC;
            let nfat = read_u32_endian(buf, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid fat nfat_arch {nfat}");
            }
            let target_arch = desired_arch.trim().to_ascii_lowercase();
            let mut first_slice: Option<&[u8]> = None;
            let mut matched_slice: Option<&[u8]> = None;
            for i in 0..nfat {
                let pos = 8 + i * 20;
                let cputype = read_u32_endian(buf, pos, be)?;
                let cpusubtype = read_u32_endian(buf, pos + 4, be)?;
                let offset = read_u32_endian(buf, pos + 8, be)? as usize;
                let size = read_u32_endian(buf, pos + 12, be)? as usize;
                let s = buf
                    .get(offset..offset.saturating_add(size))
                    .ok_or_else(|| anyhow::anyhow!("fat_arch slice out of bounds"))?;
                if first_slice.is_none() {
                    first_slice = Some(s);
                }
                if macho_arch_name(cputype, cpusubtype) == target_arch {
                    matched_slice = Some(s);
                    break;
                }
            }
            let chosen = matched_slice
                .or(first_slice)
                .ok_or_else(|| anyhow::anyhow!("empty fat binary"))?;
            classify_single_slice_bytes(chosen, in_framework_bundle)
        }
        FAT_MAGIC_64 | FAT_CIGAM_64 => {
            let be = raw_be == FAT_MAGIC_64;
            let nfat = read_u32_endian(buf, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid fat64 nfat_arch {nfat}");
            }
            let target_arch = desired_arch.trim().to_ascii_lowercase();
            let mut first_slice: Option<&[u8]> = None;
            let mut matched_slice: Option<&[u8]> = None;
            for i in 0..nfat {
                let pos = 8 + i * 32;
                let cputype = read_u32_endian(buf, pos, be)?;
                let cpusubtype = read_u32_endian(buf, pos + 4, be)?;
                let offset = read_u64_endian(buf, pos + 8, be)? as usize;
                let size = read_u64_endian(buf, pos + 16, be)? as usize;
                let s = buf
                    .get(offset..offset.saturating_add(size))
                    .ok_or_else(|| anyhow::anyhow!("fat_arch_64 slice out of bounds"))?;
                if first_slice.is_none() {
                    first_slice = Some(s);
                }
                if macho_arch_name(cputype, cpusubtype) == target_arch {
                    matched_slice = Some(s);
                    break;
                }
            }
            let chosen = matched_slice
                .or(first_slice)
                .ok_or_else(|| anyhow::anyhow!("empty fat64 binary"))?;
            classify_single_slice_bytes(chosen, in_framework_bundle)
        }
        _ => classify_single_slice_bytes(buf, in_framework_bundle),
    }
}

fn classify_single_slice_bytes(
    slice: &[u8],
    in_framework_bundle: bool,
) -> Result<XcFrameworkLinkage> {
    if slice.len() >= 8 && (&slice[..8] == AR_MAGIC || &slice[..8] == THIN_AR_MAGIC) {
        return Ok(if in_framework_bundle {
            XcFrameworkLinkage::StaticFramework
        } else {
            XcFrameworkLinkage::StaticLibrary
        });
    }
    if slice.len() < 16 {
        bail!("Mach-O slice too small ({} bytes)", slice.len());
    }
    let raw_be = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let be = match raw_be {
        MH_MAGIC_64 | MH_MAGIC => true,
        MH_CIGAM_64 | MH_CIGAM => false,
        other => bail!("unrecognized Mach-O or archive magic 0x{other:08x}"),
    };
    let filetype = read_u32_endian(slice, 12, be)?;
    match filetype {
        MH_DYLIB | MH_DYLIB_STUB => {
            if in_framework_bundle {
                Ok(XcFrameworkLinkage::DynamicFramework)
            } else {
                bail!(
                    "standalone dynamic .dylib outside .framework is unsupported as static library"
                )
            }
        }
        MH_OBJECT => Ok(if in_framework_bundle {
            XcFrameworkLinkage::StaticFramework
        } else {
            XcFrameworkLinkage::StaticLibrary
        }),
        other => bail!("unsupported Mach-O filetype {other} inside .xcframework"),
    }
}

/// Extract a single-architecture thin Mach-O slice from a `FAT_MAGIC` / `FAT_MAGIC_64` buffer.
/// Returns `Ok(None)` if `buf` is already a thin Mach-O file.
pub fn extract_thin_macho_slice_bytes(buf: &[u8], desired_arch: &str) -> Result<Option<Vec<u8>>> {
    if buf.len() < 8 {
        return Ok(None);
    }
    let raw_be = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let target = desired_arch.trim().to_ascii_lowercase();
    match raw_be {
        FAT_MAGIC | FAT_CIGAM => {
            let be = raw_be == FAT_MAGIC;
            let nfat = read_u32_endian(buf, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid fat nfat_arch {nfat}");
            }
            for i in 0..nfat {
                let pos = 8 + i * 20;
                let cputype = read_u32_endian(buf, pos, be)?;
                let cpusubtype = read_u32_endian(buf, pos + 4, be)?;
                let offset = read_u32_endian(buf, pos + 8, be)? as usize;
                let size = read_u32_endian(buf, pos + 12, be)? as usize;
                if macho_arch_name(cputype, cpusubtype) == target {
                    let s = buf
                        .get(offset..offset.saturating_add(size))
                        .ok_or_else(|| anyhow::anyhow!("fat_arch slice out of bounds"))?;
                    return Ok(Some(s.to_vec()));
                }
            }
            bail!("universal fat binary contains no '{}' slice", desired_arch)
        }
        FAT_MAGIC_64 | FAT_CIGAM_64 => {
            let be = raw_be == FAT_MAGIC_64;
            let nfat = read_u32_endian(buf, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid fat64 nfat_arch {nfat}");
            }
            for i in 0..nfat {
                let pos = 8 + i * 32;
                let cputype = read_u32_endian(buf, pos, be)?;
                let cpusubtype = read_u32_endian(buf, pos + 4, be)?;
                let offset = read_u64_endian(buf, pos + 8, be)? as usize;
                let size = read_u64_endian(buf, pos + 16, be)? as usize;
                if macho_arch_name(cputype, cpusubtype) == target {
                    let s = buf
                        .get(offset..offset.saturating_add(size))
                        .ok_or_else(|| anyhow::anyhow!("fat_arch_64 slice out of bounds"))?;
                    return Ok(Some(s.to_vec()));
                }
            }
            bail!(
                "universal fat64 binary contains no '{}' slice",
                desired_arch
            )
        }
        _ => Ok(None),
    }
}

fn unique_thin_tmp_path(binary_path: &Path) -> PathBuf {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};

    static THIN_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = THIN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = RandomState::new().hash_one((std::process::id(), seq, binary_path));
    let fname = binary_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("binary");
    binary_path.with_file_name(format!(
        ".{fname}.{}-{seq}-{nonce:016x}.xcloom-thin.tmp",
        std::process::id()
    ))
}

/// Thin a universal fat Mach-O binary in-place to `desired_arch` when needed, preserving its
/// original permission bits (with owner-write enabled so subsequent signing succeeds).
/// Returns `Ok(true)` if thinned from a fat binary, `Ok(false)` if already thin.
pub fn thin_fat_macho_if_needed(binary_path: &Path, desired_arch: &str) -> Result<bool> {
    let orig_meta = fs::metadata(binary_path)
        .with_context(|| format!("inspecting {}", binary_path.display()))?;
    let bytes =
        xcloom_core::fs_safe::read_bounded_regular_bytes(binary_path, 1024 * 1024 * 1024, None)
            .map_err(|e| anyhow::anyhow!("reading {}: {e:?}", binary_path.display()))?;
    let Some(thin_bytes) = extract_thin_macho_slice_bytes(&bytes, desired_arch)? else {
        return Ok(false);
    };
    let tmp_path = unique_thin_tmp_path(binary_path);
    if let Err(err) = fs::write(&tmp_path, &thin_bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("writing thinned slice {}", tmp_path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = (orig_meta.permissions().mode() & 0o777) | 0o200;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = orig_meta;
    if let Err(err) = fs::rename(&tmp_path, binary_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "replacing fat binary {} with thinned '{}' slice",
                binary_path.display(),
                desired_arch
            )
        });
    }
    Ok(true)
}

/// Shared base staging for dynamic and codeless-stub `.xcframework` slices into
/// `<app_dir>/Frameworks/<Name>.framework`: removes any prior destination (including broken
/// symlinks), copies the framework bundle, strips development/signature artifacts, and returns
/// `(dst_fw, staged_binary_path)`.
fn stage_framework_xcf_base(
    slice: &ResolvedXcFrameworkSlice,
    app_dir: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let fw_dir_name = slice.library_path.file_name().ok_or_else(|| {
        anyhow::anyhow!("invalid framework path {}", slice.library_path.display())
    })?;
    let frameworks_dir = app_dir.join("Frameworks");
    fs::create_dir_all(&frameworks_dir)?;
    let dst_fw = frameworks_dir.join(fw_dir_name);
    match fs::symlink_metadata(&dst_fw) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            fs::remove_dir_all(&dst_fw)?;
        }
        Ok(_) => {
            fs::remove_file(&dst_fw)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", dst_fw.display())),
    }
    clone_or_copy_entry(&slice.library_path, &dst_fw)?;
    strip_embedded_framework_build_artifacts(&dst_fw)?;

    let mut staged_bin = match &slice.binary_rel_in_framework {
        Some(rel) => dst_fw.join(rel),
        None => resolve_framework_executable_path(
            &dst_fw,
            slice
                .framework_name
                .as_deref()
                .unwrap_or(&slice.xcframework_name),
        ),
    };
    // If the staged executable path is an internal symlink (for example macOS versioned
    // `Foo.framework/Foo -> Versions/Current/Foo`), resolve to the confined regular file inside
    // `dst_fw` so thinning and codeless stub replacement preserve the bundle symlink structure.
    if fs::symlink_metadata(&staged_bin).is_ok_and(|m| m.file_type().is_symlink()) {
        let canon_fw = fs::canonicalize(&dst_fw)
            .with_context(|| format!("canonicalizing {}", dst_fw.display()))?;
        let canon_bin = fs::canonicalize(&staged_bin)
            .with_context(|| format!("canonicalizing {}", staged_bin.display()))?;
        if !canon_bin.starts_with(&canon_fw) {
            bail!(
                "refusing framework executable symlink escaping {}: {}",
                dst_fw.display(),
                staged_bin.display()
            );
        }
        staged_bin = canon_bin;
    }
    Ok((dst_fw, staged_bin))
}

/// Stage a dynamic `.xcframework` slice into `<app_dir>/Frameworks/<Name>.framework`,
/// stripping `Headers`, `PrivateHeaders`, `Modules`, `BCSymbolMaps`, `*.bcsymbolmap`, `*.tbd`, and
/// any stale vendor `_CodeSignature`, and thinning universal fat Mach-O binaries to `desired_arch`.
pub fn stage_dynamic_xcframework_into_app(
    slice: &ResolvedXcFrameworkSlice,
    app_dir: &Path,
    desired_arch: &str,
) -> Result<PathBuf> {
    if slice.linkage != XcFrameworkLinkage::DynamicFramework {
        bail!(
            "refusing to embed non-dynamic xcframework '{}' ({:?}) into App.app/Frameworks",
            slice.xcframework_name,
            slice.linkage
        );
    }
    let (dst_fw, staged_bin) = stage_framework_xcf_base(slice, app_dir)?;
    if staged_bin.is_file() {
        if slice.info.supported_platform_variant.as_deref() != Some("simulator") {
            thin_fat_macho_if_needed(&staged_bin, desired_arch)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let raw_mode = fs::metadata(&staged_bin)
                .with_context(|| format!("inspecting {}", staged_bin.display()))?
                .permissions()
                .mode();
            let mode = (raw_mode & 0o777) | 0o200;
            if raw_mode & 0o7777 != mode {
                fs::set_permissions(&staged_bin, fs::Permissions::from_mode(mode))
                    .with_context(|| format!("setting permissions on {}", staged_bin.display()))?;
            }
        }
    }
    Ok(dst_fw)
}

/// Stage a static `.framework` `.xcframework` slice into `<app_dir>/Frameworks/<Name>.framework`,
/// matching Xcode's `builtin-copy -remove-static-executable` + codeless framework stub injection:
/// strip development/signature artifacts, replace the static archive binary with the
/// `clang`-compiled stub dylib, and ensure `0o755` permissions.
pub fn stage_static_xcframework_stub_into_app(
    slice: &ResolvedXcFrameworkSlice,
    app_dir: &Path,
    stub_binary_path: &Path,
) -> Result<PathBuf> {
    if slice.linkage != XcFrameworkLinkage::StaticFramework {
        bail!(
            "refusing to stage non-static-framework xcframework '{}' ({:?}) as codeless framework",
            slice.xcframework_name,
            slice.linkage
        );
    }
    let (dst_fw, staged_bin) = stage_framework_xcf_base(slice, app_dir)?;
    match fs::symlink_metadata(&staged_bin) {
        Ok(_) => fs::remove_file(&staged_bin)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", staged_bin.display())),
    }
    if let Some(parent) = staged_bin.parent() {
        fs::create_dir_all(parent)?;
    }
    clone_or_copy_entry(stub_binary_path, &staged_bin)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("setting executable mode on {}", staged_bin.display()))?;
    }
    Ok(dst_fw)
}

/// Copy any companion `*.bundle` resource bundles from a resolved `.xcframework` slice into `app_dir`.
pub fn stage_xcframework_companion_bundles(
    slice: &ResolvedXcFrameworkSlice,
    app_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let mut copied = Vec::new();
    for bundle in &slice.companion_bundles {
        let Some(fname) = bundle.file_name() else {
            continue;
        };
        let dst = app_dir.join(fname);
        if dst.exists() {
            fs::remove_dir_all(&dst)?;
        }
        clone_or_copy_entry(bundle, &dst)?;
        copied.push(dst);
    }
    Ok(copied)
}

fn strip_embedded_framework_build_artifacts(dir: &Path) -> Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(smeta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(
            name,
            "Headers" | "PrivateHeaders" | "Modules" | "BCSymbolMaps" | "_CodeSignature"
        ) {
            if smeta.is_dir() && !smeta.file_type().is_symlink() {
                fs::remove_dir_all(&p)?;
            } else {
                fs::remove_file(&p)?;
            }
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext.eq_ignore_ascii_case("bcsymbolmap") || ext.eq_ignore_ascii_case("tbd") {
            if smeta.is_dir() && !smeta.file_type().is_symlink() {
                fs::remove_dir_all(&p)?;
            } else {
                fs::remove_file(&p)?;
            }
            continue;
        }
        if smeta.is_dir() && !smeta.file_type().is_symlink() {
            strip_embedded_framework_build_artifacts(&p)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "xcframework_tests.rs"]
mod tests;
