//! Pure-Rust `.xcframework` (`XFWK`) slice resolver, Mach-O/archive linkage classifier,
//! fat Mach-O slice thinner, bundle stripper (`Headers`, `PrivateHeaders`, `Modules`,
//! `*.bcsymbolmap`), companion `.bundle` copier, and linker/compiler flag generator.

use anyhow::{bail, Context, Result};
use plist::Value as PlistValue;
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_core::config::ApplePlatform;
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

fn platform_and_variant_for_apple_platform(
    platform: ApplePlatform,
) -> (&'static [&'static str], Option<&'static str>) {
    match platform {
        ApplePlatform::Ios => (&["ios"], None),
        ApplePlatform::IosSimulator => (&["ios"], Some("simulator")),
        ApplePlatform::MacOs => (&["macos"], None),
        ApplePlatform::VisionOs => (&["xros", "visionos"], None),
        ApplePlatform::TvOs => (&["tvos"], None),
        ApplePlatform::WatchOs => (&["watchos"], None),
    }
}

/// Select the matching `XcFrameworkSliceInfo` for `(platform, arch)`.
pub fn select_matching_xcframework_slice<'a>(
    slices: &'a [XcFrameworkSliceInfo],
    platform: ApplePlatform,
    arch: &str,
) -> Option<&'a XcFrameworkSliceInfo> {
    let (want_plats, want_variant) = platform_and_variant_for_apple_platform(platform);
    let arch_lower = arch.trim().to_ascii_lowercase();
    slices.iter().find(|s| {
        want_plats.contains(&s.supported_platform.as_str())
            && s.supported_platform_variant.as_deref() == want_variant
            && s.supported_architectures.iter().any(|a| a == &arch_lower)
    })
}

/// Resolve, confine, and classify a binary `.xcframework` on disk for `(platform, arch)`.
pub fn resolve_xcframework_slice(
    xcframework_dir: &Path,
    platform: ApplePlatform,
    arch: &str,
) -> Result<ResolvedXcFrameworkSlice> {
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
    let plist_bytes = fs::read(&info_plist_path)
        .with_context(|| format!("reading {}", info_plist_path.display()))?;
    let slices = parse_xcframework_info_plist_bytes(&plist_bytes)
        .with_context(|| format!("in {}", info_plist_path.display()))?;

    let chosen = select_matching_xcframework_slice(&slices, platform, arch).ok_or_else(|| {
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
        anyhow::anyhow!(
            "no compatible slice in '{}' for platform='{}' arch='{}' (available: [{}])",
            xcframework_dir.display(),
            platform.as_str(),
            arch,
            available.join("; ")
        )
    })?;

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

fn resolve_framework_executable_path(fw_dir: &Path, fw_stem: &str) -> PathBuf {
    let info_plist = fw_dir.join("Info.plist");
    let contents_info_plist = fw_dir.join("Contents").join("Info.plist");
    for ip in [&info_plist, &contents_info_plist] {
        if ip.is_file()
            && let Ok(PlistValue::Dictionary(d)) = PlistValue::from_file(ip)
            && let Some(exec) = d
                .get("CFBundleExecutable")
                .and_then(|v| v.as_string())
                .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains(".."))
        {
            let direct = fw_dir.join(exec);
            if direct.is_file() {
                return direct;
            }
            let versioned = fw_dir.join("Versions").join("A").join(exec);
            if versioned.is_file() {
                return versioned;
            }
        }
    }
    let direct = fw_dir.join(fw_stem);
    if direct.is_file() {
        return direct;
    }
    let versioned = fw_dir.join("Versions").join("A").join(fw_stem);
    if versioned.is_file() {
        return versioned;
    }
    direct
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

/// Thin a universal fat Mach-O binary in-place to `desired_arch` when needed.
/// Returns `Ok(true)` if thinned from a fat binary, `Ok(false)` if already thin.
pub fn thin_fat_macho_if_needed(binary_path: &Path, desired_arch: &str) -> Result<bool> {
    let bytes =
        fs::read(binary_path).with_context(|| format!("reading {}", binary_path.display()))?;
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
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
    }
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

/// Stage a dynamic `.xcframework` slice into `<app_dir>/Frameworks/<Name>.framework`,
/// stripping `Headers`, `PrivateHeaders`, `Modules`, `BCSymbolMaps`, `*.bcsymbolmap`, and any
/// stale vendor `_CodeSignature` (so outer `sign_app_tree_pure` re-signs inner-first), and
/// thinning universal fat Mach-O binaries to `desired_arch` when needed.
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
    let fw_dir_name = slice.library_path.file_name().ok_or_else(|| {
        anyhow::anyhow!("invalid framework path {}", slice.library_path.display())
    })?;
    let frameworks_dir = app_dir.join("Frameworks");
    fs::create_dir_all(&frameworks_dir)?;
    let dst_fw = frameworks_dir.join(fw_dir_name);
    if dst_fw.exists() {
        fs::remove_dir_all(&dst_fw)?;
    }
    clone_or_copy_entry(&slice.library_path, &dst_fw)?;

    strip_embedded_framework_build_artifacts(&dst_fw)?;

    let staged_bin = match &slice.binary_rel_in_framework {
        Some(rel) => dst_fw.join(rel),
        None => resolve_framework_executable_path(
            &dst_fw,
            slice
                .framework_name
                .as_deref()
                .unwrap_or(&slice.xcframework_name),
        ),
    };
    if staged_bin.is_file() {
        thin_fat_macho_if_needed(&staged_bin, desired_arch)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755));
        }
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
        if ext.eq_ignore_ascii_case("bcsymbolmap") {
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
mod tests {
    use super::*;

    /// The `macho_xray` fuzz target also drives these two entry points; its regression inputs
    /// must not panic here either.
    #[test]
    fn fuzz_regressions_macho_xray_do_not_panic_in_slice_helpers() {
        for data in [
            &include_bytes!(
                "../../../fuzz/regressions/macho_xray/timeout-symtab-segment-nsects-u32max"
            )[..],
            &include_bytes!(
                "../../../fuzz/regressions/macho_xray/timeout-reachability-segment-nsects-huge"
            )[..],
            &include_bytes!("../../../fuzz/regressions/macho_xray/overflow-const-rodata-bytes-sum")
                [..],
            &include_bytes!("../../../fuzz/regressions/macho_xray/overflow-sections-map-sum")[..],
        ] {
            let _ = classify_binary_linkage_bytes(data, true, "arm64");
            let _ = extract_thin_macho_slice_bytes(data, "arm64");
        }
    }
    use plist::Dictionary;
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use xcloom_sign::{sign_app_tree_pure, verify_signature_pure, SigningMaterial};

    fn fast_proptest_config() -> ProptestConfig {
        ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn make_signable_arm64_macho(filetype: u32, cputype: u32, cpusubtype: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 0x8000];
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&cputype.to_le_bytes());
        buf[8..12].copy_from_slice(&cpusubtype.to_le_bytes());
        buf[12..16].copy_from_slice(&filetype.to_le_bytes());
        buf[16..20].copy_from_slice(&2u32.to_le_bytes());
        buf[20..24].copy_from_slice(&144u32.to_le_bytes());
        buf[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        let c0 = 32usize;
        buf[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        buf[c0 + 4..c0 + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        buf[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        buf[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        buf[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());

        let c1 = 104usize;
        buf[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        buf[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        buf[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        buf[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        buf[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

        buf[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        buf
    }

    fn make_fat32_binary(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut cur_off = 8 + slices.len() * 20;
        let mut offsets = Vec::new();
        for (_, _, data) in slices {
            cur_off = (cur_off + 0x3fff) & !0x3fff;
            offsets.push(cur_off);
            cur_off += data.len();
        }
        for ((cputype, cpusubtype, data), &off) in slices.iter().zip(&offsets) {
            out.extend_from_slice(&cputype.to_be_bytes());
            out.extend_from_slice(&cpusubtype.to_be_bytes());
            out.extend_from_slice(&(off as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(&14u32.to_be_bytes());
        }
        for (&off, (_, _, data)) in offsets.iter().zip(slices) {
            out.resize(off, 0);
            out.extend_from_slice(data);
        }
        out
    }

    fn write_xcf_info_plist(xcf_dir: &Path, libs: Vec<Dictionary>) {
        let mut root = Dictionary::new();
        root.insert(
            "CFBundlePackageType".into(),
            PlistValue::String("XFWK".into()),
        );
        root.insert(
            "XCFrameworkFormatVersion".into(),
            PlistValue::String("1.0".into()),
        );
        root.insert(
            "AvailableLibraries".into(),
            PlistValue::Array(libs.into_iter().map(PlistValue::Dictionary).collect()),
        );
        PlistValue::Dictionary(root)
            .to_file_xml(xcf_dir.join("Info.plist"))
            .unwrap();
    }

    fn slice_dict(
        id: &str,
        lib_path: &str,
        platform: &str,
        variant: Option<&str>,
        archs: &[&str],
        headers: Option<&str>,
    ) -> Dictionary {
        let mut d = Dictionary::new();
        d.insert("LibraryIdentifier".into(), PlistValue::String(id.into()));
        d.insert("LibraryPath".into(), PlistValue::String(lib_path.into()));
        d.insert(
            "SupportedPlatform".into(),
            PlistValue::String(platform.into()),
        );
        if let Some(v) = variant {
            d.insert(
                "SupportedPlatformVariant".into(),
                PlistValue::String(v.into()),
            );
        }
        d.insert(
            "SupportedArchitectures".into(),
            PlistValue::Array(
                archs
                    .iter()
                    .map(|a| PlistValue::String((*a).into()))
                    .collect(),
            ),
        );
        if let Some(h) = headers {
            d.insert("HeadersPath".into(), PlistValue::String(h.into()));
        }
        d
    }

    #[test]
    fn resolves_dynamic_xcframework_strips_headers_modules_bcsymbolmaps_thins_fat_and_signs_inner_first(
    ) {
        let td = tempfile::tempdir().unwrap();
        let xcf = td.path().join("AnalyticsKit.xcframework");

        // Simulator slice (must NOT be picked for ApplePlatform::Ios device build!)
        let sim_fw = xcf.join("ios-arm64_x86_64-simulator/AnalyticsKit.framework");
        fs::create_dir_all(&sim_fw).unwrap();
        fs::write(
            sim_fw.join("AnalyticsKit"),
            make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
        )
        .unwrap();

        // Physical iOS slice with fat (arm64 + arm64e) dylib, Headers, PrivateHeaders, Modules, and .bcsymbolmap
        let dev_fw = xcf.join("ios-arm64_arm64e/AnalyticsKit.framework");
        fs::create_dir_all(dev_fw.join("Headers")).unwrap();
        fs::create_dir_all(dev_fw.join("PrivateHeaders")).unwrap();
        fs::create_dir_all(dev_fw.join("Modules")).unwrap();
        fs::write(dev_fw.join("Headers/AnalyticsKit.h"), b"// header\n").unwrap();
        fs::write(dev_fw.join("PrivateHeaders/Internal.h"), b"// priv\n").unwrap();
        fs::write(
            dev_fw.join("Modules/module.modulemap"),
            b"framework module AnalyticsKit {}\n",
        )
        .unwrap();
        fs::write(dev_fw.join("UUID123.bcsymbolmap"), b"bitcode-map").unwrap();

        let mut fw_info = Dictionary::new();
        fw_info.insert(
            "CFBundleExecutable".into(),
            PlistValue::String("AnalyticsKit".into()),
        );
        fw_info.insert(
            "CFBundleIdentifier".into(),
            PlistValue::String("com.vendor.AnalyticsKit".into()),
        );
        fw_info.insert(
            "CFBundlePackageType".into(),
            PlistValue::String("FMWK".into()),
        );
        fw_info.insert(
            "CFBundleShortVersionString".into(),
            PlistValue::String("1.0".into()),
        );
        fw_info.insert("CFBundleVersion".into(), PlistValue::String("1".into()));
        PlistValue::Dictionary(fw_info)
            .to_file_xml(dev_fw.join("Info.plist"))
            .unwrap();

        let arm64_dylib = make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0);
        let arm64e_dylib = make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 2);
        let fat_dylib = make_fat32_binary(&[
            (0x0100_000c, 0, &arm64_dylib),
            (0x0100_000c, 2, &arm64e_dylib),
        ]);
        fs::write(dev_fw.join("AnalyticsKit"), &fat_dylib).unwrap();

        write_xcf_info_plist(
            &xcf,
            vec![
                slice_dict(
                    "ios-arm64_x86_64-simulator",
                    "AnalyticsKit.framework",
                    "ios",
                    Some("simulator"),
                    &["arm64", "x86_64"],
                    None,
                ),
                slice_dict(
                    "ios-arm64_arm64e",
                    "AnalyticsKit.framework",
                    "ios",
                    None,
                    &["arm64", "arm64e"],
                    None,
                ),
            ],
        );

        let resolved = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap();
        assert_eq!(resolved.info.library_identifier, "ios-arm64_arm64e");
        assert_eq!(resolved.linkage, XcFrameworkLinkage::DynamicFramework);

        let app_link = resolved.linker_flags(false);
        assert!(app_link.contains(&"-F".to_string()));
        assert!(app_link.contains(&"-framework".to_string()));
        assert!(app_link.contains(&"AnalyticsKit".to_string()));
        assert!(app_link.contains(&"@executable_path/Frameworks".to_string()));

        let appex_link = resolved.linker_flags(true);
        assert!(appex_link.contains(&"@executable_path/../../Frameworks".to_string()));

        // Stage into host App.app and verify stripping + fat thinning + inner-first signing
        let app_dir = td.path().join("HostApp.app");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(
            app_dir.join("HostApp"),
            make_signable_arm64_macho(2, 0x0100_000c, 0),
        )
        .unwrap();
        let mut app_info = Dictionary::new();
        app_info.insert(
            "CFBundleExecutable".into(),
            PlistValue::String("HostApp".into()),
        );
        app_info.insert(
            "CFBundleIdentifier".into(),
            PlistValue::String("com.acme.host".into()),
        );
        app_info.insert(
            "CFBundlePackageType".into(),
            PlistValue::String("APPL".into()),
        );
        PlistValue::Dictionary(app_info)
            .to_file_xml(app_dir.join("Info.plist"))
            .unwrap();

        let staged_fw = stage_dynamic_xcframework_into_app(&resolved, &app_dir, "arm64").unwrap();
        assert!(!staged_fw.join("Headers").exists());
        assert!(!staged_fw.join("PrivateHeaders").exists());
        assert!(!staged_fw.join("Modules").exists());
        assert!(!staged_fw.join("UUID123.bcsymbolmap").exists());

        // Staged binary must now be thin 64-bit Mach-O (`MH_MAGIC_64`), NOT `FAT_MAGIC`!
        let staged_bytes = fs::read(staged_fw.join("AnalyticsKit")).unwrap();
        assert_eq!(
            u32::from_le_bytes(staged_bytes[0..4].try_into().unwrap()),
            MH_MAGIC_64
        );

        let signed_count = sign_app_tree_pure(
            &app_dir,
            "TEAM123",
            &BTreeMap::new(),
            &SigningMaterial::AdHoc,
        )
        .unwrap();
        assert_eq!(signed_count, 2); // AnalyticsKit.framework signed first, then HostApp.app!
        assert!(verify_signature_pure(&staged_fw).unwrap().valid);
        assert!(verify_signature_pure(&app_dir).unwrap().valid);
    }

    #[test]
    fn resolves_static_archive_and_static_framework_copies_bundles_and_never_embeds_frameworks() {
        let td = tempfile::tempdir().unwrap();

        // 1. Static `.a` xcframework with `Headers/` + `module.modulemap` + companion `CryptoResources.bundle`
        let static_a_xcf = td.path().join("CryptoCore.xcframework");
        let a_slice = static_a_xcf.join("ios-arm64");
        fs::create_dir_all(a_slice.join("Headers")).unwrap();
        fs::create_dir_all(a_slice.join("CryptoResources.bundle")).unwrap();
        fs::write(a_slice.join("libCryptoCore.a"), b"!<arch>\nfake-ar-body").unwrap();
        fs::write(
            a_slice.join("Headers/crypto.h"),
            b"int crypto_init(void);\n",
        )
        .unwrap();
        fs::write(
            a_slice.join("Headers/module.modulemap"),
            b"module CryptoCore { header \"crypto.h\" export * }\n",
        )
        .unwrap();
        fs::write(
            a_slice.join("CryptoResources.bundle/roots.pem"),
            b"CERTDATA",
        )
        .unwrap();
        write_xcf_info_plist(
            &static_a_xcf,
            vec![slice_dict(
                "ios-arm64",
                "libCryptoCore.a",
                "ios",
                None,
                &["arm64"],
                Some("Headers"),
            )],
        );

        let res_a = resolve_xcframework_slice(&static_a_xcf, ApplePlatform::Ios, "arm64").unwrap();
        assert_eq!(res_a.linkage, XcFrameworkLinkage::StaticLibrary);
        assert!(res_a.linkage.is_static());
        assert_eq!(res_a.companion_bundles.len(), 1);
        let swift_flags = res_a.compiler_flags_swiftc();
        assert!(swift_flags
            .iter()
            .any(|f| f.starts_with("-fmodule-map-file=")));
        assert_eq!(
            res_a.linker_flags(false),
            vec![res_a.binary_path.display().to_string()]
        );

        // Must refuse embedding into App.app/Frameworks!
        let app_dir = td.path().join("App.app");
        fs::create_dir_all(&app_dir).unwrap();
        assert!(stage_dynamic_xcframework_into_app(&res_a, &app_dir, "arm64").is_err());
        assert!(!app_dir.join("Frameworks").exists());

        let copied_bundles = stage_xcframework_companion_bundles(&res_a, &app_dir).unwrap();
        assert_eq!(copied_bundles.len(), 1);
        assert!(app_dir.join("CryptoResources.bundle/roots.pem").is_file());

        // 2. Static `.framework` (`MH_OBJECT` inside `FirebaseStatic.framework/FirebaseStatic`)
        let static_fw_xcf = td.path().join("FirebaseStatic.xcframework");
        let sfw_dir = static_fw_xcf.join("ios-arm64/FirebaseStatic.framework");
        fs::create_dir_all(sfw_dir.join("Headers")).unwrap();
        fs::write(
            sfw_dir.join("FirebaseStatic"),
            make_signable_arm64_macho(MH_OBJECT, 0x0100_000c, 0),
        )
        .unwrap();
        write_xcf_info_plist(
            &static_fw_xcf,
            vec![slice_dict(
                "ios-arm64",
                "FirebaseStatic.framework",
                "ios",
                None,
                &["arm64"],
                None,
            )],
        );
        let res_sfw =
            resolve_xcframework_slice(&static_fw_xcf, ApplePlatform::Ios, "arm64").unwrap();
        assert_eq!(res_sfw.linkage, XcFrameworkLinkage::StaticFramework);
        assert!(res_sfw.compiler_flags_swiftc().contains(&"-F".to_string()));
        assert!(stage_dynamic_xcframework_into_app(&res_sfw, &app_dir, "arm64").is_err());
        assert!(!app_dir.join("Frameworks").exists());
    }

    #[test]
    fn rejects_traversal_and_escaping_symlinks_in_xcframework_paths() {
        let td = tempfile::tempdir().unwrap();
        let outside = td.path().join("outside_secret.a");
        fs::write(&outside, b"!<arch>\nSECRET").unwrap();

        for (bad_id, bad_lib) in [
            ("../escape", "libFoo.a"),
            ("ios-arm64", "../../outside_secret.a"),
            ("/etc", "passwd"),
            ("ios-arm64\\evil", "libFoo.a"),
        ] {
            let xcf = td.path().join("Evil.xcframework");
            fs::create_dir_all(&xcf).unwrap();
            write_xcf_info_plist(
                &xcf,
                vec![slice_dict(bad_id, bad_lib, "ios", None, &["arm64"], None)],
            );
            assert!(resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").is_err());
            fs::remove_dir_all(&xcf).unwrap();
        }

        #[cfg(unix)]
        {
            let xcf = td.path().join("SymlinkEvil.xcframework");
            fs::create_dir_all(xcf.join("ios-arm64")).unwrap();
            std::os::unix::fs::symlink(&outside, xcf.join("ios-arm64/libLeak.a")).unwrap();
            write_xcf_info_plist(
                &xcf,
                vec![slice_dict(
                    "ios-arm64",
                    "libLeak.a",
                    "ios",
                    None,
                    &["arm64"],
                    None,
                )],
            );
            assert!(resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").is_err());
        }
    }

    #[test]
    fn variant_matching_distinguishes_ios_simulator_catalyst_macos_and_visionos() {
        let slice_dicts = vec![
            slice_dict("ios-arm64", "A.framework", "ios", None, &["arm64"], None),
            slice_dict(
                "ios-arm64_x86_64-simulator",
                "A.framework",
                "ios",
                Some("simulator"),
                &["arm64", "x86_64"],
                None,
            ),
            slice_dict(
                "ios-arm64_x86_64-maccatalyst",
                "A.framework",
                "ios",
                Some("maccatalyst"),
                &["arm64", "x86_64"],
                None,
            ),
            slice_dict(
                "macos-arm64",
                "A.framework",
                "macos",
                None,
                &["arm64"],
                None,
            ),
            slice_dict("xros-arm64", "A.framework", "xros", None, &["arm64"], None),
        ];
        let mut root = Dictionary::new();
        root.insert(
            "CFBundlePackageType".into(),
            PlistValue::String("XFWK".into()),
        );
        root.insert(
            "AvailableLibraries".into(),
            PlistValue::Array(
                slice_dicts
                    .into_iter()
                    .map(PlistValue::Dictionary)
                    .collect(),
            ),
        );
        let mut xml = Vec::new();
        PlistValue::Dictionary(root)
            .to_writer_xml(&mut xml)
            .unwrap();
        let slices = parse_xcframework_info_plist_bytes(&xml).unwrap();

        assert_eq!(
            select_matching_xcframework_slice(&slices, ApplePlatform::Ios, "arm64")
                .unwrap()
                .library_identifier,
            "ios-arm64"
        );
        assert_eq!(
            select_matching_xcframework_slice(&slices, ApplePlatform::IosSimulator, "x86_64")
                .unwrap()
                .library_identifier,
            "ios-arm64_x86_64-simulator"
        );
        assert_eq!(
            select_matching_xcframework_slice(&slices, ApplePlatform::MacOs, "arm64")
                .unwrap()
                .library_identifier,
            "macos-arm64"
        );
        assert_eq!(
            select_matching_xcframework_slice(&slices, ApplePlatform::VisionOs, "arm64")
                .unwrap()
                .library_identifier,
            "xros-arm64"
        );
        assert!(
            select_matching_xcframework_slice(&slices, ApplePlatform::WatchOs, "arm64").is_none()
        );
    }

    fn make_fat64_binary(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut cur_off = 8 + slices.len() * 32;
        let mut offsets = Vec::new();
        for (_, _, data) in slices {
            cur_off = (cur_off + 0xff) & !0xff;
            offsets.push(cur_off);
            cur_off += data.len();
        }
        for ((cputype, cpusubtype, data), &off) in slices.iter().zip(&offsets) {
            out.extend_from_slice(&cputype.to_be_bytes());
            out.extend_from_slice(&cpusubtype.to_be_bytes());
            out.extend_from_slice(&(off as u64).to_be_bytes());
            out.extend_from_slice(&(data.len() as u64).to_be_bytes());
            out.extend_from_slice(&8u32.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes()); // reserved
        }
        for (&off, (_, _, data)) in offsets.iter().zip(slices) {
            out.resize(off, 0);
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn classifies_fat64_macho_dylib_and_thins_target_architecture_slice() {
        let arm64 = make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0);
        let x86_64 = make_signable_arm64_macho(MH_DYLIB, 0x0100_0007, 3);
        let fat64 = make_fat64_binary(&[(0x0100_0007, 3, &x86_64), (0x0100_000c, 0, &arm64)]);

        assert_eq!(
            classify_binary_linkage_bytes(&fat64, true, "arm64").unwrap(),
            XcFrameworkLinkage::DynamicFramework
        );
        let thinned = extract_thin_macho_slice_bytes(&fat64, "arm64")
            .unwrap()
            .unwrap();
        assert_eq!(thinned, arm64);

        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("Lib");
        fs::write(&p, &fat64).unwrap();
        assert!(thin_fat_macho_if_needed(&p, "arm64").unwrap());
        assert_eq!(fs::read(&p).unwrap(), arm64);
        // Second call on already-thin Mach-O returns Ok(false)
        assert!(!thin_fat_macho_if_needed(&p, "arm64").unwrap());
    }

    #[test]
    fn classifies_fat_archive_of_static_libraries_as_static() {
        let ar_a = b"!<arch>\narm64_member____";
        let ar_b = b"!<arch>\nx86_64_member___";
        let fat_ar = make_fat32_binary(&[(0x0100_000c, 0, ar_a), (0x0100_0007, 3, ar_b)]);
        assert_eq!(
            classify_binary_linkage_bytes(&fat_ar, false, "arm64").unwrap(),
            XcFrameworkLinkage::StaticLibrary
        );
        assert_eq!(
            classify_binary_linkage_bytes(&fat_ar, true, "arm64").unwrap(),
            XcFrameworkLinkage::StaticFramework
        );
    }

    #[test]
    fn classifies_macho_object_relocatable_as_static_framework() {
        let obj = make_signable_arm64_macho(MH_OBJECT, 0x0100_000c, 0);
        assert_eq!(
            classify_binary_linkage_bytes(&obj, true, "arm64").unwrap(),
            XcFrameworkLinkage::StaticFramework
        );
        assert_eq!(
            classify_binary_linkage_bytes(&obj, false, "arm64").unwrap(),
            XcFrameworkLinkage::StaticLibrary
        );
    }

    #[test]
    fn rejects_unknown_or_truncated_binary_magic_in_xcframework() {
        assert!(classify_binary_linkage_bytes(b"tiny", true, "arm64").is_err());
        assert!(classify_binary_linkage_bytes(&[0xde; 64], true, "arm64").is_err());
    }

    #[test]
    fn rejects_wrong_cfbundle_package_type_in_xcframework_info_plist() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundlePackageType</key><string>FMWK</string>
<key>AvailableLibraries</key><array/>
</dict></plist>"#;
        assert!(parse_xcframework_info_plist_bytes(xml).is_err());
    }

    #[test]
    fn rejects_missing_available_libraries_in_xcframework_info_plist() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundlePackageType</key><string>XFWK</string>
</dict></plist>"#;
        assert!(parse_xcframework_info_plist_bytes(xml).is_err());
    }

    #[test]
    fn reports_available_slices_when_requested_arch_or_platform_missing() {
        let td = tempfile::tempdir().unwrap();
        let xcf = td.path().join("SimOnly.xcframework");
        fs::create_dir_all(xcf.join("ios-x86_64-simulator")).unwrap();
        fs::write(xcf.join("ios-x86_64-simulator/libSim.a"), b"!<arch>\n").unwrap();
        write_xcf_info_plist(
            &xcf,
            vec![slice_dict(
                "ios-x86_64-simulator",
                "libSim.a",
                "ios",
                Some("simulator"),
                &["x86_64"],
                None,
            )],
        );
        let err = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap_err();
        assert!(err.to_string().contains("ios-x86_64-simulator"));
    }

    #[test]
    fn resolves_explicit_binary_path_and_headers_path_in_slice_dict() {
        let td = tempfile::tempdir().unwrap();
        let xcf = td.path().join("CustomSub.xcframework");
        let fw = xcf.join("ios-arm64/CustomSub.framework");
        let hdrs = xcf.join("ios-arm64/Include");
        fs::create_dir_all(fw.join("Sub")).unwrap();
        fs::create_dir_all(&hdrs).unwrap();
        fs::write(
            fw.join("Sub/CustomBin"),
            make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
        )
        .unwrap();
        fs::write(hdrs.join("CustomSub.h"), b"int custom(void);\n").unwrap();

        let mut d = slice_dict(
            "ios-arm64",
            "CustomSub.framework",
            "ios",
            None,
            &["arm64"],
            Some("Include"),
        );
        d.insert(
            "BinaryPath".into(),
            PlistValue::String("CustomSub.framework/Sub/CustomBin".into()),
        );
        write_xcf_info_plist(&xcf, vec![d]);

        let res = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap();
        assert_eq!(res.linkage, XcFrameworkLinkage::DynamicFramework);
        assert!(res
            .binary_path
            .ends_with("CustomSub.framework/Sub/CustomBin"));
        assert_eq!(res.headers_dir.as_deref(), Some(hdrs.as_path()));
    }

    #[test]
    fn resolves_versioned_macos_framework_layout_versions_a_binary() {
        let td = tempfile::tempdir().unwrap();
        let xcf = td.path().join("MacKit.xcframework");
        let ver_a = xcf.join("macos-arm64/MacKit.framework/Versions/A");
        fs::create_dir_all(&ver_a).unwrap();
        fs::write(
            ver_a.join("MacKit"),
            make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
        )
        .unwrap();
        write_xcf_info_plist(
            &xcf,
            vec![slice_dict(
                "macos-arm64",
                "MacKit.framework",
                "macos",
                None,
                &["arm64"],
                None,
            )],
        );

        let res = resolve_xcframework_slice(&xcf, ApplePlatform::MacOs, "arm64").unwrap();
        assert_eq!(res.linkage, XcFrameworkLinkage::DynamicFramework);
        assert!(res.binary_path.ends_with("Versions/A/MacKit"));
    }

    #[test]
    fn compiler_and_linker_flags_distinguish_app_and_appex_rpaths() {
        let td = tempfile::tempdir().unwrap();
        let xcf = td.path().join("FlagKit.xcframework");
        let fw = xcf.join("ios-arm64/FlagKit.framework");
        fs::create_dir_all(fw.join("Headers")).unwrap();
        fs::create_dir_all(fw.join("Modules")).unwrap();
        fs::write(fw.join("Headers/FlagKit.h"), b"// h\n").unwrap();
        fs::write(
            fw.join("Modules/module.modulemap"),
            b"framework module FlagKit {}\n",
        )
        .unwrap();
        fs::write(xcf.join("ios-arm64/FlagKit.swiftmodule"), b"SM").unwrap();
        fs::write(
            fw.join("FlagKit"),
            make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
        )
        .unwrap();
        write_xcf_info_plist(
            &xcf,
            vec![slice_dict(
                "ios-arm64",
                "FlagKit.framework",
                "ios",
                None,
                &["arm64"],
                None,
            )],
        );

        let res = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap();
        let cflags = res.compiler_flags_clang();
        assert!(cflags.contains(&"-F".to_string()));
        assert!(cflags.contains(&"-I".to_string()));
        let sflags = res.compiler_flags_swiftc();
        assert!(sflags.contains(&"-F".to_string()));
        assert!(sflags.contains(&"-I".to_string()));

        assert!(res
            .linker_flags(false)
            .contains(&"@executable_path/Frameworks".to_string()));
        assert!(res
            .linker_flags(true)
            .contains(&"@executable_path/../../Frameworks".to_string()));
    }

    #[test]
    fn rejects_standalone_dylib_not_wrapped_in_framework_for_ios() {
        let dylib = make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0);
        assert!(classify_binary_linkage_bytes(&dylib, false, "arm64").is_err());
    }

    #[test]
    fn strips_nested_bcsymbolmaps_and_existing_codesignature_on_stage() {
        let td = tempfile::tempdir().unwrap();
        let xcf = td.path().join("StripKit.xcframework");
        let fw = xcf.join("ios-arm64/StripKit.framework");
        fs::create_dir_all(fw.join("_CodeSignature")).unwrap();
        fs::create_dir_all(fw.join("BCSymbolMaps")).unwrap();
        fs::write(fw.join("_CodeSignature/CodeResources"), b"old").unwrap();
        fs::write(fw.join("BCSymbolMaps/A.bcsymbolmap"), b"bc").unwrap();
        fs::write(
            fw.join("StripKit"),
            make_signable_arm64_macho(MH_DYLIB, 0x0100_000c, 0),
        )
        .unwrap();
        write_xcf_info_plist(
            &xcf,
            vec![slice_dict(
                "ios-arm64",
                "StripKit.framework",
                "ios",
                None,
                &["arm64"],
                None,
            )],
        );

        let res = resolve_xcframework_slice(&xcf, ApplePlatform::Ios, "arm64").unwrap();
        let app = td.path().join("App.app");
        let staged = stage_dynamic_xcframework_into_app(&res, &app, "arm64").unwrap();
        assert!(!staged.join("_CodeSignature").exists());
        assert!(!staged.join("BCSymbolMaps").exists());
    }

    #[test]
    fn tvos_and_watchos_simulator_variants_select_accurate_slices() {
        let slice_dicts = vec![
            slice_dict(
                "tvos-arm64-simulator",
                "T.framework",
                "tvos",
                Some("simulator"),
                &["arm64"],
                None,
            ),
            slice_dict("tvos-arm64", "T.framework", "tvos", None, &["arm64"], None),
            slice_dict(
                "watchos-arm64-simulator",
                "T.framework",
                "watchos",
                Some("simulator"),
                &["arm64"],
                None,
            ),
            slice_dict(
                "watchos-arm64_32",
                "T.framework",
                "watchos",
                None,
                &["arm64_32", "arm64"],
                None,
            ),
            slice_dict(
                "visionos-arm64",
                "T.framework",
                "visionos",
                None,
                &["arm64"],
                None,
            ),
        ];
        let mut root = Dictionary::new();
        root.insert(
            "CFBundlePackageType".into(),
            PlistValue::String("XFWK".into()),
        );
        root.insert(
            "AvailableLibraries".into(),
            PlistValue::Array(
                slice_dicts
                    .into_iter()
                    .map(PlistValue::Dictionary)
                    .collect(),
            ),
        );
        let mut xml = Vec::new();
        PlistValue::Dictionary(root)
            .to_writer_xml(&mut xml)
            .unwrap();
        let parsed = parse_xcframework_info_plist_bytes(&xml).unwrap();

        assert_eq!(
            select_matching_xcframework_slice(&parsed, ApplePlatform::TvOs, "arm64")
                .unwrap()
                .library_identifier,
            "tvos-arm64"
        );
        assert_eq!(
            select_matching_xcframework_slice(&parsed, ApplePlatform::WatchOs, "arm64_32")
                .unwrap()
                .library_identifier,
            "watchos-arm64_32"
        );
        assert_eq!(
            select_matching_xcframework_slice(&parsed, ApplePlatform::VisionOs, "arm64")
                .unwrap()
                .library_identifier,
            "visionos-arm64"
        );
    }

    #[test]
    fn thin_tmp_paths_include_pid_and_unique_nonce() {
        let p = Path::new("/tmp/App.app/Frameworks/SDK.framework/SDK");
        let a = unique_thin_tmp_path(p);
        let b = unique_thin_tmp_path(p);
        assert_ne!(a, b);
        assert_eq!(a.parent(), p.parent());
        let name = a.file_name().unwrap().to_string_lossy();
        assert!(name.contains(&std::process::id().to_string()));
        assert!(name.ends_with(".xcloom-thin.tmp"));
    }

    proptest! {
        #![proptest_config(fast_proptest_config())]

        #[test]
        fn prop_validate_xcframework_subpath_never_allows_traversal_or_escape(
            raw in "[a-zA-Z0-9_./\\\\\0-]{0,128}"
        ) {
            if let Ok(clean) = validate_xcframework_relative_subpath(&raw, "prop") {
                prop_assert!(!clean.is_absolute());
                for comp in clean.components() {
                    let Component::Normal(os) = comp else {
                        prop_assert!(false, "non-normal component in {clean:?}");
                        unreachable!();
                    };
                    let s = os.to_string_lossy();
                    prop_assert!(s != "." && s != ".." && !s.contains('\\') && !s.contains('\0'));
                }
            }
        }
    }
}
