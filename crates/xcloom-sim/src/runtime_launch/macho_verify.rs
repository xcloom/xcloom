//! Mach-O `LC_BUILD_VERSION` platform checks, `lipo`/`codesign` verification, dyld/crash
//! diagnostics, and App Group entitlements inspection.

#[cfg(target_os = "macos")]
use super::dylib_compile::host_simulator_arch;
#[cfg(target_os = "macos")]
use super::launch_env::validate_bundle_id;
#[cfg(target_os = "macos")]
use super::{CODESIGN_BIN, LIPO_BIN, OTOOL_BIN, XCRUN_BIN};
#[cfg(target_os = "macos")]
use crate::udid::validate_explicit_sim_udid as validate_udid;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::Command;

/// Mach-O `LC_BUILD_VERSION` platform identifier parsed from `otool -l`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachOBuildPlatform {
    MacOs,
    Ios,
    TvOs,
    WatchOs,
    IosSimulator,
    TvOsSimulator,
    WatchOsSimulator,
    VisionOs,
    VisionOsSimulator,
    Other(String),
}

impl MachOBuildPlatform {
    /// Parse either numeric Mach-O platform constants (`1`, `7`, ...) or symbolic `otool`
    /// names (`MACOS`, `IOSSIMULATOR`, ...), including annotated forms such as `7 (IOSSIMULATOR)`.
    pub fn parse_otool_value(raw: &str) -> Self {
        let token = raw
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        match token.as_str() {
            "1" | "MACOS" | "PLATFORM_MACOS" => Self::MacOs,
            "2" | "IOS" | "PLATFORM_IOS" => Self::Ios,
            "3" | "TVOS" | "PLATFORM_TVOS" => Self::TvOs,
            "4" | "WATCHOS" | "PLATFORM_WATCHOS" => Self::WatchOs,
            "7" | "IOSSIMULATOR" | "PLATFORM_IOSSIMULATOR" => Self::IosSimulator,
            "8" | "TVOSSIMULATOR" | "PLATFORM_TVOSSIMULATOR" => Self::TvOsSimulator,
            "9" | "WATCHOSSIMULATOR" | "PLATFORM_WATCHOSSIMULATOR" => Self::WatchOsSimulator,
            "11" | "XROS" | "VISIONOS" | "PLATFORM_XROS" => Self::VisionOs,
            "12" | "XROSSIMULATOR" | "VISIONOSSIMULATOR" | "PLATFORM_XROSSIMULATOR" => {
                Self::VisionOsSimulator
            }
            _ => Self::Other(raw.trim().to_string()),
        }
    }

    pub fn platform_id(&self) -> Option<u32> {
        match self {
            Self::MacOs => Some(1),
            Self::Ios => Some(2),
            Self::TvOs => Some(3),
            Self::WatchOs => Some(4),
            Self::IosSimulator => Some(7),
            Self::TvOsSimulator => Some(8),
            Self::WatchOsSimulator => Some(9),
            Self::VisionOs => Some(11),
            Self::VisionOsSimulator => Some(12),
            Self::Other(_) => None,
        }
    }

    pub fn is_ios_simulator(&self) -> bool {
        matches!(self, Self::IosSimulator)
    }
}

/// Parsed `LC_BUILD_VERSION` load command from `otool -l`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachOBuildVersion {
    pub platform: MachOBuildPlatform,
    pub minos: Option<String>,
    pub sdk: Option<String>,
}

/// Parse the first `LC_BUILD_VERSION` load command from `otool -l` output.
pub fn parse_otool_build_version(otool_stdout: &str) -> Result<MachOBuildVersion> {
    let mut in_build_version = false;
    let mut platform: Option<MachOBuildPlatform> = None;
    let mut minos: Option<String> = None;
    let mut sdk: Option<String> = None;

    for raw_line in otool_stdout.lines() {
        let line = raw_line.trim();
        if line.starts_with("Load command ") {
            if in_build_version && platform.is_some() {
                break;
            }
            in_build_version = false;
            continue;
        }
        if let Some(cmd_val) = line.strip_prefix("cmd ") {
            let cmd_name = cmd_val.trim();
            if cmd_name == "LC_BUILD_VERSION" {
                in_build_version = true;
                platform = None;
                minos = None;
                sdk = None;
            } else if in_build_version {
                if platform.is_some() {
                    break;
                }
                in_build_version = false;
            }
            continue;
        }
        if !in_build_version {
            continue;
        }
        if let Some(val) = line.strip_prefix("platform ") {
            platform = Some(MachOBuildPlatform::parse_otool_value(val));
        } else if let Some(val) = line.strip_prefix("minos ") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                minos = Some(trimmed.to_string());
            }
        } else if let Some(val) = line.strip_prefix("sdk ") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                sdk = Some(trimmed.to_string());
            }
        }
    }

    let Some(platform) = platform else {
        bail!("otool -l output did not contain an LC_BUILD_VERSION platform entry");
    };
    Ok(MachOBuildVersion {
        platform,
        minos,
        sdk,
    })
}

/// Verify that `otool -l` reports `LC_BUILD_VERSION` with `platform 7` / `IOSSIMULATOR`.
///
/// Rejects macOS (`platform 1` / `MACOS`) and all other Mach-O platforms explicitly.
pub fn verify_otool_ios_simulator_platform(otool_stdout: &str) -> Result<MachOBuildVersion> {
    let info = parse_otool_build_version(otool_stdout)?;
    if !info.platform.is_ios_simulator() {
        bail!(
            "expected Mach-O LC_BUILD_VERSION platform 7 (IOSSIMULATOR), found {:?} (id={:?})",
            info.platform,
            info.platform.platform_id()
        );
    }
    Ok(info)
}

/// Parse space-separated architectures from `lipo -archs` and verify `host_arch` is present.
pub fn parse_lipo_archs_contains_host(lipo_stdout: &str, host_arch: &str) -> Result<Vec<String>> {
    let archs: Vec<String> = lipo_stdout
        .split_whitespace()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if archs.is_empty() {
        bail!("lipo -archs returned no Mach-O architectures");
    }
    if !archs.iter().any(|a| a.eq_ignore_ascii_case(host_arch)) {
        bail!(
            "dylib Mach-O architectures [{}] do not include host simulator architecture '{host_arch}'",
            archs.join(", ")
        );
    }
    Ok(archs)
}

/// Detect `dyld` / `DYLD_INSERT_LIBRARIES` load failure diagnostics in simulator launch output.
pub fn detect_dyld_load_error(stdout: &str, stderr: &str) -> Option<String> {
    let patterns = [
        "could not load inserted library",
        "code signature invalid",
        "code signature in",
        "not valid for use in process",
        "no suitable image found",
        "mach-o file, but is an incompatible architecture",
        "library not loaded",
    ];
    for line in stderr.lines().chain(stdout.lines()) {
        let low = line.to_ascii_lowercase();
        if patterns.iter().any(|p| low.contains(p)) {
            return Some(line.trim().to_string());
        }
    }
    None
}

/// Detect fatal runtime crash diagnostics in simulator console output.
///
/// Matches explicit runtime abort/exception diagnostic prefixes only (never bare POSIX signal
/// names such as `"SIGABRT"`, which benign apps routinely print when installing signal handlers
/// or logging test modes).
pub fn detect_app_crash_in_output(stdout: &str, stderr: &str) -> Option<String> {
    let patterns = [
        "terminating with uncaught exception",
        "*** terminating app",
        "fatal error:",
        "exc_bad_access",
        "exc_crash",
        "exc_bad_instruction",
        "segmentation fault",
        "abort trap",
        "libc++abi: terminating",
        "assertion failure in",
        "addresssanitizer:",
        "threadsanitizer:",
    ];
    for line in stderr.lines().chain(stdout.lines()) {
        let low = line.to_ascii_lowercase();
        if patterns.iter().any(|p| low.contains(p)) {
            return Some(line.trim().to_string());
        }
    }
    None
}

/// Verify an existing `.dylib` file on disk is a valid, host-arch, code-signed Mach-O
/// `LC_BUILD_VERSION` `platform 7` (`IOSSIMULATOR`) binary via `otool`, `lipo`, and `codesign`.
#[cfg(target_os = "macos")]
pub fn verify_ios_simulator_dylib_file(path: &Path) -> Result<MachOBuildVersion> {
    if !path.is_file() {
        bail!("iphonesimulator dylib not found: {}", path.display());
    }
    let otool_out = Command::new(OTOOL_BIN)
        .arg("-l")
        .arg(path)
        .output()
        .with_context(|| {
            format!(
                "verifying Mach-O platform with otool -l on {}",
                path.display()
            )
        })?;
    if !otool_out.status.success() {
        bail!(
            "otool -l failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&otool_out.stderr).trim()
        );
    }
    let build_ver =
        verify_otool_ios_simulator_platform(&String::from_utf8_lossy(&otool_out.stdout))
            .with_context(|| {
                format!("Mach-O platform verification failed for {}", path.display())
            })?;

    let host_arch = host_simulator_arch()?;
    let lipo_out = Command::new(LIPO_BIN)
        .arg("-archs")
        .arg(path)
        .output()
        .with_context(|| {
            format!(
                "inspecting Mach-O archs with lipo -archs on {}",
                path.display()
            )
        })?;
    if !lipo_out.status.success() {
        bail!(
            "lipo -archs failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&lipo_out.stderr).trim()
        );
    }
    let _archs =
        parse_lipo_archs_contains_host(&String::from_utf8_lossy(&lipo_out.stdout), host_arch)
            .with_context(|| format!("Mach-O architecture check failed for {}", path.display()))?;

    let cs_out = Command::new(CODESIGN_BIN)
        .args(["--verify", "--strict"])
        .arg(path)
        .output()
        .with_context(|| format!("verifying code signature on {}", path.display()))?;
    if !cs_out.status.success() {
        bail!(
            "iphonesimulator dylib {} failed codesign verification (ad-hoc or developer signature required by dyld_sim): {}",
            path.display(),
            String::from_utf8_lossy(&cs_out.stderr).trim()
        );
    }

    Ok(build_ver)
}

/// Non-macOS stub returning an explicit error when `/usr/bin/otool` is unavailable.
#[cfg(not(target_os = "macos"))]
pub fn verify_ios_simulator_dylib_file(path: &Path) -> Result<MachOBuildVersion> {
    if !path.is_file() {
        bail!("iphonesimulator dylib not found: {}", path.display());
    }
    bail!("verifying iphonesimulator Mach-O dylib requires macOS with otool")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppGroupsInspection {
    Known(Vec<String>),
    Unknown { reason: String },
}

fn cstr_fixed16(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

fn read_u32_endian(bytes: &[u8], offset: usize, le: bool) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| anyhow::anyhow!("truncated Mach-O u32 at offset {offset}"))?;
    let arr: [u8; 4] = slice.try_into().unwrap();
    Ok(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64_endian(bytes: &[u8], offset: usize, le: bool) -> Result<u64> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| anyhow::anyhow!("truncated Mach-O u64 at offset {offset}"))?;
    let arr: [u8; 8] = slice.try_into().unwrap();
    Ok(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

fn extract_thin_macho_text_entitlements(slice: &[u8]) -> Result<Option<Vec<u8>>> {
    if slice.len() < 28 {
        bail!("Mach-O slice too short ({} bytes)", slice.len());
    }
    let magic_be = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    let (is_64, le, hdr_len) = match magic_be {
        0xCFFAEDFE => (true, true, 32usize), // MH_MAGIC_64 little-endian
        0xFEEDFACF => (true, false, 32usize), // MH_MAGIC_64 big-endian
        0xCEFAEDFE => (false, true, 28usize), // MH_MAGIC little-endian
        0xFEEDFACE => (false, false, 28usize), // MH_MAGIC big-endian
        other => bail!("unrecognized Mach-O magic 0x{other:08x}"),
    };
    if slice.len() < hdr_len {
        bail!("truncated Mach-O header");
    }
    let ncmds = read_u32_endian(slice, 16, le)? as usize;
    let sizeofcmds = read_u32_endian(slice, 20, le)? as usize;
    let cmds_end = hdr_len
        .checked_add(sizeofcmds)
        .ok_or_else(|| anyhow::anyhow!("Mach-O load command size overflow"))?;
    if cmds_end > slice.len() {
        bail!("Mach-O load commands extend past end of file");
    }

    let mut pos = hdr_len;
    for _ in 0..ncmds {
        if pos + 8 > cmds_end {
            bail!("truncated Mach-O load command header");
        }
        let cmd = read_u32_endian(slice, pos, le)?;
        let cmdsize = read_u32_endian(slice, pos + 4, le)? as usize;
        if cmdsize < 8 || pos + cmdsize > cmds_end {
            bail!("invalid Mach-O load command size {cmdsize}");
        }
        // LC_SEGMENT_64 (0x19)
        if is_64 && cmd == 0x19 {
            if cmdsize < 72 {
                bail!("truncated LC_SEGMENT_64 command");
            }
            let segname = cstr_fixed16(&slice[pos + 8..pos + 24]);
            if segname == "__TEXT" {
                let nsects = read_u32_endian(slice, pos + 64, le)? as usize;
                let mut spos = pos + 72;
                for _ in 0..nsects {
                    if spos + 80 > pos + cmdsize {
                        bail!("truncated section_64 header in __TEXT");
                    }
                    let sectname = cstr_fixed16(&slice[spos..spos + 16]);
                    let s_segname = cstr_fixed16(&slice[spos + 16..spos + 32]);
                    if sectname == "__entitlements" && s_segname == "__TEXT" {
                        let size = read_u64_endian(slice, spos + 40, le)? as usize;
                        let offset = read_u32_endian(slice, spos + 48, le)? as usize;
                        let end = offset
                            .checked_add(size)
                            .ok_or_else(|| anyhow::anyhow!("__TEXT,__entitlements overflow"))?;
                        if end > slice.len() {
                            bail!("__TEXT,__entitlements section extends past end of Mach-O");
                        }
                        return Ok(Some(slice[offset..end].to_vec()));
                    }
                    spos += 80;
                }
            }
        } else if !is_64 && cmd == 0x01 {
            // LC_SEGMENT (0x01)
            if cmdsize < 56 {
                bail!("truncated LC_SEGMENT command");
            }
            let segname = cstr_fixed16(&slice[pos + 8..pos + 24]);
            if segname == "__TEXT" {
                let nsects = read_u32_endian(slice, pos + 48, le)? as usize;
                let mut spos = pos + 56;
                for _ in 0..nsects {
                    if spos + 68 > pos + cmdsize {
                        bail!("truncated section header in __TEXT");
                    }
                    let sectname = cstr_fixed16(&slice[spos..spos + 16]);
                    let s_segname = cstr_fixed16(&slice[spos + 16..spos + 32]);
                    if sectname == "__entitlements" && s_segname == "__TEXT" {
                        let size = read_u32_endian(slice, spos + 36, le)? as usize;
                        let offset = read_u32_endian(slice, spos + 40, le)? as usize;
                        let end = offset
                            .checked_add(size)
                            .ok_or_else(|| anyhow::anyhow!("__TEXT,__entitlements overflow"))?;
                        if end > slice.len() {
                            bail!("__TEXT,__entitlements section extends past end of Mach-O");
                        }
                        return Ok(Some(slice[offset..end].to_vec()));
                    }
                    spos += 68;
                }
            }
        }
        pos += cmdsize;
    }
    Ok(None)
}

/// Extract the raw `__TEXT,__entitlements` section bytes from a thin or universal (FAT / FAT64)
/// Mach-O executable (used by Xcode Simulator builds that link `*-Simulated.xcent` into
/// `__TEXT,__entitlements` while leaving the ad-hoc codesign entitlements blob empty).
pub fn extract_macho_text_entitlements_section(bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    if bytes.len() < 8 {
        bail!("binary too short to be Mach-O ({} bytes)", bytes.len());
    }
    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match magic_be {
        // FAT_MAGIC (big-endian universal binary)
        0xCAFEBABE => {
            let nfat = read_u32_endian(bytes, 4, false)? as usize;
            let table_end = 8usize
                .checked_add(nfat.saturating_mul(20))
                .ok_or_else(|| anyhow::anyhow!("FAT header overflow"))?;
            if table_end > bytes.len() {
                bail!("truncated FAT Mach-O header");
            }
            for i in 0..nfat {
                let off = read_u32_endian(bytes, 8 + i * 20 + 8, false)? as usize;
                let size = read_u32_endian(bytes, 8 + i * 20 + 12, false)? as usize;
                let end = off
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT slice overflow"))?;
                if end > bytes.len() {
                    bail!("FAT slice {i} extends past end of file");
                }
                if let Some(sec) = extract_thin_macho_text_entitlements(&bytes[off..end])? {
                    return Ok(Some(sec));
                }
            }
            Ok(None)
        }
        // FAT_MAGIC_64 (big-endian universal 64-bit binary)
        0xCAFEBABF => {
            let nfat = read_u32_endian(bytes, 4, false)? as usize;
            let table_end = 8usize
                .checked_add(nfat.saturating_mul(32))
                .ok_or_else(|| anyhow::anyhow!("FAT64 header overflow"))?;
            if table_end > bytes.len() {
                bail!("truncated FAT64 Mach-O header");
            }
            for i in 0..nfat {
                let off = read_u64_endian(bytes, 8 + i * 32 + 8, false)? as usize;
                let size = read_u64_endian(bytes, 8 + i * 32 + 16, false)? as usize;
                let end = off
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT64 slice overflow"))?;
                if end > bytes.len() {
                    bail!("FAT64 slice {i} extends past end of file");
                }
                if let Some(sec) = extract_thin_macho_text_entitlements(&bytes[off..end])? {
                    return Ok(Some(sec));
                }
            }
            Ok(None)
        }
        _ => extract_thin_macho_text_entitlements(bytes),
    }
}

/// Inspect `com.apple.security.application-groups` entitlements for an `.app` bundle across BOTH:
/// 1. `codesign -d --entitlements :- <app_path>` (embedded code-signature entitlements blob), AND
/// 2. the app's main Mach-O executable `__TEXT,__entitlements` section (Xcode Simulator builds).
///
/// Never silently returns `Known([])` when inspection fails: returns `AppGroupsInspection::Unknown`
/// with the concrete error reason if either source cannot be inspected cleanly.
pub fn inspect_app_bundle_app_groups(app_path: &Path) -> AppGroupsInspection {
    if !app_path.is_dir() {
        return AppGroupsInspection::Unknown {
            reason: format!("app bundle directory not found: {}", app_path.display()),
        };
    }

    let mut groups = std::collections::BTreeSet::new();
    let mut errors: Vec<String> = Vec::new();

    // Source 1: embedded code-signature entitlements (macOS codesign)
    #[cfg(target_os = "macos")]
    {
        match Command::new("/usr/bin/codesign")
            .args(["-d", "--entitlements", ":-"])
            .arg(app_path)
            .output()
        {
            Ok(cs_out) => {
                if !cs_out.status.success() {
                    let stderr = String::from_utf8_lossy(&cs_out.stderr);
                    let lower = stderr.to_ascii_lowercase();
                    // Ad-hoc/unsigned bundles without a signature carry no codesign entitlements,
                    // whereas other codesign errors must be surfaced.
                    if !lower.contains("code object is not signed") {
                        errors.push(format!(
                            "codesign -d --entitlements failed ({}): {}",
                            cs_out.status,
                            stderr.trim()
                        ));
                    }
                } else if !cs_out.stdout.is_empty() {
                    match xcloom_core::plist_ext::extract_app_groups_from_plist_bytes(
                        &cs_out.stdout,
                    ) {
                        Ok(found) => groups.extend(found),
                        Err(err) => {
                            errors.push(format!("parsing codesign entitlements plist: {err:#}"))
                        }
                    }
                }
            }
            Err(err) => errors.push(format!("running /usr/bin/codesign: {err}")),
        }
    }

    // Source 2: Mach-O `__TEXT,__entitlements` section on main executable (Xcode Simulator builds)
    let info_plist = app_path.join("Info.plist");
    match xcloom_core::plist_ext::extract_bundle_executable_from_plist(&info_plist) {
        Ok(exe_name) => {
            if exe_name.contains('/') || exe_name.contains("..") {
                errors.push(format!(
                    "Info.plist CFBundleExecutable '{exe_name}' contains path separator or '..'"
                ));
            } else {
                let exe_path = app_path.join(&exe_name);
                const MAX_ENTITLEMENTS_EXECUTABLE_BYTES: u64 = 512 * 1024 * 1024;
                match fs::symlink_metadata(&exe_path) {
                    Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                        errors.push(format!(
                            "main executable {} is a symlink or non-regular file",
                            exe_path.display()
                        ));
                    }
                    Ok(meta) if meta.len() > MAX_ENTITLEMENTS_EXECUTABLE_BYTES => {
                        errors.push(format!(
                            "main executable {} exceeds {} byte inspection limit ({} bytes)",
                            exe_path.display(),
                            MAX_ENTITLEMENTS_EXECUTABLE_BYTES,
                            meta.len()
                        ));
                    }
                    Ok(_) => match fs::read(&exe_path) {
                        Ok(exe_bytes) => match extract_macho_text_entitlements_section(&exe_bytes) {
                            Ok(Some(sec_bytes)) if !sec_bytes.is_empty() => {
                                match xcloom_core::plist_ext::extract_app_groups_from_plist_bytes(
                                    &sec_bytes,
                                ) {
                                    Ok(found) => groups.extend(found),
                                    Err(err) => errors.push(format!(
                                        "parsing __TEXT,__entitlements plist in {}: {err:#}",
                                        exe_path.display()
                                    )),
                                }
                            }
                            Ok(_) => {}
                            Err(err) => errors.push(format!(
                                "reading Mach-O __TEXT,__entitlements from {}: {err:#}",
                                exe_path.display()
                            )),
                        },
                        Err(err) => errors.push(format!(
                            "reading main executable {}: {err}",
                            exe_path.display()
                        )),
                    },
                    Err(err) => errors.push(format!(
                        "stat main executable {}: {err}",
                        exe_path.display()
                    )),
                }
            }
        }
        Err(err) => errors.push(format!(
            "reading CFBundleExecutable from {}: {err:#}",
            info_plist.display()
        )),
    }

    if !errors.is_empty() {
        return AppGroupsInspection::Unknown {
            reason: errors.join("; "),
        };
    }

    AppGroupsInspection::Known(groups.into_iter().collect())
}

/// Inspect `com.apple.security.application-groups` entitlements from an installed simulator app
/// bundle across BOTH `codesign -d --entitlements :-` AND Mach-O `__TEXT,__entitlements`.
///
/// Never silently returns an empty list on failure: returns [`AppGroupsInspection::Unknown`] with
/// an explicit reason if the app bundle or its entitlements cannot be inspected cleanly.
#[cfg(target_os = "macos")]
pub fn read_sim_app_group_entitlements(udid: &str, bundle_id: &str) -> AppGroupsInspection {
    let udid = match validate_udid(udid) {
        Ok(u) => u,
        Err(e) => {
            return AppGroupsInspection::Unknown {
                reason: format!("{e:#}"),
            };
        }
    };
    let bundle_id = match validate_bundle_id(bundle_id) {
        Ok(b) => b,
        Err(e) => {
            return AppGroupsInspection::Unknown {
                reason: format!("{e:#}"),
            };
        }
    };
    let app_out = match Command::new(XCRUN_BIN)
        .args(["simctl", "get_app_container", udid, bundle_id, "app"])
        .output()
    {
        Ok(out) => out,
        Err(err) => {
            return AppGroupsInspection::Unknown {
                reason: format!("running xcrun simctl get_app_container app: {err}"),
            };
        }
    };
    if !app_out.status.success() {
        return AppGroupsInspection::Unknown {
            reason: format!(
                "xcrun simctl get_app_container {udid} {bundle_id} app failed ({}): {}",
                app_out.status,
                String::from_utf8_lossy(&app_out.stderr).trim()
            ),
        };
    }
    let app_path = PathBuf::from(String::from_utf8_lossy(&app_out.stdout).trim());
    inspect_app_bundle_app_groups(&app_path)
}

#[cfg(not(target_os = "macos"))]
pub fn read_sim_app_group_entitlements(_udid: &str, _bundle_id: &str) -> AppGroupsInspection {
    AppGroupsInspection::Unknown {
        reason: "simulator App Group entitlement inspection requires macOS with xcrun simctl"
            .to_string(),
    }
}
