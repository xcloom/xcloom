//! Mach-O binary inspection, load-command parsing, code-signature/App Store 2.5.2 auditing,
//! dylib injection, and code identity resolution.

mod code_identity;
mod codesign_inspect;
mod inject;
mod parse;

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub use code_identity::{
    classify_app_layout_pure, observe_app_layout, observe_executable_code_image,
    resolve_app_code_uuid, resolve_executable_code_uuid, select_primary_macho_uuid, CodeIdentity,
    CodeIdentityError, ObservedAppBundle, ObservedAppLayout, XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY,
};
pub use codesign_inspect::{
    decode_der_entitlements_to_plist, extract_macho_superblob_metadata,
    is_forbidden_252_dylib_name, scan_macho_appstore_252_markers,
    scan_macho_file_appstore_252_markers, verify_xml_and_der_entitlements_consistency,
    AppStore252Finding, MachoSignatureMetadata, SWIFT_DYNAMIC_REPLACEMENT_KIND,
    XCLOOM_252_FORBIDDEN_DYLIB_MARKERS,
};
pub use inject::{
    inject_lc_load_dylib, inject_lc_load_dylib_in_place, inspect_macho_file_injection_headroom,
    inspect_macho_file_runtime_compat, inspect_macho_headerpad, lc_load_dylib_cmdsize,
    InjectionHeadroom, InjectionHeadroomCheck, MachoHeaderpadInfo, MachoRuntimeCompatSummary,
    SliceInjectionHeadroom, LC_CODE_SIGNATURE_CMD_RESERVE,
};
pub use object::macho::{
    FAT_CIGAM, FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, LC_BUILD_VERSION, LC_CODE_SIGNATURE,
    LC_DATA_IN_CODE, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY,
    LC_DYSYMTAB, LC_FUNCTION_STARTS, LC_ID_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_DYLIB,
    LC_LOAD_UPWARD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_RPATH, LC_SEGMENT,
    LC_SEGMENT_64, LC_SYMTAB, LC_UUID, LC_VERSION_MIN_IPHONEOS, LC_VERSION_MIN_MACOSX,
    LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64,
    PLATFORM_BRIDGEOS, PLATFORM_DRIVERKIT, PLATFORM_IOS, PLATFORM_IOSSIMULATOR,
    PLATFORM_MACCATALYST, PLATFORM_MACOS, PLATFORM_TVOS, PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOS,
    PLATFORM_WATCHOSSIMULATOR, PLATFORM_XROS, PLATFORM_XROSSIMULATOR,
};
pub use parse::{
    checked_segment_nsects, extract_macho_entitlements_section, is_macho_magic,
    is_macho_or_fat_file, macho_archs, macho_file_archs, macho_file_build_versions,
    macho_platform_name, parse_macho_archive_or_object_summary, parse_macho_build_versions,
    parse_macho_bytes, parse_macho_dylib_loads, parse_macho_dylib_loads_bytes, parse_macho_header,
    parse_macho_load_commands, parse_macho_structural_summary,
    parse_macho_structural_summary_bytes, parse_macho_uuids, scan_macho_archive_or_object_symbols,
    scan_macho_archive_or_object_symbols_file, MachoArchiveOrObjectSummary, MachoContainerKind,
    MachoDylibLoadKind, MachoHeaderInfo, MachoLoadCommand, MachoObjectSliceSummary,
    MachoOrderedDylibLoad, MachoSectionDescriptor, MachoSliceStructure, MachoSymbolScan,
    MH_APP_EXTENSION_SAFE, MH_BUNDLE, MH_DYLIB, MH_EXECUTE,
};

pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
pub const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
pub const CSSLOT_CODEDIRECTORY: u32 = 0;
pub const CSSLOT_ENTITLEMENTS: u32 = 5;
pub const CSSLOT_DER_ENTITLEMENTS: u32 = 7;

/// Canonical C Mach-O `LC_SYMTAB` `_$s...TX` + O(1) `_OBJC_CLASS_$_XCLoomHotPatch_` rebind constructor
/// shared across Simulator/macOS Canvas (`xcloom-canvas`) and physical iOS devices (`xcloom-sim`).
pub const XCLOOM_HOT_REBIND_C: &str = include_str!("../../runtime/hot_rebind.c");

/// Embedded C thin launcher stub compiled as the main executable of an opt-in two-layer `.dev`
/// bundle (`XCLoomCodeDylibRelPath`). Shared across `xcloom-direct` and `xcloom-sim`.
pub const XCLOOM_TWO_LAYER_STUB_C: &str = include_str!("../../runtime/xcloom_two_layer_stub.c");

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MachoUuid {
    pub uuid: String,
    pub arch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MachoBuildVersion {
    pub arch: String,
    pub platform_id: u32,
    pub minos: String,
    pub sdk: String,
}

impl MachoBuildVersion {
    pub fn platform_name(&self) -> &'static str {
        macho_platform_name(self.platform_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoDylibLoad {
    pub path: String,
    pub is_weak: bool,
}

pub(crate) fn arch_name(cputype: u32, cpusubtype: u32) -> String {
    let sub = cpusubtype & 0x00ff_ffff;
    match cputype {
        0x0100_000c => {
            if sub == 2 {
                "arm64e".to_string()
            } else {
                "arm64".to_string()
            }
        }
        0x0200_000c => "arm64_32".to_string(),
        0x0100_0007 => "x86_64".to_string(),
        0x0000_000c => "armv7".to_string(),
        0x0000_0007 => "i386".to_string(),
        other => format!("cpu_{other:#x}"),
    }
}

pub(crate) fn is_thin_macho_magic(raw_be: u32) -> Option<(bool, bool)> {
    match raw_be {
        MH_MAGIC_64 => Some((true, true)),
        MH_CIGAM_64 => Some((true, false)),
        MH_MAGIC => Some((false, true)),
        MH_CIGAM => Some((false, false)),
        _ => None,
    }
}

pub(crate) fn read_u32(buf: &[u8], off: usize, big_endian: bool) -> Result<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("unexpected EOF reading Mach-O u32 at {off}"))?;
    let arr: [u8; 4] = slice.try_into().unwrap();
    Ok(if big_endian {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    })
}

pub(crate) fn read_u64(buf: &[u8], off: usize, big_endian: bool) -> Result<u64> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| anyhow::anyhow!("unexpected EOF reading Mach-O u64 at {off}"))?;
    let arr: [u8; 8] = slice.try_into().unwrap();
    Ok(if big_endian {
        u64::from_be_bytes(arr)
    } else {
        u64::from_le_bytes(arr)
    })
}

pub(crate) fn write_u32(buf: &mut [u8], off: usize, val: u32, big_endian: bool) {
    let bytes = if big_endian {
        val.to_be_bytes()
    } else {
        val.to_le_bytes()
    };
    buf[off..off + 4].copy_from_slice(&bytes);
}

pub(crate) fn write_u64(buf: &mut [u8], off: usize, val: u64, big_endian: bool) {
    let bytes = if big_endian {
        val.to_be_bytes()
    } else {
        val.to_le_bytes()
    };
    buf[off..off + 8].copy_from_slice(&bytes);
}

pub(crate) fn cstr_nul_trimmed(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
mod tests;
