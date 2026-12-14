use super::{
    arch_name, cstr_nul_trimmed, is_thin_macho_magic, read_u32, read_u64, MachoBuildVersion,
    MachoDylibLoad, MachoUuid, FAT_CIGAM, FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM,
    MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64, PLATFORM_BRIDGEOS, PLATFORM_DRIVERKIT, PLATFORM_IOS,
    PLATFORM_IOSSIMULATOR, PLATFORM_MACCATALYST, PLATFORM_MACOS, PLATFORM_TVOS,
    PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOS, PLATFORM_WATCHOSSIMULATOR, PLATFORM_XROS,
    PLATFORM_XROSSIMULATOR,
};
use crate::fs_safe::{read_bounded_regular_bytes, BoundedReadError};
use crate::toolchain::SemanticVersion;
use anyhow::{bail, Context, Result};
use object::macho::{self, FatHeader, MachHeader32, MachHeader64};
use object::read::archive::ArchiveFile;
use object::read::macho::{
    FatArch, LoadCommandIterator, LoadCommandVariant, MachHeader, MachOFatFile32, MachOFatFile64,
    Nlist,
};
use object::{BigEndian, Endianness, ReadRef};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAX_FAT_ARCHES: usize = 64;
pub(super) const MAX_MACHO_SIZEOFCMDS: usize = 16 * 1024 * 1024;
const MAX_ARCHIVE_MEMBERS: usize = 65_536;
const MAX_MACHO_SYMBOL_SCAN_BYTES: u64 = 512 * 1024 * 1024;

/// External defined and undefined symbol names collected across a thin Mach-O object/binary,
/// Universal FAT binary, BSD/GNU static `.a` archive, or Universal FAT static archive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoSymbolScan {
    pub defined_external: BTreeSet<String>,
    pub exported_external: BTreeSet<String>,
    pub undefined_external: BTreeSet<String>,
}

/// Container classification returned by [`parse_macho_archive_or_object_summary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachoContainerKind {
    ThinObject,
    FatBinary,
    StaticArchive,
    FatStaticArchive,
}

/// Normalized header/load-command summary for one thin Mach-O object/binary slice or archive member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoObjectSliceSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_name: Option<String>,
    pub arch: String,
    pub is_64: bool,
    pub filetype: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub build_versions: Vec<MachoBuildVersion>,
    pub dylib_loads: Vec<MachoDylibLoad>,
    pub section_count: usize,
    pub symbol_count: u32,
}

/// Unified summary for thin Mach-O binaries/objects, Universal FAT binaries, BSD/GNU `.a` static
/// archives, and universal FAT static archives, backed by `object::read::{macho, archive}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoArchiveOrObjectSummary {
    pub kind: MachoContainerKind,
    pub archs: Vec<String>,
    pub member_count: usize,
    pub slices: Vec<MachoObjectSliceSummary>,
}

/// Section count of an `LC_SEGMENT_64` (`is_64`) or `LC_SEGMENT` load command, checked against
/// the command's own size. `nsects` comes from the file, so it is bounded before any loop runs
/// over it: `None` when the declared sections do not fit in `cmdsize` (corrupt or hostile input).
pub fn checked_segment_nsects(nsects: u32, cmdsize: usize, is_64: bool) -> Option<usize> {
    let (hdr, rec) = if is_64 {
        (72usize, 80usize)
    } else {
        (56usize, 68usize)
    };
    let n = usize::try_from(nsects).ok()?;
    (cmdsize >= hdr && n <= (cmdsize - hdr) / rec).then_some(n)
}

pub fn macho_platform_name(platform_id: u32) -> &'static str {
    match platform_id {
        PLATFORM_MACOS => "macos",
        PLATFORM_IOS => "ios",
        PLATFORM_TVOS => "tvos",
        PLATFORM_WATCHOS => "watchos",
        PLATFORM_BRIDGEOS => "bridgeos",
        PLATFORM_MACCATALYST => "maccatalyst",
        PLATFORM_IOSSIMULATOR => "ios-simulator",
        PLATFORM_TVOSSIMULATOR => "tvos-simulator",
        PLATFORM_WATCHOSSIMULATOR => "watchos-simulator",
        PLATFORM_DRIVERKIT => "driverkit",
        PLATFORM_XROS => "visionos",
        PLATFORM_XROSSIMULATOR => "visionos-simulator",
        _ => "unknown",
    }
}

fn format_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn push_unique_build_ver(out: &mut Vec<MachoBuildVersion>, item: MachoBuildVersion) {
    if !out.contains(&item) {
        out.push(item);
    }
}

fn push_dylib_load(out: &mut Vec<MachoDylibLoad>, dylib_path: String, is_weak: bool) {
    if dylib_path.is_empty() {
        return;
    }
    if let Some(existing) = out.iter_mut().find(|d| d.path == dylib_path) {
        existing.is_weak = existing.is_weak && is_weak;
    } else {
        out.push(MachoDylibLoad {
            path: dylib_path,
            is_weak,
        });
    }
}

struct LoadCommandStats {
    section_count: usize,
    symbol_count: u32,
}

fn walk_load_commands(
    mut cmds: LoadCommandIterator<'_, Endianness>,
    endian: Endianness,
    arch: &str,
    mut uuids: Option<&mut BTreeSet<MachoUuid>>,
    mut build_vers: Option<&mut Vec<MachoBuildVersion>>,
    mut dylibs: Option<&mut Vec<MachoDylibLoad>>,
) -> Result<LoadCommandStats> {
    let mut section_count = 0usize;
    let mut symbol_count = 0u32;

    while let Some(cmd) = cmds
        .next()
        .map_err(|e| anyhow::anyhow!("invalid Mach-O load command: {e}"))?
    {
        let raw_cmd = cmd.cmd();
        if let Some(ref mut u_out) = uuids
            && let Some(uuid_cmd) = cmd
                .uuid()
                .map_err(|e| anyhow::anyhow!("invalid Mach-O LC_UUID: {e}"))?
        {
            u_out.insert(MachoUuid {
                uuid: format_uuid(&uuid_cmd.uuid),
                arch: arch.to_string(),
            });
        }
        if let Some(ref mut bv_out) = build_vers {
            if let Some(bv) = cmd
                .build_version()
                .map_err(|e| anyhow::anyhow!("invalid Mach-O LC_BUILD_VERSION: {e}"))?
            {
                push_unique_build_ver(
                    bv_out,
                    MachoBuildVersion {
                        arch: arch.to_string(),
                        platform_id: bv.platform.get(endian),
                        minos: SemanticVersion::from_macho_packed(bv.minos.get(endian)).to_string(),
                        sdk: SemanticVersion::from_macho_packed(bv.sdk.get(endian)).to_string(),
                    },
                );
            } else if matches!(
                raw_cmd,
                macho::LC_VERSION_MIN_MACOSX
                    | macho::LC_VERSION_MIN_IPHONEOS
                    | macho::LC_VERSION_MIN_TVOS
                    | macho::LC_VERSION_MIN_WATCHOS
            ) {
                let vm = cmd
                    .data::<macho::VersionMinCommand<Endianness>>()
                    .map_err(|e| anyhow::anyhow!("invalid Mach-O LC_VERSION_MIN: {e}"))?;
                let is_x86_sim = matches!(arch, "x86_64" | "i386");
                let platform_id = match raw_cmd {
                    macho::LC_VERSION_MIN_MACOSX => PLATFORM_MACOS,
                    macho::LC_VERSION_MIN_IPHONEOS if is_x86_sim => PLATFORM_IOSSIMULATOR,
                    macho::LC_VERSION_MIN_IPHONEOS => PLATFORM_IOS,
                    macho::LC_VERSION_MIN_TVOS if is_x86_sim => PLATFORM_TVOSSIMULATOR,
                    macho::LC_VERSION_MIN_TVOS => PLATFORM_TVOS,
                    macho::LC_VERSION_MIN_WATCHOS if is_x86_sim => PLATFORM_WATCHOSSIMULATOR,
                    macho::LC_VERSION_MIN_WATCHOS => PLATFORM_WATCHOS,
                    _ => unreachable!(),
                };
                push_unique_build_ver(
                    bv_out,
                    MachoBuildVersion {
                        arch: arch.to_string(),
                        platform_id,
                        minos: SemanticVersion::from_macho_packed(vm.version.get(endian))
                            .to_string(),
                        sdk: SemanticVersion::from_macho_packed(vm.sdk.get(endian)).to_string(),
                    },
                );
            }
        }
        if let Some(ref mut dylib_out) = dylibs
            && let Some(dylib_cmd) = cmd
                .dylib()
                .map_err(|e| anyhow::anyhow!("invalid Mach-O dylib load command: {e}"))?
        {
            let name_off = dylib_cmd.dylib.name.offset.get(endian) as usize;
            let raw = cmd.raw_data();
            if name_off < 12 || name_off >= raw.len() {
                bail!(
                    "invalid dylib name offset {name_off} in cmdsize {}",
                    raw.len()
                );
            }
            let dylib_path = match cmd.string(endian, dylib_cmd.dylib.name) {
                Ok(s) => cstr_nul_trimmed(s),
                Err(_) => cstr_nul_trimmed(&raw[name_off..]),
            };
            push_dylib_load(dylib_out, dylib_path, raw_cmd == macho::LC_LOAD_WEAK_DYLIB);
        }

        match cmd.variant() {
            Ok(LoadCommandVariant::Segment64(seg, _)) => {
                if let Some(n) =
                    checked_segment_nsects(seg.nsects.get(endian), cmd.cmdsize() as usize, true)
                {
                    section_count = section_count.saturating_add(n);
                }
            }
            Ok(LoadCommandVariant::Segment32(seg, _)) => {
                if let Some(n) =
                    checked_segment_nsects(seg.nsects.get(endian), cmd.cmdsize() as usize, false)
                {
                    section_count = section_count.saturating_add(n);
                }
            }
            Ok(LoadCommandVariant::Symtab(st)) => {
                symbol_count = st.nsyms.get(endian);
            }
            _ => {}
        }
    }

    Ok(LoadCommandStats {
        section_count,
        symbol_count,
    })
}

struct ParsedThinHeaderMeta {
    arch: String,
    is_64: bool,
    filetype: u32,
    stats: LoadCommandStats,
}

fn parse_single_macho_with_object(
    slice: &[u8],
    uuids: Option<&mut BTreeSet<MachoUuid>>,
    build_vers: Option<&mut Vec<MachoBuildVersion>>,
    dylibs: Option<&mut Vec<MachoDylibLoad>>,
) -> Result<ParsedThinHeaderMeta> {
    if slice.len() < 28 {
        bail!("file too small to be Mach-O ({} bytes)", slice.len());
    }
    let raw_be = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let Some((is_64, _)) = is_thin_macho_magic(raw_be) else {
        bail!("unrecognized Mach-O magic {raw_be:#x}");
    };

    if is_64 {
        let header = MachHeader64::<Endianness>::parse(slice, 0)
            .map_err(|e| anyhow::anyhow!("truncated or invalid 64-bit Mach-O header: {e}"))?;
        let endian = header
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O endianness: {e}"))?;
        let arch = arch_name(header.cputype(endian), header.cpusubtype(endian));
        let filetype = header.filetype(endian);
        let cmds = header
            .load_commands(endian, slice, 0)
            .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O load commands: {e}"))?;
        let stats = walk_load_commands(cmds, endian, &arch, uuids, build_vers, dylibs)?;
        Ok(ParsedThinHeaderMeta {
            arch,
            is_64: true,
            filetype,
            stats,
        })
    } else {
        let header = MachHeader32::<Endianness>::parse(slice, 0)
            .map_err(|e| anyhow::anyhow!("truncated or invalid 32-bit Mach-O header: {e}"))?;
        let endian = header
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O endianness: {e}"))?;
        let arch = arch_name(header.cputype(endian), header.cpusubtype(endian));
        let filetype = header.filetype(endian);
        let cmds = header
            .load_commands(endian, slice, 0)
            .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O load commands: {e}"))?;
        let stats = walk_load_commands(cmds, endian, &arch, uuids, build_vers, dylibs)?;
        Ok(ParsedThinHeaderMeta {
            arch,
            is_64: false,
            filetype,
            stats,
        })
    }
}

/// Extract validated slice byte sub-slices from an in-memory thin or FAT Mach-O buffer using
/// `object::read::macho::{MachOFatFile32, MachOFatFile64}` (plus `FAT_CIGAM` compatibility).
fn extract_in_memory_slices(buf: &[u8]) -> Result<Vec<&[u8]>> {
    if buf.len() < 8 {
        bail!("Mach-O buffer too short ({} bytes)", buf.len());
    }
    let raw_be = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    match raw_be {
        FAT_MAGIC => {
            let fat_hdr = buf
                .read_at::<FatHeader>(0)
                .map_err(|_| anyhow::anyhow!("truncated Mach-O fat header"))?;
            let nfat = fat_hdr.nfat_arch.get(BigEndian) as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("unreasonable fat nfat_arch {nfat}");
            }
            let fat = MachOFatFile32::parse(buf)
                .map_err(|e| anyhow::anyhow!("invalid FAT32 Mach-O container: {e}"))?;
            let mut slices = Vec::with_capacity(fat.arches().len());
            for arch in fat.arches() {
                let slice = arch
                    .data(buf)
                    .map_err(|_| anyhow::anyhow!("fat_arch slice out of bounds"))?;
                slices.push(slice);
            }
            Ok(slices)
        }
        FAT_MAGIC_64 => {
            let fat_hdr = buf
                .read_at::<FatHeader>(0)
                .map_err(|_| anyhow::anyhow!("truncated Mach-O fat64 header"))?;
            let nfat = fat_hdr.nfat_arch.get(BigEndian) as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("unreasonable fat64 nfat_arch {nfat}");
            }
            let fat = MachOFatFile64::parse(buf)
                .map_err(|e| anyhow::anyhow!("invalid FAT64 Mach-O container: {e}"))?;
            let mut slices = Vec::with_capacity(fat.arches().len());
            for arch in fat.arches() {
                let slice = arch
                    .data(buf)
                    .map_err(|_| anyhow::anyhow!("fat_arch_64 slice out of bounds"))?;
                slices.push(slice);
            }
            Ok(slices)
        }
        FAT_CIGAM => {
            let nfat = read_u32(buf, 4, false)? as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("unreasonable fat nfat_arch {nfat}");
            }
            let mut slices = Vec::with_capacity(nfat);
            let mut pos = 8usize;
            for _ in 0..nfat {
                if pos + 20 > buf.len() {
                    bail!("truncated fat_arch table");
                }
                let offset = read_u32(buf, pos + 8, false)? as usize;
                let size = read_u32(buf, pos + 12, false)? as usize;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch slice overflow"))?;
                let slice = buf
                    .get(offset..end)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch slice out of bounds"))?;
                slices.push(slice);
                pos += 20;
            }
            Ok(slices)
        }
        FAT_CIGAM_64 => {
            let nfat = read_u32(buf, 4, false)? as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("unreasonable fat64 nfat_arch {nfat}");
            }
            let mut slices = Vec::with_capacity(nfat);
            let mut pos = 8usize;
            for _ in 0..nfat {
                if pos + 32 > buf.len() {
                    bail!("truncated fat_arch_64 table");
                }
                let offset = usize::try_from(read_u64(buf, pos + 8, false)?)
                    .map_err(|_| anyhow::anyhow!("fat_arch_64 offset overflow"))?;
                let size = usize::try_from(read_u64(buf, pos + 16, false)?)
                    .map_err(|_| anyhow::anyhow!("fat_arch_64 size overflow"))?;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch_64 slice overflow"))?;
                let slice = buf
                    .get(offset..end)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch_64 slice out of bounds"))?;
                slices.push(slice);
                pos += 32;
            }
            Ok(slices)
        }
        _ => Ok(vec![buf]),
    }
}

pub fn parse_macho_bytes(buf: &[u8]) -> Result<BTreeSet<MachoUuid>> {
    let mut out = BTreeSet::new();
    for slice in extract_in_memory_slices(buf)? {
        parse_single_macho_with_object(slice, Some(&mut out), None, None)?;
    }
    Ok(out)
}

/// Extract `LC_BUILD_VERSION` and legacy `LC_VERSION_MIN_*` entries from an in-memory Mach-O
/// buffer (Thin 32/64-bit, `FAT_MAGIC`, and `FAT_MAGIC_64`).
pub fn parse_macho_build_versions(buf: &[u8]) -> Result<Vec<MachoBuildVersion>> {
    let mut out = Vec::new();
    for slice in extract_in_memory_slices(buf)? {
        parse_single_macho_with_object(slice, None, Some(&mut out), None)?;
    }
    Ok(out)
}

/// Read ONLY the thin Mach-O header + `sizeofcmds` load-command region (`~2-16 KB`) via `File` +
/// `Seek` and parse it through `object::read::macho::{MachHeader64, MachHeader32, LoadCommandIterator}`.
fn parse_single_macho_reader<R: Read + Seek>(
    r: &mut R,
    slice_offset: u64,
    slice_size: Option<u64>,
    uuids: Option<&mut BTreeSet<MachoUuid>>,
    build_vers: Option<&mut Vec<MachoBuildVersion>>,
    dylibs: Option<&mut Vec<MachoDylibLoad>>,
) -> Result<()> {
    r.seek(SeekFrom::Start(slice_offset))?;
    let mut hdr = [0u8; 32];
    r.read_exact(&mut hdr[..28])?;
    let raw_be = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    let Some((is_64, _)) = is_thin_macho_magic(raw_be) else {
        bail!("unrecognized Mach-O magic {raw_be:#x}");
    };
    let (hdr_size, sizeofcmds) = if is_64 {
        r.read_exact(&mut hdr[28..32])?;
        let parsed = MachHeader64::<Endianness>::parse(&hdr[..32], 0)
            .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O header: {e}"))?;
        let endian = parsed
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O endianness: {e}"))?;
        (32usize, parsed.sizeofcmds(endian) as usize)
    } else {
        let parsed = MachHeader32::<Endianness>::parse(&hdr[..28], 0)
            .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O header: {e}"))?;
        let endian = parsed
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O endianness: {e}"))?;
        (28usize, parsed.sizeofcmds(endian) as usize)
    };

    if sizeofcmds > MAX_MACHO_SIZEOFCMDS {
        bail!("unreasonable Mach-O sizeofcmds {sizeofcmds}");
    }
    let total_hdr_cmds = hdr_size
        .checked_add(sizeofcmds)
        .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    if let Some(sz) = slice_size
        && (total_hdr_cmds as u64) > sz
    {
        bail!("Mach-O sizeofcmds ({sizeofcmds}) exceeds slice length ({sz})");
    }

    // Bounded header-only read: skip multi-hundred-MB __TEXT/__DWARF payloads!
    let mut header_and_cmds = vec![0u8; total_hdr_cmds];
    header_and_cmds[..hdr_size].copy_from_slice(&hdr[..hdr_size]);
    r.read_exact(&mut header_and_cmds[hdr_size..])?;
    parse_single_macho_with_object(&header_and_cmds, uuids, build_vers, dylibs)?;
    Ok(())
}

pub(crate) fn parse_macho_uuids_from_file(f: &mut File) -> Result<BTreeSet<MachoUuid>> {
    let slices = enumerate_macho_file_slices(f)?;
    let mut out = BTreeSet::new();
    for (offset, size) in slices {
        parse_single_macho_reader(f, offset, Some(size), Some(&mut out), None, None)?;
    }
    Ok(out)
}

fn parse_macho_file_sections(
    path: &Path,
    mut uuids: Option<&mut BTreeSet<MachoUuid>>,
    mut build_vers: Option<&mut Vec<MachoBuildVersion>>,
) -> Result<()> {
    let mut f = File::open(path).with_context(|| format!("opening Mach-O {}", path.display()))?;
    let slices = enumerate_macho_file_slices(&mut f)?;
    for (offset, size) in slices {
        parse_single_macho_reader(
            &mut f,
            offset,
            Some(size),
            uuids.as_deref_mut(),
            build_vers.as_deref_mut(),
            None,
        )?;
    }
    Ok(())
}

fn parse_macho_file(path: &Path) -> Result<BTreeSet<MachoUuid>> {
    let mut out = BTreeSet::new();
    parse_macho_file_sections(path, Some(&mut out), None)?;
    Ok(out)
}

/// Extract `LC_BUILD_VERSION` and `LC_VERSION_MIN_*` entries from a Mach-O file on disk
/// (Thin 64/32-bit, `FAT_MAGIC`, `FAT_MAGIC_64`, or `.dSYM` bundle directory) in `O(sizeofcmds)` I/O.
pub fn macho_file_build_versions(path: &Path) -> Result<Vec<MachoBuildVersion>> {
    if path.is_dir() {
        let dwarf_dir = path.join("Contents").join("Resources").join("DWARF");
        if !dwarf_dir.is_dir() {
            bail!(
                "dSYM bundle missing Contents/Resources/DWARF: {}",
                path.display()
            );
        }
        let mut all = Vec::new();
        for entry in
            fs::read_dir(&dwarf_dir).with_context(|| format!("reading {}", dwarf_dir.display()))?
        {
            let entry = entry?;
            let p = entry.path();
            if p.is_file() {
                let mut part = Vec::new();
                parse_macho_file_sections(&p, None, Some(&mut part))?;
                for bv in part {
                    push_unique_build_ver(&mut all, bv);
                }
            }
        }
        return Ok(all);
    }
    let mut out = Vec::new();
    parse_macho_file_sections(path, None, Some(&mut out))?;
    Ok(out)
}

/// Extract {(UUID, arch)} from either a Mach-O executable file or a `.dSYM` bundle directory,
/// reading only header + load commands (~4 KB) rather than multi-hundred-MB text/DWARF sections.
pub fn parse_macho_uuids(path: &Path) -> Result<BTreeSet<MachoUuid>> {
    if path.is_dir() {
        let dwarf_dir = path.join("Contents").join("Resources").join("DWARF");
        if !dwarf_dir.is_dir() {
            bail!(
                "dSYM bundle missing Contents/Resources/DWARF: {}",
                path.display()
            );
        }
        let mut all = BTreeSet::new();
        for entry in
            fs::read_dir(&dwarf_dir).with_context(|| format!("reading {}", dwarf_dir.display()))?
        {
            let entry = entry?;
            let p = entry.path();
            if p.is_file() {
                for item in parse_macho_file(&p)? {
                    all.insert(item);
                }
            }
        }
        return Ok(all);
    }
    parse_macho_file(path)
}

/// Enumerate validated `(slice_offset, slice_size)` ranges of a Thin, `FAT_MAGIC`, or `FAT_MAGIC_64`
/// Mach-O file via bounded `File` + `Seek` backed by `object::read::macho::{FatHeader, MachOFatFile32, MachOFatFile64}`,
/// rejecting `0xCAFEBABE` Java `.class` files by verifying `1 <= nfat_arch <= 64`, non-overlapping
/// table bounds, and every slice's thin Mach-O header magic.
pub(crate) fn enumerate_macho_file_slices(f: &mut File) -> Result<Vec<(u64, u64)>> {
    let file_len = f.seek(SeekFrom::End(0))?;
    if file_len < 28 {
        bail!("file too small to be Mach-O ({file_len} bytes)");
    }
    f.seek(SeekFrom::Start(0))?;
    let mut magic_hdr = [0u8; 8];
    f.read_exact(&mut magic_hdr)?;
    let raw_be = u32::from_be_bytes(magic_hdr[0..4].try_into().unwrap());

    if let Some((is_64, _)) = is_thin_macho_magic(raw_be) {
        let min_hdr = if is_64 { 32u64 } else { 28u64 };
        if file_len < min_hdr {
            bail!("truncated thin Mach-O header ({file_len} < {min_hdr})");
        }
        return Ok(vec![(0, file_len)]);
    }

    let slices: Vec<(u64, u64)> = match raw_be {
        FAT_MAGIC => {
            let fat_hdr = magic_hdr
                .as_slice()
                .read_at::<FatHeader>(0)
                .map_err(|_| anyhow::anyhow!("truncated FAT header"))?;
            let nfat = fat_hdr.nfat_arch.get(BigEndian) as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("invalid FAT nfat_arch {nfat} (not a Universal Mach-O)");
            }
            let table_end = 8u64 + (nfat * 20) as u64;
            if table_end > file_len {
                bail!("FAT header table ({table_end}) exceeds file length ({file_len})");
            }
            let mut hdr_and_table = vec![0u8; table_end as usize];
            hdr_and_table[..8].copy_from_slice(&magic_hdr);
            f.read_exact(&mut hdr_and_table[8..])?;
            let fat = MachOFatFile32::parse(hdr_and_table.as_slice())
                .map_err(|e| anyhow::anyhow!("invalid FAT32 header table: {e}"))?;
            let mut out = Vec::with_capacity(nfat);
            for (i, arch) in fat.arches().iter().enumerate() {
                let (offset, size) = arch.file_range();
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT slice {i} offset+size overflow"))?;
                if offset < table_end || size < 28 || end > file_len {
                    bail!("FAT slice {i} range {offset}..{end} invalid for {file_len}-byte file");
                }
                out.push((offset, size));
            }
            out
        }
        FAT_MAGIC_64 => {
            let fat_hdr = magic_hdr
                .as_slice()
                .read_at::<FatHeader>(0)
                .map_err(|_| anyhow::anyhow!("truncated FAT64 header"))?;
            let nfat = fat_hdr.nfat_arch.get(BigEndian) as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("invalid FAT64 nfat_arch {nfat} (not a Universal Mach-O)");
            }
            let table_end = 8u64 + (nfat * 32) as u64;
            if table_end > file_len {
                bail!("FAT64 header table ({table_end}) exceeds file length ({file_len})");
            }
            let mut hdr_and_table = vec![0u8; table_end as usize];
            hdr_and_table[..8].copy_from_slice(&magic_hdr);
            f.read_exact(&mut hdr_and_table[8..])?;
            let fat = MachOFatFile64::parse(hdr_and_table.as_slice())
                .map_err(|e| anyhow::anyhow!("invalid FAT64 header table: {e}"))?;
            let mut out = Vec::with_capacity(nfat);
            for (i, arch) in fat.arches().iter().enumerate() {
                let (offset, size) = arch.file_range();
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT64 slice {i} offset+size overflow"))?;
                if offset < table_end || size < 28 || end > file_len {
                    bail!("FAT64 slice {i} range {offset}..{end} invalid for {file_len}-byte file");
                }
                out.push((offset, size));
            }
            out
        }
        FAT_CIGAM => {
            let nfat = read_u32(&magic_hdr, 4, false)? as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("invalid FAT nfat_arch {nfat} (not a Universal Mach-O)");
            }
            let table_bytes = nfat * 20;
            let table_end = 8u64 + table_bytes as u64;
            if table_end > file_len {
                bail!("FAT header table ({table_end}) exceeds file length ({file_len})");
            }
            let mut table = vec![0u8; table_bytes];
            f.read_exact(&mut table)?;
            let mut out = Vec::with_capacity(nfat);
            for i in 0..nfat {
                let offset = read_u32(&table, i * 20 + 8, false)? as u64;
                let size = read_u32(&table, i * 20 + 12, false)? as u64;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT slice {i} offset+size overflow"))?;
                if offset < table_end || size < 28 || end > file_len {
                    bail!("FAT slice {i} range {offset}..{end} invalid for {file_len}-byte file");
                }
                out.push((offset, size));
            }
            out
        }
        FAT_CIGAM_64 => {
            let nfat = read_u32(&magic_hdr, 4, false)? as usize;
            if nfat == 0 || nfat > MAX_FAT_ARCHES {
                bail!("invalid FAT64 nfat_arch {nfat} (not a Universal Mach-O)");
            }
            let table_bytes = nfat * 32;
            let table_end = 8u64 + table_bytes as u64;
            if table_end > file_len {
                bail!("FAT64 header table ({table_end}) exceeds file length ({file_len})");
            }
            let mut table = vec![0u8; table_bytes];
            f.read_exact(&mut table)?;
            let mut out = Vec::with_capacity(nfat);
            for i in 0..nfat {
                let offset = read_u64(&table, i * 32 + 8, false)?;
                let size = read_u64(&table, i * 32 + 16, false)?;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("FAT64 slice {i} offset+size overflow"))?;
                if offset < table_end || size < 28 || end > file_len {
                    bail!("FAT64 slice {i} range {offset}..{end} invalid for {file_len}-byte file");
                }
                out.push((offset, size));
            }
            out
        }
        other => bail!("unrecognized Mach-O magic {other:#x}"),
    };

    // Disambiguate Java `.class` (`0xCAFEBABE`) and corrupt archives by verifying every slice's thin magic!
    for (idx, &(off, sz)) in slices.iter().enumerate() {
        f.seek(SeekFrom::Start(off))?;
        let mut smagic = [0u8; 4];
        f.read_exact(&mut smagic)?;
        let s_raw = u32::from_be_bytes(smagic);
        let Some((is_64, _)) = is_thin_macho_magic(s_raw) else {
            bail!(
                "FAT slice {idx} at offset {off} has non-Mach-O magic {s_raw:#x} (likely Java .class or non-Mach-O archive)"
            );
        };
        let min_hdr = if is_64 { 32u64 } else { 28u64 };
        if sz < min_hdr {
            bail!("FAT slice {idx} size {sz} smaller than Mach-O header ({min_hdr})");
        }
    }
    Ok(slices)
}

/// Return `true` iff `path` is a genuine Thin or Universal (`FAT_MAGIC` / `FAT_MAGIC_64`) Mach-O
/// binary on disk, accurately rejecting `0xCAFEBABE` Java `.class` files via slice-header verification.
pub fn is_macho_or_fat_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    enumerate_macho_file_slices(&mut f).is_ok()
}

/// Read slice architectures directly from Thin / FAT32 / FAT64 Mach-O headers via `File` + `Seek`
/// (without requiring `LC_UUID`, and rejecting `0xCAFEBABE` Java `.class` files).
pub fn macho_file_archs(path: &Path) -> Result<Vec<String>> {
    if path.is_dir() {
        let dwarf_dir = path.join("Contents").join("Resources").join("DWARF");
        if !dwarf_dir.is_dir() {
            bail!(
                "dSYM bundle missing Contents/Resources/DWARF: {}",
                path.display()
            );
        }
        let mut archs = BTreeSet::new();
        for entry in
            fs::read_dir(&dwarf_dir).with_context(|| format!("reading {}", dwarf_dir.display()))?
        {
            let entry = entry?;
            let p = entry.path();
            if p.is_file() {
                for a in macho_file_archs(&p)? {
                    archs.insert(a);
                }
            }
        }
        return Ok(archs.into_iter().collect());
    }

    let mut f = File::open(path).with_context(|| format!("opening Mach-O {}", path.display()))?;
    let slices = enumerate_macho_file_slices(&mut f)?;
    let mut archs = BTreeSet::new();
    for (off, _) in slices {
        f.seek(SeekFrom::Start(off))?;
        let mut hdr = [0u8; 32];
        f.read_exact(&mut hdr[..28])?;
        let raw_be = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
        let (is_64, _) = is_thin_macho_magic(raw_be)
            .ok_or_else(|| anyhow::anyhow!("invalid slice Mach-O magic {raw_be:#x}"))?;
        let arch = if is_64 {
            f.read_exact(&mut hdr[28..32])?;
            let parsed = MachHeader64::<Endianness>::parse(&hdr[..32], 0)
                .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O header: {e}"))?;
            let endian = parsed
                .endian()
                .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O endianness: {e}"))?;
            arch_name(parsed.cputype(endian), parsed.cpusubtype(endian))
        } else {
            let parsed = MachHeader32::<Endianness>::parse(&hdr[..28], 0)
                .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O header: {e}"))?;
            let endian = parsed
                .endian()
                .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O endianness: {e}"))?;
            arch_name(parsed.cputype(endian), parsed.cpusubtype(endian))
        };
        archs.insert(arch);
    }
    Ok(archs.into_iter().collect())
}

pub fn macho_archs(path: &Path) -> Result<Vec<String>> {
    let archs = macho_file_archs(path)?;
    if archs.is_empty() {
        Ok(vec!["arm64".to_string()])
    } else {
        Ok(archs)
    }
}

/// Parse all dylib load commands (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`,
/// `LC_LAZY_LOAD_DYLIB`, `LC_LOAD_UPWARD_DYLIB`) across every thin or fat Mach-O slice.
pub fn parse_macho_dylib_loads_bytes(buf: &[u8]) -> Result<Vec<MachoDylibLoad>> {
    let mut out = Vec::new();
    for slice in extract_in_memory_slices(buf)? {
        parse_single_macho_with_object(slice, None, None, Some(&mut out))?;
    }
    Ok(out)
}

/// Returns `true` if `bytes` begins with a Mach-O thin or universal fat magic number.
pub fn is_macho_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let raw_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(
        raw_be,
        MH_MAGIC_64 | MH_CIGAM_64 | MH_MAGIC | MH_CIGAM | FAT_MAGIC | FAT_MAGIC_64
    )
}

pub(crate) fn parse_macho_dylib_loads_from_file(f: &mut File) -> Result<Vec<MachoDylibLoad>> {
    let slices = enumerate_macho_file_slices(f)?;
    let mut out = Vec::new();
    for (slice_off, slice_sz) in slices {
        parse_single_macho_reader(f, slice_off, Some(slice_sz), None, None, Some(&mut out))?;
    }
    Ok(out)
}

/// Read ONLY header + load commands (`O(sizeofcmds)` via `File` + `Seek`) from a Mach-O file on
/// disk and return its dylib load commands across all Thin / `FAT_MAGIC` / `FAT_MAGIC_64` slices.
pub fn parse_macho_dylib_loads(path: &Path) -> Result<Vec<MachoDylibLoad>> {
    let mut f = File::open(path).with_context(|| format!("opening Mach-O {}", path.display()))?;
    parse_macho_dylib_loads_from_file(&mut f)
}

fn summarize_thin_macho_slice(
    slice: &[u8],
    member_name: Option<String>,
) -> Result<MachoObjectSliceSummary> {
    let mut uuids = BTreeSet::new();
    let mut build_versions = Vec::new();
    let mut dylib_loads = Vec::new();
    let meta = parse_single_macho_with_object(
        slice,
        Some(&mut uuids),
        Some(&mut build_versions),
        Some(&mut dylib_loads),
    )?;
    Ok(MachoObjectSliceSummary {
        member_name,
        arch: meta.arch,
        is_64: meta.is_64,
        filetype: meta.filetype,
        uuid: uuids.into_iter().next().map(|u| u.uuid),
        build_versions,
        dylib_loads,
        section_count: meta.stats.section_count,
        symbol_count: meta.stats.symbol_count,
    })
}

fn is_archive_symdef_member(name: &[u8]) -> bool {
    matches!(
        name,
        b"__.SYMDEF"
            | b"__.SYMDEF SORTED"
            | b"__.SYMDEF_64"
            | b"__.SYMDEF_64 SORTED"
            | b"/"
            | b"//"
            | b"/SYM64/"
    )
}

fn summarize_archive_bytes(bytes: &[u8]) -> Result<Vec<MachoObjectSliceSummary>> {
    let archive = ArchiveFile::parse(bytes)
        .map_err(|e| anyhow::anyhow!("invalid static archive container: {e}"))?;
    let mut slices = Vec::new();
    for (idx, member_res) in archive.members().enumerate() {
        if idx >= MAX_ARCHIVE_MEMBERS {
            bail!("static archive exceeds maximum member limit ({MAX_ARCHIVE_MEMBERS})");
        }
        let member =
            member_res.map_err(|e| anyhow::anyhow!("invalid static archive member {idx}: {e}"))?;
        let raw_name = member.name();
        if is_archive_symdef_member(raw_name) {
            continue;
        }
        let data = member
            .data(bytes)
            .map_err(|e| anyhow::anyhow!("truncated static archive member {idx}: {e}"))?;
        let name = String::from_utf8_lossy(raw_name).into_owned();
        if data.len() >= 4
            && is_thin_macho_magic(u32::from_be_bytes(data[0..4].try_into().unwrap())).is_some()
        {
            slices.push(summarize_thin_macho_slice(data, Some(name))?);
        }
    }
    Ok(slices)
}

/// Inspect a thin Mach-O object/binary, Universal FAT binary, BSD/GNU static `.a` archive, or
/// Universal FAT static archive using `object::read::{macho, archive}`.
///
/// Designed as the shared binary/archive metadata entry point for `xcloom-xray` and `xcloom-direct`.
pub fn parse_macho_archive_or_object_summary(bytes: &[u8]) -> Result<MachoArchiveOrObjectSummary> {
    if bytes.len() < 8 {
        bail!("Mach-O/archive buffer too short ({} bytes)", bytes.len());
    }

    // 1. BSD / GNU static archive (`!<arch>\n`)
    if ArchiveFile::parse(bytes).is_ok() {
        let slices = summarize_archive_bytes(bytes)?;
        let archs: BTreeSet<String> = slices.iter().map(|s| s.arch.clone()).collect();
        return Ok(MachoArchiveOrObjectSummary {
            kind: MachoContainerKind::StaticArchive,
            archs: archs.into_iter().collect(),
            member_count: slices.len(),
            slices,
        });
    }

    let raw_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    // 2. Universal FAT32 / FAT64 container (slices may be thin Mach-O binaries or `.a` archives)
    if matches!(raw_be, FAT_MAGIC | FAT_MAGIC_64 | FAT_CIGAM | FAT_CIGAM_64) {
        let raw_slices = extract_in_memory_slices(bytes)?;
        let mut all_slices = Vec::new();
        let mut saw_archive = false;
        for slice in raw_slices {
            if ArchiveFile::parse(slice).is_ok() {
                saw_archive = true;
                all_slices.extend(summarize_archive_bytes(slice)?);
            } else {
                all_slices.push(summarize_thin_macho_slice(slice, None)?);
            }
        }
        let archs: BTreeSet<String> = all_slices.iter().map(|s| s.arch.clone()).collect();
        return Ok(MachoArchiveOrObjectSummary {
            kind: if saw_archive {
                MachoContainerKind::FatStaticArchive
            } else {
                MachoContainerKind::FatBinary
            },
            archs: archs.into_iter().collect(),
            member_count: all_slices.len(),
            slices: all_slices,
        });
    }

    // 3. Thin 32-bit or 64-bit Mach-O object/binary
    let slice = summarize_thin_macho_slice(bytes, None)?;
    let archs = vec![slice.arch.clone()];
    Ok(MachoArchiveOrObjectSummary {
        kind: MachoContainerKind::ThinObject,
        archs,
        member_count: 1,
        slices: vec![slice],
    })
}

fn symbol_name_matches_filter(raw: &[u8], filter: Option<&[&str]>) -> bool {
    match filter {
        None => true,
        Some(allowed) => allowed.iter().any(|s| s.as_bytes() == raw),
    }
}

fn scan_symtab_entries<H: MachHeader<Endian = Endianness>>(
    slice: &[u8],
    header: &H,
    endian: Endianness,
    filter_defined: Option<&[&str]>,
    filter_undefined: Option<&[&str]>,
    out: &mut MachoSymbolScan,
) -> Result<()> {
    let mut cmds = header
        .load_commands(endian, slice, 0)
        .map_err(|e| anyhow::anyhow!("invalid Mach-O load commands during symbol scan: {e}"))?;
    while let Some(cmd) = cmds
        .next()
        .map_err(|e| anyhow::anyhow!("invalid Mach-O load command during symbol scan: {e}"))?
    {
        let Ok(LoadCommandVariant::Symtab(st)) = cmd.variant() else {
            continue;
        };
        let table = st
            .symbols::<H, _>(endian, slice)
            .map_err(|e| anyhow::anyhow!("invalid Mach-O LC_SYMTAB during symbol scan: {e}"))?;
        let strings = table.strings();
        for sym in table.iter() {
            let n_type = sym.n_type();
            if (n_type & macho::N_STAB) != 0 {
                continue;
            }
            let sym_type = n_type & macho::N_TYPE;
            let is_ext = (n_type & macho::N_EXT) != 0;
            let is_pext = (n_type & macho::N_PEXT) != 0;
            let n_value: u64 = sym.n_value(endian).into();

            if sym_type == macho::N_UNDF && is_ext && n_value == 0 {
                let raw_name = sym.name(endian, strings).map_err(|e| {
                    anyhow::anyhow!("invalid Mach-O symbol string offset during symbol scan: {e}")
                })?;
                if symbol_name_matches_filter(raw_name, filter_undefined)
                    && let Ok(name) = std::str::from_utf8(raw_name)
                {
                    out.undefined_external.insert(name.to_string());
                }
            } else if (is_ext || is_pext)
                && (matches!(sym_type, macho::N_SECT | macho::N_ABS | macho::N_INDR)
                    || (sym_type == macho::N_UNDF && n_value != 0))
            {
                let raw_name = sym.name(endian, strings).map_err(|e| {
                    anyhow::anyhow!("invalid Mach-O symbol string offset during symbol scan: {e}")
                })?;
                if symbol_name_matches_filter(raw_name, filter_defined)
                    && let Ok(name) = std::str::from_utf8(raw_name)
                {
                    if is_ext && !is_pext {
                        out.exported_external.insert(name.to_string());
                    }
                    out.defined_external.insert(name.to_string());
                }
            }
        }
    }
    Ok(())
}

fn scan_thin_macho_slice_symbols(
    slice: &[u8],
    filter_defined: Option<&[&str]>,
    filter_undefined: Option<&[&str]>,
    out: &mut MachoSymbolScan,
) -> Result<()> {
    if slice.len() < 28 {
        bail!("file too small to be Mach-O ({} bytes)", slice.len());
    }
    let raw_be = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let Some((is_64, _)) = is_thin_macho_magic(raw_be) else {
        bail!("unrecognized Mach-O magic {raw_be:#x}");
    };
    if is_64 {
        let header = MachHeader64::<Endianness>::parse(slice, 0)
            .map_err(|e| anyhow::anyhow!("truncated or invalid 64-bit Mach-O header: {e}"))?;
        let endian = header
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O endianness: {e}"))?;
        scan_symtab_entries(slice, header, endian, filter_defined, filter_undefined, out)
    } else {
        let header = MachHeader32::<Endianness>::parse(slice, 0)
            .map_err(|e| anyhow::anyhow!("truncated or invalid 32-bit Mach-O header: {e}"))?;
        let endian = header
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O endianness: {e}"))?;
        scan_symtab_entries(slice, header, endian, filter_defined, filter_undefined, out)
    }
}

fn scan_archive_bytes_symbols(
    bytes: &[u8],
    filter_defined: Option<&[&str]>,
    filter_undefined: Option<&[&str]>,
    out: &mut MachoSymbolScan,
) -> Result<()> {
    let archive = ArchiveFile::parse(bytes)
        .map_err(|e| anyhow::anyhow!("invalid static archive container: {e}"))?;
    for (idx, member_res) in archive.members().enumerate() {
        if idx >= MAX_ARCHIVE_MEMBERS {
            bail!("static archive exceeds maximum member limit ({MAX_ARCHIVE_MEMBERS})");
        }
        let member =
            member_res.map_err(|e| anyhow::anyhow!("invalid static archive member {idx}: {e}"))?;
        if is_archive_symdef_member(member.name()) {
            continue;
        }
        let data = member
            .data(bytes)
            .map_err(|e| anyhow::anyhow!("truncated static archive member {idx}: {e}"))?;
        if data.len() < 4 {
            continue;
        }
        let raw_be = u32::from_be_bytes(data[0..4].try_into().unwrap());
        if is_thin_macho_magic(raw_be).is_some() {
            scan_thin_macho_slice_symbols(data, filter_defined, filter_undefined, out)?;
        } else {
            let member_name = String::from_utf8_lossy(member.name());
            bail!(
                "static archive member '{member_name}' has non-Mach-O magic {raw_be:#x} (e.g. LLVM bitcode)"
            );
        }
    }
    Ok(())
}

/// Scan external defined and undefined symbol names from a thin Mach-O object/binary, Universal
/// FAT binary, BSD/GNU static `.a` archive, or Universal FAT static archive using
/// `object::read::{macho, archive}`.
///
/// When `filter_defined` or `filter_undefined` is `Some`, only matching symbol names are retained
/// without allocating strings for unmatched entries.
pub fn scan_macho_archive_or_object_symbols(
    bytes: &[u8],
    filter_defined: Option<&[&str]>,
    filter_undefined: Option<&[&str]>,
) -> Result<MachoSymbolScan> {
    if bytes.len() < 8 {
        bail!("Mach-O/archive buffer too short ({} bytes)", bytes.len());
    }
    let mut out = MachoSymbolScan::default();
    if ArchiveFile::parse(bytes).is_ok() {
        scan_archive_bytes_symbols(bytes, filter_defined, filter_undefined, &mut out)?;
        return Ok(out);
    }

    let raw_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    if matches!(raw_be, FAT_MAGIC | FAT_MAGIC_64 | FAT_CIGAM | FAT_CIGAM_64) {
        for slice in extract_in_memory_slices(bytes)? {
            if ArchiveFile::parse(slice).is_ok() {
                scan_archive_bytes_symbols(slice, filter_defined, filter_undefined, &mut out)?;
            } else {
                scan_thin_macho_slice_symbols(slice, filter_defined, filter_undefined, &mut out)?;
            }
        }
        return Ok(out);
    }

    scan_thin_macho_slice_symbols(bytes, filter_defined, filter_undefined, &mut out)?;
    Ok(out)
}

/// Bounded-read file wrapper around [`scan_macho_archive_or_object_symbols`] for `.o` / `.a`
/// link inputs (resolving symlinked static libraries while rejecting non-regular or oversized files).
pub fn scan_macho_archive_or_object_symbols_file(
    path: &Path,
    filter_defined: Option<&[&str]>,
    filter_undefined: Option<&[&str]>,
) -> Result<MachoSymbolScan> {
    let bytes = match read_bounded_regular_bytes(path, MAX_MACHO_SYMBOL_SCAN_BYTES, None) {
        Ok(b) => b,
        Err(BoundedReadError::Symlink) => {
            let canon = fs::canonicalize(path)
                .with_context(|| format!("resolving Mach-O input symlink {}", path.display()))?;
            read_bounded_regular_bytes(&canon, MAX_MACHO_SYMBOL_SCAN_BYTES, None)
                .map_err(|e| e.into_anyhow("Mach-O/archive input", path, None, None))?
        }
        Err(err) => return Err(err.into_anyhow("Mach-O/archive input", path, None, None)),
    };
    scan_macho_archive_or_object_symbols(&bytes, filter_defined, filter_undefined)
        .with_context(|| format!("scanning Mach-O/archive symbols in {}", path.display()))
}

pub const MH_EXECUTE: u32 = macho::MH_EXECUTE;
pub const MH_DYLIB: u32 = macho::MH_DYLIB;
pub const MH_BUNDLE: u32 = macho::MH_BUNDLE;
pub const MH_APP_EXTENSION_SAFE: u32 = macho::MH_APP_EXTENSION_SAFE;

const MAX_ENTITLEMENTS_SECTION_BYTES: u64 = 1024 * 1024;

/// Exact Mach-O dylib load command kind preserved by [`parse_macho_structural_summary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachoDylibLoadKind {
    Load,
    LoadWeak,
    Reexport,
    LazyLoad,
    LoadUpward,
}

impl MachoDylibLoadKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Load => "LC_LOAD_DYLIB",
            Self::LoadWeak => "LC_LOAD_WEAK_DYLIB",
            Self::Reexport => "LC_REEXPORT_DYLIB",
            Self::LazyLoad => "LC_LAZY_LOAD_DYLIB",
            Self::LoadUpward => "LC_LOAD_UPWARD_DYLIB",
        }
    }
}

/// One ordered Mach-O dylib load entry preserving its exact load command kind and install name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MachoOrderedDylibLoad {
    pub kind: MachoDylibLoadKind,
    pub path: String,
}

/// Segment/section identity and flags (addresses and sizes intentionally omitted so layout shifts
/// do not create false structural diffs).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MachoSectionDescriptor {
    pub segment: String,
    pub section: String,
    pub flags: u32,
}

/// Structural load-command and header summary for one thin Mach-O slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoSliceStructure {
    pub arch: String,
    pub filetype: u32,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_dylib: Option<String>,
    pub dylib_loads: Vec<MachoOrderedDylibLoad>,
    pub rpaths: Vec<String>,
    pub has_lc_main: bool,
    pub has_code_signature: bool,
    pub sections: Vec<MachoSectionDescriptor>,
}

impl MachoSliceStructure {
    pub fn has_section(&self, segment: &str, section: &str) -> bool {
        self.sections
            .iter()
            .any(|s| s.segment == segment && s.section == section)
    }

    pub fn is_app_extension_safe(&self) -> bool {
        (self.flags & MH_APP_EXTENSION_SAFE) != 0
    }
}

#[derive(Debug, Clone, Copy)]
struct SectionFileSpan {
    offset: u64,
    size: u64,
}

fn read_lc_string(
    cmd: &object::read::macho::LoadCommandData<'_, Endianness>,
    endian: Endianness,
    lc_str: macho::LcStr<Endianness>,
    min_offset: usize,
) -> Result<String> {
    let name_off = lc_str.offset.get(endian) as usize;
    let raw = cmd.raw_data();
    if name_off < min_offset || name_off >= raw.len() {
        bail!(
            "invalid Mach-O load-command string offset {name_off} in cmdsize {}",
            raw.len()
        );
    }
    Ok(match cmd.string(endian, lc_str) {
        Ok(s) => cstr_nul_trimmed(s),
        Err(_) => cstr_nul_trimmed(&raw[name_off..]),
    })
}

fn parse_thin_macho_structure_and_ent_spans(
    slice: &[u8],
) -> Result<(
    MachoSliceStructure,
    Option<SectionFileSpan>,
    Option<SectionFileSpan>,
)> {
    use object::read::macho::{Section as _, Segment as _};

    if slice.len() < 28 {
        bail!("file too small to be Mach-O ({} bytes)", slice.len());
    }
    let raw_be = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let Some((is_64, _)) = is_thin_macho_magic(raw_be) else {
        bail!("unrecognized Mach-O magic {raw_be:#x}");
    };

    let (arch, filetype, flags, endian, mut cmds) = if is_64 {
        let header = MachHeader64::<Endianness>::parse(slice, 0)
            .map_err(|e| anyhow::anyhow!("truncated or invalid 64-bit Mach-O header: {e}"))?;
        let endian = header
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O endianness: {e}"))?;
        let arch = arch_name(header.cputype(endian), header.cpusubtype(endian));
        let filetype = header.filetype(endian);
        let flags = header.flags(endian);
        let cmds = header
            .load_commands(endian, slice, 0)
            .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O load commands: {e}"))?;
        (arch, filetype, flags, endian, cmds)
    } else {
        let header = MachHeader32::<Endianness>::parse(slice, 0)
            .map_err(|e| anyhow::anyhow!("truncated or invalid 32-bit Mach-O header: {e}"))?;
        let endian = header
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O endianness: {e}"))?;
        let arch = arch_name(header.cputype(endian), header.cpusubtype(endian));
        let filetype = header.filetype(endian);
        let flags = header.flags(endian);
        let cmds = header
            .load_commands(endian, slice, 0)
            .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O load commands: {e}"))?;
        (arch, filetype, flags, endian, cmds)
    };

    let mut id_dylib: Option<String> = None;
    let mut dylib_loads: Vec<MachoOrderedDylibLoad> = Vec::new();
    let mut rpaths: Vec<String> = Vec::new();
    let mut has_lc_main = false;
    let mut has_code_signature = false;
    let mut sections: BTreeSet<MachoSectionDescriptor> = BTreeSet::new();
    let mut xml_ent_span: Option<SectionFileSpan> = None;
    let mut der_ent_span: Option<SectionFileSpan> = None;

    while let Some(cmd) = cmds
        .next()
        .map_err(|e| anyhow::anyhow!("invalid Mach-O load command: {e}"))?
    {
        let raw_cmd = cmd.cmd();
        match raw_cmd {
            macho::LC_ID_DYLIB => {
                let dylib_cmd = cmd
                    .data::<macho::DylibCommand<Endianness>>()
                    .map_err(|e| anyhow::anyhow!("invalid Mach-O LC_ID_DYLIB: {e}"))?;
                let path = read_lc_string(&cmd, endian, dylib_cmd.dylib.name, 24)?;
                if !path.is_empty() {
                    id_dylib = Some(path);
                }
            }
            macho::LC_LOAD_DYLIB
            | macho::LC_LOAD_WEAK_DYLIB
            | macho::LC_REEXPORT_DYLIB
            | macho::LC_LAZY_LOAD_DYLIB
            | macho::LC_LOAD_UPWARD_DYLIB => {
                let kind = match raw_cmd {
                    macho::LC_LOAD_DYLIB => MachoDylibLoadKind::Load,
                    macho::LC_LOAD_WEAK_DYLIB => MachoDylibLoadKind::LoadWeak,
                    macho::LC_REEXPORT_DYLIB => MachoDylibLoadKind::Reexport,
                    macho::LC_LAZY_LOAD_DYLIB => MachoDylibLoadKind::LazyLoad,
                    macho::LC_LOAD_UPWARD_DYLIB => MachoDylibLoadKind::LoadUpward,
                    _ => unreachable!(),
                };
                let dylib_cmd = cmd
                    .data::<macho::DylibCommand<Endianness>>()
                    .map_err(|e| anyhow::anyhow!("invalid Mach-O dylib load command: {e}"))?;
                let path = read_lc_string(&cmd, endian, dylib_cmd.dylib.name, 24)?;
                if !path.is_empty() {
                    dylib_loads.push(MachoOrderedDylibLoad { kind, path });
                }
            }
            macho::LC_RPATH => {
                let rpath_cmd = cmd
                    .data::<macho::RpathCommand<Endianness>>()
                    .map_err(|e| anyhow::anyhow!("invalid Mach-O LC_RPATH: {e}"))?;
                let path = read_lc_string(&cmd, endian, rpath_cmd.path, 12)?;
                if !path.is_empty() {
                    rpaths.push(path);
                }
            }
            macho::LC_MAIN | macho::LC_UNIXTHREAD => {
                has_lc_main = true;
            }
            macho::LC_CODE_SIGNATURE => {
                has_code_signature = true;
            }
            _ => {}
        }

        match cmd.variant() {
            Ok(LoadCommandVariant::Segment64(seg, data)) => {
                let n =
                    checked_segment_nsects(seg.nsects.get(endian), cmd.cmdsize() as usize, true)
                        .ok_or_else(|| anyhow::anyhow!("corrupt LC_SEGMENT_64 nsects"))?;
                if n > 0 {
                    let parsed_sects = seg
                        .sections(endian, data)
                        .map_err(|e| anyhow::anyhow!("invalid LC_SEGMENT_64 sections: {e}"))?;
                    for s in parsed_sects {
                        let segname = cstr_nul_trimmed(s.segname());
                        let sectname = cstr_nul_trimmed(s.sectname());
                        let sflags = s.flags(endian);
                        if segname == "__TEXT" && sectname == "__entitlements" {
                            xml_ent_span = Some(SectionFileSpan {
                                offset: u64::from(s.offset(endian)),
                                size: s.size(endian),
                            });
                        } else if segname == "__TEXT" && sectname == "__ents_der" {
                            der_ent_span = Some(SectionFileSpan {
                                offset: u64::from(s.offset(endian)),
                                size: s.size(endian),
                            });
                        }
                        sections.insert(MachoSectionDescriptor {
                            segment: segname,
                            section: sectname,
                            flags: sflags,
                        });
                    }
                }
            }
            Ok(LoadCommandVariant::Segment32(seg, data)) => {
                let n =
                    checked_segment_nsects(seg.nsects.get(endian), cmd.cmdsize() as usize, false)
                        .ok_or_else(|| anyhow::anyhow!("corrupt LC_SEGMENT nsects"))?;
                if n > 0 {
                    let parsed_sects = seg
                        .sections(endian, data)
                        .map_err(|e| anyhow::anyhow!("invalid LC_SEGMENT sections: {e}"))?;
                    for s in parsed_sects {
                        let segname = cstr_nul_trimmed(s.segname());
                        let sectname = cstr_nul_trimmed(s.sectname());
                        let sflags = s.flags(endian);
                        if segname == "__TEXT" && sectname == "__entitlements" {
                            xml_ent_span = Some(SectionFileSpan {
                                offset: u64::from(s.offset(endian)),
                                size: u64::from(s.size(endian)),
                            });
                        } else if segname == "__TEXT" && sectname == "__ents_der" {
                            der_ent_span = Some(SectionFileSpan {
                                offset: u64::from(s.offset(endian)),
                                size: u64::from(s.size(endian)),
                            });
                        }
                        sections.insert(MachoSectionDescriptor {
                            segment: segname,
                            section: sectname,
                            flags: sflags,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    Ok((
        MachoSliceStructure {
            arch,
            filetype,
            flags,
            id_dylib,
            dylib_loads,
            rpaths,
            has_lc_main,
            has_code_signature,
            sections: sections.into_iter().collect(),
        },
        xml_ent_span,
        der_ent_span,
    ))
}

fn read_thin_header_and_cmds<R: Read + Seek>(
    r: &mut R,
    slice_offset: u64,
    slice_size: u64,
) -> Result<Vec<u8>> {
    r.seek(SeekFrom::Start(slice_offset))?;
    let mut hdr = [0u8; 32];
    r.read_exact(&mut hdr[..28])?;
    let raw_be = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    let Some((is_64, _)) = is_thin_macho_magic(raw_be) else {
        bail!("unrecognized Mach-O magic {raw_be:#x}");
    };
    let (hdr_size, sizeofcmds) = if is_64 {
        r.read_exact(&mut hdr[28..32])?;
        let parsed = MachHeader64::<Endianness>::parse(&hdr[..32], 0)
            .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O header: {e}"))?;
        let endian = parsed
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 64-bit Mach-O endianness: {e}"))?;
        (32usize, parsed.sizeofcmds(endian) as usize)
    } else {
        let parsed = MachHeader32::<Endianness>::parse(&hdr[..28], 0)
            .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O header: {e}"))?;
        let endian = parsed
            .endian()
            .map_err(|e| anyhow::anyhow!("invalid 32-bit Mach-O endianness: {e}"))?;
        (28usize, parsed.sizeofcmds(endian) as usize)
    };
    if sizeofcmds > MAX_MACHO_SIZEOFCMDS {
        bail!("unreasonable Mach-O sizeofcmds {sizeofcmds}");
    }
    let total = hdr_size
        .checked_add(sizeofcmds)
        .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    if (total as u64) > slice_size {
        bail!("Mach-O sizeofcmds ({sizeofcmds}) exceeds slice length ({slice_size})");
    }
    let mut buf = vec![0u8; total];
    buf[..hdr_size].copy_from_slice(&hdr[..hdr_size]);
    r.read_exact(&mut buf[hdr_size..])?;
    Ok(buf)
}

/// Parse structural Mach-O metadata (header flags, `LC_ID_DYLIB`, ordered dylib loads with kinds,
/// ordered `LC_RPATH`, `LC_MAIN`, `LC_CODE_SIGNATURE`, and segment/section descriptors) from an
/// in-memory Thin or Universal FAT Mach-O buffer.
pub fn parse_macho_structural_summary_bytes(buf: &[u8]) -> Result<Vec<MachoSliceStructure>> {
    let mut out = Vec::new();
    for slice in extract_in_memory_slices(buf)? {
        let (summary, _, _) = parse_thin_macho_structure_and_ent_spans(slice)?;
        out.push(summary);
    }
    Ok(out)
}

/// Read ONLY header + load commands (`O(sizeofcmds)` via `File` + `Seek`) from a Mach-O file on
/// disk and return its per-slice [`MachoSliceStructure`].
pub fn parse_macho_structural_summary(path: &Path) -> Result<Vec<MachoSliceStructure>> {
    let mut f = File::open(path).with_context(|| format!("opening Mach-O {}", path.display()))?;
    let slices = enumerate_macho_file_slices(&mut f)?;
    let mut out = Vec::with_capacity(slices.len());
    for (slice_off, slice_sz) in slices {
        let header_and_cmds = read_thin_header_and_cmds(&mut f, slice_off, slice_sz)?;
        let (summary, _, _) = parse_thin_macho_structure_and_ent_spans(&header_and_cmds)?;
        out.push(summary);
    }
    Ok(out)
}

fn read_bounded_section_bytes(
    f: &mut File,
    slice_off: u64,
    slice_sz: u64,
    span: SectionFileSpan,
    label: &str,
) -> Result<Vec<u8>> {
    if span.size == 0 {
        bail!("empty Mach-O {label} section");
    }
    if span.size > MAX_ENTITLEMENTS_SECTION_BYTES {
        bail!(
            "Mach-O {label} section ({} bytes) exceeds safety cap ({MAX_ENTITLEMENTS_SECTION_BYTES})",
            span.size
        );
    }
    let end_in_slice = span
        .offset
        .checked_add(span.size)
        .ok_or_else(|| anyhow::anyhow!("Mach-O {label} section offset+size overflow"))?;
    if end_in_slice > slice_sz {
        bail!("Mach-O {label} section ({end_in_slice}) exceeds slice length ({slice_sz})");
    }
    let abs_off = slice_off
        .checked_add(span.offset)
        .ok_or_else(|| anyhow::anyhow!("Mach-O {label} section file offset overflow"))?;
    f.seek(SeekFrom::Start(abs_off))?;
    let mut buf = vec![0u8; span.size as usize];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Extract simulator-embedded Mach-O entitlements from `__TEXT,__entitlements` (XML plist) or
/// `__TEXT,__ents_der` (CoreEntitlements DER) across all slices of a Thin or Universal FAT binary.
///
/// Returns `Ok(None)` when neither section exists in any slice; fails closed if a section is
/// corrupt or if slices in a Universal binary carry conflicting entitlement dictionaries.
pub fn extract_macho_entitlements_section(path: &Path) -> Result<Option<plist::Dictionary>> {
    let mut f = File::open(path).with_context(|| format!("opening Mach-O {}", path.display()))?;
    let slices = enumerate_macho_file_slices(&mut f)?;
    let mut first: Option<Option<plist::Dictionary>> = None;

    for (slice_off, slice_sz) in slices {
        let header_and_cmds = read_thin_header_and_cmds(&mut f, slice_off, slice_sz)?;
        let (summary, xml_span, der_span) =
            parse_thin_macho_structure_and_ent_spans(&header_and_cmds)?;

        let xml_dict = match xml_span {
            Some(span) => {
                let raw = read_bounded_section_bytes(
                    &mut f,
                    slice_off,
                    slice_sz,
                    span,
                    "__TEXT,__entitlements",
                )?;
                let trimmed = raw
                    .iter()
                    .rposition(|&b| b != 0)
                    .map(|idx| &raw[..=idx])
                    .unwrap_or(&raw);
                let val = plist::Value::from_reader(std::io::Cursor::new(trimmed)).with_context(
                    || {
                        format!(
                            "parsing __TEXT,__entitlements XML plist in {} ({})",
                            path.display(),
                            summary.arch
                        )
                    },
                )?;
                let plist::Value::Dictionary(dict) = val else {
                    bail!(
                        "__TEXT,__entitlements in {} ({}) is not a plist dictionary",
                        path.display(),
                        summary.arch
                    );
                };
                Some(dict)
            }
            None => None,
        };

        let der_dict = match der_span {
            Some(span) => {
                let raw = read_bounded_section_bytes(
                    &mut f,
                    slice_off,
                    slice_sz,
                    span,
                    "__TEXT,__ents_der",
                )?;
                Some(
                    super::decode_der_entitlements_to_plist(&raw).with_context(|| {
                        format!(
                            "decoding __TEXT,__ents_der in {} ({})",
                            path.display(),
                            summary.arch
                        )
                    })?,
                )
            }
            None => None,
        };

        if let (Some(xd), Some(dd)) = (&xml_dict, &der_dict)
            && xd != dd
        {
            bail!(
                "__TEXT,__entitlements and __TEXT,__ents_der disagree in {} ({})",
                path.display(),
                summary.arch
            );
        }

        let slice_dict = xml_dict.or(der_dict);
        match &first {
            None => first = Some(slice_dict),
            Some(prev) if prev != &slice_dict => {
                bail!(
                    "Universal Mach-O {} has conflicting __TEXT,__entitlements across slices (mismatch at {})",
                    path.display(),
                    summary.arch
                );
            }
            Some(_) => {}
        }
    }

    Ok(first.flatten())
}

/// Parsed Mach-O 32-bit or 64-bit thin slice header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachoHeaderInfo {
    pub is_64: bool,
    pub big_endian: bool,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
    pub header_size: usize,
}

/// One bounds-checked load command entry inside a thin Mach-O slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachoLoadCommand<'a> {
    pub offset: usize,
    pub cmd: u32,
    pub cmdsize: usize,
    pub data: &'a [u8],
}

/// Parse and bounds-check the header of a single thin Mach-O slice.
pub fn parse_macho_header(slice: &[u8]) -> Result<MachoHeaderInfo> {
    if slice.len() < 4 {
        bail!("Mach-O slice truncated ({} bytes)", slice.len());
    }
    let magic_be = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let Some((is_64, big_endian)) = is_thin_macho_magic(magic_be) else {
        bail!("unsupported Mach-O magic {magic_be:#010x}");
    };
    let header_size = if is_64 { 32 } else { 28 };
    if slice.len() < header_size {
        bail!("Mach-O header truncated ({} < {header_size})", slice.len());
    }
    let cputype = read_u32(slice, 4, big_endian)?;
    let cpusubtype = read_u32(slice, 8, big_endian)?;
    let filetype = read_u32(slice, 12, big_endian)?;
    let ncmds = read_u32(slice, 16, big_endian)?;
    let sizeofcmds = read_u32(slice, 20, big_endian)?;
    let flags = read_u32(slice, 24, big_endian)?;
    let cmds_end = header_size
        .checked_add(sizeofcmds as usize)
        .filter(|&end| end <= slice.len())
        .ok_or_else(|| {
            anyhow::anyhow!("Mach-O load commands truncated (sizeofcmds={sizeofcmds})")
        })?;
    let _ = cmds_end;
    Ok(MachoHeaderInfo {
        is_64,
        big_endian,
        cputype,
        cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        flags,
        header_size,
    })
}

/// Parse a thin Mach-O header and all bounds-checked load commands in one canonical pass.
pub fn parse_macho_load_commands(
    slice: &[u8],
) -> Result<(MachoHeaderInfo, Vec<MachoLoadCommand<'_>>)> {
    let hdr = parse_macho_header(slice)?;
    let cmds_end = hdr.header_size + hdr.sizeofcmds as usize;
    let mut cmds = Vec::with_capacity((hdr.ncmds as usize).min(256));
    let mut off = hdr.header_size;
    for _ in 0..hdr.ncmds {
        if off + 8 > cmds_end {
            bail!("Mach-O load command table truncated at offset {off}");
        }
        let cmd = read_u32(slice, off, hdr.big_endian)?;
        let cmdsize = read_u32(slice, off + 4, hdr.big_endian)? as usize;
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|end| end > cmds_end) {
            bail!("invalid Mach-O load command size {cmdsize} at offset {off}");
        }
        cmds.push(MachoLoadCommand {
            offset: off,
            cmd,
            cmdsize,
            data: &slice[off..off + cmdsize],
        });
        off += cmdsize;
    }
    Ok((hdr, cmds))
}
