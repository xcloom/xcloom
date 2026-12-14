//! Run-path relocation for cloned build products.
//!
//! The linker records the products directory of the DerivedData it linked in as an absolute
//! `LC_RPATH` (for example `<DerivedData>/Build/Products/Debug-iphonesimulator/PackageFrameworks`),
//! and dyld searches run paths in load-command order. A products directory cloned into another
//! DerivedData therefore still loads package frameworks from the directory it was cloned from.
//!
//! [`relocate_products`] rewrites those run paths to the new location and signs every changed
//! binary ad hoc again: arm64 does not run a Mach-O whose signature no longer matches its bytes.
//! Only 64-bit little-endian Mach-O images are handled, thin or inside a fat file.

use anyhow::{anyhow, bail, Context, Result};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;
use xcloom_core::macho::{
    parse_macho_load_commands, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_SIGNATURE,
    CSSLOT_CODEDIRECTORY, CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS, FAT_MAGIC, FAT_MAGIC_64,
    LC_CODE_SIGNATURE, LC_DATA_IN_CODE, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO,
    LC_DYLD_INFO_ONLY, LC_DYSYMTAB, LC_FUNCTION_STARTS, LC_RPATH, LC_SEGMENT_64, LC_SYMTAB,
    MH_MAGIC_64,
};
use xcloom_sign::{PureSignOptions, SignSettings, SigningMaterial};

const MACH_HEADER_64_LEN: usize = 32;
/// More architectures than any real fat file has. Java class files share `FAT_MAGIC`; their
/// "architecture count" is a version number, usually below this.
const MAX_FAT_ARCHS: usize = 64;
/// A fat header with [`MAX_FAT_ARCHS`] 64-bit entries.
const FAT_TABLE_MAX_LEN: usize = 8 + MAX_FAT_ARCHS * 32;
/// Upper bound for the load commands read while looking for run paths.
const MAX_LOAD_COMMANDS_LEN: usize = 16 * 1024 * 1024;

const LC_REQ_DYLD: u32 = 0x8000_0000;
const LC_TWOLEVEL_HINTS: u32 = 0x16;
const LC_SEGMENT_SPLIT_INFO: u32 = 0x1e;
const LC_MAIN: u32 = 0x28 | LC_REQ_DYLD;
const LC_DYLIB_CODE_SIGN_DRS: u32 = 0x2b;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
const LC_LINKER_OPTIMIZATION_HINT: u32 = 0x2e;
const LC_NOTE: u32 = 0x31;
const LC_FILESET_ENTRY: u32 = 0x35 | LC_REQ_DYLD;
const LC_ATOM_INFO: u32 = 0x36;
const LC_FUNCTION_VARIANTS: u32 = 0x37;
const LC_FUNCTION_VARIANT_FIXUPS: u32 = 0x38;
const LC_LAZY_LOAD_DYLIB_INFO: u32 = 0x3a;

const SEGMENT_COMMAND_64_LEN: usize = 72;
const SECTION_64_LEN: usize = 80;

const CSSLOT_SIGNATURESLOT: u32 = 0x1_0000;
const CS_ADHOC: u32 = 0x0000_0002;
const CS_RUNTIME: u32 = 0x0001_0000;
const CS_LINKER_SIGNED: u32 = 0x0002_0000;
/// CodeDirectory special slots that bind the signature to the files of a bundle.
const SPECIAL_SLOT_INFO_PLIST: usize = 1;
const SPECIAL_SLOT_RESOURCES: usize = 3;

/// Outcome of [`relocate_products`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RelocateReport {
    /// Mach-O files that had at least one run path rewritten (and were re-signed).
    pub files_rewritten: usize,
    /// LC_RPATH load commands rewritten in total (all slices).
    pub rpaths_rewritten: usize,
}

fn le32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

fn le64(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

fn be32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes(raw.try_into().ok()?))
}

fn be64(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_be_bytes(raw.try_into().ok()?))
}

// ------------------------------------------------------------------------------------ containers

/// One architecture of a fat header.
#[derive(Debug, Clone, Copy)]
struct FatEntry {
    offset: u64,
    size: u64,
}

enum Container {
    /// Not a 64-bit little-endian Mach-O and not a fat file.
    Other,
    Thin,
    Fat(Vec<FatEntry>),
}

/// Classify a file by its first bytes. `head` must hold the whole fat table of a fat file
/// ([`FAT_TABLE_MAX_LEN`] bytes are always enough); a fat table cut short is `Other`.
fn classify_container(head: &[u8]) -> Container {
    if le32(head, 0) == Some(MH_MAGIC_64) {
        return Container::Thin;
    }
    let entry_len = match be32(head, 0) {
        Some(FAT_MAGIC) => 20usize,
        Some(FAT_MAGIC_64) => 32usize,
        _ => return Container::Other,
    };
    let nfat = match be32(head, 4) {
        Some(n) if n != 0 && n as usize <= MAX_FAT_ARCHS => n as usize,
        _ => return Container::Other,
    };
    let mut entries = Vec::with_capacity(nfat);
    for index in 0..nfat {
        let at = 8 + index * entry_len;
        let range = if entry_len == 32 {
            be64(head, at + 8).zip(be64(head, at + 16))
        } else {
            be32(head, at + 8)
                .zip(be32(head, at + 12))
                .map(|(offset, size)| (u64::from(offset), u64::from(size)))
        };
        let Some((offset, size)) = range else {
            return Container::Other;
        };
        entries.push(FatEntry { offset, size });
    }
    Container::Fat(entries)
}

/// Byte ranges of the 64-bit little-endian Mach-O images in `bytes`: the whole buffer for a thin
/// image, the matching slices of a fat file, nothing for anything else.
fn macho64_slice_ranges(bytes: &[u8]) -> Result<Vec<Range<usize>>> {
    let entries = match classify_container(bytes) {
        Container::Other => return Ok(Vec::new()),
        Container::Thin => return Ok(std::iter::once(0..bytes.len()).collect()),
        Container::Fat(entries) => entries,
    };
    let mut ranges: Vec<Range<usize>> = Vec::new();
    let mut outside = false;
    for entry in entries {
        let range = usize::try_from(entry.offset)
            .ok()
            .zip(usize::try_from(entry.size).ok())
            .and_then(|(offset, size)| Some(offset..offset.checked_add(size)?))
            .filter(|range| range.end <= bytes.len());
        match range {
            None => outside = true,
            Some(range) => {
                if le32(&bytes[range.clone()], 0) == Some(MH_MAGIC_64) {
                    ranges.push(range);
                }
            }
        }
    }
    // A fat header without a single Mach-O slice is some other file that shares the magic.
    if ranges.is_empty() {
        return Ok(ranges);
    }
    if outside {
        bail!(
            "fat header lists a slice outside the {}-byte file",
            bytes.len()
        );
    }
    let mut sorted = ranges.clone();
    sorted.sort_by_key(|range| range.start);
    if sorted.windows(2).any(|pair| pair[1].start < pair[0].end) {
        bail!("fat header lists overlapping slices");
    }
    Ok(ranges)
}

// --------------------------------------------------------------------------------- load commands

#[derive(Debug, Clone, Copy)]
struct LoadCommand {
    cmd: u32,
    /// Offset from the start of the image.
    offset: usize,
    size: usize,
}

struct LoadCommands {
    commands: Vec<LoadCommand>,
    /// End of the last command the header counts.
    walked_end: usize,
    /// `sizeof(mach_header_64) + sizeofcmds`.
    end: usize,
}

/// Walk the load commands of an image. `image` starts with a `mach_header_64` and holds at least
/// its load commands.
fn parse_load_commands(image: &[u8]) -> Result<LoadCommands> {
    if image.len() < MACH_HEADER_64_LEN {
        bail!("truncated Mach-O header ({} bytes)", image.len());
    }
    if le32(image, 0) != Some(MH_MAGIC_64) {
        bail!("not a 64-bit little-endian Mach-O image");
    }
    let ncmds = le32(image, 16).unwrap_or(0) as usize;
    let sizeofcmds = le32(image, 20).unwrap_or(0) as usize;
    let end = MACH_HEADER_64_LEN
        .checked_add(sizeofcmds)
        .filter(|end| *end <= image.len())
        .ok_or_else(|| {
            anyhow!(
                "Mach-O load commands ({sizeofcmds} bytes) extend past the end of the {}-byte image",
                image.len()
            )
        })?;
    if ncmds > sizeofcmds / 8 {
        bail!("Mach-O header counts {ncmds} load commands in {sizeofcmds} bytes");
    }
    let (hdr, raw_cmds) = parse_macho_load_commands(image)?;
    let commands: Vec<LoadCommand> = raw_cmds
        .into_iter()
        .map(|lc| LoadCommand {
            cmd: lc.cmd,
            offset: lc.offset,
            size: lc.cmdsize,
        })
        .collect();
    let walked_end = commands
        .last()
        .map_or(hdr.header_size, |c| c.offset + c.size);
    Ok(LoadCommands {
        commands,
        walked_end,
        end,
    })
}

fn command_bytes<'a>(image: &'a [u8], command: &LoadCommand) -> &'a [u8] {
    // In bounds: `parse_load_commands` checked every command against the image.
    &image[command.offset..command.offset + command.size]
}

/// Offset of the path inside an `LC_RPATH` command and the path without its NUL padding.
fn rpath_path(command: &[u8]) -> Result<(usize, &[u8])> {
    let path_offset = le32(command, 8)
        .map(|offset| offset as usize)
        .filter(|offset| *offset >= 12 && *offset < command.len())
        .ok_or_else(|| {
            anyhow!(
                "LC_RPATH path offset lies outside its {}-byte load command",
                command.len()
            )
        })?;
    let raw = &command[path_offset..];
    let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Ok((path_offset, &raw[..len]))
}

/// The run path after applying `map`, or `None` when no entry applies or nothing would change.
/// An entry applies when `path` equals its `from` or continues it with `/`; the longest wins.
fn mapped_path(path: &[u8], map: &[(String, String)]) -> Option<Vec<u8>> {
    let mut best: Option<(&str, &str)> = None;
    for (from, to) in map {
        let from = from.trim_end_matches('/');
        if from.is_empty() {
            continue;
        }
        let prefix = from.as_bytes();
        let applies =
            path.starts_with(prefix) && (path.len() == prefix.len() || path[prefix.len()] == b'/');
        if applies && best.is_none_or(|(current, _)| from.len() > current.len()) {
            best = Some((from, to.as_str()));
        }
    }
    let (from, to) = best?;
    let mut out = to.trim_end_matches('/').as_bytes().to_vec();
    out.extend_from_slice(&path[from.len()..]);
    if out.is_empty() {
        out.push(b'/');
    }
    (out != path).then_some(out)
}

/// Append the little-endian `u32` fields of `body` at `fields` (absent fields are skipped).
fn push_offsets32(out: &mut Vec<u64>, body: &[u8], fields: &[usize]) {
    out.extend(
        fields
            .iter()
            .filter_map(|field| le32(body, *field))
            .map(u64::from),
    );
}

/// Lowest non-zero file offset that any load command gives for segment, section or link-edit
/// content. The bytes between the load commands and this offset are padding.
fn first_content_offset(image: &[u8], commands: &LoadCommands) -> Result<Option<u64>> {
    let mut offsets: Vec<u64> = Vec::new();
    for command in &commands.commands {
        let body = command_bytes(image, command);
        match command.cmd {
            LC_SEGMENT_64 => {
                if body.len() < SEGMENT_COMMAND_64_LEN {
                    bail!("LC_SEGMENT_64 load command is only {} bytes", body.len());
                }
                offsets.extend(le64(body, 40));
                let nsects = le32(body, 64).unwrap_or(0) as usize;
                if nsects > (body.len() - SEGMENT_COMMAND_64_LEN) / SECTION_64_LEN {
                    bail!(
                        "LC_SEGMENT_64 counts {nsects} sections in a {}-byte load command",
                        body.len()
                    );
                }
                for index in 0..nsects {
                    let section = SEGMENT_COMMAND_64_LEN + index * SECTION_64_LEN;
                    // `offset` and `reloff` of `section_64`.
                    push_offsets32(&mut offsets, body, &[section + 48, section + 56]);
                }
            }
            LC_SYMTAB => push_offsets32(&mut offsets, body, &[8, 16]),
            LC_DYSYMTAB => push_offsets32(&mut offsets, body, &[32, 40, 48, 56, 64, 72]),
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                push_offsets32(&mut offsets, body, &[8, 16, 24, 32, 40])
            }
            LC_CODE_SIGNATURE
            | LC_SEGMENT_SPLIT_INFO
            | LC_FUNCTION_STARTS
            | LC_DATA_IN_CODE
            | LC_DYLIB_CODE_SIGN_DRS
            | LC_LINKER_OPTIMIZATION_HINT
            | LC_DYLD_EXPORTS_TRIE
            | LC_DYLD_CHAINED_FIXUPS
            | LC_ATOM_INFO
            | LC_FUNCTION_VARIANTS
            | LC_FUNCTION_VARIANT_FIXUPS
            | LC_LAZY_LOAD_DYLIB_INFO
            | LC_ENCRYPTION_INFO_64
            | LC_TWOLEVEL_HINTS => push_offsets32(&mut offsets, body, &[8]),
            LC_MAIN => offsets.extend(le64(body, 8)),
            LC_FILESET_ENTRY => offsets.extend(le64(body, 16)),
            LC_NOTE => offsets.extend(le64(body, 24)),
            _ => {}
        }
    }
    Ok(offsets.into_iter().filter(|offset| *offset != 0).min())
}

// ----------------------------------------------------------------------------------- the rewrite

/// The load commands of one image after the rewrite.
struct SlicePlan {
    commands: Vec<u8>,
    rewritten: usize,
}

/// Compute the new load commands of one image without changing it. `None` when no run path
/// matches. Fails when a longer run path does not fit in the padding after the load commands.
fn plan_slice(image: &[u8], map: &[(String, String)]) -> Result<Option<SlicePlan>> {
    let commands = parse_load_commands(image)?;
    let old_len = commands.end - MACH_HEADER_64_LEN;
    let mut out: Vec<u8> = Vec::with_capacity(old_len);
    let mut rewritten = 0usize;
    for command in &commands.commands {
        let body = command_bytes(image, command);
        if command.cmd == LC_RPATH {
            let (path_offset, path) = rpath_path(body)?;
            if let Some(new_path) = mapped_path(path, map) {
                if new_path.contains(&0) {
                    bail!("a replacement run path contains a NUL byte");
                }
                // The path keeps at least one NUL and the command stays a multiple of 8 bytes. A
                // shorter path keeps the command's size; the rest is zeroed.
                let needed = (path_offset + new_path.len() + 1).div_ceil(8) * 8;
                let new_size = needed.max(command.size);
                let size_field = u32::try_from(new_size).map_err(|_| {
                    anyhow!("a replacement run path is too long for a load command")
                })?;
                let start = out.len();
                out.extend_from_slice(&body[..path_offset]);
                out.extend_from_slice(&new_path);
                out.resize(start + new_size, 0);
                out[start + 4..start + 8].copy_from_slice(&size_field.to_le_bytes());
                rewritten += 1;
                continue;
            }
        }
        out.extend_from_slice(body);
    }
    if rewritten == 0 {
        return Ok(None);
    }
    out.extend_from_slice(&image[commands.walked_end..commands.end]);

    if out.len() > old_len {
        let needed = out.len() - old_len;
        let limit = first_content_offset(image, &commands)?
            .map_or(commands.end, |offset| {
                usize::try_from(offset).unwrap_or(usize::MAX)
            })
            .min(image.len());
        let available = limit.saturating_sub(commands.end);
        if needed > available {
            bail!(
                "the rewritten run paths need {needed} more bytes of load commands, but only {available} bytes of padding lie between the load commands and the first section or link-edit data"
            );
        }
        if image[commands.end..commands.end + needed]
            .iter()
            .any(|&b| b != 0)
        {
            bail!(
                "the rewritten run paths need {needed} more bytes of load commands, but the bytes after the load commands are not zero padding"
            );
        }
    }
    if u32::try_from(out.len()).is_err() {
        bail!("the rewritten load commands are too large for a Mach-O header");
    }
    Ok(Some(SlicePlan {
        commands: out,
        rewritten,
    }))
}

/// Rewrite, in every slice of a thin or fat Mach-O image, each LC_RPATH whose path equals a `from`
/// or starts with `from` + "/" so that this prefix becomes the matching `to`. Returns the number
/// of load commands rewritten (0 = `bytes` untouched). Does not touch the code signature.
///
/// The length of `bytes` never changes: a longer run path grows its load command into the zero
/// padding after the load commands. When any slice lacks that room the call fails and `bytes` is
/// left as it was. Input that is not a 64-bit little-endian Mach-O (thin or fat) returns `Ok(0)`.
// The caller owns a `Vec` read from disk; the signature is part of this module's fixed API.
#[allow(clippy::ptr_arg)]
pub fn rewrite_rpath_prefixes(bytes: &mut Vec<u8>, map: &[(String, String)]) -> Result<usize> {
    let ranges = macho64_slice_ranges(bytes)?;
    let fat = ranges.first().is_some_and(|range| range.start != 0);
    // Plan every slice first, so a slice that cannot be rewritten leaves the others untouched.
    let mut plans: Vec<(usize, SlicePlan)> = Vec::new();
    for (index, range) in ranges.iter().enumerate() {
        let plan = plan_slice(&bytes[range.clone()], map);
        let plan = if fat {
            plan.with_context(|| format!("Mach-O slice {index} of the fat file"))?
        } else {
            plan?
        };
        if let Some(plan) = plan {
            plans.push((range.start, plan));
        }
    }
    let mut rewritten = 0usize;
    for (start, plan) in plans {
        let commands_at = start + MACH_HEADER_64_LEN;
        // In bounds: `plan_slice` checked the new length against the slice.
        bytes[commands_at..commands_at + plan.commands.len()].copy_from_slice(&plan.commands);
        bytes[start + 20..start + 24].copy_from_slice(&(plan.commands.len() as u32).to_le_bytes());
        rewritten += plan.rewritten;
    }
    Ok(rewritten)
}

// ---------------------------------------------------------------------------- existing signature

/// What the embedded signature of one image says, as far as re-signing needs it.
struct SliceSignature {
    flags: u32,
    identifier: String,
    has_cms: bool,
    seals_bundle: bool,
    runtime_version: Option<u32>,
    entitlements_xml: Option<Vec<u8>>,
    has_der_entitlements: bool,
}

/// Read the embedded signature of one image. `None` when it has no `LC_CODE_SIGNATURE`. A
/// signature that cannot be read is an error: its kind decides whether re-signing is allowed.
fn read_slice_signature(image: &[u8]) -> Result<Option<SliceSignature>> {
    let commands = parse_load_commands(image)?;
    let Some(command) = commands
        .commands
        .iter()
        .find(|c| c.cmd == LC_CODE_SIGNATURE)
    else {
        return Ok(None);
    };
    let body = command_bytes(image, command);
    let blob = le32(body, 8)
        .zip(le32(body, 12))
        .and_then(|(offset, size)| {
            let offset = offset as usize;
            image.get(offset..offset.checked_add(size as usize)?)
        })
        .ok_or_else(|| {
            anyhow!(
                "LC_CODE_SIGNATURE points outside the {}-byte image",
                image.len()
            )
        })?;
    if be32(blob, 0) != Some(CSMAGIC_EMBEDDED_SIGNATURE) {
        bail!("the existing code signature is not an embedded signature blob");
    }
    let corrupt = || anyhow!("the existing code signature is truncated or corrupt");
    let count = be32(blob, 8).ok_or_else(corrupt)? as usize;
    let mut directory: Option<&[u8]> = None;
    let mut entitlements_xml = None;
    let mut has_der_entitlements = false;
    let mut has_cms = false;
    for index in 0..count {
        // Each index entry is read with a bounds check, so a false count ends in an error.
        let entry = index
            .checked_mul(8)
            .and_then(|n| n.checked_add(12))
            .ok_or_else(corrupt)?;
        let slot = be32(blob, entry).ok_or_else(corrupt)?;
        let offset = be32(blob, entry + 4).ok_or_else(corrupt)? as usize;
        let len = offset
            .checked_add(4)
            .and_then(|at| be32(blob, at))
            .ok_or_else(corrupt)? as usize;
        let sub = offset
            .checked_add(len)
            .and_then(|end| blob.get(offset..end))
            .filter(|sub| sub.len() >= 8)
            .ok_or_else(corrupt)?;
        match slot {
            CSSLOT_CODEDIRECTORY => directory = Some(sub),
            CSSLOT_ENTITLEMENTS => entitlements_xml = Some(sub[8..].to_vec()),
            CSSLOT_DER_ENTITLEMENTS => has_der_entitlements = true,
            CSSLOT_SIGNATURESLOT => has_cms = sub.len() > 8,
            _ => {}
        }
    }
    let cd =
        directory.ok_or_else(|| anyhow!("the existing code signature has no CodeDirectory"))?;
    if be32(cd, 0) != Some(CSMAGIC_CODEDIRECTORY) {
        bail!("the existing code signature has an unknown CodeDirectory format");
    }
    let version = be32(cd, 8).ok_or_else(corrupt)?;
    let flags = be32(cd, 12).ok_or_else(corrupt)?;
    let hash_offset = be32(cd, 16).ok_or_else(corrupt)? as usize;
    let ident_offset = be32(cd, 20).ok_or_else(corrupt)? as usize;
    let special_slots = be32(cd, 24).ok_or_else(corrupt)? as usize;
    let hash_size = usize::from(*cd.get(36).ok_or_else(corrupt)?);
    let identifier = cd
        .get(ident_offset..)
        .and_then(|rest| rest.split(|&b| b == 0).next())
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .ok_or_else(corrupt)?
        .to_string();
    // Special slot `n` is the `n`-th hash before `hash_offset`; all zero means "not bound".
    let slot_is_bound = |slot: usize| -> Result<bool> {
        if slot > special_slots {
            return Ok(false);
        }
        let hash = hash_offset
            .checked_sub(slot * hash_size)
            .and_then(|start| cd.get(start..start + hash_size))
            .ok_or_else(corrupt)?;
        Ok(hash.iter().any(|&b| b != 0))
    };
    let seals_bundle =
        slot_is_bound(SPECIAL_SLOT_INFO_PLIST)? || slot_is_bound(SPECIAL_SLOT_RESOURCES)?;
    let runtime_version = if flags & CS_RUNTIME != 0 && version >= 0x0002_0500 {
        be32(cd, 88).filter(|v| *v != 0)
    } else {
        None
    };
    Ok(Some(SliceSignature {
        flags,
        identifier,
        has_cms,
        seals_bundle,
        runtime_version,
        entitlements_xml,
        has_der_entitlements,
    }))
}

/// How to sign a file again so that it keeps what its current signature states.
struct ResignPlan {
    options: PureSignOptions,
    settings: SignSettings,
}

/// Decide how to re-sign `path` (content `bytes`, before the rewrite). The identifier, the
/// entitlements and the hardened-runtime flag of an existing ad hoc signature are kept. A file
/// signed with a certificate, or whose ad hoc signature seals a bundle, is refused: the new
/// signature could not state the same thing.
fn resign_plan(path: &Path, bytes: &[u8]) -> Result<ResignPlan> {
    let mut identifier: Option<String> = None;
    let mut entitlements_xml: Option<Vec<u8>> = None;
    let mut der_entitlements_only = false;
    let mut hardened_runtime = false;
    let mut runtime_version = None;
    for range in macho64_slice_ranges(bytes)? {
        let Some(signature) = read_slice_signature(&bytes[range])? else {
            continue;
        };
        let ad_hoc = signature.flags & (CS_ADHOC | CS_LINKER_SIGNED) != 0 && !signature.has_cms;
        if !ad_hoc {
            bail!(
                "the binary is signed with a certificate; only unsigned, linker-signed and ad hoc signed binaries are relocated"
            );
        }
        if signature.seals_bundle {
            bail!(
                "the ad hoc signature of the binary seals its bundle (Info.plist or resources); signing the binary alone would break that seal"
            );
        }
        if identifier.is_none() && !signature.identifier.is_empty() {
            identifier = Some(signature.identifier);
        }
        if signature.flags & CS_RUNTIME != 0 {
            hardened_runtime = true;
            runtime_version = runtime_version.or(signature.runtime_version);
        }
        if entitlements_xml.is_none() {
            der_entitlements_only |=
                signature.has_der_entitlements && signature.entitlements_xml.is_none();
            entitlements_xml = signature.entitlements_xml;
        }
    }
    let entitlements = match entitlements_xml {
        Some(xml) => Some(
            plist::from_bytes::<plist::Value>(&xml)
                .ok()
                .and_then(plist::Value::into_dictionary)
                .ok_or_else(|| {
                    anyhow!("the entitlements of the existing signature cannot be read")
                })?,
        ),
        None if der_entitlements_only => Some(
            xcloom_sign::read_embedded_entitlements(path).ok_or_else(|| {
                anyhow!("the DER entitlements of the existing signature cannot be read")
            })?,
        ),
        None => None,
    };
    // Without a signature to copy it from, use what the linker uses: the file name.
    let identifier = identifier
        .or_else(|| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .ok_or_else(|| anyhow!("the file has no name to use as a signing identifier"))?;
    Ok(ResignPlan {
        options: PureSignOptions {
            identifier,
            team_id: String::new(),
            entitlements,
            info_plist_bytes: None,
            code_resources_bytes: None,
            material: SigningMaterial::AdHoc,
        },
        settings: SignSettings {
            hardened_runtime,
            runtime_version_packed: runtime_version,
        },
    })
}

// ------------------------------------------------------------------------------------- the files

/// Fill `buf` from `file` until it is full or the file ends; returns the bytes read.
fn read_up_to(file: &mut fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Header and load commands of the image at `offset..offset + size` of `file`. `None` when the
/// bytes there are not a 64-bit little-endian Mach-O.
fn read_image_head(file: &mut fs::File, offset: u64, size: u64) -> Result<Option<Vec<u8>>> {
    let mut header = [0u8; MACH_HEADER_64_LEN];
    let wanted = usize::try_from(size).map_or(header.len(), |size| size.min(header.len()));
    file.seek(SeekFrom::Start(offset))?;
    let got = read_up_to(file, &mut header[..wanted])?;
    if le32(&header[..got], 0) != Some(MH_MAGIC_64) {
        return Ok(None);
    }
    if got < MACH_HEADER_64_LEN {
        bail!("truncated Mach-O header ({got} bytes)");
    }
    let sizeofcmds = le32(&header, 20).unwrap_or(0) as usize;
    let total = MACH_HEADER_64_LEN + sizeofcmds;
    if total as u64 > size {
        bail!("Mach-O load commands ({sizeofcmds} bytes) extend past the end of the {size}-byte image");
    }
    if sizeofcmds > MAX_LOAD_COMMANDS_LEN {
        bail!("Mach-O load commands are {sizeofcmds} bytes, more than the {MAX_LOAD_COMMANDS_LEN} supported");
    }
    let mut head = vec![0u8; total];
    head[..MACH_HEADER_64_LEN].copy_from_slice(&header);
    file.read_exact(&mut head[MACH_HEADER_64_LEN..])?;
    Ok(Some(head))
}

/// `true` when a run path in `head` (header and load commands of one image) would be rewritten.
fn head_has_matching_rpath(head: &[u8], map: &[(String, String)]) -> Result<bool> {
    for command in &parse_load_commands(head)?.commands {
        if command.cmd == LC_RPATH {
            let (_, path) = rpath_path(command_bytes(head, command))?;
            if mapped_path(path, map).is_some() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// `true` when `path` is a Mach-O with a run path that `map` rewrites. Reads only the fat table
/// and each image's header and load commands.
fn file_has_matching_rpath(path: &Path, map: &[(String, String)]) -> Result<bool> {
    let mut file = fs::File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut table = [0u8; FAT_TABLE_MAX_LEN];
    let got = read_up_to(&mut file, &mut table)?;
    let entries = match classify_container(&table[..got]) {
        Container::Other => return Ok(false),
        Container::Thin => vec![FatEntry {
            offset: 0,
            size: file_len,
        }],
        Container::Fat(entries) => entries,
    };
    let mut images = 0usize;
    let mut outside = false;
    let mut matching = false;
    for entry in entries {
        if entry
            .offset
            .checked_add(entry.size)
            .is_none_or(|end| end > file_len)
        {
            outside = true;
            continue;
        }
        if let Some(head) = read_image_head(&mut file, entry.offset, entry.size)? {
            images += 1;
            matching |= head_has_matching_rpath(&head, map)?;
        }
    }
    if images > 0 && outside {
        bail!("fat header lists a slice outside the {file_len}-byte file");
    }
    Ok(matching)
}

/// Replace `path` with `bytes` through a temporary file in the same directory and a rename, with
/// the permissions `path` had. The original inode is never written to, so a hard link or a clone
/// of it in the directory the products came from keeps its content, and the kernel sees a new
/// file instead of a signed one that changed under it.
fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let permissions = fs::metadata(path)?.permissions();
    let mut temp = tempfile::Builder::new()
        .prefix(".xcloom-rpath-")
        .suffix(".tmp")
        .tempfile_in(dir)
        .with_context(|| format!("creating a temporary file in {}", dir.display()))?;
    temp.write_all(bytes)?;
    temp.as_file().set_permissions(permissions)?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Rewrite and re-sign one file that has a matching run path. Returns the run paths rewritten.
fn relocate_file(path: &Path, map: &[(String, String)]) -> Result<usize> {
    let mut bytes = fs::read(path)?;
    let plan = resign_plan(path, &bytes)?;
    let rewritten = rewrite_rpath_prefixes(&mut bytes, map)?;
    if rewritten == 0 {
        return Ok(0);
    }
    let signed = xcloom_sign::sign_macho_bytes_with_settings(&bytes, &plan.options, &plan.settings)
        .context("signing ad hoc after the run path rewrite")?;
    replace_file(path, &signed)?;
    Ok(rewritten)
}

fn visit_file(path: &Path, map: &[(String, String)], report: &mut RelocateReport) -> Result<()> {
    let matching = file_has_matching_rpath(path, map)
        .with_context(|| format!("reading the load commands of {}", path.display()))?;
    if !matching {
        return Ok(());
    }
    let rewritten = relocate_file(path, map)
        .with_context(|| format!("relocating the run paths of {}", path.display()))?;
    if rewritten > 0 {
        report.files_rewritten += 1;
        report.rpaths_rewritten += rewritten;
    }
    Ok(())
}

/// Walk `root` (a products directory or a bundle). For every regular Mach-O file with a matching
/// run path: rewrite it, re-sign it ad hoc, and replace the file atomically (temp file in the same
/// directory + rename, same permissions). Symlinks are not followed. Files without a matching run
/// path are not read past their header/load commands and are not modified.
///
/// The new signature is ad hoc and keeps the identifier, the entitlements and the hardened-runtime
/// flag of the signature it replaces (the file name is the identifier of an unsigned file). The
/// call fails, leaving that file as it was, for a file signed with a certificate, for an ad hoc
/// signature that seals a bundle, and when a longer run path does not fit in the header padding.
/// Files handled before the failing one stay rewritten.
pub fn relocate_products(root: &Path, map: &[(String, String)]) -> Result<RelocateReport> {
    let mut report = RelocateReport::default();
    let root_meta = fs::metadata(root).with_context(|| format!("reading {}", root.display()))?;
    let mut pending = Vec::new();
    if root_meta.is_dir() {
        pending.push(root.to_path_buf());
    } else if root_meta.is_file() {
        visit_file(root, map, &mut report)?;
    } else {
        bail!(
            "{} is neither a directory nor a regular file",
            root.display()
        );
    }
    while let Some(dir) = pending.pop() {
        let mut entries = fs::read_dir(&dir)
            .and_then(|entries| entries.collect::<std::io::Result<Vec<_>>>())
            .with_context(|| format!("listing {}", dir.display()))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            // `DirEntry::file_type` describes the entry itself, so a symlink is neither.
            let file_type = entry
                .file_type()
                .with_context(|| format!("reading the type of {}", entry.path().display()))?;
            if file_type.is_dir() {
                pending.push(entry.path());
            } else if file_type.is_file() {
                visit_file(&entry.path(), map, &mut report)?;
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
#[path = "macho_rpath_tests.rs"]
mod tests;
