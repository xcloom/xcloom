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
use xcloom_sign::{PureSignOptions, SignSettings, SigningMaterial};

/// `MH_MAGIC_64` as the first four bytes of a little-endian image read as a little-endian `u32`.
const MH_MAGIC_64: u32 = 0xfeed_facf;
/// Fat magics, big-endian on disk.
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const MACH_HEADER_64_LEN: usize = 32;
/// More architectures than any real fat file has. Java class files share `FAT_MAGIC`; their
/// "architecture count" is a version number, usually below this.
const MAX_FAT_ARCHS: usize = 64;
/// A fat header with [`MAX_FAT_ARCHS`] 64-bit entries.
const FAT_TABLE_MAX_LEN: usize = 8 + MAX_FAT_ARCHS * 32;
/// Upper bound for the load commands read while looking for run paths.
const MAX_LOAD_COMMANDS_LEN: usize = 16 * 1024 * 1024;

const LC_REQ_DYLD: u32 = 0x8000_0000;
const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xb;
const LC_TWOLEVEL_HINTS: u32 = 0x16;
const LC_SEGMENT_64: u32 = 0x19;
const LC_RPATH: u32 = 0x1c | LC_REQ_DYLD;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_SEGMENT_SPLIT_INFO: u32 = 0x1e;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x22 | LC_REQ_DYLD;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_MAIN: u32 = 0x28 | LC_REQ_DYLD;
const LC_DATA_IN_CODE: u32 = 0x29;
const LC_DYLIB_CODE_SIGN_DRS: u32 = 0x2b;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
const LC_LINKER_OPTIMIZATION_HINT: u32 = 0x2e;
const LC_NOTE: u32 = 0x31;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;
const LC_FILESET_ENTRY: u32 = 0x35 | LC_REQ_DYLD;
const LC_ATOM_INFO: u32 = 0x36;
const LC_FUNCTION_VARIANTS: u32 = 0x37;
const LC_FUNCTION_VARIANT_FIXUPS: u32 = 0x38;
const LC_LAZY_LOAD_DYLIB_INFO: u32 = 0x3a;

const SEGMENT_COMMAND_64_LEN: usize = 72;
const SECTION_64_LEN: usize = 80;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_ENTITLEMENTS: u32 = 5;
const CSSLOT_DER_ENTITLEMENTS: u32 = 7;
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
    let mut commands = Vec::with_capacity(ncmds);
    let mut offset = MACH_HEADER_64_LEN;
    for index in 0..ncmds {
        let header = le32(image, offset)
            .zip(le32(image, offset + 4))
            .filter(|_| offset + 8 <= end);
        let Some((cmd, size)) = header else {
            bail!("Mach-O load command {index} starts past the end of the load commands");
        };
        let size = size as usize;
        if size < 8 || size > end - offset {
            bail!("Mach-O load command {index} has invalid size {size}");
        }
        commands.push(LoadCommand { cmd, offset, size });
        offset += size;
    }
    Ok(LoadCommands {
        commands,
        walked_end: offset,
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
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    const CPU_TYPE_ARM64: u32 = 0x0100_000c;
    const CPU_TYPE_X86_64: u32 = 0x0100_0007;
    const LC_UUID: u32 = 0x1b;
    const UUID_COMMAND: [u8; 24] = [
        0x1b, 0, 0, 0, 24, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    const SECTION_FILL: u8 = 0xab;
    const LINKEDIT_FILL: u8 = 0xcd;

    fn map_of(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(from, to)| (from.to_string(), to.to_string()))
            .collect()
    }

    fn name16(name: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..name.len()].copy_from_slice(name.as_bytes());
        out
    }

    fn rpath_command(path: &str) -> Vec<u8> {
        let size = (12 + path.len() + 1).div_ceil(8) * 8;
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(&LC_RPATH.to_le_bytes());
        out.extend_from_slice(&(size as u32).to_le_bytes());
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(path.as_bytes());
        out.resize(size, 0);
        out
    }

    fn segment_command(
        name: &str,
        fileoff: u64,
        filesize: u64,
        section: Option<(u32, u64)>,
    ) -> Vec<u8> {
        let size = SEGMENT_COMMAND_64_LEN + if section.is_some() { SECTION_64_LEN } else { 0 };
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        out.extend_from_slice(&(size as u32).to_le_bytes());
        out.extend_from_slice(&name16(name));
        out.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
        out.extend_from_slice(&0x4000u64.to_le_bytes()); // vmsize
        out.extend_from_slice(&fileoff.to_le_bytes());
        out.extend_from_slice(&filesize.to_le_bytes());
        out.extend_from_slice(&5u32.to_le_bytes()); // maxprot
        out.extend_from_slice(&5u32.to_le_bytes()); // initprot
        out.extend_from_slice(&u32::from(section.is_some()).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // flags
        if let Some((offset, section_size)) = section {
            out.extend_from_slice(&name16("__text"));
            out.extend_from_slice(&name16(name));
            out.extend_from_slice(&(0x1_0000_0000u64 + u64::from(offset)).to_le_bytes()); // addr
            out.extend_from_slice(&section_size.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&[0u8; 28]); // align, reloff, nreloc, flags, reserved1-3
        }
        assert_eq!(out.len(), size);
        out
    }

    /// A small arm64 executable image: `__TEXT` with one 16-byte section at `section_offset`,
    /// the run paths, an `LC_UUID`, and a 16-byte `__LINKEDIT`. The section offset sets how much
    /// padding follows the load commands.
    fn synthetic_macho(cputype: u32, rpaths: &[&str], section_offset: usize) -> Vec<u8> {
        let text_end = section_offset + 16;
        let mut commands = vec![segment_command(
            "__TEXT",
            0,
            text_end as u64,
            Some((section_offset as u32, 16)),
        )];
        commands.extend(rpaths.iter().map(|path| rpath_command(path)));
        commands.push(UUID_COMMAND.to_vec());
        commands.push(segment_command("__LINKEDIT", text_end as u64, 16, None));
        let sizeofcmds: usize = commands.iter().map(Vec::len).sum();
        assert!(
            MACH_HEADER_64_LEN + sizeofcmds <= section_offset,
            "section offset {section_offset} is inside the {sizeofcmds}-byte load commands"
        );
        let mut out = Vec::with_capacity(text_end + 16);
        out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        out.extend_from_slice(&cputype.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
        out.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        out.extend_from_slice(&(commands.len() as u32).to_le_bytes());
        out.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // flags
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved
        for command in &commands {
            out.extend_from_slice(command);
        }
        out.resize(section_offset, 0);
        out.resize(text_end, SECTION_FILL);
        out.resize(text_end + 16, LINKEDIT_FILL);
        out
    }

    /// Load commands end of the image built by [`synthetic_macho`] with these run paths.
    fn commands_end(rpaths: &[&str]) -> usize {
        let image = synthetic_macho(CPU_TYPE_ARM64, rpaths, 4096);
        MACH_HEADER_64_LEN + le32(&image, 20).unwrap() as usize
    }

    fn fat_file(fat64: bool, slices: &[Vec<u8>]) -> Vec<u8> {
        let entry_len = if fat64 { 32 } else { 20 };
        let mut out = Vec::new();
        out.extend_from_slice(&(if fat64 { FAT_MAGIC_64 } else { FAT_MAGIC }).to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        out.resize(8 + slices.len() * entry_len, 0);
        for (index, slice) in slices.iter().enumerate() {
            let offset = out.len().div_ceil(16) * 16;
            out.resize(offset, 0);
            out.extend_from_slice(slice);
            let at = 8 + index * entry_len;
            let cputype = le32(slice, 4).unwrap();
            out[at..at + 4].copy_from_slice(&cputype.to_be_bytes());
            if fat64 {
                out[at + 8..at + 16].copy_from_slice(&(offset as u64).to_be_bytes());
                out[at + 16..at + 24].copy_from_slice(&(slice.len() as u64).to_be_bytes());
                out[at + 24..at + 28].copy_from_slice(&4u32.to_be_bytes());
            } else {
                out[at + 8..at + 12].copy_from_slice(&(offset as u32).to_be_bytes());
                out[at + 12..at + 16].copy_from_slice(&(slice.len() as u32).to_be_bytes());
                out[at + 16..at + 20].copy_from_slice(&4u32.to_be_bytes());
            }
        }
        out
    }

    /// Run paths of every 64-bit slice, in file order.
    fn rpaths_of(bytes: &[u8]) -> Vec<Vec<String>> {
        macho64_slice_ranges(bytes)
            .unwrap()
            .into_iter()
            .map(|range| {
                let image = &bytes[range];
                parse_load_commands(image)
                    .unwrap()
                    .commands
                    .iter()
                    .filter(|command| command.cmd == LC_RPATH)
                    .map(|command| {
                        let (_, path) = rpath_path(command_bytes(image, command)).unwrap();
                        String::from_utf8(path.to_vec()).unwrap()
                    })
                    .collect()
            })
            .collect()
    }

    /// `(cmd, size)` of every load command of a thin image.
    fn command_list(image: &[u8]) -> Vec<(u32, usize)> {
        let commands = parse_load_commands(image).unwrap();
        assert_eq!(
            commands.walked_end, commands.end,
            "load commands must fill sizeofcmds"
        );
        commands.commands.iter().map(|c| (c.cmd, c.size)).collect()
    }

    const OLD: &str = "/old/dd/Build/Products/Debug";
    const OLD_RPATH: &str = "/old/dd/Build/Products/Debug/PackageFrameworks";
    const SECOND_RPATH: &str = "@executable_path/Frameworks";

    #[test]
    fn same_length_rewrite_changes_only_the_path() {
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 1024);
        let before = bytes.clone();
        let n = rewrite_rpath_prefixes(
            &mut bytes,
            &map_of(&[(OLD, "/new/dd/Build/Products/Debug")]),
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            rpaths_of(&bytes),
            vec![vec![
                "/new/dd/Build/Products/Debug/PackageFrameworks".to_string(),
                SECOND_RPATH.to_string()
            ]]
        );
        assert_eq!(bytes.len(), before.len());
        assert_eq!(command_list(&bytes), command_list(&before));
        let changed: Vec<usize> = (0..bytes.len())
            .filter(|&i| bytes[i] != before[i])
            .collect();
        assert_eq!(changed.len(), 3, "only 'old' -> 'new' differs: {changed:?}");
    }

    #[test]
    fn shorter_rewrite_keeps_the_command_size_and_zeroes_the_tail() {
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 1024);
        let before = bytes.clone();
        let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, "/n")])).unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            rpaths_of(&bytes),
            vec![vec![
                "/n/PackageFrameworks".to_string(),
                SECOND_RPATH.to_string()
            ]]
        );
        assert_eq!(command_list(&bytes), command_list(&before));
        assert_eq!(
            le32(&bytes, 20),
            le32(&before, 20),
            "sizeofcmds is unchanged"
        );
        let commands = parse_load_commands(&bytes).unwrap();
        let rpath = commands
            .commands
            .iter()
            .find(|c| c.cmd == LC_RPATH)
            .unwrap();
        let body = command_bytes(&bytes, rpath);
        let path_end = 12 + "/n/PackageFrameworks".len();
        assert!(
            body[path_end..].iter().all(|&b| b == 0),
            "the rest of the command is zero"
        );
        assert_eq!(bytes[commands.end..], before[commands.end..]);
    }

    #[test]
    fn longer_rewrite_grows_the_command_into_the_padding() {
        let section_offset = 1024;
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], section_offset);
        let before = bytes.clone();
        let new_root = format!("/new/{}", "d".repeat(100));
        let new_rpath = format!("{new_root}/PackageFrameworks");
        let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            rpaths_of(&bytes),
            vec![vec![new_rpath.clone(), SECOND_RPATH.to_string()]]
        );
        assert_eq!(bytes.len(), before.len());

        let old_size = (12 + OLD_RPATH.len() + 1).div_ceil(8) * 8;
        let new_size = (12 + new_rpath.len() + 1).div_ceil(8) * 8;
        let growth = new_size - old_size;
        assert!(growth > 0);
        assert_eq!(le32(&bytes, 16), le32(&before, 16), "ncmds is unchanged");
        assert_eq!(
            le32(&bytes, 20).unwrap(),
            le32(&before, 20).unwrap() + growth as u32
        );

        // Every other command is the same bytes, moved by the growth.
        let old_commands = parse_load_commands(&before).unwrap();
        let new_commands = parse_load_commands(&bytes).unwrap();
        assert_eq!(new_commands.walked_end, new_commands.end);
        assert_eq!(old_commands.commands.len(), new_commands.commands.len());
        for (index, (old, new)) in old_commands
            .commands
            .iter()
            .zip(&new_commands.commands)
            .enumerate()
        {
            assert_eq!(old.cmd, new.cmd);
            if index == 1 {
                assert_eq!(new.size, new_size);
                assert_eq!(new.size % 8, 0);
                continue;
            }
            assert_eq!(new.offset, old.offset + if index > 1 { growth } else { 0 });
            assert_eq!(
                command_bytes(&bytes, new),
                command_bytes(&before, old),
                "command {index}"
            );
        }
        assert_eq!(new_commands.commands[3].cmd, LC_UUID);
        assert_eq!(
            command_bytes(&bytes, &new_commands.commands[3]),
            UUID_COMMAND
        );
        // The rest of the padding is still zero and the content did not move.
        assert!(bytes[new_commands.end..section_offset]
            .iter()
            .all(|&b| b == 0));
        assert_eq!(bytes[section_offset..], before[section_offset..]);
    }

    #[test]
    fn longer_rewrite_that_exactly_fills_the_padding_succeeds() {
        // The old command is 64 bytes (12 + 46 + NUL, rounded up); 8 more bytes of padding.
        let section_offset = commands_end(&[OLD_RPATH]) + 8;
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], section_offset);
        // 6 more characters: 12 + 52 + NUL = 65 -> 72 bytes.
        let n = rewrite_rpath_prefixes(
            &mut bytes,
            &map_of(&[(OLD, "/old/dd/Build/Products/Debug-12345")]),
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            MACH_HEADER_64_LEN + le32(&bytes, 20).unwrap() as usize,
            section_offset
        );
        assert_eq!(
            rpaths_of(&bytes),
            vec![vec![
                "/old/dd/Build/Products/Debug-12345/PackageFrameworks".to_string()
            ]]
        );
        assert!(bytes[section_offset..section_offset + 16]
            .iter()
            .all(|&b| b == SECTION_FILL));
    }

    #[test]
    fn longer_rewrite_without_enough_padding_is_an_error_and_leaves_the_bytes() {
        let section_offset = commands_end(&[OLD_RPATH, SECOND_RPATH]) + 8;
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], section_offset);
        let before = bytes.clone();
        let new_root = format!("/new/{}", "d".repeat(100));
        let err = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap_err();
        let text = format!("{err:#}");
        // 12 + 123 + NUL = 136 bytes instead of 64.
        assert!(text.contains("need 72 more bytes"), "{text}");
        assert!(text.contains("only 8 bytes of padding"), "{text}");
        assert_eq!(bytes, before);
    }

    #[test]
    fn longer_rewrite_into_padding_that_is_not_zero_is_an_error() {
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
        let end = commands_end(&[OLD_RPATH]);
        bytes[end + 3] = 0x7f;
        let before = bytes.clone();
        let new_root = format!("/new/{}", "d".repeat(100));
        let err = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap_err();
        assert!(format!("{err:#}").contains("not zero padding"), "{err:#}");
        assert_eq!(bytes, before);
    }

    #[test]
    fn link_edit_offsets_limit_the_padding_too() {
        // No section content: the lowest offset is the __LINKEDIT segment's.
        let mut image = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
        let commands = parse_load_commands(&image).unwrap();
        let text = commands.commands[0];
        // Clear the section's file offset (as for a zero-fill section).
        let section_offset_field = text.offset + SEGMENT_COMMAND_64_LEN + 48;
        image[section_offset_field..section_offset_field + 4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            first_content_offset(&image, &commands).unwrap(),
            Some(1024 + 16)
        );
        // And an LC_SYMTAB-style offset below it wins.
        let mut with_symtab = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
        let uuid = parse_load_commands(&with_symtab).unwrap().commands[2];
        let mut symtab = [0u8; 24];
        symtab[..4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
        symtab[4..8].copy_from_slice(&24u32.to_le_bytes());
        symtab[8..12].copy_from_slice(&600u32.to_le_bytes()); // symoff
        symtab[16..20].copy_from_slice(&900u32.to_le_bytes()); // stroff
        with_symtab[uuid.offset..uuid.offset + 24].copy_from_slice(&symtab);
        let commands = parse_load_commands(&with_symtab).unwrap();
        assert_eq!(
            first_content_offset(&with_symtab, &commands).unwrap(),
            Some(600)
        );
    }

    #[test]
    fn non_matching_prefix_rewrites_nothing() {
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 1024);
        let before = bytes.clone();
        let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[("/elsewhere/dd", "/new")])).unwrap();
        assert_eq!(n, 0);
        assert_eq!(bytes, before);
        // An empty map, an empty `from` and `/` never match either.
        assert_eq!(rewrite_rpath_prefixes(&mut bytes, &[]).unwrap(), 0);
        assert_eq!(
            rewrite_rpath_prefixes(&mut bytes, &map_of(&[("", "/new"), ("/", "/new")])).unwrap(),
            0
        );
        // A map from a path to itself changes nothing.
        assert_eq!(
            rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, OLD)])).unwrap(),
            0
        );
        assert_eq!(bytes, before);
    }

    #[test]
    fn string_prefix_that_is_not_a_path_prefix_does_not_match() {
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &["/a/bc/x", "/a/b", "/a/b/y"], 1024);
        let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[("/a/b", "/z")])).unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            rpaths_of(&bytes),
            vec![vec![
                "/a/bc/x".to_string(),
                "/z".to_string(),
                "/z/y".to_string()
            ]]
        );
    }

    #[test]
    fn trailing_slashes_in_the_map_are_ignored() {
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &["/a/b/y", "/a/b"], 1024);
        let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[("/a/b/", "/z/")])).unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            rpaths_of(&bytes),
            vec![vec!["/z/y".to_string(), "/z".to_string()]]
        );
    }

    #[test]
    fn longest_from_wins() {
        let map = map_of(&[
            ("/a", "/short"),
            ("/a/b/c", "/longest"),
            ("/a/b", "/middle"),
        ]);
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &["/a/b/c/d", "/a/b/x", "/a/y"], 1024);
        assert_eq!(rewrite_rpath_prefixes(&mut bytes, &map).unwrap(), 3);
        assert_eq!(
            rpaths_of(&bytes),
            vec![vec![
                "/longest/d".to_string(),
                "/middle/x".to_string(),
                "/short/y".to_string()
            ]]
        );
    }

    #[test]
    fn replacement_with_a_nul_byte_is_an_error() {
        let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
        let before = bytes.clone();
        let err = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, "/new\0/x")])).unwrap_err();
        assert!(format!("{err:#}").contains("NUL"), "{err:#}");
        assert_eq!(bytes, before);
    }

    #[test]
    fn fat_file_with_two_slices_is_rewritten_in_both() {
        let new_root = format!("/new/{}", "d".repeat(60));
        for fat64 in [false, true] {
            let arm = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 1024);
            let intel = synthetic_macho(CPU_TYPE_X86_64, &[SECOND_RPATH, OLD_RPATH, OLD], 2048);
            let mut bytes = fat_file(fat64, &[arm.clone(), intel.clone()]);
            let before = bytes.clone();
            let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap();
            assert_eq!(n, 3, "fat64={fat64}");
            assert_eq!(
                rpaths_of(&bytes),
                vec![
                    vec![
                        format!("{new_root}/PackageFrameworks"),
                        SECOND_RPATH.to_string()
                    ],
                    vec![
                        SECOND_RPATH.to_string(),
                        format!("{new_root}/PackageFrameworks"),
                        new_root.clone()
                    ],
                ]
            );
            // The fat header and the slice sizes did not change.
            assert_eq!(bytes.len(), before.len());
            let table = 8 + 2 * if fat64 { 32 } else { 20 };
            assert_eq!(bytes[..table], before[..table]);
            // Each slice equals the thin image rewritten on its own.
            let ranges = macho64_slice_ranges(&bytes).unwrap();
            for (range, thin) in ranges.into_iter().zip([arm, intel]) {
                let mut alone = thin;
                rewrite_rpath_prefixes(&mut alone, &map_of(&[(OLD, &new_root)])).unwrap();
                assert_eq!(bytes[range], alone[..]);
            }
        }
    }

    #[test]
    fn fat_file_is_untouched_when_one_slice_has_no_room() {
        let arm = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
        let tight = synthetic_macho(CPU_TYPE_X86_64, &[OLD_RPATH], commands_end(&[OLD_RPATH]));
        let mut bytes = fat_file(false, &[arm, tight]);
        let before = bytes.clone();
        let new_root = format!("/new/{}", "d".repeat(60));
        let err = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("slice 1"), "{text}");
        assert!(text.contains("only 0 bytes of padding"), "{text}");
        assert_eq!(bytes, before);
    }

    #[test]
    fn other_file_kinds_are_left_alone() {
        let map = map_of(&[(OLD, "/new")]);
        // 32-bit and big-endian Mach-O magics, a Java class file, text, and nothing at all.
        let mut class_file = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x34];
        class_file.extend_from_slice(&[0x11; 200]);
        let inputs: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0xcf],
            b"#!/bin/sh\necho /old/dd/Build/Products/Debug/PackageFrameworks\n".to_vec(),
            [0xfeed_faceu32.to_le_bytes().to_vec(), vec![0u8; 100]].concat(),
            [MH_MAGIC_64.to_be_bytes().to_vec(), vec![0u8; 100]].concat(),
            class_file,
            // A fat header whose only slice is not a 64-bit Mach-O.
            fat_file(
                false,
                &[[0xfeed_faceu32.to_le_bytes().to_vec(), vec![0u8; 60]].concat()],
            ),
        ];
        for input in inputs {
            let mut bytes = input.clone();
            assert_eq!(
                rewrite_rpath_prefixes(&mut bytes, &map).unwrap(),
                0,
                "{input:02x?}"
            );
            assert_eq!(bytes, input);
        }
    }

    #[test]
    fn truncated_and_corrupt_input_never_panics_or_half_writes() {
        let new_root = format!("/new/{}", "d".repeat(40));
        let map = map_of(&[(OLD, &new_root)]);
        let thin = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 512);
        let fat = fat_file(
            false,
            &[
                thin.clone(),
                synthetic_macho(CPU_TYPE_X86_64, &[OLD_RPATH], 512),
            ],
        );
        let fat64 = fat_file(true, std::slice::from_ref(&thin));
        let header_end = commands_end(&[OLD_RPATH, SECOND_RPATH]);

        for image in [&thin, &fat, &fat64] {
            // Every truncation.
            for len in 0..image.len() {
                let mut bytes = image[..len].to_vec();
                let before = bytes.clone();
                match rewrite_rpath_prefixes(&mut bytes, &map) {
                    Ok(0) | Err(_) => assert_eq!(bytes, before, "truncated to {len}"),
                    Ok(_) => assert_eq!(bytes.len(), before.len()),
                }
            }
            // Every byte of the headers and load commands replaced by a few values.
            for at in 0..(header_end + 64).min(image.len()) {
                for value in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                    let mut bytes = image.to_vec();
                    bytes[at] = value;
                    let before = bytes.clone();
                    match rewrite_rpath_prefixes(&mut bytes, &map) {
                        Ok(0) | Err(_) => assert_eq!(bytes, before, "byte {at} = {value:#x}"),
                        Ok(_) => assert_eq!(bytes.len(), before.len()),
                    }
                    // The signature reader takes the same untrusted bytes.
                    let _ = read_slice_signature(&before);
                }
            }
        }
        // A thin image cut inside its header or load commands is an error, not "no run paths".
        for len in [8, MACH_HEADER_64_LEN, header_end - 1] {
            let mut bytes = thin[..len].to_vec();
            assert!(
                rewrite_rpath_prefixes(&mut bytes, &map).is_err(),
                "truncated to {len}"
            );
        }
        // A fat file with one slice past the end of the file.
        let mut cut = fat[..fat.len() - 1].to_vec();
        let err = rewrite_rpath_prefixes(&mut cut, &map).unwrap_err();
        assert!(format!("{err:#}").contains("outside"), "{err:#}");
    }

    // ------------------------------------------------------------------- files, pure-Rust signer

    fn write_executable(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn file_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn ad_hoc_options(identifier: &str) -> PureSignOptions {
        PureSignOptions {
            identifier: identifier.to_string(),
            team_id: String::new(),
            entitlements: None,
            info_plist_bytes: None,
            code_resources_bytes: None,
            material: SigningMaterial::AdHoc,
        }
    }

    /// A products directory at `<tmp>/old` whose `App` names `<tmp>/old/PackageFrameworks`.
    struct Products {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        app: PathBuf,
        old_rpath: String,
    }

    fn products(sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Products {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap().join("old");
        let old_rpath = format!("{}/PackageFrameworks", root.display());
        let app = root.join("App.app/App");
        write_executable(
            &app,
            &sign(&synthetic_macho(
                CPU_TYPE_ARM64,
                &[&old_rpath, SECOND_RPATH],
                4096,
            )),
        );
        Products {
            _tmp: tmp,
            root,
            app,
            old_rpath,
        }
    }

    fn root_map(products: &Products, to: &str) -> Vec<(String, String)> {
        vec![(products.root.to_string_lossy().into_owned(), to.to_string())]
    }

    #[test]
    fn relocate_products_rewrites_signs_and_replaces_only_matching_files() {
        let p = products(|unsigned| unsigned.to_vec());
        let other = p.root.join("App.app/Frameworks/Kit.framework/Kit");
        let other_bytes = synthetic_macho(CPU_TYPE_ARM64, &["@loader_path/Frameworks"], 4096);
        write_executable(&other, &other_bytes);
        fs::write(p.root.join("App.app/notes.txt"), p.old_rpath.as_bytes()).unwrap();
        // A matching Mach-O outside the root, reachable only through symlinks.
        let outside_dir = p.root.parent().unwrap().join("outside");
        let outside = outside_dir.join("Tool");
        let outside_bytes = synthetic_macho(CPU_TYPE_ARM64, &[&p.old_rpath], 4096);
        write_executable(&outside, &outside_bytes);
        std::os::unix::fs::symlink(&outside, p.root.join("App.app/ToolLink")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, p.root.join("DirLink")).unwrap();
        let other_inode = fs::metadata(&other).unwrap().ino();
        let app_inode = fs::metadata(&p.app).unwrap().ino();

        let new_root = "/new/derived-data/ReusedProducts/Debug";
        let report = relocate_products(&p.root, &root_map(&p, new_root)).unwrap();
        assert_eq!(
            report,
            RelocateReport {
                files_rewritten: 1,
                rpaths_rewritten: 1
            }
        );

        let app_bytes = fs::read(&p.app).unwrap();
        assert_eq!(
            rpaths_of(&app_bytes),
            vec![vec![
                format!("{new_root}/PackageFrameworks"),
                SECOND_RPATH.to_string()
            ]]
        );
        let app_meta = fs::metadata(&p.app).unwrap();
        assert_eq!(app_meta.permissions().mode() & 0o7777, 0o755);
        assert_ne!(
            app_meta.ino(),
            app_inode,
            "the file is replaced, not written in place"
        );
        let verified = xcloom_sign::verify_signature_pure(&p.app).unwrap();
        assert!(verified.valid && verified.adhoc, "{verified:?}");
        assert_eq!(verified.identifier, "App");
        assert!(!verified.has_entitlements);

        assert_eq!(fs::read(&other).unwrap(), other_bytes);
        assert_eq!(fs::metadata(&other).unwrap().ino(), other_inode);
        assert_eq!(fs::read(&outside).unwrap(), outside_bytes);
        assert!(fs::symlink_metadata(p.root.join("App.app/ToolLink"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            file_names(&p.root.join("App.app")),
            ["App", "Frameworks", "ToolLink", "notes.txt"]
        );

        // Nothing matches any more: a second run changes nothing.
        let again = relocate_products(&p.root, &root_map(&p, new_root)).unwrap();
        assert_eq!(again, RelocateReport::default());
        assert_eq!(fs::read(&p.app).unwrap(), app_bytes);
    }

    #[test]
    fn relocate_products_takes_a_single_file_and_a_fat_file() {
        let p = products(|unsigned| unsigned.to_vec());
        let intel = synthetic_macho(CPU_TYPE_X86_64, &[SECOND_RPATH, &p.old_rpath], 4096);
        let fat = fat_file(false, &[fs::read(&p.app).unwrap(), intel]);
        let fat_path = p.root.join("Universal");
        write_executable(&fat_path, &fat);

        let new_root = format!("/new/{}", "d".repeat(300));
        let report = relocate_products(&fat_path, &root_map(&p, &new_root)).unwrap();
        assert_eq!(
            report,
            RelocateReport {
                files_rewritten: 1,
                rpaths_rewritten: 2
            }
        );
        assert_eq!(
            rpaths_of(&fs::read(&fat_path).unwrap()),
            vec![
                vec![
                    format!("{new_root}/PackageFrameworks"),
                    SECOND_RPATH.to_string()
                ],
                vec![
                    SECOND_RPATH.to_string(),
                    format!("{new_root}/PackageFrameworks")
                ],
            ]
        );
        let verified = xcloom_sign::verify_signature_pure(&fat_path).unwrap();
        assert!(verified.valid && verified.adhoc, "{verified:?}");
        assert_eq!(verified.slice_cdhashes.len(), 2);
        // The single-file call did not touch its sibling.
        assert_eq!(rpaths_of(&fs::read(&p.app).unwrap())[0][0], p.old_rpath);
    }

    #[test]
    fn relocate_products_accepts_its_own_output_and_keeps_the_signature_facts() {
        let mut entitlements = plist::Dictionary::new();
        entitlements.insert("get-task-allow".to_string(), plist::Value::Boolean(true));
        let p = products(|unsigned| {
            let mut options = ad_hoc_options("com.example.relocated-tool");
            options.entitlements = Some(entitlements.clone());
            xcloom_sign::sign_macho_bytes(unsigned, &options).unwrap()
        });
        let middle = format!("/middle/{}", "m".repeat(120));
        let last = "/last";
        for (from, to) in [
            (p.root.to_string_lossy().into_owned(), middle.clone()),
            (middle.clone(), last.to_string()),
        ] {
            let report = relocate_products(&p.root, &[(from, to.clone())]).unwrap();
            assert_eq!(report.files_rewritten, 1);
            assert_eq!(
                rpaths_of(&fs::read(&p.app).unwrap())[0][0],
                format!("{to}/PackageFrameworks")
            );
            let verified = xcloom_sign::verify_signature_pure(&p.app).unwrap();
            assert!(verified.valid && verified.adhoc, "{verified:?}");
            assert_eq!(verified.identifier, "com.example.relocated-tool");
            assert!(verified.has_entitlements && verified.has_der_entitlements);
            assert_eq!(
                xcloom_sign::read_embedded_entitlements(&p.app),
                Some(entitlements.clone())
            );
        }
    }

    #[test]
    fn relocate_products_refuses_a_certificate_signature() {
        let p = products(|unsigned| {
            let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
            let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_der(
                &key,
                "Relocation Test",
                "US",
            )
            .unwrap();
            let mut options = ad_hoc_options("com.example.signed");
            options.material = SigningMaterial::from_der_and_key(vec![cert], key).unwrap();
            xcloom_sign::sign_macho_bytes(unsigned, &options).unwrap()
        });
        let before = fs::read(&p.app).unwrap();
        let err = relocate_products(&p.root, &root_map(&p, "/new")).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("signed with a certificate"), "{text}");
        assert!(text.contains("App.app/App"), "{text}");
        assert_eq!(fs::read(&p.app).unwrap(), before);
        assert_eq!(file_names(&p.root.join("App.app")), ["App"]);
    }

    #[test]
    fn relocate_products_refuses_an_ad_hoc_signature_that_seals_a_bundle() {
        let p = products(|unsigned| {
            let mut options = ad_hoc_options("com.example.sealed");
            options.info_plist_bytes = Some(b"<plist><dict/></plist>".to_vec());
            xcloom_sign::sign_macho_bytes(unsigned, &options).unwrap()
        });
        let before = fs::read(&p.app).unwrap();
        let err = relocate_products(&p.root, &root_map(&p, "/new")).unwrap_err();
        assert!(format!("{err:#}").contains("seals its bundle"), "{err:#}");
        assert_eq!(fs::read(&p.app).unwrap(), before);
    }

    #[test]
    fn relocate_products_reports_a_file_it_cannot_grow_or_parse() {
        // No padding at all: the longer run path cannot be written, and nothing is signed.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("products");
        let tight = root.join("Tight");
        let tight_bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], commands_end(&[OLD_RPATH]));
        write_executable(&tight, &tight_bytes);
        let new_root = format!("/new/{}", "d".repeat(100));
        let err = relocate_products(&root, &map_of(&[(OLD, &new_root)])).unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains("Tight") && text.contains("only 0 bytes of padding"),
            "{text}"
        );
        assert_eq!(fs::read(&tight).unwrap(), tight_bytes);
        assert_eq!(file_names(&root), ["Tight"]);

        // A Mach-O cut inside its load commands is reported, not skipped.
        fs::write(&tight, &tight_bytes[..100]).unwrap();
        let err = relocate_products(&root, &map_of(&[(OLD, "/new")])).unwrap_err();
        assert!(format!("{err:#}").contains("load commands"), "{err:#}");

        // A root that does not exist.
        assert!(relocate_products(&root.join("missing"), &map_of(&[(OLD, "/new")])).is_err());
    }

    #[test]
    fn corrupt_signature_never_panics() {
        let mut entitlements = plist::Dictionary::new();
        entitlements.insert("get-task-allow".to_string(), plist::Value::Boolean(true));
        let mut options = ad_hoc_options("com.example.fuzzed");
        options.entitlements = Some(entitlements);
        let signed = xcloom_sign::sign_macho_bytes(
            &synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 512),
            &options,
        )
        .unwrap();
        let signature = read_slice_signature(&signed).unwrap().unwrap();
        assert_eq!(signature.identifier, "com.example.fuzzed");
        assert_eq!(signature.flags & (CS_ADHOC | CS_LINKER_SIGNED), CS_ADHOC);
        assert!(!signature.has_cms && !signature.seals_bundle);
        assert!(signature.entitlements_xml.is_some() && signature.has_der_entitlements);

        let commands = parse_load_commands(&signed).unwrap();
        let command = commands
            .commands
            .iter()
            .find(|c| c.cmd == LC_CODE_SIGNATURE)
            .unwrap();
        let blob_start = le32(&signed, command.offset + 8).unwrap() as usize;
        let path = Path::new("fuzzed");
        // The load command and the blob index, CodeDirectory header and identifier.
        let positions = (command.offset..command.offset + 16)
            .chain(blob_start..(blob_start + 260).min(signed.len()));
        for at in positions {
            for value in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                let mut bytes = signed.clone();
                bytes[at] = value;
                let _ = read_slice_signature(&bytes);
                let _ = resign_plan(path, &bytes);
            }
        }
        for len in blob_start..signed.len() {
            let _ = read_slice_signature(&signed[..len]);
        }
    }

    // ------------------------------------------------------------ real linker, dyld and codesign

    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    mod oracle {
        use super::*;
        use std::process::Command;
        use std::sync::OnceLock;

        const OLD_VALUE: i32 = 11;
        const NEW_VALUE: i32 = 22;
        const RELATIVE_RPATH: &str = "@executable_path/Frameworks";

        /// Products built once by the real toolchain. `old_root` plays the products directory of
        /// the DerivedData that linked `exe`: `exe` names `<old_root>/PackageFrameworks` as its
        /// first run path, and the dylib there returns [`OLD_VALUE`].
        struct Fixture {
            dir: tempfile::TempDir,
            old_root: PathBuf,
            exe: Vec<u8>,
            /// The build of the dylib that returns [`NEW_VALUE`].
            new_dylib: Vec<u8>,
        }

        /// Run a tool to its end; its output on success, a description on failure.
        fn run(command: &mut Command) -> Result<String, String> {
            let out = command
                .output()
                .map_err(|e| format!("{command:?} could not be started: {e}"))?;
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if out.status.success() {
                Ok(text)
            } else {
                Err(format!("{command:?} failed ({}): {text}", out.status))
            }
        }

        fn clang(archs: &[&str]) -> Command {
            let mut command = Command::new("/usr/bin/xcrun");
            command.arg("clang");
            for arch in archs {
                command.args(["-arch", arch]);
            }
            command
        }

        fn build_fixture(archs: &[&str]) -> Result<Fixture, String> {
            let io = |e: std::io::Error| e.to_string();
            let dir = tempfile::tempdir().map_err(io)?;
            let base = fs::canonicalize(dir.path()).map_err(io)?;
            let old_root = base.join("origin-derived-data/Build/Products/Debug");
            let old_frameworks = old_root.join("PackageFrameworks");
            let staging = base.join("staging");
            fs::create_dir_all(&old_frameworks).map_err(io)?;
            fs::create_dir_all(&staging).map_err(io)?;

            let build_dylib = |value: i32, out: &Path| -> Result<(), String> {
                let source = staging.join(format!("value{value}.c"));
                fs::write(
                    &source,
                    format!("int relocate_value(void) {{ return {value}; }}\n"),
                )
                .map_err(io)?;
                run(clang(archs)
                    .args(["-dynamiclib", "-install_name", "@rpath/libvalue.dylib"])
                    .arg(&source)
                    .arg("-o")
                    .arg(out))
                .map(|_| ())
            };
            build_dylib(OLD_VALUE, &old_frameworks.join("libvalue.dylib"))?;
            let new_dylib_path = staging.join("libvalue.dylib");
            build_dylib(NEW_VALUE, &new_dylib_path)?;

            let main_source = staging.join("main.c");
            fs::write(
                &main_source,
                "int relocate_value(void);\nint main(void) { return relocate_value(); }\n",
            )
            .map_err(io)?;
            let exe_path = staging.join("tool");
            run(clang(archs)
                .arg(&main_source)
                .arg("-L")
                .arg(&staging)
                .arg("-lvalue")
                // The absolute run path comes before the relative one, as in a real build.
                .arg(format!("-Wl,-rpath,{}", old_frameworks.display()))
                .arg(format!("-Wl,-rpath,{RELATIVE_RPATH}"))
                // Room for a longer run path, as `install_name_tool` needs it too.
                .arg("-Wl,-headerpad_max_install_names")
                .arg("-o")
                .arg(&exe_path))?;

            Ok(Fixture {
                exe: fs::read(&exe_path).map_err(io)?,
                new_dylib: fs::read(&new_dylib_path).map_err(io)?,
                old_root,
                dir,
            })
        }

        static THIN: OnceLock<Fixture> = OnceLock::new();
        static UNIVERSAL: OnceLock<Result<Fixture, String>> = OnceLock::new();

        /// A static is never dropped; remove the fixture directories when the test binary exits.
        extern "C" fn remove_fixture_dirs() {
            let universal = UNIVERSAL.get().and_then(|fixture| fixture.as_ref().ok());
            for fixture in [THIN.get(), universal].into_iter().flatten() {
                let _ = fs::remove_dir_all(fixture.dir.path());
            }
        }

        fn register_cleanup() {
            static ONCE: OnceLock<()> = OnceLock::new();
            ONCE.get_or_init(|| {
                // SAFETY: `remove_fixture_dirs` is an `extern "C" fn()` that does not unwind.
                unsafe {
                    libc::atexit(remove_fixture_dirs);
                }
            });
        }

        fn thin() -> &'static Fixture {
            register_cleanup();
            THIN.get_or_init(|| {
                build_fixture(&[]).unwrap_or_else(|e| {
                    panic!("building the run path fixture with clang failed: {e}")
                })
            })
        }

        fn universal() -> &'static Fixture {
            register_cleanup();
            UNIVERSAL
                .get_or_init(|| build_fixture(&["arm64", "x86_64"]))
                .as_ref()
                .unwrap_or_else(|e| {
                    panic!("this machine cannot build a universal (arm64 + x86_64) fixture: {e}")
                })
        }

        /// A copy of the fixture's products at `<tmp>/<new_name>`: the executable still names the
        /// old directory, and the dylib next to it returns [`NEW_VALUE`].
        struct ClonedProducts {
            _tmp: tempfile::TempDir,
            root: PathBuf,
            exe: PathBuf,
            /// `(old products directory, this directory)`.
            map: Vec<(String, String)>,
            old_rpath: String,
            new_rpath: String,
        }

        fn clone_products(fixture: &Fixture, new_name: &str) -> ClonedProducts {
            let tmp = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(tmp.path()).unwrap().join(new_name);
            let exe = root.join("tool");
            write_executable(&exe, &fixture.exe);
            write_executable(
                &root.join("PackageFrameworks/libvalue.dylib"),
                &fixture.new_dylib,
            );
            ClonedProducts {
                map: vec![(
                    fixture.old_root.to_string_lossy().into_owned(),
                    root.to_string_lossy().into_owned(),
                )],
                old_rpath: format!("{}/PackageFrameworks", fixture.old_root.display()),
                new_rpath: format!("{}/PackageFrameworks", root.display()),
                _tmp: tmp,
                root,
                exe,
            }
        }

        fn exit_code(exe: &Path) -> i32 {
            let status = Command::new(exe).status().unwrap();
            status
                .code()
                .unwrap_or_else(|| panic!("{} was killed: {status}", exe.display()))
        }

        /// Run paths as `otool -l` prints them, all architectures in file order.
        fn otool_rpaths(path: &Path) -> Vec<String> {
            let text = run(Command::new("/usr/bin/xcrun")
                .args(["otool", "-arch", "all", "-l"])
                .arg(path))
            .unwrap();
            let mut out = Vec::new();
            let mut in_rpath = false;
            for line in text.lines() {
                let line = line.trim();
                if let Some(cmd) = line.strip_prefix("cmd ") {
                    in_rpath = cmd == "LC_RPATH";
                } else if in_rpath && let Some(rest) = line.strip_prefix("path ") {
                    out.push(rest.rsplit_once(" (offset").unwrap().0.to_string());
                }
            }
            out
        }

        fn codesign_verify(path: &Path, extra: &[&str]) {
            run(Command::new("/usr/bin/codesign")
                .args(["--verify", "--strict", "--verbose=4"])
                .args(extra)
                .arg(path))
            .unwrap_or_else(|e| panic!("{e}"));
        }

        fn codesign_display(path: &Path, extra: &[&str]) -> String {
            run(Command::new("/usr/bin/codesign")
                .args(["-d", "--verbose=4"])
                .args(extra)
                .arg(path))
            .unwrap()
        }

        fn identifier_of(display: &str) -> String {
            display
                .lines()
                .find_map(|line| line.strip_prefix("Identifier="))
                .unwrap_or_else(|| panic!("no Identifier in: {display}"))
                .to_string()
        }

        /// Copy the thin fixture to `<tmp>/<new_name>`, relocate it, and check the result against
        /// otool, codesign and dyld.
        fn relocate_thin_clone(new_name: &str) {
            let clone = clone_products(thin(), new_name);
            assert_eq!(
                otool_rpaths(&clone.exe),
                [clone.old_rpath.as_str(), RELATIVE_RPATH]
            );
            // Before: the copy loads the dylib of the directory it came from.
            assert_eq!(exit_code(&clone.exe), OLD_VALUE);
            let display = codesign_display(&clone.exe, &[]);
            assert!(display.contains("linker-signed"), "{display}");
            let identifier = identifier_of(&display);

            let report = relocate_products(&clone.root, &clone.map).unwrap();
            assert_eq!(
                report,
                RelocateReport {
                    files_rewritten: 1,
                    rpaths_rewritten: 1
                }
            );
            assert_eq!(
                otool_rpaths(&clone.exe),
                [clone.new_rpath.as_str(), RELATIVE_RPATH]
            );
            codesign_verify(&clone.exe, &[]);
            let display = codesign_display(&clone.exe, &[]);
            assert_eq!(identifier_of(&display), identifier);
            assert!(display.contains("Signature=adhoc"), "{display}");
            // After: the copy loads its own dylib.
            assert_eq!(exit_code(&clone.exe), NEW_VALUE);
        }

        #[test]
        fn clang_built_executable_loads_the_new_dylib_after_a_same_length_relocation() {
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let name = "cloned-derived-data/Reuse/Products/Debug";
            assert_eq!(name.len(), "origin-derived-data/Build/Products/Debug".len());
            relocate_thin_clone(name);
        }

        #[test]
        fn clang_built_executable_loads_the_new_dylib_after_a_shorter_relocation() {
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            relocate_thin_clone("n");
        }

        #[test]
        fn clang_built_executable_loads_the_new_dylib_after_a_longer_relocation() {
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            relocate_thin_clone(&format!(
                "{}/{}/Debug",
                "longer-derived-data".repeat(6),
                "ReusedProducts".repeat(6)
            ));
        }

        #[test]
        fn clang_built_executable_is_relocated_twice() {
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            // A copy of a relocated copy: the first relocation's signature is the input of the second.
            let first = clone_products(thin(), "first-copy");
            relocate_products(&first.root, &first.map).unwrap();
            assert_eq!(exit_code(&first.exe), NEW_VALUE);

            let tmp = tempfile::tempdir().unwrap();
            let second_root = fs::canonicalize(tmp.path())
                .unwrap()
                .join("second-copy-with-a-longer-name");
            let second_exe = second_root.join("tool");
            write_executable(&second_exe, &fs::read(&first.exe).unwrap());
            let first_rpath = format!("{}/PackageFrameworks", first.root.display());
            let second_rpath = format!("{}/PackageFrameworks", second_root.display());
            // Before the second relocation, the binary's LC_RPATH still points at `first-copy`
            // (and NOT `second-copy-with-a-longer-name`).
            assert_eq!(
                otool_rpaths(&second_exe),
                [first_rpath.as_str(), RELATIVE_RPATH]
            );
            // Only the first copy has a dylib, so the second runs while it names the first.
            assert_eq!(exit_code(&second_exe), NEW_VALUE);
            let first_dylib = first.root.join("PackageFrameworks/libvalue.dylib");
            fs::remove_file(&first_dylib).unwrap();
            // Do NOT execute the deliberately broken unrewritten binary (dyld aborts with
            // EXC_CRASH / SIGABRT and writes a macOS `.ips` crash report). Instead verify via
            // Mach-O LC_RPATH inspection that it still points at the now-missing first-copy dylib
            // and not at `second_root`, then relocate and execute only the rewritten binary.
            assert!(!first_dylib.exists());
            let unrewritten_rpaths = otool_rpaths(&second_exe);
            assert_eq!(unrewritten_rpaths, [first_rpath.as_str(), RELATIVE_RPATH]);
            assert!(!unrewritten_rpaths.iter().any(|r| r == &second_rpath));
            write_executable(
                &second_root.join("PackageFrameworks/libvalue.dylib"),
                &thin().new_dylib,
            );

            let map = vec![(
                first.root.to_string_lossy().into_owned(),
                second_root.to_string_lossy().into_owned(),
            )];
            let report = relocate_products(&second_root, &map).unwrap();
            assert_eq!(report.files_rewritten, 1);
            assert_eq!(
                otool_rpaths(&second_exe),
                [
                    format!("{}/PackageFrameworks", second_root.display()).as_str(),
                    RELATIVE_RPATH
                ]
            );
            codesign_verify(&second_exe, &[]);
            assert_eq!(exit_code(&second_exe), NEW_VALUE);
        }

        #[test]
        fn clang_built_universal_executable_is_relocated_in_both_slices() {
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let clone = clone_products(universal(), &format!("universal-{}", "u".repeat(150)));
            let (old, new) = (clone.old_rpath.as_str(), clone.new_rpath.as_str());
            assert_eq!(
                otool_rpaths(&clone.exe),
                [old, RELATIVE_RPATH, old, RELATIVE_RPATH]
            );
            assert_eq!(exit_code(&clone.exe), OLD_VALUE);

            let report = relocate_products(&clone.root, &clone.map).unwrap();
            assert_eq!(
                report,
                RelocateReport {
                    files_rewritten: 1,
                    rpaths_rewritten: 2
                }
            );
            assert_eq!(
                otool_rpaths(&clone.exe),
                [new, RELATIVE_RPATH, new, RELATIVE_RPATH]
            );
            codesign_verify(&clone.exe, &["--all-architectures"]);
            for arch in ["arm64", "x86_64"] {
                codesign_verify(&clone.exe, &["--arch", arch]);
                let display = codesign_display(&clone.exe, &["--arch", arch]);
                assert!(display.contains("Signature=adhoc"), "{arch}: {display}");
            }
            assert_eq!(exit_code(&clone.exe), NEW_VALUE);
        }

        #[test]
        fn codesign_ad_hoc_identifier_and_entitlements_survive_the_relocation() {
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let clone = clone_products(thin(), "signed-by-codesign");
            let entitlements = clone.root.join("tool.entitlements");
            fs::write(
                &entitlements,
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>\n",
            )
            .unwrap();
            run(Command::new("/usr/bin/codesign")
                .args([
                    "--force",
                    "--sign",
                    "-",
                    "--identifier",
                    "com.example.relocated-tool",
                    "--entitlements",
                ])
                .arg(&entitlements)
                .arg(&clone.exe))
            .unwrap();
            fs::remove_file(&entitlements).unwrap();
            assert_eq!(exit_code(&clone.exe), OLD_VALUE);

            assert_eq!(
                relocate_products(&clone.root, &clone.map)
                    .unwrap()
                    .files_rewritten,
                1
            );
            codesign_verify(&clone.exe, &[]);
            let display = codesign_display(&clone.exe, &["--entitlements", "-", "--xml"]);
            assert_eq!(identifier_of(&display), "com.example.relocated-tool");
            assert!(display.contains("Signature=adhoc"), "{display}");
            assert!(
                display.contains("com.apple.security.get-task-allow"),
                "{display}"
            );
            assert_eq!(exit_code(&clone.exe), NEW_VALUE);
        }
    }
}
